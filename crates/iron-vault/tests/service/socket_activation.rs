// SPDX-License-Identifier: MPL-2.0
//! Checking a socket systemd passed against its listener, on real sockets the test creates in place of systemd: the
//! socket type, whether it listens, its exact local address, and for a Unix socket its directory. The service account
//! is the test's own uid.

use std::fs;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use iron_vault::path_metadata::invoking_user;
use iron_vault::socket_activation::{AdoptError, AdoptedSocket, ListeningSocket, LocalAddress, verify};
use iron_vault::trusted_path::ExpectedOwner;
use iron_vault_policy::{Endpoint, ListenerName};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketType};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A fresh directory at `mode` under the system temp directory, removed on drop. Its path stays short, because a
/// socket path is limited to 108 bytes.
struct Dir(PathBuf);

impl Dir {
    fn new(mode: u32) -> Self {
        Self::new_in(&std::env::temp_dir(), mode)
    }

    /// A directory for paths of an exact length: not under `$TMPDIR`, which can be too long to leave room for them.
    fn short() -> Self {
        Self::new_in(Path::new("/tmp"), 0o711)
    }

    fn new_in(base: &Path, mode: u32) -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("iv-act-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        Self(dir)
    }

    fn path(&self, file: &str) -> PathBuf {
        self.0.join(file)
    }

    /// The path of exactly `len` bytes in this directory, whose file name is all `a`s: each is a prefix of the next.
    fn path_of(&self, len: usize) -> PathBuf {
        let path = self.path(&"a".repeat(len - self.0.as_os_str().len() - 1));
        assert_eq!(path.as_os_str().len(), len);
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn me() -> ExpectedOwner {
    invoking_user().unwrap()
}

fn listener() -> ListenerName {
    ListenerName::try_from("local").unwrap()
}

fn tcp(address: SocketAddr) -> Endpoint {
    Endpoint::Tcp { address, tls: None }
}

fn unix(path: &Path) -> Endpoint {
    Endpoint::UnixSocket(path.to_str().unwrap().parse().unwrap())
}

/// Checks `socket` as the TCP listener systemd would have passed, whatever kind of socket it is.
fn verify_tcp(socket: &impl AsFd, endpoint: &Endpoint) -> Result<(), AdoptError> {
    let socket = AdoptedSocket::Tcp(socket.as_fd().try_clone_to_owned().unwrap().into());
    verify(&listener(), &socket, endpoint, me())
}

/// Checks `socket` as the Unix listener systemd would have passed.
fn verify_unix(socket: &impl AsFd, endpoint: &Endpoint) -> Result<(), AdoptError> {
    let socket = AdoptedSocket::Unix(socket.as_fd().try_clone_to_owned().unwrap().into());
    verify(&listener(), &socket, endpoint, me())
}

/// Binds and listens on `path` through rustix, since the standard library refuses to bind a path of 108 bytes.
fn listen_at(path: &Path) -> OwnedFd {
    let socket = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    rustix::net::bind(&socket, &SocketAddrUnix::new(path).unwrap()).unwrap();
    rustix::net::listen(&socket, 1).unwrap();
    socket
}

/// The configured and actual addresses an address mismatch names.
fn mismatch(result: Result<(), AdoptError>) -> (String, String) {
    match result {
        Err(AdoptError::AddressMismatch {
            listener: name,
            configured,
            actual,
        }) => {
            assert_eq!(name, listener());
            (configured, actual)
        }
        other => panic!("expected an address mismatch, got {other:?}"),
    }
}

#[test]
fn tcp_listener_on_the_configured_address_is_accepted() {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    assert_eq!(verify_tcp(&socket, &tcp(socket.local_addr().unwrap())), Ok(()));
}

#[test]
fn tcp_listener_on_another_port_is_refused() {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let actual = socket.local_addr().unwrap();
    let configured = SocketAddr::new(actual.ip(), actual.port().wrapping_add(1).max(1));
    let (want, got) = mismatch(verify_tcp(&socket, &tcp(configured)));
    assert_eq!((want, got), (format!("TCP {configured}"), format!("TCP {actual}")));
}

#[test]
fn tcp_listener_on_another_ip_is_refused() {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let configured = SocketAddr::new("127.0.0.2".parse().unwrap(), socket.local_addr().unwrap().port());
    mismatch(verify_tcp(&socket, &tcp(configured)));
}

#[test]
fn tcp_listener_on_every_address_is_refused_for_a_loopback_listener() {
    let socket = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let (want, got) = mismatch(verify_tcp(&socket, &tcp(SocketAddr::from(([127, 0, 0, 1], port)))));
    assert_eq!((want, got), (format!("TCP 127.0.0.1:{port}"), format!("TCP 0.0.0.0:{port}")));
}

#[test]
fn a_socket_that_is_not_listening_is_refused() {
    let socket = rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None).unwrap();
    rustix::net::bind(&socket, &SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let address = SocketAddr::try_from(rustix::net::getsockname(&socket).unwrap()).unwrap();
    assert_eq!(
        verify_tcp(&socket, &tcp(address)),
        Err(AdoptError::NotListening { listener: listener() })
    );
}

#[test]
fn a_datagram_socket_is_refused() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        verify_tcp(&socket, &tcp(socket.local_addr().unwrap())),
        Err(AdoptError::NotStream { listener: listener() })
    );
}

#[test]
fn a_unix_listener_at_the_configured_path_is_accepted() {
    let dir = Dir::new(0o711);
    let path = dir.path("proxy.sock");
    let socket = UnixListener::bind(&path).unwrap();
    assert_eq!(verify_unix(&socket, &unix(&path)), Ok(()));
}

#[test]
fn a_unix_listener_at_another_path_is_refused() {
    let dir = Dir::new(0o711);
    let socket = UnixListener::bind(dir.path("other.sock")).unwrap();
    let configured = dir.path("proxy.sock");
    let (want, got) = mismatch(verify_unix(&socket, &unix(&configured)));
    assert_eq!(want, format!("Unix socket {}", configured.display()));
    assert_eq!(got, format!("Unix socket {}", dir.path("other.sock").display()));
}

#[test]
fn a_tcp_socket_for_a_unix_listener_is_refused() {
    let dir = Dir::new(0o711);
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    mismatch(verify_tcp(&socket, &unix(&dir.path("proxy.sock"))));
}

#[test]
fn a_unix_listener_in_a_writable_directory_is_refused() {
    let dir = Dir::new(0o777);
    let path = dir.path("proxy.sock");
    let socket = UnixListener::bind(&path).unwrap();
    let result = verify_unix(&socket, &unix(&path));
    assert!(matches!(result, Err(AdoptError::UntrustedDirectory { .. })), "{result:?}");
}

/// Checks that a Unix listener bound to a path of exactly `len` bytes is accepted for that path.
fn assert_accepted_at(len: usize) {
    let dir = Dir::short();
    let path = dir.path_of(len);
    assert_eq!(verify_unix(&listen_at(&path), &unix(&path)), Ok(()));
}

#[test]
fn a_unix_listener_at_a_106_byte_path_is_accepted() {
    assert_accepted_at(106);
}

#[test]
fn a_unix_listener_at_a_107_byte_path_is_accepted() {
    assert_accepted_at(107);
}

#[test]
fn a_unix_listener_at_a_108_byte_path_is_accepted() {
    assert_accepted_at(108);
}

/// Every path exists and is a prefix of the longer ones, so a cut-off or padded address would be accepted.
#[test]
fn a_unix_listener_at_a_slightly_longer_or_shorter_path_is_refused() {
    let dir = Dir::short();
    let bound: Vec<_> = (105..=108)
        .map(|len| dir.path_of(len))
        .map(|path| (listen_at(&path), path))
        .collect();
    bound.iter().for_each(|(socket, actual)| {
        bound
            .iter()
            .map(|(_, path)| path)
            .filter(|path| *path != actual)
            .for_each(|configured| {
                let (want, got) = mismatch(verify_unix(socket, &unix(configured)));
                assert_eq!(want, format!("Unix socket {}", configured.display()));
                assert_eq!(got, format!("Unix socket {}", actual.display()));
            });
    });
}

/// Each abstract name is the configured path, up to the longest name there is, or that path and a NUL.
#[test]
fn an_abstract_unix_listener_named_like_the_configured_path_is_refused() {
    let dir = Dir::short();
    [105, 106, 107].into_iter().for_each(|len| {
        let configured = dir.path_of(len);
        let _file = listen_at(&configured);
        let name = configured.as_os_str().as_bytes();
        let names = [name.to_vec(), [name, b"\0"].concat()];
        names.iter().filter(|name| name.len() <= 107).for_each(|name| {
            let socket = UnixListener::bind_addr(&UnixAddr::from_abstract_name(name).unwrap()).unwrap();
            let (_, got) = mismatch(verify_unix(&socket, &unix(&configured)));
            assert_eq!(got, "an abstract or unnamed Unix socket");
        });
    });
}

/// Linux lets no unbound Unix socket listen, so `verify` refuses it before it reads the address, which names no path
/// either.
#[test]
fn an_unnamed_unix_socket_is_refused() {
    let dir = Dir::short();
    let configured = dir.path("proxy.sock");
    let _file = listen_at(&configured);
    let socket = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    assert!(rustix::net::listen(&socket, 1).is_err());
    assert_eq!(
        verify_unix(&socket, &unix(&configured)),
        Err(AdoptError::NotListening { listener: listener() })
    );
    let address = AdoptedSocket::Unix(socket.into()).local_address();
    assert_eq!(address.unwrap(), LocalAddress::UnixOther);
}
