// SPDX-License-Identifier: MPL-2.0
//! Request listeners on real sockets, as the unprivileged test user, which is also the service account.
//!
//! Unix sockets live in a fresh `0711` directory under the system temp directory, which the runtime-directory rule
//! accepts. A TLS listener's certificate and key cannot: their rules refuse a shared sticky ancestor such as `/tmp`,
//! and the worktree's own ancestors are group-writable. So the TLS files come from a fake disk that runs the real
//! trusted-path check on each file's mode, with root-owned `0755` directories above it. A rebuild always reads the real
//! disk, so its tests keep their TLS files in a [`TrustedDir`] instead.
//!
//! The request server's tests open their listeners through [`ThreeListeners`] too.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};

use iron_vault_policy::ParsedConfig;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;

use super::*;
use crate::deployment::DeploymentProfile;
use crate::path_metadata::invoking_user;
use crate::trusted_path::{self, ComponentKind, ExpectedOwner, FileId, Mode, PathComponent};

const CERTIFICATE_PATH: &str = "/etc/iron-vault/tls/server.crt";
const KEY_PATH: &str = "/etc/iron-vault/tls/server.key";
const WAIT: Duration = Duration::from_secs(5);

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A fresh runtime directory at `0711`, removed on drop. Its path stays short: a socket path is limited to 108 bytes.
struct RuntimeDir(PathBuf);

impl RuntimeDir {
    fn new() -> Self {
        Self::new_in(&std::env::temp_dir())
    }

    fn new_in(base: &Path) -> Self {
        let n = NEXT.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = base.join(format!("iv-rl-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o711)).unwrap();
        Self(dir)
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn paths(&self, profile: DeploymentProfile) -> ServicePaths {
        ServicePaths {
            profile,
            owner: me(),
            config: self.0.join("config.toml"),
            state_dir: self.0.join("state"),
            runtime_dir: Some(self.0.clone()),
        }
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn me() -> ExpectedOwner {
    invoking_user().unwrap()
}

pub(crate) fn name(s: &str) -> ListenerName {
    ListenerName::try_from(s).unwrap()
}

/// A loopback TCP socket on a port the kernel picked, listening from the start: handed to the code under test as an
/// activated socket, its port is never released for another test to take before it is opened.
fn loopback_listener() -> (SocketAddr, AdoptedSocket) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    (listener.local_addr().unwrap(), AdoptedSocket::Tcp(listener))
}

/// A test CA, its leaf certificate for `localhost` and the leaf's key.
pub(crate) struct TestCa {
    certificate: Certificate,
    leaf: Certificate,
    key: KeyPair,
}

impl TestCa {
    pub(crate) fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, "Listener CA");
        let certificate = params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(params, ca_key);
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        Self { certificate, leaf, key }
    }

    /// A client that trusts only this CA.
    pub(crate) fn client(&self) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.der().clone()).unwrap();
        let config = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    }

    /// The fake disk holding the leaf at `0644` and its key at `key_mode`, both the service account's.
    fn disk(&self, key_mode: u32) -> BTreeMap<PathBuf, (Mode, Vec<u8>)> {
        BTreeMap::from([
            (PathBuf::from(CERTIFICATE_PATH), (Mode::new(0o644), self.leaf.pem().into_bytes())),
            (
                PathBuf::from(KEY_PATH),
                (Mode::new(key_mode), self.key.serialize_pem().into_bytes()),
            ),
        ])
    }
}

/// Reads `path` from `disk` after checking it against `file`'s trusted-path rule, as `admin_file::read` does.
fn read_from(
    disk: &BTreeMap<PathBuf, (Mode, Vec<u8>)>,
    profile: DeploymentProfile,
) -> impl Fn(AdminFile, &Path) -> Result<Zeroizing<Vec<u8>>, AdminFileError> + '_ {
    move |file, path| {
        let (mode, bytes) = disk.get(path).unwrap();
        trusted_path::check(file.rule(), profile, me(), &components(path, *mode))?;
        Ok(Zeroizing::new(bytes.clone()))
    }
}

/// The path's components from `/` down: root-owned `0755` directories, then a regular file the service account owns.
fn components(path: &Path, mode: Mode) -> Vec<PathComponent> {
    let component = |path: &Path, uid, mode, kind| PathComponent {
        path: path.to_path_buf(),
        uid,
        owner_name: None,
        gid: uid,
        group_name: None,
        mode,
        kind,
        id: FileId { dev: 1, ino: 1 },
    };
    let mut ancestors: Vec<_> = path.ancestors().skip(1).collect();
    ancestors.reverse();
    ancestors
        .into_iter()
        .map(|dir| component(dir, 0, Mode::new(0o755), ComponentKind::Directory))
        .chain([component(path, me().uid, mode, ComponentKind::RegularFile)])
        .collect()
}

/// Three listeners, in name order: a Unix socket, plain loopback TCP and TLS on loopback.
///
/// The two TCP listeners are bound here and passed to [`open`](Self::open) as activated sockets, as systemd would pass
/// them. Binding a probed port instead would race any other test that takes the port between the probe and the bind.
pub(crate) struct ThreeListeners {
    dir: RuntimeDir,
    pub(crate) tcp: SocketAddr,
    pub(crate) tls: SocketAddr,
    config: BTreeMap<ListenerName, ListenerConfig>,
    /// The bound TCP sockets, until `open` takes them.
    sockets: BTreeMap<ListenerName, AdoptedSocket>,
}

impl ThreeListeners {
    pub(crate) fn new() -> Self {
        let dir = RuntimeDir::new();
        let ((tcp, tcp_socket), (tls, tls_socket)) = (loopback_listener(), loopback_listener());
        let toml = format!(
            "schema_version = 1\n\
             [listeners.a-unix]\nunix_socket = \"{}\"\n\
             [listeners.b-tcp]\naddress = \"{tcp}\"\n\
             [listeners.c-tls]\naddress = \"{tls}\"\ntls_certificate = \"{CERTIFICATE_PATH}\"\ntls_key = \"{KEY_PATH}\"\n",
            dir.socket("proxy.sock").display()
        );
        let config = ParsedConfig::from_toml(toml.as_bytes()).unwrap().listeners().clone();
        let sockets = BTreeMap::from([(name("b-tcp"), tcp_socket), (name("c-tls"), tls_socket)]);
        Self {
            dir,
            tcp,
            tls,
            config,
            sockets,
        }
    }

    /// Opens the listeners, handing over the TCP sockets; a second call would find none and bind the ports itself.
    pub(crate) fn open(&mut self, ca: &TestCa, key_mode: u32) -> Result<RequestListeners, OpenError> {
        let profile = DeploymentProfile::Development;
        let disk = ca.disk(key_mode);
        let sockets = std::mem::take(&mut self.sockets);
        RequestListeners::open_with(&self.config, &self.dir.paths(profile), sockets.into(), read_from(&disk, profile))
    }

    pub(crate) fn unix_path(&self) -> PathBuf {
        self.dir.socket("proxy.sock")
    }
}

async fn accept(listeners: &RequestListeners) -> IncomingConnection {
    tokio::time::timeout(WAIT, listeners.accept())
        .await
        .expect("a connection is accepted")
}

/// Sends `ping` from the client and checks it arrives on the established stream, then echoes `pong` back.
async fn exchange(server: &mut RequestStream, client: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    client.write_all(b"ping").await.unwrap();
    let mut received = [0; 4];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"ping");
    server.write_all(b"pong").await.unwrap();
    server.flush().await.unwrap();
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"pong");
}

#[tokio::test]
async fn each_connection_is_tagged_with_its_listener_and_only_unix_ones_with_a_peer() {
    let mut setup = ThreeListeners::new();
    let ca = TestCa::new();
    let listeners = setup.open(&ca, 0o600).unwrap();

    let mut unix_client = UnixStream::connect(setup.unix_path()).await.unwrap();
    let unix = accept(&listeners).await;
    assert_eq!(unix.listener(), &name("a-unix"));
    assert_eq!(unix.peer().map(|peer| peer.uid()), Some(rustix::process::getuid().as_raw()));
    assert_eq!(unix.peer().and_then(|peer| peer.pid()), Some(std::process::id()));
    exchange(&mut unix.establish().await.unwrap(), &mut unix_client).await;

    let mut tcp_client = TcpStream::connect(setup.tcp).await.unwrap();
    let tcp = accept(&listeners).await;
    assert_eq!(tcp.listener(), &name("b-tcp"));
    assert_eq!(tcp.peer(), None);
    exchange(&mut tcp.establish().await.unwrap(), &mut tcp_client).await;

    let raw = TcpStream::connect(setup.tls).await.unwrap();
    let handshake = tokio::spawn(async move { ca.client().connect(ServerName::try_from("localhost").unwrap(), raw).await });
    let tls = accept(&listeners).await;
    assert_eq!(tls.listener(), &name("c-tls"));
    assert_eq!(tls.peer(), None);
    let mut server = tls.establish().await.unwrap();
    assert!(matches!(server, RequestStream::Tls(_)), "{server:?}");
    let mut tls_client = handshake.await.unwrap().unwrap();
    exchange(&mut server, &mut tls_client).await;
}

#[tokio::test]
async fn a_stalled_tls_client_does_not_hold_up_a_unix_connection() {
    let mut setup = ThreeListeners::new();
    let listeners = setup.open(&TestCa::new(), 0o600).unwrap();

    let _stalled = TcpStream::connect(setup.tls).await.unwrap();
    let tls = accept(&listeners).await;
    assert_eq!(tls.listener(), &name("c-tls"));
    let handshake = tokio::spawn(tls.establish());

    let _client = UnixStream::connect(setup.unix_path()).await.unwrap();
    let unix = accept(&listeners).await;
    assert_eq!(unix.listener(), &name("a-unix"));
    let established = tokio::time::timeout(WAIT, unix.establish()).await.unwrap().unwrap();
    assert!(matches!(established, RequestStream::Unix(_)), "{established:?}");
    assert!(!handshake.is_finished(), "the stalled client's handshake finished");
    handshake.abort();
}

#[tokio::test]
async fn when_the_third_listener_fails_the_ones_already_open_are_closed() {
    let mut setup = ThreeListeners::new();
    // Waiting in the TCP listener's backlog, this connection is reset when the listener closes: proof it closed that
    // holds even if another test takes the port straight afterwards.
    let mut waiting = std::net::TcpStream::connect(setup.tcp).unwrap();
    waiting.set_read_timeout(Some(WAIT)).unwrap();
    let refused = setup.open(&TestCa::new(), 0o644).unwrap_err();
    let OpenError::Tls(ListenerTlsError::Unreadable { listener, .. }) = &refused else {
        panic!("expected an unreadable key, got {refused:?}");
    };
    assert_eq!(listener, &name("c-tls"));
    assert!(refused.to_string().contains("c-tls"), "{refused}");
    assert!(
        fs::symlink_metadata(setup.unix_path()).is_err(),
        "the Unix socket file was left behind"
    );
    let read = std::io::Read::read(&mut waiting, &mut [0; 1]);
    assert!(
        matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
        "the TCP listener is still open: {read:?}"
    );
}

#[tokio::test]
async fn dropping_the_listeners_removes_the_socket_files_they_bound() {
    let mut setup = ThreeListeners::new();
    let listeners = setup.open(&TestCa::new(), 0o600).unwrap();
    assert!(fs::symlink_metadata(setup.unix_path()).is_ok());
    drop(listeners);
    assert!(
        fs::symlink_metadata(setup.unix_path()).is_err(),
        "the Unix socket file was left behind"
    );
}

/// A Unix and a TCP listener as systemd would pass them, in a protected install.
struct Activated {
    dir: RuntimeDir,
    tcp: SocketAddr,
    config: BTreeMap<ListenerName, ListenerConfig>,
    sockets: BTreeMap<ListenerName, AdoptedSocket>,
}

impl Activated {
    fn new() -> Self {
        let dir = RuntimeDir::new();
        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = tcp_listener.local_addr().unwrap();
        let unix_listener = std::os::unix::net::UnixListener::bind(dir.socket("activated.sock")).unwrap();
        let toml = format!(
            "schema_version = 1\n[listeners.local]\nunix_socket = \"{}\"\n[listeners.loopback]\naddress = \"{tcp}\"\n",
            dir.socket("activated.sock").display()
        );
        let config = ParsedConfig::from_toml(toml.as_bytes()).unwrap().listeners().clone();
        let sockets = BTreeMap::from([
            (name("local"), AdoptedSocket::Unix(unix_listener)),
            (name("loopback"), AdoptedSocket::Tcp(tcp_listener)),
        ]);
        Self { dir, tcp, config, sockets }
    }
}

#[tokio::test]
async fn activated_sockets_are_served_and_their_files_left_for_systemd() {
    let Activated { dir, tcp, config, sockets } = Activated::new();
    let listeners = RequestListeners::open(&config, &dir.paths(DeploymentProfile::Protected), sockets.into()).unwrap();

    let _unix_client = UnixStream::connect(dir.socket("activated.sock")).await.unwrap();
    let unix = accept(&listeners).await;
    assert_eq!(unix.listener(), &name("local"));
    assert!(unix.peer().is_some());
    let _tcp_client = TcpStream::connect(tcp).await.unwrap();
    assert_eq!(accept(&listeners).await.listener(), &name("loopback"));

    drop(listeners);
    assert!(
        fs::symlink_metadata(dir.socket("activated.sock")).is_ok(),
        "systemd's socket file was removed"
    );
}

#[tokio::test]
async fn a_protected_install_refuses_to_bind_tcp_itself_and_closes_what_it_opened() {
    let Activated { dir, config, .. } = Activated::new();
    fs::remove_file(dir.socket("activated.sock")).unwrap();
    let refused = RequestListeners::open(&config, &dir.paths(DeploymentProfile::Protected), PassedSockets::default()).unwrap_err();
    assert_eq!(
        refused,
        OpenError::NotActivated(NotActivated {
            listener: name("loopback")
        })
    );
    assert!(
        fs::symlink_metadata(dir.socket("activated.sock")).is_err(),
        "the Unix socket file was left behind"
    );
}

#[test]
fn opening_outside_the_runtime_is_an_error() {
    let dir = RuntimeDir::new();
    let refused = RequestListeners::open(
        &BTreeMap::new(),
        &dir.paths(DeploymentProfile::Development),
        PassedSockets::default(),
    );
    assert_eq!(refused.unwrap_err(), OpenError::NoRuntime);
}

/// Unix listeners `(name, socket file, token_header line)` in `dir`.
fn unix_listeners(dir: &RuntimeDir, listeners: &[(&str, &str, &str)]) -> BTreeMap<ListenerName, ListenerConfig> {
    let tables: String = listeners
        .iter()
        .map(|(listener, file, extra)| {
            format!(
                "[listeners.{listener}]\nunix_socket = \"{}\"\n{extra}\n",
                dir.socket(file).display()
            )
        })
        .collect();
    let toml = format!("schema_version = 1\n{tables}");
    ParsedConfig::from_toml(toml.as_bytes()).unwrap().listeners().clone()
}

fn inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).unwrap().ino()
}

#[tokio::test]
async fn open_each_refuses_plain_http_off_loopback_and_opens_the_rest() {
    let dir = RuntimeDir::new();
    let mut config = unix_listeners(&dir, &[("good", "good.sock", "")]);
    let public = ParsedConfig::from_toml(b"schema_version = 1\n[listeners.public]\naddress = \"0.0.0.0:7878\"\n").unwrap();
    config.extend(public.listeners().clone());
    let (listeners, failures) =
        RequestListeners::open_each(&config, &dir.paths(DeploymentProfile::Development), &mut PassedSockets::default());
    assert_eq!(listeners.names().cloned().collect::<Vec<_>>(), [name("good")]);
    assert!(
        matches!(failures.as_slice(), [OpenError::PlainOffLoopback { listener, address }]
            if *listener == name("public") && address.to_string() == "0.0.0.0:7878"),
        "{failures:?}"
    );
}

#[tokio::test]
async fn open_each_leaves_out_only_the_listener_that_fails() {
    let dir = RuntimeDir::new();
    let config = unix_listeners(&dir, &[("good", "good.sock", ""), ("bad", "missing/bad.sock", "")]);
    let (listeners, failures) =
        RequestListeners::open_each(&config, &dir.paths(DeploymentProfile::Development), &mut PassedSockets::default());
    assert_eq!(listeners.names().cloned().collect::<Vec<_>>(), [name("good")]);
    assert!(
        matches!(failures.as_slice(), [OpenError::Unix { listener, .. }] if *listener == name("bad")),
        "{failures:?}"
    );
}

#[tokio::test]
async fn a_rebuild_keeps_identical_listeners_and_reopens_changed_ones_after_closing_the_rest() {
    let dir = RuntimeDir::new();
    let paths = dir.paths(DeploymentProfile::Development);
    let before = unix_listeners(
        &dir,
        &[
            ("kept", "kept.sock", ""),
            ("changed", "changed.sock", ""),
            ("gone", "gone.sock", ""),
        ],
    );
    let (listeners, failures) = RequestListeners::open_each(&before, &paths, &mut PassedSockets::default());
    assert!(failures.is_empty(), "{failures:?}");
    let kept_inode = inode(&dir.socket("kept.sock"));
    let after = unix_listeners(
        &dir,
        &[
            ("kept", "kept.sock", ""),
            ("changed", "changed.sock", "token_header = \"X-Iron-Vault-Token\""),
            ("added", "added.sock", ""),
        ],
    );

    let Rebuilt {
        listeners: rebuilt,
        unchanged,
        failures,
    } = listeners.rebuild(&after, &paths, &mut PassedSockets::default());

    assert!(failures.is_empty(), "{failures:?}");
    let names: Vec<_> = rebuilt.names().cloned().collect();
    assert_eq!(names, [name("added"), name("changed"), name("kept")]);
    assert_eq!(unchanged, BTreeSet::from([name("kept")]));
    assert_eq!(inode(&dir.socket("kept.sock")), kept_inode, "the identical listener was rebound");
    assert!(
        fs::symlink_metadata(dir.socket("gone.sock")).is_err(),
        "the unnamed listener's socket file remains"
    );
    UnixStream::connect(dir.socket("changed.sock")).await.unwrap();
    UnixStream::connect(dir.socket("added.sock")).await.unwrap();
}

#[tokio::test]
async fn busy_unix_listeners_take_turns() {
    let dir = RuntimeDir::new();
    let config = unix_listeners(&dir, &[("a", "a.sock", ""), ("b", "b.sock", "")]);
    let paths = dir.paths(DeploymentProfile::Development);
    let listeners = RequestListeners::open(&config, &paths, PassedSockets::default()).unwrap();
    let connect = |file: &str| std::os::unix::net::UnixStream::connect(dir.socket(file)).unwrap();
    let _waiting: Vec<_> = (0..3).flat_map(|_| [connect("a.sock"), connect("b.sock")]).collect();
    // Let the reactor see that both listeners are ready.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut accepted = Vec::new();
    for _ in 0..6 {
        accepted.push(accept(&listeners).await.listener().clone());
    }
    assert!(accepted.windows(2).all(|pair| pair[0] != pair[1]), "{accepted:?}");
}

#[tokio::test]
async fn a_kept_unix_listener_accepts_the_connections_waiting_before_a_rebuild_and_later_ones() {
    let dir = RuntimeDir::new();
    let config = unix_listeners(&dir, &[("local", "local.sock", "")]);
    let paths = dir.paths(DeploymentProfile::Development);
    let mut passed = PassedSockets::default();
    let listeners = RequestListeners::open(&config, &paths, PassedSockets::default()).unwrap();
    let connect = || UnixStream::connect(dir.socket("local.sock"));
    let mut waiting = [connect().await.unwrap(), connect().await.unwrap()];

    let rebuilt = listeners.rebuild(&config, &paths, &mut passed);
    assert!(rebuilt.failures.is_empty(), "{:?}", rebuilt.failures);
    for client in &mut waiting {
        exchange(&mut accept(&rebuilt.listeners).await.establish().await.unwrap(), client).await;
    }
    let mut later = connect().await.unwrap();
    exchange(&mut accept(&rebuilt.listeners).await.establish().await.unwrap(), &mut later).await;
}

#[tokio::test]
async fn a_rebuild_adopts_a_passed_socket_the_earlier_set_did_not_name() {
    let Activated { dir, tcp, config, sockets } = Activated::new();
    let paths = dir.paths(DeploymentProfile::Protected);
    let mut passed = PassedSockets::from(sockets);
    let (listeners, failures) = RequestListeners::open_each(&BTreeMap::new(), &paths, &mut passed);
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(passed.names().count(), 2, "a socket no listener named was not held");

    let Rebuilt { listeners, failures, .. } = listeners.rebuild(&config, &paths, &mut passed);

    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(listeners.names().cloned().collect::<Vec<_>>(), [name("local"), name("loopback")]);
    assert_eq!(passed.names().count(), 0);
    let _client = TcpStream::connect(tcp).await.unwrap();
    assert_eq!(accept(&listeners).await.listener(), &name("loopback"));
}

#[tokio::test]
async fn a_passed_socket_that_fails_its_checks_is_held_for_a_later_rebuild() {
    let Activated { dir, tcp, config, sockets } = Activated::new();
    let paths = dir.paths(DeploymentProfile::Protected);
    let mut passed = PassedSockets::from(sockets);
    let elsewhere = format!(
        "schema_version = 1\n[listeners.loopback]\naddress = \"127.0.0.1:{}\"\n",
        tcp.port().wrapping_add(1)
    );
    let wrong = ParsedConfig::from_toml(elsewhere.as_bytes()).unwrap().listeners().clone();

    let (listeners, failures) = RequestListeners::open_each(&wrong, &paths, &mut passed);

    assert!(
        matches!(failures.as_slice(), [OpenError::Adopt(AdoptError::AddressMismatch { .. })]),
        "{failures:?}"
    );
    let Rebuilt { listeners, failures, .. } = listeners.rebuild(&config, &paths, &mut passed);
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(listeners.names().cloned().collect::<Vec<_>>(), [name("local"), name("loopback")]);
}

/// Opens a listener whose path is spelled in exactly `len` bytes by repeating a `/`, and checks that it stays open on
/// the socket it was bound to when the config is unchanged and then when only the spelling is shortened.
async fn assert_rebuilds_keep_a_path_of(len: usize) {
    // Not `$TMPDIR`, which can be too long to leave room for the path.
    let dir = RuntimeDir::new_in(Path::new("/tmp"));
    let paths = dir.paths(DeploymentProfile::Development);
    let slashes = len - dir.0.as_os_str().len() - "a.sock".len();
    let long = format!("{}{}a.sock", dir.0.display(), "/".repeat(slashes));
    assert_eq!(long.len(), len);
    let config = |path: &str| {
        let toml = format!("schema_version = 1\n[listeners.local]\nunix_socket = \"{path}\"\n");
        ParsedConfig::from_toml(toml.as_bytes()).unwrap().listeners().clone()
    };
    let (mut listeners, failures) = RequestListeners::open_each(&config(&long), &paths, &mut PassedSockets::default());
    assert_eq!(failures, []);
    let short = dir.socket("a.sock");
    let opened = inode(&short);

    for spelling in [long.as_str(), short.to_str().unwrap()] {
        let rebuilt = listeners.rebuild(&config(spelling), &paths, &mut PassedSockets::default());
        assert_eq!(rebuilt.failures, [], "{spelling}");
        assert_eq!(rebuilt.unchanged, BTreeSet::from([name("local")]), "{spelling}");
        listeners = rebuilt.listeners;
        assert_eq!(inode(&short), opened, "the listener was rebound for {spelling}");
        let open = entries(&listeners);
        let [
            OpenListenerEntry {
                endpoint: BoundEndpoint::UnixSocket(Some(bound)),
                ..
            },
        ] = open.as_slice()
        else {
            panic!("{open:?}")
        };
        assert_eq!(bound.to_string(), long, "the bound spelling is not reported exactly");
        // The standard library refuses to connect to a path of 108 bytes, so this connects by the short spelling.
        let _client = UnixStream::connect(&short).await.unwrap();
        assert_eq!(accept(&listeners).await.listener(), &name("local"));
    }
}

#[tokio::test]
async fn rebuilds_keep_a_listener_with_a_106_byte_path() {
    assert_rebuilds_keep_a_path_of(106).await;
}

#[tokio::test]
async fn rebuilds_keep_a_listener_with_a_107_byte_path() {
    assert_rebuilds_keep_a_path_of(107).await;
}

#[tokio::test]
async fn rebuilds_keep_a_listener_with_a_108_byte_path() {
    assert_rebuilds_keep_a_path_of(108).await;
}

/// A directory for real TLS files, removed on drop, in the first base whose ancestors the trusted-path rules accept for a
/// protected install: the test binary's own directory, else `$XDG_RUNTIME_DIR`.
struct TrustedDir(PathBuf);

impl TrustedDir {
    fn new() -> Self {
        let bases = [
            std::env::current_exe().unwrap().parent().map(Path::to_path_buf),
            std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        ];
        bases
            .into_iter()
            .flatten()
            .map(|base| Self::create(&base))
            .find(Self::is_trusted)
            .expect("no base directory whose ancestors the trusted-path rules accept for listener TLS files")
    }

    fn create(base: &Path) -> Self {
        let n = NEXT.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = base.join(format!("iv-rl-tls-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    fn is_trusted(&self) -> bool {
        self.write("probe.crt", "", 0o644);
        admin_file::read(
            AdminFile::Certificate,
            DeploymentProfile::Protected,
            me(),
            &self.0.join("probe.crt"),
        )
        .is_ok()
    }

    fn write(&self, file: &str, contents: &str, mode: u32) {
        fs::write(self.0.join(file), contents).unwrap();
        fs::set_permissions(self.0.join(file), fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Writes `ca`'s leaf and its key as `<stem>.crt` and `<stem>.key`, and returns the config lines naming them.
    fn install(&self, stem: &str, ca: &TestCa) -> String {
        self.write(&format!("{stem}.crt"), &ca.leaf.pem(), 0o644);
        self.write(&format!("{stem}.key"), &ca.key.serialize_pem(), 0o600);
        self.lines(stem)
    }

    /// The config lines that name `<stem>.crt` and `<stem>.key`.
    fn lines(&self, stem: &str) -> String {
        let base = self.0.join(stem);
        format!("tls_certificate = \"{0}.crt\"\ntls_key = \"{0}.key\"", base.display())
    }
}

impl Drop for TrustedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// TCP listeners `(name, address, other lines)`.
fn tcp_listeners(listeners: &[(&str, SocketAddr, &str)]) -> BTreeMap<ListenerName, ListenerConfig> {
    let tables: String = listeners
        .iter()
        .map(|(listener, address, extra)| format!("[listeners.{listener}]\naddress = \"{address}\"\n{extra}\n"))
        .collect();
    let toml = format!("schema_version = 1\n{tables}");
    ParsedConfig::from_toml(toml.as_bytes()).unwrap().listeners().clone()
}

/// The kernel's identity of the socket `listener` is open on, which no other socket has while it is open.
fn socket_inode(listeners: &RequestListeners, listener: &str) -> u64 {
    let open = listeners.open.iter().find(|open| open.name == name(listener)).unwrap();
    rustix::fs::fstat(open.socket.as_fd()).unwrap().st_ino
}

/// The TCP listener `wide` of a protected install, open on a socket systemd passed.
struct AdoptedWide {
    dir: RuntimeDir,
    address: SocketAddr,
    inode: u64,
    listeners: RequestListeners,
    /// What systemd passed and no listener took: nothing, since it passed one socket.
    passed: PassedSockets,
}

impl AdoptedWide {
    /// `wide` on loopback with the config lines `extra`.
    fn open(extra: &str) -> Self {
        Self::open_on("127.0.0.1:0", extra)
    }

    /// `wide` on a port of `host_port` the kernel picks, with the config lines `extra`.
    fn open_on(host_port: &str, extra: &str) -> Self {
        let socket = std::net::TcpListener::bind(host_port).unwrap();
        let address = socket.local_addr().unwrap();
        let dir = RuntimeDir::new();
        let mut passed = PassedSockets::from(BTreeMap::from([(name("wide"), AdoptedSocket::Tcp(socket))]));
        let config = tcp_listeners(&[("wide", address, extra)]);
        let (listeners, failures) = RequestListeners::open_each(&config, &dir.paths(DeploymentProfile::Protected), &mut passed);
        assert_eq!(failures, []);
        let inode = socket_inode(&listeners, "wide");
        Self {
            dir,
            address,
            inode,
            listeners,
            passed,
        }
    }

    /// Rebuilds against `config`, and returns the listeners it left unchanged and its failures.
    fn rebuild(&mut self, config: &BTreeMap<ListenerName, ListenerConfig>) -> (BTreeSet<ListenerName>, Vec<OpenError>) {
        let paths = self.dir.paths(DeploymentProfile::Protected);
        let current = std::mem::replace(&mut self.listeners, RequestListeners::empty());
        let rebuilt = current.rebuild(config, &paths, &mut self.passed);
        assert_eq!(self.passed.names().count(), 0, "a socket went back to the passed sockets");
        self.listeners = rebuilt.listeners;
        (rebuilt.unchanged, rebuilt.failures)
    }

    /// Rebuilds for `wide` at its own address with the lines `extra`, and checks that it stayed open on the same socket
    /// with exactly that configuration, and is not among the listeners whose connections may stay open.
    fn change_to(&mut self, extra: &str) {
        let config = tcp_listeners(&[("wide", self.address, extra)]);
        let (unchanged, failures) = self.rebuild(&config);
        assert_eq!(failures, []);
        assert_eq!(self.listeners.names().cloned().collect::<Vec<_>>(), [name("wide")]);
        assert_eq!(socket_inode(&self.listeners, "wide"), self.inode, "the adopted socket was replaced");
        assert_eq!(self.listeners.open[0].config, config[&name("wide")]);
        assert_eq!(unchanged, BTreeSet::new(), "old connections would outlive the old settings");
    }

    /// Rebuilds against `config`, checks that `wide`'s socket was closed, and returns the failures.
    fn closed_by(mut self, config: &BTreeMap<ListenerName, ListenerConfig>) -> Vec<OpenError> {
        let waiting = Waiting::on(self.address);
        let (unchanged, failures) = self.rebuild(config);
        assert_eq!(self.listeners.names().count(), 0, "{:?}", self.listeners);
        assert_eq!(unchanged, BTreeSet::new());
        waiting.assert_reset();
        failures
    }
}

/// Where a client reaches a listener on `address` over loopback.
fn over_loopback(address: SocketAddr) -> SocketAddr {
    if address.ip().is_unspecified() {
        SocketAddr::from(([127, 0, 0, 1], address.port()))
    } else {
        address
    }
}

async fn connect(address: SocketAddr) -> TcpStream {
    tokio::time::timeout(WAIT, TcpStream::connect(over_loopback(address)))
        .await
        .expect("a connection opens")
        .unwrap()
}

/// Accepts the next connection, checks it arrived on plain TCP, and exchanges bytes with `client` on it.
async fn serve_plain(listeners: &RequestListeners, client: &mut TcpStream) {
    let connection = accept(listeners).await;
    assert_eq!(connection.listener(), &name("wide"));
    let mut server = tokio::time::timeout(WAIT, connection.establish()).await.unwrap().unwrap();
    assert!(matches!(server, RequestStream::Tcp(_)), "{server:?}");
    tokio::time::timeout(WAIT, exchange(&mut server, client)).await.unwrap();
}

/// A connection waiting in a TCP listener's backlog. It is reset when the listener closes: proof it closed that holds
/// even if another test takes the port straight afterwards.
struct Waiting(std::net::TcpStream);

impl Waiting {
    fn on(address: SocketAddr) -> Self {
        let stream = std::net::TcpStream::connect_timeout(&over_loopback(address), WAIT).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        Self(stream)
    }

    fn assert_reset(mut self) {
        let read = std::io::Read::read(&mut self.0, &mut [0; 1]);
        assert!(
            matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "the TCP listener is still open: {read:?}"
        );
    }
}

/// Runs a TLS handshake over loopback as a client that trusts only `ca`. Returns the certificate the listener served, or
/// the client's error.
async fn served_certificate(listeners: &RequestListeners, address: SocketAddr, ca: &TestCa) -> io::Result<Vec<u8>> {
    let raw = connect(address).await;
    let client = ca.client();
    let handshake = tokio::spawn(async move { client.connect(ServerName::try_from("localhost").unwrap(), raw).await });
    let connection = accept(listeners).await;
    let _server = tokio::time::timeout(WAIT, connection.establish()).await.unwrap();
    let stream = tokio::time::timeout(WAIT, handshake).await.unwrap().unwrap()?;
    Ok(stream.get_ref().1.peer_certificates().unwrap()[0].to_vec())
}

/// Checks that a new handshake on `listeners` gets `new`'s certificate and that a client trusting only `old` refuses it.
async fn assert_serves_only(listeners: &RequestListeners, address: SocketAddr, new: &TestCa, old: &TestCa) {
    let served = served_certificate(listeners, address, new).await.unwrap();
    assert_eq!(served, new.leaf.der().to_vec());
    let refused = served_certificate(listeners, address, old).await.unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidData, "{refused}");
}

#[tokio::test]
async fn a_token_header_change_keeps_an_adopted_tcp_socket_and_its_waiting_connections() {
    let mut wide = AdoptedWide::open("");
    let mut waiting = connect(wide.address).await;

    wide.change_to("token_header = \"X-Iron-Vault-Token\"");

    serve_plain(&wide.listeners, &mut waiting).await;
}

#[tokio::test]
async fn a_tls_path_change_keeps_an_adopted_tcp_socket_and_serves_only_the_new_certificate() {
    let (files, old, new) = (TrustedDir::new(), TestCa::new(), TestCa::new());
    let mut wide = AdoptedWide::open(&files.install("old", &old));
    assert_serves_only(&wide.listeners, wide.address, &old, &new).await;

    wide.change_to(&files.install("new", &new));

    assert_serves_only(&wide.listeners, wide.address, &new, &old).await;
}

#[tokio::test]
async fn an_adopted_tcp_socket_off_loopback_is_kept_when_its_tls_paths_change() {
    let (files, old, new) = (TrustedDir::new(), TestCa::new(), TestCa::new());
    let mut wide = AdoptedWide::open_on("0.0.0.0:0", &files.install("old", &old));

    wide.change_to(&files.install("new", &new));

    assert_serves_only(&wide.listeners, wide.address, &new, &old).await;
}

#[tokio::test]
async fn new_tls_files_that_do_not_load_close_an_adopted_listener_instead_of_serving_the_old_certificate() {
    let (files, old, new) = (TrustedDir::new(), TestCa::new(), TestCa::new());
    let wide = AdoptedWide::open(&files.install("old", &old));
    files.write("new.crt", &new.leaf.pem(), 0o644);
    files.write("new.key", &old.key.serialize_pem(), 0o600);
    let config = tcp_listeners(&[("wide", wide.address, &files.lines("new"))]);

    let failures = wide.closed_by(&config);

    assert!(
        matches!(failures.as_slice(), [OpenError::Tls(ListenerTlsError::KeyMismatch { listener, certificate, .. })]
            if *listener == name("wide") && *certificate == files.0.join("new.crt")),
        "{failures:?}"
    );
}

#[tokio::test]
async fn new_tls_files_that_break_the_trusted_path_rules_close_an_adopted_listener() {
    let (files, old, new) = (TrustedDir::new(), TestCa::new(), TestCa::new());
    let wide = AdoptedWide::open(&files.install("old", &old));
    let lines = files.install("new", &new);
    files.write("new.key", &new.key.serialize_pem(), 0o644);
    let config = tcp_listeners(&[("wide", wide.address, &lines)]);

    let failures = wide.closed_by(&config);

    assert!(
        matches!(failures.as_slice(), [OpenError::Tls(ListenerTlsError::Unreadable { listener, source: AdminFileError::Unsafe(unsafe_path) })]
            if *listener == name("wide") && unsafe_path.path == files.0.join("new.key")),
        "{failures:?}"
    );
}

/// Three changes in a row: the listener is still treated as adopted after each rebuild.
#[tokio::test]
async fn an_adopted_tcp_socket_on_loopback_is_kept_while_tls_goes_on_and_off_again() {
    let (files, ca, other) = (TrustedDir::new(), TestCa::new(), TestCa::new());
    let mut wide = AdoptedWide::open("");
    serve_plain(&wide.listeners, &mut connect(wide.address).await).await;

    wide.change_to(&files.install("server", &ca));
    assert_serves_only(&wide.listeners, wide.address, &ca, &other).await;

    wide.change_to("token_header = \"X-Iron-Vault-Token\"");
    serve_plain(&wide.listeners, &mut connect(wide.address).await).await;

    wide.change_to("");
    serve_plain(&wide.listeners, &mut connect(wide.address).await).await;
}

#[tokio::test]
async fn turning_tls_off_for_an_adopted_listener_off_loopback_closes_it() {
    let (files, ca) = (TrustedDir::new(), TestCa::new());
    let wide = AdoptedWide::open_on("0.0.0.0:0", &files.install("server", &ca));
    let address = wide.address;

    let failures = wide.closed_by(&tcp_listeners(&[("wide", address, "")]));

    assert_eq!(
        failures,
        [OpenError::PlainOffLoopback {
            listener: name("wide"),
            address
        }]
    );
}

#[tokio::test]
async fn turning_tls_on_off_loopback_adopts_the_socket_the_plain_listener_never_took() {
    let (files, ca, other, dir) = (TrustedDir::new(), TestCa::new(), TestCa::new(), RuntimeDir::new());
    let paths = dir.paths(DeploymentProfile::Protected);
    let socket = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let address = socket.local_addr().unwrap();
    let mut passed = PassedSockets::from(BTreeMap::from([(name("wide"), AdoptedSocket::Tcp(socket))]));
    let plain = tcp_listeners(&[("wide", address, "")]);
    let (listeners, failures) = RequestListeners::open_each(&plain, &paths, &mut passed);
    assert!(matches!(failures.as_slice(), [OpenError::PlainOffLoopback { .. }]), "{failures:?}");

    let with_tls = tcp_listeners(&[("wide", address, &files.install("server", &ca))]);
    let Rebuilt { listeners, failures, .. } = listeners.rebuild(&with_tls, &paths, &mut passed);

    assert_eq!(failures, []);
    assert_serves_only(&listeners, address, &ca, &other).await;
}

#[tokio::test]
async fn an_unchanged_listener_serves_the_new_contents_of_its_tls_files_and_keeps_its_connections() {
    let (files, old, new) = (TrustedDir::new(), TestCa::new(), TestCa::new());
    let lines = files.install("server", &old);
    let mut wide = AdoptedWide::open(&lines);
    let (address, inode) = (wide.address, wide.inode);
    files.install("server", &new);

    let (unchanged, failures) = wide.rebuild(&tcp_listeners(&[("wide", address, &lines)]));

    assert_eq!(failures, []);
    assert_eq!(unchanged, BTreeSet::from([name("wide")]));
    assert_eq!(socket_inode(&wide.listeners, "wide"), inode);
    assert_serves_only(&wide.listeners, address, &new, &old).await;
}

#[tokio::test]
async fn an_adopted_tcp_socket_is_closed_when_its_listener_is_removed_renamed_or_moved() {
    let missing = |listener: &str| vec![OpenError::NotActivated(NotActivated { listener: name(listener) })];

    let wide = AdoptedWide::open("");
    assert_eq!(wide.closed_by(&BTreeMap::new()), []);

    let wide = AdoptedWide::open("");
    let renamed = tcp_listeners(&[("renamed", wide.address, "")]);
    assert_eq!(wide.closed_by(&renamed), missing("renamed"));

    let wide = AdoptedWide::open("");
    let (elsewhere, _held) = loopback_listener();
    let moved = tcp_listeners(&[("wide", elsewhere, "")]);
    assert_eq!(wide.closed_by(&moved), missing("wide"));
}

#[tokio::test]
async fn adopted_listeners_that_swap_addresses_are_both_closed() {
    let dir = RuntimeDir::new();
    let paths = dir.paths(DeploymentProfile::Protected);
    let ((first, first_socket), (second, second_socket)) = (loopback_listener(), loopback_listener());
    let mut passed = PassedSockets::from(BTreeMap::from([(name("one"), first_socket), (name("two"), second_socket)]));
    let before = tcp_listeners(&[("one", first, ""), ("two", second, "")]);
    let (listeners, failures) = RequestListeners::open_each(&before, &paths, &mut passed);
    assert_eq!(failures, []);
    let waiting = [first, second].map(Waiting::on);

    let after = tcp_listeners(&[("one", second, ""), ("two", first, "")]);
    let Rebuilt { listeners, failures, .. } = listeners.rebuild(&after, &paths, &mut passed);

    assert_eq!(listeners.names().count(), 0);
    let missing = ["one", "two"].map(|listener| OpenError::NotActivated(NotActivated { listener: name(listener) }));
    assert_eq!(failures, missing);
    waiting.into_iter().for_each(Waiting::assert_reset);
}

#[tokio::test]
async fn one_adopted_socket_never_serves_two_listeners_of_the_same_address() {
    let mut wide = AdoptedWide::open("");
    let (address, inode) = (wide.address, wide.inode);
    let both = tcp_listeners(&[("twin", address, ""), ("wide", address, "")]);

    let (_, failures) = wide.rebuild(&both);

    assert_eq!(wide.listeners.names().cloned().collect::<Vec<_>>(), [name("wide")]);
    assert_eq!(socket_inode(&wide.listeners, "wide"), inode);
    assert_eq!(failures, [OpenError::NotActivated(NotActivated { listener: name("twin") })]);
}

#[tokio::test]
async fn a_token_header_change_replaces_a_tcp_socket_the_service_bound() {
    let dir = RuntimeDir::new();
    let paths = dir.paths(DeploymentProfile::Development);
    // Bound and released for the service to bind, on a loopback address no other test uses, so none can take the port.
    let address = std::net::TcpListener::bind("127.9.4.60:0").unwrap().local_addr().unwrap();
    let before = tcp_listeners(&[("wide", address, "")]);
    let (listeners, failures) = RequestListeners::open_each(&before, &paths, &mut PassedSockets::default());
    assert_eq!(failures, []);
    let waiting = Waiting::on(address);

    let after = tcp_listeners(&[("wide", address, "token_header = \"X-Iron-Vault-Token\"")]);
    let Rebuilt {
        listeners,
        unchanged,
        failures,
    } = listeners.rebuild(&after, &paths, &mut PassedSockets::default());

    assert_eq!(failures, []);
    assert_eq!(listeners.names().cloned().collect::<Vec<_>>(), [name("wide")]);
    assert_eq!(unchanged, BTreeSet::new());
    waiting.assert_reset();
}

#[tokio::test]
async fn a_token_header_change_closes_an_adopted_unix_socket() {
    let Activated { dir, sockets, .. } = Activated::new();
    let paths = dir.paths(DeploymentProfile::Protected);
    let mut passed = PassedSockets::from(sockets);
    let before = unix_listeners(&dir, &[("local", "activated.sock", "")]);
    let (listeners, failures) = RequestListeners::open_each(&before, &paths, &mut passed);
    assert_eq!(failures, []);
    let mut waiting = std::os::unix::net::UnixStream::connect(dir.socket("activated.sock")).unwrap();
    waiting.set_read_timeout(Some(WAIT)).unwrap();

    let after = unix_listeners(&dir, &[("local", "activated.sock", "token_header = \"X-Iron-Vault-Token\"")]);
    let Rebuilt { unchanged, .. } = listeners.rebuild(&after, &paths, &mut passed);

    assert_eq!(unchanged, BTreeSet::new());
    let read = std::io::Read::read(&mut waiting, &mut [0; 1]);
    assert!(
        matches!(&read, Ok(0)) || matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
        "the Unix socket is still open: {read:?}"
    );
}

fn entry(listener: &str, endpoint: BoundEndpoint) -> OpenListenerEntry {
    OpenListenerEntry {
        name: name(listener),
        endpoint,
    }
}

fn tcp_entry(listener: &str, address: SocketAddr, tls: bool) -> OpenListenerEntry {
    let address = Some(address);
    entry(listener, BoundEndpoint::Tcp { address, tls })
}

fn unix_entry(listener: &str, path: &Path) -> OpenListenerEntry {
    let path = ConfigPath::try_from(path.to_str().unwrap()).unwrap();
    entry(listener, BoundEndpoint::UnixSocket(Some(path)))
}

fn entries(listeners: &RequestListeners) -> Vec<OpenListenerEntry> {
    listeners.entries().collect()
}

#[tokio::test]
async fn adopted_listeners_report_the_address_and_path_their_sockets_are_bound_to() {
    let Activated { dir, tcp, sockets, .. } = Activated::new();
    let bound = dir.socket("activated.sock");
    let toml = format!(
        "schema_version = 1\n[listeners.local]\nunix_socket = \"{}//activated.sock\"\n[listeners.loopback]\naddress = \"{tcp}\"\n",
        dir.0.display()
    );
    let config = ParsedConfig::from_toml(toml.as_bytes()).unwrap().listeners().clone();

    let listeners = RequestListeners::open(&config, &dir.paths(DeploymentProfile::Protected), sockets.into()).unwrap();

    let open = entries(&listeners);
    assert_eq!(open, [unix_entry("local", &bound), tcp_entry("loopback", tcp, false)]);
    // Paths spelled with `/` and `//` compare equal, so this compares the text.
    let BoundEndpoint::UnixSocket(Some(path)) = &open[0].endpoint else {
        panic!("{open:?}")
    };
    assert_eq!(path.to_string(), bound.to_str().unwrap());
}

#[tokio::test]
async fn adopted_ipv4_and_ipv6_wildcard_listeners_report_the_address_as_bound() {
    let (files, ca) = (TrustedDir::new(), TestCa::new());
    let lines = files.install("server", &ca);
    // Not `[::1]`, which a host with IPv6 disabled cannot bind.
    ["0.0.0.0:0", "[::]:0"].into_iter().for_each(|host_port| {
        let wildcard = AdoptedWide::open_on(host_port, &lines);
        assert!(wildcard.address.ip().is_unspecified() && wildcard.address.port() != 0);
        assert_eq!(entries(&wildcard.listeners), [tcp_entry("wide", wildcard.address, true)]);
    });
}

#[tokio::test]
async fn a_kept_listener_reports_the_tls_it_now_serves_with() {
    let (files, ca) = (TrustedDir::new(), TestCa::new());
    let mut wide = AdoptedWide::open("");
    assert_eq!(entries(&wide.listeners), [tcp_entry("wide", wide.address, false)]);

    wide.change_to(&files.install("server", &ca));
    assert_eq!(entries(&wide.listeners), [tcp_entry("wide", wide.address, true)]);

    wide.change_to("");
    assert_eq!(entries(&wide.listeners), [tcp_entry("wide", wide.address, false)]);
}

/// Neither kind of socket can be opened for a listener, so this makes the entries of both directly.
#[tokio::test]
async fn a_unix_socket_bound_to_no_utf8_path_reports_no_path_and_never_the_configured_one() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener as StdListener};

    let dir = RuntimeDir::new();
    let config = unix_listeners(&dir, &[("local", "configured.sock", "")]);
    let abstract_name = UnixAddr::from_abstract_name(dir.0.as_os_str().as_bytes()).unwrap();
    let not_utf8 = dir.0.join(std::ffi::OsStr::from_bytes(b"\xff.sock"));
    [
        StdListener::bind_addr(&abstract_name).unwrap(),
        StdListener::bind(not_utf8).unwrap(),
    ]
    .into_iter()
    .for_each(|socket| {
        let open = OpenListener {
            name: name("local"),
            config: config[&name("local")].clone(),
            adopted: true,
            socket: Socket::Unix(AsyncUnixListener::new(socket).unwrap()),
            tls: None,
            _file: None,
        };
        assert_eq!(open.bound(), BoundEndpoint::UnixSocket(None));
    });
}
