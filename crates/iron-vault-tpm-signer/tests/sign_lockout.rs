// SPDX-License-Identifier: MPL-2.0
//! The real helper when the TPM enters lockout between its first read of the reserve and the key's sign
//! ([TPM approval signer: lockout reserve](../../../design/tpm-approval-signer.md#lockout-reserve)).
//!
//! The test starts its own `swtpm`, the software TPM, and reads no environment variable, so it can't reach another TPM:
//!
//! ```text
//! helper ──TCP──▶ proxy in this process ──Unix sockets──▶ this test's swtpm
//!                 (127.0.0.1, ports p and p+1)            (in a private directory)
//! ```
//!
//! `tss-esapi` can't name a Unix socket, so the helper connects over TCP, only to ports this process has bound and holds
//! until the helper has exited. When the helper's sign arrives, the proxy first spends the tries left on copies of it
//! with a wrong HMAC, then forwards the sign unchanged, so the lockout needs no timing.

// Test support: a failure to reach the emulator or an unexpected answer fails the test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::DirBuilder;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime};

use iron_vault_tpm_protocol::{Request, Response, SignRequest, TpmApprovalPin, TpmAuthValue, read_frame};
use tss_esapi::constants::tss::{
    TPM2_CAP_TPM_PROPERTIES, TPM2_CC_DictionaryAttackParameters, TPM2_CC_GetCapability, TPM2_CC_Sign, TPM2_PT_LOCKOUT_COUNTER,
    TPM2_PT_LOCKOUT_INTERVAL, TPM2_PT_MAX_AUTH_FAIL, TPM2_PT_PERMANENT, TPM2_RC_LOCKOUT, TPM2_RH_LOCKOUT, TPM2_RS_PW, TPM2_ST_NO_SESSIONS,
    TPM2_ST_SESSIONS, TPMA_PERMANENT_INLOCKOUT,
};

const MAX_TRIES: u32 = 8;
const INTERVAL: u32 = 7200;
/// `TPM_RC_AUTH_FAIL` for the first session: a failed authorization that counts as a try.
const AUTH_FAIL_SESSION_1: u32 = 0x98e;
/// Bounds every wait on a socket, so a stuck process fails the test instead of hanging it.
const STUCK: Duration = Duration::from_secs(30);

/// A private directory of this test's own, removed on drop.
struct PrivateDir(PathBuf);

impl PrivateDir {
    /// Directly under `/tmp`, because a Unix socket's path has to be short. Creating it fails if the name is taken.
    fn create() -> Self {
        let nanos = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let path = PathBuf::from(format!("/tmp/iv-sign-lockout-{}-{nanos}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A child this test started, killed and reaped on drop.
struct OwnChild(Child);

impl Drop for OwnChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// This test's own emulator. Fields drop in order, so `swtpm` stops before its directory goes.
struct Emulator {
    _swtpm: OwnChild,
    dir: PrivateDir,
}

impl Emulator {
    /// Starts `swtpm` on two Unix sockets and no TCP port, and fails unless both accept a connection.
    fn start() -> Self {
        let dir = PrivateDir::create();
        let path = dir.0.display();
        let mut swtpm = OwnChild(
            Command::new("/usr/bin/swtpm")
                .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
                .args(["--tpmstate", &format!("dir={path}")])
                .args(["--server", &format!("type=unixio,path={path}/server")])
                .args(["--ctrl", &format!("type=unixio,path={path}/ctrl")])
                .env_clear()
                .stdin(Stdio::null())
                .spawn()
                .expect("swtpm starts"),
        );
        let ready = (0..200).any(|_| {
            assert!(swtpm.0.try_wait().unwrap().is_none(), "swtpm exited");
            let up = ["server", "ctrl"].iter().all(|name| UnixStream::connect(dir.0.join(name)).is_ok());
            if !up {
                thread::sleep(Duration::from_millis(50));
            }
            up
        });
        assert!(ready, "swtpm's sockets are not ready");
        Self { _swtpm: swtpm, dir }
    }

    /// Sets the dictionary-attack parameters with the empty lockout authorization.
    fn set_da(&self) {
        let password = [TPM2_RS_PW.to_be_bytes().as_slice(), &[0; 5]].concat();
        let words = [TPM2_RH_LOCKOUT, password.len() as u32].map(u32::to_be_bytes).concat();
        let parameters = [MAX_TRIES, INTERVAL, 1].map(u32::to_be_bytes).concat();
        let body = [words, password, parameters].concat();
        let answer = self.run(&command(TPM2_ST_SESSIONS, TPM2_CC_DictionaryAttackParameters, &body));
        assert_eq!(code(&answer), 0);
    }

    fn da_state(&self) -> DaState {
        let count = TPM2_PT_LOCKOUT_INTERVAL - TPM2_PT_PERMANENT + 1;
        let body = [TPM2_CAP_TPM_PROPERTIES, TPM2_PT_PERMANENT, count].map(u32::to_be_bytes).concat();
        DaState::parse(&self.run(&command(TPM2_ST_NO_SESSIONS, TPM2_CC_GetCapability, &body)))
    }

    fn run(&self, command: &[u8]) -> Vec<u8> {
        forward(&self.dir.0.join("server"), command).unwrap()
    }
}

#[derive(Debug, PartialEq)]
struct DaState {
    counter: u32,
    max_tries: u32,
    interval: u32,
    in_lockout: bool,
}

impl DaState {
    /// Parses a successful `TPM2_GetCapability` response: after its 19 fixed bytes come the property and value pairs.
    fn parse(response: &[u8]) -> Self {
        assert_eq!(code(response), 0);
        let value = |tag| {
            let pair = response[19..].as_chunks::<8>().0.iter().find(|pair| word(&pair[..], 0) == tag);
            word(pair.expect("the property is reported"), 4)
        };
        Self {
            counter: value(TPM2_PT_LOCKOUT_COUNTER),
            max_tries: value(TPM2_PT_MAX_AUTH_FAIL),
            interval: value(TPM2_PT_LOCKOUT_INTERVAL),
            in_lockout: value(TPM2_PT_PERMANENT) & TPMA_PERMANENT_INLOCKOUT != 0,
        }
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// A command's command code, or a response's response code.
fn code(message: &[u8]) -> u32 {
    word(message, 6)
}

fn command(tag: u16, code: u32, body: &[u8]) -> Vec<u8> {
    let size = 10 + body.len() as u32;
    [&tag.to_be_bytes(), size.to_be_bytes().as_slice(), &code.to_be_bytes(), body].concat()
}

/// Reads one TPM command or response, whose header holds its size.
fn read_message(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut message = vec![0; 10];
    stream.read_exact(&mut message)?;
    let size = word(&message, 2) as usize;
    message.resize(size.clamp(10, 8192), 0);
    stream.read_exact(&mut message[10..])?;
    Ok(message)
}

fn connect(socket: &Path) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(STUCK))?;
    Ok(stream)
}

fn forward(socket: &Path, command: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = connect(socket)?;
    stream.write_all(command)?;
    read_message(&mut stream)
}

/// A command the emulator answered: one the helper sent, or a copy the proxy made to spend a try.
struct Exchange {
    from_helper: bool,
    command: Vec<u8>,
    response: Vec<u8>,
}

/// What the proxy's command thread shares with the test.
#[derive(Default)]
struct Shared {
    /// The tries to spend before the next sign; taking them resets this to 0, so they are spent once.
    tries_to_spend: AtomicU32,
    exchanges: Mutex<Vec<Exchange>>,
}

impl Shared {
    fn exchange(&self, socket: &Path, command: Vec<u8>, from_helper: bool) -> io::Result<Vec<u8>> {
        let response = forward(socket, &command)?;
        self.exchanges.lock().unwrap().push(Exchange {
            from_helper,
            command,
            response: response.clone(),
        });
        Ok(response)
    }

    fn relay_command(&self, client: &mut TcpStream, socket: &Path) -> io::Result<()> {
        let command = read_message(client)?;
        if code(&command) == TPM2_CC_Sign {
            (0..self.tries_to_spend.swap(0, Ordering::SeqCst))
                .try_for_each(|_| self.exchange(socket, with_wrong_hmac(&command), false).map(drop))?;
        }
        client.write_all(&self.exchange(socket, command, true)?)
    }
}

/// Flips one bit of the HMAC, the last byte of the authorization area after a sign's header and one handle.
fn with_wrong_hmac(sign: &[u8]) -> Vec<u8> {
    let mut copy = sign.to_vec();
    copy[17 + word(sign, 14) as usize] ^= 1;
    copy
}

/// Relays the one control command the TCTI sends, setting the locality: a code and one byte, answered with a code.
fn relay_control(client: &mut TcpStream, socket: &Path) -> io::Result<()> {
    let (mut request, mut response) = ([0; 5], [0; 4]);
    client.read_exact(&mut request)?;
    let mut control = connect(socket)?;
    control.write_all(&request)?;
    control.read_exact(&mut response)?;
    client.write_all(&response)
}

/// Serves one connection at a time on its own handle to the listener. A failed connection is closed, so its client
/// fails too.
fn serve(listener: &TcpListener, relay: impl Fn(&mut TcpStream) -> io::Result<()> + Send + 'static) {
    let listener = listener.try_clone().unwrap();
    thread::spawn(move || {
        listener.incoming().flatten().for_each(|mut client| {
            let _ = client.set_read_timeout(Some(STUCK)).and_then(|()| relay(&mut client));
        });
    });
}

/// The proxy. It keeps both listeners, so the ports stay this process's even if a serving thread ends.
struct Proxy {
    commands: TcpListener,
    _control: TcpListener,
    shared: Arc<Shared>,
}

impl Proxy {
    fn start(emulator: &Emulator) -> Self {
        let (commands, control) = (0..20).find_map(|_| bind_pair()).expect("two free adjacent ports");
        let shared = Arc::new(Shared::default());
        let (relay, server) = (Arc::clone(&shared), emulator.dir.0.join("server"));
        serve(&commands, move |client| relay.relay_command(client, &server));
        let ctrl = emulator.dir.0.join("ctrl");
        serve(&control, move |client| relay_control(client, &ctrl));
        Self {
            commands,
            _control: control,
            shared,
        }
    }

    /// One helper instance's answer to `request`. The helper has exited by the time this returns or panics.
    fn ask(&self, request: &Request) -> Response {
        let port = self.commands.local_addr().unwrap().port();
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(STUCK)).unwrap();
        let mut helper = OwnChild(
            Command::new(env!("CARGO_BIN_EXE_iron-vault-tpm-signer"))
                .args(["--tcti", &format!("swtpm:host=127.0.0.1,port={port}")])
                .args(["--peer-user", &current_user()])
                .env_clear()
                .stdin(Stdio::from(OwnedFd::from(theirs.try_clone().unwrap())))
                .stdout(Stdio::from(OwnedFd::from(theirs)))
                .spawn()
                .unwrap(),
        );
        ours.write_all(&request.encode().unwrap()).unwrap();
        let answer = read_frame(&mut ours).unwrap();
        assert!(helper.0.wait().unwrap().success());
        Response::decode(&answer).unwrap()
    }
}

/// Binds a free port `p` and `p + 1`, where the swtpm TCTI expects the control channel; neither if `p + 1` is taken.
fn bind_pair() -> Option<(TcpListener, TcpListener)> {
    let commands = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    let next = commands.local_addr().ok()?.port().checked_add(1)?;
    Some((commands, TcpListener::bind((Ipv4Addr::LOCALHOST, next)).ok()?))
}

/// The name of the account running the test, which the helper is told to answer.
fn current_user() -> String {
    let uid = rustix::process::getuid().as_raw().to_string();
    std::fs::read_to_string("/etc/passwd")
        .unwrap()
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields.get(2) == Some(&uid.as_str()))
        .map(|fields| fields[0].to_owned())
        .unwrap()
}

fn auth(pin: &str) -> TpmAuthValue {
    TpmAuthValue::derive(b"0123456789abcdef", &TpmApprovalPin::new(pin.to_owned()))
}

/// Eight tries, so the helper may spend four. One is spent when it reads the reserve and all eight when it signs, so it
/// needs five intervals before it may try again.
#[test]
#[ignore = "needs /usr/bin/swtpm, which it starts itself"]
fn a_lockout_during_the_sign_gives_the_wait_read_after_it() {
    let emulator = Emulator::start();
    emulator.set_da();
    let proxy = Proxy::start(&emulator);
    let Response::Created { key, public_key } = proxy.ask(&Request::Create {
        auth: auth("correct horse"),
    }) else {
        panic!("no key was created")
    };
    let sign = |pin| {
        proxy.ask(&Request::Sign(SignRequest {
            auth: auth(pin),
            key: key.clone(),
            pinned_key: public_key,
            message: [b"IVAP\x01".as_slice(), &[7; 84]].concat(),
        }))
    };
    assert_eq!(sign("wrong pin"), Response::WrongPin);
    proxy.shared.exchanges.lock().unwrap().clear();
    proxy.shared.tries_to_spend.store(MAX_TRIES - 1, Ordering::SeqCst);

    let answer = sign("correct horse");

    let exchanges = proxy.shared.exchanges.lock().unwrap();
    let (from_helper, spent): (Vec<_>, Vec<_>) = exchanges.iter().partition(|exchange| exchange.from_helper);
    let spent: Vec<_> = spent.iter().map(|exchange| code(&exchange.response)).collect();
    assert_eq!(spent, [AUTH_FAIL_SESSION_1; MAX_TRIES as usize - 1]);
    let steps: Vec<_> = from_helper
        .iter()
        .filter(|exchange| [TPM2_CC_GetCapability, TPM2_CC_Sign].contains(&code(&exchange.command)))
        .collect();
    let [before, signed, after] = steps.as_slice() else {
        panic!("{} reads and signs, not a read, a sign and a read", steps.len())
    };
    let first = DaState {
        counter: 1,
        max_tries: MAX_TRIES,
        interval: INTERVAL,
        in_lockout: false,
    };
    assert_eq!(DaState::parse(&before.response), first);
    assert_eq!((code(&signed.command), code(&signed.response)), (TPM2_CC_Sign, TPM2_RC_LOCKOUT));
    let now = emulator.da_state();
    assert!(now.in_lockout);
    assert_eq!(DaState::parse(&after.response), now);

    let share = (now.max_tries / 2).min(16);
    let wait_seconds = u64::from(now.counter - share + 1) * u64::from(now.interval);
    assert_eq!(answer, Response::LockedOut { wait_seconds });
    assert_eq!(wait_seconds, 36_000);
}
