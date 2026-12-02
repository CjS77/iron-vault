// SPDX-License-Identifier: MPL-2.0
//! The admin socket end to end, as the unprivileged test user: binding, the peer check, one exchange per connection,
//! the limits and shutdown. The service account is the test's own uid.

use std::fs;
use std::future;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use iron_vault::admin::ADMIN_SOCKET_NAME;
use iron_vault::admin::dispatch::{AdminHandler, HandlerFuture, Handlers};
use iron_vault::admin::principal::{AdminPrincipal, AdminPrincipals};
use iron_vault::admin::protocol::{
    self, AdminCommand, AdminRequest, AdminResponse, Decoded, ErrorCode, Frame, OwnerInput, PROTOCOL_VERSION, Prompt, PromptAnswer,
};
use iron_vault::admin::server::{AdminServer, Exchange, ExchangeError, Limits};
use iron_vault::admin::socket::{AdminSocket, BindError};
use iron_vault::deployment::DeploymentProfile;
use iron_vault::logging::LogFailure;
use iron_vault::path_metadata::invoking_user;
use iron_vault::trusted_path::ExpectedOwner;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

static NEXT: AtomicU32 = AtomicU32::new(0);

/// How long a test waits for anything the server should do promptly.
const PATIENCE: Duration = Duration::from_secs(5);

/// A fresh `0700` runtime directory under the system temp directory, removed on drop. Its path stays short, because a
/// socket path is limited to 108 bytes.
struct RuntimeDir(PathBuf);

impl RuntimeDir {
    fn new() -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("iv-admin-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    fn socket(&self) -> PathBuf {
        self.0.join(ADMIN_SOCKET_NAME)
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

/// A uid that is not the test's and not root, so neither profile admits it.
fn someone_else() -> u32 {
    me().uid.checked_add(1).unwrap()
}

/// A running server, stopped by dropping or sending on `stop`.
struct Running {
    path: PathBuf,
    stop: oneshot::Sender<()>,
    served: JoinHandle<io::Result<()>>,
}

impl Running {
    async fn stop(self) -> io::Result<()> {
        let _ = self.stop.send(());
        tokio::time::timeout(PATIENCE, self.served).await.expect("server stops").unwrap()
    }
}

fn start(dir: &RuntimeDir, limits: Limits) -> Running {
    serve(dir, AdminSocket::bind(&dir.0, me()).unwrap(), limits)
}

/// Starts a server on `socket`, bound in `dir`.
fn serve(dir: &RuntimeDir, socket: AdminSocket, limits: Limits) -> Running {
    let principals = AdminPrincipals::new(DeploymentProfile::Development, me().uid);
    let server = AdminServer::new(principals, Handlers::standard(DeploymentProfile::Protected), limits);
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(async move {
        server
            .serve(socket, async {
                let _ = stopped.await;
            })
            .await
    });
    Running {
        path: dir.socket(),
        stop,
        served,
    }
}

fn limits(request_deadline: Duration, max_connections: usize) -> Limits {
    Limits {
        request_deadline,
        max_connections,
        shutdown_grace: Duration::from_millis(200),
        ..Limits::default()
    }
}

fn frame_bytes(frame: &Frame) -> Vec<u8> {
    let mut out = Vec::new();
    protocol::encode(frame, &mut out).unwrap();
    out
}

fn ping() -> Vec<u8> {
    frame_bytes(&Frame::Request(AdminRequest::Ping))
}

/// A header declaring `len` body bytes, followed by `body`.
fn raw(version: u16, kind: u8, len: u32, body: &[u8]) -> Vec<u8> {
    [&version.to_be_bytes()[..], &[kind], &len.to_be_bytes(), body].concat()
}

/// Reads one response frame.
async fn read_response(stream: &mut UnixStream) -> AdminResponse {
    match read_frame(stream).await {
        Frame::Response(response) => response,
        frame => panic!("expected a response, got {frame:?}"),
    }
}

/// Reads one frame. The read stops at the frame, because a peer the server closed on with unread input may see a reset
/// after it.
async fn read_frame(stream: &mut UnixStream) -> Frame {
    let read = async {
        let mut bytes = Vec::new();
        loop {
            match protocol::decode(&bytes).unwrap() {
                Decoded::Frame { frame, .. } => return frame,
                Decoded::NeedMore(n) => {
                    let mut more = vec![0; n];
                    let read = stream.read(&mut more).await.unwrap();
                    assert_ne!(read, 0, "connection closed after {} bytes", bytes.len());
                    bytes.extend_from_slice(more.get(..read).unwrap());
                }
            }
        }
    };
    tokio::time::timeout(PATIENCE, read).await.expect("a frame arrives")
}

/// Asserts the server has closed the connection: the next read sees the end of the stream.
async fn assert_closed(stream: &mut UnixStream) {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(PATIENCE, stream.read_to_end(&mut rest))
        .await
        .expect("the server closes");
    assert!(matches!(read, Ok(0)), "expected end of stream, got {read:?} with {rest:?}");
}

async fn exchange(path: &Path, request: &[u8]) -> AdminResponse {
    let mut stream = UnixStream::connect(path).await.unwrap();
    stream.write_all(request).await.unwrap();
    read_response(&mut stream).await
}

fn error_code(response: &AdminResponse) -> ErrorCode {
    match response {
        AdminResponse::Error { code, .. } => *code,
        other => panic!("expected an error response, got {other:?}"),
    }
}

#[tokio::test]
async fn ping_round_trips_and_the_connection_closes() {
    let dir = RuntimeDir::new();
    let server = start(&dir, Limits::default());
    let mut stream = UnixStream::connect(&server.path).await.unwrap();
    stream.write_all(&ping()).await.unwrap();
    let response = read_response(&mut stream).await;
    assert!(
        matches!(
            response,
            AdminResponse::Ping {
                profile: DeploymentProfile::Protected
            }
        ),
        "{response:?}"
    );
    assert_closed(&mut stream).await;
    server.stop().await.unwrap();
}

#[tokio::test]
async fn a_malformed_frame_is_answered_malformed_frame() {
    let dir = RuntimeDir::new();
    let server = start(&dir, Limits::default());
    let truncated_field = raw(PROTOCOL_VERSION, 1, 5, &[0, 1, 0, 0, 0]);
    assert_eq!(
        error_code(&exchange(&server.path, &truncated_field).await),
        ErrorCode::MalformedFrame
    );
    server.stop().await.unwrap();
}

#[tokio::test]
async fn an_oversized_length_is_answered_from_the_header_alone() {
    let dir = RuntimeDir::new();
    let server = start(&dir, Limits::default());
    let oversized = u32::try_from(protocol::MAX_BODY_LEN + 1).unwrap();
    let response = exchange(&server.path, &raw(PROTOCOL_VERSION, 1, oversized, &[])).await;
    assert_eq!(error_code(&response), ErrorCode::MalformedFrame);
    server.stop().await.unwrap();
}

#[tokio::test]
async fn version_and_frame_kind_faults_get_their_own_codes() {
    let dir = RuntimeDir::new();
    let server = start(&dir, Limits::default());
    // Version 1 is what the released alphas speak; a frame of it is refused like any other version.
    let older = raw(1, 1, 0, &[]);
    assert_eq!(error_code(&exchange(&server.path, &older).await), ErrorCode::UnsupportedVersion);
    let newer = raw(PROTOCOL_VERSION + 1, 1, 0, &[]);
    assert_eq!(error_code(&exchange(&server.path, &newer).await), ErrorCode::UnsupportedVersion);
    let unknown_command = raw(PROTOCOL_VERSION, 1, 8, &[0, 1, 0, 0, 0, 2, 0, 9]);
    assert_eq!(
        error_code(&exchange(&server.path, &unknown_command).await),
        ErrorCode::UnknownCommand
    );
    let success_first = frame_bytes(&Frame::Response(AdminResponse::Success));
    assert_eq!(
        error_code(&exchange(&server.path, &success_first).await),
        ErrorCode::UnexpectedFrame
    );
    server.stop().await.unwrap();
}

#[tokio::test]
async fn an_idle_connection_is_closed_at_the_deadline() {
    let dir = RuntimeDir::new();
    let server = start(&dir, limits(Duration::from_millis(100), 4));
    let mut idle = UnixStream::connect(&server.path).await.unwrap();
    assert_closed(&mut idle).await;
    let mut partial = UnixStream::connect(&server.path).await.unwrap();
    partial.write_all(&ping()[..3]).await.unwrap();
    assert_closed(&mut partial).await;
    server.stop().await.unwrap();
}

#[tokio::test]
async fn connections_waiting_before_the_server_starts_are_all_answered() {
    let dir = RuntimeDir::new();
    let socket = AdminSocket::bind(&dir.0, me()).unwrap();
    let mut waiting = Vec::new();
    for _ in 0..3 {
        let mut client = UnixStream::connect(dir.socket()).await.unwrap();
        client.write_all(&ping()).await.unwrap();
        waiting.push(client);
    }
    let server = serve(&dir, socket, limits(PATIENCE, 3));
    for client in &mut waiting {
        assert!(matches!(read_response(client).await, AdminResponse::Ping { .. }));
    }
    server.stop().await.unwrap();
    assert!(!dir.socket().exists());
}

#[tokio::test]
async fn a_connection_over_the_cap_is_answered_busy() {
    let dir = RuntimeDir::new();
    let server = start(&dir, limits(PATIENCE, 2));
    let mut held = [
        UnixStream::connect(&server.path).await.unwrap(),
        UnixStream::connect(&server.path).await.unwrap(),
    ];
    // Let the server accept both before the third connects.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut over = UnixStream::connect(&server.path).await.unwrap();
    assert_eq!(error_code(&read_response(&mut over).await), ErrorCode::Busy);
    let [first, _] = &mut held;
    first.write_all(&ping()).await.unwrap();
    assert!(matches!(read_response(first).await, AdminResponse::Ping { .. }));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(matches!(exchange(&server.path, &ping()).await, AdminResponse::Ping { .. }));
    server.stop().await.unwrap();
}

/// A ping handler that records whether it ran.
struct Recording(Arc<AtomicBool>);

impl AdminHandler for Recording {
    fn handle<'a>(&'a self, _principal: AdminPrincipal, _request: AdminRequest, _exchange: &'a mut Exchange) -> HandlerFuture<'a> {
        self.0.store(true, Ordering::SeqCst);
        Box::pin(future::ready(Ok(AdminResponse::Success)))
    }
}

#[tokio::test]
async fn a_refused_peer_reaches_no_handler_and_is_told_why() {
    let ran = Arc::new(AtomicBool::new(false));
    let handlers = Handlers::default().with(AdminCommand::Ping, Recording(Arc::clone(&ran)));
    let principals = AdminPrincipals::new(DeploymentProfile::Development, someone_else());
    let server = AdminServer::new(principals, handlers, Limits::default());
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    theirs.write_all(&ping()).await.unwrap();
    tokio::time::timeout(PATIENCE, server.serve_connection(ours)).await.unwrap();
    match read_response(&mut theirs).await {
        AdminResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::NotAdminPrincipal);
            assert!(message.contains(&me().uid.to_string()), "{message}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!ran.load(Ordering::SeqCst), "the handler ran for a refused peer");
}

/// The service account is not an admin principal of a protected install: a compromised service must not be able to lock
/// the vault or spend the owner's passphrase attempts.
#[tokio::test]
async fn a_protected_install_refuses_the_service_account_before_any_handler() {
    // Root is an admin principal of every protected install, so there is no refusal to observe.
    if me().uid == 0 {
        eprintln!("skipped: running as root");
        return;
    }
    let ran = Arc::new(AtomicBool::new(false));
    let handlers = Handlers::default().with(AdminCommand::Ping, Recording(Arc::clone(&ran)));
    let principals = AdminPrincipals::new(DeploymentProfile::Protected, me().uid);
    let server = AdminServer::new(principals, handlers, Limits::default());
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    // An unsupported version cannot be decoded: only a server that refuses before reading answers NotAdminPrincipal.
    theirs.write_all(&raw(u16::MAX, 0, 0, &[])).await.unwrap();
    tokio::time::timeout(PATIENCE, server.serve_connection(ours)).await.unwrap();
    match read_response(&mut theirs).await {
        AdminResponse::Error { code, .. } => assert_eq!(code, ErrorCode::NotAdminPrincipal),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!ran.load(Ordering::SeqCst), "the handler ran for the service account");
}

#[tokio::test]
async fn an_accepted_peer_reaches_its_handler() {
    let ran = Arc::new(AtomicBool::new(false));
    let handlers = Handlers::default().with(AdminCommand::Ping, Recording(Arc::clone(&ran)));
    let principals = AdminPrincipals::new(DeploymentProfile::Development, me().uid);
    let server = AdminServer::new(principals, handlers, Limits::default());
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    theirs.write_all(&ping()).await.unwrap();
    tokio::time::timeout(PATIENCE, server.serve_connection(ours)).await.unwrap();
    assert!(matches!(read_response(&mut theirs).await, AdminResponse::Success));
    assert!(ran.load(Ordering::SeqCst));
}

/// Sends a ping to a server whose `Ping` handler sets the returned flag, and returns the response and the flag.
async fn ping_with(failure: &LogFailure) -> (AdminResponse, bool) {
    let ran = Arc::new(AtomicBool::new(false));
    let handlers = Handlers::default().with(AdminCommand::Ping, Recording(Arc::clone(&ran)));
    let principals = AdminPrincipals::new(DeploymentProfile::Development, me().uid);
    let server = AdminServer::new(principals, handlers, Limits::default()).with_log_failure(failure.clone());
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    theirs.write_all(&ping()).await.unwrap();
    tokio::time::timeout(PATIENCE, server.serve_connection(ours)).await.unwrap();
    (read_response(&mut theirs).await, ran.load(Ordering::SeqCst))
}

#[tokio::test]
async fn a_command_after_a_log_failure_is_refused_and_reaches_no_handler() {
    let failure = LogFailure::default();
    let (before, ran) = ping_with(&failure).await;
    assert!(
        matches!(before, AdminResponse::Success) && ran,
        "an untripped latch changed the exchange"
    );
    failure.trip();
    let (after, ran) = ping_with(&failure).await;
    assert_eq!(error_code(&after), ErrorCode::WrongState);
    assert!(!ran, "the handler ran after the log failed");
}

#[tokio::test]
async fn a_command_without_a_handler_is_unknown() {
    let principals = AdminPrincipals::new(DeploymentProfile::Development, me().uid);
    let server = AdminServer::new(principals, Handlers::default(), Limits::default());
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    theirs.write_all(&ping()).await.unwrap();
    tokio::time::timeout(PATIENCE, server.serve_connection(ours)).await.unwrap();
    assert_eq!(error_code(&read_response(&mut theirs).await), ErrorCode::UnknownCommand);
}

#[tokio::test]
async fn shutdown_removes_the_socket_file() {
    let dir = RuntimeDir::new();
    let server = start(&dir, Limits::default());
    assert!(dir.socket().exists());
    server.stop().await.unwrap();
    assert!(!dir.socket().exists());
}

#[tokio::test]
async fn shutdown_abandons_an_exchange_still_open_after_the_grace() {
    let dir = RuntimeDir::new();
    let server = start(&dir, limits(Duration::from_secs(60), 4));
    let _silent = UnixStream::connect(&server.path).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    server.stop().await.unwrap();
    assert!(!dir.socket().exists());
}

/// Dropping the socket's parts is what every early exit after binding does, such as `UnixListener::from_std` failing in
/// `AdminServer::serve`: the `?` drops the socket file the server holds.
#[test]
fn an_exit_after_binding_but_before_serving_removes_the_socket_file() {
    let dir = RuntimeDir::new();
    let (listener, file) = AdminSocket::bind(&dir.0, me()).unwrap().into_parts();
    assert!(dir.socket().exists());
    drop(listener);
    drop(file);
    assert!(fs::symlink_metadata(dir.socket()).is_err(), "the socket file was left behind");
}

#[test]
fn a_file_put_at_the_path_after_binding_is_never_removed() {
    let dir = RuntimeDir::new();
    let socket = AdminSocket::bind(&dir.0, me()).unwrap();
    fs::remove_file(dir.socket()).unwrap();
    fs::write(dir.socket(), b"someone else's").unwrap();
    drop(socket);
    assert_eq!(fs::read(dir.socket()).unwrap(), b"someone else's");
}

#[test]
fn the_bound_socket_is_the_service_accounts_with_mode_0600() {
    let dir = RuntimeDir::new();
    let socket = AdminSocket::bind(&dir.0, me()).unwrap();
    let metadata = fs::symlink_metadata(socket.path()).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.uid(), me().uid);
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    std::os::unix::net::UnixStream::connect(socket.path()).unwrap();
}

#[test]
fn a_stale_socket_of_the_service_account_is_replaced() {
    let dir = RuntimeDir::new();
    drop(std::os::unix::net::UnixListener::bind(dir.socket()).unwrap());
    fs::set_permissions(dir.socket(), fs::Permissions::from_mode(0o640)).unwrap();
    let refused = std::os::unix::net::UnixStream::connect(dir.socket()).unwrap_err();
    assert_eq!(
        refused.kind(),
        io::ErrorKind::ConnectionRefused,
        "the stale socket is not listening"
    );
    let socket = AdminSocket::bind(&dir.0, me()).unwrap();
    // The kernel may reuse the stale socket's inode, so a listening socket at mode 0600 is what shows it was replaced.
    assert_eq!(fs::symlink_metadata(socket.path()).unwrap().mode() & 0o7777, 0o600);
    std::os::unix::net::UnixStream::connect(socket.path()).unwrap();
}

fn assert_occupied(dir: &RuntimeDir, owner: ExpectedOwner, found: &str) {
    let refused = AdminSocket::bind(&dir.0, owner).unwrap_err();
    let BindError::Occupied { path, found: what, .. } = &refused else {
        panic!("expected Occupied, got {refused:?}");
    };
    assert_eq!(path, &dir.socket());
    assert!(what.starts_with(found), "{what}");
    assert!(refused.to_string().contains(&dir.socket().display().to_string()), "{refused}");
    assert!(fs::symlink_metadata(dir.socket()).is_ok(), "the refused file was removed");
}

#[test]
fn a_regular_file_at_the_path_is_refused_and_kept() {
    let dir = RuntimeDir::new();
    fs::write(dir.socket(), b"").unwrap();
    assert_occupied(&dir, me(), "a regular file");
}

#[test]
fn a_symlink_at_the_path_is_refused_even_to_an_own_socket() {
    let dir = RuntimeDir::new();
    let real = dir.0.join("real.sock");
    drop(std::os::unix::net::UnixListener::bind(&real).unwrap());
    symlink(&real, dir.socket()).unwrap();
    assert_occupied(&dir, me(), "a symlink");
    assert!(real.exists());
}

#[test]
fn a_socket_another_account_owns_is_refused() {
    let dir = RuntimeDir::new();
    drop(std::os::unix::net::UnixListener::bind(dir.socket()).unwrap());
    // The test cannot chown, so the leftover socket is the test's own and the service account is someone else.
    assert_occupied(&dir, ExpectedOwner { uid: someone_else() }, "a socket");
}

#[test]
fn a_socket_the_service_account_does_not_own_after_binding_never_listens() {
    let dir = RuntimeDir::new();
    let refused = AdminSocket::bind(&dir.0, ExpectedOwner { uid: someone_else() }).unwrap_err();
    assert!(matches!(refused, BindError::Unverified { .. }), "{refused:?}");
    let connect = std::os::unix::net::UnixStream::connect(dir.socket()).unwrap_err();
    assert_eq!(connect.kind(), io::ErrorKind::ConnectionRefused);
}

/// What a prompting handler got: the owner input's bytes, or the `Debug` form of the exchange error.
type Answer = Result<Vec<u8>, String>;

/// A ping handler that prompts for one secret value and reports what it got.
struct Prompting(mpsc::UnboundedSender<Answer>);

fn secret_prompt() -> Prompt {
    Prompt {
        label: "Passphrase".to_owned(),
        secret: true,
        switchable: false,
    }
}

impl AdminHandler for Prompting {
    fn handle<'a>(&'a self, _principal: AdminPrincipal, _request: AdminRequest, exchange: &'a mut Exchange) -> HandlerFuture<'a> {
        Box::pin(async move {
            let answer = exchange.prompt(&secret_prompt()).await;
            let _ = self.0.send(
                answer
                    .as_ref()
                    .map(|input| input.expose_secret().to_vec())
                    .map_err(|e| format!("{e:?}")),
            );
            answer.map(|_| AdminResponse::Success)
        })
    }
}

/// Serves one connection with the prompting handler under `prompt_deadline`; returns the CLI's end, the handler's
/// answers and the served connection.
fn serve_prompting(prompt_deadline: Duration) -> (UnixStream, mpsc::UnboundedReceiver<Answer>, JoinHandle<()>) {
    let (answers, received) = mpsc::unbounded_channel();
    let handlers = Handlers::default().with(AdminCommand::Ping, Prompting(answers));
    let principals = AdminPrincipals::new(DeploymentProfile::Development, me().uid);
    let limits = Limits {
        prompt_deadline,
        ..Limits::default()
    };
    let server = AdminServer::new(principals, handlers, limits);
    let (ours, theirs) = UnixStream::pair().unwrap();
    let served = tokio::spawn(async move { server.serve_connection(ours).await });
    (theirs, received, served)
}

/// Sends `ping` and reads the prompt it is answered with.
async fn ping_until_prompted(stream: &mut UnixStream) {
    stream.write_all(&ping()).await.unwrap();
    match read_frame(stream).await {
        Frame::Prompt(prompt) => assert_eq!(prompt, secret_prompt()),
        other => panic!("expected a prompt, got {other:?}"),
    }
}

async fn handler_answer(received: &mut mpsc::UnboundedReceiver<Answer>) -> Answer {
    tokio::time::timeout(PATIENCE, received.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn a_prompt_returns_the_owner_input_to_its_handler() {
    let (mut cli, mut received, served) = serve_prompting(PATIENCE);
    ping_until_prompted(&mut cli).await;
    let input = Frame::OwnerInput(OwnerInput::new(Zeroizing::new(b"typed value".to_vec())));
    cli.write_all(&frame_bytes(&input)).await.unwrap();
    assert!(matches!(read_response(&mut cli).await, AdminResponse::Success));
    assert_eq!(handler_answer(&mut received).await, Ok(b"typed value".to_vec()));
    assert_closed(&mut cli).await;
    served.await.unwrap();
}

#[tokio::test]
async fn a_prompt_past_its_deadline_cancels_the_command_without_a_response() {
    let (mut cli, mut received, served) = serve_prompting(Duration::from_millis(100));
    ping_until_prompted(&mut cli).await;
    let answer = handler_answer(&mut received).await;
    assert_eq!(answer, Err(format!("{:?}", ExchangeError::TimedOut)));
    assert_closed(&mut cli).await;
    served.await.unwrap();
}

#[tokio::test]
async fn a_cli_that_closes_at_a_prompt_cancels_the_command() {
    let (mut cli, mut received, served) = serve_prompting(PATIENCE);
    ping_until_prompted(&mut cli).await;
    cli.shutdown().await.unwrap();
    assert_eq!(handler_answer(&mut received).await, Err(format!("{:?}", ExchangeError::Closed)));
    assert_closed(&mut cli).await;
    served.await.unwrap();
}

#[tokio::test]
async fn a_prompt_answered_out_of_turn_is_answered_unexpected_frame() {
    let (mut cli, mut received, served) = serve_prompting(PATIENCE);
    ping_until_prompted(&mut cli).await;
    cli.write_all(&ping()).await.unwrap();
    assert_eq!(error_code(&read_response(&mut cli).await), ErrorCode::UnexpectedFrame);
    assert_eq!(handler_answer(&mut received).await, Err(format!("{:?}", ExchangeError::Unexpected)));
    served.await.unwrap();
}

#[tokio::test]
async fn a_prompt_answered_with_a_malformed_frame_is_answered_malformed_frame() {
    let (mut cli, mut received, served) = serve_prompting(PATIENCE);
    ping_until_prompted(&mut cli).await;
    cli.write_all(&raw(PROTOCOL_VERSION, 10, 0, &[])).await.unwrap();
    assert_eq!(error_code(&read_response(&mut cli).await), ErrorCode::MalformedFrame);
    assert!(handler_answer(&mut received).await.unwrap_err().starts_with("Malformed"));
    served.await.unwrap();
}

#[tokio::test]
async fn a_switch_answering_a_prompt_that_is_not_switchable_is_answered_unexpected_frame() {
    let (mut cli, mut received, served) = serve_prompting(PATIENCE);
    ping_until_prompted(&mut cli).await;
    cli.write_all(&frame_bytes(&Frame::Switch)).await.unwrap();
    assert_eq!(error_code(&read_response(&mut cli).await), ErrorCode::UnexpectedFrame);
    assert_eq!(handler_answer(&mut received).await, Err(format!("{:?}", ExchangeError::Unexpected)));
    served.await.unwrap();
}

/// A ping handler that asks a switchable prompt until it gets owner input, and reports each answer: `None` for a
/// switch.
struct Switching(mpsc::UnboundedSender<Option<Vec<u8>>>);

fn approver_prompt() -> Prompt {
    Prompt {
        label: "Approval passphrase for \"laptop\"".to_owned(),
        secret: true,
        switchable: true,
    }
}

impl AdminHandler for Switching {
    fn handle<'a>(&'a self, _principal: AdminPrincipal, _request: AdminRequest, exchange: &'a mut Exchange) -> HandlerFuture<'a> {
        Box::pin(async move {
            loop {
                match exchange.prompt_or_switch_unless(&approver_prompt(), future::pending()).await? {
                    Some(PromptAnswer::Switch) => {
                        let _ = self.0.send(None);
                    }
                    Some(PromptAnswer::OwnerInput(input)) => {
                        let _ = self.0.send(Some(input.expose_secret().to_vec()));
                        return Ok(AdminResponse::Success);
                    }
                    None => return Ok(AdminResponse::Success),
                }
            }
        })
    }
}

#[tokio::test]
async fn a_switchable_prompt_takes_a_switch_and_then_owner_input() {
    let (answers, mut received) = mpsc::unbounded_channel();
    let handlers = Handlers::default().with(AdminCommand::Ping, Switching(answers));
    let server = AdminServer::new(
        AdminPrincipals::new(DeploymentProfile::Development, me().uid),
        handlers,
        Limits::default(),
    );
    let (ours, mut cli) = UnixStream::pair().unwrap();
    let served = tokio::spawn(async move { server.serve_connection(ours).await });

    cli.write_all(&ping()).await.unwrap();
    assert!(matches!(read_frame(&mut cli).await, Frame::Prompt(prompt) if prompt == approver_prompt()));
    cli.write_all(&frame_bytes(&Frame::Switch)).await.unwrap();
    assert!(matches!(read_frame(&mut cli).await, Frame::Prompt(prompt) if prompt == approver_prompt()));
    let input = Frame::OwnerInput(OwnerInput::new(Zeroizing::new(b"typed value".to_vec())));
    cli.write_all(&frame_bytes(&input)).await.unwrap();
    assert!(matches!(read_response(&mut cli).await, AdminResponse::Success));

    let switched = tokio::time::timeout(PATIENCE, received.recv()).await.unwrap();
    let typed = tokio::time::timeout(PATIENCE, received.recv()).await.unwrap();
    assert_eq!((switched, typed), (Some(None), Some(Some(b"typed value".to_vec()))));
    served.await.unwrap();
}

/// One prompt deadline covers the whole approver prompt: a switch just before it expires starts no new one, so the next
/// approver's prompt times out at the first prompt's deadline. On a paused clock, so the deadline is exact.
#[tokio::test(start_paused = true)]
async fn a_switch_does_not_extend_the_approver_prompts_deadline() {
    let prompt_deadline = Duration::from_secs(60);
    let (answers, _received) = mpsc::unbounded_channel();
    let handlers = Handlers::default().with(AdminCommand::Ping, Switching(answers));
    let limits = Limits {
        prompt_deadline,
        ..Limits::default()
    };
    let server = AdminServer::new(AdminPrincipals::new(DeploymentProfile::Development, me().uid), handlers, limits);
    let (ours, mut cli) = UnixStream::pair().unwrap();
    let served = tokio::spawn(async move { server.serve_connection(ours).await });

    let started = tokio::time::Instant::now();
    cli.write_all(&ping()).await.unwrap();
    assert!(matches!(read_frame(&mut cli).await, Frame::Prompt(prompt) if prompt == approver_prompt()));
    tokio::time::sleep(prompt_deadline - Duration::from_secs(1)).await;
    cli.write_all(&frame_bytes(&Frame::Switch)).await.unwrap();
    assert!(matches!(read_frame(&mut cli).await, Frame::Prompt(prompt) if prompt == approver_prompt()));

    // No timeout of the test's own here: on a paused clock it would fire before the server's deadline.
    let mut rest = Vec::new();
    assert_eq!(
        cli.read_to_end(&mut rest).await.unwrap(),
        0,
        "the timed-out exchange closes without a response"
    );
    assert_eq!(started.elapsed(), prompt_deadline);
    served.await.unwrap();
}
