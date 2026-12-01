// SPDX-License-Identifier: MPL-2.0
//! The admin socket client: runs one exchange per connection over a blocking Unix stream, and tells the owner how it went
//! ([admin protocol: CLI client](../../../../design/admin-protocol.md#cli-client)).
//!
//! Every client command calls [`run`], [`run_on`] or [`answered`], which connect to the admin socket and hand the
//! exchange to `converse`:
//!
//! ```text
//! send the request, then the bundle (import only)
//!   │
//!   ▼
//! read a frame ─┬─→ prompt         ─→ owner console; send owner input or a switch ─┐
//!   ▲           ├─→ notice, reveal ─→ owner console ───────────────────────────────┤
//!   │           ├─→ bundle data    ─→ write to the sink (export only) ─────────────┤
//!   │           └─→ admin response ─→ return it                                    │
//!   └──────────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! A success response goes to the command, which prints its result and exits 0. An error response is printed as
//! `iron-vault: the service answered error <code> (<name>): <message>`, with a hint for the codes the owner can act on,
//! and exits 1.
//!
//! A frame that cannot be read, or one of a kind the CLI does not expect, ends the command with exit 3. A failed write
//! counts only when no frame follows: a service that refuses a request answers and closes without reading the rest, so
//! its answer may be waiting behind a broken pipe.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use iron_vault::admin::ADMIN_SOCKET_NAME;
use iron_vault::admin::protocol::{
    self, AdminRequest, AdminResponse, ApprovalResult, BundleChunk, Decoded, ErrorCode, Frame, FrameError, HEADER_LEN, LoginResult,
    MAX_BODY_LEN, OwnerInput, PROTOCOL_VERSION, PromptAnswer, RequestedOrigin, RequestedSignerKind, digest_text,
};
use iron_vault::deployment::{Accounts, DeploymentProfile, ProfileEnv};
use iron_vault::hardening::MEMLOCK_REMEDIATION;
use iron_vault::service_state::ServiceState;
use iron_vault::trusted_path_report::ServicePaths;
use iron_vault_policy::{CredentialKind, Host, Port};
use iron_vault_store::UtcSecond;
use zeroize::Zeroizing;

use super::config_check::read_config;
use super::console::{InputError, OwnerConsole, ProcessConsole};
use super::{Exit, ProviderArg};

/// How long one read or write on the admin socket may wait, so a wedged service or a stalled forwarded socket ends the
/// command instead of hanging it. It bounds only socket calls, so it restarts with every frame: while the owner types,
/// the CLI is not waiting on the socket, so the time spent at a prompt never counts. It is longer than the service's
/// request deadline, which bounds each frame's write once it starts, but not the handler's own work between an owner
/// input and its next frame: that counts here. A command with several slow steps after a prompt sends a notice before
/// each, as `login` does before it redeems the code, so each step gets the whole timeout.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(60);

/// In a protected install only root is an admin principal
/// ([spec §5](../../../../design/iron-vault-specification.md#5-service-and-cli-separation-of-concerns)), so the owner
/// reaches the admin socket through `sudo`.
const SUDO_HINT: &str = "In a protected install only root may use the admin socket: run the command with sudo.";

/// Why no admin response came back. Messages name the socket path and protocol numbers, never request arguments.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Nothing is at the socket path.
    #[error("the Iron Vault service is not running: there is no admin socket at {0}")]
    NoSocket(PathBuf),
    /// A socket is at the path, but no service is listening on it.
    #[error("the Iron Vault service is not running: nothing is listening on the admin socket {0}")]
    NotListening(PathBuf),
    /// The file permissions keep this account off the socket.
    #[error("permission denied connecting to the admin socket {0}. {SUDO_HINT}")]
    PermissionDenied(PathBuf),
    /// Connecting failed for another reason.
    #[error("cannot connect to the admin socket {path}: {source}")]
    Connect {
        /// The admin socket's path.
        path: PathBuf,
        /// What the operating system reported.
        source: io::Error,
    },
    /// The connection failed part-way through the exchange.
    #[error("the connection to the service failed: {0}")]
    Io(io::Error),
    /// The service closed before sending a whole admin response.
    #[error("the service closed the connection without answering")]
    Closed,
    /// The service speaks another protocol version.
    #[error(
        "the CLI and the service versions differ: this CLI speaks admin protocol version {PROTOCOL_VERSION}, the service \
         version {0}; install matching versions"
    )]
    VersionMismatch(u16),
    /// The service sent a frame that does not decode.
    #[error("the service sent a malformed frame: {0}")]
    Malformed(FrameError),
    /// Nothing arrived from the service, or it took nothing, for the socket timeout.
    #[error("the service stopped answering: nothing moved on the admin socket for {} seconds", SOCKET_TIMEOUT.as_secs())]
    TimedOut,
    /// The bundle could not be read from its source or written to its sink.
    #[error("the migration bundle could not be read or written: {0}")]
    BundleFile(io::Error),
    /// The owner input for a prompt was not collected, so the command was cancelled.
    #[error("the command was cancelled: {0}")]
    Input(InputError),
    /// The service sent a frame only the CLI sends, or a result for another command.
    #[error("the service sent an answer that does not fit the request")]
    Unexpected,
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Self::TimedOut,
            _ => Self::Io(error),
        }
    }
}

impl From<FrameError> for ClientError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::UnsupportedVersion(version) => Self::VersionMismatch(version),
            other => Self::Malformed(other),
        }
    }
}

/// Runs `ping` and reports the outcome: the profile on stdout, or what went wrong on stderr.
pub fn ping(socket: Option<&Path>) -> Exit {
    run(socket, AdminRequest::Ping, |response| match response {
        AdminResponse::Ping { profile } => {
            println!(
                "the service is running: {} profile, admin protocol version {PROTOCOL_VERSION}",
                profile_name(profile)
            );
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `status` and prints the report on stdout. Any answer from the service that is not Ready exits with
/// [`Exit::NotReady`], so a script can wait on readiness.
pub fn status(socket: Option<&Path>) -> Exit {
    run(socket, AdminRequest::Status, |response| match response {
        AdminResponse::Status(report) => {
            print!("{}", super::status::render(&report, invoking_user_name));
            if report.state == ServiceState::Ready {
                Exit::Success
            } else {
                Exit::NotReady
            }
        }
        _ => unexpected(),
    })
}

/// Runs `list` and prints one line per credential on stdout. With no vault open the credentials are unknown and the exit
/// is [`Exit::NotReady`], so a script cannot mistake an empty answer for an empty vault.
pub fn list(socket: Option<&Path>) -> Exit {
    run(socket, AdminRequest::List, |response| match response {
        AdminResponse::List { credentials } => {
            print!("{}", super::list::render(credentials.as_deref()));
            if credentials.is_some() { Exit::Success } else { Exit::NotReady }
        }
        _ => unexpected(),
    })
}

/// Runs `lock` and reports the new state. A drain that expired is a success with a warning on stderr: the service is
/// Locked, but the owner must know that a request may still hold secrets.
pub fn lock(socket: Option<&Path>) -> Exit {
    run(socket, AdminRequest::Lock, |response| match response {
        AdminResponse::Lock { cleared, persisted } => {
            println!("locked");
            if !cleared {
                eprintln!("iron-vault: warning: a request still holds secrets in the service's memory; see the service log");
            }
            if !persisted {
                eprintln!(
                    "iron-vault: warning: the lock may not survive a restart: writing the owner-lock file failed or could not be \
                     confirmed. If host unlock is set up, a restart or reboot may open the vault unattended. Don't restart the \
                     service; see its log"
                );
            }
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// One exchange, answering any prompt the service sends from the owner console: `answer` handles a success; an error
/// response and a failed exchange are reported here.
pub(super) fn run(socket: Option<&Path>, request: AdminRequest, answer: impl FnOnce(AdminResponse) -> Exit) -> Exit {
    run_on(socket, request, &mut ProcessConsole::default(), answer)
}

/// [`run`] with the prompts answered from `console`.
pub(super) fn run_on(
    socket: Option<&Path>,
    request: AdminRequest,
    console: &mut impl OwnerConsole,
    answer: impl FnOnce(AdminResponse) -> Exit,
) -> Exit {
    answered(socket, request, console, &mut Bundle::None).map_or_else(|exit| exit, answer)
}

/// One exchange that may move a migration bundle through `bundle`, with the prompts answered from `console`. A success
/// response is returned; an error response and a failed exchange are reported here, and the exit is the error.
pub(super) fn answered(
    socket: Option<&Path>,
    request: AdminRequest,
    console: &mut impl OwnerConsole,
    bundle: &mut Bundle<'_>,
) -> Result<AdminResponse, Exit> {
    let path = socket
        .map_or_else(installation_socket, |path| Ok(path.to_path_buf()))
        .map_err(|e| fail(Exit::Unreachable, &format!("{e:#}")))?;
    match exchange_bundle(&path, request, console, bundle) {
        Ok(AdminResponse::Error { code, message }) => Err(fail(Exit::CommandError, &service_error(code, &message))),
        Ok(response) => Ok(response),
        Err(e) => Err(fail(Exit::Unreachable, &e.to_string())),
    }
}

/// The warning `unlock` and `unlock --recovery` give when removing the owner-lock file failed or could not be confirmed.
const OWNER_LOCK_KEPT: &str = "iron-vault: warning: removing the owner-lock file failed or could not be confirmed, so the next start \
                               may skip host unlock and go to Locked; see the service log";

/// Runs `unlock`, answering the service's passphrase prompt from the owner console, and reports the state it left the
/// service in: Ready on stdout, or the service's error, which names an Unavailable state's redacted reason, on stderr.
pub fn unlock(socket: Option<&Path>) -> Exit {
    run(socket, AdminRequest::Unlock, |response| match response {
        AdminResponse::Unlock { owner_lock_removed } => {
            println!("the vault is unlocked: the service is Ready");
            if !owner_lock_removed {
                eprintln!("{OWNER_LOCK_KEPT}");
            }
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `unlock --recovery`, answering the key and passphrase prompts from the owner console. Ready goes to stdout; a
/// flag set to `0` adds a warning on stderr.
pub fn recovery_unlock(socket: Option<&Path>) -> Exit {
    run(socket, AdminRequest::RecoveryUnlock, |response| match response {
        AdminResponse::RecoveryUnlock {
            owner_lock_removed,
            recorded,
            ..
        } => {
            println!("the vault is unlocked with the recovery key and has a new vault passphrase: the service is Ready");
            if !owner_lock_removed {
                eprintln!("{OWNER_LOCK_KEPT}");
            }
            if !recorded {
                eprintln!(
                    "iron-vault: warning: the key was proved, but the check time was not saved, so recovery reminders still count \
                     from the last recorded check"
                );
            }
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `add`. The service decides what to prompt for, by kind, and each answer comes from the owner console, so the
/// secret never travels as an argument. On success the new record's ID goes to stdout.
pub fn add(socket: Option<&Path>, name: String, kind: CredentialKind, origins: &[(Host, Port)]) -> Exit {
    let request = AdminRequest::Add {
        name: name.clone(),
        kind,
        origins: requested_origins(origins),
    };
    run(socket, request, |response| match response {
        AdminResponse::Add { record_id } => {
            println!("added {name} ({}) as record {record_id}", kind.as_str());
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `add --kind oauth-client`. The definition goes with the request; the service shows what the record will seal,
/// then prompts for the client ID and the client secret, each answered from the owner console. On success the new
/// record's ID goes to stdout.
pub fn add_oauth_client(socket: Option<&Path>, name: String, provider: &ProviderArg) -> Exit {
    let definition = match provider.definition() {
        Ok(definition) => definition,
        Err(message) => return fail(Exit::Usage, &message),
    };
    let request = AdminRequest::AddOAuthClient {
        name: name.clone(),
        definition,
    };
    run(socket, request, |response| match response {
        AdminResponse::Add { record_id } => {
            println!("added {name} (oauth_client) as record {record_id}");
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `replace`. The service shows its own summary of the change as notices, then prompts for the approval passphrase
/// and the new material; each answer comes from the owner console. On success the new record's ID goes to stdout.
pub fn replace(socket: Option<&Path>, name: String, kind: CredentialKind, origins: &[(Host, Port)]) -> Exit {
    let request = AdminRequest::Replace {
        name: name.clone(),
        kind,
        origins: requested_origins(origins),
    };
    run(socket, request, |response| match response {
        AdminResponse::Replace { record_id } => {
            println!("replaced {name} ({}) as record {record_id}", kind.as_str());
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `rm`. The service describes the removal in a notice and prompts for the approval passphrase, answered from the
/// owner console. A name a route still uses is refused with the routes to take out of the config first.
pub fn rm(socket: Option<&Path>, name: String) -> Exit {
    let request = AdminRequest::Rm { name: name.clone() };
    run(socket, request, |response| match response {
        AdminResponse::Success => {
            println!("removed {name}");
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `login`. The service sends the consent URL as a notice, prompts for the address the browser was sent to (not
/// secret, so it is read with echo on), and sends a notice before each slow step; each answer comes from the owner
/// console. On success the verified account, the outcome and the granted scopes go to stdout.
pub fn login(socket: Option<&Path>, arguments: super::LoginArguments) -> Exit {
    let name = arguments.name.clone();
    let request = AdminRequest::Login {
        name: arguments.name,
        client: arguments.client,
        scopes: arguments.scopes,
        origins: requested_origins(&arguments.origins),
        account: arguments.account,
    };
    run(socket, request, |response| match response {
        AdminResponse::Login(result) => {
            print!("{}", signed_in(&name, &result));
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// The `login` success lines: the record, the verified account, its issuer and the outcome, then the granted scopes.
/// The account, the issuer and the scopes are the provider's text shown to a terminal, so control characters are
/// dropped, as `approver list` does with labels.
fn signed_in(name: &str, result: &LoginResult) -> String {
    let scopes = match result.scopes.as_slice() {
        [] => "none reported".to_owned(),
        scopes => scopes.iter().map(|scope| printable(scope)).collect::<Vec<_>>().join(" "),
    };
    format!(
        "signed in {name} as {} ({}): {}\ngranted scopes: {scopes}\n",
        printable(&result.display_name),
        printable(&result.issuer),
        result.outcome.name()
    )
}

/// `text` without control characters.
fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// Runs `approver list` and prints one line per approver on stdout.
pub fn approver_list(socket: Option<&Path>) -> Exit {
    run(socket, AdminRequest::ApproverList, |response| match response {
        AdminResponse::ApproverList { entries } => {
            print!("{}", super::approver_list::render(&entries));
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `recipient list` and prints one line per enrolled recipient on stdout.
pub fn recipient_list(socket: Option<&Path>) -> Exit {
    run(socket, AdminRequest::RecipientList, |response| match response {
        AdminResponse::RecipientList { entries } => {
            print!("{}", super::recipient_list::render(&entries));
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `recipient add`. The service shows its summary and the completion notice, and prompts for the vault passphrase,
/// answered from the owner console; nothing but those notices is printed on success. `host_unlock` enrols the key with the
/// `host-unlock` role.
pub fn recipient_add(socket: Option<&Path>, recipient: String, label: String, host_unlock: bool) -> Exit {
    let request = if host_unlock {
        AdminRequest::RecipientAddHostUnlock { recipient, label }
    } else {
        AdminRequest::RecipientAdd { recipient, label }
    };
    run(socket, request, |response| match response {
        AdminResponse::RecipientAdd { .. } => Exit::Success,
        _ => unexpected(),
    })
}

/// Runs `recipient remove`. The service describes the removal in a notice and prompts for the approval passphrase, answered
/// from the owner console; its closing notice says what removal does not reach, so success prints nothing to stdout.
pub fn recipient_remove(socket: Option<&Path>, recipient: String) -> Exit {
    run(socket, AdminRequest::RecipientRemove { recipient }, |response| match response {
        AdminResponse::RecipientRemove { .. } => Exit::Success,
        _ => unexpected(),
    })
}

/// Runs `approver add`. The service describes the change in a notice, then prompts for an approver's passphrase and the
/// new one, answered from the owner console. Only the new approver ID goes to stdout, so a script can capture it.
pub fn approver_add(socket: Option<&Path>, kind: RequestedSignerKind, label: String) -> Exit {
    run(socket, AdminRequest::ApproverAdd { kind, label }, |response| match response {
        AdminResponse::ApproverAdd { approver, .. } => {
            println!("{approver}");
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// Runs `approver remove`. The service describes the removal in a notice and prompts for an approver's passphrase, answered
/// from the owner console; its closing notice confirms the removal, so success prints nothing to stdout.
pub fn approver_remove(socket: Option<&Path>, approver: [u8; 16]) -> Exit {
    run(socket, AdminRequest::ApproverRemove { approver }, |response| match response {
        AdminResponse::ApproverRemove { .. } => Exit::Success,
        _ => unexpected(),
    })
}

/// Runs `recovery check`, answering the key prompt from the owner console. A success names the vault the key opened and
/// the check time on stdout; when the check record could not be written, stderr says reminders still count from the last
/// recorded check.
pub fn recovery_check(socket: Option<&Path>) -> Exit {
    run(socket, AdminRequest::RecoveryCheck, |response| match response {
        AdminResponse::RecoveryCheck {
            vault_id,
            checked_at,
            recorded,
        } => {
            println!("the recovery key opens vault {vault_id}: checked {}", check_time(checked_at));
            if !recorded {
                eprintln!(
                    "iron-vault: warning: the check time was not saved, so recovery reminders still count from the last recorded check"
                );
            }
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// The check time as the record writes it, or the raw seconds for a time outside its range.
fn check_time(unix_seconds: u64) -> String {
    UtcSecond::from_unix_seconds(unix_seconds).map_or_else(|_| format!("{unix_seconds} seconds since the epoch"), |t| t.to_string())
}

/// The parsed origins as the request carries them.
fn requested_origins(origins: &[(Host, Port)]) -> Vec<RequestedOrigin> {
    let requested = origins.iter().map(|(host, port)| RequestedOrigin {
        host: host.to_string(),
        port: *port,
    });
    requested.collect()
}

/// Runs `config approve` on the bytes of `file`. The service shows its own summary as notices and prompts for the
/// confirmation and the approval passphrase; the CLI computes no summary or digest of its own. A file longer than
/// [`MAX_CONFIG_LEN`](iron_vault::admin::protocol::MAX_CONFIG_LEN) is refused before anything is sent. No diagnostic quotes the file's bytes.
pub fn config_approve(socket: Option<&Path>, file: &Path) -> Exit {
    let config = match read_config(file) {
        Ok(config) => config,
        Err(message) => return fail(Exit::Usage, &message),
    };
    run(socket, AdminRequest::ConfigApprove(config), |response| match response {
        AdminResponse::ConfigApprove(result) => {
            print!("{}", approved(&result));
            Exit::Success
        }
        _ => unexpected(),
    })
}

/// What a completed approval prints: the committed version with the digest, then the summary headline.
fn approved(result: &ApprovalResult) -> String {
    format!(
        "approved version {} ({})\n{}\n",
        result.version,
        digest_text(&result.digest),
        result.headline
    )
}

/// Reports [`ClientError::Unexpected`] on stderr and exits 3: the service answered with a frame that does not fit the
/// request.
pub(super) fn unexpected() -> Exit {
    fail(Exit::Unreachable, &ClientError::Unexpected.to_string())
}

/// The account this CLI runs as, for `status`'s development profile line; its uid when `/etc/passwd` does not name it.
fn invoking_user_name() -> String {
    let accounts = Accounts::read().ok();
    let uid = accounts
        .as_ref()
        .and_then(|accounts| ProfileEnv::from_process(accounts).ok())
        .map(|env| env.invoking_uid);
    match (accounts, uid) {
        (Some(accounts), Some(uid)) => accounts.name(uid).map_or_else(|| format!("uid {uid}"), str::to_owned),
        _ => "this user".to_owned(),
    }
}

/// Sends `request` to the admin socket at `path`, answers the service's prompts from `console`, and returns the
/// service's admin response. For a command that moves a migration bundle, `bundle` takes the bundle data frames the
/// service sends, or supplies the ones sent after the request; [`Bundle::None`] for any other.
pub fn exchange_bundle(
    path: &Path,
    request: AdminRequest,
    console: &mut impl OwnerConsole,
    bundle: &mut Bundle<'_>,
) -> Result<AdminResponse, ClientError> {
    let mut stream = connect(path)?;
    stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
    stream.set_write_timeout(Some(SOCKET_TIMEOUT))?;
    converse(&mut stream, request, console, bundle)
}

/// The migration bundle side of one exchange
/// ([migration bundle: transfer](../../../../design/migration-bundle.md#transfer)). The bundle is ciphertext and public
/// metadata, so the CLI holds it in no clearing buffer.
pub enum Bundle<'a> {
    /// The exchange moves no bundle, so a bundle data frame is out of turn.
    None,
    /// `export`: the service's bundle data frames are written to `sink` until the empty one.
    Receive {
        /// Where the bundle bytes go.
        sink: &'a mut dyn Write,
        /// How much arrived so far.
        received: Received,
    },
    /// `import`: the bundle is read from this source and sent right after the request, then the empty frame.
    Send(&'a mut dyn Read),
}

/// How much of a bundle a [`Bundle::Receive`] took in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Received {
    /// The bundle bytes written to the sink, for the caller to check against the result's byte count.
    pub bytes: u64,
    /// `true` if and only if the empty bundle data frame arrived, so the bundle is whole.
    pub ended: bool,
}

impl<'a> Bundle<'a> {
    /// A bundle that is received into `sink`.
    pub fn receiving(sink: &'a mut dyn Write) -> Self {
        Self::Receive {
            sink,
            received: Received::default(),
        }
    }

    /// What a receiving bundle has taken in so far; `None` for any other.
    pub fn received(&self) -> Option<Received> {
        match self {
            Self::Receive { received, .. } => Some(*received),
            _ => None,
        }
    }

    /// Writes a bundle data frame's bytes to the sink. A frame after the end, or in an exchange that does not receive a
    /// bundle, is out of turn.
    fn accept(&mut self, chunk: &BundleChunk) -> Result<(), ClientError> {
        match self {
            Self::Receive { sink, received } if !received.ended => {
                sink.write_all(chunk.bytes()).map_err(ClientError::BundleFile)?;
                received.bytes = received
                    .bytes
                    .saturating_add(u64::try_from(chunk.bytes().len()).unwrap_or(u64::MAX));
                received.ended = chunk.is_end();
                Ok(())
            }
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Sends the bundle to be sent, if any, as the request's follow-up. The outer error is the source failing; the inner is
    /// the socket failing, which `converse` weighs against any response already waiting.
    fn send(&mut self, stream: &mut impl Write) -> Result<io::Result<()>, ClientError> {
        match self {
            Self::Send(source) => send_bundle(stream, source),
            _ => Ok(Ok(())),
        }
    }
}

/// Sends `source` as full bundle data frames, then the empty one that ends the bundle. It stops at the first socket
/// failure and returns it, so a service that refused the request and closed is not written to further.
fn send_bundle(stream: &mut impl Write, source: &mut dyn Read) -> Result<io::Result<()>, ClientError> {
    let limit = u64::try_from(MAX_BODY_LEN).unwrap_or(u64::MAX);
    loop {
        let mut chunk = Vec::with_capacity(MAX_BODY_LEN);
        Read::take(&mut *source, limit)
            .read_to_end(&mut chunk)
            .map_err(ClientError::BundleFile)?;
        let sent = send_bundle_chunk(stream, &chunk);
        if sent.is_err() || chunk.is_empty() {
            return Ok(sent);
        }
    }
}

/// Sends `bytes` as one bundle data frame; empty `bytes` is the frame that ends the bundle.
fn send_bundle_chunk(stream: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(HEADER_LEN + bytes.len());
    protocol::encode_bundle_data(bytes, &mut frame).map_err(io::Error::other)?;
    stream.write_all(&frame)
}

/// The exchange on a connected stream: the request and the bundle sent after it, one owner input for each prompt, the
/// bundle received, then the admin response.
fn converse(
    stream: &mut UnixStream,
    request: AdminRequest,
    console: &mut impl OwnerConsole,
    bundle: &mut Bundle<'_>,
) -> Result<AdminResponse, ClientError> {
    let mut sent = send_request(stream, request);
    if sent.is_ok() {
        sent = bundle.send(stream)?;
    }
    loop {
        // A refusing or busy service writes its answer and closes without reading, and a service whose prompt deadline
        // passed closes while the owner types, so a write may fail with a reset or broken pipe while an answer waits to
        // be read. The write error is reported only when nothing arrives.
        let frame = match (read_frame(stream), sent) {
            (Err(ClientError::Closed | ClientError::Io(_)), Err(e)) => return Err(e.into()),
            (received, _) => received?,
        };
        sent = match frame {
            Frame::Response(response) => return Ok(response),
            Frame::Prompt(prompt) => send_answer(stream, console.answer(&prompt).map_err(ClientError::Input)?),
            // A notice or a reveal comes only after the service has read the request, so the request was sent.
            Frame::Notice(notice) => Ok(console.notice(&notice.text).map_err(ClientError::Input)?),
            Frame::Reveal(secret) => Ok(console.reveal(&secret).map_err(ClientError::Input)?),
            Frame::BundleData(chunk) => Ok(bundle.accept(&chunk)?),
            Frame::Request(_) | Frame::OwnerInput(_) | Frame::Switch => return Err(ClientError::Unexpected),
        };
    }
}

/// This installation's admin socket: `admin.sock` in its deployment profile's runtime directory.
fn installation_socket() -> anyhow::Result<PathBuf> {
    let env = ProfileEnv::from_process(&Accounts::read()?)?;
    let paths = ServicePaths::for_profile(DeploymentProfile::current(), &env).context("cannot locate the admin socket")?;
    paths
        .runtime_dir
        .map(|dir| dir.join(ADMIN_SOCKET_NAME))
        .context("this deployment names no runtime directory for the admin socket")
}

/// Connects to the admin socket at `path`, naming the usual failures: no socket, nothing listening, or permission denied.
fn connect(path: &Path) -> Result<UnixStream, ClientError> {
    UnixStream::connect(path).map_err(|source| match source.kind() {
        io::ErrorKind::NotFound => ClientError::NoSocket(path.to_path_buf()),
        io::ErrorKind::ConnectionRefused => ClientError::NotListening(path.to_path_buf()),
        io::ErrorKind::PermissionDenied => ClientError::PermissionDenied(path.to_path_buf()),
        _ => ClientError::Connect {
            path: path.to_path_buf(),
            source,
        },
    })
}

/// Sends `request` as one admin request frame.
fn send_request(stream: &mut UnixStream, request: AdminRequest) -> io::Result<()> {
    let mut bytes = Vec::new();
    protocol::encode(&Frame::Request(request), &mut bytes).map_err(io::Error::other)?;
    stream.write_all(&bytes)
}

/// Sends the owner's answer to a prompt: owner input, or a switch frame, which carries nothing typed.
fn send_answer(stream: &mut UnixStream, answer: PromptAnswer) -> io::Result<()> {
    match answer {
        PromptAnswer::OwnerInput(input) => send_input(stream, input),
        PromptAnswer::Switch => {
            let mut bytes = Vec::with_capacity(HEADER_LEN);
            protocol::encode(&Frame::Switch, &mut bytes).map_err(io::Error::other)?;
            stream.write_all(&bytes)
        }
    }
}

/// Sends `input` as one owner-input frame. The frame holds the value, so it is built in a clearing buffer sized for it
/// up front, which never reallocates.
fn send_input(stream: &mut UnixStream, input: OwnerInput) -> io::Result<()> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(HEADER_LEN + input.expose_secret().len()));
    protocol::encode(&Frame::OwnerInput(input), &mut bytes).map_err(io::Error::other)?;
    stream.write_all(&bytes)
}

/// Reads one frame, asking the socket for no more bytes than the decoder needs: a service that closed on unsent
/// input may reset the connection after its last frame. A reveal frame holds a secret, so every frame is read into a
/// clearing buffer sized once for the largest frame, which never reallocates and leaves no copy behind.
fn read_frame(stream: &mut impl Read) -> Result<Frame, ClientError> {
    let mut buffer = Zeroizing::new(vec![0; HEADER_LEN + MAX_BODY_LEN]);
    let mut filled = 0;
    loop {
        let needed = match protocol::decode(buffer.get(..filled).unwrap_or_default())? {
            Decoded::Frame { frame, .. } => return Ok(frame),
            Decoded::NeedMore(needed) => needed,
        };
        // The decoder never asks past the largest frame, which the buffer holds.
        let window = buffer
            .get_mut(filled..filled.saturating_add(needed))
            .ok_or(ClientError::Malformed(FrameError::BodyTooLong))?;
        match stream.read(window) {
            Ok(0) => return Err(ClientError::Closed),
            Ok(read) => filled += read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// An error response for the owner: its code, the service's message, and what to do about the codes the owner can
/// act on.
fn service_error(code: ErrorCode, message: &str) -> String {
    let hint = match code {
        ErrorCode::NotAdminPrincipal => Some(SUDO_HINT.to_owned()),
        ErrorCode::UnsupportedVersion => Some("The CLI and the service versions differ; install matching versions.".to_owned()),
        ErrorCode::MemoryUnprotected => Some(format!(
            "A protected or container install opens or creates a vault only once its memory is locked against swap: \
             {MEMLOCK_REMEDIATION}. Then restart the systemd service, or run `docker compose up -d` under Docker Compose."
        )),
        _ => None,
    };
    let line = format!("the service answered error {} ({}): {message}", code as u16, code.name());
    match hint {
        Some(hint) => format!("{line}\n{hint}"),
        None => line,
    }
}

/// The deployment profile's name, as `ping` prints it.
fn profile_name(profile: DeploymentProfile) -> &'static str {
    match profile {
        DeploymentProfile::Protected => "protected",
        DeploymentProfile::Development => "development",
        DeploymentProfile::Container => "container",
    }
}

/// Prints `iron-vault: <message>` on stderr and returns `exit`.
pub(super) fn fail(exit: Exit, message: &str) -> Exit {
    eprintln!("iron-vault: {message}");
    exit
}

#[cfg(test)]
mod tests;
