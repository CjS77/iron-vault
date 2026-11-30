// SPDX-License-Identifier: MPL-2.0
//! A real service on an empty state directory, driven over the admin socket by the recipient command tests: `init`,
//! `unlock`, and a snapshot of every state file's bytes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::WAIT;
use super::approval_harness::{CONFIRM, approve_request, converse, error_code, mkdir, read_frame, send, spawn_admin};
use super::proxy_harness::TempDir;
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, Frame, OwnerInput};
use iron_vault::config_check::UpstreamSettings;
use iron_vault::deployment::{DeploymentProfile, PasswdSource};
use iron_vault::hardening::{CoreDumps, HardeningReport, MemoryProtection};
use iron_vault::path_metadata::invoking_user;
use iron_vault::service_context::{ServiceContext, ServiceSetup};
use iron_vault::service_state::{FailureReason, ServiceState};
use iron_vault::socket_activation::PassedSockets;
use iron_vault::trusted_path_report::ServicePaths;
use iron_vault_store::{OsFs, RecipientEntry, StoreFs};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

pub const VAULT_PASSPHRASE: &str = "LIST-vault-passphrase-41c7";
pub const APPROVAL_PASSPHRASE: &str = "LIST-approval-passphrase-9d2e";

/// Empty state and config directories in a temporary directory that is also the runtime directory.
pub struct Fixture {
    dir: TempDir,
}

impl Fixture {
    pub fn new() -> Self {
        let dir = TempDir::new();
        mkdir(&dir.path().join("state"));
        mkdir(&dir.path().join("etc"));
        Self { dir }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Starts the service as `serve` does, without systemd sockets: Locked, waiting for an unlock or an init.
    pub fn start(&self) -> Arc<ServiceContext> {
        self.start_with(UpstreamSettings::new(DeploymentProfile::Development, invoking_user().unwrap()))
    }

    /// [`start`](Self::start) with `upstream` settings, such as a pinned test CA for a mock upstream.
    pub fn start_with(&self, upstream: UpstreamSettings) -> Arc<ServiceContext> {
        Arc::new(self.context(upstream, OsFs))
    }

    /// [`start_with`](Self::start_with), with every vault and config file going through `fs`.
    pub fn start_on<F: StoreFs + Send + Sync + 'static>(&self, upstream: UpstreamSettings, fs: F) -> Arc<ServiceContext<F>> {
        Arc::new(self.context(upstream, fs))
    }

    /// [`start`](Self::start) with the `tpm` approver kind offered through the helper socket at `socket`.
    pub fn start_offering_tpm(&self, socket: &Path) -> Arc<ServiceContext> {
        let upstream = UpstreamSettings::new(DeploymentProfile::Development, invoking_user().unwrap());
        Arc::new(self.context(upstream, OsFs).with_tpm_socket(socket.to_owned()))
    }

    fn context<F: StoreFs + Send + Sync + 'static>(&self, upstream: UpstreamSettings, fs: F) -> ServiceContext<F> {
        let paths = ServicePaths {
            profile: DeploymentProfile::Development,
            owner: invoking_user().unwrap(),
            config: self.path("etc/config.toml"),
            state_dir: self.path("state"),
            runtime_dir: Some(self.dir.path().to_path_buf()),
        };
        let locks = super::approval_harness::service_locks(&paths);
        let provisional = locks.unverified_listeners(&fs);
        let setup = ServiceSetup {
            accounts: PasswdSource::new(Path::new("/dev/null"), &paths, Path::new("/nonexistent")).unwrap(),
            paths,
            fs,
            upstream,
            hardening: HardeningReport {
                core_dumps: CoreDumps::Disabled,
                memory: MemoryProtection::Unsupported,
            },
            log: iron_vault::logging::LogSwitch::stdout_for_tests(invoking_user().unwrap()).unwrap(),
        };
        ServiceContext::start(locks, setup, &provisional, PassedSockets::default()).unwrap()
    }

    /// Every file of the state directory with its bytes.
    pub fn state_files(&self) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(self.path("state"))
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_type().unwrap().is_file())
            .map(|entry| (entry.file_name().to_string_lossy().into_owned(), fs::read(entry.path()).unwrap()))
            .collect()
    }
}

/// Sends `request` and answers the prompts in turn with `answers`; the notices and reveals are not needed here, except
/// that the recovery key shown by `init` is returned.
pub async fn exchange<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    request: AdminRequest,
    answers: &[&[u8]],
) -> (AdminResponse, Vec<String>) {
    let (path, stop, task) = spawn_admin(service);
    let mut stream = UnixStream::connect(path).await.unwrap();
    send(&mut stream, &Frame::Request(request)).await;
    let (mut answers, mut reveals) = (answers.iter(), Vec::new());
    let response = loop {
        match read_frame(&mut stream).await {
            Frame::Response(response) => break response,
            Frame::Notice(_) => {}
            Frame::Reveal(secret) => reveals.push(String::from_utf8(secret.expose_secret().to_vec()).unwrap()),
            Frame::Prompt(_) => {
                let answer = answers.next().expect("a prompt beyond the answers given");
                send(&mut stream, &Frame::OwnerInput(OwnerInput::new(Zeroizing::new(answer.to_vec())))).await;
            }
            other => panic!("unexpected frame {other:?}"),
        }
    };
    let _ = stop.send(());
    task.await.unwrap();
    (response, reveals)
}

/// Initializes the vault and returns the recovery key shown.
pub async fn init<F: StoreFs + Send + Sync + 'static>(service: &Arc<ServiceContext<F>>) -> String {
    let (vault, approval) = (VAULT_PASSPHRASE.as_bytes(), APPROVAL_PASSPHRASE.as_bytes());
    let (response, reveals) = exchange(
        service,
        AdminRequest::Init { host_unlock: false },
        &[vault, vault, approval, approval, b"yes"],
    )
    .await;
    assert!(matches!(response, AdminResponse::Init { .. }), "{response:?}");
    reveals.into_iter().next().unwrap()
}

pub async fn unlock<F: StoreFs + Send + Sync + 'static>(service: &Arc<ServiceContext<F>>) {
    let (response, _) = exchange(service, AdminRequest::Unlock, &[VAULT_PASSPHRASE.as_bytes()]).await;
    assert!(matches!(response, AdminResponse::Unlock { .. }), "{response:?}");
}

pub async fn list(service: &Arc<ServiceContext>) -> AdminResponse {
    exchange(service, AdminRequest::RecipientList, &[]).await.0
}

pub fn listed(response: AdminResponse) -> Vec<RecipientEntry> {
    match response {
        AdminResponse::RecipientList { entries } => entries,
        other => panic!("expected the recipient list, got {other:?}"),
    }
}

pub fn refusal(response: AdminResponse) -> (ErrorCode, String) {
    match response {
        AdminResponse::Error { code, message } => (code, message),
        other => panic!("expected an error, got {other:?}"),
    }
}

/// An initialized, unlocked service.
pub async fn ready(fixture: &Fixture) -> (Arc<ServiceContext>, String) {
    let service = fixture.start();
    let recovery_key = init(&service).await;
    unlock(&service).await;
    (service, recovery_key)
}

/// What `busy` says for the commands that end as `recipient list` does.
pub const INVENTORY_BUSY: &str = "another operation is running; try again shortly";

/// What `busy` says for the commands that need migration authorization.
pub const MIGRATION_BUSY: &str = "an approval, a vault write, an init, a reload, a config check or another migration is running; try again";

/// The config the waiting approval proposes: servable, and not the one in force.
const PROPOSED: &str = "schema_version = 1\n# proposed\n";

/// The refusal of `command` in `state`, as its message names the state.
pub fn wrong_state(command: &str, state: &str) -> (ErrorCode, String) {
    let message = format!("`{command}` is allowed only while the service is Ready; it is {state}");
    (ErrorCode::WrongState, message)
}

/// Moves a Ready `service` to Unavailable (policy invalid), where `config approve` is allowed and a vault change is not.
pub async fn invalidate_policy(fixture: &Fixture, service: &Arc<ServiceContext>) {
    fs::write(fixture.path("etc/config.toml"), "schema_version = 1\n# edited after approval\n").unwrap();
    assert_eq!(service.reload().await, Ok(ServiceState::Unavailable(FailureReason::PolicyInvalid)));
}

/// Sends `request` to the admin socket at `path` and returns its refusal. Panics if it takes longer than [`WAIT`], or if
/// a prompt, a notice or a reveal comes first.
pub async fn refused_at_once(path: &Path, request: AdminRequest) -> (ErrorCode, String) {
    let exchanged = async {
        let mut stream = UnixStream::connect(path).await.unwrap();
        send(&mut stream, &Frame::Request(request)).await;
        converse(&mut stream, &[]).await
    };
    let exchanged = tokio::time::timeout(WAIT, exchanged).await.expect("the request was not answered");
    assert!(exchanged.prompts.is_empty() && exchanged.notices.is_empty(), "{exchanged:?}");
    refusal(exchanged.response)
}

/// A `config approve` waiting at its confirmation. It holds the service-wide lock but not the context's mutex.
pub struct WaitingApproval {
    stream: UnixStream,
    path: PathBuf,
}

impl WaitingApproval {
    /// Starts the approval on the admin socket at `path` and waits until it asks for its confirmation.
    pub async fn start(path: &Path) -> Self {
        let mut stream = UnixStream::connect(path).await.unwrap();
        send(&mut stream, &approve_request(PROPOSED)).await;
        loop {
            match read_frame(&mut stream).await {
                Frame::Prompt(prompt) if prompt.label.contains(CONFIRM) => break,
                Frame::Notice(_) => {}
                other => panic!("unexpected frame {other:?}"),
            }
        }
        let path = path.to_owned();
        Self { stream, path }
    }

    /// Shows that the approval still holds the service-wide lock, as a second one is `busy`, then declines it.
    pub async fn decline_while_held(mut self) {
        let Frame::Request(second) = approve_request(PROPOSED) else {
            panic!("`config approve` is a request");
        };
        assert_eq!(refused_at_once(&self.path, second).await.0, ErrorCode::Busy);
        let no = OwnerInput::new(Zeroizing::new(b"no".to_vec()));
        send(&mut self.stream, &Frame::OwnerInput(no)).await;
        assert_eq!(error_code(&converse(&mut self.stream, &[]).await.response), ErrorCode::Declined);
    }
}
