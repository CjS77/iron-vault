// SPDX-License-Identifier: MPL-2.0
//! The `config approve` test harness: a vault holding `fx_key` with a software approver, a running service context on it
//! (over the real filesystem or any [`StoreFs`]), the admin conversation that drives `config approve`, and a captured
//! log that must never hold an approval passphrase.
//!
//! The vault is built in a temporary directory that is also the runtime directory, with its base config approved as
//! version 1. The service account is the test's own uid.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use super::mock_upstream::{MockUpstream, Reply, TestCa};
use super::proxy_harness::{CallerRequest, Response, TOKEN_BYTES, TOKEN_HEADER, TempDir, Via, WAIT, token_hash};
use super::tpm_helper::{test_signer_socket, with_test_tpm_socket};
use iron_vault::admin::ADMIN_SOCKET_NAME;
use iron_vault::admin::dispatch::Handlers;
use iron_vault::admin::principal::AdminPrincipals;
use iron_vault::admin::protocol::{
    self, AdminRequest, AdminResponse, Decoded, ErrorCode, Frame, OwnerInput, Prompt, ProposedConfig, RevealedSecret, StatusReport,
    VaultStatus,
};
use iron_vault::admin::server::{AdminServer, Limits};
use iron_vault::admin::socket::AdminSocket;
use iron_vault::clock::{SystemClock, TestClock, WallClock};
use iron_vault::config_check::UpstreamSettings;
use iron_vault::deployment::{DeploymentProfile, PasswdSource};
use iron_vault::hardening::{CoreDumps, HardeningReport, MemoryProtection};
use iron_vault::logging::LogSwitch;
use iron_vault::path_metadata::invoking_user;
use iron_vault::service_context::{ServiceContext, ServiceLocks, ServiceSetup, StartError};
use iron_vault::service_state::ServiceState;
use iron_vault::service_state::UnavailableReason;
use iron_vault::serving_snapshot::SnapshotHolder;
use iron_vault::socket_activation::PassedSockets;
use iron_vault::trusted_path::ExpectedOwner;
use iron_vault::trusted_path_report::ServicePaths;
use iron_vault_kinds::CredentialMaterial;
use iron_vault_store::{
    ApprovalPassphrase, ApprovalState, ApprovalStorage, ApproverId, ApproverLabel, ApproverPublicKey, ConfigDigest, ConfigDirLock,
    LockError, OsFs, PendingConfig, PermittedOrigins, PinnedApprover, RecordId, SignatureAlgorithm, SignerKind, SoftwareSigner,
    StateDirLock, StateFileName, StoreFs, UtcSecond, Vault, VaultIdentity, open_signer_key, seal_signer_key_for_tests, write_signer_key,
};
use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing_subscriber::fmt::MakeWriter;
use zeroize::Zeroizing;

pub const IDENTITY: &str = "AGE-SECRET-KEY-1QYPQXPQ9QCRSSZG2PVXQ6RS0ZQG3YYC5Z5TPWXQERGD3C8G7RUSQGPQYEE";
/// The approval passphrase, and a wrong one; distinctive, so a search of the logs cannot match anything else.
pub const APPROVAL_PASSPHRASE: &str = "APPROVAL-correct-3e8b";
pub const WRONG_PASSPHRASE: &str = "APPROVAL-wrong-6f04";
pub const CONFIRM: &str = "Approve this config as version";

pub fn identity() -> VaultIdentity {
    VaultIdentity::from_secret(IDENTITY)
}

pub fn approval_passphrase(text: &str) -> ApprovalPassphrase {
    ApprovalPassphrase::new(SecretString::from(text)).unwrap()
}

pub fn mkdir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

/// A vault holding `fx_key` with a software approver, in a temporary directory that is also the runtime directory, and
/// the base config approved as version 1. No lock is held between steps, so a step that takes one waits out a lock the
/// last step dropped but a child mid-exec still shares ([`LOCK_PATIENCE`]).
pub struct Fixture {
    dir: TempDir,
    ca: TestCa,
    upstream: MockUpstream,
}

impl Fixture {
    pub async fn new() -> Self {
        Self::with_reply(Reply::Respond {
            status: 200,
            headers: Vec::new(),
            body: b"ok".to_vec(),
        })
        .await
    }

    /// [`new`](Self::new) with an upstream that answers every request with `reply`.
    pub async fn with_reply(reply: Reply) -> Self {
        let dir = TempDir::new();
        mkdir(&dir.path().join("state"));
        mkdir(&dir.path().join("etc"));
        let ca = TestCa::new("approve test CA");
        let upstream = MockUpstream::start(&ca, reply).await;
        let fixture = Self { dir, ca, upstream };
        let mut state = fixture.create_vault();
        fixture.approve_through_store(&mut state, &fixture.config("fx"));
        fixture
    }

    /// The vault, its approver key envelope and the approval state pinning its key.
    pub fn create_vault(&self) -> ApprovalState {
        let lock = self.state_lock();
        let mut vault = Vault::create(&lock, &OsFs, identity()).unwrap();
        let port = self.upstream.port().to_string().parse().unwrap();
        let origins = PermittedOrigins::new([("localhost".parse().unwrap(), port)].into()).unwrap();
        let material = CredentialMaterial::Static { key: "fx-secret".into() };
        vault.add(&lock, &OsFs, "fx_key".parse().unwrap(), material, origins).unwrap();
        let (key, pinned) = SoftwareSigner::generate().unwrap();
        let sealed = seal_signer_key_for_tests(&key, &approval_passphrase(APPROVAL_PASSPHRASE)).unwrap();
        let approver = PinnedApprover::for_tests(pinned);
        write_signer_key(&lock, &OsFs, approver.id(), &sealed).unwrap();
        vault.create_approval_state(&lock, &OsFs, approver).unwrap().0
    }

    /// The ID of the one approver the vault pins. Read under the state-directory lock, so call it before the service
    /// starts.
    pub fn approver_id(&self) -> ApproverId {
        let lock = self.state_lock();
        let (vault, _) = Vault::open(&lock, &OsFs, identity()).unwrap();
        vault.load_approval_state(&lock, &OsFs).unwrap().approvers()[0].id()
    }

    /// Enrolls a second software approver labelled `label`, enrolled at `enrolled_at` and sealed under `passphrase`, beside the
    /// one `init` pinned, and returns its ID. Call it before the service starts, which holds the state-directory lock.
    pub fn enroll_second_approver(&self, label: &str, passphrase: &str, enrolled_at: UtcSecond) -> ApproverId {
        let lock = self.state_lock();
        let (vault, _) = Vault::open(&lock, &OsFs, identity()).unwrap();
        let mut state = vault.load_approval_state(&lock, &OsFs).unwrap();
        let (key, pinned) = SoftwareSigner::generate().unwrap();
        let sealed = seal_signer_key_for_tests(&key, &approval_passphrase(passphrase)).unwrap();
        let id = ApproverId::generate();
        write_signer_key(&lock, &OsFs, id, &sealed).unwrap();
        let approver = PinnedApprover::software_for_tests(id, pinned, ApproverLabel::new(label).unwrap(), enrolled_at);
        state.enroll_approver(&lock, &OsFs, &identity(), approver).unwrap();
        id
    }

    /// Enrolls a `tpm` approver labelled `label` with a P-256 key and a stand-in key blob, beside the approvers already
    /// pinned, and returns its ID. Call it before the service starts.
    pub fn enroll_tpm_approver(&self, label: &str) -> ApproverId {
        let lock = self.state_lock();
        let (vault, _) = Vault::open(&lock, &OsFs, identity()).unwrap();
        let mut state = vault.load_approval_state(&lock, &OsFs).unwrap();
        let point = p256::ecdsa::SigningKey::from_slice(&[7; 32])
            .unwrap()
            .verifying_key()
            .to_encoded_point(false);
        let key = ApproverPublicKey::new(SignatureAlgorithm::EcdsaP256, point.as_bytes().to_vec()).unwrap();
        let id = ApproverId::generate();
        let label = ApproverLabel::new(label).unwrap();
        let approver = PinnedApprover::new(id, SignerKind::Tpm, key, label, UtcSecond::EPOCH).unwrap();
        state.enroll_approver(&lock, &OsFs, &identity(), approver).unwrap();
        fs::write(
            self.path(&format!("state/approver-{id}.tpm")),
            b"a blob for the source machine's TPM",
        )
        .unwrap();
        id
    }

    fn state_lock(&self) -> StateDirLock {
        state_dir_lock(&self.path("state"))
    }

    /// Approves and publishes `config` through the store's transaction, as `config approve` would.
    pub fn approve_through_store(&self, state: &mut ApprovalState, config: &str) {
        let state_dir = self.state_lock();
        let config_dir = config_dir_lock(&self.path("etc"));
        let identity = identity();
        let storage = ApprovalStorage {
            state_dir: &state_dir,
            config_dir: &config_dir,
            identity: &identity,
            fs: &OsFs,
        };
        let envelope = iron_vault_store::read_signer_key(&state_dir, &OsFs, state.approvers()[0].id()).unwrap();
        let signer = open_signer_key(&envelope, &approval_passphrase(APPROVAL_PASSPHRASE), state.approvers()).unwrap();
        let holder = SnapshotHolder::refusing(UnavailableReason::Checking);
        let pending = PendingConfig::write(&storage, config.as_bytes().to_vec()).unwrap();
        let prepared = pending.prepare(&storage, state, signer).unwrap();
        prepared.commit(&storage, &holder.pause()).unwrap();
    }

    /// The upstream every route of [`config`](Self::config) forwards to.
    pub fn upstream(&self) -> &MockUpstream {
        &self.upstream
    }

    /// The CA the service pins for upstreams, so a second test upstream it issues is trusted too.
    pub fn ca(&self) -> &TestCa {
        &self.ca
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The record file of record `id` in the state directory, found by its ID whatever its digest prefix, if there is one.
    pub fn record_file(&self, id: &RecordId) -> Option<PathBuf> {
        fs::read_dir(self.path("state"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .find(|name| StateFileName::record_parts(name).is_some_and(|(file_id, _)| file_id == *id))
            .map(|name| self.path(&format!("state/{name}")))
    }

    /// The service's two config files, `config.toml` then `config.toml.sig`.
    pub fn published_pair(&self) -> [Vec<u8>; 2] {
        ["config.toml", "config.toml.sig"].map(|file| fs::read(self.path(&format!("etc/{file}"))).unwrap())
    }

    /// Writes `pair` back over the service's two config files, as someone rolling back an approval would.
    pub fn put_back(&self, pair: &[Vec<u8>; 2]) {
        ["config.toml", "config.toml.sig"]
            .iter()
            .zip(pair)
            .for_each(|(file, bytes)| fs::write(self.path(&format!("etc/{file}")), bytes).unwrap());
    }

    /// The passwd file the service reads its accounts from at each activation.
    pub fn passwd_file(&self) -> PathBuf {
        self.path("passwd")
    }

    /// Replaces the service's passwd file with `passwd`; the service reads it at its next activation.
    pub fn set_accounts(&self, passwd: &str) {
        fs::write(self.passwd_file(), passwd).unwrap();
    }

    pub fn socket(&self) -> PathBuf {
        self.path("proxy.sock")
    }

    /// The config with the Unix listener `local`, its token caller granted the route `route` on `fx_key`.
    pub fn config(&self, route: &str) -> String {
        self.config_with(route, "fx_key")
    }

    pub fn config_with(&self, route: &str, credential: &str) -> String {
        format!(
            r#"schema_version = 1

[listeners.local]
unix_socket = "{socket}"
token_header = "{TOKEN_HEADER}"

[callers.agent]
listener = "local"
token_hash = "{hash}"
routes = ["{route}"]

[routes.{route}]
prefix = "/{route}"
upstream = "https://localhost:{port}/v1"
ca_file = "/etc/iron-vault/ca/test.pem"
credential = "{credential}"
slot = {{ header = "X-Api-Key" }}
methods = ["GET"]
paths = ["/**"]
rate_limit = {{ requests = 100000, per_seconds = 1, burst = 100000 }}
"#,
            socket = self.socket().display(),
            hash = token_hash(TOKEN_BYTES),
            port = self.upstream.port(),
        )
    }

    /// Starts the service on this fixture's directories, over the real filesystem, and enters Checking with the vault
    /// identity.
    pub async fn start(&self) -> Arc<ServiceContext> {
        self.start_on(OsFs).await
    }

    /// [`start`](Self::start) with every vault and config file going through `fs`.
    pub async fn start_on<F: StoreFs + Send + Sync + 'static>(&self, fs: F) -> Arc<ServiceContext<F>> {
        self.start_logging(fs, LogSwitch::stdout_for_tests(invoking_user().unwrap()).unwrap())
            .await
    }

    /// [`start_on`](Self::start_on), with the service moving its log through `log`.
    pub async fn start_logging<F: StoreFs + Send + Sync + 'static>(&self, fs: F, log: LogSwitch) -> Arc<ServiceContext<F>> {
        self.start_clocked(fs, log, Arc::new(SystemClock)).await
    }

    /// [`start`](Self::start), checked to have reached Ready, with the service reading the time from `clock`.
    pub async fn ready_at(&self, clock: Arc<TestClock>) -> Arc<ServiceContext> {
        let log = LogSwitch::stdout_for_tests(invoking_user().unwrap()).unwrap();
        let service = self.start_clocked(OsFs, log, clock).await;
        assert_eq!(service.state().await, ServiceState::Ready);
        service
    }

    async fn start_clocked<F: StoreFs + Send + Sync + 'static>(
        &self,
        fs: F,
        log: LogSwitch,
        clock: Arc<dyn WallClock>,
    ) -> Arc<ServiceContext<F>> {
        let service = self.start_as(fs, log, DeploymentProfile::Development, super::unprotected_memory());
        enter_checking(service, clock).await
    }

    /// [`ready`](Self::ready), with the local account `account` standing for the test's own uid, so a peer caller naming
    /// it is recognised on the connections this test makes.
    pub async fn ready_with_peer(&self, account: &str) -> Arc<ServiceContext> {
        self.ready_with_accounts(&passwd_line(account, invoking_user().unwrap().uid)).await
    }

    /// [`ready`](Self::ready), with the service's passwd file ([`passwd_file`](Self::passwd_file)) holding `passwd`.
    ///
    /// A peer caller may not be the service account (spec §7), and a development service runs as the test's own uid, so
    /// the service resolves accounts as a protected install would: with the service account a uid no test runs as.
    pub async fn ready_with_accounts(&self, passwd: &str) -> Arc<ServiceContext> {
        let log = LogSwitch::stdout_for_tests(invoking_user().unwrap()).unwrap();
        let profile = DeploymentProfile::Development;
        let upstream = self.upstream_settings();
        let service = self.start_resolving(
            OsFs,
            log,
            profile,
            super::unprotected_memory(),
            passwd,
            STAND_IN_SERVICE_UID,
            upstream,
            PassedSockets::default(),
        );
        let service = enter_checking(service, Arc::new(SystemClock)).await;
        assert_eq!(service.state().await, ServiceState::Ready);
        service
    }

    /// [`ready`](Self::ready), with every upstream client resolving each of `hosts` to its test server and provider
    /// requests trusting this fixture's CA, so an OAuth route and its provider run under the real hosts' names.
    pub async fn ready_with_network(&self, hosts: Vec<(String, std::net::SocketAddr)>) -> Arc<ServiceContext> {
        let log = LogSwitch::stdout_for_tests(invoking_user().unwrap()).unwrap();
        let upstream = self.upstream_settings().with_test_network(hosts, self.ca.trust());
        let owner = invoking_user().unwrap().uid;
        let profile = DeploymentProfile::Development;
        let passed = PassedSockets::default();
        let service = self.start_resolving(OsFs, log, profile, super::unprotected_memory(), "", owner, upstream, passed);
        let service = enter_checking(service, Arc::new(SystemClock)).await;
        assert_eq!(service.state().await, ServiceState::Ready);
        service
    }

    /// [`ready`](Self::ready) as a protected install that systemd passed the sockets `passed`. Ask it through
    /// [`spawn_owner_admin`]: only root may ask a protected service.
    pub async fn ready_protected(&self, passed: PassedSockets) -> Arc<ServiceContext> {
        let log = LogSwitch::stdout_for_tests(invoking_user().unwrap()).unwrap();
        let owner = invoking_user().unwrap().uid;
        let (profile, memory) = (DeploymentProfile::Protected, MemoryProtection::Locked);
        let service = self.start_resolving(OsFs, log, profile, memory, "", owner, self.upstream_settings(), passed);
        // A protected service stays in Starting until its host unlock is tried; with no handoff it goes on to Locked.
        service.unlock_at_start(&self.path("no-handoff")).await;
        let service = enter_checking(service, Arc::new(SystemClock)).await;
        assert_eq!(service.state().await, ServiceState::Ready);
        service
    }

    /// The upstream settings every fixture service starts with: each pinned CA route trusts this fixture's CA.
    fn upstream_settings(&self) -> UpstreamSettings {
        UpstreamSettings::new(DeploymentProfile::Development, invoking_user().unwrap()).with_pinned_trust(self.ca.trust())
    }

    /// The service started as a `profile` install whose hardening left `memory`, as `start` leaves it: no unlock.
    pub fn start_as<F: StoreFs + Send + Sync + 'static>(
        &self,
        fs: F,
        log: LogSwitch,
        profile: DeploymentProfile,
        memory: MemoryProtection,
    ) -> ServiceContext<F> {
        let owner = invoking_user().unwrap().uid;
        let passed = PassedSockets::default();
        self.start_resolving(fs, log, profile, memory, "", owner, self.upstream_settings(), passed)
    }

    /// [`start_as`](Self::start_as), resolving peer callers against the passwd file, written with `passwd` first, with
    /// `service_uid` as the service account's uid, building upstream clients by `upstream`, and with `passed` as the sockets
    /// systemd passed. The service's files still belong to the test's own uid.
    #[allow(clippy::too_many_arguments)]
    fn start_resolving<F: StoreFs + Send + Sync + 'static>(
        &self,
        fs: F,
        log: LogSwitch,
        profile: DeploymentProfile,
        memory: MemoryProtection,
        passwd: &str,
        service_uid: u32,
        upstream: UpstreamSettings,
        passed: PassedSockets,
    ) -> ServiceContext<F> {
        let paths = ServicePaths {
            profile,
            owner: invoking_user().unwrap(),
            config: self.path("etc/config.toml"),
            state_dir: self.path("state"),
            runtime_dir: Some(self.dir.path().to_path_buf()),
        };
        let locks = service_locks(&paths);
        let provisional = locks.unverified_listeners(&fs);
        self.set_accounts(passwd);
        let account_paths = ServicePaths {
            owner: ExpectedOwner { uid: service_uid },
            ..paths.clone()
        };
        let setup = ServiceSetup {
            accounts: PasswdSource::new(&self.passwd_file(), &account_paths, Path::new("/nonexistent")).unwrap(),
            paths,
            fs,
            upstream,
            hardening: HardeningReport {
                core_dumps: CoreDumps::Disabled,
                memory,
            },
            log,
        };
        let service = ServiceContext::start(locks, setup, &provisional, passed).unwrap();
        self.with_own_helper(service, profile)
    }

    /// The path a Protected or Container fixture service looks for the TPM signing helper's socket at; nothing is there
    /// unless a test puts it there.
    pub fn helper_socket(&self) -> PathBuf {
        test_signer_socket(self.dir.path())
    }

    /// Points a Protected or Container `service` at [`helper_socket`](Self::helper_socket), as [`with_test_tpm_socket`]
    /// does for every test service.
    fn with_own_helper<F: StoreFs + Send + Sync + 'static>(
        &self,
        service: ServiceContext<F>,
        profile: DeploymentProfile,
    ) -> ServiceContext<F> {
        with_test_tpm_socket(service, profile, self.dir.path())
    }

    /// [`start`](Self::start), checked to have reached Ready.
    pub async fn ready(&self) -> Arc<ServiceContext> {
        self.ready_on(OsFs).await
    }

    /// [`start_on`](Self::start_on), checked to have reached Ready.
    pub async fn ready_on<F: StoreFs + Send + Sync + 'static>(&self, fs: F) -> Arc<ServiceContext<F>> {
        let service = self.start_on(fs).await;
        assert_eq!(service.state().await, ServiceState::Ready);
        service
    }
}

/// The passwd line of the account `account` with `uid`, as `useradd` writes one for a service account.
pub fn passwd_line(account: &str, uid: u32) -> String {
    format!("{account}:x:{uid}:{uid}::/:/usr/sbin/nologin\n")
}

/// The uid [`Fixture::ready_with_accounts`] takes as the service account's: not root, the overflow uid or any account a test
/// runs as.
const STAND_IN_SERVICE_UID: u32 = 4_000_000_000;

/// Gives `service` the clock `clock` and enters Checking with the vault identity.
async fn enter_checking<F: StoreFs + Send + Sync + 'static>(
    service: ServiceContext<F>,
    clock: Arc<dyn WallClock>,
) -> Arc<ServiceContext<F>> {
    let service = Arc::new(service.with_clock(clock));
    service.enter_checking(identity()).await.unwrap();
    service
}

/// How long the harness waits out `Held` on a lock it dropped. A test thread that spawns a child shares every open file
/// with it from fork until exec, so a lock this thread dropped can stay held for that long by a process about to exec;
/// exec takes milliseconds, so a lock still held after this is a real conflict.
const LOCK_PATIENCE: Duration = Duration::from_secs(5);
const LOCK_RETRY: Duration = Duration::from_millis(10);

/// Takes the state-directory lock, waiting out a holder that is only a child still between `fork` and `exec`.
///
/// Test binaries are grouped into one process, so a sibling test may spawn the CLI at any moment; the child shares the lock's
/// descriptor until it execs, and a bare `StateDirLock::acquire` straight after a drop would find the lock held.
pub fn state_dir_lock(dir: &Path) -> StateDirLock {
    wait_out_held(|| StateDirLock::acquire(dir), is_held, "the state-directory lock")
}

/// [`state_dir_lock`] for the config-directory lock.
pub fn config_dir_lock(dir: &Path) -> ConfigDirLock {
    wait_out_held(|| ConfigDirLock::acquire(dir), is_held, "the config-directory lock")
}

/// [`state_dir_lock`] for the pair of locks a service holds: the state and config directory locks together.
pub fn service_locks(paths: &ServicePaths) -> ServiceLocks {
    wait_out_held(|| ServiceLocks::acquire(paths), start_is_held, "the service's locks")
}

/// The result of `acquire`, retried while it fails with `held` until [`LOCK_PATIENCE`] has passed; then the last error
/// fails the test, naming `what`.
fn wait_out_held<T, E: std::fmt::Debug>(acquire: impl Fn() -> Result<T, E>, held: fn(&E) -> bool, what: &str) -> T {
    let deadline = Instant::now() + LOCK_PATIENCE;
    loop {
        match acquire() {
            Err(e) if held(&e) && Instant::now() < deadline => thread::sleep(LOCK_RETRY),
            result => return result.unwrap_or_else(|e| panic!("cannot take {what}: {e:?}")),
        }
    }
}

fn is_held(e: &LockError) -> bool {
    matches!(e, LockError::Held { .. })
}

fn start_is_held(e: &StartError) -> bool {
    matches!(e, StartError::StateLock(held) | StartError::ConfigLock(held) if is_held(held))
}

/// The token caller's `GET /<route>/latest`.
pub async fn get(fixture: &Fixture, route: &str) -> Response {
    send_request(
        &fixture.socket(),
        &CallerRequest::get(&format!("/{route}/latest")).signed(Via::Unix),
    )
    .await
}

/// Sends `request` on a fresh connection to the Unix socket `socket` and reads the whole response.
pub async fn send_request(socket: &Path, request: &CallerRequest) -> Response {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(&request.to_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut raw)).await.unwrap().unwrap();
    Response::parse(&String::from_utf8(raw).unwrap())
}

/// What one exchange showed the owner and how it ended.
#[derive(Debug)]
pub struct Exchanged {
    pub notices: String,
    pub prompts: Vec<Prompt>,
    pub response: AdminResponse,
}

/// The admin server with the service's handlers on its runtime directory, until `stop` is sent.
pub fn serve_admin<F: StoreFs + Send + Sync + 'static>(service: &Arc<ServiceContext<F>>) -> (PathBuf, oneshot::Sender<()>) {
    let (path, stop, _) = spawn_admin(service);
    (path, stop)
}

/// [`serve_admin`], with the server's task, which ends once the handlers' references to the service are dropped.
pub fn spawn_admin<F: StoreFs + Send + Sync + 'static>(service: &Arc<ServiceContext<F>>) -> (PathBuf, oneshot::Sender<()>, JoinHandle<()>) {
    spawn_admin_for(service, service.paths().profile)
}

/// [`spawn_admin`] with the test's own account as the admin principal whatever the service's profile, so a Protected or
/// Container service can be asked without root.
pub fn spawn_owner_admin<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
) -> (PathBuf, oneshot::Sender<()>, JoinHandle<()>) {
    spawn_admin_for(service, DeploymentProfile::Development)
}

/// The admin server whose principals are those of `principals`' profile.
fn spawn_admin_for<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    principals: DeploymentProfile,
) -> (PathBuf, oneshot::Sender<()>, JoinHandle<()>) {
    spawn_admin_with(service, principals, Handlers::for_service(service), Limits::default())
}

/// [`serve_admin`] with `handlers` and `limits` in place of the service's own and the default limits.
pub fn serve_admin_with<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    handlers: Handlers,
    limits: Limits,
) -> (PathBuf, oneshot::Sender<()>) {
    let (path, stop, _) = spawn_admin_with(service, service.paths().profile, handlers, limits);
    (path, stop)
}

fn spawn_admin_with<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    principals: DeploymentProfile,
    handlers: Handlers,
    limits: Limits,
) -> (PathBuf, oneshot::Sender<()>, JoinHandle<()>) {
    let paths = service.paths().clone();
    let runtime_dir = paths.runtime_dir.clone().unwrap();
    let socket = AdminSocket::bind(&runtime_dir, paths.owner).unwrap();
    let server = AdminServer::new(AdminPrincipals::new(principals, paths.owner.uid), handlers, limits);
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = server
            .serve(socket, async {
                let _ = stopped.await;
            })
            .await;
    });
    (runtime_dir.join(ADMIN_SOCKET_NAME), stop, task)
}

pub fn approve_request(config: &str) -> Frame {
    Frame::Request(AdminRequest::ConfigApprove(
        ProposedConfig::new(config.as_bytes().to_vec()).unwrap(),
    ))
}

/// Sends `config approve` for `config` and answers the prompts in turn with `answers`.
pub async fn approve<F: StoreFs + Send + Sync + 'static>(service: &Arc<ServiceContext<F>>, config: &str, answers: &[&str]) -> Exchanged {
    let (path, stop, task) = spawn_admin(service);
    let mut stream = UnixStream::connect(path).await.unwrap();
    send(&mut stream, &approve_request(config)).await;
    let exchanged = converse(&mut stream, answers).await;
    let _ = stop.send(());
    // The admin socket is bound again by the next approval, and its handlers hold the service until the server ends.
    let _ = task.await;
    exchanged
}

/// Reads frames until the response, answering each prompt with the next of `answers`. Panics if the service reveals a
/// secret, so a command that should never show one cannot start doing so unnoticed.
pub async fn converse(stream: &mut UnixStream, answers: &[&str]) -> Exchanged {
    let (exchanged, revealed) = converse_revealing(stream, answers).await;
    assert!(revealed.is_empty(), "unexpected reveal: {} secret(s) revealed", revealed.len());
    exchanged
}

/// One answer to a prompt: owner input, or a switch frame asking for the next approver.
#[derive(Clone, Copy)]
pub enum Answer<'a> {
    Input(&'a str),
    Switch,
}

/// [`converse`] with switch frames among the answers.
pub async fn converse_switching(stream: &mut UnixStream, answers: &[Answer<'_>]) -> Exchanged {
    let (mut notices, mut prompts) = (String::new(), Vec::new());
    let mut answers = answers.iter();
    loop {
        match read_frame(stream).await {
            Frame::Response(response) => {
                return Exchanged {
                    notices,
                    prompts,
                    response,
                };
            }
            Frame::Notice(notice) => notices.push_str(&notice.text),
            Frame::Prompt(prompt) => {
                prompts.push(prompt);
                let frame = match answers.next().expect("a prompt beyond the answers given") {
                    Answer::Input(text) => Frame::OwnerInput(OwnerInput::new(Zeroizing::new(text.as_bytes().to_vec()))),
                    Answer::Switch => Frame::Switch,
                };
                send(stream, &frame).await;
            }
            other => panic!("unexpected frame {other:?}"),
        }
    }
}

/// [`converse`] for a command that reveals secrets (`init`'s recovery key), returning them with the exchange.
pub async fn converse_revealing(stream: &mut UnixStream, answers: &[&str]) -> (Exchanged, Vec<RevealedSecret>) {
    let (mut notices, mut prompts, mut revealed) = (String::new(), Vec::new(), Vec::new());
    let mut answers = answers.iter();
    loop {
        match read_frame(stream).await {
            Frame::Response(response) => {
                return (
                    Exchanged {
                        notices,
                        prompts,
                        response,
                    },
                    revealed,
                );
            }
            Frame::Notice(notice) => notices.push_str(&notice.text),
            Frame::Reveal(secret) => revealed.push(secret),
            Frame::Prompt(prompt) => {
                prompts.push(prompt);
                let answer = answers.next().expect("a prompt beyond the answers given");
                send(
                    stream,
                    &Frame::OwnerInput(OwnerInput::new(Zeroizing::new(answer.as_bytes().to_vec()))),
                )
                .await;
            }
            other => panic!("unexpected frame {other:?}"),
        }
    }
}

pub async fn send(stream: &mut UnixStream, frame: &Frame) {
    let mut bytes = Vec::new();
    protocol::encode(frame, &mut bytes).unwrap();
    stream.write_all(&bytes).await.unwrap();
}

/// Reads one frame a byte at a time, so nothing of the next frame is consumed.
pub async fn read_frame(stream: &mut UnixStream) -> Frame {
    let mut bytes = Vec::new();
    loop {
        if let Decoded::Frame { frame, .. } = protocol::decode(&bytes).unwrap() {
            return frame;
        }
        let mut chunk = [0; 1];
        let read = tokio::time::timeout(WAIT, stream.read(&mut chunk)).await.unwrap().unwrap();
        assert_eq!(read, 1, "the service closed mid-frame");
        bytes.extend_from_slice(&chunk);
    }
}

/// Stops `service` and waits for the admin handlers and blocking tasks to drop it, which releases its directory locks
/// so a restart can take them.
pub async fn shutdown<F: StoreFs + Send + Sync + 'static>(service: Arc<ServiceContext<F>>) {
    service.stop().await;
    let mut service = service;
    for _ in 0..500 {
        match Arc::try_unwrap(service) {
            Ok(owned) => return drop(owned),
            Err(shared) => {
                service = shared;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
    panic!("something still holds the service");
}

/// The committed and highest reserved versions `status` reports.
pub async fn versions<F: StoreFs + Send + Sync + 'static>(service: &Arc<ServiceContext<F>>) -> (Option<u64>, u64) {
    match service.status().await {
        StatusReport {
            vault: VaultStatus::Unlocked(vault),
            ..
        } => (vault.committed, vault.highest_reserved),
        other => panic!("no open vault: {other:?}"),
    }
}

pub fn error_code(response: &AdminResponse) -> ErrorCode {
    match response {
        AdminResponse::Error { code, .. } => *code,
        other => panic!("expected an error, got {other:?}"),
    }
}

pub fn the_two_prompts(version: u64) -> Vec<Prompt> {
    the_two_prompts_for(version, "approval passphrase")
}

/// The confirmation, then the passphrase prompt naming the approver labelled `approver`.
pub fn the_two_prompts_for(version: u64, approver: &str) -> Vec<Prompt> {
    vec![
        Prompt {
            label: format!("{CONFIRM} {version}? Type yes to approve"),
            secret: false,
            switchable: false,
        },
        Prompt {
            label: format!("Approval passphrase for \"{approver}\""),
            secret: true,
            switchable: false,
        },
    ]
}

/// Everything this test binary logs, from a global subscriber installed on first use.
pub fn captured_logs() -> Captured {
    static CAPTURED: OnceLock<Captured> = OnceLock::new();
    CAPTURED
        .get_or_init(|| {
            let captured = Captured::default();
            let subscriber = iron_vault::logging::subscriber(captured.clone(), DeploymentProfile::current());
            tracing::subscriber::set_global_default(subscriber).unwrap();
            captured
        })
        .clone()
}

/// Checks that `record` is an audit record of `level` whose own fields, besides the keys every record has, are exactly
/// `own`.
pub fn assert_audit_record(record: &serde_json::Value, level: &str, own: &[&str]) {
    const SHARED: [&str; 9] = [
        "timestamp",
        "level",
        "target",
        "message",
        "event",
        "service",
        "service_version",
        "schema_version",
        "deployment_profile",
    ];
    let mut keys: Vec<&str> = record
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .filter(|k| !SHARED.contains(k))
        .collect();
    keys.sort_unstable();
    let mut expected = own.to_vec();
    expected.sort_unstable();
    assert_eq!(
        (record["level"].as_str(), record["target"].as_str()),
        (Some(level), Some("iron-vault.audit")),
        "{record}"
    );
    assert_eq!(keys, expected, "{record}");
}

/// Asserts `record` names the approver `id` with the label `init` gives the software signer.
pub fn assert_names_approver(record: &serde_json::Value, id: ApproverId) {
    assert_eq!(record["approver_id"], id.to_string().as_str(), "{record}");
    assert_eq!(record["approver_label"], "approval passphrase", "{record}");
}

#[derive(Clone, Default)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }

    /// Every record whose `event` is `event`.
    pub fn events(&self, event: &str) -> Vec<serde_json::Value> {
        self.text()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|record| record["event"] == event)
            .collect()
    }

    /// Whether a record of `event` has `field` equal to `value`, written as a string or a number.
    pub fn has_field(&self, event: &str, field: &str, value: &str) -> bool {
        self.events(event)
            .iter()
            .any(|record| record[field].as_str() == Some(value) || value.parse::<u64>().is_ok_and(|number| record[field] == number))
    }

    /// Whether a record of `event` names `version` and `digest`. The digest tells this test's approval apart from
    /// another test's at the same version, since every test logs into this one buffer.
    ///
    /// The store's own records still write the version as a string and the digest as `digest`, until their facts move
    /// to the binary's audit events; the binary's events write a number and `config_digest`.
    pub fn has_event(&self, event: &str, version: u64, digest: &ConfigDigest) -> bool {
        let digest = digest.to_string();
        self.events(event).iter().any(|record| {
            let version_matches = record["version"] == version || record["version"] == version.to_string().as_str();
            version_matches && (record["config_digest"] == digest.as_str() || record["digest"] == digest.as_str())
        })
    }

    /// Every record of a `credential.` event that names the record `id`, in log order. Every test logs into this one
    /// buffer under the same credential names, and the record ID tells this test's records apart from another test's.
    pub fn credential_events(&self, id: RecordId) -> Vec<serde_json::Value> {
        self.text()
            .lines()
            .filter(|line| line.contains(&id.to_string()))
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|record| record["event"].as_str().is_some_and(|event| event.starts_with("credential.")))
            .collect()
    }

    /// Asserts that the `credential.` events naming the record `id` are `credential.change-authorized` and then `after`,
    /// and that the first one holds `credential` and exactly `shown`, the text the owner was shown.
    pub fn assert_change_authorized(&self, id: RecordId, (credential, shown): (&str, &str), after: &[&str]) {
        let records = self.credential_events(id);
        let events: Vec<_> = records.iter().filter_map(|record| record["event"].as_str()).collect();
        assert_eq!(events, [&["credential.change-authorized"], after].concat(), "{records:?}");
        assert_audit_record(&records[0], "INFO", &["credential", "vault_change_summary"]);
        assert_eq!(records[0]["credential"], credential);
        assert_eq!(records[0]["vault_change_summary"], shown);
    }

    pub fn assert_no_passphrase(&self) {
        let text = self.text();
        [APPROVAL_PASSPHRASE, WRONG_PASSPHRASE]
            .iter()
            .for_each(|passphrase| assert!(!text.contains(passphrase), "a passphrase reached the log:\n{text}"));
    }
}

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}
