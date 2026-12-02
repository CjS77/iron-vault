// SPDX-License-Identifier: MPL-2.0
//! The Protected and Container profiles' host unlock at startup (specification §15; design/tpm-unlock.md, "In the service"):
//! an unlock handoff that opens the vault takes the service from Starting through Checking to Ready or Unavailable with
//! no `unlock`. Every other outcome leaves it Locked; passphrase `unlock` is still offered when the vault is initialized,
//! memory is locked and the passphrase attempt limit allows it.
//!
//! The handoff lives in a private directory under `$XDG_RUNTIME_DIR` or `$HOME`, because the `UnlockHandoff` rule
//! refuses a sticky `/tmp` ancestor. The log buffer is shared by every test of this binary, so the tests take turns and
//! each counts only the records written while it held the turn.
//!
//! This file is its own test binary: `init`'s `locked_service` writes `vault.host-unlock` records into the same shared
//! log buffer, and these tests count those records exactly, so sharing a binary with the lifecycle tests would skew them.

// Test helpers outside `#[test]` functions: a failed setup step should stop the test where it happened.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use common::approval_harness::{
    Captured, Exchanged, Fixture, assert_audit_record, captured_logs, converse, converse_revealing, get, identity, send,
};
use common::handoff_dir::HandoffDir;
use iron_vault::admin::ADMIN_SOCKET_NAME;
use iron_vault::admin::dispatch::Handlers;
use iron_vault::admin::principal::AdminPrincipals;
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, Frame, RequestedSignerKind};
use iron_vault::admin::server::{AdminServer, Limits};
use iron_vault::admin::socket::AdminSocket;
use iron_vault::deployment::DeploymentProfile;
use iron_vault::hardening::{LockUnavailable, MemoryProtection};
use iron_vault::logging::LogSwitch;
use iron_vault::path_metadata::invoking_user;
use iron_vault::service_context::{HostUnlockOutcome, LockOutcome, LockResult, ServiceContext, Unlocked};
use iron_vault::service_state::ServiceState;
use iron_vault::trusted_path::ExpectedOwner;
use iron_vault_store::{
    OperationalIdentity, OsFs, Passphrase, RecipientKey, RecipientRole, RecipientSet, RecoveryKey, StateDirLock, StoreFs, open_manifest,
    seal_passphrase_envelope_for_tests, wrap_identity, write_identity_envelope, write_passphrase_envelope,
};
use secrecy::{ExposeSecret, SecretString};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, MutexGuard};

const PASSPHRASE: &str = "PASSPHRASE-host-unlock-5d1a";
const EVENT: &str = "vault.host-unlock";

/// One test at a time, so the records a test counts are its own.
static TURN: Mutex<()> = Mutex::const_new(());

/// The harness vault with `identity.age` wrapped for an operational identity sealed to [`PASSPHRASE`] and for a fresh
/// host unlock identity, whose secret text and `age1…` recipient key this returns.
fn with_host_key(fixture: &Fixture) -> (String, String) {
    let (operational, operational_key) = OperationalIdentity::generate();
    let (host, host_key) = RecoveryKey::generate();
    let host_recipient = host_key.to_string();
    let lock = StateDirLock::acquire(&fixture.path("state")).unwrap();
    let envelope = wrap_identity(&identity(), &RecipientSet::new([operational_key, host_key]).unwrap()).unwrap();
    write_identity_envelope(&lock, &OsFs, &envelope).unwrap();
    let sealed = seal_passphrase_envelope_for_tests(&operational, &passphrase()).unwrap();
    write_passphrase_envelope(&lock, &OsFs, &sealed).unwrap();
    (host.expose_secret().to_owned(), host_recipient)
}

fn passphrase() -> Passphrase {
    Passphrase::new(SecretString::from(PASSPHRASE)).unwrap()
}

fn start(fixture: &Fixture, profile: DeploymentProfile, memory: MemoryProtection) -> ServiceContext {
    fixture
        .start_as(
            OsFs,
            LogSwitch::stdout_for_tests(invoking_user().unwrap()).unwrap(),
            profile,
            memory,
        )
        .with_unseal_failure_owner(invoking_user().unwrap())
}

fn service_on(fixture: &Fixture, profile: DeploymentProfile) -> ServiceContext {
    start(fixture, profile, MemoryProtection::Locked)
}

/// Runs each case once as a Protected service and once as a Container service: both try the unlock handoff. Each run
/// holds the turn throughout, so a case cannot forget it: any case that starts a service may write host unlock records,
/// and one written outside the turn lands in another case's count.
macro_rules! on_both_profiles {
    ($($case:ident),* $(,)?) => {$(
        mod $case {
            use super::*;

            #[tokio::test]
            async fn protected() {
                let _turn = TURN.lock().await;
                super::$case(DeploymentProfile::Protected).await;
            }

            #[tokio::test]
            async fn container() {
                let _turn = TURN.lock().await;
                super::$case(DeploymentProfile::Container).await;
            }
        }
    )*};
}

/// The log, with the number of host unlock records already in it. Only meaningful while the caller holds the turn.
fn logs_now() -> (Captured, usize) {
    let logs = captured_logs();
    let before = logs.events(EVENT).len();
    (logs, before)
}

/// The turn and the log, for a test outside [`on_both_profiles`], which must take the turn itself.
async fn turn() -> (MutexGuard<'static, ()>, Captured, usize) {
    let turn = TURN.lock().await;
    let (logs, before) = logs_now();
    (turn, logs, before)
}

/// The message of the host unlock record for `outcome`.
fn message(outcome: &str) -> &'static str {
    match outcome {
        "unlocked" => "host unlock opened the vault",
        "absent" => "no unlock handoff, the service goes to Locked",
        "unseal_failed" => "no unlock handoff and the handoff unit reported a failure, the service goes to Locked",
        "owner_locked" => "the owner-lock file is there or could not be checked, the handoff was not opened, the service goes to Locked",
        "refused" => "host unlock refused, the service goes to Locked",
        other => panic!("no host unlock outcome is {other}"),
    }
}

/// The one host unlock record written since `before`, checked to hold `level`, its message, and the outcome and refusal
/// labels.
fn assert_one_record(logs: &Captured, before: usize, level: &str, outcome: &str, refusal: Option<&str>) {
    let records = logs.events(EVENT);
    assert_eq!(records.len(), before + 1, "{records:?}");
    let record = &records[before];
    let own: &[&str] = refusal.map_or(&["host_unlock_outcome"], |_| &["host_unlock_outcome", "refusal"]);
    assert_audit_record(record, level, own);
    assert_eq!(
        (record["host_unlock_outcome"].as_str(), record["refusal"].as_str()),
        (Some(outcome), refusal)
    );
    assert_eq!(record["message"].as_str(), Some(message(outcome)));
}

fn assert_not_logged(logs: &Captured, secret: &str) {
    assert!(!logs.text().contains(secret), "the handoff's secret text reached the log");
}

/// Checks the fallback for a case with an initialized vault, locked memory and no cooldown: the passphrase still opens
/// the vault.
async fn assert_passphrase_unlock_works(service: &ServiceContext) {
    assert_eq!(service.unlock(passphrase()).await.unwrap().state, ServiceState::Ready);
}

async fn a_good_handoff_reaches_ready_and_serves_with_no_unlock(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    let (secret, host_key) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);
    let service = service_on(&fixture, profile);
    assert_eq!(service.state().await, ServiceState::Starting);

    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Ready);

    assert_eq!(get(&fixture, "fx").await.status, 200);
    assert_one_record(&logs, before, "INFO", "unlocked", None);
    assert!(
        logs.events("service.lock-transition")
            .iter()
            .any(|record| record["from_state"] == "starting" && record["to_state"] == "checking"),
        "no lock transition from Starting"
    );
    assert_not_logged(&logs, &secret);
    assert_not_logged(&logs, &host_key);
}

async fn without_locked_memory_the_handoff_is_never_opened(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    // World-readable, so opening it would be refused as untrusted: the memory refusal shows it was never opened.
    let handoff = dir.write(&secret);
    fs::set_permissions(&handoff, fs::Permissions::from_mode(0o644)).unwrap();
    let memory = MemoryProtection::Unavailable(LockUnavailable::LimitTooLow { limit_bytes: 65_536 });
    let service = start(&fixture, profile, memory);

    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Locked);

    assert_one_record(&logs, before, "WARN", "refused", Some("memory_unprotected"));
    assert_not_logged(&logs, &secret);
}

async fn a_missing_handoff_leaves_it_locked_for_the_passphrase(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    with_host_key(&fixture);
    let dir = HandoffDir::new();
    let service = service_on(&fixture, profile);

    assert_eq!(service.unlock_at_start(&dir.path()).await, ServiceState::Locked);

    assert_one_record(&logs, before, "INFO", "absent", None);
    assert_passphrase_unlock_works(&service).await;
}

impl HandoffDir {
    fn unseal_failed(&self) -> PathBuf {
        self.dir().join("unseal-failed")
    }

    /// An empty unseal-failure file, as the handoff unit's `ExecStopPost=` leaves it.
    fn write_unseal_failed(&self) -> PathBuf {
        let path = self.unseal_failed();
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        path
    }
}

async fn an_unseal_failure_file_beside_a_missing_handoff_is_reported(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    with_host_key(&fixture);
    let dir = HandoffDir::new();
    dir.write_unseal_failed();
    let service = service_on(&fixture, profile);

    assert_eq!(service.unlock_at_start(&dir.path()).await, ServiceState::Locked);

    assert_one_record(&logs, before, "WARN", "unseal_failed", None);
    assert_eq!(service.status().await.host_unlock_outcome, Some(HostUnlockOutcome::UnsealFailed));
    assert_passphrase_unlock_works(&service).await;
}

/// Each of these at the unseal-failure path is not the file, so a missing handoff is `absent`.
async fn anything_but_a_regular_file_of_the_expected_owner_is_absent(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    with_host_key(&fixture);
    let target = fixture.path("some-regular-file");
    fs::write(&target, "").unwrap();
    let stagings: [&dyn Fn(&Path); 3] = [&|_| {}, &|path| std::os::unix::fs::symlink(&target, path).unwrap(), &|path| {
        fs::create_dir(path).unwrap()
    }];
    for (n, stage) in stagings.into_iter().enumerate() {
        let dir = HandoffDir::new();
        stage(&dir.unseal_failed());
        let service = service_on(&fixture, profile);
        assert_eq!(service.unlock_at_start(&dir.path()).await, ServiceState::Locked);
        assert_one_record(&logs, before + n, "INFO", "absent", None);
        service.stop().await;
    }
    let dir = HandoffDir::new();
    dir.write_unseal_failed();
    let other = ExpectedOwner {
        uid: invoking_user().unwrap().uid.wrapping_add(1),
    };
    let service = service_on(&fixture, profile).with_unseal_failure_owner(other);
    assert_eq!(service.unlock_at_start(&dir.path()).await, ServiceState::Locked);
    assert_one_record(&logs, before + 3, "INFO", "absent", None);
    assert_eq!(service.status().await.host_unlock_outcome, Some(HostUnlockOutcome::Absent));
}

async fn a_stale_unseal_failure_file_does_not_stop_a_good_handoff(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    dir.write_unseal_failed();
    let handoff = dir.write(&secret);
    let service = service_on(&fixture, profile);

    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Ready);

    assert_one_record(&logs, before, "INFO", "unlocked", None);
    assert_eq!(service.status().await.host_unlock_outcome, Some(HostUnlockOutcome::Unlocked));
}

async fn an_identity_that_is_not_a_recipient_leaves_it_locked_for_the_passphrase(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    let (_, host_key) = with_host_key(&fixture);
    let (stranger, _) = RecoveryKey::generate();
    let dir = HandoffDir::new();
    let handoff = dir.write(stranger.expose_secret());
    let service = service_on(&fixture, profile);

    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Locked);

    assert_one_record(&logs, before, "WARN", "refused", Some("not_a_recipient"));
    assert_not_logged(&logs, stranger.expose_secret());
    assert_not_logged(&logs, &host_key);
    assert_passphrase_unlock_works(&service).await;
}

async fn an_uninitialized_vault_stays_locked(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    ["state", "etc"].into_iter().for_each(|name| empty(&fixture.path(name)));
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);
    let service = service_on(&fixture, profile);

    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Locked);

    assert_one_record(&logs, before, "WARN", "refused", Some("not_initialized"));
}

#[tokio::test]
async fn the_development_profile_never_tries_the_handoff() {
    let (_turn, logs, before) = turn().await;
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);

    let service = service_on(&fixture, DeploymentProfile::Development);
    assert_eq!(service.state().await, ServiceState::Locked);
    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Locked);

    assert_eq!(logs.events(EVENT).len(), before);
    assert_eq!(service.status().await.host_unlock_outcome, None);
}

fn empty(dir: &Path) {
    fs::read_dir(dir)
        .unwrap()
        .for_each(|entry| fs::remove_file(entry.unwrap().path()).unwrap());
}

/// The passphrases and confirmation of an owner who chooses both passphrases and confirms the recovery key.
const APPROVAL_PASSPHRASE: &str = "APPROVAL-host-unlock-7e3c";
const INIT_ANSWERS: [&str; 5] = [PASSPHRASE, PASSPHRASE, APPROVAL_PASSPHRASE, APPROVAL_PASSPHRASE, "yes"];

/// A fresh vault directory and a service of `profile` that reads `init --host-unlock`'s handoff at `handoff`, Locked.
async fn uninitialized(fixture: &Fixture, profile: DeploymentProfile, handoff: &Path) -> Arc<ServiceContext> {
    ["state", "etc"].into_iter().for_each(|name| empty(&fixture.path(name)));
    let service = start(fixture, profile, MemoryProtection::Locked).with_handoff_path(handoff.to_path_buf());
    service.unlock_at_start(handoff).await;
    assert_eq!(service.state().await, ServiceState::Locked);
    Arc::new(service)
}

/// Sends `init` with the host unlock flag as `host_unlock` says and answers its prompts in turn.
async fn init(service: &Arc<ServiceContext>, host_unlock: bool) -> (AdminResponse, Vec<String>, usize) {
    let (exchanged, revealed) = exchange(service, AdminRequest::Init { host_unlock }, &INIT_ANSWERS).await;
    let prompts = exchanged.prompts.into_iter().map(|prompt| prompt.label).collect();
    (exchanged.response, prompts, revealed)
}

/// Sends `request` and answers its prompts in turn with `answers`, returning the exchange and the number of secrets
/// revealed. The admin principal is the test's own account whatever the service's profile, since the Container profile
/// admits root only.
async fn exchange<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    request: AdminRequest,
    answers: &[&str],
) -> (Exchanged, usize) {
    let paths = service.paths().clone();
    let runtime_dir = paths.runtime_dir.clone().unwrap();
    let socket = AdminSocket::bind(&runtime_dir, paths.owner).unwrap();
    let principals = AdminPrincipals::new(DeploymentProfile::Development, paths.owner.uid);
    let server = AdminServer::new(principals, Handlers::for_service(service), Limits::default());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move { server.serve(socket, async { drop(stopped.await) }).await });
    let mut stream = UnixStream::connect(runtime_dir.join(ADMIN_SOCKET_NAME)).await.unwrap();
    send(&mut stream, &Frame::Request(request)).await;
    let (exchanged, revealed) = converse_revealing(&mut stream, answers).await;
    let _ = stop.send(());
    let _ = task.await;
    (exchanged, revealed.len())
}

fn file_names(fixture: &Fixture, dir: &str) -> Vec<String> {
    fs::read_dir(fixture.path(dir))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

async fn init_host_unlock_with_no_handoff_is_refused_before_any_prompt_and_writes_nothing(profile: DeploymentProfile) {
    let fixture = Fixture::new().await;
    let dir = HandoffDir::new();
    let service = uninitialized(&fixture, profile, &dir.path()).await;

    let (response, prompts, revealed) = init(&service, true).await;

    let AdminResponse::Error { code, message } = response else {
        panic!("expected a refusal, got {response:?}");
    };
    assert_eq!(code, ErrorCode::InitFailed);
    assert!(
        message.contains("no unlock handoff") && message.contains("nothing was written"),
        "{message}"
    );
    assert_eq!((prompts.len(), revealed), (0, 0));
    assert_eq!(file_names(&fixture, "state"), ["lock"]);
    assert_eq!(file_names(&fixture, "etc"), ["config.toml.lock"]);
}

async fn init_host_unlock_with_an_untrusted_handoff_names_the_reason_and_not_the_key(profile: DeploymentProfile) {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (secret, _) = RecoveryKey::generate();
    let dir = HandoffDir::new();
    let handoff = dir.write(secret.expose_secret());
    fs::set_permissions(&handoff, fs::Permissions::from_mode(0o644)).unwrap();
    let service = uninitialized(&fixture, profile, &dir.path()).await;

    let (response, prompts, _) = init(&service, true).await;

    let AdminResponse::Error { code, message } = response else {
        panic!("expected a refusal, got {response:?}");
    };
    assert_eq!((code, prompts.len()), (ErrorCode::InitFailed, 0));
    assert!(message.contains("not trusted"), "{message}");
    assert!(!message.contains(secret.expose_secret()), "{message}");
    assert_not_logged(&logs, secret.expose_secret());
}

#[tokio::test]
async fn init_host_unlock_is_refused_by_a_service_that_has_no_host_unlock() {
    let (_turn, _logs, _before) = turn().await;
    let fixture = Fixture::new().await;
    let (secret, _) = RecoveryKey::generate();
    let dir = HandoffDir::new();
    dir.write(secret.expose_secret());
    let service = uninitialized(&fixture, DeploymentProfile::Development, &dir.path()).await;

    let (response, prompts, _) = init(&service, true).await;

    let AdminResponse::Error { code, message } = response else {
        panic!("expected a refusal, got {response:?}");
    };
    assert_eq!((code, prompts.len()), (ErrorCode::InitFailed, 0));
    assert!(message.contains("no host unlock"), "{message}");
    assert_eq!(file_names(&fixture, "state"), ["lock"]);
    assert_eq!(file_names(&fixture, "etc"), ["config.toml.lock"]);
}

async fn init_host_unlock_then_a_restart_reaches_ready_with_no_unlock(profile: DeploymentProfile) {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (secret, _) = RecoveryKey::generate();
    let dir = HandoffDir::new();
    let handoff = dir.write(secret.expose_secret());
    let service = uninitialized(&fixture, profile, &handoff).await;

    let (response, prompts, revealed) = init(&service, true).await;

    let AdminResponse::Init { vault_id, recipients, .. } = response else {
        panic!("expected init to succeed, got {response:?}");
    };
    assert_eq!((prompts.len(), revealed), (5, 1));
    assert_eq!(
        recipients,
        [RecipientRole::Operational, RecipientRole::Recovery, RecipientRole::HostUnlock]
    );
    assert!(logs.has_field("vault.initialized", "vault_id", &vault_id.to_string()));
    assert!(logs.has_field("vault.initialized", "recipient_roles", "operational,recovery,host_unlock"));
    service.stop().await;
    drop(service);

    let restarted = service_on(&fixture, profile);
    assert_eq!(restarted.unlock_at_start(&handoff).await, ServiceState::Ready);
    assert_not_logged(&logs, secret.expose_secret());
}

/// A `profile` service on the vault in `fixture`, reading the handoff at `handoff`, after its host unlock at startup.
async fn restarted(fixture: &Fixture, profile: DeploymentProfile, handoff: &Path) -> (Arc<ServiceContext>, ServiceState) {
    let service = service_on(fixture, profile).with_handoff_path(handoff.to_path_buf());
    let state = service.unlock_at_start(handoff).await;
    (Arc::new(service), state)
}

async fn remove(service: &Arc<ServiceContext>, key: &RecipientKey, answers: &[&str]) -> AdminResponse {
    let request = AdminRequest::RecipientRemove {
        recipient: key.to_string(),
    };
    exchange(service, request, answers).await.0.response
}

/// The guide's steps after a lost TPM: the host provisions a new identity into the handoff, the owner unlocks and enrols
/// it with `recipient add --host-unlock`, a restart reaches Ready with no `unlock`, and then the old `host-unlock`
/// recipient can be removed while the one the handoff holds cannot.
async fn a_new_host_unlock_key_reaches_ready_after_a_restart_and_the_old_one_can_then_be_removed(profile: DeploymentProfile) {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (old_secret, old_key) = RecoveryKey::generate();
    let dir = HandoffDir::new();
    let handoff = dir.write(old_secret.expose_secret());
    let service = uninitialized(&fixture, profile, &handoff).await;
    assert!(matches!(init(&service, true).await.0, AdminResponse::Init { .. }));
    service.stop().await;
    drop(service);

    let (new_secret, new_key) = RecoveryKey::generate();
    dir.write(new_secret.expose_secret());
    let (service, state) = restarted(&fixture, profile, &handoff).await;
    assert_eq!(state, ServiceState::Locked);
    assert_passphrase_unlock_works(&service).await;
    let request = AdminRequest::RecipientAddHostUnlock {
        recipient: new_key.to_string(),
        label: "host unlock, new TPM".to_owned(),
    };
    let (added, _) = exchange(&service, request, &[PASSPHRASE]).await;
    assert!(
        matches!(added.response, AdminResponse::RecipientAdd { recipients: 4, .. }),
        "{added:?}"
    );
    service.stop().await;
    drop(service);

    let (service, state) = restarted(&fixture, profile, &handoff).await;
    assert_eq!(state, ServiceState::Ready);
    let (code, message) = match remove(&service, &new_key, &[]).await {
        AdminResponse::Error { code, message } => (code, message),
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert_eq!(code, ErrorCode::RecipientSetInvalid);
    assert!(message.contains("unlock handoff holds"), "{message}");
    assert!(matches!(
        remove(&service, &old_key, &[APPROVAL_PASSPHRASE]).await,
        AdminResponse::RecipientRemove { recipients: 3 }
    ));
    let host_unlocks: Vec<RecipientKey> = service
        .list_recipients()
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.role() == RecipientRole::HostUnlock)
        .map(|entry| entry.key().clone())
        .collect();
    assert_eq!(host_unlocks, std::slice::from_ref(&new_key));
    assert!(matches!(
        remove(&service, &new_key, &[]).await,
        AdminResponse::Error {
            code: ErrorCode::RecipientSetInvalid,
            ..
        }
    ));
    fs::remove_file(&handoff).unwrap();
    assert!(matches!(
        remove(&service, &new_key, &[APPROVAL_PASSPHRASE]).await,
        AdminResponse::RecipientRemove { recipients: 2 }
    ));
    [&old_secret, &new_secret]
        .into_iter()
        .for_each(|secret| assert_not_logged(&logs, secret.expose_secret()));
}

async fn an_untrusted_handoff_leaves_it_locked_for_the_passphrase(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);
    fs::set_permissions(&handoff, fs::Permissions::from_mode(0o644)).unwrap();
    let service = service_on(&fixture, profile);

    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Locked);

    assert_one_record(&logs, before, "WARN", "refused", Some("untrusted"));
    assert_not_logged(&logs, &secret);
    assert_passphrase_unlock_works(&service).await;
}

async fn a_handoff_that_is_not_an_identity_leaves_it_locked_for_the_passphrase(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    with_host_key(&fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write("not an age secret key");
    let service = service_on(&fixture, profile);

    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Locked);

    assert_one_record(&logs, before, "WARN", "refused", Some("not_an_identity"));
    assert_passphrase_unlock_works(&service).await;
}

on_both_profiles!(
    the_tpm_approver_kind_is_unavailable_without_a_helper,
    a_service_looks_for_the_helper_at_the_fixture_path,
    an_unseal_failure_file_beside_a_missing_handoff_is_reported,
    anything_but_a_regular_file_of_the_expected_owner_is_absent,
    a_stale_unseal_failure_file_does_not_stop_a_good_handoff,
    a_good_handoff_reaches_ready_and_serves_with_no_unlock,
    without_locked_memory_the_handoff_is_never_opened,
    a_missing_handoff_leaves_it_locked_for_the_passphrase,
    an_identity_that_is_not_a_recipient_leaves_it_locked_for_the_passphrase,
    an_uninitialized_vault_stays_locked,
    an_untrusted_handoff_leaves_it_locked_for_the_passphrase,
    a_handoff_that_is_not_an_identity_leaves_it_locked_for_the_passphrase,
    init_host_unlock_with_no_handoff_is_refused_before_any_prompt_and_writes_nothing,
    init_host_unlock_with_an_untrusted_handoff_names_the_reason_and_not_the_key,
    init_host_unlock_then_a_restart_reaches_ready_with_no_unlock,
    a_new_host_unlock_key_reaches_ready_after_a_restart_and_the_old_one_can_then_be_removed,
    an_explicit_lock_survives_a_restart_until_a_passphrase_unlock,
    a_failed_owner_lock_write_still_locks_and_says_so,
    a_failed_owner_lock_removal_still_unlocks_and_says_so,
    a_lock_in_locked_writes_nothing,
    a_failed_owner_lock_write_is_retried_by_unlock_then_lock,
    a_failed_owner_lock_removal_is_retried_by_lock_then_unlock,
    init_removes_a_stale_owner_lock_so_the_new_vault_host_unlocks,
    reset_writes_the_owner_lock_before_the_discard,
    a_reset_whose_owner_lock_write_fails_still_completes,
    a_reset_that_stops_at_begin_with_no_owner_lock_warns_that_a_restart_may_open_the_vault,
    a_reset_that_stops_at_begin_with_the_owner_lock_written_does_not_warn,
    a_reset_past_its_commit_point_or_resumed_does_not_warn,
);

// The owner-lock file (design/tpm-unlock.md, "`lock` across restarts").

const OWNER_LOCK: &str = "locked-by-owner";
const DRAIN: Duration = Duration::from_secs(5);

const MARKER: &str = "reset.unfinished";

/// Where a reset stops, injected by [`OwnerLockFs`]: each `begin` failure of the trace, and a removal after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// Checking that `approval.age` is a regular file fails, before anything is written.
    Inspect,
    /// The config directory's fsync before `reset.unfinished` is written fails.
    ConfigSync,
    /// The rename onto `reset.unfinished` fails.
    Marker,
    /// The rename onto `reset.unfinished` lands, but the state directory's fsync after it fails.
    MarkerSync,
    /// The rename onto `reset.unfinished` panics, so the discard's task ends without a result.
    MarkerPanic,
    /// Unlinking `manifest.age` fails, once `reset.unfinished` is durable.
    ManifestRemoval,
}

/// The faults that stop a reset before `reset.unfinished` is durable.
const BEGIN_FAULTS: [Fault; 5] = [
    Fault::Inspect,
    Fault::ConfigSync,
    Fault::Marker,
    Fault::MarkerSync,
    Fault::MarkerPanic,
];

/// The real filesystem, except that while armed the rename onto the owner-lock file (its write) or the unlink of it (its
/// removal) fails, and a reset stops at its armed [`Fault`]. It also notes whether the owner-lock file existed when the
/// manifest was unlinked, the first removal of a reset's discard. `FaultFs` keeps its state in a `RefCell`, so a service,
/// which shares its filesystem across blocking tasks, cannot hold one.
#[derive(Clone, Default)]
struct OwnerLockFs {
    fail_write: Arc<AtomicBool>,
    fail_removal: Arc<AtomicBool>,
    lock_at_manifest_removal: Arc<StdMutex<Option<bool>>>,
    fault: Arc<StdMutex<Option<Fault>>>,
}

impl OwnerLockFs {
    fn failing_write() -> Self {
        let fs = Self::default();
        fs.fail_write.store(true, Ordering::SeqCst);
        fs
    }

    fn failing_removal() -> Self {
        let fs = Self::default();
        fs.fail_removal.store(true, Ordering::SeqCst);
        fs
    }

    fn arm(&self, fault: Fault) {
        *self.fault.lock().unwrap() = Some(fault);
    }

    fn armed(&self, fault: Fault) -> bool {
        *self.fault.lock().unwrap() == Some(fault)
    }
}

fn names_owner_lock(path: &Path) -> bool {
    names(path, OWNER_LOCK)
}

fn names(path: &Path, file: &str) -> bool {
    path.file_name().is_some_and(|name| name == file)
}

fn denied<T>() -> io::Result<T> {
    Err(io::ErrorKind::PermissionDenied.into())
}

impl StoreFs for OwnerLockFs {
    type File = fs::File;

    fn create_private(&self, path: &Path) -> io::Result<fs::File> {
        OsFs.create_private(path)
    }

    fn write_all(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        OsFs.write_all(file, bytes)
    }

    fn sync_file(&self, file: &fs::File) -> io::Result<()> {
        OsFs.sync_file(file)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let marker = names(to, MARKER);
        if marker && self.armed(Fault::MarkerPanic) {
            panic!("an injected panic at the rename onto {MARKER}");
        }
        match (names_owner_lock(to) && self.fail_write.load(Ordering::SeqCst)) || (marker && self.armed(Fault::Marker)) {
            true => denied(),
            false => OsFs.rename(from, to),
        }
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        let manifest = names(path, "manifest.age") && self.armed(Fault::ManifestRemoval);
        if (names_owner_lock(path) && self.fail_removal.load(Ordering::SeqCst)) || manifest {
            return denied();
        }
        if path.file_name().is_some_and(|name| name == "manifest.age") {
            let present = path.with_file_name(OWNER_LOCK).exists();
            *self.lock_at_manifest_removal.lock().unwrap() = Some(present);
        }
        OsFs.remove_file(path)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        let config = names(dir, "etc") && self.armed(Fault::ConfigSync);
        match config || (dir.join(MARKER).exists() && self.armed(Fault::MarkerSync)) {
            true => denied(),
            false => OsFs.sync_dir(dir),
        }
    }

    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        OsFs.list_dir(dir)
    }

    fn read_bounded(&self, path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
        // The discard's check that a name is a regular file reads nothing of it.
        match max_len == 0 && names(path, "approval.age") && self.armed(Fault::Inspect) {
            true => denied(),
            false => OsFs.read_bounded(path, max_len),
        }
    }
}

fn owner_lock_exists(fixture: &Fixture) -> bool {
    fixture.path("state").join(OWNER_LOCK).exists()
}

/// A `profile` service on the vault in `fixture` over `fs`, as `start` leaves it.
fn start_on<F: StoreFs + Send + Sync + 'static>(fixture: &Fixture, profile: DeploymentProfile, fs: F) -> ServiceContext<F> {
    fixture
        .start_as(
            fs,
            LogSwitch::stdout_for_tests(invoking_user().unwrap()).unwrap(),
            profile,
            MemoryProtection::Locked,
        )
        .with_unseal_failure_owner(invoking_user().unwrap())
}

/// The outcome and refusal labels of every `vault.host-unlock` record written since `before`.
fn outcomes_since(logs: &Captured, before: usize) -> Vec<(String, Option<String>)> {
    logs.events(EVENT)
        .into_iter()
        .skip(before)
        .map(|record| {
            (
                record["host_unlock_outcome"].as_str().unwrap().to_owned(),
                record["refusal"].as_str().map(str::to_owned),
            )
        })
        .collect()
}

fn locked(outcome: LockOutcome, persisted: bool) -> LockResult {
    LockResult { outcome, persisted }
}

async fn an_explicit_lock_survives_a_restart_until_a_passphrase_unlock(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);
    let (service, state) = restarted(&fixture, profile, &handoff).await;
    assert_eq!(state, ServiceState::Ready);

    assert_eq!(service.lock(DRAIN).await, Ok(locked(LockOutcome::Cleared, true)));
    assert!(owner_lock_exists(&fixture));
    assert_eq!(fs::read(fixture.path("state").join(OWNER_LOCK)).unwrap(), b"");
    service.stop().await;
    drop(service);

    // An untrusted handoff would be a refusal had it been opened: the owner-lock file is read first.
    fs::set_permissions(&handoff, fs::Permissions::from_mode(0o644)).unwrap();
    let (service, state) = restarted(&fixture, profile, &handoff).await;
    assert_eq!(state, ServiceState::Locked);
    assert_eq!(service.status().await.host_unlock_outcome, Some(HostUnlockOutcome::OwnerLocked));
    assert_eq!(
        outcomes_since(&logs, before),
        [("unlocked".to_owned(), None), ("owner_locked".to_owned(), None)]
    );
    let record = &logs.events(EVENT)[before + 1];
    assert_audit_record(record, "INFO", &["host_unlock_outcome"]);
    assert_eq!(record["message"].as_str(), Some(message("owner_locked")));
    assert!(owner_lock_exists(&fixture), "host unlock never removes the file");

    let unlocked = service.unlock(passphrase()).await.unwrap();
    assert_eq!(
        unlocked,
        Unlocked {
            state: ServiceState::Ready,
            owner_lock_removed: true
        }
    );
    assert!(!owner_lock_exists(&fixture));
    service.stop().await;
    drop(service);

    dir.write(&secret);
    let (_, state) = restarted(&fixture, profile, &handoff).await;
    assert_eq!(state, ServiceState::Ready);
    assert_eq!(outcomes_since(&logs, before).last(), Some(&("unlocked".to_owned(), None)));
}

async fn a_failed_owner_lock_write_still_locks_and_says_so(profile: DeploymentProfile) {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);
    let service = start_on(&fixture, profile, OwnerLockFs::failing_write());
    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Ready);

    let result = service.lock(DRAIN).await;

    assert_eq!(result, Ok(locked(LockOutcome::Cleared, false)));
    assert_eq!(service.state().await, ServiceState::Locked);
    assert!(!owner_lock_exists(&fixture));
    let text = logs.text();
    assert!(
        text.contains("owner-lock file write failed") && text.contains("permission_denied"),
        "{text}"
    );
    assert_not_logged(&logs, &secret);
}

async fn a_failed_owner_lock_removal_still_unlocks_and_says_so(profile: DeploymentProfile) {
    let (logs, before) = logs_now();
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);
    fs::write(fixture.path("state").join(OWNER_LOCK), b"").unwrap();
    let service = start_on(&fixture, profile, OwnerLockFs::failing_removal());
    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Locked);
    assert_eq!(outcomes_since(&logs, before), [("owner_locked".to_owned(), None)]);

    let unlocked = service.unlock(passphrase()).await.unwrap();

    assert_eq!(
        unlocked,
        Unlocked {
            state: ServiceState::Ready,
            owner_lock_removed: false
        }
    );
    assert!(owner_lock_exists(&fixture));
    assert!(logs.text().contains("owner-lock file removal failed"));
}

async fn a_lock_in_locked_writes_nothing(profile: DeploymentProfile) {
    let fixture = Fixture::new().await;
    with_host_key(&fixture);
    let dir = HandoffDir::new();
    let service = start_on(&fixture, profile, OsFs);
    assert_eq!(service.unlock_at_start(&dir.path()).await, ServiceState::Locked);

    assert!(service.lock(DRAIN).await.is_err());

    assert!(!owner_lock_exists(&fixture));
}

async fn a_failed_owner_lock_write_is_retried_by_unlock_then_lock(profile: DeploymentProfile) {
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);
    let fs = OwnerLockFs::failing_write();
    let service = start_on(&fixture, profile, fs.clone());
    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Ready);
    assert_eq!(service.lock(DRAIN).await, Ok(locked(LockOutcome::Cleared, false)));
    fs.fail_write.store(false, Ordering::SeqCst);

    assert!(service.lock(DRAIN).await.is_err(), "a Locked service refuses a second lock");
    assert!(!owner_lock_exists(&fixture));
    assert_eq!(service.unlock(passphrase()).await.unwrap().state, ServiceState::Ready);
    assert!(!owner_lock_exists(&fixture), "unlock never writes the file");

    assert_eq!(service.lock(DRAIN).await, Ok(locked(LockOutcome::Cleared, true)));
    assert!(owner_lock_exists(&fixture));
}

async fn a_failed_owner_lock_removal_is_retried_by_lock_then_unlock(profile: DeploymentProfile) {
    let fixture = Fixture::new().await;
    with_host_key(&fixture);
    let dir = HandoffDir::new();
    fs::write(fixture.path("state").join(OWNER_LOCK), b"").unwrap();
    let fs = OwnerLockFs::failing_removal();
    let service = start_on(&fixture, profile, fs.clone());
    assert_eq!(service.unlock_at_start(&dir.path()).await, ServiceState::Locked);
    assert!(!service.unlock(passphrase()).await.unwrap().owner_lock_removed);
    fs.fail_removal.store(false, Ordering::SeqCst);

    assert_eq!(service.lock(DRAIN).await, Ok(locked(LockOutcome::Cleared, true)));
    assert!(owner_lock_exists(&fixture));

    assert_eq!(
        service.unlock(passphrase()).await.unwrap(),
        Unlocked {
            state: ServiceState::Ready,
            owner_lock_removed: true
        }
    );
    assert!(!owner_lock_exists(&fixture));
}

async fn init_removes_a_stale_owner_lock_so_the_new_vault_host_unlocks(profile: DeploymentProfile) {
    let fixture = Fixture::new().await;
    let (secret, _) = RecoveryKey::generate();
    let dir = HandoffDir::new();
    let handoff = dir.write(secret.expose_secret());
    let service = uninitialized(&fixture, profile, &handoff).await;
    fs::write(fixture.path("state").join(OWNER_LOCK), b"").unwrap();

    let (response, _, _) = init(&service, true).await;

    assert!(matches!(response, AdminResponse::Init { .. }), "{response:?}");
    assert!(!owner_lock_exists(&fixture));
    service.stop().await;
    drop(service);
    let (_, state) = restarted(&fixture, profile, &handoff).await;
    assert_eq!(state, ServiceState::Ready);
}

/// A `profile` service over `fs` on the vault in `fixture`, made Ready by host unlock, with the handoff's directory and
/// the host unlock identity's secret text, which a restart needs.
async fn ready_over(
    fixture: &Fixture,
    fs: OwnerLockFs,
    profile: DeploymentProfile,
) -> (Arc<ServiceContext<OwnerLockFs>>, HandoffDir, String) {
    let (secret, _) = with_host_key(fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);
    let service = Arc::new(start_on(fixture, profile, fs));
    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Ready);
    (service, dir, secret)
}

/// Sends `reset` to `service`, answers its confirmation with `confirmation`, and returns the service's answer.
async fn reset_confirmed(service: &Arc<ServiceContext<OwnerLockFs>>, confirmation: &str) -> AdminResponse {
    exchange(service, AdminRequest::Reset, &[confirmation]).await.0.response
}

/// The vault ID in the manifest in `fixture`: the confirmation of a reset that discards it.
fn vault_id(fixture: &Fixture) -> String {
    let manifest = fs::read(fixture.path("state/manifest.age")).unwrap();
    open_manifest(&identity(), &manifest).unwrap().vault_id().to_string()
}

/// Resets the vault in `fixture` through a Ready service over `fs` and returns the service's answer.
async fn reset_over(fixture: &Fixture, fs: OwnerLockFs, profile: DeploymentProfile) -> AdminResponse {
    let (service, _dir, _) = ready_over(fixture, fs, profile).await;
    reset_confirmed(&service, &vault_id(fixture)).await
}

/// Stops `service`, writes the handoff again and starts a `profile` service on the same vault, as a restart, crash or
/// reboot would; returns the state its host unlock leaves.
async fn state_after_restart(
    fixture: &Fixture,
    profile: DeploymentProfile,
    service: Arc<ServiceContext<OwnerLockFs>>,
    dir: &HandoffDir,
    secret: &str,
) -> ServiceState {
    service.stop().await;
    drop(service);
    restarted(fixture, profile, &dir.write(secret)).await.1
}

/// The start of the warning a `reset-failed` message ends with when a restart may open the vault.
const REOPEN_WARNING: &str = "; writing the owner-lock file failed or could not be confirmed, so if host unlock is set up, a restart, \
                              crash or reboot may open the vault unattended";

/// The message of a `reset-failed` answer.
fn reset_failed(response: &AdminResponse) -> &str {
    match response {
        AdminResponse::Error {
            code: ErrorCode::ResetFailed,
            message,
        } => message,
        other => panic!("expected reset-failed, got {other:?}"),
    }
}

fn sorted_names(fixture: &Fixture) -> Vec<String> {
    let mut names = file_names(fixture, "state");
    names.sort();
    names
}

/// A service that reached Ready by the host unlock handoff offers no `tpm` approver kind while no TPM signing helper socket
/// exists for it. The refusal comes before any prompt and changes nothing.
async fn the_tpm_approver_kind_is_unavailable_without_a_helper(profile: DeploymentProfile) {
    let fixture = Fixture::new().await;
    let (secret, _) = with_host_key(&fixture);
    let dir = HandoffDir::new();
    let handoff = dir.write(&secret);
    let service = Arc::new(service_on(&fixture, profile));
    assert_eq!(service.unlock_at_start(&handoff).await, ServiceState::Ready);
    let before = sorted_names(&fixture);
    let (path, stop) = serve_admin_as_owner(&service);
    let mut stream = UnixStream::connect(&path).await.unwrap();
    let request = AdminRequest::ApproverAdd {
        kind: RequestedSignerKind::Tpm,
        label: "laptop TPM".to_owned(),
    };
    send(&mut stream, &Frame::Request(request)).await;

    let exchanged = converse(&mut stream, &[]).await;

    let _ = stop.send(());
    assert!(
        matches!(
            exchanged.response,
            AdminResponse::Error {
                code: ErrorCode::ApproverKindUnavailable,
                ..
            }
        ),
        "{exchanged:?}"
    );
    assert_eq!((exchanged.prompts.len(), sorted_names(&fixture)), (0, before));
}

/// A fixture service looks for the TPM signing helper at the fixture's own path, never the system-wide one, so
/// [`the_tpm_approver_kind_is_unavailable_without_a_helper`] holds on a host with the protected service installed, and
/// a socket at that path is seen: the case's refusal is for want of a helper, not for want of looking.
async fn a_service_looks_for_the_helper_at_the_fixture_path(profile: DeploymentProfile) {
    let fixture = Fixture::new().await;
    let service = service_on(&fixture, profile);
    assert_eq!(service.tpm_helper_socket(), None);

    fs::write(fixture.helper_socket(), "").unwrap();

    assert_eq!(service.tpm_helper_socket(), Some(fixture.helper_socket()));
}

/// The admin server of `service` on its runtime directory, with the test's own account as the admin principal whatever
/// the service's profile, since the Container profile admits root only.
fn serve_admin_as_owner<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
) -> (PathBuf, tokio::sync::oneshot::Sender<()>) {
    let paths = service.paths().clone();
    let runtime_dir = paths.runtime_dir.clone().unwrap();
    let socket = AdminSocket::bind(&runtime_dir, paths.owner).unwrap();
    let principals = AdminPrincipals::new(DeploymentProfile::Development, paths.owner.uid);
    let server = AdminServer::new(principals, Handlers::for_service(service), Limits::default());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move { server.serve(socket, async { drop(stopped.await) }).await });
    (runtime_dir.join(ADMIN_SOCKET_NAME), stop)
}

async fn reset_writes_the_owner_lock_before_the_discard(profile: DeploymentProfile) {
    let fixture = Fixture::new().await;
    let fs = OwnerLockFs::default();

    let response = reset_over(&fixture, fs.clone(), profile).await;

    assert!(matches!(response, AdminResponse::Reset { .. }), "{response:?}");
    assert_eq!(
        *fs.lock_at_manifest_removal.lock().unwrap(),
        Some(true),
        "written before the discard's first removal"
    );
    assert!(
        !owner_lock_exists(&fixture),
        "a finished reset removes it with the other state files"
    );
}

async fn a_reset_whose_owner_lock_write_fails_still_completes(profile: DeploymentProfile) {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let fs = OwnerLockFs::failing_write();

    let response = reset_over(&fixture, fs.clone(), profile).await;

    assert!(matches!(response, AdminResponse::Reset { .. }), "{response:?}");
    assert_eq!(*fs.lock_at_manifest_removal.lock().unwrap(), Some(false));
    assert!(!fixture.path("state/manifest.age").exists());
    assert!(logs.text().contains("owner-lock file write failed"));
}

#[tokio::test]
async fn a_development_service_writes_and_removes_the_owner_lock_but_never_reads_it_at_startup() {
    let (_turn, logs, before) = turn().await;
    let fixture = Fixture::new().await;
    with_host_key(&fixture);
    let service = start_on(&fixture, DeploymentProfile::Development, OsFs);
    assert_eq!(service.state().await, ServiceState::Locked);
    let unlocked = service.unlock(passphrase()).await.unwrap();
    assert_eq!(
        unlocked,
        Unlocked {
            state: ServiceState::Ready,
            owner_lock_removed: true
        }
    );

    assert_eq!(service.lock(DRAIN).await, Ok(locked(LockOutcome::Cleared, true)));
    assert!(owner_lock_exists(&fixture));
    service.stop().await;
    drop(service);

    let service = start_on(&fixture, DeploymentProfile::Development, OsFs);
    assert_eq!(service.unlock_at_start(Path::new("/nonexistent")).await, ServiceState::Locked);
    assert!(service.unlock(passphrase()).await.unwrap().owner_lock_removed);
    assert!(!owner_lock_exists(&fixture));
    assert_eq!(logs.events(EVENT).len(), before, "a Development service never tries host unlock");
}

/// With the owner-lock file unwritten, every stop before `reset.unfinished` is durable leaves an Initialized vault that
/// host unlock opens on the next start, so the answer warns. Where the marker's rename did not land, a restart then
/// reaches Ready with no `unlock`, which is what the warning is about.
async fn a_reset_that_stops_at_begin_with_no_owner_lock_warns_that_a_restart_may_open_the_vault(profile: DeploymentProfile) {
    for fault in BEGIN_FAULTS {
        let fixture = Fixture::new().await;
        let fs = OwnerLockFs::failing_write();
        let (service, dir, secret) = ready_over(&fixture, fs.clone(), profile).await;
        fs.arm(fault);

        let response = reset_confirmed(&service, &vault_id(&fixture)).await;

        let message = reset_failed(&response);
        assert!(message.contains(REOPEN_WARNING), "{fault:?}: {message}");
        assert!(
            message.ends_with("Running `iron-vault reset` again writes the file again"),
            "{fault:?}: {message}"
        );
        let ended = message.starts_with("the reset's task ended without a result");
        assert_eq!(ended, fault == Fault::MarkerPanic, "{fault:?}: {message}");
        assert_eq!(service.state().await, ServiceState::Locked, "{fault:?}");
        assert!(fixture.path("state/manifest.age").exists(), "{fault:?}");
        assert!(!owner_lock_exists(&fixture), "{fault:?}");
        let marker = fixture.path("state").join(MARKER).exists();
        assert_eq!(marker, fault == Fault::MarkerSync, "{fault:?}");
        let expected = if marker { ServiceState::Locked } else { ServiceState::Ready };
        assert_eq!(
            state_after_restart(&fixture, profile, service, &dir, &secret).await,
            expected,
            "{fault:?}"
        );
    }
}

/// With the owner-lock file written, the same stops leave a vault that the next start keeps Locked, so no warning.
async fn a_reset_that_stops_at_begin_with_the_owner_lock_written_does_not_warn(profile: DeploymentProfile) {
    for fault in BEGIN_FAULTS {
        let fixture = Fixture::new().await;
        let fs = OwnerLockFs::default();
        let (service, dir, secret) = ready_over(&fixture, fs.clone(), profile).await;
        fs.arm(fault);

        let response = reset_confirmed(&service, &vault_id(&fixture)).await;

        let message = reset_failed(&response);
        assert!(!message.contains("owner-lock"), "{fault:?}: {message}");
        assert!(owner_lock_exists(&fixture), "{fault:?}");
        assert_eq!(
            state_after_restart(&fixture, profile, service, &dir, &secret).await,
            ServiceState::Locked,
            "{fault:?}"
        );
    }
}

/// Once `reset.unfinished` is durable, or when a reset resumes an interrupted one, the directories read Unfinished reset,
/// which host unlock never opens, so neither a failed removal nor a resumed reset that stops at `begin` warns, though the
/// owner-lock file was never written.
async fn a_reset_past_its_commit_point_or_resumed_does_not_warn(profile: DeploymentProfile) {
    let fixture = Fixture::new().await;
    let fs = OwnerLockFs::failing_write();
    let (service, dir, secret) = ready_over(&fixture, fs.clone(), profile).await;
    fs.arm(Fault::ManifestRemoval);

    let at_removal = reset_confirmed(&service, &vault_id(&fixture)).await;

    let message = reset_failed(&at_removal);
    assert!(message.contains("partly discarded") && !message.contains("owner-lock"), "{message}");
    assert!(fixture.path("state").join(MARKER).exists());

    fs.arm(Fault::Marker);
    let state_dir = service.paths().state_dir.to_str().unwrap().to_owned();
    let resumed = reset_confirmed(&service, &state_dir).await;

    let message = reset_failed(&resumed);
    assert!(
        message.contains("the vault is unchanged") && !message.contains("owner-lock"),
        "{message}"
    );
    assert!(!owner_lock_exists(&fixture));
    assert_eq!(
        state_after_restart(&fixture, profile, service, &dir, &secret).await,
        ServiceState::Locked
    );
}
