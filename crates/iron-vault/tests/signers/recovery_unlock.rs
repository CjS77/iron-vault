// SPDX-License-Identifier: MPL-2.0
//! `ServiceContext::recovery_unlock` against a running service on a vault `init` made over the admin socket
//! (`design/recovery-unlock.md`): Locked to Ready with a new vault passphrase, the states and keys refused, the two
//! attempt limits kept apart, the approval passphrase comparison, a failed write step and what reaches the log.
//!
//! The log buffer is shared by every test of this binary, so each test finds its own records by its vault ID, its new
//! recipient key, or a refusal label only it produces.

#![cfg(target_os = "linux")]

use crate::common;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::approval_harness::{assert_audit_record, captured_logs, shutdown, state_dir_lock};
use common::recipient_harness::{APPROVAL_PASSPHRASE, Fixture, VAULT_PASSPHRASE, exchange, init, refusal, unlock};
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode};
use iron_vault::config_check::UpstreamSettings;
use iron_vault::deployment::DeploymentProfile;
use iron_vault::path_metadata::invoking_user;
use iron_vault::service_context::{RecoveryUnlockRefusal, RecoveryUnlocked, ServiceContext};
use iron_vault::service_state::ServiceState;
use iron_vault_store::{
    ApprovalState, ApproverId, ApproverLabel, ApproverPublicKey, OsFs, PinnedApprover, RecipientEntry, RecipientIdentity,
    RecipientInventory, RecipientLabel, RecipientRole, RecipientSet, RecoveryCheckRecord, RecoveryKey, SignatureAlgorithm, SignerKind,
    StoreFs, UtcSecond, envelope_digest, open_recipient_inventory, seal_recipient_inventory, unwrap_identity, unwrap_verified_identity,
    wrap_identity,
};
use secrecy::{ExposeSecret, SecretString};

const NEW_PASSPHRASE: &str = "RECOVER-new-vault-passphrase-7a3f";

/// A started service on a vault `init` made, Locked, and the recovery key `init` showed.
async fn locked(fixture: &Fixture) -> (Arc<ServiceContext>, String) {
    let service = fixture.start();
    let key = init(&service).await;
    (service, key)
}

fn identity(text: &str) -> RecipientIdentity {
    RecipientIdentity::parse(&SecretString::from(text.to_owned())).unwrap()
}

/// A key that is no recipient of any vault here.
fn stranger() -> RecipientIdentity {
    identity(RecoveryKey::generate().0.expose_secret())
}

async fn recover<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    key: &str,
    passphrase: &str,
) -> Result<RecoveryUnlocked, RecoveryUnlockRefusal> {
    service
        .recovery_unlock(identity(key), SecretString::from(passphrase.to_owned()))
        .await
}

/// The recipient inventory on disk, opened with `key`.
fn inventory(fixture: &Fixture, key: &str) -> RecipientInventory {
    let vault = unwrap_identity(&fs::read(fixture.path("state/identity.age")).unwrap(), &identity(key)).unwrap();
    open_recipient_inventory(&vault, &fs::read(fixture.path("state/recipients.age")).unwrap()).unwrap()
}

fn operational(fixture: &Fixture, key: &str) -> Vec<RecipientEntry> {
    inventory(fixture, key)
        .entries()
        .filter(|entry| entry.role() == RecipientRole::Operational)
        .cloned()
        .collect()
}

/// Enrolls a fresh key under `role` beside the current recipients, writing both files as a recipient change would.
fn enrol(fixture: &Fixture, key: &str, role: RecipientRole) -> String {
    let vault = unwrap_identity(&fs::read(fixture.path("state/identity.age")).unwrap(), &identity(key)).unwrap();
    let current = inventory(fixture, key);
    let (secret, added) = RecoveryKey::generate();
    let added = RecipientEntry::new(added, role, RecipientLabel::new("old laptop").unwrap(), UtcSecond::EPOCH);
    let entries = current.entries().cloned().chain([added]).collect::<Vec<_>>();
    let envelope = wrap_identity(&vault, &RecipientSet::new(entries.iter().map(|e| e.key().clone())).unwrap()).unwrap();
    let inventory = RecipientInventory::new(current.vault_id(), envelope_digest(&envelope), entries).unwrap();
    fs::write(fixture.path("state/identity.age"), envelope).unwrap();
    fs::write(
        fixture.path("state/recipients.age"),
        seal_recipient_inventory(&vault, &inventory).unwrap(),
    )
    .unwrap();
    secret.expose_secret().to_owned()
}

/// Unlocks over the admin socket with `passphrase` and returns the response.
async fn unlock_with(service: &Arc<ServiceContext>, passphrase: &str) -> AdminResponse {
    exchange(service, AdminRequest::Unlock, &[passphrase.as_bytes()]).await.0
}

/// The approval state on disk and the pinned software approver's ID, read with the service stopped.
fn approval_state(fixture: &Fixture, key: &str) -> (ApprovalState, ApproverId) {
    let lock = state_dir_lock(&fixture.path("state"));
    let (vault, vault_id) = unwrap_verified_identity(&lock, &OsFs, &identity(key)).unwrap();
    let state = ApprovalState::load(&lock, &OsFs, &vault, vault_id).unwrap();
    let id = state.approvers()[0].id();
    (state, id)
}

/// Enrolls a `tpm` approver with a stand-in key beside the one `init` pinned. Call it with the service stopped.
fn enroll_tpm_approver(fixture: &Fixture, key: &str) {
    let lock = state_dir_lock(&fixture.path("state"));
    let (vault, vault_id) = unwrap_verified_identity(&lock, &OsFs, &identity(key)).unwrap();
    let mut state = ApprovalState::load(&lock, &OsFs, &vault, vault_id).unwrap();
    let point = p256::ecdsa::SigningKey::from_slice(&[9; 32])
        .unwrap()
        .verifying_key()
        .to_encoded_point(false);
    let public = ApproverPublicKey::new(SignatureAlgorithm::EcdsaP256, point.as_bytes().to_vec()).unwrap();
    let label = ApproverLabel::new("laptop TPM").unwrap();
    let approver = PinnedApprover::new(ApproverId::generate(), SignerKind::Tpm, public, label, UtcSecond::EPOCH).unwrap();
    state.enroll_approver(&lock, &OsFs, &vault, approver).unwrap();
}

/// The one `vault.recovery-unlock` record for `unlocked`'s vault.
fn unlock_record(unlocked: &RecoveryUnlocked) -> serde_json::Value {
    let records = captured_logs().events("vault.recovery-unlock");
    let mine: Vec<_> = records
        .iter()
        .filter(|r| r["vault_id"] == unlocked.vault_id.to_string().as_str())
        .collect();
    assert_eq!(mine.len(), 1, "{records:?}");
    mine[0].clone()
}

#[tokio::test]
async fn the_recovery_key_unlocks_into_ready_and_after_a_restart_only_the_new_passphrase_does() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let old = operational(&fixture, &key);
    fs::write(fixture.path("state/locked-by-owner"), b"").unwrap();
    fs::write(fixture.path("state/recover-backup-5c1d.txt~"), b"SECRET-CONTENT").unwrap();

    let unlocked = recover(&service, &key, NEW_PASSPHRASE).await.unwrap();

    assert_eq!(
        (
            unlocked.state,
            unlocked.owner_lock_removed,
            unlocked.record_error.clone(),
            unlocked.retired
        ),
        (ServiceState::Ready, true, None, 1)
    );
    assert_eq!(service.state().await, ServiceState::Ready);
    assert!(!fixture.path("state/locked-by-owner").exists());
    let record = RecoveryCheckRecord::decode(&fs::read(fixture.path("state/recovery.toml")).unwrap()).unwrap();
    assert!(record.last_checked().is_some(), "{record:?}");
    let now = operational(&fixture, &key);
    assert_eq!(now.len(), 1);
    assert_ne!(now[0].key(), old[0].key());
    assert_eq!(now[0].label().as_str(), "vault passphrase");
    let event = unlock_record(&unlocked);
    assert_audit_record(&event, "INFO", &["vault_id", "recipient", "retired", "recorded"]);
    assert_eq!(
        (event["recipient"].as_str(), event["retired"].as_u64(), event["recorded"].as_bool()),
        (Some(now[0].key().to_string().as_str()), Some(1), Some(true))
    );
    assert!(logs.has_field("recipient.added", "recipient", &now[0].key().to_string()));
    assert!(logs.has_field("recipient.removed", "recipient", &old[0].key().to_string()));
    let foreign: Vec<_> = logs
        .events("vault.foreign-file")
        .into_iter()
        .filter(|record| record["file"] == "recover-backup-5c1d.txt~")
        .collect();
    assert_eq!(foreign.len(), 1, "{foreign:?}");
    assert_audit_record(&foreign[0], "WARN", &["file"]);

    shutdown(service).await;
    let service = fixture.start();
    let (code, _) = refusal(unlock_with(&service, VAULT_PASSPHRASE).await);
    assert_eq!(code, ErrorCode::UnlockDenied);
    assert!(matches!(unlock_with(&service, NEW_PASSPHRASE).await, AdminResponse::Unlock { .. }));
    assert_eq!(service.state().await, ServiceState::Ready);
    let text = logs.text();
    [key.as_str(), NEW_PASSPHRASE, "AGE-SECRET-KEY", "SECRET-CONTENT"]
        .iter()
        .for_each(|secret| assert!(!text.contains(secret), "a secret reached the log"));
}

#[tokio::test]
async fn ready_and_unavailable_are_refused_and_told_to_lock_first() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    unlock(&service).await;
    let before = fixture.state_files();

    let ready = recover(&service, &key, NEW_PASSPHRASE).await.unwrap_err();

    assert!(matches!(ready, RecoveryUnlockRefusal::WrongState(ServiceState::Ready)), "{ready:?}");
    assert!(ready.to_string().contains("run `iron-vault lock` first"), "{ready}");
    assert_eq!(fixture.state_files(), before);
    assert!(logs.has_field("vault.unlock-refused", "refusal", "wrong_state"));

    service.lock(std::time::Duration::from_secs(5)).await.unwrap();
    fs::remove_file(fixture.path("state/approval.age")).unwrap();
    let _ = unlock_with(&service, VAULT_PASSPHRASE).await;
    assert!(matches!(service.state().await, ServiceState::Unavailable(_)));

    let unavailable = recover(&service, &key, NEW_PASSPHRASE).await.unwrap_err();

    assert!(
        matches!(unavailable, RecoveryUnlockRefusal::WrongState(ServiceState::Unavailable(_))),
        "{unavailable:?}"
    );
    assert!(unavailable.to_string().contains("run `iron-vault lock` first"), "{unavailable}");
}

#[tokio::test]
async fn wrong_keys_count_apart_from_wrong_passphrases_and_the_sixth_in_a_row_is_refused() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let before = fixture.state_files();
    let now = tokio::time::Instant::now;

    for _ in 0..5 {
        let refused = service
            .recovery_unlock(stranger(), SecretString::from(NEW_PASSPHRASE))
            .await
            .unwrap_err();
        assert!(matches!(refused, RecoveryUnlockRefusal::KeyRejected(_)), "{refused:?}");
    }
    assert!(service.attempt_limiter().await.check(now()).is_ok());
    let sixth = service
        .recovery_unlock(stranger(), SecretString::from(NEW_PASSPHRASE))
        .await
        .unwrap_err();

    assert!(matches!(sixth, RecoveryUnlockRefusal::RateLimited(_)), "{sixth:?}");
    assert!(matches!(
        service.recovery_unlock_allowed().await,
        Err(RecoveryUnlockRefusal::RateLimited(_))
    ));
    assert_eq!(fixture.state_files(), before);
    let limited = logs
        .events("vault.recovery-unlock-refused")
        .into_iter()
        .find(|r| r["refusal"] == "rate_limited")
        .unwrap();
    assert_audit_record(&limited, "WARN", &["refusal", "retry_after"]);
    assert!(logs.has_field("vault.recovery-unlock-refused", "refusal", "not_a_recipient"));

    // A wrong passphrase leaves the recovery key count alone: four wrong keys and one wrong passphrase still allow a try.
    {
        let mut keys = service.recovery_attempt_limiter().await;
        keys.record_success();
        (0..4).for_each(|_| keys.record_failure(now()));
    }
    let (code, _) = refusal(unlock_with(&service, "RECOVER-a-wrong-vault-passphrase").await);
    assert_eq!(code, ErrorCode::UnlockDenied);
    assert!(service.recovery_attempt_limiter().await.check(now()).is_ok());

    // A cooled-down passphrase limit does not stop the right key, which clears both counts.
    {
        let mut passphrases = service.attempt_limiter().await;
        (0..4).for_each(|_| passphrases.record_failure(now()));
        assert!(passphrases.check(now()).is_err());
    }
    recover(&service, &key, NEW_PASSPHRASE).await.unwrap();
    assert!(service.attempt_limiter().await.check(now()).is_ok());
    let mut keys = service.recovery_attempt_limiter().await;
    (0..4).for_each(|_| keys.record_failure(now()));
    assert!(keys.check(now()).is_ok(), "the recovery key count was not cleared");
}

#[tokio::test]
async fn a_key_that_is_not_a_recovery_recipient_is_refused_and_not_counted() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let added = enrol(&fixture, &key, RecipientRole::Added);
    let before = fixture.state_files();

    for _ in 0..6 {
        let refused = recover(&service, &added, NEW_PASSPHRASE).await.unwrap_err();
        assert!(matches!(refused, RecoveryUnlockRefusal::NotRecoveryRole), "{refused:?}");
    }

    assert!(service.recovery_attempt_limiter().await.check(tokio::time::Instant::now()).is_ok());
    assert_eq!(fixture.state_files(), before);
    assert_eq!(service.state().await, ServiceState::Locked);
    let refused = logs
        .events("vault.recovery-unlock-refused")
        .into_iter()
        .find(|r| r["refusal"] == "not_recovery_role")
        .unwrap();
    assert_audit_record(&refused, "WARN", &["refusal"]);
}

#[tokio::test]
async fn an_approval_passphrase_is_refused_before_any_write_and_not_counted() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let before = fixture.state_files();

    let refused = recover(&service, &key, APPROVAL_PASSPHRASE).await.unwrap_err();

    assert!(matches!(refused, RecoveryUnlockRefusal::PassphraseRejected), "{refused:?}");
    assert_eq!(refused.to_string(), "the vault and approval passphrases must differ");
    assert_eq!(fixture.state_files(), before);
    assert_eq!(service.state().await, ServiceState::Locked);
    let mut limiter = service.recovery_attempt_limiter().await;
    (0..4).for_each(|_| limiter.record_failure(tokio::time::Instant::now()));
    assert!(
        limiter.check(tokio::time::Instant::now()).is_ok(),
        "the refusal counted as a wrong key"
    );
    drop(limiter);
    let rejected = logs
        .events("vault.recovery-unlock-refused")
        .into_iter()
        .find(|r| r["refusal"] == "passphrase_rejected")
        .unwrap();
    assert_audit_record(&rejected, "WARN", &["refusal"]);
    assert!(!logs.text().contains(APPROVAL_PASSPHRASE));
}

#[tokio::test]
async fn a_tpm_approver_is_skipped_by_the_comparison() {
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    shutdown(service).await;
    enroll_tpm_approver(&fixture, &key);
    let service = fixture.start();

    let unlocked = recover(&service, &key, NEW_PASSPHRASE).await.unwrap();

    assert_eq!(unlocked.retired, 1);
    assert_eq!(operational(&fixture, &key).len(), 1);
}

#[tokio::test]
async fn a_damaged_approver_envelope_does_not_block_even_with_its_passphrase() {
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    shutdown(service).await;
    let (_, id) = approval_state(&fixture, &key);
    fs::write(fixture.path(&format!("state/approver-{id}.age")), b"not an age file").unwrap();
    let service = fixture.start();

    let unlocked = recover(&service, &key, APPROVAL_PASSPHRASE).await.unwrap();

    assert_eq!(unlocked.retired, 1);
}

#[tokio::test]
async fn an_unloadable_approval_state_skips_the_comparison_and_every_write_step_runs() {
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let old = operational(&fixture, &key);
    let envelope = fs::read(fixture.path("state/operational.age")).unwrap();
    fs::remove_file(fixture.path("state/approval.age")).unwrap();

    let unlocked = recover(&service, &key, APPROVAL_PASSPHRASE).await.unwrap();

    assert!(matches!(unlocked.state, ServiceState::Unavailable(_)), "{unlocked:?}");
    assert_eq!(unlocked.retired, 1);
    assert_ne!(fs::read(fixture.path("state/operational.age")).unwrap(), envelope);
    let now = operational(&fixture, &key);
    assert_eq!(now.len(), 1);
    assert_ne!(now[0].key(), old[0].key());
    assert_eq!(unlock_record(&unlocked)["retired"].as_u64(), Some(1));
}

#[tokio::test]
async fn a_failed_passphrase_write_leaves_the_service_locked_and_a_second_run_retires_both_old_recipients() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let fs = FailingEnvelopeRename::default();
    let upstream = UpstreamSettings::new(DeploymentProfile::Development, invoking_user().unwrap());
    let service = fixture.start_on(upstream, fs.clone());
    let key = init(&service).await;
    let envelope = std::fs::read(fixture.path("state/operational.age")).unwrap();
    fs.armed.store(true, Ordering::SeqCst);

    let failed = recover(&service, &key, NEW_PASSPHRASE).await.unwrap_err();

    assert!(
        matches!(&failed, RecoveryUnlockRefusal::Failed(error) if error.vault_passphrase().label() == "old"),
        "{failed:?}"
    );
    assert!(failed.to_string().contains("run `iron-vault unlock --recovery` again"), "{failed}");
    assert_eq!(service.state().await, ServiceState::Locked);
    assert_eq!(std::fs::read(fixture.path("state/operational.age")).unwrap(), envelope);
    assert_eq!(operational(&fixture, &key).len(), 2);
    let record = logs
        .events("vault.recovery-unlock-failed")
        .into_iter()
        .find(|r| r["step"] == "passphrase" && r["vault_passphrase"] == "old")
        .unwrap();
    assert_audit_record(&record, "WARN", &["step", "error_kind", "vault_passphrase"]);
    assert_eq!(record["error_kind"], "permission_denied");

    fs.armed.store(false, Ordering::SeqCst);
    let unlocked = recover(&service, &key, NEW_PASSPHRASE).await.unwrap();

    assert_eq!((unlocked.state, unlocked.retired), (ServiceState::Ready, 2));
    assert_eq!(operational(&fixture, &key).len(), 1);
}

/// The real filesystem, except that once armed the rename onto `operational.age` fails, before anything is replaced.
#[derive(Clone, Default)]
struct FailingEnvelopeRename {
    armed: Arc<AtomicBool>,
}

impl StoreFs for FailingEnvelopeRename {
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
        if self.armed.load(Ordering::SeqCst) && to.file_name().is_some_and(|name| name == "operational.age") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        OsFs.rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        OsFs.remove_file(path)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        OsFs.sync_dir(dir)
    }

    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        OsFs.list_dir(dir)
    }

    fn read_bounded(&self, path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
        OsFs.read_bounded(path, max_len)
    }
}
