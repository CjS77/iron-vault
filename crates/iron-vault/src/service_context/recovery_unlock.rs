// SPDX-License-Identifier: MPL-2.0
//! Runs the service's part of a [recovery unlock](../../../../design/recovery-unlock.md): the owner's recovery key opens
//! a Locked vault and a new vault passphrase replaces the forgotten one in the same step.
//!
//! The checks `unlock` makes come first, then the service waits for the service-wide lock and makes them again under the
//! context's mutex. One blocking task owns both guards and runs the [write order](../../../../design/recovery-unlock.md#write-order):
//!
//! ```text
//! step 1  open        unwrap identity.age with the key, inventory check, role check, approval passphrase comparison,
//!                     seal the new operational identity
//! 2 to 4              replace_operational_identity: enroll, passphrase, retire
//! step 5  finish      owner-lock file, recovery check record, both attempt counts
//! ```
//!
//! So a CLI that hangs up after the last prompt stops nothing: the task runs to its end and logs how it ended. It hands
//! the guards back for the move to Checking, as `unlock` makes it.
//!
//! Cancel-safe in the same sense as `unlock`: a future dropped before the blocking task starts leaves no write. One
//! dropped after it starts lets the writes finish but never moves to Checking, so the service stays Locked with the new
//! passphrase in force, the owner-lock file gone unless its removal failed, and both attempt counts cleared. `unlock` or
//! `unlock --recovery` can then open it.

use std::sync::Arc;

use iron_vault_store::{
    ApprovalPassphrase, ApprovalState, ChangeCommitted, EnvelopeError, ErrorKindLabel, InventoryCheckError, InventoryDamage,
    NewOperational, OperationalIdentity, Passphrase, RecipientChangeError, RecipientChangeRefusal, RecipientIdentity, RecipientInventory,
    RecipientKey, RecipientRole, RecoveryCheckError, ReplaceOperationalError, ReplaceOperationalFault, ReplaceOperationalStep, SignError,
    SignerKind, StateDirLock, StoreFs, UtcSecond, VaultId, VaultIdentity, VaultPassphraseInForce, WriteError, check_recipient_inventory,
    open_signer_key, operational_entry, read_signer_key, remove_owner_lock, replace_operational_identity, seal_passphrase_envelope,
    unwrap_verified_identity,
};
use secrecy::SecretString;

use super::recipients::step_failure_kind;
use super::recovery::record_check;
use super::reminder::{ReminderSchedule, SharedSchedule, with_schedule};
use super::{Inner, ServiceContext, ServiceLocks, UnlockRefusal, log_foreign_files, owner_lock, refuse_unlock};
use crate::attempt_limit::AttemptsCoolingDown;
use crate::audit::AuditEvent;
use crate::audit::recipient::{Added, ChangeRecovered, InventoryDamaged, Removed};
use crate::audit::vault::{RecoveryUnlockFailed, RecoveryUnlockRefused, RecoveryUnlocked as RecoveryUnlockEvent};
use crate::service_state::{AdminOperation, ServiceEvent, ServiceState};

/// Why a recovery unlock left the service Locked. No variant holds key or passphrase text.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryUnlockRefusal {
    /// The service is not Locked, at the request or under the lock.
    #[error("{}", wrong_state_message(*.0))]
    WrongState(ServiceState),
    /// A check shared with `unlock` refused: the vault is not Initialized, or memory is not locked.
    #[error(transparent)]
    Unlock(UnlockRefusal),
    /// The text the owner typed is not a recovery key. The admin handler parses the key, so it builds this refusal; it
    /// does not count against the recovery key attempt limit, since no key was judged.
    #[error("the text is not an AGE-SECRET-KEY-1... recovery key")]
    InvalidKey,
    /// The new vault passphrase is empty, so it can be neither sealed nor compared.
    #[error("the new vault passphrase is empty")]
    EmptyPassphrase,
    /// The system clock is outside the range the vault can record.
    #[error("the system clock is outside the years 1970 to 9999")]
    ClockUnusable,
    /// Too many keys in a row could not be shown to open this vault, so no key is judged until the cooldown ends. The
    /// message names no cause: damage can lead here as well as wrong keys.
    #[error("too many recovery keys in a row could not be shown to open this vault; try again in {} seconds", .0.retry_after)]
    RateLimited(AttemptsCoolingDown),
    /// The key was judged and could not be shown to open this vault; counted by the recovery key attempt limit. A wrong
    /// key causes this, and so can damage to its stanza in `identity.age` or to `manifest.age`, which the check cannot
    /// tell apart, so the message claims neither.
    #[error("the recovery key could not be shown to open this vault")]
    KeyRejected(RecoveryCheckError),
    /// The key opens this vault but is not enrolled as a `recovery` recipient.
    #[error("the key opens this vault but is not one of its recovery keys")]
    NotRecoveryRole,
    /// A file the open needs could not be read or is malformed, so the key was not judged.
    #[error("the vault could not be opened: {0}")]
    Unavailable(RecoveryCheckError),
    /// The inventory check found the recipient inventory missing or damaged; nothing was written. The key had already
    /// opened the vault, so the message says so, and another recovery key would meet the same damage.
    #[error("the key opens this vault, but {0}, so the other recipients could not be kept; nothing was changed")]
    InventoryDamaged(InventoryDamage),
    /// The inventory check could not finish or discard a staged recipient change.
    #[error("the inventory check could not settle a staged recipient change: {0}; {RETRY}")]
    InventoryWrite(WriteError),
    /// The new vault passphrase opens an approver key envelope. It names no approver.
    #[error("the vault and approval passphrases must differ")]
    PassphraseRejected,
    /// Enrolling the new operational recipient breaks the recipient change rule; nothing was written.
    #[error("{0}")]
    SetInvalid(RecipientChangeRefusal),
    /// The new operational identity could not be sealed to the new passphrase; nothing was written.
    #[error("the new passphrase envelope could not be sealed: {0}; {RETRY}")]
    SealFailed(EnvelopeError),
    /// A write step failed; the error says which vault passphrase opens the vault now.
    #[error("{error}; {advice}", error = .0, advice = retry_advice(.0.vault_passphrase()))]
    Failed(ReplaceOperationalError),
    /// The task running the recovery unlock ended without a result.
    #[error("the recovery unlock did not finish")]
    Interrupted,
}

/// What a failure that leaves the old passphrase in force tells the owner to do.
const RETRY: &str = "the vault passphrase is unchanged; run `iron-vault unlock --recovery` again";

/// What a recovery unlock came to besides the state it settled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryUnlocked {
    /// The state the config check settled the service in: Ready or Unavailable. The new passphrase is in force in both.
    pub state: ServiceState,
    /// `true` if and only if the owner-lock file is gone, as for `unlock`.
    pub owner_lock_removed: bool,
    /// The vault ID in the manifest the recovery key opened.
    pub vault_id: VaultId,
    /// Why the recovery check record was not written; `None` when it was.
    pub record_error: Option<ErrorKindLabel>,
    /// How many operational recipients were retired.
    pub retired: usize,
}

/// The new vault passphrase in the two forms the store keeps apart: the one it is sealed with and the one it is
/// compared with approver key envelopes as.
struct NewPassphrase {
    vault: Passphrase,
    approval: ApprovalPassphrase,
}

/// What step 1 leaves for the write steps. The new operational identity is dropped with it, after step 4.
struct Opened {
    identity: VaultIdentity,
    vault_id: VaultId,
    inventory: RecipientInventory,
    operational: RecipientIdentity,
    envelope: Vec<u8>,
}

/// What the blocking task did, for the move to Checking and the result.
struct Recovered {
    identity: VaultIdentity,
    vault_id: VaultId,
    owner_lock_removed: bool,
    record_error: Option<ErrorKindLabel>,
    retired: usize,
}

impl<F: StoreFs + Send + Sync + 'static> ServiceContext<F> {
    /// Runs the checks that come before the recovery key prompt, in `unlock`'s order: the state, the initialization
    /// state, memory, then the recovery key attempt limit. The vault passphrase attempt limit is not consulted. Foreign
    /// files beside the manifest are left for the check under the lock to log, so each is logged once per recovery unlock.
    pub async fn recovery_unlock_allowed(&self) -> Result<(), RecoveryUnlockRefusal> {
        let (state, attempts) = {
            let inner = self.inner.lock().await;
            (inner.state, inner.recovery_attempts.check(tokio::time::Instant::now()))
        };
        self.require_recoverable(state, attempts).await.map(drop)
    }

    /// Opens the Locked vault with `recovery_key` and makes `new_passphrase` the vault passphrase
    /// ([recovery unlock](../../../../design/recovery-unlock.md)).
    ///
    /// `new_passphrase` is the rule-checked text, not a [`Passphrase`]: it is sealed as the vault passphrase and also
    /// tried as an approval passphrase on each software approver's key envelope, and the store keeps those two types
    /// apart so nothing else turns one into the other.
    ///
    /// It waits for the service-wide lock, as `unlock` does, then makes the checks again under the context's mutex. A
    /// refusal or a failed write leaves the service Locked. Once the writes finish the service moves to Checking and
    /// settles in Ready or Unavailable, with the new passphrase in force either way. An empty new passphrase is refused
    /// first, before the state check and with no event, because it never reaches the vault.
    pub async fn recovery_unlock(
        &self,
        recovery_key: RecipientIdentity,
        new_passphrase: SecretString,
    ) -> Result<RecoveryUnlocked, RecoveryUnlockRefusal> {
        let passphrase = NewPassphrase::new(new_passphrase)?;
        let service_wide = Arc::clone(&self.service_wide).lock_owned().await;
        let inner = Arc::clone(&self.inner).lock_owned().await;
        let foreign = self
            .require_recoverable(inner.state, inner.recovery_attempts.check(tokio::time::Instant::now()))
            .await?;
        log_foreign_files(&foreign);
        // Read under the lock: the check record's `last_checked` is the time of step 1, not of the request.
        let now = self.clock.now().map_err(|_| RecoveryUnlockRefusal::ClockUnusable)?;
        let (locks, setup, reminders) = (Arc::clone(&self.locks), Arc::clone(&self.setup), Arc::clone(&self.reminders));
        let (service_wide, inner, recovered) = tokio::task::spawn_blocking(move || {
            let mut inner = inner;
            let recovered = recover(&locks, &setup.fs, &reminders, &mut inner, &recovery_key, &passphrase, now);
            drop((recovery_key, passphrase));
            (service_wide, inner, recovered)
        })
        .await
        .map_err(|_| RecoveryUnlockRefusal::Interrupted)?;
        let recovered = recovered?;
        let state = self
            .check_and_settle_detached(service_wide, inner, ServiceEvent::UnlockSucceeded, Arc::new(recovered.identity))
            .await
            .map_err(|illegal| refuse_wrong_state(illegal.state))?;
        self.evaluate_recovery_reminder().await;
        Ok(RecoveryUnlocked {
            state,
            owner_lock_removed: recovered.owner_lock_removed,
            vault_id: recovered.vault_id,
            record_error: recovered.record_error,
            retired: recovered.retired,
        })
    }

    /// Refuses unless the service is Locked, the vault is Initialized, memory is protected and `attempts`, the recovery
    /// key attempt limit's answer, allows a try, and returns the foreign files beside the manifest. The shared checks log
    /// `vault.unlock-refused`, as for `unlock`. The foreign files are not logged here, because the check runs twice per
    /// recovery unlock: the caller under the lock logs them.
    async fn require_recoverable(
        &self,
        state: ServiceState,
        attempts: Result<(), AttemptsCoolingDown>,
    ) -> Result<Vec<String>, RecoveryUnlockRefusal> {
        if !state.admin_allows(AdminOperation::Unlock) {
            return Err(refuse_wrong_state(state));
        }
        let foreign = self.require_initialized().await.map_err(RecoveryUnlockRefusal::Unlock)?;
        self.require_locked_memory().map_err(RecoveryUnlockRefusal::Unlock)?;
        attempts.map_err(RecoveryUnlockRefusal::RateLimited).inspect_err(log_refusal)?;
        Ok(foreign)
    }

    /// Returns the recovery key attempt limiter, so a test can see that a wrong key does not touch the other one.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn recovery_attempt_limiter(&self) -> tokio::sync::MappedMutexGuard<'_, crate::attempt_limit::AttemptLimiter> {
        tokio::sync::MutexGuard::map(self.inner.lock().await, |inner| &mut inner.recovery_attempts)
    }
}

impl NewPassphrase {
    fn new(text: SecretString) -> Result<Self, RecoveryUnlockRefusal> {
        let vault = Passphrase::new(text.clone()).map_err(|_| RecoveryUnlockRefusal::EmptyPassphrase)?;
        let approval = ApprovalPassphrase::new(text).map_err(|_| RecoveryUnlockRefusal::EmptyPassphrase)?;
        Ok(Self { vault, approval })
    }
}

/// Runs steps 1 to 5 under the lock and logs how they ended. Only a judged key that could not be shown to open the
/// vault counts against the recovery key attempt limit, whether a wrong key or damage caused it: the check cannot tell
/// them apart, and a file it could not use leaves the key unjudged, so that does not count.
fn recover(
    locks: &ServiceLocks,
    fs: &impl StoreFs,
    reminders: &SharedSchedule,
    inner: &mut Inner,
    key: &RecipientIdentity,
    passphrase: &NewPassphrase,
    now: UtcSecond,
) -> Result<Recovered, RecoveryUnlockRefusal> {
    let opened = open(&locks.state, fs, key, passphrase);
    if matches!(opened, Err(RecoveryUnlockRefusal::KeyRejected(_))) {
        inner.recovery_attempts.record_failure(tokio::time::Instant::now());
    }
    let opened = opened.inspect_err(log_refusal)?;
    let retired = replace(&locks.state, fs, key, &opened, now).inspect_err(log_refusal)?;
    Ok(finish(locks, fs, reminders, inner, opened, retired, now))
}

/// Step 1: judges the key, then compares the new passphrase with the approval passphrases and seals it. Nothing is
/// written but the inventory check's settling of a staged recipient change.
fn open(
    lock: &StateDirLock,
    fs: &impl StoreFs,
    key: &RecipientIdentity,
    passphrase: &NewPassphrase,
) -> Result<Opened, RecoveryUnlockRefusal> {
    let (identity, vault_id) = unwrap_verified_identity(lock, fs, key).map_err(judged)?;
    let inventory = checked_inventory(lock, fs, &identity, vault_id)?;
    if inventory.get(&key.recipient_key()).map(|entry| entry.role()) != Some(RecipientRole::Recovery) {
        return Err(RecoveryUnlockRefusal::NotRecoveryRole);
    }
    if opens_an_approver_key(lock, fs, &identity, vault_id, &passphrase.approval) {
        return Err(RecoveryUnlockRefusal::PassphraseRejected);
    }
    let (operational, _) = OperationalIdentity::generate();
    let envelope = seal_passphrase_envelope(&operational, &passphrase.vault).map_err(RecoveryUnlockRefusal::SealFailed)?;
    Ok(Opened {
        identity,
        vault_id,
        inventory,
        operational,
        envelope,
    })
}

/// Sorts a failed unwrap into a judged key, which counts, and a file the open could not use, which does not.
fn judged(error: RecoveryCheckError) -> RecoveryUnlockRefusal {
    match error.is_key_rejected() {
        true => RecoveryUnlockRefusal::KeyRejected(error),
        false => RecoveryUnlockRefusal::Unavailable(error),
    }
}

/// Runs the inventory check and logs what it settled or found damaged, as every recipient command does.
fn checked_inventory(
    lock: &StateDirLock,
    fs: &impl StoreFs,
    identity: &VaultIdentity,
    vault_id: VaultId,
) -> Result<RecipientInventory, RecoveryUnlockRefusal> {
    match check_recipient_inventory(lock, fs, identity, vault_id) {
        Ok(checked) => {
            checked.recovered.map(ChangeRecovered).iter().for_each(AuditEvent::emit);
            Ok(checked.inventory)
        }
        Err(InventoryCheckError::Damaged(damage)) => {
            InventoryDamaged(damage).emit();
            Err(RecoveryUnlockRefusal::InventoryDamaged(damage))
        }
        Err(InventoryCheckError::Write(error)) => Err(RecoveryUnlockRefusal::InventoryWrite(error)),
    }
}

/// Returns `true` if `passphrase` opens a pinned software approver's key envelope
/// ([the approval passphrase comparison](../../../../design/recovery-unlock.md#the-approval-passphrase-comparison)).
///
/// An approval state that cannot be loaded, and an envelope that cannot be read or is malformed, are not a match: the
/// rule keeps the owner from reusing a passphrase, and damage is the config check's and the approver commands' to
/// report, not a reason to strand the vault. A `tpm` approver has no envelope, and trying its PIN would spend the
/// TPM's tries.
fn opens_an_approver_key(
    lock: &StateDirLock,
    fs: &impl StoreFs,
    identity: &VaultIdentity,
    vault_id: VaultId,
    passphrase: &ApprovalPassphrase,
) -> bool {
    let Ok(state) = ApprovalState::load(lock, fs, identity, vault_id) else {
        return false;
    };
    let approvers = state.approvers();
    approvers
        .iter()
        .filter(|approver| approver.kind() == SignerKind::Software)
        .any(|approver| {
            read_signer_key(lock, fs, approver.id()).is_ok_and(|envelope| {
                // A key no approver pins still opened with this passphrase. The opened signer drops here.
                matches!(
                    open_signer_key(&envelope, passphrase, approvers),
                    Ok(_) | Err(SignError::KeyMismatch)
                )
            })
        })
}

/// Steps 2 to 4, logging each recipient change that committed. A refusal by the change rule wrote nothing.
fn replace(
    lock: &StateDirLock,
    fs: &impl StoreFs,
    key: &RecipientIdentity,
    opened: &Opened,
    now: UtcSecond,
) -> Result<usize, RecoveryUnlockRefusal> {
    let new = NewOperational {
        identity: &opened.operational,
        envelope: &opened.envelope,
        enrolled_at: now,
    };
    let replaced = replace_operational_identity(lock, fs, &opened.identity, &opened.inventory, key, &new);
    log_recipient_changes(&opened.inventory, &opened.operational.recipient_key(), now, &replaced);
    replaced.map_err(|error| match (error.step(), error.fault()) {
        (ReplaceOperationalStep::Enroll, ReplaceOperationalFault::Change(RecipientChangeError::Refused(refusal))) => {
            RecoveryUnlockRefusal::SetInvalid(*refusal)
        }
        _ => RecoveryUnlockRefusal::Failed(error),
    })
}

/// Logs `recipient.added` once the enroll change committed, and `recipient.removed` for each operational recipient of
/// `inventory` once the retire change did.
fn log_recipient_changes(
    inventory: &RecipientInventory,
    key: &RecipientKey,
    now: UtcSecond,
    replaced: &Result<usize, ReplaceOperationalError>,
) {
    let enrolled = match replaced {
        Ok(_) => true,
        Err(error) => error.step() != ReplaceOperationalStep::Enroll || error.committed() == Some(ChangeCommitted::Yes),
    };
    let both = inventory.entries().len() + 1;
    if enrolled {
        Added {
            entry: &operational_entry(key.clone(), now),
            recipients: both,
        }
        .emit();
    }
    if let Ok(retired) = replaced {
        inventory
            .entries()
            .filter(|entry| entry.role() == RecipientRole::Operational)
            .for_each(|entry| {
                Removed {
                    entry,
                    recipients: both.saturating_sub(*retired),
                }
                .emit()
            });
    }
}

/// Step 5: removes the owner-lock file, records the recovery check and clears both attempt counts. A failed write here
/// does not fail the recovery unlock; the result reports it.
fn finish(
    locks: &ServiceLocks,
    fs: &impl StoreFs,
    reminders: &SharedSchedule,
    inner: &mut Inner,
    opened: Opened,
    retired: usize,
    now: UtcSecond,
) -> Recovered {
    let removed = remove_owner_lock(&locks.state, fs)
        .map(drop)
        .map_err(|error| error.error_kind_label());
    let owner_lock_removed = owner_lock::log_failure("removal", removed);
    let record_error = record_check(&locks.state, fs, now).err();
    with_schedule(reminders, ReminderSchedule::clear_spacing);
    inner.recovery_attempts.record_success();
    inner.attempts.record_success();
    RecoveryUnlockEvent {
        vault_id: opened.vault_id,
        recipient: &opened.operational.recipient_key(),
        retired,
        record_error: record_error.as_ref(),
    }
    .emit();
    Recovered {
        identity: opened.identity,
        vault_id: opened.vault_id,
        owner_lock_removed,
        record_error,
        retired,
    }
}

/// Logs `vault.recovery-unlock-refused` or `vault.recovery-unlock-failed` for a refusal of this module's own. The
/// shared checks have logged `vault.unlock-refused` already, and an empty passphrase, a clock out of range and an
/// interrupted task have no event.
fn log_refusal(refusal: &RecoveryUnlockRefusal) {
    match refusal {
        RecoveryUnlockRefusal::RateLimited(_)
        | RecoveryUnlockRefusal::InvalidKey
        | RecoveryUnlockRefusal::KeyRejected(_)
        | RecoveryUnlockRefusal::NotRecoveryRole
        | RecoveryUnlockRefusal::Unavailable(_)
        | RecoveryUnlockRefusal::InventoryDamaged(_)
        | RecoveryUnlockRefusal::PassphraseRejected
        | RecoveryUnlockRefusal::SetInvalid(_) => RecoveryUnlockRefused { refusal }.emit(),
        RecoveryUnlockRefusal::InventoryWrite(error) => failed_at_open(error.error_kind_label()).emit(),
        RecoveryUnlockRefusal::SealFailed(_) => failed_at_open(ErrorKindLabel::fixed("seal_failed")).emit(),
        RecoveryUnlockRefusal::Failed(error) => write_failure(error).emit(),
        RecoveryUnlockRefusal::WrongState(_)
        | RecoveryUnlockRefusal::Unlock(_)
        | RecoveryUnlockRefusal::EmptyPassphrase
        | RecoveryUnlockRefusal::ClockUnusable
        | RecoveryUnlockRefusal::Interrupted => {}
    }
}

/// Describes a failure in step 1, before any write of the recovery unlock's own, so the old passphrase is in force.
fn failed_at_open(error_kind: ErrorKindLabel) -> RecoveryUnlockFailed {
    RecoveryUnlockFailed {
        step: "open",
        error_kind,
        committed: None,
        vault_passphrase: VaultPassphraseInForce::Old,
    }
}

/// Describes a failed write step by the fault it wraps.
fn write_failure(error: &ReplaceOperationalError) -> RecoveryUnlockFailed {
    RecoveryUnlockFailed {
        step: error.step().label(),
        error_kind: fault_label(error.fault()),
        committed: error.committed(),
        vault_passphrase: error.vault_passphrase(),
    }
}

/// Labels a write step's fault by its kind, never its text.
fn fault_label(fault: &ReplaceOperationalFault) -> ErrorKindLabel {
    match fault {
        ReplaceOperationalFault::Change(RecipientChangeError::Write(error)) | ReplaceOperationalFault::Unfinished(error) => {
            step_failure_kind(error)
        }
        ReplaceOperationalFault::Change(RecipientChangeError::Refused(_)) => ErrorKindLabel::fixed("refused"),
        ReplaceOperationalFault::Change(RecipientChangeError::Wrap(_)) => ErrorKindLabel::fixed("wrap_failed"),
        ReplaceOperationalFault::Change(RecipientChangeError::Proof(_)) => ErrorKindLabel::fixed("proof_failed"),
        ReplaceOperationalFault::Change(RecipientChangeError::Seal(_)) => ErrorKindLabel::fixed("seal_failed"),
        ReplaceOperationalFault::Write(error) => error.error_kind_label(),
        ReplaceOperationalFault::Read(_) => ErrorKindLabel::fixed("read_failed"),
        ReplaceOperationalFault::EnvelopeMismatch => ErrorKindLabel::fixed("envelope_mismatch"),
    }
}

/// Logs a wrong state as `vault.unlock-refused`, as `unlock` does, and returns it.
fn refuse_wrong_state(state: ServiceState) -> RecoveryUnlockRefusal {
    refuse_unlock(UnlockRefusal::WrongState(state));
    RecoveryUnlockRefusal::WrongState(state)
}

/// Says why the state refuses; an open vault is locked first, since a recovery unlock is no passphrase change.
fn wrong_state_message(state: ServiceState) -> String {
    match state {
        ServiceState::Ready | ServiceState::Unavailable(_) => {
            format!("recovery unlock is not allowed while the service is {state:?}; run `iron-vault lock` first")
        }
        _ => format!("recovery unlock is not allowed while the service is {state:?}"),
    }
}

/// Says what to run after a failed write step, by which vault passphrase is in force.
fn retry_advice(in_force: VaultPassphraseInForce) -> &'static str {
    match in_force {
        VaultPassphraseInForce::Old | VaultPassphraseInForce::Either => "run `iron-vault unlock --recovery` again",
        VaultPassphraseInForce::New => {
            "run `iron-vault unlock` with the new passphrase, or `iron-vault unlock --recovery` again to retire it"
        }
    }
}
