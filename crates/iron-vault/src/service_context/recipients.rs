// SPDX-License-Identifier: MPL-2.0
//! Holds what the recipient commands share: the
//! [inventory check](../../../../design/recipients.md#the-inventory-check) under the service-wide lock, and the vault
//! the service holds while it is Ready
//! ([recipients: States and the service-wide lock](../../../../design/recipients.md#states-and-the-service-wide-lock)).
//!
//! A [recipient change](../../../../design/recipients.md#the-recipient-change) writes two files, so the inventory
//! check finishes or discards one that stopped between them:
//!
//! ```text
//!   step 2  stage       recipients.age.staged
//!   step 3  envelope    identity.age                  the commit point
//!   step 4  read_back   identity.age's digest must be the staged one
//!   step 5  inventory   recipients.age, from the staged bytes
//!   step 6  cleanup     remove recipients.age.staged
//! ```
//!
//! A recipient command takes the service-wide lock without waiting, so the inventory check, and the change after it,
//! see `recipients.age` and `recipients.age.staged` as the previous change left them. The check can write (it
//! finishes or discards a staged change), so the blocking task owns the lock guard and keeps it to the end of the
//! check even if the future that started it is dropped. The vault identity that keys the inventory is cloned out of
//! the context's mutex, which is released before the task starts, as `lock` waits for the service-wide lock before it
//! clears the identity.
//!
//! [`write_change`] gives a recipient change's write the same owned guard, and its blocking task also records the
//! change's events. At shutdown `abort_all` can drop the caller while it waits, but the runtime waits for a blocking
//! task that has started, so the events of a change that was being written are still recorded.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iron_vault_store::{
    ChangeCommitted, ErrorKindLabel, InventoryCheckError, InventoryDamage, PinnedApprover, RecipientChangeError, RecipientChangeFault,
    RecipientChangeRefusal, RecipientChangeWriteError, RecipientEntry, RecipientInventory, RecipientKey, RewrappedIdentity, StoreFs,
    VaultId, VaultIdentity, check_recipient_inventory,
};

use super::{Inner, ServiceContext};
use crate::audit::AuditEvent;
use crate::audit::recipient::{ChangeFailed, ChangeFailure, ChangeRecovered, InventoryDamaged};
use crate::service_state::{AdminOperation, ServiceState};

/// Why `recipient list` ended without a list.
#[derive(Debug, thiserror::Error)]
pub enum RecipientRefusal {
    /// Another operation holds the service-wide lock.
    #[error("another operation holds the service-wide lock")]
    Busy,
    /// The service is not Ready, so it holds no vault identity.
    #[error("the service is {0:?}")]
    WrongState(ServiceState),
    /// The inventory check found the inventory missing or damaged; nothing was written.
    #[error("{0}")]
    Damaged(InventoryDamage),
    /// Settling a staged inventory failed; the message says which write.
    #[error("{0}")]
    Write(String),
    /// The task running the check ended without a result.
    #[error("the inventory check did not finish")]
    Interrupted,
}

impl<F: StoreFs + Send + Sync + 'static> ServiceContext<F> {
    /// Lists every enrolled recipient, in inventory order, from the inventory bound to the `identity.age` on disk.
    ///
    /// Fails with [`RecipientRefusal::Busy`] at once while another operation holds the service-wide lock. The check may
    /// finish or discard a staged recipient change, which it logs as `recipient.change-recovered`; a damaged inventory
    /// is logged as `recipient.inventory-damaged` and never repaired.
    pub async fn list_recipients(&self) -> Result<Vec<RecipientEntry>, RecipientRefusal> {
        Ok(self.recipient_inventory().await?.entries().cloned().collect())
    }

    /// Returns the checked recipient inventory, read under the service-wide lock, which is released before this
    /// returns.
    pub(super) async fn recipient_inventory(&self) -> Result<RecipientInventory, RecipientRefusal> {
        let service_wide = Arc::clone(&self.service_wide)
            .try_lock_owned()
            .map_err(|_| RecipientRefusal::Busy)?;
        let ReadyVault { identity, vault_id, .. } = ready_vault(&*self.inner.lock().await)?;
        let (_, inventory) = self.check_inventory(service_wide, identity, vault_id).await?;
        Ok(inventory)
    }

    /// Runs the inventory check on a blocking task that owns `held`, the caller's guard of the service-wide lock, until
    /// the check ends, even if the future that started it is dropped. A check that succeeds hands it back, so a
    /// recipient change can keep the lock; a refused one releases it.
    pub(super) async fn check_inventory<H: Send + 'static>(
        &self,
        held: H,
        identity: Arc<VaultIdentity>,
        vault_id: VaultId,
    ) -> Result<(H, RecipientInventory), RecipientRefusal> {
        let (locks, setup) = (Arc::clone(&self.locks), Arc::clone(&self.setup));
        let checked = tokio::task::spawn_blocking(move || {
            check_recipient_inventory(&locks.state, &setup.fs, &identity, vault_id).map(|checked| (held, checked))
        })
        .await
        .map_err(|_| RecipientRefusal::Interrupted)?;
        match checked {
            Ok((held, checked)) => {
                checked.recovered.map(ChangeRecovered).iter().for_each(AuditEvent::emit);
                Ok((held, checked.inventory))
            }
            Err(InventoryCheckError::Damaged(damage)) => {
                InventoryDamaged(damage).emit();
                Err(RecipientRefusal::Damaged(damage))
            }
            Err(InventoryCheckError::Write(error)) => Err(RecipientRefusal::Write(error.to_string())),
        }
    }
}

/// What a recipient command reads of the service while it takes the lock: the vault identity, the open vault's ID, the
/// state and check generation a change records so it can refuse if either moved, and the pinned approvers for owner
/// presence.
pub(super) struct ReadyVault {
    pub(super) identity: Arc<VaultIdentity>,
    pub(super) vault_id: VaultId,
    pub(super) state: ServiceState,
    pub(super) checks: u64,
    pub(super) approvers: Vec<PinnedApprover>,
}

/// Returns the vault the service holds, or refuses when the state does not allow a vault change.
pub(super) fn ready_vault(inner: &Inner) -> Result<ReadyVault, RecipientRefusal> {
    match (&inner.identity, &inner.open) {
        (Some(identity), Some(open)) if inner.state.admin_allows(AdminOperation::VaultChange) => Ok(ReadyVault {
            identity: Arc::clone(identity),
            vault_id: open.approval.vault_id(),
            state: inner.state,
            checks: inner.checks,
            approvers: open.approval.approvers().to_vec(),
        }),
        _ => Err(RecipientRefusal::WrongState(inner.state)),
    }
}

/// Runs `rewrap` for a `change` (`add` or `remove`) of `key` on a blocking task, and records how it ended:
/// `log_committed` writes the event of a committed change, followed by `recipient.change-failed` for an unfinished step,
/// and any other failure is one `recipient.change-failed`. Returns `None` if the task ended without a result.
///
/// The task owns `held`, the caller's guard of the service-wide lock, until the events are written, even if this future
/// is dropped. It never takes the context's mutex or waits for an async task, so neither a `lock` nor the runtime's
/// shutdown can deadlock with it. `rewrap` is gone before `held` is released, so its vault identity does not outlive the
/// service-wide lock.
///
/// A task that panics is recorded here as `task_ended`, unless it had already recorded how the change ended. The task
/// says so only after its event is written, so a panic while writing that event is still recorded. If this future is
/// dropped too, nothing records the panic.
pub(super) async fn write_change<H: Send + 'static>(
    change: &'static str,
    key: RecipientKey,
    held: H,
    rewrap: impl FnOnce() -> Result<RewrappedIdentity, RecipientChangeError> + Send + 'static,
    log_committed: impl FnOnce(&RecipientInventory) + Send + 'static,
) -> Option<Result<RewrappedIdentity, RecipientChangeError>> {
    let recorded = Arc::new(AtomicBool::new(false));
    let (task_recorded, task_key) = (Arc::clone(&recorded), key.clone());
    let written = tokio::task::spawn_blocking(move || {
        let _held = held;
        let written = rewrap();
        match &written {
            Ok(done) => log_committed(&done.inventory),
            Err(error) => log_failure(change, &task_key, failure_of(error)),
        }
        task_recorded.store(true, Ordering::Release);
        let unfinished = written.as_ref().ok().and_then(|done| done.unfinished.as_ref());
        unfinished
            .into_iter()
            .for_each(|error| log_failure(change, &task_key, step_failure(error)));
        written
    })
    .await;
    if written.is_err() && !recorded.load(Ordering::Acquire) {
        log_failure(change, &key, task_ended());
    }
    written.ok()
}

/// Logs `recipient.change-failed` for a `change` (`add` or `remove`) of `key`.
pub(super) fn log_failure(change: &'static str, key: &RecipientKey, failure: ChangeFailure) {
    ChangeFailed {
        change,
        recipient: key,
        failure,
    }
    .emit();
}

/// Describes a change the recipient change rule refused.
pub(super) fn rule_failure(rule: RecipientChangeRefusal) -> ChangeFailure {
    match rule {
        RecipientChangeRefusal::AlreadyEnrolled => ChangeFailure::AlreadyEnrolled,
        _ => ChangeFailure::SetInvalid,
    }
}

/// Describes a rewrap that did not commit, or may not have.
fn failure_of(error: &RecipientChangeError) -> ChangeFailure {
    match error {
        RecipientChangeError::Refused(rule) => rule_failure(*rule),
        RecipientChangeError::Write(write) => step_failure(write),
        // Wrapping, proving and sealing happen before the first write, so nothing reached the disk.
        _ => ChangeFailure::WriteFailed {
            step: None,
            error_kind: ErrorKindLabel::fixed("not_written"),
            committed: ChangeCommitted::No,
        },
    }
}

/// Describes a change whose task ended without a result, so what reached the disk is unknown.
fn task_ended() -> ChangeFailure {
    ChangeFailure::WriteFailed {
        step: None,
        error_kind: ErrorKindLabel::fixed("task_ended"),
        committed: ChangeCommitted::Unknown,
    }
}

/// Describes a step that failed, naming its kind and whether the change committed.
fn step_failure(error: &RecipientChangeWriteError) -> ChangeFailure {
    ChangeFailure::WriteFailed {
        step: Some(error.step()),
        error_kind: step_failure_kind(error),
        committed: error.committed(),
    }
}

/// Labels a failed recipient change step by its fault's kind, never its text.
pub(super) fn step_failure_kind(error: &RecipientChangeWriteError) -> ErrorKindLabel {
    match error.fault() {
        RecipientChangeFault::Write(write) => write.error_kind_label(),
        RecipientChangeFault::Read(_) => ErrorKindLabel::fixed("read_failed"),
        RecipientChangeFault::EnvelopeMismatch => ErrorKindLabel::fixed("envelope_mismatch"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Weak, mpsc};
    use std::time::Duration;

    use iron_vault_store::{RecipientLabel, RecipientRole, RecoveryKey, UtcSecond};
    use tokio::sync::oneshot;

    use super::*;
    use crate::logging::tests::{capture_here, parse};

    /// A guard whose release panics: a panic after the change's outcome is recorded.
    struct PanicsOnRelease;

    impl Drop for PanicsOnRelease {
        fn drop(&mut self) {
            panic!("the guard's release");
        }
    }

    /// A guard whose release sends whether the identity is gone.
    struct TellsOnRelease(Weak<()>, mpsc::Sender<bool>);

    impl Drop for TellsOnRelease {
        fn drop(&mut self) {
            let _ = self.1.send(self.0.upgrade().is_none());
        }
    }

    fn key() -> RecipientKey {
        RecoveryKey::generate().1
    }

    fn committed() -> Result<RewrappedIdentity, RecipientChangeError> {
        let roles = [RecipientRole::Operational, RecipientRole::Recovery];
        let entries = roles.map(|role| {
            let label = RecipientLabel::new(role.name()).unwrap();
            RecipientEntry::new(key(), role, label, UtcSecond::from_unix_seconds(1_794_000_000).unwrap())
        });
        let inventory = RecipientInventory::new(VaultId::new_random(), [7; 32], entries).unwrap();
        Ok(RewrappedIdentity {
            inventory,
            unfinished: None,
        })
    }

    /// Checks that `logged`, what the caller's thread recorded, is one `task_ended`. The blocking task's own events go to
    /// its own thread, so they are never in `logged`.
    fn assert_one_task_ended(logged: &str) {
        let records: Vec<_> = logged.lines().map(parse).collect();
        let [record] = records.as_slice() else {
            panic!("expected one record: {records:?}");
        };
        let labels = ["event", "failure", "error_kind", "committed"].map(|field| record[field].as_str().unwrap());
        assert_eq!(labels, ["recipient.change-failed", "write_failed", "task_ended", "unknown"]);
        assert!(record.get("step").is_none(), "{record}");
    }

    #[tokio::test]
    async fn a_panic_while_the_outcome_is_recorded_is_recorded_as_task_ended() {
        let (_guard, read) = capture_here();

        let written = write_change("remove", key(), (), committed, |_| panic!("the event")).await;

        assert!(written.is_none());
        assert_one_task_ended(&read());
    }

    #[tokio::test]
    async fn a_panic_after_the_outcome_is_recorded_adds_no_task_ended() {
        let (_guard, read) = capture_here();
        let logged = Arc::new(AtomicBool::new(false));
        let log_committed = {
            let logged = Arc::clone(&logged);
            move |_: &RecipientInventory| logged.store(true, Ordering::SeqCst)
        };

        let written = write_change("remove", key(), PanicsOnRelease, committed, log_committed).await;

        assert!(written.is_none());
        assert!(logged.load(Ordering::SeqCst));
        assert_eq!(read(), "");
    }

    /// A `lock` that was waiting for the guard must not find the identity still held. With the caller dropped, the task's
    /// guard is the last one.
    #[tokio::test]
    async fn the_identity_is_dropped_before_the_guard_when_the_caller_is_gone() {
        let identity = Arc::new(());
        let (told, on_told) = mpsc::channel();
        let held = TellsOnRelease(Arc::downgrade(&identity), told);
        let (started, on_started) = oneshot::channel();
        let (release, on_release) = mpsc::channel();
        let rewrap = move || {
            started.send(()).unwrap();
            on_release.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(Arc::strong_count(&identity), 1);
            committed()
        };
        let changing = tokio::spawn(write_change("remove", key(), held, rewrap, |_| ()));
        on_started.await.unwrap();

        changing.abort();
        assert!(changing.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();

        assert_eq!(on_told.recv_timeout(Duration::from_secs(10)), Ok(true));
    }
}
