// SPDX-License-Identifier: MPL-2.0
//! The service's [`AccountWriter`]: how a refresh writes an OAuth account record
//! ([oauth.md § Rotating refresh](../../../../design/oauth.md#rotating-refresh)).
//!
//! A refresh runs on the request side, with no admin command to hold the service-wide lock for it. So the writer only
//! tries the lock and never waits: an admin command at a prompt may hold it for minutes, and a request must not queue
//! behind it. Each write opens a fresh vault from the identity the epoch was unlocked with, as `add` does, so the
//! serving snapshot's vault is never mutated under the requests reading it.

use std::sync::Arc;

use iron_vault_store::{CredentialRecord, ErrorKindLabel, StoreFs, VaultError, VaultIdentity};
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::vault_change::audit_write_report;
use super::{ServiceLocks, ServiceSetup};
use crate::audit::corruption::open_vault;
use crate::audit::vault::emit_commit_uncertain;
use crate::token_slots::{AccountWriter, WriteFailed, WriteFuture};

/// Writes account records into the service's vault under its service-wide lock.
///
/// It keeps references to the vault identity and the service's locks, so the token slots that own it must be closed when
/// the epoch ends, which the snapshot holder does, or the identity outlives a lock. A dropped service context ends the
/// epoch too, or the locks and the identity would outlive the service. No `Clone` and no `Debug`, as it is secret-bearing
/// ([secret handling](../../../../design/secret-handling.md)).
pub(crate) struct VaultWriter<F> {
    service_wide: Arc<Mutex<()>>,
    locks: Arc<ServiceLocks>,
    setup: Arc<ServiceSetup<F>>,
    identity: Arc<VaultIdentity>,
}

impl<F> VaultWriter<F> {
    /// A writer into the vault that `identity` opens, under `service_wide`.
    pub(super) fn new(
        service_wide: Arc<Mutex<()>>,
        locks: Arc<ServiceLocks>,
        setup: Arc<ServiceSetup<F>>,
        identity: Arc<VaultIdentity>,
    ) -> Self {
        Self {
            service_wide,
            locks,
            setup,
            identity,
        }
    }
}

impl<F: StoreFs + Send + Sync + 'static> AccountWriter for VaultWriter<F> {
    fn try_lock(&self) -> Option<OwnedMutexGuard<()>> {
        Arc::clone(&self.service_wide).try_lock_owned().ok()
    }

    /// Runs the write on the blocking pool, since it reads, decrypts and fsyncs vault files. The task keeps `locked`, so
    /// if this future is dropped the write still ends before any admin command can take the lock.
    fn update_in_place(&self, locked: &Arc<OwnedMutexGuard<()>>, record: CredentialRecord) -> WriteFuture<'_> {
        let (locked, locks, setup, identity) = (
            Arc::clone(locked),
            Arc::clone(&self.locks),
            Arc::clone(&self.setup),
            Arc::clone(&self.identity),
        );
        Box::pin(async move {
            let written = tokio::task::spawn_blocking(move || {
                let written = write(&locks, &setup.fs, identity, record);
                // The vault and the identity go before the lock, so a lock that follows finds the identity released.
                drop(locked);
                written
            });
            written.await.unwrap_or(Err(WriteFailed(ErrorKindLabel::fixed("task_ended"))))
        })
    }
}

/// Opens a fresh vault with `identity` and writes `record` over the record with its ID, logging what the write did.
fn write(locks: &ServiceLocks, fs: &impl StoreFs, identity: Arc<VaultIdentity>, record: CredentialRecord) -> Result<(), WriteFailed> {
    let (mut vault, _) = open_vault(&locks.state, fs, identity).map_err(|error| WriteFailed(label(&error)))?;
    let name = record.name().clone();
    let report = vault
        .update_in_place(&locks.state, fs, record.id(), record)
        .inspect_err(emit_commit_uncertain)
        .map_err(|error| WriteFailed(label(&error)))?;
    audit_write_report(&report, &name);
    Ok(())
}

/// The log label of a vault error: the failed file operation's kind for a write, else the error's variant.
fn label(error: &VaultError) -> ErrorKindLabel {
    match error {
        VaultError::Write(cause) | VaultError::CommitUncertain(cause) => cause.error_kind_label(),
        VaultError::ListStateDir { kind } => ErrorKindLabel::from(*kind),
        VaultError::NotInitialized => ErrorKindLabel::fixed("not_initialized"),
        VaultError::SharedStateDamaged { .. } => ErrorKindLabel::fixed("shared_state_damaged"),
        VaultError::UnknownRecord(_) => ErrorKindLabel::fixed("unknown_record"),
        VaultError::RecordDamaged(_) => ErrorKindLabel::fixed("record_damaged"),
        _ => ErrorKindLabel::fixed("vault_refused"),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use iron_vault_store::WriteError;

    use super::*;

    #[test]
    fn a_failed_write_is_labelled_by_its_file_operation() {
        let failed = WriteError::ListStateDir {
            kind: io::ErrorKind::StorageFull,
        };
        assert_eq!(label(&VaultError::CommitUncertain(failed)).as_str(), "storage_full");
        assert_eq!(label(&VaultError::NotInitialized).as_str(), "not_initialized");
        assert_eq!(label(&VaultError::ReopenRequired).as_str(), "vault_refused");
    }
}
