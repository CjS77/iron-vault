// SPDX-License-Identifier: MPL-2.0
//! Runs the service's part of `reset` ([reset: The exchange](../../../../design/reset.md#the-exchange)), which
//! discards a vault whose every way in is lost: the plan read before the summary, and the withdrawal and discard once
//! the owner has confirmed.
//!
//! ```text
//!   steps 1-2   reset_plan           check the state, read the directories, work out the confirmation   no lock
//!   step 3      (exchange) the owner types the vault ID, or the state directory's path
//!   ─────────── from here a task the service owns runs to the end, even if the CLI closes ───────────
//!   step 4      withdraw_for_reset   lock request, service-wide lock, check again, withdraw as `lock` does
//!   steps 5-7   discard              write reset.unfinished (the commit point), the removal order, remove it;
//!                                    then reset clears the passphrase attempt limit
//!   step 8      reset                wait for the lock drain, answer
//! ```
//!
//! The summary and the confirmation hold no lock. After the confirmation the rest runs in a task the service owns, so
//! a CLI that closes does not stop it: it takes the service-wide lock, checks the service and the directories again
//! under the context's mutex, withdraws the vault as `lock` does, releases the mutex and keeps the service-wide lock
//! to the end. Releasing the mutex before `discard_vault` lets `status` answer while the files go; the service-wide
//! lock, which every store writer takes, is what keeps the directories still.

use std::sync::{Arc, Weak};
use std::time::Duration;

use iron_vault_store::{
    DiscardError, DiscardFailure, DiscardedVault, ErrorKindLabel, InitializationState, ResetScope, ResetStep, StoreFs,
    UnverifiedVaultIdError, VaultId, VaultIdentity, discard_vault, read_unverified_vault_id, reset_scope,
};
use tokio::sync::OwnedMutexGuard;

use super::{LockOutcome, LockRequest, ServiceContext, lock_outcome};
use crate::audit::AuditEvent;
use crate::audit::vault::{ResetConfirmed, ResetFailed, VaultReset};
use crate::service_state::{AdminOperation, ServiceEvent, ServiceState, next};
use crate::serving_snapshot::Withdrawn;

/// The vault reset would discard, when the state is Initialized and its vault ID is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedVault {
    /// The vault ID: from the open vault in Ready, or else from the manifest's clear header.
    pub id: VaultId,
    /// `true` if and only if the ID came from an open vault. Without one nothing checks the manifest's MAC.
    pub verified: bool,
}

/// What reset read before the summary: the scope, the vault, and what the confirmation must be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetPlan {
    /// What the directories hold.
    pub scope: ResetScope,
    /// The vault, when the state is Initialized and its vault ID is known. An Initialized vault whose ID cannot be read
    /// has `None` here, so only `scope.state` tells it from directories with no Initialized vault.
    pub vault: Option<PlannedVault>,
    /// The service state reset started from.
    pub from: ServiceState,
    /// The credentials' names, as `list` shows them, while the vault is open.
    pub credentials: Option<Vec<String>>,
    /// The state directory's absolute path, as text.
    pub state_dir: String,
}

impl ResetPlan {
    /// Returns the text the owner must type: the vault ID when [`vault`](Self::vault) holds one, or else the state
    /// directory's path.
    pub fn confirmation(&self) -> String {
        self.vault.map_or_else(|| self.state_dir.clone(), |vault| vault.id.to_string())
    }

    /// Returns `true` if and only if `typed` is the confirmation. A vault ID is hex, so it matches in either case; a
    /// path matches byte for byte.
    pub fn confirmed_by(&self, typed: &[u8]) -> bool {
        match self.vault {
            Some(vault) => typed.eq_ignore_ascii_case(vault.id.to_string().as_bytes()),
            None => typed == self.state_dir.as_bytes(),
        }
    }

    /// Returns `true` if and only if this resumes an interrupted reset.
    pub fn resumes(&self) -> bool {
        self.scope.state == InitializationState::UnfinishedReset
    }
}

/// Why a reset removed nothing, or stopped part-way.
#[derive(Debug)]
pub enum ResetRefusal {
    /// The service is not Locked, Ready or Unavailable.
    WrongState(ServiceState),
    /// No vault file is there; the message says what to run next.
    NothingToReset(String),
    /// The directories changed between the summary and the confirmation; the message names the change.
    Changed(String),
    /// The directories could not be read, so nothing was removed.
    Unreadable(String),
    /// The discard stopped; the error names the step and the files removed before it.
    Failed {
        /// Why it stopped.
        error: DiscardError,
        /// `true` when host unlock may open the vault at the next start: it stopped at `begin` over an Initialized vault
        /// whose owner-lock file's write failed or could not be confirmed.
        may_reopen: bool,
    },
    /// The task ended without a result, so how far it got is unknown.
    Interrupted {
        /// `true` when host unlock may open the vault at the next start: the vault was Initialized, and the owner-lock
        /// file's write failed or could not be confirmed.
        may_reopen: bool,
    },
}

/// A finished reset.
#[derive(Debug)]
pub struct ResetOutcome {
    /// The vault ID that was confirmed, or `None` when the confirmation was the state directory's path.
    pub vault_id: Option<VaultId>,
    /// What the discard removed and left.
    pub discarded: DiscardedVault,
    /// `true` if and only if the lock drain cleared the vault identity.
    pub cleared: bool,
}

/// Returns the step a failed discard names: the step of a failed file operation, or else `begin`, since every other
/// failure comes before the first write.
pub fn failure_step(cause: &DiscardFailure) -> ResetStep {
    match cause {
        DiscardFailure::Io { step, .. } => *step,
        _ => ResetStep::Begin,
    }
}

/// Returns the file, if any, and the error kind a failed discard logs.
fn failure_facts(cause: &DiscardFailure) -> (Option<&str>, ErrorKindLabel) {
    match cause {
        DiscardFailure::NothingToReset => (None, ErrorKindLabel::fixed("nothing_to_reset")),
        DiscardFailure::ListStateDir { kind } | DiscardFailure::ListConfigDir { kind } => (None, ErrorKindLabel::from(*kind)),
        DiscardFailure::Sync(sync) => (None, ErrorKindLabel::from(sync.kind())),
        DiscardFailure::NotARegularFile { file } => (Some(file), ErrorKindLabel::fixed("not_a_regular_file")),
        DiscardFailure::Inspect { file, kind } | DiscardFailure::Io { file, kind, .. } => (Some(file), ErrorKindLabel::from(*kind)),
    }
}

impl<F: StoreFs + Send + Sync + 'static> ServiceContext<F> {
    /// Runs steps 1 and 2: checks the service state, reads the directories without the vault identity, and works out
    /// the confirmation. Nothing is locked.
    pub async fn reset_plan(&self) -> Result<ResetPlan, ResetRefusal> {
        let (from, open) = {
            let inner = self.inner.lock().await;
            let open = inner.open.as_ref();
            let credentials = open.map(|open| open.credentials.iter().map(|c| c.name.to_string()).collect());
            (inner.state, open.map(|open| (open.approval.vault_id(), credentials)))
        };
        if !from.admin_allows(AdminOperation::Reset) {
            return Err(ResetRefusal::WrongState(from));
        }
        let scope = self.read_reset_scope().await?;
        if !scope.has_vault_file {
            return Err(nothing_to_reset(&scope));
        }
        let (open_id, credentials) = open.map_or((None, None), |(id, credentials)| (Some(id), credentials));
        let vault = match scope.state {
            InitializationState::Initialized => self.planned_vault(open_id).await?,
            _ => None,
        };
        let state_dir = self.setup.paths.state_dir.to_str().map(str::to_owned);
        let state_dir = state_dir.ok_or_else(|| ResetRefusal::Unreadable("the state directory's path is not UTF-8".to_owned()))?;
        Ok(ResetPlan {
            scope,
            vault,
            from,
            credentials,
            state_dir,
        })
    }

    /// Runs steps 4 to 8 in a task the service owns. Withdraws the vault as `lock` does, discards it, clears the
    /// passphrase attempt limit and waits up to `drain` for the last holder of the old snapshot.
    pub async fn reset(self: &Arc<Self>, plan: ResetPlan, drain: Duration) -> Result<ResetOutcome, ResetRefusal> {
        let service = Arc::clone(self);
        // A task that ends without a result leaves the owner-lock file's write unconfirmed.
        let may_reopen = plan.scope.state == InitializationState::Initialized;
        tokio::spawn(async move { service.run_reset(plan, drain).await })
            .await
            .unwrap_or(Err(ResetRefusal::Interrupted { may_reopen }))
    }

    async fn run_reset(&self, plan: ResetPlan, drain: Duration) -> Result<ResetOutcome, ResetRefusal> {
        let (service_wide, mut withdrawn, identity, owner_locked) = self.withdraw_for_reset(&plan).await?;
        // Host unlock opens only an Initialized vault, and only with no owner-lock file there.
        let exposed = !owner_locked && plan.scope.state == InitializationState::Initialized;
        let vault_id = plan.vault.map(|vault| vault.id);
        ResetConfirmed {
            vault_id,
            verified: plan.vault.is_some_and(|vault| vault.verified),
            initialization: plan.scope.state,
            from_state: plan.from,
            resumes: plan.resumes(),
        }
        .emit();
        let discarded = self.discard(exposed).await?;
        // The passphrase the attempt limit counted guesses against is gone with the vault.
        self.inner.lock().await.attempts.record_success();
        VaultReset {
            vault_id,
            files: &discarded.removed,
            foreign: &discarded.foreign,
            finish_uncertain: discarded.finish_uncertain.is_some(),
        }
        .emit();
        drop(service_wide);
        let snapshots = withdrawn.released(drain).await;
        let cleared = lock_outcome(snapshots, identity.strong_count()) == LockOutcome::Cleared;
        Ok(ResetOutcome {
            vault_id,
            discarded,
            cleared,
        })
    }

    /// Runs step 4: announces a lock request, which cancels an approval or vault change waiting at a prompt, waits
    /// for the service-wide lock, checks the service and the directories again under the context's mutex, and
    /// withdraws the vault. The mutex is released on return; the service-wide lock is handed back to be held to the
    /// end, with `true` if and only if the owner-lock file was written.
    async fn withdraw_for_reset(&self, plan: &ResetPlan) -> Result<Withdrawal, ResetRefusal> {
        let _request = LockRequest::announce(&self.lock_requests);
        let service_wide = Arc::clone(&self.service_wide).lock_owned().await;
        let mut inner = self.inner.lock().await;
        let from = inner.state;
        if !from.admin_allows(AdminOperation::Reset) {
            return Err(ResetRefusal::WrongState(from));
        }
        self.recheck_scope(plan, inner.open.is_some()).await?;
        let to = match from {
            ServiceState::Locked => ServiceState::Locked,
            _ => next(from, ServiceEvent::Lock).map_err(|refused| ResetRefusal::WrongState(refused.state))?,
        };
        // As `lock` does, before the withdrawal, so a host-unlock restart before the discard's `begin` finds the vault
        // locked. A failed write does not stop the reset, whose discard removes the file; the caller warns if it stops first.
        let owner_locked = self.write_owner_lock().await;
        let (withdrawn, identity) = self.withdraw(&mut inner, from, to);
        Ok((service_wide, withdrawn, identity, owner_locked))
    }

    /// Runs steps 5 to 7, the store's discard, on the blocking pool, logging `vault.reset-failed` when it stops.
    /// `exposed` says that the vault is Initialized with no owner-lock file confirmed, so until `reset.unfinished` is
    /// durable a host-unlock restart may open it.
    async fn discard(&self, exposed: bool) -> Result<DiscardedVault, ResetRefusal> {
        let (locks, setup) = (Arc::clone(&self.locks), Arc::clone(&self.setup));
        let discarded = tokio::task::spawn_blocking(move || discard_vault(&locks.state, &locks.config, &setup.fs)).await;
        match discarded {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(error)) => {
                let (file, error_kind) = failure_facts(&error.cause);
                let step = failure_step(&error.cause);
                ResetFailed {
                    step,
                    file,
                    error_kind: &error_kind,
                    removed: &error.removed,
                }
                .emit();
                let may_reopen = exposed && step == ResetStep::Begin;
                Err(ResetRefusal::Failed { error, may_reopen })
            }
            Err(_) => {
                tracing::error!("the reset's discard task ended without a result");
                Err(ResetRefusal::Interrupted { may_reopen: exposed })
            }
        }
    }

    /// Runs step 4's second look at the directories: nothing there ends with `NothingToReset`, and a different
    /// initialization state or vault ends with `Changed`. A manifest that cannot be read ends with `Unreadable`, unless
    /// what it holds was the reason at the summary too.
    async fn recheck_scope(&self, plan: &ResetPlan, vault_open: bool) -> Result<(), ResetRefusal> {
        let now = self.read_reset_scope().await?;
        if !now.has_vault_file {
            return Err(nothing_to_reset(&now));
        }
        if now.state != plan.scope.state {
            let was = plan.scope.state;
            return Err(ResetRefusal::Changed(format!(
                "the directories were {was:?} at the summary and are {:?} now",
                now.state
            )));
        }
        let initialized = now.state == InitializationState::Initialized;
        let changed = match plan.vault {
            Some(vault) if self.read_vault_id().await?.map_err(unreadable_id)? != vault.id => {
                "the vault in the directories is not the one the summary named"
            }
            // The path is never the confirmation of a vault whose ID is known, from its manifest or because it is open.
            None if initialized && (vault_open || self.vault_id_if_readable().await?.is_some()) => {
                "the vault ID could not be read at the summary and is known now"
            }
            _ => return Ok(()),
        };
        Err(ResetRefusal::Changed(changed.to_owned()))
    }

    /// Returns the vault of an Initialized state: the open vault's ID, or else the manifest's clear header, or `None`
    /// when what the manifest holds is why its ID cannot be read.
    async fn planned_vault(&self, open_id: Option<VaultId>) -> Result<Option<PlannedVault>, ResetRefusal> {
        match open_id {
            Some(id) => Ok(Some(PlannedVault { id, verified: true })),
            None => {
                let id = self.vault_id_if_readable().await?;
                Ok(id.map(|id| PlannedVault { id, verified: false }))
            }
        }
    }

    /// Returns the vault ID in the manifest's clear header, or `None` when what the manifest holds is why it cannot be
    /// read. Any other failure ends with `Unreadable`.
    async fn vault_id_if_readable(&self) -> Result<Option<VaultId>, ResetRefusal> {
        match self.read_vault_id().await? {
            Ok(id) => Ok(Some(id)),
            Err(error) if error.is_about_contents() => Ok(None),
            Err(error) => Err(unreadable_id(error)),
        }
    }

    async fn read_reset_scope(&self) -> Result<ResetScope, ResetRefusal> {
        let (locks, setup) = (Arc::clone(&self.locks), Arc::clone(&self.setup));
        let read = tokio::task::spawn_blocking(move || reset_scope(&locks.state, &locks.config, &setup.fs)).await;
        read.map_err(|_| unreadable("the read did not finish"))?.map_err(unreadable)
    }

    /// Reads the manifest's clear header. The outer error is a read that did not finish.
    async fn read_vault_id(&self) -> Result<Result<VaultId, UnverifiedVaultIdError>, ResetRefusal> {
        let (locks, setup) = (Arc::clone(&self.locks), Arc::clone(&self.setup));
        let read = tokio::task::spawn_blocking(move || read_unverified_vault_id(&locks.state, &setup.fs)).await;
        read.map_err(|_| unreadable("the read did not finish"))
    }
}

/// What step 4 hands on: the service-wide lock, held to the end; the withdrawn snapshots; a weak reference to the dropped
/// vault identity; and `true` if and only if the owner-lock file was written.
type Withdrawal = (OwnedMutexGuard<()>, Withdrawn, Weak<VaultIdentity>, bool);

fn unreadable_id(error: UnverifiedVaultIdError) -> ResetRefusal {
    unreadable(format!("cannot read the vault ID from the manifest: {error}"))
}

fn unreadable(why: impl ToString) -> ResetRefusal {
    ResetRefusal::Unreadable(why.to_string())
}

/// Returns the refusal for directories with no vault file: a clean one says to run `init`; one holding other files
/// names the first.
fn nothing_to_reset(scope: &ResetScope) -> ResetRefusal {
    let first = scope
        .foreign
        .first()
        .map(|name| iron_vault_policy::escaped(name))
        .or_else(|| scope.config_files.first().map(ToString::to_string));
    ResetRefusal::NothingToReset(match (scope.state, first) {
        (InitializationState::Uninitialized, _) | (_, None) => "no vault is there; run `iron-vault init` to make one".to_owned(),
        (_, Some(first)) => format!("no vault file is there, only {first}; move it aside, then run `iron-vault init`"),
    })
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use iron_vault_store::{DirSyncError, WriteStep};

    use super::*;
    use crate::logging::tests::{capture, parse};

    /// The `step`, `file`, `error_kind` and `removed` that `vault.reset-failed` records for `error`: `None` when the key
    /// is absent. A null would read as `Some(Null)`.
    fn logged(error: impl Into<DiscardError>) -> [Option<serde_json::Value>; 4] {
        let error = error.into();
        let (file, error_kind) = failure_facts(&error.cause);
        let event = ResetFailed {
            step: failure_step(&error.cause),
            file,
            error_kind: &error_kind,
            removed: &error.removed,
        };
        let record = parse(&capture(|| event.emit()));
        ["step", "file", "error_kind", "removed"].map(|key| record.get(key).cloned())
    }

    fn fields(values: [Option<&str>; 4]) -> [Option<serde_json::Value>; 4] {
        values.map(|value| value.map(Into::into))
    }

    #[test]
    fn a_failure_with_no_file_logs_neither_a_file_nor_removed_files() {
        let kind = ErrorKind::PermissionDenied;
        [
            (DiscardFailure::NothingToReset, "nothing_to_reset"),
            (DiscardFailure::ListStateDir { kind }, "permission_denied"),
            (DiscardFailure::ListConfigDir { kind }, "permission_denied"),
            (DirSyncError::Config { kind }.into(), "permission_denied"),
            (DirSyncError::State { kind }.into(), "permission_denied"),
        ]
        .into_iter()
        .for_each(|(cause, label)| assert_eq!(logged(cause), fields([Some("begin"), None, Some(label), None])));
    }

    #[test]
    fn a_failure_before_the_first_removal_logs_its_file_and_no_removed_files() {
        let (file, kind) = ("identity.age".to_owned(), ErrorKind::PermissionDenied);
        let begin = DiscardFailure::Io {
            step: ResetStep::Begin,
            file: file.clone(),
            failed: WriteStep::CreateTemp,
            kind,
        };
        [
            (DiscardFailure::NotARegularFile { file: file.clone() }, "not_a_regular_file"),
            (DiscardFailure::Inspect { file, kind }, "permission_denied"),
            (begin, "permission_denied"),
        ]
        .into_iter()
        .for_each(|(cause, label)| assert_eq!(logged(cause), fields([Some("begin"), Some("identity.age"), Some(label), None])));
    }

    #[test]
    fn a_failed_removal_logs_its_file_and_the_files_removed_before_it_if_any() {
        let failed = |step, removed: &[&str]| DiscardError {
            cause: DiscardFailure::Io {
                step,
                file: "approval.age".to_owned(),
                failed: WriteStep::Remove,
                kind: ErrorKind::PermissionDenied,
            },
            removed: removed.iter().map(ToString::to_string).collect(),
        };
        [(ResetStep::Remove, "remove"), (ResetStep::Finish, "finish")]
            .into_iter()
            .for_each(|(step, label)| {
                let expected = |removed| fields([Some(label), Some("approval.age"), Some("permission_denied"), removed]);
                assert_eq!(logged(failed(step, &[])), expected(None));
                let both = failed(step, &["manifest.age", "identity.age"]);
                assert_eq!(logged(both), expected(Some("manifest.age,identity.age")));
            });
    }
}
