// SPDX-License-Identifier: MPL-2.0
//! Runs `approver add` and `approver remove`, which change the set of pinned approvers that may sign a config
//! approval
//! ([approval signers: States and the service-wide lock](../../../../design/approval-signers.md#states-and-the-service-wide-lock)).
//!
//! ```text
//!   plan_approver_enrollment / plan_approver_removal
//!       step 2: try the service-wide lock, record the state and check generation     busy
//!       step 3: read approval.age back, sweep orphan key files, check the set         approver-set-invalid, ...
//!       steps 4-6 (4-5): summary, owner presence (prove_presence), for `add` the new secret
//!          ↓
//!   enroll_software / enroll_tpm / remove_approver
//!       step 7 (6 for remove): still Ready at the recorded check generation?          wrong-state
//!       step 8 (7): the approver change, one durable replace of approval.age, commits
//! ```
//!
//! [`ServiceContext::plan_approver_enrollment`] and [`ServiceContext::plan_approver_removal`] take the service-wide
//! lock without waiting and run step 3. The [`ApproverChangePlan`] they return holds the lock through the summary,
//! owner presence, the new signer's prompts and the write, so the summary stays true until the write. Like a recipient
//! removal's plan it keeps no vault identity, so a `lock` while the owner is at a prompt leaves no copy behind. The
//! write takes the identity from the context again, and refuses unless the service is still in the state and at the
//! check generation it recorded.
//!
//! The read-back and the write each run on a blocking task, a [`ChangeTask`], that finishes its own step. The
//! read-back's task also finds the approvers that can be asked, which reads each TPM key blob. While a task still owns
//! the lock guard it replaces the in-memory approval state and records the outcome, then hands the guard back with the
//! result. A caller dropped after the task has started, as `abort_all` does at shutdown, therefore loses only the
//! result. A task that panics has recorded no outcome, so its caller records `approver.change-failed` with
//! `task_ended`; if the caller was dropped too, nothing records it.

use std::path::PathBuf;
use std::sync::Arc;

use iron_vault_store::{
    ApprovalPassphrase, ApprovalState, ApproverChangeError, ApproverChanges, ApproverId, ApproverLabel, KeyFileOutcome, MAX_APPROVERS,
    MayHaveCommitted, PinnedApprover, StoreFs, UtcSecond, VaultId, VaultIdentity,
};
use iron_vault_tpm_protocol::TpmApprovalPin;
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::tpm_helper::HelperSession;
use super::{ApproverSecret, Inner, OwnerPresence, PresenceRefusal, ServiceContext, ServiceLocks, ServiceSetup};
use crate::audit::approver::{ChangeFailed, ChangeFailure, Enrolled, OrphanRemoved, Removed};
use crate::audit::{AuditEvent, NamedApprover};
use crate::service_state::{AdminOperation, ServiceState};

/// The `change` label of an enrollment's audit records.
const ADD: &str = "add";
/// The `change` label of a removal's audit records.
const REMOVE: &str = "remove";

/// Why an approver command ended without changing the approvers.
#[derive(Debug, thiserror::Error)]
pub enum ApproverRefusal {
    /// Another operation holds the service-wide lock.
    #[error("another operation holds the service-wide lock")]
    Busy,
    /// The service is not Ready, or left the state or check generation it was in when the command took the lock.
    #[error("the service is {0:?}")]
    WrongState(ServiceState),
    /// The approver set after the change would break its count limits; the message names the rule.
    #[error("{0}")]
    SetInvalid(&'static str),
    /// `approver remove` named an ID that no pinned approver has.
    #[error("no pinned approver has this ID")]
    UnknownApprover,
    /// `approver remove` named the approver that signed the active approval.
    #[error("this approver signed the active approval")]
    InUse,
    /// The TPM signing helper refused, could not be reached or returned an unusable key while enrolling a TPM approver;
    /// the message says which. Nothing was committed.
    #[error("{0}")]
    KindUnavailable(String),
    /// The TPM was in dictionary-attack lockout, or the lockout reserve withheld the try, while enrolling a TPM
    /// approver. Nothing was committed.
    #[error("{0}")]
    TpmLockedOut(String),
    /// Step 3's read-back or orphan sweep, or the approver change, failed; `committed` says whether the change may have
    /// committed.
    #[error("{cause}")]
    Failed {
        /// Whether the change may have committed.
        committed: MayHaveCommitted,
        /// What failed, without key material.
        cause: String,
    },
}

/// An approver command past step 3: the service-wide lock is held, `approval.age` is read back and the orphans are
/// swept. See the module documentation.
pub struct ApproverChangePlan<'a, F> {
    service: &'a ServiceContext<F>,
    service_wide: OwnedMutexGuard<()>,
    /// The service state and check generation at step 2, which the write checks again.
    state: ServiceState,
    checks: u64,
    /// The approval state step 3 read back, which the change writes from.
    approval: ApprovalState,
    /// The pinned approvers in approver order, which owner presence asks.
    approvers: Vec<PinnedApprover>,
}

impl<F: StoreFs + Send + Sync + 'static> ServiceContext<F> {
    /// Runs steps 2 and 3 of `approver add`: takes the service-wide lock, refusing at once with
    /// [`ApproverRefusal::Busy`] while another holds it, reads the approval state back and sweeps orphans. Then
    /// refuses a seventeenth approver.
    pub async fn plan_approver_enrollment(&self) -> Result<ApproverChangePlan<'_, F>, ApproverRefusal> {
        let plan = self.plan_approver_change(ADD, None).await?;
        if plan.approval.approvers().len() >= MAX_APPROVERS {
            log_failure(ADD, None, ChangeFailure::SetInvalid);
            return Err(ApproverRefusal::SetInvalid("16 approvers are already pinned"));
        }
        Ok(plan)
    }

    /// Runs steps 2 and 3 of `approver remove`: the lock, the read-back and the orphan sweep. Then refuses an ID that
    /// no pinned approver has, the last approver, and the approver that signed the active approval, in that order.
    /// Returns the plan and the approver `id` names, which the summary describes.
    pub async fn plan_approver_removal(&self, id: ApproverId) -> Result<(ApproverChangePlan<'_, F>, PinnedApprover), ApproverRefusal> {
        let plan = self.plan_approver_change(REMOVE, Some(id)).await?;
        let refuse = |failure, refusal| {
            ChangeFailed {
                change: REMOVE,
                approver: Some(id),
                failure,
            }
            .emit();
            Err(refusal)
        };
        let Some(approver) = plan.approval.approver(id).cloned() else {
            return refuse(ChangeFailure::UnknownApprover, ApproverRefusal::UnknownApprover);
        };
        if plan.approver_count() == 1 {
            return refuse(ChangeFailure::SetInvalid, ApproverRefusal::SetInvalid("it is the last approver"));
        }
        if self.active_signer() == Some(id) {
            return refuse(ChangeFailure::InUse, ApproverRefusal::InUse);
        }
        Ok((plan, approver))
    }

    /// Runs steps 2 and 3 of an approver command (`change` is `add` or `remove`): the lock, the read-back and the
    /// orphan sweep. `approver` is the ID the command names, when it names one, so a failure is logged with it.
    async fn plan_approver_change(
        &self,
        change: &'static str,
        approver: Option<ApproverId>,
    ) -> Result<ApproverChangePlan<'_, F>, ApproverRefusal> {
        let service_wide = Arc::clone(&self.service_wide).try_lock_owned().map_err(|_| ApproverRefusal::Busy)?;
        let (state, checks, identity, approval) = {
            let inner = self.inner.lock().await;
            match (&inner.identity, &inner.open) {
                (Some(identity), Some(open)) if inner.state.admin_allows(AdminOperation::VaultChange) => {
                    (inner.state, inner.checks, Arc::clone(identity), open.approval.clone())
                }
                _ => return Err(ApproverRefusal::WrongState(inner.state)),
            }
        };
        let (task, check) = (self.change_task(identity, (state, checks)), self.approver_check());
        let (service_wide, read) = task
            .run(service_wide, move |task| {
                let approval = task.read_back((change, approver), approval)?;
                Ok((check.askable(approval.approvers()), approval))
            })
            .await
            .map_err(|TaskEnded| task_ended((change, approver), MayHaveCommitted::No))?;
        let (approvers, approval) = read?;
        Ok(ApproverChangePlan {
            service: self,
            service_wide,
            state,
            checks,
            approvers,
            approval,
        })
    }

    /// Builds the task of a read-back or an approver change that holds `identity`, for a service that was in the state
    /// and at the check generation `at`.
    fn change_task(&self, identity: Arc<VaultIdentity>, at: (ServiceState, u64)) -> ChangeTask<F> {
        ChangeTask {
            locks: Arc::clone(&self.locks),
            setup: Arc::clone(&self.setup),
            inner: Arc::clone(&self.inner),
            identity,
            at,
        }
    }
}

/// What the blocking task of a read-back or an approver change owns, so it can finish without its caller.
struct ChangeTask<F> {
    locks: Arc<ServiceLocks>,
    setup: Arc<ServiceSetup<F>>,
    inner: Arc<Mutex<Inner>>,
    identity: Arc<VaultIdentity>,
    /// The service state and check generation at step 2.
    at: (ServiceState, u64),
}

/// A blocking task ended without a result.
struct TaskEnded;

impl<F: StoreFs + Send + Sync + 'static> ChangeTask<F> {
    /// Runs `step` on the blocking pool under `held`, the service-wide lock's guard, and returns the guard with its
    /// result.
    ///
    /// `step` must record its outcome as the last thing it does that can fail. A task that ended without a result then
    /// recorded none, so on [`TaskEnded`] the caller records the only one.
    async fn run<T: Send + 'static>(
        self,
        held: OwnedMutexGuard<()>,
        step: impl FnOnce(&Self) -> T + Send + 'static,
    ) -> Result<(OwnedMutexGuard<()>, T), TaskEnded> {
        let task = tokio::task::spawn_blocking(move || {
            let result = step(&self);
            // Dropped before the guard is handed back: a `lock` that was waiting for it would otherwise find the
            // identity still held. If the caller is gone, tokio drops the guard with the result.
            drop(self);
            (held, result)
        });
        task.await.map_err(|_| TaskEnded)
    }

    fn changes(&self) -> ApproverChanges<'_, F> {
        ApproverChanges::new(&self.locks.state, &self.setup.fs, &self.identity)
    }

    /// Reads the approval state back, sweeps orphans and replaces the in-memory state with the state read, which it
    /// returns. Each orphan removed is logged as `approver.orphan-removed`. A read-back or sweep that fails is logged
    /// as `approver.change-failed` at step `read_back`, and never committed anything. Those deletions last, so their
    /// records must survive a dropped caller. The in-memory state need not: the next approver command reads it again.
    fn read_back(
        &self,
        (change, approver): (&'static str, Option<ApproverId>),
        mut approval: ApprovalState,
    ) -> Result<ApprovalState, ApproverRefusal> {
        let changes = self.changes();
        let swept = changes
            .read_back_approval_state(&mut approval)
            .and_then(|read_back| changes.remove_orphan_key_files(&read_back));
        let orphans = match &swept {
            Ok(removed) | Err(ApproverChangeError::OrphanSweep { removed, .. }) => removed.as_slice(),
            Err(_) => &[],
        };
        orphans.iter().copied().map(OrphanRemoved).for_each(|event| event.emit());
        swept.map_err(|error| write_failed((change, approver), &error))?;
        self.keep_approval(&approval);
        Ok(approval)
    }

    /// Enrolls an approver with `enroll`, replaces the in-memory state and logs the outcome, naming the approver
    /// `proof` came from. Returns the new approver and how many are pinned.
    fn enroll(
        &self,
        mut approval: ApprovalState,
        proof: &OwnerPresence,
        enroll: impl FnOnce(&ApproverChanges<'_, F>, &mut ApprovalState) -> Result<PinnedApprover, ApproverChangeError>,
    ) -> Result<(PinnedApprover, usize), ApproverRefusal> {
        let enrolled = enroll(&self.changes(), &mut approval);
        self.keep_approval(&approval);
        let approver = enrolled.map_err(|error| write_failed((ADD, None), &error))?;
        let approvers = approval.approvers().len();
        Enrolled {
            approver: &approver,
            approvers,
            authorizing: NamedApprover::from(proof.approver()),
        }
        .emit();
        Ok((approver, approvers))
    }

    /// Removes `approver`, replaces the in-memory state and logs the outcome, naming the approver `proof` came from.
    /// Returns how many approvers remain and what became of the key file.
    fn remove(
        &self,
        mut approval: ApprovalState,
        proof: &OwnerPresence,
        approver: &PinnedApprover,
    ) -> Result<(usize, KeyFileOutcome), ApproverRefusal> {
        let id = approver.id();
        let removed = self.changes().remove_approver(&mut approval, id);
        self.keep_approval(&approval);
        let key_file = removed.map_err(|error| write_failed((REMOVE, Some(id)), &error))?;
        let approvers = approval.approvers().len();
        Removed {
            approver,
            approvers,
            authorizing: NamedApprover::from(proof.approver()),
            key_file: &key_file,
        }
        .emit();
        Ok((approvers, key_file))
    }

    /// Replaces the in-memory approval state with `approval` while the service is still where step 2 recorded it.
    fn keep_approval(&self, approval: &ApprovalState) {
        // The mutex is taken only now, so `status`, `list` and a stop do not wait for the write, which may run scrypt or
        // wait for the TPM helper. This wait always ends:
        // - The task holds the service-wide lock, so this is the usual lock order. Nothing that holds the mutex waits for
        //   the service-wide lock or for this task, and the caller released the mutex before it started the task.
        // - Dropping the runtime waits for this task without a time limit, but first drops every async task, and with
        //   each the guard it holds or its place in the mutex's queue. A blocking task that owns the mutex's guard owns
        //   the service-wide lock too, so none runs beside this one.
        // - `blocking_lock` parks this thread until a guard's drop wakes it, so it needs no running runtime. It panics
        //   only on a thread that runs async tasks, and this is a blocking pool thread.
        let mut inner = self.inner.blocking_lock();
        if (inner.state, inner.checks) == self.at
            && let Some(open) = &mut inner.open
        {
            open.approval = approval.clone();
        }
    }
}

impl<F: StoreFs + Send + Sync + 'static> ApproverChangePlan<'_, F> {
    /// Returns the vault the approval state belongs to, which the summary names.
    pub fn vault_id(&self) -> VaultId {
        self.approval.vault_id()
    }

    /// Returns how many approvers are pinned now.
    pub fn approver_count(&self) -> usize {
        self.approval.approvers().len()
    }

    /// Returns the pinned approvers in approver order: owner presence asks the first and lets the owner switch to the
    /// rest.
    pub fn approvers(&self) -> &[PinnedApprover] {
        &self.approvers
    }

    /// Completes once a `lock` is waiting for the service-wide lock this plan holds. A prompt ends the change when it
    /// completes, so the `lock` does not wait for the owner to answer.
    pub async fn lock_requested(&self) {
        self.service.lock_requested().await;
    }

    /// Proves owner presence with `approver`'s key, as the context's `prove_presence` does for `replace` and `rm`.
    pub async fn prove_presence(
        &self,
        secret: impl Into<ApproverSecret>,
        approver: &PinnedApprover,
    ) -> Result<OwnerPresence, PresenceRefusal> {
        self.service.prove_presence(secret.into(), approver).await
    }

    /// Records step 6's refusal of the new signer's secret as `approver.change-failed`.
    pub fn passphrase_rejected(&self) {
        log_failure(ADD, None, ChangeFailure::PassphraseRejected);
    }

    /// Runs steps 7 and 8 for `software`: refuses unless the service is still in the state and at the check
    /// generation of step 2, then enrolls a software approver named `label` with its key sealed to `passphrase`. Logs
    /// `approver.enrolled` at the commit point, naming the approver `proof` came from, and `approver.change-failed`
    /// when the change fails. Taking the proof by value makes one proof authorize one change.
    pub async fn enroll_software(
        self,
        proof: OwnerPresence,
        label: ApproverLabel,
        passphrase: ApprovalPassphrase,
    ) -> Result<(PinnedApprover, usize), ApproverRefusal> {
        self.enroll_with(proof, move |changes, approval, now| {
            changes.enroll_software_approver(approval, label, &passphrase, now)
        })
        .await
    }

    /// Runs steps 7 and 8 for `tpm`, as [`Self::enroll_software`] does, with the helper at `socket` making the key
    /// under `pin`. A helper that refuses (other than for a lockout), cannot be reached or returns an unusable key is
    /// [`ApproverRefusal::KindUnavailable`].
    pub async fn enroll_tpm(
        self,
        proof: OwnerPresence,
        socket: PathBuf,
        label: ApproverLabel,
        pin: TpmApprovalPin,
    ) -> Result<(PinnedApprover, usize), ApproverRefusal> {
        self.enroll_with(proof, move |changes, approval, now| {
            changes.enroll_tpm_approver(approval, label, now, &mut HelperSession::new(socket, pin))
        })
        .await
    }

    /// Runs `enroll` in a [`ChangeTask`], once the service is confirmed to be where step 2 recorded it.
    async fn enroll_with(
        self,
        proof: OwnerPresence,
        enroll: impl FnOnce(&ApproverChanges<'_, F>, &mut ApprovalState, UtcSecond) -> Result<PinnedApprover, ApproverChangeError>
        + Send
        + 'static,
    ) -> Result<(PinnedApprover, usize), ApproverRefusal> {
        let Self {
            service,
            service_wide,
            state,
            checks,
            approval,
            ..
        } = self;
        let identity = service.identity_at(state, checks).await?;
        let now = service.clock.now().map_err(|error| ApproverRefusal::Failed {
            committed: MayHaveCommitted::No,
            cause: format!("the clock cannot be read ({error})"),
        })?;
        let task = service.change_task(identity, (state, checks));
        let (_held, enrolled) = task
            .run(service_wide, move |task| {
                task.enroll(approval, &proof, |changes, approval| enroll(changes, approval, now))
            })
            .await
            .map_err(|TaskEnded| task_ended((ADD, None), MayHaveCommitted::Unknown))?;
        enrolled
    }
}

impl<F: StoreFs + Send + Sync + 'static> ApproverChangePlan<'_, F> {
    /// Runs steps 6 and 7 of `approver remove`: refuses unless the service is still in the state and at the check
    /// generation of step 2, then unpins `approver` and deletes its key file. Logs `approver.removed` at the commit
    /// point, naming the approver `proof` came from, and `approver.change-failed` when the change fails. A key file
    /// that cannot be deleted is [`KeyFileOutcome::Left`], not a failure: the approver is gone and the next approver
    /// command sweeps the file. Returns how many approvers remain.
    pub async fn remove_approver(
        self,
        proof: OwnerPresence,
        approver: &PinnedApprover,
    ) -> Result<(usize, KeyFileOutcome), ApproverRefusal> {
        let Self {
            service,
            service_wide,
            state,
            checks,
            approval,
            ..
        } = self;
        let identity = service.identity_at(state, checks).await?;
        let (task, approver, id) = (service.change_task(identity, (state, checks)), approver.clone(), approver.id());
        let (_held, removed) = task
            .run(service_wide, move |task| task.remove(approval, &proof, &approver))
            .await
            .map_err(|TaskEnded| task_ended((REMOVE, Some(id)), MayHaveCommitted::Unknown))?;
        removed
    }
}

impl<F: StoreFs + Send + Sync + 'static> ServiceContext<F> {
    /// Returns the vault identity if the service is still in `state` at check generation `checks`, as when the change
    /// took the lock, and refuses otherwise. The plan keeps no identity so that a `lock` while the owner is at a
    /// prompt leaves no copy behind.
    async fn identity_at(&self, state: ServiceState, checks: u64) -> Result<Arc<VaultIdentity>, ApproverRefusal> {
        let inner = self.inner.lock().await;
        let unchanged = inner.state == state && inner.checks == checks;
        inner
            .identity
            .clone()
            .filter(|_| unchanged)
            .ok_or(ApproverRefusal::WrongState(inner.state))
    }
}

fn log_failure(change: &'static str, approver: Option<ApproverId>, failure: ChangeFailure<'_>) {
    ChangeFailed { change, approver, failure }.emit();
}

/// Logs `error`, which ended the command `change` names, and returns its refusal. The refusal is built first, so the
/// record stays the last thing a [`ChangeTask`] does that can fail.
fn write_failed((change, approver): (&'static str, Option<ApproverId>), error: &ApproverChangeError) -> ApproverRefusal {
    let refusal = failed(error);
    log_failure(change, approver, ChangeFailure::WriteFailed(error));
    refusal
}

fn failed(error: &ApproverChangeError) -> ApproverRefusal {
    match error {
        ApproverChangeError::TpmHelper(failure) if failure.locked_out_for.is_some() => ApproverRefusal::TpmLockedOut(error.to_string()),
        ApproverChangeError::TpmHelper(_) => ApproverRefusal::KindUnavailable(error.to_string()),
        _ => ApproverRefusal::Failed {
            committed: error.may_have_committed(),
            cause: error.to_string(),
        },
    }
}

/// Logs that the task of the command `change` names ended without a result, and returns its refusal. A read-back's task
/// cannot commit, so `committed` is `No`. A write's task may have ended on either side of its commit point, so there it is
/// `Unknown`.
fn task_ended((change, approver): (&'static str, Option<ApproverId>), committed: MayHaveCommitted) -> ApproverRefusal {
    log_failure(change, approver, ChangeFailure::TaskEnded(committed));
    let cause = match committed {
        // The sweep may have removed orphans before the task ended, so this does not say that nothing was changed.
        MayHaveCommitted::No => "reading the approval state back did not finish; no approver change was made",
        MayHaveCommitted::Unknown => "the approver change's task did not finish",
    };
    ApproverRefusal::Failed {
        committed,
        cause: cause.to_owned(),
    }
}
