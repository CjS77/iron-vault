// SPDX-License-Identifier: MPL-2.0
//! Runs `config approve`: the approval transaction that makes a new config active
//! ([spec §12](../../../../design/iron-vault-specification.md#12-configuration-approval-and-reload);
//! [config approval: The transaction](../../../../design/config-approval.md#the-transaction)). The admin handler
//! drives it through the two halves below, with the owner's prompts between them.
//!
//! ```text
//!   review_approval ── step 1: write config.toml.pending, validate and activate it ──→ ApprovalReview
//!        │                                                                              holds the service-wide lock
//!        │  owner confirms the summary, then answers the approver prompt (open_signer)
//!        ↓
//!   commit ── step 2: reserve the next version          (approval.age)
//!             step 3: sign the approval payload
//!             step 4: stage config.toml.sig.staged
//!             step 5: admission pause (Ready → Checking), commit (version, digest)
//!             step 6: publish config.toml and config.toml.sig, run the config check → Ready or Unavailable
//! ```
//!
//! A version reserved in step 2 is consumed even if a later step fails. So `open_signer` checks the approver's
//! passphrase or PIN before step 2, and a mistyped one costs no version.
//!
//! [`ServiceContext::review_approval`] takes the service-wide lock and runs step 1 on a blocking task that owns the
//! lock's guard, without the context's mutex, so requests, `ping` and `status` are answered meanwhile. The
//! [`ApprovalReview`] it returns holds that lock until it is committed or abandoned, so the predicted version stays
//! exact and nothing changes the credential catalog while the owner reads the summary. The task drops the vault
//! identity before it hands the guard back and the review keeps none, so a `lock` while the owner is at a prompt
//! leaves no copy of it behind.
//!
//! A `lock` cancels a review still at a prompt, or at its first prompt when it arrives during step 1:
//! [`ApprovalReview::lock_requested`] completes once a `lock` waits for the service-wide lock, and the prompt ends the
//! approval with [`ApprovalEnd::CancelledByLock`]. Every other config check waits for the service-wide lock, so none
//! runs during the review. As a backstop, the review records the service state and the context's check generation when
//! it starts, and the commit refuses before reserving anything unless both are unchanged, since each check discards
//! uncommitted pending files.
//!
//! [`ApprovalReview::commit`] runs steps 2 to 6 under the context's mutex: reserve, sign and stage, then the admission
//! pause, the commit and publish, then the config check that ends the pause in Ready or Unavailable. A task of its own,
//! the **transaction's task**, owns the mutex guard, makes every state transition and records every audit event;
//! [`ApprovalReview::commit`] says what that guarantees. It runs each durable write in a blocking task
//! ([`BlockingSteps`]), one after another: the reservation, the stage, then the commit with its publish. So requests
//! and `ping` are answered during a write, while `status` waits for the mutex.
//!
//! The transaction's task and each blocking task share the service-wide guard, so it is held until both have ended,
//! even if the caller or the transaction's task is dropped meanwhile. A caller dropped before `commit` takes the
//! context mutex releases it with the review, and the transaction's task never starts.

mod accounts;

use std::sync::Arc;

use iron_vault_policy::{ActivePolicy, ApprovalSummary, ValidatedConfig, summarize};
use iron_vault_store::{
    ApprovalEnvelope, ApprovalError, ApprovalPayload, ApprovalProgress, ApprovalSigner, ApprovalState, ApprovalStorage, ApprovalVersion,
    ApproverPublicKey, CommittedApproval, ConfigDigest, PendingConfig, PinnedApprover, PreparedApproval, SignError, SignatureAlgorithm,
    StoreFs, Vault, VaultIdentity,
};
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::presence::ApproverCheck;
use super::{
    ApproverSecret, ApproverSigner, DenialKind, Inner, PresenceRefusal, ServiceContext, ServiceLocks, ServiceSetup, SettleGuard, Settler,
    apply, log_destination, log_task_crash,
};
use crate::admin::protocol::ApprovalResult;
use crate::audit::config::{VersionReserved, record_commit_uncertain, record_uncertain_writes};
use crate::audit::corruption::open_vault;
use crate::audit::{ActivationCause, ActivationFailed, ApprovalCompleted, ApprovalFailed, ApprovalRefused, AuditEvent, NamedApprover};
use crate::config_check::{InvalidConfig, activate_config};
use crate::service_catalog::ServiceCatalog;
use crate::service_state::{AdminOperation, FailureReason, ServiceEvent, ServiceState};
use crate::serving_snapshot::Admission;

/// How a `config approve` ended without an active new config. Each variant maps to one `config approve` error code, and
/// no message holds config bytes or anything the owner typed.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalEnd {
    /// Another approval, vault write or reload holds the service-wide lock.
    #[error("another approval, vault write or reload is running; try again")]
    Busy,
    /// The service state does not allow an approval.
    #[error("the service is {0:?}; only Ready, or Unavailable with an invalid policy, can approve a config")]
    WrongState(ServiceState),
    /// The proposed config does not parse, validate, activate or build its upstream clients.
    #[error("the proposed config is invalid: {0}")]
    Invalid(String),
    /// A `lock` cancelled the approval while it waited at a prompt; nothing was reserved.
    #[error("a `lock` cancelled the approval at its prompt; no version was reserved")]
    CancelledByLock,
    /// The owner did not confirm the summary.
    #[error("the config was not approved: the confirmation was not `yes`")]
    Declined,
    /// The approval passphrase did not open the pinned approver's key.
    #[error("the approval passphrase does not open the approver key")]
    Denied,
    /// The TPM refused the approval PIN of a TPM approver; nothing was reserved.
    #[error("the TPM approval PIN is wrong; each wrong PIN counts against the TPM's lockout; no version was reserved")]
    PinDenied,
    /// The TPM is in lockout, or the lockout reserve withheld the try; nothing was reserved or signed.
    #[error("the TPM is locked out; try again in {wait_seconds} seconds; nothing was reserved, signed or changed")]
    LockedOut {
        /// The whole seconds to wait.
        wait_seconds: u64,
    },
    /// The approval cannot run: the approval state, the approver key or a write failed, and nothing was reserved.
    ///
    /// One exception: when the transaction's task, or the blocking task of the reservation or the stage, ends without a
    /// result (it panicked, or the runtime is shutting down), a version may already be reserved or committed. The
    /// message says so, and the service is Unavailable if it was Checking.
    #[error("the service cannot approve now: {0}")]
    Unavailable(String),
    /// A version was reserved, and so consumed, but nothing was committed; the active config is unchanged.
    #[error("version {version} is consumed and nothing was committed; the active config is unchanged: {cause}")]
    Failed {
        /// The consumed version.
        version: u64,
        /// What failed, without config bytes.
        cause: String,
    },
    /// The version was committed, or may have been, but the config it approves is not active.
    #[error("version {version} was committed but is not active; the service is {state:?}")]
    NotActive {
        /// The committed version.
        version: u64,
        /// The state the service settled in.
        state: ServiceState,
    },
    /// The task that commits and publishes the version ended without a result, so the version may have been committed.
    /// It is handled as an uncertain commit that could not be settled.
    #[error("the commit of version {version} did not finish, so it may be committed, but it is not active; the service is {state:?}")]
    CommitInterrupted {
        /// The version that may be committed.
        version: u64,
        /// The state the service settled in.
        state: ServiceState,
    },
}

/// What an approval or presence prompt says when no pinned approver can be asked on this install.
pub const NO_ASKABLE_APPROVER: &str =
    "no pinned approver can be asked on this install; a TPM approver needs its key file and the TPM signing helper";

/// An approval past step 1: the pending config is durable and valid, and the owner has yet to review it. It holds the
/// service-wide lock until [`commit`](Self::commit) or [`abandon`](Self::abandon). See the module documentation.
pub struct ApprovalReview<'a, F> {
    service: &'a ServiceContext<F>,
    /// Owned, so [`ApprovalReview::commit`] can hand it to the transaction task.
    service_wide: OwnedMutexGuard<()>,
    started: Started,
    pending: PendingConfig,
    approval: ApprovalState,
    summary: ApprovalSummary,
    /// The accounts section, which follows the summary's body: not a diff, so the headline does not count it.
    accounts: String,
    /// The pinned approvers in approver order: step 2 asks the first and lets the owner switch through the rest.
    approvers: Vec<PinnedApprover>,
}

/// Where an approval started: the service state and the context's check generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Started {
    state: ServiceState,
    checks: u64,
}

impl<F: StoreFs + Send + Sync + 'static> ServiceContext<F> {
    /// Takes the service-wide lock, refusing at once with [`ApprovalEnd::Busy`] while another holds it, and runs step
    /// 1: writes `config` as the pending config, then validates and activates it against a vault freshly opened from
    /// the kept vault identity, so a credential added since the last config check is in the catalog. The upstream
    /// clients are built too, so a config that cannot be served is invalid before any version is reserved.
    ///
    /// Once step 1 has started, a blocking task owns the service-wide guard and runs it to its end, so dropping this
    /// future never lets another command run beside its write. The pending config then stays until the next approval
    /// replaces it or the next config check discards it. A task that ends without a result has reserved nothing: this
    /// call answers [`ApprovalEnd::Unavailable`], the lock is free again, and the same cleanup applies.
    pub async fn review_approval(&self, config: Vec<u8>) -> Result<ApprovalReview<'_, F>, ApprovalEnd> {
        let service_wide = Arc::clone(&self.service_wide).try_lock_owned().map_err(|_| ApprovalEnd::Busy)?;
        let (started, identity, active) = self.approval_start().await?;
        let task = ReviewTask {
            locks: Arc::clone(&self.locks),
            setup: Arc::clone(&self.setup),
            approvers: self.approver_check(),
            identity,
            active,
        };
        let (service_wide, reviewed) = task.run(service_wide, config).await?;
        let Reviewed {
            pending,
            approval,
            summary,
            accounts,
            approvers,
        } = reviewed?;
        Ok(ApprovalReview {
            service: self,
            service_wide,
            started,
            pending,
            approval,
            summary,
            accounts,
            approvers,
        })
    }

    /// Returns where the approval starts, the kept vault identity, and the config of the serving snapshot, which the
    /// summary diffs against; that config is `None` when the service is not serving one.
    async fn approval_start(&self) -> Result<(Started, Arc<VaultIdentity>, Option<ValidatedConfig>), ApprovalEnd> {
        let inner = self.inner.lock().await;
        let identity = match &inner.identity {
            Some(identity) if inner.state.admin_allows(AdminOperation::Approve) => Arc::clone(identity),
            _ => return Err(ApprovalEnd::WrongState(inner.state)),
        };
        let active = match self.holder.load() {
            Admission::Serve(snapshot) => Some(snapshot.policy().config().clone()),
            Admission::Refuse(_) => None,
        };
        let started = Started {
            state: inner.state,
            checks: inner.checks,
        };
        Ok((started, identity, active))
    }
}

/// What the blocking task of step 1 owns, so it can finish without its caller.
struct ReviewTask<F> {
    locks: Arc<ServiceLocks>,
    setup: Arc<ServiceSetup<F>>,
    approvers: ApproverCheck<F>,
    identity: Arc<VaultIdentity>,
    /// The config of the serving snapshot, which the summary diffs against.
    active: Option<ValidatedConfig>,
}

/// What step 1 hands to the [`ApprovalReview`]: no vault identity and no credential record.
struct Reviewed {
    pending: PendingConfig,
    approval: ApprovalState,
    summary: ApprovalSummary,
    accounts: String,
    approvers: Vec<PinnedApprover>,
}

impl<F: StoreFs + Send + Sync + 'static> ReviewTask<F> {
    /// Runs [`review`](Self::review) on the blocking pool under `held`, the service-wide lock's guard, and returns the
    /// guard with its result.
    async fn run(
        self,
        held: OwnedMutexGuard<()>,
        config: Vec<u8>,
    ) -> Result<(OwnedMutexGuard<()>, Result<Reviewed, ApprovalEnd>), ApprovalEnd> {
        // `review` drops the identity and the vault before the guard is handed back: a `lock` that was waiting for it
        // would otherwise find the identity still held. If the caller is gone, tokio drops the guard with the result.
        let task = tokio::task::spawn_blocking(move || {
            let reviewed = self.review(config);
            (held, reviewed)
        });
        task.await.map_err(|crashed| {
            log_task_crash("the approval review's task", &crashed);
            unavailable("the approval review did not finish; nothing was reserved")
        })
    }

    /// Runs step 1. It consumes the task, so the identity and the vault opened from it are dropped when it returns.
    fn review(self, config: Vec<u8>) -> Result<Reviewed, ApprovalEnd> {
        let (state_dir, fs) = (&self.locks.state, &self.setup.fs);
        let (vault, _) = open_vault(state_dir, fs, Arc::clone(&self.identity)).map_err(unavailable)?;
        let approval = vault.load_approval_state(state_dir, fs).map_err(unavailable)?;
        let approvers = self.approvers.askable(approval.approvers());
        if approvers.is_empty() {
            return Err(unavailable(NO_ASKABLE_APPROVER));
        }
        let storage = approval_storage(&self.locks, fs, &self.identity);
        let pending = PendingConfig::write(&storage, config).map_err(unavailable)?;
        let policy = match self.servable(pending.bytes(), &vault) {
            Ok(policy) => policy,
            Err(invalid) => {
                pending.abandon(&self.locks.config, fs);
                return Err(ApprovalEnd::Invalid(invalid.detail()));
            }
        };
        Ok(Reviewed {
            summary: summary_of(self.active.as_ref(), policy.config(), &approval, pending.digest()),
            accounts: accounts::accounts_section(policy.config(), &vault),
            pending,
            approval,
            approvers,
        })
    }

    /// Activates the pending config against `vault` and the host's accounts as they are now, the same fresh read the
    /// commit's config check makes, and returns the policy once its upstream clients build and the log destination it
    /// chooses passes its pre-check.
    fn servable(&self, bytes: &[u8], vault: &Vault) -> Result<ActivePolicy, InvalidConfig> {
        let accounts = self.setup.accounts.directory().map_err(InvalidConfig::Accounts)?;
        let policy = activate_config(bytes, &ServiceCatalog::new(vault), &accounts)?;
        self.setup.upstream.clients(&policy).map_err(InvalidConfig::Clients)?;
        log_destination::precheck(policy.config(), &self.setup.log, &self.setup.paths)?;
        Ok(policy)
    }
}

/// Builds the summary of `pending` against `active`. When the service serves the committed config and `pending` has the
/// same digest, nothing is diffed: the approval only signs the same bytes again, which is how an approval signer is
/// rotated. With no active config, as after `import`, the committed config was approved for another host, so the
/// summary lists the whole of it.
fn summary_of(
    active: Option<&ValidatedConfig>,
    pending: &ValidatedConfig,
    approval: &ApprovalState,
    digest: ConfigDigest,
) -> ApprovalSummary {
    match (active, approval.committed()) {
        (Some(_), Some((version, committed))) if committed == digest => ApprovalSummary::same_config(version.get()),
        _ => summarize(active, pending),
    }
}

impl<F: StoreFs + Send + Sync + 'static> ApprovalReview<'_, F> {
    /// Returns what the owner reviews before confirming: the header, the summary's sections, then the verified account
    /// of each route that names an OAuth account record.
    pub fn summary(&self) -> String {
        let committed = self
            .approval
            .committed()
            .map_or_else(|| "none".to_owned(), |(version, _)| version.to_string());
        format!(
            "Approval summary\nvault: {}\nversion to commit: {}\nconfig digest: {}\ncommitted version: {committed}\n{}{}",
            self.approval.vault_id(),
            self.version(),
            self.pending.digest(),
            self.summary.render(),
            self.accounts,
        )
    }

    /// Returns the version this approval will commit. It is exact, because the service-wide lock keeps anything else
    /// from reserving one.
    pub fn version(&self) -> u64 {
        self.approval.highest_reserved().saturating_add(1)
    }

    /// Completes once a `lock` is waiting for the service-wide lock this review holds, or at once when one already
    /// waits. A prompt ends the approval when it completes, so the `lock` does not wait for the owner to answer.
    pub async fn lock_requested(&self) {
        self.service.lock_requested().await;
    }

    /// Returns the pinned approvers in approver order: the prompt asks the first, and each switch moves to the next.
    pub fn approvers(&self) -> &[PinnedApprover] {
        &self.approvers
    }

    /// Opens `approver`'s own key with what the owner typed, through the check owner presence makes too. For a TPM
    /// approver that is step 2's presence payload, signed under the PIN. A wrong secret, or a key that is not
    /// `approver`'s, is [`ApprovalEnd::Denied`] (or [`ApprovalEnd::PinDenied`]), with no fall-through to another
    /// approver; a lockout is [`ApprovalEnd::LockedOut`]; a check that cannot run or does not finish refuses the
    /// approval before anything is reserved.
    pub async fn open_signer(&self, approver: &PinnedApprover, secret: impl Into<ApproverSecret>) -> Result<ApproverSigner, ApprovalEnd> {
        let vault_id = Some(self.approval.vault_id());
        self.service
            .open_approver(secret.into(), approver.clone(), vault_id)
            .await
            .map_err(|refusal| self.refused(refusal, approver))
    }

    /// Ends the approval for a secret to `approver` that cannot be the approval passphrase or PIN (empty, not UTF-8,
    /// or a PIN shorter than enrollment allows), which is answered as a wrong one without asking the key or the TPM:
    /// records `config.approval-refused`, with no `tpm_status`, and returns the denial.
    pub fn refuse_unusable_passphrase(&self, approver: &PinnedApprover) -> ApprovalEnd {
        self.refused(PresenceRefusal::Unusable(DenialKind::wrong_answer(approver.kind())), approver)
    }

    /// Records a refused approval as `config.approval-refused`, with the digest of the config it was for and the
    /// approver answered. Every refusal is recorded here and nowhere else.
    fn refused(&self, refusal: PresenceRefusal, approver: &PinnedApprover) -> ApprovalEnd {
        if let Some((kind, tpm_status)) = refusal.audit() {
            ApprovalRefused {
                refusal: kind,
                tpm_status,
                digest: self.pending.digest(),
                approver: NamedApprover::from(approver),
            }
            .emit();
        }
        match refusal {
            PresenceRefusal::Denied(DenialKind::WrongPin) | PresenceRefusal::Unusable(DenialKind::WrongPin) => ApprovalEnd::PinDenied,
            PresenceRefusal::Denied(_) | PresenceRefusal::Unusable(_) => ApprovalEnd::Denied,
            PresenceRefusal::TpmLockedOut { wait_seconds } => ApprovalEnd::LockedOut { wait_seconds },
            PresenceRefusal::Unavailable(cause) | PresenceRefusal::TpmUnavailable { message: cause, .. } => {
                ApprovalEnd::Unavailable(format!("{cause}; nothing was reserved"))
            }
        }
    }

    /// Ends the approval before any reservation: removes the pending config and releases the service-wide lock.
    pub fn abandon(self) {
        self.pending.abandon(&self.service.locks.config, &self.service.setup.fs);
    }

    /// Runs steps 2 to 6 with `signer`, the key of `approver` that [`open_signer`](Self::open_signer) opened, and drops
    /// the signer once it has signed: reserve, sign and stage; then the admission pause (from Ready, the move to
    /// Checking), the commit and publish; then the config check that ends the pause.
    ///
    /// Refuses before reserving unless the service is in the state, and at the check generation, the approval started
    /// at. This is the backstop for a state or generation change made without the service-wide lock, which today is
    /// only a `stop`: a `lock` cancels the approval at its prompt, and every config check waits for the lock.
    ///
    /// Cancel-safe: once `commit` holds the context mutex, a task of its own owns that guard, and the service-wide
    /// guard with it, and runs every step to its end, as [`ServiceContext::unlock`] does for a config check. Dropping
    /// this future after the commit therefore never leaves the service in Checking
    /// ([spec §15](../../../../design/iron-vault-specification.md#15-service-states-and-errors)): the task still
    /// settles in Ready on the new config, or in Unavailable.
    ///
    /// If the blocking task that commits ends without a result, its write may have committed, so the approval ends as
    /// an uncertain commit that could not be settled: Unavailable needing recovery, whichever state it started in, and
    /// [`ApprovalEnd::CommitInterrupted`]. An earlier blocking task cannot have committed: the state is unchanged, and
    /// this call answers [`ApprovalEnd::Unavailable`], whose message says a version may be consumed or committed. It
    /// answers the same when the transaction's task itself ends without a result, which fails closed through its
    /// `SettleGuard`.
    pub async fn commit<S: ApprovalSigner + Send + 'static>(
        self,
        approver: PinnedApprover,
        signer: S,
    ) -> Result<ApprovalResult, ApprovalEnd> {
        let Self {
            service,
            service_wide,
            started: Started { state: started, checks },
            pending,
            approval,
            summary,
            accounts,
            approvers: _,
        } = self;
        let inner = Arc::clone(&service.inner).lock_owned().await;
        let Some(identity) = inner.identity.clone().filter(|_| inner.state == started && inner.checks == checks) else {
            pending.abandon(&service.locks.config, &service.setup.fs);
            return Err(ApprovalEnd::Unavailable(
                "the service was stopped or checked again while the owner was at a prompt; nothing was reserved".to_owned(),
            ));
        };
        let (settler, mut guard) = (service.settler(), SettleGuard::new(inner, Arc::clone(&service.holder)));
        let service_wide = Arc::new(service_wide);
        let transaction = Transaction {
            started,
            steps: BlockingSteps {
                identity,
                locks: Arc::clone(&service.locks),
                setup: Arc::clone(&service.setup),
                service_wide: Arc::clone(&service_wide),
            },
            pending,
            approval,
            summary,
            accounts,
            approver,
            signer,
        };
        let running = tokio::spawn(async move {
            // Held until the task ends, so no other approval or vault write starts while this one settles. The blocking
            // tasks hold shares of it, so if this task is dropped during a write, the write still keeps it.
            let _service_wide = service_wide;
            settler.run_approval(&mut guard.inner, transaction).await
        });
        running.await.unwrap_or_else(|crashed| {
            log_task_crash("the approval transaction's task", &crashed);
            Err(unfinished())
        })
    }
}

/// What the task that runs steps 2 to 6 owns: everything the transaction reads, so it can outlive the call that started
/// it.
struct Transaction<F, S> {
    started: ServiceState,
    steps: BlockingSteps<F>,
    pending: PendingConfig,
    approval: ApprovalState,
    summary: ApprovalSummary,
    accounts: String,
    approver: PinnedApprover,
    signer: S,
}

/// The transaction's handle on the approval state. It is owned, so the blocking tasks can pass it on from step to step,
/// and a step that fails drops it, so the transaction can read the state that step left.
type HeldApproval = OwnedMutexGuard<ApprovalState>;

/// What the blocking tasks of steps 2 to 6 write through. Each task owns a clone, so its write keeps everything it
/// needs even if the transaction's task is dropped meanwhile.
///
/// The fields are dropped in the order they are declared. The identity goes before the guard: a `lock` that was waiting
/// for the service-wide lock would otherwise find the identity still held.
struct BlockingSteps<F> {
    identity: Arc<VaultIdentity>,
    /// Keeps the locks on the state and config directories.
    locks: Arc<ServiceLocks>,
    setup: Arc<ServiceSetup<F>>,
    /// A share of the service-wide lock's guard, which is released when the last share is dropped.
    service_wide: Arc<OwnedMutexGuard<()>>,
}

impl<F> Clone for BlockingSteps<F> {
    fn clone(&self) -> Self {
        Self {
            identity: Arc::clone(&self.identity),
            locks: Arc::clone(&self.locks),
            setup: Arc::clone(&self.setup),
            service_wide: Arc::clone(&self.service_wide),
        }
    }
}

/// A blocking task ended without a result: its write may or may not be on disk.
struct ResultLost;

/// Why steps 2 to 4 prepared no approval. Nothing was committed.
enum NotPrepared {
    /// A step failed.
    Failed(ApprovalError),
    /// The reservation's task, or the stage's, ended without a result, so a version may be consumed.
    Lost,
}

impl From<ApprovalError> for NotPrepared {
    fn from(error: ApprovalError) -> Self {
        Self::Failed(error)
    }
}

impl From<ResultLost> for NotPrepared {
    fn from(_: ResultLost) -> Self {
        Self::Lost
    }
}

impl<F: StoreFs + Send + Sync + 'static> BlockingSteps<F> {
    /// Runs `step` on the blocking pool and logs a crash of it as `task`'s. Dropping this future does not stop a step
    /// that has started.
    async fn run<T: Send + 'static>(
        &self,
        task: &str,
        step: impl FnOnce(&ApprovalStorage<'_, F>) -> T + Send + 'static,
    ) -> Result<T, ResultLost> {
        let held = self.clone();
        let running = tokio::task::spawn_blocking(move || {
            // Moves the whole value in, not its fields one by one, so that they are dropped in their declared order.
            let held = held;
            step(&approval_storage(&held.locks, &held.setup.fs, &held.identity))
        });
        running.await.map_err(|crashed| {
            log_task_crash(task, &crashed);
            ResultLost
        })
    }

    /// Runs steps 2 to 4: reserve, sign and stage. The reservation is recorded before signing starts, so a signing
    /// failure, or a crash while the signer waits for the owner, follows it in the log.
    async fn reserve_and_sign<S: ApprovalSigner + Send + 'static>(
        &self,
        pending: PendingConfig,
        approval: HeldApproval,
        (approver, signer): (NamedApprover<'_>, S),
    ) -> Result<PreparedApproval<HeldApproval>, NotPrepared> {
        let reserved = self
            .run("the approval reservation's task", move |storage| pending.reserve(storage, approval))
            .await?
            .inspect_err(record_uncertain_writes)?;
        VersionReserved {
            version: reserved.version(),
            digest: reserved.digest(),
            approver,
        }
        .emit();
        let presigned = Presigned::sign(signer, reserved.payload()).await;
        let staged = self.run("the approval stage's task", move |storage| reserved.sign(storage, presigned));
        Ok(staged.await??)
    }
}

impl<F: StoreFs + Send + Sync + 'static> Settler<F> {
    /// Runs steps 2 to 6 of `transaction` under `inner`, which the caller's task owns.
    async fn run_approval<S: ApprovalSigner + Send + 'static>(
        &self,
        inner: &mut Inner,
        transaction: Transaction<F, S>,
    ) -> Result<ApprovalResult, ApprovalEnd> {
        let Transaction {
            started,
            steps,
            pending,
            approval,
            summary,
            accounts,
            approver,
            signer,
        } = transaction;
        let named = NamedApprover::from(&approver);
        let digest = pending.digest();
        let approval = Arc::new(Mutex::new(approval));
        let held = Arc::clone(&approval).lock_owned().await;
        let prepared = match steps.reserve_and_sign(pending, held, (named, signer)).await {
            Ok(prepared) => prepared,
            Err(NotPrepared::Failed(error)) => {
                // A reservation that took is consumed: `status` reports the counter as it now is.
                if let Some(open) = &mut inner.open {
                    open.approval = approval.lock().await.clone();
                }
                return Err(not_committed(error, digest));
            }
            Err(NotPrepared::Lost) => return Err(unfinished()),
        };
        let approved = prepared.version();
        let version = approved.get();
        if started == ServiceState::Ready {
            inner.open = None;
            // Cannot fail: the state was checked as Ready under this same guard. Were it to, the version is consumed.
            apply(&self.holder, inner, ServiceEvent::ApprovalCommitting).map_err(|illegal| ApprovalEnd::Failed {
                version,
                cause: illegal.to_string(),
            })?;
        }
        let holder = Arc::clone(&self.holder);
        let committing = steps.run("the approval commit's task", move |storage| {
            // The holder already refuses, so this guard changes nothing: it is the proof the commit takes. Dropping it
            // never reopens admission.
            let paused = holder.pause();
            prepared.commit(storage, &paused)
        });
        let Ok(committed) = committing.await else {
            return Err(self.commit_interrupted(inner, started, approved));
        };
        record_commit(approved, &committed);
        let committed = committed.map(drop);
        self.durable(inner, started, &steps.identity, committed, digest).await?;
        ApprovalCompleted {
            version: approved,
            digest,
            summary: &format!("{}{accounts}", summary.render()),
            approver: named,
        }
        .emit();
        match self.check_committed(inner, started, Arc::clone(&steps.identity)).await {
            ServiceState::Ready => Ok(ApprovalResult {
                version,
                digest: *digest.as_bytes(),
                headline: summary.headline(),
            }),
            state => {
                activation_failed(approved, state, ActivationCause::CheckFailed);
                Err(ApprovalEnd::NotActive { version, state })
            }
        }
    }

    /// Finishes steps 5 and 6 after a durable commit: runs the config check from Checking when the approval started in
    /// Ready, or through `Repaired` when it started in Unavailable.
    async fn check_committed(&self, inner: &mut Inner, started: ServiceState, identity: Arc<VaultIdentity>) -> ServiceState {
        let checked = match started {
            ServiceState::Ready => self.settle(inner, identity, ServiceEvent::ApprovalCommitting, None).await,
            _ => self.check_and_settle(inner, ServiceEvent::Repaired, identity).await,
        };
        checked.unwrap_or_else(|illegal| illegal.state)
    }

    /// Ends an approval whose commit task ended without a result. Its write may have committed `version`, so this treats
    /// it as an uncertain commit that could not be settled, and leaves the files in place for recovery.
    ///
    /// It is never a clean failure. From Unavailable, a clean failure would allow another approval, whose step 1 would
    /// replace the pending config, and that can be the only copy of a committed config.
    fn commit_interrupted(&self, inner: &mut Inner, started: ServiceState, version: ApprovalVersion) -> ApprovalEnd {
        let state = self.recovery_needed(inner, started);
        activation_failed(version, state, ActivationCause::CommitInterrupted);
        ApprovalEnd::CommitInterrupted {
            version: version.get(),
            state,
        }
    }

    /// Handles an uncertain commit that could not be settled, or whose result was lost: moves the service through Checking
    /// to Unavailable needing recovery, from either start, and returns that state.
    fn recovery_needed(&self, inner: &mut Inner, started: ServiceState) -> ServiceState {
        if started != ServiceState::Ready {
            inner.open = None;
            let _ = apply(&self.holder, inner, ServiceEvent::Repaired);
        }
        apply(&self.holder, inner, ServiceEvent::CheckFailed(FailureReason::RecoveryNeeded)).unwrap_or(inner.state)
    }

    /// Returns `Ok` if and only if step 5 left a durable commit. A commit whose publish failed is durable: the config
    /// check's recovery finishes the publish. Otherwise this ends the admission pause and the approval:
    ///
    /// - a clean failure before the commit leaves the committed approval and the published pair as they were. From
    ///   Ready the config check runs on them and normally returns to Ready on the old policy; from Unavailable nothing
    ///   moves;
    /// - an uncertain commit that could not be settled leaves the service Unavailable, needing recovery.
    async fn durable(
        &self,
        inner: &mut Inner,
        started: ServiceState,
        identity: &Arc<VaultIdentity>,
        committed: Result<(), ApprovalError>,
        digest: ConfigDigest,
    ) -> Result<(), ApprovalEnd> {
        let Err(error) = committed else {
            return Ok(());
        };
        match error.progress() {
            ApprovalProgress::Committed(_) => {
                tracing::warn!(%error, "the approval committed but its publish failed; the config check finishes it");
                Ok(())
            }
            ApprovalProgress::CommitUncertain(version) => {
                let state = self.recovery_needed(inner, started);
                activation_failed(version, state, ActivationCause::CommitUnsettled);
                Err(ApprovalEnd::NotActive {
                    version: version.get(),
                    state,
                })
            }
            ApprovalProgress::Reserved(_) | ApprovalProgress::NothingReserved => {
                if started == ServiceState::Ready {
                    let _ = self
                        .settle(inner, Arc::clone(identity), ServiceEvent::ApprovalCommitting, None)
                        .await;
                }
                Err(not_committed(error, digest))
            }
        }
    }
}

/// A signature made on the blocking pool, handed to step 3 as its signer.
///
/// A TPM approver's signature is a round trip to the signing helper, which can take hundreds of milliseconds and,
/// from a hung helper, up to its 30 s deadline. Made on the service's runtime thread, it would stall proxying, admin
/// connections and timers meanwhile. Step 3 still checks the envelope against the reserved payload, and a failure
/// here, including a task that ended without an answer, is a step 3 failure that consumes the version.
struct Presigned {
    algorithm: SignatureAlgorithm,
    public_key: ApproverPublicKey,
    signed: Result<ApprovalEnvelope, SignError>,
}

impl Presigned {
    /// Has `signer` sign `payload` on the blocking pool. The task owns the signer, and with it any TPM authorization
    /// value, and drops it when it ends, even if the transaction's task is gone by then.
    async fn sign<S: ApprovalSigner + Send + 'static>(signer: S, payload: ApprovalPayload) -> Self {
        let (algorithm, public_key) = (signer.algorithm(), signer.public_key());
        let signed = tokio::task::spawn_blocking(move || signer.sign(&payload))
            .await
            .unwrap_or(Err(SignError::Interrupted));
        Self {
            algorithm,
            public_key,
            signed,
        }
    }
}

impl ApprovalSigner for Presigned {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn public_key(&self) -> ApproverPublicKey {
        self.public_key
    }

    /// Returns the envelope made for the payload [`Presigned::sign`] was given, and ignores `_payload`. That is safe
    /// only because step 3 checks the envelope against the reserved payload, and refuses one signed for another.
    fn sign(&self, _payload: &ApprovalPayload) -> Result<ApprovalEnvelope, SignError> {
        self.signed.clone()
    }
}

/// Records every uncertain write of the commit of `version`, whether the commit then succeeded or failed.
fn record_commit(version: ApprovalVersion, committed: &Result<CommittedApproval, ApprovalError>) {
    match committed {
        Ok(committed) => committed
            .commit_uncertain()
            .into_iter()
            .for_each(|kind| record_commit_uncertain(version, kind)),
        Err(error) => record_uncertain_writes(error),
    }
}

/// Ends an approval that failed before the commit. When a version was reserved, logs a failed approval of `digest` and
/// returns [`ApprovalEnd::Failed`] with that consumed version; otherwise returns [`ApprovalEnd::Unavailable`].
fn not_committed(error: ApprovalError, digest: ConfigDigest) -> ApprovalEnd {
    match error.progress() {
        ApprovalProgress::Reserved(version) => {
            ApprovalFailed {
                version,
                digest,
                error: &error,
            }
            .emit();
            ApprovalEnd::Failed {
                version: version.get(),
                cause: error.to_string(),
            }
        }
        _ => unavailable(error),
    }
}

/// Records that `version`, which was committed or may have been, is not active: the service settled in `state`, for `cause`.
fn activation_failed(version: ApprovalVersion, state: ServiceState, cause: ActivationCause) {
    ActivationFailed { version, state, cause }.emit();
}

/// Ends an approval whose transaction's task ended without a result, or whose reservation or stage did.
fn unfinished() -> ApprovalEnd {
    unavailable("the approval did not finish; a version may be consumed or committed, and the service is Unavailable if it was checking")
}

fn unavailable(error: impl std::fmt::Display) -> ApprovalEnd {
    ApprovalEnd::Unavailable(error.to_string())
}

/// Builds the durable steps' storage over the context's locks and filesystem, for the review (step 1) and for the
/// blocking tasks that run the rest.
fn approval_storage<'s, F>(locks: &'s ServiceLocks, fs: &'s F, identity: &'s VaultIdentity) -> ApprovalStorage<'s, F> {
    ApprovalStorage {
        state_dir: &locks.state,
        config_dir: &locks.config,
        identity,
        fs,
    }
}
