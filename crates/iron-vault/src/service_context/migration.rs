// SPDX-License-Identifier: MPL-2.0
//! Runs migration authorization in the service
//! ([migration authorization: Admin exchange](../../../../design/migration-authorization.md#admin-exchange), steps 5
//! to 7): issuing the migration challenge, the passphrase attempt limit before the prompt, and running a source-owner
//! method on the challenge the owner answers. `export` and `recipient add` both take this exchange.
//!
//! ```text
//!   steps 1-2   begin_migration             Ready with the vault identity; take the lock     ─┐
//!   steps 3-4   the command's checks and summary                                              │
//!   step 5      issue_migration_challenge   one challenge, bound to the vault and operation   │
//!   step 6      a secret prompt among the migration_methods, built before step 5              │  the MigrationSession
//!   step 7      authorize_migration         take the challenge, run the method, record it     │  holds the
//!   step 8      the command's own prompts, such as the export passphrase                      │  service-wide lock
//!   step 9      consume                     same state and check generation; consume          │
//!   step 10     the operation, started only from the consumed authorization                  ─┘
//! ```
//!
//! The context's mutex is never held across a method's check, which runs scrypt for about a second: it is taken to
//! check the limit and take the challenge, released for the check, and taken again to record the outcome.
//!
//! **The caller holds the service-wide lock from step 2 until its response.** The attempt limit depends on it: with
//! the mutex released during the check, two exchanges without that lock could each issue and take a challenge, and
//! guess in parallel before the first failure is recorded. [`ServiceContext::begin_migration`] takes the lock and
//! returns a [`MigrationSession`] that owns it. The admin authorization step (steps 5 to 7) requires a session, so it
//! cannot run without the lock. The [`ServiceContext`] methods it calls take no session, so any other caller of theirs
//! must hold one itself. A `lock` waits for the service-wide lock, so it ends such an exchange at a prompt, not
//! mid-check. Should the vault identity still go during the check, the outcome is discarded unrecorded and the
//! authorization never leaves.
//!
//! The session's drop retires any pending challenge, so an exchange whose future is dropped (a connection task
//! aborted at shutdown) leaves none behind: no challenge outlives its exchange.

use std::sync::{Arc, Weak};

use tokio::sync::OwnedMutexGuard;

use iron_vault_store::{PinnedApprover, SignerKind, StoreFs, VaultId, VaultIdentity, read_tpm_key_blob, verify_vault_passphrase};
use iron_vault_tpm_protocol::TpmApprovalPin;
use rand_core::{OsRng, RngCore};
use tokio::time::Instant;

use super::presence::{CheckInterrupted, DenialKind, PresenceRefusal};
use super::tpm_helper::TpmStatus;
use super::tpm_signer::TpmSigner;
use super::{Inner, ServiceContext};
use crate::admin::protocol::OwnerInput;
use crate::attempt_limit::AttemptLimiter;
use crate::audit::AuditEvent;
use crate::audit::migration::{AuthorizationRefused, Refusal};
use crate::migration_authorization::{
    AskableMethods, AuthorizedMigration, BindingDigest, ChallengeBusy, MethodName, MethodRefusal, MigrationAuthorization,
    MigrationChallenge, MigrationOperation, MigrationRefusal, OwnerRefusal, SourceOwnerMethod, TpmApprovalPinMethod, VaultPassphraseMethod,
    prove_challenge,
};
use crate::service_state::ServiceState;

/// A migration exchange past steps 1 and 2: the service is Ready holding the vault identity, and the service-wide lock
/// is held until this session drops. See the module documentation.
pub struct MigrationSession<'a, F> {
    service: &'a ServiceContext<F>,
    /// Taken out in `drop`, so a contended retire can carry it into a task and keep the lock until the slot is empty.
    /// Shared, so a blocking write can keep the lock to its end even when the exchange's future is dropped meanwhile.
    service_wide: Option<Arc<OwnedMutexGuard<()>>>,
    /// The service state and check generation at step 2, which step 9 checks again.
    state: ServiceState,
    checks: u64,
}

impl<F: StoreFs + Send + Sync + 'static> ServiceContext<F> {
    /// Runs step 2: takes the service-wide lock, refusing at once with `Busy` while another command holds it, then
    /// checks that the service is Ready holding the vault identity (step 1) and records its state and check
    /// generation.
    pub async fn begin_migration(&self) -> Result<MigrationSession<'_, F>, MigrationRefusal> {
        let service_wide = Arc::clone(&self.service_wide)
            .try_lock_owned()
            .map_err(|_| MigrationRefusal::Busy(ChallengeBusy))?;
        let inner = self.inner.lock().await;
        ready_identity(&inner)?;
        Ok(MigrationSession {
            service: self,
            service_wide: Some(Arc::new(service_wide)),
            state: inner.state,
            checks: inner.checks,
        })
    }

    /// Issues the migration challenge for `operation` (step 5), with a nonce from the operating system's random source,
    /// and returns its binding digest, which names it when the owner's input arrives.
    ///
    /// Refused unless the service is Ready with the vault identity held, while a challenge is pending (`Busy`), and
    /// when the random source fails (`Unavailable`).
    ///
    /// The caller holds the service-wide lock from step 2 until its response (see the module documentation).
    pub async fn issue_migration_challenge(&self, operation: MigrationOperation) -> Result<BindingDigest, MigrationRefusal> {
        let mut inner = self.inner.lock().await;
        let vault_id = open_vault_id(&inner)?;
        let mut nonce = [0; 32];
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| MigrationRefusal::Unavailable)?;
        Ok(inner.migration.issue(vault_id, operation, Instant::now(), nonce)?)
    }

    /// Returns `Ok` if and only if the passphrase attempt limit allows another vault passphrase attempt now, and
    /// retires any pending challenge when it does not. The exchange reads the limit through
    /// [`migration_methods`](Self::migration_methods), which leaves the vault passphrase out during a cooldown; tests
    /// read it here.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn check_migration_attempts(&self) -> Result<(), MigrationRefusal> {
        let mut inner = self.inner.lock().await;
        allow_attempt(&inner.attempts).inspect_err(|_| inner.migration.retire())
    }

    /// Retires any pending migration challenge: the exchange that issued it ended without proving it, for instance at
    /// a cancelled prompt. Records nothing in the attempt limit, since no input was checked.
    pub async fn retire_migration_challenge(&self) {
        self.inner.lock().await.migration.retire();
    }

    /// Builds the vault passphrase method, checking against the state directory and the vault identity the service
    /// holds now. Build it in the exchange that takes the challenge, under the session's service-wide lock: a method
    /// built under an earlier unlock checks against that unlock's vault identity. Building it just before issuing the
    /// challenge is as fresh as just after, and leaves nothing to fail between the challenge and its closing record.
    pub async fn vault_passphrase_method(&self) -> Result<VaultPassphraseMethod, MigrationRefusal> {
        let inner = self.inner.lock().await;
        let held = inner
            .identity
            .as_ref()
            .ok_or(MigrationRefusal::WrongState(inner.state))?
            .public_key();
        let (locks, setup) = (Arc::clone(&self.locks), Arc::clone(&self.setup));
        Ok(VaultPassphraseMethod::new(move |passphrase| {
            verify_vault_passphrase(&locks.state, &setup.fs, passphrase, &held)
        }))
    }

    /// Lists the methods step 6 asks
    /// ([migration authorization: Which method is asked](../../../../design/migration-authorization.md#which-method-is-asked)):
    /// the vault passphrase, left out while the passphrase attempt limit is cooling down, then each `tpm` approver
    /// this install can ask, in approver order. Build it under the session's service-wide lock, before issuing the
    /// challenge, as for [`vault_passphrase_method`](Self::vault_passphrase_method).
    ///
    /// Only a cooldown leaves the vault passphrase out. The independence rule's second part keeps the `operational`
    /// recipient enrolled while the vault passphrase is the only source-owner method, and v0 never drops it, so the
    /// passphrase always has its envelope. Every `tpm` approver this install can ask is asked.
    pub async fn migration_methods(&self) -> Result<AskableMethods, MigrationRefusal> {
        let passphrase = self.vault_passphrase_method().await?;
        let (cooling, approvers) = {
            let inner = self.inner.lock().await;
            let approvers = inner
                .open
                .as_ref()
                .map(|open| open.approval.approvers().to_vec())
                .unwrap_or_default();
            (inner.attempts.check(Instant::now()).err(), approvers)
        };
        let tpm = self
            .askable_approvers(approvers)
            .await
            .map_err(|CheckInterrupted| MigrationRefusal::Unavailable)?
            .into_iter()
            .filter(|approver| approver.kind() == SignerKind::Tpm)
            .map(|approver| self.tpm_pin_method(approver))
            .collect();
        Ok(AskableMethods::new(passphrase, cooling, tpm))
    }

    /// Builds the TPM approval PIN method for `approver`, which reads its key blob and has the helper sign the message
    /// with it.
    fn tpm_pin_method(&self, approver: PinnedApprover) -> TpmApprovalPinMethod {
        let (locks, setup, socket) = (Arc::clone(&self.locks), Arc::clone(&self.setup), self.tpm_helper_socket());
        let pinned = approver.clone();
        TpmApprovalPinMethod::new(approver, move |pin: TpmApprovalPin, message: &[u8]| {
            let proved = || {
                let socket = socket.clone().ok_or_else(|| PresenceRefusal::TpmUnavailable {
                    status: TpmStatus::Unreachable,
                    message: "the TPM signing helper's socket is missing".to_owned(),
                })?;
                let blob = read_tpm_key_blob(&locks.state, &setup.fs, pinned.id())
                    .map_err(|error| PresenceRefusal::Unavailable(format!("the TPM key blob is unusable: {error}")))?;
                TpmSigner::prove(socket, (blob, pinned.clone()), message, pin).map(drop)
            };
            proved().map_err(method_refusal)
        })
    }

    /// Takes the challenge named by `digest` out of the pending slot and runs `method` on it with the owner's `input`
    /// (step 7). Only a proof yields the authorization; every path retires the challenge.
    ///
    /// In order: the service must be Ready holding the vault identity, the attempt limit must allow an attempt of a
    /// method it bounds, and the challenge must be pending and unexpired, all before the method runs. Then a bounded
    /// method's outcome is recorded in the attempt limit: an owner refusal counts as a failure and a proof resets the
    /// count, while an unavailable check records nothing. A TPM approval PIN's outcome is the TPM's to count. If the
    /// service locked, or holds another vault identity, by the time the method ends, the outcome is discarded
    /// unrecorded and the refusal is `WrongState`.
    ///
    /// The caller holds the service-wide lock from step 2 until its response, so no other exchange guesses while this
    /// one's outcome is unrecorded (see the module documentation). If this future is dropped mid-check, the challenge
    /// is already gone and nothing is recorded.
    pub async fn authorize_migration<M: SourceOwnerMethod>(
        &self,
        digest: &BindingDigest,
        method: &M,
        input: OwnerInput,
    ) -> Result<MigrationAuthorization, MigrationRefusal> {
        let (challenge, held) = self.take_migration_challenge(digest, method.attempt_limited()).await?;
        let proved = prove_challenge(method, challenge, input).await;
        let mut inner = self.inner.lock().await;
        if !holds(&inner, &held) {
            return Err(MigrationRefusal::WrongState(inner.state));
        }
        if method.attempt_limited() {
            record_outcome(&mut inner.attempts, proved.as_ref().map(|_| ()));
        }
        proved.map_err(MigrationRefusal::from)
    }

    /// Runs the checks before a method runs: Ready with the vault identity held, the attempt limit when `limited`, then
    /// the challenge itself.
    ///
    /// Returns the challenge and a weak reference to the identity it was taken under, which keeps the identity's memory
    /// cleared on lock while still telling it apart from any identity a later unlock brings.
    async fn take_migration_challenge(
        &self,
        digest: &BindingDigest,
        limited: bool,
    ) -> Result<(MigrationChallenge, Weak<VaultIdentity>), MigrationRefusal> {
        let mut inner = self.inner.lock().await;
        let now = Instant::now();
        let allowed = ready_identity(&inner).and_then(|held| match limited {
            true => allow_attempt(&inner.attempts).map(|()| held),
            false => Ok(held),
        });
        match allowed {
            Ok(held) => inner.migration.take(digest, now).map(|challenge| (challenge, held)),
            Err(refusal) => {
                inner.migration.retire();
                Err(refusal)
            }
        }
    }
}

/// Returns the open vault's ID, which a challenge binds, when the service is Ready with the vault identity held.
fn open_vault_id(inner: &Inner) -> Result<VaultId, MigrationRefusal> {
    ready_identity(inner)?;
    inner
        .open
        .as_ref()
        .map(|open| open.approval.vault_id())
        .ok_or(MigrationRefusal::WrongState(inner.state))
}

/// Returns the vault identity the service holds, as a weak reference, when it is Ready.
fn ready_identity(inner: &Inner) -> Result<Weak<VaultIdentity>, MigrationRefusal> {
    match (inner.state, inner.identity.as_ref()) {
        (ServiceState::Ready, Some(identity)) => Ok(Arc::downgrade(identity)),
        (state, _) => Err(MigrationRefusal::WrongState(state)),
    }
}

/// Returns `true` if and only if the service is still Ready with the identity `held` names. A `Weak` keeps its
/// allocation, so no later identity can reuse the address.
fn holds(inner: &Inner, held: &Weak<VaultIdentity>) -> bool {
    ready_identity(inner).is_ok_and(|current| Weak::ptr_eq(&current, held))
}

/// Returns the attempt limit's answer now, with a refusal as a migration refusal.
fn allow_attempt(attempts: &AttemptLimiter) -> Result<(), MigrationRefusal> {
    attempts.check(Instant::now()).map_err(MigrationRefusal::AttemptsCoolingDown)
}

/// Records a method's outcome in the attempt limit. Only an owner refusal shows a wrong guess, so only it counts.
fn record_outcome(attempts: &mut AttemptLimiter, outcome: Result<(), &MethodRefusal>) {
    match outcome {
        Ok(()) => attempts.record_success(),
        Err(MethodRefusal::Owner(_)) => attempts.record_failure(Instant::now()),
        Err(MethodRefusal::Unavailable | MethodRefusal::TpmLockedOut { .. } | MethodRefusal::TpmUnavailable { .. }) => {}
    }
}

/// Maps a TPM approver's presence refusal to the method's: a wrong PIN is the owner's, a lockout and a helper status
/// keep their meaning, and a check that could not run is logged and unavailable.
fn method_refusal(refusal: PresenceRefusal) -> MethodRefusal {
    match refusal {
        PresenceRefusal::Denied(DenialKind::WrongPin) => MethodRefusal::Owner(OwnerRefusal::WrongPin),
        PresenceRefusal::TpmLockedOut { wait_seconds } => MethodRefusal::TpmLockedOut { wait_seconds },
        PresenceRefusal::TpmUnavailable { status, message } => {
            tracing::warn!(tpm_status = status.label(), %message, "the TPM approval PIN could not be checked");
            MethodRefusal::TpmUnavailable { status: status.label() }
        }
        other => {
            tracing::warn!(reason = %other, "the TPM approval PIN could not be checked");
            MethodRefusal::Unavailable
        }
    }
}

impl<F: StoreFs + Send + Sync + 'static> MigrationSession<'_, F> {
    /// Returns the service whose lock the session holds.
    pub(crate) fn service(&self) -> &ServiceContext<F> {
        self.service
    }

    /// Returns the service-wide lock, for a blocking task that writes under it: the lock stays held until the task
    /// drops this, even if the exchange is dropped first.
    pub(crate) fn hold(&self) -> Option<Arc<OwnedMutexGuard<()>>> {
        self.service_wide.clone()
    }

    /// Completes once a `lock` is waiting for the service-wide lock this session holds. A prompt ends the exchange
    /// when it completes, so the `lock` does not wait for the owner to answer.
    pub async fn lock_requested(&self) {
        self.service.lock_requested().await;
    }

    /// Runs step 9's check that the service is still in the state and at the check generation recorded at step 2, so
    /// the summary the owner confirmed is still true. The refusal names the state the service is in now.
    pub async fn ensure_unchanged(&self) -> Result<(), MigrationRefusal> {
        let inner = self.service.inner.lock().await;
        ready_identity(&inner)?;
        match inner.state == self.state && inner.checks == self.checks {
            true => Ok(()),
            false => Err(MigrationRefusal::WrongState(inner.state)),
        }
    }

    /// Runs step 9: checks the service is still as it was at step 2, then consumes the authorization for `operation`
    /// on the open vault, which checks its binding and its expiry. The result is the witness the operation takes to
    /// start. A binding or expiry refusal is recorded as the one consume-time `migration.authorization-refused`; a
    /// `wrong-state` adds no migration record.
    pub async fn consume(
        &self,
        authorization: MigrationAuthorization,
        operation: &MigrationOperation,
    ) -> Result<AuthorizedMigration, MigrationRefusal> {
        self.ensure_unchanged().await?;
        let vault_id = open_vault_id(&*self.service.inner.lock().await)?;
        let proved_by = authorization.proved_by();
        authorization
            .authorize(vault_id, operation, Instant::now())
            .inspect_err(|refusal| record_refused_on_consume(operation, proved_by, *refusal))
    }
}

/// Records the refusal of an authorization at step 9 when the refusal names the authorization (expiry or binding), and
/// records nothing for a refusal of the service's state.
fn record_refused_on_consume(operation: &MigrationOperation, method: MethodName, refusal: MigrationRefusal) {
    if matches!(refusal, MigrationRefusal::Expired | MigrationRefusal::BindingMismatch) {
        AuthorizationRefused {
            operation,
            method,
            refusal: Refusal::Refused(refusal),
        }
        .emit();
    }
}

impl<F> Drop for MigrationSession<'_, F> {
    /// Retires any challenge this exchange left pending. When the context's mutex is contended the retire runs in a
    /// task that owns the service-wide guard, so a later session cannot issue a challenge that the late retire then
    /// removes.
    fn drop(&mut self) {
        let Some(service_wide) = self.service_wide.take() else { return };
        let inner = Arc::clone(&self.service.inner);
        if let Ok(mut held) = inner.try_lock() {
            held.migration.retire();
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                inner.lock().await.migration.retire();
                drop(service_wide);
            });
        }
    }
}
