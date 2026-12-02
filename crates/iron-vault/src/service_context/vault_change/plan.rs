// SPDX-License-Identifier: MPL-2.0
//! Runs the service's part of `replace` and `rm`
//! ([credential commands: Order of steps](../../../../../design/credential-commands.md#order-of-steps)).
//!
//! ```text
//!   plan_vault_change      steps 2-4   service-wide lock, manifest lookup, vault change check     ─┐
//!   (exchange)             steps 5-7   summary, owner presence (prove_presence), secret prompts   │ VaultChangePlan
//!   change_credential      step 8      still Ready at the check generation; replace or remove     │ holds the lock
//!                          step 9      config check from Ready through ServiceEvent::VaultChanged ─┘
//! ```
//!
//! [`ServiceContext::plan_vault_change`] takes the service-wide lock and runs steps 2 to 4: the lock, the manifest
//! lookup, the client reference check and the vault change check. The [`VaultChangePlan`] it returns holds that lock
//! until the change is written or abandoned, prompts included, so the check stays true until the write and owner
//! presence authorizes exactly the change the check passed. Like an approval's review, the plan keeps no vault identity
//! and no serving snapshot, so a `lock` while the owner is at a prompt leaves no copy of either behind.
//!
//! A `lock` cancels a plan still at a prompt: [`VaultChangePlan::lock_requested`] completes once a `lock` waits for the
//! service-wide lock, and the prompt ends the change. Every config check waits for that lock too. As a backstop, the
//! plan records the check generation, and the write refuses unless the service is still Ready at it.
//!
//! [`VaultChangePlan::change_credential`] runs steps 8 and 9: the write through a fresh
//! [`Vault`](iron_vault_store::Vault) opened from the kept identity, then the config check from Ready through
//! [`ServiceEvent::VaultChanged`]. A task of its own owns the context mutex guard and the service-wide guard and runs
//! both, as an approval's commit does, so a dropped caller never leaves the service in Checking and nothing else
//! changes the vault until the check has settled. The write and the check share the one task, and the check does not
//! go through `check_and_settle_detached`: a caller dropped between them would leave a committed write unchecked, its
//! removed or replaced secret still served.

use std::sync::Arc;

use iron_vault_kinds::CredentialMaterial;
use iron_vault_policy::CredentialName;
use iron_vault_store::{PermittedOrigins, PinnedApprover, RecordId, StoreFs, VaultIdentity};
use tokio::sync::OwnedMutexGuard;

use super::super::{
    ApproverSecret, Inner, OpenVault, OwnerPresence, PresenceRefusal, ServiceContext, ServiceLocks, SettleGuard, Settler, log_task_crash,
};
use super::grant::{AbandonedGrant, RefusedChange, held_grant};
use super::{VaultChangeRefusal, audit_write_report, change_failed, log_committed};
use crate::audit::corruption::open_vault;
use crate::audit::vault::emit_commit_uncertain;
use crate::deployment::AccountsUnreadable;
use crate::service_state::{AdminOperation, ServiceEvent, ServiceState};
use crate::serving_snapshot::{Admission, ServingSnapshot};
use crate::standing::{CredentialStanding, RecordSummary, Standing};
use crate::token_slots::TokenSlots;
use crate::vault_change_check::{AffectedRoute, PlannedChange, vault_change_check};
use crate::vault_change_summary::VaultChangeSummary;

/// A `replace` or `rm` past steps 2 to 4: the service-wide lock is held and the vault change check passed. See the
/// module documentation.
pub struct VaultChangePlan<'a, F> {
    service: &'a ServiceContext<F>,
    /// Owned, so [`VaultChangePlan::change_credential`] can hand it to the task that writes and checks.
    service_wide: OwnedMutexGuard<()>,
    /// The check generation at step 2, which the write checks again.
    checks: u64,
    /// The pinned approvers in approver order, from the approval state the service holds.
    approvers: Vec<PinnedApprover>,
    /// The change the check passed, the record it acts on and the routes that use it, as the owner is shown them.
    summary: VaultChangeSummary,
}

/// The record a `replace` or `rm` acts on, as the
/// [vault change summary](../../../../../design/credential-commands.md#vault-change-summary) describes it. Read under
/// the service-wide lock, so it stays true until the write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentRecord {
    /// The record's ID, which the write supersedes or removes.
    pub record_id: RecordId,
    /// Whether the record loaded, as healthy or damaged.
    pub standing: Standing,
    /// The record's kind and permitted origins; `None` for a damaged record, whose origins cannot be trusted.
    pub summary: Option<RecordSummary>,
}

/// What a committed `replace` or `rm` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialChanged {
    /// The record was removed.
    Removed,
    /// The record was replaced by one with this new record ID.
    Replaced(RecordId),
}

/// The write a plan makes, with the material the owner typed after presence.
enum Write {
    Remove(CredentialName),
    Replace {
        name: CredentialName,
        material: CredentialMaterial,
        origins: PermittedOrigins,
    },
}

impl Write {
    fn name(&self) -> &CredentialName {
        match self {
            Self::Remove(name) | Self::Replace { name, .. } => name,
        }
    }
}

/// What the write left on disk, from the blocking task.
enum Written {
    /// Committed, with the grant of the account record an `rm` removed.
    Committed(CredentialChanged, Option<AbandonedGrant>),
    /// It may have committed; the cause says why it is not known to be durable.
    Uncertain(String),
    /// Nothing changed.
    Refused(VaultChangeRefusal),
}

impl<F: StoreFs + Send + Sync + 'static> ServiceContext<F> {
    /// Takes the service-wide lock, refusing at once with [`VaultChangeRefusal::Busy`] while another holds it, and
    /// runs the checks a `replace` or `rm` makes before any prompt: the service is Ready, the manifest lists the name
    /// (healthy or damaged), no OAuth account record names the record as its client record, and the vault change check
    /// passes on the served config.
    pub async fn plan_vault_change(&self, change: PlannedChange) -> Result<VaultChangePlan<'_, F>, VaultChangeRefusal> {
        let service_wide = Arc::clone(&self.service_wide)
            .try_lock_owned()
            .map_err(|_| VaultChangeRefusal::Busy)?;
        let (summary, checks, pinned) = self.checked_change(change).await?;
        let approvers = self.askable_approvers(pinned).await;
        Ok(VaultChangePlan {
            service: self,
            service_wide,
            checks,
            approvers: approvers.map_err(|interrupted| VaultChangeRefusal::Failed(interrupted.to_string()))?,
            summary,
        })
    }

    /// Runs the checks of [`plan_vault_change`](Self::plan_vault_change) under the context mutex, which it has released
    /// when it returns, so `status` does not wait while the approvers' key blobs are read. Returns the summary, the
    /// check generation and the pinned approvers. The service-wide lock keeps them true until the write, except across
    /// a `stop`, which the write's own check refuses.
    async fn checked_change(&self, change: PlannedChange) -> Result<(VaultChangeSummary, u64, Vec<PinnedApprover>), VaultChangeRefusal> {
        let inner = self.inner.lock().await;
        let ready = inner.state.admin_allows(AdminOperation::VaultChange);
        let (Some(open), Admission::Serve(snapshot), true) = (inner.open.as_ref(), self.holder.load(), ready) else {
            return Err(VaultChangeRefusal::WrongState(inner.state));
        };
        let Some((current, before)) = current_record(open, change.name()) else {
            return Err(VaultChangeRefusal::UnknownCredential(change.name().clone()));
        };
        if let Some(account) = referencing_account(&snapshot, current.record_id) {
            let client = change.name().clone();
            return Err(VaultChangeRefusal::ClientInUse { client, account });
        }
        let accounts = self.setup.accounts.directory().map_err(accounts_unreadable)?;
        let config = snapshot.policy().config();
        vault_change_check(config, &*snapshot, &accounts, &change).map_err(|routes| in_use(&change, routes))?;
        let summary = VaultChangeSummary::new(change, current, before, snapshot.policy());
        Ok((summary, inner.checks, open.approval.approvers().to_vec()))
    }
}

/// Returns the first OAuth account record, in name order, whose client record is `client`. It sees every account record
/// the serving snapshot's vault loaded, one that needs login included: only `login` writes one, and it runs a config
/// check that serves a new snapshot or leaves the service out of Ready, where no plan is made. A damaged account record
/// did not load, so it names no client here
/// ([oauth.md § Client enrollment](../../../../../design/oauth.md#client-enrollment)).
fn referencing_account(snapshot: &ServingSnapshot, client: RecordId) -> Option<CredentialName> {
    snapshot.record_ids().into_keys().find(|name| {
        snapshot
            .loaded_record(name)
            .is_some_and(|record| matches!(record.material(), CredentialMaterial::OAuthAccount(account) if account.client() == client))
    })
}

/// Returns the refusal for a host account list the vault change check could not read. Nothing is written: the config
/// check after the write would read the same file and leave the service Unavailable.
fn accounts_unreadable(error: AccountsUnreadable) -> VaultChangeRefusal {
    VaultChangeRefusal::Failed(format!("the host's account list cannot be read: {}", error.kind))
}

/// Returns the refusal for a failed vault change check. A removal fails only because routes use the name, so it names
/// them; a replacement names the rule each route would break with the new record.
fn in_use(change: &PlannedChange, routes: Vec<AffectedRoute>) -> VaultChangeRefusal {
    let name = change.name().clone();
    match change {
        PlannedChange::Remove(_) => {
            let mut routes: Vec<_> = routes.into_iter().map(|affected| affected.route).collect();
            routes.dedup();
            VaultChangeRefusal::UsedByRoutes { name, routes }
        }
        PlannedChange::Replace { .. } => VaultChangeRefusal::InUse { name, routes },
    }
}

impl<'a, F: StoreFs + Send + Sync + 'static> VaultChangePlan<'a, F> {
    /// Ends the plan for a write that is not a `replace` or `rm`'s, a login's: the service, the service-wide guard, the
    /// check generation of step 2, and the summary.
    pub(super) fn into_parts(self) -> (&'a ServiceContext<F>, OwnedMutexGuard<()>, u64, VaultChangeSummary) {
        (self.service, self.service_wide, self.checks, self.summary)
    }

    /// Returns the vault change summary the owner reads before owner presence, true until the write.
    pub fn summary(&self) -> &VaultChangeSummary {
        &self.summary
    }

    /// Completes once a `lock` is waiting for the service-wide lock this plan holds. A prompt ends the change when it
    /// completes, so the `lock` does not wait for the owner to answer
    /// ([credential commands: Order of steps](../../../../../design/credential-commands.md#order-of-steps)).
    pub async fn lock_requested(&self) {
        self.service.lock_requested().await;
    }

    /// Returns the pinned approvers in approver order: owner presence asks the first and lets the owner switch to the
    /// rest.
    pub fn approvers(&self) -> &[PinnedApprover] {
        &self.approvers
    }

    /// Proves [owner presence](../../../../../design/credential-commands.md#owner-presence): opens `approver`'s own
    /// key with `secret` and drops the signer at once. Nothing is reserved, signed or written.
    pub async fn prove_presence(
        &self,
        secret: impl Into<ApproverSecret>,
        approver: &PinnedApprover,
    ) -> Result<OwnerPresence, PresenceRefusal> {
        self.service.prove_presence(secret.into(), approver).await
    }

    /// Writes the planned change, then runs the config check from Ready through [`ServiceEvent::VaultChanged`] and
    /// releases the service-wide lock once it has settled. `material` is the new secret for a `replace` and `None` for
    /// an `rm`; material missing, extra or of another kind than planned is refused before anything is written.
    ///
    /// Refuses with [`VaultChangeRefusal::WrongState`] before writing unless the service is still Ready at the check
    /// generation of the plan. This is the backstop for a state or generation change made without the service-wide
    /// lock, which today is only a `stop`: a `lock` cancels the change at its prompt, and every config check waits.
    ///
    /// A write that failed cleanly runs no check. A committed one answers success only when the check settles in
    /// Ready, on a new serving snapshot; requests admitted earlier finish on the old one, whose vault, and the secret
    /// replaced or removed with it, drops when the last of them ends
    /// ([specification §14](../../../../../design/iron-vault-specification.md#14-recipients-startup-and-memory)).
    ///
    /// Cancel-safe as an approval's commit is: a task of its own owns both guards and runs the write and the check to
    /// their end, and one that ends without a result fails closed through its `SettleGuard`.
    pub async fn change_credential(
        self,
        material: Option<CredentialMaterial>,
        // Taken by value, so one proof authorizes one change.
        _proof: OwnerPresence,
    ) -> Result<CredentialChanged, VaultChangeRefusal> {
        // A `replace` abandons no grant, so its refusal carries none.
        self.commit(material)
            .await
            .map(|(changed, _)| changed)
            .map_err(|refused| refused.refusal)
    }

    /// Writes the planned removal as [`change_credential`](Self::change_credential) does, and hands back the grant of
    /// the OAuth account record it removed, for the caller to revoke once the change has settled in Ready
    /// ([oauth.md § Removal](../../../../../design/oauth.md#removal)). Any other kind of record has none. A removal that
    /// committed but did not settle in Ready hands the grant back beside [`VaultChangeRefusal::NotActive`].
    pub async fn remove_credential(
        self,
        // Taken by value, so one proof authorizes one change.
        _proof: OwnerPresence,
    ) -> Result<Option<AbandonedGrant>, RefusedChange> {
        self.commit(None).await.map(|(_, grant)| grant)
    }

    async fn commit(self, material: Option<CredentialMaterial>) -> Result<(CredentialChanged, Option<AbandonedGrant>), RefusedChange> {
        let Self {
            service,
            service_wide,
            checks,
            summary,
            ..
        } = self;
        let write = write_of(summary.change().clone(), material)?;
        let inner = Arc::clone(&service.inner).lock_owned().await;
        let Some(identity) = inner
            .identity
            .clone()
            .filter(|_| inner.state == ServiceState::Ready && inner.checks == checks)
        else {
            return Err(VaultChangeRefusal::WrongState(inner.state).into());
        };
        let (settler, mut guard) = (service.settler(), SettleGuard::new(inner, Arc::clone(&service.holder)));
        let running = tokio::spawn(async move {
            // Held until the task ends, so no approval or other vault write starts while this one settles.
            let _service_wide = service_wide;
            settler.run_vault_change(&mut guard.inner, identity, write, &summary).await
        });
        match running.await {
            Ok(changed) => changed,
            Err(crashed) => {
                log_task_crash("the vault change's task", &crashed);
                Err(VaultChangeRefusal::ChangeUncertain {
                    cause: "the vault change did not finish".to_owned(),
                    state: service.inner.lock().await.state,
                }
                .into())
            }
        }
    }
}

/// Returns the record `open` holds under `name`, healthy or damaged, with its full standing.
fn current_record<'a>(open: &'a OpenVault, name: &CredentialName) -> Option<(CurrentRecord, &'a CredentialStanding)> {
    let standing = open.credentials.iter().find(|standing| &standing.name == name)?;
    let current = CurrentRecord {
        record_id: *open.record_ids.get(name)?,
        standing: standing.standing,
        summary: standing.summary.clone(),
    };
    Some((current, standing))
}

impl<F: StoreFs + Send + Sync + 'static> Settler<F> {
    /// Runs steps 8 and 9 under `inner`, which the caller's task owns: the write, then the config check unless the
    /// write failed cleanly.
    async fn run_vault_change(
        &self,
        inner: &mut Inner,
        identity: Arc<VaultIdentity>,
        write: Write,
        summary: &VaultChangeSummary,
    ) -> Result<(CredentialChanged, Option<AbandonedGrant>), RefusedChange> {
        let committed = match self.write_on_blocking_pool(Arc::clone(&identity), write).await {
            Written::Refused(refusal) => return Err(refusal.into()),
            Written::Committed(changed, grant) => {
                // Logged at the commit: a config check that then fails answers `committed-not-active`, which carries no
                // record ID, although the change is durable.
                log_committed(summary, &changed);
                Ok((changed, grant))
            }
            Written::Uncertain(cause) => Err(cause),
        };
        let state = self
            .check_and_settle(inner, ServiceEvent::VaultChanged, identity)
            .await
            .unwrap_or_else(|illegal| illegal.state);
        match (committed, state) {
            (Ok(changed), ServiceState::Ready) => Ok(changed),
            (Ok((_, abandoned)), state) => Err(RefusedChange {
                refusal: VaultChangeRefusal::NotActive(state),
                abandoned: abandoned.map(Box::new),
            }),
            (Err(cause), state) => Err(VaultChangeRefusal::ChangeUncertain { cause, state }.into()),
        }
    }

    /// Opens a fresh vault, writes and drops the vault, on the blocking pool, since it reads, decrypts and fsyncs vault
    /// files. A task that ends without a result may have committed.
    async fn write_on_blocking_pool(&self, identity: Arc<VaultIdentity>, write: Write) -> Written {
        let (locks, setup, slots) = (Arc::clone(&self.locks), Arc::clone(&self.setup), self.holder.token_slots());
        tokio::task::spawn_blocking(move || write_record(&locks, &setup.fs, identity, write, slots.as_deref()))
            .await
            .unwrap_or_else(|_| Written::Uncertain("the vault write did not finish".to_owned()))
    }
}

/// Builds the write for `change` with `material`, which must be present for a replace, of the planned kind, and
/// absent for a remove.
fn write_of(change: PlannedChange, material: Option<CredentialMaterial>) -> Result<Write, VaultChangeRefusal> {
    match (change, material) {
        (PlannedChange::Remove(name), None) => Ok(Write::Remove(name)),
        (PlannedChange::Replace { name, kind, origins }, Some(material)) if material.kind() == kind => {
            Ok(Write::Replace { name, material, origins })
        }
        _ => Err(VaultChangeRefusal::Invalid(
            "the material does not match the planned change".to_owned(),
        )),
    }
}

/// Replaces or removes the record through a vault opened for this write alone. A removed account record's grant takes
/// the newest refresh token, from its slot in `slots` if it has one there.
fn write_record(
    locks: &ServiceLocks,
    fs: &impl StoreFs,
    identity: Arc<VaultIdentity>,
    write: Write,
    slots: Option<&TokenSlots>,
) -> Written {
    let mut vault = match open_vault(&locks.state, fs, identity) {
        Ok((vault, _)) => vault,
        Err(error) => return Written::Refused(VaultChangeRefusal::Failed(error.to_string())),
    };
    let credential = write.name().clone();
    // Copied before the removal, from the vault the removal goes through, so it is the record removed.
    let grant = match &write {
        Write::Remove(name) => held_grant(&vault, name, slots),
        Write::Replace { .. } => None,
    };
    let written = match write {
        Write::Remove(name) => vault
            .remove(&locks.state, fs, &name)
            .map(|report| (CredentialChanged::Removed, report)),
        Write::Replace { name, material, origins } => vault
            .replace(&locks.state, fs, name, material, origins)
            .map(|(id, report)| (CredentialChanged::Replaced(id), report)),
    };
    drop(vault);
    match written.inspect_err(emit_commit_uncertain) {
        Ok((changed, report)) => {
            audit_write_report(&report, &credential);
            Written::Committed(changed, grant)
        }
        Err(error) => change_failed(error).map_or_else(Written::Uncertain, Written::Refused),
    }
}
