// SPDX-License-Identifier: MPL-2.0
//! What a `login` needs of the vault ([oauth.md § Login](../../../../../design/oauth.md#login)): the client record and
//! any account record already under the name, read from the vault itself, and the write of the account record it made,
//! followed by the config check (steps 6 and 8).
//!
//! The client record, and what the name holds, are read from a vault opened for the login, not from the serving
//! snapshot or the last check's list, which hold only the records that check saw: a record added since then is in the
//! vault alone.
//!
//! A new name is added under the service-wide lock taken at the write. A login over an account record goes through a
//! [`VaultChangePlan`], as `replace` does, so the lock is held from the vault change check through owner presence to the
//! write. Either way a task of its own owns the service-wide lock and the context mutex and runs the write and the check,
//! so a dropped caller never leaves a committed record unchecked or the service in Checking. The write goes through a
//! fresh vault opened under that lock, and the checks before it read that same vault, so no other login can take the
//! account, and nothing can change the record replaced or remove the client record, between the checks and the commit.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use iron_vault_kinds::{CredentialMaterial, OAuthAccount, OAuthClient, Scope, VerifiedAccount};
use iron_vault_policy::{CredentialKind, CredentialName, Host, Port};
use iron_vault_store::{CredentialRecord, PermittedOrigins, RecordId, StoreFs, Vault, VaultIdentity};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use tokio::sync::OwnedMutexGuard;

use super::super::{Inner, OwnerPresence, ServiceContext, ServiceLocks, SettleGuard, Settler, log_task_crash};
use super::grant::{AbandonedGrant, RefusedChange, held_grant};
use super::{NewRecord, VaultChangePlan, VaultChangeRefusal, Written, add_record, audit_write_report, change_failed};
use crate::admin::protocol::LoginOutcome;
use crate::audit::AuditEvent;
use crate::audit::corruption::open_vault;
use crate::audit::credential::LoginAdded;
use crate::audit::vault::emit_commit_uncertain;
use crate::service_state::{AdminOperation, ServiceEvent, ServiceState};
use crate::serving_snapshot::Admission;
use crate::token_slots::TokenSlots;
use crate::vault_change_check::PlannedChange;

/// The account record a login writes, and the client record it signed in through, by name, for the audit event.
pub struct NewAccount {
    /// The account record's name.
    pub name: CredentialName,
    /// The client record's name.
    pub client: CredentialName,
    /// The account record's material.
    pub account: OAuthAccount,
    /// The resource origins the access token may be sent to.
    pub origins: PermittedOrigins,
}

/// An OAuth client record as one login reads it: its record ID, its permitted origins and a copy of its material, which
/// the login drops once it has sent the provider requests that need it; and the account record the login would replace.
pub struct LoginClient {
    /// The client record's ID, which the account record names.
    pub record_id: RecordId,
    /// The client record's permitted origins: its provider definition's endpoints.
    pub origins: PermittedOrigins,
    /// The client ID, the client secret and the sealed provider definition.
    pub client: OAuthClient,
    /// The account record under the login's name, or `None` when the name is free.
    pub over: Option<HeldAccount>,
}

/// The part of an OAuth account record that a login over it compares with what it signed in: nothing secret.
#[derive(Debug, Clone)]
pub struct HeldAccount {
    /// The record's ID, which the login supersedes.
    pub record_id: RecordId,
    /// The verified account the record holds.
    pub account: VerifiedAccount,
    /// The record ID of the client record it was signed in through.
    pub client: RecordId,
    /// That client record's name, or `None` when the vault holds no record with its ID.
    pub client_name: Option<CredentialName>,
    /// The scopes the record holds.
    pub scopes: BTreeSet<Scope>,
    /// The record's permitted origins.
    pub origins: PermittedOrigins,
}

impl HeldAccount {
    /// Reads the account record `name` from `vault`; `None` when it is damaged, absent or of another kind.
    fn read(vault: &Vault, name: &CredentialName) -> Option<Self> {
        let record = vault.record(name)?;
        let CredentialMaterial::OAuthAccount(held) = record.material() else {
            return None;
        };
        Some(Self {
            record_id: record.id(),
            account: held.account().clone(),
            client: held.client(),
            client_name: vault.manifest().entries().get(&held.client()).map(|entry| entry.name().clone()),
            scopes: held.scopes().clone(),
            origins: record.origins().clone(),
        })
    }

    /// What writing `new`, with `origins`, over this record changes ([oauth.md § Login](../../../../../design/oauth.md#login)
    /// step 6). Another verified account (by issuer and subject) or another client record is `AccountChanged`; the same
    /// with a scope or an origin added is `Widened`; anything else, removals included, is `SameAccount`.
    pub fn outcome(&self, new: &OAuthAccount, origins: &PermittedOrigins) -> LoginOutcome {
        let same = self.client == new.client()
            && self.account.issuer() == new.account().issuer()
            && self.account.subject() == new.account().subject();
        let widened = self.added_scopes(new.scopes()).next().is_some() || self.added_origins(origins).next().is_some();
        match (same, widened) {
            (false, _) => LoginOutcome::AccountChanged,
            (true, true) => LoginOutcome::Widened,
            (true, false) => LoginOutcome::SameAccount,
        }
    }

    /// The scopes of `scopes` this record does not hold, in order.
    pub fn added_scopes<'a>(&'a self, scopes: &'a BTreeSet<Scope>) -> impl Iterator<Item = &'a Scope> {
        scopes.difference(&self.scopes)
    }

    /// The origins of `origins` this record does not permit, in order.
    pub fn added_origins<'a>(&'a self, origins: &'a PermittedOrigins) -> impl Iterator<Item = &'a (Host, Port)> {
        origins.as_set().difference(self.origins.as_set())
    }
}

/// Shows the record ID only, so the client secret cannot reach a log through `{:?}`.
impl fmt::Debug for LoginClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginClient")
            .field("record_id", &self.record_id)
            .field("over", &self.over)
            .finish_non_exhaustive()
    }
}

/// Why a login could not read its client record.
#[derive(Debug, Error)]
pub enum LoginClientRefusal {
    /// The service is not Ready.
    #[error("the service is not Ready")]
    WrongState(ServiceState),
    /// The name holds a record that is damaged or is not an OAuth account record, which a login never replaces.
    #[error("credential {0} holds a record that is damaged or is not an OAuth account record; `login` replaces only an account record")]
    NotAccount(CredentialName),
    /// The vault lists no record under the name, or the record did not load.
    #[error("client record {0} does not exist or is damaged")]
    Missing(CredentialName),
    /// The record is not an OAuth client record.
    #[error("credential {0} is not an OAuth client record")]
    NotClient(CredentialName),
    /// The vault could not be opened or read.
    #[error("the client record could not be read: {0}")]
    Failed(String),
}

impl<F: StoreFs + Send + Sync + 'static> ServiceContext<F> {
    /// Reads the OAuth client record `client` from a vault opened for this read alone, while Ready, with what `name`, the
    /// account record's, holds there: nothing, or a healthy account record.
    ///
    /// The read holds the context mutex but not the service-wide lock, so it can meet a refresh or an approver change.
    /// It may then fail with [`LoginClientRefusal::NotAccount`] or [`LoginClientRefusal::Failed`] although the vault is
    /// sound, and need another try.
    pub async fn login_client(&self, client: &CredentialName, name: &CredentialName) -> Result<LoginClient, LoginClientRefusal> {
        let names = (client.clone(), name.clone());
        self.read_vault(move |vault| read_client(vault, &names)).await
    }

    /// Reads the OAuth client record with the ID `client` as [`login_client`](Self::login_client) does, for the
    /// revocation of an abandoned grant, which names its client record by ID; the result's `over` is `None`.
    pub async fn grant_client(&self, client: RecordId) -> Result<LoginClient, LoginClientRefusal> {
        self.read_vault(move |vault| {
            let name = vault.manifest().entries().get(&client).map(|entry| entry.name().clone());
            let name = name.ok_or_else(|| LoginClientRefusal::Failed(format!("the vault lists no record {client}")))?;
            client_copy(vault, &name, None)
        })
        .await
    }

    /// Runs `read` on a vault opened for it alone, on the blocking pool, while Ready.
    ///
    /// The context mutex is held across the read. It keeps out the writes that hold it too: those of `add`, `replace`,
    /// `rm` and `login`, and steps 2 to 6 of an approval. A refresh or an approver change holds only the service-wide
    /// lock while it writes, so it can replace or remove a file during the read. The read may then report a sound vault
    /// or record as damaged, and need another try. A recipient change also holds only that lock, but writes no file the
    /// open reads.
    async fn read_vault<T: Send + 'static>(
        &self,
        read: impl FnOnce(&Vault) -> Result<T, LoginClientRefusal> + Send + 'static,
    ) -> Result<T, LoginClientRefusal> {
        let inner = self.inner.lock().await;
        let Some(identity) = inner
            .identity
            .clone()
            .filter(|_| inner.state.admin_allows(AdminOperation::VaultChange))
        else {
            return Err(LoginClientRefusal::WrongState(inner.state));
        };
        let (locks, setup) = (Arc::clone(&self.locks), Arc::clone(&self.setup));
        let read = tokio::task::spawn_blocking(move || {
            let (vault, _) =
                open_vault(&locks.state, &setup.fs, identity).map_err(|error| LoginClientRefusal::Failed(error.to_string()))?;
            read(&vault)
        })
        .await;
        drop(inner);
        read.unwrap_or_else(|_| Err(LoginClientRefusal::Failed("the read did not finish".to_owned())))
    }

    /// Adds the account record of a first login, refusing a name the manifest lists and a verified account and client
    /// that another account record holds, then runs the config check from Ready through [`ServiceEvent::VaultChanged`].
    ///
    /// Refuses at once with [`VaultChangeRefusal::Busy`] while another holds the service-wide lock. A write that failed
    /// cleanly runs no check; a committed one answers success only when the check settles in Ready.
    pub async fn add_account(&self, new: NewAccount) -> Result<RecordId, VaultChangeRefusal> {
        let service_wide = Arc::clone(&self.service_wide)
            .try_lock_owned()
            .map_err(|_| VaultChangeRefusal::Busy)?;
        let written = self.write_account(service_wide, None, new, None).await;
        // An added record replaces none, so it abandons no grant and its refusal carries none.
        written.map(|(record_id, _, _)| record_id).map_err(|refused| refused.refusal)
    }

    /// Whether an account record in the serving snapshot holds `account` (by issuer and subject) with the client record
    /// `client`; `None` when the service is not serving, so it cannot tell. A grant is revoked only on `Some(false)`, as
    /// a provider may end the whole grant with one token ([oauth.md § Login](../../../../../design/oauth.md#login) step 7).
    pub fn holds_account(&self, client: RecordId, account: &VerifiedAccount) -> Option<bool> {
        let Admission::Serve(snapshot) = self.holder().load() else {
            return None;
        };
        let names = snapshot.record_ids();
        let mut records = names.keys().filter_map(|name| snapshot.loaded_record(name));
        Some(records.any(|record| holds(record, client, account)))
    }

    /// Returns the account record, other than `name`, that holds `account`'s verified account with its client in the
    /// serving snapshot, if any. A login over a record looks before owner presence, so the owner is not asked for a
    /// change the write would refuse; the write checks again on the vault it goes through.
    pub fn served_account_holder(&self, name: &CredentialName, account: &OAuthAccount) -> Option<CredentialName> {
        let Admission::Serve(snapshot) = self.holder().load() else {
            return None;
        };
        let names = snapshot.record_ids();
        let records = names.keys().filter_map(|other| snapshot.loaded_record(other));
        holder_of(records, name, account.client(), account.account())
    }

    /// Whether the credentials the service keeps of the open vault, which `list` shows, no longer hold the client record
    /// `client` under the record ID `record_id`, loaded; `false` when the vault is not open, so it cannot tell.
    ///
    /// A login over a record looks once its plan holds the service-wide lock, before the owner is shown the summary, so
    /// no summary or presence prompt is shown for a write that would be refused; the write checks again on the vault it
    /// goes through. These credentials, not the serving snapshot, are read because `add` lists the record it writes
    /// without serving a new snapshot, and an `rm` holds the lock until its config check has listed the vault without
    /// the record it removed.
    pub async fn client_changed(&self, client: &CredentialName, record_id: RecordId) -> bool {
        let inner = self.inner.lock().await;
        let Some(open) = inner.open.as_ref() else {
            return false;
        };
        let listed = open.record_ids.get(client) == Some(&record_id);
        let loaded = open.credentials.iter().any(|held| &held.name == client && held.standing.loaded());
        !(listed && loaded)
    }

    /// Writes `new`, adding it or replacing the record `over` names, under `service_wide`, once the service is Ready and,
    /// when `checks` is given, still at that check generation; then runs the config check.
    async fn write_account(
        &self,
        service_wide: OwnedMutexGuard<()>,
        checks: Option<u64>,
        new: NewAccount,
        over: Option<Over>,
    ) -> Result<AccountChanged, RefusedChange> {
        let inner = Arc::clone(&self.inner).lock_owned().await;
        let current = |inner: &Inner| inner.state.admin_allows(AdminOperation::VaultChange) && checks.is_none_or(|at| inner.checks == at);
        let Some(identity) = inner.identity.clone().filter(|_| current(&inner)) else {
            return Err(VaultChangeRefusal::WrongState(inner.state).into());
        };
        let (settler, mut guard) = (self.settler(), SettleGuard::new(inner, Arc::clone(&self.holder)));
        let running = tokio::spawn(async move {
            // Held until the task ends, so no approval or other vault write starts while this one settles.
            let _service_wide = service_wide;
            settler.run_account_write(&mut guard.inner, identity, new, over).await
        });
        match running.await {
            Ok(added) => added,
            Err(crashed) => {
                log_task_crash("the login's write task", &crashed);
                Err(VaultChangeRefusal::ChangeUncertain {
                    cause: "the login's write did not finish".to_owned(),
                    state: self.inner.lock().await.state,
                }
                .into())
            }
        }
    }
}

impl<F: StoreFs + Send + Sync + 'static> VaultChangePlan<'_, F> {
    /// Writes a login's account record over the record this plan is for, the one the login read as `replaces`, then runs
    /// the config check. The plan must be the `replace` of `new`'s name with an account record and `new`'s origins.
    ///
    /// The write checks again, on the vault it goes through, that the record is still `replaces`, and works out the
    /// outcome from it: one that needs owner presence is refused without `proof`
    /// ([oauth.md § Login](../../../../../design/oauth.md#login) step 6). An `account-changed` write hands back the grant
    /// of the record it replaced, for the caller to revoke (step 7); one that committed but did not settle in Ready hands
    /// it back beside [`VaultChangeRefusal::NotActive`].
    pub async fn change_account(
        self,
        new: NewAccount,
        replaces: RecordId,
        // Taken by value, so one proof authorizes one change.
        proof: Option<OwnerPresence>,
    ) -> Result<AccountChanged, RefusedChange> {
        let (service, service_wide, checks, summary) = self.into_parts();
        let planned = PlannedChange::Replace {
            name: new.name.clone(),
            kind: CredentialKind::OAuthRefresh,
            origins: new.origins.clone(),
        };
        if summary.change() != &planned {
            return Err(VaultChangeRefusal::Invalid("the account record does not match the planned change".to_owned()).into());
        }
        let over = Over {
            record_id: replaces,
            presence: proof.is_some(),
        };
        service.write_account(service_wide, Some(checks), new, Some(over)).await
    }
}

/// A login's committed write that settled in Ready: the new record's ID, how it changed the record under the name, and
/// the grant it abandoned, if any.
pub type AccountChanged = (RecordId, LoginOutcome, Option<AbandonedGrant>);

/// The record a login replaces, as the login read it, and whether owner presence was shown for the change.
struct Over {
    record_id: RecordId,
    presence: bool,
}

/// What a login's write left on disk, from the blocking task.
enum AccountWritten {
    /// Committed; `durable` is `false` when the commit is not known to be durable but the reopened vault lists it.
    Committed {
        record_id: RecordId,
        outcome: LoginOutcome,
        durable: bool,
        abandoned: Option<AbandonedGrant>,
    },
    /// The replace may have committed; the cause says why it is not known to be durable.
    Unknown(String),
    /// Nothing changed.
    Refused(VaultChangeRefusal),
}

impl<F: StoreFs + Send + Sync + 'static> Settler<F> {
    /// Writes the record, then runs the config check unless the write failed cleanly.
    async fn run_account_write(
        &self,
        inner: &mut Inner,
        identity: Arc<VaultIdentity>,
        new: NewAccount,
        over: Option<Over>,
    ) -> Result<AccountChanged, RefusedChange> {
        let (name, client) = (new.name.clone(), new.client.clone());
        let display_name = new.account.account().display_name().to_owned();
        let committed = match self.write_account_on_blocking_pool(Arc::clone(&identity), new, over).await {
            AccountWritten::Refused(refusal) => return Err(refusal.into()),
            AccountWritten::Committed {
                record_id,
                outcome,
                durable,
                abandoned,
            } => {
                // Logged at the commit: a config check that then fails answers `committed-not-active`, though the record is
                // durable.
                LoginAdded {
                    credential: &name,
                    client: &client,
                    display_name: &display_name,
                    outcome,
                }
                .emit();
                Ok((record_id, outcome, durable, abandoned))
            }
            AccountWritten::Unknown(cause) => Err(cause),
        };
        let state = self
            .check_and_settle(inner, ServiceEvent::VaultChanged, identity)
            .await
            .unwrap_or_else(|illegal| illegal.state);
        match (committed, state) {
            (Ok((record_id, outcome, true, abandoned)), ServiceState::Ready) => Ok((record_id, outcome, abandoned)),
            (Ok((_, _, false, _)), _) => Err(VaultChangeRefusal::Uncertain { present: Some(true) }.into()),
            (Ok((_, _, true, abandoned)), state) => Err(RefusedChange {
                refusal: VaultChangeRefusal::NotActive(state),
                abandoned: abandoned.map(Box::new),
            }),
            (Err(cause), state) => Err(VaultChangeRefusal::ChangeUncertain { cause, state }.into()),
        }
    }

    /// Writes the record through a vault opened for this write alone, on the blocking pool. A task that ends without a
    /// result may have committed.
    async fn write_account_on_blocking_pool(&self, identity: Arc<VaultIdentity>, new: NewAccount, over: Option<Over>) -> AccountWritten {
        let (locks, setup, slots) = (Arc::clone(&self.locks), Arc::clone(&self.setup), self.holder.token_slots());
        let written = tokio::task::spawn_blocking(move || match over {
            None => add_account_record(&locks, &setup.fs, identity, new),
            Some(over) => replace_account_record(&locks, &setup.fs, identity, new, &over, slots.as_deref()),
        });
        written
            .await
            .unwrap_or_else(|_| AccountWritten::Unknown("the login's write did not finish".to_owned()))
    }
}

/// Adds the record of a first login, once no other account record holds its verified account with its client.
fn add_account_record(locks: &ServiceLocks, fs: &impl StoreFs, identity: Arc<VaultIdentity>, new: NewAccount) -> AccountWritten {
    let (client, verified) = (new.account.client(), new.account.account().clone());
    let record = NewRecord {
        name: new.name.clone(),
        material: CredentialMaterial::OAuthAccount(new.account),
        origins: new.origins,
    };
    let committed = |record_id, durable| AccountWritten::Committed {
        record_id,
        outcome: LoginOutcome::Added,
        durable,
        abandoned: None,
    };
    let checked = |vault: &Vault| {
        client_current(vault, &new.client, client)?;
        account_free(vault, &new.name, client, &verified)
    };
    match add_record(locks, fs, identity, record, checked) {
        Written::Added(record_id) => committed(record_id, true),
        Written::AddedUncertain(record_id) => committed(record_id, false),
        Written::Refused(refusal) => AccountWritten::Refused(refusal),
    }
}

/// Replaces the account record `over` names with the login's, once [`over_checked`] passes on the vault the write goes
/// through. An abandoned grant takes the newest refresh token, from the old record's slot in `slots` if it has one there.
fn replace_account_record(
    locks: &ServiceLocks,
    fs: &impl StoreFs,
    identity: Arc<VaultIdentity>,
    new: NewAccount,
    over: &Over,
    slots: Option<&TokenSlots>,
) -> AccountWritten {
    let mut vault = match open_vault(&locks.state, fs, identity) {
        Ok((vault, _)) => vault,
        Err(error) => return AccountWritten::Refused(VaultChangeRefusal::Failed(error.to_string())),
    };
    let outcome = match over_checked(&vault, &new, over) {
        Ok(outcome) => outcome,
        Err(refusal) => return AccountWritten::Refused(refusal),
    };
    // Only another account or client leaves the old grant held by no record
    // ([oauth.md § Login](../../../../../design/oauth.md#login) step 7).
    let abandoned = (outcome == LoginOutcome::AccountChanged)
        .then(|| held_grant(&vault, &new.name, slots))
        .flatten();
    let NewAccount {
        name, account, origins, ..
    } = new;
    let replaced = vault
        .replace(&locks.state, fs, name.clone(), CredentialMaterial::OAuthAccount(account), origins)
        .inspect_err(emit_commit_uncertain);
    drop(vault);
    match replaced {
        Ok((record_id, report)) => {
            audit_write_report(&report, &name);
            AccountWritten::Committed {
                record_id,
                outcome,
                durable: true,
                abandoned,
            }
        }
        Err(error) => change_failed(error).map_or_else(AccountWritten::Unknown, AccountWritten::Refused),
    }
}

/// Checks the record under `new`'s name is still the account record `over` names, that `new`'s client record is still
/// the one the login read, that owner presence was shown if the change needs it, and that no other account record holds
/// `new`'s verified account with its client. Returns the outcome.
fn over_checked(vault: &Vault, new: &NewAccount, over: &Over) -> Result<LoginOutcome, VaultChangeRefusal> {
    client_current(vault, &new.client, new.account.client())?;
    let held = HeldAccount::read(vault, &new.name)
        .filter(|held| held.record_id == over.record_id)
        .ok_or_else(|| VaultChangeRefusal::Failed(format!("credential {} changed during the login", new.name)))?;
    let outcome = held.outcome(&new.account, &new.origins);
    if outcome.needs_owner_presence() && !over.presence {
        return Err(VaultChangeRefusal::Failed(format!(
            "the login's change to credential {} needs owner presence, which was not shown",
            new.name
        )));
    }
    account_free(vault, &new.name, new.account.client(), new.account.account())?;
    Ok(outcome)
}

/// Refuses unless `vault` holds the client record `client` under the record ID `record_id` the login read, loaded. An
/// `rm` can remove it while the login waits for the provider, since no account record names it until the login writes;
/// an account record written without it could never refresh ([oauth.md § Login](../../../../../design/oauth.md#login)
/// step 6).
fn client_current(vault: &Vault, client: &CredentialName, record_id: RecordId) -> Result<(), VaultChangeRefusal> {
    match vault.record(client).is_some_and(|record| record.id() == record_id) {
        true => Ok(()),
        false => Err(VaultChangeRefusal::ClientChanged(client.clone())),
    }
}

/// Refuses when an account record in `vault` other than `name` holds `verified` (by issuer and subject) with the client
/// record `client`. A damaged record did not load, so it holds nothing here.
fn account_free(vault: &Vault, name: &CredentialName, client: RecordId, verified: &VerifiedAccount) -> Result<(), VaultChangeRefusal> {
    let records = vault.manifest().entries().values().filter_map(|entry| vault.record(entry.name()));
    holder_of(records, name, client, verified).map_or(Ok(()), |holder| Err(VaultChangeRefusal::AccountTaken { holder }))
}

/// Returns the first of `records`, other than `name`, that is an account record holding `verified` (by issuer and
/// subject) with the client record `client`.
fn holder_of<'r>(
    mut records: impl Iterator<Item = &'r CredentialRecord>,
    name: &CredentialName,
    client: RecordId,
    verified: &VerifiedAccount,
) -> Option<CredentialName> {
    records
        .find(|record| record.name() != name && holds(record, client, verified))
        .map(|record| record.name().clone())
}

/// Whether `record` is an account record holding `verified` (by issuer and subject) with the client record `client`.
fn holds(record: &CredentialRecord, client: RecordId, verified: &VerifiedAccount) -> bool {
    matches!(
        record.material(),
        CredentialMaterial::OAuthAccount(held)
            if held.client() == client
                && held.account().issuer() == verified.issuer()
                && held.account().subject() == verified.subject()
    )
}

/// Reads what the account record's name holds in `vault`, and copies the client record out of it.
fn read_client(vault: &Vault, (client, name): &(CredentialName, CredentialName)) -> Result<LoginClient, LoginClientRefusal> {
    let listed = vault.manifest().entries().values().any(|entry| entry.name() == name);
    let over = listed
        .then(|| HeldAccount::read(vault, name).ok_or_else(|| LoginClientRefusal::NotAccount(name.clone())))
        .transpose()?;
    client_copy(vault, client, over)
}

/// Copies the client record `client` out of `vault`. The copy's secret is built straight from the vault's `&str`, so no
/// plain `String` holds it.
fn client_copy(vault: &Vault, client: &CredentialName, over: Option<HeldAccount>) -> Result<LoginClient, LoginClientRefusal> {
    let record = vault.record(client).ok_or_else(|| LoginClientRefusal::Missing(client.clone()))?;
    let CredentialMaterial::OAuthClient(material) = record.material() else {
        return Err(LoginClientRefusal::NotClient(client.clone()));
    };
    let secret = SecretString::from(material.client_secret().expose_secret());
    let copy = OAuthClient::new(material.client_id().to_owned(), secret, material.provider().clone())
        .map_err(|error| LoginClientRefusal::Failed(error.to_string()))?;
    Ok(LoginClient {
        record_id: record.id(),
        origins: record.origins().clone(),
        client: copy,
        over,
    })
}
