// SPDX-License-Identifier: MPL-2.0
//! What a first `login` needs of the vault ([oauth.md § Login](../../../../../design/oauth.md#login)): the client record,
//! read from the vault itself, and the write of the account record it made, followed by the config check (steps 6 and 8).
//!
//! The client record, and whether the account record's name is free, are read from a vault opened for the login, not
//! from the serving snapshot or the last check's list, which hold only the records that check saw: a record added since
//! then is in the vault alone.
//!
//! As `replace` does, a task of its own owns the service-wide lock and the context mutex and runs the write and the
//! check, so a dropped caller never leaves a committed record unchecked or the service in Checking. The write goes
//! through a fresh vault opened under that lock, and the account check reads that same vault, so no other login can
//! take the account between the check and the commit.

use std::fmt;
use std::sync::Arc;

use iron_vault_kinds::{CredentialMaterial, OAuthAccount, OAuthClient, VerifiedAccount};
use iron_vault_policy::CredentialName;
use iron_vault_store::{PermittedOrigins, RecordId, StoreFs, Vault, VaultIdentity};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use super::super::{Inner, ServiceContext, ServiceLocks, SettleGuard, Settler, log_task_crash};
use super::{NewRecord, VaultChangeRefusal, Written, add_record};
use crate::admin::protocol::LoginOutcome;
use crate::audit::AuditEvent;
use crate::audit::corruption::open_vault;
use crate::audit::credential::LoginAdded;
use crate::service_state::{AdminOperation, ServiceEvent, ServiceState};

/// The account record a login writes under a name the manifest does not hold, and the client record it signed in
/// through, by name, for the audit event.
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
/// the login drops once it has sent the provider requests that need it.
pub struct LoginClient {
    /// The client record's ID, which the account record names.
    pub record_id: RecordId,
    /// The client record's permitted origins: its provider definition's endpoints.
    pub origins: PermittedOrigins,
    /// The client ID, the client secret and the sealed provider definition.
    pub client: OAuthClient,
}

/// Shows the record ID only, so the client secret cannot reach a log through `{:?}`.
impl fmt::Debug for LoginClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginClient")
            .field("record_id", &self.record_id)
            .finish_non_exhaustive()
    }
}

/// Why a login could not read its client record.
#[derive(Debug, Error)]
pub enum LoginClientRefusal {
    /// The service is not Ready.
    #[error("the service is not Ready")]
    WrongState(ServiceState),
    /// The manifest already lists the account record's name, healthy or damaged.
    #[error("credential {0} already exists; this service signs in only to a new name")]
    NameTaken(CredentialName),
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
    /// Reads the OAuth client record `client` from a vault opened for this read alone, while Ready, once that vault's
    /// manifest shows `name`, the account record's, is free. The context mutex is held across the read, so no vault
    /// write commits halfway through it.
    pub async fn login_client(&self, client: &CredentialName, name: &CredentialName) -> Result<LoginClient, LoginClientRefusal> {
        let inner = self.inner.lock().await;
        let Some(identity) = inner
            .identity
            .clone()
            .filter(|_| inner.state.admin_allows(AdminOperation::VaultChange))
        else {
            return Err(LoginClientRefusal::WrongState(inner.state));
        };
        let (locks, setup, names) = (Arc::clone(&self.locks), Arc::clone(&self.setup), (client.clone(), name.clone()));
        let read = tokio::task::spawn_blocking(move || read_client(&locks, &setup.fs, identity, &names)).await;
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
        let inner = Arc::clone(&self.inner).lock_owned().await;
        let Some(identity) = inner
            .identity
            .clone()
            .filter(|_| inner.state.admin_allows(AdminOperation::VaultChange))
        else {
            return Err(VaultChangeRefusal::WrongState(inner.state));
        };
        let (settler, mut guard) = (self.settler(), SettleGuard::new(inner, Arc::clone(&self.holder)));
        let running = tokio::spawn(async move {
            // Held until the task ends, so no approval or other vault write starts while this one settles.
            let _service_wide = service_wide;
            settler.run_account_add(&mut guard.inner, identity, new).await
        });
        match running.await {
            Ok(added) => added,
            Err(crashed) => {
                log_task_crash("the login's write task", &crashed);
                Err(VaultChangeRefusal::ChangeUncertain {
                    cause: "the login's write did not finish".to_owned(),
                    state: self.inner.lock().await.state,
                })
            }
        }
    }
}

impl<F: StoreFs + Send + Sync + 'static> Settler<F> {
    /// Writes the record, then runs the config check unless the write failed cleanly.
    async fn run_account_add(
        &self,
        inner: &mut Inner,
        identity: Arc<VaultIdentity>,
        new: NewAccount,
    ) -> Result<RecordId, VaultChangeRefusal> {
        let NewAccount {
            name,
            client,
            account,
            origins,
        } = new;
        let (holder_key, display_name) = (
            (account.client(), account.account().clone()),
            account.account().display_name().to_owned(),
        );
        let record = NewRecord {
            name: name.clone(),
            material: CredentialMaterial::OAuthAccount(account),
            origins,
        };
        let committed = match self.add_on_blocking_pool(Arc::clone(&identity), record, holder_key).await {
            Written::Refused(refusal) => return Err(refusal),
            Written::Added(record_id) => Ok(record_id),
            Written::AddedUncertain(_) => Err(VaultChangeRefusal::Uncertain { present: Some(true) }),
        };
        // Logged at the commit: a config check that then fails answers `committed-not-active`, though the record is durable.
        LoginAdded {
            credential: &name,
            client: &client,
            display_name: &display_name,
            outcome: LoginOutcome::Added,
        }
        .emit();
        let state = self
            .check_and_settle(inner, ServiceEvent::VaultChanged, identity)
            .await
            .unwrap_or_else(|illegal| illegal.state);
        match (committed, state) {
            (Ok(record_id), ServiceState::Ready) => Ok(record_id),
            (Ok(_), state) => Err(VaultChangeRefusal::NotActive(state)),
            (Err(uncertain), _) => Err(uncertain),
        }
    }

    /// Adds the record through a vault opened for this write alone, on the blocking pool, once no other account record
    /// in that vault holds the same verified account with the same client.
    async fn add_on_blocking_pool(&self, identity: Arc<VaultIdentity>, record: NewRecord, held: (RecordId, VerifiedAccount)) -> Written {
        let (locks, setup) = (Arc::clone(&self.locks), Arc::clone(&self.setup));
        tokio::task::spawn_blocking(move || add_record(&locks, &setup.fs, identity, record, |vault| account_free(vault, held.0, &held.1)))
            .await
            .unwrap_or(Written::Refused(VaultChangeRefusal::Uncertain { present: None }))
    }
}

/// Refuses when an account record in `vault` holds `verified` (by issuer and subject) with the client record `client`.
/// A damaged record did not load, so it holds nothing here.
fn account_free(vault: &Vault, client: RecordId, verified: &VerifiedAccount) -> Result<(), VaultChangeRefusal> {
    let holder = vault
        .manifest()
        .entries()
        .values()
        .find_map(|entry| match vault.material(entry.name()) {
            Some(CredentialMaterial::OAuthAccount(held))
                if held.client() == client
                    && held.account().issuer() == verified.issuer()
                    && held.account().subject() == verified.subject() =>
            {
                Some(entry.name().clone())
            }
            _ => None,
        });
    holder.map_or(Ok(()), |holder| Err(VaultChangeRefusal::AccountTaken { holder }))
}

/// Opens the vault, checks the account record's name is free, and copies the client record out of it. The copy's
/// secret is built straight from the vault's `&str`, so no plain `String` holds it.
fn read_client(
    locks: &ServiceLocks,
    fs: &impl StoreFs,
    identity: Arc<VaultIdentity>,
    (client, name): &(CredentialName, CredentialName),
) -> Result<LoginClient, LoginClientRefusal> {
    let (vault, _) = open_vault(&locks.state, fs, identity).map_err(|error| LoginClientRefusal::Failed(error.to_string()))?;
    if vault.manifest().entries().values().any(|entry| entry.name() == name) {
        return Err(LoginClientRefusal::NameTaken(name.clone()));
    }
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
    })
}
