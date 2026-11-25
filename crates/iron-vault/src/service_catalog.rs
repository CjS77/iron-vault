// SPDX-License-Identifier: MPL-2.0
//! The service's credential catalog: the vault's, less the records that loaded but may not serve
//! ([glossary: *Credential catalog*, *Needs login*, *Unusable account record*](../../../design/glossary.md#terms)).
//!
//! The store reports a record usable once it loads. An OAuth account record that loaded can still be kept from serving:
//! - it is unusable when the client record it names is missing, damaged or not an OAuth client record, or when one of its
//!   permitted origins is outside that client's `resource_hosts` ([oauth.md § Failures](../../../design/oauth.md#failures));
//! - otherwise, one found with its refresh marker set needs login, because a rotating refresh may have retired the
//!   refresh token on disk ([oauth.md § Rotating refresh](../../../design/oauth.md#rotating-refresh)), unless the record's
//!   token slot held its access token back when the config check ran.
//!
//! Activation and the serving snapshot both read this catalog, so a route is unavailable through its credential exactly
//! when the snapshot will not resolve it.

use std::collections::BTreeSet;

use iron_vault_kinds::{CredentialMaterial, OAuthAccount, OAuthClient, RecordId, RefreshMarker};
use iron_vault_policy::{CatalogEntry, CredentialCatalog, CredentialName};
use iron_vault_store::{CredentialRecord, Vault};

use crate::standing::{NeedsLoginCause, Standing, UnusableCause};

/// Returns why `record` needs login, or `None` when it may serve.
///
/// Only an OAuth account record can need login, and the marker alone decides here. A token slot that holds the record's
/// access token back keeps a marked record usable, which [`ServiceCatalog::holding_back`] adds
/// ([oauth.md § Needs login](../../../design/oauth.md#needs-login)).
pub fn needs_login(record: &CredentialRecord) -> Option<NeedsLoginCause> {
    match record.material() {
        CredentialMaterial::OAuthAccount(account) if account.marker() == RefreshMarker::Set => Some(NeedsLoginCause::Uncertain),
        _ => None,
    }
}

/// The record IDs of no token slot, for a catalog built with no slots to ask.
static NONE_HELD_BACK: BTreeSet<RecordId> = BTreeSet::new();

/// The vault seen through [`ServiceCatalog::standing`]: what activation is given, and what a request resolves from. The
/// second field is the record IDs whose token slot held its access token back when the catalog was built.
#[derive(Debug, Clone, Copy)]
pub struct ServiceCatalog<'v>(&'v Vault, &'v BTreeSet<RecordId>);

impl<'v> ServiceCatalog<'v> {
    /// Views `vault` as the service serves it with no token slots, as at unlock: every marked record needs login.
    pub fn new(vault: &'v Vault) -> Self {
        Self(vault, &NONE_HELD_BACK)
    }

    /// Views `vault` as the service serves it while the token slots of the records in `held_back` hold their access
    /// tokens back. Such a slot holds a refresh token that only it has, and the retried completion write stores it, so its
    /// marked record stays usable ([oauth.md § Rotating refresh](../../../design/oauth.md#rotating-refresh)).
    pub fn holding_back(vault: &'v Vault, held_back: &'v BTreeSet<RecordId>) -> Self {
        Self(vault, held_back)
    }

    /// Returns why `record` needs login in this catalog: as [`needs_login`], unless its slot holds its access token back.
    pub fn needs_login_of(&self, record: &CredentialRecord) -> Option<NeedsLoginCause> {
        needs_login(record).filter(|_| !self.1.contains(&record.id()))
    }

    /// Returns the standing of `record`, a record of this vault that loaded: unusable, needs login or healthy.
    ///
    /// Unusable comes first. A login through the same client record and origins would be refused, so calling the record
    /// one that needs login would send the owner to a command that cannot succeed.
    pub fn standing(&self, record: &CredentialRecord) -> Standing {
        match self.unusable(record) {
            Some(cause) => Standing::Unusable(cause),
            None => self.needs_login_of(record).map_or(Standing::Healthy, Standing::NeedsLogin),
        }
    }

    /// Returns why the OAuth account record `record` cannot serve, or `None` when it can or is of another kind.
    fn unusable(&self, record: &CredentialRecord) -> Option<UnusableCause> {
        let CredentialMaterial::OAuthAccount(account) = record.material() else {
            return None;
        };
        match self.client_of(account) {
            Err(cause) => Some(cause),
            Ok(client) => record
                .origins()
                .iter()
                .any(|origin| !client.provider().allows_resource_origin(origin))
                .then_some(UnusableCause::OriginOutsideResourceHosts),
        }
    }

    /// Returns the OAuth client material of the record `account` names, or why it has none to give.
    fn client_of(&self, account: &OAuthAccount) -> Result<&'v OAuthClient, UnusableCause> {
        let entry = self
            .0
            .manifest()
            .entries()
            .get(&account.client())
            .ok_or(UnusableCause::ClientMissing)?;
        let client = self.0.record(entry.name()).filter(|client| client.id() == account.client());
        match client.ok_or(UnusableCause::ClientDamaged)?.material() {
            CredentialMaterial::OAuthClient(client) => Ok(&**client),
            _ => Err(UnusableCause::NotAClient),
        }
    }

    /// Returns the record named `name` if it loaded and may serve; `None` when it is absent, damaged, unusable or needs
    /// login.
    pub fn usable(&self, name: &CredentialName) -> Option<&'v CredentialRecord> {
        self.0.record(name).filter(|record| self.standing(record) == Standing::Healthy)
    }

    /// Returns the record with the record ID `id` if it loaded and may serve, as [`usable`](Self::usable) does by name:
    /// how an OAuth account record finds the client record it names.
    pub fn usable_by_id(&self, id: RecordId) -> Option<&'v CredentialRecord> {
        let entry = self.0.manifest().entries().get(&id)?;
        self.usable(entry.name()).filter(|record| record.id() == id)
    }
}

impl CredentialCatalog for ServiceCatalog<'_> {
    fn entry(&self, name: &CredentialName) -> CatalogEntry {
        match self.0.record(name).map(|record| self.standing(record)) {
            None | Some(Standing::Healthy) => self.0.entry(name),
            Some(_) => CatalogEntry::Unusable,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
