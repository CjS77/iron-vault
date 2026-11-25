// SPDX-License-Identifier: MPL-2.0
//! The service's credential catalog: the vault's, less the records that loaded but may not serve
//! ([glossary: *Credential catalog*, *Needs login*](../../../design/glossary.md#terms)).
//!
//! The store reports a record usable once it loads. An OAuth account record that loaded can still be unusable: one
//! found with its refresh marker set needs login, because a rotating refresh may have retired the refresh token on disk
//! ([oauth.md § Rotating refresh](../../../design/oauth.md#rotating-refresh)). Activation and the serving snapshot both
//! read this catalog, so a route is unavailable through its credential exactly when the snapshot will not resolve it.

use iron_vault_kinds::{CredentialMaterial, RecordId, RefreshMarker};
use iron_vault_policy::{CatalogEntry, CredentialCatalog, CredentialName};
use iron_vault_store::{CredentialRecord, Vault};

use crate::standing::NeedsLoginCause;

/// Returns why `record` needs login, or `None` when it may serve.
///
/// Only an OAuth account record can need login. With token slots, a slot that holds its access token back keeps a marked
/// record usable; until then, the marker alone decides ([oauth.md § Needs login](../../../design/oauth.md#needs-login)).
pub fn needs_login(record: &CredentialRecord) -> Option<NeedsLoginCause> {
    match record.material() {
        CredentialMaterial::OAuthAccount(account) if account.marker() == RefreshMarker::Set => Some(NeedsLoginCause::Uncertain),
        _ => None,
    }
}

/// The vault seen through [`needs_login`]: what activation is given, and what a request resolves from.
#[derive(Debug, Clone, Copy)]
pub struct ServiceCatalog<'v>(&'v Vault);

impl<'v> ServiceCatalog<'v> {
    /// Views `vault` as the service serves it.
    pub fn new(vault: &'v Vault) -> Self {
        Self(vault)
    }

    /// Returns the record named `name` if it loaded and may serve; `None` when it is absent, damaged or needs login.
    pub fn usable(&self, name: &CredentialName) -> Option<&'v CredentialRecord> {
        self.0.record(name).filter(|record| needs_login(record).is_none())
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
        match self.0.record(name).and_then(needs_login) {
            Some(_) => CatalogEntry::Unusable,
            None => self.0.entry(name),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
