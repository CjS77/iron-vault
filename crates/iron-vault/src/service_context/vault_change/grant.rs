// SPDX-License-Identifier: MPL-2.0
//! The abandoned grant a vault change or a login lets go of, which the admin handler then revokes, best effort
//! ([oauth.md § Removal](../../../../../design/oauth.md#removal), [§ Login](../../../../../design/oauth.md#login) step 7;
//! [glossary: *Abandoned grant*](../../../../../design/glossary.md#terms)).
//!
//! A write copies the refresh token out of the record it removes or replaces, on the vault it goes through, so the token
//! can be revoked once the change has settled in Ready. A change that committed but settled elsewhere hands the grant
//! back beside its refusal, in a [`RefusedChange`], so the owner is still told to revoke it at the provider. The client
//! record is read again when the revocation is sent, as a login
//! reads it for each of its provider requests, so no client secret waits beside the token.

use iron_vault_kinds::{CredentialMaterial, VerifiedAccount};
use iron_vault_policy::CredentialName;
use iron_vault_store::{RecordId, Vault};
use secrecy::{ExposeSecret, SecretString};

use super::VaultChangeRefusal;

/// A refresh token no account record uses any more, with what its revocation names. No `Clone` or `Debug`, since it
/// holds the refresh token.
pub struct AbandonedGrant {
    /// The account record that held the grant, or the login that redeemed it.
    pub credential: CredentialName,
    /// The record ID of the client record the grant was issued to.
    pub client: RecordId,
    /// That client record's name, for the audit event; `None` when the vault lists no record with its ID.
    pub client_name: Option<CredentialName>,
    /// The verified account the grant signs in.
    pub account: VerifiedAccount,
    /// The refresh token to revoke.
    pub refresh_token: SecretString,
}

/// A vault change that did not answer success, with the grant its write abandoned. `abandoned` is `Some` only when the
/// write committed, abandoning a grant, and the config check after it did not settle in Ready
/// ([`VaultChangeRefusal::NotActive`]): the grant is let go of durably, yet the service cannot revoke it, so the caller
/// tells the owner to. No `Debug`, since the grant holds the refresh token.
pub struct RefusedChange {
    /// Why the change did not answer success.
    pub refusal: VaultChangeRefusal,
    /// The grant the committed write abandoned, boxed so the common refusal stays small.
    pub abandoned: Option<Box<AbandonedGrant>>,
}

impl From<VaultChangeRefusal> for RefusedChange {
    fn from(refusal: VaultChangeRefusal) -> Self {
        Self { refusal, abandoned: None }
    }
}

/// Copies the grant of the account record `name` in `vault`; `None` when the name holds no healthy account record.
pub(super) fn held_grant(vault: &Vault, name: &CredentialName) -> Option<AbandonedGrant> {
    let CredentialMaterial::OAuthAccount(held) = vault.record(name)?.material() else {
        return None;
    };
    Some(AbandonedGrant {
        credential: name.clone(),
        client: held.client(),
        client_name: vault.manifest().entries().get(&held.client()).map(|entry| entry.name().clone()),
        account: held.account().clone(),
        // Copied straight from the record's `&str`, so no plain `String` holds it.
        refresh_token: SecretString::from(held.refresh_token().expose_secret()),
    })
}
