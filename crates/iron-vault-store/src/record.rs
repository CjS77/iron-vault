// SPDX-License-Identifier: MPL-2.0
//! The credential record: a secret bound to its identity and the origins it may reach
//! ([spec §6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration)).

mod encoding;
mod resolved;

use std::fmt;

use iron_vault_kinds::{AccessToken, CredentialMaterial, KindError, RecordId};
use iron_vault_policy::{AuthorizedRequest, CredentialKind, CredentialName, Slot};

use crate::permitted_origins::PermittedOrigins;

#[cfg(any(test, feature = "test-support"))]
pub(crate) use encoding::encode_v1_for_tests;
pub(crate) use encoding::{PayloadVersion, decode_versioned};
pub use encoding::{RecordError, decode, encode};
pub use resolved::ResolvedCredential;

/// Names where a credential record's secret came from ([spec §3](../../../design/iron-vault-specification.md#3-terms-and-definitions),
/// [§6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The owner entered the secret through `add` or `replace`.
    DirectEntry,
}

/// One credential's secret material, bound to its ID, name, permitted origins and source.
///
/// The fields are only set together, at construction, and the material must pass its kind's validation, so a record
/// that exists is one a kind can resolve. The kind is not stored separately: [`CredentialRecord::kind`] reads it from
/// the material, so the two cannot disagree. An OAuth client record's provider definition and an OAuth account record's
/// refresh state are part of its material ([oauth.md § Records](../../../design/oauth.md#records)).
pub struct CredentialRecord {
    id: RecordId,
    name: CredentialName,
    material: CredentialMaterial,
    origins: PermittedOrigins,
    source: Source,
}

impl CredentialRecord {
    /// Binds `material` to the other fields, refusing material its kind could never resolve and origins its kind
    /// forbids: an OAuth client record's origins must be its provider definition's endpoint origins.
    pub fn new(
        id: RecordId,
        name: CredentialName,
        material: CredentialMaterial,
        origins: PermittedOrigins,
        source: Source,
    ) -> Result<Self, KindError> {
        material.validate()?;
        material.check_origins(origins.as_set())?;
        Ok(Self {
            id,
            name,
            material,
            origins,
            source,
        })
    }

    /// Returns the record's GUID.
    pub fn id(&self) -> RecordId {
        self.id
    }

    /// Returns the credential's unique name.
    pub fn name(&self) -> &CredentialName {
        &self.name
    }

    /// Returns the kind the material belongs to.
    pub fn kind(&self) -> CredentialKind {
        self.material.kind()
    }

    /// Returns the decrypted secret fields, for a kind to resolve.
    pub fn material(&self) -> &CredentialMaterial {
        &self.material
    }

    /// Returns the exact host and port pairs the secret may reach.
    pub fn origins(&self) -> &PermittedOrigins {
        &self.origins
    }

    /// Returns where the secret came from.
    pub fn source(&self) -> Source {
        self.source
    }

    /// Resolves this record's material for `slot` and keeps it with this record's origins. This is how the bound
    /// credential the final outgoing-request check takes is built
    /// ([spec §6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration)).
    pub fn resolve(&self, slot: &Slot, request: &AuthorizedRequest) -> Result<ResolvedCredential<'_>, KindError> {
        iron_vault_kinds::resolve(&self.material, slot, request).map(|resolution| ResolvedCredential::new(resolution, &self.origins))
    }

    /// Resolves `token`, from this OAuth account record's token slot, for `slot`, and keeps it with this record's origins:
    /// the resource hosts the token may reach ([oauth.md § Request path](../../../design/oauth.md#request-path)).
    ///
    /// `client` is the OAuth client record this account names; its secret joins the scrub set. Fails with
    /// [`KindError::NotAccountOfClient`] unless this is an account record that names `client`, and otherwise as
    /// [`iron_vault_kinds::resolve_token`] does.
    pub fn resolve_token(&self, client: &CredentialRecord, token: &AccessToken, slot: &Slot) -> Result<ResolvedCredential<'_>, KindError> {
        match (&self.material, &client.material) {
            (CredentialMaterial::OAuthAccount(account), CredentialMaterial::OAuthClient(oauth_client)) if account.client() == client.id => {
                iron_vault_kinds::resolve_token(account, self.id, oauth_client, token, slot)
                    .map(|resolution| ResolvedCredential::new(resolution, &self.origins))
            }
            _ => Err(KindError::NotAccountOfClient),
        }
    }
}

/// Shows the kind in place of the material, so no secret field can reach a log through `{:?}`.
impl fmt::Debug for CredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind())
            .field("material", &"<redacted>")
            .field("origins", &self.origins)
            .field("source", &self.source)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use iron_vault_kinds::{BasicCredentialError, OAuthAccount, OAuthClient, RefreshMarker, VerifiedAccount};
    use iron_vault_policy::{Port, ProviderDefinition};
    use secrecy::ExposeSecret;

    use super::*;
    use crate::test_request::{HOST, header_request};

    fn record(material: CredentialMaterial) -> Result<CredentialRecord, KindError> {
        let origins = PermittedOrigins::new([("api.example".parse().unwrap(), Port::HTTPS)].into()).unwrap();
        CredentialRecord::new(
            RecordId::new_random(),
            "fx_key".parse().unwrap(),
            material,
            origins,
            Source::DirectEntry,
        )
    }

    #[test]
    fn kind_follows_the_material() {
        let basic = CredentialMaterial::Basic {
            username: "u".into(),
            password: "p".into(),
        };
        assert_eq!(
            record(CredentialMaterial::Static { key: "k".into() }).unwrap().kind(),
            CredentialKind::Static
        );
        assert_eq!(record(basic).unwrap().kind(), CredentialKind::Basic);
    }

    #[test]
    fn invalid_material_is_refused() {
        let material = CredentialMaterial::Basic {
            username: "u:v".into(),
            password: "p".into(),
        };
        assert_eq!(
            record(material).err(),
            Some(KindError::InvalidBasic(BasicCredentialError::ColonInUsername))
        );
    }

    #[test]
    fn resolve_binds_the_value_to_this_records_origins() {
        let material = CredentialMaterial::Static { key: "fx-secret".into() };
        let origins = PermittedOrigins::new([(HOST.parse().unwrap(), Port::HTTPS)].into()).unwrap();
        let record = CredentialRecord::new(
            RecordId::new_random(),
            "fx_key".parse().unwrap(),
            material,
            origins,
            Source::DirectEntry,
        )
        .unwrap();
        let (slot, request) = header_request();
        let resolved = record.resolve(&slot, &request).unwrap();
        let bound = resolved.bound();
        assert_eq!(bound.permitted(), &BTreeSet::from([(HOST.parse().unwrap(), Port::HTTPS)]));
        assert_eq!(bound.value().expose_secret(), "fx-secret");
        assert!(resolved.patterns().iter().any(|pattern| pattern == b"fx-secret"));
        let count = resolved.patterns().len();
        let patterns = resolved.into_patterns();
        assert_eq!(patterns.len(), count);
        assert!(patterns.iter().any(|pattern| pattern == b"fx-secret"));
    }

    #[test]
    fn resolve_refuses_a_slot_the_kind_cannot_fill() {
        let record = record(CredentialMaterial::Static { key: "k".into() }).unwrap();
        let (_, request) = header_request();
        assert!(matches!(
            record.resolve(&Slot::Basic, &request),
            Err(KindError::SlotMismatch { .. })
        ));
    }

    const CLIENT: &str = "16fd2706-8baf-433b-82eb-8c7fada847da";

    fn client_record(id: &str) -> CredentialRecord {
        let definition = ProviderDefinition::from_toml(ProviderDefinition::shipped("google").unwrap()).unwrap();
        let origins = PermittedOrigins::new(definition.endpoint_origins()).unwrap();
        let client = OAuthClient::new("client-id".to_owned(), "client-QZJW".into(), definition).unwrap();
        let material = CredentialMaterial::OAuthClient(Box::new(client));
        CredentialRecord::new(
            id.parse().unwrap(),
            "google".parse().unwrap(),
            material,
            origins,
            Source::DirectEntry,
        )
        .unwrap()
    }

    fn account_record() -> CredentialRecord {
        let verified = VerifiedAccount::new(
            "https://accounts.google.com".to_owned(),
            "1084".to_owned(),
            "a@example.com".to_owned(),
        )
        .unwrap();
        let scopes = ["openid".parse().unwrap()].into();
        let account = OAuthAccount::new("1//rt-QZJW".into(), CLIENT.parse().unwrap(), scopes, verified, RefreshMarker::Clear).unwrap();
        let origins = PermittedOrigins::new([(HOST.parse().unwrap(), Port::HTTPS)].into()).unwrap();
        let material = CredentialMaterial::OAuthAccount(account);
        CredentialRecord::new(
            RecordId::new_random(),
            "mail".parse().unwrap(),
            material,
            origins,
            Source::DirectEntry,
        )
        .unwrap()
    }

    #[test]
    fn resolve_token_binds_the_token_to_the_account_records_origins() {
        let (account, client) = (account_record(), client_record(CLIENT));
        let token = AccessToken::new(account.id(), "ya29.QZJW".into()).unwrap();
        let (slot, _) = header_request();

        let resolved = account.resolve_token(&client, &token, &slot).unwrap();

        let bound = resolved.bound();
        assert_eq!(bound.permitted(), &BTreeSet::from([(HOST.parse().unwrap(), Port::HTTPS)]));
        assert_eq!(bound.value().expose_secret(), "ya29.QZJW");
        let patterns = resolved.into_patterns();
        ["ya29.QZJW", "1//rt-QZJW", "client-QZJW"]
            .iter()
            .for_each(|secret| assert!(patterns.iter().any(|pattern| pattern == secret.as_bytes()), "{secret}"));
    }

    #[test]
    fn resolve_token_refuses_a_client_the_account_does_not_name_or_a_record_that_is_no_account() {
        let (account, client) = (account_record(), client_record("6ecd8c99-4036-403d-bf84-cf8400f67836"));
        let token = AccessToken::new(account.id(), "ya29.QZJW".into()).unwrap();
        let (slot, _) = header_request();

        assert_eq!(
            account.resolve_token(&client, &token, &slot).err(),
            Some(KindError::NotAccountOfClient)
        );
        assert_eq!(
            client.resolve_token(&client, &token, &slot).err(),
            Some(KindError::NotAccountOfClient)
        );
    }

    #[test]
    fn debug_hides_the_secret() {
        let record = record(CredentialMaterial::Basic {
            username: "QZJW-user".into(),
            password: "QZJW-pw".into(),
        })
        .unwrap();
        let debug = format!("{record:?}");
        assert!(!debug.contains("QZJW"), "{debug}");
        assert!(
            debug.contains("Basic") && debug.contains("fx_key") && debug.contains("api.example"),
            "{debug}"
        );
    }
}
