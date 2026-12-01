// SPDX-License-Identifier: MPL-2.0
//! Credential material: the decrypted secret fields of one credential record, in the shape its kind consumes
//! ([spec §6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration),
//! [future spec §2.2](../../../design/future-specifications.md#22-credential-kinds)).
//!
//! The store decrypts a record and builds the material; the kinds in this crate only read it. A kind never sees a file
//! format, and the store never needs to know how a kind uses a field.

use std::collections::BTreeSet;

use iron_vault_policy::{CredentialKind, Host, Port, SlotValue};
use secrecy::{ExposeSecret, SecretString};

use crate::basic_kind;
use crate::oauth_material::{OAuthAccount, OAuthClient};
use crate::resolve::KindError;

/// The decrypted secret fields of one credential record, one variant per kind.
///
/// It is a closed enum, so a new kind is a new variant that every `match` in this crate must handle. The store maps a
/// decrypted record into it. `Debug` names the variant and redacts the fields held in a [`secrecy`] type: the static key,
/// the Basic username and password, the OAuth client secret and the refresh token. It shows the other OAuth fields,
/// which [secret-handling.md](../../../design/secret-handling.md#inventory) lists as not secret: the client ID and
/// provider definition of an [`OAuthClient`], and the client record ID, scopes, verified account and refresh marker of
/// an [`OAuthAccount`].
#[derive(Debug)]
pub enum CredentialMaterial {
    /// A provider key sent as stored: the `static` kind.
    Static {
        /// The provider key.
        key: SecretString,
    },
    /// A username and password sent as HTTP `Basic` authorization: the `basic` kind.
    Basic {
        /// The username: non-empty and without `:` ([RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617#section-2)).
        username: SecretString,
        /// The password; may be empty.
        password: SecretString,
    },
    /// One provider app's client ID and secret and its sealed provider definition: the `oauth_client` kind. It fills
    /// no slot. Boxed, since the definition makes it many times larger than the other variants.
    OAuthClient(Box<OAuthClient>),
    /// One signed-in account's refresh token and what the provider said about it: the `oauth_refresh` kind. It fills a
    /// slot only through [`resolve_token`](crate::resolve_token()), with an access token the record never holds.
    OAuthAccount(OAuthAccount),
}

impl CredentialMaterial {
    /// Checks a static key or a Basic username and password against the rules that don't depend on the slot.
    ///
    /// - `static`: the key is non-empty and has no control character.
    /// - `basic`: the username is non-empty and has no `:`, and neither field has a control character.
    /// - `oauth_client` and `oauth_refresh`: always `Ok`, since their fields were checked when they were built.
    ///
    /// `Ok` does not mean that the material can fill a given slot, or any slot. A static key that is not ASCII passes,
    /// but cannot fill a header slot, and an OAuth client record's material passes, but fills no slot.
    /// [`resolve`](crate::resolve()) and [`resolve_token`](crate::resolve_token()) check the slot. This sets no length
    /// limit on a static key or a Basic username or password, and it doesn't check permitted origins
    /// ([`check_origins`](Self::check_origins) does).
    ///
    /// The store calls this whenever it builds a record, including one it reads from disk, so material that breaks
    /// these rules is refused then, not on its first request.
    pub fn validate(&self) -> Result<(), KindError> {
        match self {
            CredentialMaterial::Static { key } => Ok(SlotValue::validate(key.expose_secret())?),
            CredentialMaterial::Basic { username, password } => {
                Ok(basic_kind::validate(username.expose_secret(), password.expose_secret())?)
            }
            // Both OAuth materials check every field when they are built.
            CredentialMaterial::OAuthClient(_) | CredentialMaterial::OAuthAccount(_) => Ok(()),
        }
    }

    /// Checks `origins` as the permitted origins of a record holding this material.
    ///
    /// An OAuth client record may reach exactly its provider definition's endpoints, so the definition it seals and the
    /// origins its secret may be sent to cannot disagree ([oauth.md § Records](../../../design/oauth.md#records)). An
    /// account record's origins depend on its client record, which this material cannot see; they are checked at login
    /// and at config check.
    pub fn check_origins(&self, origins: &BTreeSet<(Host, Port)>) -> Result<(), KindError> {
        match self {
            CredentialMaterial::OAuthClient(client) if client.provider().endpoint_origins() != *origins => Err(KindError::ClientOrigins),
            CredentialMaterial::Static { .. }
            | CredentialMaterial::Basic { .. }
            | CredentialMaterial::OAuthClient(_)
            | CredentialMaterial::OAuthAccount(_) => Ok(()),
        }
    }

    /// Returns the kind this material belongs to.
    pub fn kind(&self) -> CredentialKind {
        match self {
            CredentialMaterial::Static { .. } => CredentialKind::Static,
            CredentialMaterial::Basic { .. } => CredentialKind::Basic,
            CredentialMaterial::OAuthClient(_) => CredentialKind::OAuthClient,
            CredentialMaterial::OAuthAccount(_) => CredentialKind::OAuthRefresh,
        }
    }
}

#[cfg(test)]
mod tests {
    use iron_vault_policy::{ProviderDefinition, SlotValueError};

    use super::*;
    use crate::BasicCredentialError;

    fn basic(username: &str, password: &str) -> CredentialMaterial {
        CredentialMaterial::Basic {
            username: username.into(),
            password: password.into(),
        }
    }

    #[test]
    fn static_keys_follow_the_slot_value_rules() {
        assert_eq!(CredentialMaterial::Static { key: "k".into() }.validate(), Ok(()));
        assert_eq!(
            CredentialMaterial::Static { key: "".into() }.validate(),
            Err(KindError::InvalidValue(SlotValueError::Empty))
        );
        assert_eq!(
            CredentialMaterial::Static { key: "a\nb".into() }.validate(),
            Err(KindError::InvalidValue(SlotValueError::ControlChar))
        );
    }

    fn google_client() -> CredentialMaterial {
        let provider = ProviderDefinition::from_toml(ProviderDefinition::shipped("google").unwrap()).unwrap();
        CredentialMaterial::OAuthClient(Box::new(OAuthClient::new("client-id".to_owned(), "s".into(), provider).unwrap()))
    }

    fn origins(hosts: &[&str]) -> BTreeSet<(Host, Port)> {
        hosts.iter().map(|host| (host.parse().unwrap(), Port::HTTPS)).collect()
    }

    #[test]
    fn a_client_record_reaches_exactly_its_definitions_endpoints() {
        let endpoints = origins(&["accounts.google.com", "oauth2.googleapis.com"]);
        assert_eq!(google_client().check_origins(&endpoints), Ok(()));
        let fewer = origins(&["oauth2.googleapis.com"]);
        let more = origins(&["accounts.google.com", "evil.example", "oauth2.googleapis.com"]);
        [fewer, more]
            .iter()
            .for_each(|origins| assert_eq!(google_client().check_origins(origins), Err(KindError::ClientOrigins)));
        assert_eq!(basic("u", "p").check_origins(&origins(&["any.example"])), Ok(()));
    }

    #[test]
    fn kind_follows_the_variant() {
        assert_eq!(basic("u", "p").kind(), CredentialKind::Basic);
        assert_eq!(CredentialMaterial::Static { key: "k".into() }.kind(), CredentialKind::Static);
        assert_eq!(google_client().kind(), CredentialKind::OAuthClient);
        assert_eq!(google_client().validate(), Ok(()));
        assert!(google_client().short_secrets().is_empty());
    }

    #[test]
    fn basic_credentials_follow_rfc_7617() {
        assert_eq!(basic("u", "").validate(), Ok(()));
        assert_eq!(
            basic("u:v", "p").validate(),
            Err(KindError::InvalidBasic(BasicCredentialError::ColonInUsername))
        );
        assert_eq!(
            basic("", "p").validate(),
            Err(KindError::InvalidBasic(BasicCredentialError::EmptyUsername))
        );
    }
}
