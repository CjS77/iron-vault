// SPDX-License-Identifier: MPL-2.0
//! The kind boundary: credential material in, slot value and scrub patterns out
//! ([future spec §2.2](../../../design/future-specifications.md#22-credential-kinds)).
//!
//! [`resolve()`] is the one entry point the store calls for each request. It dispatches on the material's variant to the
//! kind that handles it, so every caller outside this crate stays the same when a kind is added. An OAuth account
//! record goes through [`resolve_token`] instead, since its value comes from the service's token slot, not the record
//! ([oauth.md § Request path](../../../design/oauth.md#request-path)).

use iron_vault_policy::{AuthorizedRequest, CredentialKind, Slot, SlotValue, SlotValueError};
use thiserror::Error;

use crate::basic_kind::{self, BasicCredentialError};
use crate::material::CredentialMaterial;
use crate::oauth_kind::{self, AccessToken};
use crate::oauth_material::{OAuthAccount, OAuthClient};
use crate::record_id::RecordId;
use crate::scrub::ScrubPatterns;
use crate::static_kind;

/// Holds what a kind produced for one request: the value for the route's slot and the forms of it to scrub.
///
/// The two travel together so the scrubber watches for exactly the secret that was injected.
#[derive(Debug)]
pub struct Resolution {
    value: SlotValue,
    patterns: ScrubPatterns,
}

/// Says why a kind could not produce a slot value. No variant carries secret bytes, so the error is safe to log.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KindError {
    /// The credential's kind cannot fill this kind of slot, such as a `static` key on a `basic` slot.
    #[error("a {kind} credential cannot fill a {slot} slot")]
    SlotMismatch {
        /// The credential's kind: `static`, `basic`, `oauth_client` or `oauth_refresh`. [`resolve`] refuses an
        /// `oauth_client` record on every slot. `oauth_refresh` comes only from [`resolve_token`], for a query or
        /// `basic` slot, since [`resolve`] refuses an account record with [`KindError::NeedsAccessToken`].
        kind: &'static str,
        /// The slot's kind: `header`, `query` or `basic`.
        slot: &'static str,
    },
    /// The produced value cannot be placed in a slot; the inner error names the rule, never the value.
    #[error(transparent)]
    InvalidValue(#[from] SlotValueError),
    /// A `basic` credential's username or password breaks an
    /// [RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617#section-2) rule; the inner error names the rule, never the
    /// value.
    #[error(transparent)]
    InvalidBasic(#[from] BasicCredentialError),
    /// A `static` key or an access token on a header slot is not ASCII. Upstreams read a header value's bytes as ASCII
    /// or Latin-1, so it would reach them as a different credential.
    #[error("a static key or access token that is not ASCII cannot fill a header slot")]
    NonAsciiHeaderValue,
    /// An OAuth account record was handed an access token issued for another record.
    #[error("the access token was issued for another credential record")]
    ForeignToken,
    /// An OAuth account record was resolved without an access token: its slot value comes from the service's token
    /// slot, through [`resolve_token`].
    #[error("an oauth_refresh credential resolves only with an access token")]
    NeedsAccessToken,
    /// An access token was resolved for a record that is not an OAuth account record, or with a client record other
    /// than the one the account record names.
    #[error("the record is not an oauth_refresh credential of this oauth_client record")]
    NotAccountOfClient,
    /// An OAuth client record's permitted origins are not exactly its provider definition's endpoint origins.
    #[error("an oauth_client record's permitted origins must be its provider definition's endpoint origins")]
    ClientOrigins,
}

impl Resolution {
    pub(crate) fn new(value: SlotValue, patterns: ScrubPatterns) -> Self {
        Self { value, patterns }
    }

    /// Returns the bare value for the slot, before the slot's format or encoding is applied.
    pub fn value(&self) -> &SlotValue {
        &self.value
    }

    /// Returns the forms of the injected secret that response scrubbing must remove.
    pub fn patterns(&self) -> &ScrubPatterns {
        &self.patterns
    }

    /// Splits the resolution so slot filling can consume the value while the scrubber keeps the patterns.
    pub fn into_parts(self) -> (SlotValue, ScrubPatterns) {
        (self.value, self.patterns)
    }
}

/// Resolves `material` into the value for `slot` and its scrub patterns.
///
/// Every kind receives the authorized request ([future spec §2.2](../../../design/future-specifications.md#22-credential-kinds)). The
/// `static` and `basic` kinds ignore it, but a signing kind needs the final method and path.
///
/// Fails with [`KindError::SlotMismatch`] when the kind cannot fill this slot, which an OAuth client record never can,
/// with [`KindError::NeedsAccessToken`] for an OAuth account record, with [`KindError::NonAsciiHeaderValue`] for a
/// `static` key that is not ASCII on a header slot, and with a validation error when the stored fields cannot form a
/// slot value.
pub fn resolve(material: &CredentialMaterial, slot: &Slot, request: &AuthorizedRequest) -> Result<Resolution, KindError> {
    match material {
        CredentialMaterial::Static { key } => static_kind::resolve(key, slot, request),
        CredentialMaterial::Basic { username, password } => basic_kind::resolve(username, password, slot, request),
        CredentialMaterial::OAuthClient(_) => Err(KindError::SlotMismatch {
            kind: CredentialKind::OAuthClient.as_str(),
            slot: slot_kind(slot),
        }),
        CredentialMaterial::OAuthAccount(_) => Err(KindError::NeedsAccessToken),
    }
}

/// Resolves `token` into the value for `slot` on behalf of the OAuth account record `account`, whose record ID is
/// `own`, with the scrub set that covers its access token, its refresh token and `client`'s secret
/// ([oauth.md § Scrubbing](../../../design/oauth.md#scrubbing)).
///
/// `client` is the OAuth client record the account names. A client record has no entry point of its own: it fills no
/// slot.
///
/// Fails with [`KindError::SlotMismatch`] for a query or `basic` slot, since a bearer token there lands in logs or loses
/// its scheme, with [`KindError::ForeignToken`] when `token` was issued for a record other than `own`, and with
/// [`KindError::NonAsciiHeaderValue`] when `own`'s token is not ASCII.
pub fn resolve_token(
    account: &OAuthAccount,
    own: RecordId,
    client: &OAuthClient,
    token: &AccessToken,
    slot: &Slot,
) -> Result<Resolution, KindError> {
    oauth_kind::resolve(account, own, client, token, slot)
}

/// Names a slot's kind for errors: `header`, `query` or `basic`.
pub(crate) fn slot_kind(slot: &Slot) -> &'static str {
    match slot {
        Slot::Header(_) => "header",
        Slot::Query(_) => "query",
        Slot::Basic => "basic",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use iron_vault_policy::{
        AccountDirectory, AccountName, ActivationError, ActivePolicy, CatalogEntry, CredentialCatalog, CredentialKind, CredentialName,
        Method, ParsedConfig, Port, ProviderDefinition, RequestTarget, ValidatedConfig, activate, authorize,
    };
    use secrecy::{ExposeSecret, SecretString};

    use super::*;
    use crate::{RefreshMarker, VerifiedAccount};

    /// The FX and Brave routes from [spec §6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration),
    /// plus a `basic` route to show a `static` key refused there.
    const CONFIG: &str = r#"schema_version = 1

[listeners.local]
unix_socket = "/run/iron-vault/proxy.sock"

[callers.agent]
listener = "local"
token_hash = "blake2b:0123456789abcdef00112233445566778899aabbccddeeff0f1e2d3c4b5a6978"
routes = ["fx", "brave", "basic"]

[routes.fx]
prefix = "/fx"
upstream = "https://api.fx.example"
credential = "fx_key"
slot = { query = "access_key" }
methods = ["GET"]
paths = ["/**"]
rate_limit = { requests = 60, per_seconds = 60, burst = 10 }

[routes.brave]
prefix = "/brave"
upstream = "https://api.search.brave.com"
credential = "brave"
slot = { header = "X-Subscription-Token" }
methods = ["GET"]
paths = ["/**"]
rate_limit = { requests = 60, per_seconds = 60, burst = 10 }

[routes.basic]
prefix = "/basic"
upstream = "https://basic.example"
credential = "basic"
slot = "basic"
methods = ["GET"]
paths = ["/**"]
rate_limit = { requests = 60, per_seconds = 60, burst = 10 }
"#;

    /// A host with no accounts: this config has no peer callers, so activation never looks one up.
    struct NoAccounts;

    impl AccountDirectory for NoAccounts {
        fn uid(&self, _: &AccountName) -> Option<u32> {
            None
        }

        fn service_account_uid(&self) -> u32 {
            990
        }

        fn overflow_uid(&self) -> u32 {
            65534
        }
    }

    /// Gives each credential the kind the wrapped function names and permits its route's upstream.
    struct Catalog(fn(&CredentialName) -> CredentialKind);

    impl CredentialCatalog for Catalog {
        fn entry(&self, name: &CredentialName) -> CatalogEntry {
            let host = match name.as_str() {
                "fx_key" => "api.fx.example",
                "brave" => "api.search.brave.com",
                _ => "basic.example",
            };
            CatalogEntry::Usable {
                kind: (self.0)(name),
                origins: [(host.parse().unwrap(), Port::HTTPS)].into(),
            }
        }
    }

    /// The kind each route's slot suits: `basic` for the `basic` route, `static` otherwise.
    fn natural_kind(name: &CredentialName) -> CredentialKind {
        match name.as_str() {
            "basic" => CredentialKind::Basic,
            _ => CredentialKind::Static,
        }
    }

    fn policy() -> ActivePolicy {
        let config = ValidatedConfig::try_from(ParsedConfig::from_toml(CONFIG.as_bytes()).unwrap()).unwrap();
        activate(&config, &Catalog(natural_kind), &NoAccounts).unwrap()
    }

    fn resolve_material(target: &str, material: &CredentialMaterial) -> Result<Resolution, KindError> {
        let policy = policy();
        let (path, query) = RequestTarget::parse(target).unwrap().into_parts();
        let request = authorize(&policy, &"agent".parse().unwrap(), &Method::Get, &path, query).unwrap();
        let slot = policy.route(request.route()).unwrap().slot();
        resolve(material, slot, &request)
    }

    fn resolve_on(target: &str, key: &str) -> Result<Resolution, KindError> {
        resolve_material(
            target,
            &CredentialMaterial::Static {
                key: SecretString::from(key),
            },
        )
    }

    fn basic(username: &str, password: &str) -> CredentialMaterial {
        CredentialMaterial::Basic {
            username: SecretString::from(username),
            password: SecretString::from(password),
        }
    }

    #[test]
    fn fx_query_slot_resolves_to_the_stored_key() {
        let resolution = resolve_on("/fx/latest?base=USD", "fx-secret-1").unwrap();
        assert_eq!(resolution.value().expose_secret(), "fx-secret-1");
        assert!(resolution.patterns().iter().any(|p| p == b"fx-secret-1"));
    }

    #[test]
    fn brave_header_slot_resolves_to_the_stored_key() {
        let (value, patterns) = resolve_on("/brave/res/v1/web/search", "BSA-key").unwrap().into_parts();
        assert_eq!(value.expose_secret(), "BSA-key");
        assert!(!patterns.is_empty());
    }

    #[test]
    fn static_key_on_basic_slot_is_a_mismatch() {
        let err = resolve_on("/basic/x", "k").unwrap_err();
        assert_eq!(
            err,
            KindError::SlotMismatch {
                kind: "static",
                slot: "basic"
            }
        );
        assert_eq!(err.to_string(), "a static credential cannot fill a basic slot");
    }

    #[test]
    fn key_with_cr_or_lf_is_refused_naming_the_rule_only() {
        ["QZJW\r\nX-Evil: 1", "QZJW\nKV", "QZJW\rKV"].iter().for_each(|key| {
            let err = resolve_on("/brave/x", key).unwrap_err();
            assert_eq!(err, KindError::InvalidValue(SlotValueError::ControlChar));
            let text = format!("{err} {err:?}");
            assert!(!text.contains("QZJW") && !text.contains("Evil"), "{text}");
        });
    }

    #[test]
    fn empty_key_is_refused() {
        assert_eq!(
            resolve_on("/fx/latest", "").unwrap_err(),
            KindError::InvalidValue(SlotValueError::Empty)
        );
    }

    #[test]
    fn key_with_reserved_characters_yields_all_scrub_forms() {
        let resolution = resolve_on("/fx/latest", "a/b+c=d").unwrap();
        let found: Vec<&[u8]> = resolution.patterns().iter().collect();
        [&b"a/b+c=d"[..], b"a%2Fb%2Bc%3Dd", b"a%2fb%2bc%3dd", b"YS9iK2M9ZA==", b"YS9iK2M9ZA"]
            .iter()
            .for_each(|expected| assert!(found.contains(expected), "{expected:?}"));
    }

    #[test]
    fn non_ascii_key_on_a_header_slot_is_refused_without_showing_the_key() {
        ["QZJW\u{e9}XKVQ", "k\u{e9}y", "k\u{2028}y"].iter().for_each(|key| {
            let err = resolve_on("/brave/x", key).unwrap_err();
            assert_eq!(err, KindError::NonAsciiHeaderValue);
            assert_eq!(
                err.to_string(),
                "a static key or access token that is not ASCII cannot fill a header slot"
            );
            assert_eq!(format!("{err:?}"), "NonAsciiHeaderValue");
        });
    }

    #[test]
    fn non_ascii_key_on_a_query_slot_resolves_with_every_scrub_form() {
        let resolution = resolve_on("/fx/latest", "k\u{e9}y").unwrap();
        assert_eq!(resolution.value().expose_secret(), "k\u{e9}y");
        let found: BTreeSet<&[u8]> = resolution.patterns().iter().collect();
        let expected = ["k\u{e9}y", "k%C3%A9y", "k%c3%a9y", "a8OpeQ==", "a8OpeQ"];
        assert_eq!(found, expected.iter().map(|form| form.as_bytes()).collect());
    }

    #[test]
    fn debug_output_holds_no_secret_byte() {
        let key = "QZJWX";
        let material = CredentialMaterial::Static {
            key: SecretString::from(key),
        };
        let resolution = resolve_on("/fx/latest", key).unwrap();
        let debug = format!("{material:?} {resolution:?} {:?}", resolution.patterns());
        assert!(!debug.chars().any(|c| key.contains(c)), "{debug}");
    }

    #[test]
    fn rfc_7617_example_resolves_to_its_token() {
        let resolution = resolve_material("/basic/x", &basic("Aladdin", "open sesame")).unwrap();
        assert_eq!(resolution.value().expose_secret(), "QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        assert!(resolution.patterns().iter().any(|p| p == b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="));
    }

    #[test]
    fn non_ascii_password_round_trips_as_utf8() {
        let resolution = resolve_material("/basic/x", &basic("josé", "pässwörd ☃")).unwrap();
        let decoded = STANDARD.decode(resolution.value().expose_secret()).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "josé:pässwörd ☃");
    }

    #[test]
    fn invalid_basic_fields_are_refused_naming_the_rule_only() {
        [
            (basic("QZ:JW", "KV"), BasicCredentialError::ColonInUsername),
            (basic("", "QZJW"), BasicCredentialError::EmptyUsername),
            (basic("QZJW", "KV\nQX"), BasicCredentialError::ControlChar),
        ]
        .iter()
        .for_each(|(material, expected)| {
            let err = resolve_material("/basic/x", material).unwrap_err();
            assert_eq!(err, KindError::InvalidBasic(expected.clone()));
            let text = format!("{err} {err:?}");
            assert!(!text.chars().any(|c| "QZJWKVX\n".contains(c)), "{text}");
        });
    }

    #[test]
    fn basic_credential_on_header_or_query_slot_is_a_mismatch() {
        [("/brave/x", "header"), ("/fx/latest", "query")].iter().for_each(|(target, slot)| {
            let err = resolve_material(target, &basic("u", "p")).unwrap_err();
            assert_eq!(err, KindError::SlotMismatch { kind: "basic", slot });
        });
    }

    #[test]
    fn basic_debug_output_holds_no_secret_byte() {
        let material = basic("QZJW", "XKVQ");
        let resolution = resolve_material("/basic/x", &material).unwrap();
        let debug = format!("{material:?} {resolution:?} {:?}", resolution.patterns());
        let token = resolution.value().expose_secret();
        assert!(["QZJW", "XKVQ", token].iter().all(|secret| !debug.contains(secret)), "{debug}");
    }

    /// Lists the routes `activate` refuses when `kind` gives each credential its kind.
    fn refused_at_activation(kind: fn(&CredentialName) -> CredentialKind) -> Vec<String> {
        let config = ValidatedConfig::try_from(ParsedConfig::from_toml(CONFIG.as_bytes()).unwrap()).unwrap();
        let errors = activate(&config, &Catalog(kind), &NoAccounts).err().unwrap_or_default();
        errors
            .iter()
            .map(|err| match err {
                ActivationError::SlotMismatch { route, .. } => route.as_str().to_owned(),
                other => panic!("unexpected {other}"),
            })
            .collect()
    }

    /// Lists the routes `resolve` refuses for `material` with a slot mismatch.
    fn refused_at_resolve(material: &CredentialMaterial) -> Vec<String> {
        [("basic", "/basic/x"), ("brave", "/brave/x"), ("fx", "/fx/latest")]
            .iter()
            .filter(|(_, target)| matches!(resolve_material(target, material), Err(KindError::SlotMismatch { .. })))
            .map(|(route, _)| (*route).to_owned())
            .collect()
    }

    fn oauth_client() -> CredentialMaterial {
        let provider = ProviderDefinition::from_toml(ProviderDefinition::shipped("google").unwrap()).unwrap();
        CredentialMaterial::OAuthClient(Box::new(
            OAuthClient::new("client-id".to_owned(), SecretString::from("s"), provider).unwrap(),
        ))
    }

    fn oauth_account() -> CredentialMaterial {
        let verified = VerifiedAccount::new(
            "https://accounts.google.com".to_owned(),
            "1084".to_owned(),
            "a@example.com".to_owned(),
        )
        .unwrap();
        let account = OAuthAccount::new(
            SecretString::from("1//rt"),
            RecordId::new_random(),
            BTreeSet::new(),
            verified,
            RefreshMarker::Clear,
        );
        CredentialMaterial::OAuthAccount(account.unwrap())
    }

    #[test]
    fn an_oauth_client_record_fills_no_slot() {
        [("/basic/x", "basic"), ("/brave/x", "header"), ("/fx/latest", "query")]
            .iter()
            .for_each(|(target, slot)| {
                let err = resolve_material(target, &oauth_client()).unwrap_err();
                assert_eq!(
                    err,
                    KindError::SlotMismatch {
                        kind: "oauth_client",
                        slot
                    }
                );
            });
        assert_eq!(
            refused_at_activation(|_| CredentialKind::OAuthClient),
            refused_at_resolve(&oauth_client())
        );
    }

    #[test]
    fn an_oauth_account_record_resolves_only_with_an_access_token() {
        let err = resolve_material("/brave/x", &oauth_account()).unwrap_err();
        assert_eq!(err, KindError::NeedsAccessToken);
        assert_eq!(err.to_string(), "an oauth_refresh credential resolves only with an access token");
    }

    #[test]
    fn activation_refuses_exactly_the_pairings_resolve_refuses() {
        let static_key = CredentialMaterial::Static {
            key: SecretString::from("k"),
        };
        assert_eq!(refused_at_activation(|_| CredentialKind::Static), refused_at_resolve(&static_key));
        assert_eq!(
            refused_at_activation(|_| CredentialKind::Basic),
            refused_at_resolve(&basic("u", "p"))
        );
        assert_eq!(refused_at_activation(|_| CredentialKind::Static), ["basic"]);
        assert_eq!(refused_at_activation(|_| CredentialKind::Basic), ["brave", "fx"]);
    }
}
