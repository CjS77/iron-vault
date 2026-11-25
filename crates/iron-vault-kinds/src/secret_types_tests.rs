// SPDX-License-Identifier: MPL-2.0
//! Compile-time and `Debug` checks for this crate's secret-bearing types
//! ([spec §14](../../../design/iron-vault-specification.md#14-recipients-startup-and-memory),
//! [secret handling](../../../design/secret-handling.md)).
//!
//! A type that gains `Clone`, `Copy`, `Display` or a serde impl would start copying, printing or writing the secret it
//! holds; each assertion below turns that change into a build failure.

use std::collections::BTreeSet;
use std::fmt::{Debug, Display};

use iron_vault_policy::{ProviderDefinition, Redirect, SlotValue};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use static_assertions::assert_not_impl_any;

use crate::{
    AccessToken, AuthorizationCode, CredentialMaterial, LoginState, OAuthAccount, OAuthClient, PkceVerifier, RecordId, RefreshMarker,
    Resolution, ScrubPatterns, TokenResponse, VerifiedAccount,
};

assert_not_impl_any!(CredentialMaterial: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(ScrubPatterns: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(Resolution: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(OAuthClient: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(OAuthAccount: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(AccessToken: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(PkceVerifier: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(AuthorizationCode: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(TokenResponse: Clone, Copy, Display, Serialize, Deserialize<'static>);

/// Distinctive enough that a match in `Debug` output can only be the secret leaking.
const MARKER: &str = "MARKER-secret-5d1c9e";

fn assert_redacted(value: &impl Debug) {
    [format!("{value:?}"), format!("{value:#?}")]
        .iter()
        .for_each(|debug| assert!(!debug.contains(MARKER), "{debug}"));
}

fn patterns() -> ScrubPatterns {
    let mut patterns = ScrubPatterns::default();
    patterns.insert_encodings(MARKER);
    patterns
}

#[test]
fn credential_material_debug_hides_every_field() {
    assert_redacted(&CredentialMaterial::Static {
        key: SecretString::from(MARKER),
    });
    assert_redacted(&CredentialMaterial::Basic {
        username: SecretString::from(MARKER),
        password: SecretString::from(MARKER),
    });
}

#[test]
fn scrub_patterns_debug_hides_every_pattern() {
    assert_redacted(&patterns());
}

#[test]
fn resolution_debug_hides_the_value_and_patterns() {
    assert_redacted(&Resolution::new(SlotValue::new(SecretString::from(MARKER)).unwrap(), patterns()));
}

const RECORD: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

fn record() -> RecordId {
    RECORD.parse().unwrap()
}

fn oauth_client() -> OAuthClient {
    let provider = ProviderDefinition::from_toml(ProviderDefinition::shipped("google").unwrap()).unwrap();
    OAuthClient::new("client-id".to_owned(), SecretString::from(MARKER), provider).unwrap()
}

fn oauth_account() -> OAuthAccount {
    let account = VerifiedAccount::new(
        "https://accounts.google.com".to_owned(),
        "1084".to_owned(),
        "a@example.com".to_owned(),
    )
    .unwrap();
    OAuthAccount::new(SecretString::from(MARKER), record(), BTreeSet::new(), account, RefreshMarker::Set).unwrap()
}

#[test]
fn oauth_client_debug_hides_the_client_secret() {
    assert_redacted(&oauth_client());
}

#[test]
fn oauth_account_debug_hides_the_refresh_token() {
    assert_redacted(&oauth_account());
}

#[test]
fn oauth_credential_material_debug_hides_every_secret() {
    assert_redacted(&CredentialMaterial::OAuthClient(Box::new(oauth_client())));
    assert_redacted(&CredentialMaterial::OAuthAccount(oauth_account()));
}

#[test]
fn access_token_debug_shows_its_record_only() {
    let token = AccessToken::new(record(), SecretString::from(MARKER)).unwrap();
    assert_redacted(&token);
    assert!(format!("{token:?}").contains(RECORD));
}

#[test]
fn pkce_verifier_debug_hides_the_verifier() {
    let verifier = PkceVerifier::from_bytes(&[0x5a; 32]);
    let text = verifier.secret().expose_secret().to_owned();
    [format!("{verifier:?}"), format!("{verifier:#?}")]
        .iter()
        .for_each(|debug| assert!(!debug.contains(&text), "{debug}"));
}

#[test]
fn authorization_code_debug_hides_the_code() {
    let state = LoginState::from_bytes(&[7; 32]);
    let address = format!("http://127.0.0.1:42213/?state={}&code={MARKER}", state.as_str());
    assert_redacted(&AuthorizationCode::from_paste(&address, Redirect::default(), &state).unwrap());
}

#[test]
fn token_response_debug_hides_every_token() {
    let body = format!(r#"{{"access_token":"{MARKER}","expires_in":3599,"refresh_token":"{MARKER}","id_token":"{MARKER}"}}"#);
    assert_redacted(&TokenResponse::parse(body.as_bytes()).unwrap());
}
