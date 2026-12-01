// SPDX-License-Identifier: MPL-2.0
//! Tests for the OAuth material, the `oauth_refresh` kind's resolution and its scrub set.

use std::collections::BTreeSet;

use iron_vault_policy::{HeaderSlot, ProviderDefinition, Slot};
use secrecy::ExposeSecret;

use crate::{
    AccessToken, KindError, MAX_SECRET_LEN, MAX_TEXT_LEN, OAuthAccount, OAuthClient, OAuthField, OAuthFieldError, RecordId, RefreshMarker,
    Resolution, Scope, VerifiedAccount, resolve_token,
};

const ACCOUNT_ID: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
const CLIENT_ID: &str = "16fd2706-8baf-433b-82eb-8c7fada847da";
const OTHER_ID: &str = "886313e1-3b8a-4372-9b90-0c9aee199e5d";

fn id(text: &str) -> RecordId {
    text.parse().unwrap()
}

fn google() -> ProviderDefinition {
    ProviderDefinition::from_toml(ProviderDefinition::shipped("google").unwrap()).unwrap()
}

fn client(secret: &str) -> Result<OAuthClient, OAuthFieldError> {
    OAuthClient::new("123.apps.googleusercontent.com".to_owned(), secret.into(), google())
}

fn verified() -> VerifiedAccount {
    VerifiedAccount::new(
        "https://accounts.google.com".to_owned(),
        "1084".to_owned(),
        "a@example.com".to_owned(),
    )
    .unwrap()
}

fn account(refresh_token: &str) -> Result<OAuthAccount, OAuthFieldError> {
    let scopes = ["openid", "https://www.googleapis.com/auth/gmail.send"]
        .map(|s| s.parse().unwrap())
        .into();
    OAuthAccount::new(refresh_token.into(), id(CLIENT_ID), scopes, verified(), RefreshMarker::Clear)
}

fn token(record: &str, text: &str) -> AccessToken {
    AccessToken::new(id(record), text.into()).unwrap()
}

fn bearer_slot() -> Slot {
    Slot::Header(HeaderSlot::new("Authorization".parse().unwrap(), "Bearer {}".parse().unwrap()).unwrap())
}

fn resolve_with(access: &AccessToken, slot: &Slot) -> Result<Resolution, KindError> {
    resolve_token(
        &account("1//rt-QZJW").unwrap(),
        id(ACCOUNT_ID),
        &client("GOCSPX-sec/ret").unwrap(),
        access,
        slot,
    )
}

fn patterns(resolution: &Resolution) -> Vec<String> {
    resolution
        .patterns()
        .iter()
        .map(|p| String::from_utf8(p.to_vec()).unwrap())
        .collect()
}

#[test]
fn client_material_checks_its_id_and_secret() {
    let built = client("GOCSPX-secret").unwrap();
    assert_eq!(built.client_id(), "123.apps.googleusercontent.com");
    assert_eq!(built.client_secret().expose_secret(), "GOCSPX-secret");
    assert_eq!(built.provider(), &google());
    assert_eq!(client("").unwrap_err(), OAuthFieldError::Empty(OAuthField::ClientSecret));
    assert_eq!(client("a\nb").unwrap_err(), OAuthFieldError::ControlChar(OAuthField::ClientSecret));
    let empty_id = OAuthClient::new(String::new(), "s".into(), google()).unwrap_err();
    assert_eq!(empty_id, OAuthFieldError::Empty(OAuthField::ClientId));
    let long_id = OAuthClient::new("x".repeat(MAX_TEXT_LEN + 1), "s".into(), google()).unwrap_err();
    assert_eq!(
        long_id,
        OAuthFieldError::TooLong {
            field: OAuthField::ClientId,
            max: MAX_TEXT_LEN
        }
    );
}

#[test]
fn account_material_checks_its_refresh_token() {
    let built = account("1//rt").unwrap();
    assert_eq!(built.refresh_token().expose_secret(), "1//rt");
    assert_eq!(built.client(), id(CLIENT_ID));
    assert_eq!(built.account(), &verified());
    assert_eq!(built.marker(), RefreshMarker::Clear);
    let scopes: Vec<&str> = built.scopes().iter().map(Scope::as_str).collect();
    assert_eq!(scopes, ["https://www.googleapis.com/auth/gmail.send", "openid"]);
    assert_eq!(account("").unwrap_err(), OAuthFieldError::Empty(OAuthField::RefreshToken));
    assert_eq!(account("a\rb").unwrap_err(), OAuthFieldError::ControlChar(OAuthField::RefreshToken));
    assert_eq!(
        account(&"r".repeat(MAX_SECRET_LEN + 1)).unwrap_err(),
        OAuthFieldError::TooLong {
            field: OAuthField::RefreshToken,
            max: MAX_SECRET_LEN
        }
    );
    assert!(account(&"r".repeat(MAX_SECRET_LEN)).is_ok());
}

#[test]
fn an_account_may_hold_no_scopes_and_a_set_marker() {
    let built = OAuthAccount::new("ghr_x".into(), id(CLIENT_ID), BTreeSet::new(), verified(), RefreshMarker::Set).unwrap();
    assert!(built.scopes().is_empty());
    assert_eq!(built.marker(), RefreshMarker::Set);
    assert_eq!(RefreshMarker::default(), RefreshMarker::Clear);
}

#[test]
fn verified_account_checks_each_field() {
    let make = |issuer: &str, subject: &str, name: &str| VerifiedAccount::new(issuer.to_owned(), subject.to_owned(), name.to_owned());
    let built = make("https://github.com", "583231", "octocat").unwrap();
    assert_eq!(
        (built.issuer(), built.subject(), built.display_name()),
        ("https://github.com", "583231", "octocat")
    );
    assert_eq!(make("", "s", "n").unwrap_err(), OAuthFieldError::Empty(OAuthField::Issuer));
    assert_eq!(
        make("i", "s\0", "n").unwrap_err(),
        OAuthFieldError::ControlChar(OAuthField::Subject)
    );
    assert_eq!(
        make("i", "s", &"n".repeat(MAX_TEXT_LEN + 1)).unwrap_err(),
        OAuthFieldError::TooLong {
            field: OAuthField::DisplayName,
            max: MAX_TEXT_LEN
        }
    );
}

#[test]
fn a_scope_is_an_rfc_6749_scope_token() {
    ["openid", "https://www.googleapis.com/auth/calendar", "repo:status", "!#[]~"]
        .iter()
        .for_each(|text| assert_eq!(text.parse::<Scope>().map(|s| s.to_string()), Ok((*text).to_owned())));
    ["a b", "a\"b", "a\\b", "café"]
        .iter()
        .for_each(|text| assert_eq!(text.parse::<Scope>(), Err(OAuthFieldError::ScopeChar), "{text:?}"));
    assert_eq!("".parse::<Scope>(), Err(OAuthFieldError::Empty(OAuthField::Scope)));
    assert_eq!("a\tb".parse::<Scope>(), Err(OAuthFieldError::ControlChar(OAuthField::Scope)));
}

#[test]
fn access_token_checks_its_text_and_keeps_its_record() {
    assert_eq!(token(ACCOUNT_ID, "ya29.a0").record(), id(ACCOUNT_ID));
    assert_eq!(token(ACCOUNT_ID, "ya29.a0").expose_secret(), "ya29.a0");
    let refuse = |text: &str| AccessToken::new(id(ACCOUNT_ID), text.into()).unwrap_err();
    assert_eq!(refuse(""), OAuthFieldError::Empty(OAuthField::AccessToken));
    assert_eq!(refuse("ya29\r\nX-Evil: 1"), OAuthFieldError::ControlChar(OAuthField::AccessToken));
    assert_eq!(
        refuse(&"t".repeat(MAX_SECRET_LEN + 1)),
        OAuthFieldError::TooLong {
            field: OAuthField::AccessToken,
            max: MAX_SECRET_LEN
        }
    );
}

#[test]
fn an_account_resolves_its_own_token_bare_into_a_header_slot() {
    let resolution = resolve_with(&token(ACCOUNT_ID, "ya29.a0"), &bearer_slot()).unwrap();
    assert_eq!(resolution.value().expose_secret(), "ya29.a0");
}

#[test]
fn an_account_refuses_another_records_token() {
    let err = resolve_with(&token(OTHER_ID, "ya29.a0"), &bearer_slot()).unwrap_err();
    assert_eq!(err, KindError::ForeignToken);
    assert_eq!(err.to_string(), "the access token was issued for another credential record");
}

#[test]
fn an_account_fills_no_query_or_basic_slot() {
    let access = token(ACCOUNT_ID, "ya29.a0");
    [(Slot::Query("access_token".parse().unwrap()), "query"), (Slot::Basic, "basic")]
        .iter()
        .for_each(|(slot, name)| {
            let err = resolve_with(&access, slot).unwrap_err();
            assert_eq!(
                err,
                KindError::SlotMismatch {
                    kind: "oauth_refresh",
                    slot: name
                }
            );
        });
}

#[test]
fn an_account_refuses_a_non_ascii_token_on_a_header_slot_without_showing_it() {
    ["QZJW\u{e9}XKVQ", "k\u{e9}y", "k\u{2028}y"].iter().for_each(|text| {
        let err = resolve_with(&token(ACCOUNT_ID, text), &bearer_slot()).unwrap_err();
        assert_eq!(err, KindError::NonAsciiHeaderValue);
        assert_eq!(
            err.to_string(),
            "a static key or access token that is not ASCII cannot fill a header slot"
        );
        assert_eq!(format!("{err:?}"), "NonAsciiHeaderValue");
    });
}

#[test]
fn a_non_ascii_token_still_gets_the_slot_and_record_refusals_first() {
    let own = token(ACCOUNT_ID, "QZJW\u{e9}XKVQ");
    [(Slot::Query("access_token".parse().unwrap()), "query"), (Slot::Basic, "basic")]
        .into_iter()
        .for_each(|(slot, name)| {
            let mismatch = KindError::SlotMismatch {
                kind: "oauth_refresh",
                slot: name,
            };
            assert_eq!(resolve_with(&own, &slot).unwrap_err(), mismatch);
        });
    let foreign = token(OTHER_ID, "QZJW\u{e9}XKVQ");
    assert_eq!(resolve_with(&foreign, &bearer_slot()).unwrap_err(), KindError::ForeignToken);
}

#[test]
fn scrub_set_holds_every_encoding_of_the_access_token() {
    let found = patterns(&resolve_with(&token(ACCOUNT_ID, "?>?ya29/+="), &bearer_slot()).unwrap());
    let encoded = ["Pz4/eWEyOS8rPQ==", "Pz4/eWEyOS8rPQ", "Pz4_eWEyOS8rPQ==", "Pz4_eWEyOS8rPQ"];
    ["?>?ya29/+=", "%3F%3E%3Fya29%2F%2B%3D", "%3f%3e%3fya29%2f%2b%3d"]
        .iter()
        .chain(&encoded)
        .for_each(|expected| assert!(found.iter().any(|f| f == expected), "{expected} missing from {found:?}"));
}

#[test]
fn scrub_set_holds_the_refresh_token_and_client_secret_as_sent_and_url_encoded() {
    let found = patterns(&resolve_with(&token(ACCOUNT_ID, "ya29.a0"), &bearer_slot()).unwrap());
    [
        "1//rt-QZJW",
        "1%2F%2Frt-QZJW",
        "1%2f%2frt-QZJW",
        "GOCSPX-sec/ret",
        "GOCSPX-sec%2Fret",
        "GOCSPX-sec%2fret",
    ]
    .iter()
    .for_each(|expected| assert!(found.iter().any(|f| f == expected), "{expected} missing from {found:?}"));
}

#[test]
fn debug_output_holds_no_secret() {
    let built = account("1//rt-QZJW").unwrap();
    let access = token(ACCOUNT_ID, "ya29-KVQX");
    let resolution = resolve_with(&access, &bearer_slot()).unwrap();
    let debug = format!("{:?} {built:?} {access:?} {resolution:?}", client("GOCSPX-XQKV").unwrap());
    ["GOCSPX-XQKV", "rt-QZJW", "ya29-KVQX"]
        .iter()
        .for_each(|secret| assert!(!debug.contains(secret), "{secret} in {debug}"));
    assert!(debug.contains(ACCOUNT_ID) && debug.contains("a@example.com"), "{debug}");
}
