// SPDX-License-Identifier: MPL-2.0
//! PKCE, consent URLs and pasted addresses, shaped like Google's and GitHub's.

use std::collections::BTreeSet;

use iron_vault_policy::ProviderDefinition;
use secrecy::ExposeSecret;

use super::*;
use crate::{MAX_SECRET_LEN, OAuthClient};

/// The verifier bytes of [RFC 7636 Appendix B](https://www.rfc-editor.org/rfc/rfc7636#appendix-B).
const RFC_7636_BYTES: [u8; 32] = [
    116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83,
    132, 141, 121,
];

const STATE_BYTES: [u8; 32] = [7; 32];

fn client(provider: &str) -> OAuthClient {
    let definition = ProviderDefinition::from_toml(ProviderDefinition::shipped(provider).unwrap()).unwrap();
    OAuthClient::new("123.apps.googleusercontent.com".to_owned(), "GOCSPX-x".into(), definition).unwrap()
}

fn state() -> LoginState {
    LoginState::from_bytes(&STATE_BYTES)
}

fn paste(address: &str) -> Result<AuthorizationCode, PasteError> {
    AuthorizationCode::from_paste(address, Redirect::default(), &state())
}

#[test]
fn the_verifier_and_challenge_match_rfc_7636s_example() {
    let verifier = PkceVerifier::from_bytes(&RFC_7636_BYTES);
    assert_eq!(verifier.secret().expose_secret(), "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert_eq!(verifier.challenge(), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
}

#[test]
fn the_state_is_43_base64url_characters() {
    assert_eq!(state().as_str(), "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc");
    assert_eq!(LoginState::from_bytes(&[0xff; 32]).as_str(), format!("{}8", "_".repeat(42)));
}

#[test]
fn the_google_consent_url_carries_every_parameter_form_encoded() {
    let scopes = ["https://www.googleapis.com/auth/gmail.send".parse().unwrap()].into();
    let url = consent_url(&client("google"), &scopes, &PkceVerifier::from_bytes(&RFC_7636_BYTES), &state());
    let expected = [
        "https://accounts.google.com/o/oauth2/v2/auth?response_type=code",
        "client_id=123.apps.googleusercontent.com",
        "redirect_uri=http%3A%2F%2F127.0.0.1%3A42213%2F",
        "scope=email+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.send+openid",
        "state=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
        "code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "code_challenge_method=S256",
        "access_type=offline",
        "prompt=consent",
    ]
    .join("&");
    assert_eq!(url.as_str(), expected);
}

#[test]
fn a_requested_scope_that_is_also_added_is_sent_once() {
    let scopes = ["openid".parse().unwrap()].into();
    let url = consent_url(&client("google"), &scopes, &PkceVerifier::from_bytes(&RFC_7636_BYTES), &state());
    assert!(url.as_str().contains("&scope=email+openid&"), "{url}");
}

#[test]
fn the_github_app_consent_url_sends_no_scope() {
    let url = consent_url(
        &client("github-app"),
        &BTreeSet::new(),
        &PkceVerifier::from_bytes(&RFC_7636_BYTES),
        &state(),
    );
    assert!(
        url.as_str()
            .starts_with("https://github.com/login/oauth/authorize?response_type=code&client_id=")
    );
    assert!(!url.as_str().contains("scope="), "{url}");
    assert!(url.as_str().ends_with("&code_challenge_method=S256"), "{url}");
}

const STATE: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";

#[test]
fn a_google_paste_yields_the_decoded_code() {
    let address = format!(
        "http://127.0.0.1:42213/?state={STATE}&code=4%2F0AeanS0b-QZJW&scope=email%20openid+https%3A%2F%2Fx&authuser=0&prompt=consent"
    );
    assert_eq!(paste(&address).unwrap().secret().expose_secret(), "4/0AeanS0b-QZJW");
}

#[test]
fn a_github_paste_yields_the_code_whatever_the_order() {
    let address = format!("http://127.0.0.1:42213/?code=a1b2c3QZJW&state={STATE}");
    assert_eq!(paste(&address).unwrap().secret().expose_secret(), "a1b2c3QZJW");
}

#[test]
fn surrounding_whitespace_and_a_fragment_are_ignored() {
    let address = format!("  http://127.0.0.1:42213/?code=a1b2c3QZJW&state={STATE}#_=_\n");
    assert_eq!(paste(&address).unwrap().secret().expose_secret(), "a1b2c3QZJW");
}

#[test]
fn an_address_other_than_the_redirect_is_refused() {
    [
        "http://evil.example:42213/",
        "http://127.0.0.1.evil.example:42213/",
        "http://localhost:42213/",
        "https://127.0.0.1:42213/",
        "http://127.0.0.1:42214/",
        "http://127.0.0.1/",
        "http://127.0.0.1:42213/cb",
        "http://user@127.0.0.1:42213/",
        "127.0.0.1:42213/",
    ]
    .into_iter()
    .map(|base| format!("{base}?code=a1b2c3QZJW&state={STATE}"))
    .for_each(|address| {
        assert_eq!(
            paste(&address).unwrap_err(),
            PasteError::NotRedirect(Redirect::default()),
            "{address}"
        )
    });
}

#[test]
fn state_and_code_must_each_appear_once() {
    [
        (format!("?code=c1QZJW&state={STATE}&state={STATE}"), PasteError::Duplicate("state")),
        (format!("?code=c1QZJW&code=c2QZJW&state={STATE}"), PasteError::Duplicate("code")),
        ("?code=c1QZJW".to_owned(), PasteError::Missing("state")),
        (format!("?state={STATE}"), PasteError::Missing("code")),
        (String::new(), PasteError::Missing("state")),
    ]
    .into_iter()
    .for_each(|(query, err)| assert_eq!(paste(&format!("http://127.0.0.1:42213/{query}")).unwrap_err(), err, "{query}"));
}

#[test]
fn another_logins_state_is_refused() {
    let address = "http://127.0.0.1:42213/?code=c1QZJW&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(paste(address).unwrap_err(), PasteError::StateMismatch);
}

#[test]
fn an_error_in_the_paste_ends_the_login() {
    let address = format!("http://127.0.0.1:42213/?error=access_denied&state={STATE}");
    assert_eq!(
        paste(&address).unwrap_err(),
        PasteError::Denied(ProviderError::Other("access_denied".to_owned()))
    );
    let both = "http://127.0.0.1:42213/?error=access_denied&error=x&code=c1QZJW";
    assert_eq!(paste(both).unwrap_err(), PasteError::Duplicate("error"));
}

#[test]
fn a_bad_encoding_is_refused() {
    ["%zz", "%4", "%FF"]
        .into_iter()
        .map(|code| format!("http://127.0.0.1:42213/?state={STATE}&code={code}"))
        .for_each(|address| assert_eq!(paste(&address).unwrap_err(), PasteError::Encoding, "{address}"));
}

#[test]
fn a_code_that_breaks_the_field_rules_is_refused_without_echoing_it() {
    let long = "Q".repeat(MAX_SECRET_LEN + 1);
    [
        (
            "QZJW%0Ax",
            PasteError::Code(OAuthFieldError::ControlChar(OAuthField::AuthorizationCode)),
        ),
        ("", PasteError::Code(OAuthFieldError::Empty(OAuthField::AuthorizationCode))),
        (
            long.as_str(),
            PasteError::Code(OAuthFieldError::TooLong {
                field: OAuthField::AuthorizationCode,
                max: MAX_SECRET_LEN,
            }),
        ),
    ]
    .into_iter()
    .for_each(|(code, expected)| {
        let err = paste(&format!("http://127.0.0.1:42213/?state={STATE}&code={code}")).unwrap_err();
        assert_eq!(err, expected);
        assert!(!format!("{err} {err:?}").contains("QZJW"));
    });
}

#[test]
fn no_paste_error_echoes_the_code() {
    [
        "http://evil.example/?code=c1QZJW",
        "http://127.0.0.1:42213/?code=c1QZJW&code=c2QZJW",
        "http://127.0.0.1:42213/?code=c1QZJW&state=x",
        "http://127.0.0.1:42213/?code=c1QZJW&state=%zz",
    ]
    .into_iter()
    .for_each(|address| {
        let err = paste(address).unwrap_err();
        assert!(!format!("{err} {err:?}").contains("QZJW"), "{err}");
    });
}
