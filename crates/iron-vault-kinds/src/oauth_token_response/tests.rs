// SPDX-License-Identifier: MPL-2.0
//! Token responses shaped like Google's and GitHub's.

use std::collections::BTreeSet;
use std::time::Duration;

use secrecy::ExposeSecret;

use super::*;

const GOOGLE_CODE_REDEMPTION: &str = r#"{
  "access_token": "ya29.a0AfB_byC-QZJW",
  "expires_in": 3599,
  "refresh_token": "1//0gLrt-QZJW",
  "scope": "https://www.googleapis.com/auth/gmail.send openid https://www.googleapis.com/auth/userinfo.email",
  "token_type": "Bearer",
  "id_token": "eyJhbGciOiJSUzI1NiJ9.e30.c2ln"
}"#;

const GOOGLE_REFRESH: &str = r#"{
  "access_token": "ya29.a0AfB_byD-QZJW",
  "expires_in": 3599,
  "scope": "https://www.googleapis.com/auth/gmail.send",
  "token_type": "Bearer"
}"#;

const GITHUB_REFRESH: &str = r#"{"access_token":"ghu_16C7e42F292c6912E7710c838347Ae178B4a","expires_in":28800,
"refresh_token":"ghr_1B4a2e77838347a7E420ce178F2E7c6912E169246c34E1","refresh_token_expires_in":15811200,
"scope":"","token_type":"bearer"}"#;

const GITHUB_BAD_REFRESH: &str = r#"{"error":"bad_refresh_token","error_description":"The refresh token passed is incorrect or expired.",
"error_uri":"https://docs.github.com/apps/managing-oauth-apps/troubleshooting-oauth-app-access-token-request-errors"}"#;

const GOOGLE_INVALID_GRANT: &str = r#"{"error": "invalid_grant", "error_description": "Token has been expired or revoked."}"#;

fn parse(body: &str) -> Result<TokenResponse, TokenResponseError> {
    TokenResponse::parse(body.as_bytes())
}

fn scopes(list: &[&str]) -> BTreeSet<Scope> {
    list.iter().map(|scope| scope.parse().unwrap()).collect()
}

#[test]
fn a_google_code_redemption_carries_every_field() {
    let response = parse(GOOGLE_CODE_REDEMPTION).unwrap();
    assert_eq!(response.access_token().expose_secret(), "ya29.a0AfB_byC-QZJW");
    assert_eq!(response.expires_in(), Duration::from_secs(3599));
    assert_eq!(response.refresh_token().unwrap().expose_secret(), "1//0gLrt-QZJW");
    assert_eq!(response.id_token().unwrap().expose_secret(), "eyJhbGciOiJSUzI1NiJ9.e30.c2ln");
    let granted = [
        "https://www.googleapis.com/auth/gmail.send",
        "openid",
        "https://www.googleapis.com/auth/userinfo.email",
    ];
    assert_eq!(response.scope(), Some(&scopes(&granted)));
}

#[test]
fn a_google_refresh_has_no_refresh_token_or_id_token() {
    let response = parse(GOOGLE_REFRESH).unwrap();
    assert_eq!(response.access_token().expose_secret(), "ya29.a0AfB_byD-QZJW");
    assert!(response.refresh_token().is_none());
    assert!(response.id_token().is_none());
}

#[test]
fn a_github_refresh_rotates_and_grants_no_scopes() {
    let response = parse(GITHUB_REFRESH).unwrap();
    assert_eq!(response.access_token().expose_secret(), "ghu_16C7e42F292c6912E7710c838347Ae178B4a");
    assert_eq!(response.expires_in(), Duration::from_secs(28800));
    assert!(response.refresh_token().unwrap().expose_secret().starts_with("ghr_"));
    assert_eq!(response.scope(), Some(&BTreeSet::new()));
}

#[test]
fn an_error_field_is_an_error_whatever_else_the_body_holds() {
    assert_eq!(
        parse(GITHUB_BAD_REFRESH).unwrap_err(),
        TokenResponseError::Refused(ProviderError::BadRefreshToken)
    );
    assert_eq!(
        parse(GOOGLE_INVALID_GRANT).unwrap_err(),
        TokenResponseError::Refused(ProviderError::InvalidGrant)
    );
    let both = r#"{"error":"bad_verification_code","access_token":"ghu_x","expires_in":28800}"#;
    assert_eq!(
        parse(both).unwrap_err(),
        TokenResponseError::Refused(ProviderError::Other("bad_verification_code".to_owned()))
    );
}

#[test]
fn an_error_code_outside_rfc_6749s_characters_is_not_kept() {
    [r#"{"error":"bad\u0001code"}"#, r#"{"error":""}"#, r#"{"error":"café"}"#]
        .into_iter()
        .for_each(|body| {
            assert_eq!(
                parse(body).unwrap_err(),
                TokenResponseError::Refused(ProviderError::Unreadable),
                "{body}"
            )
        });
    let long = format!(r#"{{"error":"{}"}}"#, "x".repeat(65));
    assert_eq!(parse(&long).unwrap_err(), TokenResponseError::Refused(ProviderError::Unreadable));
    assert_eq!(ProviderError::from_code("access_denied").to_string(), "access_denied");
    assert_eq!(ProviderError::Unreadable.to_string(), "an unreadable error code");
}

#[test]
fn an_access_token_and_expires_in_are_required() {
    assert_eq!(
        parse(r#"{"expires_in":3599}"#).unwrap_err(),
        TokenResponseError::Missing("access_token")
    );
    assert_eq!(
        parse(r#"{"access_token":"ya29.x"}"#).unwrap_err(),
        TokenResponseError::Missing("expires_in")
    );
}

#[test]
fn expires_in_is_bounded() {
    assert_eq!(
        parse(r#"{"access_token":"ya29.x","expires_in":0}"#).unwrap_err(),
        TokenResponseError::ExpiresIn(0)
    );
    let over = MAX_EXPIRES_IN + 1;
    assert_eq!(
        parse(&format!(r#"{{"access_token":"ya29.x","expires_in":{over}}}"#)).unwrap_err(),
        TokenResponseError::ExpiresIn(over)
    );
    let at_max = parse(&format!(r#"{{"access_token":"ya29.x","expires_in":{MAX_EXPIRES_IN}}}"#)).unwrap();
    assert_eq!(at_max.expires_in(), Duration::from_secs(MAX_EXPIRES_IN));
    assert_eq!(
        parse(r#"{"access_token":"ya29.x","expires_in":-1}"#).unwrap_err(),
        TokenResponseError::Malformed
    );
}

#[test]
fn an_oversized_body_or_field_is_refused() {
    let padding = " ".repeat(MAX_RESPONSE_LEN);
    assert_eq!(
        parse(&format!("{GOOGLE_REFRESH}{padding}")).unwrap_err(),
        TokenResponseError::TooLong
    );
    let token = "t".repeat(crate::MAX_SECRET_LEN + 1);
    let body = format!(r#"{{"access_token":"{token}","expires_in":3599}}"#);
    assert_eq!(
        parse(&body).unwrap_err(),
        TokenResponseError::Field(OAuthFieldError::TooLong {
            field: OAuthField::AccessToken,
            max: crate::MAX_SECRET_LEN
        })
    );
    let body = format!(r#"{{"access_token":"ya29.x","expires_in":3599,"id_token":"{token}"}}"#);
    assert!(matches!(
        parse(&body).unwrap_err(),
        TokenResponseError::Field(OAuthFieldError::TooLong {
            field: OAuthField::IdToken,
            ..
        })
    ));
    let scope = "s".repeat(crate::MAX_TEXT_LEN + 1);
    let body = format!(r#"{{"access_token":"ya29.x","expires_in":3599,"scope":"{scope}"}}"#);
    assert!(matches!(
        parse(&body).unwrap_err(),
        TokenResponseError::Field(OAuthFieldError::TooLong { .. })
    ));
}

#[test]
fn a_body_that_is_not_one_token_object_is_malformed() {
    [
        "",
        "not json",
        r#"["ya29.x", 3599]"#,
        r#"{"access_token":"ya29.x","expires_in":3599"#,
        r#"{"access_token":"ya29.x","expires_in":3599} {}"#,
        r#"{"access_token":"ya29.x","access_token":"ya29.y","expires_in":3599}"#,
        r#"{"access_token":5,"expires_in":3599}"#,
        r#"{"access_token":"ya29.x","expires_in":"3599"}"#,
        r#"{"access_token":"ya29.x","expires_in":3599.5}"#,
        r#"{"error":5}"#,
    ]
    .into_iter()
    .for_each(|body| assert_eq!(parse(body).unwrap_err(), TokenResponseError::Malformed, "{body}"));
}

#[test]
fn a_token_the_json_escapes_is_refused_without_echoing_it() {
    let body = r#"{"access_token":"ya29.QZJW\/x","expires_in":3599}"#;
    let err = parse(body).unwrap_err();
    assert_eq!(err, TokenResponseError::Malformed);
    assert!(!format!("{err} {err:?}").contains("QZJW"));
}

#[test]
fn a_control_character_in_a_token_is_refused() {
    // JSON can't carry an ASCII control character unescaped, and an escaped token is refused, so DEL and C1 controls,
    // which JSON leaves unescaped, are the ones that reach the field rules.
    let body = "{\"access_token\":\"ya29.x\",\"expires_in\":3599,\"refresh_token\":\"1//\u{7f}\"}";
    assert_eq!(
        parse(body).unwrap_err(),
        TokenResponseError::Field(OAuthFieldError::ControlChar(OAuthField::RefreshToken))
    );
}

#[test]
fn a_scope_rfc_6749_does_not_allow_is_refused() {
    let body = r#"{"access_token":"ya29.x","expires_in":3599,"scope":"openid café"}"#;
    assert_eq!(parse(body).unwrap_err(), TokenResponseError::Field(OAuthFieldError::ScopeChar));
}

#[test]
fn missing_scopes_are_the_requested_ones_not_granted() {
    let requested = scopes(&[
        "https://www.googleapis.com/auth/calendar.events",
        "https://www.googleapis.com/auth/gmail.send",
    ]);
    let missing = parse(GOOGLE_REFRESH).unwrap().missing_scopes(&requested);
    assert_eq!(
        missing,
        vec![&"https://www.googleapis.com/auth/calendar.events".parse::<Scope>().unwrap()]
    );
    let granted_all = parse(GOOGLE_CODE_REDEMPTION).unwrap();
    assert!(
        granted_all
            .missing_scopes(&scopes(&["https://www.googleapis.com/auth/gmail.send"]))
            .is_empty()
    );
}

#[test]
fn an_absent_scope_field_grants_every_requested_scope() {
    let response = parse(r#"{"access_token":"ya29.x","expires_in":3599}"#).unwrap();
    assert_eq!(response.scope(), None);
    assert!(response.missing_scopes(&scopes(&["openid", "email"])).is_empty());
}

#[test]
fn an_empty_scope_field_grants_none() {
    let response = parse(GITHUB_REFRESH).unwrap();
    assert_eq!(response.missing_scopes(&scopes(&["repo"])).len(), 1);
}
