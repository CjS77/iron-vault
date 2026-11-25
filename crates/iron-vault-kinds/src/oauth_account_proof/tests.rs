// SPDX-License-Identifier: MPL-2.0
//! The `id_token` and `userinfo` account mechanisms, with claims shaped like Google's and an answer like GitHub's `/user`.

use std::time::Duration;

use super::*;
use crate::{MAX_TEXT_LEN, OAuthField};

const CLIENT_ID: &str = "123.apps.googleusercontent.com";
const EXP: u64 = 1_700_003_600;

fn issuers() -> BTreeSet<String> {
    ["https://accounts.google.com", "accounts.google.com"].map(str::to_owned).into()
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn jwt(claims: &str) -> String {
    format!("eyJhbGciOiJSUzI1NiIsImtpZCI6IjEifQ.{}.c2lnbmF0dXJl", URL_SAFE_NO_PAD.encode(claims))
}

fn google_claims() -> String {
    format!(
        r#"{{"iss":"https://accounts.google.com","azp":"{CLIENT_ID}","aud":"{CLIENT_ID}","sub":"110169484474386276334",
        "email":"naomi@example.com","email_verified":true,"at_hash":"HK6E_P6Dh8Y93mRNtsDB1Q","iat":1700000000,"exp":{EXP}}}"#
    )
}

fn response(id_token: Option<&str>) -> TokenResponse {
    let id_token = id_token.map_or(String::new(), |token| format!(r#","id_token":"{token}""#));
    TokenResponse::parse(format!(r#"{{"access_token":"ya29.x","expires_in":3599{id_token}}}"#).as_bytes()).unwrap()
}

fn verify(claims: &str, now: u64) -> Result<VerifiedAccount, AccountProofError> {
    verify_id_token(&response(Some(&jwt(claims))), &issuers(), CLIENT_ID, at(now))
}

#[test]
fn a_google_id_token_proves_the_account() {
    let account = verify(&google_claims(), EXP - 3600).unwrap();
    assert_eq!(account.issuer(), "https://accounts.google.com");
    assert_eq!(account.subject(), "110169484474386276334");
    assert_eq!(account.display_name(), "naomi@example.com");
}

#[test]
fn an_audience_array_must_contain_the_client_id() {
    let many = google_claims().replace(&format!(r#""aud":"{CLIENT_ID}""#), &format!(r#""aud":["other","{CLIENT_ID}"]"#));
    assert!(verify(&many, EXP - 1).is_ok());
    let without = google_claims().replace(&format!(r#""aud":"{CLIENT_ID}""#), r#""aud":["other"]"#);
    assert_eq!(verify(&without, EXP - 1).unwrap_err(), AccountProofError::Audience);
}

#[test]
fn a_token_for_another_client_is_refused() {
    let claims = google_claims().replace(&format!(r#""aud":"{CLIENT_ID}""#), r#""aud":"456.apps.googleusercontent.com""#);
    assert_eq!(verify(&claims, EXP - 1).unwrap_err(), AccountProofError::Audience);
}

#[test]
fn an_expired_token_is_refused() {
    assert_eq!(verify(&google_claims(), EXP).unwrap_err(), AccountProofError::Expired);
    assert_eq!(verify(&google_claims(), EXP + 1).unwrap_err(), AccountProofError::Expired);
    assert!(verify(&google_claims(), EXP - 1).is_ok());
}

#[test]
fn an_unverified_or_absent_email_is_refused() {
    let unverified = google_claims().replace(r#""email_verified":true"#, r#""email_verified":false"#);
    assert_eq!(verify(&unverified, EXP - 1).unwrap_err(), AccountProofError::EmailUnverified);
    let unstated = google_claims().replace(r#""email_verified":true,"#, "");
    assert_eq!(verify(&unstated, EXP - 1).unwrap_err(), AccountProofError::EmailUnverified);
    let no_email = google_claims().replace(r#""email":"naomi@example.com","#, "");
    assert_eq!(verify(&no_email, EXP - 1).unwrap_err(), AccountProofError::NoEmail);
}

#[test]
fn an_issuer_the_definition_does_not_name_is_refused() {
    let claims = google_claims().replace("https://accounts.google.com", "https://evil.example");
    assert_eq!(verify(&claims, EXP - 1).unwrap_err(), AccountProofError::Issuer);
}

#[test]
fn a_response_without_an_id_token_is_refused() {
    assert_eq!(
        verify_id_token(&response(None), &issuers(), CLIENT_ID, at(EXP - 1)).unwrap_err(),
        AccountProofError::NoIdToken
    );
}

#[test]
fn a_token_that_is_not_a_jwt_with_the_required_claims_is_malformed() {
    let payload = URL_SAFE_NO_PAD.encode(google_claims());
    [
        format!("a.{payload}"),
        format!("a.{payload}.b.c"),
        "a.!!!.b".to_owned(),
        format!("a.{}.b", URL_SAFE_NO_PAD.encode("not json")),
        format!("a.{payload}=.b"),
        jwt(&google_claims().replace(&format!(r#""exp":{EXP}"#), r#""exp":"soon""#)),
        jwt(&google_claims().replace(r#""sub":"110169484474386276334","#, "")),
        jwt(&google_claims().replace(r#""email_verified":true"#, r#""email_verified":"true""#)),
    ]
    .into_iter()
    .for_each(|token| {
        let result = verify_id_token(&response(Some(&token)), &issuers(), CLIENT_ID, at(EXP - 1));
        assert_eq!(result.unwrap_err(), AccountProofError::MalformedIdToken, "{token}");
    });
}

const GITHUB_USER: &str = r#"{"login":"octocat","id":583231,"node_id":"MDQ6VXNlcjU4MzIzMQ==","type":"User","site_admin":false,
"name":"The Octocat","plan":{"name":"free","collaborators":0},"emails":["a@example.com"]}"#;

fn github_url() -> ProviderEndpoint {
    "https://api.github.com/user".parse().unwrap()
}

fn userinfo(body: &str) -> Result<VerifiedAccount, AccountProofError> {
    read_userinfo(body.as_bytes(), &github_url(), "id", "login")
}

#[test]
fn a_github_user_answer_proves_the_account() {
    let account = userinfo(GITHUB_USER).unwrap();
    assert_eq!(account.issuer(), "https://api.github.com");
    assert_eq!(account.subject(), "583231");
    assert_eq!(account.display_name(), "octocat");
}

#[test]
fn a_string_subject_is_kept_as_written() {
    let account = userinfo(r#"{"id":"u-583231","login":"octocat"}"#).unwrap();
    assert_eq!(account.subject(), "u-583231");
}

#[test]
fn one_field_may_be_both_subject_and_display() {
    let account = read_userinfo(br#"{"login":"octocat"}"#, &github_url(), "login", "login").unwrap();
    assert_eq!((account.subject(), account.display_name()), ("octocat", "octocat"));
}

#[test]
fn a_missing_field_is_refused() {
    assert_eq!(
        userinfo(r#"{"login":"octocat"}"#).unwrap_err(),
        AccountProofError::Missing(AccountField::Subject)
    );
    assert_eq!(
        userinfo(r#"{"id":583231}"#).unwrap_err(),
        AccountProofError::Missing(AccountField::Display)
    );
    assert_eq!(
        userinfo(r#"{"user":{"id":583231,"login":"octocat"}}"#).unwrap_err(),
        AccountProofError::Missing(AccountField::Subject)
    );
}

#[test]
fn a_field_of_the_wrong_type_is_refused() {
    [
        r#"{"id":1.5,"login":"o"}"#,
        r#"{"id":-1,"login":"o"}"#,
        r#"{"id":true,"login":"o"}"#,
        r#"{"id":null,"login":"o"}"#,
    ]
    .into_iter()
    .for_each(|body| {
        assert_eq!(
            userinfo(body).unwrap_err(),
            AccountProofError::WrongType(AccountField::Subject),
            "{body}"
        )
    });
    assert_eq!(
        userinfo(r#"{"id":1,"login":7}"#).unwrap_err(),
        AccountProofError::WrongType(AccountField::Display)
    );
}

#[test]
fn an_answer_that_is_not_one_object_is_refused() {
    [
        "",
        "[]",
        r#"[{"id":1,"login":"o"}]"#,
        r#"{"id":1,"login":"o"} x"#,
        r#"{"id":1,"id":2,"login":"o"}"#,
        r#"{"id":1,"login":"o","login":"p"}"#,
        r#"{"id":1,"login":"o""#,
    ]
    .into_iter()
    .for_each(|body| assert_eq!(userinfo(body).unwrap_err(), AccountProofError::MalformedAnswer, "{body}"));
}

#[test]
fn an_oversized_answer_or_field_is_refused() {
    let padding = " ".repeat(MAX_RESPONSE_LEN);
    assert_eq!(
        userinfo(&format!("{GITHUB_USER}{padding}")).unwrap_err(),
        AccountProofError::TooLong
    );
    let login = "o".repeat(MAX_TEXT_LEN + 1);
    assert_eq!(
        userinfo(&format!(r#"{{"id":1,"login":"{login}"}}"#)).unwrap_err(),
        AccountProofError::Field(OAuthFieldError::TooLong {
            field: OAuthField::DisplayName,
            max: MAX_TEXT_LEN
        })
    );
    assert_eq!(
        userinfo(r#"{"id":"","login":"o"}"#).unwrap_err(),
        AccountProofError::Field(OAuthFieldError::Empty(OAuthField::Subject))
    );
}
