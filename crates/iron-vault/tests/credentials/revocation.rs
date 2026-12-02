// SPDX-License-Identifier: MPL-2.0
//! Best-effort revocation of an abandoned grant (design/oauth.md § Removal, § Login step 7), against a test provider:
//! `rm` of an account record and a login to another account or client revoke the old grant once the change is written;
//! a login that ends after its account is verified revokes the new one, unless a record holds that account with that
//! client. A `none` definition gets a notice instead, and a failed revocation is a notice and an audit event, never a
//! failed command. A change that commits but does not settle in Ready sends nothing and tells the owner to revoke. The
//! same account through the same client is never revoked.

use crate::common;

use std::fs;
use std::sync::Arc;

use common::approval_harness::{
    APPROVAL_PASSPHRASE, Captured, Exchanged, Fixture, WRONG_PASSPHRASE, assert_audit_record, captured_logs, converse, error_code, send,
    serve_admin_with,
};
use iron_vault::admin::dispatch::Handlers;
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, Frame, LoginOutcome};
use iron_vault::admin::server::Limits;
use iron_vault::service_context::ServiceContext;
use iron_vault::service_state::ServiceState;
use iron_vault_policy::ProviderDefinition;
use iron_vault_store::StoreFs;
use tokio::net::UnixStream;

use super::login::{
    CLIENT_ID, CLIENT_SECRET, GMAIL, OTHER_CLIENT_ID, OTHER_CLIENT_SECRET, Provider, REFRESH_TOKEN, assert_no_login_secret, consented,
    enroll, enroll_as, events_for, google_answer, google_claims, jwt, login, record_named, run, run_present, token_answer,
};

const NAOMI: &str = "naomi@example.com";
const AMOS: &str = "amos@example.com";
/// The refresh token of a second account's grant, told apart from [`REFRESH_TOKEN`] in the revocation request.
const AMOS_REFRESH: &str = "AMOS-REFRESH-5e21c4";

/// Google's answer for Amos, issued to the client ID `audience`, whose grant carries [`AMOS_REFRESH`].
fn amos_answer(audience: &str) -> String {
    let mut claims = google_claims(AMOS, audience);
    claims["sub"] = "2222".into();
    let scope = format!("{GMAIL} openid https://www.googleapis.com/auth/userinfo.email");
    let mut answer: serde_json::Value = serde_json::from_str(&token_answer(Some(&scope), Some(jwt(&claims)))).unwrap();
    answer["refresh_token"] = AMOS_REFRESH.into();
    answer.to_string()
}

/// A ready service with the client record `google_client` and the account record `credential` signed in as Naomi.
async fn signed_in(fixture: &Fixture, credential: &str) -> Arc<ServiceContext> {
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), google_answer(NAOMI), String::new()).await;
    let first = login(credential, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);
    assert_eq!(
        run(&service, &provider, first, Some(consented)).await.result().outcome,
        LoginOutcome::Added
    );
    service
}

/// Runs `rm credential`, answering owner presence with the approval passphrase, its provider requests going to `provider`.
pub(super) async fn rm<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    provider: &Provider,
    credential: &str,
) -> Exchanged {
    let handlers = Handlers::for_service(service).with_provider_clients(service, provider.clients());
    let (path, stop) = serve_admin_with(service, handlers, Limits::default());
    let mut stream = UnixStream::connect(path).await.unwrap();
    let request = AdminRequest::Rm {
        name: credential.to_owned(),
    };
    send(&mut stream, &Frame::Request(request)).await;
    let exchanged = converse(&mut stream, &[APPROVAL_PASSPHRASE]).await;
    let _ = stop.send(());
    exchanged
}

/// Edits the approved config on disk, so its signature no longer matches and the config check after the next vault
/// change fails: the change commits but does not settle in Ready.
fn break_config(fixture: &Fixture) {
    let config = fixture.path("etc/config.toml");
    let edited = format!("{}\n# edited after approval\n", fs::read_to_string(&config).unwrap());
    fs::write(&config, edited).unwrap();
}

/// Checks that the owner was told to revoke Naomi's grant, and `credential.revoke-failed` logged `not_serving`.
fn assert_told_not_serving(logs: &Captured, credential: &str, notices: &str) {
    let told = "the revocation failed (not_serving): revoke the app's access for naomi@example.com";
    assert!(notices.contains(told), "{notices}");
    let event = one_event(
        logs,
        "credential.revoke-failed",
        credential,
        "WARN",
        &["credential", "client", "failure"],
    );
    assert_eq!(
        (event["failure"].as_str(), event["client"].as_str()),
        (Some("not_serving"), Some("google_client"))
    );
    assert!(events_for(logs, "credential.revoked", credential).is_empty());
    assert_no_secret(logs, notices);
}

/// Checks that one revocation request carried `token` and authenticated as the client with `id` and `secret`, whose
/// definition's `client_secret_post` puts both in the form and nothing in an `Authorization` header.
pub(super) fn assert_revoked_token(provider: &Provider, token: &str, (id, secret): (&str, &str)) {
    let revocations = provider.revocations();
    let [request] = revocations.as_slice() else {
        panic!("expected one revocation request: {revocations:?}");
    };
    let fields = url::form_urlencoded::parse(&request.body).into_owned().collect::<Vec<_>>();
    let expected = [
        ("token", token),
        ("token_type_hint", "refresh_token"),
        ("client_id", id),
        ("client_secret", secret),
    ];
    assert_eq!(fields, expected.map(|(key, value)| (key.to_owned(), value.to_owned())));
    assert!(
        request.headers().iter().all(|(name, _)| name != "authorization"),
        "{}",
        request.head
    );
}

/// The one `event` about `credential`, checked to carry exactly `own` at `level`.
fn one_event(logs: &Captured, event: &str, credential: &str, level: &str, own: &[&str]) -> serde_json::Value {
    let events = events_for(logs, event, credential);
    let [event] = events.as_slice() else {
        panic!("expected one {event} event for {credential}: {}", logs.text());
    };
    assert_audit_record(event, level, own);
    event.clone()
}

fn assert_no_revocation_event(logs: &Captured, credential: &str) {
    ["credential.revoked", "credential.revoke-failed"]
        .iter()
        .for_each(|event| assert!(events_for(logs, event, credential).is_empty(), "{}", logs.text()));
}

/// No refresh token or client secret reaches the log or the owner.
fn assert_no_secret(logs: &Captured, shown: &str) {
    let text = logs.text();
    [REFRESH_TOKEN, AMOS_REFRESH, CLIENT_SECRET, OTHER_CLIENT_SECRET]
        .iter()
        .for_each(|secret| {
            assert!(!text.contains(secret), "{secret} reached the log:\n{text}");
            assert!(!shown.contains(secret), "{secret} was shown:\n{shown}");
        });
}

/// A made-up token that [`UNREADABLE_ERROR`] carries, which must reach nothing the service shows or logs.
const BODY_TOKEN: &str = "BODY-TOKEN-71be0c93";
/// A revocation answer whose `error` isn't a string, with [`BODY_TOKEN`] as a field's name and as two fields' values.
const UNREADABLE_ERROR: &str = r#"{"error":5,"BODY-TOKEN-71be0c93":1,"access_token":"BODY-TOKEN-71be0c93","x":["BODY-TOKEN-71be0c93"]}"#;

/// Checks that the owner was told to revoke `account`'s grant, `credential.revoke-failed` logged `refused` under
/// status 200 and nothing logged `credential.revoked`, and that nothing from [`UNREADABLE_ERROR`] was shown or logged.
fn assert_told_refused(logs: &Captured, credential: &str, account: &str, shown: &str) {
    let told = format!("the revocation failed (refused): revoke the app's access for {account}");
    assert!(shown.contains(&told), "{shown}");
    let own = ["credential", "client", "failure", "provider_status"];
    let event = one_event(logs, "credential.revoke-failed", credential, "WARN", &own);
    assert_eq!(
        (event["failure"].as_str(), event["provider_status"].as_u64()),
        (Some("refused"), Some(200))
    );
    assert!(events_for(logs, "credential.revoked", credential).is_empty());
    assert!(UNREADABLE_ERROR.contains(BODY_TOKEN));
    assert!(!shown.contains(BODY_TOKEN), "{shown}");
    assert!(!logs.text().contains(BODY_TOKEN), "{}", logs.text());
    assert_no_secret(logs, shown);
}

#[tokio::test]
async fn rm_of_an_account_record_revokes_its_grant_after_the_removal() {
    const CREDENTIAL: &str = "gmail_rm_revoked";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let provider = Provider::start(fixture.ca(), String::new(), String::new()).await;

    let removed = rm(&service, &provider, CREDENTIAL).await;

    assert!(matches!(removed.response, AdminResponse::Success), "{removed:?}");
    assert!(record_named(&fixture, CREDENTIAL).is_none());
    assert_revoked_token(&provider, REFRESH_TOKEN, (CLIENT_ID, CLIENT_SECRET));
    let requests = provider.requests();
    assert_eq!(requests[0].server_name.as_deref(), Some("oauth2.googleapis.com"));
    assert!(
        removed.notices.contains("revoked the grant of naomi@example.com"),
        "{}",
        removed.notices
    );
    let event = one_event(&logs, "credential.revoked", CREDENTIAL, "INFO", &["credential", "client"]);
    assert_eq!(event["client"], "google_client");
    assert_eq!(service.state().await, ServiceState::Ready);
    assert_no_secret(&logs, &removed.notices);
}

#[tokio::test]
async fn a_refused_revocation_still_answers_rm_with_success() {
    const CREDENTIAL: &str = "gmail_rm_refused";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let refusal = r#"{"error":"unsupported_token_type"}"#.to_owned();
    let provider = Provider::start_revoking(fixture.ca(), String::new(), String::new(), refusal).await;

    let removed = rm(&service, &provider, CREDENTIAL).await;

    assert!(matches!(removed.response, AdminResponse::Success), "{removed:?}");
    assert!(record_named(&fixture, CREDENTIAL).is_none());
    assert_revoked_token(&provider, REFRESH_TOKEN, (CLIENT_ID, CLIENT_SECRET));
    let told = "the revocation failed (refused): revoke the app's access for naomi@example.com";
    assert!(removed.notices.contains(told), "{}", removed.notices);
    let own = ["credential", "client", "failure", "provider_status"];
    let event = one_event(&logs, "credential.revoke-failed", CREDENTIAL, "WARN", &own);
    assert_eq!(
        (event["failure"].as_str(), event["provider_status"].as_u64()),
        (Some("refused"), Some(200))
    );
    assert!(events_for(&logs, "credential.revoked", CREDENTIAL).is_empty());
    assert_no_secret(&logs, &removed.notices);
}

#[tokio::test]
async fn rm_answered_by_an_error_that_is_not_a_string_tells_the_owner_to_revoke() {
    const CREDENTIAL: &str = "gmail_rm_error_number";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let provider = Provider::start_revoking(fixture.ca(), String::new(), String::new(), UNREADABLE_ERROR.to_owned()).await;

    let removed = rm(&service, &provider, CREDENTIAL).await;

    assert!(matches!(removed.response, AdminResponse::Success), "{removed:?}");
    assert!(record_named(&fixture, CREDENTIAL).is_none());
    assert_revoked_token(&provider, REFRESH_TOKEN, (CLIENT_ID, CLIENT_SECRET));
    assert_told_refused(&logs, CREDENTIAL, NAOMI, &format!("{removed:?}"));
}

#[tokio::test]
async fn rm_answered_by_a_json_object_cut_short_tells_the_owner_the_answer_was_unparseable() {
    const CREDENTIAL: &str = "gmail_rm_cut_short";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let cut_short = UNREADABLE_ERROR.trim_end_matches('}').to_owned();
    let provider = Provider::start_revoking(fixture.ca(), String::new(), String::new(), cut_short).await;

    let removed = rm(&service, &provider, CREDENTIAL).await;

    assert!(matches!(removed.response, AdminResponse::Success), "{removed:?}");
    let shown = format!("{removed:?}");
    let told = "the revocation failed (unparseable): revoke the app's access for naomi@example.com";
    assert!(shown.contains(told), "{shown}");
    let own = ["credential", "client", "failure", "provider_status"];
    let event = one_event(&logs, "credential.revoke-failed", CREDENTIAL, "WARN", &own);
    assert_eq!(
        (event["failure"].as_str(), event["provider_status"].as_u64()),
        (Some("unparseable"), Some(200))
    );
    assert!(events_for(&logs, "credential.revoked", CREDENTIAL).is_empty());
    assert!(!shown.contains(BODY_TOKEN) && !logs.text().contains(BODY_TOKEN), "{shown}");
    assert_no_secret(&logs, &shown);
}

#[tokio::test]
async fn rm_of_a_github_app_account_tells_the_owner_to_revoke_at_the_provider() {
    const CREDENTIAL: &str = "github_rm_manual";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "github_client", ProviderDefinition::shipped("github-app").unwrap()).await;
    let user = r#"{"login":"octocat","id":583231,"name":"The Octocat"}"#.to_owned();
    let provider = Provider::start(fixture.ca(), token_answer(Some(""), None), user).await;
    let request = login(CREDENTIAL, "github_client", &[], "api.github.com", "OctoCat");
    run(&service, &provider, request, Some(consented)).await.result();
    let sent = provider.requests().len();

    let removed = rm(&service, &provider, CREDENTIAL).await;

    assert!(matches!(removed.response, AdminResponse::Success), "{removed:?}");
    let told = "this provider has no revocation endpoint: revoke the app's access for octocat";
    assert!(removed.notices.contains(told), "{}", removed.notices);
    assert_eq!(provider.requests().len(), sent, "a `none` definition sends no revocation request");
    assert_no_revocation_event(&logs, CREDENTIAL);
}

#[tokio::test]
async fn rm_that_does_not_settle_in_ready_tells_the_owner_to_revoke() {
    const CREDENTIAL: &str = "gmail_rm_not_serving";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let provider = Provider::start(fixture.ca(), String::new(), String::new()).await;
    break_config(&fixture);

    let removed = rm(&service, &provider, CREDENTIAL).await;

    assert_eq!(error_code(&removed.response), ErrorCode::CommittedNotActive, "{removed:?}");
    assert_ne!(service.state().await, ServiceState::Ready);
    assert!(record_named(&fixture, CREDENTIAL).is_none());
    assert!(provider.requests().is_empty(), "{:?}", provider.requests());
    assert_told_not_serving(&logs, CREDENTIAL, &removed.notices);
}

#[tokio::test]
async fn a_login_to_another_account_revokes_the_old_grant_once_written() {
    const CREDENTIAL: &str = "gmail_changed_revoked";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let provider = Provider::start(fixture.ca(), amos_answer(CLIENT_ID), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", AMOS);

    let logged_in = run_present(&service, &provider, again, APPROVAL_PASSPHRASE).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::AccountChanged, "{logged_in:?}");
    assert_revoked_token(&provider, REFRESH_TOKEN, (CLIENT_ID, CLIENT_SECRET));
    one_event(&logs, "credential.revoked", CREDENTIAL, "INFO", &["credential", "client"]);
    assert_no_secret(&logs, &logged_in.notices);
}

#[tokio::test]
async fn a_login_whose_old_grants_revocation_is_answered_by_an_error_that_is_not_a_string_tells_the_owner_to_revoke() {
    const CREDENTIAL: &str = "gmail_changed_error_number";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let provider = Provider::start_revoking(fixture.ca(), amos_answer(CLIENT_ID), String::new(), UNREADABLE_ERROR.to_owned()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", AMOS);

    let logged_in = run_present(&service, &provider, again, APPROVAL_PASSPHRASE).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::AccountChanged, "{logged_in:?}");
    assert_revoked_token(&provider, REFRESH_TOKEN, (CLIENT_ID, CLIENT_SECRET));
    assert_told_refused(&logs, CREDENTIAL, NAOMI, &logged_in.shown());
}

#[tokio::test]
async fn a_login_to_another_account_that_does_not_settle_in_ready_tells_the_owner_to_revoke() {
    const CREDENTIAL: &str = "gmail_changed_not_serving";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let provider = Provider::start(fixture.ca(), amos_answer(CLIENT_ID), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", AMOS);
    break_config(&fixture);

    let logged_in = run_present(&service, &provider, again, APPROVAL_PASSPHRASE).await;

    assert_eq!(logged_in.error(), ErrorCode::CommittedNotActive, "{logged_in:?}");
    assert_ne!(service.state().await, ServiceState::Ready);
    assert!(provider.revocations().is_empty(), "{:?}", provider.requests());
    assert_told_not_serving(&logs, CREDENTIAL, &logged_in.notices);
}

#[tokio::test]
async fn a_login_through_another_client_revokes_the_old_grant_with_the_old_client() {
    const CREDENTIAL: &str = "gmail_client_revoked";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let google = ProviderDefinition::shipped("google").unwrap();
    enroll_as(&service, "google_other", google, (OTHER_CLIENT_ID, OTHER_CLIENT_SECRET)).await;
    let provider = Provider::start(fixture.ca(), amos_answer(OTHER_CLIENT_ID), String::new()).await;
    let again = login(CREDENTIAL, "google_other", &[GMAIL], "gmail.googleapis.com", AMOS);

    let logged_in = run_present(&service, &provider, again, APPROVAL_PASSPHRASE).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::AccountChanged, "{logged_in:?}");
    assert_revoked_token(&provider, REFRESH_TOKEN, (CLIENT_ID, CLIENT_SECRET));
    let event = one_event(&logs, "credential.revoked", CREDENTIAL, "INFO", &["credential", "client"]);
    assert_eq!(event["client"], "google_client");
    assert_no_secret(&logs, &logged_in.shown());
    assert_no_login_secret(&logged_in, &logs, &provider);
}

#[tokio::test]
async fn another_account_refused_at_owner_presence_revokes_the_new_grant() {
    const CREDENTIAL: &str = "gmail_presence_revoked";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let before = record_named(&fixture, CREDENTIAL).unwrap().id();
    let provider = Provider::start(fixture.ca(), amos_answer(CLIENT_ID), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", AMOS);

    let logged_in = run_present(&service, &provider, again, WRONG_PASSPHRASE).await;

    assert_eq!(logged_in.error(), ErrorCode::ApprovalDenied, "{logged_in:?}");
    assert_eq!(record_named(&fixture, CREDENTIAL).unwrap().id(), before);
    assert_revoked_token(&provider, AMOS_REFRESH, (CLIENT_ID, CLIENT_SECRET));
    one_event(&logs, "credential.revoked", CREDENTIAL, "INFO", &["credential", "client"]);
    assert_no_secret(&logs, &logged_in.notices);
}

#[tokio::test]
async fn a_login_that_ends_after_redemption_revokes_the_new_grant() {
    const CREDENTIAL: &str = "gmail_mismatch_revoked";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), amos_answer(CLIENT_ID), String::new()).await;
    let request = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    assert_eq!(logged_in.error(), ErrorCode::AccountMismatch, "{logged_in:?}");
    assert_revoked_token(&provider, AMOS_REFRESH, (CLIENT_ID, CLIENT_SECRET));
    assert!(
        logged_in.notices.contains("revoked the grant of amos@example.com"),
        "{}",
        logged_in.notices
    );
    one_event(&logs, "credential.revoked", CREDENTIAL, "INFO", &["credential", "client"]);
    assert_no_secret(&logs, &logged_in.notices);
}

#[tokio::test]
async fn an_ended_login_answered_by_an_error_that_is_not_a_string_keeps_its_own_error_and_tells_the_owner_to_revoke() {
    const CREDENTIAL: &str = "gmail_mismatch_error_number";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start_revoking(fixture.ca(), amos_answer(CLIENT_ID), String::new(), UNREADABLE_ERROR.to_owned()).await;
    let request = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    assert_eq!(logged_in.error(), ErrorCode::AccountMismatch, "{logged_in:?}");
    assert_revoked_token(&provider, AMOS_REFRESH, (CLIENT_ID, CLIENT_SECRET));
    assert_told_refused(&logs, CREDENTIAL, AMOS, &logged_in.shown());
}

#[tokio::test]
async fn the_same_account_through_the_same_client_is_never_revoked() {
    const CREDENTIAL: &str = "gmail_same_kept";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, CREDENTIAL).await;
    let provider = Provider::start(fixture.ca(), google_answer(NAOMI), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);
    assert_eq!(
        run(&service, &provider, again, Some(consented)).await.result().outcome,
        LoginOutcome::SameAccount
    );
    // Widened, so it needs owner presence, which is refused: the new grant may be the one the record holds.
    let drive = "https://www.googleapis.com/auth/drive.readonly";
    let widened = login(CREDENTIAL, "google_client", &[GMAIL, drive], "gmail.googleapis.com", NAOMI);
    let scope = format!("{GMAIL} {drive} openid");
    let answer = token_answer(Some(&scope), Some(jwt(&google_claims(NAOMI, CLIENT_ID))));
    let widening = Provider::start(fixture.ca(), answer, String::new()).await;

    let refused = run_present(&service, &widening, widened, WRONG_PASSPHRASE).await;

    assert_eq!(refused.error(), ErrorCode::ApprovalDenied, "{refused:?}");
    assert!(provider.revocations().is_empty() && widening.revocations().is_empty());
    assert_no_revocation_event(&logs, CREDENTIAL);
}

#[tokio::test]
async fn a_failed_login_for_an_account_a_record_holds_with_its_client_is_not_revoked() {
    const HOLDER: &str = "gmail_holder";
    const CREDENTIAL: &str = "gmail_mismatch_kept";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = signed_in(&fixture, HOLDER).await;
    let provider = Provider::start(fixture.ca(), google_answer(NAOMI), String::new()).await;
    let request = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", AMOS);

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    assert_eq!(logged_in.error(), ErrorCode::AccountMismatch, "{logged_in:?}");
    assert!(provider.revocations().is_empty(), "{:?}", provider.requests());
    assert_no_revocation_event(&logs, CREDENTIAL);
    assert!(record_named(&fixture, HOLDER).is_some());
}
