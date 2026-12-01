// SPDX-License-Identifier: MPL-2.0
//! `login` over an OAuth account record (design/oauth.md § Login steps 6 and 8): the same account replaces the record
//! with no owner presence; another account or client, or an added scope or origin, shows the change and needs owner
//! presence, and leaves the record as it was without it. A name holding another kind of record is refused, and `rm` and
//! `replace` refuse a client record an account record names, even one that needs login. A login whose name changed while
//! the owner was at the browser is refused before its code is redeemed, but a refresh in that time does not stop it. An
//! approval summary shows the verified account a route reaches through an account record.

use crate::common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::approval_harness::{
    APPROVAL_PASSPHRASE, Captured, Fixture, WRONG_PASSPHRASE, approve, captured_logs, converse, error_code, identity, send, serve_admin,
};
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, Frame, LoginOutcome, RequestedOrigin};
use iron_vault::service_context::ServiceContext;
use iron_vault::service_state::ServiceState;
use iron_vault::serving_snapshot::Admission;
use iron_vault::standing::Standing;
use iron_vault_kinds::{CredentialMaterial, OAuthAccount, OAuthClient, RefreshMarker, Scope, VerifiedAccount};
use iron_vault_policy::{CredentialKind, Port, ProviderDefinition};
use iron_vault_store::{CredentialRecord, OsFs, PermittedOrigins, RecordId, Vault};
use secrecy::{ExposeSecret, SecretString};
use tokio::net::UnixStream;

use super::login::{
    CLIENT_ID, CLIENT_SECRET, GMAIL, GOOGLE_GRANTED, LoggedIn, OTHER_CLIENT_ID, OTHER_CLIENT_SECRET, Provider, REFRESH_TOKEN,
    assert_account_record, assert_no_login_secret, consented, enroll, enroll_as, events_for, google_claims, jwt, logged_refusal, login,
    name, paste_prompt, record_named, records, refusal_label, run, run_held, run_present, token_answer,
};
use super::revocation::{assert_revoked_token, rm};

const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";
const NAOMI: &str = "naomi@example.com";
const AMOS: &str = "amos@example.com";
/// The refresh token another login, or a rotating refresh, gets while a login is held at its paste prompt.
const MEANWHILE_REFRESH: &str = "MEANWHILE-REFRESH-d41b07";

/// Google's answer for `email` with the subject `subject`, issued to the client ID `audience`, granting [`GMAIL`], the
/// scopes Google adds, and `extra`.
fn answer_for(email: &str, subject: &str, audience: &str, extra: &[&str]) -> String {
    let mut claims = google_claims(email, audience);
    claims["sub"] = subject.into();
    let scope = [GMAIL, "openid", "https://www.googleapis.com/auth/userinfo.email"]
        .iter()
        .chain(extra)
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    token_answer(Some(&scope), Some(jwt(&claims)))
}

fn naomi(extra: &[&str]) -> String {
    naomi_to(CLIENT_ID, extra)
}

/// [`naomi`]'s answer, issued to the client ID `audience`.
fn naomi_to(audience: &str, extra: &[&str]) -> String {
    answer_for(NAOMI, "108204268033311374519", audience, extra)
}

/// Enrolls the client record `google_other`, whose client ID and secret are not `google_client`'s.
async fn enroll_other(service: &Arc<ServiceContext>) -> RecordId {
    let google = ProviderDefinition::shipped("google").unwrap();
    enroll_as(service, "google_other", google, (OTHER_CLIENT_ID, OTHER_CLIENT_SECRET)).await
}

/// A ready service with the client record `google_client` and the account record `credential` signed in through it as
/// Naomi, granted `extra` beside [`GMAIL`].
pub(super) async fn signed_in(fixture: &Fixture, credential: &str, extra: &[&str]) -> (Arc<ServiceContext>, RecordId) {
    let service = fixture.ready().await;
    let client = enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), naomi(extra), String::new()).await;
    let scopes = [GMAIL].iter().chain(extra).copied().collect::<Vec<_>>();
    let first = login(credential, "google_client", &scopes, "gmail.googleapis.com", NAOMI);
    assert_eq!(
        run(&service, &provider, first, Some(consented)).await.result().outcome,
        LoginOutcome::Added
    );
    (service, client)
}

pub(super) fn account_record(fixture: &Fixture, credential: &str) -> CredentialRecord {
    record_named(fixture, credential).unwrap_or_else(|| panic!("no record {credential}"))
}

/// The outcome the last `credential.login` event for `credential` logged. The log is shared between tests, so each test
/// signs in under a name of its own.
fn logged_outcome(logs: &common::approval_harness::Captured, credential: &str) -> String {
    let events = events_for(logs, "credential.login", credential);
    events.last().expect("no login event")["login_outcome"].as_str().unwrap().to_owned()
}

fn asked_for_presence(logged_in: &LoggedIn) -> bool {
    logged_in.prompts.iter().any(|prompt| prompt.secret)
}

#[tokio::test]
async fn the_same_account_signed_in_again_replaces_the_record_without_presence() {
    const CREDENTIAL: &str = "gmail_same";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (service, client) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let before = account_record(&fixture, CREDENTIAL).id();
    let provider = Provider::start(fixture.ca(), naomi(&[]), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);

    let logged_in = run(&service, &provider, again, Some(consented)).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::SameAccount, "{logged_in:?}");
    assert_eq!(logged_in.prompts, [paste_prompt()]);
    assert_ne!(account_record(&fixture, CREDENTIAL).id(), before, "the record kept its ID");
    assert_account_record(&fixture, CREDENTIAL, client, &GOOGLE_GRANTED);
    assert_eq!(logged_outcome(&logs, CREDENTIAL), "same_account");
    assert_eq!(service.state().await, ServiceState::Ready);
    assert_no_login_secret(&logged_in, &logs, &provider);
}

#[tokio::test]
async fn another_account_with_owner_presence_replaces_the_record() {
    const CREDENTIAL: &str = "gmail_changed";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (service, client) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let provider = Provider::start(fixture.ca(), answer_for(AMOS, "2222", CLIENT_ID, &[]), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", AMOS);

    let logged_in = run_present(&service, &provider, again, APPROVAL_PASSPHRASE).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::AccountChanged, "{logged_in:?}");
    assert!(asked_for_presence(&logged_in));
    let shown = format!("account: {NAOMI} (issuer https://accounts.google.com, subject 108204268033311374519) -> {AMOS}");
    assert!(logged_in.notices.contains(&shown), "{}", logged_in.notices);
    assert!(
        logged_in.notices.contains("client: google_client -> google_client"),
        "{}",
        logged_in.notices
    );
    let record = account_record(&fixture, CREDENTIAL);
    let CredentialMaterial::OAuthAccount(account) = record.material() else {
        panic!("not an account record");
    };
    assert_eq!(account.account().subject(), "2222");
    assert_account_record(&fixture, CREDENTIAL, client, &GOOGLE_GRANTED);
    assert_eq!(logged_outcome(&logs, CREDENTIAL), "account_changed");
    // The owner was shown the vault change summary, but only `replace` and `rm` log it.
    assert!(
        logged_in.notices.contains(&format!("replace credential {CREDENTIAL}\n")),
        "{}",
        logged_in.notices
    );
    assert!(events_for(&logs, "credential.change-authorized", CREDENTIAL).is_empty());
    logs.assert_no_passphrase();
    assert_no_login_secret(&logged_in, &logs, &provider);
}

#[tokio::test]
async fn another_account_without_owner_presence_leaves_the_record_as_it_was() {
    const CREDENTIAL: &str = "gmail_refused";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (service, client) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let before = account_record(&fixture, CREDENTIAL);
    let provider = Provider::start(fixture.ca(), answer_for(AMOS, "2222", CLIENT_ID, &[]), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", AMOS);

    let logged_in = run_present(&service, &provider, again, WRONG_PASSPHRASE).await;

    assert_eq!(logged_in.error(), ErrorCode::ApprovalDenied, "{logged_in:?}");
    assert_eq!(account_record(&fixture, CREDENTIAL).id(), before.id());
    assert_account_record(&fixture, CREDENTIAL, client, &GOOGLE_GRANTED);
    assert_eq!(logged_refusal(&logs, CREDENTIAL), "approval_denied");
    assert_eq!(service.state().await, ServiceState::Ready);
    logs.assert_no_passphrase();
    assert_no_login_secret(&logged_in, &logs, &provider);
}

#[tokio::test]
async fn an_added_scope_needs_owner_presence() {
    const CREDENTIAL: &str = "gmail_scope_added";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (service, client) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let provider = Provider::start(fixture.ca(), naomi(&[DRIVE]), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL, DRIVE], "gmail.googleapis.com", NAOMI);

    let logged_in = run_present(&service, &provider, again, APPROVAL_PASSPHRASE).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::Widened, "{logged_in:?}");
    assert!(asked_for_presence(&logged_in));
    assert!(
        logged_in.notices.contains(&format!("added scopes: {DRIVE}\n")),
        "{}",
        logged_in.notices
    );
    assert!(logged_in.notices.contains("added origins: none\n"), "{}", logged_in.notices);
    let mut scopes = GOOGLE_GRANTED.to_vec();
    scopes.insert(0, DRIVE);
    assert_account_record(&fixture, CREDENTIAL, client, &scopes);
    assert_eq!(logged_outcome(&logs, CREDENTIAL), "widened");
}

#[tokio::test]
async fn a_removed_scope_needs_no_owner_presence() {
    const CREDENTIAL: &str = "gmail_scope_removed";
    let fixture = Fixture::new().await;
    let (service, client) = signed_in(&fixture, CREDENTIAL, &[DRIVE]).await;
    let provider = Provider::start(fixture.ca(), naomi(&[]), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);

    let logged_in = run(&service, &provider, again, Some(consented)).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::SameAccount, "{logged_in:?}");
    assert!(!asked_for_presence(&logged_in));
    assert_account_record(&fixture, CREDENTIAL, client, &GOOGLE_GRANTED);
}

/// A login to `credential` again as Naomi that adds the origin `www.googleapis.com`.
fn login_adding_origin(credential: &str) -> AdminRequest {
    let mut again = login(credential, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);
    let AdminRequest::Login { origins, .. } = &mut again else {
        unreachable!()
    };
    origins.push(RequestedOrigin {
        host: "www.googleapis.com".to_owned(),
        port: Port::HTTPS,
    });
    again
}

#[tokio::test]
async fn an_added_origin_needs_owner_presence() {
    const CREDENTIAL: &str = "gmail_origin_added";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let provider = Provider::start(fixture.ca(), naomi(&[]), String::new()).await;
    let again = login_adding_origin(CREDENTIAL);

    let logged_in = run_present(&service, &provider, again, APPROVAL_PASSPHRASE).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::Widened, "{logged_in:?}");
    assert!(logged_in.notices.contains("added scopes: none\n"), "{}", logged_in.notices);
    assert!(
        logged_in.notices.contains("added origins: www.googleapis.com:443\n"),
        "{}",
        logged_in.notices
    );
    let origins = account_record(&fixture, CREDENTIAL)
        .origins()
        .iter()
        .map(|(host, _)| host.to_string())
        .collect::<Vec<_>>();
    assert_eq!(origins, ["gmail.googleapis.com", "www.googleapis.com"]);
    assert_eq!(logged_outcome(&logs, CREDENTIAL), "widened");
}

#[tokio::test]
async fn another_client_needs_owner_presence() {
    const CREDENTIAL: &str = "gmail_client_changed";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let other = enroll_other(&service).await;
    let provider = Provider::start(fixture.ca(), naomi_to(OTHER_CLIENT_ID, &[]), String::new()).await;
    let again = login(CREDENTIAL, "google_other", &[GMAIL], "gmail.googleapis.com", NAOMI);

    let logged_in = run_present(&service, &provider, again, APPROVAL_PASSPHRASE).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::AccountChanged, "{logged_in:?}");
    assert!(
        logged_in.notices.contains("client: google_client -> google_other\n"),
        "{}",
        logged_in.notices
    );
    assert_account_record(&fixture, CREDENTIAL, other, &GOOGLE_GRANTED);
    assert_eq!(logged_outcome(&logs, CREDENTIAL), "account_changed");
    assert_no_login_secret(&logged_in, &logs, &provider);
}

/// The record ID, client, scopes and permitted origins of the one record file on disk named `credential`.
fn guarded(fixture: &Fixture, credential: &str) -> (RecordId, RecordId, BTreeSet<Scope>, PermittedOrigins) {
    let mut records = records(fixture);
    records.retain(|record| record.name().as_str() == credential);
    let [record] = records.as_slice() else {
        panic!("expected one record named {credential}: {records:?}");
    };
    let CredentialMaterial::OAuthAccount(account) = record.material() else {
        panic!("not an account record: {:?}", record.kind());
    };
    (record.id(), account.client(), account.scopes().clone(), record.origins().clone())
}

/// Runs `again` over `credential`, signed in through `google_client`, with the provider answering `answer`. Checks that
/// the owner was shown the `client`, `scopes` and `origins` it changes and refused at owner presence, and that the record
/// is as it was. Returns the provider.
async fn refused_at_presence(credential: &str, again: AdminRequest, answer: String, [client, scopes, origins]: [&str; 3]) -> Provider {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, credential, &[]).await;
    enroll_other(&service).await;
    let before = guarded(&fixture, credential);
    let provider = Provider::start(fixture.ca(), answer, String::new()).await;

    let logged_in = run_present(&service, &provider, again, WRONG_PASSPHRASE).await;

    assert_eq!(guarded(&fixture, credential), before, "the refused login changed the record");
    assert_eq!(logged_in.error(), ErrorCode::ApprovalDenied, "{logged_in:?}");
    let [paste, presence] = logged_in.prompts.as_slice() else {
        panic!("expected the paste prompt and the presence prompt: {logged_in:?}");
    };
    assert_eq!(*paste, paste_prompt());
    assert!(
        presence.secret && presence.label.starts_with("Approval passphrase for "),
        "{presence:?}"
    );
    let shown = format!("  client: google_client -> {client}\n  added scopes: {scopes}\n  added origins: {origins}\n");
    assert!(logged_in.notices.contains(&shown), "{}", logged_in.notices);
    assert_eq!(logged_refusal(&logs, credential), "approval_denied");
    assert_eq!(service.state().await, ServiceState::Ready);
    logs.assert_no_passphrase();
    assert_no_login_secret(&logged_in, &logs, &provider);
    provider
}

#[tokio::test]
async fn an_added_scope_without_owner_presence_leaves_the_record_as_it_was() {
    const CREDENTIAL: &str = "gmail_scope_refused";
    let again = login(CREDENTIAL, "google_client", &[GMAIL, DRIVE], "gmail.googleapis.com", NAOMI);

    let provider = refused_at_presence(CREDENTIAL, again, naomi(&[DRIVE]), ["google_client", DRIVE, "none"]).await;

    // The new tokens may belong to the grant the record still uses.
    assert!(provider.revocations().is_empty(), "{:?}", provider.revocations());
}

#[tokio::test]
async fn an_added_origin_without_owner_presence_leaves_the_record_as_it_was() {
    const CREDENTIAL: &str = "gmail_origin_refused";
    let again = login_adding_origin(CREDENTIAL);
    let shown = ["google_client", "none", "www.googleapis.com:443"];

    let provider = refused_at_presence(CREDENTIAL, again, naomi(&[]), shown).await;

    // The new tokens may belong to the grant the record still uses.
    assert!(provider.revocations().is_empty(), "{:?}", provider.revocations());
}

#[tokio::test]
async fn another_client_without_owner_presence_leaves_the_record_as_it_was() {
    const CREDENTIAL: &str = "gmail_client_refused";
    let again = login(CREDENTIAL, "google_other", &[GMAIL], "gmail.googleapis.com", NAOMI);

    // No record holds the account with `google_other`, so the new grant may be revoked.
    refused_at_presence(CREDENTIAL, again, naomi_to(OTHER_CLIENT_ID, &[]), ["google_other", "none", "none"]).await;
}

#[tokio::test]
async fn a_name_holding_another_kind_of_record_is_refused_before_any_notice() {
    const CREDENTIAL: &str = "static_key";
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let origins = PermittedOrigins::new([("gmail.googleapis.com".parse().unwrap(), Port::HTTPS)].into()).unwrap();
    let material = CredentialMaterial::Static {
        key: "static-secret".into(),
    };
    service.add_credential(name(CREDENTIAL), material, origins).await.unwrap();
    let provider = Provider::start(fixture.ca(), naomi(&[]), String::new()).await;
    let request = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    assert_eq!(logged_in.error(), ErrorCode::NameTaken, "{logged_in:?}");
    assert!(logged_in.notices.is_empty() && logged_in.prompts.is_empty(), "{logged_in:?}");
    assert!(provider.requests().is_empty());
}

/// Sends `request` on a new admin connection and returns the response, answering no prompt.
async fn unanswered(service: &Arc<ServiceContext>, request: AdminRequest) -> (AdminResponse, usize) {
    let (path, stop) = serve_admin(service);
    let mut stream = UnixStream::connect(path).await.unwrap();
    send(&mut stream, &Frame::Request(request)).await;
    let exchanged = converse(&mut stream, &[]).await;
    let _ = stop.send(());
    (exchanged.response, exchanged.prompts.len())
}

/// Checks that `rm` and `replace` of `google_client`, whose record ID is `client`, are refused before any prompt, naming
/// the account record `account`.
async fn assert_client_in_use(fixture: &Fixture, service: &Arc<ServiceContext>, client: RecordId, account: &str) {
    let replace = AdminRequest::Replace {
        name: "google_client".to_owned(),
        kind: CredentialKind::Static,
        origins: vec![RequestedOrigin {
            host: "oauth2.googleapis.com".to_owned(),
            port: Port::HTTPS,
        }],
    };
    let rm = AdminRequest::Rm {
        name: "google_client".to_owned(),
    };

    for request in [rm, replace] {
        let (response, prompts) = unanswered(service, request).await;
        assert_eq!(error_code(&response), ErrorCode::CredentialInUse, "{response:?}");
        let AdminResponse::Error { message, .. } = &response else {
            unreachable!()
        };
        assert!(message.contains(&format!("account record {account}")), "{message}");
        assert_eq!(prompts, 0);
    }
    assert_eq!(record_named(fixture, "google_client").unwrap().id(), client);
    assert_eq!(service.state().await, ServiceState::Ready);
}

#[tokio::test]
async fn rm_and_replace_refuse_a_client_record_an_account_record_names() {
    const CREDENTIAL: &str = "gmail_referencing";
    let fixture = Fixture::new().await;
    let (service, client) = signed_in(&fixture, CREDENTIAL, &[]).await;

    assert_client_in_use(&fixture, &service, client, CREDENTIAL).await;
}

/// Writes the client record `google_client` and, naming it, an account record `account` whose refresh marker is set, to
/// the vault on disk before the service starts. Returns the client record's ID.
pub(super) fn seed_needs_login(fixture: &Fixture, account: &str) -> RecordId {
    let lock = common::approval_harness::state_dir_lock(&fixture.path("state"));
    let (mut vault, _) = Vault::open(&lock, &OsFs, Arc::new(identity())).unwrap();
    let definition = ProviderDefinition::from_toml(ProviderDefinition::shipped("google").unwrap()).unwrap();
    let origins = PermittedOrigins::new(definition.endpoint_origins()).unwrap();
    let client = OAuthClient::new(CLIENT_ID.to_owned(), SecretString::from("seeded-client-secret"), definition).unwrap();
    let material = CredentialMaterial::OAuthClient(Box::new(client));
    let client = vault.add(&lock, &OsFs, name("google_client"), material, origins).unwrap().0;
    let verified = VerifiedAccount::new("https://accounts.google.com".to_owned(), "1".to_owned(), NAOMI.to_owned()).unwrap();
    let held = OAuthAccount::new("seeded-refresh".into(), client, BTreeSet::new(), verified, RefreshMarker::Set).unwrap();
    let origins = PermittedOrigins::new([("gmail.googleapis.com".parse().unwrap(), Port::HTTPS)].into()).unwrap();
    vault
        .add(&lock, &OsFs, name(account), CredentialMaterial::OAuthAccount(held), origins)
        .unwrap();
    client
}

#[tokio::test]
async fn rm_and_replace_refuse_a_client_record_an_account_record_that_needs_login_names() {
    const CREDENTIAL: &str = "gmail_needs_login";
    let fixture = Fixture::new().await;
    let client = seed_needs_login(&fixture, CREDENTIAL);
    let service = fixture.ready().await;
    let listed = service
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|listed| listed.name.as_str() == CREDENTIAL);
    assert!(
        matches!(listed.unwrap().standing, Standing::NeedsLogin(_)),
        "the seeded account record does not need login"
    );

    assert_client_in_use(&fixture, &service, client, CREDENTIAL).await;
}

/// `answer` with [`MEANWHILE_REFRESH`] as its refresh token.
fn meanwhile_answer(answer: &str) -> String {
    answer.replace(REFRESH_TOKEN, MEANWHILE_REFRESH)
}

/// The record ID and refresh token of `credential`'s account record.
fn held_grant(fixture: &Fixture, credential: &str) -> (RecordId, String) {
    let record = account_record(fixture, credential);
    let CredentialMaterial::OAuthAccount(account) = record.material() else {
        panic!("not an account record: {:?}", record.kind());
    };
    (record.id(), account.refresh_token().expose_secret().to_owned())
}

/// Checks that `held` ended with `code` and `message` once the address was pasted, and sent `provider` nothing: no token
/// request and no revocation.
fn assert_never_redeemed(held: &LoggedIn, logs: &Captured, provider: &Provider, credential: &str, (code, message): (ErrorCode, &str)) {
    assert_eq!(held.error(), code, "{held:?}");
    assert!(
        held.shown().contains(&format!("message: \"credential {credential} {message}\"")),
        "{held:?}"
    );
    assert_eq!(held.prompts, [paste_prompt()]);
    assert!(provider.requests().is_empty(), "{:?}", provider.requests());
    assert_eq!(logged_refusal(logs, credential), refusal_label(code));
    assert_no_login_secret(held, logs, provider);
    assert!(!format!("{}{}", held.shown(), logs.text()).contains(MEANWHILE_REFRESH));
}

const CHANGED: (ErrorCode, &str) = (ErrorCode::VaultWriteFailed, "changed during the login; nothing was written");

#[tokio::test]
async fn a_login_whose_record_was_removed_meanwhile_is_refused_before_redemption() {
    const CREDENTIAL: &str = "gmail_removed_meanwhile";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let provider = Provider::start(fixture.ca(), naomi(&[]), String::new()).await;
    let removing = Provider::start(fixture.ca(), String::new(), String::new()).await;
    let again = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);

    let held = run_held(&service, &provider, again, APPROVAL_PASSPHRASE, async {
        let removed = rm(&service, &removing, CREDENTIAL).await;
        assert!(matches!(removed.response, AdminResponse::Success), "{removed:?}");
    })
    .await;

    assert_never_redeemed(&held, &logs, &provider, CREDENTIAL, CHANGED);
    assert!(record_named(&fixture, CREDENTIAL).is_none());
    assert_revoked_token(&removing, REFRESH_TOKEN, (CLIENT_ID, CLIENT_SECRET));
    assert_eq!(removing.requests().len(), 1);
    assert_eq!(service.state().await, ServiceState::Ready);
}

#[tokio::test]
async fn a_login_whose_record_was_replaced_meanwhile_is_refused_before_redemption() {
    const CREDENTIAL: &str = "gmail_replaced_meanwhile";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let (before, _) = held_grant(&fixture, CREDENTIAL);
    let provider = Provider::start(fixture.ca(), naomi(&[]), String::new()).await;
    let amos = meanwhile_answer(&answer_for(AMOS, "2222", CLIENT_ID, &[]));
    let replacing = Provider::start(fixture.ca(), amos, String::new()).await;
    let again = |account| login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", account);
    let mut replaced = None;

    let held = run_held(&service, &provider, again(NAOMI), APPROVAL_PASSPHRASE, async {
        let other = run_present(&service, &replacing, again(AMOS), APPROVAL_PASSPHRASE).await;
        assert_eq!(other.result().outcome, LoginOutcome::AccountChanged, "{other:?}");
        replaced = Some(held_grant(&fixture, CREDENTIAL));
    })
    .await;

    assert_never_redeemed(&held, &logs, &provider, CREDENTIAL, CHANGED);
    let (id, refresh_token) = held_grant(&fixture, CREDENTIAL);
    assert_ne!(id, before, "the other login kept the record ID");
    assert_eq!(refresh_token, MEANWHILE_REFRESH);
    assert_eq!(replaced, Some((id, refresh_token)));
    // The other login's own: its token request, and the revocation of the grant it replaced.
    assert_revoked_token(&replacing, REFRESH_TOKEN, (CLIENT_ID, CLIENT_SECRET));
    assert_eq!(replacing.requests().len(), 2);
    assert_eq!(service.state().await, ServiceState::Ready);
}

#[tokio::test]
async fn a_login_whose_free_name_was_signed_in_meanwhile_is_refused_before_redemption() {
    const CREDENTIAL: &str = "gmail_appeared_meanwhile";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), naomi(&[]), String::new()).await;
    let adding = Provider::start(fixture.ca(), meanwhile_answer(&naomi(&[])), String::new()).await;
    let first = || login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);
    let mut added = None;

    let held = run_held(&service, &provider, first(), APPROVAL_PASSPHRASE, async {
        let other = run(&service, &adding, first(), Some(consented)).await;
        assert_eq!(other.result().outcome, LoginOutcome::Added, "{other:?}");
        added = Some(held_grant(&fixture, CREDENTIAL));
    })
    .await;

    assert_never_redeemed(&held, &logs, &provider, CREDENTIAL, CHANGED);
    let (id, refresh_token) = held_grant(&fixture, CREDENTIAL);
    assert_eq!(refresh_token, MEANWHILE_REFRESH);
    assert_eq!(added, Some((id, refresh_token)));
    // The other login's own token request, and no revocation.
    assert_eq!(adding.requests().len(), 1);
    assert!(adding.revocations().is_empty());
    assert_eq!(service.state().await, ServiceState::Ready);
}

#[tokio::test]
async fn a_login_whose_free_name_took_another_kind_of_record_meanwhile_is_refused_before_redemption() {
    const CREDENTIAL: &str = "static_meanwhile";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), naomi(&[]), String::new()).await;
    let first = login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);
    let mut added = None;

    let held = run_held(&service, &provider, first, APPROVAL_PASSPHRASE, async {
        let origins = PermittedOrigins::new([("gmail.googleapis.com".parse().unwrap(), Port::HTTPS)].into()).unwrap();
        let material = CredentialMaterial::Static {
            key: "static-secret".into(),
        };
        added = Some(service.add_credential(name(CREDENTIAL), material, origins).await.unwrap());
    })
    .await;

    let not_account = "holds a record that is damaged or is not an OAuth account record; `login` replaces only an account record";
    assert_never_redeemed(&held, &logs, &provider, CREDENTIAL, (ErrorCode::NameTaken, not_account));
    assert_eq!(Some(account_record(&fixture, CREDENTIAL).id()), added);
}

/// Refreshes `credential` through the service's token slots, as a request on a route that names it would, its one
/// provider request going to `provider`.
async fn refresh(fixture: &Fixture, service: &ServiceContext, provider: &Provider, credential: &str) {
    let Admission::Serve(snapshot) = service.holder().load() else {
        panic!("the service is not serving");
    };
    let (account, client) = (account_record(fixture, credential), account_record(fixture, "google_client"));
    let sender = provider.clients()().unwrap();
    snapshot.token_slots().acquire(&account, &client, &sender).await.unwrap();
    assert_eq!(provider.requests().len(), 1, "{:?}", provider.requests());
}

#[tokio::test]
async fn a_refresh_while_the_owner_is_at_the_browser_does_not_stop_the_login() {
    const CREDENTIAL: &str = "gmail_refreshed_meanwhile";
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    // Rotating, so the refresh writes its new refresh token into the record.
    let rotating = ProviderDefinition::shipped("google")
        .unwrap()
        .replace("rotation = \"never\"", "rotation = \"always\"");
    let client = enroll(&service, "google_client", &rotating).await;
    let signing_in = Provider::start(fixture.ca(), naomi(&[]), String::new()).await;
    let request = |account| login(CREDENTIAL, "google_client", &[GMAIL], "gmail.googleapis.com", account);
    run(&service, &signing_in, request(NAOMI), Some(consented)).await.result();
    let before = held_grant(&fixture, CREDENTIAL);
    assert_eq!(before.1, REFRESH_TOKEN);
    let refreshing = Provider::start(fixture.ca(), meanwhile_answer(&token_answer(None, None)), String::new()).await;
    let provider = Provider::start(fixture.ca(), answer_for(AMOS, "2222", CLIENT_ID, &[]), String::new()).await;

    let held = run_held(&service, &provider, request(AMOS), APPROVAL_PASSPHRASE, async {
        refresh(&fixture, &service, &refreshing, CREDENTIAL).await;
        assert_eq!(held_grant(&fixture, CREDENTIAL), (before.0, MEANWHILE_REFRESH.to_owned()));
    })
    .await;

    assert_eq!(held.result().outcome, LoginOutcome::AccountChanged, "{held:?}");
    assert_ne!(held_grant(&fixture, CREDENTIAL).0, before.0, "the login kept the record ID");
    assert_account_record(&fixture, CREDENTIAL, client, &GOOGLE_GRANTED);
    // The old grant is the one the refresh stored, read at the write and not when the login began.
    assert_revoked_token(&provider, MEANWHILE_REFRESH, (CLIENT_ID, CLIENT_SECRET));
    assert!(signing_in.revocations().is_empty() && refreshing.revocations().is_empty());
    assert_eq!(service.state().await, ServiceState::Ready);
}

/// Waits for the admin handlers to drop their references to `service`, then drops it without a `stop`, as an in-process
/// restart does.
async fn drop_unstopped(service: Arc<ServiceContext>) {
    let mut service = service;
    for _ in 0..500 {
        match Arc::try_unwrap(service) {
            Ok(owned) => return drop(owned),
            Err(shared) => {
                service = shared;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
    panic!("something still holds the service");
}

#[tokio::test]
async fn a_ready_service_dropped_with_an_account_record_releases_its_state_lock() {
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, "gmail_dropped", &[]).await;
    assert_eq!(service.state().await, ServiceState::Ready);

    drop_unstopped(service).await;
    // No await between the drop and the restart: the request listeners' task, which still holds the snapshot holder,
    // gets no chance to end, so only the drop itself can have released the lock.
    let restarted = fixture.start().await;

    assert_eq!(restarted.state().await, ServiceState::Ready);
    assert!(record_named(&fixture, "gmail_dropped").is_some());
}

#[tokio::test]
async fn an_approval_summary_shows_the_verified_account_a_route_reaches() {
    const CREDENTIAL: &str = "gmail_approved";
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let config = fixture
        .config_with("gmail", CREDENTIAL)
        .lines()
        .map(|line| match line.starts_with("upstream = ") {
            true => "upstream = \"https://gmail.googleapis.com\"\n".to_owned(),
            false => format!("{line}\n"),
        })
        .collect::<String>();

    let exchanged = approve(&service, &config, &["no"]).await;

    assert_eq!(error_code(&exchanged.response), ErrorCode::Declined);
    let line = format!(
        "accounts:\n  route gmail: credential {CREDENTIAL} reaches \"{NAOMI}\" (issuer \"https://accounts.google.com\", subject \
         \"108204268033311374519\") through client google_client\n"
    );
    assert!(exchanged.notices.contains(&line), "{}", exchanged.notices);
}
