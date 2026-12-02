// SPDX-License-Identifier: MPL-2.0
//! A caller on a route that names an OAuth account record, end to end (design/oauth.md § Refresh, § Upstream 401 and
//! § Needs login). The owner enrolls a client, signs an account in by paste-back and approves a route that names the
//! account record; a caller's request through the proxy then carries an access token the service refreshed at a test
//! provider over TLS. The provider and the route's upstream run on loopback under the real hosts' names, which every
//! client the service builds resolves to them, and the fixture's test CA stands in for the built-in roots.
//!
//! Concurrent requests during a refresh make one provider request; a stream of `401`s makes one refresh and no second
//! send; a refused refresh answers `503` and logs `credential_needs_login`; an access token that is not ASCII answers
//! `503` and logs `credential_unusable`; an owner-written OpenID Connect definition with Basic client authentication
//! signs in and refreshes. Nothing the caller, the owner or the log sees holds a code, verifier, token or client secret.

use crate::common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::approval_harness::{APPROVAL_PASSPHRASE, Captured, Fixture, approve, captured_logs, get, send_request};
use common::mock_upstream::{MockUpstream, RecordedRequest, Reply, Script, Step};
use common::proxy_harness::{CallerRequest, Response, Via};
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, LoginOutcome};
use iron_vault::service_context::ServiceContext;
use iron_vault_kinds::CredentialMaterial;
use iron_vault_policy::ProviderDefinition;
use iron_vault_store::RecordId;
use tokio::sync::Notify;
use tokio::task::JoinSet;

use super::login::{
    CLIENT_ID, CLIENT_SECRET, GMAIL, LoggedIn, Provider, REFRESH_TOKEN, assert_no_login_secret, consented, enroll, events_for,
    google_answer, jwt, logged_refusal, login, paste_prompt, record_named, records, refusal_label, run, run_present, token_answer,
};
use super::revocation::rm;

/// The hosts the test provider answers for: Google's token endpoint and an owner-written definition's.
const PROVIDER_HOSTS: [&str; 2] = ["oauth2.googleapis.com", "id.acme.example"];
/// The hosts the route's test upstream answers for: a shipped definition's resource host and a written one's.
const RESOURCE_HOSTS: [&str; 2] = ["gmail.googleapis.com", "api.acme.example"];
const NAOMI: &str = "naomi@example.com";
/// The access token every refresh answer carries, distinct from the one the login's redemption gets.
const REFRESHED: &str = "REFRESHED-ACCESS-6a0f3e";

/// A definition the owner wrote for an OpenID Connect provider that wants the client credentials by HTTP Basic.
const ACME: &str = r#"authorize = "https://id.acme.example/authorize"
token = "https://id.acme.example/token"
scopes = "optional"
add_scopes = ["openid", "email"]
account = { style = "id_token", issuers = ["https://id.acme.example"] }
rotation = "never"
client_auth = "client_secret_basic"
revoke = { style = "rfc7009", url = "https://id.acme.example/revoke" }
resource_hosts = ["api.acme.example"]
"#;

/// A refresh answer from a provider that does not rotate: a new access token and no refresh token.
fn refreshed() -> Vec<Step> {
    let answer = serde_json::json!({ "access_token": REFRESHED, "expires_in": 3599, "token_type": "Bearer" });
    vec![Step::Chunk(answer.to_string().into_bytes())]
}

/// A token endpoint answering the login's code redemption with `login`, then every refresh with `refresh`.
fn token_endpoint(login: String, refresh: Vec<Step>) -> Reply {
    let calls = Arc::new(AtomicUsize::new(0));
    Reply::Script(Script::by_target("application/json", move |_| {
        match calls.fetch_add(1, Ordering::SeqCst) {
            0 => vec![Step::Chunk(login.clone().into_bytes())],
            _ => refresh.clone(),
        }
    }))
}

fn respond(status: u16) -> Reply {
    Reply::Respond {
        status,
        headers: Vec::new(),
        body: b"ok".to_vec(),
    }
}

/// A ready service whose clients reach the test provider and the route's test upstream under the real hosts' names.
struct Rig {
    fixture: Fixture,
    service: Arc<ServiceContext>,
    provider: Provider,
    upstream: MockUpstream,
}

impl Rig {
    /// The token endpoint answers the login with `login` and each refresh with `refresh`; the route's upstream answers
    /// every request with `upstream`.
    async fn start(login: String, refresh: Vec<Step>, upstream: Reply) -> Self {
        let fixture = Fixture::new().await;
        let id_token = serde_json::from_str::<serde_json::Value>(&login)
            .ok()
            .and_then(|answer| answer["id_token"].as_str().map(str::to_owned));
        let provider = Provider::start_on(fixture.ca(), &PROVIDER_HOSTS, token_endpoint(login, refresh), id_token).await;
        let upstream = MockUpstream::start_with(fixture.ca().server_config_for_names(&RESOURCE_HOSTS), upstream).await;
        let resource = SocketAddr::from((Ipv4Addr::LOCALHOST, upstream.port()));
        let provider_hosts = PROVIDER_HOSTS.iter().map(|host| (host.to_string(), provider.address()));
        let resource_hosts = RESOURCE_HOSTS.iter().map(|host| (host.to_string(), resource));
        let service = fixture.ready_with_network(provider_hosts.chain(resource_hosts).collect()).await;
        Self {
            fixture,
            service,
            provider,
            upstream,
        }
    }

    /// Enrolls `client` sealing `definition`, runs `login` by paste-back and approves the route `route`, which sends
    /// the account record `credential`'s access token to `upstream` as a bearer token.
    async fn sign_in_and_route(&self, client: (&str, &str), request: AdminRequest, route: (&str, &str)) -> LoggedIn {
        let AdminRequest::Login { name: credential, .. } = &request else {
            panic!("not a login: {request:?}");
        };
        let credential = credential.clone();
        enroll(&self.service, client.0, client.1).await;
        let logged_in = run(&self.service, &self.provider, request, Some(consented)).await;
        logged_in.result();
        let config = route_config(&self.fixture, route.0, &credential, route.1);
        let approved = approve(&self.service, &config, &["yes", APPROVAL_PASSPHRASE]).await;
        assert!(matches!(approved.response, AdminResponse::ConfigApprove(_)), "{approved:?}");
        logged_in
    }

    /// Signs Naomi in through the shipped Google definition as `credential` and approves `route` to Gmail.
    async fn google_route(&self, credential: &str, route: &str) -> LoggedIn {
        let google = ProviderDefinition::shipped("google").unwrap();
        let request = login(credential, "google_client", &[GMAIL], "gmail.googleapis.com", NAOMI);
        self.sign_in_and_route(("google_client", google), request, (route, "https://gmail.googleapis.com/gmail/v1"))
            .await
    }

    /// The token requests the provider received after the login's code redemption.
    fn refreshes(&self) -> Vec<RecordedRequest> {
        self.provider.requests().into_iter().skip(1).collect()
    }
}

/// The fixture's config with its route `route` naming `credential`, forwarding to `upstream` and sending the access
/// token as a bearer token.
fn route_config(fixture: &Fixture, route: &str, credential: &str, upstream: &str) -> String {
    let lines = fixture.config_with(route, credential);
    let lines = lines.lines().map(|line| match line {
        _ if line.starts_with("upstream = ") => format!("upstream = \"{upstream}\""),
        _ if line.starts_with("slot = ") => r#"slot = { header = "Authorization", format = "Bearer {}" }"#.to_owned(),
        _ => line.to_owned(),
    });
    lines.map(|line| format!("{line}\n")).collect()
}

/// The `Authorization` header the upstream received with `request`.
fn authorization(request: &RecordedRequest) -> Option<String> {
    let headers = request.headers();
    headers
        .into_iter()
        .find(|(name, _)| name == "authorization")
        .map(|(_, value)| value)
}

/// The reasons the request events for `route` gave, in order; `None` for a request that was not refused.
fn reasons(logs: &Captured, route: &str) -> Vec<Option<String>> {
    let events = logs.events("request.completed").into_iter().filter(|event| event["route"] == route);
    events.map(|event| event["reason"].as_str().map(str::to_owned)).collect()
}

/// Neither the caller's responses nor the log hold the refreshed access token, the refresh token or the client secret.
fn assert_no_refresh_secret(logs: &Captured, responses: &[Response]) {
    let text = logs.text();
    [REFRESHED, REFRESH_TOKEN, CLIENT_SECRET].iter().for_each(|secret| {
        assert!(!text.contains(secret), "{secret} reached the log:\n{text}");
        responses.iter().for_each(|response| {
            let shown = format!("{:?}\n{}", response.headers, response.body);
            assert!(!shown.contains(secret), "{secret} reached the caller:\n{shown}");
        });
    });
}

/// Waits until `count` returns at least `at_least`, failing after five seconds.
async fn until(at_least: usize, count: impl Fn() -> usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while count() < at_least {
        assert!(Instant::now() < deadline, "waited for {at_least}, have {}", count());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn concurrent_requests_during_a_refresh_make_one_provider_request() {
    const CALLERS: usize = 8;
    let logs = captured_logs();
    let gate = Arc::new(Notify::new());
    let refresh = [vec![Step::Wait(Arc::clone(&gate))], refreshed()].concat();
    let rig = Rig::start(google_answer(NAOMI), refresh, respond(200)).await;
    let logged_in = rig.google_route("gmail_together", "together").await;
    let request = CallerRequest::get("/together/messages").signed(Via::Unix);
    let mut callers = JoinSet::new();
    (0..CALLERS).for_each(|_| {
        let (socket, request) = (rig.fixture.socket(), request.clone());
        callers.spawn(async move { send_request(&socket, &request).await });
    });

    // The refresh is held at the provider until every caller has had time to queue behind it on the token slot.
    until(1, || rig.refreshes().len()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    gate.notify_one();
    let responses = callers.join_all().await;

    assert!(
        responses.iter().all(|response| response.status == 200),
        "{:?}",
        reasons(&logs, "together")
    );
    assert_eq!(rig.refreshes().len(), 1, "{:?}", rig.refreshes());
    let sent = rig.upstream.requests();
    assert_eq!(sent.len(), CALLERS);
    let bearer = format!("Bearer {REFRESHED}");
    assert!(
        sent.iter().all(|request| authorization(request) == Some(bearer.clone())),
        "{sent:?}"
    );
    assert_no_login_secret(&logged_in, &logs, &rig.provider);
    assert_no_refresh_secret(&logs, &responses);
}

#[tokio::test]
async fn a_stream_of_401s_refreshes_once_and_sends_no_request_twice() {
    let logs = captured_logs();
    let rig = Rig::start(google_answer(NAOMI), refreshed(), respond(401)).await;
    let logged_in = rig.google_route("gmail_storm", "storm").await;

    let mut responses = Vec::new();
    for _ in 0..6 {
        responses.push(get(&rig.fixture, "storm").await);
    }

    let statuses: Vec<u16> = responses.iter().map(|response| response.status).collect();
    assert_eq!(statuses, [401, 503, 503, 503, 503, 503]);
    // The 401 dropped the token, and the minimum retry interval holds back a second refresh.
    assert_eq!(rig.refreshes().len(), 1, "{:?}", rig.refreshes());
    assert_eq!(rig.upstream.requests().len(), 1, "a request was sent again");
    let unavailable = Some("token_unavailable".to_owned());
    assert_eq!(reasons(&logs, "storm")[1..], [(); 5].map(|()| unavailable.clone()));
    assert_no_login_secret(&logged_in, &logs, &rig.provider);
    assert_no_refresh_secret(&logs, &responses);
}

#[tokio::test]
async fn a_refused_refresh_answers_503_and_logs_credential_needs_login() {
    let logs = captured_logs();
    let refused = r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#;
    let rig = Rig::start(google_answer(NAOMI), vec![Step::Chunk(refused.into())], respond(200)).await;
    let logged_in = rig.google_route("gmail_expired", "expired").await;

    let responses = [get(&rig.fixture, "expired").await, get(&rig.fixture, "expired").await];

    assert!(
        responses.iter().all(|response| response.status == 503),
        "{:?}",
        reasons(&logs, "expired")
    );
    assert!(responses.iter().all(|response| response.body.trim() == "service unavailable"));
    assert_eq!(
        reasons(&logs, "expired"),
        [(); 2].map(|()| Some("credential_needs_login".to_owned()))
    );
    // Needs login holds until a new login: the second request asks the provider nothing.
    assert_eq!(rig.refreshes().len(), 1, "{:?}", rig.refreshes());
    assert!(rig.upstream.requests().is_empty());
    let needs_login = events_for(&logs, "credential.needs-login", "gmail_expired");
    assert_eq!(needs_login.len(), 1, "{}", logs.text());
    assert_no_login_secret(&logged_in, &logs, &rig.provider);
    assert_no_refresh_secret(&logs, &responses);
}

/// The `id_token` claims an owner-written OpenID Connect provider issues for `email`.
fn acme_claims(email: &str) -> serde_json::Value {
    let exp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 3600;
    serde_json::json!({
        "iss": "https://id.acme.example",
        "aud": CLIENT_ID,
        "exp": exp,
        "sub": "acme-7731",
        "email": email,
        "email_verified": true,
    })
}

#[tokio::test]
async fn a_written_openid_definition_with_basic_client_auth_signs_in_and_refreshes_for_its_route() {
    let logs = captured_logs();
    let answer = token_answer(Some("read openid email"), Some(jwt(&acme_claims("naomi@acme.example"))));
    let rig = Rig::start(answer, refreshed(), respond(200)).await;
    let request = login("acme_naomi", "acme_client", &["read"], "api.acme.example", "naomi@acme.example");

    let logged_in = rig
        .sign_in_and_route(("acme_client", ACME), request, ("acme", "https://api.acme.example/v1"))
        .await;
    let response = get(&rig.fixture, "acme").await;

    let result = logged_in.result();
    assert_eq!(
        (result.display_name.as_str(), result.issuer.as_str()),
        ("naomi@acme.example", "https://id.acme.example")
    );
    assert_eq!(response.status, 200, "{:?}", reasons(&logs, "acme"));
    let sent = rig.upstream.requests();
    let [sent] = sent.as_slice() else {
        panic!("expected one upstream request: {sent:?}");
    };
    assert_eq!(sent.server_name.as_deref(), Some("api.acme.example"));
    assert_eq!(authorization(sent), Some(format!("Bearer {REFRESHED}")));
    let basic = format!("Basic {}", STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}")));
    let requests = rig.provider.requests();
    let [redemption, refresh] = requests.as_slice() else {
        panic!("expected the code redemption and one refresh: {requests:?}");
    };
    [redemption, refresh].iter().for_each(|request| {
        assert!(request.request_line().starts_with("POST /token "), "{}", request.head);
        assert_eq!(authorization(request), Some(basic.clone()), "{}", request.head);
        assert!(
            !String::from_utf8_lossy(&request.body).contains("client_secret"),
            "the secret was also in the body"
        );
    });
    let body = String::from_utf8_lossy(&refresh.body);
    let fields: Vec<_> = url::form_urlencoded::parse(body.as_bytes()).collect();
    assert!(
        fields.iter().any(|(key, value)| key == "grant_type" && value == "refresh_token"),
        "{body}"
    );
    assert!(
        fields.iter().any(|(key, value)| key == "refresh_token" && value == REFRESH_TOKEN),
        "{body}"
    );
    assert_no_login_secret(&logged_in, &logs, &rig.provider);
    assert_no_refresh_secret(&logs, &[response]);
}

/// The parts of an access token that is not ASCII, and the forms its one non-ASCII character could take in a log, all
/// in lower case. No other test here uses them, since every test in this binary shares one log.
const NON_ASCII_FORMS: [&str; 8] = [
    "qjxwkt",
    "vzpghn",
    "\u{a74f}",
    "u{a74f}",
    "\\ua74f",
    "\\xea",
    "%ea%9d%8f",
    "234, 157, 143",
];

#[tokio::test]
async fn a_non_ascii_access_token_is_unusable_but_not_a_defect_and_is_not_refreshed_again() {
    let logs = captured_logs();
    let answer = serde_json::json!({ "access_token": "QJXWKT\u{a74f}VZPGHN", "expires_in": 3599, "token_type": "Bearer" });
    let refresh = vec![Step::Chunk(answer.to_string().into_bytes())];
    let rig = Rig::start(google_answer(NAOMI), refresh, respond(200)).await;
    let logged_in = rig.google_route("gmail_non_ascii", "non_ascii").await;

    let responses = [get(&rig.fixture, "non_ascii").await, get(&rig.fixture, "non_ascii").await];

    responses
        .iter()
        .for_each(|response| assert_eq!(response.status, 503, "{}", response.body));
    assert_eq!(reasons(&logs, "non_ascii"), vec![Some("credential_unusable".to_owned()); 2]);
    let defects = logs.events("request.defect");
    assert!(defects.iter().all(|event| event["route"] != "non_ascii"), "{defects:?}");
    assert_eq!(rig.upstream.requests().len(), 0);
    assert_eq!(rig.refreshes().len(), 1);
    assert_eq!(events_for(&logs, "credential.refreshed", "gmail_non_ascii").len(), 1);
    assert_eq!(events_for(&logs, "credential.needs-login", "gmail_non_ascii").len(), 0);
    let shown = responses
        .iter()
        .map(|response| format!("{:?}\n{}\n", response.headers, response.body));
    let seen = shown.chain([logs.text()]).collect::<String>().to_ascii_lowercase();
    NON_ASCII_FORMS
        .iter()
        .for_each(|form| assert!(!seen.contains(form), "{form} reached the log or the caller:\n{seen}"));
    assert_no_login_secret(&logged_in, &logs, &rig.provider);
    assert_no_refresh_secret(&logs, &responses);
}

/// A provider that holds each token request until `gate` is notified, then answers it as Google does for Naomi, and
/// answers each revocation request with `{}`.
async fn held_provider(rig: &Rig, gate: &Arc<Notify>) -> Provider {
    let answer = google_answer(NAOMI);
    let id_token = serde_json::from_str::<serde_json::Value>(&answer)
        .ok()
        .and_then(|answer| answer["id_token"].as_str().map(str::to_owned));
    let held = vec![Step::Wait(Arc::clone(gate)), Step::Chunk(answer.into_bytes())];
    let script = Script::by_target("application/json", move |target| match target.starts_with("/revoke") {
        true => vec![Step::Chunk(b"{}".to_vec())],
        false => held.clone(),
    });
    Provider::start_on(rig.fixture.ca(), &PROVIDER_HOSTS, Reply::Script(script), id_token).await
}

/// Every record in the vault, by name and record ID, in name order.
fn record_ids(fixture: &Fixture) -> Vec<(String, RecordId)> {
    let mut held: Vec<_> = records(fixture)
        .iter()
        .map(|record| (record.name().as_str().to_owned(), record.id()))
        .collect();
    held.sort();
    held
}

/// A login through the client record `google_other`, the vault's records as its held token request was let go, and the
/// provider it signed in at.
struct Ended {
    logged_in: LoggedIn,
    held: Vec<(String, RecordId)>,
    provider: Provider,
}

/// Signs Naomi in as `credential` through the client record `google_other`, holding the token request until `rm` has
/// removed `google_other` when `remove`.
async fn login_through_other(rig: &Rig, credential: &str, remove: bool) -> Ended {
    let gate = Arc::new(Notify::new());
    let provider = held_provider(rig, &gate).await;
    let request = login(credential, "google_other", &[GMAIL], "gmail.googleapis.com", NAOMI);
    let meanwhile = async {
        until(1, || provider.requests().len()).await;
        if remove {
            let removed = rm(&rig.service, &provider, "google_other").await;
            assert!(matches!(removed.response, AdminResponse::Success), "{removed:?}");
        }
        let held = record_ids(&rig.fixture);
        gate.notify_one();
        held
    };
    let signing = run_present(&rig.service, &provider, request, APPROVAL_PASSPHRASE);
    let (logged_in, held) = tokio::join!(signing, meanwhile);
    Ended { logged_in, held, provider }
}

/// Checks that a login whose client record was removed during its token request answered `client-invalid`, logged that
/// refusal, wrote nothing and never showed the summary or asked for owner presence. Without the client record the new
/// grant cannot be revoked, so the owner is told to revoke it at the provider.
fn assert_refused_for_its_client(logs: &Captured, credential: &str, ended: &Ended, fixture: &Fixture) {
    let (logged_in, shown) = (&ended.logged_in, ended.logged_in.shown());
    assert_eq!(logged_in.error(), ErrorCode::ClientInvalid, "{shown}");
    assert!(shown.contains("run `login` again"), "{shown}");
    assert_eq!(logged_refusal(logs, credential), refusal_label(ErrorCode::ClientInvalid));
    assert_eq!(record_ids(fixture), ended.held);
    assert_eq!(logged_in.prompts, [paste_prompt()], "{shown}");
    assert!(!shown.contains("routes using"), "{shown}");
    assert!(shown.contains("the revocation failed (client_unreadable)"), "{shown}");
    assert!(ended.provider.revocations().is_empty(), "{:?}", ended.provider.revocations());
    assert_no_login_secret(logged_in, logs, &ended.provider);
}

#[tokio::test]
async fn a_login_over_a_record_whose_client_is_removed_during_the_token_request_writes_nothing() {
    let logs = captured_logs();
    let rig = Rig::start(google_answer(NAOMI), refreshed(), respond(200)).await;
    rig.google_route("gmail_unclient", "unclient").await;
    enroll(&rig.service, "google_other", ProviderDefinition::shipped("google").unwrap()).await;
    let before = get(&rig.fixture, "unclient").await.status;

    let ended = login_through_other(&rig, "gmail_unclient", true).await;

    assert_refused_for_its_client(&logs, "gmail_unclient", &ended, &rig.fixture);
    assert_eq!(events_for(&logs, "credential.login", "gmail_unclient").len(), 1, "{}", logs.text());
    assert_eq!(before, 200);
    assert_eq!(
        get(&rig.fixture, "unclient").await.status,
        before,
        "{:?}",
        reasons(&logs, "unclient")
    );
}

#[tokio::test]
async fn a_first_login_whose_client_is_removed_during_the_token_request_writes_nothing() {
    let logs = captured_logs();
    let rig = Rig::start(google_answer(NAOMI), refreshed(), respond(200)).await;
    enroll(&rig.service, "google_other", ProviderDefinition::shipped("google").unwrap()).await;

    let ended = login_through_other(&rig, "gmail_unclient_new", true).await;

    assert_refused_for_its_client(&logs, "gmail_unclient_new", &ended, &rig.fixture);
    assert!(
        events_for(&logs, "credential.login", "gmail_unclient_new").is_empty(),
        "{}",
        logs.text()
    );
}

#[tokio::test]
async fn a_login_over_a_record_whose_client_stays_commits_through_it() {
    let logs = captured_logs();
    let rig = Rig::start(google_answer(NAOMI), refreshed(), respond(200)).await;
    rig.google_route("gmail_kept_client", "kept_client").await;
    let other = enroll(&rig.service, "google_other", ProviderDefinition::shipped("google").unwrap()).await;

    let ended = login_through_other(&rig, "gmail_kept_client", false).await;

    assert_eq!(
        ended.logged_in.result().outcome,
        LoginOutcome::AccountChanged,
        "{}",
        ended.logged_in.shown()
    );
    let record = record_named(&rig.fixture, "gmail_kept_client").unwrap();
    assert!(matches!(record.material(), CredentialMaterial::OAuthAccount(account) if account.client() == other));
    let response = get(&rig.fixture, "kept_client").await;
    assert_eq!(response.status, 200, "{:?}", reasons(&logs, "kept_client"));
    assert_no_login_secret(&ended.logged_in, &logs, &ended.provider);
}
