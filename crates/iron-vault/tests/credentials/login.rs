// SPDX-License-Identifier: MPL-2.0
//! First `login` by paste-back over a real admin socket against a running service context (design/oauth.md § Login):
//! the checks before any notice, the consent URL, the pasted address, the token request, the account proof, and the
//! account record written under a new name. A test provider answers for the shipped definitions' real hosts, which the
//! login's upstream client resolves to it, and for a definition the owner wrote. No response, notice or log line may hold
//! the code, the verifier, a token or the client secret. Last, the account a login wrote is refreshed through the
//! service's own token slots, which write the rotated refresh token into its vault.

use crate::common;

use std::fs;
use std::future::ready;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::approval_harness::{Captured, Fixture, assert_audit_record, captured_logs, identity, send, serve_admin_with};
use common::mock_upstream::{MockUpstream, RecordedRequest, Reply, Script, Step, TestCa};
use iron_vault::admin::dispatch::{Handlers, ProviderClients};
use iron_vault::admin::protocol::{
    self, AdminRequest, AdminResponse, Decoded, ErrorCode, Frame, LoginOutcome, LoginResult, OwnerInput, Prompt, RequestedOrigin,
};
use iron_vault::admin::server::Limits;
use iron_vault::service_context::ServiceContext;
use iron_vault::service_state::ServiceState;
use iron_vault::serving_snapshot::Admission;
use iron_vault::upstream::client::UpstreamClient;
use iron_vault_kinds::{CredentialMaterial, OAuthClient, PkceVerifier, ProviderError, RefreshMarker};
use iron_vault_policy::{CredentialName, Port, ProviderDefinition};
use iron_vault_store::{CredentialRecord, PermittedOrigins, RecordId, StateFileName, StoreFs};
use secrecy::{ExposeSecret, SecretString};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use url::Url;
use zeroize::Zeroizing;

pub(super) const CLIENT_ID: &str = "LOGIN-CLIENT-2b7e.apps.example";
pub(super) const CLIENT_SECRET: &str = "LOGIN-CLIENT-SECRET-81d3f0";
/// A second client's ID and secret, so a test can tell which client a request authenticates as.
pub(super) const OTHER_CLIENT_ID: &str = "OTHER-CLIENT-c96a.apps.example";
pub(super) const OTHER_CLIENT_SECRET: &str = "OTHER-CLIENT-SECRET-5fa27b";
const CODE: &str = "LOGIN-CODE-4c19a7";
const ACCESS_TOKEN: &str = "LOGIN-ACCESS-e05b92";
pub(super) const REFRESH_TOKEN: &str = "LOGIN-REFRESH-73fd1c";
pub(super) const GMAIL: &str = "https://www.googleapis.com/auth/gmail.readonly";
/// The hosts the test provider answers for: the shipped definitions' endpoints, and `localhost` for a written one.
const PROVIDER_HOSTS: [&str; 4] = ["oauth2.googleapis.com", "github.com", "api.github.com", "localhost"];

/// A test provider: one TLS server for every endpoint, answering the account request with `user`, the revocation request
/// with its `revoke` answer, and any other request with `token`.
pub(super) struct Provider {
    upstream: MockUpstream,
    clients: ProviderClients,
    /// The `id_token` the token answer carries, if any.
    id_token: Option<String>,
}

impl Provider {
    pub(super) async fn start(ca: &TestCa, token: String, user: String) -> Self {
        Self::start_revoking(ca, token, user, "{}".to_owned()).await
    }

    /// [`start`](Self::start), answering a revocation request with `revoke` under status 200.
    pub(super) async fn start_revoking(ca: &TestCa, token: String, user: String, revoke: String) -> Self {
        let answer = serde_json::from_str::<serde_json::Value>(&token).ok();
        let id_token = answer.and_then(|answer| answer["id_token"].as_str().map(str::to_owned));
        let script = Script::by_target("application/json", move |target| {
            let body = match target {
                _ if target.starts_with("/user") => &user,
                _ if target.starts_with("/revoke") => &revoke,
                _ => &token,
            };
            vec![Step::Chunk(body.clone().into_bytes())]
        });
        Self::start_on(ca, &PROVIDER_HOSTS, Reply::Script(script), id_token).await
    }

    /// A test provider answering for `hosts` with `reply`, whose token answers carry `id_token`, if any.
    pub(super) async fn start_on(ca: &TestCa, hosts: &[&'static str], reply: Reply, id_token: Option<String>) -> Self {
        let upstream = MockUpstream::start_with(ca.server_config_for_names(hosts), reply).await;
        let (address, trust) = (SocketAddr::from((Ipv4Addr::LOCALHOST, upstream.port())), ca.trust());
        let hosts: Vec<_> = hosts.iter().map(|host| (*host, address)).collect();
        let clients: ProviderClients =
            Arc::new(move || UpstreamClient::for_provider_tests_resolving(&trust, Duration::from_secs(5), &hosts));
        Self {
            upstream,
            clients,
            id_token,
        }
    }

    /// The address the provider listens on, which the hosts it answers for resolve to.
    pub(super) fn address(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.upstream.port()))
    }

    pub(super) fn requests(&self) -> Vec<RecordedRequest> {
        self.upstream.requests()
    }

    pub(super) fn clients(&self) -> ProviderClients {
        Arc::clone(&self.clients)
    }

    /// The revocation requests the provider received, in order.
    pub(super) fn revocations(&self) -> Vec<RecordedRequest> {
        let mut requests = self.requests();
        requests.retain(|request| request.head.starts_with("POST /revoke "));
        requests
    }

    /// The verifier the token request carried, if one was sent, so a test can check it never reached the owner or the log.
    pub(super) fn verifier(&self) -> Option<String> {
        let token_request = self.requests().into_iter().next()?;
        let body = String::from_utf8(token_request.body).unwrap();
        let verifier = url::form_urlencoded::parse(body.as_bytes()).find(|(key, _)| key == "code_verifier");
        Some(verifier.expect("no code_verifier").1.into_owned())
    }
}

/// An unsigned JWT with `claims` as its payload; the service reads the claims of a token it got over verified TLS.
pub(super) fn jwt(claims: &serde_json::Value) -> String {
    format!("eyJhbGciOiJSUzI1NiJ9.{}.c2lnbmF0dXJl", URL_SAFE_NO_PAD.encode(claims.to_string()))
}

/// Google's `id_token` claims for `email`, issued to `audience`, valid for an hour.
pub(super) fn google_claims(email: &str, audience: &str) -> serde_json::Value {
    let exp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 3600;
    serde_json::json!({
        "iss": "https://accounts.google.com",
        "aud": audience,
        "exp": exp,
        "sub": "108204268033311374519",
        "email": email,
        "email_verified": true,
    })
}

/// A token answer granting `scope`, or with no `scope` field when it is `None`, with an `id_token` when one is given.
pub(super) fn token_answer(scope: Option<&str>, id_token: Option<String>) -> String {
    let mut answer = serde_json::json!({
        "access_token": ACCESS_TOKEN,
        "expires_in": 3599,
        "refresh_token": REFRESH_TOKEN,
        "token_type": "Bearer",
    });
    if let Some(scope) = scope {
        answer["scope"] = scope.into();
    }
    if let Some(id_token) = id_token {
        answer["id_token"] = id_token.into();
    }
    answer.to_string()
}

/// The scopes Google reports granting for [`GMAIL`], in order: it reports `email` as the userinfo scope.
pub(super) const GOOGLE_GRANTED: [&str; 3] = [GMAIL, "https://www.googleapis.com/auth/userinfo.email", "openid"];

pub(super) fn google_answer(email: &str) -> String {
    let scope = format!("{GMAIL} openid https://www.googleapis.com/auth/userinfo.email");
    token_answer(Some(&scope), Some(jwt(&google_claims(email, CLIENT_ID))))
}

/// A definition the owner wrote, served by the test provider on `port`, with Basic client authentication.
fn acme_definition(port: u16) -> String {
    format!(
        r#"authorize = "https://localhost:{port}/authorize"
token = "https://localhost:{port}/token"
scopes = "optional"
account = {{ style = "userinfo", url = "https://localhost:{port}/user", subject = "id", display = "login" }}
rotation = "always"
client_auth = "client_secret_basic"
revoke = {{ style = "none" }}
resource_hosts = ["api.acme.example"]
"#
    )
}

pub(super) fn name(text: &str) -> CredentialName {
    CredentialName::try_from(text).unwrap()
}

/// Enrolls the OAuth client record `client` sealing `definition`, as `add --kind oauth-client` would, with [`CLIENT_ID`]
/// and [`CLIENT_SECRET`].
pub(super) async fn enroll<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    client: &str,
    definition: &str,
) -> RecordId {
    enroll_as(service, client, definition, (CLIENT_ID, CLIENT_SECRET)).await
}

/// Enrolls `client` as [`enroll`] does, with the client ID `id` and the client secret `secret`.
pub(super) async fn enroll_as<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    client: &str,
    definition: &str,
    (id, secret): (&str, &'static str),
) -> RecordId {
    let definition = ProviderDefinition::from_toml(definition).unwrap();
    let origins = PermittedOrigins::new(definition.endpoint_origins()).unwrap();
    let material = OAuthClient::new(id.to_owned(), SecretString::from(secret), definition).unwrap();
    let material = CredentialMaterial::OAuthClient(Box::new(material));
    service.add_credential(name(client), material, origins).await.unwrap()
}

pub(super) fn login(name: &str, client: &str, scopes: &[&str], host: &str, account: &str) -> AdminRequest {
    AdminRequest::Login {
        name: name.to_owned(),
        client: client.to_owned(),
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        origins: vec![RequestedOrigin {
            host: host.to_owned(),
            port: Port::HTTPS,
        }],
        account: account.to_owned(),
    }
}

/// What the owner pastes, given the consent URL: the redirect with a query.
type Paste = fn(&Url) -> String;

/// The provider's redirect back with the code and this login's state.
pub(super) fn consented(consent: &Url) -> String {
    format!(
        "{}?state={}&code={CODE}&scope=x",
        param(consent, "redirect_uri"),
        param(consent, "state")
    )
}

fn param(url: &Url, key: &str) -> String {
    let found = url.query_pairs().find(|(name, _)| name == key);
    found.unwrap_or_else(|| panic!("no {key} in {url}")).1.into_owned()
}

/// What one login showed the owner, and how it ended: `None` when the service closed the connection unanswered.
#[derive(Debug)]
pub(super) struct LoggedIn {
    pub(super) notices: String,
    pub(super) prompts: Vec<Prompt>,
    consent: Option<Url>,
    response: Option<AdminResponse>,
}

impl LoggedIn {
    pub(super) fn error(&self) -> ErrorCode {
        match &self.response {
            Some(AdminResponse::Error { code, .. }) => *code,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    pub(super) fn result(&self) -> &LoginResult {
        match &self.response {
            Some(AdminResponse::Login(result)) => result,
            other => panic!("expected `login` to succeed, got {other:?}"),
        }
    }

    /// The whole message of the error the login ended with.
    fn message(&self) -> &str {
        match &self.response {
            Some(AdminResponse::Error { message, .. }) => message,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// The notices and the response, as the owner's terminal would show them.
    pub(super) fn shown(&self) -> String {
        format!("{}\n{:?}\n{:?}", self.notices, self.prompts, self.response)
    }
}

/// Runs `request` against `service`, its provider requests going to `provider`, answering the paste prompt with
/// `paste` of the consent URL, or not at all.
pub(super) async fn run<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    provider: &Provider,
    request: AdminRequest,
    paste: Option<Paste>,
) -> LoggedIn {
    run_within(service, provider, request, paste, None, Limits::default(), ready(())).await
}

/// Runs `request` as [`run`] does with the consented address pasted, answering an owner presence prompt with
/// `passphrase`.
pub(super) async fn run_present<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    provider: &Provider,
    request: AdminRequest,
    passphrase: &str,
) -> LoggedIn {
    run_held(service, provider, request, passphrase, ready(())).await
}

/// Runs `request` as [`run_present`] does, holding it at the paste prompt until `meanwhile` has ended.
pub(super) async fn run_held<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    provider: &Provider,
    request: AdminRequest,
    passphrase: &str,
    meanwhile: impl Future<Output = ()>,
) -> LoggedIn {
    let limits = Limits::default();
    run_within(service, provider, request, Some(consented), Some(passphrase), limits, meanwhile).await
}

async fn run_within<F: StoreFs + Send + Sync + 'static>(
    service: &Arc<ServiceContext<F>>,
    provider: &Provider,
    request: AdminRequest,
    paste: Option<Paste>,
    presence: Option<&str>,
    limits: Limits,
    meanwhile: impl Future<Output = ()>,
) -> LoggedIn {
    let mut meanwhile = Some(meanwhile);
    let handlers = Handlers::for_service(service).with_provider_clients(service, Arc::clone(&provider.clients));
    let (path, stop) = serve_admin_with(service, handlers, limits);
    let mut stream = UnixStream::connect(path).await.unwrap();
    send(&mut stream, &Frame::Request(request)).await;
    let mut logged_in = LoggedIn {
        notices: String::new(),
        prompts: Vec::new(),
        consent: None,
        response: None,
    };
    while let Some(frame) = next_frame(&mut stream).await {
        match frame {
            Frame::Response(response) => {
                logged_in.response = Some(response);
                break;
            }
            Frame::Notice(notice) => {
                logged_in.consent = logged_in.consent.or_else(|| consent_in(&notice.text));
                logged_in.notices.push_str(&notice.text);
            }
            Frame::Prompt(prompt) => {
                let secret = prompt.secret;
                logged_in.prompts.push(prompt);
                if let Some(meanwhile) = meanwhile.take() {
                    meanwhile.await;
                }
                let pasted = match (secret, presence, paste) {
                    (true, Some(passphrase), _) => passphrase.to_owned(),
                    (false, _, Some(paste)) => paste(logged_in.consent.as_ref().expect("a prompt before the consent URL")),
                    _ => continue,
                };
                send(
                    &mut stream,
                    &Frame::OwnerInput(OwnerInput::new(Zeroizing::new(pasted.into_bytes()))),
                )
                .await;
            }
            other => panic!("unexpected frame {other:?}"),
        }
    }
    let _ = stop.send(());
    logged_in
}

/// The next frame, or `None` once the service closes the connection between frames.
async fn next_frame(stream: &mut UnixStream) -> Option<Frame> {
    let mut first = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut first))
        .await
        .unwrap()
        .unwrap();
    if read == 0 {
        return None;
    }
    let mut bytes = first.to_vec();
    loop {
        if let Decoded::Frame { frame, .. } = protocol::decode(&bytes).unwrap() {
            return Some(frame);
        }
        let mut chunk = [0; 1];
        assert_eq!(stream.read(&mut chunk).await.unwrap(), 1, "the service closed mid-frame");
        bytes.extend_from_slice(&chunk);
    }
}

fn consent_in(text: &str) -> Option<Url> {
    text.lines()
        .find(|line| line.starts_with("https://"))
        .map(|line| Url::parse(line).unwrap())
}

pub(super) fn paste_prompt() -> Prompt {
    Prompt {
        label: "Address your browser was sent to".to_owned(),
        secret: false,
        switchable: false,
    }
}

/// Every decryptable record file in the vault.
pub(super) fn records(fixture: &Fixture) -> Vec<CredentialRecord> {
    fs::read_dir(fixture.path("state"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|file| StateFileName::record_parts(file).is_some())
        .map(|file| {
            let sealed = fs::read(fixture.path(&format!("state/{file}"))).unwrap();
            iron_vault_store::decode(&iron_vault_store::open(&identity(), &sealed, 1 << 20).unwrap()).unwrap()
        })
        .collect()
}

pub(super) fn record_named(fixture: &Fixture, credential: &str) -> Option<CredentialRecord> {
    records(fixture).into_iter().find(|record| record.name().as_str() == credential)
}

/// Checks that `credential`'s record is an OAuth account record holding the refresh token, the client record and the
/// requested scopes.
pub(super) fn assert_account_record(fixture: &Fixture, credential: &str, client: RecordId, scopes: &[&str]) {
    let record = record_named(fixture, credential).expect("no account record");
    let CredentialMaterial::OAuthAccount(account) = record.material() else {
        panic!("not an account record: {:?}", record.kind());
    };
    assert_eq!(account.refresh_token().expose_secret(), REFRESH_TOKEN);
    assert_eq!(account.client(), client);
    let held = account.scopes().iter().map(|scope| scope.as_str()).collect::<Vec<_>>();
    assert_eq!(held, scopes);
}

/// The login's secrets appear nowhere the owner or the log can see. The state is in the consent URL by design, so it is
/// looked for only in the log and the response.
pub(super) fn assert_no_login_secret(logged_in: &LoggedIn, logs: &Captured, provider: &Provider) {
    let (text, shown) = (logs.text(), logged_in.shown());
    let fixed = [CODE, ACCESS_TOKEN, REFRESH_TOKEN, CLIENT_SECRET, OTHER_CLIENT_SECRET].map(str::to_owned);
    fixed
        .into_iter()
        .chain(provider.verifier())
        .chain(provider.id_token.clone())
        .for_each(|secret| {
            assert!(!shown.contains(&secret), "{secret} was shown:\n{shown}");
            assert!(!text.contains(&secret), "{secret} reached the log:\n{text}");
        });
    if let Some(state) = logged_in.consent.as_ref().map(|consent| param(consent, "state")) {
        assert!(!text.contains(&state), "the state reached the log:\n{text}");
        assert!(!format!("{:?}", logged_in.response).contains(&state), "{logged_in:?}");
    }
}

/// The audit events `event` about `credential`.
pub(super) fn events_for(logs: &Captured, event: &str, credential: &str) -> Vec<serde_json::Value> {
    logs.events(event)
        .into_iter()
        .filter(|record| record["credential"] == credential)
        .collect()
}

/// The `refusal` of the one `credential.login-refused` event for `credential`.
pub(super) fn logged_refusal(logs: &Captured, credential: &str) -> String {
    let refused = events_for(logs, "credential.login-refused", credential);
    let [event] = refused.as_slice() else {
        panic!("expected one refusal event for {credential}: {}", logs.text());
    };
    assert_audit_record(event, "WARN", &["credential", "client", "refusal"]);
    event["refusal"].as_str().unwrap().to_owned()
}

/// Checks that the token request sent a 32-byte verifier whose `S256` challenge is the one in `consent`.
fn assert_verifier_matches(consent: &Url, provider: &Provider) {
    let verifier = provider.verifier().expect("no token request");
    let bytes: [u8; 32] = URL_SAFE_NO_PAD.decode(verifier).unwrap().try_into().unwrap();
    assert_eq!(param(consent, "code_challenge_method"), "S256");
    assert_eq!(param(consent, "code_challenge"), PkceVerifier::from_bytes(&bytes).challenge());
}

/// The `refusal` label for `code`.
pub(super) fn refusal_label(code: ErrorCode) -> String {
    code.name().replace('-', "_")
}

#[tokio::test]
async fn google_signs_in_by_its_id_token_and_writes_the_account_record() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let client = enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), google_answer("naomi@example.com"), String::new()).await;
    let request = login(
        "gmail_naomi",
        "google_client",
        &[GMAIL],
        "gmail.googleapis.com",
        "Naomi@Example.com",
    );

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    let result = logged_in.result();
    assert_eq!(
        (result.display_name.as_str(), result.issuer.as_str(), result.outcome),
        ("naomi@example.com", "https://accounts.google.com", LoginOutcome::Added)
    );
    assert_eq!(result.scopes, [GMAIL, "https://www.googleapis.com/auth/userinfo.email", "openid"]);
    assert_eq!(logged_in.prompts, [paste_prompt()]);
    let consent = logged_in.consent.as_ref().unwrap();
    assert!(
        consent.as_str().starts_with("https://accounts.google.com/o/oauth2/v2/auth?"),
        "{consent}"
    );
    assert_eq!(param(consent, "client_id"), CLIENT_ID);
    assert!(logged_in.notices.contains("exchanging the code"), "{}", logged_in.notices);
    let requests = provider.requests();
    let [token] = requests.as_slice() else {
        panic!("expected the token request alone: {requests:?}");
    };
    assert!(token.head.starts_with("POST /token "), "{}", token.head);
    assert_eq!(token.server_name.as_deref(), Some("oauth2.googleapis.com"));
    let body = String::from_utf8_lossy(&token.body);
    [
        &format!("code={CODE}"),
        &format!("client_secret={CLIENT_SECRET}"),
        "grant_type=authorization_code",
    ]
    .iter()
    .for_each(|field| assert!(body.contains(*field), "{body}"));
    assert_verifier_matches(consent, &provider);
    assert_account_record(&fixture, "gmail_naomi", client, &GOOGLE_GRANTED);
    assert_eq!(
        service.state().await,
        ServiceState::Ready,
        "the config check after the write did not settle in Ready"
    );

    let added = events_for(&logs, "credential.login", "gmail_naomi");
    let [event] = added.as_slice() else {
        panic!("expected one login event: {}", logs.text());
    };
    assert_audit_record(event, "INFO", &["credential", "client", "display_name", "login_outcome"]);
    assert_eq!(
        (event["client"].as_str(), event["login_outcome"].as_str()),
        (Some("google_client"), Some("added"))
    );
    assert_no_login_secret(&logged_in, &logs, &provider);
}

#[tokio::test]
async fn a_github_app_signs_in_by_its_account_request() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let client = enroll(&service, "github_client", ProviderDefinition::shipped("github-app").unwrap()).await;
    let user = r#"{"login":"octocat","id":583231,"name":"The Octocat"}"#.to_owned();
    let provider = Provider::start(fixture.ca(), token_answer(Some(""), None), user).await;
    let request = login("github_octocat", "github_client", &[], "api.github.com", "OctoCat");

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    let result = logged_in.result();
    assert_eq!(
        (result.display_name.as_str(), result.issuer.as_str()),
        ("octocat", "https://api.github.com")
    );
    assert!(result.scopes.is_empty(), "{result:?}");
    let requests = provider.requests();
    let [token, account] = requests.as_slice() else {
        panic!("expected the token and account requests: {requests:?}");
    };
    assert!(token.head.starts_with("POST /login/oauth/access_token "), "{}", token.head);
    assert_eq!(account.server_name.as_deref(), Some("api.github.com"));
    assert!(account.head.starts_with("GET /user "), "{}", account.head);
    let bearer = format!("authorization: bearer {}", ACCESS_TOKEN.to_ascii_lowercase());
    assert!(account.head.to_ascii_lowercase().contains(&bearer), "{}", account.head);
    assert_account_record(&fixture, "github_octocat", client, &[]);
    assert_no_login_secret(&logged_in, &logs, &provider);
}

#[tokio::test]
async fn a_written_definition_sends_the_client_credentials_by_basic_authentication() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let user = r#"{"id":"u-17","login":"naomi"}"#.to_owned();
    let provider = Provider::start(fixture.ca(), token_answer(Some("read"), None), user).await;
    let client = enroll(&service, "acme_client", &acme_definition(provider.upstream.port())).await;
    let request = login("acme_naomi", "acme_client", &["read"], "api.acme.example", "naomi");

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    let port = provider.upstream.port();
    assert_eq!(logged_in.result().issuer, format!("https://localhost:{port}"));
    let requests = provider.requests();
    let token = &requests[0];
    let basic = format!("authorization: basic {}", STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}")));
    assert!(
        token.head.to_ascii_lowercase().contains(&basic.to_ascii_lowercase()),
        "{}",
        token.head
    );
    assert!(
        !String::from_utf8_lossy(&token.body).contains("client_secret"),
        "the secret was also in the body"
    );
    assert_account_record(&fixture, "acme_naomi", client, &["read"]);
    assert_no_login_secret(&logged_in, &logs, &provider);
}

/// A login refused at the pasted address, which sends no provider request and writes nothing.
async fn refused_at_the_paste(credential: &str, paste: Paste) -> LoggedIn {
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), google_answer("naomi@example.com"), String::new()).await;
    let request = login(credential, "google_client", &[GMAIL], "gmail.googleapis.com", "naomi@example.com");
    let logged_in = run(&service, &provider, request, Some(paste)).await;
    assert!(
        provider.requests().is_empty(),
        "a provider request was sent: {:?}",
        provider.requests()
    );
    assert!(record_named(&fixture, credential).is_none());
    assert_no_login_secret(&logged_in, &captured_logs(), &provider);
    logged_in
}

#[tokio::test]
async fn a_pasted_address_with_another_state_ends_the_login() {
    let logs = captured_logs();
    let paste: Paste = |consent| format!("{}?state=another&code={CODE}", param(consent, "redirect_uri"));

    let logged_in = refused_at_the_paste("gmail_state", paste).await;

    assert_eq!(logged_in.error(), ErrorCode::StateMismatch);
    assert_eq!(logged_refusal(&logs, "gmail_state"), "state_mismatch");
}

#[tokio::test]
async fn a_pasted_address_with_an_error_ends_the_login() {
    let logs = captured_logs();
    let paste: Paste = |consent| {
        format!(
            "{}?error=access_denied&state={}",
            param(consent, "redirect_uri"),
            param(consent, "state")
        )
    };

    let logged_in = refused_at_the_paste("gmail_denied", paste).await;

    assert_eq!(logged_in.error(), ErrorCode::ConsentRefused);
    assert_eq!(logged_refusal(&logs, "gmail_denied"), "consent_refused");
}

#[tokio::test]
async fn the_message_for_a_pasted_error_is_fixed() {
    let logs = captured_logs();
    let paste: Paste = |consent| {
        format!(
            "{}?error=ya29.MADE-UP-PASTED-TOKEN-5d20&state={}",
            param(consent, "redirect_uri"),
            param(consent, "state")
        )
    };

    let logged_in = refused_at_the_paste("gmail_pasted_error", paste).await;

    assert_eq!(logged_in.error(), ErrorCode::ConsentRefused);
    assert_eq!(logged_in.message(), "consent was refused at the provider; nothing was written");
    assert!(!logged_in.shown().contains("MADE-UP-PASTED"), "{}", logged_in.shown());
    assert_eq!(logged_refusal(&logs, "gmail_pasted_error"), "consent_refused");
    assert!(!logs.text().contains("MADE-UP-PASTED"), "{}", logs.text());
}

/// A google login whose token answer is `answer`, asking for `account`; it writes nothing, and revokes the new grant
/// only once its account is verified.
async fn refused_after_redemption(credential: &str, answer: String, account: &str) -> LoggedIn {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), answer, String::new()).await;
    let request = login(credential, "google_client", &[GMAIL], "gmail.googleapis.com", account);
    let logged_in = run(&service, &provider, request, Some(consented)).await;
    let verified = logged_in.error() != ErrorCode::AccountUnverified;
    assert_eq!(provider.requests().len(), 1 + usize::from(verified), "{:?}", provider.requests());
    assert_eq!(provider.revocations().len(), usize::from(verified));
    assert!(record_named(&fixture, credential).is_none());
    assert!(events_for(&logs, "credential.login", credential).is_empty());
    assert_eq!(logged_refusal(&logs, credential), refusal_label(logged_in.error()));
    assert_no_login_secret(&logged_in, &logs, &provider);
    logged_in
}

#[tokio::test]
async fn an_id_token_for_another_client_is_refused() {
    let scope = format!("{GMAIL} openid");
    let answer = token_answer(Some(&scope), Some(jwt(&google_claims("naomi@example.com", "another-client"))));

    let logged_in = refused_after_redemption("gmail_aud", answer, "naomi@example.com").await;

    assert_eq!(logged_in.error(), ErrorCode::AccountUnverified);
}

#[tokio::test]
async fn another_account_than_the_one_asked_for_is_refused() {
    let logged_in = refused_after_redemption("gmail_other", google_answer("someone@example.com"), "naomi@example.com").await;

    assert_eq!(logged_in.error(), ErrorCode::AccountMismatch);
}

#[tokio::test]
async fn a_requested_scope_left_ungranted_is_refused() {
    let answer = token_answer(Some("openid email"), Some(jwt(&google_claims("naomi@example.com", CLIENT_ID))));

    let logged_in = refused_after_redemption("gmail_scopes", answer, "naomi@example.com").await;

    assert_eq!(logged_in.error(), ErrorCode::ScopesMissing);
}

/// The whole message of a google login whose token request is answered `answer` under `status`. It writes nothing, and
/// neither the owner nor the log sees `value`, which `answer` holds.
async fn refused_token_request(credential: &str, status: u16, answer: &str, value: &str) -> String {
    assert!(answer.contains(value), "{answer}");
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let reply = Reply::Respond {
        status,
        headers: Vec::new(),
        body: answer.as_bytes().to_vec(),
    };
    let provider = Provider::start_on(fixture.ca(), &PROVIDER_HOSTS, reply, None).await;
    let request = login(credential, "google_client", &[GMAIL], "gmail.googleapis.com", "naomi@example.com");

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    assert_eq!(provider.requests().len(), 1, "{:?}", provider.requests());
    assert!(record_named(&fixture, credential).is_none());
    assert_eq!(logged_in.error(), ErrorCode::ProviderRequestFailed);
    assert_eq!(logged_refusal(&logs, credential), "provider_request_failed");
    let (text, shown) = (logs.text(), logged_in.shown());
    assert!(!shown.contains(value), "{value} was shown:\n{shown}");
    assert!(!text.contains(value), "{value} reached the log:\n{text}");
    assert_no_login_secret(&logged_in, &logs, &provider);
    logged_in.message().to_owned()
}

#[tokio::test]
async fn a_refused_token_request_does_not_show_a_token_sent_as_its_error_code() {
    // Within the limits on a code that is kept: RFC 6749's error characters, and at most 64 bytes.
    let token = "ya29.MADE-UP-ERROR-TOKEN-c81f";
    assert_eq!(ProviderError::from_code(token), ProviderError::Other(token.to_owned()));
    let answer = format!(r#"{{"error":"{token}"}}"#);

    let message = refused_token_request("gmail_code_400", 400, &answer, token).await;
    assert_eq!(message, "the token request failed: HTTP 400: the provider refused the request");

    // GitHub answers some errors with HTTP 200.
    let message = refused_token_request("gmail_code_200", 200, &answer, token).await;
    assert_eq!(message, "the token request failed: HTTP 200: the provider refused the request");
}

#[tokio::test]
async fn a_refusal_with_a_known_code_names_it_in_fixed_text() {
    // The description is response text the message must not copy, beside a code it names.
    let description = "MADE-UP-DESCRIPTION-7a41";
    let refusals = [
        ("gmail_invalid_grant", 400, "invalid_grant"),
        ("gmail_bad_refresh", 200, "bad_refresh_token"),
    ];
    for (credential, status, code) in refusals {
        let answer = format!(r#"{{"error":"{code}","error_description":"{description}"}}"#);

        let message = refused_token_request(credential, status, &answer, description).await;

        assert_eq!(
            message,
            format!("the token request failed: HTTP {status}: the provider refused the request: {code}")
        );
    }
}

#[tokio::test]
async fn an_out_of_range_expires_in_is_refused_without_showing_its_number() {
    let number = "730194628551";
    let answer = format!(r#"{{"access_token":"{ACCESS_TOKEN}","expires_in":{number},"refresh_token":"{REFRESH_TOKEN}"}}"#);

    let message = refused_token_request("gmail_expires_in", 200, &answer, number).await;

    assert_eq!(
        message,
        "the token request failed: HTTP 200: the token response's expires_in is out of range; it must be from 1 to 31622400"
    );
}

#[tokio::test]
async fn the_prompt_deadline_closes_the_exchange_and_sends_nothing() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), google_answer("naomi@example.com"), String::new()).await;
    let request = login("gmail_late", "google_client", &[GMAIL], "gmail.googleapis.com", "naomi@example.com");
    let limits = Limits {
        prompt_deadline: Duration::from_millis(200),
        ..Limits::default()
    };

    let logged_in = run_within(&service, &provider, request, None, None, limits, ready(())).await;

    assert!(logged_in.response.is_none(), "{logged_in:?}");
    assert_eq!(logged_in.prompts, [paste_prompt()]);
    assert!(provider.requests().is_empty());
    assert!(record_named(&fixture, "gmail_late").is_none());
    assert_eq!(logged_refusal(&logs, "gmail_late"), "cancelled");
}

#[tokio::test]
async fn requests_that_cannot_be_written_are_refused_before_any_notice() {
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    enroll(&service, "github_client", ProviderDefinition::shipped("github-app").unwrap()).await;
    let provider = Provider::start(fixture.ca(), String::new(), String::new()).await;
    let cases = [
        (
            login("fx_key", "google_client", &[GMAIL], "gmail.googleapis.com", "a"),
            ErrorCode::NameTaken,
        ),
        (
            login("early", "fx_key", &[GMAIL], "gmail.googleapis.com", "a"),
            ErrorCode::ClientInvalid,
        ),
        (
            login("early", "no_client", &[GMAIL], "gmail.googleapis.com", "a"),
            ErrorCode::ClientInvalid,
        ),
        (
            login("early", "google_client", &[], "gmail.googleapis.com", "a"),
            ErrorCode::CredentialInvalid,
        ),
        (
            login("early", "github_client", &["repo"], "api.github.com", "a"),
            ErrorCode::CredentialInvalid,
        ),
        (
            login("early", "google_client", &[GMAIL], "api.github.com", "a"),
            ErrorCode::CredentialInvalid,
        ),
    ];

    for (request, code) in cases {
        let logged_in = run(&service, &provider, request, Some(consented)).await;
        assert_eq!(logged_in.error(), code, "{logged_in:?}");
        assert!(logged_in.notices.is_empty() && logged_in.prompts.is_empty(), "{logged_in:?}");
    }
    assert!(provider.requests().is_empty());
}

#[tokio::test]
async fn an_account_another_record_holds_with_the_same_client_is_refused() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let client = enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), google_answer("naomi@example.com"), String::new()).await;
    let first = login(
        "gmail_first",
        "google_client",
        &[GMAIL],
        "gmail.googleapis.com",
        "naomi@example.com",
    );
    run(&service, &provider, first, Some(consented)).await.result();
    let second = login(
        "gmail_second",
        "google_client",
        &[GMAIL],
        "gmail.googleapis.com",
        "naomi@example.com",
    );

    let logged_in = run(&service, &provider, second, Some(consented)).await;

    assert_eq!(logged_in.error(), ErrorCode::AccountTaken);
    assert!(record_named(&fixture, "gmail_second").is_none());
    assert_account_record(&fixture, "gmail_first", client, &GOOGLE_GRANTED);
    assert_eq!(logged_refusal(&logs, "gmail_second"), "account_taken");
    assert_eq!(service.state().await, ServiceState::Ready);
    assert_no_login_secret(&logged_in, &logs, &provider);
}

#[tokio::test]
async fn an_answer_without_scope_grants_the_requested_scopes() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let client = enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let answer = token_answer(None, Some(jwt(&google_claims("naomi@example.com", CLIENT_ID))));
    let provider = Provider::start(fixture.ca(), answer, String::new()).await;
    let request = login(
        "gmail_unscoped",
        "google_client",
        &[GMAIL],
        "gmail.googleapis.com",
        "naomi@example.com",
    );

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    assert!(logged_in.result().scopes.is_empty(), "{logged_in:?}");
    assert_account_record(&fixture, "gmail_unscoped", client, &[GMAIL]);
    assert_no_login_secret(&logged_in, &logs, &provider);
}

#[tokio::test]
async fn a_written_record_whose_config_check_fails_is_logged_as_a_login_not_a_refusal() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let client = enroll(&service, "google_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = Provider::start(fixture.ca(), google_answer("naomi@example.com"), String::new()).await;
    // The signature no longer matches, so the config check after the write fails.
    let config = fixture.path("etc/config.toml");
    fs::write(
        &config,
        format!("{}\n# edited after approval\n", fs::read_to_string(&config).unwrap()),
    )
    .unwrap();
    let request = login(
        "gmail_inactive",
        "google_client",
        &[GMAIL],
        "gmail.googleapis.com",
        "naomi@example.com",
    );

    let logged_in = run(&service, &provider, request, Some(consented)).await;

    assert_eq!(logged_in.error(), ErrorCode::CommittedNotActive, "{logged_in:?}");
    assert_ne!(service.state().await, ServiceState::Ready);
    assert_account_record(&fixture, "gmail_inactive", client, &GOOGLE_GRANTED);
    assert_eq!(events_for(&logs, "credential.login", "gmail_inactive").len(), 1, "{}", logs.text());
    assert!(
        events_for(&logs, "credential.login-refused", "gmail_inactive").is_empty(),
        "{}",
        logs.text()
    );
    assert_no_login_secret(&logged_in, &logs, &provider);
}

#[tokio::test]
async fn a_github_app_account_refreshes_through_the_services_token_slots() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let client = enroll(&service, "github_client", ProviderDefinition::shipped("github-app").unwrap()).await;
    let user = r#"{"login":"octocat","id":583231}"#.to_owned();
    let provider = Provider::start(fixture.ca(), token_answer(Some(""), None), user.clone()).await;
    let request = login("github_octocat", "github_client", &[], "api.github.com", "OctoCat");
    run(&service, &provider, request, Some(consented)).await.result();
    let rotated = r#"{"access_token":"ROTATED-ACCESS-9a41","expires_in":28800,"refresh_token":"ROTATED-REFRESH-5c2e"}"#;
    let provider = Provider::start(fixture.ca(), rotated.to_owned(), user).await;
    let Admission::Serve(snapshot) = service.holder().load() else {
        panic!("the service is not serving");
    };
    let (account, client_record) = (
        record_named(&fixture, "github_octocat").unwrap(),
        record_named(&fixture, "github_client").unwrap(),
    );
    assert_eq!(client_record.id(), client);

    // A rotating provider is refreshed only by a set that can write the token it retires, so a set with no writer
    // would answer `token_unavailable` here.
    let sender = (provider.clients)().unwrap();
    let acquired = snapshot.token_slots().acquire(&account, &client_record, &sender).await.unwrap();

    assert_eq!(acquired.token().expose_secret(), "ROTATED-ACCESS-9a41");
    let requests = provider.requests();
    let [refresh] = requests.as_slice() else {
        panic!("expected one refresh request: {requests:?}");
    };
    assert!(refresh.head.starts_with("POST /login/oauth/access_token "), "{}", refresh.head);
    let stored = record_named(&fixture, "github_octocat").unwrap();
    let CredentialMaterial::OAuthAccount(stored) = stored.material() else {
        panic!("not an account record: {:?}", stored.kind());
    };
    assert_eq!(stored.refresh_token().expose_secret(), "ROTATED-REFRESH-5c2e");
    assert_eq!(stored.marker(), RefreshMarker::Clear);
    assert_eq!(record_named(&fixture, "github_octocat").unwrap().id(), account.id());
    let text = logs.text();
    ["ROTATED-ACCESS-9a41", "ROTATED-REFRESH-5c2e"]
        .into_iter()
        .for_each(|secret| assert!(!text.contains(secret), "{secret} reached the log:\n{text}"));
}
