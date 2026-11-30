// SPDX-License-Identifier: MPL-2.0
//! A route that names an OAuth account record: admit, acquire from the record's token slot, build, and the upstream `401`
//! that drops the token ([oauth.md § Request path](../../../../../design/oauth.md#request-path),
//! [§ Upstream 401](../../../../../design/oauth.md#upstream-401)).

use std::sync::atomic::{AtomicUsize, Ordering};

use http::StatusCode;
use iron_vault_kinds::{OAuthClient, RefreshMarker};
use iron_vault_policy::{CheckedProviderRequest, ProviderDefinition, RawQuery};

use super::*;
use crate::service_catalog::tests::account;
use crate::upstream::provider::{ProviderError, ProviderResponse};

/// The client record ID the account material from [`account`] names.
const CLIENT: &str = "16fd2706-8baf-433b-82eb-8c7fada847da";
const CLIENT_SECRET: &str = "client-secret-QZJW";
/// The refresh token in the material from [`account`].
const REFRESH_TOKEN: &str = "1//rt-v1";

/// `brave-cli` may call `mail`, a Gmail route whose credential is an OAuth account record.
fn config() -> String {
    let hash = TokenHash::of(&CallerToken::from_bytes(TOKEN_BYTES));
    format!(
        r#"schema_version = 1

[listeners.loopback]
address = "127.0.0.1:7878"

[callers.brave-cli]
listener = "loopback"
token_hash = "{hash}"
routes = ["mail"]

[routes.mail]
prefix = "/mail"
upstream = "https://gmail.googleapis.com/gmail/v1"
credential = "mail"
slot = {{ header = "Authorization", format = "Bearer {{}}" }}
methods = ["GET"]
paths = ["/users/me/messages"]
rate_limit = {{ requests = 60, per_seconds = 60, burst = 10 }}
"#
    )
}

fn google() -> ProviderDefinition {
    ProviderDefinition::from_toml(ProviderDefinition::shipped("google").unwrap()).unwrap()
}

/// The account record `mail` and the client record `google-client` it names.
fn oauth_records() -> BTreeMap<CredentialName, CredentialRecord> {
    let definition = google();
    let endpoints = PermittedOrigins::new(definition.endpoint_origins()).unwrap();
    let client = OAuthClient::new("client-id".to_owned(), CLIENT_SECRET.into(), definition).unwrap();
    let client = CredentialRecord::new(
        CLIENT.parse().unwrap(),
        "google-client".parse().unwrap(),
        CredentialMaterial::OAuthClient(Box::new(client)),
        endpoints,
        Source::DirectEntry,
    )
    .unwrap();
    let (name, mail) = record("mail", account(RefreshMarker::Clear), "gmail.googleapis.com");
    [(name, mail), ("google-client".parse().unwrap(), client)].into()
}

fn oauth_sources() -> TestSources {
    let records = oauth_records();
    let validated = ValidatedConfig::try_from(ParsedConfig::from_toml(config().as_bytes()).unwrap()).unwrap();
    let policy = activate(&validated, &Catalog(&records), &Accounts).unwrap();
    let start = Instant::now();
    let limiter = RateLimiter::new(&policy, start);
    TestSources {
        policy,
        limiter,
        records,
        looked_up: RefCell::new(Vec::new()),
        start,
    }
}

/// A token endpoint that answers every refresh with a new access token, `ya29.<n>` for the `n`th, and counts them.
#[derive(Default)]
struct Provider {
    calls: AtomicUsize,
}

impl Provider {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ProviderSender for Provider {
    async fn send_provider(&self, _: CheckedProviderRequest) -> Result<ProviderResponse, ProviderError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let body = format!(r#"{{"access_token":"ya29.{n}","expires_in":3600,"token_type":"Bearer"}}"#);
        Ok(ProviderResponse::of(StatusCode::OK, body.as_bytes()))
    }
}

fn messages() -> RequestHead {
    head("GET", "/mail/users/me/messages", &[("Proxy-Authorization", bearer().as_str())])
}

impl TestSources {
    /// Runs the pipeline as the request handler does, `secs` seconds after the limiter started: admit, acquire, build.
    async fn serve(&self, slots: &TokenSlots, provider: &Provider, secs: u64) -> Result<Prepared, PipelineRefusal> {
        let now = self.start + Duration::from_secs(secs);
        let admitted = admit_from(self, &loopback(), messages(), now, &mut Identified::default())?;
        let token = acquire(slots, &admitted, provider).await?;
        build(admitted, token.as_ref())
    }
}

fn authorization(prepared: &Prepared) -> Option<String> {
    headers(prepared)
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value)
}

fn token_unavailable() -> PipelineRefusal {
    PipelineRefusal::TokenUnavailable {
        route: "mail".parse().unwrap(),
        credential: "mail".parse().unwrap(),
    }
}

#[tokio::test(start_paused = true)]
async fn an_oauth_route_carries_its_slots_access_token_as_a_bearer_header() {
    let (sources, slots, provider) = (oauth_sources(), TokenSlots::new(), Provider::default());

    let prepared = sources.serve(&slots, &provider, 1).await.unwrap();

    assert_eq!(authorization(&prepared).as_deref(), Some("Bearer ya29.1"));
    assert_eq!(holders(&prepared, "ya29.1"), ["Authorization"]);
    assert_eq!(
        prepared.request().url().as_str(),
        "https://gmail.googleapis.com/gmail/v1/users/me/messages"
    );
    let patterns = prepared.patterns();
    ["ya29.1", REFRESH_TOKEN, CLIENT_SECRET]
        .iter()
        .for_each(|secret| assert!(patterns.iter().any(|pattern| pattern == secret.as_bytes()), "{secret}"));
    assert!(prepared.used_token().is_some());
    assert_eq!(provider.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_rate_limited_request_never_touches_the_token_slot() {
    let (sources, slots, provider) = (oauth_sources(), TokenSlots::new(), Provider::default());

    let refused = sources.serve(&slots, &provider, 0).await.unwrap_err();

    assert!(matches!(refused, PipelineRefusal::Charge(ChargeError::Limited(_))));
    assert_eq!(provider.calls(), 0);
    assert!(format!("{slots:?}").contains("records: []"), "{slots:?}");
    assert!(sources.looked_up().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_account_record_whose_client_record_is_missing_has_no_healthy_record() {
    let (mut sources, slots, provider) = (oauth_sources(), TokenSlots::new(), Provider::default());
    sources.records.remove(&"google-client".parse::<CredentialName>().unwrap());

    let refused = sources.serve(&slots, &provider, 1).await.unwrap_err();

    assert!(matches!(refused, PipelineRefusal::NoHealthyRecord { .. }), "{refused:?}");
    assert_eq!(provider.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_401_drops_only_the_generation_the_request_used() {
    let (sources, slots, provider) = (oauth_sources(), TokenSlots::new(), Provider::default());
    let first = sources.serve(&slots, &provider, 1).await.unwrap();
    // Google's refresh margin is 300 s of the 3600 s lifetime, so this request refreshes.
    tokio::time::advance(Duration::from_secs(3400)).await;
    let second = sources.serve(&slots, &provider, 2).await.unwrap();
    assert_eq!(authorization(&second).as_deref(), Some("Bearer ya29.2"));

    // A late 401 to the first token leaves the second in its slot.
    first.used_token().unwrap().rejected(&slots).await;
    let third = sources.serve(&slots, &provider, 3).await.unwrap();
    assert_eq!(authorization(&third).as_deref(), Some("Bearer ya29.2"));
    assert_eq!(third.used_token(), second.used_token());

    // A 401 to the token in the slot drops it; the refresh it started is within the minimum retry interval.
    second.used_token().unwrap().rejected(&slots).await;
    assert_eq!(sources.serve(&slots, &provider, 4).await.unwrap_err(), token_unavailable());
    assert_eq!(provider.calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_stream_of_401s_refreshes_at_most_once_per_minimum_retry_interval() {
    let (sources, slots, provider) = (oauth_sources(), TokenSlots::new(), Provider::default());
    let interval = google().min_retry_interval().as_secs();

    // One request a second for three intervals, each answered 401 when it was sent.
    let mut sent = 0;
    for secs in 1..=3 * interval {
        if let Ok(prepared) = sources.serve(&slots, &provider, secs).await {
            sent += 1;
            prepared.used_token().unwrap().rejected(&slots).await;
        }
        tokio::time::advance(Duration::from_secs(1)).await;
    }

    assert_eq!(provider.calls(), 3);
    assert_eq!(sent, 3);
}

#[test]
fn debug_of_an_admitted_request_hides_its_query_header_values_and_records() {
    let sources = oauth_sources();
    let token = bearer();
    let query = "qname-7c1e=qvalue-9f2b&k=%5Aescaped";
    let request = head(
        "GET",
        &format!("/mail/users/me/messages?{query}"),
        &[("Proxy-Authorization", token.as_str()), ("X-Note", MARKER)],
    );

    let admitted = admit_from(
        &sources,
        &loopback(),
        request,
        sources.start + Duration::from_secs(1),
        &mut Identified::default(),
    )
    .unwrap();

    assert_eq!(admitted.authorized.query().map(RawQuery::as_str), Some(query));
    assert!(admitted.headers.iter().any(|(_, value)| value.as_bytes() == MARKER.as_bytes()));
    assert_hides_marker(&admitted);
    let hidden = ["qname-7c1e", "qvalue-9f2b", "%5Aescaped", "Zescaped", REFRESH_TOKEN, CLIENT_SECRET];
    [format!("{admitted:?}"), format!("{admitted:#?}")]
        .iter()
        .for_each(|debug| hidden.iter().for_each(|text| assert!(!debug.contains(text), "{debug}")));
}
