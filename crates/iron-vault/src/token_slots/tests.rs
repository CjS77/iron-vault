// SPDX-License-Identifier: MPL-2.0
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use http::StatusCode;
use iron_vault_kinds::{OAuthClient, RefreshMarker};
use iron_vault_policy::{CheckedProviderRequest, Port};
use iron_vault_store::{OsFs, PermittedOrigins, Source, StateDirLock, Vault, VaultIdentity};
use secrecy::ExposeSecret;

use super::*;
use crate::logging::tests::{capture_here, parse};
use crate::secret_types_tests::{MARKER, assert_hides_marker};
use crate::service_catalog::tests::account;
use crate::service_state::UnavailableReason;
use crate::serving_snapshot::tests::{Scratch, parts, policy};
use crate::serving_snapshot::{Admission, ServingSnapshot, SnapshotHolder};
use crate::standing::{CredentialStanding, Standing, UnusableCause};
use crate::upstream::provider::{ProviderError, ProviderResponse};

/// The client record ID the account material from [`account`] names.
const CLIENT: &str = "16fd2706-8baf-433b-82eb-8c7fada847da";
const ACCOUNT: &str = "6ecd8c99-4036-403d-bf84-cf8400f67836";
pub(super) const IDENTITY: &str = "AGE-SECRET-KEY-1QYPQXPQ9QCRSSZG2PVXQ6RS0ZQG3YYC5Z5TPWXQERGD3C8G7RUSQGPQYEE";
pub(super) const HOUR: Duration = Duration::from_secs(3600);

/// A provider that answers from a script, after `delay`, and counts the requests it was sent.
pub(super) struct Provider {
    answers: StdMutex<VecDeque<Result<ProviderResponse, ProviderError>>>,
    calls: AtomicUsize,
    pub(super) delay: Duration,
}

impl Provider {
    pub(super) fn answering(answers: impl IntoIterator<Item = Result<ProviderResponse, ProviderError>>) -> Self {
        Self {
            answers: StdMutex::new(answers.into_iter().collect()),
            calls: AtomicUsize::new(0),
            delay: Duration::from_millis(200),
        }
    }

    pub(super) fn calls(&self) -> usize {
        self.calls.load(AtomicOrdering::SeqCst)
    }
}

impl ProviderSender for Provider {
    async fn send_provider(&self, _: CheckedProviderRequest) -> Result<ProviderResponse, ProviderError> {
        self.calls.fetch_add(1, AtomicOrdering::SeqCst);
        tokio::time::sleep(self.delay).await;
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("the test scripted an answer for every request")
    }
}

pub(super) fn token(value: &str) -> Result<ProviderResponse, ProviderError> {
    let body = format!(r#"{{"access_token":"{value}","expires_in":3600,"token_type":"Bearer"}}"#);
    Ok(ProviderResponse::of(StatusCode::OK, body.as_bytes()))
}

pub(super) fn invalid_grant() -> Result<ProviderResponse, ProviderError> {
    Ok(ProviderResponse::of(StatusCode::BAD_REQUEST, br#"{"error":"invalid_grant"}"#))
}

pub(super) fn client_record(provider: &str) -> CredentialRecord {
    client_record_as(CLIENT, provider)
}

/// A client record with the record ID `id` and the shipped definition `provider`.
pub(super) fn client_record_as(id: &str, provider: &str) -> CredentialRecord {
    let definition = ProviderDefinition::from_toml(ProviderDefinition::shipped(provider).unwrap()).unwrap();
    let origins = PermittedOrigins::new(definition.endpoint_origins()).unwrap();
    let client = OAuthClient::new("client-id".to_owned(), "client-secret".into(), definition).unwrap();
    let material = CredentialMaterial::OAuthClient(Box::new(client));
    CredentialRecord::new(
        id.parse().unwrap(),
        "google-client".parse().unwrap(),
        material,
        origins,
        Source::DirectEntry,
    )
    .unwrap()
}

pub(super) fn mail_origins() -> PermittedOrigins {
    PermittedOrigins::new([("gmail.googleapis.com".parse().unwrap(), Port::HTTPS)].into()).unwrap()
}

fn account_record() -> CredentialRecord {
    let material = account(RefreshMarker::Clear);
    CredentialRecord::new(
        ACCOUNT.parse().unwrap(),
        "mail".parse().unwrap(),
        material,
        mail_origins(),
        Source::DirectEntry,
    )
    .unwrap()
}

/// The access token's text.
pub(super) fn text(acquired: &Result<AcquiredToken, AcquireRefusal>) -> &str {
    acquired.as_ref().unwrap().token().expose_secret()
}

#[tokio::test(start_paused = true)]
async fn concurrent_acquires_send_one_refresh_and_share_its_token() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("google"));
    let provider = Provider::answering([token("ya29.first")]);

    let (a, b, c) = tokio::join!(
        slots.acquire(&account, &client, &provider),
        slots.acquire(&account, &client, &provider),
        slots.acquire(&account, &client, &provider),
    );

    assert_eq!(provider.calls(), 1);
    assert_eq!([text(&a), text(&b), text(&c)], ["ya29.first"; 3]);
    let generations = [&a, &b, &c].map(|acquired| acquired.as_ref().unwrap().generation());
    assert!(generations.iter().all(|generation| *generation == generations[0]));
    assert_eq!(a.unwrap().token().record(), account.id());
}

#[tokio::test(start_paused = true)]
async fn a_token_is_used_until_only_the_refresh_margin_is_left() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("google"));
    let provider = Provider::answering([token("ya29.first"), token("ya29.second")]);
    let first = slots.acquire(&account, &client, &provider).await;

    // Google's margin is 300 s of a 3600 s lifetime, counted from when the refresh started.
    tokio::time::advance(HOUR - Duration::from_secs(301) - provider.delay).await;
    assert_eq!(text(&slots.acquire(&account, &client, &provider).await), "ya29.first");
    assert_eq!(provider.calls(), 1);

    tokio::time::advance(Duration::from_secs(1)).await;
    let second = slots.acquire(&account, &client, &provider).await;
    assert_eq!(text(&second), "ya29.second");
    assert_eq!(provider.calls(), 2);
    assert_ne!(first.unwrap().generation(), second.unwrap().generation());
}

#[tokio::test(start_paused = true)]
async fn a_failed_refresh_is_not_retried_within_the_minimum_retry_interval() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("google"));
    let provider = Provider::answering([Err(ProviderError::Connect), Err(ProviderError::Timeout), token("ya29.later")]);

    assert_eq!(
        slots.acquire(&account, &client, &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(
        slots.acquire(&account, &client, &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    assert_eq!(provider.calls(), 1);

    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        slots.acquire(&account, &client, &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    assert_eq!(provider.calls(), 2);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(text(&slots.acquire(&account, &client, &provider).await), "ya29.later");
    assert_eq!(provider.calls(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_failed_refresh_inside_the_margin_keeps_using_the_valid_token() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("google"));
    let provider = Provider::answering([token("ya29.first"), Err(ProviderError::ServerError(StatusCode::BAD_GATEWAY))]);
    slots.acquire(&account, &client, &provider).await.unwrap();
    tokio::time::advance(HOUR - Duration::from_secs(30)).await;

    let (_guard, read) = capture_here();
    assert_eq!(text(&slots.acquire(&account, &client, &provider).await), "ya29.first");
    assert_eq!(text(&slots.acquire(&account, &client, &provider).await), "ya29.first");
    assert_eq!(provider.calls(), 2);
    let failed = read()
        .lines()
        .map(parse)
        .find(|record| record["event"] == "credential.refresh-failed")
        .unwrap();
    assert_eq!(
        (failed["failure"].as_str(), failed["provider_status"].as_u64()),
        (Some("server_error"), Some(502))
    );

    // Once it expires, with the retry interval not yet over, there is nothing to answer with.
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(
        slots.acquire(&account, &client, &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    assert_eq!(provider.calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn invalid_grant_makes_the_slot_need_login_and_says_so_once() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("google"));
    let provider = Provider::answering([invalid_grant()]);
    let (_guard, read) = capture_here();

    let refused = AcquireRefusal::NeedsLogin(NeedsLoginCause::Refused);
    assert_eq!(slots.acquire(&account, &client, &provider).await.unwrap_err(), refused);
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert_eq!(slots.acquire(&account, &client, &provider).await.unwrap_err(), refused);

    assert_eq!(provider.calls(), 1);
    assert_eq!(slots.needs_login(account.id()), Some(NeedsLoginCause::Refused));
    let out = read();
    let events: Vec<_> = out
        .lines()
        .map(parse)
        .filter(|record| record["event"] == "credential.needs-login")
        .collect();
    assert_eq!(events.len(), 1, "{out}");
    assert_eq!(
        (events[0]["credential"].as_str(), events[0]["cause"].as_str()),
        (Some("mail"), Some("refused"))
    );
    assert!(!out.contains("1//rt-v1") && !out.contains("client-secret"), "{out}");
}

#[tokio::test(start_paused = true)]
async fn invalid_grant_beside_a_wrongly_typed_field_makes_the_slot_need_login() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("google"));
    let body = br#"{"error":"invalid_grant","access_token":["ya29.QZJW"]}"#;
    let provider = Provider::answering([Ok(ProviderResponse::of(StatusCode::BAD_REQUEST, body))]);
    let (_guard, read) = capture_here();

    assert_eq!(
        slots.acquire(&account, &client, &provider).await.unwrap_err(),
        AcquireRefusal::NeedsLogin(NeedsLoginCause::Refused)
    );

    assert_eq!(slots.needs_login(account.id()), Some(NeedsLoginCause::Refused));
    let out = read();
    let events: Vec<_> = out.lines().map(parse).collect();
    let needs_login = events.iter().find(|event| event["event"] == "credential.needs-login").unwrap();
    assert_eq!(needs_login["cause"], "refused");
    assert!(events.iter().all(|event| event["event"] != "credential.refresh-failed"), "{out}");
    assert!(!out.contains("QZJW"), "{out}");
}

#[tokio::test(start_paused = true)]
async fn a_refresh_token_the_provider_sends_is_kept_in_memory_and_warned_about() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("google"));
    let body = br#"{"access_token":"ya29.first","expires_in":3600,"refresh_token":"1//rt-v2"}"#;
    let provider = Provider::answering([Ok(ProviderResponse::of(StatusCode::OK, body))]);
    let (_guard, read) = capture_here();

    assert_eq!(text(&slots.acquire(&account, &client, &provider).await), "ya29.first");

    let out = read();
    let refreshed = out
        .lines()
        .map(parse)
        .find(|record| record["event"] == "credential.refreshed")
        .unwrap();
    assert_eq!(
        (refreshed["level"].as_str(), refreshed["rotated"].as_bool()),
        (Some("WARN"), Some(true))
    );
    assert!(!out.contains("ya29.first") && !out.contains("1//rt-v2"), "{out}");
    let slot = slots.existing(account.id()).unwrap();
    let kept = slot
        .state
        .lock()
        .await
        .refresh_token
        .as_ref()
        .map(|token| token.expose_secret().to_owned());
    assert_eq!(kept.as_deref(), Some("1//rt-v2"));
}

#[tokio::test(start_paused = true)]
async fn a_record_with_its_refresh_marker_set_needs_login_without_a_refresh() {
    let (slots, client) = (TokenSlots::new(), client_record("google"));
    let material = account(RefreshMarker::Set);
    let account = CredentialRecord::new(
        ACCOUNT.parse().unwrap(),
        "mail".parse().unwrap(),
        material,
        mail_origins(),
        Source::DirectEntry,
    );
    let provider = Provider::answering([]);

    let refusal = slots.acquire(&account.unwrap(), &client, &provider).await.unwrap_err();
    assert_eq!(refusal, AcquireRefusal::NeedsLogin(NeedsLoginCause::Uncertain));
    assert_eq!(provider.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_rotating_provider_is_not_refreshed_by_a_set_that_cannot_write() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("github-app"));
    let provider = Provider::answering([]);

    assert_eq!(
        slots.acquire(&account, &client, &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    assert_eq!(provider.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_account_record_of_another_client_gets_no_token() {
    let (slots, account) = (TokenSlots::new(), account_record());
    let other = client_record_as("9f1c2a4e-0b3d-4e5f-8a6b-7c8d9e0f1a2b", "google");
    let provider = Provider::answering([]);

    assert_eq!(
        slots.acquire(&account, &other, &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    assert_eq!(provider.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn only_the_current_generation_invalidates_the_token() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("google"));
    let provider = Provider::answering([token("ya29.first"), token("ya29.second")]);
    let stale = slots.acquire(&account, &client, &provider).await.unwrap().generation();
    assert!(slots.invalidate(account.id(), stale).await);
    // A caller that keeps getting `401` refreshes no more often than the minimum retry interval allows.
    assert_eq!(
        slots.acquire(&account, &client, &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let current = slots.acquire(&account, &client, &provider).await.unwrap().generation();

    assert!(!slots.invalidate(account.id(), stale).await);
    assert_eq!(text(&slots.acquire(&account, &client, &provider).await), "ya29.second");
    assert_eq!(provider.calls(), 2);
    assert!(slots.invalidate(account.id(), current).await);
    assert!(!slots.invalidate(account.id(), current).await);
}

#[tokio::test(start_paused = true)]
async fn debug_hides_the_tokens() {
    let (slots, account, client) = (TokenSlots::new(), account_record(), client_record("google"));
    let body = format!(r#"{{"access_token":"{MARKER}","expires_in":3600,"refresh_token":"{MARKER}"}}"#);
    let provider = Provider::answering([Ok(ProviderResponse::of(StatusCode::OK, body.as_bytes()))]);
    let acquired = slots.acquire(&account, &client, &provider).await.unwrap();

    assert_hides_marker(&acquired);
    assert_hides_marker(&slots);
    assert_hides_marker(&*slots.existing(account.id()).unwrap());
}

/// A vault holding a static record `key` for the route `fx`, and the account record `mail` with the client record it
/// names.
struct Fixture {
    _scratch: Scratch,
    lock: StateDirLock,
}

impl Fixture {
    fn new() -> Self {
        Self::with_mail("gmail.googleapis.com", mail_origins())
    }

    /// The fixture with the account record `mail` permitted to reach `origins`, naming the client record `client`
    /// whose definition lets an account reach only `resource_host`.
    fn with_mail(resource_host: &str, origins: PermittedOrigins) -> Self {
        let scratch = Scratch::new();
        let lock = StateDirLock::acquire(&scratch.0).unwrap();
        let mut vault = Vault::create(&lock, &OsFs, VaultIdentity::from_secret(IDENTITY)).unwrap();
        let fx = PermittedOrigins::new([("api.fx.example".parse().unwrap(), Port::HTTPS)].into()).unwrap();
        let material = CredentialMaterial::Static { key: "k".into() };
        vault.add(&lock, &OsFs, "key".parse().unwrap(), material, fx).unwrap();
        let (client, endpoints) = crate::service_catalog::tests::client(resource_host);
        let (client, _) = vault.add(&lock, &OsFs, "client".parse().unwrap(), client, endpoints).unwrap();
        let account = crate::service_catalog::tests::account_naming(client, RefreshMarker::Clear);
        vault.add(&lock, &OsFs, "mail".parse().unwrap(), account, origins).unwrap();
        Self { _scratch: scratch, lock }
    }

    /// A snapshot of the vault as a config check opens it.
    fn snapshot(&self) -> ServingSnapshot {
        self.snapshot_routing("fx", "key")
    }

    /// A snapshot whose one route `route` names `credential`.
    fn snapshot_routing(&self, route: &str, credential: &str) -> ServingSnapshot {
        let (vault, _) = Vault::open(&self.lock, &OsFs, VaultIdentity::from_secret(IDENTITY)).unwrap();
        let policy = policy(route, credential, &vault);
        let (clients, limiter) = parts(&policy);
        ServingSnapshot::new(policy, vault, clients, limiter).unwrap()
    }
}

pub(super) fn served(holder: &SnapshotHolder) -> Arc<ServingSnapshot> {
    match holder.load() {
        Admission::Serve(snapshot) => snapshot,
        Admission::Refuse(reason) => panic!("expected a snapshot, got a refusal: {reason:?}"),
    }
}

async fn acquire(snapshot: &ServingSnapshot, provider: &Provider) -> Result<AcquiredToken, AcquireRefusal> {
    let account = snapshot.record(&"mail".parse().unwrap()).unwrap();
    let client = snapshot.client_of(account).unwrap();
    snapshot.token_slots().acquire(account, client, provider).await
}

#[tokio::test(start_paused = true)]
async fn a_reload_keeps_the_slot_and_a_lock_clears_it() {
    let fixture = Fixture::new();
    let holder = SnapshotHolder::new(fixture.snapshot());
    let provider = Provider::answering([token("ya29.first"), token("ya29.second")]);
    let before = served(&holder);
    assert_eq!(text(&acquire(&before, &provider).await), "ya29.first");

    holder.pause().resume(fixture.snapshot());
    assert_eq!(text(&acquire(&served(&holder), &provider).await), "ya29.first");
    assert_eq!(provider.calls(), 1);

    holder.refuse(UnavailableReason::Locked);
    assert_eq!(acquire(&before, &provider).await.unwrap_err(), AcquireRefusal::TokenUnavailable);
    holder.serve(fixture.snapshot());
    assert_eq!(text(&acquire(&served(&holder), &provider).await), "ya29.second");
    assert_eq!(provider.calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_reload_without_the_record_drops_its_slot() {
    let fixture = Fixture::new();
    let holder = SnapshotHolder::new(fixture.snapshot());
    let provider = Provider::answering([token("ya29.first")]);
    let before = served(&holder);
    let record = before.record(&"mail".parse().unwrap()).unwrap().id();
    acquire(&before, &provider).await.unwrap();

    let without = Scratch::new();
    let lock = StateDirLock::acquire(&without.0).unwrap();
    let mut vault = Vault::create(&lock, &OsFs, VaultIdentity::generate()).unwrap();
    let fx = PermittedOrigins::new([("api.fx.example".parse().unwrap(), Port::HTTPS)].into()).unwrap();
    vault
        .add(
            &lock,
            &OsFs,
            "key".parse().unwrap(),
            CredentialMaterial::Static { key: "k".into() },
            fx,
        )
        .unwrap();
    let policy = policy("fx", "key", &vault);
    let (clients, limiter) = parts(&policy);
    holder.serve(ServingSnapshot::new(policy, vault, clients, limiter).unwrap());

    assert!(served(&holder).token_slots().existing(record).is_none());
    let unavailable = AcquireRefusal::TokenUnavailable;
    assert_eq!(acquire(&before, &Provider::answering([])).await.unwrap_err(), unavailable);
    assert!(served(&holder).token_slots().existing(record).is_none());
}

#[tokio::test(start_paused = true)]
async fn a_lock_during_a_refresh_leaves_no_token_usable() {
    let fixture = Fixture::new();
    let holder = SnapshotHolder::new(fixture.snapshot());
    let provider = Provider::answering([token("ya29.first")]);
    let snapshot = served(&holder);
    let lock = async {
        tokio::time::sleep(provider.delay / 2).await;
        assert_eq!(provider.calls(), 1, "the refresh is in flight");
        let _ = holder.refuse(UnavailableReason::Locked);
    };

    let (in_flight, waiter, ()) = tokio::join!(acquire(&snapshot, &provider), acquire(&snapshot, &provider), lock);

    assert_eq!(in_flight.unwrap_err(), AcquireRefusal::TokenUnavailable);
    assert_eq!(waiter.unwrap_err(), AcquireRefusal::TokenUnavailable);
    assert_eq!(provider.calls(), 1);
    let record = snapshot.record(&"mail".parse().unwrap()).unwrap().id();
    assert!(snapshot.token_slots().existing(record).is_none());
    assert!(snapshot.token_slots().is_closed());
}

/// The account record `mail`'s one permitted origin in [`gmail_snapshot`].
fn gmail_origins() -> PermittedOrigins {
    PermittedOrigins::new([("api.gmail.example".parse().unwrap(), Port::HTTPS)].into()).unwrap()
}

/// The fixture with a route `gmail` that its healthy account record `mail` may reach.
fn gmail_snapshot() -> (Fixture, ServingSnapshot) {
    let fixture = Fixture::with_mail("api.gmail.example", gmail_origins());
    let snapshot = fixture.snapshot_routing("gmail", "mail");
    (fixture, snapshot)
}

/// Makes the token slot of the loaded record `mail` learn that it needs login, as a refresh refused by the provider does.
async fn learn_needs_login(snapshot: &ServingSnapshot) {
    let provider = Provider::answering([invalid_grant()]);
    let account = snapshot.loaded_record(&"mail".parse().unwrap()).unwrap();
    let client = snapshot.client_of(account).unwrap();
    let refused = snapshot.token_slots().acquire(account, client, &provider).await;
    assert_eq!(refused.unwrap_err(), AcquireRefusal::NeedsLogin(NeedsLoginCause::Refused));
}

/// A standing as a config check found it: healthy, making no route unavailable.
fn healthy(name: &str) -> CredentialStanding {
    CredentialStanding {
        name: name.parse().unwrap(),
        standing: Standing::Healthy,
        unavailable_routes: Vec::new(),
        summary: None,
    }
}

#[tokio::test(start_paused = true)]
async fn a_needs_login_the_slot_learnt_shows_in_the_standings_with_the_routes_naming_the_record() {
    let (_fixture, snapshot) = gmail_snapshot();
    let checked = [healthy("key"), healthy("mail")];
    assert_eq!(snapshot.with_slot_causes(&checked), checked);

    learn_needs_login(&snapshot).await;

    let mail = CredentialStanding {
        standing: Standing::NeedsLogin(NeedsLoginCause::Refused),
        unavailable_routes: vec!["gmail".parse().unwrap()],
        ..healthy("mail")
    };
    assert_eq!(snapshot.with_slot_causes(&checked), [healthy("key"), mail]);
}

#[tokio::test(start_paused = true)]
async fn a_damaged_needing_login_or_unusable_standing_is_left_as_the_check_found_it_though_its_slot_needs_login() {
    let (_fixture, snapshot) = gmail_snapshot();
    learn_needs_login(&snapshot).await;
    let checked = [
        CredentialStanding {
            standing: Standing::Damaged(iron_vault_store::RecordDamage::Missing),
            ..healthy("key")
        },
        CredentialStanding {
            standing: Standing::NeedsLogin(NeedsLoginCause::Uncertain),
            ..healthy("mail")
        },
    ];
    assert_eq!(snapshot.with_slot_causes(&checked), checked);

    // The client vouches only for gmail.googleapis.com, so `mail` is unusable, and no route may name it.
    let unusable_fixture = Fixture::with_mail("gmail.googleapis.com", gmail_origins());
    let unusable = unusable_fixture.snapshot();
    assert!(
        unusable.record(&"mail".parse().unwrap()).is_none(),
        "mail reaches an origin outside its client's resource hosts"
    );
    learn_needs_login(&unusable).await;
    let checked = [CredentialStanding {
        standing: Standing::Unusable(UnusableCause::OriginOutsideResourceHosts),
        ..healthy("mail")
    }];
    assert_eq!(unusable.with_slot_causes(&checked), checked);
}
