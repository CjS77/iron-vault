// SPDX-License-Identifier: MPL-2.0
use std::collections::BTreeSet;
use std::future::{pending, ready};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::StatusCode;
use iron_vault_kinds::{CredentialMaterial, MAX_SECRET_LEN, OAuthAccount, RefreshMarker, VerifiedAccount};
use iron_vault_policy::{CheckedProviderRequest, CredentialName};
use iron_vault_store::fault_fs::FaultFs;
use iron_vault_store::{CredentialRecord, ErrorKindLabel, INITIAL_CONFIG, RecordId, StateDirLock, Vault, VaultIdentity};
use secrecy::ExposeSecret;
use tokio::sync::{Mutex as TokioMutex, OwnedMutexGuard};

use super::super::tests::{IDENTITY, Provider, client_record_as, invalid_grant, mail_origins, served, text, token};
use super::{AccountWriter, WriteFailed, WriteFuture};
use crate::config_check::activate_config;
use crate::library_error::LibraryError;
use crate::logging::tests::{capture_here, parse};
use crate::service_catalog::ServiceCatalog;
use crate::service_catalog::tests::{account_naming, client};
use crate::service_state::UnavailableReason;
use crate::serving_snapshot::tests::{NoAccounts, Scratch, parts};
use crate::serving_snapshot::{ServingSnapshot, SnapshotHolder};
use crate::standing::NeedsLoginCause;
use crate::token_slots::{AcquireRefusal, AcquiredToken, ProviderSender, TokenSlots};
use crate::upstream::provider::{ProviderError, ProviderResponse};

/// A vault on a fault filesystem holding the account record `mail` and the client record it names, written through the [`AccountWriter`] a service
/// would give its token slots.
struct Disk {
    _scratch: Scratch,
    lock: StateDirLock,
    fs: StdMutex<FaultFs>,
    service_wide: Arc<TokioMutex<()>>,
    /// Each write's refresh token and marker, in order, failed or not.
    writes: StdMutex<Vec<(String, RefreshMarker)>>,
    /// The numbers of the writes that fail, counting from 0.
    failing: StdMutex<BTreeSet<usize>>,
}

impl Disk {
    fn new() -> Arc<Self> {
        Self::with_account(|client| account_naming(client, RefreshMarker::Clear))
    }

    /// A vault whose `mail` record holds the material `account` makes for the client record's ID.
    fn with_account(account: impl FnOnce(RecordId) -> CredentialMaterial) -> Arc<Self> {
        let scratch = Scratch::new();
        let lock = StateDirLock::acquire(&scratch.0).unwrap();
        let fs = FaultFs::new();
        let mut vault = Vault::create(&lock, &fs, identity()).unwrap();
        let (client, endpoints) = client("gmail.googleapis.com");
        let client = vault.add(&lock, &fs, "client".parse().unwrap(), client, endpoints).unwrap().0;
        vault.add(&lock, &fs, mail(), account(client), mail_origins()).unwrap();
        Arc::new(Self {
            _scratch: scratch,
            lock,
            fs: StdMutex::new(fs),
            service_wide: Arc::new(TokioMutex::new(())),
            writes: StdMutex::new(Vec::new()),
            failing: StdMutex::new(BTreeSet::new()),
        })
    }

    /// The vault as a config check, or a restart, opens it.
    fn open(&self) -> Vault {
        Vault::open(&self.lock, &*self.fs.lock().unwrap(), identity()).unwrap().0
    }

    /// The refresh token and marker the vault holds for `mail`.
    fn held(&self) -> (String, RefreshMarker) {
        let vault = self.open();
        let account = oauth_account(vault.record(&mail()).unwrap());
        (account.refresh_token().expose_secret().to_owned(), account.marker())
    }

    fn writes(&self) -> Vec<(String, RefreshMarker)> {
        self.writes.lock().unwrap().clone()
    }

    fn fail_write(&self, number: usize) {
        self.failing.lock().unwrap().insert(number);
    }

    fn calls(&self) -> usize {
        self.fs.lock().unwrap().trace().len()
    }

    fn slots(self: &Arc<Self>) -> TokenSlots {
        TokenSlots::with_writer(Arc::clone(self) as Arc<dyn AccountWriter>)
    }

    fn write(&self, record: CredentialRecord) -> Result<(), WriteFailed> {
        let fs = self.fs.lock().unwrap();
        let (mut vault, _) = Vault::open(&self.lock, &*fs, identity()).map_err(io)?;
        let written = vault.update_in_place(&self.lock, &*fs, record.id(), record);
        written.map(drop).map_err(|error| WriteFailed(error.kind_label()))
    }
}

impl AccountWriter for Disk {
    fn try_lock(&self) -> Option<OwnedMutexGuard<()>> {
        Arc::clone(&self.service_wide).try_lock_owned().ok()
    }

    fn update_in_place(&self, _: &Arc<OwnedMutexGuard<()>>, record: CredentialRecord) -> WriteFuture<'_> {
        let account = oauth_account(&record);
        let mut writes = self.writes.lock().unwrap();
        let number = writes.len();
        writes.push((account.refresh_token().expose_secret().to_owned(), account.marker()));
        drop(writes);
        let result = match self.failing.lock().unwrap().contains(&number) {
            true => Err(io(())),
            false => self.write(record),
        };
        Box::pin(ready(result))
    }
}

fn io<E>(_: E) -> WriteFailed {
    WriteFailed(ErrorKindLabel::fixed("io"))
}

fn identity() -> VaultIdentity {
    VaultIdentity::from_secret(IDENTITY)
}

fn mail() -> CredentialName {
    "mail".parse().unwrap()
}

/// A client record with the shipped definition `provider` and the record ID that `account` names. The vault's own client
/// record only lets the account's origins pass the catalog's resource-host check; the refresh runs on `provider`'s definition.
fn client_named_by(account: &CredentialRecord, provider: &str) -> CredentialRecord {
    client_record_as(&oauth_account(account).client().to_string(), provider)
}

fn oauth_account(record: &CredentialRecord) -> &iron_vault_kinds::OAuthAccount {
    match record.material() {
        CredentialMaterial::OAuthAccount(account) => account,
        other => panic!("not an account record: {other:?}"),
    }
}

/// A token response that rotates the refresh token to `refresh_token`.
fn rotated(access_token: &str, refresh_token: &str) -> Result<ProviderResponse, ProviderError> {
    let body = format!(r#"{{"access_token":"{access_token}","expires_in":3600,"token_type":"bearer","refresh_token":"{refresh_token}"}}"#);
    Ok(ProviderResponse::of(StatusCode::OK, body.as_bytes()))
}

async fn acquire(slots: &TokenSlots, vault: &Vault, provider: &str, sender: &impl ProviderSender) -> Result<AcquiredToken, AcquireRefusal> {
    slots
        .acquire(
            vault.record(&mail()).unwrap(),
            &client_named_by(vault.record(&mail()).unwrap(), provider),
            sender,
        )
        .await
}

/// The first audit record of `event` in the captured output.
fn event(out: &str, event: &str) -> serde_json::Value {
    out.lines()
        .map(parse)
        .find(|record| record["event"] == event)
        .unwrap_or_else(|| panic!("no {event} in {out}"))
}

fn held(refresh_token: &str, marker: RefreshMarker) -> (String, RefreshMarker) {
    (refresh_token.to_owned(), marker)
}

/// The snapshot a config check builds from `vault` while the slots of `held_back` hold their access tokens back, as
/// `config_check::run` does, for the store's initial config: it names no route, so only the records matter.
fn checked(vault: Vault, held_back: BTreeSet<RecordId>) -> ServingSnapshot {
    let policy = activate_config(INITIAL_CONFIG, &ServiceCatalog::holding_back(&vault, &held_back), &NoAccounts).unwrap();
    let (clients, limiter) = parts(&policy);
    ServingSnapshot::holding_back(policy, vault, clients, limiter, held_back).unwrap()
}

/// A holder serving the vault on disk, whose token slots write through `disk`.
fn serving(disk: &Arc<Disk>) -> SnapshotHolder {
    let holder = SnapshotHolder::refusing(UnavailableReason::Checking);
    holder.serve_writing_through(checked(disk.open(), BTreeSet::new()), Arc::clone(disk) as Arc<dyn AccountWriter>);
    holder
}

/// Runs a config check as the service does: it holds the service-wide lock from asking the slots what they hold back
/// until it serves the snapshot it built from the vault on disk.
async fn recheck(disk: &Disk, holder: &SnapshotHolder) {
    let _service_wide = Arc::clone(&disk.service_wide).lock_owned().await;
    let pause = holder.pause();
    let held_back = holder.held_back().await;
    pause.resume(checked(disk.open(), held_back));
}

/// Acquires `mail`'s token through the snapshot `holder` serves, as a request on a route naming it would.
async fn acquire_served(holder: &SnapshotHolder, sender: &impl ProviderSender) -> Result<AcquiredToken, AcquireRefusal> {
    let snapshot = served(holder);
    let account = snapshot.record(&mail()).expect("the snapshot lends the account record");
    snapshot
        .token_slots()
        .acquire(account, &client_named_by(account, "github-app"), sender)
        .await
}

#[tokio::test(start_paused = true)]
async fn a_rotation_writes_the_marker_then_the_new_refresh_token_before_it_publishes() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([rotated("ghu_first", "ghr_v2")]);
    let (_guard, read) = capture_here();

    assert_eq!(text(&acquire(&slots, &vault, "github-app", &provider).await), "ghu_first");

    assert_eq!(
        disk.writes(),
        [held("1//rt-v1", RefreshMarker::Set), held("ghr_v2", RefreshMarker::Clear)]
    );
    assert_eq!(disk.held(), held("ghr_v2", RefreshMarker::Clear));
    let out = read();
    let refreshed = event(&out, "credential.refreshed");
    assert_eq!(
        (refreshed["level"].as_str(), refreshed["rotated"].as_bool()),
        (Some("INFO"), Some(true))
    );
    assert!(
        !out.contains("ghu_first") && !out.contains("ghr_v2") && !out.contains("1//rt-v1"),
        "{out}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_next_rotation_sends_the_slots_refresh_token_not_the_snapshots() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([rotated("ghu_first", "ghr_v2"), rotated("ghu_second", "ghr_v3")]);
    acquire(&slots, &vault, "github-app", &provider).await.unwrap();

    tokio::time::advance(Duration::from_secs(1801)).await;
    assert_eq!(text(&acquire(&slots, &vault, "github-app", &provider).await), "ghu_second");

    assert_eq!(
        disk.writes()[2..],
        [held("ghr_v2", RefreshMarker::Set), held("ghr_v3", RefreshMarker::Clear)]
    );
}

#[tokio::test(start_paused = true)]
async fn a_rotating_refresh_starts_at_half_the_token_lifetime() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([rotated("ghu_first", "ghr_v2"), rotated("ghu_second", "ghr_v3")]);
    acquire(&slots, &vault, "github-app", &provider).await.unwrap();

    // The first refresh took the provider's 200 ms, and the lifetime counts from when it started.
    tokio::time::advance(Duration::from_secs(1799)).await;
    assert_eq!(text(&acquire(&slots, &vault, "github-app", &provider).await), "ghu_first");
    assert_eq!(provider.calls(), 1);

    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(text(&acquire(&slots, &vault, "github-app", &provider).await), "ghu_second");
    assert_eq!(provider.calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_refused_rotation_needs_login_and_leaves_the_marker() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([invalid_grant()]);

    let refused = AcquireRefusal::NeedsLogin(NeedsLoginCause::Refused);
    assert_eq!(acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(), refused);
    assert_eq!(acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(), refused);

    assert_eq!(provider.calls(), 1);
    assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Set));
}

#[tokio::test(start_paused = true)]
async fn an_uncertain_rotation_needs_login_and_leaves_the_marker() {
    let answers = [
        Err(ProviderError::Interrupted),
        Err(ProviderError::Timeout),
        Ok(ProviderResponse::of(StatusCode::SERVICE_UNAVAILABLE, b"")),
        Ok(ProviderResponse::of(StatusCode::OK, b"<html>")),
        Ok(ProviderResponse::of(StatusCode::UNAUTHORIZED, br#"{"error":"invalid_client"}"#)),
    ];
    for answer in answers {
        let disk = Disk::new();
        let (slots, vault) = (disk.slots(), disk.open());
        let provider = Provider::answering([answer]);
        let uncertain = AcquireRefusal::NeedsLogin(NeedsLoginCause::Uncertain);

        assert_eq!(acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(), uncertain);

        assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Set));
        // A restart reads the marker and sends nothing.
        let restarted = disk.open();
        assert_eq!(
            acquire(&disk.slots(), &restarted, "github-app", &provider).await.unwrap_err(),
            uncertain
        );
        assert_eq!(provider.calls(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn an_undelivered_rotation_clears_the_marker_and_answers_unavailable() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([Err(ProviderError::Connect)]);

    assert_eq!(
        acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );

    assert_eq!(
        disk.writes(),
        [held("1//rt-v1", RefreshMarker::Set), held("1//rt-v1", RefreshMarker::Clear)]
    );
    assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Clear));
}

#[tokio::test(start_paused = true)]
async fn an_undelivered_rotation_after_two_rotations_clears_the_marker_with_the_second_rotations_refresh_token() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let answers = [
        rotated("ghu_first", "ghr_v2"),
        rotated("ghu_second", "ghr_v3"),
        Err(ProviderError::Connect),
    ];
    let provider = Provider::answering(answers);
    acquire(&slots, &vault, "github-app", &provider).await.unwrap();
    tokio::time::advance(Duration::from_secs(1801)).await;
    acquire(&slots, &vault, "github-app", &provider).await.unwrap();
    tokio::time::advance(Duration::from_secs(3601)).await;

    assert_eq!(
        acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );

    // The vault this acquire read still holds the login's refresh token; clearing the marker with it would hand the
    // next refresh a token the provider already rotated away.
    assert_eq!(
        disk.writes()[4..],
        [held("ghr_v3", RefreshMarker::Set), held("ghr_v3", RefreshMarker::Clear)]
    );
    assert_eq!(disk.held(), held("ghr_v3", RefreshMarker::Clear));
    assert_eq!(provider.calls(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_failed_marker_write_sends_nothing() {
    let disk = Disk::new();
    disk.fail_write(0);
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([]);
    let (_guard, read) = capture_here();

    assert_eq!(
        acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );

    assert_eq!(provider.calls(), 0);
    assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Clear));
    assert_eq!(event(&read(), "credential.refresh-failed")["failure"], "marker_write");
}

#[tokio::test(start_paused = true)]
async fn a_failed_completion_write_holds_the_token_back_until_a_retried_write_stores_it() {
    let disk = Disk::new();
    disk.fail_write(1);
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([rotated("ghu_first", "ghr_v2")]);
    let (_guard, read) = capture_here();

    let unavailable = AcquireRefusal::TokenUnavailable;
    assert_eq!(acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(), unavailable);
    let failed = event(&read(), "credential.refresh-write-failed");
    assert_eq!(
        (failed["level"].as_str(), failed["error_kind"].as_str()),
        (Some("ERROR"), Some("io"))
    );
    assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Set));

    // While the service-wide lock is busy the token stays held back.
    let busy = Arc::clone(&disk.service_wide).try_lock_owned().unwrap();
    assert_eq!(acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(), unavailable);
    drop(busy);

    // Acquiring against a freshly opened vault, which reads the marked record, while the slot is still in the set: the
    // slot holding the token back retries the write and serves it.
    let marked = disk.open();
    assert_eq!(text(&acquire(&slots, &marked, "github-app", &provider).await), "ghu_first");
    assert_eq!(provider.calls(), 1);
    assert_eq!(disk.held(), held("ghr_v2", RefreshMarker::Clear));
    assert!(!read().contains("ghr_v2"));
}

/// `mail`'s material with so many granted scopes that its record is near the size limit: it fits with a short refresh
/// token, and not with one of [`MAX_SECRET_LEN`].
fn account_near_the_limit(client: RecordId) -> CredentialMaterial {
    let scopes = (0..114).map(|i| format!("{i:03}{}", "s".repeat(500)).parse().unwrap()).collect();
    let verified = VerifiedAccount::new(
        "https://accounts.google.com".to_owned(),
        "1084".to_owned(),
        "a@example.com".to_owned(),
    );
    let account = OAuthAccount::new("1//rt-v1".into(), client, scopes, verified.unwrap(), RefreshMarker::Clear);
    CredentialMaterial::OAuthAccount(account.unwrap())
}

#[tokio::test(start_paused = true)]
async fn a_completion_write_too_large_to_load_again_fails_as_any_other_and_keeps_the_marked_record() {
    let disk = Disk::with_account(account_near_the_limit);
    let (slots, vault) = (disk.slots(), disk.open());
    let refresh_token = format!("ghr_v2{}", "x".repeat(MAX_SECRET_LEN - 6));
    let provider = Provider::answering([rotated("ghu_first", &refresh_token)]);
    let (_guard, read) = capture_here();

    // The second acquire retries the write with the refresh token the slot holds, and sends no request.
    for attempt in 1..=2 {
        assert_eq!(
            acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(),
            AcquireRefusal::TokenUnavailable
        );
        assert_eq!((provider.calls(), disk.writes().len()), (1, 1 + attempt));
        assert_eq!(disk.writes()[attempt], held(&refresh_token, RefreshMarker::Clear));
        assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Set));
    }

    let out = read();
    let failed = event(&out, "credential.refresh-write-failed");
    assert_eq!(
        (failed["level"].as_str(), failed["error_kind"].as_str()),
        (Some("ERROR"), Some("too_large"))
    );
    assert!(!out.contains("ghr_v2") && !out.contains("ghu_first"), "{out}");
}

#[tokio::test(start_paused = true)]
async fn a_config_check_after_a_failed_completion_write_keeps_the_slot_and_the_next_acquire_retries_the_write() {
    let disk = Disk::new();
    disk.fail_write(1);
    let holder = serving(&disk);
    let provider = Provider::answering([rotated("ghu_first", "ghr_v2")]);
    assert_eq!(
        acquire_served(&holder, &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Set));

    recheck(&disk, &holder).await;

    let snapshot = served(&holder);
    let record = snapshot.record(&mail()).expect("the marked record stays usable").id();
    assert!(snapshot.token_slots().existing(record).is_some());
    assert_eq!(snapshot.needs_login(&mail()), None);
    assert_eq!(text(&acquire_served(&holder, &provider).await), "ghu_first");
    assert_eq!(disk.held(), held("ghr_v2", RefreshMarker::Clear));
    // The snapshot's copy is still marked, but the slot's stored refresh token is the one it sends from now on.
    assert_eq!(text(&acquire_served(&holder, &provider).await), "ghu_first");
    assert_eq!(provider.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_config_check_finds_a_marked_record_with_no_held_back_slot_needs_login() {
    let disk = Disk::new();
    // The provider never saw the request, but the write that clears the marker fails, so the marker stays set.
    disk.fail_write(1);
    let holder = serving(&disk);
    let provider = Provider::answering([Err(ProviderError::Connect)]);
    let record = served(&holder).record(&mail()).unwrap().id();
    assert_eq!(
        acquire_served(&holder, &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Set));

    recheck(&disk, &holder).await;

    let snapshot = served(&holder);
    assert!(snapshot.record(&mail()).is_none());
    assert_eq!(snapshot.needs_login(&mail()), Some(NeedsLoginCause::Uncertain));
    assert!(snapshot.token_slots().existing(record).is_none());
    let marked = disk.open();
    assert_eq!(
        acquire(snapshot.token_slots(), &marked, "github-app", &provider).await.unwrap_err(),
        AcquireRefusal::NeedsLogin(NeedsLoginCause::Uncertain)
    );
    assert_eq!(provider.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_retried_completion_write_reports_whether_the_answer_rotated() {
    let disk = Disk::new();
    disk.fail_write(1);
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([token("ghu_kept")]);
    let (_guard, read) = capture_here();
    acquire(&slots, &vault, "github-app", &provider).await.unwrap_err();

    assert_eq!(text(&acquire(&slots, &vault, "github-app", &provider).await), "ghu_kept");

    assert_eq!(event(&read(), "credential.refreshed")["rotated"], false);
    assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Clear));
}

#[tokio::test(start_paused = true)]
async fn a_busy_lock_serves_a_valid_token_and_refuses_an_expired_one() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([rotated("ghu_first", "ghr_v2")]);
    acquire(&slots, &vault, "github-app", &provider).await.unwrap();
    let _busy = Arc::clone(&disk.service_wide).try_lock_owned().unwrap();

    tokio::time::advance(Duration::from_secs(1801)).await;
    assert_eq!(text(&acquire(&slots, &vault, "github-app", &provider).await), "ghu_first");

    tokio::time::advance(Duration::from_secs(1800)).await;
    assert_eq!(
        acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );
    assert_eq!(provider.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_never_providers_refresh_token_is_stored_by_the_completion_write_alone() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let body = br#"{"access_token":"ya29.first","expires_in":3600,"refresh_token":"1//rt-v2"}"#;
    let provider = Provider::answering([Ok(ProviderResponse::of(StatusCode::OK, body))]);
    let (_guard, read) = capture_here();

    assert_eq!(text(&acquire(&slots, &vault, "google", &provider).await), "ya29.first");

    assert_eq!(disk.writes(), [held("1//rt-v2", RefreshMarker::Clear)]);
    let refreshed = event(&read(), "credential.refreshed");
    assert_eq!(
        (refreshed["level"].as_str(), refreshed["rotated"].as_bool()),
        (Some("INFO"), Some(true))
    );
}

#[tokio::test(start_paused = true)]
async fn a_never_providers_refresh_token_stays_in_memory_while_the_lock_is_busy() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let body = br#"{"access_token":"ya29.first","expires_in":3600,"refresh_token":"1//rt-v2"}"#;
    let provider = Provider::answering([Ok(ProviderResponse::of(StatusCode::OK, body))]);
    let _busy = Arc::clone(&disk.service_wide).try_lock_owned().unwrap();
    let (_guard, read) = capture_here();

    assert_eq!(text(&acquire(&slots, &vault, "google", &provider).await), "ya29.first");

    assert_eq!(disk.writes(), []);
    assert_eq!(event(&read(), "credential.refreshed")["level"], "WARN");
}

/// The slot's refresh token for `mail`, as `rm` or a login that abandons the grant copies it.
fn slot_refresh_token(slots: &TokenSlots, vault: &Vault) -> Option<String> {
    let record = vault.record(&mail()).unwrap().id();
    slots.refresh_token(record).map(|token| token.expose_secret().to_owned())
}

#[tokio::test(start_paused = true)]
async fn the_slots_refresh_token_is_none_without_a_slot_and_the_rotated_one_after_a_failed_completion_write() {
    let disk = Disk::new();
    disk.fail_write(1);
    let (slots, vault) = (disk.slots(), disk.open());
    let provider = Provider::answering([rotated("ghu_first", "ghr_v2")]);

    assert_eq!(slot_refresh_token(&slots, &vault), None);
    assert_eq!(
        acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(),
        AcquireRefusal::TokenUnavailable
    );

    assert_eq!(slot_refresh_token(&slots, &vault).as_deref(), Some("ghr_v2"));
    assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Set));
}

#[tokio::test(start_paused = true)]
async fn the_slots_refresh_token_is_copied_while_a_never_refresh_holds_the_slot() {
    let disk = Disk::new();
    let (slots, vault) = (disk.slots(), disk.open());
    let body = br#"{"access_token":"ya29.first","expires_in":3600,"refresh_token":"1//rt-v2"}"#;
    let provider = Provider::answering([Ok(ProviderResponse::of(StatusCode::OK, body)), token("ya29.second")]);
    let _busy = Arc::clone(&disk.service_wide).try_lock_owned().unwrap();
    assert_eq!(text(&acquire(&slots, &vault, "google", &provider).await), "ya29.first");
    tokio::time::advance(Duration::from_secs(3600)).await;

    let refreshing = acquire(&slots, &vault, "google", &provider);
    tokio::pin!(refreshing);
    // The second refresh is out at the provider, holding the slot's state mutex.
    assert!(tokio::time::timeout(provider.delay / 2, &mut refreshing).await.is_err());
    assert_eq!(provider.calls(), 2);

    assert_eq!(slot_refresh_token(&slots, &vault).as_deref(), Some("1//rt-v2"));
    assert_eq!(text(&refreshing.await), "ya29.second");
}

/// A provider that rotates: each refresh retires the token it was sent. It refuses a retired token and counts it as a
/// replay, and can stall for ever before or after it takes its first request in.
struct Rotating {
    current: StdMutex<String>,
    issued: AtomicUsize,
    replays: AtomicUsize,
    stall: StdMutex<Option<Stall>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stall {
    BeforeDelivery,
    AfterDelivery,
}

impl Rotating {
    fn new(stall: Option<Stall>) -> Self {
        Self {
            current: StdMutex::new("1//rt-v1".to_owned()),
            issued: AtomicUsize::new(1),
            replays: AtomicUsize::new(0),
            stall: StdMutex::new(stall),
        }
    }

    fn replays(&self) -> usize {
        self.replays.load(Ordering::SeqCst)
    }

    fn answer(&self, sent: &str) -> Result<ProviderResponse, ProviderError> {
        let mut current = self.current.lock().unwrap();
        if *current != sent {
            self.replays.fetch_add(1, Ordering::SeqCst);
            return invalid_grant();
        }
        let n = self.issued.fetch_add(1, Ordering::SeqCst) + 1;
        *current = format!("1//rt-v{n}");
        rotated(&format!("ghu_{n}"), &current)
    }
}

impl ProviderSender for Rotating {
    async fn send_provider(&self, request: CheckedProviderRequest) -> Result<ProviderResponse, ProviderError> {
        let sent = refresh_token_in(&request);
        let stall = self.stall.lock().unwrap().take();
        if stall == Some(Stall::BeforeDelivery) {
            pending::<()>().await;
        }
        let answer = self.answer(&sent);
        if stall == Some(Stall::AfterDelivery) {
            pending::<()>().await;
        }
        answer
    }
}

fn refresh_token_in(request: &CheckedProviderRequest) -> String {
    let body = request.body().unwrap_or_default().as_bytes();
    url::form_urlencoded::parse(body)
        .find(|(name, _)| name == "refresh_token")
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

/// Runs one acquire through `provider` with the power cut after `k` more filesystem calls, crashes, and acquires again
/// from the vault as a restart opens it. Returns the restart's answer, and whether the cut hit any call.
async fn crash_at(k: usize, client: &str, provider: &Rotating) -> (Result<AcquiredToken, AcquireRefusal>, bool) {
    let disk = Disk::new();
    let vault = disk.open();
    let cut = disk.calls() + k;
    disk.fs.lock().unwrap().cut_power_after(cut);
    let _ = acquire(&disk.slots(), &vault, client, provider).await;
    let hit = disk.calls() > cut;
    disk.fs.lock().unwrap().crash();
    let restarted = disk.open();
    (acquire(&disk.slots(), &restarted, client, provider).await, hit)
}

#[tokio::test(start_paused = true)]
async fn a_crash_at_any_filesystem_call_opens_to_a_token_or_needs_login_never_a_replay() {
    let mut k = 0;
    loop {
        let provider = Rotating::new(None);
        let (answer, hit) = crash_at(k, "github-app", &provider).await;
        assert!(
            matches!(answer, Ok(_) | Err(AcquireRefusal::NeedsLogin(_))),
            "a crash after {k} calls opened to {answer:?}"
        );
        assert_eq!(provider.replays(), 0, "a crash after {k} calls replayed a retired refresh token");
        if !hit {
            // No call failed, so the transaction finished before the crash, after the last directory fsync.
            assert!(answer.is_ok(), "a crash after a whole transaction opened to {answer:?}");
            break;
        }
        k += 1;
    }
    assert!(k > 10, "the sweep covered only {k} crash points");
}

#[tokio::test(start_paused = true)]
async fn a_crash_before_the_request_or_after_the_response_opens_to_needs_login() {
    for stall in [Stall::BeforeDelivery, Stall::AfterDelivery] {
        let disk = Disk::new();
        let vault = disk.open();
        let provider = Rotating::new(Some(stall));
        let slots = disk.slots();
        let stalled = tokio::time::timeout(Duration::from_secs(60), acquire(&slots, &vault, "github-app", &provider));
        assert!(stalled.await.is_err(), "the stalled refresh answered");
        disk.fs.lock().unwrap().crash();

        let restarted = disk.open();
        assert_eq!(
            acquire(&disk.slots(), &restarted, "github-app", &provider).await.unwrap_err(),
            AcquireRefusal::NeedsLogin(NeedsLoginCause::Uncertain)
        );
        assert_eq!(provider.replays(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn an_acquire_dropped_while_its_request_was_out_leaves_the_slot_needing_login() {
    for stall in [Stall::BeforeDelivery, Stall::AfterDelivery] {
        let disk = Disk::new();
        let (slots, vault) = (disk.slots(), disk.open());
        let provider = Rotating::new(Some(stall));
        let stalled = tokio::time::timeout(Duration::from_secs(60), acquire(&slots, &vault, "github-app", &provider));
        assert!(stalled.await.is_err(), "the stalled refresh answered");

        assert_eq!(
            acquire(&slots, &vault, "github-app", &provider).await.unwrap_err(),
            AcquireRefusal::NeedsLogin(NeedsLoginCause::Uncertain)
        );
        assert_eq!(provider.replays(), 0);
        assert_eq!(disk.held(), held("1//rt-v1", RefreshMarker::Set));
    }
}

#[tokio::test(start_paused = true)]
async fn a_rotating_provider_declared_never_ends_in_needs_login_after_a_crash_never_in_a_token_from_a_replay() {
    let mut k = 0;
    loop {
        let provider = Rotating::new(None);
        let (answer, hit) = crash_at(k, "google", &provider).await;
        match (&answer, provider.replays()) {
            (Ok(_), 0) | (Err(AcquireRefusal::NeedsLogin(NeedsLoginCause::Refused)), 1) => {}
            (other, replays) => panic!("a crash after {k} calls opened to {other:?} after {replays} replays"),
        }
        if !hit {
            break;
        }
        k += 1;
    }
}
