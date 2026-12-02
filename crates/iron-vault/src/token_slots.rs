// SPDX-License-Identifier: MPL-2.0
//! Token slots: each OAuth account record's access token and refresh state, held in service memory only
//! ([oauth.md § Where the token lives](../../../design/oauth.md#where-the-token-lives),
//! [§ Non-rotating refresh](../../../design/oauth.md#non-rotating-refresh),
//! [§ Rotating refresh](../../../design/oauth.md#rotating-refresh),
//! [glossary: *Token slot*](../../../design/glossary.md#terms)).
//!
//! A request on a route that names an account record acquires a token from the record's slot:
//!
//! ```text
//! acquire(account, client)
//!   │ not an account record of this client ──────────────────────────── TokenUnavailable
//!   │ a marked record with no slot ──────────────────────────────────── NeedsLogin(cause)
//!   │ the set is closed, or the record was pruned ───────────────────── TokenUnavailable
//!   │ wait for the slot's mutex
//!   │ the set has closed ────────────────────────────────────────────── TokenUnavailable
//!   │ the slot learnt why it needs login ────────────────────────────── NeedsLogin(cause)
//!   │ a marked record whose slot has no refresh token ───────────────── NeedsLogin(cause)
//!   │ a token with more than the refresh margin left, not held back ─── that token
//!   │ rotation = "always" ───────────────────────────────────────────── the rotation transaction (rotation.rs), with its own retry check
//!   │ the last attempt started within the minimum retry interval ────── a still-valid token, else TokenUnavailable
//!   ▼ one refresh, under the slot's mutex: acquires that arrive meanwhile wait, then use its token
//! ```
//!
//! An answer from below the last needs-login check is returned only if the set is still open. If it has closed by then,
//! the slot's tokens are dropped and the answer is `TokenUnavailable`.
//!
//! A marked record needs login unless its slot holds a refresh token of its own. A serving snapshot lends a marked record
//! only when a failed completion write left its slot holding the access token back as the config check ran
//! ([`held_back`](TokenSlots::held_back)); once the retried write stores the slot's refresh token, the snapshot's marked
//! copy is stale, and the slot's token is the one every refresh and write sends.
//!
//! Record writes go through the set's [`AccountWriter`]. The service gives each epoch's set one that writes into its
//! vault. A set without one, as in tests, never writes, so it never refreshes a rotating record and keeps a refresh
//! token a `never` provider sends in the slot only.
//!
//! The slots outlive a serving snapshot. The snapshot holder gives every snapshot it serves the same [`TokenSlots`],
//! keeping only that snapshot's own account records' slots, so a reload keeps a token. When the holder ends its
//! withdrawal epoch (a lock, a failed config check, Unavailable) it closes the set: every slot is dropped, and a request
//! still running on a withdrawn snapshot cannot put one back, nor use a token a refresh brings after the close.
//!
//! The needs-login cause a slot learns is in memory only; `status` and `list` read it from the slots on each report.

mod refresh;
mod rotation;
#[cfg(test)]
mod tests;

pub use refresh::{ProviderSender, RefreshFailure};
pub use rotation::{AccountWriter, WriteFailed, WriteFuture};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use iron_vault_kinds::{AccessToken, CredentialMaterial, OAuthAccount, OAuthClient, RecordId};
use iron_vault_policy::{ProviderDefinition, Rotation};
use iron_vault_store::CredentialRecord;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::audit::AuditEvent;
use crate::audit::credential::{CredentialNeedsLogin, RefreshFailed, Refreshed};
use crate::service_catalog::needs_login;
use crate::standing::NeedsLoginCause;
use refresh::NewTokens;

/// Every OAuth account record's token slot in one withdrawal epoch, keyed by record ID.
///
/// `Debug` shows the record IDs that have a slot, and whether the set is closed; never a token.
pub struct TokenSlots {
    slots: StdMutex<Slots>,
    /// The next token generation. One counter for the whole set, so a generation is never reused within it.
    generations: AtomicU64,
}

/// The map behind the set's lock, which is held only to look a slot up, insert or drop one, never across a refresh.
#[derive(Default)]
struct Slots {
    by_record: BTreeMap<RecordId, Arc<TokenSlot>>,
    /// The records the last [`retain`](TokenSlots::retain) kept, the only ones a slot may be created for; `None` until
    /// the first, as for a set no holder serves. So a request still running on a snapshot from before a reload cannot
    /// make a slot again for a record the reload pruned.
    retained: Option<BTreeSet<RecordId>>,
    /// Set once the epoch ends; a closed set holds no slot and creates none.
    closed: bool,
    /// Writes account records for refreshes; dropped when the set closes, with the vault identity it may keep.
    writer: Option<Arc<dyn AccountWriter>>,
}

/// One account record's working state ([glossary: *Token slot*](../../../design/glossary.md#terms)).
///
/// The state sits under a `tokio` mutex, which makes refresh single-flight. The needs-login cause sits beside it so
/// that `status` and the request path's synchronous steps read it without waiting on a refresh; it is set only under the
/// mutex, and never cleared, because only a new login clears it, and a login writes a record with a new record ID.
pub struct TokenSlot {
    state: Mutex<SlotState>,
    /// A refresh token newer than the serving snapshot's copy of the record: the provider's latest, so the next refresh
    /// sends it and every record write carries it. It is set only under the state's mutex, but sits under a mutex of its
    /// own, never held across an await, so that `rm` or a login that abandons the record's grant copies it without
    /// waiting for a refresh ([`refresh_token`](TokenSlots::refresh_token)).
    refresh_token: StdMutex<Option<SecretString>>,
    needs_login: OnceLock<NeedsLoginCause>,
    /// The rotation of the provider the record's client names, set at the first acquire. A record ID names one client
    /// record for its life, so it never changes; [`TokenSlots::held_back`] reads it without the mutex.
    rotation: OnceLock<Rotation>,
}

/// What a refresh changes.
#[derive(Default)]
struct SlotState {
    token: Option<HeldToken>,
    /// Whether no write has stored the slot's refresh token yet. For `rotation = "always"` this holds the access token back.
    unstored: bool,
    /// Whether the provider's answer carried the refresh token waiting for a write, which `credential.refreshed`
    /// reports once a retried write stores it.
    rotated: bool,
    /// Whether a rotating refresh's exchange started and has not ended, whether or not its request was sent: it is still
    /// running, or it was dropped. The exchange runs under the slot's mutex, so an acquire that finds this set knows it was
    /// dropped.
    in_flight: bool,
    /// When the last refresh attempt started, whatever its outcome.
    last_attempt: Option<Instant>,
}

/// An access token in its slot.
struct HeldToken {
    token: Arc<AccessToken>,
    expires: Instant,
    /// The lifetime the provider gave, which the refresh margin depends on.
    lifetime: Duration,
    generation: TokenGeneration,
}

/// Which refresh put an access token in its slot. A request that saw an upstream `401` drops the token only if the
/// slot still holds the generation it used, so a late `401` can't discard a token refreshed since
/// ([oauth.md § Upstream 401](../../../design/oauth.md#upstream-401)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenGeneration(u64);

/// An access token a request may use, and its generation.
///
/// The token is shared with the slot, not copied, so it is wiped when the slot and the last request using it have
/// dropped it. No `Clone`; `Debug` shows the record ID and the generation only.
#[derive(Debug)]
pub struct AcquiredToken {
    token: Arc<AccessToken>,
    generation: TokenGeneration,
}

/// Why [`TokenSlots::acquire`] gives no token. Both answer `503`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AcquireRefusal {
    /// The record needs login: reason `credential_needs_login`.
    #[error("the credential needs login: {0}")]
    NeedsLogin(NeedsLoginCause),
    /// No usable access token, and none can be had now: reason `token_unavailable`.
    #[error("no access token is available")]
    TokenUnavailable,
}

/// An OAuth account record beside the client record it names.
struct OAuthPair<'a> {
    account_record: &'a CredentialRecord,
    account: &'a OAuthAccount,
    client_record: &'a CredentialRecord,
    client: &'a OAuthClient,
}

impl TokenSlots {
    /// An open set with no slots and no writer.
    pub fn new() -> Self {
        Self {
            slots: StdMutex::new(Slots::default()),
            generations: AtomicU64::new(1),
        }
    }

    /// An open set with no slots that writes account records through `writer`.
    pub fn with_writer(writer: Arc<dyn AccountWriter>) -> Self {
        let set = Self::new();
        set.lock().writer = Some(writer);
        set
    }

    /// Returns an access token for the account record `account`, whose client record is `client`, refreshing it
    /// through `provider` when the slot holds none worth using.
    ///
    /// Before it looks for a token, it checks for a refusal in this order:
    ///
    /// 1. [`AcquireRefusal::TokenUnavailable`] when `account` is not an account record of `client`.
    /// 2. [`AcquireRefusal::NeedsLogin`] when the record's refresh marker is set and it has no slot, even if the set is
    ///    closed or the record was pruned.
    /// 3. [`AcquireRefusal::TokenUnavailable`] when the set is closed, or the record was pruned: it is not one the last
    ///    [`retain`](Self::retain) kept.
    /// 4. After waiting for the slot's mutex, [`AcquireRefusal::TokenUnavailable`] when the set has closed.
    /// 5. [`AcquireRefusal::NeedsLogin`] when the slot learnt that the provider refused its refresh token or left a
    ///    rotation uncertain.
    /// 6. [`AcquireRefusal::NeedsLogin`] when the record's refresh marker is set and its slot holds no refresh token of
    ///    its own.
    ///
    /// After these checks, it is refused with [`AcquireRefusal::TokenUnavailable`] when neither the slot nor a refresh
    /// gives a token it may use, and with [`AcquireRefusal::NeedsLogin`] when the slot learns a cause. If the set has
    /// closed by then, the answer is [`AcquireRefusal::TokenUnavailable`] whatever the outcome was.
    pub async fn acquire(
        &self,
        account: &CredentialRecord,
        client: &CredentialRecord,
        provider: &impl ProviderSender,
    ) -> Result<AcquiredToken, AcquireRefusal> {
        let pair = OAuthPair::of(account, client).ok_or(AcquireRefusal::TokenUnavailable)?;
        // Only a slot that already exists can hold the access token back, so a marked record needs no new slot.
        if let Some(cause) = needs_login(account)
            && self.existing(account.id()).is_none()
        {
            return Err(AcquireRefusal::NeedsLogin(cause));
        }
        let slot = self.slot(account.id())?;
        // A later acquire finds it set already, to the same value.
        let _ = slot.rotation.set(pair.client.provider().rotation());
        let mut state = slot.state.lock().await;
        // The set may have closed while this acquire waited for the slot, behind a refresh or not.
        if self.is_closed() {
            return Err(AcquireRefusal::TokenUnavailable);
        }
        if let Some(cause) = slot.needs_login.get() {
            return Err(AcquireRefusal::NeedsLogin(*cause));
        }
        if let Some(cause) = needs_login(account)
            && !slot.has_own_refresh_token()
        {
            return Err(AcquireRefusal::NeedsLogin(cause));
        }
        let refreshed = self.answer(&slot, &mut state, &pair, provider).await;
        // A lock during the refresh must leave no token usable: neither in the slot, which waiters still reach, nor here.
        if self.is_closed() {
            state.token = None;
            slot.set_refresh_token(None);
            state.unstored = false;
            return Err(AcquireRefusal::TokenUnavailable);
        }
        refreshed
    }

    /// Drops the access token of the record `record` if, and only if, the slot still holds `generation`. Returns `true`
    /// when it dropped one.
    pub async fn invalidate(&self, record: RecordId, generation: TokenGeneration) -> bool {
        let Some(slot) = self.existing(record) else {
            return false;
        };
        let mut state = slot.state.lock().await;
        let held = state.token.as_ref().is_some_and(|token| token.generation == generation);
        if held {
            state.token = None;
        }
        held
    }

    /// Returns why the record `record` needs login, as its slot learnt it, or `None`.
    pub fn needs_login(&self, record: RecordId) -> Option<NeedsLoginCause> {
        self.existing(record).and_then(|slot| slot.needs_login.get().copied())
    }

    /// Returns the records whose slot holds a rotating refresh's access token back, waiting for each rotating slot's mutex.
    ///
    /// Only a rotating slot can hold back, and it holds its mutex for long only during a transaction, which holds the
    /// service-wide lock; a config check calls this holding that lock, so the wait is short. A slot whose first acquire
    /// has not yet run holds nothing.
    pub async fn held_back(&self) -> BTreeSet<RecordId> {
        let rotating = self
            .lock()
            .by_record
            .iter()
            .filter(|(_, slot)| slot.rotation.get() == Some(&Rotation::Always))
            .map(|(record, slot)| (*record, Arc::clone(slot)))
            .collect::<Vec<_>>();
        let mut held_back = BTreeSet::new();
        // Sequential awaits: an iterator adapter cannot await, and the set is small.
        for (record, slot) in rotating {
            if slot.state.lock().await.holds_back(Rotation::Always) {
                held_back.insert(record);
            }
        }
        held_back
    }

    /// Returns a copy of the refresh token the slot of `record` holds, or `None` when the record has no slot or its slot
    /// holds none, so the record's own token is the newest the service has. For `rm`, or a login that abandons the
    /// record's grant, to revoke the newest refresh token
    /// ([oauth.md § Removal](../../../design/oauth.md#removal)).
    ///
    /// It never waits for a refresh. With `rotation = "always"` the caller holds the service-wide lock, which a rotation
    /// holds from before its provider request until its last write, so the token cannot change before the caller's write.
    /// With `rotation = "never"` a refresh already sending its request can still put a newer token in the slot after
    /// this copy.
    pub fn refresh_token(&self, record: RecordId) -> Option<SecretString> {
        self.existing(record)?.refresh_token()
    }

    /// Keeps only the slots of the records in `records`: a new snapshot's healthy account records.
    pub fn retain(&self, records: &BTreeSet<RecordId>) {
        let mut slots = self.lock();
        slots.by_record.retain(|record, _| records.contains(record));
        slots.retained = Some(records.clone());
    }

    /// Drops every slot and the writer, and refuses to create another slot, at the end of a withdrawal epoch.
    pub fn close(&self) {
        let mut slots = self.lock();
        slots.by_record.clear();
        slots.writer = None;
        slots.closed = true;
    }

    /// The slot of `record`, created if the set has none for it yet.
    fn slot(&self, record: RecordId) -> Result<Arc<TokenSlot>, AcquireRefusal> {
        let mut slots = self.lock();
        let pruned = slots.retained.as_ref().is_some_and(|retained| !retained.contains(&record));
        if slots.closed || pruned {
            return Err(AcquireRefusal::TokenUnavailable);
        }
        Ok(Arc::clone(
            slots.by_record.entry(record).or_insert_with(|| Arc::new(TokenSlot::new())),
        ))
    }

    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    fn existing(&self, record: RecordId) -> Option<Arc<TokenSlot>> {
        self.lock().by_record.get(&record).cloned()
    }

    fn lock(&self) -> MutexGuard<'_, Slots> {
        // Every critical section is one map operation, so a poisoned lock still holds a whole map.
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn next_generation(&self) -> TokenGeneration {
        TokenGeneration(self.generations.fetch_add(1, Ordering::Relaxed))
    }

    /// Answers an acquire of a slot that may serve, which the caller has locked: with its token, or a refresh's.
    async fn answer(
        &self,
        slot: &TokenSlot,
        state: &mut SlotState,
        pair: &OAuthPair<'_>,
        provider: &impl ProviderSender,
    ) -> Result<AcquiredToken, AcquireRefusal> {
        let now = Instant::now();
        let definition = pair.client.provider();
        if let Some(fresh) = state.fresh(now, definition).filter(|_| !state.holds_back(definition.rotation())) {
            return Ok(fresh);
        }
        if definition.rotation() == Rotation::Always {
            // The rotation transaction is the only safe way to spend a rotating refresh token.
            return self.rotate(slot, state, pair, provider, now).await;
        }
        if state.retry_too_soon(now, definition.min_retry_interval()) {
            return state.valid(now).ok_or(AcquireRefusal::TokenUnavailable);
        }
        state.last_attempt = Some(now);
        self.refresh(slot, state, pair, provider, now).await
    }

    /// Sends one non-rotating refresh and records its outcome in the slot, which the caller has locked.
    async fn refresh(
        &self,
        slot: &TokenSlot,
        state: &mut SlotState,
        pair: &OAuthPair<'_>,
        provider: &impl ProviderSender,
        started: Instant,
    ) -> Result<AcquiredToken, AcquireRefusal> {
        let own = slot.refresh_token();
        let refresh_token = own.as_ref().unwrap_or(pair.account.refresh_token());
        match refresh::send(pair, refresh_token, provider).await {
            Ok(tokens) => Ok(self.store(slot, state, pair, tokens, started).await),
            Err(RefreshFailure::Refused) => Err(learn_needs_login(slot, state, pair, NeedsLoginCause::Refused)),
            Err(failure) => failed(state, pair, failure),
        }
    }

    /// Puts a non-rotating refresh's tokens in the slot, and stores a refresh token the provider sent anyway.
    async fn store(
        &self,
        slot: &TokenSlot,
        state: &mut SlotState,
        pair: &OAuthPair<'_>,
        tokens: NewTokens,
        started: Instant,
    ) -> AcquiredToken {
        let rotated = tokens.refresh_token.is_some();
        if let Some(newer) = tokens.refresh_token {
            slot.set_refresh_token(Some(newer));
            state.unstored = true;
        }
        let acquired = self.hold(state, tokens.access_token, tokens.lifetime, started);
        if state.unstored {
            self.store_unexpected(slot, state, pair).await;
        }
        Refreshed {
            credential: pair.account_record.name(),
            client: pair.client_record.name(),
            rotated,
            in_memory_only: state.unstored,
        }
        .emit();
        acquired
    }

    /// Puts an access token in the slot under a new generation. Its lifetime counts from when the refresh started, so
    /// the expiry is never later than the provider's.
    fn hold(&self, state: &mut SlotState, access_token: AccessToken, lifetime: Duration, started: Instant) -> AcquiredToken {
        let token = Arc::new(access_token);
        let generation = self.next_generation();
        state.token = Some(HeldToken {
            token: Arc::clone(&token),
            // `expires_in` is at most 366 days, so this cannot overflow; if it did, the token would expire at once.
            expires: started.checked_add(lifetime).unwrap_or(started),
            lifetime,
            generation,
        });
        AcquiredToken { token, generation }
    }
}

/// Audits a refresh that gave no token and left the record usable, and answers with a still-valid token if the slot
/// holds one.
fn failed(state: &SlotState, pair: &OAuthPair<'_>, failure: RefreshFailure) -> Result<AcquiredToken, AcquireRefusal> {
    RefreshFailed {
        credential: pair.account_record.name(),
        client: pair.client_record.name(),
        failure,
    }
    .emit();
    state.valid(Instant::now()).ok_or(AcquireRefusal::TokenUnavailable)
}

/// Marks the slot needs-login for `cause`, and drops its access token.
fn learn_needs_login(slot: &TokenSlot, state: &mut SlotState, pair: &OAuthPair<'_>, cause: NeedsLoginCause) -> AcquireRefusal {
    state.token = None;
    // Set under the slot's mutex after `acquire` saw it unset, so this is the only setter.
    let _ = slot.needs_login.set(cause);
    CredentialNeedsLogin {
        credential: pair.account_record.name(),
        client: pair.client_record.name(),
        cause,
    }
    .emit();
    AcquireRefusal::NeedsLogin(cause)
}

impl Default for TokenSlots {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for TokenSlots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slots = self.lock();
        f.debug_struct("TokenSlots")
            .field("records", &slots.by_record.keys().collect::<Vec<_>>())
            .field("closed", &slots.closed)
            .finish()
    }
}

impl TokenSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(SlotState::default()),
            refresh_token: StdMutex::new(None),
            needs_login: OnceLock::new(),
            rotation: OnceLock::new(),
        }
    }

    /// A copy of the slot's refresh token, wiped when it drops.
    fn refresh_token(&self) -> Option<SecretString> {
        self.own_refresh_token()
            .as_ref()
            .map(|token| SecretString::from(token.expose_secret()))
    }

    /// Replaces the slot's refresh token. The caller holds the state's mutex.
    fn set_refresh_token(&self, token: Option<SecretString>) {
        *self.own_refresh_token() = token;
    }

    /// Whether the slot holds a refresh token of its own, which supersedes the serving snapshot's copy of the record. Every
    /// refresh and write sends the slot's token, never the copy's, so a marked copy's token, which may be retired, is
    /// never sent.
    fn has_own_refresh_token(&self) -> bool {
        self.own_refresh_token().is_some()
    }

    fn own_refresh_token(&self) -> MutexGuard<'_, Option<SecretString>> {
        // Every critical section is one read or one assignment, so a poisoned lock still holds a whole value.
        self.refresh_token.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for TokenSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSlot")
            .field("needs_login", &self.needs_login.get())
            .finish_non_exhaustive()
    }
}

impl SlotState {
    /// Whether the slot holds a rotating refresh's access token back until a write stores its refresh token.
    fn holds_back(&self, rotation: Rotation) -> bool {
        self.unstored && rotation == Rotation::Always
    }

    /// The held token if it has more than the refresh margin left.
    fn fresh(&self, now: Instant, definition: &ProviderDefinition) -> Option<AcquiredToken> {
        let held = self.token.as_ref()?;
        let margin = definition.refresh_margin(held.lifetime);
        (held.expires.saturating_duration_since(now) > margin).then(|| held.acquired())
    }

    /// The held token if it has not expired.
    fn valid(&self, now: Instant) -> Option<AcquiredToken> {
        let held = self.token.as_ref()?;
        (now < held.expires).then(|| held.acquired())
    }

    /// Whether the last attempt started less than `interval` ago.
    fn retry_too_soon(&self, now: Instant, interval: Duration) -> bool {
        self.last_attempt
            .is_some_and(|started| now.saturating_duration_since(started) < interval)
    }
}

impl HeldToken {
    fn acquired(&self) -> AcquiredToken {
        AcquiredToken {
            token: Arc::clone(&self.token),
            generation: self.generation,
        }
    }
}

impl AcquiredToken {
    /// The access token, which carries the record ID it was issued for.
    pub fn token(&self) -> &AccessToken {
        &self.token
    }

    /// The generation the request passes to [`TokenSlots::invalidate`] on an upstream `401`.
    pub fn generation(&self) -> TokenGeneration {
        self.generation
    }
}

impl<'a> OAuthPair<'a> {
    /// Pairs the records, or `None` unless `account` is an account record that names `client`, a client record.
    fn of(account: &'a CredentialRecord, client: &'a CredentialRecord) -> Option<Self> {
        match (account.material(), client.material()) {
            (CredentialMaterial::OAuthAccount(oauth_account), CredentialMaterial::OAuthClient(oauth_client))
                if oauth_account.client() == client.id() =>
            {
                Some(Self {
                    account_record: account,
                    account: oauth_account,
                    client_record: client,
                    client: oauth_client,
                })
            }
            _ => None,
        }
    }
}
