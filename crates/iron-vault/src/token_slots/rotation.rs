// SPDX-License-Identifier: MPL-2.0
//! The rotation transaction: how a refresh spends a refresh token that the provider retires as it answers
//! ([oauth.md § Rotating refresh][r], [§ Failures][f], [future spec §1.3][s]).
//!
//! ```text
//! a refresh is due, rotation = "always"
//!   │ an earlier exchange started and was dropped ───────────────── NeedsLogin(uncertain)
//!   │ the service-wide lock is busy ─────────────────────────────── a still-valid token, else TokenUnavailable
//!   │ a held-back token: retry the completion write ─── fails ───── TokenUnavailable
//!   │ the request check refuses ─────────────────────────────────── a still-valid token, else TokenUnavailable
//!   │ write the record with the refresh marker set ─── fails ────── a still-valid token, else TokenUnavailable
//!   │ send one refresh request
//!   │   refused ─────────────────────────────────────────────────── NeedsLogin(refused); the marker stays
//!   │   maybe delivered, 5xx, unparseable or another error ──────── NeedsLogin(uncertain); the marker stays
//!   │   certainly not delivered ─── write the marker cleared ────── a still-valid token, else TokenUnavailable
//!   ▼ write the new refresh token with the marker cleared, then publish the access token
//!       the write fails ─── the access token is held back ──────── TokenUnavailable until a retried write lands
//! ```
//!
//! The service-wide lock is only tried, never waited for, and is held until the transaction's last write ends. Every
//! write carries the refresh token the request sent, or the provider's new one: after a rotation the serving
//! snapshot's copy of the record holds a retired token, and only the slot holds the current one. A write built from
//! that copy could put a retired token on disk with the marker cleared, and a restart would send it.
//!
//! For `rotation = "never"`, a refresh token the provider sends anyway is stored by the completion write alone, without
//! the marker: the provider has not retired the record's, so a failed write loses nothing.
//!
//! [r]: ../../../../design/oauth.md#rotating-refresh
//! [f]: ../../../../design/oauth.md#failures
//! [s]: ../../../../design/future-specifications.md#13-refresh-token-rotation-and-crash-recovery

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use iron_vault_kinds::{CredentialMaterial, OAuthAccount, RefreshMarker};
use iron_vault_store::{CredentialRecord, ErrorKindLabel};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::OwnedMutexGuard;
use tokio::time::Instant;

use super::refresh::{self, NewTokens};
use super::{
    AcquireRefusal, AcquiredToken, OAuthPair, ProviderSender, RefreshFailure, SlotState, TokenSlot, TokenSlots, learn_needs_login,
};
use crate::audit::AuditEvent;
use crate::audit::credential::{RefreshWriteFailed, Refreshed};
use crate::standing::NeedsLoginCause;

#[cfg(test)]
mod tests;

/// The future of one [`AccountWriter::update_in_place`].
pub type WriteFuture<'a> = Pin<Box<dyn Future<Output = Result<(), WriteFailed>> + Send + 'a>>;

/// Writes an OAuth account record in place for a refresh, under the service-wide lock
/// ([glossary: *Service-wide lock*](../../../../design/glossary.md#terms)).
///
/// The service's writer opens the vault from the kept vault identity and runs `Vault::update_in_place`; tests write
/// through a fault filesystem.
pub trait AccountWriter: Send + Sync {
    /// Takes the service-wide lock without waiting, or `None` while an admin command or a config check holds it.
    fn try_lock(&self) -> Option<OwnedMutexGuard<()>>;

    /// Writes `record` over the vault's record with the same record ID while the caller holds the service-wide lock,
    /// `locked`. Succeeds only once the write is durable. A writer that runs the write in a task of its own keeps a
    /// clone of `locked` there, so the lock stays held until the write ends even if this future is dropped.
    fn update_in_place(&self, locked: &Arc<OwnedMutexGuard<()>>, record: CredentialRecord) -> WriteFuture<'_>;
}

/// Why an account record write failed, as the label its audit event carries; never the error's text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the account record write failed: {0}")]
pub struct WriteFailed(pub ErrorKindLabel);

/// The writer, and the service-wide lock it holds for one transaction.
pub(super) struct Locked {
    writer: Arc<dyn AccountWriter>,
    guard: Arc<OwnedMutexGuard<()>>,
}

impl TokenSlots {
    /// Takes the service-wide lock through the set's writer, or `None` when the set has no writer or the lock is busy.
    pub(super) fn try_lock_writer(&self) -> Option<Locked> {
        let writer = self.lock().writer.clone()?;
        let guard = Arc::new(writer.try_lock()?);
        Some(Locked { writer, guard })
    }

    /// Answers an acquire whose slot is due a rotating refresh, or holds its access token back. The caller has locked
    /// the slot and checked that the record may be refreshed.
    pub(super) async fn rotate(
        &self,
        slot: &TokenSlot,
        state: &mut SlotState,
        pair: &OAuthPair<'_>,
        provider: &impl ProviderSender,
        now: Instant,
    ) -> Result<AcquiredToken, AcquireRefusal> {
        if state.in_flight {
            // An earlier exchange started and was dropped (its caller went away), whether or not its request was sent. The
            // slot can't tell which, so the provider may have retired the token.
            return Err(learn_needs_login(slot, state, pair, NeedsLoginCause::Uncertain));
        }
        let Some(locked) = self.try_lock_writer() else {
            // A held-back access token is published only after the write that stores its refresh token.
            return state.valid(now).filter(|_| !state.unstored).ok_or(AcquireRefusal::TokenUnavailable);
        };
        if state.unstored {
            complete(&locked, state, pair).await?;
            Refreshed::of(pair, state.rotated, false).emit();
            if let Some(valid) = state.valid(now) {
                return Ok(valid);
            }
        }
        if state.retry_too_soon(now, pair.client.provider().min_retry_interval()) {
            return state.valid(now).ok_or(AcquireRefusal::TokenUnavailable);
        }
        state.last_attempt = Some(now);
        self.rotate_locked(slot, state, pair, provider, &locked, now).await
    }

    /// Writes the marker, sends one refresh and writes its outcome, all under `locked`.
    async fn rotate_locked(
        &self,
        slot: &TokenSlot,
        state: &mut SlotState,
        pair: &OAuthPair<'_>,
        provider: &impl ProviderSender,
        locked: &Locked,
        started: Instant,
    ) -> Result<AcquiredToken, AcquireRefusal> {
        let sent = copy(state.refresh_token.as_ref().unwrap_or(pair.account.refresh_token()));
        let request = match refresh::request(pair, &sent) {
            Ok(request) => request,
            Err(failure) => return super::failed(state, pair, failure),
        };
        if write(locked, pair, &sent, RefreshMarker::Set).await.is_err() {
            return super::failed(state, pair, RefreshFailure::MarkerWrite);
        }
        // Cleared only once the exchange ends, so a future dropped during it leaves the slot knowing the token may be spent.
        state.in_flight = true;
        let exchanged = refresh::exchange(pair, request, provider).await;
        state.in_flight = false;
        match exchanged {
            Ok(tokens) => self.complete_rotation(state, pair, locked, tokens, sent, started).await,
            Err(RefreshFailure::Refused) => Err(learn_needs_login(slot, state, pair, NeedsLoginCause::Refused)),
            Err(failure @ RefreshFailure::NotDelivered) => {
                // The provider never saw the token, so it is still current. If this write fails the marker stays: a
                // restart before the next refresh finds needs-login, which is safe.
                let _ = write(locked, pair, &sent, RefreshMarker::Clear).await;
                super::failed(state, pair, failure)
            }
            Err(_) => Err(learn_needs_login(slot, state, pair, NeedsLoginCause::Uncertain)),
        }
    }

    /// Puts a rotating refresh's tokens in the slot, held back, then publishes the access token once the completion
    /// write has stored the refresh token. A provider that sent none did not rotate, so the token sent stays current.
    async fn complete_rotation(
        &self,
        state: &mut SlotState,
        pair: &OAuthPair<'_>,
        locked: &Locked,
        tokens: NewTokens,
        sent: SecretString,
        started: Instant,
    ) -> Result<AcquiredToken, AcquireRefusal> {
        let rotated = tokens.refresh_token.is_some();
        let refresh_token = tokens.refresh_token.unwrap_or(sent);
        let acquired = self.hold(state, tokens.access_token, tokens.lifetime, started);
        state.refresh_token = Some(refresh_token);
        (state.unstored, state.rotated) = (true, rotated);
        complete(locked, state, pair).await?;
        Refreshed::of(pair, rotated, false).emit();
        Ok(acquired)
    }

    /// Stores a refresh token a `rotation = "never"` provider sent, with the completion write alone, when the
    /// service-wide lock is free. A failed write leaves it in the slot only; the record's token still works.
    pub(super) async fn store_unexpected(&self, state: &mut SlotState, pair: &OAuthPair<'_>) {
        let (Some(locked), Some(refresh_token)) = (self.try_lock_writer(), state.refresh_token.as_ref()) else {
            return;
        };
        if write(&locked, pair, refresh_token, RefreshMarker::Clear).await.is_ok() {
            state.unstored = false;
        }
    }
}

/// Writes the slot's refresh token with the marker cleared, which publishes a held-back access token. A failure keeps
/// it held back and is audited.
async fn complete(locked: &Locked, state: &mut SlotState, pair: &OAuthPair<'_>) -> Result<(), AcquireRefusal> {
    let refresh_token = state.refresh_token.as_ref().ok_or(AcquireRefusal::TokenUnavailable)?;
    match write(locked, pair, refresh_token, RefreshMarker::Clear).await {
        Ok(()) => {
            state.unstored = false;
            Ok(())
        }
        Err(WriteFailed(error_kind)) => {
            RefreshWriteFailed {
                credential: pair.account_record.name(),
                client: pair.client_record.name(),
                error_kind: &error_kind,
            }
            .emit();
            Err(AcquireRefusal::TokenUnavailable)
        }
    }
}

/// Writes the pair's account record with `refresh_token` and `marker`, every other field as the record holds it.
async fn write(locked: &Locked, pair: &OAuthPair<'_>, refresh_token: &SecretString, marker: RefreshMarker) -> Result<(), WriteFailed> {
    let record = account_update(pair, refresh_token, marker)?;
    locked.writer.update_in_place(&locked.guard, record).await
}

/// The pair's account record with `refresh_token` and `marker` in place of its own.
fn account_update(pair: &OAuthPair<'_>, refresh_token: &SecretString, marker: RefreshMarker) -> Result<CredentialRecord, WriteFailed> {
    // The fields come from a record that was valid when it was read, so neither check fails in practice.
    let invalid = || WriteFailed(ErrorKindLabel::fixed("invalid_record"));
    let held = pair.account;
    let account = OAuthAccount::new(
        copy(refresh_token),
        held.client(),
        held.scopes().clone(),
        held.account().clone(),
        marker,
    )
    .map_err(|_| invalid())?;
    let record = pair.account_record;
    CredentialRecord::new(
        record.id(),
        record.name().clone(),
        CredentialMaterial::OAuthAccount(account),
        record.origins().clone(),
        record.source(),
    )
    .map_err(|_| invalid())
}

/// A second copy of a refresh token, for a record or for the request, wiped when it drops.
fn copy(token: &SecretString) -> SecretString {
    SecretString::from(token.expose_secret())
}

impl<'a> Refreshed<'a> {
    /// The event for a refresh of the pair's account record.
    fn of(pair: &OAuthPair<'a>, rotated: bool, in_memory_only: bool) -> Self {
        Self {
            credential: pair.account_record.name(),
            client: pair.client_record.name(),
            rotated,
            in_memory_only,
        }
    }
}
