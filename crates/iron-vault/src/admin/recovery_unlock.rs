// SPDX-License-Identifier: MPL-2.0
//! `unlock --recovery`: opens a Locked vault with the owner's recovery key and sets a new vault passphrase in the same
//! step ([recovery unlock: CLI and protocol](../../../../design/recovery-unlock.md#cli-and-protocol)).
//!
//! The service prompts for the key and the new passphrase with echo off, so no argument carries either
//! ([spec §5](../../../../design/iron-vault-specification.md#5-service-and-cli-separation-of-concerns)). The checks that
//! need no key run before the first prompt, and the rules that need no file once both entries are in. The key is judged,
//! and the new passphrase compared with the approval passphrases, only under the service-wide lock, which the service
//! never holds while it waits for the owner; that is the service context's part.

use std::sync::Arc;

use iron_vault_store::{StoreFs, WhichPassphrase};

use super::dispatch::{AdminHandler, HandlerFuture};
use super::init::chosen;
use super::principal::AdminPrincipal;
use super::protocol::{AdminRequest, AdminResponse, ErrorCode, Prompt};
use super::recovery_check::{KEY_PROMPT, recovery_key};
use super::server::{Exchange, ExchangeError};
use super::unlock::{self, OWNER_LOCK_KEPT, state_name};
use crate::audit::AuditEvent;
use crate::audit::vault::RecoveryUnlockRefused;
use crate::service_context::{RecoveryUnlockRefusal, RecoveryUnlocked, ServiceContext};
use crate::service_state::ServiceState;

/// The new vault passphrase's two secret prompts.
const PASSPHRASE_PROMPTS: [&str; 2] = ["New vault passphrase", "Repeat the new vault passphrase"];

/// Sent after the key, before the passphrase prompts: the rules the owner must meet, and what happens to the old one.
const NOTICE: &str = "Choose a new vault passphrase of at least 12 characters, different from every approval passphrase. Once the \
recovery unlock finishes, unlock refuses the forgotten vault passphrase.\n";

/// `unlock --recovery`'s handler, acting on the running service.
pub(super) struct RecoveryUnlock<F> {
    service: Arc<ServiceContext<F>>,
}

impl<F> RecoveryUnlock<F> {
    pub(super) fn new(service: Arc<ServiceContext<F>>) -> Self {
        Self { service }
    }
}

impl<F: StoreFs + Send + Sync + 'static> AdminHandler for RecoveryUnlock<F> {
    fn handle<'a>(&'a self, _principal: AdminPrincipal, _request: AdminRequest, exchange: &'a mut Exchange) -> HandlerFuture<'a> {
        Box::pin(self.run(exchange))
    }
}

impl<F: StoreFs + Send + Sync + 'static> RecoveryUnlock<F> {
    /// Refuses before any prompt when the state, the initialization state, memory or the recovery key attempt limit rules
    /// it out, then collects the key and the new passphrase. There is no second try within one exchange.
    async fn run(&self, exchange: &mut Exchange) -> Result<AdminResponse, ExchangeError> {
        if let Err(refusal) = self.service.recovery_unlock_allowed().await {
            return Ok(refused(refusal));
        }
        let prompt = Prompt {
            label: KEY_PROMPT.to_owned(),
            secret: true,
            switchable: false,
        };
        let Some(key) = recovery_key(exchange.prompt(&prompt).await?) else {
            return Ok(invalid_key());
        };
        exchange.notice(NOTICE).await?;
        let passphrase = match chosen(exchange, PASSPHRASE_PROMPTS, WhichPassphrase::Vault).await? {
            Ok(passphrase) => passphrase,
            Err(rule) => return Ok(rule_broken(&rule)),
        };
        Ok(match self.service.recovery_unlock(key, passphrase).await {
            Ok(unlocked) => settled(unlocked),
            Err(refusal) => refused(refusal),
        })
    }
}

/// Logs and answers text that is no recovery key. The service context never sees it, so the handler logs it.
fn invalid_key() -> AdminResponse {
    let refusal = RecoveryUnlockRefusal::InvalidKey;
    RecoveryUnlockRefused { refusal: &refusal }.emit();
    refused(refusal)
}

/// Logs a passphrase rule broken at the prompts as `passphrase_rejected`, and answers with the rule's name, which holds
/// nothing typed.
fn rule_broken(rule: &str) -> AdminResponse {
    RecoveryUnlockRefused {
        refusal: &RecoveryUnlockRefusal::PassphraseRejected,
    }
    .emit();
    error(ErrorCode::PassphraseRejected, format!("{rule}; nothing was changed"))
}

/// Returns the response for the state the recovery unlock settled in. The new passphrase is in force either way.
fn settled(unlocked: RecoveryUnlocked) -> AdminResponse {
    match unlocked.state {
        ServiceState::Ready => AdminResponse::RecoveryUnlock {
            owner_lock_removed: unlocked.owner_lock_removed,
            vault_id: unlocked.vault_id,
            recorded: unlocked.record_error.is_none(),
        },
        other => error(
            ErrorCode::UnlockedUnavailable,
            format!(
                "the vault unlocked with the recovery key and has a new vault passphrase, but the config check failed: the service is {}{}",
                state_name(other),
                if unlocked.owner_lock_removed { "" } else { OWNER_LOCK_KEPT },
            ),
        ),
    }
}

/// Answers a refusal with its code and its own message, which names no key or passphrase text. A check shared with
/// `unlock` is answered as `unlock` answers it.
fn refused(refusal: RecoveryUnlockRefusal) -> AdminResponse {
    match refusal {
        RecoveryUnlockRefusal::Unlock(shared) => unlock::refused(shared),
        other => error(code(&other), other.to_string()),
    }
}

/// Returns a refusal's code ([recovery unlock: Error codes](../../../../design/recovery-unlock.md#error-codes)).
const fn code(refusal: &RecoveryUnlockRefusal) -> ErrorCode {
    match refusal {
        RecoveryUnlockRefusal::WrongState(_) => ErrorCode::WrongState,
        RecoveryUnlockRefusal::KeyRejected(_) | RecoveryUnlockRefusal::NotRecoveryRole => ErrorCode::UnlockDenied,
        RecoveryUnlockRefusal::RateLimited(_) => ErrorCode::UnlockRateLimited,
        RecoveryUnlockRefusal::InvalidKey => ErrorCode::RecoveryKeyInvalid,
        RecoveryUnlockRefusal::EmptyPassphrase | RecoveryUnlockRefusal::PassphraseRejected => ErrorCode::PassphraseRejected,
        RecoveryUnlockRefusal::SetInvalid(_) => ErrorCode::RecipientSetInvalid,
        RecoveryUnlockRefusal::InventoryDamaged(_) => ErrorCode::RecipientInventoryDamaged,
        // `refused` answers a shared check as `unlock` does, so this arm is never asked; memory is code 27 there.
        RecoveryUnlockRefusal::Unlock(_)
        | RecoveryUnlockRefusal::ClockUnusable
        | RecoveryUnlockRefusal::Unavailable(_)
        | RecoveryUnlockRefusal::InventoryWrite(_)
        | RecoveryUnlockRefusal::SealFailed(_)
        | RecoveryUnlockRefusal::Failed(_)
        | RecoveryUnlockRefusal::Interrupted => ErrorCode::UnlockFailed,
    }
}

fn error(code: ErrorCode, message: String) -> AdminResponse {
    AdminResponse::Error { code, message }
}

#[cfg(test)]
mod tests;
