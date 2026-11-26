// SPDX-License-Identifier: MPL-2.0
//! The recovery unlock events ([recovery unlock: Audit](../../../../../design/recovery-unlock.md#audit)).
//!
//! They carry fixed labels, a vault ID and a public recipient key only: never the recovery key's text, either vault
//! passphrase, an operational identity's secret text or the store's error text. They name the service context's
//! refusal, so they build only where it does.

use iron_vault_store::{ChangeCommitted, ErrorKindLabel, RecipientKey, RecoveryCheckError, StateFileName, VaultId, VaultPassphraseInForce};

use crate::audit::{AUDIT_TARGET, AuditEvent, EventName};
use crate::service_context::RecoveryUnlockRefusal;

/// `vault.recovery-unlock`: every write finished and the new vault passphrase is in force.
#[derive(Debug, Clone, Copy)]
pub struct RecoveryUnlocked<'a> {
    /// The vault the recovery key opened.
    pub vault_id: VaultId,
    /// The new operational recipient's key, which is public.
    pub recipient: &'a RecipientKey,
    /// How many operational recipients were retired.
    pub retired: usize,
    /// Why the recovery check record was not written; `None` when it was.
    pub record_error: Option<&'a ErrorKindLabel>,
}

impl AuditEvent for RecoveryUnlocked<'_> {
    const NAME: EventName = EventName("vault.recovery-unlock");

    fn emit(&self) {
        tracing::info!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            vault_id = self.vault_id.to_string().as_str(),
            recipient = self.recipient.to_string().as_str(),
            retired = self.retired,
            recorded = self.record_error.is_none(),
            error_kind = self.record_error.map(ErrorKindLabel::as_str),
            "recovery unlock set a new vault passphrase",
        );
    }
}

/// `vault.recovery-unlock-refused`: a recovery unlock ended before its first write of its own. It is emitted only for the
/// refusals the catalogue lists: by the service context, or by the admin handler for text that is no key and a passphrase
/// rule broken at the prompts. A write failure is `vault.recovery-unlock-failed`.
#[derive(Debug, Clone, Copy)]
pub struct RecoveryUnlockRefused<'a> {
    /// Why, recorded by fixed labels only.
    pub refusal: &'a RecoveryUnlockRefusal,
}

impl RecoveryUnlockRefused<'_> {
    /// Returns the `refusal` label. A rejected key's is the store's: `not_a_recipient` or `identity_unverified`.
    fn label(&self) -> ErrorKindLabel {
        ErrorKindLabel::fixed(match self.refusal {
            RecoveryUnlockRefusal::KeyRejected(error) => return error.error_kind_label(),
            RecoveryUnlockRefusal::RateLimited(_) => "rate_limited",
            RecoveryUnlockRefusal::InvalidKey => "invalid_key",
            RecoveryUnlockRefusal::PassphraseRejected => "passphrase_rejected",
            RecoveryUnlockRefusal::NotRecoveryRole => "not_recovery_role",
            RecoveryUnlockRefusal::Unavailable(_) => "unavailable",
            RecoveryUnlockRefusal::InventoryDamaged(_) => "inventory_damaged",
            RecoveryUnlockRefusal::SetInvalid(_) => "set_invalid",
            // Never this event: these log `vault.unlock-refused`, `vault.recovery-unlock-failed` or nothing.
            RecoveryUnlockRefusal::WrongState(_)
            | RecoveryUnlockRefusal::Unlock(_)
            | RecoveryUnlockRefusal::EmptyPassphrase
            | RecoveryUnlockRefusal::ClockUnusable
            | RecoveryUnlockRefusal::InventoryWrite(_)
            | RecoveryUnlockRefusal::SealFailed(_)
            | RecoveryUnlockRefusal::Failed(_)
            | RecoveryUnlockRefusal::Interrupted => "not_refused",
        })
    }
}

impl AuditEvent for RecoveryUnlockRefused<'_> {
    const NAME: EventName = EventName("vault.recovery-unlock-refused");

    fn emit(&self) {
        let unavailable = match self.refusal {
            RecoveryUnlockRefusal::Unavailable(error) => Some(error),
            _ => None,
        };
        tracing::warn!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            refusal = self.label().as_str(),
            retry_after = match self.refusal {
                RecoveryUnlockRefusal::RateLimited(cooling) => Some(cooling.retry_after),
                _ => None,
            },
            file = unavailable.and_then(RecoveryCheckError::file).map(StateFileName::as_str),
            error_kind = unavailable.map(RecoveryCheckError::error_kind_label).as_ref().map(ErrorKindLabel::as_str),
            inventory_damage = match self.refusal {
                RecoveryUnlockRefusal::InventoryDamaged(damage) => Some(damage.label()),
                _ => None,
            },
            "recovery unlock refused, the service stays Locked",
        );
    }
}

/// `vault.recovery-unlock-failed`: the open's inventory check write, or a write step, failed, and the service stayed
/// Locked.
#[derive(Debug, Clone)]
pub struct RecoveryUnlockFailed {
    /// The step's label: `open`, `enroll`, `passphrase` or `retire`.
    pub step: &'static str,
    /// What went wrong, as a fixed label.
    pub error_kind: ErrorKindLabel,
    /// How far the step's recipient change got, for `enroll` and `retire`.
    pub committed: Option<ChangeCommitted>,
    /// Which vault passphrase opens the vault now, beside the recovery key.
    pub vault_passphrase: VaultPassphraseInForce,
}

impl AuditEvent for RecoveryUnlockFailed {
    const NAME: EventName = EventName("vault.recovery-unlock-failed");

    fn emit(&self) {
        tracing::warn!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            step = self.step,
            error_kind = self.error_kind.as_str(),
            committed = self.committed.map(ChangeCommitted::label),
            vault_passphrase = self.vault_passphrase.label(),
            "recovery unlock failed, the service stays Locked",
        );
    }
}
