// SPDX-License-Identifier: MPL-2.0
//! The recovery unlock events ([recovery unlock: Audit](../../../../../design/recovery-unlock.md#audit)).
//!
//! They carry fixed labels, a vault ID and a public recipient key only: never the recovery key's text, either vault
//! passphrase, an operational identity's secret text or the store's error text.

use iron_vault_store::{
    ChangeCommitted, ErrorKindLabel, InventoryDamage, RecipientKey, RecoveryCheckError, StateFileName, VaultId, VaultPassphraseInForce,
};

use crate::audit::{AUDIT_TARGET, AuditEvent, EventName};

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

/// `vault.recovery-unlock-refused`: a recovery unlock ended before its first write of its own.
#[derive(Debug, Clone, Copy)]
pub enum RecoveryUnlockRefused<'a> {
    /// The recovery key attempt limit is cooling down for `retry_after` more seconds.
    RateLimited {
        /// Whole seconds until a try is allowed again.
        retry_after: u64,
    },
    /// The text is not a recovery key.
    InvalidKey,
    /// The new vault passphrase opens an approver key envelope.
    PassphraseRejected,
    /// The key was judged and does not open this vault: `not_a_recipient` or `identity_unverified`.
    KeyRejected(&'a RecoveryCheckError),
    /// The key opens this vault but is not enrolled with role `recovery`.
    NotRecoveryRole,
    /// A file the open needs could not be read or is malformed, so the key was not judged.
    Unavailable(&'a RecoveryCheckError),
    /// The inventory check found the recipient inventory missing or damaged.
    InventoryDamaged(InventoryDamage),
    /// Enrolling the new operational recipient breaks the recipient change rule.
    SetInvalid,
}

impl RecoveryUnlockRefused<'_> {
    /// Returns the `refusal` label. A rejected key's is the store's: `not_a_recipient` or `identity_unverified`.
    fn label(&self) -> ErrorKindLabel {
        match self {
            Self::RateLimited { .. } => ErrorKindLabel::fixed("rate_limited"),
            Self::InvalidKey => ErrorKindLabel::fixed("invalid_key"),
            Self::PassphraseRejected => ErrorKindLabel::fixed("passphrase_rejected"),
            Self::KeyRejected(error) => error.error_kind_label(),
            Self::NotRecoveryRole => ErrorKindLabel::fixed("not_recovery_role"),
            Self::Unavailable(_) => ErrorKindLabel::fixed("unavailable"),
            Self::InventoryDamaged(_) => ErrorKindLabel::fixed("inventory_damaged"),
            Self::SetInvalid => ErrorKindLabel::fixed("set_invalid"),
        }
    }
}

impl AuditEvent for RecoveryUnlockRefused<'_> {
    const NAME: EventName = EventName("vault.recovery-unlock-refused");

    fn emit(&self) {
        let unavailable = match self {
            Self::Unavailable(error) => Some(*error),
            _ => None,
        };
        tracing::warn!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            refusal = self.label().as_str(),
            retry_after = match self {
                Self::RateLimited { retry_after } => Some(*retry_after),
                _ => None,
            },
            file = unavailable.and_then(RecoveryCheckError::file).map(StateFileName::as_str),
            error_kind = unavailable.map(|error| error.error_kind_label()).as_ref().map(ErrorKindLabel::as_str),
            inventory_damage = match self {
                Self::InventoryDamaged(damage) => Some(damage.label()),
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
