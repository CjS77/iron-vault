// SPDX-License-Identifier: MPL-2.0
//! Replacing the operational identity in a recovery unlock: the new one is enrolled, sealed into `operational.age`,
//! and only then is every other `operational` recipient retired
//! ([spec §14](../../../design/iron-vault-specification.md#14-recipients-startup-and-memory),
//! [write order](../../../design/recovery-unlock.md#write-order),
//! [Store API](../../../design/recovery-unlock.md#store-api)).
//!
//! Each way in is a file pair: a passphrase needs its `operational.age` and its recipient in `identity.age`. Enrolling
//! first makes `identity.age` accept whichever `operational.age` is on disk, and retiring last drops the old recipient
//! only once the new envelope has been read back. Every rewrap keeps the recovery stanza and is proved with the recovery
//! key, so a crash anywhere leaves the recovery key opening the vault, beside the passphrase the table names:
//!
//! ```text
//! step        durable change                    a failure here: vault_passphrase
//! ──────────  ────────────────────────────────  ──────────────────────────────────────────────────
//! Enroll      identity.age, recipients.age      Old, whatever the change's `committed`
//! Passphrase  operational.age                   Old before the rename; Either at the dir fsync or the read back
//! Retire      identity.age, recipients.age      New
//! ```
//!
//! No marker file is needed: the retire step keeps only the new recipient, so running again after any failure retires
//! whatever an earlier run left.

#[cfg(test)]
mod tests;

use std::fmt;

use thiserror::Error;

use crate::recipient_inventory::{keeping_only_operational, with_operational};
use crate::rewrap::rewrap_to;
use crate::{
    ChangeCommitted, ReadError, RecipientChangeError, RecipientChangeWriteError, RecipientIdentity, RecipientInventory, RecipientKey,
    RewrappedIdentity, StateDirLock, StoreFs, UtcSecond, VaultIdentity, WriteError, WriteStep, read_passphrase_envelope,
    write_passphrase_envelope,
};

/// Names a step the store runs in [`replace_operational_identity`], in order: steps 2 to 4 of the recovery unlock's
/// write order. Step 1, `open`, is the service's, so it has no variant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceOperationalStep {
    /// The recipient change that enrolls the new `operational` recipient beside every current one.
    Enroll,
    /// Writing `operational.age` with the new passphrase envelope and reading it back.
    Passphrase,
    /// The recipient change that retires every `operational` recipient but the new one.
    Retire,
}

impl ReplaceOperationalStep {
    /// Returns the step's label in the audit log's `vault.recovery-unlock-failed` record, where the service's own `open`
    /// is the one label not listed here.
    pub fn label(self) -> &'static str {
        match self {
            Self::Enroll => "enroll",
            Self::Passphrase => "passphrase",
            Self::Retire => "retire",
        }
    }
}

impl fmt::Display for ReplaceOperationalStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Says which vault passphrase opens the vault after a failed step, beside the recovery key, which always does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultPassphraseInForce {
    /// The forgotten passphrase: `operational.age` was not replaced.
    Old,
    /// Both: the new `operational.age` is in place but may not survive power loss, and the old recipient is kept.
    Either,
    /// The new passphrase: `operational.age` was replaced and read back.
    New,
}

impl VaultPassphraseInForce {
    /// Returns the value's label in the audit log.
    pub fn label(self) -> &'static str {
        match self {
            Self::Old => "old",
            Self::Either => "either",
            Self::New => "new",
        }
    }

    /// Says what the value means for the owner, for the error's message.
    fn in_words(self) -> &'static str {
        match self {
            Self::Old => "the vault passphrase is unchanged",
            Self::Either => "the new vault passphrase was written but may not survive a power loss, and the old one is still enrolled",
            Self::New => "the new vault passphrase is set, and the forgotten passphrase's recipient may still be enrolled",
        }
    }
}

impl fmt::Display for VaultPassphraseInForce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Says what went wrong at a step. It names files and rules, never key material.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReplaceOperationalFault {
    /// A recipient change was refused, or failed up to its commit point.
    #[error(transparent)]
    Change(#[from] RecipientChangeError),
    /// The enroll change committed but its inventory or cleanup step failed. The passphrase step waits for a change
    /// that finished, because the retire change's staged inventory would overwrite this one's.
    #[error("the change committed but did not finish: {0}")]
    Unfinished(RecipientChangeWriteError),
    /// `operational.age` could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// `operational.age` could not be read back.
    #[error(transparent)]
    Read(#[from] ReadError),
    /// `operational.age` as read back is not the envelope just written.
    #[error("operational.age as read back is not the envelope just written")]
    EnvelopeMismatch,
}

/// Reports a failed step of [`replace_operational_identity`]. Nothing later ran.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("replacing the operational identity failed at its {step} step: {fault}; {}", self.vault_passphrase().in_words())]
pub struct ReplaceOperationalError {
    step: ReplaceOperationalStep,
    fault: ReplaceOperationalFault,
}

impl ReplaceOperationalError {
    /// Returns the step that failed.
    pub fn step(&self) -> ReplaceOperationalStep {
        self.step
    }

    /// Returns what went wrong.
    pub fn fault(&self) -> &ReplaceOperationalFault {
        &self.fault
    }

    /// Returns how far the failed recipient change got, for the enroll and retire steps; `None` for the passphrase
    /// step, which is no recipient change. A refused or unproved change wrote nothing, so it says
    /// [`ChangeCommitted::No`].
    pub fn committed(&self) -> Option<ChangeCommitted> {
        match &self.fault {
            ReplaceOperationalFault::Change(RecipientChangeError::Write(error)) => Some(error.committed()),
            ReplaceOperationalFault::Change(_) => Some(ChangeCommitted::No),
            ReplaceOperationalFault::Unfinished(_) => Some(ChangeCommitted::Yes),
            ReplaceOperationalFault::Write(_) | ReplaceOperationalFault::Read(_) | ReplaceOperationalFault::EnvelopeMismatch => None,
        }
    }

    /// Returns which vault passphrase opens the vault now, as the design's
    /// [failure table](../../../design/recovery-unlock.md#write-order) gives it.
    ///
    /// A rename whose directory fsync failed is in place but may not survive power loss, and a failed read back cannot
    /// say what is on disk; the old recipient is still enrolled in both cases, so either passphrase may open the vault.
    pub fn vault_passphrase(&self) -> VaultPassphraseInForce {
        match (self.step, &self.fault) {
            (ReplaceOperationalStep::Enroll, _) => VaultPassphraseInForce::Old,
            (
                ReplaceOperationalStep::Passphrase,
                ReplaceOperationalFault::Write(WriteError::Io {
                    step: WriteStep::SyncDir, ..
                }),
            ) => VaultPassphraseInForce::Either,
            (ReplaceOperationalStep::Passphrase, ReplaceOperationalFault::Write(_)) => VaultPassphraseInForce::Old,
            (ReplaceOperationalStep::Passphrase, _) => VaultPassphraseInForce::Either,
            (ReplaceOperationalStep::Retire, _) => VaultPassphraseInForce::New,
        }
    }
}

/// The new operational identity a recovery unlock enrolls, with the passphrase envelope that holds it.
///
/// `identity` and `envelope` must be the pair [`crate::seal_passphrase_envelope`] produced: the envelope is never opened
/// here, so with a mismatched pair the retire step would leave the new passphrase opening an identity that is not
/// enrolled, and only the recovery key would open the vault.
pub struct NewOperational<'a> {
    /// The new operational identity, which proves both rewraps.
    pub identity: &'a RecipientIdentity,
    /// `identity` sealed to the new vault passphrase by [`crate::seal_passphrase_envelope`].
    pub envelope: &'a [u8],
    /// The UTC second the new recipient is enrolled, read by the caller, because the store never reads the clock.
    pub enrolled_at: UtcSecond,
}

/// Replaces the operational identity: enrolls `new`, writes its passphrase envelope, then retires every other
/// `operational` recipient, and returns how many it retired
/// ([write order](../../../design/recovery-unlock.md#write-order) steps 2 to 4).
///
/// The caller holds the service-wide lock and passes the vault identity `recovery` unwrapped and `inventory`, the one
/// the inventory check just opened. Both rewraps are proved, before they are written, to unwrap to `vault` with the new
/// operational identity and with `recovery`. Only `operational` entries change, so every other recipient, the approval
/// state, the manifest and every record stay as they are.
///
/// A step runs only when the one before it finished: the passphrase step after an enroll change that committed and
/// finished, and the retire step after a write and read back with no error. A retire change that commits but leaves its
/// inventory or cleanup step unfinished still succeeds: the change stands, and the next inventory check finishes it.
pub fn replace_operational_identity(
    lock: &StateDirLock,
    fs: &impl StoreFs,
    vault: &VaultIdentity,
    inventory: &RecipientInventory,
    recovery: &RecipientIdentity,
    new: &NewOperational<'_>,
) -> Result<usize, ReplaceOperationalError> {
    let key = new.identity.recipient_key();
    let provers = [new.identity, recovery];
    let enrolled = enroll(lock, fs, vault, inventory, &key, new.enrolled_at, &provers)?;
    write_envelope(lock, fs, new.envelope)?;
    retire(lock, fs, vault, &enrolled, &key, &provers)
}

/// Runs the enroll step and returns the inventory it wrote.
fn enroll(
    lock: &StateDirLock,
    fs: &impl StoreFs,
    vault: &VaultIdentity,
    inventory: &RecipientInventory,
    key: &RecipientKey,
    enrolled_at: UtcSecond,
    provers: &[&RecipientIdentity],
) -> Result<RecipientInventory, ReplaceOperationalError> {
    let next = with_operational(inventory, key.clone(), enrolled_at)
        .map_err(RecipientChangeError::from)
        .map_err(at(ReplaceOperationalStep::Enroll))?;
    match rewrap_to(lock, fs, vault, next, provers).map_err(at(ReplaceOperationalStep::Enroll))? {
        RewrappedIdentity {
            inventory,
            unfinished: None,
        } => Ok(inventory),
        RewrappedIdentity {
            unfinished: Some(error), ..
        } => Err(at(ReplaceOperationalStep::Enroll)(ReplaceOperationalFault::Unfinished(error))),
    }
}

/// Runs the passphrase step: writes `operational.age` and requires the same bytes back.
fn write_envelope(lock: &StateDirLock, fs: &impl StoreFs, envelope: &[u8]) -> Result<(), ReplaceOperationalError> {
    write_passphrase_envelope(lock, fs, envelope).map_err(at(ReplaceOperationalStep::Passphrase))?;
    let read_back = read_passphrase_envelope(lock, fs).map_err(at(ReplaceOperationalStep::Passphrase))?;
    match read_back == envelope {
        true => Ok(()),
        false => Err(at(ReplaceOperationalStep::Passphrase)(ReplaceOperationalFault::EnvelopeMismatch)),
    }
}

/// Runs the retire step on `enrolled`, the inventory the enroll step wrote, and returns how many recipients it retired.
fn retire(
    lock: &StateDirLock,
    fs: &impl StoreFs,
    vault: &VaultIdentity,
    enrolled: &RecipientInventory,
    key: &RecipientKey,
    provers: &[&RecipientIdentity],
) -> Result<usize, ReplaceOperationalError> {
    let next = keeping_only_operational(enrolled, key)
        .map_err(RecipientChangeError::from)
        .map_err(at(ReplaceOperationalStep::Retire))?;
    let retired = enrolled.entries().len().saturating_sub(next.entries().len());
    rewrap_to(lock, fs, vault, next, provers)
        .map(|_| retired)
        .map_err(at(ReplaceOperationalStep::Retire))
}

fn at<E: Into<ReplaceOperationalFault>>(step: ReplaceOperationalStep) -> impl FnOnce(E) -> ReplaceOperationalError {
    move |fault| ReplaceOperationalError { step, fault: fault.into() }
}
