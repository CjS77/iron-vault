// SPDX-License-Identifier: MPL-2.0
//! Audit events of a record upgrade, which the service runs unattended whenever it opens the vault for a config check
//! ([glossary: record upgrade](../../../../../design/glossary.md#terms)).

use iron_vault_policy::CredentialName;
use iron_vault_store::{ErrorKindLabel, RecordId};

use crate::audit::{AUDIT_TARGET, AuditEvent, EventName};

/// The record payload version a record upgrade reads, the one 0.6.0-alpha wrote.
const FROM_VERSION: u64 = 1;
/// The record payload version a record upgrade writes.
const TO_VERSION: u64 = 2;

/// `vault.record-upgraded`: a record read as payload version 1 was rewritten as version 2, under its record ID.
#[derive(Debug, Clone, Copy)]
pub struct RecordUpgraded<'a> {
    /// The credential's configured name.
    pub credential: &'a CredentialName,
    /// The record's ID, which the upgrade keeps.
    pub record_id: RecordId,
}

impl AuditEvent for RecordUpgraded<'_> {
    const NAME: EventName = EventName("vault.record-upgraded");

    fn emit(&self) {
        tracing::info!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            record_id = self.record_id.to_string().as_str(),
            from_version = FROM_VERSION,
            to_version = TO_VERSION,
            "a credential record was rewritten in the current record payload version",
        );
    }
}

/// `vault.record-upgrade-failed`: a record upgrade failed. The record keeps serving as payload version 1, and the next
/// open of the vault tries again, so it blocks neither unlock nor serving.
#[derive(Debug, Clone, Copy)]
pub struct RecordUpgradeFailed<'a> {
    /// The credential's configured name.
    pub credential: &'a CredentialName,
    /// The record's ID.
    pub record_id: RecordId,
    /// Why the write failed.
    pub error_kind: &'a ErrorKindLabel,
}

impl AuditEvent for RecordUpgradeFailed<'_> {
    const NAME: EventName = EventName("vault.record-upgrade-failed");

    fn emit(&self) {
        tracing::warn!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            record_id = self.record_id.to_string().as_str(),
            error_kind = self.error_kind.as_str(),
            "a credential record upgrade failed; the record keeps serving, and the next vault open tries again",
        );
    }
}
