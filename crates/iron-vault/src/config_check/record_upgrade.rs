// SPDX-License-Identifier: MPL-2.0
//! The record upgrade every config check runs as it opens the vault
//! ([glossary: record upgrade](../../../../design/glossary.md#terms)).
//!
//! Every path into Ready (passphrase, recovery key and TPM host unlock, and the first unlock after an import, which
//! copies record files unchanged) opens the vault here, so a record 0.6.0-alpha wrote is rewritten the first time the
//! vault opens, with no owner present. It runs under the service-wide lock the check holds, so no admin write races it.

use std::collections::BTreeSet;

use iron_vault_policy::CredentialName;
use iron_vault_store::{RecordId, StateDirLock, StoreFs, Vault};

use crate::audit::AuditEvent;
use crate::audit::vault::{RecordUpgradeFailed, RecordUpgraded, audit_write_report, emit_commit_uncertain};
use crate::library_error::LibraryError;

/// Upgrades each record in `ids`, in record ID order, logging each result. A failure stops nothing: the vault still
/// holds the record it decoded, which is the same record in either version, so its routes serve, and the next open
/// lists it again if its file is still version 1.
pub(super) fn upgrade_records(state_dir: &StateDirLock, fs: &impl StoreFs, vault: &mut Vault, ids: &BTreeSet<RecordId>) {
    ids.iter().for_each(|id| upgrade_record(state_dir, fs, vault, *id));
}

fn upgrade_record(state_dir: &StateDirLock, fs: &impl StoreFs, vault: &mut Vault, record_id: RecordId) {
    let Some(credential) = credential_of(vault, record_id) else {
        return;
    };
    match vault.upgrade_record(state_dir, fs, record_id) {
        Ok(report) => {
            RecordUpgraded {
                credential: &credential,
                record_id,
            }
            .emit();
            audit_write_report(&report, &credential);
        }
        Err(error) => {
            emit_commit_uncertain(&error);
            RecordUpgradeFailed {
                credential: &credential,
                record_id,
                error_kind: &error.kind_label(),
            }
            .emit();
        }
    }
}

/// The name the manifest lists `record_id` under; every listed upgrade is a manifest entry.
fn credential_of(vault: &Vault, record_id: RecordId) -> Option<CredentialName> {
    vault.manifest().entries().get(&record_id).map(|entry| entry.name().clone())
}
