// SPDX-License-Identifier: MPL-2.0
//! The open vault: the store's view of the credential records, which the service opens at `unlock` and writes for
//! `add`, `replace` and `rm`
//! ([spec §13](../../../design/iron-vault-specification.md#13-vault-structure-and-durable-writes),
//! [spec §15](../../../design/iron-vault-specification.md#15-service-states-and-errors)).
//!
//! An open reads the manifest, then every record it lists, and isolates damaged records:
//!
//! ```text
//! list state dir ─→ read manifest ─→ read approval.age ─→ pair check ─→ load each listed record
//!                        │                  │                  │                  │
//!                   damaged: whole     damaged: whole     partial restore:   damaged: that record
//!                   vault refused      vault refused      vault refused      only, others load
//! ```
//!
//! The manifest is shared state: if it cannot be trusted, no record can be told from a planted one, so the whole vault
//! is unavailable. So is the approval state, whose state generation the manifest records. A manifest and approval state
//! that no sequence of writes leaves together are a partial restore, and refused. A record is not shared: a damaged one
//! takes down only the routes that use it.
//!
//! Vault writes ([spec §6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration),
//! [spec §13](../../../design/iron-vault-specification.md#13-vault-structure-and-durable-writes)) make the durable
//! replace of the manifest their one commit point. A new record file is written before it and a superseded one removed
//! after it, so a crash at any step leaves the old or the new vault:
//!
//! ```text
//! write record-<new>.age ─→ replace manifest.age  ← commit ─→ remove record-<old>.age
//! ```

mod create;
mod load;
#[cfg(any(test, feature = "test-support"))]
mod payload_v1_fixture;
mod report;
#[cfg(test)]
mod restore_tests;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod upgrade_tests;
mod write;
#[cfg(test)]
mod write_oauth_tests;
#[cfg(test)]
mod write_tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use iron_vault_kinds::{CredentialMaterial, KindError};
use iron_vault_policy::{CatalogEntry, CredentialCatalog, CredentialKind, CredentialName};
use thiserror::Error;

use crate::{
    ApprovalState, ApprovalStateError, CredentialRecord, MAX_MANIFEST_LEN, ManifestEntry, ManifestError, PartialRestore, ReadError,
    RecordError, RecordId, SealError, StateDirLock, StateFileName, StateGeneration, StoreFs, VaultIdentity, VaultManifest, WriteError,
    open_manifest, partial_restore::check_control_generations, read_state_file,
};

pub use load::MAX_RECORD_FILE_LEN;
pub use report::{DamagedRecord, OpenReport, RecordDamage, WriteReport};

/// The vault cannot be opened, created or written. No variant carries file contents or key material.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VaultError {
    /// There is no manifest, no record file and no approval state: no vault has been created in this state directory.
    #[error("the vault is not initialized: the state directory holds no manifest and no credential records")]
    NotInitialized,
    /// Shared state cannot be trusted
    /// ([spec §13](../../../design/iron-vault-specification.md#13-vault-structure-and-durable-writes),
    /// [spec §15](../../../design/iron-vault-specification.md#15-service-states-and-errors)). An open refuses the whole
    /// vault, and a write refuses to change it and touches no file.
    #[error("vault shared state file {file} is damaged ({damage}); the vault is unavailable and may require recovery")]
    SharedStateDamaged {
        /// The damaged file.
        file: StateFileName,
        /// What is wrong with it.
        damage: SharedStateDamage,
    },
    /// The state directory could not be listed, so record files could not be checked against the manifest.
    #[error("cannot list the state directory: {kind}")]
    ListStateDir {
        /// The underlying error kind.
        kind: io::ErrorKind,
    },
    /// A vault cannot be created where a manifest already exists.
    #[error("the vault is already initialized: the state directory holds a manifest")]
    AlreadyInitialized,
    /// `add` refuses a name the manifest already lists, whether its record is healthy or damaged
    /// ([spec §6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration)).
    #[error("credential {0} already exists; replacing it requires an explicit replace")]
    NameTaken(CredentialName),
    /// `replace` and `remove` need a name the manifest lists.
    #[error("credential {0} does not exist")]
    UnknownName(CredentialName),
    /// An update in place needs a record ID the manifest lists.
    #[error("credential record {0} does not exist")]
    UnknownRecord(RecordId),
    /// An update in place refuses a damaged record: its contents are unknown, so only `replace` repairs it, under a
    /// new record ID.
    #[error("credential {0} is damaged; only replace repairs it")]
    RecordDamaged(CredentialName),
    /// An update in place was given a record under another record ID than the one it updates.
    #[error("credential record {expected} cannot be updated in place by a record with ID {found}")]
    RecordIdChanged {
        /// The record ID the update names.
        expected: RecordId,
        /// The new record's ID.
        found: RecordId,
    },
    /// An update in place was given a record under another name than the manifest lists for its record ID: a rename
    /// would move the record's routes to another credential.
    #[error("credential record {id} is named {expected}, so it cannot be updated in place under the name {found}")]
    RecordNameChanged {
        /// The record ID the update names.
        id: RecordId,
        /// The name the manifest lists for it.
        expected: CredentialName,
        /// The new record's name.
        found: CredentialName,
    },
    /// An update in place was given a record of another kind. An update runs unattended, so it changes material only; a
    /// change of kind goes through `replace` or `login`, which assign a new record ID.
    #[error("credential record {id} cannot change its kind from {expected} to {found} in an update in place")]
    RecordKindChanged {
        /// The record ID the update names.
        id: RecordId,
        /// The kind of the record held under it.
        expected: CredentialKind,
        /// The new record's kind.
        found: CredentialKind,
    },
    /// An update in place was given a record with other permitted origins. An update runs unattended, and widening
    /// where a secret may be sent needs owner presence
    /// ([oauth.md, owner decision 2](../../../design/oauth.md#owner-decisions-2026-11-24)).
    #[error("credential record {id} cannot change its permitted origins in an update in place")]
    RecordOriginsChanged {
        /// The record ID the update names.
        id: RecordId,
    },
    /// An update in place was given an OAuth account record naming another client record. An account moves to another
    /// client only through a login with owner presence
    /// ([oauth.md, owner decision 2](../../../design/oauth.md#owner-decisions-2026-11-24)).
    #[error("credential record {id} cannot change its OAuth client record in an update in place")]
    RecordClientChanged {
        /// The record ID the update names.
        id: RecordId,
    },
    /// An update in place was given an OAuth account record with other granted scopes. Widening scopes needs owner
    /// presence, and a refresh never changes them.
    #[error("credential record {id} cannot change its granted scopes in an update in place")]
    RecordScopesChanged {
        /// The record ID the update names.
        id: RecordId,
    },
    /// An update in place was given an OAuth account record for another verified account. Moving a record to another
    /// account needs owner presence.
    #[error("credential record {id} cannot change its verified account in an update in place")]
    RecordAccountChanged {
        /// The record ID the update names.
        id: RecordId,
    },
    /// An update in place named a record that is not an OAuth account record. An update in place runs unattended, so the
    /// vault allows it only for the one write a refresh needs: a new refresh token or refresh marker in an account record
    /// ([oauth.md § Records](../../../design/oauth.md#records)). A static key or Basic credential changes only through
    /// `replace`, which needs the approval passphrase. A client record's secret and provider definition are sealed at
    /// enrollment: a definition with wider `resource_hosts` but the same endpoints would pass every other check, so even
    /// an identical one is refused. The allow-list also refuses a kind added later until it has a rule of its own.
    #[error("credential record {id} of kind {kind} cannot be updated in place; only an OAuth account record can")]
    KindNotInPlace {
        /// The record ID the update names.
        id: RecordId,
        /// The kind of the record held under it.
        kind: CredentialKind,
    },
    /// A record upgrade named a record that was not read as record payload version 1 when the vault opened, or that
    /// has been upgraded since: only a record the open listed is rewritten, so no other write runs unattended this way.
    #[error("credential record {0} was not read as record payload version 1, so it takes no record upgrade")]
    NotUpgradable(RecordId),
    /// The material breaks its kind's rules, so no record was built.
    #[error("the credential material is invalid: {0}")]
    InvalidMaterial(KindError),
    /// The record cannot be written as a record payload; nothing was written.
    #[error("cannot encode the credential record: {0}")]
    Encode(RecordError),
    /// Sealing the record or the manifest failed; nothing was written.
    #[error("cannot seal the vault write: {0}")]
    Seal(SealError),
    /// The next manifest cannot be built: the vault holds the most records allowed, or the state generation is exhausted.
    #[error("cannot build the next vault manifest: {0}")]
    NextManifest(ManifestError),
    /// A file step failed before the commit point. The vault on disk and in memory is unchanged, apart from at most
    /// one unindexed record file that the next write removes.
    #[error("the vault write failed and changed nothing: {0}")]
    Write(WriteError),
    /// The new manifest was renamed into place but the state directory fsync failed, so the commit may not survive
    /// power loss. Disk may now hold the new vault while memory holds the old one: reopen the vault before using it.
    #[error("the vault write may or may not have committed ({0}); reopen the vault to see which")]
    CommitUncertain(WriteError),
    /// The manifest on disk is not the one this `Vault` holds, or cannot be read: another writer committed, an earlier
    /// commit was uncertain, or the manifest is gone or damaged. Nothing was written; reopen the vault.
    #[error("the vault manifest on disk differs from the open vault's; reopen the vault before writing")]
    ReopenRequired,
    /// `record_approval_state` found no approval state to record.
    #[error("there is no approval state to record in the vault manifest")]
    NoApprovalState,
    /// The approval state could not be created; nothing was written.
    #[error("cannot create the approval state: {0}")]
    ApprovalState(ApprovalStateError),
    /// The approval state was created, but the manifest write that records it failed. The approval state stands and
    /// must not be created again; reopen the vault and finish with `record_approval_state`.
    #[error("the approval state exists but the vault manifest does not yet record it ({0}); reopen the vault and record it")]
    ApprovalStateUnrecorded(Box<VaultError>),
    /// A write was given the lock of a state directory other than the one this vault was opened or created in.
    #[error("the state directory lock is for {}, but the vault is in {}", .lock_dir.display(), .vault_dir.display())]
    WrongStateDir {
        /// The state directory the vault was opened or created in.
        vault_dir: PathBuf,
        /// The state directory the given lock holds.
        lock_dir: PathBuf,
    },
}

/// Why a shared state file cannot be trusted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SharedStateDamage {
    /// The manifest is gone but record files remain, so the vault exists and has lost its index.
    #[error("it is missing, but credential record files exist")]
    MissingWithRecords,
    /// The manifest is gone but approval state remains, so a vault existed here and was damaged or half removed;
    /// creating a new one would reset its approval counters
    /// ([spec §12](../../../design/iron-vault-specification.md#12-configuration-approval-and-reload)).
    #[error("it is missing, but approval.age from an earlier vault remains; recover or reset the vault rather than initialize")]
    MissingWithApprovalState,
    /// The file could not be read, or is over its size limit.
    #[error(transparent)]
    Read(ReadError),
    /// The file was read but did not open as a manifest of this vault.
    #[error(transparent)]
    Manifest(ManifestError),
    /// The approval state, whose state generation every vault write records, cannot be read or opened as this vault's.
    #[error(transparent)]
    ApprovalState(ApprovalStateError),
    /// The manifest and the approval state are not a pair any sequence of writes leaves: the named file was restored
    /// from an older copy or deleted. It is never repaired automatically
    /// ([spec §12](../../../design/iron-vault-specification.md#12-configuration-approval-and-reload)); the owner
    /// recovers or resets.
    #[error(transparent)]
    PartialRestore(PartialRestore),
}

/// An open vault: its identity, its manifest and every healthy credential record.
///
/// The identity may be shared with other holders; its key bytes are cleared when the last holder drops it.
///
/// Records the manifest lists but that failed to load are known by name only, so their routes are refused as unusable,
/// not reported as unknown. `Debug` shows credential names, never material.
pub struct Vault {
    /// The state directory the vault was opened or created in; a write refuses any other directory's lock.
    dir: PathBuf,
    identity: Arc<VaultIdentity>,
    manifest: VaultManifest,
    healthy: BTreeMap<CredentialName, CredentialRecord>,
    /// The healthy records read as payload version 1 and not yet upgraded; only these may take a record upgrade.
    to_upgrade: BTreeSet<RecordId>,
}

impl Vault {
    /// Opens the vault in the locked state directory, loading every record the manifest lists that is intact.
    ///
    /// A missing, unreadable or forged manifest fails the whole open, because without it no record can be trusted. A
    /// damaged record does not: it is left out, reported in the [`OpenReport`], and the others load. Record files the
    /// manifest does not list are reported too, and never loaded or removed. The store logs nothing; the service
    /// audits the report and the error.
    ///
    /// The manifest and the approval state must be a pair some sequence of writes leaves together: a manifest or
    /// approval state restored alone from an older copy, or an approval state deleted, fails the open as a partial
    /// restore before any record is read. Restoring both together is not detected here: that needs an anchor outside
    /// the state directory ([spec §12](../../../design/iron-vault-specification.md#12-configuration-approval-and-reload)).
    ///
    /// An approval state the manifest does not yet record, left by a crash inside [`Vault::create_approval_state`], is
    /// a valid pair: the open succeeds, flags it in the [`OpenReport`], and writes nothing.
    ///
    /// A record read as payload version 1 is healthy, and the [`OpenReport`] lists it for a record upgrade, which the
    /// caller runs with [`Vault::upgrade_record`]; the open itself writes nothing.
    ///
    /// `identity` may be shared with its other holders; the vault keeps its reference until it is dropped.
    pub fn open(
        lock: &StateDirLock,
        fs: &impl StoreFs,
        identity: impl Into<Arc<VaultIdentity>>,
    ) -> Result<(Vault, OpenReport), VaultError> {
        let identity = identity.into();
        let files = list_state_dir(lock, fs)?;
        let manifest = read_manifest(lock, fs, &identity, &files)?;
        let approval = approval_generations(lock, fs, &identity, &manifest)?;
        refuse_partial_restore(&manifest, approval)?;
        let load::Loaded {
            healthy,
            damaged,
            to_upgrade,
        } = load::load_records(lock, fs, &identity, &manifest);
        let unindexed = unindexed_files(&manifest, &files);
        let unrecorded = approval.is_some() && manifest.peer_generation().is_none();
        let report = OpenReport::new(damaged, unindexed, unrecorded).with_records_to_upgrade(to_upgrade.clone());
        let dir = lock.dir().to_path_buf();
        Ok((
            Vault {
                dir,
                identity,
                manifest,
                healthy,
                to_upgrade,
            },
            report,
        ))
    }

    /// Loads this vault's approval state, as [`ApprovalState::load`] does, with the vault identity the vault holds.
    ///
    /// The identity has no `Clone`, so a caller that has handed the vault its only reference cannot load the approval
    /// state with the identity itself.
    pub fn load_approval_state(&self, lock: &StateDirLock, fs: &impl StoreFs) -> Result<ApprovalState, ApprovalStateError> {
        ApprovalState::load(lock, fs, &self.identity, self.manifest.vault_id())
    }

    /// Lends the vault identity to the approval transaction that `init` runs on a vault it just created.
    pub(crate) fn identity(&self) -> &VaultIdentity {
        &self.identity
    }

    /// The manifest the vault was opened with.
    pub fn manifest(&self) -> &VaultManifest {
        &self.manifest
    }

    /// Returns the secret material of the healthy record named `name`, or `None` for a damaged or absent one.
    pub fn material(&self, name: &CredentialName) -> Option<&CredentialMaterial> {
        self.healthy.get(name).map(CredentialRecord::material)
    }

    /// Returns the healthy record named `name`, or `None` for a damaged or absent one.
    ///
    /// Resolving through the record keeps its permitted origins with the value it produced, which
    /// [`material`](Self::material) alone cannot ([glossary: *Resolved credential*](../../../design/glossary.md#terms)).
    pub fn record(&self, name: &CredentialName) -> Option<&CredentialRecord> {
        self.healthy.get(name)
    }
}

impl CredentialCatalog for Vault {
    fn entry(&self, name: &CredentialName) -> CatalogEntry {
        match self.healthy.get(name) {
            Some(record) => CatalogEntry::Usable {
                kind: record.kind(),
                origins: record.origins().as_set().clone(),
            },
            None if self.manifest.entries().values().any(|entry| entry.name() == name) => CatalogEntry::Unusable,
            None => CatalogEntry::Unknown,
        }
    }
}

/// Shows the identity's public key and the healthy credential names; material never appears.
impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("identity", &self.identity)
            .field("vault_id", &self.manifest.vault_id())
            .field("state_generation", &self.manifest.state_generation())
            .field("healthy", &self.healthy.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Lists the UTF-8 names in the state directory; no store file has any other kind of name.
fn list_state_dir(lock: &StateDirLock, fs: &impl StoreFs) -> Result<Vec<String>, VaultError> {
    let names = fs.list_dir(lock.dir()).map_err(|e| VaultError::ListStateDir { kind: e.kind() })?;
    Ok(names.into_iter().filter_map(|name| name.into_string().ok()).collect())
}

/// Reads and opens the manifest. A missing one means no vault, unless other files show a vault existed here.
fn read_manifest(lock: &StateDirLock, fs: &impl StoreFs, identity: &VaultIdentity, files: &[String]) -> Result<VaultManifest, VaultError> {
    let file = StateFileName::manifest();
    let damaged = |damage| VaultError::SharedStateDamaged {
        file: file.clone(),
        damage,
    };
    // MAX_MANIFEST_LEN is 1 MiB, so it always fits in a u64.
    match read_state_file(lock, fs, &file, MAX_MANIFEST_LEN as u64) {
        Err(ReadError::Io {
            kind: io::ErrorKind::NotFound,
            ..
        }) => Err(classify_missing_manifest(files).map_or(VaultError::NotInitialized, damaged)),
        Err(e) => Err(damaged(SharedStateDamage::Read(e))),
        Ok(bytes) => open_manifest(identity, &bytes).map_err(|e| damaged(SharedStateDamage::Manifest(e))),
    }
}

/// Returns the approval state's state generation and peer generation on disk, or `None` while `approval.age` does not
/// exist. An approval state that cannot be read or opened as this vault's is damaged shared state.
fn approval_generations(
    lock: &StateDirLock,
    fs: &impl StoreFs,
    identity: &VaultIdentity,
    manifest: &VaultManifest,
) -> Result<Option<(StateGeneration, StateGeneration)>, VaultError> {
    match ApprovalState::read(lock, fs, identity, manifest.vault_id()) {
        Ok(state) => Ok(Some(state.generations())),
        Err(ApprovalStateError::Read(ReadError::Io {
            kind: io::ErrorKind::NotFound,
            ..
        })) => Ok(None),
        Err(error) => Err(VaultError::SharedStateDamaged {
            file: StateFileName::approval_state(),
            damage: SharedStateDamage::ApprovalState(error),
        }),
    }
}

/// Refuses `manifest` beside an approval state at `approval` (`None` if missing) when no sequence of writes leaves the
/// two together, naming the file that is behind.
fn refuse_partial_restore(manifest: &VaultManifest, approval: Option<(StateGeneration, StateGeneration)>) -> Result<(), VaultError> {
    check_control_generations(manifest.generations(), approval).map_err(|restore| VaultError::SharedStateDamaged {
        file: restore.file(),
        damage: SharedStateDamage::PartialRestore(restore),
    })
}

/// Returns why a state directory without a manifest is damaged shared state, or `None` when it holds no vault at all.
fn classify_missing_manifest(files: &[String]) -> Option<SharedStateDamage> {
    let approval = StateFileName::approval_state();
    if files.iter().any(|f| is_record_file_name(f)) {
        Some(SharedStateDamage::MissingWithRecords)
    } else if files.iter().any(|f| f == approval.as_str()) {
        Some(SharedStateDamage::MissingWithApprovalState)
    } else {
        None
    }
}

/// Returns every record file name the manifest does not list, by record ID and digest prefix together: a file of an
/// indexed ID whose name carries another digest is unindexed too. A name the store would not write is left out.
fn unindexed_files(manifest: &VaultManifest, files: &[String]) -> BTreeSet<StateFileName> {
    let indexed: BTreeSet<StateFileName> = manifest.entries().iter().map(|(id, entry)| record_file(id, entry)).collect();
    let candidates = files
        .iter()
        .filter(|f| is_record_file_name(f))
        .filter_map(|f| StateFileName::new(f).ok());
    candidates.filter(|name| !indexed.contains(name)).collect()
}

/// Returns the name of the record file the manifest entry `entry` of record `id` vouches for.
pub(crate) fn record_file(id: &RecordId, entry: &ManifestEntry) -> StateFileName {
    StateFileName::record(id, entry.digest_prefix())
}

/// Returns `true` if and only if `name` is exactly a record file name, `record-<record ID>-<digest prefix>.age`.
pub(crate) fn is_record_file_name(name: &str) -> bool {
    StateFileName::record_parts(name).is_some()
}
