// SPDX-License-Identifier: MPL-2.0
//! Writes a record as payload version 1, as 0.6.0-alpha did, so tests here and in the service can build a vault that
//! needs a record upgrade. Nothing outside tests writes version 1.

use iron_vault_policy::CredentialName;

use super::write::SealedRecord;
use super::{Vault, VaultError};
use crate::record::encode_v1_for_tests;
use crate::{DigestPrefix, StateDirLock, StateFileName, StoreFs, decode, encode, record_digest, seal};

impl Vault {
    /// Rewrites the healthy static or Basic record named `name` as a payload version 1 file, under its record ID,
    /// through the same crash-safe write as every other, and lists it for a record upgrade.
    pub fn write_payload_v1_for_tests(&mut self, lock: &StateDirLock, fs: &impl StoreFs, name: &CredentialName) -> Result<(), VaultError> {
        let held = self.healthy.get(name).ok_or_else(|| VaultError::UnknownName(name.clone()))?;
        let record = decode(&encode(held).map_err(VaultError::Encode)?).map_err(VaultError::Encode)?;
        let payload = encode_v1_for_tests(&record).map_err(VaultError::Encode)?;
        let bytes = seal(&self.identity.public_key(), &payload).map_err(VaultError::Seal)?;
        let (id, file) = (
            record.id(),
            StateFileName::record(&record.id(), DigestPrefix::of(&record_digest(&bytes))),
        );
        let sealed = SealedRecord { record, bytes, file };
        let prepared = self.prepare_sealed(lock, fs, Some(name.clone()), Some(sealed), Some(id))?;
        self.write(lock, fs, prepared)?;
        self.to_upgrade.insert(id);
        Ok(())
    }
}
