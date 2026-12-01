// SPDX-License-Identifier: MPL-2.0
//! The owner-lock file: the empty state file `locked-by-owner` that makes an explicit `lock` outlast a crash, a restart
//! and a reboot ([`lock` across restarts](../../../design/tpm-unlock.md#lock-across-restarts)).
//!
//! `lock` and `reset` write the file before they withdraw the vault, and startup skips host unlock while it is there.
//! These remove it:
//!
//! - a passphrase unlock, once the vault identity has unwrapped;
//! - a recovery unlock, at its last step, once the new passphrase is in force;
//! - `init` and `import`: from an Uninitialized directory before they write their marker, and from an Unfinished one as
//!   part of its discard;
//! - `reset`, in its discard, so a finished reset leaves none.
//!
//! The service decides when to call [`write_owner_lock`], and [`remove_owner_lock`] for the two unlocks. The store
//! itself removes the file for the other commands.

use std::ffi::OsStr;
use std::io;

use crate::{StateDirLock, StateFileName, StoreFs, WriteError, durable_remove, durable_replace};

/// Writes the empty owner-lock file, durably.
pub fn write_owner_lock(lock: &StateDirLock, fs: &impl StoreFs) -> Result<(), WriteError> {
    durable_replace(lock, fs, &StateFileName::owner_lock(), b"")
}

/// Removes the owner-lock file durably and says whether it was there.
///
/// Both unlocks call it, and `init` and `import` do from an Uninitialized directory. Every discard, `reset`'s included,
/// removes the file with its other files instead.
pub fn remove_owner_lock(lock: &StateDirLock, fs: &impl StoreFs) -> Result<bool, WriteError> {
    match durable_remove(lock, fs, &StateFileName::owner_lock()) {
        Ok(()) => Ok(true),
        Err(WriteError::NotFound { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Returns `true` if and only if anything is at the owner-lock file's name, whatever its type, so a directory or a
/// dangling symlink counts.
///
/// It fails closed: a state directory that cannot be listed counts as holding the file, since a service that cannot tell
/// must not host-unlock a vault the owner may have locked. Only a missing state directory holds nothing.
pub fn owner_lock_present(lock: &StateDirLock, fs: &impl StoreFs) -> bool {
    match fs.list_dir(lock.dir()) {
        Ok(names) => {
            let owner_lock = StateFileName::owner_lock();
            names.iter().any(|name| name.as_os_str() == OsStr::new(owner_lock.as_str()))
        }
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests;
