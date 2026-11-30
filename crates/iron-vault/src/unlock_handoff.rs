// SPDX-License-Identifier: MPL-2.0
//! Reading the host unlock handoff: the file through which the host gives a Protected or Container service the host
//! unlock identity ([Host unlock][hu], [spec §17][s17]).
//!
//! The file holds the host unlock identity's secret text, so it is read only through its own trusted-path rule: whoever could
//! plant or read it could unlock the vault. The path is walked and checked first; the leaf is then opened without
//! following a symlink. The open file must pass the same rule, and must be the file the walk checked, with the same
//! type, owner, group, mode, device and inode. Otherwise it is refused, not read. The comparison sees only those
//! fields: it cannot tell a write to that same file, or a replacement that matches in all of them, as it can when the
//! inode number is reused. No error carries the file's bytes.
//!
//! [hu]: ../../../design/docker-compose.md#host-unlock
//! [s17]: ../../../design/iron-vault-specification.md#17-docker-remote-servers-and-appliances

use std::io;
use std::path::Path;

use iron_vault_store::RecipientIdentity;

use crate::admin_file::{self, Opened};
use crate::deployment::DeploymentProfile;
use crate::path_metadata::{self, CollectError};
use crate::trusted_path::{self, ComponentKind, ExpectedOwner, PathComponent, Problem, TrustedPathRule, UnsafePath};

/// Where the unlock handoff is read. In a Protected install this is the host path itself, the handoff unit's ramfs. In
/// the Container profile it is where the host directory appears inside the container; the directory is mounted, not the
/// file, so a file that is missing or replaced on the host is seen as such.
pub const HANDOFF_PATH: &str = "/run/iron-vault-unlock/host-unlock";

/// The unseal-failure file's name. The file sits in the handoff's own directory, `/run/iron-vault-unlock/unseal-failed`
/// in production ([Reporting a failed unseal](../../../design/tpm-unlock.md#reporting-a-failed-unseal)).
pub const UNSEAL_FAILED_NAME: &str = "unseal-failed";

/// The most bytes a handoff may hold: the 74-byte `AGE-SECRET-KEY-1…` text, a newline, and room to spare. A longer file
/// is the wrong file, such as `age-keygen` output with its comment lines.
pub const MAX_HANDOFF_LEN: usize = 128;

/// Why the handoff was not turned into an identity. No variant carries the file's bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandoffError {
    /// The file or a directory above it broke the [`TrustedPathRule::UnlockHandoff`] rule, so it was not read.
    #[error("the unlock handoff is not trusted: {0}")]
    Untrusted(#[from] UnsafePath),
    /// The file opened is not the one the path walk checked, or its owner, group or mode changed after the walk, so it
    /// was not read.
    #[error("the unlock handoff was replaced or changed after its path was checked, so it was not read")]
    Changed,
    /// The file is longer than [`MAX_HANDOFF_LEN`].
    #[error("the unlock handoff is longer than {MAX_HANDOFF_LEN} bytes")]
    TooLong,
    /// The file is not exactly one `age` secret key, optionally followed by one newline.
    #[error("the unlock handoff is not an age secret key")]
    NotAnIdentity,
    /// Walking, opening or reading the file failed.
    #[error("cannot read the unlock handoff: {0}")]
    Unreadable(io::ErrorKind),
}

/// Reads the identity at `path`, or `None` when nothing is there.
///
/// The text is parsed by [`RecipientIdentity::from_secret_text`], as the recovery key is, after at most one trailing
/// newline is removed. `RecoveryKeySecret::parse` does not fit: it trims all surrounding whitespace for a key typed at a
/// prompt, while a program writes the handoff, so anything more than one newline means the wrong file.
pub fn read_handoff(profile: DeploymentProfile, owner: ExpectedOwner, path: &Path) -> Result<Option<RecipientIdentity>, HandoffError> {
    let components = match path_metadata::collect(path) {
        Ok(components) => components,
        Err(CollectError::Io {
            kind: io::ErrorKind::NotFound,
            ..
        }) => return Ok(None),
        Err(e) => return Err(HandoffError::Unreadable(collect_kind(&e))),
    };
    trusted_path::check(TrustedPathRule::UnlockHandoff, profile, owner, &components)?;
    let (walked, ancestors) = components.split_last().ok_or_else(|| UnsafePath {
        path: path.to_path_buf(),
        problem: Problem::NoComponents,
    })?;
    read_leaf(profile, owner, path, walked, ancestors).map(Some)
}

/// Returns `true` if and only if the unseal-failure file is at `path`: a regular file owned by `owner`, found without
/// following a symlink. A symlink, a directory, another owner's file or any error counts as not there, since the file
/// is a diagnostic and never a reason to refuse anything.
pub fn unseal_failed_present(owner: ExpectedOwner, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.uid() == owner.uid)
}

fn collect_kind(error: &CollectError) -> io::ErrorKind {
    match error {
        CollectError::Io { kind, .. } => *kind,
        CollectError::NotAbsolute { .. } => io::ErrorKind::InvalidInput,
        CollectError::Unsupported => io::ErrorKind::Unsupported,
        CollectError::BinaryReplaced { .. } => io::ErrorKind::Other,
    }
}

/// Parses the identity in `bytes`: one secret key and at most one trailing newline.
fn parse(bytes: &[u8]) -> Result<RecipientIdentity, HandoffError> {
    let text = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    RecipientIdentity::from_secret_text(text).ok_or(HandoffError::NotAnIdentity)
}

/// Opens the leaf the walk checked as `walked`, checks the open file against the rule beneath the already-checked
/// `ancestors`, and reads it, refusing any file but the one the walk checked. The rule comes first, so an unsafe file
/// swapped in is refused for what is unsafe about it.
fn read_leaf(
    profile: DeploymentProfile,
    owner: ExpectedOwner,
    path: &Path,
    walked: &PathComponent,
    ancestors: &[PathComponent],
) -> Result<RecipientIdentity, HandoffError> {
    let file = linux::open(path)?;
    let opened = admin_file::opened(&file).map_err(|e| HandoffError::Unreadable(e.kind()))?;
    let chain: Vec<PathComponent> = ancestors.iter().cloned().chain([component(path, &opened)]).collect();
    trusted_path::check(TrustedPathRule::UnlockHandoff, profile, owner, &chain)?;
    if !admin_file::matches_walk(walked, &opened) {
        return Err(HandoffError::Changed);
    }
    parse(&linux::read_capped(file)?)
}

/// Describes the open file as the path walk would, so the rule can judge it.
fn component(path: &Path, opened: &Opened) -> PathComponent {
    PathComponent {
        path: path.to_path_buf(),
        uid: opened.uid,
        owner_name: None,
        gid: opened.gid,
        group_name: None,
        mode: opened.mode,
        kind: if opened.regular {
            ComponentKind::RegularFile
        } else {
            ComponentKind::Other
        },
        id: opened.id,
    }
}

mod linux {
    use std::fs::File;
    use std::io::{self, Read};
    use std::path::Path;

    use rustix::fs::OFlags;
    use rustix::io::Errno;
    use zeroize::Zeroizing;

    use super::{HandoffError, MAX_HANDOFF_LEN};
    use crate::trusted_path::{Problem, UnsafePath};

    /// One byte more than the cap, so a file over it is told from one exactly at it.
    const READ_LIMIT: u64 = MAX_HANDOFF_LEN as u64 + 1;

    /// Opens `path` read-only. `O_NOFOLLOW` refuses a symlink at the leaf, and `O_NONBLOCK` keeps a FIFO from blocking the
    /// open; the rule then refuses it as a non-regular file.
    pub(super) fn open(path: &Path) -> Result<File, HandoffError> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        match rustix::fs::open(path, flags, rustix::fs::Mode::empty()) {
            Ok(fd) => Ok(File::from(fd)),
            Err(Errno::LOOP) => Err(HandoffError::Untrusted(UnsafePath {
                path: path.to_path_buf(),
                problem: Problem::NotARegularFile,
            })),
            Err(errno) => Err(HandoffError::Unreadable(io::Error::from(errno).kind())),
        }
    }

    /// Reads at most one byte past the cap into a buffer sized for it before reading, so it never reallocates and leaves
    /// no uncleared copy behind.
    pub(super) fn read_capped(file: File) -> Result<Zeroizing<Vec<u8>>, HandoffError> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_HANDOFF_LEN + 1));
        file.take(READ_LIMIT)
            .read_to_end(&mut bytes)
            .map_err(|e| HandoffError::Unreadable(e.kind()))?;
        match bytes.len() > MAX_HANDOFF_LEN {
            true => Err(HandoffError::TooLong),
            false => Ok(bytes),
        }
    }
}

#[cfg(test)]
mod tests;
