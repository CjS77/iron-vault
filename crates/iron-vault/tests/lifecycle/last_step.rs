// SPDX-License-Identifier: MPL-2.0
//! What the owner is told about the recovery key when the last step of `init` or `import` fails
//! (`design/vault-initialization.md`, "Failing after the reveal"). Each test runs the whole command on the real
//! filesystem, except that removing the marker, or the directory fsync after it, ends as the test's [`Fault`] says.
//! It then checks what the directories hold as well as the message, since the advice must fit whatever was left.
//!
//! Each run seals at the full passphrase work factor, so each test takes the turn ([`one_at_a_time`]).

use crate::common;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::export::one_at_a_time;
use super::migration::{COMPLETE, Dest, import, open_identity_with, request};
use common::approval_harness::{converse_revealing, send, spawn_owner_admin};
use common::migration_source::source;
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, Frame, VaultStatus};
use iron_vault::admin::{DEAD_RECOVERY_KEY, UNCONFIRMED_IMPORT_KEY, UNCONFIRMED_RECOVERY_KEY};
use iron_vault::service_context::ServiceContext;
use iron_vault_store::{OsFs, StoreFs};
use tokio::net::UnixStream;

/// The answers of an owner who chooses both passphrases and confirms the recovery key.
const INIT_ANSWERS: [&str; 5] = [
    "LAST-vault-passphrase-41c7",
    "LAST-vault-passphrase-41c7",
    "LAST-approval-9d2e",
    "LAST-approval-9d2e",
    "yes",
];

/// The command whose last step fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Init,
    Import,
}

impl Command {
    const fn marker(self) -> &'static str {
        match self {
            Self::Init => "init.unfinished",
            Self::Import => "import.unfinished",
        }
    }

    const fn keep_advice(self) -> &'static str {
        match self {
            Self::Init => UNCONFIRMED_RECOVERY_KEY,
            Self::Import => UNCONFIRMED_IMPORT_KEY,
        }
    }

    const fn failed_code(self) -> ErrorCode {
        match self {
            Self::Init => ErrorCode::InitFailed,
            Self::Import => ErrorCode::ImportFailed,
        }
    }

    const fn unfinished(self) -> VaultStatus {
        match self {
            Self::Init => VaultStatus::InitializationUnfinished,
            Self::Import => VaultStatus::ImportUnfinished,
        }
    }

    const fn request(self) -> AdminRequest {
        match self {
            Self::Init => AdminRequest::Init { host_unlock: false },
            Self::Import => AdminRequest::Import { host_unlock: false },
        }
    }
}

/// How the last step ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Something outside the service removes the marker first, so the unlink's own error is `NotFound`.
    AlreadyGone,
    /// The unlink removes the marker but reports an I/O error.
    RemovedWithError,
    /// The unlink fails and the marker stays.
    Stays(io::ErrorKind),
    /// The unlink works, but the directory fsync after it fails.
    SyncFails,
    /// The write's task panics before the unlink.
    PanicsBefore,
    /// The write's task panics after the unlink.
    PanicsAfter,
}

impl Fault {
    /// Whether the marker is still there once the fault has happened.
    const fn leaves_marker(self) -> bool {
        matches!(self, Self::Stays(_) | Self::PanicsBefore)
    }
}

/// The real filesystem, except for one fault when `marker` is removed. On a fresh directory, only the last step removes it.
#[derive(Clone)]
struct LastStepFs {
    marker: &'static str,
    fault: Fault,
    /// Set by the unlink, so only the directory fsync right after it fails.
    unlinked: Arc<AtomicBool>,
}

impl StoreFs for LastStepFs {
    type File = fs::File;

    fn create_private(&self, path: &Path) -> io::Result<fs::File> {
        OsFs.create_private(path)
    }

    fn write_all(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        OsFs.write_all(file, bytes)
    }

    fn sync_file(&self, file: &fs::File) -> io::Result<()> {
        OsFs.sync_file(file)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        OsFs.rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        if !path.ends_with(self.marker) {
            return OsFs.remove_file(path);
        }
        match self.fault {
            Fault::AlreadyGone => fs::remove_file(path).and_then(|()| OsFs.remove_file(path)),
            Fault::RemovedWithError => OsFs
                .remove_file(path)
                .and_then(|()| Err(io::Error::other("injected error after the unlink"))),
            Fault::Stays(kind) => Err(kind.into()),
            Fault::SyncFails => OsFs.remove_file(path).map(|()| self.unlinked.store(true, Ordering::SeqCst)),
            Fault::PanicsBefore => panic!("injected panic before the unlink"),
            Fault::PanicsAfter => {
                OsFs.remove_file(path)?;
                panic!("injected panic after the unlink")
            }
        }
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        match self.unlinked.swap(false, Ordering::SeqCst) {
            true => Err(io::Error::other("injected fsync failure")),
            false => OsFs.sync_dir(dir),
        }
    }

    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        OsFs.list_dir(dir)
    }

    fn read_bounded(&self, path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
        OsFs.read_bounded(path, max_len)
    }
}

/// What a command whose last step failed left: its directories and service, its message and the recovery key it showed.
struct Failed {
    dest: Dest,
    service: Arc<ServiceContext<LastStepFs>>,
    message: String,
    key: String,
}

/// Runs `init` as an owner who completes it, and returns its response and the keys it showed.
async fn init(service: &Arc<ServiceContext<LastStepFs>>) -> (AdminResponse, Vec<String>) {
    let (path, stop, task) = spawn_owner_admin(service);
    let mut stream = UnixStream::connect(path).await.unwrap();
    send(&mut stream, &Frame::Request(Command::Init.request())).await;
    let (shown, revealed) = converse_revealing(&mut stream, &INIT_ANSWERS).await;
    let _ = stop.send(());
    task.await.unwrap();
    let keys = revealed
        .iter()
        .map(|secret| String::from_utf8(secret.expose_secret().to_vec()).unwrap());
    (shown.response, keys.collect())
}

/// Runs `command` on fresh directories with `fault` at its last step, and expects its failure code.
async fn fail_last_step(command: Command, fault: Fault) -> Failed {
    let source = source().await;
    let dest = Dest::new();
    let fs = LastStepFs {
        marker: command.marker(),
        fault,
        unlinked: Arc::default(),
    };
    let service = dest.start_on(source, fs);
    let (response, mut keys) = match command {
        Command::Init => init(&service).await,
        Command::Import => {
            let (shown, keys) = import(&service, &source.bytes, &COMPLETE).await;
            (shown.response, keys)
        }
    };
    let AdminResponse::Error { code, message } = response else {
        panic!("{command:?}, {fault:?}: expected an error, got {response:?}")
    };
    assert_eq!(code, command.failed_code(), "{fault:?}: {message}");
    assert_eq!(keys.len(), 1, "{command:?}, {fault:?}");
    Failed {
        dest,
        service,
        message,
        key: keys.remove(0),
    }
}

/// The message ends with `command`'s advice to keep the key, and nothing before the advice says to discard the key or
/// that a new run discards the vault.
fn assert_keeps_the_key(command: Command, fault: Fault, message: &str) {
    let before = message
        .strip_suffix(command.keep_advice())
        .unwrap_or_else(|| panic!("{command:?}, {fault:?}: {message}"));
    assert!(!message.contains(DEAD_RECOVERY_KEY), "{command:?}, {fault:?}: {message}");
    assert!(!before.contains("discard"), "{command:?}, {fault:?}: {message}");
}

/// The vault reads Initialized: the next run says so. `status` alone can't show it, because it reports Locked for
/// Unrecognized directories too.
async fn assert_initialized(command: Command, fault: Fault, failed: &Failed) {
    assert_eq!(failed.service.status().await.vault, VaultStatus::Locked, "{command:?}, {fault:?}");
    let AdminResponse::Error { code, message } = request(&failed.service, AdminRequest::Init { host_unlock: false }, &[])
        .await
        .response
    else {
        panic!("{command:?}, {fault:?}: a new init was not refused")
    };
    assert_eq!(code, ErrorCode::AlreadyInitialized, "{command:?}, {fault:?}: {message}");
    assert!(message.starts_with("the vault is Initialized"), "{command:?}, {fault:?}: {message}");
}

/// A marker that is already gone leaves a vault that the key shown opens, so the owner must keep the key.
async fn keeps_the_key_of_a_vault_whose_marker_was_gone(command: Command) {
    let failed = fail_last_step(command, Fault::AlreadyGone).await;

    let reason = format!("cannot remove state file {}: it does not exist; ", command.marker());
    assert!(failed.message.contains(&reason), "{}", failed.message);
    assert!(failed.dest.path("state/manifest.age").exists());
    assert_initialized(command, Fault::AlreadyGone, &failed).await;
    open_identity_with(&failed.dest, &failed.key);
    assert_keeps_the_key(command, Fault::AlreadyGone, &failed.message);
}

/// Every other way the last step can fail leaves either the marker or an Initialized vault, and the advice is the same.
async fn keeps_the_key_after_every_other_failure(command: Command) {
    let faults = [
        Fault::RemovedWithError,
        Fault::Stays(io::ErrorKind::PermissionDenied),
        Fault::Stays(io::ErrorKind::Other),
        Fault::SyncFails,
        Fault::PanicsBefore,
        Fault::PanicsAfter,
    ];
    for fault in faults {
        let failed = fail_last_step(command, fault).await;

        let marker = failed.dest.path("state").join(command.marker());
        assert_eq!(marker.exists(), fault.leaves_marker(), "{command:?}, {fault:?}");
        match fault.leaves_marker() {
            true => assert_eq!(failed.service.status().await.vault, command.unfinished(), "{command:?}, {fault:?}"),
            false => {
                assert_initialized(command, fault, &failed).await;
                open_identity_with(&failed.dest, &failed.key);
            }
        }
        assert_keeps_the_key(command, fault, &failed.message);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn init_keeps_the_key_of_a_vault_whose_marker_was_gone() {
    let _one = one_at_a_time().await;
    keeps_the_key_of_a_vault_whose_marker_was_gone(Command::Init).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn import_keeps_the_key_of_a_vault_whose_marker_was_gone() {
    let _one = one_at_a_time().await;
    keeps_the_key_of_a_vault_whose_marker_was_gone(Command::Import).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn init_keeps_the_key_after_every_other_failure_of_the_last_step() {
    let _one = one_at_a_time().await;
    keeps_the_key_after_every_other_failure(Command::Init).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn import_keeps_the_key_after_every_other_failure_of_the_last_step() {
    let _one = one_at_a_time().await;
    keeps_the_key_after_every_other_failure(Command::Import).await;
}
