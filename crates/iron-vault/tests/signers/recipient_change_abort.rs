// SPDX-License-Identifier: MPL-2.0
//! The audit events of a recipient change whose caller is dropped, or whose blocking task panics, while it writes
//! (`design/recipients.md`, "Audit events"). A dropped caller is what `abort_all` leaves at shutdown: the change still
//! runs to its end, so its event must be recorded too, and exactly once.

#![cfg(target_os = "linux")]

use crate::common;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use common::WAIT;
use common::approval_harness::{Captured, approval_passphrase, assert_audit_record, captured_logs};
use common::gated_fs::GatedFs;
use common::recipient_harness::{APPROVAL_PASSPHRASE, Fixture, VAULT_PASSPHRASE, init, unlock};
use iron_vault::admin::protocol::OwnerInput;
use iron_vault::config_check::UpstreamSettings;
use iron_vault::deployment::DeploymentProfile;
use iron_vault::migration_authorization::MigrationOperation;
use iron_vault::path_metadata::invoking_user;
use iron_vault::service_context::{AddRefusal, Enrolled, RecipientRefusal, RemovalRefusal, RemovedRecipient, ServiceContext};
use iron_vault_store::{ChangeCommitted, OsFs, RecipientKey, RecipientLabel, RecoveryKey, StoreFs};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// The file the rewrap reads back straight after the commit point. Nothing else reads it once the plan is made.
const READ_BACK: &str = "identity.age";

async fn ready_on<F: StoreFs + Send + Sync + 'static>(fixture: &Fixture, fs: F) -> Arc<ServiceContext<F>> {
    let upstream = UpstreamSettings::new(DeploymentProfile::Development, invoking_user().unwrap());
    let service = fixture.start_on(upstream, fs);
    init(&service).await;
    unlock(&service).await;
    service
}

/// Adds `key`, calling `before_write` once it is authorized and only the write is left.
async fn add<F: StoreFs + Send + Sync + 'static>(
    service: &ServiceContext<F>,
    key: RecipientKey,
    before_write: impl FnOnce(),
) -> Result<Enrolled, AddRefusal> {
    let session = service.begin_migration().await.unwrap();
    let label = RecipientLabel::new("a new laptop").unwrap();
    let plan = service.plan_recipient_add(&session, key.clone(), label).await.unwrap();
    let digest = service
        .issue_migration_challenge(MigrationOperation::AddRecipient(key))
        .await
        .unwrap();
    let method = service.vault_passphrase_method().await.unwrap();
    let typed = OwnerInput::new(Zeroizing::new(VAULT_PASSPHRASE.as_bytes().to_vec()));
    let authorization = service.authorize_migration(&digest, &method, typed).await.unwrap();
    before_write();
    service.add_recipient(&session, authorization, plan).await
}

/// Removes `key`, calling `before_write` once owner presence is proved and only the write is left.
async fn remove<F: StoreFs + Send + Sync + 'static>(
    service: &ServiceContext<F>,
    key: RecipientKey,
    before_write: impl FnOnce(),
) -> Result<RemovedRecipient, RemovalRefusal> {
    let removal = service.plan_recipient_removal(key).await.unwrap();
    let approver = removal.approvers()[0].clone();
    let proof = removal
        .prove_presence(approval_passphrase(APPROVAL_PASSPHRASE), &approver)
        .await
        .unwrap();
    before_write();
    removal.remove(proof).await
}

/// Returns `true` if and only if `key` is in the inventory, once the change has released the service-wide lock.
async fn enrolled<F: StoreFs + Send + Sync + 'static>(service: &ServiceContext<F>, key: &RecipientKey) -> bool {
    tokio::time::timeout(WAIT, async {
        loop {
            match service.list_recipients().await {
                Ok(entries) => return entries.iter().any(|entry| entry.key() == key),
                Err(RecipientRefusal::Busy) => tokio::time::sleep(Duration::from_millis(5)).await,
                Err(other) => panic!("{other}"),
            }
        }
    })
    .await
    .expect("the recipient change never released the service-wide lock")
}

/// The names of the change events recorded for `key`, in order. Every test logs into one buffer, so each uses a key of
/// its own.
fn change_events(logs: &Captured, key: &RecipientKey) -> Vec<String> {
    let key = key.to_string();
    logs.text()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|record| record["recipient"] == key.as_str())
        .map(|record| record["event"].as_str().unwrap().to_owned())
        .collect()
}

/// Runs `change` until its write is held at the read back, drops it there, and checks that the write keeps the
/// service-wide lock. The write is then released. `change` gives its gate's two ends through the sender.
async fn abort_while_held<C, T>(service: &ServiceContext<GatedFs>, change: impl FnOnce(oneshot::Sender<Armed>) -> C)
where
    C: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (armed, on_armed) = oneshot::channel();
    let changing = tokio::spawn(change(armed));
    let (reached, release) = tokio::time::timeout(WAIT, on_armed).await.unwrap().unwrap();
    tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();

    changing.abort();
    assert!(changing.await.err().unwrap().is_cancelled());
    assert!(matches!(service.list_recipients().await, Err(RecipientRefusal::Busy)));
    release.send(()).unwrap();
}

type Armed = (oneshot::Receiver<()>, mpsc::Sender<()>);

#[tokio::test]
async fn an_add_aborted_during_its_write_is_still_recorded_once() {
    let (logs, fixture, fs) = (captured_logs(), Fixture::new(), GatedFs::default());
    let service = ready_on(&fixture, fs.clone()).await;
    let (_, key) = RecoveryKey::generate();

    abort_while_held(&service, |armed| {
        let (service, key) = (Arc::clone(&service), key.clone());
        async move { add(&service, key, || armed.send(fs.arm(READ_BACK)).unwrap()).await.map(drop) }
    })
    .await;

    assert!(enrolled(&service, &key).await);
    assert_eq!(change_events(&logs, &key), ["recipient.added"]);
}

#[tokio::test]
async fn a_removal_aborted_during_its_write_is_still_recorded_once() {
    let (logs, fixture, fs) = (captured_logs(), Fixture::new(), GatedFs::default());
    let service = ready_on(&fixture, fs.clone()).await;
    let (_, key) = RecoveryKey::generate();
    add(&service, key.clone(), || ()).await.unwrap();

    abort_while_held(&service, |armed| {
        let (service, key) = (Arc::clone(&service), key.clone());
        async move { remove(&service, key, || armed.send(fs.arm(READ_BACK)).unwrap()).await.map(drop) }
    })
    .await;

    assert!(!enrolled(&service, &key).await);
    assert_eq!(change_events(&logs, &key), ["recipient.added", "recipient.removed"]);
}

/// `serve` drops its runtime when it returns. The drop waits for the write, so it must neither deadlock with it nor lose
/// its event.
#[test]
fn dropping_the_runtime_during_a_write_waits_for_it_and_its_event() {
    let (logs, fixture, fs) = (captured_logs(), Fixture::new(), GatedFs::default());
    let (_, key) = RecoveryKey::generate();
    let start = || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let runtime = start();
    let (service, release) = runtime.block_on(async {
        let service = ready_on(&fixture, fs.clone()).await;
        let (armed, on_armed) = oneshot::channel();
        let (adding, added) = (Arc::clone(&service), key.clone());
        tokio::spawn(async move { add(&adding, added, || armed.send(fs.arm(READ_BACK)).unwrap()).await.map(drop) });
        let (reached, release) = tokio::time::timeout(WAIT, on_armed).await.unwrap().unwrap();
        tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();
        (service, release)
    });

    let (dropped, on_dropped) = mpsc::channel();
    let dropping = std::thread::spawn(move || {
        drop(runtime);
        dropped.send(()).unwrap();
    });
    assert!(
        on_dropped.recv_timeout(Duration::from_millis(200)).is_err(),
        "the drop did not wait"
    );
    assert!(change_events(&logs, &key).is_empty());
    release.send(()).unwrap();
    on_dropped.recv_timeout(WAIT).unwrap();
    dropping.join().unwrap();

    assert_eq!(change_events(&logs, &key), ["recipient.added"]);
    assert!(start().block_on(enrolled(&service, &key)));
}

/// Checks that `key` has one `recipient.change-failed`, which says the task that wrote `change` ended without a result.
fn assert_task_ended(logs: &Captured, key: &RecipientKey, change: &str) {
    let failed: Vec<_> = logs
        .events("recipient.change-failed")
        .into_iter()
        .filter(|record| record["recipient"] == key.to_string())
        .collect();
    let [record] = failed.as_slice() else {
        panic!("expected one recipient.change-failed: {failed:?}");
    };
    assert_audit_record(record, "WARN", &["change", "recipient", "failure", "error_kind", "committed"]);
    let labels = ["change", "failure", "error_kind", "committed"].map(|field| record[field].as_str().unwrap());
    assert_eq!(labels, [change, "write_failed", "task_ended", "unknown"]);
}

#[tokio::test]
async fn a_panic_while_an_add_writes_is_recorded_once_as_task_ended() {
    let (logs, fixture, fs) = (captured_logs(), Fixture::new(), PanickingFs::default());
    let service = ready_on(&fixture, fs.clone()).await;
    let (_, key) = RecoveryKey::generate();

    let refusal = add(&service, key.clone(), || fs.arm()).await.unwrap_err();

    assert!(matches!(refusal, AddRefusal::Interrupted), "{refusal:?}");
    assert_eq!(change_events(&logs, &key), ["recipient.change-failed"]);
    assert_task_ended(&logs, &key, "add");
    assert!(enrolled(&service, &key).await, "the panic came after the commit point");
}

#[tokio::test]
async fn a_panic_while_a_removal_writes_is_recorded_once_as_task_ended() {
    let (logs, fixture, fs) = (captured_logs(), Fixture::new(), PanickingFs::default());
    let service = ready_on(&fixture, fs.clone()).await;
    let (_, key) = RecoveryKey::generate();
    add(&service, key.clone(), || ()).await.unwrap();

    let refusal = remove(&service, key.clone(), || fs.arm()).await.unwrap_err();

    assert!(
        matches!(
            refusal,
            RemovalRefusal::Failed {
                committed: ChangeCommitted::Unknown,
                ..
            }
        ),
        "{refusal:?}"
    );
    assert_eq!(change_events(&logs, &key), ["recipient.added", "recipient.change-failed"]);
    assert_task_ended(&logs, &key, "remove");
    assert!(!enrolled(&service, &key).await, "the panic came after the commit point");
}

/// The real filesystem, except that the first read of [`READ_BACK`] once it is armed panics.
#[derive(Clone, Default)]
struct PanickingFs(Arc<AtomicBool>);

impl PanickingFs {
    fn arm(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl StoreFs for PanickingFs {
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
        OsFs.remove_file(path)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        OsFs.sync_dir(dir)
    }

    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        OsFs.list_dir(dir)
    }

    fn read_bounded(&self, path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
        let panics = path.file_name() == Some(OsStr::new(READ_BACK)) && self.0.swap(false, Ordering::SeqCst);
        assert!(!panics, "the armed read of {READ_BACK}");
        OsFs.read_bounded(path, max_len)
    }
}
