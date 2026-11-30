// SPDX-License-Identifier: MPL-2.0
//! An approver change whose caller is dropped, or whose blocking task panics (`design/approval-signers.md`, "Approver
//! changes"): the blocking task finishes the change by itself, and each run records one outcome.

use crate::common;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use common::WAIT;
use common::approval_harness::{APPROVAL_PASSPHRASE, Captured, Fixture, approval_passphrase, captured_logs, identity, shutdown};
use common::gated_fs::GatedFs;
use iron_vault::service_context::{ApproverChangePlan, ApproverListRefusal, ApproverRefusal, OwnerPresence, ServiceContext};
use iron_vault_store::{ApproverId, ApproverLabel, MayHaveCommitted, OsFs, PinnedApprover, StoreFs, UtcSecond, Vault};
use serde_json::Value;
use tokio::sync::oneshot;

const SECOND_PASSPHRASE: &str = "SECOND-correct-52d1";
const NEW_PASSPHRASE: &str = "NEW-approver-passphrase-9f3c";
const OUTCOMES: [&str; 3] = ["approver.enrolled", "approver.removed", "approver.change-failed"];

fn enroll_second(fixture: &Fixture) -> ApproverId {
    fixture.enroll_second_approver("second", SECOND_PASSPHRASE, UtcSecond::from_unix_seconds(100).unwrap())
}

fn key_file(fixture: &Fixture, id: ApproverId) -> PathBuf {
    fixture.path(&format!("state/approver-{id}.age"))
}

async fn presence<F: StoreFs + Send + Sync + 'static>(plan: &ApproverChangePlan<'_, F>) -> OwnerPresence {
    let asked = plan.approvers()[0].clone();
    plan.prove_presence(approval_passphrase(APPROVAL_PASSPHRASE), &asked).await.unwrap()
}

/// Every outcome record of an approver change whose `field` is `value`. All tests log into one buffer, so each looks for
/// an approver ID or label of its own.
fn outcomes(logs: &Captured, field: &str, value: &str) -> Vec<Value> {
    OUTCOMES
        .iter()
        .flat_map(|event| logs.events(event))
        .filter(|record| record[field] == value)
        .collect()
}

/// Every `approver.change-failed` of an `approver add` whose task ended, which names no approver. Only one test makes
/// them.
fn ended_adds(logs: &Captured) -> Vec<Value> {
    let failed = outcomes(logs, "error_kind", "task_ended");
    failed.into_iter().filter(|record| record["change"] == "add").collect()
}

fn assert_task_ended(record: &Value, change: &str, committed: &str) {
    assert_eq!(
        (
            &record["event"],
            &record["change"],
            &record["failure"],
            &record["error_kind"],
            &record["committed"]
        ),
        (
            &"approver.change-failed".into(),
            &change.into(),
            &"write_failed".into(),
            &"task_ended".into(),
            &committed.into()
        )
    );
    assert!(record.get("step").is_none(), "{record}");
}

/// The approvers in memory, once the change that holds the service-wide lock has ended. It loads nothing from disk, so a
/// stale in-memory state shows.
async fn approvers_in_memory<F: StoreFs + Send + Sync + 'static>(service: &ServiceContext<F>) -> Vec<ApproverId> {
    let listed = async {
        loop {
            match service.list_approvers().await {
                Err(ApproverListRefusal::Busy) => tokio::time::sleep(Duration::from_millis(5)).await,
                listed => break listed.unwrap(),
            }
        }
    };
    let listed = tokio::time::timeout(WAIT, listed).await.unwrap();
    sorted(listed.iter().map(|(approver, _)| approver))
}

/// The approvers `approval.age` pins. Call it once the service has released the state-directory lock.
fn approvers_on_disk(fixture: &Fixture) -> Vec<ApproverId> {
    let lock = common::approval_harness::state_dir_lock(&fixture.path("state"));
    let (vault, _) = Vault::open(&lock, &OsFs, identity()).unwrap();
    sorted(vault.load_approval_state(&lock, &OsFs).unwrap().approvers().iter())
}

fn sorted<'a>(approvers: impl Iterator<Item = &'a PinnedApprover>) -> Vec<ApproverId> {
    let mut ids: Vec<_> = approvers.map(PinnedApprover::id).collect();
    ids.sort_by_key(|id| *id.as_bytes());
    ids
}

/// The next `approver add` passes its read-back, and the approvers in memory are `approval.age`'s.
async fn assert_settled<F: StoreFs + Send + Sync + 'static>(fixture: &Fixture, service: Arc<ServiceContext<F>>, count: usize) {
    let in_memory = approvers_in_memory(&service).await;
    assert_eq!(in_memory.len(), count);
    service.plan_approver_enrollment().await.map(drop).unwrap();
    shutdown(service).await;
    assert_eq!(in_memory, approvers_on_disk(fixture));
}

/// Plans the removal of `id`, proves presence, then runs the write held at its first read of `approval.age`: the store's
/// check that the disk still holds the state it is about to change.
async fn held_removal(
    service: &Arc<ServiceContext<GatedFs>>,
    fs: &GatedFs,
    id: ApproverId,
) -> (tokio::task::JoinHandle<()>, mpsc::Sender<()>) {
    let (armed, on_armed) = oneshot::channel();
    let removing = tokio::spawn({
        let (service, fs) = (Arc::clone(service), fs.clone());
        async move {
            let (plan, approver) = service.plan_approver_removal(id).await.unwrap();
            let proof = presence(&plan).await;
            armed.send(fs.arm("approval.age")).unwrap();
            plan.remove_approver(proof, &approver).await.unwrap();
        }
    });
    let (reached, release) = tokio::time::timeout(WAIT, on_armed).await.unwrap().unwrap();
    tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();
    (removing, release)
}

/// Aborts `task` and checks that the write it started still holds the service-wide lock.
async fn abort<T: std::fmt::Debug>(service: &ServiceContext<GatedFs>, task: tokio::task::JoinHandle<T>) {
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(matches!(service.list_approvers().await, Err(ApproverListRefusal::Busy)));
}

#[tokio::test]
async fn an_enrollment_aborted_mid_write_finishes_and_records_it_once() {
    const LABEL: &str = "enrolled after an abort";
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (armed, on_armed) = oneshot::channel();
    let adding = tokio::spawn({
        let service = Arc::clone(&service);
        async move {
            let plan = service.plan_approver_enrollment().await.unwrap();
            let proof = presence(&plan).await;
            armed.send(fs.arm("approval.age")).unwrap();
            let label = ApproverLabel::new(LABEL).unwrap();
            plan.enroll_software(proof, label, approval_passphrase(NEW_PASSPHRASE))
                .await
                .map(drop)
        }
    });
    let (reached, release) = tokio::time::timeout(WAIT, on_armed).await.unwrap().unwrap();
    tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();

    abort(&service, adding).await;
    release.send(()).unwrap();

    assert_settled(&fixture, service, 2).await;
    let recorded = outcomes(&logs, "approver_label", LABEL);
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(
        (&recorded[0]["event"], &recorded[0]["approvers"]),
        (&"approver.enrolled".into(), &2.into())
    );
}

#[tokio::test]
async fn a_removal_aborted_mid_write_finishes_and_records_it_once() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let second = enroll_second(&fixture);
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (removing, release) = held_removal(&service, &fs, second).await;

    abort(&service, removing).await;
    release.send(()).unwrap();

    assert_settled(&fixture, service, 1).await;
    let recorded = outcomes(&logs, "approver_id", &second.to_string());
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(
        (&recorded[0]["event"], &recorded[0]["key_file"]),
        (&"approver.removed".into(), &"removed".into())
    );
}

#[tokio::test]
async fn a_change_that_fails_after_its_caller_is_aborted_records_the_failure_once() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let second = enroll_second(&fixture);
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (removing, release) = held_removal(&service, &fs, second).await;

    abort(&service, removing).await;
    fs::write(fixture.path("state/approval.age"), b"damaged").unwrap();
    release.send(()).unwrap();

    assert_eq!(approvers_in_memory(&service).await.len(), 2);
    let recorded = outcomes(&logs, "approver_id", &second.to_string());
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(
        (&recorded[0]["event"], &recorded[0]["step"], &recorded[0]["committed"]),
        (&"approver.change-failed".into(), &"approval_state".into(), &"no".into())
    );
}

#[tokio::test]
async fn a_read_back_aborted_before_its_sweep_still_records_the_orphan_it_removes() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let orphan = ApproverId::generate();
    fs::write(key_file(&fixture, orphan), b"an orphan").unwrap();
    let (reached, release) = fs.arm("approval.age");
    let planning = tokio::spawn({
        let service = Arc::clone(&service);
        async move { service.plan_approver_enrollment().await.map(drop) }
    });
    tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();

    abort(&service, planning).await;
    release.send(()).unwrap();

    assert_settled(&fixture, service, 1).await;
    assert!(!key_file(&fixture, orphan).exists());
    let removed = logs.events("approver.orphan-removed");
    let removed = removed.iter().filter(|record| record["approver_id"] == orphan.to_string().as_str());
    assert_eq!(removed.count(), 1);
}

/// Dropping the runtime waits for the write without a time limit. The write then takes the context's mutex, so it must
/// get it even though a task held it, and another waited for it ahead of the write, when the runtime was dropped.
#[test]
fn dropping_the_runtime_mid_write_waits_for_the_change_to_finish() {
    let logs = captured_logs();
    let (dropped, on_dropped) = mpsc::channel();
    std::thread::spawn(move || {
        let runtime = || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let first = runtime();
        let (fixture, service, second, release) = first.block_on(async {
            let fixture = Fixture::new().await;
            let second = enroll_second(&fixture);
            let fs = GatedFs::default();
            let service = fixture.ready_on(fs.clone()).await;
            let (_removing, release) = held_removal(&service, &fs, second).await;
            hold_the_context_mutex(&service).await;
            (fixture, service, second, release)
        });
        release.send(()).unwrap();
        drop(first);
        dropped.send(second).unwrap();
        // `shutdown` needs a runtime, and so does dropping the fixture's upstream.
        runtime().block_on(assert_settled(&fixture, service, 1));
        dropped.send(second).unwrap();
    });

    let second = on_dropped.recv_timeout(WAIT).expect("the runtime's drop did not return");
    let recorded = outcomes(&logs, "approver_id", &second.to_string());
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0]["event"], "approver.removed");
    on_dropped
        .recv_timeout(WAIT)
        .expect("the state in memory and on disk differ after the drop");
}

/// Starts a task that holds the context's mutex until it is dropped, and one that waits for it.
async fn hold_the_context_mutex(service: &Arc<ServiceContext<GatedFs>>) {
    let (held, on_held) = oneshot::channel();
    tokio::spawn({
        let service = Arc::clone(service);
        async move {
            let _inner = service.attempt_limiter().await;
            held.send(()).unwrap();
            std::future::pending::<()>().await;
        }
    });
    tokio::time::timeout(WAIT, on_held).await.unwrap().unwrap();
    tokio::spawn({
        let service = Arc::clone(service);
        async move { service.state().await }
    });
    tokio::task::yield_now().await;
}

/// Where [`PanickingFs`] panics.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PanicAt {
    /// Before the read of the file.
    Read,
    /// After a rename puts the file in place.
    Renamed,
    /// Before the file is removed.
    Remove,
}

/// The real filesystem, except that the armed operation on the armed file panics, once.
#[derive(Clone, Default)]
struct PanickingFs(Arc<Mutex<Option<(PanicAt, String)>>>);

impl PanickingFs {
    fn arm(&self, at: PanicAt, file: impl Into<String>) {
        *self.0.lock().unwrap() = Some((at, file.into()));
    }

    fn pass(&self, at: PanicAt, path: &Path) {
        let armed = self
            .0
            .lock()
            .unwrap()
            .take_if(|(op, file)| *op == at && path.file_name() == Some(OsStr::new(file)));
        assert!(armed.is_none(), "the armed panic");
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
        OsFs.rename(from, to)?;
        self.pass(PanicAt::Renamed, to);
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.pass(PanicAt::Remove, path);
        OsFs.remove_file(path)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        OsFs.sync_dir(dir)
    }

    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        OsFs.list_dir(dir)
    }

    fn read_bounded(&self, path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
        self.pass(PanicAt::Read, path);
        OsFs.read_bounded(path, max_len)
    }
}

fn committed_of<T>(refused: Result<T, ApproverRefusal>) -> MayHaveCommitted {
    match refused {
        Err(ApproverRefusal::Failed { committed, .. }) => committed,
        Err(other) => panic!("expected a failed change, got {other:?}"),
        Ok(_) => panic!("the change succeeded"),
    }
}

#[tokio::test]
async fn a_read_back_that_panics_records_one_failure_that_did_not_commit() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let second = enroll_second(&fixture);
    let fs = PanickingFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    fs.arm(PanicAt::Read, "approval.age");

    let refused = service.plan_approver_removal(second).await;

    assert_eq!(committed_of(refused), MayHaveCommitted::No);
    let recorded = outcomes(&logs, "approver_id", &second.to_string());
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_task_ended(&recorded[0], "remove", "no");
    assert_settled(&fixture, service, 2).await;
}

/// The panic before the first write and the one after the commit both record `unknown`: the caller cannot tell them
/// apart. They share a test because `approver add` names no approver in its failure.
#[tokio::test]
async fn an_enrollment_that_panics_records_one_failure_that_may_have_committed() {
    const LABEL: &str = "enrollment that panics";
    let logs = captured_logs();

    for (at, pinned, recorded) in [(PanicAt::Read, 1, 1), (PanicAt::Renamed, 2, 2)] {
        let fixture = Fixture::new().await;
        let fs = PanickingFs::default();
        let service = fixture.ready_on(fs.clone()).await;
        let plan = service.plan_approver_enrollment().await.unwrap();
        let proof = presence(&plan).await;
        fs.arm(at, "approval.age");

        let label = ApproverLabel::new(LABEL).unwrap();
        let refused = plan.enroll_software(proof, label, approval_passphrase(NEW_PASSPHRASE)).await;

        assert_eq!(committed_of(refused), MayHaveCommitted::Unknown);
        let ended = ended_adds(&logs);
        assert_eq!(ended.len(), recorded, "{ended:?}");
        ended.iter().for_each(|record| assert_task_ended(record, "add", "unknown"));
        assert_eq!(approvers_in_memory(&service).await.len(), 1, "the service-wide lock is free");
        shutdown(service).await;
        assert_eq!(approvers_on_disk(&fixture).len(), pinned);
    }
    assert!(outcomes(&logs, "approver_label", LABEL).is_empty());
}

#[tokio::test]
async fn a_removal_that_panics_after_its_commit_records_one_failure_that_may_have_committed() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let second = enroll_second(&fixture);
    let fs = PanickingFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (plan, approver) = service.plan_approver_removal(second).await.unwrap();
    let proof = presence(&plan).await;
    fs.arm(PanicAt::Remove, format!("approver-{second}.age"));

    let refused = plan.remove_approver(proof, &approver).await;

    assert_eq!(committed_of(refused), MayHaveCommitted::Unknown);
    let recorded = outcomes(&logs, "approver_id", &second.to_string());
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_task_ended(&recorded[0], "remove", "unknown");
    assert_eq!(approvers_in_memory(&service).await.len(), 2, "the service-wide lock is free");
    shutdown(service).await;
    assert_eq!(approvers_on_disk(&fixture).len(), 1);
}
