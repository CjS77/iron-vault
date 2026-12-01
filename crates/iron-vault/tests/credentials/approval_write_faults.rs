// SPDX-License-Identifier: MPL-2.0
//! What each durable write of an approval's steps 2 to 6 ends in when it fails, or when its blocking task panics
//! (`design/config-approval.md`, "When a step fails"), from both states an approval can start in.

use crate::common;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::WAIT;
use common::approval_harness::{
    APPROVAL_PASSPHRASE, Captured, Exchanged, Fixture, approve, assert_audit_record, captured_logs, get, shutdown, versions,
};
use iron_vault::admin::protocol::{AdminResponse, ApprovalResult, ErrorCode};
use iron_vault::deployment::DeploymentProfile;
use iron_vault::service_context::{ApprovalEnd, ServiceContext};
use iron_vault::service_state::{FailureReason, ServiceState, UnavailableReason};
use iron_vault::serving_snapshot::Admission;
use iron_vault_store::{OsFs, StoreFs};
use tracing::subscriber::DefaultGuard;

const POLICY_INVALID: ServiceState = ServiceState::Unavailable(FailureReason::PolicyInvalid);
const RECOVERY_NEEDED: ServiceState = ServiceState::Unavailable(FailureReason::RecoveryNeeded);

/// How an armed rename goes wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// It fails and changes nothing.
    Fails,
    /// It lands, but the directory fsync after it fails.
    FsyncFails,
    /// Its thread panics just before it.
    PanicsBefore,
    /// Its thread panics just after it.
    PanicsAfter,
}

/// The faults of the next renames into one file, in order; `None` lets a rename through.
#[derive(Default)]
struct Armed {
    file: &'static str,
    faults: Vec<Option<Fault>>,
    fail_next_sync: bool,
}

/// The real filesystem, except for the armed faults.
#[derive(Clone, Default)]
struct FaultyFs(Arc<Mutex<Armed>>);

impl FaultyFs {
    fn arm(&self, file: &'static str, faults: &[Option<Fault>]) {
        let mut armed = self.0.lock().unwrap();
        armed.file = file;
        armed.faults = faults.to_vec();
    }

    /// Whether every armed fault has been used.
    fn is_spent(&self) -> bool {
        let armed = self.0.lock().unwrap();
        armed.faults.is_empty() && !armed.fail_next_sync
    }

    /// Takes the fault of a rename into `to`, if it is into the armed file.
    fn next(&self, to: &Path) -> Option<Fault> {
        let mut armed = self.0.lock().unwrap();
        let fires = !armed.faults.is_empty() && to.file_name().is_some_and(|name| name == armed.file);
        let fault = fires.then(|| armed.faults.remove(0)).flatten();
        armed.fail_next_sync |= fault == Some(Fault::FsyncFails);
        fault
    }
}

fn injected() -> io::Error {
    io::Error::other("injected fault")
}

impl StoreFs for FaultyFs {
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
        let fault = self.next(to);
        assert!(fault != Some(Fault::PanicsBefore), "the armed panic before the rename");
        if fault == Some(Fault::Fails) {
            return Err(injected());
        }
        OsFs.rename(from, to)?;
        assert!(fault != Some(Fault::PanicsAfter), "the armed panic after the rename");
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        OsFs.remove_file(path)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        match std::mem::take(&mut self.0.lock().unwrap().fail_next_sync) {
            true => Err(injected()),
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

/// A service that has tried to approve a config of its own with faults armed.
struct Tried {
    fixture: Fixture,
    service: Arc<ServiceContext<FaultyFs>>,
    /// The state the approval started in.
    started: ServiceState,
    /// The published pair it started with.
    published: [Vec<u8>; 2],
    /// What the runtime thread has logged since the approval started. The transaction's task emits its audit events there.
    logs: Captured,
    _logging: DefaultGuard,
    ended: Exchanged,
}

impl Tried {
    /// Approves `rates` from `started` with `faults` armed on the renames into `file`. All of them must have fired when
    /// the approval ends.
    async fn new(started: ServiceState, file: &'static str, faults: &[Option<Fault>]) -> Self {
        let fixture = Fixture::new().await;
        if started == POLICY_INVALID {
            fs::write(fixture.path("etc/config.toml"), fixture.config("edited")).unwrap();
        }
        let fs = FaultyFs::default();
        let service = fixture.start_on(fs.clone()).await;
        assert_eq!(service.state().await, started);
        let (published, config) = (fixture.published_pair(), fixture.config("rates"));
        // `tracing` caches each callsite's interest for the whole process. Without a global subscriber, another test's
        // thread could register one of the approval's callsites as never enabled, and this capture would miss its event.
        captured_logs();
        let logs = Captured::default();
        let _logging = tracing::subscriber::set_default(iron_vault::logging::subscriber(logs.clone(), DeploymentProfile::current()));
        fs.arm(file, faults);

        let ended = tokio::time::timeout(WAIT, approve(&service, &config, &["yes", APPROVAL_PASSPHRASE]))
            .await
            .unwrap();

        assert!(fs.is_spent(), "{faults:?} did not all fire: {ended:?}");
        Self {
            fixture,
            service,
            started,
            published,
            logs,
            _logging,
            ended,
        }
    }

    /// The audit events of the approval, in order.
    fn recorded(&self) -> Vec<String> {
        self.logs
            .text()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|record| record["target"] == "iron-vault.audit")
            .filter_map(|record| record["event"].as_str().map(str::to_owned))
            .filter(|event| event.starts_with("config.") || event.starts_with("vault."))
            .collect()
    }

    fn assert_refused(&self, code: ErrorCode, says: &str) {
        let AdminResponse::Error { code: ended, message } = &self.ended.response else {
            panic!("expected an error, got {:?}", self.ended);
        };
        assert_eq!(*ended, code, "{message}");
        assert!(message.contains(says), "{message}");
    }

    fn assert_uncommitted_files_exist(&self, expected: bool) {
        ["etc/config.toml.pending", "etc/config.toml.sig.staged"]
            .iter()
            .for_each(|file| assert_eq!(self.fixture.path(file).exists(), expected, "{file}"));
    }

    /// Nothing was committed: the service is in the state it started in, on the pair it started with, and from Ready it
    /// still serves the old policy.
    async fn assert_unchanged(&self, highest_reserved: u64) {
        assert_eq!(self.service.state().await, self.started);
        assert_eq!(self.fixture.published_pair(), self.published);
        if self.started == ServiceState::Ready {
            assert_eq!(versions(&self.service).await, (Some(1), highest_reserved));
            assert_eq!(get(&self.fixture, "fx").await.status, 200);
        }
    }

    /// The commit may have happened: no policy is served, no approval can start, and the version and its files are left
    /// for recovery.
    async fn assert_needs_recovery(&self) {
        assert_eq!(self.service.state().await, RECOVERY_NEEDED);
        let refused = self.service.holder().load();
        assert!(
            matches!(refused, Admission::Refuse(UnavailableReason::RecoveryNeeded)),
            "{refused:?}"
        );
        let response = get(&self.fixture, "fx").await;
        assert_eq!(
            (response.status, response.body.as_str()),
            (503, UnavailableReason::RecoveryNeeded.as_str())
        );
        // Not `Busy`, so the service-wide lock is free again.
        let retried = self.service.review_approval(self.fixture.config("other").into_bytes()).await;
        assert!(matches!(retried.map(drop), Err(ApprovalEnd::WrongState(RECOVERY_NEEDED))));
    }

    /// A new version is approved on the same service.
    async fn assert_a_retry_commits(&self, version: u64) {
        let retried = approve(&self.service, &self.fixture.config("other"), &["yes", APPROVAL_PASSPHRASE]).await;
        assert!(
            matches!(&retried.response, AdminResponse::ConfigApprove(ApprovalResult { version: retried, .. }) if *retried == version),
            "{retried:?}"
        );
        assert_eq!(get(&self.fixture, "other").await.status, 200);
    }

    async fn assert_approved(&self) {
        assert!(
            matches!(
                &self.ended.response,
                AdminResponse::ConfigApprove(ApprovalResult { version: 2, .. })
            ),
            "{:?}",
            self.ended
        );
        assert_eq!(self.service.state().await, ServiceState::Ready);
        assert_eq!(versions(&self.service).await, (Some(2), 2));
        assert_eq!(get(&self.fixture, "rates").await.status, 200);
        self.assert_uncommitted_files_exist(false);
    }

    /// The approval logged one `config.activation-failed`: version 2 needs recovery because of `detail`.
    fn assert_activation_failed(&self, detail: &str) {
        let [record] = &self.logs.events("config.activation-failed")[..] else {
            panic!("expected one record: {}", self.logs.text());
        };
        assert_audit_record(record, "WARN", &["version", "unavailable_reason", "detail"]);
        assert_eq!(
            (&record["version"], &record["unavailable_reason"], &record["detail"]),
            (&2.into(), &"recovery_needed".into(), &detail.into())
        );
    }

    /// Restarts the service over the real filesystem, and checks that it is Ready on version `committed` and serves `route`.
    async fn assert_restarts_on(self, committed: u64, route: &str) {
        shutdown(self.service).await;
        let restarted = self.fixture.ready().await;
        assert_eq!(versions(&restarted).await, (Some(committed), 2));
        assert_eq!(get(&self.fixture, route).await.status, 200);
    }
}

/// Both states an approval can start in.
const STARTS: [ServiceState; 2] = [ServiceState::Ready, POLICY_INVALID];

#[tokio::test]
async fn a_reservation_that_fails_before_its_rename_reserves_nothing() {
    for started in STARTS {
        let tried = Tried::new(started, "approval.age", &[Some(Fault::Fails)]).await;

        tried.assert_refused(ErrorCode::ApprovalUnavailable, "no version reserved");
        tried.assert_unchanged(1).await;
        tried.assert_uncommitted_files_exist(false);
        assert_eq!(tried.recorded(), [""; 0]);
        tried.assert_a_retry_commits(2).await;
    }
}

#[tokio::test]
async fn a_reservation_whose_fsync_fails_consumes_its_version() {
    for started in STARTS {
        let tried = Tried::new(started, "approval.age", &[Some(Fault::FsyncFails)]).await;

        tried.assert_refused(ErrorCode::ApprovalFailed, "version 2 is consumed");
        // The in-memory counter stays behind the disk until the next approval loads it.
        tried.assert_unchanged(1).await;
        tried.assert_uncommitted_files_exist(false);
        assert_eq!(tried.recorded(), ["vault.commit-uncertain", "config.approval-failed"]);
        tried.assert_a_retry_commits(3).await;
    }
}

#[tokio::test]
async fn a_stage_that_fails_consumes_its_version() {
    for (started, fault) in STARTS.into_iter().flat_map(|s| [(s, Fault::Fails), (s, Fault::FsyncFails)]) {
        let tried = Tried::new(started, "config.toml.sig.staged", &[Some(fault)]).await;

        tried.assert_refused(ErrorCode::ApprovalFailed, "version 2 is consumed");
        tried.assert_unchanged(2).await;
        tried.assert_uncommitted_files_exist(false);
        assert_eq!(tried.recorded(), ["config.version-reserved", "config.approval-failed"]);
        tried.assert_a_retry_commits(3).await;
    }
}

#[tokio::test]
async fn a_commit_that_fails_before_its_rename_returns_to_the_old_policy() {
    for started in STARTS {
        let tried = Tried::new(started, "approval.age", &[None, Some(Fault::Fails)]).await;

        tried.assert_refused(ErrorCode::ApprovalFailed, "version 2 is consumed");
        tried.assert_unchanged(2).await;
        tried.assert_uncommitted_files_exist(false);
        assert_eq!(tried.recorded(), ["config.version-reserved", "config.approval-failed"]);
        tried.assert_a_retry_commits(3).await;
    }
}

#[tokio::test]
async fn an_uncertain_commit_that_is_settled_completes() {
    for started in STARTS {
        let tried = Tried::new(started, "approval.age", &[None, Some(Fault::FsyncFails)]).await;

        tried.assert_approved().await;
        assert_eq!(
            tried.recorded(),
            [
                "config.version-reserved",
                "config.commit-uncertain",
                "vault.commit-uncertain",
                "config.approval-completed"
            ]
        );
    }
}

#[tokio::test]
async fn an_uncertain_commit_that_cannot_be_settled_needs_recovery() {
    for started in STARTS {
        let faults = [None, Some(Fault::FsyncFails), Some(Fault::Fails)];
        let tried = Tried::new(started, "approval.age", &faults).await;

        tried.assert_refused(ErrorCode::CommittedNotActive, "version 2 was committed but is not active");
        tried.assert_needs_recovery().await;
        tried.assert_uncommitted_files_exist(true);
        assert_eq!(
            tried.recorded(),
            [
                "config.version-reserved",
                "config.commit-uncertain",
                "vault.commit-uncertain",
                "config.activation-failed"
            ]
        );
        tried.assert_activation_failed("the commit may not survive power loss and could not be settled");
    }
}

#[tokio::test]
async fn a_publish_that_fails_is_finished_by_the_config_check() {
    let files = ["config.toml", "config.toml.sig"];
    let faults = [Fault::Fails, Fault::FsyncFails];
    let cases = files.into_iter().flat_map(|file| faults.map(|fault| (file, fault)));
    for (started, (file, fault)) in STARTS.into_iter().flat_map(|s| cases.clone().map(move |case| (s, case))) {
        let tried = Tried::new(started, file, &[Some(fault)]).await;

        tried.assert_approved().await;
        assert_eq!(tried.recorded(), ["config.version-reserved", "config.approval-completed"]);
    }
}

/// Nothing can be committed yet, so the state is unchanged and a retry works, but the owner is never told that nothing
/// was reserved.
async fn assert_a_panic_before_the_commit_changes_no_state(file: &'static str, recorded: &[&str], staged: bool) {
    for started in STARTS {
        let tried = Tried::new(started, file, &[Some(Fault::PanicsAfter)]).await;

        tried.assert_refused(ErrorCode::ApprovalUnavailable, "a version may be consumed or committed");
        // `status` gives the counter as it was before the approval: the panic took the state the task held.
        tried.assert_unchanged(1).await;
        assert!(tried.fixture.path("etc/config.toml.pending").exists());
        assert_eq!(tried.fixture.path("etc/config.toml.sig.staged").exists(), staged);
        assert_eq!(tried.recorded(), recorded);
        tried.assert_a_retry_commits(3).await;
    }
}

#[tokio::test]
async fn a_reservation_that_panics_changes_no_state_and_a_retry_works() {
    assert_a_panic_before_the_commit_changes_no_state("approval.age", &[], false).await;
}

#[tokio::test]
async fn a_stage_that_panics_changes_no_state_and_a_retry_works() {
    assert_a_panic_before_the_commit_changes_no_state("config.toml.sig.staged", &["config.version-reserved"], true).await;
}

/// The version may be committed, so from either start the approval ends as an uncertain commit: on neither policy, and
/// with no retry that could replace the pending config.
async fn assert_a_panic_in_the_commit_needs_recovery(file: &'static str, faults: &[Option<Fault>], committed: bool) {
    for started in STARTS {
        let tried = Tried::new(started, file, faults).await;

        tried.assert_refused(
            ErrorCode::CommittedNotActive,
            "the commit of version 2 did not finish, so it may be committed",
        );
        tried.assert_needs_recovery().await;
        assert_eq!(tried.recorded(), ["config.version-reserved", "config.activation-failed"]);
        tried.assert_activation_failed("the commit did not finish, so the version may or may not be committed");
        assert!(
            tried.fixture.path("etc/config.toml.sig.staged").exists(),
            "recovery needs the staged approval"
        );
        match (committed, started) {
            (true, _) => tried.assert_restarts_on(2, "rates").await,
            (false, ServiceState::Ready) => tried.assert_restarts_on(1, "fx").await,
            // Without the commit, the edited config is still invalid.
            (false, _) => {}
        }
    }
}

#[tokio::test]
async fn a_commit_that_panics_before_its_rename_needs_recovery_and_a_restart_keeps_the_old_version() {
    assert_a_panic_in_the_commit_needs_recovery("approval.age", &[None, Some(Fault::PanicsBefore)], false).await;
}

#[tokio::test]
async fn a_commit_that_panics_after_its_rename_needs_recovery_and_a_restart_finishes_it() {
    assert_a_panic_in_the_commit_needs_recovery("approval.age", &[None, Some(Fault::PanicsAfter)], true).await;
}

#[tokio::test]
async fn a_publish_that_panics_between_its_renames_needs_recovery_and_a_restart_finishes_it() {
    assert_a_panic_in_the_commit_needs_recovery("config.toml", &[Some(Fault::PanicsAfter)], true).await;
}
