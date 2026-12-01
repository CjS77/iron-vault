// SPDX-License-Identifier: MPL-2.0
//! The durable writes of an approval's steps 2 to 6 run off the runtime thread (`design/config-approval.md`, "The
//! service-wide lock" and "If the caller goes away"). While a test holds one, the service answers requests and `ping`,
//! and nothing the write needs is released before it ends: not the service-wide lock, the directory locks or the pause.
//!
//! As in [`approval_review_held`](super::approval_review_held), every test runs on a single-threaded runtime like the
//! service's, and opens the gate only while it still holds the write.

use crate::common;

use std::fs;
use std::future::poll_fn;
use std::path::Path;
use std::sync::{Arc, Weak, mpsc};
use std::task::Poll;
use std::time::Duration;

use common::WAIT;
use common::approval_harness::{
    APPROVAL_PASSPHRASE, Exchanged, Fixture, approval_passphrase, approve_request, converse, get, send, serve_admin, versions,
};
use common::gated_fs::GatedFs;
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ApprovalResult};
use iron_vault::service_context::{
    ApprovalEnd, ApproverListRefusal, LockOutcome, ServiceContext, ServiceLocks, StartError, VaultChangeRefusal,
};
use iron_vault::service_state::{FailureReason, ServiceState, UnavailableReason};
use iron_vault::serving_snapshot::Admission;
use iron_vault::vault_change_check::PlannedChange;
use iron_vault_store::VaultIdentity;
use tokio::net::UnixStream;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

use super::approval_review_held::{PROMPTLY, ask, assert_approved, open};

/// The temp files that the writes of the approval state and the staged approval rename into place: arming one holds that
/// write just before its rename.
const STATE_TEMP: &str = ".approval.age.tmp";
const STAGED_TEMP: &str = ".config.toml.sig.staged.tmp";

/// The pending config, which only the publish renames.
const PENDING: &str = "config.toml.pending";

/// Approves `config` over the admin socket, answering both prompts.
fn approving(admin: &Path, config: &str) -> JoinHandle<Exchanged> {
    let (admin, request) = (admin.to_path_buf(), approve_request(config));
    tokio::spawn(async move {
        let mut stream = UnixStream::connect(admin).await.unwrap();
        send(&mut stream, &request).await;
        converse(&mut stream, &["yes", APPROVAL_PASSPHRASE]).await
    })
}

/// Approves `config` through the service itself, so a test can drop the call.
fn committing(service: &Arc<ServiceContext<GatedFs>>, config: String) -> JoinHandle<Result<ApprovalResult, ApprovalEnd>> {
    let service = Arc::clone(service);
    tokio::spawn(async move {
        let review = service.review_approval(config.into_bytes()).await?;
        let approver = review.approvers()[0].clone();
        let signer = review.open_signer(&approver, approval_passphrase(APPROVAL_PASSPHRASE)).await?;
        review.commit(approver, signer).await
    })
}

/// Starts an approval with `start` and waits until its write from `file` is held.
async fn held_at<T>(fs: &GatedFs, file: &str, start: impl FnOnce() -> JoinHandle<T>) -> (JoinHandle<T>, mpsc::Sender<()>) {
    let (reached, release) = fs.arm(file);
    let approval = start();
    tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();
    (approval, release)
}

/// Starts an approval with `start` and waits until its commit is held: the second write of the approval state, after the
/// reservation's.
async fn held_at_the_commit<T>(fs: &GatedFs, start: impl FnOnce() -> JoinHandle<T>) -> (JoinHandle<T>, mpsc::Sender<()>) {
    let (approval, reservation) = held_at(fs, STATE_TEMP, start).await;
    let (reached, commit) = fs.arm(STATE_TEMP);
    open(reservation);
    tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();
    (approval, commit)
}

/// A request through the config's listener gets `expected` as its status, and as its body if it was refused, and `ping`
/// answers too, both promptly.
async fn assert_answers(fixture: &Fixture, admin: &Path, expected: Result<u16, UnavailableReason>) {
    let answers = async { (get(fixture, "fx").await, ask(admin, AdminRequest::Ping).await) };
    let (proxied, ping) = tokio::time::timeout(PROMPTLY, answers)
        .await
        .expect("the service did not answer while its write was held");
    match expected {
        Ok(status) => assert_eq!(proxied.status, status),
        Err(reason) => assert_eq!((proxied.status, proxied.body.as_str()), (503, reason.as_str())),
    }
    assert!(matches!(ping, AdminResponse::Ping { .. }), "{ping:?}");
}

async fn approved_by(approval: JoinHandle<Exchanged>) -> Exchanged {
    tokio::time::timeout(WAIT, approval).await.unwrap().unwrap()
}

/// Version 2, which approved the route `rates`, is committed, published and serving.
async fn assert_serves_version_2(fixture: &Fixture, service: &Arc<ServiceContext<GatedFs>>) {
    assert_eq!(tokio::time::timeout(WAIT, service.state()).await.unwrap(), ServiceState::Ready);
    assert_eq!(versions(service).await, (Some(2), 2));
    assert_eq!(get(fixture, "rates").await.status, 200);
    assert_eq!(get(fixture, "fx").await.status, 404);
    assert!(!fixture.path("etc/config.toml.pending").exists());
    assert!(!fixture.path("etc/config.toml.sig.staged").exists());
}

/// While an approval's admission pause holds at a write, a request is refused and `ping` answers at once, but `status`
/// waits for the approval to end.
async fn assert_paused_until_opened(
    fixture: &Fixture,
    service: &Arc<ServiceContext<GatedFs>>,
    admin: &Path,
    approval: JoinHandle<Exchanged>,
    release: mpsc::Sender<()>,
) {
    let status = tokio::spawn({
        let admin = admin.to_path_buf();
        async move { ask(&admin, AdminRequest::Status).await }
    });
    assert_answers(fixture, admin, Err(UnavailableReason::Checking)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!status.is_finished(), "status did not wait for the approval");
    open(release);

    assert_approved(&approved_by(approval).await, 2);
    let status = tokio::time::timeout(WAIT, status).await.unwrap().unwrap();
    assert!(
        matches!(&status, AdminResponse::Status(report) if report.state == ServiceState::Ready),
        "{status:?}"
    );
    assert_serves_version_2(fixture, service).await;
}

#[tokio::test]
async fn a_held_commit_refuses_requests_as_checking_at_once_and_stops_no_ping() {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (admin, _stop) = serve_admin(&service);
    let published = fixture.published_pair();
    let (approval, release) = held_at_the_commit(&fs, || approving(&admin, &fixture.config("rates"))).await;
    assert!(
        fixture.path("etc/config.toml.sig.staged").exists(),
        "the stage comes before the commit"
    );
    assert_eq!(fixture.published_pair(), published);

    assert_paused_until_opened(&fixture, &service, &admin, approval, release).await;
}

#[tokio::test]
async fn a_held_publish_refuses_requests_as_checking_at_once_and_stops_no_ping() {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (admin, _stop) = serve_admin(&service);
    let published = fixture.published_pair();
    let (approval, release) = held_at(&fs, PENDING, || approving(&admin, &fixture.config("rates"))).await;
    assert!(
        !fixture.path("state").join(STATE_TEMP).exists(),
        "the commit comes before the publish"
    );
    assert_eq!(fixture.published_pair(), published);

    assert_paused_until_opened(&fixture, &service, &admin, approval, release).await;
}

/// Approves `rates`, and checks that requests are still admitted while the write from `file`, which is before the pause,
/// is held.
async fn assert_serves_while_held(file: &str) {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (admin, _stop) = serve_admin(&service);
    let (approval, release) = held_at(&fs, file, || approving(&admin, &fixture.config("rates"))).await;

    assert_answers(&fixture, &admin, Ok(200)).await;
    open(release);

    assert_approved(&approved_by(approval).await, 2);
    assert_serves_version_2(&fixture, &service).await;
}

#[tokio::test]
async fn a_held_reservation_stops_no_request_or_ping() {
    assert_serves_while_held(STATE_TEMP).await;
}

#[tokio::test]
async fn a_held_stage_stops_no_request_or_ping() {
    assert_serves_while_held(STAGED_TEMP).await;
}

/// From an invalid policy there is no move to Checking, so requests keep their refusal during the commit.
#[tokio::test]
async fn a_held_commit_out_of_an_invalid_policy_keeps_its_refusal() {
    let fixture = Fixture::new().await;
    fs::write(fixture.path("etc/config.toml"), fixture.config("edited")).unwrap();
    let fs = GatedFs::default();
    let service = fixture.start_on(fs.clone()).await;
    assert_eq!(service.state().await, ServiceState::Unavailable(FailureReason::PolicyInvalid));
    let (admin, _stop) = serve_admin(&service);
    let (approval, release) = held_at_the_commit(&fs, || approving(&admin, &fixture.config("rates"))).await;

    let refused = service.holder().load();
    assert!(
        matches!(refused, Admission::Refuse(UnavailableReason::PolicyInvalid)),
        "{refused:?}"
    );
    let ping = tokio::time::timeout(PROMPTLY, ask(&admin, AdminRequest::Ping)).await.unwrap();
    assert!(matches!(ping, AdminResponse::Ping { .. }), "{ping:?}");
    open(release);

    assert_approved(&approved_by(approval).await, 2);
    assert_serves_version_2(&fixture, &service).await;
}

/// Everything that takes the service-wide lock without waiting is refused.
async fn assert_busy(service: &Arc<ServiceContext<GatedFs>>) {
    let second = service.review_approval(b"schema_version = 1".to_vec()).await;
    assert!(matches!(second, Err(ApprovalEnd::Busy)));
    assert!(matches!(service.list_approvers().await, Err(ApproverListRefusal::Busy)));
    let removal = service.plan_vault_change(PlannedChange::Remove("fx_key".parse().unwrap())).await;
    assert!(matches!(removal, Err(VaultChangeRefusal::Busy)));
}

#[tokio::test]
async fn a_call_dropped_mid_commit_leaves_the_transaction_to_finish_under_its_locks() {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (approval, release) = held_at_the_commit(&fs, || committing(&service, fixture.config("rates"))).await;

    approval.abort();
    let ended = approval.await;

    assert!(
        matches!(&ended, Err(aborted) if aborted.is_cancelled()),
        "the approval ended before the abort, so its write blocked the runtime thread: {ended:?}"
    );
    assert_busy(&service).await;
    assert!(matches!(service.holder().load(), Admission::Refuse(UnavailableReason::Checking)));
    open(release);

    assert_serves_version_2(&fixture, &service).await;
}

/// A `lock` waits for an approval past its prompts, then locks, and nothing keeps the vault identity.
#[tokio::test]
async fn a_lock_during_the_commit_waits_for_the_approval_and_then_locks() {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (admin, _stop) = serve_admin(&service);
    let vault_identity = service.identity_probe().await.unwrap();
    let (approval, release) = held_at_the_commit(&fs, || approving(&admin, &fixture.config("rates"))).await;
    let mut lock = Box::pin(service.lock(WAIT));
    // One poll announces the `lock` and queues it for the service-wide lock.
    let waits = poll_fn(|cx| Poll::Ready(lock.as_mut().poll(cx).is_pending())).await;
    assert!(waits, "the lock did not wait");

    assert_answers(&fixture, &admin, Err(UnavailableReason::Checking)).await;
    open(release);

    let (locked, approved) = tokio::time::timeout(WAIT, async { tokio::join!(lock, approval) }).await.unwrap();
    assert_approved(&approved.unwrap(), 2);
    assert_eq!(locked.unwrap().outcome, LockOutcome::Cleared);
    assert_eq!(service.state().await, ServiceState::Locked);
    assert!(vault_identity.upgrade().is_none());
    assert_eq!(
        fs::read_to_string(fixture.path("etc/config.toml")).unwrap(),
        fixture.config("rates")
    );
}

/// A `stop` takes the context's mutex, so it waits until the approval has settled, then ends the service.
#[tokio::test]
async fn a_stop_during_the_commit_waits_for_the_approval_to_settle() {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let vault_identity = service.identity_probe().await.unwrap();
    let (approval, release) = held_at_the_commit(&fs, || committing(&service, fixture.config("rates"))).await;
    let mut stop = Box::pin(service.stop());
    let waits = poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx).is_pending())).await;
    assert!(waits, "the stop did not wait");
    open(release);

    let ((), approved) = tokio::time::timeout(WAIT, async { tokio::join!(stop, approval) }).await.unwrap();

    assert_eq!(approved.unwrap().unwrap().version, 2);
    assert_eq!(service.state().await, ServiceState::Stopped);
    assert!(vault_identity.upgrade().is_none());
    assert_eq!(
        fs::read_to_string(fixture.path("etc/config.toml")).unwrap(),
        fixture.config("rates")
    );
}

/// A service whose runtime was dropped, without waiting for the blocking pool, while its approval's commit was held: the
/// transaction's task is gone and its write is not.
struct Orphaned {
    fixture: Fixture,
    service: Arc<ServiceContext<GatedFs>>,
    vault_identity: Weak<VaultIdentity>,
    release: mpsc::Sender<()>,
}

impl Orphaned {
    fn new() -> Self {
        let first = runtime();
        let orphaned = first.block_on(async {
            let fixture = Fixture::new().await;
            let fs = GatedFs::default();
            let service = fixture.ready_on(fs.clone()).await;
            let vault_identity = service.identity_probe().await.unwrap();
            let (_approval, release) = held_at_the_commit(&fs, || committing(&service, fixture.config("rates"))).await;
            Self {
                fixture,
                service,
                vault_identity,
                release,
            }
        });
        first.shutdown_background();
        orphaned
    }
}

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

/// The write of a transaction whose task is gone keeps the service-wide lock until it ends, and it drops the vault
/// identity first. Admission stays closed throughout.
#[test]
fn a_commit_that_outlives_its_transaction_keeps_the_service_wide_lock_until_it_ends() {
    let Orphaned {
        fixture,
        service,
        vault_identity,
        release,
    } = Orphaned::new();
    let refused = |admission| matches!(admission, Admission::Refuse(UnavailableReason::RecoveryNeeded));
    runtime().block_on(async {
        let recovery_needed = ServiceState::Unavailable(FailureReason::RecoveryNeeded);
        assert_eq!(service.state().await, recovery_needed);
        assert_busy(&service).await;
        assert!(refused(service.holder().load()));
        open(release);

        let free = async {
            loop {
                match service.review_approval(Vec::new()).await.map(drop) {
                    Err(ApprovalEnd::Busy) => tokio::time::sleep(Duration::from_millis(5)).await,
                    ended => break ended,
                }
            }
        };
        let ended = tokio::time::timeout(WAIT, free).await.unwrap();
        // Only the context still keeps the identity.
        assert_eq!(vault_identity.strong_count(), 1);
        assert!(
            matches!(&ended, Err(ApprovalEnd::WrongState(state)) if *state == recovery_needed),
            "{ended:?}"
        );
        assert!(refused(service.holder().load()));
        assert_eq!(
            fs::read_to_string(fixture.path("etc/config.toml")).unwrap(),
            fixture.config("rates")
        );
    });
}

/// The write also keeps the locks on both directories, so no other service can start beside it. The next start then
/// activates what it committed.
#[test]
fn a_commit_that_outlives_its_service_keeps_the_directory_locks_until_it_ends() {
    let Orphaned {
        fixture,
        service,
        vault_identity,
        release,
    } = Orphaned::new();
    let paths = service.paths().clone();
    drop(Arc::into_inner(service).expect("something else keeps the service"));

    assert!(matches!(ServiceLocks::acquire(&paths), Err(StartError::StateLock(_))));
    assert!(vault_identity.upgrade().is_some());
    open(release);

    runtime().block_on(async {
        let restarted = fixture.ready().await;
        assert!(vault_identity.upgrade().is_none());
        assert_eq!(versions(&restarted).await, (Some(2), 2));
        assert_eq!(
            fs::read_to_string(fixture.path("etc/config.toml")).unwrap(),
            fixture.config("rates")
        );
    });
}
