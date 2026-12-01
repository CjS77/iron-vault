// SPDX-License-Identifier: MPL-2.0
//! The blocking work of an approval's step 1, and of finding the approvers that can be asked, runs off the runtime
//! thread (`design/config-approval.md`, "The service-wide lock" and "When a step fails"). While a test holds that work,
//! the service answers requests, `ping` and `status`, and its blocking task keeps the service-wide lock.
//!
//! Every test runs on the runtime `#[tokio::test]` makes by default, a single-threaded one like the service's: a
//! blocking call on its thread stops the test too, until the gate gives up after [`WAIT`]. The release then fails, so a
//! test that releases the gate checks that the gate still held the work until then.

use crate::common;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::future::{Future, poll_fn};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::task::Poll;
use std::time::Duration;

use common::WAIT;
use common::approval_harness::{
    APPROVAL_PASSPHRASE, Exchanged, Fixture, approval_passphrase, approve_request, converse, error_code, get, identity, read_frame, send,
    serve_admin, the_two_prompts, versions,
};
use common::gated_fs::GatedFs;
use common::tpm_helper::{Script, Stub, serve_stub};
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, Frame};
use iron_vault::deployment::DeploymentProfile;
use iron_vault::hardening::MemoryProtection;
use iron_vault::logging::LogSwitch;
use iron_vault::migration_authorization::SourceOwnerMethod;
use iron_vault::path_metadata::invoking_user;
use iron_vault::service_context::{ApprovalEnd, ApproverListRefusal, LockOutcome, ServiceContext, VaultChangeRefusal};
use iron_vault::service_state::ServiceState;
use iron_vault::vault_change_check::PlannedChange;
use iron_vault_kinds::CredentialMaterial;
use iron_vault_policy::Port;
use iron_vault_store::{ApproverId, OsFs, PermittedOrigins, PinnedApprover, StoreFs};
use iron_vault_tpm_protocol::{TpmKeyBlob, TpmKeyParts};
use tokio::net::UnixStream;
use tokio::task::JoinHandle;

/// The file a write of the pending config renames into place: arming it holds the write just before that rename.
const PENDING_TEMP: &str = ".config.toml.pending.tmp";

/// How long the service has to answer while its blocking work is held. It is under [`WAIT`], when the gate gives up.
pub(super) const PROMPTLY: Duration = Duration::from_secs(5);

/// Sends `request`, which asks for nothing, on a fresh admin connection.
pub(super) async fn ask(admin: &Path, request: AdminRequest) -> AdminResponse {
    let mut stream = UnixStream::connect(admin).await.unwrap();
    send(&mut stream, &Frame::Request(request)).await;
    converse(&mut stream, &[]).await.response
}

/// A request through the config's listener gets its normal answer, and `ping` and `status` answer too, all promptly.
async fn assert_responsive(fixture: &Fixture, admin: &Path) {
    let answers = async {
        (
            get(fixture, "fx").await.status,
            ask(admin, AdminRequest::Ping).await,
            ask(admin, AdminRequest::Status).await,
        )
    };
    let (proxied, ping, status) = tokio::time::timeout(PROMPTLY, answers)
        .await
        .expect("the service did not answer while its blocking work was held");
    assert_eq!(proxied, 200);
    assert!(matches!(ping, AdminResponse::Ping { .. }), "{ping:?}");
    assert!(
        matches!(&status, AdminResponse::Status(report) if report.state == ServiceState::Ready),
        "{status:?}"
    );
}

/// Opens the gate, which must still be holding the work.
pub(super) fn open(release: mpsc::Sender<()>) {
    release
        .send(())
        .expect("the gate gave up before the test opened it: the held work blocked the runtime thread");
}

/// Sends `config approve` for `config` and waits until its write of the pending config is held.
async fn held_approval(admin: &Path, fs: &GatedFs, config: &str) -> (UnixStream, mpsc::Sender<()>) {
    let (reached, release) = fs.arm(PENDING_TEMP);
    let mut stream = UnixStream::connect(admin).await.unwrap();
    send(&mut stream, &approve_request(config)).await;
    tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();
    (stream, release)
}

pub(super) fn assert_approved(approved: &Exchanged, version: u64) {
    assert_eq!(approved.prompts, the_two_prompts(version));
    assert!(
        matches!(&approved.response, AdminResponse::ConfigApprove(result) if result.version == version),
        "{approved:?}"
    );
}

fn pending(fixture: &Fixture) -> PathBuf {
    fixture.path("etc/config.toml.pending")
}

#[tokio::test]
async fn a_held_pending_write_stops_no_request_ping_or_status() {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (admin, _stop) = serve_admin(&service);
    let (mut approving, release) = held_approval(&admin, &fs, &fixture.config("rates")).await;

    assert_responsive(&fixture, &admin).await;
    open(release);

    let approved = converse(&mut approving, &["yes", APPROVAL_PASSPHRASE]).await;
    assert_approved(&approved, 2);
    assert_eq!(versions(&service).await, (Some(2), 2));
    assert_eq!(get(&fixture, "rates").await.status, 200);
    assert_eq!(get(&fixture, "fx").await.status, 404);
}

/// The task that writes the pending config owns the service-wide lock, so nothing else writes beside it once its caller
/// is gone. It keeps no vault identity when it ends, and the next approval replaces the pending config it left.
#[tokio::test]
async fn a_review_dropped_mid_write_keeps_the_service_wide_lock_until_the_write_ends() {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let approver = fixture.approver_id();
    let service = fixture.ready_on(fs.clone()).await;
    let vault_identity = service.identity_probe().await.unwrap();
    let holders = vault_identity.strong_count();
    let abandoned = fixture.config("abandoned");
    let (reached, release) = fs.arm(PENDING_TEMP);
    let reviewing = tokio::spawn({
        let (service, config) = (Arc::clone(&service), abandoned.clone());
        async move { service.review_approval(config.into_bytes()).await.map(drop) }
    });
    tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();

    reviewing.abort();
    let ended = reviewing.await;

    assert!(
        matches!(&ended, Err(aborted) if aborted.is_cancelled()),
        "the review ended before the abort, so its write blocked the runtime thread: {ended:?}"
    );
    let second = service.review_approval(fixture.config("other").into_bytes()).await;
    assert!(matches!(second, Err(ApprovalEnd::Busy)));
    assert!(matches!(service.list_approvers().await, Err(ApproverListRefusal::Busy)));
    let removal = service.plan_vault_change(PlannedChange::Remove("fx_key".parse().unwrap())).await;
    assert!(matches!(removal, Err(VaultChangeRefusal::Busy)));
    assert!(!pending(&fixture).exists());
    open(release);

    assert_eq!(once_free(&service).await, [approver]);
    assert_eq!(vault_identity.strong_count(), holders);
    assert_eq!(fs::read_to_string(pending(&fixture)).unwrap(), abandoned);
    let approved = common::approval_harness::approve(&service, &fixture.config("rates"), &["yes", APPROVAL_PASSPHRASE]).await;
    assert_approved(&approved, 2);
    assert!(!pending(&fixture).exists());
    assert_eq!(get(&fixture, "rates").await.status, 200);
}

/// The pinned approvers, read once nothing holds the service-wide lock.
async fn once_free(service: &ServiceContext<GatedFs>) -> Vec<ApproverId> {
    let listed = async {
        loop {
            match service.list_approvers().await {
                Err(ApproverListRefusal::Busy) => tokio::time::sleep(Duration::from_millis(5)).await,
                listed => break listed.unwrap(),
            }
        }
    };
    let listed = tokio::time::timeout(WAIT, listed).await.unwrap();
    listed.iter().map(|(approver, _)| approver.id()).collect()
}

/// A `lock` waits for the held write, then cancels the approval at its first prompt: nothing is installed, the pending
/// config is removed, and neither the review nor its task keeps the vault identity.
#[tokio::test]
async fn a_lock_during_the_pending_write_cancels_the_approval_at_its_prompt() {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (admin, _stop) = serve_admin(&service);
    let published = fixture.published_pair();
    let vault_identity = service.identity_probe().await.unwrap();
    let (mut approving, release) = held_approval(&admin, &fs, &fixture.config("rates")).await;
    let mut lock = Box::pin(service.lock(WAIT));
    // One poll announces the `lock` and queues it for the service-wide lock.
    let waits = poll_fn(|cx| Poll::Ready(lock.as_mut().poll(cx).is_pending())).await;
    assert!(waits, "the lock did not wait");

    assert_responsive(&fixture, &admin).await;
    open(release);

    let (locked, cancelled) = tokio::time::timeout(WAIT, async { tokio::join!(lock, response_of(&mut approving)) })
        .await
        .unwrap();
    assert_eq!(locked.unwrap().outcome, LockOutcome::Cleared);
    assert_eq!(error_code(&cancelled), ErrorCode::ApprovalUnavailable, "{cancelled:?}");
    assert_eq!(service.state().await, ServiceState::Locked);
    assert!(vault_identity.upgrade().is_none());
    assert!(!pending(&fixture).exists());
    assert_eq!(fixture.published_pair(), published);
}

/// Reads frames until the response, answering no prompt.
async fn response_of(stream: &mut UnixStream) -> AdminResponse {
    loop {
        match read_frame(stream).await {
            Frame::Response(response) => break response,
            Frame::Notice(_) | Frame::Prompt(_) => {}
            other => panic!("unexpected frame {other:?}"),
        }
    }
}

/// A `stop` takes no service-wide lock, so it can overtake the held write. The review then keeps no vault identity, and
/// its commit refuses before reserving a version.
#[tokio::test]
async fn a_stop_during_the_pending_write_leaves_a_review_that_cannot_commit() {
    let fixture = Fixture::new().await;
    let fs = GatedFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let published = fixture.published_pair();
    let approval_state = fs::read(fixture.path("state/approval.age")).unwrap();
    let vault_identity = service.identity_probe().await.unwrap();
    let (reached, release) = fs.arm(PENDING_TEMP);
    let approving = tokio::spawn({
        let (service, config) = (Arc::clone(&service), fixture.config("rates"));
        let vault_identity = vault_identity.clone();
        async move {
            let review = service.review_approval(config.into_bytes()).await.map_err(|end| end.to_string())?;
            let kept = vault_identity.strong_count();
            let approver = review.approvers()[0].clone();
            let signer = review
                .open_signer(&approver, approval_passphrase(APPROVAL_PASSPHRASE))
                .await
                .unwrap();
            let refused = review.commit(approver, signer).await.map(drop).unwrap_err();
            Ok::<_, String>((kept, refused))
        }
    });
    tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();

    tokio::time::timeout(PROMPTLY, service.stop()).await.unwrap();
    open(release);

    let (kept, refused) = tokio::time::timeout(WAIT, approving).await.unwrap().unwrap().unwrap();
    assert_eq!(kept, 0);
    assert!(
        matches!(&refused, ApprovalEnd::Unavailable(cause) if cause.contains("nothing was reserved")),
        "{refused:?}"
    );
    assert_eq!(fs::read(fixture.path("state/approval.age")).unwrap(), approval_state);
    assert_eq!(fixture.published_pair(), published);
    assert!(!pending(&fixture).exists());
}

/// Where [`PanickingFs`] panics.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PanicAt {
    /// Before the read of the file.
    Read,
    /// After a rename puts the file in place.
    Renamed,
}

/// The real filesystem, except that the armed operation on the armed file panics, once.
#[derive(Clone, Default)]
struct PanickingFs(Arc<Mutex<Option<(PanicAt, &'static str)>>>);

impl PanickingFs {
    fn arm(&self, at: PanicAt, file: &'static str) {
        *self.0.lock().unwrap() = Some((at, file));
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

/// Approves `other` with the review's task panicking at `at` on `file`, then approves `rates` on the same service.
async fn assert_retry_works_after_a_panic(at: PanicAt, file: &'static str, left_pending: bool) {
    let fixture = Fixture::new().await;
    let fs = PanickingFs::default();
    let service = fixture.ready_on(fs.clone()).await;
    let (admin, stop) = serve_admin(&service);
    let published = fixture.published_pair();
    let vault_identity = service.identity_probe().await.unwrap();
    let holders = vault_identity.strong_count();
    fs.arm(at, file);

    let mut stream = UnixStream::connect(&admin).await.unwrap();
    send(&mut stream, &approve_request(&fixture.config("other"))).await;
    let ended = converse(&mut stream, &[]).await.response;

    assert_eq!(error_code(&ended), ErrorCode::ApprovalUnavailable, "{ended:?}");
    assert!(format!("{ended:?}").contains("nothing was reserved"), "{ended:?}");
    assert_eq!(service.state().await, ServiceState::Ready);
    assert_eq!(versions(&service).await, (Some(1), 1));
    assert_eq!(vault_identity.strong_count(), holders);
    assert_eq!(fixture.published_pair(), published);
    assert_eq!(pending(&fixture).exists(), left_pending);
    assert_eq!(get(&fixture, "fx").await.status, 200);

    let mut stream = UnixStream::connect(&admin).await.unwrap();
    send(&mut stream, &approve_request(&fixture.config("rates"))).await;
    let approved = converse(&mut stream, &["yes", APPROVAL_PASSPHRASE]).await;
    assert_approved(&approved, 2);
    assert!(!pending(&fixture).exists());
    assert_eq!(get(&fixture, "rates").await.status, 200);
    drop(stop);
}

#[tokio::test]
async fn a_review_that_panics_before_its_write_reserves_nothing_and_a_retry_works() {
    assert_retry_works_after_a_panic(PanicAt::Read, "approval.age", false).await;
}

/// The pending config stays behind until the retry's write replaces it.
#[tokio::test]
async fn a_review_that_panics_after_its_write_reserves_nothing_and_a_retry_works() {
    assert_retry_works_after_a_panic(PanicAt::Renamed, "config.toml.pending", true).await;
}

/// A Ready service whose vault pins a TPM approver that can be asked, behind a stub of the signing helper.
struct TpmService {
    fixture: Fixture,
    fs: GatedFs,
    service: Arc<ServiceContext<GatedFs>>,
    /// The software approver that signed the active config, then the TPM approver.
    approvers: [ApproverId; 2],
    _helper: Stub,
}

impl TpmService {
    async fn ready() -> Self {
        let fixture = Fixture::new().await;
        let approvers = [fixture.approver_id(), fixture.enroll_tpm_approver("laptop TPM")];
        let tpm = approvers[1];
        let parts = TpmKeyParts {
            primary_name: vec![1; 34],
            public: vec![2; 90],
            private: vec![3; 100],
        };
        let blob = TpmKeyBlob::new(*tpm.as_bytes(), parts).encode().unwrap();
        fs::write(fixture.path(&blob_file(tpm)), blob).unwrap();
        let socket = fixture.path("helper.sock");
        let helper = serve_stub(&socket, Script::default());
        let fs = GatedFs::default();
        let log = LogSwitch::stdout_for_tests(invoking_user().unwrap()).unwrap();
        let service = fixture.start_as(fs.clone(), log, DeploymentProfile::Development, MemoryProtection::Locked);
        let service = Arc::new(service.with_tpm_socket(socket));
        service.enter_checking(identity()).await.unwrap();
        assert_eq!(service.state().await, ServiceState::Ready);
        Self {
            approvers,
            fixture,
            fs,
            service,
            _helper: helper,
        }
    }

    /// Runs `plan` in a task of its own, checks that the service answers while `plan`'s read of the TPM approver's key
    /// blob is held, and returns what `plan` does once it is released.
    async fn while_the_blob_read_is_held<T, P>(&self, plan: impl FnOnce(Arc<ServiceContext<GatedFs>>) -> P) -> T
    where
        T: Send + 'static,
        P: Future<Output = T> + Send + 'static,
    {
        let (admin, _stop) = serve_admin(&self.service);
        let file = blob_file(self.approvers[1]);
        let (reached, release) = self.fs.arm(file.trim_start_matches("state/"));
        let planning: JoinHandle<T> = tokio::spawn(plan(Arc::clone(&self.service)));
        tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();

        assert_responsive(&self.fixture, &admin).await;
        open(release);

        tokio::time::timeout(WAIT, planning).await.unwrap().unwrap()
    }
}

fn blob_file(id: ApproverId) -> String {
    format!("state/approver-{id}.tpm")
}

fn ids(approvers: &[PinnedApprover]) -> Vec<ApproverId> {
    approvers.iter().map(PinnedApprover::id).collect()
}

#[tokio::test]
async fn a_review_held_at_a_tpm_key_blob_stops_no_request_ping_or_status() {
    let tpm = TpmService::ready().await;
    let config = tpm.fixture.config("rates");

    let offered = tpm
        .while_the_blob_read_is_held(|service| async move {
            let review = service.review_approval(config.into_bytes()).await.unwrap();
            let offered = ids(review.approvers());
            let approver = review.approvers()[0].clone();
            let signer = review
                .open_signer(&approver, approval_passphrase(APPROVAL_PASSPHRASE))
                .await
                .unwrap();
            review.commit(approver, signer).await.unwrap();
            offered
        })
        .await;

    assert_eq!(offered, tpm.approvers);
    assert_eq!(versions(&tpm.service).await, (Some(2), 2));
    assert_eq!(get(&tpm.fixture, "rates").await.status, 200);
}

#[tokio::test]
async fn a_vault_change_held_at_a_tpm_key_blob_stops_no_request_ping_or_status() {
    let tpm = TpmService::ready().await;
    let origins = PermittedOrigins::new([("old.example".parse().unwrap(), Port::HTTPS)].into()).unwrap();
    let material = CredentialMaterial::Static { key: "old-secret".into() };
    let unused = "old_key".parse().unwrap();
    tpm.service.add_credential(unused, material, origins).await.unwrap();

    let offered = tpm
        .while_the_blob_read_is_held(|service| async move {
            let plan = service
                .plan_vault_change(PlannedChange::Remove("old_key".parse().unwrap()))
                .await
                .unwrap();
            let approver = plan.approvers()[0].clone();
            let proof = plan
                .prove_presence(approval_passphrase(APPROVAL_PASSPHRASE), &approver)
                .await
                .unwrap();
            let offered = ids(plan.approvers());
            plan.change_credential(None, proof).await.unwrap();
            offered
        })
        .await;

    assert_eq!(offered, tpm.approvers);
    assert_eq!(get(&tpm.fixture, "fx").await.status, 200);
}

#[tokio::test]
async fn an_approver_change_held_at_a_tpm_key_blob_stops_no_request_ping_or_status() {
    let tpm = TpmService::ready().await;

    let offered = tpm
        .while_the_blob_read_is_held(|service| async move {
            let plan = service.plan_approver_enrollment().await.unwrap();
            ids(plan.approvers())
        })
        .await;

    assert_eq!(offered, tpm.approvers);
}

#[tokio::test]
async fn migration_methods_held_at_a_tpm_key_blob_stop_no_request_ping_or_status() {
    let tpm = TpmService::ready().await;

    let offered = tpm
        .while_the_blob_read_is_held(|service| async move {
            let session = service.begin_migration().await.unwrap();
            let methods = service.migration_methods().await.unwrap();
            drop(session);
            methods.asked().iter().map(SourceOwnerMethod::label).collect::<Vec<_>>()
        })
        .await;

    assert_eq!(offered, ["vault_passphrase", "tpm_pin"]);
}
