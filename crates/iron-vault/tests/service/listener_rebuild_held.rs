// SPDX-License-Identifier: MPL-2.0
//! The listener rebuild with one of its TLS file reads held or crashed (glossary: *Listener rebuild*). Every service here
//! is a protected install that systemd passed two sockets: `wide`, which its approved config names with TLS files, and
//! `spare`, which it does not name.
//!
//! Each test uses the default single-threaded runtime, as the service does, so a rebuild on the runtime thread would
//! keep the test itself from running.

use crate::common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use common::WAIT;
use common::approval_harness::{
    APPROVAL_PASSPHRASE, Exchanged, Fixture, approve_request, captured_logs, converse, get, identity, send, spawn_owner_admin,
};
use common::proxy_harness::{CallerRequest, Response, TOKEN_BYTES, Via, token_hash};
use common::tls_dir::TlsDir;
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, Frame};
use iron_vault::admin_file::read_hook;
use iron_vault::listener_failure::{ListenerFailure, ListenerFailureReason};
use iron_vault::open_listener_entry::{BoundEndpoint, OpenListenerEntry};
use iron_vault::service_context::{LockOutcome, ServiceContext};
use iron_vault::service_state::{FailureReason, IllegalTransition, ServiceEvent, ServiceState};
use iron_vault::serving_snapshot::Admission;
use iron_vault::socket_activation::{AdoptedSocket, PassedSockets};
use iron_vault_policy::{ChargeError, ConfigPath};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// How long the service has to answer while the read is held. It is under [`WAIT`], when the hook gives up.
const PROMPTLY: Duration = Duration::from_secs(5);

/// A protected service in Ready with `wide` open, and what its tests need to change it.
struct Protected {
    fixture: Fixture,
    service: Arc<ServiceContext>,
    tls: TlsDir,
    wide: SocketAddr,
    spare: SocketAddr,
}

impl Protected {
    async fn new(name: &str) -> Self {
        let fixture = Fixture::new().await;
        let sockets = ["wide", "spare"].map(|name| (name, std::net::TcpListener::bind("127.0.0.1:0").unwrap()));
        let [wide, spare] = sockets.each_ref().map(|(_, socket)| socket.local_addr().unwrap());
        let passed: BTreeMap<_, _> = sockets
            .into_iter()
            .map(|(name, socket)| (name.parse().unwrap(), AdoptedSocket::Tcp(socket)))
            .collect();
        let service = fixture.ready_protected(PassedSockets::from(passed)).await;
        let this = Self {
            fixture,
            service,
            tls: TlsDir::new(name, true, 0o600),
            wide,
            spare,
        };
        this.assert_approved("").await;
        this
    }

    /// The fixture's config with `wide` and its TLS files, then `extra`.
    fn config(&self, extra: &str) -> String {
        let (certificate, key) = (self.tls.path("server.crt"), self.tls.path("server.key"));
        let wide = listener(
            "wide",
            self.wide,
            &format!("tls_certificate = \"{}\"\ntls_key = \"{}\"", certificate.display(), key.display()),
        );
        format!("{}{wide}{extra}", self.fixture.config("fx"))
    }

    /// Approves [`config`](Self::config) over the admin protocol.
    async fn approve(&self, extra: &str) -> Exchanged {
        let (path, stop, task) = spawn_owner_admin(&self.service);
        let mut stream = UnixStream::connect(path).await.unwrap();
        send(&mut stream, &approve_request(&self.config(extra))).await;
        let approved = converse(&mut stream, &["yes", APPROVAL_PASSPHRASE]).await;
        let _ = stop.send(());
        task.await.unwrap();
        approved
    }

    async fn assert_approved(&self, extra: &str) {
        let approved = self.approve(extra).await;
        assert!(matches!(approved.response, AdminResponse::ConfigApprove(_)), "{approved:?}");
        assert_eq!(self.service.status().await.listener_failures, []);
    }

    /// Makes the next read of `wide`'s key wait until it is released, or [`WAIT`] passes. Returns the signal that the read
    /// was reached, and the release.
    fn hold_key_read(&self) -> (oneshot::Receiver<()>, mpsc::Sender<()>) {
        let (reached, on_reached) = oneshot::channel();
        let (release, on_release) = mpsc::channel();
        read_hook::before_next_read(self.tls.path("server.key"), move || {
            let _ = reached.send(());
            let _ = on_release.recv_timeout(WAIT);
        });
        (on_reached, release)
    }

    /// Starts a reload and waits until its rebuild reads `wide`'s key.
    async fn held_reload(&self) -> (JoinHandle<Result<ServiceState, IllegalTransition>>, mpsc::Sender<()>) {
        let (reached, release) = self.hold_key_read();
        let reloading = tokio::spawn({
            let service = Arc::clone(&self.service);
            async move { service.recheck(ServiceEvent::Reload).await }
        });
        tokio::time::timeout(WAIT, reached).await.unwrap().unwrap();
        (reloading, release)
    }
}

/// A TCP listener on `address` with the lines `extra`, and its caller.
fn listener(name: &str, address: SocketAddr, extra: &str) -> String {
    format!(
        "\n[listeners.{name}]\naddress = \"{address}\"\n{extra}\n\n\
         [callers.{name}-caller]\nlistener = \"{name}\"\ntoken_hash = \"{hash}\"\nroutes = [\"fx\"]\n",
        hash = token_hash(TOKEN_BYTES),
    )
}

/// Lets the held read go on; it must still be held.
fn release_read(release: mpsc::Sender<()>) {
    release
        .send(())
        .expect("the hook gave up before the test released it: the read blocked the runtime thread");
}

/// Sends a signed `GET` on `stream`, which stays open, and reads the response up to `end`.
async fn get_on(stream: &mut UnixStream, end: &str) -> Response {
    let request = CallerRequest::get("/fx/latest").signed(Via::Unix).to_bytes();
    let request = String::from_utf8(request).unwrap().replace("Connection: close\r\n", "");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = String::new();
    while !raw.ends_with(end) {
        let mut buf = [0; 1024];
        let read = stream.read(&mut buf).await.unwrap();
        assert!(read > 0, "the connection closed early: {raw}");
        raw.push_str(std::str::from_utf8(&buf[..read]).unwrap());
    }
    Response::parse(&raw)
}

async fn assert_served_on(stream: &mut UnixStream) {
    let served = tokio::time::timeout(WAIT, get_on(stream, "0\r\n\r\n")).await.unwrap();
    assert_eq!(served.status, 200);
}

/// While the read is held, `ping` answers, and so does a connection opened before the rebuild, with `503` `checking`.
async fn assert_responsive(service: &Arc<ServiceContext>, open: &mut UnixStream) {
    let (path, stop, task) = spawn_owner_admin(service);
    let answers = async {
        let mut admin = UnixStream::connect(path).await.unwrap();
        send(&mut admin, &Frame::Request(AdminRequest::Ping)).await;
        (converse(&mut admin, &[]).await.response, get_on(open, "checking").await)
    };
    let (ping, refused) = tokio::time::timeout(PROMPTLY, answers)
        .await
        .expect("the service did not answer while the read was held");
    let _ = stop.send(());
    task.await.unwrap();
    assert!(matches!(ping, AdminResponse::Ping { .. }), "{ping:?}");
    assert_eq!((refused.status, refused.body.as_str()), (503, "checking"));
}

#[tokio::test]
async fn a_held_tls_read_stops_neither_ping_nor_an_open_connection() {
    let protected = Protected::new("held-reload").await;
    let mut open = UnixStream::connect(protected.fixture.socket()).await.unwrap();
    assert_served_on(&mut open).await;
    let (reloading, release) = protected.held_reload().await;
    // Nothing accepts during the rebuild, so this waits in the listener's backlog.
    let mut waiting = UnixStream::connect(protected.fixture.socket()).await.unwrap();

    assert_responsive(&protected.service, &mut open).await;
    release_read(release);

    assert_eq!(
        tokio::time::timeout(WAIT, reloading).await.unwrap().unwrap(),
        Ok(ServiceState::Ready)
    );
    assert_served_on(&mut open).await;
    assert_served_on(&mut waiting).await;
    assert_eq!(protected.service.status().await.listener_failures, []);
}

/// "Every bucket starts empty each time the service becomes Ready" (configuration reference), so the time a held rebuild
/// takes earns no tokens. `fx` refills a token every 10 µs, and the config check has built its limiter by the time the
/// rebuild reads the key.
///
/// The charges name their instants, so the result depends on the order of events and not on how long they take. A bucket
/// that starts after the release is at least a nanosecond short of a token at the first instant, however soon it starts;
/// one that started before the release holds a token by then.
#[tokio::test]
async fn the_time_a_held_rebuild_takes_fills_no_bucket() {
    const TOKEN_PERIOD: Duration = Duration::from_micros(10);
    let protected = Protected::new("held-buckets").await;
    let (reloading, release) = protected.held_reload().await;

    let released = Instant::now();
    release_read(release);
    let settled = tokio::time::timeout(WAIT, reloading).await.unwrap().unwrap();

    assert_eq!(settled, Ok(ServiceState::Ready));
    let Admission::Serve(snapshot) = protected.service.holder().load() else {
        panic!("a Ready service serves no snapshot");
    };
    let (caller, route) = ("agent".parse().unwrap(), "fx".parse().unwrap());
    let first = snapshot
        .limiter()
        .charge(&caller, &route, released + TOKEN_PERIOD - Duration::from_nanos(1));
    let Err(ChargeError::Limited(limited)) = first else {
        panic!("the bucket filled before the service was Ready: {first:?}");
    };
    assert_eq!(limited.retry_after().as_secs(), 1);
    assert_eq!(snapshot.limiter().charge(&caller, &route, Instant::now() + TOKEN_PERIOD), Ok(()));
}

/// The task that settles the reload owns the listeners and the passed sockets, so they outlive its caller: `spare`,
/// which no listener has adopted, can still be adopted afterwards.
#[tokio::test]
async fn a_reload_dropped_during_the_rebuild_still_reaches_ready_and_keeps_the_passed_sockets() {
    let protected = Protected::new("held-dropped").await;
    let (reloading, release) = protected.held_reload().await;

    reloading.abort();
    assert!(reloading.await.unwrap_err().is_cancelled());
    release_read(release);

    let state = tokio::time::timeout(WAIT, protected.service.state()).await.unwrap();
    assert_eq!(state, ServiceState::Ready);
    protected.assert_approved(&listener("spare", protected.spare, "")).await;
    TcpStream::connect(protected.spare).await.unwrap();
}

/// A `lock` waits for the rebuild to end, then locks the service that reached Ready.
#[tokio::test]
async fn a_lock_during_the_rebuild_waits_for_it() {
    let protected = Protected::new("held-lock").await;
    let (reloading, release) = protected.held_reload().await;
    let locking = tokio::spawn({
        let service = Arc::clone(&protected.service);
        async move { service.lock(WAIT).await }
    });
    tokio::task::yield_now().await;
    assert!(!locking.is_finished());

    release_read(release);

    assert_eq!(
        tokio::time::timeout(WAIT, reloading).await.unwrap().unwrap(),
        Ok(ServiceState::Ready)
    );
    let locked = tokio::time::timeout(WAIT, locking).await.unwrap().unwrap().unwrap();
    assert_eq!(locked.outcome, LockOutcome::Cleared);
    assert_eq!(protected.service.state().await, ServiceState::Locked);
    assert_eq!(get(&protected.fixture, "fx").await.body, "locked");
}

/// A `status` during the rebuild waits for it, so it never reports a half-rebuilt set. It then lists `wide`, which systemd
/// passed, at its socket's own address.
#[tokio::test]
async fn a_status_during_the_rebuild_waits_for_it_and_lists_the_adopted_socket_s_address() {
    let protected = Protected::new("held-status").await;
    let (reloading, release) = protected.held_reload().await;
    let mut asking = tokio::spawn({
        let service = Arc::clone(&protected.service);
        async move { service.status().await }
    });
    let early = tokio::time::timeout(Duration::from_millis(200), &mut asking).await;
    assert!(early.is_err(), "status answered during the rebuild: {early:?}");

    release_read(release);

    let report = tokio::time::timeout(WAIT, asking).await.unwrap().unwrap();
    let local = ConfigPath::try_from(protected.fixture.socket().to_str().unwrap()).unwrap();
    let wide = BoundEndpoint::Tcp {
        address: Some(protected.wide),
        tls: true,
    };
    let open = [("local", BoundEndpoint::UnixSocket(Some(local))), ("wide", wide)].map(|(name, endpoint)| OpenListenerEntry {
        name: name.parse().unwrap(),
        endpoint,
    });
    assert_eq!((report.open_listeners, report.listener_failures), (open.to_vec(), Vec::new()));
    reloading.await.unwrap().unwrap();
}

fn not_open(name: &str, reason: ListenerFailureReason) -> ListenerFailure {
    ListenerFailure {
        name: name.parse().unwrap(),
        reason,
    }
}

/// A rebuild that crashes takes every socket with it. The service fails closed, `status` lists every listener, and the
/// log names each socket systemd passed. A lock and an unlock bring back only what the service can bind itself.
#[tokio::test]
async fn a_crashed_rebuild_fails_closed_and_reports_the_lost_sockets() {
    let logs = captured_logs();
    let protected = Protected::new("crashed").await;
    let service = &protected.service;
    let mut open = UnixStream::connect(protected.fixture.socket()).await.unwrap();
    assert_served_on(&mut open).await;
    let reload_failures = logs.events("config.reload-failed").len();
    read_hook::before_next_read(protected.tls.path("server.key"), || panic!("the hooked read"));

    let settled = service.recheck(ServiceEvent::Reload).await;

    assert_eq!(settled, Ok(ServiceState::Unavailable(FailureReason::RecoveryNeeded)));
    let refused = ["local", "wide"].map(|name| not_open(name, ListenerFailureReason::BindRefused));
    let report = service.status().await;
    assert_eq!((report.listener_failures, report.open_listeners), (refused.to_vec(), Vec::new()));
    assert_eq!(service.listener_names().await, []);
    assert!(UnixStream::connect(protected.fixture.socket()).await.is_err());
    assert!(TcpStream::connect(protected.wide).await.is_err());
    assert!(TcpStream::connect(protected.spare).await.is_err());
    assert_eq!(open.read(&mut [0; 1]).await.unwrap(), 0, "the connection is still open");
    assert_eq!(logs.events("config.reload-failed").len(), reload_failures + 1);
    let interrupted = "an approval's commit, the config check, or the entry to Ready with its listener rebuild ended \
                       without a result; the vault may be sound";
    let (check_failed, reload_failed) = (logs.events("config.check-failed"), logs.events("config.reload-failed"));
    assert!(
        check_failed
            .iter()
            .any(|event| event["failure"] == "check_interrupted" && event["detail"] == interrupted)
    );
    assert!(reload_failed.iter().any(|event| event["detail"] == interrupted));
    let text = logs.text();
    assert!(text.contains("the listener rebuild panicked before it gave a result"));
    assert!(text.contains("the sockets systemd passed for spare, wide; restart the service to open them again"));

    service.lock(WAIT).await.unwrap();
    assert_eq!(service.enter_checking(identity()).await, Ok(ServiceState::Ready));

    let missing = not_open("wide", ListenerFailureReason::SocketActivationMissing);
    assert_eq!(service.status().await.listener_failures, [missing]);
    assert_eq!(get(&protected.fixture, "fx").await.status, 200);
}
