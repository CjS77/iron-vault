// SPDX-License-Identifier: MPL-2.0
//! Runs the task that accepts on the request listeners, and the
//! [listener rebuild](../../../../design/glossary.md#terms) that replaces it without cutting off the requests already
//! being served.
//!
//! ```text
//!   Serving::start ──▶ accept loop ──▶ Connections ──▶ ProxyHandler ──▶ SnapshotHolder::load
//!   Serving::rebuild:  halt the loop (connections keep running) ──▶ RequestListeners::rebuild, on the blocking pool
//!                      ──▶ close the connections of changed and closed listeners, or all of them on new limits
//!                      ──▶ accept again
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use iron_vault_policy::{Limits, ListenerConfig, ListenerName};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::log_task_crash;
use crate::library_error::LibraryError;
use crate::logging::LogFailure;
use crate::open_listener_entry::OpenListenerEntry;
use crate::proxy_handler::ProxyHandler;
use crate::request_listeners::{OpenError, Rebuilt, RequestListeners};
use crate::request_server::{Connections, RequestServer};
use crate::serving_snapshot::SnapshotHolder;
use crate::socket_activation::PassedSockets;
use crate::trusted_path_report::ServicePaths;

/// The request server with the proxy handler, accepting on one listener set until it is stopped or rebuilt.
///
/// Every request it serves takes its admission from the holder, so the same server answers `503` while the holder
/// refuses and serves while the holder has a snapshot. The connections are kept apart from the accept loop, so a rebuild
/// can stop accepting without closing them.
#[derive(Debug)]
pub(super) struct Serving {
    /// The listeners the task accepts on, read from them before it starts.
    open: Vec<OpenListenerEntry>,
    server: Arc<RequestServer<ProxyHandler>>,
    /// The holder that a server built for new limits admits requests by.
    holder: Arc<SnapshotHolder>,
    /// The flag that a server built for new limits refuses requests by once a log write has failed.
    log_failure: LogFailure,
    stop: oneshot::Sender<()>,
    task: JoinHandle<(RequestListeners, Connections)>,
}

impl Serving {
    /// Serves `listeners` under `limits`, admitting each request by `holder`.
    pub(super) fn start(listeners: RequestListeners, limits: Limits, holder: Arc<SnapshotHolder>, log_failure: LogFailure) -> Self {
        let server = Self::server(limits, &holder, &log_failure);
        Self::accept(listeners, Connections::default(), server, holder, log_failure)
    }

    fn server(limits: Limits, holder: &Arc<SnapshotHolder>, log_failure: &LogFailure) -> Arc<RequestServer<ProxyHandler>> {
        let server = RequestServer::new(limits, ProxyHandler::new(Arc::clone(holder)));
        Arc::new(server.with_log_failure(log_failure.clone()))
    }

    /// Accepts on `listeners` with `server`, adding to `connections`.
    fn accept(
        listeners: RequestListeners,
        mut connections: Connections,
        server: Arc<RequestServer<ProxyHandler>>,
        holder: Arc<SnapshotHolder>,
        log_failure: LogFailure,
    ) -> Self {
        let open = listeners.entries().collect();
        let (stop, stopped) = oneshot::channel();
        let accepting = Arc::clone(&server);
        let task = tokio::spawn(async move {
            // A dropped sender stops accepting as a sent signal does.
            accepting
                .accept_until(&listeners, &mut connections, async {
                    let _ = stopped.await;
                })
                .await;
            (listeners, connections)
        });
        Self {
            open,
            server,
            holder,
            log_failure,
            stop,
            task,
        }
    }

    /// Returns the listeners being served and where each is bound, in name order. A task that has ended has dropped
    /// its listeners, so it then returns none.
    pub(super) fn open(&self) -> Vec<OpenListenerEntry> {
        if self.task.is_finished() { Vec::new() } else { self.open.clone() }
    }

    /// Runs the listener rebuild against the verified `listeners` and `limits`, adopting from `passed` where it can.
    ///
    /// Accepting pauses while the set is rebuilt; a connection that arrives meanwhile waits in its socket's backlog. The
    /// connections already open keep running, so a request on one is answered by the holder's refusal.
    ///
    /// The connections of every listener the rebuild closes, or keeps only as a socket for a changed configuration, are
    /// closed before this returns, so the next snapshot is never served through them. A TLS session or plaintext
    /// connection opened under the old settings goes with them. The rest stay open, so a request admitted on the old
    /// snapshot finishes on it. New limits close every connection, since the old ones were admitted under the old limits
    /// and hold the old server's connection permits.
    ///
    /// Returns `None` when the task that rebuilds the set ended without a result. Every listener, every connection and
    /// every socket in `passed` is then closed, which is logged.
    pub(super) async fn rebuild(
        self,
        listeners: &BTreeMap<ListenerName, ListenerConfig>,
        limits: Limits,
        paths: &ServicePaths,
        passed: &mut PassedSockets,
    ) -> Option<(Self, Vec<OpenError>)> {
        let (server, holder, log_failure) = (Arc::clone(&self.server), Arc::clone(&self.holder), self.log_failure.clone());
        let (current, mut connections) = self.halt().await;
        let Some(Rebuilt {
            listeners: rebuilt,
            unchanged,
            failures,
        }) = rebuild_set(current, listeners.clone(), paths.clone(), passed).await
        else {
            connections.close_all().await;
            return None;
        };
        let server = if *server.limits() == limits {
            connections.close_except(&unchanged).await;
            server
        } else {
            connections.close_all().await;
            Self::server(limits, &holder, &log_failure)
        };
        Some((Self::accept(rebuilt, connections, server, holder, log_failure), failures))
    }

    /// Stops accepting, closes every connection being served and waits for each to end, then closes the listeners,
    /// removing the socket files the service bound.
    pub(super) async fn stop(self) {
        let (listeners, mut connections) = self.halt().await;
        connections.close_all().await;
        drop(listeners);
    }

    /// Stops accepting and returns the listeners, with their sockets still open, and the connections, still running. A
    /// task that panicked has dropped both, which closed them, so a rebuild then opens every listener afresh.
    async fn halt(self) -> (RequestListeners, Connections) {
        // A failed send means the task has already ended, which `await` below reports.
        let _ = self.stop.send(());
        self.task.await.unwrap_or_else(|error| {
            tracing::error!(error_kind = %error.kind_label(), "the request listener task failed");
            (RequestListeners::empty(), Connections::default())
        })
    }
}

/// Runs [`RequestListeners::rebuild`] on the blocking pool, since it reads TLS files and binds sockets. The task owns
/// `current` and the sockets in `passed`, and hands those it did not adopt back through `passed`.
///
/// Returns `None` when the task ends without a result, which closes every socket it owned. systemd passes its sockets
/// only at startup, so each one closed is logged by its listener's name.
async fn rebuild_set(
    current: RequestListeners,
    listeners: BTreeMap<ListenerName, ListenerConfig>,
    paths: ServicePaths,
    passed: &mut PassedSockets,
) -> Option<Rebuilt> {
    let from_systemd: BTreeSet<_> = current.adopted().chain(passed.names()).map(ToString::to_string).collect();
    let mut owned = std::mem::take(passed);
    let runtime = Handle::current();
    let rebuilding = tokio::task::spawn_blocking(move || {
        // Each socket opened registers with this runtime.
        let _runtime = runtime.enter();
        let rebuilt = current.rebuild(&listeners, &paths, &mut owned);
        (rebuilt, owned)
    });
    match rebuilding.await {
        Ok((rebuilt, kept)) => {
            *passed = kept;
            Some(rebuilt)
        }
        Err(crashed) => {
            log_task_crash("the listener rebuild", &crashed);
            log_closed(&from_systemd);
            None
        }
    }
}

/// Logs that a crashed rebuild closed every request listener, and which sockets `from_systemd` went with them.
fn log_closed(from_systemd: &BTreeSet<String>) {
    if from_systemd.is_empty() {
        tracing::error!("every request listener is closed; lock and unlock to open them again");
    } else {
        let names = from_systemd.iter().map(String::as_str).collect::<Vec<_>>().join(", ");
        tracing::error!(
            "every request listener is closed, with the sockets systemd passed for {names}; restart the service to open them again"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open_listener_entry::BoundEndpoint;
    use crate::service_state::UnavailableReason;

    #[tokio::test]
    async fn a_serving_task_that_has_ended_has_no_open_listeners() {
        let holder = Arc::new(SnapshotHolder::refusing(UnavailableReason::Locked));
        let mut serving = Serving::start(RequestListeners::empty(), Limits::default(), holder, LogFailure::default());
        serving.open = vec![OpenListenerEntry {
            name: "local".parse().unwrap(),
            endpoint: BoundEndpoint::UnixSocket(None),
        }];
        assert_eq!(serving.open().len(), 1);

        serving.task.abort();
        assert!((&mut serving.task).await.unwrap_err().is_cancelled());

        assert_eq!(serving.open(), []);
    }
}
