// SPDX-License-Identifier: MPL-2.0
//! An open request listener and where it is bound, as [`status`][status] reports it.
//!
//! The bound endpoint comes from the open socket and the TLS setup in use, never from the config, so it cannot name
//! a place the service does not listen on. When the socket's address cannot be read, the entry has none.
//!
//! [status]: ../../../design/admin-protocol.md#status

use std::net::SocketAddr;

use iron_vault_policy::{ConfigPath, ListenerName};

/// A listener that is open and where it is bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenListenerEntry {
    /// The listener.
    pub name: ListenerName,
    /// Where its socket is bound.
    pub endpoint: BoundEndpoint,
}

/// Where an open listener's socket is bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundEndpoint {
    /// A TCP socket.
    Tcp {
        /// The address the socket reports, or `None` if it could not be read.
        address: Option<SocketAddr>,
        /// Whether the listener serves TLS on it.
        tls: bool,
    },
    /// A Unix socket: the path it reports, or `None` if that could not be read as a config path.
    UnixSocket(Option<ConfigPath>),
}
