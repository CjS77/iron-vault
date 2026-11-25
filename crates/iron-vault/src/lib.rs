// SPDX-License-Identifier: MPL-2.0
//! Iron Vault service library: the parts of the `iron-vault` binary that are tested on their own or shared between its
//! modules. The binary is both the service (`iron-vault serve`) and the owner's CLI, which talks to the service over
//! the admin socket ([spec §5](../../../design/iron-vault-specification.md#5-service-and-cli-separation-of-concerns)).

pub mod admin;
pub mod admin_file;
pub mod attempt_limit;
pub mod audit;
pub mod bundle_file;
pub mod caller_token;
pub mod clock;
pub mod config_check;
pub mod connection_tags;
pub mod content_coding;
pub mod deployment;
pub mod hardening;
pub mod library_error;
// It maps the Linux-only `request_listeners::OpenError`.
#[cfg(target_os = "linux")]
pub mod listener_failure;
// The TLS acceptor runs on tokio and tokio-rustls, which this crate depends on only on Linux.
#[cfg(target_os = "linux")]
pub mod listener_tls;
pub mod logging;
pub mod migration_authorization;
pub mod path_metadata;
pub mod peer;
pub mod pipeline;
// The proxy handler answers through hyper on tokio, which this crate depends on only on Linux.
#[cfg(target_os = "linux")]
pub mod proxy_handler;
pub mod recovery_reminder;
// The request listeners accept on tokio, which this crate depends on only on Linux.
#[cfg(target_os = "linux")]
pub mod request_listeners;
// The request server runs hyper on tokio, which this crate depends on only on Linux.
#[cfg(target_os = "linux")]
pub mod request_server;
// The request socket accepts on tokio, which this crate depends on only on Linux.
#[cfg(target_os = "linux")]
pub mod request_socket;
pub mod scrub;
pub mod service_catalog;
// The service context serves its request listeners on tokio, which this crate depends on only on Linux.
#[cfg(target_os = "linux")]
pub mod service_context;
pub mod service_state;
pub mod serving_snapshot;
// Adopting activated sockets uses listenfd and rustix, which this crate depends on only on Linux.
#[cfg(target_os = "linux")]
pub mod socket_activation;
// Binding socket files uses rustix, which this crate depends on only on Linux.
#[cfg(target_os = "linux")]
pub mod socket_file;
pub mod standing;
mod tls;
pub mod token_slots;
pub mod trusted_path;
pub mod trusted_path_report;
pub mod unlock_handoff;
pub mod upstream;
pub mod vault_change_check;
// The service context builds the summary from its plan of a change, and the service context is Linux-only.
#[cfg(target_os = "linux")]
pub mod vault_change_summary;

#[cfg(test)]
mod secret_types_tests;
