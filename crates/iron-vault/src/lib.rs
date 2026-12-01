// SPDX-License-Identifier: MPL-2.0
//! Iron Vault service library: the parts of the `iron-vault` binary that are tested on their own or shared between its
//! modules. The binary is both the service (`iron-vault serve`) and the owner's CLI, which talks to the service over
//! the admin socket ([spec §5](../../../design/iron-vault-specification.md#5-service-and-cli-separation-of-concerns)).

pub mod admin;
pub mod admin_file;
mod async_unix_listener;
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
pub mod listener_failure;
pub mod listener_tls;
pub mod logging;
pub mod migration_authorization;
pub mod open_listener_entry;
pub mod path_metadata;
pub mod peer;
pub mod pipeline;
pub mod proxy_handler;
pub mod recovery_reminder;
pub mod request_listeners;
pub mod request_server;
pub mod request_socket;
pub mod scrub;
pub mod service_catalog;
pub mod service_context;
pub mod service_state;
pub mod serving_snapshot;
pub mod socket_activation;
pub mod socket_file;
pub mod standing;
mod tls;
pub mod token_slots;
pub mod trusted_path;
pub mod trusted_path_report;
pub mod unlock_handoff;
pub mod upstream;
pub mod vault_change_check;
pub mod vault_change_summary;

#[cfg(test)]
mod secret_types_tests;
