// SPDX-License-Identifier: MPL-2.0
//! Credential commands, caller tokens and config approval.

// Test helpers outside `#[test]` functions: a failed setup step should stop the test where it happened.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../common/mod.rs"]
mod common;

mod add;
mod approval_release;
mod approval_review_held;
mod approval_write_faults;
mod approval_write_held;
mod caller_token;
mod config_approve;
mod credential_commands;
mod damaged_neighbours;
mod login;
mod login_again;
mod oauth_route;
mod peer_accounts;
mod replace;
mod replace_account;
mod revocation;
mod revocation_rotated;
mod rm;
