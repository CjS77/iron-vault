// SPDX-License-Identifier: MPL-2.0
//! Approvers and recipients: who may approve a config and who can open the vault.

// Test helpers outside `#[test]` functions: a failed setup step should stop the test where it happened.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../common/mod.rs"]
mod common;

mod approver_add;
mod approver_add_tpm;
mod approver_change_ended;
mod approver_list;
mod approver_order;
mod approver_remove;
mod approvers;
mod forget_machine;
mod recipient_add;
mod recipient_change_abort;
mod recipient_list;
mod recipient_remove;
mod recipients;
mod recovery_check;
mod recovery_reminder;
mod recovery_status;
mod recovery_unlock;
mod recovery_unlock_command;
mod rewrap_stanzas;
