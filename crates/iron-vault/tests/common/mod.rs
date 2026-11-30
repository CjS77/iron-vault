// SPDX-License-Identifier: MPL-2.0
//! Shared helpers for the upstream client's integration tests: a recording TLS test upstream, in HTTP/1.1 and HTTP/2
//! modes, and checked requests built through the public policy API.

// Each test binary compiles its own copy of this module and uses a different part of it.
#![allow(dead_code)]
// Workspace lints deny these outside tests, and clippy treats only `#[test]` functions as tests; these helpers run only
// under the test harness, where a panic is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use iron_vault::hardening::{LockUnavailable, MemoryProtection};

pub mod admin_response;
pub mod approval_harness;
pub mod body_stream;
pub mod checked;
pub mod cli_import;
pub mod gated_fs;
pub mod h2_refusal;
pub mod handoff_dir;
pub mod hpack_fields;
pub mod migration_source;
pub mod mock_upstream;
pub mod mock_upstream_h2;
pub mod proxy_harness;
pub mod recipient_harness;
pub mod request_log;
pub mod scrub_stream;
pub mod shared_fs;
pub mod tls_dir;
pub mod tpm_helper;

/// The memory protection status of a service that a finite `RLIMIT_MEMLOCK` kept from locking its memory.
pub fn unprotected_memory() -> MemoryProtection {
    MemoryProtection::Unavailable(LockUnavailable::LimitTooLow { limit_bytes: 65_536 })
}

/// How long a test waits for one response, or for a test upstream to record something, before failing.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(10);
