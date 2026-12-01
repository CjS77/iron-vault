// SPDX-License-Identifier: MPL-2.0
//! Helpers the integration test binaries share: harnesses that run the real service or its request path, clients that
//! drive them, test upstreams and other stand-ins for what the service talks to, filesystems that fail or block on
//! demand, and the smaller fixtures, readers and assertions the tests need. Each submodule's doc says what it provides.

// Each test binary that includes this module compiles its own copy and uses only part of it.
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

/// How long a test waits for something it expects, such as a response or a record in a test upstream, before failing.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(10);
