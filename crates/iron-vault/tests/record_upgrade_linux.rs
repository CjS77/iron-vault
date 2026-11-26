// SPDX-License-Identifier: MPL-2.0
//! The record upgrade at unlock (`design/glossary.md`, "Record upgrade"; `design/storage-formats.md`, "Versions"): a
//! record 0.6.0-alpha wrote, as record payload version 1, is rewritten as version 2 the first time the service opens the
//! vault, with no owner present, and a failed upgrade blocks neither unlock nor serving.
//!
//! Each test uses the `config approve` harness: a vault holding `fx_key`, used by the route `fx`. Before the service
//! starts, `fx_key` is rewritten as a version 1 file under its record ID. Every test logs into one captured buffer, so
//! each reads only the records naming its own record ID, which is random.

#![cfg(target_os = "linux")]
// Test helpers outside `#[test]` functions: a failed setup step should stop the test where it happened.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;

use common::approval_harness::{Fixture, assert_audit_record, captured_logs, get, identity, state_dir_lock};
use iron_vault::service_state::ServiceState;
use iron_vault_store::{OsFs, RecordId, StoreFs, Vault};
use serde_json::Value;

/// Rewrites `fx_key` as a payload version 1 file and returns its record ID. Call it before the service starts, which
/// holds the state-directory lock.
fn write_fx_key_as_version_1(fixture: &Fixture) -> RecordId {
    let lock = state_dir_lock(&fixture.path("state"));
    let (mut vault, _) = Vault::open(&lock, &OsFs, identity()).unwrap();
    let name = "fx_key".parse().unwrap();
    vault.write_payload_v1_for_tests(&lock, &OsFs, &name).unwrap();
    let (_, opened) = Vault::open(&lock, &OsFs, identity()).unwrap();
    let id = vault.record(&name).unwrap().id();
    assert_eq!(opened.records_to_upgrade(), &[id].into());
    id
}

/// The audit records of `event` that name record `id`. Each test installs the capture with [`captured_logs`] before it
/// starts the service.
fn events_for(event: &str, id: RecordId) -> Vec<Value> {
    captured_logs()
        .events(event)
        .into_iter()
        .filter(|record| record["record_id"] == id.to_string())
        .collect()
}

/// The upstream received `fx_key`'s secret on every request the route forwarded.
fn assert_key_injected(fixture: &Fixture) {
    let requests = fixture.upstream().requests();
    assert!(!requests.is_empty());
    assert!(
        requests
            .iter()
            .all(|request| request.head.to_ascii_lowercase().contains("x-api-key: fx-secret")),
        "{requests:?}"
    );
}

#[tokio::test]
async fn a_version_1_record_is_upgraded_once_when_the_vault_opens_and_keeps_serving() {
    captured_logs();
    let fixture = Fixture::new().await;
    let id = write_fx_key_as_version_1(&fixture);
    let version_1_file = fixture.record_file(&id).unwrap();

    let service = fixture.ready().await;

    assert_eq!(get(&fixture, "fx").await.status, 200);
    assert_key_injected(&fixture);
    let upgraded = events_for("vault.record-upgraded", id);
    assert_eq!(upgraded.len(), 1, "{upgraded:?}");
    assert_audit_record(&upgraded[0], "INFO", &["credential", "record_id", "from_version", "to_version"]);
    assert_eq!(upgraded[0]["credential"], "fx_key");
    assert_eq!(
        (&upgraded[0]["from_version"], &upgraded[0]["to_version"]),
        (&Value::from(1), &Value::from(2))
    );
    assert!(!version_1_file.exists());
    assert!(fixture.record_file(&id).is_some_and(|file| file != version_1_file));

    service.lock(Duration::ZERO).await.unwrap();
    assert_eq!(service.enter_checking(identity()).await, Ok(ServiceState::Ready));
    assert_eq!(get(&fixture, "fx").await.status, 200);
    assert_eq!(events_for("vault.record-upgraded", id).len(), 1, "a second unlock upgrades nothing");
    assert!(events_for("vault.record-upgrade-failed", id).is_empty());
}

#[tokio::test]
async fn a_failed_upgrade_is_logged_and_the_record_still_serves_until_the_next_open_retries() {
    captured_logs();
    let fixture = Fixture::new().await;
    let id = write_fx_key_as_version_1(&fixture);
    let version_1_file = fixture.record_file(&id).unwrap();

    let service = fixture.ready_on(NoNewRecordFiles).await;

    assert_eq!(get(&fixture, "fx").await.status, 200);
    assert_key_injected(&fixture);
    let failed = events_for("vault.record-upgrade-failed", id);
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_audit_record(&failed[0], "WARN", &["credential", "record_id", "error_kind"]);
    assert_eq!(
        (failed[0]["credential"].as_str(), failed[0]["error_kind"].as_str()),
        (Some("fx_key"), Some("storage_full"))
    );
    assert!(events_for("vault.record-upgraded", id).is_empty());
    assert_eq!(fixture.record_file(&id), Some(version_1_file));

    assert_eq!(service.reload().await, Ok(ServiceState::Ready));
    assert_eq!(events_for("vault.record-upgrade-failed", id).len(), 2, "the next open tries again");
}

/// The real filesystem, except that renaming a file into a record file's name fails as if the disk were full, so no
/// vault write can put a new record file in place.
#[derive(Clone, Copy)]
struct NoNewRecordFiles;

impl StoreFs for NoNewRecordFiles {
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
        match to
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("record-"))
        {
            true => Err(io::Error::from(io::ErrorKind::StorageFull)),
            false => OsFs.rename(from, to),
        }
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
        OsFs.read_bounded(path, max_len)
    }
}
