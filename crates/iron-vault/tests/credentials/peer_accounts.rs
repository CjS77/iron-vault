// SPDX-License-Identifier: MPL-2.0
//! Peer accounts resolve against `/etc/passwd` as it is at each activation (specification §7, §12, §15): an account
//! made or removed while the service runs counts from the next unlock, reload, approval or vault change check, without
//! a restart, and an unreadable passwd file fails that activation rather than falling back to an earlier list.
//!
//! Each test runs the `config approve` harness with its passwd file in the fixture directory, rewritten while the
//! service runs.

#![cfg(target_os = "linux")]

use crate::common;

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use common::approval_harness::{APPROVAL_PASSPHRASE, Captured, Fixture, approve, captured_logs, error_code, get, identity, passwd_line};
use iron_vault::admin::protocol::{AdminResponse, ErrorCode};
use iron_vault::path_metadata::invoking_user;
use iron_vault::service_context::{ServiceContext, VaultChangeRefusal};
use iron_vault::service_state::{FailureReason, ServiceEvent, ServiceState};
use iron_vault::serving_snapshot::Admission;
use iron_vault::vault_change_check::PlannedChange;
use iron_vault_kinds::CredentialMaterial;
use iron_vault_policy::Port;
use iron_vault_store::PermittedOrigins;

/// The peer account the tests create, remove and recreate.
const PEER: &str = "trades";

/// A uid no test runs as, for an account that is not the test's own.
const OTHER_UID: u32 = 4_000_000_001;

/// The fixture's config with a peer caller `desk`, on a socket of its own, naming the account `user`.
fn peer_config(fixture: &Fixture, user: &str) -> String {
    format!(
        "{}\n[listeners.desk]\nunix_socket = \"{}\"\n\n[callers.desk]\nlistener = \"desk\"\nauth = \"peer\"\nuser = \"{user}\"\nroutes = [\"fx\"]\n",
        fixture.config("fx"),
        fixture.path("desk.sock").display(),
    )
}

fn own_uid() -> u32 {
    invoking_user().unwrap().uid
}

/// Approves `config` with the right answers and checks it committed.
async fn approve_ok(service: &Arc<ServiceContext>, config: &str) {
    let exchanged = approve(service, config, &["yes", APPROVAL_PASSPHRASE]).await;
    assert!(
        matches!(exchanged.response, AdminResponse::ConfigApprove(_)),
        "{:?}",
        exchanged.response
    );
}

/// The uid the served policy resolved the peer caller `desk` to.
fn desk_uid(service: &ServiceContext) -> Option<u32> {
    match service.holder().load() {
        Admission::Serve(snapshot) => snapshot.policy().peer_uids().values().next().copied(),
        Admission::Refuse(reason) => panic!("expected a served snapshot, got {reason:?}"),
    }
}

/// Whether a `config.check-failed` record in `logs` has a detail holding `text`.
fn check_failed_with(logs: &Captured, text: &str) -> bool {
    logs.events("config.check-failed")
        .iter()
        .any(|record| record["detail"].as_str().is_some_and(|detail| detail.contains(text)))
}

#[tokio::test]
async fn an_account_added_after_start_is_accepted_by_config_approve_without_a_restart() {
    let fixture = Fixture::new().await;
    let service = fixture.ready_with_accounts("").await;
    let config = peer_config(&fixture, PEER);
    let refused = approve(&service, &config, &["yes", APPROVAL_PASSPHRASE]).await;
    assert_eq!(error_code(&refused.response), ErrorCode::ConfigInvalid);

    fixture.set_accounts(&passwd_line(PEER, own_uid()));
    approve_ok(&service, &config).await;

    assert_eq!(service.state().await, ServiceState::Ready);
    assert_eq!(desk_uid(&service), Some(own_uid()));
}

#[tokio::test]
async fn a_peer_account_removed_after_start_is_refused_as_unknown_at_the_next_activation() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready_with_peer(PEER).await;
    approve_ok(&service, &peer_config(&fixture, PEER)).await;

    fixture.set_accounts("");
    let reloaded = service.reload().await;

    assert_eq!(reloaded, Ok(ServiceState::Unavailable(FailureReason::PolicyInvalid)));
    assert_eq!(get(&fixture, "fx").await.status, 503);
    assert!(check_failed_with(
        &logs,
        &format!("caller desk names user {PEER}, which is not an account on this host")
    ));
}

#[tokio::test]
async fn an_account_recreated_with_another_uid_resolves_to_the_new_uid() {
    let fixture = Fixture::new().await;
    let service = fixture.ready_with_accounts(&passwd_line(PEER, OTHER_UID)).await;
    approve_ok(&service, &peer_config(&fixture, PEER)).await;
    assert_eq!(desk_uid(&service), Some(OTHER_UID));

    fixture.set_accounts(&passwd_line(PEER, own_uid()));

    assert_eq!(service.reload().await, Ok(ServiceState::Ready));
    assert_eq!(desk_uid(&service), Some(own_uid()));
}

#[tokio::test]
async fn an_unreadable_passwd_file_refuses_an_approval_and_the_service_keeps_serving() {
    let fixture = Fixture::new().await;
    let service = fixture.ready_with_peer(PEER).await;
    fs::remove_file(fixture.passwd_file()).unwrap();

    let refused = approve(&service, &peer_config(&fixture, PEER), &["yes", APPROVAL_PASSPHRASE]).await;

    let AdminResponse::Error { code, message } = &refused.response else {
        panic!("expected an error, got {:?}", refused.response);
    };
    assert_eq!(*code, ErrorCode::ConfigInvalid);
    assert!(
        message.contains("the host's account list cannot be read: entity not found"),
        "{message}"
    );
    assert_eq!(service.state().await, ServiceState::Ready);
    assert_eq!(get(&fixture, "fx").await.status, 200);
}

#[tokio::test]
async fn an_unreadable_passwd_file_fails_the_check_and_a_later_unlock_recovers() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready_with_peer(PEER).await;
    approve_ok(&service, &peer_config(&fixture, PEER)).await;
    fs::remove_file(fixture.passwd_file()).unwrap();

    let reloaded = service.reload().await;

    assert_eq!(reloaded, Ok(ServiceState::Unavailable(FailureReason::PolicyInvalid)));
    assert_eq!(get(&fixture, "fx").await.status, 503);
    assert!(check_failed_with(&logs, "the host's account list cannot be read: entity not found"));
    assert!(service.recheck(ServiceEvent::Reload).await.is_err(), "Unavailable takes no reload");
    fixture.set_accounts(&passwd_line(PEER, own_uid()));
    service.lock(Duration::ZERO).await.unwrap();
    assert_eq!(service.enter_checking(identity()).await, Ok(ServiceState::Ready));
    assert_eq!(desk_uid(&service), Some(own_uid()));
}

#[tokio::test]
async fn the_vault_change_check_reads_the_current_accounts() {
    let fixture = Fixture::new().await;
    let service = fixture.ready_with_peer(PEER).await;
    let origins = PermittedOrigins::new([("old.example".parse().unwrap(), Port::HTTPS)].into()).unwrap();
    let material = CredentialMaterial::Static { key: "old-secret".into() };
    service.add_credential("old_key".parse().unwrap(), material, origins).await.unwrap();
    let remove = || PlannedChange::Remove("old_key".parse().unwrap());
    fs::remove_file(fixture.passwd_file()).unwrap();

    let Err(VaultChangeRefusal::Failed(cause)) = service.plan_vault_change(remove()).await else {
        panic!("expected the plan to fail before any write");
    };

    assert_eq!(cause, "the host's account list cannot be read: entity not found");
    fixture.set_accounts(&passwd_line(PEER, own_uid()));
    assert!(service.plan_vault_change(remove()).await.is_ok());
}
