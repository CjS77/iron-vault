// SPDX-License-Identifier: MPL-2.0
//! `status` lists each approved listener that did not open, with a fixed reason (specification §15, §16;
//! `design/admin-protocol.md#status`), and an approval that fixes or removes the listener clears the entry. It lists
//! each open listener with its bound address or socket path, and never lists one as both open and not open.

// Test helpers outside `#[test]` functions: a failed setup step should stop the test where it happened.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::WAIT;
use common::approval_harness::{APPROVAL_PASSPHRASE, Fixture, approve, get};
use common::proxy_harness::{TOKEN_BYTES, next_free_port, token_hash};
use common::tls_dir::TlsDir;
use iron_vault::admin::protocol::{AdminResponse, ApprovalResult};
use iron_vault::listener_failure::{ListenerFailure, ListenerFailureReason};
use iron_vault::open_listener_entry::{BoundEndpoint, OpenListenerEntry};
use iron_vault::service_context::ServiceContext;
use iron_vault::service_state::ServiceState;

/// The fixture's config with the TLS listener `wide` on these files.
fn config_with_wide(fixture: &Fixture, tls: &TlsDir) -> String {
    format!(
        "{}\n[listeners.wide]\naddress = \"0.0.0.0:{port}\"\ntls_certificate = \"{crt}\"\ntls_key = \"{key}\"\n\n\
         [callers.wide-caller]\nlistener = \"wide\"\ntoken_hash = \"{hash}\"\nroutes = [\"fx\"]\n",
        fixture.config("fx"),
        port = next_free_port(),
        crt = tls.path("server.crt").display(),
        key = tls.path("server.key").display(),
        hash = token_hash(TOKEN_BYTES),
    )
}

async fn approve_config(service: &Arc<ServiceContext>, config: &str) {
    let approved = approve(service, config, &["yes", APPROVAL_PASSPHRASE]).await;
    assert!(
        matches!(approved.response, AdminResponse::ConfigApprove(ApprovalResult { .. })),
        "{approved:?}"
    );
}

async fn failures(service: &Arc<ServiceContext>) -> Vec<ListenerFailure> {
    let report = service.status().await;
    assert_eq!(report.state, ServiceState::Ready);
    report.listener_failures
}

fn wide_mismatch() -> Vec<ListenerFailure> {
    vec![ListenerFailure {
        name: "wide".parse().unwrap(),
        reason: ListenerFailureReason::TlsKeyMismatch,
    }]
}

/// The good listener serves, `status` is Ready and lists the bad listener; an approval after the key is fixed clears it.
#[tokio::test]
async fn an_approval_that_fixes_the_key_clears_the_listed_failure() {
    let (fixture, tls) = (Fixture::new().await, TlsDir::new("fix", false, 0o600));
    let service = fixture.ready().await;
    assert!(failures(&service).await.is_empty());

    approve_config(&service, &config_with_wide(&fixture, &tls)).await;
    assert_eq!(failures(&service).await, wide_mismatch());
    assert_eq!(get(&fixture, "fx").await.status, 200);

    tls.fix_key();
    approve_config(&service, &config_with_wide(&fixture, &tls)).await;
    assert!(failures(&service).await.is_empty());
}

/// An approval that removes the failed listener from the config clears its entry.
#[tokio::test]
async fn an_approval_that_removes_the_failed_listener_clears_the_listed_failure() {
    let (fixture, tls) = (Fixture::new().await, TlsDir::new("remove", false, 0o600));
    let service = fixture.ready().await;
    approve_config(&service, &config_with_wide(&fixture, &tls)).await;
    assert_eq!(failures(&service).await, wide_mismatch());

    approve_config(&service, &fixture.config("fx")).await;
    assert!(failures(&service).await.is_empty());
}

/// The fixture's Unix listener, as `status` lists it.
fn local_open(fixture: &Fixture) -> OpenListenerEntry {
    let path = fixture.socket().to_str().unwrap().parse().unwrap();
    OpenListenerEntry {
        name: "local".parse().unwrap(),
        endpoint: BoundEndpoint::UnixSocket(Some(path)),
    }
}

/// The TCP listener `name` without TLS on `port`, as `status` lists it.
fn loopback_open(name: &str, port: u16) -> OpenListenerEntry {
    OpenListenerEntry {
        name: name.parse().unwrap(),
        endpoint: BoundEndpoint::Tcp {
            address: Some(([127, 0, 0, 1], port).into()),
            tls: false,
        },
    }
}

/// The fixture's config with the TCP listener `http` on `port` of loopback.
fn config_with_http(fixture: &Fixture, port: u16) -> String {
    format!(
        "{}\n[listeners.http]\naddress = \"127.0.0.1:{port}\"\n\n\
         [callers.http-caller]\nlistener = \"http\"\ntoken_hash = \"{hash}\"\nroutes = [\"fx\"]\n",
        fixture.config("fx"),
        hash = token_hash(TOKEN_BYTES),
    )
}

#[tokio::test]
async fn an_open_and_a_failed_listener_are_each_only_in_their_own_list() {
    let (fixture, tls) = (Fixture::new().await, TlsDir::new("both", false, 0o600));
    let service = fixture.ready().await;

    approve_config(&service, &config_with_wide(&fixture, &tls)).await;

    let report = service.status().await;
    assert_eq!(report.open_listeners, [local_open(&fixture)]);
    assert_eq!(report.listener_failures, wide_mismatch());
}

/// An approval answers once its rebuild is done, so `status` then shows the new address and not the old one. A `lock`
/// keeps the listener open and listed; once the service stops, none is.
#[tokio::test]
async fn an_approval_that_changes_a_listener_s_address_leaves_only_the_new_one_listed() {
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let (old, new) = (next_free_port(), next_free_port());
    approve_config(&service, &config_with_http(&fixture, old)).await;
    assert_eq!(
        service.status().await.open_listeners,
        [loopback_open("http", old), local_open(&fixture)]
    );

    approve_config(&service, &config_with_http(&fixture, new)).await;
    let listed = [loopback_open("http", new), local_open(&fixture)];
    let ready = service.status().await;
    assert_eq!((ready.state, ready.open_listeners), (ServiceState::Ready, listed.to_vec()));

    service.lock(WAIT).await.unwrap();
    let locked = service.status().await;
    assert_eq!((locked.state, locked.open_listeners), (ServiceState::Locked, listed.to_vec()));

    service.stop().await;
    assert_eq!(service.status().await.open_listeners, []);
}
