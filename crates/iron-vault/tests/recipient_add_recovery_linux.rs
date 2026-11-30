// SPDX-License-Identifier: MPL-2.0
//! `recipient add --recovery` end to end over a real admin socket (`design/recipients.md`, "`recipient add --recovery`"): the
//! service generates the key and shows it once, enrols it only after the owner confirms and authorizes, and the old recovery
//! key can then be removed.

// Test helpers outside `#[test]` functions: a failed setup step should stop the test where it happened.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::approval_harness::{captured_logs, read_frame, send, spawn_admin};
use common::recipient_harness::{APPROVAL_PASSPHRASE, Fixture, VAULT_PASSPHRASE, exchange, list, listed, ready, refusal, unlock};
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, Frame, Prompt};
use iron_vault_store::{RecipientKey, RecipientRole, RecoveryKeySecret};
use secrecy::SecretString;
use tokio::net::UnixStream;

const LABEL: &str = "recovery key 2026";

fn request() -> AdminRequest {
    AdminRequest::RecipientAddRecovery { label: LABEL.to_owned() }
}

fn recovery_keys(entries: &[iron_vault_store::RecipientEntry]) -> Vec<RecipientKey> {
    entries
        .iter()
        .filter(|entry| entry.role() == RecipientRole::Recovery)
        .map(|entry| entry.key().clone())
        .collect()
}

#[tokio::test]
async fn the_revealed_key_passes_recovery_check_and_the_old_recovery_key_can_then_be_removed() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, old_recovery_key) = ready(&fixture).await;

    let (response, reveals) = exchange(&service, request(), &[b"yes", VAULT_PASSPHRASE.as_bytes()]).await;

    let AdminResponse::RecipientAdd {
        recipient: new_key,
        recipients,
    } = response
    else {
        panic!("{response:?}");
    };
    assert_eq!(recipients, 3);
    let [new_secret] = <[String; 1]>::try_from(reveals).expect("one reveal");
    assert!(new_secret.starts_with("AGE-SECRET-KEY-1"));
    let (check, _) = exchange(&service, AdminRequest::RecoveryCheck, &[new_secret.as_bytes()]).await;
    assert!(matches!(check, AdminResponse::RecoveryCheck { .. }), "{check:?}");
    let entries = listed(list(&service).await);
    let recovery = recovery_keys(&entries);
    assert_eq!(recovery.len(), 2);
    assert!(recovery.contains(&new_key));
    let old_key = recovery.into_iter().find(|key| *key != new_key).unwrap();

    let remove = AdminRequest::RecipientRemove {
        recipient: old_key.to_string(),
    };
    let (removed, _) = exchange(&service, remove, &[APPROVAL_PASSPHRASE.as_bytes()]).await;
    assert!(matches!(removed, AdminResponse::RecipientRemove { recipients: 2 }), "{removed:?}");
    assert_eq!(recovery_keys(&listed(list(&service).await)), [new_key]);

    let added = logs.events("recipient.added");
    assert_eq!(added.len(), 1);
    assert_eq!(
        (added[0]["recipient_role"].as_str(), added[0]["recipient_label"].as_str()),
        (Some("recovery"), Some(LABEL))
    );
    assert!(!logs.text().contains("AGE-SECRET-KEY-1"), "a log record holds secret-key text");
    assert!(!logs.text().contains(&new_secret) && !logs.text().contains(&old_recovery_key));
}

#[tokio::test]
async fn a_cancel_at_the_reveal_enrols_nothing_and_leaves_both_files_untouched() {
    let fixture = Fixture::new();
    let (service, _) = ready(&fixture).await;
    let before = fixture.state_files();

    let (response, reveals) = exchange(&service, request(), &[b"no"]).await;

    let (code, message) = refusal(response);
    assert_eq!(code, ErrorCode::Declined);
    assert!(message.ends_with("the recovery key shown opens nothing: discard it"), "{message}");
    assert_eq!(reveals.len(), 1);
    assert!(!message.contains(&reveals[0]));
    assert_eq!(fixture.state_files(), before);
}

/// Reads up to the first prompt and returns it with the one secret revealed before it.
async fn revealed_before_prompt(stream: &mut UnixStream) -> (String, Prompt) {
    let mut reveals = Vec::new();
    let prompt = loop {
        match read_frame(stream).await {
            Frame::Notice(_) => {}
            Frame::Reveal(secret) => reveals.push(String::from_utf8(secret.expose_secret().to_vec()).unwrap()),
            Frame::Prompt(prompt) => break prompt,
            other => panic!("unexpected frame {other:?}"),
        }
    };
    let [secret] = <[String; 1]>::try_from(reveals).expect("one reveal");
    (secret, prompt)
}

/// `read_frame` waits at most `WAIT`, well below the 5-minute prompt deadline, so a confirmation that a `lock` cannot
/// cancel fails this test instead of passing once the deadline ends it.
#[tokio::test]
async fn a_lock_at_the_confirmation_enrols_nothing_and_calls_the_key_dead() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, _) = ready(&fixture).await;
    let before = fixture.state_files();
    let (path, stop, task) = spawn_admin(&service);
    let mut add = UnixStream::connect(&path).await.unwrap();
    send(&mut add, &Frame::Request(request())).await;
    let (secret, prompt) = revealed_before_prompt(&mut add).await;
    assert_eq!(prompt.label, "Type yes once you have saved the recovery key");

    let mut lock = UnixStream::connect(&path).await.unwrap();
    send(&mut lock, &Frame::Request(AdminRequest::Lock)).await;

    let Frame::Response(response) = read_frame(&mut add).await else {
        panic!("expected the response after the prompt");
    };
    let (code, message) = refusal(response);
    assert_eq!((code as u16, code.name()), (29, "migration-unavailable"));
    assert!(
        message.contains("a `lock` ran while it waited for the recovery key confirmation"),
        "{message}"
    );
    assert!(
        message.ends_with("nothing was enrolled; the recovery key shown opens nothing: discard it"),
        "{message}"
    );
    assert!(!message.contains(&secret));
    let locked = read_frame(&mut lock).await;
    assert!(
        matches!(locked, Frame::Response(AdminResponse::Lock { cleared: true, .. })),
        "{locked:?}"
    );
    let _ = stop.send(());
    tokio::time::timeout(common::WAIT, task).await.unwrap().unwrap();

    // The unlock removes the owner-lock file, the one file the `lock` wrote.
    unlock(&service).await;
    assert_eq!(fixture.state_files(), before);
    let new_key = RecoveryKeySecret::parse(SecretString::from(secret.clone()))
        .unwrap()
        .recipient_key();
    assert!(!recovery_keys(&listed(list(&service).await)).contains(&new_key));
    let log = logs.text();
    assert!(!log.contains(&secret), "the recovery key reached the log");
    // No challenge was issued and no change was tried, so no migration or recipient event names the key.
    assert!(
        !log.contains(&new_key.to_string()),
        "a record names the key that was never enrolled"
    );
}

#[tokio::test]
async fn a_wrong_vault_passphrase_after_the_reveal_enrols_nothing_and_calls_the_key_dead() {
    let fixture = Fixture::new();
    let (service, _) = ready(&fixture).await;
    let before = fixture.state_files();

    let (response, reveals) = exchange(&service, request(), &[b"yes", b"not the vault passphrase"]).await;

    let (code, message) = refusal(response);
    assert_eq!(code, ErrorCode::MigrationDenied);
    assert!(message.ends_with("the recovery key shown opens nothing: discard it"), "{message}");
    assert!(!message.contains(&reveals[0]));
    assert_eq!(fixture.state_files(), before);
}

#[tokio::test]
async fn a_bad_label_is_refused_before_anything_is_shown() {
    let fixture = Fixture::new();
    let (service, _) = ready(&fixture).await;

    let (response, reveals) = exchange(&service, AdminRequest::RecipientAddRecovery { label: String::new() }, &[]).await;

    assert_eq!(refusal(response).0, ErrorCode::RecipientInvalid);
    assert!(reveals.is_empty());
}

/// `--recovery` takes a label but no key, so the label is its one argument that can be malformed.
fn bad_label() -> AdminRequest {
    AdminRequest::RecipientAddRecovery {
        label: " padded".to_owned(),
    }
}

#[tokio::test]
async fn a_locked_service_is_wrong_state_whatever_the_label() {
    let fixture = Fixture::new();
    let service = fixture.start();
    common::recipient_harness::init(&service).await;
    let (path, stop) = common::approval_harness::serve_admin(&service);
    let before = fixture.state_files();

    let refused = common::recipient_harness::refused_at_once(&path, bad_label()).await;

    assert_eq!(refused, common::recipient_harness::wrong_state("recipient add", "Locked"));
    assert_eq!(fixture.state_files(), before);
    let _ = stop.send(());
}

#[tokio::test]
async fn outside_ready_wrong_state_comes_before_busy() {
    use common::recipient_harness::{WaitingApproval, invalidate_policy, refused_at_once, wrong_state};
    let fixture = Fixture::new();
    let (service, _) = ready(&fixture).await;
    invalidate_policy(&fixture, &service).await;
    let (path, stop) = common::approval_harness::serve_admin(&service);
    let approval = WaitingApproval::start(&path).await;

    for request in [request(), bad_label()] {
        let refused = refused_at_once(&path, request).await;
        assert_eq!(refused, wrong_state("recipient add", "Unavailable (policy invalid)"));
    }

    approval.decline_while_held().await;
    let _ = stop.send(());
}

#[tokio::test]
async fn in_ready_a_malformed_label_comes_before_busy() {
    use common::recipient_harness::{MIGRATION_BUSY, WaitingApproval, refused_at_once};
    let fixture = Fixture::new();
    let (service, _) = ready(&fixture).await;
    let (path, stop) = common::approval_harness::serve_admin(&service);
    let approval = WaitingApproval::start(&path).await;

    let malformed = refused_at_once(&path, bad_label()).await;
    let busy = refused_at_once(&path, request()).await;

    let message = "invalid label: recipient label has leading or trailing whitespace";
    assert_eq!(malformed, (ErrorCode::RecipientInvalid, message.to_owned()));
    assert_eq!(busy, (ErrorCode::Busy, MIGRATION_BUSY.to_owned()));
    approval.decline_while_held().await;
    let _ = stop.send(());
}
