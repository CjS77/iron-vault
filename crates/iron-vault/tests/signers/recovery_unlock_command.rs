// SPDX-License-Identifier: MPL-2.0
//! `unlock --recovery`, command 24, over a real admin socket against a running service on a vault `init` made
//! (`design/recovery-unlock.md#cli-and-protocol`): the prompts and notice in order, the result, and the refusals that each
//! leave every state file as it was.
//!
//! The log buffer is shared by every test of this binary, so each test checks only the records its own refusal produces,
//! and every passphrase and key here is unique to this file.

use crate::common;

use std::fs;
use std::path::Path;
use std::sync::Arc;

use common::approval_harness::{Exchanged, assert_audit_record, captured_logs, converse, send, serve_admin};
use common::recipient_harness::{APPROVAL_PASSPHRASE, Fixture, init, ready};
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, Frame, Prompt, VaultStatus};
use iron_vault::service_context::ServiceContext;
use iron_vault::service_state::ServiceState;
use iron_vault_store::RecoveryKey;
use secrecy::ExposeSecret;
use tokio::net::UnixStream;

const NEW_PASSPHRASE: &str = "COMMAND-new-vault-passphrase-58e1";
const PROMPTS: [&str; 3] = ["Recovery key", "New vault passphrase", "Repeat the new vault passphrase"];
/// Error 14's message for a judged key: it says neither that the key is wrong nor that a file is damaged.
const NOT_SHOWN_TO_OPEN: &str = "the recovery key could not be shown to open this vault";

/// Sends `unlock --recovery` and answers its prompts with `answers`.
async fn recovery_unlock(service: &Arc<ServiceContext>, answers: &[&str]) -> Exchanged {
    let (path, stop) = serve_admin(service);
    let mut stream = UnixStream::connect(&path).await.unwrap();
    send(&mut stream, &Frame::Request(AdminRequest::RecoveryUnlock)).await;
    let exchanged = converse(&mut stream, answers).await;
    let _ = stop.send(());
    exchanged
}

fn prompts(count: usize) -> Vec<Prompt> {
    PROMPTS[..count]
        .iter()
        .map(|label| Prompt {
            label: (*label).to_owned(),
            secret: true,
            switchable: false,
        })
        .collect()
}

fn refused(exchanged: &Exchanged) -> (ErrorCode, &str) {
    match &exchanged.response {
        AdminResponse::Error { code, message } => (*code, message),
        other => panic!("expected an error, got {other:?}"),
    }
}

/// A key that is no recipient of any vault here.
fn stranger() -> String {
    RecoveryKey::generate().0.expose_secret().to_owned()
}

/// Neither the log nor the response holds any of `secrets`.
fn assert_secrets_kept(exchanged: &Exchanged, secrets: &[&str]) {
    let (text, response) = (captured_logs().text(), format!("{exchanged:?}"));
    secrets.iter().for_each(|secret| {
        assert!(!text.contains(secret), "a secret reached the log");
        assert!(!response.contains(secret), "a secret reached the result");
    });
}

/// A Locked service on a vault `init` made, its recovery key, and its state files' bytes.
async fn locked(fixture: &Fixture) -> (Arc<ServiceContext>, String) {
    let service = fixture.start();
    let key = init(&service).await;
    (service, key)
}

/// Runs `answers` and checks that the refusal is `code`, left the service Locked and changed no state file.
async fn refused_unchanged(fixture: &Fixture, service: &Arc<ServiceContext>, answers: &[&str], code: ErrorCode) -> Exchanged {
    let before = fixture.state_files();
    let exchanged = recovery_unlock(service, answers).await;
    assert_eq!(refused(&exchanged).0, code, "{exchanged:?}");
    assert_eq!(service.state().await, ServiceState::Locked);
    assert_eq!(fixture.state_files(), before);
    exchanged
}

#[tokio::test]
async fn the_key_the_notice_and_two_passphrase_prompts_lead_to_ready_with_the_vault_id() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;

    let exchanged = recovery_unlock(&service, &[&key, NEW_PASSPHRASE, NEW_PASSPHRASE]).await;

    assert_eq!(exchanged.prompts, prompts(3));
    assert_eq!(
        exchanged.notices,
        "Choose a new vault passphrase of at least 12 characters, different from every approval passphrase. Once the \
         recovery unlock finishes, unlock refuses the forgotten vault passphrase.\n"
    );
    let VaultStatus::Unlocked(vault) = service.status().await.vault else {
        panic!("the vault is not open");
    };
    assert!(
        matches!(
            exchanged.response,
            AdminResponse::RecoveryUnlock { owner_lock_removed: true, vault_id, recorded: true } if vault_id == vault.id
        ),
        "{exchanged:?}"
    );
    assert_eq!(service.state().await, ServiceState::Ready);
    assert!(logs.has_field("admin.command", "command", "recovery_unlock"));
    assert_secrets_kept(&exchanged, &[&key, &key[16..], NEW_PASSPHRASE]);
}

#[tokio::test]
async fn ready_is_refused_before_any_prompt() {
    let fixture = Fixture::new();
    let (service, _) = ready(&fixture).await;

    let exchanged = recovery_unlock(&service, &[]).await;

    assert!(exchanged.prompts.is_empty(), "{exchanged:?}");
    let (code, message) = refused(&exchanged);
    assert_eq!(code, ErrorCode::WrongState);
    assert!(message.contains("iron-vault lock"), "{message}");
}

#[tokio::test]
async fn text_that_is_no_key_ends_before_the_passphrase_prompts_is_logged_and_never_counts() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, _) = locked(&fixture).await;
    let typed = "AGE-SECRET-KEY-1-COMMAND-NOT-A-KEY-c41d";

    // Six in a row: the sixth wrong key would be refused before its prompt, so text that is no key is not a wrong key.
    for _ in 0..6 {
        let exchanged = refused_unchanged(&fixture, &service, &[typed], ErrorCode::RecoveryKeyInvalid).await;
        assert_eq!(exchanged.prompts, prompts(1));
        assert!(exchanged.notices.is_empty(), "{exchanged:?}");
        assert_secrets_kept(&exchanged, &[typed]);
    }
    let after = refused_unchanged(
        &fixture,
        &service,
        &[&stranger(), NEW_PASSPHRASE, NEW_PASSPHRASE],
        ErrorCode::UnlockDenied,
    )
    .await;

    assert_eq!(refused(&after).1, NOT_SHOWN_TO_OPEN);
    let invalid = logs
        .events("vault.recovery-unlock-refused")
        .into_iter()
        .find(|r| r["refusal"] == "invalid_key")
        .unwrap();
    assert_audit_record(&invalid, "WARN", &["refusal"]);
}

#[tokio::test]
async fn a_wrong_key_is_refused_only_after_both_passphrase_prompts_and_changes_nothing() {
    let fixture = Fixture::new();
    let (service, _) = locked(&fixture).await;
    let key = stranger();

    let exchanged = refused_unchanged(&fixture, &service, &[&key, NEW_PASSPHRASE, NEW_PASSPHRASE], ErrorCode::UnlockDenied).await;

    assert_eq!(exchanged.prompts, prompts(3));
    assert_secrets_kept(&exchanged, &[&key, NEW_PASSPHRASE]);
}

#[tokio::test]
async fn a_short_passphrase_mismatched_repeats_and_an_approval_passphrase_are_rejected_and_change_nothing() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let short = "COMMAND-7b2";
    let cases = [
        ([short, short], "shorter than 12 characters"),
        (
            [NEW_PASSPHRASE, "COMMAND-other-passphrase-0f9a"],
            "the two entries of the vault passphrase differ",
        ),
        ([APPROVAL_PASSPHRASE, APPROVAL_PASSPHRASE], "approval passphrase"),
    ];

    for ([entry, repeat], rule) in cases {
        let exchanged = refused_unchanged(&fixture, &service, &[&key, entry, repeat], ErrorCode::PassphraseRejected).await;
        let message = refused(&exchanged).1;
        assert!(message.contains(rule), "{message}");
        assert_secrets_kept(&exchanged, &[&key, entry, repeat]);
    }

    assert!(logs.has_field("vault.recovery-unlock-refused", "refusal", "passphrase_rejected"));
    let unlocked = recovery_unlock(&service, &[&key, NEW_PASSPHRASE, NEW_PASSPHRASE]).await;
    assert!(matches!(unlocked.response, AdminResponse::RecoveryUnlock { .. }), "{unlocked:?}");
}

#[tokio::test]
async fn a_foreign_file_beside_the_manifest_is_logged_once_per_recovery_unlock() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let file = "command-foreign-3e7a.txt~";
    fs::write(fixture.path(&format!("state/{file}")), b"").unwrap();

    let exchanged = recovery_unlock(&service, &[&key, NEW_PASSPHRASE, NEW_PASSPHRASE]).await;

    assert!(matches!(exchanged.response, AdminResponse::RecoveryUnlock { .. }), "{exchanged:?}");
    let records: Vec<_> = logs
        .events("vault.foreign-file")
        .into_iter()
        .filter(|record| record["file"] == file)
        .collect();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_audit_record(&records[0], "WARN", &["file"]);
}

/// Flips the last byte of `path` and returns the bytes it held.
fn damage(path: &Path) -> Vec<u8> {
    let good = fs::read(path).unwrap();
    let mut damaged = good.clone();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(path, damaged).unwrap();
    good
}

/// The recovery key attempt limit still allows a try.
async fn not_counted(service: &Arc<ServiceContext>) {
    assert!(service.recovery_attempt_limiter().await.check(tokio::time::Instant::now()).is_ok());
}

#[tokio::test]
async fn a_damaged_manifest_refuses_the_right_key_without_calling_it_wrong_and_counts() {
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let answers = [key.as_str(), NEW_PASSPHRASE, NEW_PASSPHRASE];
    let good = damage(&fixture.path("state/manifest.age"));

    // The check cannot tell this damage from a wrong key, so it counts as one: the sixth try is refused before its prompt.
    for _ in 0..5 {
        let exchanged = refused_unchanged(&fixture, &service, &answers, ErrorCode::UnlockDenied).await;
        assert_eq!(refused(&exchanged).1, NOT_SHOWN_TO_OPEN);
    }
    let limited = refused_unchanged(&fixture, &service, &[], ErrorCode::UnlockRateLimited).await;

    assert_eq!(
        refused(&limited).1,
        "too many recovery keys in a row could not be shown to open this vault; try again in 30 seconds"
    );
    fs::write(fixture.path("state/manifest.age"), good).unwrap();
    service.recovery_attempt_limiter().await.record_success();
    let unlocked = recovery_unlock(&service, &answers).await;
    assert!(matches!(unlocked.response, AdminResponse::RecoveryUnlock { .. }), "{unlocked:?}");
}

#[tokio::test]
async fn a_malformed_identity_envelope_leaves_the_key_unjudged_names_the_file_and_never_counts() {
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let answers = [key.as_str(), NEW_PASSPHRASE, NEW_PASSPHRASE];
    let envelope = fixture.path("state/identity.age");
    let good = fs::read(&envelope).unwrap();
    fs::write(&envelope, [good.as_slice(), b"x"].concat()).unwrap();

    for _ in 0..6 {
        let exchanged = refused_unchanged(&fixture, &service, &answers, ErrorCode::UnlockFailed).await;
        let message = refused(&exchanged).1;
        assert!(message.contains("identity.age"), "{message}");
        assert!(!message.contains("could not be shown to open"), "{message}");
    }

    not_counted(&service).await;
    fs::write(&envelope, good).unwrap();
    let unlocked = recovery_unlock(&service, &answers).await;
    assert!(matches!(unlocked.response, AdminResponse::RecoveryUnlock { .. }), "{unlocked:?}");
}

#[tokio::test]
async fn a_damaged_inventory_says_the_key_opens_the_vault_and_never_counts() {
    let logs = captured_logs();
    let fixture = Fixture::new();
    let (service, key) = locked(&fixture).await;
    let answers = [key.as_str(), NEW_PASSPHRASE, NEW_PASSPHRASE];
    let inventory = fixture.path("state/recipients.age");
    let good = fs::read(&inventory).unwrap();
    fs::remove_file(&inventory).unwrap();

    for _ in 0..6 {
        let exchanged = refused_unchanged(&fixture, &service, &answers, ErrorCode::RecipientInventoryDamaged).await;
        assert_eq!(
            refused(&exchanged).1,
            "the key opens this vault, but recipients.age is missing, so the other recipients could not be kept; nothing was changed"
        );
    }

    not_counted(&service).await;
    assert!(logs.has_field("vault.recovery-unlock-refused", "inventory_damage", "missing"));
    fs::write(&inventory, good).unwrap();
    let unlocked = recovery_unlock(&service, &answers).await;
    assert!(matches!(unlocked.response, AdminResponse::RecoveryUnlock { .. }), "{unlocked:?}");
}
