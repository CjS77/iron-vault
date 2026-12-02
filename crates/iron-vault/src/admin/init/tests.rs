// SPDX-License-Identifier: MPL-2.0
//! How `init`'s refusals and failures are worded: which step failed, and what the owner does with the recovery key. Also
//! how the recovery key confirmation ends, driven through an exchange whose CLI end the test holds.

use std::io;
use std::time::Duration;

use iron_vault_store::{DirSyncError, InitFailure, InitStateError, StateFileName, WriteError, WriteStep};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::*;
use crate::admin::protocol::{self, Frame};
use crate::admin::server::Limits;

/// How a confirmation ends when `answer` is already waiting to be read, and `cancel` can end it.
async fn confirmation(answer: &[u8], cancel: impl Future<Output = ()>) -> KeyConfirmation {
    let (service, mut cli) = UnixStream::pair().unwrap();
    let mut bytes = Vec::new();
    let input = Frame::OwnerInput(OwnerInput::new(Zeroizing::new(answer.to_vec())));
    protocol::encode(&input, &mut bytes).unwrap();
    cli.write_all(&bytes).await.unwrap();
    let mut exchange = Exchange::new(service, Limits::default());
    let keys = NewVaultKeys::generate().unwrap();
    let revealed = reveal_recovery_key(&mut exchange, keys.recovery_secret(), cancel);
    timeout(Duration::from_secs(10), revealed).await.unwrap().unwrap()
}

#[tokio::test]
async fn only_exactly_yes_confirms_the_recovery_key() {
    assert_eq!(confirmation(b"yes", future::pending()).await, KeyConfirmation::Confirmed);
    assert_eq!(confirmation(b"no", future::pending()).await, KeyConfirmation::Declined);
    assert_eq!(confirmation(b"YES", future::pending()).await, KeyConfirmation::Declined);
    assert_eq!(confirmation(b"", future::pending()).await, KeyConfirmation::Declined);
}

/// A `lock` that waits when the answer arrives wins, so nothing is enrolled after it.
#[tokio::test]
async fn a_cancel_wins_over_a_yes_that_arrives_with_it() {
    assert_eq!(confirmation(b"yes", future::ready(())).await, KeyConfirmation::Cancelled);
}

fn message(response: &AdminResponse) -> (ErrorCode, &str) {
    match response {
        AdminResponse::Error { code, message } => (*code, message),
        other => panic!("expected an error, got {other:?}"),
    }
}

fn failure(step: InitStep, cause: InitFailure) -> AdminResponse {
    refused(InitRefusal::Failed(InitError::for_tests(step, cause)), true)
}

#[test]
fn a_failed_write_step_is_named_by_number_and_the_key_is_dead() {
    let response = failure(InitStep::IdentityEnvelope, InitFailure::IdentityMismatch);
    let (code, text) = message(&response);
    assert_eq!(code, ErrorCode::InitFailed);
    assert!(
        text.starts_with("init failed at step 2: the identity envelope as read back"),
        "{text}"
    );
    let advice = "; run `iron-vault init` again, which first discards an unfinished vault if there is one; if it answers \
                  `already-initialized`, that run changed nothing. For the run that failed here, the recovery key shown \
                  opens nothing: discard it";
    assert!(text.ends_with(advice), "{text}");
}

/// A failed fsync before `init` changes anything says so, and to try again later.
#[test]
fn a_failed_fsync_before_any_change_says_nothing_was_changed() {
    let response = failure(
        InitStep::Begin,
        InitFailure::State(InitStateError::Sync(DirSyncError::State {
            kind: io::ErrorKind::Other,
        })),
    );
    let (code, text) = message(&response);
    assert_eq!(code, ErrorCode::InitFailed);
    assert!(
        text.starts_with(
            "init failed at step 1: cannot fsync the state directory: other error; nothing was changed, so try again \
             later; run `iron-vault init` again"
        ),
        "{text}"
    );
}

/// `init`'s failures at every step before the last say the key is dead; a failure at the last step never does,
/// whatever its cause.
#[test]
fn only_a_failure_before_the_last_step_says_the_key_is_dead() {
    let before = [
        InitStep::Discard,
        InitStep::Begin,
        InitStep::IdentityEnvelope,
        InitStep::PassphraseEnvelope,
        InitStep::ApproverKey,
        InitStep::Manifest,
        InitStep::ApprovalState,
        InitStep::OpenSigner,
        InitStep::FirstApproval,
    ];
    before.into_iter().for_each(|step| {
        let response = failure(step, InitFailure::IdentityMismatch);
        assert!(message(&response).1.ends_with(DEAD_RECOVERY_KEY), "{response:?}");
    });
    let file = StateFileName::new("init.unfinished").unwrap();
    let unlink_failed = |kind| WriteError::Io {
        step: WriteStep::Remove,
        file: file.clone(),
        kind,
    };
    let causes = [
        InitStateError::State(WriteError::NotFound { file: file.clone() }),
        InitStateError::State(unlink_failed(io::ErrorKind::PermissionDenied)),
        InitStateError::State(unlink_failed(io::ErrorKind::Other)),
        InitStateError::FinishUncertain {
            kind: io::ErrorKind::Other,
        },
    ];
    causes.into_iter().for_each(|cause| {
        let response = failure(InitStep::Finish, InitFailure::State(cause));
        let text = message(&response).1;
        assert!(text.ends_with(UNCONFIRMED_RECOVERY_KEY), "{text}");
        assert!(!text.contains(DEAD_RECOVERY_KEY) && !text.contains("discards"), "{text}");
    });
}

/// A task that ended without a result may have written the vault, so both commands say to keep the key.
#[test]
fn a_task_that_ended_without_a_result_says_to_keep_the_key() {
    let commands = [
        (Creating::Init, UNCONFIRMED_RECOVERY_KEY),
        (Creating::Import, UNCONFIRMED_IMPORT_KEY),
    ];
    commands.into_iter().for_each(|(creating, advice)| {
        let response = refused_by(creating, InitRefusal::Interrupted, true);
        let text = message(&response).1;
        assert!(text.ends_with(advice) && !text.contains(DEAD_RECOVERY_KEY), "{text}");
    });
}

#[test]
fn a_failed_discard_is_named_as_the_discard() {
    let cause = InitFailure::State(InitStateError::State(WriteError::Io {
        step: WriteStep::Remove,
        file: StateFileName::manifest(),
        kind: io::ErrorKind::PermissionDenied,
    }));
    let response = failure(InitStep::Discard, cause);
    let (code, text) = message(&response);
    assert_eq!(code, ErrorCode::InitFailed);
    assert!(text.starts_with("init failed at the discard: "), "{text}");
    assert!(text.ends_with(DEAD_RECOVERY_KEY), "{text}");
}

/// Step 9's unlink landed but its directory fsync failed, so the vault may stand: the owner is told to keep the
/// key, never that it is dead.
#[test]
fn an_uncertain_commit_point_tells_the_owner_to_keep_the_key() {
    let cause = InitFailure::State(InitStateError::FinishUncertain {
        kind: io::ErrorKind::Other,
    });
    let response = failure(InitStep::Finish, cause);
    let (code, text) = message(&response);
    assert_eq!(code, ErrorCode::InitFailed);
    assert!(text.starts_with("init failed at step 9: init.unfinished is removed"), "{text}");
    assert!(text.ends_with(UNCONFIRMED_RECOVERY_KEY), "{text}");
    assert!(!text.contains(DEAD_RECOVERY_KEY), "{text}");
}

/// A refusal says the key is dead only once a key was shown.
#[test]
fn a_refusal_names_the_dead_key_only_after_the_reveal() {
    let before = refused(InitRefusal::Busy, false);
    let after = refused(InitRefusal::Busy, true);
    assert_eq!(message(&before).0, ErrorCode::Busy);
    assert!(!message(&before).1.contains(DEAD_RECOVERY_KEY), "{before:?}");
    assert!(message(&after).1.ends_with(DEAD_RECOVERY_KEY), "{after:?}");
}
