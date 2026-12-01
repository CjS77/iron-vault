// SPDX-License-Identifier: MPL-2.0
use super::*;
use crate::service_state::FailureReason;

#[test]
fn an_unavailable_settle_names_the_state_and_an_owner_lock_that_may_remain() {
    let message = |owner_lock_removed| match settled(Unlocked {
        state: ServiceState::Unavailable(FailureReason::PolicyInvalid),
        owner_lock_removed,
    }) {
        AdminResponse::Error {
            code: ErrorCode::UnlockedUnavailable,
            message,
        } => message,
        other => panic!("expected unlocked-unavailable, got {other:?}"),
    };
    let base = "the vault unlocked, but the config check failed: the service is Unavailable (policy invalid)";
    assert_eq!(message(true), base);
    assert_eq!(
        message(false),
        format!(
            "{base}; removing the owner-lock file failed or could not be confirmed, so the next start may skip host unlock and go to \
             Locked; see the service log"
        )
    );
}
