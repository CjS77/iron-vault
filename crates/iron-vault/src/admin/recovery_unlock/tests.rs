// SPDX-License-Identifier: MPL-2.0
use super::*;
use crate::service_state::FailureReason;
use iron_vault_store::VaultId;

fn unavailable(owner_lock_removed: bool) -> String {
    let unlocked = RecoveryUnlocked {
        state: ServiceState::Unavailable(FailureReason::PolicyInvalid),
        owner_lock_removed,
        vault_id: VaultId::new_random(),
        record_error: None,
        retired: 1,
    };
    match settled(unlocked) {
        AdminResponse::Error {
            code: ErrorCode::UnlockedUnavailable,
            message,
        } => message,
        other => panic!("expected unlocked-unavailable, got {other:?}"),
    }
}

#[test]
fn an_unavailable_settle_names_the_state_and_a_kept_owner_lock_as_unlock_does() {
    let base = "the vault unlocked with the recovery key and has a new vault passphrase, but the config check failed: the service is \
                Unavailable (policy invalid)";
    assert_eq!(unavailable(true), base);
    assert_eq!(
        unavailable(false),
        format!(
            "{base}; removing the owner-lock file failed or could not be confirmed, so the next start may skip host unlock and go to \
             Locked; see the service log"
        )
    );
}
