// SPDX-License-Identifier: MPL-2.0
//! The admin interface: how the owner's CLI asks the running service to change the vault, over the admin socket
//! ([spec §5](../../../design/iron-vault-specification.md#5-service-and-cli-separation-of-concerns);
//! [admin protocol](../../../design/admin-protocol.md)).
//!
//! The service owns every operation, so the CLI only carries the owner's request and answers. The service decides
//! what to ask for, prompts for each secret itself, and checks who is connected before it reads a byte. One connection
//! carries one exchange:
//!
//! ```text
//! CLI ──connect──→ admin.sock                        (socket: mode 0600, owned by the service account)
//!                      │
//!                      ▼
//! server: the kernel's uid for the peer ──→ principal: an admin principal? ──no──→ not-admin-principal, close
//!                      │ yes: AdminPrincipal
//!                      ▼
//! server: read one admin request                    (protocol: frames and their codec)
//!                      │
//!                      ▼
//! dispatch: the command's handler                   (init, unlock, add, export, recipient add, ...)
//!                      │ prompts, notices, reveals and bundle data through the Exchange
//!                      ▼
//! server: one admin response, then close
//! ```
//!
//! Each command has a module of its own. The constants below are the owner guidance that both the service and the CLI
//! print, so the two always say the same thing.

mod add;
mod add_oauth_client;
mod approve;
mod approver_add;
mod approver_answer;
mod approver_list;
mod approver_remove;
pub mod dispatch;
mod export;
mod forget_machine;
mod import;
mod init;
mod list;
mod login;
pub mod migration_authorization;
mod owner_presence;
pub mod principal;
pub mod protocol;
mod recipient_add;
mod recipient_list;
mod recipient_remove;
mod recovery_check;
mod recovery_unlock;
mod replace;
mod reset;
pub mod revocation;
mod rm;
pub mod server;
pub mod socket;
mod unlock;

/// The admin socket's file name in the runtime directory, where the service binds it and the CLI looks for it.
pub const ADMIN_SOCKET_NAME: &str = "admin.sock";

/// What the owner is told to do with a new recovery key that the service or the CLI treats as dead. For `init` and
/// `import`, the service says it after a refusal or failure that followed the reveal, unless it answers
/// [`UNCONFIRMED_RECOVERY_KEY`] or [`UNCONFIRMED_IMPORT_KEY`], and the CLI says it when the command ends before `yes` was
/// given, without an answer or with one it did not expect
/// ([vault initialization: Failing after the reveal](../../../design/vault-initialization.md#failing-after-the-reveal)).
pub const DEAD_RECOVERY_KEY: &str = "the recovery key shown opens nothing: discard it";

/// What the owner does with a recovery key that `recipient add --recovery` showed when the rewrap may or may not have
/// committed. The CLI says it when the command ends without an answer after the vault passphrase was sent. The CLI
/// never sees the key's recipient key, so this text cannot name it; the service names it with
/// [`unconfirmed_rotated_key`] ([recipients: `recipient add --recovery`](../../../design/recipients.md#recipient-add---recovery)).
pub const UNCONFIRMED_ROTATED_KEY: &str = "keep the recovery key and run `iron-vault recipient list`. If it lists the new recovery key, \
    the key is enrolled: check it with `iron-vault recovery check`. If it does not, discard the key";

/// Builds the service's form of [`UNCONFIRMED_ROTATED_KEY`], naming `key`, the new recovery key's recipient key. The
/// owner needs the name because `recipient list` shows the old recovery key beside the new one.
pub fn unconfirmed_rotated_key(key: &impl std::fmt::Display) -> String {
    format!(
        "keep the recovery key and run `iron-vault recipient list`. If it lists {key}, the key is enrolled: check it with \
         `iron-vault recovery check`. If it does not, discard the key"
    )
}

/// What the owner is told to do with a recovery key when `init` may or may not have written its vault. The service says
/// it when the last step fails, whatever the cause, and when the write's task ended without a result. The CLI says it when
/// the command ends after `yes` without an answer, or with one it did not expect.
pub const UNCONFIRMED_RECOVERY_KEY: &str = "keep the recovery key and run `iron-vault init` again. If it shows a new recovery key, keep \
    both keys until a new run succeeds, then keep the key that run showed and discard this earlier key. If a run says the recovery key it \
    showed opens nothing, that means its own key, not this one. If it answers `busy`, another command is running, perhaps the first run: \
    wait a few seconds and run it again. If it answers `already-initialized` and says the vault is Initialized, a vault stands, but it may \
    not be the one this key opens: confirm the key with `iron-vault recovery check` while the service is Locked or Ready, and rely on it \
    only if that passes; if the check answers `recovery-check-failed`, which damage can also cause, or could not judge the key, keep the \
    key until another recovery key passes. If it says Unrecognized, files init did not write are present and the key is not confirmed \
    either";

/// [`UNCONFIRMED_RECOVERY_KEY`] for `import`, said in the same cases: what the owner is told to do with a recovery key
/// when `import` may or may not have written its vault.
pub const UNCONFIRMED_IMPORT_KEY: &str = "keep the recovery key and run `iron-vault import` again. If it shows a new recovery key, keep \
    both keys until a new run succeeds, then keep the key that run showed and discard this earlier key. If a run says the recovery key it \
    showed opens nothing, that means its own key, not this one. If it answers `busy`, another command is running, perhaps the first run: \
    wait a few seconds and run it again. If it answers `already-initialized` and says the vault is Initialized, a vault stands, but it may \
    not be the one this key opens: confirm the key with `iron-vault recovery check` while the service is Locked or Ready, and rely on it \
    only if that passes; if the check answers `recovery-check-failed`, which damage can also cause, or could not judge the key, keep the \
    key until another recovery key passes. If it says Unrecognized, files import did not write are present and the key is not confirmed \
    either";
