// SPDX-License-Identifier: MPL-2.0
//! The admin protocol's frames and their pure codec ([admin protocol](../../../../design/admin-protocol.md)). The CLI and the admin server
//! both encode and decode with it, so the two sides agree on every byte. Nothing here does I/O: the transport hands
//! [`decode`] the bytes it has read and sends what [`encode`] writes.
//!
//! Every frame is a 7-byte header and a body ([admin protocol: Frame](../../../../design/admin-protocol.md#frame)):
//!
//! ```text
//! offset  size  field
//! 0       2     protocol version, u16 big-endian: 2
//! 2       1     frame kind: 1 request, 2 prompt, 3 owner input, 4 success, 5 error, 6 notice, 7 reveal, 8 switch,
//!               9 bundle data
//! 3       4     body length, u32 big-endian: at most 65 536
//! 7       ...   body: tag-length-value fields in ascending tag order, or the bare value for owner input, reveal and
//!               bundle data
//! ```
//!
//! For example, `ping` is a request whose body is one field, the command ID:
//!
//! ```
//! use iron_vault::admin::protocol::{AdminRequest, Decoded, Frame, decode, encode};
//!
//! let mut bytes = Vec::new();
//! encode(&Frame::Request(AdminRequest::Ping), &mut bytes)?;
//! assert_eq!(
//!     bytes,
//!     [
//!         0x00, 0x02, // protocol version 2
//!         0x01, // frame kind 1: admin request
//!         0x00, 0x00, 0x00, 0x08, // body length 8
//!         0x00, 0x01, // field tag 1: the command
//!         0x00, 0x00, 0x00, 0x02, // field length 2
//!         0x00, 0x01, // command ID 1: ping
//!     ]
//! );
//! assert!(matches!(decode(&bytes)?, Decoded::Frame { frame: Frame::Request(AdminRequest::Ping), used: 15 }));
//! // A partial header asks for the rest of it before anything is judged.
//! assert!(matches!(decode(&bytes[..5])?, Decoded::NeedMore(2)));
//! # Ok::<(), iron_vault::admin::protocol::FrameError>(())
//! ```

mod add;
mod approver_add;
mod approver_list;
mod approver_remove;
mod body;
mod bundle;
mod fields;
mod forget_machine;
mod host_unlock_status;
mod list;
mod login;
mod open_listeners;
mod recipient_add;
mod recipient_list;
mod recovery_status;
mod reset;
mod status;
#[cfg(test)]
mod tests;

use std::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::deployment::DeploymentProfile;
use crate::service_state::AdminOperation;
use crate::standing::CredentialStanding;
use iron_vault_policy::{CallerToken, CredentialKind, Port};
use iron_vault_store::{ApproverId, Passphrase, RecipientEntry, RecipientKey, RecipientRole, RecordId, VaultId};
use secrecy::SecretString;

pub use approver_add::RequestedSignerKind;
pub use approver_list::ApproverEntry;
pub use bundle::{BundleChunk, ImportResult};
pub use iron_vault_store::MAX_CONFIG_LEN;
pub use login::{LoginOutcome, LoginResult};
pub use recovery_status::RecoveryStatus;
pub use status::{MemoryStatus, StatusReport, UnlockedVault, VaultStatus};

/// The protocol version this code writes and the only one it reads.
pub const PROTOCOL_VERSION: u16 = 2;
/// The largest body a frame may carry, 64 KiB; a declared length above it is refused before any body byte is read.
pub const MAX_BODY_LEN: usize = 64 * 1024;
/// The fixed header size: version (2), kind (1), body length (4).
pub const HEADER_LEN: usize = 7;
/// The most permitted origins one `add` or `replace` request carries.
pub const MAX_ORIGINS: usize = 32;
/// The longest requested origin host, in bytes: the DNS name limit.
pub const MAX_ORIGIN_HOST_LEN: usize = 253;
/// The longest provider definition one `add --kind oauth-client` request carries, 16 KiB: far above any real
/// provider's, and small enough to read whole before it is parsed.
pub const MAX_PROVIDER_DEFINITION_LEN: usize = 16 * 1024;
/// The most scopes one `login` request asks for, and the most granted scopes its result reports.
pub const MAX_SCOPES: usize = 64;
/// The longest scope, in bytes.
pub const MAX_SCOPE_LEN: usize = 255;
/// The most foreign files a `reset` result names, so that escaped names of up to 255 bytes each fit one frame.
pub const MAX_RESET_FOREIGN: usize = 16;

/// One command with its arguments, sent by the CLI as the first frame of an exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminRequest {
    /// Changes nothing; the service answers with its deployment profile. Command ID 1.
    Ping,
    /// Runs the approval transaction on the proposed config. Command ID 2.
    ConfigApprove(ProposedConfig),
    /// Generates a fresh caller token and returns it once; it touches neither the vault nor the policy. Command ID 3.
    CallerToken,
    /// Reports service, vault, approval, memory protection, host unlock outcome and credential states; allowed in every
    /// state. Command ID 6.
    Status,
    /// Opens the vault with the passphrase the service prompts for; no arguments and no result. Command ID 4.
    Unlock,
    /// Clears the vault identity and cached secrets from memory. Command ID 5.
    Lock,
    /// Creates the vault and approves the initial config as version 1; the service prompts for both passphrases and
    /// reveals the recovery key. Command ID 7.
    Init {
        /// `true` if and only if the identity is also enrolled in the unlock handoff as a recipient; a Development
        /// service refuses `true`.
        host_unlock: bool,
    },
    /// Lists every credential with its kind, permitted origins and standing; allowed in every state. No arguments.
    /// Command ID 9.
    List,
    /// Enrols a new credential under a name the manifest does not hold; the service prompts for the material. Command
    /// ID 8.
    Add {
        /// The credential name, as the owner wrote it; the service validates it.
        name: String,
        /// The credential's kind, which decides what the service prompts for.
        kind: CredentialKind,
        /// The permitted origins, 1 to [`MAX_ORIGINS`] of them.
        origins: Vec<RequestedOrigin>,
    },
    /// Enrols an OAuth client record under a name the manifest does not hold, sealing `definition` into it; the service
    /// shows a summary of the definition, then prompts for the client ID and the client secret. Its permitted origins
    /// are the definition's endpoints, so the request names none. Command ID 8, kind `oauth_client`.
    AddOAuthClient {
        /// The credential name, as the owner wrote it; the service validates it.
        name: String,
        /// The provider definition's TOML text, 1 to [`MAX_PROVIDER_DEFINITION_LEN`] bytes; the service parses it.
        definition: String,
    },
    /// Replaces a credential's record with a new one under a new record ID, after owner presence; the service prompts
    /// for the approval passphrase, then the material. An OAuth account record that loaded is refused before any prompt.
    /// Its arguments are `add`'s name, kind and origins. Command ID 10.
    Replace {
        /// The credential name, as the owner wrote it; the service validates it.
        name: String,
        /// The new record's kind, which decides what the service prompts for.
        kind: CredentialKind,
        /// The new record's permitted origins, 1 to [`MAX_ORIGINS`] of them.
        origins: Vec<RequestedOrigin>,
    },
    /// Proves that a recovery key opens the vault; the service prompts for the key. No arguments. Command ID 12.
    RecoveryCheck,
    /// Opens a Locked vault with a recovery key and sets a new vault passphrase in the same step; the service prompts
    /// for the key and the new passphrase twice. No arguments. Command ID 24.
    RecoveryUnlock,
    /// Removes a credential record after owner presence, while no route of the active config uses the name; no result.
    /// Command ID 11.
    Rm {
        /// The credential name, as the owner wrote it; the service validates it.
        name: String,
    },
    /// Lists every enrolled recipient of the vault identity, in inventory order; Ready only. No arguments. Command ID
    /// 13.
    RecipientList,
    /// Enrols a recipient key the owner supplies, after migration authorization: the vault passphrase or a `tpm`
    /// approver's TPM approval PIN, typed at a prompt. Command ID 14, source `1` on the wire.
    RecipientAdd {
        /// The `age1...` key as the owner wrote it; the service parses it.
        recipient: String,
        /// The recipient label as the owner wrote it; the service validates it.
        label: String,
    },
    /// Enrols a host unlock identity's key the owner supplies with the `host-unlock` role, after the same migration
    /// authorization as [`Self::RecipientAdd`], so a new host unlock identity can replace one lost with its TPM. Command
    /// ID 14, source `3` on the wire.
    RecipientAddHostUnlock {
        /// The `age1...` key as the owner wrote it; the service parses it.
        recipient: String,
        /// The recipient label as the owner wrote it; the service validates it.
        label: String,
    },
    /// Generates a recovery key, reveals it once, and enrols it after migration authorization. Command ID 14, source `2`
    /// with an empty key on the wire.
    RecipientAddRecovery {
        /// The recipient label as the owner wrote it; the service validates it.
        label: String,
    },
    /// Removes an enrolled recipient from the identity envelope and the inventory after owner presence; the service
    /// prompts for the approval passphrase. Command ID 15.
    RecipientRemove {
        /// The recipient key's `age1...` text, as the owner wrote it; the service parses it.
        recipient: String,
    },
    /// Lists every pinned approver in approver order; Ready only. No arguments. Command ID 16.
    ApproverList,
    /// Enrolls a new approval signer of `kind` after owner presence from a pinned approver; the service prompts for the
    /// approver's passphrase, then the new signer's secret. Command ID 17.
    ApproverAdd {
        /// The signer kind to enroll; the service refuses one this install does not offer.
        kind: RequestedSignerKind,
        /// The approver label as the owner wrote it; the service validates it.
        label: String,
    },
    /// Removes the approver with this ID after owner presence from any pinned approver, the one removed included. The ID
    /// travels as 16 raw bytes, and the service checks that it is a version 4 UUID that names a pinned approver. Command
    /// ID 18.
    ApproverRemove {
        /// The approver ID's bytes.
        approver: [u8; 16],
    },
    /// Exports the vault as a migration bundle after migration authorization; Ready only. No arguments: the bundle
    /// comes back as bundle data frames ([`Frame::BundleData`]). Command ID 19.
    Export,
    /// Imports a migration bundle into a service that holds no vault; Locked only. The bundle follows the request as
    /// bundle data frames. Command ID 20.
    Import {
        /// `true` if and only if the identity is also enrolled in the unlock handoff as a recipient, as for
        /// [`Self::Init`].
        host_unlock: bool,
    },
    /// Discards the vault and the config after a confirmation typed at a terminal; allowed in Locked, Ready and
    /// Unavailable. No arguments. Command ID 21.
    Reset,
    /// Checks that a retired machine's recipient key is no longer enrolled; Ready only. Its inventory check may finish or
    /// discard a staged recipient change, even if the command then fails; it changes nothing else in the vault. Command
    /// ID 22.
    ForgetMachine {
        /// The retired machine's `age1...` key as the owner wrote it; the service parses it.
        recipient: String,
    },
    /// Signs a provider account in by paste-back and writes its account record; Ready only. The service sends the
    /// consent URL as a notice and prompts for the pasted address, so neither the code nor any token travels as an
    /// argument or in the result. Command ID 23.
    Login {
        /// The account record's credential name, as the owner wrote it; the service validates it.
        name: String,
        /// The OAuth client record's credential name, as the owner wrote it.
        client: String,
        /// The scopes to ask for, at most [`MAX_SCOPES`] of them; the service checks them against the client record's
        /// provider definition.
        scopes: Vec<String>,
        /// The permitted origins, 1 to [`MAX_ORIGINS`] of them; the service checks them against the definition's
        /// resource hosts.
        origins: Vec<RequestedOrigin>,
        /// The account the owner means to sign in, as the owner wrote it: an email for Google, a login for GitHub.
        account: String,
    },
}

/// A requested origin: one permitted origin as an `add` or `replace` request carries it. The host stays text on the
/// wire, at most [`MAX_ORIGIN_HOST_LEN`] bytes, and the service parses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestedOrigin {
    /// The host as the CLI sent it.
    pub host: String,
    /// The port; HTTPS is implied.
    pub port: Port,
}

impl AdminRequest {
    /// Returns the command this request names, without its arguments.
    pub const fn command(&self) -> AdminCommand {
        match self {
            Self::Ping => AdminCommand::Ping,
            Self::ConfigApprove(_) => AdminCommand::ConfigApprove,
            Self::CallerToken => AdminCommand::CallerToken,
            Self::Status => AdminCommand::Status,
            Self::Unlock => AdminCommand::Unlock,
            Self::Lock => AdminCommand::Lock,
            Self::Init { .. } => AdminCommand::Init,
            Self::Add { .. } | Self::AddOAuthClient { .. } => AdminCommand::Add,
            Self::List => AdminCommand::List,
            Self::Replace { .. } => AdminCommand::Replace,
            Self::Rm { .. } => AdminCommand::Rm,
            Self::RecoveryCheck => AdminCommand::RecoveryCheck,
            Self::RecoveryUnlock => AdminCommand::RecoveryUnlock,
            Self::RecipientList => AdminCommand::RecipientList,
            Self::RecipientAdd { .. } | Self::RecipientAddHostUnlock { .. } | Self::RecipientAddRecovery { .. } => {
                AdminCommand::RecipientAdd
            }
            Self::RecipientRemove { .. } => AdminCommand::RecipientRemove,
            Self::ApproverList => AdminCommand::ApproverList,
            Self::ApproverAdd { .. } => AdminCommand::ApproverAdd,
            Self::ApproverRemove { .. } => AdminCommand::ApproverRemove,
            Self::Export => AdminCommand::Export,
            Self::Import { .. } => AdminCommand::Import,
            Self::Reset => AdminCommand::Reset,
            Self::ForgetMachine { .. } => AdminCommand::ForgetMachine,
            Self::Login { .. } => AdminCommand::Login,
        }
    }
}

/// What an admin request asks the service to do; the value is the command ID on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdminCommand {
    /// `ping`.
    Ping = 1,
    /// `config approve`.
    ConfigApprove = 2,
    /// `caller-token`.
    CallerToken = 3,
    /// `status`.
    Status = 6,
    /// `unlock`.
    Unlock = 4,
    /// `lock`.
    Lock = 5,
    /// `init`.
    Init = 7,
    /// `add`.
    Add = 8,
    /// `list`.
    List = 9,
    /// `replace`.
    Replace = 10,
    /// `rm`.
    Rm = 11,
    /// `recovery check`.
    RecoveryCheck = 12,
    /// `recipient list`.
    RecipientList = 13,
    /// `recipient add`.
    RecipientAdd = 14,
    /// `recipient remove`.
    RecipientRemove = 15,
    /// `approver list`.
    ApproverList = 16,
    /// `approver add`.
    ApproverAdd = 17,
    /// `approver remove`.
    ApproverRemove = 18,
    /// `export`.
    Export = 19,
    /// `import`.
    Import = 20,
    /// `reset`.
    Reset = 21,
    /// `forget-machine`.
    ForgetMachine = 22,
    /// `login`.
    Login = 23,
    /// `unlock --recovery`.
    RecoveryUnlock = 24,
}

impl AdminCommand {
    /// Returns the command's name as the CLI spells it, for logs: for example `config approve`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::ConfigApprove => "config approve",
            Self::CallerToken => "caller-token",
            Self::Status => "status",
            Self::Unlock => "unlock",
            Self::Lock => "lock",
            Self::Init => "init",
            Self::Add => "add",
            Self::List => "list",
            Self::Replace => "replace",
            Self::Rm => "rm",
            Self::RecoveryCheck => "recovery check",
            Self::RecipientList => "recipient list",
            Self::RecipientAdd => "recipient add",
            Self::RecipientRemove => "recipient remove",
            Self::ApproverList => "approver list",
            Self::ApproverAdd => "approver add",
            Self::ApproverRemove => "approver remove",
            Self::Export => "export",
            Self::Import => "import",
            Self::Reset => "reset",
            Self::ForgetMachine => "forget-machine",
            Self::Login => "login",
            Self::RecoveryUnlock => "unlock --recovery",
        }
    }

    /// Returns the command's name in snake_case, as the `admin.command` audit event records it: for example
    /// `config_approve`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::ConfigApprove => "config_approve",
            Self::CallerToken => "caller_token",
            Self::Status => "status",
            Self::Unlock => "unlock",
            Self::Lock => "lock",
            Self::Init => "init",
            Self::Add => "add",
            Self::List => "list",
            Self::Replace => "replace",
            Self::Rm => "rm",
            Self::RecoveryCheck => "recovery_check",
            Self::RecipientList => "recipient_list",
            Self::RecipientAdd => "recipient_add",
            Self::RecipientRemove => "recipient_remove",
            Self::ApproverList => "approver_list",
            Self::ApproverAdd => "approver_add",
            Self::ApproverRemove => "approver_remove",
            Self::Export => "export",
            Self::Import => "import",
            Self::Reset => "reset",
            Self::ForgetMachine => "forget_machine",
            Self::Login => "login",
            Self::RecoveryUnlock => "recovery_unlock",
        }
    }

    /// Returns the admin operation class the state gate decides this command on; each command maps onto exactly one.
    pub const fn operation(self) -> AdminOperation {
        match self {
            Self::Ping => AdminOperation::Ping,
            Self::Status | Self::List => AdminOperation::Status,
            // A recovery unlock is offered exactly where `unlock` is: Locked only.
            Self::Unlock | Self::RecoveryUnlock => AdminOperation::Unlock,
            Self::Lock => AdminOperation::Lock,
            Self::ConfigApprove => AdminOperation::Approve,
            Self::CallerToken => AdminOperation::IssueCallerToken,
            // `import` runs where `init` does: a Locked service with no vault.
            Self::Init | Self::Import => AdminOperation::Initialize,
            Self::RecoveryCheck => AdminOperation::RecoveryCheck,
            Self::Reset => AdminOperation::Reset,
            Self::Add
            | Self::Replace
            | Self::Rm
            | Self::RecipientList
            | Self::RecipientAdd
            | Self::RecipientRemove
            | Self::ApproverList
            | Self::ApproverAdd
            | Self::ApproverRemove
            | Self::ForgetMachine
            | Self::Export
            | Self::Login => AdminOperation::VaultChange,
        }
    }
}

/// No command accepts an external signature ([spec §5][spec-5]): the service signs only the pending config of its own
/// approval transaction. The test lists every argument of every command through an exhaustive match, so a new command
/// does not compile until its arguments are listed and checked here.
///
/// [spec-5]: ../../../../design/iron-vault-specification.md#5-service-and-cli-separation-of-concerns
#[cfg(test)]
mod no_external_signatures {
    use super::{AdminCommand, FrameError, body, fields};

    /// Every argument `command` takes, by name.
    fn arguments(command: AdminCommand) -> &'static [&'static str] {
        match command {
            AdminCommand::Ping
            | AdminCommand::CallerToken
            | AdminCommand::Status
            | AdminCommand::Unlock
            | AdminCommand::Lock
            | AdminCommand::RecoveryCheck
            | AdminCommand::RecoveryUnlock
            | AdminCommand::RecipientList
            | AdminCommand::ApproverList
            | AdminCommand::Reset
            | AdminCommand::Export
            | AdminCommand::List => &[],
            AdminCommand::Init | AdminCommand::Import => &["host_unlock"],
            AdminCommand::ConfigApprove => &["config"],
            AdminCommand::Add => &["name", "kind", "origins", "definition"],
            AdminCommand::Replace => &["name", "kind", "origins"],
            AdminCommand::Rm => &["name"],
            AdminCommand::RecipientAdd => &["recipient", "label"],
            AdminCommand::RecipientRemove | AdminCommand::ForgetMachine => &["recipient"],
            AdminCommand::ApproverAdd => &["kind", "label"],
            AdminCommand::ApproverRemove => &["approver"],
            AdminCommand::Login => &["name", "client", "scopes", "origins", "account"],
        }
    }

    const COMMANDS: [AdminCommand; 24] = [
        AdminCommand::Ping,
        AdminCommand::ConfigApprove,
        AdminCommand::CallerToken,
        AdminCommand::Unlock,
        AdminCommand::Lock,
        AdminCommand::Status,
        AdminCommand::Init,
        AdminCommand::Add,
        AdminCommand::List,
        AdminCommand::Replace,
        AdminCommand::Rm,
        AdminCommand::RecoveryCheck,
        AdminCommand::RecipientList,
        AdminCommand::RecipientAdd,
        AdminCommand::RecipientRemove,
        AdminCommand::ApproverList,
        AdminCommand::ApproverAdd,
        AdminCommand::ApproverRemove,
        AdminCommand::Export,
        AdminCommand::Import,
        AdminCommand::Reset,
        AdminCommand::ForgetMachine,
        AdminCommand::Login,
        AdminCommand::RecoveryUnlock,
    ];

    #[test]
    fn every_command_the_decoder_knows_is_listed() {
        let known: Vec<u16> = (0..=u16::MAX)
            .filter(|id| {
                let mut request = Vec::new();
                fields::put(&mut request, body::TAG_COMMAND, &id.to_be_bytes());
                !matches!(body::decode_request(&request), Err(FrameError::UnknownCommand(_)))
            })
            .collect();
        assert_eq!(known, COMMANDS.map(|command| command as u16));
    }

    #[test]
    fn no_command_takes_a_signature_an_envelope_or_a_key() {
        COMMANDS.iter().flat_map(|command| arguments(*command)).for_each(|argument| {
            ["sig", "envelope", "key", "approval"]
                .iter()
                .for_each(|word| assert!(!argument.contains(word), "argument `{argument}` looks like {word}"));
        });
    }
}

/// The exact config bytes the owner proposes for approval, at most [`MAX_CONFIG_LEN`] long.
///
/// They are not secret, but they are never echoed in a diagnostic: `Debug` shows only their length.
#[derive(Clone, PartialEq, Eq)]
pub struct ProposedConfig(Vec<u8>);

impl ProposedConfig {
    /// Wraps `bytes`. Returns `None` if there are more than [`MAX_CONFIG_LEN`] of them.
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() <= MAX_CONFIG_LEN).then_some(Self(bytes))
    }

    /// Returns the bytes as proposed.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the bytes, for the approval transaction that keeps them as its one byte snapshot.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for ProposedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProposedConfig({} bytes)", self.0.len())
    }
}

/// The service asking the CLI to collect one value from the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prompt {
    /// The text the CLI shows the owner.
    pub label: String,
    /// `true` if and only if the value is secret, so the CLI turns terminal echo off while the owner types.
    pub secret: bool,
    /// `true` if and only if the CLI may answer with a [switch frame](Frame::Switch) instead of owner input, asking for
    /// the next approver ([approval signers: Switching](../../../../design/approval-signers.md#switching)). Set only when more than one
    /// method is left to ask: on an approver prompt when more than one approver can be asked, or on a migration
    /// authorization prompt when more than one source-owner method can be asked.
    pub switchable: bool,
}

/// The CLI's answer to a prompt: owner input, or a switch frame when the prompt was switchable.
#[derive(Debug)]
pub enum PromptAnswer {
    /// The value the owner gave.
    OwnerInput(OwnerInput),
    /// The owner asked for the next approver; nothing typed was sent.
    Switch,
}

/// Text the service needs the owner to read, such as an approval summary; it is never answered. Text longer than one
/// frame is sent as several notices ([`Notice::split`]), which the CLI shows one after another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// The text, continuing the previous notice's; `\n` ends a line.
    pub text: String,
}

/// The longest notice text: the body bound less one field header.
pub const MAX_NOTICE_LEN: usize = MAX_BODY_LEN - fields::FIELD_HEADER_LEN;

impl Notice {
    /// Splits `text` into notices that each fit one frame, cutting between UTF-8 characters and never truncating.
    pub fn split(text: &str) -> Vec<Self> {
        let mut rest = text;
        std::iter::from_fn(|| {
            (!rest.is_empty()).then(|| {
                let (head, tail) = rest.split_at(rest.floor_char_boundary(MAX_NOTICE_LEN));
                rest = tail;
                Self { text: head.to_owned() }
            })
        })
        .collect()
    }
}

/// The bytes the owner typed in answer to a prompt: a secret-bearing type ([secret handling](../../../../design/secret-handling.md)).
///
/// It has no `Clone`, `Display` or serde impl, and its `Debug` shows no byte, so the value cannot be copied, printed
/// or serialized by accident. Its buffer clears itself on drop.
pub struct OwnerInput(Zeroizing<Vec<u8>>);

impl OwnerInput {
    /// Wraps a value already held in a clearing buffer, so building one never leaves an unwiped copy.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// Returns the typed bytes, for the operation that turns them into its own secret type.
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    /// Reads the input as a vault passphrase, for `unlock` and the vault passphrase source-owner method. Returns `None`
    /// for empty or non-UTF-8 input, which cannot be the passphrase because it was sealed as non-empty text; both
    /// callers refuse `None` as a wrong passphrase. The input's buffer is cleared when it drops here.
    pub fn into_vault_passphrase(self) -> Option<Passphrase> {
        let text = std::str::from_utf8(self.expose_secret()).ok()?;
        Passphrase::new(SecretString::from(text)).ok()
    }
}

impl fmt::Debug for OwnerInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnerInput([REDACTED])")
    }
}

/// A secret value the service shows the owner once, received in a reveal frame: a secret-bearing type
/// ([secret handling](../../../../design/secret-handling.md)).
///
/// Like [`OwnerInput`], it has no `Clone`, `Display` or serde impl, its `Debug` shows no byte, and its buffer clears
/// itself on drop. The service never builds one: it encodes a reveal straight from the secret's own type with
/// [`encode_reveal`].
pub struct RevealedSecret(Zeroizing<Vec<u8>>);

impl RevealedSecret {
    /// Wraps a value already held in a clearing buffer, so building one never leaves an unwiped copy.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// Returns the value, for the owner console to show.
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RevealedSecret([REDACTED])")
    }
}

/// The final frame of an exchange. It holds a secret when it is `caller-token`'s result, so it is secret-bearing: it
/// has no `Clone`, `PartialEq` or `Display`, and its `Debug` shows no token byte, through [`CallerToken`]'s own.
#[derive(Debug)]
pub enum AdminResponse {
    /// The command completed, and it has no result.
    Success,
    /// `ping` completed: the service runs this deployment profile. Its protocol version is the frame header's.
    Ping {
        /// The service's deployment profile.
        profile: DeploymentProfile,
    },
    /// `status` completed. Boxed: the report is much larger than every other response.
    Status(Box<StatusReport>),
    /// `config approve` completed: the approved config is active.
    ConfigApprove(ApprovalResult),
    /// `lock` completed: the service is Locked.
    Lock {
        /// `true` if and only if every snapshot holding secrets was dropped within the lock drain. When `false`, a
        /// request that ignored its cancellation may still hold them, and the service has logged how many.
        cleared: bool,
        /// `true` if and only if the owner-lock file was written, so the lock survives a crash or restart. When `false`,
        /// the write failed or could not be confirmed, and a restart may undo the lock by host unlock.
        persisted: bool,
    },
    /// `unlock` completed: the vault is open and the service is Ready.
    Unlock {
        /// `true` if and only if the owner-lock file is gone. When `false`, its removal failed or could not be
        /// confirmed, and the next start may skip host unlock and go to Locked.
        owner_lock_removed: bool,
    },
    /// `unlock --recovery` completed: the vault is open with the recovery key, a new vault passphrase is in force and
    /// the service is Ready.
    RecoveryUnlock {
        /// `true` if and only if the owner-lock file is gone, as for [`Self::Unlock`].
        owner_lock_removed: bool,
        /// The ID in the manifest the recovery key opened.
        vault_id: VaultId,
        /// `true` if and only if the recovery check record was written. `false` means the write failed, though the key
        /// was proved.
        recorded: bool,
    },
    /// `list` completed.
    List {
        /// Every credential in the vault manifest, in name order; `None` while no vault is open.
        credentials: Option<Vec<CredentialStanding>>,
    },
    /// `recipient list` completed.
    RecipientList {
        /// Every enrolled recipient, in inventory order. Public keys and labels only.
        entries: Vec<RecipientEntry>,
    },
    /// `approver list` completed.
    ApproverList {
        /// Every pinned approver in approver order, the one that signed the active approval marked.
        entries: Vec<ApproverEntry>,
    },
    /// `recipient add` completed: the vault identity is wrapped for the new recipient too.
    RecipientAdd {
        /// The key now enrolled.
        recipient: RecipientKey,
        /// How many recipients the vault has now.
        recipients: u8,
    },
    /// `recipient remove` completed.
    RecipientRemove {
        /// How many recipients the vault has after the removal.
        recipients: u8,
    },
    /// `approver add` completed: the new approver is pinned.
    ApproverAdd {
        /// The new approver's ID.
        approver: ApproverId,
        /// How many approvers the vault pins now.
        approvers: u8,
    },
    /// `approver remove` completed: the approver is unpinned.
    ApproverRemove {
        /// How many approvers the vault pins now.
        approvers: u8,
    },
    /// `add` completed: the new credential record's ID.
    Add {
        /// The ID of the record the service wrote.
        record_id: RecordId,
    },
    /// `replace` completed: the ID of the record that replaced the old one. The old ID was shown in the summary.
    Replace {
        /// The ID of the record the service wrote.
        record_id: RecordId,
    },
    /// `caller-token` completed: a fresh caller token, shown to the owner once. The service keeps no copy.
    CallerToken {
        /// The new token.
        token: CallerToken,
    },
    /// `init` completed: the vault is written and its first approval committed; the service is still Locked.
    Init {
        /// The new vault's ID.
        vault_id: VaultId,
        /// The committed approval version, always 1.
        version: u64,
        /// The roles of the recipients the identity envelope was wrapped for: kinds, never keys.
        recipients: Vec<RecipientRole>,
    },
    /// `recovery check` completed: the key opens the vault.
    RecoveryCheck {
        /// The ID in the manifest the key opened.
        vault_id: VaultId,
        /// The check time, Unix seconds UTC, as written to the record.
        checked_at: u64,
        /// `true` if and only if the check record was written. `false` means the write failed, though the check passed.
        recorded: bool,
    },
    /// `export` completed: the bundle was sent as bundle data frames, the last of them the empty one.
    Export {
        /// The exported vault's ID.
        vault_id: VaultId,
        /// How many credential records the bundle carries.
        records: u64,
        /// The bundle's size, which the CLI checks against the bytes it received.
        bytes: u64,
    },
    /// `import` completed: the vault is written and its committed approval kept; the service is still Locked.
    Import(ImportResult),
    /// `reset` completed: the vault and the config are discarded and the service is Locked over a directory `init` can
    /// use.
    Reset {
        /// The vault ID that was confirmed; `None` when the confirmation was the state directory's path.
        vault_id: Option<VaultId>,
        /// How many store-owned files were removed.
        removed: u64,
        /// The foreign files left in the state directory, as escaped names; at most the first
        /// [`MAX_RESET_FOREIGN`], since the summary named them all.
        foreign: Vec<String>,
        /// `true` if and only if every snapshot was released within the lock drain and the vault identity was cleared.
        cleared: bool,
        /// `true` if and only if `reset.unfinished` was unlinked but the directory fsync failed, so it may come back
        /// after a power loss.
        finish_uncertain: bool,
    },
    /// `login` completed: the account record is written. The result names the account and the scopes, never a token,
    /// the code, the verifier or the client secret.
    Login(LoginResult),
    /// `forget-machine` completed: the key is not a recipient. The two facts the guidance is conditional on follow.
    ForgetMachine {
        /// Which part of the independence rule the inventory as it stands fails, as a sentence; `None` when it holds.
        independence: Option<String>,
        /// The recovery check record, as `status` reports it; a due reminder is the warning.
        recovery: RecoveryStatus,
    },
    /// The command failed. The message is the service's own text and never contains owner input.
    Error {
        /// The stable code scripts act on.
        code: ErrorCode,
        /// Text for the owner; it may change between releases.
        message: String,
    },
}

/// What a completed `config approve` reports. The full summary was shown as notices before the confirmation; the
/// result carries only its headline, whose size does not grow with the config's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalResult {
    /// The approval version committed.
    pub version: u64,
    /// The BLAKE2b-256 digest of the approved config.
    pub digest: [u8; 32],
    /// One line of counts per summary section.
    pub headline: String,
}

/// Formats a config digest as the owner reads it: `blake2b:` and 64 lowercase hex digits.
pub fn digest_text(digest: &[u8; 32]) -> String {
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("blake2b:{hex}")
}

/// The stable reason an admin response reports an error; the numbers are part of the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// The request frame's protocol version is not the service's.
    UnsupportedVersion = 1,
    /// The frame broke a rule of the protocol.
    MalformedFrame = 2,
    /// The command ID is not one the service knows.
    UnknownCommand = 3,
    /// A well-formed frame arrived out of turn in the exchange.
    UnexpectedFrame = 4,
    /// The connecting account is not an admin principal; nothing it sent was read.
    NotAdminPrincipal = 5,
    /// The service is already serving as many admin connections as it allows, or another operation holds the lock a
    /// command needs, or, for `import`, another import holds the import slot.
    Busy = 6,
    /// `config approve`: the proposed config fails parsing, validation or activation.
    ConfigInvalid = 7,
    /// `config approve`, `init`, `import`, `recipient add --recovery`: the owner declined at the confirmation prompt,
    /// which for the last three is the recovery key confirmation. `reset`: the typed confirmation does not match, or,
    /// with a vault file still there, the initialization state or the vault ID changed after the summary. With none
    /// left, it is [`NothingToReset`](Self::NothingToReset).
    Declined = 8,
    /// `config approve`, `replace`, `rm`, `recipient remove`, `approver add`, `approver remove`, `login`: owner presence
    /// failed.
    /// The approval passphrase did not open the approver key, the key it opened is not the asked approver's, or the TPM
    /// refused a TPM approver's PIN.
    ApprovalDenied = 9,
    /// `config approve`: the service cannot run an approval now; no version was reserved. `replace`, `rm`,
    /// `recipient remove`, `approver add`, `approver remove`, `login`: owner presence could not be checked, or a `lock`
    /// cancelled the change at its passphrase prompt; nothing was written.
    ApprovalUnavailable = 10,
    /// `config approve`: failed after reserving a version, before committing it; the version is consumed.
    ApprovalFailed = 11,
    /// `config approve`: committed, or possibly committed, but not active; the service is Unavailable. `replace`, `rm`,
    /// `login`: the change committed, but the config check after it left the service Unavailable.
    CommittedNotActive = 12,
    /// The command is not allowed in the service's current state; the message names the state. `export` needs Ready and
    /// `import` needs Locked.
    WrongState = 13,
    /// `unlock`: the vault passphrase was wrong. `recovery unlock`: the recovery key could not be shown to open this
    /// vault, which damage to a vault file can also cause, or it opens the vault but is not one of its recovery keys.
    UnlockDenied = 14,
    /// `unlock`, `recovery unlock`: the vault did not open, for a reason other than the passphrase or key, or a
    /// recovery unlock's write step failed and the message says which vault passphrase opens the vault now; the service
    /// stays Locked.
    UnlockFailed = 15,
    /// `unlock`, `recovery unlock`: the vault unlocked, but the config check left the service Unavailable; the message
    /// names the redacted reason.
    UnlockedUnavailable = 16,
    /// `init`, `import`: the directories hold an initialized vault, an unfinished reset (the message says to run
    /// `reset` again) or files the command did not write; nothing was changed. Raised after the reveal, the message
    /// says to discard the recovery key shown.
    AlreadyInitialized = 17,
    /// `init`, `approver add`, `export`, `import`, `recovery unlock`: a chosen passphrase, or the new TPM approval PIN
    /// of `approver add`, broke a rule; the message names the rule, never the input.
    PassphraseRejected = 18,
    /// `init`: nothing was written, because the initialization state or the service clock could not be read, the keys
    /// could not be generated, or the host unlock flag was set and the service has no host unlock identity to enrol; or
    /// a write failed, or the write's task ended without a result. The message names the cause or the step and, after a
    /// failed write or an ended task, says what to do with the recovery key shown.
    InitFailed = 19,
    /// `add`: the name is already in the manifest, healthy or damaged; `add` never overwrites. `login`: the name holds
    /// a record that is damaged or is not an OAuth account record, or was taken after its code was redeemed.
    NameTaken = 20,
    /// `add`, `replace`: the name, an origin or the material breaks its rule, or the record is too large to store.
    /// `add`: an OAuth client's provider definition breaks a rule. `rm`: the name breaks its rule. The message names the
    /// rule, never a typed byte. `replace`: the record is an OAuth account record that loaded. `login`: the name, a scope
    /// or an origin breaks its rule or the client's provider definition.
    CredentialInvalid = 21,
    /// `add`, `replace`, `rm`, `recipient add`, `recipient remove`, `login`: the vault write failed, or a check before
    /// it could not be made, as when `replace`, `rm` or a `login` over an account record cannot read the host's account
    /// list. `login`: the account record under the name changed during the login, or one appeared before its code was
    /// redeemed. `recipient list`, `recipient add`, `recipient remove`, `forget-machine`: the inventory check could not
    /// settle a staged recipient change, or did not finish. `approver add`, `approver remove`: the approval state did
    /// not read back before any prompt, or the approver change failed. When a change may have committed, the message
    /// says so.
    VaultWriteFailed = 22,
    /// `replace`, `rm`: the manifest holds no credential of that name.
    UnknownCredential = 23,
    /// `replace`, `rm`: a route of the active config uses the name and would not activate after the change, or the
    /// record is an OAuth account record's client record. The message names each route and, for `replace`, why, or the
    /// account record. `login`: a route that uses the account record would not activate with the requested origins.
    CredentialInUse = 24,
    /// `caller-token`: the operating system's random source failed, so no token was made. `login`: it failed while making
    /// the verifier or the state, before any notice.
    RandomSourceFailed = 25,
    /// `list`: the credential list does not fit one frame; the message names the count.
    ListTooLarge = 26,
    /// `unlock`, `recovery unlock`, `recovery check`, `init`, `import`: a protected install's memory is not locked, so
    /// the vault identity is not unwrapped, or for `init` and `import` not generated; the message names the memory-lock
    /// limit or the locking error.
    MemoryUnprotected = 27,
    /// `export`, `recipient add`: migration authorization was refused. The vault passphrase or TPM approval PIN was
    /// wrong, the envelopes it opened are not this vault's, or the authorization expired, was already used or is for
    /// another operation; nothing was exported or rewrapped.
    MigrationDenied = 28,
    /// `export`, `recipient add`: migration authorization could not be checked. An envelope could not be read or opened
    /// for a reason other than the passphrase, the TPM signing helper refused for a reason other than the PIN or a
    /// lockout, the random source failed, no source-owner method could be asked, or a `lock` cancelled the command at
    /// its authorization prompt (for `export`, also at either export passphrase prompt; for `recipient add --recovery`,
    /// also at the recovery key confirmation); nothing was exported or rewrapped.
    MigrationUnavailable = 29,
    /// `recovery check`, `recovery unlock`: the text is not an `AGE-SECRET-KEY-1...` recovery key; the message holds
    /// nothing typed.
    RecoveryKeyInvalid = 30,
    /// `recovery check`: the key could not be shown to open this vault, which damage to a vault file can also cause; the
    /// message is fixed.
    RecoveryCheckFailed = 31,
    /// `recovery check`: the vault is not Initialized, the system clock is outside the years 1970 to 9999, a file the
    /// check reads could not be read or is malformed, or the check did not finish, so the key was not judged.
    RecoveryCheckUnavailable = 32,
    /// `export`, `recipient add`: too many wrong vault passphrases in a row; the attempt limit refused the attempt
    /// before any prompt, and the message gives the whole seconds to wait; nothing was exported or rewrapped.
    MigrationRateLimited = 33,
    /// `unlock`: too many wrong vault passphrases, here or in migration authorization, so no prompt was sent.
    /// `recovery unlock`: too many recovery keys in a row could not be shown to open this vault, under an attempt limit
    /// of their own. The message gives the whole seconds to wait, and the service stays Locked.
    UnlockRateLimited = 34,
    /// `recipient add`, `recipient remove`, `forget-machine`: the key is not an `age1...` X25519 recipient key, or the
    /// label of `recipient add` breaks its rule; the message names the rule.
    RecipientInvalid = 35,
    /// `recipient add`: the key is already enrolled; nothing was changed.
    RecipientEnrolled = 36,
    /// `recipient remove`: no enrolled recipient has this key; nothing was changed.
    UnknownRecipient = 37,
    /// `recipient add`, `recipient remove`, `recovery unlock`: the set after the change would break the independence
    /// rule or hold more than 64 recipients; the message names which part; nothing was changed.
    RecipientSetInvalid = 38,
    /// `recipient list`, `recipient add`, `recipient remove`, `forget-machine`, `recovery unlock`: the inventory check
    /// found the recipient inventory missing or damaged; the message names the damage; nothing was changed.
    RecipientInventoryDamaged = 39,
    /// `approver add`: the label breaks its rule; `approver remove`: the ID is not a version 4 UUID. The message names
    /// the rule.
    ApproverInvalid = 40,
    /// `approver remove`: no pinned approver has this ID; nothing was changed.
    UnknownApprover = 41,
    /// `approver add`: 16 approvers are already pinned; `approver remove`: it is the last approver; `export`: no
    /// software approver is pinned. Nothing was changed.
    ApproverSetInvalid = 42,
    /// `approver remove`: this approver signed the active approval; the message says to approve the config with another
    /// approver first. Nothing was changed.
    ApproverInUse = 43,
    /// `approver add`: this install does not offer that signer kind, or cannot make that kind of signer now because the
    /// TPM signing helper refused, could not be reached or returned an unusable key; the message names the helper's
    /// status or what else went wrong; nothing was changed. A lockout is [`TpmLockedOut`](Self::TpmLockedOut).
    ApproverKindUnavailable = 44,
    /// `export`: the snapshot checks found damage before any prompt; or the snapshot or the transfer failed after the
    /// authorization was consumed, a transfer deadline passed, or a `lock` cancelled it between frames; the message
    /// names the step and, for a file, its name and the error kind; no bundle was completed.
    ExportFailed = 45,
    /// `import`: the bytes are not a migration bundle this version reads, exceed the size limit, or fail a check with the
    /// vault identity; the message names the rule or check, never a byte of the bundle; nothing was written.
    BundleInvalid = 46,
    /// `import`: the export passphrase does not open the exported identity envelope; nothing was written.
    ImportDenied = 47,
    /// `import`: nothing was written, because the initialization state or the service clock could not be read, the
    /// check of the bundle did not finish, or the host unlock flag was set and the service has no host unlock identity
    /// to enrol (raised before any prompt); or a write failed, or the write's task ended without a result. The message
    /// names the cause or the step and, after a failed write or an ended task, says to run `import` again and what to
    /// do with the recovery key shown.
    ImportFailed = 48,
    /// `reset`: the directories hold no vault file, so there is nothing to discard; the message says what to run next.
    NothingToReset = 49,
    /// `reset`: the directories could not be read, the vault ID could not be read and the state directory's path is not
    /// accepted in its place, or that path is not UTF-8, so nothing was removed; or writing `reset.unfinished` or a
    /// removal failed, and the message names the step and the file and says whether the vault is unchanged or the next
    /// `reset` resumes; or the task ended without a result, and the message says that the next `reset` resumes. When it
    /// may have stopped before `reset.unfinished` was durable, over an Initialized vault whose owner-lock file's write
    /// failed or could not be confirmed, the message ends by saying that a restart may open the vault through host unlock.
    ResetFailed = 50,
    /// `config approve`, `replace`, `rm`, `recipient remove`, `recipient add`, `approver add`, `approver remove`,
    /// `export` and `login`: the TPM is in dictionary-attack lockout, or the lockout reserve withheld the try. The message gives the
    /// whole seconds to wait; nothing was reserved, signed or changed.
    TpmLockedOut = 51,
    /// `forget-machine`: the key is still a recipient of the vault; the message names the key's role only, says to run
    /// `recipient remove` with the same key, and never repeats the key or the label. The inventory check may first have
    /// finished or discarded a staged recipient change; nothing else was changed.
    MachineNotForgotten = 52,
    /// The service decodes the command but this build does not carry it out; nothing was changed. No command answers
    /// it.
    NotImplemented = 53,
    /// `login`: the client name breaks its rule; or the client record does not exist, is damaged, is not an OAuth
    /// client record, could not be read, or changed before the code was redeemed. The message says which.
    ClientInvalid = 54,
    /// `login`: the pasted text is not an address at the client's redirect with exactly one `state` and one `code`, or
    /// one `error`; the message names the rule, never the text. There is no second try.
    AddressInvalid = 55,
    /// `login`: the pasted address's state is not this exchange's; nothing was redeemed, and there is no second try.
    StateMismatch = 56,
    /// `login`: the pasted address carries an `error`, so the provider granted nothing; the message is fixed and never
    /// repeats the pasted value.
    ConsentRefused = 57,
    /// `login`: the token request or the account request was not sent, failed or was refused, or the token response did
    /// not parse, has no refresh token or breaks an account record's rule. The message names the request (token or
    /// account) and the HTTP status, error kind or rule, never a response byte. A refusal with `invalid_grant` or
    /// `bad_refresh_token` names that code in fixed text the service picks, which is not a response byte; any other code
    /// is left out.
    ProviderRequestFailed = 58,
    /// `login`: by the definition's mechanism, the `id_token` is missing or does not verify an account, or the account
    /// response did not parse or does not verify one; or the wall clock could not be read to check an `id_token`'s
    /// expiry. The message names the check that failed.
    AccountUnverified = 59,
    /// `login`: the verified display name is not the requested account, ignoring ASCII case; the message names the
    /// verified display name.
    AccountMismatch = 60,
    /// `login`: the granted scopes lack a requested scope; the message names each missing scope.
    ScopesMissing = 61,
    /// `login`: another account record already holds the verified account with this client; the message names that
    /// record.
    AccountTaken = 62,
}

impl ErrorCode {
    /// Returns the code's name in the [admin protocol's error table][errors], for the CLI to show beside its number:
    /// for example `approval-denied`.
    ///
    /// [errors]: ../../../../design/admin-protocol.md#admin-response-error-kind-5
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnsupportedVersion => "unsupported-version",
            Self::MalformedFrame => "malformed-frame",
            Self::UnknownCommand => "unknown-command",
            Self::UnexpectedFrame => "unexpected-frame",
            Self::NotAdminPrincipal => "not-admin-principal",
            Self::Busy => "busy",
            Self::ConfigInvalid => "config-invalid",
            Self::Declined => "declined",
            Self::ApprovalDenied => "approval-denied",
            Self::ApprovalUnavailable => "approval-unavailable",
            Self::ApprovalFailed => "approval-failed",
            Self::CommittedNotActive => "committed-not-active",
            Self::WrongState => "wrong-state",
            Self::UnlockDenied => "unlock-denied",
            Self::UnlockFailed => "unlock-failed",
            Self::UnlockedUnavailable => "unlocked-unavailable",
            Self::AlreadyInitialized => "already-initialized",
            Self::PassphraseRejected => "passphrase-rejected",
            Self::InitFailed => "init-failed",
            Self::NameTaken => "name-taken",
            Self::CredentialInvalid => "credential-invalid",
            Self::VaultWriteFailed => "vault-write-failed",
            Self::UnknownCredential => "unknown-credential",
            Self::CredentialInUse => "credential-in-use",
            Self::RandomSourceFailed => "random-source-failed",
            Self::ListTooLarge => "list-too-large",
            Self::MemoryUnprotected => "memory-unprotected",
            Self::MigrationDenied => "migration-denied",
            Self::MigrationUnavailable => "migration-unavailable",
            Self::RecoveryKeyInvalid => "recovery-key-invalid",
            Self::RecoveryCheckFailed => "recovery-check-failed",
            Self::RecoveryCheckUnavailable => "recovery-check-unavailable",
            Self::MigrationRateLimited => "migration-rate-limited",
            Self::UnlockRateLimited => "unlock-rate-limited",
            Self::RecipientInvalid => "recipient-invalid",
            Self::RecipientEnrolled => "recipient-enrolled",
            Self::UnknownRecipient => "unknown-recipient",
            Self::RecipientSetInvalid => "recipient-set-invalid",
            Self::RecipientInventoryDamaged => "recipient-inventory-damaged",
            Self::ApproverInvalid => "approver-invalid",
            Self::UnknownApprover => "unknown-approver",
            Self::ApproverSetInvalid => "approver-set-invalid",
            Self::ApproverInUse => "approver-in-use",
            Self::ApproverKindUnavailable => "approver-kind-unavailable",
            Self::ExportFailed => "export-failed",
            Self::BundleInvalid => "bundle-invalid",
            Self::ImportDenied => "import-denied",
            Self::ImportFailed => "import-failed",
            Self::NothingToReset => "nothing-to-reset",
            Self::ResetFailed => "reset-failed",
            Self::TpmLockedOut => "tpm-locked-out",
            Self::MachineNotForgotten => "machine-not-forgotten",
            Self::NotImplemented => "not-implemented",
            Self::ClientInvalid => "client-invalid",
            Self::AddressInvalid => "address-invalid",
            Self::StateMismatch => "state-mismatch",
            Self::ConsentRefused => "consent-refused",
            Self::ProviderRequestFailed => "provider-request-failed",
            Self::AccountUnverified => "account-unverified",
            Self::AccountMismatch => "account-mismatch",
            Self::ScopesMissing => "scopes-missing",
            Self::AccountTaken => "account-taken",
        }
    }

    /// Returns the code the service answers a frame it could not decode with.
    pub const fn for_frame_error(error: FrameError) -> Self {
        match error {
            FrameError::UnsupportedVersion(_) => Self::UnsupportedVersion,
            FrameError::UnknownCommand(_) => Self::UnknownCommand,
            _ => Self::MalformedFrame,
        }
    }
}

/// One message of the admin protocol. It holds a secret when it is an owner-input or a reveal frame, or `caller-token`'s
/// result, so it is secret-bearing and has no `Clone`.
#[derive(Debug)]
pub enum Frame {
    /// Kind 1, CLI to service.
    Request(AdminRequest),
    /// Kind 2, service to CLI.
    Prompt(Prompt),
    /// Kind 3, CLI to service.
    OwnerInput(OwnerInput),
    /// Kind 4 (success) or 5 (error), service to CLI.
    Response(AdminResponse),
    /// Kind 6, service to CLI.
    Notice(Notice),
    /// Kind 7, service to CLI.
    Reveal(RevealedSecret),
    /// Kind 8, CLI to service: the answer to a switchable prompt that asks for the next approver. Its body is empty.
    Switch,
    /// Kind 9, either way: a piece of a migration bundle, service to CLI for `export` and CLI to service for `import`.
    BundleData(BundleChunk),
}

/// What [`decode`] found at the start of its input.
#[derive(Debug)]
pub enum Decoded {
    /// A whole frame, and how many input bytes it used; any bytes after those belong to the next frame.
    Frame {
        /// The decoded frame.
        frame: Frame,
        /// The frame's encoded length.
        used: usize,
    },
    /// The input is a valid but incomplete prefix: at least this many more bytes are needed to make progress.
    NeedMore(usize),
}

/// Why a frame could not be encoded or decoded. Variants name protocol numbers, never body bytes, so no error can
/// carry owner input into a log or a response message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum FrameError {
    /// The frame's protocol version is not [`PROTOCOL_VERSION`].
    #[error("unsupported admin protocol version {0}; this side speaks version {PROTOCOL_VERSION}")]
    UnsupportedVersion(u16),
    /// The frame kind is not one this version defines.
    #[error("unknown admin frame kind {0}")]
    UnknownKind(u8),
    /// The body is longer than [`MAX_BODY_LEN`].
    #[error("admin frame body is longer than {MAX_BODY_LEN} bytes")]
    BodyTooLong,
    /// A field's header or value runs past the end of the body.
    #[error("admin frame field runs past the end of the body")]
    TruncatedField,
    /// A tag appears twice.
    #[error("admin frame field tag {0} is repeated")]
    DuplicateTag(u16),
    /// A tag is lower than the one before it.
    #[error("admin frame field tag {0} is out of order")]
    TagOutOfOrder(u16),
    /// A tag this frame kind does not define.
    #[error("unknown admin frame field tag {0}")]
    UnknownTag(u16),
    /// A field this frame kind requires is absent.
    #[error("admin frame field tag {0} is missing")]
    MissingField(u16),
    /// A fixed-width field has the wrong length, or a flag is neither 0 nor 1.
    #[error("admin frame field tag {0} has an invalid value")]
    InvalidValue(u16),
    /// A text field is not UTF-8.
    #[error("admin frame field tag {0} is not UTF-8")]
    InvalidUtf8(u16),
    /// The command ID is not one this version defines, or a success body names a command without a result. It is
    /// reported only for a body that parses as fields and starts with a command ID; any other body gives its own error.
    #[error("unknown admin command {0}")]
    UnknownCommand(u16),
    /// The error code is not one this version defines.
    #[error("unknown admin error code {0}")]
    UnknownErrorCode(u16),
    /// A frame of this kind, which must carry a value, has an empty body.
    #[error("admin frame kind {0} has an empty body")]
    EmptyBody(u8),
    /// A frame of this kind, which carries nothing, has a body.
    #[error("admin frame kind {0} must have an empty body")]
    UnexpectedBody(u8),
}

/// The frame kind byte, which selects how the body is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameKind {
    Request = 1,
    Prompt = 2,
    OwnerInput = 3,
    Success = 4,
    Error = 5,
    Notice = 6,
    Reveal = 7,
    Switch = 8,
    BundleData = 9,
}

impl FrameKind {
    fn from_byte(byte: u8) -> Result<Self, FrameError> {
        [
            Self::Request,
            Self::Prompt,
            Self::OwnerInput,
            Self::Success,
            Self::Error,
            Self::Notice,
            Self::Reveal,
            Self::Switch,
            Self::BundleData,
        ]
        .into_iter()
        .find(|kind| *kind as u8 == byte)
        .ok_or(FrameError::UnknownKind(byte))
    }
}

/// Appends `frame`'s one encoding to `out`. A caller sending owner input, a reveal or `caller-token`'s result passes a
/// clearing buffer, because the encoding holds the value. `out` is grown once, before writing, so no partial copy is
/// left behind in a freed allocation.
pub fn encode(frame: &Frame, out: &mut Vec<u8>) -> Result<(), FrameError> {
    match frame {
        Frame::Request(request) => put_frame(out, FrameKind::Request, &body::encode_request(request)?),
        Frame::Prompt(prompt) => put_frame(out, FrameKind::Prompt, &body::encode_prompt(prompt)),
        Frame::OwnerInput(input) => put_frame(out, FrameKind::OwnerInput, input.expose_secret()),
        Frame::Response(AdminResponse::Success) => put_frame(out, FrameKind::Success, &[]),
        Frame::Response(AdminResponse::Ping { profile }) => put_frame(out, FrameKind::Success, &body::encode_ping_result(*profile)),
        Frame::Response(AdminResponse::Status(report)) => put_frame(out, FrameKind::Success, &body::encode_status_result(report)),
        Frame::Response(AdminResponse::Lock { cleared, persisted }) => {
            put_frame(out, FrameKind::Success, &body::encode_lock_result(*cleared, *persisted))
        }
        Frame::Response(AdminResponse::Unlock { owner_lock_removed }) => {
            put_frame(out, FrameKind::Success, &body::encode_unlock_result(*owner_lock_removed))
        }
        Frame::Response(AdminResponse::RecoveryUnlock {
            owner_lock_removed,
            vault_id,
            recorded,
        }) => put_frame(
            out,
            FrameKind::Success,
            &body::encode_recovery_unlock_result(*owner_lock_removed, *vault_id, *recorded),
        ),
        Frame::Response(AdminResponse::List { credentials }) => {
            put_frame(out, FrameKind::Success, &body::encode_list_result(credentials.as_deref())?)
        }
        Frame::Response(AdminResponse::RecipientList { entries }) => {
            put_frame(out, FrameKind::Success, &body::encode_recipient_list_result(entries)?)
        }
        Frame::Response(AdminResponse::ApproverList { entries }) => {
            put_frame(out, FrameKind::Success, &body::encode_approver_list_result(entries)?)
        }
        Frame::Response(AdminResponse::RecipientAdd { recipient, recipients }) => {
            put_frame(out, FrameKind::Success, &body::encode_recipient_add_result(recipient, *recipients))
        }
        Frame::Response(AdminResponse::ApproverAdd { approver, approvers }) => {
            put_frame(out, FrameKind::Success, &body::encode_approver_add_result(*approver, *approvers))
        }
        Frame::Response(AdminResponse::ApproverRemove { approvers }) => {
            put_frame(out, FrameKind::Success, &body::encode_approver_remove_result(*approvers))
        }
        Frame::Response(AdminResponse::Reset {
            vault_id,
            removed,
            foreign,
            cleared,
            finish_uncertain,
        }) => put_frame(
            out,
            FrameKind::Success,
            &body::encode_reset_result(*vault_id, *removed, foreign, *cleared, *finish_uncertain),
        ),
        Frame::Response(AdminResponse::Export { vault_id, records, bytes }) => {
            put_frame(out, FrameKind::Success, &body::encode_export_result(*vault_id, *records, *bytes))
        }
        Frame::Response(AdminResponse::Import(result)) => put_frame(out, FrameKind::Success, &body::encode_import_result(result)),
        Frame::Response(AdminResponse::ForgetMachine { independence, recovery }) => put_frame(
            out,
            FrameKind::Success,
            &body::encode_forget_machine_result(independence.as_deref(), recovery),
        ),
        Frame::Response(AdminResponse::Login(result)) => put_frame(out, FrameKind::Success, &body::encode_login_result(result)?),
        Frame::Response(AdminResponse::RecipientRemove { recipients }) => {
            put_frame(out, FrameKind::Success, &body::encode_recipient_remove_result(*recipients))
        }
        Frame::Response(AdminResponse::Add { record_id }) => put_frame(out, FrameKind::Success, &body::encode_add_result(*record_id)),
        Frame::Response(AdminResponse::Replace { record_id }) => {
            put_frame(out, FrameKind::Success, &body::encode_replace_result(*record_id))
        }
        Frame::Response(AdminResponse::CallerToken { token }) => {
            put_frame(out, FrameKind::Success, &body::encode_caller_token_result(token))
        }
        Frame::Response(AdminResponse::Init {
            vault_id,
            version,
            recipients,
        }) => put_frame(out, FrameKind::Success, &body::encode_init_result(*vault_id, *version, recipients)),
        Frame::Response(AdminResponse::RecoveryCheck {
            vault_id,
            checked_at,
            recorded,
        }) => put_frame(
            out,
            FrameKind::Success,
            &body::encode_recovery_check_result(*vault_id, *checked_at, *recorded),
        ),
        Frame::Response(AdminResponse::ConfigApprove(result)) => put_frame(out, FrameKind::Success, &body::encode_approval_result(result)),
        Frame::Response(AdminResponse::Error { code, message }) => put_frame(out, FrameKind::Error, &body::encode_error(*code, message)),
        Frame::Notice(notice) => put_frame(out, FrameKind::Notice, &body::encode_notice(notice)),
        Frame::Reveal(secret) => encode_reveal(secret.expose_secret(), out),
        Frame::Switch => put_frame(out, FrameKind::Switch, &[]),
        Frame::BundleData(chunk) => encode_bundle_data(chunk.bytes(), out),
    }
}

/// Appends a bundle data frame carrying `bytes` to `out`. It takes the bytes rather than a [`Frame`], so the service sends
/// a bundle straight from its own buffer without a copy. An empty `bytes` is the frame that ends the bundle.
pub fn encode_bundle_data(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), FrameError> {
    put_frame(out, FrameKind::BundleData, bytes)
}

/// Appends a reveal frame carrying `value` to `out`, which holds the value afterwards, so the caller passes a clearing
/// buffer. It takes the bytes rather than a [`Frame`], so the service encodes straight from the secret's own type
/// without a second copy. An empty value is refused: a reveal always shows something.
pub fn encode_reveal(value: &[u8], out: &mut Vec<u8>) -> Result<(), FrameError> {
    if value.is_empty() {
        return Err(FrameError::EmptyBody(FrameKind::Reveal as u8));
    }
    put_frame(out, FrameKind::Reveal, value)
}

/// Reads the frame at the start of `bytes`: a whole frame and its length, a request for more bytes, or the first rule
/// the input breaks. The header is checked (version, then kind, then length) before any body byte is looked at.
pub fn decode(bytes: &[u8]) -> Result<Decoded, FrameError> {
    let Some(header) = bytes.first_chunk::<HEADER_LEN>() else {
        return Ok(Decoded::NeedMore(HEADER_LEN - bytes.len()));
    };
    let (kind, body_len) = read_header(header)?;
    let used = HEADER_LEN + body_len;
    let Some(body) = bytes.get(HEADER_LEN..used) else {
        return Ok(Decoded::NeedMore(used - bytes.len()));
    };
    let frame = match kind {
        FrameKind::Request => Frame::Request(body::decode_request(body)?),
        FrameKind::Prompt => Frame::Prompt(body::decode_prompt(body)?),
        // The one copy of the value: straight from the received bytes into its clearing buffer, sized exactly.
        FrameKind::OwnerInput => Frame::OwnerInput(OwnerInput::new(Zeroizing::new(body.to_vec()))),
        FrameKind::Success => Frame::Response(body::decode_success(body)?),
        FrameKind::Error => Frame::Response(body::decode_error(body)?),
        FrameKind::Notice => Frame::Notice(body::decode_notice(body)?),
        FrameKind::Reveal if body.is_empty() => return Err(FrameError::EmptyBody(FrameKind::Reveal as u8)),
        // As for owner input: one copy, straight into its clearing buffer.
        FrameKind::Reveal => Frame::Reveal(RevealedSecret::new(Zeroizing::new(body.to_vec()))),
        FrameKind::Switch if !body.is_empty() => return Err(FrameError::UnexpectedBody(FrameKind::Switch as u8)),
        FrameKind::Switch => Frame::Switch,
        FrameKind::BundleData => Frame::BundleData(BundleChunk::new(body.to_vec()).ok_or(FrameError::BodyTooLong)?),
    };
    Ok(Decoded::Frame { frame, used })
}

fn put_frame(out: &mut Vec<u8>, kind: FrameKind, body: &[u8]) -> Result<(), FrameError> {
    let len = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_BODY_LEN)
        .ok_or(FrameError::BodyTooLong)?;
    out.reserve(HEADER_LEN + body.len());
    out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    out.push(kind as u8);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

/// Reads the frame kind and body length after the version check, so a newer peer is told its version is unsupported
/// even when its kinds are unknown here.
fn read_header(header: &[u8; HEADER_LEN]) -> Result<(FrameKind, usize), FrameError> {
    let [v0, v1, kind, l0, l1, l2, l3] = *header;
    let version = u16::from_be_bytes([v0, v1]);
    if version != PROTOCOL_VERSION {
        return Err(FrameError::UnsupportedVersion(version));
    }
    let kind = FrameKind::from_byte(kind)?;
    let body_len = usize::try_from(u32::from_be_bytes([l0, l1, l2, l3]))
        .ok()
        .filter(|len| *len <= MAX_BODY_LEN)
        .ok_or(FrameError::BodyTooLong)?;
    Ok((kind, body_len))
}
