// SPDX-License-Identifier: MPL-2.0
//! Vault initialization at store level: the [write order](../../../design/vault-initialization.md#write-order), from
//! `init.unfinished` to committed approval version 1
//! ([spec §12](../../../design/iron-vault-specification.md#12-configuration-approval-and-reload),
//! [§13](../../../design/iron-vault-specification.md#13-vault-structure-and-durable-writes),
//! [§14](../../../design/iron-vault-specification.md#14-recipients-startup-and-memory),
//! [§16](../../../design/iron-vault-specification.md#16-administration-recovery-and-migration)).
//!
//! [`crate::InitializationState`] and the `init.unfinished` marker live in `initialization`; this module runs the steps
//! between writing the marker and removing it. Each numbered step's fsyncs succeed before the next starts, and a failed
//! one stops the run, except in step 8: the approval transaction settles a failed commit fsync with a second durable
//! write ([settling an uncertain commit](../../../design/config-approval.md#settling-an-uncertain-commit)) and passes
//! over a failed publish fsync, and the run goes on. The next run fsyncs both directories before it changes anything.
//! Right after a failure at steps 2 to 9 the vault reads Unfinished, with three exceptions. After
//! [`InitStateError::FinishUncertain`] it reads Initialized, but may read Unfinished after power loss. If step 9's
//! unlink fails and `init.unfinished` is not there, it can read Initialized. If a failed step 8 leaves
//! `config.toml.sig.staged` with no config file beside it, it reads Unrecognized, and `init` and `import` refuse it. A
//! failed discard or first marker write can leave Uninitialized or Unfinished. The next `init` or `import` discards an
//! Unfinished vault
//! ([vault initialization](../../../design/vault-initialization.md#discarding-an-unfinished-initialization)).
//!
//! The write order:
//!
//! ```text
//! step  InitStep            durable change
//! ────  ──────────────────  ──────────────────────────────────────────────────────────────────────────────
//!   -   Discard             an unfinished run's files, then init.unfinished; or a leftover recovery.toml and
//!                           locked-by-owner
//!   1   Begin               init.unfinished, unless the discard   a refused directory is unchanged
//!                           wrote it
//!   2   IdentityEnvelope    identity.age, then recipients.age     each recipient must unwrap the vault identity
//!   3   PassphraseEnvelope  operational.age
//!   4   ApproverKey         approver-<approver ID>.age
//!   5   Manifest            manifest.age
//!   6   ApprovalState       approval.age, then manifest.age
//!   7   OpenSigner          none                                  the approver key envelope opens as read back
//!   8   FirstApproval       config.toml.pending, approval.age,    the initial config approved as version 1
//!                           config.toml.sig.staged, approval.age,
//!                           config.toml, config.toml.sig
//!   9   Finish              init.unfinished removed               the commit point
//! ```

mod keys;
mod passphrases;
#[cfg(test)]
mod tests;

use std::fmt;

use thiserror::Error;

use crate::initialization::INITIAL_CONFIG;
use crate::passphrase::seal_at;
use crate::{
    AdmissionPaused, ApprovalError, ApprovalPassphrase, ApprovalState, ApprovalStorage, ApprovalVersion, ApproverId, ApproverLabel,
    ApproverPublicKey, BeginError, ConfigDigest, ConfigDirLock, Discarded, EnvelopeError, ErrorKindLabel, InitStateError,
    InitializationState, PASSPHRASE_WORK_FACTOR, Passphrase, PendingConfig, PinnedApprover, ReadError, RecipientIdentity, RecipientSet,
    RecipientSetError, SignError, SignerKind, SoftwareSigner, SoftwareSignerKey, StateDirLock, StoreFs, UtcSecond, Vault, VaultError,
    VaultId, VaultIdentity, WriteError, approval::seal_signer_key_at, begin_initialization, finish_initialization, open_signer_key,
    read_identity_envelope, read_signer_key, unwrap_identity, wrap_identity, write_identity_envelope, write_passphrase_envelope,
    write_signer_key,
};
use crate::{
    RecipientEntry, RecipientInventory, RecipientInventoryError, RecipientInventoryReadError, RecipientInventoryWriteError, RecipientLabel,
    RecipientLabelError, RecipientRole, envelope_digest, read_recipient_inventory, recipient_inventory::OPERATIONAL_LABEL,
    write_recipient_inventory,
};

pub use keys::{NewVaultKeys, SealingKeys};
pub use passphrases::{InitPassphrases, InitPassphrasesError, MIN_PASSPHRASE_CHARS, WhichPassphrase};

/// Names one step of the write order, or the discard of an unfinished vault that comes before step 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitStep {
    /// Removing the files an unfinished initialization or import wrote, then writing `init.unfinished`; or removing a
    /// leftover `recovery.toml` or `locked-by-owner` from an Uninitialized directory.
    Discard,
    /// Step 1: writing `init.unfinished` in an Uninitialized directory, or refusing a directory `init` must not write to.
    Begin,
    /// Step 2: writing `identity.age`, proving each recipient unwraps it, and writing `recipients.age`.
    IdentityEnvelope,
    /// Step 3: writing `operational.age`.
    PassphraseEnvelope,
    /// Step 4: writing the approver key envelope, `approver-<approver ID>.age`.
    ApproverKey,
    /// Step 5: creating the vault's manifest, `manifest.age`.
    Manifest,
    /// Step 6: creating the approval state, `approval.age`, and recording it in the manifest.
    ApprovalState,
    /// Step 7: opening the approver key envelope as read back.
    OpenSigner,
    /// Step 8: approving the initial config as version 1.
    FirstApproval,
    /// Step 9: removing `init.unfinished`, the commit point.
    Finish,
}

impl InitStep {
    /// Returns the step's number in the write order, or `None` for the discard.
    pub fn number(self) -> Option<u8> {
        match self {
            Self::Discard => None,
            Self::Begin => Some(1),
            Self::IdentityEnvelope => Some(2),
            Self::PassphraseEnvelope => Some(3),
            Self::ApproverKey => Some(4),
            Self::Manifest => Some(5),
            Self::ApprovalState => Some(6),
            Self::OpenSigner => Some(7),
            Self::FirstApproval => Some(8),
            Self::Finish => Some(9),
        }
    }
}

impl fmt::Display for InitStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            Self::Discard => "discarding the unfinished vault, a leftover recovery check record or a stale owner-lock file",
            Self::Begin => "writing init.unfinished",
            Self::IdentityEnvelope => "writing and checking the identity envelope and the recipient inventory",
            Self::PassphraseEnvelope => "writing the passphrase envelope",
            Self::ApproverKey => "writing the approver key envelope",
            Self::Manifest => "creating the manifest",
            Self::ApprovalState => "creating the approval state",
            Self::OpenSigner => "opening the approver key envelope",
            Self::FirstApproval => "approving the initial config",
            Self::Finish => "removing init.unfinished",
        };
        match self.number() {
            Some(n) => write!(f, "step {n}, {what}"),
            None => f.write_str(what),
        }
    }
}

/// A failed initialization: the step it failed at, why, and what its discard removed before the failure.
///
/// It carries no key material, passphrase text or config bytes, because none of its causes do. When the first approval
/// committed before the failure, [`InitError::approved`] reports it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("vault initialization failed at {step}: {cause}")]
pub struct InitError {
    step: InitStep,
    cause: InitFailure,
    discarded: Option<Box<Discarded>>,
    approved: Option<Box<FirstApproval>>,
}

impl InitError {
    /// Creates a failure at `step` for `cause`, with nothing discarded, so the binary's tests can build each message.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(step: InitStep, cause: InitFailure) -> Self {
        Self {
            step,
            cause,
            discarded: None,
            approved: None,
        }
    }

    /// Returns the step that failed.
    pub fn step(&self) -> InitStep {
        self.step
    }

    /// Returns why it failed.
    pub fn cause(&self) -> &InitFailure {
        &self.cause
    }

    /// Returns what the discard removed, for the `vault.init-discarded` or `migration.import-discarded` audit event: all
    /// of it when a later step failed, what was removed before the failure when the discard itself failed part-way, and
    /// `None` when nothing was discarded.
    pub fn discarded(&self) -> Option<&Discarded> {
        self.discarded.as_deref()
    }

    /// Returns step 8's outcome, set only when the first approval was committed and a later step failed. The caller
    /// records its audit events even though initialization did not finish.
    pub fn approved(&self) -> Option<&FirstApproval> {
        self.approved.as_deref()
    }
}

/// Says why a step of initialization failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InitFailure {
    /// Reading the initialization state, refusing it, discarding, or the marker's write or removal failed.
    /// At [`InitStep::Finish`] no cause proves that the marker is still there, so the outcome is unknown. After
    /// [`InitStateError::FinishUncertain`] the vault reads Initialized now and may read Unfinished after power loss.
    #[error(transparent)]
    State(#[from] InitStateError),
    /// The recipient keys do not form a recipient set.
    #[error(transparent)]
    Recipients(#[from] RecipientSetError),
    /// An envelope could not be sealed or opened.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// A state file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// A state file could not be read back.
    #[error(transparent)]
    Read(#[from] ReadError),
    /// The recipient inventory could not be built from the recipients.
    #[error(transparent)]
    Inventory(#[from] RecipientInventoryError),
    /// The recipient inventory could not be written.
    #[error(transparent)]
    InventoryWrite(#[from] RecipientInventoryWriteError),
    /// The recipient inventory could not be read back.
    #[error(transparent)]
    InventoryRead(#[from] RecipientInventoryReadError),
    /// A default recipient or approver label broke the label rule.
    #[error(transparent)]
    DefaultLabel(#[from] RecipientLabelError),
    /// The inventory as read back names a recipient set other than the one the envelope was wrapped for.
    #[error("the recipient inventory as read back does not match the identity envelope")]
    InventoryMismatch,
    /// `identity.age` as read back unwraps to another identity than the one generated.
    #[error("the identity envelope as read back does not hold the generated vault identity")]
    IdentityMismatch,
    /// The approver key could not be sealed or opened.
    #[error(transparent)]
    Sign(#[from] SignError),
    /// The vault or its approval state could not be created.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// The approval transaction failed.
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    /// The approval committed a version other than 1, so the counters did not start at zero
    /// ([spec §12](../../../design/iron-vault-specification.md#12-configuration-approval-and-reload)).
    #[error("the first approval committed version {0}, not 1")]
    UnexpectedVersion(ApprovalVersion),
}

/// A vault initialized up to its commit point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitializedVault {
    /// The new vault's ID.
    pub vault_id: VaultId,
    /// The committed approval version, always 1.
    pub version: ApprovalVersion,
    /// The digest of the initial config that version 1 approves.
    pub digest: ConfigDigest,
    /// The kind of the directory fsync failure that made the first commit uncertain until it was settled, or `None`.
    pub commit_uncertain: Option<ErrorKindLabel>,
    /// The unfinished run discarded before step 1, for the `vault.init-discarded` or `migration.import-discarded`
    /// audit event.
    pub discarded: Option<Discarded>,
    /// The roles of the recipients enrolled, in enrolment order: operational, recovery, then host unlock if enrolled.
    /// Kinds, never keys.
    pub recipients: Vec<RecipientRole>,
}

impl InitializedVault {
    /// Returns the first approval's outcome, in the form an [`InitError`] that failed after it reports it.
    pub fn approved(&self) -> FirstApproval {
        FirstApproval {
            version: self.version,
            digest: self.digest,
            commit_uncertain: self.commit_uncertain.clone(),
        }
    }
}

/// Initializes a vault in the locked state and config directories: discards an unfinished vault, then runs
/// the write order from `init.unfinished` to its removal, approving the initial config as version 1.
///
/// The caller holds the service-wide lock, has revealed the recovery key and had the owner confirm saving it, and
/// passes the admission pause guard the approval's commit requires. Refusing the directories, or failing to read their
/// state, changes nothing. Right after a failure at steps 2 to 9 the vault reads Unfinished, with three exceptions.
/// After [`InitStateError::FinishUncertain`] it reads Initialized, but may read Unfinished after power loss. If step
/// 9's unlink fails and `init.unfinished` is not there, it can read Initialized. If a failed step 8 leaves
/// `config.toml.sig.staged` with no config file beside it, it reads Unrecognized, and `init` and `import` refuse it. A
/// failed discard or first marker write can leave Uninitialized or Unfinished. The next `init` or `import` discards an
/// Unfinished vault. Every key and both passphrases are dropped on return.
pub fn initialize<F: StoreFs>(
    state: &StateDirLock,
    config: &ConfigDirLock,
    fs: &F,
    keys: SealingKeys,
    passphrases: InitPassphrases,
    paused: &impl AdmissionPaused,
    enrolled_at: UtcSecond,
) -> Result<InitializedVault, InitError> {
    initialize_at(
        state,
        config,
        fs,
        (keys, passphrases),
        paused,
        (enrolled_at, PASSPHRASE_WORK_FACTOR),
    )
}

/// Does what [`initialize`] does, sealing both passphrase envelopes at work factor `log_n`, so tests do not spend
/// seconds in scrypt.
pub(crate) fn initialize_at<F: StoreFs>(
    state: &StateDirLock,
    config: &ConfigDirLock,
    fs: &F,
    (keys, passphrases): (SealingKeys, InitPassphrases),
    paused: &impl AdmissionPaused,
    (enrolled_at, log_n): (UtcSecond, u8),
) -> Result<InitializedVault, InitError> {
    let discarded = begin(state, config, fs)?;
    match write_vault(state, config, fs, (keys, passphrases), paused, (enrolled_at, log_n)) {
        Ok((vault_id, committed, recipients)) => Ok(InitializedVault {
            vault_id,
            recipients,
            version: committed.version,
            digest: committed.digest,
            commit_uncertain: committed.commit_uncertain,
            discarded,
        }),
        Err(error) => Err(InitError {
            discarded: discarded.map(Box::new),
            ..error
        }),
    }
}

/// Runs steps 2 to 9, once step 1 is durable, and returns the vault's ID and its first approval.
fn write_vault<F: StoreFs>(
    state: &StateDirLock,
    config: &ConfigDirLock,
    fs: &F,
    (keys, passphrases): (SealingKeys, InitPassphrases),
    paused: &impl AdmissionPaused,
    (enrolled_at, log_n): (UtcSecond, u8),
) -> Result<(VaultId, FirstApproval, Vec<RecipientRole>), InitError> {
    let SealingKeys {
        vault,
        vault_id,
        operational,
        recovery,
        host_unlock,
        signer,
        approver,
        approver_id,
    } = keys;
    let (passphrase, approval_passphrase) = passphrases.into_parts();
    let recipients = write_checked_identity(state, fs, (&vault, vault_id), (&operational, recovery, host_unlock), enrolled_at)
        .map_err(at(InitStep::IdentityEnvelope))?;
    seal_operational(state, fs, operational, passphrase, log_n).map_err(at(InitStep::PassphraseEnvelope))?;
    seal_approver(state, fs, (approver_id, signer), &approval_passphrase, log_n).map_err(at(InitStep::ApproverKey))?;
    let mut created = Vault::create_with_id(state, fs, vault, vault_id).map_err(at(InitStep::Manifest))?;
    let (mut approval, _) = pin_software_signer(approver_id, approver, enrolled_at)
        .and_then(|approver| Ok(created.create_approval_state(state, fs, approver)?))
        .map_err(at(InitStep::ApprovalState))?;
    let signer = open_signer(state, fs, (approver_id, approval_passphrase), &approval).map_err(at(InitStep::OpenSigner))?;
    let storage = ApprovalStorage {
        state_dir: state,
        config_dir: config,
        identity: created.identity(),
        fs,
    };
    let approved = approve_initial_config(&storage, &mut approval, signer, paused).map_err(at(InitStep::FirstApproval))?;
    finish_initialization(state, fs).map_err(|error| InitError {
        approved: Some(Box::new(approved.clone())),
        ..at(InitStep::Finish)(error)
    })?;
    Ok((created.manifest().vault_id(), approved, recipients))
}

/// Runs the discard and step 1. The state is read first only to name the step a failure belongs to: with the
/// service-wide lock held, nothing else changes it before `begin_initialization` reads it again.
fn begin(state: &StateDirLock, config: &ConfigDirLock, fs: &impl StoreFs) -> Result<Option<Discarded>, InitError> {
    let unfinished = matches!(
        InitializationState::read(state, config, fs).map_err(at(InitStep::Begin))?,
        InitializationState::Unfinished(_)
    );
    begin_initialization(state, config, fs).map_err(|BeginError { cause, discarded }| InitError {
        // Removing a leftover recovery check record or owner-lock file is part of the discard, and so is the marker write after
        // an unfinished run's files are removed. A marker write that fails from Uninitialized is `Begin`.
        step: if unfinished
            || matches!(
                cause,
                InitStateError::LeftoverRecoveryCheck(_) | InitStateError::LeftoverOwnerLock(_)
            ) {
            InitStep::Discard
        } else {
            InitStep::Begin
        },
        cause: cause.into(),
        discarded: discarded.map(Box::new),
        approved: None,
    })
}

/// One recipient `init` or `import` enrols: its identity, role and default label.
type Enrolment<'a> = (&'a RecipientIdentity, RecipientRole, &'static str);

/// Runs step 2, and import's step 6, and returns the roles enrolled.
///
/// Every recipient path is proved on the file as read back, before anything depends on it, while the recovery key the
/// owner saved still means nothing: each identity must unwrap the same vault identity. Then the recipient inventory is
/// written for the same keys and read back, so `recipients.age` exists from the moment the vault does. The recovery
/// and host unlock identities are dropped on return.
pub(crate) fn write_checked_identity(
    state: &StateDirLock,
    fs: &impl StoreFs,
    (vault, vault_id): (&VaultIdentity, VaultId),
    (operational, recovery, host_unlock): (&RecipientIdentity, RecipientIdentity, Option<RecipientIdentity>),
    enrolled_at: UtcSecond,
) -> Result<Vec<RecipientRole>, InitFailure> {
    let enrolments: Vec<Enrolment> = [
        Some((operational, RecipientRole::Operational, OPERATIONAL_LABEL)),
        Some((&recovery, RecipientRole::Recovery, "recovery key")),
        host_unlock.as_ref().map(|host| (host, RecipientRole::HostUnlock, "host unlock")),
    ]
    .into_iter()
    .flatten()
    .collect();
    let recipients = RecipientSet::new(enrolments.iter().map(|(identity, ..)| identity.recipient_key()))?;
    write_identity_envelope(state, fs, &wrap_identity(vault, &recipients)?)?;
    let envelope = read_identity_envelope(state, fs)?;
    enrolments.iter().try_for_each(
        |(identity, ..)| match unwrap_identity(&envelope, identity)?.public_key() == vault.public_key() {
            true => Ok(()),
            false => Err(InitFailure::IdentityMismatch),
        },
    )?;
    write_checked_inventory(state, fs, (vault, vault_id, &envelope), (&enrolments, &recipients), enrolled_at)?;
    Ok(enrolments.iter().map(|(_, role, _)| *role).collect())
}

/// Writes the recipient inventory for `enrolments` and reads it back, so `recipients.age` exists from the moment the
/// vault does.
fn write_checked_inventory(
    state: &StateDirLock,
    fs: &impl StoreFs,
    (vault, vault_id, envelope): (&VaultIdentity, VaultId, &[u8]),
    (enrolments, recipients): (&[Enrolment], &RecipientSet),
    enrolled_at: UtcSecond,
) -> Result<(), InitFailure> {
    let entries = enrolments
        .iter()
        .map(|(identity, role, label)| {
            Ok(RecipientEntry::new(
                identity.recipient_key(),
                *role,
                RecipientLabel::new(label)?,
                enrolled_at,
            ))
        })
        .collect::<Result<Vec<_>, InitFailure>>()?;
    let inventory = RecipientInventory::new(vault_id, envelope_digest(envelope), entries)?;
    write_recipient_inventory(state, fs, vault, &inventory)?;
    let read_back = read_recipient_inventory(state, fs, vault)?;
    match read_back == inventory && read_back.recipient_set() == *recipients {
        true => Ok(()),
        false => Err(InitFailure::InventoryMismatch),
    }
}

/// Runs step 3, and import's step 7. The operational identity and the vault passphrase are dropped on return.
pub(crate) fn seal_operational(
    state: &StateDirLock,
    fs: &impl StoreFs,
    operational: RecipientIdentity,
    passphrase: Passphrase,
    log_n: u8,
) -> Result<(), InitFailure> {
    Ok(write_passphrase_envelope(state, fs, &seal_at(&operational, &passphrase, log_n)?)?)
}

/// Runs step 4: writes the signer key under the approver ID it will be pinned with. The key is dropped on return.
fn seal_approver(
    state: &StateDirLock,
    fs: &impl StoreFs,
    (id, signer): (ApproverId, SoftwareSignerKey),
    passphrase: &ApprovalPassphrase,
    log_n: u8,
) -> Result<(), InitFailure> {
    Ok(write_signer_key(state, fs, id, &seal_signer_key_at(&signer, passphrase, log_n)?)?)
}

/// The label `init` pins the software signer under: the owner knows it as the approval passphrase.
pub const SOFTWARE_APPROVER_LABEL: &str = "approval passphrase";

/// Pins the software signer's public key as step 6 does: under the approver ID generated with the keys, the `software`
/// signer kind, the label the owner knows it by, and the initialization time.
fn pin_software_signer(id: ApproverId, key: ApproverPublicKey, enrolled_at: UtcSecond) -> Result<PinnedApprover, InitFailure> {
    let label = ApproverLabel::new(SOFTWARE_APPROVER_LABEL)?;
    // Pinning is the first step of creating the approval state, so a refused pin is that creation's failure.
    PinnedApprover::new(id, SignerKind::Software, key, label, enrolled_at).map_err(|error| VaultError::ApprovalState(error).into())
}

/// Runs step 7: proves the approver key envelope of `id` as written opens with the approval passphrase, which is
/// dropped on return.
fn open_signer(
    state: &StateDirLock,
    fs: &impl StoreFs,
    (id, passphrase): (ApproverId, ApprovalPassphrase),
    approval: &ApprovalState,
) -> Result<SoftwareSigner, InitFailure> {
    Ok(open_signer_key(
        &read_signer_key(state, fs, id)?,
        &passphrase,
        approval.approvers(),
    )?)
}

/// Records what step 8 committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstApproval {
    /// The committed version, always 1.
    pub version: ApprovalVersion,
    /// The digest of the initial config that version approves.
    pub digest: ConfigDigest,
    /// The kind of the directory fsync failure that made the commit uncertain until it was settled, or `None`.
    pub commit_uncertain: Option<ErrorKindLabel>,
}

/// Runs step 8: the approval transaction on the initial config, which a new vault's counters must commit as version 1.
/// The service records its audit events from what the store returns, as for any approval.
fn approve_initial_config<F: StoreFs>(
    storage: &ApprovalStorage<'_, F>,
    approval: &mut ApprovalState,
    signer: SoftwareSigner,
    paused: &impl AdmissionPaused,
) -> Result<FirstApproval, InitFailure> {
    let committed = PendingConfig::write(storage, INITIAL_CONFIG.to_vec())?
        .prepare(storage, approval, signer)?
        .commit(storage, paused)?;
    let version = committed.approval().version();
    if version != ApprovalVersion::FIRST {
        return Err(InitFailure::UnexpectedVersion(version));
    }
    Ok(FirstApproval {
        version,
        digest: ConfigDigest::of(INITIAL_CONFIG),
        commit_uncertain: committed.commit_uncertain().cloned(),
    })
}

fn at<E: Into<InitFailure>>(step: InitStep) -> impl FnOnce(E) -> InitError {
    move |error| InitError {
        step,
        cause: error.into(),
        discarded: None,
        approved: None,
    }
}
