// SPDX-License-Identifier: MPL-2.0
//! The config check: the work the service does in Checking ([spec §12][s12], [§15][s15], [Q-5][i22]).
//!
//! Every entry to Checking (an unlock, a reload, an approval's commit, a repair) calls [`open_and_check`], which opens a
//! new vault from the vault identity the service keeps and then runs [`check_config`], so they cannot disagree about
//! what a servable config is. The steps, and the failure and `503` category each one ends in:
//!
//! ```text
//! read the host's account list, afresh             CheckFailure::Config          policy invalid
//! open_and_check(identity)
//!   open the vault from the kept identity            CheckFailure::Vault           recovery needed
//!   open the approval state                          CheckFailure::ApprovalState   recovery needed
//!   check_config
//!     recover the committed config and signature     CheckFailure::Recovery        recovery needed, or policy invalid
//!     parse, validate and activate the config        CheckFailure::Config          policy invalid
//!     build the upstream clients                     CheckFailure::Config          policy invalid
//!     build the ServingSnapshot                      CheckFailure::Config          policy invalid
//! a step of Checking that ends without a result:
//!   this check                                       CheckFailure::Interrupted     recovery needed
//!   the listener rebuild, after this check passed    CheckFailure::Interrupted     recovery needed
//!   any other step of the task that runs Checking    CheckFailure::Interrupted     recovery needed
//! ```
//!
//! During an approval, the task that runs Checking is the transaction's task. The blocking task of the approval's commit
//! and publish is not one of these steps: when only that task is lost, the transaction's task reports
//! [`ActivationCause::CommitInterrupted`](crate::audit::ActivationCause::CommitInterrupted), also recovery needed, and no
//! [`CheckFailure`].
//!
//! The check recovers any committed transaction, parses, validates and activates the config the recovered pair holds,
//! and builds one [`ServingSnapshot`]. Any failure is a [`CheckFailure`] that names the safe state that follows and
//! carries nothing a `503` body or a status answer must not show. The check never writes the approval state.
//!
//! Recovery verifies the published pair against the committed approval and returns the config bytes as read back, so
//! the check parses exactly the bytes that verified and does not verify a second time.
//!
//! [s12]: ../../../design/iron-vault-specification.md#12-configuration-approval-and-reload
//! [s15]: ../../../design/iron-vault-specification.md#15-service-states-and-errors
//! [i22]: ../../../design/implementation-specification.md#22-product-decisions-and-resulting-behavior

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use iron_vault_policy::{
    AccountDirectory, ActivationError, ActivePolicy, ConfigError, CredentialName, ParsedConfig, RateLimiter, ValidatedConfig,
    ValidationError, activate,
};
use iron_vault_store::{
    ApprovalRecoveryError, ApprovalState, ApprovalStateError, ConfigDirLock, PublishedPairFault, RecordId, RecoveryFailure, StateDirLock,
    StoreFs, Vault, VaultError, VaultIdentity, recover_approval,
};

use crate::audit::config::{record_recovery, record_unverified_publish};
use crate::audit::corruption::open_vault;
use crate::audit::{AuditEvent, CheckFailed};
use crate::deployment::{AccountsUnreadable, DeploymentProfile};
use crate::service_catalog::ServiceCatalog;
use crate::service_state::{FailureReason, UnavailableReason};
use crate::serving_snapshot::{ServingSnapshot, SnapshotError};
use crate::standing::{CredentialStanding, RouteFault};
use crate::trusted_path::ExpectedOwner;
use crate::upstream::client::ClientBuildError;
use crate::upstream::clients::UpstreamClients;
#[cfg(any(test, feature = "test-support"))]
use crate::upstream::trust::{PinnedCaError, UpstreamTrust};

/// How the check builds the upstream clients of the snapshot.
#[derive(Debug, Clone)]
pub struct UpstreamSettings {
    /// The deployment profile, which decides how a pinned CA file's path is trusted.
    profile: DeploymentProfile,
    /// The owner a pinned CA file must have.
    owner: ExpectedOwner,
    /// What every pinned CA route gets instead of its file, for integration tests: a trust, or a load failure.
    #[cfg(any(test, feature = "test-support"))]
    pinned: Option<Result<UpstreamTrust, PinnedCaError>>,
    /// The test servers that stand in for named hosts, and the trust provider requests use, for integration tests.
    #[cfg(any(test, feature = "test-support"))]
    network: Option<TestNetwork>,
}

/// Named hosts that every client the check builds resolves to test servers, and the trust its provider client uses.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
struct TestNetwork {
    hosts: Vec<(String, std::net::SocketAddr)>,
    provider: UpstreamTrust,
}

impl UpstreamSettings {
    /// Creates settings that read each pinned CA file through its trusted-path rule for `profile` and `owner`.
    pub fn new(profile: DeploymentProfile, owner: ExpectedOwner) -> Self {
        Self {
            profile,
            owner,
            #[cfg(any(test, feature = "test-support"))]
            pinned: None,
            #[cfg(any(test, feature = "test-support"))]
            network: None,
        }
    }

    /// Gives every pinned CA route `trust` instead of reading its file, so integration tests can pin a test CA without
    /// a trusted path on disk. The `test-support` feature that exposes it is enabled only by this crate's own
    /// dev-dependency.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_pinned_trust(self, trust: UpstreamTrust) -> Self {
        Self {
            pinned: Some(Ok(trust)),
            ..self
        }
    }

    /// Fails every pinned CA route's load with `error` instead of reading its file, so tests can show a CA that does
    /// not load without one on disk.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_pinned_failure(self, error: PinnedCaError) -> Self {
        Self {
            pinned: Some(Err(error)),
            ..self
        }
    }

    /// Makes every client the check builds resolve each of `hosts` to its address, and send provider requests over
    /// `provider` in place of the built-in roots, so integration tests can serve a route and its OAuth provider from test
    /// servers under the real hosts' names, such as `gmail.googleapis.com`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_test_network(self, hosts: Vec<(String, std::net::SocketAddr)>, provider: UpstreamTrust) -> Self {
        Self {
            network: Some(TestNetwork { hosts, provider }),
            ..self
        }
    }

    pub(crate) fn clients(&self, policy: &ActivePolicy) -> Result<UpstreamClients, ClientBuildError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(network) = &self.network {
            let hosts: Vec<_> = network.hosts.iter().map(|(host, address)| (host.as_str(), *address)).collect();
            let load = |path: &std::path::Path| match &self.pinned {
                Some(pinned) => pinned.clone(),
                None => UpstreamTrust::pinned(path, self.profile, self.owner),
            };
            return UpstreamClients::for_tests(policy, load, &hosts, Some(&network.provider));
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(pinned) = &self.pinned {
            return UpstreamClients::with_pinned_loader(policy, |_| pinned.clone());
        }
        UpstreamClients::new(policy, self.profile, self.owner)
    }
}

/// Why the check did not produce a snapshot, or the one it produced could not be served.
///
/// `Display` is the fixed [`status`](Self::status) text. [`detail`](Self::detail) is for the owner's log only.
#[derive(Debug, thiserror::Error)]
pub enum CheckFailure {
    /// The vault could not be opened as a whole: its manifest or a shared state file is missing, forged or damaged.
    #[error("recovery needed: shared state damaged")]
    Vault(VaultError),
    /// The approval state could not be opened as a whole.
    #[error("recovery needed: shared state damaged")]
    ApprovalState(ApprovalStateError),
    /// Approval recovery refused: a config file cannot be read, a committed transaction cannot be completed, nothing is
    /// committed, or the published pair does not verify as the committed approval. The status text names an unreadable
    /// file's cause class, since the owner's fix is permissions or the disk and not the publish.
    #[error("{}", recovery_status(.0))]
    Recovery(ApprovalRecoveryError),
    /// The approved config cannot be served: it does not parse, validate or activate, the built-in upstream client cannot be
    /// built, its parts cannot form a snapshot, the host's account list cannot be read, or the log destination it chooses
    /// cannot be opened or verified.
    #[error("policy invalid: config invalid")]
    Config(InvalidConfig),
    /// A step of Checking ended without a result: its task panicked, or the runtime is shutting down. The step is the
    /// config check, the listener rebuild after a passed check, or any other step of the task that runs Checking. In an
    /// approval that is the transaction's task, not the blocking task of its commit and publish. The service fails
    /// closed. The vault may be sound, so the status says to start again, not to recover it. It says to restart because
    /// that works after every cause: systemd passes its sockets only at startup, so a lock and an unlock cannot bring
    /// back those a crashed rebuild closed.
    #[error("recovery needed: a step of Checking ended without a result; restart the service, then unlock it if it is Locked")]
    Interrupted,
}

/// Why a config whose approval verified is not servable.
#[derive(Debug, thiserror::Error)]
pub enum InvalidConfig {
    /// The document does not parse.
    #[error(transparent)]
    Parse(ConfigError),
    /// The sections contradict each other.
    #[error("{} validation errors", .0.len())]
    Validation(Vec<ValidationError>),
    /// The config cannot be activated against the vault and the host's accounts.
    #[error("{} activation errors", .0.len())]
    Activation(Vec<ActivationError>),
    /// The built-in upstream client cannot be built, so no route could be served.
    #[error(transparent)]
    Clients(ClientBuildError),
    /// The policy and the vault disagree about which routes are available.
    #[error(transparent)]
    Snapshot(SnapshotError),
    /// The log destination the config chooses cannot be opened or verified.
    #[error("the log destination is unusable")]
    LogDestination(UnusableLog),
    /// The host's account list could not be read, so no peer caller can be resolved. No earlier list stands in for
    /// it: a stale list could resolve a deleted account to a uid since given to another.
    #[error("the host's account list cannot be read")]
    Accounts(AccountsUnreadable),
}

/// A log destination the config check, or `config approve`'s pre-check, refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnusableLog {
    /// The destination in `log_destination`'s form: configuration the owner approved, recorded in a field of its own.
    pub destination: String,
    /// The fixed phrase of the check that refused it, which never holds the path.
    pub phrase: String,
}

/// Returns the status text for a recovery refusal. A file that cannot be read, before recovery or in the read-back after its
/// publish, gets its own text and no path; the `503` body is still the fixed `recovery needed`.
fn recovery_status(error: &ApprovalRecoveryError) -> &'static str {
    match error {
        ApprovalRecoveryError::Unreadable { .. }
        | ApprovalRecoveryError::PublishNotVerified {
            published: PublishedPairFault::Unreadable { .. },
            ..
        } => "recovery needed: a config file cannot be read (permissions or disk)",
        other => match other.failure() {
            RecoveryFailure::RecoveryNeeded => "recovery needed: committed approval cannot be published",
            RecoveryFailure::PolicyInvalid => "policy invalid: config approval does not verify",
        },
    }
}

impl CheckFailure {
    /// The failure reason the service state machine takes (`CheckFailed`).
    pub fn failure(&self) -> FailureReason {
        match self {
            Self::Vault(_) | Self::ApprovalState(_) | Self::Interrupted => FailureReason::RecoveryNeeded,
            Self::Recovery(error) => match error.failure() {
                RecoveryFailure::RecoveryNeeded => FailureReason::RecoveryNeeded,
                RecoveryFailure::PolicyInvalid => FailureReason::PolicyInvalid,
            },
            Self::Config(_) => FailureReason::PolicyInvalid,
        }
    }

    /// The reason a request listener gives with its `503`. A fixed category; it names nothing of the config.
    pub fn unavailable(&self) -> UnavailableReason {
        UnavailableReason::from_failure(self.failure())
    }

    /// The fixed status text: the `503` category and, after a colon, a broad category of failure. Several failures can
    /// share one text, so it need not say which part of the check failed; [`detail`](Self::detail) is more specific. Never
    /// names a config byte, a path or a secret.
    pub fn status(&self) -> String {
        self.to_string()
    }

    /// What the owner's log says: versions, route names and credential names, never config or signature bytes, URLs,
    /// paths or key material.
    pub fn detail(&self) -> String {
        match self {
            Self::Vault(error) => error.to_string(),
            Self::ApprovalState(error) => error.to_string(),
            Self::Recovery(error) => error.to_string(),
            Self::Config(invalid) => invalid.detail(),
            Self::Interrupted => "an approval's commit, the config check, or the entry to Ready with its listener rebuild \
                                  ended without a result; the vault may be sound"
                .to_owned(),
        }
    }

    /// The log destination that failed the check, when that is why it failed.
    pub fn log_destination(&self) -> Option<&str> {
        match self {
            Self::Config(InvalidConfig::LogDestination(unusable)) => Some(&unusable.destination),
            _ => None,
        }
    }

    /// The failure of a check that could not read the host's account list, logged as every check failure is.
    pub(crate) fn accounts_unreadable(error: AccountsUnreadable) -> Self {
        let failure = Self::Config(InvalidConfig::Accounts(error));
        log_failure(&failure);
        failure
    }

    /// The failure of a step of Checking that ended without a result, logged as every check failure is.
    pub(crate) fn interrupted() -> Self {
        let failure = Self::Interrupted;
        log_failure(&failure);
        failure
    }
}

impl InvalidConfig {
    /// What the owner's log and a `config-invalid` answer say: the rule broken and the configured names involved,
    /// never config bytes, URLs or paths.
    pub(crate) fn detail(&self) -> String {
        match self {
            Self::Parse(error) => parse_detail(error),
            Self::Validation(errors) => errors.iter().map(validation_detail).collect::<Vec<_>>().join("; "),
            Self::Activation(errors) => errors.iter().map(activation_detail).collect::<Vec<_>>().join("; "),
            Self::Clients(error) => error.to_string(),
            Self::Snapshot(error) => error.to_string(),
            Self::LogDestination(unusable) => unusable.phrase.clone(),
            Self::Accounts(error) => format!("the host's account list cannot be read: {}", error.kind),
        }
    }
}

/// Describes a parse error by position only: the parser's message may quote the offending value.
pub(crate) fn parse_detail(error: &ConfigError) -> String {
    match error {
        ConfigError::NotUtf8 { location } => format!("config is not valid UTF-8 at {location}"),
        ConfigError::MissingSchemaVersion { location } => format!("config has no schema_version at {location}"),
        ConfigError::UnsupportedSchemaVersion { version, location } => {
            format!("config schema_version {version} is unsupported at {location}")
        }
        ConfigError::Invalid { location, .. } => match location {
            Some(location) => format!("config is invalid at {location}"),
            None => "config is invalid".to_owned(),
        },
    }
}

/// Returns a validation error's message, except for the two that quote config content (an address and a path prefix).
/// `ListenerNeedsTls` keeps its address: it is re-rendered from a parsed `SocketAddr`, so it holds no config text.
fn validation_detail(error: &ValidationError) -> String {
    match error {
        ValidationError::UndedicatedAddress { caller, listener, .. } => {
            format!("caller {caller} needs listener {listener} to bind a dedicated address")
        }
        ValidationError::AmbiguousPrefix { route, other, .. } => format!("route {route} prefix overlaps route {other} prefix"),
        other => other.to_string(),
    }
}

/// Returns an activation error's message, except for the one that quotes the route's upstream.
fn activation_detail(error: &ActivationError) -> String {
    match error {
        ActivationError::OriginNotPermitted { route, credential, .. } => {
            format!("route {route} sends credential {credential} to an origin its record does not permit")
        }
        other => other.to_string(),
    }
}

/// What a passed check on a freshly opened vault yields.
#[derive(Debug)]
pub struct Checked {
    /// The snapshot to serve, which holds the vault.
    pub snapshot: ServingSnapshot,
    /// The vault's approval state.
    pub approval: ApprovalState,
    /// Each credential's standing, in name order; only the report of opening the vault knows it.
    pub credentials: Vec<CredentialStanding>,
    /// The record ID of each credential the manifest lists, damaged ones included.
    pub record_ids: BTreeMap<CredentialName, RecordId>,
    /// Each route fault, in name order.
    pub route_faults: Vec<RouteFault>,
}

/// Opens a new vault from `identity` and loads its approval state, then runs the config check, for a service entering
/// Checking.
///
/// Damaged shared state that keeps the vault or the approval state from opening is a check failure like any other
/// ([`CheckFailure::Vault`], [`CheckFailure::ApprovalState`]), logged the same way. On success the vault is in the
/// snapshot, and the approval state and each credential's standing (which only the open report knows) are returned
/// beside it. On failure all are dropped with the vault's decrypted records; the caller's reference to `identity`
/// stays, so the next check needs no new unlock.
///
/// `held_back` names the account records whose token slot holds its access token back
/// ([`SnapshotHolder::held_back`](crate::serving_snapshot::SnapshotHolder::held_back)): each stays usable with its
/// refresh marker set, so the slot's retried completion write can still store the refresh token only the slot holds.
pub fn open_and_check(
    state_dir: &StateDirLock,
    config_dir: &ConfigDirLock,
    fs: &impl StoreFs,
    identity: Arc<VaultIdentity>,
    accounts: &impl AccountDirectory,
    upstream: &UpstreamSettings,
    held_back: BTreeSet<RecordId>,
) -> Result<Checked, CheckFailure> {
    open_and_run(state_dir, config_dir, fs, identity, accounts, upstream, held_back).inspect_err(log_failure)
}

fn open_and_run(
    state_dir: &StateDirLock,
    config_dir: &ConfigDirLock,
    fs: &impl StoreFs,
    identity: Arc<VaultIdentity>,
    accounts: &impl AccountDirectory,
    upstream: &UpstreamSettings,
    held_back: BTreeSet<RecordId>,
) -> Result<Checked, CheckFailure> {
    let (vault, opened) = open_vault(state_dir, fs, identity).map_err(CheckFailure::Vault)?;
    let approval = vault.load_approval_state(state_dir, fs).map_err(CheckFailure::ApprovalState)?;
    let snapshot = run(config_dir, fs, vault, &approval, accounts, upstream, held_back)?;
    Ok(Checked {
        credentials: snapshot.credential_standings(&opened),
        record_ids: snapshot.record_ids(),
        route_faults: snapshot.route_faults(),
        snapshot,
        approval,
    })
}

/// Runs the config check and returns the snapshot to serve, or the failure that leaves the service Unavailable.
///
/// `vault` and `state` are the opened shared state; `config_dir` is the held config directory lock. A damaged or
/// needs-login credential record is not a failure: activation marks only its routes unavailable
/// ([§12](../../../design/iron-vault-specification.md#12-configuration-approval-and-reload)). Nor is a
/// pinned CA that fails to load: the routes that pin it are marked unavailable the same way, and logged. The vault moves
/// into the snapshot on success and is dropped on failure, so the next check opens it again. A failure is logged here at
/// WARN as `config.check-failed`, with its [`detail`](CheckFailure::detail). Opening the vault and the approval state
/// comes before this function; [`open_and_check`] logs a failure there the same way. No token slot holds an access token
/// back, so every marked record needs login.
pub fn check_config(
    config_dir: &ConfigDirLock,
    fs: &impl StoreFs,
    vault: Vault,
    state: &ApprovalState,
    accounts: &impl AccountDirectory,
    upstream: &UpstreamSettings,
) -> Result<ServingSnapshot, CheckFailure> {
    run(config_dir, fs, vault, state, accounts, upstream, BTreeSet::new()).inspect_err(log_failure)
}

fn log_failure(failure: &CheckFailure) {
    CheckFailed { failure }.emit();
}

fn run(
    config_dir: &ConfigDirLock,
    fs: &impl StoreFs,
    vault: Vault,
    state: &ApprovalState,
    accounts: &impl AccountDirectory,
    upstream: &UpstreamSettings,
    held_back: BTreeSet<RecordId>,
) -> Result<ServingSnapshot, CheckFailure> {
    let recovered = recover_approval(config_dir, fs, state)
        .inspect_err(record_unverified_publish)
        .map_err(CheckFailure::Recovery)?;
    record_recovery(&recovered);
    let catalog = ServiceCatalog::holding_back(&vault, &held_back);
    let policy = activate_config(recovered.published().config(), &catalog, accounts).map_err(CheckFailure::Config)?;
    let clients = upstream
        .clients(&policy)
        .map_err(|error| CheckFailure::Config(InvalidConfig::Clients(error)))?;
    let policy = clients.mark_unusable_routes(policy);
    let limiter = RateLimiter::new(&policy, Instant::now());
    ServingSnapshot::holding_back(policy, vault, clients, limiter, held_back)
        .map(|snapshot| snapshot.signed_by(recovered.published().approval().approver()))
        .map_err(|error| CheckFailure::Config(InvalidConfig::Snapshot(error)))
}

/// Parses `bytes` and validates its sections against each other, the part of the check that needs neither the vault nor
/// the host. `config approve`, the config check and `iron-vault config check` all start here, so they cannot disagree
/// about what a valid config is. Only [`InvalidConfig::Parse`] and [`InvalidConfig::Validation`] come back.
pub fn validate_config(bytes: &[u8]) -> Result<ValidatedConfig, InvalidConfig> {
    let parsed = ParsedConfig::from_toml(bytes).map_err(InvalidConfig::Parse)?;
    ValidatedConfig::try_from(parsed).map_err(InvalidConfig::Validation)
}

/// Parses, validates and activates `bytes` against `catalog`, the vault as the service serves it: a record that needs
/// login is unusable.
pub(crate) fn activate_config(
    bytes: &[u8],
    catalog: &ServiceCatalog<'_>,
    accounts: &impl AccountDirectory,
) -> Result<ActivePolicy, InvalidConfig> {
    activate(&validate_config(bytes)?, catalog, accounts).map_err(InvalidConfig::Activation)
}
