// SPDX-License-Identifier: MPL-2.0
//! What the config check learns about each credential and route beyond the policy: each credential's standing and each
//! route fault ([glossary: *Credential standing*, *Route fault*](../../../design/glossary.md#terms)). The status report
//! carries them, and the admin protocol encodes them; neither is defined there, so the domain does not depend on the
//! wire format.
//!
//! No type here can hold a secret value, a record digest or a CA's path, so a report built from them cannot leak one.
//! Permitted origins are held only for a healthy record, and only `list` sends them.

use iron_vault_kinds::CredentialMaterial;
use iron_vault_policy::{CredentialKind, CredentialName, Host, Port, RouteName};
use iron_vault_store::{PermittedOrigins, RecordDamage};

/// One credential's standing and the routes it makes unavailable ([glossary: *Credential standing*](../../../design/glossary.md#terms)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialStanding {
    /// The credential's name.
    pub name: CredentialName,
    /// Whether its record loaded, is damaged, needs login or is unusable.
    pub standing: Standing,
    /// The routes that cannot serve because of it, in name order; never a route unavailable only through a route fault.
    pub unavailable_routes: Vec<RouteName>,
    /// The record's kind and permitted origins. `None` for a damaged record, whose origins cannot be trusted, and in a
    /// status report, whose wire form leaves them out. A record that needs login or is unusable loaded, so it has them.
    pub summary: Option<RecordSummary>,
}

/// What `list` shows of a healthy record beyond its name: the kind, the permitted origins and, for an OAuth client
/// record, its token endpoint's host; never material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSummary {
    /// The record's kind.
    pub kind: CredentialKind,
    /// The permitted origins in ascending order, at least one.
    pub origins: Vec<(Host, Port)>,
    /// The host of the token endpoint an OAuth client record's provider definition names, which tells the owner whose
    /// app it is; `None` for every other kind.
    pub token_host: Option<Host>,
}

impl RecordSummary {
    /// Summarizes a record that holds `material` and may reach `origins`.
    pub fn of(material: &CredentialMaterial, origins: &PermittedOrigins) -> Self {
        let token_host = match material {
            CredentialMaterial::OAuthClient(client) => Some(client.provider().token().origin().0),
            _ => None,
        };
        Self {
            kind: material.kind(),
            origins: origins.iter().cloned().collect(),
            token_host,
        }
    }
}

/// Whether a credential record can serve requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The record loaded.
    Healthy,
    /// The manifest lists the record but it did not load.
    Damaged(RecordDamage),
    /// The record loaded, but it is an OAuth account record holding no refresh token the service may use, so only a new
    /// login clears it ([glossary: *Needs login*](../../../design/glossary.md#terms)).
    NeedsLogin(NeedsLoginCause),
    /// The record loaded, but it is an OAuth account record that cannot serve because of what it names
    /// ([glossary: *Unusable account record*](../../../design/glossary.md#terms)).
    Unusable(UnusableCause),
}

impl Standing {
    /// Returns `true` if and only if the record loaded, so its kind and permitted origins can be trusted.
    pub fn loaded(self) -> bool {
        !matches!(self, Self::Damaged(_))
    }
}

/// Why an OAuth account record needs login ([oauth.md § Needs login](../../../design/oauth.md#needs-login)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NeedsLoginCause {
    /// The provider refused the refresh token.
    #[error("refused")]
    Refused,
    /// A rotating refresh may have reached the provider, so the refresh token on disk may already be retired. Trying it
    /// to find out could make the provider treat it as stolen.
    #[error("uncertain")]
    Uncertain,
}

/// Why an OAuth account record that loaded cannot serve ([oauth.md § Failures](../../../design/oauth.md#failures)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UnusableCause {
    /// The vault manifest lists no record under the client record ID the account names.
    #[error("client missing")]
    ClientMissing,
    /// The manifest lists the client record, but it did not load.
    #[error("client damaged")]
    ClientDamaged,
    /// The record under the client record ID loaded, but it is not an OAuth client record.
    #[error("not a client record")]
    NotAClient,
    /// One of the account's permitted origins matches none of the client definition's `resource_hosts`, so the client
    /// does not vouch for sending the account's access token there.
    #[error("origin outside resource hosts")]
    OriginOutsideResourceHosts,
}

/// A route unavailable for a cause of its own, which no credential standing explains
/// ([glossary: *Route fault*](../../../design/glossary.md#terms)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteFault {
    /// The route's name.
    pub name: RouteName,
    /// Why it is unavailable.
    pub kind: RouteFaultKind,
}

/// Why a route is unavailable, apart from its credential. It carries no path, PEM byte or load error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RouteFaultKind {
    /// The route's pinned CA could not be loaded.
    #[error("pinned CA unavailable")]
    PinnedCaUnavailable,
}
