// SPDX-License-Identifier: MPL-2.0
//! What the config check learns about each credential and route beyond the policy: each credential's standing and each
//! route fault ([glossary: *Credential standing*, *Route fault*](../../../design/glossary.md#terms)). The status report
//! carries them, and the admin protocol encodes them; neither is defined there, so the domain does not depend on the
//! wire format.
//!
//! No type here can hold a secret value, a record digest or a CA's path, so a report built from them cannot leak one.
//! Permitted origins, and an OAuth record's account and client details, are held only for a record that loaded, and only
//! `list` sends them.

use iron_vault_kinds::{CredentialMaterial, RecordId, Scope};
use iron_vault_policy::{CredentialKind, CredentialName, Host, Port, Rotation, RouteName};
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
    /// The record's kind, permitted origins and any OAuth details. `None` for a damaged record, whose origins cannot be
    /// trusted, and in a status report decoded from its wire form, which leaves the summary out. The status report the
    /// service holds in memory keeps it. A record that needs login or is unusable loaded, so it has one.
    pub summary: Option<RecordSummary>,
}

/// What `list` shows of a record that loaded, beyond its name: the kind, the permitted origins and, for an OAuth record,
/// what tells the owner whose app or account it is; never material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSummary {
    /// The record's kind.
    pub kind: CredentialKind,
    /// The permitted origins in ascending order, at least one.
    pub origins: Vec<(Host, Port)>,
    /// What an OAuth client or account record adds; `None` for every other kind.
    pub oauth: Option<OAuthSummary>,
}

/// What `list` shows of an OAuth record beyond its kind and origins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthSummary {
    /// An OAuth client record.
    Client(ClientSummary),
    /// An OAuth account record.
    Account(AccountSummary),
}

/// What tells the owner whose app an OAuth client record is, and how its refresh behaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSummary {
    /// The host of the token endpoint the record's provider definition names.
    pub token_host: Host,
    /// Whether the provider rotates refresh tokens.
    pub rotation: Rotation,
}

/// Whose account an OAuth account record reaches, through which client, with which grant
/// ([oauth.md § Threats](../../../design/oauth.md#threats), under account substitution). The display name and issuer
/// are provider text: every renderer escapes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    /// The name of the client record the account names by record ID; `None` when the manifest lists no record with it.
    pub client: Option<CredentialName>,
    /// The verified account's display name.
    pub display_name: String,
    /// The verified account's issuer.
    pub issuer: String,
    /// The granted scopes, in ascending order; GitHub App user tokens grant none.
    pub scopes: Vec<Scope>,
}

impl RecordSummary {
    /// Summarizes a record that holds `material` and may reach `origins`. `client_name` names the record with a record
    /// ID, for an account record's client.
    pub fn of(
        material: &CredentialMaterial,
        origins: &PermittedOrigins,
        client_name: impl FnOnce(RecordId) -> Option<CredentialName>,
    ) -> Self {
        let oauth = match material {
            CredentialMaterial::OAuthClient(client) => Some(OAuthSummary::Client(ClientSummary {
                token_host: client.provider().token().origin().0,
                rotation: client.provider().rotation(),
            })),
            CredentialMaterial::OAuthAccount(account) => Some(OAuthSummary::Account(AccountSummary {
                client: client_name(account.client()),
                display_name: account.account().display_name().to_owned(),
                issuer: account.account().issuer().to_owned(),
                scopes: account.scopes().iter().cloned().collect(),
            })),
            _ => None,
        };
        Self {
            kind: material.kind(),
            origins: origins.iter().cloned().collect(),
            oauth,
        }
    }

    /// Returns the token endpoint's host of an OAuth client record, and `None` for every other kind.
    pub fn token_host(&self) -> Option<&Host> {
        match &self.oauth {
            Some(OAuthSummary::Client(client)) => Some(&client.token_host),
            _ => None,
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
