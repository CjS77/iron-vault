// SPDX-License-Identifier: MPL-2.0
//! Parses and checks a provider definition: one OAuth provider described as data, in a TOML file
//! ([oauth.md § Provider definitions](../../../design/oauth.md#provider-definitions),
//! [glossary: *Provider definition*](../../../design/glossary.md#terms)).
//!
//! Enrolling a client reads the definition once, with [`ProviderDefinition::from_toml`], and seals its canonical form
//! ([`ProviderDefinition::to_canonical`]) into the OAuth client record. The store reads it back with
//! [`ProviderDefinition::from_canonical`], which refuses any other encoding and skips the public suffix check, so a
//! sealed definition doesn't change meaning when the built-in list does.

mod endpoint;
mod host_pattern;
mod mechanism;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use endpoint::{ProviderEndpoint, ProviderEndpointError, Redirect, RedirectError};
pub use host_pattern::{HostPattern, HostPatternError};
pub use mechanism::{AccountMechanism, ClientAuth, Revocation, Rotation, ScopeRequirement};

use crate::config::{Location, at, parse_failure};
use crate::display::{escaped, quoted};
use crate::host::Host;
use crate::port::Port;

/// The refresh margin a definition gets when it names none.
const DEFAULT_REFRESH_MARGIN_SECONDS: u32 = 300;
/// Under 30 seconds can't cover a slow token request; over 1800 would refresh Google's one-hour token before half its life.
const REFRESH_MARGIN_SECONDS: std::ops::RangeInclusive<u32> = 30..=1800;

/// Consent-URL parameters the service sets itself, which a definition's `authorize_params` must not replace.
const RESERVED_AUTHORIZE_PARAMS: [&str; 7] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
];

/// The definitions Iron Vault ships, by the name `--provider` gives them, so a Compose deployment needs no extra file.
const SHIPPED: [(&str, &str); 2] = [
    ("google", include_str!("../../../providers/google.toml")),
    ("github-app", include_str!("../../../providers/github-app.toml")),
];

/// One OAuth provider's endpoints, mechanisms, resource hosts and timing, valid on construction.
///
/// Every default is resolved when the definition is read, so the canonical form names every field and a sealed
/// definition never changes meaning when a default does. Field order is the canonical form's order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderDefinition {
    authorize: ProviderEndpoint,
    token: ProviderEndpoint,
    redirect: Redirect,
    authorize_params: BTreeMap<String, String>,
    scopes: ScopeRequirement,
    add_scopes: BTreeSet<String>,
    account: AccountMechanism,
    rotation: Rotation,
    client_auth: ClientAuth,
    revoke: Revocation,
    resource_hosts: BTreeSet<HostPattern>,
    min_retry_seconds: u32,
    refresh_margin_seconds: u32,
}

/// The definition as written: the same fields, with the optional ones still optional.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefinition {
    authorize: ProviderEndpoint,
    token: ProviderEndpoint,
    redirect: Option<Redirect>,
    #[serde(default)]
    authorize_params: BTreeMap<String, String>,
    scopes: ScopeRequirement,
    #[serde(default)]
    add_scopes: BTreeSet<String>,
    account: AccountMechanism,
    rotation: Rotation,
    client_auth: ClientAuth,
    revoke: Revocation,
    resource_hosts: BTreeSet<HostPattern>,
    min_retry_seconds: Option<u32>,
    refresh_margin_seconds: Option<u32>,
}

/// Why a provider definition was refused. Messages escape any text taken from the definition.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProviderDefinitionError {
    /// The text is not TOML, or a field is unknown, missing, of the wrong type, or breaks its own rule: an unknown
    /// mechanism, an endpoint, the redirect or a resource host pattern.
    #[error("{message}{}", at(.location.as_ref()))]
    Invalid {
        /// The parser's description, with control and non-ASCII characters escaped.
        message: String,
        /// The offending key or value, when the parser could place it.
        location: Option<Location>,
    },
    /// An `authorize_params` key, compared ignoring ASCII case, is one the service sets itself, so the definition could
    /// replace the state, the PKCE challenge or the redirect.
    #[error("authorize_params sets {key}, which the service sets itself")]
    ReservedAuthorizeParam {
        /// The key as written, quoted and escaped.
        key: String,
    },
    /// A resource host pattern is refused by [`HostPattern::names_public_suffix`]: its name is a public suffix, or it is
    /// a wildcard whose matches a wildcard rule on the list makes public suffixes.
    #[error("resource host {pattern} names a public suffix, whose subdomains belong to many owners")]
    PublicSuffix {
        /// The pattern.
        pattern: String,
    },
    /// `refresh_margin_seconds` is outside 30 to 1800.
    #[error("refresh_margin_seconds is {0}; it must be from 30 to 1800")]
    RefreshMargin(u32),
    /// A sealed definition is not in its one canonical form.
    #[error("the sealed provider definition is not in its canonical form")]
    NotCanonical,
    /// The definition could not be written as TOML.
    #[error("the provider definition cannot be written as TOML: {0}")]
    Encode(String),
}

/// Whether reading a definition checks its resource hosts against the built-in public suffix list.
#[derive(Clone, Copy)]
enum PublicSuffixCheck {
    Run,
    Skip,
}

impl ProviderDefinition {
    /// Reads a definition at enrollment, applying every rule, the public suffix check included.
    pub fn from_toml(text: &str) -> Result<Self, ProviderDefinitionError> {
        read(text, PublicSuffixCheck::Run)
    }

    /// Reads a definition sealed in a client record. It must be in its canonical form, and its resource hosts are not
    /// checked against the public suffix list again.
    pub fn from_canonical(text: &str) -> Result<Self, ProviderDefinitionError> {
        let definition = read(text, PublicSuffixCheck::Skip)?;
        match definition.to_canonical()? == text {
            true => Ok(definition),
            false => Err(ProviderDefinitionError::NotCanonical),
        }
    }

    /// The one encoding a client record seals: TOML naming every field, in a fixed order, with sets and maps sorted.
    pub fn to_canonical(&self) -> Result<String, ProviderDefinitionError> {
        toml::to_string(self).map_err(|e| ProviderDefinitionError::Encode(escaped(&e.to_string())))
    }

    /// The text of the shipped definition called `name`, such as `google` or `github-app`.
    pub fn shipped(name: &str) -> Option<&'static str> {
        SHIPPED.iter().find_map(|(shipped, text)| (*shipped == name).then_some(*text))
    }

    /// The names of the shipped definitions, in the order `--provider` lists them.
    pub fn shipped_names() -> impl Iterator<Item = &'static str> {
        SHIPPED.iter().map(|(name, _)| *name)
    }

    /// The authorization endpoint.
    pub fn authorize(&self) -> &ProviderEndpoint {
        &self.authorize
    }

    /// The token endpoint.
    pub fn token(&self) -> &ProviderEndpoint {
        &self.token
    }

    /// The loopback redirect.
    pub fn redirect(&self) -> Redirect {
        self.redirect
    }

    /// The fixed extra consent-URL parameters, sorted by key.
    pub fn authorize_params(&self) -> &BTreeMap<String, String> {
        &self.authorize_params
    }

    /// Whether login takes `--scope`.
    pub fn scopes(&self) -> ScopeRequirement {
        self.scopes
    }

    /// The scopes every login requests.
    pub fn add_scopes(&self) -> &BTreeSet<String> {
        &self.add_scopes
    }

    /// How login proves the account.
    pub fn account(&self) -> &AccountMechanism {
        &self.account
    }

    /// Whether the provider rotates refresh tokens.
    pub fn rotation(&self) -> Rotation {
        self.rotation
    }

    /// How the client authenticates.
    pub fn client_auth(&self) -> ClientAuth {
        self.client_auth
    }

    /// How a grant is revoked.
    pub fn revoke(&self) -> &Revocation {
        &self.revoke
    }

    /// The host patterns an account record's origins must match.
    pub fn resource_hosts(&self) -> &BTreeSet<HostPattern> {
        &self.resource_hosts
    }

    /// Returns `true` if and only if an account record may name `origin`: its host matches a resource host pattern.
    /// Patterns name hosts only, so any port is allowed.
    pub fn allows_resource_origin(&self, origin: &(Host, Port)) -> bool {
        self.resource_hosts.iter().any(|pattern| pattern.matches(&origin.0))
    }

    /// The origins of every endpoint the definition names: authorization, token, account and revocation. They become the
    /// client record's permitted origins.
    pub fn endpoint_origins(&self) -> BTreeSet<(Host, Port)> {
        let account = match &self.account {
            AccountMechanism::Userinfo { url, .. } => Some(url),
            AccountMechanism::IdToken { .. } => None,
        };
        let revoke = match &self.revoke {
            Revocation::Rfc7009 { url } => Some(url),
            Revocation::None {} => None,
        };
        [Some(&self.authorize), Some(&self.token), account, revoke]
            .into_iter()
            .flatten()
            .map(ProviderEndpoint::origin)
            .collect()
    }

    /// How much lifetime a token of `lifetime` must have left to be used without a refresh.
    ///
    /// For `never`, `refresh_margin_seconds` capped at half the lifetime, so a short-lived token doesn't refresh on every
    /// request. For `always`, the larger of the two, so a long admin prompt can't starve a rotating refresh of the lock.
    pub fn refresh_margin(&self, lifetime: Duration) -> Duration {
        let margin = Duration::from_secs(u64::from(self.refresh_margin_seconds));
        let half = lifetime / 2;
        match self.rotation {
            Rotation::Never => margin.min(half),
            Rotation::Always => margin.max(half),
        }
    }

    /// The minimum interval between the starts of two refresh attempts, whatever the first one's outcome.
    pub fn min_retry_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.min_retry_seconds))
    }
}

fn read(text: &str, suffixes: PublicSuffixCheck) -> Result<ProviderDefinition, ProviderDefinitionError> {
    let raw: RawDefinition = toml::from_str(text).map_err(|e| {
        let (message, location) = parse_failure(text, &e);
        ProviderDefinitionError::Invalid { message, location }
    })?;
    check_authorize_params(&raw.authorize_params)?;
    let refresh_margin_seconds = raw.refresh_margin_seconds.unwrap_or(DEFAULT_REFRESH_MARGIN_SECONDS);
    if !REFRESH_MARGIN_SECONDS.contains(&refresh_margin_seconds) {
        return Err(ProviderDefinitionError::RefreshMargin(refresh_margin_seconds));
    }
    if let PublicSuffixCheck::Run = suffixes {
        check_public_suffixes(&raw.resource_hosts)?;
    }
    Ok(ProviderDefinition {
        min_retry_seconds: raw.min_retry_seconds.unwrap_or(default_min_retry_seconds(raw.rotation)),
        refresh_margin_seconds,
        authorize: raw.authorize,
        token: raw.token,
        redirect: raw.redirect.unwrap_or_default(),
        authorize_params: raw.authorize_params,
        scopes: raw.scopes,
        add_scopes: raw.add_scopes,
        account: raw.account,
        rotation: raw.rotation,
        client_auth: raw.client_auth,
        revoke: raw.revoke,
        resource_hosts: raw.resource_hosts,
    })
}

/// A rotating refresh retires the token it spends, so its retries are spaced further apart.
fn default_min_retry_seconds(rotation: Rotation) -> u32 {
    match rotation {
        Rotation::Never => 60,
        Rotation::Always => 300,
    }
}

fn check_authorize_params(params: &BTreeMap<String, String>) -> Result<(), ProviderDefinitionError> {
    params
        .keys()
        .find(|key| RESERVED_AUTHORIZE_PARAMS.iter().any(|reserved| key.eq_ignore_ascii_case(reserved)))
        .map_or(Ok(()), |key| {
            Err(ProviderDefinitionError::ReservedAuthorizeParam { key: quoted(key) })
        })
}

fn check_public_suffixes(patterns: &BTreeSet<HostPattern>) -> Result<(), ProviderDefinitionError> {
    patterns
        .iter()
        .find(|pattern| pattern.names_public_suffix())
        .map_or(Ok(()), |pattern| {
            Err(ProviderDefinitionError::PublicSuffix {
                pattern: pattern.to_string(),
            })
        })
}
