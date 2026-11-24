// SPDX-License-Identifier: MPL-2.0
//! OAuth material: the decrypted fields of an OAuth client record and an OAuth account record
//! ([oauth.md § Records](../../../design/oauth.md#records)).
//!
//! The client record holds one provider app; the account record holds one signed-in account and names its client by
//! record ID, never by name, so a name can't be rebound to another app. Neither holds an access token: that lives in
//! the service's token slot as an [`AccessToken`](crate::AccessToken). Every value here is valid on construction, and
//! every secret is a [`SecretString`], wiped on drop and redacted in `Debug`.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use iron_vault_policy::ProviderDefinition;
use secrecy::SecretString;

use crate::oauth_field::{MAX_TEXT_LEN, OAuthField, OAuthFieldError, check, checked_secret, checked_text};
use crate::record_id::RecordId;

/// An OAuth client record's material: one provider app's client ID and secret, and the provider definition sealed
/// with them at enrollment.
#[derive(Debug)]
pub struct OAuthClient {
    client_id: String,
    client_secret: SecretString,
    provider: ProviderDefinition,
}

/// An OAuth account record's material: one signed-in account's refresh token and what the provider said about it.
///
/// The record's permitted origins are not here: the store keeps them beside the material, as it does for every kind.
#[derive(Debug)]
pub struct OAuthAccount {
    refresh_token: SecretString,
    client: RecordId,
    scopes: BTreeSet<Scope>,
    account: VerifiedAccount,
    marker: RefreshMarker,
}

/// The provider account an OAuth account record belongs to, as the provider proved it at login: issuer, subject
/// identifier (Google `sub`, GitHub numeric `id`) and display name (Google `email`, GitHub `login`).
///
/// None of these is secret, so `Debug` shows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAccount {
    issuer: String,
    subject: String,
    display_name: String,
}

/// Whether a rotating refresh may be in flight for an account record
/// ([oauth.md § Rotating refresh](../../../design/oauth.md#rotating-refresh)).
///
/// The marker is set durably before a rotating refresh request is sent and cleared when the new refresh token is
/// written. A record found with it set may hold a refresh token the provider has already retired.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RefreshMarker {
    /// No rotating refresh is in flight.
    #[default]
    Clear,
    /// A rotating refresh request may have reached the provider.
    Set,
}

/// One granted scope, as the provider reported it: a scope token of
/// [RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3), printable ASCII without space, `"` or `\`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Scope(String);

impl OAuthClient {
    /// Builds the material, checking the client ID and secret; the definition was checked when it was parsed.
    pub fn new(client_id: String, client_secret: SecretString, provider: ProviderDefinition) -> Result<Self, OAuthFieldError> {
        Ok(Self {
            client_id: checked_text(OAuthField::ClientId, client_id)?,
            client_secret: checked_secret(OAuthField::ClientSecret, client_secret)?,
            provider,
        })
    }

    /// Returns the client ID, which the consent URL and token requests carry.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Returns the client secret, which only a provider request may carry.
    pub fn client_secret(&self) -> &SecretString {
        &self.client_secret
    }

    /// Returns the provider definition sealed at enrollment.
    pub fn provider(&self) -> &ProviderDefinition {
        &self.provider
    }
}

impl OAuthAccount {
    /// Builds the material, checking the refresh token; every other field is a value already checked.
    pub fn new(
        refresh_token: SecretString,
        client: RecordId,
        scopes: BTreeSet<Scope>,
        account: VerifiedAccount,
        marker: RefreshMarker,
    ) -> Result<Self, OAuthFieldError> {
        Ok(Self {
            refresh_token: checked_secret(OAuthField::RefreshToken, refresh_token)?,
            client,
            scopes,
            account,
            marker,
        })
    }

    /// Returns the refresh token.
    pub fn refresh_token(&self) -> &SecretString {
        &self.refresh_token
    }

    /// Returns the record ID of the OAuth client record this account signed in through.
    pub fn client(&self) -> RecordId {
        self.client
    }

    /// Returns the granted scopes, in order. GitHub App user tokens grant none, so the set may be empty.
    pub fn scopes(&self) -> &BTreeSet<Scope> {
        &self.scopes
    }

    /// Returns the verified account.
    pub fn account(&self) -> &VerifiedAccount {
        &self.account
    }

    /// Returns the refresh marker.
    pub fn marker(&self) -> RefreshMarker {
        self.marker
    }
}

impl VerifiedAccount {
    /// Builds the verified account, checking each field.
    pub fn new(issuer: String, subject: String, display_name: String) -> Result<Self, OAuthFieldError> {
        Ok(Self {
            issuer: checked_text(OAuthField::Issuer, issuer)?,
            subject: checked_text(OAuthField::Subject, subject)?,
            display_name: checked_text(OAuthField::DisplayName, display_name)?,
        })
    }

    /// Returns the issuer, such as `https://accounts.google.com`.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Returns the account's subject identifier at the issuer.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns the display name, which `--account` must match.
    pub fn display_name(&self) -> &str {
        &self.display_name
    }
}

impl Scope {
    /// Returns the scope as the provider reported it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Scope {
    type Error = OAuthFieldError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        check(OAuthField::Scope, &text, MAX_TEXT_LEN)?;
        match text.bytes().all(is_scope_byte) {
            true => Ok(Self(text)),
            false => Err(OAuthFieldError::ScopeChar),
        }
    }
}

impl FromStr for Scope {
    type Err = OAuthFieldError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::try_from(text.to_owned())
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `scope-token = 1*( %x21 / %x23-5B / %x5D-7E )` ([RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3)).
fn is_scope_byte(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x5B | 0x5D..=0x7E)
}
