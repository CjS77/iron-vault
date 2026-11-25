// SPDX-License-Identifier: MPL-2.0
//! Reads a token endpoint's answer to a code redemption or a refresh ([oauth.md § Login](../../../design/oauth.md#login)
//! step 4, [§ Refresh](../../../design/oauth.md#refresh), [§ Failures](../../../design/oauth.md#failures)).
//!
//! The body is untrusted provider JSON, at most [`MAX_RESPONSE_LEN`] bytes, which the caller holds in a clearing
//! buffer. Each token is read as a slice borrowed from that buffer and copied once, into a `SecretString`. A token the
//! JSON escapes would have to be unescaped into serde_json's scratch buffer, which is never wiped, so it is refused as
//! malformed; Google and GitHub write tokens in characters JSON doesn't escape. No error carries text from the body:
//! serde_json's own messages can quote a value, so they are dropped.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use secrecy::SecretString;
use serde::Deserialize;
use thiserror::Error;

use crate::oauth_field::{OAuthField, OAuthFieldError, checked_secret};
use crate::oauth_material::Scope;

/// The most bytes of a provider response the service reads: a token, account or revocation answer
/// ([oauth.md § Provider requests](../../../design/oauth.md#provider-requests)).
pub const MAX_RESPONSE_LEN: usize = 16 * 1024;

/// The longest `expires_in` accepted, 366 days. Google's tokens live an hour and GitHub's eight; the bound keeps a
/// provider's number from overflowing the `Instant` a token slot adds it to.
pub const MAX_EXPIRES_IN: u64 = 366 * 24 * 60 * 60;

/// The longest error code kept. RFC 6749's codes, and GitHub's, are under 40 bytes.
const MAX_ERROR_LEN: usize = 64;

/// A token endpoint's successful answer: the tokens it issued and what it granted.
///
/// Every token is a `SecretString`, wiped on drop and redacted in `Debug`.
#[derive(Debug)]
pub struct TokenResponse {
    access_token: SecretString,
    expires_in: Duration,
    refresh_token: Option<SecretString>,
    scope: Option<BTreeSet<Scope>>,
    id_token: Option<SecretString>,
}

/// The error code a provider answered with, in a token response or a pasted address
/// ([RFC 6749 §5.2](https://www.rfc-editor.org/rfc/rfc6749#section-5.2),
/// [§4.1.2.1](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// `invalid_grant`: the code or refresh token is invalid, expired or revoked.
    InvalidGrant,
    /// GitHub's `bad_refresh_token`, its answer for a refresh token it no longer accepts.
    BadRefreshToken,
    /// Any other code, such as `access_denied`. It holds only RFC 6749's error characters, so it is safe to show.
    Other(String),
    /// A code outside RFC 6749's error characters or longer than 64 bytes, which is not kept.
    Unreadable,
}

/// Why a token response was refused. No message carries text from the response.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TokenResponseError {
    /// The response is longer than [`MAX_RESPONSE_LEN`].
    #[error("the token response is longer than {MAX_RESPONSE_LEN} bytes")]
    TooLong,
    /// The response is not one JSON object of the expected field types, names a field twice, or escapes a token.
    #[error("the token response is not the JSON object a token endpoint sends")]
    Malformed,
    /// A required field is absent.
    #[error("the token response has no {0}")]
    Missing(&'static str),
    /// `expires_in` is 0 or above [`MAX_EXPIRES_IN`].
    #[error("the token response's expires_in is {0}; it must be from 1 to {MAX_EXPIRES_IN}")]
    ExpiresIn(u64),
    /// A token or scope breaks its field's rules.
    #[error("the token response's {0}")]
    Field(#[from] OAuthFieldError),
    /// The response has an `error` field, whatever its HTTP status: GitHub answers some errors with HTTP 200.
    #[error("the provider refused the request: {0}")]
    Refused(ProviderError),
}

/// The response as written. Tokens borrow from the body, so they are never copied outside a `SecretString`.
#[derive(Deserialize)]
struct RawTokenResponse<'a> {
    error: Option<Cow<'a, str>>,
    access_token: Option<&'a str>,
    expires_in: Option<u64>,
    refresh_token: Option<&'a str>,
    scope: Option<Cow<'a, str>>,
    id_token: Option<&'a str>,
}

impl TokenResponse {
    /// Reads a token endpoint's response body. Any `error` field makes it a [`TokenResponseError::Refused`], whatever
    /// else the body holds.
    pub fn parse(body: &[u8]) -> Result<Self, TokenResponseError> {
        if body.len() > MAX_RESPONSE_LEN {
            return Err(TokenResponseError::TooLong);
        }
        // serde would also read a JSON array into the fields by position.
        if body.trim_ascii_start().first() != Some(&b'{') {
            return Err(TokenResponseError::Malformed);
        }
        let raw: RawTokenResponse<'_> = serde_json::from_slice(body).map_err(|_| TokenResponseError::Malformed)?;
        match raw.error {
            Some(code) => Err(TokenResponseError::Refused(ProviderError::from_code(&code))),
            None => raw.into_response(),
        }
    }

    /// Returns the access token.
    pub fn access_token(&self) -> &SecretString {
        &self.access_token
    }

    /// Returns how long the access token lives from when the response arrived.
    pub fn expires_in(&self) -> Duration {
        self.expires_in
    }

    /// Returns the refresh token, if the response carries one. A refresh without one keeps the token it spent.
    pub fn refresh_token(&self) -> Option<&SecretString> {
        self.refresh_token.as_ref()
    }

    /// Returns the granted scopes, or `None` when the response has no `scope` field.
    pub fn scope(&self) -> Option<&BTreeSet<Scope>> {
        self.scope.as_ref()
    }

    /// Returns the OpenID Connect `id_token`, if the response carries one.
    pub fn id_token(&self) -> Option<&SecretString> {
        self.id_token.as_ref()
    }

    /// Returns the scopes in `requested` that the response didn't grant, in order.
    ///
    /// An absent `scope` field grants every requested scope ([RFC 6749 §5.1](https://www.rfc-editor.org/rfc/rfc6749#section-5.1)).
    /// `requested` is the owner's `--scope` values, not the definition's `add_scopes`: Google reports `email` back as
    /// `https://www.googleapis.com/auth/userinfo.email`, so an added scope can be granted under another name.
    pub fn missing_scopes<'a>(&self, requested: &'a BTreeSet<Scope>) -> Vec<&'a Scope> {
        self.scope.as_ref().map_or_else(Vec::new, |granted| {
            requested.iter().filter(|scope| !granted.contains(*scope)).collect()
        })
    }
}

impl RawTokenResponse<'_> {
    fn into_response(self) -> Result<TokenResponse, TokenResponseError> {
        let access_token = self.access_token.ok_or(TokenResponseError::Missing("access_token"))?;
        let expires_in = self.expires_in.ok_or(TokenResponseError::Missing("expires_in"))?;
        if !(1..=MAX_EXPIRES_IN).contains(&expires_in) {
            return Err(TokenResponseError::ExpiresIn(expires_in));
        }
        Ok(TokenResponse {
            access_token: secret(OAuthField::AccessToken, access_token)?,
            expires_in: Duration::from_secs(expires_in),
            refresh_token: self
                .refresh_token
                .map(|token| secret(OAuthField::RefreshToken, token))
                .transpose()?,
            scope: self.scope.as_deref().map(granted_scopes).transpose()?,
            id_token: self.id_token.map(|token| secret(OAuthField::IdToken, token)).transpose()?,
        })
    }
}

fn secret(field: OAuthField, text: &str) -> Result<SecretString, OAuthFieldError> {
    checked_secret(field, SecretString::from(text))
}

/// The space-separated scope list of [RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3). GitHub sends
/// `""` for an app with no OAuth scopes, which grants none.
fn granted_scopes(list: &str) -> Result<BTreeSet<Scope>, OAuthFieldError> {
    list.split(' ').filter(|scope| !scope.is_empty()).map(str::parse).collect()
}

impl ProviderError {
    /// Reads an error code as the provider wrote it, keeping it only if it is RFC 6749's
    /// `1*( %x20-21 / %x23-5B / %x5D-7E )` and at most 64 bytes.
    pub fn from_code(code: &str) -> Self {
        match code {
            "invalid_grant" => Self::InvalidGrant,
            "bad_refresh_token" => Self::BadRefreshToken,
            _ if is_error_code(code) => Self::Other(code.to_owned()),
            _ => Self::Unreadable,
        }
    }
}

fn is_error_code(code: &str) -> bool {
    !code.is_empty() && code.len() <= MAX_ERROR_LEN && code.bytes().all(|byte| matches!(byte, 0x20 | 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProviderError::InvalidGrant => f.write_str("invalid_grant"),
            ProviderError::BadRefreshToken => f.write_str("bad_refresh_token"),
            ProviderError::Other(code) => f.write_str(code),
            ProviderError::Unreadable => f.write_str("an unreadable error code"),
        }
    }
}

#[cfg(test)]
mod tests;
