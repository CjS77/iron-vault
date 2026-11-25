// SPDX-License-Identifier: MPL-2.0
//! The browser half of a paste-back login: the PKCE verifier and login state, the consent URL, and the pasted address
//! ([oauth.md § Login](../../../design/oauth.md#login) steps 2 and 3).
//!
//! Every function is pure: the service draws the random bytes from the OS and passes them in.
//!
//! ```text
//! 32 random bytes ──▶ PkceVerifier ──S256──▶ code_challenge ─┐
//! 32 random bytes ──▶ LoginState ────────────▶ state ────────┼──▶ consent URL ──▶ browser ──▶ provider
//!                                                            │
//! http://127.0.0.1:42213/?state=…&code=… ◀── owner pastes ◀──┘ AuthorizationCode::from_paste checks the state
//! ```

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iron_vault_policy::Redirect;
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::oauth_field::{OAuthField, OAuthFieldError, checked_secret};
use crate::oauth_material::{OAuthClient, Scope};
use crate::oauth_token_response::ProviderError;

/// The random bytes a PKCE verifier or a login state is made from.
pub const RANDOM_LEN: usize = 32;

/// A PKCE verifier ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)): 32 random bytes as base64url without padding,
/// 43 characters. It never leaves the service except in the token request that redeems the code, so a pasted address
/// alone can't be redeemed.
#[derive(Debug)]
pub struct PkceVerifier(SecretString);

/// A login state: 32 random bytes as base64url without padding, sent as the consent URL's `state` and required back in
/// the pasted address, so the code redeemed is the one this login asked for.
///
/// It is not secret: the owner sees it in the consent URL.
#[derive(Debug, PartialEq, Eq)]
pub struct LoginState(String);

/// An authorization code from a pasted address, wiped on drop and redacted in `Debug`.
#[derive(Debug)]
pub struct AuthorizationCode(SecretString);

/// Why a pasted address was refused. No message carries the code.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PasteError {
    /// The address isn't the definition's redirect, with nothing after its path but a query and a fragment.
    #[error("the pasted address is not {0} followed by a query")]
    NotRedirect(Redirect),
    /// A query parameter isn't valid percent-encoded UTF-8.
    #[error("the pasted address's query is not valid percent-encoded UTF-8")]
    Encoding,
    /// The address has no `state` or no `code`.
    #[error("the pasted address has no {0}")]
    Missing(&'static str),
    /// The address carries `state`, `code` or `error` more than once.
    #[error("the pasted address has more than one {0}")]
    Duplicate(&'static str),
    /// The state is not this login's.
    #[error("the pasted address's state is not this login's")]
    StateMismatch,
    /// The code breaks the field rules.
    #[error("the pasted address's {0}")]
    Code(#[from] OAuthFieldError),
    /// The provider sent the browser back with an `error`, such as `access_denied`.
    #[error("the provider refused consent: {0}")]
    Denied(ProviderError),
}

impl PkceVerifier {
    /// Encodes `bytes`. `encode` writes straight into a buffer of the exact length, which the `SecretString` takes over
    /// without copying.
    pub fn from_bytes(bytes: &[u8; RANDOM_LEN]) -> Self {
        Self(SecretString::from(URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// The `S256` code challenge: base64url without padding of the verifier's SHA-256.
    pub fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.0.expose_secret().as_bytes()))
    }

    /// Returns the verifier, which only the token request may carry.
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl LoginState {
    /// Encodes `bytes`.
    pub fn from_bytes(bytes: &[u8; RANDOM_LEN]) -> Self {
        Self(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Returns the state as the consent URL carries it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Builds the consent URL for `client`: its definition's authorization endpoint with the client ID, the redirect, the
/// requested scopes and the definition's `add_scopes`, the challenge and state, and the definition's `authorize_params`.
///
/// Values are form-encoded, as RFC 6749 asks of the query ([Appendix B](https://www.rfc-editor.org/rfc/rfc6749#appendix-B)),
/// so a space between scopes is `+`. A login with no scopes at all, as for a GitHub App, sends no `scope`.
pub fn consent_url(client: &OAuthClient, scopes: &BTreeSet<Scope>, verifier: &PkceVerifier, state: &LoginState) -> Url {
    let definition = client.provider();
    let mut url = definition.authorize().as_url().clone();
    let scope = scope_list(scopes, definition.add_scopes());
    let mut query = url.query_pairs_mut();
    query
        .append_pair("response_type", "code")
        .append_pair("client_id", client.client_id())
        .append_pair("redirect_uri", &definition.redirect().to_string());
    if !scope.is_empty() {
        query.append_pair("scope", &scope);
    }
    query
        .append_pair("state", state.as_str())
        .append_pair("code_challenge", &verifier.challenge())
        .append_pair("code_challenge_method", "S256")
        .extend_pairs(definition.authorize_params());
    drop(query);
    url
}

/// The requested and added scopes, each once, sorted and space-separated.
fn scope_list(scopes: &BTreeSet<Scope>, add_scopes: &BTreeSet<String>) -> String {
    let all: BTreeSet<&str> = scopes
        .iter()
        .map(Scope::as_str)
        .chain(add_scopes.iter().map(String::as_str))
        .collect();
    all.into_iter().collect::<Vec<_>>().join(" ")
}

/// The raw values of the parameters a pasted address is read for. Other parameters, such as Google's `scope` and
/// `authuser`, are ignored.
#[derive(Default)]
struct Params<'a> {
    state: Vec<&'a str>,
    code: Vec<&'a str>,
    error: Vec<&'a str>,
}

impl AuthorizationCode {
    /// Reads the address the owner pasted after consenting.
    ///
    /// It must be `redirect` exactly, as a browser shows it, then a query; a fragment is ignored. The query must carry
    /// one `error`, which ends the login, or exactly one `state`, equal to `expected`, and exactly one `code`.
    pub fn from_paste(paste: &str, redirect: Redirect, expected: &LoginState) -> Result<Self, PasteError> {
        let params = params(query(paste, redirect)?)?;
        if let Some(error) = single(&params.error, "error")? {
            return Err(PasteError::Denied(ProviderError::from_code(&plain(error)?)));
        }
        let state = single(&params.state, "state")?.ok_or(PasteError::Missing("state"))?;
        if plain(state)? != expected.as_str() {
            return Err(PasteError::StateMismatch);
        }
        let code = single(&params.code, "code")?.ok_or(PasteError::Missing("code"))?;
        let decoded = decode(code)?;
        let text = std::str::from_utf8(&decoded).map_err(|_| PasteError::Encoding)?;
        Ok(Self(checked_secret(OAuthField::AuthorizationCode, SecretString::from(text))?))
    }

    /// Returns the code, which only the token request may carry.
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

/// The query of `paste`, if it is `redirect` followed by nothing, a query, or a fragment.
fn query(paste: &str, redirect: Redirect) -> Result<&str, PasteError> {
    let address = paste.trim();
    let address = address.split_once('#').map_or(address, |(before, _)| before);
    let rest = address
        .strip_prefix(redirect.to_string().as_str())
        .ok_or(PasteError::NotRedirect(redirect))?;
    match rest.strip_prefix('?') {
        Some(query) => Ok(query),
        None if rest.is_empty() => Ok(rest),
        None => Err(PasteError::NotRedirect(redirect)),
    }
}

fn params(query: &str) -> Result<Params<'_>, PasteError> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .try_fold(Params::default(), |mut params, pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match plain(key)?.as_str() {
                "state" => params.state.push(value),
                "code" => params.code.push(value),
                "error" => params.error.push(value),
                _ => {}
            }
            Ok(params)
        })
}

fn single<'a>(values: &[&'a str], name: &'static str) -> Result<Option<&'a str>, PasteError> {
    match values {
        [] => Ok(None),
        [value] => Ok(Some(value)),
        _ => Err(PasteError::Duplicate(name)),
    }
}

/// Decodes a value that is not secret.
fn plain(raw: &str) -> Result<String, PasteError> {
    String::from_utf8(decode(raw)?.to_vec()).map_err(|_| PasteError::Encoding)
}

/// Form-decodes `raw` into a buffer sized once and wiped on drop, since it may hold the code: `+` is a space and `%XX`
/// a byte.
fn decode(raw: &str) -> Result<Zeroizing<Vec<u8>>, PasteError> {
    let mut decoded = Zeroizing::new(Vec::with_capacity(raw.len()));
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(match byte {
            b'+' => b' ',
            b'%' => hex_pair(bytes.next(), bytes.next()).ok_or(PasteError::Encoding)?,
            other => other,
        });
    }
    Ok(decoded)
}

fn hex_pair(high: Option<u8>, low: Option<u8>) -> Option<u8> {
    Some(hex(high?)? << 4 | hex(low?)?)
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit).to_digit(16).and_then(|value| u8::try_from(value).ok())
}

#[cfg(test)]
mod tests;
