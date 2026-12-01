// SPDX-License-Identifier: MPL-2.0
//! Proves which account a login signed in, by the provider definition's account mechanism
//! ([oauth.md § Login](../../../design/oauth.md#login) step 5).
//!
//! - `id_token`: the claims of the token response's OpenID Connect `id_token`. Its signature isn't checked: the token
//!   came straight from the token endpoint over verified TLS, which OpenID Connect accepts in its place
//!   ([OIDC Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation), item 6).
//! - `userinfo`: two named top-level fields of the account endpoint's JSON answer, such as GitHub's `id` and `login`.
//!
//! Matching the display name to `--account`, and the account to existing records, is the login's job, not this one.

use std::collections::BTreeSet;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iron_vault_policy::ProviderEndpoint;
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::Value;
use thiserror::Error;

use crate::oauth_field::OAuthFieldError;
use crate::oauth_material::VerifiedAccount;
use crate::oauth_token_response::{MAX_RESPONSE_LEN, TokenResponse};

/// Why the account could not be proved. No message carries a token or text from the provider.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AccountProofError {
    /// The definition proves the account by `id_token`, and the token response has none.
    #[error("the token response carries no id_token")]
    NoIdToken,
    /// The `id_token` isn't three dot-separated segments with a base64url JSON payload of the expected claim types.
    #[error("the id_token is not a JWT with the claims OpenID Connect requires")]
    MalformedIdToken,
    /// The `iss` claim is not one of the definition's `issuers`.
    #[error("the id_token's issuer is not one the provider definition names")]
    Issuer,
    /// The `aud` claim neither is nor contains the client ID.
    #[error("the id_token was not issued to this client")]
    Audience,
    /// The `exp` claim is not after now.
    #[error("the id_token has expired")]
    Expired,
    /// The `email` claim is absent.
    #[error("the id_token has no email claim")]
    NoEmail,
    /// The `email_verified` claim is absent or false.
    #[error("the id_token's email is not verified")]
    EmailUnverified,
    /// The account answer is longer than [`MAX_RESPONSE_LEN`].
    #[error("the account answer is longer than {MAX_RESPONSE_LEN} bytes")]
    TooLong,
    /// The account answer is not one JSON object, or names a field the definition picks twice.
    #[error("the account answer is not a JSON object")]
    MalformedAnswer,
    /// The account answer lacks a field the definition names.
    #[error("the account answer has no {0} field")]
    Missing(AccountField),
    /// A field is of the wrong type: the subject must be a string or a number that [`read_userinfo`] accepts, the
    /// display name a string.
    #[error("the account answer's {0} field has the wrong type")]
    WrongType(AccountField),
    /// The issuer, subject or display name breaks the verified account's field rules.
    #[error("the verified account's {0}")]
    Field(#[from] OAuthFieldError),
}

/// Names a field the `userinfo` mechanism reads, by its role rather than its provider name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountField {
    /// The field named by `subject`.
    Subject,
    /// The field named by `display`.
    Display,
}

impl fmt::Display for AccountField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AccountField::Subject => "subject",
            AccountField::Display => "display",
        })
    }
}

/// The claims the `id_token` mechanism reads; others are ignored.
#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    exp: u64,
    sub: String,
    email: Option<String>,
    // A JSON boolean only: the string "true" of older Google tokens is refused as malformed, deliberately, so it fails closed.
    email_verified: Option<bool>,
}

/// `aud` is one string or an array of them ([OIDC Core §2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken)).
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

/// Proves the account from `response`'s `id_token`: `iss` in `issuers`, `aud` is or contains `client_id`, `exp` after
/// `now`, and `email_verified` true. The account is `iss`, `sub` and `email`.
pub fn verify_id_token(
    response: &TokenResponse,
    issuers: &BTreeSet<String>,
    client_id: &str,
    now: SystemTime,
) -> Result<VerifiedAccount, AccountProofError> {
    let token = response.id_token().ok_or(AccountProofError::NoIdToken)?;
    let claims = claims(token.expose_secret())?;
    if !issuers.contains(&claims.iss) {
        return Err(AccountProofError::Issuer);
    }
    if !claims.aud.contains(client_id) {
        return Err(AccountProofError::Audience);
    }
    if claims.exp <= unix_seconds(now) {
        return Err(AccountProofError::Expired);
    }
    let email = claims.email.ok_or(AccountProofError::NoEmail)?;
    if claims.email_verified != Some(true) {
        return Err(AccountProofError::EmailUnverified);
    }
    Ok(VerifiedAccount::new(claims.iss, claims.sub, email)?)
}

/// Decodes the payload segment. The claims are not secret, so they need no clearing buffer.
fn claims(token: &str) -> Result<Claims, AccountProofError> {
    let segments: Vec<&str> = token.split('.').collect();
    let [_, payload, _] = segments.as_slice() else {
        return Err(AccountProofError::MalformedIdToken);
    };
    let json = URL_SAFE_NO_PAD.decode(payload).map_err(|_| AccountProofError::MalformedIdToken)?;
    serde_json::from_slice(&json).map_err(|_| AccountProofError::MalformedIdToken)
}

impl Audience {
    fn contains(&self, client_id: &str) -> bool {
        match self {
            Audience::One(audience) => audience == client_id,
            Audience::Many(audiences) => audiences.iter().any(|audience| audience == client_id),
        }
    }
}

/// A clock before 1970 reads as 0.
fn unix_seconds(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// Proves the account from the account endpoint's answer `body`: the subject is the top-level field `subject` names,
/// the display name is the top-level field `display` names, and the issuer is `url`'s origin.
///
/// The display name must be a string. The subject must be a string, kept unchanged, or a whole number from 0 to
/// [`u64::MAX`] written in digits only, kept as its decimal string. A number with a sign (even `-0`), a fraction or an
/// exponent (even `1.0` or `1e3`), or above [`u64::MAX`], is refused. The issuer, subject and display name must also
/// pass the checks in [`VerifiedAccount::new`].
pub fn read_userinfo(body: &[u8], url: &ProviderEndpoint, subject: &str, display: &str) -> Result<VerifiedAccount, AccountProofError> {
    if body.len() > MAX_RESPONSE_LEN {
        return Err(AccountProofError::TooLong);
    }
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let picked = Pick { subject, display }
        .deserialize(&mut deserializer)
        .and_then(|picked| deserializer.end().map(|()| picked))
        .map_err(|_| AccountProofError::MalformedAnswer)?;
    let subject = match picked.subject.ok_or(AccountProofError::Missing(AccountField::Subject))? {
        Value::String(text) => text,
        Value::Number(number) => number
            .as_u64()
            .ok_or(AccountProofError::WrongType(AccountField::Subject))?
            .to_string(),
        _ => return Err(AccountProofError::WrongType(AccountField::Subject)),
    };
    let Value::String(display) = picked.display.ok_or(AccountProofError::Missing(AccountField::Display))? else {
        return Err(AccountProofError::WrongType(AccountField::Display));
    };
    Ok(VerifiedAccount::new(url.as_url().origin().ascii_serialization(), subject, display)?)
}

/// Reads only the two named fields of a JSON object, skipping the rest without building it, and refuses either named
/// twice: serde_json's own map would keep the last silently.
struct Pick<'n> {
    subject: &'n str,
    display: &'n str,
}

#[derive(Default)]
struct Picked {
    subject: Option<Value>,
    display: Option<Value>,
}

impl<'de> DeserializeSeed<'de> for Pick<'_> {
    type Value = Picked;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Picked, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Pick<'_> {
    type Value = Picked;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Picked, A::Error> {
        let mut picked = Picked::default();
        while let Some(key) = map.next_key::<String>()? {
            if key != self.subject && key != self.display {
                map.next_value::<IgnoredAny>()?;
                continue;
            }
            let value: Value = map.next_value()?;
            if key == self.subject {
                set_once(&mut picked.subject, value.clone())?;
            }
            if key == self.display {
                set_once(&mut picked.display, value)?;
            }
        }
        Ok(picked)
    }
}

fn set_once<E: serde::de::Error>(slot: &mut Option<Value>, value: Value) -> Result<(), E> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(E::custom("duplicate field")),
    }
}

#[cfg(test)]
mod tests;
