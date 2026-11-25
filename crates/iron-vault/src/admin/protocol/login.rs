// SPDX-License-Identifier: MPL-2.0
//! `login`'s arguments and success result ([admin protocol: login](../../../../../design/admin-protocol.md#login)).
//! Only the bounds are checked here: the service parses the names, the scopes, the hosts and the account. The pasted
//! address is owner input, never an argument, and the result has no field that could hold a token, the code, the
//! verifier or the client secret.

use super::add::{decode_origins, encode_origins};
use super::fields::{self, Field, exact, read_text};
use super::{AdminRequest, AdminResponse, FrameError, MAX_SCOPE_LEN, MAX_SCOPES, RequestedOrigin};

const TAG_COMMAND: u16 = super::body::TAG_COMMAND;
const TAG_NAME: u16 = 2;
const TAG_CLIENT: u16 = 3;
const TAG_SCOPES: u16 = 4;
const TAG_ORIGINS: u16 = 5;
const TAG_ACCOUNT: u16 = 6;
const TAG_DISPLAY_NAME: u16 = 2;
const TAG_ISSUER: u16 = 3;
const TAG_GRANTED: u16 = 4;
const TAG_OUTCOME: u16 = 5;

/// What a completed `login` reports: the account the provider verified and the scopes it granted. Every field is public
/// provider metadata, so the result is not secret-bearing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginResult {
    /// The verified account's display name: Google's `email`, GitHub's `login`.
    pub display_name: String,
    /// The provider's issuer, as the verified account records it.
    pub issuer: String,
    /// The granted scopes, as the provider reported them, at most [`MAX_SCOPES`]; empty when the provider reports none.
    pub scopes: Vec<String>,
    /// How the write changed the account record.
    pub outcome: LoginOutcome,
}

/// How a `login` changed the account record under its name; the value is its byte on the wire, and the name is the
/// `credential.login` audit event's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginOutcome {
    /// The name held no record; a new account record was written.
    Added = 1,
    /// The record held the same verified account with the same client, and nothing was widened: it was replaced with no
    /// owner presence.
    SameAccount = 2,
    /// The record held another verified account, or the same one signed in through another client record; it was replaced
    /// after owner presence.
    AccountChanged = 3,
    /// The record gained a scope or an origin; it was replaced after owner presence.
    Widened = 4,
}

impl LoginOutcome {
    /// Returns the outcome's name, as the CLI prints it and the audit event records it: for example `same-account`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::SameAccount => "same-account",
            Self::AccountChanged => "account-changed",
            Self::Widened => "widened",
        }
    }

    /// Returns `true` when the change needs owner presence: all but a new record and the same account signed in again
    /// ([oauth.md § Login](../../../../../design/oauth.md#login) step 6).
    pub const fn needs_owner_presence(self) -> bool {
        matches!(self, Self::AccountChanged | Self::Widened)
    }

    fn from_byte(byte: u8) -> Option<Self> {
        [Self::Added, Self::SameAccount, Self::AccountChanged, Self::Widened]
            .into_iter()
            .find(|outcome| *outcome as u8 == byte)
    }
}

/// The arguments of a `login` request, borrowed from it for encoding.
pub(super) struct LoginArguments<'a> {
    pub(super) name: &'a str,
    pub(super) client: &'a str,
    pub(super) scopes: &'a [String],
    pub(super) origins: &'a [RequestedOrigin],
    pub(super) account: &'a str,
}

/// Encodes the request body. Out-of-bounds scopes or origins are refused here, so the encoder never writes a body the
/// decoder would refuse.
pub(super) fn encode_request(command: u16, arguments: &LoginArguments<'_>) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::new();
    fields::put(&mut out, TAG_COMMAND, &command.to_be_bytes());
    fields::put(&mut out, TAG_NAME, arguments.name.as_bytes());
    fields::put(&mut out, TAG_CLIENT, arguments.client.as_bytes());
    fields::put(&mut out, TAG_SCOPES, &encode_scopes(TAG_SCOPES, arguments.scopes)?);
    fields::put(&mut out, TAG_ORIGINS, &encode_origins(TAG_ORIGINS, arguments.origins)?);
    fields::put(&mut out, TAG_ACCOUNT, arguments.account.as_bytes());
    Ok(out)
}

pub(super) fn decode_request(fields: &[Field<'_>]) -> Result<AdminRequest, FrameError> {
    let [_, name, client, scopes, origins, account] =
        exact(fields, [TAG_COMMAND, TAG_NAME, TAG_CLIENT, TAG_SCOPES, TAG_ORIGINS, TAG_ACCOUNT])?;
    Ok(AdminRequest::Login {
        name: read_text(TAG_NAME, name)?,
        client: read_text(TAG_CLIENT, client)?,
        scopes: decode_scopes(TAG_SCOPES, scopes)?,
        origins: decode_origins(TAG_ORIGINS, origins)?,
        account: read_text(TAG_ACCOUNT, account)?,
    })
}

/// Encodes the success body: the command it answers, then the display name, the issuer, the granted scopes and the
/// outcome. More than [`MAX_SCOPES`] granted scopes, or one out of bounds, is refused rather than truncated.
pub(super) fn encode_result(command: u16, result: &LoginResult) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::new();
    fields::put(&mut out, TAG_COMMAND, &command.to_be_bytes());
    fields::put(&mut out, TAG_DISPLAY_NAME, result.display_name.as_bytes());
    fields::put(&mut out, TAG_ISSUER, result.issuer.as_bytes());
    fields::put(&mut out, TAG_GRANTED, &encode_scopes(TAG_GRANTED, &result.scopes)?);
    fields::put(&mut out, TAG_OUTCOME, &[result.outcome as u8]);
    Ok(out)
}

pub(super) fn decode_result(fields: &[Field<'_>]) -> Result<AdminResponse, FrameError> {
    let [_, display_name, issuer, granted, outcome] = exact(fields, [TAG_COMMAND, TAG_DISPLAY_NAME, TAG_ISSUER, TAG_GRANTED, TAG_OUTCOME])?;
    Ok(AdminResponse::Login(LoginResult {
        display_name: read_text(TAG_DISPLAY_NAME, display_name)?,
        issuer: read_text(TAG_ISSUER, issuer)?,
        scopes: decode_scopes(TAG_GRANTED, granted)?,
        outcome: read_outcome(outcome)?,
    }))
}

fn read_outcome(value: &[u8]) -> Result<LoginOutcome, FrameError> {
    match value {
        &[byte] => LoginOutcome::from_byte(byte).ok_or(FrameError::InvalidValue(TAG_OUTCOME)),
        _ => Err(FrameError::InvalidValue(TAG_OUTCOME)),
    }
}

/// Encodes scopes: a `u8` count, 0 to [`MAX_SCOPES`], then per scope a `u8` length, 1 to [`MAX_SCOPE_LEN`], and the
/// scope's bytes. Out-of-bounds scopes are refused as an invalid value at `tag`.
///
/// ```text
/// count  len  scope
/// 01     05   "email"      one scope
/// ```
fn encode_scopes(tag: u16, scopes: &[String]) -> Result<Vec<u8>, FrameError> {
    let invalid = FrameError::InvalidValue(tag);
    let count = u8::try_from(scopes.len())
        .ok()
        .filter(|count| usize::from(*count) <= MAX_SCOPES)
        .ok_or(invalid)?;
    scopes.iter().try_fold(vec![count], |mut out, scope| {
        out.push(scope_len(scope.len()).ok_or(invalid)?);
        out.extend_from_slice(scope.as_bytes());
        Ok(out)
    })
}

fn decode_scopes(tag: u16, value: &[u8]) -> Result<Vec<String>, FrameError> {
    let invalid = FrameError::InvalidValue(tag);
    let (&count, mut rest) = value.split_first().ok_or(invalid)?;
    if usize::from(count) > MAX_SCOPES {
        return Err(invalid);
    }
    let scopes = (0..count)
        .map(|_| {
            let (&len, after) = rest.split_first().ok_or(invalid)?;
            let len = usize::from(scope_len(usize::from(len)).ok_or(invalid)?);
            let (scope, after) = after.split_at_checked(len).ok_or(invalid)?;
            rest = after;
            read_text(tag, scope)
        })
        .collect::<Result<Vec<_>, FrameError>>()?;
    rest.is_empty().then_some(scopes).ok_or(invalid)
}

/// Returns `len` as a scope length byte when it is within 1 to [`MAX_SCOPE_LEN`].
fn scope_len(len: usize) -> Option<u8> {
    u8::try_from(len).ok().filter(|_| (1..=MAX_SCOPE_LEN).contains(&len))
}
