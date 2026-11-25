// SPDX-License-Identifier: MPL-2.0
//! The part of a `list` entry after its origins that only an OAuth record has
//! ([admin protocol: list](../../../../../../design/admin-protocol.md#list)): a client record's token host and rotation,
//! and an account record's client name, verified display name and issuer, and granted scopes. None of it is secret.
//!
//! ```text
//! oauth_client:  token host (u8 length, host) · rotation (u8: 1 never, 2 always)
//! oauth_refresh: client name (u8 length, 0 when not in the manifest) · display name (u16 length) · issuer (u16 length)
//!                · scopes (u16 length, joined by single spaces in ascending order, empty when none)
//! ```

use iron_vault_kinds::{MAX_TEXT_LEN, Scope};
use iron_vault_policy::{CredentialKind, CredentialName, Host, Rotation};

use super::super::FrameError;
use super::super::status::{put_name, take_in, take_name_in};
use super::{INVALID_ENTRIES, TAG_ENTRIES, put_host};
use crate::standing::{AccountSummary, ClientSummary, OAuthSummary, RecordSummary};

const ROTATION_NEVER: u8 = 1;
const ROTATION_ALWAYS: u8 = 2;

/// Appends what `summary`'s kind carries after its origins, refusing OAuth details that do not match the kind.
pub(super) fn put(out: &mut Vec<u8>, summary: &RecordSummary) -> Result<(), FrameError> {
    match (summary.kind, &summary.oauth) {
        (CredentialKind::Static | CredentialKind::Basic, None) => Ok(()),
        (CredentialKind::OAuthClient, Some(OAuthSummary::Client(client))) => {
            put_host(out, &client.token_host)?;
            out.push(rotation_code(client.rotation));
            Ok(())
        }
        (CredentialKind::OAuthRefresh, Some(OAuthSummary::Account(account))) => put_account(out, account),
        _ => Err(INVALID_ENTRIES),
    }
}

fn put_account(out: &mut Vec<u8>, account: &AccountSummary) -> Result<(), FrameError> {
    put_name(out, account.client.as_ref().map_or("", CredentialName::as_str));
    put_text(out, &account.display_name)?;
    put_text(out, &account.issuer)?;
    let scopes = account.scopes.iter().map(Scope::as_str).collect::<Vec<_>>();
    put_text(out, &scopes.join(" "))
}

/// Appends a `u16` length, then `text`.
fn put_text(out: &mut Vec<u8>, text: &str) -> Result<(), FrameError> {
    out.extend_from_slice(&u16::try_from(text.len()).map_err(|_| INVALID_ENTRIES)?.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Takes what an entry of `kind` carries after its origins from the front of `rest`.
pub(super) fn take(kind: CredentialKind, rest: &mut &[u8]) -> Result<Option<OAuthSummary>, FrameError> {
    match kind {
        CredentialKind::Static | CredentialKind::Basic => Ok(None),
        CredentialKind::OAuthClient => Ok(Some(OAuthSummary::Client(ClientSummary {
            token_host: take_name_in::<Host>(TAG_ENTRIES, rest)?,
            rotation: read_rotation(take_in(TAG_ENTRIES, rest, 1)?.first().copied().ok_or(INVALID_ENTRIES)?)?,
        }))),
        CredentialKind::OAuthRefresh => take_account(rest).map(|account| Some(OAuthSummary::Account(account))),
    }
}

fn take_account(rest: &mut &[u8]) -> Result<AccountSummary, FrameError> {
    let client = take_client(rest)?;
    let display_name = take_text(rest)?;
    let issuer = take_text(rest)?;
    Ok(AccountSummary {
        client,
        display_name,
        issuer,
        scopes: take_scopes(rest)?,
    })
}

/// Takes the client name, whose length `0` says the manifest lists no record with the ID the account names.
fn take_client(rest: &mut &[u8]) -> Result<Option<CredentialName>, FrameError> {
    match rest.first() {
        Some(0) => take_in(TAG_ENTRIES, rest, 1).map(|_| None),
        _ => take_name_in(TAG_ENTRIES, rest).map(Some),
    }
}

/// Takes a `u16`-length text that a verified account field could hold: UTF-8, non-empty, at most [`MAX_TEXT_LEN`]
/// bytes and free of control characters.
fn take_text(rest: &mut &[u8]) -> Result<String, FrameError> {
    let text = take_raw_text(rest)?;
    match !text.is_empty() && text.len() <= MAX_TEXT_LEN && !text.chars().any(char::is_control) {
        true => Ok(text.to_owned()),
        false => Err(INVALID_ENTRIES),
    }
}

/// Takes the granted scopes: each a valid scope, in strictly ascending order, so the list has one encoding.
fn take_scopes(rest: &mut &[u8]) -> Result<Vec<Scope>, FrameError> {
    let text = take_raw_text(rest)?;
    let scopes = match text.is_empty() {
        true => Vec::new(),
        false => text
            .split(' ')
            .map(|scope| Scope::try_from(scope.to_owned()).map_err(|_| INVALID_ENTRIES))
            .collect::<Result<Vec<_>, _>>()?,
    };
    match scopes.windows(2).all(|pair| pair[0] < pair[1]) {
        true => Ok(scopes),
        false => Err(INVALID_ENTRIES),
    }
}

fn take_raw_text<'a>(rest: &mut &'a [u8]) -> Result<&'a str, FrameError> {
    let len = <[u8; 2]>::try_from(take_in(TAG_ENTRIES, rest, 2)?).map_err(|_| INVALID_ENTRIES)?;
    let bytes = take_in(TAG_ENTRIES, rest, usize::from(u16::from_be_bytes(len)))?;
    std::str::from_utf8(bytes).map_err(|_| INVALID_ENTRIES)
}

fn read_rotation(code: u8) -> Result<Rotation, FrameError> {
    match code {
        ROTATION_NEVER => Ok(Rotation::Never),
        ROTATION_ALWAYS => Ok(Rotation::Always),
        _ => Err(INVALID_ENTRIES),
    }
}

const fn rotation_code(rotation: Rotation) -> u8 {
    match rotation {
        Rotation::Never => ROTATION_NEVER,
        Rotation::Always => ROTATION_ALWAYS,
    }
}
