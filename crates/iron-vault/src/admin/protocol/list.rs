// SPDX-License-Identifier: MPL-2.0
//! The `list` result: a flag set if and only if a vault is open, then one entry per credential with its kind and
//! permitted origins, and an OAuth record's details ([admin protocol: list](../../../../../design/admin-protocol.md#list)).
//! Names, kinds, hosts, ports and an account's provider-reported names only: no type here can hold a secret value or a
//! record digest.

mod oauth;

use iron_vault_policy::{CredentialKind, Host, Port};

use super::fields::{self, Field, exact, read_flag};
use super::status::{put_name, read_standing, standing_code, take_in, take_name_in};
use super::{AdminResponse, FrameError};
use crate::standing::{CredentialStanding, RecordSummary};

const TAG_COMMAND: u16 = super::body::TAG_COMMAND;
const TAG_OPEN: u16 = 2;
pub(super) const TAG_ENTRIES: u16 = 3;

const KIND_UNKNOWN: u8 = 0;
const KIND_STATIC: u8 = 1;
const KIND_BASIC: u8 = 2;
const KIND_OAUTH_CLIENT: u8 = 3;
const KIND_OAUTH_ACCOUNT: u8 = 4;

pub(super) const INVALID_ENTRIES: FrameError = FrameError::InvalidValue(TAG_ENTRIES);

/// Encodes the success body: the command it answers, the vault-open flag, then the entries. `None` is no open vault and no
/// entries. An entry the wire cannot carry (a healthy credential without its summary, OAuth details that do not match
/// its kind, or more origins than a byte counts) is refused, never truncated.
pub(super) fn encode_result(command: u16, credentials: Option<&[CredentialStanding]>) -> Result<Vec<u8>, FrameError> {
    let entries = credentials.map_or(Ok(Vec::new()), encode_entries)?;
    let mut out = Vec::new();
    fields::put(&mut out, TAG_COMMAND, &command.to_be_bytes());
    fields::put(&mut out, TAG_OPEN, &[u8::from(credentials.is_some())]);
    fields::put(&mut out, TAG_ENTRIES, &entries);
    Ok(out)
}

pub(super) fn decode_result(fields: &[Field<'_>]) -> Result<AdminResponse, FrameError> {
    let [_, open, entries] = exact(fields, [TAG_COMMAND, TAG_OPEN, TAG_ENTRIES])?;
    let credentials = if read_flag(TAG_OPEN, open)? {
        Some(decode_entries(entries)?)
    } else {
        entries.is_empty().then_some(()).ok_or(INVALID_ENTRIES)?;
        None
    };
    Ok(AdminResponse::List { credentials })
}

fn encode_entries(credentials: &[CredentialStanding]) -> Result<Vec<u8>, FrameError> {
    credentials.iter().try_fold(Vec::new(), |mut out, credential| {
        put_name(&mut out, credential.name.as_str());
        out.push(standing_code(credential.standing));
        let summary = credential.summary.as_ref();
        if credential.standing.loaded() != summary.is_some() {
            return Err(INVALID_ENTRIES);
        }
        out.push(summary.map_or(KIND_UNKNOWN, |summary| kind_code(summary.kind)));
        out.push(summary.map_or(Ok(0), |summary| u8::try_from(summary.origins.len()).map_err(|_| INVALID_ENTRIES))?);
        summary.iter().flat_map(|summary| &summary.origins).try_for_each(|(host, port)| {
            put_host(&mut out, host)?;
            out.extend_from_slice(&port.get().to_be_bytes());
            Ok::<_, FrameError>(())
        })?;
        summary.map_or(Ok(()), |summary| oauth::put(&mut out, summary))?;
        Ok(out)
    })
}

pub(super) fn put_host(out: &mut Vec<u8>, host: &Host) -> Result<(), FrameError> {
    let host = host.to_string();
    out.push(u8::try_from(host.len()).map_err(|_| INVALID_ENTRIES)?);
    out.extend_from_slice(host.as_bytes());
    Ok(())
}

/// Takes a host as [`put_host`] writes it. [`Host`] parses other spellings too, such as uppercase or a trailing dot,
/// and each is refused: accepting one would give the host a second encoding.
pub(super) fn take_host(rest: &mut &[u8]) -> Result<Host, FrameError> {
    let text = take_name_in::<String>(TAG_ENTRIES, rest)?;
    text.parse::<Host>()
        .ok()
        .filter(|host| host.as_str() == text)
        .ok_or(INVALID_ENTRIES)
}

fn decode_entries(mut rest: &[u8]) -> Result<Vec<CredentialStanding>, FrameError> {
    std::iter::from_fn(|| (!rest.is_empty()).then(|| take_entry(&mut rest))).collect()
}

/// Takes one entry from the front of `rest`. A damaged record has no kind and no origins; one that loaded, healthy,
/// needing login or unusable, has a kind and at least one origin, and an OAuth record its details after them.
fn take_entry(rest: &mut &[u8]) -> Result<CredentialStanding, FrameError> {
    let name = take_name_in(TAG_ENTRIES, rest)?;
    let [standing, kind, count] = *take_in(TAG_ENTRIES, rest, 3)?.first_chunk::<3>().ok_or(INVALID_ENTRIES)?;
    let standing = read_standing(standing).map_err(|_| INVALID_ENTRIES)?;
    let summary = match (standing.loaded(), read_kind(kind)?) {
        (false, None) if count == 0 => None,
        (true, Some(kind)) if count > 0 => Some(RecordSummary {
            kind,
            origins: (0..count).map(|_| take_origin(rest)).collect::<Result<_, _>>()?,
            oauth: oauth::take(kind, rest)?,
        }),
        _ => return Err(INVALID_ENTRIES),
    };
    Ok(CredentialStanding {
        name,
        standing,
        unavailable_routes: Vec::new(),
        summary,
    })
}

fn take_origin(rest: &mut &[u8]) -> Result<(Host, Port), FrameError> {
    let host = take_host(rest)?;
    let port = <[u8; 2]>::try_from(take_in(TAG_ENTRIES, rest, 2)?).map_err(|_| INVALID_ENTRIES)?;
    Ok((host, Port::try_from(u16::from_be_bytes(port)).map_err(|_| INVALID_ENTRIES)?))
}

/// The kind's code.
fn kind_code(kind: CredentialKind) -> u8 {
    match kind {
        CredentialKind::Static => KIND_STATIC,
        CredentialKind::Basic => KIND_BASIC,
        CredentialKind::OAuthClient => KIND_OAUTH_CLIENT,
        CredentialKind::OAuthRefresh => KIND_OAUTH_ACCOUNT,
    }
}

/// Reads a kind code. `None` is the unknown kind of a damaged record.
fn read_kind(code: u8) -> Result<Option<CredentialKind>, FrameError> {
    match code {
        KIND_UNKNOWN => Ok(None),
        KIND_STATIC => Ok(Some(CredentialKind::Static)),
        KIND_BASIC => Ok(Some(CredentialKind::Basic)),
        KIND_OAUTH_CLIENT => Ok(Some(CredentialKind::OAuthClient)),
        KIND_OAUTH_ACCOUNT => Ok(Some(CredentialKind::OAuthRefresh)),
        _ => Err(INVALID_ENTRIES),
    }
}

#[cfg(test)]
mod tests;
