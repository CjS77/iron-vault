// SPDX-License-Identifier: MPL-2.0
//! `add`'s arguments and success result ([admin protocol: add](../../../../../design/admin-protocol.md#add)), which `replace` shares.
//! Only the bounds are checked here: the host and the provider definition stay text, and the service parses the name,
//! the hosts, the definition and the material it prompts for.
//!
//! `add` carries one field more than `replace`, the provider definition, and its kind decides which of two fields is
//! empty:
//!
//! ```text
//! kind              origins (tag 4)   definition (tag 5)   request
//! 1 static, 2 basic 1 to 32 origins   empty                add <name> --origin ...
//! 3 oauth_client    empty             the TOML text        add <name> --kind oauth-client --provider ...
//! ```

use iron_vault_policy::{CredentialKind, Port};
use iron_vault_store::RecordId;

use super::fields::{self, Field, exact, read_text};
use super::{AdminRequest, FrameError, MAX_ORIGIN_HOST_LEN, MAX_ORIGINS, MAX_PROVIDER_DEFINITION_LEN, RequestedOrigin};

const TAG_COMMAND: u16 = super::body::TAG_COMMAND;
const TAG_NAME: u16 = 2;
const TAG_KIND: u16 = 3;
const TAG_ORIGINS: u16 = 4;
const TAG_DEFINITION: u16 = 5;
const TAG_RECORD_ID: u16 = 2;

const KIND_STATIC: u8 = 1;
const KIND_BASIC: u8 = 2;
/// Only `add` carries it: an OAuth client record is never replaced, but enrolled again under a new name.
const KIND_OAUTH_CLIENT: u8 = 3;

/// Encodes the request body. Out-of-bounds origins are refused here, so the encoder never writes a body the decoder
/// would refuse.
pub(super) fn encode_request(command: u16, name: &str, kind: CredentialKind, origins: &[RequestedOrigin]) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::new();
    fields::put(&mut out, TAG_COMMAND, &command.to_be_bytes());
    fields::put(&mut out, TAG_NAME, name.as_bytes());
    fields::put(&mut out, TAG_KIND, &[kind_byte(kind)?]);
    fields::put(&mut out, TAG_ORIGINS, &encode_origins(TAG_ORIGINS, origins)?);
    Ok(out)
}

/// Encodes `add`'s body for a kind whose material the owner types: [`encode_request`]'s fields, then an empty
/// definition.
pub(super) fn encode_add(command: u16, name: &str, kind: CredentialKind, origins: &[RequestedOrigin]) -> Result<Vec<u8>, FrameError> {
    let mut out = encode_request(command, name, kind, origins)?;
    fields::put(&mut out, TAG_DEFINITION, b"");
    Ok(out)
}

/// Encodes `add`'s body for an OAuth client: no origins, and the definition, which must be 1 to
/// [`MAX_PROVIDER_DEFINITION_LEN`] bytes.
pub(super) fn encode_add_client(command: u16, name: &str, definition: &str) -> Result<Vec<u8>, FrameError> {
    let definition = checked_definition(definition.as_bytes())?;
    let mut out = Vec::new();
    fields::put(&mut out, TAG_COMMAND, &command.to_be_bytes());
    fields::put(&mut out, TAG_NAME, name.as_bytes());
    fields::put(&mut out, TAG_KIND, &[KIND_OAUTH_CLIENT]);
    fields::put(&mut out, TAG_ORIGINS, b"");
    fields::put(&mut out, TAG_DEFINITION, definition);
    Ok(out)
}

/// Decodes `add`'s body. The field the kind leaves out must be empty: a mismatch is a malformed frame, not a rule the
/// service judges.
pub(super) fn decode_add(fields: &[Field<'_>]) -> Result<AdminRequest, FrameError> {
    let [_, name, kind, origins, definition] = exact(fields, [TAG_COMMAND, TAG_NAME, TAG_KIND, TAG_ORIGINS, TAG_DEFINITION])?;
    let name = read_text(TAG_NAME, name)?;
    match kind {
        [KIND_OAUTH_CLIENT] if origins.is_empty() => Ok(AdminRequest::AddOAuthClient {
            name,
            definition: read_text(TAG_DEFINITION, checked_definition(definition)?)?,
        }),
        [KIND_OAUTH_CLIENT] => Err(FrameError::InvalidValue(TAG_ORIGINS)),
        _ if definition.is_empty() => Ok(AdminRequest::Add {
            name,
            kind: read_kind(kind)?,
            origins: decode_origins(TAG_ORIGINS, origins)?,
        }),
        _ => Err(FrameError::InvalidValue(TAG_DEFINITION)),
    }
}

fn checked_definition(definition: &[u8]) -> Result<&[u8], FrameError> {
    match (1..=MAX_PROVIDER_DEFINITION_LEN).contains(&definition.len()) {
        true => Ok(definition),
        false => Err(FrameError::InvalidValue(TAG_DEFINITION)),
    }
}

/// Builds the `replace` request `command` names from the decoded name, kind and origins.
pub(super) fn decode_request(
    fields: &[Field<'_>],
    command: fn(String, CredentialKind, Vec<RequestedOrigin>) -> AdminRequest,
) -> Result<AdminRequest, FrameError> {
    let [_, name, kind, origins] = exact(fields, [TAG_COMMAND, TAG_NAME, TAG_KIND, TAG_ORIGINS])?;
    Ok(command(
        read_text(TAG_NAME, name)?,
        read_kind(kind)?,
        decode_origins(TAG_ORIGINS, origins)?,
    ))
}

/// Encodes the success body: the command it answers, then the new record's ID.
pub(super) fn encode_result(command: u16, record_id: RecordId) -> Vec<u8> {
    let mut out = Vec::new();
    fields::put(&mut out, TAG_COMMAND, &command.to_be_bytes());
    fields::put(&mut out, TAG_RECORD_ID, record_id.as_bytes());
    out
}

/// Reads the new record's ID from a success body.
pub(super) fn decode_result(fields: &[Field<'_>]) -> Result<RecordId, FrameError> {
    let [_, record_id] = exact(fields, [TAG_COMMAND, TAG_RECORD_ID])?;
    <[u8; 16]>::try_from(record_id)
        .ok()
        .and_then(|bytes| RecordId::from_bytes(bytes).ok())
        .ok_or(FrameError::InvalidValue(TAG_RECORD_ID))
}

/// The code of a kind whose material the owner types. An OAuth client record is enrolled with its own `add` request,
/// and an account record only by login ([oauth.md § Records](../../../../../design/oauth.md#records)).
fn kind_byte(kind: CredentialKind) -> Result<u8, FrameError> {
    match kind {
        CredentialKind::Static => Ok(KIND_STATIC),
        CredentialKind::Basic => Ok(KIND_BASIC),
        CredentialKind::OAuthClient | CredentialKind::OAuthRefresh => Err(FrameError::InvalidValue(TAG_KIND)),
    }
}

fn read_kind(value: &[u8]) -> Result<CredentialKind, FrameError> {
    match value {
        [KIND_STATIC] => Ok(CredentialKind::Static),
        [KIND_BASIC] => Ok(CredentialKind::Basic),
        _ => Err(FrameError::InvalidValue(TAG_KIND)),
    }
}

/// Encodes the origins: a `u8` count, then per origin a `u8` host length, the host and a `u16` port. Out-of-bounds
/// origins are refused as an invalid value at `tag`, the field they go in; `login` carries them at another tag than
/// `add`.
///
/// ```text
/// count  host len  host               port
/// 01     0b        "example.com"      01 bb      one origin, example.com:443
/// ```
pub(super) fn encode_origins(tag: u16, origins: &[RequestedOrigin]) -> Result<Vec<u8>, FrameError> {
    let invalid = FrameError::InvalidValue(tag);
    let count = u8::try_from(origins.len())
        .ok()
        .filter(|count| (1..=MAX_ORIGINS).contains(&usize::from(*count)))
        .ok_or(invalid)?;
    origins.iter().try_fold(vec![count], |mut out, origin| {
        let len = u8::try_from(origin.host.len())
            .ok()
            .filter(|len| (1..=MAX_ORIGIN_HOST_LEN).contains(&usize::from(*len)))
            .ok_or(invalid)?;
        out.push(len);
        out.extend_from_slice(origin.host.as_bytes());
        out.extend_from_slice(&origin.port.get().to_be_bytes());
        Ok(out)
    })
}

/// Decodes the origins [`encode_origins`] writes, from the field at `tag`.
pub(super) fn decode_origins(tag: u16, value: &[u8]) -> Result<Vec<RequestedOrigin>, FrameError> {
    let invalid = FrameError::InvalidValue(tag);
    let (&count, mut rest) = value.split_first().ok_or(invalid)?;
    if !(1..=MAX_ORIGINS).contains(&usize::from(count)) {
        return Err(invalid);
    }
    let origins = (0..count)
        .map(|_| {
            let (origin, after) = read_origin(tag, rest)?;
            rest = after;
            Ok(origin)
        })
        .collect::<Result<Vec<_>, FrameError>>()?;
    rest.is_empty().then_some(origins).ok_or(invalid)
}

fn read_origin(tag: u16, bytes: &[u8]) -> Result<(RequestedOrigin, &[u8]), FrameError> {
    let invalid = FrameError::InvalidValue(tag);
    let (&len, rest) = bytes.split_first().ok_or(invalid)?;
    if !(1..=MAX_ORIGIN_HOST_LEN).contains(&usize::from(len)) {
        return Err(invalid);
    }
    let (host, rest) = rest.split_at_checked(usize::from(len)).ok_or(invalid)?;
    let (port, rest) = rest.split_first_chunk::<2>().ok_or(invalid)?;
    let port = Port::try_from(u16::from_be_bytes(*port)).map_err(|_| invalid)?;
    let host = read_text(tag, host)?;
    Ok((RequestedOrigin { host, port }, rest))
}
