// SPDX-License-Identifier: MPL-2.0
//! The record payload v2 encoding: the plaintext a credential file encrypts
//! ([record payload v2](../../../../design/storage-formats.md#record-payload-v2)).
//!
//! The layout is hand-written, not serde or TOML, so decoding reads each secret straight out of the caller's decrypted
//! buffer into a [`SecretString`], with no intermediate `String` left unwiped on the heap
//! ([spec §14](../../../../design/iron-vault-specification.md#14-recipients-startup-and-memory)).
//!
//! A field is a big-endian `u64` length, then that many bytes. The payload, in order:
//!
//! ```text
//! "IVCR" │ 02 │ record ID (16) │ name field │ material tag │ material fields │ origin count (u64) │ origins │ source tag
//!                                           01 static: key field                each: host field,     01 direct
//!                                           02 basic: username, password        then port (u16)       entry
//!                                           03 oauth_client: client ID, client secret, provider definition
//!                                           04 oauth_refresh: refresh token, client record ID (16), scope count (u64),
//!                                              scopes, issuer, subject, display name, refresh marker (1)
//! ```
//!
//! Payload version 1, which 0.6.0-alpha wrote, is the same layout with version byte `01`, and held only the static and
//! basic kinds. It is still read, for those two tags only, so a [record upgrade](../../../../design/glossary.md#terms)
//! can rewrite it as version 2; nothing writes it.

use std::collections::BTreeSet;

use iron_vault_kinds::{
    CredentialMaterial, KindError, OAuthAccount, OAuthClient, OAuthFieldError, RecordId, RecordIdError, RefreshMarker, Scope,
    VerifiedAccount,
};
use iron_vault_policy::{CredentialName, Host, HostError, NameError, Port, PortError, ProviderDefinition, ProviderDefinitionError};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use zeroize::Zeroizing;

use super::{CredentialRecord, Source};
use crate::permitted_origins::PermittedOrigins;
use crate::wire::{Reader, WireError};

/// The first bytes of every record payload, so a payload of another type is never read as a record.
const MAGIC: [u8; 4] = *b"IVCR";
/// The payload version this code writes.
const VERSION: u8 = 2;
/// The payload version 0.6.0-alpha wrote, read only so a record upgrade can rewrite it.
const VERSION_1: u8 = 1;
/// The width of the length prefix before each variable-length field and of the origin and scope counts.
const LEN_WIDTH: usize = 8;
const TAG_STATIC: u8 = 1;
const TAG_BASIC: u8 = 2;
const TAG_OAUTH_CLIENT: u8 = 3;
const TAG_OAUTH_REFRESH: u8 = 4;
const TAG_DIRECT_ENTRY: u8 = 1;
const MARKER_CLEAR: u8 = 0;
const MARKER_SET: u8 = 1;

/// Says why a record cannot be encoded or a payload decoded. No variant carries secret bytes: secret fields are named,
/// never shown.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RecordError {
    /// The payload does not start with the record magic.
    #[error("not a credential record payload")]
    BadMagic,
    /// The payload has a version this build cannot read.
    #[error("unknown credential record payload version {0}")]
    UnknownVersion(u8),
    /// The payload ends inside a fixed-width field.
    #[error("credential record payload is truncated")]
    Truncated,
    /// A length prefix or count reaches past the end of the payload.
    #[error("credential record field length runs past the end of the payload")]
    LengthPastEnd,
    /// Bytes follow the last field.
    #[error("credential record payload has trailing bytes")]
    TrailingBytes,
    /// The record ID is not a random version 4 UUID.
    #[error(transparent)]
    InvalidId(#[from] RecordIdError),
    /// An OAuth account record's client record ID is not a random version 4 UUID.
    #[error("credential record client record ID is invalid: {0}")]
    InvalidClientRecordId(RecordIdError),
    /// A text field is not UTF-8.
    #[error("credential record {field} is not UTF-8")]
    NotUtf8 {
        /// The field, such as `"password"`.
        field: &'static str,
    },
    /// The credential name breaks the name rule.
    #[error(transparent)]
    InvalidName(#[from] NameError),
    /// A permitted host is not a valid host.
    #[error(transparent)]
    InvalidHost(#[from] HostError),
    /// A permitted host is valid but not written in its canonical form, so the payload has more than one spelling.
    #[error("credential record host is not in canonical form")]
    NonCanonicalHost,
    /// A permitted port is not a valid port.
    #[error(transparent)]
    InvalidPort(#[from] PortError),
    /// The record permits no origin.
    #[error("credential record permits no origin")]
    NoOrigins,
    /// The same origin appears twice.
    #[error("credential record lists an origin twice")]
    DuplicateOrigin,
    /// The origins are not in ascending order, so the payload is not the one encoding of its record.
    #[error("credential record origins are not in ascending order")]
    UnsortedOrigins,
    /// The same granted scope appears twice.
    #[error("credential record lists a scope twice")]
    DuplicateScope,
    /// The granted scopes are not in ascending order, so the payload is not the one encoding of its record.
    #[error("credential record scopes are not in ascending order")]
    UnsortedScopes,
    /// The material tag names no known kind.
    #[error("unknown credential material tag {0}")]
    UnknownMaterialTag(u8),
    /// The material breaks its kind's rules. The inner error names the rule, never the value.
    #[error(transparent)]
    InvalidMaterial(#[from] KindError),
    /// A field of OAuth material breaks its rule. The inner error names the field and rule, never the value.
    #[error(transparent)]
    InvalidOAuthField(#[from] OAuthFieldError),
    /// A client record's provider definition is invalid or not in its canonical form. A definition is not secret.
    #[error(transparent)]
    InvalidProvider(#[from] ProviderDefinitionError),
    /// The refresh marker byte is neither clear nor set.
    #[error("unknown credential record refresh marker {0}")]
    UnknownRefreshMarker(u8),
    /// The source tag names no known source.
    #[error("unknown credential source tag {0}")]
    UnknownSourceTag(u8),
}

/// The record payload version a payload was read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PayloadVersion {
    /// Version 1, from 0.6.0-alpha: a static or Basic record that a record upgrade rewrites.
    V1,
    /// Version 2, the version this code writes.
    V2,
}

/// One run of bytes in an encoding, so the buffer can be sized exactly before anything is written.
enum Piece<'a> {
    Byte(u8),
    /// Borrowed bytes, secret or not: a secret is copied only into the output buffer.
    Raw(&'a [u8]),
    /// Bytes made for the encoding, never secret: a port, a client record ID or a canonical provider definition.
    Owned(Vec<u8>),
    /// A length prefix or count.
    Len(usize),
}

impl Piece<'_> {
    fn len(&self) -> usize {
        match self {
            Piece::Byte(_) => 1,
            Piece::Raw(bytes) => bytes.len(),
            Piece::Owned(bytes) => bytes.len(),
            Piece::Len(_) => LEN_WIDTH,
        }
    }

    /// Writes the piece. `usize` is at most 64 bits on every Rust target, so the widening cast of a length is lossless.
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Piece::Byte(byte) => out.push(*byte),
            Piece::Raw(bytes) => out.extend_from_slice(bytes),
            Piece::Owned(bytes) => out.extend_from_slice(bytes),
            Piece::Len(len) => out.extend_from_slice(&(*len as u64).to_be_bytes()),
        }
    }
}

/// Encodes the record's v2 payload. The same record always encodes to the same bytes, because origins and scopes are
/// written in their set order and every other field has one form.
///
/// The buffer is sized exactly before writing, so it never reallocates and leaves no unwiped copy of a secret behind.
/// Fails only if a client record's provider definition cannot be written in its canonical form.
pub fn encode(record: &CredentialRecord) -> Result<Zeroizing<Vec<u8>>, RecordError> {
    let pieces = record_pieces(record)?;
    let mut out = Zeroizing::new(Vec::with_capacity(pieces.iter().map(Piece::len).sum()));
    pieces.iter().for_each(|piece| piece.write(&mut out));
    Ok(out)
}

/// Decodes the record a v2 or v1 payload holds, validated with the same value objects that build a record any other way.
pub fn decode(payload: &[u8]) -> Result<CredentialRecord, RecordError> {
    decode_versioned(payload).map(|(record, _)| record)
}

/// Decodes as [`decode`] does, and says which payload version was read, so the vault can list the records a record
/// upgrade rewrites. A version 1 payload is read only with the static or basic tag, the only kinds version 1 held.
pub(crate) fn decode_versioned(payload: &[u8]) -> Result<(CredentialRecord, PayloadVersion), RecordError> {
    let mut reader = Reader::new(payload);
    if reader.take(MAGIC.len())? != MAGIC {
        return Err(RecordError::BadMagic);
    }
    let version = match reader.u8()? {
        VERSION => PayloadVersion::V2,
        VERSION_1 => PayloadVersion::V1,
        version => return Err(RecordError::UnknownVersion(version)),
    };
    decode_body(&mut reader, version).map(|record| (record, version))
}

/// Encodes `record` as a version 1 payload, as 0.6.0-alpha wrote it: the v2 bytes with the version byte set to 1. Only
/// a static or Basic record has a version 1 encoding, so tests build vaults that need a record upgrade.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn encode_v1_for_tests(record: &CredentialRecord) -> Result<Zeroizing<Vec<u8>>, RecordError> {
    let mut payload = encode(record)?;
    payload[MAGIC.len()] = VERSION_1;
    Ok(payload)
}

fn decode_body(reader: &mut Reader<'_>, version: PayloadVersion) -> Result<CredentialRecord, RecordError> {
    let id = RecordId::from_bytes(reader.array()?)?;
    let name = CredentialName::try_from(read_text(reader, "name")?)?;
    let material = read_material(reader, version)?;
    let origins = read_origins(reader)?;
    let source = read_source(reader)?;
    reader.finish()?;
    Ok(CredentialRecord::new(id, name, material, origins, source)?)
}

fn record_pieces(record: &CredentialRecord) -> Result<Vec<Piece<'_>>, RecordError> {
    let mut pieces = vec![Piece::Raw(&MAGIC), Piece::Byte(VERSION), Piece::Raw(record.id.as_bytes())];
    pieces.extend(field(record.name.as_str().as_bytes()));
    pieces.extend(material_pieces(&record.material)?);
    pieces.push(Piece::Len(record.origins.iter().len()));
    pieces.extend(record.origins.iter().flat_map(|(host, port)| {
        let [len, host] = field(host.as_str().as_bytes());
        [len, host, Piece::Owned(port.get().to_be_bytes().to_vec())]
    }));
    pieces.push(Piece::Byte(source_tag(record.source)));
    Ok(pieces)
}

fn material_pieces(material: &CredentialMaterial) -> Result<Vec<Piece<'_>>, RecordError> {
    Ok(match material {
        CredentialMaterial::Static { key } => [Piece::Byte(TAG_STATIC)].into_iter().chain(secret_field(key)).collect(),
        CredentialMaterial::Basic { username, password } => [Piece::Byte(TAG_BASIC)]
            .into_iter()
            .chain(secret_field(username))
            .chain(secret_field(password))
            .collect(),
        CredentialMaterial::OAuthClient(client) => client_pieces(client)?,
        CredentialMaterial::OAuthAccount(account) => account_pieces(account),
    })
}

fn client_pieces(client: &OAuthClient) -> Result<Vec<Piece<'_>>, RecordError> {
    let definition = client.provider().to_canonical()?.into_bytes();
    let mut pieces = vec![Piece::Byte(TAG_OAUTH_CLIENT)];
    pieces.extend(field(client.client_id().as_bytes()));
    pieces.extend(secret_field(client.client_secret()));
    pieces.extend([Piece::Len(definition.len()), Piece::Owned(definition)]);
    Ok(pieces)
}

fn account_pieces(account: &OAuthAccount) -> Vec<Piece<'_>> {
    let mut pieces = vec![Piece::Byte(TAG_OAUTH_REFRESH)];
    pieces.extend(secret_field(account.refresh_token()));
    pieces.push(Piece::Owned(account.client().as_bytes().to_vec()));
    pieces.push(Piece::Len(account.scopes().len()));
    pieces.extend(account.scopes().iter().flat_map(|scope| field(scope.as_str().as_bytes())));
    let verified = account.account();
    [verified.issuer(), verified.subject(), verified.display_name()]
        .into_iter()
        .for_each(|text| pieces.extend(field(text.as_bytes())));
    pieces.push(Piece::Byte(marker_byte(account.marker())));
    pieces
}

fn field(bytes: &[u8]) -> [Piece<'_>; 2] {
    [Piece::Len(bytes.len()), Piece::Raw(bytes)]
}

fn secret_field(secret: &SecretString) -> [Piece<'_>; 2] {
    field(secret.expose_secret().as_bytes())
}

fn marker_byte(marker: RefreshMarker) -> u8 {
    match marker {
        RefreshMarker::Clear => MARKER_CLEAR,
        RefreshMarker::Set => MARKER_SET,
    }
}

fn source_tag(source: Source) -> u8 {
    match source {
        Source::DirectEntry => TAG_DIRECT_ENTRY,
    }
}

/// Reads the material. Version 1 knew only the static and basic tags, so it refuses any other as unknown: no version 1
/// payload with an OAuth tag was ever written.
fn read_material(reader: &mut Reader<'_>, version: PayloadVersion) -> Result<CredentialMaterial, RecordError> {
    match reader.u8()? {
        tag @ (TAG_OAUTH_CLIENT | TAG_OAUTH_REFRESH) if version == PayloadVersion::V1 => Err(RecordError::UnknownMaterialTag(tag)),
        TAG_STATIC => Ok(CredentialMaterial::Static {
            key: read_secret(reader, "key")?,
        }),
        TAG_BASIC => Ok(CredentialMaterial::Basic {
            username: read_secret(reader, "username")?,
            password: read_secret(reader, "password")?,
        }),
        TAG_OAUTH_CLIENT => read_client(reader).map(|client| CredentialMaterial::OAuthClient(Box::new(client))),
        TAG_OAUTH_REFRESH => read_account(reader).map(CredentialMaterial::OAuthAccount),
        tag => Err(RecordError::UnknownMaterialTag(tag)),
    }
}

/// Reads a client record's material. The definition must be in its canonical form, so it has one encoding too.
fn read_client(reader: &mut Reader<'_>) -> Result<OAuthClient, RecordError> {
    let client_id = read_text(reader, "client ID")?.to_owned();
    let client_secret = read_secret(reader, "client secret")?;
    let provider = ProviderDefinition::from_canonical(read_text(reader, "provider definition")?)?;
    Ok(OAuthClient::new(client_id, client_secret, provider)?)
}

fn read_account(reader: &mut Reader<'_>) -> Result<OAuthAccount, RecordError> {
    let refresh_token = read_secret(reader, "refresh token")?;
    let client = RecordId::from_bytes(reader.array()?).map_err(RecordError::InvalidClientRecordId)?;
    let scopes = read_ascending(reader, read_scope, RecordError::DuplicateScope, RecordError::UnsortedScopes)?;
    let issuer = read_text(reader, "issuer")?.to_owned();
    let subject = read_text(reader, "subject")?.to_owned();
    let display_name = read_text(reader, "display name")?.to_owned();
    let account = VerifiedAccount::new(issuer, subject, display_name)?;
    let marker = read_marker(reader)?;
    Ok(OAuthAccount::new(refresh_token, client, scopes, account, marker)?)
}

fn read_scope(reader: &mut Reader<'_>) -> Result<Scope, RecordError> {
    Ok(Scope::try_from(read_text(reader, "scope")?.to_owned())?)
}

fn read_marker(reader: &mut Reader<'_>) -> Result<RefreshMarker, RecordError> {
    match reader.u8()? {
        MARKER_CLEAR => Ok(RefreshMarker::Clear),
        MARKER_SET => Ok(RefreshMarker::Set),
        byte => Err(RecordError::UnknownRefreshMarker(byte)),
    }
}

/// Reads the origins, requiring at least one.
fn read_origins(reader: &mut Reader<'_>) -> Result<PermittedOrigins, RecordError> {
    let origins = read_ascending(reader, read_origin, RecordError::DuplicateOrigin, RecordError::UnsortedOrigins)?;
    PermittedOrigins::new(origins).map_err(|_| RecordError::NoOrigins)
}

/// Reads a count, then that many items, requiring them strictly ascending, so a payload is the one encoding of its
/// record.
fn read_ascending<'a, T: Ord>(
    reader: &mut Reader<'a>,
    item: impl Fn(&mut Reader<'a>) -> Result<T, RecordError>,
    duplicate: RecordError,
    unsorted: RecordError,
) -> Result<BTreeSet<T>, RecordError> {
    let count = reader.len()?;
    (0..count).try_fold(BTreeSet::new(), |mut items, _| {
        let next = item(reader)?;
        match items.last() {
            Some(last) if *last == next => return Err(duplicate.clone()),
            Some(last) if *last > next => return Err(unsorted.clone()),
            _ => items.insert(next),
        };
        Ok(items)
    })
}

fn read_origin(reader: &mut Reader<'_>) -> Result<(Host, Port), RecordError> {
    let text = read_text(reader, "host")?;
    let host: Host = text.parse()?;
    if host.as_str() != text {
        return Err(RecordError::NonCanonicalHost);
    }
    let port = Port::try_from(reader.u16()?)?;
    Ok((host, port))
}

fn read_source(reader: &mut Reader<'_>) -> Result<Source, RecordError> {
    match reader.u8()? {
        TAG_DIRECT_ENTRY => Ok(Source::DirectEntry),
        tag => Err(RecordError::UnknownSourceTag(tag)),
    }
}

/// Reads a length-prefixed UTF-8 field, borrowed from the payload.
fn read_text<'a>(reader: &mut Reader<'a>, field: &'static str) -> Result<&'a str, RecordError> {
    std::str::from_utf8(reader.field()?).map_err(|_| RecordError::NotUtf8 { field })
}

/// Reads the field as a secret: its one owned copy is the [`SecretString`], which zeroizes it on drop.
fn read_secret(reader: &mut Reader<'_>, field: &'static str) -> Result<SecretString, RecordError> {
    read_text(reader, field).map(SecretString::from)
}

impl From<WireError> for RecordError {
    fn from(error: WireError) -> Self {
        match error {
            WireError::Truncated => RecordError::Truncated,
            WireError::LengthPastEnd => RecordError::LengthPastEnd,
            WireError::TrailingBytes => RecordError::TrailingBytes,
        }
    }
}

#[cfg(test)]
mod oauth_tests;
#[cfg(test)]
mod tests;
