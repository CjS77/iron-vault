// SPDX-License-Identifier: MPL-2.0
//! Checks a revocation answer for an `error` field ([oauth.md § Removal](../../../design/oauth.md#removal)).
//!
//! The body is untrusted and may hold tokens. The check returns only an [`ErrorField`]: it skips each value without
//! building it, and drops serde_json's errors, which can quote the body. A top-level field's name that the JSON escapes
//! is unescaped into serde_json's scratch buffer, which is never wiped; no value is copied.

use std::fmt;
use std::iter;

use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, Visitor};

use crate::oauth_token_response::MAX_RESPONSE_LEN;

/// The byte order mark some servers put before a UTF-8 body. JSON doesn't allow it, so it is read past.
const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";

/// What a revocation answer's body says about a top-level `error` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorField {
    /// The body isn't a JSON object, such as an empty body, plain text, HTML or a compressed body, or it is one with no
    /// top-level `error`, or only a null one.
    Absent,
    /// The body is one JSON object with a top-level `error` whose value isn't null.
    Present,
    /// The body starts as a JSON object but isn't one, in UTF-8 and at most [`MAX_RESPONSE_LEN`] bytes, so an `error`
    /// may be there unread.
    Unreadable,
}

/// Reads `body`, after any byte order mark, as [`ErrorField`] says. A body is taken to be a JSON object when its first
/// byte other than ASCII whitespace is `{`. ASCII whitespace includes form feed, which JSON doesn't, so a form feed
/// before `{` makes the body [`Unreadable`](ErrorField::Unreadable): a failure, never a missed `error`. The name `error`
/// is compared after unescaping, and one field whose value isn't null is enough if `error` is repeated.
pub fn error_field(body: &[u8]) -> ErrorField {
    let body = body.strip_prefix(BYTE_ORDER_MARK).unwrap_or(body);
    if body.trim_ascii_start().first() != Some(&b'{') {
        return ErrorField::Absent;
    }
    match str::from_utf8(body) {
        Ok(text) if body.len() <= MAX_RESPONSE_LEN => object_error(text),
        _ => ErrorField::Unreadable,
    }
}

/// Reading names as bytes accepts a lone surrogate escape, which has no UTF-8 form, but also a raw control character,
/// which JSON doesn't allow, so the grammar of the whole text is checked first.
fn object_error(text: &str) -> ErrorField {
    if serde_json::from_str::<IgnoredAny>(text).is_err() {
        return ErrorField::Unreadable;
    }
    match serde_json::from_str::<Found>(text) {
        Ok(Found(true)) => ErrorField::Present,
        Ok(Found(false)) => ErrorField::Absent,
        Err(_) => ErrorField::Unreadable,
    }
}

/// Whether an object has an `error` that isn't null.
struct Found(bool);

impl<'de> Deserialize<'de> for Found {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(Fields)
    }
}

struct Fields;

impl<'de> Visitor<'de> for Fields {
    type Value = Found;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Found, A::Error> {
        iter::from_fn(|| map.next_entry::<IsError, Option<IgnoredAny>>().transpose())
            .try_fold(false, |found, entry| {
                entry.map(|(name, value)| found || (name.0 && value.is_some()))
            })
            .map(Found)
    }
}

/// Whether a field's name is `error`; the name isn't kept.
struct IsError(bool);

impl<'de> Deserialize<'de> for IsError {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_bytes(Name)
    }
}

struct Name;

impl Visitor<'_> for Name {
    type Value = IsError;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a field name")
    }

    fn visit_bytes<E: Error>(self, name: &[u8]) -> Result<IsError, E> {
        Ok(IsError(name == b"error"))
    }
}

#[cfg(test)]
mod tests;
