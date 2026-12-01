// SPDX-License-Identifier: MPL-2.0
//! Checks a revocation answer for an `error` field ([oauth.md § Removal](../../../design/oauth.md#removal)).
//!
//! The body is untrusted and may hold tokens. The check returns only a `bool`: it skips each value without building it,
//! and drops serde_json's errors, which can quote the body. A top-level field's name that the JSON escapes is unescaped
//! into serde_json's scratch buffer, which is never wiped; no value is copied.

use std::fmt;
use std::iter;

use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, Visitor};

use crate::oauth_token_response::MAX_RESPONSE_LEN;

/// Whether `body` is one JSON object, in UTF-8 and at most [`MAX_RESPONSE_LEN`] bytes, with a top-level `error` whose
/// value isn't null. The name is compared after unescaping, and one such field is enough if `error` is repeated.
///
/// `false` doesn't show that there is no `error`: it is also the answer for a body that can't be read this way.
pub fn has_error_field(body: &[u8]) -> bool {
    body.len() <= MAX_RESPONSE_LEN && body.trim_ascii_start().first() == Some(&b'{') && str::from_utf8(body).is_ok_and(object_has_error)
}

/// Reading names as bytes accepts a lone surrogate escape, which has no UTF-8 form, but also a raw control character,
/// which JSON doesn't allow, so the grammar of the whole text is checked first.
fn object_has_error(text: &str) -> bool {
    serde_json::from_str::<IgnoredAny>(text).is_ok() && serde_json::from_str::<ErrorField>(text).is_ok_and(|field| field.0)
}

/// Whether an object has an `error` that isn't null.
struct ErrorField(bool);

impl<'de> Deserialize<'de> for ErrorField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(Fields)
    }
}

struct Fields;

impl<'de> Visitor<'de> for Fields {
    type Value = ErrorField;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ErrorField, A::Error> {
        iter::from_fn(|| map.next_entry::<IsError, Option<IgnoredAny>>().transpose())
            .try_fold(false, |found, entry| {
                entry.map(|(name, value)| found || (name.0 && value.is_some()))
            })
            .map(ErrorField)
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
