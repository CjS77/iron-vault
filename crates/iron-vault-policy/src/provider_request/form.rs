// SPDX-License-Identifier: MPL-2.0
//! Renders a provider request's form body and `Authorization` header in wiped buffers sized up front, so writing a
//! secret never reallocates and strands a copy.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};
use url::form_urlencoded::byte_serialize;

use super::{ClientCredentials, ProviderRequestError};
use crate::header_value::{HeaderValue, HeaderValueError};

/// The form fields a provider request may carry, and the only ones it can. None needs encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FormField {
    GrantType,
    Code,
    RedirectUri,
    CodeVerifier,
    RefreshToken,
    Token,
    TokenTypeHint,
    ClientId,
    ClientSecret,
}

impl FormField {
    fn as_str(self) -> &'static str {
        match self {
            Self::GrantType => "grant_type",
            Self::Code => "code",
            Self::RedirectUri => "redirect_uri",
            Self::CodeVerifier => "code_verifier",
            Self::RefreshToken => "refresh_token",
            Self::Token => "token",
            Self::TokenTypeHint => "token_type_hint",
            Self::ClientId => "client_id",
            Self::ClientSecret => "client_secret",
        }
    }
}

/// Writes `pairs` as an `application/x-www-form-urlencoded` body, in their order.
pub(super) fn form_body(pairs: &[(FormField, &str)]) -> Zeroizing<String> {
    let separators = pairs.len().saturating_sub(1);
    let len = pairs
        .iter()
        .map(|(field, value)| field.as_str().len() + 1 + form_encoded_len(value))
        .sum::<usize>()
        + separators;
    pairs
        .iter()
        .enumerate()
        .fold(Zeroizing::new(String::with_capacity(len)), |mut body, (index, (field, value))| {
            if index > 0 {
                body.push('&');
            }
            body.push_str(field.as_str());
            body.push('=');
            push_encoded(&mut body, value);
            body
        })
}

/// `Basic` with the client ID and secret each form-encoded before they are joined
/// ([RFC 6749 §2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1)), so a `:` in the ID cannot move the split.
///
/// The value is encoded straight into its wiped buffer with `encode_slice`: `encode_string` goes through base64's
/// chunked encoder, which leaves an unwiped stack copy of the joined pair.
pub(super) fn basic_authorization(client: &ClientCredentials<'_>) -> Result<HeaderValue, ProviderRequestError> {
    let secret = client.secret.expose_secret();
    let mut pair = Zeroizing::new(String::with_capacity(form_encoded_len(client.id) + 1 + form_encoded_len(secret)));
    push_encoded(&mut pair, client.id);
    pair.push(':');
    push_encoded(&mut pair, secret);
    let prefix = b"Basic ";
    let encoded = base64::encoded_len(pair.len(), true).ok_or(ProviderRequestError::BasicEncoding)?;
    let mut value = Zeroizing::new(vec![0; prefix.len() + encoded]);
    value[..prefix.len()].copy_from_slice(prefix);
    STANDARD
        .encode_slice(pair.as_bytes(), &mut value[prefix.len()..])
        .map_err(|_| ProviderRequestError::BasicEncoding)?;
    Ok(HeaderValue::try_from(value.as_slice())?)
}

/// `Bearer` with the access token as the provider returned it.
pub(super) fn bearer_authorization(token: &SecretString) -> Result<HeaderValue, HeaderValueError> {
    let token = token.expose_secret();
    let prefix = "Bearer ";
    let mut value = Zeroizing::new(String::with_capacity(prefix.len() + token.len()));
    value.push_str(prefix);
    value.push_str(token);
    header(&value)
}

/// A header value from `text`; only a provider's access token can fail, by holding a control character.
pub(super) fn header(text: &str) -> Result<HeaderValue, HeaderValueError> {
    HeaderValue::try_from(text)
}

fn form_encoded_len(value: &str) -> usize {
    byte_serialize(value.as_bytes()).map(str::len).sum()
}

fn push_encoded(out: &mut String, value: &str) {
    byte_serialize(value.as_bytes()).for_each(|chunk| out.push_str(chunk));
}
