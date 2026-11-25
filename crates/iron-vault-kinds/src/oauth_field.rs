// SPDX-License-Identifier: MPL-2.0
//! The rules every text field of OAuth material follows ([oauth.md § Records](../../../design/oauth.md#records)).
//!
//! Each field is non-empty, free of control characters and bounded in length. A token or secret goes into a header or a
//! form field, where a CR or LF could split the message, and a bound keeps one record from growing without limit. An
//! error names the field and the rule, never the value, so it is safe to log whether or not the field is secret.

use std::fmt;

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

/// The most bytes a client secret, refresh token, access token, authorization code or `id_token` may hold. Provider
/// tokens are far shorter (Google documents up to 2048 bytes for an access token); the bound leaves room for a large JWT
/// without letting one field take over a record.
pub const MAX_SECRET_LEN: usize = 8192;

/// The most bytes a client ID, scope, issuer, subject or display name may hold. Each is an identifier or a URL that
/// providers keep well under this.
pub const MAX_TEXT_LEN: usize = 512;

/// Names a field of OAuth material in an error. It never carries the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthField {
    /// The client record's client ID.
    ClientId,
    /// The client record's client secret.
    ClientSecret,
    /// The account record's refresh token.
    RefreshToken,
    /// An access token issued for an account record.
    AccessToken,
    /// The authorization code from a pasted address.
    AuthorizationCode,
    /// The OpenID Connect `id_token` of a token response.
    IdToken,
    /// One granted scope.
    Scope,
    /// The verified account's issuer.
    Issuer,
    /// The verified account's subject identifier.
    Subject,
    /// The verified account's display name.
    DisplayName,
}

impl fmt::Display for OAuthField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OAuthField::ClientId => "client ID",
            OAuthField::ClientSecret => "client secret",
            OAuthField::RefreshToken => "refresh token",
            OAuthField::AccessToken => "access token",
            OAuthField::AuthorizationCode => "authorization code",
            OAuthField::IdToken => "id_token",
            OAuthField::Scope => "scope",
            OAuthField::Issuer => "issuer",
            OAuthField::Subject => "subject",
            OAuthField::DisplayName => "display name",
        })
    }
}

/// Says which rule a field of OAuth material breaks. It names the field and the rule, never the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OAuthFieldError {
    /// The field is empty.
    #[error("{0} is empty")]
    Empty(OAuthField),
    /// The field holds CR, LF, NUL or another Unicode control character.
    #[error("{0} contains a control character")]
    ControlChar(OAuthField),
    /// The field is longer than its bound.
    #[error("{field} is longer than {max} bytes")]
    TooLong {
        /// The field.
        field: OAuthField,
        /// Its bound in bytes.
        max: usize,
    },
    /// A scope holds a space, `"`, `\` or a non-ASCII character, which
    /// [RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3) leaves out of a scope token.
    #[error("scope contains a character RFC 6749 does not allow in a scope")]
    ScopeChar,
}

/// Checks `text` as `field`: non-empty, no control character, at most `max` bytes.
pub(crate) fn check(field: OAuthField, text: &str, max: usize) -> Result<(), OAuthFieldError> {
    if text.is_empty() {
        Err(OAuthFieldError::Empty(field))
    } else if text.len() > max {
        Err(OAuthFieldError::TooLong { field, max })
    } else if text.chars().any(char::is_control) {
        Err(OAuthFieldError::ControlChar(field))
    } else {
        Ok(())
    }
}

/// Checks a non-secret text field against [`MAX_TEXT_LEN`] and hands it back.
pub(crate) fn checked_text(field: OAuthField, text: String) -> Result<String, OAuthFieldError> {
    check(field, &text, MAX_TEXT_LEN).map(|()| text)
}

/// Checks a secret field against [`MAX_SECRET_LEN`] where it lies, so it is never copied, and hands it back.
pub(crate) fn checked_secret(field: OAuthField, secret: SecretString) -> Result<SecretString, OAuthFieldError> {
    check(field, secret.expose_secret(), MAX_SECRET_LEN).map(|()| secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_must_be_non_empty_short_and_free_of_control_characters() {
        assert_eq!(check(OAuthField::Issuer, "https://accounts.google.com", 64), Ok(()));
        assert_eq!(check(OAuthField::Issuer, "", 64), Err(OAuthFieldError::Empty(OAuthField::Issuer)));
        assert_eq!(
            check(OAuthField::Subject, "a\tb", 64),
            Err(OAuthFieldError::ControlChar(OAuthField::Subject))
        );
        assert_eq!(
            check(OAuthField::Subject, "a\u{85}b", 64),
            Err(OAuthFieldError::ControlChar(OAuthField::Subject))
        );
        assert_eq!(
            check(OAuthField::ClientId, &"x".repeat(65), 64),
            Err(OAuthFieldError::TooLong {
                field: OAuthField::ClientId,
                max: 64
            })
        );
        assert_eq!(check(OAuthField::ClientId, &"x".repeat(64), 64), Ok(()));
    }

    #[test]
    fn the_bound_counts_bytes_not_characters() {
        let text = "é".repeat(33);
        assert_eq!(
            check(OAuthField::DisplayName, &text, 64),
            Err(OAuthFieldError::TooLong {
                field: OAuthField::DisplayName,
                max: 64
            })
        );
    }

    #[test]
    fn errors_name_the_field_and_rule_only() {
        let secret = SecretString::from("QZJW\r\nX");
        let err = checked_secret(OAuthField::RefreshToken, secret).unwrap_err();
        assert_eq!(err.to_string(), "refresh token contains a control character");
        assert!(!format!("{err:?}").contains("QZJW"));
    }
}
