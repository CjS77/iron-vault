// SPDX-License-Identifier: MPL-2.0
//! The `basic` kind: sends a username and password as HTTP `Basic` authorization
//! ([spec §9](../../../design/iron-vault-specification.md#9-url-header-and-slot-rules),
//! [future spec §2.2](../../../design/future-specifications.md#22-credential-kinds),
//! [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617)).
//!
//! The kind joins the pair as `username:password` and base64-encodes it into the `Basic` authorization token. Slot
//! filling then writes `Authorization: Basic <token>`. The example from RFC 7617:
//!
//! ```text
//! username "Aladdin", password "open sesame"
//!   ──▶ "Aladdin:open sesame"
//!   ──▶ token "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
//!   ──▶ Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==
//! ```

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iron_vault_policy::{AuthorizedRequest, Slot, SlotValue};
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use crate::resolve::{KindError, Resolution, slot_kind};
use crate::scrub::{ScrubPatterns, copy};

/// The kind's name in errors.
const KIND: &str = "basic";

/// The scheme and separator that slot filling writes before the token
/// ([RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617#section-2)). The scrub patterns include the token with this
/// prefix, the complete `Authorization` header value.
const SCHEME_PREFIX: &str = "Basic ";

/// Says why a username or password cannot form a `Basic` authorization token. The message names the broken rule, never
/// the value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BasicCredentialError {
    /// The username is empty.
    #[error("basic credential username is empty")]
    EmptyUsername,
    /// The username contains `:`, which would move the split between username and password
    /// ([RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617#section-2)).
    #[error("basic credential username contains ':'")]
    ColonInUsername,
    /// The username or password contains a control character, which
    /// [RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617#section-2) forbids in both.
    #[error("basic credential contains a control character")]
    ControlChar,
}

/// Returns the `Basic` authorization token as the slot value, with its scrub patterns.
///
/// Fails with [`KindError::SlotMismatch`] for a `header` or `query` slot: either would send the token without its
/// `Basic` scheme, which no upstream accepts.
pub(crate) fn resolve(
    username: &SecretString,
    password: &SecretString,
    slot: &Slot,
    _request: &AuthorizedRequest,
) -> Result<Resolution, KindError> {
    if !matches!(slot, Slot::Basic) {
        return Err(KindError::SlotMismatch {
            kind: KIND,
            slot: slot_kind(slot),
        });
    }
    let (username, password) = (username.expose_secret(), password.expose_secret());
    validate(username, password)?;
    let user_pass = join(&[username, ":", password]);
    let value = SlotValue::new(SecretString::from(STANDARD.encode(user_pass.as_bytes())))?;
    let patterns = scrub_patterns(value.expose_secret(), &user_pass, username, password);
    Ok(Resolution::new(value, patterns))
}

/// Checks a username and password against [RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617#section-2) without
/// building a token.
pub(crate) fn validate(username: &str, password: &str) -> Result<(), BasicCredentialError> {
    if username.is_empty() {
        Err(BasicCredentialError::EmptyUsername)
    } else if username.contains(':') {
        Err(BasicCredentialError::ColonInUsername)
    } else if username.chars().chain(password.chars()).any(char::is_control) {
        Err(BasicCredentialError::ControlChar)
    } else {
        Ok(())
    }
}

/// Builds the scrub patterns for a Basic credential:
///
/// - the token, which is the pair in standard base64 with padding, and the complete `Authorization` header value
///   (`Basic <token>`), each only as sent;
/// - the `username:password` pair, unencoded and URL-encoded in both hex cases;
/// - the password, or the username when the password is empty, unencoded and URL-encoded in both hex cases.
///
/// The username alone is scrubbed only when the password is empty. Then the username is the API key (Stripe's
/// `sk_live_…:` is one), and an upstream error may echo it. Beside a password, the username is usually an email
/// address or account ID, and scrubbing it would corrupt ordinary responses.
fn scrub_patterns(token: &str, user_pass: &str, username: &str, password: &str) -> ScrubPatterns {
    let mut patterns = ScrubPatterns::default();
    patterns.insert(copy(token.as_bytes()));
    patterns.insert(copy(join(&[SCHEME_PREFIX, token]).as_bytes()));
    patterns.insert_url_forms(user_pass);
    if password.is_empty() {
        patterns.insert_url_forms(username);
    } else {
        patterns.insert_url_forms(password);
    }
    patterns
}

/// Concatenates `parts` into a wiped-on-drop buffer sized up front, so building it never reallocates and leaves no
/// unwiped copy behind.
fn join(parts: &[&str]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(parts.iter().map(|part| part.len()).sum()));
    parts.iter().for_each(|part| out.push_str(part));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterns(username: &str, password: &str) -> Vec<String> {
        let user_pass = join(&[username, ":", password]);
        let token = STANDARD.encode(user_pass.as_bytes());
        scrub_patterns(&token, &user_pass, username, password)
            .iter()
            .map(|p| String::from_utf8(p.to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn rfc_7617_example_token() {
        assert_eq!(
            STANDARD.encode(join(&["Aladdin", ":", "open sesame"]).as_bytes()),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }

    #[test]
    fn username_rules_name_the_rule_only() {
        assert_eq!(validate("", "QZJW"), Err(BasicCredentialError::EmptyUsername));
        assert_eq!(validate("QZ:JW", "x"), Err(BasicCredentialError::ColonInUsername));
    }

    #[test]
    fn control_characters_are_refused_in_either_field() {
        [
            ("QZ\nJW", "x"),
            ("u", "QZ\nJW"),
            ("u", "QZ\rJW"),
            ("u", "QZ\0JW"),
            ("u\t", "p"),
            ("u", "\u{85}"),
        ]
        .iter()
        .for_each(|(username, password)| assert_eq!(validate(username, password), Err(BasicCredentialError::ControlChar)));
    }

    #[test]
    fn empty_password_and_non_ascii_are_accepted() {
        assert_eq!(validate("u", ""), Ok(()));
        assert_eq!(validate("ünï", "pässwörd"), Ok(()));
    }

    #[test]
    fn pattern_set_holds_every_form_and_not_the_username() {
        let found = patterns("alice@example.com", "p/w");
        let token = "YWxpY2VAZXhhbXBsZS5jb206cC93";
        [
            token.to_owned(),
            format!("Basic {token}"),
            "alice@example.com:p/w".to_owned(),
            "alice%40example.com%3Ap%2Fw".to_owned(),
            "alice%40example.com%3ap%2fw".to_owned(),
            "p/w".to_owned(),
            "p%2Fw".to_owned(),
            "p%2fw".to_owned(),
        ]
        .iter()
        .for_each(|expected| assert!(found.contains(expected), "{expected} missing from {found:?}"));
        assert_eq!(found.len(), 8, "{found:?}");
        assert!(
            !found.iter().any(|f| f == "alice@example.com" || f == "alice%40example.com"),
            "{found:?}"
        );
    }

    #[test]
    fn empty_password_scrubs_the_username_as_the_secret() {
        let found = patterns("sk_live/abc123", "");
        [
            "sk_live/abc123",
            "sk_live%2Fabc123",
            "sk_live%2fabc123",
            "sk_live/abc123:",
            "sk_live%2Fabc123%3A",
        ]
        .iter()
        .for_each(|expected| assert!(found.iter().any(|f| f == expected), "{expected} missing from {found:?}"));
    }
}
