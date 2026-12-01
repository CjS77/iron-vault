// SPDX-License-Identifier: MPL-2.0
//! The `oauth_refresh` kind: puts an account record's access token into a header slot
//! ([oauth.md § Request path](../../../design/oauth.md#request-path), [§ Scrubbing](../../../design/oauth.md#scrubbing)).
//!
//! An account record never holds its access token; the service's token slot does, and hands it in. For example, the
//! token `ya29.a0` on a route whose slot is `{ header = "Authorization", format = "Bearer {}" }` becomes
//! `Authorization: Bearer ya29.a0`. This module returns only `ya29.a0`; slot filling in `iron-vault-policy` applies the
//! format. An `oauth_client` record has no counterpart here: it fills no slot, and its secret goes only to its
//! provider's endpoints.

use std::fmt;

use iron_vault_policy::{CredentialKind, Slot, SlotValue};
use secrecy::{ExposeSecret, SecretString};

use crate::oauth_field::{OAuthField, OAuthFieldError, checked_secret};
use crate::oauth_material::{OAuthAccount, OAuthClient};
use crate::record_id::RecordId;
use crate::resolve::{KindError, Resolution, slot_kind};
use crate::scrub::ScrubPatterns;

/// An access token, and the record ID of the OAuth account record it was issued for.
///
/// The ID travels with the token so that an account record resolves only a token of its own: a token slot mix-up then
/// fails the request instead of sending one account's token on another's route. The token is wiped on drop, and
/// `Debug` shows the record ID only.
pub struct AccessToken {
    record: RecordId,
    token: SecretString,
}

impl AccessToken {
    /// Accepts `token` as issued for the account record `record`, if it is non-empty, free of control characters and
    /// at most [`MAX_SECRET_LEN`](crate::MAX_SECRET_LEN) bytes.
    pub fn new(record: RecordId, token: SecretString) -> Result<Self, OAuthFieldError> {
        Ok(Self {
            record,
            token: checked_secret(OAuthField::AccessToken, token)?,
        })
    }

    /// Returns the record ID of the account record the token was issued for.
    pub fn record(&self) -> RecordId {
        self.record
    }
}

impl ExposeSecret<str> for AccessToken {
    fn expose_secret(&self) -> &str {
        self.token.expose_secret()
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccessToken {{ record: {}, token: <redacted> }}", self.record)
    }
}

/// Returns `token` as the slot value for the account record `own`, with the scrub set.
///
/// Fails with [`KindError::SlotMismatch`] for a query or `basic` slot, then with [`KindError::ForeignToken`] when the
/// token was issued for another record, then with [`KindError::NonAsciiHeaderValue`] when it is not ASCII. The record
/// comes before the text, so a token slot mix-up is reported as one whatever the token holds.
pub(crate) fn resolve(
    account: &OAuthAccount,
    own: RecordId,
    client: &OAuthClient,
    token: &AccessToken,
    slot: &Slot,
) -> Result<Resolution, KindError> {
    if !matches!(slot, Slot::Header(_)) {
        return Err(KindError::SlotMismatch {
            kind: CredentialKind::OAuthRefresh.as_str(),
            slot: slot_kind(slot),
        });
    }
    if token.record() != own {
        return Err(KindError::ForeignToken);
    }
    if !token.expose_secret().is_ascii() {
        return Err(KindError::NonAsciiHeaderValue);
    }
    let value = SlotValue::new(SecretString::from(token.expose_secret()))?;
    Ok(Resolution::new(value, scrub_set(account, client, token)))
}

/// Builds the patterns scrubbed from a response on an account record's route: the access token in every encoding the
/// `static` kind uses, since it was sent verbatim, and the refresh token and client secret as sent and URL-encoded.
/// Neither of those two is ever sent on a caller's route: they go only to the provider's token endpoint, in a form
/// body or, for `client_secret_basic`, base64-encoded with the client ID in `Authorization: Basic`, and provider
/// responses are never relayed, so the raw and URL-encoded forms cover an accidental echo.
fn scrub_set(account: &OAuthAccount, client: &OAuthClient, token: &AccessToken) -> ScrubPatterns {
    let mut patterns = ScrubPatterns::default();
    patterns.insert_encodings(token.expose_secret());
    [account.refresh_token(), client.client_secret()]
        .iter()
        .for_each(|secret| patterns.insert_url_forms(secret.expose_secret()));
    patterns
}
