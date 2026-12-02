// SPDX-License-Identifier: MPL-2.0
//! Kinds: the code that turns a stored credential into the secret text one request carries.
//!
//! This crate is the kinds bounded context. The store decrypts a credential record into [`CredentialMaterial`] and
//! calls [`resolve()`]. The kind returns a [`Resolution`] holding the bare [`SlotValue`](iron_vault_policy::SlotValue)
//! for the route's slot and the [`ScrubPatterns`] that response scrubbing must remove. v0 has two kinds, `static` and
//! `basic`. v1 adds the OAuth material, [`OAuthClient`] and [`OAuthAccount`]. An account record holds a
//! refresh token but never an access token: the service's token slot supplies the [`AccessToken`], which
//! [`resolve_token()`] resolves ([oauth.md](../../../design/oauth.md)). The login and refresh wire formats are pure
//! functions here too: the [`PkceVerifier`], [`LoginState`] and [`consent_url()`], the pasted address
//! ([`AuthorizationCode::from_paste`]), the [`TokenResponse`], and the account proof ([`verify_id_token()`],
//! [`read_userinfo()`]). Provider signatures arrive here as later kinds
//! ([future spec §2.2](../../../design/future-specifications.md#22-credential-kinds)).
//!
//! ```text
//! credential record ──store decrypts──▶ CredentialMaterial
//!                                              │
//!            Slot + AuthorizedRequest ───▶ resolve()
//!                                              │
//!                                         Resolution
//!                         ┌────────────────────┴────────────────────┐
//!                     SlotValue                                ScrubPatterns
//!       slot filling in iron-vault-policy             the scrubber in iron-vault
//!       adds the slot's format or encoding            removes them from the response
//! ```
//!
//! A kind returns bare secret text and never formats it. Slot filling owns formats and query encoding, so adding a kind
//! never touches routing.

mod basic_kind;
pub mod material;
mod oauth_account_proof;
mod oauth_error_field;
mod oauth_field;
mod oauth_kind;
mod oauth_login;
mod oauth_material;
#[cfg(test)]
mod oauth_tests;
mod oauth_token_response;
mod record_id;
pub mod resolve;
pub mod scrub;
#[cfg(test)]
mod secret_types_tests;
pub mod short_secret;
mod static_kind;

pub use basic_kind::BasicCredentialError;
pub use material::CredentialMaterial;
pub use oauth_account_proof::{AccountField, AccountProofError, read_userinfo, verify_id_token};
pub use oauth_error_field::{ErrorField, error_field};
pub use oauth_field::{MAX_SECRET_LEN, MAX_TEXT_LEN, OAuthField, OAuthFieldError};
pub use oauth_kind::AccessToken;
pub use oauth_login::{AuthorizationCode, LoginState, PasteError, PkceVerifier, RANDOM_LEN, consent_url};
pub use oauth_material::{OAuthAccount, OAuthClient, RefreshMarker, Scope, VerifiedAccount};
pub use oauth_token_response::{MAX_EXPIRES_IN, MAX_RESPONSE_LEN, ProviderError, TokenResponse, TokenResponseError};
pub use record_id::{RecordId, RecordIdError};
pub use resolve::{KindError, Resolution, resolve, resolve_token};
pub use scrub::ScrubPatterns;
pub use short_secret::{SHORT_SECRET_LEN, SecretField, ShortSecret};
