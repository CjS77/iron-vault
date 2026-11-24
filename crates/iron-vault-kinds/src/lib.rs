// SPDX-License-Identifier: MPL-2.0
//! Kinds: the code that turns a stored credential into the secret text one request carries.
//!
//! This crate is the kinds bounded context. The store decrypts a credential record into [`CredentialMaterial`] and
//! calls [`resolve()`]. The kind returns a [`Resolution`] holding the bare [`SlotValue`](iron_vault_policy::SlotValue)
//! for the route's slot and the [`ScrubPatterns`] that response scrubbing must remove. v0 has two kinds, `static` and
//! `basic`. v1 adds the OAuth material, [`OAuthClient`] and [`OAuthAccount`], and an account record's
//! [`AccessToken`] resolves through [`resolve_token()`] ([oauth.md](../../../design/oauth.md)). Provider signatures arrive
//! here as later kinds ([future spec §2.2](../../../design/future-specifications.md#22-credential-kinds)).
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
mod oauth_field;
mod oauth_kind;
mod oauth_material;
#[cfg(test)]
mod oauth_tests;
mod record_id;
pub mod resolve;
pub mod scrub;
#[cfg(test)]
mod secret_types_tests;
pub mod short_secret;
mod static_kind;

pub use basic_kind::BasicCredentialError;
pub use material::CredentialMaterial;
pub use oauth_field::{MAX_SECRET_LEN, MAX_TEXT_LEN, OAuthField, OAuthFieldError};
pub use oauth_kind::AccessToken;
pub use oauth_material::{OAuthAccount, OAuthClient, RefreshMarker, Scope, VerifiedAccount};
pub use record_id::{RecordId, RecordIdError};
pub use resolve::{KindError, Resolution, resolve, resolve_token};
pub use scrub::ScrubPatterns;
pub use short_secret::{SHORT_SECRET_LEN, SecretField, ShortSecret};
