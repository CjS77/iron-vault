// SPDX-License-Identifier: MPL-2.0
//! The compiled-in mechanisms a provider definition picks from
//! ([oauth.md § Provider definitions](../../../../design/oauth.md#provider-definitions)). They are code, and there are
//! few of them, so adding a provider needs no code but adding a mechanism does.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::endpoint::ProviderEndpoint;

/// Whether login takes `--scope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRequirement {
    /// Login needs at least one `--scope`.
    Required,
    /// Login may name scopes.
    Optional,
    /// `--scope` is refused: the app's permissions are set at the provider, as for a GitHub App.
    None,
}

/// How login proves which account signed in.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "style", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountMechanism {
    /// The token response's OpenID Connect `id_token`, whose `iss` must be one of `issuers`.
    IdToken {
        /// The issuers the token's `iss` claim may name.
        issuers: BTreeSet<String>,
    },
    /// One GET of `url` with the new access token. The issuer is the URL's origin.
    Userinfo {
        /// The account endpoint.
        url: ProviderEndpoint,
        /// The top-level JSON field holding the account's stable identifier.
        subject: String,
        /// The top-level JSON field holding the name shown to the owner.
        display: String,
    },
}

/// Whether the provider rotates refresh tokens. A wrong `never` fails closed: the record needs login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rotation {
    /// A refresh writes nothing, unless the response carries a refresh token.
    Never,
    /// Every refresh runs the rotation transaction. A provider that rotates only sometimes is `always`.
    Always,
}

/// How the client authenticates to the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClientAuth {
    /// The client ID and secret in the form body.
    #[serde(rename = "client_secret_post")]
    SecretPost,
    /// The client ID and secret as HTTP Basic.
    #[serde(rename = "client_secret_basic")]
    SecretBasic,
}

/// How a grant is revoked at the provider.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "style", rename_all = "snake_case", deny_unknown_fields)]
pub enum Revocation {
    /// `POST` the token to `url` ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)).
    Rfc7009 {
        /// The revocation endpoint.
        url: ProviderEndpoint,
    },
    /// The provider has no RFC 7009 endpoint, so the service tells the owner to revoke at the provider.
    ///
    /// A struct variant, not a unit one, so `deny_unknown_fields` refuses `{ style = "none", url = "…" }`: serde lets a
    /// tagged unit variant ignore extra keys, and a stray `url` would read as a revocation endpoint that is never used.
    None {},
}
