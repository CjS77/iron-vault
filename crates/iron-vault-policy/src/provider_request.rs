// SPDX-License-Identifier: MPL-2.0
//! Builds and checks a provider request: a request the service itself sends to a provider endpoint
//! ([oauth.md § Provider requests](../../../design/oauth.md#provider-requests),
//! [glossary: *Provider request*](../../../design/glossary.md#terms)).
//!
//! A provider request is the one place a secret may go into a body, so it may go only to an endpoint sealed in the OAuth
//! client record's [`ProviderDefinition`]. The service describes what it wants as a [`ProviderRequestPlan`] and sends only
//! the [`CheckedProviderRequest`] that [`check_provider_request`] returns:
//!
//! ```text
//! ProviderRequestPlan
//!   │ the definition names an endpoint for the purpose ───────── NoEndpoint
//!   │ https, no user info, query or fragment ─────────────────── Scheme / UserInfo / Query / Fragment
//!   │ the URL is that endpoint, byte for byte ────────────────── Endpoint
//!   │ its origin is among the client record's permitted origins ── Origin
//!   │ headers from a fixed set, form fields in a fixed order ──── HeaderValue
//!   ▼
//! CheckedProviderRequest
//! ```

mod form;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;

use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use url::Url;

use crate::header_value::{HeaderValue, HeaderValueError};
use crate::host::Host;
use crate::method::Method;
use crate::port::Port;
use crate::provider_definition::{AccountMechanism, ClientAuth, ProviderDefinition, ProviderEndpoint, Revocation};

use form::{FormField, basic_authorization, bearer_authorization, form_body, header};

/// The OAuth client record's client ID and client secret, borrowed for one provider request. No `Clone` or `Copy`, as
/// for every secret-bearing type, so it is passed by reference.
#[derive(Debug)]
pub struct ClientCredentials<'a> {
    /// The client ID, which the consent URL shows too, so it is not a secret.
    pub id: &'a str,
    /// The client secret.
    pub secret: &'a SecretString,
}

/// What the service means to send, one variant per purpose. Each carries the URL the service read from the definition,
/// which the check compares with the definition again, and the secrets the purpose needs, borrowed so that none is
/// copied before the check renders it into wiped memory. `Debug` redacts every secret.
#[derive(Debug)]
pub enum ProviderRequestPlan<'a> {
    /// Redeems an authorization code at the token endpoint, with the PKCE verifier ([Login](../../../design/oauth.md#login)
    /// step 4). The `redirect_uri` is the definition's redirect.
    AuthorizationCode {
        /// The token endpoint.
        url: Url,
        /// The client's ID and secret.
        client: ClientCredentials<'a>,
        /// The code from the pasted address.
        code: &'a SecretString,
        /// The PKCE verifier the consent URL's challenge was made from.
        verifier: &'a SecretString,
    },
    /// Spends a refresh token at the token endpoint ([Refresh](../../../design/oauth.md#refresh)).
    Refresh {
        /// The token endpoint.
        url: Url,
        /// The client's ID and secret.
        client: ClientCredentials<'a>,
        /// The refresh token to spend.
        refresh_token: &'a SecretString,
    },
    /// One GET of the `userinfo` account endpoint with the new access token.
    Account {
        /// The account endpoint.
        url: Url,
        /// The access token the code exchange returned.
        access_token: &'a SecretString,
    },
    /// Revokes a refresh token at the `rfc7009` revocation endpoint.
    Revocation {
        /// The revocation endpoint.
        url: Url,
        /// The client's ID and secret, which [RFC 7009 §2.1](https://www.rfc-editor.org/rfc/rfc7009#section-2.1) asks for.
        client: ClientCredentials<'a>,
        /// The refresh token to revoke.
        refresh_token: &'a SecretString,
    },
}

/// The headers a provider request may carry, and the only ones it can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderHeader {
    /// `Content-Type: application/x-www-form-urlencoded`, on a request with a form body.
    ContentType,
    /// `Accept: application/json`.
    Accept,
    /// `User-Agent: iron-vault`.
    UserAgent,
    /// `Authorization: Basic` for `client_secret_basic`, or `Authorization: Bearer` on the account request.
    Authorization,
}

impl ProviderHeader {
    /// The field name, in lowercase as HTTP/2 writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ContentType => "content-type",
            Self::Accept => "accept",
            Self::UserAgent => "user-agent",
            Self::Authorization => "authorization",
        }
    }
}

/// Which rule a provider request plan failed. Variants carry nothing, since the URL and values may come from a provider.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProviderRequestError {
    /// The definition names no endpoint for the purpose: an account request under `id_token`, or a revocation under
    /// `none`.
    #[error("provider request: the provider definition names no endpoint for this request")]
    NoEndpoint,
    /// The scheme is not `https`.
    #[error("provider request: the scheme is not https")]
    Scheme,
    /// The URL has a username or a password.
    #[error("provider request: the URL has user info")]
    UserInfo,
    /// The URL has a query.
    #[error("provider request: the URL has a query")]
    Query,
    /// The URL has a fragment.
    #[error("provider request: the URL has a fragment")]
    Fragment,
    /// The URL is not the definition's endpoint for the purpose.
    #[error("provider request: the URL is not the provider definition's endpoint")]
    Endpoint,
    /// The client record does not permit the endpoint's host and port.
    #[error("provider request: the client record does not permit this host and port")]
    Origin,
    /// The access token cannot go in a header: it holds CR, LF, NUL or another control character.
    #[error("provider request: a header value is invalid: {0}")]
    HeaderValue(#[from] HeaderValueError),
    /// The Basic credentials are too long to base64-encode. A buffer sized by `base64::encoded_len` rules this out, but it
    /// is an error rather than a panic.
    #[error("provider request: the Basic credentials cannot be encoded")]
    BasicEncoding,
}

/// A provider request that passed [`check_provider_request`]; the only form the provider client sends.
///
/// Only the check builds one and nothing changes it afterwards. There is no `Clone`, so its secrets are not copied
/// further, and they are wiped on drop. `Debug` shows header values and the body only by length.
pub struct CheckedProviderRequest {
    method: Method,
    url: Url,
    headers: Vec<(ProviderHeader, HeaderValue)>,
    body: Option<Zeroizing<String>>,
}

/// Checks `plan` against the provider `definition` sealed in the OAuth client record and that record's permitted
/// `client_origins`, and renders its headers and form body.
///
/// The URL must equal the definition's endpoint for the plan's purpose after parsing, byte for byte, so no plan can
/// send a secret to another host, port or path. The method is the endpoint's own: `POST` for the token and revocation
/// endpoints, `GET` for the account endpoint.
pub fn check_provider_request(
    plan: ProviderRequestPlan<'_>,
    definition: &ProviderDefinition,
    client_origins: &BTreeSet<(Host, Port)>,
) -> Result<CheckedProviderRequest, ProviderRequestError> {
    let endpoint = plan.endpoint(definition).ok_or(ProviderRequestError::NoEndpoint)?;
    check_form(plan.url())?;
    require(plan.url().as_str() == endpoint.as_url().as_str(), ProviderRequestError::Endpoint)?;
    require(client_origins.contains(&endpoint.origin()), ProviderRequestError::Origin)?;
    let redirect = definition.redirect().to_string();
    let body = plan.form(definition.client_auth(), &redirect).map(|pairs| form_body(&pairs));
    let headers = plan.headers(definition.client_auth())?;
    Ok(CheckedProviderRequest {
        method: plan.method(),
        url: plan.into_url(),
        headers,
        body,
    })
}

impl CheckedProviderRequest {
    /// The endpoint's method.
    pub fn method(&self) -> Method {
        self.method
    }

    /// The endpoint's URL.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The headers, in their fixed order.
    pub fn headers(&self) -> impl Iterator<Item = (ProviderHeader, &HeaderValue)> {
        self.headers.iter().map(|(name, value)| (*name, value))
    }

    /// The `application/x-www-form-urlencoded` body, for a token request or a revocation.
    pub fn body(&self) -> Option<&str> {
        self.body.as_ref().map(|body| body.as_str())
    }
}

impl fmt::Debug for CheckedProviderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckedProviderRequest")
            .field("method", &self.method)
            .field("url", &self.url.as_str())
            .field("headers", &self.headers)
            .field("body_len", &self.body.as_ref().map(|body| body.len()))
            .finish()
    }
}

impl ProviderRequestPlan<'_> {
    fn url(&self) -> &Url {
        match self {
            Self::AuthorizationCode { url, .. } | Self::Refresh { url, .. } | Self::Account { url, .. } | Self::Revocation { url, .. } => {
                url
            }
        }
    }

    fn into_url(self) -> Url {
        match self {
            Self::AuthorizationCode { url, .. } | Self::Refresh { url, .. } | Self::Account { url, .. } | Self::Revocation { url, .. } => {
                url
            }
        }
    }

    fn method(&self) -> Method {
        match self {
            Self::Account { .. } => Method::Get,
            Self::AuthorizationCode { .. } | Self::Refresh { .. } | Self::Revocation { .. } => Method::Post,
        }
    }

    /// The definition's endpoint for this purpose, if it names one.
    fn endpoint<'d>(&self, definition: &'d ProviderDefinition) -> Option<&'d ProviderEndpoint> {
        match (self, definition.account(), definition.revoke()) {
            (Self::AuthorizationCode { .. } | Self::Refresh { .. }, _, _) => Some(definition.token()),
            (Self::Account { .. }, AccountMechanism::Userinfo { url, .. }, _) => Some(url),
            (Self::Revocation { .. }, _, Revocation::Rfc7009 { url }) => Some(url),
            (Self::Account { .. }, AccountMechanism::IdToken { .. }, _) | (Self::Revocation { .. }, _, Revocation::None {}) => None,
        }
    }

    /// The client whose secret goes in the form or the Basic header; the account request carries none.
    fn client(&self) -> Option<&ClientCredentials<'_>> {
        match self {
            Self::AuthorizationCode { client, .. } | Self::Refresh { client, .. } | Self::Revocation { client, .. } => Some(client),
            Self::Account { .. } => None,
        }
    }

    /// The form fields in their fixed order: the purpose's own, then the client's under `client_secret_post`. RFC 6749
    /// §4.1.3 sends `client_id` in the form only when the client does not authenticate with Basic.
    fn form<'v>(&'v self, auth: ClientAuth, redirect: &'v str) -> Option<Vec<(FormField, &'v str)>> {
        let own = self.own_fields(redirect)?;
        let client = match (self.client(), auth) {
            (Some(client), ClientAuth::SecretPost) => vec![
                (FormField::ClientId, client.id),
                (FormField::ClientSecret, client.secret.expose_secret()),
            ],
            (Some(_), ClientAuth::SecretBasic) | (None, _) => Vec::new(),
        };
        Some(own.into_iter().chain(client).collect())
    }

    fn own_fields<'v>(&'v self, redirect: &'v str) -> Option<Vec<(FormField, &'v str)>> {
        match self {
            Self::AuthorizationCode { code, verifier, .. } => Some(vec![
                (FormField::GrantType, "authorization_code"),
                (FormField::Code, code.expose_secret()),
                (FormField::RedirectUri, redirect),
                (FormField::CodeVerifier, verifier.expose_secret()),
            ]),
            Self::Refresh { refresh_token, .. } => Some(vec![
                (FormField::GrantType, "refresh_token"),
                (FormField::RefreshToken, refresh_token.expose_secret()),
            ]),
            Self::Revocation { refresh_token, .. } => Some(vec![
                (FormField::Token, refresh_token.expose_secret()),
                (FormField::TokenTypeHint, "refresh_token"),
            ]),
            Self::Account { .. } => None,
        }
    }

    /// The headers in their fixed order.
    fn headers(&self, auth: ClientAuth) -> Result<Vec<(ProviderHeader, HeaderValue)>, ProviderRequestError> {
        let content_type = match self {
            Self::Account { .. } => None,
            Self::AuthorizationCode { .. } | Self::Refresh { .. } | Self::Revocation { .. } => {
                Some((ProviderHeader::ContentType, header("application/x-www-form-urlencoded")?))
            }
        };
        let authorization = match (self, self.client(), auth) {
            (Self::Account { access_token, .. }, _, _) => Some(bearer_authorization(access_token)?),
            (_, Some(client), ClientAuth::SecretBasic) => Some(basic_authorization(client)?),
            (_, Some(_), ClientAuth::SecretPost) | (_, None, _) => None,
        };
        Ok([
            content_type,
            Some((ProviderHeader::Accept, header("application/json")?)),
            Some((ProviderHeader::UserAgent, header("iron-vault")?)),
            authorization.map(|value| (ProviderHeader::Authorization, value)),
        ]
        .into_iter()
        .flatten()
        .collect())
    }
}

/// Checks the URL's form, so each broken rule has its own error even though the endpoint comparison would catch it too.
fn check_form(url: &Url) -> Result<(), ProviderRequestError> {
    require(url.scheme() == "https", ProviderRequestError::Scheme)?;
    require(
        url.username().is_empty() && url.password().is_none(),
        ProviderRequestError::UserInfo,
    )?;
    require(url.query().is_none(), ProviderRequestError::Query)?;
    require(url.fragment().is_none(), ProviderRequestError::Fragment)
}

fn require(holds: bool, error: ProviderRequestError) -> Result<(), ProviderRequestError> {
    holds.then_some(()).ok_or(error)
}
