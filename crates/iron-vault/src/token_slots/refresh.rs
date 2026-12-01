// SPDX-License-Identifier: MPL-2.0
//! One refresh request and what its answer means ([oauth.md § Non-rotating refresh][nr], [§ Failures][f]).
//!
//! The request is a provider request built from the OAuth client record, so it goes only to the token endpoint sealed
//! in that record. The answer is sorted into the tokens, the provider's refusal of the refresh token (needs login), or
//! a failure that the next attempt after the minimum retry interval may get past.
//!
//! [nr]: ../../../../design/oauth.md#non-rotating-refresh
//! [f]: ../../../../design/oauth.md#failures

use std::future::Future;
use std::time::Duration;

use iron_vault_kinds::{AccessToken, ProviderError as ProviderErrorCode, TokenResponse, TokenResponseError};
use iron_vault_policy::{CheckedProviderRequest, ClientCredentials, ProviderRequestError, ProviderRequestPlan, check_provider_request};
use secrecy::{ExposeSecret, SecretString};

use super::OAuthPair;
use crate::upstream::client::UpstreamClient;
use crate::upstream::provider::{ProviderError, ProviderFailure, ProviderResponse};

/// Sends a provider request: the built-in upstream client in the service, a scripted provider in tests.
pub trait ProviderSender: Sync {
    /// Sends `request` and reads the provider's whole answer, as [`UpstreamClient::send_provider`] does.
    fn send_provider(&self, request: CheckedProviderRequest) -> impl Future<Output = Result<ProviderResponse, ProviderError>> + Send;
}

impl ProviderSender for UpstreamClient {
    fn send_provider(&self, request: CheckedProviderRequest) -> impl Future<Output = Result<ProviderResponse, ProviderError>> + Send {
        UpstreamClient::send_provider(self, request)
    }
}

/// What a successful refresh gave: the access token, its lifetime, and a refresh token if the provider sent one.
pub(super) struct NewTokens {
    pub(super) access_token: AccessToken,
    pub(super) lifetime: Duration,
    pub(super) refresh_token: Option<SecretString>,
}

/// Why a refresh gave no token. Nothing here carries text from the provider's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshFailure {
    /// The provider refused the refresh token (`invalid_grant`, or GitHub's `bad_refresh_token`), so the record needs
    /// login.
    Refused,
    /// The request failed the provider request check, so nothing was sent: the client record's definition or origins
    /// do not allow it.
    RequestCheck,
    /// A rotating refresh could not write its refresh marker, so nothing was sent.
    MarkerWrite,
    /// The request certainly never reached the provider.
    NotDelivered,
    /// The request may have reached the provider, but no answer arrived.
    MaybeDelivered,
    /// The provider answered with this 5xx status.
    ServerError(u16),
    /// The provider's answer is not a token response this service reads, or is one under a status other than 2xx; with
    /// the status, unless the body failed or ran over the size limit before it was read whole.
    Unparseable(Option<u16>),
    /// The provider refused with an error code other than a refused refresh token, such as `invalid_client`, under
    /// this status.
    ProviderError(u16),
}

impl RefreshFailure {
    /// The fixed `failure` label of a `credential.refresh-failed` event. [`Refused`](Self::Refused) never writes one:
    /// it writes `credential.needs-login`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::RequestCheck => "request_check",
            Self::MarkerWrite => "marker_write",
            Self::NotDelivered => "not_delivered",
            Self::MaybeDelivered => "maybe_delivered",
            Self::ServerError(_) => "server_error",
            Self::Unparseable(_) => "unparseable",
            Self::ProviderError(_) => "provider_error",
        }
    }

    /// The provider's HTTP status, when it answered.
    pub fn provider_status(self) -> Option<u16> {
        match self {
            Self::ServerError(status) | Self::ProviderError(status) => Some(status),
            Self::Unparseable(status) => status,
            Self::Refused | Self::RequestCheck | Self::MarkerWrite | Self::NotDelivered | Self::MaybeDelivered => None,
        }
    }

    /// Sorts a failed exchange by what it says about delivery.
    fn of_exchange(error: ProviderError) -> Self {
        if let ProviderError::ServerError(status) = error {
            return Self::ServerError(status.as_u16());
        }
        match error.failure() {
            ProviderFailure::NotDelivered => Self::NotDelivered,
            ProviderFailure::Unparseable => Self::Unparseable(None),
            // Only `ProviderError::ServerError` fails as `ServerError`, and it returned above with its status.
            ProviderFailure::MaybeDelivered | ProviderFailure::ServerError => Self::MaybeDelivered,
        }
    }

    /// Sorts a token response that did not read, under the answer's `status`.
    fn of_response(error: &TokenResponseError, status: u16) -> Self {
        match error {
            TokenResponseError::Refused(ProviderErrorCode::InvalidGrant | ProviderErrorCode::BadRefreshToken) => Self::Refused,
            TokenResponseError::Refused(_) => Self::ProviderError(status),
            _ => Self::Unparseable(Some(status)),
        }
    }
}

/// Sends one refresh of `refresh_token` for the pair's account record, and reads the answer.
pub(super) async fn send(
    pair: &OAuthPair<'_>,
    refresh_token: &SecretString,
    provider: &impl ProviderSender,
) -> Result<NewTokens, RefreshFailure> {
    exchange(pair, request(pair, refresh_token)?, provider).await
}

/// Builds the refresh request of `refresh_token`, checked, without sending it. A rotating refresh builds it before it
/// writes the refresh marker, so a request the check refuses never leaves a marker behind.
pub(super) fn request(pair: &OAuthPair<'_>, refresh_token: &SecretString) -> Result<CheckedProviderRequest, RefreshFailure> {
    checked_request(pair, refresh_token).map_err(|_: ProviderRequestError| RefreshFailure::RequestCheck)
}

/// Sends `request`, once, and reads the answer.
pub(super) async fn exchange(
    pair: &OAuthPair<'_>,
    request: CheckedProviderRequest,
    provider: &impl ProviderSender,
) -> Result<NewTokens, RefreshFailure> {
    let response = provider.send_provider(request).await.map_err(RefreshFailure::of_exchange)?;
    read(pair, &response)
}

/// The refresh request, checked against the client record's sealed definition and permitted origins.
fn checked_request(pair: &OAuthPair<'_>, refresh_token: &SecretString) -> Result<CheckedProviderRequest, ProviderRequestError> {
    let definition = pair.client.provider();
    let plan = ProviderRequestPlan::Refresh {
        url: definition.token().as_url().clone(),
        client: ClientCredentials {
            id: pair.client.client_id(),
            secret: pair.client.client_secret(),
        },
        refresh_token,
    };
    check_provider_request(plan, definition, pair.client_record.origins().as_set())
}

/// Reads the provider's answer. A refusal, as [`TokenResponse::parse`] reads one, counts whatever the status, since
/// GitHub refuses with HTTP 200; issued tokens count only under a 2xx status.
fn read(pair: &OAuthPair<'_>, response: &ProviderResponse) -> Result<NewTokens, RefreshFailure> {
    let status = response.status().as_u16();
    let parsed = TokenResponse::parse(response.body()).map_err(|error| RefreshFailure::of_response(&error, status))?;
    if !response.status().is_success() {
        return Err(RefreshFailure::Unparseable(Some(status)));
    }
    // Each token is copied once, from the response's `SecretString` into its own; the response wipes its copy on drop.
    let access_token = SecretString::from(parsed.access_token().expose_secret());
    let access_token = AccessToken::new(pair.account_record.id(), access_token).map_err(|_| RefreshFailure::Unparseable(Some(status)))?;
    Ok(NewTokens {
        access_token,
        lifetime: parsed.expires_in(),
        refresh_token: parsed.refresh_token().map(|token| SecretString::from(token.expose_secret())),
    })
}
