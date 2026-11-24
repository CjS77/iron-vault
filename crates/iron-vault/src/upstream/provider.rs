// SPDX-License-Identifier: MPL-2.0
//! A provider request on the wire: what [`UpstreamClient::send_provider`] sends and what it hands back
//! ([oauth.md § Provider requests][pr]).
//!
//! A provider's response may hold a refresh token, an access token or an ID token, so its body is read whole, at most
//! [`MAX_BODY`] bytes, into a buffer that clears itself, and is never logged or relayed. A failure is sorted by what it
//! says about delivery, because a rotating refresh must know whether the provider may have spent its refresh token
//! ([oauth.md § Failures][f]).
//!
//! [`UpstreamClient::send_provider`]: super::client::UpstreamClient::send_provider
//! [pr]: ../../../../design/oauth.md#provider-requests
//! [f]: ../../../../design/oauth.md#failures

use std::fmt;

use iron_vault_policy::{CheckedProviderRequest, ProviderHeader};
use reqwest::header;
use reqwest::{Request, Response, StatusCode};
use zeroize::Zeroizing;

use super::client::{method, sensitive_value};
use super::transport_error::TransportError;

/// The most body bytes a provider response may have; a longer one is [`ProviderError::TooLarge`]. A token response is
/// a few kilobytes at most, so the limit leaves room without letting a provider fill memory.
pub const MAX_BODY: usize = 16 * 1024;

/// A provider's answer that was not a 5xx: its status and its whole body.
///
/// The body may hold tokens, so there is no `Clone`, and `Debug` shows the status and the body's length only. Nothing
/// relays it to a caller or the CLI; the OAuth code parses it and drops it.
pub struct ProviderResponse {
    status: StatusCode,
    body: Zeroizing<Vec<u8>>,
}

/// Why a provider request got no usable answer. Variants carry no URL, header or body, and no library diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    /// The client trusts a route's pinned CA, so it sends no provider request; nothing was sent.
    #[error("this upstream client trusts a pinned CA, so it sends no provider request")]
    PinnedTrust,
    /// The checked request could not be put into the HTTP client's form; nothing was sent.
    #[error("the provider request could not be built")]
    Unsendable,
    /// The TCP connection to the provider could not be opened, in time or at all.
    #[error("the provider could not be reached")]
    Connect,
    /// The TLS handshake failed, including when the provider's certificate does not chain to the built-in roots.
    #[error("the TLS handshake with the provider failed")]
    Tls,
    /// No whole answer arrived within the provider timeout.
    #[error("the provider did not answer in time")]
    Timeout,
    /// The exchange failed once the connection was open, so the request may have reached the provider.
    #[error("the exchange with the provider failed after the request may have been sent")]
    Interrupted,
    /// The provider answered with this 5xx status.
    #[error("the provider answered {0}")]
    ServerError(StatusCode),
    /// The body is longer than [`MAX_BODY`].
    #[error("the provider's response is longer than {MAX_BODY} bytes")]
    TooLarge,
    /// The body stopped before its end.
    #[error("the provider's response body failed")]
    Body,
}

/// What a failure says about the request, which decides how a refresh recovers
/// ([oauth.md § Failures](../../../../design/oauth.md#failures)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderFailure {
    /// The request certainly never reached the provider: nothing was sent, or connecting or the TLS handshake failed.
    NotDelivered,
    /// The request may have reached the provider, but no answer arrived: a timeout, or a failure on the open connection.
    MaybeDelivered,
    /// The provider answered with a 5xx status.
    ServerError,
    /// The provider answered, but the response cannot be parsed: too long, or cut short.
    Unparseable,
}

impl ProviderResponse {
    /// The provider's status code; never a 5xx, which is [`ProviderError::ServerError`].
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The whole body, at most [`MAX_BODY`] bytes.
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

#[cfg(test)]
impl ProviderResponse {
    /// A response with `status` and `body`, for the secret-type checks.
    pub(crate) fn of(status: StatusCode, body: &[u8]) -> Self {
        Self {
            status,
            body: Zeroizing::new(body.to_vec()),
        }
    }
}

impl fmt::Debug for ProviderResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl ProviderError {
    /// What this failure says about delivery.
    pub fn failure(self) -> ProviderFailure {
        match self {
            Self::PinnedTrust | Self::Unsendable | Self::Connect | Self::Tls => ProviderFailure::NotDelivered,
            Self::Timeout | Self::Interrupted => ProviderFailure::MaybeDelivered,
            Self::ServerError(_) => ProviderFailure::ServerError,
            Self::TooLarge | Self::Body => ProviderFailure::Unparseable,
        }
    }

    /// Classifies a failed send through the error's predicates and source types, never formatting it, since it names the
    /// URL.
    ///
    /// Only a connect error is certain not to have been delivered: reqwest reports a failed handshake as one, and hyper
    /// writes nothing until its connector returns. A TLS failure on an open connection may follow the request, so it is
    /// [`Interrupted`](Self::Interrupted), as is every other failure there.
    fn of(error: &reqwest::Error) -> Self {
        match (error.is_connect(), TransportError::of(error)) {
            (true, TransportError::Tls) => Self::Tls,
            (true, _) => Self::Connect,
            (false, TransportError::Timeout) => Self::Timeout,
            (false, _) => Self::Interrupted,
        }
    }
}

/// Converts `checked` into a reqwest request: its method, URL, headers and form body.
///
/// The header values and body are copied into reqwest's buffers, which are never wiped (a residual copy in
/// [secret handling](../../../../design/secret-handling.md#known-residual-copies)); `checked` wipes its own on drop at
/// the end of this function.
pub(super) fn to_reqwest(checked: CheckedProviderRequest) -> Result<Request, ProviderError> {
    let mut request = Request::new(method(checked.method()), checked.url().clone());
    let outgoing = request.headers_mut();
    checked.headers().try_for_each(|(name, value)| {
        outgoing.append(header_name(name), sensitive_value(value).map_err(|_| ProviderError::Unsendable)?);
        Ok(())
    })?;
    *request.body_mut() = checked.body().map(|body| reqwest::Body::from(body.as_bytes().to_vec()));
    Ok(request)
}

/// Sends `request` on `client` and reads the answer whole.
pub(super) async fn exchange(client: &reqwest::Client, request: Request) -> Result<ProviderResponse, ProviderError> {
    let response = client.execute(request).await.map_err(|e| ProviderError::of(&e))?;
    read(response).await
}

/// Refuses a 5xx or a declared length over [`MAX_BODY`] before reading anything, then reads the body.
async fn read(response: Response) -> Result<ProviderResponse, ProviderError> {
    let status = response.status();
    if status.is_server_error() {
        return Err(ProviderError::ServerError(status));
    }
    if response.content_length().is_some_and(|length| length > MAX_BODY as u64) {
        return Err(ProviderError::TooLarge);
    }
    let body = read_body(response).await?;
    Ok(ProviderResponse { status, body })
}

/// Reads the body into a buffer sized once for [`MAX_BODY`], so it never reallocates and leaves no copy behind, and
/// stops at the first chunk that would pass the limit.
async fn read_body(mut response: Response) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_BODY));
    while let Some(chunk) = response.chunk().await.map_err(|_| ProviderError::Body)? {
        if chunk.len() > MAX_BODY - body.len() {
            return Err(ProviderError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn header_name(name: ProviderHeader) -> header::HeaderName {
    match name {
        ProviderHeader::ContentType => header::CONTENT_TYPE,
        ProviderHeader::Accept => header::ACCEPT,
        ProviderHeader::UserAgent => header::USER_AGENT,
        ProviderHeader::Authorization => header::AUTHORIZATION,
    }
}
