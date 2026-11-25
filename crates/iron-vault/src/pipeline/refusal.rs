// SPDX-License-Identifier: MPL-2.0
//! The answer to each pipeline refusal ([spec §15][s15]): one status, one fixed body, and the label of a service
//! defect. The proxy handler sends what this module chooses, so the caller of a refused request sees only a status
//! and a constant text.
//!
//! The table in [`PipelineRefusal::status`] is the one place a refusal becomes a status, so the rules about what a
//! refusal may reveal are reviewed together:
//!
//! - `401` names no scheme, token header or listener caller, and carries no `WWW-Authenticate`, so a client without a
//!   token learns nothing about where to look for one;
//! - `403` and `404` get different statuses and neither body names a route or a grant: [§15][s15] requires that `404`
//!   disclose no other caller's grants, and a constant body per status meets that;
//! - `503` carries a redacted reason: the same body whether the vault is damaged, a record is missing or a kind failed;
//! - a refusal that only a service defect can cause answers `500` "internal error".
//!
//! Every body is a constant. No body repeats caller input, a route the caller is not granted, or a library error,
//! whose text may hold a URL or a header value ([§18][s18]).
//!
//! | Refusal | Status |
//! |---|---|
//! | Caller not identified | `401` |
//! | Malformed target, method no route may allow, ambiguous body framing, foreign or malformed marker in the slot | `400` |
//! | No route matches the path | `404` |
//! | The caller may not make this request on the route that matches | `403` |
//! | Rate limit exhausted | `429` with `Retry-After` |
//! | Route unavailable, credential needs login, no access token now, no healthy record, the kind cannot fill the slot | `503` |
//! | A service defect: a charge for a route or caller the limiter does not know, a construction defect, a final-check failure | `500` |
//!
//! [s15]: ../../../../design/iron-vault-specification.md#15-service-states-and-errors
//! [s18]: ../../../../design/iron-vault-specification.md#18-logging

use iron_vault_policy::{AssembleError, AuthzError, ChargeError};

use super::PipelineRefusal;

const TEXT_PLAIN: &str = "text/plain; charset=utf-8";

/// What the request interface sends back for a refused request: a status, a constant `text/plain` body and, for `429`,
/// a `Retry-After` in whole seconds.
///
/// Free of HTTP-library types, so the table is tested without a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalResponse {
    status: u16,
    body: &'static str,
    retry_after: Option<u64>,
}

impl RefusalResponse {
    fn new(status: u16, body: &'static str) -> Self {
        Self {
            status,
            body,
            retry_after: None,
        }
    }

    /// Builds the fixed answer with `status` and its constant body, for a request the pipeline accepted but the service could
    /// not send: `503` when the route has no upstream client, or a transport failure's `502` or `504`.
    pub fn fixed(status: u16) -> Self {
        Self::new(status, body_for(status))
    }

    /// The HTTP status.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The body, a fixed string chosen per status.
    pub fn body(&self) -> &'static str {
        self.body
    }

    /// The response headers: `Content-Type`, and `Retry-After` when rate limited. Never `WWW-Authenticate`.
    pub fn headers(&self) -> Vec<(&'static str, String)> {
        let retry_after = self.retry_after.map(|secs| ("Retry-After", secs.to_string()));
        std::iter::once(("Content-Type", TEXT_PLAIN.to_owned()))
            .chain(retry_after)
            .collect()
    }
}

impl PipelineRefusal {
    /// The HTTP status this refusal is answered with ([§15](../../../../design/iron-vault-specification.md#15-service-states-and-errors)).
    pub fn status(&self) -> u16 {
        match self {
            Self::Unauthenticated(_) => 401,
            Self::Authz(AuthzError::Forbidden { .. }) => 403,
            Self::Authz(AuthzError::NotFound) => 404,
            Self::Charge(ChargeError::Limited(_)) => 429,
            Self::Authz(AuthzError::Unavailable { .. }) | Self::NeedsLogin { .. } | Self::TokenUnavailable { .. } => 503,
            Self::NoHealthyRecord { .. } | Self::Kind(_) => 503,
            Self::Target(_) | Self::Method | Self::Sanitize(_) => 400,
            Self::Assemble(AssembleError::ForeignMarker | AssembleError::MalformedMarker) => 400,
            // §15 has no row for these: only a service defect reaches them, so `500` is the honest status. This list
            // and `defect()` name the same variants; a test checks that a `500` is exactly a logged defect.
            Self::Charge(ChargeError::UnknownRoute { .. } | ChargeError::NotGranted { .. })
            | Self::Assemble(
                AssembleError::NonAsciiSlotValue | AssembleError::HeaderValue(_) | AssembleError::Header(_) | AssembleError::Target(_),
            )
            | Self::FinalCheck(_) => 500,
        }
    }

    /// Builds the full response for this refusal: its status, the constant body for that status and any `Retry-After`.
    pub fn respond(&self) -> RefusalResponse {
        let status = self.status();
        let mut response = RefusalResponse::new(status, body_for(status));
        if let Self::Charge(ChargeError::Limited(limited)) = self {
            response.retry_after = Some(limited.retry_after().as_secs());
        }
        response
    }

    /// Returns a fixed snake_case label for a refusal that only a service defect can cause, for the `request.defect`
    /// event; `None` for a caller error or a route failure. The variants carry nothing, so the label discloses nothing
    /// ([§18](../../../../design/iron-vault-specification.md#18-logging)).
    pub fn defect(&self) -> Option<&'static str> {
        match self {
            Self::FinalCheck(error) => Some(final_check_label(error)),
            Self::Assemble(error) => assemble_label(error),
            Self::Charge(error) => charge_label(error),
            Self::Unauthenticated(_)
            | Self::Authz(_)
            | Self::NeedsLogin { .. }
            | Self::TokenUnavailable { .. }
            | Self::NoHealthyRecord { .. }
            | Self::Kind(_)
            | Self::Target(_)
            | Self::Method
            | Self::Sanitize(_) => None,
        }
    }
}

/// The constant body for `status`, one per status the pipeline and the proxy handler answer.
fn body_for(status: u16) -> &'static str {
    match status {
        400 => "bad request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not found",
        429 => "too many requests",
        502 => "bad gateway",
        503 => "service unavailable",
        504 => "gateway timeout",
        _ => "internal error",
    }
}

/// The variant name of a final-check failure; the variants carry nothing, so naming them discloses nothing.
fn final_check_label(error: &iron_vault_policy::FinalCheckError) -> &'static str {
    use iron_vault_policy::FinalCheckError as E;
    match error {
        E::Scheme => "scheme",
        E::UserInfo => "user_info",
        E::Fragment => "fragment",
        E::Host => "host",
        E::Port => "port",
        E::Origin => "origin",
        E::Path => "path",
        E::Method => "method",
        E::ReservedHeader => "reserved_header",
        E::Slot => "slot",
        E::SlotValue => "slot_value",
        E::CredentialOutsideSlot => "credential_outside_slot",
    }
}

/// The label of a charge failure; `None` for a rate limit, which the caller caused.
fn charge_label(error: &ChargeError) -> Option<&'static str> {
    match error {
        ChargeError::Limited(_) => None,
        ChargeError::UnknownRoute { .. } => Some("charge_unknown_route"),
        ChargeError::NotGranted { .. } => Some("charge_not_granted"),
    }
}

/// The label of a construction defect; `None` for a marker error, which the caller caused.
fn assemble_label(error: &AssembleError) -> Option<&'static str> {
    match error {
        AssembleError::ForeignMarker | AssembleError::MalformedMarker => None,
        AssembleError::NonAsciiSlotValue => Some("assemble_non_ascii_slot_value"),
        AssembleError::HeaderValue(_) => Some("assemble_header_value"),
        AssembleError::Header(_) => Some("assemble_header"),
        AssembleError::Target(_) => Some("assemble_target"),
    }
}
