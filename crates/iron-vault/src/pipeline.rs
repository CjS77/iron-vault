// SPDX-License-Identifier: MPL-2.0
//! The request pipeline: turns an incoming request into a checked request, the only form the upstream client sends,
//! or into a pipeline refusal ([spec §8][s8] steps 3-8, [§9][s9]). The proxy handler calls it once per request; it
//! is where the service decides who is asking, what they may do and which credential the request carries.
//!
//! The pipeline splits around the one step that may wait, a refresh ([oauth.md § Request path][rp]). Each step returns
//! early, so no step runs before the one ahead of it has passed:
//!
//! - [`admit`], synchronous:
//!   1. identify the caller from the connection's listener and peer uid and the caller-token header (step 3);
//!   2. parse the request target and method, then authorize them against the caller's grants (step 4);
//!   3. sanitize the caller's headers with the listener's caller-token header, and ask for only the codings the
//!      response stage decodes;
//!   4. charge the route's and the caller's rate limits (step 5);
//!   5. look up the route's credential record, and an OAuth account record's client record (step 6).
//! - [`acquire`], only for an OAuth account record: take an access token from the record's token slot, refreshing it
//!   if need be. Any other record returns at once, on the first poll.
//! - [`build`], synchronous:
//!   1. resolve the record for the route's slot, an account record with its access token (step 6);
//!   2. build the upstream target and assemble the outgoing request, filling the slot once (step 7);
//!   3. run the final outgoing-request check (step 8).
//!
//! A request that admission refuses never acquires a token, so it never causes a refresh.
//!
//! For example, with a route `fx` whose prefix is `/fx`, upstream `https://api.fx.example` and a query slot
//! `access_key`:
//!
//! ```text
//! GET /fx/latest?base=USD               caller `fx-mcp`, identified by its peer account
//!   authorize   ─► route `fx`, method `GET`, path `/latest`, query `base=USD`
//!   sanitize    ─► caller token, hop-by-hop and forwarding headers removed
//!   charge      ─► one token from the `fx` bucket, or 429
//!   look up     ─► the record of the credential `fx` names; never one a marker names
//!   resolve     ─► the record's key for the query slot
//!   assemble    ─► GET https://api.fx.example/latest?base=USD&access_key=<secret>
//!   final check ─► https, permitted host and port, inside the base path: a checked request
//! ```
//!
//! **Why sanitizing follows authorization and precedes the charge.** Headers cannot change which route is selected,
//! so authorization does not need them sanitized, and authenticating first means a caller without a token learns
//! nothing about framing rules. Sanitizing does two things. Its framing check refuses an ambiguous body length, which
//! [§15][s15] treats as a malformed request, like the target checks of step 4; running it before the charge means a
//! malformed request neither spends the route's allowance nor resolves a credential. Its stripping of control headers
//! and caller authentication is what step 7 requires before the slot is filled, and it is pure, so doing it earlier
//! changes no byte of the outgoing request.
//!
//! **The credential comes from the route.** Step 6 looks up the credential the route's configuration names; markers in
//! the request are never consulted to choose one ([implementation spec §2.2][i22], Q-1). A marker in the slot is only
//! checked against that credential when the slot is filled, and a marker anywhere else is inert text.
//!
//! Step 2 of [§8][s8], the request-form gate, runs before authentication and is not part of this pipeline. This module
//! refuses absolute-form and authority-form targets ([`RequestTarget::parse`]) and `CONNECT` (the method allowlist) too,
//! after authentication. It does not refuse upgrades: sanitizing only strips `Upgrade` as a reserved header.
//!
//! [s8]: ../../../design/iron-vault-specification.md#8-request-flow
//! [s9]: ../../../design/iron-vault-specification.md#9-url-header-and-slot-rules
//! [s15]: ../../../design/iron-vault-specification.md#15-service-states-and-errors
//! [i22]: ../../../design/implementation-specification.md#22-product-decisions-and-resulting-behavior
//! [rp]: ../../../design/oauth.md#request-path

use std::fmt;
use std::time::Instant;

use iron_vault_kinds::{CredentialMaterial, KindError, RecordId, ScrubPatterns};
use iron_vault_policy::{
    ActivePolicy, AssembleError, AuthorizedRequest, AuthzError, CallerName, ChargeError, CheckedRequest, CredentialName, FinalCheckError,
    HeaderName, HeaderValue, Host, ListenerName, Method, OutgoingHeaders, OutgoingRequest, RateLimiter, RequestTarget, RouteConfig,
    RouteName, SanitizeError, TargetError, Unauthenticated, UpstreamTarget, authorize, final_check, identify_caller, sanitize,
};
use iron_vault_store::{CredentialRecord, ResolvedCredential};

use crate::connection_tags::ConnectionTags;
use crate::content_coding::UPSTREAM_ACCEPT_ENCODING;
use crate::serving_snapshot::ServingSnapshot;
use crate::token_slots::{AcquireRefusal, AcquiredToken, ProviderSender, TokenGeneration, TokenSlots};

/// The parts of a caller's request the pipeline reads: the method text, the raw request target and the header pairs.
///
/// Free of HTTP-library types, so the pipeline is tested without a server. The headers may hold a caller token, and
/// the query may hold caller secrets, so `Debug` shows neither the target nor any header value. The method text is
/// caller-controlled and may be any token, so `Debug` redacts it too, as [`PipelineRefusal::Method`] drops it.
pub struct RequestHead {
    /// The method token exactly as sent.
    pub method: String,
    /// The request target exactly as sent.
    pub target: String,
    /// The caller's headers, in the order sent.
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

impl fmt::Debug for RequestHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestHead")
            .field("method", &"<redacted>")
            .field("target", &"<redacted>")
            .field("headers", &self.headers)
            .finish()
    }
}

/// What the pipeline learned about a request before it stopped, for the request event: the caller once identified, and
/// the route with its credential once selected. Left empty by a step that has not been reached.
#[derive(Debug, Default)]
pub struct Identified {
    /// The caller, once identified.
    pub caller: Option<CallerName>,
    /// The route the request selected, its credential and its upstream's host as configured.
    pub route: Option<(RouteName, CredentialName, Host)>,
}

/// A request admission accepted: authorized, sanitized and charged, with its credential record looked up. Only
/// [`build`] turns it into a [`Prepared`], after [`acquire`] for an OAuth account record.
///
/// The headers and the query may hold caller secrets, so it has no `Clone`, and its `Debug` is the `Debug` of each part,
/// none of which shows a header value, the query or a record's material.
#[derive(Debug)]
pub struct Admitted<'s> {
    route: &'s RouteConfig,
    authorized: AuthorizedRequest,
    headers: OutgoingHeaders,
    record: AdmittedRecord<'s>,
}

/// The credential record a route names, as admission found it.
#[derive(Debug)]
enum AdmittedRecord<'s> {
    /// A record that resolves from its own material: a static key or Basic credentials.
    Own(&'s CredentialRecord),
    /// An OAuth account record, which resolves an access token from its token slot, and the client record it names.
    Account {
        account: &'s CredentialRecord,
        client: &'s CredentialRecord,
    },
}

/// The access token a request carried: its account record and its generation, so that an upstream `401` drops that
/// token and no later one ([oauth.md § Upstream 401](../../../design/oauth.md#upstream-401)). Holds no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsedToken {
    record: RecordId,
    generation: TokenGeneration,
}

/// A request the pipeline accepted: the checked request for the transport, the scrub patterns for its response, the
/// route and credential names for its events, and the access token it carries, if any.
///
/// It holds the credential in the checked request and every encoded form of it in the scrub patterns, so it has no
/// `Clone`, and its `Debug` is the redacted `Debug` of each part.
#[derive(Debug)]
pub struct Prepared {
    request: CheckedRequest,
    patterns: ScrubPatterns,
    route: RouteName,
    credential: CredentialName,
    token: Option<UsedToken>,
}

impl Prepared {
    /// The request the transport sends.
    pub fn request(&self) -> &CheckedRequest {
        &self.request
    }

    /// Splits off the checked request for the transport and the scrub patterns for the response stage, which keeps the
    /// patterns until the response ends.
    pub fn into_parts(self) -> (CheckedRequest, ScrubPatterns) {
        (self.request, self.patterns)
    }

    /// The forms of the injected secret that response scrubbing removes.
    pub fn patterns(&self) -> &ScrubPatterns {
        &self.patterns
    }

    /// The route the request was authorized on.
    pub fn route(&self) -> &RouteName {
        &self.route
    }

    /// The credential the route selected and the request carries.
    pub fn credential(&self) -> &CredentialName {
        &self.credential
    }

    /// The access token the request carries, when its route names an OAuth account record.
    pub fn used_token(&self) -> Option<UsedToken> {
        self.token
    }
}

impl UsedToken {
    /// Drops this token from its slot after the upstream answered `401` to it, unless a refresh has replaced it since.
    /// The request is never sent again: its body streamed, and the send may already have had its effect.
    pub async fn rejected(self, slots: &TokenSlots) {
        slots.invalidate(self.record, self.generation).await;
    }
}

/// Why the pipeline stopped a request: one variant per step that can fail, each answered with one
/// [§15](../../../design/iron-vault-specification.md#15-service-states-and-errors) status.
///
/// Every variant keeps only what is safe to log: route, caller and credential names, never a header value, query text
/// or slot value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PipelineRefusal {
    /// The caller could not be identified.
    #[error(transparent)]
    Unauthenticated(#[from] Unauthenticated),
    /// The request target is malformed.
    #[error(transparent)]
    Target(#[from] TargetError),
    /// The method is not one a route may allow. The method text is caller-controlled, so it is not kept.
    #[error("the request method is not one a route may allow")]
    Method,
    /// No route matches, or the caller may not make this request on the route that does.
    #[error(transparent)]
    Authz(#[from] AuthzError),
    /// The caller's headers frame the body ambiguously.
    #[error(transparent)]
    Sanitize(#[from] SanitizeError),
    /// A rate limit is exhausted, or the limiter does not know the route or caller.
    #[error(transparent)]
    Charge(#[from] ChargeError),
    /// The route is unavailable because its credential is an OAuth account record that needs login
    /// ([oauth.md § Needs login](../../../design/oauth.md#needs-login)). Told apart from other unavailable routes so the
    /// owner's log says that a new login, not a repair, brings it back.
    #[error("route {route} is unavailable: credential {credential} needs login")]
    NeedsLogin {
        /// The route authorized.
        route: RouteName,
        /// The credential the route names.
        credential: CredentialName,
    },
    /// The route's credential is an OAuth account record with no access token to use now, and none can be had now
    /// ([oauth.md § Failures](../../../design/oauth.md#failures)).
    #[error("route {route} has no access token for credential {credential}")]
    TokenUnavailable {
        /// The route authorized.
        route: RouteName,
        /// The credential the route names.
        credential: CredentialName,
    },
    /// The vault holds no healthy record for the route's credential: it, or the client record an OAuth account record
    /// names, is missing or damaged.
    #[error("route {route} has no healthy record for credential {credential}")]
    NoHealthyRecord {
        /// The route authorized.
        route: RouteName,
        /// The credential the route names.
        credential: CredentialName,
    },
    /// The credential's kind could not produce a value for the route's slot.
    #[error(transparent)]
    Kind(#[from] KindError),
    /// The outgoing request could not be built: a foreign or malformed marker in the slot, or a construction defect.
    #[error(transparent)]
    Assemble(#[from] AssembleError),
    /// The outgoing request failed the final check: a policy or construction defect.
    #[error(transparent)]
    FinalCheck(#[from] FinalCheckError),
}

/// Admits `head`, which arrived on the connection `tags` describes, against one serving snapshot at `now`:
/// [§8](../../../design/iron-vault-specification.md#8-request-flow) steps 3-5 and the record lookup of step 6.
///
/// `now` is when the request is charged against its rate limits; the caller passes the current instant. `identified`
/// receives the caller and route as they are found, so a refusal still says who asked for what.
pub fn admit<'s>(
    snapshot: &'s ServingSnapshot,
    tags: &ConnectionTags,
    head: RequestHead,
    now: Instant,
    identified: &mut Identified,
) -> Result<Admitted<'s>, PipelineRefusal> {
    admit_from(snapshot, tags, head, now, identified)
}

/// Acquires the access token for an admitted request whose route names an OAuth account record, from `slots`, which
/// refresh it through `provider` when need be. Returns `None` on the first poll for any other record, which needs none.
pub async fn acquire(
    slots: &TokenSlots,
    admitted: &Admitted<'_>,
    provider: &impl ProviderSender,
) -> Result<Option<AcquiredToken>, PipelineRefusal> {
    let AdmittedRecord::Account { account, client } = admitted.record else {
        return Ok(None);
    };
    let acquired = slots.acquire(account, client, provider).await;
    acquired.map(Some).map_err(|refusal| admitted.refuse(refusal))
}

/// Builds the checked request for `admitted`, with `token` in the slot if its route names an OAuth account record:
/// [§8](../../../design/iron-vault-specification.md#8-request-flow) steps 6-8. A defect here is reported by the request
/// handler, which knows the request's ID.
pub fn build(admitted: Admitted<'_>, token: Option<&AcquiredToken>) -> Result<Prepared, PipelineRefusal> {
    let Admitted {
        route,
        authorized,
        headers,
        record,
    } = admitted;
    let resolved = resolve(route, &authorized, &record, token)?;
    let outgoing = assemble(route, &authorized, headers, &resolved)?;
    let request = final_check(outgoing, &authorized, route.upstream(), route.slot(), &resolved.bound())?;
    Ok(Prepared {
        request,
        patterns: resolved.into_patterns(),
        route: authorized.route().clone(),
        credential: route.credential().clone(),
        token: record.used(token),
    })
}

/// Admits and builds a request whose route names a record that needs no access token, as the request handler does
/// for one: the pipeline's tests and the config check's run it on static and Basic routes.
#[cfg(test)]
pub(crate) fn prepare(
    snapshot: &ServingSnapshot,
    tags: &ConnectionTags,
    head: RequestHead,
    now: Instant,
    identified: &mut Identified,
) -> Result<Prepared, PipelineRefusal> {
    run(snapshot, tags, head, now, identified)
}

/// [`prepare`] over any sources.
#[cfg(test)]
fn run(
    sources: &impl Sources,
    tags: &ConnectionTags,
    head: RequestHead,
    now: Instant,
    identified: &mut Identified,
) -> Result<Prepared, PipelineRefusal> {
    build(admit_from(sources, tags, head, now, identified)?, None)
}

impl Admitted<'_> {
    /// Turns a refusal to acquire an access token into the pipeline's refusal, naming the route and its credential.
    fn refuse(&self, refusal: AcquireRefusal) -> PipelineRefusal {
        let (route, credential) = (self.authorized.route().clone(), self.route.credential().clone());
        match refusal {
            AcquireRefusal::NeedsLogin(_) => PipelineRefusal::NeedsLogin { route, credential },
            AcquireRefusal::TokenUnavailable => PipelineRefusal::TokenUnavailable { route, credential },
        }
    }
}

impl AdmittedRecord<'_> {
    /// The token a request built with `token` carries: one only for an account record.
    fn used(&self, token: Option<&AcquiredToken>) -> Option<UsedToken> {
        match self {
            Self::Own(_) => None,
            Self::Account { account, .. } => token.map(|token| UsedToken {
                record: account.id(),
                generation: token.generation(),
            }),
        }
    }
}

/// What the pipeline reads from a serving snapshot. Tests supply their own to observe which records are looked up.
trait Sources {
    /// The policy requests are authorized against.
    fn policy(&self) -> &ActivePolicy;
    /// The rate limiter built for that policy.
    fn limiter(&self) -> &RateLimiter;
    /// The healthy record named `credential`.
    fn record(&self, credential: &CredentialName) -> Option<&CredentialRecord>;
    /// Returns `true` if and only if the record named `credential` needs login.
    fn needs_login(&self, credential: &CredentialName) -> bool;
    /// The healthy client record the OAuth account record `account` names.
    fn client_of(&self, account: &CredentialRecord) -> Option<&CredentialRecord>;
}

impl Sources for ServingSnapshot {
    fn policy(&self) -> &ActivePolicy {
        ServingSnapshot::policy(self)
    }

    fn limiter(&self) -> &RateLimiter {
        ServingSnapshot::limiter(self)
    }

    fn record(&self, credential: &CredentialName) -> Option<&CredentialRecord> {
        ServingSnapshot::record(self, credential)
    }

    fn needs_login(&self, credential: &CredentialName) -> bool {
        ServingSnapshot::needs_login(self, credential).is_some()
    }

    fn client_of(&self, account: &CredentialRecord) -> Option<&CredentialRecord> {
        ServingSnapshot::client_of(self, account)
    }
}

/// Runs admission's steps in order; the module documentation says why they run in this order.
fn admit_from<'s>(
    sources: &'s impl Sources,
    tags: &ConnectionTags,
    head: RequestHead,
    now: Instant,
    identified: &mut Identified,
) -> Result<Admitted<'s>, PipelineRefusal> {
    let policy = sources.policy();
    let RequestHead { method, target, headers } = head;
    let caller = identify_caller(policy, tags.listener(), tags.peer_uid(), &headers)?;
    identified.caller = Some(caller.clone());
    let authorized = authorize_request(policy, &caller, &method, &target)
        .inspect_err(|refusal| identified.route = refused_route(policy, refusal))
        .map_err(|refusal| needs_login(sources, refusal))?;
    // The route is looked up before sanitizing, so every later refusal can name the route and credential, and before the
    // charge, because this lookup can fail. A request that reaches the charge has had no record looked up. After the
    // charge, only that record lookup and the steps after it, such as resolving the credential, can fail.
    let route = selected_route(policy, &authorized)?;
    identified.route = Some(selected(authorized.route(), route));
    let mut headers = sanitize(headers, &token_header(policy, tags.listener())?)?;
    ask_for_decodable_codings(&mut headers);
    // §8 step 5 also obtains owner confirmation, which needs no code in v0: `confirm = "touch"` is refused when the
    // config is read, so no route here requires it (§6). A confirmation provider must add its check here, after the
    // charge and before the lookup.
    sources.limiter().charge(&caller, authorized.route(), now)?;
    let record = look_up(sources, route, &authorized)?;
    Ok(Admitted {
        route,
        authorized,
        headers,
        record,
    })
}

/// Replaces the caller's `Accept-Encoding` with [`UPSTREAM_ACCEPT_ENCODING`], the codings the response stage decodes
/// ([§11](../../../design/iron-vault-specification.md#11-responses-redirects-and-scrubbing)), so an upstream never
/// answers in one the service must refuse. The caller's value is never forwarded; the request handler reads it from the
/// caller's request to choose the coding it emits.
///
/// Neither step can fail, since the constant is a valid value and `Accept-Encoding` is not reserved; if one did, the
/// request would go without the header, which only asks for an uncompressed reply.
fn ask_for_decodable_codings(headers: &mut OutgoingHeaders) {
    headers.remove_all(&HeaderName::accept_encoding());
    let inserted = HeaderValue::try_from(UPSTREAM_ACCEPT_ENCODING.as_bytes())
        .ok()
        .and_then(|value| headers.insert(HeaderName::accept_encoding(), value).ok());
    debug_assert!(inserted.is_some(), "the service's Accept-Encoding could not be set");
}

/// Parses the target and the method, then checks the caller's grant and the route's restrictions
/// ([§8](../../../design/iron-vault-specification.md#8-request-flow) step 4).
fn authorize_request(policy: &ActivePolicy, caller: &CallerName, method: &str, target: &str) -> Result<AuthorizedRequest, PipelineRefusal> {
    let (path, query) = RequestTarget::parse(target)?.into_parts();
    let method = Method::try_from(method).map_err(|_| PipelineRefusal::Method)?;
    Ok(authorize(policy, caller, &method, &path, query)?)
}

/// Returns the route and credential of an authorization refusal that names its route, so the request event can still
/// say which route the caller asked for.
fn refused_route(policy: &ActivePolicy, refusal: &PipelineRefusal) -> Option<(RouteName, CredentialName, Host)> {
    match refusal {
        PipelineRefusal::Authz(AuthzError::Forbidden { route, .. } | AuthzError::Unavailable { route }) => {
            policy.config().routes().get(route).map(|config| selected(route, config))
        }
        _ => None,
    }
}

/// Turns an unavailable route whose credential needs login into [`PipelineRefusal::NeedsLogin`]; any other refusal is
/// returned as it is. A route unavailable for its pinned CA as well still needs a login before it can serve.
fn needs_login(sources: &impl Sources, refusal: PipelineRefusal) -> PipelineRefusal {
    let PipelineRefusal::Authz(AuthzError::Unavailable { route }) = &refusal else {
        return refusal;
    };
    match sources.policy().config().routes().get(route).map(RouteConfig::credential) {
        Some(credential) if sources.needs_login(credential) => PipelineRefusal::NeedsLogin {
            route: route.clone(),
            credential: credential.clone(),
        },
        _ => refusal,
    }
}

/// Returns what the request event records about the selected `route`: its name, its credential and its upstream host.
fn selected(route: &RouteName, config: &RouteConfig) -> (RouteName, CredentialName, Host) {
    (route.clone(), config.credential().clone(), config.upstream().host().clone())
}

/// Returns the header that carries a caller token on `listener`, which sanitizing strips.
///
/// Caller identification passed, so the listener is in the policy; one that is not cannot have authenticated anyone.
fn token_header(policy: &ActivePolicy, listener: &ListenerName) -> Result<HeaderName, Unauthenticated> {
    let config = policy.config().listeners().get(listener).ok_or(Unauthenticated)?;
    Ok(config.caller_token_header())
}

/// Returns the configuration of the route `authorized` selected.
///
/// Authorization returns only routes the policy serves, so a miss means the route is unavailable.
fn selected_route<'p>(policy: &'p ActivePolicy, authorized: &AuthorizedRequest) -> Result<&'p RouteConfig, AuthzError> {
    let route = authorized.route();
    policy.route(route).ok_or_else(|| AuthzError::Unavailable { route: route.clone() })
}

/// Looks up the record of the credential the route names
/// ([§8](../../../design/iron-vault-specification.md#8-request-flow) step 6), never one a marker names, and for an
/// OAuth account record the client record it names too.
fn look_up<'s>(
    sources: &'s impl Sources,
    route: &RouteConfig,
    authorized: &AuthorizedRequest,
) -> Result<AdmittedRecord<'s>, PipelineRefusal> {
    let credential = route.credential();
    let no_healthy_record = || PipelineRefusal::NoHealthyRecord {
        route: authorized.route().clone(),
        credential: credential.clone(),
    };
    let record = sources.record(credential).ok_or_else(no_healthy_record)?;
    match record.material() {
        // An account record whose client record is missing or damaged is unusable, as a damaged record is
        // (oauth.md § Failures).
        CredentialMaterial::OAuthAccount(_) => Ok(AdmittedRecord::Account {
            account: record,
            client: sources.client_of(record).ok_or_else(no_healthy_record)?,
        }),
        _ => Ok(AdmittedRecord::Own(record)),
    }
}

/// Resolves the admitted record for the route's slot ([§8](../../../design/iron-vault-specification.md#8-request-flow)
/// step 6): from its own material, or for an OAuth account record from `token`, which only its own slot gave.
fn resolve<'s>(
    route: &RouteConfig,
    authorized: &AuthorizedRequest,
    record: &AdmittedRecord<'s>,
    token: Option<&AcquiredToken>,
) -> Result<ResolvedCredential<'s>, KindError> {
    match (record, token) {
        (AdmittedRecord::Own(record), _) => record.resolve(route.slot(), authorized),
        (AdmittedRecord::Account { account, client }, Some(token)) => account.resolve_token(client, token.token(), route.slot()),
        (AdmittedRecord::Account { .. }, None) => Err(KindError::NeedsAccessToken),
    }
}

/// Builds the upstream target and fills the route's slot once with the resolved value
/// ([§8](../../../design/iron-vault-specification.md#8-request-flow) step 7).
fn assemble(
    route: &RouteConfig,
    authorized: &AuthorizedRequest,
    headers: OutgoingHeaders,
    resolved: &ResolvedCredential<'_>,
) -> Result<OutgoingRequest, AssembleError> {
    let target = UpstreamTarget::build(route.upstream(), authorized)?;
    OutgoingRequest::assemble(
        authorized,
        target,
        headers,
        route.slot(),
        route.credential(),
        resolved.bound().value(),
    )
}

mod refusal;
pub use refusal::RefusalResponse;

#[cfg(test)]
mod tests;
