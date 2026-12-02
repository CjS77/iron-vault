// SPDX-License-Identifier: MPL-2.0
//! Best-effort revocation of an abandoned grant, once the change that abandoned it has settled
//! ([oauth.md § Removal](../../../../design/oauth.md#removal), [§ Login](../../../../design/oauth.md#login) step 7;
//! [glossary: *Abandoned grant*](../../../../design/glossary.md#terms)).
//!
//! The client record is read again, by the ID the grant names, and its sealed definition picks the mechanism: an
//! `rfc7009` definition gets one revocation request, a `none` definition a notice telling the owner to revoke at the
//! provider. Nothing here fails the command: a revocation that cannot be sent, or that the provider refuses, is a
//! notice and a `credential.revoke-failed` event. A change that committed but did not settle in Ready abandons its grant
//! all the same, and `not_serving` tells the owner so with no request sent. A notice that cannot be sent is dropped
//! too, since the command's own answer reports a closed connection.

use iron_vault_kinds::{ErrorField, TokenResponse, TokenResponseError, error_field};
use iron_vault_policy::{ClientCredentials, ProviderRequestPlan, Revocation, check_provider_request, escaped};
use iron_vault_store::StoreFs;
use url::Url;

use super::login::ProviderClients;
use super::server::Exchange;
use crate::audit::AuditEvent;
use crate::audit::credential::{CredentialRevokeFailed, CredentialRevoked};
use crate::service_context::{AbandonedGrant, LoginClient, LoginClientRefusal, ServiceContext};
use crate::serving_snapshot::Admission;
use crate::upstream::provider::{ProviderError, ProviderFailure, ProviderResponse};

/// Why a revocation request did not revoke the grant, as the fixed `failure` label of `credential.revoke-failed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationFailure {
    /// The service was not serving, or stopped serving before an answer arrived, so nothing was sent or the answer was
    /// not waited for.
    NotServing,
    /// The client record could not be read from the vault, so nothing was sent.
    ClientUnreadable,
    /// The request failed the provider request check, or no upstream client could be built, so nothing was sent.
    RequestCheck,
    /// The request certainly never reached the provider.
    NotDelivered,
    /// The request may have reached the provider, but no answer arrived.
    MaybeDelivered,
    /// The provider answered with this 5xx status.
    ServerError(u16),
    /// The provider's answer could not be read whole, or its 2xx body starts as a JSON object but isn't one; with the
    /// status, unless the body failed or ran over the size limit before it was read whole.
    Unparseable(Option<u16>),
    /// The provider answered with an error, or with this status other than 2xx.
    Refused(u16),
}

impl RevocationFailure {
    /// The fixed `failure` label of a `credential.revoke-failed` event.
    pub fn label(self) -> &'static str {
        match self {
            Self::NotServing => "not_serving",
            Self::ClientUnreadable => "client_unreadable",
            Self::RequestCheck => "request_check",
            Self::NotDelivered => "not_delivered",
            Self::MaybeDelivered => "maybe_delivered",
            Self::ServerError(_) => "server_error",
            Self::Unparseable(_) => "unparseable",
            Self::Refused(_) => "refused",
        }
    }

    /// The provider's HTTP status, when it answered.
    pub fn provider_status(self) -> Option<u16> {
        match self {
            Self::ServerError(status) | Self::Refused(status) => Some(status),
            Self::Unparseable(status) => status,
            Self::NotServing | Self::ClientUnreadable | Self::RequestCheck | Self::NotDelivered | Self::MaybeDelivered => None,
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
            ProviderFailure::MaybeDelivered | ProviderFailure::ServerError => Self::MaybeDelivered,
        }
    }
}

/// Revokes the new grant of a login that ended without writing it, but only when no account record in the serving
/// snapshot holds its account with its client: a provider may end the whole grant with one token, and a record's own
/// refresh token may belong to it. Not serving, the service cannot tell, so the grant is dropped unrevoked.
pub(super) async fn revoke_unheld<F: StoreFs + Send + Sync + 'static>(
    service: &ServiceContext<F>,
    clients: &ProviderClients,
    exchange: &mut Exchange,
    grant: AbandonedGrant,
) {
    if service.holds_account(grant.client, &grant.account) == Some(false) {
        revoke(service, clients, exchange, grant).await;
    }
}

/// Revokes `grant` by its client record's mechanism, telling the owner what happened.
pub(super) async fn revoke<F: StoreFs + Send + Sync + 'static>(
    service: &ServiceContext<F>,
    clients: &ProviderClients,
    exchange: &mut Exchange,
    grant: AbandonedGrant,
) {
    let outcome = match service.grant_client(grant.client).await {
        Ok(read) => match read.client.provider().revoke() {
            Revocation::None {} => return manual(exchange, &grant).await,
            Revocation::Rfc7009 { url } => {
                let url = url.as_url().clone();
                // Restarts the CLI's read timeout before a request that may take the provider timeout.
                let _sent = exchange.notice(&format!("revoking the grant of {}\n", account(&grant))).await;
                sent(service, clients, &read, url, &grant).await
            }
        },
        Err(LoginClientRefusal::WrongState(_)) => Err(RevocationFailure::NotServing),
        Err(_) => Err(RevocationFailure::ClientUnreadable),
    };
    match outcome {
        Ok(()) => revoked(exchange, &grant).await,
        Err(failure) => revoke_failed(exchange, &grant, failure).await,
    }
}

/// Tells the owner to revoke `grant` at the provider, and logs `credential.revoke-failed` with `not_serving`, for a
/// change that committed, abandoning the grant, but did not settle in Ready. Nothing is sent: the service is not serving,
/// so it neither reads the client record nor makes a provider request.
pub(super) async fn not_serving(exchange: &mut Exchange, grant: AbandonedGrant) {
    revoke_failed(exchange, &grant, RevocationFailure::NotServing).await;
}

/// Sends the revocation request, racing the serving snapshot's withdrawal, so a `lock` ends it at once and the copy of
/// the client record is dropped with the command's answer.
async fn sent<F: StoreFs + Send + Sync + 'static>(
    service: &ServiceContext<F>,
    clients: &ProviderClients,
    read: &LoginClient,
    url: Url,
    grant: &AbandonedGrant,
) -> Result<(), RevocationFailure> {
    let Admission::Serve(snapshot) = service.holder().load() else {
        return Err(RevocationFailure::NotServing);
    };
    let withdrawn = snapshot.withdrawn();
    drop(snapshot);
    let (client, definition) = (&read.client, read.client.provider());
    let plan = ProviderRequestPlan::Revocation {
        url,
        client: ClientCredentials {
            id: client.client_id(),
            secret: client.client_secret(),
        },
        refresh_token: &grant.refresh_token,
    };
    let request = check_provider_request(plan, definition, read.origins.as_set()).map_err(|_| RevocationFailure::RequestCheck)?;
    let http = clients().map_err(|_| RevocationFailure::RequestCheck)?;
    tokio::select! {
        answer = http.send_provider(request) => answered(&answer.map_err(RevocationFailure::of_exchange)?),
        () = withdrawn => Err(RevocationFailure::NotServing),
    }
}

/// Reads the provider's answer. RFC 7009 has the client ignore the body of a 200, but design/oauth.md § Removal makes a
/// 2xx answer with an `error` a failure, since some providers refuse with HTTP 200. A body can fail to read as a token
/// response and still have an `error`, so [`error_field`] looks for one of any type but null; a body that starts as a
/// JSON object but can't be read as one may hide an `error`, so it fails too.
fn answered(response: &ProviderResponse) -> Result<(), RevocationFailure> {
    let (status, body) = (response.status(), response.body());
    let refused = matches!(TokenResponse::parse(body), Err(TokenResponseError::Refused(_)));
    if refused || !status.is_success() {
        return Err(RevocationFailure::Refused(status.as_u16()));
    }
    match error_field(body) {
        ErrorField::Absent => Ok(()),
        ErrorField::Present => Err(RevocationFailure::Refused(status.as_u16())),
        ErrorField::Unreadable => Err(RevocationFailure::Unparseable(Some(status.as_u16()))),
    }
}

/// Tells the owner to revoke the grant by hand, for a definition that names no revocation endpoint.
async fn manual(exchange: &mut Exchange, grant: &AbandonedGrant) {
    let text = format!(
        "this provider has no revocation endpoint: revoke the app's access for {} at the provider\n",
        account(grant)
    );
    let _sent = exchange.notice(&text).await;
}

async fn revoked(exchange: &mut Exchange, grant: &AbandonedGrant) {
    CredentialRevoked {
        credential: &grant.credential,
        client: grant.client_name.as_ref(),
    }
    .emit();
    let _sent = exchange.notice(&format!("revoked the grant of {}\n", account(grant))).await;
}

async fn revoke_failed(exchange: &mut Exchange, grant: &AbandonedGrant, failure: RevocationFailure) {
    CredentialRevokeFailed {
        credential: &grant.credential,
        client: grant.client_name.as_ref(),
        failure,
    }
    .emit();
    let text = format!(
        "the revocation failed ({}): revoke the app's access for {} at the provider\n",
        failure.label(),
        account(grant)
    );
    let _sent = exchange.notice(&text).await;
}

/// The account the grant signs in, as the owner knows it. Provider-reported text is escaped.
fn account(grant: &AbandonedGrant) -> String {
    format!(
        "{} (issuer {})",
        escaped(grant.account.display_name()),
        escaped(grant.account.issuer())
    )
}

#[cfg(test)]
mod tests;
