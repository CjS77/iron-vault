// SPDX-License-Identifier: MPL-2.0
//! `login`: signs a provider account in by paste-back login and writes its OAuth account record, under a new name or over
//! an account record ([oauth.md § Login](../../../../design/oauth.md#login);
//! [admin protocol: login](../../../../design/admin-protocol.md#login)).
//!
//! Everything the request names is checked before any notice, so a login that could not be written never sends the
//! owner to the provider. The verifier and the state live in this exchange alone. The client record is read from the
//! vault before the consent URL and again after the paste, and its copy is dropped in between, so no client secret is
//! held while the owner is at the browser. The provider requests race the serving snapshot's withdrawal, so a `lock`
//! ends them and drops the copy at once. The second read must also find the name as the first did, free or holding the
//! same account record by ID, or nothing is sent. No record names the client record while the provider answers, so an
//! `rm` can remove it then. Under the service-wide lock, before a summary and again at the write, the login checks that
//! the client record is still the one it read, and writes nothing without it.
//!
//! A name that holds a record that is damaged or not an account record answers `name-taken`. A login over an account
//! record is written by [`again`], with owner presence when it changes the record's account or client or widens it.

mod again;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use iron_vault_kinds::{
    AuthorizationCode, LoginState, MAX_EXPIRES_IN, OAuthAccount, PasteError, PkceVerifier, ProviderError, RANDOM_LEN, RefreshMarker, Scope,
    TokenResponse, TokenResponseError, VerifiedAccount, consent_url, read_userinfo, verify_id_token,
};
use iron_vault_policy::{
    AccountMechanism, ClientCredentials, CredentialName, ProviderDefinition, ProviderRequestPlan, Redirect, ScopeRequirement,
    check_provider_request, escaped,
};
use iron_vault_store::{PermittedOrigins, StoreFs};
use rand_core::{OsRng, RngCore};
use secrecy::{ExposeSecret, SecretString};
use url::Url;
use zeroize::Zeroizing;

use super::add::{checked_arguments, name_rule};
use super::dispatch::{AdminHandler, HandlerFuture};
use super::principal::AdminPrincipal;
use super::protocol::{AdminRequest, AdminResponse, ErrorCode, LoginOutcome, LoginResult, MAX_SCOPE_LEN, MAX_SCOPES, OwnerInput, Prompt};
use super::revocation::revoke_unheld;
use super::server::{Exchange, ExchangeError};
use super::unlock::state_name;
use crate::audit::AuditEvent;
use crate::audit::credential::{LoginRefusal, LoginRefused};
use crate::clock::WallClock;
use crate::service_context::{
    AbandonedGrant, HeldAccount, LoginClient, LoginClientRefusal, NewAccount, ServiceContext, VaultChangeRefusal,
};
use crate::service_state::AdminOperation;
use crate::serving_snapshot::Admission;
use crate::upstream::client::{ClientBuildError, TransportLimits, UpstreamClient};
use crate::upstream::trust::UpstreamTrust;

/// Builds the upstream client one login sends its provider requests with. The service builds a fresh client over the
/// built-in roots for each login, so its connections close when the login ends.
pub type ProviderClients = Arc<dyn Fn() -> Result<UpstreamClient, ClientBuildError> + Send + Sync>;

/// Provider clients over the built-in roots, as the service sends every provider request.
pub(super) fn built_in_clients() -> ProviderClients {
    Arc::new(|| UpstreamClient::new(&UpstreamTrust::BuiltIn, TransportLimits::default()))
}

/// `login`'s handler, acting on the running service.
pub(super) struct Login<F> {
    service: Arc<ServiceContext<F>>,
    clients: ProviderClients,
}

impl<F> Login<F> {
    /// A handler whose provider requests go over the built-in roots.
    pub(super) fn new(service: Arc<ServiceContext<F>>) -> Self {
        Self::with_clients(service, built_in_clients())
    }

    /// A handler whose provider requests go through the clients `clients` builds.
    pub(super) fn with_clients(service: Arc<ServiceContext<F>>, clients: ProviderClients) -> Self {
        Self { service, clients }
    }
}

impl<F: StoreFs + Send + Sync + 'static> AdminHandler for Login<F> {
    fn handle<'a>(&'a self, _principal: AdminPrincipal, request: AdminRequest, exchange: &'a mut Exchange) -> HandlerFuture<'a> {
        Box::pin(self.run(request, exchange))
    }
}

/// Why a login ended without success: the error it answers, or the exchange fault that closed it.
enum Stop {
    /// Nothing was written.
    Refused(ErrorCode, String),
    /// The record was committed, and `credential.login` logged, but the login did not end in Ready; or the write may
    /// have committed, so the login is not logged as refused.
    Written(ErrorCode, String),
    Exchange(ExchangeError),
    /// The inner stop, after a redemption whose new grant the login abandoned and revokes before it answers.
    Abandoned(Box<AbandonedGrant>, Box<Stop>),
}

impl From<ExchangeError> for Stop {
    fn from(error: ExchangeError) -> Self {
        Self::Exchange(error)
    }
}

fn refused(code: ErrorCode, message: impl Into<String>) -> Stop {
    Stop::Refused(code, message.into())
}

/// The refusal of a login whose credential `name` no longer holds the record it did, or is no longer free.
fn credential_changed(name: &CredentialName) -> Stop {
    let message = format!("credential {name} changed during the login; nothing was written");
    refused(ErrorCode::VaultWriteFailed, message)
}

/// What the checks before any notice established, kept across the paste prompt. Nothing here is secret.
struct Checked {
    name: CredentialName,
    client: CredentialName,
    client_record: iron_vault_kinds::RecordId,
    /// The account record under the name, or `None` when the name was free. Only the ID is kept: it shows whether
    /// another command changed the record, and holds no part of the grant while the owner is at the browser.
    over: Option<iron_vault_kinds::RecordId>,
    redirect: Redirect,
    scopes: BTreeSet<Scope>,
    origins: PermittedOrigins,
    account: String,
}

impl Checked {
    /// What the login's new grant belongs to, kept for its revocation after `Checked` is spent on the write.
    fn grant_names(&self) -> GrantNames {
        GrantNames {
            credential: self.name.clone(),
            client: self.client_record,
            client_name: self.client.clone(),
        }
    }
}

/// The account record, and the client record by ID and name, that a login's new grant belongs to.
struct GrantNames {
    credential: CredentialName,
    client: iron_vault_kinds::RecordId,
    client_name: CredentialName,
}

impl<F: StoreFs + Send + Sync + 'static> Login<F> {
    /// Runs the login and logs `credential.login-refused` when it ends without writing; the write logs its own success.
    async fn run(&self, request: AdminRequest, exchange: &mut Exchange) -> Result<AdminResponse, ExchangeError> {
        let AdminRequest::Login { name, client, .. } = &request else {
            return Ok(error(ErrorCode::CredentialInvalid, "the request is not `login`".to_owned()));
        };
        let (credential, client) = (
            CredentialName::try_from(name.as_str()).ok(),
            CredentialName::try_from(client.as_str()).ok(),
        );
        let ended = match self.login(&request, exchange).await {
            Err(Stop::Abandoned(grant, stop)) => {
                revoke_unheld(&self.service, &self.clients, exchange, *grant).await;
                Err(*stop)
            }
            other => other,
        };
        let log = |refusal: LoginRefusal| {
            LoginRefused {
                credential: credential.as_ref(),
                client: client.as_ref(),
                refusal,
            }
            .emit();
        };
        answer(ended, &log)
    }

    /// The exchange, steps 1 to 6 of [oauth.md § Login](../../../../design/oauth.md#login).
    async fn login(&self, request: &AdminRequest, exchange: &mut Exchange) -> Result<AdminResponse, Stop> {
        let (checked, verifier, state, consent) = self.prepare(request).await?;
        exchange
            .notice(&format!("Open this address in a browser and consent:\n{consent}\n"))
            .await?;
        let input = exchange.prompt(&paste_prompt()).await?;
        let code = read_paste(&input, checked.redirect, &state)?;
        drop(input);
        exchange.notice("exchanging the code\n").await?;
        let (tokens, material, over) = self.redeem(&checked, &code, &verifier).await?;
        drop((code, verifier));
        match over {
            None => self.write(checked, tokens, material).await,
            Some(held) => self.write_over(exchange, checked, tokens, material, held).await,
        }
    }

    /// Checks the state, the arguments, the client record, the scopes and the origins, then makes the verifier, the
    /// state and the consent URL.
    async fn prepare(&self, request: &AdminRequest) -> Result<(Checked, PkceVerifier, LoginState, Url), Stop> {
        let AdminRequest::Login {
            name,
            client,
            scopes,
            origins,
            account,
        } = request
        else {
            return Err(refused(ErrorCode::CredentialInvalid, "the request is not `login`"));
        };
        let state = self.service.state().await;
        if !state.admin_allows(AdminOperation::VaultChange) {
            return Err(not_ready(&format!("it is {}", state_name(state))));
        }
        let (name, origins) = checked_arguments(name, origins).map_err(|rule| refused(ErrorCode::CredentialInvalid, rule))?;
        let client = CredentialName::try_from(client.as_str()).map_err(|error| {
            refused(
                ErrorCode::ClientInvalid,
                format!("invalid client name: {}", name_rule(error.rule())),
            )
        })?;
        let read = self.client(&client, &name).await?;
        let definition = read.client.provider();
        let scopes = checked_scopes(scopes, definition.scopes())?;
        checked_origins(&origins, definition)?;
        let (verifier, login_state) = random_pair()?;
        let consent = consent_url(&read.client, &scopes, &verifier, &login_state);
        let checked = Checked {
            name,
            client,
            client_record: read.record_id,
            over: read.over.as_ref().map(|held| held.record_id),
            redirect: definition.redirect(),
            scopes,
            origins,
            account: account.clone(),
        };
        Ok((checked, verifier, login_state, consent))
    }

    /// Reads the client record from the vault, with the account record under the name, if any.
    async fn client(&self, client: &CredentialName, name: &CredentialName) -> Result<LoginClient, Stop> {
        self.service.login_client(client, name).await.map_err(|refusal| match refusal {
            LoginClientRefusal::WrongState(state) => not_ready(&format!("it is {}", state_name(state))),
            LoginClientRefusal::NotAccount(_) => refused(ErrorCode::NameTaken, refusal.to_string()),
            other => refused(ErrorCode::ClientInvalid, other.to_string()),
        })
    }

    /// Redeems the code and checks the account with a fresh copy of the client record, once the client record and the
    /// record under the name, if any, are found to be the ones in `checked`. Returns the token answer, the account
    /// record's material and the account record it would replace, as that read found it. The serving snapshot's
    /// withdrawal, on a `lock` or a failed config check, ends the login at once, dropping the copy and any token.
    async fn redeem(
        &self,
        checked: &Checked,
        code: &AuthorizationCode,
        verifier: &PkceVerifier,
    ) -> Result<(TokenResponse, OAuthAccount, Option<HeldAccount>), Stop> {
        // Taken before the read, so a lock after it is still seen.
        let withdrawn = match self.service.holder().load() {
            Admission::Serve(snapshot) => snapshot.withdrawn(),
            Admission::Refuse(_) => return Err(not_ready("it is not serving")),
        };
        let work = async {
            // Read again, so a change to either name while the owner was at the browser is refused before the code is
            // spent: the provider issues no grant, which would be left to revoke.
            let read = self.client(&checked.client, &checked.name).await?;
            if read.record_id != checked.client_record {
                return Err(refused(ErrorCode::ClientInvalid, "the client record changed during the login"));
            }
            // A refresh keeps the record ID, so it never ends a login here.
            if read.over.as_ref().map(|held| held.record_id) != checked.over {
                return Err(credential_changed(&checked.name));
            }
            let http = (self.clients)().map_err(|error| failed("token", format!("it was not sent: {error}")))?;
            let tokens = redeem_code(&http, &read, code, verifier).await?;
            let account = match verified_account(&http, &read, &tokens, self.service.wall_clock()).await {
                Ok(account) => account,
                // An unverified account is never revoked: the grant may be one a record holds.
                Err(stop) => return Err(stop),
            };
            match accepted(&tokens, account, checked) {
                Ok(material) => Ok((tokens, material, read.over)),
                Err((account, stop)) => Err(abandon_grant(tokens, &account, checked.grant_names(), stop)),
            }
        };
        tokio::select! {
            redeemed = work => redeemed,
            // A withdrawal after the token answer drops the new grant here, unrevoked: once the service is not serving, it
            // can neither read the client record nor tell whether a record holds the account.
            () = withdrawn => Err(not_ready("it left Ready during the login")),
        }
    }

    /// Writes the account record under a new name, then runs the config check, and answers with the verified account.
    async fn write(&self, checked: Checked, tokens: TokenResponse, material: OAuthAccount) -> Result<AdminResponse, Stop> {
        let (account, names) = (material.account().clone(), checked.grant_names());
        let new = NewAccount {
            name: checked.name,
            client: checked.client,
            account: material,
            origins: checked.origins,
        };
        match self.service.add_account(new).await {
            Ok(_) => Ok(logged_in(&account, &tokens, LoginOutcome::Added)),
            Err(refusal) => Err(write_ended(refusal, tokens, &account, names, true)),
        }
    }
}

/// The login's answer, logging `credential.login-refused` through `log` when it ends without writing.
fn answer(ended: Result<AdminResponse, Stop>, log: &dyn Fn(LoginRefusal)) -> Result<AdminResponse, ExchangeError> {
    match ended {
        Ok(response) => Ok(response),
        Err(Stop::Refused(code, message)) => {
            log(LoginRefusal::Answered(code));
            Ok(error(code, message))
        }
        Err(Stop::Written(code, message)) => Ok(error(code, message)),
        Err(Stop::Exchange(fault)) => {
            log(LoginRefusal::Cancelled);
            Err(fault)
        }
        // `run` has revoked the grant by now.
        Err(Stop::Abandoned(_, stop)) => answer(Err(*stop), log),
    }
}

/// The success answer: the verified account, the scopes the provider reported and how the record changed.
fn logged_in(account: &VerifiedAccount, tokens: &TokenResponse, outcome: LoginOutcome) -> AdminResponse {
    AdminResponse::Login(LoginResult {
        display_name: account.display_name().to_owned(),
        issuer: account.issuer().to_owned(),
        scopes: reported_scopes(tokens),
        outcome,
    })
}

/// Ends a login whose write was refused, or failed, after redemption. When `abandons` (no account record holds the new
/// account with its client, nor will once nothing is written) and nothing was written, the new grant is abandoned;
/// otherwise its tokens are dropped unrevoked ([oauth.md § Login](../../../../design/oauth.md#login) step 7).
fn write_ended(refusal: VaultChangeRefusal, tokens: TokenResponse, account: &VerifiedAccount, names: GrantNames, abandons: bool) -> Stop {
    let abandons = abandons && abandons_grant(&refusal);
    ended(tokens, account, names, abandons, write_refused(refusal))
}

/// Ends a login that wrote nothing after redemption, abandoning the new grant when `abandons`.
fn ended(tokens: TokenResponse, account: &VerifiedAccount, names: GrantNames, abandons: bool, stop: Stop) -> Stop {
    match abandons {
        true => abandon_grant(tokens, account, names, stop),
        false => stop,
    }
}

/// Hands the new grant of a login that ends after redemption, with `account` verified, to `run` to revoke before it
/// answers `stop` ([oauth.md § Login](../../../../design/oauth.md#login) step 7). `run` revokes it only when no account
/// record holds the account with this client. An answer with no refresh token has no grant to revoke; the tokens are
/// dropped, their buffers cleared.
fn abandon_grant(tokens: TokenResponse, account: &VerifiedAccount, names: GrantNames, stop: Stop) -> Stop {
    let Some(refresh_token) = tokens.refresh_token() else {
        return stop;
    };
    let grant = AbandonedGrant {
        credential: names.credential,
        client: names.client,
        client_name: Some(names.client_name),
        account: account.clone(),
        // Copied straight from the answer's `SecretString`, so no plain `String` holds it.
        refresh_token: SecretString::from(refresh_token.expose_secret()),
    };
    Stop::Abandoned(Box::new(grant), Box::new(stop))
}

/// Reads the scopes and applies the definition's `scopes` rule.
fn checked_scopes(requested: &[String], rule: ScopeRequirement) -> Result<BTreeSet<Scope>, Stop> {
    let scopes = requested
        .iter()
        .map(|scope| Scope::try_from(scope.clone()))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(|error| refused(ErrorCode::CredentialInvalid, format!("invalid scope: {error}")))?;
    match (rule, scopes.is_empty()) {
        (ScopeRequirement::None, false) => Err(refused(
            ErrorCode::CredentialInvalid,
            "the client's provider definition takes no scope",
        )),
        (ScopeRequirement::Required, true) => Err(refused(
            ErrorCode::CredentialInvalid,
            "the client's provider definition requires at least one scope",
        )),
        _ => Ok(scopes),
    }
}

/// Requires each origin to match the definition's `resource_hosts`. Every permitted origin is reached over HTTPS.
fn checked_origins(origins: &PermittedOrigins, definition: &ProviderDefinition) -> Result<(), Stop> {
    match origins.iter().find(|origin| !definition.allows_resource_origin(origin)) {
        Some((host, port)) => Err(refused(
            ErrorCode::CredentialInvalid,
            format!(
                "origin {host}:{} is not among the client's provider definition's resource hosts",
                port.get()
            ),
        )),
        None => Ok(()),
    }
}

/// Makes the PKCE verifier and the state from the operating system's random source.
fn random_pair() -> Result<(PkceVerifier, LoginState), Stop> {
    let (mut verifier, mut state) = (Zeroizing::new([0u8; RANDOM_LEN]), Zeroizing::new([0u8; RANDOM_LEN]));
    OsRng
        .try_fill_bytes(&mut *verifier)
        .and_then(|()| OsRng.try_fill_bytes(&mut *state))
        .map_err(|_| {
            refused(
                ErrorCode::RandomSourceFailed,
                "the operating system's random source failed; nothing was sent",
            )
        })?;
    Ok((PkceVerifier::from_bytes(&verifier), LoginState::from_bytes(&state)))
}

fn paste_prompt() -> Prompt {
    Prompt {
        label: "Address your browser was sent to".to_owned(),
        secret: false,
        switchable: false,
    }
}

/// Reads the code from the pasted address, borrowing the input so the code is never copied outside a `SecretString`.
fn read_paste(input: &OwnerInput, redirect: Redirect, state: &LoginState) -> Result<AuthorizationCode, Stop> {
    let text = std::str::from_utf8(input.expose_secret())
        .map_err(|_| refused(ErrorCode::AddressInvalid, "the pasted address is not UTF-8 text"))?;
    AuthorizationCode::from_paste(text, redirect, state).map_err(|error| match error {
        PasteError::StateMismatch => refused(
            ErrorCode::StateMismatch,
            "the pasted address's state is not this login's; nothing was sent",
        ),
        PasteError::Denied(_) => refused(
            ErrorCode::ConsentRefused,
            "consent was refused at the provider; nothing was written",
        ),
        other => refused(ErrorCode::AddressInvalid, other.to_string()),
    })
}

/// Sends the token request and reads its answer.
async fn redeem_code(
    http: &UpstreamClient,
    read: &LoginClient,
    code: &AuthorizationCode,
    verifier: &PkceVerifier,
) -> Result<TokenResponse, Stop> {
    let (client, definition) = (&read.client, read.client.provider());
    let plan = ProviderRequestPlan::AuthorizationCode {
        url: definition.token().as_url().clone(),
        client: ClientCredentials {
            id: client.client_id(),
            secret: client.client_secret(),
        },
        code: code.secret(),
        verifier: verifier.secret(),
    };
    let request = check_provider_request(plan, definition, read.origins.as_set())
        .map_err(|error| failed("token", format!("it was not sent: {error}")))?;
    let response = http
        .send_provider(request)
        .await
        .map_err(|error| failed("token", error.to_string()))?;
    match (response.status(), TokenResponse::parse(response.body())) {
        (status, Ok(tokens)) if status.is_success() => Ok(tokens),
        (status, Ok(_)) => Err(failed("token", format!("HTTP {}", status.as_u16()))),
        (status, Err(error)) => Err(failed("token", format!("HTTP {}: {}", status.as_u16(), without_values(&error)))),
    }
}

/// The text of `error` without the values it copies from the token response: an `expires_in` number and a
/// [`ProviderError::Other`] code, which could be a token. Each variant is listed, so a new one does not compile until
/// someone decides what the owner sees.
fn without_values(error: &TokenResponseError) -> String {
    use ProviderError::{BadRefreshToken, InvalidGrant, Other, Unreadable};
    use TokenResponseError as E;
    match error {
        E::ExpiresIn(_) => format!("the token response's expires_in is out of range; it must be from 1 to {MAX_EXPIRES_IN}"),
        E::Refused(Other(_)) => "the provider refused the request".to_owned(),
        E::TooLong | E::Malformed | E::Missing(_) | E::Field(_) | E::Refused(InvalidGrant | BadRefreshToken | Unreadable) => {
            error.to_string()
        }
    }
}

/// Proves the account by the definition's mechanism: the `id_token`'s claims, or one account request.
async fn verified_account(
    http: &UpstreamClient,
    read: &LoginClient,
    tokens: &TokenResponse,
    clock: &dyn WallClock,
) -> Result<VerifiedAccount, Stop> {
    let (client, definition) = (&read.client, read.client.provider());
    match definition.account() {
        AccountMechanism::IdToken { issuers } => {
            let now = clock
                .now()
                .map(|now| UNIX_EPOCH + Duration::from_secs(now.unix_seconds()))
                .map_err(|_| {
                    refused(
                        ErrorCode::AccountUnverified,
                        "the wall clock cannot be read, so the id_token's expiry cannot be checked",
                    )
                })?;
            verify_id_token(tokens, issuers, client.client_id(), now).map_err(unverified)
        }
        AccountMechanism::Userinfo { url, subject, display } => {
            let plan = ProviderRequestPlan::Account {
                url: url.as_url().clone(),
                access_token: tokens.access_token(),
            };
            let request = check_provider_request(plan, definition, read.origins.as_set())
                .map_err(|error| failed("account", format!("it was not sent: {error}")))?;
            let response = http
                .send_provider(request)
                .await
                .map_err(|error| failed("account", error.to_string()))?;
            if !response.status().is_success() {
                return Err(failed("account", format!("HTTP {}", response.status().as_u16())));
            }
            read_userinfo(response.body(), url, subject, display).map_err(unverified)
        }
    }
}

/// Requires the verified account to be the one asked for, every requested scope granted, and a refresh token, then
/// makes the account record's material. Its scopes are those the provider reported granting, or the requested ones when
/// it reported none ([oauth.md § Records](../../../../design/oauth.md#records)). A refusal hands the account back.
fn accepted(tokens: &TokenResponse, account: VerifiedAccount, checked: &Checked) -> Result<OAuthAccount, (VerifiedAccount, Stop)> {
    if !account.display_name().eq_ignore_ascii_case(&checked.account) {
        let message = format!(
            "the provider signed in {}, not {}; nothing was written",
            escaped(account.display_name()),
            escaped(&checked.account)
        );
        return Err((account, refused(ErrorCode::AccountMismatch, message)));
    }
    let missing = tokens.missing_scopes(&checked.scopes);
    if !missing.is_empty() {
        let missing = missing.iter().map(|scope| scope.as_str()).collect::<Vec<_>>().join(", ");
        return Err((
            account,
            refused(ErrorCode::ScopesMissing, format!("the provider did not grant {missing}")),
        ));
    }
    let Some(refresh_token) = tokens.refresh_token() else {
        return Err((account, failed("token", "its answer has no refresh_token".to_owned())));
    };
    let granted = tokens.scope().unwrap_or(&checked.scopes).clone();
    let refresh_token = SecretString::from(refresh_token.expose_secret());
    OAuthAccount::new(refresh_token, checked.client_record, granted, account.clone(), RefreshMarker::Clear).map_err(|error| {
        (
            account,
            failed("token", format!("its answer breaks an account record's rule: {error}")),
        )
    })
}

/// The scopes the provider reported granting, within the bounds the result can carry; none when it reported none.
fn reported_scopes(tokens: &TokenResponse) -> Vec<String> {
    let granted = tokens.scope().into_iter().flatten();
    let fits = granted.filter(|scope| scope.as_str().len() <= MAX_SCOPE_LEN);
    fits.take(MAX_SCOPES).map(|scope| scope.as_str().to_owned()).collect()
}

/// `true` when a refused write certainly left no record and no record holds the account, so the new grant is abandoned.
/// `AccountTaken` keeps it: the grant may be the one that record's refresh token belongs to
/// ([oauth.md § Login](../../../../design/oauth.md#login) step 7).
fn abandons_grant(refusal: &VaultChangeRefusal) -> bool {
    use VaultChangeRefusal as R;
    matches!(
        refusal,
        R::Busy
            | R::WrongState(_)
            | R::NameTaken(_)
            | R::UnknownCredential(_)
            | R::InUse { .. }
            | R::Invalid(_)
            | R::Failed(_)
            | R::ClientChanged(_)
            | R::Uncertain { present: Some(false) }
    )
}

fn write_refused(refusal: VaultChangeRefusal) -> Stop {
    use VaultChangeRefusal as R;
    let code = match &refusal {
        R::Busy => ErrorCode::Busy,
        R::WrongState(state) => return not_ready(&format!("it is {}", state_name(*state))),
        R::NameTaken(name) => {
            return refused(
                ErrorCode::NameTaken,
                format!("credential {name} was added during the login; nothing was written"),
            );
        }
        R::AccountTaken { .. } => ErrorCode::AccountTaken,
        R::ClientChanged(_) => ErrorCode::ClientInvalid,
        R::InUse { .. } => ErrorCode::CredentialInUse,
        R::Invalid(_) => ErrorCode::CredentialInvalid,
        R::NotActive(state) => {
            let message = format!(
                "the account record was written, but the config check after it failed; the service is {}",
                state_name(*state)
            );
            return Stop::Written(ErrorCode::CommittedNotActive, message);
        }
        // Committed: `credential.login` was logged at the commit, so this is no refusal.
        R::Uncertain { present: Some(true) } => return Stop::Written(ErrorCode::VaultWriteFailed, refusal.to_string()),
        // The replace may have committed, so this is no refusal either; the vault logged the uncertain commit.
        R::ChangeUncertain { cause, state } => {
            let message = format!(
                "the account record may have been written: {cause}; the service is {}",
                state_name(*state)
            );
            return Stop::Written(ErrorCode::VaultWriteFailed, message);
        }
        // `login` plans no removal and never changes a client record, so it never gets `UsedByRoutes` or `ClientInUse`;
        // each is still no success. `UnknownCredential` is a record removed during the login.
        R::Failed(_) | R::Uncertain { .. } | R::UnknownCredential(_) | R::UsedByRoutes { .. } | R::ClientInUse { .. } => {
            ErrorCode::VaultWriteFailed
        }
    };
    refused(code, refusal.to_string())
}

fn not_ready(why: &str) -> Stop {
    refused(
        ErrorCode::WrongState,
        format!("`login` is allowed only while the service is Ready; {why}"),
    )
}

/// A provider request that failed or was refused. The message names the request, and the status, error kind or rule in
/// `what`, which must hold no value copied from the response.
fn failed(request: &str, what: String) -> Stop {
    refused(ErrorCode::ProviderRequestFailed, format!("the {request} request failed: {what}"))
}

fn unverified(error: iron_vault_kinds::AccountProofError) -> Stop {
    refused(ErrorCode::AccountUnverified, error.to_string())
}

fn error(code: ErrorCode, message: String) -> AdminResponse {
    AdminResponse::Error { code, message }
}
