// SPDX-License-Identifier: MPL-2.0
//! Audit events about credentials and caller tokens
//! ([audit logging: catalogue, "Credentials and vault writes"](../../../../design/audit-logging.md#catalogue)).

use iron_vault_kinds::SecretField;
use iron_vault_policy::{CredentialKind, CredentialName, Host, Port};
use iron_vault_store::{ErrorKindLabel, RecordId};

use super::{AUDIT_TARGET, AuditEvent, EventName};
use crate::admin::protocol::{ErrorCode, LoginOutcome};
use crate::admin::revocation::RevocationFailure;
use crate::standing::NeedsLoginCause;
use crate::token_slots::RefreshFailure;

/// A credential's kind label and permitted origins, as the record states them.
#[derive(Debug, Clone, Copy)]
pub struct Stored<'a> {
    /// The credential's kind.
    pub kind: CredentialKind,
    /// The permitted origins.
    pub origins: &'a [(Host, Port)],
}

/// The origins as `https://host:port`, in a `,` list.
fn origins_text(origins: &[(Host, Port)]) -> String {
    origins
        .iter()
        .map(|(host, port)| format!("https://{host}:{}", port.get()))
        .collect::<Vec<_>>()
        .join(",")
}

/// `credential.added`: an `add` committed.
#[derive(Debug, Clone, Copy)]
pub struct CredentialAdded<'a> {
    /// The credential's configured name.
    pub credential: &'a CredentialName,
    /// The new record.
    pub record_id: RecordId,
    /// The new record's kind and origins.
    pub stored: Stored<'a>,
}

impl AuditEvent for CredentialAdded<'_> {
    const NAME: EventName = EventName("credential.added");

    fn emit(&self) {
        tracing::info!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            record_id = self.record_id.to_string().as_str(),
            kind = self.stored.kind.as_str(),
            origins = origins_text(self.stored.origins).as_str(),
            "credential added; routes can use it from the next approval",
        );
    }
}

/// `credential.oauth-client-added`: an `add --kind oauth-client` committed, enrolling an OAuth client record
/// ([oauth.md § Audit events](../../../../design/oauth.md#audit-events)). It names the token endpoint's host, which tells
/// whose app the client is; the client ID and secret are never logged.
#[derive(Debug, Clone, Copy)]
pub struct OAuthClientAdded<'a> {
    /// The client record's configured name.
    pub credential: &'a CredentialName,
    /// The host of the token endpoint the sealed provider definition names.
    pub token_host: &'a Host,
}

impl AuditEvent for OAuthClientAdded<'_> {
    const NAME: EventName = EventName("credential.oauth-client-added");

    fn emit(&self) {
        tracing::info!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            token_host = self.token_host.to_string().as_str(),
            "OAuth client enrolled; login can sign accounts in with it",
        );
    }
}

/// `credential.login`: a `login` committed its account record ([oauth.md § Audit events](../../../../design/oauth.md#audit-events)).
/// It names the verified account's display name, which is provider text; no token, code or verifier is logged.
#[derive(Debug, Clone, Copy)]
pub struct LoginAdded<'a> {
    /// The account record's configured name.
    pub credential: &'a CredentialName,
    /// The OAuth client record's configured name.
    pub client: &'a CredentialName,
    /// The verified account's display name: Google's `email`, GitHub's `login`. Written escaped, since the provider
    /// chose it.
    pub display_name: &'a str,
    /// How the write changed the record under the name.
    pub outcome: LoginOutcome,
}

impl AuditEvent for LoginAdded<'_> {
    const NAME: EventName = EventName("credential.login");

    fn emit(&self) {
        tracing::info!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            client = self.client.as_str(),
            display_name = iron_vault_policy::escaped(self.display_name).as_str(),
            login_outcome = login_outcome_label(self.outcome),
            "login signed an account in and wrote its record",
        );
    }
}

/// The login's outcome as its fixed label; the admin protocol and the CLI use [`LoginOutcome::name`].
const fn login_outcome_label(outcome: LoginOutcome) -> &'static str {
    match outcome {
        LoginOutcome::Added => "added",
        LoginOutcome::SameAccount => "same_account",
        LoginOutcome::AccountChanged => "account_changed",
        LoginOutcome::Widened => "widened",
    }
}

/// Why a `login` ended without writing.
#[derive(Debug, Clone, Copy)]
pub enum LoginRefusal {
    /// It answered with this error code.
    Answered(ErrorCode),
    /// The exchange ended at a prompt or notice with no answer.
    Cancelled,
}

impl LoginRefusal {
    /// The `refusal` label: the error code's name in snake_case, since the admin protocol's is kebab-case, or `cancelled`.
    fn label(self) -> String {
        match self {
            Self::Answered(code) => code.name().replace('-', "_"),
            Self::Cancelled => "cancelled".to_owned(),
        }
    }
}

/// `credential.login-refused`: a `login` ended without writing. A name that broke its rule is not logged.
#[derive(Debug, Clone, Copy)]
pub struct LoginRefused<'a> {
    /// The account record's name, when it follows the name rule.
    pub credential: Option<&'a CredentialName>,
    /// The client record's name, when it follows the name rule.
    pub client: Option<&'a CredentialName>,
    /// Why the login ended.
    pub refusal: LoginRefusal,
}

impl AuditEvent for LoginRefused<'_> {
    const NAME: EventName = EventName("credential.login-refused");

    fn emit(&self) {
        tracing::warn!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.map(CredentialName::as_str),
            client = self.client.map(CredentialName::as_str),
            refusal = self.refusal.label().as_str(),
            "login ended without writing a record",
        );
    }
}

/// `credential.change-authorized`: owner presence succeeded for a `replace` or `rm`. It is written before `replace`'s
/// secret prompts and before either command's write, so it does not say that anything was written.
#[derive(Debug, Clone, Copy)]
pub struct ChangeAuthorized<'a> {
    /// The credential's configured name.
    pub credential: &'a CredentialName,
    /// The vault change summary, rendered: the text the owner was shown. Its configured names follow the name rule, so
    /// they need no escaping.
    pub vault_change_summary: &'a str,
}

impl AuditEvent for ChangeAuthorized<'_> {
    const NAME: EventName = EventName("credential.change-authorized");

    fn emit(&self) {
        tracing::info!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            vault_change_summary = self.vault_change_summary,
            "owner presence authorized a vault change; nothing is written yet",
        );
    }
}

/// `credential.replaced`: a `replace` committed.
#[derive(Debug, Clone, Copy)]
pub struct CredentialReplaced<'a> {
    /// The credential's configured name.
    pub credential: &'a CredentialName,
    /// The record replaced.
    pub old_record_id: RecordId,
    /// The new record.
    pub record_id: RecordId,
    /// The new record's kind and origins.
    pub stored: Stored<'a>,
    /// The old record's kind and origins; `None` when the old record was damaged.
    pub old: Option<Stored<'a>>,
}

impl AuditEvent for CredentialReplaced<'_> {
    const NAME: EventName = EventName("credential.replaced");

    fn emit(&self) {
        tracing::info!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            old_record_id = self.old_record_id.to_string().as_str(),
            record_id = self.record_id.to_string().as_str(),
            kind = self.stored.kind.as_str(),
            origins = origins_text(self.stored.origins).as_str(),
            old_kind = self.old.map(|old| old.kind.as_str()),
            old_origins = self.old.map(|old| origins_text(old.origins)).as_deref(),
            "credential replaced",
        );
    }
}

/// `credential.removed`: an `rm` committed.
#[derive(Debug, Clone, Copy)]
pub struct CredentialRemoved<'a> {
    /// The credential's configured name.
    pub credential: &'a CredentialName,
    /// The record removed.
    pub record_id: RecordId,
}

impl AuditEvent for CredentialRemoved<'_> {
    const NAME: EventName = EventName("credential.removed");

    fn emit(&self) {
        tracing::info!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            record_id = self.record_id.to_string().as_str(),
            "credential removed; no active route used it",
        );
    }
}

/// `credential.short-secret`: a record just written has a secret field so short that it is probably the wrong field.
/// The value is not known here, only its field and length.
#[derive(Debug, Clone, Copy)]
pub struct ShortSecretWritten<'a> {
    /// The credential's configured name.
    pub credential: &'a CredentialName,
    /// The short field.
    pub field: SecretField,
    /// The field's length in bytes.
    pub len: usize,
}

impl AuditEvent for ShortSecretWritten<'_> {
    const NAME: EventName = EventName("credential.short-secret");

    fn emit(&self) {
        tracing::warn!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            secret_field = secret_field_label(self.field),
            len = u64::try_from(self.len).unwrap_or(u64::MAX),
            "a stored secret is short; response scrubbing will remove every occurrence of it, and it may be the wrong field",
        );
    }
}

/// `credential.refreshed`: a refresh put a new access token in an account record's token slot. WARN when the provider
/// also sent a refresh token that no write stored: it is held in the slot only, so a restart loses it and refreshes with
/// the record's.
#[derive(Debug, Clone, Copy)]
pub struct Refreshed<'a> {
    /// The account record's credential name.
    pub credential: &'a CredentialName,
    /// The credential name of the client record it names.
    pub client: &'a CredentialName,
    /// Whether the provider sent a refresh token.
    pub rotated: bool,
    /// Whether a refresh token newer than the record's is held in the slot only, because no write stored it.
    pub in_memory_only: bool,
}

impl AuditEvent for Refreshed<'_> {
    const NAME: EventName = EventName("credential.refreshed");

    fn emit(&self) {
        let (credential, client, rotated) = (self.credential.as_str(), self.client.as_str(), self.rotated);
        match self.in_memory_only {
            false => tracing::info!(
                target: AUDIT_TARGET,
                event = Self::NAME.as_str(),
                credential,
                client,
                rotated,
                "an access token was refreshed",
            ),
            true => tracing::warn!(
                target: AUDIT_TARGET,
                event = Self::NAME.as_str(),
                credential,
                client,
                rotated,
                "an access token was refreshed; the provider sent a new refresh token, which is held in memory only",
            ),
        }
    }
}

/// `credential.refresh-write-failed`: a rotating refresh succeeded at the provider, but the write that stores its refresh
/// token failed. The slot holds the access token back, so the record's routes answer `503` until a retried write lands.
#[derive(Debug, Clone, Copy)]
pub struct RefreshWriteFailed<'a> {
    /// The account record's credential name.
    pub credential: &'a CredentialName,
    /// The credential name of the client record it names.
    pub client: &'a CredentialName,
    /// Why the write failed.
    pub error_kind: &'a ErrorKindLabel,
}

impl AuditEvent for RefreshWriteFailed<'_> {
    const NAME: EventName = EventName("credential.refresh-write-failed");

    fn emit(&self) {
        tracing::error!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            client = self.client.as_str(),
            error_kind = self.error_kind.as_str(),
            "a rotated refresh token could not be written; its access token is held back until a retried write stores it",
        );
    }
}

/// `credential.refresh-failed`: a refresh gave no token, and the record does not need login. The next attempt waits for
/// the minimum retry interval.
#[derive(Debug, Clone, Copy)]
pub struct RefreshFailed<'a> {
    /// The account record's credential name.
    pub credential: &'a CredentialName,
    /// The credential name of the client record it names.
    pub client: &'a CredentialName,
    /// Why it failed.
    pub failure: RefreshFailure,
}

impl AuditEvent for RefreshFailed<'_> {
    const NAME: EventName = EventName("credential.refresh-failed");

    fn emit(&self) {
        tracing::warn!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            client = self.client.as_str(),
            failure = self.failure.label(),
            provider_status = self.failure.provider_status().map(u64::from),
            "an access token refresh failed",
        );
    }
}

/// `credential.revoked`: the provider accepted the revocation of an abandoned grant
/// ([oauth.md § Removal](../../../../design/oauth.md#removal)).
#[derive(Debug, Clone, Copy)]
pub struct CredentialRevoked<'a> {
    /// The account record that held the grant, or the login that redeemed it.
    pub credential: &'a CredentialName,
    /// The credential name of the client record the grant was issued to, when the vault still lists it.
    pub client: Option<&'a CredentialName>,
}

impl AuditEvent for CredentialRevoked<'_> {
    const NAME: EventName = EventName("credential.revoked");

    fn emit(&self) {
        tracing::info!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            client = self.client.map(CredentialName::as_str),
            "an abandoned grant was revoked",
        );
    }
}

/// `credential.revoke-failed`: an abandoned grant's revocation was not sent or not accepted, so the owner was told to
/// revoke it at the provider. The command that abandoned it still succeeded.
#[derive(Debug, Clone, Copy)]
pub struct CredentialRevokeFailed<'a> {
    /// The account record that held the grant, or the login that redeemed it.
    pub credential: &'a CredentialName,
    /// The credential name of the client record the grant was issued to, when the vault still lists it.
    pub client: Option<&'a CredentialName>,
    /// Why it failed.
    pub failure: RevocationFailure,
}

impl AuditEvent for CredentialRevokeFailed<'_> {
    const NAME: EventName = EventName("credential.revoke-failed");

    fn emit(&self) {
        tracing::warn!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            client = self.client.map(CredentialName::as_str),
            failure = self.failure.label(),
            provider_status = self.failure.provider_status().map(u64::from),
            "an abandoned grant's revocation failed",
        );
    }
}

/// `credential.needs-login`: an account record became needs-login, so its routes answer `503` until a new login.
#[derive(Debug, Clone, Copy)]
pub struct CredentialNeedsLogin<'a> {
    /// The account record's credential name.
    pub credential: &'a CredentialName,
    /// The credential name of the client record it names.
    pub client: &'a CredentialName,
    /// Why.
    pub cause: NeedsLoginCause,
}

impl AuditEvent for CredentialNeedsLogin<'_> {
    const NAME: EventName = EventName("credential.needs-login");

    fn emit(&self) {
        tracing::warn!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            credential = self.credential.as_str(),
            client = self.client.as_str(),
            cause = cause_label(self.cause),
            "a credential needs a new login",
        );
    }
}

/// The needs-login cause as its fixed `cause` label.
const fn cause_label(cause: NeedsLoginCause) -> &'static str {
    match cause {
        NeedsLoginCause::Refused => "refused",
        NeedsLoginCause::Uncertain => "uncertain",
    }
}

/// The secret field as its fixed `secret_field` label.
const fn secret_field_label(field: SecretField) -> &'static str {
    match field {
        SecretField::Key => "key",
        SecretField::Username => "username",
        SecretField::Password => "password",
    }
}

/// `caller.token-issued`. The token, and its hash, which would tie the record to a caller, are never logged.
#[derive(Debug, Clone, Copy)]
pub struct TokenIssued;

impl AuditEvent for TokenIssued {
    const NAME: EventName = EventName("caller.token-issued");

    fn emit(&self) {
        tracing::info!(target: AUDIT_TARGET, event = Self::NAME.as_str(), "a caller token was issued; the service keeps no copy");
    }
}

/// `caller.token-failed`: the random source failed, so no token was issued.
#[derive(Debug, Clone, Copy)]
pub struct TokenFailed<'a> {
    /// The failure's kind label.
    pub error_kind: &'a ErrorKindLabel,
}

impl AuditEvent for TokenFailed<'_> {
    const NAME: EventName = EventName("caller.token-failed");

    fn emit(&self) {
        tracing::error!(
            target: AUDIT_TARGET,
            event = Self::NAME.as_str(),
            error_kind = self.error_kind.as_str(),
            "no caller token was issued",
        );
    }
}
