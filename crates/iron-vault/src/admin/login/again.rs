// SPDX-License-Identifier: MPL-2.0
//! A `login` over an OAuth account record ([oauth.md § Login](../../../../../design/oauth.md#login) step 6).
//!
//! The same verified account, signed in through the same client record with no scope or origin added, replaces the
//! record with no owner presence: it can't hand anything to anyone else. Another account or client, or an added scope
//! or origin, needs owner presence, asked after the account is verified because it isn't known before. Either way the
//! login plans the change as `replace` does, so the service-wide lock is held from the vault change check, through the
//! summary and the presence prompt, to the write, and a new record ID supersedes the old one.
//!
//! The code is spent by then. When presence is refused, or nothing is written, the new grant is abandoned only for
//! another account or client: for the same account and client, it may be the grant the record's refresh token is part
//! of (step 7). A write to another account or client abandons the old grant instead, which is revoked once the write
//! has settled in Ready; when it committed but settled elsewhere, a notice tells the owner to revoke it at the provider.

use iron_vault_kinds::{OAuthAccount, TokenResponse, VerifiedAccount};
use iron_vault_policy::{CredentialKind, escaped};
use iron_vault_store::StoreFs;

use super::super::owner_presence::{no_presence_error, require_owner_presence};
use super::super::protocol::{AdminResponse, LoginOutcome};
use super::super::revocation::{not_serving, revoke};
use super::super::server::Exchange;
use super::{Checked, Login, Stop, credential_changed, ended, logged_in, refused, write_ended};
use crate::service_context::{HeldAccount, NewAccount, OwnerPresence, RefusedChange, VaultChangePlan, VaultChangeRefusal};
use crate::vault_change_check::PlannedChange;

impl<F: StoreFs + Send + Sync + 'static> Login<F> {
    /// Plans the replace of `held`, shows the change and asks for owner presence when it needs it, then writes the
    /// account record and runs the config check.
    pub(super) async fn write_over(
        &self,
        exchange: &mut Exchange,
        checked: Checked,
        tokens: TokenResponse,
        material: OAuthAccount,
        held: HeldAccount,
    ) -> Result<AdminResponse, Stop> {
        let account = material.account().clone();
        let names = checked.grant_names();
        let outcome = held.outcome(&material, &checked.origins);
        // Only another account or client leaves the new grant held by no record once nothing is written.
        let abandons = outcome == LoginOutcome::AccountChanged;
        let change = PlannedChange::Replace {
            name: checked.name.clone(),
            kind: CredentialKind::OAuthRefresh,
            origins: checked.origins.clone(),
        };
        let plan = match self.service.plan_vault_change(change).await {
            Ok(plan) if plan.summary().current().record_id == held.record_id => plan,
            Ok(_) => {
                let stop = credential_changed(&checked.name);
                return Err(ended(tokens, &account, names, abandons, stop));
            }
            Err(refusal) => return Err(write_ended(refusal, tokens, &account, names, abandons)),
        };
        // Looked at under the plan's lock, before the summary: an `rm` may have removed the client record while the
        // provider answered, and an account record without it could never refresh.
        if self.service.client_changed(&checked.client, checked.client_record).await {
            let refusal = VaultChangeRefusal::ClientChanged(checked.client.clone());
            return Err(write_ended(refusal, tokens, &account, names, abandons));
        }
        // Looked at before presence, so the owner is never asked for a write that `account-taken` would refuse.
        if let Some(holder) = self.service.served_account_holder(&checked.name, &material) {
            return Err(write_ended(
                VaultChangeRefusal::AccountTaken { holder },
                tokens,
                &account,
                names,
                abandons,
            ));
        }
        let proof = match outcome.needs_owner_presence() {
            // A prompt the owner left unanswered ends the login as a refusal does.
            true => match presence(exchange, &plan, &held, &checked, &material).await {
                Ok(Ok(proof)) => Some(proof),
                Ok(Err(stop)) | Err(stop) => return Err(ended(tokens, &account, names, abandons, stop)),
            },
            false => None,
        };
        let new = NewAccount {
            name: checked.name,
            client: checked.client,
            account: material,
            origins: checked.origins,
        };
        match plan.change_account(new, held.record_id, proof).await {
            Ok((_, outcome, abandoned)) => {
                // Revoked after the config check, so a slow provider never holds the service-wide lock.
                if let Some(old) = abandoned {
                    revoke(&self.service, &self.clients, exchange, old).await;
                }
                Ok(logged_in(&account, &tokens, outcome))
            }
            Err(RefusedChange { refusal, abandoned }) => {
                // Committed, but not serving, so the old grant cannot be revoked: the owner is told to.
                if let Some(old) = abandoned {
                    not_serving(exchange, *old).await;
                }
                Err(write_ended(refusal, tokens, &account, names, abandons))
            }
        }
    }
}

/// Shows the vault change summary and what the login changes, then asks for owner presence. The outer error is a
/// prompt that got no owner input; the inner one, presence not shown.
async fn presence<F: StoreFs + Send + Sync + 'static>(
    exchange: &mut Exchange,
    plan: &VaultChangePlan<'_, F>,
    held: &HeldAccount,
    checked: &Checked,
    new: &OAuthAccount,
) -> Result<Result<OwnerPresence, Stop>, Stop> {
    exchange
        .notice(&format!("{}{}", plan.summary(), change_lines(held, checked, new)))
        .await?;
    Ok(require_owner_presence(exchange, plan).await?.map_err(|none| {
        let (code, message) = no_presence_error("login", none);
        refused(code, message)
    }))
}

/// The lines the owner reads before owner presence, after the vault change summary: the old and new account and
/// client, and the scopes and origins added. Provider-reported text is escaped.
fn change_lines(held: &HeldAccount, checked: &Checked, new: &OAuthAccount) -> String {
    let old_client = held
        .client_name
        .as_ref()
        .map_or_else(|| format!("record {} (no longer in the vault)", held.client), ToString::to_string);
    let scopes = held.added_scopes(new.scopes()).map(|scope| escaped(scope.as_str()));
    let origins = held
        .added_origins(&checked.origins)
        .map(|(host, port)| format!("{host}:{}", port.get()));
    format!(
        "  account: {} -> {}\n  client: {old_client} -> {}\n  added scopes: {}\n  added origins: {}\n",
        account_text(&held.account),
        account_text(new.account()),
        checked.client,
        listed(scopes),
        listed(origins),
    )
}

fn account_text(account: &VerifiedAccount) -> String {
    format!(
        "{} (issuer {}, subject {})",
        escaped(account.display_name()),
        escaped(account.issuer()),
        escaped(account.subject())
    )
}

/// Joins `items` with `, `, or `none` when there are none.
fn listed(items: impl Iterator<Item = String>) -> String {
    let items = items.collect::<Vec<_>>();
    match items.is_empty() {
        true => "none".to_owned(),
        false => items.join(", "),
    }
}
