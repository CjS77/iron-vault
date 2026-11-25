// SPDX-License-Identifier: MPL-2.0
//! The approval summary's accounts section: the verified account each route of the pending config reaches through an
//! OAuth account record ([config approval: approval summary](../../../../../design/config-approval.md#approval-summary)).
//!
//! A first login asks for no owner presence, and a compromised CLI could paste back a code for an account it controls.
//! No route reaches a new account record until an approval, so this section is where the owner sees whose account each
//! route reaches before signing ([oauth.md § Threats](../../../../../design/oauth.md#threats), under account
//! substitution). It is not a diff: it lists every such route of the pending config, whatever changed.

use iron_vault_kinds::{CredentialMaterial, VerifiedAccount};
use iron_vault_policy::{CredentialName, RouteName, ValidatedConfig};
use iron_vault_store::Vault;

/// One route of the pending config that names an OAuth account record, with the account the record holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteAccount<'a> {
    route: &'a RouteName,
    credential: &'a CredentialName,
    account: &'a VerifiedAccount,
    /// The client record's name; `None` when the manifest lists no record with the ID the account names.
    client: Option<&'a CredentialName>,
}

/// The accounts section for `config`'s routes, read from the account records in `vault`; empty when no route names one
/// that loaded. A damaged record cannot serve, so it has no line.
pub(super) fn accounts_section(config: &ValidatedConfig, vault: &Vault) -> String {
    let entries = config.routes().iter().filter_map(|(route, config)| {
        let credential = config.credential();
        let CredentialMaterial::OAuthAccount(account) = vault.record(credential)?.material() else {
            return None;
        };
        let client = vault.manifest().entries().get(&account.client()).map(|entry| entry.name());
        Some(RouteAccount {
            route,
            credential,
            account: account.account(),
            client,
        })
    });
    render(entries.collect())
}

/// `accounts:` then one line per route in route-name order, each ending in a newline; empty when there are none.
fn render(entries: Vec<RouteAccount<'_>>) -> String {
    match entries.is_empty() {
        true => String::new(),
        false => entries
            .iter()
            .fold("accounts:\n".to_owned(), |text, entry| format!("{text}{}\n", line(entry))),
    }
}

/// `  route <route>: credential <name> reaches "<display>" (issuer "<issuer>", subject "<subject>") through client
/// <client>`. Route and credential names follow the name rule, so only the provider text needs quoting.
fn line(entry: &RouteAccount<'_>) -> String {
    let account = entry.account;
    let client = entry.client.map_or_else(|| "unknown".to_owned(), ToString::to_string);
    format!(
        "  route {}: credential {} reaches {} (issuer {}, subject {}) through client {client}",
        entry.route,
        entry.credential,
        quoted(account.display_name()),
        quoted(account.issuer()),
        quoted(account.subject()),
    )
}

/// Provider text in double quotes, with quotes, backslashes, control and non-ASCII characters escaped, so it cannot pass
/// for another field or line.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.escape_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(display: &str) -> VerifiedAccount {
        VerifiedAccount::new("https://accounts.google.com".to_owned(), "1234".to_owned(), display.to_owned()).unwrap()
    }

    #[test]
    fn each_route_naming_an_account_record_is_one_line_with_its_verified_account() {
        let (gmail, calendar) = ("gmail".parse().unwrap(), "calendar".parse().unwrap());
        let (credential, client) = ("mail".parse().unwrap(), "google".parse().unwrap());
        let alice = account("alice@example.com");
        let entries = vec![
            RouteAccount {
                route: &calendar,
                credential: &credential,
                account: &alice,
                client: Some(&client),
            },
            RouteAccount {
                route: &gmail,
                credential: &credential,
                account: &alice,
                client: None,
            },
        ];
        assert_eq!(
            render(entries),
            "accounts:\n  \
             route calendar: credential mail reaches \"alice@example.com\" (issuer \"https://accounts.google.com\", subject \
             \"1234\") through client google\n  \
             route gmail: credential mail reaches \"alice@example.com\" (issuer \"https://accounts.google.com\", subject \
             \"1234\") through client unknown\n"
        );
    }

    #[test]
    fn no_route_naming_an_account_record_renders_nothing() {
        assert_eq!(render(Vec::new()), "");
    }

    #[test]
    fn a_hostile_display_name_cannot_forge_a_field_or_a_line() {
        let (route, credential) = ("gmail".parse().unwrap(), "mail".parse().unwrap());
        let hostile = account("eve\" (issuer \"x\u{202e}");
        let text = render(vec![RouteAccount {
            route: &route,
            credential: &credential,
            account: &hostile,
            client: None,
        }]);
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains(r#"reaches "eve\" (issuer \"x\u{202e}" (issuer"#), "{text}");
    }
}
