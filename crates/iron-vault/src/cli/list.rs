// SPDX-License-Identifier: MPL-2.0
//! `iron-vault list` output: one line per credential, from the service's list. Pure, so the same list always prints the
//! same bytes. It holds names, kinds, hosts, an OAuth record's details and standing only, so it cannot print a secret.
//! An account's display name and issuer are provider text, so they print quoted and escaped: a hostile one cannot pass
//! for another field or line.

use iron_vault::standing::{AccountSummary, ClientSummary, CredentialStanding, OAuthSummary, RecordSummary, Standing};
use iron_vault_policy::{Rotation, escaped};

/// What `list` prints while no vault is open.
const LOCKED: &str = "credentials: unknown while the vault is locked";

/// The list as the lines `list` prints, each ending in a newline: `<name>  <kind>  <host:port,...>  <standing>`. A
/// damaged record has no known kind or hosts, so those print as `unknown`. An OAuth record's details follow its kind in
/// parentheses: a client record's token endpoint host and rotation, an account record's client, verified account and
/// granted scopes. `None` is no open vault.
pub fn render(credentials: Option<&[CredentialStanding]>) -> String {
    match credentials {
        None => format!("{LOCKED}\n"),
        Some(credentials) => credentials.iter().map(|credential| format!("{}\n", line(credential))).collect(),
    }
}

/// One credential's line, without its newline.
fn line(credential: &CredentialStanding) -> String {
    let (kind, hosts) = credential.summary.as_ref().map_or_else(
        || ("unknown".to_owned(), "unknown".to_owned()),
        |summary| (kind_text(summary), hosts(summary)),
    );
    format!("{}  {kind}  {hosts}  {}", credential.name, standing_text(credential.standing))
}

/// The kind, with an OAuth record's details.
fn kind_text(summary: &RecordSummary) -> String {
    let kind = summary.kind.as_str();
    match &summary.oauth {
        None => kind.to_owned(),
        Some(OAuthSummary::Client(client)) => format!("{kind} ({})", client_text(client)),
        Some(OAuthSummary::Account(account)) => format!("{kind} ({})", account_text(account)),
    }
}

/// `token <host>, rotation <never|always>`.
fn client_text(client: &ClientSummary) -> String {
    let rotation = match client.rotation {
        Rotation::Never => "never",
        Rotation::Always => "always",
    };
    format!("token {}, rotation {rotation}", client.token_host)
}

/// `client <name>, account "<display name>", issuer "<issuer>", scopes <scope> ...`; the client is `unknown` when the
/// vault lists no record with its record ID, and the scopes `none` when none were granted.
fn account_text(account: &AccountSummary) -> String {
    let client = account.client.as_ref().map_or_else(|| "unknown".to_owned(), ToString::to_string);
    let scopes = account.scopes.iter().map(|scope| escaped(scope.as_str())).collect::<Vec<_>>();
    let scopes = match scopes.is_empty() {
        true => "none".to_owned(),
        false => scopes.join(" "),
    };
    format!(
        "client {client}, account {}, issuer {}, scopes {scopes}",
        quoted(&account.display_name),
        quoted(&account.issuer)
    )
}

/// Provider text in double quotes, with quotes, backslashes, control and non-ASCII characters escaped.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.escape_default())
}

/// The record's permitted origins as `host:port`, joined by commas.
fn hosts(summary: &RecordSummary) -> String {
    let origins = summary.origins.iter().map(|(host, port)| format!("{host}:{}", port.get()));
    origins.collect::<Vec<_>>().join(",")
}

/// `healthy`, `damaged (<damage>)` or `needs login (<cause>)`.
fn standing_text(standing: Standing) -> String {
    match standing {
        Standing::Healthy => "healthy".to_owned(),
        Standing::Damaged(damage) => format!("damaged ({damage})"),
        Standing::NeedsLogin(cause) => format!("needs login ({cause})"),
        Standing::Unusable(cause) => format!("unusable ({cause})"),
    }
}

#[cfg(test)]
mod tests;
