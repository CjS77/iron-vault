// SPDX-License-Identifier: MPL-2.0
//! `iron-vault list` output: one line per credential, from the service's list. Pure, so the same list always prints the
//! same bytes. It holds names, kinds, hosts and standing only, so it cannot print a secret.

use iron_vault::standing::{CredentialStanding, RecordSummary, Standing};

/// What `list` prints while no vault is open.
const LOCKED: &str = "credentials: unknown while the vault is locked";

/// The list as the lines `list` prints, each ending in a newline: `<name>  <kind>  <host:port,...>  <standing>`. A
/// damaged record has no known kind or hosts, so those print as `unknown`; an OAuth client record's kind names its
/// token endpoint's host, as `oauth_client (token <host>)`. `None` is no open vault.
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

/// The kind, with the token endpoint's host when the record has one.
fn kind_text(summary: &RecordSummary) -> String {
    let kind = summary.kind.as_str();
    summary
        .token_host
        .as_ref()
        .map_or_else(|| kind.to_owned(), |host| format!("{kind} (token {host})"))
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
