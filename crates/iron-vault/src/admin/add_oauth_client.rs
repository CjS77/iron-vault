// SPDX-License-Identifier: MPL-2.0
//! `add --kind oauth-client`: enrols an OAuth client record, sealing the provider definition the CLI sent beside the
//! client ID and secret the owner types ([oauth.md § Client enrollment](../../../../design/oauth.md#client-enrollment)).
//!
//! The definition is read with every rule before any prompt, so a definition that cannot be sealed never costs the owner
//! a secret. The owner sees all that the record will seal, in its canonical form, before typing the secret: the
//! definition decides where the secret may be sent. The record's permitted origins are the definition's endpoints and
//! nothing else, so the request names none. Like `add`, it needs no owner presence: a client record on its own reaches
//! nothing.

use iron_vault_kinds::{CredentialMaterial, OAuthClient};
use iron_vault_policy::{CredentialName, ProviderDefinition, ProviderDefinitionError, escaped};
use iron_vault_store::PermittedOrigins;
use secrecy::SecretString;

use super::protocol::{OwnerInput, Prompt};
use super::server::{Exchange, ExchangeError};

/// A client record checked and ready to prompt for: its name, its definition, the origins the definition reaches and the
/// summary the owner reads.
pub(super) struct Enrollment {
    name: CredentialName,
    definition: ProviderDefinition,
    origins: PermittedOrigins,
    summary: String,
}

impl Enrollment {
    /// Checks the name and reads `definition` with every rule. The error names the rule or field broken.
    pub(super) fn checked(name: &str, definition: &str) -> Result<Self, String> {
        let name =
            CredentialName::try_from(name).map_err(|error| format!("invalid credential name: {}", super::add::name_rule(error.rule())))?;
        let definition = ProviderDefinition::from_toml(definition).map_err(|error| format!("invalid provider definition: {error}"))?;
        let origins = PermittedOrigins::new(definition.endpoint_origins())
            .map_err(|error| format!("invalid provider definition: its endpoints are not permitted origins: {error}"))?;
        let summary = summary(&name, &definition, &origins).map_err(|error| format!("invalid provider definition: {error}"))?;
        Ok(Self {
            name,
            definition,
            origins,
            summary,
        })
    }

    /// Shows the summary, then prompts for the client ID and the client secret. Returns the record's name, material and
    /// origins, or the rule the typed fields break.
    pub(super) async fn ask(
        self,
        exchange: &mut Exchange,
    ) -> Result<Result<(CredentialName, CredentialMaterial, PermittedOrigins), String>, ExchangeError> {
        exchange.notice(&self.summary).await?;
        let client_id = exchange.prompt(&prompt(format!("Client ID for {}", self.name), false)).await?;
        let client_secret = exchange.prompt(&prompt(format!("Client secret for {}", self.name), true)).await?;
        let material = typed_text(client_id)
            .and_then(|client_id| typed_secret(client_secret).map(|client_secret| (client_id, client_secret)))
            .and_then(|(client_id, client_secret)| {
                OAuthClient::new(client_id, client_secret, self.definition).map_err(|error| format!("invalid OAuth client: {error}"))
            })
            .map(|client| CredentialMaterial::OAuthClient(Box::new(client)));
        Ok(material.map(|material| (self.name, material, self.origins)))
    }
}

/// What the record will seal, as the owner reads it before typing the secret: the canonical definition, which names
/// every endpoint, the redirect, the `authorize_params`, the mechanisms, the resource hosts and the timing, then the
/// record's permitted origins, the only ones its client ID and secret can be sent to. Each line is escaped, so a definition
/// cannot rewrite the owner's terminal.
fn summary(name: &CredentialName, definition: &ProviderDefinition, origins: &PermittedOrigins) -> Result<String, ProviderDefinitionError> {
    let canonical = definition.to_canonical()?;
    let lines = canonical.lines().map(|line| format!("  {}\n", escaped(line))).collect::<String>();
    let reaches = origins
        .iter()
        .map(|(host, port)| format!("{host}:{}", port.get()))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "OAuth client {name} will seal this provider definition:\n{lines}\
         Its permitted origins, the only ones the record can reach: {reaches}.\n"
    ))
}

fn prompt(label: String, secret: bool) -> Prompt {
    Prompt {
        label,
        secret,
        switchable: false,
    }
}

/// Reads the client ID as text, which [`OAuthClient::new`] then checks. The input's buffer is cleared when it drops here.
fn typed_text(input: OwnerInput) -> Result<String, String> {
    utf8(&input).map(str::to_owned)
}

/// Reads the client secret straight into a [`SecretString`], so no plain `String` copy of it is left behind. The input's
/// buffer is cleared when it drops here.
fn typed_secret(input: OwnerInput) -> Result<SecretString, String> {
    utf8(&input).map(SecretString::from)
}

fn utf8(input: &OwnerInput) -> Result<&str, String> {
    std::str::from_utf8(input.expose_secret()).map_err(|_| "invalid OAuth client: a value must be UTF-8 text".to_owned())
}
