// SPDX-License-Identifier: MPL-2.0
//! `add --kind oauth-client --provider`: a shipped provider definition by name, or a definition file by path. The CLI
//! only finds the text and bounds its size; the service reads it with every rule
//! ([oauth.md § Client enrollment](../../../../design/oauth.md#client-enrollment)).

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use clap::builder::TypedValueParser;
use clap::error::ErrorKind;
use iron_vault::admin::protocol::MAX_PROVIDER_DEFINITION_LEN;
use iron_vault_policy::ProviderDefinition;

/// Where `add --kind oauth-client` finds its provider definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderArg {
    /// A definition shipped with Iron Vault, such as `google`.
    Shipped(&'static str),
    /// A definition file the owner wrote.
    File(PathBuf),
}

impl ProviderArg {
    /// The definition's text: the shipped text, or the file's, read no further than one byte past
    /// [`MAX_PROVIDER_DEFINITION_LEN`]. The error names the file and the problem, never its contents.
    pub fn definition(&self) -> Result<String, String> {
        match self {
            Self::Shipped(name) => ProviderDefinition::shipped(name)
                .map(str::to_owned)
                .ok_or_else(|| format!("no provider definition is shipped as {name}")),
            Self::File(path) => read_definition(path),
        }
    }
}

fn read_definition(path: &Path) -> Result<String, String> {
    let limit = u64::try_from(MAX_PROVIDER_DEFINITION_LEN).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|opened| opened.take(limit).read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read the provider definition {}: {e}", path.display()))?;
    match bytes.len() {
        0 => Err(format!("the provider definition {} is empty", path.display())),
        len if len > MAX_PROVIDER_DEFINITION_LEN => Err(format!(
            "the provider definition {} is longer than {MAX_PROVIDER_DEFINITION_LEN} bytes",
            path.display()
        )),
        _ => String::from_utf8(bytes).map_err(|_| format!("the provider definition {} is not UTF-8 text", path.display())),
    }
}

/// Parses `--provider`: a value with a `/` or ending in `.toml` is a file path, and anything else must name a shipped
/// definition. Its usage error lists the shipped names and never echoes the value, because diagnostics never echo
/// arguments.
#[derive(Debug, Clone, Copy)]
pub(super) struct ProviderParser;

impl TypedValueParser for ProviderParser {
    type Value = ProviderArg;

    fn parse_ref(&self, cmd: &clap::Command, _arg: Option<&clap::Arg>, value: &OsStr) -> Result<Self::Value, clap::Error> {
        let path = Path::new(value);
        if value.as_encoded_bytes().contains(&b'/') || path.extension() == Some(OsStr::new("toml")) {
            return Ok(ProviderArg::File(path.to_owned()));
        }
        value
            .to_str()
            .and_then(|name| ProviderDefinition::shipped_names().find(|shipped| *shipped == name))
            .map(ProviderArg::Shipped)
            .ok_or_else(|| {
                let names = ProviderDefinition::shipped_names().collect::<Vec<_>>().join(", ");
                let rule = format!("invalid --provider: name a shipped definition ({names}) or a .toml file path");
                cmd.clone().error(ErrorKind::ValueValidation, rule)
            })
    }
}

#[cfg(test)]
mod tests;
