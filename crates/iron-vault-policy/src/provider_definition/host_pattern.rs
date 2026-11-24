// SPDX-License-Identifier: MPL-2.0
//! A provider definition's resource host patterns: the hosts an OAuth account record's origins may name
//! ([oauth.md § Provider definitions](../../../../design/oauth.md#provider-definitions)).

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use psl::Psl;
use serde::{Deserialize, Serialize, Serializer};
use thiserror::Error;

use crate::host::Host;

/// One resource host pattern: a lowercase DNS name, or `*.` followed by one.
///
/// The `*` is the whole leftmost label and matches exactly one label, as in a TLS certificate: `*.example.com` matches
/// `api.example.com`, but neither `example.com` nor `a.b.example.com`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub enum HostPattern {
    /// Matches only this host.
    Exact(Host),
    /// Matches one label followed by this name.
    AnyLabelOf(Host),
}

/// Why a host pattern was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("a resource host is a lowercase DNS name, or *. followed by one")]
pub struct HostPatternError;

impl HostPattern {
    /// Returns `true` if and only if `host` is the pattern's name, or one label followed by its name for `*.`.
    pub fn matches(&self, host: &Host) -> bool {
        match self {
            HostPattern::Exact(name) => host == name,
            HostPattern::AnyLabelOf(parent) => host
                .as_str()
                .strip_suffix(parent.as_str())
                .and_then(|rest| rest.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.')),
        }
    }

    /// Returns `true` if the name, bare or after `*.`, is a public suffix, whose subdomains belong to many owners.
    ///
    /// The list is the copy built in, ICANN and private sections both. A name the list does not know falls under its
    /// implicit `*` rule, so a bare top-level name such as `internal` counts as a public suffix too.
    pub fn names_public_suffix(&self) -> bool {
        let name = self.name().as_str().as_bytes();
        psl::List.suffix(name).is_none_or(|suffix| suffix.as_bytes() == name)
    }

    fn name(&self) -> &Host {
        match self {
            HostPattern::Exact(name) | HostPattern::AnyLabelOf(name) => name,
        }
    }
}

impl FromStr for HostPattern {
    type Err = HostPatternError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.strip_prefix("*.") {
            Some(parent) => dns_name(parent).map(HostPattern::AnyLabelOf),
            None => dns_name(raw).map(HostPattern::Exact),
        }
    }
}

/// Parses a lowercase DNS name already in its canonical [`Host`] form, so no trailing dot, upper case, IDNA mapping or
/// IP literal gets through.
fn dns_name(raw: &str) -> Result<Host, HostPatternError> {
    let charset = raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'));
    let host = raw.parse::<Host>().ok().filter(|host| charset && host.as_str() == raw);
    match raw.parse::<Ipv4Addr>() {
        Ok(_) => Err(HostPatternError),
        Err(_) => host.ok_or(HostPatternError),
    }
}

impl TryFrom<String> for HostPattern {
    type Error = HostPatternError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        raw.parse()
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostPattern::Exact(name) => write!(f, "{name}"),
            HostPattern::AnyLabelOf(parent) => write!(f, "*.{parent}"),
        }
    }
}

impl Serialize for HostPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(raw: &str) -> HostPattern {
        raw.parse().unwrap_or_else(|e| panic!("{raw}: {e}"))
    }

    fn host(raw: &str) -> Host {
        raw.parse().unwrap()
    }

    #[test]
    fn an_exact_name_matches_only_itself() {
        let gmail = pattern("gmail.googleapis.com");
        assert!(gmail.matches(&host("gmail.googleapis.com")));
        [
            "evil.googleapis.com.attacker.net",
            "gmail.googleapis.com.attacker.net",
            "a.gmail.googleapis.com",
            "googleapis.com",
        ]
        .into_iter()
        .for_each(|raw| assert!(!gmail.matches(&host(raw)), "{raw}"));
    }

    #[test]
    fn a_wildcard_matches_exactly_one_label() {
        let any = pattern("*.example.com");
        assert!(any.matches(&host("api.example.com")));
        [
            "example.com",
            "a.b.example.com",
            "api.example.com.attacker.net",
            "apiexample.com",
            "evil-example.com",
        ]
        .into_iter()
        .for_each(|raw| assert!(!any.matches(&host(raw)), "{raw}"));
    }

    #[test]
    fn a_pattern_that_is_not_a_lowercase_dns_name_is_refused() {
        [
            "",
            "*",
            "*.",
            "API.example.com",
            "example.com.",
            "*.*.example.com",
            "a.*.example.com",
            "*example.com",
            "**.example.com",
            "192.0.2.1",
            "127.1",
            "[::1]",
            "bücher.example",
            "under_score.example",
            "example.com:443",
            "https://example.com",
            "-bad.example",
            "a..example",
        ]
        .into_iter()
        .for_each(|raw| assert_eq!(raw.parse::<HostPattern>(), Err(HostPatternError), "{raw}"));
    }

    #[test]
    fn a_public_suffix_bare_or_after_a_wildcard_is_detected() {
        [
            "com",
            "co.uk",
            "github.io",
            "googleapis.com",
            "*.com",
            "*.co.uk",
            "*.github.io",
            "*.googleapis.com",
            "internal",
        ]
        .into_iter()
        .for_each(|raw| assert!(pattern(raw).names_public_suffix(), "{raw}"));
        [
            "example.com",
            "*.example.com",
            "gmail.googleapis.com",
            "www.googleapis.com",
            "api.github.com",
            "user.github.io",
        ]
        .into_iter()
        .for_each(|raw| assert!(!pattern(raw).names_public_suffix(), "{raw}"));
    }

    #[test]
    fn the_pattern_displays_as_written() {
        ["api.github.com", "*.example.com"]
            .into_iter()
            .for_each(|raw| assert_eq!(pattern(raw).to_string(), raw));
    }
}
