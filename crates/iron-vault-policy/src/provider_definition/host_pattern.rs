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

/// The sample name's first label. No rule on the list may name it, or the sample would get that rule's answer. A short
/// label is unsafe: the list names `x.mythic-beasts.com`, but `*.mythic-beasts.com` also matches names it doesn't.
const SAMPLE_LABEL: &str = "iron-vault-sample";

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

    /// Returns `true` if the name, bare or after `*.`, is a public suffix, whose subdomains belong to many owners, or if
    /// the pattern is a wildcard over names that a wildcard rule on the list makes public suffixes. For example, the rule
    /// `*.compute.amazonaws.com` makes `x.compute.amazonaws.com` a public suffix, but not `compute.amazonaws.com`.
    ///
    /// A wildcard's matches are checked through one sample name, so a rule, or an exception rule, for one particular name
    /// below its parent makes no difference:
    /// `*.amazonaws.com` gives `false` although it matches the public suffix `us-east-1.amazonaws.com`, and
    /// `*.kawasaki.jp` gives `true` although an exception rule keeps `city.kawasaki.jp` from being a public suffix.
    ///
    /// The list is the copy built in, ICANN and private sections both. A name the list does not know falls under its
    /// implicit `*` rule, so a bare top-level name such as `internal` counts as a public suffix too.
    pub fn names_public_suffix(&self) -> bool {
        match self {
            HostPattern::Exact(name) => is_public_suffix(name.as_str()),
            HostPattern::AnyLabelOf(parent) => is_public_suffix(parent.as_str()) || is_public_suffix(&format!("{SAMPLE_LABEL}.{parent}")),
        }
    }
}

/// Compares whole names. The lookup has no length limit, so a sample name longer than a [`Host`] may be is checked too.
fn is_public_suffix(name: &str) -> bool {
    psl::List
        .suffix(name.as_bytes())
        .is_none_or(|suffix| suffix.as_bytes() == name.as_bytes())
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
    fn a_wildcard_whose_matches_are_public_suffixes_is_detected() {
        [
            "*.compute.amazonaws.com",
            "*.elb.amazonaws.com",
            "*.compute.amazonaws.com.cn",
            "*.sch.uk",
            // Refused although the list's exception rule means `city.kawasaki.jp` is not a public suffix.
            "*.kawasaki.jp",
        ]
        .into_iter()
        .for_each(|raw| assert!(pattern(raw).names_public_suffix(), "{raw}"));
    }

    #[test]
    fn a_wildcard_whose_other_matches_are_not_public_suffixes_is_not_detected() {
        [
            "*.github.com",
            "*.a.b.example.com",
            "*.user.github.io",
            "*.host.x.compute.amazonaws.com",
            "*.city.kawasaki.jp",
            "*.corp.internal",
            // Not detected although they match `us-east-1.amazonaws.com` and `x.mythic-beasts.com`, which the list names.
            "*.amazonaws.com",
            "*.mythic-beasts.com",
        ]
        .into_iter()
        .for_each(|raw| assert!(!pattern(raw).names_public_suffix(), "{raw}"));
        ["us-east-1.amazonaws.com", "x.mythic-beasts.com"]
            .into_iter()
            .for_each(|raw| assert!(pattern(raw).names_public_suffix(), "{raw}"));
    }

    #[test]
    fn an_exact_host_is_checked_only_as_itself() {
        ["compute.amazonaws.com", "kawasaki.jp", "city.kawasaki.jp"]
            .into_iter()
            .for_each(|raw| assert!(!pattern(raw).names_public_suffix(), "{raw}"));
        assert!(pattern("x.compute.amazonaws.com").names_public_suffix());
    }

    #[test]
    fn a_sample_name_over_the_host_length_limit_is_still_checked() {
        let parent = format!("{0}.{0}.{0}.{1}.example.com", "a".repeat(60), "b".repeat(58));
        assert_eq!(parent.len(), 253);
        assert!(!pattern(&format!("*.{parent}")).names_public_suffix());
        assert!(is_public_suffix(&format!("{}.compute.amazonaws.com", "a".repeat(253))));
    }

    #[test]
    fn the_pattern_displays_as_written() {
        ["api.github.com", "*.example.com"]
            .into_iter()
            .for_each(|raw| assert_eq!(pattern(raw).to_string(), raw));
    }
}
