// SPDX-License-Identifier: MPL-2.0
//! The Linux package's config man page (`packaging/linux/man/iron-vault-config.5`) is hand-written, so these tests
//! compare it with the parser. Each key and value the parser lists when it refuses one of [`probes`] must be in bold
//! somewhere on the page, not necessarily in its own section, and the EXAMPLE section must be a valid config. Values
//! that no probe asks for, such as `basic`, `stdout` and the method names, are not checked, nor is what the page says
//! about any name.

use std::collections::BTreeSet;

use iron_vault_policy::{ParsedConfig, ValidatedConfig};

/// The page, read at build time so a change to it reruns these tests.
const PAGE: &str = include_str!("../../../../packaging/linux/man/iron-vault-config.5");

/// A key no table accepts, so the parser's refusal lists the keys, or values, that one table does accept.
const PROBE: &str = "zz_probe";

/// Documents that each put [`PROBE`] where one table's keys, or the values of `auth` or `confirm`, are checked, and are
/// refused only for it.
fn probes() -> [String; 11] {
    [
        format!("{PROBE} = 1\n"),
        format!("[listeners.a]\n{PROBE} = 1\n"),
        format!("[callers.a]\n{PROBE} = 1\n"),
        format!("[callers.a]\nlistener = \"l\"\nauth = \"{PROBE}\"\n"),
        format!("[routes.a]\n{PROBE} = 1\n"),
        format!("[routes.a]\nslot = {{ {PROBE} = 1 }}\n"),
        format!("[routes.a]\nrate_limit = {{ {PROBE} = 1 }}\n"),
        format!("[routes.a]\nconfirm = \"{PROBE}\"\n"),
        format!("[limits]\n{PROBE} = 1\n"),
        format!("[logging]\n{PROBE} = 1\n"),
        format!("[recovery]\n{PROBE} = 1\n"),
    ]
}

/// The names a refusal lists after `expected`, which serde puts in backticks.
fn expected_names(refusal: &str) -> Vec<String> {
    let (_, expected) = refusal.split_once("expected").unwrap();
    expected.split('`').skip(1).step_by(2).map(str::to_owned).collect()
}

/// The keys and values the parser lists as expected when it refuses the [`probes`].
fn accepted_names() -> BTreeSet<String> {
    probes()
        .iter()
        .flat_map(|body| {
            let refusal = ParsedConfig::from_toml(format!("schema_version = 1\n{body}").as_bytes())
                .unwrap_err()
                .to_string();
            assert!(refusal.contains(PROBE), "the probe was refused for something else: {refusal}");
            expected_names(&refusal)
        })
        .collect()
}

/// The words the page sets in bold, with roff's escaped hyphen made plain.
fn bold_words() -> BTreeSet<String> {
    PAGE.split("\\fB")
        .skip(1)
        .filter_map(|run| run.split("\\f").next())
        .flat_map(|run| {
            run.replace("\\-", "-")
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The config between `.EX` and `.EE`, with roff's escaped hyphen made plain.
fn example() -> String {
    let (_, rest) = PAGE.split_once(".EX\n").unwrap();
    let (example, _) = rest.split_once(".EE\n").unwrap();
    example.replace("\\-", "-")
}

#[test]
fn the_page_names_in_bold_every_name_the_probes_find() {
    let names = accepted_names();
    // A few the probes must find, so a change to the refusal's wording cannot pass by finding nothing.
    [
        "schema_version",
        "unix_socket",
        "token_hash",
        "isolated-network",
        "query",
        "per_seconds",
        "none",
        "reminder_days",
    ]
    .iter()
    .for_each(|name| assert!(names.contains(*name), "the probes did not find {name}"));
    let bold = bold_words();
    names
        .iter()
        .for_each(|name| assert!(bold.contains(name), "iron-vault-config.5 does not name {name} in bold"));
}

#[test]
fn the_page_example_is_a_valid_config() {
    let parsed = ParsedConfig::from_toml(example().as_bytes()).unwrap();
    let config = ValidatedConfig::try_from(parsed).unwrap();
    assert_eq!(config.listeners().len(), 2);
    assert_eq!(config.callers().len(), 3);
    assert_eq!(config.routes().len(), 3);
}

#[test]
fn expected_names_reads_one_or_many() {
    assert_eq!(
        expected_names("unknown field `x`, expected `destination` at line 3"),
        ["destination"]
    );
    assert_eq!(
        expected_names("unknown variant `x`, expected `header` or `query`"),
        ["header", "query"]
    );
}
