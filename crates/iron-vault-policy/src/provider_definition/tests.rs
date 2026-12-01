// SPDX-License-Identifier: MPL-2.0
use super::*;

const GITHUB_APP: &str = include_str!("../../../../providers/github-app.toml");
const GOOGLE: &str = include_str!("../../../../providers/google.toml");

fn shipped(name: &str) -> ProviderDefinition {
    ProviderDefinition::from_toml(ProviderDefinition::shipped(name).unwrap()).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The GitHub App definition with `from` replaced by `to`.
fn github_with(from: &str, to: &str) -> Result<ProviderDefinition, ProviderDefinitionError> {
    assert!(GITHUB_APP.contains(from), "{from}");
    ProviderDefinition::from_toml(&GITHUB_APP.replacen(from, to, 1))
}

/// The GitHub App definition with `line` added.
fn github_plus(line: &str) -> Result<ProviderDefinition, ProviderDefinitionError> {
    ProviderDefinition::from_toml(&format!("{GITHUB_APP}{line}\n"))
}

/// The message of an `Invalid` refusal.
fn invalid_message(result: Result<ProviderDefinition, ProviderDefinitionError>) -> String {
    match result {
        Err(ProviderDefinitionError::Invalid { message, .. }) => message,
        other => panic!("expected an invalid definition, got {other:?}"),
    }
}

fn origin(host: &str, port: u16) -> (Host, Port) {
    (host.parse().unwrap(), Port::try_from(port).unwrap())
}

#[test]
fn both_shipped_definitions_parse_and_are_the_files_in_providers() {
    assert_eq!(ProviderDefinition::shipped("google"), Some(GOOGLE));
    assert_eq!(ProviderDefinition::shipped("github-app"), Some(GITHUB_APP));
    assert_eq!(ProviderDefinition::shipped("acme"), None);
    assert_eq!(ProviderDefinition::shipped_names().collect::<Vec<_>>(), ["google", "github-app"]);
    let google = shipped("google");
    assert_eq!(google.token().to_string(), "https://oauth2.googleapis.com/token");
    assert_eq!(google.redirect(), Redirect::default());
    assert_eq!(google.scopes(), ScopeRequirement::Required);
    assert_eq!(google.client_auth(), ClientAuth::SecretPost);
    assert_eq!(google.authorize_params().get("access_type").map(String::as_str), Some("offline"));
    assert!(matches!(google.account(), AccountMechanism::IdToken { issuers } if issuers.len() == 2));
    let github = shipped("github-app");
    assert_eq!(github.scopes(), ScopeRequirement::None);
    assert_eq!(github.rotation(), Rotation::Always);
    assert_eq!(github.revoke(), &Revocation::None {});
    assert!(matches!(github.account(), AccountMechanism::Userinfo { subject, display, .. } if subject == "id" && display == "login"));
}

#[test]
fn the_canonical_form_round_trips_and_is_the_only_encoding() {
    ["google", "github-app"].into_iter().for_each(|name| {
        let definition = shipped(name);
        let canonical = definition.to_canonical().unwrap();
        assert_eq!(ProviderDefinition::from_canonical(&canonical), Ok(definition.clone()), "{name}");
        assert_eq!(ProviderDefinition::from_toml(&canonical), Ok(definition), "{name}");
        assert_eq!(
            ProviderDefinition::from_canonical(ProviderDefinition::shipped(name).unwrap()),
            Err(ProviderDefinitionError::NotCanonical),
            "{name}"
        );
        assert_eq!(
            ProviderDefinition::from_canonical(&format!("{canonical}\n")),
            Err(ProviderDefinitionError::NotCanonical)
        );
    });
}

/// The canonical form of `providers/google.toml`, which a client record seals byte for byte.
const GOOGLE_CANONICAL: &str = r#"authorize = "https://accounts.google.com/o/oauth2/v2/auth"
token = "https://oauth2.googleapis.com/token"
redirect = "http://127.0.0.1:42213/"
scopes = "required"
add_scopes = ["email", "openid"]
rotation = "never"
client_auth = "client_secret_post"
resource_hosts = ["gmail.googleapis.com", "www.googleapis.com"]
min_retry_seconds = 60
refresh_margin_seconds = 300

[authorize_params]
access_type = "offline"
prompt = "consent"

[account]
style = "id_token"
issuers = ["accounts.google.com", "https://accounts.google.com"]

[revoke]
style = "rfc7009"
url = "https://oauth2.googleapis.com/revoke"
"#;

/// The canonical form of `providers/github-app.toml`.
const GITHUB_APP_CANONICAL: &str = r#"authorize = "https://github.com/login/oauth/authorize"
token = "https://github.com/login/oauth/access_token"
redirect = "http://127.0.0.1:42213/"
scopes = "none"
add_scopes = []
rotation = "always"
client_auth = "client_secret_post"
resource_hosts = ["api.github.com"]
min_retry_seconds = 300
refresh_margin_seconds = 300

[authorize_params]

[account]
style = "userinfo"
url = "https://api.github.com/user"
subject = "id"
display = "login"

[revoke]
style = "none"
"#;

/// `from_canonical` reads a sealed definition only if `to_canonical` writes it again byte for byte, so the `toml`
/// serializer's layout is part of the record format. A dependency bump that changes it fails here, not on a vault.
#[test]
fn the_canonical_form_of_each_shipped_definition_is_pinned() {
    assert_eq!(shipped("google").to_canonical().unwrap(), GOOGLE_CANONICAL);
    assert_eq!(shipped("github-app").to_canonical().unwrap(), GITHUB_APP_CANONICAL);
    [GOOGLE_CANONICAL, GITHUB_APP_CANONICAL]
        .into_iter()
        .for_each(|text| assert_eq!(ProviderDefinition::from_canonical(text).unwrap().to_canonical().unwrap(), text));
}

#[test]
fn a_sealed_definition_skips_the_public_suffix_check() {
    let enrolled = shipped("github-app").to_canonical().unwrap();
    [("github.io", "github.io"), ("*.compute.amazonaws.com", "x.compute.amazonaws.com")]
        .into_iter()
        .for_each(|(pattern, host)| {
            let sealed = enrolled.replace("\"api.github.com\"", &format!("\"{pattern}\""));
            let definition = ProviderDefinition::from_canonical(&sealed).unwrap();
            assert!(definition.allows_resource_origin(&origin(host, 443)), "{pattern}");
            let pattern = pattern.to_owned();
            assert_eq!(
                ProviderDefinition::from_toml(&sealed),
                Err(ProviderDefinitionError::PublicSuffix { pattern })
            );
        });
}

#[test]
fn an_unknown_field_is_refused() {
    let message = invalid_message(github_plus("token_lifetime = 3600"));
    assert!(message.contains("unknown field"), "{message}");
}

#[test]
fn an_unknown_or_extended_mechanism_is_refused() {
    [
        ("rotation = \"always\"", "rotation = \"sometimes\""),
        ("client_auth = \"client_secret_post\"", "client_auth = \"private_key_jwt\""),
        ("scopes = \"none\"", "scopes = \"some\""),
        ("revoke = { style = \"none\" }", "revoke = { style = \"github\" }"),
        (
            "revoke = { style = \"none\" }",
            "revoke = { style = \"none\", url = \"https://github.com/r\" }",
        ),
        ("style = \"userinfo\"", "style = \"saml\""),
        ("display = \"login\"", "display = \"login\", email = \"email\""),
    ]
    .into_iter()
    .for_each(|(from, to)| {
        assert!(
            matches!(github_with(from, to), Err(ProviderDefinitionError::Invalid { .. })),
            "{to}"
        )
    });
}

#[test]
fn a_missing_required_field_is_refused() {
    let message = invalid_message(github_with("rotation = \"always\"\n", ""));
    assert!(message.contains("rotation"), "{message}");
}

#[test]
fn an_endpoint_that_is_not_plain_https_is_refused() {
    let rule = |error: crate::upstream::UpstreamUrlError| ProviderEndpointError::from(error).to_string();
    use crate::upstream::UpstreamUrlError as U;
    let token = "https://github.com/login/oauth/access_token";
    [
        (token, "http://github.com/login/oauth/access_token", rule(U::NotHttps)),
        (token, "https://u:p@github.com/login/oauth/access_token", rule(U::UserInfo)),
        (token, "https://github.com/login/oauth/access_token?x=1", rule(U::Query)),
        (token, "https://github.com/login/oauth/access_token#x", rule(U::Fragment)),
        (
            "https://github.com/login/oauth/authorize",
            "https://github.com/authorize?x=1",
            rule(U::Query),
        ),
        ("https://api.github.com/user", "http://api.github.com/user", rule(U::NotHttps)),
    ]
    .into_iter()
    .for_each(|(from, to, rule)| {
        let message = invalid_message(github_with(from, to));
        assert!(message.contains(&rule), "{to}: {message}");
    });
    let message = invalid_message(github_with(
        "revoke = { style = \"none\" }",
        "revoke = { style = \"rfc7009\", url = \"https://x.example/r#f\" }",
    ));
    assert!(message.contains(&rule(U::Fragment)), "{message}");
}

#[test]
fn a_redirect_other_than_the_loopback_literal_is_refused() {
    [
        "http://localhost:42213/",
        "http://127.0.0.1:42213/cb",
        "http://127.0.0.1:0/",
        "https://127.0.0.1:42213/",
    ]
    .into_iter()
    .for_each(|redirect| {
        let message = invalid_message(github_plus(&format!("redirect = \"{redirect}\"")));
        assert!(message.contains(&RedirectError.to_string()), "{redirect}: {message}");
    });
    let definition = github_plus("redirect = \"http://127.0.0.1:8080/\"").unwrap();
    assert_eq!(definition.redirect().port().get(), 8080);
}

#[test]
fn a_bad_host_pattern_is_refused() {
    ["API.github.com", "*.*.github.com", "api.github.com.", "192.0.2.1", "a.*.github.com"]
        .into_iter()
        .for_each(|pattern| {
            let message = invalid_message(github_with("\"api.github.com\"", &format!("\"{pattern}\"")));
            assert!(message.contains(&HostPatternError.to_string()), "{pattern}: {message}");
        });
}

#[test]
fn a_public_suffix_resource_host_is_refused_at_enrollment() {
    [
        "googleapis.com",
        "*.googleapis.com",
        "github.io",
        "*.github.io",
        "*.co.uk",
        "com",
        "*.compute.amazonaws.com",
        "*.elb.amazonaws.com",
    ]
    .into_iter()
    .for_each(|pattern| {
        let refused = github_with("\"api.github.com\"", &format!("\"{pattern}\""));
        let pattern = pattern.to_owned();
        assert_eq!(refused, Err(ProviderDefinitionError::PublicSuffix { pattern }));
    });
    ["*.github.com", "*.example.com"]
        .into_iter()
        .for_each(|pattern| assert!(github_with("\"api.github.com\"", &format!("\"{pattern}\"")).is_ok(), "{pattern}"));
}

#[test]
fn an_authorize_param_the_service_sets_is_refused_ignoring_case() {
    RESERVED_AUTHORIZE_PARAMS
        .iter()
        .flat_map(|key| [key.to_string(), key.to_ascii_uppercase()])
        .for_each(|key| {
            let err = github_plus(&format!("authorize_params = {{ {key} = \"x\" }}")).unwrap_err();
            assert_eq!(err, ProviderDefinitionError::ReservedAuthorizeParam { key: format!("\"{key}\"") });
        });
    let err = github_plus("authorize_params = { Redirect_URI = \"x\", prompt = \"consent\" }").unwrap_err();
    assert_eq!(
        err.to_string(),
        "authorize_params sets \"Redirect_URI\", which the service sets itself"
    );
    assert!(github_plus("authorize_params = { prompt = \"consent\" }").is_ok());
}

#[test]
fn a_refresh_margin_outside_30_to_1800_is_refused() {
    [0, 29, 1801, 4000].into_iter().for_each(|seconds| {
        let err = github_plus(&format!("refresh_margin_seconds = {seconds}")).unwrap_err();
        assert_eq!(err, ProviderDefinitionError::RefreshMargin(seconds));
    });
    [30, 1800]
        .into_iter()
        .for_each(|seconds| assert!(github_plus(&format!("refresh_margin_seconds = {seconds}")).is_ok()));
    assert!(matches!(
        github_plus("refresh_margin_seconds = -1"),
        Err(ProviderDefinitionError::Invalid { .. })
    ));
}

#[test]
fn resource_origins_match_the_patterns_on_any_port() {
    let google = shipped("google");
    assert!(google.allows_resource_origin(&origin("gmail.googleapis.com", 443)));
    assert!(google.allows_resource_origin(&origin("www.googleapis.com", 8443)));
    [
        "evil.googleapis.com.attacker.net",
        "evil.googleapis.com",
        "googleapis.com",
        "calendar.googleapis.com",
    ]
    .into_iter()
    .for_each(|host| assert!(!google.allows_resource_origin(&origin(host, 443)), "{host}"));
    let wildcard = github_with("\"api.github.com\"", "\"*.github.com\"").unwrap();
    assert!(wildcard.allows_resource_origin(&origin("api.github.com", 443)));
    assert!(!wildcard.allows_resource_origin(&origin("github.com", 443)));
    assert!(!wildcard.allows_resource_origin(&origin("a.api.github.com", 443)));
}

#[test]
fn endpoint_origins_are_every_endpoint_the_definition_names() {
    let google = shipped("google").endpoint_origins();
    let expected = [origin("accounts.google.com", 443), origin("oauth2.googleapis.com", 443)];
    assert_eq!(google, BTreeSet::from(expected));
    let github = shipped("github-app").endpoint_origins();
    assert_eq!(github, BTreeSet::from([origin("api.github.com", 443), origin("github.com", 443)]));
}

#[test]
fn the_refresh_margin_caps_for_never_and_floors_for_always() {
    let hour = Duration::from_secs(3600);
    let minute = Duration::from_secs(60);
    let google = shipped("google");
    assert_eq!(google.refresh_margin(hour), Duration::from_secs(300));
    assert_eq!(google.refresh_margin(minute), Duration::from_secs(30));
    let github = shipped("github-app");
    assert_eq!(github.refresh_margin(8 * hour), 4 * hour);
    assert_eq!(github.refresh_margin(minute), Duration::from_secs(300));
    let tuned = github_plus("refresh_margin_seconds = 900").unwrap();
    assert_eq!(tuned.refresh_margin(hour), Duration::from_secs(1800));
    assert_eq!(tuned.refresh_margin(Duration::from_secs(1200)), Duration::from_secs(900));
}

#[test]
fn the_minimum_retry_interval_defaults_by_rotation() {
    assert_eq!(shipped("google").min_retry_interval(), Duration::from_secs(60));
    assert_eq!(shipped("github-app").min_retry_interval(), Duration::from_secs(300));
    let tuned = github_plus("min_retry_seconds = 120").unwrap();
    assert_eq!(tuned.min_retry_interval(), Duration::from_secs(120));
}
