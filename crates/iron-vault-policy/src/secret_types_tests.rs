// SPDX-License-Identifier: MPL-2.0
//! Compile-time and `Debug` checks for this crate's secret-bearing types
//! ([spec §14](../../../design/iron-vault-specification.md#14-recipients-startup-and-memory),
//! [secret handling](../../../design/secret-handling.md#inventory)).
//!
//! A type that gains `Clone`, `Copy`, `Display` or a serde impl would start copying, printing or writing the secret it
//! holds; each assertion below turns that change into a build failure. Every type asserts the full negative set.

use std::collections::BTreeSet;
use std::fmt::Display;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use static_assertions::assert_not_impl_any;

use crate::activation::{ActivePolicy, CatalogEntry, CredentialCatalog, activate};
use crate::spec_example::SPEC_EXAMPLE;
use crate::test_accounts::FakeAccounts;
use crate::{
    AuthorizedRequest, BoundCredential, CallerToken, CheckedProviderRequest, CheckedRequest, ClientCredentials, CredentialKind,
    CredentialName, HeaderName, HeaderValue, Host, Method, OutgoingHeaders, OutgoingRequest, ParsedConfig, Port, ProviderDefinition,
    ProviderRequestPlan, RequestTarget, Slot, SlotValue, UpstreamTarget, ValidatedConfig, authorize, check_provider_request, final_check,
};

assert_not_impl_any!(CallerToken: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(SlotValue: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(OutgoingRequest: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(BoundCredential<'static>: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(CheckedRequest: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(ClientCredentials<'static>: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(ProviderRequestPlan<'static>: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(CheckedProviderRequest: Clone, Copy, Display, Serialize, Deserialize<'static>);

assert_not_impl_any!(HeaderValue: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(OutgoingHeaders: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(UpstreamTarget: Clone, Copy, Display, Serialize, Deserialize<'static>);

/// Distinctive enough that a match in `Debug` output can only be the secret leaking.
const MARKER: &str = "MARKER-secret-5d1c9e";

/// Both `Debug` forms of `value`.
fn debug_forms(value: &impl std::fmt::Debug) -> [String; 2] {
    [format!("{value:?}"), format!("{value:#?}")]
}

fn assert_redacted(value: &impl std::fmt::Debug) {
    debug_forms(value)
        .iter()
        .for_each(|debug| assert!(!debug.contains(MARKER), "{debug}"));
}

#[test]
fn caller_token_debug_hides_the_token() {
    let token = CallerToken::from_bytes([0x5d; 32]);
    let encoded_run = "XV1dXV1d";
    debug_forms(&token).iter().for_each(|debug| {
        assert!(!debug.contains("ivt_"), "{debug}");
        assert!(!debug.contains(encoded_run), "{debug}");
    });
}

#[test]
fn slot_value_debug_hides_the_secret() {
    assert_redacted(&SlotValue::new(SecretString::from(MARKER)).unwrap());
}

#[test]
fn bound_credential_debug_hides_the_secret() {
    let value = SlotValue::new(SecretString::from(MARKER)).unwrap();
    let permitted = origins(&"fx_key".parse().unwrap());
    assert_redacted(&BoundCredential::new(&value, &permitted));
}

#[test]
fn header_value_debug_hides_the_secret() {
    assert_redacted(&HeaderValue::try_from(MARKER).unwrap());
}

#[test]
fn outgoing_headers_debug_hides_every_value() {
    let mut headers = OutgoingHeaders::new();
    headers
        .insert(
            "Authorization".parse::<HeaderName>().unwrap(),
            HeaderValue::try_from(MARKER).unwrap(),
        )
        .unwrap();
    assert_redacted(&headers);
}

/// Permits every [spec §6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration)
/// credential on its route's host at 443.
struct Catalog;

impl CredentialCatalog for Catalog {
    fn entry(&self, name: &CredentialName) -> CatalogEntry {
        CatalogEntry::Usable {
            kind: CredentialKind::Static,
            origins: origins(name),
        }
    }
}

fn origins(credential: &CredentialName) -> BTreeSet<(Host, Port)> {
    let host = match credential.as_str() {
        "fx_key" => "api.fx.example",
        "venice" => "api.venice.ai",
        _ => "api.search.brave.com",
    };
    [(host.parse().unwrap(), Port::HTTPS)].into()
}

fn policy() -> ActivePolicy {
    let config = ValidatedConfig::try_from(ParsedConfig::from_toml(SPEC_EXAMPLE.as_bytes()).unwrap()).unwrap();
    activate(&config, &Catalog, &FakeAccounts::host()).unwrap()
}

/// One [spec §6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration) request through
/// every stage that holds the marker: `target` is authorized for `caller`, built, assembled with the route's slot
/// filled with [`MARKER`], and final-checked.
struct Pipeline {
    policy: ActivePolicy,
    authorized: AuthorizedRequest,
}

impl Pipeline {
    fn new(caller: &str, target: &str) -> Self {
        let policy = policy();
        let (path, query) = RequestTarget::parse(target).unwrap().into_parts();
        let authorized = authorize(&policy, &caller.parse().unwrap(), &Method::Get, &path, query).unwrap();
        Self { policy, authorized }
    }

    fn target(&self) -> UpstreamTarget {
        UpstreamTarget::build(self.policy.config().routes()[self.authorized.route()].upstream(), &self.authorized).unwrap()
    }

    fn slot(&self) -> &Slot {
        self.policy.config().routes()[self.authorized.route()].slot()
    }

    fn assembled(&self, value: &SlotValue) -> OutgoingRequest {
        let route = &self.policy.config().routes()[self.authorized.route()];
        OutgoingRequest::assemble(
            &self.authorized,
            self.target(),
            OutgoingHeaders::new(),
            route.slot(),
            route.credential(),
            value,
        )
        .unwrap()
    }

    fn checked(&self) -> CheckedRequest {
        let route = &self.policy.config().routes()[self.authorized.route()];
        let value = SlotValue::new(SecretString::from(MARKER)).unwrap();
        final_check(
            self.assembled(&value),
            &self.authorized,
            route.upstream(),
            self.slot(),
            &BoundCredential::new(&value, &origins(route.credential())),
        )
        .unwrap()
    }
}

/// The `fx` route fills a query slot; the `brave` route fills a header slot.
fn pipelines() -> [Pipeline; 2] {
    [
        Pipeline::new("fx-mcp", "/fx/latest?base=USD"),
        Pipeline::new("naomi-backoffice", "/brave/res/v1/web/search"),
    ]
}

#[test]
fn upstream_target_debug_hides_a_secret_in_the_query() {
    assert_redacted(&Pipeline::new("fx-mcp", &format!("/fx/latest?access_key={MARKER}")).target());
}

#[test]
fn outgoing_request_debug_hides_a_filled_query_or_header_slot() {
    let value = SlotValue::new(SecretString::from(MARKER)).unwrap();
    pipelines().iter().for_each(|pipeline| assert_redacted(&pipeline.assembled(&value)));
}

#[test]
fn checked_request_debug_hides_a_filled_query_or_header_slot() {
    pipelines().iter().for_each(|pipeline| assert_redacted(&pipeline.checked()));
}

/// A provider definition that names a token, a `userinfo` account and an `rfc7009` revocation endpoint, so every plan
/// passes the check.
const PROVIDER: &str = r#"
authorize = "https://auth.example/authorize"
token = "https://auth.example/token"
scopes = "optional"
account = { style = "userinfo", url = "https://api.example/user", subject = "id", display = "login" }
rotation = "never"
client_auth = "client_secret_post"
revoke = { style = "rfc7009", url = "https://auth.example/revoke" }
resource_hosts = ["api.example"]
"#;

/// One plan per purpose, each holding [`MARKER`] in every secret it carries.
fn provider_plans(secret: &SecretString) -> [ProviderRequestPlan<'_>; 4] {
    let url = |raw: &str| raw.parse().unwrap();
    [
        ProviderRequestPlan::AuthorizationCode {
            url: url("https://auth.example/token"),
            client: ClientCredentials { id: "app.id", secret },
            code: secret,
            verifier: secret,
        },
        ProviderRequestPlan::Refresh {
            url: url("https://auth.example/token"),
            client: ClientCredentials { id: "app.id", secret },
            refresh_token: secret,
        },
        ProviderRequestPlan::Account {
            url: url("https://api.example/user"),
            access_token: secret,
        },
        ProviderRequestPlan::Revocation {
            url: url("https://auth.example/revoke"),
            client: ClientCredentials { id: "app.id", secret },
            refresh_token: secret,
        },
    ]
}

#[test]
fn client_credentials_debug_hides_the_secret() {
    let secret = SecretString::from(MARKER);
    assert_redacted(&ClientCredentials {
        id: "app.id",
        secret: &secret,
    });
}

#[test]
fn provider_request_plan_debug_hides_every_secret() {
    let secret = SecretString::from(MARKER);
    provider_plans(&secret).iter().for_each(assert_redacted);
}

/// Under both client authentications, so the form body and the Basic and Bearer headers are all covered.
#[test]
fn checked_provider_request_debug_hides_the_body_and_authorization() {
    let secret = SecretString::from(MARKER);
    ["client_secret_post", "client_secret_basic"].into_iter().for_each(|auth| {
        let definition = ProviderDefinition::from_toml(&PROVIDER.replace("client_secret_post", auth)).unwrap();
        let origins = definition.endpoint_origins();
        provider_plans(&secret)
            .into_iter()
            .for_each(|plan| assert_redacted(&check_provider_request(plan, &definition, &origins).unwrap()));
    });
}
