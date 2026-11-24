// SPDX-License-Identifier: MPL-2.0
use std::collections::BTreeSet;
use std::fmt::Display;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use static_assertions::assert_not_impl_any;
use url::Url;

use super::*;
use crate::provider_definition::ProviderDefinition;

assert_not_impl_any!(CheckedProviderRequest: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(ProviderRequestPlan<'static>: Clone, Copy, Display, Serialize, Deserialize<'static>);

/// A definition that names every endpoint: token, a `userinfo` account endpoint and an `rfc7009` revocation endpoint.
const FULL: &str = r#"
authorize = "https://auth.example/authorize"
token = "https://auth.example/token"
scopes = "optional"
account = { style = "userinfo", url = "https://api.example/user", subject = "id", display = "login" }
rotation = "never"
client_auth = "client_secret_post"
revoke = { style = "rfc7009", url = "https://auth.example/revoke" }
resource_hosts = ["api.example"]
"#;

const TOKEN: &str = "https://auth.example/token";
const USER: &str = "https://api.example/user";
const REVOKE: &str = "https://auth.example/revoke";

/// Distinctive enough that a match in `Debug` output can only be a secret leaking.
const MARKER: &str = "MARKER-secret-71b0";

fn definition(auth: ClientAuth) -> ProviderDefinition {
    let auth = match auth {
        ClientAuth::SecretPost => "client_secret_post",
        ClientAuth::SecretBasic => "client_secret_basic",
    };
    ProviderDefinition::from_toml(&FULL.replace("client_secret_post", auth)).unwrap()
}

fn origins(definition: &ProviderDefinition) -> BTreeSet<(Host, Port)> {
    definition.endpoint_origins()
}

fn url(raw: &str) -> Url {
    Url::parse(raw).unwrap()
}

/// The secrets every plan borrows from.
struct Secrets {
    client_secret: SecretString,
    code: SecretString,
    verifier: SecretString,
    refresh: SecretString,
    access: SecretString,
}

impl Secrets {
    fn new() -> Self {
        Self {
            client_secret: SecretString::from("s3cret"),
            code: SecretString::from("c/o+de"),
            verifier: SecretString::from("verifier-123"),
            refresh: SecretString::from("1//refresh"),
            access: SecretString::from("ya29.access"),
        }
    }

    fn client(&self) -> ClientCredentials<'_> {
        ClientCredentials {
            id: "app.id",
            secret: &self.client_secret,
        }
    }

    fn code_plan(&self, raw: &str) -> ProviderRequestPlan<'_> {
        ProviderRequestPlan::AuthorizationCode {
            url: url(raw),
            client: self.client(),
            code: &self.code,
            verifier: &self.verifier,
        }
    }

    fn refresh_plan(&self, raw: &str) -> ProviderRequestPlan<'_> {
        ProviderRequestPlan::Refresh {
            url: url(raw),
            client: self.client(),
            refresh_token: &self.refresh,
        }
    }

    fn account_plan(&self, raw: &str) -> ProviderRequestPlan<'_> {
        ProviderRequestPlan::Account {
            url: url(raw),
            access_token: &self.access,
        }
    }

    fn revocation_plan(&self, raw: &str) -> ProviderRequestPlan<'_> {
        ProviderRequestPlan::Revocation {
            url: url(raw),
            client: self.client(),
            refresh_token: &self.refresh,
        }
    }
}

fn check(plan: ProviderRequestPlan<'_>, auth: ClientAuth) -> Result<CheckedProviderRequest, ProviderRequestError> {
    let definition = definition(auth);
    check_provider_request(plan, &definition, &origins(&definition))
}

fn headers(request: &CheckedProviderRequest) -> Vec<(&'static str, String)> {
    request
        .headers()
        .map(|(name, value)| (name.as_str(), String::from_utf8(value.as_bytes().to_vec()).unwrap()))
        .collect()
}

fn form_headers(authorization: Option<&str>) -> Vec<(&'static str, String)> {
    [
        Some(("content-type", "application/x-www-form-urlencoded")),
        Some(("accept", "application/json")),
        Some(("user-agent", "iron-vault")),
        authorization.map(|value| ("authorization", value)),
    ]
    .into_iter()
    .flatten()
    .map(|(name, value)| (name, value.to_string()))
    .collect()
}

fn basic(id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

#[test]
fn a_code_exchange_posts_the_pkce_fields_and_the_client_in_the_form() {
    let secrets = Secrets::new();
    let request = check(secrets.code_plan(TOKEN), ClientAuth::SecretPost).unwrap();
    assert_eq!(request.method(), Method::Post);
    assert_eq!(request.url().as_str(), TOKEN);
    assert_eq!(headers(&request), form_headers(None));
    assert_eq!(
        request.body(),
        Some(
            "grant_type=authorization_code&code=c%2Fo%2Bde&redirect_uri=http%3A%2F%2F127.0.0.1%3A42213%2F\
             &code_verifier=verifier-123&client_id=app.id&client_secret=s3cret"
        )
    );
}

#[test]
fn a_code_exchange_under_basic_sends_the_client_in_the_header_only() {
    let secrets = Secrets::new();
    let request = check(secrets.code_plan(TOKEN), ClientAuth::SecretBasic).unwrap();
    assert_eq!(headers(&request), form_headers(Some(&basic("app.id", "s3cret"))));
    assert_eq!(
        request.body(),
        Some("grant_type=authorization_code&code=c%2Fo%2Bde&redirect_uri=http%3A%2F%2F127.0.0.1%3A42213%2F&code_verifier=verifier-123")
    );
}

#[test]
fn a_refresh_posts_the_refresh_token_under_either_client_auth() {
    let secrets = Secrets::new();
    let post = check(secrets.refresh_plan(TOKEN), ClientAuth::SecretPost).unwrap();
    assert_eq!(post.method(), Method::Post);
    assert_eq!(headers(&post), form_headers(None));
    assert_eq!(
        post.body(),
        Some("grant_type=refresh_token&refresh_token=1%2F%2Frefresh&client_id=app.id&client_secret=s3cret")
    );
    let basic_auth = check(secrets.refresh_plan(TOKEN), ClientAuth::SecretBasic).unwrap();
    assert_eq!(headers(&basic_auth), form_headers(Some(&basic("app.id", "s3cret"))));
    assert_eq!(basic_auth.body(), Some("grant_type=refresh_token&refresh_token=1%2F%2Frefresh"));
}

#[test]
fn a_revocation_posts_the_refresh_token_under_either_client_auth() {
    let secrets = Secrets::new();
    let post = check(secrets.revocation_plan(REVOKE), ClientAuth::SecretPost).unwrap();
    assert_eq!((post.method(), post.url().as_str()), (Method::Post, REVOKE));
    assert_eq!(headers(&post), form_headers(None));
    assert_eq!(
        post.body(),
        Some("token=1%2F%2Frefresh&token_type_hint=refresh_token&client_id=app.id&client_secret=s3cret")
    );
    let basic_auth = check(secrets.revocation_plan(REVOKE), ClientAuth::SecretBasic).unwrap();
    assert_eq!(headers(&basic_auth), form_headers(Some(&basic("app.id", "s3cret"))));
    assert_eq!(basic_auth.body(), Some("token=1%2F%2Frefresh&token_type_hint=refresh_token"));
}

#[test]
fn an_account_request_gets_with_the_bearer_token_and_no_client_secret_under_either_client_auth() {
    let secrets = Secrets::new();
    [ClientAuth::SecretPost, ClientAuth::SecretBasic].into_iter().for_each(|auth| {
        let request = check(secrets.account_plan(USER), auth).unwrap();
        assert_eq!((request.method(), request.url().as_str()), (Method::Get, USER));
        assert_eq!(
            headers(&request),
            [
                ("accept", "application/json".to_string()),
                ("user-agent", "iron-vault".to_string()),
                ("authorization", "Bearer ya29.access".to_string()),
            ]
        );
        assert_eq!(request.body(), None);
    });
}

#[test]
fn basic_form_encodes_a_colon_or_percent_in_the_client_id_and_secret() {
    let secret = SecretString::from("p%:w d");
    let client = ClientCredentials {
        id: "a:b%c",
        secret: &secret,
    };
    let value = form::basic_authorization(client).unwrap();
    let expected = format!("Basic {}", STANDARD.encode("a%3Ab%25c:p%25%3Aw+d"));
    assert_eq!(value.as_bytes(), expected.as_bytes());
}

#[test]
fn a_url_that_differs_from_the_definition_is_refused() {
    let secrets = Secrets::new();
    [
        ("https://evil.example/token", ProviderRequestError::Endpoint),
        ("https://auth.example/token/", ProviderRequestError::Endpoint),
        ("https://auth.example/token/x", ProviderRequestError::Endpoint),
        ("https://auth.example:8443/token", ProviderRequestError::Endpoint),
        ("https://auth.example/revoke", ProviderRequestError::Endpoint),
        ("https://auth.example/token?x=1", ProviderRequestError::Query),
        ("https://auth.example/token?", ProviderRequestError::Query),
        ("https://auth.example/token#x", ProviderRequestError::Fragment),
        ("https://u:p@auth.example/token", ProviderRequestError::UserInfo),
        ("http://auth.example/token", ProviderRequestError::Scheme),
    ]
    .into_iter()
    .for_each(|(raw, error)| {
        assert_eq!(
            check(secrets.refresh_plan(raw), ClientAuth::SecretPost).unwrap_err(),
            error,
            "{raw}"
        );
    });
}

#[test]
fn each_purpose_is_held_to_its_own_endpoint() {
    let secrets = Secrets::new();
    let refused = [secrets.code_plan(USER), secrets.account_plan(TOKEN), secrets.revocation_plan(TOKEN)];
    refused.into_iter().for_each(|plan| {
        assert_eq!(check(plan, ClientAuth::SecretPost).unwrap_err(), ProviderRequestError::Endpoint);
    });
}

#[test]
fn an_origin_missing_from_the_client_record_is_refused() {
    let secrets = Secrets::new();
    let definition = definition(ClientAuth::SecretPost);
    let without_auth_host: BTreeSet<_> = origins(&definition)
        .into_iter()
        .filter(|(host, _)| host.as_str() != "auth.example")
        .collect();
    let refused = check_provider_request(secrets.refresh_plan(TOKEN), &definition, &without_auth_host);
    assert_eq!(refused.unwrap_err(), ProviderRequestError::Origin);
    let allowed = check_provider_request(secrets.account_plan(USER), &definition, &without_auth_host);
    assert!(allowed.is_ok());
}

#[test]
fn a_purpose_the_definition_names_no_endpoint_for_is_refused() {
    let secrets = Secrets::new();
    let google = ProviderDefinition::from_toml(ProviderDefinition::shipped("google").unwrap()).unwrap();
    let github = ProviderDefinition::from_toml(ProviderDefinition::shipped("github-app").unwrap()).unwrap();
    let account = check_provider_request(secrets.account_plan(USER), &google, &origins(&google));
    assert_eq!(account.unwrap_err(), ProviderRequestError::NoEndpoint);
    let revocation = check_provider_request(secrets.revocation_plan(REVOKE), &github, &origins(&github));
    assert_eq!(revocation.unwrap_err(), ProviderRequestError::NoEndpoint);
}

#[test]
fn an_access_token_that_would_split_the_header_is_refused() {
    let access = SecretString::from("ya29\r\nHost: evil.example");
    let plan = ProviderRequestPlan::Account {
        url: url(USER),
        access_token: &access,
    };
    assert_eq!(
        check(plan, ClientAuth::SecretPost).unwrap_err(),
        ProviderRequestError::HeaderValue(HeaderValueError::CarriageReturn)
    );
}

#[test]
fn debug_hides_every_secret() {
    let secret = SecretString::from(MARKER);
    let client = ClientCredentials {
        id: "app.id",
        secret: &secret,
    };
    let plan = || ProviderRequestPlan::AuthorizationCode {
        url: url(TOKEN),
        client,
        code: &secret,
        verifier: &secret,
    };
    let checked = check(plan(), ClientAuth::SecretBasic).unwrap();
    let account = check(
        ProviderRequestPlan::Account {
            url: url(USER),
            access_token: &secret,
        },
        ClientAuth::SecretPost,
    )
    .unwrap();
    [
        format!("{:?}", plan()),
        format!("{:#?}", plan()),
        format!("{checked:?}"),
        format!("{account:#?}"),
    ]
    .iter()
    .for_each(|debug| assert!(!debug.contains(MARKER), "{debug}"));
}
