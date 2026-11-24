// SPDX-License-Identifier: MPL-2.0
//! The provider client against a recording TLS test provider ([oauth.md § Provider requests][pr], [§ Failures][f]).
//!
//! A provider request trusts the built-in roots only, which no test CA chains to, so the tests that need an answer use
//! `UpstreamClient::for_provider_tests`, a `test-support` constructor that trusts the test CA and takes a short timeout.
//! The tests of trust itself use the clients the service builds, through `UpstreamClient::new`.
//!
//! Linux only: the test upstream terminates TLS with `tokio-rustls`, which this crate depends on only on Linux.
//!
//! [pr]: ../../../../design/oauth.md#provider-requests
//! [f]: ../../../../design/oauth.md#failures

#![cfg(target_os = "linux")]

use crate::common;

use std::time::Duration;

use common::mock_upstream::{MockUpstream, Reply, Script, Step, TestCa};
use iron_vault::upstream::client::{TransportLimits, UpstreamClient};
use iron_vault::upstream::provider::{MAX_BODY, ProviderError, ProviderFailure, ProviderResponse};
use iron_vault::upstream::trust::UpstreamTrust;
use iron_vault_policy::{CheckedProviderRequest, ClientCredentials, ProviderDefinition, ProviderRequestPlan, check_provider_request};
use reqwest::StatusCode;
use secrecy::SecretString;
use url::Url;

/// The refresh token every request spends; it must reach the provider in the form body and nowhere else.
const REFRESH_TOKEN: &str = "1//IVrefresh5ecret";

/// Long enough for a loopback exchange, short enough that a stalled provider fails the test quickly.
const TIMEOUT: Duration = Duration::from_millis(500);

/// A definition whose every endpoint is on `origin`, posting the client secret in the form.
fn definition(origin: &str) -> ProviderDefinition {
    ProviderDefinition::from_toml(&format!(
        r#"
authorize = "{origin}/authorize"
token = "{origin}/token"
scopes = "optional"
account = {{ style = "userinfo", url = "{origin}/user", subject = "id", display = "login" }}
rotation = "always"
client_auth = "client_secret_post"
revoke = {{ style = "rfc7009", url = "{origin}/revoke" }}
resource_hosts = ["api.example"]
"#
    ))
    .unwrap()
}

/// A checked refresh request to `origin`'s token endpoint.
fn refresh(origin: &str) -> CheckedProviderRequest {
    let definition = definition(origin);
    let secret = SecretString::from("client-s3cret");
    let refresh_token = SecretString::from(REFRESH_TOKEN);
    let plan = ProviderRequestPlan::Refresh {
        url: Url::parse(&format!("{origin}/token")).unwrap(),
        client: ClientCredentials {
            id: "app.id",
            secret: &secret,
        },
        refresh_token: &refresh_token,
    };
    check_provider_request(plan, &definition, &definition.endpoint_origins()).unwrap()
}

/// A client that trusts `ca` for provider requests.
fn test_client(ca: &TestCa) -> UpstreamClient {
    UpstreamClient::for_provider_tests(&ca.trust(), TIMEOUT).unwrap()
}

/// Sends a refresh to `upstream` through a client that trusts its CA.
async fn send(ca: &TestCa, upstream: &MockUpstream) -> Result<ProviderResponse, ProviderError> {
    test_client(ca).send_provider(refresh(&upstream.origin())).await
}

/// Asserts that `result` failed with `error`, in `failure`'s category, and that neither form of the error names the
/// refresh token.
fn assert_failed(result: Result<ProviderResponse, ProviderError>, error: ProviderError, failure: ProviderFailure) {
    let actual = result.unwrap_err();
    assert_eq!(actual, error);
    assert_eq!(actual.failure(), failure);
    assert!(!format!("{actual} {actual:?}").contains(REFRESH_TOKEN));
}

fn respond(status: u16, body: Vec<u8>) -> Reply {
    Reply::Respond {
        status,
        headers: Vec::new(),
        body,
    }
}

#[tokio::test]
async fn the_provider_receives_the_checked_request_and_its_answer_comes_back_whole() {
    let ca = TestCa::new("Test CA");
    let upstream = MockUpstream::start(&ca, Reply::ok(r#"{"access_token":"ya29.new"}"#)).await;

    let response = send(&ca, &upstream).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.body(), br#"{"access_token":"ya29.new"}"#);
    let requests = upstream.requests();
    assert_eq!(requests.len(), 1);
    let received = &requests[0];
    assert_eq!(received.request_line(), "POST /token HTTP/1.1");
    let mut names: Vec<String> = received.headers().into_iter().map(|(name, _)| name).collect();
    names.sort();
    assert_eq!(names, ["accept", "content-length", "content-type", "host", "user-agent"]);
    let form = format!(
        "grant_type=refresh_token&refresh_token={}&client_id=app.id&client_secret=client-s3cret",
        "1%2F%2FIVrefresh5ecret"
    );
    assert_eq!(received.body, form.as_bytes());
    assert!(!format!("{response:?}").contains("ya29.new"), "Debug shows the body's length only");
}

#[tokio::test]
async fn a_body_of_exactly_the_limit_is_read() {
    let ca = TestCa::new("Test CA");
    let upstream = MockUpstream::start(&ca, respond(400, vec![b'a'; MAX_BODY])).await;

    let response = send(&ca, &upstream).await.unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response.body().len(), MAX_BODY);
}

#[tokio::test]
async fn a_declared_body_over_the_limit_is_unparseable() {
    let ca = TestCa::new("Test CA");
    let upstream = MockUpstream::start(&ca, respond(200, vec![b'a'; MAX_BODY + 1])).await;

    assert_failed(send(&ca, &upstream).await, ProviderError::TooLarge, ProviderFailure::Unparseable);
}

#[tokio::test]
async fn a_chunked_body_over_the_limit_is_unparseable() {
    let ca = TestCa::new("Test CA");
    let chunks = vec![Step::Chunk(vec![b'a'; MAX_BODY / 2]), Step::Chunk(vec![b'a'; MAX_BODY / 2 + 1])];
    let upstream = MockUpstream::start(&ca, Reply::Script(Script::fixed("application/json", chunks))).await;

    assert_failed(send(&ca, &upstream).await, ProviderError::TooLarge, ProviderFailure::Unparseable);
}

#[tokio::test]
async fn a_body_cut_short_is_unparseable() {
    let ca = TestCa::new("Test CA");
    let upstream = MockUpstream::start(
        &ca,
        Reply::Truncated {
            sent: "{\"access".to_owned(),
        },
    )
    .await;

    assert_failed(send(&ca, &upstream).await, ProviderError::Body, ProviderFailure::Unparseable);
}

#[tokio::test]
async fn a_5xx_is_a_server_error() {
    let ca = TestCa::new("Test CA");
    let upstream = MockUpstream::start(&ca, respond(503, b"busy".to_vec())).await;

    assert_failed(
        send(&ca, &upstream).await,
        ProviderError::ServerError(StatusCode::SERVICE_UNAVAILABLE),
        ProviderFailure::ServerError,
    );
}

#[tokio::test]
async fn a_redirect_comes_back_as_the_response_and_is_not_followed() {
    let ca = TestCa::new("Test CA");
    let elsewhere = MockUpstream::start(&ca, Reply::ok("")).await;
    let upstream = MockUpstream::start(&ca, Reply::redirect(&format!("{}/token", elsewhere.origin()))).await;

    let response = send(&ca, &upstream).await.unwrap();

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(upstream.requests().len(), 1);
    assert_eq!(elsewhere.connections(), 0, "the redirect target was never contacted");
}

#[tokio::test]
async fn a_provider_that_never_answers_times_out_after_the_request_was_delivered() {
    let ca = TestCa::new("Test CA");
    let upstream = MockUpstream::start(&ca, Reply::Stall).await;

    assert_failed(send(&ca, &upstream).await, ProviderError::Timeout, ProviderFailure::MaybeDelivered);
    assert_eq!(upstream.requests().len(), 1, "the provider received the request before the timeout");
}

#[tokio::test]
async fn a_connection_closed_after_the_request_may_have_been_delivered() {
    let ca = TestCa::new("Test CA");
    let upstream = MockUpstream::start(&ca, Reply::Hangup).await;

    assert_failed(
        send(&ca, &upstream).await,
        ProviderError::Interrupted,
        ProviderFailure::MaybeDelivered,
    );
    assert_eq!(upstream.requests().len(), 1);
}

#[tokio::test]
async fn a_refused_connection_is_certainly_not_delivered() {
    let ca = TestCa::new("Test CA");
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();

    let result = test_client(&ca).send_provider(refresh(&format!("https://localhost:{port}"))).await;

    assert_failed(result, ProviderError::Connect, ProviderFailure::NotDelivered);
}

#[tokio::test]
async fn a_certificate_outside_the_built_in_roots_fails_tls_and_is_certainly_not_delivered() {
    let ca = TestCa::new("Test CA");
    let upstream = MockUpstream::start(&ca, Reply::ok("")).await;
    let built_in = UpstreamClient::new(&UpstreamTrust::BuiltIn, TransportLimits::default()).unwrap();

    let result = built_in.send_provider(refresh(&upstream.origin())).await;

    assert_failed(result, ProviderError::Tls, ProviderFailure::NotDelivered);
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn a_client_over_a_routes_pinned_ca_sends_no_provider_request() {
    let ca = TestCa::new("Test CA");
    let upstream = MockUpstream::start(&ca, Reply::ok("")).await;
    let pinned = UpstreamClient::new(&ca.trust(), TransportLimits::default()).unwrap();

    let result = pinned.send_provider(refresh(&upstream.origin())).await;

    assert_failed(result, ProviderError::PinnedTrust, ProviderFailure::NotDelivered);
    assert_eq!(upstream.connections(), 0, "the pinned CA was never used to reach the provider");
}
