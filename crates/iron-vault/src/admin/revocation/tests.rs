// SPDX-License-Identifier: MPL-2.0
//! Which answers to a revocation request count as success.

use reqwest::StatusCode;

use super::{RevocationFailure, answered};
use crate::upstream::provider::ProviderResponse;

fn answer(status: u16, body: &[u8]) -> Result<(), RevocationFailure> {
    answered(&ProviderResponse::of(StatusCode::from_u16(status).unwrap(), body))
}

fn assert_each_under_200(bodies: &[&str], expected: Result<(), RevocationFailure>) {
    bodies
        .iter()
        .for_each(|body| assert_eq!(answer(200, body.as_bytes()), expected, "{body}"));
}

#[test]
fn an_empty_answer_is_a_success_under_any_2xx_status() {
    (200..=208)
        .chain([226, 299])
        .for_each(|status| assert_eq!(answer(status, b""), Ok(()), "{status}"));
}

#[test]
fn a_2xx_answer_whose_json_has_no_top_level_error_is_a_success() {
    let bodies = [
        "{}",
        r#"{"status":"ok"}"#,
        r#"{"access_token":5}"#,
        r#"{"scope":"a","scope":"b"}"#,
        r#"{"access_token":"a\/b"}"#,
        r#"{"\ud800":1}"#,
        r#"{"x":{"error":5}}"#,
        r#"{"access_token":5,"x":[{"error":"invalid_request"}]}"#,
        r#"{"Error":5,"error_description":"error"}"#,
        "null",
        "5",
        r#""error""#,
        r#"[{"error":"invalid_request"}]"#,
    ];
    assert_each_under_200(&bodies, Ok(()));
}

#[test]
fn a_2xx_answer_with_an_error_that_is_not_a_string_is_refused() {
    let bodies = [
        r#"{"error":5}"#,
        r#"{"error":false}"#,
        r#"{"error":[]}"#,
        r#"{"error":{"code":400}}"#,
        r#"{"access_token":5,"error":5}"#,
        r#"{"\u0065rror":5}"#,
    ];
    assert_each_under_200(&bodies, Err(RevocationFailure::Refused(200)));
    assert_eq!(answer(204, br#"{"error":5}"#), Err(RevocationFailure::Refused(204)));
}

#[test]
fn a_2xx_answer_with_a_repeated_error_or_a_lone_surrogate_beside_it_is_refused() {
    let bodies = [
        r#"{"error":"a","error":"b"}"#,
        r#"{"error":null,"error":"a"}"#,
        r#"{"error":"\ud800"}"#,
        r#"{"\ud800":1,"error":"invalid_request"}"#,
    ];
    assert_each_under_200(&bodies, Err(RevocationFailure::Refused(200)));
}

#[test]
fn a_2xx_answer_that_is_a_token_response_refusal_is_refused() {
    let bodies = [
        r#"{"error":"unsupported_token_type"}"#,
        r#"{"error":""}"#,
        r#"{"error":"invalid_request","access_token":5}"#,
        r#"{"error":"invalid_request","access_token":"a\/b"}"#,
    ];
    assert_each_under_200(&bodies, Err(RevocationFailure::Refused(200)));
    // Only `TokenResponse::parse` reads this one: it doesn't check the UTF-8 of a field it skips.
    assert_eq!(
        answer(200, b"{\"error\":\"a\",\"x\":\"\xff\"}"),
        Err(RevocationFailure::Refused(200))
    );
}

#[test]
fn any_other_status_is_refused_with_or_without_an_error() {
    let bodies: [&[u8]; 4] = [b"", b"{}", br#"{"error":5}"#, br#"{"error":"invalid_request"}"#];
    [302, 400, 401, 404, 429].into_iter().for_each(|status| {
        bodies
            .into_iter()
            .for_each(|body| assert_eq!(answer(status, body), Err(RevocationFailure::Refused(status))));
    });
}
