// SPDX-License-Identifier: MPL-2.0
//! Which bodies certainly carry a top-level `error`.

use super::has_error_field;
use crate::MAX_RESPONSE_LEN;

/// Nesting deep enough to overflow a recursive parser's limit, and close to the size limit.
const DEPTH: usize = 8000;

fn assert_each(bodies: &[&str], expected: bool) {
    bodies
        .iter()
        .for_each(|body| assert_eq!(has_error_field(body.as_bytes()), expected, "{body}"));
}

#[test]
fn an_error_of_any_type_but_null_is_found() {
    assert_each(
        &[
            r#"{"error":5}"#,
            r#"{"error":false}"#,
            r#"{"error":[]}"#,
            r#"{"error":{"code":400}}"#,
            r#"{"error":""}"#,
            r#"{"error":"unsupported_token_type"}"#,
            r#" {"access_token":5,"error":5} "#,
        ],
        true,
    );
}

#[test]
fn an_escaped_or_repeated_error_or_one_beside_a_lone_surrogate_is_found() {
    let escaped = [
        r#"{"\u0065rr\u006Fr":5}"#,
        r#"{"error":"\ud800"}"#,
        r#"{"\ud800":1,"error":"x"}"#,
        r#"{"error":5,"\ud800":1}"#,
    ];
    escaped.iter().for_each(|body| assert!(body.contains('\\'), "{body}"));
    assert_each(&escaped, true);
    assert_each(
        &[
            r#"{"error":"a","error":"b"}"#,
            r#"{"error":null,"error":5}"#,
            r#"{"error":5,"error":null}"#,
        ],
        true,
    );
}

#[test]
fn only_a_top_level_field_with_exactly_that_name_counts() {
    assert_each(
        &[
            "{}",
            r#"{"access_token":5,"scope":"a","scope":"b"}"#,
            r#"{"\ud800":1}"#,
            r#"{"x":{"error":5},"y":[{"error":5}]}"#,
            r#"{"x":"\"error\":5"}"#,
            r#"{"Error":5,"ERROR":5,"error ":5,"error_description":"error"}"#,
            "[]",
            r#"["error"]"#,
            r#"[{"error":5}]"#,
            r#""error""#,
            "null",
            "5",
        ],
        false,
    );
}

#[test]
fn a_body_that_is_not_one_json_object_in_utf_8_within_the_limit_is_not_searched() {
    let bodies: [&[u8]; 9] = [
        b"",
        b" \r\n\t",
        b"error=5",
        b"\xef\xbb\xbf{\"error\":5}",
        b"{\"error\":5",
        b"{\"error\":5,}",
        b"{\"error\":5} x",
        b"{\"error\":5,\"x\":\"\xff\"}",
        b"{\"a\nb\":1,\"error\":5}",
    ];
    bodies
        .into_iter()
        .for_each(|body| assert!(!has_error_field(body), "{}", body.escape_ascii()));

    let at_limit = format!("{:MAX_RESPONSE_LEN$}", r#"{"error":5}"#);
    assert!(has_error_field(at_limit.as_bytes()));
    assert!(!has_error_field(format!("{at_limit} ").as_bytes()));
}

#[test]
fn deep_nesting_is_skipped() {
    let nested = format!("{}{}", "[".repeat(DEPTH), "]".repeat(DEPTH));
    assert!(has_error_field(format!(r#"{{"a":{nested},"error":5}}"#).as_bytes()));
    assert!(has_error_field(format!(r#"{{"error":{nested}}}"#).as_bytes()));
    assert!(!has_error_field(format!(r#"{{"a":{nested}}}"#).as_bytes()));
    let objects = format!("{}0{}", r#"{"a":"#.repeat(DEPTH / 4), "}".repeat(DEPTH / 4));
    assert!(has_error_field(format!(r#"{{"a":{objects},"error":5}}"#).as_bytes()));
    assert!(!has_error_field(r#"{"a":"#.repeat(MAX_RESPONSE_LEN / 5).as_bytes()));
}
