// SPDX-License-Identifier: MPL-2.0
//! What a body says about a top-level `error`.

use super::{ErrorField, error_field};
use crate::MAX_RESPONSE_LEN;

/// Nesting deep enough to overflow a recursive parser's limit, and close to the size limit.
const DEPTH: usize = 8000;

fn assert_each(bodies: &[&str], expected: ErrorField) {
    bodies
        .iter()
        .for_each(|body| assert_eq!(error_field(body.as_bytes()), expected, "{body}"));
}

fn assert_each_bytes(bodies: &[&[u8]], expected: ErrorField) {
    bodies
        .iter()
        .for_each(|body| assert_eq!(error_field(body), expected, "{}", body.escape_ascii()));
}

#[test]
fn an_error_of_any_type_but_null_is_present() {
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
        ErrorField::Present,
    );
}

#[test]
fn an_escaped_or_repeated_error_or_one_beside_a_lone_surrogate_is_present() {
    let escaped = [
        r#"{"\u0065rr\u006Fr":5}"#,
        r#"{"error":"\ud800"}"#,
        r#"{"\ud800":1,"error":"x"}"#,
        r#"{"error":5,"\ud800":1}"#,
    ];
    escaped.iter().for_each(|body| assert!(body.contains('\\'), "{body}"));
    assert_each(&escaped, ErrorField::Present);
    assert_each(
        &[
            r#"{"error":"a","error":"b"}"#,
            r#"{"error":null,"error":5}"#,
            r#"{"error":5,"error":null}"#,
        ],
        ErrorField::Present,
    );
}

#[test]
fn a_null_error_is_absent() {
    assert_each(
        &[
            r#"{"error":null}"#,
            r#"{"error":null,"access_token":5}"#,
            r#"{"error":null,"error":null}"#,
        ],
        ErrorField::Absent,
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
        ],
        ErrorField::Absent,
    );
}

/// A refusal sent in any of these forms is missed: only a body that starts as a JSON object is searched.
#[test]
fn a_body_that_does_not_start_as_a_json_object_has_no_error() {
    let bodies: [&[u8]; 14] = [
        b"",
        b" \r\n\t",
        b"\xef\xbb\xbf",
        b"OK",
        b"<html>error</html>",
        b"error=invalid_request",
        b"[]",
        b"[{\"error\":5}]",
        b"\"error\"",
        b"null",
        b"5",
        b"\xff{\"error\":5}",
        b"\x1f\x8b\x08\x00",
        b"[{\"error\":5}",
    ];
    assert_each_bytes(&bodies, ErrorField::Absent);
}

#[test]
fn a_byte_order_mark_is_read_past() {
    assert_each_bytes(
        &[b"\xef\xbb\xbf{\"error\":5}", b"\xef\xbb\xbf {\"error\":\"a\"}"],
        ErrorField::Present,
    );
    assert_each_bytes(&[b"\xef\xbb\xbf{}", b"\xef\xbb\xbf{\"error\":null}"], ErrorField::Absent);
    // Only one mark is read past, so a second one means the body doesn't start as an object.
    assert_each_bytes(&[b"\xef\xbb\xbf\xef\xbb\xbf{\"error\":5}"], ErrorField::Absent);
    assert_each_bytes(&[b"\xef\xbb\xbf{", b"\xef\xbb\xbf{\"error\":5"], ErrorField::Unreadable);
}

#[test]
fn a_body_that_starts_as_an_object_but_is_not_one_in_utf_8_is_unreadable() {
    let bodies: [&[u8]; 14] = [
        b"{",
        b"{\"status\":\"ok\",",
        b"{\"error\":\"inval",
        b"{\"error\":5",
        b"{\"error\":\"invalid_request\"",
        b"{} ok",
        b"{}{\"error\":\"a\"}",
        b"{\"error\":5} x",
        b"{\"error\":5,}",
        b"{\"a\nb\":1,\"error\":5}",
        b"{\"x\":\"\xff\"}",
        b"{\"\xff\":1}",
        b"{\"error\":5,\"x\":\"\xff\"}",
        b"{\"error\":\"\xff\"}",
    ];
    assert_each_bytes(&bodies, ErrorField::Unreadable);
    // A form feed is ASCII whitespace but not JSON whitespace, so the object after it doesn't parse.
    assert_each_bytes(&[b"\x0c{}", b"\x0c{\"error\":5}"], ErrorField::Unreadable);
}

#[test]
fn a_body_over_the_limit_is_unreadable() {
    let at_limit = format!("{:MAX_RESPONSE_LEN$}", r#"{"error":5}"#);
    assert_eq!(error_field(at_limit.as_bytes()), ErrorField::Present);
    assert_eq!(error_field(format!("{at_limit} ").as_bytes()), ErrorField::Unreadable);
    assert_eq!(
        error_field(format!("{:1$}", "{}", MAX_RESPONSE_LEN + 1).as_bytes()),
        ErrorField::Unreadable
    );
}

#[test]
fn deep_nesting_is_skipped() {
    let nested = format!("{}{}", "[".repeat(DEPTH), "]".repeat(DEPTH));
    assert_eq!(
        error_field(format!(r#"{{"a":{nested},"error":5}}"#).as_bytes()),
        ErrorField::Present
    );
    assert_eq!(error_field(format!(r#"{{"error":{nested}}}"#).as_bytes()), ErrorField::Present);
    assert_eq!(error_field(format!(r#"{{"a":{nested}}}"#).as_bytes()), ErrorField::Absent);
    let objects = format!("{}0{}", r#"{"a":"#.repeat(DEPTH / 4), "}".repeat(DEPTH / 4));
    assert_eq!(
        error_field(format!(r#"{{"a":{objects},"error":5}}"#).as_bytes()),
        ErrorField::Present
    );
    assert_eq!(
        error_field(r#"{"a":"#.repeat(MAX_RESPONSE_LEN / 5).as_bytes()),
        ErrorField::Unreadable
    );
}
