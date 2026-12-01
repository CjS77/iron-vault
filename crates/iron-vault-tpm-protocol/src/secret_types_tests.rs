// SPDX-License-Identifier: MPL-2.0
//! Compile-time and `Debug` checks for this crate's secret-bearing types
//! ([spec §14](../../../design/iron-vault-specification.md#14-recipients-startup-and-memory),
//! [secret handling](../../../design/secret-handling.md)).
//!
//! A type that gains `Clone`, `Copy`, `Display` or a serde impl would start copying, printing or writing the secret it
//! holds; each assertion below turns that change into a build failure.

use std::fmt::{Debug, Display};

use serde::{Deserialize, Serialize};
use static_assertions::assert_not_impl_any;

use crate::wire::Reader;
use crate::{AUTH_VALUE_LEN, PUBLIC_KEY_LEN, Request, SignRequest, TpmApprovalPin, TpmAuthValue, TpmKeyParts};

assert_not_impl_any!(TpmApprovalPin: Clone, Copy, Display, Serialize, Deserialize<'static>);
// `PartialEq` would compare the value in variable time.
assert_not_impl_any!(TpmAuthValue: Clone, Copy, PartialEq, Display, Serialize, Deserialize<'static>);
// A derived `Clone` or `Copy` on a generic request applies only to the form that borrows the value, so both forms are
// checked.
assert_not_impl_any!(Request: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(Request<&'static TpmAuthValue>: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(SignRequest: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(SignRequest<&'static TpmAuthValue>: Clone, Copy, Display, Serialize, Deserialize<'static>);
assert_not_impl_any!(Reader<'static>: Clone, Copy, Debug, Display, Serialize, Deserialize<'static>);

/// A test secret distinctive enough that a match in `Debug` output can only be the secret leaking.
const MARKER: &str = "MARKER-secret-5d1c9e";

/// The authorization value the tests use: [`MARKER`]'s bytes, then zeros.
fn marker_bytes() -> [u8; AUTH_VALUE_LEN] {
    let mut bytes = [0; AUTH_VALUE_LEN];
    bytes[..MARKER.len()].copy_from_slice(MARKER.as_bytes());
    bytes
}

/// Asserts that neither `Debug` form of `value` shows [`MARKER`] as text, as hex or as a list of byte numbers, the
/// forms in which a `Debug` would show a string or an array. Whitespace is dropped first, so `{:#?}`'s one number per
/// line still matches.
fn assert_hides_marker(value: &impl Debug) {
    let hex: String = MARKER.bytes().map(|byte| format!("{byte:02x}")).collect();
    let numbers: String = MARKER.bytes().map(|byte| format!("{byte},")).collect();
    [format!("{value:?}"), format!("{value:#?}")].iter().for_each(|debug| {
        let shown: String = debug.split_whitespace().collect();
        assert!(!shown.contains(MARKER), "{debug}");
        assert!(!shown.to_ascii_lowercase().contains(&hex), "{debug}");
        assert!(!shown.contains(&numbers), "{debug}");
    });
}

fn sign_request<A>(auth: A) -> SignRequest<A> {
    SignRequest {
        auth,
        key: TpmKeyParts {
            primary_name: vec![1],
            public: vec![2],
            private: vec![3],
        },
        pinned_key: [4; PUBLIC_KEY_LEN],
        message: b"message".to_vec(),
    }
}

#[test]
fn pin_debug_hides_the_text() {
    assert_hides_marker(&TpmApprovalPin::new(MARKER.to_owned()));
}

#[test]
fn auth_value_debug_hides_the_bytes() {
    assert_hides_marker(&TpmAuthValue::from_bytes(marker_bytes()));
}

#[test]
fn request_debug_hides_an_owned_and_a_borrowed_auth_value() {
    let auth = TpmAuthValue::from_bytes(marker_bytes());
    assert_hides_marker(&Request::Create { auth: &auth });
    assert_hides_marker(&sign_request(&auth));
    assert_hides_marker(&Request::Sign(sign_request(&auth)));
    assert_hides_marker(&Request::Create {
        auth: TpmAuthValue::from_bytes(marker_bytes()),
    });
    assert_hides_marker(&Request::Sign(sign_request(auth)));
}
