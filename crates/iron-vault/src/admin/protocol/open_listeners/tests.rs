// SPDX-License-Identifier: MPL-2.0
use super::*;

fn entry(name: &str, endpoint: BoundEndpoint) -> OpenListenerEntry {
    OpenListenerEntry {
        name: name.parse().unwrap(),
        endpoint,
    }
}

fn tcp(address: &str, tls: bool) -> BoundEndpoint {
    BoundEndpoint::Tcp {
        address: Some(address.parse().unwrap()),
        tls,
    }
}

fn unix(path: &str) -> BoundEndpoint {
    BoundEndpoint::UnixSocket(Some(path.parse().unwrap()))
}

fn mixed() -> Vec<OpenListenerEntry> {
    vec![
        entry("a-plain", tcp("127.0.0.1:16878", false)),
        entry("b-tls", tcp("10.20.0.2:7878", true)),
        entry("c-ipv6", tcp("[::1]:7878", false)),
        entry("d-scoped", tcp("[fe80::1%2]:7878", true)),
        entry("e-unix", unix("/run/iron-vault/proxy.sock")),
        entry("f-unknown", BoundEndpoint::Tcp { address: None, tls: true }),
        entry("g-unknown", BoundEndpoint::UnixSocket(None)),
    ]
}

/// One encoded entry with these parts, valid or not.
fn raw(name: &str, kind: u8, text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_name(&mut out, name);
    out.push(kind);
    out.push(u8::try_from(text.len()).unwrap());
    out.extend_from_slice(text);
    out
}

#[track_caller]
fn assert_refused(value: &[u8]) {
    assert_eq!(decode(value), Err(FrameError::InvalidValue(TAG_OPEN_LISTENERS)));
}

#[test]
fn an_empty_list_and_a_mixed_list_round_trip() {
    assert!(encode(&[]).is_empty());
    assert_eq!(decode(&[]), Ok(Vec::new()));
    assert_eq!(decode(&encode(&mixed())), Ok(mixed()));
}

#[test]
fn each_kind_has_the_documented_encoding() {
    let http = encode(&[entry("a", tcp("127.0.0.1:80", false))]);
    assert_eq!(http, [&[1, b'a', 1, 12][..], b"127.0.0.1:80"].concat());
    let https = encode(&[entry("a", tcp("[::1]:443", true))]);
    assert_eq!(https, [&[1, b'a', 2, 9][..], b"[::1]:443"].concat());
    assert_eq!(encode(&[entry("a", unix("/s"))]), [1, b'a', 3, 2, b'/', b's']);
    assert_eq!(encode(&[entry("a", BoundEndpoint::UnixSocket(None))]), [1, b'a', 3, 0]);
}

#[test]
fn a_list_cut_inside_an_entry_is_refused() {
    mixed().into_iter().for_each(|listener| {
        let full = encode(&[listener]);
        (1..full.len()).for_each(|cut| assert_refused(&full[..cut]));
    });
}

#[test]
fn an_entry_that_does_not_match_the_table_is_refused() {
    let long_path = format!("/{}", "p".repeat(MAX_ENDPOINT_LEN));
    let cases: [(&str, u8, &[u8]); 14] = [
        ("", 1, b"127.0.0.1:80"),
        ("A!", 1, b"127.0.0.1:80"),
        ("a", 0, b"127.0.0.1:80"),
        ("a", 4, b"127.0.0.1:80"),
        ("a", 1, b"/run/proxy.sock"),
        ("a", 1, b"localhost:80"),
        ("a", 2, b"127.0.0.1"),
        ("a", 2, b"127.0.0.1:0"),
        ("a", 2, b"127.0.0.1:0080"),
        ("a", 1, b"[0::1]:80"),
        ("a", 3, b"run/proxy.sock"),
        ("a", 3, b"/run/../proxy.sock"),
        ("a", 3, b"/run/\xff"),
        ("a", 3, long_path.as_bytes()),
    ];
    cases
        .into_iter()
        .for_each(|(name, kind, text)| assert_refused(&raw(name, kind, text)));
    assert_refused(&raw(&"a".repeat(65), 3, b"/s"));
}

#[test]
fn a_path_as_long_as_sun_path_round_trips_and_a_longer_one_is_sent_as_unknown() {
    let fits = vec![entry("a", unix(&format!("/{}", "p".repeat(MAX_ENDPOINT_LEN - 1))))];
    assert_eq!(decode(&encode(&fits)), Ok(fits));
    let over = [entry("a", unix(&format!("/{}", "p".repeat(MAX_ENDPOINT_LEN))))];
    assert_eq!(decode(&encode(&over)), Ok(vec![entry("a", BoundEndpoint::UnixSocket(None))]));
}

#[test]
fn a_repeated_or_out_of_order_name_is_refused() {
    let named = |name| raw(name, 3, b"/s");
    assert!(decode(&[named("a"), named("b")].concat()).is_ok());
    assert_refused(&[named("a"), named("a")].concat());
    assert_refused(&[named("b"), named("a")].concat());
}

#[test]
fn more_than_the_most_entries_is_refused() {
    let list = |count: usize| (0..count).flat_map(|i| raw(&format!("l{i:04}"), 3, b"")).collect::<Vec<_>>();
    assert_eq!(
        decode(&list(MAX_OPEN_LISTENERS)).map(|listeners| listeners.len()),
        Ok(MAX_OPEN_LISTENERS)
    );
    assert_refused(&list(MAX_OPEN_LISTENERS + 1));
}
