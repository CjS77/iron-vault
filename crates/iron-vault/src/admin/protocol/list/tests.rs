// SPDX-License-Identifier: MPL-2.0
use proptest::prelude::*;

use super::super::{Decoded, Frame, FrameKind, HEADER_LEN, put_frame};
use super::*;
use iron_vault_store::RecordDamage;

use crate::standing::{AccountSummary, ClientSummary, NeedsLoginCause, OAuthSummary, Standing, UnusableCause};
use iron_vault_policy::Rotation;

/// Spellings `Host` accepts but changes, each with its canonical form: case, a trailing dot, IDNA and IPv6 forms.
const RESPELLED_HOSTS: [(&str, &str); 7] = [
    ("API.example.com", "api.example.com"),
    ("api.example.com.", "api.example.com"),
    ("192.0.2.1.", "192.0.2.1"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("[2001:DB8::1]", "[2001:db8::1]"),
    ("[2001:db8:0:0:0:0:0:1]", "[2001:db8::1]"),
    ("[::ffff:192.0.2.1]", "[::ffff:c000:201]"),
];

fn response_frame(entries: &[u8], open: u8) -> Vec<u8> {
    let mut body = Vec::new();
    fields::put(&mut body, TAG_COMMAND, &9u16.to_be_bytes());
    fields::put(&mut body, TAG_OPEN, &[open]);
    fields::put(&mut body, TAG_ENTRIES, entries);
    let mut out = Vec::new();
    put_frame(&mut out, FrameKind::Success, &body).unwrap();
    out
}

fn decoded(bytes: &[u8]) -> Result<AdminResponse, FrameError> {
    match super::super::decode(bytes)? {
        Decoded::Frame {
            frame: Frame::Response(response),
            ..
        } => Ok(response),
        other => panic!("expected a response, got {other:?}"),
    }
}

/// The list a decoded response carries. `AdminResponse` has no `PartialEq`, since it can hold a caller token.
fn listed(response: AdminResponse) -> Option<Vec<CredentialStanding>> {
    match response {
        AdminResponse::List { credentials } => credentials,
        other => panic!("expected a list, got {other:?}"),
    }
}

fn encoded(credentials: Option<Vec<CredentialStanding>>) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::new();
    super::super::encode(&Frame::Response(AdminResponse::List { credentials }), &mut out).map(|()| out)
}

fn entry(name: &str, standing: Standing, summary: Option<RecordSummary>) -> CredentialStanding {
    CredentialStanding {
        name: name.parse().unwrap(),
        standing,
        unavailable_routes: Vec::new(),
        summary,
    }
}

fn healthy_entry(name: &str, kind: CredentialKind, origins: &[(&str, u16)]) -> CredentialStanding {
    let origins = origins
        .iter()
        .map(|(host, port)| (host.parse().unwrap(), Port::try_from(*port).unwrap()))
        .collect();
    let oauth = match kind {
        CredentialKind::OAuthClient => Some(OAuthSummary::Client(ClientSummary {
            token_host: "oauth2.googleapis.com".parse().unwrap(),
            rotation: Rotation::Never,
        })),
        CredentialKind::OAuthRefresh => Some(OAuthSummary::Account(account_summary(Some("google"), &["email", "openid"]))),
        _ => None,
    };
    entry(name, Standing::Healthy, Some(RecordSummary { kind, origins, oauth }))
}

fn account_summary(client: Option<&str>, scopes: &[&str]) -> AccountSummary {
    AccountSummary {
        client: client.map(|name| name.parse().unwrap()),
        display_name: "alice@example.com".to_owned(),
        issuer: "https://accounts.google.com".to_owned(),
        scopes: scopes.iter().map(|scope| (*scope).to_owned().try_into().unwrap()).collect(),
    }
}

/// A static entry whose one origin has `host`.
fn entry_with_origin_host(host: &str) -> CredentialStanding {
    healthy_entry("a", CredentialKind::Static, &[(host, 443)])
}

/// An OAuth client entry whose token host is `host`, and whose one origin has another host.
fn entry_with_token_host(host: &str) -> CredentialStanding {
    let mut entry = healthy_entry("a", CredentialKind::OAuthClient, &[("h", 443)]);
    entry.summary.as_mut().unwrap().oauth = Some(OAuthSummary::Client(ClientSummary {
        token_host: host.parse().unwrap(),
        rotation: Rotation::Never,
    }));
    entry
}

/// `host` as an entry carries it: its length, then its bytes.
fn host_bytes(host: &str) -> Vec<u8> {
    [&[u8::try_from(host.len()).unwrap()], host.as_bytes()].concat()
}

/// The valid encoded `frame` with its one host `from` written as `to`. The host, field and body lengths are right for
/// `to`, so only its spelling can make a decoder refuse the result.
fn with_host_respelled(frame: &[u8], from: &str, to: &str) -> Vec<u8> {
    let fields = fields::parse(&frame[HEADER_LEN..]).unwrap();
    let [_, _, entries] = exact(&fields, [TAG_COMMAND, TAG_OPEN, TAG_ENTRIES]).unwrap();
    let from = host_bytes(from);
    let starts = (0..entries.len())
        .filter(|at| entries[*at..].starts_with(&from))
        .collect::<Vec<_>>();
    let [start] = starts[..] else {
        panic!("expected the host once, found it at {starts:?}")
    };
    response_frame(&[&entries[..start], &host_bytes(to), &entries[start + from.len()..]].concat(), 1)
}

/// Checks that each canonical host in the entry `entry_with` makes round-trips, and that its other spelling, which
/// `Host` accepts, is refused.
fn assert_only_canonical_hosts_decode(entry_with: fn(&str) -> CredentialStanding) {
    RESPELLED_HOSTS.into_iter().for_each(|(spelling, canonical)| {
        let entry = entry_with(canonical);
        let frame = encoded(Some(vec![entry.clone()])).unwrap();
        let unchanged = with_host_respelled(&frame, canonical, canonical);
        assert_eq!(unchanged, frame, "{canonical}");
        let credentials = listed(decoded(&unchanged).unwrap());
        assert_eq!(credentials, Some(vec![entry]), "{canonical}");
        assert_eq!(encoded(credentials).unwrap(), frame, "{canonical}");

        assert_eq!(spelling.parse::<Host>().unwrap().as_str(), canonical);
        let respelled = with_host_respelled(&frame, canonical, spelling);
        assert_eq!(decoded(&respelled).err(), Some(FrameError::InvalidValue(3)), "{spelling}");
    });
}

/// The bytes an account entry `a` with one origin `h:443` carries, `details` after its origins.
fn account_entry_bytes(standing: u8, details: &[u8]) -> Vec<u8> {
    let mut entries = vec![1, b'a', standing, 4, 1, 1, b'h', 0x01, 0xbb];
    entries.extend(details);
    entries
}

/// An account's details on the wire: client name, display name, issuer and scopes.
fn account_details(client: &str, display: &str, issuer: &str, scopes: &str) -> Vec<u8> {
    let mut out = vec![u8::try_from(client.len()).unwrap()];
    out.extend(client.as_bytes());
    [display, issuer, scopes].iter().for_each(|text| {
        out.extend(u16::try_from(text.len()).unwrap().to_be_bytes());
        out.extend(text.as_bytes());
    });
    out
}

fn arbitrary_entry() -> impl Strategy<Value = CredentialStanding> {
    let name = "[a-z][a-z0-9_-]{0,63}";
    let kind = prop_oneof![
        Just(CredentialKind::Static),
        Just(CredentialKind::Basic),
        Just(CredentialKind::OAuthClient),
        Just(CredentialKind::OAuthRefresh)
    ];
    let host = prop_oneof![
        "[a-z][a-z0-9]{0,20}\\.example",
        Just("[::1]".to_owned()),
        Just("203.0.113.7".to_owned())
    ];
    let origins = prop::collection::vec((host, 1u16..), 1..4);
    let damage = prop_oneof![
        Just(RecordDamage::Missing),
        Just(RecordDamage::Substituted),
        Just(RecordDamage::Unreadable)
    ];
    prop_oneof![
        (name, kind, origins).prop_map(|(name, kind, origins)| {
            let origins = origins.iter().map(|(host, port)| (host.as_str(), *port)).collect::<Vec<_>>();
            healthy_entry(&name, kind, &origins)
        }),
        (name, damage).prop_map(|(name, damage)| entry(&name, Standing::Damaged(damage), None)),
        (name, arbitrary_account(), arbitrary_loaded_standing()).prop_map(|(name, account, standing)| {
            let mut entry = healthy_entry(&name, CredentialKind::OAuthRefresh, &[("h.example", 443)]);
            entry.summary.as_mut().unwrap().oauth = Some(OAuthSummary::Account(account));
            entry.standing = standing;
            entry
        }),
        (name, arbitrary_loaded_standing()).prop_map(|(name, standing)| {
            let mut entry = healthy_entry(&name, CredentialKind::OAuthClient, &[("h.example", 443)]);
            entry.standing = standing;
            entry
        }),
    ]
}

/// A standing of a record that loaded but does not serve: needing login or unusable, with each cause.
fn arbitrary_loaded_standing() -> impl Strategy<Value = Standing> {
    prop_oneof![
        Just(Standing::NeedsLogin(NeedsLoginCause::Refused)),
        Just(Standing::NeedsLogin(NeedsLoginCause::Uncertain)),
        Just(Standing::Unusable(UnusableCause::ClientMissing)),
        Just(Standing::Unusable(UnusableCause::ClientDamaged)),
        Just(Standing::Unusable(UnusableCause::NotAClient)),
        Just(Standing::Unusable(UnusableCause::OriginOutsideResourceHosts)),
    ]
}

fn arbitrary_account() -> impl Strategy<Value = AccountSummary> {
    let client = prop::option::of("[a-z][a-z0-9_-]{0,63}");
    let text = "[ -~\u{a0}-\u{ff}]{1,40}";
    let scopes = prop::collection::btree_set("[!#-\\[\\]-~]{1,20}", 0..4);
    (client, text, text, scopes).prop_map(|(client, display_name, issuer, scopes)| AccountSummary {
        client: client.map(|name| name.parse().unwrap()),
        display_name,
        issuer,
        scopes: scopes.into_iter().map(|scope| scope.try_into().unwrap()).collect(),
    })
}

proptest! {
    #[test]
    fn a_list_round_trips(credentials in prop::option::of(prop::collection::vec(arbitrary_entry(), 0..5))) {
        let bytes = encoded(credentials.clone()).unwrap();
        prop_assert_eq!(listed(decoded(&bytes).unwrap()), credentials);
    }
}

#[test]
fn a_name_of_length_zero_or_sixty_five_is_refused() {
    for len in [0usize, 65] {
        let mut entries = vec![u8::try_from(len).unwrap()];
        entries.extend(std::iter::repeat_n(b'a', len));
        entries.extend([1, 1, 1, 1, b'h', 0x01, 0xbb]);
        assert_eq!(decoded(&response_frame(&entries, 1)).err(), Some(INVALID_ENTRIES), "length {len}");
    }
}

#[test]
fn an_origin_host_decodes_only_in_its_canonical_form() {
    assert_only_canonical_hosts_decode(entry_with_origin_host);
}

#[test]
fn a_token_host_decodes_only_in_its_canonical_form() {
    assert_only_canonical_hosts_decode(entry_with_token_host);
}

#[test]
fn origins_with_an_unknown_kind_are_refused() {
    let entries = [1, b'a', 1, 0, 1, 1, b'h', 0x01, 0xbb];
    assert_eq!(decoded(&response_frame(&entries, 1)).err(), Some(INVALID_ENTRIES));
}

#[test]
fn a_healthy_entry_without_kind_or_origins_and_a_damaged_one_with_them_are_refused() {
    let healthy_unknown = [1, b'a', 0, 0, 0];
    let damaged_known = [1, b'a', 1, 1, 1, 1, b'h', 0x01, 0xbb];
    for entries in [&healthy_unknown[..], &damaged_known[..]] {
        assert_eq!(decoded(&response_frame(entries, 1)).err(), Some(INVALID_ENTRIES));
    }
}

#[test]
fn entries_without_an_open_vault_and_a_truncated_entry_are_refused() {
    let one = [1, b'a', 1, 1, 1, 1, b'h', 0x01, 0xbb];
    assert_eq!(decoded(&response_frame(&one, 0)).err(), Some(INVALID_ENTRIES));
    assert_eq!(decoded(&response_frame(&one[..8], 1)).err(), Some(INVALID_ENTRIES));
}

#[test]
fn a_closed_vault_has_the_flag_clear_and_no_entries() {
    assert_eq!(listed(decoded(&response_frame(&[], 0)).unwrap()), None);
    assert_eq!(listed(decoded(&response_frame(&[], 1)).unwrap()), Some(Vec::new()));
}

#[test]
fn a_list_too_long_for_one_frame_is_refused_never_truncated() {
    let one = healthy_entry("a", CredentialKind::Static, &[("h.example", 443)]);
    let credentials = vec![one; 10_000];
    assert_eq!(encoded(Some(credentials)), Err(FrameError::BodyTooLong));
}

#[test]
fn a_loaded_entry_without_its_summary_is_not_encoded() {
    [
        Standing::Healthy,
        Standing::NeedsLogin(NeedsLoginCause::Uncertain),
        Standing::Unusable(UnusableCause::ClientMissing),
    ]
    .into_iter()
    .for_each(|standing| assert_eq!(encoded(Some(vec![entry("a", standing, None)])), Err(INVALID_ENTRIES)));
}

#[test]
fn an_oauth_client_entry_carries_its_token_host_after_its_origins() {
    let entry = healthy_entry("google", CredentialKind::OAuthClient, &[("h", 443)]);
    let bytes = encoded(Some(vec![entry.clone()])).unwrap();
    let mut entries = vec![6];
    entries.extend(b"google");
    entries.extend([0, 3, 1, 1, b'h', 0x01, 0xbb, 21]);
    entries.extend(b"oauth2.googleapis.com");
    entries.push(1);
    assert_eq!(bytes, response_frame(&entries, 1));
    assert_eq!(listed(decoded(&bytes).unwrap()), Some(vec![entry]));
    [1, 23].into_iter().for_each(|cut| {
        let truncated = response_frame(&entries[..entries.len() - cut], 1);
        assert_eq!(decoded(&truncated).err(), Some(INVALID_ENTRIES), "cut {cut}");
    });
    *entries.last_mut().unwrap() = 3;
    assert_eq!(decoded(&response_frame(&entries, 1)).err(), Some(INVALID_ENTRIES));
}

#[test]
fn oauth_details_that_do_not_match_the_kind_are_not_encoded() {
    let client_details = healthy_entry("a", CredentialKind::OAuthClient, &[("h", 443)])
        .summary
        .unwrap()
        .oauth;
    let account_details = healthy_entry("a", CredentialKind::OAuthRefresh, &[("h", 443)])
        .summary
        .unwrap()
        .oauth;
    let mismatches = [
        (CredentialKind::OAuthClient, None),
        (CredentialKind::OAuthClient, account_details.clone()),
        (CredentialKind::OAuthRefresh, None),
        (CredentialKind::OAuthRefresh, client_details.clone()),
        (CredentialKind::Static, client_details),
        (CredentialKind::Basic, account_details),
    ];
    mismatches.into_iter().for_each(|(kind, oauth)| {
        let mut entry = healthy_entry("a", kind, &[("h", 443)]);
        entry.summary.as_mut().unwrap().oauth = oauth;
        assert_eq!(encoded(Some(vec![entry])), Err(INVALID_ENTRIES), "{kind:?}");
    });
}

#[test]
fn an_oauth_account_entry_carries_its_client_verified_account_and_scopes_after_its_origins() {
    let mut entry = healthy_entry("a", CredentialKind::OAuthRefresh, &[("h", 443)]);
    entry.standing = Standing::NeedsLogin(NeedsLoginCause::Refused);
    let details = account_details("google", "alice@example.com", "https://accounts.google.com", "email openid");
    let bytes = encoded(Some(vec![entry.clone()])).unwrap();
    assert_eq!(bytes, response_frame(&account_entry_bytes(4, &details), 1));
    assert_eq!(listed(decoded(&bytes).unwrap()), Some(vec![entry]));
}

#[test]
fn an_unusable_oauth_account_entry_carries_its_cause_then_its_account_details() {
    let causes = [
        (UnusableCause::ClientMissing, 6),
        (UnusableCause::ClientDamaged, 7),
        (UnusableCause::NotAClient, 8),
        (UnusableCause::OriginOutsideResourceHosts, 9),
    ];
    let details = account_details("google", "alice@example.com", "https://accounts.google.com", "email openid");
    causes.into_iter().for_each(|(cause, code)| {
        let mut entry = healthy_entry("a", CredentialKind::OAuthRefresh, &[("h", 443)]);
        entry.standing = Standing::Unusable(cause);
        let bytes = encoded(Some(vec![entry.clone()])).unwrap();
        assert_eq!(bytes, response_frame(&account_entry_bytes(code, &details), 1), "{cause:?}");
        assert_eq!(listed(decoded(&bytes).unwrap()), Some(vec![entry]));
    });
}

#[test]
fn an_account_without_a_client_in_the_manifest_or_scopes_round_trips() {
    let mut entry = healthy_entry("a", CredentialKind::OAuthRefresh, &[("h", 443)]);
    entry.summary.as_mut().unwrap().oauth = Some(OAuthSummary::Account(account_summary(None, &[])));
    let bytes = encoded(Some(vec![entry.clone()])).unwrap();
    let details = account_details("", "alice@example.com", "https://accounts.google.com", "");
    assert_eq!(bytes, response_frame(&account_entry_bytes(0, &details), 1));
    assert_eq!(listed(decoded(&bytes).unwrap()), Some(vec![entry]));
}

#[test]
fn malformed_account_details_are_refused() {
    let issuer = "https://accounts.google.com";
    let malformed = [
        account_details("google", "", issuer, "openid"),
        account_details("google", "a\nb", issuer, "openid"),
        account_details("google", &"x".repeat(513), issuer, "openid"),
        account_details("google", "alice", issuer, "openid email"),
        account_details("google", "alice", issuer, "email email"),
        account_details("google", "alice", issuer, "email  openid"),
        account_details("google", "alice", issuer, " email"),
        account_details("Google", "alice", issuer, "email"),
    ];
    malformed.iter().for_each(|details| {
        let frame = response_frame(&account_entry_bytes(0, details), 1);
        assert_eq!(decoded(&frame).err(), Some(INVALID_ENTRIES), "{details:?}");
    });
    let valid = account_details("google", "alice", issuer, "email");
    let truncated = account_entry_bytes(0, &valid[..valid.len() - 1]);
    assert_eq!(decoded(&response_frame(&truncated, 1)).err(), Some(INVALID_ENTRIES));
}
