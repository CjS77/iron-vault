// SPDX-License-Identifier: MPL-2.0
//! Tests for the record payload encoding of the `oauth_client` and `oauth_refresh` kinds.

use iron_vault_kinds::{MAX_SECRET_LEN, MAX_TEXT_LEN, OAuthField};
use proptest::prelude::*;

use super::tests::{ID, Payload};
use super::*;
use crate::{MAX_RECORD_FILE_LEN, VaultIdentity, seal};

const CLIENT: &str = "16fd2706-8baf-433b-82eb-8c7fada847da";
const ISSUER: &str = "https://accounts.google.com";
const GMAIL: &str = "https://www.googleapis.com/auth/gmail.send";

fn google() -> ProviderDefinition {
    ProviderDefinition::from_toml(ProviderDefinition::shipped("google").unwrap()).unwrap()
}

fn canonical_google() -> String {
    google().to_canonical().unwrap()
}

fn origins<'a>(pairs: impl IntoIterator<Item = (&'a str, u16)>) -> PermittedOrigins {
    let set = pairs
        .into_iter()
        .map(|(host, port)| (host.parse().unwrap(), Port::try_from(port).unwrap()))
        .collect();
    PermittedOrigins::new(set).unwrap()
}

fn record(material: CredentialMaterial, origins: PermittedOrigins) -> CredentialRecord {
    CredentialRecord::new(
        ID.parse().unwrap(),
        "google".parse().unwrap(),
        material,
        origins,
        Source::DirectEntry,
    )
    .unwrap()
}

fn client_record(definition: ProviderDefinition, id: &str, secret: &str) -> CredentialRecord {
    let endpoints = PermittedOrigins::new(definition.endpoint_origins()).unwrap();
    let client = OAuthClient::new(id.to_owned(), secret.into(), definition).unwrap();
    record(CredentialMaterial::OAuthClient(Box::new(client)), endpoints)
}

fn verified(issuer: &str, subject: &str, display: &str) -> VerifiedAccount {
    VerifiedAccount::new(issuer.to_owned(), subject.to_owned(), display.to_owned()).unwrap()
}

fn account_record(refresh_token: &str, scopes: &[&str], marker: RefreshMarker, origins: PermittedOrigins) -> CredentialRecord {
    let scopes = scopes.iter().map(|scope| scope.parse().unwrap()).collect();
    let account = verified(ISSUER, "1084", "a@example.com");
    let material = OAuthAccount::new(refresh_token.into(), CLIENT.parse().unwrap(), scopes, account, marker).unwrap();
    record(CredentialMaterial::OAuthAccount(material), origins)
}

fn gmail_account(marker: RefreshMarker) -> CredentialRecord {
    account_record("1//rt-QZJW", &[GMAIL, "openid"], marker, origins([("gmail.googleapis.com", 443)]))
}

#[test]
fn a_version_1_payload_with_an_oauth_tag_is_refused() {
    let client = client_record(google(), "client-id.apps.googleusercontent.com", "GOCSPX-QZJW");
    [(client, TAG_OAUTH_CLIENT), (gmail_account(RefreshMarker::Clear), TAG_OAUTH_REFRESH)]
        .iter()
        .for_each(|(record, tag)| {
            let mut v1 = encode(record).unwrap();
            v1[4] = 1;
            assert_eq!(decode(&v1).err(), Some(RecordError::UnknownMaterialTag(*tag)));
        });
}

fn client_bytes() -> Vec<u8> {
    CLIENT.parse::<RecordId>().unwrap().as_bytes().to_vec()
}

impl Payload {
    /// Ends a payload after its material: the origins, then the direct entry source.
    fn tail(self, pairs: &[(&str, u16)]) -> Self {
        pairs
            .iter()
            .fold(self.len(pairs.len() as u64), |p, (host, port)| p.origin(host, *port))
            .raw(&[TAG_DIRECT_ENTRY])
    }

    /// A client record's material, with the Google endpoint origins after it.
    fn client(id: &[u8], secret: &[u8], definition: &[u8]) -> Self {
        Self::named("google")
            .raw(&[TAG_OAUTH_CLIENT])
            .field(id)
            .field(secret)
            .field(definition)
            .tail(&[("accounts.google.com", 443), ("oauth2.googleapis.com", 443)])
    }

    /// An account record's material up to its scope count, for tests that break a field after it.
    fn account_head(refresh_token: &[u8], client: &[u8]) -> Self {
        Self::named("google").raw(&[TAG_OAUTH_REFRESH]).field(refresh_token).raw(client)
    }

    /// The rest of an account record after its client record ID.
    fn account_rest(self, scopes: &[&[u8]], account: [&[u8]; 3], marker: u8) -> Self {
        let scoped = scopes.iter().fold(self.len(scopes.len() as u64), |p, scope| p.field(scope));
        account
            .iter()
            .fold(scoped, |p, text| p.field(text))
            .raw(&[marker])
            .tail(&[("gmail.googleapis.com", 443)])
    }

    fn account(scopes: &[&[u8]], marker: u8) -> Self {
        Self::account_head(b"1//rt-QZJW", &client_bytes()).account_rest(scopes, [ISSUER.as_bytes(), b"1084", b"a@example.com"], marker)
    }

    fn valid_client() -> Self {
        Self::client(b"123.apps.googleusercontent.com", b"GOCSPX-QZJW", canonical_google().as_bytes())
    }

    fn valid_account() -> Self {
        Self::account(&[GMAIL.as_bytes(), b"openid"], MARKER_SET)
    }
}

fn secret(s: &SecretString) -> &str {
    s.expose_secret()
}

#[test]
fn client_records_round_trip() {
    let original = client_record(google(), "123.apps.googleusercontent.com", "GOCSPX-QZJW");
    let decoded = decode(&encode(&original).unwrap()).unwrap();
    assert_eq!(decoded.kind(), iron_vault_policy::CredentialKind::OAuthClient);
    let CredentialMaterial::OAuthClient(client) = decoded.material() else {
        panic!("not a client record: {decoded:?}");
    };
    assert_eq!(client.client_id(), "123.apps.googleusercontent.com");
    assert_eq!(secret(client.client_secret()), "GOCSPX-QZJW");
    assert_eq!(client.provider(), &google());
    assert_eq!(decoded.origins(), original.origins());
}

#[test]
fn account_records_round_trip_with_either_marker() {
    [RefreshMarker::Clear, RefreshMarker::Set].into_iter().for_each(|marker| {
        let decoded = decode(&encode(&gmail_account(marker)).unwrap()).unwrap();
        assert_eq!(decoded.kind(), iron_vault_policy::CredentialKind::OAuthRefresh);
        let CredentialMaterial::OAuthAccount(account) = decoded.material() else {
            panic!("not an account record: {decoded:?}");
        };
        assert_eq!(secret(account.refresh_token()), "1//rt-QZJW");
        assert_eq!(account.client(), CLIENT.parse().unwrap());
        let scopes: Vec<&str> = account.scopes().iter().map(Scope::as_str).collect();
        assert_eq!(scopes, [GMAIL, "openid"]);
        assert_eq!(account.account(), &verified(ISSUER, "1084", "a@example.com"));
        assert_eq!(account.marker(), marker);
        assert_eq!(decoded.origins(), &origins([("gmail.googleapis.com", 443)]));
    });
}

#[test]
fn an_account_with_no_scopes_round_trips() {
    let original = account_record("ghr_x", &[], RefreshMarker::Clear, origins([("api.github.com", 443)]));
    let decoded = decode(&encode(&original).unwrap()).unwrap();
    assert!(matches!(decoded.material(), CredentialMaterial::OAuthAccount(account) if account.scopes().is_empty()));
}

#[test]
fn encoding_matches_the_documented_layout() {
    let client = client_record(google(), "123.apps.googleusercontent.com", "GOCSPX-QZJW");
    assert_eq!(*encode(&client).unwrap(), Payload::valid_client().0);
    assert_eq!(*encode(&gmail_account(RefreshMarker::Set)).unwrap(), Payload::valid_account().0);
    let clear = Payload::account(&[GMAIL.as_bytes(), b"openid"], MARKER_CLEAR);
    assert_eq!(*encode(&gmail_account(RefreshMarker::Clear)).unwrap(), clear.0);
}

#[test]
fn each_valid_payload_is_the_one_encoding_of_its_record() {
    [Payload::valid_client(), Payload::valid_account()]
        .iter()
        .for_each(|payload| assert_eq!(*encode(&payload.decode().unwrap()).unwrap(), payload.0));
}

#[test]
fn every_truncation_is_rejected() {
    [Payload::valid_client().0, Payload::valid_account().0].iter().for_each(|full| {
        (0..full.len()).for_each(|len| {
            let err = decode(&full[..len]).err();
            assert!(
                matches!(err, Some(RecordError::Truncated | RecordError::LengthPastEnd)),
                "{len}: {err:?}"
            );
        });
    });
}

#[test]
fn trailing_bytes_are_rejected() {
    [Payload::valid_client(), Payload::valid_account()]
        .into_iter()
        .for_each(|payload| assert_eq!(payload.raw(&[0]).decode().err(), Some(RecordError::TrailingBytes)));
}

#[test]
fn a_definition_not_in_canonical_form_is_rejected() {
    let shipped = ProviderDefinition::shipped("google").unwrap().as_bytes();
    let refused = Payload::client(b"id", b"s", shipped).decode().err();
    assert_eq!(refused, Some(RecordError::InvalidProvider(ProviderDefinitionError::NotCanonical)));
    let newline = format!("{}\n", canonical_google());
    let refused = Payload::client(b"id", b"s", newline.as_bytes()).decode().err();
    assert_eq!(refused, Some(RecordError::InvalidProvider(ProviderDefinitionError::NotCanonical)));
    let garbage = Payload::client(b"id", b"s", b"authorize = 1").decode().err();
    assert!(
        matches!(garbage, Some(RecordError::InvalidProvider(ProviderDefinitionError::Invalid { .. }))),
        "{garbage:?}"
    );
    let not_utf8 = Payload::client(b"id", b"s", &[0xff]).decode().err();
    assert_eq!(
        not_utf8,
        Some(RecordError::NotUtf8 {
            field: "provider definition"
        })
    );
}

#[test]
fn client_origins_other_than_the_endpoints_are_rejected() {
    let definition = canonical_google();
    let head = || {
        Payload::named("google")
            .raw(&[TAG_OAUTH_CLIENT])
            .field(b"id")
            .field(b"s")
            .field(definition.as_bytes())
    };
    let fewer = head().tail(&[("oauth2.googleapis.com", 443)]);
    let more = head().tail(&[("accounts.google.com", 443), ("evil.example", 443), ("oauth2.googleapis.com", 443)]);
    let other_port = head().tail(&[("accounts.google.com", 443), ("oauth2.googleapis.com", 8443)]);
    [fewer, more, other_port]
        .iter()
        .for_each(|payload| assert_eq!(payload.decode().err(), Some(RecordError::InvalidMaterial(KindError::ClientOrigins))));
}

#[test]
fn client_fields_breaking_their_rules_are_rejected() {
    let definition = canonical_google();
    let client = |id: &[u8], secret: &[u8]| Payload::client(id, secret, definition.as_bytes()).decode().err();
    assert_eq!(
        client(b"", b"s"),
        Some(RecordError::InvalidOAuthField(OAuthFieldError::Empty(OAuthField::ClientId)))
    );
    assert_eq!(
        client(b"id", b"QZ\r\nJW"),
        Some(RecordError::InvalidOAuthField(OAuthFieldError::ControlChar(
            OAuthField::ClientSecret
        )))
    );
    assert_eq!(client(b"id", &[0xc3]), Some(RecordError::NotUtf8 { field: "client secret" }));
    assert_eq!(client(&[0xff], b"s"), Some(RecordError::NotUtf8 { field: "client ID" }));
}

#[test]
fn duplicate_and_unsorted_scopes_are_rejected() {
    let duplicate = Payload::account(&[b"openid", b"openid"], MARKER_CLEAR);
    assert_eq!(duplicate.decode().err(), Some(RecordError::DuplicateScope));
    let unsorted = Payload::account(&[b"openid", GMAIL.as_bytes()], MARKER_CLEAR);
    assert_eq!(unsorted.decode().err(), Some(RecordError::UnsortedScopes));
}

#[test]
fn scopes_breaking_rfc_6749_are_rejected() {
    let spaced = Payload::account(&[b"a b"], MARKER_CLEAR);
    assert_eq!(
        spaced.decode().err(),
        Some(RecordError::InvalidOAuthField(OAuthFieldError::ScopeChar))
    );
    let empty = Payload::account(&[b""], MARKER_CLEAR);
    assert_eq!(
        empty.decode().err(),
        Some(RecordError::InvalidOAuthField(OAuthFieldError::Empty(OAuthField::Scope)))
    );
    let not_utf8 = Payload::account(&[&[0xff]], MARKER_CLEAR);
    assert_eq!(not_utf8.decode().err(), Some(RecordError::NotUtf8 { field: "scope" }));
}

#[test]
fn unknown_refresh_markers_are_rejected() {
    [2, 0xff].into_iter().for_each(|marker| {
        let payload = Payload::account(&[], marker);
        assert_eq!(payload.decode().err(), Some(RecordError::UnknownRefreshMarker(marker)));
    });
}

#[test]
fn an_invalid_client_record_id_is_rejected() {
    let account = [ISSUER.as_bytes(), b"1084", b"a@example.com"];
    let zero = Payload::account_head(b"rt", &[0; 16]).account_rest(&[], account, MARKER_CLEAR);
    assert_eq!(
        zero.decode().err(),
        Some(RecordError::InvalidClientRecordId(RecordIdError::NotVersion4))
    );
}

#[test]
fn account_fields_breaking_their_rules_are_rejected() {
    let refuse = |refresh: &[u8], account: [&[u8]; 3]| {
        Payload::account_head(refresh, &client_bytes())
            .account_rest(&[], account, MARKER_CLEAR)
            .decode()
            .err()
    };
    let good = [ISSUER.as_bytes(), b"1084".as_slice(), b"a@example.com".as_slice()];
    let field_error = |error| Some(RecordError::InvalidOAuthField(error));
    assert_eq!(refuse(b"", good), field_error(OAuthFieldError::Empty(OAuthField::RefreshToken)));
    assert_eq!(
        refuse(b"QZ\nJW", good),
        field_error(OAuthFieldError::ControlChar(OAuthField::RefreshToken))
    );
    assert_eq!(refuse(&[0xc3], good), Some(RecordError::NotUtf8 { field: "refresh token" }));
    assert_eq!(
        refuse(b"rt", [b"", good[1], good[2]]),
        field_error(OAuthFieldError::Empty(OAuthField::Issuer))
    );
    assert_eq!(
        refuse(b"rt", [good[0], b"\0", good[2]]),
        field_error(OAuthFieldError::ControlChar(OAuthField::Subject))
    );
    assert_eq!(
        refuse(b"rt", [good[0], good[1], &[0xff]]),
        Some(RecordError::NotUtf8 { field: "display name" })
    );
}

#[test]
fn an_account_record_needs_at_least_one_origin() {
    let account = [ISSUER.as_bytes(), b"1084", b"a@example.com"];
    let head = Payload::account_head(b"rt", &client_bytes());
    let scoped = account.iter().fold(head.len(0), |p, text| p.field(text)).raw(&[MARKER_CLEAR]);
    assert_eq!(scoped.tail(&[]).decode().err(), Some(RecordError::NoOrigins));
}

#[test]
fn errors_never_show_secret_bytes() {
    let secret_client = Payload::client(b"", b"QZJW-client-secret", canonical_google().as_bytes())
        .decode()
        .unwrap_err();
    let secret_account = Payload::account_head(b"QZJW\nrefresh", &client_bytes())
        .account_rest(&[], [ISSUER.as_bytes(), b"1084", b"a@example.com"], MARKER_CLEAR)
        .decode()
        .unwrap_err();
    [secret_client, secret_account]
        .iter()
        .for_each(|err| assert!(!format!("{err} {err:?}").contains("QZJW"), "{err:?}"));
}

/// A definition near the most any provider needs: long endpoint paths, twenty consent parameters, twenty extra scopes
/// and forty resource hosts.
fn long_definition() -> ProviderDefinition {
    let path = "p".repeat(400);
    let params: Vec<String> = (0..20).map(|i| format!("param{i:02} = \"{}\"", "v".repeat(200))).collect();
    let scopes: Vec<String> = (0..20).map(|i| format!("\"scope{i:02}-{}\"", "s".repeat(200))).collect();
    let hosts: Vec<String> = (0..40).map(|i| format!("\"h{i:02}.{}.example.com\"", "r".repeat(60))).collect();
    let text = format!(
        r#"authorize = "https://auth.example.com/{path}"
token = "https://auth.example.com/token/{path}"
authorize_params = {{ {} }}
scopes = "optional"
add_scopes = [{}]
account = {{ style = "userinfo", url = "https://api.example.com/{path}", subject = "id", display = "login" }}
rotation = "always"
client_auth = "client_secret_basic"
revoke = {{ style = "rfc7009", url = "https://revoke.example.com/{path}" }}
resource_hosts = [{}]
"#,
        params.join(", "),
        scopes.join(", "),
        hosts.join(", ")
    );
    ProviderDefinition::from_toml(&text).unwrap()
}

fn sealed_len(record: &CredentialRecord) -> u64 {
    let payload = encode(record).unwrap();
    assert_eq!(*encode(&decode(&payload).unwrap()).unwrap(), *payload);
    seal(&VaultIdentity::generate().public_key(), &payload).unwrap().len() as u64
}

#[test]
fn a_client_record_with_a_long_definition_stays_under_the_record_size_limit() {
    let definition = long_definition();
    assert!(definition.to_canonical().unwrap().len() > 12 * 1024);
    let record = client_record(definition, &"c".repeat(MAX_TEXT_LEN), &"s".repeat(MAX_SECRET_LEN));
    let len = sealed_len(&record);
    assert!(len < MAX_RECORD_FILE_LEN, "{len}");
}

#[test]
fn an_account_record_with_dozens_of_long_scopes_and_origins_stays_under_the_record_size_limit() {
    let scopes: Vec<String> = (0..48).map(|i| format!("{i:02}{}", "s".repeat(MAX_TEXT_LEN - 2))).collect();
    let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
    let label = "a".repeat(63);
    let hosts: Vec<String> = (0..48).map(|i| format!("{label}.{label}.{label}.h{i:02}.example")).collect();
    let origins = origins(hosts.iter().map(|host| (host.as_str(), 65535)));
    let long = "d".repeat(MAX_TEXT_LEN);
    let account = VerifiedAccount::new(long.clone(), long.clone(), long).unwrap();
    let scopes = scopes.iter().map(|scope| scope.parse().unwrap()).collect();
    let material = OAuthAccount::new(
        "r".repeat(MAX_SECRET_LEN).into(),
        CLIENT.parse().unwrap(),
        scopes,
        account,
        RefreshMarker::Set,
    );
    let len = sealed_len(&record(CredentialMaterial::OAuthAccount(material.unwrap()), origins));
    assert!(len < MAX_RECORD_FILE_LEN, "{len}");
}

proptest! {
    #[test]
    fn mutated_oauth_payloads_never_panic(index in any::<prop::sample::Index>(), byte in any::<u8>(), client in any::<bool>()) {
        let mut payload = if client { Payload::valid_client().0 } else { Payload::valid_account().0 };
        let at = index.index(payload.len());
        payload[at] = byte;
        let _ = decode(&payload);
    }
}
