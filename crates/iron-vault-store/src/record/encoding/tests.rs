// SPDX-License-Identifier: MPL-2.0
//! Tests for the record payload encoding of the `static` and `basic` kinds, and for the rules every kind shares.

use proptest::prelude::*;

use super::*;

pub(super) const ID: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

fn origins(pairs: &[(&str, u16)]) -> PermittedOrigins {
    let set = pairs
        .iter()
        .map(|(host, port)| (host.parse().unwrap(), Port::try_from(*port).unwrap()))
        .collect();
    PermittedOrigins::new(set).unwrap()
}

fn record(material: CredentialMaterial, pairs: &[(&str, u16)]) -> CredentialRecord {
    CredentialRecord::new(
        ID.parse().unwrap(),
        "fx_key".parse().unwrap(),
        material,
        origins(pairs),
        Source::DirectEntry,
    )
    .unwrap()
}

fn static_record() -> CredentialRecord {
    record(CredentialMaterial::Static { key: "QZJW-key".into() }, &[("api.fx.example", 443)])
}

fn basic_record() -> CredentialRecord {
    let material = CredentialMaterial::Basic {
        username: "alice".into(),
        password: "".into(),
    };
    record(material, &[("b.example", 443), ("a.example", 8443)])
}

/// Hand-assembled payloads, so each rejection test can break exactly one field.
#[derive(Clone)]
pub(super) struct Payload(pub(super) Vec<u8>);

impl Payload {
    pub(super) fn header() -> Self {
        let mut bytes = b"IVCR\x02".to_vec();
        bytes.extend_from_slice(ID.parse::<RecordId>().unwrap().as_bytes());
        Payload(bytes)
    }

    pub(super) fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    pub(super) fn len(self, len: u64) -> Self {
        self.raw(&len.to_be_bytes())
    }

    pub(super) fn field(self, bytes: &[u8]) -> Self {
        self.len(bytes.len() as u64).raw(bytes)
    }

    pub(super) fn origin(self, host: &str, port: u16) -> Self {
        self.field(host.as_bytes()).raw(&port.to_be_bytes())
    }

    pub(super) fn named(name: &str) -> Self {
        Self::header().field(name.as_bytes())
    }

    fn static_key(key: &[u8]) -> Self {
        Self::named("fx_key").raw(&[TAG_STATIC]).field(key)
    }

    fn with_origins(origins: &[(&str, u16)]) -> Self {
        origins
            .iter()
            .fold(Self::static_key(b"k").len(origins.len() as u64), |p, (host, port)| {
                p.origin(host, *port)
            })
    }

    fn valid() -> Self {
        Self::with_origins(&[("api.example", 443)]).raw(&[TAG_DIRECT_ENTRY])
    }

    pub(super) fn decode(&self) -> Result<CredentialRecord, RecordError> {
        decode(&self.0)
    }
}

fn secret(s: &SecretString) -> &str {
    s.expose_secret()
}

#[test]
fn static_records_round_trip() {
    let decoded = decode(&encode(&static_record()).unwrap()).unwrap();
    assert_eq!((decoded.id().to_string(), decoded.name().as_str()), (ID.to_owned(), "fx_key"));
    assert_eq!(decoded.kind(), iron_vault_policy::CredentialKind::Static);
    assert!(matches!(decoded.material(), CredentialMaterial::Static { key } if secret(key) == "QZJW-key"));
    assert_eq!(decoded.origins(), static_record().origins());
    assert_eq!(decoded.source(), Source::DirectEntry);
}

#[test]
fn basic_records_round_trip() {
    let decoded = decode(&encode(&basic_record()).unwrap()).unwrap();
    assert_eq!(decoded.kind(), iron_vault_policy::CredentialKind::Basic);
    let is_alice = |username: &SecretString, password: &SecretString| secret(username) == "alice" && secret(password).is_empty();
    assert!(matches!(decoded.material(), CredentialMaterial::Basic { username, password } if is_alice(username, password)));
    assert_eq!(decoded.origins(), basic_record().origins());
}

#[test]
fn encoding_is_deterministic_and_independent_of_insertion_order() {
    let key = || CredentialMaterial::Static { key: "k".into() };
    let forward = record(key(), &[("a.example", 443), ("b.example", 443), ("a.example", 8443)]);
    let backward = record(key(), &[("a.example", 8443), ("b.example", 443), ("a.example", 443)]);
    assert_eq!(*encode(&forward).unwrap(), *encode(&backward).unwrap());
    assert_eq!(*encode(&static_record()).unwrap(), *encode(&static_record()).unwrap());
}

#[test]
fn encoding_matches_the_documented_layout() {
    assert_eq!(*encode(&decode(&Payload::valid().0).unwrap()).unwrap(), Payload::valid().0);
    let expected = Payload::named("fx_key")
        .raw(&[TAG_BASIC])
        .field(b"alice")
        .field(b"")
        .len(2)
        .origin("a.example", 8443)
        .origin("b.example", 443)
        .raw(&[TAG_DIRECT_ENTRY]);
    assert_eq!(*encode(&basic_record()).unwrap(), expected.0);
    assert_eq!(&expected.0[..5], b"IVCR\x02");
}

/// Checks the [example](../../../../design/storage-formats.md#record-payload-v2) byte for byte.
#[test]
fn documented_example_decodes() {
    let hex = "49564352 02 7c9e6679742540de944be07fc1f90ae7 0000000000000006 66785f6b6579 01 0000000000000001 6b \
               0000000000000001 000000000000000b 6170692e6578616d706c65 01bb 01";
    let bytes: Vec<u8> = hex
        .split_whitespace()
        .flat_map(|group| {
            (0..group.len())
                .step_by(2)
                .map(move |i| u8::from_str_radix(&group[i..i + 2], 16).unwrap())
        })
        .collect();
    assert_eq!(bytes, Payload::valid().0);
    assert_eq!(*encode(&decode(&bytes).unwrap()).unwrap(), bytes);
}

#[test]
fn wrong_magic_and_other_versions_are_rejected() {
    let mut bad_magic = Payload::valid();
    bad_magic.0[0] = b'X';
    assert_eq!(bad_magic.decode().err(), Some(RecordError::BadMagic));
    [0, 3].into_iter().for_each(|version| {
        let mut other = Payload::valid();
        other.0[4] = version;
        assert_eq!(other.decode().err(), Some(RecordError::UnknownVersion(version)));
    });
    assert_eq!(decode(b"").err(), Some(RecordError::Truncated));
}

/// A well-formed static and a well-formed Basic payload, valid but for their version byte `01`.
#[test]
fn version_1_static_and_basic_payloads_are_refused_as_an_unknown_version() {
    let id = [
        0x7c, 0x9e, 0x66, 0x79, 0x74, 0x25, 0x40, 0xde, 0x94, 0x4b, 0xe0, 0x7f, 0xc1, 0xf9, 0x0a, 0xe7,
    ];
    let static_fields: &[u8] = b"\x01\0\0\0\0\0\0\0\x01k";
    let basic_fields: &[u8] = b"\x02\0\0\0\0\0\0\0\x05alice\0\0\0\0\0\0\0\x02pw";
    [static_fields, basic_fields].into_iter().for_each(|material| {
        let payload = [
            b"IVCR\x01",
            &id[..],
            b"\0\0\0\0\0\0\0\x06fx_key",
            material,
            b"\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\x0bapi.example\x01\xbb\x01",
        ]
        .concat();
        assert_eq!(decode(&payload).err(), Some(RecordError::UnknownVersion(1)));
        // With version byte 02 the same bytes decode, so only the version is refused.
        let as_version_2 = [b"IVCR\x02", &payload[5..]].concat();
        assert_eq!(*encode(&decode(&as_version_2).unwrap()).unwrap(), as_version_2);
    });
}

#[test]
fn every_truncation_is_rejected() {
    let full = Payload::valid().0;
    (0..full.len()).for_each(|len| {
        let err = decode(&full[..len]).err();
        assert!(
            matches!(err, Some(RecordError::Truncated | RecordError::LengthPastEnd)),
            "{len}: {err:?}"
        );
    });
}

#[test]
fn trailing_bytes_are_rejected() {
    assert_eq!(Payload::valid().raw(&[0]).decode().err(), Some(RecordError::TrailingBytes));
}

#[test]
fn lengths_past_the_end_are_rejected() {
    assert_eq!(
        Payload::header().len(7).raw(b"fx_key").decode().err(),
        Some(RecordError::LengthPastEnd)
    );
    assert_eq!(Payload::header().len(u64::MAX).decode().err(), Some(RecordError::LengthPastEnd));
    assert_eq!(
        Payload::static_key(b"k").len(u64::MAX).decode().err(),
        Some(RecordError::LengthPastEnd)
    );
}

#[test]
fn invalid_ids_are_rejected() {
    let mut payload = Payload::valid();
    payload.0[5..21].fill(0);
    assert_eq!(payload.decode().err(), Some(RecordError::InvalidId(RecordIdError::NotVersion4)));
}

#[test]
fn invalid_names_are_rejected() {
    let payload = Payload::named("Fx")
        .raw(&[TAG_STATIC])
        .field(b"k")
        .len(1)
        .origin("api.example", 443)
        .raw(&[1]);
    assert!(matches!(payload.decode().err(), Some(RecordError::InvalidName(_))));
    let payload = Payload::header().field(&[0xff]);
    assert_eq!(payload.decode().err(), Some(RecordError::NotUtf8 { field: "name" }));
}

#[test]
fn invalid_and_non_canonical_hosts_are_rejected() {
    let invalid = Payload::with_origins(&[("*.example", 443)]).raw(&[1]);
    assert_eq!(
        invalid.decode().err(),
        Some(RecordError::InvalidHost(HostError::ForbiddenCharacter('*')))
    );
    let upper = Payload::with_origins(&[("API.example", 443)]).raw(&[1]);
    assert_eq!(upper.decode().err(), Some(RecordError::NonCanonicalHost));
}

#[test]
fn invalid_ports_are_rejected() {
    let payload = Payload::with_origins(&[("api.example", 0)]).raw(&[1]);
    assert_eq!(payload.decode().err(), Some(RecordError::InvalidPort(PortError::Zero)));
}

#[test]
fn empty_duplicate_and_unsorted_origins_are_rejected() {
    assert_eq!(Payload::with_origins(&[]).raw(&[1]).decode().err(), Some(RecordError::NoOrigins));
    let duplicate = Payload::with_origins(&[("a.example", 443), ("a.example", 443)]).raw(&[1]);
    assert_eq!(duplicate.decode().err(), Some(RecordError::DuplicateOrigin));
    let unsorted = Payload::with_origins(&[("b.example", 443), ("a.example", 443)]).raw(&[1]);
    assert_eq!(unsorted.decode().err(), Some(RecordError::UnsortedOrigins));
}

#[test]
fn material_failing_its_kind_rules_is_rejected() {
    let tail = |p: Payload| p.len(1).origin("api.example", 443).raw(&[TAG_DIRECT_ENTRY]);
    let colon = tail(Payload::named("fx_key").raw(&[TAG_BASIC]).field(b"QZ:JW").field(b"p"));
    assert_eq!(
        colon.decode().err(),
        Some(RecordError::InvalidMaterial(KindError::InvalidBasic(
            iron_vault_kinds::BasicCredentialError::ColonInUsername
        )))
    );
    let empty_key = tail(Payload::static_key(b""));
    assert_eq!(
        empty_key.decode().err(),
        Some(RecordError::InvalidMaterial(KindError::InvalidValue(
            iron_vault_policy::SlotValueError::Empty
        )))
    );
    let not_utf8 = tail(Payload::static_key(&[0xc3]));
    assert_eq!(not_utf8.decode().err(), Some(RecordError::NotUtf8 { field: "key" }));
}

#[test]
fn unknown_tags_are_rejected() {
    assert_eq!(
        Payload::named("fx_key").raw(&[9]).decode().err(),
        Some(RecordError::UnknownMaterialTag(9))
    );
    assert_eq!(
        Payload::with_origins(&[("api.example", 443)]).raw(&[0]).decode().err(),
        Some(RecordError::UnknownSourceTag(0))
    );
}

#[test]
fn errors_never_show_secret_bytes() {
    let tail = |p: Payload| p.len(1).origin("api.example", 443).raw(&[TAG_DIRECT_ENTRY]);
    let colon = tail(Payload::named("fx_key").raw(&[TAG_BASIC]).field(b"QZ:JW").field(b"QZJW-pw"));
    let err = colon.decode().unwrap_err();
    assert!(!format!("{err} {err:?}").contains("QZ"), "{err:?}");
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _ = decode(&bytes);
    }

    #[test]
    fn mutated_valid_payloads_never_panic(index in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut payload = Payload::valid().0;
        let at = index.index(payload.len());
        payload[at] = byte;
        let _ = decode(&payload);
    }
}
