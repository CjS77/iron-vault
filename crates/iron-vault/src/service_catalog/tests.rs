// SPDX-License-Identifier: MPL-2.0
use iron_vault_kinds::{OAuthAccount, OAuthClient, RecordId, VerifiedAccount};
use iron_vault_policy::{CredentialKind, Port, ProviderDefinition};
use iron_vault_store::{OsFs, PermittedOrigins, StateDirLock, StateFileName, Vault, VaultIdentity};

use super::*;
use crate::serving_snapshot::tests::Scratch;

const CLIENT: &str = "16fd2706-8baf-433b-82eb-8c7fada847da";
const IDENTITY: &str = "AGE-SECRET-KEY-1QYPQXPQ9QCRSSZG2PVXQ6RS0ZQG3YYC5Z5TPWXQERGD3C8G7RUSQGPQYEE";

/// An OAuth account record's material with `marker`, naming the client record ID [`CLIENT`].
pub(crate) fn account(marker: RefreshMarker) -> CredentialMaterial {
    account_naming(CLIENT.parse().unwrap(), marker)
}

/// An OAuth account record's material with `marker`, naming the client record `client`.
pub(crate) fn account_naming(client: RecordId, marker: RefreshMarker) -> CredentialMaterial {
    let verified = VerifiedAccount::new(
        "https://accounts.google.com".to_owned(),
        "1084".to_owned(),
        "a@example.com".to_owned(),
    );
    let account = OAuthAccount::new("1//rt-v1".into(), client, [].into(), verified.unwrap(), marker).unwrap();
    CredentialMaterial::OAuthAccount(account)
}

/// An OAuth client record's material, whose definition lets an account record reach only `resource_host`, with the
/// permitted origins of its endpoints.
pub(crate) fn client(resource_host: &str) -> (CredentialMaterial, PermittedOrigins) {
    let definition = ProviderDefinition::from_toml(&format!(
        r#"
authorize = "https://auth.example/authorize"
token = "https://auth.example/token"
scopes = "optional"
account = {{ style = "userinfo", url = "https://auth.example/user", subject = "id", display = "login" }}
rotation = "never"
client_auth = "client_secret_post"
revoke = {{ style = "rfc7009", url = "https://auth.example/revoke" }}
resource_hosts = ["{resource_host}"]
"#
    ))
    .unwrap();
    let origins = PermittedOrigins::new(definition.endpoint_origins()).unwrap();
    let client = OAuthClient::new("client-id".to_owned(), "client-secret".into(), definition).unwrap();
    (CredentialMaterial::OAuthClient(Box::new(client)), origins)
}

fn origins(hosts: &[&str]) -> PermittedOrigins {
    PermittedOrigins::new(hosts.iter().map(|host| (host.parse().unwrap(), Port::HTTPS)).collect()).unwrap()
}

fn identity() -> VaultIdentity {
    VaultIdentity::from_secret(IDENTITY)
}

/// A vault holding the client record `client`, which lets accounts reach `gmail.googleapis.com`, the static record
/// `fx_key`, and these account records:
///
/// - `marked` and `clear` name `client`, with the refresh marker set and clear;
/// - `orphan` and `orphan_marked` name a record ID the manifest does not list;
/// - `not_client` names `fx_key`;
/// - `wide` names `client` but may also reach `api.other.example`.
struct Fixture {
    scratch: Scratch,
    client: RecordId,
}

impl Fixture {
    fn new() -> Self {
        let scratch = Scratch::new();
        let lock = StateDirLock::acquire(&scratch.0).unwrap();
        let mut vault = Vault::create(&lock, &OsFs, identity()).unwrap();
        let mut add = |name: &str, material, origins| vault.add(&lock, &OsFs, name.parse().unwrap(), material, origins).unwrap().0;
        let (material, endpoints) = client("gmail.googleapis.com");
        let client = add("client", material, endpoints);
        let fx_key = add(
            "fx_key",
            CredentialMaterial::Static { key: "k".into() },
            origins(&["api.fx.example"]),
        );
        let gmail = || origins(&["gmail.googleapis.com"]);
        add("marked", account_naming(client, RefreshMarker::Set), gmail());
        add("clear", account_naming(client, RefreshMarker::Clear), gmail());
        add("orphan", account(RefreshMarker::Clear), gmail());
        add("orphan_marked", account(RefreshMarker::Set), gmail());
        add("not_client", account_naming(fx_key, RefreshMarker::Clear), gmail());
        add(
            "wide",
            account_naming(client, RefreshMarker::Clear),
            origins(&["gmail.googleapis.com", "api.other.example"]),
        );
        Self { scratch, client }
    }

    /// The vault as a config check opens it.
    fn open(&self) -> Vault {
        let lock = StateDirLock::acquire(&self.scratch.0).unwrap();
        Vault::open(&lock, &OsFs, identity()).unwrap().0
    }

    /// Overwrites the client record's file, so the next open finds it damaged.
    fn damage_client(&self) {
        let file = std::fs::read_dir(&self.scratch.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .find(|file| StateFileName::record_parts(file).is_some_and(|(id, _)| id == self.client))
            .unwrap();
        std::fs::write(self.scratch.0.join(file), b"damaged").unwrap();
    }
}

fn name(text: &str) -> CredentialName {
    text.parse().unwrap()
}

#[test]
fn only_an_account_record_with_its_marker_set_needs_login() {
    let vault = Fixture::new().open();
    let cause = |text| vault.record(&name(text)).and_then(needs_login);
    assert_eq!(cause("marked"), Some(NeedsLoginCause::Uncertain));
    assert_eq!(cause("clear"), None);
    assert_eq!(cause("fx_key"), None);
}

#[test]
fn each_record_has_the_standing_its_client_and_marker_give_it() {
    let vault = Fixture::new().open();
    let catalog = ServiceCatalog::new(&vault);
    let standing = |text| catalog.standing(vault.record(&name(text)).unwrap());
    assert_eq!(standing("client"), Standing::Healthy);
    assert_eq!(standing("fx_key"), Standing::Healthy);
    assert_eq!(standing("clear"), Standing::Healthy);
    assert_eq!(standing("marked"), Standing::NeedsLogin(NeedsLoginCause::Uncertain));
    assert_eq!(standing("orphan"), Standing::Unusable(UnusableCause::ClientMissing));
    assert_eq!(standing("not_client"), Standing::Unusable(UnusableCause::NotAClient));
    assert_eq!(standing("wide"), Standing::Unusable(UnusableCause::OriginOutsideResourceHosts));
}

#[test]
fn an_unusable_account_record_is_not_said_to_need_login() {
    let vault = Fixture::new().open();
    let standing = ServiceCatalog::new(&vault).standing(vault.record(&name("orphan_marked")).unwrap());
    assert_eq!(standing, Standing::Unusable(UnusableCause::ClientMissing));
}

#[test]
fn an_account_record_naming_a_damaged_client_is_unusable() {
    let fixture = Fixture::new();
    fixture.damage_client();
    let vault = fixture.open();
    let catalog = ServiceCatalog::new(&vault);
    ["clear", "marked"].into_iter().for_each(|text| {
        let standing = catalog.standing(vault.record(&name(text)).unwrap());
        assert_eq!(standing, Standing::Unusable(UnusableCause::ClientDamaged), "{text}");
        assert_eq!(catalog.entry(&name(text)), CatalogEntry::Unusable, "{text}");
    });
}

#[test]
fn a_record_that_needs_login_or_is_unusable_is_unusable_and_never_lent() {
    let vault = Fixture::new().open();
    let catalog = ServiceCatalog::new(&vault);
    ["marked", "orphan", "orphan_marked", "not_client", "wide"]
        .into_iter()
        .for_each(|text| {
            assert_eq!(catalog.entry(&name(text)), CatalogEntry::Unusable, "{text}");
            assert!(catalog.usable(&name(text)).is_none(), "{text}");
        });
    assert!(matches!(
        catalog.entry(&name("clear")),
        CatalogEntry::Usable {
            kind: CredentialKind::OAuthRefresh,
            ..
        }
    ));
    assert!(catalog.usable(&name("clear")).is_some());
    assert_eq!(catalog.entry(&name("fx_key")), vault.entry(&name("fx_key")));
    assert_eq!(catalog.entry(&name("absent")), CatalogEntry::Unknown);
}

#[test]
fn a_marked_record_whose_slot_holds_its_token_back_may_serve() {
    let vault = Fixture::new().open();
    let marked = vault.record(&name("marked")).unwrap();
    let held_back = [marked.id()].into();
    let catalog = ServiceCatalog::holding_back(&vault, &held_back);
    assert_eq!(catalog.needs_login_of(marked), None);
    assert_eq!(catalog.standing(marked), Standing::Healthy);
    assert_eq!(catalog.entry(&name("marked")), vault.entry(&name("marked")));
    assert!(catalog.usable(&name("marked")).is_some());
    assert_eq!(catalog.usable_by_id(marked.id()).map(CredentialRecord::name), Some(&name("marked")));
}

#[test]
fn a_record_is_found_by_id_only_while_it_may_serve() {
    let vault = Fixture::new().open();
    let catalog = ServiceCatalog::new(&vault);
    let id = |text| vault.record(&name(text)).unwrap().id();
    assert_eq!(catalog.usable_by_id(id("clear")).map(CredentialRecord::name), Some(&name("clear")));
    assert_eq!(
        catalog.usable_by_id(id("fx_key")).map(CredentialRecord::name),
        Some(&name("fx_key"))
    );
    assert!(catalog.usable_by_id(id("marked")).is_none());
    assert!(catalog.usable_by_id(id("orphan")).is_none());
    assert!(catalog.usable_by_id(CLIENT.parse().unwrap()).is_none());
}
