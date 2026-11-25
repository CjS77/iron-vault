// SPDX-License-Identifier: MPL-2.0
use iron_vault_kinds::{OAuthAccount, RecordId, VerifiedAccount};
use iron_vault_policy::{CredentialKind, Port};
use iron_vault_store::{OsFs, PermittedOrigins, StateDirLock, Vault, VaultIdentity};

use super::*;
use crate::serving_snapshot::tests::Scratch;

const CLIENT: &str = "16fd2706-8baf-433b-82eb-8c7fada847da";

/// An OAuth account record's material with `marker`.
pub(crate) fn account(marker: RefreshMarker) -> CredentialMaterial {
    let verified = VerifiedAccount::new(
        "https://accounts.google.com".to_owned(),
        "1084".to_owned(),
        "a@example.com".to_owned(),
    );
    let client: RecordId = CLIENT.parse().unwrap();
    let account = OAuthAccount::new("1//rt-v1".into(), client, [].into(), verified.unwrap(), marker).unwrap();
    CredentialMaterial::OAuthAccount(account)
}

fn origins(host: &str) -> PermittedOrigins {
    PermittedOrigins::new([(host.parse().unwrap(), Port::HTTPS)].into()).unwrap()
}

/// A vault holding a marked account record `marked`, an unmarked one `clear` and a static record `fx_key`.
fn vault(scratch: &Scratch) -> Vault {
    let lock = StateDirLock::acquire(&scratch.0).unwrap();
    let mut vault = Vault::create(&lock, &OsFs, VaultIdentity::generate()).unwrap();
    let records = [
        ("marked", account(RefreshMarker::Set), "gmail.googleapis.com"),
        ("clear", account(RefreshMarker::Clear), "gmail.googleapis.com"),
        ("fx_key", CredentialMaterial::Static { key: "k".into() }, "api.fx.example"),
    ];
    records.into_iter().for_each(|(name, material, host)| {
        vault.add(&lock, &OsFs, name.parse().unwrap(), material, origins(host)).unwrap();
    });
    vault
}

fn name(text: &str) -> CredentialName {
    text.parse().unwrap()
}

#[test]
fn only_an_account_record_with_its_marker_set_needs_login() {
    let scratch = Scratch::new();
    let vault = vault(&scratch);
    let cause = |text| vault.record(&name(text)).and_then(needs_login);
    assert_eq!(cause("marked"), Some(NeedsLoginCause::Uncertain));
    assert_eq!(cause("clear"), None);
    assert_eq!(cause("fx_key"), None);
}

#[test]
fn a_record_that_needs_login_is_unusable_and_never_lent() {
    let scratch = Scratch::new();
    let vault = vault(&scratch);
    let catalog = ServiceCatalog::new(&vault);
    assert_eq!(catalog.entry(&name("marked")), CatalogEntry::Unusable);
    assert!(catalog.usable(&name("marked")).is_none());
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
fn a_record_is_found_by_id_only_while_it_may_serve() {
    let scratch = Scratch::new();
    let vault = vault(&scratch);
    let catalog = ServiceCatalog::new(&vault);
    let id = |text| vault.record(&name(text)).unwrap().id();
    assert_eq!(catalog.usable_by_id(id("clear")).map(CredentialRecord::name), Some(&name("clear")));
    assert_eq!(
        catalog.usable_by_id(id("fx_key")).map(CredentialRecord::name),
        Some(&name("fx_key"))
    );
    assert!(catalog.usable_by_id(id("marked")).is_none());
    assert!(catalog.usable_by_id(CLIENT.parse().unwrap()).is_none());
}
