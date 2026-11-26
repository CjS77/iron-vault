// SPDX-License-Identifier: MPL-2.0
//! Record upgrades: a record read as payload version 1 loads healthy and is listed when the vault opens, and
//! [`Vault::upgrade_record`] rewrites it as version 2, under a crash at any point too.

use iron_vault_policy::Port;

use super::tests::{identity, n, secret};
use super::*;
use crate::fault_fs::FaultFs;
use crate::record::{PayloadVersion, decode_versioned};
use crate::test_dir::TestDir;
use crate::{PermittedOrigins, encode, open};

/// The two records written as payload version 1, and one left at version 2.
const V1: [&str; 2] = ["fx_key", "login"];
const V2: &str = "fresh";

/// A locked state directory whose files live in a [`FaultFs`] under the same path.
struct Setup {
    dir: TestDir,
    lock: StateDirLock,
}

impl Setup {
    fn new(label: &str) -> Self {
        let dir = TestDir::new(label);
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        Self { dir, lock }
    }

    /// A vault holding [`V1`] as payload version 1 files and [`V2`] as a version 2 file, all durable.
    fn seeded(&self) -> FaultFs {
        let fs = FaultFs::new();
        let mut vault = Vault::create(&self.lock, &fs, identity()).unwrap();
        [V1[0], V1[1], V2].into_iter().for_each(|name| {
            vault.add(&self.lock, &fs, n(name), material(name), origins(name)).unwrap();
        });
        V1.iter()
            .for_each(|name| vault.write_payload_v1_for_tests(&self.lock, &fs, &n(name)).unwrap());
        fs
    }

    fn open(&self, fs: &FaultFs) -> (Vault, OpenReport) {
        Vault::open(&self.lock, fs, identity()).unwrap()
    }

    /// The payload version of the record file `vault`'s manifest names for `name`.
    fn version_on_disk(&self, fs: &FaultFs, vault: &Vault, name: &str) -> PayloadVersion {
        let id = vault.record_id_of(&n(name)).unwrap();
        let bytes = fs.contents(&self.dir.path().join(record_file(&id, &vault.manifest().entries()[&id]).as_str()));
        let payload = open(&identity(), &bytes.unwrap(), 1 << 16).unwrap();
        decode_versioned(&payload).unwrap().1
    }
}

/// `login` holds a Basic credential; every other name a static key.
fn material(name: &str) -> CredentialMaterial {
    match name {
        "login" => CredentialMaterial::Basic {
            username: "alice".into(),
            password: secret(name).into(),
        },
        _ => CredentialMaterial::Static { key: secret(name).into() },
    }
}

fn origins(name: &str) -> PermittedOrigins {
    PermittedOrigins::new([(n(&format!("api.{}.example", name.replace('_', "-"))), Port::HTTPS)].into()).unwrap()
}

/// The record's ID and its version 2 encoding: a record has one encoding, so an equal encoding means an equal name,
/// kind, material, permitted origins and source.
fn fingerprint(vault: &Vault, name: &str) -> (RecordId, Vec<u8>) {
    let record = vault.record(&n(name)).unwrap();
    (record.id(), encode(record).unwrap().to_vec())
}

fn ids(vault: &Vault, names: &[&str]) -> BTreeSet<RecordId> {
    names.iter().map(|name| vault.record_id_of(&n(name)).unwrap()).collect()
}

#[test]
fn a_version_1_record_loads_healthy_and_is_listed_for_upgrade() {
    let setup = Setup::new("upgrade-load");
    let fs = setup.seeded();
    let (vault, report) = setup.open(&fs);
    assert!(report.damaged().is_empty() && report.unindexed().is_empty(), "{report:?}");
    assert_eq!(report.records_to_upgrade(), &ids(&vault, &V1));
    V1.iter().for_each(|name| {
        assert_eq!(setup.version_on_disk(&fs, &vault, name), PayloadVersion::V1, "{name}");
        assert_eq!(
            vault.entry(&n(name)),
            CatalogEntry::Usable {
                kind: vault.record(&n(name)).unwrap().kind(),
                origins: origins(name).as_set().clone(),
            }
        );
    });
    assert_eq!(setup.version_on_disk(&fs, &vault, V2), PayloadVersion::V2);
}

#[test]
fn an_upgrade_rewrites_the_record_as_version_2_keeping_its_id_name_material_and_origins() {
    let setup = Setup::new("upgrade-rewrite");
    let fs = setup.seeded();
    let (mut vault, report) = setup.open(&fs);
    let before: Vec<_> = V1
        .iter()
        .map(|name| (fingerprint(&vault, name), setup.version_on_disk(&fs, &vault, name)))
        .collect();
    let old_files: Vec<_> = report
        .records_to_upgrade()
        .iter()
        .map(|id| record_file(id, &vault.manifest().entries()[id]))
        .collect();

    report.records_to_upgrade().iter().for_each(|id| {
        assert_eq!(vault.upgrade_record(&setup.lock, &fs, *id).unwrap(), WriteReport::default());
    });

    let (reopened, after) = setup.open(&fs);
    assert_eq!(after, OpenReport::default());
    V1.iter().zip(&before).for_each(|(name, ((id, encoding), version))| {
        assert_eq!(*version, PayloadVersion::V1);
        assert_eq!(setup.version_on_disk(&fs, &reopened, name), PayloadVersion::V2, "{name}");
        assert_eq!(&fingerprint(&reopened, name), &(*id, encoding.clone()), "{name}");
        assert_eq!(&fingerprint(&vault, name), &(*id, encoding.clone()), "{name}");
    });
    old_files.iter().for_each(|file| {
        assert_eq!(fs.contents(&setup.dir.path().join(file.as_str())), None, "{file}");
        assert!(
            !reopened
                .manifest()
                .entries()
                .iter()
                .any(|(id, entry)| record_file(id, entry) == *file),
            "{file}"
        );
    });
}

#[test]
fn only_a_record_the_open_listed_takes_an_upgrade_and_only_once() {
    let setup = Setup::new("upgrade-refused");
    let fs = setup.seeded();
    let (mut vault, report) = setup.open(&fs);
    let calls = fs.trace().len();
    let fresh = vault.record_id_of(&n(V2)).unwrap();
    assert_eq!(vault.upgrade_record(&setup.lock, &fs, fresh), Err(VaultError::NotUpgradable(fresh)));
    let unknown = RecordId::new_random();
    assert_eq!(
        vault.upgrade_record(&setup.lock, &fs, unknown),
        Err(VaultError::UnknownRecord(unknown))
    );
    assert_eq!(fs.trace().len(), calls, "a refused upgrade touches no file");

    let id = *report.records_to_upgrade().first().unwrap();
    vault.upgrade_record(&setup.lock, &fs, id).unwrap();
    assert_eq!(vault.upgrade_record(&setup.lock, &fs, id), Err(VaultError::NotUpgradable(id)));
}

#[test]
fn a_crash_at_each_point_of_an_upgrade_leaves_the_record_loadable_as_version_1_or_2() {
    let setup = Setup::new("upgrade-crash");
    let trace_len = {
        let fs = setup.seeded();
        let (mut vault, report) = setup.open(&fs);
        let (base, id) = (fs.trace().len(), vault.record_id_of(&n(V1[0])).unwrap());
        assert!(report.records_to_upgrade().contains(&id));
        vault.upgrade_record(&setup.lock, &fs, id).unwrap();
        fs.trace().len() - base
    };
    (0..=trace_len).for_each(|k| {
        let context = format!("power cut after {k} calls");
        let fs = setup.seeded();
        let (mut vault, _) = setup.open(&fs);
        let wanted = fingerprint(&vault, V1[0]);
        fs.cut_power_after(fs.trace().len() + k);
        let result = vault.upgrade_record(&setup.lock, &fs, wanted.0);
        fs.crash();
        let (reopened, report) = setup.open(&fs);
        assert!(report.damaged().is_empty(), "{context}: {report:?}");
        assert_eq!(fingerprint(&reopened, V1[0]), wanted, "{context}");
        let version = setup.version_on_disk(&fs, &reopened, V1[0]);
        assert!(
            result.is_err() || version == PayloadVersion::V2,
            "{context}: an upgrade that returned Ok was lost"
        );
        assert_eq!(
            report.records_to_upgrade().contains(&wanted.0),
            version == PayloadVersion::V1,
            "{context}"
        );
    });
}
