// SPDX-License-Identifier: MPL-2.0
//! Vault writes end to end, and under an injected failure or a power cut at every filesystem step.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;

use iron_vault_policy::{CredentialKind, Port};
use secrecy::ExposeSecret;
use tracing::Level;

use super::tests::{capture_logs, identity, init_test_tracing, n, record, sealed, secret};
use super::*;
use crate::ErrorKindLabel;
use crate::fault_fs::{FaultFs, FsCall, FsOp};
use crate::test_dir::TestDir;
use crate::{
    ApprovalState, ApprovalStateError, DigestPrefix, OsFs, PermittedOrigins, PinnedApprover, RecordId, Source, StateGeneration, WriteStep,
    durable_remove, durable_replace, record_digest, seal_approval_state, seal_manifest,
};
use iron_vault_kinds::{MAX_SECRET_LEN, OAuthAccount, RefreshMarker, Scope, SecretField, ShortSecret, VerifiedAccount};

/// The credentials every vault under test starts with.
const SEEDED: [&str; 2] = ["keep", "target"];

/// The client record ID every account record under test names; a vault write needs no client record to exist.
const CLIENT: &str = "16fd2706-8baf-433b-82eb-8c7fada847da";

/// Credential name to stored key: what a reopened vault holds, compared across crash points independent of the record IDs.
type State = BTreeMap<String, String>;

/// One vault write under test, run against a vault seeded with [`SEEDED`].
type Op = fn(&Setup, &FaultFs, &mut Vault) -> Result<(), VaultError>;

/// The key `name` holds at `version`; it starts with [`secret`], so log checks find it.
fn key(name: &str, version: u32) -> String {
    format!("{}-v{version}", secret(name))
}

/// The material `name` holds at `version`, whose secret is [`key`]. `target` is an OAuth account record, the only kind
/// an update in place may write; every other name holds a static key.
pub(super) fn material(name: &str, version: u32) -> CredentialMaterial {
    match name {
        "target" => account(&key(name, version)),
        _ => CredentialMaterial::Static {
            key: key(name, version).into(),
        },
    }
}

/// An OAuth account record's material holding `refresh_token`, with no scopes and every other field fixed.
fn account(refresh_token: &str) -> CredentialMaterial {
    account_with_scopes(refresh_token, BTreeSet::new())
}

fn account_with_scopes(refresh_token: &str, scopes: BTreeSet<Scope>) -> CredentialMaterial {
    let verified = VerifiedAccount::new(
        "https://accounts.example.com".to_owned(),
        "1084".to_owned(),
        "a@example.com".to_owned(),
    );
    let account = OAuthAccount::new(refresh_token.into(), n(CLIENT), scopes, verified.unwrap(), RefreshMarker::Clear);
    CredentialMaterial::OAuthAccount(account.unwrap())
}

pub(super) fn origins(name: &str) -> PermittedOrigins {
    let host = format!("api.{}.example", name.replace('_', "-"));
    PermittedOrigins::new([(n(&host), Port::HTTPS)].into()).unwrap()
}

fn state(vault: &Vault) -> State {
    let key_of = |record: &CredentialRecord| match record.material() {
        CredentialMaterial::Static { key } => key.expose_secret().to_owned(),
        CredentialMaterial::Basic { password, .. } => password.expose_secret().to_owned(),
        CredentialMaterial::OAuthAccount(account) => account.refresh_token().expose_secret().to_owned(),
        CredentialMaterial::OAuthClient(_) => unreachable!("these tests store no client record"),
    };
    vault
        .healthy
        .iter()
        .map(|(name, record)| (name.as_str().to_owned(), key_of(record)))
        .collect()
}

fn expected(pairs: &[(&str, u32)]) -> State {
    pairs
        .iter()
        .map(|(name, version)| (name.to_string(), key(name, *version)))
        .collect()
}

/// Everything a failed write must leave exactly as it was.
fn snapshot(vault: &Vault) -> (VaultManifest, State) {
    (vault.manifest.clone(), state(vault))
}

/// The calls since call `from` that changed a directory entry: created, renamed or removed a file.
pub(super) fn mutations(fs: &FaultFs, from: usize) -> Vec<FsCall> {
    let changes = [FsOp::CreatePrivate, FsOp::Rename, FsOp::RemoveFile];
    fs.trace()
        .split_off(from)
        .into_iter()
        .filter(|call| changes.contains(&call.op()))
        .collect()
}

/// A locked state directory whose files live in a [`FaultFs`] under the same path.
struct Setup {
    dir: TestDir,
    lock: StateDirLock,
}

impl Setup {
    fn new(label: &str) -> Self {
        init_test_tracing();
        let dir = TestDir::new(label);
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        Self { dir, lock }
    }

    fn path(&self, file: &StateFileName) -> PathBuf {
        self.dir.path().join(file.as_str())
    }

    /// Returns the path of the record file of `id` that `vault`'s manifest vouches for.
    fn record_path(&self, vault: &Vault, id: RecordId) -> PathBuf {
        self.path(&indexed_file(vault, id))
    }

    fn manifest_path(&self) -> PathBuf {
        self.path(&StateFileName::manifest())
    }

    fn open(&self, fs: &impl StoreFs) -> Result<(Vault, OpenReport), VaultError> {
        Vault::open(&self.lock, fs, identity())
    }

    fn add(&self, fs: &impl StoreFs, vault: &mut Vault, name: &str, version: u32) -> Result<(RecordId, WriteReport), VaultError> {
        vault.add(&self.lock, fs, n(name), material(name, version), origins(name))
    }

    fn replace(&self, fs: &impl StoreFs, vault: &mut Vault, name: &str, version: u32) -> Result<(RecordId, WriteReport), VaultError> {
        vault.replace(&self.lock, fs, n(name), material(name, version), origins(name))
    }

    /// A fresh vault holding version 1 of each of `names`, all durable.
    fn seeded(&self, names: &[&str]) -> (FaultFs, Vault) {
        let fs = FaultFs::new();
        let mut vault = Vault::create(&self.lock, &fs, identity()).unwrap();
        names.iter().for_each(|name| {
            self.add(&fs, &mut vault, name, 1).unwrap();
        });
        (fs, vault)
    }

    /// The calls `op` makes on a freshly seeded vault, numbered from 0.
    fn op_trace(&self, op: Op) -> Vec<FsCall> {
        let (fs, mut vault) = self.seeded(&SEEDED);
        let base = fs.trace().len();
        op(self, &fs, &mut vault).unwrap();
        fs.trace().split_off(base)
    }

    /// The index in `trace` of the commit point: the rename of the new manifest into place.
    fn commit_index(&self, trace: &[FsCall]) -> usize {
        let manifest = self.manifest_path();
        trace
            .iter()
            .position(|c| matches!(c, FsCall::Rename { to, .. } if *to == manifest))
            .unwrap()
    }

    /// Reopens after an interrupted write and checks the vault is whole: no record the manifest lists is damaged, at
    /// most one unindexed file remains, and the next write removes it. Returns what the reopened vault held.
    fn reopen_whole(&self, fs: &FaultFs, context: &str) -> State {
        let (mut vault, report) = self.open(fs).unwrap_or_else(|e| panic!("{context}: {e}"));
        assert!(report.damaged().is_empty(), "{context}: {report:?}");
        assert!(report.unindexed().len() <= 1, "{context}: {report:?}");
        let state = state(&vault);
        let (_, written) = self.add(fs, &mut vault, "probe", 1).unwrap();
        assert_eq!(written.removed_unindexed(), report.unindexed(), "{context}");
        let (_, after) = self.open(fs).unwrap();
        assert_eq!(after, OpenReport::default(), "{context}");
        state
    }
}

/// Returns the name of the record file of `id` that `vault`'s manifest vouches for.
fn indexed_file(vault: &Vault, id: RecordId) -> StateFileName {
    record_file(&id, &vault.manifest().entries()[&id])
}

/// Returns the name of a record file of `record` holding `bytes`, which no manifest need list.
fn file_of(record: &CredentialRecord, bytes: &[u8]) -> StateFileName {
    StateFileName::record(&record.id(), DigestPrefix::of(&record_digest(bytes)))
}

fn add_fresh(setup: &Setup, fs: &FaultFs, vault: &mut Vault) -> Result<(), VaultError> {
    setup.add(fs, vault, "fresh", 1).map(|_| ())
}

fn replace_target(setup: &Setup, fs: &FaultFs, vault: &mut Vault) -> Result<(), VaultError> {
    setup.replace(fs, vault, "target", 2).map(|_| ())
}

/// A record named `name` under `id` holding `material`.
fn record_under(id: RecordId, name: &str, material: CredentialMaterial) -> CredentialRecord {
    CredentialRecord::new(id, n(name), material, origins(name), Source::DirectEntry).unwrap()
}

/// Writes version 2 of `target` under its own record ID, as a rotating refresh rewrites an account record.
fn update_target(setup: &Setup, fs: &FaultFs, vault: &mut Vault) -> Result<(), VaultError> {
    let id = vault.record_id_of(&n("target")).unwrap();
    let record = record_under(id, "target", material("target", 2));
    vault.update_in_place(&setup.lock, fs, id, record).map(|_| ())
}

fn remove_target(setup: &Setup, fs: &FaultFs, vault: &mut Vault) -> Result<(), VaultError> {
    vault.remove(&setup.lock, fs, &n("target")).map(|_| ())
}

/// Each operation, with the state it starts from and the state it commits.
fn operations() -> [(&'static str, Op, State, State); 4] {
    let old = expected(&[("keep", 1), ("target", 1)]);
    [
        (
            "add",
            add_fresh as Op,
            old.clone(),
            expected(&[("fresh", 1), ("keep", 1), ("target", 1)]),
        ),
        ("replace", replace_target, old.clone(), expected(&[("keep", 1), ("target", 2)])),
        (
            "update in place",
            update_target,
            old.clone(),
            expected(&[("keep", 1), ("target", 2)]),
        ),
        ("remove", remove_target, old, expected(&[("keep", 1)])),
    ]
}

#[test]
fn add_replace_and_remove_work_end_to_end_on_disk() {
    let setup = Setup::new("write-e2e");
    let fs = OsFs;
    let mut vault = Vault::create(&setup.lock, &fs, identity()).unwrap();
    let (fx_v1, _) = setup.add(&fs, &mut vault, "fx_key", 1).unwrap();
    setup.add(&fs, &mut vault, "brave", 1).unwrap();
    let (opened, _) = setup.open(&fs).unwrap();
    assert_eq!(state(&opened), expected(&[("brave", 1), ("fx_key", 1)]));

    let fx_v1_path = setup.record_path(&vault, fx_v1);
    let (fx_v2, report) = setup.replace(&fs, &mut vault, "fx_key", 2).unwrap();
    assert_eq!(report, WriteReport::default());
    assert_ne!(fx_v1, fx_v2);
    assert!(!fx_v1_path.exists() && setup.record_path(&vault, fx_v2).exists());
    assert_eq!(vault.remove(&setup.lock, &fs, &n("brave")).unwrap(), WriteReport::default());

    let (opened, report) = setup.open(&fs).unwrap();
    assert_eq!(report, OpenReport::default());
    assert_eq!(state(&opened), expected(&[("fx_key", 2)]));
    assert_eq!(state(&vault), state(&opened));
    assert_eq!(opened.manifest(), vault.manifest());
    assert_eq!(opened.manifest().state_generation(), StateGeneration::new(5).unwrap());
    let on_disk: BTreeSet<String> = fs
        .list_dir(setup.dir.path())
        .unwrap()
        .into_iter()
        .map(|f| f.into_string().unwrap())
        .collect();
    let wanted: BTreeSet<String> = ["lock", "manifest.age", indexed_file(&vault, fx_v2).as_str()]
        .map(str::to_owned)
        .into();
    assert_eq!(on_disk, wanted);
}

#[test]
fn an_update_in_place_keeps_the_record_id_writes_a_new_file_and_removes_the_old_after_the_commit() {
    let setup = Setup::new("write-update");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let id = vault.record_id_of(&n("target")).unwrap();
    let old = indexed_file(&vault, id);
    let generation = vault.manifest().state_generation().get();
    let calls = fs.trace().len();

    update_target(&setup, &fs, &mut vault).unwrap();

    assert_eq!(vault.manifest().state_generation().get(), generation + 1);
    assert_eq!(vault.record(&n("target")).map(CredentialRecord::id), Some(id));
    assert_eq!(state(&vault), expected(&[("keep", 1), ("target", 2)]));
    let new = indexed_file(&vault, id);
    assert_ne!(new, old);
    assert_eq!(StateFileName::record_parts(new.as_str()).map(|(file_id, _)| file_id), Some(id));
    let changes: Vec<_> = mutations(&fs, calls)
        .into_iter()
        .filter(|call| call.op() != FsOp::CreatePrivate)
        .collect();
    let commit = setup.commit_index(&changes);
    assert!(
        matches!(&changes[..commit], [FsCall::Rename { to, .. }] if *to == setup.path(&new)),
        "{changes:?}"
    );
    assert_eq!(&changes[commit + 1..], [FsCall::RemoveFile(setup.path(&old))]);
    assert_eq!(fs.contents(&setup.path(&old)), None);
    let (opened, report) = setup.open(&fs).unwrap();
    assert_eq!(report, OpenReport::default());
    assert_eq!(state(&opened), expected(&[("keep", 1), ("target", 2)]));
    assert_eq!(opened.record_id_of(&n("target")), Some(id));
}

/// A secret of `len` bytes that starts with [`secret`].
fn long_secret(len: usize) -> String {
    let start = secret("big");
    format!("{start}{}", "x".repeat(len - start.len()))
}

fn long_key(len: usize) -> CredentialMaterial {
    CredentialMaterial::Static {
        key: long_secret(len).into(),
    }
}

/// Checks that `write` is refused as too large before any filesystem call, with an error that holds nothing but its fixed
/// message, and that the state directory, the vault in memory and what a fresh open loads are all unchanged.
fn assert_too_large(setup: &Setup, fs: &FaultFs, vault: &mut Vault, write: impl FnOnce(&mut Vault) -> Result<(), VaultError>) {
    let on_disk = || (fs.list_dir(setup.dir.path()).unwrap(), fs.contents(&setup.manifest_path()));
    let (held, files) = (snapshot(vault), on_disk());
    let calls = fs.trace().len();

    let error = write(vault).unwrap_err();

    assert_eq!(fs.trace().len(), calls);
    assert_eq!(format!("{error:?}"), "RecordTooLarge");
    assert_eq!(
        error.to_string(),
        "the credential record is too large to store: sealed, it is over 64 KiB"
    );
    assert_eq!((on_disk(), snapshot(vault)), (files, held.clone()));
    let (opened, report) = setup.open(fs).unwrap();
    assert_eq!((snapshot(&opened), report), (held, OpenReport::default()));
}

#[test]
fn adding_a_64_kib_static_key_is_refused_and_writes_nothing() {
    let setup = Setup::new("write-large-static");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    assert_too_large(&setup, &fs, &mut vault, |vault| {
        let added = vault.add(&setup.lock, &fs, n("big"), long_key(64 * 1024), origins("big"));
        added.map(|_| ())
    });
}

#[test]
fn adding_a_large_basic_username_and_password_is_refused_and_writes_nothing() {
    let setup = Setup::new("write-large-basic");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    // Each fits in a record on its own.
    let material = CredentialMaterial::Basic {
        username: long_secret(40 * 1024).into(),
        password: long_secret(40 * 1024).into(),
    };
    assert_too_large(&setup, &fs, &mut vault, |vault| {
        vault.add(&setup.lock, &fs, n("big"), material, origins("big")).map(|_| ())
    });
}

#[test]
fn replacing_a_healthy_record_with_one_too_large_is_refused_and_the_old_record_still_loads() {
    let setup = Setup::new("write-large-replace");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let id = vault.record_id_of(&n("keep")).unwrap();

    assert_too_large(&setup, &fs, &mut vault, |vault| {
        let replaced = vault.replace(&setup.lock, &fs, n("keep"), long_key(64 * 1024), origins("keep"));
        replaced.map(|_| ())
    });

    let (opened, _) = setup.open(&fs).unwrap();
    assert_eq!(opened.record(&n("keep")).map(CredentialRecord::id), Some(id));
    assert_eq!(state(&opened)["keep"], key("keep", 1));
}

#[test]
fn an_update_in_place_too_large_is_refused_and_the_old_record_still_loads() {
    let setup = Setup::new("write-large-update");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let scopes: BTreeSet<Scope> = (0..114).map(|i| n(&format!("{i:03}{}", "s".repeat(500)))).collect();
    let held = account_with_scopes(&key("big", 1), scopes.clone());
    let (id, _) = vault.add(&setup.lock, &fs, n("big"), held, origins("big")).unwrap();

    let rotated = record_under(id, "big", account_with_scopes(&long_secret(MAX_SECRET_LEN), scopes));
    assert_too_large(&setup, &fs, &mut vault, |vault| {
        vault.update_in_place(&setup.lock, &fs, id, rotated).map(|_| ())
    });
}

#[test]
fn a_record_sealed_to_exactly_the_limit_is_written_and_loads_as_healthy() {
    let setup = Setup::new("write-at-limit");
    let limit = usize::try_from(MAX_RECORD_FILE_LEN).unwrap();
    let sealed_len = |key| sealed(&record_under(RecordId::new_random(), "big", long_key(key))).len();
    // `age` adds a random number of bytes to each file, so the key is sized by the median overhead, and its record is
    // added to fresh vaults until one file's length is exactly the limit. No file written on the way may be longer.
    let mut overheads: Vec<usize> = (0..101).map(|_| sealed_len(60_000) - 60_000).collect();
    overheads.sort_unstable();
    let key = limit - overheads[50];

    let at_limit = (0..10_000).find_map(|_| {
        let (fs, mut vault) = setup.seeded(&[]);
        let added = vault.add(&setup.lock, &fs, n("big"), long_key(key), origins("big"));
        let (id, _) = added.inspect_err(|e| assert_eq!(*e, VaultError::RecordTooLarge)).ok()?;
        let len = fs.contents(&setup.record_path(&vault, id)).unwrap().len();
        assert!(len <= limit, "{len}");
        (len == limit).then_some((fs, vault))
    });

    let (fs, vault) = at_limit.expect("one seal in thousands has the median overhead");
    let (opened, report) = setup.open(&fs).unwrap();
    assert_eq!((snapshot(&opened), report), (snapshot(&vault), OpenReport::default()));
    assert_eq!(state(&opened)["big"].len(), key);
}

#[test]
fn create_writes_an_empty_manifest_at_the_first_state_generation() {
    let setup = Setup::new("write-create");
    let fs = FaultFs::new();
    let vault = Vault::create(&setup.lock, &fs, identity()).unwrap();
    let manifest = vault.manifest();
    assert_eq!(
        (manifest.state_generation(), manifest.peer_generation(), manifest.entries().len()),
        (StateGeneration::FIRST, None, 0)
    );
    fs.crash();
    let (opened, report) = setup.open(&fs).unwrap();
    assert_eq!((opened.manifest(), report), (vault.manifest(), OpenReport::default()));
}

#[test]
fn create_refuses_a_state_directory_with_a_manifest_or_record_files() {
    let setup = Setup::new("write-create-existing");
    let (fs, _) = setup.seeded(&[]);
    assert_eq!(
        Vault::create(&setup.lock, &fs, identity()).unwrap_err(),
        VaultError::AlreadyInitialized
    );

    let stray = record("stray");
    let fs = FaultFs::new().with_durable_file(&setup.path(&file_of(&stray, &sealed(&stray))), &sealed(&stray));
    let damage = SharedStateDamage::MissingWithRecords;
    let refused = VaultError::SharedStateDamaged {
        file: StateFileName::manifest(),
        damage,
    };
    assert_eq!(Vault::create(&setup.lock, &fs, identity()).unwrap_err(), refused);
    assert!(fs.trace().iter().all(|call| call.op() == FsOp::ListDir), "{:?}", fs.trace());
}

#[test]
fn create_refuses_a_state_directory_with_leftover_approval_state() {
    let setup = Setup::new("write-create-approval");
    let approval = setup.dir.path().join(StateFileName::approval_state().as_str());
    let fs = FaultFs::new().with_durable_file(&approval, b"leftover");
    let refused = VaultError::SharedStateDamaged {
        file: StateFileName::manifest(),
        damage: SharedStateDamage::MissingWithApprovalState,
    };
    assert_eq!(Vault::create(&setup.lock, &fs, identity()).unwrap_err(), refused);
    assert!(fs.trace().iter().all(|call| call.op() == FsOp::ListDir), "{:?}", fs.trace());
}

#[test]
fn adding_an_existing_name_fails_and_touches_no_file() {
    let setup = Setup::new("write-name-taken");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let before = (fs.trace().len(), snapshot(&vault));
    assert_eq!(
        setup.add(&fs, &mut vault, "target", 2).unwrap_err(),
        VaultError::NameTaken(n("target"))
    );
    assert_eq!((fs.trace().len(), snapshot(&vault)), before);
}

#[test]
fn a_damaged_name_is_taken_and_replace_repairs_it() {
    let setup = Setup::new("write-repair");
    let (fs, vault) = setup.seeded(&SEEDED);
    let target = vault.record_id_of(&n("target")).unwrap();
    fs.remove_file(&setup.record_path(&vault, target)).unwrap();
    let (mut vault, report) = setup.open(&fs).unwrap();
    assert_eq!(report.damaged().get(&n("target")), Some(&RecordDamage::Missing));

    assert_eq!(
        setup.add(&fs, &mut vault, "target", 2).unwrap_err(),
        VaultError::NameTaken(n("target"))
    );
    let (repaired, report) = setup.replace(&fs, &mut vault, "target", 2).unwrap();
    assert_eq!(report, WriteReport::default());
    assert_ne!(repaired, target);
    let (opened, report) = setup.open(&fs).unwrap();
    assert_eq!(report, OpenReport::default());
    assert_eq!(state(&opened), expected(&[("keep", 1), ("target", 2)]));
}

#[test]
fn replace_and_remove_refuse_an_unknown_name_and_touch_no_file() {
    let setup = Setup::new("write-unknown");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let before = (fs.trace().len(), snapshot(&vault));
    assert_eq!(
        setup.replace(&fs, &mut vault, "venice", 1).unwrap_err(),
        VaultError::UnknownName(n("venice"))
    );
    assert_eq!(
        vault.remove(&setup.lock, &fs, &n("venice")).unwrap_err(),
        VaultError::UnknownName(n("venice"))
    );
    assert_eq!((fs.trace().len(), snapshot(&vault)), before);
}

/// Runs an update in place of `target` that must be refused with `refused`, checking it touched no file and left
/// memory as it was.
fn assert_update_refused(setup: &Setup, fs: &FaultFs, vault: &mut Vault, id: RecordId, record: CredentialRecord, refused: VaultError) {
    let before = (fs.trace().len(), snapshot(vault));
    assert_eq!(vault.update_in_place(&setup.lock, fs, id, record).unwrap_err(), refused);
    assert_eq!((fs.trace().len(), snapshot(vault)), before);
}

#[test]
fn an_update_in_place_refuses_an_unknown_record_id_and_touches_no_file() {
    let setup = Setup::new("write-update-unknown");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let unknown = RecordId::new_random();
    let record = record_under(unknown, "target", material("target", 2));
    assert_update_refused(&setup, &fs, &mut vault, unknown, record, VaultError::UnknownRecord(unknown));
}

#[test]
fn an_update_in_place_refuses_a_damaged_record_and_touches_no_file() {
    let setup = Setup::new("write-update-damaged");
    let (fs, vault) = setup.seeded(&SEEDED);
    let id = vault.record_id_of(&n("target")).unwrap();
    fs.remove_file(&setup.record_path(&vault, id)).unwrap();
    let (mut vault, _) = setup.open(&fs).unwrap();
    let record = record_under(id, "target", material("target", 2));
    assert_update_refused(&setup, &fs, &mut vault, id, record, VaultError::RecordDamaged(n("target")));
}

#[test]
fn an_update_in_place_refuses_a_record_under_another_id_and_touches_no_file() {
    let setup = Setup::new("write-update-id");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let id = vault.record_id_of(&n("target")).unwrap();
    let keep = vault.record_id_of(&n("keep")).unwrap();
    let other = RecordId::new_random();
    [other, keep].into_iter().for_each(|found| {
        let record = record_under(found, "target", material("target", 2));
        let refused = VaultError::RecordIdChanged { expected: id, found };
        assert_update_refused(&setup, &fs, &mut vault, id, record, refused);
    });
}

#[test]
fn an_update_in_place_refuses_a_record_under_another_name_and_touches_no_file() {
    let setup = Setup::new("write-update-name");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let id = vault.record_id_of(&n("target")).unwrap();
    ["keep", "renamed"].into_iter().for_each(|name| {
        let record = record_under(id, name, material(name, 2));
        let refused = VaultError::RecordNameChanged {
            id,
            expected: n("target"),
            found: n(name),
        };
        assert_update_refused(&setup, &fs, &mut vault, id, record, refused);
    });
}

/// Checks that an update in place of `name`, held with the material `held` builds, is refused for `kind` before any file
/// is touched, even when it writes the same material again.
fn assert_kind_refused(label: &str, name: &str, held: impl Fn() -> CredentialMaterial, kind: CredentialKind) {
    let setup = Setup::new(label);
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let (id, _) = vault.add(&setup.lock, &fs, n(name), held(), origins(name)).unwrap();
    let refused = VaultError::KindNotInPlace { id, kind };
    assert_update_refused(&setup, &fs, &mut vault, id, record_under(id, name, held()), refused);
}

#[test]
fn an_update_in_place_refuses_a_static_record_and_touches_no_file() {
    assert_kind_refused("write-update-static", "fx_key", || material("fx_key", 1), CredentialKind::Static);
}

#[test]
fn an_update_in_place_refuses_a_basic_record_and_touches_no_file() {
    let basic = || CredentialMaterial::Basic {
        username: "long-username".into(),
        password: "long-password".into(),
    };
    assert_kind_refused("write-update-basic", "smtp", basic, CredentialKind::Basic);
}

#[test]
fn an_update_in_place_refuses_a_change_of_kind_and_touches_no_file() {
    let setup = Setup::new("write-update-kind");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let id = vault.record_id_of(&n("target")).unwrap();
    let basic = CredentialMaterial::Basic {
        username: "long-username".into(),
        password: "long-password".into(),
    };
    let refused = VaultError::RecordKindChanged {
        id,
        expected: CredentialKind::OAuthRefresh,
        found: CredentialKind::Basic,
    };
    assert_update_refused(&setup, &fs, &mut vault, id, record_under(id, "target", basic), refused);
}

#[test]
fn an_update_in_place_refuses_other_or_wider_origins_and_touches_no_file() {
    let setup = Setup::new("write-update-origins");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let id = vault.record_id_of(&n("target")).unwrap();
    let other = origins("elsewhere");
    let wider = PermittedOrigins::new(origins("target").as_set().union(other.as_set()).cloned().collect()).unwrap();
    [other, wider].into_iter().for_each(|origins| {
        let record = CredentialRecord::new(id, n("target"), material("target", 2), origins, Source::DirectEntry).unwrap();
        assert_update_refused(&setup, &fs, &mut vault, id, record, VaultError::RecordOriginsChanged { id });
    });
}

#[test]
fn a_crash_at_each_point_of_an_update_in_place_opens_the_old_or_the_new_record_under_the_same_id() {
    let setup = Setup::new("write-update-crash");
    let trace = setup.op_trace(update_target);
    let commit = setup.commit_index(&trace);
    let record_rename = trace[..commit].iter().rposition(|call| call.op() == FsOp::Rename).unwrap();
    let removal = trace.iter().rposition(|call| call.op() == FsOp::RemoveFile).unwrap();
    // A step is durable once the directory fsync after it returns.
    let synced = |i: usize| i + 2 + trace[i + 1..].iter().position(|call| call.op() == FsOp::SyncDir).unwrap();
    let (old, new) = (expected(&[("keep", 1), ("target", 1)]), expected(&[("keep", 1), ("target", 2)]));
    // Before the new file, after it, after the manifest commit, and after the old file's removal.
    [0, synced(record_rename), synced(commit), synced(removal)]
        .into_iter()
        .for_each(|k| {
            let context = format!("power cut after {k} calls");
            let (fs, mut vault) = setup.seeded(&SEEDED);
            let id = vault.record_id_of(&n("target")).unwrap();
            fs.cut_power_after(fs.trace().len() + k);
            let result = update_target(&setup, &fs, &mut vault);
            fs.crash();
            let (reopened, _) = setup.open(&fs).unwrap();
            assert_eq!(reopened.record(&n("target")).map(CredentialRecord::id), Some(id), "{context}");
            let state = setup.reopen_whole(&fs, &context);
            let wanted = match k > commit {
                true => &new,
                false => &old,
            };
            assert_eq!(&state, wanted, "{context}");
            assert!(result.is_err() || state == new, "{context}: an update that returned Ok was lost");
        });
}

#[test]
fn invalid_material_touches_no_file() {
    let setup = Setup::new("write-invalid");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let before = (fs.trace().len(), snapshot(&vault));
    let material = CredentialMaterial::Basic {
        username: "a:b".into(),
        password: "p".into(),
    };
    let error = vault.add(&setup.lock, &fs, n("basic"), material, origins("basic")).unwrap_err();
    assert!(matches!(error, VaultError::InvalidMaterial(_)), "{error}");
    assert_eq!((fs.trace().len(), snapshot(&vault)), before);
}

#[test]
fn a_write_first_removes_unindexed_files_and_reports_them() {
    let setup = Setup::new("write-unindexed");
    let (fs, _) = setup.seeded(&SEEDED);
    let planted = record("planted");
    let file = file_of(&planted, &sealed(&planted));
    let fs = fs.with_durable_file(&setup.path(&file), &sealed(&planted));
    let (mut vault, report) = setup.open(&fs).unwrap();
    assert_eq!(report.unindexed(), &[file.clone()].into());

    let (written, events) = capture_logs(|| setup.add(&fs, &mut vault, "fresh", 1));
    let (_, written) = written.unwrap();
    assert_eq!(written.removed_unindexed(), &[file.clone()].into());
    assert_eq!(fs.contents(&setup.path(&file)), None);
    // The service emits the audit event from the report; the store logs nothing.
    assert!(events.is_empty(), "{events:?}");
    let (_, report) = setup.open(&fs).unwrap();
    assert_eq!(report, OpenReport::default());
}

#[test]
fn a_failed_write_still_records_the_unindexed_files_it_removed() {
    let setup = Setup::new("write-unindexed-failed");
    let (fs, _) = setup.seeded(&SEEDED);
    let planted = record("planted");
    let file = file_of(&planted, &sealed(&planted));
    let fs = fs.with_durable_file(&setup.path(&file), &sealed(&planted));
    let (mut vault, _) = setup.open(&fs).unwrap();

    // The removal succeeds; the new record file's rename is the first rename after it.
    fs.fail_first(FsOp::Rename, io::ErrorKind::PermissionDenied);
    let (written, events) = capture_logs(|| setup.add(&fs, &mut vault, "fresh", 1));
    assert!(written.is_err());
    assert_eq!(fs.contents(&setup.path(&file)), None);
    let removed: Vec<_> = events.iter().filter(|e| e.field("file") == file.as_str()).collect();
    assert_eq!(
        (removed.len(), removed[0].level, removed[0].field("file")),
        (1, Level::WARN, file.as_str())
    );
}

#[test]
fn a_superseded_file_that_cannot_be_removed_is_reported_and_removed_by_the_next_write() {
    let setup = Setup::new("write-left");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let old = indexed_file(&vault, vault.record_id_of(&n("target")).unwrap());
    fs.fail_first(FsOp::RemoveFile, io::ErrorKind::PermissionDenied);
    let (written, events) = capture_logs(|| setup.replace(&fs, &mut vault, "target", 2));
    let (_, written) = written.unwrap();
    assert_eq!(written.left_unindexed(), Some(&old));
    assert_eq!(
        written.left_unindexed_error_kind().map(ErrorKindLabel::as_str),
        Some("permission_denied")
    );
    assert_eq!(state(&vault), expected(&[("keep", 1), ("target", 2)]));
    assert!(events.is_empty(), "{events:?}");

    let (_, next) = setup.add(&fs, &mut vault, "fresh", 1).unwrap();
    assert_eq!(next.removed_unindexed(), &[old].into());
    let (_, report) = setup.open(&fs).unwrap();
    assert_eq!(report, OpenReport::default());
}

#[test]
fn an_uncertain_commit_leaves_memory_unchanged_and_blocks_writes_until_reopen() {
    let setup = Setup::new("write-uncertain");
    operations().into_iter().for_each(|(label, op, old, new)| {
        let trace = setup.op_trace(op);
        let sync = setup.commit_index(&trace) + 1;
        assert_eq!(trace[sync].op(), FsOp::SyncDir, "{label}");

        let (fs, mut vault) = setup.seeded(&SEEDED);
        let before = snapshot(&vault);
        fs.fail_call(fs.trace().len() + sync, io::ErrorKind::StorageFull);
        let (result, events) = capture_logs(|| op(&setup, &fs, &mut vault));
        assert!(
            matches!(
                result,
                Err(VaultError::CommitUncertain(WriteError::Io {
                    step: WriteStep::SyncDir,
                    ..
                }))
            ),
            "{label}"
        );
        assert!(events.is_empty(), "{label}: {events:?}");
        assert_eq!(snapshot(&vault), (before.0, old), "{label}");
        let calls = fs.trace().len();
        assert_eq!(
            setup.add(&fs, &mut vault, "other", 1).unwrap_err(),
            VaultError::ReopenRequired,
            "{label}"
        );
        assert_eq!(mutations(&fs, calls), [], "{label}");
        // The rename happened, so a reopen without a crash sees the new vault.
        assert_eq!(setup.reopen_whole(&fs, label), new, "{label}");
    });
}

#[test]
fn a_failure_at_every_step_leaves_the_old_or_the_new_vault() {
    let setup = Setup::new("write-faults");
    operations().into_iter().for_each(|(label, op, old, new)| {
        (0..setup.op_trace(op).len()).for_each(|i| {
            let context = format!("{label}, fault at call {i}");
            let (fs, mut vault) = setup.seeded(&SEEDED);
            let before = snapshot(&vault);
            fs.fail_call(fs.trace().len() + i, io::ErrorKind::StorageFull);
            let result = op(&setup, &fs, &mut vault);
            let on_disk = match &result {
                Ok(()) => {
                    assert_eq!(state(&vault), new, "{context}");
                    &new
                }
                Err(VaultError::CommitUncertain(_)) => {
                    assert_eq!(snapshot(&vault), (before.0.clone(), old.clone()), "{context}");
                    &new
                }
                Err(_) => {
                    assert_eq!(snapshot(&vault), before, "{context}");
                    &old
                }
            };
            let (reopened, _) = setup.open(&fs).unwrap();
            assert_eq!(&state(&reopened), on_disk, "{context}");
            fs.crash();
            let after_crash = setup.reopen_whole(&fs, &context);
            assert!(after_crash == old || after_crash == new, "{context}: {after_crash:?}");
        });
    });
}

#[test]
fn a_crash_at_every_point_leaves_the_old_or_the_new_vault() {
    let setup = Setup::new("write-crash");
    operations().into_iter().for_each(|(label, op, old, new)| {
        (0..=setup.op_trace(op).len()).for_each(|k| {
            let context = format!("{label}, power cut after {k} calls");
            let (fs, mut vault) = setup.seeded(&SEEDED);
            fs.cut_power_after(fs.trace().len() + k);
            let result = op(&setup, &fs, &mut vault);
            fs.crash();
            let state = setup.reopen_whole(&fs, &context);
            assert!(state == old || state == new, "{context}: {state:?}");
            assert!(result.is_err() || state == new, "{context}: a write that returned Ok was lost");
        });
    });
}

#[test]
fn a_crash_during_create_or_the_first_add_never_loses_the_manifest() {
    let setup = Setup::new("write-create-crash");
    let run = |fs: &FaultFs| Vault::create(&setup.lock, fs, identity()).and_then(|mut vault| setup.add(fs, &mut vault, "fx_key", 1));
    let len = {
        let fs = FaultFs::new();
        run(&fs).unwrap();
        fs.trace().len()
    };
    (0..=len).for_each(|k| {
        let context = format!("power cut after {k} calls");
        let fs = FaultFs::new();
        fs.cut_power_after(k);
        let result = run(&fs);
        fs.crash();
        match setup.open(&fs) {
            Err(VaultError::NotInitialized) => assert!(result.is_err(), "{context}"),
            Ok(_) => {
                let state = setup.reopen_whole(&fs, &context);
                assert!(state.is_empty() || state == expected(&[("fx_key", 1)]), "{context}: {state:?}");
                assert!(result.is_err() || !state.is_empty(), "{context}: an add that returned Ok was lost");
            }
            Err(other) => panic!("{context}: {other}"),
        }
    });
}

#[test]
fn record_files_are_written_before_the_commit_and_removed_after_it() {
    let setup = Setup::new("write-order");
    operations().into_iter().for_each(|(label, op, _, _)| {
        let trace = setup.op_trace(op);
        let commit = setup.commit_index(&trace);
        trace.iter().enumerate().for_each(|(i, call)| match call {
            FsCall::Rename { .. } => assert!(i <= commit, "{label}: a file was renamed into place after the commit"),
            FsCall::RemoveFile(_) => assert!(i > commit, "{label}: a file was removed before the commit"),
            _ => {}
        });
    });
}

#[test]
fn a_stale_vault_on_the_same_lock_removes_no_record_file() {
    let setup = Setup::new("write-stale");
    let (fs, mut current) = setup.seeded(&SEEDED);
    let (mut stale, _) = setup.open(&fs).unwrap();
    let (fresh, _) = setup.add(&fs, &mut current, "fresh", 1).unwrap();

    // The stale vault's manifest does not list `fresh`, so without the disk check its cleanup would remove it.
    let calls = fs.trace().len();
    assert_eq!(setup.add(&fs, &mut stale, "other", 1).unwrap_err(), VaultError::ReopenRequired);
    assert_eq!(setup.replace(&fs, &mut stale, "target", 2).unwrap_err(), VaultError::ReopenRequired);
    assert_eq!(stale.remove(&setup.lock, &fs, &n("keep")).unwrap_err(), VaultError::ReopenRequired);
    assert_eq!(mutations(&fs, calls), []);
    assert!(fs.contents(&setup.record_path(&current, fresh)).is_some());
    let (opened, report) = setup.open(&fs).unwrap();
    assert_eq!(report, OpenReport::default());
    assert_eq!(state(&opened), expected(&[("fresh", 1), ("keep", 1), ("target", 1)]));
}

#[test]
fn a_write_refuses_when_the_disk_manifest_is_gone_or_damaged() {
    let setup = Setup::new("write-disk-manifest");
    let manifest = StateFileName::manifest();
    [true, false].into_iter().for_each(|gone| {
        let (fs, mut vault) = setup.seeded(&SEEDED);
        match gone {
            true => durable_remove(&setup.lock, &fs, &manifest).unwrap(),
            false => {
                let mut bytes = fs.contents(&setup.manifest_path()).unwrap();
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
                durable_replace(&setup.lock, &fs, &manifest, &bytes).unwrap();
            }
        }
        let calls = fs.trace().len();
        assert_eq!(
            setup.add(&fs, &mut vault, "fresh", 1).unwrap_err(),
            VaultError::ReopenRequired,
            "gone: {gone}"
        );
        assert_eq!(mutations(&fs, calls), [], "gone: {gone}");
    });
}

#[test]
fn a_vault_given_another_directorys_lock_touches_no_file() {
    let (ours, theirs) = (Setup::new("write-dir-ours"), Setup::new("write-dir-theirs"));
    let fs = FaultFs::new();
    let mut vault = Vault::create(&ours.lock, &fs, identity()).unwrap();
    let mut other = Vault::create(&theirs.lock, &fs, identity()).unwrap();
    let (theirs_keep, _) = theirs.add(&fs, &mut other, "keep", 1).unwrap();

    let calls = fs.trace().len();
    let wrong = VaultError::WrongStateDir {
        vault_dir: ours.dir.path().to_path_buf(),
        lock_dir: theirs.dir.path().to_path_buf(),
    };
    // `theirs` is the Setup whose lock is passed; `ours` built the vault.
    assert_eq!(theirs.add(&fs, &mut vault, "fresh", 1).unwrap_err(), wrong);
    assert_eq!(theirs.replace(&fs, &mut vault, "keep", 2).unwrap_err(), wrong);
    assert_eq!(vault.remove(&theirs.lock, &fs, &n("keep")).unwrap_err(), wrong);
    assert_eq!(fs.trace().len(), calls);
    assert!(fs.contents(&theirs.record_path(&other, theirs_keep)).is_some());
    assert!(wrong.to_string().contains(&theirs.dir.path().display().to_string()), "{wrong}");
}

#[test]
fn a_short_secret_is_reported_with_its_field_and_length_and_not_logged() {
    let setup = Setup::new("write-short-secret");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let short = CredentialMaterial::Static { key: "q7z".into() };
    let (added, events) = capture_logs(|| vault.add(&setup.lock, &fs, n("stripe"), short, origins("stripe")));
    let (_, report) = added.unwrap();
    assert_eq!(
        report.short_secrets(),
        [ShortSecret {
            field: SecretField::Key,
            len: 3
        }]
    );
    assert!(events.is_empty(), "{events:?}");
    assert!(!format!("{report:?}").contains("q7z"), "{report:?}");

    let password = CredentialMaterial::Basic {
        username: "long-username".into(),
        password: "z9q".into(),
    };
    let (replaced, events) = capture_logs(|| vault.replace(&setup.lock, &fs, n("stripe"), password, origins("stripe")));
    let (_, report) = replaced.unwrap();
    assert_eq!(
        report.short_secrets(),
        [ShortSecret {
            field: SecretField::Password,
            len: 3
        }]
    );
    assert!(events.is_empty(), "{events:?}");
    assert!(!format!("{report:?}").contains("z9q"), "{report:?}");
}

#[test]
fn a_long_secret_reports_no_short_secret() {
    let setup = Setup::new("write-long-secret");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let (added, events) = capture_logs(|| setup.add(&fs, &mut vault, "fx_key", 1));
    let (_, report) = added.unwrap();
    assert!(report.short_secrets().is_empty() && events.is_empty(), "{report:?} {events:?}");
}

/// The state generation and peer generation the vault's manifest was written at.
fn manifest_generations(vault: &Vault) -> (u64, Option<u64>) {
    let manifest = vault.manifest();
    (
        manifest.state_generation().get(),
        manifest.peer_generation().map(StateGeneration::get),
    )
}

/// The state generation and peer generation the approval state was written at.
fn approval_generations(state: &ApprovalState) -> (u64, Option<u64>) {
    (state.state_generation().get(), Some(state.peer_generation().get()))
}

fn approver() -> PinnedApprover {
    PinnedApprover::from_seed(1)
}

/// Durably writes `state` as the approval state at any state generation, which only a test can do.
fn plant_approval(setup: &Setup, fs: &impl StoreFs, state: &ApprovalState) {
    durable_replace(
        &setup.lock,
        fs,
        &StateFileName::approval_state(),
        &seal_approval_state(&identity(), state).unwrap(),
    )
    .unwrap();
}

#[test]
fn interleaved_vault_and_approval_writes_take_one_state_generation_each_and_name_their_peer() {
    let setup = Setup::new("write-generations");
    let fs = FaultFs::new();
    let mut vault = Vault::create(&setup.lock, &fs, identity()).unwrap();
    let mut seen = vec![manifest_generations(&vault)];
    let mut approval = ApprovalState::create(&setup.lock, &fs, &identity(), approver()).unwrap();
    seen.push(approval_generations(&approval));
    setup.add(&fs, &mut vault, "fx_key", 1).unwrap();
    seen.push(manifest_generations(&vault));
    let version = approval.reserve(&setup.lock, &fs, &identity()).unwrap();
    seen.push(approval_generations(&approval));
    approval
        .commit(&setup.lock, &fs, &identity(), version, crate::ConfigDigest::of(b"config"))
        .unwrap();
    seen.push(approval_generations(&approval));
    setup.add(&fs, &mut vault, "brave", 1).unwrap();
    seen.push(manifest_generations(&vault));

    // 1 to 6 with no gaps; each peer is the other file's latest write before it.
    let expected = [(1, None), (2, Some(1)), (3, Some(2)), (4, Some(3)), (5, Some(3)), (6, Some(5))];
    assert_eq!(seen, expected);
    fs.crash();
    let (reopened, _) = setup.open(&fs).unwrap();
    let reloaded = ApprovalState::load(&setup.lock, &fs, &identity(), vault.manifest().vault_id()).unwrap();
    assert_eq!((reopened.manifest(), &reloaded), (vault.manifest(), &approval));
    // An opened vault loads the same approval state with the identity it now owns.
    assert_eq!(reopened.load_approval_state(&setup.lock, &fs).unwrap(), approval);
}

/// The vault never sees the approval state's writes in memory, so each write reads it from disk: once it exists, a
/// manifest can neither record no peer nor take the approval state's state generation.
#[test]
fn a_vault_write_records_the_approval_state_on_disk_as_its_peer() {
    let setup = Setup::new("write-generation-peer");
    let fs = FaultFs::new();
    let mut vault = Vault::create(&setup.lock, &fs, identity()).unwrap();
    let mut approval = ApprovalState::create(&setup.lock, &fs, &identity(), approver()).unwrap();
    setup.add(&fs, &mut vault, "fx_key", 1).unwrap();
    assert_eq!(manifest_generations(&vault), (3, Some(2)));
    (0..2).for_each(|_| {
        approval.reserve(&setup.lock, &fs, &identity()).unwrap();
    });
    setup.replace(&fs, &mut vault, "fx_key", 2).unwrap();
    assert_eq!(
        (manifest_generations(&vault), approval_generations(&approval)),
        ((6, Some(5)), (5, Some(3)))
    );
    vault.remove(&setup.lock, &fs, &n("fx_key")).unwrap();
    assert_eq!(manifest_generations(&vault), (7, Some(5)));
}

/// A label, a way to break the approval state, and the damage a vault write reports for it.
type ApprovalBreak<'a> = (&'a str, &'a dyn Fn(&FaultFs), ApprovalStateError);

#[test]
fn a_damaged_or_foreign_approval_state_refuses_every_vault_write_and_touches_no_file() {
    let setup = Setup::new("write-generation-damaged-peer");
    let approval_path = setup.path(&StateFileName::approval_state());
    let foreign = |fs: &FaultFs| {
        let other = Setup::new("write-generation-foreign-vault");
        let other_fs = FaultFs::new();
        Vault::create(&other.lock, &other_fs, identity()).unwrap();
        ApprovalState::create(&other.lock, &other_fs, &identity(), approver()).unwrap();
        let bytes = other_fs.contents(&other.path(&StateFileName::approval_state())).unwrap();
        durable_replace(&setup.lock, fs, &StateFileName::approval_state(), &bytes).unwrap();
    };
    let flip = |fs: &FaultFs| {
        let mut bytes = fs.contents(&approval_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        durable_replace(&setup.lock, fs, &StateFileName::approval_state(), &bytes).unwrap();
    };
    let breaks: [ApprovalBreak<'_>; 2] = [
        ("damaged", &flip, ApprovalStateError::Damaged),
        ("foreign", &foreign, ApprovalStateError::VaultIdMismatch),
    ];
    breaks.into_iter().for_each(|(label, break_approval, damage)| {
        let (fs, mut vault) = setup.seeded(&SEEDED);
        ApprovalState::create(&setup.lock, &fs, &identity(), approver()).unwrap();
        break_approval(&fs);
        let refused = VaultError::SharedStateDamaged {
            file: StateFileName::approval_state(),
            damage: SharedStateDamage::ApprovalState(damage),
        };
        let (calls, before) = (fs.trace().len(), snapshot(&vault));
        assert_eq!(setup.add(&fs, &mut vault, "fresh", 1).unwrap_err(), refused, "{label}");
        assert_eq!(setup.replace(&fs, &mut vault, "target", 2).unwrap_err(), refused, "{label}");
        assert_eq!(vault.remove(&setup.lock, &fs, &n("target")).unwrap_err(), refused, "{label}");
        assert_eq!((mutations(&fs, calls), snapshot(&vault)), (vec![], before), "{label}");
    });
}

#[test]
fn every_write_after_state_generation_u64_max_fails_and_touches_no_file() {
    let setup = Setup::new("write-generation-exhausted");
    let (fs, mut vault) = setup.seeded(&SEEDED);
    let last = StateGeneration::new(u64::MAX).unwrap();
    let exhausted = VaultError::NextManifest(ManifestError::StateGenerationExhausted);

    // The approval state is at u64::MAX: no vault write can follow it.
    let approval = ApprovalState::create(&setup.lock, &fs, &identity(), approver()).unwrap();
    plant_approval(&setup, &fs, &approval.with_state_generation(last));
    let (calls, before) = (fs.trace().len(), snapshot(&vault));
    assert_eq!(setup.add(&fs, &mut vault, "fresh", 1).unwrap_err(), exhausted);
    assert_eq!(setup.replace(&fs, &mut vault, "target", 2).unwrap_err(), exhausted);
    assert_eq!(vault.remove(&setup.lock, &fs, &n("target")).unwrap_err(), exhausted);
    assert_eq!((mutations(&fs, calls), snapshot(&vault)), (vec![], before));

    // The manifest is at u64::MAX: neither file can be written again.
    crate::durable_remove(&setup.lock, &fs, &StateFileName::approval_state()).unwrap();
    let entries = vault.manifest().entries().clone();
    let at_max = VaultManifest::new(vault.manifest().vault_id(), last, None, entries).unwrap();
    durable_replace(
        &setup.lock,
        &fs,
        &StateFileName::manifest(),
        &seal_manifest(&identity(), &at_max).unwrap(),
    )
    .unwrap();
    let (mut vault, _) = setup.open(&fs).unwrap();
    let calls = fs.trace().len();
    assert_eq!(setup.add(&fs, &mut vault, "fresh", 1).unwrap_err(), exhausted);
    let created = ApprovalState::create(&setup.lock, &fs, &identity(), approver());
    assert_eq!(created.unwrap_err(), ApprovalStateError::StateGenerationExhausted);
    assert_eq!(mutations(&fs, calls), []);
    assert_eq!(vault.manifest(), &at_max);
}
