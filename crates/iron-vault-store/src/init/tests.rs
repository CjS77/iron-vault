// SPDX-License-Identifier: MPL-2.0
use std::io;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};

use super::*;
use crate::fault_fs::{FaultFs, FsCall, FsOp};
use crate::initialization::tests::assert_marker_durable_before_step_2;
use crate::test_dir::TestDir;
use crate::vault::tests::capture_logs;
use crate::{
    ConfigDigest, OsFs, RecoveryKeySecret, StanzaKind, StateFileName, read_passphrase_envelope, recover_approval, stanza_kinds,
    unlock_with_passphrase,
};
use crate::{ConfigFileName, UnfinishedKind, WriteStep, durable_replace};

/// The passphrase work factor the tests seal at, so a run does not spend seconds in scrypt.
const TEST_WORK_FACTOR: u8 = 2;

/// The enrolment time the tests give the first inventory.
const ENROLLED_AT: UtcSecond = UtcSecond::EPOCH;

const VAULT_PASSPHRASE: &str = "correct horse battery";
const APPROVAL_PASSPHRASE: &str = "staple approval words";

struct Paused;

impl AdmissionPaused for Paused {}

/// Locked state and config directories. The locks are real; the files live wherever the `fs` passed in puts them.
struct Dirs {
    state_dir: TestDir,
    config_dir: TestDir,
    state: StateDirLock,
    config: ConfigDirLock,
}

/// What the owner and the test know after the keys are generated: the recovery key's text, taken before sealing,
/// and the operational identity's text, kept only to search the files for it.
struct Secrets {
    recovery: String,
    operational: String,
    /// The set the identity envelope is wrapped for.
    recipients: RecipientSet,
}

impl Dirs {
    fn new(label: &str) -> Self {
        let state_dir = TestDir::new(&format!("{label}-state"));
        let config_dir = TestDir::new(&format!("{label}-config"));
        Self {
            state: StateDirLock::acquire(state_dir.path()).unwrap(),
            config: ConfigDirLock::acquire(config_dir.path()).unwrap(),
            state_dir,
            config_dir,
        }
    }

    /// A [`FaultFs`] that shows the two lock files, which are real files the fault filesystem does not see.
    fn fault_fs(&self) -> FaultFs {
        FaultFs::new()
            .with_durable_file(&self.state_dir.path().join("lock"), b"")
            .with_durable_file(&self.config_dir.path().join("config.toml.lock"), b"")
    }

    fn init(&self, fs: &impl StoreFs) -> Result<InitializedVault, InitError> {
        self.init_keeping(fs).0
    }

    fn init_keeping(&self, fs: &impl StoreFs) -> (Result<InitializedVault, InitError>, Secrets) {
        let keys = NewVaultKeys::generate().unwrap();
        let recovery = keys.recovery_secret().expose_secret().to_owned();
        let sealing = keys.into_sealing();
        let operational = sealing.operational.secret_text().expose_secret().to_owned();
        let recipients = RecipientSet::new([sealing.operational.recipient_key(), sealing.recovery.recipient_key()]).unwrap();
        let result = initialize_at(
            &self.state,
            &self.config,
            fs,
            (sealing, passphrases()),
            &Paused,
            (ENROLLED_AT, TEST_WORK_FACTOR),
        );
        (
            result,
            Secrets {
                recovery,
                operational,
                recipients,
            },
        )
    }

    fn read(&self, fs: &impl StoreFs) -> InitializationState {
        InitializationState::read(&self.state, &self.config, fs).unwrap()
    }

    /// Returns every file in both directories with its contents, sorted, read through `fs`.
    fn snapshot(&self, fs: &impl StoreFs) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<_> = [self.state_dir.path(), self.config_dir.path()]
            .into_iter()
            .flat_map(|dir| files_in(fs, dir))
            .collect();
        files.sort();
        files
    }

    fn file(&self, fs: &impl StoreFs, dir: &Path, name: &str) -> Vec<u8> {
        fs.read_bounded(&dir.join(name), 1 << 20).unwrap()
    }
}

fn files_in(fs: &impl StoreFs, dir: &Path) -> Vec<(String, Vec<u8>)> {
    fs.list_dir(dir)
        .unwrap()
        .into_iter()
        .map(|name| name.to_string_lossy().into_owned())
        .map(|name| {
            let bytes = fs.read_bounded(&dir.join(&name), 1 << 20).unwrap_or_default();
            (name, bytes)
        })
        .collect()
}

fn vault_passphrase() -> Passphrase {
    Passphrase::new(SecretString::from(VAULT_PASSPHRASE)).unwrap()
}

fn approval_passphrase(text: &str) -> ApprovalPassphrase {
    ApprovalPassphrase::new(SecretString::from(text)).unwrap()
}

fn passphrases() -> InitPassphrases {
    InitPassphrases::new(vault_passphrase(), approval_passphrase(APPROVAL_PASSPHRASE)).unwrap()
}

/// Checks the vault opens by both recovery paths to the same identity, and that its approval state committed version
/// 1 on the initial config with a published pair that verifies.
fn assert_initialized(dirs: &Dirs, fs: &impl StoreFs, initialized: &InitializedVault, secrets: &Secrets) {
    assert_eq!(dirs.read(fs), InitializationState::Initialized);
    assert_eq!(initialized.version, ApprovalVersion::FIRST);
    let identity = unlock_with_passphrase(&dirs.state, fs, &vault_passphrase()).unwrap();
    let recovery = RecoveryKeySecret::parse(SecretString::from(secrets.recovery.as_str())).unwrap();
    let recovered = unwrap_identity(&read_identity_envelope(&dirs.state, fs).unwrap(), &recovery).unwrap();
    assert_eq!(recovered.public_key(), identity.public_key());
    assert_inventory(dirs, fs, &identity, initialized.vault_id, &secrets.recipients);
    let (vault, report) = Vault::open(&dirs.state, fs, identity).unwrap();
    assert_eq!(report, Default::default());
    assert_eq!(vault.manifest().vault_id(), initialized.vault_id);
    let approval = vault.load_approval_state(&dirs.state, fs).unwrap();
    assert_eq!(approval.highest_reserved(), 1);
    assert_eq!(
        approval.committed(),
        Some((ApprovalVersion::FIRST, ConfigDigest::of(INITIAL_CONFIG)))
    );
    let recovered = recover_approval(&dirs.config, fs, &approval).unwrap();
    assert_eq!(recovered.published().approval().version(), ApprovalVersion::FIRST);
    assert_eq!(recovered.published().config(), INITIAL_CONFIG);
    let pinned = StateFileName::approver_key(approval.approvers()[0].id());
    assert_eq!(approver_keys(dirs, fs), [pinned.as_str()]);
}

/// Returns the names in the state directory that start `approver`, sorted, `approver.age` included.
fn approver_keys(dirs: &Dirs, fs: &impl StoreFs) -> Vec<String> {
    let mut names: Vec<_> = fs
        .list_dir(dirs.state.dir())
        .unwrap()
        .iter()
        .filter_map(|n| n.to_str().filter(|n| n.starts_with("approver")).map(str::to_owned))
        .collect();
    names.sort();
    names
}

/// Checks the inventory opens with the vault identity, holds the `operational` and `recovery` entries with their
/// default labels and the enrolment time, and names exactly the recipients `identity.age` unwraps for.
fn assert_inventory(dirs: &Dirs, fs: &impl StoreFs, identity: &VaultIdentity, vault_id: VaultId, wrapped_for: &RecipientSet) {
    let inventory = read_recipient_inventory(&dirs.state, fs, identity).unwrap();
    assert_eq!(inventory.vault_id(), vault_id);
    let envelope = read_identity_envelope(&dirs.state, fs).unwrap();
    assert_eq!(inventory.envelope_digest(), &envelope_digest(&envelope));
    let described: Vec<_> = inventory
        .entries()
        .map(|entry| (entry.role(), entry.label().as_str().to_owned(), entry.enrolled_at()))
        .collect();
    assert_eq!(described.len(), 2);
    assert!(described.contains(&(RecipientRole::Operational, "vault passphrase".to_owned(), ENROLLED_AT)));
    assert!(described.contains(&(RecipientRole::Recovery, "recovery key".to_owned(), ENROLLED_AT)));
    assert_eq!(&inventory.recipient_set(), wrapped_for);
}

#[test]
fn a_fault_at_the_inventory_write_leaves_it_unfinished_and_the_next_init_discards_it() {
    let dirs = Dirs::new("init-inventory-fault");
    let probe = dirs.fault_fs();
    drop(dirs.init(&probe).unwrap());
    let rename = probe
        .trace()
        .iter()
        .position(|call| matches!(call, FsCall::Rename { to, .. } if to.ends_with("recipients.age")))
        .unwrap();
    let dirs = Dirs::new("init-inventory-fault-run");
    let fs = dirs.fault_fs();
    // The directory fsync after the rename: the inventory is visible, but the write reported failure.
    fs.fail_call(rename + 1, io::ErrorKind::Other);
    let error = dirs.init(&fs).unwrap_err();
    assert_eq!(error.step(), InitStep::IdentityEnvelope);
    assert_eq!(dirs.read(&fs), InitializationState::Unfinished(UnfinishedKind::Initialization));
    let (result, secrets) = dirs.init_keeping(&fs);
    let initialized = result.unwrap();
    assert!(
        initialized
            .discarded
            .as_ref()
            .is_some_and(|d| d.files.contains(&"recipients.age".to_owned()))
    );
    assert_initialized(&dirs, &fs, &initialized, &secrets);
}

#[test]
fn a_fresh_directory_initializes_to_version_1() {
    let dirs = Dirs::new("init-run");
    let (result, secrets) = dirs.init_keeping(&OsFs);
    let initialized = result.unwrap();
    assert!(initialized.discarded.is_none(), "{initialized:?}");
    assert_eq!(initialized.recipients, [RecipientRole::Operational, RecipientRole::Recovery]);
    assert_initialized(&dirs, &OsFs, &initialized, &secrets);
    assert_eq!(dirs.file(&OsFs, dirs.config_dir.path(), "config.toml"), INITIAL_CONFIG);
}

/// The no-mixed-recipient check: the identity envelope is X25519 for exactly the two recipients plus grease, and the
/// two passphrase-protected files are one scrypt stanza each.
#[test]
fn no_file_mixes_recipient_kinds() {
    let dirs = Dirs::new("init-stanzas");
    dirs.init(&OsFs).unwrap();
    let kinds = |name: &str| stanza_kinds(&dirs.file(&OsFs, dirs.state_dir.path(), name)).unwrap();
    let identity = kinds(StateFileName::identity_envelope().as_str());
    assert_eq!(identity.iter().filter(|k| **k == StanzaKind::X25519).count(), 2, "{identity:?}");
    assert_eq!(identity.iter().filter(|k| **k == StanzaKind::Grease).count(), 1, "{identity:?}");
    assert!(identity.iter().all(StanzaKind::is_x25519_or_grease), "{identity:?}");
    [StateFileName::passphrase_envelope().as_str().to_owned()]
        .into_iter()
        .chain(approver_keys(&dirs, &OsFs))
        .for_each(|file| assert_eq!(kinds(&file), [StanzaKind::Scrypt], "{file}"));
}

/// A host unlock identity is a third recipient: `identity.age` has three X25519 stanzas, the operational, recovery and
/// host identities each unwrap the same vault identity, and the inventory lists all three.
#[test]
fn a_host_unlock_identity_is_a_third_recipient_that_unwraps_the_vault_identity() {
    let dirs = Dirs::new("init-host-unlock");
    let keys = NewVaultKeys::generate().unwrap();
    let recovery = RecoveryKeySecret::parse(SecretString::from(keys.recovery_secret().expose_secret())).unwrap();
    let host = RecipientIdentity::generate();
    let (host_secret, host_key) = (host.secret_text(), host.recipient_key());
    let sealing = keys.into_sealing().with_host_unlock(host);
    let wrapped_for = RecipientSet::new([
        sealing.operational.recipient_key(),
        sealing.recovery.recipient_key(),
        host_key.clone(),
    ])
    .unwrap();
    let work = (ENROLLED_AT, TEST_WORK_FACTOR);
    let initialized = initialize_at(&dirs.state, &dirs.config, &OsFs, (sealing, passphrases()), &Paused, work).unwrap();

    assert_eq!(
        initialized.recipients,
        [RecipientRole::Operational, RecipientRole::Recovery, RecipientRole::HostUnlock]
    );
    let envelope = read_identity_envelope(&dirs.state, &OsFs).unwrap();
    let stanzas = stanza_kinds(&envelope).unwrap();
    assert_eq!(stanzas.iter().filter(|k| **k == StanzaKind::X25519).count(), 3, "{stanzas:?}");
    assert!(stanzas.iter().all(StanzaKind::is_x25519_or_grease), "{stanzas:?}");
    let identity = unlock_with_passphrase(&dirs.state, &OsFs, &vault_passphrase()).unwrap();
    let host = RecipientIdentity::from_secret_text(host_secret.expose_secret().as_bytes()).unwrap();
    assert_eq!(unwrap_identity(&envelope, &recovery).unwrap().public_key(), identity.public_key());
    assert_eq!(unwrap_identity(&envelope, &host).unwrap().public_key(), identity.public_key());
    let inventory = read_recipient_inventory(&dirs.state, &OsFs, &identity).unwrap();
    assert_eq!(inventory.recipient_set(), wrapped_for);
    let host_entry = inventory.entries().find(|entry| *entry.key() == host_key).unwrap();
    assert_eq!(
        (host_entry.role(), host_entry.label().as_str()),
        (RecipientRole::HostUnlock, "host unlock")
    );
    assert_eq!(inventory.entries().count(), 3);
}

#[test]
fn no_secret_reaches_a_file_or_the_log() {
    let dirs = Dirs::new("init-leaks");
    let ((result, secrets), events) = capture_logs(|| dirs.init_keeping(&OsFs));
    result.unwrap();
    let logged = format!("{events:?}");
    let files = dirs.snapshot(&OsFs);
    [
        secrets.recovery.as_str(),
        &secrets.operational,
        VAULT_PASSPHRASE,
        APPROVAL_PASSPHRASE,
    ]
    .iter()
    .flat_map(|secret| [secret.to_string(), secret.to_lowercase()])
    .for_each(|needle| {
        assert!(!logged.contains(&needle), "a secret was logged: {logged}");
        files.iter().for_each(|(name, bytes)| {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "a secret is in {name}"
            );
        });
    });
}

#[test]
fn an_initialized_directory_is_refused_unchanged() {
    let dirs = Dirs::new("init-twice");
    dirs.init(&OsFs).unwrap();
    let before = dirs.snapshot(&OsFs);
    let error = dirs.init(&OsFs).unwrap_err();
    assert_eq!(error.step(), InitStep::Begin);
    assert_eq!(error.cause(), &InitFailure::State(InitStateError::AlreadyInitialized));
    assert_eq!(dirs.snapshot(&OsFs), before);
}

#[test]
fn an_unrecognized_directory_is_refused_unchanged() {
    let stray_state = |dirs: &Dirs| std::fs::write(dirs.state_dir.path().join("stray"), b"x").unwrap();
    let owner_config = |dirs: &Dirs| std::fs::write(dirs.config_dir.path().join("config.toml"), b"schema_version = 1\n# mine\n").unwrap();
    [stray_state, owner_config].iter().for_each(|setup| {
        let dirs = Dirs::new("init-unrecognized");
        setup(&dirs);
        let before = dirs.snapshot(&OsFs);
        let error = dirs.init(&OsFs).unwrap_err();
        assert_eq!(error.step(), InitStep::Begin);
        assert!(
            matches!(error.cause(), InitFailure::State(InitStateError::Unrecognized { .. })),
            "{error:?}"
        );
        assert_eq!(dirs.snapshot(&OsFs), before);
    });
}

/// Fails the unlink of `init.unfinished` that ends an initialization. The first unlink is `begin`'s removal of a
/// leftover recovery check record, so the call is found from a clean run's trace.
fn fail_finish_unlink(dirs: &Dirs, fs: &FaultFs) {
    let probe = dirs.fault_fs();
    dirs.init(&probe).unwrap();
    let last = probe.trace().iter().rposition(|call| call.op() == FsOp::RemoveFile);
    last.iter().for_each(|&i| fs.fail_call(fs.trace().len() + i, io::ErrorKind::Other));
}

#[test]
fn an_unfinished_initialization_is_discarded_and_started_over() {
    let dirs = Dirs::new("init-discard");
    let fs = dirs.fault_fs();
    fail_finish_unlink(&dirs, &fs);
    let error = dirs.init(&fs).unwrap_err();
    assert_eq!(error.step(), InitStep::Finish);
    assert_eq!(dirs.read(&fs), InitializationState::Unfinished(UnfinishedKind::Initialization));
    let expected = discarded(&dirs, &fs);
    let (result, secrets) = dirs.init_keeping(&fs);
    let initialized = result.unwrap();
    assert_eq!(
        initialized.discarded,
        Some(Discarded {
            kind: UnfinishedKind::Initialization,
            files: expected
        })
    );
    assert_initialized(&dirs, &fs, &initialized, &secrets);
}

/// Returns what the discard of a run that failed only at its commit point removes, in order, its one approver key
/// included.
fn discarded(dirs: &Dirs, fs: &impl StoreFs) -> Vec<String> {
    let [approver_key] = approver_keys(dirs, fs).try_into().unwrap();
    assert!(approver_key.starts_with("approver-"), "{approver_key}");
    ["config.toml.sig", "config.toml", "approval.age", "manifest.age"]
        .into_iter()
        .map(str::to_owned)
        .chain([approver_key])
        .chain(["operational.age", "recipients.age", "identity.age"].map(str::to_owned))
        .collect()
}

#[test]
fn a_step_failing_after_a_discard_still_names_the_discarded_files() {
    let dirs = Dirs::new("init-discard-then-fail");
    let fs = dirs.fault_fs();
    fail_finish_unlink(&dirs, &fs);
    assert!(dirs.init(&fs).unwrap_err().discarded().is_none());
    let expected = discarded(&dirs, &fs);
    fs.fail_call(fs.trace().len() + identity_rename_after_discard(&dirs), io::ErrorKind::Other);
    let error = dirs.init(&fs).unwrap_err();
    assert_eq!(error.step(), InitStep::IdentityEnvelope);
    assert_eq!(error.discarded().map(|d| &d.files), Some(&expected));
}

/// Returns the call, counted from the start of an initialization that discards one that failed only at its commit point,
/// that renames `identity.age` into place. The discard's marker write renames a file first.
fn identity_rename_after_discard(dirs: &Dirs) -> usize {
    let probe = dirs.fault_fs();
    fail_finish_unlink(dirs, &probe);
    dirs.init(&probe).unwrap_err();
    let base = probe.trace().len();
    dirs.init(&probe).unwrap();
    probe.trace()[base..]
        .iter()
        .position(|call| matches!(call, FsCall::Rename { to, .. } if to.ends_with("identity.age")))
        .unwrap()
}

/// The first marker's rename lands but its directory fsync fails, so the retry finds the marker and nothing to remove.
#[test]
fn a_retry_after_a_failed_marker_fsync_makes_the_marker_durable_before_step_2() {
    let dirs = Dirs::new("init-marker-fsync");
    let probe = dirs.fault_fs();
    dirs.init(&probe).unwrap();
    // The first rename is the marker's, and the call after it is its directory fsync.
    let marker_rename = probe.trace().iter().position(|call| call.op() == FsOp::Rename).unwrap();
    let fs = dirs.fault_fs();
    fs.fail_call(fs.trace().len() + marker_rename + 1, io::ErrorKind::Other);
    let error = dirs.init(&fs).unwrap_err();
    assert_eq!(error.step(), InitStep::Begin);
    assert_eq!(error.cause(), &marker_failure(WriteStep::SyncDir));
    assert_eq!(dirs.read(&fs), InitializationState::Unfinished(UnfinishedKind::Initialization));
    let base = fs.trace().len();
    let initialized = dirs.init(&fs).unwrap();
    assert!(initialized.discarded.is_some_and(|d| d.files.is_empty()));
    let retry = fs.succeeded_since(base);
    assert_marker_durable_before_step_2(&retry, dirs.state_dir.path(), UnfinishedKind::Initialization, ".identity.age");
}

/// The old marker stays, the discard's files are named, and the next initialization finishes.
#[test]
fn a_failed_marker_rewrite_fails_the_discard_step() {
    let dirs = Dirs::new("init-marker-rewrite");
    let fs = dirs.fault_fs();
    durable_replace(&dirs.state, &fs, &StateFileName::unfinished_initialization(), b"").unwrap();
    durable_replace(&dirs.state, &fs, &StateFileName::identity_envelope(), b"half written").unwrap();
    fs.fail_first(FsOp::Rename, io::ErrorKind::Other);
    let error = dirs.init(&fs).unwrap_err();
    assert_eq!(error.step(), InitStep::Discard);
    assert_eq!(error.cause(), &marker_failure(WriteStep::Rename));
    assert_eq!(
        error.discarded().map(|d| d.files.as_slice()),
        Some(&["identity.age".to_owned()][..])
    );
    assert_eq!(fs.list_dir(dirs.state_dir.path()).unwrap(), ["init.unfinished", "lock"]);
    assert_eq!(dirs.read(&fs), InitializationState::Unfinished(UnfinishedKind::Initialization));
    let (result, secrets) = dirs.init_keeping(&fs);
    assert_initialized(&dirs, &fs, &result.unwrap(), &secrets);
}

fn marker_failure(step: WriteStep) -> InitFailure {
    InitFailure::State(InitStateError::State(WriteError::Io {
        step,
        file: StateFileName::unfinished_initialization(),
        kind: io::ErrorKind::Other,
    }))
}

/// The store reports the first approval to the service, which records its events; the store logs none of them.
#[test]
fn the_first_approval_is_reported_with_the_initial_config_digest_and_not_logged() {
    let dirs = Dirs::new("init-audit");
    let (result, events) = capture_logs(|| dirs.init(&OsFs));
    let initialized = result.unwrap();
    assert_eq!(initialized.version, ApprovalVersion::FIRST);
    assert_eq!(initialized.digest, ConfigDigest::of(INITIAL_CONFIG));
    assert_eq!(initialized.commit_uncertain, None);
    assert!(events.is_empty(), "{events:?}");
}

/// Checks the state that the injected failure in `error` leaves. It must be Uninitialized if removing a leftover
/// `recovery.toml` or `locked-by-owner` failed, Uninitialized or Unfinished after a failed step 1, and Initialized if
/// step 9's unlink landed but its directory fsync failed. After any other failure, including one in the discard of an
/// unfinished initialization, it must be Unfinished.
fn assert_left_by(dirs: &Dirs, fs: &FaultFs, error: &InitError, call: usize) {
    let state = dirs.read(fs);
    let expected: &[InitializationState] = match (error.step(), error.cause()) {
        (InitStep::Discard, InitFailure::State(InitStateError::LeftoverRecoveryCheck(_) | InitStateError::LeftoverOwnerLock(_))) => {
            &[InitializationState::Uninitialized]
        }
        (InitStep::Begin, _) => &[
            InitializationState::Uninitialized,
            InitializationState::Unfinished(UnfinishedKind::Initialization),
        ],
        (InitStep::Finish, InitFailure::State(InitStateError::FinishUncertain { .. })) => &[InitializationState::Initialized],
        _ => &[InitializationState::Unfinished(UnfinishedKind::Initialization)],
    };
    assert!(expected.contains(&state), "call {call}: {error} left {state:?}");
}

/// Counts the filesystem calls `run` makes on the directory `setup` leaves.
fn calls_of(dirs: &Dirs, setup: &impl Fn(&FaultFs), run: impl FnOnce(&FaultFs)) -> usize {
    let probe = dirs.fault_fs();
    setup(&probe);
    let base = probe.trace().len();
    run(&probe);
    probe.trace().len() - base
}

/// Fails call `call` of an initialization from the directory `setup` leaves, checks what the failure left, and that
/// the next initialization, with fresh keys, finishes. Returns the failed step, or `None` when the fault was passed
/// over, as a failed directory fsync after publishing is.
fn fail_call(dirs: &Dirs, setup: &impl Fn(&FaultFs), call: usize) -> Option<InitStep> {
    let fs = dirs.fault_fs();
    setup(&fs);
    fs.fail_call(fs.trace().len() + call, io::ErrorKind::Other);
    let failed = dirs.init(&fs).err();
    failed.iter().for_each(|error| assert_left_by(dirs, &fs, error, call));
    if dirs.read(&fs) != InitializationState::Initialized {
        dirs.init(&fs).unwrap();
        assert_eq!(dirs.read(&fs), InitializationState::Initialized, "call {call}");
    }
    failed.map(|error| error.step())
}

/// Runs [`fail_call`] for each of the first `calls` calls, spread over threads because every run seals and opens three
/// envelopes and signs an approval. Returns the steps that failed.
fn fail_each_call(dirs: &Dirs, setup: impl Fn(&FaultFs) + Sync, calls: usize) -> Vec<InitStep> {
    let workers = std::thread::available_parallelism().map_or(4, usize::from);
    let indices: Vec<usize> = (0..calls).collect();
    std::thread::scope(|scope| {
        let setup = &setup;
        let handles: Vec<_> = indices
            .chunks(calls.div_ceil(workers).max(1))
            .map(|chunk| scope.spawn(move || chunk.iter().filter_map(|&call| fail_call(dirs, setup, call)).collect::<Vec<_>>()))
            .collect();
        handles.into_iter().flat_map(|handle| handle.join().unwrap()).collect()
    })
}

fn assert_every_step_failed(failed: &[InitStep], steps: &[InitStep]) {
    steps
        .iter()
        .for_each(|step| assert!(failed.contains(step), "no fault failed {step}: {failed:?}"));
}

#[test]
fn a_fault_at_any_call_of_a_fresh_initialization_is_recoverable() {
    let dirs = Dirs::new("init-faults");
    let fresh = |_: &FaultFs| {};
    let calls = calls_of(&dirs, &fresh, |fs| drop(dirs.init(fs).unwrap()));
    let failed = fail_each_call(&dirs, fresh, calls);
    let steps = [
        InitStep::Begin,
        InitStep::IdentityEnvelope,
        InitStep::PassphraseEnvelope,
        InitStep::ApproverKey,
        InitStep::Manifest,
        InitStep::ApprovalState,
        InitStep::OpenSigner,
        InitStep::FirstApproval,
        InitStep::Finish,
    ];
    assert_every_step_failed(&failed, &steps);
}

/// Every call of the discard; the steps after it are the fresh case's.
#[test]
fn a_fault_while_discarding_an_unfinished_initialization_is_recoverable() {
    let dirs = Dirs::new("init-faults-unfinished");
    let unfinished = |fs: &FaultFs| {
        fail_finish_unlink(&dirs, fs);
        assert_eq!(dirs.init(fs).unwrap_err().step(), InitStep::Finish);
    };
    let calls = calls_of(&dirs, &unfinished, |fs| drop(begin(&dirs.state, &dirs.config, fs).unwrap()));
    let failed = fail_each_call(&dirs, unfinished, calls);
    assert_every_step_failed(&failed, &[InitStep::Discard]);
}

/// A failed removal of a leftover `recovery.toml` is a failed discard; the marker is never written.
#[test]
fn a_fault_removing_a_leftover_recovery_record_fails_the_discard_step() {
    let dirs = Dirs::new("init-faults-leftover-record");
    let fs = dirs.fault_fs();
    durable_replace(&dirs.state, &fs, &StateFileName::recovery_check_record(), b"x").unwrap();
    fs.fail_first(FsOp::RemoveFile, io::ErrorKind::Other);
    let error = dirs.init(&fs).unwrap_err();
    assert_eq!(error.step(), InitStep::Discard);
    assert_eq!(
        InitializationState::read(&dirs.state, &dirs.config, &fs),
        Ok(InitializationState::Uninitialized)
    );
    assert!(!fs.list_dir(dirs.state_dir.path()).unwrap().iter().any(|n| n == "init.unfinished"));
}

/// A stale owner-lock file goes before step 1, so the new vault host-unlocks.
#[test]
fn a_stale_owner_lock_is_removed_by_init() {
    let dirs = Dirs::new("init-removes-owner-lock");
    crate::write_owner_lock(&dirs.state, &OsFs).unwrap();
    dirs.init(&OsFs).unwrap();
    assert!(!crate::owner_lock_present(&dirs.state, &OsFs));
}

#[test]
fn the_passphrase_envelope_opens_only_with_the_vault_passphrase() {
    let dirs = Dirs::new("init-passphrases");
    dirs.init(&OsFs).unwrap();
    let envelope = read_passphrase_envelope(&dirs.state, &OsFs).unwrap();
    let approval_as_vault = Passphrase::new(SecretString::from(APPROVAL_PASSPHRASE)).unwrap();
    assert!(crate::open_passphrase_envelope(&envelope, &approval_as_vault).is_err());
    assert!(crate::open_passphrase_envelope(&envelope, &vault_passphrase()).is_ok());
}

#[test]
fn short_passphrases_are_refused() {
    let eleven = "ééééééééééé";
    let twelve = "éééééééééééé";
    let refused = |vault: &str, approval: &str| {
        InitPassphrases::new(Passphrase::new(SecretString::from(vault)).unwrap(), approval_passphrase(approval)).unwrap_err()
    };
    assert_eq!(
        refused(eleven, APPROVAL_PASSPHRASE),
        InitPassphrasesError::TooShort {
            which: WhichPassphrase::Vault
        }
    );
    assert_eq!(
        refused(VAULT_PASSPHRASE, eleven),
        InitPassphrasesError::TooShort {
            which: WhichPassphrase::Approval
        }
    );
    let accepted = InitPassphrases::new(
        Passphrase::new(SecretString::from(twelve)).unwrap(),
        approval_passphrase(APPROVAL_PASSPHRASE),
    );
    assert!(accepted.is_ok());
}

#[test]
fn identical_passphrases_are_refused() {
    let same = InitPassphrases::new(vault_passphrase(), approval_passphrase(VAULT_PASSPHRASE)).unwrap_err();
    assert_eq!(same, InitPassphrasesError::Same);
    let shown = format!("{same} {same:?}");
    assert!(!shown.contains(VAULT_PASSPHRASE), "{shown}");
}

/// Fails each directory fsync of an initialization, fresh and over an unfinished one, then starts an import, loses
/// power, and initializes again unless the vault is already Initialized. A failure before Initialized must leave a
/// state the import's `begin` starts from; a failure after it, one the import refuses as initialized.
#[test]
fn a_failed_fsync_anywhere_in_init_leaves_a_state_an_import_or_init_resumes() {
    let dirs = Dirs::new("init-fsync-import");
    let fresh = |_: &FaultFs| {};
    let unfinished = |fs: &FaultFs| {
        fail_finish_unlink(&dirs, fs);
        dirs.init(fs).unwrap_err();
    };
    [&fresh as &dyn Fn(&FaultFs), &unfinished].into_iter().for_each(|setup| {
        let probe = dirs.fault_fs();
        setup(&probe);
        let base = probe.trace().len();
        dirs.init(&probe).unwrap();
        let syncs = (base..probe.trace().len()).filter(|&i| probe.trace()[i].op() == FsOp::SyncDir);
        syncs.for_each(|sync| {
            let fs = dirs.fault_fs();
            setup(&fs);
            fs.fail_call(sync, io::ErrorKind::Other);
            let failed = dirs.init(&fs).err();
            let import = crate::begin_import(&dirs.state, &dirs.config, &fs).map(drop).map_err(|e| e.cause);
            match dirs.read(&fs) {
                InitializationState::Initialized => assert_eq!(import, Err(InitStateError::AlreadyInitialized), "call {sync}"),
                state => assert!(import.is_ok(), "call {sync} ({failed:?}) left {state:?}: {import:?}"),
            }
            fs.crash();
            if dirs.read(&fs) != InitializationState::Initialized {
                dirs.init(&fs).unwrap_or_else(|e| panic!("call {sync}: {e}"));
            }
            assert_eq!(dirs.read(&fs), InitializationState::Initialized, "call {sync}");
        });
    });
}

/// Returns the path of the config file `name` in `dirs`.
fn config_path(dirs: &Dirs, name: ConfigFileName) -> PathBuf {
    dirs.config_dir.path().join(name.as_str())
}

/// Returns two calls of a fresh initialization: the directory fsync that makes `config.toml.sig.staged` durable, and
/// the commit's creation of the temp file it renames to `approval.age`.
fn stage_fsync_and_commit_start(dirs: &Dirs) -> (usize, usize) {
    let probe = dirs.fault_fs();
    dirs.init(&probe).unwrap();
    let trace = probe.trace();
    let staged = config_path(dirs, ConfigFileName::StagedSignature);
    let rename = trace
        .iter()
        .position(|call| matches!(call, FsCall::Rename { to, .. } if *to == staged))
        .unwrap();
    assert_eq!(trace[rename + 1].op(), FsOp::SyncDir);
    let create = (rename + 2..trace.len()).find(|&i| trace[i].op() == FsOp::CreatePrivate).unwrap();
    assert!(matches!(&trace[create], FsCall::CreatePrivate(path) if path.parent() == Some(dirs.state_dir.path())));
    (rename + 1, create)
}

/// Fails call `failed` of a fresh initialization and returns the calls that the cleanup of the uncommitted files makes
/// after it, numbered: every later call in the config directory.
fn cleanup_calls(dirs: &Dirs, failed: usize) -> Vec<(usize, FsCall)> {
    let probe = dirs.fault_fs();
    probe.fail_call(failed, io::ErrorKind::Other);
    assert_eq!(dirs.init(&probe).unwrap_err().step(), InitStep::FirstApproval);
    let config = dirs.config_dir.path();
    probe
        .trace()
        .into_iter()
        .enumerate()
        .skip(failed + 1)
        .filter(|(_, call)| match call {
            FsCall::RemoveFile(path) => path.parent() == Some(config),
            FsCall::SyncDir(path) => path == config,
            _ => false,
        })
        .collect()
}

/// Returns the number of the cleanup's `n`th call (from 0) to `op`, and the path it acted on.
fn nth_cleanup_call(calls: &[(usize, FsCall)], op: FsOp, n: usize) -> (usize, PathBuf) {
    calls
        .iter()
        .filter(|(_, call)| call.op() == op)
        .nth(n)
        .map(|(i, call)| match call {
            FsCall::RemoveFile(path) | FsCall::SyncDir(path) => (*i, path.clone()),
            other => panic!("unexpected call {other:?}"),
        })
        .unwrap()
}

/// Fails call `failed` of a fresh initialization and then the cleanup's unlink of `config.toml.sig.staged`.
fn fail_then_keep_staged(dirs: &Dirs, failed: usize) -> FaultFs {
    let staged = config_path(dirs, ConfigFileName::StagedSignature);
    let calls = cleanup_calls(dirs, failed);
    let (unlink, _) = calls.iter().find(|(_, call)| *call == FsCall::RemoveFile(staged.clone())).unwrap();
    let fs = dirs.fault_fs();
    fs.fail_call(failed, io::ErrorKind::Other);
    fs.fail_call(*unlink, io::ErrorKind::Other);
    dirs.init(&fs).unwrap_err();
    fs
}

/// Fails call `failed` of a fresh initialization, cuts the power at the cleanup's call `cut`, and loses power keeping
/// the unsynced directory entry at `kept`.
fn fail_then_lose_power(dirs: &Dirs, failed: usize, cut: usize, kept: &Path) -> FaultFs {
    let fs = dirs.fault_fs();
    fs.fail_call(failed, io::ErrorKind::Other);
    fs.cut_power_after(cut);
    dirs.init(&fs).unwrap_err();
    fs.crash_keeping(&[kept]);
    fs
}

/// Checks that `leave` leaves the vault Unfinished, and that the next `init` and the next `import` each finish, each
/// from its own run of `leave`.
fn assert_init_and_import_go_on(dirs: &Dirs, leave: impl Fn() -> FaultFs) {
    let fs = leave();
    assert_eq!(dirs.read(&fs), InitializationState::Unfinished(UnfinishedKind::Initialization));
    dirs.init(&fs).unwrap();
    assert_eq!(dirs.read(&fs), InitializationState::Initialized);
    let fs = leave();
    crate::import::tests::import_new_bundle(&dirs.state, &dirs.config, &fs).unwrap();
    assert_eq!(dirs.read(&fs), InitializationState::Initialized);
}

#[test]
fn a_failed_stage_fsync_then_a_failed_staged_unlink_leaves_unfinished() {
    let dirs = Dirs::new("init-stage-fsync-staged-unlink");
    let (stage_fsync, _) = stage_fsync_and_commit_start(&dirs);
    assert_init_and_import_go_on(&dirs, || fail_then_keep_staged(&dirs, stage_fsync));
}

#[test]
fn a_failed_commit_then_a_failed_staged_unlink_leaves_unfinished() {
    let dirs = Dirs::new("init-commit-staged-unlink");
    let (_, commit) = stage_fsync_and_commit_start(&dirs);
    assert_init_and_import_go_on(&dirs, || fail_then_keep_staged(&dirs, commit));
}

/// The power is lost at the cleanup's first directory fsync, and the filesystem keeps only the pending config's unlink.
#[test]
fn a_failed_commit_then_power_loss_keeping_only_the_pending_unlink_leaves_unfinished() {
    let dirs = Dirs::new("init-commit-keep-pending-unlink");
    let (_, commit) = stage_fsync_and_commit_start(&dirs);
    let (fsync, _) = nth_cleanup_call(&cleanup_calls(&dirs, commit), FsOp::SyncDir, 0);
    let pending = config_path(&dirs, ConfigFileName::Pending);
    assert_init_and_import_go_on(&dirs, || fail_then_lose_power(&dirs, commit, fsync, &pending));
}

/// The power is lost between the cleanup's two unlinks, and the filesystem keeps the first.
#[test]
fn a_failed_commit_then_power_loss_between_the_unlinks_leaves_unfinished() {
    let dirs = Dirs::new("init-commit-between-unlinks");
    let (_, commit) = stage_fsync_and_commit_start(&dirs);
    let calls = cleanup_calls(&dirs, commit);
    let (_, first) = nth_cleanup_call(&calls, FsOp::RemoveFile, 0);
    let (second, _) = nth_cleanup_call(&calls, FsOp::RemoveFile, 1);
    assert_init_and_import_go_on(&dirs, || fail_then_lose_power(&dirs, commit, second, &first));
}
