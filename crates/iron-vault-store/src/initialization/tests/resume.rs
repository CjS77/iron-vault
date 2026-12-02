// SPDX-License-Identifier: MPL-2.0
//! A failed directory fsync in `begin`, then a rerun by either command: what the failure leaves, and what a power loss
//! during or after the rerun leaves when the filesystem keeps any one change that no fsync covered.

use std::path::PathBuf;

use super::*;

const INIT: UnfinishedKind = UnfinishedKind::Initialization;
const IMPORT: UnfinishedKind = UnfinishedKind::Import;

/// Builds the filesystem for one directory that `begin` starts from.
type Start<'a> = (&'static str, Box<dyn Fn() -> FaultFs + 'a>);

/// Returns every directory `begin` starts from: Uninitialized, with and without leftovers, each outcome of an
/// initialization's publish step, and an import with the temp file its config write leaves.
fn starts(dirs: &Dirs) -> Vec<Start<'_>> {
    let crashed_init = |step: usize| {
        Box::new(move || {
            let fs = dirs.fault_fs();
            dirs.crashed_after(&fs, step);
            fs
        }) as Box<dyn Fn() -> FaultFs>
    };
    vec![
        ("uninitialized", Box::new(|| dirs.fault_fs())),
        (
            "leftovers",
            Box::new(|| {
                let fs = dirs.fault_fs();
                dirs.put(&fs, "recovery.toml");
                dirs.put(&fs, "locked-by-owner");
                fs
            }),
        ),
        ("published initialization", crashed_init(PUBLISHED)),
        (
            "initialization with only config.toml published",
            crashed_init(ONLY_CONFIG_PUBLISHED),
        ),
        (
            "initialization with only config.toml.sig published",
            crashed_init(ONLY_SIGNATURE_PUBLISHED),
        ),
        (
            "import",
            Box::new(|| {
                let temp = dirs.config_dir.path().join(ConfigFileName::Active.temp_name());
                let fs = dirs.fault_fs().with_durable_file(&temp, b"half");
                dirs.crashed(&fs, IMPORT);
                fs
            }),
        ),
    ]
}

/// One failed fsync: the directory `begin` started from, the command that failed, the call that failed, counted from
/// that `begin`'s first call, and the command run next.
struct Case<'a> {
    start: &'a Start<'a>,
    own: UnfinishedKind,
    sync: usize,
    rerun: UnfinishedKind,
}

impl Case<'_> {
    fn context(&self) -> String {
        format!(
            "{} by {:?}, call {} failing, then {:?}",
            self.start.0, self.own, self.sync, self.rerun
        )
    }

    /// Runs the failing `begin` and checks that it left a state either command starts from. Returns the filesystem and the
    /// number of the failing `begin`'s first call.
    fn fail(&self, dirs: &Dirs) -> (FaultFs, usize) {
        let fs = (self.start.1)();
        let base = fs.trace().len();
        fs.fail_call(base + self.sync, io::ErrorKind::Other);
        assert!(dirs.begin_as(&fs, self.own).is_err(), "{}", self.context());
        assert_initializable(dirs, &fs, &self.context());
        (fs, base)
    }
}

/// Runs `check` for every directory fsync of either command's `begin` from every start, with either command run next.
fn each_case(dirs: &Dirs, check: impl Fn(&Case)) {
    let starts = starts(dirs);
    starts.iter().for_each(|start| {
        [INIT, IMPORT].into_iter().for_each(|own| {
            let syncs = sync_calls(dirs, start, own);
            assert!(!syncs.is_empty(), "{}", start.0);
            syncs.iter().for_each(|&sync| {
                [INIT, IMPORT]
                    .into_iter()
                    .for_each(|rerun| check(&Case { start, own, sync, rerun }))
            });
        })
    });
}

/// Returns the calls of `own`'s `begin` from `start` that fsync a directory, counted from its first call.
fn sync_calls(dirs: &Dirs, start: &Start, own: UnfinishedKind) -> Vec<usize> {
    let fs = (start.1)();
    let base = fs.trace().len();
    dirs.begin_as(&fs, own).unwrap();
    fs.trace()[base..]
        .iter()
        .enumerate()
        .filter(|(_, call)| call.op() == FsOp::SyncDir)
        .map(|(i, _)| i)
        .collect()
}

/// Asserts that the state is one that `init` and `import` start from: Uninitialized, or Unfinished of either kind with
/// nothing that makes it Unrecognized.
fn assert_initializable(dirs: &Dirs, fs: &FaultFs, context: &str) {
    let state = ensure_initializable(&dirs.state, &dirs.config, fs);
    assert!(
        matches!(state, Ok(InitializationState::Uninitialized | InitializationState::Unfinished(_))),
        "{context}: {state:?}"
    );
}

/// Returns the names each change from call `from` on puts in or takes out of a directory: both names of a rename, the
/// one name of an unlink.
fn changes(fs: &FaultFs, from: usize) -> Vec<(usize, Vec<PathBuf>)> {
    fs.trace()
        .into_iter()
        .enumerate()
        .skip(from)
        .filter_map(|(i, call)| match call {
            FsCall::Rename { from, to } => Some((i, vec![from, to])),
            FsCall::RemoveFile(path) => Some((i, vec![path])),
            _ => None,
        })
        .collect()
}

#[test]
fn a_failed_fsync_before_any_change_changes_nothing_and_says_so() {
    let dirs = Dirs::new("resume-upfront");
    starts(&dirs).iter().for_each(|start| {
        [INIT, IMPORT].into_iter().for_each(|own| {
            let syncs = sync_calls(&dirs, start, own);
            [syncs[0], syncs[1]].into_iter().enumerate().for_each(|(n, sync)| {
                let fs = (start.1)();
                let before = (dirs.state_names(&fs), dirs.config_names(&fs));
                let base = fs.trace().len();
                fs.fail_call(base + sync, io::ErrorKind::Other);
                let error = dirs.begin_as(&fs, own).unwrap_err();
                let expected = match n {
                    0 => InitStateError::SyncConfigDir {
                        kind: io::ErrorKind::Other,
                    },
                    _ => InitStateError::SyncStateDir {
                        kind: io::ErrorKind::Other,
                    },
                };
                assert_eq!((error.cause, error.discarded), (expected, None), "{} by {own:?}", start.0);
                assert!(
                    fs.trace()[base..]
                        .iter()
                        .all(|call| !matches!(call.op(), FsOp::Rename | FsOp::RemoveFile))
                );
                assert_eq!((dirs.state_names(&fs), dirs.config_names(&fs)), before, "{} by {own:?}", start.0);
            });
        })
    });
}

/// After a failed fsync, the rerun's own fsyncs cover whatever the failed run unlinked, so a power loss once the rerun's
/// `begin` succeeds leaves only its marker.
#[test]
fn a_failed_fsync_in_begin_leaves_a_state_either_command_resumes() {
    let dirs = Dirs::new("resume-rerun");
    each_case(&dirs, |case| {
        let (fs, _) = case.fail(&dirs);
        dirs.begin_as(&fs, case.rerun)
            .unwrap_or_else(|e| panic!("{}: {e:?}", case.context()));
        fs.crash();
        dirs.assert_only_marker(&fs, case.rerun, &case.context());
    });
}

/// After a failed fsync, power is lost after each change of the rerun's `begin`, or once it has succeeded, and the
/// filesystem keeps one change of either run that no fsync covered, or none. The directory must read as a state either
/// command starts from, and the rerun's command must then leave only its marker.
#[test]
fn a_power_loss_in_the_rerun_keeping_any_one_unsynced_change_leaves_a_state_either_command_resumes() {
    let dirs = Dirs::new("resume-cut");
    each_case(&dirs, |case| {
        let (probe, first) = case.fail(&dirs);
        let rerun_from = probe.trace().len();
        dirs.begin_as(&probe, case.rerun).unwrap();
        let changes = changes(&probe, first);
        let cuts = changes
            .iter()
            .filter(|(i, _)| *i >= rerun_from)
            .map(|(i, _)| Some(i + 1))
            .chain([None]);
        cuts.for_each(|cut| {
            let kept = changes
                .iter()
                .filter(|(i, _)| cut.is_none_or(|cut| *i < cut))
                .map(|(_, paths)| paths);
            kept.chain([&Vec::new()]).for_each(|kept| {
                let context = format!("{}, cut after call {cut:?}, keeping {kept:?}", case.context());
                let (fs, _) = case.fail(&dirs);
                cut.iter().for_each(|&cut| fs.cut_power_after(cut));
                let _ = dirs.begin_as(&fs, case.rerun);
                fs.crash_keeping(&kept.iter().map(PathBuf::as_path).collect::<Vec<_>>());
                assert_initializable(&dirs, &fs, &context);
                dirs.begin_as(&fs, case.rerun).unwrap_or_else(|e| panic!("{context}: {e:?}"));
                fs.crash();
                dirs.assert_only_marker(&fs, case.rerun, &context);
            });
        });
    });
}
