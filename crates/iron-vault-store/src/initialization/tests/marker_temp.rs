// SPDX-License-Identifier: MPL-2.0
//! The temporary file a failed marker write leaves: the next run of the same command removes it before its own marker
//! write, in the same running service and after a power loss whose startup sweep failed. Anything at that name that is
//! not a regular file is refused and kept.

use std::path::PathBuf;

use super::*;
use crate::fault_fs::assert_trace_properties;
use crate::sweep_stale_temps;

const INIT: UnfinishedKind = UnfinishedKind::Initialization;
const IMPORT: UnfinishedKind = UnfinishedKind::Import;

/// What each command starts from: Uninitialized (`None`), or an unfinished run of either kind, so the marker written is
/// the first one, one that changes the kind, or one of the same kind.
const FOUND: [Option<UnfinishedKind>; 3] = [None, Some(INIT), Some(IMPORT)];

impl Dirs {
    fn start(&self, found: Option<UnfinishedKind>) -> FaultFs {
        let fs = self.fault_fs();
        if let Some(kind) = found {
            self.put_bytes(&fs, kind.marker().as_str(), b"");
            self.put(&fs, "identity.age");
        }
        fs
    }

    fn marker_temp(&self, kind: UnfinishedKind) -> PathBuf {
        self.state_dir.path().join(kind.marker().temp_name())
    }
}

/// Returns the number of the call at which a run of `own` from `found` creates its marker's temp file. Setting up an
/// unfinished run of the same kind creates it too, so the last create is the run's.
fn marker_create(dirs: &Dirs, found: Option<UnfinishedKind>, own: UnfinishedKind) -> usize {
    let probe = dirs.start(found);
    dirs.begin_as(&probe, own).unwrap();
    let temp = dirs.marker_temp(own);
    probe
        .trace()
        .iter()
        .rposition(|call| *call == FsCall::CreatePrivate(temp.clone()))
        .unwrap()
}

/// Checks that the retry got past the temp file: it is gone and the command's own marker is durable.
fn assert_marker_written(dirs: &Dirs, fs: &FaultFs, own: UnfinishedKind, case: &str) {
    assert_eq!(fs.contents(&dirs.marker_temp(own)), None, "{case}");
    fs.crash();
    assert_eq!(dirs.read(fs), InitializationState::Unfinished(own), "{case}");
    assert_eq!(dirs.state_names(fs), [own.marker().as_str(), "lock"], "{case}");
}

/// Fails the marker's write, file fsync or rename, and the cleanup unlink right after it, so the temp file stays. The
/// next run of the same command, with no sweep between, removes it and writes its marker.
#[test]
fn a_retry_gets_past_the_temp_file_its_failed_marker_write_left() {
    let dirs = Dirs::new("marker-temp-retry");
    [INIT, IMPORT].into_iter().for_each(|own| {
        FOUND.into_iter().for_each(|found| {
            let create = marker_create(&dirs, found, own);
            // The marker's write, file fsync and rename are the three calls after its create.
            [FsOp::WriteAll, FsOp::SyncFile, FsOp::Rename]
                .into_iter()
                .zip(1..)
                .for_each(|(op, offset)| {
                    let case = format!("{own:?} from {found:?}, {op:?}");
                    let fs = dirs.start(found);
                    let at = create + offset;
                    fs.fail_call(at, io::ErrorKind::StorageFull);
                    fs.fail_call(at + 1, io::ErrorKind::ReadOnlyFilesystem);
                    dirs.begin_as(&fs, own).unwrap_err();
                    assert_eq!(fs.trace()[at + 1], FsCall::RemoveFile(dirs.marker_temp(own)), "{case}");
                    assert!(fs.contents(&dirs.marker_temp(own)).is_some(), "{case}: no temp file left");
                    let base = fs.trace().len();
                    dirs.begin_as(&fs, own).unwrap();
                    assert_trace_properties(&fs.succeeded_since(base));
                    assert_marker_written(&dirs, &fs, own, &case);
                });
        });
    });
}

/// Cuts the power during the marker write, keeps its temp file, and fails the startup sweep that would remove it. The
/// next run of the same command removes it and writes its marker.
#[test]
fn a_run_after_power_loss_and_a_failed_sweep_gets_past_the_temp_file() {
    let dirs = Dirs::new("marker-temp-power");
    [INIT, IMPORT].into_iter().for_each(|own| {
        FOUND.into_iter().for_each(|found| {
            let case = format!("{own:?} from {found:?}");
            let create = marker_create(&dirs, found, own);
            let fs = dirs.start(found);
            fs.cut_power_after(create + 1);
            dirs.begin_as(&fs, own).unwrap_err();
            let temp = dirs.marker_temp(own);
            fs.crash_keeping(&[&temp]);
            assert!(fs.contents(&temp).is_some(), "{case}: no temp file left");
            fs.fail_first(FsOp::RemoveFile, io::ErrorKind::PermissionDenied);
            sweep_stale_temps(&dirs.state, &fs).unwrap_err();
            dirs.begin_as(&fs, own).unwrap();
            assert_marker_written(&dirs, &fs, own, &case);
        });
    });
}

/// Fails the check of the temp file, then its unlink: the marker is not written, the temp file stays and the error
/// names it. Neither failure changes the state the marker write found.
#[test]
fn a_temp_file_that_cannot_be_checked_or_removed_stops_the_marker_write() {
    let dirs = Dirs::new("marker-temp-unlink");
    [INIT, IMPORT].into_iter().for_each(|own| {
        let temp = dirs.marker_temp(own);
        let probe = dirs.fault_fs().with_durable_file(&temp, b"");
        dirs.begin_as(&probe, own).unwrap();
        let trace = probe.trace();
        [FsCall::ReadBounded(temp.clone()), FsCall::RemoveFile(temp.clone())]
            .iter()
            .for_each(|call| {
                let op = call.op();
                let fs = dirs.fault_fs().with_durable_file(&temp, b"");
                fs.fail_call(trace.iter().position(|c| c == call).unwrap(), io::ErrorKind::PermissionDenied);
                let error = dirs.begin_as(&fs, own).unwrap_err().cause;
                assert_eq!(
                    error,
                    InitStateError::MarkerTemp {
                        marker: own.marker(),
                        kind: io::ErrorKind::PermissionDenied
                    },
                    "{own:?} {op:?}"
                );
                assert!(error.to_string().contains(&own.marker().temp_name()), "{error}");
                assert!(fs.contents(&temp).is_some(), "{own:?} {op:?}");
                assert_eq!(dirs.read(&fs), InitializationState::Uninitialized, "{own:?} {op:?}");
            });
    });
}

/// A directory or a symlink at the marker's temp name is refused before anything is written, and neither it nor what a
/// symlink points at is touched.
#[test]
fn an_entry_at_the_temp_name_that_is_not_a_regular_file_is_refused_and_kept() {
    let outside = TestDir::new("marker-temp-outside");
    let target = outside.path().join("target");
    std::fs::write(&target, b"keep").unwrap();
    [INIT, IMPORT].into_iter().for_each(|own| {
        let as_dir = Dirs::new("marker-temp-dir");
        std::fs::create_dir(as_dir.marker_temp(own)).unwrap();
        let as_link = Dirs::new("marker-temp-link");
        std::os::unix::fs::symlink(&target, as_link.marker_temp(own)).unwrap();
        [as_dir, as_link].iter().for_each(|dirs| {
            let error = dirs.begin_as(&OsFs, own).unwrap_err().cause;
            assert_eq!(error, InitStateError::MarkerTempNotRegular { marker: own.marker() });
            assert!(std::fs::symlink_metadata(dirs.marker_temp(own)).is_ok(), "{own:?}: entry removed");
            assert_eq!(dirs.state_names(&OsFs), [own.marker().temp_name().as_str(), "lock"]);
        });
    });
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
}
