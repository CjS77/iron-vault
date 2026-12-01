// SPDX-License-Identifier: MPL-2.0
//! The fault filesystem: an in-memory [`StoreFs`] that records every call, fails chosen calls and models power loss.
//!
//! Durable-write bugs only show after a power cut, which ordinary tests never cause. The store's crash tests, and the
//! service's under the `test-support` feature, run a write against [`FaultFs`], fail or cut the power at one call per
//! run, and check what survives. The double keeps two views of the filesystem: the visible view is what reads see
//! now, and the durable view is what survives a crash.
//!
//! ```text
//!                      visible view                        durable view
//! file contents        changed by write_all  ──sync_file──▶  copied from the visible view
//! directory entries    changed by create,    ──sync_dir───▶  copied from the visible view, for that directory only
//!                      rename and unlink
//!
//! crash(): the visible view is thrown away, and the durable view becomes the visible view
//! ```
//!
//! The model is pessimistic: a real filesystem may keep an unsynced change, but a write that is correct here is
//! correct whether or not it does.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use crate::StoreFs;

/// The [`StoreFs`] method a call went to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsOp {
    /// [`StoreFs::create_private`].
    CreatePrivate,
    /// [`StoreFs::write_all`].
    WriteAll,
    /// [`StoreFs::sync_file`].
    SyncFile,
    /// [`StoreFs::rename`].
    Rename,
    /// [`StoreFs::remove_file`].
    RemoveFile,
    /// [`StoreFs::hard_link`].
    HardLink,
    /// [`StoreFs::sync_dir`].
    SyncDir,
    /// [`StoreFs::list_dir`].
    ListDir,
    /// [`StoreFs::read_bounded`].
    ReadBounded,
}

/// One recorded [`StoreFs`] call and the path it acted on. A call on an open file records the path the file was created
/// at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsCall {
    /// A private file was created at this path.
    CreatePrivate(PathBuf),
    /// Bytes were written to the file created at this path.
    WriteAll(PathBuf),
    /// The file created at this path was fsynced.
    SyncFile(PathBuf),
    /// A file was renamed.
    Rename {
        /// The old path.
        from: PathBuf,
        /// The new path.
        to: PathBuf,
    },
    /// The file at this path was unlinked.
    RemoveFile(PathBuf),
    /// A file was given a second name.
    HardLink {
        /// The existing name.
        from: PathBuf,
        /// The new name.
        to: PathBuf,
    },
    /// This directory was fsynced.
    SyncDir(PathBuf),
    /// This directory was listed.
    ListDir(PathBuf),
    /// The file at this path was read.
    ReadBounded(PathBuf),
}

impl FsCall {
    /// Returns the method this call went to.
    pub fn op(&self) -> FsOp {
        match self {
            Self::CreatePrivate(_) => FsOp::CreatePrivate,
            Self::WriteAll(_) => FsOp::WriteAll,
            Self::SyncFile(_) => FsOp::SyncFile,
            Self::Rename { .. } => FsOp::Rename,
            Self::RemoveFile(_) => FsOp::RemoveFile,
            Self::HardLink { .. } => FsOp::HardLink,
            Self::SyncDir(_) => FsOp::SyncDir,
            Self::ListDir(_) => FsOp::ListDir,
            Self::ReadBounded(_) => FsOp::ReadBounded,
        }
    }
}

/// An open file in a [`FaultFs`].
#[derive(Debug)]
pub struct FaultFile {
    inode: usize,
    path: PathBuf,
}

/// The fault filesystem: an in-memory [`StoreFs`] with a visible and a durable view (see the module documentation).
///
/// Calls are numbered from 0 in the order they arrive. A failed call is recorded in the trace and changes nothing.
#[derive(Debug, Default)]
pub struct FaultFs {
    state: RefCell<State>,
}

#[derive(Debug, Default)]
struct State {
    inodes: Vec<Inode>,
    visible: BTreeMap<PathBuf, usize>,
    durable: BTreeMap<PathBuf, usize>,
    trace: Vec<FsCall>,
    /// The indices in `trace` of the calls that failed, ascending.
    failed: Vec<usize>,
    faults: Vec<Fault>,
    power_cut_at: Option<usize>,
}

#[derive(Debug, Default)]
struct Inode {
    data: Vec<u8>,
    synced: Vec<u8>,
}

#[derive(Debug)]
struct Fault {
    trigger: Trigger,
    kind: io::ErrorKind,
}

#[derive(Debug)]
enum Trigger {
    Call(usize),
    FirstOf(FsOp),
}

impl FaultFs {
    /// Creates an empty filesystem with no faults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a file at `path` holding `bytes`, already durable, without recording a call.
    pub fn with_durable_file(self, path: &Path, bytes: &[u8]) -> Self {
        {
            let mut st = self.state.borrow_mut();
            let inode = st.new_inode(bytes.to_vec(), bytes.to_vec());
            st.visible.insert(path.to_path_buf(), inode);
            st.durable.insert(path.to_path_buf(), inode);
        }
        self
    }

    /// Makes call number `n` (counting from 0) fail with `kind`.
    pub fn fail_call(&self, n: usize, kind: io::ErrorKind) {
        self.state.borrow_mut().faults.push(Fault {
            trigger: Trigger::Call(n),
            kind,
        });
    }

    /// Makes the first call to `op` from now on fail with `kind`.
    pub fn fail_first(&self, op: FsOp, kind: io::ErrorKind) {
        self.state.borrow_mut().faults.push(Fault {
            trigger: Trigger::FirstOf(op),
            kind,
        });
    }

    /// Cuts the power after `k` calls: call number `k` and every later one fails and changes nothing, until
    /// [`FaultFs::crash`] restores the power.
    pub fn cut_power_after(&self, k: usize) {
        self.state.borrow_mut().power_cut_at = Some(k);
    }

    /// Simulates power loss and reboot: every unsynced change is lost, and every pending fault is cleared.
    pub fn crash(&self) {
        let mut st = self.state.borrow_mut();
        st.visible = st.durable.clone();
        st.inodes.iter_mut().for_each(|inode| inode.data = inode.synced.clone());
        st.faults.clear();
        st.power_cut_at = None;
    }

    /// Simulates power loss in which the filesystem also persisted the unsynced directory entries at `kept`.
    ///
    /// Each path in `kept` takes its visible state (present with its inode, or absent), and everything else unsynced
    /// is lost. A real filesystem may persist directory changes before an fsync and in any order. Pass a rename's two
    /// paths, the old name and the new, together, to keep or lose that rename as a whole.
    pub fn crash_keeping(&self, kept: &[&Path]) {
        {
            let mut guard = self.state.borrow_mut();
            let st = &mut *guard;
            kept.iter().for_each(|path| match st.visible.get(*path).copied() {
                Some(inode) => {
                    st.durable.insert(path.to_path_buf(), inode);
                }
                None => {
                    st.durable.remove(*path);
                }
            });
        }
        self.crash();
    }

    /// Returns every call so far, in order.
    pub fn trace(&self) -> Vec<FsCall> {
        self.state.borrow().trace.clone()
    }

    /// Returns the calls from number `from` on that succeeded, in order.
    ///
    /// This is the trace to pass to [`assert_trace_properties`]. A failed rename or unlink, such as one of a file that
    /// is not there, changed nothing that a directory fsync must keep.
    pub fn succeeded_since(&self, from: usize) -> Vec<FsCall> {
        let st = self.state.borrow();
        let succeeded = |i: &usize| st.failed.binary_search(i).is_err();
        (from..st.trace.len())
            .filter(succeeded)
            .filter_map(|i| st.trace.get(i).cloned())
            .collect()
    }

    /// Returns the visible contents of the file at `path`, or `None` if there is none, without recording a call.
    pub fn contents(&self, path: &Path) -> Option<Vec<u8>> {
        let st = self.state.borrow();
        st.data_at(path).ok().map(<[u8]>::to_vec)
    }

    /// Records `call`, then runs `apply` unless a fault or power cut fails it.
    fn call<T>(&self, call: FsCall, apply: impl FnOnce(&mut State) -> io::Result<T>) -> io::Result<T> {
        let mut st = self.state.borrow_mut();
        let index = st.trace.len();
        let op = call.op();
        st.trace.push(call);
        let result = match st.take_fault(index, op) {
            Some(kind) => Err(io::Error::new(kind, format!("injected fault at call {index}"))),
            None => apply(&mut st),
        };
        if result.is_err() {
            st.failed.push(index);
        }
        result
    }
}

impl State {
    fn new_inode(&mut self, data: Vec<u8>, synced: Vec<u8>) -> usize {
        self.inodes.push(Inode { data, synced });
        self.inodes.len() - 1
    }

    /// Returns the error kind call `index` must fail with, or `None` if it succeeds. A matching one-shot fault is used
    /// up.
    fn take_fault(&mut self, index: usize, op: FsOp) -> Option<io::ErrorKind> {
        if self.power_cut_at.is_some_and(|k| index >= k) {
            return Some(io::ErrorKind::Other);
        }
        let position = self.faults.iter().position(|f| match f.trigger {
            Trigger::Call(n) => n == index,
            Trigger::FirstOf(o) => o == op,
        })?;
        Some(self.faults.remove(position).kind)
    }

    fn inode_at(&self, path: &Path) -> io::Result<usize> {
        self.visible
            .get(path)
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
    }

    fn data_at(&self, path: &Path) -> io::Result<&[u8]> {
        let inode = self.inode_at(path)?;
        self.inodes
            .get(inode)
            .map(|i| i.data.as_slice())
            .ok_or_else(|| io::Error::other("unknown file handle"))
    }

    fn inode_mut(&mut self, inode: usize) -> io::Result<&mut Inode> {
        self.inodes.get_mut(inode).ok_or_else(|| io::Error::other("unknown file handle"))
    }
}

impl StoreFs for FaultFs {
    type File = FaultFile;

    fn create_private(&self, path: &Path) -> io::Result<FaultFile> {
        self.call(FsCall::CreatePrivate(path.to_path_buf()), |st| {
            if st.visible.contains_key(path) {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "file exists"));
            }
            let inode = st.new_inode(Vec::new(), Vec::new());
            st.visible.insert(path.to_path_buf(), inode);
            Ok(FaultFile {
                inode,
                path: path.to_path_buf(),
            })
        })
    }

    fn write_all(&self, file: &mut FaultFile, bytes: &[u8]) -> io::Result<()> {
        self.call(FsCall::WriteAll(file.path.clone()), |st| {
            st.inode_mut(file.inode)?.data.extend_from_slice(bytes);
            Ok(())
        })
    }

    fn sync_file(&self, file: &FaultFile) -> io::Result<()> {
        self.call(FsCall::SyncFile(file.path.clone()), |st| {
            let inode = st.inode_mut(file.inode)?;
            inode.synced = inode.data.clone();
            Ok(())
        })
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.call(
            FsCall::Rename {
                from: from.to_path_buf(),
                to: to.to_path_buf(),
            },
            |st| {
                let inode = st.inode_at(from)?;
                st.visible.remove(from);
                st.visible.insert(to.to_path_buf(), inode);
                Ok(())
            },
        )
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.call(FsCall::RemoveFile(path.to_path_buf()), |st| {
            st.inode_at(path)?;
            st.visible.remove(path);
            Ok(())
        })
    }

    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.call(
            FsCall::HardLink {
                from: from.to_path_buf(),
                to: to.to_path_buf(),
            },
            |st| {
                let inode = st.inode_at(from)?;
                if st.visible.contains_key(to) {
                    return Err(io::Error::new(io::ErrorKind::AlreadyExists, "file exists"));
                }
                st.visible.insert(to.to_path_buf(), inode);
                Ok(())
            },
        )
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.call(FsCall::SyncDir(dir.to_path_buf()), |st| {
            st.durable.retain(|path, _| path.parent() != Some(dir));
            let entries: Vec<_> = st
                .visible
                .iter()
                .filter(|(path, _)| path.parent() == Some(dir))
                .map(|(p, &i)| (p.clone(), i))
                .collect();
            st.durable.extend(entries);
            Ok(())
        })
    }

    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        self.call(FsCall::ListDir(dir.to_path_buf()), |st| {
            // BTreeMap order over paths with one parent is file-name order, so the result is already sorted.
            let in_dir = st.visible.keys().filter(|path| path.parent() == Some(dir));
            Ok(in_dir.filter_map(|path| path.file_name()).map(OsString::from).collect())
        })
    }

    fn read_bounded(&self, path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
        self.call(FsCall::ReadBounded(path.to_path_buf()), |st| {
            let data = st.data_at(path)?;
            match u64::try_from(data.len()) {
                Ok(len) if len <= max_len => Ok(data.to_vec()),
                _ => Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    format!("file is longer than {max_len} bytes"),
                )),
            }
        })
    }
}

/// Asserts the durable-write rules on a call trace:
///
/// - every rename and hard link is followed, sooner or later, by an fsync of the new name's directory, and every unlink
///   by an fsync of its directory;
/// - every durable replace, a rename of `.<name>.tmp` to `<name>` in one directory, is followed by an fsync of that
///   directory before the next rename, hard link or unlink that changes a name in it, so each replace is durable before
///   the next change. Other renames may share one fsync, as the two of a publish do;
/// - every write is fsynced before its file is renamed or linked into place.
///
/// A rename between two directories changes both, but only the new name's directory must be fsynced after it. Creating a
/// file is not a change: each writer creates its file under a temporary or partial name, and the rename or link that
/// puts it in place is one.
///
/// A failed call changed nothing, so pass a trace without failed calls: [`FaultFs::succeeded_since`], or the trace of a
/// run in which every call succeeded. A durable replace whose failed fsync is left out counts as unsynced, so any change to
/// its directory before another fsync fails the check, even a retry of that replace.
pub fn assert_trace_properties(trace: &[FsCall]) {
    assert_changes_and_writes_are_synced(trace);
    assert_eq!(
        change_before_replace_sync(trace),
        None,
        "a durable replace has no directory fsync before its directory's next change (replace, change): {trace:?}"
    );
}

/// Finds a durable replace whose directory changes again before it is fsynced. Returns the positions of the first such
/// replace and of that change. A replace that nothing follows is left to [`assert_changes_and_writes_are_synced`].
fn change_before_replace_sync(trace: &[FsCall]) -> Option<(usize, usize)> {
    trace.iter().enumerate().find_map(|(i, call)| {
        let dir = replaced_in(call)?;
        let mut until_sync = trace.iter().enumerate().skip(i + 1).take_while(|(_, c)| !syncs_dir(c, dir));
        until_sync.find(|(_, c)| changes_dir(c, dir)).map(|(change, _)| (i, change))
    })
}

/// Returns the directory in which `call` makes a durable replace, or `None` if `call` is anything else.
///
/// The temporary name is compared as an [`OsString`], since a traced path need not be UTF-8.
fn replaced_in(call: &FsCall) -> Option<&Path> {
    let FsCall::Rename { from, to } = call else { return None };
    let mut temp = OsString::from(".");
    temp.push(to.file_name()?);
    temp.push(".tmp");
    (*from == to.with_file_name(temp)).then(|| to.parent()).flatten()
}

/// Returns `true` if `call` renames, links or unlinks a name in `dir`. A rename between two directories changes both:
/// it removes a name from one and adds a name to the other. A hard link leaves its source's directory as it was.
fn changes_dir(call: &FsCall, dir: &Path) -> bool {
    let in_dir = |path: &Path| path.parent() == Some(dir);
    match call {
        FsCall::Rename { from, to } => in_dir(from) || in_dir(to),
        FsCall::HardLink { to: path, .. } | FsCall::RemoveFile(path) => in_dir(path),
        _ => false,
    }
}

fn syncs_dir(call: &FsCall, dir: &Path) -> bool {
    matches!(call, FsCall::SyncDir(d) if d == dir)
}

/// Asserts every rule of [`assert_trace_properties`] but the one on a durable replace's next change.
fn assert_changes_and_writes_are_synced(trace: &[FsCall]) {
    let synced_dir_after = |i: usize, path: &Path| path.parent().is_some_and(|dir| trace[i..].iter().any(|c| syncs_dir(c, dir)));
    trace.iter().enumerate().for_each(|(i, call)| match call {
        FsCall::Rename { to, .. } => assert!(synced_dir_after(i, to), "rename at {i} has no directory fsync: {trace:?}"),
        FsCall::HardLink { to, .. } => assert!(synced_dir_after(i, to), "hard link at {i} has no directory fsync: {trace:?}"),
        FsCall::RemoveFile(path) => assert!(synced_dir_after(i, path), "unlink at {i} has no directory fsync: {trace:?}"),
        FsCall::WriteAll(path) => {
            let placed = trace[i..]
                .iter()
                .position(|c| matches!(c, FsCall::Rename { from, .. } | FsCall::HardLink { from, .. } if from == path))
                .map(|j| i + j);
            let sync = trace[i..].iter().position(|c| *c == FsCall::SyncFile(path.clone())).map(|j| i + j);
            assert!(
                matches!((sync, placed), (Some(s), Some(p)) if s < p),
                "write at {i} is not fsynced before its rename or link: {trace:?}"
            );
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use super::*;
    use crate::durable::replace_in;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn unsynced_contents_are_lost_on_crash() {
        let fs = FaultFs::new();
        let mut f = fs.create_private(&p("/d/a")).unwrap();
        fs.write_all(&mut f, b"x").unwrap();
        fs.sync_dir(&p("/d")).unwrap();
        fs.crash();
        assert_eq!(fs.contents(&p("/d/a")).unwrap(), b"");
    }

    #[test]
    fn rename_without_dir_sync_is_undone_by_crash() {
        let fs = FaultFs::new()
            .with_durable_file(&p("/d/a"), b"old")
            .with_durable_file(&p("/d/b"), b"new");
        fs.rename(&p("/d/b"), &p("/d/a")).unwrap();
        assert_eq!(fs.contents(&p("/d/a")).unwrap(), b"new");
        fs.crash();
        assert_eq!(fs.contents(&p("/d/a")).unwrap(), b"old");
        assert_eq!(fs.contents(&p("/d/b")).unwrap(), b"new");
    }

    #[test]
    fn synced_rename_survives_crash() {
        let fs = FaultFs::new().with_durable_file(&p("/d/b"), b"new");
        fs.rename(&p("/d/b"), &p("/d/a")).unwrap();
        fs.sync_dir(&p("/d")).unwrap();
        fs.crash();
        assert_eq!(fs.contents(&p("/d/a")).unwrap(), b"new");
        assert_eq!(fs.contents(&p("/d/b")), None);
    }

    #[test]
    fn kept_entries_survive_a_crash_as_a_whole_rename() {
        let new_fs = || {
            let fs = FaultFs::new()
                .with_durable_file(&p("/d/a"), b"old")
                .with_durable_file(&p("/d/b"), b"new");
            fs.rename(&p("/d/b"), &p("/d/a")).unwrap();
            fs
        };
        let kept = new_fs();
        kept.crash_keeping(&[&p("/d/a"), &p("/d/b")]);
        assert_eq!(kept.contents(&p("/d/a")).unwrap(), b"new");
        assert_eq!(kept.contents(&p("/d/b")), None);
        let lost = new_fs();
        lost.crash_keeping(&[]);
        assert_eq!(lost.contents(&p("/d/a")).unwrap(), b"old");
        assert_eq!(lost.contents(&p("/d/b")).unwrap(), b"new");
    }

    #[test]
    fn sync_dir_touches_only_that_directory() {
        let fs = FaultFs::new();
        fs.create_private(&p("/d/a")).unwrap();
        fs.create_private(&p("/e/a")).unwrap();
        fs.sync_dir(&p("/d")).unwrap();
        fs.crash();
        assert!(fs.contents(&p("/d/a")).is_some());
        assert!(fs.contents(&p("/e/a")).is_none());
    }

    #[test]
    fn faults_fail_once_and_change_nothing() {
        let fs = FaultFs::new();
        fs.fail_call(0, io::ErrorKind::PermissionDenied);
        fs.fail_first(FsOp::CreatePrivate, io::ErrorKind::StorageFull);
        assert_eq!(fs.create_private(&p("/d/a")).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs.create_private(&p("/d/a")).unwrap_err().kind(), io::ErrorKind::StorageFull);
        assert!(fs.contents(&p("/d/a")).is_none());
        fs.create_private(&p("/d/a")).unwrap();
        assert_eq!(fs.trace().len(), 3);
    }

    #[test]
    fn power_cut_fails_every_later_call_until_crash() {
        let fs = FaultFs::new();
        fs.cut_power_after(1);
        fs.create_private(&p("/d/a")).unwrap();
        assert!(fs.sync_dir(&p("/d")).is_err());
        assert!(fs.create_private(&p("/d/b")).is_err());
        fs.crash();
        assert!(fs.contents(&p("/d/a")).is_none());
        fs.create_private(&p("/d/b")).unwrap();
    }

    #[test]
    fn hard_link_refuses_an_existing_name_and_needs_a_dir_sync() {
        let fs = FaultFs::new()
            .with_durable_file(&p("/d/a"), b"new")
            .with_durable_file(&p("/d/c"), b"other");
        assert_eq!(
            fs.hard_link(&p("/d/a"), &p("/d/c")).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        fs.hard_link(&p("/d/a"), &p("/d/b")).unwrap();
        assert_eq!(fs.contents(&p("/d/b")).unwrap(), b"new");
        fs.crash();
        assert_eq!(fs.contents(&p("/d/b")), None);
        fs.hard_link(&p("/d/a"), &p("/d/b")).unwrap();
        fs.sync_dir(&p("/d")).unwrap();
        fs.crash();
        assert_eq!(fs.contents(&p("/d/b")).unwrap(), b"new");
    }

    #[test]
    fn succeeded_since_leaves_out_failed_calls() {
        let fs = FaultFs::new().with_durable_file(&p("/d/a"), b"");
        fs.remove_file(&p("/d/x")).unwrap_err();
        fs.remove_file(&p("/d/a")).unwrap();
        fs.sync_dir(&p("/d")).unwrap();
        assert_eq!(fs.succeeded_since(0), [FsCall::RemoveFile(p("/d/a")), FsCall::SyncDir(p("/d"))]);
        assert_eq!(fs.succeeded_since(2), [FsCall::SyncDir(p("/d"))]);
    }

    #[test]
    fn list_dir_is_sorted_and_flat() {
        let fs = FaultFs::new()
            .with_durable_file(&p("/d/c"), b"")
            .with_durable_file(&p("/d/a"), b"")
            .with_durable_file(&p("/e/b"), b"");
        assert_eq!(fs.list_dir(&p("/d")).unwrap(), ["a", "c"]);
    }

    #[test]
    fn read_bounded_and_missing_files() {
        let fs = FaultFs::new().with_durable_file(&p("/d/a"), b"1234");
        assert_eq!(fs.read_bounded(&p("/d/a"), 4).unwrap(), b"1234");
        assert_eq!(fs.read_bounded(&p("/d/a"), 3).unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(fs.remove_file(&p("/d/x")).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(fs.rename(&p("/d/x"), &p("/d/y")).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    fn rename(from: &str, to: &str) -> FsCall {
        FsCall::Rename { from: p(from), to: p(to) }
    }

    fn sync(dir: &str) -> FsCall {
        FsCall::SyncDir(p(dir))
    }

    /// Asserts that `trace` breaks only the rule on a durable replace's next change, at `expected` (replace, change).
    fn assert_only_an_early_change(trace: &[FsCall], expected: (usize, usize)) {
        assert_changes_and_writes_are_synced(trace);
        assert_eq!(change_before_replace_sync(trace), Some(expected), "{trace:?}");
        let refused = std::panic::catch_unwind(|| assert_trace_properties(trace)).unwrap_err();
        let message = refused.downcast_ref::<String>().unwrap();
        assert!(message.contains("a durable replace has no directory fsync before"), "{message}");
    }

    #[test]
    fn trace_properties_refuse_two_durable_replaces_that_share_an_fsync() {
        // The real writer makes the calls, so a change to how it names its temporary files fails this test.
        let fs = FaultFs::new();
        ["a", "b"].iter().for_each(|name| replace_in(&fs, &p("/d"), name, b"new").unwrap());
        let mut trace = fs.trace();
        assert_trace_properties(&trace);
        let first_sync = trace.iter().position(|call| *call == sync("/d")).unwrap();
        trace.remove(first_sync);
        // Each replace creates, writes and fsyncs its temporary file, then renames it.
        assert_only_an_early_change(&trace, (3, 7));
    }

    #[test]
    fn trace_properties_refuse_any_change_before_a_durable_replace_is_synced() {
        let changes = [
            rename("/d/x", "/d/y"),
            rename("/d/x", "/e/x"),
            rename("/e/x", "/d/x"),
            FsCall::HardLink {
                from: p("/e/x"),
                to: p("/d/x"),
            },
            FsCall::RemoveFile(p("/d/x")),
        ];
        changes.into_iter().for_each(|change| {
            let replace = rename("/d/.a.tmp", "/d/a");
            let syncs = [sync("/d"), sync("/e")];
            let early: Vec<_> = [replace.clone(), change.clone()].into_iter().chain(syncs.clone()).collect();
            assert_only_an_early_change(&early, (0, 1));
            let in_order: Vec<_> = [replace, sync("/d"), change].into_iter().chain(syncs).collect();
            assert_trace_properties(&in_order);
        });
    }

    #[test]
    fn another_directory_neither_breaks_nor_meets_the_durable_replace_rule() {
        let replace = || rename("/d/.a.tmp", "/d/a");
        let elsewhere = [
            rename("/e/.a.tmp", "/e/a"),
            sync("/e"),
            FsCall::RemoveFile(p("/d/sub/x")),
            sync("/d/sub"),
            FsCall::HardLink {
                from: p("/d/a"),
                to: p("/e/b"),
            },
            sync("/e"),
        ];
        let unbroken: Vec<_> = [replace()].into_iter().chain(elsewhere).chain([sync("/d")]).collect();
        assert_trace_properties(&unbroken);
        let unmet = [replace(), sync("/e"), FsCall::RemoveFile(p("/d/x")), sync("/d")];
        assert_only_an_early_change(&unmet, (0, 2));
    }

    #[test]
    fn trace_properties_accept_an_approval_whose_publish_shares_one_fsync() {
        // The renames and directory fsyncs `config approve` makes: the pending config, the reserved version, the staged
        // approval and the commit, each a durable replace, then the publish.
        let trace = [
            rename("/etc/.config.toml.pending.tmp", "/etc/config.toml.pending"),
            sync("/etc"),
            rename("/state/.approval.age.tmp", "/state/approval.age"),
            sync("/state"),
            rename("/etc/.config.toml.sig.staged.tmp", "/etc/config.toml.sig.staged"),
            sync("/etc"),
            rename("/state/.approval.age.tmp", "/state/approval.age"),
            sync("/state"),
            rename("/etc/config.toml.pending", "/etc/config.toml"),
            rename("/etc/config.toml.sig.staged", "/etc/config.toml.sig"),
            sync("/etc"),
        ];
        assert_trace_properties(&trace);
    }

    #[test]
    fn a_last_durable_replace_still_needs_a_directory_fsync() {
        let trace = [rename("/d/.a.tmp", "/d/a"), sync("/d"), rename("/d/.b.tmp", "/d/b")];
        assert_eq!(change_before_replace_sync(&trace), None);
        let refused = std::panic::catch_unwind(|| assert_trace_properties(&trace)).unwrap_err();
        let message = refused.downcast_ref::<String>().unwrap();
        assert!(message.starts_with("rename at 2 has no directory fsync"), "{message}");
    }

    #[test]
    fn a_rename_is_a_durable_replace_only_from_its_own_temporary_name() {
        let replaced = rename("/d/.a.tmp", "/d/a");
        assert_eq!(replaced_in(&replaced), Some(p("/d").as_path()));
        let others = [
            ("/d/.other.tmp", "/d/a"),
            ("/d/.a.age.tmp", "/d/a"),
            ("/d/.a.tmp", "/d/a.age"),
            ("/d/a.tmp", "/d/a"),
            ("/d/.a.tmp~", "/d/a"),
            ("/d/.a.partial", "/d/a"),
            ("/e/.a.tmp", "/d/a"),
            ("/d/.a.tmp", "/d/e/a"),
            ("/d/.a.tmp", "/"),
        ];
        others.iter().for_each(|(from, to)| {
            assert_eq!(replaced_in(&rename(from, to)), None, "{from} to {to}");
        });
        assert_trace_properties(&[rename("/d/.other.tmp", "/d/a"), FsCall::RemoveFile(p("/d/x")), sync("/d")]);
        assert_trace_properties(&[rename("/e/.a.tmp", "/d/a"), FsCall::RemoveFile(p("/d/x")), sync("/d")]);
    }

    #[test]
    fn durable_replace_names_need_not_be_utf_8() {
        let path = |name: &[u8]| p("/d").join(OsStr::from_bytes(name));
        let to = path(b"\xff");
        let replaced = FsCall::Rename {
            from: path(b".\xff.tmp"),
            to: to.clone(),
        };
        assert_eq!(replaced_in(&replaced), Some(p("/d").as_path()));
        // Both names read the same when converted lossily.
        let other = FsCall::Rename {
            from: path(b".\xfe.tmp"),
            to,
        };
        assert_eq!(replaced_in(&other), None);
    }
}
