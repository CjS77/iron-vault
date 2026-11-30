// SPDX-License-Identifier: MPL-2.0
//! The config copy `import` leaves beside the bundle: the bundle's `config.toml` entry, which `config approve` reads in
//! the CLI because the CLI cannot always read the service's config directory
//! ([migration bundle: the config copy](../../../../../design/migration-bundle.md#the-config-copy)).
//!
//! The file is created empty before the request, so a name already taken shows before any prompt. Once the import has
//! committed, the config is written to a temporary file beside it, which then takes its name with a rename. So the name
//! always holds an empty file or the whole config, even if the process is killed or the power fails, and a partial
//! config is never left for the owner to approve.
//!
//! The directory may be writable by other processes, so before it renames over a file or removes one, `import` checks
//! that the name still holds the file it created. A process that is killed can leave the empty file, and a temporary
//! file, whose name never ends in `.toml`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use iron_vault_store::ConfigDigest;
use iron_vault_store::migration_bundle::{BundleDecoder, EntryName};

/// The bytes of the bundle read at a time while the decoder looks for the config entry.
const READ_CHUNK: usize = 64 * 1024;

/// How many temporary names an import tries before it gives up.
const TEMPORARY_NAMES: usize = 100;

/// `<bundle>.config.toml`, or the temporary file that takes its name: a file created and owned by one `import`. Dropping
/// it removes the file unless it was kept, or its name holds another file by then.
#[derive(Debug)]
pub struct ConfigCopy {
    /// Open until the drop has run: a file that replaces this one at `path` cannot get its inode number while it is open.
    file: File,
    path: PathBuf,
    stage: Stage,
}

/// How far a [`ConfigCopy`]'s file has come, which decides when its drop may remove it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Created and never written, so any bytes in it are another process's.
    Empty,
    /// This process has started to write it. It has its temporary name or, after the rename, the copy's.
    Written,
    /// Whole, under the copy's name, with the directory fsynced.
    Kept,
}

/// The steps that write the copy and put it in place. The tests make each one fail in turn.
trait Steps {
    fn write(&self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)
    }

    fn sync_file(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn sync_dir(&self, dir: &File) -> io::Result<()> {
        dir.sync_all()
    }
}

/// The real steps.
struct OsSteps;

impl Steps for OsSteps {}

impl ConfigCopy {
    /// Creates `<bundle>.config.toml` with `O_CREAT | O_EXCL` and mode `0600`, so a copy an earlier import left, or any
    /// other file of that name, is never overwritten. The error names the file for the owner to move.
    pub fn create(bundle: &Path) -> Result<Self, String> {
        let mut name = OsString::from(bundle.as_os_str());
        name.push(".config.toml");
        let path = PathBuf::from(name);
        Self::create_new(&path).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => format!("{} already exists; move or remove it", path.display()),
            _ => format!("cannot create {}: {e}", path.display()),
        })
    }

    /// Creates a temporary file in `dir`, `.iron-vault-import.<n>.partial` with the first `n` that is free. A taken name,
    /// such as one a killed import left, is skipped and its file never opened. The bundle's name is not part of it, so
    /// the name is never too long where the copy's is not.
    fn create_temporary(dir: &Path) -> Result<Self, String> {
        (1..=TEMPORARY_NAMES)
            .map(|n| Self::create_new(&dir.join(format!(".iron-vault-import.{n}.partial"))))
            .find(|created| !matches!(created, Err(e) if e.kind() == io::ErrorKind::AlreadyExists))
            .unwrap_or_else(|| Err(io::ErrorKind::AlreadyExists.into()))
            .map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => format!(
                    "{} has too many files named .iron-vault-import.<n>.partial; remove them",
                    dir.display()
                ),
                _ => format!("cannot create a temporary file in {}: {e}", dir.display()),
            })
    }

    /// Creates `path` with `O_CREAT | O_EXCL`, which follows no symlink, and mode `0600`.
    fn create_new(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            stage: Stage::Empty,
        })
    }

    /// The copy's path, exactly as created.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Puts `bundle`'s config entry in place as the copy, once its BLAKE2b-256 equals `committed`, the digest the service
    /// took from the approval state the vault identity opened. The bundle is opened again by path and decoded no further
    /// than that entry, so no `age` entry is opened. On an error no copy is kept: what this process created is removed,
    /// and a file that has replaced it is left alone.
    pub fn fill(self, bundle: &Path, committed: &[u8; 32]) -> Result<Self, String> {
        self.fill_with(&OsSteps, bundle, committed)
    }

    fn fill_with(self, steps: &impl Steps, bundle: &Path, committed: &[u8; 32]) -> Result<Self, String> {
        let config = config_entry(bundle)?;
        if ConfigDigest::of(&config).as_bytes() != committed {
            return Err(format!("{} no longer holds the config the import committed", bundle.display()));
        }
        self.replace_with(steps, &config)
    }

    /// Writes `config` to a temporary file, fsyncs it, renames it over this still empty file and fsyncs the directory.
    ///
    /// If that last fsync fails, the name already holds the whole config, but a power cut could undo the rename. The
    /// copy is then removed as after any other failure, so the owner is never told there is no copy while one is there.
    fn replace_with(self, steps: &impl Steps, config: &[u8]) -> Result<Self, String> {
        let parent = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        // Opened before the rename, so a directory that cannot be opened to fsync it fails while the copy is still empty.
        let dir = File::open(parent).map_err(|e| format!("cannot open {}: {e}", parent.display()))?;
        let mut temporary = Self::create_temporary(parent)?;
        temporary.write(steps, config)?;
        self.ensure_own()?;
        // A file that takes the name after that check is still overwritten. `RENAME_EXCHANGE` could swap it back, but NFS and
        // exFAT do not support it, and a kill between the two swaps would leave that file under the temporary name.
        steps
            .rename(&temporary.path, &self.path)
            .map_err(|e| format!("cannot rename {} to {}: {e}", temporary.path.display(), self.path.display()))?;
        temporary.path.clone_from(&self.path);
        steps
            .sync_dir(&dir)
            .map_err(|e| format!("cannot fsync {}: {e}", parent.display()))?;
        temporary.stage = Stage::Kept;
        Ok(temporary)
    }

    /// Writes all of `config` and fsyncs the file.
    fn write(&mut self, steps: &impl Steps, config: &[u8]) -> Result<(), String> {
        self.stage = Stage::Written;
        steps
            .write(&mut self.file, config)
            .and_then(|()| steps.sync_file(&self.file))
            .map_err(|e| format!("cannot write {}: {e}", self.path.display()))
    }

    /// Fails unless the name still holds this process's own file.
    fn ensure_own(&self) -> Result<(), String> {
        let name = self.path.display();
        match self.is_own() {
            Ok(true) => Ok(()),
            Ok(false) => Err(format!(
                "{name} is no longer the empty file the import created; what is there now was left alone"
            )),
            Err(e) => Err(format!("cannot check {name}: {e}")),
        }
    }

    /// Whether the name, with no symlink followed, still holds the file this process created, by device and inode. If
    /// this process has not written that file, it must also still be empty.
    fn is_own(&self) -> io::Result<bool> {
        let created = self.file.metadata()?;
        match fs::symlink_metadata(&self.path) {
            Ok(found) => Ok(found.is_file()
                && (found.dev(), found.ino()) == (created.dev(), created.ino())
                && (self.stage != Stage::Empty || found.len() == 0)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Removes the file if it is this process's own. A file that takes the name between the check and the unlink is still
    /// removed, because an unlink cannot compare first.
    fn remove_own(&self) -> io::Result<()> {
        if self.is_own()? { fs::remove_file(&self.path) } else { Ok(()) }
    }
}

impl Drop for ConfigCopy {
    /// Removes the file however the import ended, unless [`ConfigCopy::fill`] kept it or it is no longer this process's
    /// own. A file that cannot be removed is named on stderr, so the owner does not take it for a copy that was kept.
    fn drop(&mut self) {
        if self.stage != Stage::Kept
            && let Err(e) = self.remove_own()
        {
            let name = self.path.display();
            let _ = writeln!(io::stderr(), "iron-vault: warning: cannot remove {name}: {e}; do not approve it");
        }
    }
}

/// The bundle's `config.toml` entry, decoded as the file is read and no further.
fn config_entry(bundle: &Path) -> Result<Vec<u8>, String> {
    let name = bundle.display();
    let mut file = File::open(bundle).map_err(|e| format!("cannot open {name}: {e}"))?;
    let mut decoder = BundleDecoder::new();
    let mut chunk = vec![0; READ_CHUNK];
    loop {
        if let Some(config) = decoder.entry(&EntryName::Config) {
            return Ok(config.to_vec());
        }
        match file.read(&mut chunk).map_err(|e| format!("cannot read {name}: {e}"))? {
            0 => return Err(format!("{name} ends before its config")),
            read => decoder
                .push(&chunk[..read])
                .map_err(|e| format!("{name} is no longer a bundle: {e}"))?,
        }
    }
}

/// `path` as one shell word: unquoted when it holds only characters a shell leaves alone, else in single quotes.
pub fn shell_word(path: &Path) -> String {
    let text = path.to_string_lossy();
    let plain = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        text.into_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use iron_vault_store::migration_bundle::{BundleEncoder, BundleHeader};
    use iron_vault_store::{ApproverId, VaultId};

    use super::super::approve_step;
    use super::*;

    /// Cut anywhere after its first line, this config still parses.
    const CONFIG: &[u8] = b"schema_version = 1\n# the rest of the source's config\n";

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("iron-vault-config-copy-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A whole bundle of one approver and no record, around `config`.
    fn bundle_with(config: &[u8], dir: &Path) -> PathBuf {
        let vault_id = VaultId::from_bytes([
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
        ]);
        let header = BundleHeader::new(vault_id.unwrap(), 1, 0).unwrap();
        let mut bytes = Vec::new();
        {
            let mut encoder = BundleEncoder::new(&mut bytes, header).unwrap();
            [EntryName::ExportedIdentity, EntryName::Manifest, EntryName::ApprovalState]
                .into_iter()
                .for_each(|name| encoder.write_entry(name, b"age").unwrap());
            encoder.write_entry(EntryName::Config, config).unwrap();
            encoder.write_entry(EntryName::Approver(ApproverId::generate()), b"age").unwrap();
            encoder.finish().unwrap();
        }
        let path = dir.join("vault.bundle");
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn a_config_that_matches_the_committed_digest_is_kept_with_mode_0600() {
        let dir = scratch("match");
        let bundle = bundle_with(CONFIG, &dir);
        let copy = ConfigCopy::create(&bundle).unwrap();
        let path = copy.path().to_path_buf();
        let kept = copy.fill(&bundle, ConfigDigest::of(CONFIG).as_bytes()).unwrap();
        assert_eq!(fs::read(&path).unwrap(), CONFIG);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        drop(kept);
        assert!(path.exists(), "a kept copy outlives its handle");
    }

    #[test]
    fn a_config_that_differs_from_the_committed_digest_leaves_no_copy() {
        let dir = scratch("differs");
        let bundle = bundle_with(b"schema_version = 2\n", &dir);
        let copy = ConfigCopy::create(&bundle).unwrap();
        let path = copy.path().to_path_buf();
        let refused = copy.fill(&bundle, ConfigDigest::of(CONFIG).as_bytes()).unwrap_err();
        assert!(refused.contains("no longer holds the config"), "{refused}");
        assert!(!path.exists());
    }

    #[test]
    fn a_bundle_that_ends_before_its_config_or_is_gone_leaves_no_copy() {
        let dir = scratch("short");
        let bundle = dir.join("vault.bundle");
        fs::write(&bundle, b"").unwrap();
        let copy = ConfigCopy::create(&bundle).unwrap();
        let path = copy.path().to_path_buf();
        assert!(copy.fill(&bundle, &[0; 32]).unwrap_err().contains("ends before its config"));
        assert!(!path.exists());
        let copy = ConfigCopy::create(&bundle).unwrap();
        assert!(copy.fill(&dir.join("absent"), &[0; 32]).unwrap_err().contains("cannot open"));
    }

    #[test]
    fn a_taken_name_is_refused_and_left_alone() {
        let dir = scratch("taken");
        let bundle = dir.join("vault.bundle");
        fs::write(dir.join("vault.bundle.config.toml"), b"mine").unwrap();
        let refused = ConfigCopy::create(&bundle).unwrap_err();
        assert!(refused.contains("vault.bundle.config.toml already exists"), "{refused}");
        assert_eq!(fs::read(dir.join("vault.bundle.config.toml")).unwrap(), b"mine");
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Step {
        Write,
        SyncFile,
        Rename,
        SyncDir,
    }

    /// Fails one step and runs the others. Before each step, and after a partial write, it records what the copy's name
    /// holds, which is what a process killed there would leave.
    struct FailAt<'a> {
        step: Step,
        copy: &'a Path,
        seen: RefCell<Vec<(Step, Vec<u8>)>>,
        /// Runs just before the failure.
        meanwhile: &'a dyn Fn(),
    }

    impl<'a> FailAt<'a> {
        fn new(step: Step, copy: &'a Path) -> Self {
            Self {
                step,
                copy,
                seen: RefCell::default(),
                meanwhile: &|| (),
            }
        }

        fn look(&self, step: Step) {
            self.seen.borrow_mut().push((step, fs::read(self.copy).unwrap()));
        }

        fn reach(&self, step: Step) -> io::Result<()> {
            self.look(step);
            if self.step != step {
                return Ok(());
            }
            (self.meanwhile)();
            Err(io::Error::other("injected"))
        }
    }

    impl Steps for FailAt<'_> {
        fn write(&self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
            self.reach(Step::Write).inspect_err(|_| {
                file.write_all(&bytes[..19]).unwrap();
                self.look(Step::Write);
            })?;
            OsSteps.write(file, bytes)
        }

        fn sync_file(&self, file: &File) -> io::Result<()> {
            self.reach(Step::SyncFile)?;
            OsSteps.sync_file(file)
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.reach(Step::Rename)?;
            OsSteps.rename(from, to)
        }

        fn sync_dir(&self, dir: &File) -> io::Result<()> {
            self.reach(Step::SyncDir)?;
            OsSteps.sync_dir(dir)
        }
    }

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_failed_step_never_shows_a_partial_copy_and_leaves_neither_file_nor_approval_command() {
        let steps = [
            (Step::Write, "cannot write"),
            (Step::SyncFile, "cannot write"),
            (Step::Rename, "cannot rename"),
            (Step::SyncDir, "cannot fsync"),
        ];
        steps.into_iter().for_each(|(step, message)| {
            let dir = scratch(&format!("fail-{step:?}"));
            let bundle = bundle_with(CONFIG, &dir);
            let copy = ConfigCopy::create(&bundle).unwrap();
            let path = copy.path().to_path_buf();
            let faults = FailAt::new(step, &path);

            let filled = copy.fill_with(&faults, &bundle, ConfigDigest::of(CONFIG).as_bytes());

            let refused = filled.as_ref().unwrap_err();
            assert!(refused.contains(message) && refused.contains("injected"), "{step:?}: {refused}");
            let seen = faults.seen.borrow();
            assert_eq!(seen.last().unwrap().0, step, "{step:?} was reached");
            seen.iter().for_each(|(at, bytes)| {
                let expected = if *at == Step::SyncDir { CONFIG } else { b"" };
                assert_eq!(bytes, expected, "{step:?}: the copy at {at:?}");
            });
            assert_eq!(names(&dir), ["vault.bundle"], "{step:?}");
            let next = approve_step(filled.ok().as_ref());
            assert!(next.contains("your copy of the source's config"), "{step:?}: {next}");
            assert!(!next.contains(".config.toml"), "{step:?}: {next}");
        });
    }

    #[test]
    fn a_file_that_replaces_the_copy_before_a_failed_directory_fsync_is_left_alone() {
        let dir = scratch("fail-replaced");
        let bundle = bundle_with(CONFIG, &dir);
        let copy = ConfigCopy::create(&bundle).unwrap();
        let path = copy.path().to_path_buf();
        fs::write(dir.join("other"), b"mine").unwrap();
        let mut faults = FailAt::new(Step::SyncDir, &path);
        let replace = || fs::rename(dir.join("other"), &path).unwrap();
        faults.meanwhile = &replace;
        let refused = copy.fill_with(&faults, &bundle, ConfigDigest::of(CONFIG).as_bytes()).unwrap_err();
        assert!(refused.contains("cannot fsync"), "{refused}");
        assert_eq!(fs::read(&path).unwrap(), b"mine");
        assert_eq!(names(&dir), ["vault.bundle", "vault.bundle.config.toml"]);
    }

    #[test]
    fn a_reserved_file_replaced_removed_or_written_by_another_process_is_left_alone() {
        type Change = fn(&Path, &Path);
        let changes: [(&str, Change, Option<&[u8]>); 5] = [
            (
                "replaced",
                |path, other| {
                    fs::write(other, b"mine").unwrap();
                    fs::rename(other, path).unwrap();
                },
                Some(b"mine"),
            ),
            (
                "replaced-empty",
                |path, _| {
                    fs::remove_file(path).unwrap();
                    fs::write(path, b"").unwrap();
                },
                Some(b""),
            ),
            (
                "linked",
                |path, other| {
                    fs::rename(path, other).unwrap();
                    symlink(other, path).unwrap();
                },
                Some(b""),
            ),
            ("written", |path, _| fs::write(path, b"mine").unwrap(), Some(b"mine")),
            ("removed", |path, _| fs::remove_file(path).unwrap(), None),
        ];
        changes.into_iter().for_each(|(name, change, left)| {
            let dir = scratch(name);
            let bundle = bundle_with(CONFIG, &dir);
            [true, false].into_iter().for_each(|fill| {
                let copy = ConfigCopy::create(&bundle).unwrap();
                let path = copy.path().to_path_buf();
                change(&path, &dir.join("other"));
                let changed = names(&dir);
                if fill {
                    let refused = copy.fill(&bundle, ConfigDigest::of(CONFIG).as_bytes()).unwrap_err();
                    assert!(refused.contains("no longer the empty file"), "{name}: {refused}");
                } else {
                    drop(copy);
                }
                assert_eq!(fs::read(&path).ok().as_deref(), left, "{name}, fill {fill}");
                assert_eq!(names(&dir), changed, "{name}, fill {fill}");
                let _ = fs::remove_file(&path);
            });
        });
    }

    #[test]
    fn a_copy_that_is_never_filled_is_removed() {
        let dir = scratch("unfilled");
        drop(ConfigCopy::create(&dir.join("vault.bundle")).unwrap());
        assert!(names(&dir).is_empty());
    }

    #[test]
    fn temporary_files_an_earlier_import_left_are_skipped_and_left_alone() {
        let dir = scratch("leftover");
        let bundle = bundle_with(CONFIG, &dir);
        let leftover = |n: usize| dir.join(format!(".iron-vault-import.{n}.partial"));
        fs::write(leftover(1), b"schema").unwrap();
        fs::write(dir.join("target"), b"mine").unwrap();
        symlink(dir.join("target"), leftover(2)).unwrap();
        symlink(dir.join("absent"), leftover(3)).unwrap();
        let before = names(&dir);

        let copy = ConfigCopy::create(&bundle).unwrap();
        let kept = copy.fill(&bundle, ConfigDigest::of(CONFIG).as_bytes()).unwrap();

        assert_eq!(fs::read(kept.path()).unwrap(), CONFIG);
        assert_eq!(fs::read(leftover(1)).unwrap(), b"schema");
        assert_eq!(fs::read(dir.join("target")).unwrap(), b"mine");
        fs::remove_file(kept.path()).unwrap();
        assert_eq!(names(&dir), before);
    }

    #[test]
    fn a_directory_with_every_temporary_name_taken_keeps_no_copy_and_names_the_files() {
        let dir = scratch("leftovers");
        let bundle = bundle_with(CONFIG, &dir);
        (1..=TEMPORARY_NAMES).for_each(|n| fs::write(dir.join(format!(".iron-vault-import.{n}.partial")), b"").unwrap());
        let before = names(&dir);
        let copy = ConfigCopy::create(&bundle).unwrap();
        let refused = copy.fill(&bundle, ConfigDigest::of(CONFIG).as_bytes()).unwrap_err();
        assert!(refused.contains("too many files named .iron-vault-import.<n>.partial"), "{refused}");
        assert_eq!(names(&dir), before);
    }

    #[test]
    fn a_bundle_name_that_just_leaves_room_for_the_copys_name_still_gets_a_copy() {
        let dir = scratch("long");
        let bundle = dir.join("b".repeat(255 - ".config.toml".len()));
        fs::rename(bundle_with(CONFIG, &dir), &bundle).unwrap();
        let copy = ConfigCopy::create(&bundle).unwrap();
        let kept = copy.fill(&bundle, ConfigDigest::of(CONFIG).as_bytes()).unwrap();
        assert_eq!(fs::read(kept.path()).unwrap(), CONFIG);
    }

    #[test]
    fn a_plain_path_is_left_alone_and_anything_else_is_single_quoted() {
        assert_eq!(
            shell_word(Path::new("dir/vault.bundle.config.toml")),
            "dir/vault.bundle.config.toml"
        );
        assert_eq!(shell_word(Path::new("my vault.bundle")), "'my vault.bundle'");
        assert_eq!(shell_word(Path::new("it's$(x)")), r"'it'\''s$(x)'");
    }
}
