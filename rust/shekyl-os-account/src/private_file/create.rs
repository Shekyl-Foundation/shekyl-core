// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A file created whole, never replaced.
//!
//! The staged name is [`super::CREATING_SUFFIX`]. A [`super::Journal`] uses
//! [`super::REPLACING_SUFFIX`], and nothing here removes that name.
//! [`created_file`] is how a caller finds a file this module published: the
//! file is present, and the creating name beside it is gone.

use std::path::{Path, PathBuf};

use super::{CommitError, Kind, StagedWrite};

/// A staged file that becomes a new file and never replaces one (a store's
/// first bytes): its commit refuses when anything is at the destination.
/// One left beside a file [`created_file`] finds is removed there; one left
/// where the file is absent is removed by the next [`StagedWrite::create`].
#[derive(Debug)]
pub enum Create {}

impl super::sealed::Sealed for Create {}

impl Kind for Create {
    const STAGED_SUFFIX: &'static str = super::CREATING_SUFFIX;

    #[cfg(windows)]
    type WindowsFile = shekyl_win_sec::replace::Staged;

    #[cfg(windows)]
    fn hold(file: shekyl_win_sec::replace::Staged) -> Self::WindowsFile {
        file
    }

    #[cfg(windows)]
    fn discard_windows(file: Self::WindowsFile, _staged: &Path) -> std::io::Result<()> {
        file.discard()
    }
}

/// Why a file could not be created whole ([`create_whole`]).
#[derive(Debug)]
pub enum CreateError {
    /// Something is already at this path. It was not touched, and the
    /// staged file was removed.
    Exists(PathBuf),
    /// A step failed, as a replace's does.
    Commit(CommitError),
}

impl std::fmt::Display for CreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exists(path) => write!(
                f,
                "{} already exists, so it was not created; it was left as it is",
                path.display()
            ),
            Self::Commit(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CreateError {}

impl From<CommitError> for CreateError {
    fn from(error: CommitError) -> Self {
        Self::Commit(error)
    }
}

impl StagedWrite<Create> {
    /// Put the staged file in place as a new file, and make that durable
    /// where the platform can say so. The system refuses the step when
    /// anything is at the destination, so a file that appeared after the
    /// caller looked is never lost (module docs). The handle is the one
    /// [`StagedWrite::create`] took: a create is not resumed.
    ///
    /// # Errors
    ///
    /// [`CreateError::Exists`] when anything is at the destination, which is
    /// untouched; [`CreateError::Commit`] as a replace's commit fails. The
    /// staged file is removed, and a removal that fails too is left to the
    /// next [`StagedWrite::create`] or [`created_file`].
    pub fn commit(self) -> Result<super::Durability, CreateError> {
        #[cfg(windows)]
        {
            self.handle
                .commit_new(&self.live)
                .map(super::durability_of)
                .map_err(|error| landing_failed(&self.live, error))
        }
        #[cfg(unix)]
        {
            let landed = land_new(&self.staged, &self.live);
            if landed.is_err() {
                drop(super::remove_if_present(&self.staged));
            }
            landed.map(|()| super::Durability::Durable)
        }
    }
}

/// Create the file `live` whole, holding `bytes` with `access`: after this
/// returns, or after a crash at any point in it, `live` is absent or
/// complete. The caller holds whatever keeps a second writer of `live` out.
///
/// # Errors
///
/// [`CreateError`], as [`StagedWrite::create`] and the [`Create`] commit.
pub fn create_whole(
    live: &Path,
    bytes: &[u8],
    access: super::Access,
) -> Result<super::Durability, CreateError> {
    StagedWrite::<Create>::create(live, bytes, access)?.commit()
}

/// Whether `live` is present. When it is, the [`super::CREATING_SUFFIX`]
/// name beside it is removed, including a second name of `live` left by the
/// link landing. A [`super::Journal`]'s [`super::staged_path`] is not that
/// name and is left as it is. Absent is `false`, and nothing is removed.
///
/// This is how a path written by [`create_whole`] observes the file.
///
/// # Errors
///
/// [`CommitError::HeldOpen`] when another program held the staged name past
/// [`super::REPLACE_WAIT`] (Windows); [`CommitError::Io`] when `live` or
/// the staged name could not be read or the staged name could not be removed.
pub fn created_file(live: &Path) -> Result<bool, CommitError> {
    match std::fs::symlink_metadata(live) {
        Ok(_) => {
            super::remove_leftover(&super::staged_file::<Create>(live), live)?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(CommitError::Io {
            step: super::Step::Write,
            path: live.to_path_buf(),
            error,
        }),
    }
}

/// Put `staged` at `live`, which must not exist, and make it durable: by the
/// rename that refuses an existing destination, and where the file system
/// does not take that rename, by [`link_new`]. An existing entry of any
/// kind, a dangling link included, is [`CreateError::Exists`].
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn land_new(staged: &Path, live: &Path) -> Result<(), CreateError> {
    match rename_new(staged, live) {
        Ok(()) => sync_new(live),
        Err(error) if error.raw_os_error().is_some_and(is_flag_unsupported) => {
            link_new(staged, live)
        }
        Err(error) => Err(landing_failed(live, error)),
    }
}

/// Put `staged` at `live`, which must not exist, and make it durable:
/// [`link_new`] (Rick, 2026-12-19).
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn land_new(staged: &Path, live: &Path) -> Result<(), CreateError> {
    link_new(staged, live)
}

/// Make the new name `live` durable.
#[cfg(unix)]
fn sync_new(live: &Path) -> Result<(), CreateError> {
    super::sync_dir(super::parent(live))
        .map_err(|error| CommitError::Unsynced(live.to_path_buf(), error).into())
}

/// Whether `code` is a kernel without `renameat2` (`ENOSYS`), or a file
/// system that does not take `RENAME_NOREPLACE` (`EINVAL`).
#[cfg(target_os = "linux")]
fn is_flag_unsupported(code: i32) -> bool {
    matches!(code, libc::ENOSYS | libc::EINVAL)
}

/// Whether `code` is a file system that does not take `RENAME_EXCL`.
#[cfg(target_os = "macos")]
fn is_flag_unsupported(code: i32) -> bool {
    code == libc::ENOTSUP
}

/// Rename `staged` to `live`, refused when `live` exists.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(
    unsafe_code,
    reason = "std has no stable rename that refuses to replace"
)]
fn rename_new(staged: &Path, live: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = |path: &Path| std::ffi::CString::new(path.as_os_str().as_bytes());
    let (staged, live) = (c_path(staged)?, c_path(live)?);
    #[cfg(target_os = "linux")]
    // SAFETY: both paths are NUL-terminated and outlive the call, which only
    // reads them.
    let renamed = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            staged.as_ptr(),
            libc::AT_FDCWD,
            live.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    // SAFETY: both paths are NUL-terminated and outlive the call, which only
    // reads them.
    let renamed = unsafe { libc::renamex_np(staged.as_ptr(), live.as_ptr(), libc::RENAME_EXCL) };
    if renamed != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Give `staged`'s file the name `live`, refused when `live` exists, and
/// then take its staged name away. The new name is made durable before the
/// old one goes, so a power loss leaves the file under at least one. Once
/// `live` is linked the create has happened: a staged name that cannot be
/// removed is a second name of the same file, left to [`created_file`].
#[cfg(unix)]
fn link_new(staged: &Path, live: &Path) -> Result<(), CreateError> {
    std::fs::hard_link(staged, live).map_err(|error| landing_failed(live, error))?;
    sync_new(live)?;
    drop(super::remove_if_present(staged));
    Ok(())
}

/// A create's landing that failed: [`CreateError::Exists`] when something
/// is at `live`, else the rename's failure.
fn landing_failed(live: &Path, error: std::io::Error) -> CreateError {
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        CreateError::Exists(live.to_path_buf())
    } else {
        CreateError::Commit(super::rename_failed(live, error))
    }
}

#[cfg(test)]
mod tests {
    use super::{create_whole, Create, CreateError, StagedWrite};
    #[cfg(unix)]
    use super::{created_file, land_new, link_new};
    use std::path::Path;

    #[cfg(unix)]
    use crate::private_file::write_private;
    use crate::private_file::{check_private, staged_file, staged_path, Access};

    const OLD: &[u8] = b"a store already in place";
    const NEW: &[u8] = b"the bytes of a new store";

    /// A landing: the staged file, and where it goes.
    #[cfg(unix)]
    type Landing = fn(&Path, &Path) -> Result<(), CreateError>;

    /// Every landing this platform can reach: its own, and the link where a
    /// file system may call for it. Both run on every Unix, so the link is
    /// not left to a FreeBSD host to test.
    #[cfg(unix)]
    const LANDINGS: &[(&str, Landing)] = &[("platform", land_new), ("link", link_new)];

    /// The creating name beside `live`.
    fn creating(live: &Path) -> std::path::PathBuf {
        staged_file::<Create>(live)
    }

    /// The file is in place with its access, whole, and nothing is left
    /// beside it.
    #[test]
    fn a_create_lands_whole_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("store");
        create_whole(&live, NEW, Access::OwnerOnly).expect("nothing is there");
        check_private(&live).expect("the account's alone");
        assert_eq!(std::fs::read(&live).unwrap(), NEW);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// A create that finds a file in place refuses, leaves it
    /// byte-identical, and removes its own staged file; so does one that
    /// finds an empty file, which is a file. Red edit: rename over the
    /// destination in the commit, and the old bytes are gone.
    #[test]
    fn a_create_refuses_a_file_in_place_and_leaves_it() {
        for old in [OLD, &[]] {
            let dir = tempfile::tempdir().unwrap();
            let live = dir.path().join("store");
            std::fs::write(&live, old).unwrap();
            let before = std::fs::metadata(&live).unwrap().modified().unwrap();
            let refused = create_whole(&live, NEW, Access::OwnerOnly);
            assert!(
                matches!(&refused, Err(CreateError::Exists(path)) if *path == live),
                "{refused:?}"
            );
            assert_eq!(std::fs::read(&live).unwrap(), old);
            assert_eq!(
                std::fs::metadata(&live).unwrap().modified().unwrap(),
                before
            );
            assert!(!creating(&live).exists());
        }
    }

    /// An owned create gives the staged file its owner and mode through
    /// the creating handle: a link put at the staged name before the commit
    /// leaves its target's mode as it was, and the file it replaced was
    /// already the owner's, `0600`. Changing to another owner needs the
    /// superuser, so this names this account. Red edit: set the mode by the
    /// staged path in the commit.
    #[cfg(unix)]
    #[test]
    fn an_owned_create_changes_only_its_own_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let meta = std::fs::metadata(dir.path()).unwrap();
        let owner = crate::private_file::Owner {
            uid: meta.uid(),
            gid: meta.gid(),
        };
        let live = dir.path().join("store");
        let staged =
            StagedWrite::<Create>::create_owned(&live, NEW, Access::OwnerOnly, owner).unwrap();
        let made = std::fs::symlink_metadata(creating(&live)).unwrap();
        assert_eq!((made.uid(), made.gid()), (owner.uid, owner.gid));
        assert_eq!(made.mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(creating(&live)).unwrap(), NEW);

        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("target");
        std::fs::write(&target, OLD).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::remove_file(creating(&live)).unwrap();
        std::os::unix::fs::symlink(&target, creating(&live)).unwrap();
        drop(staged.commit());
        assert_eq!(
            std::fs::metadata(&target).unwrap().mode() & 0o777,
            0o644,
            "the target's mode is untouched"
        );
        assert_eq!(std::fs::read(&target).unwrap(), OLD);
    }

    /// The refusal is the system's at the last step, not a look beforehand:
    /// a file that appears between the write and the commit is kept.
    #[test]
    fn a_file_that_appears_before_the_commit_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("store");
        let staged = StagedWrite::<Create>::create(&live, NEW, Access::OwnerOnly).unwrap();
        std::fs::write(&live, OLD).unwrap();
        let refused = staged.commit();
        assert!(
            matches!(refused, Err(CreateError::Exists(_))),
            "{refused:?}"
        );
        assert_eq!(std::fs::read(&live).unwrap(), OLD);
        assert!(!creating(&live).exists());
    }

    /// A staged file a killed create left, part-written, is replaced by the
    /// next create. A journal's name beside the same destination is not that
    /// staged file. Red edit: remove `staged_path` from the create, and
    /// the journal is gone.
    #[test]
    fn a_leftover_staged_file_does_not_stop_the_next_create() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("store");
        let journal = staged_path(&live);
        std::fs::write(creating(&live), &NEW[..5]).unwrap();
        std::fs::write(&journal, b"journal").unwrap();
        create_whole(&live, NEW, Access::OwnerOnly).unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), NEW);
        assert!(!creating(&live).exists());
        assert_eq!(std::fs::read(&journal).unwrap(), b"journal");
    }

    /// Each landing puts the file in place, and refuses a file, a directory
    /// and a dangling link at the destination, leaving each as it was. Red
    /// edit: pass no flag to `rename_new`, and the file is replaced.
    #[cfg(unix)]
    #[test]
    fn each_landing_creates_and_never_replaces() {
        for (name, land) in LANDINGS {
            let dir = tempfile::tempdir().unwrap();
            let staged = dir.path().join("staged");
            std::fs::write(&staged, NEW).unwrap();

            let file = dir.path().join("file");
            std::fs::write(&file, OLD).unwrap();
            let folder = dir.path().join("folder");
            std::fs::create_dir(&folder).unwrap();
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).unwrap();
            for there in [&file, &folder, &link] {
                let refused = land(&staged, there);
                assert!(
                    matches!(&refused, Err(CreateError::Exists(path)) if path.as_path() == there.as_path()),
                    "{name}, {}: {refused:?}",
                    there.display()
                );
                assert_eq!(std::fs::read(&staged).unwrap(), NEW, "{name}");
            }
            assert_eq!(std::fs::read(&file).unwrap(), OLD, "{name}");
            assert!(folder.is_dir(), "{name}");
            assert!(link.is_symlink(), "{name}");

            let live = dir.path().join("live");
            land(&staged, &live).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(std::fs::read(&live).unwrap(), NEW, "{name}");
            assert!(!staged.exists(), "{name}: the staged name is gone");
        }
    }

    /// This host's temporary directory takes the platform's own rename, so
    /// the test above ran that one and not the link twice. Red edit: list
    /// the wrong flag in `rename_new`, and this is the file system's refusal.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_platforms_rename_is_the_one_tested() {
        use super::rename_new;
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        std::fs::write(&staged, NEW).unwrap();
        rename_new(&staged, &dir.path().join("live")).expect("the rename itself");
        let refused = {
            std::fs::write(&staged, NEW).unwrap();
            rename_new(&staged, &dir.path().join("live")).expect_err("it is there")
        };
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::AlreadyExists,
            "{refused}"
        );
    }

    /// A crash between the link and the unlink leaves two names on one
    /// file. Finding the file removes the creating name and leaves a
    /// journal's name, and the file, as they were. Red edit: clear
    /// `staged_path` here, and the journal is gone; clear by truncating,
    /// and the store is emptied through its other name.
    #[cfg(unix)]
    #[test]
    fn finding_the_file_removes_the_creating_name_and_leaves_a_journal() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("store");
        write_private(&live, NEW).unwrap();
        let journal = staged_path(&live);
        std::fs::write(&journal, b"journal").unwrap();
        std::fs::hard_link(&live, creating(&live)).unwrap();
        assert_eq!(std::fs::metadata(&live).unwrap().nlink(), 2);
        assert!(created_file(&live).unwrap());
        assert_eq!(std::fs::metadata(&live).unwrap().nlink(), 1);
        assert_eq!(std::fs::read(&live).unwrap(), NEW);
        assert_eq!(std::fs::read(&journal).unwrap(), b"journal");
        check_private(&live).unwrap();
        assert!(!created_file(&dir.path().join("absent")).unwrap());
        assert!(created_file(&live).unwrap());
        assert_eq!(std::fs::read(&journal).unwrap(), b"journal");
    }
}
