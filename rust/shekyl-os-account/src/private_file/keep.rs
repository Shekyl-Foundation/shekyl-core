// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Making a file this account already has private again.
//!
//! A file made through [`Access::Private`](super::Access::Private) is mode
//! `0600` from its first byte. A file that got to its path another way is
//! whatever that way left it: a build before this one that let the umask
//! choose, a copy, a restore from a backup. [`keep_private`] is the rule
//! for those: every open of such a file tightens it, so no file stays
//! readable by another account because of how it arrived.
//!
//! The change is made through the handle the function opens, which does
//! not follow a link. A name another account swapped for a link to
//! somebody else's file is refused, never changed. So is a directory: one
//! another account could write may hold what that account put there, and
//! whether to trust it is its owner's rule, not a mode to repair.
//!
//! This is the rule for a wallet's files, and it is the opposite of a key
//! file's ([`crate::key_file`]: refused, never repaired). A key another
//! account could read is replaced. A wallet is not, and its sealed files
//! open only with its password, so it is tightened and the change is the
//! caller's to log (Rick, 2026-12-23).
//!
//! No error here carries a path. The caller knows which file it asked
//! about, and what it tells its user is its own decision.

use std::path::Path;

/// What [`keep_private`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// No other account could read it.
    AlreadyPrivate,
    /// Another account could: its mode was `was`. It is now its owner's
    /// alone.
    Tightened {
        /// The permission bits it had.
        was: u32,
    },
    /// This account owns it, another account can still read it, and its
    /// mode is `mode`: the change was accepted and did nothing, or was
    /// refused. The file's volume keeps no modes (FAT, exFAT, some network
    /// mounts), where a file's mode is the mount's, or the file is marked
    /// unchangeable. Nothing this account can do through the file changes
    /// who reads it.
    ModeNotTaken {
        /// The permission bits it has.
        mode: u32,
    },
    /// This system keeps no mode on a file. Its protection is its folder's
    /// ([`Access::Private`](super::Access::Private) on Windows), and
    /// nothing was read or changed.
    FolderProtected,
}

/// Why a file could not be made private.
#[derive(Debug)]
pub enum KeepError {
    /// It could not be opened, read or changed.
    Io(std::io::Error),
    /// It is a link, a directory, or something else that is not a file.
    NotPlain,
    /// Another account owns it and others can still read it: the system
    /// refused the change, or the volume kept no mode. A volume mounted as
    /// another account's gives every file on it to that account, and a file
    /// there is this case.
    OtherOwner,
}

impl std::fmt::Display for KeepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The kind alone: an OS error's own text can name a path.
            Self::Io(error) => write!(f, "it could not be changed ({})", error.kind()),
            Self::NotPlain => f.write_str("it is a link, or not a file"),
            Self::OtherOwner => f.write_str("it belongs to another account"),
        }
    }
}

impl std::error::Error for KeepError {}

/// The mode a private file has.
#[cfg(unix)]
const PRIVATE_FILE: u32 = 0o600;
/// The bits that let anyone but the owner in.
#[cfg(unix)]
const OTHERS: u32 = 0o077;
/// A mode's permission bits.
#[cfg(unix)]
const PERMISSION_BITS: u32 = 0o7777;

/// Make the file at `path` readable and writable by its owner alone, if it
/// is not already.
///
/// A file becomes mode `0600`. One that already gives no bit to its group
/// or to others is left exactly as it is, a read-only `0400` included, and
/// is not opened. A file whose volume keeps no modes stays as the mount
/// gives it, and the answer says so ([`Kept::ModeNotTaken`]): the mode is
/// read back after the change, never assumed.
///
/// A directory is refused, not changed: whether a directory another
/// account could write is still to be trusted is its owner's rule to make,
/// and tightening it here would hide that it was ever loose.
///
/// # Errors
///
/// [`KeepError::NotPlain`] for a link, a directory, a pipe, a socket or a
/// device; [`KeepError::OtherOwner`] when the file is another account's
/// and stays readable by others; [`KeepError::Io`] when it cannot be
/// opened, read or changed.
#[cfg(unix)]
pub fn keep_private(path: &Path) -> Result<Kept, KeepError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    // The name is read first, without following a link, so a file that is
    // private already is never opened: one this account cannot read, a
    // copy the superuser made, is private all the same.
    let seen = std::fs::symlink_metadata(path).map_err(KeepError::Io)?;
    if !seen.file_type().is_file() {
        return Err(KeepError::NotPlain);
    }
    if seen.permissions().mode() & OTHERS == 0 {
        return Ok(Kept::AlreadyPrivate);
    }
    // The change goes through a handle. `O_NOFOLLOW`: a link put under the
    // name since the look above is refused at the open, so nothing below
    // acts on a file the name only points to. `O_NONBLOCK`: a pipe put
    // there returns at once, to be refused by its type.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            // The errno for a refused link differs by system, so the link is
            // named by looking. A wrong look changes the refusal's wording
            // and nothing else.
            let link = std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink());
            if link {
                KeepError::NotPlain
            } else {
                KeepError::Io(error)
            }
        })?;
    let meta = file.metadata().map_err(KeepError::Io)?;
    if !meta.file_type().is_file() {
        return Err(KeepError::NotPlain);
    }
    let was = meta.permissions().mode() & PERMISSION_BITS;
    if was & OTHERS == 0 {
        return Ok(Kept::AlreadyPrivate);
    }
    // The mode is read again after the change: a volume that keeps no modes
    // accepts the change and does nothing.
    let changed = file
        .set_permissions(std::fs::Permissions::from_mode(PRIVATE_FILE))
        .and_then(|()| file.metadata())
        .map(|after| after.permissions().mode() & PERMISSION_BITS);
    let mine = std::os::unix::fs::MetadataExt::uid(&meta) == crate::effective_uid();
    judge(was, mine, changed)
}

/// What a change of mode came to. `changed` is the mode read back after
/// the change, or the error of the change or of that read; `mine` is
/// whether this account owns the file.
///
/// Whose file it is decides what a file that stays readable comes to, not
/// how the volume answered the change. This account's own file is the
/// volume's doing or the file's own ([`Kept::ModeNotTaken`]). Another
/// account's is [`KeepError::OtherOwner`], whether the system refused the
/// change or a volume that keeps no modes accepted it and did nothing: one
/// mount option (FAT's `quiet`) is all that separates those two answers.
#[cfg(unix)]
fn judge(was: u32, mine: bool, changed: std::io::Result<u32>) -> Result<Kept, KeepError> {
    use std::io::ErrorKind;
    match changed {
        Ok(now) if now & OTHERS == 0 => Ok(Kept::Tightened { was }),
        Ok(_) if !mine => Err(KeepError::OtherOwner),
        Ok(now) => Ok(Kept::ModeNotTaken { mode: now }),
        Err(error) if !mine && error.kind() == ErrorKind::PermissionDenied => {
            Err(KeepError::OtherOwner)
        }
        Err(error)
            if mine
                && matches!(
                    error.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::Unsupported
                ) =>
        {
            Ok(Kept::ModeNotTaken { mode: was })
        }
        Err(error) => Err(KeepError::Io(error)),
    }
}

/// Make an open refuse a link at its name.
///
/// On Unix the open gets `O_NOFOLLOW`, so a name that is a link fails at
/// the open and what it points to is never opened, locked or read. It is
/// for an open made after [`keep_private`] has passed the name: a link put
/// there in between is refused as the first look would have refused it.
/// The flag replaces any custom flags the options already carry.
///
/// On other systems the options are unchanged: a private file's protection
/// there is its folder's.
pub fn refuse_link(options: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options
}

/// On this system a private file's protection is its folder's, so there is
/// no mode to tighten.
///
/// # Errors
///
/// None.
#[cfg(not(unix))]
pub fn keep_private(_path: &Path) -> Result<Kept, KeepError> {
    Ok(Kept::FolderProtected)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o7777
    }

    fn file_with_mode(dir: &Path, name: &str, mode: u32) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, b"x").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }

    /// Every mode that lets a group or anyone else in becomes `0600`, and
    /// the call says what the mode was. Red edit: return before the
    /// `set_permissions`, and each file keeps its mode.
    #[test]
    fn a_file_others_can_read_becomes_its_owners_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        for loose in [0o664, 0o644, 0o640, 0o606, 0o666, 0o777, 0o601] {
            let path = file_with_mode(dir.path(), &format!("f{loose:o}"), loose);
            assert_eq!(
                keep_private(&path).expect("kept"),
                Kept::Tightened { was: loose }
            );
            assert_eq!(mode(&path), 0o600, "{loose:04o}");
        }
    }

    /// A file that already gives others nothing is not touched: a read-only
    /// file stays read-only.
    #[test]
    fn a_private_file_keeps_its_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        for private in [0o600, 0o400, 0o700] {
            let path = file_with_mode(dir.path(), &format!("f{private:o}"), private);
            assert_eq!(keep_private(&path).expect("kept"), Kept::AlreadyPrivate);
            assert_eq!(mode(&path), private);
        }
    }

    /// An open made through [`refuse_link`] fails on a link and opens the
    /// file itself. Red edit: leave the options as they came, and the link
    /// is followed.
    #[test]
    fn an_open_that_refuses_a_link_opens_only_the_file_itself() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = file_with_mode(dir.path(), "target", 0o600);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("a link");
        let open = |path: &Path| {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true);
            refuse_link(&mut options).open(path)
        };

        assert!(open(&target).is_ok());
        assert!(open(&link).is_err(), "a link is not followed");
    }

    /// A directory is refused and keeps its mode: a directory another
    /// account could write has its own rule (the wallet's Tor directory is
    /// refused, not repaired). Red edit: tighten a directory to `0700` as a
    /// file is tightened, and the mode changes.
    #[test]
    fn a_directory_is_refused_and_keeps_its_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("d");
        std::fs::create_dir(&sub).expect("mkdir");
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        assert!(matches!(keep_private(&sub), Err(KeepError::NotPlain)));
        assert_eq!(mode(&sub), 0o775);
    }

    /// A link is refused, and the file it points to keeps its mode: the
    /// change never reaches a file the name only points to. Red edit: drop
    /// `O_NOFOLLOW`, and the target becomes `0600`.
    #[test]
    fn a_link_is_refused_and_its_target_is_not_changed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = file_with_mode(dir.path(), "target", 0o644);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(matches!(keep_private(&link), Err(KeepError::NotPlain)));
        assert_eq!(mode(&target), 0o644);
    }

    /// A pipe under the name is refused by its type, and the call returns.
    #[test]
    fn a_pipe_is_refused_without_waiting() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pipe = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        assert!(matches!(keep_private(&pipe), Err(KeepError::NotPlain)));
    }

    /// The change's outcome, case by case. A volume that keeps no modes
    /// accepts the change and does nothing (FAT, exFAT), so the mode read
    /// back decides, never the change's own success, and whose file it is
    /// decides what a file left readable comes to. Red edits: answer
    /// `Tightened` whenever the change succeeds, and the second case fails;
    /// drop the arm for another account's file whose change did nothing,
    /// and that case answers `ModeNotTaken`.
    #[test]
    fn the_mode_read_back_decides_what_the_change_came_to() {
        use std::io::{Error, ErrorKind};
        let denied = || Error::from(ErrorKind::PermissionDenied);
        assert_eq!(
            judge(0o664, true, Ok(0o600)).expect("kept"),
            Kept::Tightened { was: 0o664 }
        );
        assert_eq!(
            judge(0o755, true, Ok(0o755)).expect("kept"),
            Kept::ModeNotTaken { mode: 0o755 }
        );
        // Refused for a file this account owns: the volume's refusal, or a
        // file marked unchangeable. No other account is blamed.
        assert_eq!(
            judge(0o644, true, Err(denied())).expect("kept"),
            Kept::ModeNotTaken { mode: 0o644 }
        );
        assert_eq!(
            judge(0o644, true, Err(Error::from(ErrorKind::Unsupported))).expect("kept"),
            Kept::ModeNotTaken { mode: 0o644 }
        );
        // Refused for a file another account owns.
        assert!(matches!(
            judge(0o644, false, Err(denied())),
            Err(KeepError::OtherOwner)
        ));
        // Accepted and not made, for a file another account owns: the same
        // answer. A volume mounted as another account's gives it one way or
        // the other by a mount option.
        assert!(matches!(
            judge(0o755, false, Ok(0o755)),
            Err(KeepError::OtherOwner)
        ));
        // Another account's file this process could make private is private.
        assert_eq!(
            judge(0o644, false, Ok(0o600)).expect("kept"),
            Kept::Tightened { was: 0o644 }
        );
        // Any other failure is the disk's, whoever owns the file.
        for mine in [true, false] {
            assert!(matches!(
                judge(0o644, mine, Err(Error::other("the disk"))),
                Err(KeepError::Io(_))
            ));
        }
    }

    /// A name with nothing under it is an I/O refusal, and no refusal's
    /// text holds any part of the path.
    #[test]
    fn no_refusal_names_the_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("a-name-only-this-test-uses");
        let error = keep_private(&missing).expect_err("nothing there");
        assert!(matches!(error, KeepError::Io(_)));
        for text in [
            error.to_string(),
            KeepError::NotPlain.to_string(),
            KeepError::OtherOwner.to_string(),
        ] {
            assert!(!text.contains("a-name-only-this-test-uses"), "{text}");
            assert!(!text.contains('/'), "{text}");
        }
    }
}
