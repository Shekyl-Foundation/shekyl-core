// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The channel's files in the server's data directory, the one its
//! exclusive lock covers (RT-O34; Rick, 2026-11-14): the server's key, its
//! public bundle, a service's console key, and the enrolled set's store.
//!
//! Each is readable by the serving account alone, written and checked by
//! `shekyl-os-account`'s [`private_file`], the rule the tunnel's and a
//! remote CLI's keys follow too. A key file anyone else can read is refused
//! at start, never repaired: whoever can read it is the server.

use std::path::{Path, PathBuf};

use shekyl_os_account::private_file::{
    self, Access, CommitError, CreateError, HeldOpen, PrivateFileError,
};
use shekyl_rpc_channel::handshake::{KeyFileError, StaticKeypair};

/// The files' names: `shekyl-rpc-rendezvous`'s, which the clients that read
/// them use too.
pub use shekyl_rpc_rendezvous::{
    CHANNEL_BUNDLE_FILE as BUNDLE_FILE, CHANNEL_KEY_FILE as KEY_FILE, CONSOLE_KEY_FILE,
};

/// The word an operator's line uses for the program that serves the channel.
///
/// The daemon's lines say `daemon`, which is what they said before this
/// crate existed. A second host passes its own word: one word, so the
/// line's `'s` reads as that program's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Program {
    noun: &'static str,
}

impl Program {
    /// The daemon's word. Passing it keeps the daemon's lines as they are.
    pub const DAEMON: Self = Self { noun: "daemon" };

    /// `noun` is how the operator's lines name the serving program.
    #[must_use]
    pub const fn new(noun: &'static str) -> Self {
        Self { noun }
    }

    /// The word, as a line interpolates it.
    #[must_use]
    pub const fn noun(self) -> &'static str {
        self.noun
    }
}

/// Why a channel file cannot be used.
#[derive(Debug)]
pub enum FileRefused {
    /// It could not be read or written.
    Io(PathBuf, std::io::Error),
    /// Someone other than the serving account can read it, or it is not
    /// the account's. The program is who the line says may read it.
    Exposed(PathBuf, String, Program),
    /// It is not a key file this build reads.
    Key(PathBuf, KeyFileError),
    /// Another program held its staged file open past the wait.
    HeldOpen(HeldOpen),
    /// Its read-only attribute is set, which refused its replace.
    ReadOnly(PathBuf),
    /// It was to be a new file, and one appeared there first. That one is
    /// untouched.
    AlreadyThere(PathBuf),
}

impl std::fmt::Display for FileRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(path, e) => write!(f, "{}: {e}", path.display()),
            Self::Exposed(path, why, program) => write!(
                f,
                "{} {why}; only the {noun}'s account may read it, so it is refused, not repaired",
                path.display(),
                noun = program.noun(),
            ),
            Self::Key(path, e) => write!(f, "{}: {e}", path.display()),
            Self::HeldOpen(held) => held.fmt(f),
            Self::ReadOnly(path) => PrivateFileError::ReadOnly(path.clone()).fmt(f),
            Self::AlreadyThere(path) => CreateError::Exists(path.clone()).fmt(f),
        }
    }
}

impl std::error::Error for FileRefused {}

impl FileRefused {
    /// `error`, as this crate reports it. `program` is who an exposed file's
    /// line says may read it.
    #[must_use]
    pub fn from_private(error: PrivateFileError, program: Program) -> Self {
        match error {
            PrivateFileError::Io(path, e) => Self::Io(path, e),
            PrivateFileError::Exposed(path, why) => Self::Exposed(path, why, program),
            PrivateFileError::HeldOpen(held) => Self::HeldOpen(held),
            PrivateFileError::ReadOnly(path) => Self::ReadOnly(path),
        }
    }

    /// [`from_private`](Self::from_private) for a commit's error.
    #[must_use]
    pub fn from_commit(error: CommitError, program: Program) -> Self {
        Self::from_private(PrivateFileError::from(error), program)
    }

    /// [`from_private`](Self::from_private) for a create's error. A file
    /// already at the path is [`Self::AlreadyThere`].
    #[must_use]
    pub fn from_create(error: CreateError, program: Program) -> Self {
        match error {
            CreateError::Exists(path) => Self::AlreadyThere(path),
            CreateError::Commit(error) => Self::from_commit(error, program),
        }
    }
}

/// The key at `path`, read and checked; `None` when there is none yet.
///
/// # Errors
///
/// [`FileRefused`]: unreadable, readable by another account, or not a key.
pub fn read_key(path: &Path, program: Program) -> Result<Option<StaticKeypair>, FileRefused> {
    read_key_with(path, private_file::read_private, program)
}

/// The console key at `path`. An administrator of this machine may read
/// it, as well as the account that wrote it ([`private_file::read_console`]).
///
/// # Errors
///
/// [`FileRefused`], as [`read_key`].
pub fn read_console_key(
    path: &Path,
    program: Program,
) -> Result<Option<StaticKeypair>, FileRefused> {
    read_key_with(path, private_file::read_console, program)
}

fn read_key_with<B>(
    path: &Path,
    read: fn(&Path) -> Result<Option<B>, PrivateFileError>,
    program: Program,
) -> Result<Option<StaticKeypair>, FileRefused>
where
    B: std::ops::Deref,
    B::Target: AsRef<[u8]>,
{
    let Some(bytes) = read(path).map_err(|error| FileRefused::from_private(error, program))? else {
        return Ok(None);
    };
    StaticKeypair::from_key_file(bytes.deref().as_ref())
        .map(Some)
        .map_err(|e| FileRefused::Key(path.to_path_buf(), e))
}

/// Create the file `path` holding `bytes`, readable by this account alone
/// from the creating call, and whole in one step that never replaces a file
/// (Rick, 2026-12-19): a start killed at any point leaves no file or a
/// complete one. The caller holds the data directory's lock. A file already
/// there is observed with [`read_created_key`] or
/// [`private_file::created_file`], which removes the creating name beside
/// it. This function does not.
///
/// # Errors
///
/// [`FileRefused::AlreadyThere`] when a file is at `path`, which is
/// untouched; otherwise as [`replace_private`].
pub fn create_private(path: &Path, bytes: &[u8], program: Program) -> Result<(), FileRefused> {
    let durability = private_file::create_whole(path, bytes, Access::OwnerOnly)
        .map_err(|error| FileRefused::from_create(error, program))?;
    note_durability(path, &durability, program);
    Ok(())
}

/// The key [`create_private`] published at `path`, or `None` when there is
/// no file. The creating name beside a file that is there is removed.
/// A journal's staged name is not that name.
///
/// # Errors
///
/// [`FileRefused`], as [`read_key`]. A file that was present and is then
/// gone is [`FileRefused::Io`].
pub fn read_created_key(
    path: &Path,
    program: Program,
) -> Result<Option<StaticKeypair>, FileRefused> {
    if !private_file::created_file(path)
        .map_err(|error| FileRefused::from_commit(error, program))?
    {
        return Ok(None);
    }
    match read_key(path, program)? {
        Some(key) => Ok(Some(key)),
        None => Err(FileRefused::Io(
            path.to_path_buf(),
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "the key file was removed while it was being read",
            ),
        )),
    }
}

/// Replace the file at `path` with `bytes`, readable by this account alone.
/// The bytes are the file's journal until the rename, so a reader sees the
/// old key or the new one.
///
/// # Errors
///
/// [`FileRefused::Io`] when a step fails.
pub fn replace_private(path: &Path, bytes: &[u8], program: Program) -> Result<(), FileRefused> {
    let replaced = private_file::replace_private(path, bytes)
        .map_err(|error| FileRefused::from_private(error, program))?;
    note_replaced(path, &replaced, program);
    Ok(())
}

/// Log that `path` was written but its save is not confirmed to survive a
/// power loss, and why (Rick, 2026-11-19). The server goes on: its
/// supported storage is a local NTFS volume on Windows or a local disk on
/// Unix (`INSTALLATION_GUIDE.md`, "Supported storage"), and on anything
/// else it says so here rather than silently.
pub fn warn_unconfirmed(path: &Path, why: &private_file::Unconfirmed, program: Program) {
    tracing::warn!(
        target: "global",
        "{} was written, but {why}; the {noun}'s supported storage is a local NTFS \
         volume on Windows or a local disk on Unix",
        path.display(),
        noun = program.noun(),
    );
}

/// [`warn_unconfirmed`] when a commit of `path` is not confirmed.
pub fn note_durability(path: &Path, durability: &private_file::Durability, program: Program) {
    if let private_file::Durability::Unconfirmed(why) = durability {
        warn_unconfirmed(path, why, program);
    }
}

/// [`note_durability`] for a replace that wrote `path`.
pub fn note_replaced(path: &Path, replaced: &private_file::Replaced, program: Program) {
    if let private_file::Replaced::Written(durability) = replaced {
        note_durability(path, durability, program);
    }
}

/// The store file at `path` judged without writing: `false` when there is
/// none (a first start makes it), `true` when it is this account's alone.
/// The ceilings and the console cell are what admission trusts, so a store
/// anyone else can read or write is refused, not repaired.
///
/// # Errors
///
/// [`FileRefused::Io`] when it cannot be read; [`FileRefused::Exposed`]
/// when another account can read it, it is not this account's, or it is a
/// link.
pub fn existing_private_store(path: &Path, program: Program) -> Result<bool, FileRefused> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            private_file::check_private(path)
                .map_err(|error| FileRefused::from_private(error, program))?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(FileRefused::Io(path.to_path_buf(), e)),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const PROGRAM: Program = Program::DAEMON;

    /// A key file is whole or absent: one part-written by a killed start is
    /// the creating name, which the next create replaces, and a key in place
    /// is never replaced by a create. A journal's name beside the same path
    /// is left. Red edit: write through `private_file::write_private`, and
    /// the part-written creating file stays; remove [`private_file::staged_path`]
    /// instead, and the journal is the file that disappears.
    #[test]
    fn a_key_file_is_created_whole_and_never_replaced() {
        use shekyl_os_account::private_file::Create;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        let creating = private_file::staged_file::<Create>(&path);
        let journal = private_file::staged_path(&path);
        std::fs::write(&creating, b"half a k").unwrap();
        std::fs::write(&journal, b"a journal").unwrap();
        let key = StaticKeypair::generate().unwrap();
        create_private(&path, &key.to_key_file(), PROGRAM).unwrap();
        assert!(!creating.exists());
        assert_eq!(std::fs::read(&journal).unwrap(), b"a journal");
        let other = StaticKeypair::generate().unwrap().to_key_file();
        assert!(matches!(
            create_private(&path, &other, PROGRAM),
            Err(FileRefused::AlreadyThere(there)) if there == path
        ));
        let kept = read_key(&path, PROGRAM).unwrap().expect("the key");
        assert_eq!(kept.public().fingerprint(), key.public().fingerprint());
    }

    /// A key left under its creating name as well is read, and that name
    /// goes. The journal name beside it stays. Red edit: read with
    /// `read_key` instead of `read_created_key`, and the creating name stays.
    #[test]
    fn a_key_left_under_both_names_is_read_and_the_journal_stays() {
        use shekyl_os_account::private_file::Create;
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        let key = StaticKeypair::generate().unwrap();
        create_private(&path, &key.to_key_file(), PROGRAM).unwrap();
        let creating = private_file::staged_file::<Create>(&path);
        let journal = private_file::staged_path(&path);
        std::fs::hard_link(&path, &creating).unwrap();
        std::fs::write(&journal, b"a journal").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 2);
        let read = read_created_key(&path, PROGRAM).unwrap().expect("the key");
        assert_eq!(read.public().fingerprint(), key.public().fingerprint());
        assert!(!creating.exists());
        assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 1);
        assert_eq!(std::fs::read(&journal).unwrap(), b"a journal");
    }

    /// A key is written owner-only and reads back to the same identity; a
    /// key file another account can read is refused. Red edit: drop the
    /// mode test in `private`, and the 0640 key is read.
    #[test]
    fn a_key_file_is_the_accounts_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        assert!(read_created_key(&path, PROGRAM).unwrap().is_none());
        let key = StaticKeypair::generate().unwrap();
        create_private(&path, &key.to_key_file(), PROGRAM).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let read = read_created_key(&path, PROGRAM).unwrap().expect("the key");
        assert_eq!(read.public().fingerprint(), key.public().fingerprint());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let Err(refused) = read_key(&path, PROGRAM) else {
            panic!("an exposed key was read");
        };
        assert!(
            refused.to_string().contains("only the daemon's account"),
            "{refused}"
        );
        let Err(echo) = read_key(&path, Program::new("echo")) else {
            panic!("an exposed key was read");
        };
        assert!(
            echo.to_string().contains("only the echo's account"),
            "{echo}"
        );
        assert!(
            !echo.to_string().contains("daemon"),
            "a second host's refusal named the daemon: {echo}"
        );
    }

    /// A replacement lands whole, private, over the old key.
    #[test]
    fn a_replacement_is_private_and_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONSOLE_KEY_FILE);
        private_file::write_private(&path, &StaticKeypair::generate().unwrap().to_key_file())
            .unwrap();
        let new = StaticKeypair::generate().unwrap();
        replace_private(&path, &new.to_key_file(), PROGRAM).unwrap();
        let read = read_key(&path, PROGRAM).unwrap().expect("the new key");
        assert_eq!(read.public().fingerprint(), new.public().fingerprint());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
