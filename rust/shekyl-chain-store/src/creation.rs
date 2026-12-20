// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What is at a store's path before an open writes, and the lock that holds
//! the answer still.
//!
//! The chain file is created whole: a complete sealed store is built in
//! memory and put in place by a step that refuses an existing destination
//! (`store/open.rs`). The path is absent or holds a complete store, whatever
//! point a kill or a power loss stopped the creation at, so an open never
//! finishes or repairs a creation. A file that is not a sealed store is
//! refused and left byte for byte.
//!
//! [`look`] is the read-only question, and [`PathGuard`] excludes a second
//! opener from before the file is looked for until the engine holds it. A
//! read-only open takes no guard. The lock file is runtime exclusion, not a
//! store schema, and it stays in the directory: deleting it would let two
//! openers lock two different files.

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use crate::backend::{Gate, Gated};

/// Whether `err` means "these bytes are not a database".
///
/// redb reports a magic mismatch, and an empty file opened rather than
/// created, as `Io(InvalidData)`; `Corrupted` is the same answer once a
/// header has been read and rejected. Any other `Io` — permissions, a full
/// disk — is an engine failure, and says nothing about the bytes.
pub(crate) fn open_is_foreign(err: &redb::DatabaseError) -> bool {
    match err {
        redb::DatabaseError::Storage(redb::StorageError::Corrupted(_)) => true,
        redb::DatabaseError::Storage(redb::StorageError::Io(io)) => {
            io.kind() == ErrorKind::InvalidData
        }
        _ => false,
    }
}

/// What a store's read-only check found, before anything is written
/// ([`ChainStore::check_with_genesis`](crate::store::ChainStore::check_with_genesis)).
///
/// Every refusal the file itself decides is the check's `Err`, the error
/// the store's open would return. These are the files the open accepts,
/// each with the write the open makes before it can serve: a check that
/// passes every store of a node before any is opened writable is what lets
/// a refused start leave every store as it found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreCheck {
    /// Nothing at the path. The open creates the store.
    Absent,
    /// The file was judged on a read-only open and admitted. The open
    /// claims it.
    Admitted,
    /// The engine must repair the file before anything can read it. Only a
    /// writable open can, and it judges the file after the repair.
    NeedsRepair,
}

impl StoreCheck {
    /// Whether the open will create the store's file. The directory is the
    /// caller's to judge.
    #[must_use]
    pub const fn creates(self) -> bool {
        matches!(self, Self::Absent)
    }

    /// This verdict, once the writable open could claim a file it will
    /// write: the account may write it and no other handle holds it.
    pub(crate) fn claimable_at(self, path: &Path) -> Result<Self, redb::DatabaseError> {
        match self {
            Self::Admitted | Self::NeedsRepair => {
                probe_claim(path)?;
                Ok(self)
            }
            Self::Absent => Ok(self),
        }
    }
}

/// Ask the engine whether its writable open could claim `path`, with nothing
/// written. The engine's lock layout is its own and changes between
/// releases, so the engine takes the lock itself, through a [`ClaimProbe`]
/// that refuses every write. Past the claim the open fails at its first
/// write, or at a repair this aborts, and closing it releases the lock. Only
/// [`redb::DatabaseError::DatabaseAlreadyOpen`] answers no: any other failure
/// past the claim is the real open's to report.
fn probe_claim(path: &Path) -> Result<(), redb::DatabaseError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| redb::DatabaseError::Storage(e.into()))?;
    let backend = redb::backends::FileBackend::new(file)?;
    let mut builder = redb::Builder::new();
    builder.set_repair_callback(redb::RepairSession::abort);
    match builder.create_with_backend(Gated::new(backend, ClaimProbe)) {
        Err(redb::DatabaseError::DatabaseAlreadyOpen) => {
            Err(redb::DatabaseError::DatabaseAlreadyOpen)
        }
        Ok(_) | Err(_) => Ok(()),
    }
}

/// The gate of a store file during [`probe_claim`]: reads and locks reach
/// the file, and every write is refused.
#[derive(Debug)]
struct ClaimProbe;

impl Gate for ClaimProbe {
    fn read(&self) {}

    fn write(&self) -> io::Result<()> {
        Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "a claim probe writes nothing",
        ))
    }
}

/// What a store file is to a read-only look, before anything is written.
///
/// The preflight ([`StoreCheck`]) and the writable open read the same
/// answer, so a file a preflight passes is one the open would not refuse on
/// its header. Taking it writes nothing: a read-only open neither creates
/// an absent file nor touches the header of one it finds. It takes no lock;
/// the open looks again under its [`PathGuard`].
///
/// [`StoreCheck`]: crate::store::StoreCheck
pub(crate) enum Look {
    /// Nothing is at the path. The open creates the store.
    Absent,
    /// A database the store judges on this read-only handle.
    Readable(redb::ReadOnlyDatabase),
    /// The engine must repair the file before anything can read it
    /// (`RepairAborted`). Only a writable open can, so only it judges.
    NeedsRepair,
    /// Bytes the engine does not read as a database, an empty file
    /// included, with its refusal of them.
    Foreign(redb::DatabaseError),
    /// The engine refused the open for another reason (permissions, a full
    /// disk): the error itself.
    Refused(redb::DatabaseError),
}

/// Take the read-only [`Look`] at `path` through `builder`.
///
/// # Errors
///
/// The directory entry could not be read.
pub(crate) fn look(builder: &redb::Builder, path: &Path) -> io::Result<Look> {
    // The directory entry, not what it points at: a dangling link occupies
    // the path, so the writable open could not create the store there.
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(absent) if absent.kind() == io::ErrorKind::NotFound => return Ok(Look::Absent),
        Err(unreadable) => return Err(unreadable),
    }
    Ok(match builder.open_read_only(path) {
        Ok(read_only) => Look::Readable(read_only),
        Err(redb::DatabaseError::RepairAborted) => Look::NeedsRepair,
        Err(refused) if open_is_foreign(&refused) => Look::Foreign(refused),
        Err(refused) => Look::Refused(refused),
    })
}

/// The sibling lock that excludes every other open of one store, from
/// before its file is looked for until the engine holds it.
///
/// The file is `<name>.creation-lock`. One open holds one guard. A second
/// `acquire` on the same thread deadlocks: the lock is the kernel's, and it
/// does not re-enter.
pub(crate) struct PathGuard {
    file: File,
}

impl PathGuard {
    /// Block until this process holds the creation lock for `store`.
    ///
    /// The lock file is created if it is absent and left in place
    /// afterwards. Failing to take the lock fails the open: an unlocked
    /// decision is the race the guard exists to close.
    ///
    /// # Errors
    ///
    /// The lock file could not be opened or locked.
    pub(crate) fn acquire(store: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            // An existing lock file stays. It is the exclusion, not data,
            // and truncating it would not release whoever holds it.
            .truncate(false)
            .open(creation_lock_path(store))?;
        file.lock()?;
        Ok(Self { file })
    }
}

impl Drop for PathGuard {
    fn drop(&mut self) {
        // Closing releases the lock. Unlock first so a platform that does
        // not drop the lock with the file still frees the next opener.
        drop(self.file.unlock());
    }
}

/// `<filename>.creation-lock` beside `store`.
pub(crate) fn creation_lock_path(store: &Path) -> PathBuf {
    let mut name = store.file_name().unwrap_or_default().to_os_string();
    name.push(".creation-lock");
    store.with_file_name(name)
}
