// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One file for each sealed block (`STAKING_SERVICE.md` STS-Q18, "The
//! keystore crate").
//!
//! The store is a directory only the half's account can enter, judged once
//! when the store is opened. A block's file is created whole under a staged
//! name, synced and put in place by a step the system refuses when anything
//! is already at the name, so a crash leaves the block absent or complete
//! and a stored block is never replaced. A read opens the name without
//! following a link, judges the open handle's owner and access, and copies
//! at most the kind's sealed length and one byte more: a longer file comes
//! back one byte too long and `shekyl-crypto-pq` refuses it by length, the
//! only length rule there is. A removal takes the block's name and any
//! staged name a crash left beside it, then syncs the directory.

use std::io;
use std::path::{Path, PathBuf};

use shekyl_crypto_pq::archival_p::PersonaBlockKind;
use shekyl_os_account::key_file::{read_key_file, KeyFileError};
use shekyl_os_account::private_file::{
    create_whole, created_file, staged_file, sync_dir, Access, CommitError, Create, CreateError,
    Durability,
};
use zeroize::Zeroizing;

/// A block the store holds: the kind and, for a persona's two kinds, the
/// slot. A persona's block with no slot, or a body-store block with one,
/// cannot be named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredBlock {
    /// Slot `p_slot`'s custody block: the custody half's.
    Custody(u32),
    /// Slot `p_slot`'s serving block: the serving half's.
    Serving(u32),
    /// The serving half's body-store key. Not a persona's: no slot.
    BodyStore,
}

impl StoredBlock {
    /// The block's kind, which fixes its sealed length.
    #[must_use]
    pub const fn kind(self) -> PersonaBlockKind {
        match self {
            Self::Custody(_) => PersonaBlockKind::Custody,
            Self::Serving(_) => PersonaBlockKind::Serving,
            Self::BodyStore => PersonaBlockKind::BodyStore,
        }
    }

    /// The block's file name in the store. The slot in the name says where
    /// to look; the slot a block belongs to is its header's.
    fn file_name(self) -> String {
        match self {
            Self::Custody(p_slot) => format!("custody-{p_slot}"),
            Self::Serving(p_slot) => format!("serving-{p_slot}"),
            Self::BodyStore => "body-store".to_owned(),
        }
    }
}

impl std::fmt::Display for StoredBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Custody(p_slot) => write!(f, "persona {p_slot}'s custody block"),
            Self::Serving(p_slot) => write!(f, "persona {p_slot}'s serving block"),
            Self::BodyStore => f.write_str("the body-store key's block"),
        }
    }
}

/// What [`BlockStore::remove`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removed {
    /// The block, or a staged name a crash left for it, was there and is
    /// gone.
    Removed,
    /// Nothing was there.
    Absent,
}

/// Why the store refused. Each names the block, never its bytes.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The store's directory is not one only this account can enter, or
    /// cannot be read.
    #[error("the keystore directory {}: {why}", dir.display())]
    Directory {
        /// The directory.
        dir: PathBuf,
        /// What is wrong with it.
        why: String,
    },
    /// The block is already stored. It was left as it is: a stored block is
    /// never replaced.
    #[error("{block} is already stored, and a stored block is never replaced")]
    Exists {
        /// The block.
        block: StoredBlock,
    },
    /// The block's file could not be read, or another account can reach it,
    /// or it is a link.
    #[error("{block}: {error}")]
    Read {
        /// The block.
        block: StoredBlock,
        /// Why.
        #[source]
        error: KeyFileError,
    },
    /// The block could not be written.
    #[error("{block} was not written: {error}")]
    Write {
        /// The block.
        block: StoredBlock,
        /// Why.
        #[source]
        error: CreateError,
    },
    /// A staged name a crash left beside the block could not be cleared.
    #[error("{block}: {error}")]
    Leftover {
        /// The block.
        block: StoredBlock,
        /// Why.
        #[source]
        error: CommitError,
    },
    /// The block, or the staged name beside it, could not be removed, or
    /// the directory could not be synced after it.
    #[error("{block} was not removed: {error}")]
    Remove {
        /// The block.
        block: StoredBlock,
        /// Why.
        #[source]
        error: io::Error,
    },
}

/// The files of one half's blocks, in a directory only its account can
/// enter.
#[derive(Debug)]
pub struct BlockStore {
    dir: PathBuf,
}

impl BlockStore {
    /// The store in `dir`, which must exist and be this account's alone: on
    /// Unix owned by this account with no permission for its group or
    /// others; on Windows with no principal but this account, SYSTEM and
    /// Administrators able to list it or write it, adding a file included.
    /// Making the
    /// directory is the half's install's.
    ///
    /// # Errors
    ///
    /// [`StoreError::Directory`] when it is missing, a link, not a
    /// directory, another account's, or another account can enter or list
    /// it.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        judge_directory(dir).map_err(|why| StoreError::Directory {
            dir: dir.to_path_buf(),
            why,
        })?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn path(&self, block: StoredBlock) -> PathBuf {
        self.dir.join(block.file_name())
    }

    /// The sealed bytes of `block`, for `shekyl-crypto-pq` to open; `None`
    /// when it is not stored. A staged name a crash left beside a stored
    /// block is removed first. At most the kind's sealed length and one byte
    /// more is read, and the length is the opener's to judge.
    ///
    /// # Errors
    ///
    /// [`StoreError::Leftover`] when a staged name could not be cleared;
    /// [`StoreError::Read`] when the file cannot be read, is a link, or
    /// another account can reach it.
    pub fn read(&self, block: StoredBlock) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let path = self.path(block);
        if !created_file(&path).map_err(|error| StoreError::Leftover { block, error })? {
            return Ok(None);
        }
        read_key_file(&path, block.kind().sealed_bytes())
            .map_err(|error| StoreError::Read { block, error })
    }

    /// Store `sealed`, the sealed form of `block` from `shekyl-crypto-pq`, as
    /// a new file this account alone can read. Returns whether the step that
    /// put it in place is known to survive a power loss.
    ///
    /// # Errors
    ///
    /// [`StoreError::Exists`] when the block is already stored, which is left
    /// as it is; [`StoreError::Write`] when a step of the write failed, and
    /// then the block is not stored.
    pub fn write(&self, block: StoredBlock, sealed: &[u8]) -> Result<Durability, StoreError> {
        match create_whole(&self.path(block), sealed, Access::OwnerOnly) {
            Ok(durability) => Ok(durability),
            Err(CreateError::Exists(_)) => Err(StoreError::Exists { block }),
            Err(error) => Err(StoreError::Write { block, error }),
        }
    }

    /// Remove `block` when its persona ends (STS-Q18). The staged name goes
    /// first and the block's own name last, so a crash between the two
    /// leaves the block stored and the end of the persona is done again.
    /// The directory is synced after.
    ///
    /// # Errors
    ///
    /// [`StoreError::Remove`] when a name could not be removed or the
    /// directory could not be synced.
    pub fn remove(&self, block: StoredBlock) -> Result<Removed, StoreError> {
        let path = self.path(block);
        let remove = |path: &Path| match std::fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(StoreError::Remove { block, error }),
        };
        let staged = remove(&staged_file::<Create>(&path))?;
        let live = remove(&path)?;
        if !(staged || live) {
            return Ok(Removed::Absent);
        }
        sync_dir(&self.dir).map_err(|error| StoreError::Remove { block, error })?;
        Ok(Removed::Removed)
    }
}

/// Whether only this account can enter `dir`: the reason it is refused, or
/// nothing.
#[cfg(unix)]
fn judge_directory(dir: &Path) -> Result<(), String> {
    shekyl_os_account::directory::account_alone(dir, shekyl_os_account::effective_uid())
        .map(drop)
        .map_err(|fault| fault.clause(None))
}

/// Whether only this account, SYSTEM and Administrators can list `dir` or
/// write it: the reason it is refused, or nothing. Listing is refused, as
/// on Unix, where no other account may enter: the names say which personas
/// the half holds. Every write right is refused, adding a file included,
/// unlike the rule for a directory above a file that already exists
/// (`directory_write_grantees`): a block not yet stored has no file, and a
/// principal that could add one at its name would keep that block from
/// ever being stored. Each block file is judged again at its read, by its
/// handle.
#[cfg(windows)]
fn judge_directory(dir: &Path) -> Result<(), String> {
    use shekyl_win_sec::dacl::{read_grantees, write_grantees, DaclError, Grantee};
    let meta = std::fs::symlink_metadata(dir).map_err(|error| error.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("it is not a directory".to_owned());
    }
    let other = |grantees: Result<Vec<Grantee>, DaclError>| -> Result<Option<String>, String> {
        Ok(grantees
            .map_err(|error| error.to_string())?
            .into_iter()
            .find_map(|grantee| match grantee {
                Grantee::Permitted => None,
                Grantee::Other(sid) => Some(sid),
            }))
    };
    if let Some(sid) = other(read_grantees(dir))? {
        return Err(format!("{sid} can list it"));
    }
    match other(write_grantees(dir))? {
        None => Ok(()),
        Some(sid) => Err(format!("{sid} can add, remove or replace a file in it")),
    }
}
