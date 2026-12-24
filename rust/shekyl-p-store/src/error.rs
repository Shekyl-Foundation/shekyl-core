// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Store faults. The serve loop collapses every one of these to a 503;
//! variants exist for the local counter and the fill driver's log.

/// Why a body-store read or write could not complete.
#[derive(Debug)]
pub enum StoreError {
    /// redb could not open, read, or write.
    Backend {
        /// Local diagnostic; never on the wire.
        detail: String,
    },
    /// An existing file's schema byte is not this crate's.
    Schema {
        /// What the file carried.
        found: u8,
    },
    /// A sealed chunk failed authentication after servability was
    /// settled. The response head may already be on the wire; the loop
    /// can only close.
    Corrupt {
        /// Local diagnostic; never on the wire.
        detail: String,
    },
    /// An existing file's verifier cell is missing or does not open
    /// under this store key. Pre-genesis the remedy is to delete the
    /// file and reopen; there is no migration.
    KeyRejected,
    /// The file at the store's path is not a redb database: it is empty, or
    /// it does not start with redb's magic number, which redb writes before
    /// any commit. A wallet stopped while its store was being made by a
    /// build that made it in steps leaves one. It holds nothing, and it is
    /// left as it is.
    NotAStore {
        /// The file.
        path: std::path::PathBuf,
        /// redb's refusal.
        why: String,
    },
    /// The store's file could not be made, or what a stopped create left
    /// beside it could not be removed.
    Create(shekyl_os_account::private_file::CommitError),
    /// The store's file can be read by another account and could not be
    /// made this account's alone, so it is not opened.
    NotPrivate(shekyl_os_account::private_file::KeepError),
}

impl StoreError {
    pub(crate) fn backend(err: impl std::fmt::Debug) -> Self {
        Self::Backend {
            detail: format!("{err:?}"),
        }
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Backend { detail } | Self::Corrupt { detail } => {
                write!(f, "persona body store failed: {detail}")
            }
            Self::Schema { found } => {
                write!(
                    f,
                    "persona body store schema {found} is not {SCHEMA_VERSION}"
                )
            }
            Self::KeyRejected => {
                write!(f, "persona body store key does not open this file")
            }
            Self::NotAStore { path, why } => write!(
                f,
                "the persona body store at {} is not a store ({why}); it was left as it is",
                path.display()
            ),
            Self::Create(e) => write!(f, "the persona body store could not be made: {e}"),
            Self::NotPrivate(why) => write!(
                f,
                "the persona body store can be read by another account and could not be made \
                 private: {why}"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<redb::Error> for StoreError {
    fn from(err: redb::Error) -> Self {
        Self::backend(err)
    }
}

impl From<redb::DatabaseError> for StoreError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::backend(err)
    }
}

impl From<redb::TransactionError> for StoreError {
    fn from(err: redb::TransactionError) -> Self {
        Self::backend(err)
    }
}

impl From<redb::TableError> for StoreError {
    fn from(err: redb::TableError) -> Self {
        Self::backend(err)
    }
}

impl From<redb::StorageError> for StoreError {
    fn from(err: redb::StorageError) -> Self {
        Self::backend(err)
    }
}

impl From<redb::CommitError> for StoreError {
    fn from(err: redb::CommitError) -> Self {
        Self::backend(err)
    }
}

/// Bumped when the table layout changes. An existing file with any
/// other byte is refused, not migrated (`15-deletion-and-debt`:
/// pre-genesis the path is delete-and-rebuild).
pub(crate) const SCHEMA_VERSION: u8 = 1;
