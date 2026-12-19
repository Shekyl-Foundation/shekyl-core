// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The bytes of a new, empty redb store, built in memory.
//!
//! redb makes a new file in several synced steps: its length, its header,
//! its magic number, then the caller's first commit. A process killed
//! between the first and the third leaves a file every later open refuses
//! as not a redb database. A store built here is put in place in one step
//! instead (`shekyl_os_account::private_file::create_whole`), so its path is
//! absent or holds a complete store.
//!
//! # What this crate is limited to
//!
//! It makes the bytes of a new, empty store, from the caller's redb settings
//! and the caller's fill, and holds them in memory until the caller writes
//! them. It is not for building a large store: the layout-change rebuild
//! (DRS-D10) builds on disk under a temporary name.
//!
//! Opening a store, transactions, durability, schema and error types stay
//! with each store. `DAEMON_REDB_STORE.md` DRS-D3d admits this crate for the
//! one function it has and refuses anything more in it.

#![deny(unsafe_code)]

use std::sync::Arc;

use redb::backends::InMemoryBackend;
use redb::{Builder, Database, StorageBackend};

/// The bytes of a new store with `builder`'s settings, after `fill` has
/// committed what a new store holds. They open as a store that was closed
/// cleanly.
///
/// The caller puts them where no file is, under whatever keeps a second
/// opener out, with a step that refuses to replace one.
///
/// # Errors
///
/// `fill`'s error, or redb's.
pub fn new_store_bytes<E: From<redb::Error>>(
    builder: &Builder,
    fill: impl FnOnce(&Database) -> Result<(), E>,
) -> Result<Vec<u8>, E> {
    let memory = Arc::new(InMemoryBackend::new());
    let db = builder
        .create_with_backend(Shared(Arc::clone(&memory)))
        .map_err(redb::Error::from)?;
    fill(&db)?;
    // The close writes redb's clean-shutdown state, so it comes before the
    // read.
    drop(db);
    Ok(all_of(&*memory).map_err(redb::Error::from)?)
}

/// Everything `memory` holds.
fn all_of(memory: &impl StorageBackend) -> std::io::Result<Vec<u8>> {
    let len = usize::try_from(memory.len()?).map_err(std::io::Error::other)?;
    let mut bytes = vec![0; len];
    memory.read(0, &mut bytes)?;
    Ok(bytes)
}

/// redb's own in-memory storage, kept by the builder too: redb takes its
/// backend by value and gives it back to no one.
#[derive(Debug)]
struct Shared(Arc<InMemoryBackend>);

impl StorageBackend for Shared {
    fn len(&self) -> std::io::Result<u64> {
        self.0.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> std::io::Result<()> {
        // `InMemoryBackend` has a private `read` of its own.
        StorageBackend::read(&*self.0, offset, out)
    }

    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.0.set_len(len)
    }

    fn sync_data(&self) -> std::io::Result<()> {
        self.0.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        StorageBackend::write(&*self.0, offset, data)
    }
}

#[cfg(test)]
mod tests {
    use redb::{ReadableDatabase, TableDefinition};

    use super::*;

    const TABLE: TableDefinition<'static, u64, u64> = TableDefinition::new("numbers");

    /// The bytes are a store closed cleanly: a read-only open, which refuses
    /// one that needs repair, reads what `fill` committed. Red edit: read
    /// the bytes before the database is dropped, and the open is
    /// `RepairAborted`.
    #[test]
    fn the_bytes_are_a_complete_store() {
        let bytes = new_store_bytes(&Builder::new(), |db| -> Result<(), redb::Error> {
            let txn = db.begin_write()?;
            txn.open_table(TABLE)?.insert(7, 11)?;
            txn.commit()?;
            Ok(())
        })
        .expect("in memory");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.redb");
        std::fs::write(&path, &bytes).unwrap();
        let db = Builder::new().open_read_only(&path).expect("whole");
        let txn = db.begin_read().unwrap();
        let value = txn.open_table(TABLE).unwrap().get(7).unwrap().unwrap();
        assert_eq!(value.value(), 11);
    }

    /// What `fill` refuses is the caller's error, and there are no bytes.
    #[test]
    fn a_refusal_to_fill_is_the_callers() {
        #[derive(Debug)]
        struct Refused;
        impl From<redb::Error> for Refused {
            fn from(error: redb::Error) -> Self {
                panic!("redb did not refuse: {error}")
            }
        }
        assert!(matches!(
            new_store_bytes(&Builder::new(), |_| Err(Refused)),
            Err(Refused)
        ));
    }
}
