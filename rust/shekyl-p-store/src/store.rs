// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The redb file and its one handle. The handle is held by the store's
//! owning actor; a serving loop gets opened shards and chunk copies from
//! that owner, never the handle (`CURVE_TREE_CLIENT.md` §11.1).

use std::path::Path;

use rand_core::{OsRng, RngCore};
use redb::backends::InMemoryBackend;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use shekyl_chacha::{seal, KEY_SIZE, NONCE_SIZE};
use shekyl_crypto_hash::cshake256_32;
use shekyl_os_account::private_file::{self, Access, CreateError};
use shekyl_types::ShardId;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::body::HeldShard;
use crate::error::{StoreError, SCHEMA_VERSION};

const SHARDS: TableDefinition<&[u8; 32], [u8; META_LEN]> = TableDefinition::new("p_shards");
const CHUNKS: TableDefinition<&[u8; CHUNK_KEY_LEN], &[u8]> = TableDefinition::new("p_chunks");
const META: TableDefinition<&str, u8> = TableDefinition::new("p_meta");
/// The verifier cell. Not the schema table: that cell is a `u8`, and the
/// ciphertext does not belong there.
const KEY_CHECK: TableDefinition<&str, &[u8]> = TableDefinition::new("p_key_check");

const META_LEN: usize = 16 + 8 + 4;
const CHUNK_KEY_LEN: usize = 32 + 8;
/// One storage chunk. Peak resident cost of a serve is this plus the
/// AEAD tag, not the shard (`WSS-Q7` property 3).
pub(crate) const CHUNK_BYTES: usize = 64 * 1024;
const SALT_LEN: usize = 16;

const SCHEMA_CELL: &str = "schema";
const KEY_CHECK_CELL: &str = "verifier";

/// One cell, written once at init. Chunk nonces are a random salt
/// concatenated with a chunk index, so this domain-constant nonce cannot
/// collide with one. Password change re-wraps `file_kek` and does not
/// rotate the store key, so the cell stays valid. Do not re-seal it
/// under this nonce with different plaintext.
const KEY_CHECK_NONCE: [u8; NONCE_SIZE] = *b"p-store-key-check-nonce!";
/// Plaintext of the verifier. A domain constant, never a shard id.
const KEY_CHECK_PLAINTEXT: &[u8] = b"shekyl/p-store-key-ok-v1";
/// Associated data of the verifier. A label used only as AEAD AAD, not a
/// cSHAKE customization, so it is not a mechanism-1 domain.
const KEY_CHECK_AAD: &[u8] = b"shekyl/p-store-key-check-v1";

/// cSHAKE256 customization for [`derive_store_key`] (rule 30: one label,
/// one function, versioned).
pub const STORE_AEAD_CUSTOMIZATION: &[u8] = b"shekyl/p-store-aead-v1";

/// cSHAKE256 customization for the per-shard table slot.
pub const STORE_SLOT_CUSTOMIZATION: &[u8] = b"shekyl/p-store-slot-v1";

/// The single store key. Derived from the wallet's existing hierarchy
/// ([`derive_store_key`]); never a per-shard key (`WSS-Q12` rejected
/// per-shard wrapping).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StoreKey([u8; KEY_SIZE]);

impl StoreKey {
    /// Wrap an already-derived 32-byte key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.0
    }
}

/// Domain-separated cSHAKE256 of the wallet `file_kek`. Open verifies a
/// cell sealed under that key, so a swapped companion file fails AEAD
/// before any shard row is trusted.
#[must_use]
pub fn derive_store_key(file_kek: &[u8; KEY_SIZE]) -> StoreKey {
    StoreKey(cshake256_32(STORE_AEAD_CUSTOMIZATION, file_kek))
}

/// Create the tables and the verifier: a new store's fill
/// (`shekyl_store_image`). Called only for a store with no table: a reopen
/// must not rewrite the cell under the same nonce.
fn make_tables(db: &Database, key: &StoreKey) -> Result<(), StoreError> {
    let txn = db.begin_write()?;
    let _ = txn.open_table(SHARDS)?;
    let _ = txn.open_table(CHUNKS)?;
    {
        let mut meta = txn.open_table(META)?;
        meta.insert(SCHEMA_CELL, SCHEMA_VERSION)?;
    }
    {
        let mut check = txn.open_table(KEY_CHECK)?;
        let sealed = seal(
            key.as_bytes(),
            &KEY_CHECK_NONCE,
            KEY_CHECK_AAD,
            KEY_CHECK_PLAINTEXT,
        );
        check.insert(KEY_CHECK_CELL, sealed.as_slice())?;
    }
    txn.commit()?;
    Ok(())
}

/// Open the store's file, which is there. A file that is not a redb
/// database is [`StoreError::NotAStore`]; redb refuses it before it writes
/// anything.
fn open_file(path: &Path) -> Result<Database, StoreError> {
    match Database::open(path) {
        Err(redb::DatabaseError::Storage(redb::StorageError::Io(why)))
            if why.kind() == std::io::ErrorKind::InvalidData =>
        {
            Err(StoreError::NotAStore {
                path: path.to_path_buf(),
                why: why.to_string(),
            })
        }
        opened => Ok(opened?),
    }
}

/// The store: fill, refill, erase, and the serving reads.
///
/// Not `Clone` and not shared: one owner holds it, and the file is closed
/// when that owner drops it. In the wallet the owner is the body-store
/// actor; everything else, the stake engine's erase and the serving loop's
/// reads included, asks it. *Records-was (until 2026-11-02):* the database
/// sat behind an `Arc` shared with a `BodyStoreReader` that the serving
/// host held and decrypted with.
pub struct BodyStore {
    db: Database,
    key: StoreKey,
}

impl BodyStore {
    /// Open the store at `path` under `key`, making it first when nothing
    /// is there.
    ///
    /// A new store is built in memory and put in place in one step, mode
    /// `0600` on Unix like the wallet's own files, so the path is absent or
    /// holds a whole store whatever stops the process. The file there is
    /// opened, never created: one that is not a redb database is
    /// [`StoreError::NotAStore`] and left as it is. One redb made that holds
    /// no table yet (a build before this one stopped before its first
    /// commit) holds nothing, and its tables are made as a new store's are.
    ///
    /// An existing store is checked before any write: the schema byte,
    /// then a cell sealed under `key`. A missing cell or a failed open
    /// is [`StoreError::KeyRejected`]. Pre-genesis, delete the file and
    /// reopen; there is no migration.
    ///
    /// # Errors
    ///
    /// [`StoreError::Schema`] if an existing file's version cell is not
    /// [`SCHEMA_VERSION`]; [`StoreError::KeyRejected`] if that file was
    /// not sealed under `key`; [`StoreError::NotAStore`] for a file redb
    /// does not read as a database; [`StoreError::Create`] when the new
    /// file cannot be put in place; [`StoreError::Backend`] on I/O.
    pub fn open(path: impl AsRef<Path>, key: StoreKey) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if !private_file::created_file(path).map_err(StoreError::Create)? {
            let bytes = shekyl_store_image::new_store_bytes(&redb::Builder::new(), |db| {
                make_tables(db, &key)
            })?;
            match private_file::create_whole(path, &bytes, Access::Private) {
                // `Unconfirmed` is Windows alone: the store is in place, and
                // its survival of a power loss now is not confirmed.
                // `Exists`: another opener made it first; open what is there.
                Ok(_) | Err(CreateError::Exists(_)) => {}
                Err(CreateError::Commit(e)) => return Err(StoreError::Create(e)),
            }
        }
        // Every open: a store made by a build that let the umask choose, or
        // copied here, is tightened before it is read.
        private_file::keep_private(path).map_err(StoreError::NotPrivate)?;
        let store = Self {
            db: open_file(path)?,
            key,
        };
        if store.holds_a_table()? {
            store.check_schema()?;
            store.check_key()?;
        } else {
            make_tables(&store.db, &store.key)?;
        }
        Ok(store)
    }

    /// Whether the store holds any table. A database redb made whose first
    /// commit never landed holds none.
    fn holds_a_table(&self) -> Result<bool, StoreError> {
        let txn = self.db.begin_read()?;
        Ok(txn.list_tables()?.next().is_some() || txn.list_multimap_tables()?.next().is_some())
    }

    /// In-memory store for tests and fixtures.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] if redb cannot build the in-memory backend.
    pub fn open_ephemeral(key: StoreKey) -> Result<Self, StoreError> {
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let store = Self { db, key };
        make_tables(&store.db, &store.key)?;
        Ok(store)
    }

    /// Open the body if the shard is held. Servability is settled here.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] on I/O.
    pub fn open_shard(&self, shard_id: ShardId) -> Result<Option<HeldShard>, StoreError> {
        let slot = slot_key(self.key.as_bytes(), shard_id);
        let txn = self.db.begin_read()?;
        let shards = match txn.open_table(SHARDS) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Some(row) = shards.get(&slot)? else {
            return Ok(None);
        };
        Ok(Some(HeldShard {
            shard_id,
            meta: decode_meta(row.value()),
        }))
    }

    /// Storage chunk `index` of an opened body, decrypted: an owned copy of
    /// at most one storage chunk, so a reader's resident cost is one chunk.
    ///
    /// # Errors
    ///
    /// [`StoreError::Corrupt`] if `index` is past the body, or the sealed
    /// chunk is missing or fails authentication (a refill since `held` was
    /// opened); [`StoreError::Backend`] on I/O.
    pub fn read_chunk(&self, held: &HeldShard, index: u32) -> Result<Vec<u8>, StoreError> {
        if index >= held.meta.chunk_count {
            return Err(StoreError::Corrupt {
                detail: "chunk index past the opened body".to_owned(),
            });
        }
        let slot = slot_key(self.key.as_bytes(), held.shard_id);
        let txn = self.db.begin_read()?;
        let table = txn.open_table(CHUNKS)?;
        let ck = chunk_key(&slot, u64::from(index));
        let Some(row) = table.get(&ck)? else {
            return Err(StoreError::Corrupt {
                detail: "sealed chunk missing after open".to_owned(),
            });
        };
        shekyl_chacha::open(
            self.key.as_bytes(),
            &nonce(&held.meta.salt, u64::from(index)),
            &aad(held.shard_id, u64::from(index)),
            row.value(),
        )
        .map_err(|_| StoreError::Corrupt {
            detail: "sealed chunk failed authentication".to_owned(),
        })
    }

    /// The whole body of an opened shard, every chunk opened: what a
    /// holder's own check of its store reads (`WSS-Q17`).
    ///
    /// The shard's row (its salt, length and chunk count) is not sealed, so
    /// the buffer grows with the chunks as each authenticates rather than
    /// being reserved from the row's length, and the chunks' total is checked
    /// against that length: a row that disagrees with its body is as corrupt
    /// as a chunk that fails authentication.
    ///
    /// # Errors
    ///
    /// [`StoreError::Corrupt`] if a chunk is missing or fails authentication,
    /// or the opened chunks do not add up to the row's length;
    /// [`StoreError::Backend`] on I/O.
    pub fn read_frame(&self, held: &HeldShard) -> Result<Vec<u8>, StoreError> {
        let mut frame = Vec::new();
        for index in 0..held.meta.chunk_count {
            frame.extend_from_slice(&self.read_chunk(held, index)?);
        }
        if u64::try_from(frame.len()).ok() != Some(held.meta.body_len) {
            return Err(StoreError::Corrupt {
                detail: "the opened chunks do not add up to the body's recorded length".to_owned(),
            });
        }
        Ok(frame)
    }

    /// Whether the slot is occupied.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] on I/O.
    pub fn holds(&self, shard_id: ShardId) -> Result<bool, StoreError> {
        Ok(self.open_shard(shard_id)?.is_some())
    }

    /// Write (or replace) the shard's `shard_frame` bytes. Mints a
    /// fresh salt, so a refill cannot reuse a nonce.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] on I/O.
    pub fn put_shard(&self, shard_id: ShardId, frame: &[u8]) -> Result<(), StoreError> {
        let slot = slot_key(self.key.as_bytes(), shard_id);
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let chunks = frame.chunks(CHUNK_BYTES).collect::<Vec<_>>();
        let chunk_count = u32::try_from(chunks.len()).expect("a shard's chunk count fits u32");
        let body_len = u64::try_from(frame.len()).expect("a body length fits u64");

        let txn = self.db.begin_write()?;
        {
            let mut shards = txn.open_table(SHARDS)?;
            let mut bodies = txn.open_table(CHUNKS)?;
            if let Some(old) = shards.get(&slot)? {
                drop_chunks(&mut bodies, &slot, decode_meta(old.value()).chunk_count)?;
            }
            for (i, chunk) in chunks.iter().enumerate() {
                let index = u64::try_from(i).expect("chunk index fits u64");
                let sealed = seal_chunk(self.key.as_bytes(), &salt, shard_id, index, chunk);
                let ck = chunk_key(&slot, index);
                bodies.insert(&ck, sealed.as_slice())?;
            }
            shards.insert(&slot, encode_meta(&salt, body_len, chunk_count))?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Drop the shard. The only path that erases (`WSS` §6.2.6).
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] on I/O.
    pub fn erase_shard(&self, shard_id: ShardId) -> Result<(), StoreError> {
        let slot = slot_key(self.key.as_bytes(), shard_id);
        let txn = self.db.begin_write()?;
        {
            let mut shards = txn.open_table(SHARDS)?;
            let mut bodies = txn.open_table(CHUNKS)?;
            if let Some(old) = shards.get(&slot)? {
                drop_chunks(&mut bodies, &slot, decode_meta(old.value()).chunk_count)?;
            }
            shards.remove(&slot)?;
        }
        txn.commit()?;
        Ok(())
    }

    fn check_schema(&self) -> Result<(), StoreError> {
        let txn = self.db.begin_read()?;
        let found = match txn.open_table(META) {
            Ok(meta) => meta.get(SCHEMA_CELL)?.map(|v| v.value()),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(e.into()),
        };
        match found {
            Some(SCHEMA_VERSION) => Ok(()),
            Some(other) => Err(StoreError::Schema { found: other }),
            None => Err(StoreError::Schema { found: 0 }),
        }
    }

    /// The verifier is sealed under the store key. A plaintext tag would
    /// be forgeable by rewriting the cell; AEAD is not.
    fn check_key(&self) -> Result<(), StoreError> {
        let txn = self.db.begin_read()?;
        let sealed = match txn.open_table(KEY_CHECK) {
            Ok(table) => table.get(KEY_CHECK_CELL)?.map(|row| row.value().to_vec()),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(e.into()),
        };
        let Some(sealed) = sealed else {
            return Err(StoreError::KeyRejected);
        };
        match shekyl_chacha::open(
            self.key.as_bytes(),
            &KEY_CHECK_NONCE,
            KEY_CHECK_AAD,
            &sealed,
        ) {
            Ok(plain) if plain.as_slice() == KEY_CHECK_PLAINTEXT => Ok(()),
            _ => Err(StoreError::KeyRejected),
        }
    }
}

#[cfg(feature = "test-tamper")]
impl BodyStore {
    /// Flip one bit of `shard_id`'s sealed chunk `index`, as a failing disk
    /// would: the chunk then fails authentication when it is read. Test-only
    /// (`test-tamper`): a shipped store writes only chunks it sealed.
    ///
    /// # Errors
    ///
    /// [`StoreError::Corrupt`] if the shard holds no such chunk;
    /// [`StoreError::Backend`] on I/O.
    pub fn test_tamper_chunk(&self, shard_id: ShardId, index: u32) -> Result<(), StoreError> {
        let ck = chunk_key(&slot_key(self.key.as_bytes(), shard_id), u64::from(index));
        let txn = self.db.begin_write()?;
        {
            let mut chunks = txn.open_table(CHUNKS)?;
            let mut sealed = chunks
                .get(&ck)?
                .ok_or_else(|| StoreError::Corrupt {
                    detail: "no such chunk to tamper with".to_owned(),
                })?
                .value()
                .to_vec();
            sealed[0] ^= 1;
            chunks.insert(&ck, sealed.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod read_frame_tests {
    use super::*;

    fn store_with(shard_id: ShardId, frame: &[u8]) -> BodyStore {
        let store =
            BodyStore::open_ephemeral(StoreKey::from_bytes([0x3c; KEY_SIZE])).expect("open");
        store.put_shard(shard_id, frame).expect("put");
        store
    }

    /// Rewrite the shard's unsealed row, as a corrupted file would hold it.
    fn rewrite_row(store: &BodyStore, shard_id: ShardId, edit: impl FnOnce(&mut ShardMeta)) {
        let slot = slot_key(store.key.as_bytes(), shard_id);
        let txn = store.db.begin_write().expect("write");
        {
            let mut shards = txn.open_table(SHARDS).expect("shards");
            let mut meta = decode_meta(shards.get(&slot).expect("get").expect("row").value());
            edit(&mut meta);
            shards
                .insert(
                    &slot,
                    encode_meta(&meta.salt, meta.body_len, meta.chunk_count),
                )
                .expect("insert");
        }
        txn.commit().expect("commit");
    }

    fn read(store: &BodyStore, shard_id: ShardId) -> Result<Vec<u8>, StoreError> {
        let held = store.open_shard(shard_id).expect("open").expect("held");
        store.read_frame(&held)
    }

    fn multi_chunk() -> Vec<u8> {
        (0..(2 * CHUNK_BYTES + 7))
            .map(|i| u8::try_from(i % 251).expect("fits"))
            .collect()
    }

    #[test]
    fn a_whole_frame_reads_back_across_its_chunks() {
        let shard_id = ShardId::from_raw(4);
        let frame = multi_chunk();
        let store = store_with(shard_id, &frame);
        assert_eq!(read(&store, shard_id).expect("read"), frame);
    }

    #[test]
    fn a_row_length_past_any_allocation_is_corrupt_not_a_panic() {
        let shard_id = ShardId::from_raw(4);
        let store = store_with(shard_id, &multi_chunk());
        rewrite_row(&store, shard_id, |meta| meta.body_len = u64::MAX);
        assert!(matches!(
            read(&store, shard_id),
            Err(StoreError::Corrupt { .. })
        ));
    }

    #[test]
    fn a_row_length_that_disagrees_with_the_chunks_is_corrupt() {
        let shard_id = ShardId::from_raw(4);
        let store = store_with(shard_id, &multi_chunk());
        rewrite_row(&store, shard_id, |meta| meta.body_len += 1);
        assert!(matches!(
            read(&store, shard_id),
            Err(StoreError::Corrupt { .. })
        ));
    }

    #[test]
    fn a_row_chunk_count_either_side_of_the_body_is_corrupt() {
        let shard_id = ShardId::from_raw(4);
        let store = store_with(shard_id, &multi_chunk());
        rewrite_row(&store, shard_id, |meta| meta.chunk_count += 1);
        assert!(
            matches!(read(&store, shard_id), Err(StoreError::Corrupt { .. })),
            "one chunk past the body is missing"
        );
        rewrite_row(&store, shard_id, |meta| meta.chunk_count -= 2);
        assert!(
            matches!(read(&store, shard_id), Err(StoreError::Corrupt { .. })),
            "one chunk short falls short of the length"
        );
    }
}

#[cfg(test)]
mod key_check_tests {
    use super::*;

    #[test]
    fn a_schema_file_without_the_verifier_cell_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("bare.store");
        {
            let db = Database::create(&path).expect("create");
            let txn = db.begin_write().expect("write");
            {
                let mut meta = txn.open_table(META).expect("meta");
                meta.insert(SCHEMA_CELL, SCHEMA_VERSION).expect("schema");
            }
            txn.commit().expect("commit");
        }
        let opened = BodyStore::open(&path, StoreKey::from_bytes([0x5a; 32]));
        assert!(matches!(opened, Err(StoreError::KeyRejected)));
    }
}

#[cfg(test)]
mod creation_tests {
    use super::*;

    const FILE: &str = "p.store";

    fn key() -> StoreKey {
        StoreKey::from_bytes([0x5a; KEY_SIZE])
    }

    /// The store at `path` is whole and sealed under [`key`]: it reopens
    /// under that key and refuses another.
    fn assert_sealed_under_the_key(path: &Path, what: &str) {
        drop(BodyStore::open(path, key()).unwrap_or_else(|e| panic!("{what}, again: {e}")));
        assert!(
            matches!(
                BodyStore::open(path, StoreKey::from_bytes([0xa5; KEY_SIZE])),
                Err(StoreError::KeyRejected)
            ),
            "{what}: another key opened it"
        );
    }

    /// A file that is not a store, empty, zero-filled or anything else, is
    /// refused as not a store and left byte-identical. Red edit: drop the
    /// `InvalidData` arm of `open_file`, and it is a backend fault.
    #[test]
    fn a_file_that_is_not_a_store_is_refused_and_left_as_it_is() {
        for bytes in [Vec::new(), b"never a store".to_vec(), vec![0; 73_728]] {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join(FILE);
            std::fs::write(&path, &bytes).expect("the file");
            let refused = BodyStore::open(&path, key())
                .err()
                .unwrap_or_else(|| panic!("{} bytes that are no store opened", bytes.len()));
            assert!(
                matches!(&refused, StoreError::NotAStore { path: named, .. } if *named == path),
                "{refused:?}"
            );
            assert!(refused.to_string().contains(FILE), "{refused}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    /// A database redb made whose first commit never landed holds no table,
    /// and it opens as a new store, sealed under the key it is opened with.
    /// Red edit: check the schema whatever the store holds, and it is
    /// refused as schema 0.
    #[test]
    fn a_database_with_no_table_opens_as_a_new_store() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(FILE);
        drop(Database::create(&path).expect("an empty database"));
        drop(BodyStore::open(&path, key()).expect("opens"));
        assert_sealed_under_the_key(&path, "an empty database");
    }

    /// What a first open stopped at each step of its create leaves, and the
    /// next open: it opens a store sealed under its key and leaves nothing
    /// beside it. Red edit: test only that the path exists instead of
    /// `created_file`, and the second name stays.
    #[test]
    fn an_open_after_a_stop_at_any_step_of_the_create_opens_a_whole_store() {
        use shekyl_os_account::private_file::Create;
        let whole = shekyl_store_image::new_store_bytes(&redb::Builder::new(), |db| {
            make_tables(db, &key())
        })
        .expect("a new store's bytes");
        let half = &whole[..whole.len() / 2];
        let staged = |dir: &Path| private_file::staged_file::<Create>(&dir.join(FILE));
        type Leave<'a> = Box<dyn Fn(&Path) + 'a>;
        let mut left: Vec<(&str, Leave<'_>)> = vec![
            ("nothing", Box::new(|_| {})),
            (
                "an empty staged file",
                Box::new(|dir| private_file::write_private(&staged(dir), &[]).unwrap()),
            ),
            (
                "a part-written staged file",
                Box::new(|dir| private_file::write_private(&staged(dir), half).unwrap()),
            ),
            (
                "a whole staged file",
                Box::new(|dir| private_file::write_private(&staged(dir), &whole).unwrap()),
            ),
            (
                "the store",
                Box::new(|dir| private_file::write_private(&dir.join(FILE), &whole).unwrap()),
            ),
        ];
        if cfg!(unix) {
            left.push((
                "the store under both names",
                Box::new(|dir| {
                    private_file::write_private(&dir.join(FILE), &whole).unwrap();
                    std::fs::hard_link(dir.join(FILE), staged(dir)).unwrap();
                }),
            ));
        }
        for (what, leave) in left {
            let dir = tempfile::tempdir().expect("dir");
            leave(dir.path());
            let path = dir.path().join(FILE);
            drop(BodyStore::open(&path, key()).unwrap_or_else(|e| panic!("{what}: {e}")));
            assert!(!staged(dir.path()).exists(), "{what}: a staged file stayed");
            assert_sealed_under_the_key(&path, what);
        }
    }

    /// A new store is the account's alone, mode `0600`, as the wallet's own
    /// files are. Red edit: create it with `Access::Default`.
    #[cfg(unix)]
    #[test]
    fn a_new_store_is_the_accounts_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(FILE);
        drop(BodyStore::open(&path, key()).expect("made"));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// A store other accounts can read (a build that let the umask choose
    /// made it, or it was copied here) is the account's alone after any
    /// open, and still opens. Red edit: drop the `keep_private` call from
    /// `open`, and the file keeps mode `0664`.
    #[cfg(unix)]
    #[test]
    fn a_store_others_can_read_is_the_accounts_alone_after_an_open() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(FILE);
        drop(BodyStore::open(&path, key()).expect("made"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).expect("chmod");
        drop(BodyStore::open(&path, key()).expect("a loose store still opens"));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// A link at the store's name is refused, and the file it points to is
    /// neither changed nor opened as a store.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_stores_name_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        let elsewhere = dir.path().join("elsewhere");
        drop(BodyStore::open(&elsewhere, key()).expect("made"));
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        let path = dir.path().join(FILE);
        std::os::unix::fs::symlink(&elsewhere, &path).expect("a link");
        let refused = BodyStore::open(&path, key());
        assert!(
            matches!(
                refused,
                Err(StoreError::NotPrivate(private_file::KeepError::NotPlain))
            ),
            "{:?}",
            refused.err()
        );
        let mode = std::fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ShardMeta {
    pub salt: [u8; SALT_LEN],
    pub body_len: u64,
    pub chunk_count: u32,
}

fn encode_meta(salt: &[u8; SALT_LEN], body_len: u64, chunk_count: u32) -> [u8; META_LEN] {
    let mut out = [0u8; META_LEN];
    out[..SALT_LEN].copy_from_slice(salt);
    out[SALT_LEN..SALT_LEN + 8].copy_from_slice(&body_len.to_le_bytes());
    out[SALT_LEN + 8..].copy_from_slice(&chunk_count.to_le_bytes());
    out
}

fn decode_meta(bytes: [u8; META_LEN]) -> ShardMeta {
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[..SALT_LEN]);
    let body_len = u64::from_le_bytes(bytes[SALT_LEN..SALT_LEN + 8].try_into().expect("8"));
    let chunk_count = u32::from_le_bytes(bytes[SALT_LEN + 8..].try_into().expect("4"));
    ShardMeta {
        salt,
        body_len,
        chunk_count,
    }
}

fn slot_key(store_key: &[u8; KEY_SIZE], shard_id: ShardId) -> [u8; 32] {
    let mut input = [0u8; KEY_SIZE + 8];
    input[..KEY_SIZE].copy_from_slice(store_key);
    input[KEY_SIZE..].copy_from_slice(&shard_id.to_raw().to_le_bytes());
    cshake256_32(STORE_SLOT_CUSTOMIZATION, &input)
}

fn chunk_key(slot: &[u8; 32], index: u64) -> [u8; CHUNK_KEY_LEN] {
    let mut key = [0u8; CHUNK_KEY_LEN];
    key[..32].copy_from_slice(slot);
    key[32..].copy_from_slice(&index.to_le_bytes());
    key
}

fn drop_chunks(
    table: &mut redb::Table<&[u8; CHUNK_KEY_LEN], &[u8]>,
    slot: &[u8; 32],
    chunk_count: u32,
) -> Result<(), StoreError> {
    for i in 0..chunk_count {
        let ck = chunk_key(slot, u64::from(i));
        table.remove(&ck)?;
    }
    Ok(())
}

pub(crate) fn seal_chunk(
    key: &[u8; KEY_SIZE],
    salt: &[u8; SALT_LEN],
    shard_id: ShardId,
    index: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    seal(key, &nonce(salt, index), &aad(shard_id, index), plaintext)
}

pub(crate) fn nonce(salt: &[u8; SALT_LEN], index: u64) -> [u8; NONCE_SIZE] {
    let mut n = [0u8; NONCE_SIZE];
    n[..SALT_LEN].copy_from_slice(salt);
    n[SALT_LEN..].copy_from_slice(&index.to_le_bytes());
    n
}

pub(crate) fn aad(shard_id: ShardId, index: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&shard_id.to_raw().to_le_bytes());
    out[8..].copy_from_slice(&index.to_le_bytes());
    out
}
