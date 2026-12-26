// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pop journal: recording inside a batch, replay in reverse (C2-R8 Q5).
//!
//! # Recording is a property of the verb
//!
//! While a [`Recording`] is live on a batch, every declared write made
//! through that batch — [`InsertTable::insert`](super::InsertTable::insert),
//! [`UpsertTable::upsert`](super::UpsertTable::upsert),
//! [`ReplaceTable::replace`](super::ReplaceTable::replace),
//! [`RemoveTable::remove`](super::RemoveTable::remove) and
//! [`WriteBatch::upsert_property`](super::WriteBatch::upsert_property) —
//! pushes its own pre-image as a side effect of succeeding. There is no
//! "journaled" flavour of a verb to forget to call: the handle records or
//! the write does not happen through the handle. Sealing the recording
//! writes the accumulated [`UndoLog`] as `undo_log[height]` and is the last
//! thing a connect does, so the row's own insert is not in the row.
//!
//! What is *not* recorded: the store's own header writes (`seal`, `widen`),
//! which are engine-local and never popped, and any write made while no
//! recording is live. `connect` is the only chain-state writer and it holds
//! the recording for the whole block, so "not live" means "not a
//! chain-state write" by construction.
//!
//! # Replay reverses the journal
//!
//! [`replay`] reads one height's row, walks its entries **from the back**,
//! and applies each entry's inverse through the table the entry's ordinal
//! names — then deletes the row.
//! [`RemoveTable::remove`](super::RemoveTable::remove) is the connect-time
//! delete (the epoch close); its inverse puts the prior back. Every inverse
//! asserts the state it expects to find (the inserted key present, the
//! replaced key present, the removed key absent) and a miss is SI-6 — the
//! journal has stopped describing the tables, and the batch is poisoned.
//!
//! # `from_bytes` is not a decoder
//!
//! redb's `Value::from_bytes` is documented as allowed to assume its input
//! came from `as_bytes`, and the fixed-width and `&str` impls panic
//! otherwise. A journal row is a file cell that could be damaged, so every
//! recorded key or value passes [`Restorable::well_formed`] first; a byte
//! string that would panic the engine's decoder is SI-7 instead.

use core::cell::{Cell, RefCell};

use redb::{
    Key, ReadTransaction, ReadableTable, ReadableTableMetadata, TableDefinition, TableHandle,
    Value, WriteTransaction,
};

use crate::codec::{
    post_image, Blob, BlobKind, Canonical, CodecError, Coded, Present, UndoEntry, UndoLog,
};
use crate::lmdb_order::LmdbHashKey;
use crate::schema::{self, UNDO_LOG};

use super::error::{CellFault, EngineError, StoreCannot, StoreError, StoreInvariant, UndoFault};
use super::write::Poison;

/// A stored type whose bytes can be checked before `Value::from_bytes`.
///
/// Implemented for exactly the key types `schema.rs` uses and the three
/// map-value shapes (`codec::shape`); a table declared over a type without
/// this impl does not compile into `UNDO_TARGETS`, so a table the journal
/// could not safely replay is a build error. The default is the
/// fixed-width check, which is what every panicking `from_bytes` among
/// the keys (`u64`, `LmdbHashKey`, [`Present`]) needs; `&str` adds UTF-8; the
/// byte-string key accepts anything. A `Coded<V>` row is checked by
/// `V::decode` itself — the same strict decode the read path runs.
pub trait Restorable: Value {
    /// `Err(reason)` if `from_bytes` would panic or misread `bytes`.
    fn well_formed(bytes: &[u8]) -> Result<(), &'static str> {
        match Self::fixed_width() {
            Some(width) if bytes.len() != width => Err("wrong width for a fixed-width type"),
            _ => Ok(()),
        }
    }
}

// Key types. The tuple key is `output_amounts`' `(amount, amount_index)`
// (S-OUT-KI SOK-1): redb's tuple `from_bytes` slices its components at
// their fixed widths, so the well-formedness check is the default
// fixed-width one — 16 bytes — which `Value::fixed_width` derives for a
// tuple of fixed-width parts.
impl Restorable for u64 {}
impl Restorable for (u64, u64) {}
// `curve_tree_layers`' `(layer, chunk)` (S-CURVE `SCU-Q3`): 9 fixed bytes.
impl Restorable for (u8, u64) {}
// `archival_bond`'s 32-byte persona key (S-ARCH A1) and
// `archival_serve_credit`'s `(persona, shard, epoch, height)` (S-ARCH
// `ServeCreditKey`): 32 and 56 fixed bytes, the tuple's derived width.
impl Restorable for [u8; 32] {}
impl Restorable for ([u8; 32], u64, u64, u64) {}
// `archival_slash_applied`'s `(persona, shard, epoch)` and
// `archival_slash_log`'s `(height, seq)` (DRS-E4 `SlashAppliedKey`,
// `SlashLogKey`): 48 and 12 fixed bytes, the tuples' derived widths.
impl Restorable for ([u8; 32], u64, u64) {}
// `archival_support_settlement`'s `(persona, epoch)` (`ARCHIVAL_SUPPORT_DRAW.md`
// §5): 40 fixed bytes, the tuple's derived width.
impl Restorable for ([u8; 32], u64) {}
impl Restorable for (u64, u32) {}
// `archival_issued_draw`'s `(epoch, persona, shard, issuing height, draw)`
// (`IssuedDrawKey`): 60 fixed bytes, the tuple's derived width.
impl Restorable for (u64, [u8; 32], u64, u64, u32) {}
// `archival_support_issued`'s `(epoch, persona, height, draw)`
// (`SupportIssuedKey`, `ARCHIVAL_SUPPORT_DRAW.md` §3): 52 fixed bytes.
impl Restorable for (u64, [u8; 32], u64, u32) {}
// `archival_release_journal`'s `(height, persona)` (`ReleaseJournalKey`,
// `SO-D12` increment 2): 40 fixed bytes, the tuple's derived width.
impl Restorable for (u64, [u8; 32]) {}
// `curve_tree_meta`'s unit key (S-CURVE `SCU-Q1`): the one-row table.
impl Restorable for () {}
impl Restorable for LmdbHashKey {}
impl Restorable for &[u8] {}

// The three map-value shapes (`codec::shape`). A codec row is well-formed
// iff it decodes — strictly, under its own codec, which is a stronger check
// than the width the default performs and the one the read path makes; a
// blob row iff its kind says so; a set-table row iff it is zero-width.
impl Restorable for Present {}
impl<V: Canonical + 'static> Restorable for Coded<V> {
    fn well_formed(bytes: &[u8]) -> Result<(), &'static str> {
        V::decode(bytes)
            .map(drop)
            .map_err(|_| "row does not decode under the table's codec")
    }
}

impl<K: BlobKind> Restorable for Blob<K> {
    fn well_formed(bytes: &[u8]) -> Result<(), &'static str> {
        K::well_formed(bytes)
    }
}

impl Restorable for &str {
    fn well_formed(bytes: &[u8]) -> Result<(), &'static str> {
        core::str::from_utf8(bytes)
            .map(drop)
            .map_err(|_| "not UTF-8")
    }
}

/// What replaying one entry against its table found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Undone {
    /// The inverse applied and found the state the entry described.
    Reversed,
    /// The target key or member was absent where the entry said it was
    /// present (SI-6).
    TargetMismatch,
    /// The key was present, but the value under it was not the one the
    /// journaled write left — its post-image digest disagrees (SI-6):
    /// something wrote around the journal, or the file is corrupt.
    PostImageMismatch,
    /// The entry's bytes would not decode (SI-7).
    Malformed(&'static str),
}

/// A table as the catalogue dispatches to it: a replay target (from a
/// [`TableOrdinal`](crate::schema::TableOrdinal) to a typed `open_table`) and, since S-CHAIN-R amendment
/// A2, a **seal** target — created at `ChainStore::create` and required by
/// `header::verify`; every catalogued table has a writer, so every one is
/// sealed. Implemented for both definition shapes;
/// object-safe so the schema can hold every table in one
/// `&[&dyn UndoTarget]`.
pub(crate) trait UndoTarget {
    /// The table name, as the definition declares it.
    fn name(&self) -> &str;

    /// Apply `entry`'s inverse in `txn`.
    ///
    /// # Errors
    ///
    /// Only engine errors; the journal-level outcomes are the [`Undone`]
    /// value, so the caller names the row.
    fn undo(&self, txn: &WriteTransaction, entry: &UndoEntry) -> Result<Undone, StoreError>;

    /// Open — and so create — the table in the seal transaction.
    ///
    /// # Errors
    ///
    /// [`EngineError::Table`] if the engine refuses.
    fn create(&self, txn: &WriteTransaction) -> Result<(), EngineError>;

    /// Whether the table exists in `txn`'s view of the file.
    ///
    /// # Errors
    ///
    /// [`EngineError::Table`] on any refusal other than *does not exist*.
    fn exists(&self, txn: &ReadTransaction) -> Result<bool, EngineError>;

    /// Every row as stored bytes, in key order; `None` when the table does
    /// not exist in `txn`'s view. The byte form of the table for
    /// [`ReadSnapshot::table_rows`](super::ReadSnapshot::table_rows).
    ///
    /// # Errors
    ///
    /// Engine errors.
    fn raw_rows(&self, txn: &ReadTransaction) -> Result<Option<RawRows>, EngineError>;

    /// Every row as stored bytes, in key order, absorbed into `digest` as
    /// it is read, nothing held: the table's part of the tables digest
    /// ([`crate::tables_digest`]). A table with no rows absorbs nothing.
    /// The `properties` table is the one exception, and it is not this
    /// walk: [`digest_properties`] leaves out the layout version and
    /// buffers that table's handful of cells. `false` when the table does
    /// not exist in `txn`'s view, and nothing is absorbed.
    ///
    /// # Errors
    ///
    /// Engine errors; [`redb::StorageError::Corrupted`] when the table
    /// yields a different number of rows than its length says.
    fn digest_rows(
        &self,
        txn: &ReadTransaction,
        digest: &mut crate::tables_digest::TablesDigest,
    ) -> Result<bool, EngineError>;
}

/// One table's rows as stored bytes, `(key, value)` in key order.
pub type RawRows = Vec<(Vec<u8>, Vec<u8>)>;

/// Map redb's *does not exist* onto `false`, every other refusal onto the
/// engine error, for the two `exists` impls.
fn exists_or<T>(opened: Result<T, redb::TableError>) -> Result<bool, EngineError> {
    match opened {
        Ok(_) => Ok(true),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(false),
        Err(e) => Err(EngineError::Table(e)),
    }
}

/// The `properties` table's part of the tables digest. The layout version
/// is left out ([`crate::tables_digest::digests`]); every other cell is a
/// row. The table is a handful of cells, so they are buffered and the
/// count is known before they are absorbed. Every other table is one walk
/// whose count is its length.
fn digest_properties(
    txn: &ReadTransaction,
    digest: &mut crate::tables_digest::TablesDigest,
) -> Result<bool, EngineError> {
    use crate::codec::PropertyCellBytes;
    use crate::schema::PROPERTIES;
    if !exists_or(txn.open_table(PROPERTIES))? {
        return Ok(false);
    }
    let table = txn.open_table(PROPERTIES).map_err(EngineError::Table)?;
    let name = TableHandle::name(&PROPERTIES);
    let length = table.len().map_err(EngineError::Storage)?;
    let mut read = 0u64;
    let mut kept = Vec::new();
    for row in table.iter().map_err(EngineError::Storage)? {
        let (key, value) = row.map_err(EngineError::Storage)?;
        read += 1;
        let stored_key = key.value();
        let stored_value = value.value();
        let key_str: &str = <&str as Value>::as_bytes(&stored_key);
        if crate::tables_digest::digests(name, key_str.as_bytes()) {
            let value_bytes: &[u8] = <Blob<PropertyCellBytes> as Value>::as_bytes(&stored_value);
            kept.push((key_str.as_bytes().to_vec(), value_bytes.to_vec()));
        }
    }
    if read != length {
        return Err(EngineError::Storage(redb::StorageError::Corrupted(
            format!("table `{name}` yielded {read} rows; its length is {length}"),
        )));
    }
    let count = u64::try_from(kept.len()).expect("a properties table's row count fits u64");
    digest.table(name, count);
    for (key, value) in &kept {
        digest.row(key, value);
    }
    Ok(true)
}

impl<K, V> UndoTarget for TableDefinition<'static, K, V>
where
    K: Key + Restorable + 'static,
    V: Value + Restorable + 'static,
{
    fn name(&self) -> &str {
        TableHandle::name(self)
    }

    fn create(&self, txn: &WriteTransaction) -> Result<(), EngineError> {
        txn.open_table(*self).map_err(EngineError::Table)?;
        Ok(())
    }

    fn exists(&self, txn: &ReadTransaction) -> Result<bool, EngineError> {
        exists_or(txn.open_table(*self))
    }

    fn raw_rows(&self, txn: &ReadTransaction) -> Result<Option<RawRows>, EngineError> {
        if !self.exists(txn)? {
            return Ok(None);
        }
        let table = txn.open_table(*self).map_err(EngineError::Table)?;
        let mut rows = Vec::new();
        for row in table.iter().map_err(EngineError::Storage)? {
            let (key, value) = row.map_err(EngineError::Storage)?;
            rows.push((
                K::as_bytes(&key.value()).as_ref().to_vec(),
                V::as_bytes(&value.value()).as_ref().to_vec(),
            ));
        }
        Ok(Some(rows))
    }

    fn digest_rows(
        &self,
        txn: &ReadTransaction,
        digest: &mut crate::tables_digest::TablesDigest,
    ) -> Result<bool, EngineError> {
        if UndoTarget::name(self) == TableHandle::name(&schema::PROPERTIES) {
            return digest_properties(txn, digest);
        }
        if !self.exists(txn)? {
            return Ok(false);
        }
        let table = txn.open_table(*self).map_err(EngineError::Table)?;
        let name = UndoTarget::name(self);
        let length = table.len().map_err(EngineError::Storage)?;
        digest.table(name, length);
        let mut read = 0u64;
        for row in table.iter().map_err(EngineError::Storage)? {
            let (key, value) = row.map_err(EngineError::Storage)?;
            read += 1;
            digest.row(
                K::as_bytes(&key.value()).as_ref(),
                V::as_bytes(&value.value()).as_ref(),
            );
        }
        if read != length {
            return Err(EngineError::Storage(redb::StorageError::Corrupted(
                format!("table `{name}` yielded {read} rows; its length is {length}"),
            )));
        }
        Ok(true)
    }

    fn undo(&self, txn: &WriteTransaction, entry: &UndoEntry) -> Result<Undone, StoreError> {
        let (key, prior, post) = match entry {
            UndoEntry::Inserted { key, post, .. } => (key, None, post),
            UndoEntry::Replaced {
                key, prior, post, ..
            } => (key, prior.as_deref(), post),
            UndoEntry::Removed { key, prior, .. } => return undo_removed(self, txn, key, prior),
        };
        if let Err(reason) = K::well_formed(key) {
            return Ok(Undone::Malformed(reason));
        }
        if let Some(reason) = prior.and_then(|p| V::well_formed(p).err()) {
            return Ok(Undone::Malformed(reason));
        }
        let mut table = txn.open_table(*self).map_err(EngineError::Table)?;
        let key = K::from_bytes(key);
        // The inverse displaces whatever is under the key now; that value
        // is compared against the journaled post-image **after** the
        // displacement, inside the same transaction — a mismatch poisons
        // the batch and nothing lands, so verify-after-displace costs no
        // extra read.
        let displaced: Option<[u8; 32]> = match prior {
            // Undo of an insert, or of an overwrite that found nothing:
            // the key must be present now, and goes.
            None => table
                .remove(&key)
                .map_err(EngineError::Storage)?
                .map(|guard| post_image(V::as_bytes(&guard.value()).as_ref())),
            // Undo of an overwrite that displaced `prior`: the key must be
            // present now, and gets `prior` back.
            Some(prior) => table
                .insert(&key, V::from_bytes(prior))
                .map_err(EngineError::Storage)?
                .map(|guard| post_image(V::as_bytes(&guard.value()).as_ref())),
        };
        Ok(match displaced {
            None => Undone::TargetMismatch,
            Some(found) if found == *post => Undone::Reversed,
            Some(_) => Undone::PostImageMismatch,
        })
    }
}

/// The inverse of a journaling delete ([`UndoEntry::Removed`]): the write
/// left the key absent, so `prior` goes back and the insert must displace
/// nothing. A value found under the key is the mismatch the keyed arms read
/// off the post-image — there is no digest of an absence to compare
/// against, and none is needed: absence is one state.
fn undo_removed<K, V>(
    def: &TableDefinition<'static, K, V>,
    txn: &WriteTransaction,
    key: &[u8],
    prior: &[u8],
) -> Result<Undone, StoreError>
where
    K: Key + Restorable + 'static,
    V: Value + Restorable + 'static,
{
    if let Err(reason) = K::well_formed(key) {
        return Ok(Undone::Malformed(reason));
    }
    if let Err(reason) = V::well_formed(prior) {
        return Ok(Undone::Malformed(reason));
    }
    let mut table = txn.open_table(*def).map_err(EngineError::Table)?;
    let displaced = table
        .insert(K::from_bytes(key), V::from_bytes(prior))
        .map_err(EngineError::Storage)?
        .is_some();
    Ok(if displaced {
        Undone::TargetMismatch
    } else {
        Undone::Reversed
    })
}

/// The batch's journal slot: at most one live [`Recording`].
///
/// A `RefCell` because writes reach it through the shared `&'txn` the
/// table handles hold, and a batch is single-threaded by construction
/// (the same shape as [`Poison`]).
#[derive(Default)]
pub(super) struct Journal {
    live: RefCell<Option<Live>>,
    /// Set when a [`Recording`] was dropped without [`Recording::seal`]:
    /// the writes it recorded may have landed in the transaction with no
    /// row to undo them, so `complete` refuses to commit.
    abandoned: Cell<Option<u64>>,
    /// The height the most recent connect, pop, or branded `chain_view`
    /// in this batch worked at — what the writer halt reports as
    /// `at_height` if the batch is poisoned. `None` for a batch that did
    /// none of those, which does not halt the writer (§3.6.2).
    height_hint: Cell<Option<u64>>,
}

struct Live {
    height: u64,
    entries: Vec<UndoEntry>,
}

impl Journal {
    /// Push `entry` if a recording is live; a no-op otherwise. `entry` is
    /// a closure so a handle pays for the byte copy only when recording.
    pub(super) fn record(&self, entry: impl FnOnce() -> UndoEntry) {
        if let Some(live) = self.live.borrow_mut().as_mut() {
            live.entries.push(entry());
        }
    }

    /// Whether a recording is live — the moment at which an uncatalogued
    /// table's handle cannot be written through.
    pub(super) fn is_recording(&self) -> bool {
        self.live.borrow().is_some()
    }

    /// The height of a recording that was dropped unsealed, if any.
    pub(super) fn abandoned(&self) -> Option<u64> {
        self.abandoned.get()
    }

    /// Remember that a connect, pop, or branded `chain_view` is working at
    /// `height`.
    pub(super) fn note_height(&self, height: u64) {
        self.height_hint.set(Some(height));
    }

    /// The height chain work in this batch was at, if any.
    pub(super) fn height_hint(&self) -> Option<u64> {
        self.height_hint.get()
    }
}

/// A live journal for one height, handed out by
/// [`WriteBatch::record_undo`](super::WriteBatch::record_undo).
///
/// Sealing writes the row; dropping without sealing marks the batch's
/// journal abandoned and `complete` then refuses with
/// [`StoreCannot::UndoUnsealed`] — writes with no pre-images must not
/// land. There is at most one live recording per batch; beginning a second
/// is a bug in this crate and panics with the height that was still open.
#[must_use = "a Recording must be sealed, or the batch refuses to commit"]
pub(crate) struct Recording<'txn> {
    journal: &'txn Journal,
    poison: &'txn Poison,
    txn: &'txn WriteTransaction,
    /// The height this recording is for — kept on the recording itself so
    /// `Drop` can mark the journal abandoned even after `seal` has taken
    /// the live slot and then failed to write the row.
    height: u64,
    /// Set only once the row's insert has **succeeded**: every failed seal
    /// leaves the recording unsealed, and `Drop` marks it abandoned.
    sealed: bool,
}

impl<'txn> Recording<'txn> {
    pub(super) fn begin(
        journal: &'txn Journal,
        poison: &'txn Poison,
        txn: &'txn WriteTransaction,
        height: u64,
    ) -> Self {
        let mut slot = journal.live.borrow_mut();
        assert!(
            slot.is_none(),
            "a journal recording is already live on this batch (height {}); connect seals \
             before the next begins",
            slot.as_ref().map_or(0, |l| l.height)
        );
        *slot = Some(Live {
            height,
            entries: Vec::new(),
        });
        drop(slot);
        journal.note_height(height);
        Self {
            journal,
            poison,
            txn,
            height,
            sealed: false,
        }
    }

    /// Write `undo_log[height]` and end the recording. Returns the number
    /// of entries the row carries.
    ///
    /// The row's insert is the one write of the connect that is **not**
    /// journaled: the recording is taken out of the slot before it runs.
    ///
    /// # Errors
    ///
    /// [`StoreInvariant::UndoLogIncoherent`] (SI-6, poisons the batch) if a
    /// row is already recorded at this height; [`EngineError::Table`] /
    /// [`EngineError::Storage`] if the engine refuses.
    pub(crate) fn seal(mut self) -> Result<usize, StoreError> {
        let Live { height, entries } = self
            .journal
            .live
            .borrow_mut()
            .take()
            .expect("a Recording holds the journal slot until it is sealed or dropped");
        debug_assert_eq!(height, self.height);
        let count = entries.len();
        let mut table = self.txn.open_table(UNDO_LOG).map_err(EngineError::Table)?;
        if table.get(height).map_err(EngineError::Storage)?.is_some() {
            return Err(self.poison.arm(StoreInvariant::UndoLogIncoherent {
                height,
                fault: UndoFault::RowAlreadyRecorded,
            }));
        }
        table
            .insert(height, UndoLog(entries).encoded().as_encoded())
            .map_err(EngineError::Storage)?;
        // Only now: an open/read/insert failure above returns with
        // `sealed == false`, so a caller that swallows the error still
        // cannot commit the journaled writes without their row.
        self.sealed = true;
        Ok(count)
    }
}

impl Drop for Recording<'_> {
    fn drop(&mut self) {
        if self.sealed {
            return;
        }
        // The live slot may already be empty (a `seal` that failed after
        // taking it); the height on the recording is what `complete` names.
        self.journal.live.borrow_mut().take();
        self.journal.abandoned.set(Some(self.height));
    }
}

/// What [`replay`] found at a height.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Replayed {
    /// The row existed; this many entries were reversed and the row deleted.
    Entries(usize),
    /// No row at that height — the pop floor (`pop` names it
    /// `StoreCannot::PopBelowFloor`).
    NoRow,
}

/// Reverse-replay `undo_log[height]` in `txn` and delete the row.
///
/// Not itself journaled: the caller (`pop`) holds no recording, and the
/// entries being reversed *are* the journal. Every SI-6 / SI-7 outcome is
/// routed through `poison` so the batch cannot commit past it.
///
/// # Errors
///
/// [`StoreInvariant::CellCorrupt`] (SI-7) if the row does not decode or an
/// entry names a table the catalogue does not have or bytes its table
/// cannot restore; [`StoreInvariant::UndoLogIncoherent`] (SI-6) if an
/// entry's target is not in the state the entry left; engine errors.
pub(super) fn replay(
    txn: &WriteTransaction,
    poison: &Poison,
    height: u64,
) -> Result<Replayed, StoreError> {
    let row = {
        let table = txn.open_table(UNDO_LOG).map_err(EngineError::Table)?;
        let Some(guard) = table.get(height).map_err(EngineError::Storage)? else {
            return Ok(Replayed::NoRow);
        };
        guard
            .value()
            .decode()
            .map_err(|cause| poison.arm(corrupt(cause)))?
    };
    for (index, entry) in row.0.iter().enumerate().rev() {
        let index = u32::try_from(index).expect("a decoded row has a u32 count");
        let Some(target) = schema::undo_target(entry.table()) else {
            return Err(poison.arm(corrupt(CodecError::Invalid {
                codec: UndoLog::NAME,
                reason: "entry names a table ordinal the catalogue does not have",
            })));
        };
        match target.undo(txn, entry)? {
            Undone::Reversed => {}
            Undone::TargetMismatch => {
                return Err(poison.arm(StoreInvariant::UndoLogIncoherent {
                    height,
                    fault: UndoFault::EntryNotReversible { index },
                }))
            }
            Undone::PostImageMismatch => {
                return Err(poison.arm(StoreInvariant::UndoLogIncoherent {
                    height,
                    fault: UndoFault::PostImageMismatch { index },
                }))
            }
            Undone::Malformed(reason) => {
                return Err(poison.arm(corrupt(CodecError::Invalid {
                    codec: UndoLog::NAME,
                    reason,
                })))
            }
        }
    }
    let mut table = txn.open_table(UNDO_LOG).map_err(EngineError::Table)?;
    table
        .remove(height)
        .map_err(EngineError::Storage)?
        .expect("the row was read at the top of replay and nothing else deletes it");
    Ok(Replayed::Entries(row.0.len()))
}

/// The pop journal's row named as the typed cell SI-7 covers.
const fn corrupt(cause: CodecError) -> StoreInvariant {
    StoreInvariant::CellCorrupt {
        key: "undo_log",
        fault: CellFault::Undecodable(cause),
    }
}

/// The refusal `complete` returns for an abandoned recording, so the two
/// sites that name it cannot drift.
pub(super) const fn unsealed(height: u64) -> StoreCannot {
    StoreCannot::UndoUnsealed { height }
}
