// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The bundle queue and the body store (`ARCHIVAL_SERVE_CREDIT_SPEC.md`
//! §7.5, `SO-D12` increment 4c).
//!
//! Two tables, one file:
//!
//! - `archival_bundle_queue[h]` — the reference of the one bundle for `h`
//!   the queue admitted, and the tip it was judged against
//!   ([`QueuedBundle`]).
//! - `archival_bundle_body[prunable_hash]` — that bundle's prunable bytes
//!   ([`QueuedBody`]).
//! - `archival_bundle_filed[h]` — the [`FiledMark`] of the bundle this node
//!   filed for the block it produced at `h`: which queued bundles are this
//!   node's own ([`BundleSource::ThisNode`]), and which residence of the
//!   queue that bundle is in.
//!
//! They are in the chain store and not the pool because a body must always
//! have a holder, and the holders the specification names — the queue, an
//! alternative block, a main-chain block not past `D_max` — are this
//! file's. The pool is memory only, and a restart would orphan the bodies
//! it held.
//!
//! # What the store decides, and what it does not
//!
//! The store keeps the two tables to each other and to their bound. It
//! does not judge a bundle: admission is the bundle rule run against the
//! tip, by the ingest connector through this store's single writer
//! (`judge_bundles` over a `StoreBundleView` of the same batch), and only
//! an admitted bundle reaches [`WriteBatch::queue_bundle`]. After a reorg
//! the connector rewrites the tip on an entry it still admits
//! ([`WriteBatch::retip_bundle`]) and removes the ones the rule now
//! refuses; when an entry's window closes it removes that one too.
//!
//! # This node's own bundles
//!
//! The relay resends a bundle only if this node filed it
//! (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5, "Resend"), so which bundles those
//! are is stored, and a restart keeps it. The mark is a table of its own,
//! not a field on the queue row: a connect takes the entry out and a pop
//! puts it back from the block's references alone, and the mark must
//! survive both. [`ReadSnapshot::own_bundles`] answers with the queue
//! entries whose bundle the mark names, each with that mark: an entry for
//! `h` with another body is not this node's, whatever the mark says. The
//! mark's residence starts at one and increases when a pop returns the
//! bundle ([`WriteBatch::note_bundle_returned`]), so the relay can tell
//! that return from the residence it already sent. A mark leaves when its
//! block is popped ([`WriteBatch::forget_filed`] from the pop), or when no
//! legal pop can reopen its window any more (the connector's upkeep, past
//! `h + W₂` by more than the reorg cap). It is not a holder of anything:
//! SI-41 does not read it.
//!
//! # SI-41: every body has a holder
//!
//! The queue is one of three holders; a main-chain block not past the pop
//! horizon and an alternative block are the others (`bundle_holders.rs`,
//! which derives them from their rows and owns the one definition of
//! held). An entry and its body are written together. An entry leaves
//! alone, and its body goes with it only when nothing else holds it.
//!
//! - **At open**, [`WriteBatch::reconcile_bundle_queue`] drops a body no
//!   holder names and an entry whose body is gone, and returns what it
//!   dropped for the caller to log. The store does not log.
//! - **After open**, every read of the queue holds each entry to its body,
//!   and a missing one is SI-41: the write path never makes one, so one
//!   seen later is a store fault.
//!
//! # Not chain state, so not journaled
//!
//! As `alt_blocks` is (`store/alt.rs`): `Excluded` from every chain-state digest,
//! never pop-journaled, written outside a connect's recording. A connect
//! takes the entries its block admits out (after the seal), and a pop puts
//! the popped block's bundles back (`bundle_holders.rs`); the connector's
//! re-check after a reorg judges the entries that moved.

use redb::{ReadableTable, ReadableTableMetadata};
use shekyl_archival_retention::{BundleBody, BundleRef};
use shekyl_types::{BlockHash, BlockHeight};

use crate::codec::{BundleResidence, Canonical, Coded, FiledMark, QueuedBody, QueuedBundle};
use crate::schema::{ARCHIVAL_BUNDLE_BODY, ARCHIVAL_BUNDLE_FILED, ARCHIVAL_BUNDLE_QUEUE};

use super::chain_reads::{undecodable, ReadFault, ReadTables};
use super::error::{BodyHolderFault, EngineError, QueueCannot, StoreError, StoreInvariant};
use super::keyed::check_row;
use super::read::ReadSnapshot;
use super::write::WriteBatch;

/// The queue table as faults name it.
pub(super) const QUEUE_CELL: &str = "archival_bundle_queue";
/// The body table as faults name it.
pub(super) const BODY_CELL: &str = "archival_bundle_body";
/// The own-bundle table as faults name it.
const FILED_CELL: &str = "archival_bundle_filed";

/// Where a bundle offered to the queue came from. Only this node's own are
/// resent (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleSource {
    /// This node's producer filed it, for a block this node produced.
    ThisNode,
    /// A peer relayed it.
    Peer,
}

/// One queued bundle, read back whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueEntry {
    /// The block the bundle is for.
    pub h: BlockHeight,
    /// The reference and the tip it was admitted against.
    pub queued: QueuedBundle,
    /// The body the reference names.
    pub body: BundleBody,
}

/// What [`WriteBatch::reconcile_bundle_queue`] dropped at open.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueReconciled {
    /// Bodies no entry named, by prunable hash.
    pub bodies_without_holder: Vec<[u8; 32]>,
    /// Entries whose body was not stored, by `h`.
    pub entries_without_body: Vec<BlockHeight>,
}

impl QueueReconciled {
    /// Whether the open found the two tables in agreement.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.bodies_without_holder.is_empty() && self.entries_without_body.is_empty()
    }
}

fn queue_key(h: BlockHeight) -> u64 {
    h.to_raw()
}

/// Whether the queue table holds a row for `h`.
fn bundle_queued<T: ReadTables>(txn: &T, h: BlockHeight) -> Result<bool, ReadFault> {
    Ok(txn
        .table(ARCHIVAL_BUNDLE_QUEUE)?
        .get(queue_key(h))?
        .is_some())
}

/// The body stored under `prunable_hash`, if any.
fn bundle_body<T: ReadTables>(
    txn: &T,
    prunable_hash: &[u8; 32],
) -> Result<Option<BundleBody>, ReadFault> {
    let bodies = txn.table(ARCHIVAL_BUNDLE_BODY)?;
    let Some(row) = bodies.get(*prunable_hash)? else {
        return Ok(None);
    };
    let body = row
        .value()
        .decode()
        .map_err(|cause| undecodable(BODY_CELL, cause))?;
    Ok(Some(body.0))
}

/// One open bundle this node filed, with the mark that names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkedBundle {
    /// The queue entry.
    pub entry: QueueEntry,
    /// The mark written when this node filed it, including its residence.
    pub mark: FiledMark,
}

/// This node's own bundles on one snapshot: the open ones, and every mark
/// whether or not the queue still holds the bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnBundles {
    /// Open own bundles, ascending by height. Each mark's hash is the
    /// entry's prunable hash.
    pub open: Vec<MarkedBundle>,
    /// Every mark, ascending by height.
    pub marks: Vec<(BlockHeight, FiledMark)>,
}

/// The open bundles this node filed, read by the mark rather than by
/// walking every queued body. A mark whose height has no queue entry, or
/// whose hash is not the entry's, is not open. An entry the mark names
/// whose body is gone is SI-41.
fn own_bundles<T: ReadTables>(txn: &T) -> Result<OwnBundles, ReadFault> {
    let marks = filed_rows(txn)?;
    if marks.is_empty() {
        return Ok(OwnBundles {
            open: Vec::new(),
            marks,
        });
    }
    let queue = txn.table(ARCHIVAL_BUNDLE_QUEUE)?;
    let bodies = txn.table(ARCHIVAL_BUNDLE_BODY)?;
    let mut open = Vec::new();
    for (h, mark) in &marks {
        let Some(row) = queue.get(queue_key(*h))? else {
            continue;
        };
        let queued = row
            .value()
            .decode()
            .map_err(|cause| undecodable(QUEUE_CELL, cause))?;
        if queued.reference.h() != *h {
            return Err(ReadFault::Invariant(StoreInvariant::BundleBodyHolder(
                BodyHolderFault::EntryNotItsHeight { h: *h },
            )));
        }
        if mark.hash.as_bytes() != queued.reference.prunable_hash() {
            continue;
        }
        let Some(body) = bodies.get(*mark.hash.as_bytes())? else {
            return Err(ReadFault::Invariant(StoreInvariant::BundleBodyHolder(
                BodyHolderFault::EntryWithoutBody { h: *h },
            )));
        };
        let body = body
            .value()
            .decode()
            .map_err(|cause| undecodable(BODY_CELL, cause))?
            .0;
        open.push(MarkedBundle {
            entry: QueueEntry {
                h: *h,
                queued,
                body,
            },
            mark: *mark,
        });
    }
    Ok(OwnBundles { open, marks })
}

/// Every own-bundle mark, ascending by `h`.
fn filed_rows<T: ReadTables>(txn: &T) -> Result<Vec<(BlockHeight, FiledMark)>, ReadFault> {
    let filed = txn.table(ARCHIVAL_BUNDLE_FILED)?;
    let mut out = Vec::new();
    for item in filed.range::<u64>(..)? {
        let (k, v) = item?;
        let mark = v
            .value()
            .decode()
            .map_err(|cause| undecodable(FILED_CELL, cause))?;
        out.push((BlockHeight::from_raw(k.value()), mark));
    }
    Ok(out)
}

/// Every entry, ascending by `h`, with the bodies held to them (SI-41).
fn queued_bundles<T: ReadTables>(txn: &T) -> Result<Vec<QueueEntry>, ReadFault> {
    let queue = txn.table(ARCHIVAL_BUNDLE_QUEUE)?;
    let bodies = txn.table(ARCHIVAL_BUNDLE_BODY)?;
    let mut out = Vec::new();
    for item in queue.range::<u64>(..)? {
        let (k, v) = item?;
        let h = BlockHeight::from_raw(k.value());
        let queued = v
            .value()
            .decode()
            .map_err(|cause| undecodable(QUEUE_CELL, cause))?;
        if queued.reference.h() != h {
            return Err(ReadFault::Invariant(StoreInvariant::BundleBodyHolder(
                BodyHolderFault::EntryNotItsHeight { h },
            )));
        }
        let Some(body) = bodies.get(*queued.reference.prunable_hash())? else {
            return Err(ReadFault::Invariant(StoreInvariant::BundleBodyHolder(
                BodyHolderFault::EntryWithoutBody { h },
            )));
        };
        let body = body
            .value()
            .decode()
            .map_err(|cause| undecodable(BODY_CELL, cause))?
            .0;
        out.push(QueueEntry { h, queued, body });
    }
    // More bodies than entries is not a fault: a main-chain block or an
    // alternative block holds the rest (`bundle_holders.rs`). A body no
    // holder names is the open's reconcile to find.
    Ok(out)
}

impl WriteBatch<'_, '_> {
    /// The queue table, never inside a connect's recording (module docs).
    pub(super) fn queue_table(
        &self,
    ) -> Result<redb::Table<'_, u64, Coded<QueuedBundle>>, StoreError> {
        assert!(
            !self.journal().is_recording(),
            "the bundle queue is not chain state and must not be written inside a connect"
        );
        self.txn()
            .open_table(ARCHIVAL_BUNDLE_QUEUE)
            .map_err(|e| EngineError::Table(e).into())
    }

    /// The own-bundle table, under [`Self::queue_table`]'s rule.
    fn filed_table(&self) -> Result<redb::Table<'_, u64, Coded<FiledMark>>, StoreError> {
        assert!(
            !self.journal().is_recording(),
            "the own-bundle marks are not chain state and must not be written inside a connect"
        );
        self.txn()
            .open_table(ARCHIVAL_BUNDLE_FILED)
            .map_err(|e| EngineError::Table(e).into())
    }

    /// The body table, under [`Self::queue_table`]'s rule.
    pub(super) fn body_table(
        &self,
    ) -> Result<redb::Table<'_, [u8; 32], Coded<QueuedBody>>, StoreError> {
        assert!(
            !self.journal().is_recording(),
            "the bundle body store is not chain state and must not be written inside a connect"
        );
        self.txn()
            .open_table(ARCHIVAL_BUNDLE_BODY)
            .map_err(|e| EngineError::Table(e).into())
    }

    /// Queue a bundle the caller admitted against the tip `(tip_height,
    /// tip_hash)` of this batch, with its body. A bundle from
    /// [`BundleSource::ThisNode`] is marked this node's own in the same
    /// write (module docs).
    ///
    /// The caller is the queue's admission: it ran the bundle rule over
    /// this batch's view and only then calls here. `capacity` is `W₂`, the
    /// bound the specification gives the queue: the window lets no more
    /// heights than that be open at once, so a full queue is a caller that
    /// did not remove a closed window first.
    ///
    /// # Errors
    ///
    /// [`QueueCannot::Held`] when the queue already holds a bundle for the
    /// reference's `h` (the first valid one wins);
    /// [`QueueCannot::BodyNotReferenced`] when the body does not hash to
    /// the reference's prunable hash; [`QueueCannot::Full`] at `capacity`; engine
    /// faults.
    ///
    /// Held is a point read of `h`. Capacity is the queue table's length.
    /// Neither decodes a body. The full SI-41 walk — each entry's body,
    /// and a body no entry names — stays on [`Self::queued_bundles`].
    pub fn queue_bundle(
        &self,
        reference: &BundleRef,
        body: &BundleBody,
        source: BundleSource,
        tip_height: BlockHeight,
        tip_hash: BlockHash,
        capacity: u64,
    ) -> Result<(), StoreError> {
        let h = reference.h();
        if body.prunable_hash() != *reference.prunable_hash() {
            return Err(QueueCannot::BodyNotReferenced { h }.into());
        }
        if self
            .queue_table()?
            .get(queue_key(h))
            .map_err(EngineError::Storage)?
            .is_some()
        {
            return Err(QueueCannot::Held { h }.into());
        }
        let held = self.queue_table()?.len().map_err(EngineError::Storage)?;
        if held >= capacity {
            return Err(QueueCannot::Full { capacity }.into());
        }
        let row = QueuedBundle {
            reference: reference.clone(),
            tip_height,
            tip_hash,
        }
        .encoded();
        let stored = QueuedBody(body.clone()).encoded();
        check_row::<Coded<QueuedBundle>>(QUEUE_CELL, &row.as_encoded())?;
        check_row::<Coded<QueuedBody>>(BODY_CELL, &stored.as_encoded())?;
        self.queue_table()?
            .insert(queue_key(h), row.as_encoded())
            .map_err(EngineError::Storage)?;
        self.body_table()?
            .insert(*reference.prunable_hash(), stored.as_encoded())
            .map_err(EngineError::Storage)?;
        if source == BundleSource::ThisNode {
            let mark = FiledMark {
                hash: shekyl_types::PrunableHash::from_bytes(*reference.prunable_hash()),
                residence: BundleResidence::FIRST,
            }
            .encoded();
            check_row::<Coded<FiledMark>>(FILED_CELL, &mark.as_encoded())?;
            self.filed_table()?
                .insert(queue_key(h), mark.as_encoded())
                .map_err(EngineError::Storage)?;
        }
        Ok(())
    }

    /// The bundle `reference` names was returned to the queue by a pop. If
    /// the mark for its height names that same hash, the residence
    /// increases, so a dialed session that was already sent the previous
    /// residence is sent this one. A mark for another hash, or none, is
    /// left as it stands: the returned bundle is not this node's.
    ///
    /// # Errors
    ///
    /// SI-7 for a mark that does not decode; engine faults.
    ///
    /// # Panics
    ///
    /// The residence cannot increase. A bundle cannot return to the queue
    /// `u64::MAX` times.
    pub(super) fn note_bundle_returned(&self, reference: &BundleRef) -> Result<(), StoreError> {
        let h = reference.h();
        let loaded = {
            let filed = self.filed_table()?;
            let row = filed.get(queue_key(h)).map_err(EngineError::Storage)?;
            row.map(|row| row.value().decode())
        };
        let Some(decoded) = loaded else {
            return Ok(());
        };
        let mark = decoded.map_err(|cause| self.arm_read_fault(undecodable(FILED_CELL, cause)))?;
        if mark.hash.as_bytes() != reference.prunable_hash() {
            return Ok(());
        }
        let residence = mark
            .residence
            .next()
            .expect("a bundle cannot return to the queue 2^64 times");
        let row = FiledMark {
            hash: mark.hash,
            residence,
        }
        .encoded();
        check_row::<Coded<FiledMark>>(FILED_CELL, &row.as_encoded())?;
        self.filed_table()?
            .insert(queue_key(h), row.as_encoded())
            .map_err(EngineError::Storage)?;
        Ok(())
    }

    /// Drop the own-bundle mark for `h`, if there is one: its block was
    /// popped, or no legal pop can reopen its window (module docs).
    /// Whether there was one.
    ///
    /// # Errors
    ///
    /// Engine faults.
    pub fn forget_filed(&self, h: BlockHeight) -> Result<bool, StoreError> {
        let removed = self
            .filed_table()?
            .remove(queue_key(h))
            .map_err(EngineError::Storage)?
            .is_some();
        Ok(removed)
    }

    /// Rewrite the tip the entry for `h` was judged against. The body stays.
    ///
    /// The caller classified `h` on a snapshot of this store and is the only
    /// writer, so the row is here. An absent row is SI-41
    /// ([`BodyHolderFault::EntryAbsent`]): the table and that classification
    /// disagree. The body's bytes are not read.
    ///
    /// # Errors
    ///
    /// SI-41 when `h` is not queued; SI-7 when the queue row does not
    /// decode; engine faults.
    pub fn retip_bundle(
        &self,
        h: BlockHeight,
        tip_height: BlockHeight,
        tip_hash: BlockHash,
    ) -> Result<(), StoreError> {
        let mut queue = self.queue_table()?;
        let key = queue_key(h);
        // The guard borrows the table. Decode into an owned row, then drop
        // the guard, before an error path borrows `self` to arm.
        let loaded = {
            let row = queue.get(key).map_err(EngineError::Storage)?;
            row.map(|row| row.value().decode())
        };
        let queued = match loaded {
            None => {
                drop(queue);
                return Err(self.arm_if_invariant(
                    StoreInvariant::BundleBodyHolder(BodyHolderFault::EntryAbsent { h }).into(),
                ));
            }
            Some(Err(cause)) => {
                drop(queue);
                return Err(self.arm_read_fault(undecodable(QUEUE_CELL, cause)));
            }
            Some(Ok(queued)) => queued,
        };
        let row = QueuedBundle {
            reference: queued.reference,
            tip_height,
            tip_hash,
        }
        .encoded();
        check_row::<Coded<QueuedBundle>>(QUEUE_CELL, &row.as_encoded())?;
        queue
            .insert(key, row.as_encoded())
            .map_err(EngineError::Storage)?;
        Ok(())
    }

    /// Remove the entry for `h`, and its body unless another holder names
    /// it (`bundle_holders.rs`). Whether the queue held one.
    ///
    /// # Errors
    ///
    /// SI-41 when the entry's body is not stored; SI-7 for a row that does
    /// not decode; engine faults.
    pub fn unqueue_bundle(&self, h: BlockHeight) -> Result<bool, StoreError> {
        let Some(queued) = self.take_queue_row(h)? else {
            return Ok(false);
        };
        let hash = *queued.reference.prunable_hash();
        let stored = self
            .body_table()?
            .get(hash)
            .map_err(EngineError::Storage)?
            .is_some();
        if !stored {
            return Err(self.arm_if_invariant(
                StoreInvariant::BundleBodyHolder(BodyHolderFault::EntryWithoutBody { h }).into(),
            ));
        }
        self.drop_unheld(&[(h, hash)])?;
        Ok(true)
    }

    /// The entry for `h`, if queued. Its body is not read.
    ///
    /// # Errors
    ///
    /// SI-7 for a row that does not decode; engine faults.
    pub(super) fn queue_row(&self, h: BlockHeight) -> Result<Option<QueuedBundle>, StoreError> {
        let loaded = {
            let queue = self.queue_table()?;
            let row = queue.get(queue_key(h)).map_err(EngineError::Storage)?;
            row.map(|row| row.value().decode())
        };
        match loaded {
            None => Ok(None),
            Some(Ok(queued)) => Ok(Some(queued)),
            Some(Err(cause)) => Err(self.arm_read_fault(undecodable(QUEUE_CELL, cause))),
        }
    }

    /// Remove the entry for `h` and return it. Its body stays: whether
    /// anything else holds it is the caller's to ask.
    ///
    /// # Errors
    ///
    /// SI-7 for a row that does not decode; engine faults.
    pub(super) fn take_queue_row(
        &self,
        h: BlockHeight,
    ) -> Result<Option<QueuedBundle>, StoreError> {
        let removed = {
            let mut queue = self.queue_table()?;
            let row = queue.remove(queue_key(h)).map_err(EngineError::Storage)?;
            row.map(|row| row.value().decode())
        };
        match removed {
            None => Ok(None),
            Some(Ok(queued)) => Ok(Some(queued)),
            Some(Err(cause)) => Err(self.arm_read_fault(undecodable(QUEUE_CELL, cause))),
        }
    }

    /// Every entry, ascending by `h`, with its key. Bodies are not read.
    ///
    /// # Errors
    ///
    /// SI-7 for a row that does not decode; engine faults.
    pub(super) fn queue_rows(&self) -> Result<Vec<(BlockHeight, QueuedBundle)>, StoreError> {
        let mut rows = Vec::new();
        {
            let queue = self.queue_table()?;
            for item in queue.range::<u64>(..).map_err(EngineError::Storage)? {
                let (k, v) = item.map_err(EngineError::Storage)?;
                rows.push((BlockHeight::from_raw(k.value()), v.value().decode()));
            }
        }
        let mut entries = Vec::with_capacity(rows.len());
        for (h, decoded) in rows {
            let queued =
                decoded.map_err(|cause| self.arm_read_fault(undecodable(QUEUE_CELL, cause)))?;
            entries.push((h, queued));
        }
        Ok(entries)
    }

    /// Every entry, ascending by `h`, each with its body.
    ///
    /// # Errors
    ///
    /// SI-41 when an entry's body is not stored, SI-7 for a row that does
    /// not decode; engine faults. Either invariant poisons this batch.
    pub fn queued_bundles(&self) -> Result<Vec<QueueEntry>, StoreError> {
        queued_bundles(self.txn()).map_err(|fault| self.arm_read_fault(fault))
    }

    /// The open's reconcile (module docs, SI-41): drop every body no
    /// holder names and every entry whose body is not stored, and say what
    /// went. A clean store drops nothing. The store opened by this binary
    /// at this layout never needs to; the reconcile is what makes that a
    /// checked fact rather than an assumption, and the caller logs a report
    /// that is not clean. The holders are `bundle_holders.rs`'s three.
    ///
    /// # Errors
    ///
    /// SI-7 for a row that does not decode; engine faults.
    pub fn reconcile_bundle_queue(&self) -> Result<QueueReconciled, StoreError> {
        let mut report = QueueReconciled::default();
        for (h, queued) in self.queue_rows()? {
            let stored = self
                .body_table()?
                .get(*queued.reference.prunable_hash())
                .map_err(EngineError::Storage)?
                .is_some();
            if !stored {
                report.entries_without_body.push(h);
            }
        }
        {
            let mut queue = self.queue_table()?;
            for h in &report.entries_without_body {
                queue.remove(queue_key(*h)).map_err(EngineError::Storage)?;
            }
        }
        let named = self.named_bodies()?;
        let mut orphans = Vec::new();
        {
            let bodies = self.body_table()?;
            for item in bodies.range::<[u8; 32]>(..).map_err(EngineError::Storage)? {
                let (k, _) = item.map_err(EngineError::Storage)?;
                let hash = k.value();
                if !named.contains(&hash) {
                    orphans.push(hash);
                }
            }
        }
        let mut bodies = self.body_table()?;
        for hash in &orphans {
            bodies.remove(*hash).map_err(EngineError::Storage)?;
        }
        report.bodies_without_holder = orphans;
        Ok(report)
    }
}

/// The queue on a committed snapshot: the body the batch reads too.
impl ReadSnapshot<'_> {
    /// Every entry, ascending by `h`, each with its body.
    ///
    /// # Errors
    ///
    /// SI-41 when the two tables disagree, SI-7 for a row that does not
    /// decode; engine faults.
    pub fn queued_bundles(&self) -> Result<Vec<QueueEntry>, StoreError> {
        queued_bundles(self.txn()).map_err(ReadFault::into_plain)
    }

    /// The open bundles this node filed, each with its mark, and every
    /// mark, ascending by height (module docs). The open list is the
    /// marks' point reads: a peer's body is not decoded.
    ///
    /// # Errors
    ///
    /// SI-41 when a mark names an entry whose body is gone or whose height
    /// is not the row's; SI-7 for a row that does not decode; engine faults.
    pub fn own_bundles(&self) -> Result<OwnBundles, StoreError> {
        own_bundles(self.txn()).map_err(ReadFault::into_plain)
    }

    /// The marks this node holds, ascending by height, whether or not the
    /// queue still holds the bundle.
    ///
    /// # Errors
    ///
    /// SI-7 for a mark that does not decode; engine faults.
    pub fn filed_marks(&self) -> Result<Vec<(BlockHeight, FiledMark)>, StoreError> {
        filed_rows(self.txn()).map_err(ReadFault::into_plain)
    }

    /// The heights this node holds an own-bundle mark for, ascending,
    /// whether or not the queue still holds the bundle: the connector's
    /// upkeep drops a mark no legal pop can bring back into its window.
    ///
    /// # Errors
    ///
    /// SI-7 for a mark that does not decode; engine faults.
    pub fn filed_heights(&self) -> Result<Vec<BlockHeight>, StoreError> {
        filed_rows(self.txn())
            .map(|marks| marks.into_iter().map(|(h, _)| h).collect())
            .map_err(ReadFault::into_plain)
    }

    /// Whether the queue holds a bundle for `h`: a point read of the queue
    /// table, decoding nothing. The queue is one per `h` and the first
    /// valid bundle wins (§7.5), so admission asks this before it judges
    /// another: a node that holds `h`'s bundle spends no signature check
    /// on a second one (§9.1).
    ///
    /// # Errors
    ///
    /// Engine faults.
    pub fn bundle_queued(&self, h: BlockHeight) -> Result<bool, StoreError> {
        bundle_queued(self.txn(), h).map_err(ReadFault::into_plain)
    }

    /// The bodies `section` names, in section order, each from the body
    /// store by its reference's prunable hash. The list stops at the first
    /// reference with no stored body, or the first that does not parse: a
    /// candidate built from it lacks that body, which `validate` faults as
    /// `Stale::BundleBody`, never a verdict. A candidate's bodies are
    /// positional (body `i` is reference `i`'s), so the list cannot skip
    /// one; what a peer or a reader is sent is
    /// [`Self::held_section_bodies`].
    ///
    /// # Errors
    ///
    /// SI-7 for a row that does not decode; engine faults.
    pub fn section_bodies(
        &self,
        section: Option<&shekyl_types::archival::BundleReferences>,
    ) -> Result<Vec<BundleBody>, StoreError> {
        let mut bodies = Vec::new();
        let Some(section) = section else {
            return Ok(bodies);
        };
        for bytes in section.as_slice() {
            let Ok(reference) = BundleRef::decode(bytes) else {
                return Ok(bodies);
            };
            match self.bundle_body(reference.prunable_hash())? {
                Some(body) => bodies.push(body),
                None => return Ok(bodies),
            }
        }
        Ok(bodies)
    }

    /// The bodies of `section` this store holds, in section order, each
    /// by its reference's prunable hash; a reference with no stored body,
    /// or one that does not parse, is passed over and the walk goes on.
    /// What a 2014 server sends beside a block, and what the daemon RPC
    /// returns with it: the receiver matches each body to its reference by
    /// length and hash (§7.5), so a gap costs it only that body. A block
    /// within the undo retention holds its own (`bundle_holders.rs`); an
    /// older block's may be held by another holder, or not at all.
    ///
    /// # Errors
    ///
    /// SI-7 for a row that does not decode; engine faults.
    pub fn held_section_bodies(
        &self,
        section: Option<&shekyl_types::archival::BundleReferences>,
    ) -> Result<Vec<BundleBody>, StoreError> {
        let mut bodies = Vec::new();
        let Some(section) = section else {
            return Ok(bodies);
        };
        for bytes in section.as_slice() {
            let Ok(reference) = BundleRef::decode(bytes) else {
                continue;
            };
            if let Some(body) = self.bundle_body(reference.prunable_hash())? {
                bodies.push(body);
            }
        }
        Ok(bodies)
    }

    /// The body stored under `prunable_hash`, whichever holder keeps it
    /// (§7.5): what a peer's body request is answered from. A point read
    /// of the body table; the holders are not walked.
    ///
    /// # Errors
    ///
    /// SI-7 for a row that does not decode; engine faults.
    pub fn bundle_body(&self, prunable_hash: &[u8; 32]) -> Result<Option<BundleBody>, StoreError> {
        bundle_body(self.txn(), prunable_hash).map_err(ReadFault::into_plain)
    }
}
