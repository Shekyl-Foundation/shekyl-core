// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! redb-backed `LeafStore` tables and transactional operations.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockWriteGuard};

use super::held::{check_capture_widths, HeldBody, HeldCaptures};

use redb::backends::InMemoryBackend;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use shekyl_os_account::private_file::{self, Access, CreateError};

use crate::segment::{
    leaves_per_segment, segment_freeze_eligible, SegmentId, FINALITY_DEPTH_BLOCKS, LEAF_BYTES,
    SEGMENT_FREEZE_REORG_MARGIN_BLOCKS,
};
use crate::store::ops::{
    full_build_root, mixed_composition_root, recompute_segment_r_k, MixedRootError,
};
use crate::types::{
    BlockHash, BlockHeight, BlockHeightKey, Gindex, GindexKey, LeafEntry, TargetKind, TreePosition,
    TreePositionKey,
};
use shekyl_fcmp::tree::{is_canonical_selene_scalar, selene_hash_init};

const LEAVES_TABLE: TableDefinition<TreePositionKey, &[u8; 128]> = TableDefinition::new("leaves");
const LEAF_META_TABLE: TableDefinition<TreePositionKey, &[u8; 192]> =
    TableDefinition::new("leaf_meta");
const FROZEN_SEGMENTS_TABLE: TableDefinition<SegmentId, &[u8; 56]> =
    TableDefinition::new("frozen_segments");
const OWNED_IDENTITIES_TABLE: TableDefinition<TreePositionKey, &[u8; 128]> =
    TableDefinition::new("owned_identities");
const PINNED_SEGMENTS_TABLE: TableDefinition<SegmentId, u32> =
    TableDefinition::new("pinned_segments");
/// Captured chunks (`CT-6` increment 5), keyed by the leaf position at which
/// the chunk **closed** — its finality coordinate.
///
/// ## Why the key is `end_leaf` and not `(layer, index)`
///
/// A chunk's identity is its layer and index, but keying on that pair buys
/// nothing and costs two things. It does not fit: at layer 0 the index
/// reaches ~1.0e17 against the 2^56 a packed `(u8, u56)` leaves, and every
/// other key in this store is a `u64` newtype. And it would need its own
/// truncation rule, because the coordinate a rollback speaks in is a
/// position.
///
/// `end_leaf` is **derivable** from what a reader already has — for an owned
/// leaf at `p` and layer `L`, the chunk is `p / outputs_per_node(L)` and ends
/// at `(index + 1) * outputs_per_node(L) - 1` — so a spend-time lookup is a
/// direct key read rather than a scan. And truncation becomes the *same*
/// `delete_pos_keys_batched(start)` call every other position-keyed table
/// here uses: captures roll back in the ring's own transaction, by the same
/// mechanism, rather than by a second rule that has to be kept in step.
///
/// Several layers close on one leaf when a fold cascades, so the value holds
/// every chunk that closed at this position — which is also why they share a
/// key naturally.
///
/// **Plaintext, deliberately, and pre-genesis only.** These rows mark which
/// leaves are the wallet's. They are here rather than in the sealed ledger so
/// capture's reorg behaviour can be audited with a redb dump while it is new
/// — a bug found in a readable table is far cheaper than one found behind a
/// seal. Nothing but testnet exists to expose. `FOLLOWUPS.md` carries the row
/// that retires this table for sealed persistence before genesis; it is a
/// tracked promise, not a mechanism, and it is deleted rather than migrated
/// when that lands (rule 15).
const CAPTURED_CHUNKS_TABLE: TableDefinition<TreePositionKey, &[u8]> =
    TableDefinition::new("captured_chunks");
// Pending (created but not yet drained) leaves, keyed by global output
// index. Value = 128-byte leaf || 192-byte leaf-meta payload (the same
// encoders as `LEAVES_TABLE`/`LEAF_META_TABLE` — one layout, two tables),
// so a pending row migrates to/from the drained tables without
// re-encoding. Rows enter on block ingest, leave on drain
// (`append_block_deltas`) or on the rollback creation-height filter.
const PENDING_TABLE: TableDefinition<GindexKey, &[u8; 320]> = TableDefinition::new("pending");
// CT-6 increment 4's snapshot ring: the curve-tree frontier as it stood
// after each ingested block, keyed by that block's height. Variable-width —
// a frontier is its partial chunks, which are shorter than their capacities
// until they fold — so the value is `&[u8]` rather than a fixed array, and
// `Frontier::max_encoded_len` is the bound rather than the size.
//
// The ring is TOTAL over `SEGMENT_FREEZE_REORG_MARGIN_BLOCKS` and bounded by
// it: `append_block_with_snapshot` writes the height it ingests and, in the
// same transaction, removes what has fallen out of the horizon. There is no
// eviction policy to hold, because the write and the removal are one step
// (CT-6 Q1, RULED 2026-09-28). The run it keeps is `[h - horizon, h]` —
// closed at the bottom, because the deepest legal reorg's FORK sits at
// `h - horizon` and that is the row a rewind restores from
// (`write_frontier_snapshot_in_txn`).
//
// A store that has none of these rows — a freshly re-synced one — needs no
// migration: the ring is a cache (C8), a missing row falls through to
// `root_at_count`, and the ring refills as blocks arrive.
//
// That is not backward compatibility. A pre-ring (≤5) store is **refused at
// open** and re-synced; the ring bumped `SCHEMA_VERSION` to 6 precisely so it
// would be (the capture table bumped it again, to 7, below), because a
// pre-ring **writer** cannot see this table and can roll back and replay
// while leaving rows above the new tip in place, where a stale row can hold
// the expected leaf count over the abandoned branch's root. A binding
// replaces a check only per direction.
const FRONTIER_SNAPSHOTS_TABLE: TableDefinition<BlockHeightKey, &[u8]> =
    TableDefinition::new("frontier_snapshots");
// The chain the tree was built from: the hash of each block ingested, keyed
// by its height, for the heights a wallet may still rewind to. A root commits
// only to drained leaves, so two chains share a root until their differing
// outputs drain; a hash names the block. The engine's overlap reconcile reads
// these rows to find where the tree left the chain it is asked to follow.
//
// Written by `append_block_with_snapshot` in the block's own transaction, and
// bounded there to `[h - W, h]` (`write_block_hash_in_txn`), so the deepest
// rewind the wallet accepts still finds the block it keeps. Truncated above
// the new tip by every rollback, in the rollback's transaction, so no
// committed store holds a hash for a height it has rolled back past.
const BLOCK_HASHES_TABLE: TableDefinition<BlockHeightKey, &[u8; 32]> =
    TableDefinition::new("block_hashes");
// `META_TABLE` is a heterogeneous `&str`-keyed counter store; its `u64`
// values convert to `BlockHeight`/counts at the API boundary. This is the
// one legitimate raw-`u64` value site in the store.
const META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("meta");

const META_LEAF_COUNT: &str = "leaf_count";
const META_SYNC_TIP: &str = "sync_tip_height";
const META_NEXT_FREEZE_SEG: &str = "next_freeze_seg";
const META_SCHEMA_VERSION: &str = "schema_version";
// Prune-disabled posture declaration (CompleteTree serving). Boolean as
// 0/1 in the u64 meta store; absent reads as false — the same
// absent-defaults posture every other meta cell rides, so a pre-posture
// store needs no migration.
const META_PRUNE_DISABLED: &str = "prune_disabled";

/// In-band layout version this build reads and writes.
///
/// redb's `TypeName` check catches key/value *type* drift (the typed-key
/// retrofit trips it for CT-1/CT-2 stores automatically), but codec layout
/// changes inside a same-width value — e.g. a field landing in a
/// previously-zeroed free range of `&[u8; 192]` — are invisible to it.
/// This cell is the loud guard for that class. CT-1/CT-2 stores are
/// implicitly version 1 (cell absent); the CT-3a schema (pending table +
/// `creation_height` in `leaf_meta`) is version 2; version 3 (CT-3b) is
/// **byte-identical to version 2** but changes the *contract*: the client
/// maintains the pending table on every ingest and resume reads it as the
/// source of truth for undrained leaves. A store synced in the CT-3a
/// window (drained table populated through the `append_drained` wrapper,
/// pending table never maintained) is v2-valid and silently wrong under
/// the v3 contract — resume would drop every undrained leaf and fail as
/// a baffling root mismatch at the first post-resume drain. The bump
/// retires that shape with a typed error. Version 4 retires the claim-era
/// `StakedKey` target (tag 2 in the `leaf_meta` target byte + its
/// `lock_blocks` extra at bytes 114..122): a ≤3 store may contain tag-2
/// rows this build cannot represent. Version 5 is `PL-D3`
/// (`FCMP_SPEND_LINKABILITY.md` §6.2): **byte-identical layout to version
/// 4**, but the leaf's 4th scalar is now the x-coordinate of the output's
/// PQC leaf commitment and `leaf_meta[81..113)` holds the published
/// commitment point, not the key hash — every leaf, layer hash and root a
/// ≤4 store holds came from a derivation no current build reproduces, and
/// would resume into a baffling root mismatch. Pre-genesis disposition for
/// any mismatch: delete the store and re-sync (`15-deletion-and-debt.mdc` —
/// no in-Shekyl migration code).
///
/// **6** adds the CT-6 increment-4 frontier snapshot ring. **A ≤5 store is
/// refused at open and must be re-synced** — [`LeafStore::check_schema_version`]
/// runs before `init_tables`, so no ≤5 store ever reaches the code that would
/// create this table. That is C8's `refuse-and-resync`, and it is the whole
/// upgrade path; there is no one-way migration and none is wanted pre-genesis
/// (rule 15).
///
/// What the ring being a **cache** buys is not compatibility but the *absence
/// of migration code*: after the resync the table starts empty, every height
/// falls through to `root_at_count`, and the ring refills as blocks arrive. No
/// row has to be reconstructed from anything.
///
/// The bump to 6 exists to stop a ≤5 **writer**: a pre-ring binary does not
/// know [`FRONTIER_SNAPSHOTS_TABLE`], so it can roll back and replay without
/// truncating it, and a stale row left at a replayed height can carry the
/// expected leaf count while composing the abandoned branch's root. Nothing
/// in-band can stop a writer that cannot see the table, so the version cell
/// is the only mechanism that closes it, and refusing the store is exactly
/// C8's `refuse-and-resync`.
///
/// **7 is the same hazard, one table along.** A ≤6 writer does not know
/// [`CAPTURED_CHUNKS_TABLE`], so it can truncate the leaves and the ring
/// while leaving captures that are no longer final — and a surviving capture
/// is worse than a stale ring row, because the ring is consulted against an
/// expected leaf count while a capture is read as a path's branches. The
/// store is a cache either way, so the bump buys the absence of migration
/// code rather than compatibility: after the resync the table starts empty
/// and refills as blocks arrive.
///
/// **8 adds [`BLOCK_HASHES_TABLE`]**, the chain the tree was built from, and
/// makes each ingest check its parent against it. A ≤7 store has no such
/// rows, so its first ingest would refuse on a parent the store never
/// recorded; and a ≤7 writer can roll back without truncating the table,
/// leaving a hash for a block the tree no longer holds, which the overlap
/// reconcile would read as agreement. Refused at open and re-synced, as for
/// 6 and 7; pre-genesis there is no migration (rule 15).
const SCHEMA_VERSION: u64 = 8;

/// The CT-3a layout version: same byte layout as [`SCHEMA_VERSION`] 3 but
/// without the maintained-pending-table contract. Test-only — production
/// code never writes it.
#[cfg(test)]
const CT3A_SCHEMA_VERSION: u64 = 2;

/// Version reported for a store whose `schema_version` cell is absent —
/// the implicit CT-1/CT-2 layout.
const IMPLICIT_SCHEMA_VERSION: u64 = 1;

/// Peak memory bound when truncating large leaf ranges during reorg.
const TRUNCATE_DELETE_BATCH: usize = 256;

/// What a production ingest records for its block beside the leaf deltas
/// ([`LeafStore::append_block_with_snapshot`]).
#[derive(Clone, Copy, Debug)]
pub struct BlockRecord<'a> {
    /// The ingested block's hash, for the tree's own record of its chain.
    pub hash: BlockHash,
    /// The frontier after the block, for the snapshot ring.
    pub frontier_snapshot: &'a [u8],
}

/// On-disk record for a frozen segment (`CT1_ROUND1_PINS.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrozenSegmentRecord {
    pub r_k: [u8; 32],
    pub end_tree_pos: TreePosition,
    pub end_block_height: BlockHeight,
    pub frozen_at_height: BlockHeight,
}

/// Outcome of [`LeafStore::pin_segment_for_serving`] — the three states a
/// serve-set member can actually be in, decided in one write transaction so
/// a concurrent [`LeafStore::prune_frozen`] cannot land between the check
/// and the pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentPin {
    /// Frozen, leaf bytes present, pin recorded: servable now, and
    /// [`LeafStore::prune_frozen`] will retain it.
    PinnedServable,
    /// Not frozen yet, pin recorded anyway. Pinning ahead of the freeze is
    /// what makes the freeze unable to race a prune — without it there is a
    /// window in which a bonded shard freezes, gets pruned, and can never
    /// be served again. Not servable until it freezes (no committed `R_k`).
    PinnedNotYetFrozen,
    /// Frozen, but the leaf bytes were already pruned — **no pin recorded**,
    /// because a pin cannot bring bytes back. The store must be rebuilt by
    /// chain replay before this segment can be served. Reported rather than
    /// silently succeeding: a pin that "worked" on absent bytes is exactly
    /// how a serving persona reaches its challenge epoch believing it is
    /// healthy.
    AlreadyPruned,
}

/// What [`LeafStore::set_prune_disabled`] found when it declared — the
/// posture-loss detector for the serving refresh that re-declares on every
/// tick.
///
/// A two-variant enum rather than a `bool` so a call site cannot invert the
/// polarity silently: `NewlyDeclared` at a *first* declaration is the normal
/// activation, while `NewlyDeclared` at a *re*-declaration means the one-way
/// flag was lost in the gap (corruption or tampering — no API clears it)
/// and the gap must be treated as unretained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostureDeclaration {
    /// The posture was already declared; the call changed nothing.
    AlreadyDeclared,
    /// The call wrote the declaration — either the first activation, or
    /// the repair of a lost flag.
    NewlyDeclared,
}

/// A block's commit syncs the disk once in this many blocks, so a crash
/// costs the tree less than this many, which the next refresh ingests again.
///
/// Large enough that the sync is a small part of ingesting the run on a slow
/// disk, small enough that the lost work is seconds on a Pi 4.
pub const SYNC_EVERY_BLOCKS: u64 = 100;

/// Persistent curve-tree leaf store (redb).
pub struct LeafStore {
    db: Database,
    /// The capture table, held in memory and read whole at spend (`CA-7`).
    /// Changed only after a write to the table commits, by the method that
    /// wrote it; loaded from the table at open.
    held: RwLock<HeldCaptures>,
    /// Blocks committed since the last sync, at most
    /// [`SYNC_EVERY_BLOCKS`]` - 1`. Held across a block's commit and across
    /// [`Self::persist`], and taken before their transaction opens, so a
    /// persist that returns `Ok` has its blocks on disk whoever else calls.
    unsynced: Mutex<u64>,
    /// Every read transaction this store opened, by the method that opened
    /// it: the test that a spend's assembly reads storage only for the ring
    /// row reads it (`CA-7`).
    #[cfg(test)]
    reads: std::sync::Mutex<Vec<&'static str>>,
}

impl std::fmt::Debug for LeafStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeafStore").finish_non_exhaustive()
    }
}

/// Chunked reader over a frozen segment's leaf bytes — the body a persona
/// serves for one shard, from [`LeafStore::open_frozen_segment_body`].
///
/// **Chunked rather than one `Vec`** because the serving loop holds one
/// reader per in-flight connection. Materialising a whole segment would
/// make that endpoint's concurrency cap a multiple of ~3.33 MB resident —
/// a bound the rule-176 provisioning floor cannot pay, and one nothing in
/// the serving contract admits to. Peak cost here is one chunk, so the cap
/// bounds egress and descriptors, which is what it claims to bound.
///
/// Each chunk is one ordered `range` walk in its own read transaction. A
/// fresh snapshot per chunk is right for the case that matters — a pinned
/// segment cannot be pruned out from under the reader — and it keeps no
/// snapshot pinned open for the seconds a rendezvous transfer takes.
pub struct FrozenSegmentBody {
    store: Arc<LeafStore>,
    /// Next unread leaf position.
    next: u64,
    /// One past the segment's last leaf position.
    end: u64,
}

impl FrozenSegmentBody {
    /// Bytes not yet read. Before the first [`Self::next_chunk`] this is
    /// the whole segment, known without touching a leaf — which is what
    /// lets the response head go out before any store read: the serve
    /// loop takes this once at open as the body's declared length.
    #[must_use]
    pub fn remaining_bytes(&self) -> usize {
        usize::try_from(self.end - self.next).expect("segment length fits usize") * LEAF_BYTES
    }

    /// Next body chunk of at most `max_bytes`, or `None` once the segment
    /// has been read to the end.
    ///
    /// `max_bytes` is rounded down to whole leaves — the body is a leaf
    /// array, so a partial leaf is never a useful read unit — and at least
    /// one leaf is always taken, so any positive `max_bytes` makes
    /// progress.
    ///
    /// # Errors
    ///
    /// Store failure, or [`StoreError::CorruptMeta`] for a hole in a
    /// segment whose servability [`LeafStore::open_frozen_segment_body`]
    /// already established. Past that check a hole means the store changed
    /// under a validated segment — corruption, or a prune of a segment
    /// being served without a pin. Both are "no longer servable", so the
    /// pruned/corrupt distinction the open call draws is not re-drawn per
    /// chunk on a snapshot that cannot answer it.
    pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, StoreError> {
        if self.next >= self.end {
            return Ok(None);
        }
        let leaves_wanted = u64::try_from((max_bytes / LEAF_BYTES).max(1)).expect("chunk fits u64");
        let stop = self.end.min(self.next + leaves_wanted);
        let txn = self.store.read_txn("next_chunk")?;
        let table = txn.open_table(LEAVES_TABLE)?;
        let mut out = Vec::with_capacity(
            usize::try_from(stop - self.next).expect("chunk fits usize") * LEAF_BYTES,
        );
        scan_leaf_range(&table, self.next, stop, missing_leaf, |leaf| {
            out.extend_from_slice(leaf);
        })?;
        self.next = stop;
        Ok(Some(out))
    }
}

impl std::fmt::Debug for FrozenSegmentBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrozenSegmentBody")
            .field("remaining_bytes", &self.remaining_bytes())
            .finish_non_exhaustive()
    }
}

/// Store operation error.
#[derive(Debug)]
pub enum StoreError {
    /// redb failure.
    Redb(Box<redb::Error>),
    /// Leaf meta decode failure.
    CorruptMeta(&'static str),
    /// Truncation position exceeds the stored leaf count.
    InvalidTruncate { pos: u64, leaf_count: u64 },
    /// `root_at_count` requested more leaves than are persisted.
    LeafCountOutOfBounds { requested: u64, stored: u64 },
    /// Mixed-composition root failed for a non-recoverable reason.
    MixedComposition(MixedRootError),
    /// Truncation would retain a prefix with pruned leaf bytes but without
    /// the frozen `R_k` needed to query it — caller must rebuild the store.
    TruncatedIntoPrunedRange { pos: u64 },
    /// A frozen segment's leaf bytes were requested (the persona serving
    /// read) but [`LeafStore::prune_frozen`] already discarded them. The
    /// serving persona must [`LeafStore::pin_segment_for_serving`] its
    /// serve-set before any prune runs — typed so the misconfiguration is
    /// loud at read time instead of surfacing as a silently unservable
    /// shard (and, an epoch later, a slash).
    ///
    /// Raised **only** for a segment that is not pinned. `prune_frozen`
    /// skips pinned segments, so missing bytes under a pin are corruption
    /// ([`Self::CorruptMeta`]) and must not be reported here: this error
    /// names a remedy — pin the serve-set — that would provably do nothing
    /// for a segment that is already pinned.
    FrozenSegmentPruned {
        /// The frozen segment whose leaf bytes are gone.
        id: SegmentId,
    },
    /// [`LeafStore::prune_frozen`] was called on a store whose
    /// prune-disabled posture is declared
    /// ([`LeafStore::set_prune_disabled`] — the CompleteTree serving
    /// posture: the node owes every frozen shard, so pruning *any* frozen
    /// bytes is the §9.6-item-4 silent-slash setup). A typed refusal,
    /// never a silent no-op (rule 82): the caller asked for something the
    /// store's declared posture forbids, and must learn it here rather
    /// than at the first failed challenge.
    PruneDisabledPosture,
    /// Two different contents were offered for one `(end_leaf, layer)`
    /// capture (`CT-6` §11.8).
    ///
    /// A chunk's contents are fixed by the leaves under it, so one coordinate
    /// has exactly one correct value. Re-offering the same bytes is fine and
    /// expected — reconciliation recomputes what is already there. *Different*
    /// bytes mean two sources disagree about the tree, which is the condition
    /// a capture exists to be trusted against, so it is refused rather than
    /// resolved in either direction.
    ConflictingCapture {
        /// The coordinate offered twice.
        end_leaf: u64,
        /// The layer whose contents disagreed.
        layer: u8,
    },
    /// A [`LeafStore::pin_serve_set`] member does not fit the store's `u32`
    /// [`SegmentId`] space, so it cannot name a segment in *any* store — a
    /// construction bug in whatever built the serve-set, not a freeze race.
    /// Refused rather than skipped: silently dropping a member would report
    /// a serve-set as fully pinned while a shard the persona is bonded to
    /// serve was never covered, which is the same silent-slash shape the
    /// pin exists to close.
    UnrepresentableShardId {
        /// The illegal shard id.
        shard_id: u64,
    },
    /// `append_drained` was handed leaf bytes that are not four canonical
    /// Selene scalars. Rejected at write time so invalid bytes can never
    /// poison the persisted stream (they would otherwise surface only later
    /// as a root-composition failure).
    InvalidLeafBytes {
        /// Index of the offending entry within the append batch.
        batch_index: usize,
    },
    /// An append was handed a leaf whose identity carries no amount
    /// commitment. No leaf is built without one (`try_build_leaf`), and the
    /// leaf-meta codec refuses a stored row without one, so the store
    /// refuses to write it rather than write a row its own readers refuse.
    LeafWithoutCommitment {
        /// Index of the offending entry within the append batch.
        batch_index: usize,
    },
    /// `rollback_to_fork` was asked to roll back above the synced tip —
    /// a caller bug (there is nothing above the tip to roll back), never
    /// a recoverable store state.
    InvalidRollback {
        /// Fork height the caller requested.
        fork_height: u64,
        /// Synced tip height currently persisted.
        sync_tip: u64,
    },
    /// A pending-table insert would overwrite an existing row at the same
    /// gindex. A gindex is in exactly one of {drained, pending}; an insert
    /// colliding with a live pending row is an invariant breach, rejected
    /// rather than silently clobbered.
    PendingGindexCollision {
        /// Global output index of the colliding row.
        gindex: u64,
    },
    /// A pending-table removal named a gindex that is not present. Every
    /// drained leaf was necessarily pending first (minimum lock rules out
    /// same-block create-and-drain) and prune never touches the pending
    /// table, so a missing removal target is a caller bug or corruption —
    /// loud, not tolerated.
    PendingRowMissing {
        /// Global output index the removal targeted.
        gindex: u64,
    },
    /// Resume found the same gindex in both the drained and pending
    /// tables. A gindex is in exactly one of {drained, pending}; a
    /// cross-table duplicate is store corruption (the colliding value is
    /// carried so logs identify it for forensics).
    DuplicateGindex {
        /// Global output index present in both tables.
        gindex: u64,
    },
    /// The freeze cursor claims `segment` is frozen, but the frozen-segment
    /// table has no row for it. This is metadata corruption: `None` is not a
    /// clean "nothing to verify" result when the cursor names the segment.
    FrozenSegmentRecordMissing {
        /// Segment whose frozen record is absent.
        segment: SegmentId,
    },
    /// A frozen segment's stored `R_k` does not match recomputation from the
    /// full leaf bytes. This is the F9 stale/corrupt frozen metadata guard.
    FrozenSegmentRkMismatch {
        /// Segment whose root disagreed.
        segment: SegmentId,
        /// `R_k` persisted in the frozen-segment row.
        expected: [u8; 32],
        /// `R_k` recomputed from the present leaf bytes.
        recomputed: [u8; 32],
    },
    /// The store's in-band layout version stamp disagrees with this build.
    /// redb's `TypeName` check only catches key/value *type* drift; codec
    /// layout changes inside a same-width value are invisible to it, so the
    /// version cell is the loud guard. Pre-genesis disposition: delete the
    /// store and re-sync (no in-Shekyl migration code).
    SchemaVersionMismatch {
        /// Version found in the store (`1` when the cell is absent — the
        /// implicit CT-1/CT-2 layout).
        found: u64,
        /// Version this build reads and writes.
        expected: u64,
    },
    /// A frontier snapshot was offered for a height strictly below the store's
    /// `sync_tip`.
    ///
    /// [`LeafStore::append_block_deltas`] tolerates a non-monotonic
    /// `tip_height` for the freeze clock (`effective_tip` takes the max).
    /// A snapshot does not: [`LeafStore::append_block_with_snapshot`] refuses
    /// `tip_height < sync_tip`. Equality stays legal because the cell is
    /// born at `0`, and block 0 is a real first capture — `<=` would refuse
    /// genesis. A height below the tip would land under the retention floor
    /// and still widen `frontier_snapshot_span`. Refused rather than evicted
    /// around: eviction would hide the caller bug that produced the row.
    SnapshotBelowSyncTip {
        /// The height the snapshot was offered for.
        tip: u64,
        /// The store's current sync tip.
        sync_tip: u64,
    },
    /// A capture was offered at a width its layer does not hold. Every body
    /// is its layer's full width whatever the chunk's fill
    /// ([`captured_body_width`](super::held::captured_body_width)), because
    /// the spend reads every held body by one fixed pattern (`CA-7`). Refused
    /// before anything is written: a caller bug, not a store state.
    CaptureNotFullWidth {
        /// The row the chunk was offered for.
        end_leaf: u64,
        /// The chunk's layer.
        layer: u8,
        /// The width offered.
        len: usize,
    },
    /// The held captures' lock was poisoned: a panic interrupted a change to
    /// the held set, so it may no longer equal the capture table. Every read
    /// of it is refused until the store is opened again, which reloads it
    /// from the table.
    HeldCapturesPoisoned,
    /// The file at the store's path is not a redb database: it is empty, or
    /// it does not start with redb's magic number. redb writes that number
    /// last when it makes a file, so a wallet stopped while its store was
    /// being made by a build before this one could leave such a file. It
    /// holds nothing, and it is left as it is.
    NotAStore {
        /// The file.
        path: std::path::PathBuf,
        /// redb's refusal.
        why: String,
    },
    /// The store's file could not be made, or what a stopped create left
    /// beside it could not be removed.
    Create(private_file::CommitError),
    /// The store's file can be read by another account and could not be
    /// made this account's alone. It says which outputs are the wallet's,
    /// so it is not opened while anyone else can read it.
    NotPrivate(private_file::KeepError),
}

impl StoreError {
    /// What this failure means to whoever has to act on a store that would
    /// not open ([`StoreOpenFault`]). Exhaustive over this enum, so a new
    /// variant has to be placed before it compiles; the arms a caller's own
    /// operation raises (a bad truncate, a posture refusal, a rollback above
    /// the tip) are [`StoreOpenFault::Internal`], since an open reaches them
    /// only through a bug.
    #[must_use]
    pub fn open_fault(&self) -> StoreOpenFault {
        match self {
            StoreError::Redb(e) => match **e {
                redb::Error::DatabaseAlreadyOpen => StoreOpenFault::LockedElsewhere,
                redb::Error::Io(_) | redb::Error::PreviousIo => StoreOpenFault::Io,
                redb::Error::UpgradeRequired(_) => StoreOpenFault::Unsupported,
                redb::Error::Corrupted(_) => StoreOpenFault::Corrupt,
                // `redb::Error` is foreign and `#[non_exhaustive]`: the rest
                // are transaction, savepoint and table-shape misuse, which an
                // open does not produce.
                _ => StoreOpenFault::Internal,
            },
            StoreError::SchemaVersionMismatch { .. } => StoreOpenFault::Unsupported,
            StoreError::CorruptMeta(_)
            | StoreError::MixedComposition(_)
            | StoreError::InvalidLeafBytes { .. }
            | StoreError::LeafWithoutCommitment { .. }
            | StoreError::PendingRowMissing { .. }
            | StoreError::DuplicateGindex { .. }
            | StoreError::FrozenSegmentRecordMissing { .. }
            | StoreError::FrozenSegmentRkMismatch { .. } => StoreOpenFault::Corrupt,
            StoreError::InvalidTruncate { .. }
            | StoreError::ConflictingCapture { .. }
            | StoreError::LeafCountOutOfBounds { .. }
            | StoreError::TruncatedIntoPrunedRange { .. }
            | StoreError::FrozenSegmentPruned { .. }
            | StoreError::PruneDisabledPosture
            | StoreError::UnrepresentableShardId { .. }
            | StoreError::InvalidRollback { .. }
            | StoreError::PendingGindexCollision { .. }
            | StoreError::SnapshotBelowSyncTip { .. }
            | StoreError::CaptureNotFullWidth { .. }
            | StoreError::HeldCapturesPoisoned => StoreOpenFault::Internal,
            StoreError::NotAStore { .. } => StoreOpenFault::NotAStore,
            StoreError::Create(_) => StoreOpenFault::Io,
            StoreError::NotPrivate(_) => StoreOpenFault::NotPrivate,
        }
    }
}

/// Why a leaf store could not be opened, as far as the remedy goes — what
/// the person who has to act on it needs to know, not the store's own
/// diagnosis (which stays in the error for the log).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreOpenFault {
    /// Another holder has the store's single-writer lock: the wallet is open
    /// in another process, or still open in this one. Never transient within
    /// a process: the wallet's close awaits the store's release
    /// (`CURVE_TREE_CLIENT.md` §11), so there is nothing to wait for.
    LockedElsewhere,
    /// The store's contents contradict themselves. Remedy: delete the store
    /// and let the wallet rebuild it.
    Corrupt,
    /// The store was written by a different schema, or in a shape this
    /// build cannot resume.
    Unsupported,
    /// The file at the store's path is not a store at all
    /// ([`StoreError::NotAStore`]). Remedy: delete it; the wallet makes a
    /// new one and rebuilds it.
    NotAStore,
    /// The filesystem failed underneath the store.
    Io,
    /// Another account can read the store's file, and it could not be made
    /// this account's alone ([`StoreError::NotPrivate`]). Remedy: make the
    /// file this account's.
    NotPrivate,
    /// Not an open-time outcome: only a programming error reaches it here.
    Internal,
}

impl From<redb::Error> for StoreError {
    fn from(e: redb::Error) -> Self {
        Self::Redb(Box::new(e))
    }
}

impl From<redb::StorageError> for StoreError {
    fn from(e: redb::StorageError) -> Self {
        Self::from(redb::Error::from(e))
    }
}

impl From<redb::TransactionError> for StoreError {
    fn from(e: redb::TransactionError) -> Self {
        Self::from(redb::Error::from(e))
    }
}

impl From<redb::TableError> for StoreError {
    fn from(e: redb::TableError) -> Self {
        Self::from(redb::Error::from(e))
    }
}

impl From<redb::CommitError> for StoreError {
    fn from(e: redb::CommitError) -> Self {
        Self::from(redb::Error::from(e))
    }
}

impl From<redb::SetDurabilityError> for StoreError {
    fn from(e: redb::SetDurabilityError) -> Self {
        Self::from(redb::Error::from(e))
    }
}

impl From<redb::DatabaseError> for StoreError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::from(redb::Error::from(e))
    }
}

/// One leaf row, or `None` when both tables lack the position.
///
/// A function cannot name redb's table lifetime: `ReadableTable`'s value
/// type borrows the table. [`LeafStore::read_drained_range`] stops at the
/// first `None`. One table holding the position and the other not is
/// [`StoreError::CorruptMeta`].
macro_rules! read_leaf_slot {
    ($leaves:expr, $meta:expr, $pos:expr) => {{
        match ($leaves.get($pos)?, $meta.get($pos)?) {
            (Some(leaf), Some(meta_row)) => {
                let stored = decode_stored_leaf_meta(meta_row.value())?;
                Ok(Some(LeafEntry {
                    gindex: stored.gindex,
                    maturity: stored.maturity,
                    creation_height: stored.creation_height,
                    leaf: *leaf.value(),
                    identity: stored.identity,
                }))
            }
            (None, None) => Ok(None),
            _ => Err(StoreError::CorruptMeta(
                "leaves/leaf_meta key-set asymmetry",
            )),
        }
    }};
}

/// Make every table and the meta cells a new store holds, and stamp it with
/// [`SCHEMA_VERSION`]: a new store's fill (`shekyl_store_image`), and every
/// open's after its check.
fn make_tables(db: &Database) -> Result<(), StoreError> {
    let txn = db.begin_write()?;
    txn.open_table(LEAVES_TABLE)?;
    txn.open_table(LEAF_META_TABLE)?;
    txn.open_table(FROZEN_SEGMENTS_TABLE)?;
    txn.open_table(OWNED_IDENTITIES_TABLE)?;
    txn.open_table(PINNED_SEGMENTS_TABLE)?;
    txn.open_table(PENDING_TABLE)?;
    txn.open_table(FRONTIER_SNAPSHOTS_TABLE)?;
    txn.open_table(BLOCK_HASHES_TABLE)?;
    txn.open_table(CAPTURED_CHUNKS_TABLE)?;
    {
        let mut meta = txn.open_table(META_TABLE)?;
        if meta.get(META_LEAF_COUNT)?.is_none() {
            meta.insert(META_LEAF_COUNT, &0u64)?;
        }
        if meta.get(META_SYNC_TIP)?.is_none() {
            meta.insert(META_SYNC_TIP, &0u64)?;
        }
        if meta.get(META_NEXT_FREEZE_SEG)?.is_none() {
            meta.insert(META_NEXT_FREEZE_SEG, &0u64)?;
        }
        // Safe to stamp unconditionally: `open` checks an existing
        // file's version before this runs, so the only values that
        // can reach this insert are "absent" (fresh create / `clear`)
        // or the current version (idempotent re-stamp).
        meta.insert(META_SCHEMA_VERSION, &SCHEMA_VERSION)?;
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

impl LeafStore {
    /// Open the persistent store at `path`, making it first when nothing is
    /// there.
    ///
    /// A new store is built in memory and put in place in one step, mode
    /// `0600` on Unix like the wallet's own files ([`Access::Private`]), so
    /// the path is absent or holds a whole store whatever stops the process.
    /// redb's own create writes a file in several synced steps, and a file
    /// stopped before the last is one no open reads.
    ///
    /// The file there is opened, never created: one that is not a redb
    /// database is [`StoreError::NotAStore`] and left as it is. One redb
    /// made that holds no table yet (a build before this one was stopped
    /// before its first commit) holds nothing, and its tables are made as a
    /// new store's are.
    ///
    /// Stamp-on-create-only contract: an existing store has its version
    /// cell read-and-checked **before any write whatsoever** — reaching
    /// [`Self::init_tables`] first would stamp a stale store to the current
    /// version in passing and the mismatch could never fire. On
    /// [`StoreError::SchemaVersionMismatch`] the store is unmodified
    /// (error-without-mutation at the open boundary).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if !private_file::created_file(path).map_err(StoreError::Create)? {
            let bytes = shekyl_store_image::new_store_bytes(&redb::Builder::new(), make_tables)?;
            match private_file::create_whole(path, &bytes, Access::Private) {
                // `Unconfirmed` is Windows alone: the store is in place, and
                // its survival of a power loss now is not confirmed. A store
                // lost to one is rebuilt from the chain like a deleted one.
                // `Exists`: another opener made it first; open what is there.
                Ok(_) | Err(CreateError::Exists(_)) => {}
                Err(CreateError::Commit(e)) => return Err(StoreError::Create(e)),
            }
        }
        // Every open, the file's own first one included: a store made by a
        // build that let the umask choose, or copied here, is tightened
        // before it is read.
        private_file::keep_private(path).map_err(StoreError::NotPrivate)?;
        let store = Self::over(open_file(path)?);
        if store.holds_a_table()? {
            store.check_schema_version()?;
        }
        store.init_tables()?;
        store.load_held_captures()?;
        Ok(store)
    }

    /// Whether the store holds any table. A database redb made whose first
    /// commit never landed holds none.
    fn holds_a_table(&self) -> Result<bool, StoreError> {
        let txn = self.read_txn("holds_a_table")?;
        Ok(txn.list_tables()?.next().is_some() || txn.list_multimap_tables()?.next().is_some())
    }

    /// The store over an open database, before its tables are checked.
    fn over(db: Database) -> Self {
        Self {
            db,
            held: RwLock::new(HeldCaptures::default()),
            unsynced: Mutex::new(0),
            #[cfg(test)]
            reads: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Ephemeral in-memory store (tests and default client).
    pub fn open_ephemeral() -> Result<Self, StoreError> {
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(StoreError::from)?;
        let store = Self::over(db);
        store.init_tables()?;
        Ok(store)
    }

    /// Load the held captures from the table (`CA-7`): one scan at open,
    /// so the spend reads no capture row.
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptMeta`] when a row does not decode or a body is
    /// not its layer's width.
    fn load_held_captures(&self) -> Result<(), StoreError> {
        let txn = self.read_txn("load_held_captures")?;
        let table = txn.open_table(CAPTURED_CHUNKS_TABLE)?;
        let mut rows = Vec::new();
        for row in table.iter()? {
            let (key, value) = row?;
            rows.push((key.value().to_raw(), decode_captured_chunks(value.value())?));
        }
        *self.held_mut()? = HeldCaptures::from_rows(rows)?;
        Ok(())
    }

    /// A read transaction, named by the method that opens it so a test can
    /// see which reads a call made (`take_reads_for_test`, test builds only).
    fn read_txn(
        &self,
        site: &'static str,
    ) -> Result<redb::ReadTransaction, redb::TransactionError> {
        #[cfg(test)]
        self.reads
            .lock()
            .expect("the tests do not poison the lock")
            .push(site);
        #[cfg(not(test))]
        let _ = site;
        self.db.begin_read()
    }

    /// The read transactions opened since the last call, by method.
    #[cfg(test)]
    pub(crate) fn take_reads_for_test(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.reads.lock().expect("the tests do not poison the lock"))
    }

    /// The held captures, for a change after a write commits.
    fn held_mut(&self) -> Result<RwLockWriteGuard<'_, HeldCaptures>, StoreError> {
        self.held
            .write()
            .map_err(|_| StoreError::HeldCapturesPoisoned)
    }

    /// Hold the rows a merge just committed.
    fn hold_merged(&self, rows: &[(TreePosition, Vec<CapturedChunk>)]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut held = self.held_mut()?;
        for (end_leaf, chunks) in rows {
            held.merge(end_leaf.to_raw(), chunks);
        }
        Ok(())
    }

    /// Each target's body at `layer` from the held captures, by one pass
    /// over every held body ([`HeldCaptures::select`]): the spend's only
    /// read of the captures, and no table read.
    ///
    /// # Errors
    ///
    /// [`StoreError::HeldCapturesPoisoned`] when the held set may no longer
    /// equal the table.
    pub(crate) fn held_bodies(
        &self,
        layer: u8,
        targets: &[u64],
    ) -> Result<Vec<HeldBody>, StoreError> {
        let held = self
            .held
            .read()
            .map_err(|_| StoreError::HeldCapturesPoisoned)?;
        Ok(held.select(layer, targets))
    }

    /// Every captured `(end_leaf, layer)`, from the held set: no table read
    /// ([`crate::CurveTreeClient::sweep_captures`]'s candidates).
    ///
    /// # Errors
    ///
    /// [`StoreError::HeldCapturesPoisoned`] when the held set may no longer
    /// equal the table.
    pub(crate) fn held_capture_keys(&self) -> Result<Vec<(u64, u8)>, StoreError> {
        let held = self
            .held
            .read()
            .map_err(|_| StoreError::HeldCapturesPoisoned)?;
        Ok(held.keys())
    }

    /// The held captures as table rows, for the mirror tests.
    #[cfg(test)]
    pub(crate) fn held_rows_for_test(&self) -> Vec<(u64, Vec<CapturedChunk>)> {
        self.held
            .read()
            .expect("the tests do not poison the lock")
            .rows()
    }

    /// The capture table's rows, decoded, for the mirror tests.
    #[cfg(test)]
    pub(crate) fn capture_rows_for_test(&self) -> Vec<(u64, Vec<CapturedChunk>)> {
        let txn = self.db.begin_read().expect("read txn");
        let table = txn.open_table(CAPTURED_CHUNKS_TABLE).expect("table");
        table
            .iter()
            .expect("iter")
            .map(|row| {
                let (key, value) = row.expect("row");
                (
                    key.value().to_raw(),
                    decode_captured_chunks(value.value()).expect("row decodes"),
                )
            })
            .collect()
    }

    /// Read-and-check the schema version of an existing store, in a read
    /// transaction (no write side effects). A store without the version
    /// cell — or without a meta table at all — is the implicit version-1
    /// (CT-1/CT-2) layout.
    fn check_schema_version(&self) -> Result<(), StoreError> {
        let txn = self.read_txn("check_schema_version")?;
        let found = match txn.open_table(META_TABLE) {
            Ok(meta) => meta
                .get(META_SCHEMA_VERSION)?
                .map(|v| v.value())
                .unwrap_or(IMPLICIT_SCHEMA_VERSION),
            Err(redb::TableError::TableDoesNotExist(_)) => IMPLICIT_SCHEMA_VERSION,
            Err(e) => return Err(e.into()),
        };
        if found != SCHEMA_VERSION {
            return Err(StoreError::SchemaVersionMismatch {
                found,
                expected: SCHEMA_VERSION,
            });
        }
        Ok(())
    }

    fn init_tables(&self) -> Result<(), StoreError> {
        make_tables(&self.db)
    }

    /// Wipe all leaves and metadata (full chain replay / reorg rebuild).
    pub fn clear(&self) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        txn.delete_table(LEAVES_TABLE)?;
        txn.delete_table(LEAF_META_TABLE)?;
        txn.delete_table(FROZEN_SEGMENTS_TABLE)?;
        txn.delete_table(OWNED_IDENTITIES_TABLE)?;
        txn.delete_table(PINNED_SEGMENTS_TABLE)?;
        // Captures are derived from the leaves being wiped here.
        txn.delete_table(CAPTURED_CHUNKS_TABLE)?;
        // A missed table here leaves stale pending rows that would corrupt
        // a subsequent `from_blocks` rebuild — pinned by the clear test.
        txn.delete_table(PENDING_TABLE)?;
        // The ring is derived from the leaves being wiped here; a surviving
        // row would answer a height the rebuilt chain has not reached.
        txn.delete_table(FRONTIER_SNAPSHOTS_TABLE)?;
        // So are the hashes: the rebuilt tree records its own chain.
        txn.delete_table(BLOCK_HASHES_TABLE)?;
        txn.delete_table(META_TABLE)?;
        txn.commit()?;
        self.held_mut()?.clear();
        self.init_tables()
    }

    /// Drained leaf count in the store.
    pub fn leaf_count(&self) -> Result<u64, StoreError> {
        let txn = self.read_txn("leaf_count")?;
        let meta = txn.open_table(META_TABLE)?;
        Ok(meta.get(META_LEAF_COUNT)?.map(|v| v.value()).unwrap_or(0))
    }

    /// Synced chain tip height last written by the client.
    ///
    /// **Not monotonic.** [`Self::truncate_from_tree_position`] resets it to
    /// zero and [`Self::rollback_to_fork`] moves it back to the fork height,
    /// and both also delete pinned-segment rows above the truncation point.
    /// A reader that stamped this value and later sees a *lower* one is
    /// therefore looking at a store that rolled back beneath its pins — a
    /// distinct condition from lag, and not one a saturating subtraction may
    /// quietly report as zero. The serving host's staleness reading relies
    /// on this (`shekyl-p-host`'s `Staleness::RolledBack`).
    pub fn sync_tip_height(&self) -> Result<BlockHeight, StoreError> {
        let txn = self.read_txn("sync_tip_height")?;
        let meta = txn.open_table(META_TABLE)?;
        Ok(BlockHeight::from_raw(
            meta.get(META_SYNC_TIP)?.map(|v| v.value()).unwrap_or(0),
        ))
    }

    /// The store's freeze-prefix cursor (`META_NEXT_FREEZE_SEG`): the
    /// frozen set is exactly `[0, k)` for the returned `k`. Defaults to 0
    /// when the cell is absent (the same posture as [`Self::leaf_count`]
    /// reads; `init_tables` seeds it to 0 on a fresh store).
    ///
    /// **Not** the frozen-segment count the archival C++ path read (deleted, `DEL-008`) — that
    /// helper is first-crossing completeness (`⌊leaf_count / E⌋`) and is
    /// what the daemon registry writes. This cursor is burial-gated
    /// ([`segment_freeze_eligible`]): a completed but unburied segment
    /// does not advance it. D-5's refresh operand is *this* number;
    /// `COMPLETETREE_ACTIVATION.md` drafted the getter as
    /// that deleted count, which is amended here so the two facts
    /// cannot share a name. Slice 2's `CompleteTreePrefix.frozen_count`
    /// is this value.
    ///
    /// # The prefix invariant
    ///
    /// [`Self::maybe_freeze_segments`]'s in-transaction body advances the
    /// cursor **sequentially** — segment `k` is considered only after
    /// `0..k` have frozen, and the loop stops at the first ineligible
    /// segment — and the only other writers are the truncate/rollback
    /// recompute (`recompute_next_freeze_seg`, which re-derives the same
    /// prefix below the truncation point) and the fresh-store seed to 0.
    /// A frozen-segments table that disagrees with this prefix is
    /// corruption, not a reportable state; the KATs bind the cursor to
    /// the table in both the growth and rollback directions so the
    /// invariant is a tested property rather than prose.
    ///
    /// Consumer: the CompleteTree serve-set derivation
    /// (`COMPLETETREE_ACTIVATION.md` D-1/D-5) — a CompleteTree persona's
    /// obligation *is* this prefix, so "the CompleteTree collection" is
    /// one growing number, never a stored list that could drift.
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptMeta`] when the persisted cursor exceeds the
    /// representable [`SegmentId`] space (`u32::MAX + 1` — the count with
    /// every `u32` id frozen). No frozen-segments table can contain such a
    /// segment, so a larger cursor is provably corrupt with zero false
    /// positives, and this getter is the serve-obligation authority — it
    /// exists to report the prefix, not to trust a value the prefix cannot
    /// have. Same decoder as `verify_frozen_tail`.
    pub fn next_freeze_seg(&self) -> Result<u64, StoreError> {
        let txn = self.read_txn("next_freeze_seg")?;
        let meta = txn.open_table(META_TABLE)?;
        next_freeze_seg_in(&meta)
    }

    /// Whether the prune-disabled posture is declared — see
    /// [`Self::set_prune_disabled`]. Absent reads `false`: a store that
    /// never declared the posture prunes as before.
    pub fn prune_disabled(&self) -> Result<bool, StoreError> {
        let txn = self.read_txn("prune_disabled")?;
        let meta = txn.open_table(META_TABLE)?;
        prune_disabled_in(&meta)
    }

    /// Declare the prune-disabled posture: from this call on,
    /// [`Self::prune_frozen`] refuses with
    /// [`StoreError::PruneDisabledPosture`].
    ///
    /// This is the CompleteTree serving posture's structural half
    /// (`COMPLETETREE_ACTIVATION.md` D-1): a whole-corpus obligation is
    /// not pinned per segment — the bad state (a foundation node pruning
    /// bytes it owes) is made unrepresentable instead, with no pin
    /// bookkeeping to forget and no freeze→pin race window to schedule
    /// around.
    ///
    /// **One-way, deliberately — there is no clear path.** Idempotent to
    /// re-declare; never clearable through this surface. A node
    /// un-declaring the posture while holding a live CompleteTree bond is
    /// exactly the §9.6-item-4 silent-slash setup (locally discard bytes
    /// the record still owes, fail challenges an epoch later). Reopen
    /// criterion (rule 21): a clear path, if ever wanted, arrives only
    /// with its own design round, and must bind the clear to evidence
    /// that no live bond owes the corpus — it is not a flag flip.
    ///
    /// **The return value is the loss detector.** The serving refresh
    /// re-declares on every tick, so this call is the one place a cleared
    /// flag is guaranteed to be *seen* — the repair site is the
    /// observation site. [`PostureDeclaration::NewlyDeclared`] from a
    /// store that was declared before means the flag was lost in the gap
    /// (corruption or tampering; no API clears it), and the caller must
    /// treat the gap as unretained — bytes may have been pruned in it.
    /// The answer is decided **inside the write transaction**, so a
    /// concurrent declaration cannot make two callers both read
    /// `NewlyDeclared`.
    pub fn set_prune_disabled(&self) -> Result<PostureDeclaration, StoreError> {
        // Steady-state short-circuit: the serving refresh re-declares on
        // every tick, and the only transition is false→true, so an
        // already-declared store answers with an MVCC read — no write
        // serialization, no commit. The durable write happens exactly
        // once. This matters at the provisioning floor (rule 176): a
        // needless per-refresh fsync is flash wear on the Pi-class
        // devices a foundation node may run on. The read-then-write race
        // is benign — a concurrent declaration can only have written the
        // same value, and redb's single writer serializes the commits.
        if self.prune_disabled()? {
            return Ok(PostureDeclaration::AlreadyDeclared);
        }
        let txn = self.db.begin_write()?;
        let declaration = {
            let mut meta = txn.open_table(META_TABLE)?;
            // Re-checked inside the txn: the MVCC short-circuit above can
            // race a concurrent declaration, and the loss detector must
            // not read `NewlyDeclared` twice for one loss.
            let declaration = if prune_disabled_in(&meta)? {
                PostureDeclaration::AlreadyDeclared
            } else {
                PostureDeclaration::NewlyDeclared
            };
            meta.insert(META_PRUNE_DISABLED, &1u64)?;
            declaration
        };
        txn.commit()?;
        Ok(declaration)
    }

    /// Every frozen segment whose leaf bytes are gone — the corpus
    /// integrity scan behind the posture-loss repair path, ascending.
    ///
    /// The prune discriminant is the same one [`Self::pin_ids_within`]
    /// uses (a segment's first leaf position: prune removes whole
    /// segments in one transaction). O(frozen count) reads, which is why
    /// the caller runs it **only on the loss path**
    /// ([`PostureDeclaration::NewlyDeclared`] at a serve-set refresh, or
    /// a witness carrying prior holes) — running it per refresh would be
    /// the O(D)-per-tick cost the prefix design exists to avoid.
    ///
    /// # Errors
    ///
    /// Store failure.
    pub fn pruned_frozen_segments(&self) -> Result<Vec<u64>, StoreError> {
        let txn = self.read_txn("pruned_frozen_segments")?;
        let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
        let leaves = txn.open_table(LEAVES_TABLE)?;
        let e = leaves_per_segment() as u64;
        let mut pruned = Vec::new();
        for row in frozen.iter()? {
            let (id, _) = row?;
            let id = id.value();
            let start = u64::from(id.0) * e;
            if leaves.get(TreePositionKey::from_raw(start))?.is_none() {
                pruned.push(u64::from(id.0));
            }
        }
        Ok(pruned)
    }

    /// Overwrite the prune-disabled cell with 0 so a prefix witness can
    /// observe posture loss. **Not a clear path, and not compiled into
    /// production.** The production setter is one-way (rule 21); this
    /// exists so `shekyl-p-host` can KAT `Staleness::PostureLost` and the
    /// posture-loss repair path — tampering is the only way the one-way
    /// flag reads false, which is exactly the state those readings exist
    /// to report. Behind the default-off `test-tamper` feature, enabled
    /// only on `shekyl-p-host`'s dev-dependency edge: a `#[doc(hidden)]`
    /// method would still ship callable, and the ruling is that a clear
    /// path must not exist in shipped code, not that it must be
    /// undocumented.
    #[cfg(feature = "test-tamper")]
    pub fn test_tamper_clear_prune_disabled(&self) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut meta = txn.open_table(META_TABLE)?;
            meta.insert(META_PRUNE_DISABLED, &0u64)?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Which of `shard_ids` no longer have a pin row — the members a serve-set
    /// witness claims are retained but the store would now prune.
    ///
    /// **The direct question, asked directly.** A pin is deleted only by
    /// [`Self::truncate_from_tree_position`] / [`Self::rollback_to_fork`]
    /// (the F9 pinned-segment rollback), and **nothing recreates it except a
    /// re-pin** — block ingest does not. So a holder cannot infer this from
    /// the sync tip: the tip is explicitly not monotonic, it climbs back past
    /// its old value on re-ingest, and the pins do not come back with it. Any
    /// tip-derived signal therefore self-clears while the exposure persists.
    /// Asking the pin table removes the inference.
    ///
    /// Both pinned outcomes are checked, not just the servable ones:
    /// [`Self::pin_ids_within`] writes a row for `PinnedNotYetFrozen` too, so
    /// a missing row means the pin was dropped rather than never taken. Ids a
    /// segment id cannot represent are reported as missing — such a member was
    /// never pinnable, so treating it as retained would be the optimistic
    /// direction on exactly the question this answers.
    ///
    /// One read transaction for the whole set: a serve-set may hold up to
    /// `MAX_HOLDINGS_SHARDS` = 4096 members, and this is polled beside tor
    /// posture.
    ///
    /// # Errors
    ///
    /// Store I/O opening the read transaction or the pinned-segment table.
    pub fn members_missing_pins(&self, shard_ids: &[u64]) -> Result<Vec<u64>, StoreError> {
        let txn = self.read_txn("members_missing_pins")?;
        let pinned = txn.open_table(PINNED_SEGMENTS_TABLE)?;
        let mut missing = Vec::new();
        for &shard_id in shard_ids {
            let retained = match u32::try_from(shard_id) {
                Ok(id) => pinned.get(SegmentId(id))?.is_some(),
                Err(_) => false,
            };
            if !retained {
                missing.push(shard_id);
            }
        }
        Ok(missing)
    }

    /// Test-only wrapper for appending drained leaves and advancing sync tip.
    ///
    /// Production ingest must use [`Self::append_block_deltas`] so drained
    /// and pending tables stay disjoint and resume-exact. This wrapper keeps
    /// CT-1/CT-2-era store KATs byte-identical without leaving a production
    /// path that can bypass pending-table maintenance.
    #[cfg(test)]
    pub fn append_drained(
        &self,
        entries: &[LeafEntry],
        tip_height: BlockHeight,
    ) -> Result<(), StoreError> {
        self.append_block_deltas(entries, &[], &[], tip_height)
    }

    /// Apply one ingested block's store deltas in a single ACID write txn:
    ///
    /// 1. append `drained` to the leaf tables (positions follow the
    ///    persisted leaf count in batch order);
    /// 2. remove `pending_removed` from the pending table — **every**
    ///    target must be present ([`StoreError::PendingRowMissing`]):
    ///    each drained leaf was necessarily pending first (minimum lock
    ///    ≥ 10 blocks rules out same-block create-and-drain) and prune
    ///    never touches the pending table, so a missing target is a
    ///    caller bug or corruption, not a tolerable state;
    /// 3. insert `pending_added` keyed by gindex — an existing row at the
    ///    same gindex is an invariant breach
    ///    ([`StoreError::PendingGindexCollision`]), never clobbered;
    /// 4. advance `META_SYNC_TIP` (monotonic) and re-evaluate segment
    ///    freezes.
    ///
    /// Leaf bytes in both `drained` and `pending_added` are validated as
    /// four canonical Selene scalars ([`StoreError::InvalidLeafBytes`],
    /// `batch_index` counting `drained` first, then `pending_added`), and
    /// each entry must carry its amount commitment
    /// ([`StoreError::LeafWithoutCommitment`], counted the same way). Any
    /// error aborts the whole transaction — no delta partially lands.
    ///
    /// All-empty deltas still advance the tip and freeze clock, exactly
    /// like the empty `Self::append_drained` of CT-1/CT-2.
    ///
    /// This write does not touch the snapshot ring. Production ingest, which
    /// captures a frontier at every height, uses
    /// [`Self::append_block_with_snapshot`]. A caller that passed an optional
    /// snapshot here could omit it and leave a hole the ring's totality
    /// depends on not existing.
    pub fn append_block_deltas(
        &self,
        drained: &[LeafEntry],
        pending_added: &[LeafEntry],
        pending_removed: &[Gindex],
        tip_height: BlockHeight,
    ) -> Result<(), StoreError> {
        self.write_block_deltas(
            drained,
            pending_added,
            pending_removed,
            tip_height,
            None,
            &[],
        )
    }

    /// [`Self::append_block_deltas`] plus the block's record — its hash and
    /// one frontier snapshot — in the same transaction.
    ///
    /// `record` is required. The height this method commits is a height the
    /// ring and the hash table cover. Callers that populate only the segment tier
    /// — the verify-edge baseline, the segment-freeze tests — stay on
    /// [`Self::append_block_deltas`], which cannot write a ring row.
    ///
    /// # Errors
    ///
    /// [`StoreError::SnapshotBelowSyncTip`] when `tip_height` is strictly
    /// below the store's sync tip, plus every error of
    /// [`Self::append_block_deltas`]. The refusal happens before any write.
    /// `captures` are the chunks that finalized during this block, keyed by
    /// the position each closed at. They are written **inside this block's
    /// transaction**, beside the leaves and the ring snapshot, so a crash
    /// cannot separate a fold from its capture on the normal path. Pass an
    /// empty slice when nothing was captured, which is every block for a
    /// wallet that owns nothing in the chunks that closed.
    ///
    /// **Synced once in [`SYNC_EVERY_BLOCKS`], not per block.** The commit is
    /// atomic and every later read sees it, but a crash falls back to the
    /// last synced one: a sync per block is most of what a scan costs on a
    /// slow disk. The caller persists before its own record depends on a
    /// block ([`Self::persist`]).
    pub fn append_block_with_snapshot(
        &self,
        drained: &[LeafEntry],
        pending_added: &[LeafEntry],
        pending_removed: &[Gindex],
        tip_height: BlockHeight,
        record: BlockRecord<'_>,
        captures: &[(TreePosition, Vec<CapturedChunk>)],
    ) -> Result<(), StoreError> {
        self.write_block_deltas(
            drained,
            pending_added,
            pending_removed,
            tip_height,
            Some(record),
            captures,
        )
    }

    /// Make every block committed so far survive a crash: one durable
    /// commit, which carries every earlier non-durable one with it. No sync
    /// when no block was committed since the last one. A clean close does
    /// the same.
    pub fn persist(&self) -> Result<(), StoreError> {
        let mut unsynced = self.unsynced();
        if *unsynced == 0 {
            return Ok(());
        }
        let mut txn = self.db.begin_write()?;
        txn.set_durability(Durability::Immediate)?;
        txn.commit()?;
        *unsynced = 0;
        Ok(())
    }

    /// The count is whole at every step, so a panic elsewhere under the lock
    /// leaves it usable.
    fn unsynced(&self) -> MutexGuard<'_, u64> {
        self.unsynced.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Shared body of [`Self::append_block_deltas`] and
    /// [`Self::append_block_with_snapshot`].
    ///
    /// `record` is `Some` only on the snapshot method, whose argument is
    /// required. The leaf and pending writes are one implementation so the
    /// two doors cannot drift, in what they sync either
    /// ([`Self::append_block_with_snapshot`]).
    fn write_block_deltas(
        &self,
        drained: &[LeafEntry],
        pending_added: &[LeafEntry],
        pending_removed: &[Gindex],
        tip_height: BlockHeight,
        record: Option<BlockRecord<'_>>,
        captures: &[(TreePosition, Vec<CapturedChunk>)],
    ) -> Result<(), StoreError> {
        let mut unsynced = self.unsynced();
        let sync = *unsynced + 1 >= SYNC_EVERY_BLOCKS;
        let mut txn = self.db.begin_write()?;
        txn.set_durability(if sync {
            Durability::Immediate
        } else {
            Durability::None
        })?;
        let mut leaf_count = {
            let meta = txn.open_table(META_TABLE)?;
            let v = meta.get(META_LEAF_COUNT)?;
            v.map(|g| g.value()).unwrap_or(0)
        };
        if !drained.is_empty() {
            let mut leaves = txn.open_table(LEAVES_TABLE)?;
            let mut leaf_meta = txn.open_table(LEAF_META_TABLE)?;
            for (batch_index, entry) in drained.iter().enumerate() {
                if !leaf_bytes_are_canonical(&entry.leaf) {
                    return Err(StoreError::InvalidLeafBytes { batch_index });
                }
                if entry.identity.commitment.is_none() {
                    return Err(StoreError::LeafWithoutCommitment { batch_index });
                }
                let pos = TreePositionKey::from_raw(leaf_count);
                leaves.insert(pos, &entry.leaf)?;
                leaf_meta.insert(pos, &encode_leaf_meta(entry))?;
                leaf_count += 1;
            }
        }
        if !pending_removed.is_empty() || !pending_added.is_empty() {
            let mut pending = txn.open_table(PENDING_TABLE)?;
            for &gindex in pending_removed {
                if pending.remove(GindexKey::from(gindex))?.is_none() {
                    return Err(StoreError::PendingRowMissing {
                        gindex: gindex.to_raw(),
                    });
                }
            }
            for (offset, entry) in pending_added.iter().enumerate() {
                if !leaf_bytes_are_canonical(&entry.leaf) {
                    return Err(StoreError::InvalidLeafBytes {
                        batch_index: drained.len() + offset,
                    });
                }
                if entry.identity.commitment.is_none() {
                    return Err(StoreError::LeafWithoutCommitment {
                        batch_index: drained.len() + offset,
                    });
                }
                if pending.get(GindexKey::from(entry.gindex))?.is_some() {
                    return Err(StoreError::PendingGindexCollision {
                        gindex: entry.gindex.to_raw(),
                    });
                }
                pending.insert(GindexKey::from(entry.gindex), &encode_pending(entry))?;
            }
        }
        let (sync_tip, effective_tip) = {
            let meta = txn.open_table(META_TABLE)?;
            let sync_tip = meta.get(META_SYNC_TIP)?.map(|v| v.value()).unwrap_or(0);
            (sync_tip, tip_height.to_raw().max(sync_tip))
        };
        // The ring is keyed by the height it captures, so a snapshot offered
        // below the tip would land under the retention floor and still widen
        // the span. Checked before anything is written, so the refusal leaves
        // the store untouched.
        if record.is_some() && tip_height.to_raw() < sync_tip {
            return Err(StoreError::SnapshotBelowSyncTip {
                tip: tip_height.to_raw(),
                sync_tip,
            });
        }

        {
            let mut meta = txn.open_table(META_TABLE)?;
            meta.insert(META_LEAF_COUNT, &leaf_count)?;
            meta.insert(META_SYNC_TIP, &effective_tip)?;
        }
        // Captures ride the block's own transaction, beside the ring. A
        // crash between the fold and its capture is then not a state the
        // normal path can reach, which leaves reconciliation a net under the
        // mechanism rather than the mechanism itself.
        for (end_leaf, chunks) in captures {
            merge_captured_chunks(&txn, *end_leaf, chunks)?;
        }
        if let Some(record) = record {
            Self::write_frontier_snapshot_in_txn(&txn, tip_height, record.frontier_snapshot)?;
            Self::write_block_hash_in_txn(&txn, tip_height, record.hash)?;
        }
        let next_freeze_seg = Self::maybe_freeze_segments_in_txn(&txn, effective_tip, leaf_count)?;
        {
            let mut meta = txn.open_table(META_TABLE)?;
            meta.insert(META_NEXT_FREEZE_SEG, &next_freeze_seg)?;
        }
        txn.commit()?;
        *unsynced = if sync { 0 } else { *unsynced + 1 };
        drop(unsynced);
        self.hold_merged(captures)
    }

    /// Write `height`'s frontier snapshot and drop everything that has
    /// fallen below the horizon, inside the caller's transaction.
    ///
    /// The horizon **is** [`SEGMENT_FREEZE_REORG_MARGIN_BLOCKS`] — read from
    /// the one JSON authority through the constant, never restated (C4). The
    /// removal is the whole of the ring's bound: after writing `h`, the rows
    /// present are exactly `[h - horizon, h]`, so the row count is a
    /// consequence of this pair of statements rather than of a policy
    /// something else has to enforce.
    ///
    /// **Why the run is closed at the bottom, and it is not an off-by-one to
    /// tidy away.** A reorg of depth `horizon` *replaces* that many blocks,
    /// so its fork height is `h - horizon` — the block the replaced ones
    /// build on — and `rollback_to_fork` restores the live frontier from the
    /// row **at** the fork. A half-open `(h - horizon, h]` drops exactly that
    /// row, and the deepest legal rewind — the one case the bound exists for
    /// — would take the fold path instead. So the covered run is one height
    /// per replaceable block *plus* the one they fork from.
    ///
    /// A range delete rather than a single `remove` of `h - horizon - 1`,
    /// because exactly one row leaves only when the ring was already full and
    /// contiguous. After a rollback the tip re-advances over heights whose
    /// rows this call overwrites, and after a resume onto a store written by
    /// a build without the table there is no row at all — in both cases a
    /// point delete would leave rows the horizon no longer covers.
    fn write_frontier_snapshot_in_txn(
        txn: &redb::WriteTransaction,
        height: BlockHeight,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        let mut ring = txn.open_table(FRONTIER_SNAPSHOTS_TABLE)?;
        ring.insert(BlockHeightKey::from(height), bytes)?;
        let Some(first_covered) = height
            .to_raw()
            .checked_sub(SEGMENT_FREEZE_REORG_MARGIN_BLOCKS)
        else {
            return Ok(());
        };
        // `first_covered` is `h - horizon`, the deepest legal reorg's fork
        // height — kept. The delete is strictly below it.
        ring.retain_in(
            ..BlockHeightKey::from(BlockHeight::from_raw(first_covered)),
            |_, _| false,
        )?;
        Ok(())
    }

    /// Record `height`'s block hash and drop the hashes below `[h - W, h]`,
    /// inside the caller's transaction.
    ///
    /// The run is closed at the bottom for the reason the ring's is: a rewind
    /// of the full finality depth `W` keeps the block at `h - W`, and the
    /// overlap reconcile confirms that rewind by finding the block it keeps.
    /// A range delete, not a point delete, for the ring's reason too: after a
    /// rollback the tip re-advances over heights this call overwrites.
    fn write_block_hash_in_txn(
        txn: &redb::WriteTransaction,
        height: BlockHeight,
        hash: BlockHash,
    ) -> Result<(), StoreError> {
        let mut hashes = txn.open_table(BLOCK_HASHES_TABLE)?;
        hashes.insert(BlockHeightKey::from(height), hash.as_bytes())?;
        let Some(first_covered) = height.to_raw().checked_sub(FINALITY_DEPTH_BLOCKS) else {
            return Ok(());
        };
        hashes.retain_in(
            ..BlockHeightKey::from(BlockHeight::from_raw(first_covered)),
            |_, _| false,
        )?;
        Ok(())
    }

    /// The hash of the block the tree ingested at `height`, while `height` is
    /// within the finality depth of the tip.
    ///
    /// `None` is "not recorded": above the tip, more than `W` below it, or a
    /// store that has ingested nothing. A caller that needs the hash decides
    /// by height which of those it is before reading, because each means
    /// something different to it.
    pub fn block_hash_at(&self, height: BlockHeight) -> Result<Option<BlockHash>, StoreError> {
        let txn = self.read_txn("block_hash_at")?;
        let hashes = txn.open_table(BLOCK_HASHES_TABLE)?;
        Ok(hashes
            .get(BlockHeightKey::from(height))?
            .map(|v| BlockHash::from_bytes(*v.value())))
    }

    /// The frontier snapshot the ring holds for `height`, if the ring covers
    /// it.
    ///
    /// `None` is "outside the ring", never "the tier failed": a store error
    /// stays an error. The caller decides what an uncovered height falls
    /// through to; this method does not fall back, because a fallback here
    /// would make a ring that never captured anything indistinguishable from
    /// one that is working.
    pub fn frontier_snapshot_at(&self, height: BlockHeight) -> Result<Option<Vec<u8>>, StoreError> {
        let txn = self.read_txn("frontier_snapshot_at")?;
        let ring = txn.open_table(FRONTIER_SNAPSHOTS_TABLE)?;
        Ok(ring
            .get(BlockHeightKey::from(height))?
            .map(|v| v.value().to_vec()))
    }

    /// Replace one ring row, or remove it when `bytes` is `None`.
    ///
    /// The discriminator CT-6 increment 4's consumer tests need: correct
    /// capture and correct restore produce the same bytes either way, so
    /// only a row the test *changed* can show which one a reader used.
    /// Test-only, and not behind a feature: nothing outside this crate's own
    /// test build can reach it.
    #[cfg(test)]
    pub(crate) fn test_set_frontier_snapshot(
        &self,
        height: BlockHeight,
        bytes: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut ring = txn.open_table(FRONTIER_SNAPSHOTS_TABLE)?;
            match bytes {
                Some(bytes) => {
                    ring.insert(BlockHeightKey::from(height), bytes)?;
                }
                None => {
                    ring.remove(BlockHeightKey::from(height))?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Heights the ring currently covers, as `(lowest, highest)`, or `None`
    /// when it holds no rows.
    ///
    /// The span is read off the rows rather than computed from the tip, so a
    /// caller that asks whether the ring covers a height is answered by what
    /// the ring **has**. Deriving the span from `sync_tip - horizon` would
    /// claim coverage for every height in the window including the ones a
    /// pre-ring store never wrote.
    pub fn frontier_snapshot_span(&self) -> Result<Option<(BlockHeight, BlockHeight)>, StoreError> {
        let txn = self.read_txn("frontier_snapshot_span")?;
        let ring = txn.open_table(FRONTIER_SNAPSHOTS_TABLE)?;
        let Some(first) = ring.first()? else {
            return Ok(None);
        };
        let last = ring
            .last()?
            .ok_or(StoreError::CorruptMeta("ring has a first row but no last"))?;
        Ok(Some((
            BlockHeight::from(first.0.value()),
            BlockHeight::from(last.0.value()),
        )))
    }

    /// All pending (not yet drained) leaves, in gindex order — the resume
    /// read path's pending half (CT-3b rebuilds the client's undrained set
    /// from this).
    ///
    /// Corruption-loud: any row that fails to decode is
    /// [`StoreError::CorruptMeta`] — no skip-and-continue, a corrupt
    /// pending row is a hard error, not a silently dropped output.
    pub fn read_pending_candidates(&self) -> Result<Vec<LeafEntry>, StoreError> {
        let txn = self.read_txn("read_pending_candidates")?;
        let pending = txn.open_table(PENDING_TABLE)?;
        let mut out = Vec::new();
        for row in pending.iter()? {
            let (key, value) = row?;
            let entry = decode_pending(value.value())?;
            if entry.gindex != Gindex::from(key.value()) {
                return Err(StoreError::CorruptMeta(
                    "pending row gindex disagrees with its key",
                ));
            }
            out.push(entry);
        }
        Ok(out)
    }

    /// All drained leaves still present in the store, in tree-position
    /// order — the resume read path's drained half. Pruned positions
    /// (non-owned leaf bytes dropped by [`Self::prune_frozen`]) are simply
    /// absent; CT-3b rebuilds `entries`/`entries_by_maturity`/`next_gindex`
    /// from this plus [`Self::read_pending_candidates`] and
    /// [`Self::sync_tip_height`].
    ///
    /// Two structural invariants are runtime-checked on every scan:
    ///
    /// - **Key-set symmetry**: `leaves` and `leaf_meta` are written and
    ///   deleted in lockstep everywhere (append, truncate, prune), so any
    ///   asymmetry is corruption — [`StoreError::CorruptMeta`],
    ///   unconditionally (no pruned-range carve-out exists).
    /// - **Drain-order monotonicity (P7)**: `maturity` must be
    ///   non-decreasing in position order. The rollback partition search
    ///   rests on this S8 invariant; checking it here converts a
    ///   design-doc assumption into a precondition verified on every
    ///   resume, at one comparison per row.
    pub fn read_drained_entries(&self) -> Result<Vec<LeafEntry>, StoreError> {
        let txn = self.read_txn("read_drained_entries")?;
        let leaves = txn.open_table(LEAVES_TABLE)?;
        let meta = txn.open_table(LEAF_META_TABLE)?;
        let mut out = Vec::new();
        let mut last_maturity: Option<BlockHeight> = None;
        let mut leaves_iter = leaves.iter()?;
        let mut meta_iter = meta.iter()?;
        loop {
            let entry = match (leaves_iter.next(), meta_iter.next()) {
                (None, None) => break,
                (Some(leaf_row), Some(meta_row)) => {
                    let (leaf_key, leaf_value) = leaf_row?;
                    let (meta_key, meta_value) = meta_row?;
                    if leaf_key.value() != meta_key.value() {
                        return Err(StoreError::CorruptMeta(
                            "leaves/leaf_meta key-set asymmetry",
                        ));
                    }
                    let stored = decode_stored_leaf_meta(meta_value.value())?;
                    LeafEntry {
                        gindex: stored.gindex,
                        maturity: stored.maturity,
                        creation_height: stored.creation_height,
                        leaf: *leaf_value.value(),
                        identity: stored.identity,
                    }
                }
                _ => {
                    return Err(StoreError::CorruptMeta(
                        "leaves/leaf_meta key-set asymmetry",
                    ));
                }
            };
            if last_maturity.is_some_and(|prev| entry.maturity < prev) {
                return Err(StoreError::CorruptMeta(
                    "drain-order maturity regression in persisted leaves",
                ));
            }
            last_maturity = Some(entry.maturity);
            out.push(entry);
        }
        Ok(out)
    }

    /// Scan only from the persisted freeze cursor forward (O(newly eligible)
    /// per block, not O(total segments)).
    fn maybe_freeze_segments_in_txn(
        txn: &redb::WriteTransaction,
        tip_height: u64,
        leaf_count: u64,
    ) -> Result<u64, StoreError> {
        let e = leaves_per_segment() as u64;
        let complete_segments = leaf_count / e;
        let mut next_freeze_seg = {
            let meta = txn.open_table(META_TABLE)?;
            next_freeze_seg_in(&meta)?
        };
        let mut seg_k = next_freeze_seg;
        while seg_k < complete_segments {
            // `next_freeze_seg_in` admits `u32::MAX + 1` (every id frozen).
            // There is nothing further to freeze in this store's id space.
            let Ok(id) = u32::try_from(seg_k) else {
                break;
            };
            let segment_id = SegmentId(id);
            {
                let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
                if frozen.get(segment_id)?.is_some() {
                    seg_k += 1;
                    next_freeze_seg = seg_k;
                    continue;
                }
            }
            let end_tree_pos = (seg_k + 1) * e - 1;
            let end_block_height = read_drain_height(txn, end_tree_pos)?;
            if !segment_freeze_eligible(tip_height, end_block_height) {
                break;
            }
            let start = seg_k * e;
            let seg_leaves = read_leaf_bytes_range(txn, start, end_tree_pos + 1)?;
            let r_k = recompute_segment_r_k(&seg_leaves).map_err(store_mixed_root_err)?;
            let record = FrozenSegmentRecord {
                r_k,
                end_tree_pos: TreePosition::from_raw(end_tree_pos),
                end_block_height: BlockHeight::from_raw(end_block_height),
                frozen_at_height: BlockHeight::from_raw(tip_height),
            };
            let mut frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
            frozen.insert(segment_id, &encode_frozen_segment(&record))?;
            seg_k += 1;
            next_freeze_seg = seg_k;
        }
        Ok(next_freeze_seg)
    }

    /// Freeze any newly eligible complete segments at `tip_height`.
    pub fn maybe_freeze_segments(&self, tip_height: BlockHeight) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        // Leaf count is read inside the write txn so the freeze scan and its
        // commit see one consistent snapshot (no check/use gap).
        let leaf_count = {
            let meta = txn.open_table(META_TABLE)?;
            let v = meta.get(META_LEAF_COUNT)?;
            v.map(|g| g.value()).unwrap_or(0)
        };
        let next_freeze_seg =
            Self::maybe_freeze_segments_in_txn(&txn, tip_height.to_raw(), leaf_count)?;
        {
            let mut meta = txn.open_table(META_TABLE)?;
            meta.insert(META_NEXT_FREEZE_SEG, &next_freeze_seg)?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Curve-tree root for the first `leaf_count` drained leaves (hot path).
    pub fn root_at_count(&self, leaf_count: u64) -> Result<[u8; 32], StoreError> {
        if leaf_count == 0 {
            return Ok(selene_hash_init());
        }
        let txn = self.read_txn("root_at_count")?;
        // Bounds check and leaf reads share the one read txn (one snapshot).
        let stored = {
            let meta = txn.open_table(META_TABLE)?;
            let v = meta.get(META_LEAF_COUNT)?;
            v.map(|g| g.value()).unwrap_or(0)
        };
        if leaf_count > stored {
            return Err(StoreError::LeafCountOutOfBounds {
                requested: leaf_count,
                stored,
            });
        }
        let e = leaves_per_segment() as u64;
        let complete = leaf_count / e;
        let mut frozen_r: Vec<[u8; 32]> = Vec::new();
        {
            let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
            for k in 0..complete {
                let id = SegmentId(u32::try_from(k).expect("segment key fits u32"));
                if let Some(v) = frozen.get(id)? {
                    frozen_r.push(decode_frozen_segment(v.value()).r_k);
                } else {
                    let start = k * e;
                    let end = start + e;
                    let seg_leaves = read_leaf_bytes_range_read(&txn, start, end)?;
                    frozen_r
                        .push(recompute_segment_r_k(&seg_leaves).map_err(store_mixed_root_err)?);
                }
            }
        }
        let tail_start = complete * e;
        let tail = read_leaf_bytes_range_read(&txn, tail_start, leaf_count)?;
        match mixed_composition_root(leaf_count, &frozen_r, &tail) {
            Ok(root) => Ok(root),
            Err(MixedRootError::TailTooShortForLayerJ) => {
                match read_leaf_bytes_range_read(&txn, 0, leaf_count) {
                    Ok(all_leaves) => full_build_root(&all_leaves).map_err(store_mixed_root_err),
                    Err(_) => Err(StoreError::CorruptMeta(
                        "mixed root failed with incomplete leaf range (post-prune)",
                    )),
                }
            }
            Err(err) => Err(store_mixed_root_err(err)),
        }
    }

    /// Truncate leaves and metadata at `pos` (ACID reorg).
    ///
    /// Resets [`Self::sync_tip_height`] to `0` (sync invalidated until the next
    /// `Self::append_drained`) and recomputes the segment-freeze cursor.
    pub fn truncate_from_tree_position(&self, pos: TreePosition) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        Self::truncate_internals(&txn, pos, BlockHeight::from_raw(0))?;
        {
            // This entry point resets the tip to 0 while leaving `pos`
            // leaves in place, so even the row at height 0 would describe a
            // leaf count the store no longer has. The ring goes entirely,
            // rather than down to the new tip: sync is invalidated here, and
            // a ring that survived it would answer heights this store can no
            // longer place on a chain.
            let mut ring = txn.open_table(FRONTIER_SNAPSHOTS_TABLE)?;
            ring.retain(|_, _| false)?;
            // The hashes go for the same reason: no height is on a chain now.
            let mut hashes = txn.open_table(BLOCK_HASHES_TABLE)?;
            hashes.retain(|_, _| false)?;
        }
        txn.commit()?;
        self.held_mut()?.truncate_from(pos.to_raw());
        Ok(())
    }

    /// Shared truncation core: partition delete on the leaf tables,
    /// frozen/pinned segment-row rollback (F9), freeze-cursor recompute,
    /// and leaf-count/tip reset — inside the caller's transaction, so
    /// [`Self::truncate_from_tree_position`] (`new_tip = 0`: sync
    /// invalidated) and [`Self::rollback_to_fork`] (`new_tip = fork`)
    /// share one implementation. Two truncation bodies would let the F9
    /// freeze-awareness drift apart.
    fn truncate_internals(
        txn: &redb::WriteTransaction,
        pos: TreePosition,
        new_tip: BlockHeight,
    ) -> Result<(), StoreError> {
        let pos = pos.to_raw();
        // Bounds check inside the write txn (one snapshot); the caller
        // dropping the uncommitted txn on error aborts it.
        let current_leaf_count = {
            let meta = txn.open_table(META_TABLE)?;
            let v = meta.get(META_LEAF_COUNT)?;
            v.map(|g| g.value()).unwrap_or(0)
        };
        if pos > current_leaf_count {
            return Err(StoreError::InvalidTruncate {
                pos,
                leaf_count: current_leaf_count,
            });
        }
        {
            let e = leaves_per_segment() as u64;
            if pos > 0 && !pos.is_multiple_of(e) {
                let leaves = txn.open_table(LEAVES_TABLE)?;
                let seg_start = ((pos - 1) / e) * e;
                for p in seg_start..pos {
                    if leaves.get(TreePositionKey::from_raw(p))?.is_none() {
                        return Err(StoreError::TruncatedIntoPrunedRange { pos: p });
                    }
                }
            }
        }
        {
            let mut leaves = txn.open_table(LEAVES_TABLE)?;
            let mut leaf_meta = txn.open_table(LEAF_META_TABLE)?;
            delete_pos_range_batched(&mut leaves, &mut leaf_meta, TreePositionKey::from_raw(pos))?;
        }
        {
            let mut frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
            let e = leaves_per_segment() as u64;
            if pos == 0 {
                delete_seg_keys_batched(&mut frozen, SegmentId(0))?;
            } else {
                let max_segment = (pos - 1) / e;
                delete_seg_keys_batched(
                    &mut frozen,
                    SegmentId(u32::try_from(max_segment + 1).expect("segment range fits u32")),
                )?;
                // Drop frozen segment that partially overlaps the truncation boundary.
                if !pos.is_multiple_of(e) {
                    let partial_id = (pos - 1) / e;
                    frozen.remove(SegmentId(
                        u32::try_from(partial_id).expect("segment id fits u32"),
                    ))?;
                }
            }
        }
        {
            let mut owned = txn.open_table(OWNED_IDENTITIES_TABLE)?;
            delete_pos_keys_batched(&mut owned, TreePositionKey::from_raw(pos))?;
        }
        {
            // A capture is final only while every leaf under it survives, and
            // its key IS the position of its last leaf — so the rule is the
            // same batched delete as above, on the same coordinate, in the
            // same transaction. A chunk whose `end_leaf >= pos` lost a child
            // and is dropped; one whose `end_leaf < pos` is untouched.
            //
            // Keying on the owned leaf's own position would keep stale
            // chunks: leaf 100 survives a cut to 150 while its layer-1 chunk
            // (0..683) does not.
            let mut captures = txn.open_table(CAPTURED_CHUNKS_TABLE)?;
            delete_pos_keys_batched(&mut captures, TreePositionKey::from_raw(pos))?;
        }
        {
            let mut pinned = txn.open_table(PINNED_SEGMENTS_TABLE)?;
            let e = leaves_per_segment() as u64;
            if pos == 0 {
                delete_seg_keys_batched(&mut pinned, SegmentId(0))?;
            } else {
                let max_segment = (pos - 1) / e;
                delete_seg_keys_batched(
                    &mut pinned,
                    SegmentId(u32::try_from(max_segment + 1).expect("segment range fits u32")),
                )?;
                if !pos.is_multiple_of(e) {
                    let partial_id = (pos - 1) / e;
                    pinned.remove(SegmentId(
                        u32::try_from(partial_id).expect("segment id fits u32"),
                    ))?;
                }
            }
        }
        {
            // Every snapshot above the new tip describes a tree state this
            // truncation has just removed. They go in the SAME transaction,
            // so no committed store ever holds a ring row for a height it
            // has rolled back past.
            let mut ring = txn.open_table(FRONTIER_SNAPSHOTS_TABLE)?;
            let above = BlockHeightKey::from(new_tip);
            ring.retain_in(
                (
                    core::ops::Bound::Excluded(above),
                    core::ops::Bound::Unbounded,
                ),
                |_, _| false,
            )?;
            // So does every hash above it: those blocks are no longer the
            // tree's chain, and a surviving one would read as agreement.
            let mut hashes = txn.open_table(BLOCK_HASHES_TABLE)?;
            hashes.retain_in(
                (
                    core::ops::Bound::Excluded(above),
                    core::ops::Bound::Unbounded,
                ),
                |_, _| false,
            )?;
        }
        let next_freeze_seg = recompute_next_freeze_seg(txn, pos)?;
        {
            let mut meta = txn.open_table(META_TABLE)?;
            meta.insert(META_LEAF_COUNT, &pos)?;
            meta.insert(META_SYNC_TIP, &new_tip.to_raw())?;
            meta.insert(META_NEXT_FREEZE_SEG, &next_freeze_seg)?;
        }
        Ok(())
    }

    /// Start of the **contiguous** present-leaf run ending at `leaf_count`.
    ///
    /// [`Self::prune_frozen`] skips pinned segments, and pinning has a
    /// production caller now — the persona serve-set, via
    /// [`Self::pin_segment_for_serving`] — so "lowest present position" and
    /// "start of a contiguous run" are no longer the same number: a pinned
    /// segment below a pruned one is an island with a hole above it. The
    /// partition search in [`Self::rollback_to_fork`] probes arbitrary
    /// positions by bisection and must never land in that hole, so the
    /// frontier is taken one position above the **highest** pruned segment.
    /// Islands below it are simply not searched; a fork that deep is
    /// rejected by the `partition == frontier` guard, which is the same
    /// conservative answer pruned rows already got.
    ///
    /// Prune removes an unpinned frozen segment's whole range in one
    /// transaction, so a segment's first position is an exact
    /// pruned/present discriminant and walking frozen ids downwards can
    /// stop at the first hole. With nothing pruned this degenerates to the
    /// lowest present position (0 for a store that has never pruned), and
    /// an empty table to `leaf_count` — an empty search range.
    fn present_suffix_start(
        txn: &redb::WriteTransaction,
        leaf_meta: &impl ReadableTable<TreePositionKey, &'static [u8; 192]>,
        leaf_count: u64,
    ) -> Result<u64, StoreError> {
        let e = leaves_per_segment() as u64;
        let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
        for row in frozen.iter()?.rev() {
            let seg_start = u64::from(row?.0.value().0) * e;
            if leaf_meta
                .get(TreePositionKey::from_raw(seg_start))?
                .is_none()
            {
                return Ok(seg_start + e);
            }
        }
        Ok(match leaf_meta.iter()?.next().transpose()? {
            Some((key, _)) => key.value().to_raw(),
            None => leaf_count,
        })
    }

    /// Roll the store back to `fork_height` after a reorg, in one ACID
    /// write txn (CT3_SYNC.md R1-Q3, amended two-class form):
    ///
    /// 1. **Partition search (pruned-range-safe, P1/F7).** Drained rows
    ///    are maturity-sorted in position order (the P7 invariant), so the
    ///    cut point is `partition_point(maturity >
    ///    drained_through(fork_height))` — the *first* index of an
    ///    equal-maturity run. A store synced through block `F` has drained
    ///    leaves through `F - 1`; leaves maturing exactly at `F` enter on
    ///    connection of block `F + 1` and must be pending after rollback.
    ///    Probes run over the **contiguous** present suffix
    ///    `[pruned frontier, leaf_count)` only, so a post-prune store can
    ///    never `None`-probe — see `present_suffix_start`, which
    ///    earns that word now that pinning (persona serving) lets prune
    ///    leave present segments *below* pruned ones. A partition
    ///    resolving at a non-zero frontier means the cut lands at/below pruned rows:
    ///    [`StoreError::TruncatedIntoPrunedRange`], before any write.
    ///    (Intentionally conservative when `partition == frontier > 0`
    ///    would be a valid exact-boundary cut: pruned segments are buried
    ///    beyond `SPENDABLE_AGE + 720`, so no plausible fork makes that
    ///    cut valid — rejecting unconditionally avoids reasoning about
    ///    rows that no longer exist. Do not "fix" this.)
    /// 2. **Read-before-delete migration.** The truncated suffix is read
    ///    in full (leaf bytes + meta, including `creation_height`) before
    ///    any delete — `leaf_meta` alone does not carry the leaf bytes.
    /// 3. `truncate_internals` — shared with
    ///    [`Self::truncate_from_tree_position`], so frozen/pinned segment
    ///    rollback (F9) and the freeze-cursor recompute cannot drift; the
    ///    tip resets to `fork_height` (not 0 — the store is still synced,
    ///    just shorter).
    /// 4. Migrated rows re-enter the pending table (collision-checked,
    ///    same discipline as [`Self::append_block_deltas`]).
    /// 5. Pending rows with `creation_height > fork_height` are deleted —
    ///    the uniform class-(a) filter, catching orphaned-block outputs
    ///    whether they were still pending or just migrated. Class (b)
    ///    (created on the shared prefix, drained on the orphaned suffix)
    ///    survives by composition: migrated in step 4, passes the filter,
    ///    re-drains on re-sync.
    ///
    /// `fork_height` above the synced tip is a caller bug
    /// ([`StoreError::InvalidRollback`]); there is nothing above the tip
    /// to roll back.
    pub fn rollback_to_fork(&self, fork_height: BlockHeight) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        let (sync_tip, leaf_count) = {
            let meta = txn.open_table(META_TABLE)?;
            let tip = meta.get(META_SYNC_TIP)?.map(|v| v.value()).unwrap_or(0);
            let count = meta.get(META_LEAF_COUNT)?.map(|v| v.value()).unwrap_or(0);
            (tip, count)
        };
        if fork_height.to_raw() > sync_tip {
            return Err(StoreError::InvalidRollback {
                fork_height: fork_height.to_raw(),
                sync_tip,
            });
        }

        // Steps 1–2 under a scoped read of the leaf tables.
        let (partition, migrated) = {
            let leaf_meta = txn.open_table(LEAF_META_TABLE)?;
            let leaves = txn.open_table(LEAVES_TABLE)?;
            let frontier = Self::present_suffix_start(&txn, &leaf_meta, leaf_count)?;
            let maturity_at = |pos: u64| -> Result<u64, StoreError> {
                let row = leaf_meta.get(TreePositionKey::from_raw(pos))?.ok_or(
                    StoreError::CorruptMeta("hole in present suffix during partition search"),
                )?;
                Ok(decode_stored_leaf_meta(row.value())?.maturity.to_raw())
            };
            // partition_point over [frontier, leaf_count): first present
            // position with maturity > drained_through(fork). Maturity is
            // non-decreasing (P7), so this lands on the first index of an
            // equal-maturity run (F7). Height 0 saturates at cutoff 0; no
            // real leaf has maturity 0, so genesis rollback still truncates
            // the whole drained tree.
            let drain_cutoff = fork_height.to_raw().saturating_sub(1);
            let mut lo = frontier;
            let mut hi = leaf_count;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if maturity_at(mid)? > drain_cutoff {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            let partition = lo;
            if partition == frontier && frontier > 0 {
                return Err(StoreError::TruncatedIntoPrunedRange { pos: frontier });
            }
            // Read-before-delete: reconstitute full pending rows from the
            // suffix while both tables still hold it.
            let mut migrated = Vec::with_capacity(
                usize::try_from(leaf_count - partition).expect("suffix fits usize"),
            );
            for pos in (partition..leaf_count).map(TreePositionKey::from_raw) {
                let meta_row = leaf_meta
                    .get(pos)?
                    .ok_or(StoreError::CorruptMeta("missing leaf meta in suffix"))?;
                let stored = decode_stored_leaf_meta(meta_row.value())?;
                let leaf_row = leaves
                    .get(pos)?
                    .ok_or(StoreError::CorruptMeta("missing leaf bytes in suffix"))?;
                migrated.push(LeafEntry {
                    gindex: stored.gindex,
                    maturity: stored.maturity,
                    creation_height: stored.creation_height,
                    leaf: *leaf_row.value(),
                    identity: stored.identity,
                });
            }
            (partition, migrated)
        };

        // Step 3: shared truncation core (F9 freeze-aware), tip = fork.
        Self::truncate_internals(&txn, TreePosition::from_raw(partition), fork_height)?;

        // Steps 4–5: migrate to pending, then the uniform class-(a) filter.
        {
            let mut pending = txn.open_table(PENDING_TABLE)?;
            for entry in &migrated {
                if pending.get(GindexKey::from(entry.gindex))?.is_some() {
                    return Err(StoreError::PendingGindexCollision {
                        gindex: entry.gindex.to_raw(),
                    });
                }
                pending.insert(GindexKey::from(entry.gindex), &encode_pending(entry))?;
            }
            let mut orphaned = Vec::new();
            for row in pending.iter()? {
                let (key, value) = row?;
                if decode_pending(value.value())?.creation_height > fork_height {
                    orphaned.push(key.value());
                }
            }
            for gindex in orphaned {
                pending.remove(gindex)?;
            }
        }
        txn.commit()?;
        self.held_mut()?.truncate_from(partition);
        Ok(())
    }

    /// Pin segment `id` so [`Self::prune_frozen`] retains its full leaf
    /// bytes, and report whether the segment is actually servable.
    ///
    /// **Primary consumer: persona serving.** A bonded serve-set must be
    /// pinned before any prune runs; otherwise
    /// [`Self::open_frozen_segment_body`] returns
    /// [`StoreError::FrozenSegmentPruned`] and the persona cannot answer
    /// challenges (the silent-slash precursor). Secondary: any other reader
    /// that needs a frozen segment's leaf bytes across prune (root queries
    /// below the frozen boundary, store-backed branch reads). Path assembly
    /// today rebuilds branches from the client's replay-held entries, so it
    /// does not require pins.
    ///
    /// The pin is recorded for a segment that has **not frozen yet**
    /// ([`SegmentPin::PinnedNotYetFrozen`]) — deliberately. Bonding before
    /// freeze is legal (`bond_post.rs`), and a pin taken in advance is what
    /// removes the freeze-then-prune race; without it, correctness would
    /// depend on a lifecycle re-pin trigger firing between the two, which
    /// makes an availability guarantee out of a scheduling accident. A
    /// re-pin after freeze is then an observability call — it reports
    /// [`SegmentPin::PinnedServable`] — not a correctness one. (One case
    /// still needs it: [`Self::rollback_to_fork`] drops pins above the
    /// truncation boundary along with the rows they named.)
    ///
    /// Check, pin, and commit share one write transaction, so a prune
    /// cannot commit between deciding "frozen and present" and recording
    /// the pin.
    ///
    /// # Errors
    ///
    /// Store failure. A pruned segment is [`SegmentPin::AlreadyPruned`],
    /// not an error — the caller decides how loud that is.
    pub fn pin_segment_for_serving(&self, id: SegmentId) -> Result<SegmentPin, StoreError> {
        let txn = self.db.begin_write()?;
        let mut outcomes = Self::pin_ids_within(&txn, &[id])?;
        txn.commit()?;
        // `pin_ids_within` returns one outcome per input, so the pop is total.
        Ok(outcomes.pop().unwrap_or(SegmentPin::AlreadyPruned))
    }

    /// Pin `ids` inside a caller-supplied write transaction, one outcome per
    /// input, in order.
    ///
    /// The single and whole-set entry points share this rather than one
    /// calling the other in a loop: a serve-set may hold up to
    /// `MAX_HOLDINGS_SHARDS` = 4096 members, and a transaction per member
    /// made host start pay 4096 durable commits. It also made pinning
    /// **partial** — a failure part-way left earlier members pinned and later
    /// ones not, a half-applied state the caller then had to be told was safe
    /// to retry. One transaction for the whole set removes that state instead
    /// of documenting it: either every member is pinned or none is.
    fn pin_ids_within(
        txn: &redb::WriteTransaction,
        ids: &[SegmentId],
    ) -> Result<Vec<SegmentPin>, StoreError> {
        let mut outcomes = Vec::with_capacity(ids.len());
        {
            let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
            let leaves = txn.open_table(LEAVES_TABLE)?;
            let mut pinned = txn.open_table(PINNED_SEGMENTS_TABLE)?;
            for &id in ids {
                let outcome = if frozen.get(id)?.is_none() {
                    SegmentPin::PinnedNotYetFrozen
                } else {
                    // Prune removes a segment's whole leaf range in one
                    // transaction, so the first position is an exact
                    // pruned/present discriminant — no full-segment scan.
                    let start = u64::from(id.0) * leaves_per_segment() as u64;
                    if leaves.get(TreePositionKey::from_raw(start))?.is_none() {
                        SegmentPin::AlreadyPruned
                    } else {
                        SegmentPin::PinnedServable
                    }
                };
                if outcome != SegmentPin::AlreadyPruned {
                    pinned.insert(id, &1u32)?;
                }
                outcomes.push(outcome);
            }
        }
        Ok(outcomes)
    }

    /// Pin a whole serve-set, returning each member's outcome paired with
    /// its shard id, in the caller's order.
    ///
    /// Shard ids are segment indices — "shard" and "frozen segment" are the
    /// same object — so this is the same pin decision as
    /// [`Self::pin_segment_for_serving`], plus the `u64` → [`SegmentId`]
    /// narrowing the wire form needs.
    ///
    /// The whole set is pinned in ONE write transaction, so it is applied
    /// atomically: a serve-set of up to `MAX_HOLDINGS_SHARDS` = 4096 members
    /// costs one durable commit rather than 4096, and no failure can leave
    /// half a serve-set pinned.
    ///
    /// [`SegmentPin::AlreadyPruned`] is *returned*, not raised: it is a
    /// fact about the store, and what to do about a pruned member is a
    /// serving-policy question (`shekyl-p-host` refuses the whole set)
    /// deliberately not decided here.
    ///
    /// Members are validated **before** any pin is attempted, so an
    /// unrepresentable id cannot leave the pin state a partial function of
    /// an invalid input. Pinning is idempotent, so a call interrupted by a
    /// store fault is re-covered by re-calling; pins already written stay
    /// written.
    ///
    /// # There is no release
    ///
    /// Pins are cleared by [`Self::truncate_from_tree_position`] (and so by
    /// [`Self::rollback_to_fork`]) at and above the truncation point, and by
    /// nothing else. A shard that leaves a persona's holdings therefore keeps
    /// its pin — and its full leaf bytes — indefinitely.
    ///
    /// That asymmetry is deliberate for now, not an oversight: acquisition is
    /// idempotent and safe to repeat, while a release that a reorg undoes can
    /// let a prune discard bytes no later pin restores
    /// ([`SegmentPin::AlreadyPruned`] is terminal — chain replay, not retry).
    /// Failing toward retention costs disk; failing the other way costs a
    /// slash. The retention leak it buys is real and priced in
    /// `ARCHIVAL_CHALLENGE_MECHANISM.md` §9.7 item 5, which also states the
    /// condition a release path would have to meet (a finality depth).
    ///
    /// # Errors
    ///
    /// [`StoreError::UnrepresentableShardId`] for a member outside the
    /// `u32` id space, plus any [`Self::pin_segment_for_serving`] failure.
    pub fn pin_serve_set(&self, shard_ids: &[u64]) -> Result<Vec<(u64, SegmentPin)>, StoreError> {
        let ids = shard_ids
            .iter()
            .map(|&shard_id| {
                u32::try_from(shard_id)
                    .map(|id| (shard_id, SegmentId(id)))
                    .map_err(|_| StoreError::UnrepresentableShardId { shard_id })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let segment_ids: Vec<SegmentId> = ids.iter().map(|(_, id)| *id).collect();
        let txn = self.db.begin_write()?;
        let outcomes = Self::pin_ids_within(&txn, &segment_ids)?;
        txn.commit()?;
        Ok(ids
            .into_iter()
            .map(|(shard_id, _)| shard_id)
            .zip(outcomes)
            .collect())
    }

    /// Every shard id currently pinned in this store.
    ///
    /// The reconcile input for pin **release**: a serve-set refresh knows what
    /// the bond record says it owes *now*, and this is the only way to learn
    /// what the store is still retaining on the strength of an older record.
    /// Without it a pin from a previous session — or from before a holdings
    /// drop — is invisible, and invisible pins are exactly the leak
    /// `ARCHIVAL_CHALLENGE_MECHANISM.md` §9.7 item 5 prices at ~13.6 GB
    /// against a rule-176 Pi-4 floor.
    ///
    /// # Errors
    ///
    /// [`StoreError`] on a read fault.
    pub fn pinned_shard_ids(&self) -> Result<Vec<u64>, StoreError> {
        let txn = self.read_txn("pinned_shard_ids")?;
        let pinned = txn.open_table(PINNED_SEGMENTS_TABLE)?;
        pinned
            .iter()?
            .map(|r| r.map(|(k, _)| u64::from(k.value().0)).map_err(Into::into))
            .collect()
    }

    /// Release pins, letting [`Self::prune_frozen`] reclaim those segments.
    ///
    /// Returns how many pins were actually removed — ids with no pin are a
    /// no-op, not an error, so a caller re-releasing an already-released shard
    /// is idempotent rather than a failure to special-case.
    ///
    /// # This is the dangerous verb, and the caller owns the gate
    ///
    /// §9.7 item 5 rules the asymmetry: **acquiring a pin needs no finality;
    /// releasing one does.** A holdings change that is later reorged back can,
    /// if the pin was already released, have let a prune discard bytes that no
    /// re-pin restores — `AlreadyPruned` is terminal, and its remedy is a chain
    /// replay. The reclaim this buys is disk, which is recoverable; the loss it
    /// risks is a slash, which is not.
    ///
    /// The store deliberately does **not** enforce that gate: it has no clock,
    /// no view of the bond record, and no memory of when a shard left one. The
    /// finality decision belongs to the side that reads the record over time,
    /// and putting a half-check here would make it look guarded while the real
    /// condition went unenforced. What the store owes is that this is the only
    /// path — pins are otherwise removed solely by truncation.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnrepresentableShardId`] for an id outside the `u32`
    /// space, plus any write fault.
    pub fn release_pins(&self, shard_ids: &[u64]) -> Result<usize, StoreError> {
        let ids = shard_ids
            .iter()
            .map(|&shard_id| {
                u32::try_from(shard_id)
                    .map(SegmentId)
                    .map_err(|_| StoreError::UnrepresentableShardId { shard_id })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let txn = self.db.begin_write()?;
        let mut removed = 0usize;
        {
            let mut pinned = txn.open_table(PINNED_SEGMENTS_TABLE)?;
            for id in ids {
                if pinned.remove(id)?.is_some() {
                    removed += 1;
                }
            }
        }
        txn.commit()?;
        Ok(removed)
    }

    /// Prune frozen, unpinned segments down to their `R_k` records.
    ///
    /// Leaf bytes at `owned_positions` are copied into the owned-identities
    /// table before removal — the owned *leaf record* is retained, not the
    /// surrounding chunk. Root composition over a pruned segment uses the
    /// frozen `R_k`; anything needing a pruned segment's full chunk contents
    /// must have pinned it first ([`Self::pin_segment_for_serving`]). All leaf bytes are
    /// reconstructible by chain replay regardless.
    ///
    /// # Errors
    ///
    /// [`StoreError::PruneDisabledPosture`] when the store's prune-disabled
    /// posture is declared ([`Self::set_prune_disabled`]) — a refusal,
    /// never a silent no-op: under that posture every frozen byte is owed,
    /// and a caller that wanted to prune anyway must find out here.
    pub fn prune_frozen(&self, owned_positions: &[TreePosition]) -> Result<(), StoreError> {
        let owned: std::collections::BTreeSet<TreePositionKey> = owned_positions
            .iter()
            .copied()
            .map(TreePositionKey::from)
            .collect();
        let txn = self.db.begin_write()?;
        // Posture check inside the same write transaction that would
        // mutate, so a concurrent declaration cannot land between the
        // check and the removals (single-writer redb serializes on
        // `begin_write`, making the read-then-mutate atomic).
        {
            let meta = txn.open_table(META_TABLE)?;
            if prune_disabled_in(&meta)? {
                return Err(StoreError::PruneDisabledPosture);
            }
        }
        let e = leaves_per_segment() as u64;
        let frozen_ids: Vec<SegmentId> = {
            let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
            frozen
                .iter()?
                .map(|r| r.map(|(k, _)| k.value()))
                .collect::<Result<Vec<_>, _>>()?
        };
        let pinned: std::collections::BTreeSet<SegmentId> = {
            let pinned = txn.open_table(PINNED_SEGMENTS_TABLE)?;
            pinned
                .iter()?
                .map(|r| r.map(|(k, _)| k.value()))
                .collect::<Result<std::collections::BTreeSet<_>, _>>()?
        };
        {
            let mut leaves = txn.open_table(LEAVES_TABLE)?;
            let mut leaf_meta = txn.open_table(LEAF_META_TABLE)?;
            let mut owned_tbl = txn.open_table(OWNED_IDENTITIES_TABLE)?;
            for seg_id in frozen_ids {
                if pinned.contains(&seg_id) {
                    continue;
                }
                let start = u64::from(seg_id.0) * e;
                let end = start + e;
                for pos in (start..end).map(TreePositionKey::from_raw) {
                    let leaf_bytes = match leaves.get(pos)? {
                        Some(leaf) => *leaf.value(),
                        None => continue,
                    };
                    if owned.contains(&pos) {
                        owned_tbl.insert(pos, &leaf_bytes)?;
                    }
                    leaves.remove(pos)?;
                    drop(leaf_meta.remove(pos)?);
                }
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Merge several capture rows in **one** transaction.
    ///
    /// The batch counterpart to [`Self::put_captured_chunks`], for the
    /// backfill: reconciliation computes every missing chunk first and then
    /// commits them together, so a failure part-way through the computation
    /// leaves the store untouched rather than half-reconciled. Merge
    /// semantics are [`Self::put_captured_chunks`]'s, because both go
    /// through `merge_captured_chunks`.
    ///
    /// # Errors
    ///
    /// [`StoreError::ConflictingCapture`] if any layer already holds
    /// different bytes; [`StoreError`] on a read or write failure. Either
    /// way the whole batch is abandoned.
    pub fn merge_captured_chunk_rows(
        &self,
        rows: &[(TreePosition, Vec<CapturedChunk>)],
    ) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let txn = self.db.begin_write()?;
        for (end_leaf, chunks) in rows {
            merge_captured_chunks(&txn, *end_leaf, chunks)?;
        }
        txn.commit()?;
        self.hold_merged(rows)
    }

    /// Remove the leaf **and** meta rows at `position`, leaving
    /// `leaf_count` alone.
    ///
    /// Test-only, and narrow on purpose: it reproduces the exact shape
    /// [`Self::prune_frozen`] leaves behind — a position the store still
    /// counts whose rows are gone — without the frozen segment and the
    /// one-way posture flag that method needs. Both rows, because
    /// `prune_frozen` removes both; dropping only the leaf row produces a
    /// *different* refusal, [`Self::read_drained_range`]'s key-set
    /// asymmetry, which is a corrupt store rather than a pruned one.
    ///
    /// The client's refusal `ClientError::CaptureIdentitiesIncomplete` has
    /// no other reachable producer, since `prune_frozen` has no production
    /// caller, and a refusal shown only by mutating the code it guards is
    /// not covered.
    #[cfg(test)]
    pub(crate) fn drop_leaf_rows_for_test(
        &self,
        start: TreePosition,
        end: TreePosition,
    ) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut leaves = txn.open_table(LEAVES_TABLE)?;
            let mut leaf_meta = txn.open_table(LEAF_META_TABLE)?;
            for raw in start.to_raw()..=end.to_raw() {
                let key = TreePositionKey::from_raw(raw);
                leaves.remove(key)?;
                drop(leaf_meta.remove(key)?);
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Overwrite the capture row at `end_leaf` with `chunks`, verbatim.
    ///
    /// Test-only: the merge refuses conflicting bytes and sorts what it
    /// writes, so a row carrying bytes the reader must refuse — a node that
    /// is not a curve point, a repeated layer — cannot be produced through
    /// the production writer. The decoders are graded against rows this
    /// writes.
    #[cfg(test)]
    pub(crate) fn replace_capture_row_for_test(
        &self,
        end_leaf: TreePosition,
        chunks: &[CapturedChunk],
    ) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(CAPTURED_CHUNKS_TABLE)?;
            table.insert(
                TreePositionKey::from(end_leaf),
                encode_captured_chunks(chunks).as_slice(),
            )?;
        }
        txn.commit()?;
        let mut held = self.held_mut()?;
        held.remove_row(end_leaf.to_raw());
        held.merge(end_leaf.to_raw(), chunks);
        Ok(())
    }

    /// Delete the capture row at `end_leaf`.
    ///
    /// Test-only: the one way to produce a closed chunk whose capture is
    /// absent on a client that resolved the position, which is the state
    /// `ClientError::CaptureMissing` names. Nothing in production removes a
    /// row except a truncation, and that also drops the position.
    #[cfg(test)]
    pub(crate) fn drop_capture_row_for_test(
        &self,
        end_leaf: TreePosition,
    ) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(CAPTURED_CHUNKS_TABLE)?;
            drop(table.remove(TreePositionKey::from(end_leaf))?);
        }
        txn.commit()?;
        self.held_mut()?.remove_row(end_leaf.to_raw());
        Ok(())
    }

    /// Add chunks that closed at `end_leaf`, **merging by layer**.
    ///
    /// A fold cascade closes several layers on one leaf, and they share a
    /// finality coordinate: they became final at one instant and a rollback
    /// un-finalizes them at one instant. But they do not always arrive
    /// together, and that is why this merges rather than replaces.
    ///
    /// # Why replacing would lose data
    ///
    /// An earlier revision inserted, on the reasoning that "the set is a
    /// property of the leaf count, so a second write means the same chunks
    /// recomputed". That is false: the set is a property of the leaf count
    /// **and of which outputs are owned**, and ownership can be learned after
    /// the fold. Cascade coordinates are shared between layers — layer-0
    /// chunk 17 and layer-1 chunk 0 both end at leaf 683 — so an output
    /// discovered late, whose layer-0 chunk ends there, would have **silently
    /// erased** another output's layer-1 chunk already at that key. Latent
    /// only until the backfill exists, which is exactly what triggers it.
    ///
    /// Re-offering identical bytes is a no-op, so reconciliation may recompute
    /// freely. Offering *different* bytes for one `(end_leaf, layer)` is
    /// refused: a chunk's contents are fixed by the leaves under it, so two
    /// sources disagreeing is a defect rather than a merge to resolve.
    ///
    /// # Errors
    ///
    /// [`StoreError::ConflictingCapture`] if a layer already holds different
    /// bytes; [`StoreError`] on a read or write failure.
    pub fn put_captured_chunks(
        &self,
        end_leaf: TreePosition,
        chunks: &[CapturedChunk],
    ) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        merge_captured_chunks(&txn, end_leaf, chunks)?;
        txn.commit()?;
        self.hold_merged(&[(end_leaf, chunks.to_vec())])
    }

    /// Delete the named layers' bodies at each `end_leaf`, in **one**
    /// transaction, and the row itself once it holds no layer; returns how
    /// many bodies were deleted.
    ///
    /// The sweep's delete ([`crate::CurveTreeClient::sweep_captures`]): the
    /// caller has already left out every `(end_leaf, layer)` a remaining
    /// owned output is due, so this deletes what it is told. A layer the row does not hold, or a
    /// row that is not there, is nothing to delete and not an error, so a
    /// release offered twice deletes once. The held set drops the same
    /// bodies after the commit.
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptMeta`] if a row does not decode;
    /// [`StoreError::HeldCapturesPoisoned`] if the held set cannot follow
    /// the commit; [`StoreError`] on a read or write failure, which
    /// abandons the whole release.
    pub fn release_captured_layers(
        &self,
        rows: &[(TreePosition, Vec<u8>)],
    ) -> Result<usize, StoreError> {
        if rows.is_empty() {
            return Ok(0);
        }
        let mut deleted = 0usize;
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(CAPTURED_CHUNKS_TABLE)?;
            for (end_leaf, layers) in rows {
                let key = TreePositionKey::from(*end_leaf);
                let Some(held) = table
                    .get(key)?
                    .map(|v| decode_captured_chunks(v.value()))
                    .transpose()?
                else {
                    continue;
                };
                let before = held.len();
                let kept: Vec<CapturedChunk> = held
                    .into_iter()
                    .filter(|chunk| !layers.contains(&chunk.layer))
                    .collect();
                deleted += before - kept.len();
                if kept.is_empty() {
                    drop(table.remove(key)?);
                } else if kept.len() != before {
                    table.insert(key, encode_captured_chunks(&kept).as_slice())?;
                }
            }
        }
        txn.commit()?;
        let mut held = self.held_mut()?;
        for (end_leaf, layers) in rows {
            held.remove_layers(end_leaf.to_raw(), layers);
        }
        Ok(deleted)
    }

    /// Drained entries at positions `start..=end`, in position order.
    ///
    /// The ranged counterpart to [`Self::read_drained_entries`], which walks
    /// every row. Capture needs one layer-0 chunk's worth of identities —
    /// `SELENE_CHUNK_WIDTH` of them — and reading the whole table to find 38
    /// adjacent rows would reintroduce, inside the thing meant to remove it,
    /// the `O(n)` pass capture exists to delete.
    ///
    /// Short rows are not an error: a range that runs past the drained tail
    /// returns what exists, so a caller sizing a chunk against a partial tail
    /// sees the partial tail.
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptMeta`] if the two position-keyed tables disagree
    /// about which rows exist, which is the invariant
    /// [`Self::read_drained_entries`] checks across the whole table and this
    /// checks across the range it reads.
    pub fn read_drained_range(
        &self,
        start: TreePosition,
        end: TreePosition,
    ) -> Result<Vec<LeafEntry>, StoreError> {
        let txn = self.read_txn("read_drained_range")?;
        let leaves = txn.open_table(LEAVES_TABLE)?;
        let meta = txn.open_table(LEAF_META_TABLE)?;
        let mut out = Vec::new();
        for raw in start.to_raw()..=end.to_raw() {
            let pos = TreePositionKey::from_raw(raw);
            match read_leaf_slot!(leaves, meta, pos)? {
                Some(entry) => out.push(entry),
                // Absence of both is the end of the drained range, which a
                // caller sizing a chunk against a partial tail should see.
                None => break,
            }
        }
        Ok(out)
    }

    /// The chunks that closed at `end_leaf`, empty when none were captured.
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptMeta`] if the stored row does not decode.
    pub fn captured_chunks(
        &self,
        end_leaf: TreePosition,
    ) -> Result<Vec<CapturedChunk>, StoreError> {
        let txn = self.read_txn("captured_chunks")?;
        let table = txn.open_table(CAPTURED_CHUNKS_TABLE)?;
        match table.get(TreePositionKey::from(end_leaf))? {
            Some(v) => decode_captured_chunks(v.value()),
            None => Ok(Vec::new()),
        }
    }

    /// Read frozen segment record, if present.
    pub fn frozen_segment(&self, id: SegmentId) -> Result<Option<FrozenSegmentRecord>, StoreError> {
        let txn = self.read_txn("frozen_segment")?;
        let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
        Ok(frozen.get(id)?.map(|v| decode_frozen_segment(v.value())))
    }

    /// Open a chunked reader over **frozen** segment `id`'s leaf bytes in
    /// tree order — the persona serving read
    /// (`ARCHIVAL_CHALLENGE_MECHANISM.md` §2: the witness pulls the entire
    /// shard and verifies it against the committed `R_k`, so the served
    /// unit is exactly this chunk).
    ///
    /// `Ok(None)` when the segment is not frozen: an unfrozen segment has
    /// no committed `R_k`, so it can be neither challenged nor
    /// content-verified — there is nothing coherent to serve. (Bonding
    /// deliberately does not require freeze, `bond_post.rs`; serving does.)
    ///
    /// **Servability is decided here, before the caller commits to a
    /// response.** That is what lets the serving loop pick 404-or-200 with
    /// no bytes written yet, so store health stays unprobeable; a reader
    /// that only discovered missing bytes mid-body would leak it as a
    /// truncated `200`.
    ///
    /// # Errors
    ///
    /// [`StoreError::FrozenSegmentPruned`] when the segment froze but
    /// [`Self::prune_frozen`] already discarded its bytes — the serving
    /// persona must [`Self::pin_segment_for_serving`] its serve-set before
    /// any prune. Missing bytes under a **pinned** segment are
    /// [`StoreError::CorruptMeta`] instead: prune skips pins, so pinning
    /// again — the remedy `FrozenSegmentPruned` names — provably would not
    /// help.
    pub fn open_frozen_segment_body(
        self: &Arc<Self>,
        id: SegmentId,
    ) -> Result<Option<FrozenSegmentBody>, StoreError> {
        let e = leaves_per_segment() as u64;
        let start = u64::from(id.0) * e;
        {
            let txn = self.read_txn("open_frozen_segment_body")?;
            let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
            if frozen.get(id)?.is_none() {
                return Ok(None);
            }
            let pinned = txn.open_table(PINNED_SEGMENTS_TABLE)?.get(id)?.is_some();
            let leaves = txn.open_table(LEAVES_TABLE)?;
            if leaves.get(TreePositionKey::from_raw(start))?.is_none() {
                return Err(if pinned {
                    StoreError::CorruptMeta("pinned frozen segment is missing leaf bytes")
                } else {
                    StoreError::FrozenSegmentPruned { id }
                });
            }
        }
        Ok(Some(FrozenSegmentBody {
            store: Arc::clone(self),
            next: start,
            end: start + e,
        }))
    }

    /// Recompute the boundary-adjacent frozen segment's `R_k`.
    ///
    /// The freeze cursor names the next segment to freeze, so `cursor - 1`
    /// is the highest frozen row and the rollback-boundary witness CT-3c
    /// checks after `rollback_to_fork`. This is intentionally O(one
    /// segment), not a full-store scan.
    pub(crate) fn verify_frozen_tail(&self) -> Result<(), StoreError> {
        let txn = self.read_txn("verify_frozen_tail")?;
        let next_freeze_seg = {
            let meta = txn.open_table(META_TABLE)?;
            next_freeze_seg_in(&meta)?
        };
        if next_freeze_seg == 0 {
            return Ok(());
        }

        // Bound is `next_freeze_seg_in`'s: `1..=u32::MAX+1`, so `k-1`
        // always fits `SegmentId`. A larger cursor never reaches here.
        let segment = SegmentId(
            u32::try_from(next_freeze_seg - 1)
                .map_err(|_| StoreError::CorruptMeta("freeze segment counter exceeds u32"))?,
        );
        let record = {
            let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
            match frozen.get(segment)? {
                Some(row) => decode_frozen_segment(row.value()),
                None => return Err(StoreError::FrozenSegmentRecordMissing { segment }),
            }
        };
        let e = leaves_per_segment() as u64;
        let start = u64::from(segment.0) * e;
        let leaves = read_leaf_bytes_range_read(&txn, start, start + e)?;
        let recomputed = recompute_segment_r_k(&leaves).map_err(store_mixed_root_err)?;
        if recomputed != record.r_k {
            return Err(StoreError::FrozenSegmentRkMismatch {
                segment,
                expected: record.r_k,
                recomputed,
            });
        }
        Ok(())
    }
}

/// One captured chunk: the layer whose node it is the child set of, and the
/// chunk's bytes.
///
/// Two value shapes share this type, and the layer says which:
///
/// - **layer 0** — the leaf chunk, stored as its siblings' *identities*
///   (`O ‖ C ‖ CM.x`, 96 B each). Not the frontier's scalars: a path needs the
///   siblings as compressed points, and `O.x` is a one-way projection of `O`.
///   `I` is **not stored** — it is `Hp(O)`, derived at assembly, because a
///   stored copy of a recomputable value is a second copy that can disagree.
/// - **layer >= 1** — the node chunk as the frontier folded it, 32 B per
///   child.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CapturedChunk {
    /// Absolute tree layer of the node these children belong to.
    pub layer: u8,
    /// The chunk's bytes, in the shape the layer implies.
    pub bytes: Vec<u8>,
}

/// Merge `chunks` into the row at `end_leaf`, inside the caller's
/// transaction.
///
/// Factored out of [`LeafStore::put_captured_chunks`] so the ingest can write
/// captures in the **block's own transaction**, beside the leaves and the
/// ring snapshot. A crash then cannot separate a fold from its capture on the
/// normal path, which leaves reconciliation a net under the mechanism rather
/// than the mechanism itself.
///
/// Merge semantics are [`LeafStore::put_captured_chunks`]'s, because they are
/// this function: identical bytes are a no-op, different bytes for one
/// `(end_leaf, layer)` are [`StoreError::ConflictingCapture`].
fn merge_captured_chunks(
    txn: &redb::WriteTransaction,
    end_leaf: TreePosition,
    chunks: &[CapturedChunk],
) -> Result<(), StoreError> {
    if chunks.is_empty() {
        return Ok(());
    }
    check_capture_widths(end_leaf.to_raw(), chunks)?;
    let key = TreePositionKey::from(end_leaf);
    let mut table = txn.open_table(CAPTURED_CHUNKS_TABLE)?;
    let mut merged = match table.get(key)? {
        Some(v) => decode_captured_chunks(v.value())?,
        None => Vec::new(),
    };
    for incoming in chunks {
        match merged.iter().find(|held| held.layer == incoming.layer) {
            Some(held) if held.bytes == incoming.bytes => {}
            Some(_) => {
                return Err(StoreError::ConflictingCapture {
                    end_leaf: end_leaf.to_raw(),
                    layer: incoming.layer,
                })
            }
            None => merged.push(incoming.clone()),
        }
    }
    // Deterministic order, so one set of chunks has one encoding however it
    // arrived.
    merged.sort_unstable_by_key(|c| c.layer);
    let encoded = encode_captured_chunks(&merged);
    table.insert(key, encoded.as_slice())?;
    Ok(())
}

/// `layer ‖ len ‖ bytes`, repeated. Self-describing, because a cascade writes
/// a variable number of chunks of two different shapes under one key and a
/// reader must be able to walk them without consulting the fold schedule.
fn encode_captured_chunks(chunks: &[CapturedChunk]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in chunks {
        out.push(chunk.layer);
        let len = u32::try_from(chunk.bytes.len()).expect("a captured chunk fits u32 bytes");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&chunk.bytes);
    }
    out
}

/// Inverse of [`encode_captured_chunks`], refusing anything it did not write.
fn decode_captured_chunks(mut raw: &[u8]) -> Result<Vec<CapturedChunk>, StoreError> {
    const HEADER: usize = 1 + 4;
    let mut out: Vec<CapturedChunk> = Vec::new();
    while !raw.is_empty() {
        if raw.len() < HEADER {
            return Err(StoreError::CorruptMeta(
                "captured chunk header is truncated",
            ));
        }
        let layer = raw[0];
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&raw[1..HEADER]);
        let len = usize::try_from(u32::from_le_bytes(len_bytes))
            .expect("a captured chunk length fits usize");
        let end = HEADER
            .checked_add(len)
            .ok_or(StoreError::CorruptMeta("captured chunk length overflows"))?;
        if raw.len() < end {
            return Err(StoreError::CorruptMeta("captured chunk body is truncated"));
        }
        // One chunk per `(end_leaf, layer)`, written in ascending layer order
        // — every writer sorts after merging. A row that repeats a layer or
        // runs backwards was not written by this code, and a reader that took
        // the first of two layer-`L` bodies would be choosing between two
        // conflicting persisted values silently.
        if out.last().is_some_and(|prev| prev.layer >= layer) {
            return Err(StoreError::CorruptMeta(
                "captured chunk layers are not strictly increasing",
            ));
        }
        out.push(CapturedChunk {
            layer,
            bytes: raw[HEADER..end].to_vec(),
        });
        raw = &raw[end..];
    }
    Ok(out)
}

fn delete_pos_keys_batched<V: redb::Value>(
    table: &mut redb::Table<'_, TreePositionKey, V>,
    start: TreePositionKey,
) -> Result<(), StoreError> {
    loop {
        let batch: Vec<TreePositionKey> = table
            .range(start..)?
            .take(TRUNCATE_DELETE_BATCH)
            .map(|r| r.map(|(k, _)| k.value()))
            .collect::<Result<Vec<_>, _>>()?;
        if batch.is_empty() {
            break;
        }
        for key in batch {
            table.remove(key)?;
        }
    }
    Ok(())
}

fn delete_pos_range_batched(
    leaves: &mut redb::Table<'_, TreePositionKey, &[u8; 128]>,
    leaf_meta: &mut redb::Table<'_, TreePositionKey, &[u8; 192]>,
    start: TreePositionKey,
) -> Result<(), StoreError> {
    loop {
        let batch: Vec<TreePositionKey> = leaves
            .range(start..)?
            .take(TRUNCATE_DELETE_BATCH)
            .map(|r| r.map(|(k, _)| k.value()))
            .collect::<Result<Vec<_>, _>>()?;
        if batch.is_empty() {
            break;
        }
        for key in batch {
            leaves.remove(key)?;
            drop(leaf_meta.remove(key)?);
        }
    }
    Ok(())
}

fn delete_seg_keys_batched<V: redb::Value>(
    table: &mut redb::Table<'_, SegmentId, V>,
    start: SegmentId,
) -> Result<(), StoreError> {
    loop {
        let batch: Vec<SegmentId> = table
            .range(start..)?
            .take(TRUNCATE_DELETE_BATCH)
            .map(|r| r.map(|(k, _)| k.value()))
            .collect::<Result<Vec<_>, _>>()?;
        if batch.is_empty() {
            break;
        }
        for key in batch {
            table.remove(key)?;
        }
    }
    Ok(())
}

/// Largest legal `META_NEXT_FREEZE_SEG`: every `u32` [`SegmentId`] frozen.
const NEXT_FREEZE_SEG_MAX: u64 = u32::MAX as u64 + 1;

/// Read the freeze-prefix cursor from an already-open meta table.
///
/// Absent defaults to 0. A value above [`NEXT_FREEZE_SEG_MAX`] is
/// [`StoreError::CorruptMeta`] — the same bound the public getter and
/// `verify_frozen_tail` must share, so they cannot drift.
fn next_freeze_seg_in(meta: &impl ReadableTable<&'static str, u64>) -> Result<u64, StoreError> {
    let count = meta
        .get(META_NEXT_FREEZE_SEG)?
        .map(|v| v.value())
        .unwrap_or(0);
    if count > NEXT_FREEZE_SEG_MAX {
        return Err(StoreError::CorruptMeta(
            "freeze segment counter exceeds u32",
        ));
    }
    Ok(count)
}

/// Read the prune-disabled posture from an already-open meta table.
/// Absent (and 0) is undeclared; any non-zero is declared — the safe
/// direction if the cell is corrupt.
fn prune_disabled_in(meta: &impl ReadableTable<&'static str, u64>) -> Result<bool, StoreError> {
    Ok(meta
        .get(META_PRUNE_DISABLED)?
        .map(|v| v.value())
        .unwrap_or(0)
        != 0)
}

fn recompute_next_freeze_seg(
    txn: &redb::WriteTransaction,
    leaf_count: u64,
) -> Result<u64, StoreError> {
    let e = leaves_per_segment() as u64;
    let complete_segments = leaf_count / e;
    let frozen = txn.open_table(FROZEN_SEGMENTS_TABLE)?;
    let mut next = 0u64;
    for seg_k in 0..complete_segments {
        let segment_id = SegmentId(u32::try_from(seg_k).expect("segment id fits u32"));
        if frozen.get(segment_id)?.is_some() {
            next = seg_k + 1;
        } else {
            break;
        }
    }
    Ok(next)
}

/// Whether `leaf` is four canonical Selene scalars, by the test the tree's
/// hash applies to each child ([`is_canonical_selene_scalar`]). It decodes
/// and does not hash: the store asks this of every leaf twice, once pending
/// and once drained, and a hash each time cost more than building the leaf.
fn leaf_bytes_are_canonical(leaf: &[u8; 128]) -> bool {
    let (scalars, rest) = leaf.as_chunks::<32>();
    rest.is_empty() && scalars.iter().all(is_canonical_selene_scalar)
}

fn read_drain_height(txn: &redb::WriteTransaction, tree_pos: u64) -> Result<u64, StoreError> {
    let meta = txn.open_table(LEAF_META_TABLE)?;
    let m = meta
        .get(TreePositionKey::from_raw(tree_pos))?
        .ok_or(StoreError::CorruptMeta("missing leaf meta"))?;
    let stored = decode_stored_leaf_meta(m.value())?;
    Ok(stored.maturity.to_raw().saturating_add(1))
}

/// Metadata persisted in `LEAF_META_TABLE` (leaf bytes live in `LEAVES_TABLE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoredLeafMeta {
    gindex: Gindex,
    maturity: BlockHeight,
    creation_height: BlockHeight,
    identity: crate::types::OutputIdentity,
}

/// What a hole in a leaf range means everywhere except the serving read's
/// servability check: store corruption, naming the position.
fn missing_leaf(_pos: TreePositionKey) -> StoreError {
    StoreError::CorruptMeta("missing leaf")
}

/// The one ordered leaf-range walk every bulk reader goes through.
///
/// A single `range` scan rather than a point get per position: these
/// readers run over whole segments (`leaves_per_segment()` = 25 992
/// leaves), where the difference is one b-tree descent against ~26 000 of
/// them. The caller supplies what a hole means and how the bytes
/// accumulate — a leaf array for root recomposition, flat bytes for the
/// wire — so there is one loop and no second copy of the hole logic.
fn scan_leaf_range(
    leaves: &impl ReadableTable<TreePositionKey, &'static [u8; 128]>,
    start: u64,
    end: u64,
    missing: impl Fn(TreePositionKey) -> StoreError,
    mut take: impl FnMut(&[u8; 128]),
) -> Result<(), StoreError> {
    // A range walk *skips* absent keys rather than yielding a `None`, so
    // holes are detected by position: the first key that is not the one
    // expected names the missing position exactly, and a walk that ends
    // short names the first missing tail position.
    let mut expected = start;
    for row in leaves.range(TreePositionKey::from_raw(start)..TreePositionKey::from_raw(end))? {
        let (key, value) = row?;
        if key.value().to_raw() != expected {
            return Err(missing(TreePositionKey::from_raw(expected)));
        }
        take(value.value());
        expected += 1;
    }
    if expected != end {
        return Err(missing(TreePositionKey::from_raw(expected)));
    }
    Ok(())
}

/// Bulk leaf read into a leaf array, for the root/recompute paths.
fn read_leaf_bytes_range_in(
    leaves: &impl ReadableTable<TreePositionKey, &'static [u8; 128]>,
    start: u64,
    end: u64,
) -> Result<Vec<[u8; 128]>, StoreError> {
    let mut out = Vec::with_capacity(usize::try_from(end - start).expect("leaf range fits usize"));
    scan_leaf_range(leaves, start, end, missing_leaf, |leaf| out.push(*leaf))?;
    Ok(out)
}

fn read_leaf_bytes_range(
    txn: &redb::WriteTransaction,
    start: u64,
    end: u64,
) -> Result<Vec<[u8; 128]>, StoreError> {
    read_leaf_bytes_range_in(&txn.open_table(LEAVES_TABLE)?, start, end)
}

fn read_leaf_bytes_range_read(
    txn: &redb::ReadTransaction,
    start: u64,
    end: u64,
) -> Result<Vec<[u8; 128]>, StoreError> {
    read_leaf_bytes_range_in(&txn.open_table(LEAVES_TABLE)?, start, end)
}

fn encode_frozen_segment(rec: &FrozenSegmentRecord) -> [u8; 56] {
    let mut buf = [0u8; 56];
    buf[..32].copy_from_slice(&rec.r_k);
    buf[32..40].copy_from_slice(&rec.end_tree_pos.to_raw().to_be_bytes());
    buf[40..48].copy_from_slice(&rec.end_block_height.to_raw().to_be_bytes());
    buf[48..56].copy_from_slice(&rec.frozen_at_height.to_raw().to_be_bytes());
    buf
}

fn decode_frozen_segment(buf: &[u8; 56]) -> FrozenSegmentRecord {
    let mut r_k = [0u8; 32];
    r_k.copy_from_slice(&buf[..32]);
    FrozenSegmentRecord {
        r_k,
        end_tree_pos: TreePosition::from_raw(u64::from_be_bytes(
            buf[32..40].try_into().expect("8 bytes"),
        )),
        end_block_height: BlockHeight::from_raw(u64::from_be_bytes(
            buf[40..48].try_into().expect("8 bytes"),
        )),
        frozen_at_height: BlockHeight::from_raw(u64::from_be_bytes(
            buf[48..56].try_into().expect("8 bytes"),
        )),
    }
}

fn encode_leaf_meta(entry: &LeafEntry) -> [u8; 192] {
    let mut buf = [0u8; 192];
    buf[0..8].copy_from_slice(&entry.gindex.to_raw().to_be_bytes());
    buf[8..16].copy_from_slice(&entry.maturity.to_raw().to_be_bytes());
    buf[16..48].copy_from_slice(entry.identity.output_key.as_bytes());
    match entry.identity.commitment {
        Some(c) => {
            buf[48] = 1;
            buf[49..81].copy_from_slice(c.as_bytes());
        }
        None => buf[48] = 0,
    }
    buf[81..113].copy_from_slice(&entry.identity.cm);
    buf[113] = encode_target(&entry.identity.target);
    // Schema v2: creation_height in the formerly-free range. The value
    // stays `&[u8; 192]` (TypeName unchanged), which is exactly why the
    // schema_version cell exists — redb cannot see this layout change.
    buf[122..130].copy_from_slice(&entry.creation_height.to_raw().to_be_bytes());
    buf
}

fn decode_stored_leaf_meta(buf: &[u8; 192]) -> Result<StoredLeafMeta, StoreError> {
    let gindex = Gindex::from_raw(u64::from_be_bytes(buf[0..8].try_into().expect("8 bytes")));
    let maturity =
        BlockHeight::from_raw(u64::from_be_bytes(buf[8..16].try_into().expect("8 bytes")));
    let mut output_key = [0u8; 32];
    output_key.copy_from_slice(&buf[16..48]);
    // Every row this codec stores is a leaf, drained or pending, and
    // `try_build_leaf` builds no leaf for an output without a commitment.
    // So a row without one is not a row this store writes: refused here,
    // once, for every reader (the spend's leaf read included).
    let commitment = match buf[48] {
        1 => {
            let mut c = [0u8; 32];
            c.copy_from_slice(&buf[49..81]);
            Some(c)
        }
        0 => return Err(StoreError::CorruptMeta("a leaf row has no commitment")),
        _ => return Err(StoreError::CorruptMeta("invalid leaf commitment tag")),
    };
    let mut cm = [0u8; 32];
    cm.copy_from_slice(&buf[81..113]);
    let target = decode_target(buf[113], &buf[114..122])?;
    let creation_height = BlockHeight::from_raw(u64::from_be_bytes(
        buf[122..130].try_into().expect("8 bytes"),
    ));
    Ok(StoredLeafMeta {
        gindex,
        maturity,
        creation_height,
        identity: crate::types::OutputIdentity {
            output_key: crate::types::OneTimePubkey::from_bytes(output_key),
            commitment: commitment.map(crate::types::CommitmentBytes::from_bytes),
            cm,
            target,
        },
    })
}

/// Pending-row codec: `leaf[128] || encode_leaf_meta[192]` — the same
/// encoders as the drained tables, so a row migrates between pending and
/// drained without re-encoding (one layout, two tables).
fn encode_pending(entry: &LeafEntry) -> [u8; 320] {
    let mut buf = [0u8; 320];
    buf[..128].copy_from_slice(&entry.leaf);
    buf[128..].copy_from_slice(&encode_leaf_meta(entry));
    buf
}

/// Decode a pending row back to a [`LeafEntry`], corruption-loud: the
/// meta slice goes through the validating leaf-meta decoder, and the leaf
/// bytes are re-checked canonical (they were validated at write time, so
/// a failure here is store corruption, not caller error).
fn decode_pending(buf: &[u8; 320]) -> Result<LeafEntry, StoreError> {
    let mut leaf = [0u8; 128];
    leaf.copy_from_slice(&buf[..128]);
    if !leaf_bytes_are_canonical(&leaf) {
        return Err(StoreError::CorruptMeta("non-canonical pending leaf bytes"));
    }
    let meta: &[u8; 192] = buf[128..].try_into().expect("192-byte meta slice");
    let stored = decode_stored_leaf_meta(meta)?;
    Ok(LeafEntry {
        gindex: stored.gindex,
        maturity: stored.maturity,
        creation_height: stored.creation_height,
        leaf,
        identity: stored.identity,
    })
}

fn encode_target(target: &TargetKind) -> u8 {
    match target {
        TargetKind::TaggedKey => 0,
        // Tag 2 was the claim-era `StakedKey { lock_blocks }` (schema ≤ 3);
        // retired with the claim-era cutover, never reassigned.
        TargetKind::Key => 1,
        TargetKind::Other => 3,
    }
}

fn store_mixed_root_err(err: MixedRootError) -> StoreError {
    match err {
        MixedRootError::InvalidLeafScalars => {
            StoreError::CorruptMeta("invalid persisted leaf scalars")
        }
        other => StoreError::MixedComposition(other),
    }
}

fn decode_target(tag: u8, _extra: &[u8]) -> Result<TargetKind, StoreError> {
    Ok(match tag {
        0 => TargetKind::TaggedKey,
        1 => TargetKind::Key,
        // 2 was the claim-era StakedKey; a schema-4 store never contains it
        // (the schema gate refuses ≤3 stores before decode reaches here).
        3 => TargetKind::Other,
        _ => return Err(StoreError::CorruptMeta("bad target tag")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store already open in this process refuses a second open with
    /// redb's lock error, and that is "locked elsewhere" — the remedy the
    /// wallet names — not a generic failure.
    #[test]
    fn a_store_held_open_is_locked_elsewhere() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tree.redb");
        let _held = LeafStore::open(&path).expect("first open");
        let second = LeafStore::open(&path).expect_err("the lock is held");
        assert_eq!(
            second.open_fault(),
            StoreOpenFault::LockedElsewhere,
            "{second:?}"
        );
    }

    /// The remedy each store arm names, for the arms a test can build.
    #[test]
    fn store_open_faults_follow_the_remedy() {
        let redb = |e: redb::Error| StoreError::Redb(Box::new(e));
        let cases = [
            (
                redb(redb::Error::Corrupted("x".into())),
                StoreOpenFault::Corrupt,
            ),
            (
                redb(redb::Error::UpgradeRequired(1)),
                StoreOpenFault::Unsupported,
            ),
            (
                redb(redb::Error::Io(std::io::Error::other("disk"))),
                StoreOpenFault::Io,
            ),
            (redb(redb::Error::PreviousIo), StoreOpenFault::Io),
            (
                StoreError::CorruptMeta("leaf_count"),
                StoreOpenFault::Corrupt,
            ),
            (StoreError::PruneDisabledPosture, StoreOpenFault::Internal),
        ];
        for (err, expected) in cases {
            assert_eq!(err.open_fault(), expected, "{err:?}");
        }
    }
    use crate::segment::leaves_per_segment;
    use crate::types::OutputIdentity;
    use rand_chacha::rand_core::{RngCore, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use shekyl_ciphersuite::{
        group::ff::{Field, PrimeField},
        Ciphersuite,
    };
    use shekyl_helioselene::Selene;

    fn sample_entry(gindex: u64, maturity: u64) -> LeafEntry {
        LeafEntry {
            gindex: Gindex::from_raw(gindex),
            maturity: BlockHeight::from_raw(maturity),
            // Coinbase-shaped offset; tests that exercise the rollback
            // creation-height filter construct entries explicitly.
            creation_height: BlockHeight::from_raw(maturity.saturating_sub(60)),
            leaf: [1u8; 128],
            identity: OutputIdentity {
                output_key: crate::types::OneTimePubkey::from_bytes([1u8; 32]),
                commitment: Some(crate::types::CommitmentBytes::from_bytes([2u8; 32])),
                cm: [3u8; 32],
                target: TargetKind::TaggedKey,
            },
        }
    }

    #[test]
    fn append_drained_refuses_a_leaf_without_a_commitment() {
        // The codec refuses such a row on read, so the store refuses to
        // write one; the failed batch leaves no partial state.
        let store = LeafStore::open_ephemeral().unwrap();
        let mut bad = sample_entry(1, 0);
        bad.identity.commitment = None;
        let err = store
            .append_drained(&[sample_entry(0, 0), bad], BlockHeight::from_raw(1))
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::LeafWithoutCommitment { batch_index: 1 }
        ));
        assert_eq!(
            store.leaf_count().unwrap(),
            0,
            "aborted batch must not partially land"
        );
    }

    #[test]
    fn append_drained_rejects_non_canonical_leaf_bytes() {
        // Invalid scalars are rejected at write time (loud failure at the
        // storage boundary), and the failed batch leaves no partial state.
        let store = LeafStore::open_ephemeral().unwrap();
        let mut bad = sample_entry(1, 0);
        bad.leaf = [0xff; 128];
        let err = store
            .append_drained(&[sample_entry(0, 0), bad], BlockHeight::from_raw(1))
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::InvalidLeafBytes { batch_index: 1 }
        ));
        assert_eq!(
            store.leaf_count().unwrap(),
            0,
            "aborted batch must not partially land"
        );
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(0));
    }

    /// The leaf check is the tree hash's own: at each of a leaf's scalars it
    /// takes the field's largest element and refuses the modulus, exactly
    /// where `hash_grow_selene` does.
    #[test]
    fn a_leaf_is_canonical_exactly_where_the_tree_hash_takes_it() {
        // 2^255 - 19, little-endian: the Selene scalar field's modulus.
        let mut modulus = [0xff; 32];
        modulus[0] = 0xed;
        modulus[31] = 0x7f;
        let mut largest = modulus;
        largest[0] = 0xec;
        let hashes = |leaf: &[u8; 128]| {
            let (scalars, _) = leaf.as_chunks::<32>();
            shekyl_fcmp::tree::hash_grow_selene(&selene_hash_init(), 0, &[0; 32], scalars).is_some()
        };
        for at in 0..shekyl_fcmp::tree::SCALARS_PER_LEAF {
            for (scalar, canonical) in [(largest, true), (modulus, false), ([0xff; 32], false)] {
                let mut leaf = sample_entry(0, 0).leaf;
                leaf[at * 32..][..32].copy_from_slice(&scalar);
                assert_eq!(leaf_bytes_are_canonical(&leaf), canonical, "scalar {at}");
                assert_eq!(hashes(&leaf), canonical, "the tree hash, scalar {at}");
            }
        }
    }

    #[test]
    fn leaf_meta_round_trips_creation_height() {
        // Schema-v2 round trip: creation_height survives encode/decode at
        // its `buf[122..130]` slot alongside every pre-existing field —
        // the rollback two-class filter (CT3_SYNC.md R1-Q3/F4) depends on
        // this value, so a silent zero here would misclassify every leaf
        // as genesis-created.
        let mut entry = sample_entry(7, 130);
        entry.creation_height = BlockHeight::from_raw(70);
        let stored = decode_stored_leaf_meta(&encode_leaf_meta(&entry)).unwrap();
        assert_eq!(stored.gindex, Gindex::from_raw(7));
        assert_eq!(stored.maturity, BlockHeight::from_raw(130));
        assert_eq!(stored.creation_height, BlockHeight::from_raw(70));
        assert_eq!(stored.identity, entry.identity);
    }

    /// Pending rows currently persisted, in key (gindex) order.
    fn pending_gindexes(store: &LeafStore) -> Vec<u64> {
        let txn = store.db.begin_read().unwrap();
        let pending = txn.open_table(PENDING_TABLE).unwrap();
        pending
            .iter()
            .unwrap()
            .map(|row| Gindex::from(row.unwrap().0.value()).to_raw())
            .collect()
    }

    #[test]
    fn block_deltas_cycle_pending_rows_through_drain() {
        // Ingest shape: block N adds pending rows; a later block drains
        // one of them (remove from pending + append to leaves) in a
        // single transaction.
        let store = LeafStore::open_ephemeral().unwrap();
        let a = sample_entry(3, 70);
        let b = sample_entry(4, 71);
        store
            .append_block_deltas(&[], &[a, b], &[], BlockHeight::from_raw(10))
            .unwrap();
        assert_eq!(pending_gindexes(&store), vec![3, 4]);
        assert_eq!(store.leaf_count().unwrap(), 0);

        store
            .append_block_deltas(&[a], &[], &[Gindex::from_raw(3)], BlockHeight::from_raw(70))
            .unwrap();
        assert_eq!(pending_gindexes(&store), vec![4]);
        assert_eq!(store.leaf_count().unwrap(), 1);
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(70));
    }

    /// The hash the record test commits at `height`: distinct per height.
    fn recorded_hash(height: u64) -> BlockHash {
        let mut bytes = [0x5A; 32];
        bytes[..8].copy_from_slice(&height.to_le_bytes());
        BlockHash::from_bytes(bytes)
    }

    /// Commit empty blocks `from..=to`, each with its hash.
    fn commit_hashed_blocks(store: &LeafStore, from: u64, to: u64) {
        for height in from..=to {
            store
                .append_block_with_snapshot(
                    &[],
                    &[],
                    &[],
                    BlockHeight::from_raw(height),
                    BlockRecord {
                        hash: recorded_hash(height),
                        frontier_snapshot: b"a frontier's bytes",
                    },
                    &[],
                )
                .expect("an empty block commits");
        }
    }

    /// A disk that can lose power: `synced` is the file as of the last
    /// sync, which is all a crash is sure to leave.
    #[derive(Debug, Default)]
    struct Disk {
        file: Vec<u8>,
        synced: Vec<u8>,
        /// Syncs of commits. The engine also syncs the file's new length each
        /// time it grows the file, whatever the durability; those are rare
        /// (it doubles the file) and are not counted.
        syncs: usize,
        grew: bool,
        broken: bool,
    }

    #[derive(Clone, Debug, Default)]
    struct DiskBackend(Arc<std::sync::Mutex<Disk>>);

    impl DiskBackend {
        fn syncs(&self) -> usize {
            self.0.lock().unwrap().syncs
        }

        /// The store a restart after a crash now would open.
        fn after_a_crash(&self) -> LeafStore {
            let synced = self.0.lock().unwrap().synced.clone();
            let disk = Self::default();
            disk.0.lock().unwrap().file = synced;
            disk.open()
        }

        fn open(&self) -> LeafStore {
            let db = Database::builder()
                .create_with_backend(self.clone())
                .expect("the file opens");
            let store = LeafStore::over(db);
            store.init_tables().expect("the tables open");
            store
        }
    }

    impl redb::StorageBackend for DiskBackend {
        fn len(&self) -> Result<u64, std::io::Error> {
            Ok(self.0.lock().unwrap().file.len() as u64)
        }

        fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), std::io::Error> {
            let at = usize::try_from(offset).unwrap();
            out.copy_from_slice(&self.0.lock().unwrap().file[at..at + out.len()]);
            Ok(())
        }

        fn set_len(&self, len: u64) -> Result<(), std::io::Error> {
            let len = usize::try_from(len).unwrap();
            let mut disk = self.0.lock().unwrap();
            disk.grew = len > disk.file.len();
            disk.file.resize(len, 0);
            Ok(())
        }

        fn sync_data(&self) -> Result<(), std::io::Error> {
            let mut disk = self.0.lock().unwrap();
            if disk.broken {
                return Err(std::io::Error::other("the disk is gone"));
            }
            disk.synced = disk.file.clone();
            if !std::mem::take(&mut disk.grew) {
                disk.syncs += 1;
            }
            Ok(())
        }

        fn write(&self, offset: u64, data: &[u8]) -> Result<(), std::io::Error> {
            let at = usize::try_from(offset).unwrap();
            self.0.lock().unwrap().file[at..at + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    /// Blocks cost no sync until a persist, which makes all of them survive
    /// a crash at once; a crash before it falls back to the last persist,
    /// whole. A persist with nothing new costs no sync.
    ///
    /// Red edits: sync every block, and the count is not zero; make `persist`
    /// return at once, and the crash loses blocks 0 to 9.
    #[test]
    fn blocks_reach_the_disk_at_a_persist_and_not_before() {
        let disk = DiskBackend::default();
        let store = disk.open();
        let opened = disk.syncs();

        commit_hashed_blocks(&store, 0, 9);
        assert_eq!(disk.syncs(), opened, "a block alone syncs nothing");
        store.persist().expect("the disk takes a sync");
        let persisted = disk.syncs();
        assert!(persisted > opened, "a persist syncs");

        commit_hashed_blocks(&store, 10, 19);
        assert_eq!(disk.syncs(), persisted, "a block alone syncs nothing");
        let recorded = |store: &LeafStore, height: u64| {
            store.block_hash_at(BlockHeight::from_raw(height)).unwrap()
        };
        assert_eq!(recorded(&store, 19), Some(recorded_hash(19)));
        let crashed = disk.after_a_crash();
        assert_eq!(crashed.sync_tip_height().unwrap(), BlockHeight::from_raw(9));
        assert_eq!(recorded(&crashed, 9), Some(recorded_hash(9)));
        assert_eq!(recorded(&crashed, 10), None, "past the persist is lost");

        store.persist().expect("the disk takes a sync");
        let crashed = disk.after_a_crash();
        assert_eq!(
            crashed.sync_tip_height().unwrap(),
            BlockHeight::from_raw(19)
        );
        let persisted = disk.syncs();
        store.persist().expect("nothing to do");
        assert_eq!(disk.syncs(), persisted, "nothing new costs no sync");
    }

    /// The store itself bounds what a crash loses, whoever ingests and
    /// however often it stops without a persist: every
    /// [`SYNC_EVERY_BLOCKS`]th block syncs, and carries the rest with it.
    ///
    /// Red edit: never sync in a block's commit, and the crash loses all.
    #[test]
    fn a_run_without_a_persist_syncs_once_every_so_many_blocks() {
        let disk = DiskBackend::default();
        let store = disk.open();
        let opened = disk.syncs();
        commit_hashed_blocks(&store, 0, 2 * SYNC_EVERY_BLOCKS + 7);
        assert_eq!(disk.syncs() - opened, 2);
        assert_eq!(
            disk.after_a_crash().sync_tip_height().unwrap(),
            BlockHeight::from_raw(2 * SYNC_EVERY_BLOCKS - 1)
        );
    }

    /// A persist whose sync failed leaves its blocks unsynced, so the next
    /// one does not answer that they are on disk.
    ///
    /// Red edit: clear the count before the commit, and the second persist
    /// answers `Ok`.
    #[test]
    fn a_persist_that_failed_is_not_done() {
        let disk = DiskBackend::default();
        let store = disk.open();
        commit_hashed_blocks(&store, 0, 9);
        disk.0.lock().unwrap().broken = true;
        store.persist().expect_err("the disk is gone");
        store
            .persist()
            .expect_err("and the blocks are still not on it");
    }

    /// The block-hash record covers `[h - W, h]`: the block the deepest
    /// rewind the wallet accepts keeps is recorded, the one below it is not.
    /// A rollback drops every hash above the block it keeps in the same
    /// transaction, and a clear drops them all. A hash surviving either would
    /// read as agreement with a chain the tree no longer holds.
    #[test]
    fn the_block_hash_record_keeps_w_and_follows_the_tree_back() {
        let store = LeafStore::open_ephemeral().unwrap();
        let tip = FINALITY_DEPTH_BLOCKS + 5;
        commit_hashed_blocks(&store, 0, tip);
        let floor = tip - FINALITY_DEPTH_BLOCKS;
        for (height, recorded) in [(tip, true), (floor, true), (floor - 1, false)] {
            assert_eq!(
                store.block_hash_at(BlockHeight::from_raw(height)).unwrap(),
                recorded.then(|| recorded_hash(height)),
                "height {height}"
            );
        }

        let keep = tip - 3;
        store.rollback_to_fork(BlockHeight::from_raw(keep)).unwrap();
        assert_eq!(
            store.block_hash_at(BlockHeight::from_raw(keep)).unwrap(),
            Some(recorded_hash(keep)),
            "the kept block stays recorded"
        );
        assert_eq!(
            store
                .block_hash_at(BlockHeight::from_raw(keep + 1))
                .unwrap(),
            None,
            "the rolled-back block is gone"
        );

        store.clear().unwrap();
        assert_eq!(
            store.block_hash_at(BlockHeight::from_raw(keep)).unwrap(),
            None,
            "a cleared store records no chain"
        );
    }

    #[test]
    fn a_snapshot_below_the_sync_tip_is_refused_and_leaves_the_ring_alone() {
        let store = LeafStore::open_ephemeral().unwrap();
        let snapshot = b"a frontier's bytes".as_slice();
        store
            .append_block_with_snapshot(
                &[],
                &[],
                &[],
                BlockHeight::from_raw(100),
                BlockRecord {
                    hash: BlockHash::from_bytes([0x5A; 32]),
                    frontier_snapshot: snapshot,
                },
                &[],
            )
            .unwrap();
        assert_eq!(
            store.frontier_snapshot_span().unwrap(),
            Some((BlockHeight::from_raw(100), BlockHeight::from_raw(100))),
            "the control write must land, or the refusal below proves nothing"
        );

        // A non-monotonic append is tolerated for the freeze clock, so this
        // call would otherwise succeed and insert a row at height 90 —
        // widening the span downward past what the ring's own bound placed.
        let err = store
            .append_block_with_snapshot(
                &[],
                &[],
                &[],
                BlockHeight::from_raw(90),
                BlockRecord {
                    hash: BlockHash::from_bytes([0x5A; 32]),
                    frontier_snapshot: snapshot,
                },
                &[],
            )
            .expect_err("a snapshot below the sync tip is a caller bug");
        assert!(
            matches!(
                err,
                StoreError::SnapshotBelowSyncTip {
                    tip: 90,
                    sync_tip: 100
                }
            ),
            "expected SnapshotBelowSyncTip(tip=90, sync_tip=100), got: {err:?}"
        );
        assert_eq!(
            store.frontier_snapshot_span().unwrap(),
            Some((BlockHeight::from_raw(100), BlockHeight::from_raw(100))),
            "the refusal must leave the ring exactly as it was"
        );

        // The same stale height WITHOUT a snapshot still works: the freeze
        // clock's tolerance is untouched, so this refusal is scoped to the
        // ring rather than narrowing the append contract.
        store
            .append_block_deltas(&[], &[], &[], BlockHeight::from_raw(90))
            .expect("a snapshot-free stale append is still legal");
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(100));
    }

    #[test]
    fn block_deltas_reject_pending_gindex_collision_and_abort() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(&[], &[sample_entry(5, 70)], &[], BlockHeight::from_raw(10))
            .unwrap();
        // Colliding insert rides with a drained append: the whole txn must
        // abort — the drained leaf cannot land either.
        let err = store
            .append_block_deltas(
                &[sample_entry(1, 61)],
                &[sample_entry(5, 99)],
                &[],
                BlockHeight::from_raw(11),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::PendingGindexCollision { gindex: 5 }
        ));
        assert_eq!(store.leaf_count().unwrap(), 0, "aborted txn left no trace");
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(10));
    }

    #[test]
    fn block_deltas_reject_missing_pending_removal_and_abort() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(&[], &[sample_entry(7, 70)], &[], BlockHeight::from_raw(10))
            .unwrap();
        let err = store
            .append_block_deltas(&[], &[], &[Gindex::from_raw(8)], BlockHeight::from_raw(11))
            .unwrap_err();
        assert!(matches!(err, StoreError::PendingRowMissing { gindex: 8 }));
        assert_eq!(
            pending_gindexes(&store),
            vec![7],
            "aborted txn left pending intact"
        );
    }

    #[test]
    fn block_deltas_reject_non_canonical_pending_leaf() {
        let store = LeafStore::open_ephemeral().unwrap();
        let mut bad = sample_entry(2, 70);
        bad.leaf = [0xFFu8; 128];
        let err = store
            .append_block_deltas(
                &[sample_entry(1, 61)],
                &[bad],
                &[],
                BlockHeight::from_raw(10),
            )
            .unwrap_err();
        // batch_index counts drained first, then pending_added.
        assert!(matches!(
            err,
            StoreError::InvalidLeafBytes { batch_index: 1 }
        ));
        assert_eq!(store.leaf_count().unwrap(), 0, "aborted txn left no trace");
    }

    #[test]
    fn block_deltas_all_empty_advance_tip_and_freeze_clock() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(&[], &[], &[], BlockHeight::from_raw(42))
            .unwrap();
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(42));
        assert_eq!(store.leaf_count().unwrap(), 0);
        assert!(pending_gindexes(&store).is_empty());
    }

    #[test]
    fn clear_empties_pending_table() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(&[], &[sample_entry(9, 70)], &[], BlockHeight::from_raw(10))
            .unwrap();
        assert_eq!(pending_gindexes(&store), vec![9]);
        store.clear().unwrap();
        assert!(
            pending_gindexes(&store).is_empty(),
            "stale pending rows would corrupt a from_blocks rebuild"
        );
    }

    #[test]
    fn resume_reads_round_trip_pending_and_drained() {
        // Resume contract: what append_block_deltas wrote is exactly what
        // the two read paths return, field-for-field, in order.
        let store = LeafStore::open_ephemeral().unwrap();
        let drained = [sample_entry(0, 60), sample_entry(1, 61)];
        let pending = [sample_entry(5, 90), sample_entry(3, 80)];
        store
            .append_block_deltas(&drained, &pending, &[], BlockHeight::from_raw(61))
            .unwrap();

        assert_eq!(store.read_drained_entries().unwrap(), drained.to_vec());
        // Pending returns in gindex (key) order regardless of insert order.
        assert_eq!(
            store.read_pending_candidates().unwrap(),
            vec![pending[1], pending[0]]
        );
    }

    #[test]
    fn read_drained_rejects_maturity_regression() {
        // The P7 monotonicity check: a batch persisted out of drain order
        // (a caller bug — the client sorts by (maturity, gindex)) must be
        // rejected at resume, not silently fed to the rollback partition
        // search that assumes sortedness.
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(
                &[sample_entry(0, 70), sample_entry(1, 61)],
                BlockHeight::from_raw(70),
            )
            .unwrap();
        let err = store.read_drained_entries().unwrap_err();
        assert!(matches!(err, StoreError::CorruptMeta(_)));
    }

    #[test]
    fn read_drained_rejects_key_set_asymmetry() {
        // Fault injection (test-only): every production path writes and
        // deletes leaves/leaf_meta in lockstep, so asymmetry can only be
        // store corruption — manufactured here by deleting one meta row
        // directly to prove the detector fires.
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(
                &[sample_entry(0, 60), sample_entry(1, 61)],
                BlockHeight::from_raw(61),
            )
            .unwrap();
        {
            let txn = store.db.begin_write().unwrap();
            {
                let mut meta = txn.open_table(LEAF_META_TABLE).unwrap();
                meta.remove(TreePositionKey::from_raw(1)).unwrap();
            }
            txn.commit().unwrap();
        }
        let err = store.read_drained_entries().unwrap_err();
        assert!(matches!(err, StoreError::CorruptMeta(_)));
    }

    /// `sample_entry` with an explicit creation height (the rollback
    /// two-class partition filters on it).
    fn entry_created_at(gindex: u64, maturity: u64, created: u64) -> LeafEntry {
        let mut entry = sample_entry(gindex, maturity);
        entry.creation_height = BlockHeight::from_raw(created);
        entry
    }

    #[test]
    fn rollback_partitions_two_classes() {
        // Fork at 100. Store state before rollback:
        //   drained: g0 (created 10, matured 70)   — shared prefix, stays
        //            g1 (created 40, matured 101)  — class (b): created on
        //              the shared prefix, drained on the orphaned suffix →
        //              must re-enter pending
        //            g2 (created 101, matured 161) — class (a) drained:
        //              created in an orphaned block → deleted entirely
        //   pending: g3 (created 90, matured 150)  — survives the filter
        //            g4 (created 102, matured 162) — class (a) pending →
        //              deleted
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(
                &[
                    entry_created_at(0, 70, 10),
                    entry_created_at(1, 101, 40),
                    entry_created_at(2, 161, 101),
                ],
                &[entry_created_at(3, 150, 90), entry_created_at(4, 162, 102)],
                &[],
                BlockHeight::from_raw(161),
            )
            .unwrap();

        store.rollback_to_fork(BlockHeight::from_raw(100)).unwrap();

        let drained = store.read_drained_entries().unwrap();
        assert_eq!(drained, vec![entry_created_at(0, 70, 10)]);
        // Pending = {g1 migrated back, g3 untouched}; g2/g4 filtered out.
        assert_eq!(
            store.read_pending_candidates().unwrap(),
            vec![entry_created_at(1, 101, 40), entry_created_at(3, 150, 90)]
        );
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(100));
        assert_eq!(store.leaf_count().unwrap(), 1);
    }

    #[test]
    fn rollback_at_tip_is_clean_noop() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(
                &[entry_created_at(0, 69, 10)],
                &[entry_created_at(1, 150, 60)],
                &[],
                BlockHeight::from_raw(70),
            )
            .unwrap();
        store.rollback_to_fork(BlockHeight::from_raw(70)).unwrap();
        assert_eq!(store.leaf_count().unwrap(), 1);
        assert_eq!(store.read_pending_candidates().unwrap().len(), 1);
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(70));
    }

    #[test]
    fn rollback_above_tip_is_invalid() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&[], BlockHeight::from_raw(50))
            .unwrap();
        let err = store
            .rollback_to_fork(BlockHeight::from_raw(51))
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::InvalidRollback {
                fork_height: 51,
                sync_tip: 50
            }
        ));
    }

    /// Full logical state through every public read path — drained rows,
    /// pending rows, leaf count, sync tip, root, and the first frozen
    /// record. Equality of two snapshots is the abort-leaves-no-trace /
    /// rollback-equals-replay comparator (CT-3a plan §6 P8/P6).
    type Snapshot = (
        Vec<LeafEntry>,
        Vec<LeafEntry>,
        u64,
        BlockHeight,
        [u8; 32],
        Option<FrozenSegmentRecord>,
    );

    fn logical_snapshot(store: &LeafStore) -> Snapshot {
        let count = store.leaf_count().unwrap();
        (
            store.read_drained_entries().unwrap(),
            store.read_pending_candidates().unwrap(),
            count,
            store.sync_tip_height().unwrap(),
            store.root_at_count(count).unwrap(),
            store.frozen_segment(SegmentId(0)).unwrap(),
        )
    }

    #[test]
    fn rollback_lands_on_first_of_equal_maturity_run() {
        // F7: drained rows 1..=3 share maturity 101 (a multi-leaf drain
        // bucket — Tier A never produces this, one coinbase per block).
        // The partition for fork 100 must land on the FIRST of the run;
        // landing anywhere inside it would leave rows with maturity > fork
        // in the tree.
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(
                &[
                    entry_created_at(0, 50, 0),
                    entry_created_at(1, 101, 20),
                    entry_created_at(2, 101, 30),
                    entry_created_at(3, 101, 40),
                    entry_created_at(4, 120, 44),
                ],
                &[],
                &[],
                BlockHeight::from_raw(120),
            )
            .unwrap();
        store.rollback_to_fork(BlockHeight::from_raw(100)).unwrap();
        assert_eq!(store.leaf_count().unwrap(), 1, "cut at first of the run");
        assert_eq!(
            store.read_drained_entries().unwrap(),
            vec![entry_created_at(0, 50, 0)]
        );
        // The whole run (created on the shared prefix) re-enters pending.
        assert_eq!(
            store
                .read_pending_candidates()
                .unwrap()
                .iter()
                .map(|e| e.gindex.to_raw())
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
    }

    #[test]
    fn rollback_to_genesis_migrates_and_filters() {
        // fork == 0 ⇒ partition at 0 (every maturity > 0): the whole tree
        // truncates, all drained rows migrate, and only creation_height == 0
        // outputs (the genesis block's own) survive the filter.
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(
                &[entry_created_at(0, 60, 0), entry_created_at(1, 65, 5)],
                &[],
                &[],
                BlockHeight::from_raw(65),
            )
            .unwrap();
        store.rollback_to_fork(BlockHeight::from_raw(0)).unwrap();
        assert_eq!(store.leaf_count().unwrap(), 0);
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(0));
        assert_eq!(
            store.read_pending_candidates().unwrap(),
            vec![entry_created_at(0, 60, 0)]
        );
    }

    #[test]
    fn rollback_on_empty_store_is_noop() {
        // Also pins the sync_tip empty-vs-height-0 semantics (§6 verify-at-
        // impl): a fresh store reports tip 0 — indistinguishable from
        // "synced through height 0" — and that overload is harmless here:
        // fork 0 ≤ tip 0 passes validation and every step degenerates to a
        // no-op on empty tables.
        let store = LeafStore::open_ephemeral().unwrap();
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(0));
        store.rollback_to_fork(BlockHeight::from_raw(0)).unwrap();
        assert_eq!(store.leaf_count().unwrap(), 0);
        assert!(store.read_pending_candidates().unwrap().is_empty());
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(0));
    }

    #[test]
    fn rollback_without_truncation_still_filters_pending() {
        // partition == leaf_count (no drained row matured past the fork):
        // nothing truncates or migrates, but the creation_height filter
        // still runs — a pending output created in an orphaned block must
        // not survive just because the drained tree was untouched.
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(
                &[entry_created_at(0, 50, 0)],
                &[entry_created_at(1, 140, 80), entry_created_at(2, 130, 20)],
                &[],
                BlockHeight::from_raw(100),
            )
            .unwrap();
        store.rollback_to_fork(BlockHeight::from_raw(70)).unwrap();
        assert_eq!(store.leaf_count().unwrap(), 1, "no truncation");
        assert_eq!(
            store.read_pending_candidates().unwrap(),
            vec![entry_created_at(2, 130, 20)],
            "orphaned-creation pending row filtered, prefix row kept"
        );
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(70));
    }

    #[test]
    fn rollback_below_pruned_frontier_rejects_without_panic() {
        // P1: prune segment 0, then ask for a fork below the frontier. The
        // partition search must probe only the present suffix (a naive
        // position-probing search would None-probe a hole and panic) and
        // reject with TruncatedIntoPrunedRange before any write.
        let store = LeafStore::open_ephemeral().unwrap();
        let e = u64::try_from(leaves_per_segment()).expect("segment size fits u64");
        let mut entries: Vec<LeafEntry> = (0..e).map(|i| entry_created_at(i, 50, 10)).collect();
        entries.push(entry_created_at(e, 5_000, 4_000));
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        assert!(
            store.frozen_segment(SegmentId(0)).unwrap().is_some(),
            "segment 0 must be frozen for the prune to bite"
        );
        store.prune_frozen(&[]).unwrap();

        let err = store
            .rollback_to_fork(BlockHeight::from_raw(40))
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::TruncatedIntoPrunedRange { pos } if pos == e
        ));
        // Error-before-write: the store is untouched.
        assert_eq!(store.leaf_count().unwrap(), e + 1);
        assert_eq!(
            store.sync_tip_height().unwrap(),
            BlockHeight::from_raw(10_000)
        );
    }

    #[test]
    fn rollback_across_frozen_segment_drops_freeze_rows() {
        // F9: a rollback truncating through a frozen-but-unpruned segment
        // must drop its freeze record and rewind the freeze cursor —
        // otherwise a post-rollback resume recomposes the root against a
        // stale R_k.
        let store = LeafStore::open_ephemeral().unwrap();
        let e = u64::try_from(leaves_per_segment()).expect("segment size fits u64");
        let entries: Vec<LeafEntry> = (0..e).map(|i| entry_created_at(i, 100, 10)).collect();
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        assert!(store.frozen_segment(SegmentId(0)).unwrap().is_some());

        store.rollback_to_fork(BlockHeight::from_raw(50)).unwrap();
        assert!(
            store.frozen_segment(SegmentId(0)).unwrap().is_none(),
            "freeze record rolled back with its segment"
        );
        assert_eq!(store.leaf_count().unwrap(), 0);
        assert_eq!(
            store.read_pending_candidates().unwrap().len(),
            usize::try_from(e).expect("fits usize"),
            "shared-prefix rows all migrate"
        );
        // Cursor rewind, observed through the production freeze path:
        // re-draining a full segment must freeze it again. A stale cursor
        // would skip segment 0 silently.
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        assert!(store.frozen_segment(SegmentId(0)).unwrap().is_some());
    }

    #[test]
    fn verify_frozen_tail_rejects_corrupt_r_k() {
        // Build the frozen row through the real freeze path; only the final
        // row mutation is test-only corruption of the persisted metadata.
        let store = LeafStore::open_ephemeral().unwrap();
        let e = u64::try_from(leaves_per_segment()).expect("segment size fits u64");
        let entries: Vec<LeafEntry> = (0..e).map(|i| entry_created_at(i, 50, 0)).collect();
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        let mut record = store
            .frozen_segment(SegmentId(0))
            .unwrap()
            .expect("segment 0 frozen");
        record.r_k[0] ^= 1;
        let txn = store.db.begin_write().unwrap();
        {
            let mut frozen = txn.open_table(FROZEN_SEGMENTS_TABLE).unwrap();
            frozen
                .insert(SegmentId(0), &encode_frozen_segment(&record))
                .unwrap();
        }
        txn.commit().unwrap();

        let err = store.verify_frozen_tail().unwrap_err();
        assert!(matches!(
            err,
            StoreError::FrozenSegmentRkMismatch {
                segment: SegmentId(0),
                ..
            }
        ));
    }

    #[test]
    fn verify_frozen_tail_rejects_missing_cursor_row() {
        // Build cursor + row through the real freeze path, then remove just
        // the row. A cursor claiming segment 0 is frozen with no row is
        // corruption, not a clean "nothing to verify" state.
        let store = LeafStore::open_ephemeral().unwrap();
        let e = u64::try_from(leaves_per_segment()).expect("segment size fits u64");
        let entries: Vec<LeafEntry> = (0..e).map(|i| entry_created_at(i, 50, 0)).collect();
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        assert!(store.frozen_segment(SegmentId(0)).unwrap().is_some());
        let txn = store.db.begin_write().unwrap();
        {
            let mut frozen = txn.open_table(FROZEN_SEGMENTS_TABLE).unwrap();
            drop(frozen.remove(SegmentId(0)).unwrap());
        }
        txn.commit().unwrap();

        let err = store.verify_frozen_tail().unwrap_err();
        assert!(matches!(
            err,
            StoreError::FrozenSegmentRecordMissing {
                segment: SegmentId(0)
            }
        ));
    }

    #[test]
    fn failed_block_deltas_leave_logical_state_identical() {
        // P8: a delta whose drained append is valid but whose pending
        // insert is non-canonical aborts the whole txn. The snapshot
        // comparison over every public read path turns "atomicity is
        // structural" into a checked property.
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_block_deltas(
                &[entry_created_at(0, 50, 0)],
                &[entry_created_at(5, 140, 80)],
                &[],
                BlockHeight::from_raw(90),
            )
            .unwrap();
        let before = logical_snapshot(&store);

        let mut bad = entry_created_at(6, 150, 91);
        bad.leaf = [0xFFu8; 128];
        let err = store
            .append_block_deltas(
                &[entry_created_at(1, 95, 35)],
                &[bad],
                &[Gindex::from_raw(5)],
                BlockHeight::from_raw(95),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::InvalidLeafBytes { batch_index: 1 }
        ));
        assert_eq!(
            logical_snapshot(&store),
            before,
            "aborted txn must leave no trace in any table"
        );
    }

    fn random_canonical_leaf(rng: &mut ChaCha20Rng) -> [u8; 128] {
        let mut leaf = [0u8; 128];
        for chunk in leaf.chunks_mut(32) {
            let repr = <Selene as Ciphersuite>::F::random(&mut *rng).to_repr();
            chunk.copy_from_slice(repr.as_ref());
        }
        leaf
    }

    fn random_entry(rng: &mut ChaCha20Rng, gindex: u64, maturity: u64, creation: u64) -> LeafEntry {
        let mut output_key = [0u8; 32];
        rng.fill_bytes(&mut output_key);
        let mut cm = [0u8; 32];
        rng.fill_bytes(&mut cm);
        let mut commitment = [0u8; 32];
        rng.fill_bytes(&mut commitment);
        let target = match rng.next_u32() % 3 {
            0 => TargetKind::TaggedKey,
            1 => TargetKind::Key,
            _ => TargetKind::Other,
        };
        LeafEntry {
            gindex: Gindex::from_raw(gindex),
            maturity: BlockHeight::from_raw(maturity),
            creation_height: BlockHeight::from_raw(creation),
            leaf: random_canonical_leaf(rng),
            identity: OutputIdentity {
                output_key: crate::types::OneTimePubkey::from_bytes(output_key),
                commitment: Some(crate::types::CommitmentBytes::from_bytes(commitment)),
                cm,
                target,
            },
        }
    }

    #[test]
    fn random_entries_round_trip_meta_and_pending_codecs() {
        // Deterministic codec property test (rand_chacha, no new deps):
        // decode∘encode is identity for leaf_meta and pending rows across
        // random entries covering every TargetKind variant. Leaf bytes are
        // genuine random Selene field elements, not masked bytes, so the
        // canonical re-check in decode_pending runs on representative input.
        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        for i in 0..64u64 {
            let creation = u64::from(rng.next_u32());
            let gindex = u64::from(rng.next_u32());
            let maturity = creation.saturating_add(u64::from(rng.next_u32() % 1_000_000));
            let entry = random_entry(&mut rng, gindex, maturity, creation);
            let meta = encode_leaf_meta(&entry);
            let stored = decode_stored_leaf_meta(&meta).unwrap();
            assert_eq!(stored.gindex, entry.gindex, "iteration {i}");
            assert_eq!(stored.maturity, entry.maturity);
            assert_eq!(stored.creation_height, entry.creation_height);
            assert_eq!(stored.identity, entry.identity);
            assert_eq!(decode_pending(&encode_pending(&entry)).unwrap(), entry);
        }
    }

    #[test]
    fn rollback_equals_prefix_replay_property() {
        // P6: derive, don't fabricate. A random block sequence is driven
        // through append_block_deltas (which enforces drain-order maturity
        // monotonicity and gindex disjointness by construction); rolling
        // back must equal replaying the prefix through the same write API.
        // The 150_000 lock class never drains inside the window — the
        // direct pending-table comparison covers rows no drain-order or
        // root assertion would ever touch (rider 1).
        struct SimBlock {
            height: u64,
            drained: Vec<LeafEntry>,
            added: Vec<LeafEntry>,
            removed: Vec<Gindex>,
        }

        fn replay_prefix(blocks: &[SimBlock], fork: u64) -> LeafStore {
            let store = LeafStore::open_ephemeral().unwrap();
            for b in blocks.iter().filter(|b| b.height <= fork) {
                store
                    .append_block_deltas(
                        &b.drained,
                        &b.added,
                        &b.removed,
                        BlockHeight::from_raw(b.height),
                    )
                    .unwrap();
            }
            store
        }

        fn assert_disjoint(store: &LeafStore) {
            let drained: std::collections::BTreeSet<u64> = store
                .read_drained_entries()
                .unwrap()
                .iter()
                .map(|e| e.gindex.to_raw())
                .collect();
            let pending: std::collections::BTreeSet<u64> = store
                .read_pending_candidates()
                .unwrap()
                .iter()
                .map(|e| e.gindex.to_raw())
                .collect();
            assert!(drained.is_disjoint(&pending));
        }

        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let locks = [10u64, 60, 200, 150_000];
        let store = LeafStore::open_ephemeral().unwrap();
        let mut live_pending: std::collections::BTreeMap<u64, LeafEntry> =
            std::collections::BTreeMap::new();
        let mut next_gindex = 0u64;
        let mut blocks = Vec::new();
        for height in 1..=80u64 {
            let mut added = Vec::new();
            for _ in 0..(rng.next_u32() % 3) {
                let lock = locks[(rng.next_u32() as usize) % locks.len()];
                let entry = random_entry(&mut rng, next_gindex, height + lock, height);
                next_gindex += 1;
                live_pending.insert(entry.gindex.to_raw(), entry);
                added.push(entry);
            }
            // Production drain convention (CT-2 KAT, owned by
            // `CurveTreeClient::drained_through`): the block at height H
            // drains rows with maturity == H - 1 (inclusive cutoff H - 1).
            // The fixture used to drain maturity == H, which diverged from
            // the pinned mapping at exactly a fork boundary — invisible
            // until a random pattern put a maturity on a fork height.
            let due: Vec<u64> = live_pending
                .values()
                .filter(|e| e.maturity.to_raw() + 1 == height)
                .map(|e| e.gindex.to_raw())
                .collect();
            let drained: Vec<LeafEntry> = due
                .iter()
                .map(|g| live_pending.remove(g).expect("due row is live"))
                .collect();
            let removed: Vec<Gindex> = drained.iter().map(|e| e.gindex).collect();
            store
                .append_block_deltas(&drained, &added, &removed, BlockHeight::from_raw(height))
                .unwrap();
            blocks.push(SimBlock {
                height,
                drained,
                added,
                removed,
            });
        }
        assert!(
            store.leaf_count().unwrap() > 0,
            "fixture must actually drain"
        );
        assert_disjoint(&store);

        // First rollback, then a second deeper one on the same store —
        // sequential reorgs compose.
        for fork in [55u64, 21] {
            store.rollback_to_fork(BlockHeight::from_raw(fork)).unwrap();
            let fresh = replay_prefix(&blocks, fork);
            let a = logical_snapshot(&store);
            let b = logical_snapshot(&fresh);
            if a != b {
                // Set-level diff: a raw Snapshot assert is unreadable.
                let g = |v: &[LeafEntry]| v.iter().map(|e| e.gindex.to_raw()).collect::<Vec<_>>();
                eprintln!("fork={fork}");
                eprintln!("drained rollback={:?} replay={:?}", g(&a.0), g(&b.0));
                eprintln!("pending rollback={:?} replay={:?}", g(&a.1), g(&b.1));
                eprintln!("count {} vs {}, tip {:?} vs {:?}", a.2, b.2, a.3, b.3);
            }
            assert_eq!(a, b, "rollback to {fork} must equal prefix replay");
            assert_disjoint(&store);
        }
    }

    #[test]
    fn decode_leaf_meta_rejects_invalid_commitment_tag() {
        let mut buf = encode_leaf_meta(&sample_entry(0, 0));
        buf[48] = 2;
        let err = decode_stored_leaf_meta(&buf).unwrap_err();
        assert!(matches!(err, StoreError::CorruptMeta(_)));
    }

    #[test]
    fn decode_leaf_meta_refuses_a_row_without_a_commitment() {
        // A leaf always has a commitment, so a row without one is corrupt:
        // refused at the codec, never handed to a reader that would expect
        // it (the spend's leaf read reads closed chunks' rows too).
        let mut buf = encode_leaf_meta(&sample_entry(0, 0));
        buf[48] = 0;
        let err = decode_stored_leaf_meta(&buf).unwrap_err();
        assert!(matches!(
            err,
            StoreError::CorruptMeta("a leaf row has no commitment")
        ));
    }

    #[test]
    fn append_and_truncate_round_trip() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(
                &[sample_entry(0, 0), sample_entry(1, 0)],
                BlockHeight::from_raw(1),
            )
            .unwrap();
        assert_eq!(store.leaf_count().unwrap(), 2);
        store
            .truncate_from_tree_position(TreePosition::from_raw(1))
            .unwrap();
        assert_eq!(store.leaf_count().unwrap(), 1);
    }

    #[test]
    fn pin_and_prune_smoke() {
        let store = LeafStore::open_ephemeral().unwrap();
        assert_eq!(
            store.pin_segment_for_serving(SegmentId(0)).unwrap(),
            SegmentPin::PinnedNotYetFrozen,
            "a bonded shard is pinned before it freezes, so no prune can slip \
             between the freeze and a re-pin"
        );
        store.prune_frozen(&[]).unwrap();
    }

    /// A full segment of *distinct* canonical leaves — uniform bytes would
    /// let a stride/offset bug in the serving read still hash to the right
    /// `R_k`, so the fixture varies the first scalar lane per leaf.
    fn distinct_segment_entries() -> Vec<LeafEntry> {
        (0..leaves_per_segment())
            .map(|i| {
                let gindex = u64::try_from(i).expect("index fits u64");
                let mut entry = sample_entry(gindex, 0);
                entry.leaf[..8].copy_from_slice(&(gindex + 1).to_le_bytes());
                entry
            })
            .collect()
    }

    /// Drain a segment body the way the serving loop does — in chunks far
    /// smaller than a segment, so the assertions run against the
    /// multi-chunk path rather than a single lucky read — and check that
    /// the length declared before the first read is the length delivered.
    fn serve_body(store: &Arc<LeafStore>, id: SegmentId) -> Vec<u8> {
        let mut body = store
            .open_frozen_segment_body(id)
            .expect("open body")
            .expect("segment is frozen");
        let declared = body.remaining_bytes();
        let mut out = Vec::new();
        while let Some(chunk) = body.next_chunk(4096).expect("chunk") {
            out.extend_from_slice(&chunk);
        }
        assert_eq!(
            out.len(),
            declared,
            "the segment length is declared before any leaf is read; the body must match it"
        );
        out
    }

    #[test]
    fn serving_read_is_frozen_only_and_matches_the_committed_r_k() {
        let store = Arc::new(LeafStore::open_ephemeral().unwrap());
        // Unfrozen segment: refuse with None — no committed R_k, nothing
        // coherent to serve.
        assert!(store
            .open_frozen_segment_body(SegmentId(0))
            .unwrap()
            .is_none());

        store
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        let body = serve_body(&store, SegmentId(0));
        assert_eq!(body.len(), leaves_per_segment() * LEAF_BYTES);

        // The axis the serving path lives on: recomputing R_k from the
        // *served* bytes must reproduce the committed record — exactly the
        // check a witness runs on the far side of the rendezvous, chunking
        // flat wire bytes back into leaves as the witness must.
        let leaves: Vec<[u8; LEAF_BYTES]> = body
            .chunks_exact(LEAF_BYTES)
            .map(|c| c.try_into().expect("leaf-sized chunk"))
            .collect();
        let recomputed = crate::store::ops::recompute_segment_r_k(&leaves).unwrap();
        let record = store.frozen_segment(SegmentId(0)).unwrap().unwrap();
        assert_eq!(recomputed, record.r_k);
    }

    /// A segment's worth of entries **created above** `created`, so a rollback
    /// below it genuinely truncates them.
    ///
    /// `distinct_segment_entries` cannot be used for a rollback test:
    /// `sample_entry` derives `creation_height = maturity - 60`, so those
    /// leaves are created at height 0 and *survive* every rollback. A test
    /// built on them reports "the pin was not dropped" and looks like a defect
    /// in the store rather than in the fixture — which is exactly what it did
    /// on first run here.
    fn segment_entries_created_at(created: u64) -> Vec<LeafEntry> {
        (0..leaves_per_segment())
            .map(|i| {
                let gindex = u64::try_from(i).expect("index fits u64");
                let mut entry = sample_entry(gindex, created + 60);
                entry.creation_height = BlockHeight::from_raw(created);
                entry.leaf[..8].copy_from_slice(&(gindex + 1).to_le_bytes());
                entry
            })
            .collect()
    }

    /// The leak §9.7 item 5 prices, and its close: a released pin lets the
    /// prune reclaim the bytes, and an un-released one does not.
    #[test]
    fn releasing_a_pin_lets_the_prune_reclaim_the_segment() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        store.pin_serve_set(&[0]).unwrap();
        assert_eq!(store.pinned_shard_ids().unwrap(), vec![0]);

        // Pinned: the prune must leave the bytes alone.
        store.prune_frozen(&[]).unwrap();
        assert_eq!(
            store.pin_serve_set(&[0]).unwrap(),
            vec![(0, SegmentPin::PinnedServable)],
            "a pinned segment survives the prune",
        );

        // Released: the same prune now reclaims it, which is the whole point.
        assert_eq!(store.release_pins(&[0]).unwrap(), 1);
        assert!(store.pinned_shard_ids().unwrap().is_empty());
        store.prune_frozen(&[]).unwrap();
        assert_eq!(
            store.pin_serve_set(&[0]).unwrap(),
            vec![(0, SegmentPin::AlreadyPruned)],
            "with the pin gone the prune reclaimed the leaf bytes — the disk the \
             persona is no longer obligated to hold",
        );
    }

    /// Releasing what was never pinned is a no-op, not a failure: the caller
    /// re-computes its release set every refresh and must not have to remember
    /// what it already released.
    #[test]
    fn releasing_an_unpinned_shard_is_idempotent() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        assert_eq!(store.release_pins(&[0]).unwrap(), 0);
        store.pin_serve_set(&[0]).unwrap();
        assert_eq!(store.release_pins(&[0]).unwrap(), 1);
        assert_eq!(store.release_pins(&[0]).unwrap(), 0);
    }

    /// `pinned_shard_ids` is what makes a *previous session's* pin visible —
    /// the cross-restart half of the leak. A refresh that only knew the current
    /// record could never learn about it.
    #[test]
    fn pinned_shard_ids_reports_what_no_current_record_would_mention() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        store.pin_serve_set(&[0, 1]).unwrap();
        let mut pinned = store.pinned_shard_ids().unwrap();
        pinned.sort_unstable();
        assert_eq!(pinned, vec![0, 1]);

        // A later record owes only shard 1; shard 0 is retained on the strength
        // of a record nobody holds any more.
        store.pin_serve_set(&[1]).unwrap();
        let mut still = store.pinned_shard_ids().unwrap();
        still.sort_unstable();
        assert_eq!(
            still,
            vec![0, 1],
            "pinning a narrower set does not release the difference — that is the \
             leak, and why release is an explicit verb",
        );
    }

    /// The link `Staleness::PinsDropped` rests on, and the one nothing walked:
    /// a **real** rollback deletes the pin rows, and `members_missing_pins`
    /// sees it.
    ///
    /// Both halves existed and were tested separately — `rollback_to_fork` has
    /// its own tests, `members_missing_pins` has its own — while the claim
    /// joining them lived only in a doc comment ("Pins are cleared by
    /// `truncate_from_tree_position` (and so by `rollback_to_fork`) at and
    /// above the truncation point"). A serving host's dropped-pin tripwire is
    /// built on that sentence: if a rollback silently left the rows in place,
    /// `members_missing_pins` would report nothing, the tripwire would read
    /// healthy, and the wallet's own `prune_frozen` would be free to remove
    /// bonded bytes — §9.6 item 4's slash, reached through a check that passed.
    #[test]
    fn a_rollback_drops_the_pins_the_staleness_tripwire_reads() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(
                &segment_entries_created_at(940),
                BlockHeight::from_raw(10_000),
            )
            .unwrap();

        // Segment 0 is frozen and pinned; the tripwire sees nothing missing.
        assert_eq!(
            store.pin_serve_set(&[0]).unwrap(),
            vec![(0, SegmentPin::PinnedServable)],
        );
        assert!(
            store.members_missing_pins(&[0]).unwrap().is_empty(),
            "a freshly pinned member is not missing its pin",
        );

        // A chain reorg takes the tree back below the leaves' creation height.
        store.rollback_to_fork(BlockHeight::from_raw(500)).unwrap();

        assert_eq!(
            store.members_missing_pins(&[0]).unwrap(),
            vec![0],
            "the rollback deleted the pin row, and the tripwire's reading is what \
             must show it — the doc comment claiming this is now walked",
        );
    }

    /// The recovery half of the same story, and the reason
    /// `Staleness::PinsDropped` is an `Episode` rather than a latch: re-pinning
    /// after the rollback restores the row, so the condition genuinely ends.
    ///
    /// This is what separates it from `already_pruned` — bytes that are gone
    /// stay gone, and that one is the board's only irreversible entry.
    #[test]
    fn re_pinning_after_a_rollback_clears_the_dropped_pin() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(
                &segment_entries_created_at(940),
                BlockHeight::from_raw(10_000),
            )
            .unwrap();
        store.pin_serve_set(&[0]).unwrap();
        store.rollback_to_fork(BlockHeight::from_raw(500)).unwrap();
        assert_eq!(store.members_missing_pins(&[0]).unwrap(), vec![0]);

        // Re-ingest past the fork and re-pin, exactly as the serving host's
        // unconditional refresh does.
        store
            .append_drained(
                &segment_entries_created_at(940),
                BlockHeight::from_raw(10_000),
            )
            .unwrap();
        store.pin_serve_set(&[0]).unwrap();
        assert!(
            store.members_missing_pins(&[0]).unwrap().is_empty(),
            "a refresh that runs again re-pins: the condition is recoverable, which \
             is why it is an Episode and not a latch",
        );
    }

    #[test]
    fn pin_serve_set_reports_each_member_and_refuses_an_unrepresentable_id() {
        // A whole serve-set in one call: a frozen member, a member bonded
        // before its segment froze, and a pruned one. All three are
        // *reported* — the store states facts, and the serving host decides
        // which of them is disqualifying.
        let store = Arc::new(LeafStore::open_ephemeral().unwrap());
        store
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        assert_eq!(
            store.pin_serve_set(&[0, 1]).unwrap(),
            vec![
                (0, SegmentPin::PinnedServable),
                (1, SegmentPin::PinnedNotYetFrozen)
            ],
            "outcomes come back paired with their shard ids, in caller order"
        );

        let pruned = Arc::new(LeafStore::open_ephemeral().unwrap());
        pruned
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        pruned.prune_frozen(&[]).unwrap();
        assert_eq!(
            pruned.pin_serve_set(&[0]).unwrap(),
            vec![(0, SegmentPin::AlreadyPruned)],
            "a pruned member is a reported state, not a store-level error"
        );

        // An id outside SegmentId space cannot name a segment in any store,
        // so it is a construction bug — and it is refused *before* any pin
        // runs, so a bad set cannot leave the store half-pinned.
        let refused = Arc::new(LeafStore::open_ephemeral().unwrap());
        refused
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        let bad = u64::from(u32::MAX) + 1;
        assert!(matches!(
            refused.pin_serve_set(&[0, bad]),
            Err(StoreError::UnrepresentableShardId { shard_id }) if shard_id == bad
        ));
        // Segment 0 is valid and came first: if the loop had pinned as it
        // walked, this prune would spare it. It does not.
        refused.prune_frozen(&[]).unwrap();
        assert!(
            matches!(
                refused.open_frozen_segment_body(SegmentId(0)),
                Err(StoreError::FrozenSegmentPruned { id: SegmentId(0) })
            ),
            "the valid member of a refused set must not have been pinned"
        );
    }

    /// The freeze-prefix cursor getter, bound to the frozen-segments table
    /// at every step — the composed check that turns the prefix invariant
    /// ("the frozen set is exactly `[0, k)`") from prose into a tested
    /// property. Covers: 0 on a fresh store; advance across a segment
    /// boundary on the ingest path; advance through the public
    /// [`LeafStore::maybe_freeze_segments`] wrapper.
    #[test]
    fn next_freeze_seg_is_the_prefix_and_the_table_agrees() {
        let store = LeafStore::open_ephemeral().unwrap();
        assert_eq!(store.next_freeze_seg().unwrap(), 0);
        assert!(store.frozen_segment(SegmentId(0)).unwrap().is_none());

        // Segment 0 full and buried, one tail row into segment 1: the
        // ingest path freezes exactly the completed, buried prefix.
        let e = leaves_per_segment() as u64;
        let mut entries = distinct_segment_entries();
        entries.push(sample_entry(e, 5_000));
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        assert_eq!(store.next_freeze_seg().unwrap(), 1);
        assert!(store.frozen_segment(SegmentId(0)).unwrap().is_some());
        assert!(store.frozen_segment(SegmentId(1)).unwrap().is_none());

        // Segment 1 completes and is buried: the cursor crosses the
        // boundary and the table crosses with it.
        let more: Vec<LeafEntry> = (e + 1..2 * e).map(|g| sample_entry(g, 5_000)).collect();
        store
            .append_drained(&more, BlockHeight::from_raw(20_000))
            .unwrap();
        assert_eq!(store.next_freeze_seg().unwrap(), 2);
        assert!(store.frozen_segment(SegmentId(1)).unwrap().is_some());
        assert!(store.frozen_segment(SegmentId(2)).unwrap().is_none());

        // Segment 2 completes but is NOT yet buried (recent maturity):
        // the cursor must not advance on completion alone…
        let tail: Vec<LeafEntry> = (2 * e..3 * e).map(|g| sample_entry(g, 19_900)).collect();
        store
            .append_drained(&tail, BlockHeight::from_raw(20_000))
            .unwrap();
        assert_eq!(store.next_freeze_seg().unwrap(), 2);
        assert!(store.frozen_segment(SegmentId(2)).unwrap().is_none());

        // …and advances through the public wrapper once burial is deep
        // enough, table agreeing at the new boundary.
        store
            .maybe_freeze_segments(BlockHeight::from_raw(30_000))
            .unwrap();
        assert_eq!(store.next_freeze_seg().unwrap(), 3);
        assert!(store.frozen_segment(SegmentId(2)).unwrap().is_some());
        assert!(store.frozen_segment(SegmentId(3)).unwrap().is_none());
    }

    /// A store opened on a file holds the captures its table holds
    /// (`CA-7`): the held set is loaded at open, so a resumed wallet's spend
    /// reads no capture row.
    #[test]
    fn a_reopened_store_holds_its_table_captures() {
        let width = |layer| super::super::held::captured_body_width(layer);
        let rows = vec![
            (
                37,
                vec![CapturedChunk {
                    layer: 0,
                    bytes: vec![1u8; width(0)],
                }],
            ),
            (
                683,
                vec![
                    CapturedChunk {
                        layer: 0,
                        bytes: vec![2u8; width(0)],
                    },
                    CapturedChunk {
                        layer: 1,
                        bytes: vec![3u8; width(1)],
                    },
                ],
            ),
        ];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.redb");
        {
            let store = LeafStore::open(&path).unwrap();
            let keyed: Vec<_> = rows
                .iter()
                .map(|(end_leaf, chunks)| (TreePosition::from_raw(*end_leaf), chunks.clone()))
                .collect();
            store.merge_captured_chunk_rows(&keyed).unwrap();
            assert_eq!(store.held_rows_for_test(), rows);
        }
        let reopened = LeafStore::open(&path).unwrap();
        assert_eq!(reopened.held_rows_for_test(), rows);
        assert_eq!(reopened.capture_rows_for_test(), rows);
    }

    /// A release deletes exactly the named layers, drops a row once it is
    /// empty, ignores what is not there, and the held set and a reopened
    /// store agree with the table after it (`CA-7`).
    #[test]
    fn a_release_deletes_the_named_layers_and_an_emptied_row() {
        let width = |layer| super::super::held::captured_body_width(layer);
        let chunk = |layer, fill| CapturedChunk {
            layer,
            bytes: vec![fill; width(layer)],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.redb");
        {
            let store = LeafStore::open(&path).unwrap();
            store
                .merge_captured_chunk_rows(&[
                    (TreePosition::from_raw(37), vec![chunk(0, 1)]),
                    (TreePosition::from_raw(683), vec![chunk(0, 2), chunk(1, 3)]),
                ])
                .unwrap();
            let deleted = store
                .release_captured_layers(&[
                    // Layer 0 of a two-layer row: the row stays.
                    (TreePosition::from_raw(683), vec![0]),
                    // The only layer: the row goes.
                    (TreePosition::from_raw(37), vec![0]),
                    // Nothing held here, at either key.
                    (TreePosition::from_raw(721), vec![0]),
                    (TreePosition::from_raw(683), vec![2]),
                ])
                .unwrap();
            assert_eq!(deleted, 2, "two bodies were held under the named layers");
            let left = vec![(683, vec![chunk(1, 3)])];
            assert_eq!(store.capture_rows_for_test(), left);
            assert_eq!(store.held_rows_for_test(), left);
            assert_eq!(
                store
                    .release_captured_layers(&[(TreePosition::from_raw(683), vec![0])])
                    .unwrap(),
                0,
                "a release offered twice deletes once"
            );
        }
        let reopened = LeafStore::open(&path).unwrap();
        let left = vec![(683, vec![chunk(1, 3)])];
        assert_eq!(reopened.capture_rows_for_test(), left);
        assert_eq!(reopened.held_rows_for_test(), left);
    }

    /// The cursor is persisted state, not session state: it survives a
    /// close/reopen unchanged.
    #[test]
    fn next_freeze_seg_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.redb");
        {
            let store = LeafStore::open(&path).unwrap();
            store
                .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
                .unwrap();
            assert_eq!(store.next_freeze_seg().unwrap(), 1);
        }
        let reopened = LeafStore::open(&path).unwrap();
        assert_eq!(reopened.next_freeze_seg().unwrap(), 1);
        assert!(reopened.frozen_segment(SegmentId(0)).unwrap().is_some());
    }

    /// The rollback path recomputes the cursor, and the getter reports the
    /// recomputation — with the table agreeing on the shrunken prefix.
    /// This is the direction where a stale summary would silently omit
    /// owed shards, so the agreement assertion matters most here.
    #[test]
    fn next_freeze_seg_agrees_after_rollback_recompute() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(
                &segment_entries_created_at(940),
                BlockHeight::from_raw(10_000),
            )
            .unwrap();
        assert_eq!(store.next_freeze_seg().unwrap(), 1);

        store.rollback_to_fork(BlockHeight::from_raw(500)).unwrap();
        assert_eq!(
            store.next_freeze_seg().unwrap(),
            0,
            "the truncate path recomputed the cursor below the fork"
        );
        assert!(
            store.frozen_segment(SegmentId(0)).unwrap().is_none(),
            "and the table shrank with it — cursor and table stay one fact"
        );
    }

    /// A persisted cursor above the representable `SegmentId` space is
    /// reported as corruption, not returned as an obligation — with the
    /// negative control at the exact boundary: `u32::MAX + 1` (every `u32`
    /// id frozen) is the largest value a real table could correspond to
    /// and must still be returned, or the check would be refusing a legal
    /// state rather than detecting an illegal one.
    #[test]
    fn next_freeze_seg_reports_a_cursor_beyond_segment_id_space_as_corrupt() {
        let store = LeafStore::open_ephemeral().unwrap();

        let plant = |value: u64| {
            let txn = store.db.begin_write().unwrap();
            {
                let mut meta = txn.open_table(META_TABLE).unwrap();
                meta.insert(META_NEXT_FREEZE_SEG, &value).unwrap();
            }
            txn.commit().unwrap();
        };

        // Boundary: representable, returned.
        plant(u64::from(u32::MAX) + 1);
        assert_eq!(store.next_freeze_seg().unwrap(), u64::from(u32::MAX) + 1);

        // One past it: no u32-keyed frozen table can agree with this
        // cursor, so the getter must surface corruption instead of
        // handing the serve-set derivation an impossible obligation.
        plant(u64::from(u32::MAX) + 2);
        assert!(matches!(
            store.next_freeze_seg(),
            Err(StoreError::CorruptMeta(_))
        ));
    }

    /// The prune-disabled posture flag: false by default, one-way,
    /// idempotent to redeclare, persisted across reopen.
    #[test]
    fn prune_disabled_defaults_false_and_the_declaration_persists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.redb");
        {
            let store = LeafStore::open(&path).unwrap();
            assert!(!store.prune_disabled().unwrap());
            // The declaring call reports what it found — the loss detector
            // for the refresh that re-declares every tick.
            assert_eq!(
                store.set_prune_disabled().unwrap(),
                PostureDeclaration::NewlyDeclared,
                "the first declaration wrote the flag"
            );
            assert!(store.prune_disabled().unwrap());
            // Idempotent redeclare — the pinner sets it on every refresh.
            assert_eq!(
                store.set_prune_disabled().unwrap(),
                PostureDeclaration::AlreadyDeclared,
                "a re-declaration over an intact flag changes nothing and \
                 says so"
            );
            assert!(store.prune_disabled().unwrap());
        }
        let reopened = LeafStore::open(&path).unwrap();
        assert!(
            reopened.prune_disabled().unwrap(),
            "the posture is a durable declaration, not session state"
        );
        assert_eq!(
            reopened.set_prune_disabled().unwrap(),
            PostureDeclaration::AlreadyDeclared,
            "the declaration survives reopen, so re-declaring reports it"
        );
    }

    /// The corpus integrity scan: clean on an intact store, names exactly
    /// the frozen segments whose bytes are gone, and ignores the unfrozen
    /// tail (nothing owed there yet).
    #[test]
    fn pruned_frozen_segments_names_the_holes_and_only_the_holes() {
        let store = Arc::new(LeafStore::open_ephemeral().unwrap());
        // Segment 0 frozen; one tail row into segment 1 (unfrozen).
        let e = leaves_per_segment() as u64;
        let mut entries = distinct_segment_entries();
        entries.push(sample_entry(e, 5_000));
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();

        assert!(
            store.pruned_frozen_segments().unwrap().is_empty(),
            "an intact corpus scans clean"
        );

        store.prune_frozen(&[]).unwrap();
        assert_eq!(
            store.pruned_frozen_segments().unwrap(),
            vec![0],
            "the pruned frozen segment is named; the unfrozen tail is not \
             a hole — nothing is owed there yet"
        );
    }

    /// Under the declared posture, `prune_frozen` refuses with the typed
    /// error and mutates nothing — the frozen bytes stay servable. A
    /// silent no-op would be indistinguishable from a successful prune to
    /// the caller; the refusal names the posture (rule 82).
    #[test]
    fn prune_frozen_refuses_typed_under_the_declared_posture() {
        let store = Arc::new(LeafStore::open_ephemeral().unwrap());
        store
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        store.set_prune_disabled().unwrap();

        assert!(matches!(
            store.prune_frozen(&[]),
            Err(StoreError::PruneDisabledPosture)
        ));
        assert!(
            matches!(store.open_frozen_segment_body(SegmentId(0)), Ok(Some(_))),
            "the refused prune must have removed nothing: the frozen body \
             is still present AND servable — Ok(None) would mean the frozen \
             record itself vanished, which this oracle must catch"
        );
    }

    #[test]
    fn serving_read_names_the_pruned_case_and_a_pin_prevents_it() {
        // Unpinned: prune discards the bytes, and the serving read surfaces
        // the misconfiguration as a typed error instead of a silent miss.
        let store = Arc::new(LeafStore::open_ephemeral().unwrap());
        store
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        store.prune_frozen(&[]).unwrap();
        assert!(matches!(
            store.open_frozen_segment_body(SegmentId(0)),
            Err(StoreError::FrozenSegmentPruned { id: SegmentId(0) })
        ));

        // Pinned: the same sequence keeps the segment fully servable.
        let pinned = Arc::new(LeafStore::open_ephemeral().unwrap());
        pinned
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        assert_eq!(
            pinned.pin_segment_for_serving(SegmentId(0)).unwrap(),
            SegmentPin::PinnedServable
        );
        pinned.prune_frozen(&[]).unwrap();
        assert_eq!(
            serve_body(&pinned, SegmentId(0)).len(),
            leaves_per_segment() * LEAF_BYTES
        );
    }

    #[test]
    fn pinning_a_pruned_segment_reports_it_rather_than_claiming_success() {
        // The silent-slash shape, inverted: the bytes are gone *before* the
        // serve-set is pinned (serve-set changed after a prune, restart
        // after an unpinned prune, bond on an already-pruned segment).
        // Pinning cannot bring them back, so a `Pinned` answer here would
        // let startup validation pass on a shard that can never be served
        // — and the persona would learn that from a slash.
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        store.prune_frozen(&[]).unwrap();
        assert_eq!(
            store.pin_segment_for_serving(SegmentId(0)).unwrap(),
            SegmentPin::AlreadyPruned
        );
        // No pin was recorded, so the answer does not drift on a retry: a
        // pin over absent bytes would make the *second* call report the
        // segment servable purely because the first one wrote a row.
        assert_eq!(
            store.pin_segment_for_serving(SegmentId(0)).unwrap(),
            SegmentPin::AlreadyPruned
        );
    }

    #[test]
    fn missing_bytes_under_a_pin_are_corruption_not_a_pinning_remedy() {
        // `prune_frozen` skips pinned segments, so a hole under a pin is
        // provably not a prune. Reporting `FrozenSegmentPruned` would hand
        // the operator a remedy — pin the serve-set — that succeeds,
        // changes nothing, and leaves the shard returning 404 until the
        // bond is slashed.
        let store = Arc::new(LeafStore::open_ephemeral().unwrap());
        store
            .append_drained(&distinct_segment_entries(), BlockHeight::from_raw(10_000))
            .unwrap();
        assert_eq!(
            store.pin_segment_for_serving(SegmentId(0)).unwrap(),
            SegmentPin::PinnedServable
        );

        // Injected corruption: no store operation can produce this state,
        // which is the point — it is the class the error must not conflate.
        let txn = store.db.begin_write().unwrap();
        {
            let mut leaves = txn.open_table(LEAVES_TABLE).unwrap();
            drop(leaves.remove(TreePositionKey::from_raw(0)).unwrap());
        }
        txn.commit().unwrap();

        assert!(matches!(
            store.open_frozen_segment_body(SegmentId(0)),
            Err(StoreError::CorruptMeta(_))
        ));
    }

    /// `read_drained_range` returns the positions asked for, in order, and
    /// stops at the drained tail rather than erring.
    ///
    /// Capture needs one chunk's identities — 38 adjacent rows — and the
    /// whole-table read would reintroduce, inside the mechanism meant to
    /// remove it, the `O(n)` pass capture exists to delete. So the range read
    /// is the subject: it must agree with the full read over the same window,
    /// which is what makes it a narrowing rather than a second reader.
    #[test]
    fn a_ranged_read_agrees_with_the_full_read_and_stops_at_the_tail() {
        let store = LeafStore::open_ephemeral().unwrap();
        let count = 50_u64;
        seed_leaves(&store, count);

        let all = store.read_drained_entries().unwrap();
        assert_eq!(all.len() as u64, count);

        // A window strictly inside the drained range.
        let got = store
            .read_drained_range(TreePosition::from_raw(10), TreePosition::from_raw(19))
            .unwrap();
        assert_eq!(got.len(), 10, "a ten-position window returns ten rows");
        assert_eq!(
            got.iter().map(|e| e.gindex).collect::<Vec<_>>(),
            all[10..20].iter().map(|e| e.gindex).collect::<Vec<_>>(),
            "the ranged read must be the full read's slice, in the same order"
        );

        // A window that runs past the tail returns what exists. A caller
        // sizing a chunk against a partial tail has to see the partial tail,
        // which is exactly the last chunk before the frontier.
        let past = store
            .read_drained_range(
                TreePosition::from_raw(count - 3),
                TreePosition::from_raw(count + 10),
            )
            .unwrap();
        assert_eq!(
            past.len(),
            3,
            "a range past the tail is short, not an error"
        );

        // A window entirely past the tail is empty, not an error.
        assert!(store
            .read_drained_range(
                TreePosition::from_raw(count + 1),
                TreePosition::from_raw(count + 5)
            )
            .unwrap()
            .is_empty());
    }

    #[test]
    fn rollback_survives_a_pinned_segment_below_a_pruned_one() {
        // The serving startup sequence makes the present leaves
        // *discontiguous*: pin the serve-set, prune the rest, and segment 0
        // survives below the hole segment 1 leaves behind. The partition
        // search bisects arbitrary positions, so a frontier taken as
        // "lowest present position" walks straight into that hole and the
        // wallet can never roll back across a reorg again.
        let store = Arc::new(LeafStore::open_ephemeral().unwrap());
        let e = u64::try_from(leaves_per_segment()).expect("segment size fits u64");
        let mut entries: Vec<LeafEntry> = (0..e).map(|i| entry_created_at(i, 50, 10)).collect();
        entries.extend((e..2 * e).map(|i| entry_created_at(i, 60, 20)));
        // Unfrozen tail, two leaves so the cut can land strictly above the
        // frontier rather than on it (an exact-frontier cut is rejected by
        // design and would not exercise the search).
        entries.push(entry_created_at(2 * e, 100, 20));
        entries.push(entry_created_at(2 * e + 1, 5_000, 4_000));
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        assert!(
            store.frozen_segment(SegmentId(1)).unwrap().is_some(),
            "both segments must freeze for segment 0 to become an island"
        );

        assert_eq!(
            store.pin_segment_for_serving(SegmentId(0)).unwrap(),
            SegmentPin::PinnedServable
        );
        store.prune_frozen(&[]).unwrap();

        store
            .rollback_to_fork(BlockHeight::from_raw(4_500))
            .unwrap();
        assert_eq!(store.leaf_count().unwrap(), 2 * e + 1);
        assert_eq!(
            serve_body(&store, SegmentId(0)).len(),
            leaves_per_segment() * LEAF_BYTES,
            "the pinned shard stays servable across the reorg — the point of the pin"
        );
    }

    /// A late capture at a cascade key must not erase the chunk already there.
    ///
    /// This is the sequence an `insert` would have lost, and it is reachable
    /// as soon as ownership can be learned after a fold. Cascade coordinates
    /// are shared between layers: layer-0 chunk 17 and layer-1 chunk 0 both
    /// end at leaf **683**. So an output owned early contributes the layer-1
    /// chunk there, and an output discovered *late* in layer-0 chunk 17
    /// contributes a layer-0 chunk at the same key. Replacing the row would
    /// have dropped the first silently — no error, no missing key, just a
    /// path that cannot be built later.
    #[test]
    fn a_late_layer_zero_capture_does_not_erase_the_layer_one_chunk() {
        let store = LeafStore::open_ephemeral().unwrap();
        seed_leaves(&store, 8);
        // 683 is the first coordinate a layer-0 and a layer-1 chunk share.
        let at = TreePosition::from_raw(683);

        let upper = CapturedChunk {
            layer: 1,
            bytes: vec![0xAA; 32 * 18],
        };
        let lower = CapturedChunk {
            layer: 0,
            bytes: vec![0xBB; 96 * 38],
        };

        // Owned early: the cascade's upper chunk lands first.
        store
            .put_captured_chunks(at, std::slice::from_ref(&upper))
            .unwrap();
        // Discovered late: the backfill contributes only layer 0.
        store
            .put_captured_chunks(at, std::slice::from_ref(&lower))
            .unwrap();

        let held = store.captured_chunks(at).unwrap();
        assert_eq!(
            held,
            vec![lower, upper],
            "both layers must survive, ordered by layer; a replace would leave only the \
             late one and the loss would be silent"
        );
    }

    /// Re-offering identical bytes is a no-op, so reconciliation may
    /// recompute freely; different bytes for one coordinate are refused.
    #[test]
    fn an_identical_recapture_is_idempotent_and_a_conflicting_one_refuses() {
        let store = LeafStore::open_ephemeral().unwrap();
        seed_leaves(&store, 8);
        let at = TreePosition::from_raw(683);
        let chunk = CapturedChunk {
            layer: 1,
            bytes: vec![0xAA; 32 * 18],
        };

        store
            .put_captured_chunks(at, std::slice::from_ref(&chunk))
            .unwrap();
        store
            .put_captured_chunks(at, std::slice::from_ref(&chunk))
            .unwrap();
        assert_eq!(
            store.captured_chunks(at).unwrap(),
            vec![chunk.clone()],
            "recomputing the same chunk must not duplicate it"
        );

        let disagreeing = CapturedChunk {
            layer: 1,
            bytes: vec![0xCC; 32 * 18],
        };
        match store.put_captured_chunks(at, &[disagreeing]) {
            Err(StoreError::ConflictingCapture { end_leaf, layer }) => {
                assert_eq!((end_leaf, layer), (683, 1));
            }
            other => panic!(
                "two contents for one coordinate is a defect, not a merge to resolve; \
                 got {other:?}"
            ),
        }
        assert_eq!(
            store.captured_chunks(at).unwrap(),
            vec![chunk],
            "a refused write must leave the held chunk untouched"
        );
    }

    /// The truncation fencepost, asserted on **both** sides of the edge.
    ///
    /// A chunk is final only while every leaf under it survives, and its key
    /// is the position of its last leaf. So the boundary is exact: a cut
    /// whose first removed position **is** `end_leaf` takes that leaf away
    /// and must drop the capture; a cut at `end_leaf + 1` leaves the chunk
    /// whole and must keep it.
    ///
    /// Both sides, because one side alone cannot tell `<` from `<=`. A
    /// scenario deep inside the region — leaf 100 against a cut to 150 —
    /// passes under either inequality, which is the flat-region failure this
    /// round has been bitten by before.
    #[test]
    fn a_capture_survives_a_cut_above_its_end_and_not_at_it() {
        let end = 40_u64;
        let chunks = vec![CapturedChunk {
            layer: 1,
            bytes: vec![7u8; super::super::held::captured_body_width(1)],
        }];

        // Above the edge: the chunk's last leaf survives, so the chunk does.
        let keep = LeafStore::open_ephemeral().unwrap();
        seed_leaves(&keep, end + 2);
        keep.put_captured_chunks(TreePosition::from_raw(end), &chunks)
            .unwrap();
        keep.truncate_from_tree_position(TreePosition::from_raw(end + 1))
            .unwrap();
        assert_eq!(
            keep.captured_chunks(TreePosition::from_raw(end)).unwrap(),
            chunks,
            "a cut whose first removed position is end_leaf + 1 leaves the chunk whole"
        );
        assert_eq!(keep.held_rows_for_test(), keep.capture_rows_for_test());

        // At the edge: the chunk's last leaf is removed, so the chunk is not
        // final any more.
        let drop = LeafStore::open_ephemeral().unwrap();
        seed_leaves(&drop, end + 2);
        drop.put_captured_chunks(TreePosition::from_raw(end), &chunks)
            .unwrap();
        drop.truncate_from_tree_position(TreePosition::from_raw(end))
            .unwrap();
        assert!(
            drop.captured_chunks(TreePosition::from_raw(end))
                .unwrap()
                .is_empty(),
            "a cut whose first removed position IS end_leaf takes the chunk's last leaf, \
             so the capture must go"
        );
        assert!(
            drop.held_rows_for_test().is_empty(),
            "the held set drops it too"
        );
    }

    /// A cascade's chunks share a key, and the codec round-trips both value
    /// shapes under it.
    #[test]
    fn a_cascade_round_trips_both_value_shapes() {
        let store = LeafStore::open_ephemeral().unwrap();
        seed_leaves(&store, 8);
        // Layer 0 is identities (96 B per sibling); above it, nodes (32 B).
        let chunks = vec![
            CapturedChunk {
                layer: 0,
                bytes: vec![1u8; 96 * 38],
            },
            CapturedChunk {
                layer: 1,
                bytes: vec![2u8; 32 * 18],
            },
            CapturedChunk {
                layer: 2,
                bytes: vec![3u8; 32 * 38],
            },
        ];
        let at = TreePosition::from_raw(5);
        store.put_captured_chunks(at, &chunks).unwrap();
        assert_eq!(
            store.captured_chunks(at).unwrap(),
            chunks,
            "the value is self-describing, so a cascade of mixed shapes walks back out"
        );
        assert!(
            store
                .captured_chunks(TreePosition::from_raw(6))
                .unwrap()
                .is_empty(),
            "a position with no capture reads empty, not an error"
        );
    }

    /// A truncated row is refused rather than read as a short chunk.
    /// A row that repeats a layer, or runs backwards, is refused.
    ///
    /// Every writer sorts after merging and holds one chunk per
    /// `(end_leaf, layer)`, so such a row was not written by this code. A
    /// reader that took the first of two layer-`L` bodies would be choosing
    /// between two conflicting persisted values with no refusal — the
    /// condition `ConflictingCapture` exists to make loud at write time.
    #[test]
    fn a_capture_row_with_a_repeated_or_unordered_layer_is_refused() {
        let chunk = |layer: u8| CapturedChunk {
            layer,
            bytes: vec![layer; 32],
        };
        assert!(
            decode_captured_chunks(&encode_captured_chunks(&[chunk(0), chunk(1), chunk(2)]))
                .is_ok(),
            "ascending layers decode"
        );
        for row in [
            vec![chunk(1), chunk(1)],
            vec![chunk(2), chunk(1)],
            vec![chunk(0), chunk(2), chunk(2)],
        ] {
            let layers: Vec<u8> = row.iter().map(|c| c.layer).collect();
            assert!(
                decode_captured_chunks(&encode_captured_chunks(&row)).is_err(),
                "layers {layers:?} must refuse: repeated or out of order"
            );
        }
    }

    #[test]
    fn a_truncated_capture_row_is_refused() {
        let full = encode_captured_chunks(&[CapturedChunk {
            layer: 1,
            bytes: vec![9u8; 64],
        }]);
        for cut in [1_usize, 3, 5, full.len() - 1] {
            assert!(
                decode_captured_chunks(&full[..cut]).is_err(),
                "a row cut at {cut} bytes must refuse, not decode short"
            );
        }
        assert!(decode_captured_chunks(&full).is_ok());
    }

    /// Leaves so a truncation has something to partition; the capture rows
    /// are the subject, the leaves are only the setup.
    fn seed_leaves(store: &LeafStore, count: u64) {
        let entries: Vec<_> = (0..count).map(|i| sample_entry(i, 0)).collect();
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
    }

    #[test]
    fn truncate_to_zero_clears_frozen_segments() {
        let store = LeafStore::open_ephemeral().unwrap();
        let e = leaves_per_segment();
        let entries: Vec<_> = (0..e)
            .map(|i| sample_entry(u64::try_from(i).expect("index fits u64"), 0))
            .collect();
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        assert!(store.frozen_segment(SegmentId(0)).unwrap().is_some());
        store
            .truncate_from_tree_position(TreePosition::from_raw(0))
            .unwrap();
        assert_eq!(store.leaf_count().unwrap(), 0);
        assert!(store.frozen_segment(SegmentId(0)).unwrap().is_none());
    }

    #[test]
    fn append_empty_still_advances_sync_tip_and_freeze() {
        let store = LeafStore::open_ephemeral().unwrap();
        let e = leaves_per_segment();
        let entries: Vec<_> = (0..e)
            .map(|i| sample_entry(u64::try_from(i).expect("index fits u64"), 0))
            .collect();
        store
            .append_drained(&entries, BlockHeight::from_raw(100))
            .unwrap();
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(100));
        assert!(store.frozen_segment(SegmentId(0)).unwrap().is_none());
        store
            .append_drained(&[], BlockHeight::from_raw(10_000))
            .unwrap();
        assert_eq!(
            store.sync_tip_height().unwrap(),
            BlockHeight::from_raw(10_000)
        );
        assert!(store.frozen_segment(SegmentId(0)).unwrap().is_some());
    }

    #[test]
    fn truncate_to_zero_clears_stale_pins() {
        let store = LeafStore::open_ephemeral().unwrap();
        let e = leaves_per_segment();
        let entries: Vec<_> = (0..e)
            .map(|i| sample_entry(u64::try_from(i).expect("index fits u64"), 0))
            .collect();
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        store.pin_segment_for_serving(SegmentId(0)).unwrap();
        store
            .truncate_from_tree_position(TreePosition::from_raw(0))
            .unwrap();
        store
            .append_drained(&entries, BlockHeight::from_raw(20_000))
            .unwrap();
        store.prune_frozen(&[]).unwrap();
        let txn = store.db.begin_read().unwrap();
        let leaves = txn.open_table(LEAVES_TABLE).unwrap();
        assert!(
            leaves.get(TreePositionKey::from_raw(0)).unwrap().is_none(),
            "stale pin must not block prune"
        );
    }

    #[test]
    fn truncate_invalidates_sync_tip() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(500))
            .unwrap();
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(500));
        store
            .truncate_from_tree_position(TreePosition::from_raw(0))
            .unwrap();
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(0));
    }

    #[test]
    fn truncate_into_pruned_segment_rejects() {
        let store = LeafStore::open_ephemeral().unwrap();
        let e = leaves_per_segment();
        let entries: Vec<_> = (0..e)
            .map(|i| sample_entry(u64::try_from(i).expect("index fits u64"), 0))
            .collect();
        store
            .append_drained(&entries, BlockHeight::from_raw(10_000))
            .unwrap();
        store.prune_frozen(&[]).unwrap();
        let pos_in_seg = e / 2;
        let err = store
            .truncate_from_tree_position(TreePosition::from_raw(
                u64::try_from(pos_in_seg).expect("position fits u64"),
            ))
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::TruncatedIntoPrunedRange { pos }
            if pos < u64::try_from(e).expect("segment size fits u64")
        ));
    }

    #[test]
    fn append_drained_sync_tip_is_monotonic() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(100))
            .unwrap();
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(100));
        store
            .append_drained(&[], BlockHeight::from_raw(50))
            .unwrap();
        assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(100));
    }

    #[test]
    fn root_at_count_rejects_request_beyond_stored() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(1))
            .unwrap();
        let err = store.root_at_count(2).unwrap_err();
        assert!(matches!(
            err,
            StoreError::LeafCountOutOfBounds {
                requested: 2,
                stored: 1
            }
        ));
    }

    #[test]
    fn truncate_beyond_leaf_count_rejects() {
        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(1))
            .unwrap();
        let err = store
            .truncate_from_tree_position(TreePosition::from_raw(2))
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::InvalidTruncate {
                pos: 2,
                leaf_count: 1
            }
        ));
        assert_eq!(store.leaf_count().unwrap(), 1);
    }

    /// Delegation-parity KAT: every typed key's byte layout, fixed width,
    /// round-trip, and key ordering are byte-identical to the inner
    /// primitive's redb impl. This is the property the
    /// `redb_delegated_key!` macro exists to guarantee — range scans and
    /// batched range-deletes behave exactly as the pre-retrofit raw-`u64`
    /// tables did.
    #[test]
    fn typed_key_delegation_parity() {
        use redb::{Key as _, Value as _};

        fn check_u64<T>(wrap: fn(u64) -> T)
        where
            T: redb::Key + for<'a> redb::Value<SelfType<'a> = T> + PartialEq + core::fmt::Debug,
        {
            let samples = [0u64, 1, 2, 60, 61, u64::MAX - 1, u64::MAX];
            assert_eq!(T::fixed_width(), u64::fixed_width());
            for &a in &samples {
                let wrapped_a = wrap(a);
                let bytes = T::as_bytes(&wrapped_a);
                assert_eq!(bytes.as_ref(), u64::as_bytes(&a).as_ref());
                assert_eq!(T::from_bytes(bytes.as_ref()), wrap(a));
                for &b in &samples {
                    let wrapped_b = wrap(b);
                    let rhs = T::as_bytes(&wrapped_b);
                    assert_eq!(
                        T::compare(bytes.as_ref(), rhs.as_ref()),
                        u64::compare(u64::as_bytes(&a).as_ref(), u64::as_bytes(&b).as_ref()),
                    );
                }
            }
        }

        check_u64::<TreePositionKey>(TreePositionKey::from_raw);
        check_u64::<GindexKey>(|v| GindexKey::from(Gindex::from_raw(v)));

        // SegmentId wraps u32; same parity properties against the u32 impl.
        let samples = [0u32, 1, 2, u32::MAX - 1, u32::MAX];
        assert_eq!(
            <SegmentId as redb::Value>::fixed_width(),
            u32::fixed_width()
        );
        for &a in &samples {
            let bytes = <SegmentId as redb::Value>::as_bytes(&SegmentId(a));
            assert_eq!(bytes.as_ref(), u32::as_bytes(&a).as_ref());
            assert_eq!(
                <SegmentId as redb::Value>::from_bytes(bytes.as_ref()),
                SegmentId(a)
            );
            for &b in &samples {
                let rhs = <SegmentId as redb::Value>::as_bytes(&SegmentId(b));
                assert_eq!(
                    <SegmentId as redb::Key>::compare(bytes.as_ref(), rhs.as_ref()),
                    u32::compare(u32::as_bytes(&a).as_ref(), u32::as_bytes(&b).as_ref()),
                );
            }
        }
    }

    /// The typed-key point: redb refuses to open a table whose stored key
    /// type disagrees, so a gindex can never index the position-keyed
    /// leaves table (and vice versa) — the mix-up is a loud open error,
    /// not silent cross-keyed reads.
    #[test]
    fn typed_key_table_type_guard_fires() {
        const WRONG_KEY_LEAVES: TableDefinition<GindexKey, &[u8; 128]> =
            TableDefinition::new("leaves");

        let store = LeafStore::open_ephemeral().unwrap();
        store
            .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(1))
            .unwrap();
        let txn = store.db.begin_read().unwrap();
        let err = txn.open_table(WRONG_KEY_LEAVES).unwrap_err();
        assert!(
            matches!(err, redb::TableError::TableTypeMismatch { .. }),
            "expected TableTypeMismatch, got: {err:?}"
        );
    }

    /// Unique on-disk path for file-backed open tests (stdlib only; no
    /// tempfile dependency). The caller removes the file.
    fn temp_store_path(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "shekyl-curve-tree-{tag}-{}-{n}.redb",
            std::process::id()
        ))
    }

    /// Schema-version guard (stamp-on-create-only contract):
    ///
    /// - a freshly created store is stamped and reopens clean;
    /// - a version-1-shaped store fails open with
    ///   `SchemaVersionMismatch { found: 1, expected: SCHEMA_VERSION }`;
    /// - the failed open mutates nothing — a second open fails
    ///   identically (no stamp-in-passing), and after re-stamping the
    ///   data is intact (error-without-mutation at the open boundary).
    ///
    /// Scoped exception to the real-path rule: the v1 layout cannot be
    /// produced through the current init path (it stamps the current
    /// [`SCHEMA_VERSION`] by design, and the code that produced v1 stores
    /// no longer exists in-tree).
    /// The fixture is fabricated by deleting the `schema_version` cell in
    /// a test-only transaction — a plain `META_TABLE` u64 cell, not a
    /// codec side channel; the test subject is the open check itself.
    #[test]
    fn schema_version_guard_rejects_v1_without_mutation() {
        let path = temp_store_path("schema-guard");

        // Fresh create: stamped, reopens clean, data persists.
        {
            let store = LeafStore::open(&path).unwrap();
            store
                .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(1))
                .unwrap();
        }
        {
            let store = LeafStore::open(&path).unwrap();
            assert_eq!(store.leaf_count().unwrap(), 1);
        }

        // Fabricate the implicit-v1 shape (see doc comment for the
        // scoped exception rationale).
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut meta = txn.open_table(META_TABLE).unwrap();
                meta.remove(META_SCHEMA_VERSION).unwrap();
            }
            txn.commit().unwrap();
        }

        // The mismatch fires, twice: the first failed open must not have
        // stamped the store to the current version in passing.
        for _ in 0..2 {
            let err = LeafStore::open(&path).unwrap_err();
            assert!(
                matches!(
                    err,
                    StoreError::SchemaVersionMismatch {
                        found: IMPLICIT_SCHEMA_VERSION,
                        expected: SCHEMA_VERSION,
                    }
                ),
                "expected SchemaVersionMismatch(found=1, expected={SCHEMA_VERSION}), got: {err:?}"
            );
        }

        // Error-without-mutation: re-stamp (test-only txn) and the data
        // written before the fabricated downgrade is untouched.
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut meta = txn.open_table(META_TABLE).unwrap();
                meta.insert(META_SCHEMA_VERSION, &SCHEMA_VERSION).unwrap();
            }
            txn.commit().unwrap();
        }
        {
            let store = LeafStore::open(&path).unwrap();
            assert_eq!(store.leaf_count().unwrap(), 1);
            assert_eq!(store.sync_tip_height().unwrap(), BlockHeight::from_raw(1));
        }

        std::fs::remove_file(&path).unwrap();
    }

    /// A CT-3a-window (version-2) store fails open. Its byte layout is
    /// identical to v3 — `TypeName` and the codecs cannot see the
    /// difference — but its pending table was never maintained (the
    /// CT-3a-era client wrote through the `append_drained` wrapper), so
    /// resuming from it would silently drop every undrained leaf. The
    /// version cell is exactly the guard for this contract-only drift.
    ///
    /// Scoped exception to the real-path rule (same rationale as the v1
    /// guard test above): the current init path stamps v3 by design, so
    /// the v2 shape is fabricated by rewriting the plain `META_TABLE`
    /// version cell in a test-only transaction — the test subject is the
    /// open check, not a codec.
    #[test]
    fn schema_version_guard_rejects_ct3a_window_v2_store() {
        let path = temp_store_path("schema-guard-v2");

        // Create through the real path (stamped v3, drained row present),
        // then downgrade the version cell to the CT-3a stamp.
        {
            let store = LeafStore::open(&path).unwrap();
            store
                .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(1))
                .unwrap();
        }
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut meta = txn.open_table(META_TABLE).unwrap();
                meta.insert(META_SCHEMA_VERSION, &CT3A_SCHEMA_VERSION)
                    .unwrap();
            }
            txn.commit().unwrap();
        }

        // The mismatch fires, twice (no stamp-in-passing on the failed
        // open), naming the found version so the operator sees "delete
        // and re-sync", not a reconstruction mystery.
        for _ in 0..2 {
            let err = LeafStore::open(&path).unwrap_err();
            assert!(
                matches!(
                    err,
                    StoreError::SchemaVersionMismatch {
                        found: CT3A_SCHEMA_VERSION,
                        expected: SCHEMA_VERSION,
                    }
                ),
                "expected SchemaVersionMismatch(found={CT3A_SCHEMA_VERSION}, \
                 expected={SCHEMA_VERSION}), got: {err:?}"
            );
        }

        std::fs::remove_file(&path).unwrap();
    }

    /// The exact boundary the claim-era cutover advertises: a v3 store (the
    /// immediately-prior production layout, the one most likely to be
    /// encountered) is refused, because it can hold tag-2 `StakedKey` leaf
    /// rows this v4 build cannot represent. Pins the `<= 3` refusal so a
    /// future range/shim refactor cannot silently start accepting v3.
    #[test]
    fn schema_version_guard_rejects_prior_v3_store() {
        let path = temp_store_path("schema-guard-v3");

        // Build through the real path, then stamp the version cell back to 3.
        {
            let store = LeafStore::open(&path).unwrap();
            store
                .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(1))
                .unwrap();
        }
        const PRIOR_V3: u64 = 3;
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut meta = txn.open_table(META_TABLE).unwrap();
                meta.insert(META_SCHEMA_VERSION, &PRIOR_V3).unwrap();
            }
            txn.commit().unwrap();
        }

        for _ in 0..2 {
            let err = LeafStore::open(&path).unwrap_err();
            assert!(
                matches!(
                    err,
                    StoreError::SchemaVersionMismatch {
                        found: PRIOR_V3,
                        expected: SCHEMA_VERSION,
                    }
                ),
                "expected SchemaVersionMismatch(found=3, expected={SCHEMA_VERSION}), got: {err:?}"
            );
        }

        std::fs::remove_file(&path).unwrap();
    }

    /// Every file redb's own create leaves when the process stops after one
    /// of its writes, the way a build before this one made the store: the
    /// open refuses it as not a store and leaves it as it is, or it opens a
    /// store that takes a leaf and keeps it. Nothing else. The early files
    /// (a length of zeros, a header without the magic number) are what a
    /// wallet stopped while it was being created left (shekyl-dev #59).
    /// Red edit: open the file with `Database::create` in `open_file`, and
    /// the empty and zero-filled states are made into stores in passing.
    #[test]
    fn every_file_redb_s_own_create_left_is_refused_as_not_a_store_or_opens() {
        let states = Arc::new(Mutex::new(Vec::new()));
        let db = redb::Builder::new()
            .create_with_backend(Recording {
                memory: InMemoryBackend::new(),
                states: Arc::clone(&states),
            })
            .expect("a store in memory");
        make_tables(&db).expect("the tables");
        drop(db);
        let states = std::mem::take(&mut *states.lock().unwrap());
        let (mut refused, mut opened) = (0, 0);
        for (i, bytes) in states.iter().enumerate() {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("tree.redb");
            std::fs::write(&path, bytes).expect("the state");
            match LeafStore::open(&path) {
                Ok(store) => {
                    store
                        .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(1))
                        .unwrap_or_else(|e| panic!("state {i}: {e:?}"));
                    drop(store);
                    let reopened = LeafStore::open(&path).expect("reopens");
                    assert_eq!(reopened.leaf_count().unwrap(), 1, "state {i}");
                    opened += 1;
                }
                Err(StoreError::NotAStore { path: named, .. }) => {
                    assert_eq!(named, path, "state {i}");
                    assert_eq!(
                        std::fs::read(&path).unwrap(),
                        *bytes,
                        "state {i} was written"
                    );
                    refused += 1;
                }
                Err(other) => panic!("state {i} of {}: {other:?}", states.len()),
            }
        }
        assert!(
            refused > 0 && opened > 0,
            "{refused} refused, {opened} opened"
        );
    }

    /// A file that is not a store, the one the GUI lane found after the kill
    /// among them (zeros, then a header without the magic number, 73,728
    /// bytes), is refused as not a store, with the remedy's fault, and left
    /// byte-identical. Red edit: drop the `InvalidData` arm of `open_file`,
    /// and it is an I/O fault.
    #[test]
    fn a_file_that_is_not_a_store_is_refused_and_left_as_it_is() {
        let mut found = vec![0u8; 73_728];
        found[9..16].copy_from_slice(&[0x04, 0, 0, 0, 0x10, 0, 0]);
        for bytes in [
            Vec::new(),
            b"never a store".to_vec(),
            vec![0; 73_728],
            found,
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("tree.redb");
            std::fs::write(&path, &bytes).expect("the file");
            let refused = LeafStore::open(&path)
                .err()
                .unwrap_or_else(|| panic!("{} bytes that are no store opened", bytes.len()));
            assert!(
                matches!(&refused, StoreError::NotAStore { path: named, .. } if *named == path),
                "{refused:?}"
            );
            assert_eq!(refused.open_fault(), StoreOpenFault::NotAStore);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    /// A database redb made whose first commit never landed holds no table,
    /// and it opens as a new store, stamped and usable. Red edit: check the
    /// schema whatever the store holds, and it is refused as version 1.
    #[test]
    fn a_database_with_no_table_opens_as_a_new_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tree.redb");
        drop(Database::create(&path).expect("an empty database"));
        let store = LeafStore::open(&path).expect("opens");
        store
            .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(1))
            .expect("takes a leaf");
        drop(store);
        assert_eq!(LeafStore::open(&path).unwrap().leaf_count().unwrap(), 1);
    }

    /// What a first open stopped at each step of its create leaves, and the
    /// next open: it opens a working store and leaves nothing beside it. The
    /// states are those of `private_file`'s create: nothing, a staged file
    /// empty, part-written or whole, the store alone, and the store under
    /// both names (the link landing, Unix). Red edit: test only that the
    /// path exists instead of `created_file`, and the second name stays.
    #[test]
    fn an_open_after_a_stop_at_any_step_of_the_create_opens_a_whole_store() {
        use shekyl_os_account::private_file::Create;
        let whole = shekyl_store_image::new_store_bytes(&redb::Builder::new(), make_tables)
            .expect("a new store's bytes");
        let half = &whole[..whole.len() / 2];
        let staged = |dir: &Path| private_file::staged_file::<Create>(&dir.join("tree.redb"));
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
                Box::new(|dir| {
                    private_file::write_private(&dir.join("tree.redb"), &whole).unwrap()
                }),
            ),
        ];
        if cfg!(unix) {
            left.push((
                "the store under both names",
                Box::new(|dir| {
                    private_file::write_private(&dir.join("tree.redb"), &whole).unwrap();
                    std::fs::hard_link(dir.join("tree.redb"), staged(dir)).unwrap();
                }),
            ));
        }
        for (what, leave) in left {
            let dir = tempfile::tempdir().expect("tempdir");
            leave(dir.path());
            let path = dir.path().join("tree.redb");
            let store = LeafStore::open(&path).unwrap_or_else(|e| panic!("{what}: {e:?}"));
            store
                .append_drained(&[sample_entry(0, 0)], BlockHeight::from_raw(1))
                .unwrap_or_else(|e| panic!("{what}: {e:?}"));
            drop(store);
            assert!(!staged(dir.path()).exists(), "{what}: a staged file stayed");
            let reopened =
                LeafStore::open(&path).unwrap_or_else(|e| panic!("{what}, again: {e:?}"));
            assert_eq!(reopened.leaf_count().unwrap(), 1, "{what}");
        }
    }

    /// A new store is the account's alone, mode `0600`, as the wallet's own
    /// files are: its rows mark which outputs are the wallet's. Red edit:
    /// create it with `Access::Default`, and it takes the umask's mode.
    #[cfg(unix)]
    #[test]
    fn a_new_store_is_the_accounts_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tree.redb");
        drop(LeafStore::open(&path).expect("made"));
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
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tree.redb");
        drop(LeafStore::open(&path).expect("made"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).expect("chmod");
        drop(LeafStore::open(&path).expect("a loose store still opens"));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// A link at the store's name is refused as not private, and the file
    /// it points to keeps its mode.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_stores_name_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let elsewhere = dir.path().join("elsewhere.redb");
        drop(LeafStore::open(&elsewhere).expect("made"));
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        let path = dir.path().join("tree.redb");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("a link");
        let refused = LeafStore::open(&path)
            .map(drop)
            .expect_err("a link is refused");
        assert!(
            matches!(
                refused,
                StoreError::NotPrivate(private_file::KeepError::NotPlain)
            ),
            "{refused:?}"
        );
        assert_eq!(refused.open_fault(), StoreOpenFault::NotPrivate);
        let mode = std::fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    /// redb's in-memory storage, keeping after every write and resize the
    /// bytes a file would hold had the process stopped there.
    #[derive(Debug)]
    struct Recording {
        memory: InMemoryBackend,
        states: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Recording {
        fn keep(&self) -> std::io::Result<()> {
            let len = usize::try_from(redb::StorageBackend::len(&self.memory)?)
                .map_err(std::io::Error::other)?;
            let mut bytes = vec![0; len];
            redb::StorageBackend::read(&self.memory, 0, &mut bytes)?;
            self.states.lock().expect("unpoisoned").push(bytes);
            Ok(())
        }
    }

    impl redb::StorageBackend for Recording {
        fn len(&self) -> std::io::Result<u64> {
            redb::StorageBackend::len(&self.memory)
        }

        fn read(&self, offset: u64, out: &mut [u8]) -> std::io::Result<()> {
            redb::StorageBackend::read(&self.memory, offset, out)
        }

        fn set_len(&self, len: u64) -> std::io::Result<()> {
            redb::StorageBackend::set_len(&self.memory, len)?;
            self.keep()
        }

        fn sync_data(&self) -> std::io::Result<()> {
            redb::StorageBackend::sync_data(&self.memory)
        }

        fn write(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
            redb::StorageBackend::write(&self.memory, offset, data)?;
            self.keep()
        }
    }
}
