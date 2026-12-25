// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The curve tree's side of a refresh's merge: the ingest of a scan
//! result into the curve-tree actor, its one rebuild-and-retry, the
//! reconciliation of an overlapping tree after a reorg, and the error
//! mapping from the actor's handle (`curve_tree_actor`). Carved out of
//! `merge.rs` so that file stays under the decomposition cap.

use std::collections::BTreeMap;
use std::sync::Arc;

use shekyl_curve_tree::{ClientError, OwnershipSync};
use shekyl_types::{BlockCount, BlockHash, BlockHeight, CurveTreeRoot};

use crate::{
    engine::{
        curve_tree_actor::{BlockLink, CurveTreeHandle, CurveTreeHandleError},
        curve_tree_decode,
        ownership::{curve_tree_offer, OwnedSet},
        reorg_finality::{overlap_disagreed, rollback_past_finality},
        traits::DaemonEngine,
        CurveTreeIngestFault, RefreshError,
    },
    scan::{OwnedTxLeaves, ScanResult},
};

/// Collapse a [`CurveTreeHandleError`] into a
/// [`RefreshError::CurveTreeIngest`], classifying which fault an in-place
/// rebuild heals:
///
/// - [`ClientError::Poisoned`] is [`CurveTreeIngestFault::recoverable_by_rebuild`]:
///   ingest asks the actor to rebuild the client over the store it holds and
///   retries once from the persisted tip (D2).
/// - A stopped actor ([`CurveTreeHandleError::Unavailable`]) is terminal: the
///   actor is not restarted (`curve_tree_actor` module docs).
/// - Every other client error (e.g.
///   [`ClientError::NonConsecutiveBlockHeight`], a producer-contract or
///   store-state fault) is not: a rebuild resumes the same cursor and
///   reproduces it, so it surfaces terminally rather than livelocking a retry.
pub(in crate::engine) fn map_curve_tree_handle_error(err: &CurveTreeHandleError) -> RefreshError {
    match err {
        CurveTreeHandleError::Unavailable => CurveTreeIngestFault::ActorUnavailable.into(),
        CurveTreeHandleError::Client(ClientError::Poisoned) => {
            CurveTreeIngestFault::ClientPoisoned.into()
        }
        // §3.3 (CT-5b, O5): the reconstructed root diverged from the consensus
        // header-committed root. Terminal — a rebuild re-derives the same root
        // from the same store, so it reproduces the mismatch rather than
        // healing it. Distinct context so an auditor reads the lying-daemon DoS
        // apart from a generic client rejection.
        CurveTreeHandleError::Client(ClientError::RootMismatch { .. }) => {
            CurveTreeIngestFault::RootMismatch.into()
        }
        // A backfilled block does not build on the block the tree holds below
        // it: the daemon's chain moved between two fetches. Not a lying
        // daemon, and not terminal: the next refresh scans the moved chain.
        CurveTreeHandleError::Client(ClientError::ParentNotOnTreeChain { .. }) => {
            CurveTreeIngestFault::ChainMoved.into()
        }
        CurveTreeHandleError::Client(_) => CurveTreeIngestFault::ClientRejected.into(),
    }
}

/// Ingest a scan result into the curve tree from cloned deps — lets the async
/// refresh task drop the engine `RwLock` read guard before the long-running
/// backfill fetches and per-height actor round-trips.
pub(in crate::engine) async fn curve_tree_ingest_scan_result_with_recovery<D: DaemonEngine>(
    curve_tree: &CurveTreeHandle,
    daemon: &D,
    result: &ScanResult,
    producer_leaves: &BTreeMap<BlockHeight, Arc<Vec<OwnedTxLeaves>>>,
    owned: &OwnedSet,
) -> Result<OwnershipSync, RefreshError> {
    let sync =
        match curve_tree_ingest_scan_result(curve_tree, daemon, result, producer_leaves, owned)
            .await
        {
            Err(RefreshError::CurveTreeIngest { fault }) if fault.recoverable_by_rebuild() => {
                // Sent after the failed `ask` returned (clause 2); the rebuild
                // itself runs inside the actor, over the store it owns.
                curve_tree
                    .recover()
                    .await
                    .map_err(|_| CurveTreeIngestFault::RebuildFailed)?;
                curve_tree_ingest_scan_result(curve_tree, daemon, result, producer_leaves, owned)
                    .await
            }
            other => other,
        }?;
    // The ingest, the registration and the sweep are done: publish what a
    // spend can be served now, for the balance (`CA-7`). A rollback, a sweep
    // or an ingest on the way here published what it left, so a refresh that
    // fails before this point leaves no readiness the tree no longer serves.
    curve_tree
        .spend_readiness()
        .await
        .map_err(|e| map_curve_tree_handle_error(&e))?;
    Ok(sync)
}

/// Index the producer's per-block leaf sets by height, rejecting a repeated
/// height as a producer-contract violation.
///
/// `block_leaves` is a transit-only field on an untrusted [`ScanResult`] (O5).
/// A plain `BTreeMap`-via-`collect()` would silently overwrite a duplicate
/// height and feed the curve tree an unintended leaf set — the same hazard the
/// `block_hashes` duplicate-height check closes in
/// [`apply_scan_result_to_state`](super::apply_scan_result_to_state).
pub(in crate::engine) fn index_block_leaves(
    block_leaves: Vec<(BlockHeight, Vec<OwnedTxLeaves>)>,
) -> Result<BTreeMap<BlockHeight, Arc<Vec<OwnedTxLeaves>>>, RefreshError> {
    let mut map = BTreeMap::new();
    for (height, leaves) in block_leaves {
        if map.insert(height, Arc::new(leaves)).is_some() {
            return Err(RefreshError::MalformedScanResult {
                reason: "block_leaves contains duplicate height",
            });
        }
    }
    Ok(map)
}

/// The chain a scan result claims, by height: the parent its first block
/// builds on and the hash of every block it scanned.
///
/// The tree checks two things against it. The overlap reconcile compares the
/// hashes the tree recorded with these, and every block the loop ingests from
/// the scanned range names its parent from here, which the tree checks
/// against the block it holds below.
struct ClaimedChain {
    /// `range_start - 1` and the hash there; `None` for a scan from genesis.
    parent: Option<(BlockHeight, BlockHash)>,
    /// One hash per scanned height.
    hashes: BTreeMap<BlockHeight, BlockHash>,
}

impl ClaimedChain {
    /// Index the result's hashes, refusing a repeated height and a parent
    /// that does not fit the range: a scan above genesis builds on a parent,
    /// and a scan from genesis builds on none.
    fn of(result: &ScanResult) -> Result<Self, RefreshError> {
        let start = result.processed_height_range.start;
        let parent = match (start.checked_sub_count(BlockCount::ONE), result.parent_hash) {
            (Some(below), Some(hash)) => Some((below, hash)),
            (None, None) => None,
            (Some(_), None) => {
                return Err(RefreshError::MalformedScanResult {
                    reason: "parent_hash missing for a scan above genesis",
                })
            }
            (None, Some(_)) => {
                return Err(RefreshError::MalformedScanResult {
                    reason: "parent_hash present for a scan from genesis",
                })
            }
        };
        let mut hashes = BTreeMap::new();
        for (height, hash) in &result.block_hashes {
            if hashes.insert(*height, *hash).is_some() {
                return Err(RefreshError::MalformedScanResult {
                    reason: "block_hashes contains duplicate height",
                });
            }
        }
        Ok(Self { parent, hashes })
    }

    /// The lowest height the scan names a hash for.
    fn bottom(&self, range_start: BlockHeight) -> BlockHeight {
        self.parent.map_or(range_start, |(below, _)| below)
    }

    /// The highest height the scan names a hash for, or `None` when it names
    /// none: an empty scan from genesis.
    fn top(&self) -> Option<BlockHeight> {
        self.hashes
            .last_key_value()
            .map(|(height, _)| *height)
            .or(self.parent.map(|(below, _)| below))
    }

    /// The hash the scan names at `height`, a height between
    /// [`Self::bottom`] and [`Self::top`].
    fn at(&self, height: BlockHeight) -> Result<BlockHash, RefreshError> {
        match self.parent {
            Some((below, hash)) if below == height => Ok(hash),
            _ => self
                .hashes
                .get(&height)
                .copied()
                .ok_or(RefreshError::MalformedScanResult {
                    reason: "block_hashes missing a height in processed_height_range",
                }),
        }
    }

    /// Where the block the scan names at `height` sits on the chain.
    fn link(&self, height: BlockHeight) -> Result<BlockLink, RefreshError> {
        Ok(BlockLink {
            height,
            hash: self.at(height)?,
            previous: height
                .checked_sub_count(BlockCount::ONE)
                .map(|below| self.at(below))
                .transpose()?,
        })
    }
}

/// The tree already holds a height this scan names.
///
/// The tree records the hash of each block it ingests, so agreement at a
/// height means the same block, and by the tree's parent check the same
/// chain below it. Agreement at the highest height both hold leaves the tree
/// as it is, including anything it holds above the scan. A disagreement walks
/// down: through the scan's hashes, then below the scan through the daemon's
/// blocks, each of which must hash to the parent the block above it names
/// ([`daemon_parent`]). The first height that agrees is the fork's parent,
/// and the tree rolls back to it; the ingest loop's backfill then supplies
/// the blocks from there to the scan's start, each through the tree's parent
/// check. The walk is bounded by `W`: past it the reconcile refuses with
/// [`RefreshError::ReorgDeeperThanFinality`] and does not modify the tree,
/// and that is the only reason it gives that refusal. A tree whose genesis
/// disagrees inside `W` was built on another chain
/// ([`CurveTreeIngestFault::OtherChain`]).
///
/// A height more than `W` below the tree's tip is final on the tree, which
/// keeps no hash for it: the scan is behind a tree it cannot reorg, and the
/// loop ingests nothing until the scan comes within `W` of the tip.
async fn reconcile_overlapping_tree<D: DaemonEngine>(
    curve_tree: &CurveTreeHandle,
    daemon: &D,
    claimed: &ClaimedChain,
    range_start: BlockHeight,
) -> Result<(), RefreshError> {
    let Some(top) = claimed.top() else {
        return Ok(());
    };
    let Some(tip) = curve_tree
        .ingested_tip_height()
        .await
        .map_err(|e| map_curve_tree_handle_error(&e))?
    else {
        return Ok(());
    };
    let bottom = claimed.bottom(range_start);
    if tip < bottom {
        return Ok(());
    }
    let mut height = if tip < top { tip } else { top };
    if rollback_past_finality(tip, height).is_some() {
        return Ok(());
    }
    let mut expected = claimed.at(height)?;
    if hashes_agree(curve_tree, height, expected).await? {
        return Ok(());
    }
    loop {
        let Some(parent) = overlap_disagreed(tip, height)
            .map_err(|stop| RefreshError::ReorgDeeperThanFinality { stop })?
        else {
            return Err(CurveTreeIngestFault::OtherChain.into());
        };
        let named = if parent >= bottom {
            claimed.at(parent)?
        } else {
            daemon_parent(daemon, height, expected).await?
        };
        if hashes_agree(curve_tree, parent, named).await? {
            curve_tree
                .rollback_to_fork(parent)
                .await
                .map_err(|e| map_curve_tree_handle_error(&e))?;
            return Ok(());
        }
        height = parent;
        expected = named;
    }
}

/// Below the scan, the daemon's chain names the parent: its block at
/// `height` must be the block the walk expects there (the scan's parent, or
/// the parent the block above named), and its header names the block below.
/// A block that is not the expected one means the daemon's chain moved since
/// the scan read it.
async fn daemon_parent<D: DaemonEngine>(
    daemon: &D,
    height: BlockHeight,
    expected: BlockHash,
) -> Result<BlockHash, RefreshError> {
    let number = usize::try_from(height.to_raw())
        .map_err(|_| CurveTreeIngestFault::BackfillHeightOverflow)?;
    let block = daemon
        .fetch_scannable_block(number)
        .await
        .map_err(|e| RefreshError::Io(e.into()))?;
    if block.block.hash() != expected {
        return Err(CurveTreeIngestFault::ChainMoved.into());
    }
    Ok(block.block.header.previous)
}

/// Whether the tree's block at `height` is the scan's.
async fn hashes_agree(
    curve_tree: &CurveTreeHandle,
    height: BlockHeight,
    claimed: BlockHash,
) -> Result<bool, RefreshError> {
    let recorded = curve_tree
        .block_hash_at(height)
        .await
        .map_err(|e| map_curve_tree_handle_error(&e))?;
    Ok(recorded == claimed)
}

pub(super) async fn curve_tree_ingest_scan_result<D: DaemonEngine>(
    curve_tree: &CurveTreeHandle,
    daemon: &D,
    result: &ScanResult,
    producer_leaves: &BTreeMap<BlockHeight, Arc<Vec<OwnedTxLeaves>>>,
    owned: &OwnedSet,
) -> Result<OwnershipSync, RefreshError> {
    // Range well-formedness (O5/O2). This pre-pass runs *before* the ledger
    // merge's own `end >= start` check (`apply_scan_result_to_state`), so guard
    // the same property here: an inverted range would otherwise drive
    // unintended daemon backfill and advance the tree on a malformed result
    // before the merge ever rejects it. Same reason string as the ledger
    // surface so the error taxonomy reads identically to an auditor.
    let range_start = result.processed_height_range.start;
    let range_end = result.processed_height_range.end;
    if range_end < range_start {
        return Err(RefreshError::MalformedScanResult {
            reason: "processed_height_range end precedes start",
        });
    }

    // §3.3 (CT-5b): index the producer's per-height consensus header roots for
    // the verify-after-ingest in the loop below. A duplicate height is a
    // producer-contract violation (same discipline as `block_leaves` and
    // `block_hashes`). Backfill heights below `range_start` are not in this map
    // (the producer only emits roots for its scanned range); their header root
    // comes from the daemon-fetched block instead.
    let mut producer_roots: BTreeMap<BlockHeight, CurveTreeRoot> = BTreeMap::new();
    for (height, root) in &result.block_curve_tree_roots {
        if producer_roots.insert(*height, *root).is_some() {
            return Err(RefreshError::MalformedScanResult {
                reason: "block_curve_tree_roots contains duplicate height",
            });
        }
    }

    let claimed = ClaimedChain::of(result)?;

    // A reorg the tree cannot follow inside `W` refuses before anything
    // moves (C7). The reconcile below rolls the tree back for every reorg it
    // can see, a rewind's included: the scan restarts at the fork, so the
    // block the rewind keeps is the scan's parent. What the reconcile cannot
    // see is a fork below a tree it is more than `W` behind, where the tree
    // keeps no hashes; the rewind names that fork, and this refuses it. The
    // tree can be ahead of the ledger (ack-before-commit, a rescan that
    // cleared the ledger, birthday backfill). A hostile result and a tree
    // that is simply ahead are not distinguishable here, and a wrong tree is
    // the worse outcome, so both refuse. A rewind to genesis keeps nothing
    // below its fork and is only produced on a chain inside `W`.
    let rewind_keep = result
        .reorg_rewind
        .as_ref()
        .and_then(|rewind| rewind.fork_height.checked_sub_count(BlockCount::ONE));
    if let Some(keep) = rewind_keep {
        if let Some(tip) = curve_tree
            .ingested_tip_height()
            .await
            .map_err(|e| map_curve_tree_handle_error(&e))?
        {
            if let Some(stop) = rollback_past_finality(tip, keep) {
                return Err(RefreshError::ReorgDeeperThanFinality { stop });
            }
        }
    }

    // The tree may already hold heights this scan names: after a reorg, a
    // rescan that cleared the ledger, or a tree that is ahead. A height both
    // hold has to be the same block, or the append loop below would treat an
    // orphaned fork as caught up and leave it in place.
    reconcile_overlapping_tree(curve_tree, daemon, &claimed, range_start).await?;

    // A rewind that scanned nothing read a daemon whose chain ends at the
    // block the rewind keeps: a heavier branch with fewer blocks, or an
    // operator's pop on a node that syncs from no peer. The ledger dropped everything above that block, and the
    // tree drops it too. The reconcile cannot see this, because the scan
    // names no block above `keep` to disagree with; it has already checked
    // that the tree holds the scan's block at `keep`, or rolled it back
    // below.
    if let Some(keep) = rewind_keep {
        if range_start == range_end {
            let tip = curve_tree
                .ingested_tip_height()
                .await
                .map_err(|e| map_curve_tree_handle_error(&e))?;
            if tip.is_some_and(|tip| tip > keep) {
                curve_tree
                    .rollback_to_fork(keep)
                    .await
                    .map_err(|e| map_curve_tree_handle_error(&e))?;
            }
        }
    }

    // Ownership: after any rollback, before the first fold (`ownership.rs`).
    // Returned, because what it cost is the only evidence of when it ran.
    let ownership = curve_tree_offer(curve_tree, owned).await?;

    loop {
        let tip = curve_tree
            .ingested_tip_height()
            .await
            .map_err(|e| map_curve_tree_handle_error(&e))?;
        // `checked_add` defends the cursor advance: the `next >= range_end`
        // break bounds `next` at `range_end`, so this never trips in practice,
        // but block heights are consensus-adjacent — never silently wrap.
        let next = match tip {
            None => BlockHeight::ZERO,
            Some(t) => t
                .checked_add(BlockCount::ONE)
                .ok_or(CurveTreeIngestFault::TipHeightOverflow)?,
        };
        if next >= range_end {
            break;
        }

        // Acquire the block's leaves and the header root the §3.3 verify must
        // match. Both branches yield the pair so the verify below is uniform.
        let (link, leaves, expected_root) = if next < range_start {
            // Genesis/birthday backfill: tree-only daemon fetch + decode.
            let number = usize::try_from(next.to_raw())
                .map_err(|_| CurveTreeIngestFault::BackfillHeightOverflow)?;
            let block = daemon
                .fetch_scannable_block(number)
                .await
                .map_err(|e| RefreshError::Io(e.into()))?;
            let leaves = Arc::new(
                curve_tree_decode::decode_block_leaves(&block)
                    .map_err(|_| CurveTreeIngestFault::BackfillBlockUndecodable)?,
            );
            // The block names its own place: its hash, and the parent its
            // header builds on. The tree refuses it if that parent is not the
            // block it holds below, which is how a chain that moved between
            // two backfill fetches is caught.
            let link = BlockLink {
                height: next,
                hash: block.block.hash(),
                previous: next
                    .checked_sub_count(BlockCount::ONE)
                    .map(|_| block.block.header.previous),
            };
            // Backfill heights are below the producer's scanned range, so their
            // header root is not in `producer_roots`; take it from the
            // daemon-fetched block. The §3.3 verify still gates it: a daemon
            // serving leaves that don't reconstruct to its own header root
            // fails loudly below.
            (link, leaves, block.block.header.curve_tree_root)
        } else {
            // Producer range: reuse the materialized leaves (no re-fetch).
            // `Arc::clone` is a refcount bump, not a deep copy, and crucially
            // RETAINS the map entry: if this height's `ingest` `ask` fails
            // with a rebuild-recoverable error, `*_with_recovery` re-runs this
            // loop after the rebuild and must find the same leaves again.
            // Heights already persisted are skipped by the cursor, so
            // a retained entry is never re-ingested — it just drops with the
            // map at end of the (batch-bounded) producer range.
            let leaves = producer_leaves
                .get(&next)
                .ok_or(RefreshError::MalformedScanResult {
                    reason: "block_leaves missing a height in processed_height_range",
                })?
                .clone();
            let expected_root =
                *producer_roots
                    .get(&next)
                    .ok_or(RefreshError::MalformedScanResult {
                        reason: "block_curve_tree_roots missing a height in processed_height_range",
                    })?;
            (claimed.link(next)?, leaves, expected_root)
        };

        curve_tree
            .ingest(link, leaves)
            .await
            .map_err(|e| map_curve_tree_handle_error(&e))?;

        // §3.3 ingest-time integrity verify (CT-5b, O5 lying-daemon defense).
        // The root the tree reconstructs for `next` must byte-equal the
        // consensus header-committed root. A mismatch is the inconsistent liar
        // (bad leaves, honest header): fail loudly and terminally — a rebuild
        // re-derives the same root, so it is not recoverable — never advancing
        // the ledger past tree state we cannot reproduce (O2/ack-before-commit;
        // the merge runs only after this pre-pass returns `Ok`). The consistent
        // liar (bad leaves + matching bad header) passes here and is caught at
        // consensus submit — still DoS, never a witness leak.
        curve_tree
            .verify_root(next, expected_root)
            .await
            .map_err(|e| map_curve_tree_handle_error(&e))?;
    }
    // The tree must be on disk to `range_end` before the ledger merges and
    // saves this result (ack-before-commit): the store does not sync every
    // block. Also when this call ingested nothing, since a refresh that
    // failed part way can have left blocks this one finds in the tree.
    curve_tree
        .persist()
        .await
        .map_err(|e| map_curve_tree_handle_error(&e))?;
    Ok(ownership)
}
