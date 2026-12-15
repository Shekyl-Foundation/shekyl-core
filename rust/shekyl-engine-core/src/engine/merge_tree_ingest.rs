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
use shekyl_types::{BlockCount, BlockHeight, CurveTreeRoot};

use crate::{
    engine::{
        curve_tree_actor::{CurveTreeHandle, CurveTreeHandleError},
        curve_tree_decode,
        ownership::{curve_tree_offer, OwnedSet},
        reorg_finality::{overlap_disagreed, overlap_record_ended, rollback_past_finality},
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

/// The tree already holds a height this scan just verified.
///
/// One shared root that matches means the tree is this chain; the append
/// loop then ingests only the suffix above the tip. A mismatch walks down
/// the scanned roots. A common ancestor inside `W` is rolled back so the
/// loop re-ingests the suffix. Past `W`, or a scan that runs out of roots
/// first, refuses and does not modify the tree.
async fn reconcile_overlapping_tree(
    curve_tree: &CurveTreeHandle,
    producer_roots: &BTreeMap<BlockHeight, CurveTreeRoot>,
    range_start: BlockHeight,
    range_end: BlockHeight,
) -> Result<(), RefreshError> {
    if range_end <= range_start {
        return Ok(());
    }
    let Some(tip) = curve_tree
        .ingested_tip_height()
        .await
        .map_err(|e| map_curve_tree_handle_error(&e))?
    else {
        return Ok(());
    };
    if tip < range_start {
        return Ok(());
    }
    let last_scanned = range_end - BlockCount::ONE;
    let mut height = if tip < last_scanned {
        tip
    } else {
        last_scanned
    };
    if roots_agree(curve_tree, height, root_at(producer_roots, height)?).await? {
        return Ok(());
    }
    loop {
        let parent = overlap_disagreed(tip, height)
            .map_err(|stop| RefreshError::ReorgDeeperThanFinality { stop })?;
        let Some(expected) = producer_roots.get(&parent).copied() else {
            let stop = overlap_record_ended(tip, height);
            return Err(RefreshError::ReorgDeeperThanFinality { stop });
        };
        if roots_agree(curve_tree, parent, expected).await? {
            curve_tree
                .rollback_to_fork(parent)
                .await
                .map_err(|e| map_curve_tree_handle_error(&e))?;
            return Ok(());
        }
        height = parent;
    }
}

/// The producer's header root for a height inside the scanned range.
fn root_at(
    producer_roots: &BTreeMap<BlockHeight, CurveTreeRoot>,
    height: BlockHeight,
) -> Result<CurveTreeRoot, RefreshError> {
    producer_roots
        .get(&height)
        .copied()
        .ok_or(RefreshError::MalformedScanResult {
            reason: "block_curve_tree_roots missing a height the tree already holds",
        })
}

/// Whether the tree's root at `height` is the scan's root.
async fn roots_agree(
    curve_tree: &CurveTreeHandle,
    height: BlockHeight,
    expected: CurveTreeRoot,
) -> Result<bool, RefreshError> {
    let (got, _) = curve_tree
        .reference_root_and_depth(height)
        .await
        .map_err(|e| map_curve_tree_handle_error(&e))?;
    Ok(got == expected.to_bytes())
}

/// Reject a reorg `fork_height` of 0 as a producer-contract violation.
///
/// `fork_height` is the *first divergent* height; genesis (height 0) is the
/// universal common ancestor and can never be orphaned, so the honest producer
/// never emits 0 (`find_fork_point` bottoms out at `Ok(1)`). A 0 reaching here
/// is a malformed/hostile [`ScanResult`] (O5): left unchecked it silently
/// rewinds the *entire* tree (`keep = fork_height - 1` underflowing to genesis)
/// or wipes the whole ledger ([`LedgerIndexes::handle_reorg`](shekyl_engine_state::LedgerIndexes::handle_reorg) drops state
/// at-and-above 0). Surface it loudly instead of absorbing it.
pub(super) fn validate_reorg_fork_height(fork_height: BlockHeight) -> Result<(), RefreshError> {
    if fork_height.is_zero() {
        return Err(RefreshError::MalformedScanResult {
            reason: "reorg fork_height of 0 would orphan genesis",
        });
    }
    Ok(())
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

    // Reorg: drop the orphaned suffix so the cursor-driven loop re-ingests
    // the new fork. `fork_height` is the first divergent height (validated
    // ≥ 1 below), so the last common height to keep is `fork_height - 1`.
    // Only roll back when the tree holds blocks at or above the fork — a tree
    // still climbing below it has nothing to drop (R3-Q6).
    if let Some(rewind) = result.reorg_rewind.as_ref() {
        // Well-formedness first: it is pure, and a fork of 0 must not
        // spend a tip read. `keep` is the height retained — one definition,
        // shared with the finality comparison below.
        validate_reorg_fork_height(rewind.fork_height)?;
        let keep = rewind.fork_height - BlockCount::ONE;
        if let Some(tip) = curve_tree
            .ingested_tip_height()
            .await
            .map_err(|e| map_curve_tree_handle_error(&e))?
        {
            // Same comparison the producer walk uses, against the tree tip.
            // The tree can be ahead of the ledger (ack-before-commit, a
            // rescan that cleared the ledger, birthday backfill). A hostile
            // result and a tree that is simply ahead are not distinguishable
            // here, and a wrong tree is the worse outcome, so both refuse.
            if let Some(stop) = rollback_past_finality(tip, keep) {
                return Err(RefreshError::ReorgDeeperThanFinality { stop });
            } else if tip > keep {
                curve_tree
                    .rollback_to_fork(keep)
                    .await
                    .map_err(|e| map_curve_tree_handle_error(&e))?;
            }
        }
    }

    // A rescan clears the ledger and scans the chain without a rewind. The
    // tree file is still the previous one. A height both already hold has to
    // agree, or the append loop below would treat an orphaned fork as caught
    // up and leave it in place.
    reconcile_overlapping_tree(curve_tree, &producer_roots, range_start, range_end).await?;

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
        let (leaves, expected_root) = if next < range_start {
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
            // Backfill heights are below the producer's scanned range, so their
            // header root is not in `producer_roots`; take it from the
            // daemon-fetched block. The §3.3 verify still gates it: a daemon
            // serving leaves that don't reconstruct to its own header root
            // fails loudly below.
            (leaves, block.block.header.curve_tree_root)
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
            (leaves, expected_root)
        };

        curve_tree
            .ingest(next, leaves)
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
    Ok(ownership)
}
