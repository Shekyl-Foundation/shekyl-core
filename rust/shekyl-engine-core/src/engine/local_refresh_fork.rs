// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where a scan attempt restarts after its linkage check finds the daemon's
//! chain diverging from what the wallet holds: the walk back to the fork
//! inside the persisted window, and the rewind it owes the merge.

use shekyl_types::{BlockCount, BlockHeight, ChainCount};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::super::daemon::synced_chain_facts::fetch_synced_chain_facts;
use super::super::diagnostics::{DiagnosticSink, RefreshDiagnostic};
use super::super::refresh::LedgerSnapshot;
use super::super::reorg_finality::ForkCursor;
use super::super::traits::daemon::DaemonEngine;
use super::{fetch_block_with_retry, EmitState, LocalRefreshError};
use crate::scan::ReorgRewind;

/// Where the attempt restarts after a divergence detected at `detected`,
/// and the rewind the merge applies.
///
/// With a tip the fork walk anchors at the tip, not at `detected - 1`: the
/// fork is where the daemon diverges from the persisted window, independent
/// of the detection height, so every fork is at most the block after the
/// tip and a clear-and-rescan stays sound on a later, shallower reorg. The
/// fork is reported ([`RefreshDiagnostic::ReorgObserved`]) and rewound. A
/// walk that cannot confirm a fork inside finality returns
/// [`LocalRefreshError::PastFinality`] and emits no rewind. A walk that
/// runs off a birthday anchor's record on a chain still inside finality
/// restarts at genesis ([`ForkCursor::record_ended`]): the rewind to block
/// 0 drops every scanned block, and the rescan checks each parent from
/// genesis up.
///
/// With nothing persisted the divergence lies in the attempt's own blocks:
/// there is no window to walk and nothing for the merge to rewind, so the
/// attempt restarts at its scan start, genesis, with no rewind.
pub(super) async fn restart_after_divergence<R: DaemonEngine>(
    rpc: &R,
    snapshot: &LedgerSnapshot,
    scan_start: BlockHeight,
    detected: BlockHeight,
    cancel: &CancellationToken,
    emit_state: &mut EmitState,
    diagnostics: &dyn DiagnosticSink,
) -> Result<(BlockHeight, Option<ReorgRewind>), LocalRefreshError> {
    let Some(synced) = snapshot.synced_height else {
        return Ok((scan_start, None));
    };
    let fork_height =
        find_fork_point(rpc, snapshot, synced, cancel, emit_state, diagnostics).await?;
    let depth = u32::try_from(detected.saturating_sub(fork_height).to_raw()).unwrap_or(u32::MAX);
    emit_state.try_emit(
        diagnostics,
        RefreshDiagnostic::ReorgObserved { fork_height, depth },
    );
    Ok((fork_height, Some(ReorgRewind { fork_height })))
}

/// Walk backwards from `from_height` until a stored hash matches the
/// daemon, or [`ForkCursor`] refuses the walk.
///
/// A match returns the first divergent height. A missing hash is not a
/// match. Cancellation is honoured between fetches. `emit_state` /
/// `diagnostics` thread through to [`fetch_block_with_retry`].
async fn find_fork_point<R: DaemonEngine>(
    rpc: &R,
    snapshot: &LedgerSnapshot,
    from_height: BlockHeight,
    cancel: &CancellationToken,
    emit_state: &mut EmitState,
    diagnostics: &dyn DiagnosticSink,
) -> Result<BlockHeight, LocalRefreshError> {
    walk_down(
        rpc,
        snapshot,
        ForkCursor::at_tip(from_height),
        from_height,
        cancel,
        emit_state,
        diagnostics,
    )
    .await
}

/// A ledger with no next block to scan, checked against the daemon's top.
///
/// A scan reads blocks above the ledger's tip, and each one's parent check
/// is what finds a fork. When the daemon serves no block above the tip
/// there is nothing to check, so this compares the ledger's stamp with the
/// daemon's top instead (rule 48: a view whose stamp no longer matches the
/// chain rewinds). The daemon's chain can change without growing past the
/// ledger: fork choice is by cumulative work, so a heavier branch can be
/// shorter (`shekyl-chain-ingest` `switch.rs`), and an operator's
/// `pop_blocks` shortens it. A node with peers on a longer chain reports
/// `Behind` after a pop and syncs back, so the pop the wallet follows is
/// on a node that syncs from no peer.
///
/// The top is read from one `daemon_status` reply, height and hash
/// together, and only from a daemon that says it is synchronized. A
/// syncing daemon sits below the wallet for a reason that is not a fork,
/// so it answers `None`, as does a daemon that has grown past the ledger
/// since the producer read its height (the next scan's parent check sees
/// that one) and a ledger with nothing scanned.
///
/// `Some(fork, count)` is the first height to drop and the daemon's block
/// count. The heights the daemon no longer serves are counted as
/// disagreements without a fetch, so a walk that begins below the
/// ledger's tip is held to the same finality bound as one that begins at
/// it.
pub(super) async fn fork_under_the_daemon_top<R: DaemonEngine>(
    rpc: &R,
    snapshot: &LedgerSnapshot,
    cancel: &CancellationToken,
    emit_state: &mut EmitState,
    diagnostics: &dyn DiagnosticSink,
) -> Result<Option<(BlockHeight, ChainCount)>, LocalRefreshError> {
    let Some(synced) = snapshot.synced_height else {
        return Ok(None);
    };
    let facts = match fetch_synced_chain_facts(rpc).await {
        Ok(Some(facts)) => facts,
        Ok(None) => return Ok(None),
        Err(e) => return Err(LocalRefreshError::from_daemon_fault(e.fault())),
    };
    if facts.chain_height() == ChainCount::ZERO {
        return Ok(None);
    }
    let top = facts.tip();
    if top > synced {
        return Ok(None);
    }
    if top == synced && snapshot.block_hash_at(synced) == Some(facts.top_hash()) {
        return Ok(None);
    }
    let mut cursor = ForkCursor::at_tip(synced);
    let mut height = synced;
    while height > top {
        cursor
            .disagreed()
            .map_err(LocalRefreshError::PastFinality)?;
        height = height.saturating_sub_count(BlockCount::ONE);
    }
    let fork_height = walk_down(
        rpc,
        snapshot,
        cursor,
        height,
        cancel,
        emit_state,
        diagnostics,
    )
    .await?;
    // The walk agreed at the ledger's own tip: the reply's hash and the block
    // fetched there disagree, so the daemon moved between the two reads.
    // Nothing is dropped; the next poll reads the top again.
    if fork_height > synced {
        return Ok(None);
    }
    let depth = u32::try_from(synced.saturating_sub(fork_height).to_raw())
        .unwrap_or(u32::MAX)
        .saturating_add(1);
    emit_state.try_emit(
        diagnostics,
        RefreshDiagnostic::ReorgObserved { fork_height, depth },
    );
    Ok(Some((fork_height, facts.chain_height())))
}

/// The fork walk from `height` down, `cursor` holding the disagreements
/// already counted above it.
async fn walk_down<R: DaemonEngine>(
    rpc: &R,
    snapshot: &LedgerSnapshot,
    mut cursor: ForkCursor,
    mut height: BlockHeight,
    cancel: &CancellationToken,
    emit_state: &mut EmitState,
    diagnostics: &dyn DiagnosticSink,
) -> Result<BlockHeight, LocalRefreshError> {
    loop {
        if cancel.is_cancelled() {
            return Err(LocalRefreshError::Cancelled);
        }
        if height.is_zero() {
            return Ok(cursor.reached_genesis());
        }
        let Some(stored) = snapshot.block_hash_at(height) else {
            return cursor
                .record_ended(height)
                .map_err(LocalRefreshError::PastFinality);
        };
        let daemon_block =
            fetch_block_with_retry(rpc, height, cancel, emit_state, diagnostics).await?;
        if daemon_block.block.hash() == stored {
            return Ok(cursor.agreed(height));
        }
        debug!(
            height = height.to_raw(),
            "LocalRefresh::find_fork_point: hash mismatch, walking back"
        );
        cursor
            .disagreed()
            .map_err(LocalRefreshError::PastFinality)?;
        height = height.saturating_sub_count(BlockCount::ONE);
    }
}
