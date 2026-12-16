// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where a scan attempt restarts after its linkage check finds the daemon's
//! chain diverging from what the wallet holds: the walk back to the fork
//! inside the persisted window, and the rewind it owes the merge.

use shekyl_types::{BlockCount, BlockHeight};
use tokio_util::sync::CancellationToken;
use tracing::debug;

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
    let mut cursor = ForkCursor::at_tip(from_height);
    let mut height = from_height;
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
