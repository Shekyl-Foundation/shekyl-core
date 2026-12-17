// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Wallet birthday scan floor: resolution, ledger anchor, and refresh
//! preflight.
//!
//! Per `docs/WALLET_SETTINGS.md` §2 / §3 and
//! `docs/design/REFRESH_DESIGN_LANDSCAPE.md` §7, the producer must not
//! scan blocks below the effective birthday floor. The merge gate
//! requires `processed_height_range.start` to be the ledger's next scan
//! height (genesis when nothing is scanned), so a floor above it is
//! satisfied by **Shape A**: place the ledger's tip at `floor - 1` with
//! the daemon's block hash at that height, and record the block below it,
//! before the scan snapshot is taken. A floor of 1 anchors at genesis;
//! only a floor of 0 scans genesis.

use shekyl_engine_state::{BlockchainTip, LedgerBlock};

use shekyl_rpc_client::Rpc;

use super::error::RefreshError;
use super::local_ledger::LocalLedger;
use super::local_refresh::LocalRefresh;
use super::reorg_finality::finality_depth;
use super::traits::ledger::LedgerEngine;
use super::traits::DaemonEngine;
use shekyl_types::{BlockCount, BlockHash, BlockHeight, ChainCount};

/// Types that carry the wallet open-time scan floor into refresh.
pub(crate) trait ScanStartFloorProvider {
    /// Minimum height for the producer scan loop (`0` = none).
    fn scan_start_floor(&self) -> BlockHeight;
}

impl ScanStartFloorProvider for LocalRefresh {
    fn scan_start_floor(&self) -> BlockHeight {
        LocalRefresh::scan_start_floor(self)
    }
}

/// The restore height a new wallet is created with
/// ([`EngineCreateParams::restore_height_hint`](super::EngineCreateParams)):
/// the node's height now, less the finality window `W`, and genesis below
/// that. Every path that creates a wallet reads it here; a restore never
/// does, because a restored wallet has a past.
///
/// Nothing can be paid to an address before it exists, so a new wallet has
/// nothing to find in the blocks below. `W` covers a reorg that mines an
/// early payment again at a lower height than the one read here: no reorg
/// this wallet follows is deeper. It costs at most `W` blocks of scanning.
///
/// The height is used as a lower bound and never as the tip, so a node that
/// is still synchronizing serves: what it holds is below the real tip
/// (`WSS-Q14` forbids acting on its height as the tip, which this does not).
/// A node that does not answer, or names a height the wallet file cannot
/// hold, gives genesis: correct, and only slower to scan. Creating keys
/// needs no chain, so this never refuses.
///
/// The caller reads it before it makes the wallet's keys.
pub async fn creation_floor<D: Rpc>(daemon: &D) -> u32 {
    match daemon.get_height().await {
        Ok(count) => {
            let floor = count.next_height().saturating_sub_count(finality_depth());
            u32::try_from(floor.to_raw()).unwrap_or(0)
        }
        Err(error) => {
            tracing::info!(
                %error,
                "the node's height could not be read; the new wallet scans from genesis"
            );
            0
        }
    }
}

/// Resolve the effective scan floor from persisted and session hints.
///
/// Each argument is already resolved against network defaults where
/// applicable (`WalletFile::effective_skip_to_height`, etc.).
/// `persisted_restore` is `SyncStateBlock.restore_from_height`.
///
/// The floor is the maximum of the three ordinals. [`BlockHeight::ZERO`]
/// is the bottom of the order, so an override left at genesis does not
/// raise the floor. When every input is genesis the floor is genesis
/// and refresh scans from the ledger's next scan height (genesis for a
/// ledger with nothing scanned).
pub(crate) fn effective_scan_floor(
    persisted_restore: BlockHeight,
    skip_to_height: BlockHeight,
    refresh_from_block_height: BlockHeight,
) -> BlockHeight {
    persisted_restore
        .max(skip_to_height)
        .max(refresh_from_block_height)
}

/// Whether the ledger must be anchored before scanning so the merge gate
/// sees the next ordinal equal the scan floor.
///
/// `synced` is the ledger's inclusive tip, `None` when nothing is
/// scanned; the floor is an inclusive ordinal. The gap is a floor above
/// the next scan height: above genesis for a ledger with nothing scanned,
/// above `synced + 1` otherwise. A genesis floor is never above it, so it
/// never anchors.
pub(crate) fn needs_birthday_anchor(
    synced: Option<BlockHeight>,
    scan_start_floor: BlockHeight,
) -> bool {
    match synced {
        None => !scan_start_floor.is_zero(),
        Some(synced) => scan_start_floor > synced.saturating_add(BlockCount::ONE),
    }
}

/// Block height to anchor at, given the floor and the daemon's current
/// height (block count; a genesis-only chain has height 1).
///
/// The natural anchor sits at `floor - 1`, but the daemon may not have
/// that block yet — a restored wallet whose birthday is above a
/// still-syncing or behind daemon's current height. Anchoring to a
/// nonexistent block would fail refresh with daemon I/O even though there
/// is simply nothing at or above the floor to scan yet. The anchor is
/// clamped to the daemon's highest block ([`ChainCount::tip`]); a later
/// refresh advances it once the daemon reaches the floor.
///
/// Returns `None` when the daemon has no blocks, in which case there is
/// nothing to anchor against and refresh is a clean no-op. Callers must
/// only invoke this when [`needs_birthday_anchor`] holds, so the floor is
/// above the next scan height and `floor - 1` exists.
///
/// `daemon_height` is a chain count. The highest block it holds is
/// [`ChainCount::tip`].
pub(crate) fn anchor_target(
    scan_start_floor: BlockHeight,
    daemon_height: ChainCount,
) -> Option<BlockHeight> {
    let highest_block = daemon_height.tip()?;
    let before_floor = scan_start_floor.checked_sub_count(BlockCount::ONE)?;
    Some(before_floor.min(highest_block))
}

/// The block a birthday anchor places the tip at, as the daemon serves it,
/// and the block below it.
///
/// The anchor records both, so the reorg window holds the anchor's parent:
/// a reorg that replaces the anchor block walks back to a recorded block
/// that agrees, and the rescan from the anchor links to a parent the
/// merge can check. Genesis has no parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnchorBlock {
    height: BlockHeight,
    hash: BlockHash,
    parent: Option<(BlockHeight, BlockHash)>,
}

impl AnchorBlock {
    /// The block at `height` with hash `hash`, whose header names
    /// `previous` as its parent. A genesis anchor ignores `previous`:
    /// genesis has no parent.
    pub(crate) fn new(height: BlockHeight, hash: BlockHash, previous: BlockHash) -> Self {
        Self {
            height,
            hash,
            parent: height
                .checked_sub_count(BlockCount::ONE)
                .map(|parent| (parent, previous)),
        }
    }

    /// The reorg-window rows the anchor records, lowest first.
    fn rows(self) -> impl Iterator<Item = (BlockHeight, BlockHash)> {
        self.parent
            .into_iter()
            .chain(std::iter::once((self.height, self.hash)))
    }

    /// The lowest height the anchor records.
    fn bottom(self) -> BlockHeight {
        self.parent.map_or(self.height, |(height, _)| height)
    }
}

/// Advance an empty ledger's tip to `anchor`.
///
/// Used when jumping over a genesis→birthday prefix without ingesting
/// intermediate blocks. Requires an empty transfer set; callers must
/// not anchor across existing scanner state.
pub(crate) fn anchor_ledger_block(
    ledger: &mut LedgerBlock,
    anchor: AnchorBlock,
) -> Result<(), RefreshError> {
    // The ledger already being past the anchor height is a satisfied
    // anchor with nothing to do. This must be checked *before* the
    // empty-transfer precondition: a concurrent refresh may have advanced
    // the ledger past `anchor` and inserted transfers between this
    // preflight's unlocked `synced_height` read and the write guard. That
    // is a benign stale-preflight race, not an invariant violation, so it
    // must short-circuit to a no-op rather than reject the non-empty
    // transfer set.
    let current = ledger.height();
    if current.is_some_and(|current| current > anchor.height) {
        return Ok(());
    }

    if !ledger.transfers.is_empty() {
        return Err(RefreshError::InternalInvariantViolation {
            context: "birthday anchor requires an empty transfer set",
        });
    }

    if current == Some(anchor.height) {
        // Re-anchoring at the tip's own height. The transfer set is
        // verified empty above, so the anchor carries no scanned outputs:
        // stored rows that disagree with the daemon (a reorg at the anchor
        // since an earlier anchor) are safe to overwrite with the freshly
        // fetched ones, and rows below the anchor's parent stay. Treating
        // the disagreement as an unrecoverable `ConcurrentMutation` instead
        // would wedge every subsequent refresh at the merge gate.
        ledger
            .reorg_blocks
            .blocks
            .retain(|(height, _)| *height < anchor.bottom());
    } else {
        ledger.reorg_blocks.blocks.clear();
    }
    ledger.reorg_blocks.blocks.extend(anchor.rows());
    ledger.tip = Some(BlockchainTip::new(anchor.height, anchor.hash));
    Ok(())
}

/// Fetch the anchor block at `height` from the daemon.
pub(crate) async fn fetch_anchor_block<D: DaemonEngine>(
    daemon: &D,
    height: BlockHeight,
) -> Result<AnchorBlock, RefreshError> {
    let number =
        usize::try_from(height.to_raw()).map_err(|_| RefreshError::MalformedScanResult {
            reason: "block height exceeds usize",
        })?;
    let block = daemon
        .fetch_scannable_block(number)
        .await
        .map_err(|e| RefreshError::Io(e.into()))?;
    Ok(AnchorBlock::new(
        height,
        block.block.hash(),
        block.block.header.previous,
    ))
}

/// The orchestrator's work before a refresh producer runs: confirm the
/// daemon's identity, then anchor the ledger at the birthday floor.
///
/// Identity comes first and here, not in the producer: the producer's error
/// carries no daemon data (`STAGE_1_PR_4_REFRESH_ENGINE.md` §5.4.7 R6), so
/// a refusal settled here reaches the caller typed, and the client's cached
/// verdict means the producer cannot meet one afterwards.
pub(crate) async fn prepare_refresh<D: DaemonEngine>(
    ledger: &LocalLedger,
    daemon: &D,
    scan_start_floor: BlockHeight,
) -> Result<(), RefreshError> {
    daemon
        .verify_identity()
        .await
        .map_err(|e| RefreshError::Io(e.into()))?;
    ensure_birthday_anchor(ledger, daemon, scan_start_floor).await
}

/// If the wallet's scan floor is above the ledger's next scan height,
/// anchor the ledger at `floor - 1` using the daemon's block hash.
async fn ensure_birthday_anchor<D: DaemonEngine>(
    ledger: &LocalLedger,
    daemon: &D,
    scan_start_floor: BlockHeight,
) -> Result<(), RefreshError> {
    let synced = ledger.synced_height();
    if !needs_birthday_anchor(synced, scan_start_floor) {
        return Ok(());
    }

    // Gate the anchor on the daemon's current count so a floor above the
    // chain end does not request a nonexistent `floor - 1` block.
    let daemon_height = daemon
        .get_height()
        .await
        .map_err(|e| RefreshError::Io(e.into()))?;
    let Some(anchor) = anchor_target(scan_start_floor, daemon_height) else {
        return Ok(());
    };
    if synced.is_some_and(|synced| synced >= anchor) {
        return Ok(());
    }

    let anchor = fetch_anchor_block(daemon, anchor).await?;

    let mut guard = ledger.write();
    anchor_ledger_block(&mut guard.ledger.ledger, anchor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ordinal(n: u64) -> BlockHeight {
        BlockHeight::from_raw(n)
    }

    fn count(n: u64) -> ChainCount {
        ChainCount::from_raw(n)
    }

    #[test]
    fn effective_scan_floor_maxes_non_zero_hints() {
        assert_eq!(
            effective_scan_floor(ordinal(1000), ordinal(0), ordinal(0)),
            ordinal(1000)
        );
        assert_eq!(
            effective_scan_floor(ordinal(1000), ordinal(1200), ordinal(0)),
            ordinal(1200)
        );
        assert_eq!(
            effective_scan_floor(ordinal(1000), ordinal(0), ordinal(900)),
            ordinal(1000)
        );
        assert_eq!(
            effective_scan_floor(ordinal(1000), ordinal(500), ordinal(1200)),
            ordinal(1200)
        );
        assert_eq!(
            effective_scan_floor(ordinal(1000), ordinal(1500), ordinal(900)),
            ordinal(1500)
        );
        assert_eq!(
            effective_scan_floor(ordinal(0), ordinal(500), ordinal(0)),
            ordinal(500)
        );
        assert_eq!(
            effective_scan_floor(ordinal(0), ordinal(0), ordinal(0)),
            ordinal(0)
        );
    }

    /// A new wallet's floor is the daemon's height less `W`, and genesis
    /// below `W`, whether or not the daemon says it is synchronized. One that
    /// does not answer gives genesis, and so does a height the wallet file
    /// cannot hold. Red edit: return the daemon's height itself.
    #[tokio::test]
    async fn a_new_wallet_starts_a_finality_window_below_the_daemons_height() {
        use crate::engine::test_support::{make_synthetic_block, TestDaemon};

        let window = finality_depth().to_raw();
        // The floor reads the chain's length alone, so one block stands for
        // every height.
        let daemon = TestDaemon::with_seed_and_chain(
            [0x2a; 32],
            vec![
                make_synthetic_block(0, BlockHash::NULL);
                usize::try_from(window + 30).expect("the chain fits")
            ],
        );
        assert_eq!(creation_floor(&daemon).await, 30);
        daemon.set_daemon_syncing(true);
        assert_eq!(
            creation_floor(&daemon).await,
            30,
            "a lower bound, not a tip"
        );
        daemon.set_daemon_syncing(false);

        for below in [window, window - 1, 1] {
            daemon.set_daemon_height(below);
            assert_eq!(creation_floor(&daemon).await, 0, "a chain of {below}");
        }
        daemon.set_daemon_height(window + 1);
        assert_eq!(creation_floor(&daemon).await, 1);

        daemon.set_height_error_for_next_n_calls(
            1,
            &shekyl_rpc_client::RpcError::ConnectionError("no daemon".to_owned()),
        );
        assert_eq!(creation_floor(&daemon).await, 0, "no daemon to read");
    }

    #[test]
    fn anchor_target_clamps_to_daemon_highest_block() {
        // Floor below the daemon tip: anchor at floor - 1.
        assert_eq!(
            anchor_target(ordinal(1000), count(1010)),
            Some(ordinal(999))
        );
        // Floor at the chain count: floor - 1 is the highest block.
        assert_eq!(anchor_target(ordinal(500), count(500)), Some(ordinal(499)));
        // Floor above the chain: clamp to the highest available block.
        assert_eq!(anchor_target(ordinal(1000), count(500)), Some(ordinal(499)));
        // Empty chain: nothing to anchor against.
        assert_eq!(anchor_target(ordinal(1000), count(0)), None);
    }

    #[test]
    fn needs_anchor_only_when_floor_above_incremental() {
        // Nothing scanned: the next block is genesis. A genesis floor
        // scans it; any higher floor anchors below the floor, a floor of
        // 1 at genesis itself.
        assert!(!needs_birthday_anchor(None, ordinal(0)));
        assert!(needs_birthday_anchor(None, ordinal(1)));
        assert!(needs_birthday_anchor(None, ordinal(1000)));
        // Scanned through a tip: the next block is the one after it.
        assert!(!needs_birthday_anchor(Some(ordinal(0)), ordinal(0)));
        assert!(!needs_birthday_anchor(Some(ordinal(0)), ordinal(1)));
        assert!(!needs_birthday_anchor(Some(ordinal(999)), ordinal(1000)));
        assert!(needs_birthday_anchor(Some(ordinal(0)), ordinal(1000)));
    }

    fn anchor_at(height: u64, hash: u8) -> AnchorBlock {
        AnchorBlock::new(
            ordinal(height),
            BlockHash::from_bytes([hash; 32]),
            BlockHash::from_bytes([hash ^ 0xFF; 32]),
        )
    }

    #[test]
    fn anchor_ledger_block_sets_tip_and_reorg_window() {
        let mut ledger = LedgerBlock::empty();
        anchor_ledger_block(&mut ledger, anchor_at(999, 0xAB)).expect("anchor");
        assert_eq!(ledger.height(), Some(BlockHeight::from_raw(999)));
        assert_eq!(
            ledger.tip.map(|tip| tip.tip_hash),
            Some(BlockHash::from_bytes([0xAB; 32]))
        );
        assert_eq!(
            ledger.reorg_blocks.blocks,
            vec![
                (ordinal(998), BlockHash::from_bytes([0x54; 32])),
                (ordinal(999), BlockHash::from_bytes([0xAB; 32])),
            ],
            "the window holds the anchor and the block below it, lowest first"
        );
    }

    /// Genesis has no parent, so a genesis anchor records one row.
    #[test]
    fn a_genesis_anchor_records_genesis_alone() {
        let mut ledger = LedgerBlock::empty();
        anchor_ledger_block(&mut ledger, anchor_at(0, 0x0E)).expect("anchor");
        assert_eq!(
            ledger.reorg_blocks.blocks,
            vec![(ordinal(0), BlockHash::from_bytes([0x0E; 32]))]
        );
    }

    #[test]
    fn anchor_ledger_block_overwrites_stale_hash_at_anchor_height() {
        // An empty anchor at `999` reorgs to a new hash at the same height.
        // The transfer set is empty, so re-anchoring must overwrite the
        // stale hash rather than fail with `ConcurrentMutation`.
        let mut ledger = LedgerBlock::empty();
        anchor_ledger_block(&mut ledger, anchor_at(999, 0xAB)).expect("first anchor");
        anchor_ledger_block(&mut ledger, anchor_at(999, 0xCD)).expect("re-anchor overwrites");
        assert_eq!(ledger.height(), Some(BlockHeight::from_raw(999)));
        assert_eq!(
            ledger.tip.map(|tip| tip.tip_hash),
            Some(BlockHash::from_bytes([0xCD; 32]))
        );
        assert_eq!(
            ledger.block_hash_at(BlockHeight::from_raw(999)),
            Some(&BlockHash::from_bytes([0xCD; 32]))
        );
        // No duplicate reorg-window entry: the parent row is replaced too.
        assert_eq!(
            ledger.reorg_blocks.blocks,
            vec![
                (ordinal(998), BlockHash::from_bytes([0x32; 32])),
                (ordinal(999), BlockHash::from_bytes([0xCD; 32])),
            ]
        );
    }
}
