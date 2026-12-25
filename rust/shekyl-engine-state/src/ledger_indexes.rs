// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Runtime-only indexes and aggregated state derived from chain replay.
//!
//! [`LedgerIndexes`] is the home for state that the scanner builds at
//! ingestion time, the wallet uses for O(1) lookups during signing,
//! and crucially is **not persisted** in [`LedgerBlock`]. Every field
//! is reconstructible from `LedgerBlock.transfers` plus daemon block
//! replay, and is rebuilt at `Engine::open*` time before any
//! mutation is permitted.
//!
//! See [`Self`] for the doc-comment that pins the unifying invariant.
//!
//! # Mutator surface
//!
//! Mutating methods that touch *both* [`LedgerBlock`] and [`LedgerIndexes`]
//! live here as `&mut self` methods that take `&mut LedgerBlock` as
//! their first argument. This is the "single ledger-mutation helper"
//! shape called for in `docs/V3_WALLET_DECISION_LOG.md` (`RuntimeWalletState`
//! audit, 2026-04-25): one call updates ledger state and indexes
//! atomically, and `debug_assert!`-driven invariant checks fire
//! after every mutation.
//!
//! Read-only queries that need no index likewise live on
//! [`LedgerBlock`] (`unspent_transfers`, `spendable_outputs`). They are
//! not ledger-*only*: since PR-SJ-1b both take the journal-derived
//! [`InFlightSpendLocks`](crate::InFlightSpendLocks) the sibling block owns, because a
//! scan-derived block cannot see dispatch-authored facts (C7). Prefer
//! the [`WalletLedger`](crate::WalletLedger) façade, which supplies
//! them.

use std::collections::HashMap;
use std::ops::Range;

use shekyl_crypto_pq::key_image::KeyImage;
use tracing::warn;
use zeroize::Zeroize;

use crate::{
    ledger_block::{BlockchainTip, ExitTransfer, LedgerBlock},
    transfer::TransferDetails,
};
use shekyl_types::{BlockHash, BlockHeight};

/// Runtime-only state derived from chain replay. None of these fields
/// are persisted in [`LedgerBlock`]; all are rebuilt by replaying
/// scanned blocks at wallet open.
///
/// - `key_images`: lookup index from key-image bytes to the
///   [`LedgerBlock::transfers`] index.
/// - `pub_keys`: lookup index from output pubkey bytes to the
///   [`LedgerBlock::transfers`] index.
///
/// Adding a field here means it MUST be reconstructible from
/// [`LedgerBlock`] + scanner replay. Adding a field that isn't
/// reconstructible — i.e., that needs persistence — is a
/// [`LedgerBlock`] change, not a [`LedgerIndexes`] change, and bumps
/// [`crate::ledger_block::LEDGER_BLOCK_VERSION`].
pub struct LedgerIndexes {
    /// Map from per-output [`KeyImage`] to the [`LedgerBlock::transfers`]
    /// index of the enote that owns it. Populated as the scanner
    /// observes outputs and as `set_key_image` lands offline-derived
    /// images for view-only wallets.
    pub(crate) key_images: HashMap<KeyImage, usize>,
    /// Map from output public-key bytes (compressed Edwards point)
    /// to the [`LedgerBlock::transfers`] index. Used by
    /// [`Self::ingest_block`] to detect the burning bug — a future
    /// scanned output reusing a pubkey we already know is dropped
    /// rather than admitted.
    pub(crate) pub_keys: HashMap<[u8; 32], usize>,
    /// Map from key image to the [`LedgerBlock::exit_transfers`] index of
    /// the exit output that owns it. An exit output always carries its key
    /// image: the scan under the exit keys computes it.
    pub(crate) exit_key_images: HashMap<KeyImage, usize>,
}

impl LedgerIndexes {
    /// An empty index set. Use this on a fresh wallet (no prior
    /// `LedgerBlock` to replay) or as the starting point for
    /// [`Self::rebuild_from_ledger`] before iterating transfers.
    pub fn empty() -> Self {
        Self {
            key_images: HashMap::new(),
            pub_keys: HashMap::new(),
            exit_key_images: HashMap::new(),
        }
    }

    /// Rebuild the lookup indexes from a freshly-loaded
    /// [`LedgerBlock`]. Idempotent under repeated calls.
    pub fn rebuild_from_ledger(ledger: &LedgerBlock) -> Self {
        let mut indexes = Self::empty();
        for (idx, td) in ledger.transfers.iter().enumerate() {
            let pub_key_bytes = td.key.compress().to_bytes();
            indexes.pub_keys.insert(pub_key_bytes, idx);
            if let Some(ki) = td.key_image {
                indexes.key_images.insert(ki, idx);
            }
        }
        indexes.index_exit_transfers(ledger);
        indexes
    }

    /// Rebuild the exit outputs' key-image index from the ledger.
    fn index_exit_transfers(&mut self, ledger: &LedgerBlock) {
        self.exit_key_images.clear();
        for (idx, exit) in ledger.exit_transfers.iter().enumerate() {
            if let Some(ki) = exit.details.key_image {
                self.exit_key_images.insert(ki, idx);
            }
        }
    }

    /// Add the outputs one release paid to a slot's exit keys.
    ///
    /// Call it for a release in a block before that block's
    /// [`Self::ingest_block`], which moves the tip. A row is identified by
    /// its transaction and its place in it, so a release offered twice adds
    /// nothing the second time. A row with no key image is refused: an
    /// exit output is spent by its key image and by nothing else. A row
    /// whose record differs ([`ExitTransfer::record_differs`]) is logged
    /// at warn when it is added, with its slot and transaction.
    ///
    /// Returns how many rows were added.
    pub fn ingest_exit_transfers(
        &mut self,
        ledger: &mut LedgerBlock,
        transfers: Vec<ExitTransfer>,
    ) -> usize {
        let mut added = 0;
        for exit in transfers {
            let Some(key_image) = exit.details.key_image else {
                warn!(
                    tx = hex::encode(exit.details.tx_hash),
                    "exit output with no key image -- skipping"
                );
                continue;
            };
            let held = ledger.exit_transfers.iter().any(|row| {
                row.details.tx_hash == exit.details.tx_hash
                    && row.details.internal_output_index == exit.details.internal_output_index
            });
            if held || self.exit_key_images.contains_key(&key_image) {
                continue;
            }
            if exit.record_differs {
                // Said once, when the row joins the ledger: a release
                // offered again adds no row and says nothing.
                warn!(
                    slot = exit.slot,
                    tx = hex::encode(exit.details.tx_hash),
                    output = exit.details.internal_output_index.to_raw(),
                    "the release paid this slot's exit keys with a record that is not the slot's; \
                     the output is kept and stays spendable"
                );
            }
            self.exit_key_images
                .insert(key_image, ledger.exit_transfers.len());
            ledger.exit_transfers.push(exit);
            added += 1;
        }
        debug_assert!(
            self.check_invariants(ledger).is_ok(),
            "invariant violated after ingest_exit_transfers: {}",
            self.check_invariants(ledger).unwrap_err()
        );
        added
    }

    /// Ingest the transfers for a single scanned block.
    ///
    /// The scanner converts the block's
    /// `Timelocked<RecoveredWalletOutput>` into a
    /// `Vec<TransferDetails>` (with all PQC fields populated) and
    /// hands it here. This method maintains the `pub_keys` /
    /// `key_images` indexes, advances `ledger.tip.synced_height`,
    /// and records `(block_height, block_hash)` in
    /// `ledger.reorg_blocks` exactly once — even when the block
    /// contains zero outputs for this wallet.
    ///
    /// Returns the contiguous range of `ledger.transfers` indices into
    /// which accepted transfers were appended. The range's start is
    /// captured before any insert; accepted transfers occupy
    /// `start..start + accepted`. Burning-bug duplicates dropped under
    /// the guard contract narrow the range — submitting two transfers
    /// where one is rejected returns a length-1 range, not length 2.
    /// An empty `transfers` argument or a batch of all-duplicates
    /// returns an empty range (`start..start`).
    ///
    /// The range is the natural shape for the engine post-pass at
    /// `engine::merge::populate_engine_handle_fields` — it allows
    /// O(k) iteration over freshly appended transfers rather than
    /// O(n) scan of the full ledger. The shape is mechanically
    /// flattenable to `Vec<usize>` via `(start..end).collect::<Vec<_>>()`
    /// (which dispatches through [`Iterator::collect`]) at higher
    /// layers (see `apply_scan_result_to_state`).
    pub fn ingest_block(
        &mut self,
        ledger: &mut LedgerBlock,
        block_height: BlockHeight,
        block_hash: BlockHash,
        transfers: Vec<TransferDetails>,
    ) -> Range<usize> {
        let start = ledger.transfers.len();
        for td in transfers {
            let pub_key_bytes = td.key.compress().to_bytes();
            if self.pub_keys.contains_key(&pub_key_bytes) {
                warn!(
                    tx = hex::encode(td.tx_hash),
                    output_idx = td.internal_output_index.to_raw(),
                    "duplicate output key detected (potential burning bug) -- skipping"
                );
                continue;
            }

            let idx = ledger.transfers.len();
            self.pub_keys.insert(pub_key_bytes, idx);
            if let Some(ki) = td.key_image {
                self.key_images.insert(ki, idx);
            }
            ledger.transfers.push(td);
        }
        let end = ledger.transfers.len();

        ledger.tip = Some(BlockchainTip::new(block_height, block_hash));
        ledger.reorg_blocks.blocks.push((block_height, block_hash));

        debug_assert!(
            self.check_invariants(ledger).is_ok(),
            "invariant violated after ingest_block: {}",
            self.check_invariants(ledger).unwrap_err()
        );
        start..end
    }

    /// Mark an output as spent by its key image.
    ///
    /// `spending_tx` is the canonical txid of the confirmed transaction
    /// containing the spend — the WI-RPC-3 spend-quadruple leg (F-9).
    /// Refresh always knows it (the key image was observed inside a
    /// concrete on-chain tx), so it is non-optional here.
    ///
    /// Returns `true` if the key image was found and the output was
    /// marked spent.
    pub fn mark_spent(
        &self,
        ledger: &mut LedgerBlock,
        key_image: &KeyImage,
        spent_height: BlockHeight,
        spending_tx: shekyl_types::TxHash,
    ) -> bool {
        if let Some(&idx) = self.key_images.get(key_image) {
            if let Some(td) = ledger.transfers.get_mut(idx) {
                td.spent = true;
                td.spent_height = Some(spent_height);
                td.spending_tx_hash = Some(spending_tx);
                // F14 confirmed-present release (§2.6) needs no write
                // since PR-SJ-1b: the derived lock view is superseded by
                // `spent` at every consumer — refresh stays the
                // settlement authority, structurally.
                debug_assert!(
                    self.check_invariants(ledger).is_ok(),
                    "invariant violated after mark_spent: {}",
                    self.check_invariants(ledger).unwrap_err()
                );
                return true;
            }
        }
        if let Some(&idx) = self.exit_key_images.get(key_image) {
            if let Some(exit) = ledger.exit_transfers.get_mut(idx) {
                exit.details.spent = true;
                exit.details.spent_height = Some(spent_height);
                exit.details.spending_tx_hash = Some(spending_tx);
                return true;
            }
        }
        false
    }

    /// Reverse a spent mark for the given key images (rollback on
    /// finalize failure).
    ///
    /// After a signing round succeeds but the finalize step fails
    /// (daemon rejection, disk error, relay timeout), the outputs
    /// must be returned to the spendable pool. Without this, they
    /// become phantom-spent and the wallet's usable balance shrinks
    /// permanently.
    pub fn unmark_spent(&self, ledger: &mut LedgerBlock, key_images: &[KeyImage]) -> usize {
        let mut unmarked = 0;
        for ki in key_images {
            if let Some(&idx) = self.key_images.get(ki) {
                if let Some(td) = ledger.transfers.get_mut(idx) {
                    if td.spent {
                        td.spent = false;
                        td.spent_height = None;
                        td.spending_tx_hash = None;
                        unmarked += 1;
                    }
                }
            }
            if let Some(&idx) = self.exit_key_images.get(ki) {
                if let Some(exit) = ledger.exit_transfers.get_mut(idx) {
                    if exit.details.spent {
                        exit.details.spent = false;
                        exit.details.spent_height = None;
                        exit.details.spending_tx_hash = None;
                        unmarked += 1;
                    }
                }
            }
        }
        debug_assert!(
            self.check_invariants(ledger).is_ok(),
            "invariant violated after unmark_spent: {}",
            self.check_invariants(ledger).unwrap_err()
        );
        unmarked
    }

    /// Process incoming transaction inputs to detect spends of our
    /// outputs.
    ///
    /// Each element pairs the observed key image with the canonical
    /// txid of the transaction it appeared in, so [`Self::mark_spent`]
    /// can record the spend-quadruple leg (`spending_tx_hash`, F-9).
    pub fn detect_spends(
        &self,
        ledger: &mut LedgerBlock,
        block_height: BlockHeight,
        spends: &[(KeyImage, shekyl_types::TxHash)],
    ) -> usize {
        let mut spent_count = 0;
        for (ki, spending_tx) in spends {
            if self.mark_spent(ledger, ki, block_height, *spending_tx) {
                spent_count += 1;
            }
        }
        spent_count
    }

    /// Set the key image for a transfer at the given index. No-op if
    /// the transfer already carries one (idempotent under view-only
    /// → full-view image rederivation).
    pub fn set_key_image(
        &mut self,
        ledger: &mut LedgerBlock,
        transfer_idx: usize,
        key_image: KeyImage,
    ) {
        if let Some(td) = ledger.transfers.get_mut(transfer_idx) {
            if td.key_image.is_some() {
                return;
            }
            td.key_image = Some(key_image);
            self.key_images.insert(key_image, transfer_idx);
            debug_assert!(
                self.check_invariants(ledger).is_ok(),
                "invariant violated after set_key_image: {}",
                self.check_invariants(ledger).unwrap_err()
            );
        }
    }

    /// Handle a blockchain reorg by removing transfers at or above
    /// `fork_height` and rebuilding the lookup indexes from what
    /// survives.
    ///
    /// Drops the corresponding `(height, hash)` entries from
    /// `ledger.reorg_blocks`, rewinds `ledger.tip` to the highest
    /// remaining block, and rebuilds `key_images` and `pub_keys`.
    pub fn handle_reorg(&mut self, ledger: &mut LedgerBlock, fork_height: BlockHeight) {
        for idx in (0..ledger.transfers.len()).rev() {
            if ledger.transfers[idx].block_height >= fork_height {
                ledger.transfers.remove(idx);
            }
        }

        // Un-mark spends orphaned by the reorg: an output (received before the fork,
        // so it survives the removal above) whose spend CONFIRMED at a height ≥
        // fork_height loses that confirmation — the spending tx's block is gone — and
        // returns to the spendable pool. A later refresh re-detects the spend if the
        // tx re-confirms on the new chain. In-flight spends (`spent_height = None`,
        // never in a block) are left untouched: a reorg of confirmed blocks does not
        // affect a spend that was never confirmed.
        for td in &mut ledger.transfers {
            if td.spent_height.is_some_and(|h| h >= fork_height) {
                td.spent = false;
                td.spent_height = None;
                // The spending tx's block is gone with the fork; the
                // quadruple leg dies with the confirmation it recorded.
                // If the spending tx re-confirms on the new chain,
                // refresh re-detects it and `mark_spent` re-records the
                // txid (I-2 reconciliation then re-evaluates `tx_keys`
                // liveness downstream).
                td.spending_tx_hash = None;
            }
        }

        // The exit outputs are part of the same view and rewind with it:
        // a release above the fork is gone, and a drain confirmed above it
        // is unconfirmed again.
        ledger
            .exit_transfers
            .retain(|exit| exit.details.block_height < fork_height);
        for exit in &mut ledger.exit_transfers {
            if exit.details.spent_height.is_some_and(|h| h >= fork_height) {
                exit.details.spent = false;
                exit.details.spent_height = None;
                exit.details.spending_tx_hash = None;
            }
        }

        ledger.reorg_blocks.blocks.retain(|(h, _)| *h < fork_height);

        // The tip falls back to the newest block the window keeps; a
        // rollback past every kept block leaves nothing scanned, so the
        // next scan starts at genesis.
        ledger.tip = ledger
            .reorg_blocks
            .blocks
            .last()
            .map(|&(height, hash)| BlockchainTip::new(height, hash));

        self.key_images.clear();
        self.pub_keys.clear();
        for (idx, td) in ledger.transfers.iter().enumerate() {
            let pub_key_bytes = td.key.compress().to_bytes();
            self.pub_keys.insert(pub_key_bytes, idx);
            if let Some(ki) = &td.key_image {
                self.key_images.insert(*ki, idx);
            }
        }
        self.index_exit_transfers(ledger);

        debug_assert!(
            self.check_invariants(ledger).is_ok(),
            "invariant violated after handle_reorg: {}",
            self.check_invariants(ledger).unwrap_err()
        );
    }

    /// Verify structural invariants of the indexes against the given
    /// [`LedgerBlock`].
    ///
    /// Returns `Ok(())` if all invariants hold, or `Err(description)`
    /// naming the first violated invariant. Called via
    /// `debug_assert!` after every mutation in debug builds, and
    /// explicitly in tests. The release-build version of these
    /// checks lives on [`crate::wallet_ledger::WalletLedger::check_invariants`]
    /// — those operate on the persisted bundle as a whole; this
    /// method is the live-mutation companion.
    pub fn check_invariants(&self, ledger: &LedgerBlock) -> Result<(), String> {
        // 0. Every exit output carries a key image, and the index holds
        //    exactly those, each at its own row.
        if self.exit_key_images.len() != ledger.exit_transfers.len() {
            return Err(format!(
                "exit_key_images.len()={} but exit_transfers.len()={}",
                self.exit_key_images.len(),
                ledger.exit_transfers.len()
            ));
        }
        for (idx, exit) in ledger.exit_transfers.iter().enumerate() {
            let indexed = exit
                .details
                .key_image
                .and_then(|ki| self.exit_key_images.get(&ki));
            if indexed != Some(&idx) {
                return Err(format!(
                    "exit_transfers[{idx}] is not indexed under its key image"
                ));
            }
        }

        // 1. Key-image index -> transfer consistency.
        for (ki, &idx) in &self.key_images {
            if idx >= ledger.transfers.len() {
                return Err(format!(
                    "key_images[{}] = {} out of bounds (len={})",
                    hex::encode(ki.as_bytes()),
                    idx,
                    ledger.transfers.len()
                ));
            }
            match &ledger.transfers[idx].key_image {
                Some(td_ki) if td_ki == ki => {}
                Some(td_ki) => {
                    return Err(format!(
                        "key_images[{}] -> transfers[{}] but transfer has key_image={}",
                        hex::encode(ki.as_bytes()),
                        idx,
                        hex::encode(td_ki.as_bytes())
                    ))
                }
                None => {
                    return Err(format!(
                        "key_images[{}] -> transfers[{}] but transfer has no key_image",
                        hex::encode(ki.as_bytes()),
                        idx
                    ))
                }
            }
        }

        // 1b. Reverse: every transfer with a key image is indexed.
        let ki_count = ledger
            .transfers
            .iter()
            .filter(|td| td.key_image.is_some())
            .count();
        if self.key_images.len() != ki_count {
            return Err(format!(
                "key_images.len()={} but {} transfers have key_image.is_some()",
                self.key_images.len(),
                ki_count
            ));
        }

        // 2. Pub-key index -> transfer consistency.
        for (pk, &idx) in &self.pub_keys {
            if idx >= ledger.transfers.len() {
                return Err(format!(
                    "pub_keys[{}] = {} out of bounds (len={})",
                    hex::encode(pk),
                    idx,
                    ledger.transfers.len()
                ));
            }
            let td_pk = ledger.transfers[idx].key.compress().to_bytes();
            if &td_pk != pk {
                return Err(format!(
                    "pub_keys[{}] -> transfers[{}] but transfer has key={}",
                    hex::encode(pk),
                    idx,
                    hex::encode(td_pk)
                ));
            }
        }

        // 2b. Every transfer has its pub key indexed.
        if self.pub_keys.len() != ledger.transfers.len() {
            return Err(format!(
                "pub_keys.len()={} but transfers.len()={}",
                self.pub_keys.len(),
                ledger.transfers.len()
            ));
        }

        // 3. Spend-state consistency. A spent output must carry a key image (it
        //    cannot have been spent by us otherwise); a not-yet-spent output carries
        //    no spend height. Since the F14 cutover (§2.6), production `spent` is
        //    refresh-authoritative — `mark_spent` sets `spent` + `spent_height` and
        //    clears the awaiting-confirmation lock together when it scans the
        //    confirming block, so a production spent output always has
        //    `spent_height = Some`. An in-flight spend is NOT marked spent at submit
        //    (that durable-spent-at-submit flow was retired): it carries an
        //    awaiting-confirmation lock instead, `spent` stays false. The check stays
        //    permissive about `spent` without a height only for the Phase-1 test stub
        //    that still models that retired half-state.
        for (i, td) in ledger.transfers.iter().enumerate() {
            if td.spent && td.key_image.is_none() {
                return Err(format!("transfers[{i}] is spent but has no key_image"));
            }
            if let (false, Some(h)) = (td.spent, td.spent_height) {
                return Err(format!(
                    "transfers[{i}] is not spent but spent_height is Some({h})"
                ));
            }
        }

        // 4. Reorg-window monotonicity.
        for window in ledger.reorg_blocks.blocks.windows(2) {
            if window[0].0 >= window[1].0 {
                return Err(format!(
                    "reorg_blocks not monotonic: height {} followed by {}",
                    window[0].0, window[1].0
                ));
            }
        }

        Ok(())
    }

    /// Explicit invariant check for callers that mutated
    /// [`LedgerBlock::transfers`] outside this helper (e.g. via a
    /// direct `&mut td` borrow obtained for a one-off field
    /// patch). Wrapped in `debug_assert!` so the cost is paid only
    /// in debug builds.
    pub fn check_after_mutation(&self, ledger: &LedgerBlock) {
        debug_assert!(
            self.check_invariants(ledger).is_ok(),
            "LedgerIndexes invariant violated after external mutation: {:?}",
            self.check_invariants(ledger).unwrap_err()
        );
    }
}

impl Default for LedgerIndexes {
    fn default() -> Self {
        Self::empty()
    }
}

impl Drop for LedgerIndexes {
    fn drop(&mut self) {
        for (mut ki, _) in self.key_images.drain() {
            ki.zeroize();
        }
        for (mut pk, _) in self.pub_keys.drain() {
            pk.zeroize();
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: invariant rebuild + mutator round-trips. Tests that exercise the
// scanner-side `process_scanned_outputs` extension live in shekyl-scanner's
// test module; this module covers only the pieces that don't need scanner
// types.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ledger_block::{BlockchainTip, LedgerBlock, ReorgBlocks},
        transfer::SPENDABLE_AGE,
    };
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
    use shekyl_curve_primitives::Commitment;

    fn ki(b: u8) -> KeyImage {
        KeyImage::from_canonical_bytes([b; 32])
    }

    fn mk_transfer(seed: u8, block_height: u64, key_image: Option<KeyImage>) -> TransferDetails {
        TransferDetails {
            tx_hash: shekyl_types::TxHash::from_bytes([seed; 32]),
            internal_output_index: shekyl_types::OutputIndexInTx::from_raw(u64::from(seed)),
            global_output_index: shekyl_types::GlobalOutputIndex::from_raw(u64::from(seed)),
            block_height: shekyl_types::BlockHeight::from_raw(block_height),
            key: ED25519_BASEPOINT_POINT * Scalar::from(u64::from(seed) + 1),
            key_offset: Scalar::ONE,
            commitment: Commitment::new(Scalar::ONE, 1_000),
            payment_id: None,
            spent: false,
            spent_height: None,
            key_image,
            spending_tx_hash: None,
            source_ciphertext: None,
            output_handle: None,
            eligible_height: shekyl_types::BlockHeight::from_raw(block_height) + SPENDABLE_AGE,
            unspendable: None,
            fcmp_precomputed_path: None,
            receive_attribution: crate::ReceiveAttribution::default(),
        }
    }

    #[test]
    fn rebuild_from_ledger_recovers_indexes() {
        let transfers = vec![
            mk_transfer(1, 100, Some(ki(0xAA))),
            mk_transfer(2, 110, None),
            mk_transfer(3, 120, Some(ki(0xBB))),
        ];
        let ledger = LedgerBlock::new(
            transfers,
            Some(BlockchainTip::new(
                BlockHeight::from_raw(120),
                BlockHash::from_bytes([0; 32]),
            )),
            ReorgBlocks::default(),
        );
        let indexes = LedgerIndexes::rebuild_from_ledger(&ledger);

        assert_eq!(indexes.key_images.len(), 2);
        assert_eq!(indexes.pub_keys.len(), 3);
        assert_eq!(indexes.key_images.get(&ki(0xAA)).copied(), Some(0));
        assert_eq!(indexes.key_images.get(&ki(0xBB)).copied(), Some(2));
        indexes
            .check_invariants(&ledger)
            .expect("rebuilt indexes are consistent");
    }

    // (The former `mark_spent_releases_awaiting_confirmation_lock` test
    // retired with the field at PR-SJ-1b: the confirmed-present release
    // is structural — every derived-lock consumer checks `spent` first,
    // pinned by `shekyl-scanner`'s
    // `spent_row_supersedes_its_journal_lock` and the `is_spendable`
    // signature itself.)

    #[test]
    fn ingest_block_advances_tip_and_indexes() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();

        let inserted = indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(100),
            BlockHash::from_bytes([0xCC; 32]),
            vec![mk_transfer(1, 100, Some(ki(0xAA)))],
        );
        assert_eq!(inserted, 0..1);
        assert_eq!(
            ledger.tip,
            Some(BlockchainTip::new(
                BlockHeight::from_raw(100),
                BlockHash::from_bytes([0xCC; 32])
            ))
        );
        assert_eq!(ledger.transfers.len(), 1);
        assert_eq!(indexes.key_images.get(&ki(0xAA)).copied(), Some(0));
        indexes.check_invariants(&ledger).expect("after ingest");
    }

    #[test]
    fn ingest_block_rejects_burning_bug_duplicate() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();

        // Two transfers with the same `key` (same compressed bytes) —
        // the second is dropped under the burning-bug guard. The
        // returned range has length 1 (accepted count), not 2
        // (submitted count).
        let t1 = mk_transfer(1, 100, Some(ki(0xAA)));
        let t2 = mk_transfer(1, 110, Some(ki(0xBB)));
        let inserted = indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(110),
            BlockHash::from_bytes([0; 32]),
            vec![t1, t2],
        );
        assert_eq!(inserted, 0..1);
        assert_eq!(ledger.transfers.len(), 1);
    }

    /// Burning-bug duplicate-drop pin (PERF_MERGE_INSERTION_INDICES_PREFLIGHT
    /// §5.1 / G6): the returned range reflects accepted-transfer
    /// indices, not submitted-transfer indices, and its `start`
    /// reflects the ledger's pre-batch size — the engine post-pass at
    /// `merge::populate_engine_handle_fields` indexes into the freshly
    /// appended slice and must not visit prior-merge transfers.
    #[test]
    fn ingest_block_returns_range_of_accepted_indices() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();

        // Pre-populate: a single accepted transfer at index 0 from a
        // prior merge. The next batch's range must start at 1.
        let prior = indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(100),
            BlockHash::from_bytes([0x11; 32]),
            vec![mk_transfer(1, 100, Some(ki(0x10)))],
        );
        assert_eq!(prior, 0..1);

        // Submit a 2-transfer batch where transfer 2 is a duplicate of
        // transfer 1's `key`. The burning-bug guard drops transfer 2;
        // the returned range covers only transfer 1 at index 1.
        let t1 = mk_transfer(2, 200, Some(ki(0x20)));
        let t2 = mk_transfer(2, 210, Some(ki(0x21))); // duplicate `key`
        let inserted = indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(200),
            BlockHash::from_bytes([0x22; 32]),
            vec![t1, t2],
        );
        assert_eq!(inserted, 1..2);
        assert_eq!(inserted.len(), 1);
        assert_eq!(ledger.transfers.len(), 2);

        // An empty submission returns an empty range whose start
        // equals the current ledger size.
        let empty = indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(300),
            BlockHash::from_bytes([0x33; 32]),
            vec![],
        );
        assert_eq!(empty, 2..2);
        assert!(empty.is_empty());
    }

    #[test]
    fn mark_unmark_spent_round_trips() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(100),
            BlockHash::from_bytes([0; 32]),
            vec![mk_transfer(1, 100, Some(ki(0xAA)))],
        );

        assert!(indexes.mark_spent(
            &mut ledger,
            &ki(0xAA),
            BlockHeight::from_raw(200),
            shekyl_types::TxHash::from_bytes([0xEE; 32])
        ));
        assert!(ledger.transfers[0].spent);

        let unmarked = indexes.unmark_spent(&mut ledger, &[ki(0xAA)]);
        assert_eq!(unmarked, 1);
        assert!(!ledger.transfers[0].spent);
    }

    #[test]
    fn handle_reorg_rebuilds_indexes_and_rewinds_tip() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(100),
            BlockHash::from_bytes([0xAA; 32]),
            vec![mk_transfer(1, 100, Some(ki(0x10)))],
        );
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(200),
            BlockHash::from_bytes([0xBB; 32]),
            vec![mk_transfer(2, 200, Some(ki(0x20)))],
        );
        assert_eq!(ledger.transfers.len(), 2);

        indexes.handle_reorg(&mut ledger, BlockHeight::from_raw(200));
        assert_eq!(ledger.transfers.len(), 1);
        assert_eq!(
            ledger.tip,
            Some(BlockchainTip::new(
                BlockHeight::from_raw(100),
                BlockHash::from_bytes([0xAA; 32])
            ))
        );
        assert!(indexes.key_images.contains_key(&ki(0x10)));
        assert!(!indexes.key_images.contains_key(&ki(0x20)));
    }

    /// A rollback past block 1 rescans block 0. Here block 1 is the oldest
    /// block the window keeps, so the rollback keeps none: nothing is
    /// scanned, and the next scan starts at genesis, so genesis's outputs
    /// are read again.
    ///
    /// Red edit: let a rollback that keeps no block fall back to a tip at
    /// height 0 (the old "nothing kept" tip) and the next scan starts at
    /// block 1: genesis is never rescanned.
    #[test]
    fn a_rollback_past_block_one_rescans_block_zero() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();
        for height in 1..=3u8 {
            indexes.ingest_block(
                &mut ledger,
                BlockHeight::from_raw(u64::from(height)),
                BlockHash::from_bytes([height; 32]),
                vec![],
            );
        }
        assert_eq!(ledger.next_scan_height(), Some(BlockHeight::from_raw(4)));

        indexes.handle_reorg(&mut ledger, BlockHeight::from_raw(1));

        assert_eq!(
            ledger.tip, None,
            "a rollback that keeps no block leaves nothing scanned"
        );
        assert_eq!(
            ledger.next_scan_height(),
            Some(BlockHeight::ZERO),
            "the next scan starts at genesis"
        );
    }

    /// A rollback past block 1 keeps a scanned genesis: genesis cannot be
    /// orphaned, so the tip falls back to it and the next scan starts at
    /// block 1, genesis's outputs kept.
    #[test]
    fn a_rollback_past_block_one_keeps_a_scanned_genesis() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::ZERO,
            BlockHash::from_bytes([0x0E; 32]),
            vec![mk_transfer(1, 0, Some(ki(0x10)))],
        );
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(1),
            BlockHash::from_bytes([0x01; 32]),
            vec![mk_transfer(2, 1, Some(ki(0x20)))],
        );

        indexes.handle_reorg(&mut ledger, BlockHeight::from_raw(1));

        assert_eq!(
            ledger.tip,
            Some(BlockchainTip::new(
                BlockHeight::ZERO,
                BlockHash::from_bytes([0x0E; 32])
            ))
        );
        assert_eq!(ledger.next_scan_height(), Some(BlockHeight::from_raw(1)));
        assert_eq!(ledger.transfers.len(), 1, "genesis's output is kept");
        assert!(indexes.key_images.contains_key(&ki(0x10)));
    }

    #[test]
    fn handle_reorg_unmarks_orphaned_confirmed_spend_keeps_in_flight() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();
        // Two outputs received well before the fork, so they survive the rewind.
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(100),
            BlockHash::from_bytes([0xAA; 32]),
            vec![
                mk_transfer(1, 100, Some(ki(0x10))),
                mk_transfer(2, 100, Some(ki(0x20))),
            ],
        );
        // Output 0: spend CONFIRMED at height 200 (above the fork).
        assert!(indexes.mark_spent(
            &mut ledger,
            &ki(0x10),
            BlockHeight::from_raw(200),
            shekyl_types::TxHash::from_bytes([0xEE; 32])
        ));
        // Output 1: spend IN FLIGHT — optimistically marked at submit, no height yet.
        ledger.transfers[1].spent = true;
        // Advance the tip past the fork (empty block) so the rewind is well-formed.
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(250),
            BlockHash::from_bytes([0xBB; 32]),
            vec![],
        );

        indexes.handle_reorg(&mut ledger, BlockHeight::from_raw(150));

        // The orphaned CONFIRMED spend (200 ≥ 150) returns to the spendable pool.
        assert!(!ledger.transfers[0].spent);
        assert_eq!(ledger.transfers[0].spent_height, None);
        // The IN-FLIGHT spend (never confirmed) is untouched by the reorg.
        assert!(ledger.transfers[1].spent);
        assert_eq!(ledger.transfers[1].spent_height, None);
    }

    fn exit(seed: u8, block_height: u64, slot: u32) -> ExitTransfer {
        ExitTransfer {
            slot,
            details: mk_transfer(seed, block_height, Some(ki(seed))),
            record_differs: false,
        }
    }

    /// A release offered twice adds its outputs once, and an exit output is
    /// never a row of `transfers`, so nothing that walks that list sees it.
    #[test]
    fn an_exit_output_is_held_once_and_apart_from_the_transfers() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();

        let added =
            indexes.ingest_exit_transfers(&mut ledger, vec![exit(1, 100, 7), exit(2, 100, 7)]);
        assert_eq!(added, 2);
        let again =
            indexes.ingest_exit_transfers(&mut ledger, vec![exit(1, 100, 7), exit(2, 100, 7)]);
        assert_eq!(again, 0, "the same release, offered again");

        assert_eq!(ledger.exit_transfers().len(), 2);
        assert!(ledger.transfers().is_empty());
        indexes
            .check_invariants(&ledger)
            .expect("the exit index agrees with the ledger");

        // The indexes rebuilt from the saved ledger agree with the live ones.
        let rebuilt = LedgerIndexes::rebuild_from_ledger(&ledger);
        assert_eq!(rebuilt.exit_key_images, indexes.exit_key_images);
    }

    /// An exit output with no key image cannot be spent or seen spent, and
    /// is refused.
    #[test]
    fn an_exit_output_with_no_key_image_is_refused() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();
        let mut row = exit(1, 100, 7);
        row.details.key_image = None;
        assert_eq!(indexes.ingest_exit_transfers(&mut ledger, vec![row]), 0);
        assert!(ledger.exit_transfers().is_empty());
    }

    /// The drain's key image marks the exit output spent, as a send's marks
    /// a transfer.
    #[test]
    fn a_spend_seen_on_chain_marks_the_exit_output() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();
        indexes.ingest_exit_transfers(&mut ledger, vec![exit(1, 100, 7)]);
        let drain = shekyl_types::TxHash::from_bytes([0xD0; 32]);

        let marked =
            indexes.detect_spends(&mut ledger, BlockHeight::from_raw(180), &[(ki(1), drain)]);

        assert_eq!(marked, 1);
        let row = &ledger.exit_transfers()[0].details;
        assert!(row.spent);
        assert_eq!(row.spent_height, Some(BlockHeight::from_raw(180)));
        assert_eq!(row.spending_tx_hash, Some(drain));
    }

    /// The exit outputs rewind with the view: a release above the fork is
    /// gone, and a drain confirmed above it is unconfirmed again.
    #[test]
    fn a_reorg_rewinds_the_exit_outputs_with_the_view() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();
        indexes.ingest_exit_transfers(&mut ledger, vec![exit(1, 100, 7)]);
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(100),
            BlockHash::from_bytes([0xAA; 32]),
            vec![],
        );
        indexes.ingest_exit_transfers(&mut ledger, vec![exit(2, 200, 8)]);
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(200),
            BlockHash::from_bytes([0xBB; 32]),
            vec![],
        );
        assert!(indexes.mark_spent(
            &mut ledger,
            &ki(1),
            BlockHeight::from_raw(210),
            shekyl_types::TxHash::from_bytes([0xD0; 32]),
        ));

        indexes.handle_reorg(&mut ledger, BlockHeight::from_raw(150));

        assert_eq!(
            ledger.exit_transfers().len(),
            1,
            "the release at 200 is gone"
        );
        let kept = &ledger.exit_transfers()[0];
        assert_eq!(kept.slot, 7);
        assert!(!kept.details.spent, "its drain at 210 is unconfirmed again");
        assert_eq!(kept.details.spent_height, None);
        assert_eq!(kept.details.spending_tx_hash, None);
        indexes
            .check_invariants(&ledger)
            .expect("the exit index was rebuilt");
        assert!(!indexes.exit_key_images.contains_key(&ki(2)));
    }

    #[test]
    fn set_key_image_is_idempotent() {
        let mut ledger = LedgerBlock::empty();
        let mut indexes = LedgerIndexes::empty();
        indexes.ingest_block(
            &mut ledger,
            BlockHeight::from_raw(100),
            BlockHash::from_bytes([0; 32]),
            vec![mk_transfer(1, 100, None)],
        );

        indexes.set_key_image(&mut ledger, 0, ki(0xAA));
        assert_eq!(ledger.transfers[0].key_image, Some(ki(0xAA)));
        indexes.set_key_image(&mut ledger, 0, ki(0xBB));
        assert_eq!(ledger.transfers[0].key_image, Some(ki(0xAA)));
    }
}
