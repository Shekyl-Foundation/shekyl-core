// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Scanner-side extension traits for [`LedgerBlock`] and [`LedgerIndexes`].
//!
//! The canonical [`TransferDetails`], [`LedgerBlock`], and
//! [`LedgerIndexes`] types live in `shekyl-engine-state` so they can be
//! shared with the wallet-file orchestrator without pulling in the
//! scanner's `Timelocked` / `RecoveredWalletOutput` / `BalanceSummary`
//! universe.
//!
//! Everything that *does* require those scanner-only types lives here:
//!
//! - [`TransferDetailsExt::from_wallet_output`] — build a `TransferDetails` from
//!   the scanner's [`WalletOutput`].
//! - [`LedgerIndexesExt::process_scanned_outputs`] — ingest a scanned block's
//!   `Timelocked<RecoveredWalletOutput>` into a `(LedgerBlock, LedgerIndexes)`
//!   pair atomically.
//! - [`WalletLedgerExt::balance`] — compute a [`BalanceSummary`] for the
//!   whole wallet, journal-derived F14 locks included.
//!
//! Call sites must have these traits **in scope** for the
//! `TransferDetails::from_…` and `wallet.balance()` /
//! `indexes.process_scanned_outputs(&mut ledger, …)` call syntax to resolve.
//! The crate re-exports all three traits from `lib.rs` so
//! `use shekyl_scanner::{TransferDetailsExt, WalletLedgerExt, LedgerIndexesExt};`
//! is the canonical import.

use std::ops::Range;

use shekyl_crypto_pq::multisig_receive::GroupReceived;
use shekyl_engine_state::{
    transfer::eligible_height, ChainPlace, GroupCoin, GroupLedgerBlock, GroupOutput, LedgerBlock,
    LedgerIndexes, ReceiveAttribution, RefusedGroupOutput, TransferDetails,
};
use shekyl_types::{BlockCount, BlockHash, BlockHeight};

use crate::{
    balance::BalanceSummary, multisig_scan::GroupScanned, output::WalletOutput, scan::Timelocked,
    LeafPublication,
};

/// Extension methods for [`TransferDetails`] that depend on scanner-only types.
pub trait TransferDetailsExt {
    /// Create a `TransferDetails` from a scanned [`WalletOutput`] at a given block height.
    ///
    /// The M3b deterministic-handle pathway fields (`source_ciphertext`,
    /// `output_handle`) are left `None`; they are populated by the engine
    /// post-pass at `shekyl_engine_core::engine::merge::populate_engine_handle_fields`
    /// after the scanned block is merged into the ledger. The scanner does
    /// not hold the `view_secret` required by `derive_output_handle`, by
    /// design.
    fn from_wallet_output(output: &WalletOutput, block_height: BlockHeight) -> Self;

    /// Set the row's two leaf fields from how the published `0x07` entry
    /// stands against the key set's derivation
    /// (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5): `unspendable` and
    /// `record_differs` together, for every key set, so a row cannot carry
    /// one without the other.
    fn take_leaf(&mut self, leaf: LeafPublication);
}

impl TransferDetailsExt for TransferDetails {
    fn from_wallet_output(output: &WalletOutput, block_height: BlockHeight) -> Self {
        TransferDetails {
            tx_hash: output.transaction(),
            internal_output_index: shekyl_types::OutputIndexInTx::from_raw(
                output.index_in_transaction(),
            ),
            global_output_index: shekyl_types::GlobalOutputIndex::from_raw(
                output.index_on_blockchain(),
            ),
            block_height,
            key: output.key(),
            commitment: *output.commitment(),
            payment_id: output.payment_id(),
            spent: false,
            spent_height: None,
            key_image: None,
            spending_tx_hash: None,
            // M3b deterministic-handle pathway: populated by the
            // orchestrator-side post-pass in
            // `shekyl_engine_core::engine::merge::populate_engine_handle_fields`,
            // not by the scanner itself. The scanner produces the
            // handle's input material (`tx_hash`,
            // `internal_output_index`) but the `view_secret` it would
            // need to invoke `derive_output_handle` lives in the
            // engine, by design. Leaving these as `None` here keeps
            // `shekyl-scanner` free of view-key access and lets the
            // orchestrator populate the fields after merging the
            // per-block scan results into the ledger.
            //
            // Post-M3d (per `STAGE_1_PR_3_M3D_PREFLIGHT.md` §3.3),
            // the five legacy per-output secret fields
            // (`combined_shared_secret`, `ho`, `y`, `z`, `k_amount`)
            // were removed in the schema migration; `source_ciphertext`
            // and `output_handle` are the only inputs the engine needs
            // to re-derive the spend material at signing time. Other
            // `Option`-valued fields on `TransferDetails`
            // (`payment_id`, `spent_height`, `key_image`,
            // `fcmp_precomputed_path`) exist for unrelated reasons and
            // are unaffected by this construction site.
            source_ciphertext: None,
            output_handle: None,
            // X5 (CT-5c): the curve tree inserts an output at the *maximum* of
            // its spendable-age maturity and its additional timelock (e.g. the
            // block-based coinbase lock, which matures at +60, not the flat
            // +SPENDABLE_AGE). `eligible_height` must agree with that insertion
            // height — otherwise selection would treat a coinbase as spendable
            // at +SPENDABLE_AGE while its leaf is absent from the tree until
            // the coinbase lock expires, attempting an unprovable spend. The
            // computation is the shared `transfer::eligible_height` — the
            // single definition of "in the tree yet," also stored by the
            // pscan funding path as `spendable_height` (GF4b-6,
            // ARCHIVAL_GF4B_BACKING_LINEAGE.md §3.6).
            eligible_height: eligible_height(block_height, output.additional_timelock()),
            unspendable: None,
            record_differs: false,
            fcmp_precomputed_path: None,
            receive_attribution: ReceiveAttribution::default(),
        }
    }

    fn take_leaf(&mut self, leaf: LeafPublication) {
        self.unspendable = leaf.unspendable();
        self.record_differs = leaf.record_differs();
    }
}

/// Extension methods for [`LedgerIndexes`] that depend on scanner-only types.
pub trait LedgerIndexesExt {
    /// Process scanned outputs from a block, adding new transfers to the
    /// [`LedgerBlock`] and the lookup indexes maintained here.
    ///
    /// Populates the `TransferDetails.key_image` field from the
    /// [`RecoveredWalletOutput`](crate::scan::RecoveredWalletOutput) when
    /// a non-sentinel value is present, and advances the blockchain view
    /// by exactly one entry — even when the block contains zero outputs
    /// for this wallet. Per-output secrets (HKDF-derived `ho`, `y`, `z`,
    /// `k_amount`, `combined_shared_secret`) are intentionally not
    /// persisted in `TransferDetails` post-M3d; they are re-derived from
    /// `(view_secret, source_ciphertext)` by the engine at spend time.
    ///
    /// Returns the contiguous range of `ledger.transfers` indices into
    /// which accepted transfers were appended (`start..start + accepted`).
    /// Burning-bug duplicates dropped under the guard contract narrow
    /// the range. The range is the natural shape for the engine
    /// post-pass at `engine::merge::populate_engine_handle_fields` —
    /// it allows O(k) iteration over freshly appended transfers
    /// rather than O(n) scan of the full ledger. Propagates the inner
    /// [`LedgerIndexes::ingest_block`] return verbatim.
    fn process_scanned_outputs(
        &mut self,
        ledger: &mut LedgerBlock,
        block_height: BlockHeight,
        block_hash: BlockHash,
        outputs: Timelocked,
    ) -> Range<usize>;
}

impl LedgerIndexesExt for LedgerIndexes {
    fn process_scanned_outputs(
        &mut self,
        ledger: &mut LedgerBlock,
        block_height: BlockHeight,
        block_hash: BlockHash,
        outputs: Timelocked,
    ) -> Range<usize> {
        let outputs = outputs.into_inner();
        let mut batch = Vec::with_capacity(outputs.len());

        for output in outputs {
            let mut td = TransferDetails::from_wallet_output(output.wallet_output(), block_height);
            // The zero-bytes value is the test-fixture sentinel for "no
            // key image computed yet" (`RecoveredWalletOutput::new_for_test`).
            // The runtime scanner path always computes a real image, so a
            // zero here means we should leave `td.key_image = None` and let
            // an offline-derivation path (`set_key_image`) populate it later
            // — the same shape view-only wallets use. FOLLOWUPS: promote
            // `RecoveredWalletOutput.key_image` to `Option<KeyImage>` and
            // delete this sentinel comparison (V3.1).
            let ki = *output.key_image();
            if ki.as_bytes() != &[0u8; 32] {
                td.key_image = Some(ki);
            }
            // PL-D3 §6.2, §12.5: the scan's leaf standing travels onto the
            // persisted row, where `is_spendable` and the balance projection
            // read it.
            td.take_leaf(output.leaf());
            batch.push(td);
        }

        self.ingest_block(ledger, block_height, block_hash, batch)
    }
}

/// Group-ledger ingest that depends on the scanner's output types (R-30).
pub trait GroupLedgerBlockExt {
    /// Append a member's scan of one block to a group ledger, building each
    /// record from what the receive check returned and the output's place
    /// on the chain, and advance the scan pointer to the block. The
    /// output's spendable height is the solo rule's
    /// ([`eligible_height`]): the curve tree inserts a group output when it
    /// inserts any other. Returns the range of `outputs` the block
    /// appended.
    fn process_group_scan(
        &mut self,
        block_height: BlockHeight,
        block_hash: BlockHash,
        scanned: GroupScanned,
    ) -> Range<usize>;
}

impl GroupLedgerBlockExt for GroupLedgerBlock {
    fn process_group_scan(
        &mut self,
        block_height: BlockHeight,
        block_hash: BlockHash,
        scanned: GroupScanned,
    ) -> Range<usize> {
        let outputs = scanned
            .into_inner()
            .into_iter()
            .map(|output| {
                let (received, tx_hash, global_index, timelock) = output.into_parts();
                let place = ChainPlace {
                    tx_hash,
                    global_output_index: shekyl_types::GlobalOutputIndex::from_raw(global_index),
                    block_height,
                    eligible_height: eligible_height(block_height, timelock),
                };
                match received {
                    GroupReceived::Coin(receipt) => {
                        GroupOutput::Coin(GroupCoin::received(&receipt, place))
                    }
                    GroupReceived::Refused(refusal) => {
                        GroupOutput::Refused(RefusedGroupOutput::refused(&refusal, place))
                    }
                }
            })
            .collect();
        self.ingest_block(block_height, block_hash, outputs)
    }
}

/// Whole-wallet balance projection: the scan-derived ledger and the
/// journal-derived F14 locks read under one type (PR-SJ-1b).
///
/// **The only balance API.** A sibling `LedgerBlockExt::balance` over a
/// bare [`LedgerBlock`] existed until the PR-SJ-1b review and was
/// deleted rather than documented-around: a scan-derived block cannot
/// see the dispatch-authored lock facts (C7), so every caller had to
/// hand-thread a lock map it had no way to obtain honestly. Anything
/// that genuinely needs a transfer-slice balance calls
/// [`BalanceSummary::compute`] and passes the send journal explicitly.
pub trait WalletLedgerExt {
    /// The balance at the wallet's synced tip under the session's reorg
    /// depth (`reorg_depth`, see [`shekyl_engine_state::SpendHorizon`]),
    /// every spendable output counted as served; for a wallet that has
    /// scanned nothing, [`BalanceSummary::unscanned`].
    fn balance(&self, reorg_depth: BlockCount) -> BalanceSummary;

    /// The balance at the wallet's synced tip under the session's reorg
    /// depth, a spendable output the wallet's curve tree cannot serve yet
    /// at that tip's horizon (`served` is false) counted as
    /// [`BalanceSummary::syncing`].
    fn balance_served(
        &self,
        reorg_depth: BlockCount,
        served: impl Fn(shekyl_engine_state::SpendHorizon, &TransferDetails) -> bool,
    ) -> BalanceSummary;

    /// The balance at an explicit horizon (tests / historical views).
    fn balance_at(&self, horizon: shekyl_engine_state::SpendHorizon) -> BalanceSummary;
}

impl WalletLedgerExt for shekyl_engine_state::WalletLedger {
    fn balance(&self, reorg_depth: BlockCount) -> BalanceSummary {
        self.balance_served(reorg_depth, |_, _| true)
    }

    fn balance_served(
        &self,
        reorg_depth: BlockCount,
        served: impl Fn(shekyl_engine_state::SpendHorizon, &TransferDetails) -> bool,
    ) -> BalanceSummary {
        match self.ledger.height() {
            Some(tip) => BalanceSummary::compute(
                self.ledger.transfers(),
                shekyl_engine_state::SpendHorizon::at_tip(tip, reorg_depth),
                &self.send_journal,
                served,
            ),
            None => BalanceSummary::unscanned(&self.send_journal),
        }
    }

    fn balance_at(&self, horizon: shekyl_engine_state::SpendHorizon) -> BalanceSummary {
        BalanceSummary::compute_all_served(self.ledger.transfers(), horizon, &self.send_journal)
    }
}

#[cfg(test)]
mod x5_eligible_height_tests {
    use super::*;
    use crate::output::WalletOutput;
    use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, Scalar};
    use shekyl_curve_primitives::Commitment;
    use shekyl_engine_state::transfer::SPENDABLE_AGE;
    use shekyl_types::{BlockHeight, Timelock};

    fn dummy_output() -> WalletOutput {
        let key = &Scalar::from_bytes_mod_order([7u8; 32]) * ED25519_BASEPOINT_TABLE;
        WalletOutput::new_for_test(
            shekyl_types::TxHash::from_bytes([0x11; 32]),
            0,
            1,
            key,
            &Commitment::new(Scalar::ONE, 1_000),
        )
    }

    /// Baseline: no timelock → `eligible_height = block + SPENDABLE_AGE`.
    #[test]
    fn eligible_height_baseline_is_spendable_age() {
        let td = TransferDetails::from_wallet_output(&dummy_output(), BlockHeight::from_raw(100));
        assert_eq!(
            td.eligible_height,
            shekyl_types::BlockHeight::from_raw(100) + SPENDABLE_AGE
        );
    }

    /// X5 core: a block-based additional timelock (the coinbase +60 lock) floors
    /// `eligible_height` above the flat `+SPENDABLE_AGE`, so selection agrees
    /// with the tree's coinbase insertion height instead of treating the output
    /// as spendable at +SPENDABLE_AGE while its leaf is still absent.
    #[test]
    fn eligible_height_respects_block_timelock() {
        let out =
            dummy_output().with_additional_timelock(Timelock::Block(BlockHeight::from_raw(160)));
        let td = TransferDetails::from_wallet_output(&out, BlockHeight::from_raw(100));
        assert_eq!(
            td.eligible_height,
            shekyl_types::BlockHeight::from_raw(160),
            "block timelock (160) floors eligible_height above block + SPENDABLE_AGE (110)"
        );
    }

    // (The former `eligible_height_ignores_time_timelock` test is retired: the
    // CryptoNote timestamp-form `Timelock::Time` is no longer representable —
    // `Timelock` is block-height-only — so there is nothing to ignore. The
    // former stake-lock floor test is retired with the claim-era staking
    // sweep: TransferDetails no longer carries stake fields.)
}
