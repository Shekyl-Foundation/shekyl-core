// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause
//! Archive bytes, transaction weights and closure counts from the production partition.
use shekyl_tx_weight::{
    predict_archival_len, predict_weight, InputCount, OutputCount, MAX_TREE_DEPTH,
};
use shekyl_types::{shard_of, ArchivalLength, SHARD_LENGTH};

use crate::calibration::{tree_depth_for_leaves, PerByteRate, Shape};

/// Atomic units per SKL, from the units crate that generates it
/// (`config/consensus_constants.json` `coin`).
pub const COIN: u64 = shekyl_units::ATOMIC_UNITS_PER_SKL;

/// Bytes an archiver stores per closed shard: **`W`**, the archival length of a
/// shard (`shekyl_types::SHARD_LENGTH`, sourced from
/// `config/consensus_constants.json` `archival_shard_length_bytes`; `SHT-Q2`).
/// A shard is *defined* as `W` bytes of archival good — `|pqc_auths| +
/// |prunable|` over its transactions — so this is the unit, not a modelling
/// mean. The partition assigns a transaction to the shard its **starting**
/// offset falls in (`rules/tx.rs`, SHT-Q2), so shard `k` actually holds
/// `W + (overshoot_k − overshoot_{k−1})`: it begins where the previous
/// shard's last transaction ended and ends where its own does. Summed over
/// any run of consecutive shards that **telescopes** — `n` shards hold
/// `n · W` plus under one transaction in total, and a capped holding of
/// `MAX_HOLDINGS_SHARDS` consecutive shards is off from `n · W` by at most
/// two transactions (one at each end). `n · SHARD_BYTES` is therefore exact
/// to within a transaction for the whole-corpus and the capped-holding
/// burdens alike; the per-shard `± one transaction` (≤ 5 % by the §9
/// selection rule) is not an occupancy this omits, it is where one shard's
/// bytes end and the next's begin. The unprunable skeleton every node keeps
/// is excluded from the archival length.
pub const SHARD_BYTES: f64 = SHARD_LENGTH.to_raw() as f64;

/// Outputs per ordinary transaction (1-in / 2-out typical traffic). Drives the
/// honest **curve-tree depth** (`leaves = tx_volume · this`), which sets the
/// FCMP proof size in every transaction's archival length. The **stuffer**
/// uses the archival-per-fee shape instead (`calibration.rs`, DQ-2C directive
/// 2), not this value.
pub const OUTPUTS_PER_TX_NORMAL: u64 = 2;

/// The ordinary transaction's shape: 1-in / 2-out, the pair whose output
/// count [`OUTPUTS_PER_TX_NORMAL`] is.
#[must_use]
pub fn normal_tx_shape() -> (InputCount, OutputCount) {
    (InputCount::clamped(1), OutputCount::clamped(2))
}

/// Archival bytes one ordinary (1-in / 2-out) transaction adds to the fold
/// when the curve tree holds `chain_leaves` outputs — the production
/// predictor's archival length at the spend depth its fee prices
/// ([`spend_layers`](crate::calibration::spend_layers)), never a byte model of
/// the sim's own (DQ-2G dep-don't-mirror). Fee-independent: the fee varint is
/// in the unprunable prefix.
#[must_use]
pub fn normal_tx_archival_bytes(chain_leaves: u64) -> u64 {
    let (n_in, n_out) = normal_tx_shape();
    predict_archival_len(
        n_in,
        n_out,
        crate::calibration::spend_layers(tree_depth_for_leaves(chain_leaves)).as_proof(),
    ) as u64
}

/// Fee of one ordinary (1-in / 2-out) transaction when the curve tree holds
/// `chain_leaves` outputs and weight is priced at `rate`. The rate carries
/// its pricer ([`Shape::tx_fee_atomic`](crate::calibration::Shape::tx_fee_atomic)).
/// `None` when that fee does not fit in `u64`.
#[must_use]
pub(crate) fn ordinary_tx_fee(chain_leaves: u64, rate: PerByteRate) -> Option<u64> {
    let (n_in, n_out) = normal_tx_shape();
    Shape { n_in, n_out }.tx_fee_atomic(tree_depth_for_leaves(chain_leaves), rate)
}

/// Weight of one ordinary (1-in / 2-out) transaction paying `fee_atomic`
/// when the curve tree holds `chain_leaves` outputs — the production
/// predictor's, the fee's varint included, at the spend depth its fee prices
/// ([`spend_layers`](crate::calibration::spend_layers)).
#[must_use]
pub(crate) fn ordinary_tx_weight(chain_leaves: u64, fee_atomic: u64) -> u64 {
    let (n_in, n_out) = normal_tx_shape();
    predict_weight(
        n_in,
        n_out,
        crate::calibration::spend_layers(tree_depth_for_leaves(chain_leaves)).as_proof(),
        fee_atomic,
    ) as u64
}

/// Outputs the honest chain has added, in fold order.
///
/// The fee prices against [`leaves`](Self::leaves) before [`accrue`](Self::accrue):
/// that count is the tree the block's transactions are built against. The
/// engine, the budget and [`HonestFold`] share this one counter rather than
/// growing three.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HonestOutputs {
    cumulative: u64,
}

impl HonestOutputs {
    /// Outputs in the curve tree at this point of the fold.
    #[must_use]
    pub(crate) fn leaves(self) -> u64 {
        self.cumulative
    }

    /// Record `txs` ordinary transactions. Callers price the fee at
    /// [`leaves`](Self::leaves) before this.
    pub(crate) fn accrue(&mut self, txs: u64) {
        self.cumulative += txs * OUTPUTS_PER_TX_NORMAL;
    }
}

/// The honest chain's outputs and the archival bytes those outputs wrote.
///
/// Archival length is read at the pre-block leaf count, then the outputs
/// accrue — the same order [`HonestOutputs`] prices a fee in, so a fold that
/// only charges and a fold that also counts shards cannot disagree about depth.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HonestFold {
    outputs: HonestOutputs,
    cumulative_archival_bytes: u64,
}

impl HonestFold {
    /// Fold `txs` ordinary transactions. Archival bytes use the tree as it
    /// stands; the outputs accrue after.
    pub(crate) fn add_block(&mut self, txs: u64) {
        let per_tx = normal_tx_archival_bytes(self.outputs.leaves());
        self.cumulative_archival_bytes = self
            .cumulative_archival_bytes
            .saturating_add(txs.saturating_mul(per_tx));
        self.outputs.accrue(txs);
    }

    /// Outputs in the curve tree at this point of the fold.
    #[must_use]
    pub(crate) fn leaves(&self) -> u64 {
        self.outputs.leaves()
    }

    /// Archival bytes written so far.
    #[must_use]
    pub(crate) fn archival_bytes(&self) -> u64 {
        self.cumulative_archival_bytes
    }

    /// The D2 operand at this point of the fold — the partition, not a
    /// re-derivation.
    #[must_use]
    pub(crate) fn closed_shard_count(&self) -> u64 {
        closed_shards(self.cumulative_archival_bytes)
    }
}

/// Leaves (outputs) an honest 1-in / 2-out chain holds once it has closed
/// `closed_shard_count` shards — the inverse of the honest fold, for arms that
/// sample the operand `n` directly and need the curve-tree depth at that
/// chain size. `n · W` archival bytes at `normal_tx_archival_bytes` per tx,
/// `OUTPUTS_PER_TX_NORMAL` leaves per tx. The per-tx length depends on the
/// depth, and the depth on the leaf count, so the two are solved together: a
/// pass that is not yet stable has changed the depth, and the depth has at
/// most [`MAX_TREE_DEPTH`] values. A **modelling** map (honest composition),
/// not a consensus derivation: the chain does not record leaves-per-shard.
#[must_use]
pub fn honest_leaves_at_closed_shards(closed_shard_count: u64) -> u64 {
    let bytes = closed_shard_count.saturating_mul(SHARD_LENGTH.to_raw());
    let mut leaves: u64 = 0;
    for _ in 0..=MAX_TREE_DEPTH {
        let per_tx = normal_tx_archival_bytes(leaves).max(1);
        let next = bytes / per_tx * OUTPUTS_PER_TX_NORMAL;
        if next == leaves {
            return leaves;
        }
        leaves = next;
    }
    leaves
}

/// Closed shards (the D2 operand `n`) at a cumulative archival length — the
/// consensus partition [`shard_of`], **not** re-derived (single source). This
/// is what the validator reads at parent state
/// (`shekyl_chain_rules::closed_shards_before` is `shard_of` of the recorded
/// fold), so the sim's `n` and the chain's `n` are one function of one
/// quantity.
#[must_use]
pub fn closed_shards(cumulative_archival_bytes: u64) -> u64 {
    shard_of(ArchivalLength::from_raw(cumulative_archival_bytes)).to_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_shards_is_the_partition() {
        // One shard closes at exactly W archival bytes, not before — the
        // consensus `shard_of`, read through the sim's one call site.
        let w = SHARD_LENGTH.to_raw();
        assert_eq!(closed_shards(w - 1), 0);
        assert_eq!(closed_shards(w), 1);
        assert_eq!(closed_shards(2 * w + 5), 2);
        assert!((SHARD_BYTES - w as f64).abs() < f64::EPSILON);
    }

    #[test]
    fn honest_leaves_inverts_the_fold_to_within_a_shard() {
        // Fold the honest composition forward from the leaves the inverse
        // reports and land back on the same closed-shard count: the two
        // directions share one per-tx length, so they must agree.
        for n in [1u64, 100, 10_000, 1_000_000] {
            let leaves = honest_leaves_at_closed_shards(n);
            let txs = leaves / OUTPUTS_PER_TX_NORMAL;
            let bytes = txs * normal_tx_archival_bytes(leaves);
            let back = closed_shards(bytes);
            assert!(
                back.abs_diff(n) <= 1,
                "n={n}: inverse gave {leaves} leaves, folding back gives n={back}"
            );
        }
        // A 1-in/2-out tx is a few KB of archival good, so W buys hundreds of
        // them: the per-shard leaf count is in the hundreds, not the tens of
        // thousands the retired J-segment held.
        let per_tx = normal_tx_archival_bytes(1_000_000);
        assert!(
            (1_000..20_000).contains(&per_tx),
            "per-tx archival {per_tx}"
        );
    }
}
