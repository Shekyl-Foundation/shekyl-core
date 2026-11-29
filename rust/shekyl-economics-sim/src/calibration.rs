// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! W9 **stuffer** cost model (A4, §12.2 / DQ-2C).
//!
//! **Shape, stated so no future reader imports the wrong threat model.** The D2
//! operand `n` counts the shards **closed** by cumulative archival length —
//! `|pqc_auths| + |prunable|` per transaction, `W` bytes per shard (`SHT-Q2`,
//! `shekyl_types::shard_of`). A stuffer therefore buys **archival bytes per
//! fee**, and the fee is the fixed point of that weight at the run's admission
//! rate. The rate carries its pricer, stamped when the rate is minted
//! ([`crate::fee_model::FeeModel::admission_rate`]: the production relay floor
//! on the lattice, or the control arm's unrounded figure), so the lever is the ratio
//! `archival_len / weight` over the shapes the builder accepts
//! (`1..=MAX_INPUTS` × `MIN_NON_COINBASE_OUTPUTS..=MAX_OUTPUTS`, CEN-I1's
//! floor on the outputs). That ratio is **maximised by
//! inputs, not outputs**: each input carries a hybrid PQC authorisation
//! (prunable) and a share of the FCMP proof (prunable), while each output's
//! bytes are mostly the unprunable prefix the fee pays for and the shard does
//! not count. So the shape is **`MAX_INPUTS`-in /
//! `MIN_NON_COINBASE_OUTPUTS`-out** — the reverse of the
//! J-segment era's 1-in / 16-out *leaf* stuffer, which inflated a count of
//! outputs that the operand no longer measures. It is **not** a
//! black-marble/decoy construct: FCMP++ has no rings; nothing here poisons a
//! decoy pool (the ring-side half of the Rucknium report that FCMP++ deletes).
//!
//! The shape is **searched, not asserted** ([`stuffer_shape`]): the argmax is
//! computed over every shape at the chain's depth, so if a wire change moved
//! the balance the model would follow it. The one-shot (binding, attacker-
//! favouring) cost uses that shape alone; a *sustained* campaign cannot — it
//! consumes `MAX_INPUTS − MIN_NON_COINBASE_OUTPUTS` outputs per transaction, and outputs are
//! conserved — so [`sustained_stuffer_cost_per_shard_atomic`] prices the
//! cheapest producer/consumer **cycle** whose net output balance is zero, and
//! the reports carry both.
//!
//! **DQ-2G / DQ-2C — cost is single-sourced through the production predictor.**
//! Weight comes from `shekyl_tx_weight::predict_weight` (the byte-mirror of
//! `Transaction::write`, hoisted D-1) and archival length from its sibling
//! `predict_archival_len`, pinned to `Transaction::archival_len()` over the
//! whole shape space; `tree_depth` rides the chain's leaf count via the
//! production [`shekyl_curve_tree::segment::outputs_per_node`]. The Monero
//! March-2024 figures are an order-of-magnitude anchor + proof-of-willingness
//! (§12.3 DQ-2C), re-expressed in Shekyl's unit below — never hard-coded.

use serde::{Serialize, Serializer};
use shekyl_curve_tree::segment::outputs_per_node;
use shekyl_tx_weight::{
    converge_weight_fee, converge_weight_fee_by, legal_shapes_at, predict_archival_len,
    predict_weight, InputCount, OutputCount, SpendLayers, MAX_TREE_DEPTH, MIN_SPEND_LAYERS,
};
use shekyl_types::SHARD_LENGTH;

use crate::burden::SHARD_BYTES;
use shekyl_economics::RelayPolicy;

// ── Rucknium March-2024 anchor (DQ-2C; report/calibration only) ──────────────
/// Sustained duration of the incident, days (report §6). Weeks, not a burst.
pub const RUCKNIUM_DURATION_DAYS: u64 = 23;
/// Total spam fees paid, XMR (report §6). ~a quarter-cent per output at the time.
pub const RUCKNIUM_SPAM_FEES_XMR: f64 = 61.5;
/// Total spam bytes, GB (report §6). `20 nanonero/byte × 3.08 GB ≈ 61.6 XMR`.
pub const RUCKNIUM_SPAM_BYTES_GB: f64 = 3.08;
/// The spam's byte volume as Shekyl shards' worth of archival good (`W` per
/// shard) — the replication row. Monero's transaction bytes are
/// prunable-heavy, so this is the volume's order of magnitude in the unit the
/// operand counts, not a claim that every byte would have been archival.
#[must_use]
pub fn rucknium_shards_equivalent() -> u64 {
    (RUCKNIUM_SPAM_BYTES_GB * 1.0e9 / SHARD_BYTES) as u64
}

/// Leaves a tree of depth `j` holds — the production [`outputs_per_node`] —
/// or `None` once that product no longer fits the machine word.
/// `outputs_per_node` is a `const fn` product that overflows `usize` around
/// layer 12 (its own doc) — a panic, not a wrap — so the layer below is
/// checked against the widest per-layer multiplier (the leaf chunk,
/// `outputs_per_node(0)`) before the product is asked for. A capacity that
/// does not fit the word is one no chain can fill.
fn layer_capacity(j: u8) -> Option<u64> {
    let mut cap = outputs_per_node(0);
    for layer in 1..=j {
        if cap > usize::MAX / outputs_per_node(0) {
            return None;
        }
        cap = outputs_per_node(layer);
    }
    Some(cap as u64)
}

/// Curve-tree depth needed to hold `n` leaves — the smallest layer whose
/// [`layer_capacity`] covers `n`, clamped to the proof system's max. Deps the
/// real width logic (DQ-2G dep-don't-mirror), so every transaction's FCMP
/// proof cost rides real chain depth: shallow early, deeper late.
#[must_use]
pub fn tree_depth_for_leaves(n: u64) -> u8 {
    let n = n.max(1);
    for j in 0..=MAX_TREE_DEPTH {
        match layer_capacity(j) {
            Some(cap) if cap >= n => return j.max(1),
            Some(_) => {}
            // Deeper than any chain can be; report the layer rather than
            // ask for a capacity that does not fit.
            None => return j.min(MAX_TREE_DEPTH),
        }
    }
    MAX_TREE_DEPTH
}

/// How a [`PerByteRate`] turns a weight into the fee the wire carries.
///
/// Production rates use the wallet's lattice. The flat control arm's
/// admission rate is a declared departure and stays the unrounded product.
/// Ordering is declaration order, and it is the tie-break after the atomic
/// count on [`PerByteRate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FeePricer {
    /// [`RelayPolicy::quantize`] on the run's lattice, seed 0: a no-change
    /// wallet spend under the run's relay policy.
    Lattice(RelayPolicy),
    /// `checked_mul`, seed 0.
    Unrounded,
}

/// A fee rate: atomic units per byte of transaction weight, and the
/// [`FeePricer`] that charges that weight.
///
/// A type of its own so that a rate cannot be passed where a leaf count, a
/// depth or a shard count is expected — the functions that take one take
/// several other integers beside it. The pricer is part of the rate. A
/// lattice rate and an unrounded rate of the same count are different
/// rates, and [`Self::with_atomic`] keeps the pricer of the rate it was
/// raised from.
///
/// Ordering is the atomic count, then the pricer. The serialized form is
/// the count alone: a report prints that number, and the pricer stays on
/// the in-memory rate that produced it. There is no `Deserialize`. A bare
/// number has no pricer, and reading one back would invent one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PerByteRate {
    atomic: u64,
    pricer: FeePricer,
}

impl Serialize for PerByteRate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.atomic)
    }
}

impl PerByteRate {
    /// A production rate. The wallet's lattice under the run's relay
    /// policy prices it.
    #[must_use]
    pub const fn lattice(atomic_per_byte: u64, relay: &RelayPolicy) -> Self {
        Self {
            atomic: atomic_per_byte,
            pricer: FeePricer::Lattice(*relay),
        }
    }

    /// The flat control arm's admission rate. The unrounded product prices it.
    #[must_use]
    pub const fn unrounded(atomic_per_byte: u64) -> Self {
        Self {
            atomic: atomic_per_byte,
            pricer: FeePricer::Unrounded,
        }
    }

    #[must_use]
    pub const fn atomic(self) -> u64 {
        self.atomic
    }

    #[must_use]
    pub const fn pricer(self) -> FeePricer {
        self.pricer
    }

    /// The same pricer at a new count. The relay stuffer's outranking rate
    /// is the floor it was raised from.
    #[must_use]
    pub const fn with_atomic(self, atomic_per_byte: u64) -> Self {
        Self {
            atomic: atomic_per_byte,
            pricer: self.pricer,
        }
    }
}

/// A price a caller has committed to folding or printing.
///
/// `None` is a rate that does not fit a fee in `u64`. A search skips that
/// shape. A caller that already chose the shape refuses here; the panic
/// points at that caller. [`Shape::tx_fee_atomic`] itself stays `Option`.
#[must_use]
#[track_caller]
pub(crate) fn required_price<T>(price: Option<T>) -> T {
    price.expect("the rate does not price this shape")
}

/// A transaction shape the builder accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub n_in: InputCount,
    pub n_out: OutputCount,
}

impl Shape {
    /// Block weight of one transaction of this shape at `tree_depth`, paying
    /// `rate`. The weight includes `varint(fee)`, so the fee is the fixed
    /// point and this is [`predict_weight`] at that fee. Integer throughout
    /// (DQ-2G). `None` when the fee or the weight does not fit in `u64`.
    #[must_use]
    pub fn tx_weight(self, tree_depth: u8, rate: PerByteRate) -> Option<u64> {
        let fee = self.tx_fee_atomic(tree_depth, rate)?;
        u64::try_from(predict_weight(
            self.n_in,
            self.n_out,
            spend_layers(tree_depth).as_proof(),
            fee,
        ))
        .ok()
    }

    /// The fee one transaction of this shape pays at `tree_depth`.
    ///
    /// The rate's pricer decides the loop. [`FeePricer::Lattice`] is the
    /// wallet's no-change call: [`converge_weight_fee_by`] from seed 0 with
    /// `quantized_fee`. [`FeePricer::Unrounded`] is the flat control arm's
    /// admission rate. `None` is a fee that does not fit in `u64`. A search
    /// skips that shape; [`required_price`] is the caller that already chose one.
    #[must_use]
    pub fn tx_fee_atomic(self, tree_depth: u8, rate: PerByteRate) -> Option<u64> {
        let rate_per_weight = rate.atomic();
        match rate.pricer() {
            FeePricer::Lattice(relay) => converge_weight_fee_by(
                self.n_in,
                self.n_out,
                spend_layers(tree_depth).as_proof(),
                0,
                |weight| relay.quantize(weight, rate_per_weight),
            ),
            FeePricer::Unrounded => converge_weight_fee(
                rate_per_weight,
                self.n_in,
                self.n_out,
                spend_layers(tree_depth).as_proof(),
            ),
        }
    }

    /// Archival bytes one transaction of this shape adds to the fold at
    /// `tree_depth` — what the operand counts.
    #[must_use]
    pub fn archival_bytes(self, tree_depth: u8) -> u64 {
        predict_archival_len(self.n_in, self.n_out, spend_layers(tree_depth).as_proof()) as u64
    }

    /// Outputs created minus outputs consumed: positive for a producer,
    /// negative for a consumer. A sustained campaign's shapes must net to zero.
    #[must_use]
    pub fn net_outputs(self) -> i64 {
        self.n_out.get() as i64 - self.n_in.get() as i64
    }

    /// `"8-in/2-out"`, for the reports.
    #[must_use]
    pub fn label(self) -> String {
        format!("{}-in/{}-out", self.n_in.get(), self.n_out.get())
    }
}

/// The depth a spend in this sim proves under.
///
/// The chain's layer count can be one, and a one-layer tree has nothing to
/// spend. The spend, its shape, and its weight all use the shallowest mineable
/// tree. A depth past the protocol maximum is a bug in the depth map.
pub(crate) fn spend_layers(tree_depth: u8) -> SpendLayers {
    if tree_depth < MIN_SPEND_LAYERS {
        SpendLayers::SHALLOWEST
    } else {
        SpendLayers::new(tree_depth).expect("the sim's depth stays within the protocol maximum")
    }
}

/// Every shape consensus can mine at `layers`, read from the wire's
/// legal-shape function (`ICD-R1`).
pub(crate) fn all_shapes(layers: SpendLayers) -> impl Iterator<Item = Shape> {
    legal_shapes_at(layers).map(|(n_in, n_out)| Shape { n_in, n_out })
}

/// Fee per archival byte of `shape` at `tree_depth`, as a rational
/// `(fee, bytes)`; compared cross-multiplied so the argmax is exact.
/// `None` when the shape's fee does not fit.
fn fee_per_archival(shape: Shape, tree_depth: u8, rate: PerByteRate) -> Option<(u128, u128)> {
    Some((
        u128::from(shape.tx_fee_atomic(tree_depth, rate)?),
        u128::from(shape.archival_bytes(tree_depth).max(1)),
    ))
}

fn cheaper(a: (u128, u128), b: (u128, u128)) -> bool {
    // a.fee / a.bytes < b.fee / b.bytes
    a.0 * b.1 < b.0 * a.1
}

/// The **max-archival-per-fee** shape at `tree_depth` — the one-shot
/// stuffer's transaction, searched over every shape the builder accepts.
/// `None` when no shape's fee fits in `u64`.
#[must_use]
pub fn stuffer_shape(tree_depth: u8, rate: PerByteRate) -> Option<Shape> {
    all_shapes(spend_layers(tree_depth))
        .filter_map(|s| fee_per_archival(s, tree_depth, rate).map(|ratio| (s, ratio)))
        .fold(
            None,
            |best: Option<(Shape, (u128, u128))>, cand| match best {
                Some(b) if !cheaper(cand.1, b.1) => Some(b),
                _ => Some(cand),
            },
        )
        .map(|(shape, _)| shape)
}

/// The **max-archival-per-block** figure at `tree_depth`: the most archival
/// bytes any single shape the builder accepts can land in one block of
/// `block_weight`, `max over shapes of ⌊block_weight / weight⌋ · archival_len`.
/// This is **not** [`stuffer_shape`]'s packing: the fee-per-byte argmin is the
/// cheapest shape, but only whole transactions fit a finite block, so a
/// shape with a slightly worse ratio and a smaller remainder can land more
/// bytes, and which shape wins changes with depth (§5.37.2's table). The
/// physical ceiling on the fold's slew is this search, not the cost search.
#[must_use]
pub fn max_archival_bytes_per_block(block_weight: u64, tree_depth: u8, rate: PerByteRate) -> u64 {
    all_shapes(spend_layers(tree_depth))
        .filter_map(|s| {
            let weight = s.tx_weight(tree_depth, rate)?;
            Some(if weight == 0 {
                0
            } else {
                (block_weight / weight).saturating_mul(s.archival_bytes(tree_depth))
            })
        })
        .max()
        .unwrap_or(0)
}

impl Shape {
    /// Transactions of this shape at `tree_depth` that land `bytes` of
    /// archival good: `⌈bytes / archival_bytes⌉`.
    fn txs_for_archival_bytes(self, tree_depth: u8, bytes: u128) -> u128 {
        bytes.div_ceil(u128::from(self.archival_bytes(tree_depth).max(1)))
    }
}

/// Transactions of [`stuffer_shape`] that close one shard — `W` archival
/// bytes — at `tree_depth`. The per-depth rate the reports print; a campaign
/// is priced by [`stuffer_campaign`], not by multiplying this. `None` when
/// the stuffer shape does not price.
#[must_use]
pub fn stuffer_txs_per_shard(tree_depth: u8, rate: PerByteRate) -> Option<u64> {
    let shape = stuffer_shape(tree_depth, rate)?;
    let txs = shape.txs_for_archival_bytes(tree_depth, u128::from(SHARD_LENGTH.to_raw()));
    Some(u64::try_from(txs).unwrap_or(u64::MAX))
}

/// Transactions of a shape minting `n_out` outputs each that a tree of
/// `leaves` outputs absorbs **before it deepens past `depth`**. A transaction
/// is built — and its FCMP proof priced — against the tree as it stands, so
/// the `k`-th (from 0) sees `leaves + k · n_out` outputs and is at `depth`
/// while that is within the layer's capacity. Unbounded at the deepest layer
/// and past the representable capacities (no chain gets there).
fn stuffer_txs_before_deepening(depth: u8, leaves: u64, n_out: u64) -> u128 {
    if depth >= MAX_TREE_DEPTH {
        return u128::MAX;
    }
    match layer_capacity(depth) {
        None => u128::MAX,
        Some(cap) => u128::from(cap.saturating_sub(leaves) / n_out.max(1)) + 1,
    }
}

/// One **one-shot** stuffer campaign: every transaction is the
/// max-archival-per-fee shape, outputs assumed on hand. The binding
/// (attacker-favouring) figure. Integer (DQ-2G).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StufferCampaign {
    /// Transactions sent.
    pub txs: u64,
    /// Weight-fees paid, atomic.
    pub cost_atomic: u128,
}

/// The campaign that closes `delta` more shards — `delta · W` archival bytes —
/// against a curve tree of `honest_leaves` outputs, **integrated across the
/// tree-layer boundaries its own outputs cross**: each transaction is priced
/// at the depth the tree has when it is built, so a campaign that deepens
/// the tree pays the shallower fee up to the crossing and the deeper one
/// after it, with the deeper shape's bytes counted from there. Pricing the
/// whole campaign at the final depth would charge every transaction before
/// the crossing the wrong proof size.
///
/// The transaction count is **rounded once**, at the end: within a layer
/// whole transactions land exact bytes, and only the last segment carries
/// the ceiling. Rounding per shard and multiplying would reset the fold
/// remainder at every boundary and overstate the count by up to `delta − 1`
/// transactions. The fold's position inside the current shard when the
/// campaign starts is not modelled (the operand is a shard count): it can
/// only lower the count, by under one shard's worth of transactions.
/// `None` when a segment's shape does not price.
#[must_use]
pub fn stuffer_campaign(
    honest_leaves: u64,
    delta: u64,
    rate: PerByteRate,
) -> Option<StufferCampaign> {
    let mut remaining = u128::from(SHARD_LENGTH.to_raw()) * u128::from(delta);
    let mut leaves = honest_leaves;
    let mut txs = 0u64;
    let mut cost_atomic = 0u128;
    while remaining > 0 {
        let depth = tree_depth_for_leaves(leaves);
        let shape = stuffer_shape(depth, rate)?;
        let fee = shape.tx_fee_atomic(depth, rate)?;
        let n_out = shape.n_out.get() as u64;
        let to_finish = shape.txs_for_archival_bytes(depth, remaining);
        let take = to_finish.min(stuffer_txs_before_deepening(depth, leaves, n_out));
        // `take ≥ 1` (both operands are), so every pass retires bytes and the
        // loop terminates; `take < to_finish` leaves `remaining > 0`.
        remaining = remaining.saturating_sub(take * u128::from(shape.archival_bytes(depth).max(1)));
        cost_atomic += take * u128::from(fee);
        let take = u64::try_from(take).unwrap_or(u64::MAX);
        txs = txs.saturating_add(take);
        leaves = leaves.saturating_add(take.saturating_mul(n_out));
    }
    Some(StufferCampaign { txs, cost_atomic })
}

/// Attacker cost (atomic) to close one more shard — `W` archival bytes —
/// against a tree of `honest_leaves`: [`stuffer_campaign`] at `delta = 1`.
/// The per-shard rate the reports print; a campaign of `delta` shards is
/// priced by the campaign function, not by multiplying this. `None` when
/// the campaign does not price.
#[must_use]
pub fn stuffer_cost_per_shard_atomic(honest_leaves: u64, rate: PerByteRate) -> Option<u128> {
    Some(stuffer_campaign(honest_leaves, 1, rate)?.cost_atomic)
}

/// Attacker cost (atomic) to close one more shard under **output
/// conservation**: the cheapest producer/consumer cycle whose net output
/// balance is zero. For a consumer `C` (`net < 0`) and producer `P`
/// (`net > 0`), a cycle of `net_P` copies of `C` and `−net_C` copies of `P`
/// nets to zero; a shape with `net ≥ 0` is a cycle on its own. Cost per shard
/// is `⌈W · fee_cycle / bytes_cycle⌉`. The sustained figure a campaign that
/// has to mint its own inputs actually pays; reported beside the one-shot
/// cost, which stays the gate's input.
///
/// **Pairs are complete, not a shortcut.** Minimising `Σλ·fee / Σλ·bytes`
/// over shape weights `λ ≥ 0` under `Σλ·net = 0` is a linear-fractional
/// program; after the Charnes–Cooper transform it is a linear program with
/// two equality constraints (the balance and the normalisation), so a basic
/// optimum has at most two shapes with non-zero weight. Searching triples
/// would find nothing cheaper. `None` when no shape prices, or no cycle does.
#[must_use]
pub fn sustained_stuffer_cost_per_shard_atomic(
    chain_leaves: u64,
    rate: PerByteRate,
) -> Option<u128> {
    let depth = tree_depth_for_leaves(chain_leaves);
    let shapes: Vec<(Shape, (u128, u128))> = all_shapes(spend_layers(depth))
        .filter_map(|s| fee_per_archival(s, depth, rate).map(|ratio| (s, ratio)))
        .collect();
    let mut best: Option<(u128, u128)> = None;
    let mut consider = |cycle: (u128, u128)| {
        if best.is_none_or(|b| cheaper(cycle, b)) {
            best = Some(cycle);
        }
    };
    for &(c, (fee_c, bytes_c)) in &shapes {
        let net_c = c.net_outputs();
        if net_c >= 0 {
            consider((fee_c, bytes_c));
            continue;
        }
        let need = u128::from(net_c.unsigned_abs());
        for &(p, (fee_p, bytes_p)) in &shapes {
            let net_p = p.net_outputs();
            if net_p <= 0 {
                continue;
            }
            let copies_c = u128::from(net_p.unsigned_abs());
            consider((
                copies_c * fee_c + need * fee_p,
                copies_c * bytes_c + need * bytes_p,
            ));
        }
    }
    let (fee, bytes) = best?;
    Some((u128::from(SHARD_LENGTH.to_raw()) * fee).div_ceil(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::SimParams;
    use crate::fee_model::SECTION_12_13_ADMISSION_RATE as CONTROL;
    use shekyl_tx_weight::MAX_OUTPUTS;
    use shekyl_wire::transaction::MIN_NON_COINBASE_OUTPUTS;

    /// The relay floor at the penalty-free zone with `C = 1`, at the tail
    /// subsidy and at genesis, with the control arm's 300 between them. The
    /// two ends are the floor's owner at the curve's two ends
    /// (`FEE_LADDER_DERIVATION.md` FL-V11), not figures restated here: 20
    /// and 34 133 atomic per byte on the shipped curve.
    fn priced<T>(price: Option<T>) -> T {
        price.expect("priced")
    }

    fn rates() -> [PerByteRate; 3] {
        use shekyl_economics::fee::{relay_fee_floor, FeeCorrection};
        use shekyl_economics::{
            base_block_reward, tail_subsidy_per_block, EconomicParams,
            RELAY_FLOOR_REFERENCE_TX_WEIGHT,
        };

        let params = EconomicParams::default();
        let floor_at = |reward: u64| {
            PerByteRate::lattice(
                relay_fee_floor(
                    reward,
                    params.full_reward_zone,
                    RELAY_FLOOR_REFERENCE_TX_WEIGHT,
                    FeeCorrection::UNITY,
                    &params,
                ),
                shekyl_economics::relay_policy(),
            )
        };
        let tail = floor_at(tail_subsidy_per_block(&params).expect("tail"));
        let genesis = floor_at(base_block_reward(0, &params).expect("genesis reward"));
        assert!(
            tail < CONTROL && CONTROL < genesis,
            "the three rates are ordered"
        );
        [tail, CONTROL, genesis]
    }

    #[test]
    fn tree_depth_monotone_and_bounded() {
        // Deeper chains need deeper trees; always in [1, MAX].
        let d_small = tree_depth_for_leaves(1_000);
        let d_big = tree_depth_for_leaves(5_000_000_000);
        assert!((1..=MAX_TREE_DEPTH).contains(&d_small));
        assert!(d_big >= d_small);
        // A chain holding exactly one layer-2 node's capacity sits at depth 2.
        assert_eq!(tree_depth_for_leaves(outputs_per_node(2) as u64), 2);
    }

    #[test]
    fn stuffer_shape_is_max_inputs_min_outputs() {
        // Inputs carry the archival bytes (PQC auth + FCMP share, both
        // prunable); outputs carry unprunable prefix the fee pays for and the
        // operand does not count. So the argmax is the most inputs a minimum-output
        // spend can carry at that depth — and the J-segment era's 1-in/16-out leaf stuffer is
        // now among the DEAREST shapes per archival byte.
        //
        // TRIPWIRE, not a regression check: `stuffer_shape` SEARCHES, so a
        // wire-format change that moved the archival/weight balance would be
        // followed by the model and fail only here. On failure the model is
        // right and this expectation is stale — re-read the prose that quotes
        // the shape (ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md §12.13) and
        // update both.
        //
        // The shape is a ratio of bytes, so it must not depend on the rate:
        // checked at the tail-era floor, the control arm's figure and the
        // genesis floor, which span the range the chain serves.
        for rate in rates() {
            for depth in 2..=MAX_TREE_DEPTH {
                // The most inputs consensus mines at the minimum output count
                // at this depth: the cap until the proof grows past the weight
                // limit (21 at depth 5, 18 at depth 14).
                let max_in = all_shapes(spend_layers(depth))
                    .filter(|shape| shape.n_out.get() == MIN_NON_COINBASE_OUTPUTS)
                    .map(|shape| shape.n_in.get())
                    .max()
                    .expect("a minimum-output spend is legal at every depth");
                let s = priced(stuffer_shape(depth, rate));
                assert_eq!(
                    (s.n_in.get(), s.n_out.get()),
                    (max_in, MIN_NON_COINBASE_OUTPUTS),
                    "depth {depth} at {rate:?}: the archival/weight balance moved — the \
                     searched shape is now {}-in/{}-out; update the model's prose and \
                     §12.13, this is not a regression",
                    s.n_in.get(),
                    s.n_out.get()
                );
                let leafy = Shape {
                    n_in: InputCount::clamped(1),
                    n_out: OutputCount::clamped(MAX_OUTPUTS),
                };
                assert!(cheaper(
                    priced(fee_per_archival(s, depth, rate)),
                    priced(fee_per_archival(leafy, depth, rate))
                ));
            }
        }
    }

    #[test]
    fn layer_capacity_is_the_depth_boundary() {
        // `tree_depth_for_leaves` and the campaign integrator read the same
        // boundary: a tree filled exactly to a layer's capacity is at that
        // depth; one more leaf deepens it.
        for j in 2..=6u8 {
            let cap = layer_capacity(j).expect("single-digit layers fit the word");
            assert_eq!(tree_depth_for_leaves(cap), j);
            assert_eq!(tree_depth_for_leaves(cap + 1), j + 1);
        }
        assert!(layer_capacity(MAX_TREE_DEPTH).is_none());
    }

    #[test]
    fn campaign_rounds_once_and_is_never_dearer_than_per_shard_times_delta() {
        // Inside one layer the only difference between the campaign and
        // `delta` per-shard campaigns is the rounding, so start the tree at
        // the bottom of a layer wide enough that no sweep delta here deepens it.
        let leaves = layer_capacity(4).unwrap() + 1_000;
        let depth = tree_depth_for_leaves(leaves);
        let shape = priced(stuffer_shape(depth, CONTROL));
        let fee = u128::from(priced(shape.tx_fee_atomic(depth, CONTROL)));
        let per_shard = priced(stuffer_cost_per_shard_atomic(leaves, CONTROL));
        for delta in [1u64, 2, 7, 250, 4_096] {
            let campaign = priced(stuffer_campaign(leaves, delta, CONTROL));
            assert_eq!(
                tree_depth_for_leaves(leaves + campaign.txs * shape.n_out.get() as u64),
                depth,
                "delta {delta} deepened the tree; this test's premise is one layer"
            );
            let naive = per_shard * u128::from(delta);
            // Rounding once can only drop whole transactions the per-shard
            // ceiling counted twice: at most `delta − 1` of them.
            assert!(
                campaign.cost_atomic <= naive,
                "delta {delta}: {} > {naive}",
                campaign.cost_atomic
            );
            assert!(
                campaign.cost_atomic + fee * u128::from(delta - 1) >= naive,
                "delta {delta}: campaign dropped more than delta − 1 transactions"
            );
            assert_eq!(campaign.cost_atomic, u128::from(campaign.txs) * fee);
        }
        assert_eq!(
            priced(stuffer_campaign(leaves, 1, CONTROL)).cost_atomic,
            per_shard
        );
    }

    #[test]
    fn campaign_crossing_a_layer_boundary_is_priced_per_segment() {
        // Start just under the layer-4 capacity so a 100-shard campaign
        // deepens the tree part-way: the transactions before the crossing
        // are priced at depth 4, the rest at depth 5 with depth-5 bytes.
        let cap = layer_capacity(4).unwrap();
        let leaves = cap - 1_000;
        let delta = 100u64;
        let shallow = tree_depth_for_leaves(leaves);
        assert_eq!(shallow, 4);
        let s4 = priced(stuffer_shape(shallow, CONTROL));
        let n_out = s4.n_out.get() as u64;
        // The k-th transaction (from 0) sees `leaves + k·n_out`; it is at
        // depth 4 while that is ≤ cap.
        let first = (cap - leaves) / n_out + 1;
        let bytes_total = u128::from(SHARD_LENGTH.to_raw()) * u128::from(delta);
        let bytes_after = bytes_total - u128::from(first) * u128::from(s4.archival_bytes(shallow));
        let deep = tree_depth_for_leaves(leaves + first * n_out);
        assert_eq!(deep, 5, "the campaign must actually cross");
        let s5 = priced(stuffer_shape(deep, CONTROL));
        let rest = bytes_after.div_ceil(u128::from(s5.archival_bytes(deep)));
        assert!(rest > 0, "the campaign must continue past the crossing");

        let campaign = priced(stuffer_campaign(leaves, delta, CONTROL));
        assert_eq!(u128::from(campaign.txs), u128::from(first) + rest);
        assert_eq!(
            campaign.cost_atomic,
            u128::from(first) * u128::from(priced(s4.tx_fee_atomic(shallow, CONTROL)))
                + rest * u128::from(priced(s5.tx_fee_atomic(deep, CONTROL)))
        );
        // And it is neither flat pricing: the crossing is visible in the figure.
        let flat = |d: u8| {
            let shape = priced(stuffer_shape(d, CONTROL));
            shape.txs_for_archival_bytes(d, bytes_total)
                * u128::from(priced(shape.tx_fee_atomic(d, CONTROL)))
        };
        assert_ne!(campaign.cost_atomic, flat(shallow));
        assert_ne!(campaign.cost_atomic, flat(deep));
    }

    #[test]
    fn max_archival_per_block_is_a_search_not_the_cost_shape() {
        // The physical ceiling is argmax ⌊B/w⌋·archival over every shape; the
        // fee-per-byte argmin is a candidate, never above the max. At the
        // surge ceiling the two differ: whole transactions, finite block.
        let block_weight = crate::swing::block_weight_penalty_free(&SimParams::default());
        let mut differs_somewhere = false;
        for depth in 2..=MAX_TREE_DEPTH {
            let best = max_archival_bytes_per_block(block_weight, depth, CONTROL);
            let s = priced(stuffer_shape(depth, CONTROL));
            let cost_shape =
                (block_weight / priced(s.tx_weight(depth, CONTROL))) * s.archival_bytes(depth);
            assert!(best >= cost_shape, "depth {depth}: {best} < {cost_shape}");
            assert!(
                best <= block_weight,
                "archival bytes cannot exceed the block"
            );
            differs_somewhere |= best > cost_shape;
        }
        assert!(
            differs_somewhere,
            "the search never beat the cost shape — if the wire format moved so the \
             two coincide at every depth, this expectation is stale, not the model"
        );
    }

    /// On demand (`ECONOMICS_SIM_PRODUCTION_REBASE.md` §5.37.2): the
    /// stuffers' shapes at every depth the tree reaches, at each of the three
    /// rates [`rates`] names. Per depth: the one-shot shape (least fee per
    /// archival byte), its runner-up and how much dearer it is; the shape
    /// landing the most archival bytes in a block at the surge ceiling, its
    /// runner-up and how many fewer bytes it lands; and the one-shot and
    /// sustained costs per shard at the depth's first leaf. Prints the table
    /// a change to the shape space is read against; asserts only that every
    /// depth prices.
    #[test]
    #[ignore = "on demand: prints the stuffer calibration by depth (§5.37.2)"]
    fn stuffer_calibration_by_depth() {
        let block_weight = crate::swing::block_weight_penalty_free(&SimParams::default());
        let ppm = |num: u128, den: u128| num.saturating_mul(1_000_000) / den.max(1);
        for rate in rates() {
            println!(
                "rate {} atomic/B, ceiling {block_weight} B/block, outputs from {}",
                rate.atomic(),
                all_shapes(SpendLayers::SHALLOWEST)
                    .map(|s| s.n_out.get())
                    .min()
                    .expect("a shape"),
            );
            println!(
                "depth  one-shot  runner-up  dearer(ppm)  ceiling  bytes/block  runner-up  fewer(ppm)  cost/shard  sustained"
            );
            for depth in 1..=MAX_TREE_DEPTH {
                let leaves = match depth {
                    1 => 1,
                    d => match layer_capacity(d - 1) {
                        Some(cap) => cap + 1,
                        None => continue,
                    },
                };
                let mut by_fee: Vec<(Shape, (u128, u128))> = all_shapes(spend_layers(depth))
                    .filter_map(|s| fee_per_archival(s, depth, rate).map(|r| (s, r)))
                    .collect();
                by_fee.sort_by(|a, b| (a.1 .0 * b.1 .1).cmp(&(b.1 .0 * a.1 .1)));
                let (best, (bf, bb)) = by_fee[0];
                let (second, (sf, sb)) = by_fee[1];
                let dearer = ppm(sf * bb, bf * sb).saturating_sub(1_000_000);
                let mut by_block: Vec<(Shape, u64)> = all_shapes(spend_layers(depth))
                    .filter_map(|s| {
                        let w = s.tx_weight(depth, rate)?;
                        (w > 0).then(|| (s, (block_weight / w) * s.archival_bytes(depth)))
                    })
                    .collect();
                by_block.sort_by(|a, b| b.1.cmp(&a.1));
                let (top, top_bytes) = by_block[0];
                let (next, next_bytes) = by_block[1];
                let fewer = 1_000_000u128
                    .saturating_sub(ppm(u128::from(next_bytes), u128::from(top_bytes)));
                let one_shot = priced(stuffer_cost_per_shard_atomic(leaves, rate));
                let sustained = priced(sustained_stuffer_cost_per_shard_atomic(leaves, rate));
                println!(
                    "{depth:>5}  {:>8}  {:>9}  {dearer:>11}  {:>7}  {top_bytes:>11}  {:>9}  {fewer:>10}  {one_shot:>10}  {sustained:>9}",
                    best.label(),
                    second.label(),
                    top.label(),
                    next.label(),
                );
            }
        }
    }

    #[test]
    fn cost_per_shard_is_txs_times_fee_and_sustained_is_dearer() {
        let leaves = 100_000;
        let depth = tree_depth_for_leaves(leaves);
        let shape = priced(stuffer_shape(depth, CONTROL));
        let expected = u128::from(priced(stuffer_txs_per_shard(depth, CONTROL)))
            * u128::from(priced(shape.tx_fee_atomic(depth, CONTROL)));
        assert_eq!(
            priced(stuffer_cost_per_shard_atomic(leaves, CONTROL)),
            expected
        );
        assert!(expected > 0);
        // Conserving outputs can only add producer transactions to the mix.
        let sustained = priced(sustained_stuffer_cost_per_shard_atomic(leaves, CONTROL));
        assert!(sustained >= expected, "{sustained} < {expected}");
        // …and never by more than the dearest single producer would cost.
        let leafy = Shape {
            n_in: InputCount::clamped(1),
            n_out: OutputCount::clamped(MAX_OUTPUTS),
        };
        let all_leafy = (u128::from(SHARD_LENGTH.to_raw())
            * u128::from(priced(leafy.tx_fee_atomic(depth, CONTROL))))
        .div_ceil(u128::from(leafy.archival_bytes(depth)));
        assert!(sustained <= all_leafy);
    }

    #[test]
    fn at_the_control_rate_a_shard_costs_about_one_skl() {
        // W = 3 MB of archival good at 300 atomic/byte of WEIGHT: weight ≳
        // archival, so a shard is on the order of W × 300 ≈ 0.9 SKL. This is
        // the §12.13 figure, and it is a fact about the control arm's rate
        // only: the chain serves no such rate (see the next test).
        let early = priced(stuffer_cost_per_shard_atomic(30_000, CONTROL));
        let one_skl = u128::from(crate::burden::COIN);
        assert!(
            (one_skl / 2..=2 * one_skl).contains(&early),
            "early {early}"
        );
    }

    #[test]
    fn depth_barely_moves_the_cost_of_a_shard_at_any_rate() {
        // Deeper trees grow the FCMP proof — which is archival good the
        // stuffer is buying — so depth moves the archival/weight RATIO, not
        // the price, and only by a few percent (measured 2026-10-01 at the
        // control rate: +1.3 % one-shot, −2.6 % sustained, depth 1 → 6). The
        // leaf era's "cheapest early" was a lever; byte-keyed it is noise.
        // Pinned as a bound, not a direction, because integer tx-per-shard
        // rounding makes the sign depth-local. A ratio of bytes, so it holds
        // at every rate.
        for rate in rates() {
            let early = priced(stuffer_cost_per_shard_atomic(30_000, rate));
            let late = priced(stuffer_cost_per_shard_atomic(5_000_000_000, rate));
            let (lo, hi) = (early.min(late), early.max(late));
            assert!(
                hi * 100 <= lo * 105,
                "{rate:?}: depth moves the cost by >5%: {early} vs {late}"
            );
        }
    }

    #[test]
    fn the_cost_of_a_shard_follows_the_rate() {
        // The rate is the whole of the price: the same campaign at two rates
        // costs in their ratio, to within the fee's own varint (a byte or two
        // of each transaction's weight). So a shard is dear to stuff at the
        // genesis floor and cheap at the tail floor — the floor's span from
        // genesis to the tail (`FEE_LADDER_DERIVATION.md` FL-V11) is a span
        // of stuffing cost.
        let leaves = 30_000;
        let [tail, _, genesis] = rates();
        let at_tail = priced(stuffer_cost_per_shard_atomic(leaves, tail));
        let at_genesis = priced(stuffer_cost_per_shard_atomic(leaves, genesis));
        let cost_ratio = at_genesis as f64 / at_tail as f64;
        let rate_ratio = genesis.atomic() as f64 / tail.atomic() as f64;
        assert!(
            (cost_ratio / rate_ratio - 1.0).abs() < 0.001,
            "cost ratio {cost_ratio} vs rate ratio {rate_ratio}"
        );
        let one_skl = u128::from(crate::burden::COIN);
        assert!(at_genesis > 100 * one_skl, "genesis {at_genesis}");
        assert!(at_tail * 10 < one_skl, "tail {at_tail}");
    }

    #[test]
    fn a_rate_keeps_the_pricer_it_was_minted_with() {
        let floor = PerByteRate::lattice(20, shekyl_economics::relay_policy());
        let raised = floor.with_atomic(21);
        assert_eq!(
            raised.pricer(),
            FeePricer::Lattice(*shekyl_economics::relay_policy())
        );
        assert_eq!(raised.atomic(), 21);
        assert_eq!(
            PerByteRate::unrounded(300).with_atomic(301).pricer(),
            FeePricer::Unrounded
        );
        assert_ne!(
            PerByteRate::lattice(300, shekyl_economics::relay_policy()),
            PerByteRate::unrounded(300)
        );
        assert!(
            PerByteRate::lattice(300, shekyl_economics::relay_policy())
                < PerByteRate::unrounded(300)
        );
        assert_eq!(
            serde_json::to_string(&PerByteRate::lattice(300, shekyl_economics::relay_policy()))
                .unwrap(),
            "300"
        );
        assert_eq!(
            serde_json::to_string(&PerByteRate::unrounded(300)).unwrap(),
            "300"
        );
    }

    #[test]
    fn an_unrepresentable_rate_prices_no_shape() {
        let rate = PerByteRate::lattice(u64::MAX, shekyl_economics::relay_policy());
        let shape = Shape {
            n_in: InputCount::clamped(1),
            n_out: OutputCount::clamped(1),
        };
        assert_eq!(shape.tx_fee_atomic(1, rate), None);
        assert_eq!(stuffer_shape(1, rate), None);
        assert_eq!(stuffer_campaign(1_000, 1, rate), None);
        assert_eq!(
            max_archival_bytes_per_block(
                crate::swing::block_weight_penalty_free(&SimParams::default()),
                1,
                rate
            ),
            0
        );
    }
}
