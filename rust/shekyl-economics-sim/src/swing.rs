// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! **A6 — swing / band width** (§12.2), the empirical check on the doc's **oldest
//! open claim**: §6.0's *structural* argument that the escalation operand cannot
//! swing.
//!
//! §6.0 asserts the operand is **monotone** (shard count only rises in the
//! canonical chain), **slow** (it advances with output volume), and **predictable**
//! (a pure map of `n`, no controller) — from which §6.1 concludes there is no
//! swing lever and W8 is armed *by operand*. Those are structural claims; A6
//! measures them.
//!
//! **The binding input is a flood, not organic growth.** A W9 stuffer is the
//! fastest `n` can physically move — it buys archival bytes at the block-weight
//! ceiling — so the honest worst case for a no-controller constraint is the
//! **adversarial** slew, not the scenario trajectories. If per-epoch `Δshare` is
//! invisible even under a sustained flood at the surge ceiling, §6.1's negative
//! constraint is vindicated end-to-end.
//!
//! **Reorg reversibility.** Monotonicity holds *in the canonical chain*; a reorg
//! can re-open shards. `ARCHIVAL_REORG_DEPTH_BLOCKS` bounds how far back that
//! reaches, so it bounds the only down-swing that exists.

use std::fmt;

use shekyl_types::SHARD_LENGTH;

use crate::burden::honest_leaves_at_closed_shards;
use crate::calibration::{
    self, required_price, stuffer_campaign, tree_depth_for_leaves, PerByteRate,
};
use crate::engine::SimParams;
use crate::escalation::{EscalationCurve, SHARE_SCALE};
use crate::stage2::AdmissionAtShards;

pub use shekyl_economics::blocks_to_surge_saturation;

/// Saturated effective median: the validator's clamp
/// ([`shekyl_economics::effective_median`]) with the short-term median past
/// its ceiling, `S ·` the penalty-free zone.
#[must_use]
pub fn block_weight_penalty_free(run: &SimParams) -> u64 {
    // The long-term median floored at the run's penalty-free zone.
    let economic = run.economic();
    shekyl_economics::effective_median(economic.full_reward_zone, u64::MAX, economic)
}

/// The legal per-block ceiling at that median
/// ([`shekyl_economics::block_weight_limit`]). Using it costs the
/// miner-reward penalty, so a flooder pays for the extra capacity twice (fees
/// and penalty compensation) — but it is available, and it is **double** what
/// a penalty-free model predicts.
#[must_use]
pub fn block_weight_max(run: &SimParams) -> u64 {
    shekyl_economics::block_weight_limit(block_weight_penalty_free(run), run.economic())
}

/// Reorg depth bound, blocks — the reach of the only down-swing the operand
/// admits.
pub const REORG_DEPTH_BLOCKS: u64 = shekyl_archival_retention::ARCHIVAL_REORG_DEPTH_BLOCKS;

/// Archival bytes a flood can land in one block at `block_weight` when the
/// chain has closed `n_shards` — the physical ceiling on the fold, searched
/// over every shape the builder accepts
/// ([`calibration::max_archival_bytes_per_block`]: whole transactions in a
/// finite block, so the cheapest-per-byte shape is not always the one that
/// lands the most); depth from the honest chain at `n_shards`. `rate` is
/// what the flood pays per byte: it enters only through the fee's varint,
/// which is a byte or two of each transaction's weight.
#[must_use]
pub fn max_archival_bytes_per_block(block_weight: u64, n_shards: u64, rate: PerByteRate) -> u64 {
    let depth = tree_depth_for_leaves(honest_leaves_at_closed_shards(n_shards.max(1)));
    calibration::max_archival_bytes_per_block(block_weight, depth, rate)
}

/// Shards a flood can close over `blocks` at `block_weight` — the max slew of
/// the D2 operand: the bytes the flood lands, through the partition's unit `W`.
/// Integer throughout.
#[must_use]
pub fn max_shards_per_window(
    blocks: u64,
    block_weight: u64,
    n_shards: u64,
    rate: PerByteRate,
) -> u64 {
    let bytes = max_archival_bytes_per_block(block_weight, n_shards, rate).saturating_mul(blocks);
    bytes / SHARD_LENGTH.to_raw()
}

/// `Δshare` (fixed-point `SHARE_SCALE`) a jump from `n` to `n + delta` produces
/// under `curve` — the swing the operand can actually express.
#[must_use]
pub fn delta_share(curve: &EscalationCurve, n: u64, delta: u64) -> u64 {
    curve
        .share(n.saturating_add(delta))
        .saturating_sub(curve.share(n))
}

/// **Miner-reward penalty compensation**, SKL per epoch, for a flooder using the
/// legal `2×` limit — **measured from the production penalty formula**, not
/// derived. `cryptonote_basic_impl.cpp::get_block_reward`:
///
/// ```text
/// reward = base_reward · (2M − B) · B / M²      for M < B ≤ 2M
/// ```
///
/// At `B = 2M` this is **exactly zero** — the miner forfeits the *entire* block
/// reward — so a flooder at the ceiling must compensate it per block or no
/// rational miner includes the flood. The forfeit is the caller's, measured on
/// the owner ([`forfeit_at_the_ceiling`]); over an epoch it is
/// `forfeit × EPOCH_BLOCKS`, which **dwarfs the stuffing fees**.
#[must_use]
pub fn penalty_compensation_skl_per_epoch(forfeit_per_block_atomic: u64, run: &SimParams) -> f64 {
    (u128::from(forfeit_per_block_atomic) * u128::from(run.archival().settlement_epoch_blocks))
        as f64
        / crate::burden::COIN as f64
}

/// What a block at the legal ceiling forfeits at a supply of
/// `already_generated` and baseline volume: the paid emission less the
/// penalised reward at [`block_weight_max`] over [`block_weight_penalty_free`]
/// — the penalty's own arithmetic, not the closed form above.
#[must_use]
pub fn forfeit_at_the_ceiling(
    already_generated: u64,
    params: &shekyl_economics::EconomicParams,
    run: &SimParams,
) -> u64 {
    let emission = shekyl_economics::PrePenaltyEmission::of(
        already_generated,
        shekyl_economics::TxVolume::per_block(params.tx_volume_baseline),
        params,
    )
    .expect("a mid-chain supply is priced");
    let ceiling = shekyl_economics::BlockWithinLimit::new(
        block_weight_penalty_free(run),
        block_weight_max(run),
        params,
    )
    .expect("the ceiling is the block-weight limit");
    let at_ceiling = emission
        .penalised(ceiling, params)
        .expect("a block within the limit is priced");
    emission.to_raw() - at_ceiling
}

/// A6's slew gate, in staker-share points an epoch: the worst penalty-free
/// slew a flood at the surge ceiling can force must stay under it (ruled
/// 2026-10-24; `ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` §12.4.1, A6).
pub const A6_SLEW_GATE_PTS_PER_EPOCH: f64 = 1.0;

/// A6's verdict: the measurement and the gate's result, and nothing else.
/// The slew scales with the surge factor, so the line names the `S` it was
/// measured at; which members the band admits is a ruling and stays out of
/// printed output.
#[must_use]
pub fn a6_slew_verdict(worst_penalty_free_pts: f64, surge_factor: u64) -> String {
    let result = if worst_penalty_free_pts < A6_SLEW_GATE_PTS_PER_EPOCH {
        "under"
    } else {
        "at or over"
    };
    format!(
        "worst penalty-free slew {worst_penalty_free_pts:.4} points an epoch at S = \
         {surge_factor}, {result} the {A6_SLEW_GATE_PTS_PER_EPOCH:.1} gate"
    )
}

/// A6 report: the slew ceiling, per-epoch `Δshare` under a sustained flood, and
/// the reorg-window reversibility bound — measured on the **steepest** candidate,
/// since a cliff would appear there first.
pub fn a6_report(
    out: &mut impl fmt::Write,
    n_samples: &[u64],
    forfeit_per_block_atomic: u64,
    admission: &AdmissionAtShards,
    run: &SimParams,
) -> fmt::Result {
    let curve = crate::escalation::steepest(run);
    let surge = block_weight_penalty_free(run);
    writeln!(
        out,
        "\nA6 — swing / band width (§12.2): the empirical check on §6.0's STRUCTURAL claim\n\
         that the operand cannot swing (monotone + slow + no controller ⇒ W8 armed by\n\
         operand). Binding input is a W9 FLOOD, not organic growth — a stuffer buying\n\
         archival bytes at the block-weight ceiling is the fastest n can physically move.\n\
         Ceiling: {FLOOR} B/block floor x{SURGE} surge = {SU} B, reached after\n\
         ~{SAT} blocks of sustained flood ({SATPCT:.1}% of an epoch); epoch = {EB} blocks;\n\
         reorg reach = {RD} blocks. Curve = steepest candidate (asymptote {A:.0}%,\n\
         knee {K}) — a cliff would surface there first.",
        FLOOR = run.economic().full_reward_zone,
        SURGE = run.economic().block_weight_surge_factor,
        SU = surge,
        SAT = blocks_to_surge_saturation(run.economic().block_weight_surge_factor),
        SATPCT = blocks_to_surge_saturation(run.economic().block_weight_surge_factor) as f64
            * 100.0
            / run.archival().settlement_epoch_blocks as f64,
        EB = run.archival().settlement_epoch_blocks,
        RD = REORG_DEPTH_BLOCKS,
        A = curve.asymptote as f64 / (SHARE_SCALE as f64 / 100.0),
        K = curve.knee_shards,
    )?;
    writeln!(
        out,
        "{:>9} {:>12} {:>14} {:>16} {:>17} {:>15}",
        "n", "Δn/epoch", "Δshare/epoch", "Δshare %pts/ep", "%pts/ep w/penalty", "reorg Δshare%pt"
    )?;
    let mut worst_epoch_pts = 0.0_f64;
    let mut worst_reorg_pts = 0.0_f64;
    let mut worst_pen_pts = 0.0_f64;
    // What a flood at the legal limit pays in fees for one epoch, at each
    // sampled chain size: the shards it closes there, at that size's rate.
    // The slews at the sizes are near-tied, so the cost is reported across
    // them, lowest and highest, never at whichever size's slew is largest:
    // that size's rate moved the single figure from ~322 000 to ~4 400 SKL
    // when the stuffers' shapes moved a few percent (§5.37.2).
    let mut flood_cost: Vec<(u64, u128)> = Vec::with_capacity(n_samples.len());
    for &n in n_samples {
        let rate = admission.at(n);
        let dn_epoch =
            max_shards_per_window(run.archival().settlement_epoch_blocks, surge, n, rate);
        let dn_pen = max_shards_per_window(
            run.archival().settlement_epoch_blocks,
            block_weight_max(run),
            n,
            rate,
        );
        let dn_reorg = max_shards_per_window(REORG_DEPTH_BLOCKS, surge, n, rate);
        let ds_epoch = delta_share(&curve, n, dn_epoch);
        let ds_reorg = delta_share(&curve, n, dn_reorg);
        let pts = ds_epoch as f64 / SHARE_SCALE as f64 * 100.0;
        worst_epoch_pts = worst_epoch_pts.max(pts);
        worst_reorg_pts = worst_reorg_pts.max(ds_reorg as f64 / SHARE_SCALE as f64 * 100.0);
        flood_cost.push((
            n,
            required_price(stuffer_campaign(
                honest_leaves_at_closed_shards(n),
                dn_pen,
                rate,
            ))
            .cost_atomic,
        ));
        worst_pen_pts =
            worst_pen_pts.max(delta_share(&curve, n, dn_pen) as f64 / SHARE_SCALE as f64 * 100.0);
        writeln!(
            out,
            "{:>9} {:>12} {:>14} {:>15.4}% {:>16.4}% {:>14.4}%",
            n,
            dn_epoch,
            ds_epoch,
            pts,
            delta_share(&curve, n, dn_pen) as f64 / SHARE_SCALE as f64 * 100.0,
            ds_reorg as f64 / SHARE_SCALE as f64 * 100.0,
        )?;
    }
    writeln!(
        out,
        "  -> Read: 'Δshare %pts/ep' is the MAXIMUM the staker share can move in one\n\
         settlement epoch when an adversary floods at the surge ceiling for the whole\n\
         epoch — the worst case for §6.0's no-swing claim. Worst observed: {W:.4} points.\n\
         The reorg column bounds the only DOWN-swing that exists (monotonicity holds in\n\
         the canonical chain; a reorg can re-open at most {RD} blocks' worth).\n\
         VERDICT: {V}",
        W = worst_epoch_pts,
        RD = REORG_DEPTH_BLOCKS,
        V = a6_slew_verdict(worst_epoch_pts, run.economic().block_weight_surge_factor),
    )?;
    let lo = *flood_cost
        .iter()
        .min_by_key(|&&(_, cost)| cost)
        .expect("A6 samples at least one chain size");
    let hi = *flood_cost
        .iter()
        .max_by_key(|&&(_, cost)| cost)
        .expect("A6 samples at least one chain size");
    writeln!(out,
        "  -> §6.0/§6.1 SEPARATED, because they are different claims:\n\
         (a) CLIFF (structural, §6.1's actual requirement) — NOT present. The share is\n\
             monotone and a single shard never moves it discontinuously; the family's\n\
             `no_cliff_bounded_slope` test pins that, and the reorg column shows the only\n\
             down-swing reaches {RDP:.4} points. W8 stands armed BY OPERAND.\n\
         (b) ADVERSARIAL SLEW RATE (economic) — {W:.4} pts/epoch penalty-free, {WP:.4}\n\
             pts/epoch if the flooder also compensates the miner penalty (the legal 2x\n\
             limit). MEASURED against blockchain.cpp's ArticMine algorithm, not derived —\n\
             the ceiling a flood can force at maximum effort. A rate, not a cliff,\n\
             and it is bounded, monotone and one-directional — but it is NOT invisible,\n\
             which is the honest correction to a purely structural reading of §6.0.\n\
             It is also PRICED, and the legal-limit price is dominated by a term that is\n\
             NOT the fees: {CLO:.0} to {CHI:.0} SKL/epoch in stuffing fees at the A4 rate\n\
             across the sampled chain sizes (lowest at n = {NLO}, highest at n = {NHI}), PLUS\n\
             ~{P:.0} SKL/epoch of miner-reward penalty compensation — at B = 2M the\n\
             production penalty formula (get_block_reward) pays the miner EXACTLY ZERO,\n\
             so the flooder must fund the whole block reward, every block, or no rational\n\
             miner includes the flood. Measured, not derived. A4 already gates whether\n\
             such a flood pays (it does not, once the reopen-(c) fee-floor lands). So the swing lever exists physically and is\n\
             closed ECONOMICALLY, not structurally — Stage 3 should freeze the shape\n\
             knowing that, rather than on the stronger claim that no lever exists.",
        RDP = worst_reorg_pts,
        W = worst_epoch_pts,
        WP = worst_pen_pts,
        CLO = lo.1 as f64 / crate::burden::COIN as f64,
        CHI = hi.1 as f64 / crate::burden::COIN as f64,
        NLO = lo.0,
        NHI = hi.0,
        P = penalty_compensation_skl_per_epoch(forfeit_per_block_atomic, run),
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::escalation::family;

    /// The flood's rate reaches the ceiling only through the fee's varint, so
    /// these structural tests take one representative rate: the control arm's.
    const RATE: PerByteRate = crate::fee_model::SECTION_12_13_ADMISSION_RATE;

    #[test]
    fn flood_ceiling_is_finite_and_nearly_depth_flat() {
        let surge = block_weight_penalty_free(&SimParams::default());
        let early = max_shards_per_window(
            SimParams::default().archival().settlement_epoch_blocks,
            surge,
            1_000,
            RATE,
        );
        let late = max_shards_per_window(
            SimParams::default().archival().settlement_epoch_blocks,
            surge,
            5_000_000,
            RATE,
        );
        assert!(early > 0, "a flood must be able to move n at all");
        // Byte-keyed, the ceiling is `B × (archival/weight) / W` per block: the
        // weight the flooder pays for and the archival bytes the operand counts
        // both grow with the FCMP proof, so depth moves the ratio, not the
        // ceiling, and only by a few percent (measured 2026-10-01: −4 % from
        // depth 1 to 6, with integer tx-per-block rounding making the sign
        // depth-local). The leaf era's "harder to move over time" was a
        // lever; here it is noise. Pinned as a bound, not a direction.
        let (lo, hi) = (early.min(late), early.max(late));
        assert!(
            hi * 90 <= lo * 100,
            "depth moves the ceiling by >10%: {early} vs {late}"
        );
    }

    #[test]
    fn share_is_monotone_and_continuous_which_is_what_6_1_requires() {
        // §6.1's requirement is MONOTONE + BOUNDED-SLOPE (no discontinuity) — NOT
        // "under N points per epoch", which would be an invented threshold. The
        // adversarial slew RATE is a reported quantity for the freeze decision
        // (see `a6_report`), not a pass/fail gate. What must hold structurally:
        // the share never decreases, and no single shard causes a jump.
        let curve = crate::escalation::steepest(&SimParams::default());
        let surge = block_weight_penalty_free(&SimParams::default());
        for &n in &[0u64, 1_000, 25_000, 100_000, 250_000] {
            // Monotone: the share never falls as n rises.
            assert!(curve.share(n + 1) >= curve.share(n), "monotone at n={n}");
            // Bounded slope: one more shard cannot move the share discontinuously.
            // (A "cliff" is a jump, not a rate — this is the §6.1 property.)
            let step = curve.share(n + 1).saturating_sub(curve.share(n));
            assert!(
                step <= SHARE_SCALE / 1_000,
                "single-shard jump at n={n}: {step}"
            );
            // The adversarial slew is finite and reported, not gated here.
            let dn = max_shards_per_window(
                SimParams::default().archival().settlement_epoch_blocks,
                surge,
                n.max(1),
                RATE,
            );
            assert!(dn > 0 && delta_share(&curve, n, dn) < SHARE_SCALE);
        }
    }

    #[test]
    fn reorg_bound_is_a_strict_subset_of_the_epoch_bound() {
        // The only down-swing reaches at most REORG_DEPTH_BLOCKS, which is a small
        // fraction of an epoch — so reversibility cannot exceed the up-slew.
        let surge = block_weight_penalty_free(&SimParams::default());
        let epoch_blocks = SimParams::default().archival().settlement_epoch_blocks;
        assert!(REORG_DEPTH_BLOCKS < epoch_blocks);
        let n = 50_000;
        assert!(
            max_shards_per_window(REORG_DEPTH_BLOCKS, surge, n, RATE,)
                <= max_shards_per_window(
                    SimParams::default().archival().settlement_epoch_blocks,
                    surge,
                    n,
                    RATE,
                )
        );
    }

    /// A6 gates the band on its worst slew, and `steepest()` picks that member
    /// by an ordering (top asymptote, smallest knee). This holds the ordering
    /// to the quantity: over the preview corpora the report samples, the
    /// member it picks moves the share at least as far as every other member.
    /// A future candidate whose smallest knee is not the worst slew fails
    /// here instead of passing the gate on the wrong member.
    #[test]
    fn the_steepest_member_has_the_worst_slew_in_the_band() {
        let surge = block_weight_penalty_free(&SimParams::default());
        let worst = |curve: &EscalationCurve| -> u64 {
            crate::stage2::ESCALATION_PREVIEW_N
                .iter()
                .map(|&n| {
                    delta_share(
                        curve,
                        n,
                        max_shards_per_window(
                            SimParams::default().archival().settlement_epoch_blocks,
                            surge,
                            n,
                            RATE,
                        ),
                    )
                })
                .max()
                .unwrap_or(0)
        };
        let bar = worst(&crate::escalation::steepest(&SimParams::default()));
        assert!(bar > 0, "the steepest member must move the share at all");
        for curve in family(&SimParams::default()) {
            assert!(
                worst(&curve) <= bar,
                "a member ranked flatter slews more: asymptote {} knee {} moves {} against {}",
                curve.asymptote,
                curve.knee_shards,
                worst(&curve),
                bar
            );
        }
    }

    #[test]
    fn the_slew_verdict_names_the_figure_the_surge_factor_and_the_gate() {
        assert_eq!(
            a6_slew_verdict(0.7558, 3),
            "worst penalty-free slew 0.7558 points an epoch at S = 3, under the 1.0 gate"
        );
        assert_eq!(
            a6_slew_verdict(1.0080, 4),
            "worst penalty-free slew 1.0080 points an epoch at S = 4, at or over the 1.0 gate"
        );
        // The gate is strict: a slew of exactly 1.0 does not pass it.
        assert_eq!(
            a6_slew_verdict(A6_SLEW_GATE_PTS_PER_EPOCH, 3),
            "worst penalty-free slew 1.0000 points an epoch at S = 3, at or over the 1.0 gate"
        );
    }
}
