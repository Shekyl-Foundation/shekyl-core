// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause
//! A2 compares credited work, reward shares and dilution across the D1 change.
use std::fmt;

use shekyl_archival_retention::reward_share_floor;

use crate::burden::COIN;
use crate::engine::SimParams;
use crate::stranding::{Scoring, ARCHIVER_CLASSES};

/// Holding-scarcity bands: `(per-mille of archivers, r_market of their shards)`.
/// Spans **both sides of the co-holder cliff** — the last band is the cohort that
/// scored a structural **zero** pre-D1 and enters `Σwork` post-D1, which is the
/// whole mechanism W6 is about.
pub const SCARCITY_BANDS: &[(u32, u64)] = &[
    (100, 2),     // scarce      — few co-holders, highest per-shard scarcity
    (600, 6),     // target      — R_target
    (200, 50),    // popular
    (100, 3_000), // common/hot  — PAST the cliff: pre-D1 zero, post-D1 pays
];

/// One `(size × scarcity)` cell of the population.
#[derive(Debug, Clone, Copy)]
pub struct Cell {
    pub shards: u64,
    pub r_market: u64,
    /// Fraction of all archivers in this cell.
    pub frac: f64,
}

/// The crossed population. Size and holding-scarcity are treated as independent,
/// so a cell's weight is the product of its two marginals.
/// A scarce holder: a shard replicated at most this many times. The W6
/// quantum's population, named once.
const SCARCE_R_MAX: u64 = 50;

#[must_use]
pub fn population() -> Vec<Cell> {
    let mut cells = Vec::new();
    for &(size_pm, shards) in ARCHIVER_CLASSES {
        for &(scar_pm, r) in SCARCITY_BANDS {
            cells.push(Cell {
                shards,
                r_market: r,
                frac: (f64::from(size_pm) / 1000.0) * (f64::from(scar_pm) / 1000.0),
            });
        }
    }
    cells
}

/// Per-cell outcome under one scoring.
#[derive(Debug, Clone, Copy)]
pub struct CellOutcome {
    pub cell: Cell,
    /// Credited work (milli) for **one** archiver in this cell. Under R2 there is
    /// no curve, so credited work *is* work.
    pub work_milli: u64,
    /// This cell's share of the whole pool (all archivers in it, summed).
    pub pool_share: f64,
    /// One archiver's reward, atomic units per epoch.
    pub reward_atomic: u64,
}

#[must_use]
pub fn score(
    budget_atomic: u64,
    archivers: u64,
    scoring: Scoring,
    run: &SimParams,
) -> Vec<CellOutcome> {
    let cells = population();
    // Σwork over the whole population — the denominator D1 changes.
    let mut sigma: u128 = 0;
    let mut work: Vec<u64> = Vec::with_capacity(cells.len());
    for c in &cells {
        let w = scoring.work_milli(c.shards, c.r_market, run);
        work.push(w);
        let count = (c.frac * archivers as f64) as u128;
        sigma += u128::from(w) * count;
    }
    let sigma_u64 = u64::try_from(sigma).unwrap_or(u64::MAX);

    cells
        .iter()
        .zip(work.iter())
        .map(|(&cell, &w)| {
            let reward = reward_share_floor(budget_atomic, w, sigma_u64);
            let count = cell.frac * archivers as f64;
            let pool_share = if budget_atomic == 0 {
                0.0
            } else {
                (reward as f64 * count) / budget_atomic as f64
            };
            CellOutcome {
                cell,
                work_milli: w,
                pool_share,
                reward_atomic: reward,
            }
        })
        .collect()
}

/// Total pool share of every cell whose holdings sit at or below `r_at_most` — the
/// **scarce-holder** aggregate, which is the quantity W6 says D1 dilutes.
#[must_use]
pub fn scarce_share(outcomes: &[CellOutcome], r_at_most: u64) -> f64 {
    outcomes
        .iter()
        .filter(|o| o.cell.r_market <= r_at_most)
        .map(|o| o.pool_share)
        .sum()
}

pub fn a2_report(
    out: &mut impl fmt::Write,
    budget_per_epoch: u64,
    archivers: u64,
    label: &str,
    run: &SimParams,
) -> fmt::Result {
    let pre = score(budget_per_epoch, archivers, Scoring::PreD1, run);
    let post = score(budget_per_epoch, archivers, Scoring::PostD1, run);

    writeln!(
        out,
        "\n{history}\nA2 — distributional shift (W6) at {L}. Scarcity bands {BANDS:?} (per mille, r). Reward in SKL per epoch.",
        history = crate::stage2::HISTORICAL_CONTROL,
        BANDS = SCARCITY_BANDS,
        L = label,
    )?;
    writeln!(
        out,
        "{:>7} {:>8} {:>9} {:>12} {:>12} {:>13}",
        "shards", "r", "work_mil", "share PRE", "share POST", "reward SKL"
    )?;
    for (a, b) in pre.iter().zip(post.iter()) {
        writeln!(
            out,
            "{:>7} {:>8} {:>9} {:>12.5} {:>12.5} {:>13.6}",
            b.cell.shards,
            b.cell.r_market,
            b.work_milli,
            a.pool_share,
            b.pool_share,
            b.reward_atomic as f64 / COIN as f64,
        )?;
    }
    let s_pre = scarce_share(&pre, SCARCE_R_MAX);
    let s_post = scarce_share(&post, SCARCE_R_MAX);
    writeln!(
        out,
        "  -> Scarce-holder (r<={SR}) aggregate share: PRE-D1 {SP:.4} -> POST-D1 {SO:.4}\n\
         (dilution {D:.2}% of their former share).",
        SP = s_pre,
        SO = s_post,
        D = if s_pre > 0.0 {
            (s_pre - s_post) / s_pre * 100.0
        } else {
            0.0
        },
        SR = SCARCE_R_MAX,
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: u64 = 500_000_000_000; // 500 SKL/epoch
    const ARCHIVERS: u64 = 20_000;

    #[test]
    fn population_weights_sum_to_one() {
        let total: f64 = population().iter().map(|c| c.frac).sum();
        assert!(
            (total - 1.0).abs() < 1e-9,
            "cell weights must partition: {total}"
        );
    }

    #[test]
    fn pre_d1_zeroes_the_past_cliff_cohort_and_post_d1_pays_it() {
        // The W6 mechanism, made executable: the r=3000 band is a structural zero
        // pre-D1 (floor(1000/3000) = 0 per shard) and earns post-D1.
        let pre = score(BUDGET, ARCHIVERS, Scoring::PreD1, &SimParams::default());
        let post = score(BUDGET, ARCHIVERS, Scoring::PostD1, &SimParams::default());
        let past_cliff_pre: u64 = pre
            .iter()
            .filter(|o| o.cell.r_market == 3_000)
            .map(|o| o.work_milli)
            .sum();
        let past_cliff_post: u64 = post
            .iter()
            .filter(|o| o.cell.r_market == 3_000)
            .map(|o| o.work_milli)
            .sum();
        assert_eq!(past_cliff_pre, 0, "pre-D1 must zero the past-cliff cohort");
        assert!(past_cliff_post > 0, "post-D1 must pay it");
    }

    #[test]
    fn d1_dilutes_scarce_holders_which_is_exactly_w6() {
        // W6's claim: bringing ex-zeros into Σwork shrinks incumbents' shares. The
        // arm is DESCRIPTIVE, so this pins the direction, not a threshold.
        let pre = score(BUDGET, ARCHIVERS, Scoring::PreD1, &SimParams::default());
        let post = score(BUDGET, ARCHIVERS, Scoring::PostD1, &SimParams::default());
        let s_pre = scarce_share(&pre, SCARCE_R_MAX);
        let s_post = scarce_share(&post, SCARCE_R_MAX);
        assert!(
            s_post < s_pre,
            "D1 must dilute scarce holders: pre={s_pre} post={s_post}"
        );
    }
}
