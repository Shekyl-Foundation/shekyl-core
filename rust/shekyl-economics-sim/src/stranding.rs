// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Historical A3 **budget stranding** (§12.2), with the pre-/post-**D1** comparison that is
//! the executable evidence for the Stage-0 coupling claim (§1).
//!
//! **What strands, and why it is real money.** `budget(E)` is a **minting
//! entitlement, not held coin**: budget unclaimed when the epoch leaves the claim
//! window (`MAX_CLAIM_AGE_W = 26`) is *"supply never created"* — no roll-forward,
//! no expiry sweep (`ARCHIVAL_BUDGET_SCHEDULE.md` §4, ratified; the R1.B
//! under-mint-never-over-mint posture extended from intra-epoch remainders to
//! whole epochs). *"`Σwork(E)` bounds the **shares**; `budget(E)` bounds the
//! **coins**"* — so a share that is never claimed is a coin that never exists.
//!
//! **The Stage-0 claim this arm tests (§1).** *"A zero-work archiver (D1) has
//! nothing claimable → their slice of any diverted budget goes unclaimed → never
//! mints. Raising the staker share (D2) while a cohort sits at structural zero
//! (D1) would enlarge a pool that partly evaporates."* This arm measures the
//! stranded fraction under **both** work scorings so the claim is evidence, not
//! assertion.
//!
//! **The two scorings.** Post-fix (production, `scarcity_micro` accumulated in
//! micro and floored **once** at the aggregate) is **called**, never mirrored
//! (DQ-2G). Pre-fix (`scarcity_milli`: floor `g/r` **per shard**) no longer exists
//! in production — D1 deleted it — so the counterfactual is re-expressed here and
//! labelled as such; re-expressing a *deleted* function for a historical
//! comparison is not a live mirror.
//!
//! **The cliff is a high-replication phenomenon.** Pre-fix scoring zeroes a shard
//! only past the **co-holder cliff** `r_market > g_milli` (≈ 1,000 co-holders at
//! age 0), so the pre/post gap appears only where replication is deep. Replication
//! is therefore derived from network size (`archivers · holdings / n`) rather than
//! pinned, so the model reaches the cliff only when the network actually would.

use shekyl_archival_retention::{
    g_age_milli, reward_share_floor, scarcity_micro, work_milli_from_micro, MAX_HOLDINGS_SHARDS,
};

use crate::engine::SimParams;
use crate::population::{Credit, AGE_MILLI};

/// DQ-2H archiver size classes: `(share of archivers per-mille, shards held)` —
/// binary + heavy-tailed (many small, few at the `MAX_HOLDINGS_SHARDS` cap). The
/// size spread can drive stranding in this mixed control: a small holder's reward can fall below
/// the cost of the claim transaction, so it is rationally never claimed.
pub const ARCHIVER_CLASSES: &[(u32, u64)] = &[
    (700, 16),                        // 70% hobbyist
    (250, 256),                       // 25% mid
    (50, MAX_HOLDINGS_SHARDS as u64), // 5% at the per-bond cap
];

/// Rounding precedes credit. Hold credit fixed when comparing the D1 rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scoring {
    /// **Pre-D1** counterfactual: per-shard `floor(g_milli / r_market)` — zero for
    /// every shard past the co-holder cliff (`r_market > g_milli`). Re-expressed
    /// here because D1 deleted it from production (see module note).
    PreD1,
    /// **Post-D1** production: `scarcity_micro` per shard, summed in micro, floored
    /// **once** at the aggregate via `work_milli_from_micro`. Called, not mirrored.
    PostD1,
}

impl Scoring {
    /// One bond's work (milli) holding `shards` shards each replicated `r_market`.
    #[must_use]
    pub fn work_milli(self, shards: u64, r_market: u64, run: &SimParams) -> u64 {
        match self {
            Scoring::PreD1 => {
                // Per-shard floor at MILLI — the D1 defect: `g/r` floors to 0 past
                // the cliff, so a bulk holder of common shards scores nothing.
                let g = cliff_g_milli(run);
                let per_shard = g.checked_div(r_market).unwrap_or(0);
                per_shard.saturating_mul(shards)
            }
            Scoring::PostD1 => {
                // Production path: accumulate micro, floor once at the aggregate.
                let per_shard_micro =
                    scarcity_micro(r_market, AGE_MILLI, run.archival().reward_age_weight_milli);
                work_milli_from_micro(per_shard_micro.saturating_mul(shards))
            }
        }
    }
}

/// Mean replication implied by network size: `archivers · holdings / n`, floored
/// at 1. Deep replication is what pushes shards past the pre-fix cliff.
///
/// **Holdings are clamped to `n`** — an archiver cannot hold shards that do not
/// exist. Without the clamp an early-chain corpus (`n` smaller than the largest
/// class's holdings) reports replication inflated by the ratio, since the
/// `MAX_HOLDINGS_SHARDS` class would be credited with 4,096 shards out of a
/// 1,011-shard corpus.
#[must_use]
pub fn mean_replication(archivers: u64, n_shards: u64) -> u64 {
    if n_shards == 0 {
        return 1;
    }
    // Divide LAST: `held` is an aggregate *quantity* (shard-slots), so folding the
    // per-mille weight in before the division keeps the rounding to a single
    // floor at the end. Dividing first would truncate each class's archiver count
    // and bias `mean_r` **downward** — the direction that would understate the
    // co-holder cliff this function exists to locate. (At the swept band every
    // `archivers × per_mille` is already a multiple of 1000, so no current figure
    // moves; the ordering is what keeps that true for bands that are not.)
    let held: u128 = ARCHIVER_CLASSES
        .iter()
        .map(|&(per_mille, shards)| {
            u128::from(archivers) * u128::from(per_mille) * u128::from(shards.min(n_shards)) / 1000
        })
        .sum();
    u64::try_from(held / u128::from(n_shards))
        .unwrap_or(u64::MAX)
        .max(1)
}

/// A class of market bonds with identical credited work.
struct ClassWork {
    archivers: u64,
    credited_milli: u64,
}

/// Nearest ranks in ascending work order, counting each persona once.
/// The production reward is monotone in work, including ties after flooring.
pub(crate) fn reward_percentiles_skl(
    ordered_work: impl Iterator<Item = (u64, u64)>,
    count: u64,
    budget: u64,
    sigma: u64,
) -> Option<[f64; 3]> {
    percentiles(ordered_work, count).map(|ranks| {
        ranks
            .map(|work| reward_share_floor(budget, work, sigma) as f64 / crate::burden::COIN as f64)
    })
}

/// Nearest ranks in an ascending (value, multiplicity) histogram.
pub(crate) fn percentiles(
    ordered: impl Iterator<Item = (u64, u64)>,
    count: u64,
) -> Option<[u64; 3]> {
    if count == 0 {
        return None;
    }
    let mut cumulative = 0;
    let mut ranks = [0; 3];
    let mut pending = [1u128, 5, 9].into_iter().zip(&mut ranks).peekable();
    for (value, n) in ordered {
        cumulative += n;
        while let Some((tenth, _)) = pending.peek() {
            if u128::from(cumulative) * 10 < u128::from(count) * tenth {
                break;
            }
            let (_, slot) = pending.next().expect("peeked percentile");
            *slot = value;
        }
    }
    assert_eq!(cumulative, count);
    Some(ranks)
}

/// A3 result for one `(scenario-year, scoring)` point.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct StrandingOutcome {
    pub minted_atomic: u64,
    pub unclaimed_atomic: u64,
    pub floor_remainder_atomic: u64,
    pub epoch_reward_p10_p50_p90_skl: Option<[f64; 3]>,
    pub zero_credit_personas: u64,
    /// Denominator for the epoch's reward shares.
    pub sigma_milli: u64,
    /// Fraction of `budget(E)` that never mints (unclaimed + floor remainder).
    pub stranded_fraction: f64,
    /// Fraction of archivers whose reward is below the claim cost.
    pub non_claiming_fraction: f64,
    /// Mean replication in this configuration (drives the pre-fix cliff).
    pub mean_r: u64,
    /// Bonds scoring **structurally zero** work (the D1 cohort), as a fraction.
    pub zero_work_fraction: f64,
}

/// Rational claim **cadence**, in settlement epochs. Rewards batch: an archiver
/// may claim once per `MAX_CLAIM_AGE_W` window, amortising **one** claim
/// transaction across that many epochs of accrued reward, which lowers the
/// claim-cost viability floor by the same factor. `1` is the naive per-epoch
/// claimer; the run's claim window `W` (`ArchivalParams::max_claim_age_w`) is
/// the rational batcher and the **bound** on the amortisation (claim later
/// than that and the epoch expires — *supply never created*,
/// `ARCHIVAL_BUDGET_SCHEDULE.md` §4). Purely archiver-side behaviour: **no
/// consensus change**, which is what makes it the cheapest of the levers.
#[must_use]
pub fn rational_claim_cadence_epochs(run: &SimParams) -> u64 {
    run.archival().max_claim_age_w
}

/// The co-holder cliff: pre-D1's per-shard floor `g / r_market` is zero past
/// `r_market > g`, with `g` production's age-weighted gain at age 0. One
/// owner for the figure the reports quote.
#[must_use]
pub fn cliff_g_milli(run: &SimParams) -> u64 {
    g_age_milli(AGE_MILLI, run.archival().reward_age_weight_milli)
}

/// Measure stranding for one epoch's `budget_atomic` over the DQ-2H population,
/// under the chosen rounding and credit rules. A class claims iff its accrued reward over
/// `claim_cadence_epochs` covers `claim_cost_atomic` (one claim transaction at
/// the fee floor) — the rational non-claim rule that turns small shares into
/// *supply never created*.
///
/// **Cadence is load-bearing** (do not leave it implicit): the per-epoch reward is
/// weighed against `claim_cost / cadence`, so a batching archiver's viability
/// floor is up to `MAX_CLAIM_AGE_W` (26×) below a naive per-epoch claimer's. An
/// earlier revision of this arm priced cadence `1` implicitly and therefore
/// *overstated* the floor — and with it the claim-cost force in the D3 triangle
/// (§12.8) — by that factor.
#[must_use]
pub fn measure(
    budget_atomic: u64,
    n_shards: u64,
    archivers: u64,
    claim_cost_atomic: u64,
    claim_cadence_epochs: u64,
    (scoring, credit): (Scoring, Credit),
    run: &SimParams,
) -> StrandingOutcome {
    // Amortise one claim tx across the batching window.
    let claim_cost_atomic = claim_cost_atomic / claim_cadence_epochs.max(1);
    let mean_r = mean_replication(archivers, n_shards);
    let mut classes = Vec::with_capacity(ARCHIVER_CLASSES.len());
    let mut sigma_milli: u128 = 0;
    for &(per_mille, shards) in ARCHIVER_CLASSES {
        // Truncated deliberately, unlike `mean_replication`'s aggregate above:
        // this is a *count of discrete archivers*, not a quantity, so a fractional
        // class member is meaningless and flooring is the honest reading.
        let count = archivers * u64::from(per_mille) / 1000;
        // Use the same holdings as mean_replication on a small corpus.
        let work = scoring.work_milli(shards.min(n_shards), mean_r, run);
        let credited_milli = credit.market_milli(work);
        sigma_milli += u128::from(credited_milli) * u128::from(count);
        classes.push(ClassWork {
            archivers: count,
            credited_milli,
        });
    }
    let sigma = u64::try_from(sigma_milli).unwrap_or(u64::MAX);

    // Per-archiver reward through the PRODUCTION distribution, then the rational
    // claim decision. Unclaimed shares — and the floor remainder — never mint.
    let mut minted: u128 = 0;
    let mut non_claiming = 0u64;
    let mut zero_work = 0u64;
    let total_archivers: u64 = classes.iter().map(|c| c.archivers).sum();
    let mut allocated = 0u128;
    classes.sort_unstable_by_key(|c| c.credited_milli);
    let epoch_reward_p10_p50_p90_skl = reward_percentiles_skl(
        classes.iter().map(|c| (c.credited_milli, c.archivers)),
        total_archivers,
        budget_atomic,
        sigma,
    );
    for c in classes {
        let reward = reward_share_floor(budget_atomic, c.credited_milli, sigma);
        allocated += u128::from(reward) * u128::from(c.archivers);
        if c.credited_milli == 0 {
            zero_work += c.archivers;
            non_claiming += c.archivers; // nothing claimable at all
            continue;
        }
        if reward >= claim_cost_atomic {
            minted += u128::from(reward) * u128::from(c.archivers);
        } else {
            non_claiming += c.archivers;
        }
    }

    let stranded = u128::from(budget_atomic).saturating_sub(minted);
    StrandingOutcome {
        minted_atomic: u64::try_from(minted).expect("minted fits budget"),
        unclaimed_atomic: u64::try_from(allocated - minted).expect("unclaimed fits budget"),
        floor_remainder_atomic: budget_atomic
            - u64::try_from(allocated).expect("rewards fit budget"),
        epoch_reward_p10_p50_p90_skl,
        zero_credit_personas: zero_work,
        sigma_milli: sigma,
        stranded_fraction: if budget_atomic == 0 {
            0.0
        } else {
            stranded as f64 / budget_atomic as f64
        },
        non_claiming_fraction: if total_archivers == 0 {
            0.0
        } else {
            non_claiming as f64 / total_archivers as f64
        },
        mean_r,
        zero_work_fraction: if total_archivers == 0 {
            0.0
        } else {
            zero_work as f64 / total_archivers as f64
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_d1_zeroes_bulk_holders_past_the_cliff() {
        // The D1 defect, made executable: past the co-holder cliff (r > g_milli
        // ≈ 1000 at age 0) the pre-fix per-shard floor returns 0 for EVERY shard,
        // so a bulk holder scores nothing; the post-fix micro path still pays.
        let deep_r = 2_000; // past the cliff
        assert_eq!(
            Scoring::PreD1.work_milli(4_096, deep_r, &SimParams::default()),
            0
        );
        assert!(Scoring::PostD1.work_milli(4_096, deep_r, &SimParams::default()) > 0);
        // Below the cliff both score, and pre-fix is never ABOVE post-fix
        // (per-shard flooring only discards).
        let shallow_r = 6;
        let pre = Scoring::PreD1.work_milli(4_096, shallow_r, &SimParams::default());
        let post = Scoring::PostD1.work_milli(4_096, shallow_r, &SimParams::default());
        assert!(pre > 0 && post > 0);
        assert!(
            pre <= post,
            "per-shard flooring cannot exceed the micro path"
        );
    }

    #[test]
    fn deep_replication_strands_more_under_pre_d1() {
        // The Stage-0 claim's testable core, at the regime where it actually
        // bites: an EARLY chain — few frozen shards, many archivers holding them ⇒
        // very deep replication ⇒ past the co-holder cliff. Pre-D1 puts the cohort
        // at structural zero and its budget share never mints; post-D1 must strand
        // no more. (As `n` grows, `r` falls below the cliff and the gap closes —
        // which is why the report sweeps the corpus trajectory, not a single `n`.)
        let budget = 1_000_000_000_000u64; // 1000 SKL/epoch
        let n = 1_000u64; // early corpus
        let archivers = 40_000u64;
        let claim_cost = 10_000_000u64; // 0.01 SKL
        let pre = measure(
            budget,
            n,
            archivers,
            claim_cost,
            1,
            (Scoring::PreD1, Credit::Linear),
            &SimParams::default(),
        );
        let post = measure(
            budget,
            n,
            archivers,
            claim_cost,
            1,
            (Scoring::PostD1, Credit::Linear),
            &SimParams::default(),
        );
        assert!(
            pre.mean_r > 1_000,
            "test must reach the cliff: r={}",
            pre.mean_r
        );
        assert!(
            pre.zero_work_fraction > 0.0,
            "pre-D1 must produce a structural-zero cohort"
        );
        assert_eq!(
            post.zero_work_fraction, 0.0,
            "D1 removes the structural zeros"
        );
        assert!(
            post.stranded_fraction <= pre.stranded_fraction,
            "D1 must not increase stranding at deep replication: pre={} post={}",
            pre.stranded_fraction,
            post.stranded_fraction
        );
    }

    #[test]
    fn linear_credit_moves_both_the_denominator_and_the_claim_decision() {
        // At r=1 each holding earns 1,000 milli. A budget equal to
        // total work pays the 16-shard class 16,000, one short of cost.
        let run = SimParams::default();
        let budget = (700 * 16 + 250 * 256 + 50 * MAX_HOLDINGS_SHARDS as u64) * 1_000;
        let score = |credit| {
            measure(
                budget,
                1_000_000,
                1_000,
                16_001,
                1,
                (Scoring::PostD1, credit),
                &run,
            )
        };
        let linear = score(Credit::Linear);
        assert_eq!(linear.sigma_milli, budget);
        assert_eq!(linear.non_claiming_fraction, 0.7);
        assert_eq!(linear.stranded_fraction, 11_200_000.0 / budget as f64);
        let plateau = score(Credit::Plateau);
        assert!(plateau.sigma_milli < linear.sigma_milli);
        assert_eq!(plateau.non_claiming_fraction, 0.0);
    }

    #[test]
    fn a_bond_cannot_earn_work_on_shards_that_do_not_exist() {
        let out = measure(
            1_000,
            1,
            1_000,
            0,
            1,
            (Scoring::PostD1, Credit::Linear),
            &SimParams::default(),
        );
        assert_eq!(out.mean_r, 1_000);
        assert_eq!(out.sigma_milli, 1_000);
    }

    #[test]
    fn stranded_fraction_is_bounded() {
        let out = measure(
            1_000_000_000_000,
            10_000,
            5_000,
            10_000_000,
            1,
            (Scoring::PostD1, Credit::Linear),
            &SimParams::default(),
        );
        assert!((0.0..=1.0).contains(&out.stranded_fraction));
        assert!((0.0..=1.0).contains(&out.non_claiming_fraction));
    }

    #[test]
    fn batching_lowers_the_claim_viability_floor() {
        // G-3: cadence is load-bearing. Batching to the MAX_CLAIM_AGE_W window
        // amortises one claim tx across 26 epochs, so a holder who cannot justify
        // claiming every epoch may still clear the floor when batching — the
        // claim-cost force in D3's triangle is cadence-dependent, bounded by 26x.
        let budget = 1_000_000_000u64; // small pool ⇒ small per-epoch rewards
        let (n, archivers) = (10_000u64, 3_000u64);
        let claim_cost = 5_000_000u64; // 0.005 SKL
        let naive = measure(
            budget,
            n,
            archivers,
            claim_cost,
            1,
            (Scoring::PostD1, Credit::Linear),
            &SimParams::default(),
        );
        let batched = measure(
            budget,
            n,
            archivers,
            claim_cost,
            rational_claim_cadence_epochs(&SimParams::default()),
            (Scoring::PostD1, Credit::Linear),
            &SimParams::default(),
        );
        assert!(
            batched.non_claiming_fraction <= naive.non_claiming_fraction,
            "batching must not raise the non-claim fraction: naive={} batched={}",
            naive.non_claiming_fraction,
            batched.non_claiming_fraction
        );
        assert!(batched.stranded_fraction <= naive.stranded_fraction);
    }
}
