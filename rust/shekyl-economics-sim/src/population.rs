// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! DQ-2H served work for the A4 stuffing model. The stuffer must bond
//! and serve the new shards to earn a share of the raised archival pool.
//! Honest and attacker bonds use the same credit rule.
//!
//! At age zero the `r` replicas of one shard each earn approximately
//! `WORK_MICRO_SCALE / r`. Integer division and flooring once per bond
//! leave a small dependence on grouping even under linear credit. The
//! retired plateau adds a separate penalty for large bonds.

use shekyl_archival_retention::reward_arithmetic::ARCHIVAL_PROVISIONAL_CURVE;
use shekyl_archival_retention::{
    credited_work_milli, curve_milli, scarcity_micro, work_milli_from_micro, BandedCurveParams,
};

use crate::engine::SimParams;

/// Historical curve retained for the plateau comparisons.
#[must_use]
pub fn reward_curve() -> BandedCurveParams {
    ARCHIVAL_PROVISIONAL_CURVE
}

/// Per-bond credit after the work has been rounded to milli.
#[derive(Debug, Clone, Copy)]
pub enum Credit {
    Linear,
    Plateau,
}

impl Credit {
    /// A3 and A4 model only serving market bonds.
    pub fn market_milli(self, work_milli: u64) -> u64 {
        match self {
            Self::Linear => credited_work_milli(work_milli, true),
            Self::Plateau => curve_milli(work_milli, &reward_curve()),
        }
    }
}

/// Shard age in the scarcity term. Pinned to **0** — the attacker-favouring
/// floor: `g(age)` only *boosts* older (incumbent) shards' scarcity, enlarging
/// honest `Σwork` and shrinking the stuffer's capture fraction. Age 0 for both
/// honest and attacker shards removes that incumbency advantage — the strongest
/// case for the stuffer (so a passing gate is robust to it).
pub const AGE_MILLI: u64 = 0;

/// DQ-2H replica-count tail: `(per-mille of shards, r_market)` bands — a common
/// core at the target replica count plus a stranded (under-replicated) head and a
/// popular/hot (over-replicated) tail.
pub const DQ2H_TAIL: &[(u32, u64)] = &[
    (100, 2),  // 10% stranded  (under-replicated — high scarcity per replica)
    (700, 6),  // 70% common    (= R_target)
    (150, 12), // 15% popular
    (50, 30),  // 5% hot        (over-replicated — low scarcity per replica)
];

/// `r_market` for shard `i` of `n` under `tail`, spread across the index by
/// `i % 1000` so consecutive holdings chunks get a representative band mix (no
/// RNG — deterministic and resume-safe).
#[must_use]
pub fn shard_r_market(i: u64, tail: &[(u32, u64)]) -> u64 {
    let bucket = (i % 1000) as u32;
    let mut acc = 0u32;
    for &(per_mille, r) in tail {
        acc += per_mille;
        if bucket < acc {
            return r;
        }
    }
    // Bands should sum to 1000; fall back to the last band if they under-fill.
    tail.last().map_or(1, |&(_, r)| r)
}

/// Lay out the replicas shard-major and sum micro work within each
/// bond. Apply the same rounding and credit to the final partial bond.
#[must_use]
pub fn honest_sigma_work_milli(
    n: u64,
    tail: &[(u32, u64)],
    holdings_per_bond: u64,
    credit: Credit,
    run: &SimParams,
) -> u64 {
    let holdings = holdings_per_bond.max(1);
    let mut sigma = 0u64;
    let mut bond_micro = 0u64;
    let mut in_bond = 0u64;
    let flush = |bond_micro: &mut u64, sigma: &mut u64| {
        let milli = work_milli_from_micro(*bond_micro);
        *sigma = sigma.saturating_add(credit.market_milli(milli));
        *bond_micro = 0;
    };
    for i in 0..n {
        let r = shard_r_market(i, tail);
        let s = scarcity_micro(r, AGE_MILLI, run.archival().reward_age_weight_milli);
        // One slot per replica of this shard.
        for _ in 0..r {
            bond_micro = bond_micro.saturating_add(s);
            in_bond += 1;
            if in_bond == holdings {
                flush(&mut bond_micro, &mut sigma);
                in_bond = 0;
            }
        }
    }
    if in_bond > 0 {
        flush(&mut bond_micro, &mut sigma);
    }
    sigma
}

/// First-mover work on fresh shards with a single server at age zero.
#[must_use]
pub fn attacker_work_milli(
    delta: u64,
    holdings_per_bond: u64,
    credit: Credit,
    run: &SimParams,
) -> u64 {
    let holdings = holdings_per_bond.max(1);
    let s = scarcity_micro(1, AGE_MILLI, run.archival().reward_age_weight_milli); // r = 1, sole first-mover
                                                                                  // All full bonds are identical. Multiply only after rounding and
                                                                                  // crediting one bond, then score the partial bond separately.
    let per_bond = |count| credit.market_milli(work_milli_from_micro(s.saturating_mul(count)));
    per_bond(holdings)
        .saturating_mul(delta / holdings)
        .saturating_add(per_bond(delta % holdings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_bands_sum_to_full() {
        let total: u32 = DQ2H_TAIL.iter().map(|&(p, _)| p).sum();
        assert_eq!(
            total, 1000,
            "DQ-2H tail must partition the shard population"
        );
    }

    #[test]
    fn replica_invariant_uncapped_sigma_is_near_n_times_base() {
        // At one holding per bond every slot loses its own remainder.
        let n = 5_000u64;
        let sigma = honest_sigma_work_milli(n, DQ2H_TAIL, 1, Credit::Linear, &SimParams::default());
        assert!(
            sigma <= n * 1_000 && sigma >= n * 990,
            "uncapped Σwork must be ~n·1000 (below by the per-slot floor): {sigma}"
        );
        // Flat all-r=6 tail: each slot floors 1e6/6 = 166_666 µ → 166 m, ×6 = 996.
        let flat_tail: &[(u32, u64)] = &[(1000, 6)];
        assert_eq!(
            honest_sigma_work_milli(n, flat_tail, 1, Credit::Linear, &SimParams::default()),
            n * 996
        );
        // The two tails agree to within the per-shard flooring slack (< 1000/shard).
        assert!(sigma.abs_diff(n * 996) < n);
    }

    #[test]
    fn linear_credit_matches_epoch_close_including_the_partial_bond() {
        let run = SimParams::default();
        let slot = scarcity_micro(6, AGE_MILLI, run.archival().reward_age_weight_milli);
        let work = [
            work_milli_from_micro(4 * slot),
            work_milli_from_micro(2 * slot),
        ];
        let expected = shekyl_archival_retention::sigma_work_milli(&work, &[true, true]);
        assert_eq!(expected, 999);
        assert_eq!(
            honest_sigma_work_milli(1, &[(1000, 6)], 4, Credit::Linear, &run),
            expected
        );
    }

    #[test]
    fn oq4_only_the_plateau_penalizes_large_bonds() {
        let run = SimParams::default();
        let sigma = |h, credit| honest_sigma_work_milli(5_000, DQ2H_TAIL, h, credit, &run);
        let small = sigma(4, Credit::Linear);
        assert_eq!(small, sigma(4, Credit::Plateau));
        assert!(sigma(512, Credit::Plateau) < small);
        // Larger groups discard fewer sub-milli remainders.
        assert!(sigma(512, Credit::Linear) > small);
    }

    #[test]
    fn only_the_plateau_rewards_splitting_first_mover_bonds() {
        let run = SimParams::default();
        let delta = 1_000;
        let work = |h, credit| attacker_work_milli(delta, h, credit, &run);
        let small = work(4, Credit::Plateau);
        let big = work(delta, Credit::Plateau);
        assert_eq!(work(delta, Credit::Linear), delta * 1_000);
        assert_eq!(work(4, Credit::Linear), work(delta, Credit::Linear));
        assert_eq!(small, work(4, Credit::Linear));
        for credit in [Credit::Linear, Credit::Plateau] {
            assert_eq!(
                work(512, credit),
                credit.market_milli(512_000) + credit.market_milli(488_000)
            );
        }
        assert!(
            small > big,
            "small grouping must dodge the cap: {small} !> {big}"
        );
    }
}
