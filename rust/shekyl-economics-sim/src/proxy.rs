// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause
//! A5. First slash under the production failure window, with losses in SKL.
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};

use shekyl_archival_retention::{
    failure_window_slashable, ArchivalParams, BaselineObservation, MAX_HOLDINGS_SHARDS,
};

use crate::burden::{COIN, SHARD_BYTES};
use crate::engine::SimParams;
use crate::secret_draw::COUNTED_DRAWS;

/// Settlement epochs per year under the run: its year in blocks
/// ([`SimParams::blocks_per_year`]) over its settlement epoch.
///
/// For reporting a sybil gain or a
/// cooldown in weeks. No chain quantity is divided by it; an epoch's
/// budget in atomic units is [`crate::stage2::per_epoch_atomic`] (DQ-2G,
/// ESR-14).
#[must_use]
pub fn epochs_per_year(run: &SimParams) -> f64 {
    run.blocks_per_year() as f64 / run.archival().settlement_epoch_blocks as f64
}

/// Bytes an archiver would hold at the per-bond cap (`MAX_HOLDINGS_SHARDS` ·
/// `SHARD_BYTES` = 4096 · W ≈ 12.3 GB) — the honest side the proxy avoids
/// (§7.4/W10).
#[must_use]
pub fn max_holdings_bytes() -> f64 {
    MAX_HOLDINGS_SHARDS as f64 * SHARD_BYTES
}

#[cfg(test)]
/// Per-epoch slash probability under the **shipped consensus predicate** — not a
/// re-expression of it (DQ-2G dep-don't-mirror).
///
/// Enumerates every length-`n` observation pattern (2^13 = 8 192), hands each to
/// `failure_window_slashable`, and weights the slashing ones by their binomial
/// probability under an iid per-observation miss rate `q`. Calling the real
/// predicate rather than a formula captures the semantics a hand-written binomial
/// misses — chiefly that **the head observation must itself be a miss** (the
/// window is only consulted on a missed baseline), so the hazard is
/// `q · P(≥ m−1 of the other n−1)`, not `P(≥ m of n)`.
///
/// A5 originally modelled the latter and thereby **overstated** the slash
/// exposure by ~18 % (the shipped predicate is ~0.85× the naive binomial across
/// the whole crossover band). Lower exposure ⇒ weaker deterrent ⇒ the free-rider
/// is *more* viable, so this correction moves against the comfortable direction.
///
/// **Demoted to a test oracle** by the absorption-DP fix: the live model is
/// [`expected_slash_cost_per_epoch`], and this independent construction now
/// *checks* it (`dp_one_step_hazard_matches_enumeration`) — two constructions
/// guarding each other, the pattern the hoist's parity test uses.
///
/// The window is the run's (`m`, `n` in [`ArchivalParams`]); the predicate
/// reads them from the set it is handed.
#[must_use]
pub fn slash_prob_per_epoch(q: f64, run: &SimParams) -> f64 {
    let archival = run.archival();
    let q = q.clamp(0.0, 1.0);
    let width = archival.failure_window_n as usize;
    let mut p = 0.0_f64;
    for mask in 0u32..(1u32 << width) {
        // bit i set = a MISS at position i; position 0 is the head (decision epoch).
        let obs: Vec<BaselineObservation> = (0..width)
            .map(|i| {
                let epoch = (width - i) as u64; // strictly descending
                if (mask >> i) & 1 == 1 {
                    BaselineObservation::missed(epoch)
                } else {
                    BaselineObservation::served(epoch)
                }
            })
            .collect();
        // A served head is `HeadNotAMiss`: consensus never consults the window that
        // epoch, so it contributes no slash hazard.
        if failure_window_slashable(&obs, archival).unwrap_or(false) {
            let k = mask.count_ones() as i32;
            p += q.powi(k) * (1.0 - q).powi(width as i32 - k);
        }
    }
    p
}

/// Prior-window width: the `n − 1` observations preceding the decision epoch.
fn prior_width(archival: &ArchivalParams) -> usize {
    archival.failure_window_n as usize - 1
}

/// Negligible state mass; skipping it keeps the DP sweep cheap without changing
/// verdicts at the precision the arms quote. Set at the underflow floor rather
/// than a "small enough" guess because [`first_slash_probability`] validates
/// tail probabilities down to ~1e-43 (the `(m, n)` union-bound license): a
/// perf-motivated 1e-18 here silently zeroed exactly the mass that validation
/// exists to measure.
const DP_MASS_EPS: f64 = 1e-300;

/// Minimum absorbed probability mass required before a first-slash *mean* is
/// treated as a property of `q` rather than a horizon truncation artifact.
const ABSORPTION_MASS_THRESHOLD: f64 = 0.99;

/// For each prior-window state, does a **miss at the head** trigger a slash?
///
/// Built by **calling `failure_window_slashable`** on every state (not by
/// re-deriving its rule), so the DP's absorption condition *is* the production
/// predicate — the fix removes the aggregation approximation without trading away
/// dep-don't-mirror. Bit `i` of the state is a miss at the `i`-th preceding
/// observation.
///
/// Private: consumers must go through [`fold_first_slash_mass`] /
/// [`expected_epochs_to_first_slash`] / [`expected_slash_cost_per_epoch`] so the
/// window bitset does not leak into sibling arms.
///
/// One table per archival set (`2^(n−1)` states, 4 096 at the shipped
/// `n = 13`), built on first use and kept: a run asks for its own set's
/// table many times, and a sweep holds a handful of sets.
fn absorb_table(archival: &ArchivalParams) -> Arc<Vec<bool>> {
    static TABLES: OnceLock<Mutex<HashMap<ArchivalParams, Arc<Vec<bool>>>>> = OnceLock::new();
    let tables = TABLES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut tables = tables.lock().expect("absorb-table cache poisoned");
    Arc::clone(tables.entry(*archival).or_insert_with(|| {
        let width = prior_width(archival);
        let base = u64::from(archival.failure_window_n) + 1;
        Arc::new(
            (0..1usize << width)
                .map(|state| {
                    let mut obs = Vec::with_capacity(width + 1);
                    obs.push(BaselineObservation::missed(base)); // the head IS a miss
                    for i in 0..width {
                        let epoch = base - 1 - i as u64;
                        if (state >> i) & 1 == 1 {
                            obs.push(BaselineObservation::missed(epoch));
                        } else {
                            obs.push(BaselineObservation::served(epoch));
                        }
                    }
                    failure_window_slashable(&obs, archival).unwrap_or(false)
                })
                .collect(),
        )
    }))
}

/// Fold over first-slash absorption events of the trailing-window Markov chain.
///
/// Starts from a clean prior (no misses). Each epoch, a miss from a prior-window
/// state that is already at the slash threshold contributes mass at that epoch
/// and is removed; non-absorbing misses and all passes advance the sliding
/// window. Invokes `on_absorb(epoch, mass)` for every absorbed packet.
///
/// Returns total absorbed mass in `[0, 1]`. This is the **single** transition
/// kernel for every arm that needs first-slash timing or pricing (A5 exposure,
/// TJ-4 cycle length) — dep-don't-mirror on the production predicate, and
/// one place to fix the chain if the window pin moves.
fn fold_first_slash_mass(
    q: f64,
    horizon_epochs: u64,
    run: &SimParams,
    mut on_absorb: impl FnMut(u64, f64),
) -> f64 {
    if horizon_epochs == 0 {
        return 0.0;
    }
    let q = q.clamp(0.0, 1.0);
    let absorb = absorb_table(run.archival());
    let states = absorb.len();
    let mask = states - 1;
    let mut dist = vec![0.0_f64; states];
    dist[0] = 1.0; // a pair that has been serving: no prior misses
    let mut next = vec![0.0_f64; states];
    let mut absorbed = 0.0_f64;
    for epoch in 1..=horizon_epochs {
        next.iter_mut().for_each(|v| *v = 0.0);
        for (state, &p) in dist.iter().enumerate() {
            if p < DP_MASS_EPS {
                continue;
            }
            let miss = p * q;
            if absorb[state] {
                on_absorb(epoch, miss);
                absorbed += miss;
            } else {
                next[((state << 1) | 1) & mask] += miss;
            }
            next[(state << 1) & mask] += p * (1.0 - q);
        }
        std::mem::swap(&mut dist, &mut next);
    }
    absorbed
}

/// Total first-slash probability within `draws` window observations at
/// per-observation miss `q` — [`fold_first_slash_mass`]'s total absorbed mass.
///
/// The chain is frame-agnostic: a step is one draw against the trailing
/// window (this file's consumers draw once per epoch; the `(m, n)` arm draws
/// once per settled observation, and the ratified miss fact caps those at one
/// per epoch). Exposed so sibling arms validate against the SAME
/// production-predicate-backed kernel instead of re-implementing the DP —
/// the `(m, n)` union-bound license test is the consumer (review,
/// 2026-08-02: that arm previously carried a duplicate of this chain plus a
/// rule-re-deriving twin table).
#[must_use]
pub fn first_slash_probability(q: f64, draws: u64, run: &SimParams) -> f64 {
    fold_first_slash_mass(q, draws, run, |_, _| {})
}

/// Expected epochs until first slash under per-epoch miss rate `q`, conditioned
/// on absorption within `horizon_epochs`.
///
/// Returns [`None`] when less than 99 % of the mass has absorbed inside the
/// horizon — any mean would then be a horizon artifact, not a property of `q`.
/// Callers that need attestation fraction `f` (friendly-draw share) pass
/// `q = 1 − f`.
///
/// Used by the TJ-4 slash/`Reinstate` cycle arm; the chain itself lives here so
/// sibling modules never touch the window bitset.
#[must_use]
pub fn expected_epochs_to_first_slash(q: f64, horizon_epochs: u64, run: &SimParams) -> Option<f64> {
    let mut sum_t = 0.0_f64;
    let absorbed = fold_first_slash_mass(q, horizon_epochs, run, |epoch, mass| {
        sum_t += mass * epoch as f64;
    });
    if absorbed < ABSORPTION_MASS_THRESHOLD {
        return None;
    }
    Some(sum_t / absorbed)
}

/// Expected slash cost **per epoch** for ONE shard, from the first-slash
/// distribution of an **absorbing** Markov chain over the trailing window.
///
/// `(P, shard)` is an absorbing state, so summing per-epoch hazards would
/// double-count and *overstate the deterrent* — direction-safe only at today's
/// `(m, n)`. Since this arm re-prices automatically at the Round-2 re-pin, that
/// overstatement could silently flip a marginal verdict; the exposure therefore
/// comes from [`fold_first_slash_mass`]'s absorbing Markov chain, priced
/// at the actual first-slash epoch.
#[must_use]
pub fn expected_slash_cost_per_epoch(
    q: f64,
    bond_loss_skl: f64,
    reward_per_epoch_skl: f64,
    horizon_epochs: u64,
    run: &SimParams,
) -> f64 {
    if horizon_epochs == 0 {
        return 0.0;
    }
    let mut expected = 0.0_f64;
    fold_first_slash_mass(q, horizon_epochs, run, |epoch, mass| {
        // Absorbed at `epoch`: bond forfeited + the remaining stream lost.
        let remaining = horizon_epochs.saturating_sub(epoch) as f64;
        expected += mass * (bond_loss_skl + reward_per_epoch_skl * remaining);
    });
    expected / horizon_epochs as f64
}

/// Bond collateral at risk on **one** sustained-failure slash, SKL.
///
/// **Scope pinned at source (`ARCHIVAL_BOND_GATE4.md` §4.2).** For a
/// **`ShardSetCompact`** record — the *market archiver* this arm models — a failed
/// challenge on shard `s` slashes ***shard `s`'s bond*; other shards stay
/// bonded**; the post-slash holding is *"still bonded on remaining shards"*
/// (per-shard bonds). Only the `CompleteTree` kind takes the *whole*
/// bond ("floor-or-whole"). So the exposure is **one** `ARCHIVAL_BOND_FLOOR`, not
/// the holding's `4096 ×` total — a correction of ~1/`MAX_HOLDINGS_SHARDS`.
///
/// The record-level bad interval `[E_slash, ∞)` is the *serve-credit* consequence
/// (it blocks `good_through` until `Reinstate`), **not** the collateral scope — the
/// two are separate and must not be conflated.
#[must_use]
pub fn bond_at_risk_skl(run: &SimParams) -> f64 {
    run.archival().bond_floor_atomic as f64 / COIN as f64
}

/// Settlement epochs of forgone reward folded into the slash loss (`~5 y` at
/// `epochs_per_year`). The slash forfeits future reward; this bounds the stream
/// the exposure prices (undiscounted — deterrence-favourable).
pub const A5_REWARD_HORIZON_EPOCHS: f64 = 131.0;

#[derive(Debug, Clone, serde::Serialize)]
pub struct SlashExposure {
    miss_probability: f64,
    horizon_epochs: u64,
    first_slash_probability: f64,
    mean_epochs_to_first_slash: Option<f64>,
    bond_loss_skl_per_epoch: f64,
    including_forgone_reward_skl_per_epoch: f64,
    at_cap_including_forgone_reward_skl_per_epoch: f64,
}

/// Report the physical exposure and the loss conditional on an epoch miss probability.
/// One slash takes one shard's collateral. No conversion of traffic into a price.
pub fn tj_shard_payload_report(
    out: &mut impl fmt::Write,
    reward_skl: f64,
    run: &SimParams,
) -> Result<Vec<SlashExposure>, fmt::Error> {
    let horizon = A5_REWARD_HORIZON_EPOCHS as u64;
    let bond = bond_at_risk_skl(run);
    writeln!(out,
        "\nA5 — {} bytes at the holdings cap. {} counted reads per pair. Bond {bond} SKL per shard. Maximum reward {reward_skl:.6} SKL per epoch.",
        max_holdings_bytes(), COUNTED_DRAWS)?;
    writeln!(
        out,
        "Conditional on misses over {horizon} epochs. Time omitted if too little mass is absorbed."
    )?;
    // Retain the original low-miss grid at full precision in the JSON.
    // Narrate the endpoints and quarter steps plus the shared 5% control.
    let mut rows = Vec::new();
    for (q, narrate) in [
        (0., true),
        (0.001, false),
        (0.01, false),
        (0.05, true),
        (0.10, false),
        (0.25, true),
        (0.278, false),
        (0.5, true),
        (0.75, true),
        (1., true),
    ] {
        let probability = first_slash_probability(q, horizon, run);
        let mean = expected_epochs_to_first_slash(q, horizon, run);
        let collateral = expected_slash_cost_per_epoch(q, bond, 0., horizon, run);
        let with_rewards = expected_slash_cost_per_epoch(q, bond, reward_skl, horizon, run);
        if narrate {
            let time = mean.map_or_else(|| "unavailable".into(), |t| format!("{t:.3}"));
            writeln!(out,
                "miss {q:.2} first slash {probability:.6e} mean epochs {time} bond loss {collateral:.6} SKL/epoch including forgone pay {with_rewards:.6}")?;
        }
        rows.push(SlashExposure {
            miss_probability: q,
            horizon_epochs: horizon,
            first_slash_probability: probability,
            mean_epochs_to_first_slash: mean,
            bond_loss_skl_per_epoch: collateral,
            including_forgone_reward_skl_per_epoch: with_rewards,
            at_cap_including_forgone_reward_skl_per_epoch: with_rewards
                * MAX_HOLDINGS_SHARDS as f64,
        });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_prob_absorbs_single_miss_and_is_monotone() {
        // m-of-n absorbs isolated misses: a small q gives a tiny slash prob …
        assert!(slash_prob_per_epoch(0.05, &SimParams::default()) < 1e-6);
        // … and it rises monotonically toward 1 as q → 1 (sustained failure).
        let mut prev = -1.0;
        for i in 0..=10 {
            let q = i as f64 / 10.0;
            let p = slash_prob_per_epoch(q, &SimParams::default());
            assert!(p >= prev, "slash prob must be monotone in q");
            prev = p;
        }
        assert!((slash_prob_per_epoch(1.0, &SimParams::default()) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn dp_one_step_hazard_matches_enumeration() {
        // The two independent constructions check each other (the hoist-parity
        // pattern): the DP's absorption table, driven from the iid stationary
        // state distribution, must reproduce the 2^13 enumeration of the shipped
        // predicate — q · P(≥ m−1 of the other n−1).
        let absorb = absorb_table(SimParams::default().archival());
        for &q in &[0.05_f64, 0.1, 0.2, 0.35, 0.6] {
            // Stationary distribution of the prior window under iid misses.
            let mut hazard = 0.0_f64;
            for (state, &slashes) in absorb.iter().enumerate() {
                if !slashes {
                    continue;
                }
                let k = (state as u32).count_ones() as i32;
                let p_state = q.powi(k)
                    * (1.0 - q).powi(prior_width(SimParams::default().archival()) as i32 - k);
                hazard += p_state * q; // head must miss for the window to be consulted
            }
            let enumerated = slash_prob_per_epoch(q, &SimParams::default());
            assert!(
                (hazard - enumerated).abs() <= 1e-12 * enumerated.max(1e-12),
                "DP table vs enumeration disagree at q={q}: {hazard} vs {enumerated}"
            );
        }
    }

    #[test]
    fn slash_exposure_is_one_shards_collateral_even_at_the_cap() {
        let run = SimParams::default();
        assert_eq!(
            max_holdings_bytes(),
            MAX_HOLDINGS_SHARDS as f64 * shekyl_types::SHARD_LENGTH.to_raw() as f64
        );
        assert_eq!(
            bond_at_risk_skl(&run) * COIN as f64,
            run.archival().bond_floor_atomic as f64
        );
    }

    #[test]
    fn first_slash_timing_and_cost_share_one_absorbing_chain() {
        // Both consumers of [`fold_first_slash_mass`] must agree on when mass
        // absorbs: at q = 1 every epoch misses, so first slash is deterministic
        // and early; at low q the mean stretches and the mass gate can trip.
        let horizon = 500_u64;
        let e_sure = expected_epochs_to_first_slash(1.0, horizon, &SimParams::default())
            .expect("q=1 absorbs");
        // m-of-n with a clean prior: need m consecutive misses to fill the window.
        assert!(
            (e_sure - f64::from(SimParams::default().archival().failure_window_m)).abs() < 1e-9,
            "sure-miss first slash at epoch m={}, got {e_sure}",
            SimParams::default().archival().failure_window_m
        );
        // Cost path: bond-only exposure at q=1 must be positive and scale with bond.
        let c1 = expected_slash_cost_per_epoch(1.0, 10.0, 0.0, horizon, &SimParams::default());
        let c2 = expected_slash_cost_per_epoch(1.0, 20.0, 0.0, horizon, &SimParams::default());
        assert!(c1 > 0.0 && (c2 - 2.0 * c1).abs() < 1e-9);

        // Low miss rate: mean is later; very low may be a horizon artifact.
        let e_low = expected_epochs_to_first_slash(0.05, horizon, &SimParams::default());
        if let Some(e) = e_low {
            assert!(e > e_sure, "rarer misses must delay first slash");
        }
        assert!(expected_epochs_to_first_slash(0.0, horizon, &SimParams::default()).is_none());
        // q=0 never misses
    }
}
