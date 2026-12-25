// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Observation windows and the historical amplitude bar for both fee instruments.
//!
//! FL-E1 (`docs/design/FEE_LADDER_DERIVATION.md` §11.5) pre-registered it
//! for the floor-in-the-loop run, and FL-C7's oscillation reading in the
//! ladder instrument scores against the same bar. This can classify a
//! moving trace inside the bar. Only a flat pair of tails ends it early.

use std::collections::BTreeSet;

use serde::Serialize;
use shekyl_economics::TxVolume;

/// Tail amplitude of the paid fee, in basis points, at or under which a
/// feedback cell counts as converged.
pub const CONVERGED_AMPLITUDE_BP: u64 = 50;

/// The original FL-C7 checkpoint and the duration of one observation.
pub const CHECKPOINT: u64 = 30_000;
pub const TAIL: u64 = 3_000;
/// FL-E1's longer diagnostic (§11.7). Reaching this bound with a
/// nonzero residual leaves the trace unresolved.
pub const LIMIT: u64 = 120_000;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Flat,
    Limit,
}

#[derive(Serialize, Clone)]
pub struct Trace {
    pub at_30000: Tail,
    pub blocks: u64,
    pub stop: Stop,
    /// Peak-to-peak price over BOTH final windows in the instrument's
    /// native units. Includes a step on the boundary and repeated cycles.
    pub residual: u128,
    #[serde(flatten)]
    pub last: Tail,
}

#[derive(Serialize, Clone)]
pub struct Tail {
    pub fee_tail_min: u128,
    pub fee_tail_max: u128,
    pub tail_amplitude_bp: u64,
    pub tail_transitions: u64,
    pub distinct_fees_tail: u64,
    /// Whole-block means of the volume operand, Σ tx / W.
    pub v_avg_tail_min: u64,
    pub v_avg_tail_max: u64,
}

fn read_tail(samples: &[(u128, TxVolume)]) -> Tail {
    let fees: BTreeSet<_> = samples.iter().map(|&(fee, _)| fee).collect();
    let lo = *fees.first().expect("nonempty tail");
    let hi = *fees.last().expect("nonempty tail");
    assert!(lo > 0, "the feedback demand curve requires a positive fee");
    let volumes = samples
        .iter()
        .map(|(_, v)| v.tx_count_sum() / v.blocks().max(1));
    Tail {
        fee_tail_min: lo,
        fee_tail_max: hi,
        tail_amplitude_bp: u64::try_from((hi - lo) * 10_000 / lo).expect("amplitude fits"),
        tail_transitions: u64::try_from(samples.windows(2).filter(|w| w[0].0 != w[1].0).count())
            .expect("tail count fits"),
        distinct_fees_tail: u64::try_from(fees.len()).expect("tail count fits"),
        v_avg_tail_min: volumes.clone().min().expect("nonempty tail"),
        v_avg_tail_max: volumes.max().expect("nonempty tail"),
    }
}

/// Advance one trajectory. The closure owns the warmed volume window,
/// supply and fixed demand reference. Only the observation buffer resets.
/// The historical amplitude bar never stops the trace. Even a rounded
/// zero bp can hide a moving fee.
pub fn trace(limit: u64, mut step: impl FnMut(u64) -> (u128, TxVolume)) -> Trace {
    assert!(limit > CHECKPOINT && (limit - CHECKPOINT).is_multiple_of(TAIL));
    for t in 0..CHECKPOINT - TAIL {
        step(t);
    }
    let mut samples: Vec<_> = (CHECKPOINT - TAIL..CHECKPOINT).map(&mut step).collect();
    let at_30000 = read_tail(&samples);
    let mut previous = (at_30000.fee_tail_min, at_30000.fee_tail_max);
    let mut blocks = CHECKPOINT;
    loop {
        samples.clear();
        let mut lo = u128::MAX;
        let mut hi = 0;
        for t in blocks..blocks + TAIL {
            let sample = step(t);
            lo = lo.min(sample.0);
            hi = hi.max(sample.0);
            samples.push(sample);
        }
        blocks += TAIL;
        let residual = hi.max(previous.1) - lo.min(previous.0);
        if residual == 0 || blocks == limit {
            return Trace {
                at_30000,
                blocks,
                stop: if residual == 0 {
                    Stop::Flat
                } else {
                    Stop::Limit
                },
                residual,
                last: read_tail(&samples),
            };
        }
        previous = (lo, hi);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boundary_step_needs_another_flat_window_without_restarting() {
        let mut next = 0;
        let result = trace(LIMIT, |t| {
            assert_eq!(t, next);
            next += 1;
            let fee = if t < CHECKPOINT { 10 } else { 11 };
            (fee, TxVolume::per_block(t))
        });
        assert_eq!(next, CHECKPOINT + 2 * TAIL);
        assert_eq!(result.blocks, next);
        assert_eq!(result.at_30000.fee_tail_max, 10);
        assert_eq!(result.at_30000.v_avg_tail_min, CHECKPOINT - TAIL);
        assert_eq!(result.last.fee_tail_min, 11);
        assert_eq!(result.last.v_avg_tail_max, next - 1);
        assert_eq!(result.stop, Stop::Flat);
        assert_eq!(result.residual, 0);
    }

    #[test]
    fn identical_oscillating_windows_do_not_stop_even_below_one_bp() {
        let result = trace(LIMIT, |t| {
            (20_000 + u128::from(t % 2), TxVolume::per_block(1))
        });
        assert_eq!(result.stop, Stop::Limit);
        assert_eq!(result.blocks, LIMIT);
        assert_eq!(result.residual, 1);
        assert_eq!(result.last.tail_amplitude_bp, 0);
        assert_eq!(result.last.tail_transitions, TAIL - 1);
        assert_eq!(result.last.distinct_fees_tail, 2);
    }

    #[test]
    fn flat_on_the_last_check_counts_as_flat() {
        let result = trace(LIMIT, |t| {
            (
                u128::from(t.min(LIMIT - 2 * TAIL)) + 1,
                TxVolume::per_block(1),
            )
        });
        assert_eq!(result.stop, Stop::Flat);
        assert_eq!(result.blocks, LIMIT);
        assert_eq!(result.residual, 0);
    }
}
