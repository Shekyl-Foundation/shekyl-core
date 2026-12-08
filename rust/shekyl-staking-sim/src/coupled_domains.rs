// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! EUP-3 failure-domain exposures, conditional on the measured portfolios.
//! Personas on one operator share a copy. Provider outages span operators.
//! Recovery runs the surviving population forward from the same state.
use crate::agent::run_epoch;
use crate::failure_confirmation::{production_window, sliding_window_first_slash_baseline};
use crate::metrics::N_BANDS;
use crate::model::{r_target, World};
use crate::participation::{admit_entrants, process_exits, slash_exit, ParticipationParams};
use crate::reward::{evaluate, RewardEval, RewardParams};
use crate::rng::SplitMix64;
use crate::scenarios::SimConfig;
use serde::Serialize;
use shekyl_types::archival::{SettlementOutcome, SettlementRow, COUNTED_DRAWS};

#[derive(Serialize)]
pub(super) struct Stress {
    personas_per_operator: usize,
    operators_per_provider: usize,
    event: &'static str,
    affected_operators: usize,
    duration_epochs: Option<f64>,
    mean_independent_copies_before: f64,
    deep_under_during_event: f64,
    oldest_under_during_event: f64,
    affected_held_pairs: usize,
    recoverable_slashable_pairs: Option<usize>,
    lost_replicas: usize,
    copies_needed_to_hold_target_at_peak: usize,
    replacement_copies_needed: usize,
    replacement_copies_per_epoch: Option<f64>,
    recovered_after_epochs: Option<usize>,
}

fn copies(world: &World, group: usize, offline: &[bool]) -> Vec<usize> {
    let mut r = vec![0; world.shards.len()];
    for (op, seats) in world.holdings.chunks(group).enumerate() {
        if offline[op] {
            continue;
        }
        for (s, count) in r.iter_mut().enumerate() {
            if seats
                .iter()
                .enumerate()
                .any(|(i, h)| h[s] && world.inflight[op * group + i][s] == 0)
            {
                *count += 1;
            }
        }
    }
    r
}

fn under(world: &World, counts: &[usize], threshold: f64, cfg: &SimConfig) -> f64 {
    let mut n = 0;
    let mut thin = 0;
    for (s, &count) in world.shards.iter().zip(counts) {
        if s.age >= threshold {
            n += 1;
            thin += usize::from(count < r_target(s.age, cfg.r_target_hot, cfg.r_target_deep));
        }
    }
    assert!(n > 0);
    thin as f64 / n as f64
}

fn slashable(duration: f64, start: f64, rng: &mut SplitMix64) -> bool {
    let (m, n) = production_window();
    // Settlement boundaries have random phase relative to the event.

    let end = start + duration;
    let mut misses = Vec::new();
    for ep in 0..end.ceil() as usize {
        let passes = (0..COUNTED_DRAWS)
            .filter(|_| {
                let when = ep as f64 + rng.unit();
                when < start || when >= end
            })
            .count() as u8;
        let row = SettlementRow::settle(passes, COUNTED_DRAWS).expect("counted draws");
        misses.push(row.outcome() != SettlementOutcome::Served);
    }
    sliding_window_first_slash_baseline(&misses, m, n).is_some()
}

fn recovery(
    initial: &World,
    cfg: &SimConfig,
    group: usize,
    offline: &[bool],
    before: &[usize],
    after: &[usize],
    mut price: f64,
) -> Option<usize> {
    let mut w = initial.clone();
    let ap = cfg.agent_params();
    let pp = ParticipationParams {
        entry_per_epoch: cfg.entry_per_epoch,
        patience: cfg.participation_patience,
        pseudonym_cost: cfg.pseudonym_cost,
    };
    let rp = RewardParams {
        budget: cfg.budget,
        cap: cfg.cap,
        pseudonym_cost: cfg.pseudonym_cost,
        age_weight: cfg.age_weight,
        curve_impl: cfg.curve_impl,
        arm: cfg.reward_arm,
    };
    let mut rng = SplitMix64::new(cfg.seed);
    let required: Vec<_> = before
        .iter()
        .zip(after)
        .zip(&w.shards)
        .map(|((&was, &now), s)| {
            let target = was.min(r_target(s.age, cfg.r_target_hot, cfg.r_target_deep));
            (now < target).then_some(target)
        })
        .collect();
    if required.iter().all(Option::is_none) {
        return Some(0);
    }
    for a in 0..w.actors.len() {
        if offline[a / group] {
            slash_exit(&mut w, a, &ap);
        }
    }
    for ep in 1..=48 {
        w.tick_releases();
        // Right-censor when a target leaves the sampled window before
        // simultaneous recovery. A recycled slot represents another shard.
        if w.shards
            .iter()
            .zip(&required)
            .any(|(s, goal)| goal.is_some() && s.age + cfg.epoch_aging >= 1.)
        {
            return None;
        }
        w.advance_epoch(cfg.epoch_aging);
        for (a, active) in w.active.iter_mut().enumerate() {
            if offline[a / group] {
                *active = true;
            }
        }
        admit_entrants(&mut w, &pp);
        for (a, active) in w.active.iter_mut().enumerate() {
            if offline[a / group] {
                *active = false;
            }
        }
        run_epoch(&mut w, price, &ap, cfg.age_weight, &mut rng);
        let eval = evaluate(&w, &rp, price);
        if eval.price > 0. {
            price = eval.price;
        }
        process_exits(&mut w, &eval, &ap, &pp, 0., 1., false, 1.);
        if copies(&w, group, offline)
            .iter()
            .zip(&required)
            .all(|(&n, t)| t.is_none_or(|goal| n >= goal))
        {
            return Some(ep);
        }
    }
    None
}

pub(super) fn measure(
    w: &World,
    cfg: &SimConfig,
    eval: &RewardEval,
    epoch_days: f64,
) -> Vec<Stress> {
    let mut result = Vec::new();
    for personas in [1, 4] {
        let ops = w.actors.len().div_ceil(personas);
        let before = copies(w, personas, &vec![false; ops]);
        for providers in [1, 4] {
            // Fix operator membership across the four events and both starts.
            let mut rng = SplitMix64::new(cfg.seed);
            let op = rng.below(ops);
            for (event, duration) in [
                ("provider_outage", Some(3. / epoch_days)),
                ("operator_exit", None),
                ("bad_upgrade", Some(12.0)),
                ("small_operator_hardware", Some(2.0)),
            ] {
                let offline: Vec<_> = (0..ops)
                    .map(|i| match event {
                        "provider_outage" => i / providers == op / providers,
                        // One-year exposure with a 1% incident probability per
                        // single-persona operator. Multiple-persona operators
                        // have local storage redundancy in this sensitivity.
                        "small_operator_hardware" => personas == 1 && rng.unit() < 0.01,
                        _ => i == op,
                    })
                    .collect();
                let after = copies(w, personas, &offline);
                let start = rng.unit();
                let mut pairs = 0;
                let mut slashes = 0;
                for (a, holdings) in w.holdings.iter().enumerate() {
                    if !offline[a / personas] {
                        continue;
                    }
                    for _ in holdings.iter().filter(|&&held| held) {
                        pairs += 1;
                        if duration.is_some_and(|d| slashable(d, start, &mut rng)) {
                            slashes += 1;
                        }
                    }
                }
                let recovered = if duration.is_none() {
                    recovery(w, cfg, personas, &offline, &before, &after, eval.price)
                } else {
                    None
                };
                let needed: usize = before
                    .iter()
                    .zip(&after)
                    .zip(&w.shards)
                    .map(|((&was, &now), s)| {
                        was.min(r_target(s.age, cfg.r_target_hot, cfg.r_target_deep))
                            .saturating_sub(now)
                    })
                    .sum();
                let peak = w
                    .shards
                    .iter()
                    .zip(&before)
                    .zip(&after)
                    .map(|((s, &was), &now)| {
                        r_target(s.age, cfg.r_target_hot, cfg.r_target_deep) + was - now
                    })
                    .max()
                    .unwrap();
                result.push(Stress {
                    personas_per_operator: personas,
                    operators_per_provider: providers,
                    event,
                    affected_operators: offline.iter().filter(|&&b| b).count(),
                    duration_epochs: duration,
                    mean_independent_copies_before: before.iter().sum::<usize>() as f64
                        / before.len() as f64,
                    deep_under_during_event: under(w, &after, cfg.deep_threshold, cfg),
                    oldest_under_during_event: under(w, &after, 1. - 1. / N_BANDS as f64, cfg),
                    affected_held_pairs: pairs,
                    recoverable_slashable_pairs: duration.map(|_| slashes),
                    lost_replicas: before.iter().zip(&after).map(|(a, b)| a - b).sum(),
                    copies_needed_to_hold_target_at_peak: peak,
                    replacement_copies_needed: needed,
                    replacement_copies_per_epoch: recovered
                        .filter(|ep| *ep > 0)
                        .map(|ep| needed as f64 / ep as f64),
                    recovered_after_epochs: recovered,
                })
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Actor, Shard};

    #[test]
    fn several_seats_on_an_operator_need_one_physical_copy() {
        let a = Actor {
            capital: 1.,
            storage_capacity: 1,
            is_whale: false,
            reservation: 0.,
        };
        let mut w = World::new(vec![Shard { age: 0.5 }], vec![a; 4]);
        for h in &mut w.holdings {
            h[0] = true;
        }
        assert_eq!(copies(&w, 1, &[false; 4]), [4]);
        assert_eq!(copies(&w, 2, &[false; 2]), [2]);
        assert_eq!(copies(&w, 2, &[true, false]), [1]);
    }

    #[test]
    fn recoverable_outages_can_reach_the_shipped_failure_window() {
        let mut rng = SplitMix64::new(1);
        assert!(!slashable(0.25, 0., &mut rng));
        assert!(slashable(12., 0., &mut rng));
    }
}
