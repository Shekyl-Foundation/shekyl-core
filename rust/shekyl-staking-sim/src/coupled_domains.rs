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
use crate::reward::RewardParams;
use crate::rng::SplitMix64;
use crate::scenarios::SimConfig;
use serde::Serialize;
use shekyl_types::archival::{SettlementOutcome, SettlementRow, COUNTED_DRAWS};

#[derive(Serialize)]
pub(super) struct Stress {
    personas_per_operator: usize,
    operators_per_provider: usize,
    event: Event,
    affected_operators: usize,
    duration_epochs: Option<f64>,
    mean_independent_copies_before: f64,
    deep_under_during_event: f64,
    oldest_under_during_event: f64,
    affected_held_pairs: usize,
    recoverable_slashable_pairs: Option<usize>,
    affected_collateral_skl: f64,
    recoverable_slashable_collateral_skl: Option<f64>,
    lost_replicas: usize,
    copies_needed_to_hold_target_at_peak: usize,
    replacement_copies_needed: usize,
    replacement_copies_per_epoch: Option<f64>,
    recovered_after_epochs: Option<usize>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    ProviderOutage,
    OperatorExit,
    BadUpgrade,
    SmallOperatorHardware,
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
                .any(|(i, h)| h[s] && world.fetch_complete(op * group + i, s))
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

fn slashable(
    duration: f64,
    start: f64,
    rng: &mut SplitMix64,
    observed: &mut impl FnMut() -> bool,
) -> bool {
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
        // Keep the challenge timing stream paired even on a short draw.
        if !observed() {
            continue;
        }
        let row = SettlementRow::settle(passes, COUNTED_DRAWS).expect("counted draws");
        misses.push(row.outcome() == SettlementOutcome::Missed);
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
    sample: &super::Observer<'_>,
) -> Option<usize> {
    let mut w = initial.clone();
    let mut ap = cfg.agent_params();
    let mut service = sample.service.clone();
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
    let mut price = super::entry_price(&w, &rp, &service.settle(&w, &rp, &mut ap, false));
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
        sample.restore_sample_depth(&mut w, cfg, cfg.epochs - 1 + ep);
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
        let mut eval = service.settle(&w, &rp, &mut ap, false);
        eval.close_market_prices(&mut w);
        price = super::entry_price(&w, &rp, &eval);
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
    epoch_days: f64,
    sample: &mut super::Observer<'_>,
) -> Vec<Stress> {
    let mut result = Vec::new();
    let short = sample.service.non_observation(w);
    for personas in [1, 4] {
        let ops = w.actors.len().div_ceil(personas);
        let before = copies(w, personas, &vec![false; ops]);
        for providers in [1, 4] {
            // Fix operator membership across the four events and both starts.
            let mut incidents = SplitMix64::new(cfg.seed);
            let op = incidents.below(ops);
            for (event, duration) in [
                (Event::ProviderOutage, Some(3. / epoch_days)),
                (Event::OperatorExit, None),
                (Event::BadUpgrade, Some(12.0)),
                (Event::SmallOperatorHardware, Some(2.0)),
            ] {
                let offline: Vec<_> = (0..ops)
                    .map(|i| match event {
                        Event::ProviderOutage => i / providers == op / providers,
                        // One-year exposure with a 1% incident probability per
                        // single-persona operator. Multiple-persona operators
                        // have local storage redundancy in this sensitivity.
                        Event::SmallOperatorHardware => personas == 1 && incidents.unit() < 0.01,
                        Event::OperatorExit | Event::BadUpgrade => i == op,
                    })
                    .collect();
                let after = copies(w, personas, &offline);
                let start = incidents.unit();
                // Portfolio size changes the number of challenge draws. Keep
                // those draws independent of subsequent incident selection.
                let challenge_seed = incidents.next_u64();
                let mut challenges = SplitMix64::new(challenge_seed);
                let mut draws = SplitMix64::new(challenge_seed ^ u64::from_le_bytes(*b"ABSshock"));
                let mut observed = || draws.unit() >= short.expect("affected holding has a roster");
                let mut pairs = 0;
                let mut slashes = 0;
                let mut affected_collateral_skl = 0.;
                let mut slashable_collateral_skl = 0.;
                for (a, holdings) in w.holdings.iter().enumerate() {
                    if !offline[a / personas] {
                        continue;
                    }
                    for (s, _) in holdings.iter().enumerate().filter(|(_, held)| **held) {
                        let bond = w
                            .indexed_bonds
                            .as_ref()
                            .map_or(cfg.bond_rate, |b| b.posted[a][s]);
                        affected_collateral_skl += bond;
                        pairs += 1;
                        if duration
                            .is_some_and(|d| slashable(d, start, &mut challenges, &mut observed))
                        {
                            slashes += 1;
                            slashable_collateral_skl += bond;
                        }
                    }
                }
                let recovered = if duration.is_none() {
                    recovery(w, cfg, personas, &offline, &before, &after, sample)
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
                    affected_collateral_skl,
                    recoverable_slashable_collateral_skl: duration
                        .map(|_| slashable_collateral_skl),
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
        let mut w = World::new(vec![Shard::new(0.5)], vec![a; 4]);
        for h in &mut w.holdings {
            h[0] = true;
        }
        assert_eq!(copies(&w, 1, &[false; 4]), [4]);
        assert_eq!(copies(&w, 2, &[false; 2]), [2]);
        assert_eq!(copies(&w, 2, &[true, false]), [1]);
    }

    #[test]
    fn extra_bonded_personas_move_draws_without_adding_independent_copies() {
        use crate::market_entry::{post_wallet_bonds, EntryPolicy, Timing, Wallet};
        let actor = Actor {
            capital: 1.,
            storage_capacity: 1,
            is_whale: false,
            reservation: 0.,
        };
        let mut w = World::new(vec![Shard::new(0.); 2], vec![actor; 9]);
        w.holdings[0][0] = true;
        w.holdings[4][1] = true;
        for (personas, expected) in [(1, 0.5), (4, 2. / 7.)] {
            for a in 1..personas {
                w.holdings[a][0] = true;
                w.inflight[a][0] = 1;
            }
            assert_eq!(copies(&w, 4, &[false; 3]), [1, 1]);
            assert_eq!(w.serving_replication(), [1, 1]);
            w.wallet = Some(Wallet::new(
                vec![Some(1); 2],
                EntryPolicy::Wallet,
                Timing::Sequential,
                17,
            ));
            let ap = crate::scenarios::baseline().agent_params();
            let mut first = 0;
            for _ in 0..20_000 {
                assert_eq!(post_wallet_bonds(&mut w, &[8], 1., &ap), 1);
                first += usize::from(w.holdings[8][0]);
                w.holdings[8].fill(false);
            }
            let observed = first as f64 / 20_000.;
            assert!(
                (observed - expected).abs() < 0.015,
                "{personas} personas, share {observed}"
            );
        }
    }

    #[test]
    fn recoverable_outages_can_reach_the_shipped_failure_window() {
        let mut rng = SplitMix64::new(1);
        assert!(!slashable(0.25, 0., &mut rng, &mut || true));
        assert!(slashable(12., 0., &mut rng, &mut || true));
        assert!(!slashable(12., 0., &mut rng, &mut || false));
    }
}
