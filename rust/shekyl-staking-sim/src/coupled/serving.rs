// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Market service for the coupled population. Production determines the
//! block counts. Estimate the visible shortfall by exchangeability instead
//! of hashing millions of network draws for each agent response. Compare
//! with the packed replay in ECONOMICS_SIM_PRODUCTION_REBASE.md §5.41.

use crate::agent::{AgentParams, CarryShape};
use crate::model::World;
use crate::reward::{evaluate, evaluate_production, RewardEval, RewardParams};
use crate::rng::SplitMix64;
use serde::Serialize;
use shekyl_archival_retention::{
    archival_params, draw_count, draw_horizon, secret_draw::FULL_PAIR_ACCEPT_MASK, DrawablePairs,
    CHALLENGE_RESPONSE_BLOCKS, DRAW_ATTEMPTS, SETTLEMENT_EPOCH_BLOCKS,
};
use shekyl_types::archival::{SettlementOutcome, SettlementRow, COUNTED_DRAWS};
use shekyl_types::{MAX_HOLDINGS_SHARDS, SHARD_LENGTH};
use std::collections::HashMap;

#[derive(Clone, Copy, Default, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
    #[default]
    Issued,
    Counted,
}

/// Market-only all-pass bundles, returned at the same delay as the
/// projected service load. One source per inclusion block in this arm.
#[derive(Clone, Copy, Default, Serialize)]
pub(super) struct DrawLoad {
    pub pairs: u64,
    pub issued_per_pair: f64,
    pub short_fraction: f64,
    pub bytes_per_pair: f64,
    pub draws_per_block: f64,
    pub bytes_per_block: f64,
    pub peak_bytes: u64,
}

pub(super) fn market_load(pairs: u64) -> Option<DrawLoad> {
    use shekyl_archival_retention::{
        bundle_charge, section_budget, section_byte_bound, DrawableSizes, PassBitmap,
        BUNDLE_RECORD_LEN, BUNDLE_WITNESS_LEN, REFERENCE_FIXED_BYTES,
    };
    if pairs == 0 {
        return Some(DrawLoad::default());
    }
    let sizes: DrawableSizes = DrawableSizes::new(pairs, 0).ok()?;
    let params = archival_params();
    let blocks = params.schedule().blocks();
    let budget = section_budget(params, pairs, blocks).get();
    let bound = section_byte_bound(sizes, blocks).references_and_bodies();
    let (mut total, mut peak) = (0u64, 0u64);
    let profile = Profile::project_with(pairs, BEST_CASE_DELAY, |n| {
        let count = u32::try_from(n).expect("bondable market draw count");
        assert!(bundle_charge(count) <= budget);
        let bytes = REFERENCE_FIXED_BYTES
            + BUNDLE_WITNESS_LEN as u64
            + PassBitmap::byte_len(count) as u64
            + n * BUNDLE_RECORD_LEN as u64;
        assert!(bytes <= bound);
        total += bytes;
        peak = peak.max(bytes);
    });
    let epoch = blocks.get() as f64;
    Some(DrawLoad {
        pairs,
        issued_per_pair: profile.issued,
        short_fraction: profile.short.iter().sum(),
        bytes_per_pair: total as f64 / pairs as f64,
        draws_per_block: profile.issued * pairs as f64 / epoch,
        bytes_per_block: total as f64 / epoch,
        peak_bytes: peak,
    })
}

/// The default, labelled "best case: every read succeeds first time":
/// the fixed delay that matches production's filing schedule, measured in
/// the packed instrument, when no draw stalls and every read is instant
/// (ECONOMICS_SIM_PRODUCTION_REBASE.md §5.55; Rick, 2027-01-02). It
/// stands until alpha.14's market testnet gives real waits.
pub(super) const BEST_CASE_DELAY: u64 = 413;

/// The historical control: every bundle in flight for half the response
/// window, whatever its draw count. Unsourced; the default until §5.55
/// measured it against production's filing schedule.
pub(super) const HALF_WINDOW: u64 = CHALLENGE_RESPONSE_BLOCKS / 2;

/// The worst case, reported beside the control: the fixed delay that
/// matches production's schedule when every draw uses all its attempts
/// and every read takes `READ_CEILING_BLOCKS` (§5.55).
pub(super) const WORST_CASE_DELAY: u64 = 493;

const _: () = assert!(
    HALF_WINDOW < BEST_CASE_DELAY
        && BEST_CASE_DELAY < WORST_CASE_DELAY
        && WORST_CASE_DELAY <= CHALLENGE_RESPONSE_BLOCKS,
    "each delay is a fixed delay inside the window, in the order §5.55 measured"
);

/// One row of the delay sweep: the projected profile at one fixed delay.
#[derive(Serialize)]
pub(super) struct DelayRow {
    delay: u64,
    issued_per_pair: f64,
    /// Shares of pairs with zero, one and two issued draws.
    short: [f64; COUNTED_DRAWS],
    short_fraction: f64,
}

/// The projected profile at every fixed delay from one block to `W₂`
/// (ruling 2: sweep one block through the full challenge window). The
/// count is held to the bondable maximum, so the projection's counts fit
/// a `u64`: the shipped count cap holds an epoch to nine draws per pair.
pub(super) fn delay_sweep(pairs: DrawablePairs) -> Vec<DelayRow> {
    (1..=CHALLENGE_RESPONSE_BLOCKS)
        .map(|delay| {
            let p = Profile::project_with(pairs.get(), delay, |_| {});
            DelayRow {
                delay,
                issued_per_pair: p.issued,
                short: p.short,
                short_fraction: p.short.iter().sum(),
            }
        })
        .collect()
}

#[derive(Clone, Copy)]
struct Profile {
    issued: f64,
    // Fractions with zero, one or two issues. Remaining mass is observed.
    short: [f64; COUNTED_DRAWS],
}

impl Profile {
    const CONTROL: Self = Self {
        issued: COUNTED_DRAWS as f64,
        short: [0.; COUNTED_DRAWS],
    };

    /// One source epoch, honest all-pass filing, no losses, every bundle
    /// held for [`BEST_CASE_DELAY`].
    fn project(pairs: u64) -> Self {
        Self::project_with(pairs, BEST_CASE_DELAY, |_| {})
    }

    /// One source epoch, honest all-pass filing, no losses. Hold every
    /// bundle in flight for `delay` blocks, `1..=W₂`, and drain the tail.
    /// With equal delays, a pair still short at admission was also short
    /// at selection. Its hits in that bundle are binomial with the
    /// per-draw selection probability frozen at selection (SCS §4.4).
    fn project_with(pairs: u64, delay: u64, mut on_bundle: impl FnMut(u64)) -> Self {
        assert!(pairs > 0);
        assert!(
            (1..=CHALLENGE_RESPONSE_BLOCKS).contains(&delay),
            "a bundle is included above its block and inside the window"
        );
        let params = archival_params();
        let epoch = SETTLEMENT_EPOCH_BLOCKS;
        let mut pending = vec![(0u64, 0.); delay as usize];
        let d = pairs as f64;
        let mut short = [1., 0., 0.];
        let (mut flight, mut issued, mut carry) = (0u64, 0u64, 0);
        for h in 0..epoch + delay {
            let slot = &mut pending[(h % delay) as usize];
            let (n, p): (u64, f64) = *slot;
            if n != 0 {
                flight -= n;
                issued += n;
                on_bundle(n);
                let q = 1. - p;
                let zero = q.powf(n as f64);
                let one = n as f64 * p * q.powf((n - 1) as f64);
                let two = if n >= 2 {
                    n as f64 * (n - 1) as f64 / 2. * p * p * q.powf((n - 2) as f64)
                } else {
                    0.
                };
                let [a, b, c] = short;
                short = [a * zero, b * zero + a * one, c * zero + b * one + a * two];
            }
            if h >= epoch {
                continue;
            }
            let [a, b, c] = short;
            let missing = (short
                .iter()
                .enumerate()
                .map(|(n, mass)| (COUNTED_DRAWS - n) as f64 * mass)
                .sum::<f64>()
                * d)
                .round() as u64;
            let horizon = draw_horizon(h, epoch, CHALLENGE_RESPONSE_BLOCKS, params);
            let (count, next) = draw_count(
                pairs,
                missing.saturating_sub(flight),
                horizon,
                epoch,
                carry,
                params,
            )
            .expect("production schedule and projected population");
            carry = next;
            flight += count;
            let thin = a + b + c;
            let accept = thin + (1. - thin) / (1. + f64::from(FULL_PAIR_ACCEPT_MASK));
            let fallback = (1. - accept).powi((DRAW_ATTEMPTS - 1) as i32);
            *slot = (count, (((1. - fallback) / accept + fallback) / d).min(1.));
        }
        assert_eq!(flight, 0);
        Self {
            issued: issued as f64 / d,
            short,
        }
    }

    /// Draw from the three short buckets and the observed remainder.
    /// Charge observed seats their conditional mean including extra reads.
    fn sample(self, mut u: f64) -> (usize, f64) {
        let mut reads = self.issued;
        let mut paid = 1.;
        for (n, mass) in self.short.into_iter().enumerate() {
            if u < mass {
                return (n, n as f64);
            }
            u -= mass;
            reads -= n as f64 * mass;
            paid -= mass;
        }
        (COUNTED_DRAWS, reads / paid)
    }
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Prices {
    pub storage_skl_per_byte_epoch: f64,
    pub egress_skl_per_byte: f64,
}

impl Prices {
    pub fn new(grid_skl: f64) -> Self {
        // Keep the old L19i unit prices fixed while load changes.
        let storage = grid_skl / (81. * SHARD_LENGTH.to_raw() as f64);
        Self {
            storage_skl_per_byte_epoch: storage,
            egress_skl_per_byte: 80. * storage / COUNTED_DRAWS as f64,
        }
    }
    pub fn read(self) -> f64 {
        self.egress_skl_per_byte * SHARD_LENGTH.to_raw() as f64
    }
    pub fn storage(self) -> f64 {
        self.storage_skl_per_byte_epoch * SHARD_LENGTH.to_raw() as f64
    }
}

#[derive(Clone, Default)]
struct Totals {
    pairs: usize,
    unpaid: usize,
    issued: f64,
    unavailable: usize,
    completed: f64,
    expected_unpaid: f64,
    projected_pairs: u64,
    expected_issued: f64,
    unpaid_fraction_by_epoch: Vec<Option<f64>>,
}

#[derive(Clone)]
pub(crate) struct Service {
    mode: Mode,
    organic: u8,
    prices: Prices,
    scale: f64,
    rng: SplitMix64,
    cache: HashMap<u64, Profile>,
    totals: Totals,
}

impl Service {
    pub(super) fn new(mode: Mode, organic: u8, prices: Prices, scale: f64, seed: u64) -> Self {
        Self {
            mode,
            organic,
            prices,
            scale,
            rng: SplitMix64::new(seed ^ u64::from_le_bytes(*b"ABSserve")),
            cache: HashMap::new(),
            totals: Totals::default(),
        }
    }

    fn profile(&mut self, seats: usize) -> (u64, Profile) {
        // Each sampled shard represents an equal depth stratum. Draws use
        // the current pre-exit roster, not the post-exit coverage average.
        let pairs = (seats as f64 * self.scale).round() as u64;
        let profile = match self.mode {
            Mode::Counted => Profile::CONTROL,
            Mode::Issued => *self
                .cache
                .entry(pairs)
                .or_insert_with(|| Profile::project(pairs)),
        };
        (pairs, profile)
    }

    /// Incident forks start from the final post-exit roster. An epoch
    /// without an observation cannot advance the slash window.
    pub(super) fn non_observation(&mut self, world: &World) -> Option<f64> {
        let seats = world.replication().iter().sum::<usize>();
        if seats == 0 {
            return None;
        }
        let (_, profile) = self.profile(seats);
        Some(profile.short.iter().sum())
    }

    pub(super) fn quote(&mut self, ap: &mut AgentParams, seats: usize) {
        if self.mode == Mode::Issued {
            // At an empty start forecast one sample seat. Subsequent
            // entry uses the most recent close, as for the reward quote.
            let (_, profile) = self.profile(seats.max(1));
            let CarryShape::Split {
                operating_per_shard,
                ..
            } = &mut ap.carry
            else {
                unreachable!("coupled market splits operating cost and capital carry")
            };
            *operating_per_shard = self.prices.read() * (profile.issued + f64::from(self.organic));
        }
    }

    pub fn settle(
        &mut self,
        world: &World,
        rp: &RewardParams,
        ap: &mut AgentParams,
        record: bool,
    ) -> RewardEval {
        self.settle_with(world, rp, ap, record, |_| {})
    }

    /// The claim's work rows must come from the very draws that paid it.
    pub(super) fn settle_with(
        &mut self,
        world: &World,
        rp: &RewardParams,
        ap: &mut AgentParams,
        record: bool,
        inspect: impl FnOnce(&[Vec<bool>]),
    ) -> RewardEval {
        let seats: usize = (0..world.actors.len())
            .map(|a| world.actor_shard_count(a))
            .sum();
        self.quote(ap, seats);
        if seats == 0 {
            if record {
                self.totals.unpaid_fraction_by_epoch.push(None);
            }
            return evaluate(world, rp, 0.);
        }
        let (pairs, profile) = self.profile(seats);
        let mut unavailable = 0;
        let mut completed = 0.;
        let mut unpaid = 0;
        let mut issued = 0.;
        let mut observed = world.holdings.clone();
        let mut charges = vec![0.; observed.len()];
        for (a, (row, cost)) in observed.iter_mut().zip(&mut charges).enumerate() {
            for (s, held) in row.iter_mut().enumerate().filter(|(_, held)| **held) {
                // Always draw for a bonded pair. Fetch delay affects its
                // response, never the demand or the next pair's draw.
                let (n, reads) = profile.sample(self.rng.unit());
                issued += reads;
                let available = world.fetch_complete(a, s);
                *held = available && served(n);
                unpaid += usize::from(!*held);
                if available {
                    let responses = reads + f64::from(self.organic);
                    completed += responses;
                    *cost += responses * self.prices.read();
                } else {
                    unavailable += 1;
                }
            }
        }
        inspect(&observed);
        let mut eval = evaluate_production(world, rp, Some(&observed));
        if self.mode == Mode::Issued {
            eval.egress_by_actor = Some(charges);
        }
        if record {
            let t = &mut self.totals;
            t.projected_pairs += pairs;
            t.pairs += seats;
            t.expected_issued += profile.issued * seats as f64;
            // Short and still fetching can coincide. Only seated pairs
            // can add a further unpaid seat due to a short draw.
            t.expected_unpaid += unavailable as f64
                + profile.short.iter().sum::<f64>() * (seats - unavailable) as f64;
            t.unavailable += unavailable;
            t.completed += completed;
            t.unpaid += unpaid;
            t.issued += issued;
            t.unpaid_fraction_by_epoch
                .push(Some(unpaid as f64 / seats as f64));
        }
        eval
    }

    pub(super) fn report(&self) -> Option<Report> {
        let t = &self.totals;
        if t.pairs == 0 {
            return None;
        }
        let issued = t.issued / t.pairs as f64;
        let demand = issued + f64::from(self.organic);
        let completed = t.completed / t.pairs as f64;
        let billed = match self.mode {
            Mode::Issued => completed,
            // Reproduce the historical fixed allowance even during backfill.
            Mode::Counted => COUNTED_DRAWS as f64,
        };
        Some(Report {
            mean_projected_drawable_pairs: t.projected_pairs as f64
                / t.unpaid_fraction_by_epoch.len() as f64,
            projected_issued_per_pair: t.expected_issued / t.pairs as f64,
            unpaid_fraction_by_epoch: t.unpaid_fraction_by_epoch.clone(),
            issued_per_pair: issued,
            projected_unpaid_fraction: t.expected_unpaid / t.pairs as f64,
            unpaid_fraction: t.unpaid as f64 / t.pairs as f64,
            sampled_pair_epochs: t.pairs,
            unpaid_pair_epochs: t.unpaid,
            unavailable_pair_epochs: t.unavailable,
            completed_responses_per_pair: completed,
            operating_skl_per_pair_epoch: self.prices.storage() + self.prices.read() * billed,
            capacity: [1, 10, 32, MAX_HOLDINGS_SHARDS].map(|shards| Load::new(shards, demand)),
        })
    }
}

fn served(issued: usize) -> bool {
    let passes = if issued < COUNTED_DRAWS {
        0
    } else {
        COUNTED_DRAWS as u8
    };
    issued > 0
        && SettlementRow::settle(passes, issued)
            .expect("all counted draws pass")
            .outcome()
            == SettlementOutcome::Served
}

#[derive(Serialize)]
pub(super) struct Report {
    mean_projected_drawable_pairs: f64,
    projected_issued_per_pair: f64,
    unpaid_fraction_by_epoch: Vec<Option<f64>>,
    issued_per_pair: f64,
    projected_unpaid_fraction: f64,
    unpaid_fraction: f64,
    sampled_pair_epochs: usize,
    unpaid_pair_epochs: usize,
    unavailable_pair_epochs: usize,
    completed_responses_per_pair: f64,
    pub operating_skl_per_pair_epoch: f64,
    capacity: [Load; 4],
}

#[derive(Serialize)]
struct Load {
    shards: usize,
    payload_bytes: f64,
    epoch_seconds: u64,
    serial: [Capacity; 3],
}

#[derive(Serialize)]
struct Capacity {
    seconds_per_serve: u64,
    service_seconds: f64,
    max_serial_shards: u64,
    exceeds_epoch: bool,
}

impl Load {
    fn new(shards: usize, reads_per_pair: f64) -> Self {
        let reads = shards as f64 * reads_per_pair;
        let epoch_seconds = SETTLEMENT_EPOCH_BLOCKS * shekyl_difficulty::T_SECONDS;
        Self {
            shards,
            payload_bytes: reads * SHARD_LENGTH.to_raw() as f64,
            epoch_seconds,
            serial: [1, 10, 60].map(|seconds_per_serve| {
                let service_seconds = reads * seconds_per_serve as f64;
                Capacity {
                    seconds_per_serve,
                    service_seconds,
                    max_serial_shards: (epoch_seconds as f64
                        / (reads_per_pair * seconds_per_serve as f64))
                        .floor() as u64,
                    exceeds_epoch: service_seconds > epoch_seconds as f64,
                }
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_counts_track_the_packed_reference_and_scale_to_small_sets() {
        // Production's filing schedule in the packed instrument with no
        // stall and instant reads (§5.55, data/bundle_wait/packed.tsv,
        // `settled-first-instant`): the packed control (324k, the mean
        // of its eight seeds) and the year-ten paired populations. The
        // default projection matches each within §5.55's tolerance, 0.02
        // reads and 0.05 percentage points.
        for (pairs, issued, short) in [
            (324_000, 3.666014, 0.0094101),
            (1_202_955, 3.666020, 0.0095124),
            (1_191_462, 3.666231, 0.0096621),
            (1_306_394, 3.665865, 0.0096326),
        ] {
            let profile = Profile::project(pairs);
            assert!((profile.issued - issued).abs() < 0.02);
            assert!((profile.short.iter().sum::<f64>() - short).abs() < 0.0005);
        }
        let single = Profile::project(1);
        assert!(single.issued >= COUNTED_DRAWS as f64);
        assert_eq!(single.issued.fract(), 0.);
        assert_eq!(single.short, [0.; COUNTED_DRAWS]);
    }

    /// The named control is today's profile, bit for bit (§5.55, check 1),
    /// and the delay is the only input the sweep moves.
    #[test]
    fn the_half_window_control_is_the_historical_profile_bit_for_bit() {
        // Recorded at feb96bf557, before the delay became an input, when
        // it was the default.
        let p = Profile::project_with(324_000, HALF_WINDOW, |_| {});
        assert_eq!(p.issued, 3.6180462962962965);
        assert_eq!(
            p.short,
            [
                8.196642330290191e-5,
                0.0007712455762206758,
                0.0036284283342568227
            ]
        );
        let year_ten = Profile::project_with(1_202_955, HALF_WINDOW, |_| {});
        assert_eq!(year_ten.issued, 3.6180480566604736);
        assert_eq!(
            year_ten.short,
            [
                8.197251003208833e-5,
                0.0007712916203385984,
                0.0036285972743488213
            ]
        );
        let sooner = Profile::project_with(324_000, 1, |_| {});
        let later = Profile::project_with(324_000, CHALLENGE_RESPONSE_BLOCKS, |_| {});
        assert_ne!(sooner.issued, p.issued);
        assert_ne!(later.issued, p.issued);
    }

    #[test]
    fn the_default_is_the_best_case_with_the_worst_case_beside_it() {
        let best = Profile::project_with(324_000, BEST_CASE_DELAY, |_| {});
        let default = Profile::project(324_000);
        assert_eq!((default.issued, default.short), (best.issued, best.short));
        assert_eq!(best.issued, 3.6659722222222224);
        assert_eq!(
            best.short,
            [
                0.00021077985640239,
                0.0017842007052945431,
                0.007551401334390445
            ]
        );
        let load = market_load(324_000).unwrap();
        assert_eq!(load.issued_per_pair, best.issued);
        assert_eq!(load.short_fraction, best.short.iter().sum::<f64>());
        assert_eq!(load.bytes_per_pair, 5222.85299382716);
        assert_eq!(load.peak_bytes, 243_579);
        let year_ten = Profile::project(1_202_955);
        assert_eq!(year_ten.issued, 3.6659733739001044);
        assert_eq!(
            year_ten.short,
            [
                0.00021079232975197414,
                0.0017842841452638276,
                0.007551670433291353
            ]
        );
        let worst = Profile::project_with(324_000, WORST_CASE_DELAY, |_| {});
        assert_eq!(worst.issued, 3.685570987654321);
        assert_eq!(
            worst.short,
            [
                0.0003105666721630182,
                0.0025084986117624598,
                0.010130763205697675
            ]
        );
    }

    #[test]
    #[should_panic(expected = "inside the window")]
    fn a_delay_of_zero_is_refused() {
        let _ = Profile::project_with(4, 0, |_| {});
    }

    #[test]
    #[should_panic(expected = "inside the window")]
    fn a_delay_past_the_window_is_refused() {
        let _ = Profile::project_with(4, CHALLENGE_RESPONSE_BLOCKS + 1, |_| {});
    }

    #[test]
    fn only_observations_earn_and_the_buckets_conserve_issued_reads() {
        let p = Profile {
            issued: 3.,
            short: [0.125, 0.125, 0.25],
        };
        let mut total = 0.;
        for (i, n) in [0, 1, 2, 2, 3, 3, 3, 3].into_iter().enumerate() {
            let (count, reads) = p.sample(i as f64 / 8.);
            assert_eq!(count, n);
            assert_eq!(served(count), i >= 4);
            if n < COUNTED_DRAWS {
                assert_eq!(reads, n as f64);
            }
            total += reads;
        }
        assert_eq!(total, 8. * p.issued);
    }

    fn bonded_market(holders: usize) -> (World, RewardParams) {
        use crate::market_bond::{IndexedBonds, MarketBond};
        use crate::market_entry::{EntryPolicy, Timing, Wallet};
        use crate::model::{Actor, Shard};
        use crate::reward::{CurveImpl, RewardArm};
        let actor = Actor {
            storage_capacity: 1,
            capital: 1.,
            is_whale: false,
            reservation: 0.,
        };
        let mut world = World::new(vec![Shard::new(0.)], vec![actor; holders]);
        for row in &mut world.holdings {
            row[0] = true;
        }
        world.wallet = Some(Wallet::new(
            vec![Some(1)],
            EntryPolicy::ServedPlusNew,
            Timing::Sequential,
            5,
        ));
        world.indexed_bonds = Some(IndexedBonds::from_incumbents(
            MarketBond::Indexed { epochs: 1. },
            &world.holdings,
            1,
        ));
        let rp = RewardParams {
            budget: 1.,
            cap: 8.,
            pseudonym_cost: 0.,
            age_weight: 0.,
            curve_impl: CurveImpl::Integer,
            arm: RewardArm::Production,
        };
        (world, rp)
    }

    #[test]
    fn fetching_seats_stay_drawable_but_only_completed_responses_cost_egress() {
        let (mut world, rp) = bonded_market(2);
        world.inflight[0][0] = 2;
        let mut ap = crate::scenarios::baseline().agent_params();
        let prices = Prices::new(0.081);
        let mut service = Service::new(Mode::Issued, 1, prices, 100., 4);
        service.cache.insert(200, Profile::CONTROL);

        let mut eval = service.settle(&world, &rp, &mut ap, true);
        assert_eq!(eval.r, [2]);
        assert_eq!(eval.rewards, [0., 1.]);
        assert_eq!(
            eval.egress_by_actor.as_deref().unwrap(),
            &[0., 4. * prices.read()]
        );
        eval.close_market_prices(&mut world);
        assert_eq!(world.wallet.as_ref().unwrap().served, [Some(1)]);
        let report = service.report().unwrap();
        assert_eq!(report.mean_projected_drawable_pairs, 200.);
        assert_eq!(report.issued_per_pair, 3.);
        assert_eq!(report.unpaid_fraction, 0.5);
        assert_eq!(report.projected_unpaid_fraction, 0.5);
        assert_eq!(
            report.operating_skl_per_pair_epoch,
            prices.storage() + 2. * prices.read()
        );
        assert_eq!(
            report.capacity[0].payload_bytes,
            4. * SHARD_LENGTH.to_raw() as f64
        );

        // During the second fetch epoch both seats draw short. Count the
        // unavailable seat only once, and charge the seated one for two
        // challenge responses and one organic fetch.
        world.advance_epoch(0.);
        service.cache.insert(
            200,
            Profile {
                issued: 2.,
                short: [0., 0., 1.],
            },
        );
        let eval = service.settle(&world, &rp, &mut ap, true);
        assert_eq!(
            eval.egress_by_actor.as_deref().unwrap(),
            &[0., 3. * prices.read()]
        );
        assert_eq!(eval.rewards, [0., 0.]);

        world.advance_epoch(0.);
        service.cache.insert(200, Profile::CONTROL);
        let eval = service.settle(&world, &rp, &mut ap, true);
        assert_eq!(
            eval.egress_by_actor.as_deref().unwrap(),
            &[4. * prices.read(); 2]
        );
        assert_eq!(eval.rewards, [0.5, 0.5]);
        let report = service.report().unwrap();
        assert_eq!(
            report.unpaid_fraction_by_epoch,
            [Some(0.5), Some(1.), Some(0.)]
        );
        assert_eq!(report.projected_unpaid_fraction, 0.5);
        assert_eq!(report.unpaid_pair_epochs, 3);
        assert_eq!(report.unavailable_pair_epochs, 2);
        assert_eq!(report.completed_responses_per_pair, 15. / 6.);
    }

    #[test]
    fn a_short_pair_pays_for_its_reads_without_losing_its_bonded_seat() {
        let (mut world, rp) = bonded_market(1);
        let mut ap = crate::scenarios::baseline().agent_params();
        let prices = Prices::new(0.081);
        let mut service = Service::new(Mode::Issued, 1, prices, 100., 4);
        assert!(service.report().is_none());
        for n in 0..=COUNTED_DRAWS {
            let mut short = [0.; COUNTED_DRAWS];
            if let Some(bucket) = short.get_mut(n) {
                *bucket = 1.;
            }
            service.cache.insert(
                100,
                Profile {
                    issued: n as f64,
                    short,
                },
            );
            let mut eval = service.settle(&world, &rp, &mut ap, true);
            let paid = usize::from(n == COUNTED_DRAWS);
            assert_eq!(eval.r, [1]);
            assert_eq!(world.serving_replication(), [1]);
            assert_eq!(eval.rewards, [paid as f64]);
            assert_eq!(
                eval.egress_by_actor.as_deref().unwrap(),
                &[(n + 1) as f64 * prices.read()]
            );
            eval.close_market_prices(&mut world);
            assert_eq!(world.wallet.as_ref().unwrap().served, [Some(paid)]);
            assert_eq!(
                world.indexed_bonds.as_ref().unwrap().payout_atomic,
                [paid as u64 * shekyl_units::ATOMIC_UNITS_PER_SKL]
            );
        }
        let report = service.report().unwrap();
        assert_eq!(report.unpaid_fraction, 0.75);
        assert_eq!(report.issued_per_pair, 1.5);
        assert_eq!(
            report.unpaid_fraction_by_epoch,
            [Some(1.), Some(1.), Some(1.), Some(0.)]
        );
        assert_eq!(
            report.operating_skl_per_pair_epoch,
            prices.storage() + 2.5 * prices.read()
        );
    }

    #[test]
    fn serial_capacity_and_unit_cost_have_separate_axes() {
        let prices = Prices::new(0.081);
        assert!((prices.read() * 3. + prices.storage() - 0.081).abs() < 1e-12);
        for (organic, saturated) in [(0, false), (1, false), (3, true), (10, true)] {
            let load = Load::new(MAX_HOLDINGS_SHARDS, 3.61 + f64::from(organic));
            assert_eq!(load.epoch_seconds, 1_200_000);
            assert_eq!(load.serial[2].exceeds_epoch, saturated);
            assert!(!load.serial[1].exceeds_epoch);
            assert!(!load.serial[0].exceeds_epoch);
            assert_eq!(
                load.payload_bytes,
                load.serial[0].service_seconds * 3_000_000.
            );
        }
        assert!(!Load::new(4000, 5.).serial[2].exceeds_epoch);
        assert!(Load::new(4001, 5.).serial[2].exceeds_epoch);
    }
}
