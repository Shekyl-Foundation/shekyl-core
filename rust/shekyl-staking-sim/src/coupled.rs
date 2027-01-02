// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! EUP-3 snapshot reader. The population still best-responds and settles
//! through the same epoch loop as the abstract-purse pin tests.
use crate::budget_throttle::COVERED_BAR;
use crate::market_bond::{IndexedBonds, MarketBond};
use crate::market_entry::{EntryPolicy, Timing, Wallet};
use crate::model::{World, BOND_FLOOR};
use crate::reward::RewardEval;
use crate::rng::SplitMix64;
use crate::scenarios::{baseline, run_observed, CapitalCarry, SimConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shekyl_archival_retention::{
    archival_params, shard_age_milli, DrawablePairs, ARCHIVAL_REORG_DEPTH_BLOCKS,
};
use shekyl_types::{archival::COUNTED_DRAWS, BlockHeight, SHARD_LENGTH};
use std::sync::OnceLock;

#[path = "coupled_domains.rs"]
mod domains;
pub mod fees;
mod serving;

const TABLE: &[u8] = include_bytes!("../../shekyl-economics-sim/tests/fixtures/eup3_purse.json");
const DIGEST: &str = include_str!("../../shekyl-economics-sim/tests/fixtures/eup3_purse.sha256");
const COSTS: [f64; 11] = [
    0.,
    1. / 256.,
    1. / 128.,
    1. / 64.,
    1. / 32.,
    1. / 16.,
    1. / 8.,
    0.25,
    0.5,
    1.,
    2.,
];
const CAPITAL: [usize; 3] = [1, 10, 32];
const SEEDS: [u64; 3] = [0x5EED_1234, 0x1111_1111, 0x2222_2222];

#[derive(Clone, Copy, Default, PartialEq)]
struct Market {
    reservation_per_epoch: f64,
    carry: CapitalCarry,
    serving: serving::Mode,
    organic: u8,
    bond: MarketBond,
    entry: EntryPolicy,
    timing: Timing,
    full_start: FullStart,
}

#[derive(Clone, Copy, Default, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum FullStart {
    #[default]
    Random,
    Policy,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Snapshot {
    pub year: u64,
    #[serde(skip_serializing)]
    pub standard_rate_atomic: u64,
    #[serde(skip_serializing)]
    pub spend_layers: u8,
    pub emission_skl_per_epoch: f64,
    pub fee_pool_skl_per_epoch: f64,
    pub penalty_skl_per_epoch: f64,
    pub circulating_atomic: u64,
    pub closed_shards: u64,
    pub closed_shards_by_age: [u64; 3],
    pub reward_close_height: u64,
    #[serde(skip_serializing)]
    pub closed_at_least_epochs_ago: Vec<u64>,
    pub closures_per_epoch: f64,
}

impl Snapshot {
    pub fn purse(&self) -> f64 {
        self.emission_skl_per_epoch + self.fee_pool_skl_per_epoch + self.penalty_skl_per_epoch
    }
    fn per_shard(&self) -> f64 {
        self.purse() / self.closed_shards as f64
    }
    fn supply(&self) -> f64 {
        self.circulating_atomic as f64 / shekyl_units::ATOMIC_UNITS_PER_SKL as f64
    }
    fn emis_frac(&self) -> f64 {
        self.emission_skl_per_epoch / self.purse()
    }
    fn epoch_aging(&self, entry: EntryPolicy) -> f64 {
        match entry {
            EntryPolicy::ValueRanked => self.closures_per_epoch / self.closed_shards as f64,
            // A fixed list would silently shrink each time a sampled slot rotated.
            _ => 0.,
        }
    }

    fn ordinal(&self, depth: f64) -> u64 {
        // Depth zero selects the newest shard. Counts include the closing block.
        self.closed_shards - 1 - (depth * self.closed_shards as f64) as u64
    }

    /// Join with the reward close as parent. The preceding block ran the
    /// pricing pass on its own parent. Count only closure buckets provably
    /// final by that pass, including the year-end cap used by the writer.
    fn priced_shards(&self, year_end: u64) -> u64 {
        let schedule = archival_params().schedule();
        if self.reward_close_height <= schedule.slash_deadline_height(0) {
            return 0;
        }
        let pass = self.reward_close_height - 1;
        let latest_close = pass - 1 - ARCHIVAL_REORG_DEPTH_BLOCKS;
        if year_end <= latest_close {
            return self.closed_shards;
        }
        let epochs = (self.reward_close_height - latest_close).div_ceil(schedule.blocks().get());
        self.closed_at_least_epochs_ago[epochs as usize]
    }

    fn reward_age(&self, depth: f64, epoch_blocks: u64) -> u64 {
        self.ordinal_age(self.ordinal(depth), epoch_blocks)
    }

    fn ordinal_age(&self, ordinal: u64, epoch_blocks: u64) -> u64 {
        let boundaries = self
            .closed_at_least_epochs_ago
            .partition_point(|&closed| closed > ordinal);
        let whole_epochs = boundaries as u64 - 1;
        let bucket_end =
            BlockHeight::from_raw(self.reward_close_height - whole_epochs * epoch_blocks);
        shard_age_milli(
            BlockHeight::from_raw(self.reward_close_height),
            bucket_end,
            epoch_blocks,
        )
    }
    fn band(&self, depth: f64) -> usize {
        let offset = (depth * self.closed_shards as f64) as u64;
        let [young, middle, _] = self.closed_shards_by_age;
        if offset < young {
            0
        } else if offset < young + middle {
            1
        } else {
            2
        }
    }
}

/// A populated but unsampled band makes the network projection unknown.
fn project_by_band(means: [Option<f64>; 3], counts: [u64; 3]) -> [Option<f64>; 3] {
    std::array::from_fn(|i| match counts[i] {
        0 => Some(0.),
        n => means[i].map(|m| m * n as f64),
    })
}

#[derive(Deserialize)]
struct Series {
    economy: String,
    zone: String,
    zone_bytes: u64,
    emission_share_arm: String,
    snapshots: Vec<Snapshot>,
}
#[derive(Deserialize)]
struct Table {
    epoch_blocks: u64,
    blocks_per_year: u64,
    shard_length_bytes: u64,
    series: Vec<Series>,
}

fn table() -> &'static Table {
    static LOADED: OnceLock<Table> = OnceLock::new();
    LOADED.get_or_init(|| {
        assert_eq!(
            format!("{:x}  eup3_purse.json\n", Sha256::digest(TABLE)),
            DIGEST
        );
        let t: Table = serde_json::from_slice(TABLE).expect("committed EUP-3 table parses");
        assert_eq!(t.shard_length_bytes, SHARD_LENGTH.to_raw());
        let schedule = archival_params().schedule();
        assert_eq!(t.epoch_blocks, schedule.blocks().get());
        for row in t.series.iter().flat_map(|s| &s.snapshots) {
            let snapshot = row.year * t.blocks_per_year - 1;
            assert!(schedule
                .close_due_at_height(row.reward_close_height)
                .is_some());
            assert!(
                row.reward_close_height >= snapshot
                    && row.reward_close_height - snapshot < t.epoch_blocks
            );
        }
        assert_eq!(
            t.series.iter().map(|s| s.snapshots.len()).sum::<usize>(),
            108
        );
        t
    })
}

pub(crate) fn throttle_point(year: u64) -> (f64, f64) {
    let s = table()
        .series
        .iter()
        .find(|s| {
            s.zone == "inherited" && s.economy == "A-honest" && s.emission_share_arm == "as-built"
        })
        .unwrap();
    let y = s.snapshots.iter().find(|y| y.year == year).unwrap();
    (y.per_shard() * baseline().n_shard as f64, y.emis_frac())
}

/// Incumbents quote the price actually paid. With no credited work the first
/// seat can earn the purse. Normalize the marginal-work price so the most
/// valuable available first shard is worth that amount.
pub(crate) fn entry_price(
    world: &World,
    rp: &crate::reward::RewardParams,
    eval: &RewardEval,
) -> f64 {
    if eval.price > 0. {
        return eval.price;
    }
    let best = world
        .shards
        .iter()
        .map(|s| crate::reward::shard_value(rp.arm, 1., 1, s, rp.age_weight))
        .fold(0.0_f64, f64::max);
    assert!(best > 0.);
    rp.budget / best
}

// A fixed stratum spacing and one random within-stratum offset preserve
// proportional calendar-band sampling as fractional new shards arrive.
pub(crate) struct Observer<'a> {
    pub(crate) service: serving::Service,
    y: &'a Snapshot,
    market: Market,
    initial_posts: Option<usize>,
    initial_shared_shards: Option<usize>,
    new_posts: Option<usize>,
    paid_collateral: f64,
    collateral_by_band: [f64; 3],
    offset: f64,
    copies: [usize; 3],
    samples: [usize; 3],
    posted: usize,
    rewards: f64,
    at_ceiling: bool,
    diagnostic: bool,
    domains: Vec<domains::Stress>,
    prev_bonded: usize,
    last_bonded: usize,
    admissions: usize,
    voluntary_exits: usize,
    by_depth: [usize; 5],
    depth_samples: [usize; 5],
}
impl<'a> Observer<'a> {
    fn new(y: &'a Snapshot, diagnostic: bool, market: Market, service: serving::Service) -> Self {
        Self {
            service,
            y,
            market,
            initial_posts: None,
            initial_shared_shards: None,
            new_posts: None,
            paid_collateral: 0.,
            collateral_by_band: [0.; 3],
            offset: 0.,
            copies: [0; 3],
            samples: [0; 3],
            posted: 0,
            rewards: 0.,
            at_ceiling: false,
            diagnostic,
            domains: Vec::new(),
            prev_bonded: 0,
            last_bonded: 0,
            admissions: 0,
            voluntary_exits: 0,
            by_depth: [0; 5],
            depth_samples: [0; 5],
        }
    }
    pub(crate) fn initialize(
        &mut self,
        world: &mut World,
        cfg: &SimConfig,
        rng: &mut SplitMix64,
        rp: &crate::reward::RewardParams,
    ) {
        self.offset = rng.unit();
        self.restore_sample_depth(world, cfg, 0);
        if self.market.entry != EntryPolicy::ValueRanked {
            let priced = self
                .y
                .priced_shards(self.y.year * table().blocks_per_year - 1);
            let served = world
                .shards
                .iter()
                .map(|s| (self.y.ordinal(s.age) < priced).then_some(0))
                .collect();
            world.wallet = Some(Wallet::new(
                served,
                self.market.entry,
                self.market.timing,
                cfg.seed,
            ));
        }
        // Consume identical draws on both starts. Incumbents have feasible
        // live portfolios and a residual lock before the first response.
        let mut slots: Vec<_> = (0..cfg.n_shard).collect();
        for a in 0..world.actors.len() {
            rng.shuffle(&mut slots);
            let actor = &world.actors[a];
            let n = actor
                .storage_capacity
                .min((actor.capital / BOND_FLOOR).floor() as usize);
            if world.active[a] && self.market.full_start == FullStart::Random {
                let eligible = slots.iter().copied().filter(|&s| {
                    world
                        .wallet
                        .as_ref()
                        .is_none_or(|wallet| wallet.served[s].is_some())
                });
                for s in eligible.take(n) {
                    world.holdings[a][s] = true;
                    if cfg.bond_dur_base > 0. && world.shards[s].is_deep(cfg.deep_threshold) {
                        world.locks[a][s] =
                            world.shards[s].holding_term(cfg.bond_dur_base, cfg.bond_dur_age_scale);
                    }
                }
            }
        }
        if self.market.bond != MarketBond::Flat {
            world.indexed_bonds = Some(IndexedBonds::from_incumbents(
                self.market.bond,
                &world.holdings,
                cfg.n_shard,
            ));
        }
        if self.market.full_start == FullStart::Policy && cfg.init_active_frac == 1. {
            // One founding cohort before the initial close. No inherited
            // floor posts or fabricated payout history for a pure index.
            let empty = crate::reward::evaluate(world, rp, 1.);
            let mut setup = SplitMix64::new(cfg.seed ^ u64::from_le_bytes(*b"ABSstart"));
            let mut ap = cfg.agent_params();
            self.service.quote(&mut ap, 0);
            crate::agent::run_epoch(
                world,
                entry_price(world, rp, &empty),
                &ap,
                cfg.age_weight,
                &mut setup,
            );
            let wallet = world.wallet.as_mut().expect("fixed-list policy");
            self.initial_posts = Some(std::mem::take(&mut wallet.new_posts));
            // Count a shard once per unordered pair of founding holders.
            self.initial_shared_shards = Some(
                world
                    .replication()
                    .into_iter()
                    .map(|n| n * n.saturating_sub(1) / 2)
                    .sum(),
            );
        }
    }

    pub(crate) fn observe_paid_collateral(&mut self, ep: usize, cfg: &SimConfig, world: &World) {
        if ep + cfg.churn_window >= cfg.epochs {
            if let Some(bonds) = &world.indexed_bonds {
                self.paid_collateral += bonds.posted.iter().flatten().sum::<f64>();
            }
        }
    }

    pub(crate) fn restore_sample_depth(&self, world: &mut World, cfg: &SimConfig, epoch: usize) {
        let clock = table();
        for (i, s) in world.shards.iter_mut().enumerate() {
            s.age = ((i as f64 + self.offset) / cfg.n_shard as f64
                + epoch as f64 * cfg.epoch_aging)
                .fract();
            s.consensus_age_milli = Some(self.y.reward_age(s.age, clock.epoch_blocks));
        }
    }
    pub(crate) fn observe(
        &mut self,
        ep: usize,
        cfg: &SimConfig,
        world: &World,
        eval: &RewardEval,
        end_counts: &[usize],
    ) {
        if ep + cfg.churn_window < cfg.epochs {
            return;
        }

        self.rewards += eval.rewards.iter().sum::<f64>();
        self.at_ceiling |= eval.r.contains(&world.actors.len());
        self.posted += eval.r.iter().sum::<usize>();
        for (idx, (s, &n)) in world.shards.iter().zip(end_counts).enumerate() {
            let depth = (s.age * self.by_depth.len() as f64) as usize;
            self.depth_samples[depth] += 1;
            self.by_depth[depth] +=
                usize::from(n < crate::model::r_target(s.age, cfg.r_target_hot, cfg.r_target_deep));
            let b = self.y.band(s.age);
            if let Some(bonds) = &world.indexed_bonds {
                self.collateral_by_band[b] += bonds.posted.iter().map(|row| row[idx]).sum::<f64>();
            }
            self.samples[b] += 1;
            self.copies[b] += n;
            self.at_ceiling |= n == world.actors.len();
        }
    }
    pub(crate) fn end_epoch(
        &mut self,
        ep: usize,
        cfg: &SimConfig,
        bonded: usize,
        world: &World,
        admitted: usize,
        exited: usize,
    ) {
        if ep + cfg.churn_window >= cfg.epochs {
            self.last_bonded += bonded;
            self.admissions += admitted;
            self.voluntary_exits += exited;
        } else if ep + 2 * cfg.churn_window >= cfg.epochs {
            self.prev_bonded += bonded;
        }
        if ep + 1 == cfg.epochs {
            self.new_posts = world.wallet.as_ref().map(|wallet| wallet.new_posts);
        }
        if ep + 1 == cfg.epochs && self.diagnostic {
            let epoch_days = 365.0 * table().epoch_blocks as f64 / table().blocks_per_year as f64;
            self.domains = domains::measure(world, cfg, epoch_days, self);
        }
    }
}

#[derive(Serialize)]
struct Read {
    service: Option<serving::Report>,
    seed: u64,
    start_full: bool,
    initial_posts: Option<usize>,
    initial_shared_shards: Option<usize>,
    /// Fixed-list posts since initialization. The rolling policy has no post events.
    new_posts: Option<usize>,
    settled: bool,
    ceiling: bool,
    bonded_actors: f64,
    /// Final-window flows, including repeated attempts by the same actor.
    /// Admission to the active pool does not guarantee a funded post.
    admissions_per_epoch: f64,
    voluntary_exits_per_epoch: f64,
    c_deep_u: f64,
    o_umx: f64,
    holders: [Option<f64>; 3],
    /// Post-exit market pairs at network scale for `--draw-capacity`.
    projected_market_pairs: Option<u64>,
    gross_yearly_return: Option<f64>,
    net_yearly_return: Option<f64>,
    bond_supply_fraction: Option<f64>,
    initial_deep_under: f64,
    oldest_min_committed: f64,
    under_by_relative_depth: [f64; 5],
    older_churn: f64,
    sole_source_shard_epochs: f64,
    oversight_deep_share: Option<f64>,
    deep_retrieval_under_sla: Option<f64>,
    transport_uptime: Option<f64>,
    oldest_floor_margin: f64,
    cooldown_under_margin: f64,
    deep_coverage_margin: f64,
    age_churn_margin: f64,
    age_coverage_margin: f64,
    bond_capital_deployed_fraction: f64,
    domains: Vec<domains::Stress>,
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Calibration {
    Shipped,
    AbstractPurse,
    FlatAgeWeight,
    AgeScaledDuration,
    FlatDuration,
    ImmediateRelease,
    TwoEpochFetch,
}

fn population(
    y: &Snapshot,
    capital: usize,
    cost_fraction: f64,
    seed: u64,
    full: bool,
    calibration: Calibration,
    market: Market,
) -> Read {
    let shape = market.bond;
    let mut c = baseline();
    c.seed = seed;
    c.dynamic = true;
    c.endogenous = true;
    c.entry_per_epoch = 6;
    c.participation_patience = 3;
    c.init_active_frac = if full { 1. } else { 0. };
    c.reservation_lo = market.reservation_per_epoch;
    c.reservation_hi = market.reservation_per_epoch;
    c.epoch_aging = y.epoch_aging(market.entry);
    c.budget = y.per_shard() * c.n_shard as f64;
    c.bond_rate = BOND_FLOOR;
    c.capital_rich_capital = capital as f64 * BOND_FLOOR;
    c.storage_rich_capital = c.capital_rich_capital;
    let total = y.per_shard() * cost_fraction;
    let prices = serving::Prices::new(total);
    c.storage_unit_cost = prices.storage();
    c.capital_carry = market.carry;
    c.operating_per_shard = prices.read() * COUNTED_DRAWS as f64;
    c.epochs = 96;
    c.churn_window = 24;
    let diagnostic = capital == 32 && cost_fraction == 1. / 16.;
    match calibration {
        Calibration::Shipped => {}
        Calibration::AbstractPurse => c.budget = baseline().budget,
        Calibration::FlatAgeWeight => c.age_weight = 0.,
        Calibration::AgeScaledDuration => {
            c.bond_dur_base = archival_params().bond_duration_base_epochs as f64;
            c.bond_dur_age_scale = archival_params().bond_duration_age_scale as f64;
        }
        Calibration::FlatDuration => {
            c.bond_dur_base = archival_params().bond_duration_base_epochs as f64;
        }
        Calibration::ImmediateRelease => c.exit_cooldown_epochs = Some(0),
        Calibration::TwoEpochFetch => c.fetch_latency_per_unit = 2.,
    }
    c.blocks_per_sim_epoch = c.settlement_epoch_blocks;
    c.audit_model = diagnostic;
    c.retrieval_model = diagnostic;
    c.transport_model = diagnostic;
    // The paid-egress production sweep uses immediate serving. The transport
    // sensitivity below runs the same population with a two-epoch fetch.
    let service = serving::Service::new(
        market.serving,
        market.organic,
        prices,
        y.closed_shards as f64 / c.n_shard as f64,
        seed,
    );
    let mut o = Observer::new(
        y,
        diagnostic && calibration == Calibration::Shipped,
        market,
        service,
    );
    let r = run_observed(&c, Some(&mut o));
    let holders = std::array::from_fn(|i| {
        (o.samples[i] > 0).then(|| o.copies[i] as f64 / o.samples[i] as f64)
    });
    let pairs = project_by_band(holders, y.closed_shards_by_age);
    let projected_pairs: Option<f64> = pairs.into_iter().sum();
    let collateral = if shape == MarketBond::Flat {
        pairs.map(|count| count.map(|n| n * BOND_FLOOR))
    } else {
        let per_shard = std::array::from_fn(|b| {
            (o.samples[b] > 0).then(|| o.collateral_by_band[b] / o.samples[b] as f64)
        });
        project_by_band(per_shard, y.closed_shards_by_age)
    };
    let locked: Option<f64> = collateral.into_iter().sum();
    let epochs_per_year = table().blocks_per_year as f64 / table().epoch_blocks as f64;
    let paid_collateral = if shape == MarketBond::Flat {
        o.posted as f64 * BOND_FLOOR
    } else {
        o.paid_collateral
    };
    let gross = (paid_collateral > 0.).then(|| epochs_per_year * o.rewards / paid_collateral);
    let service = o.service.report();
    let net = gross.map(|annual| {
        let total = match market.serving {
            serving::Mode::Counted => total,
            serving::Mode::Issued => {
                service
                    .as_ref()
                    .expect("positive collateral has seats")
                    .operating_skl_per_pair_epoch
            }
        };
        let operating_rate = if shape == MarketBond::Flat {
            total / BOND_FLOOR
        } else {
            total * o.posted as f64 / paid_collateral
        };
        annual - epochs_per_year * (operating_rate + market.carry.rate())
    });
    let capital_epochs = (c.churn_window * c.n_actors) as f64 * capital as f64;
    let deployed_fraction = if shape == MarketBond::Flat {
        o.copies.iter().sum::<usize>() as f64 / capital_epochs
    } else {
        o.collateral_by_band.iter().sum::<f64>() / (capital_epochs * BOND_FLOOR)
    };
    let previous =
        &r.series_deep_frac_under[c.epochs - 2 * c.churn_window..c.epochs - c.churn_window];
    let drift =
        (previous.iter().sum::<f64>() / previous.len() as f64 - r.committed_deep_under).abs();
    Read {
        service,
        seed,
        start_full: full,
        initial_posts: o.initial_posts,
        initial_shared_shards: o.initial_shared_shards,
        new_posts: o.new_posts,
        settled: !o.at_ceiling
            && drift <= 0.02
            && o.prev_bonded.abs_diff(o.last_bonded) <= 2 * c.churn_window,
        ceiling: o.at_ceiling,
        bonded_actors: r.bonded_active,
        admissions_per_epoch: o.admissions as f64 / c.churn_window as f64,
        voluntary_exits_per_epoch: o.voluntary_exits as f64 / c.churn_window as f64,
        c_deep_u: r.committed_deep_under,
        o_umx: r.oldest_under_max,
        holders,
        projected_market_pairs: projected_pairs.map(|n| n.round() as u64),
        gross_yearly_return: gross,
        net_yearly_return: net,
        bond_supply_fraction: locked.map(|v| v / y.supply()),
        initial_deep_under: r.series_deep_frac_under[0],
        oldest_min_committed: r.oldest_min_committed_r,
        under_by_relative_depth: std::array::from_fn(|i| {
            o.by_depth[i] as f64 / o.depth_samples[i] as f64
        }),
        older_churn: r.oldest_churn,
        sole_source_shard_epochs: r.sole_source_shard_epochs,
        oversight_deep_share: diagnostic.then_some(r.audit_deep_share),
        deep_retrieval_under_sla: diagnostic.then_some(r.retr_under_deep),
        transport_uptime: diagnostic.then_some(r.transport_u_eff),
        oldest_floor_margin: r.oldest_margin,
        cooldown_under_margin: 0.10 - r.committed_deep_under,
        deep_coverage_margin: COVERED_BAR - r.committed_deep_under,
        age_churn_margin: 0.05 - r.oldest_under_max.max(r.serving_oldest_under_max),
        age_coverage_margin: COVERED_BAR
            - r.series_frac_under[c.epochs - c.churn_window..]
                .iter()
                .sum::<f64>()
                / c.churn_window as f64,
        bond_capital_deployed_fraction: deployed_fraction,
        domains: o.domains,
    }
}

#[derive(Serialize)]
struct CostPoint {
    prices: serving::Prices,
    fraction: f64,
    skl: f64,
    reads: Vec<Read>,
    paired_coverage_splits: usize,
    paired_bonded_difference: Vec<f64>,
    paired_deep_under_difference: Vec<f64>,
    differing_settled_starts: Vec<Option<bool>>,
    deep_under_range_by_start: [[f64; 2]; 2],
}
#[derive(Serialize)]
struct CapitalRead {
    floors: usize,
    represented_skl: f64,
    represented_supply_fraction: f64,
    costs: Vec<CostPoint>,
    break_even: Vec<Bracket>,
    comparisons: Vec<(Calibration, Read)>,
}
#[derive(Serialize)]
struct Bracket {
    seed: u64,
    start_full: bool,
    covered_costs: Vec<[f64; 2]>,
    highest: Option<[f64; 2]>,
    next: Option<[f64; 2]>,
    next_status: Option<CoverageStatus>,
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CoverageStatus {
    Covered,
    Undercovered,
    Unsettled,
    ActorCeiling,
}

impl Read {
    fn coverage_status(&self) -> CoverageStatus {
        if self.ceiling {
            CoverageStatus::ActorCeiling
        } else if !self.settled {
            CoverageStatus::Unsettled
        } else if self.c_deep_u < COVERED_BAR {
            CoverageStatus::Covered
        } else {
            CoverageStatus::Undercovered
        }
    }
}

fn sweep(y: &Snapshot, k: usize, fractions: &[f64], market: Market) -> CapitalRead {
    let costs: Vec<_> = fractions
        .iter()
        .map(|&f| {
            let reads: Vec<_> = SEEDS
                .into_iter()
                .flat_map(|s| {
                    [false, true]
                        .map(|full| population(y, k, f, s, full, Calibration::Shipped, market))
                })
                .collect();
            let paired_coverage_splits = reads
                .chunks_exact(2)
                .filter(|p| {
                    p.iter().all(|r| r.settled)
                        && (p[0].c_deep_u < COVERED_BAR) != (p[1].c_deep_u < COVERED_BAR)
                })
                .count();
            let paired_bonded_difference = reads
                .chunks_exact(2)
                .map(|p| p[1].bonded_actors - p[0].bonded_actors)
                .collect();
            let paired_deep_under_difference = reads
                .chunks_exact(2)
                .map(|p| p[1].c_deep_u - p[0].c_deep_u)
                .collect();
            let differing_settled_starts = reads
                .chunks_exact(2)
                .map(|p| {
                    (p[0].settled && p[1].settled).then_some(
                        p[0].c_deep_u != p[1].c_deep_u
                            || p[0].bonded_actors != p[1].bonded_actors
                            || p[0].holders != p[1].holders,
                    )
                })
                .collect();
            let deep_under_range_by_start = std::array::from_fn(|start| {
                let iter = reads.iter().skip(start).step_by(2).map(|r| r.c_deep_u);
                [iter.clone().fold(1., f64::min), iter.fold(0., f64::max)]
            });
            CostPoint {
                prices: serving::Prices::new(y.per_shard() * f),
                fraction: f,
                skl: y.per_shard() * f,
                reads,
                paired_coverage_splits,
                paired_bonded_difference,
                paired_deep_under_difference,
                differing_settled_starts,
                deep_under_range_by_start,
            }
        })
        .collect();
    let break_even = (0..2 * SEEDS.len())
        .map(|i| {
            let covered_costs: Vec<_> = costs
                .iter()
                .filter(|p| p.reads[i].coverage_status() == CoverageStatus::Covered)
                .map(|p| [p.fraction, p.skl])
                .collect();
            let highest = covered_costs.last().copied();
            let next = costs
                .iter()
                .find(|p| highest.is_none_or(|h| p.fraction > h[0]));
            Bracket {
                seed: SEEDS[i / 2],
                start_full: i % 2 == 1,
                covered_costs,
                highest,
                next: next.map(|p| [p.fraction, p.skl]),
                next_status: next.map(|p| p.reads[i].coverage_status()),
            }
        })
        .collect();
    let represented_skl =
        k as f64 * BOND_FLOOR * y.closed_shards as f64 / baseline().n_shard as f64;
    CapitalRead {
        floors: k,
        represented_skl,
        represented_supply_fraction: represented_skl / y.supply(),
        comparisons: if market
            == (Market {
                carry: market.carry,
                reservation_per_epoch: market.reservation_per_epoch,
                serving: market.serving,
                ..Market::default()
            })
            && k == 32
            && fractions.contains(&(1. / 16.))
        {
            [
                Calibration::AbstractPurse,
                Calibration::FlatAgeWeight,
                Calibration::AgeScaledDuration,
                Calibration::FlatDuration,
                Calibration::ImmediateRelease,
                Calibration::TwoEpochFetch,
            ]
            .into_iter()
            .filter(|cal| !matches!(cal, Calibration::AbstractPurse) || y.year == 10)
            .flat_map(|cal| {
                SEEDS.into_iter().flat_map(move |seed| {
                    [false, true]
                        .map(|full| (cal, population(y, k, 1. / 16., seed, full, cal, market)))
                })
            })
            .collect()
        } else {
            Vec::new()
        },
        costs,
        break_even,
    }
}

#[derive(Serialize)]
struct Report<'a> {
    reservation_per_epoch: f64,
    carry_per_epoch: f64,
    serving: serving::Mode,
    organic_fetches_per_pair_epoch: u8,
    digest: &'a str,
    economy: &'a str,
    zone: &'a str,
    emission_share_arm: &'a str,
    snapshot: &'a Snapshot,
    market_bond: MarketBond,
    entry_policy: EntryPolicy,
    entry_timing: Timing,
    full_start: FullStart,
    population_size: usize,
    verified_priced_shards: u64,
    sample_turnover_per_epoch: f64,
    empty_start_quote_skl: Option<f64>,
    incumbent_bond_skl: Option<f64>,
    coverage_population: &'static str,
    real_purse: f64,
    sample_purse: f64,
    deep_under_coverage_bar: f64,
    real_shards_per_sample_shard: f64,
    emis_frac: f64,
    capital: CapitalRead,
}

fn report_row(s: &Series, y: &Snapshot, k: usize, fractions: &[f64], market: Market) -> String {
    let capital = sweep(y, k, fractions, market);
    let row = Report {
        reservation_per_epoch: market.reservation_per_epoch,
        carry_per_epoch: market.carry.rate(),
        serving: market.serving,
        organic_fetches_per_pair_epoch: market.organic,
        digest: DIGEST.split_whitespace().next().unwrap(),
        economy: &s.economy,
        zone: &s.zone,
        emission_share_arm: &s.emission_share_arm,
        snapshot: y,
        market_bond: market.bond,
        entry_policy: market.entry,
        entry_timing: market.timing,
        full_start: market.full_start,
        population_size: baseline().n_actors,
        sample_turnover_per_epoch: y.epoch_aging(market.entry),
        verified_priced_shards: y.priced_shards(y.year * table().blocks_per_year - 1),
        empty_start_quote_skl: market.bond.quote(0),
        incumbent_bond_skl: match market.full_start {
            FullStart::Random => Some(BOND_FLOOR),
            FullStart::Policy => market.bond.quote(0),
        },
        coverage_population: "market holders only",
        real_purse: y.purse(),
        sample_purse: y.per_shard() * baseline().n_shard as f64,
        deep_under_coverage_bar: COVERED_BAR,
        real_shards_per_sample_shard: y.closed_shards as f64 / baseline().n_shard as f64,
        emis_frac: y.emis_frac(),
        capital,
    };
    serde_json::to_string(&row).expect("serialize coupled snapshot")
}

/// How `--bundle-delay-sweep` is called.
pub const DELAY_SWEEP_USAGE: &str = "--bundle-delay-sweep MARKET_PAIRS...";

/// The projected service profile at every fixed bundle delay from one
/// block to `W₂`, for each drawable pair count given (ruling 2, letter B;
/// ECONOMICS_SIM_PRODUCTION_REBASE.md §5.55). One JSON object.
pub fn bundle_delay_sweep(args: &[String]) -> Result<String, String> {
    if args.is_empty() {
        return Err(DELAY_SWEEP_USAGE.into());
    }
    let mut populations = Vec::with_capacity(args.len());
    for arg in args {
        let pairs: u64 =
            arg.parse().ok().filter(|&n| n > 0).ok_or_else(|| {
                format!("{DELAY_SWEEP_USAGE}: {arg} is not a positive pair count")
            })?;
        let pairs =
            DrawablePairs::new(pairs).map_err(|past| format!("{DELAY_SWEEP_USAGE}: {past}"))?;
        populations.push(serde_json::json!({
            "pairs": pairs.get(),
            "default_delay": serving::BEST_CASE_DELAY,
            "control_delay": serving::HALF_WINDOW,
            "worst_case_delay": serving::WORST_CASE_DELAY,
            "rows": serving::delay_sweep(pairs),
        }));
    }
    Ok(serde_json::json!({ "populations": populations }).to_string())
}

pub const CELL_USAGE: &str =
    "--coupled ECONOMY ZONE EMISSION-SHARE YEAR BOND-FLOORS [COST-FRACTION] [--bond=flat|indexed:K|floor-plus-index:K] [--entry=value-ranked|named-list|wallet|wallet-squared|served-plus-new|shortfall-first|top-band] [--timing=sequential|concurrent|staggered] [--full-start=policy|random] [--serving=issued|counted] [--organic=0|1|3|10] [--capital-carry=off|baseline] [--reservation=baseline]";

pub fn selected_report(args: &[String], carry: CapitalCarry) -> Result<String, String> {
    let [economy, zone, share, year, floors, extra @ ..] = args else {
        return Err(CELL_USAGE.into());
    };
    let year = year
        .parse::<u64>()
        .map_err(|_| "YEAR must be a snapshot year")?;
    let floors = floors
        .parse::<std::num::NonZeroU32>()
        .map_err(|_| "BOND-FLOORS must be a positive integer")?;
    let s = table()
        .series
        .iter()
        .find(|s| s.economy == *economy && s.zone == *zone && s.emission_share_arm == *share)
        .ok_or_else(|| format!("unknown EUP-3 series ({economy}, {zone}, {share})"))?;
    let y = s
        .snapshots
        .iter()
        .find(|y| y.year == year)
        .ok_or_else(|| format!("year {year} is absent from the purse table"))?;
    let (extra, options) = match extra {
        [cost, rest @ ..] if !cost.starts_with("--") => (std::slice::from_ref(cost), rest),
        _ => (&[][..], extra),
    };
    let mut bond = None;
    let mut entry = None;
    let mut timing = None;
    let mut full_start = None;
    let mut serving = None;
    let mut organic = None;
    let mut reservation = None;
    for arg in options {
        if arg == "--reservation=baseline" && reservation.is_none() {
            reservation = Some(HISTORICAL_RESERVATION);
        } else if arg.starts_with("--bond=") && bond.is_none() {
            let purse = crate::reward::purse_atomic(y.per_shard() * baseline().n_shard as f64);
            bond = Some(MarketBond::parse(arg, purse)?);
        } else if arg.starts_with("--timing=") && timing.is_none() {
            timing = Some(match arg.as_str() {
                "--timing=sequential" => Timing::Sequential,
                "--timing=concurrent" => Timing::Concurrent,
                "--timing=staggered" => Timing::Staggered,
                _ => return Err(CELL_USAGE.into()),
            });
        } else if arg.starts_with("--full-start=") && full_start.is_none() {
            full_start = Some(match arg.as_str() {
                "--full-start=random" => FullStart::Random,
                "--full-start=policy" => FullStart::Policy,
                _ => return Err(CELL_USAGE.into()),
            });
        } else if arg.starts_with("--serving=") && serving.is_none() {
            serving = Some(match arg.as_str() {
                "--serving=issued" => serving::Mode::Issued,
                "--serving=counted" => serving::Mode::Counted,
                _ => return Err(CELL_USAGE.into()),
            });
        } else if arg.starts_with("--organic=") && organic.is_none() {
            organic = Some(match arg.as_str() {
                "--organic=0" => 0,
                "--organic=1" => 1,
                "--organic=3" => 3,
                "--organic=10" => 10,
                _ => return Err(CELL_USAGE.into()),
            });
        } else if entry.is_none() {
            entry = Some(match arg.as_str() {
                "--entry=wallet" => EntryPolicy::Wallet,
                "--entry=wallet-squared" => EntryPolicy::WalletSquared,
                "--entry=served-plus-new" => EntryPolicy::ServedPlusNew,
                "--entry=shortfall-first" => EntryPolicy::ShortfallFirst,
                "--entry=top-band" => EntryPolicy::TopBand,
                "--entry=named-list" => EntryPolicy::NamedList,
                "--entry=value-ranked" => EntryPolicy::ValueRanked,
                _ => return Err(CELL_USAGE.into()),
            });
        } else {
            return Err(CELL_USAGE.into());
        }
    }
    let entry = entry.unwrap_or_default();
    if entry == EntryPolicy::ValueRanked && (timing.is_some() || full_start.is_some()) {
        return Err("timing and full-start options require a fixed-list entry policy".into());
    }
    let serving = serving.unwrap_or_default();
    let organic = organic.unwrap_or_default();
    if serving == serving::Mode::Counted && organic != 0 {
        return Err("the three-read control requires zero organic fetches".into());
    }
    let market = Market {
        carry,
        reservation_per_epoch: reservation.unwrap_or_default(),
        serving,
        organic,
        bond: bond.unwrap_or_default(),
        entry,
        timing: timing.unwrap_or_default(),
        full_start: full_start.unwrap_or(if entry == EntryPolicy::ValueRanked {
            FullStart::Random
        } else {
            FullStart::Policy
        }),
    };
    let fraction;
    let costs = match extra {
        [] => COSTS.as_slice(),
        [value] => {
            fraction = value
                .parse::<f64>()
                .map_err(|_| "COST-FRACTION must be a nonnegative finite number")?;
            let cost = fraction * y.per_shard();
            if fraction < 0. || !(cost * table().blocks_per_year as f64 / BOND_FLOOR).is_finite() {
                return Err("COST-FRACTION must give a finite nonnegative annualized cost".into());
            }
            std::slice::from_ref(&fraction)
        }
        _ => return Err(CELL_USAGE.into()),
    };
    Ok(report_row(s, y, floors.get() as usize, costs, market))
}

pub const HISTORICAL_RESERVATION: f64 = 0.02;
pub fn report(carry: CapitalCarry, reservation_per_epoch: f64) -> impl Iterator<Item = String> {
    let market = Market {
        carry,
        reservation_per_epoch,
        ..Market::default()
    };
    let t = table();
    let jobs: Vec<_> = t
        .series
        .iter()
        .filter(|s| s.economy != "A-stuffed")
        .flat_map(|s| {
            s.snapshots
                .iter()
                .flat_map(move |y| CAPITAL.map(|k| (s, y, k)))
        })
        .collect();
    assert_eq!(jobs.len(), 72 * CAPITAL.len());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let rows: Vec<OnceLock<String>> = (0..jobs.len()).map(|_| OnceLock::new()).collect();
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().unwrap().get().min(8) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&(s, y, k)) = jobs.get(i) else { break };
                rows[i]
                    .set(report_row(s, y, k, &COSTS, market))
                    .expect("one output per work item");
            });
        }
    });
    rows.into_iter()
        .map(|row| row.into_inner().expect("all snapshot jobs completed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_delay_sweep_covers_the_window_and_refuses_no_population() {
        assert!(bundle_delay_sweep(&[]).is_err());
        assert!(bundle_delay_sweep(&["0".into()]).is_err());
        assert!(bundle_delay_sweep(&["many".into()]).is_err());
        // Past what bonds can lock: refused, never projected.
        let max = shekyl_archival_retention::ValidArchivalParams::SHIPPED.pairs_max();
        assert!(bundle_delay_sweep(&[(max + 1).to_string()]).is_err());
        assert!(bundle_delay_sweep(&[u64::MAX.to_string()]).is_err());
        // At it: every delay's counts fit.
        let at_max: serde_json::Value =
            serde_json::from_str(&bundle_delay_sweep(&[max.to_string()]).unwrap()).unwrap();
        assert_eq!(at_max["populations"][0]["pairs"], max);
        let report: serde_json::Value =
            serde_json::from_str(&bundle_delay_sweep(&["4".into()]).unwrap()).unwrap();
        let rows = report["populations"][0]["rows"].as_array().unwrap();
        assert_eq!(
            rows.len() as u64,
            shekyl_archival_retention::CHALLENGE_RESPONSE_BLOCKS
        );
        assert_eq!(rows[0]["delay"], 1);
        assert_eq!(report["populations"][0]["default_delay"], 413);
        assert_eq!(report["populations"][0]["control_delay"], 250);
        assert_eq!(report["populations"][0]["worst_case_delay"], 493);
    }
    use crate::model::Shard;
    use crate::reward::{evaluate, RewardParams};

    #[test]
    fn table_preserves_the_writers_decimal_income_exactly() {
        // Parse the decimal printed in the fixture independently of serde_json's
        // floating-point deserializer. This value differs by one ULP with its
        // approximate parser. Read the text so a future re-fold can move it.
        let raw = std::str::from_utf8(TABLE).unwrap();
        let amounts: Vec<_> = raw
            .lines()
            .filter_map(|line| {
                line.trim()
                    .strip_prefix("\"emission_skl_per_epoch\": ")
                    .map(|v| v.trim_end_matches(',').parse::<f64>().unwrap().to_bits())
            })
            .collect();
        assert_eq!(amounts.len(), 108);
        assert_eq!(
            table()
                .series
                .iter()
                .flat_map(|s| &s.snapshots)
                .map(|row| row.emission_skl_per_epoch.to_bits())
                .collect::<Vec<_>>(),
            amounts
        );
    }

    #[test]
    fn an_unsampled_band_is_zero_only_when_the_archive_has_no_shards_in_it() {
        let means = [Some(2.5), None, Some(5.)];
        assert_eq!(
            project_by_band(means, [3, 0, 1]),
            [Some(7.5), Some(0.), Some(5.)]
        );
        assert_eq!(
            project_by_band(means, [3, 1, 1])
                .into_iter()
                .sum::<Option<f64>>(),
            None
        );
    }

    #[test]
    fn historical_reservation_is_independent_of_carry() {
        let mut args = ["A-honest", "inherited", "as-built", "1", "2", "0"]
            .map(String::from)
            .to_vec();
        let read = |args: &[String]| -> serde_json::Value {
            serde_json::from_str(&selected_report(args, CapitalCarry::Off).unwrap()).unwrap()
        };
        assert_eq!(read(&args)["reservation_per_epoch"], 0.);
        args.push("--reservation=baseline".into());
        let control = read(&args);
        assert_eq!(control["reservation_per_epoch"], 0.02);
        assert_eq!(control["carry_per_epoch"], 0.);
        args.push("--reservation=baseline".into());
        assert!(selected_report(&args, CapitalCarry::Off).is_err());
    }

    #[test]
    fn selected_cell_reports_the_requested_capital_cost_and_paired_seeds() {
        let args = ["A-honest", "inherited", "as-built", "1", "2", "0"].map(String::from);
        let json: serde_json::Value =
            serde_json::from_str(&selected_report(&args, CapitalCarry::default()).unwrap())
                .unwrap();
        assert_eq!(json["market_bond"]["shape"], "flat");
        assert_eq!(json["entry_policy"], "value_ranked");
        assert_eq!(json["carry_per_epoch"], 0.);
        assert_eq!(json["empty_start_quote_skl"], BOND_FLOOR);
        assert_eq!(json["capital"]["floors"], 2);
        let costs = json["capital"]["costs"].as_array().unwrap();
        assert_eq!(costs.len(), 1);
        assert_eq!(costs[0]["skl"], 0.);
        let reads = costs[0]["reads"].as_array().unwrap();
        assert_eq!(reads.len(), 2 * SEEDS.len());
        for read in reads {
            assert_eq!(read.get("new_posts"), Some(&serde_json::Value::Null));
            let service = &read["service"];
            assert_eq!(json["serving"], "issued");
            assert_eq!(json["organic_fetches_per_pair_epoch"], 0);
            assert!(service["issued_per_pair"].as_f64().unwrap() > COUNTED_DRAWS as f64);
            assert_eq!(service["operating_skl_per_pair_epoch"], 0.);
            assert_eq!(read["gross_yearly_return"], read["net_yearly_return"]);
            assert_eq!(
                service["unpaid_fraction_by_epoch"]
                    .as_array()
                    .unwrap()
                    .len(),
                24
            );
            let young = json["snapshot"]["closed_shards_by_age"][0]
                .as_u64()
                .unwrap();
            assert_eq!(json["snapshot"]["closed_shards"], young);
            let mean = read["holders"][0].as_f64().unwrap();
            assert_eq!(
                read["projected_market_pairs"],
                (mean * young as f64).round() as u64
            );
        }
        for (pair, seed) in reads.chunks_exact(2).zip(SEEDS) {
            assert_eq!(pair[0]["seed"], seed);
            assert_eq!(pair[1]["seed"], seed);
            assert_eq!(pair[0]["start_full"], false);
            assert_eq!(pair[1]["start_full"], true);
        }
        for (index, value) in [(0, "missing"), (3, "3"), (4, "0"), (5, "NaN"), (5, "-1")] {
            let mut invalid = args.clone();
            invalid[index] = value.into();
            assert!(selected_report(&invalid, CapitalCarry::default()).is_err());
        }
    }

    #[test]
    fn serving_grid_refuses_duplicate_or_ambiguous_loads() {
        for flags in [
            ["--organic=3", "--organic=1"],
            ["--organic=2", "--serving=issued"],
            ["--serving=counted", "--organic=10"],
            ["--serving=issued", "--serving=counted"],
            ["--serving=unknown", "--organic=0"],
        ] {
            let mut args = vec!["A-honest", "inherited", "as-built", "1", "10", "0"];
            args.extend(flags);
            assert!(selected_report(
                &args.into_iter().map(String::from).collect::<Vec<_>>(),
                CapitalCarry::default()
            )
            .is_err());
        }
    }

    #[test]
    fn policy_start_cannot_seed_a_pure_index_with_inherited_bonds() {
        let args = [
            "A-honest",
            "inherited",
            "as-built",
            "10",
            "2",
            "0",
            "--entry=served-plus-new",
            "--timing=concurrent",
            "--bond=indexed:1",
        ]
        .map(String::from);
        let j: serde_json::Value =
            serde_json::from_str(&selected_report(&args, CapitalCarry::default()).unwrap())
                .unwrap();
        assert_eq!(j["full_start"], "policy");
        assert_eq!(j.get("incumbent_bond_skl"), Some(&serde_json::Value::Null));
        assert_eq!(j["entry_timing"], "concurrent");
        let reads = j["capital"]["costs"][0]["reads"].as_array().unwrap();
        assert_eq!(reads.len(), 2 * SEEDS.len());
        for pair in reads.chunks_exact(2) {
            assert_eq!(pair[1]["initial_posts"], 0);
            for r in pair {
                assert_eq!(r["new_posts"], 0);
                assert_eq!(r["bonded_actors"], 0.);
                // With no price every attempt idles out after three
                // epochs. The final window is in steady turnover.
                assert_eq!(r["admissions_per_epoch"], 6.);
                assert_eq!(r["voluntary_exits_per_epoch"], 6.);
                assert_eq!(r.get("service"), Some(&serde_json::Value::Null));
            }
        }
        for invalid in [
            "--timing=concurrent",
            "--entry=value-ranked",
            "--timing=unknown",
            "--full-start=bad",
        ] {
            let mut bad = args.clone();
            bad[6] = invalid.into();
            assert!(selected_report(&bad, CapitalCarry::default()).is_err());
        }
    }

    #[test]
    fn selected_wallet_cell_prices_zero_server_rows_and_rejects_ambiguous_options() {
        let mut args = [
            "A-honest",
            "inherited",
            "as-built",
            "10",
            "2",
            "0",
            "--entry=wallet",
            "--bond=flat",
        ]
        .map(String::from);
        let json: serde_json::Value =
            serde_json::from_str(&selected_report(&args, CapitalCarry::default()).unwrap())
                .unwrap();
        assert_eq!(json["entry_policy"], "wallet");
        assert_eq!(json["sample_turnover_per_epoch"], 0.);
        assert_eq!(
            json["verified_priced_shards"],
            json["snapshot"]["closed_shards"]
        );
        let reads = json["capital"]["costs"][0]["reads"].as_array().unwrap();
        assert_eq!(reads.len(), 2 * SEEDS.len());
        assert!(reads
            .iter()
            .all(|read| read["bonded_actors"].as_f64().unwrap() > 0.));
        for pair in reads.chunks_exact(2) {
            assert_eq!(pair[0].get("initial_posts"), Some(&serde_json::Value::Null));
            assert_eq!(pair[1]["initial_posts"], baseline().n_actors);
            assert!(pair[1]["initial_shared_shards"].as_u64().unwrap() > 0);
            assert_eq!(pair[0]["new_posts"], baseline().n_actors);
            assert_eq!(pair[1]["new_posts"], 0);
        }
        for invalid in [
            "--entry=wallet",
            "--entry=other",
            "--entry=value-ranked",
            "1",
        ] {
            args[7] = invalid.into();
            assert!(selected_report(&args, CapitalCarry::default()).is_err());
        }
    }

    #[test]
    fn pricing_requires_finality_at_the_parent_of_the_pass() {
        let y = &table().series[0].snapshots[0];
        let latest = y.reward_close_height - 2 - ARCHIVAL_REORG_DEPTH_BLOCKS;
        assert_eq!(y.priced_shards(latest), y.closed_shards);
        assert!(y.closed_at_least_epochs_ago[1] < y.closed_shards);
        assert_eq!(y.priced_shards(latest + 1), y.closed_at_least_epochs_ago[1]);
    }

    #[test]
    fn reward_age_matches_production_at_every_shard_in_a_bursty_archive() {
        let heights = [0, 6, 6, 7, 14, 15, 16, 16, 16, 17, 25, 26];
        let height = BlockHeight::from_raw(30);
        let epoch = 10;
        let y = Snapshot {
            year: 1,
            standard_rate_atomic: 1,
            spend_layers: 2,
            emission_skl_per_epoch: 1.,
            fee_pool_skl_per_epoch: 0.,
            penalty_skl_per_epoch: 0.,
            circulating_atomic: 1,
            closed_shards: 12,
            closed_shards_by_age: [12, 0, 0],
            closures_per_epoch: 1.,
            reward_close_height: 30,
            closed_at_least_epochs_ago: vec![12, 10, 4, 1],
        };
        for (i, close) in heights.into_iter().rev().enumerate() {
            let depth = (i as f64 + 0.5) / y.closed_shards as f64;
            let actual = y.reward_age(depth, epoch);
            assert_eq!(
                actual,
                shard_age_milli(height, BlockHeight::from_raw(close), epoch)
            );
        }
        let mut shard = Shard::new(0.9);
        shard.consensus_age_milli = Some(0);
        assert!(shard.is_deep(0.5));
        assert_eq!(shard.holding_term(4., 4.), 4);
        assert_eq!(Shard::new(0.9).holding_term(4., 4.), 18);
        assert_eq!(
            crate::reward::shard_value(crate::reward::RewardArm::Production, 1., 1, &shard, 2.),
            1.
        );
    }

    #[test]
    fn the_first_seat_can_claim_the_purse_at_both_scales() {
        let w = World::new(vec![Shard::new(0.125), Shard::new(0.875)], vec![]);
        let c = baseline();
        for budget in [0.01, 12000.] {
            let rp = RewardParams {
                budget,
                cap: c.cap,
                pseudonym_cost: c.pseudonym_cost,
                age_weight: c.age_weight,
                curve_impl: c.curve_impl,
                arm: c.reward_arm,
            };
            let price = entry_price(&w, &rp, &evaluate(&w, &rp, 1.));
            let best = crate::reward::shard_value(rp.arm, price, 1, &w.shards[1], rp.age_weight);
            assert!((best - budget).abs() <= budget * 1e-12);
        }
    }

    #[test]
    fn throttle_points_read_the_three_inflows_from_the_committed_table() {
        for (year, index) in [(1, 1), (135, 0)] {
            let y = &table()
                .series
                .iter()
                .find(|s| {
                    s.zone == "inherited"
                        && s.emission_share_arm == "as-built"
                        && s.economy == "A-honest"
                })
                .unwrap()
                .snapshots
                .iter()
                .find(|s| s.year == year)
                .unwrap();
            let (_, scaled, fraction, _) = crate::budget_throttle::points_spec()[index];
            let expected =
                y.emission_skl_per_epoch + y.fee_pool_skl_per_epoch + y.penalty_skl_per_epoch;
            assert_eq!(scaled, expected / y.closed_shards as f64 * 240.);
            assert_eq!(fraction, y.emission_skl_per_epoch / expected);
        }
    }
}
