// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Stage-2 archival burden/escalation arms
//! (`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` §12).
//!
//! **Checkpoint 1 — the burden trajectory** (the A1 burden-growth side). This
//! module grows to hold the six §12.2 arms (A1 clearance … A6 swing); it starts
//! with the physical burden over time, since every arm weighs something against
//! it. The funding side is `budget.rs` (already landed); the clearance
//! comparison (A1) and the wargame arms (A4/A5) land in later checkpoints.
//!
//! Output convention matches the rest of the binary: machine JSON to stdout,
//! the human-readable table to stderr.

use std::fmt;

use serde::{Deserialize, Serialize};

use shekyl_chain_rules::EffectiveMedian;
use shekyl_economics::{params::SCALE, CirculatingSupply, ClosedShardCount, TxVolume};

use crate::block_space::ListedBodies;
use crate::burden::{
    bond_opp_cost_skl, burden_cost_fiat_per_year, normal_tx_archival_bytes, ordinary_tx_fee,
    HonestFold, KryderRate, BASE_STORAGE_FIAT_PER_BYTE_YEAR, OPP_COST_RATE_BAND,
    OUTPUTS_PER_TX_NORMAL, REPLICAS_PER_SHARD, SHARD_BYTES, SKL_FIAT_PRICE_BAND,
};
use crate::calibration::{
    required_price, rucknium_shards_equivalent, stuffer_campaign, stuffer_cost_per_shard_atomic,
    stuffer_shape, stuffer_txs_per_shard, sustained_stuffer_cost_per_shard_atomic,
    tree_depth_for_leaves, PerByteRate, RUCKNIUM_DURATION_DAYS, RUCKNIUM_SPAM_BYTES_GB,
    RUCKNIUM_SPAM_FEES_XMR,
};
use crate::chain_cursor::{ChainCursor, ChainStep, OwnFee, PricedBlock};
use crate::engine::{emitted_at_start, ScenarioConfig, SimParams};
use crate::escalation::{
    family, flat_25, floor_share, steepest, EscalationCurve, KNEE_ARCHIVAL_LEN_BYTES, KNEE_BAND,
};
use crate::fee_model::OrdinaryTx;
use crate::population::{
    attacker_capped_work_milli, honest_sigma_work_milli, honest_sigma_work_milli_deleted, DQ2H_TAIL,
};
use crate::rung_mix::{PerRung, RungTraffic};
use crate::scenarios::all_scenarios;
use shekyl_archival_retention::{reward_share_floor, MAX_HOLDINGS_SHARDS};

/// Atomic units per SKL ([`crate::burden::COIN`]).
const COIN: f64 = crate::burden::COIN as f64;

/// Ramp years excluded from the A1 clearance verdict: the first two years, where
/// the corpus is tiny and any share trivially "clears". Clearance is judged on
/// the sustained trajectory.
const A1_RAMP_YEARS: u64 = 2;

/// Closed-shard sample points for the escalation-candidate preview, spanning
/// the [`KNEE_BAND`] — derived from it, so the preview follows a re-derivation.
pub(crate) const ESCALATION_PREVIEW_N: [u64; 5] = [
    0,
    KNEE_BAND[0] / 5,
    KNEE_BAND[0],
    KNEE_BAND[1],
    KNEE_BAND[2],
];

/// The honest chain's leaf count at the top of the knee band — the "deep"
/// end of every shallow..deep range the reports quote.
fn deep_chain_leaves() -> u64 {
    crate::burden::honest_leaves_at_closed_shards(KNEE_BAND[2])
}

/// One sampled year of a scenario's burden trajectory. Storage cost is reported
/// across the full DQ-2B Kryder band at the base price; the `SKL/fiat`
/// conversion is an arm concern (the burden is fiat-denominated here).
#[derive(Debug, Clone, Serialize)]
pub struct BurdenYearRow {
    pub year: u64,
    /// Cumulative outputs (leaves) at the end of this year — drives the
    /// curve-tree depth, and so each transaction's archival length.
    pub cumulative_outputs: u64,
    /// Cumulative archival length at the end of this year (bytes) — what the
    /// partition folds.
    pub cumulative_archival_bytes: u64,
    /// Closed shards — the D2 operand `n` (`shard_of` of the bytes above).
    pub closed_shards: u64,
    /// Whole-corpus annual burden cost (fiat), 0%/yr Kryder — the **binding**
    /// clearance case.
    pub burden_fiat_stall: f64,
    /// … 10%/yr Kryder.
    pub burden_fiat_slowdown: f64,
    /// … 25%/yr Kryder.
    pub burden_fiat_historical: f64,
}

/// A scenario's burden trajectory over its simulated years.
#[derive(Debug, Clone, Serialize)]
pub struct BurdenTrajectory {
    pub scenario: String,
    pub description: String,
    pub sim_years: u64,
    /// Final `n` (shards are monotone, so this is the max).
    pub final_closed_shards: u64,
    pub years: Vec<BurdenYearRow>,
}

/// Simulate a scenario's honest burden: the outputs and archival bytes the
/// A1 fold ([`a1_year_aggs`]) carries, with `closed_shards` and the
/// Kryder-band burden cost at each year boundary.
///
/// The bytes are those of the transactions the chain took, which the fill
/// rule decides from the fee (ESR-6). This folds the one scenario it is
/// asked for. The stage-2 report folds each scenario once and reads the
/// trajectory from that series.
///
/// The Kryder decline runs over **elapsed years** (the base scenarios start at
/// genesis, `genesis_height_offset == 0`); scenario 9's pre-existing history is
/// handled where it lands.
#[cfg(test)]
#[must_use]
pub fn burden_trajectory(params: &SimParams, config: &ScenarioConfig) -> BurdenTrajectory {
    trajectory_from(
        config.name.clone(),
        config.description.clone(),
        config.sim_years,
        &a1_year_aggs(params, config),
    )
}

/// The burden rows of an aggregate series already folded.
fn trajectory_from(
    name: String,
    description: String,
    sim_years: u64,
    aggs: &[A1YearAgg],
) -> BurdenTrajectory {
    let years: Vec<BurdenYearRow> = aggs
        .iter()
        .map(|agg| {
            let (year, shards) = (agg.year, agg.n);
            let year_f = year as f64;
            BurdenYearRow {
                year,
                cumulative_outputs: agg.cumulative_outputs,
                cumulative_archival_bytes: agg.cumulative_archival_bytes,
                closed_shards: shards,
                burden_fiat_stall: burden_cost_fiat_per_year(
                    shards,
                    year_f,
                    BASE_STORAGE_FIAT_PER_BYTE_YEAR,
                    KryderRate::Stall,
                ),
                burden_fiat_slowdown: burden_cost_fiat_per_year(
                    shards,
                    year_f,
                    BASE_STORAGE_FIAT_PER_BYTE_YEAR,
                    KryderRate::Slowdown,
                ),
                burden_fiat_historical: burden_cost_fiat_per_year(
                    shards,
                    year_f,
                    BASE_STORAGE_FIAT_PER_BYTE_YEAR,
                    KryderRate::Historical,
                ),
            }
        })
        .collect();

    let final_closed_shards = years.last().map_or(0, |y| y.closed_shards);
    BurdenTrajectory {
        scenario: name,
        description,
        sim_years,
        final_closed_shards,
        years,
    }
}

/// One year's funding + burden inputs for A1, computed once per scenario on the
/// **flat-ledger** trajectory (shipped 25% split), independent of the escalation
/// candidate. The candidate is applied downstream only to the fee leg
/// (`year_share_atomic(whole_burn_atomic, share_milli(n))`); the second-order ledger feedback from
/// redistributing the burn (`actually_destroyed` shifts `circulating`, nudging
/// future `burn_pct`/emission) is deliberately not modeled here — it is small
/// against the first-order clearance question, and a full-feedback refinement
/// can follow if a verdict sits on the margin.
#[derive(Debug, Clone, Serialize)]
pub struct A1YearAgg {
    /// The first closed-shard count at or above `MAX_HOLDINGS_SHARDS` in the
    /// year, and so the smallest (the count only grows); `None` while the cap
    /// has never bound. The count a per-shard maximum divides by, where the
    /// year-end count passes over the crossing inside the year (step 0b-2).
    pub n_at_cap: Option<u64>,
    pub year: u64,
    /// The chain height of the year's first block: the scenario's genesis
    /// offset plus the years before it.
    pub start_height: u64,
    /// Closed shards at year end (the D2 operand `n`).
    pub n: u64,
    /// Cumulative outputs (leaves) at year end — the curve-tree depth a claim
    /// priced at the year's close is proved at (A3). An ordinary fee inside
    /// the year is priced at the leaf count its block was built against.
    pub cumulative_outputs: u64,
    /// Cumulative archival length at year end (bytes) — what the partition
    /// folds into `n`.
    pub cumulative_archival_bytes: u64,
    /// Staker emission leg accrued over the year, **atomic units** (integer —
    /// the DQ-2G algorithm zone; SKL/f64 conversion is deferred to the reported
    /// clearance ratio). Sum of the production `split_block_emission` staker leg.
    ///
    /// The four annual sums are `u128`, not the chain's `u64`. One block's
    /// coinbase fits in `u64`: the fill refuses a reward-plus-fees that does
    /// not. A year is [`SimParams::blocks_per_year`] of those blocks, and
    /// that product passes `u64::MAX`. A `u64` here would clip, and a clipped
    /// aggregate stays valid-looking while the ratio it feeds goes wrong.
    /// Records-was: the growth schedule run to 60 years was the fold that
    /// reached the rail, from about year 52. The maximum block weight stops
    /// that schedule short of it. The width is the rail times the year.
    pub emission_leg_atomic: u128,
    /// Whole fee burn over the year (pre-share), **atomic units**. The fee leg
    /// is [`year_share_atomic`]`(this, share_milli(n))` — production's
    /// `mul_scale` floor on the year aggregate, never an f64 `× share_fraction`.
    pub whole_burn_atomic: u128,
    /// All fees paid over the year (pre-burn), **atomic units**: the ceiling of
    /// every share-of-fees lever, miner income included. `whole_burn` is the
    /// `burn_pct` fraction of this; the `√V` damper in `calc_burn_pct` is the
    /// gap between the two (`onset.rs`).
    pub whole_fees_atomic: u128,
    /// All block emission over the year (miner + staker, pre-split), **atomic
    /// units** — the operand a non-decaying staker floor would be a share of
    /// (`onset.rs`). `emission_leg` is the shipped decaying split of this.
    pub total_emission_atomic: u128,
    /// What admission costs per byte at the year's last block — the rate a
    /// stuffer or a claim pays if it lands then. The year's last block is its
    /// cheapest on the production arm (the floor falls with the reward), so
    /// this is the attacker-favouring sample of the year.
    pub admission_rate: PerByteRate,
    /// Each rung's traffic over the year (ESR-10). The year's totals are
    /// their sums ([`Self::carried_txs`] and its siblings).
    pub rungs: PerRung<RungTraffic<u128>>,
    /// Each rung's bodies listed over the year by age at inclusion, in
    /// blocks (index = age).
    #[serde(skip)]
    pub rung_ages: PerRung<Vec<u64>>,
    /// Transactions waiting after the year's last block.
    pub waiting_at_year_end: u64,
    /// The long-term effective median (CEN-G6) at year end, bytes — the
    /// `M` the next block's fee divides by.
    pub long_term_median: u64,
    /// The year's last block as the fold built it: the operands an attacker
    /// prices a block against (ESR-7).
    #[serde(skip)]
    pub last_block: LastBlock,
}

impl A1YearAgg {
    fn total(&self, field: impl Fn(&RungTraffic<u128>) -> u128) -> u128 {
        self.rungs.sum(field)
    }

    /// Transactions the year's blocks carried, every rung.
    #[must_use]
    pub fn carried_txs(&self) -> u128 {
        self.total(|r| r.carried_txs)
    }

    /// Transactions the scenario's schedule offered over the year.
    #[must_use]
    pub fn demand_txs(&self) -> u128 {
        self.total(|r| r.demand_txs)
    }

    /// Transactions whose reference left CEN-I11's window unserved.
    #[must_use]
    pub fn expired_txs(&self) -> u128 {
        self.total(|r| r.expired_txs)
    }

    /// Transactions CEN-M10 evicted over the year.
    #[must_use]
    pub fn evicted_txs(&self) -> u128 {
        self.total(|r| r.evicted_txs)
    }

    /// Arrivals the pool refused over the year.
    #[must_use]
    pub fn refused_txs(&self) -> u128 {
        self.total(|r| r.refused_txs)
    }

    /// Transactions that left the pool unserved over the year: expired,
    /// evicted or refused.
    #[must_use]
    pub fn dropped_txs(&self) -> u128 {
        self.total(RungTraffic::dropped_txs)
    }

    /// Bodies listed over the year by age at inclusion, every rung.
    #[must_use]
    pub fn inclusion_ages(&self) -> Vec<u64> {
        let longest = self.rung_ages.iter().map(Vec::len).max().unwrap_or(0);
        (0..longest)
            .map(|age| {
                self.rung_ages
                    .sum(|ages| ages.get(age).copied().unwrap_or(0))
            })
            .collect()
    }
}

/// One block's state as a fold built it, for pricing what an attacker could
/// add to it (`miner_stuffer.rs`). The operands are what the cursor priced
/// the block at; `bodies_weight` and `fees` are the fill's outcome, so the
/// attacker rebuilds that fill instead of offering the transactions again.
#[derive(Debug, Clone)]
pub struct LastBlock {
    /// The consensus height the block was priced at, and the net supply
    /// its burn read: with the volume, the operands production's
    /// composition takes.
    pub chain_height: u64,
    pub supply: CirculatingSupply,
    pub already_generated: u64,
    pub volume: TxVolume,
    pub sigma_scaled: u64,
    pub burn_pct_scaled: u64,
    pub chain_leaves: u64,
    pub closed_shards: u64,
    pub medians: EffectiveMedian,
    /// The honest transaction, and the bodies the fill listed: their weight
    /// and their fees. A reader rebuilds that fill with [`shekyl_block_template::Fill::listed`]
    /// instead of offering the transactions again.
    pub honest_tx: OrdinaryTx,
    pub bodies_weight: u64,
    pub fees: u64,
    /// The bodies the fill listed, cohort by cohort, each at the fee and
    /// weight it was built with (ESR-17): what a stuffer displaces.
    pub listed: Vec<ListedBodies>,
}

/// The admission rate the honest chain serves when it has closed a given
/// number of shards, read off the baseline scenario run to the onset
/// horizon.
///
/// Several arms sample the chain by its shard count alone (the escalation
/// preview, the stuffer cost curve, the swing), and a shard count has no
/// height: the rate depends on how much has been emitted, the count on how
/// much traffic there has been. This fixes the pairing as the baseline's —
/// the same honest composition `burden::honest_leaves_at_closed_shards`
/// assumes for the tree depth. **A modelling map** (§4 of the design
/// document), not a consensus quantity. Past the baseline's last year it
/// holds the last rate.
pub(crate) struct AdmissionAtShards {
    /// `(closed shards at year end, rate at year end)`, in year order.
    points: Vec<(u64, PerByteRate)>,
}

impl AdmissionAtShards {
    /// Year-end `(closed shards, admission rate)` pairs, in year order.
    pub(crate) fn from_aggs(aggs: &[A1YearAgg]) -> Self {
        Self {
            points: aggs.iter().map(|a| (a.n, a.admission_rate)).collect(),
        }
    }

    pub(crate) fn at(&self, closed_shards: u64) -> PerByteRate {
        self.points
            .iter()
            .find(|(n, _)| *n >= closed_shards)
            .or(self.points.last())
            .map(|&(_, rate)| rate)
            .expect("the baseline scenario closes at least one year")
    }
}

/// One scenario folded once, far enough for every stage-2 arm.
///
/// `aggs` runs at least to the onset horizon ([`crate::onset::at_horizon`]).
/// [`Self::native`] is the scenario's own length. The schedule is a function
/// of the block index and extending the horizon only evaluates it further, so
/// the prefix is the run the scenario was written as.
pub(crate) struct FoldedScenario {
    pub(crate) name: String,
    pub(crate) description: String,
    /// Years the scenario itself runs. `aggs` may be longer.
    native_years: u64,
    pub(crate) aggs: Vec<A1YearAgg>,
}

impl FoldedScenario {
    /// The years the scenario itself runs.
    pub(crate) fn native(&self) -> &[A1YearAgg] {
        let years = usize::try_from(self.native_years).unwrap_or(usize::MAX);
        &self.aggs[..years.min(self.aggs.len())]
    }
}

/// Fold every stage-2 scenario once, out to at least the onset horizon.
pub(crate) fn fold_all(params: &SimParams) -> Vec<FoldedScenario> {
    all_scenarios(params)
        .into_iter()
        .map(|config| {
            let native_years = config.sim_years;
            let name = config.name.clone();
            let description = config.description.clone();
            let extended = crate::onset::at_horizon(config);
            FoldedScenario {
                name,
                description,
                native_years,
                aggs: a1_year_aggs(params, &extended),
            }
        })
        .collect()
}

/// A fixed-point `SCALE` share of a **year aggregate**: `floor(pool × share /
/// SCALE)`, the same floor production's `mul_scale` takes per block
/// (`compute_burn_split`), on the `u128` the year sums to. This exists only
/// because `mul_scale` is `u64 → u64` and a year of fees is not (see
/// [`A1YearAgg`]); for any `pool ≤ u64::MAX` it equals `mul_scale` exactly
/// (pinned in `year_share_matches_mul_scale_in_u64_range`). Every share of a
/// year aggregate goes through here — the sim never writes `× share` itself.
#[must_use]
pub fn year_share_atomic(pool_atomic: u128, share_milli: u64) -> u128 {
    pool_atomic * u128::from(share_milli) / u128::from(SCALE)
}

/// Keep the first closed-shard count at or above `MAX_HOLDINGS_SHARDS`: the
/// count only grows, so the first is the smallest, and a block that carries
/// the count past the cap records where it landed, not the cap itself.
fn note_cap_crossing(first_at_cap: &mut Option<u64>, n_now: u64) {
    if n_now >= MAX_HOLDINGS_SHARDS as u64 {
        first_at_cap.get_or_insert(n_now);
    }
}

/// Accumulate the per-year A1 inputs over a scenario's blocks (one flat-ledger
/// pass). Mirrors `budget.rs`'s per-block economics.
#[must_use]
pub fn a1_year_aggs(params: &SimParams, config: &ScenarioConfig) -> Vec<A1YearAgg> {
    a1_year_aggs_probed(params, config, &mut NoProbe)
}

/// One block a fold priced, as an instrument reads it
/// (`ECONOMICS_SIM_PRODUCTION_REBASE.md` §5.32).
pub(crate) struct BlockSeen<'b, 'a> {
    /// Test-only branch point after this block for matched window campaigns.
    #[cfg(test)]
    pub(crate) continuation: (&'b ChainCursor, HonestFold, u128),
    /// The block's index from the scenario's first block.
    pub(crate) block: u64,
    pub(crate) priced: &'b PricedBlock<'a>,
    /// Archive fold including the bytes carried by this block.
    #[cfg(test)]
    pub(crate) closed_shards: u64,
    /// Coins generated through this block.
    pub(crate) already_generated: u128,
}

/// What an instrument asks of a fold, block by block. Both default to
/// nothing, so a fold probed by [`NoProbe`] is [`a1_year_aggs`].
pub(crate) trait FoldProbe {
    /// What the producer's own bodies pay at `block`, when it lists any
    /// (`chain_cursor::ChainCursor::price_with_own`).
    fn own_bodies(&mut self, _block: u64) -> Option<OwnFee> {
        None
    }

    /// Extra public Economy offers per block, independent of the miner.
    fn broadcast(&self) -> u64 {
        0
    }

    /// The block just priced.
    fn seen(&mut self, _seen: &BlockSeen<'_, '_>) {}

    /// Whether the fold stops, instead of refusing, at a [`FoldEdge`]. The
    /// fold ends at the last whole year before it. Every fold but the
    /// whole-economy table refuses.
    fn stops_at_edges(&self) -> bool {
        false
    }

    /// The edge the fold stopped at, before `block`, under an effective
    /// median of `effective_median` bytes. Asked only when
    /// [`Self::stops_at_edges`].
    fn stopped(&mut self, _edge: FoldEdge, _block: u64, _effective_median: u64) {}
}

/// Where a fold stops when its probe asks it to
/// ([`FoldProbe::stops_at_edges`]), instead of refusing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum FoldEdge {
    /// The cumulative burn has passed everything emitted: the supply break
    /// a schedule whose fees are exogenous reaches (§5.28.1), where the
    /// fold's supply invariant refuses.
    SupplyBreak,
    /// The block cannot price a body past its penalty-free weight: the
    /// penalty's product leaves `u128`, and production's template refuses
    /// every such body as unpriced (`ChainCursor::penalty_zone_prices`,
    /// §5.37.1). The fill treats that refusal as a defect.
    RewardDomain,
}

/// The probe that asks nothing.
pub(crate) struct NoProbe;

impl FoldProbe for NoProbe {}

/// [`a1_year_aggs`], with `probe` asked at every block.
pub(crate) fn a1_year_aggs_probed(
    params: &SimParams,
    config: &ScenarioConfig,
    probe: &mut impl FoldProbe,
) -> Vec<A1YearAgg> {
    let economic = params.economic();
    let total_blocks = params.blocks_per_year() * config.sim_years;
    let mut already_generated = emitted_at_start(
        params.economic().emission_curve_asymptote,
        config.initial_emitted_ppm,
    );
    let mut total_burned: u128 = 0;
    let mut fold = HonestFold::default();
    // Integer atomic accumulators (DQ-2G: the budget quantities never touch f64).
    let mut year_emission_atomic: u128 = 0;
    let mut year_burn_atomic: u128 = 0;
    let mut year_fees_atomic: u128 = 0;
    let mut year_total_emission_atomic: u128 = 0;
    let mut year_rungs = PerRung::<RungTraffic<u128>>::default();
    let mut year_n_at_cap: Option<u64> = None;
    let mut aggs = Vec::with_capacity(config.sim_years as usize);
    let mut chain = ChainCursor::default();

    for block in 0..total_blocks {
        let abs_height = block + config.genesis_height_offset;
        // The block is built against the tree as it stands. The fee prices
        // that count; archival bytes inside `add_block` read it too, and the
        // outputs accrue after both.
        let leaves_priced = fold.leaves();
        let closed_before = fold.closed_shard_count();
        let demand = (config.volume.get_volume)(block, params.blocks_per_year());
        let step = ChainStep {
            chain_height: abs_height,
            demand,
            leaves: leaves_priced,
            already_generated,
            total_burned,
            closed_shards: ClosedShardCount::new(closed_before),
        };
        if probe.stops_at_edges() {
            let edge = if total_burned > already_generated {
                Some(FoldEdge::SupplyBreak)
            } else if !chain.penalty_zone_prices(&step, params, economic) {
                Some(FoldEdge::RewardDomain)
            } else {
                None
            };
            if let Some(edge) = edge {
                let median = chain.medians(economic).effective_median.to_raw();
                probe.stopped(edge, block, median);
                break;
            }
        }
        let own = probe.own_bodies(block);
        let priced = chain.price_with_extras(step, own, probe.broadcast(), params, economic);
        let last_block = LastBlock {
            chain_height: abs_height,
            supply: priced.supply,
            already_generated: priced.fee_point.already_generated,
            volume: priced.volume,
            sigma_scaled: priced.emission_share,
            burn_pct_scaled: priced.burn_pct,
            chain_leaves: leaves_priced,
            closed_shards: closed_before,
            medians: priced.medians,
            honest_tx: priced.tx,
            bodies_weight: priced.filled.bodies_weight,
            fees: priced.filled.fees_atomic(),
            // Read only at year end, below.
            listed: Vec::new(),
        };
        let total_fees = priced.filled.fees_atomic();
        fold.add_block(priced.filled.carried_txs());
        note_cap_crossing(&mut year_n_at_cap, fold.closed_shard_count());
        let paid_reward = priced.paid_reward();
        let staker_emission = priced.paid.split.staker_emission;
        // The whole burn, before its split: the candidate re-splits it. The
        // two legs production returns sum to it exactly.
        let shipped = priced.paid.fee_burn;
        let whole_burn = shipped.staker_pool_amount + shipped.actually_destroyed;

        year_emission_atomic += u128::from(staker_emission);
        year_burn_atomic += u128::from(whole_burn);
        year_fees_atomic += u128::from(total_fees);
        year_total_emission_atomic += u128::from(paid_reward);
        year_rungs += priced.filled.rungs;
        let waiting = priced.filled.waiting;
        // The block reward stays the year's emission. The destination's mint
        // is separate, on the priced block, and the supply cursor counts both.
        // Production defers the penalty, so the cursor advances by the reward.
        already_generated += u128::from(priced.minted());
        probe.seen(&BlockSeen {
            block,
            priced: &priced,
            #[cfg(test)]
            continuation: (
                &chain,
                fold,
                total_burned + u128::from(priced.paid.burned().to_raw()),
            ),
            #[cfg(test)]
            closed_shards: fold.closed_shard_count(),
            already_generated,
        });
        // The ledger advances by what production destroys at this block's
        // closed-shard count. At the shipped parameters that is the flat
        // split at every count (`the_shipped_split_is_flat_at_every_count`).
        total_burned += u128::from(priced.paid.burned().to_raw());

        if (block + 1) % params.blocks_per_year() == 0 {
            let year = (block + 1) / params.blocks_per_year();
            let last_block = LastBlock {
                listed: chain.listed().to_vec(),
                ..last_block
            };
            aggs.push(A1YearAgg {
                year,
                start_height: config.genesis_height_offset + (year - 1) * params.blocks_per_year(),
                n: fold.closed_shard_count(),
                n_at_cap: year_n_at_cap.take(),
                cumulative_outputs: fold.leaves(),
                cumulative_archival_bytes: fold.archival_bytes(),
                emission_leg_atomic: year_emission_atomic,
                whole_burn_atomic: year_burn_atomic,
                whole_fees_atomic: year_fees_atomic,
                total_emission_atomic: year_total_emission_atomic,
                admission_rate: params.fee.admission_rate(&priced.fee_point),
                rungs: core::mem::take(&mut year_rungs),
                rung_ages: chain.take_ages(),
                waiting_at_year_end: waiting,
                long_term_median: chain.medians(economic).long_term_effective_median.to_raw(),
                last_block,
            });
            year_emission_atomic = 0;
            year_burn_atomic = 0;
            year_fees_atomic = 0;
            year_total_emission_atomic = 0;
        }
    }
    aggs
}

/// The **minimum** clearance ratio `budget_skl / burden_skl` across the
/// sustained years (past the ramp) for a candidate, at a given opportunity-cost
/// rate. `≥ 1` ⇒ the candidate keeps the staker whole every sustained year.
///
/// **Algorithm zone is integer** (DQ-2G): `budget_atomic = emission_leg +
/// year_share_atomic(whole_burn, share_milli(n))` — the escalation share is
/// the floor production's `mul_scale` takes (`compute_burn_split`), never an
/// f64 `× share_fraction`. Burden (F-G) is the integer locked-bond opportunity cost
/// (principal atomic; the exogenous rate is the single float boundary) plus the
/// minor fiat storage term. f64 appears **only** in the returned ratio (report)
/// and at the two named exogenous boundaries (rate, `SKL/fiat` price). The
/// dominant term is price-independent (SKL vs SKL).
#[must_use]
pub fn a1_min_clearance_ratio(
    aggs: &[A1YearAgg],
    candidate: &EscalationCurve,
    opp_cost_rate: f64,
    fiat_per_skl: f64,
    kryder: KryderRate,
    run: &SimParams,
) -> f64 {
    a1_sustained_years(aggs)
        .map(|a| {
            a1_year_clearance_ratio(
                a,
                a1_shipped_budget_atomic(a, candidate),
                opp_cost_rate,
                fiat_per_skl,
                kryder,
                run,
            )
        })
        .fold(f64::INFINITY, f64::min)
}

/// The years A1 judges: past the ramp, with a non-empty corpus.
pub fn a1_sustained_years(aggs: &[A1YearAgg]) -> impl Iterator<Item = &A1YearAgg> {
    aggs.iter().filter(|a| a.year > A1_RAMP_YEARS && a.n > 0)
}

/// A year's pool prorated to one settlement epoch, in atomic units:
/// `per_year · epoch / year`, the run's settlement epoch over its year in
/// blocks, floored, in the integers the arms that take an epoch's budget run
/// in (DQ-2G).
#[must_use]
pub fn per_epoch_atomic(per_year: u128, run: &SimParams) -> u64 {
    let per_epoch = per_year * u128::from(run.archival().settlement_epoch_blocks)
        / u128::from(run.blocks_per_year());
    u64::try_from(per_epoch).expect("a year's pool, prorated to an epoch, fits the atomic u64")
}

/// The shipped budget for one year under a candidate, **atomic**: the decaying
/// staker emission leg plus the candidate's share of the fee **burn** — the
/// escalation share taken with production's floor ([`year_share_atomic`]),
/// never an f64 `× share_fraction`. The one home for the shipped budget: A1,
/// A2, A3 and `onset.rs`'s shipped lever all call it; `onset.rs` builds the
/// alternative budgets (share of fees, a tail floor) beside it.
#[must_use]
pub fn a1_shipped_budget_atomic(a: &A1YearAgg, candidate: &EscalationCurve) -> u128 {
    a.emission_leg_atomic + year_share_atomic(a.whole_burn_atomic, candidate.share(a.n))
}

/// One year's clearance ratio `budget_skl / burden_skl` for an already-formed
/// budget. Burden (F-G) is the integer locked-bond opportunity cost (principal
/// atomic; the exogenous rate is the single float boundary) plus the minor fiat
/// storage term; f64 appears only in the returned ratio and at the two named
/// exogenous boundaries (rate, `SKL/fiat` price). The one home for the ratio:
/// the A1 min and the per-year onset table both fold over it.
#[must_use]
pub fn a1_year_clearance_ratio(
    a: &A1YearAgg,
    budget_atomic: u128,
    opp_cost_rate: f64,
    fiat_per_skl: f64,
    kryder: KryderRate,
    run: &SimParams,
) -> f64 {
    let budget_skl = budget_atomic as f64 / COIN; // report/comparison boundary
    let opp_cost_skl = bond_opp_cost_skl(a.n, opp_cost_rate, run);
    let storage_fiat = burden_cost_fiat_per_year(
        a.n * REPLICAS_PER_SHARD,
        a.year as f64,
        BASE_STORAGE_FIAT_PER_BYTE_YEAR,
        kryder,
    );
    let burden_skl = opp_cost_skl + storage_fiat / fiat_per_skl;
    if burden_skl <= 0.0 {
        f64::INFINITY
    } else {
        budget_skl / burden_skl
    }
}

/// A1 clearance for one candidate (or the flat baseline): the min clearance
/// ratio at each opportunity-cost-rate-band member, at the binding 0%/yr Kryder
/// and mid price for the minor storage term (F-G; the dominant term is
/// price-independent).
#[derive(Debug, Clone, Serialize)]
pub struct A1CandidateResult {
    /// `None` for the flat-25 status-quo baseline.
    pub asymptote_pct: Option<f64>,
    pub knee_shards: Option<u64>,
    /// Min `budget/burden` ratio across sustained years, per opportunity-cost
    /// rate (`≥ 1` clears). Parallel to [`OPP_COST_RATE_BAND`]; the last member
    /// (10%) is the binding case.
    pub min_ratio_by_rate: Vec<f64>,
    /// The replica count the budget would sustain at each rate — the
    /// un-binarised form of the ratio. Both burden terms are linear in
    /// [`REPLICAS_PER_SHARD`] (`locked_bond_atomic` and the storage term), so
    /// `ratio(R) = ratio(R_0) · R_0 / R` exactly and this is
    /// `REPLICAS_PER_SHARD · min_ratio`. `R = 6` is a leaf-era replication
    /// constant carried as an input; the ceremony reads "clears at R = 2"
    /// here rather than a binary fail at that constant.
    pub replicas_sustained_by_rate: Vec<f64>,
}

/// A1 clearance for one scenario.
#[derive(Debug, Clone, Serialize)]
pub struct A1ScenarioResult {
    pub scenario: String,
    pub final_n: u64,
    pub flat25: A1CandidateResult,
    pub candidates: Vec<A1CandidateResult>,
}

fn a1_candidate_result(
    aggs: &[A1YearAgg],
    curve: &EscalationCurve,
    is_flat: bool,
    run: &SimParams,
) -> A1CandidateResult {
    // Mid price ($0.10) for the minor storage term; the binding bond-opp-cost
    // term is price-independent, so this choice barely moves the verdict (F-G).
    let mid_price = SKL_FIAT_PRICE_BAND[1];
    let min_ratio_by_rate: Vec<f64> = OPP_COST_RATE_BAND
        .iter()
        .map(|&rate| a1_min_clearance_ratio(aggs, curve, rate, mid_price, KryderRate::Stall, run))
        .collect();
    let replicas_sustained_by_rate = min_ratio_by_rate
        .iter()
        .map(|r| r * REPLICAS_PER_SHARD as f64)
        .collect();
    A1CandidateResult {
        asymptote_pct: if is_flat {
            None
        } else {
            Some(curve.asymptote as f64 / (SCALE as f64 / 100.0))
        },
        knee_shards: if is_flat {
            None
        } else {
            Some(curve.knee_shards)
        },
        min_ratio_by_rate,
        replicas_sustained_by_rate,
    }
}

/// A1 — burden clearance (§12.2, reshaped by F-G). For each scenario, the min
/// `budget/burden` ratio of the flat-25 baseline and every candidate, across the
/// opportunity-cost-rate band. `budget = emission_leg + fee_burn·share(n)`;
/// `burden = locked-bond opportunity cost (binding) + minor storage`. Prints a
/// stderr table, returns the data. Each scenario's own years, not the
/// horizon the onset table reads.
fn a1_clearance_report(
    out: &mut impl fmt::Write,
    folded: &[FoldedScenario],
    run: &SimParams,
) -> Result<Vec<A1ScenarioResult>, fmt::Error> {
    writeln!(out,
        "\nA1 — burden clearance (§12.2, F-G): min budget / (bond-opp-cost + storage) ratio.\n\
         budget = emission_leg + fee_burn x share(n) [SKL]; binding burden = bond_floor {BOND} x R{R} x n x rate.\n\
         >=1.0 keeps the staker whole every sustained year. Columns = opp-cost rate {RATES:?} ({B}% binding).\n\
         Storage is a minor add-on (F-G: ~100x smaller); the binding term is PRICE-INDEPENDENT (SKL vs SKL).\n\
         Knee band {BAND:?} closed shards; the shipped middle is {KNEE_TB:.2} TB of archival at W = {W} B/shard.",
        BOND = run.archival().bond_floor_atomic as f64 / COIN,
        R = REPLICAS_PER_SHARD,
        RATES = OPP_COST_RATE_BAND,
        BAND = KNEE_BAND,
        KNEE_TB = KNEE_ARCHIVAL_LEN_BYTES as f64 / 1e12,
        W = shekyl_types::SHARD_LENGTH.to_raw(),
        B = crate::onset::binding_rate_pct(),
    )?;
    writeln!(
        out,
        "{:<20} {:>12}   {:>24}   {:>24}   {:>17}",
        "scenario",
        "best-cand",
        "flat-25 ratio @rate",
        "best-cand ratio @rate",
        format!("R sustained @{}%", crate::onset::binding_rate_pct())
    )?;
    writeln!(
        out,
        "{:<20} {:>12}   {:>24}   {:>24}   {:>8} {:>8}",
        "", "", "", "", "flat", "best"
    )?;

    let mut results = Vec::new();
    for scenario in folded {
        let aggs = scenario.native();
        let final_n = aggs.last().map_or(0, |a| a.n);
        let flat25 = a1_candidate_result(aggs, &flat_25(run), true, run);
        let candidates: Vec<A1CandidateResult> = family(run)
            .iter()
            .map(|c| a1_candidate_result(aggs, c, false, run))
            .collect();

        // Headline: the flat baseline and the strongest candidate (max min-ratio
        // at the BINDING 10% rate); the JSON carries all nine.
        let binding = OPP_COST_RATE_BAND.len() - 1; // 10% index
        let best = candidates
            .iter()
            .max_by(|a, b| {
                a.min_ratio_by_rate[binding]
                    .partial_cmp(&b.min_ratio_by_rate[binding])
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned()
            .unwrap_or_else(|| flat25.clone());
        writeln!(
            out,
            "{:<20} {:>12}   {:>7.2} {:>7.2} {:>7.2}   {:>7.2} {:>7.2} {:>7.2}   {:>8.2} {:>8.2}",
            trunc(&scenario.name, 20),
            best.asymptote_pct
                .map(|a| format!("{a:.0}%/{}", best.knee_shards.unwrap_or(0)))
                .unwrap_or_default(),
            flat25.min_ratio_by_rate[0],
            flat25.min_ratio_by_rate[1],
            flat25.min_ratio_by_rate[2],
            best.min_ratio_by_rate[0],
            best.min_ratio_by_rate[1],
            best.min_ratio_by_rate[2],
            flat25.replicas_sustained_by_rate[binding],
            best.replicas_sustained_by_rate[binding],
        )?;

        results.push(A1ScenarioResult {
            scenario: scenario.name.clone(),
            final_n,
            flat25,
            candidates,
        });
    }
    writeln!(
        out,
        "  -> rate cols each = {:?} ({B}% binding, last). The D2 case is where the\n\
         best candidate clears (>=1.0) at {B}% while flat-25 does NOT — escalation\n\
         earning its keep. A4/A5 then drop any winner that fails W9/W10.\n\
         'R sustained' = R{R} x ratio: the replica count the budget would carry at\n\
         10% (both burden terms are linear in R), so a fail reads as a number.\n\
         The 10%/yr binding rate is EXOGENOUS: SKL bonded for decades in a settled\n\
         chain at ~{tx} tx/block is where that assumption is strongest and least\n\
         grounded; the band is kept, the choice of binding member is the owner's.",
        OPP_COST_RATE_BAND,
        R = REPLICAS_PER_SHARD,
        tx = crate::scenarios::SCENARIO_9_TAIL_TX_PER_BLOCK,
        B = crate::onset::binding_rate_pct(),
    )?;
    // Verdict, computed: which scenarios no candidate clears at the binding
    // rate, and which are the D2 case proper (best clears, flat does not).
    let binding = OPP_COST_RATE_BAND.len() - 1;
    let uncleared: Vec<&str> = results
        .iter()
        .filter(|r| {
            r.candidates
                .iter()
                .all(|c| c.min_ratio_by_rate[binding] < 1.0)
        })
        .map(|r| r.scenario.as_str())
        .collect();
    let d2_case: Vec<&str> = results
        .iter()
        .filter(|r| {
            r.flat25.min_ratio_by_rate[binding] < 1.0
                && r.candidates
                    .iter()
                    .any(|c| c.min_ratio_by_rate[binding] >= 1.0)
        })
        .map(|r| r.scenario.as_str())
        .collect();
    writeln!(
        out,
        "  -> VERDICT @{B}%: D2 case (best clears, flat does not): {d2}; cleared by NO\n\
         candidate in the band: {un}. Byte-keyed, n counts ~{KB:.0} KB of archival per\n\
         transaction, not one 128-B leaf per output, so the §6.2 coupled bond per unit\n\
         of traffic is ~40x the leaf-era figure — a scenario the leaf-era sweep cleared\n\
         can fail here on the bond term alone, with no change to the escalation.",
        d2 = if d2_case.is_empty() {
            "none".to_string()
        } else {
            d2_case.join(", ")
        },
        un = if uncleared.is_empty() {
            "none".to_string()
        } else {
            uncleared.join(", ")
        },
        B = crate::onset::binding_rate_pct(),
        KB = kilobytes(crate::burden::normal_tx_archival_bytes(
            folded
                .iter()
                .find(|s| s.name == crate::scenarios::BASELINE_STEADY_STATE)
                .and_then(|s| s.aggs.first())
                .map_or(0, |a| a.cumulative_outputs)
        )),
    )?;
    if d2_case.is_empty() {
        writeln!(
            out,
            "  -> NO DISCRIMINATING SCENARIO AT THIS HORIZON: across the whole set, every\n\
             scenario either clears flat or clears for no candidate — within its own\n\
             sim_years the escalation does no work the flat share does not. That is a\n\
             statement about the horizon, not the lever: A1-T below runs the same\n\
             scenarios to {H} y, where the staker emission leg has decayed under the bond\n\
             burden and the region (flat fails, best clears) opens at the low rates\n\
             (ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md §12.13–§12.14).",
            H = crate::onset::ONSET_HORIZON_YEARS,
        )?;
    }
    Ok(results)
}

/// Bytes in a printed kilobyte: every report prints weights in decimal KB.
const BYTES_PER_KB: f64 = 1_000.0;

/// `bytes` in decimal kilobytes, as the reports print a weight.
pub(crate) fn kilobytes(bytes: u64) -> f64 {
    bytes as f64 / BYTES_PER_KB
}

pub(crate) fn trunc(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect()
    }
}

/// Preview the §6.1 escalation candidate family (DQ-2D): the staker-share `%`
/// each `(asymptote, knee)` candidate produces across a span of closed-shard
/// counts. Shows the shapes A1 will measure for clearance; the flat 25% status
/// quo is the first column's `n = 0` value (all candidates floor there).
fn print_escalation_family(out: &mut impl fmt::Write, run: &SimParams) -> fmt::Result {
    writeln!(
        out,
        "\nEscalation candidate family (§6.1 / DQ-2D) — staker share % vs n = closed shards:\n\
         (floor {FLOOR}% at n=0, saturates to asymptote at the knee; all asymptotes < 100%)",
        FLOOR = floor_share(run) / (SCALE / 100),
    )?;
    write!(out, "{:>8} {:>9}", "asympt%", "knee")?;
    for n in ESCALATION_PREVIEW_N {
        write!(out, "  n={n:>9}")?;
    }
    writeln!(out)?;
    // Status-quo baseline: the flat 25% share every candidate is measured
    // against in A1 (does escalation clear where the flat share does not?).
    write!(out, "{:>8} {:>9}", "FLAT", "-")?;
    for n in ESCALATION_PREVIEW_N {
        write!(out, "  {:>11.1}", flat_25(run).share_fraction(n) * 100.0)?;
    }
    writeln!(out)?;
    for c in family(run) {
        write!(
            out,
            "{:>8.0} {:>9}",
            c.asymptote as f64 / (SCALE as f64 / 100.0),
            c.knee_shards
        )?;
        for n in ESCALATION_PREVIEW_N {
            write!(out, "  {:>11.1}", c.share_fraction(n) * 100.0)?;
        }
        writeln!(out)?;
    }
    writeln!(
        out,
        "  -> Stage 2 sweeps all {} candidates; A1 keeps those that clear the\n\
         burden under 0%/yr Kryder, A4/A5 drop those that fail W9/W10; Stage 3\n\
         freezes the survivor's number.",
        family(run).len()
    )?;

    Ok(())
}

/// A4 (W9) **cost side** — the stuffer's cost to close one more shard (`W`
/// archival bytes), across chain depth (§12.2, DQ-2C). The *revenue* side and
/// the ROI < 1 gate follow; this establishes the price of a stuffed shard,
/// single-sourced through the production weight + archival-length predictors
/// (`calibration.rs`), and the Monero-replication row (the March-2024 anchor
/// as shards' worth of bytes).
///
/// `n` is sampled as **closed shards**; the curve-tree depth (hence FCMP proof
/// size) rides the honest chain's leaf count at `n`. Byte-keyed, the proof is
/// archival good the stuffer is *buying*, so depth moves only the
/// archival/weight ratio, and only by a few percent (measured 2026-10-01:
/// one-shot +1.3 %, sustained −2.6 %, depth 1 → 6). The leaf era's "cheapest
/// early" was a lever; here it is noise. The binding figure is the minimum
/// over the sampled depths, which this table makes visible.
fn print_stuffer_cost_curve(
    out: &mut impl fmt::Write,
    params: &SimParams,
    admission: &AdmissionAtShards,
) -> fmt::Result {
    let rep = rucknium_shards_equivalent();
    let shape0 = required_price(stuffer_shape(tree_depth_for_leaves(1), admission.at(1)));
    writeln!(
        out,
        "\nA4 (W9) stuffer cost — max-archival-bytes-per-fee shape ({SHAPE}, searched over every\n\
         builder-legal shape), min weight-fee @ {FPB}, W = {W:.1} MB/shard:\n\
         Monero-replication anchor (DQ-2C): the March-2024 spam bought ~{GB:.2} GB / {DAYS} days\n\
         for ~{XMR:.1} XMR — that byte volume is ~{REP} Shekyl shards' worth of archival good.\n\
         Shape is max-archival-per-fee geometry (inputs carry the PQC auth + FCMP share the\n\
         operand counts; outputs carry unprunable prefix it does not), NOT decoy poisoning\n\
         (FCMP++ has no rings). 'sustained' prices the cheapest output-conserving\n\
         producer/consumer cycle — what a campaign that must mint its own inputs pays.",
        SHAPE = shape0.label(),
        FPB = params.fee.admission_rate_phrase(admission.at(1)),
        W = SHARD_BYTES / 1.0e6,
        GB = RUCKNIUM_SPAM_BYTES_GB,
        DAYS = RUCKNIUM_DURATION_DAYS,
        XMR = RUCKNIUM_SPAM_FEES_XMR,
        REP = rep,
    )?;
    writeln!(
        out,
        "{:<15} {:>5} {:>12} {:>14} {:>9} {:>18} {:>20}{}",
        "chain n(shards)",
        "depth",
        "shape",
        "fee/tx (SKL)",
        "tx/shard",
        "cost/shard (SKL)",
        "sustained (SKL)",
        params.fee.admission_rate_column(),
    )?;
    for n_shards in ESCALATION_PREVIEW_N {
        // n=0 has no tree; sample the first shard so the depth/cost are defined.
        let n_shards = n_shards.max(1);
        let rate = admission.at(n_shards);
        let chain_leaves = crate::burden::honest_leaves_at_closed_shards(n_shards);
        let depth = tree_depth_for_leaves(chain_leaves);
        let shape = required_price(stuffer_shape(depth, rate));
        let fee_tx_skl = required_price(shape.tx_fee_atomic(depth, rate)) as f64 / COIN;
        let txs = required_price(stuffer_txs_per_shard(depth, rate));
        let cost_shard_skl =
            required_price(stuffer_cost_per_shard_atomic(chain_leaves, rate)) as f64 / COIN;
        let sustained_skl =
            required_price(sustained_stuffer_cost_per_shard_atomic(chain_leaves, rate)) as f64
                / COIN;
        writeln!(
            out,
            "{n_shards:<15} {depth:>5} {:>12} {fee_tx_skl:>14.6} {txs:>9} {cost_shard_skl:>18.4} {sustained_skl:>20.4}{}",
            shape.label(),
            params.fee.admission_rate_cell(rate),
        )?;
    }
    writeln!(
        out,
        "  -> Depth moves the archival/weight ratio by only a few percent (the FCMP proof grows\n\
         with depth, and it is archival good the stuffer is buying). {CLAUSE} The A4 ROI gate\n\
         below weighs the one-shot (binding, attacker-favouring) cost against the escalation\n\
         Delta-pool a stuffing staker captures: a survivor of A1 must ALSO price the stuffer out.",
        CLAUSE = params.fee.stuffer_rate_clause(),
    )?;

    Ok(())
}

// ── A4 (W9) ROI gate — cp4b (served-work capture + coupled burden) ───────────

/// Attacker horizon band, **years** the inflated corpus persists (the ratchet is
/// permanent, §6.2). Revenue AND the coupled bond burden both accrue per year, so
/// horizon is swept, not simply maximised (DQ-2E / D-1..D-5).
const A4_HORIZON_BAND: [u64; 3] = [1, 5, 10];

/// Shards the attacker stuffs in one campaign (the leverage axis they optimise).
/// The gate takes the **max ROI** over this sweep — the attacker picks the block.
const A4_DELTA_SWEEP: [u64; 5] = [100, 1_000, 10_000, 50_000, 100_000];

/// Honest-archiver holdings per bond — the **concentration axis** the verdict is
/// sensitive to (`population.rs`): small bonds dodge the `curve_milli` plateau
/// (large `Σwork`, small attacker slice); large bonds are capped (small `Σwork`,
/// large attacker slice). Swept, and the gate takes the worst (most concentrated,
/// = most attacker-favouring) — so a pass is robust to however honest archivers
/// actually group holdings.
const A4_HONEST_HOLDINGS_BAND: [u64; 3] = [4, 64, 512];

/// The stuffer groups its fresh shards **small** (4/bond) to stay under the
/// plateau knee — full work credit, attacker-favouring (`population.rs`).
const A4_ATTACKER_HOLDINGS: u64 = 4;

/// Opportunity-cost rate on the attacker's locked bond capital — the **minimum**
/// band member (2%), the cheapest hold and so the highest ROI (attacker-favouring;
/// F-G). Storage (~100× smaller, F-G) is omitted from cost — also attacker-
/// favouring. The single float boundary in the cost.
const A4_OPP_RATE: f64 = 0.02;

/// One attacker configuration's ROI (§12.2 A4, DQ-2C) — the **manipulation
/// premium**, served-work channel. The base archiver return (does serving `Δn`
/// shards pay at the *un-manipulated* share) is A1's question, not W9's; W9 asks
/// only whether **gaming the escalation share** adds profit. So revenue is the
/// attacker's served-work slice of the **Δpool the share increase creates** — not
/// the whole captured pool (which would conflate "archiving is profitable" with
/// "stuffing pays"). A flat share has no lever, so flat-25 reads exactly 0.
///
/// - **revenue** = `capture · Δpool · horizon`, where `Δpool = mul_scale(whole_burn,
///   share(n+Δn)) − mul_scale(whole_burn, share(n))` (share gates only the fee
///   leg; emission is share-independent, so it drops out of the *delta*), and
///   `capture = reward_share_floor(Δpool, their_work, Σwork)` — the attacker's
///   served-work slice via the production distribution. They serve the `Δn` fresh
///   shards at `r = 1` (sole first-mover), grouped small to dodge the cap.
/// - **cost** = one-time stuffing weight-fees **+ the §6.2 coupled burden**: to
///   capture, the attacker must bond `ARCHIVAL_BOND_FLOOR` per fresh shard (r=1,
///   sole replica) and hold it every year. That coupling is the defense.
///
/// Attacker-favouring: min opp-rate, storage omitted, small (uncapped) attacker
/// grouping, age-0 (no incumbency). Integer through Δpool + the reward chain; f64
/// only at the reported ratio and the opp-rate boundary (DQ-2G).
/// Lag, **years**, before honest replicas respond to the stuffer's fresh r=1
/// shards (the replication-response sensitivity). NOT gating — a freeze decision
/// cannot rely on market-response speed — but reported so Stage 3 sees how much
/// of the r=1 multiplier is "market never responds" vs "fails robustly".
const A4_RESPONSE_LAG_YEARS: u64 = 2;

/// Decomposed A4 attack economics — the components the fee-floor must be sized
/// against, not the bare ratio (revenue rides fee-flow *volume*; the per-output
/// fee rides *rate*, so a floor cannot close a volume-driven gap in every regime).
#[derive(Debug, Clone, Copy, Serialize)]
pub struct A4Decomp {
    /// Δshare-attributable pool flow per year, SKL — the **volume** term (scales
    /// with the network's fee burn, which the attacker does not pay for).
    pub dpool_skl_per_year: f64,
    /// The attacker's served-work slice of that Δpool (0..1).
    pub capture_frac: f64,
    /// `Δn/(n+Δn)` — the slice a non-premium (proportional) capture would take.
    pub proportional_frac: f64,
    /// `capture_frac / proportional_frac` — the **first-mover work premium** (>1
    /// means r=1 density + honest capping let the attacker grab more than its
    /// shard share).
    pub premium: f64,
    pub revenue_skl: f64,
    /// Cost split: one-time stuffing weight-fees …
    pub fee_skl: f64,
    /// … and the §6.2 coupled bond opportunity cost over the horizon.
    pub bond_skl: f64,
    pub roi: f64,
    /// ROI once honest replicas respond (r: 1→R after [`A4_RESPONSE_LAG_YEARS`]);
    /// a first-order sensitivity, not the gate.
    pub roi_market_responds: f64,
    /// Per-output fee **multiplier** that would drive this config's ROI to 1
    /// (≈ ROI while cost is fee-dominated) — the size of the fee-floor lever *this
    /// regime* demands. Wide variation across regimes ⇒ no single floor closes all.
    pub fee_mult_to_close: f64,
}

/// Decompose one attacker configuration (§12.2 A4, DQ-2C) — the manipulation
/// premium, served-work channel. See [`A4Decomp`]; revenue is `capture · Δpool ·
/// horizon`, cost is stuffing fees + the coupled bond.
#[must_use]
// CLIPPY: too_many_arguments — the run is the eighth: the other seven are
// this arm's own operands, and the run carries the parameter sets they are
// priced under (ESR-16 completion, ruling 6).
#[allow(clippy::too_many_arguments)]
fn a4_decompose(
    whole_burn_atomic: u128,
    n: u64,
    admission_rate: PerByteRate,
    sigma_honest_milli: u64,
    candidate: &EscalationCurve,
    delta: u64,
    horizon_years: u64,
    run: &SimParams,
) -> A4Decomp {
    let n2 = n.saturating_add(delta);
    // The share-manipulation Δpool on the honest burn — production's floor on
    // the year aggregate. Only the fee leg is share-gated, so the emission leg
    // cancels in the delta. `reward_share_floor` is the production per-epoch
    // op and takes the chain's `u64`; a year's Δpool fits it in every A4 run
    // (A4 runs at the scenarios' own horizons), and the conversion is loud
    // rather than clipping if a schedule ever moves that.
    let dpool_atomic = year_share_atomic(whole_burn_atomic, candidate.share(n2))
        .saturating_sub(year_share_atomic(whole_burn_atomic, candidate.share(n)));
    let dpool_atomic = u64::try_from(dpool_atomic)
        .expect("a year's share-manipulation Δpool fits the chain's u64 budget operand");
    let dpool_skl_per_year = dpool_atomic as f64 / COIN;
    // Served-work capture of that Δpool: Δn fresh shards at r=1, grouped small.
    let capped_att = attacker_capped_work_milli(delta, A4_ATTACKER_HOLDINGS, run);
    let sigma_total = sigma_honest_milli.saturating_add(capped_att);
    let capture_frac = if sigma_total == 0 {
        0.0
    } else {
        capped_att as f64 / sigma_total as f64
    };
    let proportional_frac = if n2 == 0 {
        0.0
    } else {
        delta as f64 / n2 as f64
    };
    let premium = if proportional_frac > 0.0 {
        capture_frac / proportional_frac
    } else {
        0.0
    };
    let revenue_atomic = reward_share_floor(dpool_atomic, capped_att, sigma_total);
    let revenue_skl = (u128::from(revenue_atomic) * u128::from(horizon_years)) as f64 / COIN;

    // Cost: one-time stuffing weight-fees + the coupled bond opportunity cost.
    // The stuffer is priced against the tree the honest chain has at `n`,
    // each transaction at the depth the tree has when it is built — the
    // campaign's own outputs can carry it across a layer boundary, and the
    // integrator prices the two sides at their own depths. One-shot cost —
    // the binding figure — with the transaction count rounded once.
    let fee_skl = required_price(stuffer_campaign(
        crate::burden::honest_leaves_at_closed_shards(n),
        delta,
        admission_rate,
    ))
    .cost_atomic as f64
        / COIN;
    let bond_skl = (u128::from(run.archival().bond_floor_atomic) * u128::from(delta)) as f64 / COIN
        * A4_OPP_RATE
        * horizon_years as f64;
    let cost_skl = fee_skl + bond_skl;
    let roi = if cost_skl <= 0.0 {
        f64::INFINITY
    } else {
        revenue_skl / cost_skl
    };

    // Replication response (first-order): for the first LAG years the attacker is
    // sole server (full capture); after, honest replicas raise r to R, so the
    // attacker becomes 1-of-R and their slice of each shard's (r-independent) work
    // falls by ~R. Fraction of the r=1 revenue that survives over the horizon:
    let r = REPLICAS_PER_SHARD.max(1) as f64;
    let h = horizon_years.max(1) as f64;
    let lag = A4_RESPONSE_LAG_YEARS.min(horizon_years) as f64;
    let survive = (lag + (h - lag) / r) / h;
    let roi_market_responds = if cost_skl <= 0.0 {
        f64::INFINITY
    } else {
        revenue_skl * survive / cost_skl
    };
    // Fee multiplier to drive ROI→1: raise the fee leg until fee' + bond = revenue.
    let fee_mult_to_close = if fee_skl > 0.0 {
        ((revenue_skl - bond_skl).max(0.0)) / fee_skl
    } else {
        f64::INFINITY
    };

    A4Decomp {
        dpool_skl_per_year,
        capture_frac,
        proportional_frac,
        premium,
        revenue_skl,
        fee_skl,
        bond_skl,
        roi,
        roi_market_responds,
        fee_mult_to_close,
    }
}

/// The scalar ROI (the gate quantity) — a thin projection of [`a4_decompose`].
#[must_use]
// CLIPPY: too_many_arguments — the run is the eighth: the other seven are
// this arm's own operands, and the run carries the parameter sets they are
// priced under (ESR-16 completion, ruling 6).
#[allow(clippy::too_many_arguments)]
fn a4_stuffing_roi(
    whole_burn_atomic: u128,
    n: u64,
    admission_rate: PerByteRate,
    sigma_honest_milli: u64,
    candidate: &EscalationCurve,
    delta: u64,
    horizon_years: u64,
    run: &SimParams,
) -> f64 {
    a4_decompose(
        whole_burn_atomic,
        n,
        admission_rate,
        sigma_honest_milli,
        candidate,
        delta,
        horizon_years,
        run,
    )
    .roi
}

/// A4 verdict for one candidate: the **max attacker ROI** over years × `Δn` ×
/// horizon, reported **separately per honest-holdings environment** so the
/// escalation's own manipulation effect (at the rational small-bond equilibrium,
/// `hHold = 4`) is distinguishable from the curve-cap amplification (at the
/// pathological fully-capped `hHold = 512`, a separate concern — the cap
/// under-rewards naive big-bond archivers and inflates the stuffer's slice).
///
/// The gate binds on the **realistic** end (index 0, rational honest archivers
/// dodge the cap): `passes` = `roi_by_hholdings[0] < 1`. The capped end is
/// reported for visibility, not as the escalation's verdict.
#[derive(Debug, Clone, Serialize)]
pub struct A4CandidateResult {
    /// `None` for the flat-25 status-quo baseline.
    pub asymptote_pct: Option<f64>,
    pub knee_shards: Option<u64>,
    /// Max attacker ROI per [`A4_HONEST_HOLDINGS_BAND`] member (realistic →
    /// capped). Index 0 is the rational small-bond environment the gate binds on.
    pub roi_by_hholdings: [f64; A4_HONEST_HOLDINGS_BAND.len()],
    /// The `(n, Δn, horizon_years)` achieving the realistic-end (index 0) max.
    pub worst_at: (u64, u64, u64),
    /// Decomposition at the realistic-end worst config (the row the fee-floor and
    /// replication-response analysis reads). `None` only if no sustained year had
    /// a positive-Δpool config (e.g. flat-25, where every Δpool is 0).
    pub worst_decomp: Option<A4Decomp>,
    pub passes: bool,
}

/// A4 verdict for one scenario.
#[derive(Debug, Clone, Serialize)]
pub struct A4ScenarioResult {
    pub scenario: String,
    pub flat25: A4CandidateResult,
    pub candidates: Vec<A4CandidateResult>,
}

/// Precomputed honest `Σwork` per sustained year, one value per
/// [`A4_HONEST_HOLDINGS_BAND`] member. Built once per scenario (independent of the
/// escalation candidate) since `Σwork_honest` depends only on `n` + holdings.
struct SigmaCache {
    /// `(year, n, [Σwork per honest-holdings band member])`.
    rows: Vec<(u64, u64, [u64; A4_HONEST_HOLDINGS_BAND.len()])>,
}

impl SigmaCache {
    fn build(aggs: &[A1YearAgg], run: &SimParams) -> Self {
        let rows = aggs
            .iter()
            .filter(|a| a.year > A1_RAMP_YEARS && a.n > 0)
            .map(|a| {
                let mut sig = [0u64; A4_HONEST_HOLDINGS_BAND.len()];
                for (k, &h) in A4_HONEST_HOLDINGS_BAND.iter().enumerate() {
                    sig[k] = honest_sigma_work_milli(a.n, DQ2H_TAIL, h, run);
                }
                (a.year, a.n, sig)
            })
            .collect();
        Self { rows }
    }
}

fn a4_candidate_result(
    aggs: &[A1YearAgg],
    sigma: &SigmaCache,
    curve: &EscalationCurve,
    is_flat: bool,
    run: &SimParams,
) -> A4CandidateResult {
    let mut roi_by_hholdings = [0.0_f64; A4_HONEST_HOLDINGS_BAND.len()];
    let mut worst_at = (0u64, 0u64, 0u64);
    let mut worst_decomp: Option<A4Decomp> = None;
    for &(_year, n, ref sig) in &sigma.rows {
        let agg = aggs.iter().find(|a| a.n == n);
        let Some(agg) = agg else { continue };
        for &delta in &A4_DELTA_SWEEP {
            for &h in &A4_HORIZON_BAND {
                for k in 0..A4_HONEST_HOLDINGS_BAND.len() {
                    let roi = a4_stuffing_roi(
                        agg.whole_burn_atomic,
                        n,
                        agg.admission_rate,
                        sig[k],
                        curve,
                        delta,
                        h,
                        run,
                    );
                    if roi > roi_by_hholdings[k] {
                        roi_by_hholdings[k] = roi;
                        // Track config + decomposition at the realistic (index-0)
                        // end, the gate the fee-floor/response analysis reads.
                        if k == 0 {
                            worst_at = (n, delta, h);
                            worst_decomp = Some(a4_decompose(
                                agg.whole_burn_atomic,
                                n,
                                agg.admission_rate,
                                sig[k],
                                curve,
                                delta,
                                h,
                                run,
                            ));
                        }
                    }
                }
            }
        }
    }
    A4CandidateResult {
        asymptote_pct: if is_flat {
            None
        } else {
            Some(curve.asymptote as f64 / (SCALE as f64 / 100.0))
        },
        knee_shards: if is_flat {
            None
        } else {
            Some(curve.knee_shards)
        },
        roi_by_hholdings,
        worst_at,
        worst_decomp,
        passes: roi_by_hholdings[0] < 1.0,
    }
}

/// A4 (W9) attacker-ROI gate across the scenario set (§12.2). Served-work capture
/// with the §6.2 bond coupling; the gate is **ROI < 1 everywhere** — the
/// executable form of "stuffing it funds it".
fn a4_stuffing_report(
    out: &mut impl fmt::Write,
    folded: &[FoldedScenario],
    run: &SimParams,
) -> Result<Vec<A4ScenarioResult>, fmt::Error> {
    writeln!(
        out,
        "\nA4 — W9 output-stuffing ROI (§12.2, DQ-2C): SERVED-WORK capture (the D2 pool\n\
         is distributed by served work per bond, NOT by stake). Attacker serves the Δn\n\
         stuffed shards at r=1 and captures reward_share_floor(pool(n+Δn), their work,\n\
         Σwork) each year; cost = stuffing fees + the §6.2 coupled bond ({BOND} SKL/shard\n\
         held forever). Best over [years x Δn{DELTAS:?} x horizon{H:?}yr], shown at BOTH\n\
         honest-holdings ends: hHold={H0} (rational small bonds — the gate) and hHold={H2}\n\
         (pathological fully-capped — a curve-cap concern, not the escalation's).\n\
         Flat-25 has no share lever ⇒ 0. Attacker-favouring: min opp-rate {RATE}, storage\n\
         omitted, age-0. PASS iff realistic-end (hHold={H0}) ROI < 1 everywhere.",
        BOND = run.archival().bond_floor_atomic as f64 / COIN,
        DELTAS = A4_DELTA_SWEEP,
        H = A4_HORIZON_BAND,
        RATE = A4_OPP_RATE,
        H0 = A4_HONEST_HOLDINGS_BAND[0],
        H2 = A4_HONEST_HOLDINGS_BAND[2],
    )?;
    writeln!(
        out,
        "{:<20} {:>10} {:>14} {:>14} {:>18}",
        "scenario",
        "flat-25",
        format!("best@hHold{}", A4_HONEST_HOLDINGS_BAND[0]),
        format!("best@hHold{}", A4_HONEST_HOLDINGS_BAND[2]),
        "worst (n/Δn/H)"
    )?;

    let mut results = Vec::new();
    let mut decomp_rows: Vec<(String, A4Decomp)> = Vec::new();
    for scenario in folded {
        let aggs = scenario.native();
        let sigma = SigmaCache::build(aggs, run);
        let flat25 = a4_candidate_result(aggs, &sigma, &flat_25(run), true, run);
        let candidates: Vec<A4CandidateResult> = family(run)
            .iter()
            .map(|c| a4_candidate_result(aggs, &sigma, c, false, run))
            .collect();
        let last = A4_HONEST_HOLDINGS_BAND.len() - 1;
        // Worst candidate at the realistic (index-0) end — the gate binds here.
        let worst_real = candidates
            .iter()
            .max_by(|a, b| {
                a.roi_by_hholdings[0]
                    .partial_cmp(&b.roi_by_hholdings[0])
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned()
            .unwrap_or_else(|| flat25.clone());
        let worst_capped_roi = candidates
            .iter()
            .map(|c| c.roi_by_hholdings[last])
            .fold(0.0_f64, f64::max);
        let (wn, wd, whz) = worst_real.worst_at;
        writeln!(
            out,
            "{:<20} {:>10.4} {:>14.4} {:>14.4} {:>10}/{:>5}/{:>2}",
            trunc(&scenario.name, 20),
            flat25.roi_by_hholdings[0],
            worst_real.roi_by_hholdings[0],
            worst_capped_roi,
            wn,
            wd,
            whz,
        )?;
        if let Some(d) = worst_real.worst_decomp {
            decomp_rows.push((scenario.name.clone(), d));
        }
        results.push(A4ScenarioResult {
            scenario: scenario.name.clone(),
            flat25,
            candidates,
        });
    }
    let any_fail = results
        .iter()
        .any(|r| !r.flat25.passes || r.candidates.iter().any(|c| !c.passes));
    writeln!(
        out,
        "  -> W9 gate (realistic hHold={H0} end): {}. Flat-25 = 0 (no share lever): the\n\
         premium is purely the escalation's. A steeper share (higher asymptote /\n\
         tighter knee) lets the marginal stuffed shard's Δpool slice out-earn its\n\
         coupled bond — so the gate, not just A1, bounds escalation aggressiveness.\n\
         The hHold={H2} column is far worse but reflects a SEPARATE curve-cap\n\
         dodgeability concern (naive big-bond archivers self-capped), not D2.",
        if any_fail {
            "FAIL — rule-21 per-output fee-floor reopen (§11.3), NOT a D2 redesign (§8)"
        } else {
            "PASS"
        },
        H0 = A4_HONEST_HOLDINGS_BAND[0],
        H2 = A4_HONEST_HOLDINGS_BAND[2],
    )?;
    a4_print_decomposition(out, &decomp_rows)?;
    Ok(results)
}

/// Decompose the realistic-end worst config per scenario (the row the fee-floor
/// must be sized against). Separates **revenue** into the Δpool *flow* (rides
/// network fee-volume, which the attacker does not pay for) and the first-mover
/// *premium* (capture > proportional), and **cost** into fees vs the coupled
/// bond — then reports the fee-multiplier each regime would need to reach ROI 1.
/// The multiplier's wide spread across scenarios is the evidence that a per-
/// output fee-floor alone cannot close every regime: revenue rides volume, the
/// fee rides rate. The `ROI(respond)` column strips the r=1-forever assumption.
fn a4_print_decomposition(out: &mut impl fmt::Write, rows: &[(String, A4Decomp)]) -> fmt::Result {
    writeln!(
        out,
        "\nA4 decomposition — realistic-end (hHold=4) worst config per scenario. Size the\n\
         remedy against the DOMINANT term, not the ratio (§12.2, per the D-2 retraction):\n\
         revenue = Δpool-flow x capture; cost = fees + coupled bond. 'prem' = capture /\n\
         proportional (first-mover premium); 'fee×→1' = the per-output fee multiplier that\n\
         would drive ROI to 1 in THIS regime; 'ROI(resp)' = ROI once honest replicas answer\n\
         (r:1→{R} after {LAG}y lag; first-order, NOT gating).",
        R = REPLICAS_PER_SHARD,
        LAG = A4_RESPONSE_LAG_YEARS,
    )?;
    writeln!(
        out,
        "{:<20} {:>13} {:>7} {:>5} {:>11} {:>9} {:>7} {:>8} {:>9}",
        "scenario",
        "Δpool/yr SKL",
        "capt%",
        "prem",
        "revenue",
        "fees",
        "bond",
        "fee×→1",
        "ROI(resp)"
    )?;
    for (name, d) in rows {
        writeln!(
            out,
            "{:<20} {:>13.1} {:>6.2}% {:>5.1} {:>11.1} {:>9.1} {:>7.2} {:>8.1} {:>9.2}",
            trunc(name, 20),
            d.dpool_skl_per_year,
            d.capture_frac * 100.0,
            d.premium,
            d.revenue_skl,
            d.fee_skl,
            d.bond_skl,
            d.fee_mult_to_close,
            d.roi_market_responds,
        )?;
    }
    let (mult_lo, mult_hi) = rows
        .iter()
        .map(|(_, d)| d.fee_mult_to_close)
        .filter(|m| m.is_finite())
        .fold((f64::INFINITY, 0.0_f64), |(lo, hi), m| {
            (lo.min(m), hi.max(m))
        });
    writeln!(
        out,
        "  -> Read: prem≈{PREM:.1} at the realistic end ⇒ NO concentration premium — the attack is\n\
         pure fee-flow-volume leverage (cheap stuffing unlocks a large Δpool; the attacker\n\
         takes only their proportional slice, but the pool dwarfs the stuffing cost). The\n\
         fee-RATE cancels in fee×→1, so its {mult_lo:.1}→{mult_hi:.1}x spread is volume/share-slope\n\
         variation: one fee-floor sized for the worst regime over-charges benign traffic\n\
         ~{OVER:.0}x in the mildest — the remedy's real cost. Denominate it in WEIGHT (a\n\
         virtual-weight surcharge rides the fee market over time; an atomic constant rots)\n\
         — but weight alone can't erase the cross-regime spread. The D3 dodge is load-bearing\n\
         at the CAPPED-honest end (prem>1, ROI several x higher); its undodgeable-cap fix\n\
         prices concentration in bonded capital THERE. So the pair: fee-floor for the\n\
         fee-flow regime, D3 for the capped one.",
        OVER = mult_hi / mult_lo,
        PREM = rows.iter().map(|(_, d)| d.premium).fold(0.0_f64, f64::max),
    )?;

    Ok(())
}

/// Archiver-population sizes swept by A3 — shallow (`r` below the pre-fix
/// co-holder cliff) through deep (past it). Replication is *derived* from these
/// (`mean_replication`), so the D1 cliff is reached only where a real network
/// would reach it.
const A3_ARCHIVER_BAND: [u64; 3] = [2_000, 20_000, 60_000];

/// A3 (W-stranding) — the fraction of `budget(E)` that never mints, under **both**
/// work scorings. This is the executable evidence for the §1 Stage-0 coupling
/// claim ("D2 without D1 enlarges a pool that partly evaporates"): pre-D1 puts a
/// bulk-holder cohort at structural zero past the co-holder cliff, and a share
/// that is never claimed is *supply never created* (`ARCHIVAL_BUDGET_SCHEDULE.md`
/// §4). The claim cost is one ordinary transaction at the year's admission
/// rate ([`ordinary_tx_fee`]), priced at that year's own leaf count.
fn a3_stranding_report(
    out: &mut impl fmt::Write,
    params: &SimParams,
    baseline: &FoldedScenario,
) -> fmt::Result {
    // Sweep the CORPUS TRAJECTORY, not one year: replication is
    // `archivers · holdings / n`, so the pre-fix co-holder cliff is an EARLY-chain
    // regime (few shards, many holders ⇒ r ≫ 1000) that the corpus grows out of.
    // Showing early/mid/late is what makes the crossing legible. The header's
    // cost range is this sweep's own endpoints: a knee-band depth the baseline
    // never reaches would advertise a "late" fee the table does not contain.
    // The scenario's own years: the horizon past them is the onset table's.
    let aggs = baseline.native();
    let years: Vec<&A1YearAgg> = aggs.iter().filter(|a| a.n > 0).collect();
    if years.is_empty() {
        return Ok(());
    }
    let claim_skl = |a: &A1YearAgg| {
        required_price(ordinary_tx_fee(a.cumulative_outputs, a.admission_rate)) as f64 / COIN
    };
    let (first, last) = (years[0], years[years.len() - 1]);
    writeln!(
        out,
        "\nA3 — budget stranding (§12.2): fraction of budget(E) that NEVER MINTS.\n\
         budget is a minting ENTITLEMENT — unclaimed past MAX_CLAIM_AGE_W={CLAIM_AGE} is \"supply\n\
         never created\" (ARCHIVAL_BUDGET_SCHEDULE §4). A class claims iff its reward\n\
         covers one claim tx ({CC0:.6}..{CC1:.6} SKL early..late @ the {FLOOR}\n\
         floor, via the production predictor at each year's tree depth). PRE-D1 vs\n\
         POST-D1 scoring = the §1 Stage-0 coupling claim, measured: pre-D1 zeroes bulk\n\
         holders past the co-holder cliff (r_market > g_milli = {G}), and a\n\
         structural-zero cohort's slice never mints.",
        CC0 = claim_skl(first),
        CLAIM_AGE = params.archival().max_claim_age_w,
        CC1 = claim_skl(last),
        FLOOR = params.fee.admission_floor_label(first.admission_rate),
        G = crate::stranding::cliff_g_milli(params),
    )?;
    writeln!(
        out,
        "{:<10} {:>8} {:>8}  {:>10} {:>9}  {:>11} {:>9} {:>10}",
        "archivers",
        "mean_r",
        "n",
        "pre strand",
        "pre zero%",
        "post strand",
        "post zero%",
        "post noclm%"
    )?;
    let picks = [0usize, years.len() / 2, years.len() - 1];
    let (mut max_mean_r, mut max_pre_stranded, mut max_post_noclaim) = (0u64, 0.0_f64, 0.0_f64);
    for (label, &yi) in ["early", "mid", "late"].iter().zip(picks.iter()) {
        let a = years[yi];
        let budget_per_epoch =
            per_epoch_atomic(a1_shipped_budget_atomic(a, &flat_25(params)), params);
        let claim_cost = required_price(ordinary_tx_fee(a.cumulative_outputs, a.admission_rate));
        for &archivers in &A3_ARCHIVER_BAND {
            let pre = crate::stranding::measure(
                budget_per_epoch,
                a.n,
                archivers,
                claim_cost,
                crate::stranding::rational_claim_cadence_epochs(params),
                crate::stranding::Scoring::PreD1,
                params,
            );
            let post = crate::stranding::measure(
                budget_per_epoch,
                a.n,
                archivers,
                claim_cost,
                crate::stranding::rational_claim_cadence_epochs(params),
                crate::stranding::Scoring::PostD1,
                params,
            );
            max_mean_r = max_mean_r.max(pre.mean_r);
            max_pre_stranded = max_pre_stranded.max(pre.stranded_fraction);
            max_post_noclaim = max_post_noclaim.max(post.non_claiming_fraction);
            writeln!(
                out,
                "{:<10} {:>8} {:>8}  {:>9.2}% {:>8.1}%  {:>10.2}% {:>8.1}% {:>9.1}%  {label}",
                archivers,
                pre.mean_r,
                a.n,
                pre.stranded_fraction * 100.0,
                pre.zero_work_fraction * 100.0,
                post.stranded_fraction * 100.0,
                post.zero_work_fraction * 100.0,
                post.non_claiming_fraction * 100.0,
            )?;
        }
    }
    // The Stage-0 claim, shown rather than asserted: the smallest multiple of the
    // band's top at which the early corpus is replicated past the cliff. The
    // search ends: `early.n` is positive (the years kept have shards), every
    // archiver class holds at least one shard, so replication is
    // non-decreasing in the archiver count and grows without bound. Only
    // `u64` overflow could end the walk first, and that ends the iterator.
    let g = crate::stranding::cliff_g_milli(params);
    let early = years[0];
    let top = *A3_ARCHIVER_BAND.iter().max().expect("the band has members");
    let cliff_archivers = (1u64..)
        .map_while(|k| k.checked_mul(top))
        .find(|&a| crate::stranding::mean_replication(a, early.n) > g)
        .expect("replication grows without bound in the archiver count");
    let early_budget = per_epoch_atomic(a1_shipped_budget_atomic(early, &flat_25(params)), params);
    let early_claim = required_price(ordinary_tx_fee(
        early.cumulative_outputs,
        early.admission_rate,
    ));
    let cliff_pre = crate::stranding::measure(
        early_budget,
        early.n,
        cliff_archivers,
        early_claim,
        crate::stranding::rational_claim_cadence_epochs(params),
        crate::stranding::Scoring::PreD1,
        params,
    );
    let cliff_post = crate::stranding::measure(
        early_budget,
        early.n,
        cliff_archivers,
        early_claim,
        crate::stranding::rational_claim_cadence_epochs(params),
        crate::stranding::Scoring::PostD1,
        params,
    );
    writeln!(
        out,
        "  -> Read: on this corpus no row reaches the co-holder cliff (g_milli = {G}): the\n\
         largest mean_r in the table is {MAXR}, the largest pre-D1 stranded fraction {MAXS:.2}%.\n\
         The §1 Stage-0 claim, shown rather than asserted at {CA} archivers (mean_r {CR}, past\n\
         the cliff) on the early corpus: pre-D1 zero-work {PZ:.0}% and stranded {PS:.0}% —\n\
         EVERY class floors to zero, so the whole epoch's entitlement is supply-never-created;\n\
         post-D1 zero-work {QZ:.0}%. Replication = archivers x holdings / n, so this is an\n\
         EARLY-CHAIN regime (few shards, many holders) the corpus grows out of — and one a\n\
         large archiver population re-enters at any n. D2-without-D1 would have escalated\n\
         a pool that evaporates ENTIRELY in exactly the bootstrap window that most needs\n\
         archivers paid.\n\
         RESIDUAL = a QUANTIZATION FLOOR, not a remaining defect: D1 does not abolish\n\
         structural zeros, it SCALES the cliff with holdings to r > ~{G} x shards_held\n\
         (the micro sum must reach one milli). Unreachable for a bulk holder ({CAP} shards\n\
         ⇒ r > {CLIFF_M:.0}M); a 16-shard hobbyist still zeroes at r > ~{HOB}k — the post noclm%\n\
         column's largest value in this table is {NC:.1}%.\n\
         Sub-milli work is UNREPRESENTABLE under the frozen WORK_MILLI_SCALE, so the\n\
         honest name is a MINIMUM VIABLE HOLDING THRESHOLD, not a bug: eliminating it\n\
         would mean changing a frozen constant. The archiver's levers are holdings size\n\
         and replication depth. It is the third force in D3's holdings-size triangle.\n\
         Joint with A1: stranded budget is not burden-clearing.",
        G = g,
        MAXR = max_mean_r,
        MAXS = max_pre_stranded * 100.0,
        CA = cliff_archivers,
        CR = cliff_pre.mean_r,
        PZ = cliff_pre.zero_work_fraction * 100.0,
        PS = cliff_pre.stranded_fraction * 100.0,
        QZ = cliff_post.zero_work_fraction * 100.0,
        CAP = MAX_HOLDINGS_SHARDS,
        CLIFF_M = MAX_HOLDINGS_SHARDS as f64 * g as f64 / 1.0e6,
        HOB = 16 * g / 1_000,
        NC = max_post_noclaim * 100.0,
    )?;

    Ok(())
}

/// **OQ-4** (D3 round §12.8) — re-run the A4 gate under **R2 (plateau deleted)**.
/// Prediction: the capped column vanishes, the realistic-end numbers become the
/// only numbers, and `fee_mult_to_close` is unchanged — because reopen (c) was
/// sized against the realistic end already.
fn oq4_deletion_recheck(
    out: &mut impl fmt::Write,
    baseline: &FoldedScenario,
    run: &SimParams,
) -> fmt::Result {
    let aggs = baseline.native();
    let Some(a) = aggs.iter().rfind(|a| a.n > 0) else {
        return Ok(());
    };
    let curve = steepest(run);
    let (delta, horizon) = (10_000u64, 10u64);
    writeln!(
        out,
        "\nOQ-4 (D3 round §12.8) — A4 gate under PLATEAU DELETION (scenario {SC}, n={N},\n\
         steepest candidate, Δn={D}, H={H}y). Prediction: the capped column vanishes and\n\
         the realistic-end numbers become the only numbers.",
        SC = trunc(&baseline.name, 20),
        N = a.n,
        D = delta,
        H = horizon,
    )?;
    writeln!(
        out,
        "{:<26} {:>12} {:>14}",
        "honest regime", "ROI", "fee x -> 1"
    )?;
    for (label, sigma) in [
        (
            "kept, small bonds (h=4)",
            honest_sigma_work_milli(a.n, DQ2H_TAIL, 4, run),
        ),
        (
            "kept, capped (h=512)",
            honest_sigma_work_milli(a.n, DQ2H_TAIL, 512, run),
        ),
        (
            "DELETED (h irrelevant)",
            honest_sigma_work_milli_deleted(a.n, DQ2H_TAIL, 4, run),
        ),
    ] {
        let d = a4_decompose(
            a.whole_burn_atomic,
            a.n,
            a.admission_rate,
            sigma,
            &curve,
            delta,
            horizon,
            run,
        );
        writeln!(
            out,
            "{:<26} {:>12.4} {:>14.1}",
            label, d.roi, d.fee_mult_to_close
        )?;
    }
    writeln!(
        out,
        "  -> Read: deletion reproduces the small-bond row exactly — under R2 there is no\n\
         cap to dodge, so the honest-holdings axis stops mattering and A4 has ONE number\n\
         per regime instead of a naive/rational spread. fee_mult_to_close is unchanged\n\
         from the realistic end, so reopen (c)'s sizing evidence SURVIVES deletion\n\
         (it was sized there already). The capped row is what deletion removes: a\n\
         penalty that fell on non-optimizing honest archivers and doubled the stuffer's\n\
         relative capture."
    )?;

    Ok(())
}

/// Per-shard post-D1/D2 reward per epoch across the scenario family.
///
/// Pool = A1's flat-ledger budget (emission + fee leg); one shard's slice is
/// `1/n` at the small-bond equilibrium (work is proportional there — the A4
/// invariant). Scope: only years where the full holding is realizable
/// (`n ≥ MAX_HOLDINGS_SHARDS`), since A5 exposure sums over that many shards —
/// an early-chain year with fewer shards would pair a small-n per-shard reward
/// with 4 096 shards that do not exist.
///
/// Operand direction differs by arm:
/// - **A5** takes [`Self::max_per_epoch_skl`] (larger forfeit ⇒ stronger
///   deterrent ⇒ conservative).
/// - **TJ-4 / TJ-7** take median + max (larger flow ⇒ more profitable attack ⇒
///   max is alarm-raising; median is the representative cell).
#[derive(Debug, Clone, Copy)]
struct ShardRewardOperands {
    median_per_epoch_skl: f64,
    max_per_epoch_skl: f64,
}

/// One year in which the holdings cap bound: the epoch's pool and the two
/// counts it is divided by.
#[derive(Debug, Clone, Copy)]
struct CapBoundYear {
    pool_per_epoch_skl: f64,
    /// Closed shards at year end: the median's divisor.
    n_year_end: u64,
    /// The first count at or above the cap in the year: the maximum's
    /// divisor, since the year-end count passes over the crossing (step 0b-2).
    n_at_cap: u64,
}

impl ShardRewardOperands {
    fn over(years: impl IntoIterator<Item = CapBoundYear>) -> Self {
        let mut rewards: Vec<f64> = Vec::new();
        let mut max_per_epoch_skl = 0.0_f64;
        for y in years {
            rewards.push(y.pool_per_epoch_skl / y.n_year_end as f64);
            max_per_epoch_skl = max_per_epoch_skl.max(y.pool_per_epoch_skl / y.n_at_cap as f64);
        }
        rewards.sort_by(|a, b| a.partial_cmp(b).expect("finite rewards"));
        Self {
            median_per_epoch_skl: statistical_median(&rewards),
            max_per_epoch_skl,
        }
    }
}

fn shard_reward_operands(folded: &[FoldedScenario], run: &SimParams) -> ShardRewardOperands {
    ShardRewardOperands::over(
        folded
            .iter()
            .flat_map(FoldedScenario::native)
            .filter_map(|a| {
                Some(CapBoundYear {
                    n_at_cap: a.n_at_cap?,
                    n_year_end: a.n,
                    // The epoch's pool in atomic units; SKL is the report's unit.
                    pool_per_epoch_skl: per_epoch_atomic(
                        a1_shipped_budget_atomic(a, &flat_25(run)),
                        run,
                    ) as f64
                        / COIN,
                })
            }),
    )
}

/// Statistical median of a sorted non-empty slice: middle element for odd
/// length, mean of the two central elements for even. Empty → 0 (no qualifying
/// cells — A5/TJ arms then report a zero operand rather than panicking).
fn statistical_median(sorted: &[f64]) -> f64 {
    match sorted.len() {
        0 => 0.0,
        n if n % 2 == 1 => sorted[n / 2],
        n => 0.5 * (sorted[n / 2 - 1] + sorted[n / 2]),
    }
}

/// The corpora the OQ-2 admission probe is run against: the smallest at
/// which the holdings cap binds, where replication is deepest and the
/// year-end samples pass over it (step 0b-2), then a trajectory's `n` at its
/// first, middle and last sampled year.
#[must_use]
fn oq2_corpus_samples(traj: &BurdenTrajectory) -> Vec<u64> {
    let n_at = |i: usize| traj.years.get(i).map_or(0, |y| y.closed_shards);
    let last = traj.years.len().saturating_sub(1);
    vec![
        MAX_HOLDINGS_SHARDS as u64,
        n_at(0),
        n_at(last / 2),
        n_at(last),
    ]
}

/// `--stage2` entry: the burden trajectory across the scenario set. The
/// narration is rendered into `out`; the JSON payload is returned, and the
/// binary's `main` writes it.
pub fn run_stage2(
    out: &mut impl fmt::Write,
    params: &SimParams,
) -> Result<Stage2Report, fmt::Error> {
    if let Some(traffic) = params.traffic.report_line() {
        writeln!(out, "{traffic}")?;
    }
    // The arm first: every fee-dependent figure below is a figure under it.
    writeln!(out, "{}", params.fee.label())?;
    if let Some(preamble) = params.fee.report_preamble() {
        // The arms' prose was written when every run charged the flat fee,
        // and some of it states results. A table is computed; a paragraph
        // is not.
        writeln!(out, "{preamble}")?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "Stage-2 archival burden trajectory (§12.1 checkpoint 1)\n\
         outputs = carried txs x {OUTPUTS_PER_TX_NORMAL} (1in/2out normal traffic, drives tree depth); \
         archival bytes = Σ carried txs x archival_len(1in/2out @ depth) ({AB0}..{AB1} B/tx shallow..deep);\n\
         carried = what the producer's fill rule admits at the effective median (ESR-6), not the schedule's demand;\n\
         n = shard_of(cumulative archival bytes), W = {SHARD:.1} MB/shard (SHT-Q2)\n\
         burden = n x W x storage($/B/yr, Kryder); \
         base = {BASE:.0e} $/B/yr; funding + clearance (A1) land next\n",
        AB0 = normal_tx_archival_bytes(1),
        AB1 = normal_tx_archival_bytes(deep_chain_leaves()),
        SHARD = SHARD_BYTES / 1.0e6,
        BASE = BASE_STORAGE_FIAT_PER_BYTE_YEAR,
    )?;
    writeln!(out, "Kryder band swept (DQ-2B):")?;
    for k in KryderRate::BAND {
        writeln!(out, "  - {}", k.label())?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "{:<22} {:>6} {:>14} {:>14} {:>10} {:>16}",
        "scenario", "years", "final_outputs", "final_GB", "final_n", "final_burden$/yr@0%"
    )?;

    // One fold per scenario, out to the onset horizon. Arms that judge the
    // scenario as written read `native()`; the onset table, the envelope
    // and the admission map read the whole series.
    let folded = fold_all(params);
    let baseline = folded.first().expect("the stage-2 set has a baseline");

    let mut trajectories: Vec<BurdenTrajectory> = Vec::new();
    for scenario in &folded {
        let traj = trajectory_from(
            scenario.name.clone(),
            scenario.description.clone(),
            scenario.native_years,
            scenario.native(),
        );
        let final_burden = traj.years.last().map_or(0.0, |y| y.burden_fiat_stall);
        let final_outputs = traj.years.last().map_or(0, |y| y.cumulative_outputs);
        let final_gb = traj
            .years
            .last()
            .map_or(0.0, |y| y.cumulative_archival_bytes as f64 / 1.0e9);
        writeln!(
            out,
            "{:<22} {:>6} {:>14} {:>14.2} {:>10} {:>16.2}",
            traj.scenario,
            traj.sim_years,
            final_outputs,
            final_gb,
            traj.final_closed_shards,
            final_burden,
        )?;
        trajectories.push(traj);
    }

    writeln!(
        out,
        "\nReading: `final_n` is the D2 operand at horizon; `final_burden` is the\n\
         whole-corpus annual storage cost under the BINDING 0%/yr Kryder case.\n\
         Absolute $ is conditional on the base-price + SKL/fiat bands (N-1); the\n\
         robust signal is the burden *trajectory* vs the funding decay (A1, next)."
    )?;

    print_escalation_family(out, params)?;
    let admission = AdmissionAtShards::from_aggs(&baseline.aggs);
    print_stuffer_cost_curve(out, params, &admission)?;
    crate::miner_stuffer::print_envelope(out, params, &folded)?;
    let a1 = a1_clearance_report(out, &folded, params)?;
    // A1-T / A1-L (§12.14): A1's min hides when the failure arrives; the onset
    // table and the lever table fold the same per-year ratio.
    let a1_onset = crate::onset::onset_report(out, params, &folded)?;
    let a1_levers = crate::onset::lever_report(out, params, &folded)?;
    a3_stranding_report(out, params, baseline)?;
    crate::distribution::oq1_probe_report(out, params)?;
    // OQ-2's corpus samples are the baseline trajectory's early / mid / late
    // `n` — read off the fold, not literals, so a re-keyed unit cannot leave a
    // stale band behind.
    let oq2_n = oq2_corpus_samples(&trajectories[0]);
    crate::admission::oq2_report(out, &A3_ARCHIVER_BAND, &oq2_n, params)?;
    oq4_deletion_recheck(out, baseline, params)?;
    // A2 (W6) — now unblocked by the D3 closure. Budget from the A1-conditional
    // envelope: the strongest surviving candidate's pool at the scenario's n.
    {
        if let Some(a) = baseline.native().iter().rfind(|a| a.n > 0) {
            let best = steepest(params);
            let per_epoch = per_epoch_atomic(a1_shipped_budget_atomic(a, &best), params);
            crate::redistribution::a2_report(
                out,
                per_epoch,
                20_000,
                &format!("{} n={}", trunc(&baseline.name, 18), a.n),
                params,
            )?;
        }
    }
    {
        // What a block at the legal ceiling forfeits at a representative
        // mid-chain supply, for A6's penalty-compensation term — measured on
        // the penalty, not asserted.
        let econ = params.economic();
        let forfeit = crate::swing::forfeit_at_the_ceiling(
            params.economic().emission_curve_asymptote / 2,
            econ,
            params,
        );
        crate::swing::a6_report(out, &ESCALATION_PREVIEW_N, forfeit, &admission, params)?;
    }
    let a4 = a4_stuffing_report(out, &folded, params)?;

    // A5 / TJ-4 / TJ-7 share one per-shard post-D1/D2 reward operand family
    // (see [`shard_reward_operands`]). A5 takes the MAX (stronger forfeit ⇒
    // conservative deterrent); TJ-4/TJ-7 take MEDIAN + MAX (larger flow is
    // alarm-raising for the attacker).
    let rewards = shard_reward_operands(&folded, params);
    // A5, at the test≡job payload. The absorption DP prices the stream
    // forgone FROM the slash epoch, so it takes the per-epoch rate rather
    // than a horizon lump.
    crate::proxy::tj_shard_payload_report(
        out,
        rewards.max_per_epoch_skl,
        SKL_FIAT_PRICE_BAND[1],
        params,
    )?;
    crate::cartel::tj_inequalities_report(
        out,
        rewards.median_per_epoch_skl,
        rewards.max_per_epoch_skl,
        params,
    )?;

    // (m, n) feasibility — policy defaults live in the arm
    // (`default_sources`, `FeasibilityTargets::operative_defaults`).
    crate::mn_feasibility::mn_feasibility_report(
        out,
        &crate::mn_feasibility::default_sources(),
        crate::mn_feasibility::BOND_LIFE_EPOCHS,
        &crate::mn_feasibility::FeasibilityTargets::operative_defaults(params),
        params,
    )?;

    let report = Stage2Report {
        burden_trajectories: trajectories,
        a1_clearance: a1,
        a1_onset,
        a1_levers,
        a4_stuffing: a4,
    };
    writeln!(
        out,
        "\nStage-2 (burden trajectory + escalation family + A1 clearance + A4 W9 ROI) complete."
    )?;

    Ok(report)
}

/// The combined `--stage2` JSON payload (grows as arms land).
#[derive(Debug, Clone, Serialize)]
pub struct Stage2Report {
    pub burden_trajectories: Vec<BurdenTrajectory>,
    pub a1_clearance: Vec<A1ScenarioResult>,
    pub a1_onset: Vec<crate::onset::OnsetScenarioResult>,
    pub a1_levers: Vec<crate::onset::LeverResult>,
    pub a4_stuffing: Vec<A4ScenarioResult>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::committed_fixture::{regenerate, Output};
    use shekyl_economics::burn::{compute_burn_split, compute_burn_split_at};
    use shekyl_economics::params::mul_scale;
    use shekyl_economics::ScaledShare;

    use crate::burden::closed_shards;

    /// Extending a fold only appends years. The schedule is the block index,
    /// so year 1 of a two-year run is year 1 of a one-year run.
    #[test]
    fn the_first_year_of_a_longer_fold_is_the_shorter_fold() {
        let params = SimParams::default();
        let mut one = crate::scenarios::scenario_4_stuffing_attack(&params);
        let mut two = crate::scenarios::scenario_4_stuffing_attack(&params);
        one.sim_years = 1;
        two.sim_years = 2;
        let short = a1_year_aggs(&params, &one);
        let long = a1_year_aggs(&params, &two);
        assert_eq!(short.len(), 1);
        assert_eq!(long.len(), 2);
        let (a, b) = (&short[0], &long[0]);
        assert_eq!(a.carried_txs(), b.carried_txs());
        assert_eq!(a.demand_txs(), b.demand_txs());
        assert_eq!(a.expired_txs(), b.expired_txs());
        assert_eq!(a.n, b.n);
        assert_eq!(a.cumulative_outputs, b.cumulative_outputs);
        assert_eq!(a.cumulative_archival_bytes, b.cumulative_archival_bytes);
        assert_eq!(a.whole_fees_atomic, b.whole_fees_atomic);
        assert_eq!(a.whole_burn_atomic, b.whole_burn_atomic);
        assert_eq!(a.emission_leg_atomic, b.emission_leg_atomic);
        assert_eq!(a.total_emission_atomic, b.total_emission_atomic);
        assert_eq!(a.long_term_median, b.long_term_median);
        assert_eq!(a.last_block.fees, b.last_block.fees);
        assert_eq!(a.last_block.bodies_weight, b.last_block.bodies_weight);
        assert_eq!(a.last_block.medians, b.last_block.medians);
        assert_eq!(a.last_block.volume, b.last_block.volume);
        assert_eq!(a.last_block.sigma_scaled, b.last_block.sigma_scaled);
        assert_eq!(a.last_block.honest_tx, b.last_block.honest_tx);
    }

    #[test]
    fn trajectory_shards_are_monotone_and_final_is_max() {
        let params = SimParams::default();
        for config in all_scenarios(&params) {
            let traj = burden_trajectory(&params, &config);
            let mut prev = 0u64;
            for row in &traj.years {
                assert!(
                    row.closed_shards >= prev,
                    "shards must be monotone in {}: {} < {}",
                    traj.scenario,
                    row.closed_shards,
                    prev
                );
                // The row's `n` IS the partition of the row's bytes — no second
                // derivation can drift between the two columns.
                assert_eq!(
                    row.closed_shards,
                    closed_shards(row.cumulative_archival_bytes)
                );
                prev = row.closed_shards;
            }
            assert_eq!(traj.final_closed_shards, prev);
        }
    }

    /// The knee band by its definitions ([`KNEE_BAND`]), evaluated on the
    /// fold as it now stands: low = the baseline's closed shards at year 10,
    /// high = the largest final count over the scenarios, middle = their
    /// geometric mean. The constant is the 2026-10-01 sweep of these; the
    /// definitions are what the band means.
    fn knee_band_by_definition(params: &SimParams) -> [u64; 3] {
        let scenarios = all_scenarios(params);
        let baseline = burden_trajectory(params, &scenarios[0]);
        let low = baseline
            .years
            .iter()
            .find(|y| y.year == 10)
            .map_or(baseline.final_closed_shards, |y| y.closed_shards);
        let high = scenarios
            .iter()
            .map(|c| burden_trajectory(params, c).final_closed_shards)
            .max()
            .expect("the scenario set is not empty");
        let middle = ((low as f64) * (high as f64)).sqrt() as u64;
        [low, middle, high]
    }

    /// The shipped knee (`config/economics_params.json`) is the swept middle
    /// `KNEE_BAND[1]`, read against the band its definitions give on the
    /// current fold, under the production fee arm. Outside that band the
    /// sweep is **held, not re-pinned**, and only while the escalation is
    /// flat (`asymptote == floor`), where the knee changes nothing in
    /// consensus: a band swept now would be derived from the capacity the
    /// inherited zone and `w_ref` allow, not from demand, and it moves again
    /// at ESR-10 and at the `w_ref` ruling. Any other knee fails here, and so
    /// does an asymptote raised over an out-of-band knee. The state is
    /// printed on every run; re-deriving the band and the knee is GF-7's,
    /// after ESR-10 (`docs/FOLLOWUPS.md`), where the in-band requirement
    /// returns.
    #[test]
    fn an_out_of_band_knee_is_held_only_while_the_escalation_is_flat() {
        let cfg: serde_json::Value =
            serde_json::from_str(include_str!("../../../config/economics_params.json"))
                .expect("economics_params.json must be valid JSON");
        let shipped = cfg
            .get("shekyl_escalation_knee_n")
            .and_then(serde_json::Value::as_u64)
            .expect("shekyl_escalation_knee_n is a u64 in economics_params.json");
        assert_eq!(
            shipped, KNEE_BAND[1],
            "the hold is the 2026-10-01 sweep; a new knee is a re-pin"
        );
        let [low, middle, high] = knee_band_by_definition(&SimParams::default());
        let in_band = (low..=high).contains(&shipped);
        let reading = format!(
            "shipped knee {shipped} closed shards is {}; the band's definitions on the current \
             fold give low {low} (baseline at 10 y), middle {middle}, high {high} (largest \
             final); KNEE_BAND as swept on 2026-10-01 is {KNEE_BAND:?}. The knee is GF-7's to \
             re-derive after ESR-10 (docs/FOLLOWUPS.md).",
            if in_band { "in band" } else { "OUT-OF-BAND" }
        );
        assert!(
            low < middle && middle < high,
            "the band is ordered: {reading}"
        );
        if !in_band {
            let shipped_economics = shekyl_economics::EconomicParams::default();
            assert_eq!(
                shipped_economics.escalation_asymptote_share, shipped_economics.staker_pool_share,
                "an out-of-band knee under a live escalation: {reading}"
            );
        }
        if shipped != middle {
            // Straight to the process's stderr: the test harness captures
            // `eprintln!` from a passing test, and this must be seen on one.
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "KNEE BAND: {reading}");
        }
    }

    /// The fold's ledger is called the flat control: every candidate curve
    /// is read against a chain that destroys at the floor share. The fold
    /// advances it by production's split, which is flat only while the
    /// shipped asymptote equals the floor. When the ceremony moves the
    /// asymptote this goes red, and what must be re-read is which ledger
    /// the candidates are measured against, and the `n = 0` the engine and
    /// budget folds pass for want of a corpus.
    ///
    /// Do not loosen it to make it pass. Once the escalation is live this
    /// test has no subject: delete it, and regenerate the stage-2 fixtures
    /// with the escalation in them.
    #[test]
    fn the_shipped_split_is_flat_at_every_count() {
        let shipped = shekyl_economics::EconomicParams::default();
        assert_eq!(
            shipped.escalation_asymptote_share, shipped.staker_pool_share,
            "the shipped burn split now escalates: the stage-2 ledger is no longer a flat control"
        );
        for n in [0, 1, shipped.escalation_knee_n, u64::MAX] {
            let at_n =
                compute_burn_split_at(1_000_000_007, 500_000, ClosedShardCount::new(n), &shipped);
            let flat = compute_burn_split(
                1_000_000_007,
                500_000,
                ScaledShare::from_raw(shipped.staker_pool_share),
            );
            assert_eq!(at_n, flat, "n = {n}");
        }
    }

    #[test]
    fn a1_aggs_positive_and_emission_decays() {
        let params = SimParams::default();
        let cfg = &all_scenarios(&params)[0]; // baseline
        let aggs = a1_year_aggs(&params, cfg);
        assert!(!aggs.is_empty());
        for a in &aggs {
            assert!(a.emission_leg_atomic > 0, "emission leg positive");
            assert!(a.whole_burn_atomic > 0, "fee burn positive");
        }
        // Emission decays ×0.90/yr, so the last year's leg is below the first's.
        assert!(aggs.last().unwrap().emission_leg_atomic < aggs[0].emission_leg_atomic);
    }

    #[test]
    fn year_share_matches_mul_scale_in_u64_range() {
        // The year-aggregate share is production's `mul_scale` floor widened,
        // not a second rounding rule: wherever both are defined they agree
        // bit-for-bit, including at the u64 ceiling.
        for pool in [
            0u64,
            1,
            999_999,
            1_000_000,
            1_000_001,
            3,
            u64::MAX / 7,
            u64::MAX,
        ] {
            for share in [0u64, 1, 250_000, 333_333, 999_999, SCALE] {
                assert_eq!(
                    year_share_atomic(u128::from(pool), share),
                    u128::from(mul_scale(pool, share)),
                    "pool {pool} share {share}"
                );
            }
        }
        // And past it, the floor continues rather than clipping.
        let pool = u128::from(u64::MAX) * 3;
        assert_eq!(year_share_atomic(pool, SCALE / 2), pool / 2);
        // A year of blocks each paying half the per-block rail does not fit
        // in u64. That is why the annual sums are u128.
        let blocks = u128::from(SimParams::default().blocks_per_year());
        let year = blocks * u128::from(u64::MAX / 2);
        assert!(year > u128::from(u64::MAX));
        assert_eq!(year_share_atomic(year, SCALE), year);
    }

    #[test]
    fn a1_escalation_never_below_flat() {
        // share(n) >= FLOOR (25%) always, so any candidate's fee leg — and thus
        // its clearance ratio — is >= the flat-25 baseline's, at any price.
        let params = SimParams::default();
        for cfg in all_scenarios(&params) {
            let aggs = a1_year_aggs(&params, &cfg);
            // Binding 10% opp-cost rate, mid price.
            let flat_ratio = a1_min_clearance_ratio(
                &aggs,
                &flat_25(&SimParams::default()),
                0.10,
                0.10,
                KryderRate::Stall,
                &SimParams::default(),
            );
            for c in family(&SimParams::default()) {
                let r = a1_min_clearance_ratio(
                    &aggs,
                    &c,
                    0.10,
                    0.10,
                    KryderRate::Stall,
                    &SimParams::default(),
                );
                assert!(
                    r >= flat_ratio - 1e-6,
                    "escalation ratio {r} < flat {flat_ratio} in {}",
                    cfg.name
                );
            }
        }
    }

    #[test]
    fn stall_burden_is_the_binding_worst_case() {
        let params = SimParams::default();
        // At every sampled year, the 0%/yr band is >= the declining bands.
        for config in all_scenarios(&params) {
            for row in burden_trajectory(&params, &config).years {
                assert!(row.burden_fiat_stall >= row.burden_fiat_slowdown);
                assert!(row.burden_fiat_slowdown >= row.burden_fiat_historical);
            }
        }
    }

    /// Below the cap nothing is recorded; the first count at or above it is
    /// kept, including one a block carried past the cap; later counts do not
    /// replace it.
    #[test]
    fn the_cap_crossing_keeps_the_first_count_at_or_above_the_cap() {
        let cap = MAX_HOLDINGS_SHARDS as u64;
        let mut first = None;
        note_cap_crossing(&mut first, cap - 1);
        assert_eq!(first, None);
        note_cap_crossing(&mut first, cap + 3);
        assert_eq!(first, Some(cap + 3));
        note_cap_crossing(&mut first, cap + 90);
        assert_eq!(first, Some(cap + 3));
    }

    /// The baseline's count crosses the cap inside year 1. Year 1 records the
    /// crossing, below its year-end count; year 2 starts over, so it records
    /// a count at least year 1's year-end, not year 1's crossing.
    #[test]
    fn each_year_records_its_own_cap_crossing() {
        let params = SimParams::default();
        let mut config = all_scenarios(&params).swap_remove(0);
        config.sim_years = 2;
        let aggs = a1_year_aggs(&params, &config);
        let cap = MAX_HOLDINGS_SHARDS as u64;
        let (y1, y2) = (&aggs[0], &aggs[1]);
        let c1 = y1.n_at_cap.expect("the baseline reaches the cap in year 1");
        assert!(
            cap <= c1 && c1 < y1.n,
            "year 1: crossing {c1}, year-end {}",
            y1.n
        );
        let c2 = y2.n_at_cap.expect("the cap still binds in year 2");
        assert!(
            y1.n <= c2 && c2 <= y2.n,
            "year 2: {c2} outside {}..={}",
            y1.n,
            y2.n
        );
    }

    /// The maximum divides each year's pool by its in-year crossing count;
    /// the median by the year-end count.
    #[test]
    fn the_maximum_divides_by_the_crossing_and_the_median_by_the_year_end() {
        let ops = ShardRewardOperands::over([
            CapBoundYear {
                pool_per_epoch_skl: 100.0,
                n_year_end: 20,
                n_at_cap: 4,
            },
            CapBoundYear {
                pool_per_epoch_skl: 60.0,
                n_year_end: 10,
                n_at_cap: 10,
            },
        ]);
        // Year-end slices 5 and 6; crossing slices 25 and 6.
        assert_eq!(ops.median_per_epoch_skl, 5.5);
        assert_eq!(ops.max_per_epoch_skl, 25.0);
    }

    /// OQ-2's corpora: the cap itself, where the year-end samples pass over
    /// the crossing, then the trajectory's first, middle and last year.
    #[test]
    fn the_oq2_corpus_starts_at_the_cap_then_samples_the_trajectory() {
        let row = |year, closed_shards| BurdenYearRow {
            year,
            cumulative_outputs: 0,
            cumulative_archival_bytes: 0,
            closed_shards,
            burden_fiat_stall: 0.0,
            burden_fiat_slowdown: 0.0,
            burden_fiat_historical: 0.0,
        };
        let traj = |years: Vec<BurdenYearRow>| BurdenTrajectory {
            scenario: String::new(),
            description: String::new(),
            sim_years: years.len() as u64,
            final_closed_shards: years.last().map_or(0, |y| y.closed_shards),
            years,
        };
        let cap = MAX_HOLDINGS_SHARDS as u64;
        let five = traj((1..=5).map(|y| row(y, 10_000 * y)).collect());
        assert_eq!(oq2_corpus_samples(&five), [cap, 10_000, 30_000, 50_000]);
        assert_eq!(oq2_corpus_samples(&traj(Vec::new())), [cap, 0, 0, 0]);
    }

    #[test]
    fn a4_served_work_roi_responds_to_steepness_and_concentration() {
        // The served-work ROI must move correctly with its levers: (a) a steeper
        // escalation (higher asymptote, same knee) raises the pool the marginal
        // stuffed shard is paid from, and (b) more-concentrated (capped) honest
        // holdings shrink Σwork, enlarging the attacker's captured slice. Neither
        // may lower ROI, else the gate measures nothing.
        let params = SimParams::default();
        let aggs = a1_year_aggs(&params, &all_scenarios(&params)[0]);
        let a = aggs
            .iter()
            .find(|a| a.year > A1_RAMP_YEARS && a.n > 0)
            .unwrap();
        // Same knee, different asymptote — a controlled steepness comparison.
        let knee = crate::escalation::KNEE_BAND[1];
        let steep = EscalationCurve::on(
            &SimParams::default(),
            crate::escalation::ASYMPTOTE_BAND[2],
            knee,
        );
        let shallow = EscalationCurve::on(
            &SimParams::default(),
            crate::escalation::ASYMPTOTE_BAND[0],
            knee,
        );
        let sigma = honest_sigma_work_milli(a.n, DQ2H_TAIL, 64, &SimParams::default());
        let rate = a.admission_rate;
        let roi_steep = a4_stuffing_roi(
            a.whole_burn_atomic,
            a.n,
            rate,
            sigma,
            &steep,
            10_000,
            10,
            &SimParams::default(),
        );
        let roi_shallow = a4_stuffing_roi(
            a.whole_burn_atomic,
            a.n,
            rate,
            sigma,
            &shallow,
            10_000,
            10,
            &SimParams::default(),
        );
        assert!(
            roi_steep >= roi_shallow,
            "steeper share must not lower served-work ROI: {roi_steep} < {roi_shallow}"
        );
        // Concentrated honest holdings (512, capped) → smaller Σwork → larger slice.
        let sigma_capped = honest_sigma_work_milli(a.n, DQ2H_TAIL, 512, &SimParams::default());
        let sigma_spread = honest_sigma_work_milli(a.n, DQ2H_TAIL, 4, &SimParams::default());
        assert!(sigma_capped < sigma_spread, "capping must shrink Σwork");
        let roi_capped = a4_stuffing_roi(
            a.whole_burn_atomic,
            a.n,
            rate,
            sigma_capped,
            &steep,
            10_000,
            10,
            &SimParams::default(),
        );
        let roi_spread = a4_stuffing_roi(
            a.whole_burn_atomic,
            a.n,
            rate,
            sigma_spread,
            &steep,
            10_000,
            10,
            &SimParams::default(),
        );
        assert!(
            roi_capped >= roi_spread,
            "capped honest holdings must not lower attacker ROI: {roi_capped} < {roi_spread}"
        );
    }

    /// A fee arm of the `--stage2` report and the file that pins it.
    struct PinnedArm {
        params: fn() -> SimParams,
        fixture: &'static str,
    }

    /// `--stage2`: the production fee arm, which is the default run.
    const PRODUCTION_ARM: PinnedArm = PinnedArm {
        params: SimParams::default,
        fixture: concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/stage2_narration.txt"
        ),
    };

    /// `--stage2 --control-flat-fee`: the flat fee the §12.13–§12.14 tables
    /// were measured on.
    const FLAT_CONTROL_ARM: PinnedArm = PinnedArm {
        params: SimParams::section_12_14_control,
        fixture: concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/stage2_narration_flat_control.txt"
        ),
    };

    /// The production fee arm on the `steady` control's traffic: the
    /// regression anchor (§5.35, STD-2). It moves only when the arithmetic
    /// every arm shares does.
    const PRODUCTION_STEADY_ARM: PinnedArm = PinnedArm {
        params: || SimParams::default().on_steady(),
        fixture: concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/stage2_narration_steady.txt"
        ),
    };

    /// The flat fee arm on the `steady` control's traffic.
    const FLAT_CONTROL_STEADY_ARM: PinnedArm = PinnedArm {
        params: || SimParams::section_12_14_control().on_steady(),
        fixture: concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/stage2_narration_flat_control_steady.txt"
        ),
    };

    fn stage2_narration(arm: &PinnedArm) -> String {
        let mut narration = String::new();
        run_stage2(&mut narration, &(arm.params)()).expect("String sink is infallible");
        narration
    }

    /// The whole `--stage2` report against the committed copy
    /// (`ECONOMICS_SIM_PRODUCTION_REBASE.md` §2). The re-base changes one
    /// operand of the fold per commit; this is what says which lines of the
    /// report that commit moved, and that it moved no others. A commit that
    /// means to move a line regenerates the fixture and the diff is its
    /// evidence — so the fixture is reviewed as output, never trusted as an
    /// oracle for the line it was regenerated to match.
    ///
    /// Ignored by default: the report folds every scenario to 60 years
    /// (100–150 s per arm in release, far longer in a debug test). Run with
    /// `cargo test --release -p shekyl-economics-sim -- --ignored
    /// matches_the_committed_fixture` (both arms). The nightly
    /// `economics-sim-ignored` job runs both.
    ///
    /// The committed fixtures are generated and checked on Linux x86-64.
    /// The scenario layer calls `powf`, `exp` and `ln` (`burden.rs`,
    /// `fee_floor.rs`, `fee_ladder.rs`, `mn_feasibility.rs`), whose last
    /// bit can differ between C runtimes, and a last bit can move a printed
    /// digit. The chain quantities are integers and do not (DQ-2G).
    #[test]
    #[ignore = "full --stage2 report; ~150 s in release — run with --release --ignored; nightly economics-sim-ignored; fixture generated and checked on Linux x86-64"]
    fn stage2_narration_matches_the_committed_fixture() {
        assert_narration_matches(&PRODUCTION_ARM);
    }

    /// The control arm against its committed copy. This is the fixture that
    /// ties the re-based sim to the published tables: it is the report as it
    /// stood before the fee was rewired, plus the lines that name the arm
    /// and print its fee, and it moves only when a fold operand shared by
    /// both arms does.
    #[test]
    #[ignore = "full --stage2 report; ~100 s in release — run with --release --ignored; nightly economics-sim-ignored; fixture generated and checked on Linux x86-64"]
    fn stage2_narration_flat_control_matches_the_committed_fixture() {
        assert_narration_matches(&FLAT_CONTROL_ARM);
    }

    /// Both fee arms on the `steady` control against their committed
    /// copies: the regression anchor (§5.35, STD-2). Nightly.
    #[test]
    #[ignore = "both --stage2 reports on steady traffic; ~250 s in release — nightly economics-sim-ignored; run with --release --ignored; fixture generated and checked on Linux x86-64"]
    fn stage2_steady_narrations_match_the_committed_fixtures() {
        assert_narration_matches(&PRODUCTION_STEADY_ARM);
        assert_narration_matches(&FLAT_CONTROL_STEADY_ARM);
    }

    fn assert_narration_matches(arm: &PinnedArm) {
        crate::committed_fixture::assert_matches(
            "--stage2 narration",
            arm.fixture,
            &stage2_narration(arm),
        );
    }

    /// Regenerate the committed narrations, both fee arms on standard
    /// traffic and on the `steady` control, armed (rule 50). Ignored by
    /// default; run with `SHEKYL_PINNED_REGEN_DECISION="YYYY-MM-DD
    /// <rationale>" cargo test --release -p shekyl-economics-sim -- --ignored
    /// regen_stage2_narration_fixtures`, the date naming the
    /// `ECONOMICS_SIM_PRODUCTION_REBASE.md` entry that records what moved.
    #[test]
    #[ignore = "armed regeneration helper; writes the committed fixtures; requires SHEKYL_PINNED_REGEN_DECISION"]
    fn regen_stage2_narration_fixtures() {
        regenerate(
            "the --stage2 narrations",
            &[
                Output {
                    path: PRODUCTION_ARM.fixture,
                    build: || stage2_narration(&PRODUCTION_ARM),
                },
                Output {
                    path: FLAT_CONTROL_ARM.fixture,
                    build: || stage2_narration(&FLAT_CONTROL_ARM),
                },
                Output {
                    path: PRODUCTION_STEADY_ARM.fixture,
                    build: || stage2_narration(&PRODUCTION_STEADY_ARM),
                },
                Output {
                    path: FLAT_CONTROL_STEADY_ARM.fixture,
                    build: || stage2_narration(&FLAT_CONTROL_STEADY_ARM),
                },
            ],
        );
    }
}
