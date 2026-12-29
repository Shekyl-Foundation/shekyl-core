// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Goal 6, one named history at a time. This manual instrument fixes
//! every annual purse before it starts the free-entry search.

mod observations;
mod selection;
use crate::chain_cursor::Traffic;
use crate::economy::TemplateRule;
use crate::engine::{ScenarioConfig, SimParams};
use crate::esr10::{carried_standard_fee, year_one_fee_ceiling};
use crate::eup4::FeeArm;
use crate::honest_step::{settle_up, Sample, StepRead};
use crate::market_year::{AnnualMarket, History};
use crate::scenarios::{all_scenarios, BASELINE_STEADY_STATE, STUFFING_ATTACK_BLOCKS};
use crate::stage2::{a1_year_aggs_probed, A1YearAgg, BlockSeen, FoldEdge, FoldProbe};
use crate::step_response::{step_scenario, TRACE_AFTER};
use crate::whole_economy::{adversaries, slow_adoption, Adversaries, Snapshot, HORIZON_YEARS};
use selection::PlacementScope;
use serde::Serialize;
use shekyl_economics::params::TX_VOLUME_WINDOW;
use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

pub(crate) fn select(
    mut params: SimParams,
    args: &[String],
) -> Result<(SimParams, ScenarioConfig, PlacementScope), String> {
    let mut name = None;
    for arg in args {
        match arg.as_str() {
            "--goal6" | "--control-steady-traffic" | "--control-flat-fee" => (),
            "--miner-net" => params.economy.template = TemplateRule::MinerNet,
            _ if arg.starts_with("--placement") => continue,
            _ => {
                let Some(value) = arg.strip_prefix("--scenario=") else {
                    return Err(format!("unexpected Goal 6 argument {arg}"));
                };
                if name.replace(value).is_some() {
                    return Err("Goal 6 takes one scenario per run".into());
                }
            }
        }
    }
    let name = name.unwrap_or(BASELINE_STEADY_STATE);
    let mut scenario = all_scenarios(&params)
        .into_iter()
        .chain([slow_adoption(&params), step_scenario(&params)])
        .find(|s| s.name == name)
        .ok_or_else(|| format!("unknown Goal 6 scenario {name}"))?;
    scenario.sim_years = HORIZON_YEARS;
    Ok((params, scenario, PlacementScope::parse(args)?))
}

/// Annual budget inputs stay unset until the two derivations are ruled.
/// No sweep value supplies a default for either input.
#[derive(Default, Serialize)]
pub(crate) struct BudgetTargets {
    security_budget_target_atomic_per_year: Option<u128>,
    storage_budget_target_atomic_per_year: Option<u128>,
}

#[derive(Serialize)]
pub(crate) struct Report {
    scenario: String,
    genesis_height_offset: u64,
    fee_arm: &'static str,
    template: &'static str,
    traffic: &'static str,
    traffic_seed: Option<u64>,
    #[serde(flatten)]
    targets: BudgetTargets,
    standard_send_limit_atomic: u64,
    horizon_years: u64,
    last_valid_year: u64,
    incomplete_horizon: bool,
    stop: Option<Stop>,
    market_unavailable: Option<&'static str>,
    #[serde(skip_serializing_if = "PlacementScope::full")]
    placement_scope: PlacementScope,
    placement: Option<shekyl_staking_sim::placement::Placement>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    market_observations: Vec<observations::Summary>,
    years: Vec<Year>,
}

#[derive(Serialize)]
struct Stop {
    reason: FoldEdge,
    first_invalid_block: u64,
}

#[derive(Serialize)]
struct Year {
    year: u64,
    circulating_atomic: u64,
    archival_bytes: u64,
    miner_income_atomic: u128,
    staker_income_atomic: u128,
    miner_share_of_payout: Option<f64>,
    staker_share_of_payout: Option<f64>,
    service: Service,
    market: Option<AnnualMarket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    historical_a3: Option<observations::Historical>,
    #[serde(skip)]
    stuffing_site: Option<observations::Site>,
    release_recovery: Vec<Recovery>,
    incentives: Adversaries,
}

#[derive(Serialize)]
struct Service {
    opening_queue: u64,
    offered: u128,
    carried: u128,
    expired: u128,
    evicted: u128,
    refused: u128,
    closing_queue: u64,
    standard_mean_carried_fee_atomic: Option<u64>,
    standard_mean_carried_fee_over_limit: Option<f64>,
    standard_close_weight_bytes: u64,
    standard_close_fee_atomic: u64,
}

impl Service {
    fn read(a: &A1YearAgg, opening_queue: u64, totals: &Totals, limit: u64) -> Self {
        let offered = a.demand_txs();
        let carried = a.carried_txs();
        assert_eq!(
            u128::from(opening_queue) + offered,
            carried + a.dropped_txs() + u128::from(a.waiting_at_year_end)
        );
        let fee = carried_standard_fee(a);
        Self {
            opening_queue,
            offered,
            carried,
            expired: a.expired_txs(),
            evicted: a.evicted_txs(),
            refused: a.refused_txs(),
            closing_queue: a.waiting_at_year_end,
            standard_mean_carried_fee_atomic: fee,
            standard_mean_carried_fee_over_limit: fee.map(|v| v as f64 / limit as f64),
            standard_close_weight_bytes: totals.weight,
            standard_close_fee_atomic: totals.fee,
        }
    }
}

#[derive(Serialize)]
struct Recovery {
    edge_block: u64,
    demand_before: u64,
    demand_after: u64,
    release_multiplier: StepRead,
}

#[derive(Default)]
struct Totals {
    miner: u128,
    staker: u128,
    destroyed: u128,
    redirected: u128,
    circulating: u64,
    weight: u64,
    fee: u64,
    recovery: Vec<Recovery>,
}

struct Probe<'p> {
    params: &'p SimParams,
    markets: History<'p>,
    snapshots: Vec<Snapshot>,
    totals: Totals,
    completed: Vec<Totals>,
    edges: VecDeque<(u64, u64, u64)>,
    samples: BTreeMap<u64, Sample>,
    stop: Option<Stop>,
}

impl<'p> Probe<'p> {
    fn new(params: &'p SimParams, config: &ScenarioConfig) -> Self {
        let blocks = params.blocks_per_year();
        let demand = |block| (config.volume.get_volume)(block, blocks);
        // Schedules change at year boundaries, except the one-month padding run.
        let mut boundaries: Vec<_> = (1..config.sim_years).map(|year| year * blocks).collect();
        if config.name == crate::scenarios::STUFFING_ATTACK {
            boundaries.push(STUFFING_ATTACK_BLOCKS);
            boundaries.sort_unstable();
        }
        let edges = boundaries
            .into_iter()
            .filter_map(|edge| {
                let before = demand(edge - 1);
                let after = demand(edge);
                (before != after).then_some((edge, before, after))
            })
            .collect();
        Self {
            params,
            markets: History::new(params),
            snapshots: Vec::new(),
            totals: Totals::default(),
            completed: Vec::new(),
            edges,
            samples: BTreeMap::new(),
            stop: None,
        }
    }

    fn trace(&mut self, seen: &BlockSeen<'_, '_>) {
        let Some(&(edge, before, after)) = self.edges.front() else {
            return;
        };
        if edge < TX_VOLUME_WINDOW || seen.block < edge - TX_VOLUME_WINDOW {
            return;
        }
        self.samples
            .insert(seen.block, Sample::at(seen, self.params));
        if seen.block + 1 == edge + TRACE_AFTER {
            self.totals.recovery.push(Recovery {
                edge_block: edge,
                demand_before: before,
                demand_after: after,
                release_multiplier: settle_up(&self.samples, edge),
            });
            self.samples.clear();
            self.edges.pop_front();
        }
    }
}

impl FoldProbe for Probe<'_> {
    fn stops_at_edges(&self) -> bool {
        true
    }

    fn stopped(&mut self, reason: FoldEdge, block: u64, _: u64) {
        self.stop = Some(Stop {
            reason,
            first_invalid_block: block,
        });
    }

    fn seen(&mut self, seen: &BlockSeen<'_, '_>) {
        let blocks = self.params.blocks_per_year();
        if seen.block.is_multiple_of(blocks) {
            self.snapshots
                .push(Snapshot::at(seen.block / blocks + 1, seen, self.params));
        }
        self.trace(seen);
        self.markets.seen(seen);
        let p = seen.priced;
        let t = &mut self.totals;
        t.miner += u128::from(p.paid.owed.to_raw());
        t.destroyed += u128::from(p.paid.burned().to_raw());
        t.redirected += u128::from(p.penalty_minted);
        t.staker += u128::from(p.paid.split.staker_emission)
            + u128::from(p.paid.fee_burn.staker_pool_amount)
            + u128::from(p.penalty_minted);
        if (seen.block + 1).is_multiple_of(blocks) {
            t.circulating = crate::engine::net_supply(seen.already_generated, seen.burned).to_raw();
            t.weight = p.tx.weight;
            t.fee = p.tx.fee_atomic;
            self.completed.push(std::mem::take(t));
        }
    }
}

pub(crate) fn run(
    params: &SimParams,
    scenario: &ScenarioConfig,
    targets: BudgetTargets,
    scope: PlacementScope,
) -> Result<(Report, String), String> {
    let started = Instant::now();
    let mut report = fold(params, scenario, targets, &scope);
    let fold_time = started.elapsed();
    let pricing = Instant::now();
    if report.market_unavailable.is_none() {
        AnnualMarket::price_history(
            report
                .years
                .iter_mut()
                .filter_map(|y| y.market.as_mut())
                .collect(),
        )?;
    }
    let pricing_time = pricing.elapsed();
    let placement = Instant::now();
    if report.market_unavailable.is_none() {
        report.placement = scope.place(
            report.years.iter().filter_map(|y| y.market.as_ref()),
            params,
            &mut report.market_observations,
        )?;
    }
    for observation in &mut report.market_observations {
        observation.read_stuffing(&report.years, params);
    }
    report.placement_scope = scope;
    let timing = format!(
        "fold and yearly measures {:.3}s, market pricing {:.3}s, placement {:.3}s, through year {}",
        fold_time.as_secs_f64(),
        pricing_time.as_secs_f64(),
        placement.elapsed().as_secs_f64(),
        report.last_valid_year
    );
    Ok((report, timing))
}

fn fold(
    params: &SimParams,
    scenario: &ScenarioConfig,
    targets: BudgetTargets,
    scope: &PlacementScope,
) -> Report {
    let mut probe = Probe::new(params, scenario);
    let aggs = a1_year_aggs_probed(params, scenario, &mut probe);
    let flat = params.fee.flat_per_tx_atomic().is_some();
    let last_valid_year = aggs.last().map_or(0, |a| a.year);
    let incomplete_horizon = last_valid_year < scenario.sim_years;
    assert_eq!(incomplete_horizon, probe.stop.is_some());
    assert_eq!(probe.completed.len(), aggs.len());
    assert_eq!(probe.markets.years.len(), if flat { 0 } else { aggs.len() });
    // A partial final year can have a first-block snapshot but no annual purse.
    let attacks = adversaries(&probe.snapshots[..aggs.len()], &aggs, params);
    let mut markets = probe.markets.years.into_iter().map(AnnualMarket::new);
    let limit = year_one_fee_ceiling();
    let mut opening = 0;
    let mut previous_shards = 0;
    let mut years = Vec::with_capacity(aggs.len());
    for ((a, totals), incentives) in aggs.iter().zip(probe.completed).zip(attacks) {
        assert_eq!(incentives.year, a.year);
        let payout = totals.miner + totals.staker;
        assert_eq!(
            payout + totals.destroyed,
            a.total_emission_atomic + totals.redirected + a.whole_fees_atomic
        );
        let share = |leg: u128| (payout > 0).then(|| leg as f64 / payout as f64);
        let service = Service::read(a, opening, &totals, limit);
        opening = service.closing_queue;
        let market = markets.next();
        if let Some(m) = &market {
            assert_eq!(m.input.snapshot.year, a.year);
            assert_eq!(u128::from(m.input.purse_atomic), totals.staker);
        }
        years.push(Year {
            year: a.year,
            circulating_atomic: totals.circulating,
            archival_bytes: a.cumulative_archival_bytes,
            miner_income_atomic: totals.miner,
            staker_income_atomic: totals.staker,
            miner_share_of_payout: share(totals.miner),
            staker_share_of_payout: share(totals.staker),
            service,
            stuffing_site: observations::Site::price(a, previous_shards, params, scope),
            historical_a3: (market.is_some() && !flat && scope.includes_year(a.year))
                .then(|| observations::Historical::read(a, params)),
            market,
            release_recovery: totals.recovery,
            incentives,
        });
        previous_shards = a.n;
    }
    assert_eq!(years.len(), aggs.len());
    let (traffic, traffic_seed) = match params.traffic {
        Traffic::Steady => ("steady", None),
        Traffic::Variable(seed) => ("standard", Some(seed)),
    };
    Report {
        scenario: scenario.name.clone(),
        genesis_height_offset: scenario.genesis_height_offset,
        fee_arm: if flat {
            FeeArm::FlatControl
        } else {
            FeeArm::Production
        }
        .name(),
        template: params.economy.template.name(),
        traffic,
        traffic_seed,
        targets,
        standard_send_limit_atomic: limit,
        horizon_years: scenario.sim_years,
        last_valid_year,
        incomplete_horizon,
        stop: probe.stop,
        market_unavailable: flat.then_some("flat ordinary fee supplies no Standard persona quote"),
        placement_scope: PlacementScope::default(),
        placement: None,
        market_observations: Vec::new(),
        years,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::Override;
    use crate::scenarios::{BOOM_BUST_CYCLE, STUFFING_ATTACK, SUSTAINED_GROWTH};

    #[test]
    fn every_schedule_uses_the_horizon_and_only_the_requested_arm() {
        let base = SimParams::default();
        let (default, schedule, scope) = select(base.clone(), &["--goal6".into()]).unwrap();
        assert!(scope.full());
        assert_eq!(schedule.name, BASELINE_STEADY_STATE);
        assert_eq!(default.economy.template, TemplateRule::Gross);
        for name in crate::esr10::every_scenario(&base).into_iter().chain([
            crate::whole_economy::SLOW_ADOPTION.into(),
            crate::step_response::STEP.into(),
        ]) {
            let (net, s, _) = select(
                base.clone(),
                &[
                    "--goal6".into(),
                    format!("--scenario={name}"),
                    "--miner-net".into(),
                ],
            )
            .unwrap();
            assert_eq!(s.name, name);
            assert_eq!(s.sim_years, HORIZON_YEARS);
            assert_eq!(net.economy.template, TemplateRule::MinerNet);
        }
        for other in ["--scenario=unknown", "--gate7", "--set", "--seed-spread"] {
            assert!(select(base.clone(), &["--goal6".into(), other.into()]).is_err());
        }
        let scenario = format!("--scenario={SUSTAINED_GROWTH}");
        assert!(select(base, &[scenario.clone(), scenario]).is_err());
    }

    #[test]
    fn recovery_covers_both_directions_and_the_intra_year_padding_edge() {
        let params = SimParams::default();
        let edges = |name| {
            let (_, scenario, _) = select(params.clone(), &[format!("--scenario={name}")]).unwrap();
            Probe::new(&params, &scenario).edges
        };
        assert_eq!(edges(BOOM_BUST_CYCLE).len() as u64, HORIZON_YEARS - 1);
        let step = edges(crate::step_response::STEP);
        assert_eq!(step.len(), 2);
        assert!(step[0].1 < step[0].2 && step[1].1 > step[1].2);
        let padding = edges(STUFFING_ATTACK);
        assert_eq!(padding.len(), 1);
        assert_eq!(padding[0].0, STUFFING_ATTACK_BLOCKS);
    }

    #[test]
    fn short_years_match_the_existing_ledger_and_carried_fee_readers() {
        // Two hours per block keeps three years short but still leaves
        // room for the complete rolling windows on both sides of a step.
        let params =
            SimParams::with_overrides(vec![
                Override::parse("economic.daa_target_seconds=7200").unwrap()
            ])
            .unwrap();
        let mut scenario = step_scenario(&params);
        scenario.sim_years = 3;
        let report = fold(
            &params,
            &scenario,
            BudgetTargets::default(),
            &PlacementScope::default(),
        );
        let mut reader = crate::eup4::YearReader::new(&params, &scenario);
        let plain = a1_year_aggs_probed(&params, &scenario, &mut reader);
        assert_eq!(report.years.len(), 3);
        // Even when only the later reading is selected, retain the
        // stuffing-year price. No extra placement is needed to get it.
        let later = PlacementScope::parse(&["--placement-year=10".into()]).unwrap();
        let off = PlacementScope::parse(&["--placement=off".into()]).unwrap();
        let site = observations::Site::price(&plain[0], 0, &params, &later).unwrap();
        let price = serde_json::to_value(site).unwrap();
        let (relay, current, enforced) =
            crate::miner_stuffer::envelope_at(&plain[0].last_block, &params).stuffing_costs();
        assert_eq!(price["price_height"], plain[0].last_block.chain_height);
        assert_eq!(price["honest_closures"], plain[0].n);
        assert_eq!(price["relay_atomic"], serde_json::to_value(relay).unwrap());
        assert_eq!(
            price["miner_unenforced"],
            serde_json::to_value(current).unwrap()
        );
        assert_eq!(
            price["miner_enforced"],
            serde_json::to_value(enforced).unwrap()
        );
        assert!(observations::Site::price(&plain[0], 0, &params, &off).is_none());
        assert!(report.years[1].stuffing_site.is_none());
        assert_eq!(report.last_valid_year, 3);
        assert!(!report.incomplete_horizon);
        assert!(report.stop.is_none());
        assert!(report
            .targets
            .security_budget_target_atomic_per_year
            .is_none());
        assert!(report
            .targets
            .storage_budget_target_atomic_per_year
            .is_none());
        let mut opening = 0;
        for (i, y) in report.years.iter().enumerate() {
            let a = &plain[i];
            let s = &y.service;
            assert_eq!(y.year, a.year);
            assert_eq!(y.incentives.year, a.year);
            assert_eq!(y.miner_income_atomic, reader.years[i].miner_owed_atomic);
            assert_eq!(
                y.staker_income_atomic,
                u128::from(y.market.as_ref().unwrap().input.purse_atomic)
            );
            assert_eq!(s.offered, a.demand_txs());
            assert_eq!(s.carried, a.carried_txs());
            assert_eq!(s.opening_queue, opening);
            assert_eq!(s.closing_queue, a.waiting_at_year_end);
            opening = s.closing_queue;
            assert_eq!(
                s.standard_mean_carried_fee_atomic,
                crate::esr10::year_one_standard_fee(&plain[i..])
            );
            assert!(s.standard_close_weight_bytes > 0);
            assert_eq!(y.release_recovery.len(), usize::from(i > 0));
        }
    }

    #[test]
    fn a_supply_break_on_the_final_block_excludes_the_partial_year() {
        let mut params = SimParams::with_overrides(vec![
            Override::parse("economic.daa_target_seconds=86400").unwrap(),
            Override::parse("economic.emission_curve_asymptote=1000000000000000").unwrap(),
        ])
        .unwrap()
        .on_steady();
        // The penultimate send first raises the volume window off zero.
        // On the smaller curve the next fee burns through all issued coins,
        // with no successor block to catch the closing deficit.
        params.fee = crate::fee_model::FeeModel::FlatControl {
            per_tx_atomic: 1_000_000_000_000_000_000,
            admission_rate: crate::fee_model::SECTION_12_13_ADMISSION_RATE,
        };
        let mut scenario = crate::scenarios::scenario_1_baseline(&params);
        scenario.sim_years = 2;
        let end = scenario.sim_years * params.blocks_per_year() - 1;
        scenario.volume.get_volume = Box::new(move |block, _| u64::from(block >= end - 1));
        let report = fold(
            &params,
            &scenario,
            BudgetTargets::default(),
            &PlacementScope::default(),
        );
        assert!(report.incomplete_horizon);
        assert_eq!(report.last_valid_year, 1);
        assert_eq!(report.years.len(), 1);
        let s = &report.years[0].service;
        assert_eq!(s.standard_mean_carried_fee_atomic, None);
        assert_eq!(s.standard_mean_carried_fee_over_limit, None);
        let stop = report.stop.unwrap();
        assert_eq!(stop.reason, FoldEdge::SupplyBreak);
        assert_eq!(stop.first_invalid_block, end);
    }

    #[test]
    fn flat_arm_distinguishes_no_market_quote_from_zero_holders() {
        let mut params =
            SimParams::with_overrides(vec![
                Override::parse("economic.daa_target_seconds=86400").unwrap()
            ])
            .unwrap();
        params.fee = SimParams::section_12_14_control().fee;
        let mut scenario = crate::scenarios::scenario_1_baseline(&params);
        scenario.sim_years = 1;
        let report = fold(
            &params,
            &scenario,
            BudgetTargets::default(),
            &PlacementScope::default(),
        );
        assert!(report.market_unavailable.is_some());
        let y = &report.years[0];
        assert!(y.market.is_none());
        assert_eq!(
            y.service.standard_mean_carried_fee_atomic,
            params.fee.flat_per_tx_atomic()
        );
        assert!(y.staker_income_atomic > 0);
        assert!(y.incentives.shard_advance_cost > 0.0);
    }
}
