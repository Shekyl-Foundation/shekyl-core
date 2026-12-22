// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Finding J. All flows are annual atomic sums until tabulation.
//! See VOLUME_SIGNAL_DECISION_TABLE.md.

#![cfg(test)]

use super::*;
use crate::step_response::step_scenario;
use crate::window_stuffer::holds;
use serde_json::json;

const SHARES: [u64; 3] = [1, 10, 30];
const PUBLIC: u64 = 17;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathKind {
    Honest,
    Stuffed,
    Public,
    Step,
    Cycle,
    Owner(u64, OwnFee),
}

impl PathKind {
    fn offer(self, height: u64) -> Option<OwnFee> {
        match self {
            Self::Stuffed => Some(OwnFee::RelayFloor),
            Self::Owner(share, fee) if holds(height, share) => Some(fee),
            _ => None,
        }
    }
}

#[derive(Default, Serialize)]
struct Annual {
    low: u64,
    high: u64,
    multiplier: u64,
    own: u64,
    own_fees: u128,
    pool: u128,
    penalty: u128,
    forfeited: u128,
    standard: u128,
    weight: u64,
    median: u64,
    burn_rate: u64,
    generated: u128,
    owners: [u128; SHARES.len()],
    cold_loss: f64,
}

struct Probe<'a> {
    params: &'a SimParams,
    kind: PathKind,
    years: Vec<Annual>,
    purse: Option<EconomyProbe<'a>>,
}

impl FoldProbe for Probe<'_> {
    fn own_bodies(&mut self, block: u64) -> Option<OwnFee> {
        self.kind.offer(block)
    }

    fn broadcast(&self) -> u64 {
        if self.kind == PathKind::Public {
            PUBLIC
        } else {
            0
        }
    }

    fn seen(&mut self, seen: &BlockSeen<'_, '_>) {
        if let Some(purse) = &mut self.purse {
            purse.seen(seen);
        }
        let p = seen.priced;
        let e = self.params.economic();
        let bpy = self.params.blocks_per_year();
        if seen.block.is_multiple_of(bpy) {
            self.years.push(Annual::default());
        }
        let y = self.years.last_mut().unwrap();
        let release = release_multiplier_at(seen, self.params);
        y.low += u64::from(release == e.release_min);
        y.high += u64::from(release == e.release_max);
        y.multiplier += release;
        y.burn_rate += p.burn_pct;
        y.own += p.filled.own.txs;
        y.own_fees += u128::from(p.filled.own.fees_atomic);
        y.pool += u128::from(p.paid.fee_burn.staker_pool_amount);
        y.penalty += u128::from(p.penalty_minted);
        y.forfeited += u128::from(p.filled.past_free.penalty_atomic);
        y.standard += u128::from(p.tx.fee_atomic);
        y.weight += p.filled.block_weight;
        y.median += p.medians.effective_median.to_raw();
        y.generated = seen.already_generated;
        let income = p.paid.owed.to_raw();
        for (owner, share) in y.owners.iter_mut().zip(SHARES) {
            if holds(seen.block, share) {
                *owner += u128::from(income);
            }
        }
        if let PathKind::Owner(share, _) = self.kind {
            if p.filled.own.txs > 0 {
                assert!(holds(seen.block, share));
                let listed = seen.continuation.0.listed();
                let pool: u64 = listed.iter().map(|b| b.count * b.weight).sum();
                let extra = p.filled.bodies_weight - pool;
                assert!(extra > 0);
                y.cold_loss += competing_block_loss(
                    extra,
                    share,
                    e.daa_target_seconds,
                    income - p.filled.own.fees_atomic,
                );
            }
        }
    }
}

// Incremental delay of the unseen bodies alone on the zone table's
// illustrative link. No fork replay. A lost block also loses its self-spends.
fn competing_block_loss(bytes: u64, share: u64, spacing: u64, net: u64) -> f64 {
    let delay = f64::from(u32::try_from(bytes).unwrap()) / 125_000.;
    let rivals = f64::from(u32::try_from(100 - share).unwrap()) / 100.;
    let interval = f64::from(u32::try_from(spacing).unwrap());
    -libm::expm1(-rivals * delay / interval) * skl(u128::from(net))
}

fn cases() -> Vec<(Economy, PathKind)> {
    use PathKind::*;
    let mut cases = Vec::new();
    for economy in [Economy::AHonest, Economy::Decoupled]
        .into_iter()
        .chain(C1_DESTINATIONS.map(Economy::C1))
    {
        for kind in [Honest, Stuffed, Public, Step, Cycle] {
            let arm = if economy == Economy::AHonest && kind == Stuffed {
                Economy::AStuffed
            } else {
                economy
            };
            cases.push((arm, kind));
        }
    }
    for share in SHARES {
        for fee in [OwnFee::RelayFloor, OwnFee::None] {
            cases.push((Economy::AHonest, Owner(share, fee)));
        }
    }
    cases
}

// Keep the horizon with the zone. The two intermediate points extend
// the zone comparison only, so do not project them into the tail.
pub(super) fn places_for_j(base: &SimParams) -> [(Place, u64); 5] {
    let spends = |n| spend_zone_bytes(reference_spend_weight(base), n);
    [
        ("Inherited", INHERITED_ZONE, 3000, HORIZON_YEARS),
        ("30", spends(30), 370, 30),
        ("45", spends(45), 735, 30),
        ("Ratio", rederived_pair(base).zone, 1500, HORIZON_YEARS),
        ("90", spends(90), 3000, HORIZON_YEARS),
    ]
    .map(|(label, zone_bytes, w_ref, horizon)| {
        (
            Place {
                zone: label.into(),
                zone_bytes,
                w_ref,
            },
            horizon,
        )
    })
}

#[test]
#[ignore = "one path selected by J_CELL"]
fn decision_path() {
    let index = std::env::var("J_CELL").unwrap().parse::<usize>().unwrap();
    let base = SimParams::default();
    let places = places_for_j(&base);
    let (place, horizon) = &places[index % places.len()];
    let seed = HONEST_SEEDS[index / places.len() % HONEST_SEEDS.len()];
    let (economy, kind) = cases()[index / (places.len() * HONEST_SEEDS.len())];
    let params = economy.params(&at_place(&base, place, seed), TemplateRule::Gross);
    let mut config = match kind {
        PathKind::Step => step_scenario(&params),
        PathKind::Cycle => scenario(&params, BOOM_BUST_CYCLE),
        _ => scenario(&params, BASELINE_STEADY_STATE),
    };
    config.sim_years = match kind {
        PathKind::Honest | PathKind::Stuffed => *horizon,
        _ => 30,
    };
    let bpy = params.blocks_per_year();
    let purse = (economy == Economy::AHonest
        && kind == PathKind::Honest
        && seed == HONEST_SEEDS[0])
        .then(|| {
            let mut inner = EconomyProbe::new(&params, false);
            inner.closure_history = Some(ClosureHistory::new(bpy, params.archival().schedule()));
            inner
        });
    let mut probe = Probe {
        params: &params,
        kind,
        years: Vec::new(),
        purse,
    };
    let broadcast = probe.broadcast();
    let aggs = a1_year_aggs_probed(&params, &config, &mut probe);
    assert_eq!(aggs.len() as u64, config.sim_years);
    assert_eq!(aggs.len(), probe.years.len());
    if let Some(inner) = probe.purse {
        let (_, purses) = measurements(inner, &aggs);
        for purse in purses.iter().filter(|p| matches!(p.year, 1 | 10 | 30)) {
            let handoff =
                json!({"zone":place.zone_bytes,"w_ref":place.w_ref,"arm":"honest","purse":purse});
            println!("PURSE {handoff}");
        }
    }
    let mut generated = 0;
    for (a, y) in aggs.iter().zip(probe.years) {
        let bids = &a.rungs[FeePriority::Economy];
        let users = &a.rungs[FeePriority::Standard];
        assert_eq!(bids.demand_txs, u128::from(bpy * broadcast));
        generated += a.total_emission_atomic + y.penalty;
        assert_eq!(generated, y.generated);
        let row = json!({
            "index":index,"zone":place.zone_bytes,"ref":place.w_ref,"seed":seed,
            "year":a.year,"bpy":bpy,"arm":economy.name(),"path":format!("{kind:?}"),
            "sum":y,"emission":a.total_emission_atomic,"staker":a.emission_leg_atomic,
            "withheld":a.whole_burn_atomic,"fees":a.whole_fees_atomic,
            "bytes":a.cumulative_archival_bytes,"long":a.long_term_median,
            "public":bids.carried_txs,"public_paid":bids.fees_atomic,
            "users":users.carried_txs,"demand":users.demand_txs,"queue":a.waiting_at_year_end,
            "asymptote":params.economic().emission_curve_asymptote
        });
        println!("J {row}");
    }
}

// The rails bound the pre-penalty release path. Production applies the
// weight penalty after the tail floor, so this is a reference, not a gate.
#[test]
#[ignore = "two full unpenalised emission paths for the J decision table"]
fn release_envelope() {
    let base = SimParams::default();
    let params = base.economic();
    let mut edges = [0u64; 2];
    let volumes = [
        TxVolume::ZERO,
        TxVolume::per_block(2 * params.tx_volume_baseline),
    ];
    for (volume, rail) in volumes
        .into_iter()
        .zip([params.release_min, params.release_max])
    {
        assert_eq!(
            shekyl_economics::calc_release_multiplier(
                volume,
                params.tx_volume_baseline,
                params.release_min,
                params.release_max
            ),
            rail
        );
    }
    for year in 1..=HORIZON_YEARS {
        for (amount, volume) in edges.iter_mut().zip(volumes) {
            for _ in 0..base.blocks_per_year() {
                *amount += effective_emission(*amount, volume, params).unwrap();
            }
        }
        assert!(edges[0] < edges[1]);
        let row = json!({"year":year,"generated":edges});
        println!("RAIL {row}");
    }
}

#[test]
fn public_bids_pay_only_when_listed_and_enter_the_next_window() {
    use crate::chain_cursor::{ChainCursor, ChainStep};
    let base = SimParams::default();
    for (place, _) in places_for_j(&base) {
        let mut params = at_place(&base, &place, 1);
        params.traffic = Traffic::Steady;
        let e = params.economic();
        let mut cursor = ChainCursor::default();
        let step = |height| ChainStep {
            chain_height: height,
            demand: e.tx_volume_baseline,
            leaves: 0,
            already_generated: 0,
            total_burned: 0,
            closed_shards: ClosedShardCount::new(0),
        };
        let block = cursor.price_with_extras(step(0), None, PUBLIC, &params, e);
        assert_eq!(block.filled.own.txs, 0);
        assert_eq!(
            block.filled.rungs[FeePriority::Standard].demand_txs,
            e.tx_volume_baseline
        );
        let bids = block.filled.rungs[FeePriority::Economy];
        assert_eq!(bids.demand_txs, PUBLIC);
        if place.zone_bytes == INHERITED_ZONE {
            assert_eq!(bids.carried_txs, 0);
        }
        if place.zone_bytes == spend_zone_bytes(reference_spend_weight(&base), 90) {
            assert_eq!(bids.carried_txs, PUBLIC);
        }
        let floor = params
            .fee
            .rung_tx(FeePriority::Economy, &block.fee_point)
            .unwrap();
        assert_eq!(bids.fees_atomic, bids.carried_txs * floor.fee_atomic);
        let next = cursor.price(step(1), &params, e);
        assert_eq!(next.volume.tx_count_sum(), block.filled.carried_txs());
    }
}

#[test]
fn competing_block_exposure_counts_only_other_hashrate_and_extra_bytes() {
    assert_eq!(competing_block_loss(0, 1, 120, 1_000_000_000), 0.);
    assert_eq!(competing_block_loss(125_000, 100, 120, 1_000_000_000), 0.);
    let loss = competing_block_loss(125_000, 10, 120, 1_000_000_000);
    assert!((loss - 0.00747194518086).abs() < 1e-12);
}
