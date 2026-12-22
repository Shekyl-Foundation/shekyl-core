// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The EUP-3 handoff (§6.3). Regeneration folds only the twelve approved
//! series. The staking reader consumes the committed JSON and SHA-256.

#![cfg(test)]

use super::*;
use crate::burden::closed_shards;
use crate::engine::net_supply;
use crate::proxy::epochs_per_year;
use sha2::{Digest, Sha256};
use shekyl_archival_retention::SettlementSchedule;
use std::collections::BTreeMap;
use std::path::Path;

#[path = "fixed_fees.rs"]
mod fixed_fees;

#[path = "volume_decision.rs"]
mod volume;

#[path = "zone_decision.rs"]
mod zone;

const YEARS: [u64; 9] = [1, 2, 5, 10, 20, 30, 60, 100, HORIZON_YEARS];
const TABLE: &str = "eup3_purse.json";

#[derive(Serialize, Deserialize)]
struct PurseRow {
    year: u64,
    standard_rate_atomic: u64,
    spend_layers: u8,
    emission_skl_per_epoch: f64,
    fee_pool_skl_per_epoch: f64,
    penalty_skl_per_epoch: f64,
    circulating_atomic: u64,
    archival_bytes: u64,
    bytes_by_age: [u64; 3],
    closed_shards: u64,
    closed_shards_by_age: [u64; 3],
    closed_shards_in_year: u64,
    reward_close_height: u64,
    #[serde(serialize_with = "compact_epoch_counts")]
    closed_at_least_epochs_ago: Vec<u64>,
    closures_per_epoch: f64,
}

// Keep each snapshot legible in a diff even at year 135 (over 3,500 epochs).
fn compact_epoch_counts<S: serde::Serializer>(
    counts: &[u64],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde_json::value::to_raw_value(&counts)
        .map_err(serde::ser::Error::custom)?
        .serialize(serializer)
}

#[derive(Serialize, Deserialize)]
struct Series {
    economy: String,
    zone: String,
    zone_bytes: u64,
    emission_share_arm: String,
    snapshots: Vec<PurseRow>,
}

#[derive(Serialize, Deserialize)]
struct Table {
    scenario: String,
    template_rule: String,
    economy_seed: u64,
    w_ref: u64,
    shard_length_bytes: u64,
    age_band_edges_years: [u64; 2],
    epoch_blocks: u64,
    blocks_per_year: u64,
    series: Vec<Series>,
}

/// The archive freezes at the last block of the year. Its first payout can
/// take place only at a settlement close. A year ending on a close uses it.
fn reward_close(snapshot: u64, schedule: SettlementSchedule) -> u64 {
    let epoch = schedule
        .close_due_at_height(snapshot)
        .unwrap_or_else(|| schedule.epoch_at_height(snapshot));
    schedule
        .close_height(epoch)
        .expect("the simulation horizon fits in a block height")
}

/// At payout height H, age is at least k epochs if the shard closed by
/// H − k × epoch_blocks. Count only shards in the frozen year-end archive.
pub(super) struct ClosureHistory {
    pricing: BTreeMap<u64, (u64, u8)>,
    pending: Vec<u64>,
    closed: BTreeMap<u64, u64>,
}

impl ClosureHistory {
    fn boundaries(snapshot: u64, schedule: SettlementSchedule) -> impl Iterator<Item = u64> {
        let close = reward_close(snapshot, schedule);
        let blocks = schedule.blocks().get();
        (0..=close / blocks).map(move |k| snapshot.min(close - k * blocks))
    }

    fn new(blocks_per_year: u64, schedule: SettlementSchedule) -> Self {
        let mut pending: Vec<_> = YEARS
            .into_iter()
            .flat_map(|year| Self::boundaries(year * blocks_per_year - 1, schedule))
            .collect();
        pending.sort_unstable_by(|a, b| b.cmp(a));
        pending.dedup();
        Self {
            pricing: BTreeMap::new(),
            pending,
            closed: BTreeMap::new(),
        }
    }

    pub(super) fn price(&mut self, year: u64, seen: &BlockSeen<'_, '_>, params: &SimParams) {
        if !YEARS.contains(&year) {
            return;
        }
        let at = &seen.priced.fee_point;
        let rate = params.fee.standard_rate(at);
        let layers = crate::calibration::spend_layers(crate::calibration::tree_depth_for_leaves(
            at.chain_leaves,
        ));
        let tx = &seen.priced.tx;
        assert_eq!(at.relay.quantize(tx.weight, rate), Some(tx.fee_atomic));
        assert!(self
            .pricing
            .insert(year, (rate, layers.as_proof().get()))
            .is_none());
    }

    pub(super) fn observe(&mut self, height: u64, closed: u64) {
        if self.pending.last() == Some(&height) {
            self.closed.insert(height, closed);
            self.pending.pop();
        }
    }

    fn snapshot(&self, height: u64, schedule: SettlementSchedule) -> Vec<u64> {
        Self::boundaries(height, schedule)
            .map(|h| self.closed[&h])
            .collect()
    }
}

// Attribute a shard to the band in which its closing byte fell. Rounding
// each band's own bytes independently would lose cross-boundary shards.
fn band_counts([young, middle, old]: [u64; 3]) -> [u64; 3] {
    let oldest = closed_shards(old);
    let through_middle = closed_shards(old + middle);
    let through_young = closed_shards(old + middle + young);
    [
        through_young - through_middle,
        through_middle - oldest,
        oldest,
    ]
}

fn series(base: &SimParams, place: &Place, economy: Economy, share: &str) -> Series {
    let params = economy.params(&at_place(base, place, HONEST_SEEDS[0]), TemplateRule::Gross);
    let mut probe = EconomyProbe::new(&params, economy.stuffs());
    probe.heartbeat = Some(Heartbeat {
        label: format!("EUP-3 {} {} {share}", economy.name(), place.zone),
        started: std::time::Instant::now(),
    });
    let schedule = params.archival().schedule();
    probe.closure_history = Some(ClosureHistory::new(params.blocks_per_year(), schedule));
    let config = scenario(&params, BASELINE_STEADY_STATE);
    assert_eq!(config.genesis_height_offset, 0);
    let aggs = a1_year_aggs_probed(&params, &config, &mut probe);
    assert_eq!(
        aggs.last().map(|a| a.year),
        Some(HORIZON_YEARS),
        "incomplete {share} {} fold at {}",
        economy.name(),
        place.zone
    );
    assert!(probe.closure_history.as_ref().unwrap().pending.is_empty());
    let (_, snapshots) = measurements(probe, &aggs);
    Series {
        economy: economy.name(),
        zone: place.zone.clone(),
        zone_bytes: place.zone_bytes,
        emission_share_arm: share.into(),
        snapshots,
    }
}

#[allow(clippy::cast_precision_loss)]
fn measurements(probe: EconomyProbe<'_>, aggs: &[A1YearAgg]) -> (Vec<YearFig>, Vec<PurseRow>) {
    let params = probe.params;
    let schedule = params.archival().schedule();
    let mut burned = 0;
    let supplies: Vec<_> = probe
        .closed
        .iter()
        .zip(aggs)
        .map(|(closed, agg)| {
            assert_eq!(closed.year, agg.year);
            burned += agg.whole_burn_atomic - closed.sums.staker_pool;
            net_supply(closed.generated, burned).to_raw()
        })
        .collect();
    let history = probe.closure_history.unwrap();
    let years = years_from(probe.closed, aggs, params, probe.tail);
    let mut previous = 0;
    let epoch = params.archival().settlement_epoch_blocks as f64;
    let mut snapshots = Vec::new();
    for (y, circulating_atomic) in years.iter().zip(supplies) {
        let count = closed_shards(y.archival_bytes);
        let added = count - previous;
        previous = count;
        if YEARS.contains(&y.year) {
            let year_end = y.year * params.blocks_per_year() - 1;
            snapshots.push(PurseRow {
                year: y.year,
                standard_rate_atomic: history.pricing[&y.year].0,
                spend_layers: history.pricing[&y.year].1,
                emission_skl_per_epoch: epoch * y.staker_emission,
                fee_pool_skl_per_epoch: epoch * y.staker_pool,
                penalty_skl_per_epoch: epoch * y.staker_penalty,
                circulating_atomic,
                archival_bytes: y.archival_bytes,
                bytes_by_age: y.bytes_by_age,
                closed_shards: count,
                closed_shards_by_age: band_counts(y.bytes_by_age),
                closed_shards_in_year: added,
                reward_close_height: reward_close(year_end, schedule),
                closed_at_least_epochs_ago: history.snapshot(year_end, schedule),
                closures_per_epoch: added as f64 / epochs_per_year(params),
            });
        }
    }
    (years, snapshots)
}

fn table() -> Table {
    let base = SimParams::default();
    let held = base
        .with_more(vec![
            Override::parse("economic.staker_emission_share=150000").unwrap(),
            Override::parse("economic.staker_emission_decay=1000000").unwrap(),
        ])
        .unwrap();
    let n90 = spend_zone_bytes(reference_spend_weight(&base), SPENDS[0]);
    let locations: Vec<_> = places(&base)
        .into_iter()
        .filter(|p| {
            p.w_ref == base.relay().ref_tx_weight && [n90, INHERITED_ZONE].contains(&p.zone_bytes)
        })
        .collect();
    assert_eq!(locations.len(), 2);
    let mut series_rows = Vec::new();
    for (share, arm) in [("as-built", &base), ("held-15pct", &held)] {
        // Preserve table order independently of which worker finishes first.
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for place in &locations {
                for economy in [Economy::AHonest, Economy::Decoupled, Economy::AStuffed] {
                    workers.push(scope.spawn(move || series(arm, place, economy, share)));
                }
            }
            series_rows.extend(workers.into_iter().map(|worker| worker.join().unwrap()));
        });
    }
    Table {
        scenario: BASELINE_STEADY_STATE.into(),
        template_rule: TemplateRule::Gross.name().into(),
        economy_seed: HONEST_SEEDS[0],
        w_ref: base.relay().ref_tx_weight,
        shard_length_bytes: SHARD_LENGTH.to_raw(),
        age_band_edges_years: AGE_BAND_EDGES,
        epoch_blocks: base.archival().settlement_epoch_blocks,
        blocks_per_year: base.blocks_per_year(),
        series: series_rows,
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}  {TABLE}\n", Sha256::digest(bytes))
}

#[test]
#[ignore = "regenerate the EUP-3 table from twelve full 135-year economy folds"]
fn regenerate_eup3_purse() {
    let decision = shekyl_crypto_pq::test_support::regen_decision_in_log_or_refuse(
        "EUP-3 purse",
        crate::committed_fixture::DECISION_LOG,
    );
    eprintln!("EUP-3 purse regeneration under {decision}");
    let mut bytes = serde_json::to_vec_pretty(&table()).unwrap();
    bytes.push(b'\n');
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::write(dir.join(TABLE), &bytes).unwrap();
    std::fs::write(dir.join("eup3_purse.sha256"), digest(&bytes)).unwrap();
}

#[test]
fn closure_history_includes_boundary_blocks_shared_by_snapshots() {
    // Year ends 11 and 23 settle at 12 and 24. Both read blocks 8, 4 and 0.
    let schedule =
        SettlementSchedule::new(shekyl_archival_retention::SettlementEpochBlocks::new(4).unwrap());
    assert_eq!(reward_close(12, schedule), 12);
    let mut history = ClosureHistory::new(12, schedule);
    let closes = [2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16, 22, 23];
    let mut closed = 0;
    for height in 0..=23 {
        closed += closes.iter().filter(|&&h| h == height).count() as u64;
        history.observe(height, closed);
        if height == 11 {
            assert_eq!(history.snapshot(height, schedule), [10, 7, 4, 0]);
        }
    }
    assert_eq!(history.snapshot(23, schedule), [16, 14, 14, 11, 7, 4, 0]);
    assert_eq!(history.snapshot(11, schedule), [10, 7, 4, 0]);
}

#[test]
fn age_boundaries_assign_every_closed_shard_once() {
    let w = SHARD_LENGTH.to_raw();
    assert_eq!(band_counts([1, w, w - 1]), [1, 1, 0]);
    assert_eq!(band_counts([w - 1, w - 1, 1]), [0, 1, 0]);
}

#[test]
#[allow(clippy::cast_precision_loss)]
fn first_production_year_matches_block_payments_and_circulating_supply() {
    #[derive(Default)]
    struct Ledger {
        generated: u128,
        destroyed: u128,
        income: [u128; 3],
        closed: u64,
        by_age: Vec<u64>,
        last_spend: Option<(u64, u64, u64)>,
        end_height: u64,
        epoch_blocks: u64,
    }
    impl FoldProbe for Ledger {
        fn seen(&mut self, block: &BlockSeen<'_, '_>) {
            let p = block.priced;
            self.last_spend = Some((p.fee_point.chain_leaves, p.tx.weight, p.tx.fee_atomic));
            let age = (self.end_height - block.block) / self.epoch_blocks;
            self.by_age[usize::try_from(age).unwrap()] += block.closed_shards - self.closed;
            self.closed = block.closed_shards;
            self.generated = block.already_generated;
            self.destroyed += u128::from(p.paid.burned().to_raw());
            self.income[0] += u128::from(p.paid.split.staker_emission);
            self.income[1] += u128::from(p.paid.fee_burn.staker_pool_amount);
            self.income[2] += u128::from(p.penalty_minted);
        }
    }
    let fixture: Table =
        serde_json::from_str(include_str!("../tests/fixtures/eup3_purse.json")).unwrap();
    let series = fixture
        .series
        .iter()
        .find(|s| {
            s.zone == "inherited" && s.economy == "A-honest" && s.emission_share_arm == "as-built"
        })
        .unwrap();
    let row = &series.snapshots[0];
    let base = SimParams::default();
    let place = Place {
        zone: series.zone.clone(),
        zone_bytes: INHERITED_ZONE,
        w_ref: fixture.w_ref,
    };
    let params = Economy::AHonest.params(
        &at_place(&base, &place, fixture.economy_seed),
        TemplateRule::Gross,
    );
    let mut scenario = scenario(&params, BASELINE_STEADY_STATE);
    scenario.sim_years = 1;
    let end_height = row.reward_close_height;
    let schedule = params.archival().schedule();
    assert!(schedule.close_due_at_height(end_height).is_some());
    assert!(end_height >= params.blocks_per_year() - 1);
    assert!(end_height - (params.blocks_per_year() - 1) < schedule.blocks().get());
    let epoch_blocks = params.archival().settlement_epoch_blocks;
    let mut ledger = Ledger {
        end_height,
        epoch_blocks,
        by_age: vec![0; usize::try_from(1 + end_height / epoch_blocks).unwrap()],
        ..Ledger::default()
    };
    let years = a1_year_aggs_probed(&params, &scenario, &mut ledger);
    assert_eq!(years.len(), 1);
    let (leaves, weight, fee) = ledger.last_spend.unwrap();
    let layers =
        crate::calibration::spend_layers(crate::calibration::tree_depth_for_leaves(leaves));
    assert_eq!(row.spend_layers, layers.as_proof().get());
    assert_eq!(
        params.relay().quantize(weight, row.standard_rate_atomic),
        Some(fee)
    );
    assert_eq!(row.closed_shards_in_year, years[0].n);
    let mut older = 0;
    for (count, &reported) in ledger
        .by_age
        .iter()
        .zip(&row.closed_at_least_epochs_ago)
        .rev()
    {
        older += count;
        assert_eq!(older, reported);
    }
    assert_eq!(
        u128::from(row.circulating_atomic),
        ledger.generated - ledger.destroyed
    );
    for (reported, paid) in [
        row.emission_skl_per_epoch,
        row.fee_pool_skl_per_epoch,
        row.penalty_skl_per_epoch,
    ]
    .into_iter()
    .zip(ledger.income)
    {
        let expected = skl(paid) / epochs_per_year(&params);
        assert!((expected - reported).abs() <= 4. * f64::EPSILON * expected);
    }
}

#[test]
fn committed_purse_covers_every_arm_and_conserves_the_byte_partition() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let bytes = std::fs::read(dir.join(TABLE)).unwrap();
    assert_eq!(
        digest(&bytes),
        std::fs::read_to_string(dir.join("eup3_purse.sha256")).unwrap()
    );
    let table: Table = serde_json::from_slice(&bytes).unwrap();
    let base = SimParams::default();
    assert_eq!(table.epoch_blocks, base.archival().settlement_epoch_blocks);
    assert_eq!(table.blocks_per_year, base.blocks_per_year());
    assert_eq!(table.shard_length_bytes, SHARD_LENGTH.to_raw());
    assert_eq!(table.age_band_edges_years, AGE_BAND_EDGES);
    assert_eq!(table.scenario, BASELINE_STEADY_STATE);
    assert_eq!(table.template_rule, TemplateRule::Gross.name());
    assert_eq!(table.economy_seed, HONEST_SEEDS[0]);
    assert_eq!(table.w_ref, base.relay().ref_tx_weight);
    assert_eq!(table.series.len(), 12);
    for share in ["as-built", "held-15pct"] {
        for economy in ["A-honest", "B", "A-stuffed"] {
            for zone in [
                INHERITED_ZONE,
                spend_zone_bytes(reference_spend_weight(&base), SPENDS[0]),
            ] {
                let s = table
                    .series
                    .iter()
                    .find(|s| {
                        s.zone_bytes == zone
                            && s.emission_share_arm == share
                            && s.economy == economy
                    })
                    .expect("missing purse series");
                assert_eq!(
                    s.snapshots.iter().map(|y| y.year).collect::<Vec<_>>(),
                    YEARS
                );
                let mut previous = None;
                for y in &s.snapshots {
                    assert!(y.standard_rate_atomic > 0);
                    assert_eq!(
                        crate::calibration::spend_layers(y.spend_layers)
                            .as_proof()
                            .get(),
                        y.spend_layers
                    );
                    assert_eq!(y.bytes_by_age.iter().sum::<u64>(), y.archival_bytes);
                    assert_eq!(y.closed_shards, closed_shards(y.archival_bytes));
                    assert_eq!(y.closed_shards_by_age, band_counts(y.bytes_by_age));
                    assert_eq!(y.closed_at_least_epochs_ago.first(), Some(&y.closed_shards));
                    assert!(y.closed_at_least_epochs_ago.is_sorted_by(|a, b| a >= b));
                    assert_eq!(
                        u64::try_from(y.closed_at_least_epochs_ago.len()).unwrap(),
                        1 + y.reward_close_height / table.epoch_blocks
                    );
                    assert!(y.circulating_atomic > 0);
                    let sources = [
                        y.emission_skl_per_epoch,
                        y.fee_pool_skl_per_epoch,
                        y.penalty_skl_per_epoch,
                    ];
                    assert!(sources.iter().all(|s| s.is_finite() && *s >= 0.0));
                    assert!(sources.iter().sum::<f64>() > 0.0);
                    if y.year == 1 {
                        assert_eq!(y.closed_shards_in_year, y.closed_shards);
                    }
                    if let Some((year, count)) = previous {
                        let growth = y.closed_shards - count;
                        assert!(y.closed_shards_in_year <= growth);
                        if y.year == year + 1 {
                            assert_eq!(y.closed_shards_in_year, growth);
                        }
                    }
                    previous = Some((y.year, y.closed_shards));
                    assert!(
                        (y.closures_per_epoch
                            - y.closed_shards_in_year as f64 / epochs_per_year(&base))
                        .abs()
                            < 1e-9
                    );
                }
            }
        }
    }
}
