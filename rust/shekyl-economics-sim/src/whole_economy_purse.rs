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
use std::path::Path;

const YEARS: [u64; 9] = [1, 2, 5, 10, 20, 30, 60, 100, HORIZON_YEARS];
const TABLE: &str = "eup3_purse.json";

#[derive(Serialize, Deserialize)]
struct PurseRow {
    year: u64,
    emission_skl_per_epoch: f64,
    fee_pool_skl_per_epoch: f64,
    penalty_skl_per_epoch: f64,
    circulating_atomic: u64,
    archival_bytes: u64,
    bytes_by_age: [u64; 3],
    closed_shards: u64,
    closed_shards_by_age: [u64; 3],
    closed_shards_in_year: u64,
    closures_per_epoch: f64,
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

#[allow(clippy::cast_precision_loss)]
fn series(base: &SimParams, place: &Place, economy: Economy, share: &str) -> Series {
    let params = economy.params(&at_place(base, place, HONEST_SEEDS[0]), TemplateRule::Gross);
    let mut probe = EconomyProbe::new(&params, economy.stuffs());
    probe.heartbeat = Some(Heartbeat {
        label: format!("EUP-3 {} {} {share}", economy.name(), place.zone),
        started: std::time::Instant::now(),
    });
    let aggs = a1_year_aggs_probed(
        &params,
        &scenario(&params, BASELINE_STEADY_STATE),
        &mut probe,
    );
    assert_eq!(
        aggs.last().map(|a| a.year),
        Some(HORIZON_YEARS),
        "incomplete {share} {} fold at {}",
        economy.name(),
        place.zone
    );
    let mut burned = 0;
    let supplies: Vec<_> = probe
        .closed
        .iter()
        .zip(&aggs)
        .map(|(closed, agg)| {
            assert_eq!(closed.year, agg.year);
            burned += agg.whole_burn_atomic - closed.sums.staker_pool;
            net_supply(closed.generated, burned).to_raw()
        })
        .collect();
    let years = years_from(probe.closed, &aggs, &params, probe.tail);
    let mut previous = 0;
    let epoch = params.archival().settlement_epoch_blocks as f64;
    let mut snapshots = Vec::new();
    for (y, circulating_atomic) in years.iter().zip(supplies) {
        let count = closed_shards(y.archival_bytes);
        let added = count - previous;
        previous = count;
        if YEARS.contains(&y.year) {
            snapshots.push(PurseRow {
                year: y.year,
                emission_skl_per_epoch: epoch * y.staker_emission,
                fee_pool_skl_per_epoch: epoch * y.staker_pool,
                penalty_skl_per_epoch: epoch * y.staker_penalty,
                circulating_atomic,
                archival_bytes: y.archival_bytes,
                bytes_by_age: y.bytes_by_age,
                closed_shards: count,
                closed_shards_by_age: band_counts(y.bytes_by_age),
                closed_shards_in_year: added,
                closures_per_epoch: added as f64 / epochs_per_year(&params),
            });
        }
    }
    Series {
        economy: economy.name(),
        zone: place.zone.clone(),
        zone_bytes: place.zone_bytes,
        emission_share_arm: share.into(),
        snapshots,
    }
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
    }
    impl FoldProbe for Ledger {
        fn seen(&mut self, block: &BlockSeen<'_, '_>) {
            let p = block.priced;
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
    let mut ledger = Ledger::default();
    let years = a1_year_aggs_probed(&params, &scenario, &mut ledger);
    assert_eq!(years.len(), 1);
    assert_eq!(row.closed_shards_in_year, years[0].n);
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
                    assert_eq!(y.bytes_by_age.iter().sum::<u64>(), y.archival_bytes);
                    assert_eq!(y.closed_shards, closed_shards(y.archival_bytes));
                    assert_eq!(y.closed_shards_by_age, band_counts(y.bytes_by_age));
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
