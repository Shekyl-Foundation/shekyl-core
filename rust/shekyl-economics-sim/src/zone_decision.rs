// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Selected zone and fee cells. See ZONE_DECISION_TABLE.md.

#![cfg(test)]

use super::*;
use crate::fee_model::{FeeModel, StandardMultiplier};
use crate::rung_mix::RungMix;
use serde_json::json;

struct Record<'a> {
    inner: EconomyProbe<'a>,
    weights: [u64; 30],
    honest: bool,
}

impl FoldProbe for Record<'_> {
    fn own_bodies(&mut self, block: u64) -> Option<OwnFee> {
        self.inner.own_bodies(block)
    }

    fn seen(&mut self, seen: &BlockSeen<'_, '_>) {
        let i = usize::try_from(seen.block / self.inner.blocks_per_year).unwrap();
        self.weights[i] += seen.priced.filled.block_weight;
        self.inner.seen(seen);
        if self.honest
            && matches!(i, 0 | 9 | 29)
            && (seen.block + 1).is_multiple_of(self.inner.blocks_per_year)
        {
            let params = self.inner.params;
            let quotes =
                [0, params.economic().tx_volume_baseline].map(|mean| quote(params, seen, mean));
            let mut attacks = Vec::new();
            for share in [10, 30, 50] {
                let plain = campaign(params, seen, share, None);
                let floor = campaign(params, seen, share, Some(OwnFee::RelayFloor));
                let free = campaign(params, seen, share, Some(OwnFee::None));
                attacks.push(json!({"share":share,"plain":plain,"floor":floor,"free":free}));
            }
            let row = json!({"year":i+1,"quotes":quotes,"attacks":attacks});
            println!("EXTRA {row}");
        }
    }
}

#[test]
#[ignore = "one 30-year decision-table fold per ZONE_CELL"]
fn decision_cell() {
    let index = std::env::var("ZONE_CELL")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let base = SimParams::default();
    let zone = &zones(&base, &SPENDS)[index % 4];
    let w_ref = [
        1000,
        1500,
        base.relay().ref_tx_weight,
        rederived_pair(&base).w_ref,
    ][index / 4 % 4];
    let place = Place {
        zone: zone.label.clone(),
        zone_bytes: zone.bytes,
        w_ref,
    };
    let arm = ["honest", "stuffed", "bidder"][index / 16];
    let economy = if arm == "stuffed" {
        Economy::AStuffed
    } else {
        Economy::AHonest
    };
    let mut params = economy.params(
        &at_place(&base, &place, HONEST_SEEDS[0]),
        TemplateRule::Gross,
    );
    if arm == "bidder" {
        params.fee = FeeModel::Production {
            multiplier: StandardMultiplier::UNIT,
            mix: RungMix::DEFAULTED,
        };
    }
    let bpy = params.blocks_per_year();
    let mut inner = EconomyProbe::new(&params, economy.stuffs());
    inner.closure_history = Some(ClosureHistory::new(bpy, params.archival().schedule()));
    let mut record = Record {
        inner,
        honest: arm == "honest",
        weights: [0; 30],
    };
    let mut config = scenario(&params, BASELINE_STEADY_STATE);
    config.sim_years = 30;
    let aggs = a1_year_aggs_probed(&params, &config, &mut record);
    assert_eq!(aggs.len(), 30);
    let first = |n: u64| {
        aggs.iter()
            .find(|a| a.carried_txs() >= u128::from(n * bpy))
            .map(|a| a.year)
    };
    let adoption = record.inner.adoption;
    let (years, purses) = measurements(record.inner, &aggs);
    for purse in purses.iter().filter(|p| matches!(p.year, 1 | 10 | 30)) {
        let i = usize::try_from(purse.year - 1).unwrap();
        let a = &aggs[i];
        let last = &a.last_block;
        let r = &a.rungs[FeePriority::Standard];
        let row = json!({
            "zone":zone.bytes,"w_ref":w_ref,"arm":arm,"bpy":bpy,
            "max":params.economic().block_weight_max_bytes,
            "year":years[i],"purse":purse,"weight":record.weights[i],
            "emission":skl(a.total_emission_atomic),"burn":skl(a.whole_burn_atomic),
            "standard":[r.demand_txs,r.carried_txs,r.fees_atomic],
            "first":[first(crate::jg_grid::design_load_txs(&base)),first(params.economic().tx_volume_baseline)],"window":adoption,
            "generated":last.already_generated,"supply":last.supply.to_raw(),
            "sigma":last.sigma_scaled,"leaves":last.chain_leaves,
            "median":last.medians.effective_median.to_raw(),
            "volume":[last.volume.tx_count_sum(),last.volume.blocks()],
        });
        println!("ZONE {row}");
    }
}

fn quote(params: &SimParams, seen: &BlockSeen<'_, '_>, mean: u64) -> serde_json::Value {
    use crate::calibration::{spend_layers, tree_depth_for_leaves};
    use shekyl_tx_weight::{
        converge_fee_by, predict_archival_len, predict_weight, InputCount, OutputCount,
        DESIGN_LOAD_SPEND_INPUTS, DESIGN_LOAD_SPEND_OUTPUTS,
    };
    let mut at = seen.priced.fee_point;
    at.volume = TxVolume::per_block(mean);
    at.burn_pct_scaled =
        shekyl_economics::calc_burn_pct_at(at.volume, seen.priced.supply, at.params);
    let reward = effective_emission(at.already_generated, at.volume, at.params).unwrap();
    let layers = spend_layers(tree_depth_for_leaves(at.chain_leaves)).as_proof();
    let inputs = InputCount::clamped(DESIGN_LOAD_SPEND_INPUTS);
    let outputs = OutputCount::clamped(DESIGN_LOAD_SPEND_OUTPUTS);
    let bytes = |fee| predict_weight(inputs, outputs, layers, fee) as u64;
    let send = |rung, rate| {
        let one = params.fee.rung_tx(rung, &at).unwrap();
        let two = converge_fee_by(|f| Some(bytes(f)), 0, |w| at.relay.quantize(w, rate)).unwrap();
        json!({"rate":rate,"one":[one.weight,one.fee_atomic],"two":[bytes(two),two]})
    };
    json!({"reward":reward,"burn":at.burn_pct_scaled,"archive":predict_archival_len(inputs,outputs,layers),
        "floor":send(FeePriority::Economy,params.fee.admission_rate(&at).atomic()),
        "standard":send(FeePriority::Standard,params.fee.standard_rate(&at))})
}

// Start from exactly the same pool, medians, supply, tree and demand seed.
// Fill only residual free space on the coalition's blocks. Follow the same
// owners through the washout so that the revenue comparison includes lag.
fn campaign(
    params: &SimParams,
    seen: &BlockSeen<'_, '_>,
    share: u64,
    fee: Option<OwnFee>,
) -> serde_json::Value {
    use crate::{chain_cursor::ChainStep, window_stuffer::holds};
    let (cursor, mut archive, mut burned) = seen.continuation;
    let mut chain = cursor.clone();
    let economic = params.economic();
    let mut generated = seen.already_generated;
    let (mut own, mut fees, mut paid, mut income, mut withheld, mut count, mut end) =
        (0u64, 0u128, 0u128, 0u128, 0u128, 0u64, 0u64);
    for k in 0..2 * TX_VOLUME_WINDOW {
        let owner = holds(k, share);
        let offer = if owner && k < TX_VOLUME_WINDOW {
            fee
        } else {
            None
        };
        let step = ChainStep {
            chain_height: seen.block + 1 + k,
            demand: economic.tx_volume_baseline,
            leaves: archive.leaves(),
            already_generated: generated,
            total_burned: burned,
            closed_shards: ClosedShardCount::new(archive.closed_shard_count()),
        };
        let block = chain.price_with_own(step, offer, params, economic);
        if k < TX_VOLUME_WINDOW {
            count += block.filled.carried_txs();
        }
        if k == TX_VOLUME_WINDOW {
            end = block.volume.tx_count_sum();
            assert_eq!(end, count);
        }
        if owner {
            own += block.filled.own.txs;
            let cost = block.filled.own.fees_atomic;
            fees += u128::from(cost);
            withheld += u128::from(cost) * u128::from(block.burn_pct) / u128::from(SCALE);
            paid += u128::from(block.paid.owed.to_raw());
            income += u128::from(block.paid.fee_burn.miner_fee_income);
        }
        archive.add_block(block.filled.carried_txs());
        generated += u128::from(block.minted());
        burned += u128::from(block.paid.burned().to_raw());
    }
    json!({"own":own,"fees":skl(fees),"withheld":skl(withheld),"owed":skl(paid),"income":skl(income),"count":end})
}

// ICD-R1 at a candidate limit. Count on the uncapped wire shape, since
// the wallet's typed InputCount is limited by today's smaller zone.
#[test]
fn input_caps() {
    use shekyl_tx_weight::{MAX_TREE_DEPTH, MIN_NON_COINBASE_OUTPUTS, MIN_SPEND_LAYERS};
    use shekyl_wire::transaction::{weight, COINBASE_RESERVE, MAX_FCMP_INPUTS, TX_WEIGHT_LIMIT};
    for zone in zones(&SimParams::default(), &SPENDS) {
        let limit = usize::try_from(zone.bytes).unwrap() / 2 - COINBASE_RESERVE;
        let cap = (MIN_SPEND_LAYERS..=MAX_TREE_DEPTH)
            .map(|depth| {
                let layers = crate::calibration::spend_layers(depth).as_proof();
                (1..)
                    .take_while(|&n| {
                        weight::spend_weight(
                            n,
                            MIN_NON_COINBASE_OUTPUTS,
                            layers,
                            0,
                            weight::pqc_auth_weight(),
                            0,
                        ) <= limit
                    })
                    .count()
            })
            .max()
            .unwrap();
        if zone.bytes == INHERITED_ZONE {
            assert_eq!((limit, cap), (TX_WEIGHT_LIMIT, MAX_FCMP_INPUTS));
        }
        println!("CAP {} {limit} {cap}", zone.bytes);
    }
}
