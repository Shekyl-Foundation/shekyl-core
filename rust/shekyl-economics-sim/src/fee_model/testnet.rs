// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Alpha.13, 2026-12-20. Collection and range definitions in the economics
//! rebase record §5.42. Each quote prices the child of the named block.
use super::{base_block_reward, FeeModel, FeePoint, TxVolume};
use crate::engine::net_supply;
use shekyl_chain_rules::{medians_from, tx_volume_span};
use shekyl_economics::{
    correction_factors_at, economic_params, fee_ladder_from, relay_policy, FeeOperands,
};
use shekyl_types::BlockHeight;

#[derive(serde::Deserialize)]
struct Sample {
    height: u64,
    lt_median: u64,
    short_median: u64,
    window_tx: u64,
    generated_atomic: u64,
    burn_upper_atomic: u64,
    leaves: u64,
    layers: u8,
    neutral_atomic: u64,
    correction_micro: u64,
    replayed_standard: u64,
    served_standard: Option<u64>,
    served_high: Option<u64>,
}

#[test]
fn alpha13_standard_matches_the_daemon_and_live_quotes() {
    let rows: Vec<Sample> = serde_json::from_str(include_str!(
        "../../tests/fixtures/testnet-fees-alpha13.json"
    ))
    .unwrap();
    assert_eq!(rows.len(), 25);
    let params = economic_params();
    let relay = relay_policy();
    let mut live = Vec::new();
    for row in &rows {
        let height = row.height + 1;
        let span = tx_volume_span(BlockHeight::from_raw(height));
        let volume = TxVolume::window(row.window_tx, span.blocks);
        let median = medians_from(row.lt_median, row.short_median, params)
            .long_term_effective_median
            .to_raw();
        // Historical cumulative burn is bounded by zero and the capture
        // total. Burn percentage is monotone in net supply. Equal endpoints
        // prove the exact correction throughout that interval.
        let supply = net_supply(row.generated_atomic.into(), row.burn_upper_atomic.into());
        let factors = correction_factors_at(height, supply, volume, params);
        let gross = net_supply(row.generated_atomic.into(), 0);
        assert_eq!(
            factors,
            correction_factors_at(height, gross, volume, params),
            "block {height}"
        );
        let operands = FeeOperands {
            height,
            parent_coins_generated: row.generated_atomic,
            supply,
            tx_volume: volume,
            long_term_effective_median: median,
        };
        let daemon = fee_ladder_from(operands, params, relay).unwrap();
        let at = FeePoint {
            #[cfg(test)]
            floor: crate::fee_model::Floor::Current,
            already_generated: row.generated_atomic,
            volume,
            long_term_median: median,
            sigma_scaled: factors.emission_share,
            burn_pct_scaled: factors.burn_pct,
            chain_leaves: row.leaves,
            params,
            relay,
        };
        let rate = FeeModel::PRODUCTION_DEFAULT.standard_rate(&at);
        assert_eq!(rate, daemon.standard, "block {height}");
        assert_eq!(daemon.standard, row.replayed_standard, "block {height}");
        assert_eq!(
            base_block_reward(row.generated_atomic, params).unwrap(),
            row.neutral_atomic
        );
        assert_eq!(factors.correction.as_scaled(), row.correction_micro);
        assert_eq!(factors.release_multiplier, params.release_min);
        if row.leaves > 0 {
            assert_eq!(
                crate::calibration::tree_depth_for_leaves(row.leaves),
                row.layers
            );
        }
        if (2900..=3100).contains(&row.height) {
            let send = FeeModel::PRODUCTION_DEFAULT
                .rung_tx(super::FeePriority::Standard, &at)
                .unwrap();
            assert_eq!((send.weight, send.fee_atomic), (13_619, 1_264_007_000));
        }
        if let Some(served) = row.served_standard {
            assert_eq!(rate, served, "block {height}");
            assert_eq!(Some(daemon.high), row.served_high, "block {height}");
            live.push(row.height);
        }
    }
    assert_eq!(live, [3500, 3501, 3502, 3503]);
}
