// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause
//! Fee and burn amounts at the tail supply, with the constant-fee control.
use std::fmt;

use shekyl_economics::{burn::calc_burn_pct, params::SCALE, TxVolume};

use crate::burden::COIN as ATOMIC;
use crate::engine::SimParams;
use crate::escalation::floor_share;
use crate::scenarios::SCENARIO_9_TAIL_TX_PER_BLOCK;

/// SKL per atomic, the reporting conversion. The integer is `burden::COIN`.
const COIN: f64 = ATOMIC as f64;
pub(crate) fn fee_era_burn_pct(params: &SimParams, tx_per_block: u64) -> u64 {
    calc_burn_pct(
        TxVolume::per_block(tx_per_block),
        params.economic().tx_volume_baseline,
        params.economic().emission_curve_asymptote,
        params.economic().emission_curve_asymptote,
        params.economic().burn_base_rate,
        params.economic().burn_cap,
    )
}

/// [`fee_era_burn_pct`] as a fraction.
pub(crate) fn fee_era_burn_fraction(params: &SimParams, tx_per_block: u64) -> f64 {
    fee_era_burn_pct(params, tx_per_block) as f64 / SCALE as f64
}

/// The lowest constant traffic (tx/block) at which the fee-era burn fraction
/// reaches `burn_cap` — found by asking the production `calc_burn_pct`, never
/// by inverting its formula here. Above it a burn lever's horizon stops rising
/// with traffic. Walks up from the baseline one tx/block at a time; the cap is
/// a few multiples of the baseline, so the walk is short.
fn burn_cap_volume(params: &SimParams) -> u64 {
    let baseline = params.economic().tx_volume_baseline;
    (baseline..=baseline.saturating_mul(10_000))
        .find(|&v| fee_era_burn_pct(params, v) >= params.economic().burn_cap)
        .expect("burn_cap is reached within 10,000x the baseline volume")
}

pub(crate) fn write_report(out: &mut impl fmt::Write, params: &SimParams) -> fmt::Result {
    let Some(fee) = params.fee.flat_per_tx_atomic() else {
        return Ok(());
    };
    let flat = floor_share(params) as f64 / SCALE as f64;
    let amount = fee as f64 / COIN;
    writeln!(out,"\nFee-era constant fee {amount:.6} SKL/tx. Staker amounts at the shipped share and full burn allocation.")?;
    for v in [
        SCENARIO_9_TAIL_TX_PER_BLOCK,
        params.economic().tx_volume_baseline,
        burn_cap_volume(params),
    ] {
        let fraction = fee_era_burn_fraction(params, v);
        let burn = amount * fraction;
        writeln!(
            out,
            "{v} tx/block, burn fraction {fraction:.6}, staker SKL/tx {:.6} and {burn:.6}",
            burn * flat
        )?;
    }
    Ok(())
}

#[test]
fn first_volume_at_the_cap() {
    let params = SimParams::section_12_14_control();
    let cap = burn_cap_volume(&params);
    assert_eq!(fee_era_burn_pct(&params, cap), params.economic().burn_cap);
    assert!(fee_era_burn_pct(&params, cap - 1) < params.economic().burn_cap);
}
