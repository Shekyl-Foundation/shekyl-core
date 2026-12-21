// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Track collateral and liquid outputs separately. SL-D13 spends both
//! coins and pays the claim fee from the mint. The separate-backing
//! comparison excludes the newest coin from the fee sweep.
use super::{Prices, Shape, Tx};
use serde::Serialize;
use shekyl_archival_retention::persona_shape::{PERSONA_OUTPUTS, PERSONA_SPENDS};
use shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS as MIN;
use shekyl_wire::transaction::TX_WEIGHT_LIMIT;

#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Refusal {
    Weight,
    FeeInputs,
    FeeCash,
    Release,
    Drain,
    Value,
}

#[derive(Clone, Copy)]
pub(super) struct Position {
    shape: Shape,
    pub bond: u64,
    pub liquid: u64,
    coins: usize,
    // The newest change output receives the remainder of the split.
    backing: u64,
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Exit {
    pub release: Option<Tx>,
    pub drain: Tx,
    pub missing: u64,
    pub blocked: Option<Refusal>,
}

// SL-D13 spends every output from the previous leg.
const _: () = assert!(PERSONA_OUTPUTS == PERSONA_SPENDS);

impl Position {
    pub fn new(shape: Shape, bond: u64, liquid: u64) -> Self {
        Self {
            shape,
            bond,
            liquid,
            coins: PERSONA_OUTPUTS,
            backing: liquid.div_ceil(PERSONA_OUTPUTS as u64),
        }
    }

    pub fn spends(self) -> usize {
        match self.shape {
            Shape::SeparateBacking => self.coins - 1,
            Shape::SlD13 => PERSONA_SPENDS,
        }
    }

    pub fn check_inputs(self, spend_limit: usize) -> Result<(), Refusal> {
        if self.shape == Shape::SeparateBacking && self.spends() > spend_limit {
            return Err(Refusal::FeeInputs);
        }
        Ok(())
    }

    pub fn claim(&mut self, gross: u64, tx: Tx, spend_limit: usize) -> Result<(), Refusal> {
        self.check_inputs(spend_limit)?;
        let net = gross.checked_sub(tx.fee).ok_or(Refusal::Value)?;
        match self.shape {
            Shape::SeparateBacking => {
                let change = (self.liquid - self.backing)
                    .checked_sub(tx.fee)
                    .filter(|&amt| amt >= MIN as u64)
                    .ok_or(Refusal::FeeCash)?;
                // A retained backing, the public mint and two changes.
                self.coins = MIN + 2;
                self.backing = change.div_ceil(MIN as u64);
            }
            Shape::SlD13 if net == 0 => return Err(Refusal::Value),
            Shape::SlD13 => {}
        }
        self.liquid += net;
        Ok(())
    }

    pub fn exit(self, prices: Prices, slashed: bool) -> Exit {
        // SL-D13 spends the entire pair on each leg. Only the historical
        // comparison can leave extra coins to drain after a full slash.
        let release = (!slashed).then(|| prices.wallet_release(self.coins, self.bond));
        let drain = prices.ordinary(if slashed { self.coins } else { PERSONA_SPENDS });
        let release_fee = release.map_or(0, |tx| tx.fee);
        let available = self.liquid + if slashed { 0 } else { self.bond };
        let required = release_fee + drain.fee + MIN as u64;
        let missing = required.saturating_sub(available);
        let blocked = if release
            .into_iter()
            .chain([drain])
            .any(|tx| tx.weight > TX_WEIGHT_LIMIT as u64)
        {
            Some(Refusal::Weight)
        } else if release.is_some() && available < release_fee + PERSONA_OUTPUTS as u64 {
            Some(Refusal::Release)
        } else if missing > 0 {
            Some(Refusal::Drain)
        } else {
            None
        };
        Exit {
            release,
            drain,
            missing,
            blocked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coupled::fees::price::Prices;
    use crate::coupled::fees::tests::steady;

    #[test]
    fn only_sl_d13_can_pay_the_first_fee_from_the_mint() {
        let prices = Prices::at_depth(3, 92_804);
        let p = steady(1, 10_000_000_000);
        let bond = p.bond();
        let funds = prices.wallet_release(PERSONA_SPENDS, bond).fee + bond - 1;
        for shape in [Shape::SeparateBacking, Shape::SlD13] {
            let mut pos = Position::new(shape, bond, funds);
            let tx = prices
                .wallet_claim(shape, &p.holdings, &[&p.earned[0]], pos.spends())
                .unwrap();
            let result = pos.claim(p.earned[0].amount, tx, prices.fee_spend_limit(shape));
            if shape == Shape::SeparateBacking {
                assert_eq!(result, Err(Refusal::FeeCash));
                assert_eq!(pos.liquid, funds);
            } else {
                assert!(result.is_ok());
                assert_eq!(pos.liquid, funds + p.earned[0].amount - tx.fee);
            }
        }
    }

    #[test]
    fn exit_needs_two_nonzero_outputs_and_a_slash_returns_no_bond() {
        let prices = Prices::at_depth(3, 92_804);
        let mut pos = Position::new(Shape::SlD13, 750_000_000, 0);
        let needed = pos.exit(prices, false).missing;
        pos.liquid = needed - 1;
        assert_eq!(pos.exit(prices, false).blocked, Some(Refusal::Drain));
        pos.liquid += 1;
        assert_eq!(pos.exit(prices, false).blocked, None);
        let slashed = pos.exit(prices, true);
        assert!(slashed.release.is_none());
        assert_eq!(
            slashed.missing,
            (slashed.drain.fee + MIN as u64).saturating_sub(needed)
        );
    }
}
