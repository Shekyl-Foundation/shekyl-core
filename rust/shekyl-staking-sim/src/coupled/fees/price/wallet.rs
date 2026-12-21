// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Market claims in the free-entry experiment. The wallet's private
//! emission_budget sizes a maximal backing before it prices the real vin.
//! The old spendless-release experiment stays in the parent module.

use super::*;
use shekyl_archival_retention::MAX_BACKING_PROOF_BYTES;
use shekyl_tx_weight::{max_spends_beside, BesideSpend, NonCoinbaseOutputs};
use shekyl_wire::transaction::TX_WEIGHT_LIMIT;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    #[default]
    SeparateBacking,
    MintFee1908,
}

impl Shape {
    fn outputs(self) -> usize {
        MIN_NON_COINBASE_OUTPUTS + usize::from(self == Self::SeparateBacking)
    }

    fn reserved_spends(self) -> usize {
        match self {
            Self::SeparateBacking => 1,
            Self::MintFee1908 => 2,
        }
    }

    // Express the wallet reservation as a bound on the framed input.
    // Both the tag and length prefix count against the available weight.
    fn input_room(self) -> usize {
        let one = BesideSpend::new(1, weight::pqc_auth_weight()).unwrap();
        let weight = weight::spend_weight_beside(
            self.reserved_spends(),
            self.outputs(),
            SpendLayers::DEEPEST.as_proof(),
            u64::MAX,
            one,
        );
        TX_WEIGHT_LIMIT - (weight - 1)
    }
}

impl Prices {
    pub(in super::super) fn wallet_release(self, coins: usize, bond: u64) -> Tx {
        self.price(|fee| self.beside(coins, weight::release_input_len(bond), fee))
    }

    /// The current wallet reserves its entire claims budget when checking
    /// the spend count, even for an emission much smaller than that budget.
    pub(in super::super) fn fee_spend_limit(self, shape: Shape) -> usize {
        let room = shape.input_room();
        let mut body = room - 1;
        while 1 + varint_len(body as u64) + body > room {
            body -= 1;
        }
        let framed = 1 + varint_len(body as u64) + body;
        let vin = BesideSpend::new(framed, weight::pqc_auth_weight()).unwrap();
        max_spends_beside(
            NonCoinbaseOutputs::new(shape.outputs()).unwrap(),
            SpendLayers::at_least_shallowest(self.layers.get()).unwrap(),
            vin,
        )
    }

    /// None means that even the shape is unavailable. Value and coin
    /// availability are separate checks. The caller tries oldest prefixes.
    pub(in super::super) fn wallet_claim(
        self,
        shape: Shape,
        holdings: &HoldingsDescriptor,
        batch: &[&Earned],
        spends: usize,
    ) -> Option<Tx> {
        let gross = batch
            .iter()
            .try_fold(0u64, |sum, e| sum.checked_add(e.amount))?;
        let mut vin = self.emission(holdings, batch);
        let len = Input::ArchivalRewardEmission {
            canonical_bytes: vin.serialize().ok()?,
        }
        .serialized_len()?;
        vin.backing.proof.resize(MAX_BACKING_PROOF_BYTES, 0);
        vin.backing.tree_depth = u8::MAX;
        let reserved = Input::ArchivalRewardEmission {
            canonical_bytes: vin.serialize().ok()?,
        }
        .serialized_len()?;
        if reserved > shape.input_room() {
            return None;
        }
        let bytes = |fee, width| {
            predict_weight_with_extra_input(
                InputCount::clamped(spends),
                OutputCount::clamped(shape.outputs()),
                self.layers,
                fee,
                len,
            ) + width
                - varint_len(0)
        };
        let tx = match shape {
            Shape::SeparateBacking => self.price(|fee| bytes(fee, varint_len(gross))),
            Shape::MintFee1908 => {
                // At a width discontinuity #1908 pays the first fee whose
                // assumed width covers the actual net output. Its weight
                // can then be one byte smaller than the price basis.
                let mut tx = (1..=varint_len(gross)).find_map(|w| {
                    let q = self.price(|fee| bytes(fee, w));
                    (varint_len(gross.saturating_sub(q.fee)) <= w).then_some(q)
                })?;
                tx.weight = bytes(tx.fee, varint_len(gross.saturating_sub(tx.fee))) as u64;
                tx
            }
        };
        (tx.weight <= TX_WEIGHT_LIMIT as u64).then_some(tx)
    }
}
