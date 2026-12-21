// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! SL-D13 is the market design. Separate backing models reusing the
//! existing engine components unchanged. Both use the maximal backing
//! reservation from emission_budget before pricing the actual vin.
//! The old spendless-release experiment stays in the parent module.

use super::*;
use shekyl_archival_retention::MAX_BACKING_PROOF_BYTES;
use shekyl_tx_weight::{max_spends_beside, BesideSpend, NonCoinbaseOutputs};
use shekyl_wire::transaction::TX_WEIGHT_LIMIT;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    #[default]
    SlD13,
    SeparateBacking,
}

impl Shape {
    fn outputs(self) -> usize {
        MIN_NON_COINBASE_OUTPUTS + usize::from(self == Self::SeparateBacking)
    }

    fn reserved_spends(self) -> usize {
        match self {
            Self::SeparateBacking => 1,
            Self::SlD13 => 2,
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

#[derive(serde::Serialize)]
struct ClaimBytes {
    epochs: usize,
    reserved_input: usize,
    actual_input: usize,
    tx: Tx,
}

impl ClaimBytes {
    fn fits(&self, room: usize, input: usize) -> bool {
        input <= room && self.tx.weight <= TX_WEIGHT_LIMIT as u64
    }

    fn fits_reserved(&self, room: usize) -> bool {
        self.fits(room, self.reserved_input)
    }
    fn fits_actual(&self, room: usize) -> bool {
        self.fits(room, self.actual_input)
    }
}

impl Prices {
    /// Change only the backing-proof reservation. Keep the wallet's
    /// deepest spend reservation, canonical framing and transaction cap.
    /// This measures an encoding limit, before testing cash or fee cover.
    pub(in super::super) fn claim_fit(
        self,
        shape: Shape,
        holdings: &HoldingsDescriptor,
        earned: &[Earned],
    ) -> serde_json::Value {
        use shekyl_archival_retention::MAX_SETTLEMENT_EPOCHS_PER_EMISSION as CAP;

        let room = shape.input_room();
        let mut prefixes = Vec::new();
        let mut batch = Vec::new();
        for row in earned.iter().take(CAP) {
            batch.push(row);
            let bytes = self
                .price_prefix(shape, holdings, &batch, shape.reserved_spends())
                .expect("the fully credited goal prefix has a canonical encoding");
            let fits = bytes.fits_actual(room);
            prefixes.push(bytes);
            if !fits {
                break;
            }
        }
        let fit = |fits: fn(&ClaimBytes, usize) -> bool| {
            prefixes.iter().take_while(|p| fits(p, room)).count()
        };
        serde_json::json!({
            "shards":holdings.shard_ids.len(),
            "framed_input_room":room,
            "max_proof_bytes":MAX_BACKING_PROOF_BYTES,
            "actual_proof_bytes":self.backing_proof_bytes(),
            "reserved_epochs":fit(ClaimBytes::fits_reserved),
            "depth_sized_epochs":fit(ClaimBytes::fits_actual),
            "prefixes":prefixes
        })
    }

    pub(in super::super) fn wallet_release(self, coins: usize, bond: u64) -> Tx {
        self.price(|fee| self.beside(coins, weight::release_input_len(bond), fee))
    }

    /// The separate-backing comparison reserves its entire claims budget when checking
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
        let bytes = self.price_prefix(shape, holdings, batch, spends)?;
        bytes.fits_reserved(shape.input_room()).then_some(bytes.tx)
    }

    fn price_prefix(
        self,
        shape: Shape,
        holdings: &HoldingsDescriptor,
        batch: &[&Earned],
        spends: usize,
    ) -> Option<ClaimBytes> {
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
            Shape::SlD13 => {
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
        Some(ClaimBytes {
            epochs: batch.len(),
            tx,
            actual_input: len,
            reserved_input: reserved,
        })
    }
}
