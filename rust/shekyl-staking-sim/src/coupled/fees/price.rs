// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! SL-D13 measurements. The engine's PLaneShape is private. Supply its
//! inputs to the same public wire encoders, weight model and fee lattice.
use super::{Earned, Snapshot};
use shekyl_archival_retention::{
    emission_wire::{ArchivalRewardEmissionVin, MembershipOnlyBacking},
    ArchivalBondPostVin, HoldingsDescriptor, ENDPOINT_BYTES,
};
use shekyl_tx_weight::{
    converge_fee_by, predict_spend_weight, predict_weight_with_extra_input, InputCount,
    OutputCount, ProofLayers, Signer, SpendLayers, SpendShape, MIN_NON_COINBASE_OUTPUTS,
};
use shekyl_wire::{
    transaction::{weight, PQC_HYBRID_SINGLE_KEY_LEN as KEY, PQC_HYBRID_SINGLE_SIG_LEN as SIG},
    varint::varint_len,
    Input,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Tx {
    pub fee: u64,
    pub weight: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Prices {
    pub rate: u64,
    layers: ProofLayers,
}

fn key() -> Vec<u8> {
    vec![0; KEY]
}

impl Prices {
    pub fn new(y: &Snapshot, rate: u64) -> Self {
        Self {
            rate,
            layers: SpendLayers::at_least_shallowest(y.spend_layers)
                .unwrap()
                .as_proof(),
        }
    }

    fn price(self, bytes: impl Fn(u64) -> usize) -> Tx {
        let fee = converge_fee_by(
            |f| Some(bytes(f) as u64),
            0,
            |w| shekyl_economics::quantized_fee(w, self.rate),
        )
        .expect("snapshot fee fits");
        Tx {
            fee,
            weight: bytes(fee) as u64,
        }
    }

    fn beside(self, spends: usize, input: usize, fee: u64) -> usize {
        predict_weight_with_extra_input(
            InputCount::clamped(spends),
            OutputCount::clamped(MIN_NON_COINBASE_OUTPUTS),
            self.layers,
            fee,
            input,
        )
    }

    pub fn post(self, holdings: &HoldingsDescriptor, bond: u64) -> Tx {
        use shekyl_types::archival::{ReceiptSignPk, RECEIPT_SIGN_PK_LEN};
        let vin = ArchivalBondPostVin::join_market(
            key(),
            [0; 32],
            key(),
            ReceiptSignPk::from_bytes([0; RECEIPT_SIGN_PK_LEN]),
            [0; ENDPOINT_BYTES],
            holdings.clone(),
            bond,
        );
        let len = shekyl_archival_bond_builder::bond_post_input(&vin)
            .serialized_len()
            .unwrap();
        // One consolidated Principal input funds the post.
        self.price(|fee| self.beside(1, len, fee))
    }

    pub fn drain(self, slashed: bool) -> Tx {
        let shape = SpendShape {
            n_in: InputCount::clamped(if slashed { 2 } else { 4 }),
            n_out: OutputCount::clamped(MIN_NON_COINBASE_OUTPUTS),
            layers: self.layers,
            signer: Signer::Solo,
            group_payees: &[],
        };
        self.price(|fee| predict_spend_weight(&shape, fee).unwrap())
    }

    pub fn release(self, bond: u64) -> Tx {
        let input =
            weight::BesideSpend::new(weight::release_input_len(bond), weight::pqc_auth_weight())
                .unwrap();
        // H21 still requires a spend. Its field model sizes a proof even
        // for zero spends. SL-D13 writes the empty proof's length only.
        let proof = weight::fcmp_proof_len(0, self.layers);
        self.price(|fee| {
            weight::spend_weight_beside(0, MIN_NON_COINBASE_OUTPUTS, self.layers, fee, input)
                - proof
                - varint_len(proof as u64)
                + varint_len(0)
        })
    }

    pub fn claim(self, holdings: &HoldingsDescriptor, batch: &[&Earned], gross: u64) -> Option<Tx> {
        use shekyl_fcmp_proofs::FcmpMembershipOnly;
        let depth = self.layers.get();
        let vin = ArchivalRewardEmissionVin {
            p_pubkey: key(),
            holdings: holdings.clone(),
            settlement_epochs: batch.iter().map(|e| e.work.epoch).collect(),
            work_claim: batch.iter().map(|e| e.work.clone()).collect(),
            backing: MembershipOnlyBacking {
                proof: vec![0; FcmpMembershipOnly::proof_size(1, usize::from(depth))],
                pseudo_out: [0; 32],
                backing_pubkey: key(),
                tree_depth: depth,
            },
            reward_amount_plain: batch.iter().map(|e| e.amount).collect(),
            auth_backing: vec![0; SIG],
            auth_claim: vec![0; SIG],
        };
        let len = Input::ArchivalRewardEmission {
            canonical_bytes: vin.serialize().unwrap(),
        }
        .serialized_len()
        .unwrap();
        // The loud output contains the net mint. At a varint boundary
        // net can shrink as fee grows. Price each possible width with
        // the ordinary fixed point and require agreement with the net.
        for width in (1..=varint_len(gross)).rev() {
            let tx = self.price(|fee| self.beside(2, len, fee) + width - varint_len(0));
            if let Some(net) = gross.checked_sub(tx.fee) {
                if varint_len(net) == width {
                    return Some(tx);
                }
            }
        }
        None
    }
}
