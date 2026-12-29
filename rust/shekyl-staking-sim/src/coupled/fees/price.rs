// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! SL-D13 measurements. The engine's PLaneShape is private. Supply its
//! inputs to the same public wire encoders, weight model and fee lattice.
use super::{Earned, Snapshot};
use shekyl_archival_retention::{
    emission_wire::{ArchivalRewardEmissionVin, MembershipOnlyBacking},
    persona_shape::PERSONA_OUTPUTS,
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub(super) struct Tx {
    pub fee: u64,
    pub weight: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Prices {
    pub rate: u64,
    layers: ProofLayers,
    claim_limit: usize,
}

fn key() -> Vec<u8> {
    vec![0; KEY]
}

impl Prices {
    pub fn new(y: &Snapshot, rate: u64) -> Self {
        Self::at_depth(y.spend_layers, rate)
    }

    pub(super) fn at_depth(layers: u8, rate: u64) -> Self {
        Self {
            rate,
            claim_limit: shekyl_wire::transaction::TX_WEIGHT_LIMIT,
            layers: SpendLayers::at_least_shallowest(layers).unwrap().as_proof(),
        }
    }

    #[cfg(test)]
    pub(super) fn with_claim_limit(mut self, limit: usize) -> Self {
        assert!(limit >= shekyl_wire::transaction::TX_WEIGHT_LIMIT);
        self.claim_limit = limit;
        self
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
            OutputCount::clamped(PERSONA_OUTPUTS),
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
            shekyl_archival_retention::bond_wire::JoinMarketTerms {
                bond_spend_pk: key(),
                receipt_sign_pk: ReceiptSignPk::from_bytes([0; RECEIPT_SIGN_PK_LEN]),
                endpoint: [0; ENDPOINT_BYTES],
                exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
            },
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
        self.ordinary(if slashed { 2 } else { 4 })
    }

    pub(super) fn ordinary(self, spends: usize) -> Tx {
        let shape = SpendShape {
            n_in: InputCount::clamped(spends),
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
        // Historical §§11–12 only. The spendless release wrote the empty
        // proof's length where the weight model sizes a proof even at zero.
        let proof = weight::fcmp_proof_len(0, self.layers);
        self.price(|fee| {
            weight::spend_weight_beside(0, MIN_NON_COINBASE_OUTPUTS, self.layers, fee, input)
                - proof
                - varint_len(proof as u64)
                + varint_len(0)
        })
    }

    fn backing_proof_bytes(self) -> usize {
        shekyl_fcmp_proofs::FcmpMembershipOnly::proof_size(1, usize::from(self.layers.get()))
    }

    fn emission(
        self,
        holdings: &HoldingsDescriptor,
        batch: &[&Earned],
    ) -> ArchivalRewardEmissionVin {
        let depth = self.layers.get();
        ArchivalRewardEmissionVin {
            p_pubkey: key(),
            holdings: holdings.clone(),
            settlement_epochs: batch.iter().map(|e| e.work.epoch).collect(),
            work_claim: batch.iter().map(|e| e.work.clone()).collect(),
            backing: MembershipOnlyBacking {
                proof: vec![0; self.backing_proof_bytes()],
                pseudo_out: [0; 32],
                backing_pubkey: key(),
                tree_depth: depth,
            },
            reward_amount_plain: batch.iter().map(|e| e.amount).collect(),
            auth_backing: vec![0; SIG],
            auth_claim: vec![0; SIG],
        }
    }

    fn emission_len(self, holdings: &HoldingsDescriptor, batch: &[&Earned]) -> usize {
        Input::ArchivalRewardEmission {
            canonical_bytes: self.emission(holdings, batch).serialize().unwrap(),
        }
        .serialized_len()
        .unwrap()
    }

    pub fn claim(self, holdings: &HoldingsDescriptor, batch: &[&Earned], gross: u64) -> Option<Tx> {
        let len = self.emission_len(holdings, batch);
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

mod wallet;
pub(super) use wallet::Shape;

/// §5.42, alpha.13 tip 3503. One funded coin and one hypothetical claim.
#[test]
fn alpha13_tip_prices_the_separate_backing_comparison() {
    let prices = Prices::at_depth(3, 92_804);
    let gross = 10 * shekyl_units::ATOMIC_UNITS_PER_SKL;
    let persona = super::tests::steady(1, gross);
    let bond = persona.bond();
    let holdings = &persona.holdings;
    let batch = [&persona.earned[0]];
    let claim = prices
        .wallet_claim(Shape::SeparateBacking, holdings, &batch, 1)
        .unwrap();
    let release = |coins| prices.wallet_release(coins, bond);
    let legs = [
        prices.ordinary(1),
        prices.post(holdings, bond),
        claim,
        release(4),
        prices.ordinary(2),
        release(2),
        prices.claim(holdings, &batch, gross).unwrap(),
        prices.release(bond),
        prices.drain(false),
    ];
    assert_eq!(
        legs.map(|tx| (tx.weight, tx.fee)),
        [
            (13_619, 1_263_898_000), // Funding send
            (24_955, 2_315_924_000), // Market post, with REO-D1's 32-byte hash
            (36_238, 3_363_032_000), // Whole mint
            (41_289, 3_831_785_000), // Release after one claim
            (20_387, 1_891_996_000), // Two-input drain
            (27_817, 2_581_529_000), // Release before any claim
            (41_213, 3_824_732_000), // SL-D13 net mint
            (10_696, 992_632_000),   // Historical spendless release
            (33_859, 3_142_251_000), // Historical four-input drain
        ]
    );
}
