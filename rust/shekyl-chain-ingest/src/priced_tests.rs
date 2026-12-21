// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The forge's price for a claim at a step of its public amount.
//!
//! Weight is a sum of field lengths, so the claims here are wire shapes with
//! no proof inside: only the fee and the public amount vary.

use shekyl_types::{BlockHash, KeyImage};
use shekyl_wire::{Ct, CtBase, Input, Output, Transaction, TxPrefix};

use super::{assert_priced, fee_at, SIZING_FEE};

/// A default-tier rate, per weight.
const RATE: u64 = 27_306;

/// A claim that mints `mint` and pays `fee` from it.
fn claim(mint: u64, fee: u64) -> Transaction {
    Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![
                Input::ArchivalRewardEmission {
                    canonical_bytes: vec![0; 4_000],
                },
                Input::fcmp_spend(KeyImage::from_bytes([1; 32])),
                Input::fcmp_spend(KeyImage::from_bytes([2; 32])),
            ],
            outputs: vec![
                Output {
                    amount: mint - fee,
                    key: [0; 32],
                    view_tag: 0,
                },
                Output::confidential([0; 32], 0),
            ],
            extra: vec![0; 64],
        },
        ct: Ct::Fcmp {
            fee,
            reference_block: BlockHash::NULL,
            base: CtBase {
                enc_amounts: vec![[0; 9]; 2],
                enc_labels: vec![[0; 9]; 2],
                commitments: vec![[0; 32]; 2],
            },
            pqc_auths: Vec::new(),
            prunable: None,
        },
    }
}

/// Every mint around a step of the public amount prices, and the claim built
/// at that price is held to it. Red edit: price the claim through
/// `converge_fee_by` at the sizing build's amount width, and `assert_priced`
/// refuses every claim whose fee writes the amount a byte shorter.
#[test]
fn a_claim_prices_at_a_step_of_its_public_amount() {
    let price = |weight: usize| {
        shekyl_economics::quantized_fee(u64::try_from(weight).expect("fits"), RATE).expect("fits")
    };
    let (mut narrowed, mut inexact) = (0, 0);
    for bits in [35u32, 42, 49] {
        let step = 1u64 << bits;
        let about = fee_at(&claim(2 * step, SIZING_FEE), RATE);
        for mint in (step + about - 200_000..=step + about + 200_000).step_by(1_000) {
            let sized = claim(mint, SIZING_FEE);
            let fee = fee_at(&sized, RATE);
            let built = claim(mint, fee);
            assert_priced(&built, &sized, RATE);

            narrowed += u32::from(mint - fee < step);
            let own = price(built.weight());
            if fee != own {
                inexact += 1;
                assert_eq!(fee, price(built.weight() + 1), "mint {mint}: one byte over");
                assert!(
                    price(claim(mint, own).weight()) > own,
                    "mint {mint}: the lower fee does not cover its own weight"
                );
            }
        }
    }
    assert!(narrowed > 0, "some fee writes the amount a byte shorter");
    assert!(inexact > 0, "some mint has no exact fee");
}

/// The price does not depend on the fee the sizing build was made at, on
/// either side of a step.
#[test]
fn a_claims_price_is_independent_of_its_sizing_fee() {
    let step = 1u64 << 42;
    let about = fee_at(&claim(2 * step, SIZING_FEE), RATE);
    for mint in [step - 1, step + about / 2, step + about, 2 * step] {
        let want = fee_at(&claim(mint, SIZING_FEE), RATE);
        for sizing in [1, about / 2, about, 2 * about] {
            assert_eq!(
                fee_at(&claim(mint, sizing), RATE),
                want,
                "mint {mint} sized at {sizing}"
            );
        }
    }
}
