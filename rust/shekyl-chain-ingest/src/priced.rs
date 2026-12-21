// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a forged transaction pays (`CHAIN_FORGE.md` §11.4).
//!
//! The fee is the one a wallet pays by default: the rung the daemon
//! serves at the default tier for the block that lists it ([`Scenario::connecting_default_rate`](crate::scenario::Scenario::connecting_default_rate)),
//! on the fee lattice, over the transaction's own weight, the weight
//! carrying the fee's varint (`shekyl_tx_weight::converge_fee_by`, the
//! wallet's loop).
//!
//! A seeded transaction is built **once**. Its randomness is keyed to the
//! plan, so building it again at another fee would sign a second message
//! with the same nonces, which the spender's seeds forbid
//! (`shekyl_harness_spender::SpendSeeds`). The weight is measured instead
//! on a sizing build of the same shape from the OS's randomness, which is
//! never listed: proof, key and signature sizes are fixed by the shape, so
//! the two weigh the same at one fee, and [`assert_priced`] holds the
//! seeded build to it.

//!
//! A claim pays its fee from its mint and writes the rest as a public
//! amount, so its fee moves its weight twice. It is priced by the wallet's
//! rule for one (`shekyl_tx_weight::converge_claim_fee_by`).

use shekyl_wire::varint::varint_len;
use shekyl_wire::{Input, Transaction};

/// The fee a sizing build is built at. Any fee would do: it reaches the
/// weight only through its varint and, on a claim, through the public
/// amount's, and [`fee_at`] accounts for both.
pub const SIZING_FEE: u64 = 0;

/// What a sizing build says of every build of its shape.
struct Sized {
    weight: u64,
    fee: u64,
    /// The mint of a claim: its public amount and its fee. `None` for a
    /// transaction with no emission input.
    mint: Option<u64>,
}

impl Sized {
    fn of(tx: &Transaction) -> Self {
        let fee = carried_fee(tx);
        let claims = tx
            .prefix
            .inputs
            .iter()
            .any(|input| matches!(input, Input::ArchivalRewardEmission { .. }));
        // A confidential output's prefix amount is zero, so the sum is the
        // claim's one public amount.
        let mint = claims.then(|| {
            tx.prefix
                .outputs
                .iter()
                .try_fold(fee, |sum, output| sum.checked_add(output.amount))
                .expect("a claim's mint fits u64")
        });
        Self {
            weight: u64::try_from(tx.weight()).expect("a weight fits u64"),
            fee,
            mint,
        }
    }

    /// The weight of a build paying `fee` whose public amount, if it has one,
    /// is written in `loud_width` bytes.
    fn weight_at(&self, fee: u64, loud_width: usize) -> Option<u64> {
        let weight = shekyl_tx_weight::weight_at_fee(self.weight, self.fee, fee)?;
        let Some(mint) = self.mint else {
            return Some(weight);
        };
        let measured = u64::try_from(varint_len(mint - self.fee)).ok()?;
        weight
            .checked_sub(measured)?
            .checked_add(u64::try_from(loud_width).ok()?)
    }

    /// The weight of the build that pays `fee`.
    fn weight_paying(&self, fee: u64) -> Option<u64> {
        let public = self.mint.map_or(0, |mint| mint.saturating_sub(fee));
        self.weight_at(fee, varint_len(public))
    }

    fn fee_at(&self, rate: u64) -> u64 {
        let price = |weight| shekyl_economics::quantized_fee(weight, rate);
        match self.mint {
            Some(mint) => shekyl_tx_weight::converge_claim_fee_by(
                mint,
                |fee, loud_width| self.weight_at(fee, loud_width),
                price,
            ),
            None => shekyl_tx_weight::converge_fee_by(|fee| self.weight_paying(fee), 0, price),
        }
        .expect("a forged transaction's fee is priceable")
    }
}

/// The fee a transaction shaped as `sized` pays at `rate` per weight: the
/// lattice price of its weight at that fee, and for a claim whose public
/// amount no such fee fits, the least fee that covers it (module docs).
///
/// # Panics
///
/// If `sized` has no fee field, or the price does not fit in `u64`: no
/// forged transaction weighs that much at any rate a chain serves.
#[must_use]
pub fn fee_at(sized: &Transaction, rate: u64) -> u64 {
    Sized::of(sized).fee_at(rate)
}

/// The fee field of a transaction the forge built. A sizing build and the
/// transaction listed from it are `Fcmp` spends or claims.
fn carried_fee(tx: &Transaction) -> u64 {
    tx.fee().expect("a forged transaction carries a fee")
}

/// Hold `built`, the seeded transaction listed, to the price its sizing
/// build set at `rate`: it pays [`fee_at`] and weighs what `sized` weighs
/// at that fee.
///
/// # Panics
///
/// If either does not hold: the seeded build's shape is not the sizing
/// build's, so its fee was priced for another weight.
pub fn assert_priced(built: &Transaction, sized: &Transaction, rate: u64) {
    let sized = Sized::of(sized);
    let fee = sized.fee_at(rate);
    assert_eq!(
        built.fee(),
        Some(fee),
        "the listed transaction pays its price"
    );
    assert_eq!(
        u64::try_from(built.weight()).ok(),
        sized.weight_paying(fee),
        "the listed transaction weighs what its sizing build weighs at its fee"
    );
}

#[cfg(test)]
#[path = "priced_tests.rs"]
mod tests;
