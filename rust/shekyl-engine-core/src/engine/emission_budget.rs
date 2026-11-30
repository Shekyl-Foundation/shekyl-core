// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The claims-leg weight envelope: what a claim transaction reserves
//! outside the emission vin, and how many fee spends still fit beside a
//! vin that fills that budget.

use shekyl_archival_retention::MAX_BACKING_PROOF_BYTES;
use shekyl_crypto_pq::multisig::{SINGLE_KEY_CANONICAL_LEN, SINGLE_SIG_CANONICAL_LEN};
use shekyl_wire::transaction::TX_WEIGHT_LIMIT;

/// The claim's outputs: the loud reward plus the consensus minimum of change.
const CLAIM_OUTPUTS: usize = shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS + 1;

/// The largest emission-vin body that still leaves one fee spend at the
/// deepest tree, at the widest fee varint.
///
/// The weight is [`spend_weight_beside`](shekyl_wire::transaction::weight::spend_weight_beside)
/// of one solo spend and [`CLAIM_OUTPUTS`], beside a vin whose length is
/// `1 + varint(budget) + budget` (the emission input's tag, length, and
/// body). The budget is the largest body for which that weight fits in
/// [`TX_WEIGHT_LIMIT`]. [`EMISSION_NON_CLAIMS_RESERVE_BYTES`] is the complement.
const fn claims_vin_budget() -> usize {
    use shekyl_tx_weight::{BesideSpend, NonCoinbaseOutputs, SpendLayers};
    use shekyl_wire::transaction::weight::{pqc_auth_weight, spend_weight_beside};
    use shekyl_wire::varint::varint_len;

    let Some(outputs) = NonCoinbaseOutputs::new(CLAIM_OUTPUTS) else {
        panic!("a claim's output count is a non-coinbase count");
    };
    let Some(beside) = BesideSpend::new(1, pqc_auth_weight()) else {
        panic!("a one-byte vin is a vin");
    };
    // One byte of vin, so `with_one - 1` is every other field.
    let with_one = spend_weight_beside(
        1,
        outputs.get(),
        SpendLayers::DEEPEST.as_proof(),
        u64::MAX,
        beside,
    );
    let max_vin = TX_WEIGHT_LIMIT - (with_one - 1);
    let mut budget = max_vin - 1;
    loop {
        let framed = 1 + varint_len(budget as u64) + budget;
        if framed <= max_vin {
            return budget;
        }
        budget -= 1;
    }
}

/// Bytes of the [`TX_WEIGHT_LIMIT`] envelope that are not the emission vin,
/// at one fee spend, [`CLAIM_OUTPUTS`], the deepest tree and the widest fee.
///
/// The complement of [`EMISSION_CLAIMS_SIZE_BUDGET`]. The claim leg's quoted
/// fee is a separate allowance (`CLAIM_PRICED_WEIGHT`); this reserve is the
/// assembly bound.
pub const EMISSION_NON_CLAIMS_RESERVE_BYTES: usize = TX_WEIGHT_LIMIT - claims_vin_budget();

/// Default claims-leg size budget for [`assemble_claims`](super::emission_claim::assemble_claims):
/// the largest emission-vin body that still leaves one fee spend.
/// [`MAX_TX_SIZE`](shekyl_wire::transaction::MAX_TX_SIZE) is only the parse
/// cap; a vin bounded against it would be permanently unsubmittable.
pub const EMISSION_CLAIMS_SIZE_BUDGET: usize = claims_vin_budget();

const _: () = assert!(
    EMISSION_NON_CLAIMS_RESERVE_BYTES + EMISSION_CLAIMS_SIZE_BUDGET == TX_WEIGHT_LIMIT,
    "the claims reserve is the complement of the claims-vin budget"
);

/// How many fee spends fit beside an emission vin that fills
/// [`EMISSION_CLAIMS_SIZE_BUDGET`], at `layers`.
///
/// The assembler will not emit a larger vin. The sweep selects at most this
/// many, so the heaviest vin the budget allows still clears CEN-H3. A smaller
/// vin only makes the transaction lighter. The claim carries the loud reward
/// and the two change outputs.
#[must_use]
pub(crate) const fn emission_fee_spend_limit(layers: shekyl_tx_weight::SpendLayers) -> usize {
    use shekyl_tx_weight::{max_spends_beside, BesideSpend, NonCoinbaseOutputs};
    use shekyl_wire::transaction::weight::pqc_auth_weight;
    use shekyl_wire::varint::varint_len;

    let Some(outputs) = NonCoinbaseOutputs::new(CLAIM_OUTPUTS) else {
        panic!("a claim's output count is a non-coinbase count")
    };
    let budget = EMISSION_CLAIMS_SIZE_BUDGET;
    // `Input::write` for an emission: tag, varint(canonical length), canonical bytes.
    let vin_len = 1 + varint_len(budget as u64) + budget;
    let Some(beside) = BesideSpend::new(vin_len, pqc_auth_weight()) else {
        panic!("the claims budget is a vin")
    };
    max_spends_beside(outputs, layers, beside)
}

const _: () = assert!(
    emission_fee_spend_limit(shekyl_tx_weight::SpendLayers::DEEPEST) >= 1,
    "a budget-sized emission vin must still leave a fee spend at the deepest tree"
);

// The budget must leave real room for claims content beyond the vin's
// fixed-size cryptographic legs (max backing proof + two canonical hybrid
// pubkeys + two canonical hybrid sigs): a reserve bump that starves the
// claims leg must fail this build, not surface at runtime as universal
// `SizeBoundExceeded` refusals.
const _: () = assert!(
    EMISSION_CLAIMS_SIZE_BUDGET
        > MAX_BACKING_PROOF_BYTES
            + 2 * (SINGLE_KEY_CANONICAL_LEN + SINGLE_SIG_CANONICAL_LEN)
            + 8_192,
    "claims budget must exceed the vin's fixed cryptographic legs plus row room"
);
