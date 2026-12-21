// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The claims-leg weight envelope: what a claim transaction reserves
//! outside the emission vin, and how many spends still fit beside a vin
//! that fills that budget. A claim spends the persona's two coins and
//! issues two outputs (`MARKET_STAKE_ENTRY.md` SL-D13).

use shekyl_archival_retention::MAX_BACKING_PROOF_BYTES;
use shekyl_crypto_pq::multisig::{SINGLE_KEY_CANONICAL_LEN, SINGLE_SIG_CANONICAL_LEN};
use shekyl_wire::transaction::TX_WEIGHT_LIMIT;

use shekyl_archival_retention::persona_shape::{PERSONA_OUTPUTS, PERSONA_SPENDS};

/// The largest emission-vin body that still leaves the claim's two spends
/// at the deepest tree, at the widest fee varint.
///
/// The weight is [`spend_weight_beside`](shekyl_wire::transaction::weight::spend_weight_beside)
/// of [`PERSONA_SPENDS`] solo spends and [`PERSONA_OUTPUTS`], beside a vin whose length is
/// `1 + varint(budget) + budget` (the emission input's tag, length, and
/// body). The budget is the largest body for which that weight fits in
/// [`TX_WEIGHT_LIMIT`]. [`EMISSION_NON_CLAIMS_RESERVE_BYTES`] is the complement.
const fn claims_vin_budget() -> usize {
    use shekyl_tx_weight::{BesideSpend, NonCoinbaseOutputs, SpendLayers};
    use shekyl_wire::transaction::weight::{pqc_auth_weight, spend_weight_beside};
    use shekyl_wire::varint::varint_len;

    let Some(outputs) = NonCoinbaseOutputs::new(PERSONA_OUTPUTS) else {
        panic!("a claim's output count is a non-coinbase count");
    };
    let Some(beside) = BesideSpend::new(1, pqc_auth_weight()) else {
        panic!("a one-byte vin is a vin");
    };
    // One byte of vin, so `with_one - 1` is every other field.
    let with_one = spend_weight_beside(
        PERSONA_SPENDS,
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
/// at [`PERSONA_SPENDS`] spends, [`PERSONA_OUTPUTS`], the deepest tree and
/// the widest fee.
///
/// The complement of [`EMISSION_CLAIMS_SIZE_BUDGET`]: the assembly bound.
/// The claim's fee is priced on its own weight (`p_lane_fee::PLaneLeg::Claim`),
/// not on this reserve.
pub const EMISSION_NON_CLAIMS_RESERVE_BYTES: usize = TX_WEIGHT_LIMIT - claims_vin_budget();

/// Default claims-leg size budget for [`size_claims`](super::emission_claim::size_claims):
/// the largest emission-vin body that still leaves the claim's two spends.
/// [`MAX_TX_SIZE`](shekyl_wire::transaction::MAX_TX_SIZE) is only the parse
/// cap; a vin bounded against it would be permanently unsubmittable.
pub const EMISSION_CLAIMS_SIZE_BUDGET: usize = claims_vin_budget();

const _: () = assert!(
    EMISSION_NON_CLAIMS_RESERVE_BYTES + EMISSION_CLAIMS_SIZE_BUDGET == TX_WEIGHT_LIMIT,
    "the claims reserve is the complement of the claims-vin budget"
);

/// How many spends fit beside an emission vin that fills
/// [`EMISSION_CLAIMS_SIZE_BUDGET`], at `layers`, with the claim's
/// [`PERSONA_OUTPUTS`].
///
/// The assembler will not emit a larger vin, and the claim spends
/// [`PERSONA_SPENDS`], so the heaviest vin the budget allows still clears
/// CEN-H3 when this is at least that many. A smaller vin only makes the
/// transaction lighter.
#[must_use]
pub(crate) const fn claim_spends_beside_a_full_vin(layers: shekyl_tx_weight::SpendLayers) -> usize {
    use shekyl_tx_weight::{max_spends_beside, BesideSpend, NonCoinbaseOutputs};
    use shekyl_wire::transaction::weight::pqc_auth_weight;
    use shekyl_wire::varint::varint_len;

    let Some(outputs) = NonCoinbaseOutputs::new(PERSONA_OUTPUTS) else {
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
    claim_spends_beside_a_full_vin(shekyl_tx_weight::SpendLayers::DEEPEST) >= PERSONA_SPENDS,
    "a budget-sized emission vin must still leave the claim's two spends at the deepest tree"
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
