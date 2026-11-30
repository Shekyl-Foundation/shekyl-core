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

/// Bytes of the [`TX_WEIGHT_LIMIT`] envelope reserved for everything
/// outside the emission vin, sized by worst-case arithmetic over the wire
/// layout (`tx_fee_model`'s field constants; rule 175: rationale + bounds):
///
/// - tx prefix + 16 vouts + their `tx_extra` KEM ciphertexts (the dominant
///   vout-side term: 16 × ~1.1 KiB) ≈ 19.4 KiB,
/// - two fee-side FCMP++ spend inputs at max tree depth (measured proof
///   table: 12 032 B for `n_in = 2`) + their hybrid PQC auths
///   (2 × 5 389 B) + pseudo-outs ≈ 22.9 KiB,
/// - the Bp+ proof (834 B) and its verification **clawback** for 16 padded
///   outputs (3 430 B — tx *weight* counts the clawback; the vin
///   measurement is serialized bytes, so the clawback belongs to this
///   reserve) ≈ 4.2 KiB,
///
/// summing to ≈ 45.6 KiB; 48 KiB adds headroom. *Reversion (rule 21):*
/// PR-3's tx assembly owns fee-input selection and replaces this static
/// reserve with its measured fee-side envelope; reopen sooner if a claim
/// tx needs more than two fee inputs.
pub const EMISSION_NON_CLAIMS_RESERVE_BYTES: usize = 49_152;

/// Default claims-leg size budget for [`assemble_claims`](super::emission_claim::assemble_claims):
/// [`TX_WEIGHT_LIMIT`] — the **binding** per-tx relay/consensus bound
/// (`MAX_TX_SIZE` is only the parse cap; a vin bounded against it would be
/// permanently unsubmittable) — minus [`EMISSION_NON_CLAIMS_RESERVE_BYTES`].
pub const EMISSION_CLAIMS_SIZE_BUDGET: usize = TX_WEIGHT_LIMIT - EMISSION_NON_CLAIMS_RESERVE_BYTES;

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

    /// The loud reward, plus the consensus minimum of change outputs.
    const CLAIM_OUTPUTS: usize = shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS + 1;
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
