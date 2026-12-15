// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The floor-device operands of every [`super::SPEC_VERIFY_COST`] cell.
//!
//! Each cell is the pool door's verification sequence at one shape (§72.2,
//! BA-Q9): the masks-and-proof term, `n_in` hybrid signatures, and the lone
//! range proof. [`DoorOperands::millis`] is that sum.
//!
//! Every operand here comes from one floor session on one binary
//! (`CEN_I4_INPUT_CAP_DERIVATION.md` `ICD-R5`): shekyl-core `90bc1e5c32`
//! (fips204 0.5.1), captured in
//! `docs/benchmarks/relay_admission_verify_pi4_rust_20261214T032049Z.txt`.
//! Each figure is criterion's point estimate there, in milliseconds.
//! `tests/spec_decision_matrix.rs` reads that capture and checks every
//! operand against it, so an operand that drifts from its measurement is a
//! red test, not a review item.

/// One hybrid Ed25519 + ML-DSA-65 verification on the floor device, at the
/// 1-input 2-output shape: `pqc_per_input` in the capture.
pub(super) const PI4_HYBRID_SIG_1IN_MS: f64 = 0.99527;

/// The same term at the 22-input 2-output shape, the consensus maximum.
pub(super) const PI4_HYBRID_SIG_22IN_MS: f64 = 0.99461;

/// The signature term every cell pays per input: the larger of the two
/// readings. The term verifies one signature, so it does not move with the
/// input count; the two readings differ by 0.07 %.
pub(super) const PI4_HYBRID_SIG_MS: f64 = larger(PI4_HYBRID_SIG_1IN_MS, PI4_HYBRID_SIG_22IN_MS);

/// The range proof as a batch of one (`verify_batch` at `TxSlot::Lone`, what
/// the pool door runs) over 2 outputs, at the 1-input shape: `bp_lone` in the
/// capture, on the constant-time commitment opening.
pub(super) const PI4_RANGE_PROOF_LONE_1IN_2OUT_MS: f64 = 18.964;

/// The same term at the 22-input 2-output shape.
pub(super) const PI4_RANGE_PROOF_LONE_22IN_2OUT_MS: f64 = 18.944;

/// The range-proof term every cell pays: the larger of the two readings. The
/// range proof reads only the output commitments, so it does not move with
/// the input count.
pub(super) const PI4_RANGE_PROOF_LONE_2OUT_MS: f64 = larger(
    PI4_RANGE_PROOF_LONE_1IN_2OUT_MS,
    PI4_RANGE_PROOF_LONE_22IN_2OUT_MS,
);

/// `f64::max` is not `const`.
const fn larger(a: f64, b: f64) -> f64 {
    if a > b {
        a
    } else {
        b
    }
}

/// The membership proof with the output masks (`relay_admission_verify`),
/// at depth 2 (the genesis tree), `n_in = 1..=22`, spread layout: the
/// production arrangement for unrelated spends. The shared-layout control
/// in the same capture reads within 0.5 % of each cell.
pub(super) const PI4_MASKS_AND_PROOF_D2_MS: [f64; 22] = [
    121.12, 147.98, 200.07, 223.13, 330.78, 351.82, 373.59, 394.8, 458.07, 609.98, 631.4, 652.02,
    673.64, 695.53, 716.53, 737.1, 847.13, 866.42, 1_159.0, 1_181.5, 1_199.8, 1_223.2,
];

/// The same term at depth 3, a synthesized tree (§81.2), `n_in = 1..=22`.
pub(super) const PI4_MASKS_AND_PROOF_D3_MS: [f64; 22] = [
    124.78, 182.86, 208.6, 298.08, 345.48, 369.29, 526.95, 549.44, 615.22, 637.82, 661.95, 687.09,
    980.24, 1_004.3, 1_028.5, 1_050.8, 1_163.0, 1_186.9, 1_211.7, 1_234.1, 1_259.8, 1_283.3,
];

/// The same term at depth 4, a synthesized tree, `n_in = 1..=22`.
pub(super) const PI4_MASKS_AND_PROOF_D4_MS: [f64; 22] = [
    129.12, 191.41, 241.74, 332.66, 399.83, 426.32, 587.59, 612.87, 725.43, 752.13, 779.86, 807.15,
    1_109.5, 1_136.7, 1_164.0, 1_192.1, 1_402.1, 1_431.4, 1_460.3, 1_487.7, 1_518.2, 1_547.5,
];

/// The same term at depth 5, a synthesized tree, `n_in = 1..=21`.
pub(super) const PI4_MASKS_AND_PROOF_D5_MS: [f64; 21] = [
    131.71, 196.44, 313.49, 343.02, 548.66, 577.39, 605.61, 634.54, 752.1, 1_056.4, 1_086.7,
    1_115.9, 1_146.0, 1_177.2, 1_208.2, 1_237.0, 1_454.5, 1_487.7, 1_521.3, 2_122.9, 2_153.7,
];

/// The same term at depth 6, a synthesized tree, `n_in = 1..=21`.
pub(super) const PI4_MASKS_AND_PROOF_D6_MS: [f64; 21] = [
    136.57, 225.18, 363.02, 393.34, 561.83, 680.26, 711.88, 742.68, 776.16, 1_087.8, 1_305.2,
    1_341.2, 1_377.6, 1_410.6, 1_447.1, 1_479.2, 1_518.4, 1_558.2, 1_594.7, 2_216.1, 2_257.1,
];

/// The same term at depth 7, a synthesized tree, `n_in = 1..=20`.
///
/// Depth 7 is where the Selene side of the proof crosses a padding step: one
/// input needs 267 rows and pads to 512 where depth 6 fits 256, and eight
/// inputs pad to 4 096 rows where depth 6 fits 2 048 (`Fcmp::ipa_rows`).
/// So the column is not a smooth continuation of depth 6: 170.16 ms against
/// 136.57 at one input, 1 044.4 against 742.68 at eight.
pub(super) const PI4_MASKS_AND_PROOF_D7_MS: [f64; 20] = [
    170.16, 295.33, 369.52, 540.1, 576.09, 696.54, 731.71, 1_044.4, 1_080.5, 1_116.6, 1_336.9,
    1_376.1, 1_416.9, 1_453.4, 1_496.5, 2_114.9, 2_156.7, 2_201.6, 2_241.8, 2_284.7,
];

/// The floor-device operands of one cell.
///
/// [`Self::millis`] is the sum. Every operand is measured on the floor
/// device in the one session; the sum is composed, not timed as one call.
/// The signature and the range proof read no tree, so every depth uses the
/// same two terms. What the sum leaves out is µs-class: `tx_form`'s parse
/// (4.9 µs at 1 input, 19.9 µs at 8, the 2026-09-05 capture) and the
/// cleartext balance (CEN-H18).
pub(super) struct DoorOperands {
    masks_and_proof_ms: f64,
    n_in: usize,
}

impl DoorOperands {
    /// The door's operands for an `n_in`-input spend whose masks-and-proof
    /// term is `masks_and_proof_ms`.
    pub(super) const fn at(masks_and_proof_ms: f64, n_in: usize) -> Self {
        Self {
            masks_and_proof_ms,
            n_in,
        }
    }

    /// `masks_and_proof + n_in × signature + range_proof`.
    ///
    /// The cast is exact for `n_in` within the table's input domain.
    /// `f64::from` is not `const`.
    #[allow(clippy::cast_precision_loss)]
    pub(super) const fn millis(self) -> f64 {
        self.masks_and_proof_ms
            + self.n_in as f64 * PI4_HYBRID_SIG_MS
            + PI4_RANGE_PROOF_LONE_2OUT_MS
    }
}
