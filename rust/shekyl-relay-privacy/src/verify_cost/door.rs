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
//! (`CEN_I4_INPUT_CAP_DERIVATION.md` `ICD-R5`): shekyl-core `24a23fc14e`
//! (fips204 0.5.2), captured in
//! `docs/benchmarks/relay_admission_verify_pi4_rust_20261223T071341Z.txt`.
//! Each figure is criterion's point estimate there, in milliseconds.
//! `tests/spec_decision_matrix.rs` reads that capture and checks every
//! operand against it, so an operand that drifts from its measurement is a
//! red test, not a review item.

/// One hybrid Ed25519 + ML-DSA-65 verification on the floor device, at the
/// 1-input 2-output shape: `pqc_per_input` in the capture.
pub(super) const PI4_HYBRID_SIG_1IN_MS: f64 = 1.0371;

/// The same term at the 22-input 2-output shape, the consensus maximum.
pub(super) const PI4_HYBRID_SIG_22IN_MS: f64 = 1.0359;

/// The signature term every cell pays per input: the larger of the two
/// readings. The term verifies one signature, so it does not move with the
/// input count; the two readings differ by 0.12 %.
pub(super) const PI4_HYBRID_SIG_MS: f64 = larger(PI4_HYBRID_SIG_1IN_MS, PI4_HYBRID_SIG_22IN_MS);

/// The range proof as a batch of one (`verify_batch` at `TxSlot::Lone`, what
/// the pool door runs) over 2 outputs, at the 1-input shape: `bp_lone` in the
/// capture, on the constant-time commitment opening.
pub(super) const PI4_RANGE_PROOF_LONE_1IN_2OUT_MS: f64 = 18.94;

/// The same term at the 22-input 2-output shape.
pub(super) const PI4_RANGE_PROOF_LONE_22IN_2OUT_MS: f64 = 18.916;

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
    121.02, 147.31, 200.35, 223.38, 330.45, 351.52, 373.86, 394.46, 458.63, 611.09, 631.72, 652.47,
    672.52, 695.7, 717.23, 738.01, 847.07, 867.54, 1_160.6, 1_178.9, 1_199.7, 1_224.6,
];

/// The same term at depth 3, a synthesized tree (§81.2), `n_in = 1..=22`.
pub(super) const PI4_MASKS_AND_PROOF_D3_MS: [f64; 22] = [
    124.73, 182.5, 209.05, 298.64, 344.85, 369.72, 527.9, 550.2, 615.61, 638.73, 663.2, 686.73,
    980.66, 1_006.2, 1_029.8, 1_052.3, 1_165.1, 1_186.8, 1_213.0, 1_236.6, 1_262.5, 1_287.2,
];

/// The same term at depth 4, a synthesized tree, `n_in = 1..=22`.
pub(super) const PI4_MASKS_AND_PROOF_D4_MS: [f64; 22] = [
    129.2, 191.42, 242.09, 332.72, 399.85, 427.39, 588.56, 613.24, 727.68, 754.66, 781.36, 807.92,
    1_110.0, 1_137.8, 1_166.0, 1_193.1, 1_404.5, 1_431.1, 1_462.9, 1_492.5, 1_521.2, 1_549.8,
];

/// The same term at depth 5, a synthesized tree, `n_in = 1..=21`.
pub(super) const PI4_MASKS_AND_PROOF_D5_MS: [f64; 21] = [
    131.88, 196.64, 313.48, 342.3, 549.48, 578.26, 607.74, 635.8, 754.18, 1_060.2, 1_088.2,
    1_118.8, 1_149.0, 1_179.0, 1_210.5, 1_240.3, 1_456.1, 1_491.2, 1_522.7, 2_122.8, 2_157.7,
];

/// The same term at depth 6, a synthesized tree, `n_in = 1..=21`.
pub(super) const PI4_MASKS_AND_PROOF_D6_MS: [f64; 21] = [
    136.93, 225.22, 363.37, 393.67, 562.29, 681.5, 714.07, 744.62, 778.82, 1_090.7, 1_309.0,
    1_344.0, 1_378.3, 1_413.8, 1_448.0, 1_483.5, 1_519.9, 1_559.6, 1_597.6, 2_222.0, 2_259.6,
];

/// The same term at depth 7, a synthesized tree, `n_in = 1..=20`.
///
/// Depth 7 is where the Selene side of the proof crosses a padding step: one
/// input needs 267 rows and pads to 512 where depth 6 fits 256, and eight
/// inputs pad to 4 096 rows where depth 6 fits 2 048 (`Fcmp::ipa_rows`).
/// So the column is not a smooth continuation of depth 6: 170.47 ms against
/// 136.93 at one input, 1 046.7 against 744.62 at eight.
pub(super) const PI4_MASKS_AND_PROOF_D7_MS: [f64; 20] = [
    170.47, 295.66, 370.81, 541.13, 575.73, 697.69, 732.69, 1_046.7, 1_082.5, 1_117.3, 1_340.8,
    1_378.2, 1_417.4, 1_457.4, 1_498.2, 2_118.2, 2_159.4, 2_206.0, 2_249.3, 2_294.4,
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
