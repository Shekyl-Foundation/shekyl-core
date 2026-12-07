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
//! (`CEN_I4_INPUT_CAP_DERIVATION.md` `ICD-R5`): shekyl-core `8dbc70aef2`,
//! captured in
//! `docs/benchmarks/relay_admission_verify_pi4_rust_20261207T004822Z.txt`.
//! Each figure is criterion's point estimate there, in milliseconds.
//! `tests/spec_decision_matrix.rs` reads that capture and checks every
//! operand against it, so an operand that drifts from its measurement is a
//! red test, not a review item.

/// One hybrid Ed25519 + ML-DSA-65 verification on the floor device, at the
/// 1-input 2-output shape: `pqc_per_input` in the capture.
pub(super) const PI4_HYBRID_SIG_1IN_MS: f64 = 0.99124;

/// The same term at the 22-input 2-output shape, the consensus maximum.
pub(super) const PI4_HYBRID_SIG_22IN_MS: f64 = 0.99491;

/// The signature term every cell pays per input: the larger of the two
/// readings. The term verifies one signature, so it does not move with the
/// input count; the two readings differ by 0.37 %.
pub(super) const PI4_HYBRID_SIG_MS: f64 = larger(PI4_HYBRID_SIG_1IN_MS, PI4_HYBRID_SIG_22IN_MS);

/// The range proof as a batch of one (`verify_batch` at `TxSlot::Lone`, what
/// the pool door runs) over 2 outputs, at the 1-input shape: `bp_lone` in the
/// capture, on the constant-time commitment opening.
pub(super) const PI4_RANGE_PROOF_LONE_1IN_2OUT_MS: f64 = 18.971;

/// The same term at the 22-input 2-output shape.
pub(super) const PI4_RANGE_PROOF_LONE_22IN_2OUT_MS: f64 = 18.976;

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
/// in the same capture reads within 0.9 % of each cell.
pub(super) const PI4_MASKS_AND_PROOF_D2_MS: [f64; 22] = [
    121.7, 147.72, 200.77, 225.91, 331.56, 352.6, 374.87, 395.35, 460.98, 611.54, 632.78, 654.04,
    674.78, 696.06, 718.9, 739.76, 849.46, 870.05, 1_161.3, 1_182.0, 1_202.3, 1_226.5,
];

/// The same term at depth 3, a synthesized tree (§81.2), `n_in = 1..=22`.
pub(super) const PI4_MASKS_AND_PROOF_D3_MS: [f64; 22] = [
    125.43, 183.4, 209.8, 298.33, 345.88, 369.91, 527.66, 551.66, 615.73, 640.37, 663.49, 688.81,
    982.0, 1_006.0, 1_028.9, 1_054.0, 1_165.7, 1_189.4, 1_215.4, 1_238.1, 1_262.7, 1_287.9,
];

/// The same term at depth 4, a synthesized tree, `n_in = 1..=22`.
pub(super) const PI4_MASKS_AND_PROOF_D4_MS: [f64; 22] = [
    130.01, 192.19, 242.63, 333.19, 401.0, 427.5, 588.87, 614.28, 728.74, 755.63, 782.01, 810.07,
    1_112.3, 1_138.9, 1_167.3, 1_195.4, 1_408.0, 1_435.0, 1_464.6, 1_493.9, 1_525.0, 1_553.1,
];

/// The same term at depth 5, a synthesized tree, `n_in = 1..=21`.
pub(super) const PI4_MASKS_AND_PROOF_D5_MS: [f64; 21] = [
    132.47, 197.03, 313.94, 343.84, 549.81, 580.21, 607.81, 635.89, 754.75, 1_058.3, 1_088.6,
    1_118.6, 1_149.4, 1_179.6, 1_210.8, 1_240.2, 1_459.5, 1_493.9, 1_525.7, 2_126.4, 2_160.1,
];

/// The same term at depth 6, a synthesized tree, `n_in = 1..=21`.
pub(super) const PI4_MASKS_AND_PROOF_D6_MS: [f64; 21] = [
    137.62, 225.77, 364.23, 394.25, 562.68, 682.28, 714.98, 746.24, 778.69, 1_089.8, 1_309.6,
    1_343.7, 1_380.9, 1_415.3, 1_453.9, 1_486.4, 1_521.1, 1_561.9, 1_599.7, 2_222.2, 2_267.0,
];

/// The same term at depth 7, a synthesized tree, `n_in = 1..=20`.
///
/// Depth 7 is where the Selene side of the proof crosses a padding step: one
/// input needs 267 rows and pads to 512 where depth 6 fits 256, and eight
/// inputs pad to 4 096 rows where depth 6 fits 2 048 (`Fcmp::ipa_rows`).
/// So the column is not a smooth continuation of depth 6: 170.48 ms against
/// 137.62 at one input, 1 046.1 against 746.24 at eight.
pub(super) const PI4_MASKS_AND_PROOF_D7_MS: [f64; 20] = [
    170.48, 296.05, 371.17, 541.53, 575.34, 699.18, 734.62, 1_046.1, 1_084.6, 1_117.8, 1_344.4,
    1_382.1, 1_420.6, 1_460.3, 1_502.4, 2_118.3, 2_163.8, 2_219.8, 2_252.9, 2_291.9,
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
