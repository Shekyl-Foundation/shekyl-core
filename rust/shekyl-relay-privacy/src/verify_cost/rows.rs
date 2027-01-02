// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The composed embargo rows: measured door operands plus the wire model's
//! message sizes.
//!
//! The operands live in [`super::door`]. The byte tables are derived, and
//! `tests/verify_cell_sizes.rs` checks every one against `predict_size_and_weight`
//! and a real stem notice.

use super::door::{
    DoorOperands, PI4_MASKS_AND_PROOF_D2_MS, PI4_MASKS_AND_PROOF_D3_MS, PI4_MASKS_AND_PROOF_D4_MS,
    PI4_MASKS_AND_PROOF_D5_MS, PI4_MASKS_AND_PROOF_D6_MS, PI4_MASKS_AND_PROOF_D7_MS,
};
use super::{Provenance, TreeBasis, VerifyCell};

const fn pi4(millis: f64, basis: TreeBasis, msg_bytes: u32) -> VerifyCell {
    VerifyCell {
        millis,
        provenance: Provenance::MeasuredPi4,
        basis,
        msg_bytes,
    }
}

/// Encoded bytes of each depth's stem notice (command 2019) at
/// `n_in = 1..=N(d)`, `n_out = 2`: the transaction in its notice, fee varint
/// at its widest.
const MSG_BYTES_D2: [u32; 22] = [
    13_256, 21_242, 27_242, 34_458, 38_858, 45_562, 52_266, 58_842, 64_458, 69_306, 75_754, 82_074,
    88_394, 94_842, 101_162, 107_483, 112_971, 119_163, 124_011, 130_075, 136_395, 142_587,
];
const MSG_BYTES_D3: [u32; 22] = [
    13_640, 20_410, 28_010, 33_882, 39_882, 46_714, 52_202, 58_778, 64_394, 70_970, 77_418, 83_994,
    89_226, 95_674, 102_123, 108_443, 113_931, 120_251, 126_699, 133_019, 139_467, 145_659,
];
const MSG_BYTES_D4: [u32; 22] = [
    14_280, 21_690, 28_458, 34_458, 40_586, 47_546, 53_162, 59_866, 65_610, 72_314, 78_890, 85_595,
    90_955, 97_531, 104_107, 110_555, 116_171, 122_619, 129_195, 135_643, 142_219, 148_539,
];
const MSG_BYTES_D5: [u32; 21] = [
    14_664, 22_202, 27_882, 35_226, 40_394, 47_354, 54_314, 61_146, 67_018, 72_762, 79_466, 86_171,
    92_875, 99_579, 106_283, 112_859, 118_603, 125_179, 131_883, 137_371, 143_947,
];
const MSG_BYTES_D6: [u32; 21] = [
    15_304, 22_010, 27_946, 35_290, 41_674, 47_802, 54_890, 61_722, 68_811, 74_683, 80_683, 87_387,
    94_219, 101_051, 107_883, 114_459, 121_291, 128_123, 134_955, 140_571, 147_275,
];
const MSG_BYTES_D7: [u32; 20] = [
    14_728, 21_562, 28_458, 35_098, 42_442, 48_698, 55_914, 62_042, 69_131, 76_091, 82_219, 89_051,
    96_011, 102_971, 109_931, 115_803, 122_763, 129_595, 136_555, 143_259,
];

/// One depth's row: cell `i` is the `(i + 1)`-input shape, its door sequence
/// composed from that shape's masks-and-proof term.
const fn row<const N: usize>(
    masks_and_proof_ms: [f64; N],
    msg_bytes: [u32; N],
    basis: TreeBasis,
) -> [VerifyCell; N] {
    let mut cells = [pi4(0.0, basis, 0); N];
    let mut i = 0;
    while i < N {
        cells[i] = pi4(
            DoorOperands::at(masks_and_proof_ms[i], i + 1).millis(),
            basis,
            msg_bytes[i],
        );
        i += 1;
    }
    cells
}

pub(super) const ROW_D2: [VerifyCell; 22] =
    row(PI4_MASKS_AND_PROOF_D2_MS, MSG_BYTES_D2, TreeBasis::Genesis);
pub(super) const ROW_D3: [VerifyCell; 22] = row(
    PI4_MASKS_AND_PROOF_D3_MS,
    MSG_BYTES_D3,
    TreeBasis::SynthesizedProjection,
);
pub(super) const ROW_D4: [VerifyCell; 22] = row(
    PI4_MASKS_AND_PROOF_D4_MS,
    MSG_BYTES_D4,
    TreeBasis::SynthesizedProjection,
);
pub(super) const ROW_D5: [VerifyCell; 21] = row(
    PI4_MASKS_AND_PROOF_D5_MS,
    MSG_BYTES_D5,
    TreeBasis::SynthesizedProjection,
);
pub(super) const ROW_D6: [VerifyCell; 21] = row(
    PI4_MASKS_AND_PROOF_D6_MS,
    MSG_BYTES_D6,
    TreeBasis::SynthesizedProjection,
);
pub(super) const ROW_D7: [VerifyCell; 20] = row(
    PI4_MASKS_AND_PROOF_D7_MS,
    MSG_BYTES_D7,
    TreeBasis::SynthesizedProjection,
);
