// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The composed embargo rows: measured door operands plus the wire model's
//! message sizes.
//!
//! The operands live in [`super::door`]. The byte tables are derived, and
//! `tests/carrier_window.rs` checks every one against `predict_size_and_weight`
//! and a real `notify`.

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

/// Wire bytes of each depth's `NOTIFY_NEW_TRANSACTIONS` at `n_in = 1..=N(d)`,
/// `n_out = 2`: transaction plus Levin envelope, fee varint at its widest.
const MSG_BYTES_D2: [u32; 22] = [
    13_311, 21_297, 27_297, 34_513, 38_913, 45_617, 52_321, 58_897, 64_513, 69_361, 75_809, 82_129,
    88_449, 94_897, 101_217, 107_538, 113_026, 119_218, 124_066, 130_130, 136_450, 142_642,
];
const MSG_BYTES_D3: [u32; 22] = [
    13_695, 20_465, 28_065, 33_937, 39_937, 46_769, 52_257, 58_833, 64_449, 71_025, 77_473, 84_049,
    89_281, 95_729, 102_178, 108_498, 113_986, 120_306, 126_754, 133_074, 139_522, 145_714,
];
const MSG_BYTES_D4: [u32; 22] = [
    14_335, 21_745, 28_513, 34_513, 40_641, 47_601, 53_217, 59_921, 65_665, 72_369, 78_945, 85_650,
    91_010, 97_586, 104_162, 110_610, 116_226, 122_674, 129_250, 135_698, 142_274, 148_594,
];
const MSG_BYTES_D5: [u32; 21] = [
    14_719, 22_257, 27_937, 35_281, 40_449, 47_409, 54_369, 61_201, 67_073, 72_817, 79_521, 86_226,
    92_930, 99_634, 106_338, 112_914, 118_658, 125_234, 131_938, 137_426, 144_002,
];
const MSG_BYTES_D6: [u32; 21] = [
    15_359, 22_065, 28_001, 35_345, 41_729, 47_857, 54_945, 61_777, 68_866, 74_738, 80_738, 87_442,
    94_274, 101_106, 107_938, 114_514, 121_346, 128_178, 135_010, 140_626, 147_330,
];
const MSG_BYTES_D7: [u32; 20] = [
    14_783, 21_617, 28_513, 35_153, 42_497, 48_753, 55_969, 62_097, 69_186, 76_146, 82_274, 89_106,
    96_066, 103_026, 109_986, 115_858, 122_818, 129_650, 136_610, 143_314,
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
