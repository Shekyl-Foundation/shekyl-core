// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! RandomX's floating-point instructions never see or produce a
//! subnormal: the premise of "IEEE results on every architecture, no
//! flush-to-zero" (`docs/design/RANDOMX_V2_SPEC_ANCHORS.md`, Tier 4).
//! The proof (decision record §5) rests on two program shapes this
//! census also checks: no instruction runs more than three times in
//! one iteration (CBRANCH blocks are disjoint and two consecutive
//! carries are impossible), and no program has 256 or more FDIV_M on
//! one E register (the only way an E value could fall below 2^-1022;
//! probability about 2^-1698.6 per program).
#![cfg(test)]

use super::tests::shared_prepared_cache;
use crate::compute_hash;
use crate::fpu_rounding::fp_census::{
    self as census, FDIV_M_ON_ONE_E_FOR_A_SUBNORMAL, MAX_RUNS_OF_ONE_INSTRUCTION,
};

/// Hash `inputs_per_seedhash` inputs under each prepared cache and
/// check the census. The recording is armed only for this call.
fn census_holds(caches: &[&crate::PreparedCache], inputs_per_seedhash: u32) {
    let recording = census::Recording::arm();
    for p in caches {
        for i in 0..inputs_per_seedhash {
            let _ = compute_hash(p, &[i.to_le_bytes(), [0x5B; 4]].concat());
        }
    }
    let c = recording.take();
    let hashes = caches.len() as u64 * u64::from(inputs_per_seedhash);
    assert_eq!(
        c.subnormal_inputs, 0,
        "a subnormal operand reached an instruction ({hashes} hashes)"
    );
    assert_eq!(
        c.subnormal_results, 0,
        "an instruction produced a subnormal ({hashes} hashes)"
    );
    assert_eq!(
        c.nan_results, 0,
        "an instruction produced a NaN ({hashes} hashes)"
    );
    for (op, modes) in c.ops.iter().enumerate() {
        for (mode, n) in modes.iter().enumerate() {
            assert!(
                *n > 0,
                "operation {op} never ran in mode {mode} over {hashes} hashes: the census is not exercising it"
            );
        }
    }
    assert!(
        c.max_runs_per_instruction <= MAX_RUNS_OF_ONE_INSTRUCTION,
        "an instruction ran {} times in one iteration",
        c.max_runs_per_instruction
    );
    assert!(
        c.max_fdiv_m_per_e_register < FDIV_M_ON_ONE_E_FOR_A_SUBNORMAL,
        "a program has {} FDIV_M on one E register",
        c.max_fdiv_m_per_e_register
    );
    eprintln!(
        "census: {hashes} hashes, {} iterations, ops {:?}, max runs per instruction {}, max FDIV_M per E register {}",
        c.iterations, c.ops, c.max_runs_per_instruction, c.max_fdiv_m_per_e_register
    );
}

#[test]
fn no_subnormal_reaches_or_leaves_an_instruction() {
    census_holds(&[shared_prepared_cache()], 2);
}

#[test]
#[ignore = "long: RANDOMX_FP_CENSUS_SEEDHASHES x 64 hashes (default 8); the nightly runs it"]
fn no_subnormal_reaches_or_leaves_an_instruction_long() {
    let n: u8 = std::env::var("RANDOMX_FP_CENSUS_SEEDHASHES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);
    let caches: Vec<crate::PreparedCache> = (0..n)
        .map(|k| crate::PreparedCache::derive(crate::Seedhash::from_bytes([k; 32])))
        .collect();
    census_holds(&caches.iter().collect::<Vec<_>>(), 64);
}
