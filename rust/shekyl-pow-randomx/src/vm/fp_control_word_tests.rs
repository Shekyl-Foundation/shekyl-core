// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The rounding blocks seen from a whole hash ([`crate::fpu_rounding`]):
//! a hash leaves the caller's control word as it found it, on return
//! and on unwind, and its value does not depend on that word.

use super::tests::shared_prepared_cache;
use super::{compute_hash_inner, VmState, PROGRAM_ITERATIONS, PROGRAM_SIZE, RANDOMX_PROGRAM_COUNT};
use crate::compute_hash;
use crate::fpu_rounding::panic_probe::Probe;
use crate::fpu_rounding::{control_bits, with_caller_word, FLUSH_TO_ZERO_WORD};

/// One sixth of a hash's dispatched instructions, so the planted panic
/// lands inside the hash, after a directed mode has had time to be set.
fn instructions_before_the_planted_panic() -> u64 {
    let per_hash = u64::try_from(RANDOMX_PROGRAM_COUNT).expect("program count fits in u64")
        * u64::try_from(PROGRAM_ITERATIONS).expect("iteration count fits in u64")
        * u64::try_from(PROGRAM_SIZE).expect("program size fits in u64");
    per_hash / 6
}

/// The first `n` inputs whose hash ends with CFROUND's mode not
/// nearest, where a mode left in the hardware would show, with
/// their hashes; `check` runs after every hash computed.
fn hashes_ending_directed(n: usize, mut check: impl FnMut()) -> Vec<(Vec<u8>, [u8; 32])> {
    let p = shared_prepared_cache();
    let mut out = Vec::new();
    for i in 0u32..64 {
        let d = i.to_le_bytes().to_vec();
        let mut st = VmState::new();
        let h = compute_hash_inner(&mut st, p, &d);
        check();
        if st.fprc != 0 {
            out.push((d, h));
            if out.len() == n {
                return out;
            }
        }
    }
    panic!(
        "found {} of {n} inputs ending in a directed mode among the first 64",
        out.len()
    );
}

#[test]
fn a_hash_returns_the_control_word_it_found() {
    let before = control_bits();
    let _ = hashes_ending_directed(2, || {
        assert_eq!(
            control_bits(),
            before,
            "control word changed by a hash ({before:#x} -> {:#x})",
            control_bits()
        );
    });
}

#[test]
fn a_panic_mid_hash_leaves_the_control_word_it_found() {
    let p = shared_prepared_cache();
    let before = control_bits();
    let _probe = Probe::after(instructions_before_the_planted_panic());
    let r = std::panic::catch_unwind(|| compute_hash(p, &[0u8; 4]));
    assert!(r.is_err(), "the planted panic did not fire");
    let after = control_bits();
    assert_eq!(
        after, before,
        "control word after unwind {after:#x}, before {before:#x}"
    );
}

/// With the caller's flush-to-zero (and, on x86_64,
/// denormals-are-zero) on, the hash is unchanged and the caller's
/// word comes back.
#[test]
fn a_hash_under_the_callers_flush_to_zero_is_unchanged() {
    let p = shared_prepared_cache();
    let want = hashes_ending_directed(2, || {});
    let (got, word_after) = with_caller_word(FLUSH_TO_ZERO_WORD, || {
        let got: Vec<[u8; 32]> = want.iter().map(|(d, _)| compute_hash(p, d)).collect();
        (got, control_bits())
    });
    assert_eq!(
        word_after, FLUSH_TO_ZERO_WORD,
        "the caller's word must come back"
    );
    for ((d, w), g) in want.iter().zip(&got) {
        assert_eq!(
            g, w,
            "input {d:?}: the hash must not depend on the caller's flush-to-zero"
        );
    }
}
