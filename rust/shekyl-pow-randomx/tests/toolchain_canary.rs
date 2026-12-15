// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Canary for a fault of the compiler, not of this crate.
//!
//! rustc from 1.77.0 to 1.96 can pass a `Copy` value to a callee through
//! a hidden pointer to the caller's own copy, without copying it first.
//! A callee that changes its by-value argument then changes the caller's
//! value, and a later call with the same variable receives the changed
//! one. It is rust-lang/rust issue 155241, fixed in 1.97.0 by pull
//! request 155343. Safe code only; no `unsafe` is needed to meet it. The
//! workspace pins a release with the fix and names it as `rust-version`,
//! so this test is expected to pass. It is kept so that a toolchain
//! change that brings the fault back fails here.
//!
//! It lives in this crate because of where the crate is built, not what
//! it does. The workspace compiles it at `opt-level = 3` in the dev
//! profile (`[profile.dev.package]` in `rust/Cargo.toml`), which the test
//! profile inherits, and the fault needs that optimizing build. On rustc
//! 1.94.0 the closure below fails at `opt-level` 1 to 3 and passes at 0,
//! where most crates' tests build. At `opt-level` 0 this test is blind.
//! It also runs under `--release`. The consensus crates built the same
//! way (the economics, the block template, the curve-tree proofs) are
//! the code a miscompile of this class would reach.
//!
//! A plain function called twice with one value does not show the fault
//! on a compiler that has it, so that shape is not a detector and is not
//! kept. The closure is the program shekyl-prism reduced the fault to.
//!
//! Two devices keep the optimizer from deciding the question before it
//! reaches the code that has the fault. The value is made behind
//! [`std::hint::black_box`], so the compiler cannot see its contents and
//! fold the comparison to a constant. The callee is `#[inline(never)]`,
//! so the value is passed to a real call, which is where the hidden
//! pointer is; inlined, there is no argument to pass and no fault to
//! show.

#![deny(unsafe_code)]

use std::hint::black_box;

/// Larger than two registers, so it is passed by a hidden pointer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Limbs {
    x: [u64; 12],
    y: [u64; 12],
    z: [u64; 12],
}

/// A value the compiler cannot see into.
fn make() -> Limbs {
    let mut limbs = Limbs {
        x: [0; 12],
        y: [0; 12],
        z: [0; 12],
    };
    for (k, ((x, y), z)) in limbs
        .x
        .iter_mut()
        .zip(limbs.y.iter_mut())
        .zip(limbs.z.iter_mut())
        .enumerate()
    {
        *x = 7 + k as u64;
        *y = 11;
        *z = 1;
    }
    black_box(limbs)
}

/// Changes its own copy of the argument, as it may, and returns it.
#[inline(never)]
fn churn(mut limbs: Limbs, rounds: u32) -> Limbs {
    for round in 0..rounds {
        for k in 0..12 {
            limbs.x[k] = limbs.x[k]
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(u64::from(round) + k as u64);
            limbs.y[k] ^= limbs.x[k].rotate_left(7);
            limbs.z[k] = limbs.z[k].wrapping_add(limbs.y[k]);
        }
    }
    limbs
}

/// The closure form, the detector. A closure passes the value to a
/// callee that changes its copy; a second closure is then given the same
/// variable, and must receive the value as it was made. This is the
/// program shekyl-prism reduced the fault to (its ledger row O31). On
/// rustc 1.94.0, x86_64, it fails at `opt-level` 1, 2 and 3 and in
/// release with incremental compilation, and passes at `opt-level` 0 and
/// in a plain release build.
#[test]
fn a_closure_receives_the_value_and_not_an_earlier_callees_copy() {
    let made = make();
    let first = |limbs| churn(limbs, 3);
    let changed = first(made);
    let identity = |limbs: Limbs| limbs;
    let received = identity(made);
    assert_eq!(received, made);
    assert_eq!(received.x[0], 7);
    assert_ne!(changed, made);
}
