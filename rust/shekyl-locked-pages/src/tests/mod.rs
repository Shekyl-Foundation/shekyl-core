// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The arena's tests. Each makes its own arena and keeps it for the rest of
//! the test binary, as `start` keeps the process's: a handle borrows its
//! arena for `'static`.
//!
//! `admission` is the plan, the reservation and the handles. `readback` is
//! what the operating system reports, including the child processes those
//! reports need. The production `start` runs once per process, so the
//! admission module calls it under `RunUnlocked`, and the read-back module
//! calls it under `Refuse` in a child process.

use std::sync::{Mutex, PoisonError};

use super::*;

mod admission;
mod readback;

/// The arenas the tests made, kept reachable for the rest of the run so
/// that nothing reports them as leaked.
static KEPT: Mutex<Vec<&'static Arena>> = Mutex::new(Vec::new());

/// An arena for one test, kept for the rest of the run. Logic tests run it
/// unprotected if the host will not lock it; the tests of the protection
/// itself ask for `OnRefusal::Refuse`.
fn kept(plan: &Plan, on_refusal: OnRefusal) -> &'static Arena {
    let arena = Arena::new(plan, on_refusal).expect("the test arena maps");
    let arena: &'static Arena = Box::leak(Box::new(arena));
    KEPT.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(arena);
    arena
}

fn address<const N: usize>(slot: &HeapSecret<N>) -> usize {
    slot.as_array().as_ptr().addr()
}

/// One `N`-byte slot, reserved and drawn as a one-slot unit.
fn drawn<const N: usize>(arena: &'static Arena) -> HeapSecret<N> {
    let mut reservation = arena
        .reserve(&Need::new("a test slot").bytes::<N>(1))
        .expect("the plan has room");
    HeapSecret::zeroed_in(&mut reservation)
}

/// How many slots of `len` bytes `arena` has free. `len` is rounded the
/// way a need rounds it.
fn free(arena: &Arena, len: usize) -> usize {
    let stride = Stride::of(len).expect("a test length fits a slot");
    arena
        .class_of(stride)
        .map_or(0, |class| arena.free_count(class))
}

/// A plan of one unit. A plan counts only units.
fn one_unit(need: Need) -> Plan {
    Plan::new().need(&need, 1)
}

/// This unit's live secrets in ordinary memory, from the process's record.
/// Each test names its own unit, so tests running at once do not mix.
fn recorded(unit: &str) -> Vec<(usize, usize)> {
    ordinary_memory_record()
        .into_iter()
        .filter(|held| held.unit == unit)
        .map(|held| (held.len, held.count))
        .collect()
}

/// A value the size of no other test's: 40 bytes, a 48-byte slot.
struct Forty([u8; 40]);

const TOY_UNIT: Need = Need::new("a toy unit")
    .bytes::<32>(2)
    .bytes::<20>(1) // 20 rounds to 32, the same rounding a plan then counts
    .values::<Forty>(1);
