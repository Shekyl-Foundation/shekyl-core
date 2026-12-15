// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Test-only planted panic, for the test that a panic mid-hash leaves
//! the caller's control word as it found it.
//!
//! A [`Probe`] counts dispatched instructions, then panics at the first
//! one whose rounding mode is not nearest. No probe is `None`. The
//! instruction loop asks [`armed`] once per iteration and does not tick
//! unless a probe is alive. Nothing here reaches a shipped binary.

use std::cell::Cell;

use super::NEAREST;

thread_local! {
    static REMAINING: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Arms the planted panic on this thread until drop.
pub(crate) struct Probe(());

impl Probe {
    /// After `instructions` more dispatched instructions, panic at the
    /// next one whose rounding mode is not nearest.
    pub(crate) fn after(instructions: u64) -> Self {
        REMAINING.with(|remaining| {
            assert!(
                remaining.get().is_none(),
                "a panic probe is already armed on this thread"
            );
            remaining.set(Some(instructions));
        });
        Self(())
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        // A panicked test must not leave the next test on this thread armed.
        REMAINING.with(|remaining| remaining.set(None));
    }
}

/// Whether a [`Probe`] is alive on this thread.
pub(crate) fn armed() -> bool {
    REMAINING.with(|remaining| remaining.get().is_some())
}

/// Count one dispatched instruction. At zero, panic on the first
/// instruction whose mode is not nearest. A tick that finds no probe
/// returns, so a loop that observed [`armed`] at the start of the
/// iteration is safe if the probe disarmed itself.
pub(crate) fn tick(mode: u32) {
    REMAINING.with(|remaining| {
        let Some(left) = remaining.get() else {
            return;
        };
        if left == 0 {
            if mode != NEAREST {
                // Disarm before panicking so an unwind that re-enters
                // the loop does not panic again.
                remaining.set(None);
                panic!("panic probe: planted panic mid-hash, mode {mode}");
            }
            return;
        }
        remaining.set(Some(left - 1));
    });
}
