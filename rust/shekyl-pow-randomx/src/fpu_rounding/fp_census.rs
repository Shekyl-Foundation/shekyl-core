// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Test-only census of the floating-point work a hash does, for the
//! subnormal test (`vm::subnormal_tests`): every operand and result
//! the blocks see, classified, plus the two program shapes the
//! no-subnormal proof rests on.
//!
//! Nothing here reaches a shipped binary. A hash records only while a
//! [`Recording`] is alive on its thread. The slot is the armed state:
//! no recording is `None`, not a sentinel count.

use std::cell::RefCell;

pub(crate) use super::oracle::Op;

/// An instruction runs at most this many times in one iteration.
/// Decision record §5: CBRANCH blocks do not nest, and two consecutive
/// carries are impossible, so a block re-runs at most twice.
pub(crate) const MAX_RUNS_OF_ONE_INSTRUCTION: u16 = 3;

/// FDIV_M instructions on one E register at which an E value could
/// fall below the smallest normal. Decision record §5.
pub(crate) const FDIV_M_ON_ONE_E_FOR_A_SUBNORMAL: u32 = 256;

/// What the census has seen on this thread since it was armed.
#[derive(Clone, Debug, Default)]
pub(crate) struct Census {
    /// Operations by `[op][mode]`, packed (both lanes count once).
    pub(crate) ops: [[u64; 4]; 5],
    /// Subnormal operands seen, per lane.
    pub(crate) subnormal_inputs: u64,
    /// Subnormal results seen, per lane.
    pub(crate) subnormal_results: u64,
    /// NaN results seen, per lane.
    pub(crate) nan_results: u64,
    /// The most times one instruction ran in one iteration.
    pub(crate) max_runs_per_instruction: u16,
    /// The most FDIV_M instructions one program has on one E register.
    pub(crate) max_fdiv_m_per_e_register: u32,
    /// Iterations run.
    pub(crate) iterations: u64,
}

thread_local! {
    static CENSUS: RefCell<Option<Census>> = const { RefCell::new(None) };
}

/// Arms the census on this thread until [`Recording::take`] or drop.
pub(crate) struct Recording(());

impl Recording {
    /// Start a fresh census. Panics if this thread already has one.
    pub(crate) fn arm() -> Self {
        CENSUS.with(|slot| {
            let mut slot = slot.borrow_mut();
            assert!(
                slot.is_none(),
                "a census recording is already armed on this thread"
            );
            *slot = Some(Census::default());
        });
        Self(())
    }

    /// The census so far. Dropping the guard disarms this thread.
    pub(crate) fn take(self) -> Census {
        let census = CENSUS.with(|slot| {
            slot.borrow_mut()
                .take()
                .expect("the census recording is armed")
        });
        drop(self);
        census
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        // A panicked test must not leave the next test on this thread recording.
        CENSUS.with(|slot| *slot.borrow_mut() = None);
    }
}

/// Whether [`Recording::arm`] is in force on this thread.
/// [`FpEnv::capture`] snaps this once per program run.
pub(crate) fn recording() -> bool {
    CENSUS.with(|slot| slot.borrow().is_some())
}

/// Record one packed operation (`b` is ignored for [`Op::Sqrt`]).
/// Returns immediately when no recording is armed, so a caller that
/// snapped a stale flag does not write.
#[inline(never)]
pub(crate) fn note(op: Op, mode: u32, a: [f64; 2], b: [f64; 2], r: [f64; 2]) {
    CENSUS.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(census) = slot.as_mut() else {
            return;
        };
        census.ops[op as usize][(mode & 3) as usize] += 1;
        for lane in 0..2 {
            let operands: &[f64] = if op == Op::Sqrt {
                &[a[lane]]
            } else {
                &[a[lane], b[lane]]
            };
            census.subnormal_inputs += operands.iter().filter(|x| x.is_subnormal()).count() as u64;
            census.subnormal_results += u64::from(r[lane].is_subnormal());
            census.nan_results += u64::from(r[lane].is_nan());
        }
    });
}

/// Record one iteration's run count: the most times any instruction ran.
#[inline(never)]
pub(crate) fn note_iteration(max_runs: u16) {
    CENSUS.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(census) = slot.as_mut() else {
            return;
        };
        census.max_runs_per_instruction = census.max_runs_per_instruction.max(max_runs);
        census.iterations += 1;
    });
}

/// Record one program's shape: the most FDIV_M instructions it has on
/// one E register. The program does not change during its run, so the
/// VM calls this once per program, not once per iteration.
#[inline(never)]
pub(crate) fn note_program(max_fdiv_m_on_one_e: u32) {
    CENSUS.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(census) = slot.as_mut() else {
            return;
        };
        census.max_fdiv_m_per_e_register =
            census.max_fdiv_m_per_e_register.max(max_fdiv_m_on_one_e);
    });
}
