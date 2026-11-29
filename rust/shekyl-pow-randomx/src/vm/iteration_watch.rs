// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One iteration's view of the two test probes that need the dispatch
//! loop: the planted panic, and the census's per-instruction run count.
//!
//! Both are disarmed unless a test has armed them. A disarmed iteration
//! pays one branch. The program's FDIV_M count is not here: it does not
//! change across iterations, so `VmState::execute_program` records it
//! once per program.

use super::PROGRAM_SIZE;

pub(super) struct IterationWatch {
    panic_armed: bool,
    runs: Option<[u16; PROGRAM_SIZE]>,
}

impl IterationWatch {
    /// `record_runs` is the census flag [`crate::fpu_rounding::FpEnv`]
    /// snapped for this program run.
    pub(super) fn start(record_runs: bool) -> Self {
        Self {
            panic_armed: crate::fpu_rounding::panic_probe::armed(),
            runs: if record_runs {
                Some([0; PROGRAM_SIZE])
            } else {
                None
            },
        }
    }

    pub(super) fn active(&self) -> bool {
        self.panic_armed || self.runs.is_some()
    }

    pub(super) fn observe(&mut self, mode: u32, instruction_index: usize) {
        if self.panic_armed {
            crate::fpu_rounding::panic_probe::tick(mode);
        }
        if let Some(runs) = self.runs.as_mut() {
            let count = &mut runs[instruction_index];
            *count = count.saturating_add(1);
        }
    }

    pub(super) fn finish(self) {
        let Some(runs) = self.runs else {
            return;
        };
        let max_runs = runs.into_iter().max().unwrap_or(0);
        crate::fpu_rounding::fp_census::note_iteration(max_runs);
    }
}
