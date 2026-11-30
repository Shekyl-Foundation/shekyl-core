// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Windows count awake time on every platform (`TOR_SUPERVISOR.md` §5,
//! "Resumed from suspend"; Rick, 2026-10-30).
//!
//! Rust's `Instant` stops during a sleep on Linux and macOS and counts
//! through it on Windows (`TSR-M8`). On Windows every window armed before a
//! sleep had silently included it at wake, and two misfired: a stall window
//! held across the sleep was already past its bound, and a probe in flight
//! had missed its own.
//!
//! The core does not decide that the machine slept. The driver says so,
//! with [`Input::Resumed`](crate::supervisor::Input::Resumed), only when the one wait its loop makes returned
//! more than [`crate::control::RESUMED_AFTER`] past the deadline it was
//! armed with ([`crate::control::resume_lateness`]), whatever woke it (at a
//! wake a dial result can be ready with the late timer). Nothing else on
//! the loop waits: a request to Tor runs off it (Rick, 2026-11-10). It folds
//! that input before what the wait returned, so that is judged on windows
//! that start at the wake.
//!
//! On a resume every window starts again from the wake: the bootstrap's
//! stall window and the stranded check's byte mark, the probe's bound, an
//! open round's waits, and the reply bound of the request in flight. The
//! host hears [`super::Report::Woke`], so a composition with no actor
//! restarts the node layer's quiet stretch here too. The node layer's actor
//! also sees the sleep itself, and a wake it already folded does not move
//! the stretch again. The sample and liveness
//! cadences re-arm from the wake, so nothing that came due in the sleep
//! fires, and one sample is asked at once: the §5 row's "re-evaluate now".
//! A respawn backoff and a repeated announcement are left as they are: a
//! pin check for an absent Tor and a line that repeats the current state
//! are what the wake should do anyway.

use std::time::Duration;

use super::{Action, Core, Phase, Produced, Report};

impl Core {
    /// The machine slept. Restart the windows from `now`. `late_by` is how
    /// late the waited timer was, and it is said once.
    pub(super) fn resumed(&mut self, now: u64, late_by: Duration) -> Vec<Produced> {
        if self.sample_at.is_some() {
            self.arm_sample(now);
        }
        if self.alive_at.is_some() {
            self.arm_alive(now);
        }
        self.progress.resumed(now);
        self.jump.resumed(now);
        self.probe_resumed(now);
        self.requests.restart(now);
        let mut items = vec![
            Produced::Report(Report::Woke { at: now }),
            Produced::Act(Action::Resumed { late_by }),
        ];
        if matches!(
            self.phase,
            Phase::Bootstrapping { .. } | Phase::Running { .. }
        ) {
            items.push(Produced::Act(Action::Sample));
        }
        items
    }
}
