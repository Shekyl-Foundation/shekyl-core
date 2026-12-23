// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's standing warnings, and the one wake that weighs them again.
//!
//! Each is a [`Warning`] (`shekyl-warning`): it is not made without saying
//! how it can stop being true. A warning the owner's own events end is
//! weighed after everything the owner handles. One that time can end, or
//! the wall clock being set, is weighed again at a wake as well: on a node no
//! peer talks to, nothing else would weigh it. [`Warnings`] holds
//! every warning the owner has, and [`Warnings::next_wake`] reads them all
//! by a destructuring that does not compile until a new one is in it. The
//! owner has one wake for them, armed in one place.

use std::time::{Duration, Instant};

use shekyl_warning::{Ends, Warning};

/// How often a standing clock warning is weighed again. The operator who
/// has just set the clock is watching for the warning to go.
pub(crate) const CLOCK_EVERY: Duration = Duration::from_secs(60);

/// Every warning the owner gives.
#[derive(Debug)]
pub(crate) struct Warnings {
    /// This computer's clock appears to be behind, by this much.
    pub(crate) clock: Warning<Duration>,
    /// Sync is stalled (CS-5 F5). It is read from what the model holds, and
    /// the model changes only by an event.
    pub(crate) stall: Warning<()>,
    /// When the owner's one wake for these is due, while one is armed.
    armed: Option<Instant>,
}

impl Warnings {
    pub(crate) const fn new() -> Self {
        Self {
            clock: Warning::new(Ends::WithTime(CLOCK_EVERY)),
            stall: Warning::new(Ends::WithAnEvent),
            armed: None,
        }
    }

    /// The wake to arm now, if a standing warning needs one sooner than the
    /// one armed.
    #[must_use = "a warning that ends with time is weighed again only at this wake"]
    pub(crate) fn next_wake(&mut self, now: Instant) -> Option<Instant> {
        let Self {
            clock,
            stall,
            armed,
        } = self;
        let every = [clock.again(), stall.again()].into_iter().flatten().min()?;
        let at = now + every;
        if armed.is_some_and(|armed| armed <= at) {
            return None;
        }
        *armed = Some(at);
        Some(at)
    }

    /// A wake fired at `now`. One armed for later stays armed.
    pub(crate) fn woken(&mut self, now: Instant) {
        self.armed = self.armed.filter(|at| *at > now);
    }
}

#[cfg(test)]
#[path = "warning_tests.rs"]
mod tests;
