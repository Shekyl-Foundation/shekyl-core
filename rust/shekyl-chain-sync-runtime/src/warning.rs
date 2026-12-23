// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's standing warnings, and the one wake that weighs them again.
//!
//! Each is a [`Warning`] (`shekyl-warning`): its ending is the type.
//! [`WithAnEvent`] is weighed after everything the owner handles.
//! [`WithTime`] is also weighed at a wake: on a node no peer talks to,
//! nothing else would weigh it. [`Warnings`] holds every warning the owner
//! has. [`Warnings::next_wake`] names every field. The clock's interval is
//! the one its weighing just returned; every other warning contributes
//! [`Warning::again`]. A new warning does not compile until it is in the
//! wake, and one moved onto [`WithTime`] joins the wake by that read. The
//! owner has one wake for them, armed in one place.

use std::time::{Duration, Instant};

use shekyl_warning::{Warning, WithAnEvent, WithTime};

/// How often a standing clock warning is weighed again. The operator who
/// has just set the clock is watching for the warning to go.
pub(crate) const CLOCK_EVERY: Duration = Duration::from_secs(60);

/// Every warning the owner gives.
#[derive(Debug)]
pub(crate) struct Warnings {
    /// This computer's clock appears to be behind, by this much. Time can
    /// end it: a quiet node handles nothing that would.
    pub(crate) clock: Warning<Duration, WithTime>,
    /// Sync is stalled (CS-5 F5). It is read from what the model holds, and
    /// the model changes only by an event.
    pub(crate) stall: Warning<(), WithAnEvent>,
    /// When the owner's one wake for these is due, while one is armed.
    armed: Option<Instant>,
}

impl Warnings {
    pub(crate) const fn new() -> Self {
        Self {
            clock: Warning::every(CLOCK_EVERY),
            stall: Warning::new(),
            armed: None,
        }
    }

    /// The wake to arm now, if a standing warning needs one sooner than the
    /// one armed.
    ///
    /// `clock_again` is the interval the clock's weighing just returned, or
    /// [`Warning::again`] when this pass did not weigh it. Every warning is
    /// named here. The stall's [`Warning::again`] is `None`; a warning moved
    /// onto [`WithTime`] joins the same list.
    #[must_use = "a warning that ends with time is weighed again only at this wake"]
    pub(crate) fn next_wake(
        &mut self,
        now: Instant,
        clock_again: Option<Duration>,
    ) -> Option<Instant> {
        let Self {
            clock: _,
            stall,
            armed,
        } = self;
        let every = [clock_again, stall.again()].into_iter().flatten().min()?;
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
