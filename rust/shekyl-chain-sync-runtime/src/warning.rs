// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's standing warnings: what each says now, when it begins and
//! ends, and when it must be weighed again.
//!
//! A warning is a claim that something is wrong *now*, so it needs a way to
//! stop being made. Two things can make it untrue. One is something the
//! owner handles: the owner weighs its warnings after everything it
//! handles, so that end is seen. The other is time, or the wall clock being
//! set: nothing is handled then, and on a node no peer talks to the warning
//! would stand for good.
//!
//! So a [`Warning`] is not made without saying which it is ([`Ends`]), and
//! the re-weighing is not left to whoever adds one. [`Warnings`] holds every
//! warning the owner has, and [`Warnings::next_wake`] reads them all by a
//! destructuring that does not compile until a new one is in it. The owner
//! has one wake for them, armed in one place.

use std::time::{Duration, Instant};

/// How a warning can stop being true.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ends {
    /// Only by something the owner handles.
    WithAnEvent,
    /// Also as time passes or as the computer's clock is set, with nothing
    /// handled. While it stands it is weighed again at least this often.
    WithTime(Duration),
}

/// A warning began or ended. The operator is told once of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Edge {
    Begins,
    Over,
}

/// One standing warning, and what it says while it stands.
#[derive(Debug)]
pub(crate) struct Warning<T> {
    ends: Ends,
    standing: Option<T>,
}

impl<T> Warning<T> {
    const fn new(ends: Ends) -> Self {
        Self {
            ends,
            standing: None,
        }
    }

    /// Take what the condition reads now: `None` when nothing is wrong.
    #[must_use = "the operator is told when a warning begins and ends"]
    pub(crate) fn weigh(&mut self, reading: Option<T>) -> Option<Edge> {
        let was = self.standing.is_some();
        self.standing = reading;
        match (was, self.standing.is_some()) {
            (false, true) => Some(Edge::Begins),
            (true, false) => Some(Edge::Over),
            (false, false) | (true, true) => None,
        }
    }

    /// What the warning says, while it stands.
    pub(crate) const fn standing(&self) -> Option<&T> {
        self.standing.as_ref()
    }

    /// How soon it must be weighed again though nothing happens.
    fn again(&self) -> Option<Duration> {
        match (self.ends, &self.standing) {
            (Ends::WithTime(every), Some(_)) => Some(every),
            (Ends::WithTime(_), None) | (Ends::WithAnEvent, _) => None,
        }
    }
}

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
