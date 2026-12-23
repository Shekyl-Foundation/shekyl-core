// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A standing warning: a claim to the operator that something is wrong
//! *now* (`docs/design/STANDING_WARNINGS.md`).
//!
//! A warning that is true now needs a way to stop being said. Two things
//! can make it untrue. One is something its owner handles, which the owner
//! weighs the warning after. The other is time passing, or the computer's
//! clock being set: nothing is handled then, and on a quiet node such a
//! warning would stand for good. So a [`Warning`] is not made without
//! saying which it is ([`Ends`]), and one that time can end tells its owner
//! how soon it must be weighed again ([`Warning::again`]).
//!
//! The type holds no clock and does no I/O. Each owner weighs its warnings
//! on its own clock and says each [`Edge`] in its own words: the chain-sync
//! owner on `Instant`, the daemon's Tor node layer on its process clock in
//! nanoseconds, the side-by-side check in its polling loop. An owner with
//! several warnings keeps them in one struct whose wake reads every field
//! by a destructuring, so a warning left out of the wake does not compile.
//!
//! This is not the wallet's `shekyl-operator-alarm`. That crate is the
//! wallet's snapshot of lost guarantees, named by engine conditions, for an
//! embedder to render; this is the node side's begin-and-end discipline for
//! a log line or a status part, and holds no condition of its own.

#![deny(unsafe_code)]

use std::time::Duration;

/// How a warning can stop being true.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ends {
    /// Only by something the owner handles. The owner weighs the warning
    /// after each such thing.
    WithAnEvent,
    /// Also as time passes or as the computer's clock is set, with nothing
    /// handled. While it stands it is weighed again at least this often.
    WithTime(Duration),
}

/// What a weighing found, when the operator is to be told of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    /// The warning stands, and did not before.
    Begins,
    /// The warning still stands, and says something else now. Whether that
    /// is worth a line is the owner's call: a figure that moves at every
    /// weighing is not, a different reason is.
    Changed,
    /// The warning no longer stands.
    Over,
}

/// One standing warning, and what it says while it stands.
#[derive(Debug)]
pub struct Warning<T> {
    ends: Ends,
    standing: Option<T>,
}

impl<T: PartialEq> Warning<T> {
    /// A warning that does not stand yet, and ends as `ends` says.
    #[must_use]
    pub const fn new(ends: Ends) -> Self {
        Self {
            ends,
            standing: None,
        }
    }

    /// Take what the condition reads now: `None` when nothing is wrong.
    #[must_use = "the operator is told when a warning begins and ends"]
    pub fn weigh(&mut self, reading: Option<T>) -> Option<Edge> {
        let edge = match (&self.standing, &reading) {
            (None, Some(_)) => Some(Edge::Begins),
            (Some(_), None) => Some(Edge::Over),
            (Some(was), Some(now)) if was != now => Some(Edge::Changed),
            (None, None) | (Some(_), Some(_)) => None,
        };
        self.standing = reading;
        edge
    }

    /// What the warning says, while it stands.
    pub const fn standing(&self) -> Option<&T> {
        self.standing.as_ref()
    }

    /// How it can stop being true.
    pub const fn ends(&self) -> Ends {
        self.ends
    }

    /// How soon it must be weighed again though nothing happens: while it
    /// stands, and only when time can end it.
    pub fn again(&self) -> Option<Duration> {
        match (self.ends, &self.standing) {
            (Ends::WithTime(every), Some(_)) => Some(every),
            (Ends::WithTime(_), None) | (Ends::WithAnEvent, _) => None,
        }
    }
}

#[cfg(test)]
mod tests;
