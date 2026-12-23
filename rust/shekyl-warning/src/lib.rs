// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A standing warning: a claim to the operator that something is wrong
//! *now* (`docs/design/STANDING_WARNINGS.md`).
//!
//! A warning is not made without its ending, and the ending is the type.
//! [`WithAnEvent`] stops being true only when its owner weighs it after
//! something the owner handles. [`WithTime`] can also stop because time
//! passed, or the clock was set, while the owner handled nothing: weighing
//! it returns a [`Weighing`], and [`Warning::again`] is how soon it must be
//! weighed though nothing happens.
//!
//! The type holds no clock and does no I/O. Each owner weighs on its own
//! clock. An owner with several warnings keeps them in one struct whose
//! wake names every field. The interval a weighing just returned is what
//! that wake arms; a warning this pass did not weigh contributes
//! [`Warning::again`]. A warning left out does not compile, and one whose
//! ending moves onto [`WithTime`] joins the wake by that read.
//!
//! A loop that weighs on every pass is [`WithAnEvent`]: the pass is the
//! event. [`WithTime`] is an owner that can go quiet.
//!
//! This is not the wallet's `shekyl-operator-alarm`. That crate is the
//! wallet's snapshot of lost guarantees, named by engine conditions, for an
//! embedder to render. This one holds no condition of its own; it is the
//! begin-and-end discipline for a node-side log line or a status part.

#![deny(unsafe_code)]

use std::time::Duration;

/// The warning ends only when its owner weighs it after something the owner
/// handles.
#[derive(Clone, Copy, Debug, Default)]
pub struct WithAnEvent;

/// The warning can also end as time passes or the clock is set, with
/// nothing handled. While it stands it is weighed at least this often.
#[derive(Clone, Copy, Debug)]
pub struct WithTime {
    every: Duration,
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

/// What weighing a [`WithTime`] warning found: the [`Edge`], and how soon
/// it must be weighed again while it stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "say the edge, and weigh again within `again` while it is set"]
pub struct Weighing {
    /// What the operator is to be told, when the standing state moved.
    pub edge: Option<Edge>,
    /// How soon to weigh again though nothing happens. Set while the
    /// warning stands.
    pub again: Option<Duration>,
}

/// One standing warning, and what it says while it stands.
///
/// `E` is [`WithAnEvent`] or [`WithTime`].
#[derive(Debug)]
pub struct Warning<T, E> {
    ending: E,
    standing: Option<T>,
}

impl<T> Default for Warning<T, WithAnEvent> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Warning<T, WithAnEvent> {
    /// A warning that does not stand yet, and ends when its owner weighs it.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ending: WithAnEvent,
            standing: None,
        }
    }

    /// Take what the condition reads now: `None` when nothing is wrong.
    #[must_use = "the operator is told when a warning begins and ends"]
    pub fn weigh(&mut self, reading: Option<T>) -> Option<Edge>
    where
        T: PartialEq,
    {
        transition(&mut self.standing, reading)
    }

    /// An event ends this warning. It never asks for a wake.
    #[must_use]
    pub const fn again(&self) -> Option<Duration> {
        // Naming the ending is the whole answer: there is no interval.
        let WithAnEvent = self.ending;
        None
    }
}

impl<T> Warning<T, WithTime> {
    /// A warning that does not stand yet, and is weighed at least every
    /// `every` while it stands.
    ///
    /// # Panics
    ///
    /// Panics when `every` is zero: a wake on a zero interval would spin.
    #[must_use]
    pub const fn every(every: Duration) -> Self {
        assert!(
            !every.is_zero(),
            "a warning time can end is weighed on a non-zero interval"
        );
        Self {
            ending: WithTime { every },
            standing: None,
        }
    }

    /// Take what the condition reads now: `None` when nothing is wrong.
    /// `again` is how soon to weigh again while the warning stands after
    /// this reading.
    #[must_use = "the operator is told when a warning begins and ends"]
    pub fn weigh(&mut self, reading: Option<T>) -> Weighing
    where
        T: PartialEq,
    {
        let edge = transition(&mut self.standing, reading);
        Weighing {
            edge,
            again: self.again(),
        }
    }

    /// How soon it must be weighed again though nothing happens: while it
    /// stands.
    #[must_use]
    pub const fn again(&self) -> Option<Duration> {
        if self.standing.is_some() {
            Some(self.ending.every)
        } else {
            None
        }
    }
}

impl<T, E> Warning<T, E> {
    /// What the warning says, while it stands.
    #[must_use]
    pub const fn standing(&self) -> Option<&T> {
        self.standing.as_ref()
    }
}

/// The edge between what stood and what the owner just read, then store
/// the reading.
fn transition<T: PartialEq>(standing: &mut Option<T>, reading: Option<T>) -> Option<Edge> {
    let edge = match (&*standing, &reading) {
        (None, Some(_)) => Some(Edge::Begins),
        (Some(_), None) => Some(Edge::Over),
        (Some(was), Some(now)) if was != now => Some(Edge::Changed),
        (None, None) | (Some(_), Some(_)) => None,
    };
    *standing = reading;
    edge
}

#[cfg(test)]
mod tests;
