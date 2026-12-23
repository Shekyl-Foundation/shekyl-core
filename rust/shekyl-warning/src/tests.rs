// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What every standing warning does, whichever condition it is about.

use std::time::Duration;

use super::{Edge, Warning, Weighing, WithAnEvent, WithTime};

const EVERY: Duration = Duration::from_secs(60);

/// **A warning is told once when it begins and once when it ends.** What
/// it says stays current between.
#[test]
fn a_warning_is_told_once_at_each_edge() {
    let mut warning = Warning::<i32, WithAnEvent>::new();
    assert_eq!(warning.weigh(None), None);
    assert_eq!(warning.weigh(Some(1)), Some(Edge::Begins));
    assert_eq!(warning.weigh(Some(1)), None);
    assert_eq!(warning.standing(), Some(&1));
    assert_eq!(warning.weigh(None), Some(Edge::Over));
    assert_eq!(warning.weigh(None), None);
    assert_eq!(warning.standing(), None);
    assert_eq!(warning.again(), None, "an event never asks for a wake");
}

/// **A warning that says something else while it stands is a change, not
/// a new warning**: no second begin, and no end before it.
///
/// Red edit: answer `None` for a standing warning whatever it reads.
#[test]
fn a_standing_warning_that_says_something_else_has_changed() {
    let mut warning = Warning::<&str, WithAnEvent>::new();
    assert_eq!(warning.weigh(Some("busy")), Some(Edge::Begins));
    assert_eq!(warning.weigh(Some("unreadable")), Some(Edge::Changed));
    assert_eq!(warning.standing(), Some(&"unreadable"));
    assert_eq!(warning.weigh(Some("unreadable")), None);
}

/// **A warning time can end asks to be weighed again while it stands, and
/// the weighing itself carries that ask.** One only an event can end never
/// asks.
///
/// Red edits: answer the wait whether or not it stands; leave `again` empty
/// on the weighing while it stands; answer it for a warning an event ends.
#[test]
fn only_a_standing_warning_time_can_end_asks_to_be_weighed_again() {
    let mut timed = Warning::<(), WithTime>::every(EVERY);
    assert_eq!(timed.again(), None, "nothing stands");
    assert_eq!(
        timed.weigh(Some(())),
        Weighing {
            edge: Some(Edge::Begins),
            again: Some(EVERY),
        }
    );
    assert_eq!(timed.again(), Some(EVERY));
    assert_eq!(
        timed.weigh(None),
        Weighing {
            edge: Some(Edge::Over),
            again: None,
        }
    );
    assert_eq!(timed.again(), None, "it ended");

    let mut evented = Warning::<(), WithAnEvent>::new();
    assert_eq!(evented.weigh(Some(())), Some(Edge::Begins));
    assert_eq!(evented.again(), None);
}

/// A zero interval would arm a wake that is always due.
///
/// Red edit: accept a zero interval.
#[test]
#[should_panic(expected = "non-zero interval")]
fn a_time_ended_warning_is_not_weighed_on_a_zero_interval() {
    let _warning = Warning::<(), WithTime>::every(Duration::ZERO);
}
