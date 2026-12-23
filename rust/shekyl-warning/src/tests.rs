// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What every standing warning does, whichever condition it is about.

use std::time::Duration;

use super::{Edge, Ends, Warning};

const EVERY: Duration = Duration::from_secs(60);

/// **A warning is told once when it begins and once when it ends.** What
/// it says stays current between.
#[test]
fn a_warning_is_told_once_at_each_edge() {
    let mut warning = Warning::new(Ends::WithAnEvent);
    assert_eq!(warning.weigh(None), None);
    assert_eq!(warning.weigh(Some(1)), Some(Edge::Begins));
    assert_eq!(warning.weigh(Some(1)), None);
    assert_eq!(warning.standing(), Some(&1));
    assert_eq!(warning.weigh(None), Some(Edge::Over));
    assert_eq!(warning.weigh(None), None);
    assert_eq!(warning.standing(), None);
}

/// **A warning that says something else while it stands is a change, not
/// a new warning**: no second begin, and no end before it.
///
/// Red edit: answer `None` for a standing warning whatever it reads.
#[test]
fn a_standing_warning_that_says_something_else_has_changed() {
    let mut warning = Warning::new(Ends::WithAnEvent);
    assert_eq!(warning.weigh(Some("busy")), Some(Edge::Begins));
    assert_eq!(warning.weigh(Some("unreadable")), Some(Edge::Changed));
    assert_eq!(warning.standing(), Some(&"unreadable"));
    assert_eq!(warning.weigh(Some("unreadable")), None);
}

/// **A warning time can end asks to be weighed again while it stands, and
/// only then.** One only an event can end never asks.
///
/// Red edits: answer the wait whether or not it stands; answer it for a
/// warning that ends with an event.
#[test]
fn only_a_standing_warning_time_can_end_asks_to_be_weighed_again() {
    let mut timed = Warning::new(Ends::WithTime(EVERY));
    assert_eq!(timed.again(), None, "nothing stands");
    assert_eq!(timed.weigh(Some(())), Some(Edge::Begins));
    assert_eq!(timed.again(), Some(EVERY));
    assert_eq!(timed.weigh(None), Some(Edge::Over));
    assert_eq!(timed.again(), None, "it ended");

    let mut evented = Warning::new(Ends::WithAnEvent);
    assert_eq!(evented.weigh(Some(())), Some(Edge::Begins));
    assert_eq!(evented.again(), None);
    assert_eq!(evented.ends(), Ends::WithAnEvent);
}
