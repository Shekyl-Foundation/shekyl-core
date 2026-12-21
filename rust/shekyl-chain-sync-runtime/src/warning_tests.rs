// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What every standing warning does, whichever condition it is about.

use std::time::{Duration, Instant};

use super::{Edge, Ends, Warning, Warnings};

const EVERY: Duration = Duration::from_secs(60);

/// A holder with `clock` ending as `ends` says, and the stall as it is.
fn with(ends: Ends) -> Warnings {
    Warnings {
        clock: Warning::new(ends),
        ..Warnings::new()
    }
}

/// **A warning is told once when it begins and once when it ends**, and
/// what it says stays current between.
#[test]
fn a_warning_is_told_once_at_each_edge() {
    let mut warning = Warning::new(Ends::WithAnEvent);
    assert_eq!(warning.weigh(None), None);
    assert_eq!(warning.weigh(Some(1)), Some(Edge::Begins));
    assert_eq!(warning.weigh(Some(2)), None);
    assert_eq!(warning.standing(), Some(&2));
    assert_eq!(warning.weigh(None), Some(Edge::Over));
    assert_eq!(warning.standing(), None);
}

/// **A warning time can end always has a wake ahead of it while it
/// stands**, with nothing else happening: each wake arms the next, one at a
/// time, until a weighing finds the condition gone.
///
/// Red edits: answer no wake; leave `armed` set when a wake fires.
#[test]
fn a_warning_that_ends_with_time_is_weighed_until_it_ends() {
    let mut now = Instant::now();
    let mut warnings = with(Ends::WithTime(EVERY));
    assert_eq!(warnings.next_wake(now), None, "nothing stands");
    let mut condition = Some(Duration::from_secs(600));
    assert_eq!(warnings.clock.weigh(condition), Some(Edge::Begins));
    let mut wake = warnings.next_wake(now).expect("a standing warning");
    for weighing in 1..=5 {
        assert_eq!(wake, now + EVERY);
        assert_eq!(warnings.next_wake(now), None, "one wake at a time");
        now = wake;
        if weighing == 5 {
            condition = None;
        }
        warnings.woken(now);
        let edge = warnings.clock.weigh(condition);
        if weighing == 5 {
            assert_eq!(edge, Some(Edge::Over));
            assert_eq!(warnings.next_wake(now), None, "nothing stands");
        } else {
            assert_eq!(edge, None);
            wake = warnings.next_wake(now).expect("it still stands");
        }
    }
}

/// A warning that begins again before the last one's wake has fired is
/// weighed at that wake. No second line of wakes starts.
#[test]
fn a_warning_that_begins_again_keeps_the_wake_it_has() {
    let start = Instant::now();
    let mut warnings = with(Ends::WithTime(EVERY));
    let stands = Some(Duration::from_secs(600));
    assert_eq!(warnings.clock.weigh(stands), Some(Edge::Begins));
    let wake = warnings.next_wake(start).expect("a standing warning");
    assert_eq!(warnings.clock.weigh(None), Some(Edge::Over));
    assert_eq!(warnings.clock.weigh(stands), Some(Edge::Begins));
    assert_eq!(warnings.next_wake(start + EVERY / 2), None);
    warnings.woken(wake);
    assert_eq!(warnings.next_wake(wake), Some(wake + EVERY));
}

/// A warning only an event can end asks for no wake.
#[test]
fn a_warning_that_ends_with_an_event_asks_for_no_wake() {
    let mut warnings = with(Ends::WithAnEvent);
    let stands = Some(Duration::from_secs(600));
    assert_eq!(warnings.clock.weigh(stands), Some(Edge::Begins));
    assert_eq!(warnings.stall.weigh(Some(())), Some(Edge::Begins));
    assert_eq!(warnings.next_wake(Instant::now()), None);
}

/// **The clock's warning ends with time.** Setting the clock is nothing the
/// owner handles.
///
/// Red edit: say it ends with an event.
#[test]
fn the_clock_warning_ends_with_time() {
    let mut warnings = Warnings::new();
    let stands = Some(Duration::from_secs(600));
    assert_eq!(warnings.clock.weigh(stands), Some(Edge::Begins));
    assert!(warnings.next_wake(Instant::now()).is_some());
}
