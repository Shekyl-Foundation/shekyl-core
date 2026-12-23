// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's one wake for its warnings.

use std::time::{Duration, Instant};

use shekyl_warning::{Edge, Weighing};

use super::{Warnings, CLOCK_EVERY};

/// The wake `warnings` would arm at `now` from the clock's own interval.
fn wake(warnings: &mut Warnings, now: Instant) -> Option<Instant> {
    let clock_again = warnings.clock.again();
    warnings.next_wake(now, clock_again)
}

/// **A warning time can end always has a wake ahead of it while it
/// stands**, with nothing else happening: each wake arms the next, one at a
/// time, until a weighing finds the condition gone.
///
/// Red edits: answer no wake; leave `armed` set when a wake fires; drop the
/// clock's interval out of the wake.
#[test]
fn a_warning_that_ends_with_time_is_weighed_until_it_ends() {
    let mut now = Instant::now();
    let mut warnings = Warnings::new();
    assert_eq!(wake(&mut warnings, now), None, "nothing stands");
    let mut condition = Some(Duration::from_secs(600));
    assert_eq!(
        warnings.clock.weigh(condition),
        Weighing {
            edge: Some(Edge::Begins),
            again: Some(CLOCK_EVERY),
        }
    );
    let mut due = wake(&mut warnings, now).expect("a standing warning");
    for weighing in 1..=5 {
        assert_eq!(due, now + CLOCK_EVERY);
        assert_eq!(wake(&mut warnings, now), None, "one wake at a time");
        now = due;
        if weighing == 5 {
            condition = None;
        }
        warnings.woken(now);
        let weighed = warnings.clock.weigh(condition);
        if weighing == 5 {
            assert_eq!(
                weighed,
                Weighing {
                    edge: Some(Edge::Over),
                    again: None,
                }
            );
            assert_eq!(wake(&mut warnings, now), None, "nothing stands");
        } else {
            assert_eq!(
                weighed,
                Weighing {
                    edge: None,
                    again: Some(CLOCK_EVERY),
                }
            );
            due = wake(&mut warnings, now).expect("it still stands");
        }
    }
}

/// A warning that begins again before the last one's wake has fired is
/// weighed at that wake. No second line of wakes starts.
#[test]
fn a_warning_that_begins_again_keeps_the_wake_it_has() {
    let start = Instant::now();
    let mut warnings = Warnings::new();
    let stands = Some(Duration::from_secs(600));
    assert_eq!(warnings.clock.weigh(stands).edge, Some(Edge::Begins));
    let due = wake(&mut warnings, start).expect("a standing warning");
    assert_eq!(warnings.clock.weigh(None).edge, Some(Edge::Over));
    assert_eq!(warnings.clock.weigh(stands).edge, Some(Edge::Begins));
    assert_eq!(wake(&mut warnings, start + CLOCK_EVERY / 2), None);
    warnings.woken(due);
    assert_eq!(wake(&mut warnings, due), Some(due + CLOCK_EVERY));
}

/// A warning only an event can end asks for no wake. The stall is that
/// warning; standing it beside a clear clock arms nothing.
///
/// Red edit: have the stall answer an interval.
#[test]
fn a_warning_that_ends_with_an_event_asks_for_no_wake() {
    let mut warnings = Warnings::new();
    assert_eq!(warnings.stall.weigh(Some(())), Some(Edge::Begins));
    assert_eq!(warnings.stall.again(), None);
    assert_eq!(wake(&mut warnings, Instant::now()), None);
}

/// **The clock's warning ends with time.** Setting the clock is nothing the
/// owner handles. A standing stall beside it does not move the wake.
///
/// Red edit: drop the clock's interval out of the wake.
#[test]
fn the_clock_warning_ends_with_time() {
    let mut warnings = Warnings::new();
    let now = Instant::now();
    let weighed = warnings.clock.weigh(Some(Duration::from_secs(600)));
    assert_eq!(weighed.again, Some(CLOCK_EVERY));
    assert_eq!(warnings.stall.weigh(Some(())), Some(Edge::Begins));
    assert_eq!(wake(&mut warnings, now), Some(now + CLOCK_EVERY));
}
