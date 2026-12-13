// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wait for silence (Rick, 2026-12-12), on plain ticks. Each test names
//! the edit that makes it fail.

use std::time::Duration;

use shekyl_tor_control_client::supervisor::{CHECK_SPACING, MISSED_CHECK_LONGEST};

use super::{Heard, Silence, LEAVES_CONFIRMED_WITHIN};

fn secs(seconds: u64) -> u64 {
    seconds * 1_000_000_000
}

fn spacing() -> u64 {
    u64::try_from(CHECK_SPACING.as_nanos()).expect("the spacing fits a tick")
}

/// **Silence asks one check per spacing.** With nothing heard, the wait
/// asks at each spacing from the last time it came due, once, and never in
/// between. The `after` it asks with is the last arrival, here the wait's
/// start. The edits that make this red: a wait that forgets when it came
/// due (it asks at every pass once the first spacing has passed), or one
/// that asks before the spacing.
#[test]
fn silence_asks_one_check_per_spacing() {
    let start = secs(5);
    let mut silence = Silence::new(start);
    for round in 1..=3 {
        let due = start + spacing() * round;
        assert_eq!(silence.due(), due, "round {round}");
        assert_eq!(
            silence.on_due(due - 1, true),
            None,
            "not before the spacing"
        );
        assert_eq!(
            silence.on_due(due, true),
            Some(start),
            "one ask at the spacing"
        );
        assert_eq!(silence.on_due(due, true), None, "and only one");
        assert_eq!(
            silence.on_due(due + secs(1), true),
            None,
            "and none after it"
        );
    }
}

/// **An arrival the wait has not yet heard when its deadline fires still
/// restarts it** (the review of #1825). A request one second before the
/// deadline is sent on the endpoint's channel, and the deadline's arm runs
/// before the arrival's: nothing is asked then, and the next ask is a
/// spacing after that request and names it. The edit that makes this red:
/// [`Silence::on_fire`] judging the deadline without reading the channel
/// (it asks one second after the request).
#[test]
fn an_arrival_not_yet_heard_when_the_deadline_fires_still_restarts_the_wait() {
    let start = secs(10);
    let mut silence = Silence::new(start);
    let (heard, mut hearing) = Heard::new();
    let request = start + spacing() - secs(1);
    heard.at(request);
    assert!(
        hearing.has_changed().expect("the sender lives"),
        "the arrival is sent and its arm has not run"
    );
    assert_eq!(
        silence.on_fire(&mut hearing, start + spacing(), true),
        None,
        "no ask one second after a request"
    );
    assert_eq!(silence.due(), request + spacing());
    assert_eq!(
        silence.on_fire(&mut hearing, request + spacing(), true),
        Some(request),
        "the ask comes a spacing after the request and names it"
    );
}

/// **A real request restarts the wait**, and an earlier arrival told late
/// does not move it back. The ask that follows names the request as the
/// last arrival. The edits that make this red: an arrival that is not
/// heard (the ask comes a spacing after the start), or one that moves the
/// wait back to an earlier instant.
#[test]
fn a_real_request_restarts_the_wait() {
    let mut silence = Silence::new(0);
    silence.heard(secs(500));
    silence.heard(secs(100));
    assert_eq!(
        silence.on_due(spacing(), true),
        None,
        "the request restarted it"
    );
    assert_eq!(silence.due(), secs(500) + spacing());
    assert_eq!(
        silence.on_due(secs(500) + spacing(), true),
        Some(secs(500)),
        "a check after the last arrival"
    );
}

/// **No check is wanted while the row is not confirmed.** The wait still
/// comes due each spacing, and asks for nothing until the row reads
/// confirmed. The edit that makes this red: a wait that asks whatever the
/// row reads.
#[test]
fn no_check_is_wanted_while_the_row_is_not_confirmed() {
    let mut silence = Silence::new(0);
    assert_eq!(silence.on_due(spacing(), false), None);
    assert_eq!(silence.on_due(spacing() * 2, false), None);
    assert_eq!(silence.due(), spacing() * 3, "it came due all the same");
    assert_eq!(silence.on_due(spacing() * 3, true), Some(0));
}

/// **What the endpoint tells is the latest arrival.** A later one moves it
/// and wakes the wait; an earlier one told late does neither. The edit that
/// makes this red: telling every arrival, which can move the wait back.
#[test]
fn the_endpoint_tells_the_latest_arrival() {
    let (heard, mut hearing) = Heard::new();
    heard.at(secs(10));
    assert!(hearing.has_changed().expect("the sender lives"));
    assert_eq!(*hearing.borrow_and_update(), secs(10));
    heard.at(secs(4));
    assert!(!hearing.has_changed().expect("the sender lives"));
    assert_eq!(*hearing.borrow(), secs(10));
}

/// **The row leaves `confirmed` within the spacing and one missed check**
/// after the link dies, while Tor says nothing: 1,350 s. The edits that
/// make this red: a bound without the spacing the wait asks at, or one
/// built on [`shekyl_tor_control_client::supervisor::CHECK_LONGEST`], which
/// holds only the first probe.
#[test]
fn the_row_leaves_confirmed_within_the_spacing_and_one_missed_check() {
    assert_eq!(
        LEAVES_CONFIRMED_WITHIN,
        CHECK_SPACING + MISSED_CHECK_LONGEST
    );
    assert_eq!(LEAVES_CONFIRMED_WITHIN, Duration::from_secs(1_350));
}
