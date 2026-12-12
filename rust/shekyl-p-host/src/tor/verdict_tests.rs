// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The verdict's readers, on a hand clock: what stands, on which route,
//! and how old.

use std::sync::Arc;

use shekyl_timing_engine::{Clock, ManualClock, Tick};
use shekyl_tor_control_client::supervisor::{Directories, Inbound, InboundCause, VERDICT_FRESH};
use shekyl_types::PSlot;

use super::{Confirmations, OnionReading, OnionReadings, Verdicts, WakeClock, NANOS_PER_SECOND};

const SLOT: PSlot = PSlot::from_raw(3);

struct Rig {
    clock: Arc<ManualClock>,
    verdicts: Arc<Verdicts>,
    confirmations: Confirmations,
    readings: OnionReadings,
}

fn rig() -> Rig {
    let clock = Arc::new(ManualClock::new(Tick::new(0)));
    let verdicts = Verdicts::new(Arc::clone(&clock) as Arc<dyn WakeClock>);
    Rig {
        clock,
        confirmations: Confirmations::new(Arc::clone(&verdicts), SLOT),
        readings: OnionReadings::new(Arc::clone(&verdicts)),
        verdicts,
    }
}

impl Rig {
    /// A reachable verdict whose evidence is taken at the clock's reading
    /// now.
    fn reachable(&self, directories: Directories) -> Inbound {
        Inbound::Reachable {
            evidence_at: self.clock.now().get(),
            asleep: self.clock.asleep(),
            directories,
        }
    }

    fn at_seconds(&self, seconds: u64) {
        self.clock.set(Tick::new(seconds * NANOS_PER_SECOND));
    }
}

fn bound() -> u64 {
    VERDICT_FRESH.as_secs()
}

/// **Each verdict reads as its own state, and only one of them confirms.**
/// Fails if a probe that came back with no directory counted mints a
/// confirmation, if an unreachable onion reads as pending, or if the
/// confirmation names a slot other than the host's.
#[test]
fn each_verdict_reads_as_its_state_and_one_confirms() {
    let rig = rig();
    assert_eq!(rig.readings.read(), OnionReading::NoRoute);
    assert!(rig.confirmations.confirmed().is_none());

    let mark = rig.verdicts.route_up();
    assert_eq!(rig.readings.read(), OnionReading::Pending, "no verdict");

    rig.verdicts.inbound(mark, Inbound::NotOffered);
    assert_eq!(rig.readings.read(), OnionReading::Pending);

    rig.verdicts.inbound(mark, Inbound::Publishing { since: 0 });
    assert_eq!(rig.readings.read(), OnionReading::Pending);
    assert!(rig.confirmations.confirmed().is_none());

    rig.verdicts
        .inbound(mark, rig.reachable(Directories::Unmatched));
    assert_eq!(rig.readings.read(), OnionReading::ProbeAlone);
    assert!(
        rig.confirmations.confirmed().is_none(),
        "the probe alone is not a confirmation"
    );

    rig.verdicts.inbound(mark, rig.reachable(Directories::Held));
    assert_eq!(rig.readings.read(), OnionReading::Confirmed);
    let confirmed = rig.confirmations.confirmed().expect("confirmed");
    assert_eq!(confirmed.slot(), SLOT);

    rig.verdicts.inbound(
        mark,
        Inbound::Unreachable {
            cause: InboundCause::ProbeTimedOut,
            since: rig.clock.now().get(),
        },
    );
    rig.clock
        .set(Tick::new(rig.clock.now().get() + 7 * NANOS_PER_SECOND));
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unreachable {
            cause: InboundCause::ProbeTimedOut,
            age: 7
        },
        "the verdict's own age, in awake seconds"
    );
    assert!(rig.confirmations.confirmed().is_none());
}

/// **The sequence the instance says around Tor's network going down mints
/// nothing until the check returns** (`TOR_SUPERVISOR.md` §4.5; Rick,
/// 2026-12-11). The verdicts are fed by hand, in the order the core says
/// them: `NetworkDown`, then `Publishing` at Tor's clear, then the check's
/// `Reachable`. Fails if the host mints on `NetworkDown` or on the
/// `Publishing` that follows.
///
/// This holds the host's half only. That the core says `NetworkDown` at
/// Tor's statement is the core's own test (`core/tests/network_down.rs`),
/// and the two together are the falsifier's run on real Tor.
#[test]
fn nothing_confirms_while_tor_says_its_network_is_down() {
    let rig = rig();
    let mark = rig.verdicts.route_up();
    rig.verdicts.inbound(mark, rig.reachable(Directories::Held));
    assert!(rig.confirmations.confirmed().is_some());

    let down_at = rig.clock.now().get() + 600 * NANOS_PER_SECOND;
    rig.clock.set(Tick::new(down_at));
    rig.verdicts.inbound(
        mark,
        Inbound::Unreachable {
            cause: InboundCause::NetworkDown,
            since: down_at,
        },
    );
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unreachable {
            cause: InboundCause::NetworkDown,
            age: 0
        }
    );
    assert!(rig.confirmations.confirmed().is_none());

    let cleared_at = down_at + 1_200 * NANOS_PER_SECOND;
    rig.clock.set(Tick::new(cleared_at));
    rig.verdicts
        .inbound(mark, Inbound::Publishing { since: cleared_at });
    assert_eq!(rig.readings.read(), OnionReading::Pending);
    assert!(
        rig.confirmations.confirmed().is_none(),
        "Tor's clear is not the check"
    );

    rig.clock.set(Tick::new(cleared_at + 15 * NANOS_PER_SECOND));
    rig.verdicts.inbound(mark, rig.reachable(Directories::Held));
    assert_eq!(rig.readings.read(), OnionReading::Confirmed);
    assert!(rig.confirmations.confirmed().is_some());
}

/// **A confirmation is as young as its evidence, read at the call.** One
/// second inside the bound it is minted; at the bound it is not, and the
/// row reads unchecked. Fails if the age is taken when the verdict arrives
/// and not when it is read, which is how a stalled instance would keep
/// confirming.
#[test]
fn the_age_is_read_at_the_call() {
    let rig = rig();
    let mark = rig.verdicts.route_up();
    rig.verdicts.inbound(mark, rig.reachable(Directories::Held));

    rig.at_seconds(bound() - 1);
    assert_eq!(rig.readings.read(), OnionReading::Confirmed);
    assert!(rig.confirmations.confirmed().is_some());

    rig.at_seconds(bound());
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unchecked { age: bound() }
    );
    assert!(rig.confirmations.confirmed().is_none());
}

/// **The machine's sleep ages the evidence.** The tick does not move
/// across a sleep; the sleep total does. Fails if the age is awake time
/// alone: a persona that slept three hours would confirm on evidence from
/// before the sleep.
#[test]
fn a_sleep_ages_the_evidence() {
    let rig = rig();
    let mark = rig.verdicts.route_up();
    rig.at_seconds(10);
    rig.verdicts.inbound(mark, rig.reachable(Directories::Held));

    rig.clock.sleep((bound() - 1) * NANOS_PER_SECOND);
    assert_eq!(rig.readings.read(), OnionReading::Confirmed);

    rig.clock.sleep(NANOS_PER_SECOND);
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unchecked { age: bound() }
    );
    assert!(rig.confirmations.confirmed().is_none());
}

/// **A publish that no verdict follows goes unchecked.** Fails if an
/// instance that published and then stopped checking reads as pending
/// for ever.
#[test]
fn a_publish_with_no_verdict_goes_unchecked() {
    let rig = rig();
    let mark = rig.verdicts.route_up();
    rig.verdicts.inbound(mark, Inbound::Publishing { since: 0 });

    rig.at_seconds(bound() - 1);
    assert_eq!(rig.readings.read(), OnionReading::Pending);
    rig.at_seconds(bound());
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unchecked { age: bound() }
    );
}

/// **A route on which no onion is offered goes unchecked at the bound,**
/// whether the instance said nothing or said no onion is offered. Fails
/// if an instance that never offers its onion reads as a first check
/// pending for ever, which never raises the alarm the bond needs.
#[test]
fn a_route_with_no_onion_offered_goes_unchecked() {
    for said in [None, Some(Inbound::NotOffered)] {
        let rig = rig();
        let mark = rig.verdicts.route_up();
        if let Some(verdict) = said {
            rig.verdicts.inbound(mark, verdict);
        }
        rig.at_seconds(bound() - 1);
        assert_eq!(rig.readings.read(), OnionReading::Pending, "{said:?}");
        rig.at_seconds(bound());
        assert_eq!(
            rig.readings.read(),
            OnionReading::Unchecked { age: bound() },
            "{said:?}"
        );
    }
}

/// **The machine's sleep ages a publish as it ages evidence.** Fails if a
/// persona that published and then slept past the bound reads as a first
/// check pending at the wake.
#[test]
fn a_sleep_ages_a_publish() {
    let rig = rig();
    let mark = rig.verdicts.route_up();
    rig.verdicts.inbound(mark, Inbound::Publishing { since: 0 });
    rig.clock.sleep((bound() - 1) * NANOS_PER_SECOND);
    assert_eq!(rig.readings.read(), OnionReading::Pending);
    rig.clock.sleep(NANOS_PER_SECOND);
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unchecked { age: bound() }
    );
}

/// **A publish after a finding starts its own stretch.** A republish on a
/// route that held a verdict is pending for the bound from the republish,
/// not from the route's rise. Fails if the stretch is aged from the route,
/// so a republish late in a long-lived route reads unchecked at once.
#[test]
fn a_publish_after_a_finding_starts_its_own_stretch() {
    let rig = rig();
    let mark = rig.verdicts.route_up();
    rig.at_seconds(10);
    rig.verdicts.inbound(mark, rig.reachable(Directories::Held));
    let republished = 2 * bound();
    rig.at_seconds(republished);
    rig.verdicts.inbound(
        mark,
        Inbound::Publishing {
            since: republished * NANOS_PER_SECOND,
        },
    );
    rig.at_seconds(republished + bound() - 1);
    assert_eq!(rig.readings.read(), OnionReading::Pending);
    rig.at_seconds(republished + bound());
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unchecked { age: bound() }
    );
}

/// **The core's publish stamp is not the stretch's clock.** `since` is a
/// bare tick with no sleep total, and it is not when this host's stretch
/// began. Fails if a publish stamped at the origin reads unchecked on a
/// route that has just risen, or a republish stamped at the origin reads
/// unchecked when the finding has just ended.
#[test]
fn a_publish_stamp_is_not_the_stretch_clock() {
    let rig = rig();
    rig.at_seconds(bound());
    let mark = rig.verdicts.route_up();
    rig.verdicts.inbound(mark, Inbound::Publishing { since: 0 });
    assert_eq!(
        rig.readings.read(),
        OnionReading::Pending,
        "a route that just rose is pending, whatever `since` says"
    );

    rig.at_seconds(2 * bound());
    rig.verdicts.inbound(mark, rig.reachable(Directories::Held));
    rig.verdicts.inbound(mark, Inbound::Publishing { since: 0 });
    assert_eq!(rig.readings.read(), OnionReading::Pending);
    rig.at_seconds(3 * bound() - 1);
    assert_eq!(rig.readings.read(), OnionReading::Pending);
    rig.at_seconds(3 * bound());
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unchecked { age: bound() }
    );
}

/// **A suspend between an anchor's two reads is in the stretch's age.**
/// The sleep total is read first. Fails if the tick is read first: the
/// suspend is then in the stored total and in neither half of the age, and
/// a route that slept past the bound at its rise stays pending.
#[test]
fn a_suspend_inside_an_anchor_ages_the_stretch() {
    let rig = rig();
    rig.clock.suspend_between_reads(bound() * NANOS_PER_SECOND);
    let _mark = rig.verdicts.route_up();
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unchecked { age: bound() }
    );
}

/// **A suspend between a reading's two reads is in the age.** The tick is
/// read first. Fails if the sleep total is read first: the suspend is in
/// neither half, and evidence that slept past the bound while it was being
/// read stays fresh.
#[test]
fn a_suspend_inside_a_reading_ages_the_evidence() {
    let rig = rig();
    let mark = rig.verdicts.route_up();
    rig.verdicts.inbound(mark, rig.reachable(Directories::Held));
    assert_eq!(rig.readings.read(), OnionReading::Confirmed);
    rig.clock.suspend_between_reads(bound() * NANOS_PER_SECOND);
    assert_eq!(
        rig.readings.read(),
        OnionReading::Unchecked { age: bound() }
    );
}

/// **A verdict belongs to the route it was given on.** A verdict or a fall
/// carrying an old route's mark changes nothing; a new route starts with
/// no verdict; a fall of the current route, and a stop, leave none. Fails
/// if a verdict from before a restart of Tor confirms the onion after it.
#[test]
fn a_verdict_belongs_to_its_route() {
    let rig = rig();
    let first = rig.verdicts.route_up();
    rig.verdicts
        .inbound(first, rig.reachable(Directories::Held));
    assert!(rig.confirmations.confirmed().is_some());

    let second = rig.verdicts.route_up();
    assert_eq!(
        rig.readings.read(),
        OnionReading::Pending,
        "a new route has no verdict"
    );
    rig.verdicts
        .inbound(first, rig.reachable(Directories::Held));
    assert_eq!(
        rig.readings.read(),
        OnionReading::Pending,
        "the old route's verdict is not kept"
    );

    rig.verdicts
        .inbound(second, rig.reachable(Directories::Held));
    assert!(!rig.verdicts.route_down(first), "not the current route");
    assert_eq!(rig.readings.read(), OnionReading::Confirmed);

    assert!(rig.verdicts.route_down(second));
    assert_eq!(
        rig.readings.read(),
        OnionReading::NoRoute,
        "a fallen route is not a pending check"
    );
    assert!(rig.confirmations.confirmed().is_none());

    let third = rig.verdicts.route_up();
    rig.verdicts
        .inbound(third, rig.reachable(Directories::Held));
    rig.verdicts.stopped();
    assert!(
        rig.confirmations.confirmed().is_none(),
        "a stopped host confirms nothing"
    );
}

/// **The watch moves when there is something new to read, and only then.**
/// A route, a kept verdict, a fall of the current route, the instance's
/// word that the machine slept, and a stop each move it; a verdict or a
/// fall for an old route does not. Fails if the alarm producer would miss
/// a wake, or be woken by what changed nothing.
#[test]
fn the_watch_moves_when_the_reading_may_have() {
    let rig = rig();
    let moved = rig.readings.moved();
    let at = || *moved.borrow();

    let before = at();
    let first = rig.verdicts.route_up();
    assert_ne!(at(), before, "a route");

    let before = at();
    rig.verdicts
        .inbound(first, rig.reachable(Directories::Held));
    assert_ne!(at(), before, "a kept verdict");

    let before = at();
    rig.verdicts.resumed();
    assert_ne!(at(), before, "the machine slept");

    let second = rig.verdicts.route_up();
    let before = at();
    rig.verdicts
        .inbound(first, rig.reachable(Directories::Held));
    assert!(!rig.verdicts.route_down(first));
    assert_eq!(at(), before, "an old route's verdict and fall");

    assert!(rig.verdicts.route_down(second));
    assert_ne!(at(), before, "the current route's fall");

    let before = at();
    rig.verdicts.stopped();
    assert_ne!(at(), before, "a stop");
}
