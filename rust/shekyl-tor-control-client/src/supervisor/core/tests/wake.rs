// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A wake, and what other clocks aged in the sleep (`TOR_SUPERVISOR.md`
//! §5, "Resumed from suspend"; Rick, 2026-12-05).
//!
//! The core's clock leaves a sleep out. Three things do not: the evidence
//! behind a `Reachable`, which is as old as the world made it; the
//! descriptor's lifetime, which the directories count; and the next check,
//! which the verdict from before the sleep is waiting on. The machine's
//! sleep total comes in with [`Input::Slept`], and a wake with
//! [`Input::Resumed`] after it, as the driver folds them.

use std::time::Duration;

use shekyl_timing_engine::{Asleep, Clock, ManualClock, Tick};

use super::super::super::posture::{Directories, Inbound};
use super::super::{Core, Input, Step};
use super::overdue::{jump_probes, lifetime, reached, served_to};
use super::probe::{probes, published, run_timed, secs, uploaded};
use super::{policy, replied};

/// A machine that has slept `seconds` in all.
fn slept(seconds: u64) -> Asleep {
    let clock = ManualClock::new(Tick::new(0));
    clock.sleep(secs(seconds));
    clock.asleep()
}

/// The wake as the driver folds it at `at`: the sleep total, then the
/// resume. Returns the resume's step.
fn wake(core: &mut Core, total: Asleep, at: u64) -> Step {
    core.on(Input::Slept { total }, at);
    core.on(
        Input::Resumed {
            late_by: Duration::from_secs(60),
        },
        at,
    )
}

fn onion_age(core: &Core, now: u64, asleep: Asleep) -> u64 {
    core.view(now, asleep)
        .onion
        .expect("an onion is offered")
        .age
}

/// A published core whose round's probe is in flight, minted at the
/// returned moment.
fn in_flight(round_at: u64) -> (Core, u64) {
    let mut core = published();
    core.on(
        Input::UploadRoundStarted {
            descriptor: super::D0,
        },
        round_at,
    );
    core.on(
        Input::FirstUploaded {
            descriptor: super::D0,
            draw: 0,
        },
        round_at,
    );
    core.on(uploaded(0), round_at + secs(5));
    let (probe_at, step) = run_timed(&mut core, round_at + secs(20));
    assert_eq!(probes(&step), 1, "the round's probe");
    core.on(
        Input::ProbeDialed {
            minted_at: probe_at,
        },
        probe_at,
    );
    (core, probe_at)
}

/// The age of a `Reachable` counts the sleep since its probe came back,
/// read at the ask: an ask between the wake and the fold that reports the
/// sleep already shows it, and the fold does not count it twice. An age
/// on the core's clock alone reads a verdict from before a three-hour
/// sleep as seconds old, and fails this.
#[test]
fn a_reachable_is_as_old_as_the_sleep_made_it() {
    let (mut core, _) = reached(secs(100));
    let Inbound::Reachable { evidence_at, .. } = core.status().inbound else {
        panic!("{:?}", core.status().inbound);
    };
    let now = evidence_at + secs(40);
    assert_eq!(onion_age(&core, now, Asleep::NONE), 40);
    let three_hours = 3 * 60 * 60;
    let total = slept(three_hours);
    assert_eq!(
        onion_age(&core, now, total),
        40 + three_hours,
        "asked before the core heard of the sleep"
    );
    core.on(Input::Slept { total }, now);
    assert_eq!(onion_age(&core, now, total), 40 + three_hours);
    assert_eq!(
        core.status().inbound,
        Inbound::Reachable {
            evidence_at,
            asleep: Asleep::NONE,
            directories: Directories::Unmatched,
        },
        "the evidence stays where it was taken"
    );
}

/// The probe minted at `minted` was taken at `at`, with the machine's sleep
/// total as the take read it.
fn taken(minted: u64, at: u64, asleep: Asleep) -> Input {
    Input::ProbeArrived {
        minted_at: minted,
        arrived_at: at,
        asleep,
    }
}

/// A probe taken by the handshake before a sleep, and folded after the
/// wake, is dated before the sleep: its verdict is an hour old at once.
/// The sleep total can move again before the fold (a second sleep, or the
/// two clock reads behind it settling), and the take is still dated on the
/// total it read. One taken after the wake is new. Dating a take on the
/// core's total at the fold, or on the total before its last move, fails
/// the first half.
#[test]
fn a_take_from_before_the_sleep_is_dated_before_it() {
    let (mut core, minted) = in_flight(0);
    let at = minted + secs(5);
    let hour = 60 * 60;
    let total = slept(hour);
    // The clock stood still in the sleep: the wake's fold is a second of
    // awake time after the take.
    let woke = at + secs(1);
    core.on(Input::Slept { total }, woke);
    let more = slept(hour + 1);
    core.on(Input::Slept { total: more }, woke);
    core.on(taken(minted, at, Asleep::NONE), woke);
    assert_eq!(
        core.status().inbound,
        Inbound::Reachable {
            evidence_at: at,
            asleep: Asleep::NONE,
            directories: Directories::Unmatched,
        }
    );
    assert_eq!(onion_age(&core, woke, more), 2 + hour);

    let (mut core, minted) = in_flight(0);
    let total = slept(hour);
    let woke = minted + secs(1);
    core.on(Input::Slept { total }, woke);
    let at = woke + secs(4);
    core.on(taken(minted, at, total), at);
    assert_eq!(
        core.status().inbound,
        Inbound::Reachable {
            evidence_at: at,
            asleep: total,
            directories: Directories::Unmatched,
        }
    );
    assert_eq!(onion_age(&core, at + secs(2), total), 2);
}

/// A wake moves a scheduled probe to the wake plus the delay's floor, when
/// it stood later as well as when it stood earlier. Moving it only later,
/// as before, leaves the verdict from before the sleep standing for the
/// rest of a long delay, and fails this.
#[test]
fn a_wake_pulls_a_scheduled_probe_to_the_floor() {
    let floor = super::super::duration_ns(policy().probe_after_min);
    let mut core = published();
    core.on(
        Input::UploadRoundStarted {
            descriptor: super::D0,
        },
        0,
    );
    core.on(
        Input::FirstUploaded {
            descriptor: super::D0,
            draw: 0,
        },
        0,
    );
    // The longest delay: the floor and the whole of its range.
    let longest = super::super::duration_ns(policy().probe_after_max);
    core.on(uploaded(longest - floor), secs(5));
    assert_eq!(
        core.probe.due(),
        Some(secs(5) + longest),
        "{:?}",
        core.probe
    );
    let woke = secs(6);
    wake(&mut core, slept(600), woke);
    assert_eq!(core.probe.due(), Some(woke + floor), "{:?}", core.probe);
    // And later, when it stood inside the floor.
    let woke = woke + floor - secs(1);
    wake(&mut core, slept(1_200), woke);
    assert_eq!(core.probe.due(), Some(woke + floor), "{:?}", core.probe);
}

/// With no check in hand a wake schedules one at the floor, under a
/// round's gates, and Tor's own report of the jump then asks for no
/// second one. A core that is not Running schedules none. A wake that
/// only restarts windows leaves the verdict from before the sleep
/// standing until Tor next uploads, and fails this.
#[test]
fn a_wake_with_no_check_in_hand_schedules_one() {
    let floor = super::super::duration_ns(policy().probe_after_min);
    let (mut core, _) = reached(0);
    assert_eq!(core.probe.due(), None, "{:?}", core.probe);
    let woke = secs(500);
    wake(&mut core, slept(3 * 60 * 60), woke);
    assert_eq!(core.probe.due(), Some(woke + floor), "{:?}", core.probe);
    let jumped = core.on(Input::ClockJumped, woke + secs(1));
    assert_eq!(jump_probes(&jumped), 0, "{:?}", jumped.actions());
    replied(&mut core, woke + secs(1));
    let (at, step) = run_timed(&mut core, woke + floor);
    assert_eq!(
        (at, probes(&step)),
        (woke + floor, 1),
        "{:?}",
        step.actions()
    );

    let (mut core, _) = Core::start(policy(), 0);
    wake(&mut core, slept(600), secs(5));
    assert_eq!(core.probe.due(), None, "{:?}", core.probe);
}

/// The descriptor's lifetime is the directories', and their clocks ran
/// through the sleep: the anchor stays where it was and the sleep counts
/// against it. A sleep shorter than what is left moves the check earlier
/// by the sleep. Restarting the lifetime at the wake, as before, puts the
/// check a whole lifetime after it, and fails this.
#[test]
fn a_sleep_counts_against_the_descriptors_lifetime() {
    let (mut core, first) = reached(0);
    assert_eq!(core.overdue_due(), Some(first + lifetime()));
    let hour = 60 * 60;
    let woke = secs(1_000);
    wake(&mut core, slept(hour), woke);
    assert_eq!(
        core.overdue_due(),
        Some(first + lifetime() - secs(hour)),
        "an hour of the lifetime went by in the sleep"
    );
    assert_eq!(
        core.lifetime_from.map(|anchor| anchor.at),
        Some(first),
        "the anchor is left where it is"
    );
}

/// A sleep longer than what was left of the lifetime: the directories may
/// already have dropped the descriptor, and the check is due at the wake
/// plus the floor, which leaves Tor's own upload to go first. The wake's
/// own probe comes back meanwhile, which is no upload and moves nothing.
/// The check fires at the floor, once, and publishes the onion again.
/// Fails if the check fires at the wake itself, or waits a lifetime of
/// awake time.
#[test]
fn a_long_sleep_leaves_the_overdue_check_at_the_wake_floor() {
    let wake_floor = super::super::duration_ns(policy().wake_floor);
    let (mut core, _) = reached(0);
    let woke = secs(1_000);
    let total = slept(4 * 60 * 60);
    wake(&mut core, total, woke);
    assert_eq!(core.overdue_due(), Some(woke + wake_floor));
    let (probe_at, step) = run_timed(&mut core, woke + secs(60));
    assert_eq!(probes(&step), 1, "the wake's probe");
    core.on(
        Input::ProbeDialed {
            minted_at: probe_at,
        },
        probe_at,
    );
    let back = probe_at + secs(5);
    core.on(taken(probe_at, back, total), back);
    assert_eq!(core.overdue_due(), Some(woke + wake_floor));
    let (asked, republished) = served_to(&mut core, woke + wake_floor + secs(1));
    assert_eq!(
        asked,
        [woke + wake_floor],
        "the check fires once, at the floor"
    );
    assert_eq!(republished, asked, "and publishes the onion again");
}

/// Tor's own round, begun inside the floor, is the fresh upload: the
/// check does not fire, and the next lifetime counts from that round's
/// first upload. Fails if the floor is not a wait for exactly this.
#[test]
fn tors_own_round_after_a_wake_holds_the_overdue_check() {
    let wake_floor = super::super::duration_ns(policy().wake_floor);
    let (mut core, _) = reached(0);
    let woke = secs(1_000);
    wake(&mut core, slept(4 * 60 * 60), woke);
    let round_at = woke + secs(30);
    core.on(
        Input::UploadRoundStarted {
            descriptor: super::D0,
        },
        round_at,
    );
    core.on(
        Input::FirstUploaded {
            descriptor: super::D0,
            draw: 0,
        },
        round_at,
    );
    assert_eq!(core.overdue_due(), None, "a round is open");
    core.on(uploaded(0), round_at + secs(5));
    assert_eq!(core.overdue_due(), Some(round_at + lifetime()));
    let (asked, _) = served_to(&mut core, woke + wake_floor + secs(600));
    assert_eq!(asked, Vec::<u64>::new(), "{asked:?}");
}
