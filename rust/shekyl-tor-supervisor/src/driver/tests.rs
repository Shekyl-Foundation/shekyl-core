// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The driver's pure decisions: which keys a sample asks, when a wait is a
//! sleep, what a death folds, and the one pin class the core and the posture
//! share.

use std::path::PathBuf;
use std::time::Duration;

use super::*;
use crate::classify_pin;
use shekyl_tor_control_client::binary::{AskFailure, TorVersion};
use shekyl_tor_control_client::supervisor::{wire_cause, Cause};
use shekyl_tor_status::TorCause;

/// A bootstrap sample does not ask Tor about its network. A Running
/// sample does (§4.2): "no circuit" during bootstrap is not a statement.
#[test]
fn a_bootstrap_sample_does_not_ask_tor_about_its_network() {
    let bootstrap = sample_keys(false);
    assert!(!bootstrap.iter().any(|key| key == NETWORK_LIVENESS));
    assert!(!bootstrap.iter().any(|key| key == CIRCUIT_ESTABLISHED));
    let running = sample_keys(true);
    assert!(running.iter().any(|key| key == NETWORK_LIVENESS));
    assert!(running.iter().any(|key| key == CIRCUIT_ESTABLISHED));
    assert!(running.starts_with(&bootstrap));
}

/// A consensus ask that fails is a process fault: the control ended
/// (the core holds the reply bound, so no ask here times out). Tor having
/// no `valid-after` yet, or no wall time to compare, is no clock input.
/// Fails if `consensus_sample` turns a failed ask into `Ok(None)`: the
/// supervisor would keep a dead control connection and never name the
/// clock.
#[test]
fn a_failed_consensus_ask_is_a_process_fault_and_a_missing_consensus_is_not() {
    let closed = DaemonTorStartError::Control(
        shekyl_tor_control_client::control::ControlError::ConnectionClosed,
    );
    let gone = DaemonTorStartError::Died(None);
    assert_eq!(
        consensus_sample(Err(&closed), Some(1)),
        Err(Input::ControlEnded)
    );
    assert_eq!(
        consensus_sample(Err(&gone), Some(1)),
        Err(Input::ControlEnded)
    );
    assert_eq!(consensus_sample(Ok(None), Some(1)), Ok(None));
    assert_eq!(consensus_sample(Ok(Some(10)), None), Ok(None));
    assert_eq!(
        consensus_sample(Ok(Some(10)), Some(20)),
        Ok(Some(Input::ConsensusClock {
            valid_after: 10,
            wall: 20,
        }))
    );
}

fn secs(seconds: u64) -> u64 {
    seconds * 1_000_000_000
}

fn duration_ns_of(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).expect("fits")
}

/// At a wake other producers fire too, so a cell can hold a value when
/// the late wait returns. The pass folds the sleep before it, so it is
/// judged on windows that start at the wake (§5, "Resumed from
/// suspend"). The one cell this loop keeps is the forward listener; a
/// host's own facts are its own loop's, which reads the wake by the same
/// rule ([`slept`]). Folding the cells ahead of the lead fails
/// this; so does judging the sleep only when a deadline woke the loop.
#[test]
fn a_wake_with_a_cell_waiting_folds_the_resume_first() {
    use shekyl_tor_control_client::control::RESUMED_AFTER;
    let due = secs(30);
    let woke = due + duration_ns_of(RESUMED_AFTER) + secs(1);
    let batch = led(
        lead(slept(Some(due), 0, woke), Asleep::NONE, Asleep::NONE),
        vec![Input::EndpointReady],
    );
    assert!(
        matches!(
            batch.as_slice(),
            [Input::Resumed { .. }, Input::EndpointReady]
        ),
        "the resume is folded first: {batch:?}"
    );
    let on_time = due + duration_ns_of(RESUMED_AFTER);
    let batch = lead(slept(Some(due), 0, on_time), Asleep::NONE, Asleep::NONE);
    assert_eq!(batch, [], "a wake on time is not a sleep");
}

/// The process clock leaves a sleep out, so a wait is not late by one.
/// The machine's sleep total is what shows it. The total is stored on the
/// core, not folded, and a move past `RESUMED_AFTER` is a wake, said once
/// with the longer of the sleep and the wait's lateness. A short move is
/// no wake. A driver that reads only the wait's lateness sees no suspend
/// on Linux or macOS, and fails this.
#[test]
fn a_sleep_the_clock_left_out_is_a_wake() {
    use shekyl_timing_engine::{ManualClock, Tick};
    use shekyl_tor_control_client::control::RESUMED_AFTER;
    let clock = ManualClock::new(Tick::new(0));
    let before = clock.asleep();
    // The wait returned on time by the process clock.
    let on_time = slept(Some(secs(30)), 0, secs(30));
    assert_eq!(on_time, None);

    clock.sleep(secs(2));
    let short = clock.asleep();
    assert_eq!(
        lead(on_time, before, short),
        [],
        "a short sleep is stored on the core and is no wake"
    );

    // Past the bound: a move of exactly the bound is no wake, as a wait
    // late by exactly it is none.
    clock.sleep(duration_ns_of(RESUMED_AFTER) + secs(1));
    let long = clock.asleep();
    let slept_for = Duration::from_nanos(long.since(short));
    assert_eq!(
        lead(on_time, short, long),
        [Input::Resumed { late_by: slept_for }],
        "the wake, once"
    );

    // A late wait and a sleep in the same pass are one wake.
    let late = slept(
        Some(secs(30)),
        0,
        secs(30) + duration_ns_of(RESUMED_AFTER) + secs(5),
    );
    let both = lead(late, short, long);
    assert!(
        matches!(
            both.as_slice(),
            [Input::Resumed { late_by }] if Some(*late_by) == late.max(Some(slept_for))
        ),
        "{both:?}"
    );
    assert_eq!(lead(None, long, long), [], "nothing moved");
}

/// A deadline already past when the wait began has no time left; a
/// return more than `RESUMED_AFTER` later is still a sleep. With no
/// deadline armed nothing is late.
#[test]
fn a_wait_is_late_against_the_deadline_it_was_armed_with() {
    use shekyl_tor_control_client::control::RESUMED_AFTER;
    let after = duration_ns_of(RESUMED_AFTER);
    assert_eq!(slept(Some(secs(5)), secs(10), secs(10) + after), None);
    assert_eq!(
        slept(Some(secs(5)), secs(10), secs(11) + after),
        Some(Duration::from_nanos(secs(1) + after))
    );
    assert_eq!(slept(None, 0, secs(3600)), None);
}

/// An exit reaches the phase with its code. A stop does not. Swapping
/// the arms fails this.
#[test]
fn an_exit_reaches_the_phase_and_a_stop_does_not() {
    assert_eq!(
        observed_death(TorDeath::Exited { code: Some(9) }),
        Some(Input::ProcessEnded { exit_code: Some(9) })
    );
    assert_eq!(
        observed_death(TorDeath::Exited { code: None }),
        Some(Input::ProcessEnded { exit_code: None })
    );
    assert_eq!(observed_death(TorDeath::Stopped), None);
}

/// **One class for the core and the posture.** A missed discovery and a
/// platform with no managed Tor are their own inputs; every other refusal
/// is a binary that was found and refused, an install defect on the wire.
/// The host's warning speaks the cause this match gives, so the two cannot
/// disagree. Red edit: classify a refusal as missing, or give the core
/// and the posture two matches.
#[test]
fn a_refused_pin_is_one_class_for_the_core_and_the_posture() {
    let missing = TorBinaryError::NotFound {
        searched: vec![PathBuf::from("/srv/missing/tor")],
    };
    let class = classify_pin(&missing);
    assert_eq!(class.input, Input::BundleMissing);
    assert_eq!(class.cause, Cause::BundleMissing);

    let unavailable = TorBinaryError::Unavailable {
        reason: "no bundle for this target",
    };
    let class = classify_pin(&unavailable);
    assert_eq!(class.input, Input::Unavailable);
    assert_eq!(class.cause, Cause::Unavailable);

    let refused = TorBinaryError::NotAFile(PathBuf::from("/srv/tor-dir"));
    let class = classify_pin(&refused);
    assert_eq!(class.input, Input::PinRefused);
    assert_eq!(class.cause, Cause::PinRefused);
    assert_eq!(wire_cause(&class.cause), Some(TorCause::InstallDefect));

    // TB-14: a system tor that is not there is missing, as a bundle is; one
    // that is there and fails its check is refused, as a pin is.
    let system_missing = TorBinaryError::SystemNotFound {
        path: PathBuf::from("/usr/local/bin/tor"),
        install: "pkg install tor".to_owned(),
    };
    let class = classify_pin(&system_missing);
    assert_eq!(class.input, Input::BundleMissing);
    assert_eq!(class.cause, Cause::BundleMissing);
    let tor = || PathBuf::from("/usr/local/bin/tor");
    for refused in [
        TorBinaryError::NotSystemOwned {
            path: tor(),
            owner: 1001,
        },
        TorBinaryError::WritableByOthers(tor()),
        TorBinaryError::ExtendedAccessList(tor()),
        TorBinaryError::VersionUnread {
            path: tor(),
            why: AskFailure::Unfinished,
        },
        TorBinaryError::BelowFloor {
            path: tor(),
            found: TorVersion {
                major: 0,
                minor: 4,
                micro: 8,
                patch: 24,
            },
            floor: TorVersion {
                major: 0,
                minor: 4,
                micro: 9,
                patch: 2,
            },
            upgrade: "pkg upgrade tor".to_owned(),
        },
        TorBinaryError::NoProofOfWork {
            path: tor(),
            upgrade: "pkg upgrade tor".to_owned(),
        },
    ] {
        let class = classify_pin(&refused);
        assert_eq!(class.input, Input::PinRefused, "{refused}");
        assert_eq!(
            wire_cause(&class.cause),
            Some(TorCause::InstallDefect),
            "{refused}"
        );
    }
}

/// **A running re-check's refusal is said, with the error** (Rick,
/// 2026-11-12): the status carries no path, so the log does. The first
/// pin's refusal is the start's announcement and is not said twice. The
/// host's words for it are its own (the daemon's names the file and the
/// reason). Fails if the re-check's error is thrown away, or the first is
/// said again.
#[test]
fn a_re_checks_refusal_is_said_with_its_error() {
    let refused = TorBinaryError::NotExecutable(PathBuf::from("/srv/tor/tor"));
    assert!(
        PinCheck::Start.refusal(&refused).is_none(),
        "the first pin's refusal is the start's to announce"
    );
    assert!(
        matches!(
            PinCheck::Recheck.refusal(&refused),
            Some(Said::PinRefused(TorBinaryError::NotExecutable(path)))
                if path == std::path::Path::new("/srv/tor/tor")
        ),
        "a re-check's refusal is said, with its error"
    );
}
