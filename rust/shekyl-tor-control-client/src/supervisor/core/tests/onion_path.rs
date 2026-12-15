// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The Tor Manager's onion-path reading (`TOR_SUPERVISOR.md` §4.5a; Rick,
//! 2026-11-15): wants, facts, the on-demand check and its spacing, on the
//! core's own pathways. The check's verdicts as facts are the directory
//! check's tests (`directories.rs`). Each test names the edit that makes it
//! fail.
//!
//! A check begins when its probe is scheduled, and nothing goes out then:
//! the probe's delay is armed at the schedule, and the directory list is
//! drawn when the probe goes out, once every open round is `round_wait`
//! old (§4.5). So a test reads a check's start from the core ([`began`],
//! [`ran`]), never from an action.

use super::super::{duration_ns, Action, Core, Input, PathReading, Report, Step};
use super::super::{
    CHECK_LONGEST, CHECK_SPACING, HELD_PROBE_LONGEST, PROBE_AFTER_MAX, PROBE_LONGEST, PROBE_WITHIN,
    ROUND_WAIT,
};
use super::probe::{published, run_to, secs};

/// Fold `input` at `at`: the step, and whether a check began in it.
fn began(core: &mut Core, input: Input, at: u64) -> (Step, bool) {
    let before = core.last_check_began();
    let step = core.on(input, at);
    (step, core.last_check_began() != before)
}

/// Run deadlines up to `at` ([`run_to`]): the step, and whether a check
/// began on the way.
fn ran(core: &mut Core, at: u64) -> (Step, bool) {
    let before = core.last_check_began();
    let step = run_to(core, at);
    (step, core.last_check_began() != before)
}

/// The onion-path facts a step's checks report to the host.
fn readings(step: &Step) -> Vec<PathReading> {
    step.reports()
        .filter_map(|report| match report {
            Report::Checked { reading, .. } => Some(*reading),
            _ => None,
        })
        .collect()
}

/// The host's want for a reading after `after`.
fn want(after: u64) -> Input {
    Input::CheckWanted { after, draw: 0 }
}

/// **A want with no reading after it starts a check** at once when none
/// began before. The edit that makes this red is waiting for a round.
#[test]
fn a_want_with_no_reading_starts_a_check() {
    let mut core = published();
    let (_, started) = began(&mut core, want(secs(1)), secs(2));
    assert!(started, "the check began on the want");
    assert_eq!(core.last_check_began(), Some(secs(2)));
}

/// **Checks never run closer together than the spacing, however many
/// dials fail.** A first want starts a check; while it runs, and after its
/// verdict, a want every 30 s starts nothing until the spacing has passed
/// from the check's start, and then exactly one check starts. The edits
/// that make this red: spacing from the verdict instead of the start, a
/// want starting a check inside the spacing, or no check at the spacing.
/// The start is `last_check_began`, so one inside the spacing fails even
/// when this step's horizon is already past the spacing.
#[test]
fn checks_never_run_closer_together_than_the_spacing() {
    let mut core = published();
    let start = secs(1);
    assert!(began(&mut core, want(start), start).1, "the first check");
    let spacing = duration_ns(CHECK_SPACING);
    assert!(
        CHECK_LONGEST < CHECK_SPACING,
        "a check ends inside the spacing"
    );
    let mut at = start;
    let mut started = Vec::new();
    while at < start + spacing + secs(30) {
        at += secs(30);
        let (step, deadline_began) = ran(&mut core, at);
        // The driver answers a first miss's refetch, as it does in the
        // daemon, so the check goes on to its second probe. That probe is
        // the same check: it begins no new one.
        let refetch_began = step.actions().contains(&Action::RefetchDescriptor)
            && began(&mut core, Input::DescriptorRefetched { draw: 0 }, at).1;
        let (_, asked) = began(&mut core, want(at - secs(1)), at);
        if deadline_began || refetch_began || asked {
            // `at` is this step's horizon. `run_to` fires a deadline at its
            // own due time, which can be up to one step earlier.
            let began_at = core
                .last_check_began()
                .expect("a check's start is recorded when one begins");
            assert!(
                began_at >= start + spacing,
                "a check began inside the spacing at {began_at}"
            );
            started.push(began_at);
        }
    }
    assert_eq!(
        started.len(),
        1,
        "exactly one check once the spacing passed: {started:?}"
    );
    assert!(started[0] >= start + spacing);
}

/// **The Tor connector's declared wait is the spacing plus one check**
/// (Rick, 2026-11-15): 15 minutes, then one check, 300 s. The check is one
/// held probe, the longest delay, then the round's hold, then the bound,
/// and the second probe unheld. So 20 minutes. A failure just after a
/// check began waits out the spacing, then a check. The edits that make
/// this red: a wait shorter than a spaced check can answer, or a check
/// span that drops the in-check hold. The hold's place in the sum is the
/// const. `REPUBLISH_AFTER` is the round's age and then two unheld probes.
#[test]
fn the_tor_wait_is_the_spacing_plus_one_check() {
    use std::time::Duration;
    assert_eq!(CHECK_SPACING, Duration::from_secs(15 * 60));
    assert_eq!(PROBE_LONGEST, PROBE_AFTER_MAX + PROBE_WITHIN);
    assert_eq!(
        HELD_PROBE_LONGEST,
        PROBE_AFTER_MAX + ROUND_WAIT + PROBE_WITHIN
    );
    assert_eq!(CHECK_LONGEST, HELD_PROBE_LONGEST + PROBE_LONGEST);
    assert_eq!(CHECK_LONGEST, Duration::from_secs(300));
    assert_eq!(super::super::READING_WAIT, CHECK_SPACING + CHECK_LONGEST);
    assert_eq!(super::super::READING_WAIT, Duration::from_secs(20 * 60));
}

/// **A verdict is fresh for the descriptor's lifetime, the wake's floor,
/// and one whole check with its refetch** (`TOR_SUPERVISOR_LIFT_ROUND.md`
/// §7 item 8). A healthy check that misses once and is confirmed by its
/// second attempt lands inside it. The edits that make this red: a bound
/// that counts the first attempt's delay and not the second's, or one that
/// leaves out the refetch between them.
#[test]
fn a_verdict_is_fresh_through_one_whole_check() {
    use std::time::Duration;

    use super::super::{DESCRIPTOR_LIFETIME, REPLY_BOUND, VERDICT_FRESH, WAKE_FLOOR};
    assert_eq!(
        VERDICT_FRESH,
        DESCRIPTOR_LIFETIME + WAKE_FLOOR + CHECK_LONGEST + REPLY_BOUND
    );
    assert_eq!(VERDICT_FRESH, Duration::from_secs(3 * 3600 + 8 * 60 + 2));
}

/// **A want during a check that ends without a fact is asked again at the
/// spacing** (the Tor lane's review of #1404, F1). A failure arrives while
/// a round's check is in hand; that check is decided by the probe alone,
/// which is no fact; once the spacing from its start has passed, a check
/// runs for the waiting want, not the reading wait's end. The edit that
/// makes this red is leaving a want deferred by a check in hand with
/// nothing due.
#[test]
fn a_want_during_a_check_that_ends_without_a_fact_is_asked_again() {
    use super::probe::{arrival, uploaded};
    let mut core = published();
    assert!(
        began(&mut core, uploaded(0), secs(100)).1,
        "the round's check began at 100 s"
    );
    assert!(
        !began(&mut core, want(secs(101)), secs(102)).1,
        "the round's check is in hand"
    );
    run_to(&mut core, secs(115));
    core.on(
        Input::ProbeDialed {
            minted_at: secs(115),
        },
        secs(115),
    );
    let arrived = core.on(arrival(secs(115), secs(118)), secs(118));
    assert!(
        readings(&arrived).is_empty(),
        "the probe alone decided: no fact, so the want still waits"
    );
    let due = secs(100) + duration_ns(CHECK_SPACING);
    assert!(ran(&mut core, due).1, "asked again once the spacing passed");
    assert_eq!(core.last_check_began(), Some(due));
}

/// **While the check's gates refuse it, a want is asked again one check's
/// span later** (F2). With the clock named the probe stands down (§4.5), so
/// the manager cannot answer from a check; a completed dial still answers,
/// and once the clock clears a check runs for the waiting want. The edits
/// that make this red: a want left with nothing due, or one retried at an
/// instant already past.
#[test]
fn while_the_check_stands_down_a_want_is_asked_again() {
    const VALID_AFTER: u64 = 1_800_000_000;
    let mut core = published();
    core.on(
        Input::ConsensusClock {
            valid_after: VALID_AFTER,
            wall: VALID_AFTER - 86_400,
        },
        secs(5),
    );
    let (asked, started) = began(&mut core, want(secs(6)), secs(7));
    assert!(!started, "no check while the clock is named");
    assert!(readings(&asked).is_empty(), "and no impaired reading");
    core.on(
        Input::ConsensusClock {
            valid_after: VALID_AFTER,
            wall: VALID_AFTER,
        },
        secs(8),
    );
    let retry = secs(7) + duration_ns(CHECK_LONGEST);
    assert!(
        ran(&mut core, retry).1,
        "a check once the clock has cleared"
    );
    assert_eq!(core.last_check_began(), Some(retry));
}

/// **A fact between two waiting failures answers only the earlier.** The
/// open want is the latest failure. A fact the host learned between them is
/// one for the first and leaves the second waiting; a fact after the later
/// failure ends the want. The host's side, telling each fact with its own
/// instant, is the node layer's
/// (`a_fact_the_node_learns_is_told_to_the_instance`). The edit that makes
/// this red is clearing every waiter on a fact after the earliest failure.
#[test]
fn a_fact_between_two_wants_leaves_the_later_one_waiting() {
    let mut core = published();
    assert!(
        began(&mut core, want(secs(1)), secs(2)).1,
        "the first check"
    );
    assert!(
        !began(&mut core, want(secs(10)), secs(11)).1,
        "the first check is still in hand"
    );
    core.on(Input::CheckAnswered { at: secs(5) }, secs(12));
    assert!(
        core.path_due().is_some(),
        "the failure at 10s is not answered by a fact at 5s"
    );
    core.on(Input::CheckAnswered { at: secs(11) }, secs(13));
    assert!(
        core.path_due().is_none(),
        "a fact after the latest failure ends the want"
    );
}

/// The longest delay a draw can name: the policy's 15 s floor plus 45 s.
const SLOWEST_DRAW: u64 = 45_000_000_000;

/// Serve `actions` at `at` as the driver does when the link is dead and Tor
/// says nothing: each liveness sample reads a full bootstrap, each check's
/// list names eight directories that never answer, each probe is dialled
/// and never arrives, and the refetch is answered with the slowest draw.
/// `Replied` follows each request until nothing is in flight.
fn serve_silently(core: &mut Core, at: u64, mut actions: Vec<Action>, taken: &mut Vec<Action>) {
    use super::directories::{ours, sent};
    loop {
        for action in &actions {
            match action {
                Action::Sample => {
                    core.on(
                        Input::DirectorySample {
                            progress: Some(100),
                            socks: None,
                            read: None,
                        },
                        at,
                    );
                }
                Action::CheckDirectories => {
                    core.on(
                        Input::DirectoriesDrawn {
                            fetches: sent(1..=8, "cur", SLOWEST_DRAW),
                            ours: Some(ours()),
                            open_uploads: core.open_uploads(at),
                        },
                        at,
                    );
                }
                Action::Probe => {
                    core.on(Input::ProbeDialed { minted_at: at }, at);
                }
                Action::RefetchDescriptor => {
                    core.on(Input::DescriptorRefetched { draw: SLOWEST_DRAW }, at);
                }
                _ => {}
            }
        }
        taken.extend(actions);
        if core.in_flight().is_none() {
            return;
        }
        actions = super::replied(core, at).into_actions();
    }
}

/// **A want on a dead link, with Tor saying nothing, ends in the two-miss
/// verdict within [`MISSED_CHECK_LONGEST`]** (Rick, 2026-12-12: the
/// persona's own check on silence). The onion is reachable; then nothing
/// arrives for the spacing, and the host wants a check. Its two probes never
/// arrive and its directories never answer: the check is one check, it
/// refetches once, and its verdict is `Impaired`, with the inbound facet
/// down for a timed-out probe. Tor is never heard from, so no cause moves.
/// The edits that make this red: a wanted check that a miss ends without a
/// verdict, a want that starts no check once the spacing has passed, or a
/// bound that leaves out a probe's hold or a reply.
#[test]
fn a_want_on_a_dead_link_with_tor_silent_is_impaired_within_the_missed_check() {
    use super::super::super::posture::{Cause, Inbound, InboundCause};
    use super::super::MISSED_CHECK_LONGEST;
    use super::probe::{arrival, uploaded};

    let mut core = published();
    assert!(began(&mut core, uploaded(0), 0).1, "the round's check");
    run_to(&mut core, secs(15));
    core.on(
        Input::ProbeDialed {
            minted_at: secs(15),
        },
        secs(15),
    );
    core.on(arrival(secs(15), secs(18)), secs(18));
    assert!(
        matches!(core.status().inbound, Inbound::Reachable { .. }),
        "{:?}",
        core.status().inbound
    );

    // Nothing arrives for the spacing; the host wants a check.
    let wanted_at = secs(18) + duration_ns(CHECK_SPACING);
    run_to(&mut core, wanted_at);
    let (step, started) = began(
        &mut core,
        Input::CheckWanted {
            after: secs(18),
            draw: SLOWEST_DRAW,
        },
        wanted_at,
    );
    assert!(started, "the spacing has passed: the check begins at once");

    let limit = wanted_at + duration_ns(MISSED_CHECK_LONGEST);
    let mut taken = Vec::new();
    serve_silently(&mut core, wanted_at, step.into_actions(), &mut taken);
    let mut impaired_at = None;
    while let Some(due) = core.deadline().filter(|due| *due <= limit) {
        let step = core.on_deadline(due);
        let reported = readings(&step);
        serve_silently(&mut core, due, step.into_actions(), &mut taken);
        if let Inbound::Unreachable { cause, since } = core.status().inbound {
            assert_eq!(cause, InboundCause::ProbeTimedOut);
            assert_eq!(
                reported
                    .iter()
                    .map(|reading| reading.path)
                    .collect::<Vec<_>>(),
                [super::super::OnionPath::Impaired],
                "the two-miss verdict is the check's fact"
            );
            impaired_at = Some(since);
            break;
        }
    }
    let impaired_at = impaired_at.expect("the check reached its verdict inside the bound");
    assert!(impaired_at <= limit);
    assert_eq!(
        core.last_check_began(),
        Some(wanted_at),
        "one check, both probes"
    );
    let count = |wanted: fn(&Action) -> bool| taken.iter().filter(|a| wanted(a)).count();
    assert_eq!(count(|a| matches!(a, Action::Probe)), 2, "two probes");
    assert_eq!(
        count(|a| matches!(a, Action::RefetchDescriptor)),
        1,
        "one refetch between them"
    );
    assert_eq!(core.status().cause, Cause::None, "Tor said nothing");
}

/// **The missed check is two held probes and three replies**: 450 s. The
/// edits that make this red: a bound that holds only the first probe, as
/// [`CHECK_LONGEST`] does, or one that leaves out the directory tails.
#[test]
fn the_missed_check_is_two_held_probes_and_three_replies() {
    use std::time::Duration;

    use super::super::{MISSED_CHECK_LONGEST, REPLY_BOUND};
    assert_eq!(
        MISSED_CHECK_LONGEST,
        HELD_PROBE_LONGEST + HELD_PROBE_LONGEST + REPLY_BOUND * 3
    );
    assert_eq!(MISSED_CHECK_LONGEST, Duration::from_secs(450));
}
