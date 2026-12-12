// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tor's statement about its network, on the onion's facet
//! (`TOR_SUPERVISOR.md` §4.5; Rick, 2026-12-11).
//!
//! A `Reachable` is evidence from a probe that came back. When Tor then
//! says it cannot reach its network, or that no directory answers, that
//! evidence is from before Tor was cut off, and the facet says so:
//! `Unreachable` for [`InboundCause::NetworkDown`], with no republish and
//! no probe of this node's own. When Tor's statement ends the facet is
//! `Publishing`, and the check a wake gets is scheduled; `Reachable`
//! returns with that check. Tor's report is the only signal: an outage Tor
//! has not reported changes nothing here.

use super::super::super::posture::{Inbound, InboundCause};
use super::super::probe::Probe;
use super::super::{duration_ns, Action, Core, DirectoryAnswer, Input};
use super::directories;
use super::overdue::{lifetime, reached};
use super::policy;
use super::probe::{
    arrival, probes, published, publishes_inbound, republishes, run_timed, secs, uploaded,
};

fn floor() -> u64 {
    duration_ns(policy().probe_after_min)
}

fn down_since(since: u64) -> Inbound {
    Inbound::Unreachable {
        cause: InboundCause::NetworkDown,
        since,
    }
}

/// A published core whose round's probe is in flight, minted at the
/// returned moment.
fn in_flight() -> (Core, u64) {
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
    core.on(uploaded(0), secs(5));
    let (probe_at, step) = run_timed(&mut core, secs(20));
    assert_eq!(probes(&step), 1, "the round's probe");
    core.on(
        Input::ProbeDialed {
            minted_at: probe_at,
        },
        probe_at,
    );
    (core, probe_at)
}

/// Tor says its link is blocked, or that no directory answers, while the
/// onion stands `Reachable`: the facet goes to `NetworkDown` in that fold
/// and the host is told. Nothing is published again and no probe is sent.
/// Leaving the facet `Reachable` while Tor is cut off fails this.
#[test]
fn tor_saying_its_network_is_down_takes_the_onion_off_reachable() {
    for said in [Input::ExternalBlocked, Input::DirectoryUnreachable] {
        let (mut core, _) = reached(0);
        let at = secs(600);
        let step = core.on(said.clone(), at);
        assert_eq!(core.status().inbound, down_since(at), "{said:?}");
        assert_eq!(publishes_inbound(&step), [down_since(at)], "{said:?}");
        assert_eq!(republishes(&step), 0, "{:?}", step.actions());
        assert_eq!(probes(&step), 0, "{:?}", step.actions());
        assert_eq!(core.probe, Probe::Idle, "no probe of this node's own");
    }
}

/// When Tor says it reaches its network again the facet is `Publishing`,
/// not `Reachable`, and one check is scheduled at the delay's floor, as at
/// a wake. `Reachable` returns when that check's probe comes back. A clear
/// that restores the old `Reachable`, or one that schedules no check,
/// fails this.
#[test]
fn the_onion_returns_only_with_the_check_after_tor_clears() {
    let (mut core, _) = reached(0);
    core.on(Input::ExternalBlocked, secs(600));
    let cleared = secs(1_800);
    let step = core.on(Input::ExternalCleared, cleared);
    assert_eq!(
        core.status().inbound,
        Inbound::Publishing { since: cleared },
        "the old evidence does not come back with the link"
    );
    assert_eq!(
        publishes_inbound(&step),
        [Inbound::Publishing { since: cleared }]
    );
    assert_eq!(probes(&step), 0, "the check waits its floor");
    assert_eq!(
        core.probe.due(),
        Some(cleared + floor()),
        "{:?}",
        core.probe
    );
    let (at, step) = run_timed(&mut core, cleared + floor());
    assert_eq!(
        (at, probes(&step)),
        (cleared + floor(), 1),
        "{:?}",
        step.actions()
    );
    core.on(Input::ProbeDialed { minted_at: at }, at);
    let arrived = at + secs(5);
    core.on(arrival(at, arrived), arrived);
    assert!(
        matches!(core.status().inbound, Inbound::Reachable { evidence_at, .. } if evidence_at == arrived),
        "{:?}",
        core.status().inbound
    );
}

/// A clear that names nothing is not an edge: Tor says `CIRCUIT_ESTABLISHED`
/// often, and a `Reachable` with no block standing keeps its evidence and
/// gets no extra check. Scheduling on every clear fails this.
#[test]
fn a_clear_with_no_block_standing_changes_nothing() {
    let (mut core, _) = reached(0);
    let before = core.status().inbound;
    let step = core.on(Input::ExternalCleared, secs(600));
    assert_eq!(core.status().inbound, before);
    assert_eq!(publishes_inbound(&step), []);
    assert_eq!(core.probe, Probe::Idle, "no check was asked for");
}

/// A facet already down for its own cause keeps that cause through a
/// block, and one still `Publishing` stays so: the block explains neither.
/// The clear still schedules the check. Overwriting the standing cause
/// with `NetworkDown` fails this.
#[test]
fn a_block_leaves_a_facet_that_was_not_reachable() {
    let mut core = published();
    let publishing = core.status().inbound;
    core.on(Input::ExternalBlocked, secs(10));
    assert_eq!(core.status().inbound, publishing);
    core.on(Input::ExternalCleared, secs(20));
    assert_eq!(core.status().inbound, publishing);
    assert_eq!(core.probe.due(), Some(secs(20) + floor()));

    let (mut core, _) = reached(0);
    let missed = Inbound::Unreachable {
        cause: InboundCause::ProbeTimedOut,
        since: secs(300),
    };
    core.inbound = missed;
    core.on(Input::ExternalBlocked, secs(600));
    assert_eq!(core.status().inbound, missed);
    core.on(Input::ExternalCleared, secs(700));
    assert_eq!(core.status().inbound, missed);
    assert_eq!(core.probe.due(), Some(secs(700) + floor()));
}

/// A probe already scheduled when Tor clears moves to the floor, and no
/// second one is stacked on it. A probe in flight is left to its own
/// bound. Scheduling beside a probe in hand fails this.
#[test]
fn a_clear_with_a_probe_in_hand_stacks_no_second() {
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
    let longest = duration_ns(policy().probe_after_max);
    core.on(uploaded(longest - floor()), secs(5));
    assert_eq!(core.probe.due(), Some(secs(5) + longest));
    core.on(Input::ExternalBlocked, secs(6));
    core.on(Input::ExternalCleared, secs(7));
    assert_eq!(
        core.probe.due(),
        Some(secs(7) + floor()),
        "{:?}",
        core.probe
    );

    let (mut core, _) = in_flight();
    let in_hand = core.probe;
    core.on(Input::ExternalBlocked, secs(21));
    core.on(Input::ExternalCleared, secs(22));
    assert_eq!(core.probe, in_hand, "the probe in flight is the check");
}

/// A probe that comes back while Tor says it is cut off proves nothing:
/// the facet does not become `Reachable` under a standing block. Judging
/// the arrival under the block fails this.
#[test]
fn a_probe_that_arrives_under_a_block_is_no_evidence() {
    let (mut core, probe_at) = in_flight();
    core.on(Input::ExternalBlocked, probe_at + secs(1));
    let arrived = probe_at + secs(2);
    core.on(arrival(probe_at, arrived), arrived);
    assert!(
        !matches!(core.status().inbound, Inbound::Reachable { .. }),
        "{:?}",
        core.status().inbound
    );
}

/// Tor's statement also ends when another cause replaces it. The facet
/// does not keep saying the network is down under a cause that is not the
/// network: it is `Publishing` from that fold. Reading only Tor's own
/// clear as the end fails this.
#[test]
fn another_cause_ends_the_statement_as_a_clear_does() {
    let (mut core, _) = reached(0);
    core.on(Input::ExternalBlocked, secs(600));
    let at = secs(900);
    let step = core.on(Input::TooManyFiles { open: 1024 }, at);
    assert_eq!(
        core.status().inbound,
        Inbound::Publishing { since: at },
        "{:?}",
        step.actions()
    );
    assert_eq!(
        publishes_inbound(&step),
        [Inbound::Publishing { since: at }]
    );
}

/// A directory fetch still out when the block begins holds the probe's
/// take. The clear drops that judgment: the take is from before Tor said
/// the network was back, and a directory answer that arrives after the
/// clear does not restore `Reachable`. Keeping the judgment fails this.
#[test]
fn a_judgment_held_across_the_clear_is_not_evidence() {
    let (mut core, minted) = probe_with_a_fetch_still_out();
    let arrived = minted + secs(2);
    core.on(Input::ExternalBlocked, minted + secs(1));
    core.on(arrival(minted, arrived), arrived);
    assert!(
        matches!(core.probe, Probe::Judging { .. }),
        "the fetch is still out, so the take is held: {:?}",
        core.probe
    );
    let cleared = arrived + secs(1);
    core.on(Input::ExternalCleared, cleared);
    assert!(
        !matches!(core.probe, Probe::Judging { .. }),
        "the clear drops the judgment: {:?}",
        core.probe
    );
    assert!(
        !matches!(core.status().inbound, Inbound::Reachable { .. }),
        "{:?}",
        core.status().inbound
    );
    core.on(
        directories::answered(
            1,
            "cur",
            DirectoryAnswer::Received {
                revision_counter: Some(directories::OURS),
            },
        ),
        cleared,
    );
    assert!(
        !matches!(core.status().inbound, Inbound::Reachable { .. }),
        "a late answer is not the check: {:?}",
        core.status().inbound
    );
}

/// Tor's clock jump leaves the link resumed, so a probe cannot run. The
/// clear while it is still resumed owes the check instead of arming one the
/// deadline would drop. The sample that opens the link sends it, at the
/// floor the clear named. Sending the probe at the clear, or not at the
/// sample, fails this.
#[test]
fn a_check_that_cannot_run_is_owed_until_a_probe_can() {
    let (mut core, _) = reached(0);
    let jumped = secs(100);
    core.on(Input::ClockJumped, jumped);
    core.on(Input::ExternalBlocked, jumped + secs(1));
    let cleared = jumped + secs(2);
    core.on(Input::ExternalCleared, cleared);
    assert_eq!(
        core.probe,
        Probe::Idle,
        "a probe that cannot run is not armed to be dropped"
    );
    core.on(
        Input::DirectorySample {
            progress: Some(100),
            socks: None,
            read: None,
        },
        cleared,
    );
    assert_eq!(
        core.probe.due(),
        Some(cleared + floor()),
        "the sample opens the link and the owed check goes out"
    );
}

/// A second outage replaces the owed check. The clear after it waits its
/// own floor, not the first clear's, which may already have passed. Sending
/// the probe at that clear fails this.
#[test]
fn a_later_clear_waits_its_own_floor() {
    let (mut core, _) = reached(0);
    core.on(Input::ClockJumped, secs(100));
    core.on(Input::ExternalBlocked, secs(101));
    core.on(Input::ExternalCleared, secs(102));
    let again = secs(130);
    core.on(Input::ExternalBlocked, secs(110));
    core.on(Input::ExternalCleared, again);
    core.on(
        Input::DirectorySample {
            progress: Some(100),
            socks: None,
            read: None,
        },
        again,
    );
    assert_eq!(
        core.probe.due(),
        Some(again + floor()),
        "the floor is this clear's, not the one the outage replaced"
    );
}

/// While Tor says its network is down the descriptor lifetime can run out
/// and no republish is sent, and the anchor stays. The clear makes that
/// check due, not a fresh lifetime later. Republishing during the statement,
/// or moving the anchor, fails this.
#[test]
fn a_network_down_holds_the_overdue_republish() {
    let (mut core, uploaded_at) = reached(0);
    core.on(Input::ExternalBlocked, secs(600));
    let due = uploaded_at + lifetime();
    // One step at the lifetime. The samples in between are due earlier and
    // run in this step; the overdue check is not among them while Tor's
    // statement stands.
    let step = core.on_deadline(due);
    assert_eq!(
        republishes(&step),
        0,
        "no republish while the network is down"
    );
    core.on(Input::ExternalCleared, due);
    let next = core
        .deadline()
        .expect("the held check is due when the statement ends");
    assert!(
        next <= due,
        "the anchor stayed, so the check is not a lifetime later: {next} against {due}"
    );
}

/// A fetch the dropped check already sent must not count for the check that
/// replaces it, and that check must not ask the directory while the old
/// fetch is still out. Counting the old answer, or asking again before it
/// arrives, fails this.
#[test]
fn a_dropped_checks_answer_does_not_count_for_the_next() {
    let (mut core, minted) = probe_with_a_fetch_still_out();
    let sent = super::replied(&mut core, minted);
    assert!(
        sent.actions()
            .iter()
            .any(|action| matches!(action, Action::FetchFromDirectory { .. })),
        "the fetch is sent before the block: {sent:?}"
    );
    let arrived = minted + secs(2);
    core.on(arrival(minted, arrived), arrived);
    assert!(
        matches!(core.probe, Probe::Judging { .. }),
        "the answer is still out: {:?}",
        core.probe
    );
    core.on(Input::ExternalBlocked, arrived + secs(1));
    let cleared = arrived + secs(2);
    core.on(Input::ExternalCleared, cleared);
    assert!(
        !core.retired_fetches.is_empty(),
        "the sent fetch is held for the check that replaces it"
    );
    let hsdir = directories::hsdir(1);
    let (probe_at, step) = run_timed(&mut core, cleared + floor());
    assert_eq!(probes(&step), 1, "the recovery probe");
    assert!(
        !step
            .actions()
            .iter()
            .any(|action| matches!(action, Action::FetchFromDirectory { .. })),
        "the next check does not ask while the old fetch is out: {step:?}"
    );
    core.on(
        directories::answered(
            1,
            "cur",
            DirectoryAnswer::Received {
                revision_counter: Some(directories::OURS),
            },
        ),
        probe_at,
    );
    assert!(
        !matches!(core.status().inbound, Inbound::Reachable { .. }),
        "the old answer is not the new check's: {:?}",
        core.status().inbound
    );
    assert!(
        core.retired_fetches.iter().all(|row| row.hsdir != hsdir),
        "the answer ends the hold"
    );
}

/// A probe whose bound passes while Tor says its network is down is
/// dropped, and the fetch its check already sent, which Tor accepted after
/// the probe went out, is held: its answer is discarded, not counted for a
/// later check. Red edit: clear `directories` at the bound without closing
/// the check, and nothing is held.
#[test]
fn a_probe_timed_out_under_the_statement_holds_its_fetch() {
    let (mut core, minted) = probe_with_a_fetch_still_out();
    super::replied(&mut core, minted);
    let hsdir = directories::hsdir(1);
    core.on(Input::DirectoryFetchAccepted { hsdir }, minted + secs(10));
    core.on(Input::ExternalBlocked, minted + secs(11));
    let bound = minted + duration_ns(policy().probe_within);
    // Tor stays up through the statement: its samples are answered.
    let step = directories::drive(&mut core, bound, &mut None, &directories::ours());
    assert!(step.actions().contains(&Action::CancelProbe), "{step:?}");
    assert_eq!(core.probe, Probe::Idle, "the bound drops the probe");
    assert!(
        core.fetch_is_held(hsdir, bound),
        "the dropped check's fetch is held"
    );
    core.on(
        directories::answered(
            1,
            "cur",
            DirectoryAnswer::Received {
                revision_counter: Some(directories::OURS),
            },
        ),
        bound + secs(1),
    );
    assert!(
        !core.fetch_is_held(hsdir, bound + secs(1)),
        "the answer is the held fetch's, and ends the hold"
    );
}

/// The old answer ends the hold, and the next check's fetch to that
/// directory goes at its own drawn moment, not at the answer. Red edit: on
/// the answer, set the waiting fetch's due to now, and it is sent early.
#[test]
fn an_old_answer_does_not_bring_the_next_fetch_forward() {
    let (mut core, cleared) = held_after_a_clear();
    let probe_at = cleared + floor();
    // The latest the draw can name: the delay's ceiling.
    let drawn_late = duration_ns(policy().probe_after_max) - floor();
    let step = directories::drive(
        &mut core,
        probe_at,
        &mut Some(directories::sent(1..=1, "cur", drawn_late)),
        &directories::ours(),
    );
    assert_eq!(probes(&step), 1, "the recovery probe: {step:?}");
    assert!(directories::fetched(&step).is_empty(), "{step:?}");
    let answered_at = probe_at + secs(1);
    let step = core.on(
        directories::answered(
            1,
            "cur",
            DirectoryAnswer::Received {
                revision_counter: Some(directories::OURS),
            },
        ),
        answered_at,
    );
    assert!(directories::fetched(&step).is_empty(), "{step:?}");
    let next = core.directories_due().expect("the fetch still waits");
    assert!(
        next > answered_at + secs(20),
        "the fetch keeps its drawn moment, not the old answer's: {next} against {answered_at}"
    );
}

/// Tor accepting the held fetch's command later than it was sent moves the
/// end of its answer window, and the hold runs to that end. Red edit:
/// return at a held acceptance without extending the hold, and the
/// directory is released while the old answer can still come.
#[test]
fn a_held_fetchs_acceptance_extends_its_hold() {
    let (mut core, cleared) = held_after_a_clear();
    let hsdir = directories::hsdir(1);
    let within = duration_ns(policy().probe_within);
    let accepted_at = cleared + secs(10);
    core.on(Input::DirectoryFetchAccepted { hsdir }, accepted_at);
    assert!(
        core.fetch_is_held(hsdir, accepted_at + within - secs(1)),
        "the hold runs a whole window from the acceptance"
    );
    assert!(
        !core.fetch_is_held(hsdir, accepted_at + within),
        "and ends with it"
    );
}

/// A hold whose answer window ends while the machine is awake is forgotten
/// at its end, with no check open, so a later wake does not start it again:
/// only a window still running when the machine slept restarts from the
/// wake. Red edit: leave the holds out of the core's deadline, and the wake
/// revives the ended hold for a whole answer window.
#[test]
fn a_hold_that_ended_before_the_sleep_stays_ended() {
    let (mut core, end) = held_under_the_statement();
    directories::drive(&mut core, end, &mut None, &directories::ours());
    let woke = end + secs(60);
    core.on(slept(), woke);
    assert!(
        !core.fetch_is_held(directories::hsdir(1), woke),
        "the hold ended before the sleep, and the wake does not restart it"
    );
}

/// A hold still running when the machine slept restarts a whole answer
/// window from the wake, as an open check's windows do: Tor slept too, and
/// its answer can still come. The core's clock leaves the sleep out, so the
/// wake comes before the hold's old end. Red edit: drop the holds from the
/// wake, and the hold ends at its old end.
#[test]
fn a_hold_running_at_the_sleep_restarts_from_the_wake() {
    let (mut core, end) = held_under_the_statement();
    let woke = end - secs(1);
    directories::drive(&mut core, woke, &mut None, &directories::ours());
    core.on(slept(), woke);
    let hsdir = directories::hsdir(1);
    let within = duration_ns(policy().probe_within);
    assert!(
        core.fetch_is_held(hsdir, woke + within - secs(1)),
        "the hold runs a whole window from the wake"
    );
    assert!(
        !core.fetch_is_held(hsdir, woke + within),
        "and ends with it"
    );
}

/// A wait that returned an hour late: the machine slept.
fn slept() -> Input {
    Input::Resumed {
        late_by: std::time::Duration::from_secs(3_600),
    }
}

/// A probe whose bound passed under Tor's network statement, with the
/// fetch its check sent held, and the statement still standing, so no
/// check is open. Returns the core and the hold's end.
fn held_under_the_statement() -> (Core, u64) {
    let (mut core, minted) = probe_with_a_fetch_still_out();
    super::replied(&mut core, minted);
    let hsdir = directories::hsdir(1);
    core.on(Input::DirectoryFetchAccepted { hsdir }, minted + secs(10));
    core.on(Input::ExternalBlocked, minted + secs(11));
    let bound = minted + duration_ns(policy().probe_within);
    directories::drive(&mut core, bound, &mut None, &directories::ours());
    assert!(core.directories.is_none(), "the statement stands: no check");
    let end = core
        .holds_due()
        .expect("the held fetch's window has an end");
    assert!(end > bound, "the hold outlives the probe's bound");
    (core, end)
}

/// A probe's check with a fetch sent and not answered, dropped by Tor's
/// network statement and its clear: the fetch is held. Returns the core
/// and the clear's moment.
fn held_after_a_clear() -> (Core, u64) {
    let (mut core, minted) = probe_with_a_fetch_still_out();
    super::replied(&mut core, minted);
    let arrived = minted + secs(2);
    core.on(arrival(minted, arrived), arrived);
    core.on(Input::ExternalBlocked, arrived + secs(1));
    let cleared = arrived + secs(2);
    core.on(Input::ExternalCleared, cleared);
    assert!(core.fetch_is_held(directories::hsdir(1), cleared));
    (core, cleared)
}

/// A probe in flight with one directory fetch not yet answered, so an
/// arrival is held as a judgment instead of decided.
fn probe_with_a_fetch_still_out() -> (Core, u64) {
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
    core.on(uploaded(0), secs(5));
    for _ in 0..40 {
        let Some(due) = core.deadline() else {
            break;
        };
        let mut actions = core.on_deadline(due).into_actions();
        if actions
            .iter()
            .any(|action| matches!(action, Action::Sample))
        {
            core.on(
                Input::DirectorySample {
                    progress: Some(100),
                    socks: None,
                    read: None,
                },
                due,
            );
        }
        actions.extend(super::replied(&mut core, due).into_actions());
        if actions.contains(&Action::CheckDirectories) {
            actions.extend(
                core.on(
                    Input::DirectoriesDrawn {
                        fetches: directories::sent(1..=1, "cur", 0),
                        ours: Some(directories::ours()),
                        open_uploads: core.open_uploads(due),
                    },
                    due,
                )
                .into_actions(),
            );
        }
        if actions.iter().any(|action| matches!(action, Action::Probe)) {
            core.on(Input::ProbeDialed { minted_at: due }, due);
            return (core, due);
        }
    }
    panic!("the probe did not go out");
}
