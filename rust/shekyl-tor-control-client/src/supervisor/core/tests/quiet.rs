// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tor's sampled network view (`TSR-Q14`). Tor's own statements name the
//! cause. The quiet line, which stands only while no cause is named, is the
//! daemon's node layer's, and its tests are there
//! (`shekyl-daemon/src/tor/node/tests.rs`).

use super::super::super::posture::{Cause, Shown};
use super::super::{Action, Core, Input};
use super::said;
use super::{announces, policy, reach_usable, replied};
use crate::control::{NetworkView, Reported};

/// A sampled view. Unknown is not a negative.
fn tor_says(liveness: Reported, circuits: Reported) -> Input {
    Input::NetworkView(NetworkView { liveness, circuits })
}

/// Tor's own view (`TSR-Q14`) governs even when Tor sends no event: its
/// liveness verdict `down` names the blocked link at once; both affirmative
/// answers clear it at once. Unknown says nothing, and neither does "no
/// circuit established", which is display only. During a bootstrap no
/// circuit is built yet, and a view folded then is not a statement.
/// *Changed by the VM clock findings (2026-10-30):* "no circuit" named the
/// blocked link, and after a resume, when Tor drops its circuits on
/// purpose, that was a false alarm.
#[test]
fn tors_sampled_view_names_and_clears_a_blocked_link_only_while_running() {
    let (mut core, _) = Core::start(policy(), true, 0);
    core.on(Input::accepted(), 0);
    core.on(Input::Spawned, 0);
    let step = core.on(tor_says(Reported::Yes, Reported::No), 1);
    assert_eq!(announces(&step), 0);
    assert_eq!(
        core.status().cause,
        Cause::None,
        "bootstrapping: no circuit yet"
    );

    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    assert_eq!(
        announces(&core.on(tor_says(Reported::Unknown, Reported::Unknown), 1)),
        0
    );
    let step = core.on(tor_says(Reported::No, Reported::Unknown), 2);
    assert_eq!(announces(&step), 1, "said at once");
    assert_eq!(core.status().cause, Cause::ExternalBlocked);
    assert_eq!(core.status().shown, Shown::Degraded);
    assert_eq!(
        announces(&core.on(tor_says(Reported::Yes, Reported::Unknown), 3)),
        0
    );
    assert_eq!(core.status().cause, Cause::ExternalBlocked, "a circuit too");
    let step = core.on(tor_says(Reported::Yes, Reported::Yes), 4);
    assert_eq!(announces(&step), 1, "the recovery is said at once");
    assert_eq!(core.status().cause, Cause::None);
    let step = core.on(tor_says(Reported::Yes, Reported::No), 5);
    assert_eq!(announces(&step), 0);
    assert_eq!(
        core.status().cause,
        Cause::None,
        "no circuit is not Tor saying its network is down"
    );
}

/// **After a resume, no circuit is not a block** (the VM suspend of
/// 2026-10-30). Tor drops its circuits on a clock jump and says so; the
/// sample after it reads `circuit-established=0` with liveness up. That
/// named the blocked link and said "cannot reach the Tor network" for the
/// seconds Tor took to rebuild. Reading "no circuit" as "blocked" again
/// fails this.
#[test]
fn the_sample_after_a_clock_jump_names_no_block() {
    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    core.on(Input::ClockJumped, 10);
    let step = core.on(tor_says(Reported::Yes, Reported::No), 11);
    assert_eq!(announces(&step), 0, "nothing is said");
    assert_eq!(core.status().cause, Cause::None);
    assert!(!said(&core).contains("cannot reach"));
    core.on(tor_says(Reported::Yes, Reported::Yes), 18);
    assert_eq!(core.status().cause, Cause::None);
}

/// "Process only when the control connection also fails" (Rick): a blocked
/// link does not stop a control failure from being a process fault.
#[test]
fn a_blocked_link_still_respawns_when_the_control_connection_fails() {
    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    core.on(Input::ExternalBlocked, 1);
    core.on(Input::ControlEnded, 2);
    assert!(matches!(core.status().cause, Cause::Died { .. }));
    assert_eq!(core.status().shown, Shown::Restarting);
    let due = core.deadline().expect("the respawn wait");
    let during = core.on_deadline(due);
    assert!(
        !during.actions().contains(&Action::CheckPin),
        "the pin waits for the reap: {during:?}"
    );
    let step = replied(&mut core, due);
    assert!(
        step.actions().contains(&Action::CheckPin),
        "{:?}",
        step.actions()
    );
}

/// Tor saying it reaches its network clears what is about reaching the
/// network, which nothing did while Tor ran: a blocked link and an
/// unreachable directory. The open-file limit and a clock report are not
/// the network and keep their own evidence.
#[test]
fn tor_reaching_its_network_clears_the_network_causes_only() {
    for named in [Input::ExternalBlocked, Input::DirectoryUnreachable] {
        let (mut core, _) = Core::start(policy(), true, 0);
        reach_usable(&mut core);
        core.on(named, 1);
        assert_eq!(core.status().shown, Shown::Degraded);
        let step = core.on(Input::ExternalCleared, 2);
        assert_eq!(announces(&step), 1, "the recovery is said at once");
        assert_eq!(core.status().cause, Cause::None);
        assert_eq!(core.status().shown, Shown::Usable);
    }
    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    core.on(Input::TooManyFiles { open: 1024 }, 3);
    let step = core.on(Input::ExternalCleared, 4);
    assert_eq!(announces(&step), 0);
    assert_eq!(core.status().cause, Cause::TooManyFiles { open: 1024 });
}
