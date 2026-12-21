// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the status says of the onion while no Tor runs
//! (`TOR_SUPERVISOR.md` §4.1).
//!
//! On the alpha.13 acceptance the node's RPC said `reachable` for two
//! minutes with no Tor running: the verdict was kept until the next Tor
//! reached Running.

use shekyl_tor_status::OnionState;

use super::super::super::posture::{Cause, Inbound, InboundCause, Shown};
use super::super::{Action, Core, Input, Step};
use super::overdue::reached;
use super::probe::{publishes_inbound, secs};
use super::replied;

/// The onion's state as the wire carries it.
fn on_the_wire(core: &Core, now: u64) -> OnionState {
    core.view(now).onion.expect("an onion is offered").state
}

/// A death takes the onion off `reachable` in its own fold, and the host is
/// told once. It stays off through the wait, and through a pin that is
/// refused at every retry. Dropping the verdict only when the next Tor
/// reaches Running fails this.
#[test]
fn a_dead_tor_leaves_no_reachable_onion() {
    let (mut core, _) = reached(0);
    let died = secs(600);
    assert_eq!(on_the_wire(&core, died), OnionState::Reachable);
    let step = core.on(Input::ProcessEnded { exit_code: None }, died);
    let publishing = Inbound::Publishing { since: died };
    assert_eq!(publishes_inbound(&step), [publishing]);
    assert_eq!(core.status().shown, Shown::Restarting);
    assert_eq!(on_the_wire(&core, died), OnionState::Publishing);

    replied(&mut core, died);
    let due = core.deadline().expect("the pin check");
    let step = core.on_deadline(due);
    assert!(step.actions().contains(&Action::CheckPin), "{step:?}");
    core.on(Input::PinRefused, due);
    assert_eq!(core.status().cause, Cause::PinRefused);
    assert_eq!(core.status().shown, Shown::RestartingHeld);
    assert_eq!(core.status().inbound, publishing, "since the death");
}

/// The facet left `Reachable` at `at`, in `step`, and the host was told once.
fn left_reachable(core: &Core, step: &Step, at: u64) {
    let publishing = Inbound::Publishing { since: at };
    assert_eq!(core.status().inbound, publishing);
    assert_eq!(publishes_inbound(step), [publishing]);
    assert_eq!(on_the_wire(core, at), OnionState::Publishing);
}

/// A stop ends the evidence as a death does.
#[test]
fn a_stop_ends_the_evidence() {
    let (mut core, _) = reached(0);
    let at = secs(600);
    let step = core.on(Input::Shutdown, at);
    left_reachable(&core, &step, at);
}

/// So does a wedge. No reply comes to anything the core sends, so the first
/// request past its bound names the Tor wedged.
#[test]
fn a_wedged_tor_ends_the_evidence() {
    let (mut core, _) = reached(0);
    for _ in 0..64 {
        let due = core.deadline().expect("a running Tor is sampled");
        let step = core.on_deadline(due);
        if core.status().cause == Cause::ReplyLate {
            left_reachable(&core, &step, due);
            return;
        }
    }
    panic!("no reply bound was reached: {:?}", core.status());
}

/// An onion found unreachable is still unreachable with its Tor gone: the
/// verdict, its cause and its age stand until the next Tor runs.
#[test]
fn an_unreachable_onion_stays_so_when_its_tor_dies() {
    let (mut core, _) = reached(0);
    let found = secs(500);
    core.inbound_unreachable(found, InboundCause::DescriptorNotFound);
    let down = core.status().inbound;
    assert!(matches!(down, Inbound::Unreachable { since, .. } if since == found));
    core.on(Input::ProcessEnded { exit_code: None }, secs(600));
    assert_eq!(core.status().inbound, down);
}
