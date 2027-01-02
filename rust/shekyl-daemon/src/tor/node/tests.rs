// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node layer against what it claims (`TOR_SUPERVISOR_LIFT_ROUND.md`
//! §3.3): the relay's verdict decides Health and what the node does with its
//! own transactions, said through the instance's one cap; the sessions
//! decide what it syncs over; the onion-path reading and the quiet line
//! follow the facts and the instance's reports. These tests came with the
//! facts from the managed Tor's core, under the same names.
//!
//! A test whose subject is the node layer alone drives [`NodeLayer`] and
//! hands it the instance's reports. One whose subject is how the two speak
//! together drives [`Coupled`] through the same inputs the core's own tests
//! use.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use shekyl_tor_control_client::binary::{TorDisposition, VerifiedTorBinary};
use shekyl_tor_control_client::supervisor::{
    Action, Core, Input, OnionPath, PathReading, Policy, Report, RunState, SayAsk, Shown,
};
use shekyl_tor_status::{render, ManagedTor};
use shekyl_tor_supervisor::HostInput;

use super::coupled::{Coupled, Seen};
use super::facts::{OwnTx, Syncing, TorQuiet};
use super::{
    fixes, own_tx, Connectors, DialTally, NodeEffect, NodeFact, NodeLayer, OriginVerdict, Sessions,
    TorCensus, TorSetting, TorSource,
};

const SECOND: u64 = 1_000_000_000;

fn secs(seconds: u64) -> u64 {
    seconds * SECOND
}

/// The managed Tor's waits these tests run under: the core's own tests'
/// policy, so a cap is 8 s and the live check 4 s.
fn policy() -> Policy {
    Policy {
        cap: Duration::from_secs(8),
        sample_every: Duration::from_secs(1),
        alive_every: Duration::from_secs(4),
        ..Policy::provisional()
    }
}

fn cap() -> u64 {
    secs(8)
}

fn managed(clearnet_on: bool) -> Connectors {
    Connectors {
        tor: TorSetting::Managed,
        clearnet_on,
    }
}

fn socks() -> SocketAddr {
    "127.0.0.1:9150".parse().expect("socks")
}

/// The pin's acceptance, carrying a witness no test spawns.
fn accepted() -> Input {
    Input::PinAccepted {
        binary: VerifiedTorBinary::unchecked_for_test(PathBuf::from("/opt/shekyl/tor/tor")).into(),
    }
}

fn routable() -> NodeFact {
    NodeFact::Origin(OriginVerdict::Routable)
}

fn absent() -> NodeFact {
    NodeFact::Origin(OriginVerdict::Absent)
}

fn connected() -> NodeFact {
    NodeFact::Origin(OriginVerdict::Connected)
}

fn sessions(clearnet: u32, tor: u32) -> NodeFact {
    NodeFact::Sessions(Sessions { clearnet, tor })
}

fn announces(seen: &[Seen]) -> usize {
    seen.iter()
        .filter(|item| matches!(item, Seen::Act(Action::Announce)))
        .count()
}

fn publishes(seen: &[Seen]) -> bool {
    seen.iter()
        .any(|item| matches!(item, Seen::Act(Action::Publish(_))))
}

/// The status in words, as the daemon's log says it. Read late enough that
/// no age is negative.
fn said(coupled: &Coupled) -> String {
    render(&coupled.view(u64::MAX), Some("/data"))
}

fn shown(coupled: &Coupled) -> Shown {
    coupled.core().expect("a managed Tor").status().shown
}

fn node_own_tx(coupled: &Coupled) -> OwnTx {
    own_tx(coupled.node().origin, coupled.node().connectors)
}

fn syncing(coupled: &Coupled) -> Syncing {
    coupled.node().sessions.syncing()
}

/// The in-flight request answered with `Replied` alone.
fn replied(coupled: &mut Coupled, at: u64) -> Vec<Seen> {
    match coupled.core().and_then(Core::in_flight) {
        Some(number) => coupled.on_tor(Input::Replied { number }, at),
        None => Vec::new(),
    }
}

/// Pin, spawn, name the listener, and pass the ready gate, each request
/// answered as the driver answers it. The route is owed, not installed.
fn bring_up(coupled: &mut Coupled) {
    coupled.on_tor(accepted(), 0);
    coupled.on_tor(Input::Spawned, 0);
    replied(coupled, 0);
    let subscribed = replied(coupled, 0);
    assert!(
        subscribed.contains(&Seen::Act(Action::Sample)),
        "the first sample follows the subscription: {subscribed:?}"
    );
    coupled.on_tor(
        Input::DirectorySample {
            progress: Some(10),
            socks: Some(socks()),
            read: None,
        },
        0,
    );
    replied(coupled, 0);
    let seen = coupled.on_tor(Input::BootstrapComplete, 0);
    assert!(publishes(&seen), "running publishes the route");
    assert!(!coupled.hiding(), "no verdict yet: health is false");
}

/// The link reaches Usable, and then the relay's verdict arrives. Between
/// the two the send is held (`GS-F3`): the link is not the fact.
fn reach_usable(coupled: &mut Coupled) {
    bring_up(coupled);
    let seen = coupled.on_tor(Input::RouteInstalled, 0);
    assert_eq!(announces(&seen), 1, "recovery is said once the route is in");
    let deleted = replied(coupled, 0);
    assert!(
        deleted.contains(&Seen::Act(Action::AddOnion)),
        "the add follows the delete: {deleted:?}"
    );
    coupled.on_tor(Input::OnionPublished, 0);
    replied(coupled, 0);
    assert_eq!(shown(coupled), Shown::Usable);
    assert!(
        !coupled.hiding(),
        "the link is usable; no address-hiding peer yet"
    );
    assert_eq!(
        node_own_tx(coupled),
        OwnTx::Held,
        "held until the relay can originate"
    );
    assert_eq!(
        syncing(coupled),
        Syncing::default(),
        "a usable link with no session syncs nothing (alpha.11 finding 9)"
    );
    // The session layer reports one Tor session: the first peer the dialer
    // kept over the link.
    coupled.on_node(sessions(0, 1), 0);
    let seen = coupled.on_node(routable(), 0);
    assert_eq!(
        announces(&seen),
        1,
        "the verdict's recovery is said at once"
    );
    assert!(coupled.hiding());
    assert_eq!(shown(coupled), Shown::Usable);
    assert_eq!(node_own_tx(coupled), OwnTx::AddressHiding);
}

fn usable(clearnet_on: bool) -> Coupled {
    let (mut coupled, _) = Coupled::start(policy(), managed(clearnet_on), 0);
    reach_usable(&mut coupled);
    coupled
}

/// `GS-Q3`: `OwnTx` and Health are the relay's verdict. The same value again
/// changes nothing; a loss is said under the cap, not at once; a recovery is
/// said at once.
#[test]
fn the_relays_verdict_decides_own_tx_and_health_and_is_said_under_the_cap() {
    let mut coupled = usable(true);
    coupled.on_node(sessions(1, 1), 0);
    let text = said(&coupled);
    assert!(
        text.starts_with("Tor is carrying this node's traffic."),
        "{text}"
    );

    let again = coupled.on_node(routable(), 1);
    assert!(again.is_empty(), "the same verdict is not a change");

    let lost = coupled.on_node(absent(), 2);
    assert_eq!(
        announces(&lost),
        0,
        "a loss inside the cap is not said at once"
    );
    assert!(!coupled.hiding());
    assert_eq!(node_own_tx(&coupled), OwnTx::Held);
    assert_eq!(shown(&coupled), Shown::Usable, "the link did not move");
    assert!(
        syncing(&coupled).tor,
        "the node still holds its Tor session"
    );
    let text = said(&coupled);
    assert!(
        text.starts_with(
            "This node is holding its own transactions. It is syncing over Tor and clearnet."
        ),
        "{text}"
    );
    // The running link samples every second, so the deadline is the
    // sample's; the announcement is armed one cap after the recovery at 0.
    assert!(coupled.deadline().is_some_and(|due| due <= cap()));
    let said_at_cap = coupled.on_deadline(cap());
    assert_eq!(announces(&said_at_cap), 1, "the loss is said at the cap");
    let later = coupled.on_deadline(cap() * 2);
    assert_eq!(
        announces(&later),
        0,
        "said once; a lost verdict does not repeat"
    );

    let flapped = coupled.on_node(absent(), cap() * 2 + 1);
    assert!(flapped.is_empty());

    let back = coupled.on_node(routable(), cap() * 2 + 2);
    assert_eq!(announces(&back), 1, "a recovery is said at once");
    assert!(coupled.hiding());
    assert_eq!(node_own_tx(&coupled), OwnTx::AddressHiding);
}

/// **Churn with no announced loss says nothing** (Rick, 2026-11-08). The
/// relay's verdict flips to held and back inside the cap, as session churn
/// does: the loss was never said, so the recovery says nothing, and the
/// loss's owed sentence is forgiven rather than said at the cap. The floor
/// device's soak said "Tor is carrying this node's traffic." 19,352 times
/// under churn. Red edits: say every recovery at once (the recovery
/// assertion fails); keep the owed sentence (the deadline assertion fails).
#[test]
fn churn_with_no_announced_loss_says_nothing() {
    let mut coupled = usable(false);
    for flip in 0..5 {
        let at = 1 + flip * 2;
        assert_eq!(
            announces(&coupled.on_node(absent(), at)),
            0,
            "a loss inside the cap"
        );
        assert_eq!(
            announces(&coupled.on_node(routable(), at + 1)),
            0,
            "a recovery from a loss the operator never saw"
        );
    }
    assert_eq!(
        announces(&coupled.on_deadline(cap())),
        0,
        "the forgiven loss is not said at the cap"
    );
    assert_eq!(node_own_tx(&coupled), OwnTx::AddressHiding);
}

/// **An announced loss followed by a recovery says the recovery once.** The
/// loss is said at the cap; the recovery is said at once, and a second
/// routable verdict is not a change.
#[test]
fn an_announced_loss_is_paired_with_one_recovery() {
    let mut coupled = usable(false);
    coupled.on_node(absent(), 1);
    assert_eq!(
        announces(&coupled.on_deadline(cap())),
        1,
        "the loss is said"
    );
    assert_eq!(
        announces(&coupled.on_node(routable(), cap() + 1)),
        1,
        "then the recovery"
    );
    assert!(coupled.on_node(routable(), cap() + 2).is_empty());
    assert_eq!(announces(&coupled.on_deadline(cap() * 2 + 1)), 0);
}

/// A loss after the cap has passed is said at once: the warning is not held
/// for a second cap.
#[test]
fn a_lost_verdict_past_the_cap_is_said_at_once() {
    let mut coupled = usable(false);
    let lost = coupled.on_node(absent(), cap() + 1);
    assert_eq!(announces(&lost), 1);
    // R1: the link is usable, so the node is not waiting for Tor and is
    // syncing over it; the hold's reason is GS-C2's typed value.
    let text = said(&coupled);
    assert!(
        text.starts_with("This node is holding its own transactions. It is syncing over Tor."),
        "{text}"
    );
    assert!(!text.contains("waiting for Tor"), "{text}");
    assert!(!text.contains("not syncing"), "{text}");
}

/// `Held` while the link is down: waiting for Tor, and not syncing yet
/// when clearnet is off (Tor is configured and holds no session).
#[test]
fn a_held_origin_under_a_down_link_waits_for_tor() {
    let (coupled, _) = Coupled::start(policy(), managed(false), 0);
    assert_eq!(node_own_tx(&coupled), OwnTx::Held);
    let text = said(&coupled);
    assert!(
        text.starts_with(
            "This node is waiting for Tor and holding its own transactions. It is not syncing yet."
        ),
        "{text}"
    );
}

/// **What the node syncs over is the sessions it holds** (alpha.11 finding
/// 9): a default node with clearnet on and no clearnet peer said "syncing
/// over Tor and clearnet". The line follows the session layer's counts:
/// a connector is named while it holds a session, and not while it holds
/// none, whatever the configuration. Building `Syncing` from the
/// configured connector again fails the first assertion.
#[test]
fn the_node_syncs_over_the_connectors_that_hold_a_session() {
    let mut coupled = usable(true);
    coupled.on_node(absent(), 1);
    coupled.on_node(sessions(0, 3), 2);
    let line = said(&coupled);
    assert!(
        line.contains("It is syncing over Tor.") && !line.contains("clearnet"),
        "clearnet is on and holds nothing: {line}"
    );
    coupled.on_node(sessions(1, 3), 3);
    let line = said(&coupled);
    assert!(
        line.contains("It is syncing over Tor and clearnet."),
        "{line}"
    );
    coupled.on_node(sessions(1, 0), 4);
    let line = said(&coupled);
    assert!(
        line.contains("It is syncing over clearnet."),
        "the Tor link is up and holds nothing: {line}"
    );
    assert!(
        !line.contains("waiting for Tor"),
        "the link is up, so the node is not waiting for it: {line}"
    );
    coupled.on_node(sessions(0, 0), 5);
    let line = said(&coupled);
    assert!(line.contains("It is not syncing yet."), "{line}");
}

/// Health is the relay's fact alone (`GS-Q3`): a verdict before the link is
/// usable still makes Health, and nothing the managed Tor does moves it: a
/// usable link is not the verdict, a degraded facet and a clock jump leave
/// it, and a dead Tor's sessions end it only when the relay says so.
#[test]
fn health_is_the_verdict_whatever_the_link_shows() {
    let (mut coupled, _) = Coupled::start(policy(), managed(true), 0);
    bring_up(&mut coupled);
    assert_eq!(shown(&coupled), Shown::Bootstrapping);
    coupled.on_node(routable(), 0);
    assert!(coupled.hiding());
    assert_eq!(node_own_tx(&coupled), OwnTx::AddressHiding);
    assert!(!syncing(&coupled).tor, "the link is still bootstrapping");

    let mut coupled = usable(true);
    coupled.on_tor(Input::TooManyFiles { open: 1024 }, cap());
    assert_eq!(shown(&coupled), Shown::Degraded);
    assert!(
        coupled.hiding(),
        "degraded is the link's facet; the relay's verdict still carries"
    );
    coupled.on_tor(Input::ClockJumped, cap() + 1);
    assert!(coupled.hiding(), "a clock jump moves the link, not Health");
    coupled.on_tor(Input::ProcessEnded { exit_code: Some(9) }, cap() + 2);
    assert!(
        coupled.hiding(),
        "the death is not the verdict; the relay withdraws it when the sessions close"
    );
    coupled.on_node(absent(), cap() + 3);
    assert!(!coupled.hiding());
}

/// `RPC_CHANNEL.md` §6.1: Health carries the class part of the verdict only.
/// An exhausted origin pin with address-hiding sessions live is `Held` with
/// Health still true, and said as a change of `OwnTx`; the class part moving
/// alone changes no sentence and says nothing.
#[test]
fn an_exhausted_pin_holds_the_origin_while_health_stays_true() {
    let mut coupled = usable(true);
    let exhausted = coupled.on_node(connected(), cap() + 1);
    assert_eq!(announces(&exhausted), 1, "the sentence flipped to holding");
    assert!(coupled.hiding(), "a session still hides the address");
    assert_eq!(
        node_own_tx(&coupled),
        OwnTx::Held,
        "but the pin is exhausted: held"
    );
    assert_eq!(shown(&coupled), Shown::Usable);

    let class_only = coupled.on_node(absent(), cap() + 2);
    assert!(
        class_only.is_empty(),
        "the class emptying changes no sentence: already held"
    );
    assert!(!coupled.hiding());
    assert_eq!(node_own_tx(&coupled), OwnTx::Held);

    let session = coupled.on_node(connected(), cap() + 3);
    assert!(
        session.is_empty(),
        "a session arriving under an exhausted pin: still held"
    );
    assert!(coupled.hiding());
    assert_eq!(node_own_tx(&coupled), OwnTx::Held);
}

/// What a running Tor that names no cause reports, as the instance's last
/// fold found it.
fn running() -> RunState {
    RunState {
        running: true,
        cause_named: false,
        unreachable: false,
    }
}

/// A node layer beside a managed Tor that runs and names no cause.
fn beside_running(at: u64) -> NodeLayer {
    let mut node = NodeLayer::start(managed(true), 0);
    node.report(Report::Standing(running()), at);
    node
}

fn readings(effects: &[NodeEffect]) -> Vec<PathReading> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            NodeEffect::Reading(reading) => Some(*reading),
            NodeEffect::Instance(_) => None,
        })
        .collect()
}

fn asks_for_check(effects: &[NodeEffect]) -> bool {
    effects
        .iter()
        .any(|effect| matches!(effect, NodeEffect::Instance(HostInput::CheckWanted { .. })))
}

fn says_progress(effects: &[NodeEffect]) -> usize {
    effects
        .iter()
        .filter(|effect| {
            matches!(
                effect,
                NodeEffect::Instance(HostInput::Say(SayAsk::Progress))
            )
        })
        .count()
}

fn working(at: u64) -> PathReading {
    PathReading {
        path: OnionPath::Working,
        at,
    }
}

fn impaired_at(at: u64) -> PathReading {
    PathReading {
        path: OnionPath::Impaired,
        at,
    }
}

fn want(after: u64) -> NodeFact {
    NodeFact::PathWanted { after, draw: 0 }
}

/// **A completed onion dial and a new inbound Tor session are working
/// facts**, each at its own instant, and a want before such a fact is
/// already answered: no check is asked for. The edits that make this red:
/// ignoring either fact, dating it at the fold, or asking anyway.
#[test]
fn a_completed_dial_or_a_new_inbound_session_reads_working() {
    let mut node = beside_running(0);
    let opened = node.on(NodeFact::PathWorked { at: secs(5) }, secs(6));
    assert_eq!(readings(&opened), [working(secs(5))]);
    let asked = node.on(want(secs(3)), secs(7));
    assert!(
        !asks_for_check(&asked),
        "the dial after the failure answers it"
    );
    let inbound = node.on(NodeFact::PathWorked { at: secs(9) }, secs(9));
    assert_eq!(readings(&inbound), [working(secs(9))]);
    let older = node.on(NodeFact::PathWorked { at: secs(8) }, secs(10));
    assert!(older.is_empty(), "an older fact changes nothing");
}

/// **While Tor says it cannot reach its network, a want is answered
/// impaired at once and no check is asked for.** Tor's own statement is an
/// impaired reading the moment the instance reports it. The edits that make
/// this red: asking for the check, or waiting for one.
#[test]
fn while_tor_says_it_cannot_reach_its_network_no_check_runs() {
    let mut coupled = usable(true);
    coupled.on_tor(Input::StateFileAppeared, 0);
    let blocked = coupled.on_tor(Input::ExternalBlocked, secs(10));
    assert_eq!(
        blocked
            .iter()
            .filter_map(|item| match item {
                Seen::Path(reading) => Some(*reading),
                Seen::Act(_) => None,
            })
            .collect::<Vec<_>>(),
        [impaired_at(secs(10))],
        "Tor's statement is an impaired reading"
    );

    let mut node = beside_running(0);
    node.report(
        Report::Standing(RunState {
            running: true,
            cause_named: true,
            unreachable: true,
        }),
        secs(10),
    );
    let blocked = node.report(Report::Unreachable, secs(10));
    assert_eq!(readings(&blocked), [impaired_at(secs(10))]);
    let asked = node.on(want(secs(11)), secs(12));
    assert!(!asks_for_check(&asked), "no check while Tor says so");
    assert_eq!(
        readings(&asked),
        [impaired_at(secs(12))],
        "the want is answered at once"
    );
}

/// **A fact the node learns is told to the instance, with its instant**, so
/// the instance answers the waiting failures before it and leaves a later
/// one waiting (the core's `a_fact_between_two_wants_leaves_the_later_one_waiting`).
/// Each want with no fact after it is asked for. The edits that make this
/// red: keeping the fact from the instance, or dating it at the fold.
#[test]
fn a_fact_the_node_learns_is_told_to_the_instance() {
    let mut node = beside_running(0);
    assert!(asks_for_check(&node.on(want(secs(1)), secs(2))));
    assert!(asks_for_check(&node.on(want(secs(10)), secs(11))));
    let between = node.on(NodeFact::PathWorked { at: secs(5) }, secs(12));
    assert_eq!(readings(&between), [working(secs(5))]);
    assert!(
        between.contains(&NodeEffect::Instance(HostInput::CheckAnswered {
            at: secs(5)
        })),
        "{between:?}"
    );
    let after = node.on(NodeFact::PathWorked { at: secs(11) }, secs(13));
    assert!(
        after.contains(&NodeEffect::Instance(HostInput::CheckAnswered {
            at: secs(11)
        })),
        "{after:?}"
    );
}

/// The Tor connector's tally: one peer held since the clock's origin, and
/// the latest failed dial launched at `began`.
fn held_failing(began: Option<u64>) -> NodeFact {
    tally(TorCensus::Held { seats: 1, since: 0 }, began)
}

fn tally(census: TorCensus, began: Option<u64>) -> NodeFact {
    NodeFact::Dials(DialTally {
        failed_attempt_began: began,
        census,
    })
}

/// A node layer beside a running Tor whose check's two-miss verdict was an
/// impaired reading, learned at the returned instant, with no cause named.
fn impaired() -> (NodeLayer, u64) {
    let mut node = beside_running(0);
    let verdict_at = secs(250);
    let reported = node.report(
        Report::Checked {
            reading: impaired_at(verdict_at),
            tor: running(),
        },
        verdict_at,
    );
    assert_eq!(
        readings(&reported),
        [impaired_at(verdict_at)],
        "the two-miss verdict is an impaired reading"
    );
    (node, verdict_at)
}

/// The managed Tor's own part of a usable link, for a sentence the node
/// layer composes beside it.
fn usable_tor(at: u64) -> ManagedTor {
    usable(true).core().expect("a managed Tor").view(at)
}

/// **The line stands on an impaired reading, with peers known and a dial
/// failed since**, said once, as a neutral fact: no cause, no respawn
/// (`TSR-Q14`). The line carries the reading's instant. The edits that
/// make this red: standing it on failed dials alone, routing it to a cause,
/// or saying it again on every tally.
#[test]
fn the_line_stands_on_an_impaired_reading_with_peers_and_a_failed_dial() {
    let (mut node, verdict_at) = impaired();
    let failed = verdict_at + secs(5);
    let first = node.on(held_failing(Some(failed)), failed);
    assert_eq!(
        node.tor_quiet(),
        Some(TorQuiet::Unreached { since: verdict_at })
    );
    assert_eq!(says_progress(&first), 1, "said when it begins");
    let again = node.on(held_failing(Some(failed + secs(9))), failed + secs(9));
    assert_eq!(says_progress(&again), 0, "not said again");
    assert!(
        again.iter().chain(&first).all(|effect| matches!(
            effect,
            NodeEffect::Instance(HostInput::Say(SayAsk::Progress))
        )),
        "a fact, never a cause: nothing but the line is asked for"
    );
    let at = failed + secs(10);
    let text = render(&node.status(Some(usable_tor(at)), at), Some("/data"));
    assert!(
        text.contains("Peers are known, but Tor has not been able to reach them for"),
        "{text}"
    );
}

/// **The line is said once when it ends** (Rick, 2026-12-23: every
/// standing warning on the one type). A working reading takes it down, and
/// the node asks for the progress line once, which is the same status
/// without the quiet sentence. Another working reading says nothing.
///
/// Red edit: say the line only when it begins, as before, and the end is
/// never said.
#[test]
fn the_line_is_said_once_when_it_ends() {
    let (mut node, verdict_at) = impaired();
    let failed = verdict_at + secs(5);
    let began = node.on(held_failing(Some(failed)), failed);
    assert_eq!(says_progress(&began), 1, "said when it begins");
    let worked = failed + secs(20);
    let ended = node.on(NodeFact::PathWorked { at: worked }, worked);
    assert_eq!(node.tor_quiet(), None, "a working reading takes it down");
    assert_eq!(says_progress(&ended), 1, "said when it ends");
    let at = worked + secs(1);
    let text = render(&node.status(Some(usable_tor(at)), at), Some("/data"));
    assert!(!text.contains("Peers are known"), "{text}");
    let later = worked + secs(30);
    let again = node.on(NodeFact::PathWorked { at: later }, later);
    assert_eq!(says_progress(&again), 0, "not said again");
}

/// **Failed dials alone never stand the line** (`TSR-Q14`, Rick
/// 2026-10-25): with no impaired reading, failures with peers known say
/// nothing, ask the instance nothing and so respawn nothing. A planted
/// onion answers failures at will, so a line from dials would let anyone
/// make the node say it. The edit that makes this red is standing the line
/// without the reading.
#[test]
fn failed_dials_alone_never_stand_the_line() {
    let mut node = beside_running(0);
    for at in (1..=600).step_by(30) {
        let effects = node.on(held_failing(Some(secs(at))), secs(at));
        assert!(effects.is_empty(), "{effects:?}");
        let alive = node.report(Report::Alive(running()), secs(at));
        assert!(alive.is_empty(), "{alive:?}");
    }
    assert_eq!(node.tor_quiet(), None);
}

/// **The line needs a dial launched since the reading**: a failure
/// launched before the impaired reading did not test the path since. The
/// edit that makes this red is reading the failure by when it was counted.
#[test]
fn the_line_needs_a_dial_launched_since_the_reading() {
    let (mut node, verdict_at) = impaired();
    node.on(
        held_failing(Some(verdict_at - secs(1))),
        verdict_at + secs(1),
    );
    assert_eq!(node.tor_quiet(), None);
    node.on(held_failing(Some(verdict_at)), verdict_at + secs(2));
    assert!(node.tor_quiet().is_some(), "launched at the reading");
}

/// **No line while no peer is known** (Rick, 2026-11-15: the line stands
/// only when peers are known): an empty or pending census says nothing,
/// whatever the reading. The edit that makes this red is standing the line
/// on an empty census.
#[test]
fn no_line_while_no_peer_is_known() {
    let (mut node, verdict_at) = impaired();
    for census in [TorCensus::Pending, TorCensus::Empty] {
        node.on(
            tally(census, Some(verdict_at + secs(1))),
            verdict_at + secs(1),
        );
        assert_eq!(node.tor_quiet(), None, "{census:?}");
    }
}

/// **A working fact takes the line down**: a completed onion dial after
/// the impaired reading is the reading now. The edit that makes this red is
/// keeping the line on a superseded reading.
#[test]
fn a_working_fact_takes_the_line_down() {
    let (mut node, verdict_at) = impaired();
    let failed = verdict_at + secs(5);
    node.on(held_failing(Some(failed)), failed);
    assert!(node.tor_quiet().is_some());
    node.on(
        NodeFact::PathWorked {
            at: failed + secs(1),
        },
        failed + secs(1),
    );
    assert_eq!(node.tor_quiet(), None);
}

/// **Another failed check leaves the line, and its time, alone.** A long
/// outage fails the manager's check every fifteen minutes. The line stood
/// after the first; the second neither takes it down until another dial has
/// failed, nor dates it anew, nor says it again. A working fact ends the
/// run, so the next outage's line dates from its own first reading. The
/// edit that makes this red is dating the line from the latest reading.
#[test]
fn another_failed_check_leaves_the_line_and_its_time() {
    let (mut node, first) = impaired();
    let failed = first + secs(5);
    node.on(held_failing(Some(failed)), failed);
    let stands = Some(TorQuiet::Unreached { since: first });
    assert_eq!(node.tor_quiet(), stands);

    let check = |at| Report::Checked {
        reading: impaired_at(at),
        tor: running(),
    };
    let second = first + secs(900);
    let effects = node.report(check(second), second);
    assert_eq!(readings(&effects), [impaired_at(second)], "it was folded");
    assert_eq!(node.tor_quiet(), stands, "at the second failed check");
    let later = node.on(held_failing(Some(second + secs(5))), second + secs(5));
    assert_eq!(node.tor_quiet(), stands, "at the next failed dial");
    assert_eq!(says_progress(&effects) + says_progress(&later), 0);

    let worked = second + secs(60);
    node.on(NodeFact::PathWorked { at: worked }, worked);
    assert_eq!(node.tor_quiet(), None);
    let next = worked + secs(900);
    node.report(check(next), next);
    assert_eq!(node.tor_quiet(), None, "no dial has failed since");
    node.on(held_failing(Some(next)), next);
    assert_eq!(node.tor_quiet(), Some(TorQuiet::Unreached { since: next }));
}

/// **A working fact learned while no Tor runs still ends the run.** The
/// line is re-read only while Tor runs, but the readings are folded always.
/// The edit that makes this red is folding them in the line's re-read.
#[test]
fn a_working_fact_while_tor_is_down_ends_the_run() {
    let (mut node, first) = impaired();
    let down = first + secs(10);
    node.report(Report::Standing(RunState::default()), down);
    node.on(NodeFact::PathWorked { at: down }, down);
    let second = down + secs(60);
    node.report(
        Report::Checked {
            reading: impaired_at(second),
            tor: running(),
        },
        second,
    );
    node.on(held_failing(Some(second)), second);
    assert_eq!(
        node.tor_quiet(),
        Some(TorQuiet::Unreached { since: second })
    );
}

/// **A run that began before a wake is dated from after it.** The checks
/// failed before the sleep and again after it, and the wake's report comes
/// last: the line's time starts at the reading taken since the wake. The
/// edit that makes this red is leaving the run's start where it was.
#[test]
fn a_run_from_before_a_wake_is_dated_from_after_it() {
    let (mut node, first) = impaired();
    node.on(held_failing(Some(first + secs(5))), first + secs(5));
    let wake = first + secs(600);
    let after = wake + secs(30);
    node.report(
        Report::Checked {
            reading: impaired_at(after),
            tor: running(),
        },
        after,
    );
    node.report(Report::Woke { at: wake }, after);
    assert_eq!(node.tor_quiet(), None, "no dial has failed since the wake");
    node.on(held_failing(Some(after)), after);
    assert_eq!(node.tor_quiet(), Some(TorQuiet::Unreached { since: after }));
}

/// A wake whose instant is not later than the reading the line already
/// stands on leaves that line. A second report of a sleep the stretch
/// already started at does not take the line down.
#[test]
fn a_wake_at_the_readings_instant_leaves_the_line() {
    let (mut node, verdict_at) = impaired();
    node.on(
        held_failing(Some(verdict_at + secs(1))),
        verdict_at + secs(1),
    );
    assert!(node.tor_quiet().is_some());
    node.report(Report::Woke { at: verdict_at }, verdict_at);
    assert!(
        node.tor_quiet().is_some(),
        "the reading is not from before this wake"
    );
}

/// A wake restarts the quiet line: an impaired reading from before the
/// sleep does not stand it after the wake, even with a dial failed since.
/// Before the sleep the same tally stands it. Leaving the restart's start
/// where it was fails this.
#[test]
fn a_reading_from_before_a_wake_does_not_stand_the_line() {
    let (mut node, verdict_at) = impaired();
    let failed = verdict_at + secs(5);
    node.on(held_failing(Some(failed)), failed);
    assert!(node.tor_quiet().is_some(), "it stands before the sleep");
    let wake = failed + secs(600);
    node.report(Report::Woke { at: wake }, wake);
    node.on(held_failing(Some(wake + secs(1))), wake + secs(1));
    assert_eq!(
        node.tor_quiet(),
        None,
        "the reading is from before the wake"
    );
}

/// The quiet line's age is `now` less the reading's instant: the node's
/// part read twice, 10 s apart, reports it 10 s larger (Rick, 2026-11-12;
/// `TOR_STATUS_CRATE.md` §5), whatever the managed Tor's part says. The
/// managed Tor's own ages are its core's
/// (`every_age_on_the_wire_grows_with_the_asking_clock`). Fails if the age
/// is a reading taken before the ask.
#[test]
fn the_quiet_lines_age_grows_with_the_asking_clock() {
    use shekyl_tor_status::TorQuiet as WireQuiet;
    let mut node = beside_running(0);
    node.report(
        Report::Checked {
            reading: impaired_at(secs(5)),
            tor: running(),
        },
        secs(5),
    );
    node.on(held_failing(Some(secs(6))), secs(6));
    let ask = secs(100);
    let first = node.status(None, ask);
    let later = node.status(None, ask + secs(10));
    assert_eq!(first.tor_quiet, Some(WireQuiet::Unreached { age: 95 }));
    assert_eq!(later.tor_quiet, Some(WireQuiet::Unreached { age: 105 }));
}

fn unmanaged(tor: TorSetting) -> Connectors {
    Connectors {
        tor,
        clearnet_on: true,
    }
}

/// **A Tor this node does not run is never launched.** Under `tor = off`
/// and an operator's Tor the node layer runs alone: it starts with nothing
/// to do and no deadline, and the verdict, the sessions and the dialer's
/// tally fold without an effect a host sees: no pin check, no spawn, no
/// posture line. Fails if a Tor this node does not run gets an instance, or
/// the node layer speaks through one it lacks.
#[test]
fn a_tor_this_node_does_not_run_is_never_launched() {
    for tor in [TorSetting::Off, TorSetting::Operator] {
        let (mut coupled, seen) = Coupled::start(policy(), unmanaged(tor), 0);
        assert!(seen.is_empty(), "{tor:?}: {seen:?}");
        assert_eq!(coupled.deadline(), None, "{tor:?}");
        assert!(coupled.core().is_none(), "{tor:?}: no instance");
        for fact in [
            routable(),
            sessions(2, 3),
            tally(TorCensus::Held { seats: 1, since: 0 }, None),
            absent(),
        ] {
            let seen = coupled.on_node(fact, 1);
            assert!(seen.is_empty(), "{tor:?}: {seen:?}");
            assert_eq!(coupled.deadline(), None, "{tor:?}");
        }
    }
}

/// **Its status carries the verdict and the sessions.** An operator's Tor
/// whose session hides this node's address and routes its origin reads
/// health and address-hiding; with clearnet the node syncs over both. Fails
/// if the node layer alone does not fold what the network publishes.
#[test]
fn an_operators_tor_status_carries_the_verdict_and_the_sessions() {
    let (mut coupled, _) = Coupled::start(policy(), unmanaged(TorSetting::Operator), 0);
    coupled.on_node(routable(), 1);
    coupled.on_node(sessions(2, 3), 1);
    assert!(coupled.hiding());
    assert_eq!(node_own_tx(&coupled), OwnTx::AddressHiding);
    let sync = syncing(&coupled);
    assert!(sync.tor && sync.clearnet, "{sync:?}");
}

/// **An unmanaged status never carries an install cause.** A Tor this node
/// does not run has no pin and no launch: its node has no managed Tor's
/// part, so its status has no cause and offers no fix, and no pin or launch
/// answer has anywhere to be folded. Fails if a Tor this node does not run
/// is given a managed Tor's part.
#[test]
fn an_unmanaged_status_never_carries_an_install_cause() {
    for tor in [TorSetting::Off, TorSetting::Operator] {
        let (coupled, _) = Coupled::start(policy(), unmanaged(tor), 0);
        assert!(coupled.core().is_none(), "{tor:?}");
        assert_eq!(coupled.view(1).tor, None, "{tor:?}: no cause, no fix");
    }
}

/// **The node's status offers today's fixes for each install cause**
/// (Rick, 2026-12-04, `TOR_SUPERVISOR_LIFT_ROUND.md` §0.3 item 8). The
/// fixes moved from the instance's core into the node layer, which holds
/// clearnet's setting; L1's trace cannot show the move, since none of its
/// worlds reaches an install cause. Each row drives a core into its cause,
/// takes the instance's part as it answers it, and composes the node's
/// status. The expected fixes are what the core computed before the move
/// (`posture::fixes` at `b021af2f7f`): restore and operator, clearnet on
/// only while clearnet is off, then clearnet-only. Every other cause but the
/// network's (the two tests after this one), and a Tor with no cause, offers
/// none. The edits that make this red: offering clearnet-on while it is on,
/// a fix for a held directory, or a dropped install row.
#[test]
fn the_node_offers_the_install_fixes_the_core_offered() {
    use shekyl_tor_status::Fix;
    /// The input that brings a core to a row's cause, and the row's name.
    type Row = (fn() -> Input, &'static str);
    let install: [Row; 3] = [
        (|| Input::BundleMissing, "the bundle missing"),
        (|| Input::PinRefused, "the pin refused"),
        (|| Input::Unavailable, "no Tor for this platform"),
    ];
    let other: [Row; 2] = [
        (
            || Input::DirectoryUnusable { space: None },
            "a held directory",
        ),
        (|| Input::ProcessEnded { exit_code: None }, "a death"),
    ];
    // This build's own restore fix, read from the disposition. The node's
    // `TorSource` is what must agree with it.
    let restore = match shekyl_tor_control_client::binary::CURRENT_DISPOSITION {
        TorDisposition::System(_) => Fix::SystemPackage,
        TorDisposition::Pinned(_) | TorDisposition::Unavailable { .. } => Fix::RestoreManaged,
    };
    for clearnet_on in [true, false] {
        let today = if clearnet_on {
            vec![restore.clone(), Fix::Operator, Fix::ClearnetOnly]
        } else {
            vec![
                restore.clone(),
                Fix::Operator,
                Fix::ClearnetOn,
                Fix::ClearnetOnly,
            ]
        };
        let rows = install
            .iter()
            .map(|(input, row)| (Some(*input), *row, today.clone()))
            .chain(
                other
                    .iter()
                    .map(|(input, row)| (Some(*input), *row, Vec::new())),
            )
            .chain([(None, "no cause", Vec::new())]);
        for (input, row, expected) in rows {
            let (mut core, _) = Core::start(policy(), 0);
            if let Some(input) = input {
                core.on(input(), 0);
            }
            let node = NodeLayer::start(managed(clearnet_on), 0);
            let status = node.status(Some(core.view(1)), 1);
            let fix = status.tor.expect("a managed Tor's part").fix.into_vec();
            assert_eq!(fix, expected, "{row}, clearnet on: {clearnet_on}");
        }
    }
}

/// A usable Tor that then says `said`, a network cause, under clearnet on
/// and off: the status names `cause` and offers a Tor of the person's own,
/// then clearnet only. The line the log and both clients render places
/// those two sentences after the clock and firewall advice. The words of
/// clearnet-only are pinned beside `fix_sentence`.
fn offers_the_two_ways_out(said: &Input, cause: &shekyl_tor_status::TorCause) {
    use shekyl_tor_status::{fix_sentence, Fix};
    let operator = fix_sentence(&Fix::Operator).expect("known");
    let clearnet_only = fix_sentence(&Fix::ClearnetOnly).expect("known");
    for clearnet_on in [true, false] {
        let mut coupled = usable(clearnet_on);
        coupled.on_tor(said.clone(), secs(10));
        let status = coupled.view(secs(10));
        let tor = status.tor.clone().expect("a managed Tor's part");
        assert_eq!(tor.cause, Some(cause.clone()), "clearnet on: {clearnet_on}");
        assert_eq!(
            tor.fix.into_vec(),
            [Fix::Operator, Fix::ClearnetOnly],
            "{cause:?}, clearnet on: {clearnet_on}"
        );
        let line = render(&status, None);
        let at = |words: &str| {
            line.find(words)
                .unwrap_or_else(|| panic!("{words:?} in {line}"))
        };
        let advice =
            at("Check the date and time on the computer it runs on, then its firewall or network.");
        assert!(
            advice < at(operator) && at(operator) < at(clearnet_only),
            "{line}"
        );
    }
}

/// **A blocked way out to Tor offers the person's two ways out** (Rick,
/// 2027-01-02): once the connections Tor has open are gone, an own
/// transaction is held until Tor reaches its network, so the status offers a
/// Tor of the person's own, where a bridge goes, and clearnet only; the node
/// applies neither (`TSR-Q11`). Red edit, run
/// 2027-01-02: `OutboundBlocked` taken out of `fixes`' network causes (the
/// status offers nothing).
#[test]
fn a_blocked_way_out_offers_the_persons_two_ways_out() {
    offers_the_two_ways_out(
        &Input::ExternalBlocked,
        &shekyl_tor_status::TorCause::OutboundBlocked,
    );
}

/// **A Tor whose directories all fail to answer offers the same two ways
/// out** (Rick, 2027-01-02): to the person it is the same outage. Red edit,
/// run 2027-01-02: `DirectoryUnreachable` taken out of `fixes`' network
/// causes (the status offers nothing).
#[test]
fn an_unreachable_directory_offers_the_persons_two_ways_out() {
    offers_the_two_ways_out(
        &Input::DirectoryUnreachable,
        &shekyl_tor_status::TorCause::DirectoryUnreachable,
    );
}

/// **A target with no managed Tor words the bundle's remedies** (TB-14).
/// The system disposition words the package. Red edit: map either the
/// other way.
#[test]
fn the_source_follows_the_disposition() {
    let unavailable = TorDisposition::Unavailable {
        reason: "no managed Tor on this target",
    };
    assert_eq!(TorSource::of(&unavailable), TorSource::Bundled);
    let built = TorSource::of(&shekyl_tor_control_client::binary::CURRENT_DISPOSITION);
    match shekyl_tor_control_client::binary::CURRENT_DISPOSITION {
        TorDisposition::System(_) => assert_eq!(built, TorSource::SystemPackage),
        TorDisposition::Pinned(_) | TorDisposition::Unavailable { .. } => {
            assert_eq!(built, TorSource::Bundled);
        }
    }
}

/// Both sources, for [`fixes`]: the node words the remedy for where its
/// Tor comes from.
const SOURCES: [(TorSource, &str); 2] = [
    (TorSource::Bundled, "bundled"),
    (TorSource::SystemPackage, "system"),
];

/// **A system Tor's install fixes name its package** (Rick, 2026-12-24,
/// TB-14): `system-package` stands where `restore-managed` stands for a
/// bundled Tor, before the same three. The edits that make this red: a
/// system node offering the bundled restore, or a bundled node the package.
#[test]
fn a_system_tor_offers_its_package_in_place_of_the_bundle() {
    use shekyl_tor_status::{Fix, TorCause};
    let mut tor = usable_tor(1);
    for cause in [TorCause::Missing, TorCause::InstallDefect] {
        tor.cause = Some(cause.clone());
        for (source, name) in SOURCES {
            let restore = match source {
                TorSource::SystemPackage => Fix::SystemPackage,
                TorSource::Bundled => Fix::RestoreManaged,
            };
            assert_eq!(
                fixes(&tor, source, false),
                [restore, Fix::Operator, Fix::ClearnetOn, Fix::ClearnetOnly],
                "{cause:?}, {name}"
            );
        }
    }
}

/// **The version flag carries its remedy as a fix** (Rick, 2026-12-24;
/// the flag stays a flag, IG-Q70): upgrade the system's package for a
/// system Tor, upgrade Shekyl for a bundled one, and nothing without the
/// flag. An install cause's fixes stand in its place: a Tor that did not
/// start has no version to flag. The edits that make this red: a flag with
/// no remedy, the wrong remedy for the disposition, or a remedy without
/// the flag.
#[test]
fn the_version_flag_carries_the_remedy_for_where_the_tor_comes_from() {
    use shekyl_tor_status::Fix;
    let mut tor = usable_tor(1);
    for (source, name) in SOURCES {
        tor.flagged = false;
        assert_eq!(fixes(&tor, source, true), [], "{name}: no flag");
        tor.flagged = true;
        let remedy = match source {
            TorSource::SystemPackage => Fix::SystemPackage,
            TorSource::Bundled => Fix::UpgradeShekyl,
        };
        assert_eq!(fixes(&tor, source, true), [remedy], "{name}: flagged");
    }
}

/// **A flagged network cause offers the version remedy, then the two ways
/// out** (Rick, 2027-01-02). Both network causes, both sources, clearnet on
/// and off: the remedy first, then operator, then clearnet-only, and never
/// clearnet-on. An install cause still stands in the flag's place. Red
/// edit: offer the two ways ahead of the remedy, or prepend the remedy to
/// an install list.
#[test]
fn a_flagged_network_cause_offers_the_remedy_then_the_two_ways_out() {
    use shekyl_tor_status::{Fix, FixList, TorCause};
    let mut tor = usable_tor(1);
    tor.flagged = true;
    for cause in [TorCause::OutboundBlocked, TorCause::DirectoryUnreachable] {
        assert_eq!(cause.fix_list(), Some(FixList::Network));
        tor.cause = Some(cause);
        for clearnet_on in [true, false] {
            for (source, name) in SOURCES {
                let remedy = match source {
                    TorSource::SystemPackage => Fix::SystemPackage,
                    TorSource::Bundled => Fix::UpgradeShekyl,
                };
                assert_eq!(
                    fixes(&tor, source, clearnet_on),
                    [remedy, Fix::Operator, Fix::ClearnetOnly],
                    "{name}, clearnet on: {clearnet_on}"
                );
            }
        }
    }
    tor.cause = Some(TorCause::Missing);
    assert_eq!(
        fixes(&tor, TorSource::Bundled, true),
        [Fix::RestoreManaged, Fix::Operator, Fix::ClearnetOnly],
        "an install list stands in the flag's place"
    );
}
