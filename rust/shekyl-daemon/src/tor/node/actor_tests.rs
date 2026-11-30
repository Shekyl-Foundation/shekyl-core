// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node layer's inbox: the RPC's asks, the network's feeds ending, a
//! cell's latest value, and each onion-path fact as its own arrival. These
//! came from the managed Tor's inbox with the facts they carry, under the
//! same names.

use std::time::Duration;

use shekyl_p2p::{LinkTally, OriginVerdict, PathFact, PerConnector, SupervisorFeeds};
use shekyl_timing_engine::{Clock, ManualClock, Tick};

use super::super::super::feeds;
use super::super::super::inbox::inbox;
use super::{node_inbox, NodeArrival, NodeCells, NodeInbox, NodeOwner, NodeWoken};

/// The node layer's inbox and the feeds the network publishes into: the
/// node's facts into this inbox, each probe into a managed Tor's inbox
/// nobody reads here.
fn fed() -> (NodeOwner, NodeInbox, SupervisorFeeds) {
    let (owner, inbox_end) = node_inbox();
    let (_instance_owner, instance) = inbox();
    let feeds = feeds(&inbox_end.poster(), instance.poster());
    (owner, inbox_end, feeds)
}

/// The wait, given a minute of paused time: `None` when it stayed pending,
/// as a wait with nothing to do must.
async fn pending_a_minute(inbox: &mut NodeInbox) -> Option<NodeWoken> {
    tokio::time::timeout(Duration::from_secs(60), inbox.wait())
        .await
        .ok()
}

/// A tally whose latest failed dial was launched at `nanos`.
fn failed_at(nanos: u64) -> LinkTally {
    LinkTally {
        failed_attempt_began: Some(ManualClock::new(Tick::new(nanos)).stamp()),
        ..LinkTally::default()
    }
}

/// **The node layer's owner's stop is said once.** Closing the queue is the
/// stop. A closed queue answers at once, every time, so it is not read
/// again: the next wait stays pending.
#[tokio::test(start_paused = true)]
async fn the_node_owners_stop_is_said_once() {
    let (mut owner, mut inbox) = node_inbox();
    owner.stop();
    assert!(matches!(
        inbox.wait().await,
        NodeWoken::Arrived(NodeArrival::Stop)
    ));
    assert!(pending_a_minute(&mut inbox).await.is_none(), "it spun");
}

/// **The RPC's asking end posts asks and never holds off the stop**: a
/// `hiding` ask and a status ask arrive as asks, the owner's stop still
/// closes the queue though the asker is held, and an ask after it is
/// refused. Fails if the asker keeps the queue open (the stop would never
/// come) or posts after the inbox is gone.
#[tokio::test(start_paused = true)]
async fn the_rpcs_asker_never_holds_off_the_stop() {
    let (mut owner, mut inbox) = node_inbox();
    let asker = owner.asker().expect("the queue is open");
    let _hiding = asker.ask_hiding().expect("posted");
    assert!(matches!(
        inbox.wait().await,
        NodeWoken::Arrived(NodeArrival::Hiding(_))
    ));
    let _status = asker.ask_status().expect("posted");
    assert!(matches!(
        inbox.wait().await,
        NodeWoken::Arrived(NodeArrival::Status(_))
    ));
    owner.stop();
    assert!(matches!(
        inbox.wait().await,
        NodeWoken::Arrived(NodeArrival::Stop)
    ));
    drop(inbox);
    assert!(asker.ask_hiding().is_none(), "an ask after the stop");
    assert!(asker.ask_status().is_none(), "an ask after the stop");
}

/// **The network's producers ending wake nothing**: the feeds dropped
/// leave the cells as they were, and no wait returns for the drop. A value
/// set just before is kept and taken once. A feed that rang for its own
/// drop fails the second half.
#[tokio::test(start_paused = true)]
async fn the_networks_feeds_ending_wake_nothing_and_keep_their_last_value() {
    let (_owner, mut inbox, feeds) = fed();
    let tally = failed_at(2);
    (feeds.tally)(tally);
    (feeds.verdict)(OriginVerdict::Connected);
    (feeds.sessions)(PerConnector {
        clearnet: 0,
        tor: 2,
    });
    drop(feeds);
    assert!(matches!(inbox.wait().await, NodeWoken::Rang));
    assert_eq!(
        inbox.take_changed(),
        NodeCells {
            tally: Some(tally),
            verdict: Some(OriginVerdict::Connected),
            sessions: Some(PerConnector {
                clearnet: 0,
                tor: 2
            }),
        },
        "the last values are kept"
    );
    assert!(pending_a_minute(&mut inbox).await.is_none());
    assert_eq!(inbox.take_changed(), NodeCells::default(), "taken once");
}

/// A cell holds the latest value only: two tallies before a pass are one
/// change, the later. Queuing every value fails this.
#[tokio::test(start_paused = true)]
async fn a_cell_holds_the_latest_value_only() {
    let (_owner, mut inbox, feeds) = fed();
    let first = failed_at(1);
    let second = failed_at(2);
    (feeds.tally)(first);
    (feeds.tally)(second);
    assert!(matches!(inbox.wait().await, NodeWoken::Rang));
    assert_eq!(inbox.take_changed().tally, Some(second));
    assert!(pending_a_minute(&mut inbox).await.is_none(), "one ring");
}

/// **Each onion-path fact is its own** (`TOR_SUPERVISOR.md` §4.5a): a
/// completed dial, a new inbound session and a want are three arrivals, in
/// order. A cell for them would keep only the last, and a want would be
/// lost behind a fact. Storing the facts in a cell fails this.
#[tokio::test(start_paused = true)]
async fn each_onion_path_fact_is_its_own_arrival() {
    let (_owner, mut inbox, feeds) = fed();
    let at = |nanos| ManualClock::new(Tick::new(nanos)).stamp();
    let facts = [
        PathFact::OnionDialOpened(at(1)),
        PathFact::InboundTorSession(at(2)),
        PathFact::Wanted(at(3)),
    ];
    for fact in facts {
        (feeds.path)(fact);
    }
    for fact in facts {
        let NodeWoken::Arrived(NodeArrival::Path(arrived)) = inbox.wait().await else {
            panic!("a path fact");
        };
        assert_eq!(arrived, fact);
    }
}

/// A node layer's actor under a managed Tor, over a network in `dir`, beside
/// a managed Tor's inbox the test reads. The owners are kept, so the queues
/// stay open.
#[cfg(unix)]
fn actor_beside_an_instance(
    dir: &std::path::Path,
) -> (
    super::NodeActor,
    super::super::super::inbox::Inbox,
    (NodeOwner, super::super::super::inbox::Owner),
    shekyl_node::Network,
) {
    let (node_owner, node_inbox_end) = node_inbox();
    let (instance_owner, instance) = inbox();
    let feeds = feeds(&node_inbox_end.poster(), instance.poster());
    let network = super::super::super::loop_tests::network(dir, feeds);
    let actor = super::NodeActor::new(
        super::super::Connectors {
            tor: super::super::TorSetting::Managed,
            clearnet_on: true,
        },
        node_inbox_end,
        network.clone(),
        Some(instance.poster()),
        dir.join("data"),
    );
    (actor, instance, (node_owner, instance_owner), network)
}

/// **The node layer's actor asks the instance and publishes its reading**
/// (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3). An input for the instance arrives
/// in the managed Tor's inbox as a host input, as it was; a reading is
/// published to the network. Red edits: drop the instance's input, or keep
/// the reading from the network.
#[cfg(unix)]
#[test]
fn the_node_actor_asks_the_instance_and_publishes_its_reading() {
    use shekyl_tor_control_client::supervisor::{Input, OnionPath, PathReading};

    use super::super::super::inbox::{Arrival, Woken};
    use super::super::NodeEffect;

    super::super::super::loop_tests::on_the_loops_runtime(|dir| async move {
        let (actor, mut instance, owners, network) = actor_beside_an_instance(dir.path());
        let log = crate::logged(|| {
            actor.perform(vec![
                NodeEffect::Instance(Input::CheckAnswered { at: 3 }),
                NodeEffect::Reading(PathReading {
                    path: OnionPath::Working,
                    at: 4,
                }),
            ]);
        });
        let asked = instance.wait().await;
        assert!(
            matches!(
                asked,
                Woken::Arrived(Arrival::Host(Input::CheckAnswered { at: 3 }))
            ),
            "{asked:?}"
        );
        assert!(log.contains("the onion-path reading"), "{log}");
        // The network owns a runtime, which is not dropped on an async thread.
        tokio::task::spawn_blocking(move || drop((actor, owners, network)))
            .await
            .expect("the network drops");
    });
}

/// **The node layer says a line beside its own part, at the posture's
/// level** (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3). The posture is a warning
/// while no session hides this node's address and news once one does; the
/// progress line is news. The text is the composed status's. Red edits:
/// read the level from the managed Tor's part, or render it alone.
#[cfg(unix)]
#[test]
fn the_node_actor_speaks_beside_its_own_part_at_the_postures_level() {
    use shekyl_tor_control_client::supervisor::{Core, Policy};

    use super::super::{NodeFact, OriginVerdict as Folded};
    use super::Line;

    super::super::super::loop_tests::on_the_loops_runtime(|dir| async move {
        let (mut actor, _instance, owners, network) = actor_beside_an_instance(dir.path());
        let tor = Core::start(Policy::provisional(), true, 0).0.view(0);
        let held = crate::logged(|| actor.speak(Line::Posture, tor.clone(), 1));
        assert!(held.contains("WARN"), "{held}");
        assert!(held.contains("holding its own transactions"), "{held}");
        actor.node.on(NodeFact::Origin(Folded::Routable), 2);
        let hiding = crate::logged(|| actor.speak(Line::Posture, tor.clone(), 3));
        assert!(
            hiding.contains("INFO") && !hiding.contains("WARN"),
            "{hiding}"
        );
        actor.node.on(NodeFact::Origin(Folded::Absent), 4);
        let progress = crate::logged(|| actor.speak(Line::Progress, tor, 5));
        assert!(
            progress.contains("INFO") && !progress.contains("WARN"),
            "{progress}"
        );
        // The network owns a runtime, which is not dropped on an async thread.
        tokio::task::spawn_blocking(move || drop((actor, owners, network)))
            .await
            .expect("the network drops");
    });
}
