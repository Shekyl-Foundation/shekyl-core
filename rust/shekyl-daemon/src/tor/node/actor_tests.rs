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
