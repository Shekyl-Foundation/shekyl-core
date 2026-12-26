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
use shekyl_tor_supervisor::instance_inbox as inbox;
#[cfg(unix)]
use shekyl_tor_supervisor::{HostInput, InstanceInbox, InstanceOwner};

use super::super::super::feeds;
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
    InstanceInbox,
    (NodeOwner, InstanceOwner),
    shekyl_node::Network,
) {
    actor_in(dir, true)
}

/// A node layer's actor over a network in `dir`, beside a managed Tor's
/// inbox the test reads when `beside` is set, or alone (`off`) when not.
#[cfg(unix)]
fn actor_in(
    dir: &std::path::Path,
    beside: bool,
) -> (
    super::NodeActor,
    InstanceInbox,
    (NodeOwner, InstanceOwner),
    shekyl_node::Network,
) {
    let (node_owner, node_inbox_end) = node_inbox();
    let (instance_owner, instance) = inbox();
    let feeds = feeds(&node_inbox_end.poster(), instance.poster());
    let network = super::super::super::loop_tests::network(dir, feeds);
    let actor = super::NodeActor::new(
        super::super::Connectors {
            tor: if beside {
                super::super::TorSetting::Managed
            } else {
                super::super::TorSetting::Off
            },
            clearnet_on: true,
        },
        node_inbox_end,
        network.clone(),
        beside.then(|| instance.poster()),
        dir.join("data"),
    )
    .expect("the node layer's actor");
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

    use super::super::NodeEffect;

    super::super::super::loop_tests::on_the_loops_runtime(|dir| async move {
        let (actor, mut instance, owners, network) = actor_beside_an_instance(dir.path());
        let log = shekyl_test_log::logged(tracing::Level::TRACE, || {
            actor.perform(vec![
                NodeEffect::Instance(HostInput::CheckAnswered { at: 3 }),
                NodeEffect::Reading(PathReading {
                    path: OnionPath::Working,
                    at: 4,
                }),
            ]);
        });
        let asked = instance.next_asked().await;
        assert_eq!(asked, Some(Input::CheckAnswered { at: 3 }));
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
        let tor = Core::start(Policy::provisional(), 0).0.view(0);
        let held = shekyl_test_log::logged(tracing::Level::TRACE, || {
            actor.speak(Line::Posture, tor.clone(), 1)
        });
        assert!(held.contains("WARN"), "{held}");
        assert!(held.contains("holding its own transactions"), "{held}");
        actor.node.on(NodeFact::Origin(Folded::Routable), 2);
        let hiding = shekyl_test_log::logged(tracing::Level::TRACE, || {
            actor.speak(Line::Posture, tor.clone(), 3)
        });
        assert!(
            hiding.contains("INFO") && !hiding.contains("WARN"),
            "{hiding}"
        );
        actor.node.on(NodeFact::Origin(Folded::Absent), 4);
        let progress = shekyl_test_log::logged(tracing::Level::TRACE, || {
            actor.speak(Line::Progress, tor, 5)
        });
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

/// **A wake the node layer sees itself is folded before the dial result its
/// pass finds** (Rick, 2026-11-30; `DIALER_OUTAGE_EVIDENCE.md` §6.1). The
/// reading was impaired before the sleep, and a Tor dial launched after it
/// failed at the wake: its result waits in the tally's cell. Folded behind the
/// wake, that failure is from before the quiet stretch, and no line stands or
/// is asked for. Folded ahead of it, as the second actor does with no wake,
/// the line stands and is asked for: what a laptop would say at every wake.
/// Red edit: fold the cells ahead of the wake in `led`.
#[cfg(unix)]
#[test]
fn a_wake_the_node_layer_sees_is_folded_before_the_dial_result_it_finds() {
    use shekyl_p2p::LinkCensus;
    use shekyl_tor_control_client::supervisor::{OnionPath, PathReading, Report, RunState, SayAsk};

    use super::super::NodeEffect;

    const SECOND: u64 = 1_000_000_000;
    super::super::super::loop_tests::on_the_loops_runtime(|dir| async move {
        let running = RunState {
            running: true,
            cause_named: false,
            unreachable: false,
        };
        let mut said = Vec::new();
        for (name, woke) in [("wake first", true), ("no wake", false)] {
            let (mut actor, _instance, owners, network) =
                actor_beside_an_instance(&dir.path().join(name));
            let base = actor.now();
            let verdict_at = base + 10 * SECOND;
            actor.node.report(Report::Standing(running), base);
            actor.node.report(
                Report::Checked {
                    reading: PathReading {
                        path: OnionPath::Impaired,
                        at: verdict_at,
                    },
                    tor: running,
                },
                verdict_at,
            );
            let wake = verdict_at + 600 * SECOND;
            let stamp = |nanos| ManualClock::new(Tick::new(nanos)).stamp();
            actor.inbox.poster().set(|cells| {
                cells.tally = Some(LinkTally {
                    failed_attempt_began: Some(stamp(verdict_at + SECOND)),
                    census: LinkCensus::Held {
                        seats: 1,
                        since: stamp(base),
                    },
                });
            });
            let late = woke.then_some(Duration::from_secs(600));
            let effects = actor.led(late, &NodeWoken::Rang, wake);
            let asks = effects
                .iter()
                .filter(|effect| {
                    matches!(
                        effect,
                        NodeEffect::Instance(HostInput::Say(SayAsk::Progress))
                    )
                })
                .count();
            said.push((name, asks, actor.node.tor_quiet().is_some()));
            // The network owns a runtime, which is not dropped on an async thread.
            tokio::task::spawn_blocking(move || drop((actor, owners, network)))
                .await
                .expect("the network drops");
        }
        assert_eq!(
            said,
            [("wake first", 0, false), ("no wake", 1, true)],
            "the wake restarts the quiet line before the failure is read"
        );
    });
}

/// **A Tor reaching Running is folded before the dial result that pass
/// finds.** The failure was launched before this Tor. Folded behind the
/// report, it does not stand the quiet line and nothing is asked. Folded
/// ahead of the report, the line stands. Red edit: fold the cells before
/// `Report::Running` in `led`.
#[cfg(unix)]
#[test]
fn a_new_tor_is_folded_before_the_dial_result_the_pass_finds() {
    use shekyl_p2p::LinkCensus;
    use shekyl_tor_control_client::supervisor::{OnionPath, PathReading, Report, RunState, SayAsk};

    use super::super::NodeEffect;

    const SECOND: u64 = 1_000_000_000;
    super::super::super::loop_tests::on_the_loops_runtime(|dir| async move {
        let (mut actor, _instance, owners, network) = actor_beside_an_instance(dir.path());
        let base = actor.now();
        let wake = base + 30 * SECOND;
        let stamp = |nanos| ManualClock::new(Tick::new(nanos)).stamp();
        actor.inbox.poster().set(|cells| {
            cells.tally = Some(LinkTally {
                failed_attempt_began: Some(stamp(base + 6 * SECOND)),
                census: LinkCensus::Held {
                    seats: 1,
                    since: stamp(base),
                },
            });
        });
        // A reading from before this Tor, and a failure launched after that
        // reading: the tally stands the line if it is read before the restart.
        actor.node.report(
            Report::Checked {
                reading: PathReading {
                    path: OnionPath::Impaired,
                    at: base + 5 * SECOND,
                },
                tor: RunState {
                    running: true,
                    cause_named: false,
                    unreachable: false,
                },
            },
            base + 2 * SECOND,
        );
        let woken = NodeWoken::Arrived(NodeArrival::Report(Report::Running { at: wake }));
        let effects = actor.led(None, &woken, wake);
        let asks = effects
            .iter()
            .filter(|effect| {
                matches!(
                    effect,
                    NodeEffect::Instance(HostInput::Say(SayAsk::Progress))
                )
            })
            .count();
        assert_eq!(asks, 0, "{effects:?}");
        assert!(actor.node.tor_quiet().is_none());
        tokio::task::spawn_blocking(move || drop((actor, owners, network)))
            .await
            .expect("the network drops");
    });
}

/// **With no managed Tor the node layer says the wake itself; beside one, it
/// does not.** Under `off` a sleep is said once, as the managed Tor's loop
/// says its own; beside a managed Tor that loop says it, and a second line
/// would say one wake twice. Red edits: say it whatever the setting, or
/// never.
#[cfg(unix)]
#[test]
fn the_node_layer_says_a_wake_only_with_no_managed_tor() {
    super::super::super::loop_tests::on_the_loops_runtime(|dir| async move {
        for (name, beside) in [("off", false), ("managed", true)] {
            let (mut actor, _instance, owners, network) = actor_in(&dir.path().join(name), beside);
            let wake = actor.now();
            let log = shekyl_test_log::logged(tracing::Level::TRACE, || {
                actor.led(Some(Duration::from_secs(600)), &NodeWoken::Rang, wake);
            });
            assert_eq!(log.contains("came due late"), !beside, "{name}: {log}");
            // The network owns a runtime, which is not dropped on an async thread.
            tokio::task::spawn_blocking(move || drop((actor, owners, network)))
                .await
                .expect("the network drops");
        }
    });
}
