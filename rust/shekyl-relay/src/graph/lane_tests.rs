// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One lane's queue: a source's turn, the bound, and the sessions that
//! have closed (`DAEMON_RELAY_PRIVACY.md` §12.12). Each test names the
//! edit that turns it red.

use shekyl_draw_rng::SplitMix64;
use shekyl_relay_privacy::params::{carrier, origin_retry_one_in, DandelionParams};
use shekyl_relay_privacy::schedule::{EmbargoTimer, PeerDirection};

use shekyl_relay_privacy::schedule::Millis;

use super::embargo_tests::{id, lane_zone, originate, sessions, stem_of, stem_zone, tx};
use super::transit_ms;
use crate::graph::{
    costliest, EmbargoShape, EmbargoWork, HopCarrier, Relay, RelayPlan, StemWork, SyncPosition,
    TxBlob,
};
use crate::stem_watch::TxId;
use crate::{ConnectionId, ConnectorId};

/// Who a step names, by its part in the run and not by its id: the stem
/// map pins this node and a peer to successors by separate draws.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    /// The successor the plan named.
    Planned,
    /// The other stem.
    Other,
    /// A covered session that holds no stem slot.
    NoLane,
}

/// One thing that happened to the transaction under test, as an observer
/// of the zone could tell it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    /// Not sent, and waiting for this successor, this deep in its queue
    /// (zero: no queue), with its embargo this far off.
    Waits {
        to: Part,
        depth: usize,
        embargo_in: Millis,
    },
    /// The lane took these, in this order, by their tag.
    LaneTook(Vec<u8>),
    /// Sent to this successor, with a fresh embargo this far off.
    Sent { to: Part, embargo_in: Millis },
    /// Its timer came round while a lane was sending its notice, at this
    /// time, and nothing was done.
    InFlight { fired_at: Millis },
    /// Asked to be stemmed to this successor, this long after it began.
    ReStem { to: Part, after: Millis },
    /// Fluffed and published, this long after it began.
    Published { after: Millis },
}

/// One run of the unsent-stem path for one transaction, this node's own or
/// a relayed one. Draws on the path come from `draw`, seeded alike for
/// both, so the times in a trace compare.
struct Unsent {
    z: Relay,
    draw: SplitMix64,
    source: Option<ConnectionId>,
    planned: ConnectionId,
    other: ConnectionId,
    no_lane: ConnectionId,
    subject: (TxId, TxBlob, EmbargoShape),
    trace: Vec<Step>,
}

impl Unsent {
    fn new(own: bool) -> Self {
        let mut rng = SplitMix64::new(0xD1);
        let mut z = lane_zone(&[1, 2, 3], &mut rng);
        sessions(&mut z, [8, 9], &mut rng);
        z.set_node_sync(SyncPosition::Synced, 0);
        let source = (!own).then_some(id(9));
        let RelayPlan::Stem(planned) = z.plan_relay(source, own, SyncPosition::Synced, &mut rng)
        else {
            panic!("a stem epoch stems");
        };
        let slots: Vec<ConnectionId> = z.stem_slots().iter().copied().flatten().collect();
        assert_eq!(slots.len(), 2, "two stems a node");
        let other = *slots.iter().find(|slot| **slot != planned).expect("two");
        let no_lane = [id(1), id(2), id(3)]
            .into_iter()
            .find(|peer| !slots.contains(peer))
            .expect("three sessions, two slots");
        assert!(z.covered(no_lane), "covered, and without a slot");
        Self {
            z,
            draw: SplitMix64::new(0xD2),
            source,
            planned,
            other,
            no_lane,
            subject: tx(0xA0),
            trace: Vec::new(),
        }
    }

    fn part(&self, peer: ConnectionId) -> Part {
        match peer {
            peer if peer == self.planned => Part::Planned,
            peer if peer == self.other => Part::Other,
            peer if peer == self.no_lane => Part::NoLane,
            other => panic!("a step named {other:?}, which has no part in the run"),
        }
    }

    /// The subject was not sent to `peer` at `now`: the one function, and
    /// whatever it hands back acted on as the owner acts on it.
    fn not_sent(&mut self, peer: ConnectionId, now: Millis) {
        let stem = stem_of(&self.subject, peer, self.source);
        let work = self.z.wait_stem(&stem, now, &mut self.draw);
        self.act(&work, now, Some(peer));
    }

    /// Another transaction, tagged `tag`, with the subject's source, was
    /// not sent to `peer`.
    fn filler_not_sent(&mut self, tag: u8, peer: ConnectionId, now: Millis) {
        let stem = stem_of(&tx(tag), peer, self.source);
        let work = self
            .z
            .wait_stem(&stem, now, &mut SplitMix64::new(u64::from(tag)));
        assert!(work.stems.is_empty() && work.published.is_empty());
    }

    fn act(&mut self, work: &EmbargoWork, now: Millis, waited_for: Option<ConnectionId>) {
        let subject = self.subject.0;
        if work.published.contains(&subject) {
            self.trace.push(Step::Published { after: now });
            return;
        }
        if let Some(stem) = work.stems.iter().find(|stem| stem.tx == subject) {
            self.trace.push(Step::ReStem {
                to: self.part(stem.peer),
                after: now,
            });
            // The owner tries the re-stem. Every session here is covered,
            // so it is not sent at the door either.
            self.not_sent(stem.peer, now);
            return;
        }
        if let Some(peer) = waited_for {
            let depth = self.z.waiting_for(peer);
            let embargo = self.z.stem_observation_deadline().expect("armed");
            self.trace.push(Step::Waits {
                to: self.part(peer),
                depth,
                embargo_in: embargo - now,
            });
        }
    }

    /// `peer`'s lane is free and takes what waits for it, a source a
    /// turn, until nothing does. Returns the tags in the order taken.
    fn lane_drains(&mut self, peer: ConnectionId) -> Vec<TxId> {
        let mut took = Vec::new();
        while let Some(stem) = self.z.next_waiting(peer) {
            self.z.lane_took(peer, &stem.tx, 0);
            took.push(stem.tx);
        }
        took
    }

    /// The subject's embargo fires.
    fn fire(&mut self) -> Millis {
        let deadline = self.z.stem_observation_deadline().expect("armed");
        let work = self.z.fire_embargoes(deadline, &mut self.draw);
        self.act(&work, deadline, None);
        deadline
    }

    /// The deadline the subject waited under comes round at `at` while its
    /// notice is in flight: nothing moves, and no timer runs.
    fn comes_round_in_flight(&mut self, at: Millis) {
        assert!(self.z.in_flight(&self.subject.0));
        let work = self.z.fire_embargoes(at, &mut self.draw);
        assert!(work.stems.is_empty() && work.published.is_empty());
        assert_eq!(self.z.stem_observation_deadline(), None);
        self.trace.push(Step::InFlight { fired_at: at });
    }

    /// The lane sending the subject to `peer` lost its session at `now`,
    /// before the notice's last window.
    fn stem_lost(&mut self, peer: ConnectionId, now: Millis) {
        let stem = stem_of(&self.subject, peer, self.source);
        let work = self.z.stem_lost(&stem, now, &mut self.draw);
        self.act(&work, now, Some(peer));
    }

    /// Ten stems of another source, a session that floods, were not sent
    /// to `peer`.
    fn a_flood_waits(&mut self, peer: ConnectionId, now: Millis) {
        for tag in 1..=10 {
            let stem = stem_of(&tx(tag), peer, Some(id(8)));
            let work = self
                .z
                .wait_stem(&stem, now, &mut SplitMix64::new(u64::from(tag)));
            assert!(work.stems.is_empty() && work.published.is_empty());
        }
    }
}

fn tags(taken: &[TxId]) -> Vec<u8> {
    taken.iter().map(|tx| tx.as_bytes()[0]).collect()
}

/// A lane that is busy with one source's stems: the subject waits behind
/// what its source sent before it, is taken in that order when the lane
/// is free, ahead of what its source sent after it, and is sent.
fn on_a_busy_lane(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    let lane = run.planned;
    run.filler_not_sent(1, lane, 0);
    run.filler_not_sent(2, lane, 0);
    run.not_sent(lane, 10);
    run.filler_not_sent(3, lane, 20);
    let took = run.lane_drains(lane);
    run.trace.push(Step::LaneTook(tags(&took)));
    let stem = stem_of(&run.subject, lane, run.source);
    run.z.commit_stem(&stem, 30, &mut run.draw);
    let embargo = run.z.stem_observation_deadline().expect("armed");
    run.trace.push(Step::Sent {
        to: Part::Planned,
        embargo_in: embargo - 30,
    });
    run.trace
}

/// A covered session with no lane: the subject waits under its timer, in
/// no queue, and the timer moves it to the other stem.
fn on_a_covered_peer_with_no_lane(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    run.not_sent(run.no_lane, 0);
    run.fire();
    run.trace
}

/// A successor that stalls with the subject in its lane: the lane took it
/// and does not finish. While its notice is in flight its timer does
/// nothing. The session is lost, the subject goes back to waiting, and
/// the timer it waits under then moves it to the other stem.
fn on_a_stalled_successor(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    let lane = run.planned;
    run.not_sent(lane, 0);
    let due = run
        .z
        .stem_observation_deadline()
        .expect("it waits under a timer");
    let took = run.lane_drains(lane);
    run.trace.push(Step::LaneTook(tags(&took)));
    run.comes_round_in_flight(due);
    run.stem_lost(lane, due + 1_000);
    run.fire();
    run.trace
}

/// Another source keeps ten stems waiting: the subject, arriving after
/// all ten, is taken second, in its source's turn.
fn behind_a_source_that_floods(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    let lane = run.planned;
    run.a_flood_waits(lane, 0);
    run.not_sent(lane, 10);
    let took = run.lane_drains(lane);
    run.trace.push(Step::LaneTook(tags(&took)));
    run.trace
}

/// Both lanes unavailable past the timer: the subject waits, re-stems to
/// the other stem, waits there, and fluffs.
fn with_both_lanes_unavailable(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    run.not_sent(run.planned, 0);
    run.fire();
    run.fire();
    run.trace
}

/// The subject's source has as many stems waiting as a source may: the
/// subject takes the timer's path at once, to the other stem.
fn with_the_waiting_queue_full(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    let lane = run.planned;
    let bound = run.z.source_bound(lane);
    for filler in 0..bound {
        let mut bytes = [0xF0u8; 32];
        bytes[1..9].copy_from_slice(&(filler as u64).to_le_bytes());
        let stem = StemWork {
            peer: lane,
            tx: TxId::from_bytes(bytes),
            blob: TxBlob::from(&bytes[..]),
            shape: EmbargoShape::MODAL,
            source: run.source,
        };
        let work = run
            .z
            .wait_stem(&stem, 0, &mut SplitMix64::new(filler as u64));
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    assert_eq!(run.z.waiting_for(lane), bound, "its source is at its bound");
    run.not_sent(lane, 5);
    assert_eq!(run.z.waiting_for(lane), bound, "and takes no more");
    run.trace
}

/// **D.4: this node's own transaction and a relayed one take the same
/// steps when they are not sent, at the same times** (Rick, 2026-12-23).
/// One table, each row run for both, and both traces must be the row's
/// expected one. The times are drawn from generators seeded alike, so an
/// embargo drawn differently for the two shows as a different trace: the
/// timer is drawn the same way for own and relayed.
///
/// The rows of the 2026-12-23 review rulings are here too: a notice in
/// flight is not re-stemmed at its timer (the stalled successor), and
/// this node's own stem takes its turn behind a source that floods
/// exactly as a relayed source's does.
///
/// Red edit: branch on whose transaction it is anywhere on the path. In
/// `wait_stem`, hold a stem with no source as unsent, or give it a fixed
/// interval; in `fire`, fluff a relayed stem at the first fire; where
/// `admit_or_fire` reads the bounds, give this node's own a deeper queue; in
/// `LaneQueue::admit`, put this node's own at the front of the ring. Each
/// changes one trace and not the other. For the turns: serve by arrival
/// order across sources (`LaneQueue::next` takes the stem that arrived
/// first), and the subject is taken eleventh. For the flight: drop the
/// in-flight check in `fire` (arm at handover), and the stalled
/// successor's first timer re-stems it.
#[test]
fn own_and_relayed_take_the_same_steps_when_a_stem_is_not_sent() {
    type Row = (&'static str, fn(bool) -> Vec<Step>, fn(&[Step]));
    let table: [Row; 6] = [
        ("a busy lane", on_a_busy_lane, |trace| {
            let [Step::Waits {
                to: Part::Planned,
                depth: 3,
                ..
            }, Step::LaneTook(took), Step::Sent {
                to: Part::Planned, ..
            }] = trace
            else {
                panic!("a busy lane: {trace:?}");
            };
            assert_eq!(
                took,
                &vec![1, 2, 0xA0, 3],
                "its source's stems, in arrival order"
            );
        }),
        (
            "a covered peer with no lane",
            on_a_covered_peer_with_no_lane,
            |trace| {
                let [Step::Waits {
                    to: Part::NoLane,
                    depth: 0,
                    embargo_in,
                }, Step::ReStem { after, .. }, Step::Waits { .. }] = trace
                else {
                    panic!("no lane: {trace:?}");
                };
                assert_eq!(after, embargo_in, "it moves at its timer, not before");
            },
        ),
        ("a stalled successor", on_a_stalled_successor, |trace| {
            let [Step::Waits {
                to: Part::Planned,
                depth: 1,
                embargo_in,
            }, Step::LaneTook(took), Step::InFlight { fired_at }, Step::Waits {
                to: Part::Planned,
                depth: 1,
                embargo_in: again,
            }, Step::ReStem {
                to: Part::Other,
                after,
            }, Step::Waits {
                to: Part::Other,
                depth: 1,
                ..
            }] = trace
            else {
                panic!("a stalled successor: {trace:?}");
            };
            assert_eq!(took, &vec![0xA0]);
            assert_eq!(fired_at, embargo_in, "its first timer came in flight");
            assert_eq!(
                *after,
                fired_at + 1_000 + again,
                "it moves at the timer it went back to waiting under"
            );
        }),
        (
            "behind a source that floods",
            behind_a_source_that_floods,
            |trace| {
                let [Step::Waits {
                    to: Part::Planned,
                    depth: 11,
                    ..
                }, Step::LaneTook(took)] = trace
                else {
                    panic!("behind a source that floods: {trace:?}");
                };
                assert_eq!(
                    took,
                    &vec![1, 0xA0, 2, 3, 4, 5, 6, 7, 8, 9, 10],
                    "second, in its source's turn, and not eleventh"
                );
            },
        ),
        (
            "both lanes unavailable",
            with_both_lanes_unavailable,
            |trace| {
                let [Step::Waits {
                    to: Part::Planned, ..
                }, Step::ReStem {
                    to: Part::Other,
                    after: first,
                }, Step::Waits {
                    to: Part::Other,
                    embargo_in,
                    ..
                }, Step::Published { after }] = trace
                else {
                    panic!("both lanes unavailable: {trace:?}");
                };
                assert_eq!(*after, first + embargo_in, "it fluffs at the second timer");
            },
        ),
        (
            "its source at its bound",
            with_the_waiting_queue_full,
            |trace| {
                let [Step::ReStem {
                    to: Part::Other,
                    after: 5,
                }, Step::Waits {
                    to: Part::Other,
                    depth: 1,
                    ..
                }] = trace
                else {
                    panic!("its source at its bound: {trace:?}");
                };
            },
        ),
    ];
    for (name, run, expected) in table {
        let own = run(true);
        let relayed = run(false);
        expected(&own);
        assert_eq!(own, relayed, "{name}: own and relayed differ");
    }
}

/// A transaction numbered `n`, apart from every tagged one.
fn numbered(n: usize) -> (TxId, TxBlob, EmbargoShape) {
    let mut bytes = [0xE0u8; 32];
    bytes[1..9].copy_from_slice(&(n as u64).to_le_bytes());
    (
        TxId::from_bytes(bytes),
        TxBlob::from(&bytes[..]),
        EmbargoShape::MODAL,
    )
}

/// **An alternate that cannot carry a stem is not a stem path** (Rick,
/// 2026-12-23). A stem's alternate is recorded when it is first held. If
/// that peer has since lost its stem slot, a covered node can send it no
/// stem: it has no lane. The fire then ends the stem phase at once, as it
/// does for an alternate with no assessed transit, and the transaction
/// fluffs at that fire. The same for this node's own and a relayed one.
///
/// Red edit: drop the lane check in `carries_stems`. The fire re-stems to
/// the peer with no lane, and the transaction waits out a second embargo.
#[test]
fn a_fire_whose_alternate_has_no_lane_fluffs_at_that_fire() {
    for own in [true, false] {
        let mut run = Unsent::new(own);
        run.not_sent(run.planned, 0);
        let alternate = run.z.alternate_of(&run.subject.0).expect("pinned");
        assert_eq!(alternate, run.other, "the other stem is the alternate");
        // Slots are drawn again until the alternate holds none. It is
        // still connected and still covered.
        let unslotted = (0..256u64).any(|seed| {
            run.z.rebuild_stems(&mut SplitMix64::new(seed));
            !run.z.stem_slots().contains(&Some(alternate))
        });
        assert!(
            unslotted,
            "no draw of 256 left the alternate without a slot"
        );
        assert!(run.z.covered(alternate), "covered, with no lane");
        assert_eq!(run.z.alternate_of(&run.subject.0), Some(alternate));
        let fired = run.fire();
        assert_eq!(
            run.trace.last(),
            Some(&Step::Published { after: fired }),
            "own {own}: {:?}",
            run.trace
        );
    }
}

/// **A notice in flight is committed to its session** (Rick, 2026-12-23).
/// From the moment a lane takes a stem to the moment its last window is
/// accepted: its timer coming round does nothing, a second offer of it
/// queues nothing, and its embargo is drawn when the last window goes,
/// not before. One transaction does not go down two stem paths.
///
/// Red edit: arm at handover. Drop the in-flight check in `fire`, and the
/// timer that comes round mid-send re-stems the transaction to the other
/// stem. Second red edit: drop the in-flight check in `wait_stem`, and
/// the second offer queues it again behind its own notice.
#[test]
fn a_notice_in_flight_is_not_restemmed_and_its_embargo_is_drawn_at_its_last_window() {
    let mut rng = SplitMix64::new(0xF3);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let subject = tx(1);
    let stem = stem_of(&subject, lane, Some(id(9)));
    let work = z.wait_stem(&stem, 0, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    let first = z
        .stem_observation_deadline()
        .expect("it waits under a timer");
    // The lane takes it: the notice's first window.
    assert_eq!(z.next_waiting(lane).map(|next| next.tx), Some(subject.0));
    z.lane_took(lane, &subject.0, 0);
    assert!(z.in_flight(&subject.0));
    // Its timer comes round while the notice is still going out.
    let work = z.fire_embargoes(first, &mut rng);
    assert!(
        work.stems.is_empty() && work.published.is_empty(),
        "a notice in flight was re-stemmed or fluffed: {work:?}"
    );
    assert_eq!(z.stem_observation_deadline(), None, "and no timer runs");
    // The pool offers it again: it is not queued behind its own notice.
    let work = z.wait_stem(&stem, first + 1, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    assert_eq!(z.waiting_for(lane), 0, "committed, not queued again");
    assert_eq!(z.stem_observation_deadline(), None);
    // The last window is accepted: now the embargo is drawn.
    let sent = first + 20_000;
    z.commit_stem(&stem, sent, &mut rng);
    assert!(!z.in_flight(&subject.0));
    let embargo = z.stem_observation_deadline().expect("drawn at the send");
    assert!(
        embargo > sent,
        "drawn from the last window: {embargo} <= {sent}"
    );
}

/// **A source past its bound takes the fire path, and other sources still
/// wait** (Rick, 2026-12-23). One source has as many stems waiting for a
/// lane as a source may. Its next takes the timer's path at once. A stem
/// of another source, arriving after it, waits its turn. The lane's
/// total is the bound of one source, that many times: what it holds when
/// sources are many.
///
/// Red edit: one bound for the whole queue (in `LaneQueue::admit`, compare
/// the queue's length with the source's bound). The other source's stem then
/// takes the fire path too.
#[test]
fn a_source_past_its_bound_takes_the_fire_path_and_other_sources_still_wait() {
    let mut rng = SplitMix64::new(0xF4);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let bound = z.source_bound(lane);
    assert_eq!(z.lane_total(lane), bound * bound);
    sessions(&mut z, [8, 9], &mut rng);
    let flooding = Some(id(8));
    for n in 0..bound {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, flooding), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    assert_eq!(z.waiting_for(lane), bound);
    let work = z.wait_stem(&stem_of(&numbered(bound), lane, flooding), 5, &mut rng);
    assert_eq!(
        work.stems.len() + work.published.len(),
        1,
        "the source's next takes the fire path at once"
    );
    assert_eq!(z.waiting_for(lane), bound);
    for other in [Some(id(9)), None] {
        let waits = numbered(bound + 1 + usize::from(other.is_none()));
        let work = z.wait_stem(&stem_of(&waits, lane, other), 6, &mut rng);
        assert!(
            work.stems.is_empty() && work.published.is_empty(),
            "another source's stem waits: {other:?}"
        );
    }
    assert_eq!(z.waiting_for(lane), bound + 2);
    // And each is taken in its turn: the flooding source's oldest, then
    // the two others, before the flooding source's second.
    let mut took = Vec::new();
    for _ in 0..4 {
        let next = z.next_waiting(lane).expect("four wait");
        z.lane_took(lane, &next.tx, 0);
        took.push(next.source);
    }
    assert_eq!(took, vec![flooding, Some(id(9)), None, flooding]);
}

/// **The lane's total holds when sources are many.** As many sources as
/// a round can serve, each at its bound, fill the queue. A stem of one
/// more source takes the fire path at once.
///
/// Red edit: drop the total from `LaneQueue::admit`. The queue takes the
/// stem.
#[test]
fn a_queue_at_its_total_takes_no_new_source() {
    let mut rng = SplitMix64::new(0xF5);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let bound = z.source_bound(lane);
    let source = |n: usize| {
        let mut bytes = [0u8; 16];
        bytes[0] = 0x5E;
        bytes[1..3].copy_from_slice(&u16::try_from(n).expect("a source count fits").to_le_bytes());
        Some(ConnectionId::from_bytes(bytes))
    };
    for n in 0..=bound {
        z.on_session_established(
            source(n).expect("a source"),
            PeerDirection::Inbound,
            ConnectorId::Clearnet,
            &mut rng,
        );
    }
    for n in 0..bound * bound {
        let stem = stem_of(&numbered(n), lane, source(n % bound));
        let work = z.wait_stem(&stem, 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    assert_eq!(z.waiting_for(lane), z.lane_total(lane));
    let one_more = stem_of(&numbered(bound * bound), lane, source(bound));
    let work = z.wait_stem(&one_more, 5, &mut rng);
    assert_eq!(work.stems.len() + work.published.len(), 1);
    assert_eq!(z.waiting_for(lane), z.lane_total(lane));
}

/// **A host that reconnects holds one turn for everything it left
/// waiting, not a turn a session** (Rick, 2026-12-23). Four sessions in a
/// row each leave two stems waiting for a lane and close. A fifth closes
/// with a stem still on its way to the queue, which comes to wait after
/// the close. Then a session that is open, and this node, each have one
/// stem. The lane takes the closed sessions' oldest, then the open
/// session's, then this node's: the closed sessions are one source.
///
/// Red edits, either alone: in `Relay::on_connection_close`, do not call
/// `sources_stems_depart` (the second stem taken is then the second
/// closed session's); in `Relay::queued_under`, key a closed session by
/// its id (the second taken is then the stem that came late).
#[test]
fn a_host_that_reconnects_holds_one_turn_for_all_it_left_waiting() {
    let mut rng = SplitMix64::new(0xF8);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let mut n = 0;
    let mut waits = |z: &mut Relay, source: Option<ConnectionId>, rng: &mut SplitMix64| {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, source), 0, rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
        n += 1;
    };
    for session in 20..24 {
        sessions(&mut z, [session], &mut rng);
        waits(&mut z, Some(id(session)), &mut rng);
        waits(&mut z, Some(id(session)), &mut rng);
        z.closes(&id(session));
    }
    sessions(&mut z, [24], &mut rng);
    z.closes(&id(24));
    waits(&mut z, Some(id(24)), &mut rng);
    sessions(&mut z, [9], &mut rng);
    waits(&mut z, Some(id(9)), &mut rng);
    waits(&mut z, None, &mut rng);
    assert_eq!(z.waiting_for(lane), 11);
    let mut took = Vec::new();
    for _ in 0..4 {
        let next = z.next_waiting(lane).expect("eleven wait");
        z.lane_took(lane, &next.tx, 0);
        took.push(next.source);
    }
    assert_eq!(
        took,
        vec![Some(id(20)), Some(id(9)), None, Some(id(20))],
        "one turn a round for every closed session together"
    );
}

/// **The closed sessions' source is bounded as one source.** A session
/// leaves as many stems waiting as a source may, and closes: they all
/// stay. A second leaves three and closes: each of the three takes the
/// fire path at the close. A stem of a third closed session that comes to
/// wait afterwards takes it too.
///
/// Red edit: in `Relay::sources_stems_depart`, queue every stem whatever
/// the source holds. The second close then acts on nothing.
#[test]
fn the_closed_sessions_source_is_bounded_as_one_source() {
    let mut rng = SplitMix64::new(0xF9);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let bound = z.source_bound(lane);
    sessions(&mut z, [20, 21, 22], &mut rng);
    for n in 0..bound {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, Some(id(20))), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    for n in bound..bound + 3 {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, Some(id(21))), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    z.closes(&id(20));
    assert_eq!(
        z.waiting_for(lane),
        bound + 3,
        "the first session's all stay"
    );
    let work = z.on_connection_close(&id(21), 5, &mut rng);
    assert_eq!(
        work.stems.len() + work.published.len(),
        3,
        "each stem past the bound takes the fire path at the close"
    );
    assert_eq!(z.waiting_for(lane), bound);
    z.closes(&id(22));
    let late = stem_of(&numbered(bound + 3), lane, Some(id(22)));
    let work = z.wait_stem(&late, 6, &mut rng);
    assert_eq!(work.stems.len() + work.published.len(), 1);
    assert_eq!(z.waiting_for(lane), bound);
}

/// **An open session's stem is served ahead of what the closed sessions
/// left, by the round.** A closed session left twenty stems waiting. A
/// stem that then arrives on an open session is the second the lane
/// takes, not the twenty-first.
///
/// Red edit: in `LaneQueue::took`, leave the source at the front of the
/// ring. The lane then takes the closed session's second stem.
#[test]
fn an_open_sessions_stem_is_served_ahead_of_what_the_closed_ones_left() {
    let mut rng = SplitMix64::new(0xFA);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    sessions(&mut z, [20, 9], &mut rng);
    for n in 0..20 {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, Some(id(20))), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    z.closes(&id(20));
    let live = numbered(20);
    let work = z.wait_stem(&stem_of(&live, lane, Some(id(9))), 1, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    let first = z.next_waiting(lane).expect("twenty-one wait");
    z.lane_took(lane, &first.tx, 1);
    assert_eq!(first.source, Some(id(20)));
    let second = z.next_waiting(lane).expect("twenty wait");
    assert_eq!(second.tx, live.0, "the open session's, in its turn");
}

/// A stem that already waits for its lane is not queued a second time: a
/// verdict and a failed write can both report the same stem. A second
/// entry would use up its source's bound, and at the bound a stem that
/// already waits would be turned away as a newcomer and take the fire
/// path while it still held its place.
///
/// Red edit: drop the "already waiting" check in `LaneQueue::admit`. The
/// source's count goes one past what it has waiting, and at its bound the
/// stem that waits is fired.
#[test]
fn a_stem_that_already_waits_takes_one_place_in_its_queue() {
    let mut rng = SplitMix64::new(0xF2);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let source = Some(id(9));
    let bound = z.source_bound(lane);
    // The source fills its bound, and its first stem is reported again.
    for n in 0..bound {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, source), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    let work = z.wait_stem(&stem_of(&numbered(0), lane, source), 10, &mut rng);
    assert!(
        work.stems.is_empty() && work.published.is_empty(),
        "a stem that already waits was turned away as a newcomer: {work:?}"
    );
    assert_eq!(
        z.waiting_for(lane),
        bound,
        "one place, however often it waits"
    );
    // The lane takes it once: the source's next is its second stem.
    assert_eq!(
        z.next_waiting(lane).map(|next| next.tx),
        Some(numbered(0).0)
    );
    z.lane_took(lane, &numbered(0).0, 0);
    assert_eq!(
        z.next_waiting(lane).map(|next| next.tx),
        Some(numbered(1).0)
    );
    // And one place came free with it, no more: one newcomer waits, the
    // next is past the bound.
    let work = z.wait_stem(&stem_of(&numbered(bound), lane, source), 20, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    let work = z.wait_stem(&stem_of(&numbered(bound + 1), lane, source), 20, &mut rng);
    assert_eq!(work.stems.len() + work.published.len(), 1);
}

/// **Within one source, first in, first out.** A transaction that
/// arrived while the lane was busy is taken before one of its source's
/// that arrives after the lane has room, and the newcomer joins the end
/// even though the lane is free at that instant: nothing is sent at the
/// door of a lane.
///
/// Red edit: retry on a grid. Give a waiting stem a `due` time in
/// `wait_stem` and have `LaneQueue::next` skip one that is not due: the
/// newcomer, due at once, is then taken first. Or push the newcomer to the
/// front of its source's stems.
#[test]
fn a_sources_stem_that_waited_is_taken_before_its_stem_that_arrives_when_the_lane_has_room() {
    let mut rng = SplitMix64::new(0xF1);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let (in_flight, waited, newcomer) = (tx(1), tx(2), tx(3));
    for (sent, at) in [(&in_flight, 0), (&waited, 10)] {
        let work = z.wait_stem(&stem_of(sent, lane, Some(id(9))), at, &mut rng);
        assert!(work.stems.is_empty());
    }
    // The lane takes the first and is busy with it.
    assert_eq!(z.next_waiting(lane).map(|stem| stem.tx), Some(in_flight.0));
    z.lane_took(lane, &in_flight.0, 10);
    assert_eq!(z.waiting_for(lane), 1);
    // Its last window goes out: the lane has room. A newcomer arrives now.
    z.commit_stem(&stem_of(&in_flight, lane, Some(id(9))), 100, &mut rng);
    let work = z.wait_stem(&stem_of(&newcomer, lane, Some(id(9))), 100, &mut rng);
    assert!(work.stems.is_empty());
    assert_eq!(
        z.next_waiting(lane).map(|stem| stem.tx),
        Some(waited.0),
        "the one that waited goes first"
    );
    z.lane_took(lane, &waited.0, 100);
    assert_eq!(z.next_waiting(lane).map(|stem| stem.tx), Some(newcomer.0));
}

/// The waiting queue's bound is derived, and is each lane's own. It is the
/// windows the carrier can send, at its shortest interval, in the span the
/// costliest shape's embargo on that hop, the carrier's window included,
/// outlasts one time in ten: a stem deeper than that is not reached before
/// its embargo fires, whatever its shape. A full lane takes nothing from the
/// other lane's room, and a transaction leaves its queue when it is sent,
/// fired, seen circulating or dropped by the pool.
///
/// Red edit: one queue for both lanes in `admit_or_fire` (the second lane's
/// newcomer is then turned away); or leave the id queued in `fire`,
/// `disarm` or `release` (the depth assertions).
#[test]
fn the_waiting_queue_bound_is_derived_and_is_each_lanes_own() {
    assert_eq!(
        costliest(),
        EmbargoShape::Spend {
            inputs: 20,
            layers: 7,
            outputs: 2
        },
        "the costliest priced shape"
    );
    let timer = EmbargoTimer::adopted(
        &DandelionParams::for_shape(
            20,
            7,
            transit_ms(ConnectorId::Clearnet).expect("clearnet has an assessed transit"),
            HopCarrier::On,
        )
        .expect("a priced cell"),
    );
    let wait_secs = timer.judge_failed_after_secs(origin_retry_one_in());
    let expected = usize::try_from(
        (u64::from(wait_secs) * 1_000).div_ceil(u64::from(carrier::NOISE_MIN_DELAY_MS)),
    )
    .unwrap();
    assert_eq!(
        super::embargo::lane_bound_for_wait_secs(wait_secs),
        expected
    );
    assert_eq!(super::embargo::lane_bound_for_wait_secs(0), 1, "never zero");

    let mut rng = SplitMix64::new(0xF2);
    let mut z = lane_zone(&[1, 2], &mut rng);
    let (first, second) = (
        z.stem_slots()[0].expect("slot 0"),
        z.stem_slots()[1].expect("slot 1"),
    );
    assert_eq!(z.source_bound(first), expected);
    let filler = |n: usize| {
        let mut bytes = [0x77u8; 32];
        bytes[1..9].copy_from_slice(&(n as u64).to_le_bytes());
        (
            TxId::from_bytes(bytes),
            TxBlob::from(&bytes[..]),
            EmbargoShape::MODAL,
        )
    };
    for n in 0..expected {
        let work = z.wait_stem(&stem_of(&filler(n), first, Some(id(9))), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    assert_eq!(z.waiting_for(first), expected);
    let work = z.wait_stem(&stem_of(&tx(1), second, Some(id(9))), 0, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    assert_eq!(z.waiting_for(second), 1, "the other lane has its own room");

    // Seen circulating, dropped by the pool, and fired: each leaves.
    let circulating = z.record_arrival(&[filler(0).0], Some(id(8)));
    assert_eq!(circulating, vec![filler(0).0]);
    z.release(&filler(1).0);
    assert_eq!(z.waiting_for(first), expected - 2);
    let first_fire = z.stem_observation_deadline().expect("armed");
    // Far enough out that every embargo drawn above has fired.
    let all_fired = first_fire.saturating_add(u64::from(wait_secs) * 100_000);
    let all = z.fire_embargoes(all_fired, &mut rng);
    assert_eq!(z.waiting_for(first), 0, "every fire left its queue");
    assert!(all.stems.len() + all.published.len() >= expected - 2);
}

/// A stem that waits writes no tally and is not counted against its
/// successor: the successor was handed nothing. Its embargo is a clock all
/// the same. And its successor's own copy arriving is someone else's copy,
/// so it disarms: only a peer the transaction was handed to is excluded.
///
/// Red edit: record a waiting stem with `StemWatch::stemmed`. A silence is
/// then tallied against a successor that was sent nothing, which a peer
/// filling the lane can write at will.
#[test]
fn a_stem_that_waits_is_charged_to_nobody() {
    let mut rng = SplitMix64::new(0xF3);
    let mut z = lane_zone(&[1, 2], &mut rng);
    let lane = z.stem_slots()[0].expect("a slot");
    let waits = tx(5);
    let work = z.wait_stem(&stem_of(&waits, lane, Some(id(9))), 0, &mut rng);
    assert!(work.stems.is_empty());
    let fire = z.stem_observation_deadline().expect("armed");
    let fired = z.fire_embargoes(fire, &mut rng);
    assert_eq!(
        fired.stems.len() + fired.published.len(),
        1,
        "the embargo fired"
    );
    assert!(z.stem_tally(&lane).is_none(), "and nobody was charged");

    let again = tx(6);
    let work = z.wait_stem(&stem_of(&again, lane, Some(id(9))), 0, &mut rng);
    assert!(work.stems.is_empty());
    assert_eq!(
        z.record_arrival(&[again.0], Some(lane)),
        vec![again.0],
        "the successor had its own copy: the transaction circulates"
    );
    assert_eq!(z.waiting_for(lane), 0);
}

/// A stem successor that disconnects before its deadline does not strand
/// the transaction it was given. Its observation is released, untallied,
/// and keeps its drawn deadline: the close does not bring the fire
/// forward, so the successor cannot choose its moment. At the deadline the
/// fire re-stems this node's own transaction to its alternate. When that
/// alternate closes too, the fire at its deadline fluffs to the sessions
/// left and publishes. A closed peer is charged no silence.
///
/// Red edits: drop the successor's observations in `StemWatch::forget`
/// (`pending.retain`, as before): no deadline is left, no fire ever comes,
/// and the held transaction is never published — the stressnet lost sends
/// of 2026-12-07. Or set the released deadline to now: the early fire
/// assertion fails.
#[test]
fn a_successor_that_closes_fires_its_embargo_at_its_deadline() {
    let mut rng = SplitMix64::new(0xE7);
    let mut z = stem_zone(&[1, 2, 3], &mut rng);
    let sent = tx(7);
    let successor = originate(&mut z, &sent, &mut rng);
    let alternate = z.alternate_of(&sent.0).expect("two slots: an alternate");
    let deadline = z.stem_observation_deadline().expect("armed");
    assert!(deadline > 0, "the fire is due later");

    z.closes(&successor);
    assert_eq!(
        z.stem_observation_deadline(),
        Some(deadline),
        "released: the drawn deadline stands"
    );
    let early = z.fire_embargoes(deadline - 1, &mut rng);
    assert!(
        early.stems.is_empty() && early.published.is_empty(),
        "the close does not bring the fire forward"
    );
    let first = z.fire_embargoes(deadline, &mut rng);
    assert_eq!(
        first.stems,
        vec![StemWork {
            peer: alternate,
            tx: sent.0,
            blob: TxBlob::clone(&sent.1),
            shape: EmbargoShape::MODAL,
            source: None,
        }],
        "at the deadline the transaction re-stems to the alternate"
    );
    assert!(first.published.is_empty());
    assert!(
        z.stem_snapshot().iter().all(|(peer, _)| *peer != successor),
        "a closed successor is charged nothing"
    );
    z.stem_out(&first.stems[0], deadline);
    z.commit_stem(&first.stems[0], deadline, &mut rng);
    let restem_deadline = z.stem_observation_deadline().expect("re-armed");

    z.closes(&alternate);
    let second = z.fire_embargoes(restem_deadline, &mut rng);
    assert!(second.stems.is_empty(), "the cap is one re-stem");
    assert_eq!(second.published, vec![sent.0], "then it is broadcast");
    let left = [id(1), id(2), id(3)]
        .into_iter()
        .find(|peer| *peer != successor && *peer != alternate)
        .expect("three sessions, two closed");
    assert_eq!(
        z.peer(&left).expect("connected").queued,
        [TxBlob::clone(&sent.1)],
        "fluffed to the session left"
    );
    assert_eq!(z.relay_state_len(), 0, "and nothing is left held");
    assert_eq!(z.stem_observation_deadline(), None);
}

/// The same for a relay position: a relayed stem whose successor closes,
/// with no live alternate, is fluffed to every session but its source at
/// its drawn deadline and published. Red edits: as above.
#[test]
fn a_relayed_stem_whose_successor_closes_is_fluffed_at_its_deadline() {
    let mut rng = SplitMix64::new(0xE8);
    let mut relay = stem_zone(&[1], &mut rng);
    for inbound in [9, 10] {
        relay.on_session_established(
            id(inbound),
            PeerDirection::Inbound,
            ConnectorId::Clearnet,
            &mut rng,
        );
    }
    let forwarded = tx(18);
    let RelayPlan::Stem(successor) =
        relay.plan_relay(Some(id(9)), false, SyncPosition::Synced, &mut rng)
    else {
        panic!("a stem epoch stems");
    };
    relay.record_stem(
        std::slice::from_ref(&forwarded),
        successor,
        Some(id(9)),
        0,
        &mut rng,
    );

    let deadline = relay.stem_observation_deadline().expect("armed");
    relay.closes(&successor);
    let early = relay.fire_embargoes(deadline - 1, &mut rng);
    assert!(
        early.stems.is_empty() && early.published.is_empty(),
        "the close does not bring the fire forward"
    );
    let fired = relay.fire_embargoes(deadline, &mut rng);
    assert!(fired.stems.is_empty(), "no live alternate");
    assert_eq!(fired.published, vec![forwarded.0], "published");
    assert_eq!(
        relay.peer(&id(10)).expect("connected").queued,
        [TxBlob::clone(&forwarded.1)],
        "fluffed to the sessions other than its source"
    );
    assert!(
        relay.peer(&id(9)).expect("connected").queued.is_empty(),
        "not back to its source"
    );
    assert_eq!(relay.relay_state_len(), 0);
}
