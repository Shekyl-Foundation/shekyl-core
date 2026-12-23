// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use super::*;
use crate::{ConnectorId, Driver, Effect, Relay};
use shekyl_draw_rng::SplitMix64;
use shekyl_relay_privacy::params::DandelionParams;
use shekyl_relay_privacy::schedule::PeerDirection;

/// Windows one channel may hold in these tests.
const BUDGET: usize = 32;

fn id(byte: u8) -> ConnectionId {
    let mut bytes = [0u8; 16];
    bytes[0] = byte;
    ConnectionId::from_bytes(bytes)
}

/// A message as these tests queue it: a label, and how many windows it
/// takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Msg {
    label: u8,
    windows: usize,
}

/// One window a session took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Took {
    Dummy,
    /// A window of message `label`, sent under `id`; `last` on its final
    /// one.
    Piece {
        id: u32,
        label: u8,
        last: bool,
    },
}

/// What the sessions saw, shared with the flights so a dropped one can say
/// it was abandoned.
#[derive(Debug, Default)]
struct Seen {
    /// Every window a session took, in order.
    windows: Vec<(ConnectionId, Took)>,
    /// The ids messages were opened under, in order, with their peer.
    opened: Vec<(u32, ConnectionId, u8)>,
    /// The ids of messages dropped unfinished after their first window.
    abandoned: Vec<u32>,
    /// Sessions that take no window.
    refusing: HashSet<ConnectionId>,
    /// Sessions with a message open: a session holds one.
    open: HashSet<ConnectionId>,
}

/// A message open on one session.
#[derive(Debug)]
struct Flight {
    id: u32,
    peer: ConnectionId,
    label: u8,
    left: usize,
    sent: usize,
    seen: Rc<RefCell<Seen>>,
}

impl Drop for Flight {
    fn drop(&mut self) {
        let mut seen = self.seen.borrow_mut();
        seen.open.remove(&self.peer);
        if self.sent > 0 && self.left > 0 {
            seen.abandoned.push(self.id);
        }
    }
}

/// The sessions, as a record.
#[derive(Debug, Default)]
struct Record {
    next_id: u32,
    seen: Rc<RefCell<Seen>>,
}

impl Record {
    fn refuse(&self, peer: ConnectionId) {
        self.seen.borrow_mut().refusing.insert(peer);
    }

    fn accept(&self, peer: ConnectionId) {
        self.seen.borrow_mut().refusing.remove(&peer);
    }

    /// The windows `peer` took, in order.
    fn to(&self, peer: ConnectionId) -> Vec<Took> {
        self.seen
            .borrow()
            .windows
            .iter()
            .filter(|(to, _)| *to == peer)
            .map(|(_, window)| *window)
            .collect()
    }

    /// The pieces of message `label` that `peer` took, as (id, last).
    fn pieces(&self, peer: ConnectionId, label: u8) -> Vec<(u32, bool)> {
        self.to(peer)
            .into_iter()
            .filter_map(|window| match window {
                Took::Piece {
                    id,
                    label: of,
                    last,
                } if of == label => Some((id, last)),
                _ => None,
            })
            .collect()
    }

    fn abandoned(&self) -> Vec<u32> {
        self.seen.borrow().abandoned.clone()
    }
}

impl CarrierLink for Record {
    type Message = Msg;
    type Flight = Flight;

    fn open(&mut self, peer: ConnectionId, message: &Msg) -> Option<Flight> {
        let mut seen = self.seen.borrow_mut();
        if seen.refusing.contains(&peer) || !seen.open.insert(peer) {
            return None;
        }
        self.next_id += 1;
        seen.opened.push((self.next_id, peer, message.label));
        Some(Flight {
            id: self.next_id,
            peer,
            label: message.label,
            left: message.windows,
            sent: 0,
            seen: Rc::clone(&self.seen),
        })
    }

    fn send_next(&mut self, flight: &mut Flight) -> Result<bool, Unsent> {
        let mut seen = self.seen.borrow_mut();
        if seen.refusing.contains(&flight.peer) {
            return Err(Unsent);
        }
        flight.left -= 1;
        flight.sent += 1;
        let last = flight.left == 0;
        seen.windows.push((
            flight.peer,
            Took::Piece {
                id: flight.id,
                label: flight.label,
                last,
            },
        ));
        Ok(last)
    }

    fn send_dummy(&mut self, peer: ConnectionId) -> Result<(), Unsent> {
        let mut seen = self.seen.borrow_mut();
        if seen.refusing.contains(&peer) {
            return Err(Unsent);
        }
        seen.windows.push((peer, Took::Dummy));
        Ok(())
    }
}

type Queues = NoiseQueues<Msg, Flight>;

fn queues(channels: usize) -> Queues {
    NoiseQueues::new(channels, BUDGET).expect("a budget")
}

fn enqueue(queues: &mut Queues, channel: usize, label: u8, windows: usize) -> bool {
    queues.enqueue(
        channel,
        Msg { label, windows },
        windows,
        CarrierToken(u64::from(label)),
    )
}

fn sent(label: u8, peer: ConnectionId) -> CarrierOutcome {
    CarrierOutcome::Sent {
        token: CarrierToken(u64::from(label)),
        peer,
    }
}

fn discarded(label: u8) -> CarrierOutcome {
    CarrierOutcome::Discarded(CarrierToken(u64::from(label)))
}

/// A bound channel sends exactly one window at every tick: a dummy when
/// nothing is queued, the message's next window when one is.
#[test]
fn a_bound_channel_sends_one_window_at_every_tick() {
    let mut q = queues(1);
    let mut link = Record::default();
    q.due(0, Some(id(1)), &mut link);
    assert_eq!(link.to(id(1)), vec![Took::Dummy]);
    assert!(enqueue(&mut q, 0, 7, 2));
    for _ in 0..3 {
        q.due(0, Some(id(1)), &mut link);
    }
    assert_eq!(
        link.to(id(1)),
        vec![
            Took::Dummy,
            Took::Piece {
                id: 1,
                label: 7,
                last: false
            },
            Took::Piece {
                id: 1,
                label: 7,
                last: true
            },
            Took::Dummy,
        ]
    );
}

/// A message is reported sent when its last window goes out, and not
/// before. A dummy resolves nothing.
#[test]
fn a_message_reports_sent_only_when_its_last_window_goes_out() {
    let mut q = queues(1);
    let mut link = Record::default();
    assert!(enqueue(&mut q, 0, 7, 3));
    for _ in 0..2 {
        q.due(0, Some(id(1)), &mut link);
        assert!(q.take_resolved().is_empty(), "a message is not sent yet");
    }
    q.due(0, Some(id(1)), &mut link);
    assert_eq!(q.take_resolved(), vec![sent(7, id(1))]);
    q.due(0, Some(id(1)), &mut link);
    assert!(q.take_resolved().is_empty(), "a dummy resolves nothing");
}

/// The rebind (C.2). A message of the longest run is one window in when
/// its channel's slot names another peer. The peer it started on gets
/// exactly the grace's windows after that, with the rest of the message
/// within them under the id it started with, and then nothing. The new
/// peer gets nothing of the message, and its first window comes at the
/// tick after the grace.
///
/// Red edit: bind to the slot at once in `due` (drop the grace). The old
/// peer then gets no window after the move and the message's remaining
/// windows never reach it.
#[test]
fn a_rebind_takes_effect_after_the_grace_and_the_message_finishes_where_it_started() {
    let (old, new) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    assert!(enqueue(&mut q, 0, 7, LONGEST_RUN));
    q.due(0, Some(old), &mut link);
    let before = link.to(old).len();

    for _ in 0..REBIND_GRACE {
        q.due(0, Some(new), &mut link);
    }
    assert_eq!(
        link.to(old).len() - before,
        REBIND_GRACE,
        "the old peer gets exactly the grace's windows"
    );
    assert!(link.to(new).is_empty(), "nothing to the new peer during it");
    let pieces = link.pieces(old, 7);
    assert_eq!(pieces.len(), LONGEST_RUN, "the message is whole there");
    assert!(pieces.iter().all(|(id, _)| *id == 1), "under one id");
    assert_eq!(pieces.last(), Some(&(1, true)));
    assert_eq!(q.take_resolved(), vec![sent(7, old)]);
    assert!(link.abandoned().is_empty());

    for _ in 0..3 {
        q.due(0, Some(new), &mut link);
    }
    assert_eq!(
        link.to(old).len() - before,
        REBIND_GRACE,
        "and then nothing"
    );
    assert_eq!(link.to(new), vec![Took::Dummy; 3]);
    assert!(
        link.pieces(new, 7).is_empty(),
        "the new peer gets none of it"
    );
}

/// The grace is the same number of windows when nothing is in flight: how
/// long the old peer keeps its windows says nothing about whether a
/// message was open.
///
/// Red edit: start the grace only when a flight is open (rebind at once
/// when idle). The old peer then gets no window after the move.
#[test]
fn an_idle_channel_takes_the_same_grace() {
    let (old, new) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    q.due(0, Some(old), &mut link);
    for _ in 0..REBIND_GRACE + 2 {
        q.due(0, Some(new), &mut link);
    }
    assert_eq!(link.to(old), vec![Took::Dummy; 1 + REBIND_GRACE]);
    assert_eq!(link.to(new), vec![Took::Dummy; 2]);
}

/// No message starts during a grace: one queued before it, or during it,
/// waits for the new binding and goes whole to the new peer.
///
/// Red edit: let `window` start a message during the grace. The message
/// then opens on the old peer.
#[test]
fn no_message_starts_during_the_grace() {
    let (old, new) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    q.due(0, Some(old), &mut link);
    assert!(enqueue(&mut q, 0, 7, 2));
    q.due(0, Some(new), &mut link);
    assert!(enqueue(&mut q, 0, 8, 1));
    for _ in 1..REBIND_GRACE {
        q.due(0, Some(new), &mut link);
    }
    assert_eq!(
        link.to(old),
        vec![Took::Dummy; 1 + REBIND_GRACE],
        "dummies fill the grace"
    );
    assert!(q.take_resolved().is_empty());
    for _ in 0..3 {
        q.due(0, Some(new), &mut link);
    }
    assert_eq!(link.pieces(new, 7), vec![(1, false), (1, true)]);
    assert_eq!(link.pieces(new, 8), vec![(2, true)]);
    assert_eq!(q.take_resolved(), vec![sent(7, new), sent(8, new)]);
}

/// A slot that names no peer takes the same grace: the message in flight
/// finishes on its session, the peer gets the grace's windows, and what
/// was queued behind it is discarded, each reported.
///
/// Red edit: discard and unbind at once in `due` when the slot names no
/// peer. The message in flight is then abandoned on its session.
#[test]
fn a_slot_with_no_peer_takes_the_same_grace() {
    let old = id(1);
    let mut q = queues(1);
    let mut link = Record::default();
    assert!(enqueue(&mut q, 0, 7, 3));
    assert!(enqueue(&mut q, 0, 8, 1));
    q.due(0, Some(old), &mut link);
    let before = link.to(old).len();
    for _ in 0..REBIND_GRACE - 1 {
        q.due(0, None, &mut link);
    }
    assert_eq!(
        q.take_resolved(),
        vec![sent(7, old)],
        "the message in flight finished, and nothing is discarded yet"
    );
    q.due(0, None, &mut link);
    assert_eq!(link.to(old).len() - before, REBIND_GRACE);
    assert_eq!(q.take_resolved(), vec![discarded(8)]);
    assert!(link.pieces(old, 8).is_empty(), "it never started");
    assert!(link.abandoned().is_empty());
    q.due(0, None, &mut link);
    assert_eq!(link.to(old).len() - before, REBIND_GRACE, "then nothing");
}

/// A window the session refused is offered again at the next tick, under
/// the same id: the message resumes and does not restart.
///
/// Red edit: drop the flight in `window` when `send_next` is refused. The
/// message then opens again under a second id.
#[test]
fn a_refused_window_is_offered_again_under_the_same_id() {
    let peer = id(1);
    let mut q = queues(1);
    let mut link = Record::default();
    assert!(enqueue(&mut q, 0, 7, 3));
    q.due(0, Some(peer), &mut link);
    link.refuse(peer);
    q.due(0, Some(peer), &mut link);
    q.due(0, Some(peer), &mut link);
    assert_eq!(link.pieces(peer, 7), vec![(1, false)], "nothing moved");
    link.accept(peer);
    q.due(0, Some(peer), &mut link);
    q.due(0, Some(peer), &mut link);
    assert_eq!(
        link.pieces(peer, 7),
        vec![(1, false), (1, false), (1, true)]
    );
    assert_eq!(link.seen.borrow().opened.len(), 1, "opened once");
    assert_eq!(q.take_resolved(), vec![sent(7, peer)]);
}

/// A message whose session is gone restarts on the channel's next peer,
/// from its first window, under a new id. No grace runs for a session that
/// is not there.
///
/// Red edit: keep the binding in `closed`. The channel then spends a grace
/// on the closed session before it takes the new peer.
#[test]
fn a_message_whose_session_is_gone_restarts_on_the_next_peer_under_a_new_id() {
    let (gone, next) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    assert!(enqueue(&mut q, 0, 7, 3));
    q.due(0, Some(gone), &mut link);
    q.closed(gone);
    assert!(q.take_resolved().is_empty(), "it is not discarded");
    for _ in 0..3 {
        q.due(0, Some(next), &mut link);
    }
    assert_eq!(link.to(gone).len(), 1, "nothing more to the closed session");
    assert_eq!(
        link.pieces(next, 7),
        vec![(2, false), (2, false), (2, true)],
        "whole, from its first window, under a new id"
    );
    assert_eq!(q.take_resolved(), vec![sent(7, next)]);
}

/// The grace counts scheduled ticks, not sends. A session that refuses
/// every window of its grace still loses the channel after the grace's
/// ticks, and the message it left unfinished is abandoned there and
/// restarts on the new peer under a new id.
///
/// Red edit: count the grace down only when a window was sent. The channel
/// then never leaves a session that takes nothing.
#[test]
fn the_grace_counts_scheduled_ticks_not_sends() {
    let (old, new) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    assert!(enqueue(&mut q, 0, 7, 2));
    q.due(0, Some(old), &mut link);
    link.refuse(old);
    for _ in 0..REBIND_GRACE {
        q.due(0, Some(new), &mut link);
    }
    assert_eq!(link.to(old).len(), 1, "it took nothing during its grace");
    assert_eq!(link.abandoned(), vec![1], "unfinished when the grace ended");
    q.due(0, Some(new), &mut link);
    q.due(0, Some(new), &mut link);
    assert_eq!(link.pieces(new, 7), vec![(2, false), (2, true)]);
    assert_eq!(q.take_resolved(), vec![sent(7, new)]);
}

/// A slot that moves again during a grace starts no second grace: when the
/// one grace is over the channel takes whatever the slot names then.
///
/// Red edit: restart the grace whenever the slot differs from the last one
/// seen. Under churn the old peer then keeps the channel.
#[test]
fn a_slot_that_moves_again_during_the_grace_starts_no_second_grace() {
    let (old, second, third) = (id(1), id(2), id(3));
    let mut q = queues(1);
    let mut link = Record::default();
    q.due(0, Some(old), &mut link);
    for tick in 0..REBIND_GRACE {
        let slot = if tick < 3 { second } else { third };
        q.due(0, Some(slot), &mut link);
    }
    q.due(0, Some(third), &mut link);
    assert_eq!(link.to(old).len(), 1 + REBIND_GRACE);
    assert!(link.to(second).is_empty());
    assert_eq!(link.to(third), vec![Took::Dummy]);
}

/// A slot that names the old peer again before the grace is over changes
/// nothing an observer of that peer sees: it gets a window at every tick,
/// through the grace and after it.
#[test]
fn a_slot_that_returns_during_the_grace_leaves_no_gap() {
    let (old, other) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    q.due(0, Some(old), &mut link);
    q.due(0, Some(other), &mut link);
    for _ in 0..REBIND_GRACE + 2 {
        q.due(0, Some(old), &mut link);
    }
    assert_eq!(link.to(old).len(), 1 + 1 + REBIND_GRACE + 2);
    assert!(link.to(other).is_empty());
}

/// A completion names the peer the message went to, which during a grace
/// is not the peer the slot names.
#[test]
fn a_completion_names_the_peer_the_message_went_to() {
    let (old, new) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    assert!(enqueue(&mut q, 0, 7, 2));
    q.due(0, Some(old), &mut link);
    q.due(0, Some(new), &mut link);
    assert_eq!(q.take_resolved(), vec![sent(7, old)]);
}

/// A session that already holds an unfinished stem notice does not take a
/// second: the channel sends a dummy and offers the message again at its
/// next tick.
#[test]
fn a_session_with_a_message_open_takes_the_next_one_when_it_is_finished() {
    let peer = id(1);
    let mut q = queues(2);
    let mut link = Record::default();
    assert!(enqueue(&mut q, 0, 7, 2));
    assert!(enqueue(&mut q, 1, 8, 1));
    q.due(0, Some(peer), &mut link);
    q.due(1, Some(peer), &mut link);
    assert_eq!(
        link.to(peer),
        vec![
            Took::Piece {
                id: 1,
                label: 7,
                last: false
            },
            Took::Dummy
        ]
    );
    q.due(0, Some(peer), &mut link);
    q.due(1, Some(peer), &mut link);
    assert_eq!(link.pieces(peer, 8), vec![(2, true)]);
}

/// A channel with no peer whose slot names none discards what it holds,
/// and reports each message: nothing is coming to carry them.
///
/// Red edit: drop the discard in `due`. The tokens are then never
/// resolved, and their transactions are neither held nor fluffed.
#[test]
fn a_channel_with_no_peer_reports_every_message_it_discards() {
    let mut q = queues(2);
    let mut link = Record::default();
    assert!(enqueue(&mut q, 0, 7, 2));
    assert!(enqueue(&mut q, 0, 8, 1));
    assert!(enqueue(&mut q, 1, 9, 1));
    q.due(0, None, &mut link);
    assert_eq!(q.take_resolved(), vec![discarded(7), discarded(8)]);
    assert!(q.take_resolved().is_empty(), "delivered once");
    assert!(link.seen.borrow().windows.is_empty(), "nothing was sent");
    q.due(1, Some(id(1)), &mut link);
    assert_eq!(
        q.take_resolved(),
        vec![sent(9, id(1))],
        "channel 1 is its own"
    );
}

/// `enqueue` refuses a message of no windows, one over the longest run,
/// and a channel that does not exist.
///
/// The run bound is what the grace and the zone's epoch check are sized
/// for: a longer message could not finish within its grace.
///
/// Red edit: drop the run bound in `enqueue`.
#[test]
fn enqueue_refuses_a_message_over_the_longest_run() {
    let mut q = queues(1);
    assert!(!enqueue(&mut q, 0, 1, 0), "no windows");
    assert!(!enqueue(&mut q, 0, 2, LONGEST_RUN + 1), "over the run");
    assert!(!enqueue(&mut q, 1, 3, 1), "no such channel");
    assert!(enqueue(&mut q, 0, 4, LONGEST_RUN), "the longest run fits");
}

/// The channel has a budget, and the drain rate is why: a channel emits
/// one window a tick whatever is queued, so input faster than the cadence
/// would grow the queue, and the caller's token map behind it, without
/// bound. The budget is each channel's own.
///
/// Red edit: drop the budget arm from `enqueue`.
#[test]
fn a_channel_refuses_more_than_its_window_budget() {
    const SMALL: usize = 4;
    let mut q: Queues = NoiseQueues::new(2, SMALL).expect("queues");
    assert_eq!(q.window_budget(), SMALL);
    assert!(enqueue(&mut q, 0, 1, 3), "3 of 4 windows fits");
    assert!(enqueue(&mut q, 0, 2, 1), "the 4th window fits");
    assert!(!enqueue(&mut q, 0, 3, 1), "the 5th is over the budget");
    assert!(enqueue(&mut q, 1, 4, 4), "channel 1 has its own budget");
}

/// A budget of zero is refused at construction: a queue that can accept
/// nothing is not a carrier.
#[test]
fn a_zero_window_budget_is_refused() {
    assert!(Queues::new(2, 0).is_none());
}

/// The carrier's longest run is eight windows of 20,480 bytes, and the
/// grace is that run. The figures are derived (`LONGEST_RUN` from the stem
/// notice's cap by the link layer's cutting rule, and const-asserted
/// against the zone's `carrier::MAX_FRAGMENTS`); this pins what they come
/// to, so a change to the cap or the window is seen here.
#[test]
fn the_longest_run_and_the_grace_are_eight_windows() {
    assert_eq!(WINDOW.bytes(), 20_480);
    assert_eq!(LONGEST_RUN, 8);
    assert_eq!(REBIND_GRACE, LONGEST_RUN);
    assert_eq!(NOISE_EPOCH_WINDOWS, 16);
}

/// Drive the scheduler into `queues` and collect the carrier's cadence:
/// when each channel's tick came, and whether its slot named a peer.
///
/// The tick is part of the observation: the schedule's randomness lives in
/// timing, not in channel order.
fn noise_cadence(seed: u64, polls: usize, queues: &mut Queues) -> Vec<(u64, usize, bool)> {
    let mut rng = SplitMix64::new(seed);
    let zone = Relay::new(
        DandelionParams::inherited(),
        2,
        true,
        // Noise on, or there are no deadlines and this is vacuous.
        &[ConnectorId::Clearnet],
        0,
        &mut rng,
    )
    .unwrap();
    assert_eq!(
        queues.channels(),
        zone.stem_width(),
        "the queue under test is the width of the schedule"
    );
    let mut driver = Driver::new(zone);
    for peer in [id(1), id(2), id(3), id(4)] {
        driver.zone_mut().on_session_established(
            peer,
            PeerDirection::Outbound,
            ConnectorId::Clearnet,
            &mut rng,
        );
    }
    let mut link = Record::default();
    let mut out = Vec::new();
    let mut now = 0u64;
    for _ in 0..polls {
        now += 1_000;
        for effect in driver.poll(now, &mut rng) {
            match effect {
                Effect::NoiseSend { channel, peer } => {
                    queues.due(channel, Some(peer), &mut link);
                    out.push((now, channel, true));
                }
                Effect::NoiseUnbind { channel } => {
                    queues.due(channel, None, &mut link);
                    out.push((now, channel, false));
                }
                Effect::Fluff { .. } | Effect::Stem { .. } | Effect::Published { .. } => {}
            }
        }
    }
    out
}

/// **CV-4 (§20.2): the carrier's cadence must not depend on queue depth.**
///
/// The same schedule is driven into an empty queue and a full one, and the
/// ticks compare equal. `Driver::poll` takes no queue, which is the
/// invariant; this goes red the moment anything the schedule reads
/// branches on what a queue holds.
#[test]
fn cv4_the_cadence_does_not_depend_on_queue_depth() {
    const POLLS: usize = 40;
    const SEED: u64 = 0x0C04_0001;

    let mut empty = queues(2);
    let mut full = queues(2);
    let mut label = 0u8;
    while enqueue(&mut full, 0, label, 4) && enqueue(&mut full, 1, label, 4) {
        label += 1;
    }
    assert!(label > 0, "the full queue holds real traffic");

    let with_empty = noise_cadence(SEED, POLLS, &mut empty);
    let with_full = noise_cadence(SEED, POLLS, &mut full);

    assert!(!with_empty.is_empty(), "no ticks: the cadence is vacuous");
    assert!(
        !full.take_resolved().is_empty(),
        "the full queue sent real messages on those ticks"
    );
    assert!(empty.take_resolved().is_empty());
    assert_eq!(
        with_empty, with_full,
        "the cadence differs between an empty and a full queue: the schedule \
         has gained a queue-shaped input, which is CV-4's leak (§20.2)"
    );
}

/// Negative control: the comparison can fail.
#[test]
fn cv4_the_comparison_can_distinguish_cadences() {
    let mut qa = queues(2);
    let mut qb = queues(2);
    let a = noise_cadence(0xA1, 40, &mut qa);
    let b = noise_cadence(0xB2, 40, &mut qb);
    assert!(!a.is_empty() && !b.is_empty());
    assert_ne!(
        a, b,
        "two independently seeded cadences compared equal: the collector is \
         not observing the schedule"
    );
}
