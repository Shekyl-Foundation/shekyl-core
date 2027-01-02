// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};

use super::*;
use crate::{ConnectorId, Driver, Effect, Relay};
use shekyl_draw_rng::SplitMix64;
use shekyl_relay_privacy::params::DandelionParams;
use shekyl_relay_privacy::schedule::PeerDirection;

fn id(byte: u8) -> ConnectionId {
    let mut bytes = [0u8; 16];
    bytes[0] = byte;
    ConnectionId::from_bytes(bytes)
}

/// A message as these tests have it wait: a label, and how many windows
/// it takes.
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

/// The session's verdict on a message, as the double gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Its last window went out on `peer`'s session.
    Finished { label: u8, peer: ConnectionId },
    /// It was given up before its last window.
    NotSent { label: u8 },
}

/// What the sessions saw.
#[derive(Debug, Default)]
struct Seen {
    /// Every window a session took, in order.
    windows: Vec<(ConnectionId, Took)>,
    /// The ids messages were opened under, in order, with their peer.
    opened: Vec<(u32, ConnectionId, u8)>,
    /// The ids of messages given up unfinished after their first window.
    abandoned: Vec<u32>,
    /// Sessions whose window is not back.
    refusing: HashSet<ConnectionId>,
    /// Sessions with a message open: a session holds one.
    open: HashSet<ConnectionId>,
    /// How often a lane asked for a message for a session that had one
    /// open. The session would refuse; a lane never asks.
    asked_while_open: usize,
    /// Verdicts given and not yet read, with the token each names.
    verdicts: Vec<(CarrierToken, Verdict)>,
    /// Every verdict given, in order.
    given: Vec<Verdict>,
}

/// What a session holds of one message.
#[derive(Debug)]
struct Carrying {
    id: u32,
    peer: ConnectionId,
    label: u8,
    left: usize,
    sent: usize,
}

/// A message handed to one session: the lane's handle on it.
#[derive(Debug)]
struct Flight {
    id: u32,
}

/// The sessions and the stems waiting for each, as a record. The waiting
/// lists stand for the zone's: a lane takes the oldest for its peer. A
/// session gives its verdict as the real one does: "finished" when the
/// last window goes out, "not sent" when the message is given up first.
#[derive(Debug, Default)]
struct Record {
    next_id: u32,
    waiting: HashMap<ConnectionId, VecDeque<Msg>>,
    carrying: HashMap<u32, Carrying>,
    seen: RefCell<Seen>,
}

impl Record {
    /// Message `label`, of `windows` windows, waits for `peer`.
    fn wait(&mut self, peer: ConnectionId, label: u8, windows: usize) {
        self.waiting
            .entry(peer)
            .or_default()
            .push_back(Msg { label, windows });
    }

    /// The labels still waiting for `peer`, oldest first.
    fn waiting_for(&self, peer: ConnectionId) -> Vec<u8> {
        self.waiting
            .get(&peer)
            .map(|queue| queue.iter().map(|message| message.label).collect())
            .unwrap_or_default()
    }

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

    /// Every verdict the sessions gave, in order.
    fn given(&self) -> Vec<Verdict> {
        self.seen.borrow().given.clone()
    }

    /// The session `peer` is gone: what it held of a message ends with it.
    fn close(&mut self, peer: ConnectionId) {
        self.carrying.retain(|_, carrying| carrying.peer != peer);
        self.seen.borrow_mut().open.remove(&peer);
    }

    fn give(&mut self, id: u32, verdict: Verdict) {
        let mut seen = self.seen.borrow_mut();
        seen.verdicts.push((CarrierToken(u64::from(id)), verdict));
        seen.given.push(verdict);
    }
}

impl CarrierLink for Record {
    type Flight = Flight;

    fn open(&mut self, peer: ConnectionId) -> Option<(Flight, CarrierToken)> {
        let message = *self.waiting.get(&peer)?.front()?;
        let mut seen = self.seen.borrow_mut();
        if seen.open.contains(&peer) {
            seen.asked_while_open += 1;
            return None;
        }
        if seen.refusing.contains(&peer) {
            return None;
        }
        seen.open.insert(peer);
        self.waiting.get_mut(&peer)?.pop_front();
        self.next_id += 1;
        let id = self.next_id;
        seen.opened.push((id, peer, message.label));
        self.carrying.insert(
            id,
            Carrying {
                id,
                peer,
                label: message.label,
                left: message.windows,
                sent: 0,
            },
        );
        Some((Flight { id }, CarrierToken(u64::from(id))))
    }

    fn send_next(&mut self, peer: ConnectionId, flight: &Flight) -> Result<(), Unsent> {
        if self.seen.borrow().refusing.contains(&peer) {
            return Err(Unsent);
        }
        let Some(carrying) = self.carrying.get_mut(&flight.id) else {
            // Its last cell was cut: the window is dummies.
            self.seen.borrow_mut().windows.push((peer, Took::Dummy));
            return Ok(());
        };
        assert_eq!(carrying.peer, peer, "a flight's windows go to its session");
        carrying.left -= 1;
        carrying.sent += 1;
        let last = carrying.left == 0;
        let piece = Took::Piece {
            id: carrying.id,
            label: carrying.label,
            last,
        };
        let label = carrying.label;
        self.seen.borrow_mut().windows.push((peer, piece));
        if last {
            self.carrying.remove(&flight.id);
            self.seen.borrow_mut().open.remove(&peer);
            self.give(flight.id, Verdict::Finished { label, peer });
        }
        Ok(())
    }

    fn send_dummy(&mut self, peer: ConnectionId) -> Result<(), Unsent> {
        let mut seen = self.seen.borrow_mut();
        if seen.refusing.contains(&peer) {
            return Err(Unsent);
        }
        seen.windows.push((peer, Took::Dummy));
        Ok(())
    }

    fn give_up(&mut self, flight: Flight) {
        // A message whose last window went out has its verdict already:
        // the give-up answers nothing.
        let Some(carrying) = self.carrying.remove(&flight.id) else {
            return;
        };
        {
            let mut seen = self.seen.borrow_mut();
            seen.open.remove(&carrying.peer);
            if carrying.sent > 0 {
                seen.abandoned.push(carrying.id);
            }
        }
        self.give(
            flight.id,
            Verdict::NotSent {
                label: carrying.label,
            },
        );
    }
}

type Queues = NoiseQueues<Flight>;

fn queues(channels: usize) -> Queues {
    NoiseQueues::new(channels)
}

/// One scheduled tick of `channel`, then the session's verdicts reach the
/// lanes, as the owner hands them on between ticks.
fn tick(q: &mut Queues, channel: usize, slot: Option<ConnectionId>, link: &mut Record) {
    q.due(channel, slot, link);
    let verdicts = std::mem::take(&mut link.seen.borrow_mut().verdicts);
    for (token, _) in verdicts {
        q.settled(token);
    }
}

fn sent(label: u8, peer: ConnectionId) -> Verdict {
    Verdict::Finished { label, peer }
}

fn not_sent(label: u8) -> Verdict {
    Verdict::NotSent { label }
}

fn piece(id: u32, label: u8, last: bool) -> Took {
    Took::Piece { id, label, last }
}

/// A bound channel sends exactly one window at every tick: a dummy when
/// nothing waits for its peer, the message's next window when one does.
#[test]
fn a_bound_channel_sends_one_window_at_every_tick() {
    let mut q = queues(1);
    let mut link = Record::default();
    tick(&mut q, 0, Some(id(1)), &mut link);
    assert_eq!(link.to(id(1)), vec![Took::Dummy]);
    link.wait(id(1), 7, 2);
    for _ in 0..3 {
        tick(&mut q, 0, Some(id(1)), &mut link);
    }
    assert_eq!(
        link.to(id(1)),
        vec![
            Took::Dummy,
            piece(1, 7, false),
            piece(1, 7, true),
            Took::Dummy,
        ]
    );
}

/// A lane holds its message until the session's verdict, and no longer:
/// a message the session has not yet finished keeps the lane, and the
/// lane is free at the tick after the verdict. Windows spent on a message
/// whose last cell is cut are dummies.
///
/// Red edit: make `settled` free nothing. The lane then keeps the finished
/// message and never opens the next.
#[test]
fn a_lane_is_freed_by_the_sessions_verdict_and_not_before() {
    let peer = id(1);
    let mut q = queues(1);
    let mut link = Record::default();
    link.wait(peer, 7, 3);
    link.wait(peer, 8, 1);
    for _ in 0..2 {
        tick(&mut q, 0, Some(peer), &mut link);
        assert!(link.given().is_empty(), "a message is not finished yet");
    }
    // The last window and the verdict: the lane does not wait on a lost
    // one, but here the double's session answers before the next tick.
    q.due(0, Some(peer), &mut link);
    q.due(0, Some(peer), &mut link);
    assert_eq!(link.given(), vec![sent(7, peer)]);
    assert_eq!(
        link.to(peer).last(),
        Some(&Took::Dummy),
        "a finished message held by its lane sends dummies"
    );
    assert_eq!(link.waiting_for(peer), vec![8], "the lane is still held");
    let verdicts = std::mem::take(&mut link.seen.borrow_mut().verdicts);
    for (token, _) in verdicts {
        assert!(q.settled(token), "the lane held the message");
    }
    tick(&mut q, 0, Some(peer), &mut link);
    assert_eq!(
        link.pieces(peer, 8),
        vec![(2, true)],
        "freed, it opens the next"
    );
}

/// A lane holds one message: the one in flight. The next one waiting for
/// its peer is taken only when that is finished, the oldest first, and
/// until then it is still waiting where the zone can act on it.
///
/// Red edit: let `window` ask its link for a message while a flight is
/// set. The session would refuse the second, so the count of such asks is
/// what shows it.
#[test]
fn a_lane_takes_the_next_message_only_when_its_flight_is_finished() {
    let peer = id(1);
    let mut q = queues(1);
    let mut link = Record::default();
    link.wait(peer, 7, 2);
    link.wait(peer, 8, 1);
    link.wait(peer, 9, 1);
    tick(&mut q, 0, Some(peer), &mut link);
    assert_eq!(link.waiting_for(peer), vec![8, 9], "one message taken");
    tick(&mut q, 0, Some(peer), &mut link);
    assert_eq!(link.waiting_for(peer), vec![8, 9], "still one");
    assert_eq!(
        link.seen.borrow().asked_while_open,
        0,
        "a lane with a flight asks for nothing"
    );
    tick(&mut q, 0, Some(peer), &mut link);
    tick(&mut q, 0, Some(peer), &mut link);
    assert_eq!(
        link.to(peer),
        vec![
            piece(1, 7, false),
            piece(1, 7, true),
            piece(2, 8, true),
            piece(3, 9, true),
        ],
        "in the order they waited"
    );
    assert_eq!(
        link.given(),
        vec![sent(7, peer), sent(8, peer), sent(9, peer)]
    );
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
    link.wait(old, 7, LONGEST_RUN);
    tick(&mut q, 0, Some(old), &mut link);
    let before = link.to(old).len();

    for _ in 0..REBIND_GRACE {
        tick(&mut q, 0, Some(new), &mut link);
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
    assert_eq!(link.given(), vec![sent(7, old)]);
    assert!(link.abandoned().is_empty());

    for _ in 0..3 {
        tick(&mut q, 0, Some(new), &mut link);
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
    tick(&mut q, 0, Some(old), &mut link);
    for _ in 0..REBIND_GRACE + 2 {
        tick(&mut q, 0, Some(new), &mut link);
    }
    assert_eq!(link.to(old), vec![Took::Dummy; 1 + REBIND_GRACE]);
    assert_eq!(link.to(new), vec![Took::Dummy; 2]);
}

/// No message starts during a grace: one waiting for the old peer stays
/// waiting, and one waiting for the new peer starts at the first tick
/// after the grace and goes whole to it.
///
/// Red edit: let `window` start a message during the grace. The message
/// waiting for the old peer then opens on it.
#[test]
fn no_message_starts_during_the_grace() {
    let (old, new) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    tick(&mut q, 0, Some(old), &mut link);
    link.wait(old, 6, 1);
    link.wait(new, 7, 2);
    tick(&mut q, 0, Some(new), &mut link);
    link.wait(new, 8, 1);
    for _ in 1..REBIND_GRACE {
        tick(&mut q, 0, Some(new), &mut link);
    }
    assert_eq!(
        link.to(old),
        vec![Took::Dummy; 1 + REBIND_GRACE],
        "dummies fill the grace"
    );
    assert_eq!(link.waiting_for(old), vec![6], "it never started");
    assert!(link.given().is_empty());
    for _ in 0..3 {
        tick(&mut q, 0, Some(new), &mut link);
    }
    assert_eq!(link.pieces(new, 7), vec![(1, false), (1, true)]);
    assert_eq!(link.pieces(new, 8), vec![(2, true)]);
    assert_eq!(link.given(), vec![sent(7, new), sent(8, new)]);
}

/// A slot that names no peer takes the same grace: the message in flight
/// finishes on its session, the peer gets the grace's windows, and then
/// the channel sends nothing.
///
/// Red edit: unbind at once in `due` when the slot names no peer. The
/// message in flight is then abandoned on its session.
#[test]
fn a_slot_with_no_peer_takes_the_same_grace() {
    let old = id(1);
    let mut q = queues(1);
    let mut link = Record::default();
    link.wait(old, 7, 3);
    link.wait(old, 8, 1);
    tick(&mut q, 0, Some(old), &mut link);
    let before = link.to(old).len();
    for _ in 0..REBIND_GRACE {
        tick(&mut q, 0, None, &mut link);
    }
    assert_eq!(link.to(old).len() - before, REBIND_GRACE);
    assert_eq!(
        link.given(),
        vec![sent(7, old)],
        "the message in flight finished"
    );
    assert_eq!(link.waiting_for(old), vec![8], "the next never started");
    assert!(link.abandoned().is_empty());
    tick(&mut q, 0, None, &mut link);
    assert_eq!(link.to(old).len() - before, REBIND_GRACE, "then nothing");
}

/// A window the session refused is offered again at the next tick, under
/// the same id: the message resumes and does not restart.
///
/// Red edit: drop the flight in `window` when `send_next` is refused. The
/// message is then lost to the lane, and the next one opens in its place.
#[test]
fn a_refused_window_is_offered_again_under_the_same_id() {
    let peer = id(1);
    let mut q = queues(1);
    let mut link = Record::default();
    link.wait(peer, 7, 3);
    tick(&mut q, 0, Some(peer), &mut link);
    link.refuse(peer);
    tick(&mut q, 0, Some(peer), &mut link);
    tick(&mut q, 0, Some(peer), &mut link);
    assert_eq!(link.pieces(peer, 7), vec![(1, false)], "nothing moved");
    link.accept(peer);
    tick(&mut q, 0, Some(peer), &mut link);
    tick(&mut q, 0, Some(peer), &mut link);
    assert_eq!(
        link.pieces(peer, 7),
        vec![(1, false), (1, false), (1, true)]
    );
    assert_eq!(link.seen.borrow().opened.len(), 1, "opened once");
    assert_eq!(link.given(), vec![sent(7, peer)]);
}

/// A session that takes no window does not lose what waits for it: the
/// lane opens nothing there, and the stem is still waiting, where its
/// embargo can act on it.
///
/// Red edit: have a lane that was given nothing by `open` stop asking for
/// that peer (latch the refusal in `window`). The message is then never
/// sent when the session takes windows again.
#[test]
fn a_session_that_refuses_the_open_leaves_the_message_waiting() {
    let peer = id(1);
    let mut q = queues(1);
    let mut link = Record::default();
    link.refuse(peer);
    link.wait(peer, 7, 1);
    for _ in 0..3 {
        tick(&mut q, 0, Some(peer), &mut link);
    }
    assert_eq!(link.waiting_for(peer), vec![7]);
    assert!(link.given().is_empty());
    link.accept(peer);
    tick(&mut q, 0, Some(peer), &mut link);
    assert_eq!(link.given(), vec![sent(7, peer)]);
}

/// A closed session frees its lane at once, and the lane says nothing of
/// the message it held there: the session's end is the owner's to hear,
/// and no window or give-up goes to a session that is not there. No grace
/// runs for it either: the channel takes its slot's peer at the next tick.
///
/// Red edit: keep the binding in `closed`. The channel then spends a grace
/// on the closed session before it takes the new peer.
#[test]
fn a_closed_session_frees_its_lane_at_once() {
    let (gone, next) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    link.wait(gone, 7, 3);
    tick(&mut q, 0, Some(gone), &mut link);
    link.close(gone);
    q.closed(gone);
    assert!(link.given().is_empty(), "the lane gave no verdict");
    tick(&mut q, 0, Some(next), &mut link);
    assert_eq!(link.to(gone).len(), 1, "nothing more to the closed session");
    assert_eq!(link.to(next), vec![Took::Dummy], "the new peer at once");
    assert!(
        link.pieces(next, 7).is_empty(),
        "the lane does not pick a successor for it"
    );
    assert!(link.given().is_empty(), "and gave nothing up");
}

/// The grace counts scheduled ticks, not sends. A session that refuses
/// every window of its grace still loses the channel after the grace's
/// ticks, and the message it left unfinished is abandoned there and
/// reported not sent.
///
/// Red edit: count the grace down only when a window was sent. The channel
/// then never leaves a session that takes nothing.
#[test]
fn the_grace_counts_scheduled_ticks_not_sends() {
    let (old, new) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    link.wait(old, 7, 2);
    tick(&mut q, 0, Some(old), &mut link);
    link.refuse(old);
    for _ in 0..REBIND_GRACE {
        tick(&mut q, 0, Some(new), &mut link);
    }
    assert_eq!(link.to(old).len(), 1, "it took nothing during its grace");
    assert_eq!(link.abandoned(), vec![1], "unfinished when the grace ended");
    assert_eq!(link.given(), vec![not_sent(7)]);
    tick(&mut q, 0, Some(new), &mut link);
    assert_eq!(link.to(new), vec![Took::Dummy]);
}

/// The case `LO-5` names: a stem whose last window is the grace's last
/// window. The tick sends that window and ends the grace in one step, and
/// the lane gives the stem up after the window, so the session's verdict
/// is "finished" on the peer it started on. The lane never judges it not
/// sent, and nothing of it goes to the slot's new peer.
///
/// Red edit: in `due`, release before the window on the grace's last tick.
/// The last window is then never sent and the session says "not sent".
#[test]
fn a_stem_whose_last_window_is_the_graces_last_is_finished_where_it_started() {
    let (old, new) = (id(1), id(2));
    let mut q = queues(1);
    let mut link = Record::default();
    link.wait(old, 7, LONGEST_RUN);
    tick(&mut q, 0, Some(old), &mut link);
    // One window of the grace is not taken, so the stem's last window
    // falls on the grace's last.
    link.refuse(old);
    tick(&mut q, 0, Some(new), &mut link);
    link.accept(old);
    for _ in 1..REBIND_GRACE {
        tick(&mut q, 0, Some(new), &mut link);
    }
    assert_eq!(
        link.pieces(old, 7).len(),
        LONGEST_RUN,
        "whole on its session"
    );
    assert_eq!(link.pieces(old, 7).last(), Some(&(1, true)));
    assert_eq!(link.given(), vec![sent(7, old)], "finished, not given up");
    assert!(link.abandoned().is_empty());
    tick(&mut q, 0, Some(new), &mut link);
    assert!(
        link.pieces(new, 7).is_empty(),
        "nothing of it to the new peer"
    );
    assert_eq!(link.to(new), vec![Took::Dummy]);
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
    tick(&mut q, 0, Some(old), &mut link);
    for at in 0..REBIND_GRACE {
        let slot = if at < 3 { second } else { third };
        tick(&mut q, 0, Some(slot), &mut link);
    }
    tick(&mut q, 0, Some(third), &mut link);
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
    tick(&mut q, 0, Some(old), &mut link);
    tick(&mut q, 0, Some(other), &mut link);
    for _ in 0..REBIND_GRACE + 2 {
        tick(&mut q, 0, Some(old), &mut link);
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
    link.wait(old, 7, 2);
    tick(&mut q, 0, Some(old), &mut link);
    tick(&mut q, 0, Some(new), &mut link);
    assert_eq!(link.given(), vec![sent(7, old)]);
}

/// A channel with no peer, whose slot names none, sends nothing and takes
/// nothing: what waits for any peer is still waiting.
#[test]
fn a_channel_with_no_peer_takes_nothing() {
    let mut q = queues(2);
    let mut link = Record::default();
    link.wait(id(1), 7, 2);
    tick(&mut q, 0, None, &mut link);
    assert!(link.given().is_empty());
    assert!(link.seen.borrow().windows.is_empty(), "nothing was sent");
    assert_eq!(link.waiting_for(id(1)), vec![7]);
    tick(&mut q, 1, Some(id(1)), &mut link);
    tick(&mut q, 1, Some(id(1)), &mut link);
    assert_eq!(link.given(), vec![sent(7, id(1))], "channel 1 is its own");
}

/// Width two (D.2): two stems to two successors are open at once, one on
/// each session, and both arrive whole, each under its own id.
///
/// Red edit: have `window` skip the open while any other channel has a
/// flight (one lane a node). The second message then starts only when the
/// first has finished.
#[test]
fn two_lanes_carry_two_stems_at_once_and_both_arrive_whole() {
    let (first, second) = (id(1), id(2));
    let mut q = queues(2);
    let mut link = Record::default();
    link.wait(first, 7, 3);
    link.wait(second, 8, 3);
    tick(&mut q, 0, Some(first), &mut link);
    tick(&mut q, 1, Some(second), &mut link);
    assert_eq!(
        link.seen.borrow().open.len(),
        2,
        "both are open at once, one on each session"
    );
    for _ in 0..2 {
        tick(&mut q, 0, Some(first), &mut link);
        tick(&mut q, 1, Some(second), &mut link);
    }
    assert_eq!(
        link.to(first),
        vec![piece(1, 7, false), piece(1, 7, false), piece(1, 7, true)]
    );
    assert_eq!(
        link.to(second),
        vec![piece(2, 8, false), piece(2, 8, false), piece(2, 8, true)]
    );
    assert_eq!(link.given(), vec![sent(7, first), sent(8, second)]);
}

/// The lanes are independent (D.2): one lane's successor takes nothing,
/// with a message stuck in flight and more waiting behind it, while the
/// other lane carries its stems to their end at every one of its ticks.
///
/// Red edit: return from `due` without a window while any channel's flight
/// was refused. The second lane then stops with the first.
#[test]
fn a_stalled_lane_does_not_hold_the_other() {
    let (stalled, live) = (id(1), id(2));
    let mut q = queues(2);
    let mut link = Record::default();
    link.wait(stalled, 7, 3);
    link.wait(stalled, 9, 1);
    link.wait(live, 8, 2);
    link.wait(live, 10, 1);
    tick(&mut q, 0, Some(stalled), &mut link);
    link.refuse(stalled);
    for _ in 0..4 {
        tick(&mut q, 0, Some(stalled), &mut link);
        tick(&mut q, 1, Some(live), &mut link);
    }
    assert_eq!(link.pieces(stalled, 7), vec![(1, false)], "it is stuck");
    assert_eq!(link.waiting_for(stalled), vec![9], "and so is its queue");
    assert_eq!(
        link.to(live),
        vec![
            piece(2, 8, false),
            piece(2, 8, true),
            piece(3, 10, true),
            Took::Dummy,
        ],
        "the other lane sent a window at every tick"
    );
    assert_eq!(link.given(), vec![sent(8, live), sent(10, live)]);
}

/// The grace is a channel's own (D.2). An epoch roll moves both slots at
/// once: both channels are in grace together, each counts its own windows,
/// and each takes its new peer at its own tick after its own grace. Here
/// channel 1 ticks half as often as channel 0.
///
/// Red edit: keep one grace count for the queues instead of one a channel.
/// Channel 1 then leaves its old peer after fewer than the grace's
/// windows.
#[test]
fn both_channels_in_grace_count_their_own_windows() {
    let (old0, old1, new0, new1) = (id(1), id(2), id(3), id(4));
    let mut q = queues(2);
    let mut link = Record::default();
    link.wait(old0, 7, LONGEST_RUN);
    link.wait(old1, 8, LONGEST_RUN);
    tick(&mut q, 0, Some(old0), &mut link);
    tick(&mut q, 1, Some(old1), &mut link);
    link.wait(new0, 9, 1);
    link.wait(new1, 10, 1);
    // The roll: both slots move. Channel 0 ticks twice for each tick of
    // channel 1.
    for at in 0..2 * REBIND_GRACE {
        tick(&mut q, 0, Some(new0), &mut link);
        if at % 2 == 1 {
            tick(&mut q, 1, Some(new1), &mut link);
        }
    }
    assert_eq!(
        link.to(old0).len(),
        1 + REBIND_GRACE,
        "channel 0's old peer got its grace"
    );
    assert_eq!(
        link.to(old1).len(),
        1 + REBIND_GRACE,
        "channel 1's old peer got its own, counted in channel 1's ticks"
    );
    assert_eq!(link.pieces(old0, 7).len(), LONGEST_RUN, "whole");
    assert_eq!(link.pieces(old1, 8).len(), LONGEST_RUN, "whole");
    assert_eq!(
        link.to(new0).len(),
        REBIND_GRACE,
        "channel 0 took its new peer when its own grace ended"
    );
    assert_eq!(link.to(new0).first(), Some(&piece(3, 9, true)));
    assert!(
        link.to(new1).is_empty(),
        "channel 1 was still in its grace then"
    );
    tick(&mut q, 1, Some(new1), &mut link);
    assert_eq!(link.to(new1), vec![piece(4, 10, true)]);
    assert!(link.abandoned().is_empty());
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

/// Drive the scheduler into `queues`, with `waiting` messages waiting for
/// every peer, and collect the carrier's cadence: when each channel's tick
/// came, and whether its slot named a peer.
///
/// The tick is part of the observation: the schedule's randomness lives in
/// timing, not in channel order.
fn noise_cadence(
    seed: u64,
    polls: usize,
    waiting: u8,
    queues: &mut Queues,
) -> (Vec<(u64, usize, bool)>, Vec<Verdict>) {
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
    for peer in [id(1), id(2), id(3), id(4)] {
        for label in 0..waiting {
            link.wait(peer, label, 4);
        }
    }
    let mut out = Vec::new();
    let mut now = 0u64;
    for _ in 0..polls {
        now += 1_000;
        for effect in driver.poll(now, &mut rng) {
            match effect {
                Effect::NoiseSend { channel, peer } => {
                    tick(queues, channel, Some(peer), &mut link);
                    out.push((now, channel, true));
                }
                Effect::NoiseUnbind { channel } => {
                    tick(queues, channel, None, &mut link);
                    out.push((now, channel, false));
                }
                Effect::Fluff { .. } | Effect::Stem { .. } | Effect::Published { .. } => {}
            }
        }
    }
    (out, link.given())
}

/// **CV-4 (§20.2): the carrier's cadence must not depend on queue depth.**
///
/// The same schedule is driven with nothing waiting and with stems waiting
/// for every successor, and the ticks compare equal. `Driver::poll` takes
/// no lane and no waiting list, which is the invariant; this goes red the
/// moment anything the schedule reads branches on what waits.
#[test]
fn cv4_the_cadence_does_not_depend_on_queue_depth() {
    const POLLS: usize = 40;
    const SEED: u64 = 0x0C04_0001;

    let mut empty = queues(2);
    let mut full = queues(2);
    let (with_empty, none) = noise_cadence(SEED, POLLS, 0, &mut empty);
    let (with_full, finished) = noise_cadence(SEED, POLLS, 8, &mut full);

    assert!(!with_empty.is_empty(), "no ticks: the cadence is vacuous");
    assert!(
        !finished.is_empty(),
        "the lanes sent real messages on those ticks"
    );
    assert!(none.is_empty());
    assert_eq!(
        with_empty, with_full,
        "the cadence differs between idle lanes and busy ones: the schedule \
         has gained a queue-shaped input, which is CV-4's leak (§20.2)"
    );
}

/// Negative control: the comparison can fail.
#[test]
fn cv4_the_comparison_can_distinguish_cadences() {
    let mut qa = queues(2);
    let mut qb = queues(2);
    let (a, _) = noise_cadence(0xA1, 40, 0, &mut qa);
    let (b, _) = noise_cadence(0xB2, 40, 0, &mut qb);
    assert!(!a.is_empty() && !b.is_empty());
    assert_ne!(
        a, b,
        "two independently seeded cadences compared equal: the collector is \
         not observing the schedule"
    );
}
