// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One session's link state: the receive side, the send scheduler, and
//! the ids this node gives the messages it sends (`LINK_LAYER_LAYOUT.md`
//! §5 and §6, and "The send side").
//!
//! The session's task owns it, and nothing else reaches it: there is no
//! lock around it (`SESSION_OWNER_ROUND.md`, `LO-3`). An owner hands the
//! session a message through the session's inbox, with the place it sends
//! with, and the task hands it here. A request is registered and handed
//! to the scheduler in one call, before any pump can cut a cell of it, so
//! its reply can never arrive before its entitlement exists.
//!
//! # Sending
//!
//! A message is handed to the session's [`Sender`] with its place, which
//! cuts it into cells of one size and says when each may leave.
//! [`LinkState::pump`] moves the cells that are due into the connector's
//! queue while that has room. It runs when a message is handed over, when
//! the connector's writer reports a unit taken, and when the next cell
//! falls due.
//!
//! The scheduler does not know what a message is. It counts places by
//! class, and the command table numbers the classes
//! (`SESSION_OWNER_ROUND.md`, `LO-1`): two places for each notice this
//! node starts, each request command's in-flight figure, and one place for
//! each reply it may owe. The places are made once, when the session
//! opens, and circulate: an owner holds a place, spends it by handing a
//! message over, and has it back when the message is done with. So the
//! scheduler refuses nothing for room. The rule that a peer admits one
//! unfinished message a command is kept here: a second message of a
//! command waits for the first to leave ([`LinkState::start`]).
//!
//! A message's cap at hand-over is its type's ([`Under`]): each message a
//! session sends names how its cap is found, in a constant.
//!
//! Reading is synchronous: bytes in, and a whole message or a close out.
//! The task's waiting is around it, never inside it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use shekyl_capped_stream::{LinkHalf, QueueRoom, Reported, SendHalf};
use shekyl_levin::{
    Command, PayloadCap, TipCaps, TipCommand, LINK_COMMANDS, REQUESTS_IN_FLIGHT_TIMED_SYNC,
    REQUEST_TABLE_CAPACITY,
};
use shekyl_link::{
    Cap, Charge, Class, Close, Entitlement, Event, Finished, Ids, Late, Message, MessageId,
    Outgoing, Place, Placed, Poll, Received, Receiver, Request, Sender, WindowCut, PLACES_A_NOTICE,
    SEND_CELL_LEN, WINDOW_LEN,
};
use shekyl_timing_engine::Tick;

use crate::door::{BundleKey, NoticeKey, StemKey};
use crate::place::WindowOutcome;

/// The engine's tick as the link layer's time: both count nanoseconds.
pub(crate) const fn at(tick: Tick) -> Duration {
    Duration::from_nanos(tick.get())
}

/// The link layer's time as the engine's tick, saturating.
pub(crate) fn tick(at: Duration) -> Tick {
    Tick::new(u64::try_from(at.as_nanos()).unwrap_or(u64::MAX))
}

/// What the connector's queue holds of one session's cells (`WSZ-7`,
/// amended 2026-12-24): one paced cell, and one carrier window beside it.
/// The same on every session, whether or not a carrier runs on it.
///
/// The scheduler decides what leaves next, so what waits behind it in the
/// connector is as little as lets the writer work: the cell it is
/// writing. A window leaves at its own tick whatever the paced lane
/// holds, so it has its own room.
pub const CONNECTOR_QUEUE: QueueRoom = QueueRoom {
    paced: SEND_CELL_LEN,
    window: WINDOW_LEN,
};

/// The messages one session's scheduler holds at most: two for each
/// notice this node may start, each request command's in-flight figure,
/// and one for each reply it may owe (`shekyl_link::CommandTable::send_room`).
pub const SEND_ROOM: usize = LINK_COMMANDS.send_room();
// Counted a second way (Rick, 2026-12-26, `LO-1`): two places for each
// notice; the requests this node may have awaiting, the handshake's one
// with the table's R; and as many replies as it may owe.
const _: () = assert!(
    SEND_ROOM == PLACES_A_NOTICE * LINK_COMMANDS.notices() + 2 * (REQUEST_TABLE_CAPACITY + 1)
);

// The session's own 1002 always has its place: one is outstanding at
// most, and its place is its own.
const _: () = assert!(REQUESTS_IN_FLIGHT_TIMED_SYNC >= 1);
// And so does the answer to the peer's.
const _: () = assert!(LINK_COMMANDS.owed(Command::TimedSync.link()) >= 1);

/// Whether every request this node may start has a fixed cap. Its owner
/// encodes it within that cap, so a request is never refused at hand-over.
const fn requests_have_fixed_caps() -> bool {
    let mut i = 0;
    while i < Command::ALL.len() {
        let command = Command::ALL[i];
        if LINK_COMMANDS.request(command.link()).is_some()
            && !matches!(command.payload_cap(), PayloadCap::Fixed(_))
        {
            return false;
        }
        i += 1;
    }
    true
}
const _: () = assert!(requests_have_fixed_caps());

/// How the cap a message is handed over under is found (`WSZ-7`). Every
/// message a session sends carries one, fixed where its type is defined:
/// a command with a cap in force by a constant of [`under`], and a reply
/// whose size its request fixed by the bound its owner gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Under {
    /// The command's fixed cap, in bytes.
    Fixed(u64),
    /// The cap the session's tip caps give this command.
    Tip(TipCommand),
    /// The bound of a reply whose size its request fixed, in bytes: what
    /// its owner's serving rule lets it be, or for a reply this node
    /// awaits, what its request entitled.
    Bound(u64),
}

/// The cap in force for each command that has one. A command whose reply
/// size its request fixes (2014, 2017) has none, and naming it here does
/// not build.
pub(crate) mod under {
    use shekyl_levin::{Command, PayloadCap};

    use super::Under;

    /// The cap `command` is sent under, for a command with one in force.
    pub(crate) const fn in_force(command: Command) -> Under {
        match command.payload_cap() {
            PayloadCap::Fixed(bytes) => Under::Fixed(bytes),
            PayloadCap::Tip(tip) => Under::Tip(tip),
            PayloadCap::Answer(_) => {
                panic!("a reply whose size its request fixed is sent under its owner's bound")
            }
        }
    }

    pub(crate) const HANDSHAKE: Under = in_force(Command::Handshake);
    pub(crate) const TIMED_SYNC: Under = in_force(Command::TimedSync);
    pub(crate) const NEW_COMPACT_BLOCK: Under = in_force(Command::NewCompactBlock);
    pub(crate) const RESPONSE_TXPOOL_COMPLEMENT: Under =
        in_force(Command::ResponseTxpoolComplement);
    pub(crate) const RESPONSE_HEADERS: Under = in_force(Command::ResponseHeaders);
}

/// The table's request for `command`, at compile time: a command that is
/// not a request does not build.
pub(crate) const fn request_of(command: Command) -> Request {
    match LINK_COMMANDS.request(command.link()) {
        Some(request) => request,
        None => panic!("not a request of the command table"),
    }
}

/// What a message this node started is, while the scheduler holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Out {
    /// A notice, and the key its owner knows it by.
    Notice { command: Command, key: NoticeKey },
    /// A request: its place waits in the receive side for the answer.
    Request,
    /// A stem a carrier sends by windows.
    Carried(StemKey),
}

/// One reply this node owes: the place its request took in the scheduler
/// when it was delivered ([`LinkState::owe`]). It travels with the request
/// to its owner ([`crate::Asked`]) and is spent by the one reply
/// ([`LinkState::answer`]), so a reply is never refused for room.
#[derive(Debug)]
pub(crate) struct Owed {
    /// The request's id, which the reply goes out under.
    id: MessageId,
    place: Place,
}

impl Owed {
    pub(crate) const fn id(&self) -> MessageId {
        self.id
    }
}

/// The peer made a request while this node owed it as many replies of the
/// request's answer as the command table lets a peer have waiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PastTable {
    /// The command that answers the request.
    pub(crate) answer: Command,
    /// The replies of it the table lets a peer have waiting, all owed.
    pub(crate) owed: usize,
}

/// Why the scheduler did not take a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Untaken {
    /// The payload is longer than a message can declare.
    TooLong,
    /// The payload is longer than the cap its message is sent under:
    /// `max` bytes.
    OverCap { max: usize },
    /// The session has used every message id. The session closes.
    IdsSpent,
}

/// What comes back to an owner from the scheduler.
#[derive(Debug)]
pub(crate) enum Back {
    /// A notice's last cell was cut: its place returns.
    Notice { command: Command, place: Place },
    /// A 2015's last cell was cut: its place returns with its key.
    Bundle { key: BundleKey, place: Place },
    /// A stem's last cell was cut at `at`, by the pace or by a window:
    /// its place returns, and both for a carried one.
    Stem {
        key: StemKey,
        at: Duration,
        first: Place,
        second: Option<Place>,
    },
}

/// What [`LinkState::pump`] did and left the task to wait for.
#[derive(Debug)]
pub(crate) struct Pumped {
    /// When the next paced cell is due, when one is held and the
    /// connector has room for it. `None`: nothing is held, or the
    /// connector's writer reports when it has room.
    pub(crate) due: Option<Duration>,
    /// When the first message's deadline has passed. `None` while none
    /// runs.
    pub(crate) deadline: Option<Duration>,
    /// The places that came back.
    pub(crate) back: Vec<Back>,
}

/// What one window did.
#[derive(Debug)]
pub(crate) struct Windowed {
    /// Whether a window was cut, and when: the writer had reported the
    /// last one taken.
    pub(crate) outcome: WindowOutcome,
    /// A stem the window finished.
    pub(crate) back: Option<Back>,
}

/// A carried stem given up while the scheduler still held it.
#[derive(Debug)]
pub(crate) struct GaveUp {
    /// Whether its opening cell had been sent: the peer holds a message
    /// that will not end, and the session closes.
    pub(crate) opened: bool,
    pub(crate) first: Place,
    pub(crate) second: Option<Place>,
}

/// One session's link state, owned by its task.
pub(crate) struct LinkState<K> {
    pub(crate) receiver: Receiver<K>,
    /// The tip caps the receiver admits under.
    caps: TipCaps,
    /// The ids of the messages this node starts.
    ids: Ids,
    /// The send scheduler.
    sender: Sender,
    /// The connector's queue for this session.
    half: LinkHalf,
    /// The messages this node started that the scheduler still holds,
    /// by command, in the order they were handed over: a new one waits
    /// for the last.
    started: BTreeMap<Command, Vec<MessageId>>,
    /// What each of them is.
    out: BTreeMap<MessageId, Out>,
    /// The carried stems, by their owner's key.
    carried: BTreeMap<StemKey, MessageId>,
    /// Whether the scheduler's deadlines are stopped: the connector's
    /// writer is waiting on this node's own upload limiter.
    limited: bool,
    /// The places for the replies this node may owe, by class: a
    /// request takes one as it is delivered, and its reply's last cell
    /// gives it back.
    replies: BTreeMap<Class, Vec<Place>>,
}

impl<K> LinkState<K> {
    /// A session that opens at `now` under the tip caps `caps`, before its
    /// handshake, sending through `send`; and the places for the messages
    /// this node starts, by command, for the session to give their owners.
    pub(crate) fn open(
        caps: TipCaps,
        now: Duration,
        send: &SendHalf,
    ) -> (Self, BTreeMap<Command, Vec<Place>>) {
        let on_link = caps.on_link();
        let opened = Sender::open(on_link.turns(), &LINK_COMMANDS.rooms(), now);
        let mut by_class: BTreeMap<Class, Vec<Place>> = opened
            .places
            .into_iter()
            .enumerate()
            .map(|(class, places)| (Class::new(class), places))
            .collect();
        let mut started = BTreeMap::new();
        let mut replies = BTreeMap::new();
        for command in Command::ALL {
            if let Some(class) = LINK_COMMANDS.class(command.link(), false) {
                if let Some(places) = by_class.remove(&class).filter(|p| !p.is_empty()) {
                    started.insert(command, places);
                }
            }
            if let Some(class) = LINK_COMMANDS.class(command.link(), true) {
                if let Some(places) = by_class.remove(&class).filter(|p| !p.is_empty()) {
                    replies.insert(class, places);
                }
            }
        }
        let state = Self {
            receiver: Receiver::new(on_link, now),
            caps,
            ids: Ids::default(),
            sender: opened.sender,
            half: send.clone().link(opened.key),
            started: BTreeMap::new(),
            out: BTreeMap::new(),
            carried: BTreeMap::new(),
            limited: false,
            replies,
        };
        (state, started)
    }

    /// The payload bytes the scheduler holds, and the most they could be
    /// by the caps its messages were taken under.
    #[cfg(any(test, feature = "harness"))]
    pub(crate) fn send_bytes(&self) -> (usize, u64) {
        (self.sender.held_bytes(), self.sender.bound_bytes())
    }

    /// Admit under `caps` from here on.
    pub(crate) fn set_caps(&mut self, caps: TipCaps) {
        if self.caps != caps {
            self.caps = caps;
            self.receiver.set_caps(caps.on_link());
        }
    }

    /// The cap `under` names, with the tip caps in force.
    pub(crate) const fn cap(&self, under: Under) -> Cap {
        match under {
            Under::Fixed(bytes) | Under::Bound(bytes) => Cap::of_bytes(bytes),
            Under::Tip(TipCommand::CompactBlock) => Cap::of_bytes(self.caps.compact_block),
            Under::Tip(TipCommand::Bundle) => Cap::of_bytes(self.caps.new_bundle),
        }
    }

    /// The message as the scheduler takes it: within the cap `under`
    /// names.
    fn placed(
        &self,
        id: MessageId,
        reply: bool,
        command: Command,
        payload: Arc<[u8]>,
        under: Under,
    ) -> Result<Placed, Untaken> {
        let cap = self.cap(under);
        Outgoing::new(id, reply, command.link(), payload)
            .map_err(|_| Untaken::TooLong)?
            .under(cap)
            .map_err(|_| Untaken::OverCap {
                max: usize::try_from(cap.largest().get()).unwrap_or(usize::MAX),
            })
    }

    /// Hand the scheduler `message`, which this node starts as `out`, in
    /// `place`: the first of a command opens in its turn, and a later one
    /// waits for the one before it to leave.
    fn hold(&mut self, now: Duration, place: Place, command: Command, message: Placed, out: Out) {
        let id = message.message().name().id;
        let held = self.started.entry(command).or_default();
        let after = held.last().copied();
        held.push(id);
        self.out.insert(id, out);
        self.sender.push(now, place, message, after);
    }

    /// Hand the scheduler a notice of `command`, which this node starts,
    /// in `place`, under the cap `under` names. A stem carries its
    /// owner's key, which comes back with its place.
    ///
    /// # Errors
    ///
    /// [`Untaken`], with the place: nothing was taken. On
    /// [`Untaken::IdsSpent`] the session closes.
    pub(crate) fn start(
        &mut self,
        now: Duration,
        place: Place,
        command: Command,
        payload: Arc<[u8]>,
        under: Under,
        key: NoticeKey,
    ) -> Result<(), (Untaken, Place)> {
        let Some(fresh) = self.ids.mint() else {
            return Err((Untaken::IdsSpent, place));
        };
        let id = fresh.spend();
        match self.placed(id, false, command, payload, under) {
            Ok(message) => {
                self.hold(now, place, command, message, Out::Notice { command, key });
                Ok(())
            }
            Err(untaken) => Err((untaken, place)),
        }
    }

    /// Register a request of `request`'s command for `key`, its reply
    /// entitled to what `answer` names, and hand the scheduler its
    /// `payload` in `place`. Registered first: no cell of it can be cut
    /// before the pump runs, so its reply cannot arrive before its
    /// entitlement exists.
    ///
    /// # Errors
    ///
    /// [`Untaken::IdsSpent`]: the session closes, and nothing was
    /// registered. A request's cap is fixed and its owner encoded it
    /// within that cap (`requests_have_fixed_caps`), so nothing else
    /// refuses it; were it refused, the session closes all the same.
    pub(crate) fn request(
        &mut self,
        now: Duration,
        place: Place,
        request: Request,
        payload: Arc<[u8]>,
        answer: Under,
        key: K,
    ) -> Result<MessageId, Untaken> {
        let command =
            Command::from_wire(u32::from(request.command().get())).ok_or(Untaken::TooLong)?;
        let fresh = self.ids.mint().ok_or(Untaken::IdsSpent)?;
        let message = self.placed(
            fresh.id(),
            false,
            command,
            payload,
            under::in_force(command),
        )?;
        let entitlement = Entitlement {
            request,
            entitled: self.cap(answer),
        };
        let id = self.receiver.register(fresh, entitlement, key);
        self.hold(now, place, command, message, Out::Request);
        Ok(id)
    }

    /// Hand the scheduler a stem for a carrier to send by windows, in
    /// both of 2019's places: nothing else of the command is held while
    /// it is out, since its owner holds no place for one.
    ///
    /// # Errors
    ///
    /// [`Untaken`], with the places.
    pub(crate) fn carry(
        &mut self,
        now: Duration,
        places: [Place; 2],
        payload: Arc<[u8]>,
        under: Under,
        key: StemKey,
    ) -> Result<(), (Untaken, [Place; 2])> {
        let Some(fresh) = self.ids.mint() else {
            return Err((Untaken::IdsSpent, places));
        };
        let id = fresh.spend();
        match self.placed(id, false, Command::StemTransaction, payload, under) {
            Ok(message) => {
                self.out.insert(id, Out::Carried(key));
                self.carried.insert(key, id);
                self.sender.carry(now, places, message);
                Ok(())
            }
            Err(untaken) => Err((untaken, places)),
        }
    }

    /// The peer's request `id`, answered by `answer`, is delivered to its
    /// owner: it takes the place for its reply, which the reply holds
    /// until its last cell is cut. That is before the peer can hold the
    /// reply whole, so a peer that waits for a reply before it asks again
    /// always finds a place. There are as many places for replies of
    /// `answer` as the command table lets a peer have waiting, so a
    /// request with none is past the table.
    ///
    /// # Errors
    ///
    /// [`PastTable`]: the session closes.
    pub(crate) fn owe(&mut self, answer: Command, id: MessageId) -> Result<Owed, PastTable> {
        LINK_COMMANDS
            .class(answer.link(), true)
            .and_then(|class| self.replies.get_mut(&class)?.pop())
            .map(|place| Owed { id, place })
            .ok_or(PastTable {
                answer,
                owed: LINK_COMMANDS.owed(answer.link()),
            })
    }

    /// Hand the scheduler the reply `command` to the request that took
    /// the place `owed`, under the cap `under` names.
    ///
    /// # Errors
    ///
    /// [`Untaken::TooLong`] or [`Untaken::OverCap`]: nothing was taken,
    /// and the session closes (`SESSION_OWNER_ROUND.md`, `LO-2`). Never
    /// for room.
    pub(crate) fn answer(
        &mut self,
        now: Duration,
        owed: Owed,
        command: Command,
        payload: Arc<[u8]>,
        under: Under,
    ) -> Result<(), Untaken> {
        let Owed { id, place } = owed;
        match self.placed(id, true, command, payload, under) {
            Ok(message) => {
                self.sender.push(now, place, message, None);
                Ok(())
            }
            Err(untaken) => {
                self.return_reply(place);
                Err(untaken)
            }
        }
    }

    /// A reply place back in its class's pool.
    fn return_reply(&mut self, place: Place) {
        self.replies.entry(place.class()).or_default().push(place);
    }

    /// The most payload bytes the scheduler holds under the caps in
    /// force (`WSZ-7`): the started messages at their caps, by their
    /// places, and each reply it owes at its cap. A reply whose size its
    /// request fixed counts from when its owner hands it over, at the
    /// owner's bound.
    #[cfg(any(test, feature = "harness"))]
    pub(crate) fn send_bound(&self) -> u64 {
        let started = self.caps.on_link().started_bound();
        let replies = Command::ALL.iter().map(|command| {
            let owed = LINK_COMMANDS.owed(command.link());
            let at_cap = |bytes: u64| bytes.saturating_mul(u64::try_from(owed).unwrap_or(u64::MAX));
            match command.payload_cap() {
                PayloadCap::Fixed(bytes) => at_cap(bytes),
                PayloadCap::Tip(tip) => {
                    at_cap(u64::from(self.cap(Under::Tip(tip)).largest().get()))
                }
                PayloadCap::Answer(_) => LINK_COMMANDS
                    .class(command.link(), true)
                    .map_or(0, |class| self.sender.class_bound(class)),
            }
        });
        replies.fold(started, u64::saturating_add)
    }

    /// Move the cells that are due at `now` into the connector's queue
    /// while it has room, and say what is waited for next and what came
    /// back. The deadlines' clock follows the connector's writer: it
    /// stops while that waits on this node's own upload limiter.
    ///
    /// A closed queue takes nothing: the connector's write failed, and it
    /// seals the inbound end next, which ends the session. Nothing more is
    /// cut, so no message is said to have finished that was never queued.
    pub(crate) fn pump(&mut self, now: Duration) -> Pumped {
        self.hear(now);
        let mut due = None;
        let mut back = Vec::new();
        while !self.half.is_closed() {
            match self.sender.poll(now) {
                Poll::Cell { cut, finished } => {
                    self.half.push_cell(cut);
                    if let Some(finished) = finished {
                        self.finished(now, finished, &mut back);
                    }
                }
                Poll::Due(at) => {
                    due = Some(at);
                    break;
                }
                Poll::Idle | Poll::Untaken => break,
            }
        }
        Pumped {
            due,
            deadline: self.sender.next_deadline(),
            back,
        }
    }

    /// A message's last cell was cut at `now`: its places go where they
    /// wait next. A reply's to the pool; a request's to the receive side,
    /// where its reply's deadline starts; a notice's to its owner.
    fn finished(&mut self, now: Duration, finished: Finished, back: &mut Vec<Back>) {
        let Finished { name, places } = finished;
        let (first, second) = places.places();
        if name.reply {
            self.return_reply(first);
            return;
        }
        let out = self.out.remove(&name.id);
        self.started.retain(|_, ids| {
            ids.retain(|&id| id != name.id);
            !ids.is_empty()
        });
        match out {
            Some(Out::Request) => self.receiver.left(name.id, first, now),
            Some(Out::Notice {
                command,
                key: NoticeKey::Plain,
            }) => back.push(Back::Notice {
                command,
                place: first,
            }),
            Some(Out::Notice {
                key: NoticeKey::Bundle(key),
                ..
            }) => back.push(Back::Bundle { key, place: first }),
            Some(Out::Notice {
                key: NoticeKey::Stem(key),
                ..
            }) => back.push(Back::Stem {
                key,
                at: now,
                first,
                second,
            }),
            Some(Out::Carried(key)) => {
                self.carried.remove(&key);
                back.push(Back::Stem {
                    key,
                    at: now,
                    first,
                    second,
                });
            }
            // Every message this node starts is recorded as it is handed
            // over; its places end with the session.
            None => {}
        }
    }

    /// Hear what the connector's writer has done since it was last
    /// asked: the units it took, whose reports let the scheduler cut the
    /// next, and whether it waits on this node's own upload limiter,
    /// which stops the deadlines' clock.
    fn hear(&mut self, now: Duration) {
        let Reported {
            cell,
            window,
            limited,
        } = self.half.collect();
        if limited != self.limited {
            self.limited = limited;
            if limited {
                self.sender.pause(now);
            } else {
                self.sender.resume(now);
            }
        }
        if let Some(took) = window {
            self.sender.window_taken(took);
        }
        if let Some(took) = cell {
            self.sender.cell_taken(took);
        }
    }

    /// Whether every message the scheduler holds is within its deadline,
    /// read after the connector's writer is heard: a last cell the writer
    /// has taken is not late, whichever of the two the task learns of
    /// first.
    ///
    /// # Errors
    ///
    /// [`Late`]: the session closes.
    pub(crate) fn expire_sends(&mut self, now: Duration) -> Result<(), Late> {
        self.hear(now);
        self.sender.expire(now)
    }

    /// One carrier window at `now`: the next cells of the carried stem
    /// `stem` and dummies for the rest, or all dummies. When the writer
    /// has not reported the last window taken, or the queue is closed,
    /// nothing is cut and nothing of the stem moves.
    pub(crate) fn window(&mut self, now: Duration, stem: Option<StemKey>) -> Windowed {
        self.hear(now);
        if self.half.is_closed() {
            return Windowed {
                outcome: WindowOutcome::NotCut,
                back: None,
            };
        }
        let id = stem.and_then(|key| self.carried.get(&key).copied());
        let Some(WindowCut { cut, finished }) = self.sender.window(now, id) else {
            return Windowed {
                outcome: WindowOutcome::NotCut,
                back: None,
            };
        };
        self.half.push_window(cut);
        let mut back = Vec::new();
        if let Some(finished) = finished {
            self.finished(now, finished, &mut back);
        }
        Windowed {
            outcome: WindowOutcome::Cut { at: tick(now) },
            back: back.pop(),
        }
    }

    /// The carrier gives up the carried stem `key`. `None` when the
    /// scheduler no longer holds it: its last cell was cut, and its
    /// verdict has gone already.
    pub(crate) fn give_up(&mut self, now: Duration, key: StemKey) -> Option<GaveUp> {
        let id = self.carried.remove(&key)?;
        self.out.remove(&id);
        let opened = self.sender.carried_open(id);
        let (first, second) = self.sender.drop_carried(now, id)?.places();
        Some(GaveUp {
            opened,
            first,
            second,
        })
    }

    /// Wait until the connector's writer reports a unit taken or the
    /// limiter's state moved.
    pub(crate) async fn turned(&self) {
        self.half.turned().await;
    }
}

/// The bytes a session has been given and has not parsed, and where the
/// next cell starts in them.
#[derive(Debug, Default)]
pub(crate) struct Unread {
    bytes: Vec<u8>,
    at: usize,
    /// Whether a cell has been read from the session yet.
    heard: bool,
}

impl Unread {
    /// Bytes the transport delivered, after what is still unparsed.
    pub(crate) fn push(&mut self, mut frame: Vec<u8>) {
        if self.at == self.bytes.len() {
            self.bytes = std::mem::take(&mut frame);
            self.at = 0;
        } else {
            self.bytes.drain(..self.at);
            self.at = 0;
            self.bytes.append(&mut frame);
        }
    }

    pub(crate) fn rest(&self) -> &[u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }
}

/// What reading found.
#[derive(Debug)]
pub(crate) enum Read<K> {
    /// A whole message the peer started, with the charge its bytes are
    /// held under, and for a request the place its reply took.
    Message(Message, Charge, Option<Owed>),
    /// A reply to a request this node sent, with the key the request was
    /// registered with and the place it was sent with.
    Answer {
        message: Message,
        charge: Charge,
        key: K,
        place: Place,
    },
    /// The bytes given so far end inside a cell, or are used up.
    More,
}

/// Why reading closes the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The session's first bytes are not a cell: the cell codec refuses
    /// them before any cell was read. The peer is on another wire, and is
    /// not judged for it. First bytes the codec can read as the start of a
    /// cell that never completes are not refused here: that session ends
    /// at the handshake's deadline, as a silent one does.
    NotThisWire,
    /// The link layer's close.
    Link(Close),
    /// A request past the command table (`WSZ-5`).
    PastTable(PastTable),
}

/// Read cells from `unread` until a message is whole or the bytes run out.
/// A dummy, an opening cell and a continuing cell each change nothing the
/// caller acts on.
///
/// # Errors
///
/// [`Refused`]: the session closes.
pub(crate) fn read<K>(
    state: &mut LinkState<K>,
    now: Duration,
    unread: &mut Unread,
) -> Result<Read<K>, Refused> {
    loop {
        let input = unread.rest();
        let before = input.len();
        let received = state
            .receiver
            .receive(now, input)
            .map_err(|close| match close {
                Close::Cell(_) if !unread.heard => Refused::NotThisWire,
                close => Refused::Link(close),
            })?;
        let event = match received {
            Received::Incomplete => return Ok(Read::More),
            Received::Cell { event, rest } => {
                let consumed = before.saturating_sub(rest.len());
                unread.heard = true;
                unread.at = unread.at.saturating_add(consumed).min(unread.bytes.len());
                event
            }
        };
        match event {
            Event::Delivered(message, charge) => {
                // A request takes its reply's place as it is delivered,
                // or closes the session.
                let answer = (!message.reply)
                    .then(|| LINK_COMMANDS.answer_to(message.command))
                    .flatten()
                    .and_then(|answer| Command::from_wire(u32::from(answer.get())));
                let owed = answer
                    .map(|answer| state.owe(answer, message.id))
                    .transpose()
                    .map_err(Refused::PastTable)?;
                return Ok(Read::Message(message, charge, owed));
            }
            Event::Answered {
                message,
                charge,
                key,
                place,
            } => {
                return Ok(Read::Answer {
                    message,
                    charge,
                    key,
                    place,
                })
            }
            Event::Dropped | Event::Admitted | Event::Appended => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use shekyl_capped_stream::StreamEnds;
    use shekyl_levin::{
        TipCaps, LINK_COMMANDS, MAX_UNFINISHED_MESSAGES, REQUESTS_IN_FLIGHT_BUNDLE_BODIES,
        REQUEST_TABLE_CAPACITY,
    };
    use shekyl_link::{Late, MessageId, Name, PLACES_A_NOTICE};

    use super::*;

    /// A session's link state on a queue the test is the writer of, and
    /// the places it opened with.
    fn opened() -> (LinkState<()>, BTreeMap<Command, Vec<Place>>, StreamEnds) {
        let ends = StreamEnds::open(CONNECTOR_QUEUE);
        let (state, places) = LinkState::open(
            TipCaps::of_empty_sections(),
            Duration::from_secs(1),
            &ends.session.send_half(),
        );
        (state, places, ends)
    }

    fn byte() -> Arc<[u8]> {
        Arc::from([0u8].as_slice())
    }

    /// The places are made once, when the session opens, and are the
    /// whole of what it may have in flight (`LO-1`): each command this
    /// node starts gets its room, each reply it may owe one place, and
    /// `SEND_ROOM` is their sum. Every place held at once is the scheduler
    /// full, and one more reply owed is past the table.
    ///
    /// Red edit: in `LinkState::open`, make one place fewer for 2011 than
    /// its room. The count is short.
    #[test]
    fn every_place_the_table_gives_is_made_once_and_held_at_once() {
        let (mut state, mut places, _ends) = opened();
        let now = Duration::from_secs(1);
        let mut made = 0;
        for command in Command::ALL {
            let room = LINK_COMMANDS.started_room(command.link()).unwrap_or(0);
            let given = places.get(&command).map_or(0, Vec::len);
            assert_eq!(given, room, "{command:?}'s places");
            made += given;
        }
        let notices = LINK_COMMANDS.notices();
        assert_eq!(
            made,
            PLACES_A_NOTICE * notices + REQUEST_TABLE_CAPACITY + 1,
            "each notice's two and each request's in-flight figure"
        );
        let mut last = 0;
        let mut id = || {
            last += 1;
            MessageId::new(last)
        };
        let mut owed = 0;
        for command in Command::ALL {
            let most = LINK_COMMANDS.owed(command.link());
            for _ in 0..most {
                let place = state.owe(command, id()).expect("a place");
                state
                    .answer(now, place, command, byte(), Under::Bound(1))
                    .expect("within its bound");
                owed += 1;
            }
            if most > 0 {
                assert!(state.owe(command, id()).is_err(), "past the table");
            }
        }
        assert_eq!(owed, REQUEST_TABLE_CAPACITY + 1);
        assert_eq!(
            LINK_COMMANDS.owed(Command::ResponseBundleBodies.link()),
            REQUESTS_IN_FLIGHT_BUNDLE_BODIES
        );
        for (command, places) in std::mem::take(&mut places) {
            for place in places {
                state
                    .start(
                        now,
                        place,
                        command,
                        byte(),
                        Under::Bound(1),
                        NoticeKey::Plain,
                    )
                    .expect("a command's own place");
            }
        }
        assert_eq!(state.sender.held(), SEND_ROOM);
        assert!(MAX_UNFINISHED_MESSAGES >= notices);
    }

    /// The connector's writer runs beside the pump and may take a cell
    /// the pump queued a moment ago, while the pump still loops: the lane
    /// has room again, and that room is the cell's acknowledgement. Two
    /// one-cell notices are due at every pump here, their places coming
    /// back as they are cut, and a thread takes each cell as fast as it
    /// can.
    ///
    /// No red edit: the pump cannot ask for a cell without the
    /// acknowledgement (`Sender::cell_taken` returns the one way to ask),
    /// so the fault this test was written for does not build. It stays as
    /// the writer and the pump run against each other.
    #[test]
    fn a_cell_the_writer_takes_mid_pump_is_acknowledged() {
        const PUMPS: u32 = 20_000;
        // The taking thread ends when the pumps do, a panic included.
        struct Done<'a>(&'a AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let (mut state, mut places, ends) = opened();
        let mut free = places.remove(&Command::NewTransactions).expect("2002's");
        assert_eq!(free.len(), PLACES_A_NOTICE);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let _done = Done(&done);
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    if let Some(taken) = ends.writer_queue.pop_now() {
                        ends.writer_queue.release(taken);
                    }
                }
            });
            for pump in 0..PUMPS {
                let now = Duration::from_secs(u64::from(pump) + 1);
                for place in std::mem::take(&mut free) {
                    // A second notice waits for the first to leave.
                    if let Err((untaken, _)) = state.start(
                        now,
                        place,
                        Command::NewTransactions,
                        byte(),
                        Under::Bound(1),
                        NoticeKey::Plain,
                    ) {
                        panic!("a place is taken: {untaken:?}");
                    }
                }
                for back in state.pump(now).back {
                    let Back::Notice { place, .. } = back else {
                        panic!("only notices are out");
                    };
                    free.push(place);
                }
            }
        });
    }

    /// A queue the connector closed takes nothing more: the pump cuts no
    /// cell into it, and a notice handed over after the close does not
    /// finish, so no place comes back saying it was sent. Its session ends
    /// when the connector seals the inbound end.
    ///
    /// Red edit: in `LinkState::pump`, loop whether or not the queue is
    /// closed. The notice is then cut into the closed queue and its place
    /// comes back. Second red edit: drop the closed check in
    /// `LinkState::window`. A window is then cut into it.
    #[test]
    fn a_closed_queue_is_cut_nothing_and_nothing_finishes() {
        let (mut state, mut places, ends) = opened();
        let now = Duration::from_secs(1);
        ends.hold
            .close_with(shekyl_transport_layer::CloseCause::new(
                shekyl_transport_layer::CloseKind::IoError,
            ));
        let place = places
            .get_mut(&Command::NewTransactions)
            .and_then(Vec::pop)
            .expect("2002's");
        state
            .start(
                now,
                place,
                Command::NewTransactions,
                byte(),
                Under::Bound(1),
                NoticeKey::Plain,
            )
            .map_err(|(untaken, _)| untaken)
            .expect("taken");
        assert!(state.pump(now).back.is_empty(), "nothing finished");
        assert!(ends.writer_queue.pop_now().is_none(), "nothing queued");
        assert!(
            state.window(now, None).outcome == WindowOutcome::NotCut,
            "no window is cut into it either"
        );
    }

    /// A last cell the writer took before its deadline is not late when
    /// the deadline's wake reaches the task before the writer's does: the
    /// expiry hears the connector first. The same cell still in the queue
    /// at its deadline is late.
    ///
    /// Red edit: in `LinkState::expire_sends`, do not hear the connector.
    /// The taken cell is then late.
    #[test]
    fn a_cell_taken_before_its_deadline_is_not_late_at_the_wake() {
        let (mut state, mut places, ends) = opened();
        let now = Duration::from_secs(1);
        let place = places
            .get_mut(&Command::NewTransactions)
            .and_then(Vec::pop)
            .expect("2002's");
        state
            .start(
                now,
                place,
                Command::NewTransactions,
                byte(),
                Under::Bound(1),
                NoticeKey::Plain,
            )
            .map_err(|(untaken, _)| untaken)
            .expect("taken");
        let _back = state.pump(now);
        let deadline = state.sender.next_deadline().expect("the cell is untaken");
        assert_eq!(
            state.expire_sends(deadline),
            Err(Late {
                name: Name {
                    id: MessageId::new(1),
                    reply: false
                }
            }),
            "untaken at its deadline"
        );
        let taken = ends.writer_queue.pop_now().expect("the cell");
        ends.writer_queue.release(taken);
        assert_eq!(state.expire_sends(deadline), Ok(()));
    }
}
