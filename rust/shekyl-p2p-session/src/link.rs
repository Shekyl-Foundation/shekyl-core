// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One session's link state: the receive side, the send scheduler, and
//! the ids this node gives the messages it sends (`LINK_LAYER_LAYOUT.md`
//! §5 and §6, and "The send side").
//!
//! The session's task reads through it and every [`crate::SessionHandle`]
//! sends through it, under one lock. A request is registered, handed to
//! the scheduler and, when the scheduler refuses it, withdrawn without
//! that lock being let go, so a reply can never arrive before its
//! entitlement exists and a request that was never taken holds no place.
//!
//! # Sending
//!
//! A message is handed to the session's [`Sender`], which cuts it into
//! cells of one size and says when each may leave. [`LinkState::pump`]
//! moves the cells that are due into the connector's queue while that has
//! room, under this lock, so cells reach the queue in the scheduler's
//! order. It runs when a message is handed over, when the connector's
//! writer finishes a cell, and when the next cell falls due.
//!
//! The scheduler does not know what a message is. The rule that a peer
//! admits one unfinished message a command is kept here ([`Places`]): a
//! second message of a command waits for the first to leave, and a third
//! is refused.
//!
//! Reading is synchronous: bytes in, and a whole message or a close out.
//! The task's waiting is around it, never inside it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use shekyl_capped_stream::{Lane, PushError, QueueRoom, SendHalf};
use shekyl_levin::{
    Command, PayloadCap, TipCaps, TipCommand, LEVIN_SIGNATURE, LINK_COMMANDS,
    MAX_UNFINISHED_MESSAGES, REQUESTS_IN_FLIGHT_TIMED_SYNC, REQUEST_TABLE_CAPACITY,
};
use shekyl_link::{
    Cap, Charge, Close, Entitlement, Event, Late, Message, MessageId, Name, Outgoing, Placed, Poll,
    Received, Receiver, RequestRefused, Sender, PLACES_A_COMMAND, SEND_CELL_LEN, WINDOW_LEN,
};
use shekyl_timing_engine::Tick;
use tokio::sync::Notify;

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
/// command this node may start and one for each reply it may owe
/// (`shekyl_link::CommandTable::send_room`).
pub const SEND_ROOM: usize = LINK_COMMANDS.send_room();
// Counted a second way: the K commands a peer may start and the
// handshake, two places each, and a reply for each of the R requests a
// peer may have awaiting one and for its handshake.
const _: () = assert!(
    SEND_ROOM == PLACES_A_COMMAND * (MAX_UNFINISHED_MESSAGES + 1) + REQUEST_TABLE_CAPACITY + 1
);

// The session's own 1002 always has its place (Rick, 2026-12-24): one is
// outstanding at most, so no second waits behind it, and a command's
// places are its own, which no other command's messages take.
const _: () = assert!(REQUESTS_IN_FLIGHT_TIMED_SYNC <= PLACES_A_COMMAND);
// And so does the answer to the peer's.
const _: () = assert!(LINK_COMMANDS.owed(Command::TimedSync.link()) >= 1);

/// One session's link, shared by its task and its handles.
pub(crate) struct Link {
    state: Mutex<LinkState>,
    /// Rung when something the task waits on moved off it: a handle
    /// registered a request, or handed over a message whose next cell is
    /// due later. The task re-arms. A lease that drops rings nothing: the
    /// permit it frees wakes the task, which arms after every read.
    pub(crate) rearm: Notify,
    /// The connector's queue for this session.
    pub(crate) send: SendHalf,
}

impl Link {
    /// A session that opens at `now` under the tip caps `caps`, before its
    /// handshake, sending through `send`.
    pub(crate) fn new(caps: TipCaps, now: Duration, send: SendHalf) -> Self {
        let on_link = caps.on_link();
        Self {
            state: Mutex::new(LinkState {
                sender: Sender::new(on_link.turns(), SEND_ROOM, now),
                receiver: Receiver::new(on_link, now),
                caps,
                last_id: 0,
                started: BTreeMap::new(),
                owed: BTreeMap::new(),
                limited: false,
            }),
            rearm: Notify::new(),
            send,
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, LinkState> {
        self.state.lock().expect("a session's link state")
    }
}

/// What [`Link`] guards.
pub(crate) struct LinkState {
    pub(crate) receiver: Receiver,
    /// The tip caps the receiver admits under.
    caps: TipCaps,
    /// The last id this node gave a message on this session. Ids count up
    /// from 1 and are never reused (layout §6 item 2); 0 is the dummy's.
    last_id: u32,
    /// The send scheduler.
    pub(crate) sender: Sender,
    /// The messages this node started that the scheduler holds, by
    /// command.
    started: BTreeMap<Command, Places>,
    /// The replies this node owes, by the reply's command: one place for
    /// each request delivered to its owner whose reply has not left.
    owed: BTreeMap<Command, Vec<Owed>>,
    /// Whether the scheduler's deadlines are stopped: the connector's
    /// writer is waiting on this node's own upload limiter.
    limited: bool,
}

/// The messages of one command this node started that the scheduler
/// holds: the one that is open, or carried, and the one waiting for it.
#[derive(Clone, Copy, Debug)]
struct Places {
    open: MessageId,
    waiting: Option<MessageId>,
}

/// One reply this node owes: the place its request took when it was
/// delivered. The place is the request's until the reply has left the
/// scheduler, so the reply is never refused for room.
#[derive(Clone, Copy, Debug)]
struct Owed {
    /// The request's id, which the reply goes out under.
    id: MessageId,
    /// The cap the reply was handed over under; `None` until an owner
    /// has handed it over.
    handed: Option<Cap>,
}

/// The peer made a request while this node owed it as many replies of the
/// request's answer as the command table lets a peer have waiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PastTable {
    /// The command that answers the request.
    pub(crate) answer: Command,
    /// The replies of it this node owed.
    pub(crate) owed: usize,
}

/// Why the scheduler did not take a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Untaken {
    /// The command's places are taken: `held` messages of it are held.
    Full { held: usize },
    /// A message of the command is open, and this one cannot wait behind
    /// it: a carrier's message is sent by windows from the instant it is
    /// handed over.
    Open,
    /// The payload is longer than a message can declare.
    TooLong,
    /// The payload is longer than the cap its message is sent under:
    /// `max` bytes.
    OverCap { max: usize },
    /// A reply has no place: its request was not delivered on this
    /// session, or was answered already. No owner reaches this through
    /// [`crate::Asked`], which is minted at delivery and spent by its one
    /// answer; the session closes on it.
    Unplaced,
}

/// What [`LinkState::pump`] left the task to wait for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pumped {
    /// When the next paced cell is due, when one is held and the
    /// connector has room for it. `None`: nothing is held, or the
    /// connector's writer will ring when it has room.
    pub(crate) due: Option<Duration>,
    /// When the first message's deadline has passed. `None` while none
    /// runs.
    pub(crate) deadline: Option<Duration>,
}

impl LinkState {
    /// The payload bytes the scheduler holds, and the most they could be
    /// by the caps its messages were taken under.
    #[cfg(any(test, feature = "harness"))]
    pub(crate) fn send_bytes(&self) -> (usize, u64) {
        (self.sender.held_bytes(), self.sender.bound_bytes())
    }

    /// The next id, or `None` when the session has used every one. The
    /// caller closes the session: an id is never reused.
    pub(crate) fn mint(&mut self) -> Option<MessageId> {
        let next = self.last_id.checked_add(1)?;
        self.last_id = next;
        Some(MessageId::new(next))
    }

    /// Give back `id`, the last one minted, which no message went out
    /// under: the scheduler refused it.
    pub(crate) fn unmint(&mut self, id: MessageId) {
        if self.last_id == id.get() {
            self.last_id -= 1;
        }
    }

    /// Register one of the session layer's own requests, 1001 or 1002,
    /// sent at `now`, and return the id it goes out under. Its reply is
    /// held to the command's own cap. The caller queues the bytes, and
    /// withdraws the id when the queue refuses them.
    ///
    /// # Errors
    ///
    /// [`Unasked`]: nothing was registered.
    pub(crate) fn ask(&mut self, command: Command, now: Duration) -> Result<MessageId, Unasked> {
        let entitled = self
            .cap_in_force(command)
            .expect("the session layer's two commands have fixed caps");
        let id = self.mint().ok_or(Unasked::IdsSpent)?;
        let entitlement = Entitlement {
            request: command.link(),
            entitled,
        };
        self.receiver
            .request_sent(id, entitlement, now)
            .map_err(Unasked::Refused)?;
        Ok(id)
    }

    /// Admit under `caps` from here on.
    pub(crate) fn set_caps(&mut self, caps: TipCaps) {
        if self.caps != caps {
            self.caps = caps;
            self.receiver.set_caps(caps.on_link());
        }
    }

    /// The largest message of `command` the caps in force admit, for a
    /// command whose cap no request fixes.
    pub(crate) fn cap_in_force(&self, command: Command) -> Option<Cap> {
        match command.payload_cap() {
            PayloadCap::Fixed(bytes) => Some(Cap::of_bytes(bytes)),
            PayloadCap::Tip(TipCommand::CompactBlock) => {
                Some(Cap::of_bytes(self.caps.compact_block))
            }
            PayloadCap::Tip(TipCommand::Bundle) => Some(Cap::of_bytes(self.caps.new_bundle)),
            PayloadCap::Answer(_) => None,
        }
    }

    /// The places of `command`, as [`Self::finished`] left them when each
    /// message's last cell was cut.
    fn places(&self, command: Command) -> Option<Places> {
        self.started.get(&command).copied()
    }

    /// `name`'s last cell was cut. A reply's place ends. A command's open
    /// place ends, and the message waiting behind it takes that place.
    fn finished(&mut self, name: Name) {
        if name.reply {
            self.owed.retain(|_, owed| {
                owed.retain(|place| place.id != name.id);
                !owed.is_empty()
            });
            return;
        }
        let Some(command) = self.started.iter().find_map(|(&command, places)| {
            (places.open == name.id || places.waiting == Some(name.id)).then_some(command)
        }) else {
            return;
        };
        match self.started.get(&command).copied() {
            Some(Places {
                open,
                waiting: Some(next),
            }) if open == name.id => {
                self.started.insert(
                    command,
                    Places {
                        open: next,
                        waiting: None,
                    },
                );
            }
            Some(Places {
                open,
                waiting: None,
            }) if open == name.id => {
                self.started.remove(&command);
            }
            _ => {}
        }
    }

    /// Whether another message of `command` that this node starts has a
    /// place: none is held, or one is and none waits behind it.
    pub(crate) fn has_place(&self, command: Command) -> bool {
        self.places(command)
            .is_none_or(|places| places.waiting.is_none())
    }

    /// Hand the scheduler message `id` of `command`, which this node
    /// starts. The first of a command opens in its turn; a second waits
    /// for the first to leave.
    ///
    /// # Errors
    ///
    /// [`Untaken`]: nothing was taken.
    pub(crate) fn start(
        &mut self,
        now: Duration,
        id: MessageId,
        command: Command,
        payload: Arc<[u8]>,
    ) -> Result<(), Untaken> {
        let message = self.placed(id, false, command, payload, None)?;
        let places = match self.places(command) {
            None => Places {
                open: id,
                waiting: None,
            },
            Some(Places {
                open,
                waiting: None,
            }) => Places {
                open,
                waiting: Some(id),
            },
            Some(_) => {
                return Err(Untaken::Full {
                    held: PLACES_A_COMMAND,
                })
            }
        };
        let after = places.waiting.map(|_| places.open);
        self.sender
            .push(now, message, after)
            .map_err(|full| Untaken::Full { held: full.held })?;
        self.started.insert(command, places);
        Ok(())
    }

    /// Hand the scheduler message `id` of `command` for a carrier to send
    /// by windows. Its command's open place is its own while it is held.
    ///
    /// # Errors
    ///
    /// [`Untaken::Open`] when a message of the command is held already.
    pub(crate) fn carry(
        &mut self,
        now: Duration,
        id: MessageId,
        command: Command,
        payload: Arc<[u8]>,
    ) -> Result<(), Untaken> {
        let message = self.placed(id, false, command, payload, None)?;
        if self.places(command).is_some() {
            return Err(Untaken::Open);
        }
        self.sender
            .carry(now, message)
            .map_err(|full| Untaken::Full { held: full.held })?;
        let places = Places {
            open: id,
            waiting: None,
        };
        self.started.insert(command, places);
        Ok(())
    }

    /// The message as the scheduler takes it: within the cap in force for
    /// its command, or within `bound` for a reply whose size its request
    /// fixed and its owner bounds.
    fn placed(
        &self,
        id: MessageId,
        reply: bool,
        command: Command,
        payload: Arc<[u8]>,
        bound: Option<u64>,
    ) -> Result<Placed, Untaken> {
        let cap = self
            .cap_in_force(command)
            .or_else(|| bound.map(Cap::of_bytes))
            .ok_or(Untaken::OverCap { max: 0 })?;
        Outgoing::new(id, reply, command.link(), payload)
            .map_err(|_| Untaken::TooLong)?
            .under(cap)
            .map_err(|_| Untaken::OverCap {
                max: usize::try_from(cap.largest().get()).unwrap_or(usize::MAX),
            })
    }

    /// The peer's request `id`, answered by `answer`, is delivered to its
    /// owner: it takes a place for its reply, which it holds until the
    /// reply's last cell is cut ([`Self::finished`]). That is before the
    /// peer can hold the reply whole, so a peer that waits for a reply
    /// before it asks again always finds the place free.
    ///
    /// # Errors
    ///
    /// [`PastTable`]: the session closes.
    pub(crate) fn owe(&mut self, answer: Command, id: MessageId) -> Result<(), PastTable> {
        let most = LINK_COMMANDS.owed(answer.link());
        let owed = self.owed.get(&answer).map_or(0, Vec::len);
        if owed >= most {
            return Err(PastTable { answer, owed });
        }
        self.owed
            .entry(answer)
            .or_default()
            .push(Owed { id, handed: None });
        Ok(())
    }

    /// Hand the scheduler the reply `command` to the peer's request `id`,
    /// into the place the request took at delivery ([`Self::owe`]).
    /// `bound` is the owner's bound on a reply whose size its request
    /// fixed.
    ///
    /// # Errors
    ///
    /// [`Untaken`]: nothing was taken. Never for room.
    pub(crate) fn answer(
        &mut self,
        now: Duration,
        id: MessageId,
        command: Command,
        payload: Arc<[u8]>,
        bound: Option<u64>,
    ) -> Result<(), Untaken> {
        let message = self.placed(id, true, command, payload, bound)?;
        let cap = message.cap();
        let Some(owed) = self.owed.get_mut(&command) else {
            return Err(Untaken::Unplaced);
        };
        let Some(at) = owed
            .iter()
            .position(|place| place.id == id && place.handed.is_none())
        else {
            return Err(Untaken::Unplaced);
        };
        owed[at].handed = Some(cap);
        // The sender's room counts every reply this session may owe, and
        // this reply had a place that was not yet in the sender.
        self.sender
            .push(now, message, None)
            .expect("a reply's place is one the sender's room counts");
        Ok(())
    }

    /// The most payload bytes the scheduler holds under the caps in
    /// force (`WSZ-7`): two messages of each command this node starts,
    /// each at its cap, and each reply it owes at its cap. A reply whose
    /// size its request fixed counts from when its owner hands it over,
    /// at the owner's bound.
    #[cfg(any(test, feature = "harness"))]
    pub(crate) fn send_bound(&self) -> u64 {
        let started = self.caps.on_link().started_bound();
        let replies = Command::ALL.iter().map(|command| {
            let owed = LINK_COMMANDS.owed(command.link());
            match self.cap_in_force(*command) {
                Some(cap) => u64::from(cap.largest().get())
                    .saturating_mul(u64::try_from(owed).unwrap_or(u64::MAX)),
                None => self
                    .owed
                    .get(command)
                    .into_iter()
                    .flatten()
                    .filter_map(|place| place.handed)
                    .map(|cap| u64::from(cap.largest().get()))
                    .fold(0, u64::saturating_add),
            }
        });
        replies.fold(started, u64::saturating_add)
    }

    /// Move the cells that are due at `now` into the connector's queue
    /// while it has room, and say what is waited for next. The deadlines'
    /// clock follows the connector's writer: it stops while that waits on
    /// this node's own upload limiter.
    pub(crate) fn pump(&mut self, now: Duration, send: &SendHalf) -> Pumped {
        self.hear(now, send);
        let mut due = None;
        while send.fits(Lane::Paced, SEND_CELL_LEN) {
            // The writer runs beside this loop: it may take the cell
            // this loop queued a moment ago, and the lane then has room
            // again. Room is the acknowledgement here as above.
            self.sender.cell_taken();
            match self.sender.poll(now) {
                Poll::Cell(cut) => {
                    if let Some(name) = cut.finished() {
                        self.finished(name);
                    }
                    if send.try_send(Lane::Paced, cut.into_bytes()).is_err() {
                        // The queue closed under this lock's holder: the
                        // session is ending, and nothing more leaves.
                        break;
                    }
                }
                Poll::Due(at) => {
                    due = Some(at);
                    break;
                }
                Poll::Idle => break,
            }
        }
        Pumped {
            due,
            deadline: self.sender.next_deadline(),
        }
    }

    /// Tell the scheduler what the connector's writer has done since it
    /// was last asked: whether it waits on this node's own upload limiter,
    /// which stops the deadlines' clock, and which lanes have room. A lane
    /// with room has taken the unit it held. That is the only
    /// acknowledgement: asking the scheduler for the next unit does not
    /// meet a deadline.
    fn hear(&mut self, now: Duration, send: &SendHalf) {
        let limited = send.limited();
        if limited != self.limited {
            self.limited = limited;
            if limited {
                self.sender.pause(now);
            } else {
                self.sender.resume(now);
            }
        }
        if send.fits(Lane::Window, WINDOW_LEN) {
            self.sender.window_taken();
        }
        if send.fits(Lane::Paced, SEND_CELL_LEN) {
            self.sender.cell_taken();
        }
    }

    /// Whether every message the scheduler holds is within its deadline,
    /// read after the connector's writer is heard ([`Self::hear`]): a
    /// last cell the writer has taken is not late, whichever of the two
    /// the task learns of first.
    ///
    /// # Errors
    ///
    /// [`Late`]: the session closes.
    pub(crate) fn expire_sends(&mut self, now: Duration, send: &SendHalf) -> Result<(), Late> {
        self.hear(now, send);
        self.sender.expire(now)
    }

    /// One carrier window into the connector's queue: the next cells of
    /// the carried message `id` and dummies for the rest, or all dummies.
    /// Nothing of the message moves when the queue has no room for it.
    ///
    /// # Errors
    ///
    /// [`PushError`]: the window lane holds a window, or the queue is
    /// closed.
    pub(crate) fn window(
        &mut self,
        now: Duration,
        send: &SendHalf,
        id: Option<MessageId>,
    ) -> Result<(), PushError> {
        if send.is_closed() {
            return Err(PushError::Closed);
        }
        if !send.fits(Lane::Window, WINDOW_LEN) {
            return Err(PushError::Full);
        }
        self.sender.window_taken();
        let cut = self.sender.window(now, id);
        if let Some(name) = cut.finished() {
            self.finished(name);
        }
        send.try_send(Lane::Window, cut.into_bytes())
    }

    /// The carrier gives up the carried message `id`. `true` when its
    /// opening cell has been sent: the peer holds a message that will not
    /// end. Its place ends either way when the scheduler still held it.
    pub(crate) fn drop_carried(&mut self, now: Duration, id: MessageId) -> bool {
        let name = Name { id, reply: false };
        let open = self.sender.carried_open(id);
        let held = self.sender.holds(name);
        self.sender.drop_carried(now, id);
        if held {
            self.finished(name);
        }
        open
    }
}

/// Why a session request was not registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unasked {
    /// The session has used every id. The caller closes it.
    IdsSpent,
    /// The receive side took no entitlement.
    Refused(RequestRefused),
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
pub(crate) enum Read {
    /// A whole message, with the charge its bytes are held under.
    Message(Message, Charge),
    /// The bytes given so far end inside a cell, or are used up.
    More,
}

/// Why reading closes the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The session's first bytes are not a cell: the frame signature of
    /// the framing before the cell layer, or bytes the cell codec refuses
    /// before any cell was read. The peer is on another wire, and is not
    /// judged for it.
    NotThisWire,
    /// The link layer's close.
    Link(Close),
    /// A request past the command table (`WSZ-5`).
    PastTable(PastTable),
}

/// Whether `bytes`, a session's first, open with the frame signature of
/// the framing before the cell layer. Such a frame's first seven bytes
/// read as the header of an 8,449-byte opening cell, so without this the
/// session would wait for a cell that never completes and close on a
/// timer, with a cause that names the wrong thing.
fn is_old_framing(bytes: &[u8]) -> bool {
    bytes.starts_with(&LEVIN_SIGNATURE.to_le_bytes())
}

/// Read cells from `unread` until a message is whole or the bytes run out.
/// A dummy, an opening cell and a continuing cell each change nothing the
/// caller acts on.
///
/// # Errors
///
/// [`Refused`]: the session closes.
pub(crate) fn read(
    state: &mut LinkState,
    now: Duration,
    unread: &mut Unread,
) -> Result<Read, Refused> {
    loop {
        if !unread.heard && is_old_framing(unread.rest()) {
            return Err(Refused::NotThisWire);
        }
        let received = state
            .receiver
            .receive(now, unread.rest())
            .map_err(|close| match close {
                Close::Cell(_) if !unread.heard => Refused::NotThisWire,
                close => Refused::Link(close),
            })?;
        match received {
            Received::Incomplete => return Ok(Read::More),
            Received::Cell { event, consumed } => {
                unread.heard = true;
                unread.at = unread.at.saturating_add(consumed).min(unread.bytes.len());
                if let Event::Delivered(message, charge) = event {
                    // A request takes its reply's place as it is
                    // delivered, or closes the session.
                    let answer = (!message.reply)
                        .then(|| LINK_COMMANDS.answer_to(message.command))
                        .flatten()
                        .and_then(|answer| Command::from_wire(u32::from(answer.get())));
                    if let Some(answer) = answer {
                        state.owe(answer, message.id).map_err(Refused::PastTable)?;
                    }
                    return Ok(Read::Message(message, charge));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use shekyl_capped_stream::StreamEnds;
    use shekyl_levin::{
        Command, RequestBundleBodies, TipCaps, LINK_COMMANDS, MAX_UNFINISHED_MESSAGES,
        REQUESTS_IN_FLIGHT_BUNDLE_BODIES, REQUEST_TABLE_CAPACITY,
    };
    use shekyl_link::{MessageId, PLACES_A_COMMAND};
    use shekyl_transport_layer::{CloseCause, CloseKind, Direction, SocketId};

    use super::{Link, Unasked, CONNECTOR_QUEUE, SEND_CELL_LEN, SEND_ROOM};
    use crate::endpoint::Endpoint;
    use crate::handle::{Control, Request, RequestId, SendRefused, SessionHandle};

    /// The layer as a handle reaches it: what the session was asked to
    /// close with.
    #[derive(Default)]
    struct Recorded {
        closes: Mutex<Vec<CloseCause>>,
    }

    impl Recorded {
        fn closes(&self) -> Vec<CloseKind> {
            let closes = self.closes.lock().expect("closes");
            closes.iter().map(|cause| cause.kind()).collect()
        }
    }

    impl Control for Recorded {
        fn close(&self, _id: SocketId, cause: CloseCause) {
            self.closes.lock().expect("closes").push(cause);
        }

        fn now(&self) -> Duration {
            Duration::from_secs(1)
        }

        fn held(&self, _command: Command, _held: Duration) {}
    }

    /// A session whose connector takes each cell as it is queued. The
    /// ends keep the queue open.
    fn session() -> (SessionHandle, Arc<Link>, Arc<Recorded>, StreamEnds) {
        let ends = StreamEnds::open(CONNECTOR_QUEUE);
        let link = Arc::new(Link::new(
            TipCaps::of_empty_sections(),
            Duration::from_secs(1),
            ends.session.send_half(),
        ));
        let recorded = Arc::new(Recorded::default());
        let handle = SessionHandle::new(
            SocketId::from_ffi(1).expect("one is an id"),
            Endpoint::Clearnet {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                port: 18_080,
                direction: Direction::Outbound,
            },
            Arc::clone(&recorded) as Arc<dyn Control>,
            Arc::clone(&link),
        );
        (handle, link, recorded, ends)
    }

    /// A 2016, of which a session may have four awaiting replies.
    fn bundle_bodies() -> Request {
        Request::BundleBodies {
            request: RequestBundleBodies {
                hashes: vec![[1; 32]],
            },
            answer_cap: 100_000,
        }
    }

    /// A session that has given out every message id refuses the next
    /// request as [`SendRefused::Closed`] and asks the layer to close it
    /// as this node's own close, [`CloseKind::LocalClose`]. Nothing is
    /// queued for the refused request, the counter stays at its end, and
    /// the request that still waits under id 1 keeps its place: the id is
    /// not given out a second time. The request before the end goes out
    /// under the last id, `u32::MAX`.
    ///
    /// The counter is put one short of its end here; a session reaches it
    /// only by sending four thousand million messages.
    ///
    /// Red edit: in `LinkState::mint`, `wrapping_add(1)` for
    /// `checked_add(1)?`. The request past the end is then sent, under the
    /// dummy's id 0, and the one after it is given id 1 again.
    #[test]
    fn a_session_out_of_message_ids_refuses_the_request_and_closes() {
        let (handle, link, recorded, ends) = session();
        let sent = || {
            let taken = ends.writer_queue.pop_now()?;
            ends.writer_queue.release(&taken);
            Some(taken.bytes.len())
        };
        let first = handle.request(&bundle_bodies()).expect("the first id");
        assert_eq!(first, RequestId::of(MessageId::new(1)), "ids start at 1");
        assert_eq!(sent(), Some(SEND_CELL_LEN));

        link.lock().last_id = u32::MAX - 1;
        let last = handle.request(&bundle_bodies()).expect("the last id");
        assert_eq!(last, RequestId::of(MessageId::new(u32::MAX)));
        assert_eq!(link.lock().sender.held(), 1, "the second is held");
        assert!(recorded.closes().is_empty(), "the last id closes nothing");

        // No id is left. Twice: the refusal does not move the counter.
        for _ in 0..2 {
            let refused = handle.request(&bundle_bodies());
            assert!(
                matches!(refused, Err(SendRefused::Closed)),
                "a request past the last id was not refused as closed: {refused:?}"
            );
            assert_eq!(
                (sent(), link.lock().sender.held()),
                (None, 1),
                "a request was taken with no id left to give it"
            );
            assert_eq!(link.lock().last_id, u32::MAX, "the counter left its end");
        }
        assert_eq!(
            recorded.closes(),
            [CloseKind::LocalClose, CloseKind::LocalClose],
            "each refusal asks for the session's close, as this node's own"
        );

        // Ids 1 and `u32::MAX` are the two requests in the table, and the
        // refused ones registered nothing under any id.
        let mut link = link.lock();
        assert!(link.receiver.withdraw(MessageId::new(1)));
        assert!(link.receiver.withdraw(MessageId::new(u32::MAX)));
        assert!(!link.receiver.withdraw(MessageId::DUMMY));
        assert_eq!(link.receiver.charged().requested, 0);
    }

    /// The session's own requests, 1001 and 1002, meet the same end:
    /// [`Unasked::IdsSpent`], on which the task closes the session
    /// (`Task::ask`), and nothing is registered.
    ///
    /// Red edit: as above; the 1002 is then registered under id 0.
    #[test]
    fn a_session_out_of_message_ids_does_not_ask_its_own_request() {
        let (_handle, link, _recorded, _ends) = session();
        let mut link = link.lock();
        link.last_id = u32::MAX;
        let asked = link.ask(Command::TimedSync, Duration::from_secs(1));
        assert_eq!(asked, Err(Unasked::IdsSpent));
        assert_eq!(link.last_id, u32::MAX);
        assert_eq!(link.receiver.charged().requested, 0);
    }
    /// Every place the table gives is held at once: each reply this node
    /// may owe, four bundle-body replies among them, and two messages of
    /// each command it may start. `SEND_ROOM` is their sum, so the last
    /// hand-over still finds room, and a reply is never refused for it
    /// (`WSZ-5`). One more request of a command is then past the table.
    ///
    /// Red edit: in `Link::new`, give the sender `SEND_ROOM - 1`. The
    /// last hand-over is refused.
    #[test]
    fn every_place_the_table_gives_is_held_at_once() {
        let (_handle, link, _recorded, _ends) = session();
        let mut state = link.lock();
        let now = Duration::from_secs(1);
        let byte = || -> Arc<[u8]> { Arc::from([0u8].as_slice()) };
        let mut last = 0;
        let mut id = || {
            last += 1;
            MessageId::new(last)
        };
        let mut owed = 0;
        for command in Command::ALL {
            let most = LINK_COMMANDS.owed(command.link());
            for _ in 0..most {
                let asked = id();
                state.owe(command, asked).expect("a place");
                state
                    .answer(now, asked, command, byte(), Some(1))
                    .expect("room for an owed reply");
                owed += 1;
            }
            if most > 0 {
                state.owe(command, id()).expect_err("past the table");
            }
        }
        assert_eq!(owed, REQUEST_TABLE_CAPACITY + 1);
        assert_eq!(
            LINK_COMMANDS.owed(Command::ResponseBundleBodies.link()),
            REQUESTS_IN_FLIGHT_BUNDLE_BODIES
        );
        let mut started = 0;
        for command in Command::ALL {
            // A command that only answers is never started.
            if matches!(
                command,
                Command::ResponseHeaders
                    | Command::ResponseBodies
                    | Command::ResponseBundleBodies
                    | Command::ResponseTxpoolComplement
            ) {
                continue;
            }
            for _ in 0..PLACES_A_COMMAND {
                state
                    .start(now, id(), command, byte())
                    .expect("a command's own place");
                started += 1;
            }
        }
        assert_eq!(started, PLACES_A_COMMAND * (MAX_UNFINISHED_MESSAGES + 1));
        assert_eq!(state.sender.held(), SEND_ROOM);
    }

    /// The connector's writer runs beside the pump and may take a cell
    /// the pump queued a moment ago, while the pump still loops: the lane
    /// has room again, and that room is the cell's acknowledgement. Two
    /// one-cell messages are due at every pump here, and a thread takes
    /// each cell as fast as it can.
    ///
    /// Red edit: in `LinkState::pump`, drop the `cell_taken` inside the
    /// loop. The scheduler is asked for a cell while it still holds the
    /// last one as leaving, and the pump panics.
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
        let (_handle, link, _recorded, ends) = session();
        let send = ends.session.send_half();
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let _done = Done(&done);
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    if let Some(taken) = ends.writer_queue.pop_now() {
                        ends.writer_queue.release(&taken);
                    }
                }
            });
            let mut last = 0;
            for pump in 0..PUMPS {
                let now = Duration::from_secs(u64::from(pump) + 1);
                let mut state = link.lock();
                for _ in 0..PLACES_A_COMMAND {
                    last += 1;
                    // A place still taken holds the message back; the
                    // next pump brings another.
                    let _held = state.start(
                        now,
                        MessageId::new(last),
                        Command::TimedSync,
                        Arc::from([0u8].as_slice()),
                    );
                }
                state.pump(now, &send);
            }
        });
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
        let (_handle, link, _recorded, ends) = session();
        let send = ends.session.send_half();
        let mut state = link.lock();
        let now = Duration::from_secs(1);
        state
            .start(
                now,
                MessageId::new(1),
                Command::TimedSync,
                Arc::from([0u8].as_slice()),
            )
            .expect("a place");
        state.pump(now, &send);
        let deadline = state.sender.next_deadline().expect("the cell is untaken");
        assert_eq!(
            state.expire_sends(deadline, &send),
            Err(super::Late {
                name: super::Name {
                    id: MessageId::new(1),
                    reply: false
                }
            }),
            "untaken at its deadline"
        );
        let taken = ends.writer_queue.pop_now().expect("the cell");
        ends.writer_queue.release(&taken);
        assert_eq!(state.expire_sends(deadline, &send), Ok(()));
    }
}
