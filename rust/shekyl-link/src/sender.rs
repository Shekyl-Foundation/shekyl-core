// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send scheduler (`WSZ-7`; `LINK_LAYER_LAYOUT.md`, "The send side").
//!
//! A [`Sender`] holds the messages one session has been given to send and
//! says which cell leaves next, and when. It does no I/O and reads no
//! clock: the caller passes `now`, the time since any fixed origin of its
//! own, which must not go back.
//!
//! # What it cannot see
//!
//! A message reaches it as an id, whether it is a reply, the six header
//! bytes and the payload ([`Outgoing`]). It writes the header and never
//! reads it, so what a message is cannot move when its cells leave. The
//! rule that a peer admits one unfinished message a command is the
//! session's, which names the message a new one must follow
//! ([`Sender::push`]'s `after`).
//!
//! # The rules
//!
//! - **One cell size.** Every cell is [`SEND_CELL_LEN`] bytes, a message's
//!   last cell padded up to it. A receiver drops the padding
//!   (`LINK_LAYER_LAYOUT.md` §5, transition 12).
//! - **Turns.** Open messages take turns, one cell each. Cells are one
//!   size, so the turns are byte-fair. A new message joins the round at
//!   its end.
//! - **Pace.** The next cell is due one cell's time after the last, at the
//!   rate of the backlog's age ([`crate::pace`]). A sender with nothing
//!   held keeps one cell's credit, so a first cell leaves at once.
//! - **Deadlines.** Each message has the total deadline a receiver would
//!   hold it to ([`total_deadline`]), from the instant it can first send.
//!   A message has left when the transport has taken its last cell
//!   ([`Sender::cell_taken`], [`Sender::window_taken`]). [`Sender::expire`]
//!   names one that has not, and the session closes. The clock stops
//!   while this node's own upload limiter holds the bytes
//!   ([`Sender::pause`]).
//! - **Windows.** A carrier window is [`WINDOW_CELLS`] cells in one piece:
//!   the next cells of a carried message, and dummy cells for the rest.
//!   It is outside the turns and the pace, and does not count toward the
//!   backlog's age.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use crate::budget::Cap;
use crate::cell::{CellHeader, Flags, MessageId};
use crate::clock::{total_deadline, Clock, RunningTime};
use crate::message::{Command, Declared, MessageHeader};
use crate::pace::{cell_interval, Age, SEND_CELL_BODY, SEND_CELL_LEN, SEND_OPENING_ROOM};

/// The cells of one carrier window (`DAEMON_RELAY_PRIVACY.md` §42).
pub const WINDOW_CELLS: usize = 20;

/// One carrier window's length in bytes.
pub const WINDOW_LEN: usize = WINDOW_CELLS * SEND_CELL_LEN;

/// How many cells a message with a payload of `payload` bytes is cut into.
#[must_use]
pub const fn cells_for(payload: usize) -> usize {
    1 + payload
        .saturating_sub(SEND_OPENING_ROOM)
        .div_ceil(SEND_CELL_BODY)
}

/// How many carrier windows a message with a payload of `payload` bytes
/// takes. Every length takes what its cells need and no window more.
#[must_use]
pub const fn windows_for(payload: usize) -> usize {
    cells_for(payload).div_ceil(WINDOW_CELLS)
}

/// The carrier's window, held by whoever has shown its length to be the
/// scheduler's: a whole number of send cells, [`WINDOW_CELLS`] of them. A
/// carrier builds it once, in a constant, so a change to the cell's
/// length or the window's cannot part them unnoticed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window(());

impl Window {
    /// The window, when `len` is its length in bytes; `None` for any
    /// other.
    #[must_use]
    pub const fn new(len: usize) -> Option<Self> {
        if len.is_multiple_of(SEND_CELL_LEN) && len / SEND_CELL_LEN == WINDOW_CELLS {
            Some(Self(()))
        } else {
            None
        }
    }

    /// The window's length in bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        WINDOW_LEN
    }

    /// The most windows any message within `cap` takes: those of a
    /// message at the cap, since a shorter one never takes more.
    #[must_use]
    pub const fn longest_run(self, cap: Cap) -> usize {
        windows_for(cap.largest().bytes())
    }
}

/// A message that cannot be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CutError {
    /// The payload is longer than a message's four-byte declared length
    /// says (`WSZ-1`).
    #[error("a payload of {len} bytes is longer than a message can declare")]
    OverDeclared {
        /// The payload's length.
        len: usize,
    },
    /// The payload is longer than the cap the message is sent under.
    #[error("a payload of {len} bytes is over the cap of {} it is sent under", cap.largest().get())]
    OverCap {
        /// The payload's length.
        len: usize,
        /// The cap.
        cap: Cap,
    },
}

/// One message to send, as the scheduler takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    id: MessageId,
    reply: bool,
    header: MessageHeader,
    payload: Arc<[u8]>,
}

impl Outgoing {
    /// Message `id` of `command`. `reply` marks an answer, and `id` is
    /// then the request's.
    ///
    /// # Errors
    ///
    /// [`CutError::OverDeclared`] for a payload past `u32::MAX` bytes.
    pub fn new(
        id: MessageId,
        reply: bool,
        command: Command,
        payload: Arc<[u8]>,
    ) -> Result<Self, CutError> {
        let declared = u32::try_from(payload.len())
            .map(Declared::new)
            .map_err(|_| CutError::OverDeclared { len: payload.len() })?;
        Ok(Self {
            id,
            reply,
            header: MessageHeader { command, declared },
            payload,
        })
    }

    /// Every cell of the message, in order, in one piece: what a writer
    /// that sends this one message and nothing beside it puts on the
    /// stream. The cells are the ones a [`Sender`] gives.
    #[must_use]
    pub fn cells(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(cells_for(self.payload.len()) * SEND_CELL_LEN);
        let cap = Cap::new(self.header.declared);
        let mut held = Held {
            message: self,
            cap,
            sent: 0,
            opened: false,
            deadline: Clock::start(Duration::ZERO).at(Duration::ZERO),
        };
        while !held.cut(&mut out) {}
        out
    }

    /// The message's name among those a sender holds.
    #[must_use]
    pub const fn name(&self) -> Name {
        Name {
            id: self.id,
            reply: self.reply,
        }
    }

    /// The message, shown to be within `cap`: the cap in force for its
    /// command, or for a reply the size its request entitled. A
    /// [`Sender`] takes no other, so what it holds is bounded in bytes by
    /// the caps of its places ([`Sender::bound_bytes`]).
    ///
    /// # Errors
    ///
    /// [`CutError::OverCap`] for a payload past the cap.
    pub fn under(self, cap: Cap) -> Result<Placed, CutError> {
        if !cap.admits(self.header.declared) {
            return Err(CutError::OverCap {
                len: self.payload.len(),
                cap,
            });
        }
        Ok(Placed { message: self, cap })
    }
}

/// A message within the cap it is sent under ([`Outgoing::under`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    message: Outgoing,
    cap: Cap,
}

impl Placed {
    /// The message.
    #[must_use]
    pub const fn message(&self) -> &Outgoing {
        &self.message
    }

    /// The cap it is sent under.
    #[must_use]
    pub const fn cap(&self) -> Cap {
        self.cap
    }
}

/// What tells one held message from another: its id, and which of the two
/// id spaces it is in. A reply goes out under its request's id, which the
/// peer gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name {
    /// The id its cells carry.
    pub id: MessageId,
    /// Whether it is a reply.
    pub reply: bool,
}

/// A held message, and how far it has got.
#[derive(Debug)]
struct Held {
    message: Outgoing,
    /// The cap it was taken under.
    cap: Cap,
    /// The payload bytes that have left.
    sent: usize,
    /// Whether the opening cell has left.
    opened: bool,
    /// When it must have fully left.
    deadline: RunningTime,
}

impl Held {
    /// The message's next cell onto `out`; whether it was the last.
    fn cut(&mut self, out: &mut Vec<u8>) -> bool {
        let Outgoing {
            id,
            reply,
            header,
            ref payload,
        } = self.message;
        let room = if self.opened {
            SEND_CELL_BODY
        } else {
            SEND_OPENING_ROOM
        };
        let left = payload.get(self.sent..).unwrap_or_default();
        let last = left.len() <= room;
        let carried = left.get(..room).unwrap_or(left);
        let mut flags = if reply { Flags::REPLY } else { Flags::NONE };
        if !self.opened {
            flags = flags | Flags::OPEN;
        }
        if last {
            flags = flags | Flags::LAST;
        }
        let cell = CellHeader::for_body(flags, id, SEND_CELL_BODY)
            .expect("a cell of the send length is one a reader takes");
        let end = out.len() + SEND_CELL_LEN;
        out.extend_from_slice(&cell.encode());
        if !self.opened {
            out.extend_from_slice(&header.encode());
        }
        out.extend_from_slice(carried);
        // A last cell's padding.
        out.resize(end, 0);
        self.sent += carried.len();
        self.opened = true;
        last
    }

    /// The cells the message still takes.
    fn cells_left(&self) -> usize {
        let left = self.message.payload.len() - self.sent;
        if self.opened {
            left.div_ceil(SEND_CELL_BODY).max(1)
        } else {
            cells_for(left)
        }
    }
}

/// A message whose last cell the sender has cut and the transport has not
/// taken yet: it holds no place, and its deadline still runs.
#[derive(Clone, Copy, Debug)]
struct Leaving {
    name: Name,
    deadline: RunningTime,
}

/// One dummy cell onto `out`.
fn push_dummy(out: &mut Vec<u8>) {
    let cell = CellHeader::for_body(Flags::DUMMY, MessageId::DUMMY, SEND_CELL_BODY)
        .expect("a cell of the send length is one a reader takes");
    let end = out.len() + SEND_CELL_LEN;
    out.extend_from_slice(&cell.encode());
    out.resize(end, 0);
}

/// Bytes the scheduler cut, and the message whose last byte was among
/// them.
///
/// `finished` is the message whose place ends at this cut. Its deadline
/// runs until the transport takes these bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cut {
    bytes: Vec<u8>,
    finished: Option<Name>,
}

impl Cut {
    /// The bytes to hand to the connector.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes, consumed.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The message whose last cell was among [`Self::bytes`], when one was.
    #[must_use]
    pub const fn finished(&self) -> Option<Name> {
        self.finished
    }
}

/// What [`Sender::poll`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Poll {
    /// A cell to hand to the connector now. Its bytes are [`SEND_CELL_LEN`].
    Cell(Cut),
    /// Cells are held and the next is due at this instant.
    Due(Duration),
    /// No paced cell is held.
    Idle,
}

/// The sender holds as many messages as it has room for. Nothing was
/// taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the sender holds {held} messages, which is its room")]
pub struct Full {
    /// The messages held.
    pub held: usize,
}

/// A message did not fully leave within its deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("message {} did not leave in time", name.id.get())]
pub struct Late {
    /// The message.
    pub name: Name,
}

/// One session's send scheduler, for one direction.
#[derive(Debug)]
pub struct Sender {
    /// N: the messages a link carries at once (`WSZ-5`), which a deadline
    /// is read at.
    turns: usize,
    /// The most messages held at once.
    room: usize,
    /// The open messages, in turn order: the front sends next.
    round: VecDeque<Held>,
    /// Messages that follow one still held: each joins the round when the
    /// message it names has left.
    waiting: Vec<(MessageId, Placed)>,
    /// Messages a carrier sends by windows, outside the round.
    carried: Vec<Held>,
    /// The message whose last paced cell the transport has not taken.
    leaving_cell: Option<Leaving>,
    /// The carried message whose last window the transport has not taken.
    leaving_window: Option<Leaving>,
    age: Age,
    /// When the next paced cell may leave.
    due: Duration,
    clock: Clock,
}

impl Sender {
    /// A sender that holds nothing at `now`, for a link that carries
    /// `turns` messages at once, with room for `room` messages.
    #[must_use]
    pub const fn new(turns: usize, room: usize, now: Duration) -> Self {
        Self {
            turns,
            room,
            round: VecDeque::new(),
            waiting: Vec::new(),
            carried: Vec::new(),
            leaving_cell: None,
            leaving_window: None,
            age: Age::new(now),
            due: now,
            clock: Clock::start(now),
        }
    }

    /// How many messages are held: open, waiting and carried.
    #[must_use]
    pub fn held(&self) -> usize {
        self.round.len() + self.waiting.len() + self.carried.len()
    }

    /// The payload bytes held, sent or not: what the messages occupy.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        let held = self.round.iter().chain(&self.carried).map(|h| &h.message);
        held.chain(self.waiting.iter().map(|(_, placed)| &placed.message))
            .map(|message| message.payload.len())
            .sum()
    }

    /// The most payload bytes the held messages could be: the sum of the
    /// caps they were taken under. [`Self::held_bytes`] is never more,
    /// since each message is within its cap ([`Outgoing::under`]).
    #[must_use]
    pub fn bound_bytes(&self) -> u64 {
        let held = self.round.iter().chain(&self.carried).map(|h| h.cap);
        held.chain(self.waiting.iter().map(|(_, placed)| placed.cap))
            .map(|cap| u64::from(cap.largest().get()))
            .sum()
    }

    /// Whether the sender is still cutting `name`: it was given, and its
    /// last cell has not been cut. A message whose last cell is cut and
    /// not yet taken by the transport is absent here. Its deadline runs
    /// until [`Self::cell_taken`] or [`Self::window_taken`].
    #[must_use]
    pub fn holds(&self, name: Name) -> bool {
        let held = self.round.iter().chain(&self.carried).map(|h| &h.message);
        held.chain(self.waiting.iter().map(|(_, placed)| &placed.message))
            .any(|message| message.name() == name)
    }

    fn check_room(&self) -> Result<(), Full> {
        let held = self.held();
        if held >= self.room {
            return Err(Full { held });
        }
        Ok(())
    }

    /// A message enters the round, or the carrier's hands, at `now`: its
    /// deadline runs from here.
    fn hold(&self, placed: Placed, now: Duration) -> Held {
        let Placed { message, cap } = placed;
        let within = total_deadline(message.header.declared, self.turns);
        Held {
            message,
            cap,
            sent: 0,
            opened: false,
            deadline: self.clock.at(now).after(within),
        }
    }

    fn join(&mut self, message: Placed, now: Duration) {
        let backlog = !self.round.is_empty();
        self.age.read(now, backlog);
        if !backlog {
            // One cell's credit and no more, however long nothing was held.
            self.due = self.due.max(now);
        }
        let held = self.hold(message, now);
        self.round.push_back(held);
    }

    /// Take `message` to send in turn. With `after`, it does not open
    /// until the message this node started under that id has left, and its
    /// deadline runs from then; an id that is not held holds nothing back.
    ///
    /// # Errors
    ///
    /// [`Full`]: the sender has no room. Nothing was taken.
    pub fn push(
        &mut self,
        now: Duration,
        message: Placed,
        after: Option<MessageId>,
    ) -> Result<(), Full> {
        self.check_room()?;
        match after.filter(|&id| self.holds(Name { id, reply: false })) {
            Some(id) => self.waiting.push((id, message)),
            None => self.join(message, now),
        }
        Ok(())
    }

    /// The message `left` has left: what waited for it joins the round.
    fn release(&mut self, left: Name, now: Duration) {
        if left.reply {
            return;
        }
        let mut i = 0;
        while i < self.waiting.len() {
            if self.waiting[i].0 == left.id {
                let (_, message) = self.waiting.remove(i);
                self.join(message, now);
            } else {
                i += 1;
            }
        }
    }

    /// The transport has taken the paced cell [`Self::poll`] gave. A
    /// message whose last cell that was has left, and its deadline is met.
    /// The caller does this when the paced lane has room for another cell,
    /// which is when the one it held has left.
    pub const fn cell_taken(&mut self) {
        self.leaving_cell = None;
    }

    /// The transport has taken the window [`Self::window`] gave. The
    /// caller does this when the window lane has room for another window.
    pub const fn window_taken(&mut self) {
        self.leaving_window = None;
    }

    /// The next paced cell, if one is held and due at `now`.
    ///
    /// The caller has taken the cell the previous poll gave
    /// ([`Self::cell_taken`]). The connector's queue holds one paced cell,
    /// so the next cell is asked for only once that one has left. Asking
    /// does not take it: a last cell's deadline runs until `cell_taken`.
    pub fn poll(&mut self, now: Duration) -> Poll {
        assert!(
            self.leaving_cell.is_none(),
            "the cell the previous poll gave has not been taken"
        );
        if self.round.is_empty() {
            self.age.read(now, false);
            return Poll::Idle;
        }
        if now < self.due {
            return Poll::Due(self.due);
        }
        let age = self.age.read(now, true);
        let mut held = self.round.pop_front().expect("the round is not empty");
        let mut bytes = Vec::with_capacity(SEND_CELL_LEN);
        let finished = if held.cut(&mut bytes) {
            let name = held.message.name();
            self.leaving_cell = Some(Leaving {
                name,
                deadline: held.deadline,
            });
            self.release(name, now);
            Some(name)
        } else {
            self.round.push_back(held);
            None
        };
        self.due = self.due.saturating_add(cell_interval(age));
        Poll::Cell(Cut { bytes, finished })
    }

    /// Take `message` for a carrier to send by windows.
    ///
    /// # Errors
    ///
    /// [`Full`]: the sender has no room. Nothing was taken.
    pub fn carry(&mut self, now: Duration, message: Placed) -> Result<(), Full> {
        self.check_room()?;
        let held = self.hold(message, now);
        self.carried.push(held);
        Ok(())
    }

    /// How many windows the carried message `id` still takes; 0 when it is
    /// not held.
    #[must_use]
    pub fn windows_left(&self, id: MessageId) -> usize {
        let carried = self.carried.iter().find(|h| h.message.id == id);
        carried.map_or(0, |h| h.cells_left().div_ceil(WINDOW_CELLS))
    }

    /// Whether the carried message `id` is held with its opening cell
    /// sent: the peer holds a message that must end.
    #[must_use]
    pub fn carried_open(&self, id: MessageId) -> bool {
        self.carried.iter().any(|h| h.message.id == id && h.opened)
    }

    /// One window at `now`: the next cells of the carried message `id`,
    /// and dummy cells for the rest. Exactly [`WINDOW_LEN`] bytes, whatever
    /// it carries, a window of dummies when `id` is `None` or not held.
    ///
    /// The caller has taken the window the previous call gave
    /// ([`Self::window_taken`]). Asking does not take it.
    pub fn window(&mut self, now: Duration, id: Option<MessageId>) -> Cut {
        assert!(
            self.leaving_window.is_none(),
            "the window the previous call gave has not been taken"
        );
        let mut bytes = Vec::with_capacity(WINDOW_LEN);
        let at = id.and_then(|id| self.carried.iter().position(|h| h.message.id == id));
        let mut cells = 0;
        let mut finished = None;
        if let Some(at) = at {
            let mut last = false;
            while cells < WINDOW_CELLS && !last {
                last = self.carried[at].cut(&mut bytes);
                cells += 1;
            }
            if last {
                let left = self.carried.remove(at);
                let name = left.message.name();
                self.leaving_window = Some(Leaving {
                    name,
                    deadline: left.deadline,
                });
                self.release(name, now);
                finished = Some(name);
            }
        }
        while cells < WINDOW_CELLS {
            push_dummy(&mut bytes);
            cells += 1;
        }
        Cut { bytes, finished }
    }

    /// The carrier gives up the carried message `id`. Nothing more of it
    /// is sent.
    pub fn drop_carried(&mut self, now: Duration, id: MessageId) {
        if let Some(at) = self.carried.iter().position(|h| h.message.id == id) {
            let left = self.carried.remove(at);
            self.release(left.message.name(), now);
        }
    }

    /// Stop the deadlines' clock at `now`: this node's own upload limiter
    /// holds the bytes.
    pub const fn pause(&mut self, now: Duration) {
        self.clock.pause(now);
    }

    /// Run the deadlines' clock from `now`.
    pub const fn resume(&mut self, now: Duration) {
        self.clock.resume(now);
    }

    /// Every deadline that runs: the open messages', the carried ones',
    /// and those of the messages whose last bytes the transport has not
    /// taken.
    fn deadlines(&self) -> impl Iterator<Item = Leaving> + '_ {
        let held = self.round.iter().chain(&self.carried).map(|h| Leaving {
            name: h.message.name(),
            deadline: h.deadline,
        });
        held.chain(self.leaving_cell).chain(self.leaving_window)
    }

    /// When, on the caller's clock, the first deadline has passed if
    /// nothing stops the clock. `None` when no message has a deadline
    /// running.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        let first = self.deadlines().map(|l| l.deadline).min()?;
        self.clock.when(first)
    }

    /// Whether every held message is within its deadline at `now`.
    ///
    /// # Errors
    ///
    /// [`Late`]: a message has not fully left in time. The session closes.
    pub fn expire(&self, now: Duration) -> Result<(), Late> {
        let ran = self.clock.at(now);
        match self.deadlines().find(|l| l.deadline.passed(ran)) {
            Some(late) => Err(Late { name: late.name }),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
#[path = "sender_tests.rs"]
mod tests;
