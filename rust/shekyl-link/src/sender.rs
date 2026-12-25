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
//! ([`Sender::push`]'s `after`). Its room is counted by class
//! ([`Class`]), a number the session gives each kind of place and the
//! scheduler never reads a meaning into.
//!
//! # What cannot be done out of order
//!
//! - A message is handed over with a [`Place`], which only
//!   [`Sender::place`] gives and which can be refused. Handing over cannot.
//!   The place returns when the message's last cell is cut, or when it is
//!   dropped unspent.
//! - A cell is asked for through [`Sender::cell_taken`], and a window
//!   through [`Sender::window_taken`]: the caller says the transport took
//!   the last unit, and what it gets back is the one way to ask for the
//!   next. A unit that was given and not taken leaves nothing to ask with.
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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::budget::Cap;
use crate::cell::{CellHeader, Marks, MessageId};
use crate::clock::{total_deadline, Clock, RunningTime};
use crate::message::{Command, Declared, MessageHeader};
use crate::pace::{
    cell_interval, Age, SEND_BODY, SEND_CELL_BODY, SEND_CELL_LEN, SEND_OPENING_ROOM,
};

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
        let mut cutting = Cutting::of(self);
        while !cutting.cut(&mut out) {}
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

/// A message being cut, and how far it has got.
#[derive(Debug)]
struct Cutting {
    message: Outgoing,
    /// The payload bytes that have left.
    sent: usize,
    /// Whether the opening cell has left.
    opened: bool,
}

impl Cutting {
    const fn of(message: Outgoing) -> Self {
        Self {
            message,
            sent: 0,
            opened: false,
        }
    }

    /// The payload bytes still to leave.
    fn left(&self) -> &[u8] {
        self.message.payload.get(self.sent..).unwrap_or_default()
    }

    /// The message's next cell onto `out`; whether it was the last.
    fn cut(&mut self, out: &mut Vec<u8>) -> bool {
        let room = if self.opened {
            SEND_CELL_BODY
        } else {
            SEND_OPENING_ROOM
        };
        let left = self.left();
        let last = left.len() <= room;
        let carried = left.get(..room).unwrap_or(left);
        let marks = Marks {
            open: !self.opened,
            last,
            reply: self.message.reply,
        };
        let cell = CellHeader::of_message(marks, self.message.id, SEND_BODY);
        let end = out.len() + SEND_CELL_LEN;
        out.extend_from_slice(&cell.encode());
        if !self.opened {
            out.extend_from_slice(&self.message.header.encode());
        }
        out.extend_from_slice(carried);
        // A last cell's padding.
        out.resize(end, 0);
        self.sent = self.sent.saturating_add(carried.len());
        self.opened = true;
        last
    }

    /// The cells the message still takes.
    fn cells_left(&self) -> usize {
        let left = self.left().len();
        if self.opened {
            left.div_ceil(SEND_CELL_BODY).max(1)
        } else {
            cells_for(left)
        }
    }
}

/// A held message: what is being cut, under which cap, by when, and the
/// place it holds until its last cell is cut.
#[derive(Debug)]
struct Held {
    cutting: Cutting,
    /// The cap it was taken under.
    cap: Cap,
    /// When it must have fully left.
    deadline: RunningTime,
    place: Place,
}

impl Held {
    const fn name(&self) -> Name {
        self.cutting.message.name()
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
    let cell = CellHeader::dummy(SEND_BODY);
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

/// What [`CellRoom::poll`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Poll {
    /// A cell to hand to the connector now. Its bytes are [`SEND_CELL_LEN`].
    Cell(Cut),
    /// Cells are held and the next is due at this instant.
    Due(Duration),
    /// No paced cell is held.
    Idle,
}

/// Every place of the class is taken. Nothing was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the class's {held} places are taken")]
pub struct Full {
    /// The places of the class that are taken: all it has.
    pub held: usize,
}

/// One kind of place a sender has: a number the session gives it. The
/// scheduler counts places by class and reads nothing else from one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Class(usize);

impl Class {
    /// The class numbered `index` among those a sender was made with.
    #[must_use]
    pub const fn new(index: usize) -> Self {
        Self(index)
    }
}

/// A class's places: how many it has, and how many are out.
#[derive(Debug)]
struct Room {
    most: usize,
    taken: Arc<AtomicUsize>,
}

/// A place for one message, which only [`Sender::place`] gives. It is not
/// `Clone`. Handing a message over spends it ([`Sender::push`],
/// [`Sender::carry`]), and the scheduler then holds it until the message's
/// last cell is cut. Dropped, spent or not, it is its class's to give
/// again.
///
/// ```compile_fail
/// # use shekyl_link::Place;
/// // No place is made but by a sender.
/// let place = Place { class: todo!(), taken: todo!() };
/// ```
///
/// A sender gives one:
///
/// ```
/// # use std::time::Duration;
/// # use shekyl_link::{Class, Place, Sender};
/// # let mut sender = Sender::new(1, &[1], Duration::ZERO);
/// let place: Place = sender.place(Class::new(0)).unwrap();
/// ```
#[derive(Debug)]
pub struct Place {
    class: Class,
    taken: Arc<AtomicUsize>,
}

impl Place {
    /// The class the place is of.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.class
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        // Each place counted itself once when it was given.
        self.taken.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A message did not fully leave within its deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("message {} did not leave in time", name.id.get())]
pub struct Late {
    /// The message.
    pub name: Name,
}

/// A message that follows one still held.
#[derive(Debug)]
struct Waiting {
    /// The message it follows.
    after: MessageId,
    message: Placed,
    place: Place,
}

/// One session's send scheduler, for one direction.
#[derive(Debug)]
pub struct Sender {
    /// N: the messages a link carries at once (`WSZ-5`), which a deadline
    /// is read at.
    turns: usize,
    /// The places of each class, by the class's number.
    rooms: Vec<Room>,
    /// The open messages, in turn order: the front sends next.
    round: VecDeque<Held>,
    /// Messages that follow one still held: each joins the round when the
    /// message it names has left.
    waiting: Vec<Waiting>,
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
    /// `turns` messages at once. `rooms` is how many places each class
    /// has: class 0 first.
    #[must_use]
    pub fn new(turns: usize, rooms: &[usize], now: Duration) -> Self {
        Self {
            turns,
            rooms: rooms
                .iter()
                .map(|&most| Room {
                    most,
                    taken: Arc::new(AtomicUsize::new(0)),
                })
                .collect(),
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

    /// A place of `class`, for one message.
    ///
    /// # Errors
    ///
    /// [`Full`]: every place of the class is taken, or the sender has no
    /// such class.
    pub fn place(&mut self, class: Class) -> Result<Place, Full> {
        let Some(room) = self.rooms.get(class.0) else {
            return Err(Full { held: 0 });
        };
        // Places are given under `&mut self` and returned from anywhere,
        // so the count read here can only have fallen by the time it is
        // raised.
        let held = room.taken.load(Ordering::Relaxed);
        if held >= room.most {
            return Err(Full { held });
        }
        room.taken.fetch_add(1, Ordering::Relaxed);
        Ok(Place {
            class,
            taken: Arc::clone(&room.taken),
        })
    }

    /// Whether [`Self::place`] would give a place of `class` now.
    #[must_use]
    pub fn has_room(&self, class: Class) -> bool {
        self.rooms
            .get(class.0)
            .is_some_and(|room| room.taken.load(Ordering::Relaxed) < room.most)
    }

    /// Every held message: open, carried and waiting.
    fn messages(&self) -> impl Iterator<Item = (&Outgoing, Cap, &Place)> + '_ {
        let cut = self
            .round
            .iter()
            .chain(&self.carried)
            .map(|h| (&h.cutting.message, h.cap, &h.place));
        cut.chain(
            self.waiting
                .iter()
                .map(|w| (&w.message.message, w.message.cap, &w.place)),
        )
    }

    /// How many messages are held: open, waiting and carried.
    #[must_use]
    pub fn held(&self) -> usize {
        self.round.len() + self.waiting.len() + self.carried.len()
    }

    /// The payload bytes held, sent or not: what the messages occupy.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.messages()
            .map(|(message, _, _)| message.payload.len())
            .sum()
    }

    /// The most payload bytes the held messages could be: the sum of the
    /// caps they were taken under. [`Self::held_bytes`] is never more,
    /// since each message is within its cap ([`Outgoing::under`]).
    #[must_use]
    pub fn bound_bytes(&self) -> u64 {
        self.messages()
            .map(|(_, cap, _)| u64::from(cap.largest().get()))
            .sum()
    }

    /// [`Self::bound_bytes`] of the messages that hold a place of `class`.
    #[must_use]
    pub fn class_bound(&self, class: Class) -> u64 {
        self.messages()
            .filter(|(_, _, place)| place.class == class)
            .map(|(_, cap, _)| u64::from(cap.largest().get()))
            .sum()
    }

    /// Whether the sender is still cutting `name`: it was given, and its
    /// last cell has not been cut. A message whose last cell is cut and
    /// not yet taken by the transport is absent here. Its deadline runs
    /// until [`Self::cell_taken`] or [`Self::window_taken`].
    #[must_use]
    pub fn holds(&self, name: Name) -> bool {
        self.messages()
            .any(|(message, _, _)| message.name() == name)
    }

    /// A message enters the round, or the carrier's hands, at `now`: its
    /// deadline runs from here.
    fn hold(&self, placed: Placed, place: Place, now: Duration) -> Held {
        let Placed { message, cap } = placed;
        let within = total_deadline(message.header.declared, self.turns);
        Held {
            cutting: Cutting::of(message),
            cap,
            deadline: self.clock.at(now).after(within),
            place,
        }
    }

    fn join(&mut self, message: Placed, place: Place, now: Duration) {
        let backlog = !self.round.is_empty();
        self.age.read(now, backlog);
        if !backlog {
            // One cell's credit and no more, however long nothing was held.
            self.due = self.due.max(now);
        }
        let held = self.hold(message, place, now);
        self.round.push_back(held);
    }

    /// Take `message`, into `place`, to send in turn. With `after`, it
    /// does not open until the message this node started under that id
    /// has left, and its deadline runs from then; an id that is not held
    /// holds nothing back. Nothing is refused: the place was the room.
    ///
    /// ```compile_fail
    /// # use std::{sync::Arc, time::Duration};
    /// # use shekyl_link::{Cap, Command, Declared, MessageId, Outgoing, Sender};
    /// # let mut sender = Sender::new(1, &[1], Duration::ZERO);
    /// # let message = Outgoing::new(MessageId::new(1), false, Command::new(1), Arc::from([0u8].as_slice()))
    /// #     .unwrap().under(Cap::new(Declared::new(1))).unwrap();
    /// // A message is not handed over without a place.
    /// sender.push(Duration::ZERO, message, None);
    /// ```
    ///
    /// With a place, the same hand-over builds:
    ///
    /// ```
    /// # use std::{sync::Arc, time::Duration};
    /// # use shekyl_link::{Cap, Class, Command, Declared, MessageId, Outgoing, Sender};
    /// # let mut sender = Sender::new(1, &[1], Duration::ZERO);
    /// # let message = Outgoing::new(MessageId::new(1), false, Command::new(1), Arc::from([0u8].as_slice()))
    /// #     .unwrap().under(Cap::new(Declared::new(1))).unwrap();
    /// let place = sender.place(Class::new(0)).unwrap();
    /// sender.push(Duration::ZERO, place, message, None);
    /// ```
    pub fn push(&mut self, now: Duration, place: Place, message: Placed, after: Option<MessageId>) {
        match after.filter(|&id| self.holds(Name { id, reply: false })) {
            Some(after) => self.waiting.push(Waiting {
                after,
                message,
                place,
            }),
            None => self.join(message, place, now),
        }
    }

    /// The message `left` has left: what waited for it joins the round.
    fn release(&mut self, left: Name, now: Duration) {
        if left.reply {
            return;
        }
        let (joining, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiting)
            .into_iter()
            .partition(|waiting| waiting.after == left.id);
        self.waiting = waiting;
        for Waiting { message, place, .. } in joining {
            self.join(message, place, now);
        }
    }

    /// The transport has taken the paced cell the last poll gave: a
    /// message whose last cell that was has left, and its deadline is
    /// met. The caller says so when the paced lane has room for another
    /// cell, which is when the one it held has left. What comes back is
    /// the way to ask for the next cell, once.
    ///
    /// ```compile_fail
    /// # use std::time::Duration;
    /// # use shekyl_link::Sender;
    /// # let mut sender = Sender::new(1, &[1], Duration::ZERO);
    /// let room = sender.cell_taken();
    /// let first = room.poll(Duration::ZERO);
    /// // A cell is not asked for twice on one acknowledgement.
    /// let second = room.poll(Duration::ZERO);
    /// ```
    ///
    /// Asked once, it builds:
    ///
    /// ```
    /// # use std::time::Duration;
    /// # use shekyl_link::Sender;
    /// # let mut sender = Sender::new(1, &[1], Duration::ZERO);
    /// let room = sender.cell_taken();
    /// let first = room.poll(Duration::ZERO);
    /// ```
    pub const fn cell_taken(&mut self) -> CellRoom<'_> {
        self.leaving_cell = None;
        CellRoom(self)
    }

    /// The transport has taken the window the last call gave. The caller
    /// says so when the window lane has room for another window. What
    /// comes back is the way to ask for the next window, once.
    pub const fn window_taken(&mut self) -> WindowRoom<'_> {
        self.leaving_window = None;
        WindowRoom(self)
    }

    /// The next paced cell, if one is held and due at `now`.
    fn poll(&mut self, now: Duration) -> Poll {
        let Some(front) = self.round.front_mut() else {
            self.age.read(now, false);
            return Poll::Idle;
        };
        if now < self.due {
            return Poll::Due(self.due);
        }
        let age = self.age.read(now, true);
        let mut bytes = Vec::with_capacity(SEND_CELL_LEN);
        let finished = if front.cutting.cut(&mut bytes) {
            let name = front.name();
            self.leaving_cell = Some(Leaving {
                name,
                deadline: front.deadline,
            });
            // Its place returns as it leaves the round.
            self.round.pop_front();
            self.release(name, now);
            Some(name)
        } else {
            self.round.rotate_left(1);
            None
        };
        self.due = self.due.saturating_add(cell_interval(age));
        Poll::Cell(Cut { bytes, finished })
    }

    /// Take `message`, into `place`, for a carrier to send by windows.
    /// Nothing is refused: the place was the room.
    pub fn carry(&mut self, now: Duration, place: Place, message: Placed) {
        let held = self.hold(message, place, now);
        self.carried.push(held);
    }

    /// How many windows the carried message `id` still takes; 0 when it is
    /// not held.
    #[must_use]
    pub fn windows_left(&self, id: MessageId) -> usize {
        let carried = self.carried.iter().find(|h| h.name().id == id);
        carried.map_or(0, |h| h.cutting.cells_left().div_ceil(WINDOW_CELLS))
    }

    /// Whether the carried message `id` is held with its opening cell
    /// sent: the peer holds a message that must end.
    #[must_use]
    pub fn carried_open(&self, id: MessageId) -> bool {
        self.carried
            .iter()
            .any(|h| h.name().id == id && h.cutting.opened)
    }

    /// One window at `now`: the next cells of the carried message `id`,
    /// and dummy cells for the rest.
    fn window(&mut self, now: Duration, id: Option<MessageId>) -> Cut {
        let mut bytes = Vec::with_capacity(WINDOW_LEN);
        let at = id.and_then(|id| self.carried.iter().position(|h| h.name().id == id));
        let mut cells = 0;
        let mut finished = None;
        if let Some((at, held)) = at.and_then(|at| Some((at, self.carried.get_mut(at)?))) {
            let mut last = false;
            while cells < WINDOW_CELLS && !last {
                last = held.cutting.cut(&mut bytes);
                cells += 1;
            }
            if last {
                let name = held.name();
                self.leaving_window = Some(Leaving {
                    name,
                    deadline: held.deadline,
                });
                // Its place returns as it leaves the carrier's hands.
                drop(self.carried.remove(at));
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
    /// is sent, and its place returns.
    pub fn drop_carried(&mut self, now: Duration, id: MessageId) {
        if let Some(at) = self.carried.iter().position(|h| h.name().id == id) {
            let left = self.carried.remove(at);
            self.release(left.name(), now);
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
            name: h.name(),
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

/// The paced lane has room: the transport took the cell it held
/// ([`Sender::cell_taken`]). It asks for the next cell, once.
#[derive(Debug)]
pub struct CellRoom<'a>(&'a mut Sender);

impl CellRoom<'_> {
    /// The next paced cell, if one is held and due at `now`. Asking does
    /// not take it: a last cell's deadline runs until the next
    /// [`Sender::cell_taken`].
    #[must_use]
    pub fn poll(self, now: Duration) -> Poll {
        self.0.poll(now)
    }
}

/// The window lane has room: the transport took the window it held
/// ([`Sender::window_taken`]). It asks for the next window, once.
#[derive(Debug)]
pub struct WindowRoom<'a>(&'a mut Sender);

impl WindowRoom<'_> {
    /// One window at `now`: the next cells of the carried message `id`,
    /// and dummy cells for the rest. Exactly [`WINDOW_LEN`] bytes,
    /// whatever it carries, a window of dummies when `id` is `None` or
    /// not held. Asking does not take it.
    #[must_use]
    pub fn window(self, now: Duration, id: Option<MessageId>) -> Cut {
        self.0.window(now, id)
    }
}

#[cfg(test)]
#[path = "sender_tests.rs"]
mod tests;
