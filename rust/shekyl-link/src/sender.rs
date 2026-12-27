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
//! - A message is handed over with a [`Place`]. Only [`Sender::open`]
//!   makes places, all of them at once, so the places there are bound what
//!   it holds. Handing over cannot be refused. The place comes back with
//!   the message's last cell ([`Finished`]), for the session to give out
//!   again.
//! - A cell is cut only while the sender holds the paced lane's [`Took`],
//!   and a window only while it holds the window lane's. Each lane has one,
//!   made with the sender. A cut unit carries it to the queue, and only the
//!   queue, which holds the [`QueueKey`], takes it out, when the transport
//!   has taken the unit; the caller hands it back ([`Sender::cell_taken`],
//!   [`Sender::window_taken`]). A unit that was given and not taken leaves
//!   nothing to cut with.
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
use std::marker::PhantomData;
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
    places: Spent,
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

/// The paced lane: one cell at a time.
#[derive(Debug)]
pub enum CellLane {}

/// The window lane: one carrier window at a time.
#[derive(Debug)]
pub enum WindowLane {}

/// The transport took the unit its lane held: what the sender cuts the
/// lane's next unit with. Each lane has one, made with its [`Sender`]; it
/// leaves in the unit it cut ([`Cut`]), and only the queue that holds the
/// [`QueueKey`] takes it out again.
///
/// ```compile_fail
/// # use shekyl_link::{CellLane, Took};
/// // No report is made but by a sender.
/// let took: Took<CellLane> = Took(Default::default());
/// ```
#[derive(Debug)]
pub struct Took<L>(PhantomData<L>);

impl<L> Took<L> {
    const fn new() -> Self {
        Self(PhantomData)
    }
}

/// The one key that opens a [`Cut`]: made once, with its [`Sender`], and
/// moved into the queue that carries the sender's units to the transport.
#[derive(Debug)]
pub struct QueueKey(());

/// One unit the scheduler cut, a cell or a window, carrying its lane's
/// [`Took`] to the queue.
#[derive(Debug)]
pub struct Cut<L> {
    bytes: Vec<u8>,
    took: Took<L>,
}

impl<L> Cut<L> {
    /// The bytes to hand to the connector.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes, and the lane's report, which goes back to the sender
    /// once the transport has taken them. Only the queue's key opens one.
    #[must_use]
    pub fn open(self, key: &QueueKey) -> (Vec<u8>, Took<L>) {
        let QueueKey(()) = *key;
        (self.bytes, self.took)
    }
}

/// The places a message held, back with its last cell: one, or two for a
/// carried message ([`Sender::carry`]).
#[derive(Debug)]
pub struct Spent {
    first: Place,
    second: Option<Place>,
}

impl Spent {
    /// The places.
    #[must_use]
    pub fn places(self) -> (Place, Option<Place>) {
        (self.first, self.second)
    }
}

/// A message whose last cell the scheduler cut, with the places it held.
/// Its deadline runs until the transport takes the cell
/// ([`Sender::cell_taken`], [`Sender::window_taken`]).
#[derive(Debug)]
pub struct Finished {
    /// The message.
    pub name: Name,
    /// Its places.
    pub places: Spent,
}

/// What [`Sender::poll`] found.
#[derive(Debug)]
pub enum Poll {
    /// A cell to hand to the queue now. Its bytes are [`SEND_CELL_LEN`].
    Cell {
        /// The cell.
        cut: Cut<CellLane>,
        /// The message whose last cell it is, when it is one.
        finished: Option<Finished>,
    },
    /// Cells are held and the next is due at this instant.
    Due(Duration),
    /// No paced cell is held.
    Idle,
    /// The paced lane holds a cell the transport has not taken.
    Untaken,
}

/// One window, and the carried message it finished, if it did.
#[derive(Debug)]
pub struct WindowCut {
    /// The window, [`WINDOW_LEN`] bytes.
    pub cut: Cut<WindowLane>,
    /// The message whose last cell it carried, when it did.
    pub finished: Option<Finished>,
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

    /// The class's number.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0
    }
}

/// A place for one message. Only [`Sender::open`] makes one, so a sender's
/// places are all there are. It is not `Clone`. Handing a message over
/// spends it ([`Sender::push`], [`Sender::carry`]), and it comes back with
/// the message's last cell ([`Finished`]).
///
/// ```compile_fail
/// # use shekyl_link::Place;
/// // No place is made but by a sender.
/// let place = Place { class: todo!() };
/// ```
///
/// A sender gives them all when it is made:
///
/// ```
/// # use std::time::Duration;
/// # use shekyl_link::{Class, Place, Sender};
/// let opened = Sender::open(1, &[1], Duration::ZERO);
/// let place: &Place = &opened.places[0][0];
/// assert_eq!(place.class(), Class::new(0));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Place {
    class: Class,
}

impl Place {
    /// A place of `class`, for this crate's tests of the receive side.
    #[cfg(test)]
    pub(crate) const fn of(class: Class) -> Self {
        Self { class }
    }

    /// The class the place is of.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.class
    }
}

/// The ids of the messages this node starts on one session, from 1 up. An
/// id is never given twice, so one cannot be in use.
#[derive(Debug, Default)]
pub struct Ids {
    last: u32,
}

/// An id no message of this session has gone out under. Not `Clone`:
/// spent once ([`crate::Receiver::register`] for a request).
#[derive(Debug, PartialEq, Eq)]
pub struct Fresh(MessageId);

impl Fresh {
    /// Id `id` as fresh, for this crate's tests, which name their ids.
    #[cfg(test)]
    pub(crate) const fn named(id: MessageId) -> Self {
        Self(id)
    }

    /// The id.
    #[must_use]
    pub const fn id(&self) -> MessageId {
        self.0
    }

    /// The id, spent: what a request is registered under.
    #[must_use]
    pub const fn spend(self) -> MessageId {
        self.0
    }
}

impl Ids {
    /// The next id, or `None` once every id has been given: the session
    /// has started `u32::MAX` messages and closes.
    pub fn mint(&mut self) -> Option<Fresh> {
        let next = self.last.checked_add(1)?;
        self.last = next;
        Some(Fresh(MessageId::new(next)))
    }
}

/// A sender as it is made: the sender, every place it has by class, and
/// the key its queue holds.
#[derive(Debug)]
pub struct Opened {
    /// The sender.
    pub sender: Sender,
    /// Its places, by class: `places[c]` holds class `c`'s.
    pub places: Vec<Vec<Place>>,
    /// The key that opens the units it cuts.
    pub key: QueueKey,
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
    /// The paced lane's report, while the lane is empty.
    cell: Option<Took<CellLane>>,
    /// The window lane's report, while the lane is empty.
    window: Option<Took<WindowLane>>,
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
    /// `turns` messages at once, with every place it will ever have:
    /// `rooms` is how many each class has, class 0 first. Both lanes are
    /// empty, so it holds both reports.
    #[must_use]
    pub fn open(turns: usize, rooms: &[usize], now: Duration) -> Opened {
        let places = rooms
            .iter()
            .enumerate()
            .map(|(class, &most)| {
                (0..most)
                    .map(|_| Place {
                        class: Class(class),
                    })
                    .collect()
            })
            .collect();
        let sender = Self {
            turns,
            cell: Some(Took::new()),
            window: Some(Took::new()),
            round: VecDeque::new(),
            waiting: Vec::new(),
            carried: Vec::new(),
            leaving_cell: None,
            leaving_window: None,
            age: Age::new(now),
            due: now,
            clock: Clock::start(now),
        };
        Opened {
            sender,
            places,
            key: QueueKey(()),
        }
    }

    /// Every held message: open, carried and waiting, with the class of
    /// the place it holds.
    fn messages(&self) -> impl Iterator<Item = (&Outgoing, Cap, Class)> + '_ {
        let cut = self
            .round
            .iter()
            .chain(&self.carried)
            .map(|h| (&h.cutting.message, h.cap, h.places.first.class));
        cut.chain(
            self.waiting
                .iter()
                .map(|w| (&w.message.message, w.message.cap, w.place.class)),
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
            .filter(|(_, _, of)| *of == class)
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
    fn hold(&self, placed: Placed, places: Spent, now: Duration) -> Held {
        let Placed { message, cap } = placed;
        let within = total_deadline(message.header.declared, self.turns);
        Held {
            cutting: Cutting::of(message),
            cap,
            deadline: self.clock.at(now).after(within),
            places,
        }
    }

    fn join(&mut self, message: Placed, place: Place, now: Duration) {
        let backlog = !self.round.is_empty();
        self.age.read(now, backlog);
        if !backlog {
            // One cell's credit and no more, however long nothing was held.
            self.due = self.due.max(now);
        }
        let places = Spent {
            first: place,
            second: None,
        };
        let held = self.hold(message, places, now);
        self.round.push_back(held);
    }

    /// The message of `class` a new one of it waits behind: the newest this
    /// node started that the sender still holds. A class with nothing held
    /// has no predecessor. A reply is never one, and never waits.
    fn tail(&self, class: Class) -> Option<MessageId> {
        let followed: Vec<MessageId> = self
            .waiting
            .iter()
            .filter(|waiting| waiting.place.class == class)
            .map(|waiting| waiting.after)
            .collect();
        let mut holders = Vec::new();
        for held in self.round.iter().chain(&self.carried) {
            if !held.name().reply && held.places.first.class == class {
                holders.push(held.name().id);
            }
        }
        for waiting in &self.waiting {
            if waiting.place.class == class {
                holders.push(waiting.message.message().name().id);
            }
        }
        holders.into_iter().rev().find(|id| !followed.contains(id))
    }

    /// Take `message`, into `place`, to send in turn. A message this node
    /// starts waits behind the newest one of its class still held, and its
    /// deadline runs from when that one has left; a class with nothing
    /// held opens now. A reply never waits. Nothing is refused: the place
    /// was the room.
    ///
    /// ```compile_fail
    /// # use std::{sync::Arc, time::Duration};
    /// # use shekyl_link::{Cap, Command, Declared, MessageId, Outgoing, Sender};
    /// # let mut sender = Sender::open(1, &[1], Duration::ZERO).sender;
    /// # let message = Outgoing::new(MessageId::new(1), false, Command::new(1), Arc::from([0u8].as_slice()))
    /// #     .unwrap().under(Cap::new(Declared::new(1))).unwrap();
    /// // A message is not handed over without a place.
    /// sender.push(Duration::ZERO, message);
    /// ```
    ///
    /// With a place, the same hand-over builds:
    ///
    /// ```
    /// # use std::{sync::Arc, time::Duration};
    /// # use shekyl_link::{Cap, Command, Declared, MessageId, Outgoing, Sender};
    /// # let mut opened = Sender::open(1, &[1], Duration::ZERO);
    /// # let message = Outgoing::new(MessageId::new(1), false, Command::new(1), Arc::from([0u8].as_slice()))
    /// #     .unwrap().under(Cap::new(Declared::new(1))).unwrap();
    /// let place = opened.places[0].pop().unwrap();
    /// opened.sender.push(Duration::ZERO, place, message);
    /// ```
    pub fn push(&mut self, now: Duration, place: Place, message: Placed) {
        let follows = if message.message().name().reply {
            None
        } else {
            self.tail(place.class)
        };
        match follows {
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
    /// met. The report is the lane's, which the queue gave back, so this
    /// cannot be said when nothing was taken.
    pub fn cell_taken(&mut self, took: Took<CellLane>) {
        self.leaving_cell = None;
        self.cell = Some(took);
    }

    /// The transport has taken the window the last call gave.
    pub fn window_taken(&mut self, took: Took<WindowLane>) {
        self.leaving_window = None;
        self.window = Some(took);
    }

    /// Whether the window lane is empty: [`Self::window`] would cut one.
    #[must_use]
    pub const fn window_ready(&self) -> bool {
        self.window.is_some()
    }

    /// The next paced cell, if one is held, due at `now`, and the paced
    /// lane is empty. Asking does not take it: a last cell's deadline runs
    /// until the next [`Self::cell_taken`].
    pub fn poll(&mut self, now: Duration) -> Poll {
        let Some(front) = self.round.front_mut() else {
            self.age.read(now, false);
            return Poll::Idle;
        };
        if now < self.due {
            return Poll::Due(self.due);
        }
        let Some(took) = self.cell.take() else {
            return Poll::Untaken;
        };
        let age = self.age.read(now, true);
        let mut bytes = Vec::with_capacity(SEND_CELL_LEN);
        let finished = if front.cutting.cut(&mut bytes) {
            let name = front.name();
            self.leaving_cell = Some(Leaving {
                name,
                deadline: front.deadline,
            });
            // Its place returns as it leaves the round.
            let held = self.round.pop_front().expect("the front was read");
            self.release(name, now);
            Some(Finished {
                name,
                places: held.places,
            })
        } else {
            self.round.rotate_left(1);
            None
        };
        self.due = self.due.saturating_add(cell_interval(age));
        Poll::Cell {
            cut: Cut { bytes, took },
            finished,
        }
    }

    /// Take `message`, into both `places` of its command, for a carrier to
    /// send by windows: nothing else of the command starts while it is out.
    /// Nothing is refused: the places were the room.
    pub fn carry(&mut self, now: Duration, places: [Place; 2], message: Placed) {
        let [first, second] = places;
        let places = Spent {
            first,
            second: Some(second),
        };
        let held = self.hold(message, places, now);
        self.carried.push(held);
    }

    /// Whether the carried message `id` is held with its opening cell
    /// sent: the peer holds a message that must end.
    #[must_use]
    pub fn carried_open(&self, id: MessageId) -> bool {
        self.carried
            .iter()
            .any(|h| h.name().id == id && h.cutting.opened)
    }

    /// One window at `now`, when the window lane is empty: the next cells
    /// of the carried message `id`, and dummy cells for the rest. Exactly
    /// [`WINDOW_LEN`] bytes, whatever it carries, a window of dummies when
    /// `id` is `None` or not held. `None` while the lane holds a window the
    /// transport has not taken: nothing is cut, and the carried message
    /// stays where it was.
    pub fn window(&mut self, now: Duration, id: Option<MessageId>) -> Option<WindowCut> {
        let took = self.window.take()?;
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
                // Its places return as it leaves the carrier's hands.
                let held = self.carried.remove(at);
                self.release(name, now);
                finished = Some(Finished {
                    name,
                    places: held.places,
                });
            }
        }
        while cells < WINDOW_CELLS {
            push_dummy(&mut bytes);
            cells += 1;
        }
        Some(WindowCut {
            cut: Cut { bytes, took },
            finished,
        })
    }

    /// The carrier gives up the carried message `id`. Nothing more of it
    /// is sent, and its places come back. `None` when it is not held: its
    /// last cell was cut.
    pub fn drop_carried(&mut self, now: Duration, id: MessageId) -> Option<Spent> {
        let at = self.carried.iter().position(|h| h.name().id == id)?;
        let left = self.carried.remove(at);
        self.release(left.name(), now);
        Some(left.places)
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

#[cfg(test)]
#[path = "sender_tests.rs"]
mod tests;
