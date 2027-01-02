// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send scheduler against `WSZ-7` as amended 2026-12-24: the pace, the
//! one cell size, the turns, the windows, the room and the deadlines, and
//! this sender against the real [`Receiver`]. Each names the edit that
//! turns it red.

use std::sync::Arc;
use std::time::Duration;

use proptest::prelude::*;

use super::*;
use crate::budget::Cap;
use crate::cell::{decode, Decoded, Flags, CELL_HEADER_LEN};
use crate::clock::LINK_FLOOR_RATE;
use crate::message::MESSAGE_HEADER_LEN;
use crate::pace::meets_deadlines;
use crate::receive::{Close, Entitlement, Event, Received, Receiver};
use crate::table::{CapRule, CapsInForce, CommandRow, CommandTable, Kind, PLACES_A_NOTICE};

const HELLO: Command = Command::new(1);
const BULK: Command = Command::new(2);
const TIP: Command = Command::new(3);
const NOTE: Command = Command::new(4);
const ASK: Command = Command::new(5);
const ANSWER: Command = Command::new(6);

const CAP: u32 = 400_000;
/// How many [`ASK`]s may await replies on one session.
const ASKS: usize = 3;

const fn cap() -> Cap {
    Cap::new(Declared::new(CAP))
}

const fn notice(command: Command) -> CommandRow<()> {
    CommandRow {
        command,
        kind: Kind::Notice(CapRule::Fixed(cap())),
    }
}

const fn request(command: Command, answer: Command, in_flight: usize) -> CommandRow<()> {
    CommandRow {
        command,
        kind: Kind::Request {
            cap: CapRule::Fixed(cap()),
            answer,
            in_flight,
        },
    }
}

const TABLE: CommandTable<()> = CommandTable::new(
    &[
        CommandRow {
            command: HELLO,
            kind: Kind::Request {
                cap: CapRule::Fixed(Cap::new(Declared::new(900))),
                answer: HELLO,
                in_flight: 1,
            },
        },
        notice(BULK),
        notice(TIP),
        notice(NOTE),
        request(ASK, ANSWER, ASKS),
        CommandRow {
            command: ANSWER,
            kind: Kind::Reply,
        },
    ],
    HELLO,
);

fn caps() -> CapsInForce {
    TABLE.in_force(|()| cap())
}

/// N on this table's sessions.
fn turns() -> usize {
    caps().turns()
}

const START: Duration = Duration::from_secs(1_000);
const ROOM: usize = 64;

/// Started lanes a test sender has, beside the reply lane. One message
/// this node starts waits behind another only on its own lane, which is
/// how a command's second place waits in a session.
const LANES: usize = 8;

/// The lane a carried message and what follows it use. It holds [`ROOM`]
/// places, so a test can count them.
const CARRIED: Class = Class::new(0);

/// The lane replies use. A reply never waits, so they share it.
const REPLY_LANE: Class = Class::new(LANES);

/// A place class for a receiver that only holds the place until the reply.
const ANY: Class = Class::new(0);

fn sender() -> Sending {
    let mut rooms = vec![2; LANES];
    rooms[CARRIED.index()] = ROOM;
    rooms.push(ROOM);
    Sending::new(turns(), &rooms, START)
}

/// A sender as a session and its queue drive it: the places it gave, back
/// in their pools when its last cell is cut; each unit opened with the
/// queue's key as the transport takes it, and its lane's report handed
/// back before the next is asked for.
struct Sending {
    sender: Sender,
    places: Vec<Vec<Place>>,
    key: QueueKey,
    cell: Option<Took<CellLane>>,
    window: Option<Took<WindowLane>>,
}

/// Every place of the class is out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Full {
    held: usize,
}

/// A unit the transport took, and the message it finished.
#[derive(Debug, PartialEq, Eq)]
struct Taken {
    bytes: Vec<u8>,
    finished: Option<Name>,
}

impl Taken {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    const fn finished(&self) -> Option<Name> {
        self.finished
    }
}

/// What a poll gave.
#[derive(Debug, PartialEq, Eq)]
enum Poll {
    Cell(Taken),
    Due(Duration),
    Idle,
}

impl Sending {
    fn new(turns: usize, rooms: &[usize], now: Duration) -> Self {
        let Opened {
            sender,
            places,
            key,
        } = Sender::open(turns, rooms, now);
        Self {
            sender,
            places,
            key,
            cell: None,
            window: None,
        }
    }

    /// A place of `class`, from its pool.
    fn place(&mut self, class: Class) -> Result<Place, Full> {
        let pool = self.places.get_mut(class.index()).ok_or(Full { held: 0 })?;
        pool.pop().ok_or(Full { held: 0 })
    }

    fn has_room(&self, class: Class) -> bool {
        self.places
            .get(class.index())
            .is_some_and(|pool| !pool.is_empty())
    }

    /// A finished message's places, back in their pools.
    fn back(&mut self, spent: Spent) {
        let (first, second) = spent.places();
        for place in std::iter::once(first).chain(second) {
            self.places[place.class().index()].push(place);
        }
    }

    fn finished(&mut self, finished: Option<Finished>) -> Option<Name> {
        finished.map(|Finished { name, places }| {
            self.back(places);
            name
        })
    }

    /// The transport took the last paced cell: its report goes back.
    fn cell_taken(&mut self) -> &mut Self {
        if let Some(took) = self.cell.take() {
            self.sender.cell_taken(took);
        }
        self
    }

    fn window_taken(&mut self) -> &mut Self {
        if let Some(took) = self.window.take() {
            self.sender.window_taken(took);
        }
        self
    }

    fn poll(&mut self, now: Duration) -> Poll {
        match self.sender.poll(now) {
            super::Poll::Cell { cut, finished } => {
                let (bytes, took) = cut.open(&self.key);
                self.cell = Some(took);
                let finished = self.finished(finished);
                Poll::Cell(Taken { bytes, finished })
            }
            super::Poll::Due(at) => Poll::Due(at),
            super::Poll::Idle => Poll::Idle,
            super::Poll::Untaken => panic!("the lane's report was handed back"),
        }
    }

    fn window(&mut self, now: Duration, id: Option<MessageId>) -> Taken {
        let WindowCut { cut, finished } = self
            .sender
            .window(now, id)
            .expect("the lane's report was handed back");
        let (bytes, took) = cut.open(&self.key);
        self.window = Some(took);
        let finished = self.finished(finished);
        Taken { bytes, finished }
    }

    /// A lane with nothing this node started still held, so `message` opens
    /// now. A reply uses [`REPLY_LANE`] and never waits.
    fn hand(&mut self, now: Duration, message: Placed) -> Result<(), Full> {
        let class = if message.message().name().reply {
            REPLY_LANE
        } else {
            self.open_lane()?
        };
        self.on_lane(now, class, message)
    }

    /// `message` on `class`. A second one this node starts on that lane
    /// waits for the first.
    fn on_lane(&mut self, now: Duration, class: Class, message: Placed) -> Result<(), Full> {
        let place = self.place(class)?;
        self.sender.push(now, place, message);
        Ok(())
    }

    fn open_lane(&self) -> Result<Class, Full> {
        (0..LANES)
            .map(Class::new)
            .find(|&class| self.has_room(class) && self.sender.tail(class).is_none())
            .ok_or(Full { held: 0 })
    }

    fn hand_carried(&mut self, now: Duration, message: Placed) -> Result<(), Full> {
        let places = [self.place(CARRIED)?, self.place(CARRIED)?];
        self.sender.carry(now, places, message);
        Ok(())
    }

    fn drop_carried(&mut self, now: Duration, id: MessageId) {
        if let Some(spent) = self.sender.drop_carried(now, id) {
            self.back(spent);
        }
    }
}

impl std::ops::Deref for Sending {
    type Target = Sender;

    fn deref(&self) -> &Sender {
        &self.sender
    }
}

impl std::ops::DerefMut for Sending {
    fn deref_mut(&mut self) -> &mut Sender {
        &mut self.sender
    }
}

/// A small count as a `u32`.
fn n(count: usize) -> u32 {
    u32::try_from(count).expect("a small count")
}

/// `later` less `earlier`.
fn since(later: Duration, earlier: Duration) -> Duration {
    later.checked_sub(earlier).expect("in order")
}

/// A payload of `len` bytes that no two messages share.
fn payload(id: u32, len: usize) -> Arc<[u8]> {
    (0..len)
        .map(|at| at.wrapping_mul(31).wrapping_add(id as usize).to_le_bytes()[0])
        .collect()
}

fn message(id: u32, command: Command, len: usize) -> Placed {
    Outgoing::new(MessageId::new(id), false, command, payload(id, len))
        .expect("a message")
        .under(cap())
        .expect("within the cap")
}

fn reply(id: u32, len: usize) -> Placed {
    Outgoing::new(MessageId::new(id), true, ANSWER, payload(id, len))
        .expect("a reply")
        .under(cap())
        .expect("within the cap")
}

const fn name(id: u32) -> Name {
    Name {
        id: MessageId::new(id),
        reply: false,
    }
}

/// Every paced cell the sender gives up, each at the instant it is due,
/// starting at `now`: when it left, and its bytes. The transport this
/// drain stands in for takes each cell at that instant.
fn drain(sender: &mut Sending, mut now: Duration) -> Vec<(Duration, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        match sender.cell_taken().poll(now) {
            Poll::Cell(cell) => {
                out.push((now, cell.into_bytes()));
                sender.cell_taken();
            }
            Poll::Due(at) => {
                assert!(at > now, "a cell that is due was not given");
                now = at;
            }
            Poll::Idle => return out,
        }
    }
}

/// The id and flags of one cell this sender made.
fn read(cell: &[u8]) -> (u32, Flags) {
    assert_eq!(cell.len(), SEND_CELL_LEN, "every cell is one size");
    match decode(cell) {
        Ok(Decoded::Cell { cell, rest }) => {
            assert!(rest.is_empty(), "one cell is the whole unit");
            let header = cell.header();
            assert_eq!(header.length().body_len(), SEND_CELL_BODY);
            (header.id().get(), header.flags())
        }
        other => panic!("not a cell: {other:?}"),
    }
}

/// A receiver past its handshake at [`START`].
fn receiver() -> Receiver<u32> {
    let mut receiver = Receiver::new(caps(), START);
    receiver.establish();
    receiver
}

/// Feed `bytes`, whole cells, to `receiver` at `now`; what was delivered.
fn feed(
    receiver: &mut Receiver<u32>,
    now: Duration,
    mut bytes: &[u8],
) -> Result<Vec<(u32, bool, Vec<u8>)>, Close> {
    let mut delivered = Vec::new();
    while !bytes.is_empty() {
        receiver.expire(now)?;
        match receiver.receive(now, bytes)? {
            Received::Cell { event, rest } => {
                bytes = rest;
                match event {
                    Event::Delivered(message, _) | Event::Answered { message, .. } => {
                        delivered.push((message.id.get(), message.reply, message.payload));
                    }
                    Event::Dropped | Event::Admitted | Event::Appended => {}
                }
            }
            Received::Incomplete => panic!("a sender's bytes end inside a cell"),
        }
    }
    Ok(delivered)
}

// ----- The pace -----

/// The first cell of a sender that holds nothing leaves at once; the next
/// is not given a nanosecond before it is due; and every gap is one cell
/// at the rate of the backlog's age when the cell before it left.
///
/// Red edit: in `Sender::poll`, pace by
/// `cell_interval(Duration::from_secs(self.round.len() as u64))`, the
/// count of open messages, for `cell_interval(age)`.
#[test]
fn no_cell_leaves_before_the_rate_has_earned_it() {
    let mut sender = sender();
    sender.hand(START, message(1, BULK, 300_000)).expect("room");
    sender.hand(START, message(2, TIP, 300_000)).expect("room");
    assert!(
        matches!(sender.cell_taken().poll(START), Poll::Cell(_)),
        "at once"
    );
    let first = START + cell_interval(Duration::ZERO);
    assert_eq!(sender.cell_taken().poll(START), Poll::Due(first));
    assert_eq!(
        sender
            .cell_taken()
            .poll(since(first, Duration::from_nanos(1))),
        Poll::Due(first)
    );

    let cells = drain(&mut sender, first);
    assert_eq!(cells.len(), cells_for(300_000) * 2 - 1);
    let mut due = first;
    for (left, _cell) in &cells {
        assert_eq!(*left, due, "a cell left off its instant");
        due += cell_interval(since(*left, START));
    }
    // The backlog lasted through several doublings.
    let (last, _) = cells.last().expect("cells");
    assert!(since(*last, START) > crate::pace::DOUBLING * 4);
}

/// A sender that has held nothing for a long time has one cell's credit
/// and no more: of two cells handed to it at once, the second waits a
/// whole interval.
///
/// Red edit: in `Sender::join`, drop `self.due = self.due.max(now)`. The
/// instants the idle time earned are then spent as a burst.
#[test]
fn an_idle_sender_holds_one_cells_credit() {
    let mut sender = sender();
    let later = START + Duration::from_secs(3_600);
    sender.hand(later, message(1, BULK, 3_000)).expect("room");
    assert!(matches!(sender.cell_taken().poll(later), Poll::Cell(_)));
    assert_eq!(
        sender.cell_taken().poll(later),
        Poll::Due(later + cell_interval(Duration::ZERO))
    );
}

/// The age rises while cells are held and falls at the same speed while
/// none are: a message sent two seconds after a three-second backlog ended
/// is paced as a backlog one second old.
///
/// Red edit: in `Sender::join`, read the age as with a backlog
/// (`self.age.read(now, true)`), so it never falls.
#[test]
fn the_age_falls_while_nothing_is_held() {
    let mut sender = sender();
    sender.hand(START, message(1, BULK, 300_000)).expect("room");
    let mut now = START;
    let mut held_for = Duration::ZERO;
    // Three seconds of backlog, then nothing more of this message.
    while held_for < Duration::from_secs(3) {
        match sender.cell_taken().poll(now) {
            Poll::Cell(_) => drop(sender.cell_taken()),
            Poll::Due(at) => now = at,
            Poll::Idle => panic!("the message is longer than three seconds"),
        }
        held_for = since(now, START);
    }
    let rest = drain(&mut sender, now);
    let ended = rest.last().expect("cells").0;
    let age_at_end = since(ended, START);
    assert_eq!(sender.cell_taken().poll(ended), Poll::Idle);

    let quiet = Duration::from_secs(2);
    let again = ended + quiet;
    sender.hand(again, message(2, BULK, 3_000)).expect("room");
    assert!(matches!(sender.cell_taken().poll(again), Poll::Cell(_)));
    assert_eq!(
        sender.cell_taken().poll(again),
        Poll::Due(again + cell_interval(since(age_at_end, quiet)))
    );
}

// ----- Blindness -----

/// What a watcher sees of a schedule: when each cell leaves and how long
/// it is. Two mixes of commands, ids and contents with the same lengths
/// and arrival times give the same.
///
/// Red edit: pace by what a message is. In `Sender::poll`, halve the
/// interval after a cell of a message whose command is 2.
#[test]
fn the_schedule_cannot_see_what_a_message_is() {
    let lengths = [40_000, 1, 17_000, 0, 250_000, 1_011, 1_012];
    let schedule = |commands: [Command; 7], first_id: u32| {
        let mut sender = sender();
        let mut seen = Vec::new();
        let mut now = START;
        for (at, (len, command)) in lengths.into_iter().zip(commands).enumerate() {
            // Each arrives 400 ms after the one before, cells leaving
            // between them.
            let arrives = START + Duration::from_millis(400) * n(at);
            while now < arrives {
                match sender.cell_taken().poll(now) {
                    Poll::Cell(cell) => {
                        seen.push((now, cell.bytes().len()));
                        sender.cell_taken();
                    }
                    Poll::Due(at) => now = at.min(arrives),
                    Poll::Idle => now = arrives,
                }
            }
            let id = first_id + n(at);
            let payload: Arc<[u8]> = vec![command.get().to_le_bytes()[0]; len].into();
            let message = Outgoing::new(MessageId::new(id), false, command, payload).expect("ok");
            let message = message.under(cap()).expect("within the cap");
            sender.hand(now, message).expect("room");
        }
        seen.extend(
            drain(&mut sender, now)
                .into_iter()
                .map(|(at, cell)| (at, cell.len())),
        );
        seen
    };
    let one = schedule([BULK, TIP, NOTE, ASK, BULK, TIP, NOTE], 1);
    let other = schedule([ASK, ASK, BULK, NOTE, TIP, HELLO, ANSWER], 900);
    assert_eq!(one, other);
    assert_eq!(
        one.len(),
        lengths.iter().map(|len| cells_for(*len)).sum::<usize>()
    );
}

// ----- One cell size -----

/// The lengths at which a message's cell count changes, and those beside
/// them.
fn edges() -> impl Iterator<Item = usize> {
    let cuts = (0..4).map(|cells| SEND_OPENING_ROOM + cells * SEND_CELL_BODY);
    [0, 1, 2]
        .into_iter()
        .chain(cuts.flat_map(|cut| [cut - 1, cut, cut + 1]))
}

/// Send one message of `len` bytes and read every cell: each is the one
/// size, the flags mark the first and the last, and a receiver delivers
/// the payload at its declared length.
fn one_size(len: usize) {
    let mut sender = sender();
    let sent = message(7, BULK, len);
    sender.hand(START, sent.clone()).expect("room");
    let cells = drain(&mut sender, START);
    assert_eq!(cells.len(), cells_for(len));
    let mut receiver = receiver();
    let mut delivered = Vec::new();
    for (at, (_, cell)) in cells.iter().enumerate() {
        let (id, flags) = read(cell);
        assert_eq!(id, 7);
        assert_eq!(flags.contains(Flags::OPEN), at == 0);
        assert_eq!(flags.contains(Flags::LAST), at + 1 == cells.len());
        delivered.extend(feed(&mut receiver, START, cell).expect("an honest stream"));
    }
    assert_eq!(delivered, [(7, false, sent.message.payload.to_vec())]);
}

/// Every cell is [`SEND_CELL_LEN`] bytes: a one-cell message's, an
/// opening cell's and a last cell's, at every edge.
///
/// Red edit: in `Cutting::cut`, drop `out.resize(end, 0)`: the last cell
/// is sent short.
#[test]
fn every_cell_is_one_size_at_the_edges() {
    assert_eq!(SEND_CELL_BODY, SEND_CELL_LEN - CELL_HEADER_LEN);
    assert_eq!(SEND_OPENING_ROOM, SEND_CELL_BODY - MESSAGE_HEADER_LEN);
    assert_eq!(cells_for(0), 1);
    assert_eq!(cells_for(SEND_OPENING_ROOM), 1);
    assert_eq!(cells_for(SEND_OPENING_ROOM + 1), 2);
    assert_eq!(cells_for(SEND_OPENING_ROOM + SEND_CELL_BODY), 2);
    assert_eq!(cells_for(SEND_OPENING_ROOM + SEND_CELL_BODY + 1), 3);
    for len in edges() {
        one_size(len);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The same over message lengths at large.
    #[test]
    fn every_cell_is_one_size(len in 0usize..40_000) {
        one_size(len);
    }
}

/// A message's cells in one piece are the cells a sender gives for it.
#[test]
fn a_message_in_one_piece_is_the_senders_cells() {
    for len in edges() {
        let mut sender = sender();
        sender.hand(START, message(7, BULK, len)).expect("room");
        let paced: Vec<u8> = drain(&mut sender, START)
            .into_iter()
            .flat_map(|(_, cell)| cell)
            .collect();
        assert_eq!(message(7, BULK, len).message.cells(), paced);
    }
}

// ----- Turns -----

/// With M messages open each gets one cell a round, in the order they
/// joined, and a message that joins takes its turn at the round's end.
///
/// Red edit: in `Sender::poll`, `push_front` the unfinished message for
/// `push_back`: one message is then sent whole before the next.
#[test]
fn open_messages_take_turns_one_cell_each() {
    let mut sender = sender();
    for id in 1..=4 {
        sender
            .hand(START, message(id, BULK, 4 * SEND_CELL_BODY))
            .expect("room");
    }
    let mut now = START;
    let mut ids = Vec::new();
    while ids.len() < 6 {
        match sender.cell_taken().poll(now) {
            Poll::Cell(cell) => {
                ids.push(read(cell.bytes()).0);
                sender.cell_taken();
            }
            Poll::Due(at) => now = at,
            Poll::Idle => panic!("cells are held"),
        }
    }
    assert_eq!(ids, [1, 2, 3, 4, 1, 2]);
    // A fifth joins at the round's end, behind all four.
    sender
        .hand(now, message(5, BULK, SEND_CELL_BODY))
        .expect("room");
    let rest: Vec<u32> = drain(&mut sender, now)
        .iter()
        .map(|(_, cell)| read(cell).0)
        .collect();
    assert_eq!(rest[..7], [3, 4, 1, 2, 5, 3, 4]);
}

/// A message that follows another does not open until that one's last
/// cell has left, while other messages take their turns; then it joins
/// the round.
///
/// Red edit: in `Sender::push`, join every message at once
/// (`follows = None`): two messages of one lane are then open together,
/// which a receiver closes for.
#[test]
fn a_message_that_follows_another_waits_for_its_last_cell() {
    let mut sender = sender();
    let first = message(1, BULK, 3 * SEND_CELL_BODY);
    let second = message(2, BULK, SEND_CELL_BODY);
    let other = message(3, TIP, 6 * SEND_CELL_BODY);
    // The two of one lane wait on each other. The other lane sends beside them.
    sender.on_lane(START, CARRIED, first).expect("room");
    sender.on_lane(START, CARRIED, second).expect("room");
    sender.hand(START, other).expect("room");
    assert!(sender.holds(name(2)));
    let cells = drain(&mut sender, START);
    let ids: Vec<u32> = cells.iter().map(|(_, cell)| read(cell).0).collect();
    let last_of_first = ids.iter().rposition(|id| *id == 1).expect("sent");
    let first_of_second = ids.iter().position(|id| *id == 2).expect("sent");
    assert!(first_of_second > last_of_first);
    assert_eq!(ids[..7], [1, 3, 1, 3, 1, 3, 1]);
    // The whole stream is one a receiver takes.
    let mut receiver = receiver();
    let mut delivered = 0;
    for (_, cell) in &cells {
        delivered += feed(&mut receiver, START, cell)
            .expect("an honest stream")
            .len();
    }
    assert_eq!(delivered, 3);
    // The lane is empty, so the next message on it sends at once.
    sender
        .on_lane(START, CARRIED, message(9, NOTE, 1))
        .expect("room");
    assert_eq!(drain(&mut sender, START + Duration::from_secs(60)).len(), 1);
}

// ----- Sender against receiver -----

/// N messages open at once: one of every command a peer may start, and a
/// reply to every request the receiver may have waiting. Each is given
/// to the sender at [`START`].
fn all_open(sender: &mut Sending, receiver: &mut Receiver<u32>, len: usize) -> usize {
    let mut open = 0;
    // The replies first, so the stream's last cell is a message the
    // sender started, whose deadline runs from its own first cell.
    for asked in 0..ASKS {
        let Some(answer) = TABLE.answer_to(ASK) else {
            panic!("a request")
        };
        let asked = 100 + n(asked);
        let entitlement = Entitlement {
            request: TABLE.request(ASK).expect("a request"),
            entitled: cap(),
        };
        let id = receiver.register(Fresh::named(MessageId::new(asked)), entitlement, asked);
        receiver.left(id, Place::of(ANY), START);
        let payload = payload(asked, len);
        let reply = Outgoing::new(MessageId::new(asked), true, answer, payload).expect("ok");
        let reply = reply.under(cap()).expect("within the cap");
        sender.hand(START, reply).expect("room");
        open += 1;
    }
    for (id, command) in [BULK, TIP, NOTE, ASK].into_iter().enumerate() {
        sender
            .hand(START, message(n(id) + 1, command, len))
            .expect("room");
        open += 1;
    }
    open
}

/// The cells of [`all_open`] in the order this sender gives them, each
/// arriving over a link that carries `LINK_FLOOR_RATE` bytes of messages a
/// second. With `last_after`, the stream's last cell arrives that long
/// after its message's first did, and no sooner.
fn over_the_floor(len: usize, last_after: Option<Duration>) -> Result<usize, Close> {
    let mut sender = sender();
    let mut receiver = receiver();
    let open = all_open(&mut sender, &mut receiver, len);
    assert_eq!(open, turns(), "every message the link carries is open");
    let cells = drain(&mut sender, START);
    let mut carried = 0u128;
    let mut delivered = 0;
    let mut opened = std::collections::BTreeMap::new();
    for (at, (_, cell)) in cells.iter().enumerate() {
        let (id, flags) = read(cell);
        // What a receiver's deadline counts: the message's own bytes.
        let body = if flags.contains(Flags::OPEN) {
            len.min(SEND_OPENING_ROOM)
        } else if flags.contains(Flags::LAST) {
            (len - SEND_OPENING_ROOM - 1) % SEND_CELL_BODY + 1
        } else {
            SEND_CELL_BODY
        };
        carried += body as u128;
        let nanos = (carried * 1_000_000_000).div_ceil(u128::from(LINK_FLOOR_RATE));
        let mut now = START + Duration::from_nanos(u64::try_from(nanos).expect("fits"));
        let name = (id, flags.contains(Flags::REPLY));
        let first = *opened.entry(name).or_insert(now);
        if let (Some(after), true) = (last_after, at + 1 == cells.len()) {
            assert!(first + after >= now, "the link is slower than the floor");
            now = first + after;
        }
        delivered += feed(&mut receiver, now, cell)?.len();
    }
    Ok(delivered)
}

/// This sender, with every message a link can carry open at once, over a
/// link at the floor rate, through the real receiver with its real
/// deadlines: nothing closes and every message arrives. With the last
/// cell held until the receiver's own deadline for its message, nothing
/// closes; one nanosecond slower, the receiver closes.
///
/// Red edit: in `CapsInForce::turns`, count K alone. The receiver then
/// reads each deadline at a K-th of the link's rate while the sender has
/// K and R open.
#[test]
fn a_full_link_at_the_floor_rate_meets_every_deadline() {
    assert!(meets_deadlines(turns()));
    let len = 100_000;
    let open = turns();
    assert_eq!(over_the_floor(len, None), Ok(open));

    // The receiver's own arithmetic.
    let deadline = total_deadline(Declared::new(n(len)), turns());
    assert_eq!(over_the_floor(len, Some(deadline)), Ok(open));
    let late = over_the_floor(len, Some(deadline + Duration::from_nanos(1)));
    assert!(
        matches!(late, Err(Close::MessageLate { .. })),
        "one nanosecond past the deadline did not close: {late:?}"
    );
}

// ----- The carrier -----

/// The cells of one window: each one's id and flags.
fn window_cells(window: &[u8]) -> Vec<(u32, Flags)> {
    assert_eq!(window.len(), WINDOW_LEN, "a window is one length");
    window.chunks(SEND_CELL_LEN).map(read).collect()
}

/// Carry a message of `len` bytes to a receiver by windows; how many
/// windows it took.
fn carried_whole(len: usize) -> usize {
    let mut sender = sender();
    let mut receiver = receiver();
    let sent = message(5, NOTE, len);
    sender.hand_carried(START, sent.clone()).expect("room");
    let mut windows = 0;
    let mut delivered = Vec::new();
    while sender.holds(name(5)) {
        let window = sender.window_taken().window(START, Some(MessageId::new(5)));
        assert_eq!(window_cells(window.bytes()).len(), WINDOW_CELLS);
        delivered.extend(feed(&mut receiver, START, window.bytes()).expect("an honest stream"));
        sender.window_taken();
        windows += 1;
        assert_eq!(
            window.finished(),
            (!sender.holds(name(5))).then_some(name(5)),
            "the window that cuts the last cell says so"
        );
    }
    assert_eq!(sender.places[0].len(), ROOM, "both places came back");
    assert_eq!(delivered, [(5, false, sent.message.payload.to_vec())]);
    windows
}

/// A window is exactly [`WINDOW_CELLS`] cells of [`SEND_CELL_LEN`], a
/// window of dummies and a window of a message alike, and a message takes
/// the windows its cells need and no more, at every edge.
///
/// Red edit: in `Sender::window`, stop the fill one cell short
/// (`cells + 1 < WINDOW_CELLS`): a window that ends a message is then a
/// cell shorter than one that does not.
#[test]
fn a_window_is_one_length_whatever_it_carries() {
    assert_eq!(WINDOW_LEN, 20_480);
    let mut sender = sender();
    let dummies = sender.window_taken().window(START, None);
    assert!(window_cells(dummies.bytes())
        .iter()
        .all(|(id, flags)| *id == 0 && flags.contains(Flags::DUMMY)));
    let mut receiver = receiver();
    assert_eq!(feed(&mut receiver, START, dummies.bytes()), Ok(Vec::new()));

    // What one window carries of a message, and one byte more.
    let fills = SEND_OPENING_ROOM + (WINDOW_CELLS - 1) * SEND_CELL_BODY;
    assert_eq!(windows_for(fills), 1);
    assert_eq!(windows_for(fills + 1), 2);
    for len in edges().chain([fills - 1, fills, fills + 1, 2 * fills, 2 * fills + 1_000]) {
        assert_eq!(carried_whole(len), windows_for(len));
    }
}

/// The stem notice's cap in bytes, the longest message a carrier takes
/// (`shekyl-levin`'s `CAP_STEM_TRANSACTION`, which this crate cannot name;
/// the relay holds its window count to the carrier's by a constant
/// assertion).
const LONGEST_CARRIED: usize = 148_632;

/// The windows a carried message of `len` bytes takes, by this test's own
/// count: the opening cell, one for each body the rest fills or starts,
/// and a window for each [`WINDOW_CELLS`] of them or part.
fn windows_by_count(len: usize) -> usize {
    let rest = len.saturating_sub(SEND_OPENING_ROOM);
    let cells = 1 + rest / SEND_CELL_BODY + usize::from(!rest.is_multiple_of(SEND_CELL_BODY));
    cells / WINDOW_CELLS + usize::from(!cells.is_multiple_of(WINDOW_CELLS))
}

/// A carried message of every length from one byte to the stem notice's
/// cap takes the windows its cells need and no window more, and arrives
/// whole in them. The count is checked at every length. The carry is run
/// where a length's cells change, the last byte a cell count holds, the
/// first of the next and the one after, so every cell count to the cap is
/// carried with its last cell full, one byte long and two.
///
/// Red edit: in `windows_for`, count a window for every [`WINDOW_CELLS`]
/// cells and one more (`cells_for(payload) / WINDOW_CELLS + 1`): a message
/// that fills its last window is then owed a window it never sends.
#[test]
fn a_carried_message_of_every_length_takes_its_windows_and_no_more() {
    for len in 1..=LONGEST_CARRIED {
        assert_eq!(windows_for(len), windows_by_count(len), "{len} bytes");
    }
    let edges = (SEND_OPENING_ROOM..LONGEST_CARRIED)
        .step_by(SEND_CELL_BODY)
        .flat_map(|full| [full, full + 1, full + 2]);
    for len in [1, 2].into_iter().chain(edges).chain([LONGEST_CARRIED]) {
        assert_eq!(carried_whole(len), windows_by_count(len), "{len} bytes");
    }
}

/// The carried message's cells are the window's first; the rest is dummy
/// cells.
#[test]
fn a_window_that_ends_a_message_is_filled_with_dummies() {
    let mut sender = sender();
    sender
        .hand_carried(
            START,
            message(5, NOTE, SEND_OPENING_ROOM + 2 * SEND_CELL_BODY),
        )
        .expect("room");
    let cells = window_cells(
        sender
            .window_taken()
            .window(START, Some(MessageId::new(5)))
            .bytes(),
    );
    assert_eq!(cells[0], (5, Flags::OPEN));
    assert_eq!(cells[1], (5, Flags::NONE));
    assert_eq!(cells[2], (5, Flags::LAST));
    assert!(cells[3..]
        .iter()
        .all(|(id, flags)| *id == 0 && flags.contains(Flags::DUMMY)));
    assert!(!sender.holds(name(5)));
}

/// A window is outside the turns and the pace: with windows taken between
/// its cells, paced traffic leaves at the instants it leaves at without
/// them, and the backlog's age does not read the carried message.
///
/// Red edit: in `Sender::carry`, `self.join(message, place, now)`: the carried
/// message then counts as backlog.
#[test]
fn a_window_does_not_move_the_pace() {
    let paced = |windows: bool| {
        let mut sender = sender();
        if windows {
            sender
                .hand_carried(START, message(5, NOTE, 60_000))
                .expect("room");
        }
        // The carried message is held for two seconds before a paced one
        // arrives: were it backlog, the pace would have quadrupled.
        let arrives = START + Duration::from_secs(2);
        assert_eq!(sender.cell_taken().poll(arrives), Poll::Idle);
        sender
            .hand(arrives, message(1, BULK, 30_000))
            .expect("room");
        let mut now = arrives;
        let mut seen = Vec::new();
        loop {
            match sender.cell_taken().poll(now) {
                Poll::Cell(cell) => {
                    seen.push((now, read(cell.bytes())));
                    sender.cell_taken();
                    if windows {
                        let window = sender.window_taken().window(now, Some(MessageId::new(5)));
                        assert_eq!(window.bytes().len(), WINDOW_LEN);
                        // Taken between the paced cells, as the carrier does.
                        sender.window_taken();
                    }
                }
                Poll::Due(at) => now = at,
                Poll::Idle => return seen,
            }
        }
    };
    assert_eq!(paced(true), paced(false));
}

/// The carrier gives a message up: it is no longer held, and what waited
/// for it joins the round.
#[test]
fn a_dropped_carried_message_frees_what_followed_it() {
    let mut sender = sender();
    sender
        .hand_carried(START, message(5, NOTE, 50_000))
        .expect("room");
    sender
        .on_lane(START, CARRIED, message(6, NOTE, 10))
        .expect("room");
    assert_eq!(sender.cell_taken().poll(START), Poll::Idle);
    assert!(!sender.carried_open(MessageId::new(5)));
    let _window = sender.window_taken().window(START, Some(MessageId::new(5)));
    assert!(sender.carried_open(MessageId::new(5)));
    sender.drop_carried(START, MessageId::new(5));
    assert!(!sender.holds(name(5)));
    assert_eq!(sender.places[0].len(), ROOM - 1, "its two places came back");
    assert!(matches!(sender.cell_taken().poll(START), Poll::Cell(_)));
}

// ----- The room -----

/// The table's classes are its send room, place for place: two for each
/// notice, a request's in-flight figure for each request (Rick,
/// 2026-12-26), none for a command that is only a reply, and a reply's for
/// each request a peer may have waiting.
///
/// Red edit: in `CommandRow::started_room`, give a request
/// `PLACES_A_NOTICE`: a request's started room then parts from its
/// in-flight figure.
#[test]
fn the_tables_classes_are_its_send_room() {
    let rooms = TABLE.rooms();
    assert_eq!(rooms.iter().sum::<usize>(), TABLE.send_room());
    let room = |command, reply| {
        let Class(at) = TABLE.class(command, reply).expect("in the table");
        rooms[at]
    };
    assert_eq!(room(BULK, false), PLACES_A_NOTICE);
    assert_eq!(room(BULK, true), 0);
    assert_eq!(room(ANSWER, false), 0);
    assert_eq!(room(ANSWER, true), ASKS);
    assert_eq!(room(ASK, false), ASKS);
    assert_eq!(room(HELLO, false), 1);
    assert_eq!(room(HELLO, true), 1);
    assert_eq!(TABLE.class(Command::new(99), false), None);
    assert_eq!(TABLE.notices(), 3);
    assert_eq!(
        TABLE.send_room(),
        PLACES_A_NOTICE * TABLE.notices() + 2 * (TABLE.r() + 1)
    );
}

/// A sender makes every place it will have, as many of each class as it
/// was told, and no more. A place comes back with its message's last
/// cell, before the transport has taken it, and a carried message's two
/// come back when it is given up.
///
/// Red edit: in `Sender::open`, make `0..=most` places of each class.
#[test]
fn a_sender_makes_its_places_once() {
    let (bulk, note) = (Class::new(0), Class::new(1));
    let mut sender = Sending::new(turns(), &[2, 3], START);
    assert_eq!(sender.places[0].len(), 2);
    assert_eq!(sender.places[1].len(), 3);
    assert!(sender.places.iter().flatten().all(|place| {
        let class = place.class();
        class == bulk || class == note
    }));
    let first = sender.place(bulk).expect("1");
    let second = sender.place(bulk).expect("2");
    assert!(!sender.has_room(bulk), "the class's two are out");
    // The other class's places are its own.
    assert!(sender.has_room(note));
    let carried = [
        sender.place(note).expect("note 1"),
        sender.place(note).expect("note 2"),
    ];

    sender.push(START, first, message(1, BULK, 10));
    sender.push(START, second, message(2, BULK, 5_000));
    sender.carry(START, carried, message(3, NOTE, 5_000));
    assert_eq!(sender.held(), 3);
    assert_eq!(sender.held_bytes(), 10_010);
    assert_eq!(sender.class_bound(bulk), 2 * u64::from(CAP));
    assert_eq!(sender.class_bound(note), u64::from(CAP));

    // The one-cell message's last cell is cut: its place is back before
    // the transport has taken the cell.
    let Poll::Cell(cut) = sender.cell_taken().poll(START) else {
        panic!("a first cell leaves at once");
    };
    assert_eq!(cut.finished(), Some(name(1)));
    assert_eq!(sender.places[0].len(), 1);
    // A carried message given up returns both its places.
    sender.drop_carried(START, MessageId::new(3));
    assert_eq!(sender.places[1].len(), 3);
}

/// A message is taken only within the cap it is sent under, and what the
/// sender holds is never more than the caps of what it took.
///
/// Red edit: in `Outgoing::under`, return the message whatever its
/// length: a message a byte over its cap is then taken.
#[test]
fn a_message_over_its_cap_is_not_taken() {
    let over = usize::try_from(CAP).expect("small") + 1;
    let long = Outgoing::new(MessageId::new(1), false, BULK, payload(1, over)).expect("a message");
    assert_eq!(
        long.under(cap()),
        Err(CutError::OverCap {
            len: over,
            cap: cap()
        })
    );
    let mut sender = sender();
    assert_eq!(sender.bound_bytes(), 0);
    sender
        .on_lane(START, CARRIED, message(1, BULK, 10))
        .expect("1");
    sender
        .on_lane(START, CARRIED, message(2, BULK, 20))
        .expect("2");
    sender.hand_carried(START, message(3, NOTE, 30)).expect("3");
    assert_eq!(sender.held_bytes(), 60);
    assert_eq!(sender.bound_bytes(), 3 * u64::from(CAP));
    // What this node starts is bounded by the caps in force.
    // A notice's two places, and a request's in-flight figure.
    assert_eq!(
        caps().started_bound(),
        900 + 2 * 3 * u64::from(CAP) + u64::from(n(ASKS)) * u64::from(CAP)
    );
}

/// A reply and a message this node started may carry the same id: they
/// are told apart. A reply is not a predecessor, so the messages this
/// node starts leave in the order they joined.
#[test]
fn a_reply_and_a_started_message_share_an_id() {
    let mut sender = sender();
    sender.hand(START, reply(1, 5_000)).expect("room");
    sender.hand(START, message(2, BULK, 10)).expect("room");
    sender.hand(START, message(1, TIP, 10)).expect("room");
    let ids: Vec<(u32, bool)> = drain(&mut sender, START)
        .iter()
        .map(|(_, cell)| {
            let (id, flags) = read(cell);
            (id, flags.contains(Flags::REPLY))
        })
        .collect();
    assert_eq!(ids[..3], [(1, true), (2, false), (1, false)]);
}

// ----- The deadlines -----

/// A message has the receiver's total deadline from the instant it joins
/// the round. Still held one nanosecond past it, it is late; at the
/// deadline it is not.
///
/// Red edit: in `Sender::expire`, return `Ok(())`.
#[test]
fn a_message_that_has_not_left_by_its_deadline_is_late() {
    let mut sender = sender();
    assert_eq!(sender.next_deadline(), None);
    let len = 50_000;
    sender.hand(START, message(1, BULK, len)).expect("room");
    let within = total_deadline(Declared::new(n(len)), turns());
    let at = START + within;
    assert_eq!(sender.expire(at), Ok(()));
    let missed = at + Duration::from_nanos(1);
    assert_eq!(sender.next_deadline(), Some(missed));
    assert_eq!(sender.expire(missed), Err(Late { name: name(1) }));
    // Sent in time, nothing is late however long after.
    let _ = drain(&mut sender, START);
    assert_eq!(sender.next_deadline(), None);
    assert_eq!(sender.expire(missed + within), Ok(()));
}

/// Cutting a message's last cell does not meet its deadline: it runs until
/// the transport takes that cell, which the caller says by
/// `Sender::cell_taken`. Asking for a cell is done only through what that
/// returns, so a second cell cannot be asked for while the first is
/// untaken (`Sender::cell_taken`'s `compile_fail` example).
///
/// Red edit: in `Sender::poll`, leave `leaving_cell` as it is at the last
/// cut. The deadline is then met by asking.
#[test]
fn a_last_cell_is_late_until_the_transport_takes_it() {
    let mut sender = sender();
    sender.hand(START, message(1, BULK, 10)).expect("room");
    let within = total_deadline(Declared::new(10), turns());
    let Poll::Cell(cut) = sender.cell_taken().poll(START) else {
        panic!("a one-cell message leaves at once");
    };
    assert_eq!(cut.finished(), Some(name(1)));
    assert!(!sender.holds(name(1)));
    let missed = START + within + Duration::from_nanos(1);
    assert_eq!(sender.expire(missed), Err(Late { name: name(1) }));
    let _room = sender.cell_taken();
    assert_eq!(sender.next_deadline(), None);
    assert_eq!(sender.expire(missed), Ok(()));
}

/// The deadlines' clock does not run while this node's own upload limiter
/// holds the bytes.
///
/// Red edit: in `Sender::pause`, do nothing.
#[test]
fn a_deadline_does_not_run_while_this_node_holds_the_bytes() {
    let mut sender = sender();
    sender.hand(START, message(1, BULK, 10)).expect("room");
    let within = total_deadline(Declared::new(10), turns());
    let held = Duration::from_secs(600);
    sender.pause(START + Duration::from_secs(1));
    assert_eq!(
        sender.next_deadline(),
        None,
        "nothing is due while it is held"
    );
    assert_eq!(sender.expire(START + held), Ok(()));
    sender.resume(START + Duration::from_secs(1) + held);
    let at = START + within + held;
    assert_eq!(sender.expire(at), Ok(()));
    assert_eq!(
        sender.expire(at + Duration::from_nanos(1)),
        Err(Late { name: name(1) })
    );
}

/// A message that follows another cannot send, so its deadline runs from
/// when it joins the round, not from when it was handed over. A carried
/// message's runs from its hand-over to the carrier.
///
/// Red edit: in `Sender::push`, hold a waiting message with
/// `self.hold(message, place, now)` and expire it with the rest.
#[test]
fn a_waiting_message_has_no_deadline_until_it_can_send() {
    let mut sender = sender();
    let long = 300_000;
    sender
        .on_lane(START, CARRIED, message(1, BULK, long))
        .expect("room");
    sender
        .on_lane(START, CARRIED, message(2, BULK, 10))
        .expect("room");
    let short_by = total_deadline(Declared::new(10), turns());
    let long_by = total_deadline(Declared::new(n(long)), turns());
    assert!(long_by > short_by * 2);
    // Past the short one's deadline, had it run from hand-over.
    let later = START + short_by * 2;
    assert_eq!(sender.expire(later), Ok(()));
    // The long message's last cell leaves at `later`.
    let mut now = START;
    while sender.holds(name(1)) {
        match sender.cell_taken().poll(now.max(later)) {
            // The last cell stays untaken: its deadline still runs, and
            // the short message's is the one the assertions below read.
            Poll::Cell(_) => {}
            Poll::Due(at) => now = at,
            Poll::Idle => panic!("cells are held"),
        }
    }
    let joined = now.max(later);
    assert_eq!(sender.expire(joined + short_by), Ok(()));
    assert_eq!(
        sender.expire(joined + short_by + Duration::from_nanos(1)),
        Err(Late { name: name(2) })
    );

    let mut sender = self::sender();
    sender
        .hand_carried(START, message(5, NOTE, 10))
        .expect("room");
    assert_eq!(
        sender.expire(START + short_by + Duration::from_nanos(1)),
        Err(Late { name: name(5) })
    );
}

/// Ids count up from 1 and none is given twice: past `u32::MAX` none is
/// left, and asking again does not move the counter. The counter is put
/// one short of its end here; a session reaches it only by starting four
/// thousand million messages, and then closes (`Untaken::IdsSpent`).
///
/// Red edit: in `Ids::mint`, `wrapping_add(1)` for `checked_add(1)?`. The
/// id after the last is 0, and the one after it 1 again.
#[test]
fn ids_count_up_from_one_and_end_at_the_last() {
    let mut ids = Ids::default();
    assert_eq!(ids.mint().map(|f| f.id()), Some(MessageId::new(1)));
    ids.last = u32::MAX - 1;
    assert_eq!(ids.mint().map(|f| f.id()), Some(MessageId::new(u32::MAX)));
    for _ in 0..2 {
        assert!(ids.mint().is_none(), "no id is left");
        assert_eq!(ids.last, u32::MAX, "the counter left its end");
    }
}
