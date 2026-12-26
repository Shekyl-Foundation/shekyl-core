// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send scheduler feeding the receive side (`WSZ-7`;
//! `LINK_LAYER_LAYOUT.md`, "The send side").
//!
//! The input is a script. Each step does what a session does to its
//! [`Sender`]: hand it a message to send in turn, answer a request the far
//! side registered, give a carrier a message to send by windows, or let
//! time pass. The rig is the session: it holds the places the sender
//! made, spends one for each message and takes it back with the message's
//! last cell. It is also a transport that takes every cell at the instant
//! it is due and hands its lane's report straight back. Whatever the
//! sender gives goes straight to a [`Receiver`] under the same command
//! table, whose requests the far side registers with places of its own.
//!
//! What must hold for every script:
//!
//! - every paced cell is [`SEND_CELL_LEN`] bytes and every window
//!   [`WINDOW_LEN`], whatever they carry;
//! - the receiver closes on nothing the sender gives: no cell is one it
//!   refuses, and with the transport taking each cell when due, no
//!   message, reply or second cell is late by the receiver's own
//!   deadlines, however many messages are open;
//! - nor is any message late by the sender's;
//! - a command's places are its started room: two for a notice, the
//!   in-flight figure for a request; a reply always finds its place;
//! - each message arrives once, as the command, id and bytes it was
//!   handed over as, and when time has passed every one has arrived.

#![no_main]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use shekyl_link::{
    Cap, CapRule, CapsInForce, Command, CommandRow, CommandTable, Declared, Entitlement, Event,
    Finished, Ids, Kind, MessageId, Name, Opened, Outgoing, Place, Poll, QueueKey, Received,
    Receiver, Sender, Spent, WindowCut, SEND_CELL_LEN, WINDOW_LEN,
};

const fn cap(bytes: u32) -> Cap {
    Cap::new(Declared::new(bytes))
}

const fn row(command: u16, kind: Kind<()>) -> CommandRow<()> {
    CommandRow {
        command: Command::new(command),
        kind,
    }
}

/// The cap of the command the carrier sends.
const CARRIED_CAP: u32 = 60_000;

/// A table of every kind there is: the receiver target's, with caps that
/// take a message through many cells.
const TABLE: CommandTable<()> = CommandTable::new(
    &[
        row(
            0,
            Kind::Request {
                cap: CapRule::Fixed(cap(64)),
                answer: Command::new(0),
                in_flight: 1,
            },
        ),
        row(1, Kind::Notice(CapRule::Fixed(cap(70_000)))),
        row(2, Kind::Notice(CapRule::FollowsTip(()))),
        row(
            3,
            Kind::Request {
                cap: CapRule::Fixed(cap(2_000)),
                answer: Command::new(4),
                in_flight: 3,
            },
        ),
        row(4, Kind::Reply),
        row(
            5,
            Kind::Request {
                cap: CapRule::Fixed(cap(700)),
                answer: Command::new(2),
                in_flight: 2,
            },
        ),
    ],
    Command::new(0),
);

/// The commands the sending side starts in turn, each with its cap. The
/// handshake is done, and command 2 is the carrier's.
const PACED: [(u16, u32); 3] = [(1, 70_000), (3, 2_000), (5, 700)];

/// The requests the far side sends, each with its answer and the most
/// its reply may be.
const ASKED: [(u16, u16, u32); 2] = [(3, 4, 40_000), (5, 2, 9_000)];

/// The carrier's tick.
const TICK: Duration = Duration::from_millis(500);

/// Long enough for everything a script can hold to leave.
const SETTLE: Duration = Duration::from_secs(120);

fn caps() -> CapsInForce {
    TABLE.in_force(|()| cap(CARRIED_CAP))
}

/// The script, read from the front.
struct Script<'a>(&'a [u8]);

impl Script<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn short(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte()?, self.byte()?]))
    }

    /// A payload of a length the script picks, up to `most`, whose bytes
    /// are told apart by where they are.
    fn payload(&mut self, most: u32) -> Option<Arc<[u8]>> {
        let wide = u32::from(self.short()?) * 2;
        let len = wide % (most + 1);
        let seed = self.byte()?;
        Some(
            (0..len)
                .map(|i| seed.wrapping_add(i.to_le_bytes()[0]))
                .collect(),
        )
    }
}

struct Rig {
    sender: Sender,
    key: QueueKey,
    /// The sender's places not handed over, by class.
    pools: Vec<Vec<Place>>,
    /// The far side's request places, by class, and its ids.
    far: Vec<Vec<Place>>,
    far_ids: Ids,
    receiver: Receiver<u32>,
    now: Duration,
    /// The next id this side starts a message under.
    next_started: u32,
    /// Each paced command's messages the sender may still hold, oldest
    /// first.
    places: BTreeMap<u16, Vec<MessageId>>,
    /// The message the carrier is sending, and its next tick.
    carried: Option<MessageId>,
    tick: Duration,
    /// The caps in force.
    caps: CapsInForce,
    /// What was handed over and has not arrived.
    owed: BTreeMap<Name, (Command, Arc<[u8]>)>,
}

impl Rig {
    /// Hand the receiver what the sender gave. A lease is dropped as soon
    /// as it is given: the owner here holds nothing.
    fn feed(&mut self, mut stream: &[u8]) {
        while !stream.is_empty() {
            match self.receiver.receive(self.now, stream) {
                Ok(Received::Cell { event, rest }) => {
                    let message = match event {
                        Event::Delivered(message, _charge) => Some(message),
                        Event::Answered {
                            message,
                            key,
                            place,
                            ..
                        } => {
                            assert_eq!(key, message.id.get());
                            self.far[place.class().index()].push(place);
                            Some(message)
                        }
                        Event::Dropped | Event::Admitted | Event::Appended => None,
                    };
                    if let Some(message) = message {
                        let name = Name {
                            id: message.id,
                            reply: message.reply,
                        };
                        let (command, payload) =
                            self.owed.remove(&name).expect("it was handed over, once");
                        assert_eq!(message.command, command);
                        assert_eq!(message.payload[..], payload[..]);
                    }
                    stream = rest;
                }
                Ok(Received::Incomplete) => panic!("the sender gave part of a cell"),
                Err(cause) => panic!("the receiver closed on the sender's bytes: {cause:?}"),
            }
        }
    }

    fn in_time(&mut self) {
        if let Err(late) = self.sender.expire(self.now) {
            panic!("late by the sender's deadline: {late:?}");
        }
        if let Err(cause) = self.receiver.expire(self.now) {
            panic!("late by the receiver's deadline: {cause:?}");
        }
    }

    /// A message's last cell was cut: its places come back.
    fn place_finished(&mut self, finished: Option<Finished>) {
        let Some(Finished { name, places }) = finished else {
            return;
        };
        self.back(places);
        if self.carried == Some(name.id) && !name.reply {
            self.carried = None;
        }
        if name.reply {
            return;
        }
        let id = name.id;
        for places in self.places.values_mut() {
            places.retain(|&held| held != id);
        }
        self.places.retain(|_, places| !places.is_empty());
    }

    fn back(&mut self, places: Spent) {
        let (first, second) = places.places();
        for place in std::iter::once(first).chain(second) {
            self.pools[place.class().index()].push(place);
        }
    }

    /// One window at the carrier's tick. The transport takes it at this
    /// instant, and its report goes straight back.
    fn window(&mut self) {
        let WindowCut { cut, finished } = self
            .sender
            .window(self.now, self.carried)
            .expect("the window lane's report came back");
        let (bytes, took) = cut.open(&self.key);
        assert_eq!(bytes.len(), WINDOW_LEN);
        self.feed(&bytes);
        self.place_finished(finished);
        self.sender.window_taken(took);
    }

    /// Time passes to `target`, the transport taking each cell at the
    /// instant it is due and the carrier sending a window at each tick
    /// while it has a message.
    fn run_to(&mut self, target: Duration) {
        loop {
            let due = match self.sender.poll(self.now) {
                Poll::Cell { cut, finished } => {
                    let (bytes, took) = cut.open(&self.key);
                    assert_eq!(bytes.len(), SEND_CELL_LEN);
                    self.feed(&bytes);
                    self.place_finished(finished);
                    // Taken at the instant it was due.
                    self.sender.cell_taken(took);
                    continue;
                }
                Poll::Due(at) => Some(at),
                Poll::Idle => None,
                Poll::Untaken => panic!("every report went straight back"),
            };
            let tick = self.carried.map(|_| self.tick);
            let Some(next) = [due, tick].into_iter().flatten().min() else {
                break;
            };
            if next > target {
                break;
            }
            self.now = self.now.max(next);
            self.in_time();
            if tick == Some(next) {
                self.window();
                self.tick = self.now + TICK;
            }
        }
        self.now = self.now.max(target);
        self.in_time();
    }

    /// A message of a paced command, when the command has a place: open,
    /// or waiting behind the one that is.
    fn start(&mut self, script: &mut Script<'_>) -> Option<()> {
        let (command, most) = PACED[usize::from(script.byte()?) % PACED.len()];
        let payload = script.payload(most)?;
        // The scheduler's count of the command's places is the model's.
        let class = TABLE
            .class(Command::new(command), false)
            .expect("in the table");
        let room = TABLE
            .started_room(Command::new(command))
            .expect("in the table");
        let places = self.places.entry(command).or_default();
        let place = self.pools[class.index()].pop();
        assert_eq!(place.is_some(), places.len() < room);
        let Some(place) = place else {
            return Some(());
        };
        let id = MessageId::new(self.next_started);
        self.next_started += 1;
        let after = places.last().copied();
        places.push(id);
        let command = Command::new(command);
        let message = Outgoing::new(id, false, command, payload.clone()).expect("small");
        self.owed.insert(message.name(), (command, payload));
        let message = message.under(cap(most)).expect("within its cap");
        self.sender.push(self.now, place, message, after);
        Some(())
    }

    /// The far side asks, and this side answers at once. A request the
    /// far side's table has no room for is not sent.
    fn answer(&mut self, script: &mut Script<'_>) -> Option<()> {
        let (request, answer, most) = ASKED[usize::from(script.byte()?) % ASKED.len()];
        let payload = script.payload(most)?;
        let request = Command::new(request);
        let far_class = TABLE.class(request, false).expect("in the table");
        let Some(far_place) = self.far[far_class.index()].pop() else {
            return Some(());
        };
        let fresh = self.far_ids.mint().expect("few requests");
        let entitlement = Entitlement {
            request: TABLE.request(request).expect("a request"),
            entitled: cap(most),
        };
        let raw = fresh.id().get();
        let id = self.receiver.register(fresh, entitlement, raw);
        // The far side's request has left: it is this side's to answer.
        self.receiver.left(id, far_place, self.now);
        let command = Command::new(answer);
        // A request the far side's table admits always finds its reply's
        // place: a reply's place is free from its last cut, which is
        // before the far side has the reply and frees its own entry.
        let class = TABLE.class(command, true).expect("in the table");
        let place = self.pools[class.index()]
            .pop()
            .expect("a request within the table has its reply's place");
        let message = Outgoing::new(id, true, command, payload.clone()).expect("small");
        self.owed.insert(message.name(), (command, payload));
        // A reply is taken under what its request entitled.
        let message = message.under(cap(most)).expect("within its cap");
        self.sender.push(self.now, place, message, None);
        Some(())
    }

    /// The carrier takes a message, when it has none.
    fn carry(&mut self, script: &mut Script<'_>) -> Option<()> {
        let payload = script.payload(CARRIED_CAP)?;
        if self.carried.is_some() {
            return Some(());
        }
        let command = Command::new(2);
        let class = TABLE.class(command, false).expect("in the table");
        let places = [
            self.pools[class.index()]
                .pop()
                .expect("the carrier's command is its own"),
            self.pools[class.index()].pop().expect("both of its places"),
        ];
        let id = MessageId::new(self.next_started);
        self.next_started += 1;
        let message = Outgoing::new(id, false, command, payload.clone()).expect("small");
        self.owed.insert(message.name(), (command, payload));
        let message = message.under(cap(CARRIED_CAP)).expect("within its cap");
        self.sender.carry(self.now, places, message);
        self.carried = Some(id);
        self.tick = self.now + TICK;
        Some(())
    }

    fn step(&mut self, script: &mut Script<'_>) -> Option<()> {
        match script.byte()? {
            0..=79 => self.start(script)?,
            80..=119 => self.answer(script)?,
            120..=139 => self.carry(script)?,
            // A dummy window from a carrier with nothing to send.
            140..=149 => {
                if self.carried.is_none() {
                    self.window();
                }
            }
            150..=199 => {
                let by = Duration::from_millis(u64::from(script.byte()?));
                self.run_to(self.now + by);
            }
            200..=255 => {
                let by = Duration::from_millis(u64::from(script.short()?));
                self.run_to(self.now + by);
            }
        }
        assert!(self.sender.held() <= TABLE.send_room());
        // The bytes held are within the caps they were taken under, and
        // those within the send bound under the caps in force: what this
        // side starts, and a reply for each request the far side may have
        // waiting at what the request entitled.
        let held = u64::try_from(self.sender.held_bytes()).expect("small");
        let under = self.sender.bound_bytes();
        assert!(held <= under, "{held} bytes held under caps of {under}");
        let replies: u64 = ASKED
            .iter()
            .map(|(_, answer, most)| {
                u64::try_from(TABLE.owed(Command::new(*answer))).expect("small") * u64::from(*most)
            })
            .sum();
        let bound = self.caps.started_bound() + replies;
        assert!(under <= bound, "caps of {under} past the bound of {bound}");
        Some(())
    }
}

fuzz_target!(|data: &[u8]| {
    let now = Duration::from_secs(1);
    let caps = caps();
    let mut receiver = Receiver::new(caps.clone(), now);
    receiver.establish();
    let Opened {
        sender,
        places: pools,
        key,
    } = Sender::open(caps.turns(), &TABLE.rooms(), now);
    let far = Sender::open(caps.turns(), &TABLE.rooms(), now).places;
    let mut rig = Rig {
        sender,
        key,
        pools,
        far,
        far_ids: Ids::default(),
        caps,
        receiver,
        now,
        next_started: 0,
        places: BTreeMap::new(),
        carried: None,
        tick: now,
        owed: BTreeMap::new(),
    };
    let mut script = Script(data);
    while rig.step(&mut script).is_some() {}
    rig.run_to(rig.now + SETTLE);
    assert!(rig.owed.is_empty(), "not arrived: {:?}", rig.owed.keys());
    assert_eq!(rig.sender.held(), 0);
});
