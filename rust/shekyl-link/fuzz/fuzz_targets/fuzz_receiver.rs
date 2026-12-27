// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The receive side on bytes from anyone (`LINK_LAYER_LAYOUT.md` §5).
//!
//! The input is a script. Each step either hands the receiver bytes (raw,
//! or a cell built from the script, so that a body long enough to pass the
//! floor costs the fuzzer four bytes and not 512) or does what the session
//! around it does: send a request, move the caps, let time pass, hold and
//! give back the permit, drop a delivered message. Like the session, the
//! rig reads nothing while it holds a delivered message (the lease): bytes
//! handed over then, and those after a delivery, are not read.
//!
//! After every step the charges are checked against a model that knows only
//! what was delivered and is still held:
//!
//! - the peer's account is never past the share
//!   ([`Receiver::share`]). No check in the receiver holds that; it follows
//!   from one message a command, each within its cap, and the lease. A
//!   share that shrinks closes nothing, so the bound is the largest share
//!   in force since the account was last empty;
//! - a delivered message is exactly what it declared, and its drop
//!   releases exactly that, whatever padding its last cell carried; a cell
//!   is refused for carrying more than its message owes only when it is
//!   not the last;
//! - a request is registered only with a place of its command, which a
//!   sender made, and a fresh id, so no command ever has more awaiting
//!   replies than its own figure; it is charged exactly its entitlement;
//! - a reply opens only once its request has left; it brings back the key
//!   it was registered with and the place it was sent with;
//! - a close releases everything but what an owner still holds, and a
//!   closed session answers its first cause for good.

#![no_main]

use std::collections::BTreeMap;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use shekyl_link::{
    Cap, CapRule, CapsInForce, Charge, Close, Command, CommandRow, CommandTable, Declared,
    Entitlement, Event, Flags, Ids, Kind, MessageId, Place, Received, Receiver, Sender,
    CELL_HEADER_LEN,
};

/// Where a cell's flag byte is: after its two-byte length.
const FLAGS_AT: usize = 2;

const fn cap(bytes: u32) -> Cap {
    Cap::new(Declared::new(bytes))
}

const fn row(command: u16, kind: Kind<()>) -> CommandRow<()> {
    CommandRow {
        command: Command::new(command),
        kind,
    }
}

/// A table of every kind there is, with caps a short input can reach.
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

fn caps(tip: u16) -> CapsInForce {
    TABLE.in_force(|()| cap(u32::from(tip)))
}

/// The script, read from the front.
struct Script<'a>(&'a [u8]);

impl<'a> Script<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn short(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte()?, self.byte()?]))
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        taken
    }

    /// One cell's bytes: a flag byte as it comes, a small id, a length, and
    /// for an opening cell a small command and a declared length.
    fn cell(&mut self) -> Option<Vec<u8>> {
        let flags = self.byte()?;
        let id = u32::from(self.byte()? % 16);
        let payload = usize::from(self.short()? % 1_024);
        let mut body = Vec::new();
        if flags & 1 != 0 {
            body.extend_from_slice(&u16::from(self.byte()? % 7).to_le_bytes());
            body.extend_from_slice(&u32::from(self.short()?).to_le_bytes());
        }
        body.resize(body.len() + payload, 0);
        let length = u16::try_from(CELL_HEADER_LEN + body.len()).expect("under 1,100");
        let mut cell = length.to_le_bytes().to_vec();
        cell.push(flags);
        cell.extend_from_slice(&id.to_le_bytes());
        cell.extend_from_slice(&body);
        Some(cell)
    }
}

struct Rig {
    receiver: Receiver<u32>,
    ids: Ids,
    /// The started places of each request command, from a sender made with
    /// the table's rooms: what a request is registered with.
    places: BTreeMap<u16, Vec<Place>>,
    /// Registered requests whose last cell is not cut: their places.
    leaving: BTreeMap<u32, Place>,
    now: Duration,
    /// The largest share in force since the peer's account was last empty.
    bound: u64,
    /// Delivered messages' charges, with whether each was a reply.
    held: Vec<(bool, Charge)>,
    /// The requests taken whose replies have not been delivered: each id's
    /// command and what it entitled.
    asked: BTreeMap<u32, (Command, u32)>,
    closed: Option<Close>,
}

impl Rig {
    fn held(&self, reply: bool) -> u64 {
        let charges = self.held.iter().filter(|(kind, _)| *kind == reply);
        charges.map(|(_, c)| u64::from(c.declared().get())).sum()
    }

    fn check(&mut self) {
        let charged = self.receiver.charged();
        if let Some(share) = self.receiver.share() {
            self.bound = if charged.started == 0 {
                share.bytes()
            } else {
                self.bound.max(share.bytes())
            };
        }
        assert!(charged.started <= self.bound);
        assert!(charged.started >= self.held(false));
        assert!(charged.requested >= self.held(true));
        if self.closed.is_some() {
            assert_eq!(charged.started, self.held(false));
            assert_eq!(charged.requested, self.held(true));
            assert_eq!(self.receiver.next_deadline(), None);
        }
    }

    fn close(&mut self, cause: Close) {
        // Transition 7, the share check, is retired.
        assert!((1..=14).contains(&cause.transition()) && cause.transition() != 7);
        assert_eq!(*self.closed.get_or_insert(cause), cause);
        self.asked.clear();
    }

    /// The request command `command`'s places, back from an answer.
    fn back(&mut self, command: Command, place: Place) {
        self.places.entry(command.get()).or_default().push(place);
    }

    /// How many requests of `command` await replies.
    fn awaiting(&self, command: Command) -> usize {
        self.asked
            .values()
            .filter(|(asked, _)| *asked == command)
            .count()
    }

    /// Hand over a stream's bytes until they run out, the session closes, or
    /// a message is delivered and its lease is held. Nothing is read while
    /// a lease is held.
    fn feed(&mut self, mut stream: &[u8]) {
        if !self.held.is_empty() {
            return;
        }
        loop {
            let before = self.receiver.charged();
            match self.receiver.receive(self.now, stream) {
                Ok(Received::Incomplete) => return,
                Ok(Received::Cell { event, rest }) => {
                    assert!(self.closed.is_none());
                    assert!(stream.len() - rest.len() >= CELL_HEADER_LEN);
                    let after = self.receiver.charged();
                    assert!(after.requested <= before.requested);
                    match event {
                        Event::Dropped | Event::Appended => assert_eq!(after, before),
                        Event::Admitted => {}
                        Event::Delivered(message, charge) => {
                            assert!(!message.reply);
                            assert_eq!(message.payload.len(), charge.declared().get() as usize);
                            self.held.push((false, charge));
                            self.check();
                            return;
                        }
                        Event::Answered {
                            message,
                            charge,
                            key,
                            place,
                        } => {
                            assert!(message.reply);
                            assert_eq!(key, message.id.get(), "the key it was registered with");
                            assert_eq!(message.payload.len(), charge.declared().get() as usize);
                            let (request, _) =
                                self.asked.remove(&key).expect("a registered request");
                            assert_eq!(TABLE.class(request, false), Some(place.class()));
                            self.back(request, place);
                            self.held.push((true, charge));
                            self.check();
                            return;
                        }
                    }
                    stream = rest;
                }
                Err(cause) => {
                    // Padding is a last cell's alone: only a cell without
                    // `LAST` is ever refused for carrying too much.
                    if matches!(cause, Close::PastDeclared { .. }) && self.closed.is_none() {
                        assert_eq!(stream[FLAGS_AT] & Flags::LAST.bits(), 0);
                    }
                    self.close(cause);
                    return;
                }
            }
            self.check();
        }
    }

    fn step(&mut self, script: &mut Script<'_>) -> Option<()> {
        match script.byte()? {
            0..=127 => {
                let cell = script.cell()?;
                self.feed(&cell);
            }
            128..=159 => {
                let length = usize::from(script.short()?);
                self.feed(script.take(length));
            }
            160..=177 => {
                // A request is registered with one of its command's places
                // and a fresh id; a command with none left sends nothing.
                let request = Command::new([0, 3, 5][usize::from(script.byte()? % 3)]);
                let entitled = u32::from(script.short()?);
                let Some(place) = self.places.get_mut(&request.get()).and_then(Vec::pop) else {
                    return Some(());
                };
                let Some(fresh) = self.ids.mint() else {
                    return Some(());
                };
                let before = self.receiver.charged().requested;
                let entitlement = Entitlement {
                    request: TABLE.request(request).expect("a request"),
                    entitled: cap(entitled),
                };
                let raw = fresh.id().get();
                let id = self.receiver.register(fresh, entitlement, raw);
                assert_eq!(id.get(), raw);
                let charged = self.receiver.charged().requested - before;
                if self.closed.is_none() {
                    assert_eq!(charged, u64::from(entitled));
                    assert!(self.asked.insert(raw, (request, entitled)).is_none());
                    self.leaving.insert(raw, place);
                    assert!(Some(self.awaiting(request)) <= TABLE.in_flight(request));
                } else {
                    assert_eq!(charged, 0, "a closed session takes it and forgets it");
                }
            }
            178..=183 => {
                // A leaving request's last cell is cut.
                let which = usize::from(script.byte()?);
                if let Some(&raw) = self.leaving.keys().nth(which % self.leaving.len().max(1)) {
                    let place = self.leaving.remove(&raw).expect("listed");
                    self.receiver.left(MessageId::new(raw), place, self.now);
                }
            }
            184..=199 => self.receiver.establish(),
            200..=211 => self.receiver.set_caps(caps(script.short()?)),
            212..=223 => {
                self.now += Duration::from_millis(u64::from(script.short()?));
                let due = self
                    .receiver
                    .next_deadline()
                    .is_some_and(|by| by <= self.now);
                match self.receiver.expire(self.now) {
                    Ok(()) => assert!(!due),
                    Err(cause) => {
                        assert!(due || self.closed.is_some());
                        self.close(cause);
                    }
                }
            }
            224..=231 => self.receiver.pause(self.now),
            232..=239 => self.receiver.resume(self.now),
            240..=255 => {
                let which = usize::from(script.byte()?);
                if !self.held.is_empty() {
                    let (reply, charge) = self.held.swap_remove(which % self.held.len());
                    let bytes = u64::from(charge.declared().get());
                    let before = self.receiver.charged();
                    drop(charge);
                    let after = self.receiver.charged();
                    let released = if reply {
                        before.requested - after.requested
                    } else {
                        before.started - after.started
                    };
                    assert_eq!(released, bytes);
                }
            }
        }
        self.check();
        Some(())
    }
}

fuzz_target!(|data: &[u8]| {
    let now = Duration::from_secs(1);
    let caps = caps(3_000);
    let opened = Sender::open(caps.turns(), &TABLE.rooms(), now);
    let mut places: BTreeMap<u16, Vec<Place>> = BTreeMap::new();
    for request in [0, 3, 5].map(Command::new) {
        let class = TABLE.class(request, false).expect("in the table");
        let pool = opened.places[class.index()].len();
        assert_eq!(
            Some(pool),
            TABLE.in_flight(request),
            "a request's room is its in-flight figure"
        );
    }
    for (class, pool) in opened.places.into_iter().enumerate() {
        for request in [0, 3, 5].map(Command::new) {
            if TABLE.class(request, false).map(|c| c.index()) == Some(class) {
                places.insert(request.get(), pool);
                break;
            }
        }
    }
    let mut rig = Rig {
        bound: caps.before_handshake().bytes(),
        ids: Ids::default(),
        places,
        leaving: BTreeMap::new(),
        receiver: Receiver::new(caps, now),
        now,
        held: Vec::new(),
        asked: BTreeMap::new(),
        closed: None,
    };
    let mut script = Script(data);
    while rig.step(&mut script).is_some() {}
});
