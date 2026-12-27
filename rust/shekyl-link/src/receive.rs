// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The receive side: one session's admission, assembly and deadlines
//! (`LINK_LAYER_LAYOUT.md` §4 and §5).
//!
//! A [`Receiver`] is a pure state machine. It reads no socket and no clock:
//! the caller hands it the stream's bytes and the time. Each cell either
//! moves it by one [`Event`] or closes the session with a [`Close`], whose
//! cause names the transition of §5 that refused it. A close releases every
//! charge the receiver holds, and a closed receiver answers every later
//! call with the same cause.
//!
//! # Order
//!
//! A cell is checked in §5's order and closes under the first check it
//! fails. The clocks are read before the cell: a deadline that has passed
//! by the time a cell arrives passed first.
//!
//! # What the share rests on
//!
//! Admission charges a message and does not check the share: the share is
//! what the checks admission does make come to. Each command a peer may
//! start has at most one unfinished message (transition 6), within its cap
//! (transition 5), so what is open never passes the sum of the caps. A
//! delivered message stays charged while an owner holds it, so the session
//! reads nothing while an owner holds one (Rick, 2026-12-21 and
//! 2026-12-22: the lease). [`Receiver::pause`] is how it tells the clocks.
//!
//! # Memory
//!
//! A declared length is charged and never allocated: a message's buffer
//! grows as its bytes arrive and never past its declared length.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::budget::{Account, Cap, Charge, Share};
use crate::cell::{decode, Cell, CellBody, CellRefusal, Decoded, Flags, MessageId};
use crate::clock::{second_cell_deadline, total_deadline, Clock, RunningTime};
use crate::message::{Command, Declared, MessageHeader};
use crate::sender::{Fresh, Place};
use crate::table::{CapsInForce, Request, Start};

/// A whole message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// What it is.
    pub command: Command,
    /// Its id: the request it answers when [`Self::reply`], and otherwise
    /// the peer's own.
    pub id: MessageId,
    /// Whether it answers a request this node sent.
    pub reply: bool,
    /// Its payload, exactly its declared length.
    pub payload: Vec<u8>,
}

/// What one cell did. `K` is the asker's key a request was registered with
/// ([`Receiver::register`]).
#[derive(Debug)]
pub enum Event<K> {
    /// A dummy: nothing changed (transition 2).
    Dropped,
    /// A message opened, and more of it is to come (transitions 8 and 9).
    Admitted,
    /// An open message grew (transition 12).
    Appended,
    /// A message the peer started is whole. The owner holds its charge with
    /// it, and dropping the charge releases it (transitions 12 and 15).
    Delivered(Message, Charge),
    /// A reply is whole, with what its request was registered with: the
    /// asker's key, and the request's place, which returns with its answer.
    Answered {
        /// The reply.
        message: Message,
        /// Its charge, held as [`Self::Delivered`]'s is.
        charge: Charge,
        /// The asker's key.
        key: K,
        /// The request's place.
        place: Place,
    },
}

/// What [`Receiver::receive`] found at the head of its input.
#[derive(Debug)]
pub enum Received<'a, K> {
    /// One cell: what it did, and the input after it.
    Cell {
        /// What the cell did.
        event: Event<K>,
        /// The input that follows the cell.
        rest: &'a [u8],
    },
    /// The input ends before the cell does. Read more, and hand over the
    /// same bytes and what followed them.
    Incomplete,
}

/// Why the session closes. Each cause is one check of §5, and
/// [`Self::transition`] is its number there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Close {
    /// A cell the codec refuses on its own.
    #[error("{0}")]
    Cell(#[from] CellRefusal),
    /// A cell that is not its message's last carries fewer bytes than
    /// [`crate::NON_FINAL_BODY_FLOOR`].
    #[error("a cell that is not its message's last carries only {body} bytes")]
    UnderFloor {
        /// The bytes it carried.
        body: usize,
    },
    /// The peer opened a message under an id it already has open.
    #[error("the peer opened message {} twice", id.get())]
    AlreadyOpen {
        /// The id.
        id: MessageId,
    },
    /// The command is not in the closed set.
    #[error("the peer started a message of the unknown command {}", command.get())]
    UnknownCommand {
        /// The command.
        command: Command,
    },
    /// The peer started a message of a command that only answers requests.
    #[error("the peer started command {}, which only answers a request", command.get())]
    StartedReply {
        /// The command.
        command: Command,
    },
    /// Before the handshake completed, the peer sent another command.
    #[error("the peer sent command {} before the handshake completed", command.get())]
    BeforeHandshake {
        /// The command.
        command: Command,
    },
    /// The peer started a second handshake on a session whose handshake
    /// completed.
    #[error("the peer started a second handshake, command {}", command.get())]
    HandshakeAgain {
        /// The handshake's command.
        command: Command,
    },
    /// The message is longer than its command's cap.
    #[error(
        "the peer declared {} bytes of command {}, whose cap is {}",
        declared.get(), command.get(), cap.largest().get()
    )]
    OverCap {
        /// The command.
        command: Command,
        /// The length it declared.
        declared: Declared,
        /// The command's cap.
        cap: Cap,
    },
    /// A message of the same command is unfinished.
    #[error("the peer started command {} while its last is unfinished", command.get())]
    CommandOpen {
        /// The command.
        command: Command,
    },
    /// A reply is not the command its request asks for.
    #[error("the peer answered with command {}, not {}", got.get(), expected.get())]
    WrongReply {
        /// The command the request's answer is.
        expected: Command,
        /// The command the peer sent.
        got: Command,
    },
    /// A reply is longer than its request entitled.
    #[error(
        "the peer's reply declared {} bytes, where its request entitled {}",
        declared.get(), entitled.largest().get()
    )]
    OverEntitled {
        /// The length it declared.
        declared: Declared,
        /// The size the request entitled.
        entitled: Cap,
    },
    /// A reply names no request that waits for one.
    #[error("the peer answered request {}, which awaits no reply", id.get())]
    Unrequested {
        /// The id.
        id: MessageId,
    },
    /// A reply opened before its request's last cell was cut: the peer
    /// answered what it cannot have read (Rick, 2026-12-26, `LO-Q1`).
    #[error("the peer answered request {} before it was sent", id.get())]
    ReplyBeforeAsked {
        /// The request.
        id: MessageId,
    },
    /// A cell continues a message that is not open.
    #[error("a cell continues message {}, which is not open", id.get())]
    NotOpen {
        /// The id.
        id: MessageId,
    },
    /// A message carried more bytes than it declared.
    #[error("message {} ran past the {} bytes it declared", id.get(), declared.get())]
    PastDeclared {
        /// The id.
        id: MessageId,
        /// The length it declared.
        declared: Declared,
    },
    /// A message ended before the bytes it declared.
    #[error("message {} ended after {received} of {} bytes", id.get(), declared.get())]
    Short {
        /// The id.
        id: MessageId,
        /// The length it declared.
        declared: Declared,
        /// The bytes that arrived.
        received: usize,
    },
    /// Nothing followed a message's first cell in time.
    #[error("nothing followed the first cell of message {} in time", id.get())]
    SecondCellLate {
        /// The id.
        id: MessageId,
    },
    /// A message the peer started did not end in time.
    #[error("message {} did not end in time", id.get())]
    MessageLate {
        /// The id.
        id: MessageId,
    },
    /// A request's reply was not delivered in time, whether or not it
    /// opened.
    #[error("the reply to request {} was not delivered in time", id.get())]
    ReplyLate {
        /// The request.
        id: MessageId,
    },
}

impl Close {
    /// The transition of `LINK_LAYER_LAYOUT.md` §5 this cause is. The rules
    /// that only the handshake is admitted before it completes, and that it
    /// is not started again after, stand where a peer-started command is
    /// judged, transition 4. Transition 7, the share check, is retired
    /// (2026-12-22): the share follows from transitions 5 and 6 and the
    /// lease, so no cell can fail it.
    #[must_use]
    pub const fn transition(&self) -> u8 {
        match self {
            Self::Cell(_) | Self::UnderFloor { .. } => 1,
            Self::AlreadyOpen { .. } => 3,
            Self::UnknownCommand { .. }
            | Self::StartedReply { .. }
            | Self::BeforeHandshake { .. }
            | Self::HandshakeAgain { .. } => 4,
            Self::OverCap { .. } => 5,
            Self::CommandOpen { .. } => 6,
            Self::WrongReply { .. } | Self::OverEntitled { .. } => 9,
            Self::Unrequested { .. } | Self::ReplyBeforeAsked { .. } => 10,
            Self::NotOpen { .. } => 11,
            Self::PastDeclared { .. } | Self::Short { .. } => 12,
            Self::SecondCellLate { .. } | Self::MessageLate { .. } => 13,
            Self::ReplyLate { .. } => 14,
        }
    }
}

/// What a request this node sends entitles its reply to (`WSZ-2`).
///
/// The reply's command is the table's, and its deadline the link layer's:
/// the entitled size at an N-th of the link's rate, and the allowance
/// ([`total_deadline`]). An owner gives neither, so no owner has a clock
/// that closes on a reply (`WSZ-5`, amended 2026-12-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entitlement {
    /// The request.
    pub request: Request,
    /// The longest reply the request can have.
    pub entitled: Cap,
}

/// Where a request's entry is (Rick, 2026-12-26, `LO-Q1`).
#[derive(Debug)]
enum Stage {
    /// Handed to the sender, its last cell not yet cut. Its send deadline
    /// holds it, and no reply may open.
    Leaving,
    /// Its last cell was cut at `at` while the clock was paused. The reply
    /// deadline is drawn when the clock runs again, from `at`. The place
    /// waits here for the answer.
    Cut { at: Duration, place: Place },
    /// Its last cell is cut: its reply's deadline runs, and the place it
    /// was sent with waits here for the answer.
    Awaiting { deadline: RunningTime, place: Place },
}

/// One request this node registered, charged since it was handed over.
#[derive(Debug)]
struct Entry<K> {
    reply: Command,
    entitled: Cap,
    key: K,
    stage: Stage,
    charge: Charge,
}

/// The requests this node has sent whose replies have not opened, by id
/// (`WSZ-2`). It is this node's own, so it bounds what replies may hold.
#[derive(Debug)]
struct RequestTable<K>(BTreeMap<MessageId, Entry<K>>);

impl<K> RequestTable<K> {
    /// Transitions 9 and 10: `header` opens a reply to request `id`. The
    /// entitlement is consumed and its charge lowered to what the reply
    /// declares.
    fn open(&mut self, id: MessageId, header: MessageHeader) -> Result<Open<K>, Close> {
        // Every refusal below closes the session, which drops the table.
        let Entry {
            reply,
            entitled,
            key,
            stage,
            mut charge,
        } = self.0.remove(&id).ok_or(Close::Unrequested { id })?;
        // A cut whose clock has not resumed yet is still leaving as far as
        // a reply is concerned: the session does not read while the clock
        // is paused, and [`Receiver::resume`] draws the deadline first.
        let Stage::Awaiting { deadline, place } = stage else {
            return Err(Close::ReplyBeforeAsked { id });
        };
        if header.command != reply {
            return Err(Close::WrongReply {
                expected: reply,
                got: header.command,
            });
        }
        if !entitled.admits(header.declared) {
            return Err(Close::OverEntitled {
                declared: header.declared,
                entitled,
            });
        }
        charge.lower(header.declared);
        Ok(Open {
            header,
            asked: Some(Asker { key, place }),
            payload: Vec::new(),
            charge,
            deadline,
            second_cell: None,
        })
    }
}

/// What a reply carries back to its asker.
#[derive(Debug)]
struct Asker<K> {
    key: K,
    place: Place,
}

/// An unfinished message (§4).
#[derive(Debug)]
struct Open<K> {
    header: MessageHeader,
    /// The asker of the request a reply answers. `None` for a message the
    /// peer started.
    asked: Option<Asker<K>>,
    payload: Vec<u8>,
    charge: Charge,
    /// When its last cell must have arrived.
    deadline: RunningTime,
    /// When its second must have, until it has. A reply has none: its
    /// request's deadline is its only one (transition 9).
    second_cell: Option<RunningTime>,
}

impl<K> Open<K> {
    /// Take one cell's `bytes`; `last` when the cell ends the message.
    /// `Ok(true)` when the message is whole (transition 12).
    ///
    /// A message's end is always marked. On the last cell, whatever
    /// follows the bytes the message still owes is padding: it is dropped
    /// here, unread, and the message is delivered at its declared length.
    /// A cell that is not the last carries no padding, so one byte past
    /// what the message owes closes.
    fn take(&mut self, id: MessageId, bytes: &[u8], last: bool) -> Result<bool, Close> {
        let declared = self.header.declared;
        let whole = declared.bytes();
        let owed = whole - self.payload.len();
        let bytes = if last {
            bytes.get(..owed).ok_or(Close::Short {
                id,
                declared,
                received: self.payload.len() + bytes.len(),
            })?
        } else if bytes.len() > owed {
            return Err(Close::PastDeclared { id, declared });
        } else {
            bytes
        };
        let received = self.payload.len() + bytes.len();
        if received > self.payload.capacity() {
            // Double, as a `Vec` does, and never past the declared length.
            let room = received.max(self.payload.capacity() * 2).min(whole);
            self.payload.reserve_exact(room - self.payload.len());
        }
        self.payload.extend_from_slice(bytes);
        Ok(last)
    }

    fn deliver(self, id: MessageId) -> Event<K> {
        let message = Message {
            command: self.header.command,
            id,
            reply: self.asked.is_some(),
            payload: self.payload,
        };
        match self.asked {
            Some(Asker { key, place }) => Event::Answered {
                message,
                charge: self.charge,
                key,
                place,
            },
            None => Event::Delivered(message, self.charge),
        }
    }
}

/// What the receiver holds of an open session.
#[derive(Debug)]
struct Session<K> {
    caps: CapsInForce,
    /// Until the handshake completes, only its command is admitted.
    established: bool,
    clock: Clock,
    /// Unfinished messages the peer started, by its ids.
    started: BTreeMap<MessageId, Open<K>>,
    /// Unfinished replies, by this node's request ids.
    replies: BTreeMap<MessageId, Open<K>>,
    requests: RequestTable<K>,
}

/// The bytes a session is charged now, on each of its accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Charged {
    /// For the messages its peer started. Never over the share, while the
    /// session reads nothing as an owner holds a delivered message.
    pub started: u64,
    /// For the replies this node asked for, opened or not.
    pub requested: u64,
}

/// One session's receive side. `K` is the key an asker registers each
/// request with ([`Self::register`]): the receiver holds it beside the
/// request's entry and hands it back with the reply. It never reads one,
/// and none goes on the wire.
#[derive(Debug)]
pub struct Receiver<K> {
    session: Result<Session<K>, Close>,
    started: Arc<Account>,
    requested: Arc<Account>,
}

impl<K> Receiver<K> {
    /// The receive side of a session that opens at `now`, before its
    /// handshake, under `caps`.
    #[must_use]
    pub fn new(caps: CapsInForce, now: Duration) -> Self {
        Self {
            session: Ok(Session {
                caps,
                established: false,
                clock: Clock::start(now),
                started: BTreeMap::new(),
                replies: BTreeMap::new(),
                requests: RequestTable(BTreeMap::new()),
            }),
            started: Arc::default(),
            requested: Arc::default(),
        }
    }

    /// The handshake completed: every command of the set is admitted.
    pub fn establish(&mut self) {
        if let Ok(session) = &mut self.session {
            session.established = true;
        }
    }

    /// The caps in force moved, and the share with them. What is already
    /// charged stays: a share that shrinks under it closes nothing and
    /// bounds the next admission.
    pub fn set_caps(&mut self, caps: CapsInForce) {
        if let Ok(session) = &mut self.session {
            session.caps = caps;
        }
    }

    /// An owner holds the session's permit from `now`: the session does not
    /// read, and no deadline runs.
    pub fn pause(&mut self, now: Duration) {
        if let Ok(session) = &mut self.session {
            session.clock.pause(now);
        }
    }

    /// The owner let the permit go at `now`. A request cut while the clock
    /// was paused has its reply deadline drawn now, from its cut on the
    /// clock as it runs: a cut after `now` was on running time.
    pub fn resume(&mut self, now: Duration) {
        if let Ok(session) = &mut self.session {
            session.clock.resume(now);
            session.draw_cuts();
        }
    }

    /// This node hands request `fresh` to its sender at `now`, for `key`.
    /// Its reply is charged here, at its entitled size, so an admitted reply
    /// never waits for room (`WSZ-3`). Until [`Self::left`] says its last
    /// cell is cut, the request's send deadline holds it and a reply to it
    /// closes the session. Nothing is refused: the id was never given
    /// before, and the request's place was its room. A closed session takes
    /// the request and forgets it: its reply will not come.
    pub fn register(&mut self, fresh: Fresh, entitlement: Entitlement, key: K) -> MessageId {
        let id = fresh.spend();
        if let Ok(session) = &mut self.session {
            let Entitlement { request, entitled } = entitlement;
            session.requests.0.insert(
                id,
                Entry {
                    reply: request.answer(),
                    entitled,
                    key,
                    stage: Stage::Leaving,
                    charge: self.requested.charge(entitled.largest()),
                },
            );
        }
        id
    }

    /// Request `id`'s last cell was cut at `now`: its reply may open from
    /// here, within the reply deadline, which starts now. A cut while the
    /// clock is paused keeps the cut on the entry, and the deadline is
    /// drawn when the clock runs ([`Self::resume`]). `place` is the place
    /// it was sent with, which waits for the answer. On a closed session
    /// the place ends with it.
    ///
    /// # Panics
    ///
    /// The id is not a request this node handed over, or its last cell was
    /// already cut. The place would otherwise leave the circulation while
    /// the session stayed open.
    pub fn left(&mut self, id: MessageId, place: Place, now: Duration) {
        let Ok(session) = &mut self.session else {
            return;
        };
        let Some(entry) = session.requests.0.get_mut(&id) else {
            panic!("request {} left the sender without a table entry", id.get());
        };
        if !matches!(entry.stage, Stage::Leaving) {
            panic!("request {} left the sender twice", id.get());
        }
        let within = total_deadline(entry.entitled.largest(), session.caps.turns());
        entry.stage = if session.clock.runs() {
            Stage::Awaiting {
                deadline: session.clock.at(now).after(within),
                place,
            }
        } else {
            Stage::Cut { at: now, place }
        };
    }

    /// Read one cell from the head of `input`, which arrived at `now`.
    ///
    /// # Errors
    ///
    /// The session closes ([`Close`]).
    pub fn receive<'a>(
        &mut self,
        now: Duration,
        input: &'a [u8],
    ) -> Result<Received<'a, K>, Close> {
        self.expire(now)?;
        match decode(input) {
            Ok(Decoded::Incomplete) => Ok(Received::Incomplete),
            Ok(Decoded::Cell { cell, rest }) => {
                let event = self.cell(now, &cell)?;
                Ok(Received::Cell { event, rest })
            }
            Err(refusal) => Err(self.close(refusal.into())),
        }
    }

    /// Close the session if a deadline has passed at `now` (transitions 13
    /// and 14).
    ///
    /// # Errors
    ///
    /// The session closes ([`Close`]), now or before.
    pub fn expire(&mut self, now: Duration) -> Result<(), Close> {
        let late = match &self.session {
            Ok(session) => session.late(session.clock.at(now)),
            Err(closed) => return Err(*closed),
        };
        match late {
            Some(cause) => Err(self.close(cause)),
            None => Ok(()),
        }
    }

    /// When the first deadline has passed on the caller's clock, if nothing
    /// pauses the session before it: [`Self::expire`] at that instant
    /// closes the session. `None` when none is running.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        let session = self.session.as_ref().ok()?;
        session.clock.when(session.first_deadline()?)
    }

    /// The share the session's peer is admitted under now: the handshake's
    /// cap until it completes, and the sum of every startable command's cap
    /// after. `None` once the session has closed.
    #[must_use]
    pub fn share(&self) -> Option<Share> {
        let session = self.session.as_ref().ok()?;
        Some(if session.established {
            session.caps.share()
        } else {
            session.caps.before_handshake()
        })
    }

    /// What the session is charged now, delivered messages an owner still
    /// holds included.
    #[must_use]
    pub fn charged(&self) -> Charged {
        Charged {
            started: self.started.charged(),
            requested: self.requested.charged(),
        }
    }

    /// Release everything the session holds, and answer `cause` from here
    /// on (transition 16).
    fn close(&mut self, cause: Close) -> Close {
        self.session = Err(cause);
        cause
    }

    fn cell(&mut self, now: Duration, cell: &Cell<'_>) -> Result<Event<K>, Close> {
        let done = match &mut self.session {
            Ok(session) => session.cell(now, cell, &self.started),
            Err(closed) => return Err(*closed),
        };
        done.map_err(|cause| self.close(cause))
    }
}

impl<K> Session<K> {
    /// Draw the reply deadline of every request cut while the clock was
    /// paused, from its cut on the clock as it now runs.
    fn draw_cuts(&mut self) {
        let turns = self.caps.turns();
        for entry in self.requests.0.values_mut() {
            let stage = std::mem::replace(&mut entry.stage, Stage::Leaving);
            entry.stage = match stage {
                Stage::Cut { at, place } => Stage::Awaiting {
                    deadline: self
                        .clock
                        .at(at)
                        .after(total_deadline(entry.entitled.largest(), turns)),
                    place,
                },
                other => other,
            };
        }
    }

    /// §5's transitions 1 to 12, in order.
    fn cell(
        &mut self,
        now: Duration,
        cell: &Cell<'_>,
        account: &Arc<Account>,
    ) -> Result<Event<K>, Close> {
        let flags = cell.header().flags();
        let id = cell.header().id();
        let last = flags.contains(Flags::LAST);
        let reply = flags.contains(Flags::REPLY);
        // 1, what the codec reports and does not refuse. A dummy has no
        // `LAST`, so the floor is its too.
        if cell.under_floor() {
            return Err(Close::UnderFloor {
                body: cell.header().length().body_len(),
            });
        }
        match cell.body() {
            // 2.
            CellBody::Dummy => Ok(Event::Dropped),
            CellBody::Opening { message, payload } => {
                let mut open = if reply {
                    if !self.established && message.command != self.caps.handshake() {
                        return Err(Close::BeforeHandshake {
                            command: message.command,
                        });
                    }
                    self.requests.open(id, message)?
                } else {
                    self.admit(now, id, message, account)?
                };
                if open.take(id, payload, last)? {
                    return Ok(open.deliver(id));
                }
                self.side(reply).insert(id, open);
                Ok(Event::Admitted)
            }
            CellBody::Continuing { payload } => {
                let side = self.side(reply);
                // 11.
                let open = side.get_mut(&id).ok_or(Close::NotOpen { id })?;
                // 12.
                let whole = open.take(id, payload, last)?;
                open.second_cell = None;
                if !whole {
                    return Ok(Event::Appended);
                }
                let open = side.remove(&id).expect("read above");
                Ok(open.deliver(id))
            }
        }
    }

    /// The unfinished messages of one of the two id spaces.
    const fn side(&mut self, reply: bool) -> &mut BTreeMap<MessageId, Open<K>> {
        if reply {
            &mut self.replies
        } else {
            &mut self.started
        }
    }

    /// Transitions 3 to 8 (7 retired): the peer starts message `id`.
    fn admit(
        &self,
        now: Duration,
        id: MessageId,
        header: MessageHeader,
        account: &Arc<Account>,
    ) -> Result<Open<K>, Close> {
        let MessageHeader { command, declared } = header;
        // 3.
        if self.started.contains_key(&id) {
            return Err(Close::AlreadyOpen { id });
        }
        // 4.
        if !self.established && command != self.caps.handshake() {
            return Err(Close::BeforeHandshake { command });
        }
        if self.established && command == self.caps.handshake() {
            return Err(Close::HandshakeAgain { command });
        }
        let cap = match self.caps.start(command) {
            Start::Under(cap) => cap,
            Start::ReplyOnly => return Err(Close::StartedReply { command }),
            Start::Unknown => return Err(Close::UnknownCommand { command }),
        };
        // 5.
        if !cap.admits(declared) {
            return Err(Close::OverCap {
                command,
                declared,
                cap,
            });
        }
        // 6. At most one entry a command, so the walk is short.
        if self
            .started
            .values()
            .any(|open| open.header.command == command)
        {
            return Err(Close::CommandOpen { command });
        }
        // 7 is retired. 8.
        let admitted = self.clock.at(now);
        let turns = self.caps.turns();
        Ok(Open {
            header,
            asked: None,
            payload: Vec::new(),
            charge: account.charge(declared),
            deadline: admitted.after(total_deadline(declared, turns)),
            second_cell: Some(admitted.after(second_cell_deadline(turns))),
        })
    }

    /// The first deadline of §5's clocks that has passed at `ran`, a
    /// peer-started message's before a reply's.
    fn late(&self, ran: RunningTime) -> Option<Close> {
        let started = self.started.iter().find_map(|(id, open)| {
            if open.second_cell.is_some_and(|by| by.passed(ran)) {
                Some(Close::SecondCellLate { id: *id })
            } else if open.deadline.passed(ran) {
                Some(Close::MessageLate { id: *id })
            } else {
                None
            }
        });
        let replies = || {
            let awaited = self
                .requests
                .0
                .iter()
                .filter_map(|(id, entry)| match entry.stage {
                    Stage::Awaiting { deadline, .. } => Some((id, deadline)),
                    Stage::Leaving | Stage::Cut { .. } => None,
                });
            let opened = self.replies.iter().map(|(id, open)| (id, open.deadline));
            awaited
                .chain(opened)
                .find(|(_, by)| by.passed(ran))
                .map(|(id, _)| Close::ReplyLate { id: *id })
        };
        started.or_else(replies)
    }

    /// The earliest deadline there is.
    fn first_deadline(&self) -> Option<RunningTime> {
        let started = self.started.values().map(|open| {
            open.second_cell
                .map_or(open.deadline, |by| by.min(open.deadline))
        });
        let replies = self.replies.values().map(|open| open.deadline);
        let awaited = self
            .requests
            .0
            .values()
            .filter_map(|entry| match entry.stage {
                Stage::Awaiting { deadline, .. } => Some(deadline),
                Stage::Leaving | Stage::Cut { .. } => None,
            });
        started.chain(replies).chain(awaited).min()
    }
}

#[cfg(test)]
#[path = "receive_tests.rs"]
mod tests;
