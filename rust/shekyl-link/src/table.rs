// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The closed command set, as the link layer sees it: who may start each
//! command, under what cap, and which command answers a request
//! (`LINK_LAYER_LAYOUT.md` §3 and §5, transitions 4 to 9).
//!
//! This crate holds the type and the rules counted from it. The one table
//! is `shekyl-levin`'s, which derives the caps (`shekyl_levin::LINK_COMMANDS`).

use crate::budget::{Cap, Share};
use crate::cell::MAX_ONE_CELL_PAYLOAD;
use crate::message::Command;
use crate::sender::Class;

/// Where the cap of a command a peer may start comes from. `T` names the
/// caps that follow the advertised tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapRule<T> {
    /// A constant, derived from the protocol.
    Fixed(Cap),
    /// Set at run time from the advertised tip.
    FollowsTip(T),
}

/// What a command is on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind<T> {
    /// A message a peer starts that asks for nothing. It may also answer a
    /// request, told apart by the cell's `REPLY` flag.
    Notice(CapRule<T>),
    /// A message a peer starts that `answer` answers.
    Request {
        /// The request's own cap.
        cap: CapRule<T>,
        /// The command of its reply. A command may answer itself.
        answer: Command,
        /// The most requests of this command this node may have awaiting
        /// their replies on one session at once, a reply that has opened
        /// included. A protocol figure, the same on every node: it is also
        /// the most replies of `answer` a node owes one session at once,
        /// and a request past it closes the session. The owner that sends
        /// the command is held to it by the request table and counts
        /// nothing of its own.
        in_flight: usize,
    },
    /// A command that only ever answers a request. The request entitles its
    /// size, so it has no cap here.
    Reply,
}

/// One command of the closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandRow<T> {
    /// The command.
    pub command: Command,
    /// What it is.
    pub kind: Kind<T>,
}

impl<T: Copy> CommandRow<T> {
    /// The cap rule a peer may start this command under, or `None` for a
    /// command that is only a reply.
    const fn starts(&self) -> Option<CapRule<T>> {
        match self.kind {
            Kind::Notice(cap) | Kind::Request { cap, .. } => Some(cap),
            Kind::Reply => None,
        }
    }

    /// The places a sender has for messages of this command this node
    /// starts: [`PLACES_A_NOTICE`] for a notice, a request's in-flight
    /// figure for a request (a request's place is its entitlement, and
    /// returns with the answer: Rick, 2026-12-26), none for a reply.
    const fn started_room(&self) -> usize {
        match self.kind {
            Kind::Notice(_) => PLACES_A_NOTICE,
            Kind::Request { in_flight, .. } => in_flight,
            Kind::Reply => 0,
        }
    }
}

impl Cap {
    /// Whether every message under this cap fits one cell.
    #[must_use]
    pub const fn one_cell(self) -> bool {
        self.largest().get() as usize <= MAX_ONE_CELL_PAYLOAD
    }
}

/// The messages of one notice command a sender holds at most: one open, and
/// one waiting for it to end. A peer admits one unfinished message a
/// command (`LINK_LAYER_LAYOUT.md` §5, transition 6), so a second cannot
/// open beside the first. A notice's place returns when its last cell is
/// cut. A request command has its in-flight figure instead
/// ([`Kind::Request`]): its place is its entitlement.
pub const PLACES_A_NOTICE: usize = 2;

/// The closed command set.
#[derive(Clone, Copy, Debug)]
pub struct CommandTable<T: 'static> {
    rows: &'static [CommandRow<T>],
    handshake: Command,
    /// The handshake's cap, which the constructor proves fixed.
    handshake_cap: Cap,
}

impl<T: Copy> CommandTable<T> {
    /// The table of `rows`, with `handshake` the one command admitted
    /// before the handshake completes.
    ///
    /// # Panics
    ///
    /// At compile time, for the one table there is: when a command is
    /// listed twice, a request's answer is not a command of the table, a
    /// request has room for none in flight, a reply answers no request, or the handshake is not a request with a
    /// fixed one-cell cap and room for exactly one.
    #[must_use]
    pub const fn new(rows: &'static [CommandRow<T>], handshake: Command) -> Self {
        let mut table = Self {
            rows,
            handshake,
            handshake_cap: Cap::of_bytes(0),
        };
        let mut i = 0;
        while i < rows.len() {
            let row = &rows[i];
            assert!(
                matches!(table.position(row.command), Some(at) if at == i),
                "a command is listed twice"
            );
            if let Kind::Request {
                answer, in_flight, ..
            } = row.kind
            {
                assert!(
                    table.position(answer).is_some(),
                    "a request's answer is not in the table"
                );
                assert!(in_flight > 0, "a request no session may send");
            }
            if matches!(row.kind, Kind::Reply) {
                assert!(table.answers(row.command), "a reply answers no request");
            }
            i += 1;
        }
        let Some(at) = table.position(handshake) else {
            panic!("the handshake is not in the table")
        };
        let Kind::Request {
            cap: CapRule::Fixed(cap),
            in_flight: 1,
            ..
        } = rows[at].kind
        else {
            panic!("the handshake is a request with a fixed one-cell cap and room for one")
        };
        assert!(
            cap.one_cell(),
            "the handshake is a request with a fixed one-cell cap"
        );
        table.handshake_cap = cap;
        table
    }

    /// Where `command`'s row is.
    const fn position(&self, command: Command) -> Option<usize> {
        let mut i = 0;
        while i < self.rows.len() {
            if self.rows[i].command.get() == command.get() {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Whether `command` is some request's answer.
    const fn answers(&self, command: Command) -> bool {
        let mut i = 0;
        while i < self.rows.len() {
            if let Kind::Request { answer, .. } = self.rows[i].kind {
                if answer.get() == command.get() {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// `command` as a request of this table, or `None` when it asks for
    /// nothing. The session names each of its requests once, in a
    /// constant, so a command that asks for nothing is never sent as one.
    #[must_use]
    pub const fn request(&self, command: Command) -> Option<Request> {
        match self.answer_to(command) {
            Some(answer) => Some(Request { command, answer }),
            None => None,
        }
    }

    /// The command that answers `request`, or `None` when `request` is not
    /// a request of this table.
    #[must_use]
    pub const fn answer_to(&self, request: Command) -> Option<Command> {
        match self.position(request) {
            Some(at) => match self.rows[at].kind {
                Kind::Request { answer, .. } => Some(answer),
                Kind::Notice(_) | Kind::Reply => None,
            },
            None => None,
        }
    }

    /// How many requests of `request` this node may have awaiting replies
    /// on one session at once, or `None` when `request` is not a request of
    /// this table.
    #[must_use]
    pub const fn in_flight(&self, request: Command) -> Option<usize> {
        match self.position(request) {
            Some(at) => match self.rows[at].kind {
                Kind::Request { in_flight, .. } => Some(in_flight),
                Kind::Notice(_) | Kind::Reply => None,
            },
            None => None,
        }
    }

    /// R: the most requests this node may have awaiting their replies on
    /// one session at once once the handshake is done, the sum of every
    /// request command's own figure (Rick, 2026-12-22: one capacity a
    /// command, so a busy command never takes another's place). The
    /// handshake is outside it: its one request is all there is before the
    /// handshake completes, and it is not sent again after.
    #[must_use]
    pub const fn r(&self) -> usize {
        let mut r = 0;
        let mut i = 0;
        while i < self.rows.len() {
            let row = &self.rows[i];
            if let Kind::Request { in_flight, .. } = row.kind {
                if row.command.get() != self.handshake.get() {
                    r += in_flight;
                }
            }
            i += 1;
        }
        r
    }

    /// How many requests answered by `answer` this node's peer may have
    /// awaiting their replies at once: the replies of that command this
    /// node may owe at one time. The handshake's is counted.
    #[must_use]
    pub const fn owed(&self, answer: Command) -> usize {
        let mut owed = 0;
        let mut i = 0;
        while i < self.rows.len() {
            if let Kind::Request {
                answer: by,
                in_flight,
                ..
            } = self.rows[i].kind
            {
                if by.get() == answer.get() {
                    owed += in_flight;
                }
            }
            i += 1;
        }
        owed
    }

    /// The places one session's sender has, by class (`WSZ-7`): for each
    /// command, in the table's order, the places for messages this node
    /// starts ([`PLACES_A_NOTICE`] for a notice, the in-flight figure for a
    /// request, none for a command that is only a reply), then the places
    /// for the replies of it this node may owe ([`Self::owed`]). They sum
    /// to [`Self::send_room`], and [`Self::class`] numbers them.
    #[must_use]
    pub fn rooms(&self) -> Vec<usize> {
        self.rows
            .iter()
            .flat_map(|row| [row.started_room(), self.owed(row.command)])
            .collect()
    }

    /// How many notice commands the table has: commands a peer starts that
    /// ask for nothing.
    #[must_use]
    pub const fn notices(&self) -> usize {
        let mut notices = 0;
        let mut i = 0;
        while i < self.rows.len() {
            if matches!(self.rows[i].kind, Kind::Notice(_)) {
                notices += 1;
            }
            i += 1;
        }
        notices
    }

    /// The places for messages of `command` this node starts, or `None`
    /// for a command outside the table.
    #[must_use]
    pub const fn started_room(&self, command: Command) -> Option<usize> {
        match self.position(command) {
            Some(at) => Some(self.rows[at].started_room()),
            None => None,
        }
    }

    /// The class of the place a message of `command` takes in a sender
    /// made with [`Self::rooms`]: the replies' class when `reply`, the
    /// started messages' otherwise. `None` for a command outside the
    /// table, which has no place.
    #[must_use]
    pub fn class(&self, command: Command, reply: bool) -> Option<Class> {
        let row = self
            .rows
            .iter()
            .position(|row| row.command.get() == command.get())?;
        Some(Class::new(2 * row + usize::from(reply)))
    }

    /// The messages one session's sender holds at most (`WSZ-7`):
    /// [`PLACES_A_NOTICE`] for each notice, each request command's
    /// in-flight figure, the handshake's included, and one for each reply
    /// this node may owe.
    #[must_use]
    pub const fn send_room(&self) -> usize {
        let mut room = 0;
        let mut i = 0;
        while i < self.rows.len() {
            let row = &self.rows[i];
            room += row.started_room();
            if let Kind::Request { in_flight, .. } = row.kind {
                room += in_flight;
            }
            i += 1;
        }
        room
    }

    /// K: how many messages a peer may have unfinished at once once the
    /// handshake is done, one for each command it may then start (`WSZ-6`,
    /// amended 2026-12-22). A message that fits one cell counts: a sender
    /// may cut it smaller (`WSZ-1`), and it is then open like any other.
    #[must_use]
    pub const fn k(&self) -> usize {
        let mut k = 0;
        let mut i = 0;
        while i < self.rows.len() {
            let row = &self.rows[i];
            if row.starts().is_some() && row.command.get() != self.handshake.get() {
                k += 1;
            }
            i += 1;
        }
        k
    }

    /// The caps in force on a session, with `tip` giving the cap of each
    /// command whose cap follows the advertised tip.
    #[must_use]
    pub fn in_force(&self, tip: impl Fn(T) -> Cap) -> CapsInForce {
        let commands: Vec<Admissible> = self
            .rows
            .iter()
            .map(|row| Admissible {
                command: row.command,
                cap: row.starts().map(|rule| match rule {
                    CapRule::Fixed(cap) => cap,
                    CapRule::FollowsTip(which) => tip(which),
                }),
                asks: match row.kind {
                    Kind::Request {
                        answer, in_flight, ..
                    } => Some(Asks { answer, in_flight }),
                    Kind::Notice(_) | Kind::Reply => None,
                },
            })
            .collect();
        let after = commands
            .iter()
            .filter(|row| row.command != self.handshake)
            .filter_map(|row| row.cap);
        CapsInForce {
            share: Share::of(after),
            before_handshake: Share::of(core::iter::once(self.handshake_cap)),
            handshake: self.handshake,
            k: self.k(),
            r: self.r(),
            commands,
        }
    }
}

/// A request command of a [`CommandTable`], with the command that answers
/// it. Only the table makes one ([`CommandTable::request`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    command: Command,
    answer: Command,
}

impl Request {
    /// The request's command.
    #[must_use]
    pub const fn command(self) -> Command {
        self.command
    }

    /// The command of its answer.
    #[must_use]
    pub const fn answer(self) -> Command {
        self.answer
    }
}

/// One command under the caps in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Admissible {
    command: Command,
    /// `None` for a command no peer may start.
    cap: Option<Cap>,
    /// `None` for a command that asks for nothing.
    asks: Option<Asks>,
}

/// What a request command asks for, and how many may wait at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Asks {
    /// The command of its reply.
    pub(crate) answer: Command,
    /// The most of it awaiting replies on one session at once.
    pub(crate) in_flight: usize,
}

/// The cap of every command a peer may start on one session now, and the
/// [`Share`] they make. Only a [`CommandTable`] builds one, so every command
/// of the set has its cap and none is defaulted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsInForce {
    commands: Vec<Admissible>,
    handshake: Command,
    k: usize,
    r: usize,
    share: Share,
    before_handshake: Share,
}

/// What a peer may do with a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Start {
    /// Start it, under this cap.
    Under(Cap),
    /// Only answer with it.
    ReplyOnly,
    /// It is not in the closed set.
    Unknown,
}

impl CapsInForce {
    /// The session's share under these caps once the handshake is done.
    #[must_use]
    pub const fn share(&self) -> Share {
        self.share
    }

    /// The session's share before the handshake completes: the
    /// handshake's own cap, the one command admitted then.
    #[must_use]
    pub const fn before_handshake(&self) -> Share {
        self.before_handshake
    }

    /// K, from the table these caps came from.
    #[must_use]
    pub const fn k(&self) -> usize {
        self.k
    }

    /// R, from the table these caps came from.
    #[must_use]
    pub const fn r(&self) -> usize {
        self.r
    }

    /// N: the most messages a link may carry at once in one direction, K
    /// the peer starts and R replies. Their turns share the link, so each
    /// message's deadlines are read at an N-th of its rate (`WSZ-5`,
    /// amended 2026-12-22).
    #[must_use]
    pub const fn turns(&self) -> usize {
        self.k + self.r
    }

    /// The most payload bytes a sender holds of the messages this node
    /// starts (`WSZ-7`): each command's started places
    /// ([`PLACES_A_NOTICE`] for a notice, the in-flight figure for a
    /// request, the handshake among them), each at its cap in force. The
    /// replies it owes are beside this, each at the size its request
    /// entitled.
    #[must_use]
    pub fn started_bound(&self) -> u64 {
        self.commands
            .iter()
            .filter_map(|row| {
                let places = row.asks.map_or(PLACES_A_NOTICE, |asks| asks.in_flight);
                Some(
                    u64::from(row.cap?.largest().get())
                        .saturating_mul(u64::try_from(places).unwrap_or(u64::MAX)),
                )
            })
            .fold(0, u64::saturating_add)
    }

    /// The one command admitted before the handshake completes.
    pub(crate) const fn handshake(&self) -> Command {
        self.handshake
    }

    /// Whether, and under what cap, a peer may start `command`.
    pub(crate) fn start(&self, command: Command) -> Start {
        match self.commands.iter().find(|row| row.command == command) {
            Some(Admissible { cap: Some(cap), .. }) => Start::Under(*cap),
            Some(Admissible { cap: None, .. }) => Start::ReplyOnly,
            None => Start::Unknown,
        }
    }
}

#[cfg(test)]
#[path = "table_tests.rs"]
mod tests;
