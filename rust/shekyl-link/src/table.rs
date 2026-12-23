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
}

impl Cap {
    /// Whether every message under this cap fits one cell.
    #[must_use]
    pub const fn one_cell(self) -> bool {
        self.largest().get() as usize <= MAX_ONE_CELL_PAYLOAD
    }
}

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
    /// reply answers no request, or the handshake is not a request with a
    /// fixed one-cell cap.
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
            if let Kind::Request { answer, .. } = row.kind {
                assert!(
                    table.position(answer).is_some(),
                    "a request's answer is not in the table"
                );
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
            ..
        } = rows[at].kind
        else {
            panic!("the handshake is a request with a fixed one-cell cap")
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
            commands,
        }
    }
}

/// One command under the caps in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Admissible {
    command: Command,
    /// `None` for a command no peer may start.
    cap: Option<Cap>,
}

/// The cap of every command a peer may start on one session now, and the
/// [`Share`] they make. Only a [`CommandTable`] builds one, so every command
/// of the set has its cap and none is defaulted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsInForce {
    commands: Vec<Admissible>,
    handshake: Command,
    k: usize,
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

    /// N: the most messages a link may carry at once in one direction, K
    /// the peer starts and [`crate::REQUEST_TABLE_CAPACITY`] replies. Their
    /// turns share the link, so each message's deadlines are read at an
    /// N-th of its rate (`WSZ-5`, amended 2026-12-22).
    #[must_use]
    pub const fn turns(&self) -> usize {
        self.k + crate::REQUEST_TABLE_CAPACITY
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
