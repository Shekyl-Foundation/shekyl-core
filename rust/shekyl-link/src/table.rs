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
    /// Set at run time from the advertised tip. Such a command counts as
    /// multi-cell whatever its cap is now (`WSZ-6`, amended 2026-12-07), so
    /// K does not move with chain state.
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

    /// Whether a message of this command may take more than one cell.
    const fn multi_cell(&self) -> bool {
        match self.starts() {
            Some(CapRule::Fixed(cap)) => !cap.one_cell(),
            Some(CapRule::FollowsTip(_)) => true,
            None => false,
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
        let table = Self { rows, handshake };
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
        assert!(
            matches!(rows[at].kind, Kind::Request { cap: CapRule::Fixed(cap), .. } if cap.one_cell()),
            "the handshake is a request with a fixed one-cell cap"
        );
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

    /// K: how many messages a peer may have unfinished at once, one for
    /// each command it may start whose message can take more than one cell
    /// (`WSZ-6`, amended 2026-12-07).
    #[must_use]
    pub const fn k(&self) -> usize {
        let mut k = 0;
        let mut i = 0;
        while i < self.rows.len() {
            if self.rows[i].multi_cell() {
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
                multi_cell: row.multi_cell(),
                cap: row.starts().map(|rule| match rule {
                    CapRule::Fixed(cap) => cap,
                    CapRule::FollowsTip(which) => tip(which),
                }),
            })
            .collect();
        let caps_where = |multi_cell: bool| {
            commands
                .iter()
                .filter(move |row| row.multi_cell == multi_cell)
                .filter_map(|row| row.cap)
        };
        CapsInForce {
            share: Share::of(caps_where(true), caps_where(false)),
            handshake: self.handshake,
            commands,
        }
    }
}

/// One command under the caps in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Admissible {
    command: Command,
    multi_cell: bool,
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
    share: Share,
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
    /// The session's share under these caps.
    #[must_use]
    pub const fn share(&self) -> Share {
        self.share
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
