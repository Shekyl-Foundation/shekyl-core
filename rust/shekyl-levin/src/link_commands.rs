// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The link layer's command table (`LINK_LAYER_LAYOUT.md` §3 and §5):
//! which of the closed set's commands a peer may start, under what cap, and
//! which command answers each request.
//!
//! `shekyl-link` holds the type and the rules counted from it. The one
//! table is here, because this crate owns [`Command`] and derives every cap
//! ([`Command::payload_cap`]); the table repeats neither. No session reads
//! by it yet: that is the wiring slice (`WSZ-8` step 3).

use shekyl_link::{Cap, CapRule, CommandRow, CommandTable, Kind, MESSAGE_FLOOR_RATE};

use crate::ingress::{Command, PayloadCap, TipCommand};
use crate::payload::{TipCaps, SYNC_RATE_FLOOR};

impl Command {
    /// This command as the link layer names it.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // Checked on the line above.
    pub const fn link(self) -> shekyl_link::Command {
        let id = self.wire_id();
        assert!(id <= u16::MAX as u32, "a command id is two bytes");
        shekyl_link::Command::new(id as u16)
    }

    /// The cap a peer may start this command under.
    const fn start_cap(self) -> CapRule<TipCommand> {
        match self.payload_cap() {
            PayloadCap::Fixed(bytes) => CapRule::Fixed(Cap::of_bytes(bytes)),
            PayloadCap::Tip(which) => CapRule::FollowsTip(which),
            PayloadCap::Answer(_) => panic!("a command that is only an answer is not started"),
        }
    }

    /// A request answered by `answer`.
    const fn answered_by(self, answer: Self) -> Kind<TipCommand> {
        Kind::Request {
            cap: self.start_cap(),
            answer: answer.link(),
        }
    }

    /// What this command is on the link. An exhaustive match, so a new
    /// command does not build until it says.
    const fn link_kind(self) -> Kind<TipCommand> {
        match self {
            // Each answers itself, under the cell's `REPLY` flag.
            Self::Handshake | Self::TimedSync => self.answered_by(self),
            // 2008 also answers 2009, under `REPLY`.
            Self::NewTransactions | Self::NewCompactBlock | Self::NewBundle => {
                Kind::Notice(self.start_cap())
            }
            Self::RequestCompactMissingTx => self.answered_by(Self::NewCompactBlock),
            Self::GetTxpoolComplement => self.answered_by(Self::ResponseTxpoolComplement),
            Self::RequestHeaders => self.answered_by(Self::ResponseHeaders),
            Self::RequestBodies => self.answered_by(Self::ResponseBodies),
            Self::RequestBundleBodies => self.answered_by(Self::ResponseBundleBodies),
            Self::ResponseHeaders
            | Self::ResponseBodies
            | Self::ResponseBundleBodies
            | Self::ResponseTxpoolComplement => Kind::Reply,
        }
    }
}

const ROWS: [CommandRow<TipCommand>; Command::ALL.len()] = {
    let first = Command::ALL[0];
    let mut rows = [CommandRow {
        command: first.link(),
        kind: first.link_kind(),
    }; Command::ALL.len()];
    let mut i = 1;
    while i < rows.len() {
        rows[i] = CommandRow {
            command: Command::ALL[i].link(),
            kind: Command::ALL[i].link_kind(),
        };
        i += 1;
    }
    rows
};

/// The closed command set on the link layer.
pub const LINK_COMMANDS: CommandTable<TipCommand> = {
    const TABLE: &[CommandRow<TipCommand>] = &ROWS;
    CommandTable::new(TABLE, Command::Handshake.link())
};

/// K (`WSZ-6`, amended 2026-12-07): 2002, 2008, 2010 and 2015, the commands
/// a peer may start whose message can take more than one cell. A change of
/// caps that moves it is a change of the protocol, so it stops the build
/// here.
pub const MAX_UNFINISHED_MESSAGES: usize = LINK_COMMANDS.k();
const _: () = assert!(MAX_UNFINISHED_MESSAGES == 4);

// One provisional rate until the platform tests set the link's own
// (`BA-T52`): the link crate cannot name this one, so it is held here.
const _: () = assert!(MESSAGE_FLOOR_RATE == SYNC_RATE_FLOOR);

impl TipCaps {
    /// The caps a session's receive side admits under at these tip caps,
    /// and the share they make. The caller gives the caps in force on the
    /// session, its advertised tip's floor included ([`Self::covering`]).
    #[must_use]
    pub fn on_link(self) -> shekyl_link::CapsInForce {
        LINK_COMMANDS.in_force(|which| {
            Cap::of_bytes(match which {
                TipCommand::CompactBlock => self.compact_block,
                TipCommand::Bundle => self.new_bundle,
            })
        })
    }
}

#[cfg(test)]
#[path = "link_commands_tests.rs"]
mod tests;
