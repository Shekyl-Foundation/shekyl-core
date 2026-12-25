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
//! ([`Command::payload_cap`]); the table repeats neither. The session
//! layer reads and sends by it.

use shekyl_link::{Cap, CapRule, CommandRow, CommandTable, Kind};

use crate::ingress::{Command, PayloadCap, TipCommand};
use crate::payload::TipCaps;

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

    /// A request answered by `answer`, of which `in_flight` may await
    /// replies on one session at once.
    const fn answered_by(self, answer: Self, in_flight: usize) -> Kind<TipCommand> {
        Kind::Request {
            cap: self.start_cap(),
            answer: answer.link(),
            in_flight,
        }
    }

    /// What this command is on the link. An exhaustive match, so a new
    /// command does not build until it says.
    const fn link_kind(self) -> Kind<TipCommand> {
        match self {
            // Each answers itself, under the cell's `REPLY` flag. The
            // handshake's one request is all a session sends before it
            // completes.
            Self::Handshake => self.answered_by(self, 1),
            Self::TimedSync => self.answered_by(self, REQUESTS_IN_FLIGHT_TIMED_SYNC),
            // 2008 also answers 2009, under `REPLY`.
            Self::NewTransactions
            | Self::StemTransaction
            | Self::NewCompactBlock
            | Self::NewBundle => Kind::Notice(self.start_cap()),
            Self::RequestCompactMissingTx => {
                self.answered_by(Self::NewCompactBlock, REQUESTS_IN_FLIGHT_COMPACT_MISSING_TX)
            }
            Self::GetTxpoolComplement => self.answered_by(
                Self::ResponseTxpoolComplement,
                REQUESTS_IN_FLIGHT_TXPOOL_COMPLEMENT,
            ),
            Self::RequestHeaders => {
                self.answered_by(Self::ResponseHeaders, REQUESTS_IN_FLIGHT_HEADERS)
            }
            Self::RequestBodies => {
                self.answered_by(Self::ResponseBodies, REQUESTS_IN_FLIGHT_BODIES)
            }
            Self::RequestBundleBodies => {
                self.answered_by(Self::ResponseBundleBodies, REQUESTS_IN_FLIGHT_BUNDLE_BODIES)
            }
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

/// K (`WSZ-6`, amended 2026-12-22): every command a peer may start once the
/// handshake is done, whatever its cap. They are 1002, 2002, 2008, 2009,
/// 2010, 2011, 2013, 2015, 2016 and 2019, the stem notice (2026-12-22). A
/// command added to the set or taken from it is a change of the protocol,
/// so it stops the build here.
pub const MAX_UNFINISHED_MESSAGES: usize = LINK_COMMANDS.k();
const _: () = assert!(MAX_UNFINISHED_MESSAGES == 10);

/// How many timed syncs (1002) this node may have awaiting replies on one
/// session: the session's one.
///
/// Each of these six is **PROVISIONAL**, and a protocol figure, the same
/// on every node, like K and the session's share (Rick, 2026-12-24): what
/// an honest node's plans need of one session at once, never more. It
/// binds both ends. The
/// request table holds each command this node sends to its own figure, so
/// the owner that sends it counts nothing itself and a busy command takes
/// no place from another; and a peer's request that arrives while this
/// node owes that many replies of its answering command closes the session
/// (`WIRE_SIZE_SYSTEM.md` WSZ-5). Each counts in N
/// ([`shekyl_link::CapsInForce::turns`]), so a larger figure lengthens
/// every deadline on the link, and a change of one is a change of the
/// protocol.
pub const REQUESTS_IN_FLIGHT_TIMED_SYNC: usize = 1;
/// Pool refills (2010): one round for the node.
pub const REQUESTS_IN_FLIGHT_TXPOOL_COMPLEMENT: usize = 1;
/// Header requests (2011): the node's extending request and the session's
/// follow-up. A request chain sync no longer wants, because its chain
/// moved, keeps its place until it is answered or its deadline passes.
pub const REQUESTS_IN_FLIGHT_HEADERS: usize = 2;
/// Body requests (2013): one span a session. Reopened by a measurement on
/// the floor device of a node syncing from one peer that sits idle between
/// spans.
pub const REQUESTS_IN_FLIGHT_BODIES: usize = 1;
/// Bundle body requests (2016): one for each block that may wait on a
/// session (`shekyl-chain-sync`'s `AWAITING_PER_SESSION`).
pub const REQUESTS_IN_FLIGHT_BUNDLE_BODIES: usize = 4;
/// Missing-transaction requests (2009): one round for an honest announce,
/// and a one-block reorg announced beside the new tip. Past that the
/// announced block is dropped, and a body request fetches it.
pub const REQUESTS_IN_FLIGHT_COMPACT_MISSING_TX: usize = 2;

/// R: the most requests this node may have awaiting their replies on one
/// session at once once the handshake is done, a reply that has opened
/// included. The sum of the six figures above, counted from the table.
pub const REQUEST_TABLE_CAPACITY: usize = LINK_COMMANDS.r();
const _: () = assert!(
    REQUEST_TABLE_CAPACITY
        == REQUESTS_IN_FLIGHT_TIMED_SYNC
            + REQUESTS_IN_FLIGHT_TXPOOL_COMPLEMENT
            + REQUESTS_IN_FLIGHT_HEADERS
            + REQUESTS_IN_FLIGHT_BODIES
            + REQUESTS_IN_FLIGHT_BUNDLE_BODIES
            + REQUESTS_IN_FLIGHT_COMPACT_MISSING_TX
);
const _: () = assert!(REQUEST_TABLE_CAPACITY == 11);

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
