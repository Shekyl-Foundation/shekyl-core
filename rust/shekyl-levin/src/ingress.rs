// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! PWD-B3: the closed command set and each command's payload cap.
//!
//! The link layer holds every message to its command's cap at the
//! message's opening cell (`shekyl-link`, through [`crate::LINK_COMMANDS`]),
//! and a command outside [`Command`] is refused there. This module is
//! where the set and the caps are written.
//!
//! # Caps (PWD-B3)
//!
//! Each [`Command`] arm has a cap ([`PayloadCap`]). Most are fixed: the
//! handshake peerlist's derivation terminates on its length bound, 2002 is
//! bounded by PWD-B12's release cap, [`CAP_NEW_TRANSACTIONS`], and 2010
//! keeps its inherited envelope until a tighter bound exists on this seam.
//! The four that carry a bundle section move with chain state
//! (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5, `SO-D12u`), because a section is
//! outside block weight and grows with the drawable pairs `D` and the
//! support roster `M`:
//!
//! - **2008 and 2015 follow this node's tip** ([`TipCaps`]): the bound at
//!   the sizes of the epochs a block near the tip can name. The same on
//!   every node at the same tip.
//! - **2014 and 2017 are answers this node asked for**: each request
//!   registers its answer's cap before it is sent ([`CapsInForce`]), and
//!   the cap is spent when the answer is delivered. With no answer
//!   awaited, the command takes the handshake's cap, so an answer
//!   nothing asked for is refused at its opening cell.
//!
//! # No packet limit
//!
//! There is no packet limit beside these caps (`PWD-T6`).
//!
//! # Retired
//!
//! `NOTIFY_NEW_BLOCK` (2001, PWD-B6), `COMMAND_PING` (1003, PWD-B10),
//! `COMMAND_REQUEST_SUPPORT_FLAGS` (1007, 2026-10-19), and the inherited
//! block and chain requests `NOTIFY_REQUEST_GET_OBJECTS` (2003),
//! `NOTIFY_RESPONSE_GET_OBJECTS` (2004), `NOTIFY_REQUEST_CHAIN` (2006) and
//! `NOTIFY_RESPONSE_CHAIN_ENTRY` (2007), which chain sync's cutover (CS-5)
//! replaced with 2011–2014. None converts to a [`Command`], and a message
//! naming one is refused as any command outside the set is.

use shekyl_peer_bounds::DISCLOSE_COUNT;

use crate::payload::TipCaps;
use crate::{
    CAP_GET_TXPOOL_COMPLEMENT, CAP_NEW_TRANSACTIONS, CAP_REQUEST_BODIES, CAP_REQUEST_BUNDLE_BODIES,
    CAP_REQUEST_COMPACT_MISSING_TX, CAP_REQUEST_HEADERS, CAP_RESPONSE_HEADERS,
    CAP_RESPONSE_TXPOOL_COMPLEMENT, CAP_STEM_TRANSACTION, COMMAND_HANDSHAKE, COMMAND_TIMED_SYNC,
    HASH_SIZE, NOTIFY_GET_TXPOOL_COMPLEMENT, NOTIFY_NEW_BUNDLE, NOTIFY_NEW_COMPACT_BLOCK,
    NOTIFY_NEW_TRANSACTIONS, NOTIFY_REQUEST_BODIES, NOTIFY_REQUEST_BUNDLE_BODIES,
    NOTIFY_REQUEST_COMPACT_MISSING_TX, NOTIFY_REQUEST_HEADERS, NOTIFY_RESPONSE_BODIES,
    NOTIFY_RESPONSE_BUNDLE_BODIES, NOTIFY_RESPONSE_HEADERS, NOTIFY_RESPONSE_TXPOOL_COMPLEMENT,
    NOTIFY_STEM_TRANSACTION,
};

/// What the largest `peerlist_entry` this codec writes adds to a message
/// that already carries one — its bytes inside the array, without the
/// array's own envelope: a Tor v3 address (the 62-byte `.onion` host and a
/// port) with its KV tags, and nothing else. No stripe seed (`PDM-Q7`)
/// and no `last_seen` (PR-3, Rick, 2026-10-13: a field always sent as 0
/// and ignored on receipt is a sentinel and a peer-controlled slot).
/// Pinned by `tests/handshake_bounds.rs`, which encodes the messages and
/// asserts this number, so the bound and the encoding cannot drift apart.
pub const PEERLIST_ENTRY_MAX_ENCODED_BYTES: u64 = 98;

/// The largest handshake or timed-sync message with its entries taken
/// off: the storage header, `basic_node_data` (its network id alone: no
/// `support_flags`, Rick, 2026-10-19), `CORE_SYNC_DATA` with every
/// optional field present, the list's own envelope where there is one,
/// and the request's 32-byte nonce. Pinned by `tests/handshake_bounds.rs`
/// the same way.
pub const HANDSHAKE_FIXED_MAX_BYTES: u64 = 239;

/// A handshake or timed-sync frame holds at most [`DISCLOSE_COUNT`]
/// entries (the lists send that many and refuse more, D3), each at most
/// [`PEERLIST_ENTRY_MAX_ENCODED_BYTES`], beside a fixed part of at most
/// [`HANDSHAKE_FIXED_MAX_BYTES`]. Derived, not inherited: the 65536
/// envelope the C++ reconstructed from 250 entries is gone with the C++.
pub(crate) const CAP_HANDSHAKE: u64 =
    DISCLOSE_COUNT as u64 * PEERLIST_ENTRY_MAX_ENCODED_BYTES + HANDSHAKE_FIXED_MAX_BYTES;

const _: () = assert!(CAP_HANDSHAKE < 65_536);
const _: () = assert!(HASH_SIZE == 32);

/// The closed set of Levin commands this protocol speaks: the fifteen
/// live commands, each with its wire id and its payload cap. Wire ids stay
/// `u32` on the header; [`Command::from_wire`] is the one place an unknown
/// id becomes `None`, and that is the set a Q/S-flagged bucket may name.
/// The retired commands (module docs) are **not** in this set.
///
/// The session layer's dispatch table is an exhaustive `match` over this
/// enum (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §7.2): a new command is a new arm
/// here, and every dispatch site then fails to build until it names an
/// owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Command {
    /// `COMMAND_HANDSHAKE` (1001).
    Handshake,
    /// `COMMAND_TIMED_SYNC` (1002).
    TimedSync,
    /// `NOTIFY_NEW_TRANSACTIONS` (2002).
    NewTransactions,
    /// `NOTIFY_NEW_COMPACT_BLOCK` (2008).
    NewCompactBlock,
    /// `NOTIFY_REQUEST_COMPACT_MISSING_TX` (2009).
    RequestCompactMissingTx,
    /// `NOTIFY_GET_TXPOOL_COMPLEMENT` (2010).
    GetTxpoolComplement,
    /// `NOTIFY_REQUEST_HEADERS` (2011).
    RequestHeaders,
    /// `NOTIFY_RESPONSE_HEADERS` (2012).
    ResponseHeaders,
    /// `NOTIFY_REQUEST_BODIES` (2013).
    RequestBodies,
    /// `NOTIFY_RESPONSE_BODIES` (2014).
    ResponseBodies,
    /// `NOTIFY_NEW_BUNDLE` (2015).
    NewBundle,
    /// `NOTIFY_REQUEST_BUNDLE_BODIES` (2016).
    RequestBundleBodies,
    /// `NOTIFY_RESPONSE_BUNDLE_BODIES` (2017).
    ResponseBundleBodies,
    /// `NOTIFY_RESPONSE_TXPOOL_COMPLEMENT` (2018).
    ResponseTxpoolComplement,
    /// `NOTIFY_STEM_TRANSACTION` (2019), the stem notice.
    StemTransaction,
}

impl Command {
    /// Every arm, in declaration order. [`Self::wire_id`] and
    /// [`Self::from_wire`] match the same set, so a new command is a new
    /// arm in all three.
    pub const ALL: [Self; 15] = [
        Self::Handshake,
        Self::TimedSync,
        Self::NewTransactions,
        Self::NewCompactBlock,
        Self::RequestCompactMissingTx,
        Self::GetTxpoolComplement,
        Self::RequestHeaders,
        Self::ResponseHeaders,
        Self::RequestBodies,
        Self::ResponseBodies,
        Self::NewBundle,
        Self::RequestBundleBodies,
        Self::ResponseBundleBodies,
        Self::ResponseTxpoolComplement,
        Self::StemTransaction,
    ];

    /// Wire id this arm speaks.
    #[must_use]
    pub const fn wire_id(self) -> u32 {
        match self {
            Self::Handshake => COMMAND_HANDSHAKE,
            Self::TimedSync => COMMAND_TIMED_SYNC,
            Self::NewTransactions => NOTIFY_NEW_TRANSACTIONS,
            Self::NewCompactBlock => NOTIFY_NEW_COMPACT_BLOCK,
            Self::RequestCompactMissingTx => NOTIFY_REQUEST_COMPACT_MISSING_TX,
            Self::GetTxpoolComplement => NOTIFY_GET_TXPOOL_COMPLEMENT,
            Self::RequestHeaders => NOTIFY_REQUEST_HEADERS,
            Self::ResponseHeaders => NOTIFY_RESPONSE_HEADERS,
            Self::RequestBodies => NOTIFY_REQUEST_BODIES,
            Self::ResponseBodies => NOTIFY_RESPONSE_BODIES,
            Self::NewBundle => NOTIFY_NEW_BUNDLE,
            Self::RequestBundleBodies => NOTIFY_REQUEST_BUNDLE_BODIES,
            Self::ResponseBundleBodies => NOTIFY_RESPONSE_BUNDLE_BODIES,
            Self::ResponseTxpoolComplement => NOTIFY_RESPONSE_TXPOOL_COMPLEMENT,
            Self::StemTransaction => NOTIFY_STEM_TRANSACTION,
        }
    }

    /// Convert a wire command id into the closed set, or `None` if this
    /// protocol does not define it (including the retired, module docs).
    #[must_use]
    pub const fn from_wire(command: u32) -> Option<Self> {
        match command {
            COMMAND_HANDSHAKE => Some(Self::Handshake),
            COMMAND_TIMED_SYNC => Some(Self::TimedSync),
            NOTIFY_NEW_TRANSACTIONS => Some(Self::NewTransactions),
            NOTIFY_NEW_COMPACT_BLOCK => Some(Self::NewCompactBlock),
            NOTIFY_REQUEST_COMPACT_MISSING_TX => Some(Self::RequestCompactMissingTx),
            NOTIFY_GET_TXPOOL_COMPLEMENT => Some(Self::GetTxpoolComplement),
            NOTIFY_REQUEST_HEADERS => Some(Self::RequestHeaders),
            NOTIFY_RESPONSE_HEADERS => Some(Self::ResponseHeaders),
            NOTIFY_REQUEST_BODIES => Some(Self::RequestBodies),
            NOTIFY_RESPONSE_BODIES => Some(Self::ResponseBodies),
            NOTIFY_NEW_BUNDLE => Some(Self::NewBundle),
            NOTIFY_REQUEST_BUNDLE_BODIES => Some(Self::RequestBundleBodies),
            NOTIFY_RESPONSE_BUNDLE_BODIES => Some(Self::ResponseBundleBodies),
            NOTIFY_RESPONSE_TXPOOL_COMPLEMENT => Some(Self::ResponseTxpoolComplement),
            NOTIFY_STEM_TRANSACTION => Some(Self::StemTransaction),
            _ => None,
        }
    }

    /// Payload cap for this command, applied at ingress once the session
    /// is established ([`CAP_BEFORE_SESSION`] before it).
    #[must_use]
    pub const fn payload_cap(self) -> PayloadCap {
        match self {
            Self::Handshake | Self::TimedSync => PayloadCap::Fixed(CAP_HANDSHAKE),
            Self::NewTransactions => PayloadCap::Fixed(CAP_NEW_TRANSACTIONS),
            Self::NewCompactBlock => PayloadCap::Tip(TipCommand::CompactBlock),
            Self::RequestCompactMissingTx => PayloadCap::Fixed(CAP_REQUEST_COMPACT_MISSING_TX),
            Self::GetTxpoolComplement => PayloadCap::Fixed(CAP_GET_TXPOOL_COMPLEMENT),
            Self::RequestHeaders => PayloadCap::Fixed(CAP_REQUEST_HEADERS),
            Self::ResponseHeaders => PayloadCap::Fixed(CAP_RESPONSE_HEADERS),
            Self::RequestBodies => PayloadCap::Fixed(CAP_REQUEST_BODIES),
            Self::ResponseBodies => PayloadCap::Answer(AnswerCommand::Bodies),
            Self::NewBundle => PayloadCap::Tip(TipCommand::Bundle),
            Self::RequestBundleBodies => PayloadCap::Fixed(CAP_REQUEST_BUNDLE_BODIES),
            Self::ResponseBundleBodies => PayloadCap::Answer(AnswerCommand::BundleBodies),
            Self::ResponseTxpoolComplement => PayloadCap::Fixed(CAP_RESPONSE_TXPOOL_COMPLEMENT),
            Self::StemTransaction => PayloadCap::Fixed(CAP_STEM_TRANSACTION),
        }
    }
}

/// Where a command's cap comes from (module docs, "Caps").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadCap {
    /// A constant, derived from the protocol.
    Fixed(u64),
    /// This node's tip caps ([`TipCaps`]).
    Tip(TipCommand),
    /// The cap of an answer this node is waiting for.
    Answer(AnswerCommand),
}

/// A command whose cap follows this node's tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipCommand {
    /// `NOTIFY_NEW_COMPACT_BLOCK` (2008).
    CompactBlock,
    /// `NOTIFY_NEW_BUNDLE` (2015).
    Bundle,
}

/// A command that is only ever an answer to a request this node sent, and
/// whose cap that request fixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AnswerCommand {
    /// `NOTIFY_RESPONSE_BODIES` (2014), to a body request (2013).
    Bodies,
    /// `NOTIFY_RESPONSE_BUNDLE_BODIES` (2017), to a bundle body request
    /// (2016).
    BundleBodies,
}

impl AnswerCommand {
    /// The command this is.
    #[must_use]
    pub const fn command(self) -> Command {
        match self {
            Self::Bodies => Command::ResponseBodies,
            Self::BundleBodies => Command::ResponseBundleBodies,
        }
    }

    /// The answer a request of `command` fixes the cap of, if it is such a
    /// request: a body request (2013) or a bundle body request (2016).
    #[must_use]
    pub const fn to(command: Command) -> Option<Self> {
        match command {
            Command::RequestBodies => Some(Self::Bodies),
            Command::RequestBundleBodies => Some(Self::BundleBodies),
            _ => None,
        }
    }

    /// The answer command `command` is, if it is one.
    #[must_use]
    pub const fn of(command: u32) -> Option<Self> {
        match command {
            NOTIFY_RESPONSE_BODIES => Some(Self::Bodies),
            NOTIFY_RESPONSE_BUNDLE_BODIES => Some(Self::BundleBodies),
            _ => None,
        }
    }
}

/// The caps in force on one established session: this node's tip caps,
/// and the cap of the answer it awaits next of each answer command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapsInForce {
    /// This node's tip caps.
    pub tip: TipCaps,
    /// The awaited body response's cap, or `None` when none is awaited.
    pub bodies: Option<u64>,
    /// The oldest awaited bundle body response's cap, or `None`.
    pub bundle_bodies: Option<u64>,
}

impl CapsInForce {
    /// The cap a command takes here.
    #[must_use]
    pub const fn cap(&self, cap: PayloadCap) -> u64 {
        match cap {
            PayloadCap::Fixed(cap) => cap,
            PayloadCap::Tip(TipCommand::CompactBlock) => self.tip.compact_block,
            PayloadCap::Tip(TipCommand::Bundle) => self.tip.new_bundle,
            PayloadCap::Answer(AnswerCommand::Bodies) => awaited(self.bodies),
            PayloadCap::Answer(AnswerCommand::BundleBodies) => awaited(self.bundle_bodies),
        }
    }
}

/// An answer's cap: the awaited one, or the handshake's when nothing is
/// awaited, so an answer nobody asked for is refused at its opening cell.
const fn awaited(cap: Option<u64>) -> u64 {
    match cap {
        Some(cap) => cap,
        None => CAP_HANDSHAKE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The caps of empty sections, with no answer awaited.
    fn caps() -> CapsInForce {
        CapsInForce {
            tip: TipCaps::of_empty_sections(),
            bodies: None,
            bundle_bodies: None,
        }
    }

    #[test]
    fn the_command_set_has_fifteen_arms() {
        // 15 live commands: ping gone (PWD-B10), support flags gone
        // (2026-10-19), 2001 gone (PWD-B6), and 2003, 2004, 2006 and 2007
        // retired by chain sync's cutover (CS-5), whose 2011–2014 are in
        // the one set (RC-Q1: one dispatch table, one command enum), as
        // are the bundle transport's 2015–2017 (SO-D12 4b) and the pool
        // refill's reply 2018 (POOL_OWNER_ROUND.md, ruled 2026-11-28) and
        // the stem notice 2019 (ruled 2026-12-22: a stem is its own
        // command, and 2002 is the fluff notice only).
        assert_eq!(Command::ALL.len(), 15);
        for retired in [1003, 1007, 2001, 2003, 2004, 2006, 2007] {
            assert!(Command::from_wire(retired).is_none(), "{retired}");
        }
        assert!(Command::from_wire(0).is_none());
        assert_eq!(
            Command::from_wire(NOTIFY_NEW_COMPACT_BLOCK),
            Some(Command::NewCompactBlock)
        );
        assert_eq!(
            Command::from_wire(NOTIFY_REQUEST_COMPACT_MISSING_TX),
            Some(Command::RequestCompactMissingTx)
        );
    }

    #[test]
    fn from_wire_roundtrips_every_arm() {
        for cmd in Command::ALL {
            assert_eq!(Command::from_wire(cmd.wire_id()), Some(cmd));
            assert!(caps().cap(cmd.payload_cap()) > 0);
        }
    }

    /// The four section commands take the caps in force, not a constant:
    /// 2008 and 2015 the tip's, 2014 and 2017 the awaited answer's.
    ///
    /// Red edit: point 2008's arm of `payload_cap` at a fixed figure.
    #[test]
    fn the_section_commands_take_the_caps_in_force() {
        let mut caps = caps();
        caps.tip.compact_block += 1;
        caps.tip.new_bundle += 2;
        caps.bodies = Some(3);
        caps.bundle_bodies = Some(4);
        for (command, cap) in [
            (Command::NewCompactBlock, caps.tip.compact_block),
            (Command::NewBundle, caps.tip.new_bundle),
            (Command::ResponseBodies, 3),
            (Command::ResponseBundleBodies, 4),
        ] {
            assert_eq!(caps.cap(command.payload_cap()), cap, "{command:?}");
        }
    }

    /// An answer nothing awaits takes the handshake's cap.
    ///
    /// Red edit: in `awaited`, answer `u64::MAX` when nothing is awaited.
    #[test]
    fn an_answer_nothing_awaits_takes_the_handshakes_cap() {
        let caps = caps();
        for command in [Command::ResponseBodies, Command::ResponseBundleBodies] {
            assert_eq!(caps.cap(command.payload_cap()), CAP_HANDSHAKE);
        }
    }

    #[test]
    fn handshake_and_timed_sync_are_bounded_by_the_disclosure_count() {
        let cap =
            DISCLOSE_COUNT as u64 * PEERLIST_ENTRY_MAX_ENCODED_BYTES + HANDSHAKE_FIXED_MAX_BYTES;
        for command in [Command::Handshake, Command::TimedSync] {
            assert_eq!(caps().cap(command.payload_cap()), cap);
        }
    }
}
