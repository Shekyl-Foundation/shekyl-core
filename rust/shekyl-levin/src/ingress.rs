// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! PWD-B3 / PWD-B3a / PWD-B4: per-command payload caps and the ingress
//! discriminator that applies them.
//!
//! The codec ([`crate::BucketHead::read`]) still round-trips unknown flag
//! bits (PWC-A6). This module is the **ingress** check: a field this
//! protocol does not define is not a field it forwards, stores, or sizes a
//! buffer from. Placement is after the header is parsed, in
//! [`crate::BucketReader`].
//!
//! # Discriminator (PWD-B3a)
//!
//! The check is by **flag class**, not command id:
//!
//! - Flags carry **neither** [`Flags::REQUEST`] nor [`Flags::RESPONSE`] →
//!   noise / fragment class. The command field is filler (often 0). Do
//!   **not** reject on the id. A bucket of this class is a dummy or a
//!   piece of a transaction notice and nothing else, so its bound is
//!   [`CAP_NOISE_CLASS`]: one transaction notice and its header (PWD-B12).
//!   That is the class of a bucket on the wire. The inner message a
//!   fragment train reassembles to is never of this class, and is always
//!   a transaction notice: [`crate::BucketReader`] refuses any other when
//!   it reads the inner header (PWD-B12).
//! - Flags carry Q or S → dispatch. The command must convert to
//!   [`Command`], and the payload is then bounded by that command's
//!   cap.
//! - Bits outside the five defined flags are rejected on **every**
//!   bucket, including noise. A bit this protocol does not define is not a
//!   bit it sizes a buffer from.
//!
//! Carving out literal command `0` would be wrong: it would admit a
//! Q-flagged command 0, which is a dispatch of an undefined command.
//!
//! # Caps (PWD-B3)
//!
//! Each [`Command`] arm has a named cap. The handshake peerlist's
//! derivation terminates on its length bound. 2008 / 2009 / 2010 keep their
//! inherited envelopes until a tighter bound exists on this seam. 2002 is
//! bounded by PWD-B12's release cap, [`CAP_NEW_TRANSACTIONS`]: a notice of
//! one largest transaction, which is also what the relay's flush fills a
//! notice to. The body response 2014 and the bundle relay and bundle-body
//! response 2015 / 2017 carry bundle bodies, whose size grows with the
//! drawable pairs `D`: chain state, with no bound at arrival yet. They sit
//! at [`SECTION_ENVELOPE`] until that bound exists
//! (`crate::CAP_NEW_BUNDLE`).
//!
//! # No packet limit
//!
//! There is no packet limit beside these caps (`PWD-T6`). Before the
//! session is established the only legal message is the Levin handshake,
//! so every bucket is held to [`CAP_BEFORE_SESSION`]; after it, to its
//! command's cap. The largest bucket a reader admits is derived from the
//! caps ([`LARGEST_ADMITTED_PAYLOAD`]).
//!
//! # Retired
//!
//! `NOTIFY_NEW_BLOCK` (2001, PWD-B6), `COMMAND_PING` (1003, PWD-B10),
//! `COMMAND_REQUEST_SUPPORT_FLAGS` (1007, 2026-10-19), and the inherited
//! block and chain requests `NOTIFY_REQUEST_GET_OBJECTS` (2003),
//! `NOTIFY_RESPONSE_GET_OBJECTS` (2004), `NOTIFY_REQUEST_CHAIN` (2006) and
//! `NOTIFY_RESPONSE_CHAIN_ENTRY` (2007), which chain sync's cutover (CS-5)
//! replaced with 2011–2014. A Q/S-flagged bucket naming any of them is
//! unknown dispatch, and the ingress refuses it as it refuses any
//! undefined command.

use shekyl_peer_bounds::DISCLOSE_COUNT;

use crate::header::{Flags, HEADER_SIZE};
use crate::{
    Error, CAP_NEW_BUNDLE, CAP_NEW_TRANSACTIONS, CAP_REQUEST_BODIES, CAP_REQUEST_BUNDLE_BODIES,
    CAP_REQUEST_HEADERS, CAP_RESPONSE_BODIES, CAP_RESPONSE_BUNDLE_BODIES, CAP_RESPONSE_HEADERS,
    CAP_RESPONSE_TXPOOL_COMPLEMENT, COMMAND_HANDSHAKE, COMMAND_TIMED_SYNC, HASH_SIZE,
    NOTIFY_GET_TXPOOL_COMPLEMENT, NOTIFY_NEW_BUNDLE, NOTIFY_NEW_COMPACT_BLOCK,
    NOTIFY_NEW_TRANSACTIONS, NOTIFY_REQUEST_BODIES, NOTIFY_REQUEST_BUNDLE_BODIES,
    NOTIFY_REQUEST_COMPACT_MISSING_TX, NOTIFY_REQUEST_HEADERS, NOTIFY_RESPONSE_BODIES,
    NOTIFY_RESPONSE_BUNDLE_BODIES, NOTIFY_RESPONSE_HEADERS, NOTIFY_RESPONSE_TXPOOL_COMPLEMENT,
};

/// The four defined Levin flag bits. Bits outside this mask are unknown at
/// ingress (PWD-B3a). `0x10`, the compressed-payload bit, is not one of
/// them: compression is not part of the protocol (Rick, 2026-10-19), so a
/// bucket carrying it is refused like any undefined bit.
pub const FLAGS_DEFINED: Flags = Flags::from_bits(
    Flags::REQUEST.bits() | Flags::RESPONSE.bits() | Flags::BEGIN.bits() | Flags::END.bits(),
);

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

/// `CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT`
/// (`cryptonote_protocol_handler.h`).
pub const MAX_OBJECT_REQUEST_COUNT: u64 = 100;

/// `BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT` (`cryptonote_config.h`).
/// The locator's cap: how many block ids a short history may name.
pub const BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT: u64 = 25_000;

/// Portable-storage over-bound for an array of `count` 32-byte hashes:
/// 48 bytes/entry covers type tag + length + blob + array share; +256
/// for the enclosing section.
pub(crate) const fn hash_list_cap(count: u64) -> u64 {
    count.saturating_mul(48).saturating_add(256)
}

/// A handshake or timed-sync frame holds at most [`DISCLOSE_COUNT`]
/// entries (the lists send that many and refuse more, D3), each at most
/// [`PEERLIST_ENTRY_MAX_ENCODED_BYTES`], beside a fixed part of at most
/// [`HANDSHAKE_FIXED_MAX_BYTES`]. Derived, not inherited: the 65536
/// envelope the C++ reconstructed from 250 entries is gone with the C++.
const CAP_HANDSHAKE: u64 =
    DISCLOSE_COUNT as u64 * PEERLIST_ENTRY_MAX_ENCODED_BYTES + HANDSHAKE_FIXED_MAX_BYTES;

/// The cap the commands that carry bundle bodies (2014, 2015, 2017) take
/// until a bundle section has a byte bound at arrival: 100,000,000, the
/// inherited packet limit's value. A bundle body's length is
/// `3,193 + 1,397 ×` its passes, and its draw count is a wire `u32` bounded
/// only by the count cap at its epoch's `D`
/// (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.4), which a node that has not
/// connected the epoch's opening block does not hold. No reader applies it
/// as a packet limit: it is these three caps' value and nothing else.
pub(crate) const SECTION_ENVELOPE: u64 = 100_000_000;

/// Inherited 4 MiB compact-announce envelope until `entry_max` can take
/// consensus state. Not [`SECTION_ENVELOPE`] — PWD-B3 refused that 25× jump.
const CAP_NEW_COMPACT_BLOCK: u64 = 1024 * 1024 * 4;

/// Inherited 1 MiB envelope for `NOTIFY_REQUEST_COMPACT_MISSING_TX` (2009).
/// Consensus `CRYPTONOTE_MAX_TX_PER_BLOCK` is `0x10000000` and is not a
/// useful framing bound; the index-list cap stays this envelope until a
/// tighter block-tx-count bound exists on this seam.
const CAP_COMPACT_MISSING_TX: u64 = 1024 * 1024;

/// Inherited 4 MiB envelope for `NOTIFY_GET_TXPOOL_COMPLEMENT` (2010).
/// There is no pool-cardinality bound on the framing seam.
const CAP_TXPOOL_COMPLEMENT: u64 = 1024 * 1024 * 4;

const _: () = assert!(CAP_HANDSHAKE < 65_536);
const _: () = assert!(CAP_NEW_COMPACT_BLOCK == 4 * 1024 * 1024);
const _: () = assert!(HASH_SIZE == 32);

/// The closed set of Levin commands this protocol speaks: the fourteen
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
}

impl Command {
    /// Every arm, in declaration order. [`Self::wire_id`] and
    /// [`Self::from_wire`] match the same set, so a new command is a new
    /// arm in all three.
    pub const ALL: [Self; 14] = [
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
            _ => None,
        }
    }

    /// Payload cap for this command, applied at ingress once the session
    /// is established ([`CAP_BEFORE_SESSION`] before it).
    #[must_use]
    pub const fn payload_cap(self) -> u64 {
        match self {
            Self::Handshake | Self::TimedSync => CAP_HANDSHAKE,
            Self::NewTransactions => CAP_NEW_TRANSACTIONS,
            Self::NewCompactBlock => CAP_NEW_COMPACT_BLOCK,
            Self::RequestCompactMissingTx => CAP_COMPACT_MISSING_TX,
            Self::GetTxpoolComplement => CAP_TXPOOL_COMPLEMENT,
            Self::RequestHeaders => CAP_REQUEST_HEADERS,
            Self::ResponseHeaders => CAP_RESPONSE_HEADERS,
            Self::RequestBodies => CAP_REQUEST_BODIES,
            Self::ResponseBodies => CAP_RESPONSE_BODIES,
            Self::NewBundle => CAP_NEW_BUNDLE,
            Self::RequestBundleBodies => CAP_REQUEST_BUNDLE_BODIES,
            Self::ResponseBundleBodies => CAP_RESPONSE_BUNDLE_BODIES,
            Self::ResponseTxpoolComplement => CAP_RESPONSE_TXPOOL_COMPLEMENT,
        }
    }
}

/// The payload cap of one bucket of the noise / fragment class (PWD-B12).
///
/// Such a bucket is a dummy or a piece of a transaction notice, so the
/// most one can usefully carry is a whole notice of one largest
/// transaction behind its inner header. Derived from
/// [`CAP_NEW_TRANSACTIONS`], not chosen.
pub const CAP_NOISE_CLASS: u64 = CAP_NEW_TRANSACTIONS + HEADER_SIZE as u64;

/// The cap on every bucket before the session is established (`PWD-T6`):
/// the Levin handshake's, the only legal message in that state.
pub const CAP_BEFORE_SESSION: u64 = CAP_HANDSHAKE;

/// The largest payload any bucket is admitted with once the session is
/// established: the largest command cap, or the noise class's. Derived
/// from the caps, so a cap that moves moves it.
pub const LARGEST_ADMITTED_PAYLOAD: u64 = largest_admitted_payload();

const fn largest_admitted_payload() -> u64 {
    let mut largest = CAP_NOISE_CLASS;
    let mut i = 0;
    while i < Command::ALL.len() {
        let cap = Command::ALL[i].payload_cap();
        if cap > largest {
            largest = cap;
        }
        i += 1;
    }
    largest
}

const _: () = assert!(CAP_BEFORE_SESSION < CAP_NOISE_CLASS);
const _: () = assert!(LARGEST_ADMITTED_PAYLOAD == SECTION_ENVELOPE);

/// Admit one parsed bucket header at ingress (PWD-B3a / PWD-B4).
///
/// Returns the payload cap to apply once the session is established.
/// Every class has one: the noise / fragment class takes
/// [`CAP_NOISE_CLASS`], a dispatch its command's cap. No path answers
/// "unlimited".
///
/// # Errors
///
/// [`Error::UnknownFlags`] if any bit outside [`FLAGS_DEFINED`] is set.
/// [`Error::UnknownCommand`] if this is a dispatch whose command is not
/// a [`Command`].
pub fn ingress_payload_cap(command: u32, flags: Flags) -> Result<u64, Error> {
    if flags.difference(FLAGS_DEFINED).bits() != 0 {
        return Err(Error::UnknownFlags {
            flags: flags.bits(),
        });
    }
    if !flags.intersects(Flags::REQUEST.union(Flags::RESPONSE)) {
        return Ok(CAP_NOISE_CLASS);
    }
    Command::from_wire(command)
        .map(Command::payload_cap)
        .ok_or(Error::UnknownCommand { command })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_set_has_fourteen_arms() {
        // 14 live commands: ping gone (PWD-B10), support flags gone
        // (2026-10-19), 2001 gone (PWD-B6), and 2003, 2004, 2006 and 2007
        // retired by chain sync's cutover (CS-5), whose 2011–2014 are in
        // the one set (RC-Q1: one dispatch table, one command enum), as
        // are the bundle transport's 2015–2017 (SO-D12 4b) and the pool
        // refill's reply 2018 (POOL_OWNER_ROUND.md, ruled 2026-11-28).
        assert_eq!(Command::ALL.len(), 14);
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
            assert!(cmd.payload_cap() > 0);
        }
    }

    #[test]
    fn noise_dummy_is_not_rejected_on_command_zero() {
        let flags = Flags::BEGIN.union(Flags::END);
        assert!(!flags.intersects(Flags::REQUEST.union(Flags::RESPONSE)));
        assert_eq!(ingress_payload_cap(0, flags).unwrap(), CAP_NOISE_CLASS);
    }

    #[test]
    fn q_flagged_command_zero_is_rejected() {
        assert_eq!(
            ingress_payload_cap(0, Flags::REQUEST),
            Err(Error::UnknownCommand { command: 0 })
        );
    }

    #[test]
    fn ping_dispatch_is_unknown() {
        assert_eq!(
            ingress_payload_cap(1003, Flags::REQUEST),
            Err(Error::UnknownCommand { command: 1003 })
        );
    }

    #[test]
    fn new_block_dispatch_is_unknown() {
        // PWD-B6 deleted 2001; Q/S-flagged 2001 is the same class as ping.
        assert_eq!(
            ingress_payload_cap(2001, Flags::REQUEST),
            Err(Error::UnknownCommand { command: 2001 })
        );
        assert_eq!(
            ingress_payload_cap(2001, Flags::RESPONSE),
            Err(Error::UnknownCommand { command: 2001 })
        );
    }

    /// `0x10` was the compressed-payload bit. Compression left the
    /// protocol (Rick, 2026-10-19), so a bucket carrying it is refused at
    /// ingress like any undefined bit, never read as plaintext.
    #[test]
    fn the_retired_compression_bit_is_refused() {
        for flags in [
            Flags::from_bits(Flags::REQUEST.bits() | 0x10),
            Flags::from_bits(Flags::RESPONSE.bits() | 0x10),
            Flags::from_bits(Flags::BEGIN.bits() | 0x10),
        ] {
            assert_eq!(
                ingress_payload_cap(NOTIFY_NEW_TRANSACTIONS, flags),
                Err(Error::UnknownFlags {
                    flags: flags.bits()
                })
            );
        }
        assert_eq!(FLAGS_DEFINED.bits(), 0x0f);
    }

    #[test]
    fn unknown_flag_bit_rejected_on_dispatch_and_noise() {
        let extra = Flags::from_bits(Flags::REQUEST.bits() | 0x20);
        assert_eq!(
            ingress_payload_cap(COMMAND_HANDSHAKE, extra),
            Err(Error::UnknownFlags {
                flags: extra.bits()
            })
        );
        let noise_extra = Flags::from_bits(Flags::BEGIN.bits() | Flags::END.bits() | 0x20);
        assert_eq!(
            ingress_payload_cap(0, noise_extra),
            Err(Error::UnknownFlags {
                flags: noise_extra.bits()
            })
        );
    }

    #[test]
    fn compact_block_keeps_the_inherited_envelope() {
        assert_eq!(
            ingress_payload_cap(NOTIFY_NEW_COMPACT_BLOCK, Flags::REQUEST).unwrap(),
            CAP_NEW_COMPACT_BLOCK
        );
        assert_ne!(CAP_NEW_COMPACT_BLOCK, SECTION_ENVELOPE);
    }

    /// The inherited block and chain requests are retired (CS-5): a peer
    /// that still sends one, in either direction, is dispatching an
    /// unknown command, and the ingress refuses it as it refuses any.
    #[test]
    fn the_retired_chain_commands_are_unknown_dispatch() {
        for command in [2003, 2004, 2006, 2007] {
            for flags in [Flags::REQUEST, Flags::RESPONSE] {
                assert_eq!(
                    ingress_payload_cap(command, flags),
                    Err(Error::UnknownCommand { command })
                );
            }
        }
    }

    /// The support-flags request (1007) went with the word it carried
    /// (Rick, 2026-10-19): a peer that still asks is dispatching an unknown
    /// command, in either direction.
    #[test]
    fn support_flags_dispatch_is_unknown() {
        for flags in [Flags::REQUEST, Flags::RESPONSE] {
            assert_eq!(
                ingress_payload_cap(1007, flags),
                Err(Error::UnknownCommand { command: 1007 })
            );
        }
    }

    #[test]
    fn handshake_and_timed_sync_are_bounded_by_the_disclosure_count() {
        let cap =
            DISCLOSE_COUNT as u64 * PEERLIST_ENTRY_MAX_ENCODED_BYTES + HANDSHAKE_FIXED_MAX_BYTES;
        assert_eq!(
            ingress_payload_cap(COMMAND_HANDSHAKE, Flags::RESPONSE).unwrap(),
            cap
        );
        assert_eq!(
            ingress_payload_cap(COMMAND_TIMED_SYNC, Flags::RESPONSE).unwrap(),
            cap
        );
    }
}
