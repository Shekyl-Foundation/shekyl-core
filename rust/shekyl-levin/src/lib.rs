// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! Levin p2p **framing** layer — the Shekyl-owned Rust skeleton of the wire
//! protocol specified in `docs/LEVIN_PROTOCOL.md`.
//!
//! # Scope (framing only)
//!
//! This crate owns the bottom layer of the p2p stack: the 29-byte bucket
//! header, the five message flows (notification / request / response /
//! fragmented / dummy), noise-shaped fragmentation for the white-noise
//! feature, and an incremental stream reader ([`BucketReader`]) that
//! demultiplexes socket bytes into complete messages.
//!
//! The protocol has no compression (Rick, 2026-10-19,
//! `docs/benchmarks/zstd_ruzstd_levin_20261020.md`): a bucket carrying the
//! old `0x10` flag bit is refused at ingress like any undefined bit.
//!
//! **Wiring status.** Since the p2p remnant cutover
//! (`P2P_3_REMNANT_CUTOVER_BRIEF.md`) this crate is the only Levin
//! implementation in the tree: `shekyl-p2p-session` reads every socket
//! through [`BucketReader`] and writes every message through [`notify`] /
//! [`invoke`] / [`response`], and the ingress policy (PWD-B3 / PWD-B3a /
//! PWD-B4, [`ingress_payload_cap`]) runs in the session's reader. The epee
//! Levin stack (`levin_base`, `levin_protocol_handler_async`) and the
//! `shekyl_levin_*` FFI shims over this crate were deleted with the C++
//! host. *Records-was (2026-08-13 to 2026-11-05):* the emit side was live
//! through the FFI from 2026-08-13 and the read side inert until LV-3; the
//! C++ `handle_recv` called `shekyl_levin_ingress_admit`.
//!
//! Deliberate **non-goals** of this crate:
//!
//! - the epee `portable_storage` **codec** — that is
//!   `shekyl-portable-storage` (LV-2a). This crate owns the typed Levin
//!   maps on top of it (LV-2b): handshake / timed-sync (1001 / 1002),
//!   `network_address`, and
//!   notifies 2002–2004 / 2006–2010. Cryptonote blobs stay opaque bytes
//!   (`shekyl-wire`); RPC maps stay out.
//! - connection management, timeouts, and invoke/response correlation
//!   (`shekyl-p2p-session`).
//!
//! # Parity oracle
//!
//! There is no C++ oracle any more. The byte-level pins are
//! `tests/oracle_kats.rs`, whose expectations were transcribed assertion
//! for assertion from the deleted gtests (`tests/unit_tests/levin.cpp`,
//! `make_noise.*` / `make_fragment.*`) and from `docs/LEVIN_PROTOCOL.md`'s
//! byte layout; the wire constants are this crate's own, pinned there.
//! The LV-1 constant-parity gate (`check_levin_constant_parity.sh`) was
//! deleted with the C++ definitions it compared against.
//!
//! # Divergence census (authoritative)
//!
//! **This list is the single source of truth.** The README, the changelog,
//! `docs/LEVIN_PROTOCOL.md` and the `IMPLEMENTATION_INDEX` LV row point here
//! rather than restating it, because a second copy drifts and then lies.
//!
//! Every entry is *stricter* than the deleted C++ oracle was — none accepts
//! something it rejected — and each is unreachable for a conforming sender
//! today. The entries are kept as the record of where this crate's
//! behaviour was chosen over the inherited one.
//! One entry (6) closed at the 2026-09-09 PWD-B3/B3a/B4 ingress cut; it is
//! kept as the record of how it closed. That is deliberate, because "the
//! difference went away" is exactly the kind of claim that rots into
//! folklore once the entry is deleted. Adding a
//! blanket "no conforming sender" to this list without checking each entry
//! is precisely the kind of unverified claim this census exists to stop.
//!
//! Read side ([`BucketReader`]):
//!
//! 1. **inner-signature verify** — the reassembled inner fragment header's
//!    signature is checked; the C++ `memcpy`s it without checking.
//! 2. **inner-length trim** — the inner header's `length` must fit the
//!    reassembled bytes and the delivered payload is trimmed to it; the C++
//!    forwards the fragment zero-padding to the command handler and relies
//!    on the payload parser ignoring trailing bytes.
//! 3. **logical-header classification** — response classification uses the
//!    delivered message's `protocol_version` (the inner header after
//!    reassembly). The C++ sticky `m_oponent_protocol_ver` is refreshed only
//!    on outer-header parse, so a crafted fragment train can disagree with
//!    this crate on whether a reassembled bucket is a response. Conforming
//!    outer fragment headers always carry version 1 and the protocol's
//!    fragment emitters only produce notifications.
//! 4. **error latch** — a framing error poisons the reader
//!    ([`Error::Poisoned`] on every later call). In the C++ the guard and
//!    the consequence are one statement — `handle_recv` returning `false`
//!    *is* the disconnect — so the question cannot arise there; here they
//!    are separate, and the latch keeps a caller that logs and continues
//!    from keeping a malformed peer alive.
//!
//! Emit side. [`BucketHead::write`], [`notify`] / [`invoke`] / [`response`],
//! [`noise_notify`] and [`fragmented_notify`] are pinned assertion-for-
//! assertion by `tests/oracle_kats.rs`. One caveat, which those KATs do
//! not cover:
//!
//! 5. **emit refuses an oversize bucket** — [`noise_notify`] /
//!    [`fragmented_notify`] reject when the bucket they would write has
//!    `m_cb` above [`CAP_NOISE_CLASS`] (the class cap the reader
//!    already enforces). Detected before any allocation. The
//!    deleted C++ allocated first and left the peer to drop it. The bound
//!    is on each on-wire body's `m_cb`, not on the inner payload that
//!    fragmentation exists to split. Unreachable for a conforming sender
//!    (production noise is 3 KiB).
//! 6. **unknown flags / unknown dispatch commands rejected at ingress** —
//!    *resolved 2026-09-09; no longer a divergence.* Both sides apply
//!    [`ingress_payload_cap`]: unknown flag bits are fatal on every bucket;
//!    a Q/S-flagged command that is not a [`Command`] is fatal; a
//!    noise/fragment bucket (neither Q nor S) is bounded only by the packet
//!    limit so cover traffic with command 0 is not an unknown command. The
//!    codec still round-trips unknown bits (PWC-A6); ingress is what
//!    refuses to process them.
//!
//! Read side again ([`BucketReader`]), the fragment-train bounds of
//! PWD-B12. Numbered after the entries above so no earlier number moves:
//!
//! 7. **inner header judged on arrival** (PWD-B12, 2026-11-20) — a fragment
//!    train's inner header is read and judged when its last byte arrives in
//!    the reassembly buffer, whichever fragment carries it: signature,
//!    flags, command, and the inner `length` against the command's cap
//!    ([`Error::InnerOversize`]). The inherited reader judged it only when
//!    the train ended, so an unfinished train could hold the packet limit
//!    behind an inner header nobody had read. Unreachable for a conforming sender:
//!    [`fragmented_notify`] opens every train with a whole inner header of
//!    a command it may send.
//! 8. **train overrun** (PWD-B12, 2026-11-20) — once the inner header is
//!    known, a fragment that does not end the train must leave the inner
//!    message incomplete ([`Error::FragmentOverrun`]), checked before its
//!    body is copied, and the fragment that ends the train is copied only
//!    as far as the inner message's end. An unfinished train therefore
//!    holds fewer bytes than its inner message, and the reassembly buffer
//!    never holds more than that inner message: the last fragment's
//!    padding stays in the receive buffer. The inherited reader
//!    appended every fragment, padding included, up to the packet limit. Unreachable for a conforming
//!    sender: [`fragmented_notify`] cuts the inner message into equal
//!    bodies and pads only the last, so every earlier fragment ends short
//!    of the inner message's end. One bucket is bounded by entry 10.
//! 9. **inner dispatch class** (PWD-B12, 2026-11-20) — a reassembled inner
//!    message must be a request or a response. An inner header that sets
//!    neither `Q` nor `S` is refused when it is read
//!    ([`Error::InnerNotDispatch`]). The inherited reader bounded such an
//!    inner message by the packet limit alone and delivered it as a
//!    notification of whatever command its header named. Unreachable
//!    for a conforming sender: the inner message of a train is a
//!    [`notify`] bucket, which sets `Q`.
//! 10. **class cap** (PWD-B12, 2026-11-21) — one bucket of the noise /
//!     fragment class (a dummy, or one fragment) claims at most
//!     [`CAP_NOISE_CLASS`]: a transaction notice of one largest transaction
//!     and its inner header ([`Error::OversizePacket`]). The inherited
//!     reader bounded such a bucket by the packet limit alone, so one
//!     header could make a session wait on 100 MB. Unreachable for a
//!     conforming sender: a dummy and a fragment are both the sender's
//!     noise size, far below a notice.
//! 11. **train carries a transaction notice** (PWD-B12, 2026-11-21) — a
//!     reassembled inner message must be the transaction notice
//!     ([`Error::InnerNotTransactionNotice`]), judged when the inner header
//!     is read. The inherited reader reassembled any command. Unreachable
//!     for a conforming sender: only transaction notices are cut into
//!     trains.

mod error;
mod fragment;
mod header;
mod ingress;
mod link_commands;
mod message;
mod payload;
mod reader;

pub use error::Error;
pub use fragment::{fragmented_notify, noise_notify};
pub use header::{
    AfterFrame, BucketHead, Flags, FrameHeads, HandshakeFrame, HandshakeKind, HEADER_SIZE,
    LEVIN_SIGNATURE, PROTOCOL_VERSION_1,
};
pub use ingress::{
    ingress_payload_cap, AnswerCommand, CapsInForce, Command, PayloadCap, TipCommand,
    CAP_BEFORE_SESSION, CAP_NOISE_CLASS, FLAGS_DEFINED, HANDSHAKE_FIXED_MAX_BYTES,
    PEERLIST_ENTRY_MAX_ENCODED_BYTES,
};
pub use link_commands::{
    LINK_COMMANDS, MAX_UNFINISHED_MESSAGES, REQUESTS_IN_FLIGHT_BODIES,
    REQUESTS_IN_FLIGHT_BUNDLE_BODIES, REQUESTS_IN_FLIGHT_COMPACT_MISSING_TX,
    REQUESTS_IN_FLIGHT_HEADERS, REQUESTS_IN_FLIGHT_TIMED_SYNC,
    REQUESTS_IN_FLIGHT_TXPOOL_COMPLEMENT, REQUEST_TABLE_CAPACITY,
};
pub use message::{invoke, notify, response};
pub use payload::Error as PayloadError;
pub use payload::{encoded_body_len, plan_bodies, BodiesFormFault, BodyPlan, BodyPlanner};
pub use payload::{
    hash_list_request_len, missing_tx_request_len, stem_transaction_len, ResponseTxpoolComplement,
    ResponseTxpoolComplementSize, StemTransaction, CAP_GET_TXPOOL_COMPLEMENT,
    CAP_REQUEST_COMPACT_MISSING_TX, CAP_RESPONSE_TXPOOL_COMPLEMENT, CAP_STEM_TRANSACTION,
    LOCATOR_DENSE, LOCATOR_FIRST_STEP, MAX_BLOCK_TXS, MAX_BODIES_REQUESTED, MAX_LOCATOR_IDS,
    MAX_POOL_TXS, NOTIFY_RESPONSE_TXPOOL_COMPLEMENT, NOTIFY_STEM_TRANSACTION,
};
pub use payload::{
    new_bundle_cap, new_compact_block_cap, response_bodies_cap, ResponseBundleBodiesSize, TipCaps,
};
pub use payload::{
    response_bodies_max_fields, response_bodies_max_objects, response_bodies_max_strings,
    response_bodies_max_txs, BasicNodeData, BlockCompleteEntry, CoreSyncData, GetTxpoolComplement,
    HandshakeRequest, HandshakeResponse, NetworkAddress, NewCompactBlock, NewTransactions,
    NewTransactionsSize, PeerlistEntry, PortableMap, RequestBodies, RequestCompactMissingTx,
    RequestHeaders, ResponseBodies, ResponseHeaders, TimedSyncRequest, TimedSyncResponse,
    TxBlobEntry, ADDR_IPV4, ADDR_IPV6, ADDR_TOR, BODIES_RESPONSE_BYTES, CAP_NEW_TRANSACTIONS,
    CAP_REQUEST_BODIES, CAP_REQUEST_HEADERS, CAP_RESPONSE_HEADERS, COMMAND_HANDSHAKE,
    COMMAND_TIMED_SYNC, HASH_SIZE, HEADERS_RESPONSE_BYTES, MAX_BUNDLE_REFERENCES,
    MIN_BODY_SECTION_BYTES, MIN_BUNDLE_REFERENCE_LEN, MIN_TX_SECTION_BYTES,
    NOTIFY_GET_TXPOOL_COMPLEMENT, NOTIFY_NEW_COMPACT_BLOCK, NOTIFY_NEW_TRANSACTIONS,
    NOTIFY_REQUEST_BODIES, NOTIFY_REQUEST_COMPACT_MISSING_TX, NOTIFY_REQUEST_HEADERS,
    NOTIFY_RESPONSE_BODIES, NOTIFY_RESPONSE_HEADERS, RESPONSE_HEADERS_MAX_STRINGS, SYNC_RATE_FLOOR,
};
pub use payload::{
    HeldBundleBody, NewBundle, RequestBundleBodies, ResponseBundleBodies,
    CAP_REQUEST_BUNDLE_BODIES, MAX_BUNDLE_BODY_REQUEST_COUNT, NOTIFY_NEW_BUNDLE,
    NOTIFY_REQUEST_BUNDLE_BODIES, NOTIFY_RESPONSE_BUNDLE_BODIES,
};
pub use reader::{AnswerHold, BucketReader, ReceiveCaps, Received, RECEIVE_BUFFER_BEFORE_SESSION};
