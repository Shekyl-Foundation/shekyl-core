// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! The p2p protocol's messages: the closed command set, each command's
//! payload codec and cap, and the command table the link layer is built
//! over.
//!
//! # Scope
//!
//! - **The command set and its caps** ([`Command`], [`PayloadCap`],
//!   [`CapsInForce`], [`TipCaps`]): which commands exist, and the most
//!   bytes a message of each may be.
//! - **The payload codecs** ([`PortableMap`] and the typed messages):
//!   handshake and timed sync (1001 / 1002), `network_address`, the
//!   transaction and block notices, the chain-sync and bundle commands.
//!   They are typed maps over `shekyl-portable-storage`; cryptonote blobs
//!   stay opaque bytes (`shekyl-wire`).
//! - **The command table** ([`LINK_COMMANDS`]): each command's request
//!   capacity and answer, as `shekyl-link` reads them.
//! - **The handshake message as the transport's gap reads it**
//!   ([`HandshakeMessage`]).
//!
//! This crate frames nothing. A message travels in the link layer's cells
//! (`shekyl-link`, `LINK_LAYER_LAYOUT.md`), which `shekyl-p2p-session`
//! reads and writes. The protocol has no compression (Rick, 2026-10-19,
//! `docs/benchmarks/zstd_ruzstd_levin_20261020.md`).
//!
//! Connection management, deadlines and the matching of a reply to its
//! request are `shekyl-p2p-session`'s and `shekyl-link`'s.

mod handshake_gap;
mod ingress;
mod link_commands;
mod payload;

pub use handshake_gap::{HandshakeKind, HandshakeMessage};
pub use ingress::{
    AnswerCommand, CapsInForce, Command, PayloadCap, TipCommand, HANDSHAKE_FIXED_MAX_BYTES,
    PEERLIST_ENTRY_MAX_ENCODED_BYTES,
};
pub use link_commands::{
    LINK_COMMANDS, MAX_UNFINISHED_MESSAGES, REQUESTS_IN_FLIGHT_BODIES,
    REQUESTS_IN_FLIGHT_BUNDLE_BODIES, REQUESTS_IN_FLIGHT_COMPACT_MISSING_TX,
    REQUESTS_IN_FLIGHT_HEADERS, REQUESTS_IN_FLIGHT_TIMED_SYNC,
    REQUESTS_IN_FLIGHT_TXPOOL_COMPLEMENT, REQUEST_TABLE_CAPACITY,
};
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
