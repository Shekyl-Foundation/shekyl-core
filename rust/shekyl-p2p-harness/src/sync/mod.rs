// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The chain-sync loopback harness (CS-Q11, `P2P_3_CHAIN_SYNC_BRIEF.md`).
//!
//! Scripted sync peers over the link layer's cells, on loopback connectors
//! whose channels end in those peers, against a real `ChainStore`, the
//! real ingest service, the daemon's hasher budget and RandomX. The node
//! runs the session layer (`shekyl-p2p-session`) with the sync owner on
//! its dispatch table through the owner's port; the peers and relay
//! owners are a recorder.

mod cells;
mod chain;
mod dial;
mod node;
mod peer;
mod pool;

pub use cells::{answer, frame, message, message_numbered, reply, request, Heard};
pub use chain::{fork_headers, open_store, own_hasher, Chain, Corpus, OwnHasher, Step};
pub use dial::{empty_claim, PeerDial, Silent, SyncPeer};
pub use node::{MinerSeat, Node, Pace, Record, NETWORK_ID};
pub use peer::{
    announcement, compact_announcement, listed_txs, request_headers, Bodies, HeaderChainPeer,
    MutePeer, Seen, ServingPeer,
};
