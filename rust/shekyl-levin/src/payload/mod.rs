// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Levin command schemas (LV-2b: 1001 / 1002 and notifies 2002–2004 /
//! 2006–2010, the chain-sync commands 2011–2014, and the bundle
//! transport 2015–2017).
//!
//! Encode/decode sit on `shekyl-portable-storage`. Cryptonote blobs stay
//! opaque `Vec<u8>` (`shekyl-wire` owns those). RPC maps stay out.

use shekyl_portable_storage::{load_from_binary, store_to_binary, Limits, Section};

mod address;
mod block;
mod bundles;
mod commands;
mod error;
mod get;
mod notifies;
mod section_caps;
mod sync;
mod types;

pub use address::{NetworkAddress, ADDR_IPV4, ADDR_IPV6, ADDR_TOR};
pub use block::{BlockCompleteEntry, TxBlobEntry, MAX_BUNDLE_REFERENCES};
pub use bundles::{
    HeldBundleBody, NewBundle, RequestBundleBodies, ResponseBundleBodies,
    CAP_REQUEST_BUNDLE_BODIES, MAX_BUNDLE_BODY_REQUEST_COUNT, NOTIFY_NEW_BUNDLE,
    NOTIFY_REQUEST_BUNDLE_BODIES, NOTIFY_RESPONSE_BUNDLE_BODIES,
};
pub use commands::{
    HandshakeRequest, HandshakeResponse, TimedSyncRequest, TimedSyncResponse, COMMAND_HANDSHAKE,
    COMMAND_TIMED_SYNC,
};
pub use error::Error;
pub use get::HASH_SIZE;
pub use notifies::{
    hash_list_request_len, missing_tx_request_len, stem_transaction_len, GetTxpoolComplement,
    NewCompactBlock, NewTransactions, NewTransactionsSize, RequestCompactMissingTx,
    ResponseTxpoolComplement, ResponseTxpoolComplementSize, StemTransaction,
    CAP_GET_TXPOOL_COMPLEMENT, CAP_NEW_TRANSACTIONS, CAP_REQUEST_COMPACT_MISSING_TX,
    CAP_RESPONSE_TXPOOL_COMPLEMENT, CAP_STEM_TRANSACTION, MAX_BLOCK_TXS, MAX_POOL_TXS,
    NOTIFY_GET_TXPOOL_COMPLEMENT, NOTIFY_NEW_COMPACT_BLOCK, NOTIFY_NEW_TRANSACTIONS,
    NOTIFY_REQUEST_BODIES, NOTIFY_REQUEST_COMPACT_MISSING_TX, NOTIFY_REQUEST_HEADERS,
    NOTIFY_RESPONSE_BODIES, NOTIFY_RESPONSE_HEADERS, NOTIFY_RESPONSE_TXPOOL_COMPLEMENT,
    NOTIFY_STEM_TRANSACTION,
};
pub use section_caps::{
    new_bundle_cap, new_compact_block_cap, response_bodies_cap, ResponseBundleBodiesSize, TipCaps,
};
pub use sync::{
    encoded_body_len, plan_bodies, response_bodies_max_fields, response_bodies_max_objects,
    response_bodies_max_strings, response_bodies_max_txs, BodiesFormFault, BodyPlan, BodyPlanner,
    RequestBodies, RequestHeaders, ResponseBodies, ResponseHeaders, BODIES_RESPONSE_BYTES,
    CAP_REQUEST_BODIES, CAP_REQUEST_HEADERS, CAP_RESPONSE_HEADERS, HEADERS_RESPONSE_BYTES,
    LOCATOR_DENSE, LOCATOR_FIRST_STEP, MAX_BODIES_REQUESTED, MAX_LOCATOR_IDS,
    MIN_BODY_SECTION_BYTES, MIN_BUNDLE_REFERENCE_LEN, MIN_TX_SECTION_BYTES,
    RESPONSE_HEADERS_MAX_STRINGS, SYNC_RATE_FLOOR,
};
pub use types::{BasicNodeData, CoreSyncData, PeerlistEntry};

/// A C++ `BEGIN_KV_SERIALIZE_MAP` as a portable_storage section.
pub trait PortableMap: Sized {
    /// Build the KV section (lexicographic keys, OPT omitted at default).
    fn to_section(&self) -> Result<Section, Error>;
    /// Parse a section. Extra keys are ignored (complete codec).
    fn from_section(section: &Section) -> Result<Self, Error>;

    /// `store_t_to_binary`.
    fn store(&self) -> Result<Vec<u8>, Error> {
        Ok(store_to_binary(&self.to_section()?)?)
    }

    /// `load_t_from_binary` with [`Limits::LEVIN`].
    fn load(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_section(&load_from_binary(bytes, Limits::LEVIN)?)
    }
}
