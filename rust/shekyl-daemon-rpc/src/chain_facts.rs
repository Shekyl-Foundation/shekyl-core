// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain-tip facts — the store-agnostic seam behind the RK-1 handlers
//! (`docs/completed/DAEMON_RPC_KV_CUTOVER.md` §3.2–§3.3, RK-D3; RK-D7 is
//! carried in `docs/design/RPC_WIRE.md`).
//!
//! A handler never touches the network: it asks a [`ChainFacts`] for what
//! it needs and decides the rest itself. The live implementation is
//! [`crate::store_facts::StoreFacts`]. The p2p facts (connections, net
//! stats, the peer lists, the stem tallies) are a [`P2pFacts`] the node
//! supplies over `shekyl-p2p`'s board; chain sync's facts are the node's
//! (`SyncView`).
//!
//! A core-reported `0` target is C5's
//! sentinel and decodes as `None` — never [`ChainCount::from_raw`]`(0)`.
//! `version` and `sync_status` forward that count, so `0` on their wire is
//! only `None`.
//!
//! ```compile_fail
//! // HEIGHT_SEMANTICS.md C9: `ChainTip.chain_height` is COUNT, not ordinal.
//! use shekyl_daemon_rpc::chain_facts::ChainTip;
//! use shekyl_types::{BlockHash, BlockHeight};
//! let _ = ChainTip {
//!     chain_height: BlockHeight::from_raw(1),
//!     top_hash: BlockHash::from_bytes([0u8; 32]),
//!     target_height: None,
//!     synchronized: true,
//!     release_build: false,
//! };
//! ```
//!
//! ```compile_fail
//! // HEIGHT_SEMANTICS.md C9: `target_height` is `Option<ChainCount>`, not ordinal.
//! use shekyl_daemon_rpc::chain_facts::ChainTip;
//! use shekyl_types::{BlockHash, BlockHeight, ChainCount};
//! let _ = ChainTip {
//!     chain_height: ChainCount::from_raw(1),
//!     top_hash: BlockHash::from_bytes([0u8; 32]),
//!     target_height: Some(BlockHeight::from_raw(1)),
//!     synchronized: false,
//!     release_build: false,
//! };
//! ```

//! ```compile_fail
//! // HEIGHT_SEMANTICS.md C9: `BlockHeaderFacts.depth` is a span, not an ordinal.
//! use shekyl_daemon_rpc::chain_facts::BlockHeaderFacts;
//! use shekyl_types::{SectionRoot, BlockHash, BlockHeight, CurveTreeRoot, TxHash};
//! let _ = BlockHeaderFacts {
//!     hash: BlockHash::from_bytes([0u8; 32]),
//!     prev_hash: BlockHash::from_bytes([0u8; 32]),
//!     miner_tx_hash: TxHash::from_bytes([0u8; 32]),
//!     curve_tree_root: CurveTreeRoot::from_bytes([0u8; 32]),
//!     section_root: SectionRoot::from_bytes([0u8; 32]),
//!     pow_hash: None,
//!     height: BlockHeight::from_raw(1),
//!     depth: BlockHeight::from_raw(0),
//!     timestamp: 0,
//!     difficulty: 0,
//!     cumulative_difficulty: 0,
//!     reward: 0,
//!     block_weight: 0,
//!     long_term_weight: None,
//!     num_txes: 0,
//!     nonce: 0,
//!     major_version: 0,
//!     minor_version: 0,
//!     orphan_status: false,
//! };
//! ```

use shekyl_types::{
    ArchivalLength, BlockCount, BlockHash, BlockHeight, ChainCount, CurveTreeRoot, SectionRoot,
    TxHash,
};

use crate::core::{ConnectionsSnapshot, P2pRead, PeerEntry};

/// What this daemon **is**: the two identity facts a client checks at
/// connect that are not tip facts (VC-2).
///
/// Separate from [`ChainTip`] because these are process-lifetime constants —
/// `nettype` is fixed at daemon start, the genesis hash per network — while
/// the tip changes every block, and five of `chain_tip`'s six callers want a
/// tip (`VC-R17`). The rules digest is not here: it is compiled into this
/// image from `config/`, so the handler reads its own constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonIdentity {
    /// The network this daemon runs.
    pub nettype: shekyl_rpc_types::Network,
    /// Hash of block 0.
    pub genesis_hash: BlockHash,
}

/// What the chain tip looks like right now, plus the one build fact
/// (`release_build`) that rides the same POD because `version` reports
/// it and C++'s build system is its only owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainTip {
    /// Chain **count**: top block height **plus one** (`m_db->height()`).
    /// COUNT, not ordinal — wrapping this in [`BlockHeight`] is the Phase 1
    /// defect (`HEIGHT_SEMANTICS.md` C3). Name kept (C7).
    pub chain_height: ChainCount,
    /// Hash of the top block.
    pub top_hash: BlockHash,
    /// The core's target count. `None` when the core reported `0`: that
    /// raw value is an absence, not a [`ChainCount`] (C5). Synchronization
    /// is [`Self::synchronized`]. `version` and `sync_status` forward this
    /// count, and write `None` as `null`; `daemon_status` reports the same fact
    /// from its own snapshot.
    pub target_height: Option<ChainCount>,
    /// Whether the protocol layer considers this node synchronized.
    pub synchronized: bool,
    /// `SHEKYL_VERSION_IS_RELEASE`.
    pub release_build: bool,
    /// Whether the chain store's writer is halted on an invariant
    /// (`DAEMON_REDB_STORE.md` §3.6.2), read beside the tip: `None` while it
    /// connects, else the height the halting connect or pop was working at
    /// and the `SI-` row of the store-invariant register that caught it. A
    /// halted writer's tip is stale (IG-Q92).
    pub halt: Option<(BlockHeight, u32)>,
}

/// What the chain holds at one height: the block's hash, or `None` when — and
/// only when — the height is at or past the tip. An in-range height the store
/// cannot produce a block for is [`FactsFault::Inconsistent`], not `None`, so
/// `None` always means exactly one thing to the handler. `chain_height` is
/// the chain **count** as of the same read, so a refusal can name the top
/// via [`ChainCount::tip`] without a second call (and without a window in
/// which the two disagree).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHashAt {
    pub hash: Option<BlockHash>,
    /// Chain **count** as of the same read (C3), so a refusal can name the
    /// bound without a second call.
    pub chain_height: ChainCount,
}

/// One block's header, as the facts layer reads it: raw values, typed —
/// hex rendering and the wire's three-field difficulty split are the
/// handler's job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeaderFacts {
    pub hash: BlockHash,
    pub prev_hash: BlockHash,
    /// The miner transaction's id — a [`TxHash`], not a [`BlockHash`]: typing
    /// it as the latter is exactly the confusion `shekyl-types`' hash
    /// newtypes exist to prevent.
    pub miner_tx_hash: TxHash,
    /// The header's two committed roots, as the types `shekyl-wire::BlockHeader`
    /// carries them (RTN-7). The C ABI POD they are read from is raw (
    /// `RULE_40_FFI_DISCIPLINE`); the facts layer is where each root's kind is known, so it is
    /// named here and stays named until the handler renders hex.
    pub curve_tree_root: CurveTreeRoot,
    pub section_root: SectionRoot,
    /// `None` unless the caller asked for it and was entitled to. Raw bytes:
    /// a proof-of-work hash is not any block's identity.
    pub pow_hash: Option<[u8; 32]>,
    pub height: BlockHeight,
    /// Confirmations behind the tip. DIFFERENCE (`HEIGHT_SEMANTICS.md` C4).
    pub depth: BlockCount,
    pub timestamp: u64,
    pub difficulty: u128,
    pub cumulative_difficulty: u128,
    pub reward: u64,
    pub block_weight: u64,
    /// `None` for a block that is not on the main chain: a long-term weight
    /// is a function of the chain the block sits on (CEN-G6), and an alt
    /// block's chain has no recorded medians until it is promoted. The wire
    /// omits a zero long-term weight, and `None` is that omission.
    pub long_term_weight: Option<u64>,
    pub num_txes: u64,
    pub nonce: u32,
    pub major_version: u8,
    pub minor_version: u8,
    pub orphan_status: bool,
}

/// The header at one height, with the chain **count** as of the same read —
/// `None` when, and only when, the height is at or past the tip. An in-range
/// height the store cannot produce a block for is [`FactsFault::Inconsistent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeaderAt {
    pub header: Option<BlockHeaderFacts>,
    /// Chain **count** as of the same read (C3).
    pub chain_height: ChainCount,
}

/// Why a facts read could not be served. Each variant is a distinct class
/// (a class, not a boolean), so the transport can choose between
/// "try again" and "this daemon is broken".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactsFault {
    /// The handle behind the read is not supplied yet, or has been taken
    /// down (`BUSY` on the wire).
    NotReady,
    /// A read failed inside the node (logged there with its text).
    Internal,
    /// The store contradicted itself, and the read refused to paper over it
    /// (it logs which read disagreed). This daemon's data is inconsistent —
    /// never reported to the caller as a fact about their request.
    ///
    /// Three reads raise it today: a height whose block the store cannot
    /// produce; a transaction the chain holds with no prunable hash beside it;
    /// and a transaction whose output-index record disagrees with the
    /// transaction found under the same lock. They share one property worth
    /// stating, because it is what makes the variant earn its place — each has
    /// a plausible-looking fallback (an absent block, a zero hash, an empty
    /// index list) that would reach the caller as a fact about their request
    /// rather than a fault of this node.
    Inconsistent,
    /// The chain store's data file could not be read for its size. Raised on
    /// this side, by [`crate::info_facts::store_file_size`], and never
    /// reported as a size of `0` — an empty store is `0`, and a store that
    /// cannot be read is not that (RK-D23).
    StoreUnreadable,
}

/// C5: a reported target of `0` is not a chain count. Inland never wraps
/// `0` as [`ChainCount`]. The absence is the core reporting no target;
/// synchronization is [`ChainTip::synchronized`].
#[cfg(test)]
pub(crate) fn decode_target_count(raw: u64) -> Option<ChainCount> {
    (raw != 0).then(|| ChainCount::from_raw(raw))
}

/// The facts the chain-tip / version handlers consume.
///
/// **Why a trait with one implementation.** It earns its keep today, before
/// any second impl exists: it is the seam that makes handler logic testable
/// without standing up a `core_rpc_server` over a live chain, which is what
/// keeps the unit tests fast enough to run per-assertion and the regtest
/// harness reserved for what genuinely needs a daemon. That is the whole
/// reason the handler tests in `methods` can exist at all.
///
/// [`crate::store_facts::StoreFacts`] is the production implementation
/// (RK-D7). The trait stays because the handler tests drive a double, not
/// because a second production implementation is still owed.
pub trait ChainFacts: Send + Sync {
    fn chain_tip(&self) -> Result<ChainTip, FactsFault>;
    /// The daemon's identity facts (`nettype`, genesis hash). Constant for
    /// the process's life, so a caller may read it once per connection.
    fn identity(&self) -> Result<DaemonIdentity, FactsFault>;
    /// The block hash at `height`, with the tip as of the same read.
    /// Absence is data ([`BlockHashAt::hash`] is `None`), not a fault.
    fn block_hash_at(&self, height: BlockHeight) -> Result<BlockHashAt, FactsFault>;
    /// The whole header projection at `height`. The `pow` switch is both the
    /// request and the entitlement — the caller has already applied the
    /// restricted-listener rule — and computing it is the expensive part.
    fn block_header_at(
        &self,
        at: BlockLookup,
        fill_pow_hash: bool,
    ) -> Result<BlockHeaderAt, FactsFault>;
    /// The dynamic base-fee estimate: a function of chain state alone
    /// (FL-R20, FL-R26), so it takes no parameter.
    fn fee_estimate(&self) -> Result<FeeEstimate, FactsFault>;
    /// A whole block, named either way. `fill_pow_hash` asks for the
    /// header's proof-of-work hash. `fill_section` asks for the block's
    /// bundle section and the bodies this node holds; left off, neither
    /// is read. The section grows with the chain's bundles, not with the
    /// block (IG-Q136). Absence of the block is data ([`BlockAt::block`]
    /// is `None`) for both lookups; the caller knows which it asked for
    /// and so which refusal to produce.
    fn block_at(
        &self,
        at: BlockLookup,
        fill_pow_hash: bool,
        fill_section: bool,
    ) -> Result<BlockAt, FactsFault>;
}

/// A block's bundle section, filled only when the read asked for it.
///
/// Empty [`Self::references`] is a block that admits no bundle. Absence
/// of this value is a read that left the `section` switch off (IG-Q136).
/// An empty list must not stand for the read that was not asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilledSection {
    /// References in section order, as the header's `section_root`
    /// commits them.
    pub references: Vec<Vec<u8>>,
    /// Bodies of those references this node still holds, in no set order.
    pub bodies: Vec<Vec<u8>>,
}

/// How a caller named the block it wants.
///
/// A hash reaches blocks off the main chain too, which is why
/// [`BlockFacts::header`]'s `orphan_status` is a real value and not the
/// constant [`BlockHeaderAt`]'s is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockLookup {
    Hash([u8; 32]),
    Height(BlockHeight),
}

/// A whole block and the chain bound it was read against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockAt {
    /// `None` when there is no such block: past the tip, in range but
    /// unproducible, or a hash the chain does not have.
    pub block: Option<BlockFacts>,
    /// Chain **count** as of the same read — reported even when absent, so a
    /// height refusal can name the bound without a second call.
    pub chain_height: ChainCount,
}

/// The block itself: RK-3's header projection plus what only `block_show`
/// carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockFacts {
    pub header: BlockHeaderFacts,
    /// The block in its consensus encoding. Hex is the handler's job.
    pub blob: Vec<u8>,
    /// epee's rendering of the whole block, produced in C++ and carried
    /// through untouched (RK-D11). `None` from a reader with no epee
    /// renderer — the store-backed facts (`DRS_X_STORE_FLIP.md` DX-Q3):
    /// the field duplicates `blob`, and RK-W retires it.
    pub json: Option<String>,
    pub tx_hashes: Vec<TxHash>,
    /// The block's bundle section when `fill_section` was set: the main
    /// chain's row, or an alt block's own record, and the bodies this
    /// node holds. `None` when the read left the switch off, so the
    /// references and bodies were not loaded. Empty references inside
    /// `Some` are a block that admits no bundle.
    pub section: Option<FilledSection>,
    /// The draws the count rule issued at this block, `count(h)`
    /// (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §4.3): consensus state every node
    /// writes at connect. `None` where this node holds no row for the
    /// block: an alternative block, a height below the draw rows' floor
    /// (SI-34), or one the rule has not run for. A bundle filed for the
    /// block carries the same count in its reference (`SCS-P39`).
    pub draws: Option<u32>,
    /// The chain's cumulative archival length through this block: the
    /// running total of every transaction's archival length, the coinbase's
    /// included, after this block (`block_info.cumulative_archival_len`,
    /// `SHT-Q2`). Public chain data, the same on every node. `None` for an
    /// alternative block, which has no such row. A wallet checks each
    /// block's increment against its transactions' txid-bound lengths
    /// (`WALLET_SIDE_STORE.md` `WSS-Q16`).
    pub archival_cumulative: Option<ArchivalLength>,
}

/// The facts the p2p handlers consume (`sync_status`, `p2p_stats`,
/// `peer_list`, `peer_connections`).
///
/// Separate from [`ChainFacts`] because the two have no overlap and no shared
/// lock domain: these read the network's board, link totals and peer lists,
/// and none of them touches the blockchain. `sync_status` needs both and
/// takes both, which makes the fact that it reads two unsynchronised
/// sources visible at its signature rather than buried in a handler.
///
/// The values are the board's **raw** fields; every elapsed time and rate
/// on the wire is derived from them in [`crate::methods`]. The node
/// supplies the one implementation, over `shekyl-p2p`'s `Network`
/// (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §2.1, "RPC facts").
pub trait P2pFacts: Send + Sync {
    fn net_stats(&self) -> Result<NetStats, FactsFault>;
    /// The live connections and the single instant they were read at.
    fn connections(&self) -> Result<ConnectionsSnapshot, FactsFault>;
    /// The peerlist, white entries then gray. `public_only` keeps the
    /// clearnet entries only. [`P2pRead::Offline`] for a daemon started
    /// offline.
    fn peer_list(&self, public_only: bool) -> Result<P2pRead<Vec<PeerEntry>>, FactsFault>;
    /// Whether P2P runs, from the daemon's configuration: read before a
    /// method that reads no peer list answers about peers or connections.
    fn p2p_state(&self) -> Result<P2pRead<()>, FactsFault>;

    /// The relay owner's per-successor stem tallies (`DAEMON_RELAY_PRIVACY.md`
    /// §55). The handler serializes the value. The body is that object, not
    /// a status envelope.
    ///
    /// The read answers [`FactsFault::NotReady`] before the node is up, and
    /// once the relay's task has stopped, which is the node stopping: the
    /// handle behind the read has been taken down, and the tallies are not
    /// read as empty. A node owns its network for its whole life, so in
    /// between the tallies are always there to read; an offline node's are
    /// empty.
    fn stem_tallies(&self) -> StemTalliesRead;
}

/// The relay's floor and stem tallies, asked of its task and awaited on the
/// caller's own task: no thread waits for the answer.
pub type StemTalliesRead = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<shekyl_rpc_types::wire::p2p::RelayStats, FactsFault>,
            > + Send,
    >,
>;

/// The dynamic base-fee estimate: three priced tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeEstimate {
    pub fees: [u64; 3],
}

/// Throttle counters and the core's start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetStats {
    /// Unix seconds.
    pub start_time: u64,
    pub total_packets_in: u64,
    pub total_bytes_in: u64,
    pub total_packets_out: u64,
    pub total_bytes_out: u64,
}
