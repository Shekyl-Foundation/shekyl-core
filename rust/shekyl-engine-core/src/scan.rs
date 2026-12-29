// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Typed scan-result event vocabulary consumed by
//! [`Engine::apply_scan_result`](crate::engine::Engine).
//!
//! `ScanResult` is the value the Phase 2a `Engine::refresh()`
//! pipeline produces from a scanner pass and that
//! `apply_scan_result` merges into [`shekyl_engine_state::WalletLedger`]
//! plus [`shekyl_engine_state::LedgerIndexes`] under the wallet's
//! `&mut self` borrow. The type lives in `shekyl-engine-core` (not
//! `shekyl-scanner`) because it is the *consumer contract* of the
//! merge, not a scanner internal — see
//! `docs/V3_WALLET_DECISION_LOG.md` (`ScanResult` type, 2026-04-25,
//! "Crate location" subsection) for the rationale.
//!
//! # Additive event vocabulary
//!
//! Every field of `ScanResult` represents an event the ledger
//! learned about during a scanner pass:
//!
//! - [`ScanResult::new_transfers`] — outputs identified as belonging
//!   to the wallet, with the block context needed to call
//!   [`shekyl_engine_state::LedgerIndexes::ingest_block`] via the
//!   scanner's [`shekyl_scanner::LedgerIndexesExt::process_scanned_outputs`].
//! - [`ScanResult::spent_key_images`] — key images whose preimage
//!   transfer the wallet already owns, observed in the scanned blocks'
//!   inputs. Drives
//!   [`shekyl_engine_state::LedgerIndexes::detect_spends`].
//! - [`ScanResult::reorg_rewind`] — when present, indicates the
//!   merge must drop wallet state at and above
//!   [`ReorgRewind::fork_height`] before applying any of the
//!   per-height events. Drives
//!   [`shekyl_engine_state::LedgerIndexes::handle_reorg`].
//! - [`ScanResult::bond_sightings`] — slots whose cached persona
//!   canonical id posted a bond in a scanned block. The merge adopts
//!   each into `StakingBlock::bonded_slots` and raises `p_slot`.
//!
//! Adding a new event class is a single-site change: extend the
//! type, extend the apply match, add the scanner emission. Compare
//! to wallet2's "scattered side effects" model where every scanning
//! site can mutate ledger state in arbitrary ways.
//!
//! # Why per-block hashes are recorded
//!
//! [`ScanResult::block_hashes`] carries one entry per height in
//! [`ScanResult::processed_height_range`], not just one per block
//! that produced events. The persisted ledger advances
//! `synced_height` *exactly once per scanned block* — even when the
//! block had zero events — so the merge needs the block hash for
//! every height. This is a small concession beyond the Decision Log
//! sketch's literal field list (which used "// ... typed event
//! vocabulary" as the placeholder for "everything else needed to
//! drive the merge"); the per-height hash record is what closes
//! the gap between event-vocabulary and the persisted-ledger advance
//! contract.
//!
//! # Secrets in `RecoveredWalletOutput`
//!
//! [`DetectedTransfer::output`] carries a
//! [`shekyl_scanner::RecoveredWalletOutput`] with PQC re-derivation
//! material (`ho`, `y`, `z`, `k_amount`, `combined_shared_secret`)
//! that the merge promotes into the persisted
//! [`shekyl_engine_state::TransferDetails`]. Those fields are
//! `Zeroizing<[u8; 32]>` and the wrapping `RecoveredWalletOutput`
//! is `ZeroizeOnDrop`, so dropping a `ScanResult` (whether applied
//! or discarded) wipes the secret material in place. `ScanResult`
//! itself does not derive `ZeroizeOnDrop` — `Range<BlockHeight>` is not
//! `Zeroize` — but composition handles the secret-wipe contract.

use std::ops::Range;

use shekyl_curve_tree::RawOutput;
use shekyl_scanner::RecoveredWalletOutput;
use shekyl_types::{BlockHash, BlockHeight, CurveTreeRoot};

/// One transaction's leaf inputs, decoded from a `ScannableBlock` and
/// owned (`Send + 'static`) so it can ride on [`ScanResult`] and cross the
/// [`CurveTreeActor`](crate::engine::curve_tree_actor) message boundary.
///
/// This is the owned mirror of [`shekyl_curve_tree::TxLeafInputs`], which
/// borrows (`leaf_entry_blob: Option<&[u8]>`, `outputs: &[RawOutput]`). The
/// producer materializes these vecs while the `ScannableBlock` is in hand
/// (CT-5a commit 3); the merge carries them to the actor, whose `IngestBlock`
/// handler re-borrows them into a [`shekyl_curve_tree::BlockLeaves`].
///
/// Public on-chain material only (output keys, commitments, the `0x07`
/// leaf-hash blob) — no secrets, so no zeroization contract (contrast
/// [`DetectedTransfer::output`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OwnedTxLeaves {
    /// Whether this is the block's coinbase (miner) transaction. Drives the
    /// per-target maturity offset in the daemon's drain order.
    pub is_miner: bool,
    /// The transaction's hash: the block's listed hash for a body, computed
    /// for the coinbase. The tree matches the outputs the wallet expects
    /// from transactions it built against this (`engine/ownership.rs`).
    pub tx_hash: shekyl_types::TxHash,
    /// The `tx_extra 0x07` curve-tree leaf-hash blob, if the tag is present.
    /// Carried verbatim; the client validates and slices it at ingest.
    pub leaf_entry_blob: Option<Vec<u8>>,
    /// The transaction's outputs in on-chain `vout` order.
    pub outputs: Vec<RawOutput>,
}

/// Typed value produced by a scanner pass and consumed by
/// [`Engine::apply_scan_result`](crate::engine::Engine).
///
/// Construct directly during refresh in Phase 2a; for tests and
/// examples, the field-by-field public construction is intentional
/// (no `new(...)` constructor) because every event class is
/// independently meaningful.
///
/// # Invariants checked at merge time
///
/// `apply_scan_result` rejects with
/// [`crate::engine::RefreshError::ConcurrentMutation`] when:
///
/// - [`Self::processed_height_range`]`.start` is not the ledger's next
///   scan height (block 0 when nothing is scanned), or
/// - [`Self::parent_hash`] does not agree with the wallet's stored
///   block hash at `start - 1` (must be `Some(h)` matching, except
///   when `start` is genesis, where it must be `None`).
///
/// See `docs/V3_WALLET_DECISION_LOG.md`
/// (`Engine::apply_scan_result invariants`, 2026-04-26) for the
/// rationale.
pub struct ScanResult {
    /// Half-open height range covered by this result. Empty ranges
    /// (`start == end`) are permitted and apply as a no-op.
    pub processed_height_range: Range<BlockHeight>,

    /// Block hash of `processed_height_range.start - 1`, or `None`
    /// when `start` is genesis, which has no parent. The merge checks this
    /// against the wallet's recorded chain at `start - 1`; a
    /// mismatch indicates the wallet's chain shifted under the
    /// scanner between snapshot and merge.
    pub parent_hash: Option<BlockHash>,

    /// Block hashes for every height in `processed_height_range`,
    /// ascending. Every height must appear exactly once. The merge
    /// drives [`shekyl_engine_state::LedgerIndexes::ingest_block`]
    /// per height, even when no events fired in that block, because
    /// the persisted ledger's `synced_height` advances per block.
    pub block_hashes: Vec<(BlockHeight, BlockHash)>,

    /// Outputs detected as belonging to the wallet. Each carries
    /// the block height it was found in; the merge groups them by
    /// height and feeds each group through
    /// [`shekyl_scanner::LedgerIndexesExt::process_scanned_outputs`].
    pub new_transfers: Vec<DetectedTransfer>,

    /// Key images observed in scanned blocks' inputs whose
    /// preimage outputs the wallet already owns. The merge groups
    /// them by height and feeds each group through
    /// [`shekyl_engine_state::LedgerIndexes::detect_spends`].
    pub spent_key_images: Vec<KeyImageObserved>,

    /// When `Some`, the merge must roll wallet state back to the
    /// fork height *before* applying any per-height events. Drives
    /// [`shekyl_engine_state::LedgerIndexes::handle_reorg`].
    pub reorg_rewind: Option<ReorgRewind>,

    /// Full per-block leaf set — *every* on-chain output, not just the
    /// wallet-owned ones in [`Self::new_transfers`] — keyed by height in
    /// `processed_height_range`, ascending. The curve tree contains every
    /// output, so the producer materializes all of them where the
    /// `ScannableBlock` is in hand and the merge drives
    /// `CurveTreeHandle::ingest` per height (CT-5 §3.2, R1-Q2).
    ///
    /// **Transit, not persisted state** — dropped after the merge (consistent
    /// with derive>hold). The materialization cost is `O(outputs-per-block)`,
    /// released per block (CT-5 §3.2 E4); it is bounded by the consensus
    /// block-size limit upstream (the producer's excessive-outputs pre-pass,
    /// X7), not by the daemon's blob length.
    ///
    /// **A1 frozen-contract** (CT-5 §3.2): the field shape is frozen here.
    /// CT-5a populates and carries it; the merge-driven ingest that consumes
    /// it lands in CT-5a commit 4.
    pub block_leaves: Vec<(BlockHeight, Vec<OwnedTxLeaves>)>,

    /// Per-block consensus header `curve_tree_root` (from pre-0's parser),
    /// keyed by height in `processed_height_range`, ascending. Consumed by the
    /// merge's ingest-time root verify (CT-5 §3.3, R1-Q6) and then discarded.
    ///
    /// **Transit, not persisted state.** **A1 frozen-contract** (CT-5 §3.2):
    /// CT-5a populates this field but does **not** yet consume it — the §3.3
    /// verify lands in CT-5b. This is a deliberate write-but-not-read transit
    /// field, not dead code; do not remove it (CT-5 §6 E6b note).
    pub block_curve_tree_roots: Vec<(BlockHeight, CurveTreeRoot)>,

    /// Bond-post sightings from the principal scan's **bond watch**
    /// (SA-R-6 from-seed reconstruction): slots whose cached persona
    /// canonical id was observed posting a bond in a scanned block, with
    /// the observation height. The merge adopts each sighted slot into
    /// `StakingBlock::bonded_slots`, records the first-sighting height,
    /// and raises the monotone `p_slot` cursor — positive evidence only,
    /// so the raise is sound on any coverage. Slot-resolved on purpose:
    /// no persona canonical id rides this channel.
    pub bond_sightings: Vec<BondSightingObserved>,
    /// The releases of this wallet's slots in the range, each with the
    /// transaction's outputs for the key owner to recognise under the
    /// slot's exit keys. Public chain data: the producer holds no exit
    /// key.
    pub exit_releases: Vec<ExitReleaseObserved>,
}

/// One release of one of this wallet's slots, sighted by its bond input
/// (`STAKING_SERVICE.md` `STS-F18`).
#[derive(Clone)]
pub struct ExitReleaseObserved {
    /// The slot the release's bond input names.
    pub(crate) slot: u32,
    /// The release's outputs, and where the transaction sits on the chain.
    pub(crate) candidates: crate::engine::key_actor::key_set::OutputCandidates,
}

// Which slot a transaction released is a row of the persona's history, as
// a bond sighting is: it prints nothing.
impl std::fmt::Debug for ExitReleaseObserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExitReleaseObserved(..)")
    }
}

/// A scanner-detected output: the recovered output material plus
/// the block height it was found in. The merge groups these by
/// height and feeds each group through the scanner's
/// `process_scanned_outputs` extension method to populate the
/// persisted [`shekyl_engine_state::TransferDetails`].
pub struct DetectedTransfer {
    /// Block height the output was found in. Must be a height
    /// present in the enclosing
    /// [`ScanResult::processed_height_range`].
    pub block_height: BlockHeight,

    /// Recovered output material. Holds PQC re-derivation values
    /// (`ho`, `y`, `z`, `k_amount`, `combined_shared_secret`) that
    /// the merge promotes into the persisted ledger's
    /// `TransferDetails`. `ZeroizeOnDrop` — secrets are wiped when
    /// the enclosing `ScanResult` is dropped.
    pub output: RecoveredWalletOutput,
}

/// A key image observed in a scanned block's input set. The merge
/// looks up the matching wallet-owned transfer and marks it spent
/// at `block_height`.
#[derive(Debug, Clone)]
pub struct KeyImageObserved {
    /// Block height the spend was observed in.
    pub block_height: BlockHeight,

    /// Per-input key image as it appears on-wire in
    /// `Input::ToKey { key_image, .. }` and
    /// `Input::StakeClaim { key_image, .. }`. Wrapped in
    /// [`shekyl_crypto_pq::key_image::KeyImage`] for type-system
    /// protection at consumer sites; the wire bytes are unchanged
    /// (`KeyImage` is `#[serde(transparent)]`).
    pub key_image: shekyl_crypto_pq::key_image::KeyImage,

    /// Canonical txid of the transaction the input appeared in — the
    /// WI-RPC-3 spend-quadruple leg (F-9). The producer holds the
    /// containing tx in loop scope at observation time (non-miner tx
    /// hashes ride `Block::transaction_hashes` positionally; the miner
    /// tx hashes on demand), and the merge writes it through
    /// [`shekyl_engine_state::LedgerIndexes::detect_spends`] into
    /// `TransferDetails::spending_tx_hash`.
    pub containing_tx_hash: shekyl_types::TxHash,
}

/// A reorg-rewind directive. When present in a [`ScanResult`], the
/// merge first drops wallet transfers and stored block hashes at and
/// above `fork_height`, then applies the rest of the result against
/// the rewound state. The scanner is responsible for choosing
/// `fork_height` such that block hashes diverged at-and-above and
/// agreed below. A `fork_height` of 0 is a rescan from genesis: the
/// scanner could not see where the chains part (the record ended at a
/// birthday anchor on a chain inside finality), so the merge drops every
/// scanned block and the result re-supplies the chain from block 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReorgRewind {
    /// Height at and above which the wallet's recorded chain
    /// diverged from the daemon's; the merge drops state at and
    /// above this height before applying the rest of the result.
    pub fork_height: BlockHeight,
}

impl ScanResult {
    /// An empty result covering the half-open range `start..start`
    /// — applies as a no-op but still passes the start-height
    /// invariant when `start` is the wallet's next scan height.
    ///
    /// Useful in tests and as the "nothing-changed" return shape
    /// from a scanner pass that found the wallet already at tip.
    pub fn empty_at(start: BlockHeight, parent_hash: Option<BlockHash>) -> Self {
        Self {
            processed_height_range: start..start,
            parent_hash,
            block_hashes: Vec::new(),
            new_transfers: Vec::new(),
            spent_key_images: Vec::new(),
            reorg_rewind: None,
            block_leaves: Vec::new(),
            block_curve_tree_roots: Vec::new(),
            bond_sightings: Vec::new(),
            exit_releases: Vec::new(),
        }
    }
}

/// One bond-post sighting from the principal scan's bond watch: the sighted
/// slot (already resolved from its cached persona canonical id at the
/// producer — the id itself never rides the channel) and the block height
/// the `Input::BondPost` was observed at.
///
/// `Debug` is redacted: a slot↔height pair is a row of `P`'s bond-post
/// history (the `BondPostRecord` discipline) — transit values must not leak
/// through a log or error `{:?}` path either.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BondSightingObserved {
    /// Block height the bond post was observed in. Must be a height in the
    /// enclosing [`ScanResult::processed_height_range`].
    pub block_height: BlockHeight,
    /// The persona slot whose cached canonical id matched.
    pub slot: u32,
    /// The hash of the release outputs the post registered
    /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D1), which the merge keeps on the
    /// sighting row and compares with the hash the seed gives the slot
    /// (`STAKING_SERVICE.md` STS-F26).
    pub exit_outputs: shekyl_types::ExitOutputsHash,
}

impl std::fmt::Debug for BondSightingObserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BondSightingObserved(<redacted persona-history>)")
    }
}
