// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Block and transaction scanning pipeline using hybrid PQC KEM.
//!
//! Scans `ScannableBlock`s for outputs belonging to the wallet's view pair,
//! using the Shekyl V3 two-component key derivation:
//!
//! 1. Parse `tx_extra` for PQC KEM ciphertext (tag 0x06)
//! 2. ML-KEM decap + FA-6 pre-filter tag compare (every output; rejects non-mine)
//! 3. X25519 ECDH + HKDF + recovery via `scan_output_recover_with_ml_kem_dk` on match
//! 4. Primary-account claim via recovered spend key `B' = O - ho*G - y*T`
//! 5. Key image computation via native Rust (no FFI)

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use shekyl_curve_io::CompressedPoint;
use shekyl_curve_primitives::Commitment;
use shekyl_types::{ArchivalLength, BlockHeight, Timelock, TxHash};
use shekyl_wire::{
    transaction::UNLOCK_TIME_BLOCK_SENTINEL, Block, BoundTx, Ct, Transaction, TxidParts,
};

use shekyl_crypto_pq::{
    claim_key::ClaimAnchor,
    kem::{HybridCiphertext, HYBRID_KEM_CT_LEN, ML_KEM_768_CT_LEN, X25519_KEM_CT_LEN},
    key_image::KeyImage,
    output::{compute_output_key_image, scan_output_recover_with_ml_kem_dk},
};
use shekyl_curve_generators::biased_hash_to_point;
use shekyl_engine_state::UnspendableReason;
use shekyl_units::AtomicUnits;
use subtle::ConstantTimeEq;

#[path = "leaf_publication.rs"]
mod leaf_publication;
pub use leaf_publication::LeafPublication;

use crate::multisig_scan::GroupScanned;
pub use crate::multisig_scan::MultisigMemberScan;
use crate::{extra::Extra, output::*, GuaranteedViewPair, ViewPair};

/// Maximum number of outputs a single transaction may carry under
/// Shekyl V3 consensus, mirroring the FCMP++ Bulletproofs+ commitment
/// cap.
///
/// # Defense-in-depth posture
///
/// The scanner enforces this bound at
/// `InternalScanner::scan_transaction_with_cancel` entry — *before*
/// any per-output decap or key-image derivation runs —
/// so that an adversarial daemon delivering oversized transactions
/// cannot inflate the wallet's per-tx scan-time budget. Consensus
/// validation will eventually reject any such transaction, but the
/// scanner does not depend on that timing: it bounds its own per-tx
/// loop independently. The check is O(1) (single integer compare) and
/// converts the §3.1 sub-block lock-latency reasoning from "unbounded
/// per-tx work under adversarial daemon block crafting" to "bounded
/// per-tx work with N ≤ [`MAX_OUTPUTS`] by construction", which is
/// what the F11-S audit-trail measurement in PR 4 §5.4.9 binds
/// against. See `docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md` §3.1
/// and the C4 F11-S measurement commit-body for the full rationale.
///
/// # Cross-references
///
/// Three mirror sites name the same `16` constant in the workspace.
/// The canonical source of truth is
/// [`shekyl_curve_generators::MAX_BULLETPROOF_COMMITMENTS`] — the value the
/// Bulletproofs+ CRS is generated against; loosening it without
/// regenerating generators would break verification. The other
/// mirrors are:
///
/// - `shekyl_tx_builder::MAX_OUTPUTS` — builder-side prover cap (a
///   transaction signer cannot construct a tx with more outputs than
///   the BP+ CRS supports). Not an intra-doc link because
///   `shekyl-scanner` does not depend on `shekyl-tx-builder`.
/// - This constant — scanner-side defense-in-depth gate.
///
/// The single-direction `const_assert!` below couples this constant
/// to the canonical bound; a future bump of
/// `MAX_BULLETPROOF_COMMITMENTS` will fire a build error here until
/// the scanner gate is intentionally re-decided.
pub const MAX_OUTPUTS: usize = 16;

// Single-direction enforcement against the canonical source of truth.
// `shekyl_curve_generators::MAX_BULLETPROOF_COMMITMENTS` is the
// Bulletproofs+ CRS size; the scanner gate must agree by construction.
// `shekyl-tx-builder` carries its own assertion against the same
// canonical, so a future loosening of the canonical bound fires CI in
// every mirror crate independently rather than triangulating through
// any single crate.
const _: () = assert!(
    MAX_OUTPUTS == shekyl_curve_generators::MAX_BULLETPROOF_COMMITMENTS,
    "shekyl-scanner MAX_OUTPUTS must match shekyl_curve_generators::MAX_BULLETPROOF_COMMITMENTS (Bulletproofs+ CRS size)",
);

// Pin the belt-and-suspenders gate to the *primary* bound. The wire reader
// (`shekyl_wire::Transaction::read`) rejects `n_outputs > MAX_OUTPUTS` at parse,
// and `validate_context_free_pruned` re-checks it at ingestion — those are the
// authoritative gates on the live (wire-sourced) path. This scanner gate is the
// library's input-boundary self-protection for callers that hand it an in-memory
// `Transaction` the wire reader never saw (the type system does not yet prove
// wire provenance). Asserting equality with the wire constant keeps the secondary
// gate from silently drifting below the primary one. `shekyl-wire` cannot mirror
// the curve-generators assertion itself (it deps the crate only as a dev-dep), so
// the scanner — which deps both — is where wire ↔ CRS-size agreement is pinned.
const _: () = assert!(
    MAX_OUTPUTS == shekyl_wire::transaction::MAX_OUTPUTS,
    "shekyl-scanner MAX_OUTPUTS must match shekyl_wire::transaction::MAX_OUTPUTS (the parse-time primary bound)",
);

/// A block paired with its wallet-scannable transaction set and the global
/// output index of its first output.
///
/// The spec-faithful successor to the vendored `shekyl_rpc_client::ScannableBlock`
/// (`docs/design/SHEKYL_OXIDE_UNVENDOR.md` step 4): it carries `shekyl-wire`
/// block/transaction types, which parse the coinbase `Ct::Null` committed base
/// (`enc_amounts`/`enc_labels`/`outPk`, GENESIS_TX_WIRE_FORMAT.md §9.7)
/// correctly. The vendored reader returned no base for a `Null` coinbase and
/// mis-aligned on a live block — the `RpcError::InvalidNode("invalid block")`
/// this migration closes.
///
/// `first_output_index` replaces the vendored
/// `output_index_for_first_ringct_output` (`docs/FOLLOWUPS.md`): every genesis
/// output is confidential (FCMP++ from genesis), so the "ringct" qualifier
/// named a distinction that no longer exists. It is the global (chain-wide)
/// index of the block's first output — the miner transaction's output 0 —
/// sourced from the daemon's `get_o_indexes`, or `None` when the daemon has
/// not yet indexed the block's outputs (the scanner then recovers nothing).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScannableBlock {
    /// The block: header, inline miner (coinbase) transaction, and the
    /// non-miner transaction hashes.
    pub block: Block,
    /// The block's non-miner transactions, in block order, each bound to
    /// its txid ([`BoundTx`]: the body was fetched as a skeleton and its
    /// identity recomputed from the bytes and the served operands, `SB-Q2`).
    /// Paired positionally with `block.transaction_hashes`; the scanner
    /// enforces the length match.
    pub transactions: Vec<BoundTx>,
    /// Global index of the block's first output, or `None` if unindexed.
    pub first_output_index: Option<u64>,
    /// The chain's cumulative archival length through this block, as the
    /// daemon reported it (`archival_cumulative`, RPC 4.8; `WSS-Q16`). The
    /// block's identity does not bind it: a consumer that relies on it
    /// checks it against the running total it already holds plus
    /// [`Self::archival_increment`], which every transaction's txid binds.
    pub archival_cumulative: ArchivalLength,
}

impl ScannableBlock {
    /// This block's archival length, as the chain folds it
    /// (`shekyl-chain-store` `connect.rs`): the coinbase's, measured on its
    /// whole body (zero), then each listed transaction's, bound through its
    /// txid ([`BoundTx::parts`]). `None` on overflow.
    #[must_use]
    pub fn archival_increment(&self) -> Option<ArchivalLength> {
        self.transactions.iter().try_fold(
            self.block.miner_transaction.txid_parts().archival_len,
            |sum, tx| sum.checked_add(tx.parts().archival_len),
        )
    }

    /// Each listed transaction with the cumulative archival length before
    /// it, in the order the chain folds them, given `before`, the total
    /// through the previous block. The coinbase comes first in the fold and
    /// carries no archival good, so it is counted and not listed. A
    /// transaction is in shard `k` iff `shard_of(cum_before) == k` and it
    /// carries archival good (`SHT-Q2`; `shekyl-chain-store`
    /// `shard_reads.rs`). `None` on overflow.
    #[must_use]
    pub fn archival_placements(
        &self,
        before: ArchivalLength,
    ) -> Option<Vec<(ArchivalLength, TxidParts)>> {
        let mut cum = before.checked_add(self.block.miner_transaction.txid_parts().archival_len)?;
        let mut placed = Vec::with_capacity(self.transactions.len());
        for tx in &self.transactions {
            let parts = tx.parts();
            placed.push((cum, parts));
            cum = cum.checked_add(parts.archival_len)?;
        }
        Some(placed)
    }

    /// The block's transactions in block order, the coinbase first, each
    /// with the chain-wide index of its first output: one scan step each
    /// ([`Scanner::scan_transaction_with_cancel`]). A block the daemon has
    /// not indexed yields none, as its scan recovers nothing.
    ///
    /// # Errors
    ///
    /// [`ScanError::InvalidScannableBlock`] when the listed transactions do
    /// not match the block's hashes, or the outputs' index passes `u64`;
    /// [`ScanError::UnsupportedProtocol`] for a block version below 1.
    pub fn into_transactions(self) -> Result<Vec<TxToScan>, ScanError> {
        // The archival total is the P-scan's, not the output scan's.
        let Self {
            block,
            transactions,
            first_output_index,
            archival_cumulative: _,
        } = self;
        if block.transaction_hashes.len() != transactions.len() {
            Err(ScanError::InvalidScannableBlock(
                "scanning a ScannableBlock with more/less transactions than it should have",
            ))?;
        }
        let Some(mut first_output_index) = first_output_index else {
            return Ok(vec![]);
        };
        if block.header.major_version < 1 {
            Err(ScanError::UnsupportedProtocol(block.header.major_version))?;
        }
        // The miner (coinbase) transaction is embedded inline in the
        // `shekyl-wire` block and is already a `Transaction`; it scans first,
        // paired with its hash, then the listed ones in block order.
        let mut txs = Vec::with_capacity(transactions.len() + 1);
        let coinbase = (block.miner_transaction.hash(), block.miner_transaction);
        let listed = block
            .transaction_hashes
            .into_iter()
            .zip(transactions)
            .map(|(hash, tx)| (hash, tx.into_tx()));
        for (hash, tx) in core::iter::once(coinbase).chain(listed) {
            // Every `shekyl-wire` transaction is v3 with a confidential
            // output set, so each advances the index by its output count.
            // `checked_add`: a hostile daemon could serve a block whose
            // cumulative output count overflows `u64`, which would corrupt
            // every later `index_on_blockchain`.
            let outputs = u64::try_from(tx.prefix.outputs.len()).map_err(|_| {
                ScanError::InvalidScannableBlock("an output count isn't representable as a u64")
            })?;
            let next = first_output_index.checked_add(outputs);
            txs.push(TxToScan {
                first_output_index,
                hash,
                tx,
            });
            first_output_index = next.ok_or(ScanError::InvalidScannableBlock(
                "cumulative output index isn't representable as a u64",
            ))?;
        }
        Ok(txs)
    }
}

/// One transaction of a block, with the chain-wide index of its first
/// output: one step of a block's scan ([`ScannableBlock::into_transactions`]).
/// Public chain data; at most [`MAX_OUTPUTS`] outputs are read from it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxToScan {
    first_output_index: u64,
    hash: TxHash,
    tx: Transaction,
}

/// Split a `shekyl-wire` `enc_amount` / `enc_label` (`[u8; 9]` = an 8-byte
/// value followed by a 1-byte HKDF integrity tag, GENESIS_TX_WIRE_FORMAT.md
/// §9.7) into the `(value, tag)` pair the KEM recovery path consumes. The
/// wire crate stores the array raw for round-trip fidelity; the wallet splits
/// it into the typed scan inputs at the consumption boundary.
fn split_enc9(bytes: &[u8; 9]) -> ([u8; 8], u8) {
    let mut value = [0u8; 8];
    value.copy_from_slice(&bytes[..8]);
    (value, bytes[8])
}

/// Interpret a transaction's raw `unlock_time` varint
/// (`shekyl_wire::TxPrefix::unlock_time`) as the wallet-domain [`Timelock`].
///
/// Shekyl is **block-height-only**: `0` is no timelock and a value below
/// [`UNLOCK_TIME_BLOCK_SENTINEL`] is a block height. The CryptoNote/Monero
/// *timestamp* form (`>= UNLOCK_TIME_BLOCK_SENTINEL`) is a deleted inheritance
/// — a "creation cut" per `GENESIS_TX_WIRE_FORMAT.md` §9 — that consensus
/// rejects (`shekyl_wire::Transaction::validate`), so it can never appear on
/// canonical chain data. [`InternalScanner::scan_transaction_with_cancel`]
/// already skips any tx whose `unlock_time` is in the timestamp form before
/// this lifter runs, so the final arm is unreachable on the scan path; it is
/// mapped to [`Timelock::None`]. `Timelock` is block-height-only — the CryptoNote
/// `Time` variant was removed in the un-vendor dissolve — so the timestamp form is
/// not representable and can never be materialized from chain bytes regardless of
/// caller.
///
/// `shekyl-wire` owns the wire-format sentinel and keeps the raw varint; the
/// scanner binds to that constant (so scanner ↔ wire unlock-time semantics
/// cannot drift) and lifts the varint into the typed [`Timelock`] — a wallet
/// concern, not a wire concern.
///
/// This is the **canonical** raw-`u64` → [`Timelock`] lift for the wallet: the scan
/// path uses it, and so does `WalletOutput` metadata deserialization
/// ([`crate::output`]). Both go through here precisely so the block-height-only
/// invariant (the timestamp form is never materialized as a `Block`) is enforced in
/// one consensus-aware place rather than re-decided at each call site.
pub(crate) fn timelock_from_unlock_time(raw: u64) -> Timelock {
    if raw == 0 {
        Timelock::None
    } else if raw < UNLOCK_TIME_BLOCK_SENTINEL {
        Timelock::Block(BlockHeight::from_raw(raw))
    } else {
        // Timestamp form: deleted Monero-legacy Shekyl does not honor. The scan
        // path gates this out per-tx (see the function doc), so this is unreachable
        // on canonical data; `None` keeps the lifter total. `Timelock` is now
        // block-height-only (no `Time` variant), so the timestamp form cannot be
        // materialized regardless of caller — this arm is belt-and-suspenders.
        Timelock::None
    }
}

/// A recovered output: the wallet output, its key image and amount.
///
/// It keeps none of the HKDF-derived secrets (ho, y, z, k_amount) or the
/// combined shared secret: signing re-derives them inside the key owner
/// from the output's ciphertext, so the scan drops them when it has made
/// the key image. Implements `ZeroizeOnDrop` for the label plaintext and
/// the wallet output.
///
/// In addition to the secret residue, the struct preserves the **public
/// on-chain residue** of the output (per
/// `docs/design/STAGE_1_PR_3_M3B_PREFLIGHT.md` §3): the per-output
/// hybrid ciphertext, view tag, encrypted amount, and amount tag. The
/// engine's merge keeps the ciphertext on the output's row, for signing. These
/// fields are **non-secret** (structurally public on-chain data) and
/// skip wipe via `#[zeroize(skip)]`, matching the `key_image` /
/// `amount` discipline. They are scoped `pub(crate)` so the scanner
/// can produce them, while the orchestrator reads them via the
/// dedicated accessors below.
#[derive(ZeroizeOnDrop)]
pub struct RecoveredWalletOutput {
    pub(crate) base: WalletOutput,
    /// Per-output key image. Public on-chain double-spend identifier;
    /// see [`KeyImage`]'s doc-comment — public derivative of a secret,
    /// the secret is the wipe-on-drop concern (the typed wrapper does
    /// **not** impl [`Zeroize`] for that reason). `#[zeroize(skip)]`
    /// matches the `amount` field's pattern: structurally non-secret
    /// values that survive `Drop`'s wipe pass.
    #[zeroize(skip)]
    pub(crate) key_image: KeyImage,
    /// Recovered amount from KEM decryption.
    #[zeroize(skip)]
    pub(crate) amount: AtomicUnits,
    /// Per-output hybrid ciphertext (X25519 || ML-KEM-768). Public
    /// on-chain residue. The engine post-pass re-decapsulates against
    /// it to produce the deterministic `OutputHandle`.
    #[zeroize(skip)]
    pub(crate) source_ciphertext: HybridCiphertext,
    /// One-byte view tag carried in the on-chain output. Public.
    #[zeroize(skip)]
    pub(crate) view_tag: u8,
    /// Encrypted amount bytes from `CtBase::enc_amounts`.
    /// Public on-chain residue.
    #[zeroize(skip)]
    pub(crate) enc_amount: [u8; 8],
    /// One-byte amount tag carried alongside `enc_amount`. Public.
    #[zeroize(skip)]
    pub(crate) amount_tag: u8,
    /// Decrypted label plaintext (sentinel or cooperative `REQUEST` tag).
    pub(crate) label_plaintext: [u8; 8],
    /// How the published `0x07` entry stands against this key set's
    /// derivation. Public classification, not secret. [`Self::unspendable`]
    /// and [`Self::record_differs`] are the one policy of this fact, so they
    /// cannot disagree with it.
    #[zeroize(skip)]
    pub(crate) leaf: LeafPublication,
}

impl Zeroize for RecoveredWalletOutput {
    fn zeroize(&mut self) {
        self.base.zeroize();
        self.label_plaintext.zeroize();
        // `self.key_image`, `self.amount`, `self.source_ciphertext`,
        // `self.view_tag`, `self.enc_amount`, `self.amount_tag` are
        // public on-chain data, not secret — they deliberately skip
        // wipe per the field-level `#[zeroize(skip)]` discipline above.
    }
}

impl RecoveredWalletOutput {
    pub fn wallet_output(&self) -> &WalletOutput {
        &self.base
    }
    /// How the published `0x07` entry stands against the derivation.
    pub fn leaf(&self) -> LeafPublication {
        self.leaf
    }
    /// Why the output can never be spent, when it cannot
    /// ([`LeafPublication::unspendable`]).
    pub fn unspendable(&self) -> Option<UnspendableReason> {
        self.leaf.unspendable()
    }
    /// Whether the output is owned with a record that is not this key
    /// set's, and so marked to be moved ([`LeafPublication::record_differs`]).
    pub fn record_differs(&self) -> bool {
        self.leaf.record_differs()
    }
    pub fn key_image(&self) -> &KeyImage {
        &self.key_image
    }
    pub fn amount(&self) -> AtomicUnits {
        self.amount
    }
    /// The public on-chain hybrid ciphertext (X25519 || ML-KEM-768)
    /// preserved from scan time. The engine post-pass in
    /// `shekyl-engine-core::engine::merge` writes it on the output's row,
    /// where signing re-decapsulates it inside the key owner.
    pub fn source_ciphertext(&self) -> &HybridCiphertext {
        &self.source_ciphertext
    }
    /// One-byte view tag carried in the on-chain output.
    pub fn view_tag(&self) -> u8 {
        self.view_tag
    }
    /// Encrypted amount bytes from `CtBase::enc_amounts`.
    pub fn enc_amount(&self) -> &[u8; 8] {
        &self.enc_amount
    }
    /// One-byte amount tag carried alongside `enc_amount`.
    pub fn amount_tag(&self) -> u8 {
        self.amount_tag
    }

    /// Decrypted 8-byte label plaintext from scan (FA-8 attribution).
    pub fn label_plaintext(&self) -> &[u8; 8] {
        &self.label_plaintext
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn new_for_test(base: WalletOutput, amount: u64) -> Self {
        Self {
            base,
            key_image: KeyImage::from_canonical_bytes([0u8; 32]),
            amount: AtomicUnits::from_raw(amount),
            // Synthetic test fixtures don't exercise the engine
            // post-pass: residue is carried through `RecoveredWalletOutput`
            // → `DetectedTransfer` → `ScanResult` for the post-pass
            // (`engine::merge::populate_engine_handle_fields`) to
            // populate `td.source_ciphertext` and derive
            // `td.output_handle`, but the in-tree tests that
            // construct `RecoveredWalletOutput` via `new_for_test`
            // assert on accumulator/balance behaviour, not on these
            // residue fields. Empty defaults are fine; future tests
            // that DO assert on the engine post-pass should populate
            // real ciphertext bytes so the derived `output_handle`
            // is meaningful.
            source_ciphertext: HybridCiphertext {
                x25519: [0u8; 32],
                ml_kem: Vec::new(),
            },
            view_tag: 0,
            enc_amount: [0u8; 8],
            amount_tag: 0,
            label_plaintext: shekyl_crypto_pq::label::sentinel_plaintext(),
            leaf: LeafPublication::Matches,
        }
    }
}

/// A collection of recovered outputs from a block scan.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Timelocked(pub(crate) Vec<RecoveredWalletOutput>);

impl Timelocked {
    /// Create a Timelocked collection from a vector of outputs.
    pub fn from_vec(outputs: Vec<RecoveredWalletOutput>) -> Self {
        Self(outputs)
    }

    /// Consume the wrapper and return all outputs.
    #[must_use]
    pub fn into_inner(mut self) -> Vec<RecoveredWalletOutput> {
        let mut res = vec![];
        core::mem::swap(&mut self.0, &mut res);
        res
    }

    /// The number of outputs in this collection.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether this collection is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Errors when scanning a block.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
pub enum ScanError {
    /// The block was for an unsupported protocol version.
    #[error("unsupported protocol version ({0})")]
    UnsupportedProtocol(u8),
    /// The ScannableBlock was invalid.
    #[error("invalid scannable block ({0})")]
    InvalidScannableBlock(&'static str),
    /// A scan that was not given a cancel token stopped before it finished.
    /// The token-less entry points pass a closure that never cancels, so
    /// this is a fault of the scanner, and the caller must not treat it as
    /// an empty result.
    #[error("a transaction scan that cannot be cancelled stopped early")]
    StoppedEarly,
}

/// Outcome of [`Scanner::scan_with_cancel`] /
/// [`GuaranteedScanner::scan_with_cancel`].
///
/// Pairs the wallet's per-output safe-point granularity from
/// `docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md` §5.4.9 F11-S (the
/// per-output cancellation check fires between consecutive
/// `scan_output_recover` iterations within each per-tx loop, at a
/// §7.X C4 safe point) with the scanner's existing
/// `Result<Timelocked, ScanError>` shape, in a single outcome type
/// that preserves the §5.4.7 R7 atomicity-under-cancellation pin:
/// cancellation observed mid-block returns [`ScanOutcome::Cancelled`]
/// and discards every recovered output collected so far for the
/// block. No partial [`Timelocked`] is ever returned.
///
/// # Safe-point semantics (binding)
///
/// The cancellation closure is invoked at the **top of each
/// per-output iteration** inside
/// `scan_transaction_with_cancel`'s per-output loop — AFTER the
/// prior iteration's `Zeroizing<…>`-wrapped
/// per-output material has dropped at scope exit, BEFORE this
/// iteration's first secret derivation (`scan_output_recover`)
/// begins. Mid-iteration firing is FORBIDDEN by the §3.1 / §2.3
/// cancellation-checkpoint contract; the safe-point semantics
/// depend on the iteration boundary being the drop window.
///
/// # `ScanError` distinction
///
/// [`ScanError`] continues to surface scanner-detected invariant
/// violations (unsupported protocol, malformed scannable block).
/// Cancellation is a caller-driven signal, not a scanner error;
/// it lives on this enum so callers can distinguish "the scanner
/// rejected the input" from "the scanner stopped on the caller's
/// request" without coercing one into the other.
pub enum ScanOutcome {
    /// The block was scanned to completion. The wrapped
    /// [`Timelocked`] is the same value [`Scanner::scan`] /
    /// [`GuaranteedScanner::scan`] would have returned for the
    /// same input.
    Completed(Timelocked),

    /// The caller's `is_cancelled` closure returned `true`
    /// between two per-output decap iterations, at the
    /// §5.4.9 F11-S safe-point semantics. The block's partial
    /// scan state is discarded; no [`Timelocked`] is surfaced.
    /// The caller (the engine producer) returns
    /// `RefreshError::Cancelled` at the next call boundary per
    /// the §5.4.7 R7 atomicity-under-cancellation contract.
    Cancelled,
}

// Manual `Debug` impl: [`Timelocked`] wraps
// [`RecoveredWalletOutput`], which carries the label plaintext and intentionally does NOT derive `Debug`.
// `ScanOutcome` is observability-relevant (matched in tests and
// in producer-side coherence checks), so we surface the variant
// discriminant + the recovered-output count without surfacing
// any secret residue.
impl std::fmt::Debug for ScanOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Completed(t) => f
                .debug_struct("ScanOutcome::Completed")
                .field("recovered_count", &t.len())
                .finish(),
            Self::Cancelled => f.write_str("ScanOutcome::Cancelled"),
        }
    }
}

/// The scanner's keys, as a receive step reads them.
pub(crate) struct ScanKeys<'a> {
    pub(crate) pair: &'a ViewPair,
    pub(crate) spend_secret: &'a [u8; 32],
    pub(crate) primary_spend_compressed: &'a CompressedPoint,
}

/// One output's fields, read once by the shared scan steps (the gates, the
/// CT base, the `0x06` ciphertext) and handed to the receive step.
pub(crate) struct OutputFields<'a> {
    pub(crate) tx_hash: TxHash,
    pub(crate) unlock_time: u64,
    pub(crate) extra: &'a Extra,
    pub(crate) payment_id: Option<crate::extra::PaymentId>,
    pub(crate) o: usize,
    pub(crate) first_output_index: u64,
    pub(crate) output_key_point: curve25519_dalek::EdwardsPoint,
    pub(crate) output_key_bytes: [u8; 32],
    pub(crate) view_tag: u8,
    pub(crate) enc_amount: [u8; 8],
    pub(crate) amount_tag: u8,
    pub(crate) enc_label: [u8; 8],
    pub(crate) label_tag: u8,
    pub(crate) commitment: CompressedPoint,
    pub(crate) ct_x25519: &'a [u8; X25519_KEM_CT_LEN],
    pub(crate) ct_ml_kem: &'a [u8],
}

impl OutputFields<'_> {
    /// The output's chain-wide index.
    pub(crate) fn global_index(&self) -> Result<u64, ScanError> {
        self.first_output_index
            .checked_add(self.o as u64)
            .ok_or(ScanError::InvalidScannableBlock(
                "transaction's output's index isn't representable as a u64",
            ))
    }
}

/// What a scanner makes of an output its shared steps have read. Solo and
/// multisig really do differ: a solo leaf commits to that output's own key,
/// and a group leaf commits to the committed form; a solo wallet keeps a
/// transfer, a group wallet a group record. The kind is the scanner's type
/// ([`Scanner`] or [`GroupScanner`]), so neither yields the other's.
pub(crate) trait Receive: Clone + Zeroize {
    /// What the step yields for an output that is the wallet's.
    type Item;

    /// The step for one output; `None` when the output is not the wallet's.
    fn receive(
        &self,
        keys: &ScanKeys<'_>,
        fields: &OutputFields<'_>,
    ) -> Result<Option<Self::Item>, ScanError>;
}

/// A solo wallet's receive step: recover the output, check it is the
/// wallet's, check its leaf, compute its key image. `anchor` is the key
/// set's claim anchor: the record a sender wrote for this wallet binds it
/// (`shekyl/pqc-leaf-record-v2`), so the entry the scan derives is over it.
#[derive(Clone, Zeroize)]
pub(crate) struct SoloReceive {
    /// Public, so not wiped.
    #[zeroize(skip)]
    anchor: ClaimAnchor,
}

impl Receive for SoloReceive {
    type Item = RecoveredWalletOutput;

    fn receive(
        &self,
        keys: &ScanKeys<'_>,
        fields: &OutputFields<'_>,
    ) -> Result<Option<RecoveredWalletOutput>, ScanError> {
        let OutputFields {
            tx_hash,
            extra,
            payment_id,
            o,
            output_key_point,
            output_key_bytes,
            view_tag: view_tag_on_chain,
            enc_amount,
            amount_tag: amount_tag_on_chain,
            enc_label,
            label_tag: label_tag_on_chain,
            commitment,
            ct_x25519,
            ct_ml_kem,
            ..
        } = *fields;
        let Ok(recovered) = scan_output_recover_with_ml_kem_dk(
            keys.pair.x25519_sk(),
            keys.pair.parsed_ml_kem_dk(),
            ct_x25519,
            ct_ml_kem,
            &output_key_bytes,
            &commitment.0,
            &enc_amount,
            amount_tag_on_chain,
            &enc_label,
            label_tag_on_chain,
            view_tag_on_chain,
            o as u64,
        ) else {
            return Ok(None);
        };

        // --- Primary-account claim via recovered spend key B' ---
        // Constant-time compare: `recovered_spend_key` is derived from secret
        // scan material, so a variable-time `!=` would leak, via per-byte
        // timing, whether this output is ours. The result branch ("is it ours")
        // is the inherent ownership decision; what must not leak is *where* the
        // bytes first differ. (SP-1a, `ARCHIVAL_BOND_2D1_PSCAN_PLAN.md` §6 —
        // the cheap, correct-regardless half of the DQ1 third option. The
        // dominant pre-filter early-exit channel is addressed separately, by
        // the deferred no-early-exit extractor behind the SP-1a seam.)
        let recovered_b_compressed: CompressedPoint =
            CompressedPoint(recovered.recovered_spend_key);
        let is_ours: bool = recovered_b_compressed
            .0
            .as_slice()
            .ct_eq(keys.primary_spend_compressed.0.as_slice())
            .into();
        if !is_ours {
            return Ok(None);
        }

        // PL-D3 §6.2: the sender published `CM ‖ record` for this output.
        // The publication is the fact ([`LeafPublication`]). Its policy
        // (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5), applied where the row is
        // built, keeps an entry with another point unspendable and marks
        // one with another record to be moved.
        let derived_entry = recovered.leaf_entry(&self.anchor).to_bytes();
        let leaf = LeafPublication::of(&derived_entry, extra.pqc_leaf_entry(o));

        let amount = recovered.amount;
        // The point and the amount; the mask is not kept: a spend derives
        // it again from the output's secrets in the key owner.
        let commitment = shekyl_engine_state::OutputCommitment::of(&Commitment::new(
            curve25519_dalek::Scalar::from_canonical_bytes(recovered.z)
                .expect("z from wide_reduce is always canonical"),
            amount,
        ));

        // --- Key image: KI = x * Hp(O) where x = ho + b ---
        // `Hp` is the *biased* hash-to-point — the canonical FCMP++ key-image
        // generator (`shekyl_fcmp::tree::key_image_generator`, the leaf `I`
        // the proof and daemon bind to). The non-biased `hash_to_point` would
        // produce a key image the SAL linkability check rejects (`ed_ok=false`).
        let hp_of_o = biased_hash_to_point(output_key_bytes);
        let hp_bytes = hp_of_o.compress().to_bytes();

        let ki_result = compute_output_key_image(
            &recovered.combined_ss,
            o as u64,
            keys.spend_secret,
            &hp_bytes,
        );
        let key_image = match ki_result {
            Ok(r) => r.key_image,
            Err(_) => return Ok(None),
        };

        // V3 does not use encrypted payment IDs. Pass through as-is.
        let decrypted_payment_id = payment_id;

        let global_index = fields.global_index()?;

        let base_output = WalletOutput {
            absolute_id: AbsoluteId {
                transaction: tx_hash,
                index_in_transaction: o as u64,
            },
            relative_id: RelativeId {
                index_on_blockchain: global_index,
            },
            data: OutputData {
                key: output_key_point,
                commitment,
            },
            metadata: Metadata {
                additional_timelock: timelock_from_unlock_time(fields.unlock_time),
                payment_id: decrypted_payment_id,
                arbitrary_data: extra.arbitrary_data(),
            },
        };

        Ok(Some(RecoveredWalletOutput {
            base: base_output,
            key_image,
            // Edge: `recovered.amount` is the raw `u64` recovered from KEM
            // decryption (also fed to the fork `Commitment::new` above,
            // which stays `u64`). Wrap as it enters the wallet domain.
            amount: AtomicUnits::from_raw(amount),
            source_ciphertext: HybridCiphertext {
                x25519: *ct_x25519,
                ml_kem: ct_ml_kem.to_vec(),
            },
            view_tag: view_tag_on_chain,
            enc_amount,
            amount_tag: amount_tag_on_chain,
            label_plaintext: recovered.label_plaintext,
            leaf,
        }))
    }
}

#[derive(Clone)]
struct InternalScanner<R: Receive> {
    pair: ViewPair,
    spend_secret: Zeroizing<[u8; 32]>,
    primary_spend_compressed: CompressedPoint,
    receive: R,
}

/// One transaction's scan, inside the crate.
enum TxScan<T> {
    Completed(Vec<T>),
    Cancelled,
}

// The items carry per-output secrets and print nothing: the variant and the
// count, as `ScanOutcome`'s `Debug` does.
impl<T> std::fmt::Debug for TxScan<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Completed(items) => f
                .debug_struct("TxScan::Completed")
                .field("count", &items.len())
                .finish(),
            Self::Cancelled => f.write_str("TxScan::Cancelled"),
        }
    }
}

impl<R: Receive> Zeroize for InternalScanner<R> {
    fn zeroize(&mut self) {
        self.pair.zeroize();
        self.spend_secret.zeroize();
        self.primary_spend_compressed.zeroize();
        self.receive.zeroize();
    }
}
impl<R: Receive> Drop for InternalScanner<R> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl<R: Receive> ZeroizeOnDrop for InternalScanner<R> {}

impl<R: Receive> InternalScanner<R> {
    fn new(pair: ViewPair, spend_secret: Zeroizing<[u8; 32]>, receive: R) -> Self {
        Self {
            primary_spend_compressed: pair.spend().compress().into(),
            pair,
            spend_secret,
            receive,
        }
    }

    fn keys(&self) -> ScanKeys<'_> {
        ScanKeys {
            pair: &self.pair,
            spend_secret: &self.spend_secret,
            primary_spend_compressed: &self.primary_spend_compressed,
        }
    }

    fn scan_transaction_with_cancel(
        &self,
        first_output_index: u64,
        tx_hash: TxHash,
        tx: &Transaction,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<TxScan<R::Item>, ScanError> {
        // Defense-in-depth size gate (PR 4 §3.1 / F11-S substrate). The
        // wallet's trust model treats the daemon as adversarial; a
        // hostile daemon could (pre-consensus rejection) deliver
        // transactions whose output count exceeds the FCMP++
        // Bulletproofs+ CRS size and inflate the per-tx scan budget
        // arbitrarily.
        //
        // The *primary* bound is now enforced upstream of the scanner:
        // `shekyl_wire::Transaction::read` rejects `n_outputs > MAX_OUTPUTS`
        // at parse, and `validate_context_free_pruned` re-checks it at
        // ingestion (`block_fetch`), so no wire-sourced tx reaching the live
        // refresh path can exceed the bound. This gate is retained — not
        // retired — as the scanner's own input-boundary self-protection: the
        // scan API accepts an in-memory `Transaction` (see the unit tests, and
        // any future cache-replay caller) that the wire reader never parsed,
        // and the type system does not yet prove wire provenance. `MAX_OUTPUTS`
        // is pinned to that primary bound by the `const _` assertions above, so
        // the secondary gate cannot silently drift below the parse-time one.
        // (True retirement is gated on newtyping the scanner input at the parse
        // edge — minting a `ParsedTransaction` only via `Transaction::read`, so an
        // unbounded-output tx is unrepresentable at the scanner boundary — the
        // rule-21 reopen recorded under the block-height-only `unlock_time` entry
        // in docs/FOLLOWUPS.md.)
        //
        // Skip-and-log shape: an oversized transaction is silently
        // skipped (returns the empty `Timelocked`) and a `WARN` event
        // fires for observability. Engine-side diagnostic emission
        // (`RefreshDiagnostic::DaemonMalformed { kind: ExcessiveOutputs }`)
        // lands in PR 4 C4 via a pre-pass over the block's per-tx
        // output counts inside `produce_scan_result`; the scanner
        // does not depend on the engine-core's `DiagnosticSink` trait
        // to preserve the existing layering.
        //
        // The size gate is NOT subject to the cancellation check — it
        // is O(1) at function entry and fires before any per-output
        // secret derivation, so it cannot inflate the lock-latency
        // budget the cancellation discipline bounds.
        let output_count = tx.prefix.outputs.len();
        if output_count > MAX_OUTPUTS {
            tracing::warn!(
                target: "shekyl_scanner::scan",
                output_count,
                max_outputs = MAX_OUTPUTS,
                "scanner: skipping transaction with excessive output count (defense-in-depth gate; consensus would also reject)"
            );
            return Ok(TxScan::Completed(vec![]));
        }

        // Defense-in-depth consensus gate: Shekyl is block-height-only for
        // `unlock_time`. The CryptoNote/Monero timestamp form
        // (`>= UNLOCK_TIME_BLOCK_SENTINEL`) is a deleted inheritance — a
        // "creation cut" per `GENESIS_TX_WIRE_FORMAT.md` §9 — that
        // `validate_context_free_pruned` rejects at ingestion, so a canonical
        // daemon can never serve such a tx and no wire-sourced tx on the live
        // path carries it. An adversarial daemon could (pre-consensus rejection),
        // and recovering outputs from a consensus-invalid tx would surface
        // phantom balance. As with the size gate above, this is the scanner's own
        // self-protection for the in-memory caller path the ingestion validator
        // never saw — refuse to recover ANY output, same skip-and-warn shape.
        // It also keeps `timelock_from_unlock_time` unreachable with
        // timestamp-form input — belt-and-suspenders, since `Timelock` is
        // block-height-only and the timestamp form is not representable anyway.
        //
        // Like the size gate, this is O(1) at function entry and not subject to
        // the cancellation check (it fires before any per-output derivation).
        if tx.prefix.unlock_time >= UNLOCK_TIME_BLOCK_SENTINEL {
            tracing::warn!(
                target: "shekyl_scanner::scan",
                unlock_time = tx.prefix.unlock_time,
                sentinel = UNLOCK_TIME_BLOCK_SENTINEL,
                "scanner: skipping transaction with timestamp-form unlock_time (block-height-only; consensus would also reject)"
            );
            return Ok(TxScan::Completed(vec![]));
        }

        // `shekyl-wire` parses only v3 transactions (`Transaction::read` rejects
        // any other version), so the vendored `tx.version() != 3` early-return is
        // dead under the wire types and is removed (no-monero-legacy).
        let Ok(extra) = Extra::read(&mut tx.prefix.extra.as_slice()) else {
            return Ok(TxScan::Completed(vec![]));
        };

        let kem_ct_blob = extra.pqc_kem_ciphertext();
        let payment_id = extra.payment_id();

        let mut res = vec![];
        for (o, output) in tx.prefix.outputs.iter().enumerate() {
            // §5.4.9 F11-S per-output safe-point check (PR 4 §7.Y
            // measurement binds per-output granularity at C4).
            //
            // Fires at the TOP of each per-output iteration: AFTER the
            // prior iteration's `Zeroizing<…>`-wrapped per-output
            // material dropped at the scope exit at the end of the
            // previous iteration, BEFORE this iteration's first secret
            // derivation (the `scan_output_recover` call below). Iter 0
            // is the per-tx safe-point (no prior iteration's
            // `Zeroizing<…>` to drop; the prior transaction's last
            // per-output iteration's drops have completed before the
            // outer per-tx loop entered this transaction).
            //
            // On hit: return `ScanOutcome::Cancelled`. Per-output
            // material accumulated in `res` so far for this tx is
            // discarded at function return; the caller (engine producer)
            // discards the partial block state per §5.4.7 R7.
            if is_cancelled() {
                return Ok(TxScan::Cancelled);
            }

            let Some(output_key_point) = CompressedPoint(output.key).decompress() else {
                continue;
            };
            let output_key_bytes = output_key_point.compress().to_bytes();

            // `view_tag` is mandatory at genesis — tagged_key is the sole output
            // type (GENESIS §9.6), so `shekyl-wire::Output::view_tag` is a `u8`,
            // not the vendored `Option<u8>`; there is no absent case to default.
            let view_tag_on_chain: u8 = output.view_tag;

            // Both the coinbase (`Ct::Null`) and the spend (`Ct::Fcmp`) carry the
            // committed CT base — `enc_amounts`/`enc_labels`/`outPk`, sized by the
            // output count (GENESIS §9.7) — so read them uniformly. The vendored
            // reader returned no base for a `Null` coinbase, forcing a zero-fill
            // that this replaces (and that broke coinbase amount recovery).
            let base = match &tx.ct {
                Ct::Null(base) | Ct::Fcmp { base, .. } => base,
            };
            let (enc_amount, amount_tag_on_chain, enc_label, label_tag_on_chain, commitment) =
                match base.enc_amounts.get(o) {
                    Some(ea) => {
                        let el = base
                            .enc_labels
                            .get(o)
                            .ok_or(ScanError::InvalidScannableBlock(
                                "ct base without an encrypted label per output",
                            ))?;
                        let c = base
                            .commitments
                            .get(o)
                            .ok_or(ScanError::InvalidScannableBlock(
                                "ct base without a commitment per output",
                            ))?;
                        let (enc_amount, amount_tag) = split_enc9(ea);
                        let (enc_label, label_tag) = split_enc9(el);
                        (
                            enc_amount,
                            amount_tag,
                            enc_label,
                            label_tag,
                            CompressedPoint(*c),
                        )
                    }
                    None => continue,
                };

            // --- Try KEM path (tag 0x06) ---
            let Some(blob) = kem_ct_blob else { continue };
            let ct_offset = o * HYBRID_KEM_CT_LEN;
            if blob.len() < ct_offset + HYBRID_KEM_CT_LEN {
                continue;
            }

            let ct_slice = &blob[ct_offset..ct_offset + HYBRID_KEM_CT_LEN];
            let ct_x25519: &[u8; 32] = ct_slice[..X25519_KEM_CT_LEN]
                .try_into()
                .expect("slice is exactly 32 bytes");
            let ct_ml_kem = &ct_slice[X25519_KEM_CT_LEN..];
            debug_assert_eq!(ct_ml_kem.len(), ML_KEM_768_CT_LEN);

            let fields = OutputFields {
                tx_hash,
                unlock_time: tx.prefix.unlock_time,
                extra: &extra,
                payment_id,
                o,
                first_output_index,
                output_key_point,
                output_key_bytes,
                view_tag: view_tag_on_chain,
                enc_amount,
                amount_tag: amount_tag_on_chain,
                enc_label,
                label_tag: label_tag_on_chain,
                commitment,
                ct_x25519,
                ct_ml_kem,
            };
            if let Some(item) = self.receive.receive(&self.keys(), &fields)? {
                res.push(item);
            }
        }

        Ok(TxScan::Completed(res))
    }

    fn scan(&mut self, block: ScannableBlock) -> Result<Vec<R::Item>, ScanError> {
        // Delegate to the cancellable variant with a never-cancelling
        // closure. Closure-invariant: `|| false` is the only closure
        // the inner call tree ever sees on this path, so every
        // `is_cancelled()` consultation (outer per-tx loop entry +
        // inner per-output iter-0 check) returns `false` and the
        // `Cancelled` variant is by construction unreachable.
        //
        // The `Cancelled` arm is intentionally NOT `unreachable!()` —
        // production builds keep the function panic-free, surfacing
        // an empty `Timelocked` if the invariant were ever violated.
        // The `debug_assert!(false, …)` catches the violation in
        // tests / debug builds so a future regression (e.g., a
        // refactor that threads a different closure through this
        // path) is surfaced immediately instead of silently masking
        // a logic error behind the empty-result fallback.
        match self.scan_with_cancel(block, &mut || false)? {
            TxScan::Completed(t) => Ok(t),
            TxScan::Cancelled => {
                debug_assert!(
                    false,
                    "InternalScanner::scan: never-cancelling closure (|| false) \
                     cannot produce ScanOutcome::Cancelled; reaching this arm \
                     indicates a logic error in the cancellation dispatch path"
                );
                Ok(Vec::new())
            }
        }
    }

    fn scan_with_cancel(
        &mut self,
        block: ScannableBlock,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<TxScan<R::Item>, ScanError> {
        // One path for a whole block and a block taken one transaction at
        // a time: the block's own checks and its output index are the
        // split's ([`ScannableBlock::into_transactions`]).
        let txs = block.into_transactions()?;

        // §5.4.9 F11-S per-tx safe-point check at the
        // between-transactions boundary. This is the F11-S
        // checkpoint as defined in `shekyl-engine-core`'s
        // `engine::traits::refresh::RefreshEngine` trait rustdoc
        // (cancellation checkpoint 5): "between per-transaction
        // iterations, after the prior iteration's `Zeroizing<…>`
        // drops, before the next iteration's first secret
        // derivation". The inner
        // `scan_transaction_with_cancel`'s per-output check
        // (iter 0) is necessary but not sufficient on its own —
        // for transactions where the per-output loop never runs
        // (zero outputs; malformed `extra`; oversized per the
        // defense-in-depth size gate) the
        // inner check is bypassed by the early-return paths
        // before any per-output iteration. Without this outer
        // check, cancellation could be deferred by N_txs ×
        // O(1)-per-tx-skip cost rather than bounded at a single
        // tx-entry's cost.
        //
        // On hit: return `ScanOutcome::Cancelled` per §5.4.7 R7;
        // any partial block-scan `res` accumulated so far is
        // discarded at function return.
        //
        // The inner per-output check is preserved unchanged: it
        // delivers the F11-S binding's intra-tx safe-point
        // granularity (each `scan_output_recover` call is its
        // own checkpoint), while this outer check delivers the
        // inter-tx safe-point regardless of whether the inner
        // loop runs.
        let mut res = vec![];
        for TxToScan {
            first_output_index,
            hash,
            tx,
        } in txs
        {
            if is_cancelled() {
                return Ok(TxScan::Cancelled);
            }
            match self.scan_transaction_with_cancel(first_output_index, hash, &tx, is_cancelled)? {
                TxScan::Completed(mut this_tx) => {
                    res.append(&mut this_tx);
                }
                TxScan::Cancelled => {
                    // Per §5.4.7 R7 atomicity-under-cancellation: the
                    // accumulated `res` for this block is discarded
                    // along with the function return; no partial
                    // `Timelocked` is surfaced. The caller (engine
                    // producer) abandons the partial block-scan state
                    // and returns `RefreshError::Cancelled` at the
                    // next call boundary.
                    return Ok(TxScan::Cancelled);
                }
            }
        }

        // Note: Shekyl V3 dropped the legacy unencrypted PaymentId variant outright.
        // `PaymentId::read` refuses marker byte 0 at parse time, so `output.metadata.payment_id`
        // is guaranteed to be either `None` or `Some(encrypted_8_bytes)` — no runtime strip
        // pass is needed here.

        Ok(TxScan::Completed(res))
    }
}

/// A transaction scanner using hybrid PQC KEM (X25519 + ML-KEM-768).
///
/// Scans blocks for outputs belonging to this wallet. When an output is found,
/// its key MUST be checked against the local database for prior observation
/// (burning bug protection).
///
/// The scanner computes key images at scan time. The HKDF-derived secrets
/// (ho, y, z, k_amount) are dropped once the key image is made; signing
/// re-derives them inside the key owner.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Scanner(InternalScanner<SoloReceive>);

impl Scanner {
    /// Create a Scanner from a ViewPair, the wallet's spend secret key and
    /// the key set's claim anchor.
    ///
    /// The spend secret is needed to compute key images at scan time
    /// (KI = (ho + b) * Hp(O)); the anchor, to derive the leaf record a
    /// sender wrote for this key set.
    pub fn new(pair: ViewPair, spend_secret: Zeroizing<[u8; 32]>, anchor: ClaimAnchor) -> Self {
        Self(InternalScanner::new(
            pair,
            spend_secret,
            SoloReceive { anchor },
        ))
    }

    /// Scan a block for outputs belonging to this wallet.
    pub fn scan(&mut self, block: ScannableBlock) -> Result<Timelocked, ScanError> {
        self.0.scan(block).map(Timelocked)
    }

    /// Cooperative-cancellation variant of [`Self::scan`].
    ///
    /// Per `docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md` §5.4.9 F11-S
    /// (and the §7.Y per-output safe-point measurement evidence that
    /// binds the granularity), the caller passes an `is_cancelled`
    /// closure that is invoked at the top of each per-output decap
    /// iteration inside `scan_transaction_with_cancel`'s per-output
    /// loop. The
    /// closure observes the caller's cancellation token; on hit
    /// (`is_cancelled() == true`) the scanner returns
    /// [`ScanOutcome::Cancelled`] and discards every recovered output
    /// collected so far for the block.
    ///
    /// # Safe-point semantics (binding)
    ///
    /// The closure is invoked at the §5.4.9 F11-S safe point: AFTER
    /// the prior per-output iteration's `Zeroizing<…>`-wrapped
    /// material has dropped at scope exit, BEFORE this iteration's
    /// first secret derivation begins. Mid-derivation firing is
    /// FORBIDDEN by the §3.1 / §2.3 cancellation-checkpoint contract.
    /// Iter 0 of each transaction's per-output loop is the per-tx
    /// safe-point between transactions; iter > 0 is the per-output
    /// safe-point within a transaction.
    ///
    /// # Atomicity-under-cancellation (§5.4.7 R7)
    ///
    /// On cancellation mid-block, the partial scan state is
    /// discarded along with the function return. No partial
    /// [`Timelocked`] is ever surfaced; callers observe either
    /// [`ScanOutcome::Completed`] (a full scan; equivalent to
    /// [`Self::scan`]'s return) or [`ScanOutcome::Cancelled`] (no
    /// scan output).
    ///
    /// # Closure shape
    ///
    /// `is_cancelled: &mut dyn FnMut() -> bool` admits both stateless
    /// closures (e.g., `|| token.is_cancelled()` for a captured
    /// `tokio_util::sync::CancellationToken`) and stateful ones
    /// (e.g., test fixtures that count invocations to assert the
    /// per-output check fires at the expected cadence). The
    /// `&mut dyn FnMut() -> bool` type avoids monomorphization
    /// per-closure-type and is bench-cheap (a single virtual call
    /// per per-output iteration; ~1–3 ns per call per §5.4.9 F2).
    pub fn scan_with_cancel(
        &mut self,
        block: ScannableBlock,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ScanOutcome, ScanError> {
        self.0
            .scan_with_cancel(block, is_cancelled)
            .map(ScanOutcome::from_tx_scan)
    }

    /// Scan one transaction of a block, the step a key owner takes at a
    /// time so a signing asked meanwhile waits for one transaction, not a
    /// block (Rick, 2026-12-26). `tx` is one of
    /// [`ScannableBlock::into_transactions`]; its outputs are recovered as
    /// [`Self::scan_with_cancel`] recovers them in its block, and a
    /// transaction with more than [`MAX_OUTPUTS`] is refused before any
    /// output is read. `is_cancelled` is read before each output, as there.
    ///
    /// # Errors
    ///
    /// The scanner's refusal of a malformed transaction.
    pub fn scan_transaction_with_cancel(
        &self,
        tx: &TxToScan,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ScanOutcome, ScanError> {
        if is_cancelled() {
            return Ok(ScanOutcome::Cancelled);
        }
        self.0
            .scan_transaction_with_cancel(tx.first_output_index, tx.hash, &tx.tx, is_cancelled)
            .map(ScanOutcome::from_tx_scan)
    }

    /// Scan one transaction for outputs belonging to this wallet.
    ///
    /// For a caller that already knows which transaction to read: the
    /// wallet's exit-key scan reads a release it knows by its bond input,
    /// and no other transaction (`STAKING_SERVICE.md` `STS-F18`).
    /// `first_output_index` is the chain-wide index of the transaction's
    /// first output. The work is at most [`MAX_OUTPUTS`] outputs: a
    /// transaction with more is refused before any output is read, as in
    /// a block scan.
    pub fn scan_transaction(
        &self,
        first_output_index: u64,
        tx_hash: TxHash,
        tx: &Transaction,
    ) -> Result<Vec<RecoveredWalletOutput>, ScanError> {
        match self
            .0
            .scan_transaction_with_cancel(first_output_index, tx_hash, tx, &mut || false)?
        {
            TxScan::Completed(outputs) => Ok(outputs),
            // The closure never cancels. An empty `Ok` would merge the
            // transaction as having paid nothing.
            TxScan::Cancelled => Err(ScanError::StoppedEarly),
        }
    }
}

impl ScanOutcome {
    fn from_tx_scan(scan: TxScan<RecoveredWalletOutput>) -> Self {
        match scan {
            TxScan::Completed(outputs) => Self::Completed(Timelocked(outputs)),
            TxScan::Cancelled => Self::Cancelled,
        }
    }
}

/// A scanner for one member of a multisig group (R-30, R-35). Its outputs
/// are group records, never solo transfers: each output the group's view
/// key opens goes through `shekyl-crypto-pq`'s receive check
/// ([`shekyl_crypto_pq::multisig_receive::receive_group_output`]), and the
/// scan adds only its place on the chain.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GroupScanner(InternalScanner<MultisigMemberScan>);

impl GroupScanner {
    /// A member's scanner: `pair` is the group's (the group KEM secret,
    /// spend point `B_group + Y_group`), `b` the group-plaintext spend
    /// secret, and `member` this member's context.
    pub fn new(pair: ViewPair, b: Zeroizing<[u8; 32]>, member: MultisigMemberScan) -> Self {
        Self(InternalScanner::new(pair, b, member))
    }

    /// Scan a block for outputs paid to the group.
    pub fn scan(&mut self, block: ScannableBlock) -> Result<GroupScanned, ScanError> {
        self.0.scan(block).map(GroupScanned)
    }

    /// Cooperative-cancellation variant of [`Self::scan`], with the
    /// safe-point semantics and atomicity of [`Scanner::scan_with_cancel`].
    pub fn scan_with_cancel(
        &mut self,
        block: ScannableBlock,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<GroupScanOutcome, ScanError> {
        Ok(match self.0.scan_with_cancel(block, is_cancelled)? {
            TxScan::Completed(outputs) => GroupScanOutcome::Completed(GroupScanned(outputs)),
            TxScan::Cancelled => GroupScanOutcome::Cancelled,
        })
    }
}

/// A group scan's outcome, as [`ScanOutcome`] is a solo scan's.
#[derive(Debug)]
pub enum GroupScanOutcome {
    /// The block was scanned to completion.
    Completed(GroupScanned),
    /// The caller cancelled between two outputs; nothing is surfaced.
    Cancelled,
}

/// A scanner that guarantees scanned outputs are spendable (burning-bug immune).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GuaranteedScanner(InternalScanner<SoloReceive>);

impl GuaranteedScanner {
    /// Create a GuaranteedScanner from a GuaranteedViewPair, spend secret
    /// and the key set's claim anchor (see [`Scanner::new`]).
    pub fn new(
        pair: GuaranteedViewPair,
        spend_secret: Zeroizing<[u8; 32]>,
        anchor: ClaimAnchor,
    ) -> Self {
        Self(InternalScanner::new(
            pair.0,
            spend_secret,
            SoloReceive { anchor },
        ))
    }

    /// Scan a block for outputs belonging to this wallet.
    pub fn scan(&mut self, block: ScannableBlock) -> Result<Timelocked, ScanError> {
        self.0.scan(block).map(Timelocked)
    }

    /// Cooperative-cancellation variant of [`Self::scan`]. See
    /// [`Scanner::scan_with_cancel`] for the safe-point semantics
    /// and atomicity contract; the implementation is identical
    /// (both wrap the same private `InternalScanner` body).
    pub fn scan_with_cancel(
        &mut self,
        block: ScannableBlock,
        is_cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ScanOutcome, ScanError> {
        self.0
            .scan_with_cancel(block, is_cancelled)
            .map(ScanOutcome::from_tx_scan)
    }
}

#[cfg(test)]
fn test_placeholder_ml_kem_dk() -> Zeroizing<Vec<u8>> {
    use shekyl_crypto_pq::kem::{HybridX25519MlKem, KeyEncapsulation};

    let kem = HybridX25519MlKem;
    let (_pk, sk) = kem
        .keypair_generate()
        .expect("HybridX25519MlKem::keypair_generate is infallible under OsRng");
    Zeroizing::new(sk.ml_kem.clone())
}

/// Tests for the scanner-side defense-in-depth size gate on
/// [`InternalScanner::scan_transaction_with_cancel`] (PR 4 §3.1 /
/// F11-S substrate). The gate skips any transaction whose output
/// count exceeds [`MAX_OUTPUTS`] before any per-output decap runs and
/// emits a `WARN`-level tracing event for observability. These tests
/// pin the behavioural contract: skip-and-log shape, return value
/// `Ok(ScanOutcome::Completed(Timelocked(empty)))`, and event firing
/// at the documented target. They live in the same module as
/// [`InternalScanner`]
/// because the type is module-private; the established
/// `crate::tests` location is for behavioural tests of public
/// surfaces.
#[cfg(test)]
mod gate_tests {
    use std::sync::{Arc, Mutex};

    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
    use tracing::{
        span::{Attributes, Id, Record},
        Event, Level, Metadata, Subscriber,
    };

    use shekyl_wire::{Ct, CtBase, Input, Output, Transaction, TxPrefix};

    use super::*;
    use crate::view_pair::ViewPair;

    /// A minimal [`tracing::Subscriber`] that records every event's
    /// `(Level, target)` pair into a shared vector. The
    /// implementation is intentionally hand-rolled to avoid pulling
    /// `tracing-subscriber` (or `tracing-test`) in as a dev
    /// dependency for a single assertion. Span lifecycle methods are
    /// no-ops; the gate-firing tests only care about events.
    #[derive(Clone, Default)]
    struct EventCapture {
        events: Arc<Mutex<Vec<(Level, &'static str)>>>,
    }

    impl Subscriber for EventCapture {
        fn enabled(&self, _meta: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _attrs: &Attributes<'_>) -> Id {
            // `Id::from_u64(0)` is reserved by `tracing`; any other
            // non-zero value satisfies the contract for a subscriber
            // that does not track per-span identity.
            Id::from_u64(1)
        }
        fn record(&self, _span: &Id, _values: &Record<'_>) {}
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let meta = event.metadata();
            self.events
                .lock()
                .expect("event-capture mutex poisoned")
                .push((*meta.level(), meta.target()));
        }
        fn enter(&self, _span: &Id) {}
        fn exit(&self, _span: &Id) {}
    }

    /// Build an [`InternalScanner`] with placeholder keys. The gate
    /// fires before any cryptographic state is touched, so the
    /// scanner only needs to construct successfully — the
    /// [`ViewPair`] torsion check is satisfied by the basepoint; valid
    /// ML-KEM DK bytes are required at construction but not read on the gate path.
    fn placeholder_scanner() -> InternalScanner<SoloReceive> {
        let pair = ViewPair::new(
            ED25519_BASEPOINT_POINT,
            Zeroizing::new(Scalar::ONE),
            Zeroizing::new([0u8; 32]),
            test_placeholder_ml_kem_dk(),
        )
        .expect("basepoint is torsion-free");
        InternalScanner::new(
            pair,
            Zeroizing::new([0u8; 32]),
            SoloReceive {
                anchor: ClaimAnchor::from_wire_unverified([0xa5; 32]),
            },
        )
    }

    /// Build a non-miner `shekyl-wire` [`Transaction`] with the requested
    /// number of outputs. The output bytes themselves are placeholder
    /// (zero key, zero view tag); they are never inspected on the gate
    /// path (the gate fires before per-output decap), and on the
    /// at-boundary test path the zero key fails to decompress so each
    /// output iteration `continue`s before the ct base is read — so the
    /// `Ct::Fcmp` base is left empty.
    fn synthesize_tx(output_count: usize) -> Transaction {
        let outputs = (0..output_count)
            .map(|_| Output {
                amount: 0,
                key: [0u8; 32],
                view_tag: 0,
            })
            .collect();
        Transaction {
            prefix: TxPrefix {
                unlock_time: TxPrefix::NO_UNLOCK_TIME,
                // Non-miner classification — [`Input::ToKey`] (rather than
                // [`Input::Gen`]) so the tx is treated as a normal user
                // transaction subject to the per-tx output cap documented on
                // [`MAX_OUTPUTS`]. The input fields are placeholders;
                // `scan_transaction_with_cancel` never inspects the input vector.
                inputs: vec![Input::ToKey {
                    amount: 0,
                    key_offsets: vec![1],
                    key_image: [0u8; 32],
                }],
                outputs,
                extra: vec![],
            },
            ct: Ct::Fcmp {
                fee: 0,
                reference_block: shekyl_types::BlockHash::NULL,
                base: CtBase {
                    enc_amounts: vec![],
                    enc_labels: vec![],
                    commitments: vec![],
                },
                pqc_auths: vec![],
                prunable: None,
            },
        }
    }

    #[test]
    fn skips_transaction_with_output_count_above_max() {
        let scanner = placeholder_scanner();
        let tx = synthesize_tx(MAX_OUTPUTS + 1);

        let capture = EventCapture::default();
        let result = shekyl_test_log::with(capture.clone(), || {
            scanner
                .scan_transaction_with_cancel(0, TxHash::from_bytes([0u8; 32]), &tx, &mut || false)
        });

        let outcome = result.expect("gate skips the tx without surfacing a ScanError");
        let timelocked = match outcome {
            TxScan::Completed(t) => t,
            TxScan::Cancelled => {
                panic!("never-cancelling closure must not produce ScanOutcome::Cancelled")
            }
        };
        assert!(
            timelocked.is_empty(),
            "gate must return Timelocked::empty() for oversized transactions"
        );

        let events = capture
            .events
            .lock()
            .expect("event-capture mutex poisoned")
            .clone();
        let warn_at_target = events
            .iter()
            .any(|(level, target)| *level == Level::WARN && *target == "shekyl_scanner::scan");
        assert!(
            warn_at_target,
            "gate must emit a WARN-level tracing event at target `shekyl_scanner::scan` (events seen: {events:?})"
        );
    }

    #[test]
    fn admits_transaction_at_exact_max_outputs() {
        // Boundary check: the gate fires on STRICTLY greater than
        // `MAX_OUTPUTS`. A transaction with exactly `MAX_OUTPUTS`
        // outputs proceeds past the gate and into the normal scan
        // path (which will, with placeholder keys / empty extra,
        // surface no owned outputs but does NOT short-circuit at
        // the gate).
        let scanner = placeholder_scanner();
        let tx = synthesize_tx(MAX_OUTPUTS);

        let capture = EventCapture::default();
        let result = shekyl_test_log::with(capture.clone(), || {
            scanner
                .scan_transaction_with_cancel(0, TxHash::from_bytes([0u8; 32]), &tx, &mut || false)
        });

        let outcome =
            result.expect("at-boundary tx scans without ScanError under placeholder keys");
        let timelocked = match outcome {
            TxScan::Completed(t) => t,
            TxScan::Cancelled => {
                panic!("never-cancelling closure must not produce ScanOutcome::Cancelled")
            }
        };
        assert!(
            timelocked.is_empty(),
            "placeholder keys recover no owned outputs, so the Timelocked is empty by absence-of-match, not by gate-trigger"
        );

        let events = capture
            .events
            .lock()
            .expect("event-capture mutex poisoned")
            .clone();
        let warn_at_target = events
            .iter()
            .any(|(level, target)| *level == Level::WARN && *target == "shekyl_scanner::scan");
        assert!(
            !warn_at_target,
            "gate must NOT fire at the boundary (output_count == MAX_OUTPUTS); WARN events seen: {events:?}"
        );
    }

    #[test]
    fn skips_transaction_with_timestamp_form_unlock_time() {
        // Block-height-only: a tx whose `unlock_time` is the CryptoNote/Monero
        // timestamp form (`>= UNLOCK_TIME_BLOCK_SENTINEL`) is non-canonical
        // (consensus rejects it — GENESIS §9 creation cut). Defense-in-depth:
        // the scanner skips it with the same skip-and-WARN shape as the size
        // gate, so the timestamp form is never lifted even if a caller bypassed
        // the ingestion-boundary reject (`Timelock` has no `Time` variant anyway).
        let scanner = placeholder_scanner();
        let mut tx = synthesize_tx(1);
        tx.prefix.unlock_time = UNLOCK_TIME_BLOCK_SENTINEL;

        let capture = EventCapture::default();
        let result = shekyl_test_log::with(capture.clone(), || {
            scanner
                .scan_transaction_with_cancel(0, TxHash::from_bytes([0u8; 32]), &tx, &mut || false)
        });

        let timelocked = match result.expect("gate skips the tx without a ScanError") {
            TxScan::Completed(t) => t,
            TxScan::Cancelled => {
                panic!("never-cancelling closure must not produce ScanOutcome::Cancelled")
            }
        };
        assert!(
            timelocked.is_empty(),
            "gate must return Timelocked::empty() for timestamp-form unlock_time"
        );

        let events = capture
            .events
            .lock()
            .expect("event-capture mutex poisoned")
            .clone();
        assert!(
            events
                .iter()
                .any(|(level, target)| *level == Level::WARN && *target == "shekyl_scanner::scan"),
            "gate must emit a WARN at `shekyl_scanner::scan` (events seen: {events:?})"
        );
    }

    #[test]
    fn admits_transaction_at_largest_block_form_unlock_time() {
        // Boundary: the gate fires on `>= UNLOCK_TIME_BLOCK_SENTINEL`, so the
        // largest block-form value (`SENTINEL - 1`) proceeds past the gate into
        // the normal scan path (placeholder keys recover nothing, no WARN).
        let scanner = placeholder_scanner();
        let mut tx = synthesize_tx(1);
        tx.prefix.unlock_time = UNLOCK_TIME_BLOCK_SENTINEL - 1;

        let capture = EventCapture::default();
        let result = shekyl_test_log::with(capture.clone(), || {
            scanner
                .scan_transaction_with_cancel(0, TxHash::from_bytes([0u8; 32]), &tx, &mut || false)
        });

        let timelocked = match result.expect("block-form tx scans without ScanError") {
            TxScan::Completed(t) => t,
            TxScan::Cancelled => {
                panic!("never-cancelling closure must not produce ScanOutcome::Cancelled")
            }
        };
        assert!(timelocked.is_empty(), "placeholder keys recover no outputs");

        let events = capture
            .events
            .lock()
            .expect("event-capture mutex poisoned")
            .clone();
        assert!(
            !events
                .iter()
                .any(|(level, target)| *level == Level::WARN && *target == "shekyl_scanner::scan"),
            "gate must NOT fire at the largest block-form value; WARN events seen: {events:?}"
        );
    }

    #[test]
    fn timelock_from_unlock_time_maps_block_height_and_never_time() {
        // `0` → no timelock; below the sentinel → block height; the sentinel
        // and above (the deleted timestamp form) → `None` — `Timelock` has no
        // `Time` variant, so the timestamp form cannot be materialized.
        assert_eq!(timelock_from_unlock_time(0), Timelock::None);
        assert_eq!(
            timelock_from_unlock_time(1),
            Timelock::Block(BlockHeight::from_raw(1))
        );
        assert_eq!(
            timelock_from_unlock_time(UNLOCK_TIME_BLOCK_SENTINEL - 1),
            Timelock::Block(BlockHeight::from_raw(UNLOCK_TIME_BLOCK_SENTINEL - 1))
        );
        assert_eq!(
            timelock_from_unlock_time(UNLOCK_TIME_BLOCK_SENTINEL),
            Timelock::None
        );
        assert_eq!(timelock_from_unlock_time(u64::MAX), Timelock::None);
    }
}

/// Tests for the [`Scanner::scan_with_cancel`] /
/// [`InternalScanner::scan_transaction_with_cancel`] per-output
/// safe-point cancellation surface (PR 4 §5.4.9 F11-S; binding
/// per the §7.Y measurement evidence).
///
/// The cancellation check fires at the **top** of each per-output
/// iteration, BEFORE that iteration's `output.key.decompress()`
/// and the `scan_output_recover` call. Placeholder keys (zero
/// `output.key`) `continue` at the `decompress` line without
/// touching `scan_output_recover`, so each iteration executes
/// exactly one cancellation-closure invocation regardless of
/// whether any output decodes — the closure call cadence is what
/// these tests assert.
///
/// Tests cover four axes:
///
/// - **Per-output cadence:** closure called once per per-output
///   iteration; cancellation hit on the N-th call returns
///   [`ScanOutcome::Cancelled`] after exactly N calls.
/// - **Per-tx boundary inside `scan_transaction_with_cancel` (=
///   iter 0):** when the per-output loop runs, iter 0's check
///   doubles as the between-transactions safe-point for the
///   tx-with-outputs case.
/// - **Per-tx boundary inside `scan_with_cancel` (outer loop):**
///   the outer per-tx loop's body has its own
///   `is_cancelled()` check before delegating to the inner
///   helper. This delivers the F11-S between-tx safe-point even
///   when the inner per-output loop never runs (zero outputs,
///   `tx.version() != 3`, malformed `extra`, or oversized per
///   the defense-in-depth size gate); without it cancellation
///   could be deferred by `N_txs × O(1)-per-tx-skip` cost.
/// - **Never-cancels equivalence:** a closure that returns
///   `false` unconditionally produces a [`ScanOutcome::Completed`]
///   whose [`Timelocked`] equals [`Scanner::scan`]'s return for
///   the same input.
#[cfg(test)]
mod cancel_tests {
    use std::sync::{Arc, Mutex};

    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};

    use shekyl_wire::{Ct, CtBase, Input, Output, Transaction, TxPrefix};

    use super::*;
    use crate::view_pair::ViewPair;

    /// Build an [`InternalScanner`] with placeholder keys (mirrors
    /// `gate_tests::placeholder_scanner`). The cancellation check
    /// fires at the top of each per-output iteration, BEFORE the
    /// per-output decap; placeholder keys never satisfy the decap
    /// and each iteration `continue`s after one cancellation-closure
    /// call, which is what the per-output cadence tests assert.
    fn placeholder_scanner() -> InternalScanner<SoloReceive> {
        let pair = ViewPair::new(
            ED25519_BASEPOINT_POINT,
            Zeroizing::new(Scalar::ONE),
            Zeroizing::new([0u8; 32]),
            test_placeholder_ml_kem_dk(),
        )
        .expect("basepoint is torsion-free");
        InternalScanner::new(
            pair,
            Zeroizing::new([0u8; 32]),
            SoloReceive {
                anchor: ClaimAnchor::from_wire_unverified([0xa5; 32]),
            },
        )
    }

    /// Mirror of `gate_tests::synthesize_tx`: a non-miner `shekyl-wire`
    /// [`Transaction`] with the requested number of placeholder outputs.
    /// Placeholder keys fail to decompress; each per-output iteration
    /// `continue`s after the (pre-decompress) cancellation check fires
    /// once. The `Ct::Fcmp` base is left empty (never read on this path).
    fn synthesize_tx(output_count: usize) -> Transaction {
        let outputs = (0..output_count)
            .map(|_| Output {
                amount: 0,
                key: [0u8; 32],
                view_tag: 0,
            })
            .collect();
        Transaction {
            prefix: TxPrefix {
                unlock_time: TxPrefix::NO_UNLOCK_TIME,
                inputs: vec![Input::ToKey {
                    amount: 0,
                    key_offsets: vec![1],
                    key_image: [0u8; 32],
                }],
                outputs,
                extra: vec![],
            },
            ct: Ct::Fcmp {
                fee: 0,
                reference_block: shekyl_types::BlockHash::NULL,
                base: CtBase {
                    enc_amounts: vec![],
                    enc_labels: vec![],
                    commitments: vec![],
                },
                pqc_auths: vec![],
                prunable: None,
            },
        }
    }

    /// Cancel-on-Nth-call closure: tracks invocation count and
    /// returns `true` on call number `cancel_at` (1-indexed). The
    /// `Arc<Mutex<u64>>` shape lets the test assert the post-hoc
    /// call count without borrowing the closure.
    fn cancel_on_nth_call(cancel_at: u64) -> (Box<dyn FnMut() -> bool>, Arc<Mutex<u64>>) {
        let counter = Arc::new(Mutex::new(0u64));
        let counter_for_closure = Arc::clone(&counter);
        let closure: Box<dyn FnMut() -> bool> = Box::new(move || {
            let mut c = counter_for_closure
                .lock()
                .expect("call-count mutex poisoned");
            *c += 1;
            *c >= cancel_at
        });
        (closure, counter)
    }

    #[test]
    fn per_output_cancellation_check_fires_once_per_iteration() {
        // 8-output transaction with placeholder keys; cancel on the
        // 4th closure invocation. Expected: the loop body runs through
        // iters 0..=3 (4 closure calls), and the 4th call returns
        // `true` → `ScanOutcome::Cancelled` surfaces; iters 4..=7
        // are never reached.
        let scanner = placeholder_scanner();
        let tx = synthesize_tx(8);
        let (mut closure, counter) = cancel_on_nth_call(4);

        let outcome = scanner
            .scan_transaction_with_cancel(0, TxHash::from_bytes([0u8; 32]), &tx, &mut closure)
            .expect("placeholder tx is structurally valid; size gate passes");

        assert!(
            matches!(outcome, TxScan::Cancelled),
            "cancellation closure returned true → outcome must be ScanOutcome::Cancelled"
        );
        assert_eq!(
            *counter.lock().expect("call-count mutex poisoned"),
            4,
            "cancellation check fires once per per-output iteration; cancel-on-4th means exactly 4 invocations"
        );
    }

    #[test]
    fn no_cancellation_runs_loop_to_completion() {
        // 5-output transaction with placeholder keys; closure always
        // returns false. Expected: the loop body runs through all 5
        // iters (5 closure calls), each output `continue`s at the
        // decompress check, and the outcome is
        // `ScanOutcome::Completed(empty)`.
        let scanner = placeholder_scanner();
        let tx = synthesize_tx(5);
        let counter = Arc::new(Mutex::new(0u64));
        let counter_for_closure = Arc::clone(&counter);
        let mut closure = move || {
            let mut c = counter_for_closure
                .lock()
                .expect("call-count mutex poisoned");
            *c += 1;
            false
        };

        let outcome = scanner
            .scan_transaction_with_cancel(0, TxHash::from_bytes([0u8; 32]), &tx, &mut closure)
            .expect("placeholder tx is structurally valid; size gate passes");

        match outcome {
            TxScan::Completed(t) => {
                assert!(t.is_empty(), "placeholder keys recover no owned outputs");
            }
            TxScan::Cancelled => {
                panic!("never-cancelling closure must not produce ScanOutcome::Cancelled")
            }
        }
        assert_eq!(
            *counter.lock().expect("call-count mutex poisoned"),
            5,
            "no-cancel run fires the check on every per-output iteration including iter 0"
        );
    }

    #[test]
    fn cancellation_at_iter_zero_serves_as_per_tx_safe_point() {
        // 3-output transaction; cancel on the 1st closure invocation
        // (i.e., immediately at iter 0). This is the binding-cited
        // per-tx safe-point: between transactions, the next tx's iter 0
        // is the safe-point boundary. The closure firing on the 1st
        // call ends the scan before any per-output body runs.
        let scanner = placeholder_scanner();
        let tx = synthesize_tx(3);
        let (mut closure, counter) = cancel_on_nth_call(1);

        let outcome = scanner
            .scan_transaction_with_cancel(0, TxHash::from_bytes([0u8; 32]), &tx, &mut closure)
            .expect("placeholder tx is structurally valid; size gate passes");

        assert!(
            matches!(outcome, TxScan::Cancelled),
            "cancel-on-iter-0 must surface ScanOutcome::Cancelled"
        );
        assert_eq!(
            *counter.lock().expect("call-count mutex poisoned"),
            1,
            "cancel-on-iter-0 invokes the closure exactly once and returns immediately"
        );
    }

    /// Regression test for the F11-S per-tx safe-point pin at the
    /// outer `scan_with_cancel` per-tx loop.
    ///
    /// Build a `ScannableBlock` consisting of a miner-only block
    /// (v3 miner-tx with `Input::Gen(0)` and no outputs; no
    /// additional non-miner transactions). With this shape, the
    /// inner `scan_transaction_with_cancel`'s per-output loop
    /// runs zero iterations for the miner tx — so the inner
    /// per-output cancellation check would never fire. The
    /// outer per-tx-loop entry check (added in
    /// `scan_with_cancel`) is the only path that can deliver
    /// cancellation here.
    ///
    /// With a cancel-on-1st-call closure:
    ///
    /// - **Before the per-tx-loop entry check:** outer loop
    ///   delegates straight to the inner helper, which
    ///   early-returns `Completed(empty)` without invoking the
    ///   closure; outer returns `Completed(empty)` and the
    ///   closure call count is 0. F11-S binding's
    ///   "between-tx" safe-point is silently bypassed.
    /// - **After the per-tx-loop entry check:** outer loop's
    ///   `is_cancelled()` fires on the 1st call and returns
    ///   `Cancelled` immediately; closure call count is exactly
    ///   1.
    ///
    /// The test asserts the post-fix behavior; under the
    /// pre-fix shape it would fail with `Completed` and
    /// `count == 0`. Closes the F11-S binding gap surfaced as
    /// Copilot PR #60 review comment 3278452877.
    #[test]
    fn outer_per_tx_loop_cancellation_fires_for_zero_output_tx() {
        use shekyl_wire::{Block, BlockHeader};

        let pair = ViewPair::new(
            ED25519_BASEPOINT_POINT,
            Zeroizing::new(Scalar::ONE),
            Zeroizing::new([0u8; 32]),
            test_placeholder_ml_kem_dk(),
        )
        .expect("basepoint is torsion-free");
        let mut scanner = InternalScanner::new(
            pair,
            Zeroizing::new([0u8; 32]),
            SoloReceive {
                anchor: ClaimAnchor::from_wire_unverified([0xa5; 32]),
            },
        );

        let header = BlockHeader {
            major_version: 1,
            minor_version: 0,
            timestamp: 0,
            previous: shekyl_types::BlockHash::NULL,
            nonce: 0,
            curve_tree_root: shekyl_types::CurveTreeRoot::from_bytes([0u8; 32]),
            section_root: shekyl_types::SectionRoot::from_bytes(
                shekyl_archival_retention::empty_section_root(),
            ),
        };
        // Coinbase-shaped miner tx: a sole `gen` input and a `Null` ct (§2.5),
        // no outputs — so the inner per-output loop runs zero iterations and
        // only the outer per-tx-loop check can deliver cancellation.
        let miner_tx = Transaction {
            prefix: TxPrefix {
                unlock_time: TxPrefix::NO_UNLOCK_TIME,
                inputs: vec![Input::Gen(0)],
                outputs: vec![],
                extra: vec![],
            },
            ct: Ct::Null(CtBase {
                enc_amounts: vec![],
                enc_labels: vec![],
                commitments: vec![],
            }),
        };
        let block = Block {
            header,
            miner_transaction: miner_tx,
            transaction_hashes: vec![],
        };
        let scannable = ScannableBlock {
            block,
            transactions: vec![],
            first_output_index: Some(0),
            archival_cumulative: ArchivalLength::ZERO,
        };

        let (mut closure, counter) = cancel_on_nth_call(1);
        let outcome = scanner
            .scan_with_cancel(scannable, &mut closure)
            .expect("structurally valid miner-only block scans without ScanError");

        assert!(
            matches!(outcome, TxScan::Cancelled),
            "outer per-tx-loop check must deliver Cancelled on a miner-only block; \
             pre-fix shape returned Completed(empty) here"
        );
        assert_eq!(
            *counter.lock().expect("call-count mutex poisoned"),
            1,
            "outer per-tx-loop check fires exactly once before delegating to the inner helper"
        );
    }

    /// The per-tx global-index advance must use `checked_add`, consistent with
    /// the per-output `global_index` computation: a block whose cumulative
    /// output count would push the running index past `u64::MAX` surfaces
    /// `InvalidScannableBlock` rather than silently wrapping (release builds) and
    /// corrupting subsequent `index_on_blockchain` values.
    ///
    /// Shape: `first_output_index = u64::MAX` and a one-output coinbase with an
    /// empty CT base. Output 0 short-circuits (`enc_amounts.get(0)` is `None`)
    /// before the per-output `checked_add`, so the only overflow that can fire is
    /// the per-tx advance (`u64::MAX + 1`).
    #[test]
    fn per_tx_index_advance_overflow_is_rejected() {
        use shekyl_wire::{Block, BlockHeader};

        let mut scanner = placeholder_scanner();
        let header = BlockHeader {
            major_version: 1,
            minor_version: 0,
            timestamp: 0,
            previous: shekyl_types::BlockHash::NULL,
            nonce: 0,
            curve_tree_root: shekyl_types::CurveTreeRoot::from_bytes([0u8; 32]),
            section_root: shekyl_types::SectionRoot::from_bytes(
                shekyl_archival_retention::empty_section_root(),
            ),
        };
        let miner_tx = Transaction {
            prefix: TxPrefix {
                unlock_time: TxPrefix::NO_UNLOCK_TIME,
                inputs: vec![Input::Gen(0)],
                outputs: vec![Output {
                    amount: 0,
                    key: [1u8; 32],
                    view_tag: 0,
                }],
                extra: vec![],
            },
            ct: Ct::Null(CtBase {
                enc_amounts: vec![],
                enc_labels: vec![],
                commitments: vec![],
            }),
        };
        let scannable = ScannableBlock {
            block: Block {
                header,
                miner_transaction: miner_tx,
                transaction_hashes: vec![],
            },
            transactions: vec![],
            first_output_index: Some(u64::MAX),
            archival_cumulative: ArchivalLength::ZERO,
        };

        let mut never = || false;
        let err = scanner
            .scan_with_cancel(scannable, &mut never)
            .expect_err("cumulative index overflow must surface InvalidScannableBlock");
        assert!(
            matches!(err, ScanError::InvalidScannableBlock(_)),
            "expected InvalidScannableBlock, got {err:?}"
        );
    }

    #[test]
    fn size_gate_short_circuits_before_cancellation_check() {
        // Oversized tx (MAX_OUTPUTS + 1) — the size gate at function
        // entry returns `ScanOutcome::Completed(empty)` BEFORE the
        // per-output loop starts. The cancellation closure must NOT
        // be invoked: the gate is O(1) and not subject to the
        // cancellation discipline (it fires before any per-output
        // secret derivation).
        let scanner = placeholder_scanner();
        let tx = synthesize_tx(MAX_OUTPUTS + 1);
        let (mut closure, counter) = cancel_on_nth_call(1);

        let outcome = scanner
            .scan_transaction_with_cancel(0, TxHash::from_bytes([0u8; 32]), &tx, &mut closure)
            .expect("oversized tx surfaces a gate-skip, not a ScanError");

        match outcome {
            TxScan::Completed(t) => assert!(t.is_empty()),
            TxScan::Cancelled => {
                panic!("size gate must short-circuit before any cancellation check fires")
            }
        }
        assert_eq!(
            *counter.lock().expect("call-count mutex poisoned"),
            0,
            "cancellation closure must NOT be invoked when the size gate short-circuits"
        );
    }
}
