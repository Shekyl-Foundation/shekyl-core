// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Confirmed-output transfer details (Shekyl-native ledger row).

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use curve25519_dalek::EdwardsPoint;

use shekyl_crypto_pq::{handle::OutputHandle, kem::HybridCiphertext, key_image::KeyImage};
use shekyl_types::{BlockHash, BlockHeight, GlobalOutputIndex, OutputIndexInTx, Timelock, TxHash};
use shekyl_units::AtomicUnits;

use crate::{
    payment_id::PaymentId, payment_request::ReceiveAttribution, serde_helpers::edwards_point_bytes,
    OutputCommitment,
};

/// Outputs must mature this many blocks before the daemon inserts them into
/// the curve tree.
///
/// Defined as [`shekyl_consensus::DEFAULT_LOCK_WINDOW`] — the same constant
/// `shekyl-curve-tree`'s `recon::maturity_height` uses for tree insertion —
/// rather than an independent literal, so the wallet's eligibility math and
/// the daemon's deferred insertion cannot drift (GF4b-6 single-source
/// sharpening, `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.6). Mirrors
/// `CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE` (C++).
pub const SPENDABLE_AGE: shekyl_types::BlockCount =
    shekyl_types::BlockCount::from_raw(shekyl_consensus::DEFAULT_LOCK_WINDOW as u64);

/// The height at which an output's leaf is present in the curve tree and the
/// output becomes spendable — the **single** wallet-side definition of "in
/// the tree yet" (X5/CT-5c).
///
/// `max(block_height + SPENDABLE_AGE, timelock_block)`: the daemon inserts an
/// output at the *maximum* of its spendable-age maturity and its additional
/// timelock. Both wallet consumers resolve through this one function so they
/// cannot drift from each other or from tree insertion
/// (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.6):
///
/// - the transfer path (`TransferDetails::eligible_height`, set at the
///   `ledger_ext` construction seam), and
/// - the pscan funding path (`PFundingOutputRecord::spendable_height`, set at
///   the dual-extract seam; the GF-4b sweep filters on it).
///
/// **The coinbase +60 arrives through the timelock channel, contingently.**
/// Tree insertion computes the coinbase window from `is_miner`
/// (`recon::maturity_height`); this function sees only `unlock_time`. The two
/// agree via two consensus invariants: a coinbase's `unlock_time` is exactly
/// `height + CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW` (`blockchain.cpp` block
/// validation), and a regular tx's nonzero `unlock_time` is pool-rejected.
/// That contingency is recorded here, once — not per call site. [`Timelock`]
/// is block-height-only ([`Timelock::Block`] wraps a [`BlockHeight`]; the
/// CryptoNote timestamp form is not representable).
///
/// Typed in and out ([`BlockHeight`] → [`BlockHeight`], rule 118): the pscan
/// funding path and [`TransferDetails::eligible_height`] both store the
/// result directly.
#[must_use]
pub fn eligible_height(block_height: BlockHeight, additional_timelock: Timelock) -> BlockHeight {
    let maturity = block_height + SPENDABLE_AGE;
    match additional_timelock {
        Timelock::None => maturity,
        Timelock::Block(unlock) => maturity.max(unlock),
    }
}

/// Runtime view of one F14 awaiting-confirmation lock
/// (`docs/design/DAEMON_SUBMIT_VERDICT.md` §2.6; PR-SJ-1b).
///
/// **Not persisted.** Values are produced only by
/// [`crate::SendJournalBlock::spend_locks`] from journal facts
/// (baseline-stamped rows in a `locks_carried_inputs` state). Consumers
/// consult the map by `global_output_index` so a network-exposed spend
/// cannot be selected again for a second same-key-image tx (§7.1).
///
/// Release is structural on the derived view:
///
/// - **Confirmed-present:** refresh marks the transfer `spent`; every
///   consumer checks `spent` before the lock map.
/// - **Confirmed-absent:** the journal row's `lock_baseline` is cleared
///   by `mark_presumed_dead` (the watchdog's horizon, or the reconciler
///   when another transaction spent a carried input) or by
///   `mark_out_of_view` (the ledger holds none of the coins). A later
///   scan that sees the coins calls `note_inputs_visible` and puts the
///   baseline back. Derivation drops the inputs while the baseline is
///   clear. Release is not rebuild authorization (§2.6 invariant 3).
///
/// **No [`Zeroize`] impl, deliberately** (rule 35): both fields are
/// public chain facts (a canonical txid and a block height), and the
/// derived map is a plain runtime `BTreeMap` nothing wipes. A wiping
/// impl here would be an unowned promise — it had exactly one caller,
/// which retired with the persisted field. Adding a secret-bearing
/// field to this type means giving it a real owner first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwaitingConfirmation {
    /// Canonical txid of the network-exposed transaction spending this
    /// output — the watchdog's chain-confirmation key.
    pub tx_hash: TxHash,
    /// Wallet synced height when the accepting verdict was observed; the
    /// baseline for the watchdog's escape horizon.
    pub accepted_at_height: BlockHeight,
}

/// A precomputed FCMP++ curve-tree path for an output.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FcmpPrecomputedPath {
    /// The reference block hash used when computing this path.
    pub reference_block: BlockHash,
    /// The curve-tree depth at precompute time.
    pub tree_depth: u32,
    /// The block height when this path was precomputed.
    pub precompute_height: BlockHeight,
    /// The serialized path blob from the daemon.
    pub path_blob: Vec<u8>,
}

impl postcard_schema::Schema for FcmpPrecomputedPath {
    // Wire-native named schema: `BlockHash`/`BlockHeight` are transparent
    // over `[u8; 32]`/`u64`, so postcard bytes are unchanged. Reporting
    // the primitive names keeps `ledger_block.snap` stable (no
    // `LEDGER_BLOCK_VERSION` bump for a type-only change). No dummy
    // struct: a shadow type with `[u8; 32]`/`Vec<u8>` fields trips the
    // zeroize-field gate without owning any bytes.
    const SCHEMA: &'static postcard_schema::schema::NamedType =
        &postcard_schema::schema::NamedType {
            name: "FcmpPrecomputedPath",
            ty: &postcard_schema::schema::DataModelType::Struct(&[
                &postcard_schema::schema::NamedValue {
                    name: "reference_block",
                    ty: <[u8; 32] as postcard_schema::Schema>::SCHEMA,
                },
                &postcard_schema::schema::NamedValue {
                    name: "tree_depth",
                    ty: <u32 as postcard_schema::Schema>::SCHEMA,
                },
                &postcard_schema::schema::NamedValue {
                    name: "precompute_height",
                    ty: <u64 as postcard_schema::Schema>::SCHEMA,
                },
                &postcard_schema::schema::NamedValue {
                    name: "path_blob",
                    ty: <Vec<u8> as postcard_schema::Schema>::SCHEMA,
                },
            ]),
        };
}

/// Shekyl-native transfer record for one owned output.
///
/// Extended from the monero-oxide output shape with PQC ciphertext and
/// FCMP++ path residue. Stake classification and accounting live on
/// `shekyl-engine-core` (`StakeFacade` / sealed pscan), not on this row.
/// Per-output spend secrets (HKDF-derived
/// `ho`, `y`, `z`, `k_amount`, `combined_shared_secret`) are deliberately
/// **not** persisted on this struct: they are re-derived inside the engine from
/// `(view_secret, source_ciphertext)` at signing time per
/// `STAGE_1_PR_3_KEY_ENGINE.md` §7.10–§7.12. The orchestrator-side
/// `TransferDetails` carries only the public on-chain residue
/// (`source_ciphertext`) plus the wallet-private opaque identifier
/// (`output_handle`) needed to look the output up. See
/// `docs/design/STAGE_1_PR_3_M3D_PREFLIGHT.md` §3.3 for the
/// "secrets confined to engine" property delivered at M3d.
///
/// ### Deliberately NOT `Clone`
///
/// The original (pre-M3d) ban was motivated by `Zeroizing<[u8; N]>` secret
/// fields whose duplication would have bypassed the explicit
/// drop-time-zeroization discipline. M3d removed those fields, so the
/// memory-safety framing no longer applies — `OutputHandle` is `Copy`
/// (a 16-byte transparent newtype over `[u8; OUTPUT_HANDLE_LEN]`) and
/// `TransferDetails`' remaining fields are ordinary plain data.
///
/// The ban is retained post-M3d for **two distinct, still-load-bearing
/// reasons**:
///
/// 1. **Privacy-correlation discipline on `OutputHandle`.** The handle is
///    cryptographically non-secret (cSHAKE256 with a secret keying input
///    is a PRF), but per its `Privacy-correlation note` it is
///    wallet-state-correlating — only a holder of the wallet's
///    `view_secret` can reproduce a handle, and possession of two handles
///    that share a wallet origin links them. Forcing every duplication
///    through a serialize/deserialize ceremony keeps each handle's flow
///    visible at the call site and prevents accidental proliferation of
///    correlation-sensitive identifiers through bare `.clone()` calls.
/// 2. **Snapshotting-explicit discipline.** Engine bookkeeping that
///    legitimately needs two views of a `TransferDetails` (e.g. a
///    pre-/post-snapshot for a signing round) should make that intent
///    visible in the code rather than hide it behind an implicit clone.
///    Forcing `Serialize` into a buffer and `Deserialize` back keeps
///    every snapshot's lifetime and intent explicit at the call site.
///
/// If a caller legitimately needs two copies, they must `Serialize` into
/// a buffer and `Deserialize` back; the process is explicit about the
/// boundary.
/// Why a received output can never be spent by this wallet (rule 82: a
/// failure mode is design scope; `FCMP_SPEND_LINKABILITY.md` §6.2, `PL-D3`).
///
/// Set by the scanner at receive time, never by consensus: the sender
/// publishes the output's `tx_extra` `0x07` entry (`CM ‖ record`) and only
/// the recipient can check that it opens to its own derivation. An output
/// classified here is **retained in the ledger** (the money is on chain and
/// the row names the sender's transaction) but is never spendable: the
/// classifier ([`crate::OutputState::Unspendable`]) keeps it out of coin
/// selection and out of the balance's `spendable`, because signing would
/// fail at the leaf (`TxBuilderError::PqcLeafMismatch`). The RPC's
/// `get_transfers` states describe the chain, not spendability; this one is
/// `unspendable` there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, postcard_schema::Schema)]
pub enum UnspendableReason {
    /// The published `0x07` entry is not this wallet's derivation of
    /// `(CM, record)` for the output: the leaf the chain holds does not open
    /// to the wallet's `(k, r)`, so no membership proof can be built.
    PqcLeafMismatch,
    /// The transaction carries no `0x07` entry for this output index (a
    /// shape consensus refuses, so reachable only through a non-consensus
    /// block source — recorded rather than assumed away).
    PqcLeafEntryAbsent,
    /// The group's view pair matched, and the transaction carries no `0x0D`
    /// entry for this output. A solo-shaped payment to the group is not
    /// spendable under the group's rules.
    MultisigEntryAbsent,
    /// The `0x0D` entry's member count is not this group's.
    MultisigGroupSize,
    /// The entry's key hashes do not decrypt under the output's group secret.
    MultisigHashesUndecryptable,
    /// This member's own ciphertext does not decapsulate.
    MultisigMemberDecap,
    /// The hash at this member's index is not this member's key.
    MultisigMemberKeyHash,
    /// Two of the decrypted key hashes are the same hash, so a spend that
    /// revealed both would be refused as duplicate keys.
    MultisigDuplicateKeyHash,
    /// The published `0x07` entry does not commit to the committed form the
    /// decrypted hashes make.
    MultisigLeafMismatch,
}

/// How a kept output stands against the leaf its key set derives
/// (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5).
///
/// One value. A row whose record differs is spendable, and an unspendable
/// row is not also marked to be moved: those two answers cannot be stored
/// together.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, postcard_schema::Schema,
)]
pub enum LeafMark {
    /// The published entry is this derivation, or the row was not classified
    /// by a scan (a fixture, an output this wallet built).
    #[default]
    Spendable,
    /// The point is this derivation's and the record is not. Spendable, and
    /// marked to be moved.
    RecordDiffers,
    /// The output can never be spent.
    Unspendable(UnspendableReason),
}

impl LeafMark {
    /// Why the output can never be spent, when it cannot.
    #[must_use]
    pub const fn unspendable(self) -> Option<UnspendableReason> {
        match self {
            Self::Unspendable(reason) => Some(reason),
            Self::Spendable | Self::RecordDiffers => None,
        }
    }

    /// The point matches and the record does not.
    #[must_use]
    pub const fn record_differs(self) -> bool {
        matches!(self, Self::RecordDiffers)
    }
}

/// The public facts of one received output, copied out of its
/// [`TransferDetails`] for a reader outside the ledger (a transaction
/// history, a transfer lookup). It carries none of the row's key material,
/// so unlike the row it is `Clone` and needs no wiping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedOutput {
    /// The transaction that paid it.
    pub tx_hash: TxHash,
    /// Its index among that transaction's outputs.
    pub internal_output_index: OutputIndexInTx,
    /// Its index in the chain's output set.
    pub global_output_index: GlobalOutputIndex,
    /// The block it was mined in.
    pub block_height: BlockHeight,
    /// What it pays.
    pub amount: AtomicUnits,
    /// Whether the wallet has seen it spent.
    pub spent: bool,
    /// The block its spend was mined in, once seen.
    pub spent_height: Option<BlockHeight>,
    /// How its published leaf stands. [`LeafMark::record_differs`] is the
    /// mark to move; [`LeafMark::unspendable`] is why it cannot be spent.
    pub leaf_mark: LeafMark,
    /// Which payment request it answered, if any.
    pub receive_attribution: ReceiveAttribution,
}

impl ReceivedOutput {
    /// Why this output can never be spent, when it cannot.
    #[inline]
    #[must_use]
    pub fn unspendable(&self) -> Option<UnspendableReason> {
        self.leaf_mark.unspendable()
    }

    /// The published point is this key set's and the record is not.
    #[inline]
    #[must_use]
    pub fn record_differs(&self) -> bool {
        self.leaf_mark.record_differs()
    }
}

#[derive(Serialize, Deserialize)]
pub struct TransferDetails {
    // ── Base output data (from scanner) ──
    pub tx_hash: TxHash,
    pub internal_output_index: OutputIndexInTx,
    pub global_output_index: GlobalOutputIndex,
    pub block_height: BlockHeight,
    #[serde(with = "edwards_point_bytes")]
    pub key: EdwardsPoint,
    /// The commitment's point and amount; the mask that opens it stays
    /// with the output's other secrets in the key owner.
    pub commitment: OutputCommitment,
    pub payment_id: Option<PaymentId>,

    // ── Spend tracking ──
    pub spent: bool,
    pub spent_height: Option<BlockHeight>,
    /// Per-output key image. Wrapped in [`KeyImage`] for type-system
    /// protection at the engine boundary; `KeyImage` is
    /// `#[serde(transparent)]` over `[u8; 32]` so the on-disk wire
    /// format is unchanged from `Option<[u8; 32]>`.
    pub key_image: Option<KeyImage>,
    // The F14 awaiting-confirmation lock (`DAEMON_SUBMIT_VERDICT.md`
    // §2.6) formerly lived here as a persisted field. PR-SJ-1b retired
    // it (`WALLET_SEND_RECORD.md` C2 / P3-1a): the journal owns the
    // dispatch facts, and consumers derive the lock set on demand via
    // `SendJournalBlock::spend_locks`. `AwaitingConfirmation` is
    // now a runtime-only derived value, never persisted.
    /// Canonical txid of the **confirmed** transaction that spent this
    /// output — the WI-RPC-3 spend-quadruple leg (F-9,
    /// `docs/api/wallet_rpc.yaml` OUTBOUND PREREQUISITE).
    ///
    /// Set together with `spent` and `spent_height` by
    /// [`Self::confirm_spend`], which [`crate::ledger_indexes::LedgerIndexes::mark_spent`]
    /// calls when refresh observes the spend on-chain. Cleared by
    /// [`Self::clear_spend`] and [`Self::rewind_confirmed_spend`].
    /// `None` while a spend is merely in flight (`spent_height = None`).
    ///
    /// **Why it exists:** the wallet's own outbound transaction that
    /// produces *no* owned output (a no-change send) leaves no
    /// `TransferDetails` row carrying its txid. Without this field, the
    /// retained per-tx secret in `tx_meta.tx_keys` would lose its last
    /// live reference at confirmation and the I-2 orphan invariant
    /// (`tx-keys-no-orphans`) would force the secret's deletion — killing
    /// OUTBOUND tx-proof generation for exactly the txs that need it.
    /// The spent rows' `spending_tx_hash` is the rescan-coherent chain
    /// reference: it is rebuilt from chain data by any rescan (the spend
    /// is observed on-chain), so `tx_keys` retention survives
    /// `rescan_blockchain` without a special case.
    #[serde(default)]
    pub spending_tx_hash: Option<TxHash>,

    // ── M3b deterministic-handle pathway (per `STAGE_1_PR_3_M3B_PREFLIGHT.md`) ──
    //
    // These two fields replaced the five per-output secret fields
    // (`combined_shared_secret`, `ho`, `y`, `z`, `k_amount`) at M3d. The
    // engine re-derives the secrets from `(view_secret, source_ciphertext)`
    // at signing time; the orchestrator-resident `TransferDetails` carries
    // only the inputs to that re-derivation plus the handle that names the
    // output.
    /// On-chain hybrid X25519 + ML-KEM-768 ciphertext from the source
    /// transaction.
    ///
    /// **Non-secret** (broadcast in the transaction's `tx_extra`). The
    /// engine's deterministic-handle pathway
    /// (`shekyl_engine_core::engine::local_keys::LocalKeys::derive_primary_source_secrets_bundle`)
    /// consumes this field to re-derive `combined_ss` and the per-output
    /// secrets at signing time. Post-M3d, the orchestrator-side
    /// `TransferDetails` schema no longer carries those derived secrets;
    /// `source_ciphertext` is the single load-bearing input.
    ///
    /// `Option` for transitional shape: pre-M3b-scanned outputs lack
    /// this field and are re-populated by the engine post-pass at
    /// `engine::merge::populate_engine_handle_fields` after the
    /// scanned block is merged into the ledger. In a v4 store
    /// (`LEDGER_BLOCK_VERSION >= 4`, post-M3d) the engine post-pass
    /// runs unconditionally, so every persisted transfer carries
    /// `Some(...)`; the `Option` wrapping is retained because
    /// `from_wallet_output` constructs the record before the engine
    /// post-pass populates the field.
    #[serde(default)]
    pub source_ciphertext: Option<HybridCiphertext>,

    /// Deterministic 16-byte output handle
    /// (`shekyl_crypto_pq::handle::derive_output_handle(view_secret,
    /// tx_hash, output_index)`).
    ///
    /// **Non-secret** in the cryptographic sense (cSHAKE256 with a
    /// secret keying input is a PRF and discloses no view-secret
    /// material), but **wallet-private derivable** — only a holder of
    /// the wallet's `view_secret` can reproduce a handle. See
    /// `OutputHandle`'s "Non-secret status" and "Privacy-correlation
    /// note" docs; the handle is wallet-state-correlating and is not
    /// surfaced through public boundaries (logs, RPC, public errors).
    /// Persisted as a memo of the cSHAKE256 derivation so the
    /// orchestrator can use the handle as a stable opaque identifier
    /// in cross-engine bookkeeping (`HashMap<OutputHandle, _>`)
    /// without re-deriving from the view secret on every lookup.
    ///
    /// `Option` for transitional shape, same as `source_ciphertext`
    /// above.
    #[serde(default)]
    pub output_handle: Option<OutputHandle>,

    /// Block height at which the output becomes spendable (inserted into curve tree).
    /// `block_height + SPENDABLE_AGE`. The daemon has no tree path for immature
    /// outputs, so spending before this height would fail at FCMP++ proof generation.
    pub eligible_height: BlockHeight,

    // ── Engine management ──
    pub fcmp_precomputed_path: Option<FcmpPrecomputedPath>,

    /// How the published leaf stands against this key set
    /// (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5, `PL-D3` §6.2). Scan-derived, so a
    /// rescan re-derives it. [`LeafMark::Spendable`] is the row a scan did
    /// not classify and an output whose entry matched.
    #[serde(default)]
    pub leaf_mark: LeafMark,

    /// Receive-side bookkeeping attribution (FA-8, §5.7.9).
    #[serde(default)]
    pub receive_attribution: ReceiveAttribution,
}

impl TransferDetails {
    /// Why this output can never be spent, when it cannot.
    #[inline]
    #[must_use]
    pub fn unspendable(&self) -> Option<UnspendableReason> {
        self.leaf_mark.unspendable()
    }

    /// The published point is this key set's and the record is not.
    #[inline]
    #[must_use]
    pub fn record_differs(&self) -> bool {
        self.leaf_mark.record_differs()
    }

    /// Whether a send could use this output under `rule`, a resolved
    /// [`SpendHorizon`](crate::SpendHorizon): the
    /// [`Self::state`] classifier's `Spendable` (module
    /// [`crate::output_state`]). The lock map is journal-derived
    /// ([`crate::SendJournalBlock::spend_locks`]); taking
    /// [`InFlightSpendLocks`](crate::send_journal_block::InFlightSpendLocks),
    /// a type only that derivation can produce, keeps the §7.1 self-link
    /// check tied to the derivation at compile time.
    #[inline]
    #[must_use]
    pub fn is_spendable<R: crate::output_state::Rule>(
        &self,
        rule: R,
        spend_locks: &crate::send_journal_block::InFlightSpendLocks,
    ) -> bool {
        self.state(rule, spend_locks) == crate::output_state::OutputState::Spendable
    }

    /// The amount held in this output.
    ///
    pub fn amount(&self) -> AtomicUnits {
        self.commitment.amount()
    }

    /// This row's public facts ([`ReceivedOutput`]).
    #[must_use]
    pub fn received(&self) -> ReceivedOutput {
        ReceivedOutput {
            tx_hash: self.tx_hash,
            internal_output_index: self.internal_output_index,
            global_output_index: self.global_output_index,
            block_height: self.block_height,
            amount: self.amount(),
            spent: self.spent,
            spent_height: self.spent_height,
            leaf_mark: self.leaf_mark,
            receive_attribution: self.receive_attribution.clone(),
        }
    }

    /// Record that `spending_tx` spent this output in the block at `height`.
    ///
    /// The three spend fields move together. A confirmation is the spent
    /// mark, the block, and the transaction. This is the one write that
    /// sets them, for a wallet output and for an exit output alike.
    pub fn confirm_spend(&mut self, height: BlockHeight, spending_tx: TxHash) {
        self.spent = true;
        self.spent_height = Some(height);
        self.spending_tx_hash = Some(spending_tx);
    }

    /// Clear a spent mark. Returns whether one was set.
    pub fn clear_spend(&mut self) -> bool {
        if !self.spent {
            return false;
        }
        self.spent = false;
        self.spent_height = None;
        self.spending_tx_hash = None;
        true
    }

    /// Drop a confirmation mined at or above `fork`.
    ///
    /// A spend with no block (`spent_height` is `None`) is in flight and
    /// stays: a reorg of confirmed blocks does not touch a spend that was
    /// never in one.
    pub fn rewind_confirmed_spend(&mut self, fork: BlockHeight) {
        if self.spent_height.is_some_and(|height| height >= fork) {
            let _cleared = self.clear_spend();
        }
    }
}

// ---------------------------------------------------------------------------
// `postcard-schema` support — delegated to a mirror struct whose Rust field
// types match the *wire* layout produced by the `#[serde(with = "...")]`
// helpers in `serde_helpers`. `postcard_schema`'s derive only respects
// `#[serde(rename)]`; it does NOT see `#[serde(with)]`, so a naive derive on
// `TransferDetails` would emit a schema that calls `<EdwardsPoint as Schema>`
// — a type that deliberately has no `Schema` impl (curve crates are
// no-std-first and do not depend on postcard-schema). The mirror approach
// produces a schema that is *wire-accurate* (every curve/scalar/commitment
// field appears as a length-prefixed byte sequence, matching what
// `serde_bytes::Bytes::new(&[u8; N])` produces on the wire) and keeps
// `TransferDetails` itself free of schema-compatibility concerns.
//
// The mirror is private, never instantiated: only its associated `SCHEMA`
// constant is read (once, by the snapshot-assertion test). Fields are
// `Vec<u8>` rather than `serde_bytes::ByteBuf` because `Vec<u8>` has an
// upstream `Schema` impl and is wire-identical to `serde_bytes::Bytes` in
// postcard (both emit `varint(len) || bytes`).

#[derive(postcard_schema::Schema)]
#[allow(dead_code)]
struct TransferDetailsSchema {
    tx_hash: [u8; 32],
    internal_output_index: u64,
    global_output_index: u64,
    block_height: u64,
    // EdwardsPoint via `edwards_point_bytes` — compressed-Y 32 bytes.
    key: Vec<u8>,
    // The commitment's point and amount; no mask.
    commitment: OutputCommitment,
    payment_id: Option<crate::payment_id::PaymentId>,
    spent: bool,
    spent_height: Option<u64>,
    key_image: Option<[u8; 32]>,
    // `TxHash` is a transparent 32-byte-array newtype on the wire.
    spending_tx_hash: Option<[u8; 32]>,
    // Non-secret on-chain payloads; reference the workspace types
    // directly (their `postcard_schema::Schema` derives lock the wire
    // shape from the source side per
    // `STAGE_1_PR_3_M3B_PREFLIGHT.md` §2 D3 disposition α).
    source_ciphertext: Option<HybridCiphertext>,
    output_handle: Option<OutputHandle>,
    eligible_height: u64,
    fcmp_precomputed_path: Option<FcmpPrecomputedPath>,
    leaf_mark: LeafMark,
    receive_attribution: ReceiveAttribution,
}

impl postcard_schema::Schema for TransferDetails {
    // Delegate to the wire-accurate mirror but rename the top-level type
    // back to `TransferDetails` so the snapshot reads naturally.
    const SCHEMA: &'static postcard_schema::schema::NamedType =
        &postcard_schema::schema::NamedType {
            name: "TransferDetails",
            ty: <TransferDetailsSchema as postcard_schema::Schema>::SCHEMA.ty,
        };
}

impl Zeroize for TransferDetails {
    fn zeroize(&mut self) {
        self.tx_hash.zeroize();
        self.internal_output_index.zeroize();
        self.global_output_index.zeroize();
        self.block_height.zeroize();
        self.key.zeroize();
        self.commitment.zeroize();
        self.spent.zeroize();
        self.spent_height.zeroize();
        self.key_image.zeroize();
        // `Option<TxHash>::zeroize` wipes the inner hash and resets the
        // tag to `None`, matching the sibling `Option` fields.
        self.spending_tx_hash.zeroize();
        // `source_ciphertext` and `output_handle` are non-secret — see
        // the field docs above. `HybridCiphertext` is on-chain public
        // data; `OutputHandle` is wallet-private-derivable from any
        // view secret and is correlation-sensitive only at the
        // boundary (logs / RPC) per its "Privacy-correlation note".
        // Neither is wiped here; doing so would require giving them
        // `Zeroize` impls we deliberately omit at the source. Per-output
        // spend secrets formerly held on this struct (M3a–M3c era's
        // `combined_shared_secret`, `ho`, `y`, `z`, `k_amount`) were
        // removed in M3d; the engine re-derives them from
        // `(view_secret, source_ciphertext)` and wipes them inside
        // its own boundary.
        self.eligible_height.zeroize();
        if let Some(ref mut path) = self.fcmp_precomputed_path {
            path.reference_block.zeroize();
            path.path_blob.zeroize();
        }
    }
}

impl Drop for TransferDetails {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for TransferDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferDetails")
            .field("tx_hash", &hex::encode(self.tx_hash))
            .field("internal_output_index", &self.internal_output_index)
            .field("global_output_index", &self.global_output_index)
            .field("block_height", &self.block_height)
            .field("amount", &self.amount())
            .field("spent", &self.spent)
            .field("eligible_height", &self.eligible_height)
            .field("leaf_mark", &self.leaf_mark)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod eligible_height_tests {
    use super::*;

    fn h(raw: u64) -> BlockHeight {
        BlockHeight::from_raw(raw)
    }

    /// Baseline: no additional timelock → `block + SPENDABLE_AGE`.
    #[test]
    fn baseline_is_spendable_age() {
        assert_eq!(
            eligible_height(h(100), Timelock::None),
            h(100) + SPENDABLE_AGE
        );
    }

    /// A coinbase-shaped block timelock (`unlock_time = height + 60`, the
    /// consensus-enforced shape) floors the result above the flat
    /// `+SPENDABLE_AGE` — the channel through which coinbase maturity
    /// reaches both consumers of this function (GF4b-6 §3.6).
    #[test]
    fn coinbase_shaped_timelock_floors() {
        assert_eq!(
            eligible_height(h(100), Timelock::Block(h(160))),
            h(160),
            "block timelock (160) floors above block + SPENDABLE_AGE (110)"
        );
    }

    /// A timelock at or below the spendable-age maturity is subsumed by it.
    #[test]
    fn low_timelock_is_subsumed() {
        assert_eq!(
            eligible_height(h(100), Timelock::Block(h(105))),
            h(100) + SPENDABLE_AGE
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::Scalar;

    fn sample() -> TransferDetails {
        TransferDetails {
            tx_hash: shekyl_types::TxHash::from_bytes([0xAB; 32]),
            internal_output_index: shekyl_types::OutputIndexInTx::from_raw(3),
            global_output_index: shekyl_types::GlobalOutputIndex::from_raw(1234),
            block_height: shekyl_types::BlockHeight::from_raw(100),
            key: ED25519_BASEPOINT_POINT,
            commitment: crate::OutputCommitment::of(&shekyl_curve_primitives::Commitment::new(
                Scalar::ONE,
                1_000_000,
            )),
            payment_id: None,
            spent: false,
            spent_height: None,
            key_image: None,
            spending_tx_hash: None,
            source_ciphertext: None,
            output_handle: None,
            eligible_height: shekyl_types::BlockHeight::from_raw(110),
            leaf_mark: LeafMark::Spendable,
            fcmp_precomputed_path: None,
            receive_attribution: ReceiveAttribution::default(),
        }
    }

    #[test]
    fn json_roundtrip_minimal() {
        let td = sample();
        let s = serde_json::to_string(&td).unwrap();
        let back: TransferDetails = serde_json::from_str(&s).unwrap();
        assert_eq!(td.tx_hash, back.tx_hash);
        assert_eq!(td.key.compress(), back.key.compress());
        assert_eq!(td.commitment, back.commitment);
    }

    #[test]
    fn postcard_roundtrip_with_handle_fields() {
        // Post-M3d (per `STAGE_1_PR_3_M3D_PREFLIGHT.md` §3.3), the
        // `TransferDetails` schema no longer carries the five legacy
        // secret-bearing fields (`combined_shared_secret`, `ho`, `y`,
        // `z`, `k_amount`); the engine re-derives the secrets from
        // `(view_secret, source_ciphertext)` at signing time. The
        // load-bearing Option-valued fields that this round-trip needs
        // to pin are the M3b deterministic-handle pathway memos
        // (`source_ciphertext`, `output_handle`) plus the long-standing
        // `key_image` / spend-state shape — same coverage shape as the
        // pre-M3d `postcard_roundtrip_with_secrets` test, retargeted at
        // the surviving Option-valued fields.
        let mut td = sample();
        td.source_ciphertext = Some(HybridCiphertext {
            x25519: [0xA5; 32],
            ml_kem: vec![0xC3; 1088],
        });
        td.output_handle = Some(shekyl_crypto_pq::handle::derive_output_handle(
            &[0x77; 32],
            &td.tx_hash,
            td.internal_output_index.to_raw(),
        ));
        td.key_image = Some(KeyImage::from_canonical_bytes([7u8; 32]));
        td.spent = true;
        td.spent_height = Some(shekyl_types::BlockHeight::from_raw(200));

        let bytes = postcard::to_allocvec(&td).unwrap();
        let back: TransferDetails = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(
            td.source_ciphertext.as_ref().map(|c| &c.x25519),
            back.source_ciphertext.as_ref().map(|c| &c.x25519)
        );
        assert_eq!(
            td.source_ciphertext.as_ref().map(|c| c.ml_kem.as_slice()),
            back.source_ciphertext.as_ref().map(|c| c.ml_kem.as_slice())
        );
        assert_eq!(td.output_handle, back.output_handle);
        assert_eq!(td.key_image, back.key_image);
        assert_eq!(td.spent, back.spent);
        assert_eq!(td.spent_height, back.spent_height);
    }
}
