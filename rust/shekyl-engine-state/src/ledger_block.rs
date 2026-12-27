// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Ledger block — the transfers cache + blockchain tip + reorg window
//! used by the scanner to resume after a restart.
//!
//! This is the first of four typed blocks that together make up the
//! `.wallet` side of the two-file wallet envelope (commits 2d–2g):
//!
//! * [`LedgerBlock`] — this module: on-chain-derived scanner state.
//! * `BookkeepingBlock` (2e) — primary label and external address book.
//! * `TxMetaBlock` (2f) — per-transaction keys, notes, and the
//!   scanned-pool cache.
//! * `SyncStateBlock` (2g) — unconfirmed / confirmed tx tracking plus
//!   background-sync view, aggregated into a top-level `WalletLedger`
//!   along with bundle-shape versioning.
//!
//! # Wire format
//!
//! Postcard (`serde`-compatible binary format). All sub-types derive
//! `Serialize`/`Deserialize` and produce compact, byte-stable output;
//! large homogeneous fields (`transfers`, `reorg_blocks.blocks`) were
//! the deciding factor for picking postcard over JSON per
//! `.cursor/rules/142-serialization-policy.mdc` (added in 2n).
//!
//! # Secret discipline
//!
//! [`TransferDetails`] already wraps its HKDF-derived scalars in
//! [`zeroize::Zeroizing`] and refuses to implement `Clone` to prevent
//! silent duplication of those secrets; the orchestrator that owns
//! the decrypted ledger bytes (commit 2h) is responsible for holding
//! them in a `Zeroizing<Vec<u8>>` until the block has been deserialized.
//!
//! # What is *not* in this block
//!
//! * Runtime lookup indexes (`LedgerIndexes`) — rebuilt from this block
//!   at open; never persisted. (The claim-era `StakerPoolState` accrual
//!   cache that once shared this note was retired with the
//!   confidential-staking sweep.)

use serde::{Deserialize, Serialize};
use shekyl_types::{BlockHash, BlockHeight, ChainCount};
use shekyl_units::AtomicUnits;

use crate::{error::WalletLedgerError, transfer::TransferDetails};

/// Schema version of the ledger block.
///
/// V3.0 ships version `10`. Every superseded version is documented for
/// audit-trail purposes:
///
/// - Version `1` (pre-flat-namespace) carried a two-field
///   `SubaddressIndex { account, address }` inside every
///   `TransferDetails`; the flatten to `SubaddressIndex(u32)` reaches
///   `LedgerBlock`'s on-disk bytes through the `transfers` vec, which
///   bumped the version to `2`.
/// - Version `2` was the pre-M3b shape: each `TransferDetails`
///   persisted `combined_shared_secret`, `ho`, `y`, `z`, `k_amount`
///   inline as the canonical re-derivation source.
/// - Version `3` adds `TransferDetails::source_ciphertext` and
///   `TransferDetails::output_handle` (M3b deterministic-handle pathway).
/// - Version `4` removes the M3a–M3c per-output secret fields from
///   `TransferDetails` (M3d).
/// - Version `5` removes `TransferDetails::subaddress` per FA-2 End-state 5
///   (`SUBADDRESS_UNDER_PQC.md` §5.7.4).
/// - Version `6` adds `TransferDetails::receive_attribution`
///   (FA-8, §5.7.9).
/// - Version `7` retires the confidential-staking (claim-era) fields
///   (PR-3 of the staking sweep).
/// - Version `8` adds `TransferDetails::awaiting_confirmation` — the
///   F14 persisted awaiting-confirmation lock
///   (`DAEMON_SUBMIT_VERDICT.md` §2.6).
/// - Version `9` adds `TransferDetails::spending_tx_hash` — the WI-RPC-3
///   spend-quadruple leg (F-9): the confirmed spending txid recorded so
///   `tx_meta.tx_keys` retention stays I-2-live for no-change outbound
///   transactions.
/// - Version `10` removes
///   `TransferDetails::awaiting_confirmation` (PR-SJ-1b,
///   `WALLET_SEND_RECORD.md` P3-1a): the F14 lock is a journal-derived
///   fact (`SendJournalBlock::spend_locks`), no longer persisted on the
///   scan-derived row.
/// - Version `11` adds `TransferDetails::unspendable` — the
///   scan-time received-but-unspendable classification (`PL-D3`,
///   `FCMP_SPEND_LINKABILITY.md` §6.2): the output's published `0x07`
///   entry did not open to the wallet's own derivation.
/// - Version `12` retypes [`BlockchainTip::synced_height`]
///   and [`ReorgBlocks`] heights from bare `u64` to [`BlockHeight`]
///   (height-semantics Phase 2e, C2; postcard bytes of the transparent
///   `u64` are identical; the schema type-name change still bumps per
///   rule 142). Pre-genesis: refuse, don't migrate.
/// - Version `13` retypes [`ReorgBlocks`] hashes and
///   [`BlockchainTip::tip_hash`] from `[u8; 32]` to [`BlockHash`], so the
///   snapshot id's preimage takes block hashes by type
///   (`shekyl/snapshot-id-v1`, `DOMAIN_BINDING_RATCHET.tsv`) and the tip
///   and the window it is checked against are one type. The postcard bytes
///   of the transparent
///   array are identical; the schema type-name change still bumps per
///   rule 142. Pre-genesis: refuse, don't migrate.
/// - Version `14` adds the multisig receive refusals to
///   [`crate::transfer::UnspendableReason`]. Each refusal keeps its own
///   variant. A version-13 block is refused; pre-genesis does not migrate it.
/// - Version `15` removes `TransferDetails::frozen`: the
///   wallet has no user-set hold on outputs (`V3_WALLET_DECISION_LOG.md`,
///   2026-11-15). A version-14 block is refused; pre-genesis does not
///   migrate it.
/// - Version `16` makes [`LedgerBlock::tip`] an `Option`:
///   a wallet that has scanned nothing has no tip, and a tip always holds
///   a height and the hash of the block at it. Height 0 named both
///   "nothing scanned" and "block 0 scanned", so a fresh wallet started
///   its scan at block 1 and never saw the genesis allocations (rule 43).
///   A version-15 block is refused; pre-genesis does not migrate it, and
///   the wallet is restored from its seed.
/// - Version `17` adds [`LedgerBlock::exit_transfers`]: the
///   outputs a release paid to a slot's exit keys
///   (`REGISTERED_EXIT_OUTPUTS.md`). They are part of this view, under the
///   same tip, and in a list of their own, so that nothing that walks
///   [`LedgerBlock::transfers`] can select one. A version-16 block is
///   refused; pre-genesis does not migrate it, and a rescan rebuilds it.
/// - Version `18` removes `TransferDetails::key_offset`: no
///   reader ever had one, and the scan that found an output keeps it in the
///   key owner with the output's other derived secrets (`OWNERSHIP_ROUND.md`
///   `OW-R5` package 3). A version-17 block is refused; pre-genesis does not
///   migrate it, and a rescan rebuilds it.
/// - Version `19` (this version) keeps an output's commitment as its point
///   and amount ([`crate::OutputCommitment`]) where it kept the opening, so
///   no row holds the mask: a spend derives it in the key owner from the
///   output's secrets. A version-18 block is refused; pre-genesis does not
///   migrate it, and a rescan rebuilds it.
///
/// Any field addition / removal / renaming inside the block, or any
/// transitive change in a nested type's serialized shape, bumps this;
/// loads that see a different version refuse rather than migrate, per
/// the `.cursor/rules/15-deletion-and-debt.mdc` "no in-Shekyl
/// migration code" rule (Shekyl is pre-genesis; `rm -rf ~/.shekyl` is
/// the migration path).
pub const LEDGER_BLOCK_VERSION: u32 = 19;

/// The most recently scanned block — "where the wallet is" on the
/// chain. A wallet that has scanned nothing has no tip
/// (`Option<BlockchainTip>` is `None`), so a tip always names a block.
///
/// The scanner advances this every block, whether the block contained
/// wallet-relevant outputs or not. On reload, it is cross-checked
/// against `reorg_blocks.last()` for consistency (a mismatch indicates
/// disk corruption, not a reorg, and is handled by the orchestrator).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct BlockchainTip {
    /// Highest block height the scanner has processed — the newest
    /// ingested block's own height (an inclusive ordinal), not a count.
    pub synced_height: BlockHeight,
    /// Hash of the block at `synced_height`.
    pub tip_hash: BlockHash,
}

impl BlockchainTip {
    /// The tip at `synced_height`, whose block hashes to `tip_hash`.
    pub const fn new(synced_height: BlockHeight, tip_hash: BlockHash) -> Self {
        Self {
            synced_height,
            tip_hash,
        }
    }
}

/// Rolling window of `(height, block_hash)` pairs used for reorg
/// detection. Sorted strictly ascending by height; duplicates at a
/// given height are *not* allowed.
///
/// How long the window is is the caller's policy
/// ([`Self::retain_recent`]). This module does not truncate on load, so
/// a record written under a larger window still opens under this block
/// version, and the next successful merge trims it. Monotonicity is the
/// writer's invariant — `LedgerBlock::check_version` verifies only the
/// version field, so a corrupt or non-monotonic sequence will be caught
/// by the runtime's `check_invariants`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct ReorgBlocks {
    /// The `(height, block_hash)` pairs. Strictly ascending by height.
    pub blocks: Vec<(BlockHeight, BlockHash)>,
}

impl ReorgBlocks {
    /// The highest `(height, hash)` pair, or `None` if empty.
    pub fn last(&self) -> Option<&(BlockHeight, BlockHash)> {
        self.blocks.last()
    }

    /// Number of blocks in the window.
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// `true` when no blocks have been recorded.
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Keep the newest `window` entries. `window == 0` clears the record.
    ///
    /// `window` is a block count. A count this process cannot index is
    /// longer than any `Vec`, so the record is kept whole.
    ///
    /// The entries are strictly ascending, so the tail is the newest.
    /// The length is the caller's policy; this type does not know the
    /// finality window.
    pub fn retain_recent(&mut self, window: u64) {
        let Some(keep) = usize::try_from(window).ok() else {
            return;
        };
        let overflow = self.blocks.len().saturating_sub(keep);
        if overflow > 0 {
            self.blocks.drain(..overflow);
        }
    }
}

/// The ledger block. Scanner-derived on-chain state that persists to
/// the `.wallet` file. See module docs for scope, versioning, wire
/// format, and secret discipline.
#[derive(Debug, Serialize, Deserialize, postcard_schema::Schema)]
pub struct LedgerBlock {
    /// Per-block schema version. Always [`LEDGER_BLOCK_VERSION`] on
    /// construction; rejected on load if it does not match.
    pub block_version: u32,

    /// Scanned transfers owned by this wallet. See
    /// [`crate::transfer::TransferDetails`] for the per-entry shape;
    /// note that `TransferDetails` is deliberately **not** `Clone` —
    /// construct a `LedgerBlock` by moving transfers in.
    pub transfers: Vec<TransferDetails>,

    /// What releases paid to this wallet's exit keys, in scan order. See
    /// [`ExitTransfer`]. Nothing that selects coins for a send reads this
    /// list; only the drain to the Principal does.
    pub exit_transfers: Vec<ExitTransfer>,

    /// Current scan pointer. `None` until the first block is scanned.
    pub tip: Option<BlockchainTip>,

    /// Rolling `(height, hash)` window used for reorg detection. The
    /// refresh trims it with [`ReorgBlocks::retain_recent`] after a
    /// successful merge.
    pub reorg_blocks: ReorgBlocks,
}

/// One of the wallet's key sets.
///
/// Named by what the keys are for, so that an operation which today
/// serves one set can serve another without a second operation. It holds
/// no key: it says which list of [`LedgerBlock`] an output is in
/// ([`LedgerBlock::outputs_of`]) and which keys sign for it.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    postcard_schema::Schema,
)]
pub enum KeySet {
    /// The wallet's own keys: the address the user gives out.
    Principal,
    /// The exit keys of one staking slot.
    ExitSlot(u32),
}

/// One output a release paid to a slot's exit keys
/// (`REGISTERED_EXIT_OUTPUTS.md`; `STAKING_SERVICE.md` §7).
///
/// The wallet takes these from the release transaction itself, which it
/// knows by its bond input, and from no other transaction
/// (`STAKING_SERVICE.md` `STS-F18`): an output copied under the same keys
/// into another transaction never becomes a row.
///
/// The row is spent under the slot's exit keys, never the wallet's own,
/// which is why it is not a [`TransferDetails`] in
/// [`LedgerBlock::transfers`]: every reader of that list assumes the
/// wallet's own keys.
#[derive(Debug, Serialize, Deserialize, postcard_schema::Schema)]
pub struct ExitTransfer {
    /// The slot whose exit keys own the output.
    pub slot: u32,
    /// The output, as the scan under those keys recovered it.
    pub details: TransferDetails,
    /// The release published this output's leaf point and another record
    /// beside it (`REGISTERED_EXIT_OUTPUTS.md` `REO-Q3`). The registered
    /// hash covers the point and not the record, so a release can do this.
    /// The output is reported and stays spendable: `details.unspendable`
    /// is `None` for it.
    ///
    /// The report today is one warn line when the row joins the ledger
    /// ([`LedgerIndexes::ingest_exit_transfers`](crate::LedgerIndexes::ingest_exit_transfers)).
    /// Nothing else reads the flag. The alarm the person sees, and what it
    /// tells them to do, are Crypto Audit's Round 1 on `REO-Q3`
    /// (`PQ_OUTPUT_KEY_CUSTODY.md` `OKC-Q1`); that round's build reads
    /// this flag or replaces it.
    pub record_differs: bool,
}

/// C7 (`docs/design/WALLET_SEND_RECORD.md` §2): **`LedgerBlock` holds
/// only scan-derived types.** `reset_scan_derived_state` reconstructs
/// this block wholesale on rescan — "a field added to it later is then
/// reset because it exists" — so a dispatch-authored type placed here is
/// not a design choice but data loss. This marker makes the
/// classification compiler-enforced: every field type of [`LedgerBlock`]
/// must implement [`ScanDerived`], asserted by
/// the compile-time check below, so adding a
/// field of an unmarked type fails to compile instead of failing at the
/// next rescan.
///
/// PR-SJ-1b retired the only known field-level exception
/// (`TransferDetails::awaiting_confirmation`): F14 locks are derived
/// from the sibling send-journal block, so every field of
/// [`LedgerBlock`] is scan-derived again.
pub trait ScanDerived {}

impl ScanDerived for u32 {} // block_version
impl ScanDerived for Vec<TransferDetails> {}
impl ScanDerived for TransferDetails {}
impl ScanDerived for Vec<ExitTransfer> {}
impl ScanDerived for BlockchainTip {}
impl ScanDerived for Option<BlockchainTip> {}
impl ScanDerived for ReorgBlocks {}

/// Compile-time C7 enforcement: one line per [`LedgerBlock`] field, in
/// declaration order. Extending the struct without extending this list
/// (with a `ScanDerived` type) fails to compile.
const _LEDGER_BLOCK_HOLDS_ONLY_SCAN_DERIVED_TYPES: () = {
    const fn assert_scan_derived<T: ScanDerived>() {}
    assert_scan_derived::<u32>(); // block_version
    assert_scan_derived::<Vec<TransferDetails>>(); // transfers
    assert_scan_derived::<Vec<ExitTransfer>>(); // exit_transfers
    assert_scan_derived::<Option<BlockchainTip>>(); // tip
    assert_scan_derived::<ReorgBlocks>(); // reorg_blocks
};

impl LedgerBlock {
    /// Construct a fresh, empty ledger block at the current version.
    pub fn empty() -> Self {
        Self {
            block_version: LEDGER_BLOCK_VERSION,
            transfers: Vec::new(),
            exit_transfers: Vec::new(),
            tip: None,
            reorg_blocks: ReorgBlocks::default(),
        }
    }

    /// Assemble a `LedgerBlock` from its parts. Moves `transfers` in
    /// because [`TransferDetails`] is not `Clone` — a caller holding a
    /// `&RuntimeWalletState` must therefore drive a snapshot through
    /// serialization (see commit 2h's orchestrator for the pattern).
    pub fn new(
        transfers: Vec<TransferDetails>,
        tip: Option<BlockchainTip>,
        reorg_blocks: ReorgBlocks,
    ) -> Self {
        Self {
            block_version: LEDGER_BLOCK_VERSION,
            transfers,
            exit_transfers: Vec::new(),
            tip,
            reorg_blocks,
        }
    }

    /// Serialize to postcard bytes.
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, WalletLedgerError> {
        postcard::to_allocvec(self).map_err(Into::into)
    }

    /// Deserialize from postcard bytes produced by
    /// [`LedgerBlock::to_postcard_bytes`].
    /// **Refuses a version mismatch before decoding the body**, so a blob
    /// written by another schema version reports its version rather than
    /// surfacing as a codec error (see [`crate::version_gate`]).
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, WalletLedgerError> {
        // Version first, body second — see [`crate::version_gate`]: postcard
        // carries no framing, so a stale blob decoded under the current
        // declaration fails as corruption before any post-decode check can
        // name the version. The gate reads only the leading varint.
        crate::version_gate::gate_leading_version(bytes, "ledger", LEDGER_BLOCK_VERSION)?;
        Ok(postcard::from_bytes(bytes)?)
    }

    /// Version gate. Called automatically by [`Self::from_postcard_bytes`];
    /// exposed publicly so the `WalletLedger` aggregator (commit 2g) can
    /// fan out the same check across every block in the bundle.
    pub fn check_version(&self) -> Result<(), WalletLedgerError> {
        crate::version_gate::gate_version(self.block_version, "ledger", LEDGER_BLOCK_VERSION)
    }

    // -- Read-only queries (moved from RuntimeWalletState) -----------------

    /// The current synced **tip height** (== `tip.synced_height`) — the
    /// newest ingested block's own height (an inclusive ordinal, set
    /// alongside that block's `tip_hash`), NOT a block count. `None` when
    /// the wallet has scanned nothing, never a height that reads as genesis.
    ///
    /// Contrast the `P`-scan cursor's same-named `synced_height`, which
    /// is an **exclusive-end ordinal** (C6 `next_height`: last verified
    /// block is `block[synced_height − 1]`, covered range `[0,
    /// synced_height)`). Both fields are [`BlockHeight`] after
    /// height-semantics Phase 2e; they are not interchangeable. A
    /// consumer anchoring spendability off this value uses it as the
    /// tip directly (the transfer path's `chain_tip` does).
    ///
    /// ```compile_fail
    /// // HEIGHT_SEMANTICS.md C9: ledger tip is ordinal, not a count.
    /// fn needs_count(_: shekyl_types::ChainCount) {}
    /// needs_count(shekyl_engine_state::LedgerBlock::empty().height().unwrap());
    /// ```
    pub fn height(&self) -> Option<BlockHeight> {
        self.tip.map(|tip| tip.synced_height)
    }

    /// The chain count this wallet is synced through: `0` when it has
    /// never scanned a block, otherwise the newest ingested block's height
    /// plus one. The same quantity as the daemon's block count (its
    /// `chain_height` reply plus one, `shekyl_rpc_client::Rpc::get_height`),
    /// so the two compare directly. `None` only for a tip at `u64::MAX`,
    /// which no chain can reach and only a corrupt file can hold.
    pub fn synced_count(&self) -> Option<ChainCount> {
        match self.tip {
            None => Some(ChainCount::ZERO),
            Some(tip) => ChainCount::with_tip(tip.synced_height),
        }
    }

    /// The height of the next block to scan: genesis for a wallet that
    /// has scanned nothing, otherwise the block after the tip. The one
    /// derivation every scan start reads. `None` only for a tip at
    /// `u64::MAX`, which only a corrupt file can hold.
    pub fn next_scan_height(&self) -> Option<BlockHeight> {
        self.synced_count().map(ChainCount::next_height)
    }

    /// All tracked transfers as a slice.
    pub fn transfers(&self) -> &[TransferDetails] {
        &self.transfers
    }

    /// The outputs releases paid to this wallet's exit keys.
    pub fn exit_transfers(&self) -> &[ExitTransfer] {
        &self.exit_transfers
    }

    /// The outputs `key_set` owns: the one place a key set is turned into
    /// a list. An output is in exactly one of them, so a reader that names
    /// its key set never finds another set's output.
    pub fn outputs_of(&self, key_set: KeySet) -> impl Iterator<Item = &TransferDetails> + '_ {
        let (own, exit) = match key_set {
            KeySet::Principal => (Some(self.transfers.iter()), None),
            KeySet::ExitSlot(slot) => (
                None,
                Some(
                    self.exit_transfers
                        .iter()
                        .filter(move |held| held.slot == slot)
                        .map(|held| &held.details),
                ),
            ),
        };
        own.into_iter().flatten().chain(exit.into_iter().flatten())
    }

    /// Every output the ledger holds, with the key set that owns it: for
    /// a reader that follows a transaction across the key sets, and says
    /// so. A reader of one key set's outputs asks [`Self::outputs_of`].
    pub fn held_outputs(&self) -> impl Iterator<Item = (KeySet, &TransferDetails)> + '_ {
        self.transfers
            .iter()
            .map(|td| (KeySet::Principal, td))
            .chain(
                self.exit_transfers
                    .iter()
                    .map(|held| (KeySet::ExitSlot(held.slot), &held.details)),
            )
    }

    /// Number of tracked transfers.
    pub fn transfer_count(&self) -> usize {
        self.transfers.len()
    }

    /// Get the stored block hash for the given height, if it is
    /// inside the reorg window.
    pub fn block_hash_at(&self, height: BlockHeight) -> Option<&BlockHash> {
        self.reorg_blocks
            .blocks
            .iter()
            .rev()
            .find(|(h, _)| *h == height)
            .map(|(_, hash)| hash)
    }

    /// Get unspent transfers whose spend is not already
    /// network-exposed.
    ///
    /// Outputs under an F14 awaiting-confirmation lock (§2.6) are excluded,
    /// matching [`TransferDetails::is_spendable`]: their spend is already
    /// broadcast, so treating them as unspent/available would invite a second
    /// tx bearing the same key image (the §7.1 self-linkage the lock prevents).
    /// The lock set is journal-derived (PR-SJ-1b) and caller-supplied —
    /// `SendJournalBlock::spend_locks` on the sibling block this
    /// scan-derived block cannot see (C7).
    pub fn unspent_transfers(
        &self,
        spend_locks: &crate::send_journal_block::InFlightSpendLocks,
    ) -> Vec<&TransferDetails> {
        self.transfers
            .iter()
            .filter(|td| !td.spent && !spend_locks.contains(td.global_output_index))
            .collect()
    }

    /// The outputs a send could use at `horizon`, with an optional
    /// minimum-amount filter: the classifier's `Spendable`
    /// ([`TransferDetails::is_spendable`]). `spend_locks` is the
    /// journal-derived lock map (see [`Self::unspent_transfers`]).
    pub fn spendable_outputs(
        &self,
        horizon: crate::output_state::SpendHorizon,
        min_amount: Option<AtomicUnits>,
        spend_locks: &crate::send_journal_block::InFlightSpendLocks,
    ) -> Vec<(usize, &TransferDetails)> {
        use crate::output_state::SpendReadiness;
        match horizon.readiness() {
            SpendReadiness::TreeOnly(r) => self.spendable_outputs_by(r, min_amount, spend_locks),
            SpendReadiness::TreeAndDepth(r) => {
                self.spendable_outputs_by(r, min_amount, spend_locks)
            }
        }
    }

    /// [`Self::spendable_outputs`]'s walk under one resolved rule.
    fn spendable_outputs_by<R: crate::output_state::Readiness>(
        &self,
        readiness: R,
        min_amount: Option<AtomicUnits>,
        spend_locks: &crate::send_journal_block::InFlightSpendLocks,
    ) -> Vec<(usize, &TransferDetails)> {
        self.transfers
            .iter()
            .enumerate()
            .filter(|(_, td)| {
                if !td.is_spendable(readiness, spend_locks) {
                    return false;
                }
                if let Some(min) = min_amount {
                    if td.amount() < min {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    // -- Mutators on transfer-only state ------------------------------------

    /// Get a mutable reference to a transfer by index. The caller is
    /// responsible for invoking
    /// [`crate::ledger_indexes::LedgerIndexes::check_after_mutation`]
    /// once finished if the mutation could disturb an indexed field
    /// (`key`, `key_image`).
    pub fn transfer_mut(&mut self, idx: usize) -> Option<&mut TransferDetails> {
        self.transfers.get_mut(idx)
    }
}

// ---------------------------------------------------------------------------
// Tests: byte-stable postcard round-trips, version refusal, and proptests
// that generate arbitrary tip / reorg windows. `TransferDetails` does not
// derive `PartialEq`, so transfer-bearing round-trips assert byte-stability
// (serialize -> bytes1 -> deserialize -> serialize -> bytes2; bytes1 ==
// bytes2) rather than value equality.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
    use proptest::prelude::*;
    use shekyl_crypto_pq::{handle::derive_output_handle, kem::HybridCiphertext};
    use shekyl_curve_primitives::Commitment;

    use crate::{payment_id::PaymentId, transfer::SPENDABLE_AGE};

    #[test]
    fn retain_recent_keeps_the_newest_tail() {
        let mut window = ReorgBlocks {
            blocks: (0u8..5)
                .map(|h| {
                    (
                        BlockHeight::from_raw(u64::from(h)),
                        BlockHash::from_bytes([h; 32]),
                    )
                })
                .collect(),
        };
        window.retain_recent(2);
        assert_eq!(
            window.blocks,
            vec![
                (BlockHeight::from_raw(3), BlockHash::from_bytes([3u8; 32])),
                (BlockHeight::from_raw(4), BlockHash::from_bytes([4u8; 32])),
            ]
        );
        window.retain_recent(10);
        assert_eq!(window.len(), 2);
        window.retain_recent(0);
        assert!(window.is_empty());
    }

    #[test]
    fn synced_count_is_the_daemon_count_of_the_scanned_chain() {
        let at =
            |tip: Option<BlockchainTip>| LedgerBlock::new(Vec::new(), tip, ReorgBlocks::default());
        assert_eq!(LedgerBlock::empty().synced_count(), Some(ChainCount::ZERO));
        assert_eq!(
            at(Some(BlockchainTip::new(
                BlockHeight::from_raw(0),
                BlockHash::from_bytes([7; 32])
            )))
            .synced_count(),
            Some(ChainCount::from_raw(1)),
        );
        assert_eq!(
            at(Some(BlockchainTip::new(
                BlockHeight::from_raw(1556),
                BlockHash::from_bytes([7; 32])
            )))
            .synced_count(),
            Some(ChainCount::from_raw(1557)),
        );
        assert_eq!(
            at(Some(BlockchainTip::new(
                BlockHeight::from_raw(u64::MAX),
                BlockHash::from_bytes([7; 32])
            )))
            .synced_count(),
            None,
        );
    }

    fn sample_transfer(seed: u8) -> TransferDetails {
        let tx_hash = [seed; 32];
        let internal_output_index = u64::from(seed);
        TransferDetails {
            tx_hash: shekyl_types::TxHash::from_bytes(tx_hash),
            internal_output_index: shekyl_types::OutputIndexInTx::from_raw(internal_output_index),
            global_output_index: shekyl_types::GlobalOutputIndex::from_raw(1_000 + u64::from(seed)),
            block_height: shekyl_types::BlockHeight::from_raw(100),
            key: ED25519_BASEPOINT_POINT,
            commitment: crate::OutputCommitment::of(&Commitment::new(
                Scalar::ONE,
                1_000_000 + u64::from(seed),
            )),
            payment_id: Some(PaymentId([seed; 8])),
            spent: false,
            spent_height: None,
            key_image: Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
                [seed ^ 0xFF; 32],
            )),
            // Exercise the Some leg of the spend-quadruple field in the
            // round-trip tests as well.
            spending_tx_hash: Some(shekyl_types::TxHash::from_bytes([seed.wrapping_add(5); 32])),
            // Post-M3d: per-output secrets are no longer persisted on
            // `TransferDetails`; the M3b deterministic-handle pathway
            // (`source_ciphertext`, `output_handle`) carries the
            // load-bearing Option-valued fields that the round-trip
            // test exercises. Using non-trivial seeded values here so
            // every roundtrip assertion is meaningful.
            source_ciphertext: Some(HybridCiphertext {
                x25519: [seed.wrapping_add(1); 32],
                ml_kem: vec![seed.wrapping_add(2); 1088],
            }),
            output_handle: Some(derive_output_handle(
                &[seed.wrapping_add(3); 32],
                &shekyl_types::TxHash::from_bytes(tx_hash),
                internal_output_index,
            )),
            eligible_height: shekyl_types::BlockHeight::from_raw(100) + SPENDABLE_AGE,
            unspendable: None,
            fcmp_precomputed_path: None,
            receive_attribution: crate::ReceiveAttribution::default(),
        }
    }

    #[test]
    fn empty_block_roundtrips_and_pins_version() {
        let b = LedgerBlock::empty();
        assert_eq!(b.block_version, LEDGER_BLOCK_VERSION);
        let bytes = b.to_postcard_bytes().expect("serialize");
        let back = LedgerBlock::from_postcard_bytes(&bytes).expect("deserialize");
        assert_eq!(back.block_version, LEDGER_BLOCK_VERSION);
        assert!(back.transfers.is_empty());
        assert_eq!(back.tip, None);
        assert_eq!(
            back.reorg_blocks.blocks,
            Vec::<(BlockHeight, BlockHash)>::new()
        );
    }

    #[test]
    fn populated_block_is_byte_stable() {
        let tip = Some(BlockchainTip::new(
            BlockHeight::from_raw(500),
            BlockHash::from_bytes([0xAA; 32]),
        ));
        let reorg = ReorgBlocks {
            blocks: vec![
                (
                    BlockHeight::from_raw(498),
                    BlockHash::from_bytes([0x10; 32]),
                ),
                (
                    BlockHeight::from_raw(499),
                    BlockHash::from_bytes([0x20; 32]),
                ),
                (
                    BlockHeight::from_raw(500),
                    BlockHash::from_bytes([0xAA; 32]),
                ),
            ],
        };
        let transfers = vec![sample_transfer(1), sample_transfer(2), sample_transfer(3)];

        let block = LedgerBlock::new(transfers, tip, reorg.clone());
        let bytes1 = block.to_postcard_bytes().expect("serialize1");
        let round = LedgerBlock::from_postcard_bytes(&bytes1).expect("deserialize");
        assert_eq!(round.block_version, LEDGER_BLOCK_VERSION);
        assert_eq!(round.tip, tip);
        assert_eq!(round.reorg_blocks, reorg);
        assert_eq!(round.transfers.len(), 3);
        let bytes2 = round.to_postcard_bytes().expect("serialize2");
        assert_eq!(bytes1, bytes2, "postcard encoding must be byte-stable");
    }

    #[test]
    fn populated_block_transfers_roundtrip_field_by_field() {
        let transfers = vec![sample_transfer(7), sample_transfer(8)];
        let block = LedgerBlock::new(
            transfers,
            Some(BlockchainTip::new(
                BlockHeight::from_raw(10),
                BlockHash::from_bytes([1u8; 32]),
            )),
            ReorgBlocks::default(),
        );

        // Snapshot representative fields *before* round-tripping. The
        // originals are then consumed by `to_postcard_bytes`. Post-M3d
        // (per `STAGE_1_PR_3_M3D_PREFLIGHT.md` §3.3): the legacy
        // secret-bearing fields have been removed from the schema; the
        // load-bearing Option-valued shape is now carried by the M3b
        // deterministic-handle pathway fields (`source_ciphertext`,
        // `output_handle`).
        let originals: Vec<_> = block
            .transfers
            .iter()
            .map(|t| {
                (
                    t.tx_hash,
                    t.internal_output_index,
                    t.global_output_index,
                    t.amount(),
                    t.key_image,
                    t.source_ciphertext.clone(),
                    t.output_handle,
                )
            })
            .collect();

        let bytes = block.to_postcard_bytes().expect("serialize");
        let back = LedgerBlock::from_postcard_bytes(&bytes).expect("deserialize");

        assert_eq!(back.transfers.len(), originals.len());
        for (orig, t) in originals.iter().zip(back.transfers.iter()) {
            assert_eq!(&t.tx_hash, &orig.0);
            assert_eq!(t.internal_output_index, orig.1);
            assert_eq!(t.global_output_index, orig.2);
            assert_eq!(t.amount(), orig.3);
            assert_eq!(t.key_image, orig.4);
            assert_eq!(
                t.source_ciphertext.as_ref().map(|c| &c.x25519),
                orig.5.as_ref().map(|c| &c.x25519)
            );
            assert_eq!(
                t.source_ciphertext.as_ref().map(|c| c.ml_kem.as_slice()),
                orig.5.as_ref().map(|c| c.ml_kem.as_slice())
            );
            assert_eq!(t.output_handle, orig.6);
        }
    }

    /// A ledger block as version 14 wrote it (`fixtures/ledger_block_v14.hex`:
    /// one transfer, carrying the `frozen` flag version 15 removed) is
    /// refused for its version, and the refusal names the remedy and what a
    /// restore does not bring back (rule 82). Bites if
    /// the body were decoded before the version: the v14 transfer's extra
    /// field would then fail as a decode error, which the wallet reports as
    /// a damaged file rather than an old one.
    #[test]
    fn a_version_14_block_is_refused_for_its_version_with_the_remedy() {
        let hex = include_str!("../fixtures/ledger_block_v14.hex").trim();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("the fixture is hex"))
            .collect();
        assert_eq!(bytes[0], 14, "the fixture leads with version 14");
        let err = LedgerBlock::from_postcard_bytes(&bytes).unwrap_err();
        let message = err.to_string();
        match err {
            WalletLedgerError::UnsupportedBlockVersion {
                block,
                file,
                binary,
            } => {
                assert_eq!((block, file, binary), ("ledger", 14, LEDGER_BLOCK_VERSION));
            }
            other => panic!("expected UnsupportedBlockVersion, got {other:?}"),
        }
        assert!(
            message.contains("restore the wallet from its seed"),
            "{message}"
        );
        assert!(
            message.contains(
                "your send history, proofs for earlier sends, notes and payment requests are \
                 not restored"
            ),
            "{message}"
        );
    }

    #[test]
    fn mismatched_block_version_is_refused() {
        let mut b = LedgerBlock::empty();
        b.block_version = 999;
        let bytes = b.to_postcard_bytes().expect("serialize");
        match LedgerBlock::from_postcard_bytes(&bytes).unwrap_err() {
            WalletLedgerError::UnsupportedBlockVersion {
                block,
                file,
                binary,
            } => {
                assert_eq!(block, "ledger");
                assert_eq!(file, 999);
                assert_eq!(binary, LEDGER_BLOCK_VERSION);
            }
            other => panic!("expected UnsupportedBlockVersion, got {other:?}"),
        }
    }

    #[test]
    fn truncated_postcard_input_is_refused() {
        let b = LedgerBlock::new(
            vec![sample_transfer(1)],
            Some(BlockchainTip::new(
                BlockHeight::from_raw(7),
                BlockHash::from_bytes([7; 32]),
            )),
            ReorgBlocks {
                blocks: vec![(BlockHeight::from_raw(7), BlockHash::from_bytes([7; 32]))],
            },
        );
        let bytes = b.to_postcard_bytes().expect("serialize");
        let chopped = &bytes[..bytes.len() / 2];
        assert!(matches!(
            LedgerBlock::from_postcard_bytes(chopped).unwrap_err(),
            WalletLedgerError::Postcard(_),
        ));
    }

    /// A wallet that has scanned nothing has no tip and starts at genesis;
    /// one that has scanned genesis has a tip at 0 and starts at block 1.
    /// Height 0 no longer stands for both (rule 43).
    #[test]
    fn nothing_scanned_starts_at_genesis_and_a_scanned_genesis_does_not() {
        let fresh = LedgerBlock::empty();
        assert_eq!(fresh.height(), None);
        assert_eq!(fresh.next_scan_height(), Some(BlockHeight::ZERO));
        let genesis = LedgerBlock::new(
            Vec::new(),
            Some(BlockchainTip::new(
                BlockHeight::ZERO,
                BlockHash::from_bytes([0; 32]),
            )),
            ReorgBlocks::default(),
        );
        assert_eq!(genesis.height(), Some(BlockHeight::ZERO));
        assert_eq!(genesis.next_scan_height(), Some(BlockHeight::from_raw(1)));
    }

    proptest! {
        // Arbitrary tip + reorg window with zero transfers — exercises the
        // envelope shape independent of the (non-`PartialEq`, non-`Clone`)
        // `TransferDetails` payload.
        #[test]
        fn tip_and_reorg_window_round_trip(
            tip in any::<Option<(u64, [u8; 32])>>(),
            reorg in proptest::collection::vec((any::<u64>(), any::<[u8; 32]>()), 0..16),
        ) {
            let tip = tip.map(|(h, hash)| {
                BlockchainTip::new(BlockHeight::from_raw(h), BlockHash::from_bytes(hash))
            });
            let reorg: Vec<(BlockHeight, BlockHash)> = reorg
                .into_iter()
                .map(|(h, hash)| (BlockHeight::from_raw(h), BlockHash::from_bytes(hash)))
                .collect();
            let block = LedgerBlock::new(
                Vec::new(),
                tip,
                ReorgBlocks { blocks: reorg.clone() },
            );
            let bytes = block.to_postcard_bytes().expect("serialize");
            let back = LedgerBlock::from_postcard_bytes(&bytes).expect("deserialize");
            prop_assert_eq!(back.block_version, LEDGER_BLOCK_VERSION);
            prop_assert_eq!(back.tip, tip);
            prop_assert_eq!(back.reorg_blocks.blocks, reorg);
            prop_assert!(back.transfers.is_empty());
        }

        // Byte-stability under a transfer payload: we cannot `PartialEq`
        // `TransferDetails`, but we can assert that re-serializing the
        // deserialized block yields exactly the same bytes. This pins the
        // wire format for the combined (transfers + tip + reorg) shape.
        #[test]
        fn byte_stability_under_transfers(
            n in 0u8..4,
            tip in any::<Option<(u64, [u8; 32])>>(),
        ) {
            let tip = tip.map(|(h, hash)| {
                BlockchainTip::new(BlockHeight::from_raw(h), BlockHash::from_bytes(hash))
            });
            let transfers = (0..n).map(sample_transfer).collect();
            let block = LedgerBlock::new(
                transfers,
                tip,
                ReorgBlocks::default(),
            );
            let bytes1 = block.to_postcard_bytes().expect("serialize1");
            let round = LedgerBlock::from_postcard_bytes(&bytes1).expect("deserialize");
            let bytes2 = round.to_postcard_bytes().expect("serialize2");
            prop_assert_eq!(bytes1, bytes2);
        }

        // A non-LEDGER_BLOCK_VERSION field refuses on load for any value
        // that differs from the binary's version constant.
        #[test]
        fn any_wrong_version_is_refused(bad in any::<u32>().prop_filter(
            "must differ from current version",
            |v| *v != LEDGER_BLOCK_VERSION,
        )) {
            let mut b = LedgerBlock::empty();
            b.block_version = bad;
            let bytes = b.to_postcard_bytes().expect("serialize");
            let err = LedgerBlock::from_postcard_bytes(&bytes).unwrap_err();
            let is_version_err = matches!(
                err,
                WalletLedgerError::UnsupportedBlockVersion { .. }
            );
            prop_assert!(is_version_err, "expected UnsupportedBlockVersion");
        }
    }
}
