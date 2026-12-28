// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `.wallet`-side ledger aggregator.
//!
//! Bundles the six typed blocks — [`LedgerBlock`], [`BookkeepingBlock`],
//! [`TxMetaBlock`], [`SyncStateBlock`], [`StakingBlock`], and
//! [`SendJournalBlock`] — into a single postcard-serialized payload that
//! the wallet-file orchestrator (commit 2h) stores as Region 2 of the
//! `.wallet` file.
//!
//! # Two-tier versioning
//!
//! Two independent version numbers live in this layout, and they evolve
//! on separate schedules:
//!
//! 1. **Bundle `format_version`**, defined here as
//!    [`WALLET_LEDGER_FORMAT_VERSION`]. Bumps when the aggregator layout
//!    changes, and when an inner block's schema changes. Pre-genesis the
//!    load refuses the whole file, and this constant is the refusal the
//!    file orchestrator names. The history under the constant is the list.
//! 2. **Per-block `block_version`**, defined in each block module. Bumps
//!    when that block's schema changes. The load checks it after the
//!    bundle version; a mismatch on any block aborts the whole load.
//!
//! The load path checks both tiers:
//!
//! * First, `format_version` — if it disagrees with the binary, fail with
//!   [`WalletLedgerError::UnsupportedFormatVersion`] before trusting any
//!   inner bytes. Rule-81 ("no silent migration") applies here: we do
//!   not opportunistically try to decode as if it were the current
//!   format.
//! * Then, fan out per-block `check_version()` calls and fail fast on the
//!   first mismatch.
//!
//! # Wire format
//!
//! `postcard` over the six blocks in declared field order plus the
//! bundle `format_version`. Every inner block's `block_version` stays
//! within the block's own postcard frame, so a version bump on one
//! block does not accidentally shift the byte offsets of any other
//! block on disk.
//!
//! [`LedgerBlock`]: crate::ledger_block::LedgerBlock
//! [`BookkeepingBlock`]: crate::bookkeeping_block::BookkeepingBlock
//! [`TxMetaBlock`]: crate::tx_meta_block::TxMetaBlock
//! [`SyncStateBlock`]: crate::sync_state_block::SyncStateBlock
//! [`StakingBlock`]: crate::staking_block::StakingBlock
//! [`SendJournalBlock`]: crate::send_journal_block::SendJournalBlock

use serde::{Deserialize, Serialize};

use crate::{
    bookkeeping_block::BookkeepingBlock,
    error::WalletLedgerError,
    ledger_block::LedgerBlock,
    send_journal_block::{
        AbandonEdge, DispatchHeights, JournalRecipient, SendEndRule, SendJournalBlock, SendRecord,
        SendState, SentInputs, WatchOrigin,
    },
    staking_block::StakingBlock,
    sync_state_block::SyncStateBlock,
    transfer::TransferDetails,
    tx_meta_block::{SetTxNoteOutcome, TxMetaBlock, TxNoteTooLong, TxSecretKey, TxSecretKeys},
};

/// Bundle-level `format_version`.
///
/// At V3.0 genesis the bundle shipped as version `3`; FA-8 ships
/// [`WALLET_LEDGER_FORMAT_VERSION`] `6`. Version `1` (pre-flat-namespace) carried a two-level
/// subaddress index in transfer records and extra bookkeeping maps (a
/// dedicated primary-label slot, per-index labels, and account-level tags).
/// Version `2` flattened the index representation and dropped the
/// account-level tag map.
/// Version `3` extends [`crate::transfer::TransferDetails`] with two
/// optional non-secret fields — `source_ciphertext: Option<HybridCiphertext>`
/// and `output_handle: Option<OutputHandle>` — to support the M3b
/// orchestrator-side handle population pass; pre-M3b records carry
/// `None` in both. Version `4` is the M3d
/// `TransferDetails` secret-field removal shape (paired with
/// `LEDGER_BLOCK_VERSION` 4). Version `5` is FA-2 End-state 5:
/// `BOOKKEEPING_BLOCK_VERSION` 3 (subaddress registry removed) and
/// `LEDGER_BLOCK_VERSION` 5 (`TransferDetails::subaddress` removed).
/// Version `6` is FA-8: `BOOKKEEPING_BLOCK_VERSION` 4 (payment
/// requests), `LEDGER_BLOCK_VERSION` 6 (`ReceiveAttribution` on
/// `TransferDetails`). Version `7` is the primary-claim rename:
/// `BOOKKEEPING_BLOCK_VERSION` 5 (`AddressBookEntry::is_subaddress`
/// deleted).
/// Version `8` adds the archival-staking [`StakingBlock`] as a fifth
/// top-level block (`STAKING_BLOCK_VERSION` 1); the aggregator layout
/// itself grew a block, so the bundle bytes shift and the format
/// version bumps.
/// Version `9` is the claim-era retirement (`LEDGER_BLOCK_VERSION` 7).
/// Version `10` adds `TransferDetails::awaiting_confirmation` — the F14
/// persisted awaiting-confirmation lock (`LEDGER_BLOCK_VERSION` 8,
/// `DAEMON_SUBMIT_VERDICT.md` §2.6).
/// Version `11` deletes `TxSecretKeys::additional`
/// (`TX_META_BLOCK_VERSION` 2, WI-RPC-3 rule-15 dead-store removal —
/// single tx secret scalar per tx, no subaddresses, no producer).
/// Version `12` adds `TransferDetails::spending_tx_hash`
/// (`LEDGER_BLOCK_VERSION` 9, WI-RPC-3 F-9 spend-quadruple leg:
/// confirmed spending txid so `tx_meta.tx_keys` retention stays
/// I-2-live for no-change outbound txs).
/// Version `13` adds the dispatch-authored [`SendJournalBlock`] as a
/// sixth top-level block (`SEND_JOURNAL_BLOCK_VERSION` 1,
/// `WALLET_SEND_RECORD.md` PR-SJ-1); the aggregator layout grew a
/// block, so the bundle bytes shift and the format version bumps.
/// Version `14` appends `SendState::Abandoned`
/// (`SEND_JOURNAL_BLOCK_VERSION` 2, `WALLET_SEND_RECORD.md` PR-SJ-3);
/// the append is encoding-additive (discriminant KAT), the bump is
/// rule-142 snapshot pairing.
/// Version `15` removes `TransferDetails::awaiting_confirmation`
/// (`LEDGER_BLOCK_VERSION` 10, PR-SJ-1b): the F14 lock retires from
/// persisted state — journal facts derive it on demand.
/// Version `16` removes dead persisted fields (SA-4): `TxMetaBlock`'s
/// wallet2-lineage `attributes` bag (`TX_META_BLOCK_VERSION` 3, P3-5)
/// and `SyncStateBlock`'s three never-wired fields (`scan_completed`,
/// `confirmations_required`, `trusted_daemon`; `SYNC_STATE_BLOCK_VERSION` 2).
/// Version `18` adds `TransferDetails::unspendable`, the `PL-D3`
/// scan-time received-but-unspendable classification
/// (`LEDGER_BLOCK_VERSION` 11).
/// Version `19`: height-semantics Phase 2e retypes
/// `BlockchainTip.synced_height` and `ReorgBlocks` heights to
/// [`shekyl_types::BlockHeight`] (`LEDGER_BLOCK_VERSION` 12).
/// Version `20` (this version): height-semantics Phase 2f retypes
/// `SyncStateBlock.restore_from_height` (`SYNC_STATE_BLOCK_VERSION` 3)
/// and the send-journal clocks `dispatched_at_height` /
/// `SendState::Confirmed::height` (`SEND_JOURNAL_BLOCK_VERSION` 3).
/// Each per-block bump (`LEDGER_BLOCK_VERSION`,
/// `BOOKKEEPING_BLOCK_VERSION`) identifies which block is
/// incompatible at load time; the bundle-level bump exists because
/// the on-disk bundle *bytes* themselves shift whenever any nested
/// type's serialized shape changes — even if the aggregator's
/// top-level layout (number of blocks, their order) is untouched.
/// `.cursor/rules/142-serialization-policy.mdc` and
/// `docs/MID_REWIRE_HARDENING.md §3.4` make the pairing strict: a
/// `wallet_ledger.snap` drift implies a `WALLET_LEDGER_FORMAT_VERSION`
/// bump in the same PR, regardless of whether any direct field of
/// `WalletLedger` was touched.
///
/// `21` (2026-09-28): `SendRecipient::rid` — the nested send-journal block
/// went to version 4.
///
/// `22` (2026-10-18): `SendRecipient::destination` — the nested send-journal
/// block went to version 5.
///
/// `23` (2026-11-06): `ReorgBlocks` hashes and `BlockchainTip.tip_hash`
/// retype to [`shekyl_types::BlockHash`] (`LEDGER_BLOCK_VERSION` 13).
///
/// `24` (2026-11-09): [`crate::transfer::UnspendableReason`] names each
/// multisig receive refusal (`LEDGER_BLOCK_VERSION` 14). A version-23
/// wallet file is refused; pre-genesis does not migrate it.
///
/// `25` (2026-11-12, A19): `SendRecord::tx_bytes` — the send journal saves
/// each send's signed bytes at dispatch (`SEND_JOURNAL_BLOCK_VERSION` 6).
/// A version-24 wallet file is refused; pre-genesis does not migrate it.
///
/// `26` (2026-11-15): `TransferDetails::frozen` is removed, with the user
/// freeze (`LEDGER_BLOCK_VERSION` 15). A version-25 wallet file is refused;
/// pre-genesis does not migrate it.
///
/// `27` (2026-11-22, R-37): a send can pay a multisig group, and the send
/// journal names the group and stores its address
/// (`SEND_JOURNAL_BLOCK_VERSION` 7). A version-26 wallet file is refused
/// and restored from its seed; pre-genesis does not migrate it.
///
/// `28` (2026-12-07): a send record carries the height of its bytes'
/// reference block, on which its end date is keyed
/// (`SEND_JOURNAL_BLOCK_VERSION` 8). A version-27 wallet file is refused and
/// restored from its seed; pre-genesis does not migrate it.
///
/// `29` (2026-12-10, `SINGLE_STAKE_ENTRY.md` SV-Q5): the staking block names
/// the bonded slots the user unstaked (`STAKING_BLOCK_VERSION` 3). A
/// version-28 wallet file is refused and restored from its seed; pre-genesis
/// does not migrate it.
///
/// `30` (2026-12-15): a ledger that has scanned nothing has no tip
/// (`LEDGER_BLOCK_VERSION` 16), so a fresh wallet scans genesis. A
/// version-29 wallet file is refused and restored from its seed;
/// pre-genesis does not migrate it.
///
/// `31` (2026-12-23): a send whose coins a raised scan height put out of
/// view had its own unit state (`SEND_JOURNAL_BLOCK_VERSION` 9). Replaced
/// before any release by `32`; this build does not read a version-31 file.
/// `32` (2026-12-23): that state carries where the send returns
/// (`SEND_JOURNAL_BLOCK_VERSION` 10). A version-30 wallet file is refused
/// and restored from its seed; pre-genesis does not migrate it.
///
/// `33` (2026-12-24): each stopped slot of the staking block carries the
/// tip its serving ended at (`STAKING_BLOCK_VERSION` 4), which the exit
/// waits `L + W₂` blocks past. A version-32 wallet file is refused and
/// restored from its seed; pre-genesis does not migrate it.
///
/// `34` (2026-12-25): the ledger block lists what releases paid to the
/// wallet's exit keys (`LEDGER_BLOCK_VERSION` 17). A version-33 wallet file
/// is refused and restored from its seed; pre-genesis does not migrate it.
///
/// `35` (2026-12-25): a ledger row keeps no key offset
/// (`LEDGER_BLOCK_VERSION` 18). A version-34 wallet file is refused and
/// restored from its seed; pre-genesis does not migrate it.
///
/// `36` (2026-12-26): a ledger row keeps its output's commitment point and
/// amount, not the mask (`LEDGER_BLOCK_VERSION` 19). A version-35 wallet
/// file is refused and restored from its seed; pre-genesis does not
/// migrate it.
///
/// `37` (2026-12-27): the staking block keeps each persona slot's two claim
/// anchors (`STAKING_BLOCK_VERSION` 5, `PQ_OUTPUT_KEY_CUSTODY.md` §12.8). A
/// version-36 wallet file is refused and restored from its seed; pre-genesis
/// does not migrate it.
///
/// `38` (2026-12-27): a ledger row keeps whether its record differs beside
/// its key set's leaf point, the mark that it is to be moved
/// (`LEDGER_BLOCK_VERSION` 20, `PQ_OUTPUT_KEY_CUSTODY.md` §12.5). A
/// version-37 wallet file is refused and restored from its seed;
/// pre-genesis does not migrate it.
pub const WALLET_LEDGER_FORMAT_VERSION: u32 = 38;

/// The `.wallet`-side ledger bundle: the six typed blocks + a
/// bundle-level `format_version`.
///
/// Deliberately NOT [`Clone`] at the aggregator level because
/// [`LedgerBlock`] and [`TxMetaBlock`] refuse to be cloned (they own
/// `Zeroize`-ing secrets for which clone semantics are ambiguous).
/// Callers that need a snapshot should re-serialize.
///
/// [`LedgerBlock`]: crate::ledger_block::LedgerBlock
/// [`TxMetaBlock`]: crate::tx_meta_block::TxMetaBlock
#[derive(Debug, Serialize, Deserialize, postcard_schema::Schema)]
pub struct WalletLedger {
    /// Bundle-level schema version. Always
    /// [`WALLET_LEDGER_FORMAT_VERSION`] on construction; rejected on
    /// load if it does not match.
    pub format_version: u32,

    /// Scanner-derived on-chain ledger: transfers, tip, reorg window.
    pub ledger: LedgerBlock,

    /// User-facing UX state: primary label and address book.
    pub bookkeeping: BookkeepingBlock,

    /// Per-tx side channel: tx secret keys, notes, attributes, pool
    /// observations.
    pub tx_meta: TxMetaBlock,

    /// Scan anchor + pending-tx tracking + daemon context.
    pub sync_state: SyncStateBlock,

    /// Archival-staking persona bookkeeping: cursor + enabled flag +
    /// the reconcilable live-bond hint.
    pub staking: StakingBlock,

    /// Dispatch-authored send records (`WALLET_SEND_RECORD.md`):
    /// recipients, realized fee, carried input set, lifecycle state.
    /// Outside [`LedgerBlock`] by C7 — survives rescan by construction.
    #[serde(default)]
    pub send_journal: SendJournalBlock,
}

/// Refusal from [`WalletLedger::set_note`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SetNoteError {
    /// A non-empty note was requested for a txid the wallet has no part in.
    /// A note annotates a specific transaction of this wallet; there is
    /// nothing to annotate for a txid it never sent, received, or observed.
    /// Carries no txid so the message cannot become an existence oracle in a
    /// log — the caller already holds the txid it asked about.
    #[error("no such transaction in this wallet")]
    UnknownTransaction,

    /// The note exceeds [`TxNoteTooLong`]'s byte ceiling. Reports byte counts
    /// only — never the note content (rules 35/36).
    #[error(transparent)]
    NoteTooLong(#[from] TxNoteTooLong),
}

/// What [`WalletLedger::abandon_send`] did, and the journal rows a failed
/// save puts back.
///
/// `edge` and `was_pending` are the answer. `preimage` is every row the
/// call changed, as it was before the call: the abandoned send, and any
/// other in-flight send whose end date the same write released. A refusal
/// carries an empty pre-image.
#[derive(Debug, Clone)]
pub struct AbandonSend {
    /// The journal edge.
    pub edge: AbandonEdge,
    /// Whether the txid left `sync_state.pending_tx_hashes`.
    pub was_pending: bool,
    /// The canonical transaction id.
    txid: shekyl_types::TxHash,
    /// The rows this write changed, by transaction id.
    preimage: Vec<(shekyl_types::TxHash, SendRecord)>,
}

impl WalletLedger {
    /// Fresh, empty wallet ledger pinned to the current format version.
    /// Every inner block starts at its own current `block_version`.
    pub fn empty() -> Self {
        Self {
            format_version: WALLET_LEDGER_FORMAT_VERSION,
            ledger: LedgerBlock::empty(),
            bookkeeping: BookkeepingBlock::empty(),
            tx_meta: TxMetaBlock::empty(),
            sync_state: SyncStateBlock::empty(),
            staking: StakingBlock::empty(),
            send_journal: SendJournalBlock::empty(),
        }
    }

    /// Assemble a wallet ledger from its scan-/UX-/meta-side blocks,
    /// pinning the bundle `format_version`. The dispatch-authored
    /// [`SendJournalBlock`] starts empty — callers that need seeded
    /// rows insert after construction. Caller-supplied blocks keep
    /// their own `block_version` values (already current by
    /// construction through each block's `new` / `empty` constructor).
    pub fn new(
        ledger: LedgerBlock,
        bookkeeping: BookkeepingBlock,
        tx_meta: TxMetaBlock,
        sync_state: SyncStateBlock,
        staking: StakingBlock,
    ) -> Self {
        Self {
            format_version: WALLET_LEDGER_FORMAT_VERSION,
            ledger,
            bookkeeping,
            tx_meta,
            sync_state,
            staking,
            send_journal: SendJournalBlock::empty(),
        }
    }

    /// Journal-derived F14 awaiting-confirmation lock map (PR-SJ-1b).
    ///
    /// The composed entry point for consumers that hold a whole
    /// [`WalletLedger`]: derive once under the caller's guard, then
    /// pass into balance / spendability / projection. Prefer
    /// [`Self::spendable_outputs`] / [`Self::unspent_transfers`] when
    /// those are the only uses.
    #[must_use]
    pub fn spend_locks(&self) -> crate::send_journal_block::InFlightSpendLocks {
        self.send_journal.spend_locks()
    }

    /// Whether the wallet has a relationship with `txid` — i.e. it is one of
    /// *this wallet's own* transactions: a received transfer (or the tx that
    /// spent one of its outputs), a send it dispatched (a journal row in any
    /// state), a send still in flight, a retained tx-secret, or a mempool
    /// observation.
    ///
    /// This is the membership precondition for annotating a transaction (see
    /// [`Self::set_note`]): a note attaches to a specific transaction the
    /// wallet is part of, never to an arbitrary txid. It is a **superset** of
    /// the I-2 tx-key-retention live set — that one counts only
    /// retention-holding journal rows, whereas a note may legitimately
    /// annotate a send in *any* state, including a confirmed or terminal one.
    #[must_use]
    pub fn knows_transaction(&self, txid: &[u8; 32]) -> bool {
        self.ledger.held_outputs().any(|(_, t)| {
            t.tx_hash.to_bytes() == *txid
                || t.spending_tx_hash
                    .as_ref()
                    .is_some_and(|s| s.to_bytes() == *txid)
        }) || self.send_journal.rows.contains_key(txid)
            || self.sync_state.pending_tx_hashes.contains(txid)
            || self.tx_meta.tx_keys.contains_key(txid)
            || self.tx_meta.scanned_pool_txs.contains_key(txid)
    }

    /// Set or clear the user's note for `txid`.
    ///
    /// The **membership door**: a non-empty note requires `txid` to be one of
    /// the wallet's own transactions ([`Self::knows_transaction`]) — a note
    /// annotates a specific transaction, so a note for a txid the wallet has
    /// no part in is refused (which is also what keeps the note map bounded by
    /// the wallet's transaction population rather than by client input).
    /// Clearing an entry (empty note) is always allowed, so a note left behind
    /// on a txid a reorg later dropped can still be removed. Length is enforced
    /// by `TxMetaBlock::set_note` underneath.
    ///
    /// # Errors
    ///
    /// - [`SetNoteError::UnknownTransaction`] — a non-empty note for a txid the
    ///   wallet does not know.
    /// - [`SetNoteError::NoteTooLong`] — the note exceeds the byte ceiling.
    pub fn set_note(
        &mut self,
        txid: [u8; 32],
        note: String,
    ) -> Result<SetTxNoteOutcome, SetNoteError> {
        if !note.is_empty() && !self.knows_transaction(&txid) {
            return Err(SetNoteError::UnknownTransaction);
        }
        Ok(self.tx_meta.set_note(txid, note)?)
    }

    /// Unspent transfers not under an F14 lock — journal and
    /// ledger consulted together (C7: locks live on the journal).
    #[must_use]
    pub fn unspent_transfers(&self) -> Vec<&TransferDetails> {
        self.ledger.unspent_transfers(&self.spend_locks())
    }

    /// The outputs a send could use at `horizon`, with journal-derived
    /// F14 locks applied. Prefer this over threading `spend_locks` by hand.
    #[must_use]
    pub fn spendable_outputs(
        &self,
        horizon: crate::output_state::SpendHorizon,
        min_amount: Option<shekyl_units::AtomicUnits>,
    ) -> Vec<(usize, &TransferDetails)> {
        self.ledger
            .spendable_outputs(horizon, min_amount, &self.spend_locks())
    }

    /// Serialize the full bundle to postcard bytes.
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, WalletLedgerError> {
        postcard::to_allocvec(self).map_err(Into::into)
    }

    /// Deserialize a full bundle from postcard bytes produced by
    /// [`Self::to_postcard_bytes`]. Enforces the bundle
    /// `format_version` gate, every inner block's `block_version`
    /// gate, and the aggregator-level invariants owned by
    /// [`crate::invariants`]. Fails fast on the first mismatch so the
    /// diagnostic points at the earliest failure rather than a
    /// downstream symptom.
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, WalletLedgerError> {
        // The version gate runs **before** the body decode, and that
        // ordering is the whole point. `format_version` is the bundle's
        // first field, so postcard yields it from the head of the frame
        // without touching a single block. Decoding first would mean a
        // release that changes any nested shape — PR-SJ-1b deleted a
        // field from the middle of `TransferDetails` — fails inside
        // postcard on the *old* file with "bad varint / unexpected end",
        // because a non-self-describing format reads the stale bytes at
        // the new offsets. The user would see corruption on a wallet
        // whose keys and seed are intact, instead of the one error that
        // names the remedy (`UnsupportedFormatVersion` → recreate the
        // state cache from the seed, rule 15).
        let (file_version, _) = postcard::take_from_bytes::<u32>(bytes)?;
        Self::gate_format_version(file_version)?;

        let ledger: Self = postcard::from_bytes(bytes)?;
        ledger.check_format_version()?;
        ledger.check_all_block_versions()?;
        ledger.check_invariants()?;
        Ok(ledger)
    }

    /// Bundle-level version gate.
    pub fn check_format_version(&self) -> Result<(), WalletLedgerError> {
        Self::gate_format_version(self.format_version)
    }

    /// The gate itself, over a bare version number, so the pre-decode
    /// probe in [`Self::from_postcard_bytes`] and the post-decode
    /// [`Self::check_format_version`] cannot drift apart.
    fn gate_format_version(file: u32) -> Result<(), WalletLedgerError> {
        if file != WALLET_LEDGER_FORMAT_VERSION {
            return Err(WalletLedgerError::UnsupportedFormatVersion {
                file,
                binary: WALLET_LEDGER_FORMAT_VERSION,
            });
        }
        Ok(())
    }

    /// Fan out per-block version checks. Ordered ledger → bookkeeping
    /// → tx_meta → sync_state → staking → send_journal so failure diagnostics are
    /// predictable.
    pub fn check_all_block_versions(&self) -> Result<(), WalletLedgerError> {
        self.ledger.check_version()?;
        self.bookkeeping.check_version()?;
        self.tx_meta.check_version()?;
        self.sync_state.check_version()?;
        self.staking.check_version()?;
        self.send_journal.check_version()?;
        Ok(())
    }

    /// Persist the WI-RPC-3 retention record for a dispatched tx in one
    /// atomic write: the per-tx secret enters `tx_meta.tx_keys` and the
    /// txid enters `sync_state.pending_tx_hashes` — the I-2 live
    /// reference the secret is born with (`docs/api/wallet_rpc.yaml`
    /// OUTBOUND PREREQUISITE pin 1: the record exists before the tx
    /// bytes can reach the daemon).
    pub fn record_retained_tx_key(&mut self, txid: [u8; 32], secret: TxSecretKey) {
        self.tx_meta
            .tx_keys
            .insert(txid, TxSecretKeys { primary: secret });
        if !self.sync_state.pending_tx_hashes.contains(&txid) {
            self.sync_state.pending_tx_hashes.push(txid);
        }
    }

    /// Birth the send-journal row for a dispatch (same guard as
    /// [`Self::record_retained_tx_key`] — pin-1 form). A group's address
    /// rides on its [`JournalRecipient`]; the journal stores the address
    /// and writes the fingerprint ([`SendJournalBlock::record_dispatched_payees`]).
    /// `heights` are the wallet's tip at dispatch, which the caller reads
    /// under the guard it records under, and the height of the block the
    /// bytes' proof is anchored to, on which the send's end date is keyed
    /// ([`SendRecord::end_is_final`](crate::SendRecord::end_is_final)).
    pub fn record_dispatched_send(
        &mut self,
        txid: [u8; 32],
        heights: DispatchHeights,
        fee: u64,
        recipients: Vec<JournalRecipient>,
        inputs: SentInputs,
        tx_bytes: Vec<u8>,
    ) {
        self.send_journal
            .record_dispatched_payees(txid, heights, fee, recipients, inputs, tx_bytes);
    }

    /// Undo a dispatch whose save failed, before its bytes left: the
    /// journal row and the retained secret go, and the pending reference
    /// [`Self::record_retained_tx_key`] added goes with them. Runs under
    /// the same write guard as the record and the failed save, so no
    /// other path can have advanced the row in between.
    pub fn undo_unsaved_dispatch(&mut self, txid: &[u8; 32]) {
        self.send_journal.undo_dispatch(txid);
        self.retire_retained_tx_key(txid);
    }

    /// Accepting-verdict write for the journal (`WALLET_SEND_RECORD.md`
    /// C2): stamp `lock_baseline` on the owning row. Stamping the
    /// baseline *is* placing the F14 lock — since PR-SJ-1b the lock set
    /// is derived from this field, not cached beside it. Fresh accept
    /// and `AlreadyInChain` both route here — the only difference is the
    /// baseline height — so there is one write, and nothing to diverge.
    ///
    /// Panics if no journal row exists: dispatch always births the row
    /// before the bytes leave for the daemon.
    pub fn stamp_send_lock_baseline(&mut self, txid: &[u8; 32], baseline: u64) {
        assert!(
            self.send_journal.stamp_lock_baseline(txid, baseline),
            "send-journal row must exist before an accepting verdict (born at dispatch)"
        );
        // Load-bearing, and *only* for its confirm edge: the spend can
        // already have been observed during the submit round-trip, and
        // without this the row would sit `Dispatched` — locking inputs
        // the chain has settled — until the next refresh merge. Nothing
        // here re-derives a cache; there is no cache (PR-SJ-1b).
        self.reconcile_send_journal(None);
    }

    /// The user-authored abandon operation (`WALLET_SEND_RECORD.md`
    /// P3-4 / SJ-DQ-8): the journal edge
    /// `Dispatched | PresumedDead → Abandoned`, and
    /// `OutOfView { Dispatched } → OutOfView { Abandoned }`, **plus** the I-2
    /// reference migration — the txid leaves
    /// `sync_state.pending_tx_hashes` (the pending set stays a true
    /// live-work set) and the journal row itself becomes the retained
    /// tx secret's live reference
    /// ([`SendState::holds_tx_key_retention`]). `tx_meta.tx_keys` is
    /// never touched (C2: proof material has its own lifecycle — the
    /// named hazard is deleting proof material for a tx that later
    /// confirms).
    ///
    /// Both writes happen under the caller's single ledger guard, so a
    /// crash never splits the edge from the migration (the same
    /// crash-ordering contract every other journal edge rides).
    /// Idempotent: re-abandoning an `Abandoned` row re-runs only the
    /// (idempotent) pending removal.
    ///
    /// Returns the edge, whether the txid left the pending set, and the
    /// pre-image of every journal row the call changed
    /// ([`AbandonSend`]). A fail-closed caller rolls that image back with
    /// [`Self::undo_abandon`] when the durable save fails. Callers that
    /// pair this with a durable save **must** hold the same write guard
    /// across the call, the save, and the undo.
    ///
    /// The end step runs only when the edge applied, in this same write:
    /// an abandon is what first locks a send still in its round trip, and
    /// that lock is released here when the end date is already final. It
    /// also releases every other in-flight send whose end date is already
    /// final, and those rows are in the pre-image. A refusal and an
    /// already-abandoned row change no journal row: those sends end on the
    /// next merge and at open.
    pub fn abandon_send(&mut self, txid: &[u8; 32], send_end: SendEndRule) -> AbandonSend {
        let applies = self
            .send_journal
            .rows
            .get(txid)
            .is_some_and(|row| row.state.is_abandonable());
        // Snapshot before the edge. The target's pre-image is the row as
        // it is now, including a baseline the end step would clear. Every
        // other in-flight send whose end is already final is released in
        // the same write, so its pre-image rides along.
        let preimage = if applies {
            self.abandon_preimage(txid, send_end)
        } else {
            Vec::new()
        };
        let edge = self.send_journal.mark_abandoned(txid);
        let was_pending = match edge {
            AbandonEdge::Applied { .. } | AbandonEdge::AlreadyAbandoned => {
                let before = self.sync_state.pending_tx_hashes.len();
                self.sync_state.pending_tx_hashes.retain(|h| h != txid);
                self.sync_state.pending_tx_hashes.len() != before
            }
            AbandonEdge::NotFound | AbandonEdge::Forbidden { .. } => false,
        };
        if matches!(edge, AbandonEdge::Applied { .. }) {
            self.end_final_sends(send_end);
        }
        AbandonSend {
            edge,
            was_pending,
            txid: shekyl_types::TxHash::from_bytes(*txid),
            preimage,
        }
    }

    /// The rows [`Self::abandon_send`] will change: the target, and every
    /// other in-flight send whose end date is already final.
    fn abandon_preimage(
        &self,
        txid: &[u8; 32],
        send_end: SendEndRule,
    ) -> Vec<(shekyl_types::TxHash, SendRecord)> {
        let synced = self.ledger.height();
        let mut rows = Vec::new();
        if let Some(row) = self.send_journal.rows.get(txid) {
            rows.push((shekyl_types::TxHash::from_bytes(*txid), row.clone()));
        }
        for (other, row) in &self.send_journal.rows {
            if other != txid
                && row.is_in_flight()
                && synced.is_some_and(|synced| row.end_is_final(synced, send_end))
            {
                rows.push((shekyl_types::TxHash::from_bytes(*other), row.clone()));
            }
        }
        rows
    }

    /// Put back the journal rows [`Self::abandon_send`] changed, and the
    /// pending reference it removed, after a save that failed before the
    /// rename.
    ///
    /// **Exclusive-guard contract:** must run under the same write guard
    /// that applied `abandon_send` and attempted the save. A row is
    /// restored only while it is still a state this write leaves:
    /// `Abandoned`, `PresumedDead` (the end step released a sibling), or
    /// `OutOfView { Abandoned }` (the user abandoned a send the wallet
    /// cannot see). `OutOfView { Dispatched }` is not this write. A confirm
    /// that arrived because the
    /// guard was released is left as it is, and its pending reference is
    /// not put back.
    pub fn undo_abandon(&mut self, abandon: AbandonSend) {
        let AbandonSend {
            was_pending,
            txid,
            preimage,
            ..
        } = abandon;
        let target = txid.to_bytes();
        let mut target_restored = false;
        for (id, previous) in preimage {
            let key = id.to_bytes();
            let Some(slot) = self.send_journal.rows.get_mut(&key) else {
                continue;
            };
            if !abandon_write_left(slot.state) {
                continue;
            }
            *slot = previous;
            if key == target {
                target_restored = true;
            }
        }
        if target_restored && was_pending && !self.sync_state.pending_tx_hashes.contains(&target) {
            self.sync_state.pending_tx_hashes.push(target);
        }
    }

    /// Merge post-passes that must share the scan-merge write guard
    /// (crash-ordering: a trigger and its edges persist together):
    /// WI-RPC-3 retention reconciliation (I-2), the send-journal
    /// lifecycle edges ([`Self::reconcile_send_journal`], P3-1), and then
    /// the end step ([`Self::end_final_sends`]). Called once from the
    /// engine merge path so `merge.rs` does not grow a second post-pass
    /// call site for every new ledger edge.
    ///
    /// The end step runs after the lifecycle edges, so it reads the scan
    /// first: a send whose key image the scan saw is `Confirmed` (or, spent
    /// by another transaction, refuted) before the end step looks at it,
    /// and a confirmed row keeps the baseline a later reorg re-locks from.
    pub fn reconcile_after_scan_merge(
        &mut self,
        reorg_fork_height: Option<shekyl_types::BlockHeight>,
        send_end: SendEndRule,
    ) {
        self.reconcile_tx_key_retention(reorg_fork_height.is_some());
        self.reconcile_send_journal(reorg_fork_height);
        self.end_final_sends(send_end);
    }

    /// The end step (Rick, 2026-12-07): every in-flight send whose end
    /// date is final on the wallet's own chain ([`SendRecord::end_is_final`](crate::SendRecord::end_is_final)
    /// at the synced height) has ended, and its inputs are released
    /// ([`SendJournalBlock::mark_presumed_dead`]). Returns how many ended.
    ///
    /// Read off the wallet's own chain and records, never a daemon's: a
    /// daemon's stale refusal is neither a precondition for ending nor
    /// evidence for it, and a send no daemon ever answered ends at the same
    /// height. In-flight rows only ([`SendRecord::is_in_flight`](crate::SendRecord::is_in_flight)): a
    /// `Dispatched` or `Abandoned` row with a baseline. A `Dispatched` row
    /// without one is a submit still running in this session, which the
    /// submit settles. A row step 3 restored to a locking state in this
    /// same call is in flight here, so an end date that is already final
    /// releases it. A row that is still out of view is not in flight, and
    /// the end date is not evidence about a send the scan could not see.
    ///
    /// The scan is read first. The caller runs this after
    /// [`Self::reconcile_send_journal`], whose confirm edge moves a send the
    /// scan saw spent to `Confirmed`, so a spent send is spent, not ended.
    /// That order holds: past the end date nothing can include the
    /// transaction, and the scan has passed the end date, so any block that
    /// spent its key images is already scanned. Idempotent; also run when
    /// the wallet opens, since a session's reorg depth can differ from the
    /// last one's.
    pub fn end_final_sends(&mut self, send_end: SendEndRule) -> usize {
        let synced = self.ledger.height();
        let ended: Vec<[u8; 32]> = self
            .send_journal
            .rows
            .iter()
            .filter(|(_, row)| {
                row.is_in_flight()
                    && synced.is_some_and(|synced| row.end_is_final(synced, send_end))
            })
            .map(|(txid, _)| *txid)
            .collect();
        for txid in &ended {
            self.send_journal.mark_presumed_dead(txid);
        }
        ended.len()
    }

    /// Send-journal reconciler (`WALLET_SEND_RECORD.md` P3-1) — the
    /// merge post-pass that keeps the journal's lifecycle states
    /// agreeing with chain evidence. Runs under the same write guard as
    /// the scan merge (crash-ordering: a trigger and its edge persist
    /// together), every merge, idempotently:
    ///
    /// 1. **Reorg back-edges**: a `Confirmed { height ≥ fork }` row
    ///    returns to `Dispatched` — the confirming block is gone;
    ///    refresh re-observes or the watchdog resolves. The row keeps
    ///    its `lock_baseline` so the derived lock view keeps covering
    ///    its inputs (baseline is cleared only by a deliberate
    ///    watchdog release).
    /// 2. **Confirm edges** (refresh-authoritative, C3): a transfer
    ///    whose observed `spending_tx_hash` matches a journal row
    ///    moves the row to `Confirmed { spent_height }`. A
    ///    `PresumedDead` row flips here too — the loud late
    ///    confirmation (`PresumedDead` was only ever display). First
    ///    observed height wins; baseline is retained for a later reorg
    ///    re-derivation.
    /// 3. **Carried inputs** ([`crate::send_reconcile`]), read once.
    ///    A lock-bearing row the confirm edge can never reach leaves the
    ///    held projection. A carried input spent by a *different* txid is
    ///    evidence ([`SendJournalBlock::mark_presumed_dead`]): this send's
    ///    key image is consumed, so it can never be mined. No carried
    ///    input in the ledger, once the scan has passed
    ///    `dispatched_at_height`, is no evidence
    ///    ([`SendJournalBlock::mark_out_of_view`]): a rescan floor or a
    ///    reorg put the coins out of view, and calling the send dead is
    ///    how its user pays twice. The height guard keeps a
    ///    wiped-but-still-replaying ledger from reading as "gone."
    ///    An out-of-view row whose coins the ledger holds again returns
    ///    to the state it left ([`SendJournalBlock::note_inputs_visible`]).
    ///    Absence keeps it out of view, with no height guard and no reading
    ///    of the end date. The forward edge under-fires: a row it cannot
    ///    refute keeps its lock, because over-firing would drop a live
    ///    §7.1 self-link defence. A late confirmation still flips the row
    ///    to `Confirmed` loudly through step 2.
    ///
    /// A former step — per-row lock re-derivation *writes* — retired
    /// with the `awaiting_confirmation` field at PR-SJ-1b: consumers
    /// derive the lock set on demand from exactly the facts this
    /// reconciler maintains (`SendJournalBlock::spend_locks`), so
    /// there is no cache left to re-apply, and the SJ-DQ-4 self-link
    /// defence across a rescan wipe holds by construction — the
    /// journal survives the wipe and the derivation reads it directly.
    pub fn reconcile_send_journal(&mut self, reorg_fork_height: Option<shekyl_types::BlockHeight>) {
        let Self {
            ledger,
            send_journal,
            ..
        } = self;

        if let Some(fork) = reorg_fork_height {
            for row in send_journal.rows.values_mut() {
                if let SendState::Confirmed { height } = row.state {
                    if height >= fork {
                        row.state = SendState::Dispatched;
                    }
                }
            }
        }

        // A send is confirmed by the spend of an output its own key set
        // holds: a payment's by one of the wallet's transfers, a drain's by
        // one of its slot's exit outputs.
        for (key_set, td) in ledger.held_outputs() {
            let (Some(spending_tx), Some(height)) = (&td.spending_tx_hash, td.spent_height) else {
                continue;
            };
            if let Some(row) = send_journal.rows.get_mut(&spending_tx.to_bytes()) {
                if row.signer == key_set && !matches!(row.state, SendState::Confirmed { .. }) {
                    row.state = SendState::Confirmed { height };
                }
            }
        }

        crate::send_reconcile::apply(ledger, send_journal);
    }

    /// Retire the retention record for a tx the daemon *definitely
    /// refused* (terminal / retryable submit verdict — provably
    /// unrelayed under single-egress, `DAEMON_SUBMIT_VERDICT.md` §2.5):
    /// exposure never began, so the record mirrors a never-submitted
    /// build. `TxSecretKey` zeroizes on drop; removal is the wipe.
    pub fn retire_retained_tx_key(&mut self, txid: &[u8; 32]) {
        self.tx_meta.tx_keys.remove(txid);
        self.sync_state.pending_tx_hashes.retain(|h| h != txid);
    }

    /// WI-RPC-3 retention reconciliation (`docs/api/wallet_rpc.yaml`
    /// OUTBOUND PREREQUISITE, lifecycle pin 2: "DEATH follows I-2 with
    /// the reference set closed by the spend-quadruple").
    ///
    /// Called by the orchestrator after every refresh merge (once the
    /// scan result — including spend detection, which writes
    /// `TransferDetails::spending_tx_hash` — has been applied), with
    /// `reorg_rewound` saying whether that merge performed a reorg
    /// rewind. Two directions:
    ///
    /// 1. **Pending → confirmed.** A txid in
    ///    `sync_state.pending_tx_hashes` that now has a chain reference
    ///    (a transfer row's own `tx_hash`, or a spent row's
    ///    `spending_tx_hash`) has been mined; the pending record's job
    ///    is done and it is removed. The retained secret's liveness
    ///    transfers seamlessly to the chain reference (I-2 holds before
    ///    and after).
    /// 2. **Orphan handling.** A `tx_meta.tx_keys` entry with *no*
    ///    remaining live reference — not chain-referenced, not in the
    ///    scanned pool, not pending, and not held by a journal row in a
    ///    non-terminal-or-abandoned state (the P3-4 leg, which also
    ///    covers the broadcast-accept → confirmation window the retired
    ///    F14-lock leg used to cover). On a
    ///    **rewind** merge such an entry is *not* dead:
    ///    the rewind itself removed its chain references (rows at or
    ///    above the fork, spend un-marking), and the common outcome is
    ///    re-confirmation on the new chain a few blocks later — so the
    ///    txid is **re-pended** instead of collected, returning it to
    ///    the normal lifecycle (direction 1 retires it again when the
    ///    tx re-confirms; a tx that never re-confirms leaves a bounded
    ///    safe-direction residue, the retention policy's deliberate
    ///    trade). On a non-rewind merge no unreferenced entry can
    ///    legitimately exist — the record is created with its pending
    ///    reference in one atomic write and every retiring path leaves
    ///    a successor reference — so collection is the I-2 safety net
    ///    it claims to be.
    ///
    /// Returns `(pending_confirmed, secrets_collected)` for the
    /// caller's diagnostics.
    pub fn reconcile_tx_key_retention(&mut self, reorg_rewound: bool) -> (usize, usize) {
        use std::collections::HashSet;

        // Fast path: with no retained secret and no pending record
        // there is provably nothing to reconcile in either direction —
        // skip the O(transfers) live-set build this method would
        // otherwise pay under the merge's write guard on every refresh
        // (the common receive-only-wallet shape).
        if self.tx_meta.tx_keys.is_empty() && self.sync_state.pending_tx_hashes.is_empty() {
            return (0, 0);
        }

        // Chain references: rebuilt from chain data by any rescan, so
        // retention keyed on them is rescan-coherent by construction.
        let mut chain_referenced: HashSet<[u8; 32]> =
            HashSet::with_capacity(self.ledger.transfers.len() * 2);
        for (_, t) in self.ledger.held_outputs() {
            chain_referenced.insert(t.tx_hash.to_bytes());
            if let Some(spending) = &t.spending_tx_hash {
                chain_referenced.insert(spending.to_bytes());
            }
        }

        // Direction 1: confirmed txids leave the pending list.
        let before = self.sync_state.pending_tx_hashes.len();
        self.sync_state
            .pending_tx_hashes
            .retain(|h| !chain_referenced.contains(h));
        let pending_confirmed = before - self.sync_state.pending_tx_hashes.len();

        // Direction 2: the live set mirrors I-2's exactly
        // (invariants::check_tx_keys_no_orphans).
        let mut live = chain_referenced;
        for h in self.tx_meta.scanned_pool_txs.keys() {
            live.insert(*h);
        }
        for h in &self.sync_state.pending_tx_hashes {
            live.insert(*h);
        }
        // Journal leg (P3-4): a row that holds tx-key retention is itself
        // a live reference — after `abandon_send` migrates the pending
        // entry, this leg keeps the retained secret from being collected
        // as an orphan.
        for (h, row) in &self.send_journal.rows {
            if row.state.holds_tx_key_retention() {
                live.insert(*h);
            }
        }

        if reorg_rewound {
            // Rewind direction: resurrect the pending reference instead
            // of collecting — the references died with the orphaned
            // blocks, not with the tx, and a deleted secret cannot be
            // rebuilt if the tx re-confirms. `!live` implies the txid is
            // not currently pending, so a plain push cannot duplicate.
            let orphaned: Vec<[u8; 32]> = self
                .tx_meta
                .tx_keys
                .keys()
                .filter(|h| !live.contains(*h))
                .copied()
                .collect();
            for h in orphaned {
                self.sync_state.pending_tx_hashes.push(h);
            }
            return (pending_confirmed, 0);
        }

        let before = self.tx_meta.tx_keys.len();
        // `TxSecretKey` zeroizes on drop; removal is the wipe.
        self.tx_meta.tx_keys.retain(|h, _| live.contains(h));
        let secrets_collected = before - self.tx_meta.tx_keys.len();

        (pending_confirmed, secrets_collected)
    }
}

/// States [`WalletLedger::abandon_send`] writes onto a journal row.
/// A failed save restores a row only while it is still one of these.
fn abandon_write_left(state: SendState) -> bool {
    matches!(
        state,
        SendState::Abandoned
            | SendState::PresumedDead
            | SendState::OutOfView {
                origin: WatchOrigin::Abandoned,
            }
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bookkeeping_block::BOOKKEEPING_BLOCK_VERSION, ledger_block::LEDGER_BLOCK_VERSION,
        staking_block::STAKING_BLOCK_VERSION, sync_state_block::SYNC_STATE_BLOCK_VERSION,
        tx_meta_block::TX_META_BLOCK_VERSION,
    };
    use shekyl_types::{BlockCount, BlockHeight};

    /// A rule that does not end the fixtures in this module: their heights
    /// sit far below `reference + max_age + depth`.
    fn holding_rule() -> SendEndRule {
        SendEndRule {
            max_age: BlockCount::from_raw(100),
            max_reorg_depth: BlockCount::from_raw(720),
        }
    }

    #[test]
    fn empty_bundle_roundtrips_and_pins_versions() {
        let w = WalletLedger::empty();
        assert_eq!(w.format_version, WALLET_LEDGER_FORMAT_VERSION);
        assert_eq!(w.ledger.block_version, LEDGER_BLOCK_VERSION);
        assert_eq!(w.bookkeeping.block_version, BOOKKEEPING_BLOCK_VERSION);
        assert_eq!(w.tx_meta.block_version, TX_META_BLOCK_VERSION);
        assert_eq!(w.sync_state.block_version, SYNC_STATE_BLOCK_VERSION);
        assert_eq!(w.staking.block_version, STAKING_BLOCK_VERSION);

        let bytes = w.to_postcard_bytes().expect("serialize");
        let back = WalletLedger::from_postcard_bytes(&bytes).expect("deserialize");
        assert_eq!(back.format_version, WALLET_LEDGER_FORMAT_VERSION);
        assert_eq!(back.ledger.block_version, LEDGER_BLOCK_VERSION);
        assert_eq!(back.bookkeeping.block_version, BOOKKEEPING_BLOCK_VERSION);
        assert_eq!(back.tx_meta.block_version, TX_META_BLOCK_VERSION);
        assert_eq!(back.sync_state.block_version, SYNC_STATE_BLOCK_VERSION);
        assert_eq!(back.staking.block_version, STAKING_BLOCK_VERSION);
    }

    #[test]
    fn empty_bundle_is_byte_stable() {
        let w = WalletLedger::empty();
        let bytes1 = w.to_postcard_bytes().expect("serialize1");
        let back = WalletLedger::from_postcard_bytes(&bytes1).expect("deserialize");
        let bytes2 = back.to_postcard_bytes().expect("serialize2");
        assert_eq!(
            bytes1, bytes2,
            "bundle postcard encoding must be byte-stable"
        );
    }

    #[test]
    fn wrong_format_version_is_refused() {
        // Bundle version mismatch is a distinct error from any block
        // version mismatch, even though the wire shape is identical.
        let mut w = WalletLedger::empty();
        w.format_version = 999;
        let bytes = w.to_postcard_bytes().expect("serialize");
        match WalletLedger::from_postcard_bytes(&bytes).unwrap_err() {
            WalletLedgerError::UnsupportedFormatVersion { file, binary } => {
                assert_eq!(file, 999);
                assert_eq!(binary, WALLET_LEDGER_FORMAT_VERSION);
            }
            other => panic!("expected UnsupportedFormatVersion, got {other:?}"),
        }
    }

    /// The version gate fires **before** the body decode.
    ///
    /// `wrong_format_version_is_refused` above cannot see this: it
    /// re-serializes a *current-shape* bundle and edits only the version
    /// integer, so the body always decodes and the gate always gets its
    /// turn. The real stale file is the case that matters — its body has
    /// the old shape too (PR-SJ-1b deleted a field from the middle of
    /// `TransferDetails`), and postcard is non-self-describing, so a
    /// decode-first load fails with an opaque framing error instead of
    /// the one message that names the remedy.
    ///
    /// So the oracle here is a hand-built frame: a stale version varint
    /// followed by bytes that are *not* a decodable bundle. Only an
    /// implementation that reads the version first can pass.
    #[test]
    fn format_version_gate_precedes_body_decode() {
        let stale = WALLET_LEDGER_FORMAT_VERSION - 1;
        let mut bytes = postcard::to_allocvec(&stale).expect("varint");
        // Body no current binary could ever decode — a truncated frame
        // standing in for "the old shape at the new offsets."
        bytes.extend_from_slice(&[0xFF; 8]);

        match WalletLedger::from_postcard_bytes(&bytes).unwrap_err() {
            WalletLedgerError::UnsupportedFormatVersion { file, binary } => {
                assert_eq!(file, stale);
                assert_eq!(binary, WALLET_LEDGER_FORMAT_VERSION);
            }
            other => panic!(
                "a stale file must fail the version gate, not the decoder; \
                 got {other:?}"
            ),
        }

        // Negative control: the same undecodable body under the *current*
        // version must still be a decode failure. Otherwise the assertion
        // above would pass for an implementation that never decodes.
        let mut current = postcard::to_allocvec(&WALLET_LEDGER_FORMAT_VERSION).expect("varint");
        current.extend_from_slice(&[0xFF; 8]);
        assert!(
            !matches!(
                WalletLedger::from_postcard_bytes(&current),
                Err(WalletLedgerError::UnsupportedFormatVersion { .. })
            ),
            "the gate must key on the version, not on undecodability"
        );
    }

    #[test]
    fn inner_ledger_block_version_bump_is_refused_by_aggregator() {
        // A stale `LedgerBlock.block_version` inside an otherwise-fresh
        // bundle must still abort the whole load. The aggregator does
        // NOT accept the ledger block silently just because the bundle
        // version is current.
        let mut w = WalletLedger::empty();
        w.ledger.block_version = 42;
        let bytes = w.to_postcard_bytes().expect("serialize");
        match WalletLedger::from_postcard_bytes(&bytes).unwrap_err() {
            WalletLedgerError::UnsupportedBlockVersion {
                block,
                file,
                binary,
            } => {
                assert_eq!(block, "ledger");
                assert_eq!(file, 42);
                assert_eq!(binary, LEDGER_BLOCK_VERSION);
            }
            other => panic!("expected UnsupportedBlockVersion(ledger), got {other:?}"),
        }
    }

    #[test]
    fn inner_bookkeeping_block_version_bump_is_refused_by_aggregator() {
        let mut w = WalletLedger::empty();
        w.bookkeeping.block_version = 7;
        let bytes = w.to_postcard_bytes().expect("serialize");
        match WalletLedger::from_postcard_bytes(&bytes).unwrap_err() {
            WalletLedgerError::UnsupportedBlockVersion {
                block,
                file,
                binary,
            } => {
                assert_eq!(block, "bookkeeping");
                assert_eq!(file, 7);
                assert_eq!(binary, BOOKKEEPING_BLOCK_VERSION);
            }
            other => panic!("expected UnsupportedBlockVersion(bookkeeping), got {other:?}"),
        }
    }

    #[test]
    fn inner_tx_meta_block_version_bump_is_refused_by_aggregator() {
        let mut w = WalletLedger::empty();
        w.tx_meta.block_version = 1234;
        let bytes = w.to_postcard_bytes().expect("serialize");
        match WalletLedger::from_postcard_bytes(&bytes).unwrap_err() {
            WalletLedgerError::UnsupportedBlockVersion {
                block,
                file,
                binary,
            } => {
                assert_eq!(block, "tx_meta");
                assert_eq!(file, 1234);
                assert_eq!(binary, TX_META_BLOCK_VERSION);
            }
            other => panic!("expected UnsupportedBlockVersion(tx_meta), got {other:?}"),
        }
    }

    #[test]
    fn inner_sync_state_block_version_bump_is_refused_by_aggregator() {
        let mut w = WalletLedger::empty();
        w.sync_state.block_version = 99;
        let bytes = w.to_postcard_bytes().expect("serialize");
        match WalletLedger::from_postcard_bytes(&bytes).unwrap_err() {
            WalletLedgerError::UnsupportedBlockVersion {
                block,
                file,
                binary,
            } => {
                assert_eq!(block, "sync_state");
                assert_eq!(file, 99);
                assert_eq!(binary, SYNC_STATE_BLOCK_VERSION);
            }
            other => panic!("expected UnsupportedBlockVersion(sync_state), got {other:?}"),
        }
    }

    #[test]
    fn inner_staking_block_version_bump_is_refused_by_aggregator() {
        let mut w = WalletLedger::empty();
        w.staking.block_version = 314;
        let bytes = w.to_postcard_bytes().expect("serialize");
        match WalletLedger::from_postcard_bytes(&bytes).unwrap_err() {
            WalletLedgerError::UnsupportedBlockVersion {
                block,
                file,
                binary,
            } => {
                assert_eq!(block, "staking");
                assert_eq!(file, 314);
                assert_eq!(binary, STAKING_BLOCK_VERSION);
            }
            other => panic!("expected UnsupportedBlockVersion(staking), got {other:?}"),
        }
    }

    #[test]
    fn format_version_check_runs_before_block_version_checks() {
        // If BOTH the bundle version AND an inner block version are
        // wrong, the format-version gate wins — the aggregator fails
        // fast before trusting any inner block's bytes.
        let mut w = WalletLedger::empty();
        w.format_version = 42;
        w.ledger.block_version = 42;
        let bytes = w.to_postcard_bytes().expect("serialize");
        let err = WalletLedger::from_postcard_bytes(&bytes).unwrap_err();
        match err {
            WalletLedgerError::UnsupportedFormatVersion { file, binary } => {
                assert_eq!(file, 42);
                assert_eq!(binary, WALLET_LEDGER_FORMAT_VERSION);
            }
            other => panic!("expected UnsupportedFormatVersion to win ordering, got {other:?}"),
        }
    }

    #[test]
    fn truncated_postcard_input_is_refused() {
        let w = WalletLedger::empty();
        let bytes = w.to_postcard_bytes().expect("serialize");
        let chopped = &bytes[..bytes.len() / 2];
        let is_postcard = matches!(
            WalletLedger::from_postcard_bytes(chopped).unwrap_err(),
            WalletLedgerError::Postcard(_),
        );
        assert!(is_postcard, "truncated input must hit the postcard branch");
    }

    // ── WI-RPC-3 retention reconciliation ─────────────────────────────

    fn mk_transfer(seed: u8, block_height: u64) -> crate::transfer::TransferDetails {
        use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
        crate::transfer::TransferDetails {
            tx_hash: shekyl_types::TxHash::from_bytes([seed; 32]),
            internal_output_index: shekyl_types::OutputIndexInTx::from_raw(u64::from(seed)),
            global_output_index: shekyl_types::GlobalOutputIndex::from_raw(u64::from(seed)),
            block_height: shekyl_types::BlockHeight::from_raw(block_height),
            key: ED25519_BASEPOINT_POINT,
            commitment: crate::OutputCommitment::of(&shekyl_curve_primitives::Commitment::new(
                Scalar::ONE,
                1_000,
            )),
            payment_id: None,
            spent: false,
            spent_height: None,
            key_image: None,
            spending_tx_hash: None,
            source_ciphertext: None,
            output_handle: None,
            eligible_height: shekyl_types::BlockHeight::from_raw(block_height)
                + crate::transfer::SPENDABLE_AGE,
            unspendable: None,
            record_differs: false,
            fcmp_precomputed_path: None,
            receive_attribution: crate::ReceiveAttribution::default(),
        }
    }

    fn insert_secret(w: &mut WalletLedger, txid: [u8; 32]) {
        w.tx_meta.tx_keys.insert(
            txid,
            crate::tx_meta_block::TxSecretKeys {
                primary: crate::tx_meta_block::TxSecretKey::new(
                    shekyl_crypto_pq::TxKey::seeded([0x5A; 32]).store(),
                ),
            },
        );
    }

    /// Direction 1: a pending txid whose spend was confirmed on-chain
    /// (spent row records `spending_tx_hash`) leaves the pending list;
    /// the secret survives, now chain-referenced. I-2 holds throughout.
    #[test]
    fn reconcile_moves_confirmed_pending_to_chain_reference() {
        let txid = [0x77; 32];
        let mut w = WalletLedger::empty();
        insert_secret(&mut w, txid);
        w.sync_state.pending_tx_hashes.push(txid);
        w.check_invariants().expect("pending ref keeps I-2");

        // Refresh observes the spend: the consumed output's row records
        // the spending txid (the no-change case — no owned output row
        // for `txid` itself).
        let mut spent_row = mk_transfer(0x11, 10);
        spent_row.spent = true;
        spent_row.spent_height = Some(shekyl_types::BlockHeight::from_raw(20));
        spent_row.key_image = Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
            [0x33; 32],
        ));
        spent_row.spending_tx_hash = Some(shekyl_types::TxHash::from_bytes(txid));
        w.ledger.transfers.push(spent_row);
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));

        let (confirmed, collected) = w.reconcile_tx_key_retention(false);
        assert_eq!(confirmed, 1, "pending record retired at confirmation");
        assert_eq!(collected, 0, "secret stays chain-referenced");
        assert!(w.sync_state.pending_tx_hashes.is_empty());
        assert!(w.tx_meta.tx_keys.contains_key(&txid));
        w.check_invariants().expect("I-2 after reconcile");
    }

    /// Direction 2, non-rewind merge: a secret with no remaining
    /// reference is collected — removal is the zeroizing drop.
    #[test]
    fn reconcile_collects_orphaned_secret() {
        let txid = [0x77; 32];
        let mut w = WalletLedger::empty();
        insert_secret(&mut w, txid);
        // No transfers, no pool entry, no pending record: the tx has
        // lost every live reference.
        let (confirmed, collected) = w.reconcile_tx_key_retention(false);
        assert_eq!(confirmed, 0);
        assert_eq!(collected, 1, "orphaned secret is collected");
        assert!(w.tx_meta.tx_keys.is_empty());
        w.check_invariants().expect("I-2 after collection");
    }

    /// Direction 2, rewind merge: an entry orphaned by the rewind is
    /// re-pended, not collected — the tx commonly re-confirms on the
    /// new chain, and a deleted secret cannot serve that proof. The
    /// re-pended entry then retires through direction 1 like any
    /// pending tx once the re-confirmation is observed.
    #[test]
    fn reconcile_repends_rewind_orphan_instead_of_collecting() {
        let txid = [0x77; 32];
        let mut w = WalletLedger::empty();
        insert_secret(&mut w, txid);
        // Post-rewind shape: the confirming rows are gone, the pending
        // record was retired at first confirmation — no reference left.
        let (confirmed, collected) = w.reconcile_tx_key_retention(true);
        assert_eq!(confirmed, 0);
        assert_eq!(collected, 0, "rewind merge never collects");
        assert!(
            w.tx_meta.tx_keys.contains_key(&txid),
            "the secret survives the rewind window"
        );
        assert_eq!(
            w.sync_state.pending_tx_hashes,
            vec![txid],
            "the txid is re-pended exactly once"
        );
        w.check_invariants().expect("I-2 after re-pend");

        // Re-confirmation on the new chain retires the re-pended record
        // through the ordinary direction-1 path.
        let mut spent_row = mk_transfer(0x11, 10);
        spent_row.spent = true;
        spent_row.spent_height = Some(shekyl_types::BlockHeight::from_raw(22));
        spent_row.key_image = Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
            [0x33; 32],
        ));
        spent_row.spending_tx_hash = Some(shekyl_types::TxHash::from_bytes(txid));
        w.ledger.transfers.push(spent_row);
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(32),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        let (confirmed, collected) = w.reconcile_tx_key_retention(false);
        assert_eq!(confirmed, 1, "re-pended record retires at re-confirmation");
        assert_eq!(collected, 0);
        assert!(w.tx_meta.tx_keys.contains_key(&txid));
        w.check_invariants().expect("I-2 after re-confirmation");
    }

    /// A wallet with one drain dispatched from slot 3's exit keys, spending
    /// the output at global index `gindex`, and that output held as spent
    /// by the drain under `held_under`.
    fn a_drain_with_its_input_spent_under(
        txid: [u8; 32],
        held_under: crate::KeySet,
    ) -> WalletLedger {
        use crate::send_journal_block::SendInputRef;

        let mut w = WalletLedger::empty();
        let mut spent = mk_transfer(0x21, 10);
        spent.spent = true;
        spent.spent_height = Some(shekyl_types::BlockHeight::from_raw(22));
        spent.spending_tx_hash = Some(shekyl_types::TxHash::from_bytes(txid));
        let gindex = spent.global_output_index.to_raw();
        let amount = spent.amount().to_raw();
        match held_under {
            crate::KeySet::Principal => w.ledger.transfers.push(spent),
            crate::KeySet::ExitSlot(slot) => w.ledger.exit_transfers.push(crate::ExitTransfer {
                slot,
                details: spent,
            }),
        }
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(32),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.send_journal.record_dispatched(
            txid,
            DispatchHeights {
                dispatched_at: shekyl_types::BlockHeight::from_raw(20),
                reference: shekyl_types::BlockHeight::from_raw(12),
            },
            0,
            Vec::new(),
            SentInputs {
                signer: crate::KeySet::ExitSlot(3),
                refs: vec![SendInputRef { gindex, amount }],
            },
            vec![0xAA],
        );
        w
    }

    /// A drain is confirmed by the spend of an exit output its own slot
    /// holds. Red edit: walk `ledger.transfers` alone in the confirm edge.
    #[test]
    fn a_drain_is_confirmed_by_its_own_slots_spent_output() {
        let txid = [0xD3; 32];
        let mut w = a_drain_with_its_input_spent_under(txid, crate::KeySet::ExitSlot(3));
        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            SendState::Confirmed {
                height: shekyl_types::BlockHeight::from_raw(22)
            }
        );
    }

    /// A spend recorded under another key set does not confirm it: the
    /// row's inputs are its own key set's. Red edit: drop the
    /// `row.signer == key_set` test in the confirm edge.
    #[test]
    fn a_drain_is_not_confirmed_by_another_key_sets_output() {
        for other in [crate::KeySet::Principal, crate::KeySet::ExitSlot(4)] {
            let txid = [0xD4; 32];
            let mut w = a_drain_with_its_input_spent_under(txid, other);
            w.reconcile_send_journal(None);
            assert!(
                !matches!(
                    w.send_journal.rows[&txid].state,
                    SendState::Confirmed { .. }
                ),
                "confirmed by an output held under {other:?}"
            );
        }
    }

    /// The dispatch-persist / definite-refusal helper pair: `record`
    /// writes secret + pending reference atomically (and is idempotent
    /// on the pending side); `retire` removes both.
    #[test]
    fn record_and_retire_retained_tx_key_round_trip() {
        let txid = [0x77; 32];
        let mut w = WalletLedger::empty();
        w.record_retained_tx_key(
            txid,
            crate::tx_meta_block::TxSecretKey::new(
                shekyl_crypto_pq::TxKey::seeded([0x5A; 32]).store(),
            ),
        );
        w.check_invariants().expect("record is I-2-atomic");
        w.record_retained_tx_key(
            txid,
            crate::tx_meta_block::TxSecretKey::new(
                shekyl_crypto_pq::TxKey::seeded([0x5B; 32]).store(),
            ),
        );
        assert_eq!(
            w.sync_state.pending_tx_hashes,
            vec![txid],
            "re-record never duplicates the pending reference"
        );

        w.retire_retained_tx_key(&txid);
        assert!(w.tx_meta.tx_keys.is_empty());
        assert!(w.sync_state.pending_tx_hashes.is_empty());
        w.check_invariants().expect("retire leaves no orphan");
    }

    /// A secret held live only by a lock-bearing journal row is not
    /// collected: the spend is network-exposed but unconfirmed, and
    /// the pending record may already be gone. (Formerly the F14-lock
    /// leg; since PR-SJ-1b the journal leg carries this window.)
    #[test]
    fn reconcile_keeps_secret_under_lock_bearing_journal_row() {
        let txid = [0x77; 32];
        let mut w = WalletLedger::empty();
        insert_secret(&mut w, txid);
        w.ledger.transfers.push(mk_transfer(0x11, 10));
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        {
            use crate::send_journal_block::{SendInputRef, SendRecord, SendState};
            w.send_journal.rows.insert(
                txid,
                SendRecord {
                    signer: crate::KeySet::Principal,
                    dispatched_at_height: BlockHeight::from_raw(20),
                    reference_height: BlockHeight::from_raw(20),
                    fee: 5,
                    recipients: Vec::new(),
                    change_amount: 0,
                    inputs: vec![SendInputRef {
                        gindex: 0x11,
                        amount: 1,
                    }],
                    lock_baseline: Some(25),
                    state: SendState::Dispatched,
                    tx_bytes: None,
                },
            );
        }

        let (confirmed, collected) = w.reconcile_tx_key_retention(false);
        assert_eq!(confirmed, 0);
        assert_eq!(collected, 0, "journal-held secret survives");
        assert!(w.tx_meta.tx_keys.contains_key(&txid));
        w.check_invariants().expect("I-2 with the journal leg");
    }

    // -----------------------------------------------------------------
    // Step 3: evidence-bound release
    //
    // The confirm edge is the only *other* way out of the lock-bearing
    // set, and it needs a ledger transfer carrying this row's txid.
    // These pin the two shapes where that can never arrive — and, just
    // as importantly, the shape where it still might.
    // -----------------------------------------------------------------

    /// A lock-bearing `Dispatched` row over `gindex`, dispatched at 20
    /// with its baseline stamped at 25.
    fn dispatched_row(w: &mut WalletLedger, txid: [u8; 32], gindex: u64) {
        use crate::send_journal_block::{SendInputRef, SendRecord};
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(20),
                reference_height: BlockHeight::from_raw(20),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![SendInputRef { gindex, amount: 1 }],
                lock_baseline: Some(25),
                state: SendState::Dispatched,
                tx_bytes: None,
            },
        );
    }

    fn at_height(w: &mut WalletLedger, height: u64) {
        w.ledger.tip = Some(crate::BlockchainTip::new(
            BlockHeight::from_raw(height),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
    }

    fn out_of_view(origin: WatchOrigin) -> SendState {
        SendState::OutOfView { origin }
    }

    /// Superseded: a same-seed sibling instance (or the user's other
    /// device) spent a carried input under a *different* txid. This
    /// send's key image is consumed, so no block can ever contain it —
    /// the confirm edge would wait forever.
    #[test]
    fn reconcile_releases_a_send_superseded_by_a_foreign_spend() {
        let txid = [0x77; 32];
        let mut w = WalletLedger::empty();
        w.ledger.transfers.push(mk_transfer(0x11, 10));
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        dispatched_row(&mut w, txid, 0x11);

        assert!(
            w.spend_locks()
                .contains(shekyl_types::GlobalOutputIndex::from_raw(0x11)),
            "negative control: the input is locked before the evidence lands"
        );

        // Refresh observes the key image spent by someone else's tx.
        let other = [0xAB; 32];
        w.ledger.transfers[0].spent = true;
        w.ledger.transfers[0].spent_height = Some(shekyl_types::BlockHeight::from_raw(28));
        w.ledger.transfers[0].spending_tx_hash = Some(shekyl_types::TxHash::from_bytes(other));

        w.reconcile_send_journal(None);

        assert_eq!(
            w.send_journal.rows[&txid].state,
            SendState::PresumedDead,
            "a send whose input a foreign tx consumed can never confirm"
        );
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, None);
        assert!(w.spend_locks().is_empty(), "the lock is released with it");
    }

    /// Unwitnessable for this scan: a rescan floor raised above the
    /// funding blocks put every carried input out of view. The wallet
    /// cannot derive their key images, so it cannot observe the spend,
    /// and it cannot re-select them, so releasing the lock gives nothing
    /// away. The coins can come back; the return tests pin that edge.
    #[test]
    fn reconcile_releases_a_send_the_scan_floor_put_out_of_view() {
        let txid = [0x78; 32];
        let mut w = WalletLedger::empty();
        dispatched_row(&mut w, txid, 0x11);
        w.sync_state.restore_from_height = BlockHeight::from_raw(25);

        // Mid-rescan, before the replay reaches the dispatch height:
        // absence is not yet evidence of anything.
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(15),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            SendState::Dispatched,
            "a still-replaying ledger must not read as 'gone'"
        );
        assert!(w
            .spend_locks()
            .contains(shekyl_types::GlobalOutputIndex::from_raw(0x11)));

        // Past it, with nothing replayed: the wallet cannot see the coins.
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            out_of_view(WatchOrigin::Dispatched),
            "no evidence the send failed: it is unwatched, not presumed dead"
        );
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, None);
        assert!(w.spend_locks().is_empty());

        // The end date does not turn "cannot see" into "did not happen".
        let rule = SendEndRule {
            max_age: BlockCount::from_raw(1),
            max_reorg_depth: BlockCount::from_raw(1),
        };
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(500),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.reconcile_after_scan_merge(None, rule);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            out_of_view(WatchOrigin::Dispatched)
        );
    }

    /// An unwatched send the scan later sees spent by its own transaction
    /// is confirmed: `OutOfView` was never an answer. Red edit: have the
    /// confirm edge skip `OutOfView` rows, and a payment the chain holds
    /// reads as unknown for good.
    #[test]
    fn an_unwatched_send_the_scan_sees_spent_is_confirmed() {
        let txid = [0x7C; 32];
        let mut w = WalletLedger::empty();
        dispatched_row(&mut w, txid, 0x11);
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            out_of_view(WatchOrigin::Dispatched)
        );

        // A rescan from below the funding block brings the coin back,
        // with the spend the chain holds.
        let mut coin = mk_transfer(0x11, 10);
        coin.spent = true;
        coin.spent_height = Some(shekyl_types::BlockHeight::from_raw(28));
        coin.spending_tx_hash = Some(shekyl_types::TxHash::from_bytes(txid));
        w.ledger.transfers.push(coin);
        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            SendState::Confirmed {
                height: shekyl_types::BlockHeight::from_raw(28)
            }
        );
    }

    /// A send that is both past its end date and out of view is unwatched:
    /// the journal's step 3 runs before the end step, and the end step
    /// reads in-flight rows only. Red edit: call `end_final_sends` before
    /// `reconcile_send_journal` in `reconcile_after_scan_merge`, and the
    /// row is `PresumedDead`.
    #[test]
    fn a_send_out_of_view_and_past_its_end_is_unwatched() {
        let txid = [0x7A; 32];
        let mut w = WalletLedger::empty();
        dispatched_row(&mut w, txid, 0x11);
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(500),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        let rule = SendEndRule {
            max_age: BlockCount::from_raw(1),
            max_reorg_depth: BlockCount::from_raw(1),
        };
        assert!(w.send_journal.rows[&txid].end_is_final(BlockHeight::from_raw(500), rule));
        w.reconcile_after_scan_merge(None, rule);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            out_of_view(WatchOrigin::Dispatched)
        );
    }

    /// Coins that return unspent, before the end date, put the send back
    /// in flight. The accepting baseline was cleared with the view and is
    /// not stored anywhere else, so the lock is the dispatch height. Red
    /// edit: leave the row out of view, and a payment the wallet can see
    /// again stays "ask the recipient".
    #[test]
    fn coins_that_return_unspent_reenter_the_send() {
        let txid = [0x81; 32];
        let mut w = WalletLedger::empty();
        dispatched_row(&mut w, txid, 0x11);
        at_height(&mut w, 30);
        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            out_of_view(WatchOrigin::Dispatched)
        );

        w.ledger.transfers.push(mk_transfer(0x11, 10));
        w.reconcile_send_journal(None);
        assert_eq!(w.send_journal.rows[&txid].state, SendState::Dispatched);
        assert_eq!(
            w.send_journal.rows[&txid].lock_baseline,
            Some(w.send_journal.rows[&txid].dispatched_at_height.to_raw()),
            "restamped at dispatch height"
        );
        assert!(w
            .spend_locks()
            .contains(shekyl_types::GlobalOutputIndex::from_raw(0x11)));
    }

    /// The same return after the end date is evidence: the coins are
    /// visible and unspent, and no block can include the bytes. The end
    /// step runs after the return. Red edit: skip the end step for a row
    /// this pass restored, and the send sits in flight past its end.
    #[test]
    fn coins_that_return_after_the_end_date_are_presumed_dead() {
        let txid = [0x82; 32];
        let mut w = WalletLedger::empty();
        dispatched_row(&mut w, txid, 0x11);
        at_height(&mut w, 30);
        w.reconcile_send_journal(None);
        w.ledger.transfers.push(mk_transfer(0x11, 10));
        at_height(&mut w, 500);
        let rule = SendEndRule {
            max_age: BlockCount::from_raw(1),
            max_reorg_depth: BlockCount::from_raw(1),
        };
        w.reconcile_after_scan_merge(None, rule);
        assert_eq!(w.send_journal.rows[&txid].state, SendState::PresumedDead);
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, None);
    }

    /// Coins that return already spent by another transaction are evidence.
    /// The confirm edge does not match the foreign id. Red edit: restore
    /// `Dispatched`, and the wallet waits on a key image already consumed.
    #[test]
    fn coins_that_return_spent_by_another_send_are_presumed_dead() {
        let txid = [0x83; 32];
        let mut w = WalletLedger::empty();
        dispatched_row(&mut w, txid, 0x11);
        at_height(&mut w, 30);
        w.reconcile_send_journal(None);

        let mut coin = mk_transfer(0x11, 10);
        coin.spent = true;
        coin.spent_height = Some(BlockHeight::from_raw(28));
        coin.spending_tx_hash = Some(shekyl_types::TxHash::from_bytes([0xAB; 32]));
        w.ledger.transfers.push(coin);
        w.reconcile_send_journal(None);
        assert_eq!(w.send_journal.rows[&txid].state, SendState::PresumedDead);
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, None);
    }

    /// Abandon, then the coins leave: the user's decision is the origin,
    /// and the wire is unwatched until the coins return. Unspent coins
    /// restore `Abandoned` and the lock. Past the end date the lock
    /// releases and the state stays the user's. Red edit: store bare
    /// `Abandoned` when the coins leave, and the list says the user gave
    /// up a send the wallet can no longer judge.
    #[test]
    fn an_abandoned_send_leaves_view_and_returns() {
        let txid = [0x84; 32];
        let mut w = WalletLedger::empty();
        dispatched_row(&mut w, txid, 0x11);
        at_height(&mut w, 30);
        let abandoned = w.abandon_send(&txid, holding_rule());
        assert!(matches!(abandoned.edge, AbandonEdge::Applied { .. }));
        assert_eq!(w.send_journal.rows[&txid].state, SendState::Abandoned);
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, Some(25));

        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            out_of_view(WatchOrigin::Abandoned)
        );
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, None);

        let ended = SendEndRule {
            max_age: BlockCount::from_raw(1),
            max_reorg_depth: BlockCount::from_raw(1),
        };
        at_height(&mut w, 500);
        w.reconcile_after_scan_merge(None, ended);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            out_of_view(WatchOrigin::Abandoned),
            "the end date is not evidence while the coins are unseen"
        );

        w.ledger.transfers.push(mk_transfer(0x11, 10));
        at_height(&mut w, 30);
        w.reconcile_send_journal(None);
        assert_eq!(w.send_journal.rows[&txid].state, SendState::Abandoned);
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, Some(20));

        at_height(&mut w, 500);
        w.reconcile_after_scan_merge(None, ended);
        assert_eq!(w.send_journal.rows[&txid].state, SendState::Abandoned);
        assert_eq!(
            w.send_journal.rows[&txid].lock_baseline, None,
            "the end date releases the lock and keeps the user's word"
        );
    }

    /// An out-of-view row that carries no inputs claims nothing a later
    /// scan can return.
    #[test]
    fn an_unwatched_send_with_no_inputs_stays_unwatched() {
        let txid = [0x85; 32];
        let mut w = WalletLedger::empty();
        dispatched_row(&mut w, txid, 0x11);
        w.send_journal
            .rows
            .get_mut(&txid)
            .expect("planted")
            .inputs
            .clear();
        at_height(&mut w, 30);
        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            out_of_view(WatchOrigin::Dispatched)
        );
        w.ledger.transfers.push(mk_transfer(0x11, 10));
        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            out_of_view(WatchOrigin::Dispatched)
        );
    }

    /// A live in-flight send is untouched: its input is present and
    /// unspent, which is exactly the state the F14 lock exists to
    /// protect. Step 3 under-fires by design.
    #[test]
    fn reconcile_holds_a_live_in_flight_send() {
        let txid = [0x79; 32];
        let mut w = WalletLedger::empty();
        w.ledger.transfers.push(mk_transfer(0x11, 10));
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        dispatched_row(&mut w, txid, 0x11);

        w.reconcile_send_journal(None);

        assert_eq!(w.send_journal.rows[&txid].state, SendState::Dispatched);
        assert!(
            w.spend_locks()
                .contains(shekyl_types::GlobalOutputIndex::from_raw(0x11)),
            "the §7.1 self-link defence stays up while the send can still land"
        );
    }

    /// One surviving carried input is a complete witness, so a
    /// partially-replayed row is **not** released — even though some of
    /// its inputs are not in this ledger.
    ///
    /// This is the control for the tempting per-input rewrite of the
    /// unwitnessable predicate ("some input is gone ⇒ release"). Spend
    /// detection is per key image, and the confirm edge accepts any
    /// transfer carrying the row's txid, so the surviving input still
    /// reports the confirmation. Releasing here would drop a live §7.1
    /// self-link defence on a send that can still land.
    #[test]
    fn reconcile_holds_a_send_with_one_input_still_in_view() {
        let txid = [0x7B; 32];
        let mut w = WalletLedger::empty();
        // gindex 0x11 replayed after the rescan; 0x12 did not.
        w.ledger.transfers.push(mk_transfer(0x11, 10));
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        {
            use crate::send_journal_block::{SendInputRef, SendRecord};
            w.send_journal.rows.insert(
                txid,
                SendRecord {
                    signer: crate::KeySet::Principal,
                    dispatched_at_height: BlockHeight::from_raw(20),
                    reference_height: BlockHeight::from_raw(20),
                    fee: 5,
                    recipients: Vec::new(),
                    change_amount: 0,
                    inputs: vec![
                        SendInputRef {
                            gindex: 0x11,
                            amount: 1,
                        },
                        SendInputRef {
                            gindex: 0x12,
                            amount: 1,
                        },
                    ],
                    lock_baseline: Some(25),
                    state: SendState::Dispatched,
                    tx_bytes: None,
                },
            );
        }

        w.reconcile_send_journal(None);

        assert_eq!(w.send_journal.rows[&txid].state, SendState::Dispatched);
        let locks = w.spend_locks();
        assert!(
            locks.contains(shekyl_types::GlobalOutputIndex::from_raw(0x11))
                && locks.contains(shekyl_types::GlobalOutputIndex::from_raw(0x12))
        );
    }

    /// An `Abandoned` row loses its lock to a foreign spend but keeps
    /// its user-authored state — the user said "give up on this," not
    /// "presume it dead." Coins the ledger does not hold are the other
    /// edge: the decision becomes the origin
    /// (`an_abandoned_send_leaves_view_and_returns`).
    #[test]
    fn reconcile_release_preserves_the_user_authored_abandon() {
        let txid = [0x7A; 32];
        let mut w = WalletLedger::empty();
        let mut coin = mk_transfer(0x11, 10);
        coin.spent = true;
        coin.spent_height = Some(BlockHeight::from_raw(28));
        coin.spending_tx_hash = Some(shekyl_types::TxHash::from_bytes([0xAB; 32]));
        w.ledger.transfers.push(coin);
        at_height(&mut w, 30);
        dispatched_row(&mut w, txid, 0x11);
        w.send_journal.rows.get_mut(&txid).unwrap().state = SendState::Abandoned;

        w.reconcile_send_journal(None);

        assert_eq!(w.send_journal.rows[&txid].state, SendState::Abandoned);
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, None);
        assert!(w.spend_locks().is_empty());
    }

    /// Accepting-verdict path: stamping the journal baseline is the
    /// sole write (C2) — the derived lock view arms with it, and
    /// nothing is written to any ledger row. This is the site both
    /// fresh accept and AlreadyInChain share.
    /// A dispatch whose save failed is undone whole under the same
    /// guard: no journal row, no retained secret, no pending reference —
    /// so the next unrelated save cannot write a send the user was told
    /// did not go.
    #[test]
    fn undo_unsaved_dispatch_removes_row_secret_and_pending_reference() {
        let txid = [0x46; 32];
        let mut w = WalletLedger::empty();
        w.record_retained_tx_key(
            txid,
            crate::tx_meta_block::TxSecretKey::new(
                shekyl_crypto_pq::TxKey::seeded([0x5C; 32]).store(),
            ),
        );
        w.record_dispatched_send(
            txid,
            DispatchHeights {
                dispatched_at: shekyl_types::BlockHeight::ZERO,
                reference: shekyl_types::BlockHeight::ZERO,
            },
            0,
            Vec::new(),
            crate::SentInputs {
                signer: crate::KeySet::Principal,
                refs: Vec::new(),
            },
            vec![0xAA],
        );
        assert!(w.send_journal.rows.contains_key(&txid));
        assert!(w.tx_meta.tx_keys.contains_key(&txid));
        assert!(w.sync_state.pending_tx_hashes.contains(&txid));

        w.undo_unsaved_dispatch(&txid);

        assert!(!w.send_journal.rows.contains_key(&txid));
        assert!(!w.tx_meta.tx_keys.contains_key(&txid));
        assert!(!w.sync_state.pending_tx_hashes.contains(&txid));
        w.check_invariants()
            .expect("an undone dispatch leaves no orphan");
    }

    #[test]
    fn stamp_send_lock_baseline_arms_the_derived_view() {
        use crate::send_journal_block::{JournalPayee, JournalRecipient, SendInputRef};

        let txid = [0x44; 32];
        let mut w = WalletLedger::empty();
        let mut unlocked = mk_transfer(0x41, 10);
        unlocked.global_output_index = shekyl_types::GlobalOutputIndex::from_raw(300);
        w.ledger.transfers.push(unlocked);
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.record_dispatched_send(
            txid,
            DispatchHeights {
                dispatched_at: shekyl_types::BlockHeight::from_raw(30),
                reference: shekyl_types::BlockHeight::ZERO,
            },
            5,
            vec![JournalRecipient {
                payee: JournalPayee::Address("shekyl1example".to_owned()),
                amount: 1,
                rid: None,
            }],
            crate::SentInputs {
                signer: crate::KeySet::Principal,
                refs: vec![SendInputRef {
                    gindex: 300,
                    amount: 10,
                }],
            },
            vec![0xAA],
        );
        assert!(
            w.spend_locks().is_empty(),
            "dispatch does not arm the lock — only an accepting verdict does"
        );

        w.stamp_send_lock_baseline(&txid, 25);
        let locks = w.spend_locks();
        let lock = locks
            .get(shekyl_types::GlobalOutputIndex::from_raw(300))
            .expect("stamp arms the derived F14 lock");
        assert_eq!(lock.tx_hash.to_bytes(), txid);
        assert_eq!(
            lock.accepted_at_height,
            shekyl_types::BlockHeight::from_raw(25)
        );
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, Some(25));
        assert!(
            !w.ledger.transfers[0].is_spendable(
                crate::SpendHorizon::at_tip(
                    shekyl_types::BlockHeight::from_raw(u64::MAX),
                    crate::MIN_REORG_DEPTH
                ),
                &locks
            ),
            "the armed lock excludes the carried input from selection"
        );
        w.check_invariants().expect("invariants hold after stamp");
    }

    /// The derived lock view's consumer-side precedence (PR-SJ-1b): a
    /// spent carried input is superseded by confirmed evidence at every
    /// consumer (`is_spendable` checks `spent` first), a not-yet-replayed
    /// input locks the moment its row reappears (nothing to re-apply —
    /// the derivation reads the journal, which survives the wipe), and
    /// the derivation itself is pure.
    #[test]
    fn derived_locks_respect_spent_precedence_and_survive_replay_gaps() {
        use crate::send_journal_block::{SendInputRef, SendRecord, SendState};

        let txid = [0x42; 32];
        let mut w = WalletLedger::empty();
        let mut unlocked = mk_transfer(0x21, 10);
        unlocked.global_output_index = shekyl_types::GlobalOutputIndex::from_raw(100);
        let mut spent = mk_transfer(0x22, 10);
        spent.global_output_index = shekyl_types::GlobalOutputIndex::from_raw(101);
        spent.spent = true;
        spent.key_image = Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
            [9u8; 32],
        ));
        spent.spent_height = Some(shekyl_types::BlockHeight::from_raw(12));
        w.ledger.transfers.push(unlocked);
        w.ledger.transfers.push(spent);
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(20),
                reference_height: BlockHeight::from_raw(20),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![
                    SendInputRef {
                        gindex: 100,
                        amount: 1,
                    },
                    SendInputRef {
                        gindex: 101,
                        amount: 1,
                    },
                    SendInputRef {
                        gindex: 999,
                        amount: 1,
                    }, // not replayed yet
                ],
                lock_baseline: Some(25),
                state: SendState::Dispatched,
                tx_bytes: None,
            },
        );

        let locks = w.spend_locks();
        assert_eq!(locks.len(), 3);
        for gindex in [100, 101, 999] {
            assert!(
                locks.contains(shekyl_types::GlobalOutputIndex::from_raw(gindex)),
                "the derivation carries every journal input, replayed or not"
            );
        }
        assert!(
            !w.ledger.transfers[0].is_spendable(
                crate::SpendHorizon::at_tip(
                    shekyl_types::BlockHeight::from_raw(u64::MAX),
                    crate::MIN_REORG_DEPTH
                ),
                &locks
            ),
            "unspent carried input is excluded from selection"
        );
        assert!(
            !w.ledger.transfers[1].is_spendable(
                crate::SpendHorizon::at_tip(
                    shekyl_types::BlockHeight::from_raw(u64::MAX),
                    crate::MIN_REORG_DEPTH
                ),
                &locks
            ),
            "spent input stays unspendable via `spent`, not the lock"
        );
        assert_eq!(locks, w.spend_locks(), "derivation is pure");
        w.check_invariants().expect("invariants hold");
    }

    /// P3-4: `abandon_send` is the journal edge plus the I-2 reference
    /// migration in one guard-atomic operation — pending entry removed,
    /// `tx_keys` untouched, the journal row now the live reference
    /// (retention reconcile does not collect), idempotent on re-call.
    #[test]
    fn abandon_send_migrates_the_retention_reference() {
        use crate::send_journal_block::{AbandonEdge, SendInputRef, SendRecord, SendState};

        let txid = [0x66; 32];
        let mut w = WalletLedger::empty();
        insert_secret(&mut w, txid);
        w.sync_state.pending_tx_hashes.push(txid);
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(20),
                reference_height: BlockHeight::from_raw(20),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![SendInputRef {
                    gindex: 7,
                    amount: 1,
                }],
                lock_baseline: None,
                state: SendState::PresumedDead,
                tx_bytes: None,
            },
        );
        w.check_invariants().expect("pre-abandon shape is valid");

        let abandoned = w.abandon_send(&txid, holding_rule());
        let was_pending = abandoned.was_pending;
        assert_eq!(
            abandoned.edge,
            AbandonEdge::Applied {
                previous: SendState::PresumedDead,
                locked: false,
            }
        );
        assert!(was_pending, "the pending entry was migrated");
        assert!(w.sync_state.pending_tx_hashes.is_empty());
        assert_eq!(w.send_journal.rows[&txid].state, SendState::Abandoned);
        assert!(
            w.tx_meta.tx_keys.contains_key(&txid),
            "keys retained (C2) — abandon never touches proof material"
        );
        w.check_invariants()
            .expect("the journal row is the I-2 reference after migration");

        // The merge reconciler must not collect the journal-held secret.
        let (confirmed, collected) = w.reconcile_tx_key_retention(false);
        assert_eq!((confirmed, collected), (0, 0));
        assert!(w.tx_meta.tx_keys.contains_key(&txid));

        // Idempotent re-call: no edge, nothing else changes.
        let again = w.abandon_send(&txid, holding_rule());
        assert_eq!(again.edge, AbandonEdge::AlreadyAbandoned);
        assert!(!again.was_pending);

        // Unknown txid is named, not collapsed, and releases nothing.
        let missing = w.abandon_send(&[0xEE; 32], holding_rule());
        assert_eq!(missing.edge, AbandonEdge::NotFound);
        assert!(!missing.was_pending);
    }

    /// The fail-closed rollback restores exactly the pre-abandon shape:
    /// the row's state and baseline, and the pending reference. Red edit:
    /// restore only the state, and the rolled-back row stays held.
    #[test]
    fn undo_abandon_restores_the_pre_abandon_shape() {
        use crate::send_journal_block::{AbandonEdge, SendInputRef, SendRecord, SendState};

        let txid = [0x67; 32];
        let mut w = WalletLedger::empty();
        insert_secret(&mut w, txid);
        w.sync_state.pending_tx_hashes.push(txid);
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(20),
                reference_height: BlockHeight::from_raw(20),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![SendInputRef {
                    gindex: 7,
                    amount: 1,
                }],
                lock_baseline: None,
                state: SendState::Dispatched,
                tx_bytes: None,
            },
        );

        let abandoned = w.abandon_send(&txid, holding_rule());
        let AbandonEdge::Applied { locked, .. } = abandoned.edge else {
            panic!("expected Applied, got {:?}", abandoned.edge);
        };
        assert!(
            locked,
            "a dispatch with no verdict is locked by its abandon"
        );
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, Some(20));
        w.undo_abandon(abandoned);

        assert_eq!(w.send_journal.rows[&txid].state, SendState::Dispatched);
        assert_eq!(
            w.send_journal.rows[&txid].lock_baseline, None,
            "the rollback clears the baseline the abandon stamped"
        );
        assert_eq!(w.sync_state.pending_tx_hashes, vec![txid]);
        w.check_invariants().expect("rollback restores I-2");
    }

    /// Defense in depth: if a concurrent path confirmed the row before
    /// rollback, `undo_abandon` must not clobber the confirm or
    /// re-introduce a stale pending reference.
    #[test]
    fn undo_abandon_is_noop_when_row_already_advanced() {
        use crate::send_journal_block::{SendInputRef, SendRecord, SendState};

        let txid = [0x68; 32];
        let mut w = WalletLedger::empty();
        insert_secret(&mut w, txid);
        w.sync_state.pending_tx_hashes.push(txid);
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(20),
                reference_height: BlockHeight::from_raw(20),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![SendInputRef {
                    gindex: 7,
                    amount: 1,
                }],
                lock_baseline: None,
                state: SendState::Dispatched,
                tx_bytes: None,
            },
        );
        let abandoned = w.abandon_send(&txid, holding_rule());
        w.send_journal.rows.get_mut(&txid).expect("row").state = SendState::Confirmed {
            height: BlockHeight::from_raw(30),
        };

        w.undo_abandon(abandoned);

        assert_eq!(
            w.send_journal.rows[&txid].state,
            SendState::Confirmed {
                height: BlockHeight::from_raw(30)
            },
            "confirm must not be clobbered by a late unabandon"
        );
        assert!(
            w.sync_state.pending_tx_hashes.is_empty(),
            "stale pending must not be re-added over a confirmed row"
        );
    }

    /// P3-1's lock-bearing set is non-terminal-or-abandoned: an
    /// `Abandoned` row with a retained baseline keeps its carried
    /// input locked in the derived view (the self-link defence for an
    /// abandoned-but-still-landable send), while a released row
    /// (baseline `None`) derives no lock. Since PR-SJ-1b nothing
    /// re-applies — the derivation reads the journal directly.
    #[test]
    fn derived_locks_cover_abandoned_rows_with_baseline() {
        use crate::send_journal_block::{SendInputRef, SendRecord, SendState};

        let armed = [0x51; 32];
        let released = [0x52; 32];
        let mut w = WalletLedger::empty();
        let mut a = mk_transfer(0x21, 10);
        a.global_output_index = shekyl_types::GlobalOutputIndex::from_raw(400);
        let mut b = mk_transfer(0x22, 10);
        b.global_output_index = shekyl_types::GlobalOutputIndex::from_raw(401);
        w.ledger.transfers.push(a);
        w.ledger.transfers.push(b);
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        for (txid, gindex, baseline) in [(armed, 400, Some(25)), (released, 401, None)] {
            w.send_journal.rows.insert(
                txid,
                SendRecord {
                    signer: crate::KeySet::Principal,
                    dispatched_at_height: BlockHeight::from_raw(20),
                    reference_height: BlockHeight::from_raw(20),
                    fee: 5,
                    recipients: Vec::new(),
                    change_amount: 0,
                    inputs: vec![SendInputRef { gindex, amount: 1 }],
                    lock_baseline: baseline,
                    state: SendState::Abandoned,
                    tx_bytes: None,
                },
            );
        }

        let locks = w.spend_locks();
        let lock = locks
            .get(shekyl_types::GlobalOutputIndex::from_raw(400))
            .expect("abandoned-with-baseline derives its lock");
        assert_eq!(lock.tx_hash.to_bytes(), armed);
        assert_eq!(
            lock.accepted_at_height,
            shekyl_types::BlockHeight::from_raw(25)
        );
        assert!(
            !locks.contains(shekyl_types::GlobalOutputIndex::from_raw(401)),
            "a released abandoned row (baseline None) derives no lock"
        );
        assert!(
            !w.ledger.transfers[0].is_spendable(
                crate::SpendHorizon::at_tip(
                    shekyl_types::BlockHeight::from_raw(u64::MAX),
                    crate::MIN_REORG_DEPTH
                ),
                &locks
            ),
            "the armed abandoned row's input stays excluded from selection"
        );
        assert!(
            w.ledger.transfers[1].is_spendable(
                crate::SpendHorizon::at_tip(
                    shekyl_types::BlockHeight::from_raw(u64::MAX),
                    crate::MIN_REORG_DEPTH
                ),
                &locks
            ),
            "the released row's input is selectable again"
        );
        w.check_invariants().expect("invariants hold");
    }

    /// P3-4: a late confirmation un-abandons loudly — the confirm edge
    /// flips `Abandoned → Confirmed` rather than staying wrong.
    #[test]
    fn reconcile_send_journal_unabandons_on_late_confirmation() {
        use crate::send_journal_block::{SendRecord, SendState};

        let txid = [0x53; 32];
        let mut w = WalletLedger::empty();
        let mut spent = mk_transfer(0x31, 10);
        spent.global_output_index = shekyl_types::GlobalOutputIndex::from_raw(500);
        spent.spent = true;
        spent.key_image = Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
            [7u8; 32],
        ));
        spent.spent_height = Some(shekyl_types::BlockHeight::from_raw(19));
        spent.spending_tx_hash = Some(shekyl_types::TxHash::from_bytes(txid));
        w.ledger.transfers.push(spent);
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(15),
                reference_height: BlockHeight::from_raw(15),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: Vec::new(),
                lock_baseline: None,
                state: SendState::Abandoned,
                tx_bytes: None,
            },
        );

        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            SendState::Confirmed {
                height: BlockHeight::from_raw(19)
            },
            "late confirmation un-abandons the row"
        );
    }

    /// P3-1: confirm edges are refresh-authoritative (observed
    /// `spending_tx_hash` moves the row to Confirmed — including a loud
    /// late confirmation out of PresumedDead), and a reorg at/below the
    /// confirming height returns the row to Dispatched.
    #[test]
    fn reconcile_send_journal_confirms_reorgs_and_unpresumes() {
        use crate::send_journal_block::{SendRecord, SendState};

        let txid = [0x43; 32];
        let mut w = WalletLedger::empty();
        let mut spent = mk_transfer(0x31, 10);
        spent.global_output_index = shekyl_types::GlobalOutputIndex::from_raw(200);
        spent.spent = true;
        spent.key_image = Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
            [8u8; 32],
        ));
        spent.spent_height = Some(shekyl_types::BlockHeight::from_raw(18));
        spent.spending_tx_hash = Some(shekyl_types::TxHash::from_bytes(txid));
        w.ledger.transfers.push(spent);
        w.ledger.tip = Some(crate::BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(15),
                reference_height: BlockHeight::from_raw(15),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: Vec::new(),
                lock_baseline: None,
                state: SendState::PresumedDead,
                tx_bytes: None,
            },
        );

        w.reconcile_send_journal(None);
        assert_eq!(
            w.send_journal.rows[&txid].state,
            SendState::Confirmed {
                height: BlockHeight::from_raw(18)
            },
            "late confirmation un-presumes the row"
        );

        // A real reorg's merge rewinds the transfer's spend marking
        // (`handle_reorg` un-marks orphaned confirmed spends) BEFORE the
        // reconciler post-pass runs — model that ordering contract here,
        // else step 2 would correctly re-confirm from the still-marked row.
        {
            let td = &mut w.ledger.transfers[0];
            td.spent = false;
            td.spent_height = None;
            td.spending_tx_hash = None;
        }
        w.reconcile_send_journal(Some(BlockHeight::from_raw(18)));
        assert_eq!(
            w.send_journal.rows[&txid].state,
            SendState::Dispatched,
            "a reorg at the confirming height returns the row to Dispatched"
        );
    }

    /// A refresh can confirm a send before its verdict returns, leaving
    /// `Confirmed` with no baseline. The lost-answer stamp places the
    /// dispatch baseline on that row, so the reorg that returns it to
    /// `Dispatched` keeps the inputs locked. Red edit: stamp only
    /// `Dispatched`, and the reorg frees the input.
    #[test]
    fn a_confirm_before_the_verdict_keeps_its_lock_across_a_reorg() {
        use crate::send_journal_block::{SendInputRef, SendRecord, SendState};

        let txid = [0x44; 32];
        let mut w = WalletLedger::empty();
        w.ledger.tip = Some(crate::BlockchainTip::new(
            BlockHeight::from_raw(30),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        // The input is still in the ledger, unspent: the reorg undid the
        // spend, so the row is witnessable and the refute edge does not fire.
        let mut owned = mk_transfer(0x07, 10);
        owned.global_output_index = shekyl_types::GlobalOutputIndex::from_raw(7);
        w.ledger.transfers.push(owned);
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(15),
                reference_height: BlockHeight::from_raw(15),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![SendInputRef {
                    gindex: 7,
                    amount: 50,
                }],
                lock_baseline: None,
                state: SendState::Confirmed {
                    height: BlockHeight::from_raw(20),
                },
                tx_bytes: Some(vec![0xAA]),
            },
        );

        assert!(w.send_journal.lock_unverdicted_dispatch(&txid));
        assert_eq!(w.send_journal.rows[&txid].lock_baseline, Some(15));

        w.reconcile_send_journal(Some(BlockHeight::from_raw(20)));
        assert_eq!(
            w.send_journal.rows[&txid].state,
            SendState::Dispatched,
            "the confirming block is gone"
        );
        assert!(
            w.send_journal
                .spend_locks()
                .contains(shekyl_types::GlobalOutputIndex::from_raw(7)),
            "the reorg keeps the input locked"
        );
    }

    /// An abandon is what first locks a send still in its round trip. When
    /// that lock's end date is already final, the same write releases it.
    /// Red edit: drop the end step from `abandon_send`, and the baseline stays.
    #[test]
    fn an_abandon_past_the_end_date_releases_the_lock() {
        use crate::send_journal_block::{SendInputRef, SendRecord, SendState};

        let txid = [0x45; 32];
        let mut w = WalletLedger::empty();
        w.ledger.tip = Some(crate::BlockchainTip::new(
            BlockHeight::from_raw(200),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(10),
                reference_height: BlockHeight::from_raw(10),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![SendInputRef {
                    gindex: 9,
                    amount: 50,
                }],
                lock_baseline: None,
                state: SendState::Dispatched,
                tx_bytes: Some(vec![0xAA]),
            },
        );
        let rule = SendEndRule {
            max_age: BlockCount::from_raw(100),
            max_reorg_depth: BlockCount::from_raw(10),
        };
        // 10 + 100 + 10 = 120, and the wallet is at 200.
        let abandoned = w.abandon_send(&txid, rule);
        assert!(matches!(
            abandoned.edge,
            crate::AbandonEdge::Applied { locked: true, .. }
        ));
        let row = &w.send_journal.rows[&txid];
        assert_eq!(row.state, SendState::Abandoned);
        assert_eq!(row.lock_baseline, None, "the end step released the lock");
        assert!(
            w.send_journal.spend_locks().is_empty(),
            "the inputs are free"
        );
    }

    /// A failed save restores every row the abandon write changed. The
    /// target already held a lock and was past its end, so the end step
    /// cleared that baseline; a sibling past its end was released in the
    /// same write. Red edit: restore only the target's state, and the
    /// sibling stays released while the target comes back with no lock.
    #[test]
    fn a_failed_abandon_restores_the_locked_send_and_its_sibling() {
        use crate::send_journal_block::{SendInputRef, SendRecord, SendState};

        let target = [0x46; 32];
        let sibling = [0x47; 32];
        let mut w = WalletLedger::empty();
        w.ledger.tip = Some(crate::BlockchainTip::new(
            BlockHeight::from_raw(200),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        for (txid, gindex) in [(target, 11u64), (sibling, 12)] {
            w.send_journal.rows.insert(
                txid,
                SendRecord {
                    signer: crate::KeySet::Principal,
                    dispatched_at_height: BlockHeight::from_raw(10),
                    reference_height: BlockHeight::from_raw(10),
                    fee: 5,
                    recipients: Vec::new(),
                    change_amount: 0,
                    inputs: vec![SendInputRef { gindex, amount: 50 }],
                    lock_baseline: Some(10),
                    state: SendState::Dispatched,
                    tx_bytes: Some(vec![0xAA]),
                },
            );
        }
        let rule = SendEndRule {
            max_age: BlockCount::from_raw(100),
            max_reorg_depth: BlockCount::from_raw(10),
        };
        let abandoned = w.abandon_send(&target, rule);
        assert_eq!(w.send_journal.rows[&target].state, SendState::Abandoned);
        assert_eq!(w.send_journal.rows[&target].lock_baseline, None);
        assert_eq!(w.send_journal.rows[&sibling].state, SendState::PresumedDead);
        assert_eq!(w.send_journal.rows[&sibling].lock_baseline, None);

        w.undo_abandon(abandoned);

        for (txid, gindex) in [(target, 11u64), (sibling, 12)] {
            let row = &w.send_journal.rows[&txid];
            assert_eq!(row.state, SendState::Dispatched, "{txid:?}");
            assert_eq!(row.lock_baseline, Some(10), "{txid:?}");
            assert!(
                w.send_journal
                    .spend_locks()
                    .contains(shekyl_types::GlobalOutputIndex::from_raw(gindex)),
                "gindex {gindex} is locked again"
            );
        }
    }

    /// A refusal writes nothing. A send already past its end stays locked
    /// until the merge or the open, which is where that release is saved.
    #[test]
    fn a_refused_abandon_leaves_a_final_send_locked() {
        use crate::send_journal_block::{SendInputRef, SendRecord, SendState};

        let sibling = [0x48; 32];
        let mut w = WalletLedger::empty();
        w.ledger.tip = Some(crate::BlockchainTip::new(
            BlockHeight::from_raw(200),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        w.send_journal.rows.insert(
            sibling,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(10),
                reference_height: BlockHeight::from_raw(10),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![SendInputRef {
                    gindex: 13,
                    amount: 50,
                }],
                lock_baseline: Some(10),
                state: SendState::Dispatched,
                tx_bytes: Some(vec![0xAA]),
            },
        );
        let rule = SendEndRule {
            max_age: BlockCount::from_raw(100),
            max_reorg_depth: BlockCount::from_raw(10),
        };
        let refused = w.abandon_send(&[0xEE; 32], rule);
        assert_eq!(refused.edge, crate::AbandonEdge::NotFound);
        let row = &w.send_journal.rows[&sibling];
        assert_eq!(row.state, SendState::Dispatched);
        assert_eq!(row.lock_baseline, Some(10));
    }

    /// A send released, then confirmed by the scan, then reorged. The open
    /// sweep stamps a `Confirmed` row that has no baseline, because a
    /// refresh can confirm a send before its verdict. When the end date is
    /// already final, the same merge that reorgs the row back to
    /// `Dispatched` ends it again. Red edit: drop the end step from the
    /// merge, and the reorg leaves the input locked.
    #[test]
    fn a_late_confirm_past_the_end_does_not_stay_locked() {
        let (mut w, txid, rule) = released_then_confirmed(200, 10);
        assert!(w.send_journal.lock_unverdicted_dispatches() >= 1);
        unconfirm(&mut w);
        w.reconcile_after_scan_merge(Some(BlockHeight::from_raw(20)), rule);
        let row = &w.send_journal.rows[&txid];
        assert_eq!(row.state, crate::SendState::PresumedDead);
        assert_eq!(row.lock_baseline, None);
        assert!(w.send_journal.spend_locks().is_empty());
    }

    /// The same shape before the end date keeps the lock. The open stamp
    /// on a confirmed row with no baseline is what a reorg re-locks from.
    /// Red edit: stamp only `Dispatched` at open, and the reorg frees the
    /// input.
    #[test]
    fn a_late_confirm_before_the_end_keeps_its_lock() {
        let (mut w, txid, rule) = released_then_confirmed(50, 40);
        assert!(w.send_journal.lock_unverdicted_dispatches() >= 1);
        unconfirm(&mut w);
        w.reconcile_after_scan_merge(Some(BlockHeight::from_raw(45)), rule);
        let row = &w.send_journal.rows[&txid];
        assert_eq!(row.state, crate::SendState::Dispatched);
        assert_eq!(row.lock_baseline, Some(40));
        assert!(w
            .send_journal
            .spend_locks()
            .contains(shekyl_types::GlobalOutputIndex::from_raw(7)));
    }

    /// A `PresumedDead` row the scan then confirms, at `synced`, referencing
    /// `reference`. The confirming spend sits at height 20 when `reference`
    /// is 10, and at 45 when `reference` is 40.
    fn released_then_confirmed(
        synced: u64,
        reference: u64,
    ) -> (WalletLedger, [u8; 32], SendEndRule) {
        use crate::send_journal_block::{SendInputRef, SendRecord, SendState};

        let txid = [0x49; 32];
        let mut w = WalletLedger::empty();
        w.ledger.tip = Some(crate::BlockchainTip::new(
            BlockHeight::from_raw(synced),
            shekyl_types::BlockHash::from_bytes([0x7E; 32]),
        ));
        let mut spent = mk_transfer(0x07, 10);
        spent.global_output_index = shekyl_types::GlobalOutputIndex::from_raw(7);
        spent.spent = true;
        spent.spent_height = Some(BlockHeight::from_raw(if reference == 10 { 20 } else { 45 }));
        spent.spending_tx_hash = Some(shekyl_types::TxHash::from_bytes(txid));
        w.ledger.transfers.push(spent);
        w.send_journal.rows.insert(
            txid,
            SendRecord {
                signer: crate::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(reference),
                reference_height: BlockHeight::from_raw(reference),
                fee: 5,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![SendInputRef {
                    gindex: 7,
                    amount: 50,
                }],
                lock_baseline: None,
                state: SendState::PresumedDead,
                tx_bytes: Some(vec![0xAA]),
            },
        );
        let rule = SendEndRule {
            max_age: BlockCount::from_raw(100),
            max_reorg_depth: BlockCount::from_raw(10),
        };
        w.reconcile_send_journal(None);
        assert!(
            matches!(
                w.send_journal.rows[&txid].state,
                SendState::Confirmed { .. }
            ),
            "the scan confirms the released send"
        );
        assert_eq!(
            w.send_journal.rows[&txid].lock_baseline, None,
            "a release's confirm does not grow a lock by itself"
        );
        (w, txid, rule)
    }

    fn unconfirm(w: &mut WalletLedger) {
        let td = &mut w.ledger.transfers[0];
        td.spent = false;
        td.spent_height = None;
        td.spending_tx_hash = None;
    }
}
