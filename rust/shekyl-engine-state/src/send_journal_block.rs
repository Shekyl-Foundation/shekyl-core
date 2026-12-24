// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Send-journal block — the wallet's dispatch-authored record of its own
//! sends (`docs/design/WALLET_SEND_RECORD.md`, ratified R1 passes 1–3).
//!
//! Sixth `.wallet`-side ledger block, and the first whose whole purpose is
//! **dispatch-authored** state: everything in here was written by this
//! wallet at or after tx dispatch and is *not* rebuildable from a chain
//! replay (recipients and the per-recipient split are cryptographically
//! unrecoverable under CT — §1 recoverability table). It therefore lives
//! outside [`LedgerBlock`](crate::ledger_block::LedgerBlock) and survives
//! `reset_scan_derived_state` **by construction** (C6/C7): rescan
//! reconstructs `LedgerBlock`; nothing needs to remember to preserve this.
//!
//! # Ownership (C2)
//!
//! The journal **owns** the dispatch facts: the selected input set, the
//! realized recipients, the realized fee (the wire tx's cleartext fee —
//! never an estimator output, roadmap R-4), and the lock baseline. The F14
//! awaiting-confirmation lock set is a **derived view** of those facts
//! ([`SendJournalBlock::spend_locks`], PR-SJ-1b) — never a second
//! persisted representation on
//! [`TransferDetails`](crate::transfer::TransferDetails).
//!
//! # State machine (append-only)
//!
//! [`SendState`] is **append-only**: variants are never removed, renamed,
//! or reordered — new states (the A4 clause-(2) `ExportedUnsigned`) are
//! appended after the last variant, so old files read forward with no
//! encoding migration. The discriminant-stability KAT below pins this;
//! treat a KAT failure as a broken promise, not a snapshot to refresh.
//! (`Abandoned` was the first such append, PR-SJ-3; `OutOfView` the
//! second.)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use shekyl_address::MultisigAddressPayload;
use shekyl_types::{BlockCount, BlockHeight};

use crate::group_payee::{GroupFingerprint, StoredGroupAddress};
use crate::pending_post_block::end_date;

/// Current send-journal block schema version.
///
/// Version `2` appends [`SendState::Abandoned`] (PR-SJ-3). The append is
/// wire-additive (the discriminant KAT pins every pre-existing encoding),
/// so the bump follows rule 142's snapshot pairing, not a byte-layout
/// break: pre-genesis, strict-equality gating stays the cheapest honest
/// policy, and the additive-read-forward load path is the A4 reopen's
/// concern (`docs/FOLLOWUPS.md` "A4 DECIDED").
/// Version `3` (height-semantics Phase 2f): `dispatched_at_height` and
/// `SendState::Confirmed::height` are [`BlockHeight`]. Postcard bytes of
/// the transparent `u64` stay identical; the schema type-name change
/// still bumps.
/// Version `4` (2026-09-28): [`SendRecipient::rid`] — the payment request
/// a recipient's output answered, stored at dispatch as PR-SJ-1 ruled
/// (`WALLET_SEND_RECORD.md` §1), so "paid request #N" never needs the
/// trial re-derivation. A new field in a positional postcard struct;
/// strict-equality gating, pre-genesis, no migration.
/// Version `5` (2026-10-18): [`SendRecipient::destination`] replaces the
/// address string with [`SendDestination`], so a stake's funding row
/// records that it funded this wallet's own persona; a persona has no address.
/// Strict-equality gating, pre-genesis, no migration.
/// Version `6` (2026-11-12, A19): [`SendRecord::tx_bytes`] — the signed,
/// network-exposed bytes, saved with the row at dispatch so a send whose
/// verdict a restart crossed can still be resent, by the user's decision
/// (`DAEMON_SUBMIT_VERDICT.md` §5.3). Strict-equality gating, pre-genesis,
/// no migration.
/// Version `7` (2026-11-22, R-37): [`SendDestination::Group`] — a payment
/// to a multisig group names the group by its address's fingerprint, and
/// the block stores each paid group's address once
/// ([`SendJournalBlock::group_address`]). Strict-equality gating,
/// pre-genesis, no migration: a version-6 wallet is restored from its seed.
/// Version `8` (2026-12-07): [`SendRecord::reference_height`] — the height
/// of the reference block the saved bytes' proof is anchored to. A
/// dispatched send ends when its WR-Q3 end date is final on the wallet's
/// own chain ([`SendEndRule`]), and that date is keyed on this height,
/// never on the dispatch height. Strict-equality gating, pre-genesis, no
/// migration: a version-7 wallet is restored from its seed.
/// Version `9` (2026-12-23): appends [`SendState::OutOfView`], the state
/// of a send none of whose coins the wallet's ledger holds any more. The
/// append is encoding-additive (the discriminant KAT pins every
/// earlier encoding). Strict-equality gating, pre-genesis, no migration:
/// a version-8 wallet is restored from its seed.
pub const SEND_JOURNAL_BLOCK_VERSION: u32 = 9;

/// The wallet's own outputs that must not be spent again yet, keyed by
/// `global_output_index`: for each, a transaction spending it is already
/// on the wire and has not confirmed. Consumed by balance, spendability,
/// and selection in place of the retired
/// `TransferDetails::awaiting_confirmation` field.
///
/// Selecting a locked output would build a second transaction bearing
/// the same key image. Both would be publicly linkable as coming from
/// one wallet — the §7.1 self-link artifact — and only one could ever be
/// mined. This set is what stops that.
///
/// The design spec calls this the *F14 awaiting-confirmation lock*
/// (`docs/design/DAEMON_SUBMIT_VERDICT.md` §2.6). That tag is a
/// cross-reference and stays in prose; it is deliberately not the type
/// name, which has to say what is locked and why to a reader who has
/// never opened the spec — and which would start lying if the spec ever
/// renumbers.
///
/// **A newtype, deliberately, and with no `Default`** (PR-SJ-1b
/// review): while the lock rode on [`crate::TransferDetails`] every
/// consumer got the defence for free. Once it became a parameter, a
/// plain `BTreeMap` alias would have let any caller satisfy the type
/// with `&Default::default()` — a lock-blind map that compiles, reads as
/// innocuous, and silently re-offers an output whose spend is already on
/// the wire. Sealing the field so that
/// [`SendJournalBlock::spend_locks`] is the *only* way
/// to obtain a value makes "I forgot the locks" unrepresentable instead
/// of merely discouraged; a caller with no journal in scope must write
/// `SendJournalBlock::empty().spend_locks()` and say so
/// out loud.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightSpendLocks(
    BTreeMap<shekyl_types::GlobalOutputIndex, crate::transfer::AwaitingConfirmation>,
);

/// Every accessor is `#[inline]`, and that is load-bearing rather than
/// decorative. [`crate::WalletLedger::spendable_outputs`] and the
/// scanner's `BalanceSummary::compute` call [`InFlightSpendLocks::contains`]
/// **once per transfer row**, from a different crate. The `BTreeMap`
/// alias these replaced was generic, so its `contains_key` instantiated
/// in — and inlined into — the caller. A bare inherent method on a
/// concrete newtype does not: without the attribute each row pays a
/// real cross-crate call, and `hot_path_bench_balance_compute` measured
/// that at **+65% instructions** at every fixture size (the sizes scale,
/// so a constant setup cost cannot explain it). Sealing the type must
/// not cost anything at runtime; if a new accessor lands on the
/// per-row path, it is `#[inline]` too.
impl InFlightSpendLocks {
    /// Whether the output at `gindex` has a network-exposed spend
    /// awaiting confirmation — the §7.1 self-link check.
    #[inline]
    #[must_use]
    pub fn contains(&self, gindex: shekyl_types::GlobalOutputIndex) -> bool {
        self.0.contains_key(&gindex)
    }

    /// The lock covering `gindex`, if any.
    #[inline]
    #[must_use]
    pub fn get(
        &self,
        gindex: shekyl_types::GlobalOutputIndex,
    ) -> Option<&crate::transfer::AwaitingConfirmation> {
        self.0.get(&gindex)
    }

    /// How many outputs are locked.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no output is locked.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Where one output of a recorded send went — the counterparty fact the
/// journal alone holds (SJ-DQ-1). Persisted: variants are append-only, and
/// the discriminant KAT below pins each encoding.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum SendDestination {
    /// The Shekyl-encoded address the user sent to.
    Address(String),
    /// This wallet funding its own staking persona (a stake's funding).
    /// A persona has no address, and the row records the kind of
    /// destination, never the persona's keys.
    OwnPersonaFunding,
    /// A multisig group (R-37), named by its address's fingerprint. The
    /// address itself is stored once per group in the block
    /// ([`SendJournalBlock::group_address`]); a fingerprint is never
    /// written as an [`Self::Address`].
    Group(GroupFingerprint),
}

/// One recipient of a recorded send, exactly as realized in the built
/// transaction (SJ-DQ-1: full row, addresses stored, no knob — settled by
/// the envelope frame, C1).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct SendRecipient {
    /// Where this output went.
    pub destination: SendDestination,
    /// Amount sent to this recipient, in atomic units.
    pub amount: u64,
    /// The payment request this output answered — the `rid` echoed in its
    /// encrypted label (`TxRecipient::rid`) — or `None` for a sentinel
    /// label. Dispatch-authored like the rest of the row: the chain holds
    /// it only as ciphertext the payee can open.
    pub rid: Option<crate::PaymentRequestId>,
}

/// A destination as dispatch hands it to the journal. A group still carries
/// its address; [`SendJournalBlock::record_dispatched_payees`] stores that
/// address once and writes the fingerprint on the row. The row's
/// [`SendDestination`] is that stored form, and a caller cannot hand the
/// journal a fingerprint whose address it did not also hand over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalPayee {
    /// The Shekyl-encoded address the user sent to.
    Address(String),
    /// This wallet funding its own active staking persona.
    OwnPersonaFunding,
    /// A multisig group, by the address the send paid.
    Group(MultisigAddressPayload),
}

/// One recipient as dispatch hands it to the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalRecipient {
    /// Where this output went, address included when it is a group.
    pub payee: JournalPayee,
    /// Amount sent to this recipient, in atomic units.
    pub amount: u64,
    /// The payment request this output answered, or `None` for a sentinel.
    pub rid: Option<crate::PaymentRequestId>,
}

impl JournalRecipient {
    /// The row's recipient. A group address is stored on `journal` under
    /// the fingerprint the row names.
    fn store(self, journal: &mut SendJournalBlock) -> SendRecipient {
        let destination = match self.payee {
            JournalPayee::Address(address) => SendDestination::Address(address),
            JournalPayee::OwnPersonaFunding => SendDestination::OwnPersonaFunding,
            JournalPayee::Group(address) => {
                SendDestination::Group(journal.store_group_payee(&address))
            }
        };
        SendRecipient {
            destination,
            amount: self.amount,
            rid: self.rid,
        }
    }
}

/// One carried input of a recorded send — the wipe-stable identifier the
/// rescan re-derivation joins on (SJ-DQ-4 / P3-1: `global_output_index`
/// survives a `LedgerBlock` reconstruction; row indices do not).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct SendInputRef {
    /// The input's global output index on chain.
    pub gindex: u64,
    /// The input's amount in atomic units — part of the SJ-DQ-1 full row.
    /// Read only at write time (the `change_amount` derivation); no live
    /// reader consumes the persisted value yet, and there is no display
    /// path — it is retained so the row is complete for a future OUTGOING
    /// detail projection (the amount is our own output, already known to
    /// this wallet, so storing it leaks nothing new).
    pub amount: u64,
}

/// Lifecycle state of a recorded send.
///
/// **Append-only** (see module docs): `ExportedUnsigned` (A4 reopen)
/// appends after the current tail.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum SendState {
    /// Dispatched to the daemon; not yet observed on chain. The F14
    /// lock exists iff [`SendRecord::lock_baseline`] is `Some`.
    Dispatched,
    /// Refresh observed the spend on chain at `height`
    /// (refresh-authoritative — never set from a daemon verdict, C3).
    Confirmed {
        /// Height the spend was observed at.
        height: BlockHeight,
    },
    /// The daemon definitively refused the dispatch (terminal verdict);
    /// the tx never relayed (single-egress). Kept as failed-send
    /// history (rule 82).
    TerminalRejected,
    /// The F14 locks were released without a confirmation, on evidence
    /// that the send cannot confirm: the tx is presumed dead. Every entry
    /// is [`SendJournalBlock::mark_presumed_dead`]: the watchdog's
    /// terminal refusal of the bytes offered again, the reconciler's
    /// release when another transaction spent a carried input
    /// ([`crate::WalletLedger::reconcile_send_journal`] step 3), and the
    /// end step once the send's end date is final. A send the wallet has
    /// no evidence about is [`Self::OutOfView`], never this.
    /// **Display state** (P3-1/P3-4): keys and the I-2 reference are
    /// retained; a late confirmation flips this to [`Self::Confirmed`]
    /// loudly.
    PresumedDead,
    /// The user abandoned the send (`abandon_tx`, P3-4). Terminal for
    /// the display machine, with two deliberate non-terminal edges:
    /// a late confirmation still flips this to [`Self::Confirmed`]
    /// loudly (the reconciler's confirm edge — un-abandoned rather
    /// than staying wrong), and carried input locks stay re-derivable
    /// across a rescan wipe while [`SendRecord::lock_baseline`] is
    /// `Some` (P3-1: an abandoned-but-still-landable send keeps its
    /// self-link defence). Keys are retained (C2); after
    /// [`crate::WalletLedger::abandon_send`] migrates the
    /// `pending_tx_hashes` entry, this row **is** the I-2 live
    /// reference for the retained tx secret.
    Abandoned,
    /// The wallet stopped watching the send with no evidence either way
    /// (Rick, 2026-12-23). The ledger holds none of the coins the send
    /// carried: a rescan began above the blocks that funded them, or a
    /// reorg removed those blocks and the chain since has not returned
    /// them. The wallet cannot match their key images, so it cannot see
    /// whether the send was mined. One entry,
    /// [`SendJournalBlock::mark_out_of_view`], from the reconciler's
    /// step 3 ([`crate::WalletLedger::reconcile_send_journal`]).
    ///
    /// Not [`Self::PresumedDead`]: that state is evidence the send cannot
    /// confirm, and this one is the absence of evidence. A user told such
    /// a send never reached the chain may pay the recipient twice.
    ///
    /// The row locks nothing (the coins are not in the ledger) and keeps
    /// its keys and I-2 reference. A confirmation the scan later sees
    /// still flips it to [`Self::Confirmed`].
    OutOfView,
}

impl SendState {
    /// Whether a journal row in this state is itself an I-2 live
    /// reference for a retained `tx_keys` entry (P3-4): after
    /// `abandon_send` migrates the pending set, the journal row is what
    /// keeps the secret from being collected as an orphan.
    ///
    /// Distinct from [`Self::locks_carried_inputs`]: `PresumedDead` and
    /// `OutOfView` still hold retention (keys / I-2) but never lock
    /// inputs — their baseline was cleared by the release.
    #[must_use]
    pub const fn holds_tx_key_retention(self) -> bool {
        match self {
            Self::Dispatched | Self::PresumedDead | Self::Abandoned | Self::OutOfView => true,
            Self::Confirmed { .. } | Self::TerminalRejected => false,
        }
    }

    /// Whether a row in this state locks the inputs it carried, given a
    /// stamped `lock_baseline` — i.e. whether its spend is still on the
    /// wire and unsettled, so re-selecting those inputs would build a
    /// same-key-image second transaction
    /// ([`InFlightSpendLocks`]). P3-1's set: non-terminal-or-abandoned,
    /// minus states that have deliberately released.
    #[must_use]
    pub const fn locks_carried_inputs(self) -> bool {
        match self {
            Self::Dispatched | Self::Abandoned => true,
            Self::Confirmed { .. }
            | Self::TerminalRejected
            | Self::PresumedDead
            | Self::OutOfView => false,
        }
    }

    /// Whether the user-authored abandon edge may fire from this state
    /// (`Dispatched | PresumedDead | OutOfView → Abandoned`).
    #[must_use]
    pub const fn is_abandonable(self) -> bool {
        match self {
            Self::Dispatched | Self::PresumedDead | Self::OutOfView => true,
            Self::Confirmed { .. } | Self::TerminalRejected | Self::Abandoned => false,
        }
    }
}

/// Result of the user-authored abandon edge (`WALLET_SEND_RECORD.md`
/// P3-4 / SJ-DQ-8) on one journal row.
///
/// The edge is `Dispatched | PresumedDead → Abandoned`; everything else
/// is named rather than collapsed, because each shape is a different
/// user-facing answer (rule 82).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbandonEdge {
    /// The edge applied. `previous` is the state before the edge. `locked`
    /// reports whether the edge placed a baseline on a send still in its
    /// round trip. The fail-closed undo is the pre-image
    /// [`crate::AbandonSend`] carries: the end step may also have released
    /// this row and every other send whose end date is already final, and
    /// this pair does not name those rows.
    Applied {
        /// State the row held before the edge.
        previous: SendState,
        /// Whether the edge locked a send still in its round trip at its
        /// dispatch height ([`SendJournalBlock::mark_abandoned`]).
        locked: bool,
    },
    /// The row is already `Abandoned` — idempotent no-op (SJ-DQ-8).
    AlreadyAbandoned,
    /// No journal row exists for this txid.
    NotFound,
    /// The row's state forbids abandoning: `Confirmed` is on chain and
    /// `TerminalRejected` was never relayed — neither has anything left
    /// to give up on.
    Forbidden {
        /// The state that refused the edge.
        state: SendState,
    },
}

/// One recorded send, keyed by canonical txid in
/// [`SendJournalBlock::rows`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct SendRecord {
    /// Wallet synced height at dispatch.
    pub dispatched_at_height: BlockHeight,
    /// The height of the reference block the proof in [`Self::tx_bytes`]
    /// is anchored to: the bytes that left, after any re-anchor. The send's
    /// end date is keyed on it ([`SendEndRule::ends_at`]).
    pub reference_height: BlockHeight,
    /// Realized fee of the built transaction, in atomic units — parsed
    /// from the wire tx (the same cleartext value the chain sees),
    /// never an estimator output (roadmap R-4).
    pub fee: u64,
    /// Realized recipients, in transaction order.
    pub recipients: Vec<SendRecipient>,
    /// Change returned to this wallet, in atomic units
    /// (`Σ inputs − Σ recipients − fee`, computed at dispatch). Part of the
    /// SJ-DQ-1 full row: replay cannot recover the split, so it is stored.
    /// The balance reads it: an in-flight send's change is incoming until
    /// the scan that spends the send's input receives it (A17).
    pub change_amount: u64,
    /// The dispatched input set — carried across a rescan wipe so the
    /// F14 locks re-derive (SJ-DQ-4 inversion).
    pub inputs: Vec<SendInputRef>,
    /// F14 lock baseline: `Some(height)` once an accepting verdict
    /// placed the lock (fresh accept → wallet height at accept;
    /// `AlreadyInChain` → the daemon-claimed height, F40 §2.5(a));
    /// `None` before any accepting verdict and after a watchdog
    /// release. Lock re-derivation applies iff `Some`.
    pub lock_baseline: Option<u64>,
    /// Lifecycle state.
    pub state: SendState,
    /// The signed transaction exactly as it left for the daemon, kept so
    /// the same bytes can be offered again: automatically within the
    /// session that dispatched them (the watchdog's resubmit-same-bytes
    /// probe), and only on the user's decision after a restart
    /// (`tx_resend`; `DAEMON_SUBMIT_VERDICT.md` §5.3).
    ///
    /// `Some` from dispatch while the send can still need them; `None`
    /// once the row has settled ([`SendJournalBlock::prune_settled_tx_bytes`])
    /// or the daemon refused it terminally. Deliberately not a load-time
    /// invariant: a `PresumedDead` row abandoned afterwards, or a reorg
    /// deeper than the margin, can leave a row that locks without bytes,
    /// and refusing to open the wallet over it would be worse than the
    /// watchdog's named alarm for it. The bytes are public once relayed;
    /// they sit in the sealed wallet file beside the tx secret, which is
    /// the more sensitive of the two.
    pub tx_bytes: Option<Vec<u8>>,
}

impl SendRecord {
    /// Σ recipient amounts — the row's sent total, excluding fee and
    /// change.
    ///
    /// The single owner of that definition: [`SendJournalBlock::record_dispatched`]
    /// enforces it at write time and read-side projections
    /// (`shekyl-wallet-rpc`'s OUTGOING `TransferView`) call it rather
    /// than re-implementing the fold, so the journal's sent total
    /// cannot acquire a second meaning.
    ///
    /// Returns `None` on overflow. A row written by `record_dispatched`
    /// can never overflow, so `None` means a row that did not come from
    /// the write path — a read side must surface that as an error, not
    /// panic on it (the wallet-rpc process is `panic = "abort"`).
    #[must_use]
    pub fn sent_amount(&self) -> Option<u64> {
        sum_recipient_amounts(&self.recipients)
    }

    /// The money leaving the wallet: Σ recipients plus the fee. `None` on
    /// overflow, as [`Self::sent_amount`].
    #[must_use]
    pub fn outgoing_amount(&self) -> Option<u64> {
        self.sent_amount()?.checked_add(self.fee)
    }

    /// Whether this send is in flight: its state still carries its inputs
    /// ([`SendState::locks_carried_inputs`]) and an accepting verdict
    /// stamped the lock baseline. The one predicate behind both the F14
    /// lock set ([`SendJournalBlock::spend_locks`]) and the balance's
    /// outgoing and incoming change, so an input is locked exactly while
    /// its send's outgoing and change are counted.
    #[must_use]
    pub fn is_in_flight(&self) -> bool {
        self.state.locks_carried_inputs() && self.lock_baseline.is_some()
    }

    /// Whether this send's end date is final on the wallet's own chain at
    /// `synced`: [`SendEndRule::ends_at`] of its reference height. Past it no
    /// block on any chain the wallet tolerates can include the transaction.
    /// The one predicate behind the end step
    /// ([`crate::WalletLedger::end_final_sends`]) and the resend's `ended`.
    #[must_use]
    pub fn end_is_final(&self, synced: BlockHeight, rule: SendEndRule) -> bool {
        synced >= rule.ends_at(self.reference_height)
    }
}

/// The two heights a send records when it is dispatched. Named, so the two
/// cannot trade places at a call site: the end date is keyed on the
/// reference, and a dispatch height in its place would end a send late or,
/// after a re-anchor, early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchHeights {
    /// The wallet's synced height at dispatch
    /// ([`SendRecord::dispatched_at_height`]).
    pub dispatched_at: BlockHeight,
    /// The height of the reference block the bytes' proof is anchored to
    /// ([`SendRecord::reference_height`]).
    pub reference: BlockHeight,
}

/// When a dispatched send ends (Rick, 2026-12-07): once its WR-Q3 end date
/// is final on the wallet's own chain.
///
/// The end date is `reference_height + max_age`, the last height at which a
/// block can include the transaction ([`end_date`]). It is final once the
/// wallet has synced `max_reorg_depth` blocks past it, so no reorg the wallet
/// tolerates can bring back a chain on which the bytes are still listable.
/// Nothing else ends a send: a daemon's stale refusal only stops the
/// watchdog's resubmits and raises the alarm, and a send no daemon ever
/// answered ends at the same height.
///
/// Both spans are the caller's. `max_age` is the consensus
/// `FCMP_REFERENCE_BLOCK_MAX_AGE`, which the caller pins (WR-Q3's
/// invariant: the end date assumes the limit never rises). `max_reorg_depth`
/// is the session's: `WalletSafetyConstants::max_reorg_depth`, raised by a
/// session override when one is in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendEndRule {
    /// The consensus reference age limit.
    pub max_age: BlockCount,
    /// The session's reorg depth.
    pub max_reorg_depth: BlockCount,
}

impl SendEndRule {
    /// The first synced height at which a send referencing
    /// `reference_height` has ended. Saturating: a height that overflows
    /// never arrives, which only holds the inputs longer.
    #[must_use]
    pub const fn ends_at(self, reference_height: BlockHeight) -> BlockHeight {
        end_date(reference_height, self.max_age).saturating_add(self.max_reorg_depth)
    }
}

/// The one rule for a dispatch with no verdict: a `Dispatched` or
/// `Confirmed` row without a baseline is locked at its own dispatch
/// height, as an accept would have locked it. A refresh can confirm the
/// send before the verdict returns; the baseline has to be there, because
/// a reorg returns that row to `Dispatched` and keeps the baseline. Shared
/// by the open-time sweep
/// ([`SendJournalBlock::lock_unverdicted_dispatches`]), the in-session
/// stamp ([`SendJournalBlock::lock_unverdicted_dispatch`]) and the abandon
/// of a send still in its round trip ([`SendJournalBlock::mark_abandoned`]).
/// Returns whether it stamped.
fn lock_unverdicted(row: &mut SendRecord) -> bool {
    let awaiting_verdict = matches!(
        row.state,
        SendState::Dispatched | SendState::Confirmed { .. }
    );
    if awaiting_verdict && row.lock_baseline.is_none() {
        row.lock_baseline = Some(row.dispatched_at_height.to_raw());
        true
    } else {
        false
    }
}

/// The one implementation of "Σ recipient amounts", shared by
/// [`SendRecord::sent_amount`] and the write path below so the sent
/// total cannot drift between writer and reader.
fn sum_recipient_amounts(recipients: &[SendRecipient]) -> Option<u64> {
    recipients
        .iter()
        .map(|r| r.amount)
        .try_fold(0u64, u64::checked_add)
}

/// The send-journal block: dispatch-authored send records keyed by
/// canonical txid.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct SendJournalBlock {
    /// Per-block schema version. Always [`SEND_JOURNAL_BLOCK_VERSION`]
    /// on construction; rejected on load if it does not match.
    pub block_version: u32,

    /// Send records by canonical txid.
    #[serde(default = "BTreeMap::new")]
    pub rows: BTreeMap<[u8; 32], SendRecord>,

    /// The address of every group a row pays, once per group, keyed by
    /// its fingerprint (R-37). Undoing the last row that pays a group
    /// drops it.
    #[serde(default = "BTreeMap::new")]
    group_payees: BTreeMap<GroupFingerprint, StoredGroupAddress>,
}

impl SendJournalBlock {
    /// Fresh, empty block at the current version.
    pub fn empty() -> Self {
        Self {
            block_version: SEND_JOURNAL_BLOCK_VERSION,
            rows: BTreeMap::new(),
            group_payees: BTreeMap::new(),
        }
    }

    /// Store the address of a group a send pays, the first time a send
    /// pays it, and return its fingerprint: the name a row's
    /// [`SendDestination::Group`] gives it. Storing a group again changes
    /// nothing.
    pub fn store_group_payee(&mut self, address: &MultisigAddressPayload) -> GroupFingerprint {
        let fingerprint = GroupFingerprint::of(address);
        self.group_payees
            .entry(fingerprint)
            .or_insert_with(|| StoredGroupAddress::new(address));
        fingerprint
    }

    /// The stored address of the group `fingerprint` names.
    #[must_use]
    pub fn group_address(&self, fingerprint: &GroupFingerprint) -> Option<&StoredGroupAddress> {
        self.group_payees.get(fingerprint)
    }

    /// Every stored group address, by fingerprint.
    pub fn group_payees(
        &self,
    ) -> impl Iterator<Item = (&GroupFingerprint, &StoredGroupAddress)> + '_ {
        self.group_payees.iter()
    }

    /// Put `stored` under `fingerprint` as a file could: the load check's
    /// tests.
    #[cfg(test)]
    pub(crate) fn insert_group_payee_as_read(
        &mut self,
        fingerprint: GroupFingerprint,
        stored: StoredGroupAddress,
    ) {
        self.group_payees.insert(fingerprint, stored);
    }

    /// The groups the rows pay.
    pub(crate) fn groups_paid(&self) -> impl Iterator<Item = &GroupFingerprint> + '_ {
        self.rows
            .values()
            .flat_map(|row| row.recipients.iter())
            .filter_map(|recipient| match &recipient.destination {
                SendDestination::Group(fingerprint) => Some(fingerprint),
                SendDestination::Address(_) | SendDestination::OwnPersonaFunding => None,
            })
    }

    /// Enforce the block version gate at load.
    pub fn check_version(&self) -> Result<(), crate::error::WalletLedgerError> {
        crate::version_gate::gate_version(
            self.block_version,
            "send_journal",
            SEND_JOURNAL_BLOCK_VERSION,
        )
    }

    /// Birth a dispatch-authored row from the payees the send paid. Each
    /// group's address is stored once, and the row names that address's
    /// fingerprint. This is the production write: the fingerprint and the
    /// address come from the same payee, so a row cannot name a group the
    /// journal does not hold.
    pub fn record_dispatched_payees(
        &mut self,
        txid: [u8; 32],
        heights: DispatchHeights,
        fee: u64,
        recipients: Vec<JournalRecipient>,
        inputs: Vec<SendInputRef>,
        tx_bytes: Vec<u8>,
    ) {
        let recipients = recipients
            .into_iter()
            .map(|recipient| recipient.store(self))
            .collect();
        self.record_dispatched(txid, heights, fee, recipients, inputs, tx_bytes);
    }

    /// Birth a dispatch-authored row (pin-1 form: before the bytes can
    /// leave for the daemon). `change_amount` is the exact remainder
    /// `Σ inputs − Σ recipients − fee`; a wallet-built send that does
    /// not balance is a build-path defect, not a runtime condition.
    /// `tx_bytes` are the signed bytes about to leave
    /// ([`SendRecord::tx_bytes`]); `heights` are the row's dispatch height
    /// and the height of the block their proof is anchored to.
    ///
    /// A group on `recipients` is a fingerprint. Production dispatch uses
    /// [`Self::record_dispatched_payees`], which stores the address as it
    /// writes the fingerprint. This writer is the row itself: a test builds
    /// a row the load check must refuse, and the payee writer calls it
    /// after the addresses are stored.
    pub fn record_dispatched(
        &mut self,
        txid: [u8; 32],
        heights: DispatchHeights,
        fee: u64,
        recipients: Vec<SendRecipient>,
        inputs: Vec<SendInputRef>,
        tx_bytes: Vec<u8>,
    ) {
        let sent =
            sum_recipient_amounts(&recipients).expect("recipient amounts sum without overflow");
        let input_total = inputs
            .iter()
            .map(|i| i.amount)
            .try_fold(0u64, u64::checked_add)
            .expect("input amounts sum without overflow");
        let change_amount = input_total
            .checked_sub(sent)
            .and_then(|v| v.checked_sub(fee))
            .expect("wallet-built send balances: inputs >= recipients + fee");
        self.rows.insert(
            txid,
            SendRecord {
                dispatched_at_height: heights.dispatched_at,
                reference_height: heights.reference,
                fee,
                recipients,
                change_amount,
                inputs,
                lock_baseline: None,
                state: SendState::Dispatched,
                tx_bytes: Some(tx_bytes),
            },
        );
    }

    /// The saved bytes of the send `txid`, while it still holds them.
    #[must_use]
    pub fn tx_bytes(&self, txid: &[u8; 32]) -> Option<&[u8]> {
        self.rows.get(txid)?.tx_bytes.as_deref()
    }

    /// Place the F14 lock on every `Dispatched` or `Confirmed` row that has
    /// none: a dispatch whose verdict was never recorded, because the
    /// process ended between the dispatch save and the verdict (a crash or
    /// a kill), including one a refresh confirmed first. In a running
    /// session a lost verdict is stamped when it is lost
    /// ([`Self::lock_unverdicted_dispatch`]).
    ///
    /// Called once when the wallet opens, before anything can submit, so
    /// no row stamped here is in flight in this session. The bytes may
    /// already be on the network, so the inputs are locked as an accept
    /// would have locked them (§2.6 fund safety first: no selectable
    /// window for a same-key-image second spend, §7.1), baselined at the
    /// row's own dispatch height. The watchdog then sees the row as held
    /// and, because it was dispatched before this session, asks the user
    /// rather than resending (§5.3). Returns the number of rows stamped.
    pub fn lock_unverdicted_dispatches(&mut self) -> usize {
        self.rows
            .values_mut()
            .map(lock_unverdicted)
            .filter(|stamped| *stamped)
            .count()
    }

    /// Place the F14 lock on the one `Dispatched` row `txid` if it has none:
    /// a dispatch this session sent whose verdict did not come back (the
    /// daemon's answer was lost, or the submit was dropped before it came).
    ///
    /// The same rule as [`Self::lock_unverdicted_dispatches`], applied in
    /// the session: the bytes may be on the network, so the inputs are
    /// locked as an accept would have locked them, baselined at the row's
    /// own dispatch height. This session dispatched the row, so the
    /// watchdog re-offers the same bytes on its own (§5.3 rung 1). Returns
    /// whether the row was stamped; a row with a baseline, in another state,
    /// or absent is left as it is.
    pub fn lock_unverdicted_dispatch(&mut self, txid: &[u8; 32]) -> bool {
        self.rows.get_mut(txid).is_some_and(lock_unverdicted)
    }

    /// Drop the saved bytes of every row that can no longer need them,
    /// returning how many were dropped.
    ///
    /// A row keeps its bytes while its state [locks its
    /// inputs](SendState::locks_carried_inputs) — `Dispatched` (in
    /// flight, held, or verdict unknown) and `Abandoned` (the probe that
    /// can release an abandoned row's locks needs them) — and while it is
    /// confirmed less than `reorg_margin` blocks deep, since a reorg past
    /// its block returns it to `Dispatched` ([`crate::WalletLedger::reconcile_send_journal`]).
    /// `TerminalRejected` and `PresumedDead` rows have a definite answer
    /// and drop them. An `OutOfView` row has no answer, and drops them
    /// because nothing offers its bytes again: it is out of the held
    /// projection, and a resend refuses a send that is not held.
    ///
    /// The rule reads the row's state, never membership of a projection:
    /// a dispatched row has no baseline until its verdict lands, and a
    /// prune keyed on the held projection would drop the bytes of a send
    /// still awaiting its verdict.
    pub fn prune_settled_tx_bytes(&mut self, synced: BlockHeight, reorg_margin: u64) -> usize {
        let mut dropped = 0;
        for row in self.rows.values_mut() {
            if row.tx_bytes.is_none() {
                continue;
            }
            let settled = match row.state {
                SendState::Dispatched | SendState::Abandoned => false,
                SendState::Confirmed { height } => {
                    synced.to_raw().saturating_sub(height.to_raw()) >= reorg_margin
                }
                SendState::TerminalRejected | SendState::PresumedDead | SendState::OutOfView => {
                    true
                }
            };
            if settled {
                row.tx_bytes = None;
                dropped += 1;
            }
        }
        dropped
    }

    /// Record the F14 lock baseline on the owning row. Returns `false`
    /// when no row exists (dispatch always births one first).
    pub fn stamp_lock_baseline(&mut self, txid: &[u8; 32], baseline: u64) -> bool {
        let Some(row) = self.rows.get_mut(txid) else {
            return false;
        };
        row.lock_baseline = Some(baseline);
        true
    }

    /// Terminal refusal: keep the row as failed-send history (rule 82).
    pub fn mark_terminal_rejected(&mut self, txid: &[u8; 32]) {
        if let Some(row) = self.rows.get_mut(txid) {
            row.state = SendState::TerminalRejected;
            // Refused and never relayed (single-egress): nothing will
            // ever offer these bytes again.
            row.tx_bytes = None;
        }
    }

    /// Retryable refusal: the dispatch is undone — row removed, re-born
    /// on the next submit (mirrors the retention record).
    pub fn undo_dispatch(&mut self, txid: &[u8; 32]) {
        self.rows.remove(txid);
        // A group no remaining row pays is not kept: the wallet stores a
        // group's address because it paid that group.
        let paid: std::collections::BTreeSet<GroupFingerprint> =
            self.groups_paid().copied().collect();
        self.group_payees
            .retain(|fingerprint, _| paid.contains(fingerprint));
    }

    /// Release a send that will never confirm: display-state flip and
    /// clear the baseline, which drops the row's carried inputs from
    /// [`Self::spend_locks`] and from the watchdog's held
    /// projection.
    ///
    /// Three callers, one meaning — "the wait is over, on evidence the
    /// send cannot confirm." The watchdog reaches here on a terminal
    /// refusal of the re-offered bytes (`DAEMON_SUBMIT_VERDICT.md` §2.6
    /// invariant 2); the merge reconciler reaches here when another
    /// transaction spent a carried input
    /// ([`crate::WalletLedger::reconcile_send_journal`] step 3); and the end
    /// step reaches here once the send's end date is final
    /// ([`crate::WalletLedger::end_final_sends`]). None authorizes a
    /// rebuild (§2.6 invariant 3). A send released with no evidence is
    /// [`Self::mark_out_of_view`]'s.
    ///
    /// An `Abandoned` row keeps its user-authored state but the baseline
    /// clears the same way: releasing evidence is what ends an
    /// abandoned-from-`Dispatched` row's carried input locks, and
    /// without this arm the derivation (P3-1's
    /// non-terminal-or-abandoned set) would keep re-placing locks the
    /// release just cleared. No-op for every other state.
    pub fn mark_presumed_dead(&mut self, txid: &[u8; 32]) {
        if let Some(row) = self.rows.get_mut(txid) {
            match row.state {
                SendState::Dispatched => {
                    row.state = SendState::PresumedDead;
                    row.lock_baseline = None;
                }
                SendState::Abandoned => {
                    row.lock_baseline = None;
                }
                SendState::Confirmed { .. }
                | SendState::TerminalRejected
                | SendState::PresumedDead
                | SendState::OutOfView => {}
            }
        }
    }

    /// Stop watching a send whose carried inputs are all out of the
    /// wallet's view: `Dispatched → OutOfView`, and the baseline clears,
    /// since the ledger holds no coin to lock. One caller, the
    /// reconciler's step 3 ([`crate::WalletLedger::reconcile_send_journal`]).
    /// It is not evidence about the send, so the row never becomes
    /// [`SendState::PresumedDead`] here.
    ///
    /// An `Abandoned` row keeps its user-authored state and loses its
    /// baseline, as in [`Self::mark_presumed_dead`]. No-op for every
    /// other state.
    pub fn mark_out_of_view(&mut self, txid: &[u8; 32]) {
        if let Some(row) = self.rows.get_mut(txid) {
            match row.state {
                SendState::Dispatched => {
                    row.state = SendState::OutOfView;
                    row.lock_baseline = None;
                }
                SendState::Abandoned => {
                    row.lock_baseline = None;
                }
                SendState::Confirmed { .. }
                | SendState::TerminalRejected
                | SendState::PresumedDead
                | SendState::OutOfView => {}
            }
        }
    }

    /// The user-authored abandon edge (`abandon_tx`, P3-4):
    /// `Dispatched | PresumedDead | OutOfView → Abandoned`, idempotent on an
    /// already-`Abandoned` row, refused from terminal states.
    ///
    /// State-edge only — the I-2 reference migration that pairs with it
    /// lives in [`crate::WalletLedger::abandon_send`], which is the
    /// production entry point. `lock_baseline` is deliberately
    /// **retained**: an abandoned-but-still-landable send keeps its
    /// carried-input locks (and their rescan re-derivation) until the
    /// watchdog's confirmed-absent evidence releases them
    /// ([`Self::mark_presumed_dead`]'s `Abandoned` arm) or a late
    /// confirmation supersedes them.
    ///
    /// A `Dispatched` row with no baseline is a send whose verdict has not
    /// come back: once the wallet is open
    /// ([`Self::lock_unverdicted_dispatches`]), only a submit still in its
    /// round trip leaves one. Its reservation holds its inputs, and the
    /// bytes may be out. The abandon locks it at its dispatch height, the
    /// rule for any dispatch without a verdict (`lock_unverdicted`), so the
    /// journal holds the inputs whatever the round trip ends in: a lost
    /// answer or a dropped submit lets the reservation go and stamps only
    /// a `Dispatched` row, and the open's sweep could not tell this row
    /// from one whose locks were released before it was abandoned.
    pub fn mark_abandoned(&mut self, txid: &[u8; 32]) -> AbandonEdge {
        let Some(row) = self.rows.get_mut(txid) else {
            return AbandonEdge::NotFound;
        };
        if row.state.is_abandonable() {
            let previous = row.state;
            let locked = lock_unverdicted(row);
            row.state = SendState::Abandoned;
            AbandonEdge::Applied { previous, locked }
        } else if matches!(row.state, SendState::Abandoned) {
            AbandonEdge::AlreadyAbandoned
        } else {
            AbandonEdge::Forbidden { state: row.state }
        }
    }

    /// The in-flight sends ([`SendRecord::is_in_flight`]), in txid order.
    pub fn in_flight(&self) -> impl Iterator<Item = (&[u8; 32], &SendRecord)> {
        self.rows.iter().filter(|(_, row)| row.is_in_flight())
    }

    /// Derive the F14 awaiting-confirmation lock set from journal facts
    /// — the **single owner** of the lock-derivation rule (PR-SJ-1b,
    /// `WALLET_SEND_RECORD.md` C2/P3-1a): a carried input of any row in
    /// a [`SendState::locks_carried_inputs`] state with a stamped
    /// `lock_baseline` is locked, keyed by the input's
    /// `global_output_index`.
    ///
    /// Also the **only constructor** of [`InFlightSpendLocks`] — sole ownership of
    /// the rule is enforced by the type, not by convention (see the
    /// [`InFlightSpendLocks`] docs for why an empty map must be spelled
    /// `SendJournalBlock::empty().spend_locks()`).
    ///
    /// The map says nothing about spent-ness: confirmed evidence
    /// supersedes a lock, and every consumer checks `spent` first (the
    /// same precedence the merge reconciler applied when the field
    /// existed). Cost is `O(live sends × their inputs)` — in-flight
    /// sends are few, so consumers derive on demand rather than
    /// maintaining a second cache (the cache *was* the retired field).
    ///
    /// Determinism: rows iterate in `BTreeMap` txid order and the first
    /// claim on a gindex wins. Two live rows carrying the same input
    /// cannot arise from the build path (locked inputs are never
    /// selected — the SJ-DQ-4 self-link defence this map implements),
    /// so the tie-break is a determinism guarantee, not a policy.
    pub fn spend_locks(&self) -> InFlightSpendLocks {
        let mut locks: BTreeMap<
            shekyl_types::GlobalOutputIndex,
            crate::transfer::AwaitingConfirmation,
        > = BTreeMap::new();
        for (txid, row) in self.in_flight() {
            let Some(accepted_at_height) = row.lock_baseline else {
                continue;
            };
            for inp in &row.inputs {
                locks
                    .entry(shekyl_types::GlobalOutputIndex::from_raw(inp.gindex))
                    .or_insert(crate::transfer::AwaitingConfirmation {
                        tx_hash: shekyl_types::TxHash::from_bytes(*txid),
                        accepted_at_height: shekyl_types::BlockHeight::from_raw(accepted_at_height),
                    });
            }
        }
        InFlightSpendLocks(locks)
    }
}

impl Default for SendJournalBlock {
    fn default() -> Self {
        Self::empty()
    }
}

#[cfg(test)]
#[path = "send_journal_block_tests.rs"]
mod tests;
