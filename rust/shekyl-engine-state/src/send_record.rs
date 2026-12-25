// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One recorded send, and the inputs a dispatch hands the journal with it.
//!
//! The journal ([`super::SendJournalBlock`]) owns the map of these rows.
//! The row owns what one transaction spent and who signed for it.

use shekyl_types::BlockHeight;

use super::{SendEndRule, SendInputRef, SendRecipient, SendState};
use crate::ledger_block::KeySet;

/// The inputs a send spends, with the key set that owns them: what a
/// dispatch hands the journal. One transaction's inputs have one owner, so
/// the two travel together and no writer takes one without the other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentInputs {
    /// The key set the inputs are owned under ([`SendRecord::signer`]).
    pub signer: KeySet,
    /// The inputs, in transaction order ([`SendRecord::inputs`]).
    pub refs: Vec<SendInputRef>,
}

/// One recorded send, keyed by canonical txid in
/// [`super::SendJournalBlock::rows`].
#[derive(
    Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq, postcard_schema::Schema,
)]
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
    /// The key set [`Self::inputs`] are owned under: the wallet's own for
    /// a payment, one slot's exit keys for that slot's drain. One
    /// transaction has one.
    pub signer: KeySet,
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
    /// once the row has settled ([`super::SendJournalBlock::prune_settled_tx_bytes`])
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
    /// The single owner of that definition: [`super::SendJournalBlock::record_dispatched`]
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
    /// lock set ([`super::SendJournalBlock::spend_locks`]) and the balance's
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

/// The one implementation of "Σ recipient amounts", shared by
/// [`SendRecord::sent_amount`] and the journal's write path so the sent
/// total cannot drift between writer and reader.
pub(super) fn sum_recipient_amounts(recipients: &[SendRecipient]) -> Option<u64> {
    recipients
        .iter()
        .map(|recipient| recipient.amount)
        .try_fold(0u64, u64::checked_add)
}
