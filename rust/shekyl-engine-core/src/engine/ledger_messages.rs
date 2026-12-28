// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The ledger owner's mailbox (`OWNERSHIP_ROUND.md` `OW-R5` package 1).
//!
//! Each type is one question [`super::LedgerHandle`] asks. The handler is
//! the whole step: a read copies its answer, and a change that must reach
//! the disk saves inside the handler. The spend path's questions live in
//! [`super::super::ledger_spend`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kameo::message::{Context, Message};
use shekyl_crypto_pq::TxKey;
use shekyl_engine_state::{
    ExitTransfer, FundingFate, PaymentRequest, PaymentRequestId, TransferDetails,
};
use shekyl_scanner::{BalanceSummary, WalletLedgerExt};
use shekyl_types::{BlockHeight, TxHash};

use super::super::error::{PersistenceError, RefreshError};
use super::super::local_ledger_ops::abandon_tx::abandon_tx_in;
use super::super::local_ledger_ops::set_tx_note::set_tx_note_in;
use super::super::local_ledger_ops::{AbandonTxError, AbandonTxOutcome, SetTxNoteError};
use super::super::merge::{merge_scan_result, DetectionResidue};
use super::super::ownership::{ledger_rows, LedgerRow};
use super::super::payment_requests::{create_payment_request_in, NewPaymentRequest};
use super::super::proof_bridge::InboundProofOutput;
use super::super::proofs::{inbound_proof_outputs_of, reserve_candidates_of, ReserveCandidate};
use super::super::refresh::LedgerSnapshot;
use super::super::scan_floor::{anchor_ledger_block, AnchorBlock};
use super::super::spend_readiness::SpendReadiness;
use super::super::stake_engine::PSlot;
use super::{
    Answer, BalanceRead, LedgerActor, LedgerHandle, LedgerStopped, MergeSeal, StakingFacts,
    TransferRecords,
};
use crate::scan::ScanResult;

// ── Saves ──────────────────────────────────────────────────────────────

/// [`super::LedgerHandle::save`].
pub(crate) struct Save;

impl Message<Save> for LedgerActor {
    type Reply = Answer<Result<shekyl_engine_file::Durability, PersistenceError>>;

    async fn handle(&mut self, _: Save, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.store.commit(&self.state.ledger))
    }
}

// ── Reads ──────────────────────────────────────────────────────────────

/// [`super::LedgerHandle::synced_height`].
pub(crate) struct SyncedHeight;

impl Message<SyncedHeight> for LedgerActor {
    type Reply = Answer<Option<BlockHeight>>;

    async fn handle(&mut self, _: SyncedHeight, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.state.ledger.ledger.height())
    }
}

/// [`super::LedgerHandle::snapshot`].
pub(crate) struct Snapshot;

impl Message<Snapshot> for LedgerActor {
    type Reply = Answer<LedgerSnapshot>;

    async fn handle(&mut self, _: Snapshot, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(LedgerSnapshot::from_ledger(&self.state.ledger.ledger))
    }
}

/// [`super::LedgerHandle::balance`].
pub(crate) struct Balance;

impl Message<Balance> for LedgerActor {
    type Reply = Answer<BalanceSummary>;

    async fn handle(&mut self, _: Balance, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self
            .state
            .ledger
            .balance(self.state.send_end.max_reorg_depth))
    }
}

/// [`super::LedgerHandle::staking_enabled`].
pub(crate) struct StakingEnabled;

impl Message<StakingEnabled> for LedgerActor {
    type Reply = Answer<bool>;

    async fn handle(
        &mut self,
        _: StakingEnabled,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.state.ledger.staking.staking_enabled)
    }
}

/// [`super::LedgerHandle::bonded_slots`].
pub(crate) struct BondedSlots;

impl Message<BondedSlots> for LedgerActor {
    type Reply = Answer<Vec<u32>>;

    async fn handle(&mut self, _: BondedSlots, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.state.ledger.staking.bonded_slots.clone())
    }
}

/// [`super::LedgerHandle::stopped_slots`].
pub(crate) struct StoppedSlots;

impl Message<StoppedSlots> for LedgerActor {
    type Reply = Answer<BTreeSet<u32>>;

    async fn handle(&mut self, _: StoppedSlots, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.state.ledger.staking.stopped())
    }
}

/// [`super::LedgerHandle::serving_ends`].
pub(crate) struct ServingEnds;

impl Message<ServingEnds> for LedgerActor {
    type Reply = Answer<BTreeMap<u32, Option<BlockHeight>>>;

    async fn handle(&mut self, _: ServingEnds, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.state.ledger.staking.stopped_slots.clone())
    }
}

/// [`super::LedgerHandle::exit_registration`].
pub(crate) struct ExitRegistrationOf {
    slot: u32,
}

impl Message<ExitRegistrationOf> for LedgerActor {
    type Reply = Answer<super::super::bond_watch::ExitRegistration>;

    async fn handle(
        &mut self,
        msg: ExitRegistrationOf,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(super::super::bond_watch::ExitRegistration {
            expected: self.state.expected_exit_outputs.of(msg.slot),
            sighted: self
                .state
                .ledger
                .staking
                .bond_sightings
                .get(&msg.slot)
                .map(|row| row.exit_outputs),
        })
    }
}

/// [`super::LedgerHandle::funding_fates`].
pub(crate) struct FundingFates {
    txs: BTreeSet<TxHash>,
    judge_missing: bool,
}

impl Message<FundingFates> for LedgerActor {
    type Reply = Answer<BTreeMap<TxHash, FundingFate>>;

    async fn handle(
        &mut self,
        msg: FundingFates,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let synced = self.state.ledger.ledger.height();
        let rows = &self.state.ledger.send_journal.rows;
        Ok(msg
            .txs
            .iter()
            .map(|tx| {
                let row = rows.get(&tx.to_bytes());
                (
                    *tx,
                    FundingFate::of(row, synced, self.state.send_end, msg.judge_missing),
                )
            })
            .collect())
    }
}

/// [`super::LedgerHandle::staking_facts`].
pub(crate) struct ReadStakingFacts;

impl Message<ReadStakingFacts> for LedgerActor {
    type Reply = Answer<StakingFacts>;

    async fn handle(
        &mut self,
        _: ReadStakingFacts,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.staking_facts())
    }
}

/// [`super::LedgerHandle::balance_read`].
pub(crate) struct ReadBalance {
    readiness: Option<Arc<SpendReadiness>>,
}

impl Message<ReadBalance> for LedgerActor {
    type Reply = Answer<BalanceRead>;

    async fn handle(
        &mut self,
        msg: ReadBalance,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let served = |horizon, td: &shekyl_engine_state::TransferDetails| {
            msg.readiness
                .as_deref()
                .is_some_and(|readiness| readiness.serves(horizon, td))
        };
        Ok(BalanceRead {
            summary: self
                .state
                .ledger
                .balance_served(self.state.send_end.max_reorg_depth, served),
            staking: self.staking_facts(),
            restore_from_height: self.state.ledger.sync_state.restore_from_height,
        })
    }
}

/// [`super::LedgerHandle::inbound_proof_outputs`].
pub(crate) struct InboundProofOutputs {
    txid: TxHash,
}

impl Message<InboundProofOutputs> for LedgerActor {
    type Reply = Answer<Vec<InboundProofOutput>>;

    async fn handle(
        &mut self,
        msg: InboundProofOutputs,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(inbound_proof_outputs_of(
            &self.state.ledger.ledger,
            msg.txid,
        ))
    }
}

/// A send this wallet dispatched, as its send journal holds it: the subject
/// of the key owner's transaction-key operation
/// ([`KeyEngineHandle::generate_outbound_proof`](super::super::key_actor::KeyEngineHandle::generate_outbound_proof)).
///
/// Only the ledger owner's answer to [`super::LedgerHandle::send_row`] makes
/// one, so that operation is never asked about a transaction the journal
/// does not hold. It names the row; it holds none of the row's state, and
/// whoever reads the send again asks the ledger owner.
#[derive(Debug)]
pub(crate) struct SendRow {
    txid: TxHash,
}

impl SendRow {
    /// The transaction the row records.
    pub(crate) fn txid(&self) -> TxHash {
        self.txid
    }
}

/// [`super::LedgerHandle::send_row`].
pub(crate) struct SendRowOf {
    txid: TxHash,
}

impl Message<SendRowOf> for LedgerActor {
    type Reply = Answer<Option<SendRow>>;

    async fn handle(&mut self, msg: SendRowOf, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self
            .state
            .ledger
            .send_journal
            .rows
            .contains_key(msg.txid.as_bytes())
            .then_some(SendRow { txid: msg.txid }))
    }
}

/// [`super::LedgerHandle::stored_tx_key`].
pub(crate) struct OpenTxKey {
    txid: TxHash,
}

impl Message<OpenTxKey> for LedgerActor {
    type Reply = Answer<Option<TxKey>>;

    async fn handle(&mut self, msg: OpenTxKey, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self
            .state
            .ledger
            .tx_meta
            .tx_keys
            .get(msg.txid.as_bytes())
            .map(|keys| TxKey::open(keys.primary.stored())))
    }
}

/// [`super::LedgerHandle::reserve_candidates`].
pub(crate) struct ReserveCandidates;

impl Message<ReserveCandidates> for LedgerActor {
    type Reply = Answer<Vec<ReserveCandidate>>;

    async fn handle(
        &mut self,
        _: ReserveCandidates,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(reserve_candidates_of(
            &self.state.ledger,
            self.state.send_end.max_reorg_depth,
        ))
    }
}

// ── Changes ────────────────────────────────────────────────────────────

/// [`super::LedgerHandle::retire_bonded_slot`].
pub(crate) struct RetireBondedSlot {
    slot: u32,
}

impl Message<RetireBondedSlot> for LedgerActor {
    type Reply = Answer<()>;

    async fn handle(
        &mut self,
        msg: RetireBondedSlot,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let staking = &mut self.state.ledger.staking;
        // Burn first: once the slot leaves `bonded_slots` the cursor can no
        // longer see it (`reconcile_staking_at_open`'s order).
        staking.p_slot = staking.monotone_current_slot(Some(msg.slot));
        staking.bonded_slots.retain(|s| *s != msg.slot);
        staking.bond_sightings.remove(&msg.slot);
        staking.stopped_slots.remove(&msg.slot);
        if staking.bonded_slots.is_empty() {
            staking.staking_enabled = false;
        }
        Ok(())
    }
}

/// [`super::LedgerHandle::record_bond`].
pub(crate) struct RecordBond {
    slot: PSlot,
}

impl Message<RecordBond> for LedgerActor {
    type Reply = Answer<Result<(), PersistenceError>>;

    async fn handle(&mut self, msg: RecordBond, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(super::super::stake_persist::record_bond_in(
            &mut self.state.ledger,
            &*self.store,
            msg.slot,
        ))
    }
}

/// [`super::LedgerHandle::record_serving_end`].
pub(crate) struct RecordServingEnd {
    slot: PSlot,
    tip: BlockHeight,
}

impl Message<RecordServingEnd> for LedgerActor {
    type Reply = Answer<Result<bool, PersistenceError>>;

    async fn handle(
        &mut self,
        msg: RecordServingEnd,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(super::super::stake_persist::record_serving_end_in(
            &mut self.state.ledger,
            &*self.store,
            msg.slot,
            msg.tip,
        ))
    }
}

/// [`super::LedgerHandle::record_stop`].
pub(crate) struct RecordStop {
    slot: PSlot,
}

impl Message<RecordStop> for LedgerActor {
    type Reply = Answer<Result<(), PersistenceError>>;

    async fn handle(&mut self, msg: RecordStop, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(super::super::stake_persist::record_stop_in(
            &mut self.state.ledger,
            &*self.store,
            msg.slot,
        ))
    }
}

/// [`super::LedgerHandle::merge`].
pub(crate) struct Merge {
    result: ScanResult,
    residue: DetectionResidue,
    exit_rows: Vec<ExitTransfer>,
}

impl Message<Merge> for LedgerActor {
    type Reply = Answer<Result<MergeSeal, RefreshError>>;

    async fn handle(&mut self, msg: Merge, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(
            merge_scan_result(&mut self.state, msg.result, &msg.residue, msg.exit_rows)
                .map(|()| self.store.seal(&self.state.ledger)),
        )
    }
}

/// [`super::LedgerHandle::anchor_birthday`].
pub(crate) struct AnchorBirthday {
    anchor: AnchorBlock,
}

impl Message<AnchorBirthday> for LedgerActor {
    type Reply = Answer<Result<(), RefreshError>>;

    async fn handle(
        &mut self,
        msg: AnchorBirthday,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(anchor_ledger_block(
            &mut self.state.ledger.ledger,
            msg.anchor,
        ))
    }
}

/// [`super::LedgerHandle::set_tx_note`].
pub(crate) struct SetTxNote {
    txid: TxHash,
    note: String,
}

impl Message<SetTxNote> for LedgerActor {
    type Reply = Answer<Result<Option<String>, SetTxNoteError>>;

    async fn handle(&mut self, msg: SetTxNote, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(set_tx_note_in(
            &mut self.state,
            &*self.store,
            msg.txid,
            msg.note,
        ))
    }
}

/// [`super::LedgerHandle::tx_note`].
pub(crate) struct TxNote {
    txid: TxHash,
}

impl Message<TxNote> for LedgerActor {
    type Reply = Answer<Option<String>>;

    async fn handle(&mut self, msg: TxNote, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self
            .state
            .ledger
            .tx_meta
            .note(&msg.txid.to_bytes())
            .map(str::to_owned))
    }
}

/// [`super::LedgerHandle::abandon_tx`].
pub(crate) struct AbandonTx {
    txid: TxHash,
}

impl Message<AbandonTx> for LedgerActor {
    type Reply = Answer<Result<AbandonTxOutcome, AbandonTxError>>;

    async fn handle(&mut self, msg: AbandonTx, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(abandon_tx_in(&mut self.state, &*self.store, msg.txid))
    }
}

/// [`super::LedgerHandle::create_payment_request`].
pub(crate) struct CreatePaymentRequest {
    req: NewPaymentRequest,
}

impl Message<CreatePaymentRequest> for LedgerActor {
    type Reply = Answer<Result<PaymentRequestId, PersistenceError>>;

    async fn handle(
        &mut self,
        msg: CreatePaymentRequest,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(create_payment_request_in(
            &mut self.state,
            &*self.store,
            msg.req,
        ))
    }
}

/// [`super::LedgerHandle::payment_requests`].
pub(crate) struct PaymentRequests;

impl Message<PaymentRequests> for LedgerActor {
    type Reply = Answer<Vec<PaymentRequest>>;

    async fn handle(
        &mut self,
        _: PaymentRequests,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.state.ledger.bookkeeping.payment_requests.clone())
    }
}

/// [`super::LedgerHandle::ownership_rows`].
pub(crate) struct OwnershipRows {
    below: BlockHeight,
    held_at: BlockHeight,
}

impl Message<OwnershipRows> for LedgerActor {
    type Reply = Answer<Vec<LedgerRow>>;

    async fn handle(
        &mut self,
        msg: OwnershipRows,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(ledger_rows(
            &self.state.ledger.ledger,
            msg.below,
            msg.held_at,
        ))
    }
}

/// [`super::LedgerHandle::transfer_records`].
pub(crate) struct ReadTransferRecords;

impl Message<ReadTransferRecords> for LedgerActor {
    type Reply = Answer<TransferRecords>;

    async fn handle(
        &mut self,
        _: ReadTransferRecords,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let wallet = &self.state.ledger;
        Ok(TransferRecords {
            transfers: wallet
                .ledger
                .transfers()
                .iter()
                .map(TransferDetails::received)
                .collect(),
            sends: wallet.send_journal.rows.clone(),
            notes: wallet.tx_meta.notes().clone(),
            spend_locks: wallet.spend_locks(),
        })
    }
}

impl LedgerHandle {
    /// Save the whole ledger, and answer once it is on disk: the close's
    /// save. The owner answers no change in between.
    pub(crate) async fn save(
        &self,
    ) -> Result<Result<shekyl_engine_file::Durability, PersistenceError>, LedgerStopped> {
        self.ask(Save).await
    }

    /// Highest block the wallet has fully ingested, or `None` before the
    /// first.
    pub(crate) async fn synced_height(&self) -> Result<Option<BlockHeight>, LedgerStopped> {
        self.ask(SyncedHeight).await
    }

    /// The refresh producer's view: the tip and the reorg window.
    pub(crate) async fn snapshot(&self) -> Result<LedgerSnapshot, LedgerStopped> {
        self.ask(Snapshot).await
    }

    /// The wallet's balance, with the send journal's locks (F14).
    pub(crate) async fn balance(&self) -> Result<BalanceSummary, LedgerStopped> {
        self.ask(Balance).await
    }

    /// Whether the wallet stakes.
    pub(crate) async fn staking_enabled(&self) -> Result<bool, LedgerStopped> {
        self.ask(StakingEnabled).await
    }

    /// The slots with a posted bond.
    pub(crate) async fn bonded_slots(&self) -> Result<Vec<u32>, LedgerStopped> {
        self.ask(BondedSlots).await
    }

    /// The bonded slots asked to stop.
    pub(crate) async fn stopped_slots(&self) -> Result<BTreeSet<u32>, LedgerStopped> {
        self.ask(StoppedSlots).await
    }

    /// The stopped slots, each with the tip its serving ended at once that
    /// is read (`StakingBlock::stopped_slots`).
    pub(crate) async fn serving_ends(
        &self,
    ) -> Result<BTreeMap<u32, Option<BlockHeight>>, LedgerStopped> {
        self.ask(ServingEnds).await
    }

    /// The hash `slot`'s join must register, from the seed, and the hash its
    /// sighted join carried (`STAKING_SERVICE.md` STS-F26).
    pub(crate) async fn exit_registration(
        &self,
        slot: u32,
    ) -> Result<super::super::bond_watch::ExitRegistration, LedgerStopped> {
        self.ask(ExitRegistrationOf { slot }).await
    }

    /// Retire `slot`: burn its cursor position, then drop it from the bonded
    /// set. Rides the next save.
    pub(crate) async fn retire_bonded_slot(&self, slot: u32) -> Result<(), LedgerStopped> {
        self.ask(RetireBondedSlot { slot }).await
    }

    /// Durably record the live bond of persona `slot`
    /// ([`super::super::stake_persist::record_bond_in`]).
    pub(crate) async fn record_bond(
        &self,
        slot: PSlot,
    ) -> Result<Result<(), PersistenceError>, LedgerStopped> {
        self.ask(RecordBond { slot }).await
    }

    /// Durably record that persona `slot` is stopped
    /// ([`super::super::stake_persist::record_stop_in`]).
    pub(crate) async fn record_stop(
        &self,
        slot: PSlot,
    ) -> Result<Result<(), PersistenceError>, LedgerStopped> {
        self.ask(RecordStop { slot }).await
    }

    /// Durably record the tip the stopped persona at `slot` ended its
    /// serving at ([`super::super::stake_persist::record_serving_end_in`]).
    pub(crate) async fn record_serving_end(
        &self,
        slot: PSlot,
        tip: BlockHeight,
    ) -> Result<Result<bool, PersistenceError>, LedgerStopped> {
        self.ask(RecordServingEnd { slot, tip }).await
    }

    /// The staking record's facts, in one step.
    pub(crate) async fn staking_facts(&self) -> Result<StakingFacts, LedgerStopped> {
        self.ask(ReadStakingFacts).await
    }

    /// The balance with the staking facts, in one step. An output counts as
    /// spendable only if `readiness` serves it: the curve tree's readiness,
    /// read before this question. The tree publishes a block before the
    /// ledger merges it, so a block merged in between counts as still
    /// syncing, never as spendable before the tree can serve it.
    pub(crate) async fn balance_read(
        &self,
        readiness: Option<Arc<SpendReadiness>>,
    ) -> Result<BalanceRead, LedgerStopped> {
        self.ask(ReadBalance { readiness }).await
    }

    /// Merge a scan result, then seal the ledger whatever the merge found
    /// (`OW-R6`). `residue` carries each new output's handle, derived before
    /// the question so the owner holds no secret
    /// ([`super::super::merge::merge_scan_result`]). `exit_rows` is what the
    /// key owner found under the exit keys in the same batch, likewise
    /// before the question.
    pub(crate) async fn merge(
        &self,
        result: ScanResult,
        residue: DetectionResidue,
        exit_rows: Vec<ExitTransfer>,
    ) -> Result<Result<MergeSeal, RefreshError>, LedgerStopped> {
        self.ask(Merge {
            result,
            residue,
            exit_rows,
        })
        .await
    }

    /// Anchor an empty ledger at the block below the wallet's birthday
    /// ([`super::super::scan_floor::anchor_ledger_block`]). Rides the next save.
    pub(crate) async fn anchor_birthday(
        &self,
        anchor: AnchorBlock,
    ) -> Result<Result<(), RefreshError>, LedgerStopped> {
        self.ask(AnchorBirthday { anchor }).await
    }

    /// The outputs of `txid` this wallet owns, for an inbound proof.
    pub(crate) async fn inbound_proof_outputs(
        &self,
        txid: TxHash,
    ) -> Result<Vec<InboundProofOutput>, LedgerStopped> {
        self.ask(InboundProofOutputs { txid }).await
    }

    /// The send journal's row for `txid`, or `None` when this wallet did not
    /// send it.
    pub(crate) async fn send_row(&self, txid: TxHash) -> Result<Option<SendRow>, LedgerStopped> {
        self.ask(SendRowOf { txid }).await
    }

    /// The stored secret key of `row`'s transaction, opened, or `None` when
    /// the ledger no longer holds it (its retention ended). The key is wiped
    /// on drop and moves without copying its seed ([`TxKey`]).
    ///
    /// The one read of a stored transaction key, and its one caller is the
    /// key owner's transaction-key operation
    /// ([`KeyEngineHandle::generate_outbound_proof`](super::super::key_actor::KeyEngineHandle::generate_outbound_proof)),
    /// which takes the row. The crypto lane's derivation round removes the
    /// stored key, and this read with it.
    pub(crate) async fn stored_tx_key(
        &self,
        row: &SendRow,
    ) -> Result<Option<TxKey>, LedgerStopped> {
        self.ask(OpenTxKey { txid: row.txid() }).await
    }

    /// The outputs a reserve proof may select from.
    pub(crate) async fn reserve_candidates(&self) -> Result<Vec<ReserveCandidate>, LedgerStopped> {
        self.ask(ReserveCandidates).await
    }

    /// Set (or clear) the user's note for `txid`, durably
    /// ([`super::super::local_ledger_ops::set_tx_note::set_tx_note_in`]).
    pub(crate) async fn set_tx_note(
        &self,
        txid: TxHash,
        note: String,
    ) -> Result<Result<Option<String>, SetTxNoteError>, LedgerStopped> {
        self.ask(SetTxNote { txid, note }).await
    }

    /// The user's note for `txid`, if any.
    pub(crate) async fn tx_note(&self, txid: TxHash) -> Result<Option<String>, LedgerStopped> {
        self.ask(TxNote { txid }).await
    }

    /// Abandon a dispatched send, durably
    /// ([`super::super::local_ledger_ops::abandon_tx::abandon_tx_in`]).
    pub(crate) async fn abandon_tx(
        &self,
        txid: TxHash,
    ) -> Result<Result<AbandonTxOutcome, AbandonTxError>, LedgerStopped> {
        self.ask(AbandonTx { txid }).await
    }

    /// Record a payment request and save it, in one step
    /// ([`super::super::payment_requests::create_payment_request_in`]).
    pub(crate) async fn create_payment_request(
        &self,
        req: NewPaymentRequest,
    ) -> Result<Result<PaymentRequestId, PersistenceError>, LedgerStopped> {
        self.ask(CreatePaymentRequest { req }).await
    }

    /// Every stored payment request, as stored.
    pub(crate) async fn payment_requests(&self) -> Result<Vec<PaymentRequest>, LedgerStopped> {
        self.ask(PaymentRequests).await
    }

    /// The ledger's rows below `below`, for an ownership offer made at
    /// `held_at` ([`super::super::ownership::ledger_rows`]).
    pub(crate) async fn ownership_rows(
        &self,
        below: BlockHeight,
        held_at: BlockHeight,
    ) -> Result<Vec<LedgerRow>, LedgerStopped> {
        self.ask(OwnershipRows { below, held_at }).await
    }

    /// The transfers, send journal, notes and spend locks, in one step.
    pub(crate) async fn transfer_records(&self) -> Result<TransferRecords, LedgerStopped> {
        self.ask(ReadTransferRecords).await
    }

    /// What became of each funding send in `txs`.
    pub(crate) async fn funding_fates(
        &self,
        txs: BTreeSet<TxHash>,
        judge_missing: bool,
    ) -> Result<BTreeMap<TxHash, FundingFate>, LedgerStopped> {
        self.ask(FundingFates { txs, judge_missing }).await
    }
}
