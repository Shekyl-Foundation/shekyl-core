// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The spending path's questions to the ledger owner (`OW-R5` package 1).
//!
//! The pending-tx engine keeps its own state under its own lock, and never
//! holds that lock while it asks the owner: every question here is asked
//! before the lock is taken or after it is let go, so no step waits on the
//! other's (`OW-R4`, no wait cycle). What an answer says can be stale by the
//! time the engine acts on it; each step that depends on the ledger asks
//! again, by the whole identity of the outputs it names.
//!
//! Outputs are named by their global index, never by their place in the
//! ledger's transfer vector: a reorg moves places, and an answer that named
//! a place would name another output after one. Where a reorg could give a
//! global index to another output, the question carries the output key and
//! the commitment too, and the owner refuses an output that does not match
//! all three.
//!
//! The edits save inside the owner, through the owner's store: the bytes
//! of a send leave only after the save that records them is on disk, and a
//! verdict's edit is saved with the verdict.

use std::collections::{BTreeMap, HashMap, HashSet};

use kameo::message::{Context, Message};
use shekyl_curve_tree::AssembleInput;
use shekyl_engine_state::{
    with_spend_rule, DispatchHeights, JournalRecipient, KeySet, OutputState, Rule, SendInputRef,
    SpendHorizon, TransferDetails, TxSecretKey, WalletLedger,
};
use shekyl_types::{BlockCount, BlockHash, BlockHeight, GlobalOutputIndex};
use shekyl_units::AtomicUnits;

use super::dispatch_durability::{
    commit_dispatch, commit_release, commit_verdict, lock_unverdicted_send, AppliedVerdict,
    DispatchRecord, DurableTxBytes, VerdictEdit,
};
use super::error::{PersistenceError, SendError};
use super::held_sends::{carried_inputs, unheld_standing, UnheldSend};
use super::ledger_owner::{Answer, LedgerActor, LedgerHandle, LedgerStopped};
use super::pending::TxHash;
use super::refresh::LedgerSnapshot;
use super::rescan::reset_scan_derived_state;
use super::signing_assembly::{assemble_input, spend_input_of, SpendInput};
use super::submit_lifecycle::ReleasePersistence;
use super::submit_watchdog::{held_submits, HeldSubmit};
use super::transfer::TreeSpendGate;

// ── Answers ────────────────────────────────────────────────────────────

/// How a build sees one of the wallet's outputs at its horizon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpendClass {
    /// Spendable, and the wallet's tree can serve its path: a candidate.
    Ready,
    /// Spendable by the rule, and the wallet's tree has not reached the
    /// reference or cannot serve the path yet: the rebuild's money.
    Rebuilding,
    /// Received and not yet spendable.
    Incoming {
        /// The output's eligible height (`TransferDetails::eligible_height`).
        eligible: BlockHeight,
        /// Blocks the tip must advance until it is spendable
        /// ([`SpendHorizon::wait`]).
        wait: BlockCount,
    },
}

/// One output a build can count: spendable now, waiting on the rebuild, or
/// incoming. Spent, unspendable and in-flight outputs are left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SpendFact {
    /// The output's global index: its name across every later question.
    pub(crate) gindex: GlobalOutputIndex,
    /// The output's amount.
    pub(crate) amount: AtomicUnits,
    /// How the build counts it.
    pub(crate) class: SpendClass,
}

/// The ledger as one build sees it, read in one step.
///
/// [`Self::horizon`] is the tip the outputs were classified at. It is that
/// step's snapshot tip, so a build cannot classify against one height and
/// anchor against another.
#[derive(Clone, Debug)]
pub(crate) struct SpendView {
    /// The horizon the outputs were classified at: the ledger's tip in
    /// the same step that produced [`Self::snapshot`].
    pub(crate) horizon: SpendHorizon,
    /// The wallet's tip and the block hashes of its reorg window, read
    /// with the classification.
    pub(crate) snapshot: LedgerSnapshot,
    /// The outputs the build counts, in ledger order.
    pub(crate) outputs: Vec<SpendFact>,
    /// The key set whose outputs these are. Every later question about
    /// the build's inputs names it, so each is answered from that set's
    /// list and from no other.
    pub(crate) source: KeySet,
}

impl SpendView {
    /// Classify `wallet` at its own tip under the session's reorg depth.
    /// `None` when nothing has been scanned: there is no horizon to spend
    /// at.
    fn at_tip(
        wallet: &WalletLedger,
        reorg_depth: BlockCount,
        source: KeySet,
        gate: &TreeSpendGate,
    ) -> Option<Self> {
        let snapshot = LedgerSnapshot::from_ledger(&wallet.ledger);
        let tip = snapshot.synced_height?;
        let horizon = SpendHorizon::at_tip(tip, reorg_depth);
        Some(Self {
            horizon,
            snapshot,
            outputs: spend_facts_of(wallet, source, horizon, gate),
            source,
        })
    }
}

/// The journal's half of a held send
/// ([`HeldSendFact`](super::submit_lifecycle::HeldSendFact)): the session's
/// half is the pending-tx engine's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeldRow {
    /// The send.
    pub(crate) tx_hash: TxHash,
    /// The wallet's tip when it was dispatched.
    pub(crate) sent_height: BlockHeight,
    /// Whether the row still holds the bytes that left.
    pub(crate) has_bytes: bool,
}

/// Why a dispatch was not recorded.
#[derive(Debug)]
pub(crate) enum DispatchSaveRefusal {
    /// The ledger has no tip to record the dispatch at: a rollback past
    /// every kept block took the chain the bytes were built on.
    NothingScanned,
    /// The record was written but its save was not confirmed
    /// ([`commit_dispatch`]).
    NotSaved(PersistenceError),
}

/// A send about to leave, as its journal row records it. The tip at
/// dispatch is the owner's, read where the record is written.
pub(crate) struct DispatchEntry {
    /// Canonical transaction id.
    pub(crate) txid: [u8; 32],
    /// Retained per-transaction secret (the OUTBOUND proof).
    pub(crate) retained: TxSecretKey,
    /// Realized fee, read from the bytes.
    pub(crate) fee: u64,
    /// Realized recipients, in transaction order.
    pub(crate) recipients: Vec<JournalRecipient>,
    /// The inputs the bytes spend, as the build selected and signed them.
    pub(crate) inputs: Vec<SendInputRef>,
    /// The key set the inputs are owned under.
    pub(crate) signer: KeySet,
    /// Signed transaction bytes about to leave.
    pub(crate) tx_bytes: Vec<u8>,
    /// The height of the reference block the bytes' proof is anchored to.
    pub(crate) reference: BlockHeight,
}

// ── Pure reads, one place each ─────────────────────────────────────────

/// Classify the outputs `source` owns at `horizon` with `gate` applied to
/// the spendable ones: the one classifier ([`TransferDetails::state`],
/// A17), the same predicate the balance applies.
pub(crate) fn spend_facts_of(
    wallet: &WalletLedger,
    source: KeySet,
    horizon: SpendHorizon,
    gate: &TreeSpendGate,
) -> Vec<SpendFact> {
    with_spend_rule!(horizon, |rule| spend_facts_under(
        wallet, source, rule, gate
    ))
}

/// [`spend_facts_of`]'s walk under one resolved rule.
fn spend_facts_under<R: Rule>(
    wallet: &WalletLedger,
    source: KeySet,
    rule: R,
    gate: &TreeSpendGate,
) -> Vec<SpendFact> {
    let horizon = rule.horizon();
    let locks = wallet.spend_locks();
    wallet
        .ledger
        .outputs_of(source)
        .filter_map(|td| {
            let class = match td.state(rule, &locks) {
                OutputState::Spendable if gate.serves(horizon, td) => SpendClass::Ready,
                OutputState::Spendable => SpendClass::Rebuilding,
                OutputState::Incoming => SpendClass::Incoming {
                    eligible: td.eligible_height,
                    wait: horizon.wait(td.block_height, td.eligible_height),
                },
                OutputState::Spent | OutputState::Unspendable | OutputState::InFlight => {
                    return None
                }
            };
            Some(SpendFact {
                gindex: td.global_output_index,
                amount: td.amount(),
                class,
            })
        })
        .collect()
}

/// The outputs of `source` that `wanted` names, by global index. One pass
/// over that key set's list.
fn transfers_by_gindex<'a>(
    wallet: &'a WalletLedger,
    source: KeySet,
    wanted: &HashSet<GlobalOutputIndex>,
) -> HashMap<GlobalOutputIndex, &'a TransferDetails> {
    wallet
        .ledger
        .outputs_of(source)
        .filter(|td| wanted.contains(&td.global_output_index))
        .map(|td| (td.global_output_index, td))
        .collect()
}

/// The re-check after a build reserved `picks`: each is still the output
/// the selection counted (same amount), still spendable and served at
/// `horizon`, and the chain under the selection is the one it read
/// (`tip` at the horizon's tip). Answers each pick's identity for its
/// membership path.
fn hold_inputs_of(
    wallet: &WalletLedger,
    source: KeySet,
    picks: &[(GlobalOutputIndex, AtomicUnits)],
    horizon: SpendHorizon,
    gate: &TreeSpendGate,
    tip: BlockHash,
) -> Result<Vec<AssembleInput>, SendError> {
    if wallet.ledger.block_hash_at(horizon.tip()) != Some(&tip) {
        return Err(SendError::BuildInvariant {
            reason: "the chain moved under the selection",
        });
    }
    let found = transfers_by_gindex(wallet, source, &picks.iter().map(|(g, _)| *g).collect());
    with_spend_rule!(horizon, |rule| hold_inputs_under(
        wallet, picks, &found, rule, gate
    ))
}

/// [`hold_inputs_of`]'s re-check of each pick under one resolved rule.
fn hold_inputs_under<R: Rule>(
    wallet: &WalletLedger,
    picks: &[(GlobalOutputIndex, AtomicUnits)],
    found: &HashMap<GlobalOutputIndex, &TransferDetails>,
    rule: R,
    gate: &TreeSpendGate,
) -> Result<Vec<AssembleInput>, SendError> {
    let horizon = rule.horizon();
    let locks = wallet.spend_locks();
    picks
        .iter()
        .map(|(gindex, amount)| {
            let td = found.get(gindex).ok_or(SendError::BuildInvariant {
                reason: "a selected input left the ledger during selection",
            })?;
            let spendable = td.amount() == *amount
                && td.state(rule, &locks) == OutputState::Spendable
                && gate.serves(horizon, td);
            if !spendable {
                return Err(SendError::BuildInvariant {
                    reason: "a selected input is no longer spendable",
                });
            }
            Ok(assemble_input(td))
        })
        .collect()
}

/// The re-check at a build's commit: each input is still the output its
/// path was assembled for (all three of its identity), and none was spent
/// elsewhere while the proof was made.
fn inputs_unspent_of(
    wallet: &WalletLedger,
    source: KeySet,
    inputs: &[AssembleInput],
) -> Result<(), SendError> {
    let found = transfers_by_gindex(wallet, source, &inputs.iter().map(|i| i.gindex).collect());
    for asked in inputs {
        let td = found.get(&asked.gindex).ok_or(SendError::BuildInvariant {
            reason: "a selected input left the ledger before commit",
        })?;
        if assemble_input(td) != *asked {
            return Err(SendError::BuildInvariant {
                reason: "selected transfer shifted under the transaction before commit",
            });
        }
        if td.spent {
            return Err(SendError::BuildInvariant {
                reason: "a selected input was spent elsewhere during assembly",
            });
        }
    }
    Ok(())
}

// ── Questions ──────────────────────────────────────────────────────────

impl LedgerHandle {
    /// The outputs a build counts, classified at the owner's tip, with that
    /// tip and the reorg window, in one step. `None` when nothing has been
    /// scanned. `gate` is the tree's readiness, read before this question
    /// ([`LedgerHandle::balance_read`] gives why that order). `source` is
    /// the key set whose outputs the build spends.
    pub(crate) async fn spend_view(
        &self,
        source: KeySet,
        gate: TreeSpendGate,
    ) -> Result<Option<SpendView>, LedgerStopped> {
        self.ask(ReadSpendView { source, gate }).await
    }

    /// Re-check the inputs a build reserved, and answer their identities.
    pub(crate) async fn hold_inputs(
        &self,
        source: KeySet,
        picks: Vec<(GlobalOutputIndex, AtomicUnits)>,
        horizon: SpendHorizon,
        gate: TreeSpendGate,
        tip: BlockHash,
    ) -> Result<Result<Vec<AssembleInput>, SendError>, LedgerStopped> {
        self.ask(HoldInputs {
            source,
            picks,
            horizon,
            gate,
            tip,
        })
        .await
    }

    /// Re-check a build's inputs at its commit.
    pub(crate) async fn inputs_unspent(
        &self,
        source: KeySet,
        inputs: Vec<AssembleInput>,
    ) -> Result<Result<(), SendError>, LedgerStopped> {
        self.ask(InputsUnspent { source, inputs }).await
    }

    /// Each input's facts for its signing context, matched by identity
    /// ([`spend_input_of`]).
    pub(crate) async fn spend_inputs(
        &self,
        source: KeySet,
        inputs: Vec<AssembleInput>,
    ) -> Result<Result<Vec<SpendInput>, SendError>, LedgerStopped> {
        self.ask(SpendInputs { source, inputs }).await
    }

    /// Record a send about to leave and save it; the bytes the answer
    /// carries may leave only because the save confirmed
    /// ([`commit_dispatch`]).
    pub(crate) async fn record_dispatch(
        &self,
        entry: DispatchEntry,
    ) -> Result<Result<DurableTxBytes, DispatchSaveRefusal>, LedgerStopped> {
        self.ask(RecordDispatch { entry }).await
    }

    /// Apply a submit's verdict and save it ([`commit_verdict`]).
    pub(crate) async fn commit_verdict(
        &self,
        edit: VerdictEdit,
    ) -> Result<AppliedVerdict, LedgerStopped> {
        self.ask(CommitVerdict { edit }).await
    }

    /// Release the confirmed-absent locks under `tx_hashes` and save the
    /// release ([`commit_release`]).
    pub(crate) async fn release_awaiting(
        &self,
        tx_hashes: HashSet<TxHash>,
    ) -> Result<ReleasePersistence, LedgerStopped> {
        self.ask(ReleaseAwaiting { tx_hashes }).await
    }

    /// Lock a dispatch whose submit ended before it named a verdict, in
    /// memory ([`lock_unverdicted_send`]): the next save writes it. A row
    /// that has a verdict by then is left as it is.
    pub(crate) async fn lock_unverdicted(&self, txid: TxHash) -> Result<(), LedgerStopped> {
        self.ask(LockUnverdicted { txid }).await
    }

    /// Drop the saved bytes of every send that can no longer need them;
    /// rides the next save.
    pub(crate) async fn prune_settled_send_bytes(&self) -> Result<(), LedgerStopped> {
        self.ask(PruneSettledBytes).await
    }

    /// The held sends, projected from the journal's locks.
    pub(crate) async fn held_submits(&self) -> Result<Vec<HeldSubmit>, LedgerStopped> {
        self.ask(HeldSubmits).await
    }

    /// The saved bytes of the send `txid`, when its row holds them.
    pub(crate) async fn held_bytes(&self, txid: TxHash) -> Result<Option<Vec<u8>>, LedgerStopped> {
        self.ask(HeldBytes { txid }).await
    }

    /// What the journal says about a send outside the held projection.
    pub(crate) async fn unheld_send(&self, txid: TxHash) -> Result<UnheldSend, LedgerStopped> {
        self.ask(UnheldSendOf { txid }).await
    }

    /// What each staking slot's exit keys hold at the tip, by the one
    /// classifier ([`TransferDetails::state`]): every slot the exit-key
    /// scan has seen paid, a slot whose outputs are all spent included.
    /// The drain moves a slot's [`ExitHolding::spendable`] outputs; an
    /// output not yet mature, or held by a drain in flight, is not
    /// spendable, so a look while one waits builds nothing.
    pub(crate) async fn exit_holdings(&self) -> Result<BTreeMap<u32, ExitHolding>, LedgerStopped> {
        self.ask(ExitHoldings).await
    }

    /// The journal's half of every held send.
    pub(crate) async fn held_rows(&self) -> Result<Vec<HeldRow>, LedgerStopped> {
        self.ask(HeldRows).await
    }

    /// Wipe the scan-derived state for a rescan and save the wiped ledger,
    /// in one step; answers the tip after the wipe. A failed save leaves
    /// the wipe in memory: the rescan refills it.
    pub(crate) async fn reset_for_rescan(
        &self,
    ) -> Result<Result<Option<BlockHeight>, PersistenceError>, LedgerStopped> {
        self.ask(ResetForRescan).await
    }
}

// ── Messages ───────────────────────────────────────────────────────────

/// [`LedgerHandle::spend_view`].
pub(crate) struct ReadSpendView {
    source: KeySet,
    gate: TreeSpendGate,
}

impl Message<ReadSpendView> for LedgerActor {
    type Reply = Answer<Option<SpendView>>;

    async fn handle(
        &mut self,
        msg: ReadSpendView,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(SpendView::at_tip(
            &self.state.ledger,
            self.state.send_end.max_reorg_depth,
            msg.source,
            &msg.gate,
        ))
    }
}

/// [`LedgerHandle::hold_inputs`].
pub(crate) struct HoldInputs {
    source: KeySet,
    picks: Vec<(GlobalOutputIndex, AtomicUnits)>,
    horizon: SpendHorizon,
    gate: TreeSpendGate,
    tip: BlockHash,
}

impl Message<HoldInputs> for LedgerActor {
    type Reply = Answer<Result<Vec<AssembleInput>, SendError>>;

    async fn handle(&mut self, msg: HoldInputs, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(hold_inputs_of(
            &self.state.ledger,
            msg.source,
            &msg.picks,
            msg.horizon,
            &msg.gate,
            msg.tip,
        ))
    }
}

/// [`LedgerHandle::inputs_unspent`].
pub(crate) struct InputsUnspent {
    source: KeySet,
    inputs: Vec<AssembleInput>,
}

impl Message<InputsUnspent> for LedgerActor {
    type Reply = Answer<Result<(), SendError>>;

    async fn handle(
        &mut self,
        msg: InputsUnspent,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(inputs_unspent_of(
            &self.state.ledger,
            msg.source,
            &msg.inputs,
        ))
    }
}

/// [`LedgerHandle::spend_inputs`].
pub(crate) struct SpendInputs {
    source: KeySet,
    inputs: Vec<AssembleInput>,
}

impl Message<SpendInputs> for LedgerActor {
    type Reply = Answer<Result<Vec<SpendInput>, SendError>>;

    async fn handle(
        &mut self,
        msg: SpendInputs,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let ledger = &self.state.ledger.ledger;
        Ok(msg
            .inputs
            .iter()
            .map(|asked| spend_input_of(ledger, msg.source, asked))
            .collect())
    }
}

/// [`LedgerHandle::record_dispatch`].
pub(crate) struct RecordDispatch {
    entry: DispatchEntry,
}

impl Message<RecordDispatch> for LedgerActor {
    type Reply = Answer<Result<DurableTxBytes, DispatchSaveRefusal>>;

    async fn handle(
        &mut self,
        msg: RecordDispatch,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let wallet = &mut self.state.ledger;
        // A wallet that holds a reservation has scanned the blocks its
        // inputs are in, and a rescan waits while any reservation is held,
        // so only a rollback past every kept block leaves no tip: the chain
        // the bytes were built on is gone from the wallet's view, and
        // nothing is recorded or sent.
        let Some(dispatched_at) = wallet.ledger.height() else {
            return Ok(Err(DispatchSaveRefusal::NothingScanned));
        };
        let DispatchEntry {
            txid,
            retained,
            fee,
            recipients,
            inputs,
            signer,
            tx_bytes,
            reference,
        } = msg.entry;
        Ok(commit_dispatch(
            wallet,
            &*self.store,
            DispatchRecord {
                txid,
                retained,
                fee,
                recipients,
                inputs,
                signer,
                tx_bytes,
                heights: DispatchHeights {
                    dispatched_at,
                    reference,
                },
            },
        )
        .map_err(DispatchSaveRefusal::NotSaved))
    }
}

/// [`LedgerHandle::commit_verdict`].
pub(crate) struct CommitVerdict {
    edit: VerdictEdit,
}

impl Message<CommitVerdict> for LedgerActor {
    type Reply = Answer<AppliedVerdict>;

    async fn handle(
        &mut self,
        msg: CommitVerdict,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let send_end = self.state.send_end;
        Ok(commit_verdict(
            &mut self.state.ledger,
            &*self.store,
            msg.edit,
            send_end,
        ))
    }
}

/// [`LedgerHandle::release_awaiting`].
pub(crate) struct ReleaseAwaiting {
    tx_hashes: HashSet<TxHash>,
}

impl Message<ReleaseAwaiting> for LedgerActor {
    type Reply = Answer<ReleasePersistence>;

    async fn handle(
        &mut self,
        msg: ReleaseAwaiting,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(commit_release(
            &mut self.state.ledger,
            &*self.store,
            &msg.tx_hashes,
        ))
    }
}

/// [`LedgerHandle::lock_unverdicted`].
pub(crate) struct LockUnverdicted {
    txid: TxHash,
}

impl Message<LockUnverdicted> for LedgerActor {
    type Reply = Answer<()>;

    async fn handle(
        &mut self,
        msg: LockUnverdicted,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let send_end = self.state.send_end;
        lock_unverdicted_send(&mut self.state.ledger, &msg.txid.to_bytes(), send_end);
        Ok(())
    }
}

/// [`LedgerHandle::prune_settled_send_bytes`].
pub(crate) struct PruneSettledBytes;

impl Message<PruneSettledBytes> for LedgerActor {
    type Reply = Answer<()>;

    async fn handle(
        &mut self,
        _: PruneSettledBytes,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // Confirmations are kept until they are deeper than the session's
        // reorg depth, the one its send end rule uses. With nothing scanned
        // no confirmation has a depth, so every row keeps its bytes.
        let margin = self.state.send_end.max_reorg_depth.to_raw();
        let wallet = &mut self.state.ledger;
        if let Some(synced) = wallet.ledger.height() {
            wallet.send_journal.prune_settled_tx_bytes(synced, margin);
        }
        Ok(())
    }
}

/// [`LedgerHandle::held_submits`].
pub(crate) struct HeldSubmits;

impl Message<HeldSubmits> for LedgerActor {
    type Reply = Answer<Vec<HeldSubmit>>;

    async fn handle(&mut self, _: HeldSubmits, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(held_submits(&self.state.ledger))
    }
}

/// [`LedgerHandle::held_bytes`].
pub(crate) struct HeldBytes {
    txid: TxHash,
}

impl Message<HeldBytes> for LedgerActor {
    type Reply = Answer<Option<Vec<u8>>>;

    async fn handle(&mut self, msg: HeldBytes, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self
            .state
            .ledger
            .send_journal
            .tx_bytes(&msg.txid.to_bytes())
            .map(<[u8]>::to_vec))
    }
}

/// [`LedgerHandle::unheld_send`].
pub(crate) struct UnheldSendOf {
    txid: TxHash,
}

impl Message<UnheldSendOf> for LedgerActor {
    type Reply = Answer<UnheldSend>;

    async fn handle(
        &mut self,
        msg: UnheldSendOf,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let wallet = &self.state.ledger;
        Ok(match wallet.send_journal.rows.get(&msg.txid.to_bytes()) {
            None => UnheldSend::Unknown,
            Some(row) => unheld_standing(row.state, carried_inputs(row, &wallet.ledger)),
        })
    }
}

/// What one staking slot's exit keys hold at the wallet's tip, by the one
/// classifier ([`TransferDetails::state`]). Each field says whether at
/// least one of the slot's outputs is in that state; a slot whose outputs
/// are all spent has every field `false`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExitHolding {
    /// An output a build can spend now.
    pub(crate) spendable: bool,
    /// An output received and not spendable yet: not mature, or not the
    /// session's reorg depth deep.
    pub(crate) incoming: bool,
    /// An output a send of this wallet carries, in flight.
    pub(crate) in_flight: bool,
}

impl ExitHolding {
    /// Whether the slot's exit keys still hold anything unspent.
    pub(crate) fn holds_any(self) -> bool {
        self.spendable || self.incoming || self.in_flight
    }
}

/// [`LedgerHandle::exit_holdings`].
pub(crate) struct ExitHoldings;

impl Message<ExitHoldings> for LedgerActor {
    type Reply = Answer<BTreeMap<u32, ExitHolding>>;

    async fn handle(&mut self, _: ExitHoldings, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(exit_holdings_of(
            &self.state.ledger,
            self.state.send_end.max_reorg_depth,
        ))
    }
}

/// Each slot the exit-key scan has seen paid, with what its exit keys hold
/// at the wallet's tip under the session's reorg depth. A wallet that has
/// scanned nothing has no tip to judge at, and answers no slot.
fn exit_holdings_of(wallet: &WalletLedger, reorg_depth: BlockCount) -> BTreeMap<u32, ExitHolding> {
    let Some(tip) = wallet.ledger.height() else {
        return BTreeMap::new();
    };
    with_spend_rule!(SpendHorizon::at_tip(tip, reorg_depth), |rule| {
        exit_holdings_under(wallet, rule)
    })
}

/// [`exit_holdings_of`]'s walk under one resolved rule.
fn exit_holdings_under<R: Rule>(wallet: &WalletLedger, rule: R) -> BTreeMap<u32, ExitHolding> {
    let locks = wallet.spend_locks();
    let mut holdings: BTreeMap<u32, ExitHolding> = BTreeMap::new();
    for held in wallet.ledger.exit_transfers() {
        let holding = holdings.entry(held.slot).or_default();
        match held.details.state(rule, &locks) {
            OutputState::Spendable => holding.spendable = true,
            OutputState::Incoming => holding.incoming = true,
            OutputState::InFlight => holding.in_flight = true,
            OutputState::Spent | OutputState::Unspendable => {}
        }
    }
    holdings
}

/// [`LedgerHandle::held_rows`].
pub(crate) struct HeldRows;

impl Message<HeldRows> for LedgerActor {
    type Reply = Answer<Vec<HeldRow>>;

    async fn handle(&mut self, _: HeldRows, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self
            .state
            .ledger
            .send_journal
            .rows
            .iter()
            .filter(|(_, row)| row.lock_baseline.is_some() && row.state.locks_carried_inputs())
            .map(|(txid, row)| HeldRow {
                tx_hash: TxHash::from_bytes(*txid),
                sent_height: row.dispatched_at_height,
                has_bytes: row.tx_bytes.is_some(),
            })
            .collect())
    }
}

/// [`LedgerHandle::reset_for_rescan`].
pub(crate) struct ResetForRescan;

impl Message<ResetForRescan> for LedgerActor {
    type Reply = Answer<Result<Option<BlockHeight>, PersistenceError>>;

    async fn handle(
        &mut self,
        _: ResetForRescan,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let state = &mut self.state;
        reset_scan_derived_state(&mut state.ledger, &mut state.indexes);
        Ok(self
            .store
            .commit(&self.state.ledger)
            .map(|_| self.state.ledger.ledger.height()))
    }
}

#[cfg(test)]
#[path = "ledger_spend_tests.rs"]
mod tests;
