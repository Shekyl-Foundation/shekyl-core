// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The ledger owner (`OWNERSHIP_ROUND.md` `OW-R5` package 1).
//!
//! [`LedgerState`] — the wallet's [`WalletLedger`] and the indexes derived
//! from it — has one owner, [`LedgerActor`], reached by message through a
//! [`LedgerHandle`]. Nothing else holds the state, so no lock guards it: the
//! owner's inbox orders every read and every change.
//!
//! # What the owner does and does not do
//!
//! - **It waits on no other owner** (`OW-R4`, no wait cycle). The stake
//!   engine and the pending-tx engine both wait on it, so waiting back would
//!   be a cycle. It holds no handle of any other owner. It waits only on the
//!   disk, through the wallet file.
//! - **Reads are questions with owned answers** (`OW-R2`). A read asks for
//!   its result, never for the ledger. No message carries a closure outside
//!   tests: a closure that runs on the owner's state is the lock again.
//! - **A change that must reach the disk is one step**: change, save, and
//!   undo on a failed save, inside one handler, so nothing comes between the
//!   change and its undo.
//! - **A merge saves every time** (`OW-R6`), whatever it found: the owner
//!   seals on its own thread and the write runs off it, so the file's write
//!   times carry nothing of the wallet's.
//!
//! # Its thread and its longest step
//!
//! The owner runs on [`LedgerHome`], a one-worker runtime of its own
//! (`OW-R3`): its saves are blocking work. A reader waits behind the owner's
//! queue, so the owner's longest step is the longest a read can wait
//! (`OW-R2`). On the floor device (a Raspberry Pi 4, its wallet file on the
//! microSD card; `save_state_timing`, 2026-12-23) a whole save takes a median
//! of 39 ms at 100 transfers, 310 ms at 3,000 and 871 ms at 10,000; its seal
//! alone 15, 144 and 384 ms. A merge holds the owner for its seal; a change
//! that must reach the disk holds it for the whole save.
//!
//! # Its inbox
//!
//! Bounded at kameo's default of 64 (`OW-R4`). A sender that finds it full
//! waits for room: every sender is a task or another owner that this owner
//! never waits on, so the wait cannot close a cycle.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::sync::Arc;

use kameo::actor::{Actor, ActorRef, Spawn, WeakActorRef};
use kameo::error::{ActorStopReason, Infallible, PanicError, SendError};
use kameo::message::{Context, Message};
use shekyl_crypto_pq::tx_key::StoredKeyError;
use shekyl_crypto_pq::TxKey;
use shekyl_engine_file::StateWrite;
use shekyl_engine_state::{
    FundingFate, InFlightSpendLocks, PaymentRequest, PaymentRequestId, ReceivedOutput, SendRecord,
    TransferDetails, WalletLedger,
};
use shekyl_runtime::{runtime_with_thread_hooks, Pool, RuntimeBudget, ThreadHooks, ThreadName};
use shekyl_scanner::{BalanceSummary, WalletLedgerExt};
use shekyl_types::{BlockHeight, PCanonicalId, TxHash};

use super::dispatch_durability::LedgerCommit;
use super::error::{PersistenceError, RefreshError};
use super::local_ledger::LedgerState;
use super::local_ledger_ops::abandon_tx::abandon_tx_in;
use super::local_ledger_ops::set_tx_note::set_tx_note_in;
use super::local_ledger_ops::{AbandonTxError, AbandonTxOutcome, SetTxNoteError};
use super::merge::{merge_scan_result, DetectionResidue};
use super::ownership::{ledger_rows, LedgerRow};
use super::payment_requests::{create_payment_request_in, NewPaymentRequest};
use super::proof_bridge::InboundProofOutput;
use super::proofs::{inbound_proof_outputs_of, reserve_candidates_of, ReserveCandidate};
use super::pscan::start::SealedFiles;
use super::refresh::LedgerSnapshot;
use super::scan_floor::{anchor_ledger_block, AnchorBlock};
use super::spend_readiness::SpendReadiness;
use super::stake_engine::PSlot;
use super::stake_persist::PersistedBondTicket;
use crate::scan::ScanResult;

/// OS thread name and ledger label of the ledger owner's runtime.
const LEDGER_THREAD_NAME: &str = "sk-ledger";

/// One worker: the actor loop is one task, and its saves run on it.
const LEDGER_WORKERS: usize = 1;

/// One blocking thread, the least a runtime takes. The owner blocks only on
/// its own worker; a merge's write runs on the caller's side, off the owner
/// ([`MergeSeal`]).
const LEDGER_BLOCKING: usize = 1;

const LEDGER_WORKER_THREADS: NonZeroUsize = match NonZeroUsize::new(LEDGER_WORKERS) {
    Some(count) => count,
    None => panic!("LEDGER_WORKERS is zero"),
};

const LEDGER_BLOCKING_THREADS: NonZeroUsize = match NonZeroUsize::new(LEDGER_BLOCKING) {
    Some(count) => count,
    None => panic!("LEDGER_BLOCKING is zero"),
};

/// The owner's runtime. Drop stops it without waiting, which is safe from
/// an async task (`Pool::shutdown_background`).
struct LedgerHome {
    pool: Option<Pool>,
}

impl LedgerHome {
    fn start() -> Self {
        let name = ThreadName::new(LEDGER_THREAD_NAME)
            .unwrap_or_else(|error| panic!("ledger thread name: {error}"));
        let budget = RuntimeBudget {
            workers: LEDGER_WORKER_THREADS,
            blocking: LEDGER_BLOCKING_THREADS,
        };
        let pool = runtime_with_thread_hooks(budget, &name, ThreadHooks::pair(|| {}, || {}))
            .unwrap_or_else(|error| panic!("the wallet ledger runtime could not start: {error}"));
        Self { pool: Some(pool) }
    }

    fn runtime(&self) -> &tokio::runtime::Runtime {
        self.pool.as_ref().expect("the pool is present until drop")
    }
}

impl Drop for LedgerHome {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            pool.shutdown_background();
        }
    }
}

/// The ledger owner has stopped, so nothing was read or changed: the wallet
/// closed, and this handle outlived it. (An owner that fails mid-change
/// stops the process: shipped builds abort on panic.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the wallet's ledger is closed")]
pub struct LedgerStopped;

impl<M, E> From<SendError<M, E>> for LedgerStopped {
    fn from(_: SendError<M, E>) -> Self {
        Self
    }
}

/// Where the owner saves the ledger: the wallet file and its state key.
///
/// [`LedgerCommit::commit`] is the whole save, for a change that must reach
/// the disk before anything else happens. [`Self::seal`] is its first half,
/// for a merge: the owner seals and hands the write off its thread.
pub(crate) trait LedgerStore: LedgerCommit + Send + 'static {
    /// Seal `ledger` into the bytes the write puts on disk.
    ///
    /// # Errors
    ///
    /// The seal failed; nothing is written.
    fn seal(&self, ledger: &WalletLedger) -> Result<SealedLedger, PersistenceError>;
}

/// A sealed ledger, written by [`Self::write`]. A later seal already on disk
/// wins ([`StateWrite::Superseded`]).
pub(crate) struct SealedLedger(Option<shekyl_engine_file::SealedStateFile>);

impl std::fmt::Debug for SealedLedger {
    /// The sealed bytes are ciphertext, but a log has no use for them.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedLedger")
            .field("writes", &self.0.is_some())
            .finish()
    }
}

impl SealedLedger {
    /// Write the sealed bytes. Blocking disk I/O.
    ///
    /// # Errors
    ///
    /// The write failed; the file holds what it held.
    pub(crate) fn write(self) -> Result<StateWrite, PersistenceError> {
        match self.0 {
            Some(sealed) => sealed.write().map_err(PersistenceError::WalletFile),
            None => Ok(StateWrite::Written(
                shekyl_engine_file::Durability::Confirmed,
            )),
        }
    }
}

impl LedgerCommit for SealedFiles {
    fn commit(
        &self,
        ledger: &WalletLedger,
    ) -> Result<shekyl_engine_file::Durability, PersistenceError> {
        self.file()
            .save_state(self.key().as_bytes(), ledger)
            .map_err(PersistenceError::WalletFile)
    }
}

impl LedgerStore for SealedFiles {
    fn seal(&self, ledger: &WalletLedger) -> Result<SealedLedger, PersistenceError> {
        self.file()
            .seal_ledger(self.key().as_bytes(), ledger)
            .map(|sealed| SealedLedger(Some(sealed)))
            .map_err(PersistenceError::WalletFile)
    }
}

/// The store the owner keeps once it stops: it holds no file, so the wallet
/// file closes with the owner's stop, not whenever the actor value is
/// dropped. No message reaches it (the owner has stopped), and a save it
/// were asked for refuses rather than claim one.
struct ReleasedStore;

impl LedgerCommit for ReleasedStore {
    fn commit(&self, _: &WalletLedger) -> Result<shekyl_engine_file::Durability, PersistenceError> {
        Err(PersistenceError::LedgerStopped)
    }
}

impl LedgerStore for ReleasedStore {
    fn seal(&self, _: &WalletLedger) -> Result<SealedLedger, PersistenceError> {
        Err(PersistenceError::LedgerStopped)
    }
}

/// A store that saves nothing and always succeeds, for tests that drive the
/// ledger without a wallet file. Named for what it does, so no reader takes
/// a test using it as evidence of durability.
#[cfg(any(test, feature = "test-helpers"))]
pub(crate) struct NoSaveStore;

#[cfg(any(test, feature = "test-helpers"))]
impl LedgerCommit for NoSaveStore {
    fn commit(&self, _: &WalletLedger) -> Result<shekyl_engine_file::Durability, PersistenceError> {
        Ok(shekyl_engine_file::Durability::Confirmed)
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl LedgerStore for NoSaveStore {
    fn seal(&self, _: &WalletLedger) -> Result<SealedLedger, PersistenceError> {
        Ok(SealedLedger(None))
    }
}

/// The staking record's facts a reader needs, read in one step so they agree
/// with each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakingFacts {
    /// Whether the wallet stakes.
    pub staking_enabled: bool,
    /// Whether bond-watch adopted a slot this session, so staking waits
    /// for the next open.
    pub recovery_pending_reopen: bool,
    /// The ledger's synced height.
    pub ledger_tip: Option<BlockHeight>,
    /// The persona cursor the next stake takes
    /// (`StakingBlock::monotone_current_slot_from_record`).
    pub cursor: u32,
    /// The slots with a posted bond.
    pub bonded_slots: Vec<u32>,
    /// The bonded slots the user stopped.
    pub stopped_slots: BTreeSet<u32>,
    /// The bond watch's probe-id cache: each slot's persona id. Public ids.
    pub persona_ids: BTreeMap<u32, PCanonicalId>,
}

/// What a transaction history or a transfer lookup projects, read in one
/// step ([`LedgerHandle::transfer_records`]).
#[derive(Debug, Clone)]
pub struct TransferRecords {
    /// Every received output's public facts, in ledger order. The rows
    /// themselves never leave the owner: they hold key material.
    pub transfers: Vec<ReceivedOutput>,
    /// The send journal's rows, by transaction hash.
    pub sends: BTreeMap<[u8; 32], SendRecord>,
    /// The user's notes, by transaction hash.
    pub notes: BTreeMap<[u8; 32], String>,
    /// The inputs of sends not yet confirmed (F14).
    pub spend_locks: InFlightSpendLocks,
}

/// The wallet's balance and what is read with it, in one step.
#[derive(Debug, Clone)]
pub(crate) struct BalanceRead {
    /// The balance, each output spendable only if the curve tree serves it.
    pub(crate) summary: BalanceSummary,
    /// The staking facts the staking read is coherent with.
    pub(crate) staking: StakingFacts,
    /// The wallet's birthday (`SyncStateBlock::restore_from_height`).
    pub(crate) restore_from_height: BlockHeight,
}

/// What a merge leaves to write: the ledger the owner sealed right after the
/// merge, or why it could not seal. The caller writes it off the owner's
/// thread ([`SealedLedger::write`]); a seal that failed leaves the merge in
/// memory for the next save.
pub(crate) type MergeSeal = Result<SealedLedger, PersistenceError>;

/// Every answer: the reply, or nothing, since a read cannot fail once the
/// owner has the message.
pub(crate) type Answer<T> = Result<T, Infallible>;

/// The owning actor.
pub(crate) struct LedgerActor {
    pub(super) state: LedgerState,
    pub(super) store: Box<dyn LedgerStore>,
}

impl Actor for LedgerActor {
    type Args = (LedgerState, Box<dyn LedgerStore>);
    type Error = Infallible;

    async fn on_start(
        (state, store): Self::Args,
        _actor_ref: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        Ok(Self { state, store })
    }

    /// Let the wallet file go as the owner stops, so
    /// [`LedgerHandle::shutdown`] returns with the file released.
    async fn on_stop(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        _reason: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.store = Box::new(ReleasedStore);
        Ok(())
    }

    /// Fail-stop on panic, the kameo default, locked at the type layer: a
    /// panic mid-change leaves the ledger in a state no read may answer from.
    async fn on_panic(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        err: PanicError,
    ) -> Result<ControlFlow<ActorStopReason>, Self::Error> {
        Ok(ControlFlow::Break(ActorStopReason::Panicked(err)))
    }
}

/// A handle to the ledger owner. Cheap to clone; every holder reaches the
/// same owner.
#[derive(Clone)]
pub struct LedgerHandle {
    actor: ActorRef<LedgerActor>,
    /// Keeps the owner's runtime alive for as long as a handle does.
    home: Arc<LedgerHome>,
}

impl LedgerHandle {
    /// Spawn the owner over the wallet's opened state, on its own runtime,
    /// saving through `store`.
    pub(crate) fn spawn(state: LedgerState, store: Box<dyn LedgerStore>) -> Self {
        let home = LedgerHome::start();
        let (started, owner) = std::sync::mpsc::sync_channel(1);
        home.runtime().spawn(async move {
            started
                .send(LedgerActor::spawn((state, store)))
                .expect("the spawning task is still waiting for its owner");
        });
        let actor = owner.recv().expect("the ledger runtime accepted its owner");
        Self {
            actor,
            home: Arc::new(home),
        }
    }

    /// Ask the owner, and map a stopped owner to [`LedgerStopped`].
    pub(super) async fn ask<M, T>(&self, msg: M) -> Result<T, LedgerStopped>
    where
        LedgerActor: Message<M, Reply = Answer<T>>,
        M: Send + 'static,
        T: Send + 'static,
    {
        self.actor.ask(msg).await.map_err(LedgerStopped::from)
    }

    /// Run `task` on the owner's runtime, detached: for work a `Drop` must
    /// start and cannot wait for, which asks the owner and acts on the
    /// answer. The runtime exists for as long as this handle does, so the
    /// spawn needs no runtime of the caller's; the task's own handle clone
    /// keeps it alive until the task ends.
    pub(crate) fn spawn_detached(
        &self,
        task: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        drop(self.home.runtime().spawn(task));
    }

    /// Save the whole ledger, and answer once it is on disk: the close's
    /// save. The owner answers no change in between.
    pub(crate) async fn save(
        &self,
    ) -> Result<Result<shekyl_engine_file::Durability, PersistenceError>, LedgerStopped> {
        self.ask(Save).await
    }

    /// Stop the owner after the messages already in its inbox, and wait
    /// until it has let the wallet file go. A handle used afterwards answers
    /// [`LedgerStopped`].
    pub(crate) async fn shutdown(&self) {
        // `stop_gracefully` errs only when the owner is no longer running,
        // which is a stop already under way; the wait below covers both.
        if let Err(not_running) = self.actor.stop_gracefully().await {
            tracing::debug!(?not_running, "the ledger owner is already stopping");
        }
        // `wait_for_shutdown_result`, not `wait_for_shutdown`: the latter
        // resolves when the mailbox closes, before `on_stop` has let the
        // file go.
        if let Err(hook) = self.actor.wait_for_shutdown_result().await {
            tracing::warn!(?hook, "the ledger owner's stop hook failed");
        }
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

    /// Retire `slot`: burn its cursor position, then drop it from the bonded
    /// set. Rides the next save.
    pub(crate) async fn retire_bonded_slot(&self, slot: u32) -> Result<(), LedgerStopped> {
        self.ask(RetireBondedSlot { slot }).await
    }

    /// Durably record the live bond of persona `slot`
    /// ([`super::stake_persist::record_bond_in`]).
    pub(crate) async fn record_bond(
        &self,
        slot: PSlot,
    ) -> Result<Result<PersistedBondTicket, PersistenceError>, LedgerStopped> {
        self.ask(RecordBond { slot }).await
    }

    /// Durably record that persona `slot` is stopped
    /// ([`super::stake_persist::record_stop_in`]).
    pub(crate) async fn record_stop(
        &self,
        slot: PSlot,
    ) -> Result<Result<(), PersistenceError>, LedgerStopped> {
        self.ask(RecordStop { slot }).await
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
    /// ([`super::merge::merge_scan_result`]).
    pub(crate) async fn merge(
        &self,
        result: ScanResult,
        residue: DetectionResidue,
    ) -> Result<Result<MergeSeal, RefreshError>, LedgerStopped> {
        self.ask(Merge { result, residue }).await
    }

    /// Anchor an empty ledger at the block below the wallet's birthday
    /// ([`super::scan_floor::anchor_ledger_block`]). Rides the next save.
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

    /// The retained secret key of `txid`, opened, or `None` when this wallet
    /// did not send it. The key is wiped on drop and moves without copying
    /// its scalar ([`TxKey`]).
    pub(crate) async fn open_tx_key(
        &self,
        txid: TxHash,
    ) -> Result<Option<Result<TxKey, StoredKeyError>>, LedgerStopped> {
        self.ask(OpenTxKey { txid }).await
    }

    /// The outputs a reserve proof may select from.
    pub(crate) async fn reserve_candidates(&self) -> Result<Vec<ReserveCandidate>, LedgerStopped> {
        self.ask(ReserveCandidates).await
    }

    /// Set (or clear) the user's note for `txid`, durably
    /// ([`super::local_ledger_ops::set_tx_note::set_tx_note_in`]).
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
    /// ([`super::local_ledger_ops::abandon_tx::abandon_tx_in`]).
    pub(crate) async fn abandon_tx(
        &self,
        txid: TxHash,
    ) -> Result<Result<AbandonTxOutcome, AbandonTxError>, LedgerStopped> {
        self.ask(AbandonTx { txid }).await
    }

    /// Record a payment request and save it, in one step
    /// ([`super::payment_requests::create_payment_request_in`]).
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
    /// `held_at` ([`super::ownership::ledger_rows`]).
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

// ── Saves ──────────────────────────────────────────────────────────────

/// [`LedgerHandle::save`].
pub(crate) struct Save;

impl Message<Save> for LedgerActor {
    type Reply = Answer<Result<shekyl_engine_file::Durability, PersistenceError>>;

    async fn handle(&mut self, _: Save, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.store.commit(&self.state.ledger))
    }
}

// ── Reads ──────────────────────────────────────────────────────────────

/// [`LedgerHandle::synced_height`].
pub(crate) struct SyncedHeight;

impl Message<SyncedHeight> for LedgerActor {
    type Reply = Answer<Option<BlockHeight>>;

    async fn handle(&mut self, _: SyncedHeight, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.state.ledger.ledger.height())
    }
}

/// [`LedgerHandle::snapshot`].
pub(crate) struct Snapshot;

impl Message<Snapshot> for LedgerActor {
    type Reply = Answer<LedgerSnapshot>;

    async fn handle(&mut self, _: Snapshot, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(LedgerSnapshot::from_ledger(&self.state.ledger.ledger))
    }
}

/// [`LedgerHandle::balance`].
pub(crate) struct Balance;

impl Message<Balance> for LedgerActor {
    type Reply = Answer<BalanceSummary>;

    async fn handle(&mut self, _: Balance, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.state.ledger.balance())
    }
}

/// [`LedgerHandle::staking_enabled`].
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

/// [`LedgerHandle::bonded_slots`].
pub(crate) struct BondedSlots;

impl Message<BondedSlots> for LedgerActor {
    type Reply = Answer<Vec<u32>>;

    async fn handle(&mut self, _: BondedSlots, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.state.ledger.staking.bonded_slots.clone())
    }
}

/// [`LedgerHandle::stopped_slots`].
pub(crate) struct StoppedSlots;

impl Message<StoppedSlots> for LedgerActor {
    type Reply = Answer<BTreeSet<u32>>;

    async fn handle(&mut self, _: StoppedSlots, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.state.ledger.staking.stopped_slots.clone())
    }
}

/// [`LedgerHandle::funding_fates`].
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

impl LedgerActor {
    fn staking_facts(&self) -> StakingFacts {
        let staking = &self.state.ledger.staking;
        StakingFacts {
            staking_enabled: staking.staking_enabled,
            recovery_pending_reopen: self.state.recovery_pending_reopen(),
            ledger_tip: self.state.ledger.ledger.height(),
            cursor: staking.monotone_current_slot_from_record(),
            bonded_slots: staking.bonded_slots.clone(),
            stopped_slots: staking.stopped_slots.clone(),
            persona_ids: staking.persona_id_cache.clone(),
        }
    }
}

/// [`LedgerHandle::staking_facts`].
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

/// [`LedgerHandle::balance_read`].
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
            summary: self.state.ledger.balance_served(served),
            staking: self.staking_facts(),
            restore_from_height: self.state.ledger.sync_state.restore_from_height,
        })
    }
}

/// [`LedgerHandle::inbound_proof_outputs`].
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

/// [`LedgerHandle::open_tx_key`].
pub(crate) struct OpenTxKey {
    txid: TxHash,
}

impl Message<OpenTxKey> for LedgerActor {
    type Reply = Answer<Option<Result<TxKey, StoredKeyError>>>;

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

/// [`LedgerHandle::reserve_candidates`].
pub(crate) struct ReserveCandidates;

impl Message<ReserveCandidates> for LedgerActor {
    type Reply = Answer<Vec<ReserveCandidate>>;

    async fn handle(
        &mut self,
        _: ReserveCandidates,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(reserve_candidates_of(&self.state.ledger))
    }
}

// ── Changes ────────────────────────────────────────────────────────────

/// [`LedgerHandle::retire_bonded_slot`].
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

/// [`LedgerHandle::record_bond`].
pub(crate) struct RecordBond {
    slot: PSlot,
}

impl Message<RecordBond> for LedgerActor {
    type Reply = Answer<Result<PersistedBondTicket, PersistenceError>>;

    async fn handle(&mut self, msg: RecordBond, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(super::stake_persist::record_bond_in(
            &mut self.state.ledger,
            &*self.store,
            msg.slot,
        ))
    }
}

/// [`LedgerHandle::record_stop`].
pub(crate) struct RecordStop {
    slot: PSlot,
}

impl Message<RecordStop> for LedgerActor {
    type Reply = Answer<Result<(), PersistenceError>>;

    async fn handle(&mut self, msg: RecordStop, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(super::stake_persist::record_stop_in(
            &mut self.state.ledger,
            &*self.store,
            msg.slot,
        ))
    }
}

/// [`LedgerHandle::merge`].
pub(crate) struct Merge {
    result: ScanResult,
    residue: DetectionResidue,
}

impl Message<Merge> for LedgerActor {
    type Reply = Answer<Result<MergeSeal, RefreshError>>;

    async fn handle(&mut self, msg: Merge, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(merge_scan_result(&mut self.state, msg.result, &msg.residue)
            .map(|()| self.store.seal(&self.state.ledger)))
    }
}

/// [`LedgerHandle::anchor_birthday`].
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

/// [`LedgerHandle::set_tx_note`].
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

/// [`LedgerHandle::tx_note`].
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

/// [`LedgerHandle::abandon_tx`].
pub(crate) struct AbandonTx {
    txid: TxHash,
}

impl Message<AbandonTx> for LedgerActor {
    type Reply = Answer<Result<AbandonTxOutcome, AbandonTxError>>;

    async fn handle(&mut self, msg: AbandonTx, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(abandon_tx_in(&mut self.state, &*self.store, msg.txid))
    }
}

/// [`LedgerHandle::create_payment_request`].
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

/// [`LedgerHandle::payment_requests`].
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

/// [`LedgerHandle::ownership_rows`].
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
            self.state.ledger.ledger.transfers(),
            msg.below,
            msg.held_at,
        ))
    }
}

/// [`LedgerHandle::transfer_records`].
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

/// Test hooks: an owner that saves nothing, and a test's way to arrange or
/// read the owner's state. A closure message exists only here; production
/// messages name what they do.
#[cfg(any(test, feature = "test-helpers"))]
#[allow(dead_code, reason = "each test target uses a subset")]
impl LedgerHandle {
    /// An owner over `state` that saves nothing ([`NoSaveStore`]).
    pub(crate) fn for_test(state: LedgerState) -> Self {
        Self::spawn(state, Box::new(NoSaveStore))
    }

    /// An owner over an empty wallet under the default reorg depth.
    pub(crate) fn empty_for_test() -> Self {
        Self::for_test(LedgerState::empty_for_test())
    }

    /// An owner over `ledger`, with empty indexes under the default reorg
    /// depth.
    pub(crate) fn of_wallet_for_test(ledger: WalletLedger) -> Self {
        let mut state = LedgerState::empty_for_test();
        state.ledger = ledger;
        Self::for_test(state)
    }

    /// Run `look` on the owner's state, on the owner's thread, and wait for
    /// its answer. Blocks the calling thread, which may be any thread but
    /// the owner's own: the owner runs on its own runtime, so a test's
    /// runtime may block on it. A panic in `look` (a failed assertion) is
    /// caught on the owner, which keeps running, and raised again here.
    pub(crate) fn with_state<T, F>(&self, look: F) -> T
    where
        F: FnOnce(&mut LedgerState) -> T + Send + 'static,
        T: Send + 'static,
    {
        let (answered, answer) = std::sync::mpsc::sync_channel(1);
        let owner = self.clone();
        self.home.runtime().spawn(async move {
            let reply = owner.ask(WithState(look)).await;
            // The waiting test thread is the only receiver.
            let _sent = answered.send(reply);
        });
        match answer
            .recv()
            .expect("the owner's runtime ran the question")
            .expect("the ledger owner runs while a test holds its handle")
        {
            Ok(answer) => answer,
            // An assertion that failed on the owner's thread fails the test
            // here, with its own message.
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// [`Self::with_state`] over the wallet ledger alone.
    pub(crate) fn with_wallet_ledger<T, F>(&self, look: F) -> T
    where
        F: FnOnce(&mut WalletLedger) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.with_state(move |state| look(&mut state.ledger))
    }

    /// [`Self::with_state`] over the ledger block alone.
    pub(crate) fn with_ledger_block<T, F>(&self, look: F) -> T
    where
        F: FnOnce(&mut shekyl_engine_state::LedgerBlock) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.with_state(move |state| look(&mut state.ledger.ledger))
    }

    /// Wait until a task spawned now on the owner's runtime has run: every
    /// task a `Drop` handed to [`Self::spawn_detached`] from outside that
    /// runtime before this call has had its first turn by then. Tells a
    /// test that a detached task which never suspends has finished.
    pub(crate) async fn settle_detached(&self) {
        let (ran, done) = tokio::sync::oneshot::channel();
        self.spawn_detached(async move {
            // The waiting test is the only receiver.
            let _sent = ran.send(());
        });
        done.await.expect("the owner's runtime ran the marker");
    }

    /// The snapshot a pending engine opens over, read now.
    pub(crate) fn snapshot_now(&self) -> LedgerSnapshot {
        self.with_state(|state| LedgerSnapshot::from_ledger(&state.ledger.ledger))
    }

    /// The journal's in-flight spend locks, as the owner holds them.
    pub(crate) fn spend_locks_for_test(&self) -> InFlightSpendLocks {
        self.with_state(|state| state.ledger.spend_locks())
    }

    /// A copy of the owner's state as it stands, for a test to read at
    /// leisure: what a read message answers, in full. The ledger is copied
    /// through its own codec, since its rows wipe themselves and are not
    /// `Clone`.
    pub(crate) fn state_copy(&self) -> StateCopy {
        self.with_state(|state| StateCopy {
            ledger: WalletLedger::from_postcard_bytes(
                &state
                    .ledger
                    .to_postcard_bytes()
                    .expect("the owner's ledger encodes"),
            )
            .expect("the owner's ledger decodes"),
            send_end: state.send_end,
            slots_adopted_this_session: state.slots_adopted_this_session.clone(),
        })
    }
}

/// [`LedgerHandle::state_copy`]'s answer, named as the owner's state is.
#[cfg(any(test, feature = "test-helpers"))]
#[allow(dead_code, reason = "each test target reads a subset")]
pub(crate) struct StateCopy {
    /// The wallet ledger.
    pub(crate) ledger: WalletLedger,
    /// The session's send end rule.
    pub(crate) send_end: shekyl_engine_state::SendEndRule,
    /// The slots bond-watch adopted this session.
    pub(crate) slots_adopted_this_session: BTreeSet<u32>,
}

/// [`LedgerHandle::with_state`]'s message.
#[cfg(any(test, feature = "test-helpers"))]
struct WithState<F>(F);

#[cfg(any(test, feature = "test-helpers"))]
impl<F, T> Message<WithState<F>> for LedgerActor
where
    F: FnOnce(&mut LedgerState) -> T + Send + 'static,
    T: Send + 'static,
{
    type Reply = Answer<std::thread::Result<T>>;

    async fn handle(
        &mut self,
        msg: WithState<F>,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let state = &mut self.state;
        Ok(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            move || (msg.0)(state),
        )))
    }
}

/// Test hooks on the engine: its ledger owner, and a copy of its ledger.
#[cfg(any(test, feature = "test-helpers"))]
#[allow(private_bounds, dead_code, reason = "each test target uses a subset")]
impl<S, D, E, R, P, F> super::Engine<S, D, LedgerHandle, E, R, P, F>
where
    S: super::EngineSignerKind,
    D: super::traits::DaemonEngine,
    E: super::traits::EconomicsEngine,
    R: super::traits::RefreshEngine,
    P: super::traits::PendingTxEngine,
    F: super::traits::PersistenceEngine,
{
    /// A copy of the wallet ledger as the owner holds it now
    /// ([`LedgerHandle::state_copy`]).
    pub(crate) fn ledger_copy(&self) -> WalletLedger {
        self.ledger.state_copy().ledger
    }

    /// The engine's ledger owner, for a test that arranges its state
    /// ([`LedgerHandle::with_state`]).
    pub(crate) fn ledger_owner(&self) -> &LedgerHandle {
        &self.ledger
    }
}

#[cfg(test)]
#[path = "ledger_owner_tests.rs"]
mod tests;
