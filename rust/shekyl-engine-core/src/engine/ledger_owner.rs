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
use kameo::message::Message;
use shekyl_engine_file::StateWrite;
use shekyl_engine_state::{InFlightSpendLocks, ReceivedOutput, SendRecord, WalletLedger};
use shekyl_runtime::{runtime_with_thread_hooks, Pool, RuntimeBudget, ThreadHooks, ThreadName};
use shekyl_scanner::BalanceSummary;
use shekyl_types::{BlockHeight, PCanonicalId};

use super::dispatch_durability::LedgerCommit;
use super::error::PersistenceError;
use super::local_ledger::LedgerState;
use super::pscan::start::SealedFiles;
use super::refresh::LedgerSnapshot;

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

#[path = "ledger_messages.rs"]
mod messages;

/// The owner's test hooks.
#[cfg(any(test, feature = "test-helpers"))]
#[path = "ledger_owner_test_hooks.rs"]
mod test_hooks;
#[cfg(any(test, feature = "test-helpers"))]
#[allow(unused_imports, reason = "each test target reads a subset")]
pub(crate) use test_hooks::StateCopy;
#[cfg(test)]
use test_hooks::WithState;

#[cfg(test)]
#[path = "ledger_owner_tests.rs"]
mod tests;
