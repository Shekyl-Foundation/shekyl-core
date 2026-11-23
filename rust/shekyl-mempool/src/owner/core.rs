// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's thread and its proof workers.
//!
//! One thread holds the [`Pool`] and its file, and never runs a proof
//! (RV-3: the pool's writes are synchronous and durable, and this is the
//! one place an outsider could stop the daemon). Workers run step 1 of the
//! door and hand the result back as a message.
//!
//! **Every offer, from every source, in this order** (Step 0 rulings A to
//! D):
//!
//! 1. The owner reads the facts: keyed lookups only, nothing that scans.
//! 2. In chain: answered.
//! 3. In the pool and the caller may know it: answered. A duplicate this
//!    node holds unpublished, asked by someone who may not know, falls
//!    through and costs what a fresh offer costs.
//! 4. The policy step, over floors read once per tip.
//! 5. A worker runs step 1.
//! 6. The owner reads the facts again, applies step 2, re-checks policy,
//!    and sends the proof back to a worker only if its claim moved.
//!
//! Before the proofs, nothing runs whose answer or cost depends on what
//! this node holds unpublished.

use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use shekyl_chain_rules::{
    policy_form, relay_floor_window, AdmissionPolicy, AtHeight, HeaderView, InvalidBlock,
    ReferenceClaims, RuleSet, StatelessPass, Tip,
};
use shekyl_chain_store::store::{ChainStore, SnapshotView, StoreError};
use shekyl_network::NetworkId;
use shekyl_types::{BlockHash, BlockHeight, KeyImage, TxHash, UnixSeconds};
use shekyl_units::AtomicUnits;
use shekyl_wire::Transaction;

use super::lanes::{Capacity, RelayedLane, Source, WorkClass};
use crate::block::Offers;
use crate::door::{stateless, Judged};
use crate::evict::Evicted;
use crate::pool::{Admission, Arrival, Duplicate, Pool, PoolFault, Step1};
use crate::reconcile::Reconciled;
use crate::relay::{shown, RelayView};
use crate::template::ShownBody;

/// A body with its step 1, once a worker has run it.
type Awaiting = (
    Arc<Transaction>,
    Option<Result<StatelessPass, InvalidBlock>>,
);

/// How many refused broadcasts' proof results the owner keeps (RV-8).
/// **Provisional:** a bound on memory, not a measured figure. When it is
/// full, new results are not kept.
const KEPT_PROOF_RESULTS_MAX: usize = 1024;

/// The rule set in force at a connecting height. The schedule is the
/// chain's; this crate holds no rule.
pub type RulesAt = Arc<dyn Fn(BlockHeight) -> RuleSet + Send + Sync>;

/// The wall clock admission stamps arrivals with.
pub type Wall = Arc<dyn Fn() -> UnixSeconds + Send + Sync>;

/// How an offer arrived. A kept proof result is only ever for a broadcast:
/// a free resend of a stem would show this node had seen it (A3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carriage {
    /// On a stem.
    Stem,
    /// Broadcast.
    Broadcast,
}

/// What the owner read, for a reply that names its verdict from facts.
pub struct Reading<'a, 's> {
    /// The pool, as the relay and the submit engine read it.
    pub pool: RelayView<'a>,
    /// The chain at this reading.
    pub view: &'a SnapshotView<'s>,
    /// The rule set at the connecting height.
    pub rule_set: &'a RuleSet,
}

/// What became of an offer.
#[derive(Debug)]
pub enum Answer {
    /// The door's answer, or the pool's.
    Settled(Admission),
    /// Past its source's own bound; the newest offer is the one ignored.
    Ignored,
    /// Its source closed, or was refused as malformed, while it waited.
    Dropped,
    /// The owner could not judge it. Never a judgement about the
    /// transaction, so it releases nothing.
    Fault,
}

/// Where an offer's verdict goes.
pub trait OfferReply: Send {
    /// The first reading, when the owner takes the offer. Keyed lookups
    /// only (ruling D): this runs on the owner's thread for a caller who
    /// has proved nothing yet.
    fn first_reading(&mut self, _reading: &Reading<'_, '_>) {}

    /// The verdict, with the reading made when it was applied. `None` when
    /// the chain or the pool could not be read.
    fn answered(self: Box<Self>, answer: Answer, reading: Option<&Reading<'_, '_>>);
}

/// One transaction offered to the pool.
pub struct Offer {
    /// The transaction.
    pub tx: Transaction,
    /// Who asked.
    pub source: Source,
    /// How it arrived.
    pub carriage: Carriage,
    /// What it is charged against its source's bound.
    pub charge: usize,
    /// Where the verdict goes.
    pub reply: Box<dyn OfferReply>,
}

/// What the owner tells the rest of the node. One sender for each fact, so
/// no caller has to remember to report it.
#[derive(Debug)]
pub enum PoolEvent {
    /// A transaction was admitted.
    Admitted {
        /// The transaction.
        txid: TxHash,
        /// Who offered it.
        source: Source,
        /// How it arrived.
        carriage: Carriage,
    },
    /// These left the pool.
    Departed(Vec<TxHash>),
    /// The set of shown transactions changed.
    ShownChanged,
    /// The pool file faulted. The pool is retired until a restart; block
    /// ingest continues.
    Retired(StoreError),
}

/// Told every [`PoolEvent`].
pub type EventSink = Arc<dyn Fn(PoolEvent) + Send + Sync>;

/// What a reconcile at the tip came to.
pub type TipDone = Result<Reconciled, PoolFault<StoreError>>;

/// Which transactions a read may see. **The lane decides, not the caller's
/// wish** (RV-5): anything answering a peer or a foreign RPC caller asks for
/// [`ReadScope::Shown`]. Only the chain and the operator read held entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadScope {
    /// What this node shows.
    Shown,
    /// Everything it holds, the stem phase included.
    Held,
}

/// One pool entry as a read hands it back: shared, so the copy and the
/// serialisation are the asker's, on the asker's task.
#[derive(Clone, Debug)]
pub struct PoolRow {
    /// Its id.
    pub id: TxHash,
    /// The transaction.
    pub tx: Arc<Transaction>,
    /// Its weight.
    pub weight: u64,
    /// The fee it pays.
    pub fee: AtomicUnits,
    /// Whether the node shows it.
    pub shown: bool,
    /// The key images it spends.
    pub key_images: Arc<[KeyImage]>,
}

/// The answer to a read.
#[derive(Clone, Debug)]
pub enum PoolRead {
    /// The entries in scope.
    Live(Arc<[PoolRow]>),
    /// The pool file faulted; a restart opens it afresh.
    Retired,
}

/// The template's first question: the shown bodies, if the pool was judged
/// at this parent.
#[derive(Debug)]
pub enum ShownAnswer {
    /// The shown bodies.
    Bodies(Vec<ShownBody>),
    /// The pool was not judged at the parent.
    OnAnotherTip,
    /// The pool file faulted.
    Retired,
}

/// The template's second question: evict what its selection refused, if
/// the pool is still judged at this parent and still holds what it listed.
#[derive(Debug)]
pub enum EvictAnswer {
    /// Done, with what left.
    Evicted(Vec<(TxHash, Evicted)>),
    /// The pool is no longer judged at the parent.
    OnAnotherTip,
    /// A listed body has left the pool.
    BodyGone,
    /// The pool file faulted.
    Retired,
}

/// What the owner needs to start.
pub struct OwnerParts {
    /// The pool it now owns.
    pub pool: Pool,
    /// The chain it judges against.
    pub store: Arc<ChainStore>,
    /// The rule schedule.
    pub rules: RulesAt,
    /// The admission policy.
    pub policy: AdmissionPolicy,
    /// The wall clock.
    pub wall: Wall,
    /// Told what happens.
    pub events: EventSink,
    /// What one source may hold: one message's worth.
    pub source_budget: usize,
    /// The proof workers. At least two.
    pub workers: Capacity,
    /// The same count, for the threads to start.
    pub worker_count: usize,
}

enum Msg {
    Offer(Offer),
    Behind(bool),
    SourceClosed(Source),
    Shown(TxHash),
    TipMoved(Sender<TipDone>),
    ProofDone(ProofDone),
    Read {
        scope: ReadScope,
        reply: Sender<PoolRead>,
    },
    TakeShown {
        parent: BlockHash,
        reply: Sender<ShownAnswer>,
    },
    EvictSelected {
        parent: BlockHash,
        refused: Vec<TxHash>,
        listed: Vec<TxHash>,
        reply: Sender<EvictAnswer>,
    },
    Carried {
        bodies: Vec<Transaction>,
        reply: Sender<Offers<StoreError>>,
    },
    Flush {
        ids: Option<Vec<TxHash>>,
        reply: Sender<Option<Vec<TxHash>>>,
    },
    Stop,
}

/// A step 1 a worker finished.
#[derive(Clone, Copy)]
struct ProofDone {
    job: u64,
    /// `None`: the worker could not judge it (a view fault or a panic).
    step1: Option<Result<StatelessPass, InvalidBlock>>,
}

struct Job {
    id: u64,
    tx: Arc<Transaction>,
}

/// An offer a worker holds.
struct InFlight {
    tx: Arc<Transaction>,
    source: Source,
    carriage: Carriage,
    charge: usize,
    reply: Box<dyn OfferReply>,
}

/// What a worker's job belongs to.
enum Holder {
    Relayed(InFlight),
    Reconcile(TxHash),
    /// A body a moved tip parked, judged again with this reconcile.
    Parked(usize),
    /// One body of a [`CarriedRound`], by its place.
    Carried {
        round: u64,
        index: usize,
    },
}

/// The reconcile in progress: its proofs are with the workers.
struct ReconcileRound {
    remaining: usize,
    staged: Vec<(TxHash, Result<StatelessPass, InvalidBlock>)>,
    replies: Vec<Sender<TipDone>>,
    failed: bool,
    /// Bodies a moved tip parked, with their step 1 once it has run.
    parked: Vec<Awaiting>,
}

/// Bodies a block returned, their proofs with the workers: the chain's lane.
struct CarriedRound {
    remaining: usize,
    bodies: Vec<Awaiting>,
    reply: Sender<Offers<StoreError>>,
}

/// A handle to the owner. Every door holds one of these and nothing else.
#[derive(Clone)]
pub struct PoolHandle {
    inbox: Sender<Msg>,
}

impl PoolHandle {
    /// Offer a transaction. Its verdict goes to its reply. If the owner has
    /// stopped, the reply is told so.
    pub fn offer(&self, offer: Offer) {
        if let Err(mpsc::SendError(Msg::Offer(offer))) = self.inbox.send(Msg::Offer(offer)) {
            offer.reply.answered(Answer::Fault, None);
        }
    }

    /// The node is behind the chain it knows of, or is synchronised again
    /// (A4). While behind, relayed offers wait and are not judged.
    pub fn set_behind(&self, behind: bool) {
        let _stopped = self.inbox.send(Msg::Behind(behind));
    }

    /// `source` is gone: its waiting offers go with it (A5).
    pub fn source_closed(&self, source: Source) {
        let _stopped = self.inbox.send(Msg::SourceClosed(source));
    }

    /// The relay showed `txid`.
    pub fn shown(&self, txid: TxHash) {
        let _stopped = self.inbox.send(Msg::Shown(txid));
    }

    /// The entries in `scope`. `None` if the owner has stopped.
    #[must_use]
    pub fn read(&self, scope: ReadScope) -> Option<Receiver<PoolRead>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(Msg::Read { scope, reply }).ok()?;
        Some(wait)
    }

    /// The shown bodies, if the pool was judged at `parent`.
    #[must_use]
    pub fn take_shown(&self, parent: BlockHash) -> Option<Receiver<ShownAnswer>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(Msg::TakeShown { parent, reply }).ok()?;
        Some(wait)
    }

    /// Evict what a template refused, if the pool is still judged at
    /// `parent` and still shows everything in `listed`.
    #[must_use]
    pub fn evict_selected(
        &self,
        parent: BlockHash,
        refused: Vec<TxHash>,
        listed: Vec<TxHash>,
    ) -> Option<Receiver<EvictAnswer>> {
        let (reply, wait) = mpsc::channel();
        self.inbox
            .send(Msg::EvictSelected {
                parent,
                refused,
                listed,
                reply,
            })
            .ok()?;
        Some(wait)
    }

    /// Bodies a block returned or listed, on the chain's lane.
    #[must_use]
    pub fn carried(&self, bodies: Vec<Transaction>) -> Option<Receiver<Offers<StoreError>>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(Msg::Carried { bodies, reply }).ok()?;
        Some(wait)
    }

    /// Remove `ids`, or everything for `None`. The answer is what left, or
    /// `None` when the pool file faulted.
    #[must_use]
    pub fn flush(&self, ids: Option<Vec<TxHash>>) -> Option<Receiver<Option<Vec<TxHash>>>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(Msg::Flush { ids, reply }).ok()?;
        Some(wait)
    }

    /// The tip moved: reconcile, and answer when done. `None` if the owner
    /// has stopped.
    #[must_use]
    pub fn tip_moved(&self) -> Option<Receiver<TipDone>> {
        let (done, wait) = mpsc::channel();
        self.inbox.send(Msg::TipMoved(done)).ok()?;
        Some(wait)
    }
}

/// The running owner: stop it to get its threads back.
pub struct OwnerThread {
    handle: PoolHandle,
    thread: Option<JoinHandle<()>>,
}

impl OwnerThread {
    /// A handle for a door.
    #[must_use]
    pub fn handle(&self) -> PoolHandle {
        self.handle.clone()
    }

    /// Stop the owner and wait for it and its workers.
    pub fn stop(mut self) {
        self.join();
    }

    fn join(&mut self) {
        let _stopped = self.handle.inbox.send(Msg::Stop);
        if let Some(thread) = self.thread.take() {
            let _ended = thread.join();
        }
    }
}

impl Drop for OwnerThread {
    fn drop(&mut self) {
        self.join();
    }
}

/// Start the owner on its own thread, with its workers.
///
/// # Errors
///
/// The operating system's, if a thread could not be started.
pub fn spawn(parts: OwnerParts) -> std::io::Result<OwnerThread> {
    let (inbox, receive) = mpsc::channel();
    let (jobs, job_queue) = mpsc::channel::<Job>();
    let job_queue = Arc::new(Mutex::new(job_queue));
    let network = *parts.pool.network();
    let mut workers = Vec::with_capacity(parts.worker_count);
    for index in 0..parts.worker_count {
        let queue = Arc::clone(&job_queue);
        let done = inbox.clone();
        let store = Arc::clone(&parts.store);
        let rules = Arc::clone(&parts.rules);
        workers.push(
            thread::Builder::new()
                .name(format!("pool-proof-{index}"))
                .spawn(move || work(&queue, &done, &store, &rules, &network))?,
        );
    }
    let owner = Owner {
        pool: parts.pool,
        store: parts.store,
        rules: parts.rules,
        policy: parts.policy,
        wall: parts.wall,
        events: parts.events,
        lane: RelayedLane::new(parts.source_budget),
        capacity: parts.workers,
        jobs,
        next_job: 0,
        holders: HashMap::new(),
        chain_queue: VecDeque::new(),
        rerun: VecDeque::new(),
        reconcile: None,
        tip_waiting: Vec::new(),
        floors: None,
        kept: HashMap::new(),
        carried: HashMap::new(),
        next_round: 0,
        parked: Vec::new(),
        rows: None,
        shown_rows: None,
        behind: false,
        retired: false,
    };
    let thread = thread::Builder::new()
        .name("pool-owner".to_string())
        .spawn(move || {
            owner.run(&receive);
            for worker in workers {
                let _ended = worker.join();
            }
        })?;
    Ok(OwnerThread {
        handle: PoolHandle { inbox },
        thread: Some(thread),
    })
}

/// One proof worker: step 1 of the door, and nothing else. A worker that
/// cannot judge, a panic included, reports a fault for that transaction,
/// never a refusal.
fn work(
    queue: &Mutex<Receiver<Job>>,
    done: &Sender<Msg>,
    store: &ChainStore,
    rules: &RulesAt,
    network: &NetworkId,
) {
    loop {
        let job = {
            let queue = queue.lock().unwrap_or_else(PoisonError::into_inner);
            queue.recv()
        };
        let Ok(Job { id, tx }) = job else {
            return;
        };
        let step1 = catch_unwind(AssertUnwindSafe(|| {
            let snap = store.begin_read().ok()?;
            let view = SnapshotView::new(&snap);
            let tip = HeaderView::tip(&view).ok()?;
            let rule_set = rules(Tip::connecting_height(tip.as_ref()));
            stateless(&tx, &view, &rule_set, network, None).ok()
        }))
        .unwrap_or(None);
        drop(tx);
        if done
            .send(Msg::ProofDone(ProofDone { job: id, step1 }))
            .is_err()
        {
            return;
        }
    }
}

struct Owner {
    pool: Pool,
    store: Arc<ChainStore>,
    rules: RulesAt,
    policy: AdmissionPolicy,
    wall: Wall,
    events: EventSink,
    lane: RelayedLane<Offer>,
    capacity: Capacity,
    jobs: Sender<Job>,
    next_job: u64,
    holders: HashMap<u64, Holder>,
    /// The reconcile's proofs, waiting for a worker. The chain's lane.
    chain_queue: VecDeque<(Holder, Arc<Transaction>)>,
    /// Offers whose claim moved while a worker held them.
    rerun: VecDeque<InFlight>,
    reconcile: Option<ReconcileRound>,
    /// Asked for a reconcile while one was running: one more round answers
    /// them, at the tip it reads.
    tip_waiting: Vec<Sender<TipDone>>,
    /// The relay floors, read once per tip.
    floors: Option<(Option<Tip>, Arc<[u64]>)>,
    /// Proof results of refused broadcasts (RV-8, A3).
    kept: HashMap<TxHash, StatelessPass>,
    carried: HashMap<u64, CarriedRound>,
    next_round: u64,
    /// Bodies whose tip moved under them: the next reconcile takes them.
    parked: Vec<Arc<Transaction>>,
    /// What a read hands back, built when asked after a change.
    rows: Option<Arc<[PoolRow]>>,
    shown_rows: Option<Arc<[PoolRow]>>,
    behind: bool,
    retired: bool,
}

impl Owner {
    fn run(mut self, inbox: &Receiver<Msg>) {
        while let Ok(first) = inbox.recv() {
            let mut message = first;
            loop {
                if matches!(message, Msg::Stop) {
                    self.drain_on_stop();
                    return;
                }
                self.handle(message);
                match inbox.try_recv() {
                    Ok(next) => message = next,
                    Err(_) => break,
                }
            }
            self.serve();
        }
    }

    fn handle(&mut self, message: Msg) {
        match message {
            Msg::Offer(offer) => self.take_in(offer),
            Msg::Behind(behind) => self.behind = behind,
            Msg::SourceClosed(source) => self.drop_waiting(source),
            Msg::Shown(txid) => self.note_shown(&txid),
            Msg::TipMoved(reply) => self.tip_moved(reply),
            Msg::ProofDone(done) => self.proof_done(done),
            Msg::Read { scope, reply } => {
                let _gone = reply.send(self.read(scope));
            }
            Msg::TakeShown { parent, reply } => {
                let _gone = reply.send(self.take_shown(parent));
            }
            Msg::EvictSelected {
                parent,
                refused,
                listed,
                reply,
            } => {
                let answer = self.evict_selected(parent, &refused, &listed);
                let _gone = reply.send(answer);
            }
            Msg::Carried { bodies, reply } => self.start_carried(bodies, reply),
            Msg::Flush { ids, reply } => {
                let answer = self.flush(ids);
                let _gone = reply.send(answer);
            }
            Msg::Stop => {}
        }
    }

    /// Into the relayed lane, or ignored at the source's own bound.
    fn take_in(&mut self, offer: Offer) {
        if self.retired {
            offer.reply.answered(Answer::Fault, None);
            return;
        }
        let (source, charge) = (offer.source, offer.charge);
        if let Err(offer) = self.lane.offer(source, charge, offer) {
            offer.reply.answered(Answer::Ignored, None);
        }
    }

    fn drop_waiting(&mut self, source: Source) {
        for offer in self.lane.close(source) {
            offer.reply.answered(Answer::Dropped, None);
        }
    }

    fn note_shown(&mut self, txid: &TxHash) {
        if self.retired {
            return;
        }
        match self.pool.fluffed(txid) {
            Ok(true) => {
                self.touched();
                (self.events)(PoolEvent::ShownChanged);
            }
            Ok(false) => {}
            Err(fault) => self.retire(fault),
        }
    }

    fn retire(&mut self, fault: StoreError) {
        self.retired = true;
        (self.events)(PoolEvent::Retired(fault));
        // Nothing waiting can be judged now, and an offer told nothing
        // would wait for ever.
        while let Some((_, offer, _)) = self.lane.take_next() {
            offer.reply.answered(Answer::Fault, None);
        }
        for held in self.rerun.drain(..) {
            held.reply.answered(Answer::Fault, None);
        }
    }

    /// The pool changed: what a read hands back is built again when asked.
    fn touched(&mut self) {
        self.rows = None;
        self.shown_rows = None;
    }

    fn read(&mut self, scope: ReadScope) -> PoolRead {
        if self.retired {
            return PoolRead::Retired;
        }
        if self.rows.is_none() {
            let rows: Arc<[PoolRow]> = self
                .pool
                .held()
                .iter()
                .map(|(id, held)| PoolRow {
                    id: *id,
                    tx: Arc::clone(&held.tx),
                    weight: held.weight,
                    fee: held.fee,
                    shown: shown(&held.record),
                    key_images: held.key_images().into(),
                })
                .collect();
            self.shown_rows = Some(rows.iter().filter(|row| row.shown).cloned().collect());
            self.rows = Some(rows);
        }
        let rows = match scope {
            ReadScope::Held => &self.rows,
            ReadScope::Shown => &self.shown_rows,
        };
        PoolRead::Live(Arc::clone(rows.as_ref().expect("built above")))
    }

    fn judged_at(&self, parent: BlockHash) -> bool {
        self.pool.judged_at().is_some_and(|tip| tip.hash == parent)
    }

    fn take_shown(&self, parent: BlockHash) -> ShownAnswer {
        if self.retired {
            ShownAnswer::Retired
        } else if self.judged_at(parent) {
            ShownAnswer::Bodies(self.pool.shown_bodies())
        } else {
            ShownAnswer::OnAnotherTip
        }
    }

    fn evict_selected(
        &mut self,
        parent: BlockHash,
        refused: &[TxHash],
        listed: &[TxHash],
    ) -> EvictAnswer {
        if self.retired {
            return EvictAnswer::Retired;
        }
        if !self.judged_at(parent) {
            return EvictAnswer::OnAnotherTip;
        }
        let view = self.pool.relay_view();
        if !listed
            .iter()
            .all(|id| view.record(id).is_some_and(|record| shown(&record)))
        {
            return EvictAnswer::BodyGone;
        }
        match self.pool.evict(refused, listed) {
            Ok(evicted) => {
                if !evicted.is_empty() {
                    self.touched();
                    (self.events)(PoolEvent::Departed(
                        evicted.iter().map(|(id, _)| *id).collect(),
                    ));
                }
                EvictAnswer::Evicted(evicted)
            }
            Err(fault) => {
                self.retire(fault);
                EvictAnswer::Retired
            }
        }
    }

    fn flush(&mut self, ids: Option<Vec<TxHash>>) -> Option<Vec<TxHash>> {
        if self.retired {
            return None;
        }
        let ids = ids.unwrap_or_else(|| self.pool.held().keys().copied().collect());
        match self.pool.flush(&ids) {
            Ok(flushed) => {
                let gone: Vec<TxHash> = flushed.into_iter().map(|(id, _)| id).collect();
                if !gone.is_empty() {
                    self.touched();
                    (self.events)(PoolEvent::Departed(gone.clone()));
                }
                Some(gone)
            }
            Err(fault) => {
                self.retire(fault);
                None
            }
        }
    }

    /// Bodies a block returned or listed: their proofs go to the workers on
    /// the chain's lane, and the pool offers them when all are back.
    fn start_carried(&mut self, bodies: Vec<Transaction>, reply: Sender<Offers<StoreError>>) {
        if self.retired {
            return;
        }
        if bodies.is_empty() {
            let _gone = reply.send(Offers {
                admissions: Vec::new(),
                faults: Vec::new(),
            });
            return;
        }
        let round = self.next_round;
        self.next_round += 1;
        let bodies: Vec<_> = bodies.into_iter().map(|tx| (Arc::new(tx), None)).collect();
        for (index, (tx, _)) in bodies.iter().enumerate() {
            self.chain_queue
                .push_back((Holder::Carried { round, index }, Arc::clone(tx)));
        }
        self.carried.insert(
            round,
            CarriedRound {
                remaining: bodies.len(),
                bodies,
                reply,
            },
        );
    }

    fn carried_proof(
        &mut self,
        round: u64,
        index: usize,
        step1: Option<Result<StatelessPass, InvalidBlock>>,
    ) {
        let Some(carried) = self.carried.get_mut(&round) else {
            return;
        };
        carried.bodies[index].1 = step1;
        carried.remaining -= 1;
        if carried.remaining > 0 {
            return;
        }
        let carried = self.carried.remove(&round).expect("found above");
        let prepared: Vec<(Transaction, Result<StatelessPass, InvalidBlock>)> = carried
            .bodies
            .into_iter()
            .filter_map(|(tx, step1)| {
                // A body no worker could judge is not offered: the next
                // reconcile cannot take it either, and it is not a refusal.
                step1.map(|step1| ((*tx).clone(), step1))
            })
            .collect();
        let offers = self.offer_prepared(prepared);
        let _gone = carried.reply.send(offers);
    }

    /// Offer judged bodies to the pool. A file fault retires it, and a
    /// tip that moved under a body parks it for the next reconcile.
    fn offer_prepared(
        &mut self,
        prepared: Vec<(Transaction, Result<StatelessPass, InvalidBlock>)>,
    ) -> Offers<StoreError> {
        let bodies: HashMap<TxHash, Arc<Transaction>> = prepared
            .iter()
            .map(|(tx, _)| (tx.txid_parts().hash, Arc::new(tx.clone())))
            .collect();
        let store = Arc::clone(&self.store);
        let offered = (|| {
            let snap = store.begin_read()?;
            let view = SnapshotView::new(&snap);
            let tip = HeaderView::tip(&view)?;
            let rule_set = (self.rules)(Tip::connecting_height(tip.as_ref()));
            Ok::<_, StoreError>(self.pool.offer_prepared(
                prepared,
                (self.wall)(),
                &view,
                &rule_set,
                &self.policy,
            ))
        })();
        let offers = match offered {
            Ok(offers) => offers,
            Err(fault) => {
                self.retire(fault);
                return Offers {
                    admissions: Vec::new(),
                    faults: Vec::new(),
                };
            }
        };
        self.touched();
        let mut left = Vec::new();
        let mut shown_changed = false;
        for (_, admission) in &offers.admissions {
            match admission {
                Admission::Admitted { evicted } => {
                    left.extend(evicted.iter().copied());
                    shown_changed = true;
                }
                Admission::Duplicate(Duplicate::InPool) => shown_changed = true,
                _ => {}
            }
        }
        if !left.is_empty() {
            (self.events)(PoolEvent::Departed(left));
        }
        if shown_changed {
            (self.events)(PoolEvent::ShownChanged);
        }
        let mut kept = Vec::new();
        let mut file = None;
        for (txid, fault) in offers.faults {
            match fault {
                PoolFault::TipMoved { .. } => {
                    if let Some(body) = bodies.get(&txid) {
                        self.parked.push(Arc::clone(body));
                    }
                }
                PoolFault::Store(store) => file = file.or(Some(store)),
                chain @ PoolFault::Chain(_) => kept.push((txid, chain)),
            }
        }
        if let Some(fault) = file {
            self.retire(fault);
        }
        Offers {
            admissions: offers.admissions,
            faults: kept,
        }
    }

    /// Give free workers their next job: the chain's first.
    fn serve(&mut self) {
        while self.capacity.can_take(WorkClass::Chain) {
            let Some((holder, tx)) = self.chain_queue.pop_front() else {
                break;
            };
            self.capacity.take(WorkClass::Chain);
            self.dispatch(holder, tx);
        }
        if self.behind || self.retired {
            return;
        }
        while self.capacity.can_take(WorkClass::Relayed) {
            if let Some(again) = self.rerun.pop_front() {
                self.capacity.take(WorkClass::Relayed);
                let tx = Arc::clone(&again.tx);
                self.dispatch(Holder::Relayed(again), tx);
                continue;
            }
            let Some((source, offer, charge)) = self.lane.take_next() else {
                break;
            };
            self.take_offer(source, offer, charge);
        }
    }

    fn dispatch(&mut self, holder: Holder, tx: Arc<Transaction>) {
        let id = self.next_job;
        self.next_job += 1;
        self.holders.insert(id, holder);
        // The workers end only after the owner drops this sender.
        let _sent = self.jobs.send(Job { id, tx });
    }

    /// The floors at `tip`, read once per tip.
    fn floors_at(&mut self, view: &SnapshotView<'_>, tip: Option<Tip>) -> Option<Arc<[u64]>> {
        if let Some((at, floors)) = &self.floors {
            if *at == tip {
                return Some(Arc::clone(floors));
            }
        }
        let connecting = Tip::connecting_height(tip.as_ref());
        let AtHeight::Recorded(floors) = relay_floor_window(view, connecting).ok()? else {
            return None;
        };
        let floors: Arc<[u64]> = floors.into();
        self.floors = Some((tip, Arc::clone(&floors)));
        Some(floors)
    }

    /// Steps 1 to 5 for an offer whose turn it is.
    fn take_offer(&mut self, source: Source, mut offer: Offer, charge: usize) {
        let store = Arc::clone(&self.store);
        let Ok(snap) = store.begin_read() else {
            self.lane.finished(source, charge);
            offer.reply.answered(Answer::Fault, None);
            return;
        };
        let view = SnapshotView::new(&snap);
        let Ok(tip) = HeaderView::tip(&view) else {
            self.lane.finished(source, charge);
            offer.reply.answered(Answer::Fault, None);
            return;
        };
        let rule_set = (self.rules)(Tip::connecting_height(tip.as_ref()));
        offer.reply.first_reading(&Reading {
            pool: self.pool.relay_view(),
            view: &view,
            rule_set: &rule_set,
        });
        let txid = offer.tx.txid_parts().hash;
        let Ok(duplicate) = self.pool.duplicate(&txid, &view) else {
            self.lane.finished(source, charge);
            offer.reply.answered(Answer::Fault, None);
            return;
        };
        let may_know = match duplicate {
            Some(Duplicate::OnChain) => true,
            Some(Duplicate::InPool) => {
                source == Source::Operator
                    || self
                        .pool
                        .relay_view()
                        .record(&txid)
                        .is_some_and(|record| shown(&record))
            }
            None => false,
        };
        if let (true, Some(duplicate)) = (may_know, duplicate) {
            self.lane.finished(source, charge);
            let reading = Reading {
                pool: self.pool.relay_view(),
                view: &view,
                rule_set: &rule_set,
            };
            offer.reply.answered(
                Answer::Settled(Admission::Duplicate(duplicate)),
                Some(&reading),
            );
            return;
        }
        let Some(floors) = self.floors_at(&view, tip) else {
            self.lane.finished(source, charge);
            offer.reply.answered(Answer::Fault, None);
            return;
        };
        if let Err(refused) = policy_form(&offer.tx, &self.policy, &floors) {
            self.lane.finished(source, charge);
            let reading = Reading {
                pool: self.pool.relay_view(),
                view: &view,
                rule_set: &rule_set,
            };
            offer.reply.answered(
                Answer::Settled(Admission::Refused(Judged::Policy(refused))),
                Some(&reading),
            );
            return;
        }
        drop(snap);
        let Offer {
            tx,
            source,
            carriage,
            charge,
            reply,
        } = offer;
        let held = InFlight {
            tx: Arc::new(tx),
            source,
            carriage,
            charge,
            reply,
        };
        // A resent broadcast whose proofs already passed is judged again
        // against the state as it is now, without paying for them (RV-8).
        // A stem never takes this path (A3), and neither does the RPC.
        if matches!(source, Source::Peer(_)) && carriage == Carriage::Broadcast {
            if let Some(pass) = self.kept.get(&txid).copied() {
                self.apply(held, Some(Ok(pass)));
                return;
            }
        }
        self.capacity.take(WorkClass::Relayed);
        let tx = Arc::clone(&held.tx);
        self.dispatch(Holder::Relayed(held), tx);
    }

    fn proof_done(&mut self, done: ProofDone) {
        let Some(holder) = self.holders.remove(&done.job) else {
            return;
        };
        match holder {
            Holder::Relayed(held) => {
                self.capacity.free(WorkClass::Relayed);
                self.apply(held, done.step1);
            }
            Holder::Reconcile(txid) => {
                self.capacity.free(WorkClass::Chain);
                self.reconcile_proof(Some(txid), None, done.step1);
            }
            Holder::Parked(index) => {
                self.capacity.free(WorkClass::Chain);
                self.reconcile_proof(None, Some(index), done.step1);
            }
            Holder::Carried { round, index } => {
                self.capacity.free(WorkClass::Chain);
                self.carried_proof(round, index, done.step1);
            }
        }
    }

    /// Step 6: read again and apply.
    fn apply(&mut self, held: InFlight, step1: Option<Result<StatelessPass, InvalidBlock>>) {
        let InFlight {
            tx,
            source,
            carriage,
            charge,
            reply,
        } = held;
        let Some(step1) = step1 else {
            self.lane.finished(source, charge);
            reply.answered(Answer::Fault, None);
            return;
        };
        let store = Arc::clone(&self.store);
        let Ok(snap) = store.begin_read() else {
            self.lane.finished(source, charge);
            reply.answered(Answer::Fault, None);
            return;
        };
        let view = SnapshotView::new(&snap);
        let Ok(tip) = HeaderView::tip(&view) else {
            self.lane.finished(source, charge);
            reply.answered(Answer::Fault, None);
            return;
        };
        let connecting = Tip::connecting_height(tip.as_ref());
        let rule_set = (self.rules)(connecting);
        if let Ok(pass) = &step1 {
            let Ok(claims) = ReferenceClaims::for_transaction(&view, connecting, &tx) else {
                self.lane.finished(source, charge);
                reply.answered(Answer::Fault, None);
                return;
            };
            if !pass.holds_under(&tx, &rule_set, self.pool.network(), &claims) {
                // The owner never runs a proof: the claim moved, so it goes
                // back to a worker.
                self.kept.remove(&tx.txid_parts().hash);
                self.rerun.push_back(InFlight {
                    tx,
                    source,
                    carriage,
                    charge,
                    reply,
                });
                return;
            }
        }
        let txid = tx.txid_parts().hash;
        let kept_candidate = step1.ok();
        let body = Arc::try_unwrap(tx).unwrap_or_else(|shared| (*shared).clone());
        let admitted = self.pool.admit_from(
            body,
            Step1::Prepared(step1),
            Arrival::Relayed,
            (self.wall)(),
            &view,
            &rule_set,
            &self.policy,
        );
        self.lane.finished(source, charge);
        let admission = match admitted {
            Ok(admission) => admission,
            Err(PoolFault::Store(fault)) => {
                reply.answered(Answer::Fault, None);
                self.retire(fault);
                return;
            }
            Err(PoolFault::Chain(_) | PoolFault::TipMoved { .. }) => {
                reply.answered(Answer::Fault, None);
                return;
            }
        };
        match &admission {
            Admission::Admitted { evicted } => {
                self.touched();
                self.kept.remove(&txid);
                (self.events)(PoolEvent::Admitted {
                    txid,
                    source,
                    carriage,
                });
                if !evicted.is_empty() {
                    (self.events)(PoolEvent::Departed(evicted.clone()));
                }
            }
            Admission::Refused(Judged::Stateless(_)) => {
                if matches!(source, Source::Peer(_)) {
                    // The relay closes the session on this verdict; its
                    // other offers go now (A5).
                    for offer in self.lane.close(source) {
                        offer.reply.answered(Answer::Dropped, None);
                    }
                }
            }
            Admission::Refused(_) | Admission::PoolFull => {
                if matches!(source, Source::Peer(_))
                    && carriage == Carriage::Broadcast
                    && self.kept.len() < KEPT_PROOF_RESULTS_MAX
                {
                    if let Some(pass) = kept_candidate {
                        self.kept.insert(txid, pass);
                    }
                }
            }
            Admission::Duplicate(_) => {}
        }
        let reading = Reading {
            pool: self.pool.relay_view(),
            view: &view,
            rule_set: &rule_set,
        };
        reply.answered(Answer::Settled(admission), Some(&reading));
    }

    /// The tip moved: kept proof results go, and one reconcile round runs.
    fn tip_moved(&mut self, reply: Sender<TipDone>) {
        self.kept.clear();
        if self.reconcile.is_some() {
            self.tip_waiting.push(reply);
            return;
        }
        self.start_reconcile(vec![reply]);
    }

    fn start_reconcile(&mut self, replies: Vec<Sender<TipDone>>) {
        if self.retired {
            return;
        }
        let store = Arc::clone(&self.store);
        let needing = (|| {
            let snap = store.begin_read()?;
            let view = SnapshotView::new(&snap);
            let tip = HeaderView::tip(&view)?;
            let rule_set = (self.rules)(Tip::connecting_height(tip.as_ref()));
            self.pool.needing_step1(&view, &rule_set)
        })();
        let needing = match needing {
            Ok(needing) => needing,
            Err(fault) => {
                let mut replies = replies.into_iter();
                if let Some(first) = replies.next() {
                    let _gone = first.send(Err(PoolFault::Store(fault)));
                }
                return;
            }
        };
        let parked: Vec<Awaiting> = std::mem::take(&mut self.parked)
            .into_iter()
            .map(|tx| (tx, None))
            .collect();
        if needing.is_empty() && parked.is_empty() {
            self.finish_reconcile(Vec::new(), Vec::new(), replies);
            return;
        }
        for (index, (tx, _)) in parked.iter().enumerate() {
            self.chain_queue
                .push_back((Holder::Parked(index), Arc::clone(tx)));
        }
        self.reconcile = Some(ReconcileRound {
            remaining: needing.len() + parked.len(),
            staged: Vec::with_capacity(needing.len()),
            replies,
            failed: false,
            parked,
        });
        for (txid, tx) in needing {
            self.chain_queue.push_back((Holder::Reconcile(txid), tx));
        }
    }

    fn reconcile_proof(
        &mut self,
        txid: Option<TxHash>,
        parked: Option<usize>,
        step1: Option<Result<StatelessPass, InvalidBlock>>,
    ) {
        let Some(round) = &mut self.reconcile else {
            return;
        };
        round.remaining -= 1;
        match (txid, parked, step1) {
            (Some(txid), _, Some(step1)) => round.staged.push((txid, step1)),
            (_, Some(index), Some(step1)) => round.parked[index].1 = Some(step1),
            _ => round.failed = true,
        }
        if round.remaining > 0 {
            return;
        }
        let round = self.reconcile.take().expect("checked above");
        if round.failed {
            // An entry the workers could not judge stays unjudged, and the
            // pool's judged-at tip does not move, so no template reads it as
            // judged here. The next tip asks again.
            self.parked
                .extend(round.parked.into_iter().map(|(tx, _)| tx));
            for reply in round.replies {
                let _gone = reply.send(Ok(Reconciled::default()));
            }
        } else {
            let parked = round
                .parked
                .into_iter()
                .filter_map(|(tx, step1)| step1.map(|step1| ((*tx).clone(), step1)))
                .collect();
            self.finish_reconcile(round.staged, parked, round.replies);
        }
        let waiting = std::mem::take(&mut self.tip_waiting);
        if !waiting.is_empty() {
            self.start_reconcile(waiting);
        }
    }

    fn finish_reconcile(
        &mut self,
        staged: Vec<(TxHash, Result<StatelessPass, InvalidBlock>)>,
        parked: Vec<(Transaction, Result<StatelessPass, InvalidBlock>)>,
        replies: Vec<Sender<TipDone>>,
    ) {
        for (txid, step1) in staged {
            self.pool.stage_step1(txid, step1);
        }
        if !parked.is_empty() {
            let _offered = self.offer_prepared(parked);
            if self.retired {
                return;
            }
        }
        let store = Arc::clone(&self.store);
        let done: TipDone = (|| {
            let snap = store.begin_read().map_err(PoolFault::Store)?;
            let view = SnapshotView::new(&snap);
            let tip = HeaderView::tip(&view).map_err(PoolFault::Store)?;
            let rule_set = (self.rules)(Tip::connecting_height(tip.as_ref()));
            self.pool.reconcile(&view, &rule_set, &self.policy)
        })();
        self.touched();
        match done {
            Ok(reconciled) => {
                let left: Vec<TxHash> = reconciled.removed.iter().map(|(id, _)| *id).collect();
                if !left.is_empty() {
                    (self.events)(PoolEvent::Departed(left));
                }
                for reply in replies {
                    let _gone = reply.send(Ok(reconciled.clone()));
                }
            }
            // A retired pool's waiters are told by their channel closing.
            Err(PoolFault::Store(fault)) => self.retire(fault),
            Err(other) => {
                if let Some(first) = replies.into_iter().next() {
                    let _gone = first.send(Err(other));
                }
            }
        }
    }

    /// Stopping: everything still waiting is told so.
    fn drain_on_stop(&mut self) {
        while let Some((_, offer, _)) = self.lane.take_next() {
            offer.reply.answered(Answer::Fault, None);
        }
        for held in self.rerun.drain(..) {
            held.reply.answered(Answer::Fault, None);
        }
        for (_, holder) in self.holders.drain() {
            if let Holder::Relayed(held) = holder {
                held.reply.answered(Answer::Fault, None);
            }
        }
    }
}
