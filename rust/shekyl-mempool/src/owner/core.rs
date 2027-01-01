// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's thread.
//!
//! One thread holds the [`Pool`] and never runs a proof (RV-3: it is the
//! one thread every door waits on). Workers run step 1 and hand the result
//! back as a message. The chain's lane is served first, and the node's own
//! inbox is read before the outside one, so the chain's messages are not
//! queued behind offers either (RV-4). While the node is behind, relayed
//! offers wait (A4).
//!
//! A caller's offer is judged at once when a proof worker is free for it
//! and the node is current. Otherwise it waits its turn as any offer does,
//! and the owner tells it so as it goes idle ([`OfferReply::queued`]): the
//! call answers queued, holds nothing while it waits, and the verdict
//! comes when the turn does. So a session is held only while its offer is
//! being judged, never while the node catches up or the workers are busy.
//! A caller's offer that waits past its reference block's window ends there
//! ([`Answer::AgedOut`]).
//!
//! The owner ends when its handle stops it, through the node's inbox, after
//! the node's messages sent before. It returns, and what it holds drops: an
//! offer still owed an answer is answered as a fault as it drops, the ones
//! left in the outside inbox too ([`super::doors`]).
//!
//! A panic anywhere here, in a proof, a reply or the event sink, ends the
//! process: the daemon is built with `panic = "abort"`, so nothing here
//! tries to catch one.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
#[cfg(feature = "owner-test-seams")]
use std::sync::PoisonError;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crossbeam_channel::{never, select_biased, Receiver, RecvError, TryRecvError};
use shekyl_chain_rules::{AdmissionPolicy, RuleSet, Tip};
use shekyl_chain_store::store::{ChainStore, SnapshotView, StoreError};
use shekyl_processor_budget::Budget;
use shekyl_types::{BlockHash, SyncPosition, SyncStance, TxHash};
use shekyl_wire::Transaction;

use super::batch::{Holder, ProofBatch};
use super::doors::{
    DoorMaker, NodeDoor, NodeMsg, Offer, OperatorDoor, OutsideDoor, OutsideMsg, ReadAsk,
};
use super::lanes::{Capacity, RelayedLane, Source, SourceBound, WorkClass};
use super::proof::{Job, Judge, ProofDone, Worker};
#[cfg(doc)]
use super::reading::OfferReply;
use super::reading::{
    Answer, CarriedAnswer, EventSink, EvictAnswer, PoolEvent, PoolRead, PoolRow, RulesAt,
    ShownAnswer, TipDone, Wall,
};
use super::relayed::InFlight;
use crate::departure::Departure;
use crate::door::{stateless, AtTip, DoorFault};
use crate::pool::{Pool, ReadScope};
use crate::relay::shown;

/// How many messages the owner handles before it hands out proof work
/// again. **Provisional:** a bound so a busy inbox cannot keep the workers
/// idle, not a measured figure (build brief §10).
const MESSAGES_PER_SERVE: usize = 64;

/// How many relayed offers the owner takes in one pass before it reads its
/// inbox again. An offer answered before the proofs (a duplicate the caller
/// may know, a form or a fee refusal) holds no worker, so the workers alone
/// would not end the pass, and the chain's messages would wait behind every
/// offer the lane holds, each one's form check run on this thread (§5g).
///
/// Sized on the floor device (`BA-T48`, 2026-12-05,
/// `docs/benchmarks/pool_owner_form_step_pi4_20261205.md`): a pass of such
/// answers costs no more than one relayed proof, the wait the chain already
/// takes. One proof step took 174.4 ms there and the worst form check
/// 22.45 ms (a spend at the output cap), so seven.
pub const OFFERS_PER_SERVE: usize = 7;

/// The owner's two inboxes ([`super::doors`]). The node's own is read
/// before the outside one, message by message: a message from the node
/// waits behind at most the one outside message being handled when it
/// arrived, never behind the outside messages queued ahead of it.
pub(super) struct Inboxes {
    /// The node's door and the proof workers.
    node: Receiver<NodeMsg>,
    /// Every outside door and the operator's. Once no outside sender is
    /// left it is replaced by a receiver that never yields, and only the
    /// node's is read.
    outside: Receiver<OutsideMsg>,
}

/// One message, from the inbox it came through.
// CLIPPY: `large_enum_variant` is a false positive here. An `Inbound` is
// one message on its way from an inbox to its handler, never stored or
// queued; the channels' slots are sized by `NodeMsg` and `OutsideMsg`
// themselves. Boxing it would allocate for every message to save nothing.
#[allow(clippy::large_enum_variant)]
pub(super) enum Inbound {
    Node(NodeMsg),
    Outside(OutsideMsg),
}

/// The node's inbox can no longer be sent to: no node door, no proof
/// worker and no handle is left, so nothing can stop the owner or give it
/// chain work again.
pub(super) struct Closed;

impl Inboxes {
    pub(super) fn new(node: Receiver<NodeMsg>, outside: Receiver<OutsideMsg>) -> Self {
        Self { node, outside }
    }

    /// The next message without waiting, the node's first; `None` when
    /// both are empty.
    pub(super) fn poll(&mut self) -> Result<Option<Inbound>, Closed> {
        match self.node.try_recv() {
            Ok(message) => return Ok(Some(Inbound::Node(message))),
            Err(TryRecvError::Disconnected) => return Err(Closed),
            Err(TryRecvError::Empty) => {}
        }
        match self.outside.try_recv() {
            Ok(message) => Ok(Some(Inbound::Outside(message))),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => {
                self.outside_closed();
                Ok(None)
            }
        }
    }

    /// Wait for the next message, the node's first when both have one.
    pub(super) fn wait(&mut self) -> Result<Inbound, Closed> {
        loop {
            select_biased! {
                recv(self.node) -> message => {
                    return message.map(Inbound::Node).map_err(|RecvError| Closed);
                }
                recv(self.outside) -> message => {
                    if let Ok(message) = message {
                        return Ok(Inbound::Outside(message));
                    }
                }
            }
            // Only a closed outside side gets here: read the node's alone.
            self.outside_closed();
        }
    }

    /// No outside sender is left: the outside side is read no more, and the
    /// owner goes on serving the node.
    fn outside_closed(&mut self) {
        self.outside = never();
    }
}

/// What handling a message left the owner to do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arrived {
    /// Serve the workers and wait for more.
    Handled,
    /// The owner ends: told to stop, or its node's inbox closed.
    End,
}

/// What a relayed pass left the owner to do. This is the only signal `run`
/// uses to choose a blocking read or a poll: the pass that stopped is the
/// one that knows why.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Served {
    /// Wait for a message. The lane is idle, the node is behind, or every
    /// relayed slot is busy.
    Wait,
    /// The pass stopped at [`OFFERS_PER_SERVE`] and a worker can still take
    /// relayed work. Read the inbox, then serve again.
    Capped,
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
    /// What one source may hold: one message's worth, in bytes.
    pub source_budget: usize,
    /// The proof workers. At least two. The owner starts
    /// [`Capacity::workers`] threads, so the scheduler and the threads
    /// cannot disagree. [`Capacity::for_budget`] in production.
    pub workers: Capacity,
    /// The processor budget each proof takes its permit from: the node's
    /// one budget (`OWNERSHIP_ROUND.md` `OW-R7`).
    pub budget: Budget,
}

pub(super) struct Owner {
    pub(super) pool: Pool,
    pub(super) store: Arc<ChainStore>,
    pub(super) rules: RulesAt,
    pub(super) policy: AdmissionPolicy,
    pub(super) wall: Wall,
    pub(super) events: EventSink,
    pub(super) lane: RelayedLane<Offer>,
    pub(super) capacity: Capacity,
    pub(super) jobs: Sender<Job>,
    pub(super) next_job: u64,
    pub(super) holders: HashMap<u64, Holder>,
    pub(super) chain_queue: VecDeque<(Holder, Arc<Transaction>)>,
    pub(super) rerun: VecDeque<InFlight>,
    pub(super) reconcile: Option<ProofBatch<Vec<Sender<TipDone>>>>,
    pub(super) tip_waiting: Vec<Sender<TipDone>>,
    /// What the door reads that depends on the tip alone, read once per
    /// tip (`RV-Q2`): every judgement at that tip is handed it.
    pub(super) at_tip: Option<Arc<AtTip>>,
    /// Proof results of refused broadcasts (RV-8, A3).
    pub(super) kept: HashMap<TxHash, shekyl_chain_rules::StatelessPass>,
    pub(super) carried: HashMap<u64, ProofBatch<futures_channel::oneshot::Sender<CarriedAnswer>>>,
    pub(super) next_round: u64,
    /// Bodies the next reconcile takes.
    pub(super) parked: Vec<Arc<Transaction>>,
    /// What a read hands back, built when asked after a change.
    pub(super) rows: Option<Arc<[PoolRow]>>,
    pub(super) shown_rows: Option<Arc<[PoolRow]>>,
    /// Where the node stands, as its door last said. A pool no node has
    /// told yet judges: one opened without a node (the forge, the tests)
    /// is never behind.
    pub(super) position: SyncPosition,
    /// The callers whose offers arrived since the owner last went idle:
    /// what of theirs is still waiting then is told it waits.
    pub(super) arrived_callers: HashSet<Source>,
    /// The tip moved since every caller's waiting offers were last asked
    /// whether their reference block has aged out.
    pub(super) ages_moved: bool,
}

impl Owner {
    /// An owner over `parts`, its proofs sent to `jobs`, with nothing
    /// waiting.
    fn new(parts: OwnerParts, jobs: Sender<Job>) -> Self {
        Self {
            pool: parts.pool,
            store: parts.store,
            rules: parts.rules,
            policy: parts.policy,
            wall: parts.wall,
            events: parts.events,
            lane: RelayedLane::new(),
            capacity: parts.workers,
            jobs,
            next_job: 0,
            holders: HashMap::new(),
            chain_queue: VecDeque::new(),
            rerun: VecDeque::new(),
            reconcile: None,
            tip_waiting: Vec::new(),
            at_tip: None,
            kept: HashMap::new(),
            carried: HashMap::new(),
            next_round: 0,
            parked: Vec::new(),
            rows: None,
            shown_rows: None,
            position: SyncPosition::Synced,
            arrived_callers: HashSet::new(),
            ages_moved: false,
        }
    }

    /// The tip's facts for a judgement on `view`, whose tip is `tip` under
    /// `rule_set`: the ones already read when the tip has not moved, else
    /// read now and kept until it does.
    ///
    /// # Errors
    ///
    /// The door's: the view's fault, or a relay-floor window above the tip.
    pub(super) fn at_tip(
        &mut self,
        view: &SnapshotView<'_>,
        tip: Option<Tip>,
        rule_set: &RuleSet,
    ) -> Result<Arc<AtTip>, DoorFault<StoreError>> {
        if let Some(at) = self.at_tip.as_ref().filter(|at| at.tip() == tip) {
            return Ok(Arc::clone(at));
        }
        let at = Arc::new(AtTip::read(view, *rule_set)?);
        self.at_tip = Some(Arc::clone(&at));
        Ok(at)
    }

    /// Handle what has arrived, at most [`MESSAGES_PER_SERVE`] at a time,
    /// then hand out proof work. A pass that returns [`Served::Capped`]
    /// does not wait: the owner reads what has arrived and serves again.
    /// It returns when told to stop, or when the node's inbox is closed.
    fn run(mut self, mut inboxes: Inboxes) {
        let mut served = Served::Wait;
        loop {
            let arrived = match served {
                Served::Wait => inboxes.wait().map(Some),
                Served::Capped => inboxes.poll(),
            };
            let Ok(arrived) = arrived else {
                return;
            };
            if let Some(first) = arrived {
                if self.handle_arrived(first, &mut inboxes) == Arrived::End {
                    return;
                }
            }
            served = self.serve();
        }
    }

    /// Handle `first`, then what else has arrived, the node's first each
    /// time, at most [`MESSAGES_PER_SERVE`] in all. [`Arrived::End`] as soon
    /// as the owner is told to stop or finds its node's inbox closed: no
    /// pass is served after either.
    fn handle_arrived(&mut self, first: Inbound, inboxes: &mut Inboxes) -> Arrived {
        let mut next = Some(first);
        let mut handled = 0;
        while let Some(message) = next.take() {
            let arrived = match message {
                Inbound::Node(message) => self.handle_node(message),
                Inbound::Outside(message) => {
                    self.handle_outside(message);
                    Arrived::Handled
                }
            };
            if arrived == Arrived::End {
                return Arrived::End;
            }
            handled += 1;
            if handled < MESSAGES_PER_SERVE {
                match inboxes.poll() {
                    Ok(more) => next = more,
                    Err(Closed) => return Arrived::End,
                }
            }
        }
        Arrived::Handled
    }

    fn handle_node(&mut self, message: NodeMsg) -> Arrived {
        match message {
            NodeMsg::Position(position) => self.position = position,
            NodeMsg::Shown(txid) => self.note_shown(&txid),
            NodeMsg::Committed(change) => self.pool.note_committed(change),
            NodeMsg::TipMoved(reply) => self.tip_moved(reply),
            NodeMsg::ProofDone(done) => self.proof_done(done),
            NodeMsg::Read(ask) => self.answer_read(ask),
            NodeMsg::TakeShown { parent, reply } => {
                let _gone = reply.send(self.take_shown(parent));
            }
            NodeMsg::EvictSelected {
                parent,
                refused,
                listed,
                reply,
            } => {
                let _gone = reply.send(self.evict_selected(parent, &refused, &listed));
            }
            NodeMsg::Carried { bodies, reply } => self.start_carried(bodies, reply),
            #[cfg(feature = "owner-test-seams")]
            NodeMsg::Plant { tx, record, reply } => {
                let id = self.pool.plant(tx, record);
                self.touched();
                let _gone = reply.send(id);
            }
            NodeMsg::Stop => return Arrived::End,
        }
        Arrived::Handled
    }

    fn handle_outside(&mut self, message: OutsideMsg) {
        match message {
            OutsideMsg::Offer(offer) => {
                if offer.source.answers_queued() {
                    self.arrived_callers.insert(offer.source);
                }
                self.lane.offer(offer.source, *offer);
            }
            OutsideMsg::SourceClosed(source) => self.drop_waiting(source),
            OutsideMsg::Read { latch, ask } => {
                let read = self.read(ask.scope);
                // The owner is done with the read: the door may read again
                // by the time its answer arrives.
                drop(latch);
                ask.answered(read);
            }
            OutsideMsg::Flush { ids, reply } => {
                let _gone = reply.send(self.flush(ids));
            }
        }
    }

    fn answer_read(&mut self, ask: ReadAsk) {
        let read = self.read(ask.scope);
        ask.answered(read);
    }

    /// `source` is gone, or refused as malformed: every offer of its that
    /// waits is dropped (A5), in the lane or to be proved again. One a
    /// worker holds finishes on its own.
    pub(super) fn drop_waiting(&mut self, source: Source) {
        for offer in self.lane.close(source) {
            offer.reply.answered(Answer::Dropped, None);
        }
        let (gone, kept): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut self.rerun)
            .into_iter()
            .partition(|again| again.source == source);
        self.rerun = kept;
        for again in gone {
            again.reply.answered(Answer::Dropped, None);
        }
    }

    fn note_shown(&mut self, txid: &TxHash) {
        if self.pool.fluffed(txid) {
            self.touched();
            (self.events)(PoolEvent::ShownChanged);
        }
    }

    /// The pool changed: what a read hands back is built again when asked.
    pub(super) fn touched(&mut self) {
        self.rows = None;
        self.shown_rows = None;
    }

    fn read(&mut self, scope: ReadScope) -> PoolRead {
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
        Arc::clone(rows.as_ref().expect("built above"))
    }

    fn judged_at(&self, parent: BlockHash) -> bool {
        self.pool.judged_at().is_some_and(|tip| tip.hash == parent)
    }

    fn take_shown(&self, parent: BlockHash) -> ShownAnswer {
        if self.judged_at(parent) {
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
        let evicted = self.pool.evict(refused, listed);
        if !evicted.is_empty() {
            self.touched();
            (self.events)(PoolEvent::Departed(
                evicted
                    .iter()
                    .map(|(id, why)| (*id, Departure::of_evicted(*why)))
                    .collect(),
            ));
        }
        EvictAnswer::Evicted(evicted)
    }

    fn flush(&mut self, ids: Option<Vec<TxHash>>) -> Vec<TxHash> {
        let ids = ids.unwrap_or_else(|| self.pool.held().keys().copied().collect());
        let gone = self.pool.flush(&ids);
        if !gone.is_empty() {
            self.touched();
            (self.events)(PoolEvent::Departed(
                gone.iter()
                    .map(|(id, why)| (*id, Departure::of_evicted(*why)))
                    .collect(),
            ));
        }
        gone.into_iter().map(|(id, _)| id).collect()
    }

    /// Give free workers their next job ([`Self::serve_pass`]). A pass
    /// that leaves the owner to wait ends the callers' offers that aged out
    /// ([`Self::end_aged_offers`]), and tells the ones still waiting that
    /// they wait ([`Self::tell_callers_queued`]).
    fn serve(&mut self) -> Served {
        let served = self.serve_pass();
        if served == Served::Wait {
            self.end_aged_offers();
            self.tell_callers_queued();
        }
        served
    }

    /// The owner is about to wait, and what a caller offered is still
    /// waiting: in the lane, or to be proved again because its claim moved.
    /// Each is told it waits, once, so its call answers queued. Only a
    /// pass that ends in a wait tells: a pass the cap ended serves again
    /// after reading the inbox, without waiting, and whatever a worker can
    /// still take is taken then.
    ///
    /// Asked here, not when the offer arrives: the chain's work, or a
    /// rerun, can take the worker that was free then before the offer's
    /// turn comes, and a block can put the node behind. The wait is the
    /// one moment the owner knows the offer is not being judged.
    fn tell_callers_queued(&mut self) {
        for source in self.arrived_callers.drain() {
            for offer in self.lane.waiting_mut(source) {
                offer.reply.queued();
            }
        }
        for again in &mut self.rerun {
            if again.source.answers_queued() {
                again.reply.queued();
            }
        }
    }

    /// Give free workers their next job: the chain's first, then at most
    /// [`OFFERS_PER_SERVE`] relayed offers.
    ///
    /// A rerun takes a worker and does not count toward that cap. It is a
    /// dispatch; the cap bounds the form checks an early answer runs on
    /// this thread, which hold no worker.
    fn serve_pass(&mut self) -> Served {
        while self.capacity.can_take(WorkClass::Chain) {
            let Some((holder, tx)) = self.chain_queue.pop_front() else {
                break;
            };
            self.capacity.take(WorkClass::Chain);
            self.dispatch(holder, tx);
        }
        // `Arriving` judges, as `Synced` does. `Following` parks: the fill
        // has not reached the chain the proofs would be judged on.
        match self.position.stance() {
            SyncStance::Unsynchronised => return Served::Wait,
            SyncStance::Synchronised => {}
        }
        let mut taken = 0;
        while taken < OFFERS_PER_SERVE && self.capacity.can_take(WorkClass::Relayed) {
            if let Some(again) = self.rerun.pop_front() {
                self.capacity.take(WorkClass::Relayed);
                let tx = Arc::clone(&again.tx);
                self.dispatch(Holder::Relayed(again), tx);
                continue;
            }
            let Some((_source, offer)) = self.lane.take_next() else {
                break;
            };
            self.take_offer(offer.source, offer);
            taken += 1;
        }
        // The cap ended the pass, and a worker can still take what is left.
        if taken == OFFERS_PER_SERVE
            && self.capacity.can_take(WorkClass::Relayed)
            && (self.lane.has_waiting() || !self.rerun.is_empty())
        {
            Served::Capped
        } else {
            Served::Wait
        }
    }

    pub(super) fn dispatch(&mut self, holder: Holder, tx: Arc<Transaction>) {
        let id = self.next_job;
        self.next_job += 1;
        let lane = match holder {
            Holder::Relayed(_) => WorkClass::Relayed,
            Holder::Reconcile(_) | Holder::Carried { .. } => WorkClass::Chain,
        };
        self.holders.insert(id, holder);
        // The workers end only after the owner drops this sender.
        let _sent = self.jobs.send(Job { id, tx, lane });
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
            Holder::Reconcile(slot) => {
                self.capacity.free(WorkClass::Chain);
                self.on_reconcile_proof(slot, done.step1);
            }
            Holder::Carried { round, slot } => {
                self.capacity.free(WorkClass::Chain);
                self.on_carried_proof(round, slot, done.step1);
            }
        }
    }
}

/// The running owner. Only the node's wiring holds it.
pub struct OwnerThread {
    doors: DoorMaker,
    thread: Option<JoinHandle<()>>,
}

impl OwnerThread {
    /// What makes the doors.
    #[must_use]
    pub fn doors(&self) -> DoorMaker {
        self.doors.clone()
    }

    /// A door for `who` ([`DoorMaker::outside`]).
    #[must_use]
    pub fn outside(&self, who: super::lanes::Outside) -> OutsideDoor {
        self.doors.outside(who)
    }

    /// The operator's door ([`DoorMaker::operator`]).
    #[must_use]
    pub fn operator(&self) -> OperatorDoor {
        self.doors.operator()
    }

    /// The node's own door ([`DoorMaker::node`]).
    #[must_use]
    pub fn node(&self) -> NodeDoor {
        self.doors.node()
    }

    /// Stop the owner and wait for it and its workers.
    pub fn stop(mut self) {
        self.join();
    }

    fn join(&mut self) {
        let _stopped = self.doors.node.send(NodeMsg::Stop);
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

/// Step 1 as the door runs it.
fn door_judge() -> Judge {
    Arc::new(|tx, view, rule_set, network| {
        stateless(tx, view, rule_set, network, None).map_err(|_| ())
    })
}

/// Start the owner on its own thread, with its workers.
///
/// # Errors
///
/// The operating system's, if a thread could not be started.
pub fn spawn(parts: OwnerParts) -> std::io::Result<OwnerThread> {
    spawn_judged(parts, &door_judge())
}

/// What a test sees of the owner's step-1 runs, and how it holds them.
/// Test builds only (`owner-test-seams`).
#[cfg(feature = "owner-test-seams")]
#[derive(Clone)]
pub struct ProofProbe {
    runs: Arc<std::sync::atomic::AtomicU64>,
    held: Arc<(Mutex<Hold>, std::sync::Condvar)>,
}

/// Which step-1 runs wait: every run, or the runs of named transactions.
#[cfg(feature = "owner-test-seams")]
#[derive(Default)]
struct Hold {
    every: bool,
    named: std::collections::HashSet<TxHash>,
}

#[cfg(feature = "owner-test-seams")]
impl Hold {
    fn holds(&self, tx: &Transaction) -> bool {
        self.every || self.named.contains(&tx.txid_parts().hash)
    }
}

#[cfg(feature = "owner-test-seams")]
impl ProofProbe {
    /// Step-1 runs a worker has started.
    #[must_use]
    pub fn runs(&self) -> u64 {
        self.runs.load(Ordering::SeqCst)
    }

    /// From now on a worker that starts a step 1 waits until [`Self::release`].
    pub fn hold(&self) {
        self.held
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .every = true;
    }

    /// From now on a worker that starts a step 1 for one of `txids` waits
    /// until [`Self::release`]; every other run goes on. A test that holds
    /// one lane's work this way sees the other lane's run.
    pub fn hold_only(&self, txids: impl IntoIterator<Item = TxHash>) {
        self.held
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .named
            .extend(txids);
    }

    /// Let every held worker run on.
    pub fn release(&self) {
        *self.held.0.lock().unwrap_or_else(PoisonError::into_inner) = Hold::default();
        self.held.1.notify_all();
    }
}

/// [`spawn`], with each step-1 run counted and holdable. Test builds only.
///
/// # Errors
///
/// The operating system's, if a thread could not be started.
#[cfg(feature = "owner-test-seams")]
pub fn spawn_counting(parts: OwnerParts) -> std::io::Result<(OwnerThread, ProofProbe)> {
    let probe = ProofProbe {
        runs: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        held: Arc::new((Mutex::new(Hold::default()), std::sync::Condvar::new())),
    };
    let inner = door_judge();
    let seen = probe.clone();
    let judge: Judge = Arc::new(move |tx, view, rule_set, network| {
        seen.runs.fetch_add(1, Ordering::SeqCst);
        let mut held = seen.held.0.lock().unwrap_or_else(PoisonError::into_inner);
        while held.holds(tx) {
            held = seen
                .held
                .1
                .wait(held)
                .unwrap_or_else(PoisonError::into_inner);
        }
        drop(held);
        inner(tx, view, rule_set, network)
    });
    spawn_judged(parts, &judge).map(|owner| (owner, probe))
}

pub(super) fn spawn_judged(parts: OwnerParts, judge: &Judge) -> std::io::Result<OwnerThread> {
    let (node, node_inbox) = crossbeam_channel::unbounded();
    let (outside, outside_inbox) = crossbeam_channel::unbounded();
    let (jobs, job_queue) = mpsc::channel::<Job>();
    let job_queue = Arc::new(Mutex::new(job_queue));
    let network = *parts.pool.network();
    let worker_count = parts.workers.workers();
    let stopping = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::with_capacity(worker_count);
    for index in 0..worker_count {
        let queue = Arc::clone(&job_queue);
        let worker = Worker {
            done: node.clone(),
            store: Arc::clone(&parts.store),
            rules: Arc::clone(&parts.rules),
            network,
            judge: Arc::clone(judge),
            budget: parts.budget.clone(),
            stopping: Arc::clone(&stopping),
        };
        workers.push(
            thread::Builder::new()
                .name(format!("pool-proof-{index}"))
                .spawn(move || super::proof::work(&queue, &worker))?,
        );
    }
    let budget = parts.budget.clone();
    let source_budget = parts.source_budget;
    let owner = Owner::new(parts, jobs);
    let thread = thread::Builder::new()
        .name("pool-owner".to_string())
        .spawn(move || {
            owner.run(Inboxes::new(node_inbox, outside_inbox));
            // A worker waiting for a permit would hold the join until one
            // freed: it stops waiting instead.
            stopping.store(true, Ordering::Release);
            budget.wake();
            for worker in workers {
                let _ended = worker.join();
            }
        })?;
    Ok(OwnerThread {
        doors: DoorMaker {
            node,
            outside,
            source_budget,
            operator: SourceBound::new(source_budget),
        },
        thread: Some(thread),
    })
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
