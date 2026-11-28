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
//!
//! **Who is asking is the door's, never the caller's claim.** A door is made
//! for one source and one view ([`OutsideDoor`], [`OperatorDoor`],
//! [`NodeDoor`]): a peer's or a foreign caller's door has no way to offer as
//! anyone else, to read held entries, or to close another source. Its offers
//! are charged to its own bound before they are sent, so the inbox holds at
//! most the sum of the sources' bounds and nothing between a door and the
//! owner is charged to no one.
//!
//! **Callers' code that runs here cannot take the owner down.** A reply that
//! panics is that offer's fault; an event sink that panics loses that event.
//! The first reading is handed keyed lookups only ([`FirstReading`]), so
//! ruling D is held by the type.

use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use shekyl_chain_rules::{
    policy_form, relay_floor_window, AdmissionPolicy, AtHeight, ChainView, HeaderRecord,
    HeaderView, InvalidBlock, ReferenceClaims, RuleSet, StatelessPass, Tip,
};
use shekyl_chain_store::pool::PoolRecord;
use shekyl_chain_store::store::{ChainStore, ReadSnapshot, SnapshotView, StoreError};
use shekyl_network::NetworkId;
use shekyl_types::archival::BondRecord;
use shekyl_types::{
    BlockHash, BlockHeight, CurveTreeRoot, KeyImage, PCanonicalId, TxHash, UnixSeconds,
};
use shekyl_units::AtomicUnits;
use shekyl_wire::Transaction;

use super::lanes::{Capacity, Charge, Outside, RelayedLane, Source, SourceBound, WorkClass};
use crate::block::Offers;
use crate::door::{stateless, Judged};
use crate::evict::Evicted;
use crate::pool::{Admission, Arrival, Duplicate, Pool, PoolFault, Step1};
use crate::reconcile::Reconciled;
use crate::relay::{shown, RelayView};
use crate::template::ShownBody;

/// How many refused broadcasts' proof results the owner keeps (RV-8).
/// **Provisional:** a bound on memory, not a measured figure. When it is
/// full, new results are not kept.
const KEPT_PROOF_RESULTS_MAX: usize = 1024;

/// How many messages the owner handles before it hands out proof work
/// again. **Provisional:** a bound so a busy inbox cannot keep the workers
/// idle, not a measured figure (build brief §10).
const MESSAGES_PER_SERVE: usize = 64;

/// The rule set in force at a connecting height. The schedule is the
/// chain's; this crate holds no rule.
pub type RulesAt = Arc<dyn Fn(BlockHeight) -> RuleSet + Send + Sync>;

/// The wall clock admission stamps arrivals with.
pub type Wall = Arc<dyn Fn() -> UnixSeconds + Send + Sync>;

/// Step 1 for one body, as a worker runs it: `Err` when the chain could not
/// be read. The door's [`stateless`] in production; a test puts in a check
/// that faults or panics.
type Judge = Arc<
    dyn Fn(
            &Transaction,
            &SnapshotView<'_>,
            &RuleSet,
            &NetworkId,
        ) -> Result<Result<StatelessPass, InvalidBlock>, ()>
        + Send
        + Sync,
>;

/// Why a worker could not judge a body. The two are handled apart: a view
/// fault is tried again, a panic is a defect and is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unjudged {
    /// The chain could not be read.
    View,
    /// The check panicked.
    Panicked,
}

/// Step 1 as a worker hands it back.
type Proved = Result<Result<StatelessPass, InvalidBlock>, Unjudged>;

/// A body with its step 1, once a worker has run it.
type Awaiting = (Arc<Transaction>, Option<Proved>);

/// How an offer arrived. A kept proof result is only ever for a broadcast:
/// a free resend of a stem would show this node had seen it (A3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carriage {
    /// On a stem.
    Stem,
    /// Broadcast.
    Broadcast,
}

/// The chain at the first reading: keyed lookups only, nothing that scans
/// (ruling D). This runs for a caller who has proved nothing yet, so a
/// lookup whose cost the caller could choose is not here.
pub struct KeyedChain<'a, 's> {
    snap: &'a ReadSnapshot<'s>,
    view: &'a SnapshotView<'s>,
}

impl KeyedChain<'_, '_> {
    /// The chain's tip, or `None` before its first block.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn tip(&self) -> Result<Option<Tip>, StoreError> {
        HeaderView::tip(self.view)
    }

    /// The header at `height`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn header_at(&self, height: BlockHeight) -> Result<AtHeight<HeaderRecord>, StoreError> {
        HeaderView::header_at(self.view, height)
    }

    /// The height of the block `hash`, if this chain holds it.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn height_of(&self, hash: &BlockHash) -> Result<Option<BlockHeight>, StoreError> {
        ChainView::height_of(self.view, hash)
    }

    /// Whether the chain has spent `key_image`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn has_key_image(&self, key_image: &KeyImage) -> Result<bool, StoreError> {
        ChainView::has_key_image(self.view, key_image)
    }

    /// The height of the block that carries `txid`, if one does.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn tx_height(&self, txid: &TxHash) -> Result<Option<BlockHeight>, StoreError> {
        Ok(self.snap.tx_location(txid)?.map(|location| location.height))
    }

    /// The curve tree's root at `height`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn root_at(&self, height: BlockHeight) -> Result<AtHeight<CurveTreeRoot>, StoreError> {
        ChainView::root_at(self.view, height)
    }

    /// The curve tree's depth at `height`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn depth_at(&self, height: BlockHeight) -> Result<AtHeight<u8>, StoreError> {
        ChainView::depth_at(self.view, height)
    }

    /// The bond record of `persona`, if it has one.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn bond_record(&self, persona: &PCanonicalId) -> Result<Option<BondRecord>, StoreError> {
        ChainView::bond_record(self.view, persona)
    }
}

/// Which transactions a read may see. The door decides, never the caller
/// (RV-5): a door made for a peer or a foreign caller sees what this node
/// shows; the operator's and the node's see everything it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadScope {
    /// What this node shows.
    Shown,
    /// Everything it holds, the stem phase included.
    Held,
}

/// The pool at the first reading: keyed lookups only, and only what the
/// asker may know (ruling C). A peer or a foreign caller sees what this
/// node shows; the operator also sees what it holds unpublished.
pub struct KeyedPool<'a> {
    view: RelayView<'a>,
    scope: ReadScope,
}

impl KeyedPool<'_> {
    /// `txid`'s record, if the pool holds it and the asker may know.
    #[must_use]
    pub fn record(&self, txid: &TxHash) -> Option<PoolRecord> {
        self.view
            .record(txid)
            .filter(|record| self.scope == ReadScope::Held || shown(record))
    }

    /// The entry spending `key_image`, if one does and the asker may know.
    #[must_use]
    pub fn spender(&self, key_image: &KeyImage) -> Option<TxHash> {
        let txid = self.view.key_images().spender(key_image)?;
        self.record(&txid).map(|_| txid)
    }
}

/// What the owner read when it took an offer: keyed lookups only.
pub struct FirstReading<'a, 's> {
    /// The chain.
    pub chain: KeyedChain<'a, 's>,
    /// The pool, as far as the asker may know it.
    pub pool: KeyedPool<'a>,
    /// The rule set at the connecting height.
    pub rule_set: &'a RuleSet,
}

/// What the owner read when it applied a verdict after the proofs, for a
/// reply that names its verdict from facts. The proofs have run, so the
/// whole view is here; the submit engine's gather runs on it, on the
/// owner's thread.
pub struct Reading<'a, 's> {
    /// The pool, as the relay and the submit engine read it.
    pub pool: RelayView<'a>,
    /// The chain at this reading.
    pub view: &'a SnapshotView<'s>,
    /// The rule set at the connecting height.
    pub rule_set: &'a RuleSet,
}

/// What the owner read when it answered an offer.
pub enum Facts<'r, 'a, 's> {
    /// Answered before the proofs ran (a duplicate the asker may know, a
    /// policy refusal): keyed lookups only, as far as the asker may know.
    /// An answer that costs nothing must not read what the proofs pay for.
    Keyed(&'r FirstReading<'a, 's>),
    /// Answered after the proofs: the whole view.
    Proved(&'r Reading<'a, 's>),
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

/// Where an offer's verdict goes. Both calls run on the owner's thread; a
/// panic in either is caught and is that offer's fault.
pub trait OfferReply: Send {
    /// The first reading, when the owner takes the offer.
    fn first_reading(&mut self, _reading: &FirstReading<'_, '_>) {}

    /// The verdict, with what the owner read when it gave it. `None` when
    /// the chain or the pool could not be read.
    fn answered(self: Box<Self>, answer: Answer, facts: Option<Facts<'_, '_, '_>>);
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
    /// The lone check panicked on this transaction: a defect, never a
    /// verdict. A pool entry it panicked on has left the pool and its file;
    /// a body from a block was not offered.
    ProofPanicked(TxHash),
    /// A reply's code panicked on the owner's thread. The offer was
    /// answered as a fault.
    ReplyPanicked(Source),
}

/// Told every [`PoolEvent`].
pub type EventSink = Arc<dyn Fn(PoolEvent) + Send + Sync>;

/// Why a reconcile at the tip did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReconciled {
    /// The chain could not be read. The next tip tries again.
    ChainUnread,
    /// A worker could not read the chain for an entry. The pool's judged-at
    /// tip did not move, so no template reads the pool as judged here; the
    /// next tip tries again.
    Unjudged,
    /// The tip moved while the pool was being judged. The move's own
    /// reconcile follows.
    TipMoved,
    /// The pool file faulted; a restart opens it afresh.
    Retired,
}

/// What a reconcile at the tip came to.
pub type TipDone = Result<Reconciled, NotReconciled>;

/// What became of the bodies a block returned or listed.
#[derive(Debug)]
pub enum CarriedAnswer {
    /// The pool's answers.
    Offered {
        /// Each body judged, with the pool's answer, and those the pool
        /// could not judge.
        offers: Offers<StoreError>,
        /// Bodies kept for the next reconcile: the chain could not be read
        /// for them, or the tip moved under them.
        parked: Vec<TxHash>,
        /// Bodies the lone check panicked on, not offered (each also told
        /// as [`PoolEvent::ProofPanicked`]).
        panicked: Vec<TxHash>,
    },
    /// The pool file faulted; a restart opens it afresh.
    Retired,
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

/// Why an outside door's read was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotRead {
    /// This door's previous read has not been answered yet: one at a time.
    Waiting,
    /// The owner has stopped.
    Stopped,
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
    /// What one source may hold: one message's worth, in bytes.
    pub source_budget: usize,
    /// The proof workers. At least two.
    pub workers: Capacity,
    /// The same count, for the threads to start.
    pub worker_count: usize,
}

/// One transaction offered to the pool, as a door sends it.
struct Offer {
    tx: Transaction,
    source: Source,
    carriage: Carriage,
    /// Its share of the source's bound, released when the offer is dropped.
    charge: Charge,
    reply: Box<dyn OfferReply>,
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
        /// An outside door's one read in flight, cleared once answered.
        pending: Option<Arc<AtomicBool>>,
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
        reply: Sender<CarriedAnswer>,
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
    step1: Proved,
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
    charge: Charge,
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
    /// A worker could not read the chain for a pool entry.
    unreadable: bool,
    /// Pool entries the lone check panicked on.
    panicked: Vec<TxHash>,
    /// Bodies a moved tip parked, with their step 1 once it has run.
    parked: Vec<Awaiting>,
}

/// Bodies a block returned, their proofs with the workers: the chain's lane.
struct CarriedRound {
    remaining: usize,
    bodies: Vec<Awaiting>,
    reply: Sender<CarriedAnswer>,
}

/// Charge `tx` to `bound` and send it, or answer it here: past the bound it
/// is ignored without reaching the owner, and a stopped owner is a fault.
fn send_offer(
    inbox: &Sender<Msg>,
    bound: &Arc<SourceBound>,
    source: Source,
    tx: Transaction,
    carriage: Carriage,
    reply: Box<dyn OfferReply>,
) {
    let Some(charge) = bound.charge(tx.serialized_len()) else {
        reply.answered(Answer::Ignored, None);
        return;
    };
    let offer = Offer {
        tx,
        source,
        carriage,
        charge,
        reply,
    };
    if let Err(mpsc::SendError(Msg::Offer(offer))) = inbox.send(Msg::Offer(offer)) {
        offer.reply.answered(Answer::Fault, None);
    }
}

fn read(inbox: &Sender<Msg>, scope: ReadScope) -> Option<Receiver<PoolRead>> {
    let (reply, wait) = mpsc::channel();
    inbox
        .send(Msg::Read {
            scope,
            reply,
            pending: None,
        })
        .ok()?;
    Some(wait)
}

/// A door for one source from outside this node: a peer's session or a
/// foreign caller's connection. Make one for each, and drop it when the
/// session or the connection ends: its waiting offers go with it (A5).
///
/// It offers as its own source only, reads what this node shows only, and
/// holds one read in flight at a time.
pub struct OutsideDoor {
    source: Source,
    bound: Arc<SourceBound>,
    reading: Arc<AtomicBool>,
    inbox: Sender<Msg>,
}

impl OutsideDoor {
    /// The source this door is for.
    #[must_use]
    pub const fn source(&self) -> Source {
        self.source
    }

    /// Offer a transaction. Its verdict goes to its reply: at once, on this
    /// thread, when it would take the source past its bound or the owner
    /// has stopped.
    pub fn offer(&self, tx: Transaction, carriage: Carriage, reply: Box<dyn OfferReply>) {
        send_offer(&self.inbox, &self.bound, self.source, tx, carriage, reply);
    }

    /// What this node shows.
    ///
    /// # Errors
    ///
    /// [`NotRead::Waiting`] while this door's previous read is unanswered;
    /// [`NotRead::Stopped`] once the owner has stopped.
    pub fn read_shown(&self) -> Result<Receiver<PoolRead>, NotRead> {
        if self.reading.swap(true, Ordering::AcqRel) {
            return Err(NotRead::Waiting);
        }
        let (reply, wait) = mpsc::channel();
        let sent = self.inbox.send(Msg::Read {
            scope: ReadScope::Shown,
            reply,
            pending: Some(Arc::clone(&self.reading)),
        });
        if sent.is_err() {
            self.reading.store(false, Ordering::Release);
            return Err(NotRead::Stopped);
        }
        Ok(wait)
    }
}

impl Drop for OutsideDoor {
    fn drop(&mut self) {
        let _stopped = self.inbox.send(Msg::SourceClosed(self.source));
    }
}

/// The operator's door: one source, shared by every operator connection.
#[derive(Clone)]
pub struct OperatorDoor {
    bound: Arc<SourceBound>,
    inbox: Sender<Msg>,
}

impl OperatorDoor {
    /// Offer a transaction, as the operator. It waits its turn like any
    /// source's.
    pub fn offer(&self, tx: Transaction, carriage: Carriage, reply: Box<dyn OfferReply>) {
        send_offer(
            &self.inbox,
            &self.bound,
            Source::Operator,
            tx,
            carriage,
            reply,
        );
    }

    /// Everything the pool holds. `None` if the owner has stopped.
    #[must_use]
    pub fn read_held(&self) -> Option<Receiver<PoolRead>> {
        read(&self.inbox, ReadScope::Held)
    }

    /// Remove `ids`, or everything for `None`. The answer is what left, or
    /// `None` when the pool file faulted or is retired.
    #[must_use]
    pub fn flush(&self, ids: Option<Vec<TxHash>>) -> Option<Receiver<Option<Vec<TxHash>>>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(Msg::Flush { ids, reply }).ok()?;
        Some(wait)
    }
}

/// The node's own door: block ingest, the template, the relay and the sync
/// state. Every answer it asks for is given, a retired pool's included.
#[derive(Clone)]
pub struct NodeDoor {
    inbox: Sender<Msg>,
}

impl NodeDoor {
    /// The node is behind the chain it knows of, or is synchronised again
    /// (A4). While behind, relayed offers wait and are not judged.
    pub fn set_behind(&self, behind: bool) {
        let _stopped = self.inbox.send(Msg::Behind(behind));
    }

    /// The relay showed `txid`.
    pub fn shown(&self, txid: TxHash) {
        let _stopped = self.inbox.send(Msg::Shown(txid));
    }

    /// Everything the pool holds. `None` if the owner has stopped.
    #[must_use]
    pub fn read_held(&self) -> Option<Receiver<PoolRead>> {
        read(&self.inbox, ReadScope::Held)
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
    pub fn carried(&self, bodies: Vec<Transaction>) -> Option<Receiver<CarriedAnswer>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(Msg::Carried { bodies, reply }).ok()?;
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

/// The running owner: it makes the doors, and stopping it gets its threads
/// back. Only the node's wiring holds it.
pub struct OwnerThread {
    inbox: Sender<Msg>,
    source_budget: usize,
    operator: Arc<SourceBound>,
    thread: Option<JoinHandle<()>>,
}

impl OwnerThread {
    /// A door for `who`, with a bound of its own. Make one for each session
    /// or connection: two doors for one source would share its queue but not
    /// its bound, and dropping either closes the source.
    #[must_use]
    pub fn outside(&self, who: Outside) -> OutsideDoor {
        OutsideDoor {
            source: who.into(),
            bound: SourceBound::new(self.source_budget),
            reading: Arc::new(AtomicBool::new(false)),
            inbox: self.inbox.clone(),
        }
    }

    /// The operator's door. Every one shares the operator's one bound.
    #[must_use]
    pub fn operator(&self) -> OperatorDoor {
        OperatorDoor {
            bound: Arc::clone(&self.operator),
            inbox: self.inbox.clone(),
        }
    }

    /// The node's own door.
    #[must_use]
    pub fn node(&self) -> NodeDoor {
        NodeDoor {
            inbox: self.inbox.clone(),
        }
    }

    /// Stop the owner and wait for it and its workers.
    pub fn stop(mut self) {
        self.join();
    }

    fn join(&mut self) {
        let _stopped = self.inbox.send(Msg::Stop);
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

fn spawn_judged(parts: OwnerParts, judge: &Judge) -> std::io::Result<OwnerThread> {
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
        let judge = Arc::clone(judge);
        workers.push(
            thread::Builder::new()
                .name(format!("pool-proof-{index}"))
                .spawn(move || work(&queue, &done, &store, &rules, &network, &judge))?,
        );
    }
    // The sink is the node's code: a panic there loses that event and
    // nothing else.
    let sink = parts.events;
    let events: EventSink = Arc::new(move |event| {
        let _lost = catch_unwind(AssertUnwindSafe(|| sink(event)));
    });
    let owner = Owner {
        pool: parts.pool,
        store: parts.store,
        rules: parts.rules,
        policy: parts.policy,
        wall: parts.wall,
        events,
        lane: RelayedLane::new(),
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
        inbox,
        source_budget: parts.source_budget,
        operator: SourceBound::new(parts.source_budget),
        thread: Some(thread),
    })
}

/// One proof worker: step 1 of the door, and nothing else. A worker that
/// cannot judge reports why, a view fault apart from a panic, and never a
/// refusal.
fn work(
    queue: &Mutex<Receiver<Job>>,
    done: &Sender<Msg>,
    store: &ChainStore,
    rules: &RulesAt,
    network: &NetworkId,
    judge: &Judge,
) {
    loop {
        let job = {
            let queue = queue.lock().unwrap_or_else(PoisonError::into_inner);
            queue.recv()
        };
        let Ok(Job { id, tx }) = job else {
            return;
        };
        let judged = catch_unwind(AssertUnwindSafe(|| {
            let snap = store.begin_read().map_err(|_| ())?;
            let view = SnapshotView::new(&snap);
            let tip = HeaderView::tip(&view).map_err(|_| ())?;
            let rule_set = rules(Tip::connecting_height(tip.as_ref()));
            judge(&tx, &view, &rule_set, network)
        }));
        let step1 = match judged {
            Ok(Ok(step1)) => Ok(step1),
            Ok(Err(())) => Err(Unjudged::View),
            Err(_) => Err(Unjudged::Panicked),
        };
        drop(tx);
        if done
            .send(Msg::ProofDone(ProofDone { job: id, step1 }))
            .is_err()
        {
            return;
        }
    }
}

/// Give `reply` its first reading. `false` when the caller's code panicked.
fn first_reading(reply: &mut Box<dyn OfferReply>, reading: &FirstReading<'_, '_>) -> bool {
    catch_unwind(AssertUnwindSafe(|| reply.first_reading(reading))).is_ok()
}

/// Answer `reply`. A panic in the caller's code is caught: it can only lose
/// that answer.
fn answer(reply: Box<dyn OfferReply>, answer: Answer, facts: Option<Facts<'_, '_, '_>>) {
    let _lost = catch_unwind(AssertUnwindSafe(move || reply.answered(answer, facts)));
}

/// Tell every waiter the same answer.
fn tell(replies: Vec<Sender<TipDone>>, done: &TipDone) {
    for reply in replies {
        let _gone = reply.send(done.clone());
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
    /// Bodies the next reconcile takes: their tip moved under them, or the
    /// chain could not be read for them.
    parked: Vec<Arc<Transaction>>,
    /// What a read hands back, built when asked after a change.
    rows: Option<Arc<[PoolRow]>>,
    shown_rows: Option<Arc<[PoolRow]>>,
    behind: bool,
    retired: bool,
}

impl Owner {
    /// Handle what has arrived, at most [`MESSAGES_PER_SERVE`] at a time,
    /// then hand out proof work.
    fn run(mut self, inbox: &Receiver<Msg>) {
        while let Ok(first) = inbox.recv() {
            let mut message = first;
            let mut handled = 0;
            loop {
                if matches!(message, Msg::Stop) {
                    self.drain_on_stop();
                    return;
                }
                self.handle(message);
                handled += 1;
                if handled == MESSAGES_PER_SERVE {
                    break;
                }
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
            Msg::Read {
                scope,
                reply,
                pending,
            } => {
                let _gone = reply.send(self.read(scope));
                if let Some(pending) = pending {
                    pending.store(false, Ordering::Release);
                }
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

    /// Into the relayed lane. Its bound was charged where it was offered.
    fn take_in(&mut self, offer: Offer) {
        if self.retired {
            answer(offer.reply, Answer::Fault, None);
            return;
        }
        self.lane.offer(offer.source, offer);
    }

    fn drop_waiting(&mut self, source: Source) {
        for offer in self.lane.close(source) {
            answer(offer.reply, Answer::Dropped, None);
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
        while let Some((_, offer)) = self.lane.take_next() {
            answer(offer.reply, Answer::Fault, None);
        }
        for held in self.rerun.drain(..) {
            answer(held.reply, Answer::Fault, None);
        }
        tell(
            std::mem::take(&mut self.tip_waiting),
            &Err(NotReconciled::Retired),
        );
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
    fn start_carried(&mut self, bodies: Vec<Transaction>, reply: Sender<CarriedAnswer>) {
        if self.retired {
            let _gone = reply.send(CarriedAnswer::Retired);
            return;
        }
        if bodies.is_empty() {
            let _gone = reply.send(CarriedAnswer::Offered {
                offers: Offers {
                    admissions: Vec::new(),
                    faults: Vec::new(),
                },
                parked: Vec::new(),
                panicked: Vec::new(),
            });
            return;
        }
        let round = self.next_round;
        self.next_round += 1;
        let bodies: Vec<Awaiting> = bodies.into_iter().map(|tx| (Arc::new(tx), None)).collect();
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

    /// A carried body's step 1 is back. When the round's last is, the
    /// judged bodies are offered; one the chain could not be read for is
    /// parked for the next reconcile; one the check panicked on is told,
    /// never skipped silently: block validation accepted something the lone
    /// check cannot judge.
    fn carried_proof(&mut self, round: u64, index: usize, step1: Proved) {
        let Some(carried) = self.carried.get_mut(&round) else {
            return;
        };
        carried.bodies[index].1 = Some(step1);
        carried.remaining -= 1;
        if carried.remaining > 0 {
            return;
        }
        let carried = self.carried.remove(&round).expect("found above");
        if self.retired {
            let _gone = carried.reply.send(CarriedAnswer::Retired);
            return;
        }
        let mut prepared = Vec::with_capacity(carried.bodies.len());
        let mut parked = Vec::new();
        let mut panicked = Vec::new();
        for (tx, step1) in carried.bodies {
            match step1 {
                Some(Ok(step1)) => prepared.push((tx, step1)),
                Some(Err(Unjudged::Panicked)) => {
                    let txid = tx.txid_parts().hash;
                    (self.events)(PoolEvent::ProofPanicked(txid));
                    panicked.push(txid);
                }
                Some(Err(Unjudged::View)) | None => {
                    parked.push(tx.txid_parts().hash);
                    self.parked.push(tx);
                }
            }
        }
        let answer = match self.offer_prepared(prepared) {
            Some((offers, moved)) => {
                parked.extend(moved);
                CarriedAnswer::Offered {
                    offers,
                    parked,
                    panicked,
                }
            }
            None => CarriedAnswer::Retired,
        };
        let _gone = carried.reply.send(answer);
    }

    /// Offer judged bodies to the pool, sharing each body, never copying
    /// it. A body the chain could not be read for, or whose tip moved under
    /// it, is parked for the next reconcile and named. `None` when a file
    /// fault retired the pool.
    fn offer_prepared(
        &mut self,
        prepared: Vec<(Arc<Transaction>, Result<StatelessPass, InvalidBlock>)>,
    ) -> Option<(Offers<StoreError>, Vec<TxHash>)> {
        let bodies: HashMap<TxHash, Arc<Transaction>> = prepared
            .iter()
            .map(|(tx, _)| (tx.txid_parts().hash, Arc::clone(tx)))
            .collect();
        let store = Arc::clone(&self.store);
        let read = store.begin_read();
        let Ok(snap) = read else {
            // The chain, not the pool file: nothing is judged, nothing is
            // retired, and the next reconcile takes every body.
            let ids = bodies.keys().copied().collect();
            self.parked.extend(bodies.into_values());
            return Some((
                Offers {
                    admissions: Vec::new(),
                    faults: Vec::new(),
                },
                ids,
            ));
        };
        let view = SnapshotView::new(&snap);
        let Ok(tip) = HeaderView::tip(&view) else {
            let ids = bodies.keys().copied().collect();
            self.parked.extend(bodies.into_values());
            return Some((
                Offers {
                    admissions: Vec::new(),
                    faults: Vec::new(),
                },
                ids,
            ));
        };
        let rule_set = (self.rules)(Tip::connecting_height(tip.as_ref()));
        let offers =
            self.pool
                .offer_prepared(prepared, (self.wall)(), &view, &rule_set, &self.policy);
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
        let mut parked = Vec::new();
        let mut file = None;
        for (txid, fault) in offers.faults {
            match fault {
                PoolFault::TipMoved { .. } => {
                    if let Some(body) = bodies.get(&txid) {
                        self.parked.push(Arc::clone(body));
                        parked.push(txid);
                    }
                }
                PoolFault::Store(store) => file = file.or(Some(store)),
                chain @ PoolFault::Chain(_) => kept.push((txid, chain)),
            }
        }
        if let Some(fault) = file {
            self.retire(fault);
            return None;
        }
        Some((
            Offers {
                admissions: offers.admissions,
                faults: kept,
            },
            parked,
        ))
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
            let Some((source, offer)) = self.lane.take_next() else {
                break;
            };
            self.take_offer(source, offer);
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

    /// What a caller who has proved nothing may read: keyed lookups, and of
    /// the pool only what `scope` lets it know.
    fn keyed<'a, 's>(
        &'a self,
        snap: &'a ReadSnapshot<'s>,
        view: &'a SnapshotView<'s>,
        rule_set: &'a RuleSet,
        scope: ReadScope,
    ) -> FirstReading<'a, 's> {
        FirstReading {
            chain: KeyedChain { snap, view },
            pool: KeyedPool {
                view: self.pool.relay_view(),
                scope,
            },
            rule_set,
        }
    }

    /// Steps 1 to 5 for an offer whose turn it is. The offer's charge is
    /// released wherever it ends: it is dropped with the offer.
    fn take_offer(&mut self, source: Source, offer: Offer) {
        let Offer {
            tx,
            carriage,
            charge,
            mut reply,
            ..
        } = offer;
        let store = Arc::clone(&self.store);
        let Ok(snap) = store.begin_read() else {
            answer(reply, Answer::Fault, None);
            return;
        };
        let view = SnapshotView::new(&snap);
        let Ok(tip) = HeaderView::tip(&view) else {
            answer(reply, Answer::Fault, None);
            return;
        };
        let rule_set = (self.rules)(Tip::connecting_height(tip.as_ref()));
        let scope = if source == Source::Operator {
            ReadScope::Held
        } else {
            ReadScope::Shown
        };
        let read_first = first_reading(&mut reply, &self.keyed(&snap, &view, &rule_set, scope));
        if !read_first {
            (self.events)(PoolEvent::ReplyPanicked(source));
            answer(reply, Answer::Fault, None);
            return;
        }
        let txid = tx.txid_parts().hash;
        let Ok(duplicate) = self.pool.duplicate(&txid, &view) else {
            answer(reply, Answer::Fault, None);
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
            answer(
                reply,
                Answer::Settled(Admission::Duplicate(duplicate)),
                Some(Facts::Keyed(&self.keyed(&snap, &view, &rule_set, scope))),
            );
            return;
        }
        let Some(floors) = self.floors_at(&view, tip) else {
            answer(reply, Answer::Fault, None);
            return;
        };
        if let Err(refused) = policy_form(&tx, &self.policy, &floors) {
            answer(
                reply,
                Answer::Settled(Admission::Refused(Judged::Policy(refused))),
                Some(Facts::Keyed(&self.keyed(&snap, &view, &rule_set, scope))),
            );
            return;
        }
        drop(snap);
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
                self.apply(held, Ok(Ok(pass)));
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
    fn apply(&mut self, held: InFlight, step1: Proved) {
        let InFlight {
            tx,
            source,
            carriage,
            charge,
            reply,
        } = held;
        if self.retired {
            // The pool retired while a worker held this: nothing is offered
            // to a retired pool's file.
            answer(reply, Answer::Fault, None);
            return;
        }
        let step1 = match step1 {
            Ok(step1) => step1,
            Err(unjudged) => {
                if unjudged == Unjudged::Panicked {
                    (self.events)(PoolEvent::ProofPanicked(tx.txid_parts().hash));
                }
                answer(reply, Answer::Fault, None);
                return;
            }
        };
        let store = Arc::clone(&self.store);
        let Ok(snap) = store.begin_read() else {
            answer(reply, Answer::Fault, None);
            return;
        };
        let view = SnapshotView::new(&snap);
        let Ok(tip) = HeaderView::tip(&view) else {
            answer(reply, Answer::Fault, None);
            return;
        };
        let connecting = Tip::connecting_height(tip.as_ref());
        let rule_set = (self.rules)(connecting);
        if let Ok(pass) = &step1 {
            let Ok(claims) = ReferenceClaims::for_transaction(&view, connecting, &tx) else {
                answer(reply, Answer::Fault, None);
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
        let admitted = self.pool.admit_from(
            tx,
            Step1::Prepared(step1),
            Arrival::Relayed,
            (self.wall)(),
            &view,
            &rule_set,
            &self.policy,
        );
        drop(charge);
        let admission = match admitted {
            Ok(admission) => admission,
            Err(PoolFault::Store(fault)) => {
                answer(reply, Answer::Fault, None);
                self.retire(fault);
                return;
            }
            Err(PoolFault::Chain(_) | PoolFault::TipMoved { .. }) => {
                answer(reply, Answer::Fault, None);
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
                        answer(offer.reply, Answer::Dropped, None);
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
        answer(
            reply,
            Answer::Settled(admission),
            Some(Facts::Proved(&reading)),
        );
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
            tell(replies, &Err(NotReconciled::Retired));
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
        let Ok(needing) = needing else {
            tell(replies, &Err(NotReconciled::ChainUnread));
            return;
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
            unreadable: false,
            panicked: Vec::new(),
            parked,
        });
        for (txid, tx) in needing {
            self.chain_queue.push_back((Holder::Reconcile(txid), tx));
        }
    }

    fn reconcile_proof(&mut self, txid: Option<TxHash>, parked: Option<usize>, step1: Proved) {
        let Some(round) = &mut self.reconcile else {
            return;
        };
        round.remaining -= 1;
        match (txid, parked) {
            (Some(txid), _) => match step1 {
                Ok(step1) => round.staged.push((txid, step1)),
                Err(Unjudged::Panicked) => round.panicked.push(txid),
                Err(Unjudged::View) => round.unreadable = true,
            },
            (None, Some(index)) => round.parked[index].1 = Some(step1),
            (None, None) => {}
        }
        if round.remaining > 0 {
            return;
        }
        let round = self.reconcile.take().expect("checked above");
        // An entry the check panicked on leaves the pool and its file,
        // loudly, whatever else the round comes to: kept, it would panic at
        // every tip, and a reload from the file would bring it back.
        if !round.panicked.is_empty() {
            self.drop_panicked(&round.panicked);
        }
        let mut offered = Vec::with_capacity(round.parked.len());
        for (tx, step1) in round.parked {
            match step1 {
                Some(Ok(step1)) => offered.push((tx, step1)),
                Some(Err(Unjudged::Panicked)) => {
                    (self.events)(PoolEvent::ProofPanicked(tx.txid_parts().hash));
                }
                Some(Err(Unjudged::View)) | None => self.parked.push(tx),
            }
        }
        if round.unreadable {
            // An entry no worker could read the chain for stays unjudged,
            // and the pool's judged-at tip does not move, so no template
            // reads the pool as judged here. The next tip asks again, and
            // the parked bodies wait for it.
            self.parked.extend(offered.into_iter().map(|(tx, _)| tx));
            tell(round.replies, &Err(NotReconciled::Unjudged));
        } else {
            self.finish_reconcile(round.staged, offered, round.replies);
        }
        let waiting = std::mem::take(&mut self.tip_waiting);
        if !waiting.is_empty() {
            self.start_reconcile(waiting);
        }
    }

    /// Remove the entries the check panicked on, from the pool and its
    /// file, and tell each.
    fn drop_panicked(&mut self, ids: &[TxHash]) {
        if self.retired {
            return;
        }
        match self.pool.flush(ids) {
            Ok(flushed) => {
                let gone: Vec<TxHash> = flushed.into_iter().map(|(id, _)| id).collect();
                if !gone.is_empty() {
                    self.touched();
                    (self.events)(PoolEvent::Departed(gone));
                }
                for id in ids {
                    (self.events)(PoolEvent::ProofPanicked(*id));
                }
            }
            Err(fault) => self.retire(fault),
        }
    }

    fn finish_reconcile(
        &mut self,
        staged: Vec<(TxHash, Result<StatelessPass, InvalidBlock>)>,
        parked: Vec<(Arc<Transaction>, Result<StatelessPass, InvalidBlock>)>,
        replies: Vec<Sender<TipDone>>,
    ) {
        if self.retired {
            tell(replies, &Err(NotReconciled::Retired));
            return;
        }
        for (txid, step1) in staged {
            self.pool.stage_step1(txid, step1);
        }
        if !parked.is_empty() && self.offer_prepared(parked).is_none() {
            tell(replies, &Err(NotReconciled::Retired));
            return;
        }
        let store = Arc::clone(&self.store);
        let done = (|| {
            let snap = store.begin_read().map_err(PoolFault::Store)?;
            let view = SnapshotView::new(&snap);
            let tip = HeaderView::tip(&view).map_err(PoolFault::Store)?;
            let rule_set = (self.rules)(Tip::connecting_height(tip.as_ref()));
            self.pool.reconcile(&view, &rule_set, &self.policy)
        })();
        self.touched();
        let told = match done {
            Ok(reconciled) => {
                let left: Vec<TxHash> = reconciled.removed.iter().map(|(id, _)| *id).collect();
                if !left.is_empty() {
                    (self.events)(PoolEvent::Departed(left));
                }
                Ok(reconciled)
            }
            Err(PoolFault::Store(fault)) => {
                self.retire(fault);
                Err(NotReconciled::Retired)
            }
            Err(PoolFault::Chain(_)) => Err(NotReconciled::ChainUnread),
            Err(PoolFault::TipMoved { .. }) => Err(NotReconciled::TipMoved),
        };
        tell(replies, &told);
    }

    /// Stopping: everything still waiting is told so.
    fn drain_on_stop(&mut self) {
        while let Some((_, offer)) = self.lane.take_next() {
            answer(offer.reply, Answer::Fault, None);
        }
        for held in self.rerun.drain(..) {
            answer(held.reply, Answer::Fault, None);
        }
        for (_, holder) in self.holders.drain() {
            if let Holder::Relayed(held) = holder {
                answer(held.reply, Answer::Fault, None);
            }
        }
    }
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
