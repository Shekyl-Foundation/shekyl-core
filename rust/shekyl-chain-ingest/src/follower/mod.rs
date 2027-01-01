// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tip attendant: the ingest service's one consumer of [`TipChanged`]
//! (`DRS_X_STORE_FLIP.md` DX-Q2 item 5).
//!
//! One task always runs. Per publication, in order:
//! 1. the seed window: the two caches the reorg cap can name, pinned under
//!    one chain permit, transient then canonical. Published before any
//!    arrival hashes. An alternative never pins;
//! 2. the pool reconciled to the tip, by its owner, which judges every
//!    entry and every body it parked off its own thread. A reconcile that
//!    could not read the chain stops the service;
//! 3. the node's one template, built and posted while chain sync's state
//!    reads `Synced` and a `mine-address` is set (`template` module docs;
//!    `DRS_X_STORE_FLIP.md` DX-Q3, N2). The canonical seed is already
//!    `seed(connecting)`, which is the seed the job hashes under. The job
//!    does not pin. A seed the slots do not hold leaves the current job in
//!    place; the next publication tries again. Every other pass that posts
//!    nothing withdraws the job and says why ([`Posting`]). A shown-set
//!    change at this tip (the relay's fluff event, Q9) wakes this task the
//!    same way a parked body does, so the posted job lists the newly
//!    shown body without waiting for the next tip. A bundle the queue
//!    admits at this tip wakes it through the same `Notify`, so the job
//!    for `tip + 1` carries the section that names it
//!    (`connector_bundles`).
//!
//! **One posting.** Each post writes one record: the job and the bodies it
//! listed, under the generation the board minted for it. The board keeps
//! the newest job, which is what a worker mines. The posting watch says
//! the record changed and keeps no earlier value. Its posted value is a
//! [`JobPost`]: that generation, and the [`JobAsk`] the pass read when it
//! began, so a waiter sees the job and the asks the post satisfies as one
//! value. The found-block sink reads the bodies from the record, by that
//! generation. The last [`KEPT_JOBS`] generations stay: a found block can
//! still name one of them.
//!
//! **The found-block sink.** A found block enters through the service's
//! one door as a local arrival ([`sink`]). A full window waits for the
//! reserved seat instead of dropping the block. A closed door drops it.
//! The service holds a [`FoundClose`], not a second receiver, and closes
//! through that on the way out, so the sink ends while a sender still
//! lives. The thread is joined only after it has left the door. The sink's
//! own inbox is the receiver whose exit ends a wait for the door's answer.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use shekyl_block_template::MinerKeys;
use shekyl_chain_rules::{Fault, ViewRead};
use shekyl_chain_store::store::StoreError;
use shekyl_chain_sync::SyncState;
use shekyl_mempool::owner::{NodeDoor, NotReconciled};
use shekyl_mempool::PoolFault;
use shekyl_miner::{FoundClose, FoundInbox, Generation, Job, JobBoard};
use shekyl_wire::Transaction;
use tokio::sync::{watch, Notify};

use crate::connector::{FactsStop, TipChanged};
use crate::pow::Pow;
use crate::router::ClaimStop;
use crate::service::{ask, Door, ServiceFault, Shared};
use crate::template::{produce, NoTemplate, Producer};

pub(crate) mod sink;

/// Why the board holds no job: what `mine_status` and
/// `block_template` say while nothing is posted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoJob {
    /// The follower has not acted on a tip yet.
    Starting,
    /// No `mine-address` row: there is no one for a coinbase to pay.
    NoAddress,
    /// Chain sync does not say this node is synced.
    NotSynced(SyncState),
    /// The template could not be built, and why.
    Unbuilt(Unbuilt),
    /// The service stopped.
    Stopped,
}

impl core::fmt::Display for NoJob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Starting => f.write_str("no template: the node is starting"),
            Self::NoAddress => f.write_str("no template: no mine-address is set"),
            Self::NotSynced(SyncState::NoView) => {
                f.write_str("no template: not synced (no view of the network yet)")
            }
            Self::NotSynced(state) => write!(f, "no template: not synced ({})", state.name()),
            Self::Unbuilt(why) => write!(f, "no template: {why}"),
            Self::Stopped => f.write_str("no template: the node is stopping"),
        }
    }
}

impl NoJob {
    /// Whether `dev_block_generate` waits this withdrawal out.
    ///
    /// True only for a reason a later pass replaces. [`Self::Starting`]
    /// ends on the follower's first pass. [`Unbuilt::Retry`] is one more
    /// build at this tip; a second one in that same build rests as
    /// [`Unbuilt::Stuck`], and this returns false. The next wake builds
    /// once more. Anything else is a refusal, and the wait ends.
    #[must_use]
    pub const fn transient(&self) -> bool {
        matches!(self, Self::Starting | Self::Unbuilt(Unbuilt::Retry(_)))
    }
}

/// Why a template could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unbuilt {
    /// The store faulted; the service is stopping.
    StoreFault,
    /// The store is corrupt; the service is stopping.
    StoreCorrupt,
    /// The pool's selection could not read the chain; the service is
    /// stopping.
    Selection,
    /// The node's clock could not be read.
    Clock,
    /// The OS random source failed.
    Random,
    /// The block could not be priced or assembled.
    Pricing,
    /// The built coinbase reserves no extra nonce.
    NoNonceSlot,
    /// The tip is the last height there is.
    LastHeight,
    /// A seed block is not on the snapshot it was read from.
    SeedMissing,
    /// The follower builds once more at this tip. See [`Rebuild`].
    Retry(Rebuild),
    /// The template producer panicked; the service is stopping.
    ProducerPanicked,
    /// The extra build at this tip withdrew for [`Rebuild`] again. A
    /// refusal: nothing retries until the next wake, which gets its own
    /// build. The board does not rest on [`Self::Retry`].
    Stuck {
        /// The reason the extra build withdrew for.
        after: Rebuild,
    },
}

/// Why the follower builds once more at this tip.
///
/// The producer reports the fact ([`crate::template::NoTemplate`]). This
/// is the follower's classification of the two facts one more build
/// settles: the pool's judgement is brought to this tip, or the body that
/// left is left out. [`NoJob::transient`] is [`Unbuilt::Retry`] of one of
/// these, so a new fact joins the wait and the rebuild together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rebuild {
    /// The pool was last judged against another tip.
    PoolOnAnotherTip,
    /// A listed body left the pool between the producer's two locks.
    BodyGone,
}

impl Rebuild {
    /// The RPC `after` parameter under `mine.unbuilt`, and the `kind`
    /// while the reason is still a [`Unbuilt::Retry`].
    ///
    /// These spellings are the contract. A rename is a wire change.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::PoolOnAnotherTip => "pool_on_another_tip",
            Self::BodyGone => "body_gone",
        }
    }
}

impl core::fmt::Display for Rebuild {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::PoolOnAnotherTip => "the pool was judged against another tip",
            Self::BodyGone => "a listed body left the pool while the template was built",
        })
    }
}

impl core::fmt::Display for Unbuilt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::StoreFault => "the store faulted",
            Self::StoreCorrupt => "the store is corrupt",
            Self::Selection => "the pool's selection could not read the chain",
            Self::Clock => "the clock could not be read",
            Self::Random => "the OS random source failed",
            Self::Pricing => "the block could not be priced",
            Self::NoNonceSlot => "the coinbase reserves no extra nonce",
            Self::LastHeight => "the tip is the last height there is",
            Self::SeedMissing => "a seed block is not on the snapshot",
            Self::Retry(reason) => return reason.fmt(f),
            Self::ProducerPanicked => "the template producer panicked",
            Self::Stuck { after } => {
                return write!(
                    f,
                    "{after} (again, after one more build at this tip; the next wake builds once more)"
                );
            }
        })
    }
}

impl Unbuilt {
    /// The RPC `kind` parameter under `mine.unbuilt`.
    ///
    /// These spellings are the contract. A rename is a wire change.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::StoreFault => "store_fault",
            Self::StoreCorrupt => "store_corrupt",
            Self::Selection => "selection",
            Self::Clock => "clock",
            Self::Random => "random",
            Self::Pricing => "pricing",
            Self::NoNonceSlot => "no_nonce_slot",
            Self::LastHeight => "last_height",
            Self::SeedMissing => "seed_missing",
            Self::Retry(reason) => reason.code(),
            Self::ProducerPanicked => "producer_panicked",
            Self::Stuck { .. } => "stuck",
        }
    }
}

/// An ask for a job built after the ask. [`JobAsks`] mints one per
/// [`JobAsks::ask`]. A pass reads the newest when it begins, and the post
/// carries that value ([`JobPost::asked`]).
///
/// [`Self::NONE`] is the value before any ask. A post that carries it
/// satisfies no ask a caller holds. Asks are minted in order, so a post
/// satisfies the ask it read and every earlier one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct JobAsk(u64);

impl JobAsk {
    /// No ask has been made.
    pub const NONE: Self = Self(0);

    /// Whether a pass that read `self` when it began satisfies `ask`.
    #[must_use]
    pub const fn satisfies(self, ask: Self) -> bool {
        ask.is_issued() && self.0 >= ask.0
    }

    /// [`Self::NONE`] is not an ask a caller holds.
    const fn is_issued(self) -> bool {
        self.0 > Self::NONE.0
    }
}

/// A job the follower posted.
///
/// `generation` is the board's number for the job. `asked` is the
/// [`JobAsk`] the pass read when it began, before it reconciled the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobPost {
    /// The board's number for this job.
    pub generation: Generation,
    /// The ask the pass read when it began.
    pub asked: JobAsk,
}

/// What the board holds, as the follower last left it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Posting {
    /// A job, at this generation, satisfying the ask the pass read.
    Posted(JobPost),
    /// No job, and why.
    Withdrawn(NoJob),
}

impl Posting {
    /// The withdrawal, when it is already a refusal.
    ///
    /// `None` is a posted job or a [`NoJob::transient`] reason:
    /// `dev_block_generate` waits. `Some` is a refusal, and the wait ends.
    /// [`Unbuilt::Stuck`] is a refusal the next wake builds again; the
    /// wait does not stay open for that wake.
    #[must_use]
    pub fn refusal(&self) -> Option<&NoJob> {
        match self {
            Self::Posted(_) => None,
            Self::Withdrawn(why) if why.transient() => None,
            Self::Withdrawn(why) => Some(why),
        }
    }

    /// Whether this post satisfies `ask`: the pass that built it read
    /// `ask` or a later one when it began.
    #[must_use]
    pub const fn answers(&self, ask: JobAsk) -> bool {
        match self {
            Self::Posted(post) => post.asked.satisfies(ask),
            Self::Withdrawn(_) => false,
        }
    }
}

/// Asks for a job built after the ask: the first block
/// `dev_block_generate` mines (Rick 2026-12-29). A job posted before the
/// call can predate a spend the pool showed before it, in the window
/// between that admission and the pass it wakes, and a miner started on
/// that job mines a block without the spend.
///
/// An ask is a [`JobAsk`]. A pass reads the newest one when it begins,
/// before it reconciles the pool, and the post carries it ([`JobPost`]).
/// Every read the pass makes of the pool goes through the pool's owner,
/// after every message sent to it before the ask, so a job that answers
/// an ask was built on every admission made before it. A pass that posts
/// nothing carries nothing new: a seed not yet warm leaves the job in
/// place, and the pass that follows when the seed is built answers. A
/// withdrawal is said on the posting as before, and ends a wait the way
/// [`Posting::refusal`] says.
#[derive(Debug, Default)]
pub struct JobAsks {
    /// The newest ask minted, or [`JobAsk::NONE`] before the first.
    issued: AtomicU64,
    /// Wakes the follower to run a pass. Not the pool's shown-set wake:
    /// an ask is a different event from a body becoming shown.
    wake: Notify,
}

impl JobAsks {
    /// Ask for a job built after this call, and wake the follower for it.
    /// The returned ask is what [`Posting::answers`] is asked about.
    pub fn ask(&self) -> JobAsk {
        let issued = JobAsk(self.issued.fetch_add(1, Ordering::AcqRel) + 1);
        self.wake.notify_one();
        issued
    }

    /// The newest ask, read as a pass begins. [`JobAsk::NONE`] before the
    /// first [`Self::ask`].
    fn newest(&self) -> JobAsk {
        JobAsk(self.issued.load(Ordering::Acquire))
    }
}

/// The miner's inbox and chain sync's state.
pub struct MinerFeed {
    /// Where found blocks arrive. Closed when the service stops, which
    /// ends the sink while a sender still lives. The last sender dropping
    /// ends it too.
    pub found: FoundInbox,
    /// Chain sync's state. The follower posts a job only while it reads
    /// [`SyncState::Synced`] or [`SyncState::Arriving`]; a closed watch
    /// reads as [`SyncState::NoView`].
    pub sync: watch::Receiver<SyncState>,
}

/// The board the follower posts the node's one template on
/// (`DRS_X_STORE_FLIP.md` DX-Q3, N2), and what it is built from.
pub struct JobSeat {
    /// The board the miner's workers and `block_template` read.
    pub board: Arc<JobBoard>,
    /// Whom the coinbase pays: the `mine-address` row's keys. `None`
    /// posts nothing.
    pub keys: Option<MinerKeys>,
    /// The miner's inbox and the sync watch.
    pub miner: MinerFeed,
    /// Where the follower says what the board holds.
    pub posting: watch::Sender<Posting>,
    /// Asks for a job built after the ask ([`JobAsks`]).
    pub asks: Arc<JobAsks>,
    /// The witness ring every template draws its `0x0C` commitment from
    /// (`SO-D12` increment 4c). The bundle producer, when the node runs
    /// one, files from the same ring.
    pub witness: Arc<shekyl_bundle_producer::WitnessRing>,
}

/// Jobs kept for the found-block sink. A miner finds for the newest
/// posting, so only the last few generations are ever asked for. The same
/// bound is how many posted jobs a reader of the record can still see.
const KEPT_JOBS: usize = 8;

/// One posting: the job the board minted `generation` for, and the bodies
/// that job listed. The sink needs the bodies. A reader of what was posted
/// needs the job. They are one record, written together.
pub(crate) struct KeptPosting {
    /// The job.
    pub(crate) job: Job,
    /// The bodies it listed, in the block's order.
    pub(crate) bodies: Vec<Transaction>,
    /// Its bundle section, when the block admits any: the door attaches it
    /// to a block mined on this job (`Door::offer_local`).
    pub(crate) section: Option<crate::template::PostedSection>,
}

/// The postings still kept, by generation. The service owns the map. The
/// follower writes it and the sink reads it.
pub(crate) type Postings = Arc<Mutex<BTreeMap<Generation, KeptPosting>>>;

/// The jobs [`Postings`] still holds, oldest generation first.
#[cfg(test)]
pub(crate) fn kept_jobs(postings: &Postings) -> Vec<(Generation, Job)> {
    postings
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|(generation, kept)| (*generation, kept.job.clone()))
        .collect()
}

/// Withdraws the miner's job on every way out, including a panic, and
/// says so.
struct BoardGuard(Option<(Arc<JobBoard>, watch::Sender<Posting>)>);

impl Drop for BoardGuard {
    fn drop(&mut self) {
        if let Some((board, posting)) = self.0.take() {
            board.withdraw();
            posting.send_replace(Posting::Withdrawn(NoJob::Stopped));
        }
    }
}

/// The seat, once the inbox has been handed to the sink.
struct Seated {
    board: Arc<JobBoard>,
    keys: Option<MinerKeys>,
    sync: Option<watch::Receiver<SyncState>>,
    posting: watch::Sender<Posting>,
    asks: Arc<JobAsks>,
    witness: Arc<shekyl_bundle_producer::WitnessRing>,
}

impl Seated {
    /// Withdraw the job, and say why.
    fn withdraw(&self, why: NoJob) {
        self.board.withdraw();
        self.posting.send_replace(Posting::Withdrawn(why));
    }
}

/// The sink thread, the closer that ends it, and the signal it sends
/// when it leaves the loop. The closer is not a receiver. The await on
/// `done` yields before the join, so a ticket the sink holds can be
/// answered by the service task.
struct SinkJoin {
    thread: std::thread::JoinHandle<()>,
    close: FoundClose,
    done: tokio::sync::oneshot::Receiver<()>,
}

/// Run the attendant until the service stops (module docs).
pub(crate) async fn follow<P>(
    shared: Arc<Shared<P>>,
    door: Door,
    mut tips: watch::Receiver<TipChanged>,
    job: Option<JobSeat>,
) where
    P: Pow,
{
    let postings = shared.postings();
    let (mut seat, sink) = match job {
        Some(JobSeat {
            board,
            keys,
            miner: MinerFeed { found, sync },
            posting,
            asks,
            witness,
        }) => {
            let close = found.close_handle();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let thread = sink::spawn_sink(found, door.clone(), Arc::clone(&postings), done_tx);
            posting.send_replace(Posting::Withdrawn(NoJob::Starting));
            (
                Some(Seated {
                    board,
                    keys,
                    sync: Some(sync),
                    posting,
                    asks,
                    witness,
                }),
                Some(SinkJoin {
                    thread,
                    close,
                    done: done_rx,
                }),
            )
        }
        None => (None, None),
    };
    let _board = BoardGuard(
        seat.as_ref()
            .map(|seat| (Arc::clone(&seat.board), seat.posting.clone())),
    );
    let mut stopping = shared.stop_signal();
    // The tip sequence whose extra build is running. Set only to enter
    // that build, and cleared when the wake ends, so the next wake gets
    // one build of its own. A tip that moves during the extra build is a
    // new sequence and gets its own.
    let mut extra_for: Option<u64> = None;
    // What is resident, and the seed the last build found not warm. A
    // canonical seed that finishes building without a tip move must still
    // get its template, so the wait below ends when that seed is built.
    // Only then: a `Resident` change is every lease taken and returned.
    let mut resident = shared.pow().resident();
    let mut awaited: Option<shekyl_types::BlockHash> = None;
    // An ask wakes the follower for its own pass ([`JobAsks`]). The pool's
    // shown-set wake is the other arm: a body becoming shown is not an ask.
    let asks = seat.as_ref().map(|seat| Arc::clone(&seat.asks));
    loop {
        if shared.stopping() {
            break;
        }
        let tip = *tips.borrow_and_update();
        // Read before the pass reaches the pool: this pass's job answers
        // every ask made before this read ([`JobAsks`]).
        let asked = asks.as_deref().map_or(JobAsk::NONE, JobAsks::newest);
        // The list names this tip's seeds before a job on one is posted:
        // the miner's warm loan is granted only on a listed seed.
        if !shared.ranked_now().await {
            break;
        }
        // The pool, before the job, so a template never lists a transaction
        // the tip just mined.
        reconcile(&shared).await;
        if shared.stopping() {
            break;
        }
        if let Some(seat) = seat.as_mut() {
            // A closed watch still holds its last value; it reads as no
            // view from the moment it closes, whichever branch woke us.
            let state = match seat.sync.as_mut() {
                Some(sync) if sync.has_changed().is_ok() => *sync.borrow_and_update(),
                _ => {
                    seat.sync = None;
                    SyncState::NoView
                }
            };
            let mut again = false;
            match (&seat.keys, state) {
                (None, _) => seat.withdraw(NoJob::NoAddress),
                // The miner keeps its job while the next block is arriving
                // (Rick 2026-12-31): it is on the best chain.
                (Some(_), SyncState::Synced | SyncState::Arriving) => {
                    awaited = post(&shared, seat, &postings, asked).await;
                    // [`Unbuilt::Retry`]: one more build at this tip. The
                    // pass reconciles the pool on the way in, and a body
                    // that left is left out. A second retry in this same
                    // build rests as [`Unbuilt::Stuck`]. The next wake
                    // builds once more (`NoJob::transient`).
                    let now = seat.posting.borrow().clone();
                    if let Posting::Withdrawn(NoJob::Unbuilt(Unbuilt::Retry(after))) = now {
                        if extra_for == Some(tip.seq) {
                            seat.withdraw(NoJob::Unbuilt(Unbuilt::Stuck { after }));
                        } else {
                            again = true;
                        }
                    }
                }
                (
                    Some(_),
                    behind @ (SyncState::NoView
                    | SyncState::Behind { .. }
                    | SyncState::Following { .. }),
                ) => seat.withdraw(NoJob::NotSynced(behind)),
            }
            if again {
                extra_for = Some(tip.seq);
                continue;
            }
            extra_for = None;
        }
        shared.followed(tip.seq);
        let sync_changed = async {
            match seat.as_mut().and_then(|seat| seat.sync.as_mut()) {
                Some(sync) => sync.changed().await.is_err(),
                None => std::future::pending().await,
            }
        };
        let seed_built = async {
            match (resident.as_mut(), awaited) {
                (Some(resident), Some(seed)) => {
                    if !seed_built(resident, &seed).await {
                        // The hasher is gone, which only a stop does.
                        std::future::pending::<()>().await;
                    }
                }
                _ => std::future::pending().await,
            }
        };
        let asked_again = async {
            match asks.as_deref() {
                Some(asks) => asks.wake.notified().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            changed = tips.changed() => if changed.is_err() { break },
            () = seed_built => awaited = None,
            () = asked_again => {}
            // The sync owner is gone: nothing says this node is synced
            // any more. That is "behind" — the job is withdrawn on the
            // next pass — not a reason to stop following the chain.
            closed = sync_changed => if closed {
                if let Some(seat) = seat.as_mut() {
                    seat.sync = None;
                }
            },
            () = shared.pending_ready().notified() => {}
            _ = stopping.wait_for(|stop| *stop) => break,
        }
    }
    door.close();
    if let Some(SinkJoin {
        thread,
        close,
        done,
    }) = sink
    {
        // Close the inbox before waiting, so a sink blocked in `recv`
        // wakes while a sender still lives. The closer is not a receiver:
        // the sink's inbox is the one whose drop ends a wait for the door.
        // The wait yields this task: the service task can then answer a
        // queued local arrival, which a sink waits on in `offer_local`.
        // The join is after that answer, so it does not occupy the worker
        // the reply needs.
        close.close();
        if done.await.is_err() {
            tracing::error!("the found-block sink ended without signalling");
        }
        if thread.join().is_err() {
            tracing::error!("the found-block sink panicked");
        }
    }
}

/// Wait until `seed`'s cache is built; `false` when the hasher is gone.
/// The question is asked of the reading the wait is handed
/// ([`shekyl_hasher::Resident::warm`]): the closure runs under the watch's read lock, so
/// it must not borrow the watch, or reach the hasher, again.
async fn seed_built(
    resident: &mut tokio::sync::watch::Receiver<shekyl_hasher::Resident>,
    seed: &shekyl_types::BlockHash,
) -> bool {
    let seed = crate::pow::seedhash(seed);
    resident.wait_for(|now| now.warm(&seed)).await.is_ok()
}

/// Reconcile the pool to the tip, through its owner: the owner judges every
/// entry and every body it parked off its own thread. A reconcile that
/// could not read the chain stops the service; one that left an entry
/// unjudged, or whose tip moved, is asked again at the next tip.
async fn reconcile<P>(shared: &Arc<Shared<P>>)
where
    P: Pow,
{
    let Some(wait) = shared.node_door().and_then(NodeDoor::tip_moved) else {
        return;
    };
    match ask(wait).await {
        Some(Ok(reconciled)) => {
            tracing::debug!(
                recheck = ?reconciled.recheck,
                claims_kept = reconciled.claims_kept,
                kept = reconciled.admitted.len(),
                removed = reconciled.removed.len(),
                "the pool reconciled to the tip"
            );
        }
        None | Some(Err(NotReconciled::Unjudged | NotReconciled::TipMoved)) => {}
        Some(Err(NotReconciled::ChainUnread)) => shared.fail(ServiceFault::PoolChainUnread),
    }
}

/// Build and post the job for the block after the tip (`template`
/// module docs). The ranked list already names the tip's seeds. A seed
/// whose cache is not built yet leaves the current job, and is returned:
/// the follower builds again when it is. A posted job carries `asked`,
/// the newest ask when the pass began ([`JobPost`]).
///
/// The build runs on a blocking thread and asks for no hashing job: one
/// more blocking task than the permits (`shekyl-node`, "Blocking
/// threads").
async fn post<P>(
    shared: &Arc<Shared<P>>,
    seat: &Seated,
    postings: &Postings,
    asked: JobAsk,
) -> Option<shekyl_types::BlockHash>
where
    P: Pow,
{
    let Some(keys) = seat.keys.clone() else {
        seat.withdraw(NoJob::NoAddress);
        return None;
    };
    let now = match shared.pow().clock() {
        Ok(now) => now,
        Err(fault) => {
            tracing::error!("no template: the clock: {fault:?}");
            seat.withdraw(NoJob::Unbuilt(Unbuilt::Clock));
            return None;
        }
    };
    if shared.stopping() {
        return None;
    }
    let reader = Arc::clone(shared);
    let witness = Arc::clone(&seat.witness);
    // Cloned before the build, so a test can replace the hook between wakes.
    #[cfg(test)]
    let between_locks = shared
        .between_locks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let produced = tokio::task::spawn_blocking(move || {
        let snap = reader.store().begin_read().map_err(Unposted::Store)?;
        let params = shekyl_economics::economic_params().clone();
        // The hook is `Send`; the producer calls it on this thread. A
        // concrete closure is what coerces to the producer's trait object.
        #[cfg(test)]
        let pass_hook = between_locks.is_some();
        #[cfg(test)]
        let invoke_between = |pool: &NodeDoor| {
            if let Some(hook) = between_locks.as_deref() {
                hook(pool);
            }
        };
        let producer = Producer {
            rules: reader.rules(),
            keys: &keys,
            params: &params,
            now,
            witness: &witness,
            #[cfg(test)]
            between_locks: if pass_hook {
                Some(&invoke_between)
            } else {
                None
            },
        };
        produce(&snap, &producer, reader.node_door(), |seed| {
            reader.pow().warm(seed)
        })
        .map_err(Unposted::Template)
    })
    .await;
    // A panic in the producer is a defect, not a reason to take the
    // follower down with it: the job goes, and the service stops on it as
    // it does on any end of the follower. The workspace's dev and release
    // profiles abort on panic, so this arm is reached only where a panic
    // unwinds (the test profile).
    let produced = match produced {
        Ok(produced) => produced,
        Err(join) => {
            tracing::error!("the template producer panicked: {join}");
            seat.withdraw(NoJob::Unbuilt(Unbuilt::ProducerPanicked));
            shared.fail(ServiceFault::FollowerEnded);
            return None;
        }
    };
    let produced = match produced {
        Ok(produced) => produced,
        Err(unposted) => {
            let awaited = match &unposted {
                Unposted::Template(NoTemplate::SeedNotWarm { seed }) => Some(*seed),
                _ => None,
            };
            if let Some(why) = unposted.apply(shared) {
                seat.withdraw(why);
            }
            return awaited;
        }
    };
    tracing::debug!(
        height = produced.job.height.to_raw(),
        bodies = produced.transactions.len(),
        block_weight = produced.block_weight,
        coinbase_weight = produced.coinbase_weight,
        block_reward = produced.block_reward.to_raw(),
        "posted the template"
    );
    // The sink reads the body list by generation, and a reader of what was
    // posted reads the job, from this one insert. It happens before
    // `publish` returns, so a block the miner finds on this job cannot
    // observe an empty list. `publish` takes the board's lock, not this
    // one; the sink takes this one and not the board's.
    let mut kept = postings.lock().unwrap_or_else(PoisonError::into_inner);
    let generation = seat.board.publish(produced.job.clone());
    kept.insert(
        generation,
        KeptPosting {
            job: produced.job,
            bodies: produced.transactions,
            section: produced.section,
        },
    );
    while kept.len() > KEPT_JOBS {
        kept.pop_first();
    }
    drop(kept);
    // One publication: the board already holds the job, and the watch
    // carries the ask this pass read. A waiter cannot see the ask on an
    // older post.
    seat.posting
        .send_replace(Posting::Posted(JobPost { generation, asked }));
    None
}

/// Why a pass posted nothing.
enum Unposted {
    Store(StoreError),
    Template(NoTemplate),
}

impl Unposted {
    /// A store fault or a corrupt store ends the service, as it does for
    /// any other reader; a chain fault in the pool's selection is the
    /// pool's chain fault. Returns the
    /// reason to withdraw the job with, or `None` to leave it (a seed the
    /// slots do not hold yet).
    fn apply<P>(self, shared: &Shared<P>) -> Option<NoJob>
    where
        P: Pow,
    {
        let why = |kind: Unbuilt| Some(NoJob::Unbuilt(kind));
        match self {
            Self::Store(store)
            | Self::Template(
                NoTemplate::Facts(FactsStop::Read(ViewRead::View(store)))
                | NoTemplate::Claim(ClaimStop::Store(store))
                | NoTemplate::Section(Fault::View(store)),
            ) => {
                shared.fail(ServiceFault::Store(store));
                why(Unbuilt::StoreFault)
            }
            Self::Template(NoTemplate::Facts(FactsStop::Read(read @ ViewRead::Corrupt(_)))) => {
                crate::service::record_store_read(shared, read);
                why(Unbuilt::StoreCorrupt)
            }
            Self::Template(NoTemplate::Claim(ClaimStop::Corrupt { height, corrupt })) => {
                shared.fail(ServiceFault::Corrupt { height, corrupt });
                why(Unbuilt::StoreCorrupt)
            }
            Self::Template(NoTemplate::Selection(fault)) => {
                shared.fail(ServiceFault::Pool(PoolFault::Chain(fault)));
                why(Unbuilt::Selection)
            }
            // The section's reads are the snapshot's, as the facts are: a
            // store fault stops the service, and so does a corrupt set.
            Self::Template(NoTemplate::Section(Fault::Corrupt(corrupt))) => {
                crate::service::record_store_read(shared, ViewRead::Corrupt(corrupt));
                why(Unbuilt::StoreCorrupt)
            }
            Self::Template(NoTemplate::Section(Fault::Stale(stale))) => {
                tracing::error!("no template: the section's read went stale: {stale}");
                why(Unbuilt::StoreCorrupt)
            }
            Self::Template(NoTemplate::SeedNotWarm { .. }) => None,
            Self::Template(NoTemplate::Facts(FactsStop::NoNextHeight { tip })) => {
                tracing::error!("no template: the tip {tip:?} is the last height there is");
                why(Unbuilt::LastHeight)
            }
            Self::Template(NoTemplate::Claim(ClaimStop::Moved)) => {
                tracing::error!(
                    "no template: a seed block is not on the snapshot it was read from"
                );
                why(Unbuilt::SeedMissing)
            }
            Self::Template(NoTemplate::Random(error)) => {
                tracing::error!("no template: the OS random source failed: {error}");
                why(Unbuilt::Random)
            }
            Self::Template(NoTemplate::Build(error)) => {
                tracing::error!("no template: {error}");
                why(Unbuilt::Pricing)
            }
            Self::Template(NoTemplate::PoolOnAnotherTip) => {
                tracing::debug!("no template: the pool was judged against another tip");
                why(Unbuilt::Retry(Rebuild::PoolOnAnotherTip))
            }
            Self::Template(NoTemplate::BodyGone) => {
                tracing::debug!("no template: a listed body left the pool between the locks");
                why(Unbuilt::Retry(Rebuild::BodyGone))
            }
            Self::Template(NoTemplate::NoNonceSlot) => {
                tracing::error!("no template: the coinbase reserves no extra nonce");
                why(Unbuilt::NoNonceSlot)
            }
        }
    }
}

#[cfg(test)]
mod ask_order_tests {
    use super::{JobAsk, JobAsks, JobPost, NoJob, Posting};

    /// A post satisfies the ask its pass read, and every earlier ask, and
    /// no later one. [`JobAsk::NONE`] is not an ask a caller holds.
    ///
    /// Red edit: [`JobAsk::satisfies`] compares with `>`, so the ask the
    /// pass read is no longer satisfied.
    #[test]
    fn a_post_satisfies_the_ask_its_pass_read_and_every_earlier_one() {
        let asks = JobAsks::default();
        let first = asks.ask();
        let second = asks.ask();
        let posted = Posting::Posted(JobPost {
            generation: shekyl_miner::JobBoard::new().withdraw(),
            asked: second,
        });
        assert!(posted.answers(first), "an earlier ask");
        assert!(posted.answers(second), "the ask the pass read");
        assert!(
            !posted.answers(asks.ask()),
            "an ask made after the pass read"
        );
        assert!(!posted.answers(JobAsk::NONE), "no caller holds none");
        assert!(
            !Posting::Withdrawn(NoJob::Starting).answers(first),
            "a withdrawal answers nothing"
        );
    }
}

#[cfg(test)]
#[path = "seed_wait_tests.rs"]
mod seed_wait_tests;
