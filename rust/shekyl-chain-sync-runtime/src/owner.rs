// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The sync owner (CS-3 §4.3): one task on its own runtime row, named
//! `chain-sync`, holding the one [`Model`]. Nothing else holds it.
//!
//! The owner turns what the session layer ([`crate::port`]), the executor,
//! the entry's tickets, the tip watch, the latch and the timing engine
//! report into [`Event`]s, hands each to the model with a fresh store
//! snapshot as `main`, and runs the commands that come out, in order.
//!
//! - **Sessions** are `Session`s. [`SocketId`] does not order itself, and
//!   the model's maps need an order. `Session` orders by the admission
//!   number, and that order carries no meaning: draws are uniform over the
//!   set. The entry's [`SessionId`] is that number, and only at the door.
//!   The owner reaches a session through the [`Established`] the layer
//!   handed it, which it keeps until the layer reports the close: only an
//!   established session is ever sent to, by type (brief §2 rule 2).
//! - **`now`** is the timing engine's clock as an [`Instant`]. Deadlines
//!   go to the engine as ticks on that same clock, and come back as
//!   [`Event::Deadline`]. The engine holds one deadline per owner, so the
//!   owner arms the earliest of its own and keeps the rest.
//! - **The wall** is the substrate's clock, read once per event.
//! - **Serving** a request reads the store on a blocking thread. The
//!   request's [`Taken`] is held until the answer is sent, so a session
//!   has at most one request being served, and its next frame waits in
//!   the transport and not in this task (brief §7.7: one message
//!   outstanding per session). The permit bounds what waits. It does not
//!   schedule this task.
//! - **Turns.** Stop comes first. Then a proof, an entry reply, or a
//!   served response, then the tip and the latch, then one peer message.
//!   Peer bytes do not sit ahead of work this node has already finished.
//!   A deadline does not pass peer messages already queued, because one
//!   of them may be the response it would abandon (`on_headers` closes a
//!   session whose request the deadline already cleared). When the clock
//!   fires, those messages are taken and then the deadline runs. An input
//!   that ends the owner stops that take: what is queued behind it stays
//!   unread, and the deadline does not run.
//! - **Claims** arrive decoded: the session layer reads the handshake and
//!   the timed sync in both directions and hands the peer's sync payload
//!   here ([`Inbound::Claim`]). There is no claim tap.
//! - **Announcements** (2008, `NOTIFY_NEW_COMPACT_BLOCK`) are the model's
//!   [`Event::Announce`]. `RequestMissingTxs` is sent as our own 2009, and
//!   a peer's 2009 is served from the store like a header or body request
//!   ([`crate::serve::serve_missing_txs`]): its faults close the session.
//! - **Relay** is the model's decision ([`Command::Relay`]): a block that
//!   connected as the new tip while this node, with it, is not `Behind`,
//!   however it arrived. The owner builds that compact announcement (the
//!   block and its bundle references, no transactions) and sends it as 2008 to every
//!   established session but the one that supplied it. A block no session
//!   supplied, such as one this node mined, goes to every established
//!   session.
//! - **Bundles** (2015–2017, [`crate::bundles`]) travel between queues. A
//!   peer's 2015 whose body is its reference's goes to the queue's
//!   admission through the door, off this task, with its permit held to
//!   the verdict; a bundle the queue admitted goes on as 2015 to every
//!   established session but its supplier, once. A bundle this node filed
//!   is read from the store: the door's wake ([`FiledSignal`]) carries
//!   nothing, and the owner sends each of this node's own open bundles
//!   ([`ReadSnapshot::own_bundles`](shekyl_chain_store::store::ReadSnapshot::own_bundles))
//!   that it has not yet relayed to every established session. A session
//!   this node dialed is also sent every own open bundle it has not had
//!   each time it states its height (its claim), so a bundle filed with no
//!   peer, or with peers the relay gate held back, reaches a peer dialed
//!   later. Only this node's own bundles are ever sent again, and never on
//!   a session the peer opened (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5,
//!   "Resend"; the tag of `SCS-P28`). A 2016 is served from the body store
//!   like any other request. When the
//!   model asks for a block's bundle bodies (`RequestBundleBodies`), what
//!   the body store holds goes back at once and the rest is asked of the
//!   sender as 2016; its 2017 answers the ask whose request id it
//!   carries and is accepted body by body.
//! - **Places** are the session's, handed to this task when the session is
//!   established and held by it alone (`SESSION_OWNER_ROUND.md`, `LO-1`):
//!   one per request each command may have in flight, and two for each
//!   notice. A request is sent in its command's place with a [`SyncKey`]
//!   saying what it asked; the reply comes back with that key and the
//!   place, and is matched by nothing else (`LO-2`). A notice's place comes
//!   back when its last cell is cut. The model does not emit a header or
//!   body request with no place. One it did emit that finds none was not
//!   sent: a body request is told back as unsent and its span leaves, and a
//!   header request's deadline is armed, which ends the wait and closes
//!   nobody. A 2009 or a 2016 with no place is not sent, and the model is
//!   told. A reply to a header place the model is not judging frees that
//!   place. A reply to any other
//!   request the model does not await is dropped, with no fault to the
//!   peer. A place dropped unspent closes its session, so every place is
//!   spent, held, or dropped with the session's seat once it has closed.
//!   When this task ends its seats drop, and each session it still held
//!   closes as this node's own close.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_chain_ingest::connector::{BundleOffered, FiledSignal};
use shekyl_chain_ingest::service::{
    Alarm, ArrivalTag, BoundArrival as EntryArrival, Door, Frontier, Reply, SessionId,
};
use shekyl_chain_ingest::{ChainRules, TipChanged};
use shekyl_chain_rules::{DrawableMemo, Tip};
use shekyl_chain_store::codec::FiledMark;
use shekyl_chain_store::codec::FollowingDegraded;
use shekyl_chain_store::store::{ChainStore, MarkedBundle, OwnBundles, SnapshotView};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_draw_rng::RelayRng;
use shekyl_levin::{
    CoreSyncData, NewCompactBlock, PortableMap, RequestBodies, RequestBundleBodies,
    RequestCompactMissingTx, RequestHeaders,
};
use shekyl_p2p_session::{
    Answered, Asked, Asking, Bodies, BodiesAsk, Bundle, BundleBodies, BundleBodiesAsk, BundleKey,
    ClaimCarrier, CloseCause, CloseKind, CompactBlock, Encoded, EncodedReply, Established, Handed,
    Headers, MissingTxs, NoticeKind, Reply as Answer, RequestKind, RequestPlace, SocketId,
    SyncInbound, SyncPlace, SyncPlaces, Taken,
};
use shekyl_runtime::{Pool, RuntimeBudget, ThreadName};
use shekyl_timing_engine::{Clock, OwnerHandle, Tick};
use shekyl_transport_layer::{declaration, Assessment, Direction};
use shekyl_types::{BlockHash, BlockHeight, ChainCount, PrunableHash, Timestamp};
use shekyl_warning::{Edge, Weighing};
use shekyl_wire::{BlockBody, TxBody};
use tokio::sync::{mpsc, watch};
use tracing::Instrument;

use crate::bundles::{relay_message, relayed, serve_bundle_bodies};
use crate::caps::{read_bodies_cap, stall_cause, CapDisposition, CapNotRead};
use crate::clock::{spoken, ClockWatch, Moment};
use crate::executor::{Executor, ProveFault};
use crate::outcome;
use crate::port::Inbound;
use crate::relay;
use crate::serve::{
    serve_bodies, serve_headers, serve_missing_txs, MissingTxsRefused, MissingTxsServed,
};
use crate::session::Session;
use crate::transit::{micros, Transit};
use crate::warning::Warnings;
use shekyl_chain_sync::{
    AheadOfClock, BoundArrival, ClaimError, Command, CommandTables, Declaration, Event, Job,
    Outcome, PeerClaim, Proved, Requesting, SpanOn, Sync as Model, SyncState, SyncView,
    UnsentCause,
};

/// The owner row's name in the thread ledger.
pub const ROW_NAME: &str = "chain-sync";

/// What the owner is built from.
pub struct OwnerParts<C: Clock + Clone, R> {
    /// The store `main` is read from, and served from.
    pub store: Arc<ChainStore>,
    /// The ingest entry.
    pub door: Door,
    /// The connector's latch writer.
    pub alarm: Alarm,
    /// `TipChanged`.
    pub tips: watch::Receiver<TipChanged>,
    /// The `following_degraded` latch.
    pub latch: watch::Receiver<Option<FollowingDegraded>>,
    /// The prove jobs' runner.
    pub executor: Arc<Executor>,
    /// The owner's registration on the timing engine, class `Sync`.
    pub timer: OwnerHandle<C>,
    /// The rule schedule.
    pub rules: ChainRules,
    /// Whether the model requests anything from peers: the regtest
    /// `dev-sync` row. It still serves, relays and publishes when `Off`.
    pub requesting: Requesting,
    /// The operator's declaration of the node's network, read from the
    /// configuration once at open (CS-Q2 step 8).
    pub declaration: Declaration,
    /// The daemon's draw source.
    pub rng: R,
    /// The session layer's calls, as [`crate::port::port`] hands them over.
    /// The port precedes every session, so no session's messages are lost
    /// before this task runs. The sender gone is the port dropped: the
    /// session layer is gone, and the owner ends.
    pub inbound: mpsc::UnboundedReceiver<Inbound>,
    /// Where the derived sync state is published (CS-Q2 step 8), which the
    /// RPC's facts, the miner's follower and the relay gate read. The owner
    /// is its only publisher: the node hands this sender over and keeps a
    /// receiver. [`spawn`] publishes the declaration's state at open
    /// before it returns. Every exit publishes [`SyncState::NoView`] and
    /// drops the sender, so the watch closes on that state.
    pub state: watch::Sender<SyncState>,
    /// Where the header frontier is published for the ingest's ranked
    /// list (`RANDOMX_CACHE_ACTOR.md` §5.1): the seed and the proven work
    /// of the run with the most of it. The node creates the channel before
    /// either service starts and hands the ingest the receiver. Dropped
    /// when the owner ends, which the ingest reads as no frontier.
    pub frontier: watch::Sender<Option<Frontier>>,
}

/// The running owner.
#[must_use = "stop the owner from outside its pool"]
pub struct Running {
    pool: Pool,
    executor: Arc<Executor>,
    stop_tx: watch::Sender<bool>,
    state: watch::Receiver<SyncState>,
    alarm: watch::Receiver<bool>,
    view: watch::Receiver<SyncView<SocketId>>,
    clock: watch::Receiver<Option<Duration>>,
    ended: watch::Receiver<Option<Ended>>,
    /// A test asks the task to publish. Production has no sender: the
    /// task publishes only what the model derives. `cfg(test)` does not
    /// cross into `shekyl-node`'s tests, so that crate enables
    /// `publish-for-test` from its dev-dependency edge.
    #[cfg(any(test, feature = "publish-for-test"))]
    publish_tx: mpsc::UnboundedSender<SyncState>,
}

impl Running {
    /// How the owner's task ended, once it has: `None` while it runs. The
    /// value stays after the task, so a reader that looks late still sees
    /// the cause.
    #[must_use]
    pub fn ended(&self) -> watch::Receiver<Option<Ended>> {
        self.ended.clone()
    }

    /// The published sync state (CS-Q2 step 8's consumers read this).
    #[must_use]
    pub fn state(&self) -> watch::Receiver<SyncState> {
        self.state.clone()
    }

    /// Whether the model reads the latch as set.
    #[must_use]
    pub fn alarm(&self) -> watch::Receiver<bool> {
        self.alarm.clone()
    }

    /// The model's view (CS-5 §7), published after every event: what
    /// `sync_status` renders. A session is named by its admission id.
    #[must_use]
    pub fn view(&self) -> watch::Receiver<SyncView<SocketId>> {
        self.view.clone()
    }

    /// How far behind this node's clock appears to be, from the headers
    /// its dialed peers were refused for; `None` when nothing says it is.
    /// For the operator to read. Nothing in the node acts on it.
    #[must_use]
    pub fn clock_behind(&self) -> watch::Receiver<Option<Duration>> {
        self.clock.clone()
    }

    /// Ask the task to stop, without joining it.
    ///
    /// The session layer may close in the same breath. The task, and the
    /// guard that reports its end, read this first, so that close is a
    /// stop.
    pub fn request_stop(&self) {
        self.stop_tx.send_replace(true);
    }

    /// Ask the task to publish `state`. The task is the only publisher.
    ///
    /// A test sets the state the follower reads before any session
    /// exists. A send after the task has ended is ignored.
    #[cfg(any(test, feature = "publish-for-test"))]
    pub fn publish_for_test(&self, state: SyncState) {
        let _gone = self.publish_tx.send(state);
    }

    /// Stop the owner and wait at most `timeout` for its blocking work.
    /// Call it from outside the owner's pool.
    pub fn stop(self, timeout: Duration) {
        self.executor.stop();
        self.request_stop();
        self.pool.shutdown(timeout);
    }
}

/// Start the owner on its own row, in the caller's tracing span.
///
/// [`Running::stop`] stops the executor too, so a job's wait for a cache
/// or a permit ends with the owner. The row's blocking-thread cap is
/// derived: the hasher's permits. A prove job is one blocking task, whose
/// lanes are scoped threads of its own and not this row's, and serving
/// queues on the same threads. The workers are one: the owner is one task.
///
/// # Errors
///
/// The runtime could not be built.
pub fn spawn<C, R>(parts: OwnerParts<C, R>) -> std::io::Result<Running>
where
    C: Clock + Clone + Send + Sync + 'static,
    R: RelayRng + Send + 'static,
{
    let blocking = std::num::NonZeroUsize::new(parts.executor.permits())
        .unwrap_or(std::num::NonZeroUsize::MIN);
    let name = ThreadName::new(ROW_NAME).expect("a fixed name");
    let pool = shekyl_runtime::runtime(
        RuntimeBudget {
            workers: std::num::NonZeroUsize::MIN,
            blocking,
        },
        &name,
    )?;
    // The state at open is the owner's first publish (CS-Q2 step 8), made
    // before this returns, so a reader of the node just opened reads it.
    parts.state.send_replace(parts.declaration.state_at_open());
    let state = parts.state.subscribe();
    let (alarm_tx, alarm) = watch::channel(false);
    let (view_tx, view) = watch::channel(SyncView::empty());
    let (clock_tx, clock) = watch::channel(None);
    let (stop_tx, stop_rx) = watch::channel(false);
    let (ended_tx, ended) = watch::channel(None);
    #[cfg(any(test, feature = "publish-for-test"))]
    let (publish_tx, publish_rx) = mpsc::unbounded_channel();
    let executor = Arc::clone(&parts.executor);
    // The owner's log lines carry the span it was started in.
    let published = Published {
        alarm_tx,
        view_tx,
        clock_tx,
    };
    let end_state = parts.state.clone();
    pool.spawn(
        reported(
            end_state,
            ended_tx,
            stop_rx.clone(),
            run(
                parts,
                published,
                stop_rx,
                #[cfg(any(test, feature = "publish-for-test"))]
                publish_rx,
            ),
        )
        .instrument(tracing::Span::current()),
    );
    Ok(Running {
        pool,
        executor,
        stop_tx,
        state,
        alarm,
        view,
        clock,
        ended,
        #[cfg(any(test, feature = "publish-for-test"))]
        publish_tx,
    })
}

/// How the owner's task ended ([`Running::ended`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// [`Running::stop`] asked it to, or [`Running::request_stop`] did
    /// before the session layer closed under it.
    Stopped,
    /// It ended on its own. A daemon whose owner ends this way never
    /// syncs again, so the daemon stops with [`EndCause::text`].
    Failed(EndCause),
}

/// Why the owner's task ended on its own.
///
/// The daemon's stop latch records the variant. Callers match it;
/// [`Self::text`] is the prose the daemon's error line quotes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndCause {
    /// The task unwound before an exit set a cause.
    Panicked,
    /// The port's sender went: the session layer dropped the owner.
    PortClosed,
    /// The process timing engine went.
    EngineClosed,
    /// The connector's tip watch closed.
    TipWatchClosed,
    /// The latch watch closed.
    LatchWatchClosed,
    /// A prove job could not judge an item: a hash asked under a seed the
    /// job did not borrow, or a clock before the epoch. A defect of this
    /// node, not a verdict on a header, and planning the item again meets
    /// it again.
    ProofUnjudged(ProveFault),
}

impl EndCause {
    /// The prose of this cause. The daemon's error line quotes it.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Panicked => "the sync owner's task panicked",
            Self::PortClosed => "the session layer dropped the sync owner",
            Self::EngineClosed => "the timing engine closed",
            Self::TipWatchClosed => "the connector's tip watch closed",
            Self::LatchWatchClosed => "the latch watch closed",
            Self::ProofUnjudged(fault) => fault.text(),
        }
    }
}

impl std::fmt::Display for EndCause {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // With the seeds, which the prose alone does not carry.
            Self::ProofUnjudged(fault) => fault.fmt(formatter),
            Self::Panicked
            | Self::PortClosed
            | Self::EngineClosed
            | Self::TipWatchClosed
            | Self::LatchWatchClosed => formatter.write_str(self.text()),
        }
    }
}

/// Reports the owner task's end, however it ends: a stop, a closed input
/// and a panic alike.
///
/// Every exit publishes [`SyncState::NoView`] and then drops this sender.
/// Facts and the follower read a closed watch as `NoView`; a reader that
/// only borrows sees the publish. The task holds the last sender, so the
/// watch closes when the guard drops. It always sends [`Ended`] on
/// [`Running::ended`]: [`reported`] builds it before the task is first
/// polled and sets `how` from the end [`run`] returns, and an unwind or a
/// cancel leaves [`EndCause::Panicked`]. Once a stop was asked, the end is
/// [`Ended::Stopped`] whatever `how` says: [`Running::stop`] shuts the
/// owner's runtime down, which can cancel the task before it reads the
/// request or before it is polled at all, and the session layer can close
/// before the task polls.
struct EndGuard {
    state: watch::Sender<SyncState>,
    ended: watch::Sender<Option<Ended>>,
    stop: watch::Receiver<bool>,
    how: Ended,
}

impl Drop for EndGuard {
    fn drop(&mut self) {
        self.state.send_replace(SyncState::NoView);
        let how = if *self.stop.borrow() {
            Ended::Stopped
        } else {
            self.how
        };
        self.ended.send_replace(Some(how));
    }
}

/// The owner's task: `body` under an [`EndGuard`] built here, outside the
/// task, so the guard exists from the moment the task is spawned.
///
/// A runtime shut down before its worker polls the task drops the task
/// unpolled. A guard built inside the task would not exist yet, its
/// sender would drop without a send, and [`Running::ended`] would read
/// `None` for good: a stopped owner that never says it stopped. A stop
/// soon after [`spawn`] meets that: the loopback harness's
/// `an_owner_asked_to_stop_reports_a_stop` calls [`Running::stop`] before
/// the owner's first poll.
fn reported<F>(
    state: watch::Sender<SyncState>,
    ended: watch::Sender<Option<Ended>>,
    stop: watch::Receiver<bool>,
    body: F,
) -> impl std::future::Future<Output = ()>
where
    F: std::future::Future<Output = Ended>,
{
    let end = EndGuard {
        state,
        ended,
        stop,
        how: Ended::Failed(EndCause::Panicked),
    };
    async move {
        // The whole guard moves in: a block that captured only `how` would
        // leave the guard here, to report an end as this returns.
        let mut end = end;
        end.how = body.await;
    }
}

/// The watches the owner publishes on beside the node's state.
struct Published {
    alarm_tx: watch::Sender<bool>,
    view_tx: watch::Sender<SyncView<SocketId>>,
    clock_tx: watch::Sender<Option<Duration>>,
}

/// What the owner's own spawned work reports back.
enum Input {
    Proven {
        job: Job,
        results: Vec<Proved>,
    },
    /// A prove job could not judge an item ([`ProveFault`]): the owner
    /// ends.
    Unjudged(ProveFault),
    Entry {
        tag: u64,
        reply: Reply,
    },
    Served {
        session: Session,
        served: Served,
    },
    /// The queue's verdict on a bundle a session relayed, with the 2015
    /// that relays it on when it was queued.
    BundleOffered {
        session: Session,
        h: BlockHeight,
        offered: Result<BundleOffered, String>,
        relay: Option<Encoded<Bundle>>,
    },
    /// The latch write a `RaiseAlarm` asked for was refused.
    AlarmRefused,
}

/// What a deadline on the owner's timer wakes.
#[derive(Clone, Copy, Debug)]
enum Wake {
    /// A request's or a draw's deadline: [`Event::Deadline`].
    Request(Session, u64),
    /// A refused latch write's retry: [`Event::AlarmRetry`].
    AlarmRetry,
    /// The standing warnings are weighed again ([`Warnings::next_wake`]).
    Warnings,
}

/// An offer waiting on the entry.
struct Offered {
    /// The session that served the body.
    session: Session,
    /// A body this node requested. An announcement is not. An oversize
    /// solicited body invalidates its header; an oversize announcement
    /// does not. Relay does not read this: the model decides that.
    solicited: bool,
    /// The block the offer names. A switch is a connect when this is the
    /// chain's new tip, and [`Outcome::Noted`] otherwise.
    hash: BlockHash,
    /// When it was offered: the entry's answer is timed from here.
    at: Instant,
}

/// A request a session sent this node.
enum ServeRequest {
    Headers(RequestHeaders),
    Bodies(RequestBodies),
    MissingTxs(RequestCompactMissingTx),
    BundleBodies(RequestBundleBodies),
}

/// Encode an answer on the serving thread, so the owner's task sends it
/// without encoding.
fn encode_reply(reply: &Answer) -> Result<EncodedReply, String> {
    reply.encode().map_err(|err| err.to_string())
}

/// Encode a notice once, for every session it goes to.
fn encode_notice<C: NoticeKind>(notice: &C::Payload) -> Result<Encoded<C>, String> {
    Encoded::<C>::encode(notice).map_err(|err| err.to_string())
}

/// A body request the owner did not send, told to the model after the
/// batch that planned it.
enum UnsentNotice {
    /// Its answer's cap did not read. The fault stays with the notice
    /// until the model has applied it, and is bound to the fork the model
    /// marks then ([`Owner::note_branch_stall`]), so the stall line names
    /// the read of the branch it stalls.
    Cap {
        session: Session,
        request: u64,
        on: SpanOn,
        disposition: CapDisposition,
        fault: Box<CapNotRead>,
    },
    /// The session had no body place when the batch reached it. The
    /// model plans one span a call, into a place the table showed, and a
    /// batch defers every call back into the model until it has run
    /// ([`Owner::event`]), so this is a broken invariant, logged as an
    /// error. The model drops the span and blames nobody.
    NoPlace { session: Session, request: u64 },
}

impl UnsentNotice {
    fn event(&self) -> Event<Session> {
        match *self {
            Self::Cap {
                session,
                request,
                disposition,
                ..
            } => match disposition {
                CapDisposition::Store => Event::Unsent {
                    session,
                    request,
                    cause: UnsentCause::Store,
                },
                CapDisposition::Branch => Event::Unsent {
                    session,
                    request,
                    cause: UnsentCause::Branch,
                },
                CapDisposition::Refused { block, verdict } => Event::ClaimRefused {
                    session,
                    request,
                    block,
                    verdict,
                },
            },
            Self::NoPlace { session, request } => Event::Unsent {
                session,
                request,
                cause: UnsentCause::NoPlace,
            },
        }
    }
}

/// Where the owner is in handing the model its events.
///
/// [`Batch::Open`]: nothing is being delivered. [`Owner::event`] and
/// [`Owner::room`] start the delivery loop ([`Owner::drain`]).
/// [`Batch::Delivering`]: the loop is between batches, handing the model
/// the next thing raised. [`Batch::Draining`]: [`Owner::commands`] is
/// running one batch and keeps what it raises. The queue exists only while
/// the batch runs, and it leaves with the batch, as the loop's next frame:
/// there is no batch that has run and still holds what it raised, and no
/// call back into the model from inside a batch.
enum Batch {
    /// Nothing is being delivered.
    Open,
    /// The delivery loop is running, between batches.
    Delivering,
    /// [`Owner::commands`] is running one batch, and this is what it has
    /// raised.
    Draining(Raised),
}

/// What one draining batch raised for the model, in the order it was raised.
struct Raised {
    items: Vec<RaisedItem>,
}

/// One thing a batch raised for the model.
enum RaisedItem {
    /// An event, delivered as it was raised.
    Event(Event<Session>),
    /// A body request the batch did not send, told to the model with the
    /// read that refused it ([`UnsentNotice`]).
    Unsent(UnsentNotice),
    /// A sample of the door's room. Taken when the loop reaches it, not
    /// when the sample was asked for: the door can still seat or return a
    /// span while the rest of the batch runs.
    Room,
}

impl Raised {
    fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Queue `item` behind what the batch raised before it.
    ///
    /// A room sample reads the door when the loop reaches it. Two asks
    /// with nothing raised between them read that same door, so the
    /// second ask, sitting beside the first, is the same sample. A sample
    /// a later batch asks for, while this batch's items are delivered, is
    /// in that batch's own queue.
    fn push(&mut self, item: RaisedItem) {
        if matches!(item, RaisedItem::Room) && matches!(self.items.last(), Some(RaisedItem::Room)) {
            return;
        }
        self.items.push(item);
    }
}

/// The fault of the branch the model has marked uncapped. Kept only while
/// [`Model::uncapped`](shekyl_chain_sync::Sync::uncapped) names `fork`: the
/// stall line reads one value, and a mark that moved or cleared drops it.
struct NamedStall {
    fork: BlockHeight,
    fault: CapNotRead,
}

/// The answer to the body request `request`, served as `served`. One this
/// node cannot serve is still answered, every hash missed: the asker holds
/// the request's place on the session until an answer comes.
fn answer_bodies(
    request: &RequestBodies,
    served: Result<shekyl_levin::ResponseBodies, String>,
) -> Result<EncodedReply, String> {
    served
        .and_then(|response| encode_reply(&Answer::Bodies(response)))
        .or_else(|err| {
            tracing::error!(%err, "a body request is answered with every hash missed");
            encode_reply(&Answer::Bodies(shekyl_levin::ResponseBodies {
                bodies: Vec::new(),
                deferred: Vec::new(),
                missed_ids: request.hashes.clone(),
            }))
        })
}

/// The answer to a bundle body request, served as `served`. One this node
/// cannot serve is still answered, with nothing (`SCS-P27`), as
/// [`answer_bodies`].
fn answer_bundle_bodies(
    served: Result<shekyl_levin::ResponseBundleBodies, String>,
) -> Result<EncodedReply, String> {
    served
        .and_then(|response| encode_reply(&Answer::BundleBodies(response)))
        .or_else(|err| {
            tracing::error!(%err, "a bundle body request is answered with nothing");
            encode_reply(&Answer::BundleBodies(shekyl_levin::ResponseBundleBodies {
                bodies: Vec::new(),
            }))
        })
}

/// What serving one request came to. Every request is answered or its
/// session is closed: a request left unanswered would hold its place on
/// the peer's side until the peer's own deadline closed the session.
enum Served {
    /// The answer, encoded.
    Reply(EncodedReply),
    /// This node could not answer: its store did not read, or the answer
    /// did not encode. The session closes, and no fault is the peer's.
    Failed,
    /// The request was the peer's fault: the session closes.
    Close(MissingTxsRefused),
}

/// What this node asked a session: the key a request is sent with, back
/// with its reply (`LO-2`). The link layer matches a reply to its request
/// by the id the request went under; this is what the owner needs to hand
/// the reply on.
enum Out {
    /// A 2011, and the model's id for it.
    Headers(u64),
    /// A 2013, and the model's id for it.
    Bodies(u64),
    /// A 2009, and the block it asked about.
    MissingTxs(BlockHash),
    /// A 2016.
    Bundles(BundleAsk),
}

/// The key chain sync asks a session with: what the request asked, back
/// with its reply. The session holds it in the request's entry and never
/// reads it (`LO-2`).
pub struct SyncKey(Out);

impl std::fmt::Debug for SyncKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SyncKey")
    }
}

/// An established session as this owner holds it: the handle it closes
/// through, and the places it sends in. Dropped when the session layer
/// says the session closed, and not before: a place dropped on a live
/// session closes it.
struct Seat {
    handle: Established,
    places: SyncPlaces<SyncKey>,
}

/// The sessions' places, as the model's header and body planners ask
/// them: a session has room for a 2013, or a 2011, when this owner holds
/// a place for one on it. A session this owner does not hold has no room.
struct Tables<'a>(&'a BTreeMap<Session, Seat>);

impl CommandTables<Session> for Tables<'_> {
    fn has_room_for_bodies(&self, session: Session) -> bool {
        self.0
            .get(&session)
            .is_some_and(|seat| !seat.places.bodies.is_empty())
    }

    fn header_places(&self, session: Session) -> usize {
        self.0
            .get(&session)
            .map_or(0, |seat| seat.places.headers.len())
    }
}

/// Why a request was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unasked {
    /// The session is held and had no place for it: nothing was sent,
    /// and the session keeps its standing. Only a request the model does
    /// not plan against the tables (a 2016, a 2009) should meet this: the
    /// header and body planners ask for a place first ([`Tables`]). A
    /// header or body request that meets it is logged as an error, and
    /// its wait is still ended ([`Sent::NoPlace`]).
    NoRoom,
    /// Its payload did not encode: no bytes were built, nothing was sent,
    /// and the place stays with this owner.
    DoesNotEncode,
    /// The session is not held: the session layer said it closed.
    Gone,
}

/// What came of sending one of the model's requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    /// It went out.
    Out,
    /// The session's table had no place for it ([`Unasked::NoRoom`]):
    /// nothing went out, the session is still held, and the model is
    /// still waiting on it.
    NoPlace,
    /// It did not go out and the model waits on nothing: the payload did
    /// not encode, and the model has forgotten it, or the session is gone.
    Not,
}

/// What the owner keeps beside the model.
struct Owner<C: Clock + Clone, R> {
    sync: Model<Session, Box<dyn Fn(BlockHeight) -> shekyl_chain_rules::RuleSet + Send>>,
    store: Arc<ChainStore>,
    door: Door,
    alarm: Alarm,
    executor: Arc<Executor>,
    timer: Arc<OwnerHandle<C>>,
    rng: R,
    inputs: mpsc::UnboundedSender<Input>,
    /// Engine ticks to the wakes due then.
    deadlines: BTreeMap<Tick, Vec<Wake>>,
    armed: Option<Tick>,
    /// The engine clock's origin, read once at start.
    base: (Instant, Tick),
    /// Offered arrivals, by tag.
    offered: HashMap<u64, Offered>,
    /// The request each session has being served: the lease the session
    /// layer handed it with, and the request to answer. The lease drops
    /// when the answer is sent, which is when the session reads its next
    /// message (module docs).
    serving: HashMap<Session, (Taken, Asked)>,
    /// Header and body requests in flight, and seat waits. Records the
    /// profile is timed from. Nothing the owner decides reads them.
    transit: Transit,
    /// The established sessions, as the session layer handed them, with
    /// this owner's places on each. The owner sends to these and no other:
    /// there is no place on a session whose handshake has not completed.
    sessions: BTreeMap<Session, Seat>,
    seats: Option<usize>,
    /// [`Batch::Open`] outside the delivery loop, [`Batch::Delivering`]
    /// inside it between batches, and [`Batch::Draining`] while
    /// [`Self::commands`] runs one, holding what the batch raises.
    batch: Batch,
    /// The header frontier, published for the ingest's ranked list after
    /// each batch of commands (`RANDOMX_CACHE_ACTOR.md` §5.1). The ingest
    /// holds the receiver; neither service calls the other.
    frontier: watch::Sender<Option<Frontier>>,
    state_tx: watch::Sender<SyncState>,
    published: Published,
    /// The rules in force at each height: a body request's answer cap is
    /// read under the rules of the span it asks for.
    rules: ChainRules,
    /// The drawable sets the answer caps of body requests were read from,
    /// one memo for the owner's life (`SO-D12u`).
    memo: DrawableMemo,
    /// The fault of the branch [`Model::uncapped`](shekyl_chain_sync::Sync::uncapped)
    /// names, written in the same transition that marks it and dropped when
    /// that mark moves or clears.
    named_stall: Option<NamedStall>,
    /// The headers refused by this node's clock. The operator is told what
    /// it says; nothing the owner decides reads it.
    clock: ClockWatch,
    /// What the operator is being warned of.
    warnings: Warnings,
    /// Which of this node's own open bundles have gone where.
    own: OwnSent,
}

/// Whether this process has read which own bundles a previous run already
/// fanned out.
enum OneShot {
    /// The store has not answered. An empty set would mean this process
    /// has fanned nothing out, and the next wake would send every open
    /// bundle again, including to sessions the peer opened.
    Unread,
    /// The prunable hashes whose one fan-out is done. Seeded from the
    /// marks, then each hash this process fans out.
    Sent(BTreeSet<PrunableHash>),
}

/// A bundle a session has been sent: its prunable hash and the residence
/// the mark named then.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SentResidence {
    hash: PrunableHash,
    residence: shekyl_chain_store::codec::BundleResidence,
}

/// Which of this node's own bundles the owner has sent, in memory only
/// (module docs). The identity is the bundle's prunable hash, not the
/// height: a popped block's height can be issued again, and that bundle
/// is a different hash.
///
/// - What a session has been sent leaves when the mark no longer names
///   that hash at that residence. A pop that returns the bundle increases
///   the residence, so the next claim sends it again even when the return
///   landed before this owner read the store. A new bundle for the same
///   height is a new hash.
/// - A fanned-out hash stays while the store still marks it, which is past
///   any pop that could return it. A returned bundle is the same hash, so
///   it is never fanned out a second time.
///
/// - Every 2015 is handed over with a key this record mints, and its place
///   comes back with that key. A place that comes back "not taken" takes
///   from its session's record only the bundle it carried: the session was
///   not sent that one, and the next claim of a dialed session sends it
///   again.
///
/// After a restart the session sets are empty, so each dialed session is
/// sent the own open bundles once more. The fan-out record is filled from
/// the marks at start. Until that read lands it stays [`OneShot::Unread`],
/// and no wake fans a bundle out.
struct OwnSent {
    one_shot: OneShot,
    /// Sent on each session, by either path.
    on: HashMap<Session, BTreeSet<SentResidence>>,
    /// The own bundles out on a session, by the key their 2015 went
    /// under, until the place comes back. At most a session's 2015
    /// places each.
    out: HashMap<BundleKey, (Session, SentResidence)>,
    /// The next 2015's key. A key is never reused.
    next: u64,
}

impl Default for OwnSent {
    fn default() -> Self {
        Self {
            one_shot: OneShot::Unread,
            on: HashMap::new(),
            out: HashMap::new(),
            next: 0,
        }
    }
}

impl OwnSent {
    /// The marks have been read. Their hashes are the fan-out record: a
    /// previous run already sent them, or this process has not started
    /// fanning out yet and they are the bundles already filed.
    fn seed(&mut self, marks: impl IntoIterator<Item = PrunableHash>) {
        self.one_shot = OneShot::Sent(marks.into_iter().collect());
    }

    /// The fan-out record has not been read from the store.
    fn is_unread(&self) -> bool {
        matches!(self.one_shot, OneShot::Unread)
    }

    /// Drop session records the marks no longer name at that residence,
    /// and fan-out hashes the marks no longer hold. An unread fan-out
    /// record stays unread.
    fn prune(&mut self, open: &[MarkedBundle], marks: &[(BlockHeight, FiledMark)]) {
        let open_hash = |hash: &PrunableHash| open.iter().any(|bundle| bundle.mark.hash == *hash);
        for sent in self.on.values_mut() {
            sent.retain(|item| {
                open_hash(&item.hash)
                    && marks
                        .iter()
                        .any(|(_, mark)| mark.hash == item.hash && mark.residence == item.residence)
            });
        }
        if let OneShot::Sent(relayed) = &mut self.one_shot {
            relayed.retain(|hash| marks.iter().any(|(_, mark)| mark.hash == *hash));
        }
    }

    /// The key the next 2015 goes under, own or relayed.
    fn key(&mut self) -> BundleKey {
        let key = BundleKey::new(self.next);
        self.next = self.next.saturating_add(1);
        key
    }

    /// The 2015 under `key` came back on `session`. One not taken was not
    /// sent: when it carried an own bundle, the session forgets that
    /// bundle alone (the type's docs). A relayed bundle's key names
    /// nothing here.
    fn returned(&mut self, session: Session, handed: Handed, key: BundleKey) {
        let Some((on, sent)) = self.out.remove(&key) else {
            return;
        };
        if handed == Handed::NotTaken && on == session {
            if let Some(record) = self.on.get_mut(&session) {
                record.remove(&sent);
            }
        }
    }

    /// `session` closed: its record and its bundles out go.
    fn closed(&mut self, session: Session) {
        self.on.remove(&session);
        self.out.retain(|_, (on, _)| *on != session);
    }

    /// Whether `session` has been sent `mark`'s hash at `mark`'s residence.
    fn has(&self, session: Session, mark: &FiledMark) -> bool {
        self.on.get(&session).is_some_and(|sent| {
            sent.contains(&SentResidence {
                hash: mark.hash,
                residence: mark.residence,
            })
        })
    }

    /// Whether the one fan-out of `hash` is done.
    fn already_fanned(&self, hash: &PrunableHash) -> bool {
        match &self.one_shot {
            OneShot::Unread => false,
            OneShot::Sent(sent) => sent.contains(hash),
        }
    }

    /// The one fan-out of `hash` has been attempted.
    ///
    /// # Panics
    ///
    /// The fan-out record has not been read. Fan-out does not run until
    /// [`Self::seed`].
    fn mark_fanned(&mut self, hash: PrunableHash) {
        let OneShot::Sent(sent) = &mut self.one_shot else {
            panic!("fan-out runs only after the own-bundle marks have been read");
        };
        sent.insert(hash);
    }

    /// `session` took `mark`, in the 2015 under `key`.
    fn record(&mut self, session: Session, mark: &FiledMark, key: BundleKey) {
        let sent = SentResidence {
            hash: mark.hash,
            residence: mark.residence,
        };
        self.on.entry(session).or_default().insert(sent);
        self.out.insert(key, (session, sent));
    }
}

/// One 2016 this owner sent: the block whose section names the bodies, and
/// the references it asked for, opened.
struct BundleAsk {
    block: BlockHash,
    references: Vec<shekyl_archival_retention::BundleRef>,
}

/// The owner's `select`. Tokio 1.51 does not take `#[cfg]` on an arm, and
/// a closed receiver would be ready at once and spin. The test arm is
/// therefore chosen here, outside `select`: production waits on the real
/// inputs only. Stop stays first under `biased`.
#[cfg(any(test, feature = "publish-for-test"))]
macro_rules! owner_select {
    ($publish_rx:ident, $state:ident, $on_state:block, $($rest:tt)*) => {
        tokio::select! {
            biased;
            $($rest)*
            Some($state) = $publish_rx.recv() => $on_state,
        }
    };
}

#[cfg(not(any(test, feature = "publish-for-test")))]
macro_rules! owner_select {
    ($publish_rx:ident, $state:ident, $on_state:block, $($rest:tt)*) => {
        tokio::select! {
            biased;
            $($rest)*
        }
    };
}

async fn run<C, R>(
    parts: OwnerParts<C, R>,
    published: Published,
    mut stop: watch::Receiver<bool>,
    #[cfg(any(test, feature = "publish-for-test"))] mut publish_rx: mpsc::UnboundedReceiver<
        SyncState,
    >,
) -> Ended
where
    C: Clock + Clone + Send + Sync + 'static,
    R: RelayRng + Send + 'static,
{
    let OwnerParts {
        store,
        door,
        alarm,
        mut tips,
        mut latch,
        executor,
        timer,
        rules,
        requesting,
        declaration,
        rng,
        mut inbound,
        state: state_tx,
        frontier,
    } = parts;
    let (inputs, mut input_rx) = mpsc::unbounded_channel();
    let schedule: Box<dyn Fn(BlockHeight) -> shekyl_chain_rules::RuleSet + Send> =
        Box::new(move |height| rules.in_force(height));
    let base = (Instant::now(), timer.clock().now());
    let timer = Arc::new(timer);
    let wakes = Arc::clone(&timer);
    let filed: FiledSignal = door.filed();
    let mut owner = Owner {
        sync: Model::new(rules.trust(), schedule)
            .with_requesting(requesting)
            .with_declaration(declaration),
        store,
        door,
        alarm,
        executor,
        timer,
        rng,
        inputs,
        deadlines: BTreeMap::new(),
        armed: None,
        base,
        offered: HashMap::new(),
        serving: HashMap::new(),
        transit: Transit::default(),
        sessions: BTreeMap::new(),
        seats: None,
        batch: Batch::Open,
        frontier,
        state_tx,
        published,
        rules,
        memo: DrawableMemo::new(),
        named_stall: None,
        clock: ClockWatch::default(),
        warnings: Warnings::new(),
        own: OwnSent::default(),
    };
    // What the last run filed was relayed then, or found no peer: it goes
    // to the sessions this node dials, never fanned out again. A read that
    // fails leaves the record unread. An empty record would fan every
    // open bundle out on the next wake.
    if let Some(marks) = owner.read_marks() {
        owner.own.seed(marks.into_iter().map(|(_, mark)| mark.hash));
    }
    // The fill does not exist yet: the frontier is genesis (§4.7).
    owner.event(Event::Fill {
        frontier: BlockHeight::ZERO,
    });
    owner.latch(latch.borrow_and_update().is_some());
    let first = *tips.borrow_and_update();
    owner.tip(&first);
    owner.room();
    // Every exit names how the owner ended; [`reported`] publishes it.
    let how = loop {
        owner_select!(
            publish_rx,
            state,
            {
                owner.state_tx.send_replace(state);
            },
            _ = stop.wait_for(|asked| *asked) => {
                break Ended::Stopped;
            }
            input = input_rx.recv() => {
                if let Some(input) = input {
                    if let ControlFlow::Break(cause) = owner.input(input) {
                        break Ended::Failed(cause);
                    }
                }
            },
            changed = tips.changed() => {
                if changed.is_err() {
                    break Ended::Failed(EndCause::TipWatchClosed);
                }
                let tip = *tips.borrow_and_update();
                owner.tip(&tip);
            },
            changed = latch.changed() => {
                if changed.is_err() {
                    break Ended::Failed(EndCause::LatchWatchClosed);
                }
                let set = latch.borrow_and_update().is_some();
                owner.latch(set);
            },
            () = filed.wait() => {
                owner.relay_own();
            },
            inbound_one = inbound.recv() => {
                let Some(inbound_one) = inbound_one else {
                    break Ended::Failed(EndCause::PortClosed);
                };
                owner.inbound(inbound_one);
                // Messages already queued were sent before this wake was
                // observed. Take them before the deadline, so a response
                // in hand is applied before its request is cleared.
                match clock_ready(&wakes) {
                    Some(false) => {}
                    Some(true) => {
                        if let ControlFlow::Break(cause) = take_queued(
                            &mut owner,
                            &mut inbound,
                            &mut input_rx,
                            &mut tips,
                            &mut latch,
                        ) {
                            break Ended::Failed(cause);
                        }
                        owner.deadlines_due();
                    }
                    None => {
                        break Ended::Failed(EndCause::EngineClosed);
                    }
                }
            },
            wake = wakes.wait_wake_async() => match wake {
                Ok(_) => owner.deadlines_due(),
                Err(err) => {
                    tracing::info!(?err, "the timing engine closed: chain sync stops");
                    break Ended::Failed(EndCause::EngineClosed);
                }
            },
        );
    };
    let _gone = owner.timer.deregister();
    how
}

/// Whether the timing engine has delivered a wake. `Some` takes it, so the
/// select's wait does not also see it. `None` is the engine gone.
fn clock_ready<C: Clock>(timer: &OwnerHandle<C>) -> Option<bool> {
    match timer.poll_wake() {
        Ok(ready) => Some(ready.is_some()),
        Err(err) => {
            tracing::info!(?err, "the timing engine closed: chain sync stops");
            None
        }
    }
}

/// A tip or a latch that changed while queued inputs were applied.
/// `None` means that watch had not changed. Present only on
/// [`ControlFlow::Continue`] from [`pump_local`].
struct LocalReady {
    tip: Option<TipChanged>,
    /// Whether the latch is set, when the latch watch changed.
    latch_set: Option<bool>,
}

/// `Break` when `input` ends the owner, before any of it is applied.
/// The input otherwise.
fn end_of(input: Input) -> ControlFlow<EndCause, Input> {
    match input {
        Input::Unjudged(fault) => ControlFlow::Break(unjudged(fault)),
        other => ControlFlow::Continue(other),
    }
}

/// A prove job could not judge an item. Logs the fault and returns the
/// owner's end.
fn unjudged(fault: ProveFault) -> EndCause {
    tracing::error!(%fault, "a proof could not be judged: chain sync stops");
    EndCause::ProofUnjudged(fault)
}

/// Inputs already queued, applied until one ends the owner, then the tip
/// and the latch when they have changed.
///
/// `Break` is an input that ends the owner ([`end_of`]). The inputs
/// behind it stay queued, and neither watch is marked seen. `Continue`
/// is what changed, for the caller to apply. A deadline is not one of
/// these: it runs after the peer messages that were queued when the
/// clock fired.
fn pump_local<F>(
    input_rx: &mut mpsc::UnboundedReceiver<Input>,
    tips: &mut watch::Receiver<TipChanged>,
    latch: &mut watch::Receiver<Option<FollowingDegraded>>,
    mut apply: F,
) -> ControlFlow<EndCause, LocalReady>
where
    F: FnMut(Input) -> ControlFlow<EndCause>,
{
    while let Ok(input) = input_rx.try_recv() {
        apply(input)?;
    }
    let tip = tips
        .has_changed()
        .unwrap_or(false)
        .then(|| *tips.borrow_and_update());
    let latch_set = latch
        .has_changed()
        .unwrap_or(false)
        .then(|| latch.borrow_and_update().is_some());
    ControlFlow::Continue(LocalReady { tip, latch_set })
}

/// Peer messages already queued when the clock fired. Each is applied,
/// then the local work waiting behind it ([`pump_local`]).
///
/// `Break` is the port closing, or an input that ends the owner. What is
/// queued behind either stays unread. The deadline runs only when this
/// returns `Continue`.
fn take_queued<C, R>(
    owner: &mut Owner<C, R>,
    inbound: &mut mpsc::UnboundedReceiver<Inbound>,
    input_rx: &mut mpsc::UnboundedReceiver<Input>,
    tips: &mut watch::Receiver<TipChanged>,
    latch: &mut watch::Receiver<Option<FollowingDegraded>>,
) -> ControlFlow<EndCause>
where
    C: Clock + Clone + Send + Sync + 'static,
    R: RelayRng + Send + 'static,
{
    let pending = inbound.len();
    for _ in 0..pending {
        match inbound.try_recv() {
            Ok(inbound_one) => owner.inbound(inbound_one),
            Err(mpsc::error::TryRecvError::Empty) => return ControlFlow::Continue(()),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                return ControlFlow::Break(EndCause::PortClosed);
            }
        }
        let ready = pump_local(input_rx, tips, latch, |input| owner.input(input))?;
        if let Some(tip) = ready.tip {
            owner.tip(&tip);
        }
        if let Some(latch_set) = ready.latch_set {
            owner.latch(latch_set);
        }
    }
    ControlFlow::Continue(())
}

impl<C, R> Owner<C, R>
where
    C: Clock + Clone + Send + Sync + 'static,
    R: RelayRng + Send + 'static,
{
    /// The engine's clock as an instant.
    fn now(&self) -> Instant {
        let (at, tick) = self.base;
        let since = self.timer.clock().now().get().saturating_sub(tick.get());
        at.checked_add(Duration::from_nanos(since)).unwrap_or(at)
    }

    /// An instant as a tick on the engine's clock.
    fn tick_of(&self, deadline: Instant) -> Tick {
        let (at, tick) = self.base;
        let since = deadline.saturating_duration_since(at).as_nanos();
        Tick::new(
            tick.get()
                .saturating_add(u64::try_from(since).unwrap_or(u64::MAX)),
        )
    }

    /// A refused latch write, without a store snapshot. See
    /// [`Model::alarm_refused`].
    fn alarm_refused(&mut self) {
        let mut out = Vec::new();
        self.sync.alarm_refused(self.now(), &mut out);
        self.run(out);
    }

    /// The retry of a refused latch write, without a store snapshot. See
    /// [`Model::alarm_retry`].
    fn alarm_retry(&mut self) {
        let mut out = Vec::new();
        self.sync.alarm_retry(&mut out);
        self.run(out);
    }

    /// Hand one event to the model. The commands it asks for are not run:
    /// a caller that has to record something the event changed does so
    /// before [`Self::commands`], which is where the view is published.
    fn apply(&mut self, event: Event<Session>) -> Vec<Command<Session>> {
        let mut out = Vec::new();
        if let Ok(wall) = self.executor.wall() {
            self.sync.set_wall(wall);
        }
        let now = self.now();
        let result = match self.store.begin_read() {
            Ok(snap) => {
                let main = SnapshotView::new(&snap);
                let tables = Tables(&self.sessions);
                self.sync
                    .handle(event, &main, &tables, now, &mut self.rng, &mut out)
            }
            Err(err) => Err(err),
        };
        if let Err(err) = result {
            tracing::error!(%err, "the store could not be read: the event is dropped");
        }
        out
    }

    /// Hand one event to the model and run what it asks for.
    ///
    /// An event raised while a batch is draining waits on that batch
    /// ([`Batch`]). The model plans each request against the command
    /// tables as they stood when it was called, and its commands run in
    /// order after it returns, so nothing may take a place between: a
    /// call back into the model from inside the batch would plan against
    /// tables in which the batch's own requests have not taken theirs,
    /// and could send one into a place the batch is about to use.
    /// [`Self::drain`] delivers what the batch raised after those places
    /// are taken, and publishes once, when nothing is left.
    fn event(&mut self, event: Event<Session>) {
        self.raise(RaisedItem::Event(event));
    }

    /// Queue `item` on the batch that is draining, or deliver it now.
    fn raise(&mut self, item: RaisedItem) {
        match &mut self.batch {
            Batch::Draining(raised) => raised.push(item),
            Batch::Open => self.deliver([item]),
            Batch::Delivering => {
                unreachable!("the delivery loop raises only from inside a batch")
            }
        }
    }

    /// Deliver `items` in order, and everything their batches raise.
    fn deliver<const N: usize>(&mut self, items: [RaisedItem; N]) {
        self.drain(Vec::new(), VecDeque::from(items));
    }

    /// Run `out`, a batch the model asked for outside an event, and
    /// everything it raises.
    fn run(&mut self, out: Vec<Command<Session>>) {
        self.drain(out, VecDeque::new());
    }

    /// The delivery loop. Runs the batch `out`, then hands the model each
    /// item of `first` and what that batch raised, runs the batch each
    /// delivery returns, and publishes the frontier and the stall line
    /// once, when nothing is left.
    ///
    /// The order is the order of the calls it replaces: depth first. What
    /// a batch raised is delivered before the rest of the queue that
    /// delivered it, so the queues are a stack, and a batch's own queue is
    /// its frame. Within a frame the unsent notices come first, then the
    /// unasked missing-transaction requests, then the held bundle bodies,
    /// then the rest in the order it was raised ([`Self::commands`]).
    ///
    /// Only the loop publishes. A refused offer raises the refusal and a
    /// room sample, and the model holds the refused body until the sample
    /// lets it offer again; a line published between the two would read a
    /// model that has heard one and not the other.
    fn drain(&mut self, out: Vec<Command<Session>>, first: VecDeque<RaisedItem>) {
        assert!(
            matches!(self.batch, Batch::Open),
            "a delivery loop runs inside another"
        );
        self.batch = Batch::Delivering;
        let mut frames = vec![first];
        let raised = self.commands(out);
        if !raised.is_empty() {
            frames.push(raised);
        }
        while let Some(frame) = frames.last_mut() {
            let Some(item) = frame.pop_front() else {
                frames.pop();
                continue;
            };
            let out = match item {
                RaisedItem::Event(event) => self.apply(event),
                RaisedItem::Unsent(notice) => self.apply_unsent(notice),
                RaisedItem::Room => match self.sample_room() {
                    Some(seats) => self.apply(Event::Room { seats }),
                    None => continue,
                },
            };
            let raised = self.commands(out);
            if !raised.is_empty() {
                frames.push(raised);
            }
        }
        self.batch = Batch::Open;
        self.publish_frontier();
        self.publish_warnings();
    }

    /// Tell the model a body request was not sent. A branch whose cap did
    /// not read is marked by the model inside `apply`, and the fault is
    /// bound to that fork at once, before anything else is delivered: the
    /// stall line names this read. A batch carries at most one notice: the
    /// model plans one body span a call. A later batch's notice for the
    /// fork still marked replaces the fault, and the line, published when
    /// the loop ends, keeps a fault only while its fork is the one marked
    /// ([`Self::live_stall_fault`]).
    fn apply_unsent(&mut self, notice: UnsentNotice) -> Vec<Command<Session>> {
        let out = self.apply(notice.event());
        if let UnsentNotice::Cap {
            on,
            disposition: CapDisposition::Branch,
            fault,
            ..
        } = notice
        {
            self.note_branch_stall(on, *fault);
        }
        out
    }

    /// Keep `fault` for the stall line when the model marked `on`'s fork.
    /// A notice the model did not apply (its request was no longer the
    /// span in flight) leaves the mark, and the fault, as they were.
    fn note_branch_stall(&mut self, on: SpanOn, fault: CapNotRead) {
        let SpanOn::Branch { fork, .. } = on else {
            return;
        };
        if self.sync.uncapped() == Some(fork) {
            self.named_stall = Some(NamedStall { fork, fault });
        }
    }

    /// The fault of the fork the model currently marks, or none. A mark
    /// that moved or cleared drops a fault that named another fork.
    fn live_stall_fault(&mut self, fork: Option<BlockHeight>) -> Option<&CapNotRead> {
        let live = self
            .named_stall
            .as_ref()
            .is_some_and(|named| Some(named.fork) == fork);
        if !live {
            self.named_stall = None;
        }
        self.named_stall.as_ref().map(|named| &named.fault)
    }

    /// A peer's sync payload, from either direction of the handshake or
    /// the timed sync: the session's claim.
    fn claim(&mut self, session: Session, sync: &CoreSyncData, carrier: ClaimCarrier) {
        tracing::trace!(%session, ?carrier, height = sync.current_height, "a claim");
        let claim = PeerClaim {
            count: ChainCount::from_raw(sync.current_height),
            work: CumulativeDifficulty::from_raw(
                (u128::from(sync.cumulative_difficulty_top64) << 64)
                    | u128::from(sync.cumulative_difficulty),
            ),
            top: shekyl_types::BlockHash::from_bytes(sync.top_id),
        };
        let mut out = Vec::new();
        let now = self.now();
        let result = match self.store.begin_read() {
            Ok(snap) => {
                let main = SnapshotView::new(&snap);
                let tables = Tables(&self.sessions);
                self.sync
                    .claim(session, claim, &main, &tables, now, &mut self.rng, &mut out)
            }
            Err(err) => Err(ClaimError::View(err)),
        };
        match result {
            Ok(()) => {}
            Err(ClaimError::Refused(refused)) => {
                tracing::debug!(%session, ?refused, "a claim that cannot be a chain");
                self.close(session);
            }
            Err(ClaimError::View(err)) => {
                tracing::error!(%err, "the store could not be read: the claim is dropped");
            }
        }
        self.run(out);
    }

    /// A session the layer established, with this owner's places on it.
    /// The first `Inbound` of a session is its `Established`: the session
    /// layer tells the owners before it delivers anything of the session's.
    fn opened(&mut self, established: Established, places: SyncPlaces<SyncKey>) {
        let session = Session::new(established.id());
        let direction = match established.direction() {
            Direction::Outbound => shekyl_chain_sync::Direction::Outbound,
            Direction::Inbound => shekyl_chain_sync::Direction::Inbound,
        };
        let transit = match declaration(established.connector().column()).transit_ms() {
            Assessment::Assessed(ms) => Duration::from_millis(u64::from(ms.ms())),
            Assessment::NotAssessed => Duration::ZERO,
        };
        let seat = Seat {
            handle: established,
            places,
        };
        if self.sessions.insert(session, seat).is_some() {
            // One session is established once; a second would be the
            // layer's fault, and the first seat's places closed it.
            tracing::error!(%session, "a session was established twice");
            return;
        }
        self.event(Event::SessionOpened {
            session,
            transit,
            direction,
        });
    }

    /// The session `established` names, when this owner holds it. One it
    /// does not hold has closed: the session layer said so before
    /// anything else of the session's could arrive after it.
    fn held(&self, established: &Established) -> Option<Session> {
        let session = Session::new(established.id());
        self.sessions.contains_key(&session).then_some(session)
    }

    /// A notice's place came back on `session`.
    fn returned(&mut self, session: Session, place: SyncPlace) {
        let handed = match place {
            SyncPlace::CompactBlock(place, handed) => {
                if let Some(seat) = self.sessions.get_mut(&session) {
                    seat.places.compact_blocks.push(place);
                }
                handed
            }
            SyncPlace::Bundle(place, handed, key) => {
                if let Some(seat) = self.sessions.get_mut(&session) {
                    seat.places.bundles.push(place);
                }
                self.own.returned(session, handed, key);
                handed
            }
        };
        if handed == Handed::NotTaken {
            // Over the cap in force at hand-over (`LO-2`): the session is
            // open, and the peer learns of it elsewhere. A cap falls at
            // once on a reorg onto a shorter chain.
            tracing::debug!(%session, "a notice over the cap in force was not taken");
        }
    }

    /// A request's place came back with its answer: `session` may ask in
    /// it again. One whose session this owner no longer holds is dropped
    /// with it; that session has closed.
    fn place_back<K: RequestKind>(
        &mut self,
        session: Session,
        place: RequestPlace<K, SyncKey>,
        of: fn(&mut SyncPlaces<SyncKey>) -> &mut Vec<RequestPlace<K, SyncKey>>,
    ) {
        if let Some(seat) = self.sessions.get_mut(&session) {
            of(&mut seat.places).push(place);
        }
    }

    fn inbound(&mut self, inbound: Inbound) {
        match inbound {
            Inbound::Established(established, places) => {
                self.opened(established, places);
            }
            Inbound::Claim {
                session,
                sync,
                carrier,
                taken,
            } => {
                let Some(session) = self.held(&session) else {
                    return;
                };
                self.claim(session, &sync, carrier);
                drop(taken);
                self.give_own(session);
            }
            Inbound::Message {
                session,
                message,
                taken,
            } => {
                let Some(session) = self.held(&session) else {
                    return;
                };
                self.message(session, message, taken);
            }
            Inbound::Returned(established, place) => {
                self.returned(Session::new(established.id()), place);
            }
            Inbound::Closed(facts) => {
                let session = Session::new(facts.id);
                if self.sessions.remove(&session).is_none() {
                    // Closed before it was established: never this owner's.
                    return;
                }
                self.transit.forget_session(session);
                self.serving.remove(&session);
                self.own.closed(session);
                self.door.session_closed(SessionId(session.socket().get()));
                self.event(Event::SessionClosed { session });
            }
        }
    }

    /// One of the owner's commands. A reply goes to the model when the
    /// model still awaits it, and `taken` drops with it; a request is
    /// served, and `taken` is held until the answer is sent. A relayed
    /// bundle is held to the queue's verdict the same way.
    fn message(&mut self, session: Session, message: SyncInbound<SyncKey>, taken: Taken) {
        match message {
            SyncInbound::NewCompactBlock(payload) => {
                self.announce(session, &payload);
                drop(taken);
            }
            SyncInbound::MissingTxs(Answered {
                key,
                place,
                payload,
            }) => {
                self.place_back(session, place, |places| &mut places.missing_txs);
                if let Out::MissingTxs(block) = key.0 {
                    self.missing_txs_answered(session, block, &payload);
                }
                drop(taken);
            }
            SyncInbound::RequestCompactMissingTx(asked, payload) => {
                match RequestCompactMissingTx::load(&payload) {
                    Ok(request) => {
                        self.serve(session, ServeRequest::MissingTxs(request), asked, taken);
                    }
                    Err(err) => {
                        tracing::debug!(%session, %err, "a missing-tx request that does not decode");
                        self.close(session);
                    }
                }
            }
            SyncInbound::ResponseHeaders(Answered {
                key,
                place,
                payload,
            }) => {
                self.place_back(session, place, |places| &mut places.headers);
                match key.0 {
                    Out::Headers(request) if self.sync.awaits(session, request) => {
                        if let Some(sent) = self.transit.take_headers(session) {
                            let transit = sent.elapsed();
                            self.executor
                                .metrics()
                                .headers_transited(payload.len(), transit);
                            tracing::debug!(
                                %session,
                                kind = "headers",
                                bytes = payload.len(),
                                transit_us = micros(transit),
                                "a sync response"
                            );
                        }
                        self.event(Event::Headers {
                            session,
                            bytes: payload,
                        });
                    }
                    Out::Headers(request) => {
                        // The place was held: the answer is not judged, and
                        // its place is back. The model builds the next
                        // request for that place.
                        tracing::debug!(%session, "a header response to a request sync no longer awaits frees its place");
                        self.event(Event::HeaderPlaceFreed { session, request });
                    }
                    Out::Bodies(_) | Out::MissingTxs(_) | Out::Bundles(_) => {}
                }
                drop(taken);
            }
            SyncInbound::ResponseBodies(Answered {
                key,
                place,
                payload,
            }) => {
                self.place_back(session, place, |places| &mut places.bodies);
                let awaited = match key.0 {
                    Out::Bodies(request) if self.sync.awaits(session, request) => Some(request),
                    _ => None,
                };
                if let Some(request) = awaited {
                    if let Some((sent, blocks)) = self.transit.take_bodies(session) {
                        let transit = sent.elapsed();
                        self.executor
                            .metrics()
                            .transited(blocks, payload.len(), transit);
                        tracing::debug!(
                            %session,
                            kind = "bodies",
                            bytes = payload.len(),
                            items = blocks,
                            transit_us = micros(transit),
                            "a sync response"
                        );
                    }
                    self.event(Event::Bodies {
                        session,
                        request,
                        bytes: payload,
                    });
                } else {
                    tracing::debug!(%session, "a body response to a request sync no longer awaits is dropped");
                }
                drop(taken);
            }
            SyncInbound::RequestHeaders(asked, payload) => match RequestHeaders::decode(&payload) {
                Ok(request) => {
                    self.serve(session, ServeRequest::Headers(request), asked, taken);
                }
                Err(err) => {
                    tracing::debug!(%session, %err, "a header request that does not decode");
                    self.close(session);
                }
            },
            SyncInbound::RequestBodies(asked, payload) => match RequestBodies::decode(&payload) {
                Ok(request) => self.serve(session, ServeRequest::Bodies(request), asked, taken),
                Err(err) => {
                    tracing::debug!(%session, %err, "a body request that does not decode");
                    self.close(session);
                }
            },
            SyncInbound::NewBundle(payload) => self.bundle_relayed(session, &payload, taken),
            SyncInbound::RequestBundleBodies(asked, payload) => {
                match RequestBundleBodies::load(&payload) {
                    Ok(request) => {
                        self.serve(session, ServeRequest::BundleBodies(request), asked, taken);
                    }
                    Err(err) => {
                        tracing::debug!(%session, %err, "a bundle body request that does not decode");
                        self.close(session);
                    }
                }
            }
            SyncInbound::ResponseBundleBodies(Answered {
                key,
                place,
                payload,
            }) => {
                drop(taken);
                self.place_back(session, place, |places| &mut places.bundle_bodies);
                if let Out::Bundles(ask) = key.0 {
                    self.bundle_bodies_answered(session, &ask, &payload);
                }
            }
        }
    }

    /// A bundle a session relayed (2015): its body must be the one its
    /// reference names, or the session closes. The queue judges the rest,
    /// against this node's tip, off this task; `taken` is held until it
    /// answers, so a session has one bundle being judged at a time.
    fn bundle_relayed(&mut self, session: Session, payload: &[u8], taken: Taken) {
        let (reference, body) = match relayed(payload) {
            Ok(bundle) => bundle,
            Err(refused) => {
                tracing::debug!(%session, ?refused, "a relayed bundle that does not hold");
                drop(taken);
                self.close(session);
                return;
            }
        };
        let door = self.door.clone();
        let inputs = self.inputs.clone();
        let h = reference.h();
        tokio::spawn(async move {
            // Encoded before the offer takes the two: sent only if queued.
            let relay = encode_notice::<Bundle>(&relay_message(&reference, &body)).ok();
            let offered = door
                .offer_bundle(reference, body)
                .await
                .map_err(|fault| fault.to_string());
            let _gone = inputs.send(Input::BundleOffered {
                session,
                h,
                offered,
                relay,
            });
            drop(taken);
        });
    }

    /// A block's section names bodies its sender did not send (the model's
    /// `RequestBundleBodies`). What this node's body store holds is
    /// returned, for the model after the batch, with whether the rest was
    /// asked of `session` (2016, one block per request). The model reads
    /// the store's part as the store's, never as the session's answer, and
    /// counts the ask until that answer or until no 2016 went out.
    ///
    /// **The asks a session may leave unanswered are bounded by its 2016
    /// places.** With none held no 2016 is sent and the command is
    /// reported as not asked; nobody is closed for it. A 2017 comes back
    /// with its 2016's key.
    fn ask_bundle_bodies(
        &mut self,
        session: Session,
        block: BlockHash,
        references: &[Vec<u8>],
    ) -> Option<Event<Session>> {
        let mut held = Vec::new();
        let mut rest = Vec::new();
        let snapshot = self.store.begin_read();
        for (position, bytes) in references.iter().enumerate() {
            let Ok(reference) = shekyl_chain_rules::open_reference(position, bytes) else {
                continue;
            };
            let stored = snapshot
                .as_ref()
                .ok()
                .and_then(|snap| snap.bundle_body(reference.prunable_hash()).ok().flatten());
            match stored {
                Some(body) => held.push(body.as_bytes().to_vec()),
                None => rest.push(reference),
            }
        }
        drop(snapshot);
        let asked = !rest.is_empty() && self.send_bundle_ask(session, block, rest);
        // Asked with nothing held, the session's 2017 is all the model
        // hears of this command.
        if asked && held.is_empty() {
            return None;
        }
        Some(Event::HeldBundleBodies {
            session,
            block,
            bodies: held,
            asked,
        })
    }

    /// Send `session` a 2016 for `references`, `block`'s bodies the store
    /// does not hold, keyed with what it asked for its 2017. `false` when
    /// no 2016 went out: the session is gone, or holds no 2016 place.
    fn send_bundle_ask(
        &mut self,
        session: Session,
        block: BlockHash,
        references: Vec<shekyl_archival_retention::BundleRef>,
    ) -> bool {
        // The references are a subset of one block's section, which the
        // block codec held to one section's references; a list past that
        // is no section, and no peer's 2016 codec takes it.
        let asked = match crate::caps::AskedBundles::new(references) {
            Ok(asked) => asked,
            Err(fault) => {
                tracing::warn!(%session, %block, %fault, "a bundle body request is not sent");
                return false;
            }
        };
        let request = RequestBundleBodies {
            hashes: asked
                .references()
                .iter()
                .map(|reference| *reference.prunable_hash())
                .collect(),
        };
        let answer_cap = crate::caps::bundle_bodies_answer_cap(&asked);
        let out = Out::Bundles(BundleAsk {
            block,
            references: asked.into_references(),
        });
        let asking = BundleBodiesAsk {
            request,
            answer_cap,
        };
        match self.ask::<BundleBodies>(session, &asking, out, |places| &mut places.bundle_bodies) {
            Ok(()) => true,
            Err(Unasked::NoRoom) => {
                tracing::debug!(%session, %block, "no 2016 place on the session: not asked");
                false
            }
            Err(Unasked::DoesNotEncode | Unasked::Gone) => false,
        }
    }

    /// A session's 2017, for the 2016 `ask`, back with that 2016's key.
    /// One that is not an answer to the references asked closes the
    /// session (`accept_bundle_bodies`). The bodies it carries go to the
    /// model, which decides what an empty answer means.
    fn bundle_bodies_answered(&mut self, session: Session, ask: &BundleAsk, payload: &[u8]) {
        let accepted = shekyl_levin::ResponseBundleBodies::load(payload)
            .map_err(|err| err.to_string())
            .and_then(|response| {
                crate::bundles::accept_bundle_bodies(&ask.references, &response)
                    .map_err(|refused| format!("{refused:?}"))
            });
        match accepted {
            Ok(bodies) => self.event(Event::BundleBodies {
                session,
                block: ask.block,
                bodies: bodies
                    .into_iter()
                    .map(|(_, body)| body.as_bytes().to_vec())
                    .collect(),
            }),
            Err(why) => {
                tracing::debug!(%session, %why, "a bundle body response that is not an answer");
                self.close(session);
            }
        }
    }

    /// A session's reply to the 2009 this owner sent it for `block`: a
    /// 2008 carrying the transactions asked for. One that does not
    /// decode, or a pruned entry, is the sender's form failure. The model
    /// merges the transactions into the announce it kept.
    fn missing_txs_answered(&mut self, session: Session, block: BlockHash, payload: &[u8]) {
        match NewCompactBlock::load(payload) {
            Ok(reply) if !reply.b.pruned => self.event(Event::MissingTxs {
                session,
                block,
                txs: reply
                    .b
                    .txs
                    .into_iter()
                    .map(|tx| TxBody::Full(tx.blob))
                    .collect(),
            }),
            Ok(_) => {
                tracing::debug!(%session, "a pruned reply to a missing-tx request");
                self.close(session);
            }
            Err(err) => {
                tracing::debug!(%session, %err, "a reply to a missing-tx request that does not decode");
                self.close(session);
            }
        }
    }

    /// Send `payload` to `session` in one of its places for `K`, keyed
    /// with `out`, which comes back with the answer.
    ///
    /// The place is looked for first: a command with no place is not
    /// built into bytes, and the caller holds its request back or drops
    /// it. A payload that does not encode leaves the place held
    /// ([`Unasked::DoesNotEncode`]).
    fn ask<K: RequestKind>(
        &mut self,
        session: Session,
        payload: &K::Payload,
        out: Out,
        of: fn(&mut SyncPlaces<SyncKey>) -> &mut Vec<RequestPlace<K, SyncKey>>,
    ) -> Result<(), Unasked> {
        let Some(seat) = self.sessions.get_mut(&session) else {
            return Err(Unasked::Gone);
        };
        let places = of(&mut seat.places);
        if places.is_empty() {
            return Err(Unasked::NoRoom);
        }
        let asking = match Asking::<K>::encode(payload) {
            Ok(asking) => asking,
            Err(err) => {
                tracing::error!(%session, %err, "a request did not encode: not asked");
                return Err(Unasked::DoesNotEncode);
            }
        };
        if let Some(place) = places.pop() {
            place.ask(&asking, SyncKey(out));
        }
        Ok(())
    }

    /// Send the model's header request `id`.
    ///
    /// The model plans one only on a session whose table had a 2011 place
    /// when it was called ([`Tables`]), and counts what it planned in that
    /// call against them; the commands run in order after it returns, and
    /// an event raised while they run waits until they have all run
    /// ([`Self::event`]), so a place is there. A payload that does not
    /// encode was not sent, and the model forgets it.
    fn ask_headers(&mut self, session: Session, id: u64, request: &RequestHeaders) -> Sent {
        match self.ask::<Headers>(session, request, Out::Headers(id), |places| {
            &mut places.headers
        }) {
            Ok(()) => {
                self.transit.note_headers(session, Instant::now());
                Sent::Out
            }
            Err(Unasked::DoesNotEncode) => {
                self.sync.not_encoded(session, id);
                Sent::Not
            }
            Err(Unasked::NoRoom) => {
                tracing::error!(%session, id, "a header request was planned with no place: not sent");
                Sent::NoPlace
            }
            Err(Unasked::Gone) => Sent::Not,
        }
    }

    /// Send the model's body request `id`, whose answer may be
    /// `answer_cap` bytes.
    ///
    /// The planner asked whether the session had a place before it planned
    /// this request, one span a call, and the commands run in order after
    /// it returns, an event raised while they run waiting until they have
    /// all run ([`Self::event`]): a place is there. A payload that does not
    /// encode was not sent: the span leaves, and the session is not
    /// excluded for a request it was not sent.
    fn ask_bodies(
        &mut self,
        session: Session,
        id: u64,
        request: RequestBodies,
        answer_cap: u64,
    ) -> Sent {
        let hashes = request.hashes.len();
        let asking = BodiesAsk {
            request,
            answer_cap,
        };
        match self.ask::<Bodies>(session, &asking, Out::Bodies(id), |places| {
            &mut places.bodies
        }) {
            Ok(()) => {
                self.transit.note_bodies(session, Instant::now(), hashes);
                Sent::Out
            }
            Err(Unasked::DoesNotEncode) => {
                self.sync.not_encoded(session, id);
                Sent::Not
            }
            Err(Unasked::NoRoom) => {
                tracing::error!(%session, id, "a body request was planned with no place: not sent");
                Sent::NoPlace
            }
            Err(Unasked::Gone) => Sent::Not,
        }
    }

    /// This node's own bundles, read from the store, with the sent sets
    /// pruned against that snapshot. `None` when the store could not be
    /// read: the send waits for the next wake or claim.
    fn read_own(&mut self) -> Option<OwnBundles> {
        match self.store.begin_read().and_then(|snap| snap.own_bundles()) {
            Ok(bundles) => {
                self.own.prune(&bundles.open, &bundles.marks);
                Some(bundles)
            }
            Err(err) => {
                tracing::error!(%err, "the store did not answer this node's own bundles");
                None
            }
        }
    }

    /// The marks the store holds. `None` when the store could not be read.
    /// The bodies are not decoded: a seed needs the hashes, not the bundles.
    fn read_marks(&self) -> Option<Vec<(BlockHeight, FiledMark)>> {
        match self.store.begin_read().and_then(|snap| snap.filed_marks()) {
            Ok(marks) => Some(marks),
            Err(err) => {
                tracing::error!(%err, "the store did not answer this node's own bundle marks");
                None
            }
        }
    }

    /// The wake: this node filed a bundle. Each own open bundle not yet
    /// fanned out goes as 2015, encoded once, to every established session
    /// the relay gate lets it reach (module docs).
    fn relay_own(&mut self) {
        if self.own.is_unread() {
            // Seeding from the marks as they stand now counts a bundle
            // filed since the failed start read as already fanned out.
            // Dialed sessions still receive it. Fan-out stays closed
            // until a read lands, so a failed read is not an empty history.
            if let Some(marks) = self.read_marks() {
                self.own.seed(marks.into_iter().map(|(_, mark)| mark.hash));
            }
            return;
        }
        let Some(bundles) = self.read_own() else {
            return;
        };
        for bundle in &bundles.open {
            if self.own.already_fanned(&bundle.mark.hash) {
                continue;
            }
            if self.relay_marked(bundle, None) {
                self.own.mark_fanned(bundle.mark.hash);
            }
        }
    }

    /// `session` stated its height. A session this node dialed is sent each
    /// own open bundle it has not had at the mark's current residence; a
    /// session the peer opened is sent nothing (module docs).
    fn give_own(&mut self, session: Session) {
        let dialed = self
            .sessions
            .get(&session)
            .is_some_and(|seat| seat.handle.direction() == Direction::Outbound);
        if !dialed {
            return;
        }
        let Some(bundles) = self.read_own() else {
            return;
        };
        for bundle in &bundles.open {
            self.relay_marked(bundle, Some(session));
        }
    }

    /// Send `bundle` as 2015, encoded once, through [`relay::fan_out`].
    /// `only` names the one session to consider; `None` is every
    /// established session. A session that already has this residence, or
    /// that the gate holds back, or that holds no place, is not recorded.
    /// `false` when the notice did not encode: the fan-out was not attempted.
    fn relay_marked(&mut self, bundle: &MarkedBundle, only: Option<Session>) -> bool {
        let encoded = match encode_notice::<Bundle>(&relay_message(
            &bundle.entry.queued.reference,
            &bundle.entry.body,
        )) {
            Ok(encoded) => encoded,
            Err(err) => {
                tracing::error!(%err, h = bundle.entry.h.to_raw(), "an own bundle did not encode");
                return false;
            }
        };
        let rules = self.sync.rules_at(bundle.entry.h);
        let own = &mut self.own;
        let sync = &self.sync;
        let unsent: Vec<Session> = self
            .sessions
            .keys()
            .copied()
            .filter(|session| {
                only.is_none_or(|one| one == *session) && !own.has(*session, &bundle.mark)
            })
            .collect();
        let sent = relay::fan_out(
            self.sessions
                .iter_mut()
                .filter(|(session, _)| unsent.contains(session))
                .map(|(session, seat)| (session, &mut seat.places.bundles)),
            None,
            relay::Relayed::Bundle(bundle.entry.h),
            &rules,
            |session| sync.claimed_count(session),
            |place| {
                let key = own.key();
                place.send_bundle(&encoded, key);
                key
            },
        );
        for (session, key) in sent {
            self.own.record(session, &bundle.mark, key);
        }
        true
    }

    /// Serve `request` on a blocking thread. `taken` is held until the
    /// answer is sent ([`Input::Served`]), so the session's next message
    /// waits in the transport (module docs), and `asked` is kept beside it
    /// for the answer to go under. A request arriving while one is held
    /// cannot happen under the layer's one-permit bound; were it to, the
    /// earlier request can no longer be answered, and the session closes.
    fn serve(&mut self, session: Session, request: ServeRequest, asked: Asked, taken: Taken) {
        if self.serving.insert(session, (taken, asked)).is_some() {
            tracing::debug!(%session, "a request arrived while one was being served");
            self.serving.remove(&session);
            self.close(session);
            return;
        }
        let store = Arc::clone(&self.store);
        let inputs = self.inputs.clone();
        tokio::task::spawn_blocking(move || {
            let served = match request {
                ServeRequest::Headers(request) => serve_headers(&store, &request)
                    .map_err(|err| err.to_string())
                    .and_then(|response| encode_reply(&Answer::Headers(response)))
                    .map(Served::Reply),
                ServeRequest::Bodies(request) => answer_bodies(
                    &request,
                    serve_bodies(&store, &request).map_err(|err| err.to_string()),
                )
                .map(Served::Reply),
                ServeRequest::BundleBodies(request) => answer_bundle_bodies(
                    serve_bundle_bodies(&store, &request).map_err(|err| err.to_string()),
                )
                .map(Served::Reply),
                ServeRequest::MissingTxs(request) => serve_missing_txs(&store, &request)
                    .map_err(|err| err.to_string())
                    .and_then(|served| match served {
                        MissingTxsServed::Answer(block) => {
                            encode_reply(&Answer::CompactBlock(block)).map(Served::Reply)
                        }
                        MissingTxsServed::Refused(refused) => Ok(Served::Close(refused)),
                    }),
            };
            let served = served.unwrap_or_else(|err| {
                tracing::error!(%err, "a request could not be served: its session closes");
                Served::Failed
            });
            let _gone = inputs.send(Input::Served { session, served });
        });
    }

    /// Apply one input of the owner's own spawned work. `Break` is
    /// [`end_of`]: that input was not applied.
    fn input(&mut self, input: Input) -> ControlFlow<EndCause> {
        let input = end_of(input)?;
        match input {
            Input::Unjudged(_) => unreachable!("end_of returned this as the owner's end"),
            Input::Proven { job, results } => {
                tracing::trace!(?job, proved = results.len(), last = ?results.last().map(outcome::proved_kind), "a prove job answered");
                self.event(Event::Proven { job, results });
            }
            Input::Entry { tag, reply } => {
                let offered = self.offered.remove(&tag);
                if let Some(offered) = &offered {
                    self.executor.metrics().entered(offered.at.elapsed());
                }
                tracing::trace!(
                    tag,
                    session = offered
                        .as_ref()
                        .map(|offered| offered.session.socket().get()),
                    ?reply,
                    "an entry reply"
                );
                // An offer the owner no longer holds was solicited: a switch
                // then cannot be the arrival, so it is noted.
                let solicited = offered.as_ref().is_none_or(|offered| offered.solicited);
                let arrival = offered.map(|offered| offered.hash);
                // The reply and the room it may have freed are one
                // delivery: the line is published after both.
                self.deliver([
                    RaisedItem::Event(Event::Entry {
                        tag,
                        outcome: outcome::of_reply(reply, solicited, arrival),
                    }),
                    RaisedItem::Room,
                ]);
            }
            // The latch retry does not read the chain. Going through
            // `event` would drop it when the store cannot be read, and
            // `Idle` is the only state that accepts new evidence.
            Input::AlarmRefused => self.alarm_refused(),
            Input::BundleOffered {
                session,
                h,
                offered,
                relay,
            } => match offered {
                // Admitted against this node's tip: on to every other
                // session, as the supplier had it (`SCS-P25`).
                Ok(BundleOffered::Queued { .. }) => {
                    if let Some(encoded) = relay {
                        let sync = &self.sync;
                        let own = &mut self.own;
                        relay::fan_out(
                            self.sessions
                                .iter_mut()
                                .map(|(session, seat)| (session, &mut seat.places.bundles)),
                            Some(session),
                            relay::Relayed::Bundle(h),
                            &sync.rules_at(h),
                            |session| sync.claimed_count(session),
                            |place| place.send_bundle(&encoded, own.key()),
                        );
                    }
                }
                // Already held, already revealed, or refused against this
                // node's tip: none of these is the sender's fault, since a
                // tip that differs from ours can admit what ours refuses.
                Ok(other) => {
                    tracing::debug!(%session, h = h.to_raw(), ?other, "a relayed bundle not queued");
                }
                Err(err) => {
                    tracing::error!(%err, h = h.to_raw(), "the queue did not answer a relayed bundle");
                }
            },
            Input::Served { session, served } => {
                // The session closed while its request was served: there
                // is nothing to answer, and nothing to close.
                let Some((taken, asked)) = self.serving.remove(&session) else {
                    return ControlFlow::Continue(());
                };
                match served {
                    // The answer goes under the request's own id, on the
                    // session the request arrived on, into the place the
                    // request took when it was delivered: it is never
                    // refused for room. What can refuse it is a
                    // closed session, or a reply that is not the request's
                    // answer or is over its cap, and the session closes
                    // itself for either of those where it refuses. So
                    // nothing is left for this owner to do but say so.
                    Served::Reply(encoded) => {
                        if let Err(refused) = asked.reply(&encoded) {
                            tracing::debug!(%session, %refused, "an answer was not sent");
                        }
                    }
                    Served::Failed => self.close(session),
                    Served::Close(refused) => {
                        tracing::debug!(%session, ?refused, "a missing-tx request closes its session");
                        self.close(session);
                    }
                }
                // The answer is sent (or the session closed): the session
                // may read its next message.
                drop(taken);
            }
        }
        ControlFlow::Continue(())
    }

    /// An announced block (2008): the block, the transactions it
    /// carried, and its bundle references. A payload that does not decode, or a
    /// pruned entry, is the sender's form failure.
    fn announce(&mut self, session: Session, payload: &[u8]) {
        let announced = match NewCompactBlock::load(payload) {
            Ok(announced) if !announced.b.pruned => announced,
            Ok(_) => {
                tracing::debug!(%session, "a pruned announcement");
                self.close(session);
                return;
            }
            Err(err) => {
                tracing::debug!(%session, %err, "an announcement that does not decode");
                self.close(session);
                return;
            }
        };
        let body = BlockBody {
            block: announced.b.block,
            txs: announced
                .b
                .txs
                .into_iter()
                .map(|tx| TxBody::Full(tx.blob))
                .collect(),
            bundle_references: announced.b.bundle_references,
            bundle_bodies: Vec::new(),
        };
        self.event(Event::Announce { session, body });
    }

    /// Relay a block the model relays (module docs): the block with its
    /// bundle references and no transactions, as 2008, to every established
    /// session but `from`, its supplier. A block no session supplied, such as one
    /// this node mined, goes to every established session.
    fn relay(&mut self, hash: BlockHash, from: Option<Session>) {
        let (height, compact) = match relay::announcement(&self.store, &hash) {
            Ok(Some(announced)) => announced,
            Ok(None) => {
                tracing::debug!(?hash, "a relayed block is no longer on the main chain");
                return;
            }
            Err(err) => {
                tracing::error!(%err, "the store could not be read: the relay is dropped");
                return;
            }
        };
        // Encoded once, sent to every session.
        let encoded = match encode_notice::<CompactBlock>(&compact) {
            Ok(encoded) => encoded,
            Err(err) => {
                tracing::error!(%err, "a relayed block did not encode");
                return;
            }
        };
        let sync = &self.sync;
        relay::fan_out(
            self.sessions
                .iter_mut()
                .map(|(session, seat)| (session, &mut seat.places.compact_blocks)),
            from,
            relay::Relayed::Block(height),
            &sync.rules_at(height),
            |session| sync.claimed_count(session),
            |place| place.send(&encoded),
        );
    }

    fn tip(&mut self, changed: &TipChanged) {
        let Some(tip) = changed.tip else {
            return;
        };
        let Some(height) = tip.count.tip() else {
            return;
        };
        self.event(Event::Tip {
            tip: Tip {
                height,
                hash: tip.top_id,
            },
        });
    }

    /// The latch watch's report. Recording it does not read the chain: the
    /// watch is the store's answer. The plan that follows still wants a
    /// snapshot, and waits when that read fails. A dropped report would
    /// leave a write that landed in flight, where nothing retries it.
    fn latch(&mut self, set: bool) {
        let mut out = Vec::new();
        if let Ok(wall) = self.executor.wall() {
            self.sync.set_wall(wall);
        }
        let now = self.now();
        match self.store.begin_read() {
            Ok(snap) => {
                let main = SnapshotView::new(&snap);
                let tables = Tables(&self.sessions);
                if let Err(err) = self.sync.handle(
                    Event::Latch { set },
                    &main,
                    &tables,
                    now,
                    &mut self.rng,
                    &mut out,
                ) {
                    tracing::error!(%err, "the store could not be read: the event is dropped");
                }
            }
            Err(err) => {
                tracing::error!(
                    %err,
                    "the store could not be read: the latch is recorded and the plan waits"
                );
                self.sync.latch_reported(set);
            }
        }
        self.run(out);
        self.published.alarm_tx.send_replace(self.sync.alarm());
    }

    /// Publish the model's header frontier for the ranked list, when it
    /// moved. A receiver that has gone is the ingest stopping; its end is
    /// its own to report.
    fn publish_frontier(&mut self) {
        let frontier = self
            .sync
            .frontier()
            .map(|(seed, work)| Frontier { seed, work });
        self.frontier.send_if_modified(|current| {
            if *current == frontier {
                return false;
            }
            *current = frontier;
            true
        });
    }

    /// Report the door's room when it moved. Inside a batch the sample is
    /// asked of the batch and taken when the loop reaches it
    /// ([`Raised::push`]).
    fn room(&mut self) {
        self.raise(RaisedItem::Room);
    }

    /// The door's room, when it is not the count last reported.
    fn sample_room(&mut self) -> Option<usize> {
        let room = self.door.room();
        if self.seats == Some(room) {
            return None;
        }
        self.seats = Some(room);
        Some(room)
    }

    /// Close `session` for a fault of the peer's. The session layer
    /// records the close and tells every owner; this owner forgets the
    /// session on that call, not here.
    fn close(&mut self, session: Session) {
        if let Some(seat) = self.sessions.get(&session) {
            seat.handle.close(CloseCause::new(CloseKind::LocalClose));
        }
    }

    fn arm(&mut self, deadline: Instant, session: Session, request: u64) {
        self.arm_wake(deadline, Wake::Request(session, request));
    }

    fn arm_wake(&mut self, deadline: Instant, wake: Wake) {
        let tick = self.tick_of(deadline);
        self.deadlines.entry(tick).or_default().push(wake);
        self.rearm();
    }

    fn rearm(&mut self) {
        let next = self.deadlines.keys().next().copied();
        if next == self.armed {
            return;
        }
        self.armed = next;
        let result = match next {
            Some(tick) => self.timer.arm(tick),
            None => self.timer.clear(),
        };
        if let Err(err) = result {
            tracing::error!(?err, "a sync deadline could not be armed");
        }
    }

    fn deadlines_due(&mut self) {
        self.armed = None;
        let now = self.timer.clock().now();
        let later = self
            .deadlines
            .split_off(&Tick::new(now.get().saturating_add(1)));
        let due = std::mem::replace(&mut self.deadlines, later);
        for wake in due.into_values().flatten() {
            match wake {
                Wake::Request(session, request) => {
                    self.event(Event::Deadline { session, request });
                }
                Wake::AlarmRetry => self.alarm_retry(),
                Wake::Warnings => {
                    self.warnings.woken(self.now());
                    self.publish_warnings();
                }
            }
        }
        self.rearm();
    }

    /// A header refused by this node's clock. Its session is still held:
    /// the model asks for the close after this record.
    fn ahead_of_clock(&mut self, session: Session, dated: AheadOfClock) {
        let endpoint = self
            .sessions
            .get(&session)
            .map(|seat| *seat.handle.endpoint());
        let past = |at: Timestamp| at.to_raw().saturating_sub(dated.clock.to_raw());
        let (header, newest) = (past(dated.header), past(dated.newest));
        let standing = self.warnings.clock.standing().is_some();
        let now = self.moment();
        if self.clock.refused(endpoint.as_ref(), dated, now, standing) {
            tracing::warn!(
                %session,
                header_ahead_s = header,
                newest_ahead_s = newest,
                limit_s = shekyl_difficulty::FTL_SECONDS,
                "a peer's block is dated too far ahead of this computer's clock: it is refused, and the session closes"
            );
        } else {
            tracing::debug!(
                %session,
                header_ahead_s = header,
                newest_ahead_s = newest,
                "a header dated too far ahead of the clock"
            );
        }
    }

    /// The owner's now, with the sleep its own clock leaves out.
    fn moment(&self) -> Moment {
        Moment {
            at: self.now(),
            asleep: self.timer.clock().asleep(),
        }
    }

    /// Weigh every standing warning, tell the operator of each that begins
    /// or ends, publish what they say, and arm the wake that weighs them
    /// again. After everything the owner handles, and at that wake.
    fn publish_warnings(&mut self) {
        let clock_again = self.publish_clock();
        self.publish_view();
        if let Some(at) = self.warnings.next_wake(self.now(), clock_again) {
            self.arm_wake(at, Wake::Warnings);
        }
    }

    /// Weigh the refusals against the clock as it reads now. A clock that
    /// does not read says nothing, and what stood stands. The returned
    /// interval is how soon that weighing must be repeated while the
    /// warning stands.
    fn publish_clock(&mut self) -> Option<Duration> {
        // The clock first: a sleep between the two reads then makes the
        // figure larger for one weighing, and never ends the warning.
        let Ok(wall) = self.executor.wall() else {
            return self.warnings.clock.again();
        };
        let reading = self.clock.behind(self.moment(), wall);
        let Weighing { edge, again } = self.warnings.clock.weigh(reading);
        match (edge, reading) {
            (Some(Edge::Begins), Some(behind)) => tracing::warn!(
                target: "global",
                "This computer's clock appears to be about {} behind other nodes' clocks. This node cannot accept new blocks until it is corrected. Check this computer's date and time.",
                spoken(behind)
            ),
            (Some(Edge::Over), _) => tracing::info!(
                target: "global",
                "This computer's clock no longer appears to be behind other nodes' clocks."
            ),
            // The figure moves at every weighing. The line said that the
            // clock is behind; Status carries the figure as it stands.
            (Some(Edge::Begins | Edge::Changed) | None, _) => {}
        }
        self.published.clock_tx.send_if_modified(|current| {
            let moved = *current != reading;
            *current = reading;
            moved
        });
        again
    }

    /// Publish the model's view. The stall is logged once when it sets,
    /// at `warn`, and once when it clears (CS-5 F5, rule 82). Nothing here
    /// acts on it: new sessions clear it on their next event (CS-Q7).
    fn publish_view(&mut self) {
        let view = self.sync.view().map(Session::socket);
        let behind = matches!(
            self.published.view_tx.borrow().state,
            SyncState::Behind { .. }
        );
        // A catch-up ends on the best chain: `Synced`, `Following`, or
        // `Arriving` when the next block is already proven.
        let reached = match view.state {
            SyncState::Synced | SyncState::Following { .. } | SyncState::Arriving => true,
            SyncState::NoView | SyncState::Behind { .. } => false,
        };
        if behind && reached {
            // The per-block profile (CS-5 §8): every phase the node timed
            // since it opened, once each time a sync reaches the best chain.
            match self.executor.artifact().to_json_line() {
                Ok(profile) => tracing::info!(
                    target_height = ?view.target.tip(),
                    %profile,
                    "sync reached the best chain; the phases so far"
                ),
                Err(err) => tracing::error!(%err, "the sync profile did not encode"),
            }
        }
        match self.warnings.stall.weigh(view.stalled.then_some(())) {
            Some(Edge::Begins) => {
                let fork = self.sync.uncapped();
                let clock = self.warnings.clock.standing().copied();
                let cause = stall_cause(fork, self.live_stall_fault(fork), clock);
                tracing::warn!(
                    target_height = ?view.target.tip(),
                    sessions = view.sessions.len(),
                    %cause,
                    "sync is stalled"
                );
            }
            Some(Edge::Over) => {
                tracing::info!(sessions = view.sessions.len(), "sync is no longer stalled");
            }
            // The stall says nothing but that it stands.
            Some(Edge::Changed) | None => {}
        }
        self.published.view_tx.send_if_modified(|current| {
            if *current == view {
                return false;
            }
            *current = view;
            true
        });
    }

    /// Run one batch of the model's commands, in order, and return what it
    /// raised for the model: the delivery loop's next frame
    /// ([`Self::drain`]). Nothing here calls back into the model.
    fn commands(&mut self, out: Vec<Command<Session>>) -> VecDeque<RaisedItem> {
        assert!(
            matches!(self.batch, Batch::Delivering),
            "a batch runs only in the delivery loop, and never inside another"
        );
        self.batch = Batch::Draining(Raised::new());
        // Bundle bodies the store held for a waiting block: told to the
        // model after this batch, so its handling never runs while this
        // batch is being drained.
        let mut held_bodies = Vec::new();
        // Body requests not sent: told to the model after this batch, as
        // the held bundle bodies are, and before them.
        let mut unsent = Vec::new();
        // Missing-transaction requests not sent, told the same way.
        let mut unasked_txs = Vec::new();
        for command in out {
            match command {
                Command::Publish { state } => {
                    self.state_tx.send_replace(state);
                }
                Command::RequestHeaders {
                    session,
                    id,
                    request,
                    deadline,
                } => {
                    tracing::trace!(
                        %session,
                        id,
                        locator = request.block_ids.len(),
                        "a header request"
                    );
                    // The deadline starts when the request is sent. It
                    // ends the model's wait and closes nobody, so a
                    // request the table had no place for arms it too:
                    // nothing else would end that wait. One that did not
                    // encode the model has forgotten, and one to a
                    // session gone ends with the session.
                    match self.ask_headers(session, id, &request) {
                        Sent::Out | Sent::NoPlace => self.arm(deadline, session, id),
                        Sent::Not => {}
                    }
                }
                Command::ArmOpening {
                    session,
                    id,
                    deadline,
                }
                | Command::ArmDraw {
                    session,
                    id,
                    deadline,
                }
                | Command::ArmFill {
                    session,
                    id,
                    deadline,
                } => self.arm(deadline, session, id),
                Command::RequestBodies {
                    session,
                    id,
                    request,
                    deadline,
                    on,
                } => {
                    match read_bodies_cap(&self.store, &self.rules, &mut self.memo, on) {
                        Ok(cap) => {
                            // The deadline starts when the request is sent.
                            // A cap that did not read, below, arms none: no
                            // answer is coming. Nor does a request the table
                            // had no place for: a body deadline excludes its
                            // session, which was never asked. The model is
                            // told, and frees the span.
                            match self.ask_bodies(session, id, request, cap) {
                                Sent::Out => self.arm(deadline, session, id),
                                Sent::NoPlace => {
                                    unsent.push(UnsentNotice::NoPlace {
                                        session,
                                        request: id,
                                    });
                                }
                                Sent::Not => {}
                            }
                        }
                        Err(fault) => {
                            let disposition = fault.disposition();
                            match disposition {
                                CapDisposition::Refused { .. } => tracing::warn!(
                                    %session,
                                    ?on,
                                    %fault,
                                    "a body request is not sent: its branch holds an invalid block, which is refused"
                                ),
                                CapDisposition::Store | CapDisposition::Branch => tracing::warn!(
                                    %session,
                                    ?on,
                                    %fault,
                                    "a body request's answer cap did not read: not sent"
                                ),
                            }
                            unsent.push(UnsentNotice::Cap {
                                session,
                                request: id,
                                on,
                                disposition,
                                fault: Box::new(fault),
                            });
                        }
                    }
                }
                Command::Prove {
                    job,
                    class,
                    seed,
                    items,
                } => {
                    tracing::trace!(?job, ?class, ?seed, items = items.len(), "a prove job");
                    let executor = Arc::clone(&self.executor);
                    let inputs = self.inputs.clone();
                    tokio::spawn(async move {
                        let input = match crate::executor::prove(executor, class, seed, items).await
                        {
                            Ok(results) => Input::Proven { job, results },
                            Err(fault) => Input::Unjudged(fault),
                        };
                        let _gone = inputs.send(input);
                    });
                }
                Command::Offer { arrivals } => self.offer(arrivals),
                Command::AheadOfClock { session, dated } => self.ahead_of_clock(session, dated),
                Command::Close { session, cause } => {
                    tracing::debug!(%session, ?cause, "chain sync closes a session");
                    self.close(session);
                }
                Command::HeadersSpent { session, cause } => {
                    tracing::debug!(%session, ?cause, "a session's headers from H* yielded nothing");
                }
                Command::RaiseAlarm { fork_at, tip, work } => {
                    // The latch watch carries the write back as `Latch`; a
                    // refusal comes back as `AlarmRefused`, and the model
                    // retries it.
                    let alarm = self.alarm.clone();
                    let inputs = self.inputs.clone();
                    tokio::spawn(async move {
                        let evidence = FollowingDegraded { fork_at, tip, work };
                        if let Err(err) = alarm.raise(evidence).await {
                            tracing::error!(?err, "the latch could not be written; it is retried");
                            let _gone = inputs.send(Input::AlarmRefused);
                        }
                    });
                }
                Command::ArmAlarmRetry { deadline } => self.arm_wake(deadline, Wake::AlarmRetry),
                Command::Relay { hash, from } => self.relay(hash, from),
                Command::RequestBundleBodies {
                    session,
                    block,
                    references,
                } => held_bodies.extend(self.ask_bundle_bodies(session, block, &references)),
                Command::RequestMissingTxs {
                    session,
                    block,
                    indices,
                    id,
                    deadline,
                } => {
                    // How many blocks this node's chain holds, as the
                    // request states it. A store that does not read sends
                    // no request: the count is not guessed. A store that
                    // reads no tip is an empty chain, which holds zero
                    // blocks: there zero is the count and not a stand-in.
                    let count = self
                        .store
                        .begin_read()
                        .and_then(|snap| snap.tip())
                        .map(|tip| relay::chain_count(tip.recorded.as_ref()).to_raw());
                    let sent = match count {
                        Ok(current) => {
                            let request = RequestCompactMissingTx {
                                block_hash: *block.as_bytes(),
                                current_blockchain_height: current,
                                missing_tx_indices: indices,
                            };
                            self.ask::<MissingTxs>(
                                session,
                                &request,
                                Out::MissingTxs(block),
                                |places| &mut places.missing_txs,
                            )
                            .is_ok()
                        }
                        Err(err) => {
                            tracing::error!(%err, "the store could not be read: a missing-tx request is not sent");
                            false
                        }
                    };
                    // The deadline starts when the request is sent. It
                    // passes the session over and closes nobody. No room
                    // for another 2009 on the session, or no session: the
                    // model asks the next announcer.
                    if sent {
                        self.arm(deadline, session, id);
                    } else {
                        unasked_txs.push((session, block));
                    }
                }
            }
        }
        let Batch::Draining(raised) = std::mem::replace(&mut self.batch, Batch::Delivering) else {
            unreachable!("this batch was draining");
        };
        unsent
            .into_iter()
            .map(RaisedItem::Unsent)
            .chain(unasked_txs.into_iter().map(|(session, block)| {
                RaisedItem::Event(Event::MissingTxsUnasked { session, block })
            }))
            .chain(held_bodies.into_iter().map(RaisedItem::Event))
            .chain(raised.items)
            .collect()
    }

    /// Offer bound arrivals to the entry. A refused span answers every
    /// arrival in it: no room is `NoRoom`, and an oversize arrival is
    /// `Oversize` while the rest of its span is wanted again.
    fn offer(&mut self, arrivals: Vec<BoundArrival<Session>>) {
        if arrivals.is_empty() {
            return;
        }
        let mut pending = Vec::with_capacity(arrivals.len());
        let span: Vec<EntryArrival> = arrivals
            .into_iter()
            .map(|arrival| {
                let BoundArrival {
                    tag,
                    session,
                    header,
                    body,
                    solicited,
                } = arrival;
                let hash = header.hash();
                pending.push((tag, session, solicited, hash));
                EntryArrival {
                    tag: ArrivalTag(tag),
                    session: SessionId(session.socket().get()),
                    judged: header,
                    block: body.block,
                    bodies: body.txs,
                    bundle_references: body.bundle_references,
                    bundle_bodies: body.bundle_bodies,
                }
            })
            .collect();
        // The door's own measure, so an arrival it would admit is never
        // called oversize here.
        let tags: Vec<(u64, Session, bool, BlockHash, usize)> = span
            .iter()
            .zip(pending)
            .map(|(arrival, (tag, session, solicited, hash))| {
                (tag, session, solicited, hash, arrival.bytes())
            })
            .collect();
        match self.door.offer_bound(span) {
            Ok(tickets) => {
                // The span's seat wait: from the earliest refusal for room
                // among its arrivals to this offer, or none when the door
                // seated it first time. A record only (CS-5 §10's cap
                // sweep reads it); nothing below decides on it.
                let waited = self
                    .transit
                    .take_seat_wait(tags.iter().map(|(tag, _, _, _, _)| *tag));
                self.executor.metrics().seated(waited);
                if let Some((_, session, _, _, _)) = tags.first() {
                    tracing::debug!(
                        %session,
                        blocks = tags.len(),
                        waited_us = waited.map_or(0, micros),
                        waited = waited.is_some(),
                        "a body span seated"
                    );
                }
                for (tag, session, solicited, hash, _) in &tags {
                    self.offered.insert(
                        *tag,
                        Offered {
                            session: *session,
                            solicited: *solicited,
                            hash: *hash,
                            at: Instant::now(),
                        },
                    );
                }
                for ticket in tickets {
                    let inputs = self.inputs.clone();
                    tokio::spawn(async move {
                        let tagged = ticket.reply().await;
                        let _gone = inputs.send(Input::Entry {
                            tag: tagged.tag.0,
                            reply: tagged.reply,
                        });
                    });
                }
                // The model spent these seats when it offered. A span that
                // finishes before the sample below can return the door to
                // the count last reported, and a suppressed sample would
                // leave the model short of the door.
                self.seats = None;
            }
            Err(refusal) => {
                let max = self
                    .door
                    .max_arrival_bytes()
                    .and_then(|max| usize::try_from(max).ok());
                let now = Instant::now();
                for (tag, session, solicited, _, bytes) in tags {
                    let outcome = outcome::of_refusal(refusal, solicited, bytes, max);
                    if outcome == Outcome::NoRoom {
                        // The wait is timed from the first refusal: a
                        // body refused again keeps its first.
                        self.transit.note_seat(tag, now, session);
                        // `NoRoom` froze the model's seats at zero until a
                        // `Room`. The sample below is suppressed while the
                        // door's count is the one last reported, and a
                        // refusal need not have moved it (a span the door
                        // would not seat at any count: seen 2026-11-02, a
                        // node `behind` for good with its seats frozen), so
                        // the count is forgotten here and the next sample
                        // is always a `Room`.
                        self.seats = None;
                    }
                    tracing::debug!(
                        %session,
                        tag,
                        ?refusal,
                        ?outcome,
                        solicited,
                        "the door refused an offer"
                    );
                    self.event(Event::Entry { tag, outcome });
                }
            }
        }
        self.room();
    }
}

#[cfg(test)]
#[path = "owner_tests.rs"]
mod tests;
