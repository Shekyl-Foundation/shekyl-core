// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Up to `SESSIONS_PER_CLIENT` sessions to one daemon under one grant.
//!
//! The lifecycle, whole (`docs/design/RPC_CHANNEL_RT_W12_PREFLIGHT.md`,
//! "The pool's lifecycle"):
//!
//! - **One runtime.** A pool captures the runtime it is built in. Every
//!   connection's task ([`connection`]) and the pool's one upkeep task
//!   ([`upkeep`]) are spawned there. A pool whose runtime has shut down
//!   lends nothing.
//! - **One count.** The semaphore's permits are the only count of
//!   sessions. A connection's task owns one from before its dial until the
//!   node has closed its end, whatever becomes of its [`Session`]. The one
//!   exception is a transport that cannot end its writing side and still
//!   be read (`Connection::drive`).
//! - **A session no lend takes is closed.** One that opened for a lend no
//!   longer waiting has sent no record, and is not parked.
//! - **A session is a handle.** Dropped, its task closes the connection.
//!   Given back, it is parked with its permit still its task's.
//! - **Generations.** A session is lent only in the generation it was born
//!   in ([`Pool::renew`]). No permit moves from one session to another.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use hyper::body::Bytes;
use shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE;
use shekyl_rpc_channel::SESSIONS_PER_CLIENT;
use shekyl_rpc_grants::GrantSet;
use tokio::runtime::Handle;
use tokio::sync::{oneshot, watch, OwnedSemaphorePermit, Semaphore};

use super::handshake::ChannelTarget;
use super::session::Session;
use super::ChannelFault;
use crate::reply_bound::Bounded;
use crate::ReplyBound;

/// How one lent exchange ended. A deadline is not a hangup: only
/// [`ExchangeEnd::HungUp`] is rechecked for revocation.
enum ExchangeEnd {
    /// The node answered.
    Answer(Vec<u8>),
    /// The node's reply passed the call's bound. The session still owes
    /// the rest of the body, so it is dropped, never parked.
    Over(ReplyBound),
    /// The session ended under the call. Do not resend the body.
    HungUp,
    /// The call's bound elapsed. Do not dial.
    Budget,
    /// The exchange failed for a reason that is not a hangup.
    Failed(ChannelFault),
}

/// `finished` is `None` when the call bound elapsed before the exchange did.
fn exchange_end(finished: Option<Result<Bounded<Vec<u8>>, ChannelFault>>) -> ExchangeEnd {
    match finished {
        Some(Ok(Bounded::Within(body))) => ExchangeEnd::Answer(body),
        Some(Ok(Bounded::Over(bound))) => ExchangeEnd::Over(bound),
        Some(Err(ChannelFault::Closed)) => ExchangeEnd::HungUp,
        Some(Err(ChannelFault::Budget)) | None => ExchangeEnd::Budget,
        Some(Err(fault)) => ExchangeEnd::Failed(fault),
    }
}

/// What a revocation recheck does with the session it opened.
///
/// `Ok` parks that session: the original body is not sent on it. An
/// admission fault is reported as itself, and so is a runtime that has
/// gone: each is every later call's fault too. Any other failure leaves the
/// call a close, because the recheck could not name a stronger fact.
fn recheck_end<T>(opened: Result<T, ChannelFault>) -> Result<T, ChannelFault> {
    match opened {
        Ok(opened) => Ok(opened),
        Err(fault) if fault.admission_stop() || fault == ChannelFault::RuntimeGone => Err(fault),
        Err(_) => Err(ChannelFault::Closed),
    }
}

/// How long a pool's extra session may sit idle before the pool closes it.
///
/// **Assumption** (Rick, 2026-11-15). Reopening an extra costs the daemon
/// one handshake (`shekyl_rpc_channel::budget::HANDSHAKE_DAEMON_CPU_NANOS`).
/// RT-P10's churn series passed on this idle (`RPC_CHANNEL.md` §8). The
/// kept session idles at the record stream's own limit
/// (`shekyl_rpc_stream::RECORD_IDLE`), as the daemon's side does.
pub const EXTRA_SESSION_IDLE: Duration = Duration::from_secs(30);

/// How often a pool's upkeep runs.
const KEEPER_TICK: Duration = Duration::from_secs(1);

/// Which renewal of a pool ([`Pool::renew`]) a session was born in. Two
/// are only ever compared for equality.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Generation(u64);

impl Generation {
    /// The generation a renewal starts. A wrap would need 2^64 renewals,
    /// and could only make one ancient session look current.
    fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}

/// What a lend's look found ([`Pool::look`]).
enum Look {
    /// The pool will not lend: its stop, as [`allow_lend`] says it.
    Stopped(ChannelFault),
    /// A parked session of this generation.
    Lent(Lent),
    /// Nothing parked: the lend has joined the waiters, and waits for a
    /// session handed to it here or a permit, whichever comes first.
    Wait(oneshot::Receiver<Lent>),
}

/// The lends waiting for a session, longest-waiting first. A session given
/// back goes to the first that still waits, and is parked only when none
/// does, so a lend that arrives later never takes a session from one that
/// waits ([`Pool::park`], [`Pool::look`]). Not a count: nothing reads its
/// length.
struct Waiters<T> {
    queue: VecDeque<oneshot::Sender<T>>,
}

impl<T> Default for Waiters<T> {
    fn default() -> Self {
        Self {
            queue: VecDeque::new(),
        }
    }
}

impl<T> Waiters<T> {
    /// Join at the back. Waiters that have left are cleared first, so the
    /// queue holds no more than the lends waiting now and one per lend
    /// that has left since the last join or hand-off.
    fn join(&mut self) -> oneshot::Receiver<T> {
        self.queue.retain(|waiter| !waiter.is_closed());
        let (waiter, handed) = oneshot::channel();
        self.queue.push_back(waiter);
        handed
    }

    /// Hand `value` to the longest-waiting waiter still there. `Some`
    /// gives it back when none is.
    fn hand(&mut self, mut value: T) -> Option<T> {
        while let Some(waiter) = self.queue.pop_front() {
            match waiter.send(value) {
                Ok(()) => return None,
                Err(back) => value = back,
            }
        }
        Some(value)
    }
}

/// Leave the waiters, and take back what was handed meanwhile. After the
/// close no hand-off can reach this waiter, so one either came before it
/// and is read here, or goes to the next waiter.
fn take_back<T>(handed: &mut oneshot::Receiver<T>) -> Option<T> {
    handed.close();
    handed.try_recv().ok()
}

/// A lend's place among the waiters ([`Waiters`]). However the lend ends
/// its wait (a permit came first, the deadline passed, or the lend was
/// dropped), a session handed to it in the meantime is not lost: the lend
/// takes it ([`Self::leave`]), or the drop parks it again.
struct Waiting<'p> {
    pool: &'p Pool,
    handed: oneshot::Receiver<Lent>,
}

impl Waiting<'_> {
    /// Leave the waiters; the session handed meanwhile, if one was.
    fn leave(&mut self) -> Option<Lent> {
        take_back(&mut self.handed)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Some(lent) = self.leave() {
            self.pool.park(lent);
        }
    }
}

/// A parked session, when it was parked, and the generation it was born in.
struct Idle {
    session: Session,
    since: tokio::time::Instant,
    generation: Generation,
}

/// What a connection's task answers its lend with.
type Opening = Result<Lent, ChannelFault>;

/// Up to `SESSIONS_PER_CLIENT` sessions to one daemon under one grant (§8).
pub struct Pool {
    target: ChannelTarget,
    request: GrantSet,
    /// The runtime this pool was built for, where every connection and
    /// the upkeep run.
    runtime: Handle,
    /// The only count of this pool's sessions. A permit is one connection
    /// the node may count for this key, and its connection's task owns it.
    slots: Arc<Semaphore>,
    /// `true` until the upkeep task is dropped. The runtime drops that
    /// task when it shuts down. [`Self::live`] reads it.
    live: Arc<AtomicBool>,
    state: Mutex<PoolState>,
    /// This pool, for its tasks, which must not keep it alive.
    me: Weak<Pool>,
}

#[derive(Default)]
struct PoolState {
    /// The session the pool keeps however long it idles. Filled by the
    /// first session to be parked, and by the oldest extra when this one
    /// has closed.
    kept: Option<Idle>,
    /// Parked sessions beyond the kept one, oldest first. [`Pool::lend`]
    /// takes the newest. Each is closed after [`EXTRA_SESSION_IDLE`].
    extras: Vec<Idle>,
    /// Whether a session has been held: a refusal at message 3 after one is
    /// a revocation.
    held: bool,
    /// Why the pool stopped; it does not dial again.
    stopped: Option<ChannelFault>,
    /// Which renewal of the pool this is ([`Pool::renew`]). A session, and
    /// an outcome of opening one, belong to the generation in which the
    /// open began. A session of an earlier generation is never lent again,
    /// and an outcome of one never sets the stop, the grant or `held`.
    generation: Generation,
    /// The grant the daemon gave, once known.
    granted: Option<(GrantSet, GrantSet)>,
    /// Where a pool asked to keep a session reports its stop
    /// ([`Pool::keep`]). `None` for a pool that never dials on its own.
    keeping: Option<watch::Sender<Option<ChannelFault>>>,
    /// The lends waiting for a session. While one waits, no session this
    /// pool would lend is parked: [`Pool::park`] hands it over instead.
    waiting: Waiters<Lent>,
}

/// A session lent by the pool, with the generation it was born in. Given
/// back with [`Pool::give_back`], it is parked for the next lend. Dropped
/// instead, its caller cancelled or its exchange failed, it closes. Either
/// way its permit stays with its connection's task, which frees it once
/// the node has closed its end (`Connection::drive` names the one
/// transport that cannot wait for that).
pub struct Lent {
    session: Session,
    generation: Generation,
}

impl Lent {
    /// The session, for a test that drives one itself. A shipped build
    /// reaches a lent session only through [`Pool::post`] and
    /// [`Pool::send`], each of which names the exchange's limit.
    #[cfg(any(test, feature = "test-override"))]
    pub fn session(&mut self) -> &mut Session {
        &mut self.session
    }
}

/// Drop parked sessions the daemon has closed.
fn drop_closed(state: &mut PoolState) {
    if state
        .kept
        .as_ref()
        .is_some_and(|idle| idle.session.is_closed())
    {
        state.kept = None;
    }
    state.extras.retain(|idle| !idle.session.is_closed());
}

/// A lend the pool has allowed, at one generation. [`allow_lend`] is the
/// only constructor: the stop is read first, and `generation` is the one
/// read beside it. A session is judged with [`Self::fits`]. An open stamps
/// `generation` on the session it starts.
#[derive(Clone, Copy, Debug)]
struct AllowedLend {
    generation: Generation,
}

impl AllowedLend {
    /// A session born in `born` that the node has not `closed`.
    fn fits(self, born: Generation, closed: bool) -> bool {
        born == self.generation && !closed
    }
}

/// Allow a lend, or say the pool's stop. The stop is a fact about the
/// pool, read once ([`unless_gone`]), beside the generation a session of
/// this lend must have been born in. Nothing about a session is read here,
/// so a stopped pool drops no parked session: the caller returns before it
/// walks them.
///
/// A runtime that has gone refuses only through a stop. With no stop it
/// has ended every session's connection, so [`AllowedLend::fits`] drops
/// those already seen closed, and a session not yet seen closed is lent.
/// Its exchange says [`ChannelFault::RuntimeGone`].
///
/// # Errors
///
/// The pool's stop, through [`unless_gone`].
fn allow_lend(state: &PoolState, live: bool) -> Result<AllowedLend, ChannelFault> {
    if let Some(fault) = unless_gone(state.stopped.as_ref(), live) {
        return Err(fault);
    }
    Ok(AllowedLend {
        generation: state.generation,
    })
}

/// The pool's stop as a lend says it: the stop itself, unless the pool's
/// runtime has gone. A stop is a refusal of the key, whose remedy is to
/// connect again once someone has acted; with the runtime gone nothing
/// can open, and the remedy is a restart ([`ChannelFault::RuntimeGone`]).
fn unless_gone(stopped: Option<&ChannelFault>, live: bool) -> Option<ChannelFault> {
    stopped.map(|stop| {
        if live {
            stop.clone()
        } else {
            ChannelFault::RuntimeGone
        }
    })
}

/// A parked session for a lend: the newest extra, then the kept one, of
/// those the pool has allowed ([`allow_lend`]) and that fit
/// ([`AllowedLend::fits`]). Each that does not fit is dropped here. A
/// stopped pool lends none and drops none: [`allow_lend`] fails before
/// this walk, and the parked sessions stay until a renewal overtakes them.
///
/// # Errors
///
/// The pool's stop, through [`allow_lend`], whether or not a session is
/// parked.
fn take_idle(state: &mut PoolState, live: bool) -> Result<Option<Lent>, ChannelFault> {
    let allowed = allow_lend(state, live)?;
    let fits = |idle: &Idle| allowed.fits(idle.generation, idle.session.is_closed());
    state.extras.retain(&fits);
    if state.kept.as_ref().is_some_and(|idle| !fits(idle)) {
        state.kept = None;
    }
    Ok(state
        .extras
        .pop()
        .or_else(|| state.kept.take())
        .map(|idle| Lent {
            session: idle.session,
            generation: idle.generation,
        }))
}

/// Park a session. The first parked session is the kept one; every later
/// one is an extra. One the node closes while parked goes with
/// [`drop_closed`]; one a renewal overtakes goes with [`take_idle`] or the
/// upkeep.
fn store_idle(state: &mut PoolState, lent: Lent) {
    let idle = Idle {
        session: lent.session,
        since: tokio::time::Instant::now(),
        generation: lent.generation,
    };
    if state.kept.is_none() && state.extras.is_empty() {
        state.kept = Some(idle);
    } else {
        state.extras.push(idle);
    }
}

/// The next parked session to close. First a session `stale` says is of an
/// earlier generation ([`Pool::renew`]), the kept one included, whatever
/// its age: it is never lent again, and the kept slot is for a session of
/// the current grant. Then the oldest extra `expired` says has idled past
/// [`EXTRA_SESSION_IDLE`]. A current kept session stays whatever its age,
/// and a missing one is filled by the oldest extra first, even one past
/// the limit, so the pool keeps one session while it has any.
fn take_expired<T>(
    kept: &mut Option<T>,
    extras: &mut Vec<T>,
    stale: impl Fn(&T) -> bool,
    expired: impl Fn(&T) -> bool,
) -> Option<T> {
    if kept.as_ref().is_some_and(&stale) {
        return kept.take();
    }
    if let Some(at) = extras.iter().position(&stale) {
        return Some(extras.remove(at));
    }
    if kept.is_none() && !extras.is_empty() {
        *kept = Some(extras.remove(0));
    }
    let at = extras.iter().position(expired)?;
    Some(extras.remove(at))
}

/// One connection's task, on its pool's runtime. It owns `permit` from
/// before the dial until the node has closed its end of the connection
/// (`Connection::drive`, which names the one transport that cannot wait for
/// that), or until nothing was opened. A permit that stands for a
/// connection is freed nowhere else: a lend holds one only until it gives
/// it here, and a stopped pool's open drops it before any dial.
///
/// The outcome of the open is the pool's whether or not the lend that
/// asked still waits ([`Pool::opened`]). The pool is not held while the
/// connection is driven, and a connection whose pool is gone is closed.
async fn connection(
    pool: Weak<Pool>,
    target: ChannelTarget,
    request: GrantSet,
    generation: Generation,
    permit: OwnedSemaphorePermit,
    reply: oneshot::Sender<Opening>,
) {
    let opened = match target.open(request).await {
        Ok(opened) => Session::over(opened, None).await,
        Err(fault) => Err(fault),
    };
    let (session, driven) = match opened {
        Ok((session, driven)) => (Ok(session), Some(driven)),
        Err(fault) => (Err(fault), None),
    };
    match pool.upgrade() {
        Some(pool) => pool.opened(generation, session, reply),
        // Dropped with `session`, which closes the connection.
        None => drop((session, reply)),
    }
    if let Some(driven) = driven {
        driven.drive().await;
    }
    drop(permit);
}

/// Cleared when dropped. The upkeep task holds one, so the flag falls when
/// that task is dropped: the runtime shut down, or the spawn was cancelled.
struct UpkeepLive(Arc<AtomicBool>);

impl Drop for UpkeepLive {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The pool's one upkeep task, on its runtime, every [`KEEPER_TICK`] for as
/// long as anything else holds the pool ([`Pool::tend`]): it holds the pool
/// only through a round, the kept session's open included. It goes on after
/// a stop, since a renewal can follow one.
///
/// `_live` is held for the whole task, the sleep included. Dropping the
/// task, because the runtime shut down, clears the pool's liveness flag.
async fn upkeep(pool: Weak<Pool>, _live: UpkeepLive) {
    loop {
        tokio::time::sleep(KEEPER_TICK).await;
        let Some(pool) = pool.upgrade() else {
            return;
        };
        pool.tend().await;
    }
}

impl Pool {
    /// A pool on `runtime` to `target`, asking for `request` on every
    /// session. Its connections and its upkeep run on `runtime`, whichever
    /// runtime its callers are on, so the pool is good for as long as that
    /// runtime runs. Nothing is dialed until [`Self::open_kept`] or the
    /// first [`Self::lend`].
    #[must_use]
    pub fn new(runtime: Handle, target: ChannelTarget, request: GrantSet) -> Arc<Self> {
        let live = Arc::new(AtomicBool::new(true));
        let pool = Arc::new_cyclic(|me| Self {
            target,
            request,
            runtime,
            slots: Arc::new(Semaphore::new(SESSIONS_PER_CLIENT)),
            live: Arc::clone(&live),
            state: Mutex::new(PoolState::default()),
            me: me.clone(),
        });
        // The task holds the flag. A runtime that has already shut down
        // drops the task as it is spawned, and the flag falls then.
        drop(
            pool.runtime
                .spawn(upkeep(pool.me.clone(), UpkeepLive(live))),
        );
        pool
    }

    /// Keep one session open: the upkeep opens one again when the pool
    /// holds no connection, and sends the pool's stop to `ended` when it
    /// has one. A revocation found there, with no request in flight, is the
    /// same stop a request would report. A pool never asked to keep a
    /// session never dials on its own.
    pub fn keep(&self, ended: watch::Sender<Option<ChannelFault>>) {
        self.state().keeping = Some(ended);
    }

    /// One round of upkeep: close what is parked and no longer wanted, then
    /// keep a session if this pool was asked to ([`Self::keep`]).
    async fn tend(&self) {
        self.close_expired();
        let Some(ended) = self.state().keeping.clone() else {
            return;
        };
        let say_stop = |stopped: ChannelFault| {
            ended.send_if_modified(|said| {
                let new = said.as_ref() != Some(&stopped);
                if new {
                    *said = Some(stopped);
                }
                new
            });
        };
        if let Some(stopped) = self.stopped() {
            say_stop(stopped);
            return;
        }
        // Every permit free is no connection at all: none lent, none
        // parked, and none still closing at the node (save on a transport
        // that cannot end its writing side, `Connection::drive`).
        if self.slots.available_permits() < SESSIONS_PER_CLIENT {
            return;
        }
        if let Err(fault) = self.open_kept().await {
            match self.stopped() {
                Some(stopped) => say_stop(stopped),
                None => tracing::warn!("the channel's kept session did not open again: {fault}"),
            }
        }
    }

    /// Close each parked session of an earlier generation, and each extra
    /// idle past [`EXTRA_SESSION_IDLE`]. Each is dropped, and its task
    /// frees its permit once the node has closed its end.
    fn close_expired(&self) {
        let now = tokio::time::Instant::now();
        let mut closing = Vec::new();
        {
            let mut state = self.state();
            drop_closed(&mut state);
            let PoolState {
                kept,
                extras,
                generation,
                ..
            } = &mut *state;
            let current = *generation;
            while let Some(idle) = take_expired(
                kept,
                extras,
                |idle| idle.generation != current,
                |idle| now.duration_since(idle.since) >= EXTRA_SESSION_IDLE,
            ) {
                closing.push(idle);
            }
        }
        drop(closing);
    }

    /// Renew the pool in place: a new generation, with no stop and no
    /// grant known, so the next lend asks the node anew, and an enrollment
    /// or a grant added since is taken up. That a session was held stays
    /// known, so a refusal after the renewal is still said as a revocation.
    ///
    /// No session born before the renewal is lent again. The calls already
    /// on the pool end on the sessions they were lent, and an outcome of an
    /// open begun before it does not stop the renewed pool or set its
    /// grant. A parked session of an earlier generation is dropped by the
    /// next lend or by the upkeep's next round: within a second, unless
    /// that round is opening the kept session ([`Self::keep`]), which is
    /// bounded ([`Self::open_kept`]). Its task keeps its permit until the node
    /// has closed it, so the pool never holds more than
    /// [`SESSIONS_PER_CLIENT`] connections across the renewal, and never
    /// dials one past them while the node still counts a closed one (save
    /// on a transport that cannot end its writing side, `Connection::drive`).
    pub fn renew(&self) {
        let mut state = self.state();
        state.generation = state.generation.next();
        state.stopped = None;
        state.granted = None;
    }

    fn state(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The target.
    #[must_use]
    pub fn target(&self) -> &ChannelTarget {
        &self.target
    }

    /// The grants this pool's sessions ask for.
    #[must_use]
    pub fn request(&self) -> GrantSet {
        self.request
    }

    /// How many of the pool's permits are free: connections it may still
    /// open. For a test that a place has come back.
    #[cfg(any(test, feature = "test-override"))]
    #[must_use]
    pub fn free_places(&self) -> usize {
        self.slots.available_permits()
    }

    /// Why the pool stopped, if it has.
    #[must_use]
    pub fn stopped(&self) -> Option<ChannelFault> {
        self.state().stopped.clone()
    }

    /// The ceiling and the grant the daemon gave, once a session opened.
    #[must_use]
    pub fn granted(&self) -> Option<(GrantSet, GrantSet)> {
        self.state().granted
    }

    /// Open the kept session now, so the grant is known and reported at
    /// start (§8, §6.2).
    ///
    /// No call stands behind this, so it sets its own bound: the node has
    /// [`HANDSHAKE_DEADLINE`] to answer the session's first request, as it
    /// has for the handshake before it.
    ///
    /// # Errors
    ///
    /// [`ChannelFault`], as [`Self::lend`], and [`ChannelFault::TimedOut`]
    /// when the first request is not answered in time. That session is
    /// dropped.
    pub async fn open_kept(&self) -> Result<(GrantSet, GrantSet), ChannelFault> {
        let mut lent = self.lend().await?;
        // Nothing else will be sent until a caller arrives. The daemon
        // closes a session that sends no record within the handshake
        // deadline, so the kept session confirms itself before it is parked.
        lent.session
            .confirm(HANDSHAKE_DEADLINE)
            .await
            .map_err(|fault| match fault {
                ChannelFault::Budget => ChannelFault::TimedOut,
                fault => fault,
            })?;
        let granted = (lent.session.ceiling(), lent.session.granted());
        self.give_back(lent);
        Ok(granted)
    }

    /// A session for one exchange, for a test that holds it across the call.
    ///
    /// A shipped build has no public lend. [`Self::post`], [`Self::send`] and
    /// [`Self::open_kept`] are the callers, and they use [`Self::lend_session`].
    ///
    /// # Errors
    ///
    /// As [`Self::lend_session`].
    #[cfg(any(test, feature = "test-override"))]
    pub async fn lend(&self) -> Result<Lent, ChannelFault> {
        self.lend_session().await
    }

    /// The private [`Self::lend_session`], so a shipped build's callers keep
    /// the name.
    #[cfg(not(any(test, feature = "test-override")))]
    async fn lend(&self) -> Result<Lent, ChannelFault> {
        self.lend_session().await
    }

    /// A session for one exchange: a parked one of this generation, or a
    /// new one while the pool holds fewer connections than the cap;
    /// otherwise wait, bounded by the handshake deadline, for whichever
    /// comes first of a session being parked and a permit coming free. A
    /// new session's open is bounded apart, by the handshake's own retry
    /// policy (`ChannelTarget::open`), on the pool's runtime. A permit
    /// that stood for a connection comes free only once the node has
    /// closed it, so a lend never dials while the node still counts a
    /// closed session (save on a transport that cannot end its writing
    /// side, `Connection::drive`).
    ///
    /// Waiting lends are served in the order they came, for sessions and
    /// permits alike. A session given back goes to the longest-waiting lend
    /// ([`Waiters`]), and a lend that arrives later finds nothing parked
    /// while one waits. The lend checks a handed session again when it
    /// takes it ([`Self::take_handed`]). Each lend asks for a permit once,
    /// so it keeps its place in the permits' queue for its whole wait. A
    /// lend fails
    /// [`ChannelFault::PoolFull`] only when no session came back and no
    /// permit came free before its deadline.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::PoolFull`] when neither came in time; the pool's
    /// stop; [`ChannelFault::RuntimeGone`] when the pool's runtime has shut
    /// down; or why a new session did not open.
    async fn lend_session(&self) -> Result<Lent, ChannelFault> {
        let deadline = tokio::time::Instant::now() + HANDSHAKE_DEADLINE;
        // One place in the permits' queue for the whole wait, however many
        // times the lend looks.
        let acquiring = tokio::time::timeout_at(deadline, Arc::clone(&self.slots).acquire_owned());
        let mut acquiring = std::pin::pin!(acquiring);
        loop {
            let mut waiting = match self.look() {
                Look::Stopped(fault) => return Err(fault),
                Look::Lent(lent) => return Ok(lent),
                Look::Wait(handed) => Waiting { pool: self, handed },
            };
            let permit = tokio::select! {
                biased;
                Ok(lent) = &mut waiting.handed => match self.take_handed(lent)? {
                    Some(lent) => return Ok(lent),
                    // Renewed since the hand-off: look again.
                    None => continue,
                },
                permit = acquiring.as_mut() => permit,
            };
            // A session handed as the permit came, or as the deadline
            // passed, is lent if it still may be: the permit, if one came,
            // goes back unused.
            if let Some(lent) = waiting.leave() {
                if let Some(lent) = self.take_handed(lent)? {
                    return Ok(lent);
                }
            }
            let permit = permit
                .map_err(|_| ChannelFault::PoolFull)?
                .map_err(|_| ChannelFault::PoolFull)?;
            return self.open_session(permit).await;
        }
    }

    /// A session handed to this lend ([`Self::park`]), allowed as a look
    /// allows a parked one ([`allow_lend`], [`AllowedLend::fits`]), now
    /// that the lend runs. A stop, a renewal, the node's close or the end
    /// of the pool's runtime may have come since the session was given
    /// back, or since it was handed. A session that does not fit (`None`)
    /// sends the lend to look again; it joins the waiters anew, at the
    /// back, but keeps its place for a permit.
    ///
    /// # Errors
    ///
    /// The pool's stop, through [`allow_lend`]. The handed session is
    /// dropped: the lend owned it, and the lend has failed.
    fn take_handed(&self, lent: Lent) -> Result<Option<Lent>, ChannelFault> {
        let state = self.state();
        let allowed = allow_lend(&state, self.live())?;
        Ok(allowed
            .fits(lent.generation, lent.session.is_closed())
            .then_some(lent))
    }

    /// One look for a session by a lend. The stop, the parked sessions and
    /// the waiters are read under one lock: a revocation that lands between
    /// two locks would otherwise lend a session the pool has already
    /// stopped, and a lend that finds nothing joins the waiters in the
    /// same lock, so no session can be parked between its look and its
    /// wait. A dial allows the lend itself ([`Self::open_session`]).
    fn look(&self) -> Look {
        let mut state = self.state();
        match take_idle(&mut state, self.live()) {
            Err(fault) => Look::Stopped(fault),
            Ok(Some(lent)) => Look::Lent(lent),
            Ok(None) => Look::Wait(state.waiting.join()),
        }
    }

    /// Whether the pool's runtime still runs ([`unless_gone`]).
    ///
    /// The upkeep task holds the liveness flag. The runtime drops that task
    /// when it shuts down, and the flag falls. The read does not spawn and
    /// does not wait, so a runtime that is alive but not being run does not
    /// hold the caller and does not queue a task per refusal.
    fn live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }

    /// One POST on a lent session, bounded by `within`.
    ///
    /// A session that ends under the call is rechecked for revocation, and
    /// the body is not sent again. A budget expiry is [`ChannelFault::Budget`]:
    /// the in-flight session is dropped and the pool does not dial.
    ///
    /// `within` starts once a session is lent. The lend before it has a
    /// bound and a fault of its own, the handshake deadline and
    /// [`ChannelFault::PoolFull`], so a call ends
    /// within the two together, and a full pool is never reported as a node
    /// that was slow to answer.
    ///
    /// # Errors
    ///
    /// [`ChannelFault`], from lending, the exchange, the budget, or the
    /// revocation recheck.
    pub async fn post(&self, body: Vec<u8>, within: Duration) -> Result<Vec<u8>, ChannelFault> {
        match self.post_within(body, within, None).await? {
            Bounded::Within(body) => Ok(body),
            // No bound was asked, and a reply read with none is never over
            // one; the arm is the type's, not a path.
            Bounded::Over(bound) => Err(ChannelFault::Local(bound.exceeded().to_string())),
        }
    }

    /// [`Self::post`] with the reply read no further than `bound`. A reply
    /// past it is [`Bounded::Over`], and its session is dropped: it still
    /// owes the rest of the body and cannot carry another call.
    ///
    /// # Errors
    ///
    /// As [`Self::post`].
    pub(crate) async fn post_within(
        &self,
        body: Vec<u8>,
        within: Duration,
        bound: Option<ReplyBound>,
    ) -> Result<Bounded<Vec<u8>>, ChannelFault> {
        let mut lent = self.lend().await?;
        // One limit for the whole exchange. Each step names it too, since
        // a session sends nothing without one.
        let exchange = async {
            lent.session.confirm(within).await?;
            lent.session.post_within(body, within, bound).await
        };
        match exchange_end(tokio::time::timeout(within, exchange).await.ok()) {
            ExchangeEnd::Answer(body) => {
                self.give_back(lent);
                Ok(Bounded::Within(body))
            }
            ExchangeEnd::Over(bound) => {
                drop(lent);
                Ok(Bounded::Over(bound))
            }
            ExchangeEnd::HungUp => Err(self.closed_exchange(lent).await),
            ExchangeEnd::Budget => {
                drop(lent);
                Err(ChannelFault::Budget)
            }
            ExchangeEnd::Failed(fault) => {
                if fault.keeps_session() {
                    self.give_back(lent);
                } else {
                    drop(lent);
                }
                Err(fault)
            }
        }
    }

    /// Give a session back after its exchange, for a test that held the lend.
    ///
    /// A shipped build parks through [`Self::post`] and [`Self::send`].
    #[cfg(any(test, feature = "test-override"))]
    pub fn give_back(&self, lent: Lent) {
        self.park(lent);
    }

    /// Latch `fault` as the pool's stop while a test still holds a parked
    /// session. A shipped build latches the stop only from an admission
    /// failure ([`Self::opened`]).
    #[cfg(any(test, feature = "test-override"))]
    pub fn stop_for_test(&self, fault: ChannelFault) {
        self.state().stopped = Some(fault);
    }

    /// The private [`Self::park`], so a shipped build's callers keep the name.
    #[cfg(not(any(test, feature = "test-override")))]
    fn give_back(&self, lent: Lent) {
        self.park(lent);
    }

    /// Hand `lent` to the longest-waiting lend, or park it when none
    /// waits. One the node has closed is dropped, and closes. Whoever
    /// takes a session allows the pool, then fits the session, under the
    /// pool's state as it is then ([`allow_lend`]): the waiting lend
    /// ([`Self::take_handed`]) or a look ([`take_idle`]). One of an earlier
    /// generation ([`Self::renew`]) does not fit and is dropped; one of a
    /// stopped pool fails the lend, and stays parked if a look found it.
    /// Its permit is its task's either way, so nothing here counts.
    fn park(&self, lent: Lent) {
        if lent.session.is_closed() {
            return;
        }
        let mut state = self.state();
        if let Some(lent) = state.waiting.hand(lent) {
            store_idle(&mut state, lent);
        }
    }

    /// A closed exchange can be the first evidence of revocation. The
    /// closed session is dropped, and the recheck is a lend: it dials only
    /// when no session is parked and a permit is free within the handshake
    /// deadline, and the session it is lent is parked for the next call.
    /// An admission fault, or a runtime that has gone, is the call's fault;
    /// anything else leaves the hangup a close, and the next call meets a
    /// revocation if there is one. The original call is never resent.
    pub(super) async fn closed_exchange(&self, lent: Lent) -> ChannelFault {
        drop(lent);
        match recheck_end(self.lend().await) {
            Ok(lent) => {
                self.give_back(lent);
                ChannelFault::Closed
            }
            Err(fault) => fault,
        }
    }

    /// Open a session on `permit`, in the generation the pool is in as the
    /// open begins. The open runs in a task of its own on the pool's
    /// runtime ([`connection`]), which owns the permit from here on.
    ///
    /// A stopped pool opens nothing: every dial is here, so a stop that
    /// lands while a caller waits for a permit is read in the same lock as
    /// the generation.
    ///
    /// Dropping this future does not end the open. Its outcome is still
    /// the pool's, and a session it opens is closed ([`Self::opened`]).
    ///
    /// # Errors
    ///
    /// The pool's stop; [`ChannelFault::RuntimeGone`] when the pool's
    /// runtime has shut down; or why the session did not open.
    async fn open_session(&self, permit: OwnedSemaphorePermit) -> Result<Lent, ChannelFault> {
        let generation = {
            let state = self.state();
            allow_lend(&state, self.live())?.generation
        };
        let (reply, opening) = oneshot::channel();
        drop(self.runtime.spawn(connection(
            self.me.clone(),
            self.target.clone(),
            self.request,
            generation,
            permit,
            reply,
        )));
        // A task answers before it ends, unless it is dropped first: with
        // its runtime, at a shutdown that finds it not yet run or still
        // opening, and on a task spawned after the shutdown too, the
        // permit with it. (A panic would end it unanswered as well; the
        // release build aborts on one.)
        opening.await.unwrap_or(Err(ChannelFault::RuntimeGone))
    }

    /// Take the outcome of an open begun in `generation`, and answer the
    /// lend that asked. The outcome is the pool's (the stop, the grant,
    /// `held`) only while the pool is still that generation: an open begun
    /// before a renewal answers its own call and nothing more. A refusal
    /// of the key after a session was held is a revocation.
    ///
    /// A session no lend takes, its caller cancelled, is closed, not
    /// parked: it has sent no record, and the node would close it at its
    /// handshake deadline, perhaps under the next call lent it. So is one
    /// whose answer was sent but never read: it is dropped with the reply.
    fn opened(
        &self,
        generation: Generation,
        session: Result<Session, ChannelFault>,
        reply: oneshot::Sender<Opening>,
    ) {
        let opening = {
            let mut state = self.state();
            let current = state.generation == generation;
            match session {
                Ok(session) => {
                    if current {
                        state.held = true;
                        state.granted = Some((session.ceiling(), session.granted()));
                    }
                    Ok(Lent {
                        session,
                        generation,
                    })
                }
                Err(fault) => {
                    let fault = match fault {
                        ChannelFault::NotEnrolled {
                            network,
                            fingerprint,
                        } if state.held => ChannelFault::Revoked {
                            network,
                            fingerprint,
                        },
                        fault => fault,
                    };
                    if current && fault.admission_stop() {
                        state.stopped = Some(fault.clone());
                    }
                    Err(fault)
                }
            }
        };
        // An answer that cannot be delivered is dropped, its session with it.
        drop(reply.send(opening));
    }

    /// One exchange on a lent session, bounded by `within` and given back
    /// after it is answered. A session that failed under the exchange, or
    /// whose answer did not come inside `within`, is dropped, and closes.
    ///
    /// The tunnel is the caller, and `within` is the limit of the method
    /// the request names (`shekyl_rpc_types::wire::within_of`,
    /// `RPC_CHANNEL.md` `RT-O39`). It starts once a session is lent, as
    /// [`Self::post`]'s does: the lend has its own bound and its own fault.
    ///
    /// A hangup is not rechecked here. The tunnel is the caller, and its
    /// pool is asked to [`Self::keep`] a session: the upkeep opens the next
    /// one and says the stop. A wallet's pool never dials on its own, so
    /// [`Self::post`] rechecks a hangup itself ([`Self::closed_exchange`]).
    /// Folding that recheck into this send would dial beside the upkeep.
    ///
    /// # Errors
    ///
    /// [`ChannelFault`], from the lending or the exchange;
    /// [`ChannelFault::Budget`] when the answer is not whole inside
    /// `within`.
    pub async fn send(
        &self,
        request: hyper::Request<Bytes>,
        within: Duration,
    ) -> Result<hyper::Response<Bytes>, ChannelFault> {
        let mut lent = self.lend().await?;
        let response = lent.session.send(request, within).await;
        if response.is_ok() {
            self.give_back(lent);
        }
        response
    }
}

#[cfg(test)]
#[path = "pool_tests.rs"]
mod tests;
