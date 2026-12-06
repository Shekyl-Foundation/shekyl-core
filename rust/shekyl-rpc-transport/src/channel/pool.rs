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

use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use hyper::body::Bytes;
use shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE;
use shekyl_rpc_channel::SESSIONS_PER_CLIENT;
use shekyl_rpc_grants::GrantSet;
use tokio::runtime::Handle;
use tokio::sync::{oneshot, watch, Notify, OwnedSemaphorePermit, Semaphore};

use super::handshake::ChannelTarget;
use super::session::Session;
use super::ChannelFault;

/// How one lent exchange ended. A deadline is not a hangup: only
/// [`ExchangeEnd::HungUp`] is rechecked for revocation.
enum ExchangeEnd {
    /// The node answered.
    Answer(Vec<u8>),
    /// The session ended under the call. Do not resend the body.
    HungUp,
    /// The call's bound elapsed. Do not dial.
    Budget,
    /// The exchange failed for a reason that is not a hangup.
    Failed(ChannelFault),
}

/// `finished` is `None` when the call bound elapsed before the exchange did.
fn exchange_end(finished: Option<Result<Vec<u8>, ChannelFault>>) -> ExchangeEnd {
    match finished {
        Some(Ok(body)) => ExchangeEnd::Answer(body),
        Some(Err(ChannelFault::Closed)) => ExchangeEnd::HungUp,
        Some(Err(fault)) => ExchangeEnd::Failed(fault),
        None => ExchangeEnd::Budget,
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
/// **Assumption** (Rick, 2026-11-15). Basis: a session costs each side
/// about 2.16 ms of CPU to open on the floor device (RT-P6), so an extra
/// closed after 30 s of quiet and opened again costs the daemon at most
/// 2.16 ms per 30 s, 0.0072 % of one core, for each extra. RT-P10 measures
/// the pool under load. The kept session idles at the record stream's own
/// limit (`shekyl_rpc_stream::RECORD_IDLE`), as the daemon's side does.
pub const EXTRA_SESSION_IDLE: Duration = Duration::from_secs(30);

/// How often a pool's upkeep runs.
const KEEPER_TICK: Duration = Duration::from_secs(1);

/// Which renewal of a pool ([`Pool::renew`]) a session was born in. Two
/// are only ever compared for equality.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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
    /// The pool is stopped.
    Stopped(ChannelFault),
    /// A parked session of this generation.
    Lent(Lent),
    /// Nothing: the lend waits for a session or a permit.
    Wait,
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
    /// Wakes a lend that waits at the cap when a session is parked.
    parked: Notify,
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
    /// The session.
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

/// A parked session for a lend: the newest extra, then the kept one. Only
/// one of the pool's generation is lent. One the daemon has closed, or of
/// an earlier generation, is dropped here: its task closes it, and frees
/// its permit once the node has closed its end.
fn take_idle(state: &mut PoolState) -> Option<Lent> {
    drop_closed(state);
    let current = state.generation;
    state.extras.retain(|idle| idle.generation == current);
    if state
        .kept
        .as_ref()
        .is_some_and(|idle| idle.generation != current)
    {
        state.kept = None;
    }
    let idle = state.extras.pop().or_else(|| state.kept.take())?;
    Some(Lent {
        session: idle.session,
        generation: idle.generation,
    })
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

/// The pool's one upkeep task, on its runtime, every [`KEEPER_TICK`] for as
/// long as anything else holds the pool ([`Pool::tend`]): it holds the pool
/// only through a round, the kept session's open included. It goes on after
/// a stop, since a renewal can follow one.
async fn upkeep(pool: Weak<Pool>) {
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
        let pool = Arc::new_cyclic(|me| Self {
            target,
            request,
            runtime,
            slots: Arc::new(Semaphore::new(SESSIONS_PER_CLIENT)),
            parked: Notify::new(),
            state: Mutex::new(PoolState::default()),
            me: me.clone(),
        });
        drop(pool.runtime.spawn(upkeep(pool.me.clone())));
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
    /// bounded by the handshake. Its task keeps its permit until the node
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
    /// # Errors
    ///
    /// [`ChannelFault`], as [`Self::lend`].
    pub async fn open_kept(&self) -> Result<(GrantSet, GrantSet), ChannelFault> {
        let mut lent = self.lend().await?;
        // Nothing else will be sent until a caller arrives. The daemon
        // closes a session that sends no record within the handshake
        // deadline, so the kept session confirms itself before it is parked.
        lent.session.confirm().await?;
        let granted = (lent.session.ceiling(), lent.session.granted());
        self.give_back(lent);
        Ok(granted)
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
    /// Waiting lends are not queued for parked sessions. A session parked
    /// wakes the longest-waiting lend, but a lend that looks before that
    /// one runs takes the session first, and the woken lend waits on. It
    /// keeps its place in the permits' queue for its whole wait, so it is
    /// next for a permit; but with more callers than the cap and every
    /// session busy, a lend can reach its deadline while others are served.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::PoolFull`] when neither came in time; the pool's
    /// stop; [`ChannelFault::RuntimeGone`] when the pool's runtime has shut
    /// down; or why a new session did not open.
    pub async fn lend(&self) -> Result<Lent, ChannelFault> {
        let deadline = tokio::time::Instant::now() + HANDSHAKE_DEADLINE;
        // One place in the permits' queue for the whole wait, so a lend
        // woken for a session another took does not go to the back.
        let acquiring = tokio::time::timeout_at(deadline, Arc::clone(&self.slots).acquire_owned());
        let mut acquiring = std::pin::pin!(acquiring);
        let permit = loop {
            let woken = self.parked.notified();
            let mut woken = std::pin::pin!(woken);
            match self.look(woken.as_mut()) {
                Look::Stopped(stopped) => return Err(self.unless_gone(stopped)),
                Look::Lent(lent) => return Ok(lent),
                Look::Wait => {}
            }
            tokio::select! {
                biased;
                () = woken => {}
                permit = acquiring.as_mut() => {
                    break permit
                        .map_err(|_| ChannelFault::PoolFull)?
                        .map_err(|_| ChannelFault::PoolFull)?;
                }
            }
        };
        self.open_session(permit).await
    }

    /// One look for a session by a lend that will wait if it finds none.
    /// The lend is registered to be woken (`woken`, enabled here) before
    /// it looks, so a session parked at any moment after the registration
    /// wakes a registered lend ([`Self::wake_a_lend`]), the longest-waiting
    /// first: each parking wakes one, and while any is registered two
    /// parkings are not folded into one wake. With none registered, a
    /// parking is stored for the next registration, which looks again.
    ///
    /// The wait is the window in which a revocation lands: a parked session
    /// of a stopped pool is not lent either. A dial reads the stop itself
    /// (`open_session`).
    fn look(&self, woken: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>) -> Look {
        woken.enable();
        if let Some(stopped) = self.stopped() {
            return Look::Stopped(stopped);
        }
        take_idle(&mut self.state()).map_or(Look::Wait, Look::Lent)
    }

    /// Wake one lend waiting for a session, for the session just parked.
    fn wake_a_lend(&self) {
        self.parked.notify_one();
    }

    /// `stop`, unless the pool's runtime has gone. A stop is a refusal of
    /// the key, whose remedy is to connect again once someone has acted;
    /// with the runtime gone nothing can open, and the remedy is a restart
    /// ([`ChannelFault::RuntimeGone`]).
    ///
    /// The runtime is asked with a task that does nothing. One spawned on
    /// a runtime that has shut down is shut down as it is spawned, so its
    /// handle already answers cancelled; on a live runtime it has not run
    /// yet, or has run. The handle is read once, without waiting, so a
    /// runtime that is alive but not being run does not hold the caller.
    ///
    /// The read is `unconstrained`: a caller whose task has spent its
    /// cooperative budget would otherwise be told "not yet" by a handle
    /// that has its answer.
    fn unless_gone(&self, stop: ChannelFault) -> ChannelFault {
        use std::future::Future as _;
        let probe = tokio::task::unconstrained(self.runtime.spawn(async {}));
        let mut probe = std::pin::pin!(probe);
        let mut asked = std::task::Context::from_waker(std::task::Waker::noop());
        match probe.as_mut().poll(&mut asked) {
            std::task::Poll::Ready(Err(ended)) if ended.is_cancelled() => ChannelFault::RuntimeGone,
            _ => stop,
        }
    }

    /// One POST on a lent session, bounded by `within`.
    ///
    /// A session that ends under the call is rechecked for revocation, and
    /// the body is not sent again. A budget expiry is [`ChannelFault::Budget`]:
    /// the in-flight session is dropped and the pool does not dial.
    ///
    /// # Errors
    ///
    /// [`ChannelFault`], from lending, the exchange, the budget, or the
    /// revocation recheck.
    pub async fn post(
        &self,
        route: &str,
        body: Vec<u8>,
        within: Duration,
    ) -> Result<Vec<u8>, ChannelFault> {
        let mut lent = self.lend().await?;
        let exchange = async {
            lent.session().confirm().await?;
            lent.session().post(route, body).await
        };
        match exchange_end(tokio::time::timeout(within, exchange).await.ok()) {
            ExchangeEnd::Answer(body) => {
                self.give_back(lent);
                Ok(body)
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

    /// Give a session back after its exchange: it is parked for the next
    /// lend, and a lend waiting at the cap is woken for it. One the node
    /// has closed is dropped. Its permit is its task's either way, so
    /// nothing here counts.
    pub fn give_back(&self, lent: Lent) {
        if lent.session.is_closed() {
            return;
        }
        store_idle(&mut self.state(), lent);
        self.wake_a_lend();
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
            match &state.stopped {
                Some(stopped) => Err(stopped.clone()),
                None => Ok(state.generation),
            }
        };
        let generation = match generation {
            Ok(generation) => generation,
            Err(stopped) => return Err(self.unless_gone(stopped)),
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
                        ChannelFault::NotEnrolled { fingerprint } if state.held => {
                            ChannelFault::Revoked { fingerprint }
                        }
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

    /// One exchange on a lent session, given back after it is answered. A
    /// session that failed under the exchange is dropped, and closes.
    ///
    /// # Errors
    ///
    /// [`ChannelFault`], from the lending or the exchange.
    pub async fn send(
        &self,
        request: hyper::Request<Bytes>,
    ) -> Result<hyper::Response<Bytes>, ChannelFault> {
        let mut lent = self.lend().await?;
        let response = lent.session.send(request).await;
        if response.is_ok() {
            self.give_back(lent);
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deadline is not a closed connection, so it does not recheck revocation.
    #[test]
    fn a_deadline_is_not_a_closed_connection() {
        assert!(matches!(exchange_end(None), ExchangeEnd::Budget));
        assert!(matches!(
            exchange_end(Some(Err(ChannelFault::Closed))),
            ExchangeEnd::HungUp
        ));
        assert!(matches!(
            exchange_end(Some(Err(ChannelFault::TimedOut))),
            ExchangeEnd::Failed(ChannelFault::TimedOut)
        ));
        assert!(matches!(
            exchange_end(Some(Ok(b"ok".to_vec()))),
            ExchangeEnd::Answer(body) if body == b"ok"
        ));
    }

    /// A recheck that opens a session parks it. A terminal admission fault
    /// is the call's fault. A blip stays a close. Red edit: map `Ok` to
    /// `ChannelFault::Closed`, and the parked value disappears.
    #[test]
    fn a_recheck_parks_its_session_and_keeps_an_admission_fault() {
        assert_eq!(recheck_end(Ok(7_u8)).expect("parked"), 7);
        let revoked = ChannelFault::Revoked {
            fingerprint: [1; 32],
        };
        assert_eq!(
            recheck_end::<u8>(Err(revoked.clone())).unwrap_err(),
            revoked
        );
        let not_daemon = ChannelFault::NotTheDaemon {
            at: "127.0.0.1:1".into(),
        };
        assert_eq!(
            recheck_end::<u8>(Err(not_daemon.clone())).unwrap_err(),
            not_daemon
        );
        let unrecognised = ChannelFault::NotRecognised {
            at: "127.0.0.1:1".into(),
        };
        assert_eq!(
            recheck_end::<u8>(Err(unrecognised.clone())).unwrap_err(),
            unrecognised
        );
        assert_eq!(
            recheck_end::<u8>(Err(ChannelFault::RuntimeGone)).unwrap_err(),
            ChannelFault::RuntimeGone
        );
        assert_eq!(
            recheck_end::<u8>(Err(ChannelFault::Unreachable {
                at: "127.0.0.1:1".into(),
                cause: "connection refused".into(),
            }))
            .unwrap_err(),
            ChannelFault::Closed
        );
        assert!(ChannelFault::Local("could not build the request".into()).keeps_session());
        assert!(!ChannelFault::SessionCap.keeps_session());
    }

    /// **A stopped pool dials nothing**, whichever path reaches the dial: a
    /// stop that lands while a lend waits to replace a stale session is
    /// read by the open itself. The leg is a loopback port nothing listens
    /// on, so a dial would fail as unreachable, not as the stop. Red edit:
    /// drop the stop check from `open_session`.
    #[tokio::test]
    async fn a_stopped_pool_opens_no_session() {
        let pool = pool_to_nothing();
        let revoked = ChannelFault::Revoked {
            fingerprint: [3; 32],
        };
        pool.state().stopped = Some(revoked.clone());
        let permit = Arc::clone(&pool.slots)
            .try_acquire_owned()
            .expect("a free permit");
        let Err(fault) = pool.open_session(permit).await else {
            panic!("a stopped pool opened a session");
        };
        assert_eq!(fault, revoked);
    }

    /// A pool on this runtime to a loopback port nothing listens on: an
    /// open is refused at once.
    fn pool_to_nothing() -> Arc<Pool> {
        let silent = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free loopback port");
        pool_at(silent)
    }

    /// A pool on this runtime to `at`.
    fn pool_at(at: std::net::SocketAddr) -> Arc<Pool> {
        use shekyl_rpc_channel::handshake::StaticKeypair;
        Pool::new(
            Handle::current(),
            ChannelTarget::new(
                shekyl_network::Network::Regtest.network_id(),
                StaticKeypair::generate()
                    .expect("a daemon key")
                    .public()
                    .clone(),
                StaticKeypair::generate().expect("a client key"),
                super::super::Leg::ip(at, None),
            ),
            GrantSet::EMPTY,
        )
    }

    /// **A pool whose runtime has shut down lends nothing**, and holds no
    /// permit for the connection it could not start. Red edit: in
    /// `open_session`, spawn the connection with `tokio::spawn`, and the
    /// lend dials on the caller's runtime (and fails as unreachable).
    #[test]
    fn a_pool_whose_runtime_is_gone_lends_nothing() {
        let home = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the pool's runtime");
        let pool = home.block_on(async { pool_to_nothing() });
        drop(home);
        let asked = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        for _ in 0..2 {
            let Err(fault) = asked.block_on(pool.lend()) else {
                panic!("a pool whose runtime is gone lent a session");
            };
            assert_eq!(fault, ChannelFault::RuntimeGone);
        }
        assert_eq!(pool.slots.available_permits(), SESSIONS_PER_CLIENT);
    }

    /// **A stopped pool whose runtime has gone says the runtime** (Copilot
    /// on #1642): its stop, a refusal of the key, names a remedy that
    /// cannot help once nothing can open. While the runtime lives, the stop
    /// is said as it is: a runtime alive but not being run does not hold
    /// the caller. Red edits: in `lend`, return the stop without
    /// `unless_gone`; the same in `open_session`.
    #[test]
    fn a_stopped_pool_whose_runtime_is_gone_says_the_runtime() {
        let home = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the pool's runtime");
        let pool = home.block_on(async { pool_to_nothing() });
        let refused = ChannelFault::NotEnrolled {
            fingerprint: [7; 32],
        };
        pool.state().stopped = Some(refused.clone());
        let Err(fault) = home.block_on(pool.lend()) else {
            panic!("a stopped pool lent a session");
        };
        assert_eq!(fault, refused, "the stop, while the runtime lives");
        drop(home);
        let asked = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let Err(fault) = asked.block_on(pool.lend()) else {
            panic!("a stopped pool lent a session");
        };
        assert_eq!(fault, ChannelFault::RuntimeGone);
        // A stop read by the dial itself, after a permit came free.
        let permit = Arc::clone(&pool.slots)
            .try_acquire_owned()
            .expect("a free permit");
        let Err(fault) = asked.block_on(pool.open_session(permit)) else {
            panic!("a stopped pool opened a session");
        };
        assert_eq!(fault, ChannelFault::RuntimeGone);
    }

    /// **A lend waiting at the cap when the pool's runtime shuts down says
    /// the runtime, not a full pool.** Every permit is held by a task on
    /// the pool's runtime. A lend on another runtime is polled once, and
    /// waits at the cap. The pool's runtime is dropped, its tasks and their
    /// permits with it; the lend takes a freed permit, and its dial finds
    /// the runtime gone. Red edit: in `open_session`, answer an open that
    /// never ran as `PoolFull`.
    #[test]
    fn a_lend_waiting_at_the_cap_when_the_runtime_goes_says_the_runtime() {
        use std::future::Future as _;
        let home = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the pool's runtime");
        let pool = home.block_on(async { pool_to_nothing() });
        let every = u32::try_from(SESSIONS_PER_CLIENT).expect("a small cap");
        let held = Arc::clone(&pool.slots)
            .try_acquire_many_owned(every)
            .expect("every permit");
        drop(home.spawn(async move {
            let _held = held;
            std::future::pending::<()>().await;
        }));
        let asked = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let mut lending = std::pin::pin!(pool.lend());
        {
            let _inside = asked.enter();
            let mut once = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(
                lending.as_mut().poll(&mut once).is_pending(),
                "the lend waits at the cap"
            );
        }
        drop(home);
        let Err(fault) = asked.block_on(lending) else {
            panic!("a pool whose runtime is gone lent a session");
        };
        assert_eq!(fault, ChannelFault::RuntimeGone);
    }

    /// **A lend misses no session parked between its look and its wait**
    /// (Copilot on #1642). Two lends look and find nothing; two sessions
    /// are parked before either waits; each lend is woken. The steps are
    /// taken one by one, so the interleaving is the test's, not the
    /// scheduler's. Red edit: in `look`, drop `enable`: the lends are not
    /// registered when the two parkings wake, the two wakes fold into one,
    /// and the second lend is never woken.
    #[tokio::test]
    async fn a_lend_misses_no_session_parked_between_its_look_and_its_wait() {
        let pool = pool_to_nothing();
        let first = pool.parked.notified();
        let second = pool.parked.notified();
        let mut first = std::pin::pin!(first);
        let mut second = std::pin::pin!(second);
        assert!(matches!(pool.look(first.as_mut()), Look::Wait));
        assert!(matches!(pool.look(second.as_mut()), Look::Wait));
        pool.wake_a_lend();
        pool.wake_a_lend();
        tokio::time::timeout(Duration::from_secs(1), first)
            .await
            .expect("the first lend is woken");
        tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .expect("the second lend is woken");
    }

    /// **A lend woken for a session another took keeps its place in the
    /// permits' queue** (independent review of #1642). At the cap, a lend
    /// waits, and another waiter queues for a permit behind it. The lend is
    /// woken as if a session were parked, finds none, and waits again; a
    /// permit then comes free and is the lend's, not the later waiter's.
    /// The node is a port that takes the connection and never answers, so
    /// the lend's open holds the permit for the test's length. Red edit:
    /// in `lend`, acquire anew on each wait.
    #[tokio::test]
    async fn a_woken_lend_keeps_its_place_for_a_permit() {
        let settle = || async {
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
        };
        let unanswering = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let pool = pool_at(unanswering.local_addr().expect("its address"));
        let every = u32::try_from(SESSIONS_PER_CLIENT).expect("a small cap");
        let mut held = Arc::clone(&pool.slots)
            .try_acquire_many_owned(every)
            .expect("every permit");
        let lending = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { pool.lend().await.map(|_| ()) }
        });
        settle().await;
        let later = tokio::spawn(Arc::clone(&pool.slots).acquire_owned());
        settle().await;
        pool.wake_a_lend();
        settle().await;
        assert!(!lending.is_finished(), "the woken lend waits again");
        drop(held.split(1).expect("one of the held permits"));
        settle().await;
        assert!(
            !later.is_finished(),
            "the freed permit went to the waiter behind the lend"
        );
        lending.abort();
        later.abort();
    }

    /// The outcome of an open is the pool's only in the generation the
    /// open began in, and a refusal of the key after a session was held is
    /// a revocation. Red edits: in `Pool::opened`, drop the `current`
    /// check (an open begun before a renewal stops the renewed pool); drop
    /// the `held` arm (a revoked key reads as never enrolled).
    #[tokio::test]
    async fn an_opens_outcome_is_the_pools_only_in_its_generation() {
        let pool = pool_to_nothing();
        let not_enrolled = || ChannelFault::NotEnrolled {
            fingerprint: [5; 32],
        };
        let revoked = ChannelFault::Revoked {
            fingerprint: [5; 32],
        };
        let before = pool.state().generation;
        pool.renew();

        // Begun before the renewal: answered, and not the pool's stop.
        let (reply, answer) = oneshot::channel();
        pool.opened(before, Err(not_enrolled()), reply);
        assert_eq!(answer.await.expect("answered").err(), Some(not_enrolled()));
        assert_eq!(pool.stopped(), None);

        // In the pool's generation: the stop. A blip is not one.
        let now = pool.state().generation;
        let (reply, answer) = oneshot::channel();
        pool.opened(now, Err(ChannelFault::TimedOut), reply);
        assert_eq!(
            answer.await.expect("answered").err(),
            Some(ChannelFault::TimedOut)
        );
        assert_eq!(pool.stopped(), None);
        let (reply, _unheard) = oneshot::channel();
        pool.opened(now, Err(not_enrolled()), reply);
        assert_eq!(pool.stopped(), Some(not_enrolled()));

        // After a session was held, the same refusal is a revocation.
        pool.renew();
        pool.state().held = true;
        let now = pool.state().generation;
        let (reply, answer) = oneshot::channel();
        pool.opened(now, Err(not_enrolled()), reply);
        assert_eq!(answer.await.expect("answered").err(), Some(revoked.clone()));
        assert_eq!(pool.stopped(), Some(revoked));
    }

    /// The kept session stays however long it idles, and the oldest extra
    /// fills a missing kept session even past the limit. Of the rest, the
    /// oldest extra past [`EXTRA_SESSION_IDLE`] is closed first, one at a
    /// time; a fresh one stays. A session of an earlier generation goes
    /// first whatever its age, the kept one included, so the kept slot is
    /// refilled with a current session. Red edits: skip the promotion in
    /// `take_expired` (a closed kept session takes its oldest extra with
    /// it); drop its stale kept check (a renewed pool keeps a session it
    /// never lends).
    #[test]
    fn the_kept_session_stays_and_idle_extras_go() {
        let now = tokio::time::Instant::now() + Duration::from_secs(3_600);
        let old = now - EXTRA_SESSION_IDLE - Duration::from_secs(1);
        let older = old - Duration::from_secs(1);
        let fresh = now - Duration::from_secs(1);
        // (since, generation); the pool is in generation 1.
        let stale = |idle: &(tokio::time::Instant, u64)| idle.1 != 1;
        let expired =
            |idle: &(tokio::time::Instant, u64)| now.duration_since(idle.0) >= EXTRA_SESSION_IDLE;

        let (mut kept, mut extras) = (Some((older, 1)), vec![(old, 1), (fresh, 1)]);
        assert_eq!(
            take_expired(&mut kept, &mut extras, stale, expired),
            Some((old, 1))
        );
        assert_eq!(take_expired(&mut kept, &mut extras, stale, expired), None);
        assert_eq!((kept, extras), (Some((older, 1)), vec![(fresh, 1)]));

        let (mut kept, mut extras) = (None, vec![(older, 1), (old, 1), (fresh, 1)]);
        assert_eq!(
            take_expired(&mut kept, &mut extras, stale, expired),
            Some((old, 1))
        );
        assert_eq!(take_expired(&mut kept, &mut extras, stale, expired), None);
        assert_eq!((kept, extras), (Some((older, 1)), vec![(fresh, 1)]));

        // A renewal: the fresh kept session of generation 0 goes, then the
        // stale extra, and the current extra fills the kept slot.
        let (mut kept, mut extras) = (Some((fresh, 0)), vec![(fresh, 0), (fresh, 1)]);
        assert_eq!(
            take_expired(&mut kept, &mut extras, stale, expired),
            Some((fresh, 0))
        );
        assert_eq!(
            take_expired(&mut kept, &mut extras, stale, expired),
            Some((fresh, 0))
        );
        assert_eq!(take_expired(&mut kept, &mut extras, stale, expired), None);
        assert_eq!((kept, extras), (Some((fresh, 1)), vec![]));

        let (mut kept, mut extras) = (None, Vec::<(tokio::time::Instant, u64)>::new());
        assert_eq!(take_expired(&mut kept, &mut extras, stale, expired), None);
        assert!(kept.is_none());
    }
}
