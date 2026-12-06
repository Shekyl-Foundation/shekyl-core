// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Up to `SESSIONS_PER_CLIENT` sessions to one daemon under one grant.

use std::sync::{Arc, Mutex, Once, PoisonError, Weak};
use std::time::Duration;

use hyper::body::Bytes;
use shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE;
use shekyl_rpc_channel::SESSIONS_PER_CLIENT;
use shekyl_rpc_grants::GrantSet;
use tokio::sync::{watch, Semaphore};

use super::handshake::ChannelTarget;
use super::session::{LostPlaces, Session, Slot};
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
/// admission fault is reported as itself. Any other failure leaves the
/// call a close, because the recheck could not name a stronger fact.
fn recheck_end<T>(opened: Result<T, ChannelFault>) -> Result<T, ChannelFault> {
    match opened {
        Ok(opened) => Ok(opened),
        Err(fault) if fault.admission_stop() => Err(fault),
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

/// How often a pool looks at its idle sessions.
const KEEPER_TICK: Duration = Duration::from_secs(1);

/// An idle session, when it became idle, and the generation it was opened
/// in ([`Pool::renew`]).
struct Idle {
    session: Session,
    since: tokio::time::Instant,
    generation: u64,
}

/// Up to `SESSIONS_PER_CLIENT` sessions to one daemon under one grant (§8).
pub struct Pool {
    target: ChannelTarget,
    request: GrantSet,
    slots: Arc<Semaphore>,
    /// Places whose connection's task ended before the node closed its end,
    /// held until [`Self::renew`].
    lost: LostPlaces,
    state: Mutex<PoolState>,
    /// This pool, for its sweep ([`sweep`]), which must not keep it alive.
    me: Weak<Pool>,
    /// The sweep starts at the first lend, where a runtime is certain.
    sweeping: Once,
}

#[derive(Default)]
struct PoolState {
    /// The session the pool keeps however long it idles. Filled by the
    /// first session to become idle, and by the oldest extra when this one
    /// has closed.
    kept: Option<Idle>,
    /// Sessions beyond the kept one, oldest first. [`Pool::lend`] takes the
    /// newest. Each is closed after [`EXTRA_SESSION_IDLE`].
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
    generation: u64,
    /// The grant the daemon gave, once known.
    granted: Option<(GrantSet, GrantSet)>,
}

/// A session lent by the pool; given back with [`Pool::give_back`]. Its
/// permit is the session's place: a lent session dropped instead, its
/// caller cancelled or its exchange failed, closes, and frees the permit
/// only once the node has closed its end of the connection.
pub struct Lent {
    session: Session,
    generation: u64,
}

impl Lent {
    /// The session.
    pub fn session(&mut self) -> &mut Session {
        &mut self.session
    }
}

/// Drop sessions the daemon has closed.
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

/// An idle session for a lend, with its generation: one of the current
/// generation first (the newest extra, then the kept session), otherwise
/// one of an earlier generation, which the lend replaces.
fn take_idle(state: &mut PoolState) -> Option<(Session, u64)> {
    drop_closed(state);
    let now = state.generation;
    let idle = if let Some(i) = state.extras.iter().rposition(|idle| idle.generation == now) {
        state.extras.remove(i)
    } else if state
        .kept
        .as_ref()
        .is_some_and(|idle| idle.generation == now)
    {
        state.kept.take()?
    } else if let Some(idle) = state.extras.pop() {
        idle
    } else {
        state.kept.take()?
    };
    Some((idle.session, idle.generation))
}

/// Park a session of `generation`, which holds no place. The first idle
/// session is the kept one; every later one is an extra. A session of an
/// earlier generation is parked too: it still counts among the node's
/// sessions for this key, and the lend that takes it closes it before
/// dialing. One the node closes while parked goes with [`drop_closed`].
fn store_idle(state: &mut PoolState, session: Session, generation: u64) {
    let idle = Idle {
        session,
        since: tokio::time::Instant::now(),
        generation,
    };
    if state.kept.is_none() && state.extras.is_empty() {
        state.kept = Some(idle);
    } else {
        state.extras.push(idle);
    }
}

/// The next idle session to close. First a session `stale` says is of an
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

/// Close the pool's sessions of an earlier generation, and its extras as
/// they idle past [`EXTRA_SESSION_IDLE`], every [`KEEPER_TICK`], for as
/// long as anything holds the pool. It never dials,
/// and it goes on after a stop, since a renewal can follow one.
async fn sweep(pool: Weak<Pool>) {
    loop {
        tokio::time::sleep(KEEPER_TICK).await;
        let Some(pool) = pool.upgrade() else {
            return;
        };
        pool.close_expired();
    }
}

impl Pool {
    /// A pool to `target` asking for `request` on every session. Nothing is
    /// dialed until [`Self::open_kept`] or the first [`Self::lend`].
    #[must_use]
    pub fn new(target: ChannelTarget, request: GrantSet) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            target,
            request,
            slots: Arc::new(Semaphore::new(SESSIONS_PER_CLIENT)),
            lost: LostPlaces::default(),
            state: Mutex::new(PoolState::default()),
            me: me.clone(),
            sweeping: Once::new(),
        })
    }

    /// Close each idle session of an earlier generation, and each extra
    /// idle past [`EXTRA_SESSION_IDLE`], on a free permit that the session
    /// keeps until the node has closed its end, so no lend dials while the
    /// node still counts it. With no permit free, every session is lent and
    /// none is idle.
    fn close_expired(&self) {
        let now = tokio::time::Instant::now();
        while let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() {
            let expired = {
                let mut state = self.state();
                drop_closed(&mut state);
                let PoolState {
                    kept,
                    extras,
                    generation,
                    ..
                } = &mut *state;
                let current = *generation;
                take_expired(
                    kept,
                    extras,
                    |idle| idle.generation != current,
                    |idle| now.duration_since(idle.since) >= EXTRA_SESSION_IDLE,
                )
            };
            let Some(Idle { session, .. }) = expired else {
                return;
            };
            session.take_place(Slot::new(permit, &self.lost));
            drop(session);
        }
    }

    /// Renew the pool in place: no stop and no grant known, so the next
    /// lend asks the node anew, and an enrollment or a grant added since is
    /// taken up. That a session was held stays known, so a refusal after
    /// the renewal is still said as a revocation.
    ///
    /// No session opened before the renewal is lent again. The calls
    /// already on the pool end on the sessions they were lent, and an
    /// outcome of an open begun before it does not stop the renewed pool or
    /// set its grant. The sessions of the earlier generation stay parked,
    /// counted among the node's sessions for this key, until the pool's
    /// sweep closes them, within a second, or a lend takes one first.
    /// Either closes it on a permit that frees only once the node has
    /// closed its end; a lend that took one waits for a permit again. So the
    /// pool never holds more than [`SESSIONS_PER_CLIENT`] sessions across
    /// the renewal, and never dials one past them while the node still
    /// counts a closed one.
    ///
    /// A place lost with its connection's task, when the task's runtime
    /// shut down before the node closed its end, is given back here: the
    /// renewal is the point at which the pool is asked anew.
    pub fn renew(&self) {
        {
            let mut state = self.state();
            state.generation += 1;
            state.stopped = None;
            state.granted = None;
        }
        self.lost.restore();
    }

    fn state(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The target.
    #[must_use]
    pub fn target(&self) -> &ChannelTarget {
        &self.target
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

    /// A session for one exchange: an idle one, or a new one while the
    /// pool holds fewer than the cap; otherwise wait for one, bounded by
    /// the handshake deadline. An idle session of an earlier generation is
    /// closed on the permit the lend took, which frees once the node has
    /// closed its end; the lend then waits for a permit again, within the
    /// same deadline, so it never dials while the node still counts the
    /// closed session, and never waits for the close itself.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::PoolFull`] when none came free in time; the pool's
    /// stop; or why a new session did not open.
    pub async fn lend(&self) -> Result<Lent, ChannelFault> {
        self.sweeping
            .call_once(|| drop(tokio::spawn(sweep(self.me.clone()))));
        if let Some(stopped) = self.stopped() {
            return Err(stopped);
        }
        let deadline = tokio::time::Instant::now() + HANDSHAKE_DEADLINE;
        loop {
            let permit = tokio::time::timeout_at(deadline, Arc::clone(&self.slots).acquire_owned())
                .await
                .map_err(|_| ChannelFault::PoolFull)?
                .map_err(|_| ChannelFault::PoolFull)?;
            let slot = Slot::new(permit, &self.lost);
            // The wait is the window in which a revocation lands: an idle
            // session of a stopped pool is not lent either. A dial reads the
            // stop itself (`open_session`).
            if let Some(stopped) = self.stopped() {
                return Err(stopped);
            }
            let idle = {
                let mut state = self.state();
                take_idle(&mut state).map(|(session, of)| (session, of == state.generation, of))
            };
            let (session, generation) = match idle {
                Some((session, true, generation)) => (session, generation),
                Some((stale, false, _)) => {
                    stale.take_place(slot);
                    drop(stale);
                    continue;
                }
                None => self.open_session().await?,
            };
            session.take_place(slot);
            return Ok(Lent {
                session,
                generation,
            });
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

    /// Give a session back after its exchange. A closed one is dropped
    /// with its place, which frees once the node has closed its end. A live
    /// one leaves its place as it is parked, and the permit is freed after,
    /// so a lend it wakes finds the session idle rather than dialing
    /// another. Whether it is closed is read once, under the pool's lock: a
    /// session is never parked without its place on one reading and dropped
    /// on another.
    pub fn give_back(&self, lent: Lent) {
        let Lent {
            session,
            generation,
        } = lent;
        let mut state = self.state();
        if session.is_closed() {
            drop(state);
            drop(session);
            return;
        }
        let place = session.leave_place();
        store_idle(&mut state, session, generation);
        drop(state);
        drop(place);
    }

    /// A closed exchange can be the first evidence of revocation. The
    /// closed session keeps its place until the node has closed its end;
    /// the recheck takes a place of its own, within the handshake deadline,
    /// and is a close when none comes free. The original call is never
    /// resent. A session the recheck opens is parked for the next call.
    pub(super) async fn closed_exchange(&self, lent: Lent) -> ChannelFault {
        drop(lent);
        let Ok(Ok(permit)) =
            tokio::time::timeout(HANDSHAKE_DEADLINE, Arc::clone(&self.slots).acquire_owned()).await
        else {
            return ChannelFault::Closed;
        };
        let fault = match recheck_end(self.open_session().await) {
            Ok((session, generation)) => {
                store_idle(&mut self.state(), session, generation);
                ChannelFault::Closed
            }
            Err(fault) => fault,
        };
        drop(permit);
        fault
    }

    /// Open a session, in the generation the pool is in as the open begins,
    /// which is returned with it. Its outcome is the pool's (the stop, the
    /// grant, `held`) only while the pool is still that generation: an open
    /// begun before a renewal answers its own call and nothing more.
    ///
    /// A stopped pool opens nothing: every dial is here, so a stop that
    /// lands while a caller waits (for a permit, or for a replaced
    /// session's close) is read in the same lock as the generation.
    ///
    /// # Errors
    ///
    /// The pool's stop; or why the session did not open.
    async fn open_session(&self) -> Result<(Session, u64), ChannelFault> {
        let generation = {
            let state = self.state();
            if let Some(stopped) = &state.stopped {
                return Err(stopped.clone());
            }
            state.generation
        };
        let opened = self.target.open(self.request).await;
        let opened = match opened {
            Ok(opened) => opened,
            Err(ChannelFault::NotEnrolled { fingerprint }) => {
                let mut state = self.state();
                let fault = if state.held {
                    ChannelFault::Revoked { fingerprint }
                } else {
                    ChannelFault::NotEnrolled { fingerprint }
                };
                if state.generation == generation {
                    state.stopped = Some(fault.clone());
                }
                return Err(fault);
            }
            Err(
                fault @ (ChannelFault::NotTheDaemon { .. } | ChannelFault::NotRecognised { .. }),
            ) => {
                let mut state = self.state();
                if state.generation == generation {
                    state.stopped = Some(fault.clone());
                }
                return Err(fault);
            }
            Err(fault) => return Err(fault),
        };
        let session = Session::start(opened, None).await?;
        let mut state = self.state();
        if state.generation == generation {
            state.held = true;
            state.granted = Some((session.ceiling(), session.granted()));
        }
        Ok((session, generation))
    }

    /// One exchange on a lent session, given back after.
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
        self.give_back(lent);
        response
    }

    /// Open the kept session again when the daemon has closed it. The
    /// pool's own sweep closes its idle extras.
    ///
    /// When the pool stops, `ended` receives the fault and this returns.
    /// A revocation found here, with no request in flight, is the same
    /// stop a request would report.
    pub async fn keep(self: Arc<Self>, ended: watch::Sender<Option<ChannelFault>>) {
        loop {
            tokio::time::sleep(KEEPER_TICK).await;
            if let Some(fault) = self.stopped() {
                ended.send_replace(Some(fault));
                return;
            }
            let reopen = {
                let mut state = self.state();
                drop_closed(&mut state);
                // A lost place is not a session in use: it stays taken
                // until a renewal, and the kept session opens beside it.
                state.kept.is_none()
                    && state.extras.is_empty()
                    && self.slots.available_permits() + self.lost.count() == SESSIONS_PER_CLIENT
            };
            if reopen {
                match self.lend().await {
                    Ok(mut lent) => {
                        if let Err(fault) = lent.session.confirm().await {
                            if let Some(stopped) = self.stopped() {
                                ended.send_replace(Some(stopped));
                                return;
                            }
                            tracing::warn!(
                                "the channel's kept session did not open again: {fault}"
                            );
                        } else {
                            self.give_back(lent);
                        }
                    }
                    Err(fault) => {
                        if let Some(stopped) = self.stopped() {
                            ended.send_replace(Some(stopped));
                            return;
                        }
                        tracing::warn!("the channel's kept session did not open again: {fault}");
                    }
                }
            }
        }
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
        use shekyl_rpc_channel::handshake::StaticKeypair;
        let silent = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free loopback port");
        let pool = Pool::new(
            ChannelTarget::new(
                shekyl_network::Network::Regtest.network_id(),
                StaticKeypair::generate()
                    .expect("a daemon key")
                    .public()
                    .clone(),
                StaticKeypair::generate().expect("a client key"),
                super::super::Leg::ip(silent, None),
            ),
            GrantSet::EMPTY,
        );
        let revoked = ChannelFault::Revoked {
            fingerprint: [3; 32],
        };
        pool.state().stopped = Some(revoked.clone());
        let Err(fault) = pool.open_session().await else {
            panic!("a stopped pool opened a session");
        };
        assert_eq!(fault, revoked);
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
