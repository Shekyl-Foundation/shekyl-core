// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool's own tests: exchange endings, the runtime, the waiters, and which
//! parked session the upkeep closes. A live node is
//! `shekyl-daemon-rpc`'s channel tests.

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
        exchange_end(Some(Ok(Bounded::Within(b"ok".to_vec())))),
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
        network: shekyl_network::Network::Regtest,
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
/// in `open_session`, take the generation without `allow_lend`.
#[tokio::test]
async fn a_stopped_pool_opens_no_session() {
    let pool = pool_to_nothing();
    let revoked = ChannelFault::Revoked {
        network: shekyl_network::Network::Regtest,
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
            shekyl_network::Network::Regtest,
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

/// **Allowing a lend, then fitting the session, covers every session a
/// lend finds.** [`allow_lend`] reads the stop once ([`unless_gone`]);
/// [`AllowedLend::fits`] is the session. Every combination of a stop, the
/// pool's runtime, the session's generation and the node's close. A stop
/// fails the lend whatever the session, said as the runtime once it has
/// gone. With no stop, a session of the current generation that the node
/// has not closed fits, and any other does not. A runtime that has gone
/// does not refuse on its own: its end closes every connection, so its
/// sessions do not fit once seen closed, and one not yet seen closed is
/// lent and its exchange says the runtime. Red edits: in `allow_lend`,
/// skip `unless_gone`; in `unless_gone`, return the stop when the runtime
/// has gone; in `AllowedLend::fits`, drop the generation check; drop the
/// closed check.
#[test]
fn allowing_a_lend_then_fitting_the_session_covers_every_one_a_lend_finds() {
    let stop = ChannelFault::Revoked {
        network: shekyl_network::Network::Regtest,
        fingerprint: [3; 32],
    };
    let earlier = Generation::default();
    let current = earlier.next();
    // (stopped, live, born, closed) and whether the session fits.
    let table = [
        (false, true, current, false, Ok(true)),
        (false, true, current, true, Ok(false)),
        (false, true, earlier, false, Ok(false)),
        (false, true, earlier, true, Ok(false)),
        (false, false, current, false, Ok(true)),
        (false, false, current, true, Ok(false)),
        (false, false, earlier, false, Ok(false)),
        (false, false, earlier, true, Ok(false)),
        (true, true, current, false, Err(stop.clone())),
        (true, true, current, true, Err(stop.clone())),
        (true, true, earlier, false, Err(stop.clone())),
        (true, true, earlier, true, Err(stop.clone())),
        (true, false, current, false, Err(ChannelFault::RuntimeGone)),
        (true, false, current, true, Err(ChannelFault::RuntimeGone)),
        (true, false, earlier, false, Err(ChannelFault::RuntimeGone)),
        (true, false, earlier, true, Err(ChannelFault::RuntimeGone)),
    ];
    let rows: std::collections::HashSet<_> = table
        .iter()
        .map(|(stopped, live, born, closed, _)| (*stopped, *live, *born, *closed))
        .collect();
    assert_eq!(
        rows.len(),
        16,
        "every combination of stop, runtime, generation and close, once"
    );
    assert_eq!(table.len(), rows.len(), "the table has no duplicate row");
    for (stopped, live, born, closed, verdict) in table {
        let state = PoolState {
            stopped: stopped.then(|| stop.clone()),
            generation: current,
            ..PoolState::default()
        };
        assert_eq!(
            allow_lend(&state, live).map(|allowed| allowed.fits(born, closed)),
            verdict,
            "stopped {stopped}, live {live}, born {born:?}, closed {closed}"
        );
    }
}

/// **A stopped pool whose runtime has gone says the runtime** (Copilot
/// on #1642): its stop, a refusal of the key, names a remedy that
/// cannot help once nothing can open. While the runtime lives, the stop
/// is said as it is: a runtime alive but not being run does not hold
/// the caller. Red edit: in `allow_lend`, skip `unless_gone`. A look with
/// nothing parked and an open both allow a lend through it.
#[test]
fn a_stopped_pool_whose_runtime_is_gone_says_the_runtime() {
    let home = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the pool's runtime");
    let pool = home.block_on(async { pool_to_nothing() });
    let refused = ChannelFault::NotEnrolled {
        network: shekyl_network::Network::Regtest,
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

/// **A session given back goes to the longest-waiting lend**, and the
/// next to the next; with none waiting it is the pool's to park. Red
/// edit: in `Waiters::hand`, take the newest waiter (`pop_back`).
#[test]
fn a_session_given_back_goes_to_the_longest_waiting_lend() {
    let mut waiters = Waiters::default();
    let mut first = waiters.join();
    let mut second = waiters.join();
    assert_eq!(waiters.hand(1_u8), None, "a waiter took it");
    assert_eq!(waiters.hand(2_u8), None, "a waiter took it");
    assert_eq!(first.try_recv(), Ok(1), "the first to wait, first");
    assert_eq!(second.try_recv(), Ok(2));
    assert_eq!(waiters.hand(3_u8), Some(3), "none waits: the pool parks it");
}

/// **A lend that has left the waiters is passed over**: what would have
/// been its session goes to the next. Red edit: in `Waiters::hand`, stop
/// at the first waiter, gone or not (`waiter.send(value).err()`).
#[test]
fn a_lend_that_has_left_is_passed_over() {
    let mut waiters = Waiters::default();
    let mut gone = waiters.join();
    let mut next = waiters.join();
    assert_eq!(take_back(&mut gone), None, "nothing was handed yet");
    assert_eq!(waiters.hand(7_u8), None, "the next waiter took it");
    assert_eq!(next.try_recv(), Ok(7));
    drop(next);
    let left = waiters.join();
    drop(left);
    assert_eq!(waiters.hand(8_u8), Some(8), "no one is left to take it");
}

/// **A session handed as its lend leaves is taken back, not lost.** The
/// hand-off lands; then the lend leaves (a permit came, its deadline
/// passed, or it was dropped) and reads it back. Red edit: in
/// `take_back`, close without reading (`None`).
#[test]
fn a_session_handed_as_its_lend_leaves_is_taken_back() {
    let mut waiters = Waiters::default();
    let mut leaving = waiters.join();
    assert_eq!(waiters.hand(9_u8), None, "handed to the waiter");
    assert_eq!(take_back(&mut leaving), Some(9), "read back as it leaves");
    assert_eq!(
        waiters.hand(10_u8),
        Some(10),
        "a waiter that left takes nothing"
    );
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
        network: shekyl_network::Network::Regtest,
        fingerprint: [5; 32],
    };
    let revoked = ChannelFault::Revoked {
        network: shekyl_network::Network::Regtest,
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
