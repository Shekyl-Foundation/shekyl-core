// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool's own tests: exchange endings, the runtime, the wake, and which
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
