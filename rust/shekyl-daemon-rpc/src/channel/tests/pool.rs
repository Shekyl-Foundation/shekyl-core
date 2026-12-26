// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool's lifecycle against a live node: reuse, renewal, a lend nobody
//! takes, a runtime that has gone, the tunnel's kept session, a place held
//! until the node has closed, and a revocation that stops the dial.
//!
//! A silent connection and a plaintext request closed during the handshake
//! are in `handshake_close`. The rest of the handshake, the console leg and
//! submission padding stay in the parent module. `Served`, `pool_to` and
//! `connect` live there.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use shekyl_rpc_channel::handshake::StaticKeypair;
use shekyl_rpc_grants::{GrantSet, Preset};
use shekyl_rpc_transport::channel as client;
use shekyl_rpc_types::method::CALL_WITHIN;
use shekyl_rpc_types::wire::rpc::CeilingWord;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Semaphore};

use super::{connect, network, open_over, pool_to, Served, HOST};

/// **The pool reuses a session, holds at most `SESSIONS_PER_CLIENT`, and a
/// lend past them waits for one to come back** (§8, RT-O37). Red edit:
/// make `Pool::lend` leave an idle session in the list and open a new one,
/// and the daemon holds two sessions after two calls in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pool_reuses_its_sessions_and_waits_at_its_cap() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let (ceiling, granted) = pool.open_kept().await.expect("the kept session");
    assert_eq!(
        (ceiling, granted),
        (Preset::View.grants(), Preset::View.grants())
    );
    for _ in 0..2 {
        let mut lent = pool.lend().await.expect("a session");
        lent.session()
            .post(
                br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#.to_vec(),
                CALL_WITHIN,
            )
            .await
            .expect("an answer");
        pool.give_back(lent);
    }
    assert_eq!(
        served.channel.server.sessions.open(&fingerprint),
        1,
        "one session, reused"
    );

    let mut held = Vec::new();
    for _ in 0..shekyl_rpc_channel::SESSIONS_PER_CLIENT {
        held.push(pool.lend().await.expect("a session under the cap"));
    }
    let waiting = {
        let pool = Arc::clone(&pool);
        tokio::spawn(async move { pool.lend().await.map(|_| ()) })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished(), "a lend past the cap waits");
    pool.give_back(held.pop().expect("held"));
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the returned session is lent")
        .expect("joined")
        .expect("a session");
}

/// **A renewed pool lends no session from before, and never holds more
/// than the node's sessions per key across the renewal** (the wallet's
/// "connect again", `WalletChannel::reopen`). With one session idle and one
/// lent, the operator raises the key's ceiling and the pool is renewed.
/// The next lend replaces the idle session with one under the new grant;
/// two more lends fill the cap beside the old session still out, and a
/// fourth waits rather than dial past it. Given back, the old session is
/// replaced by the waiting lend in turn. Every lend confirms its session,
/// so a session the node refuses at its cap fails the test. Red edits: in
/// `Pool::renew`, leave the generation (the idle session is lent with the
/// old grant); in `AllowedLend::fits`, treat every generation as current
/// (the idle session is lent with the old grant, and the old session
/// given back goes to the waiting lend).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewed_pool_lends_no_old_session_and_stays_inside_the_cap() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, GrantSet::ALL);
    let open_comes_to = |want: usize| {
        let sessions = Arc::clone(&served.channel.server.sessions);
        async move {
            let deadline = Instant::now() + Duration::from_secs(5);
            while sessions.open(&fingerprint) != want {
                assert!(
                    Instant::now() < deadline,
                    "the node holds {} sessions, not {want}",
                    sessions.open(&fingerprint)
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    // The node counts a session once its first record opens: each confirms,
    // and one past the node's cap is refused there.
    let lend = || {
        let pool = Arc::clone(&pool);
        async move {
            let mut lent = pool.lend().await.expect("a session");
            lent.session()
                .confirm(CALL_WITHIN)
                .await
                .expect("admitted, inside the cap");
            lent
        }
    };
    let idle = lend().await;
    let mut old = lend().await;
    assert_eq!(old.session().granted(), Preset::View.grants());
    pool.give_back(idle);
    open_comes_to(2).await;
    served
        .channel
        .client_set(HOST, fingerprint, &[CeilingWord::Wallet])
        .expect("raised");

    pool.renew();
    assert_eq!(pool.granted(), None, "no grant known until the next open");
    let mut held = Vec::new();
    for _ in 1..shekyl_rpc_channel::SESSIONS_PER_CLIENT {
        let mut lent = lend().await;
        assert_eq!(lent.session().granted(), Preset::Wallet.grants());
        held.push(lent);
    }
    open_comes_to(shekyl_rpc_channel::SESSIONS_PER_CLIENT).await;
    let waiting = tokio::spawn(lend());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished(), "a lend past the cap waits");
    pool.give_back(old);
    let mut last = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the old session's permit is the waiting lend's")
        .expect("joined");
    assert_eq!(last.session().granted(), Preset::Wallet.grants());
    open_comes_to(shekyl_rpc_channel::SESSIONS_PER_CLIENT).await;
    assert_eq!(
        pool.granted().map(|(_, granted)| granted),
        Some(Preset::Wallet.grants())
    );
    drop(held);
}

/// The node's count of `fingerprint`'s sessions comes to `want` within five
/// seconds.
pub(super) async fn open_comes_to(
    sessions: &Arc<shekyl_rpc_channel_server::sessions::Sessions>,
    fingerprint: &[u8; 32],
    want: usize,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while sessions.open(fingerprint) != want {
        assert!(
            Instant::now() < deadline,
            "the node holds {} sessions, not {want}",
            sessions.open(fingerprint)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// **A session no lend takes is closed, and its place comes back.** A lend
/// is dropped once it has taken a permit and begun the open, which goes on
/// on the pool's runtime with nobody waiting. Its session has sent no
/// record, so it is closed, not parked, and every permit is free again
/// well inside the node's handshake deadline. Red edit: in `Pool::opened`,
/// give an unclaimed session back; it is parked, and its place stays taken
/// until the node closes it at that deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_no_lend_takes_is_closed_and_its_place_comes_back() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    // A zero bound polls the lend once: it takes a permit and spawns the
    // open, and is dropped as it waits for the answer.
    assert!(
        tokio::time::timeout(Duration::ZERO, pool.lend())
            .await
            .is_err(),
        "the lend is dropped while its session opens"
    );
    let deadline = Instant::now() + shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE / 2;
    while pool.free_places() < shekyl_rpc_channel::SESSIONS_PER_CLIENT {
        assert!(
            Instant::now() < deadline,
            "the unclaimed session still holds its place"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(admitted_lend(Arc::clone(&pool)).await);
}

/// A lend from `pool` whose session the node admits: each confirms, and a
/// session past the node's cap is refused there.
pub(super) async fn admitted_lend(pool: Arc<client::Pool>) -> client::Lent {
    let mut lent = pool.lend().await.expect("a session");
    lent.session()
        .confirm(CALL_WITHIN)
        .await
        .expect("admitted, inside the cap");
    lent
}

/// **The pool's runtime is gone, and no lend succeeds** (Rick's ruling on
/// #1642). A pool holds a parked session and a lent one on the runtime it
/// was built in. That runtime shuts down, which drops both connections'
/// tasks: the node closes its ends, and counts none. Asked on another
/// runtime, the pool lends nothing, however often, and dials nothing: every
/// lend is `RuntimeGone`, and the node still counts none. A renewal does
/// not bring it back. Red edits: in `Pool::open_session`, spawn the
/// connection with `tokio::spawn`, and the lend opens a session on the
/// caller's runtime; in `AllowedLend::fits`, treat a closed session as
/// open, and the closed one is lent.
#[test]
fn the_pools_runtime_is_gone_and_no_lend_succeeds() {
    let node = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the node's runtime");
    let home = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("the pool's runtime");
    let served = node.block_on(Served::start(false));
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let sessions = Arc::clone(&served.channel.server.sessions);

    let (pool, lent) = home.block_on(async {
        let pool = pool_to(&served, key, GrantSet::ALL);
        let lent = admitted_lend(Arc::clone(&pool)).await;
        let parked = admitted_lend(Arc::clone(&pool)).await;
        pool.give_back(parked);
        (pool, lent)
    });
    node.block_on(open_comes_to(&sessions, &fingerprint, 2));

    drop(home);
    node.block_on(async {
        open_comes_to(&sessions, &fingerprint, 0).await;
        let no_lend = |pool: Arc<client::Pool>| async move {
            match pool.lend().await {
                Ok(_) => panic!("a pool whose runtime is gone lent a session"),
                Err(fault) => fault,
            }
        };
        for _ in 0..=shekyl_rpc_channel::SESSIONS_PER_CLIENT {
            assert_eq!(
                no_lend(Arc::clone(&pool)).await,
                client::ChannelFault::RuntimeGone
            );
        }
        pool.give_back(lent);
        pool.renew();
        assert_eq!(
            no_lend(Arc::clone(&pool)).await,
            client::ChannelFault::RuntimeGone
        );
        assert_eq!(sessions.open(&fingerprint), 0, "nothing was dialed");
    });
}

/// **A pool asked to keep a session opens one again when it holds none,
/// and says a revocation with no call in flight** (§8; the tunnel's pool).
/// The operator lowers the key's ceiling, which closes the kept session:
/// the pool's upkeep opens one again, under the lowered grant, with no call
/// asking. The operator then removes the key: the upkeep's next open is
/// refused, and the pool's stop reaches the watcher as a revocation. Red
/// edits: in `Pool::tend`, return before `open_kept` (no session is opened
/// again); drop `say_stop` after it (the revocation is never said).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_pool_opens_its_session_again_and_says_a_revocation() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let pool = pool_to(&served, key, GrantSet::ALL);
    let sessions = Arc::clone(&served.channel.server.sessions);
    let (_ceiling, granted) = pool.open_kept().await.expect("the kept session");
    assert_eq!(granted, Preset::Wallet.grants());
    let (ended, mut said) = watch::channel(None);
    pool.keep(ended);

    served
        .channel
        .client_set(HOST, fingerprint, &[CeilingWord::View])
        .expect("lowered");
    let deadline = Instant::now() + Duration::from_secs(10);
    while pool.granted().map(|(_, granted)| granted) != Some(Preset::View.grants()) {
        assert!(
            Instant::now() < deadline,
            "the kept session was not opened again"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    open_comes_to(&sessions, &fingerprint, 1).await;
    assert_eq!(*said.borrow(), None, "a closed session is not a stop");

    served
        .channel
        .client_remove(HOST, fingerprint)
        .expect("removed");
    tokio::time::timeout(Duration::from_secs(10), said.changed())
        .await
        .expect("the upkeep says the stop")
        .expect("the pool lives");
    assert_eq!(
        *said.borrow(),
        Some(client::ChannelFault::Revoked {
            network: super::network(),
            fingerprint
        })
    );
    assert_eq!(sessions.open(&fingerprint), 0);
}

/// A SOCKS5 proxy that ends a stream both ways once its client ends its
/// side, as Tor's does: Tor has no half-close. It takes the one request a
/// leg's dial sends, with no authentication, to an IPv4 address.
async fn proxy_without_half_close() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("the proxy's address");
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(relay_without_half_close(client));
        }
    });
    addr
}

async fn relay_without_half_close(mut client: TcpStream) -> std::io::Result<()> {
    let mut greeting = [0_u8; 2];
    client.read_exact(&mut greeting).await?;
    let mut methods = vec![0_u8; usize::from(greeting[1])];
    client.read_exact(&mut methods).await?;
    client.write_all(&[5, 0]).await?;
    let mut request = [0_u8; 10];
    client.read_exact(&mut request).await?;
    assert_eq!(request[..4], [5, 1, 0, 1], "a connect to an IPv4 address");
    let to = SocketAddr::from((
        [request[4], request[5], request[6], request[7]],
        u16::from_be_bytes([request[8], request[9]]),
    ));
    let node = TcpStream::connect(to).await?;
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let (mut from_client, mut to_client) = client.into_split();
    let (mut from_node, mut to_node) = node.into_split();
    // Either side's end ends both: every half is dropped here.
    tokio::select! {
        _ = tokio::io::copy(&mut from_client, &mut to_node) => {}
        _ = tokio::io::copy(&mut from_node, &mut to_client) => {}
    }
    Ok(())
}

/// The body of a call the node answers only once the test adds a permit.
const SLOW_CALL: &[u8] = b"slow";

/// A layer around the node's router that holds each [`SLOW_CALL`] until the
/// test adds a permit to the semaphore it returns; every other call goes to
/// the router.
fn slow_calls() -> (Arc<Semaphore>, impl FnOnce(axum::Router) -> axum::Router) {
    let answer = Arc::new(Semaphore::new(0));
    let held = Arc::clone(&answer);
    let layer = move |router: axum::Router| {
        router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let answer = Arc::clone(&held);
                async move {
                    let (parts, body) = request.into_parts();
                    let body = axum::body::to_bytes(body, usize::MAX)
                        .await
                        .expect("the call's body");
                    if body.as_ref() == SLOW_CALL {
                        drop(answer.acquire_owned().await);
                        return axum::response::IntoResponse::into_response("answered");
                    }
                    let request =
                        axum::extract::Request::from_parts(parts, axum::body::Body::from(body));
                    next.run(request).await
                }
            },
        ))
    };
    (answer, layer)
}

/// A node that completes the handshake and never answers does not hold the
/// kept session's opener: no call stands behind that first request, and the
/// channel's own limit on the wait is its one-hour idle, so the pool bounds
/// it itself.
///
/// The clock is paused once the node holds the request, so the bound passes
/// without the wait. Red edit: await the `confirm` in `Pool::open_kept` with
/// no timeout, and the opener is still waiting when the test's minute ends.
#[tokio::test]
async fn a_node_that_never_answers_does_not_hold_the_kept_session() {
    let asked = Arc::new(tokio::sync::Notify::new());
    let heard = Arc::clone(&asked);
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        move |router| {
            router.layer(axum::middleware::from_fn(
                move |_: axum::extract::Request, _: axum::middleware::Next| {
                    let heard = Arc::clone(&heard);
                    async move {
                        heard.notify_one();
                        std::future::pending::<axum::response::Response>().await
                    }
                },
            ))
        },
    )
    .await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let opening = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move { pool.open_kept().await }
    });
    asked.notified().await;
    tokio::time::pause();
    let opened = tokio::time::timeout(Duration::from_secs(60), opening)
        .await
        .expect("the opener ends by its own bound")
        .expect("the opener's task");
    assert_eq!(
        opened.expect_err("no answer came"),
        client::ChannelFault::TimedOut
    );
    assert_eq!(pool.stopped(), None, "a silent node is not a refusal");
}

/// **Every way a client sends a request on a channel names a limit, and
/// ends at it** (`RPC_CHANNEL.md` `RT-O38`, `RT-O39`; `RT-W16` step 1). The
/// node here completes the handshake, takes each request and never answers.
/// The ways are the pool's two, [`client::Pool::post`] for a wallet and
/// [`client::Pool::send`] for the tunnel, and a session's own three, which
/// only a test can reach. The pool's opener is the sixth, with a bound of
/// its own (`a_node_that_never_answers_does_not_hold_the_kept_session`).
///
/// Each takes a key of its own: the node counts a session it has not
/// answered, and five on one key would wait at the cap, not at the limit.
/// Red edit: send in `Session::send` with no timeout, and the first of
/// these is still waiting when the test's bound ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_request_waits_past_its_limit_on_a_node_that_never_answers() {
    const LIMIT: Duration = Duration::from_millis(300);
    const VERSION: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#;
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        |router| {
            router.layer(axum::middleware::from_fn(
                |_: axum::extract::Request, _: axum::middleware::Next| {
                    std::future::pending::<axum::response::Response>()
                },
            ))
        },
    )
    .await;
    let pool = || {
        let key = StaticKeypair::generate().unwrap();
        served.enroll(&key, &[CeilingWord::View]);
        pool_to(&served, key, Preset::View.grants())
    };
    let request = || {
        hyper::Request::post("/json_rpc")
            .header("content-type", "application/json")
            .body(hyper::body::Bytes::from_static(VERSION))
            .unwrap()
    };
    /// The longest a path may take. It is under every other timer a path
    /// could end at instead, the shortest being the handshake's message-1
    /// deadline: a path that ends inside it ended at `LIMIT`.
    const SOON: Duration = Duration::from_secs(3);
    const { assert!(SOON.as_secs() < shekyl_rpc_channel::deadline::MESSAGE1_DEADLINE.as_secs()) };
    /// The fault a path ended with, which it must reach inside `SOON`.
    async fn ended<T>(
        path: &str,
        call: impl std::future::Future<Output = Result<T, client::ChannelFault>>,
    ) -> client::ChannelFault {
        match tokio::time::timeout(SOON, call).await {
            Ok(Err(fault)) => fault,
            Ok(Ok(_)) => panic!("{path}: a node that never answers answered"),
            Err(_) => panic!("{path}: still waiting {SOON:?} in, at a limit of {LIMIT:?}"),
        }
    }
    let budget = client::ChannelFault::Budget;

    let wallet = pool();
    assert_eq!(
        ended("Pool::post", wallet.post(VERSION.to_vec(), LIMIT)).await,
        budget
    );
    let tunnel = pool();
    assert_eq!(
        ended("Pool::send", tunnel.send(request(), LIMIT)).await,
        budget
    );
    let own = pool();
    let mut lent = own.lend().await.expect("a session");
    assert_eq!(
        ended("Session::confirm", lent.session().confirm(LIMIT)).await,
        budget
    );
    let own = pool();
    let mut lent = own.lend().await.expect("a session");
    assert_eq!(
        ended(
            "Session::post",
            lent.session().post(VERSION.to_vec(), LIMIT)
        )
        .await,
        budget
    );
    let own = pool();
    let mut lent = own.lend().await.expect("a session");
    assert_eq!(
        ended("Session::send", lent.session().send(request(), LIMIT)).await,
        budget
    );
    for stopped in [&wallet, &tunnel, &own] {
        assert_eq!(stopped.stopped(), None, "a silent node is not a refusal");
    }
}

/// A call outlives its bound: a call the node answers only when the test
/// lets it, and the pool abandons it. Three more lends fill the cap, and a
/// fifth waits rather than being refused: the node is still answering the
/// abandoned call, and counts that session until it has answered, read the
/// wallet's close, and closed its end. Once the node answers, the waiting
/// lend is served inside the cap. `proxy`, when given, carries the leg.
async fn an_abandoned_slow_call_holds_its_place(proxy: Option<SocketAddr>) {
    let (answer, slow) = slow_calls();
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        slow,
    )
    .await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = client::Pool::new(
        tokio::runtime::Handle::current(),
        client::ChannelTarget::new(
            network(),
            served.bundle(),
            key,
            client::Leg::ip(served.addr, proxy),
        ),
        GrantSet::ALL,
    );
    let sessions = Arc::clone(&served.channel.server.sessions);
    let cap = shekyl_rpc_channel::SESSIONS_PER_CLIENT;

    // The session is open and confirmed first, so the bound is the slow
    // call's alone.
    pool.open_kept().await.expect("the kept session");
    assert_eq!(
        pool.post(SLOW_CALL.to_vec(), Duration::from_millis(500))
            .await
            .expect_err("the call outlives its bound"),
        client::ChannelFault::Budget
    );
    open_comes_to(&sessions, &fingerprint, 1).await;
    let mut held = Vec::new();
    for _ in 1..cap {
        held.push(admitted_lend(Arc::clone(&pool)).await);
    }
    open_comes_to(&sessions, &fingerprint, cap).await;
    let waiting = tokio::spawn(admitted_lend(Arc::clone(&pool)));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !waiting.is_finished(),
        "the abandoned call's place is held while the node answers it"
    );
    assert_eq!(sessions.open(&fingerprint), cap);

    answer.add_permits(1);
    let mut last = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the place frees once the node has closed the abandoned session")
        .expect("joined");
    assert_eq!(last.session().granted(), Preset::View.grants());
    open_comes_to(&sessions, &fingerprint, cap).await;
    drop(held);
}

/// **An abandoned slow call holds its place until the node has answered it
/// and closed** (Rick's ruling on #1642, option 3), on a direct leg. The
/// call is one that finishes; one that ends with its caller frees the place
/// at the close (`super::hangup`). Red edit: in `Connection::drive`, return
/// once the close record is sent, before the transport is read, and the
/// fifth lend dials while the node still counts the abandoned session, and
/// is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abandoned_slow_call_holds_its_place_until_the_node_has_closed() {
    an_abandoned_slow_call_holds_its_place(None).await;
}

/// **The same through a proxy that ends a stream both ways once its client
/// ends its side**, as Tor's does (the independent review of #1642). The
/// wallet sends its close record and never half-closes the transport, so
/// the node's close is still read through the proxy. Red edit: in
/// `LegStream::poll_shutdown`, shut the transport's write side, and the
/// proxy ends the stream at once: the permit frees while the node still
/// counts the session, and the fifth lend is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abandoned_slow_call_holds_its_place_through_a_proxy_without_half_close() {
    an_abandoned_slow_call_holds_its_place(Some(proxy_without_half_close().await)).await;
}

/// How many sessions a key held at one moment, once that moment came.
type Seen = Arc<std::sync::Mutex<Option<usize>>>;

/// The channel's listener, each connection it accepts writing down how
/// many sessions one key held when the node shut the connection down, and
/// when it dropped it.
struct Counting {
    inner: crate::bind::ChannelListener,
    sessions: Arc<shekyl_rpc_channel_server::sessions::Sessions>,
    fingerprint: [u8; 32],
    at_shutdown: Seen,
    at_drop: Seen,
}

impl axum::serve::Listener for Counting {
    type Io = CountingIo;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, addr) = axum::serve::Listener::accept(&mut self.inner).await;
        let io = CountingIo {
            io,
            sessions: Arc::clone(&self.sessions),
            fingerprint: self.fingerprint,
            at_shutdown: Arc::clone(&self.at_shutdown),
            at_drop: Arc::clone(&self.at_drop),
        };
        (io, addr)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        axum::serve::Listener::local_addr(&self.inner)
    }
}

impl crate::conn_limit::AdmitAs for Counting {
    fn admit_as(addr: &SocketAddr) -> std::net::IpAddr {
        addr.ip()
    }
}

/// One of [`Counting`]'s connections.
struct CountingIo {
    io: TcpStream,
    sessions: Arc<shekyl_rpc_channel_server::sessions::Sessions>,
    fingerprint: [u8; 32],
    at_shutdown: Seen,
    at_drop: Seen,
}

impl CountingIo {
    fn write_down(&self, at: &Seen) {
        let held = self.sessions.open(&self.fingerprint);
        at.lock().unwrap().get_or_insert(held);
    }
}

impl Drop for CountingIo {
    fn drop(&mut self) {
        self.write_down(&self.at_drop);
    }
}

impl tokio::io::AsyncRead for CountingIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for CountingIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.write_down(&self.at_shutdown);
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// **The node closes a session's connection only once the session has left
/// its count** (Copilot on #1642): the wallet frees its own place when it
/// reads that close, and may dial into it at once. The node's connection is
/// watched where the listener hands it over: a session is opened, called
/// and closed by the wallet, and the node's count for the key is written
/// down when the node shuts the connection down and when it drops it. Red
/// edit: in the listener's `connection`, hand the record stream the
/// transport itself and keep the session until the function returns, as
/// before the fix: the count is 1 at the shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_node_closes_a_sessions_connection_only_once_it_has_left_the_count() {
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    let at_shutdown = Seen::default();
    let at_drop = Seen::default();
    let served = Served::start_on(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        |router| router,
        |inner, channel| Counting {
            inner,
            sessions: Arc::clone(&channel.server.sessions),
            fingerprint,
            at_shutdown: Arc::clone(&at_shutdown),
            at_drop: Arc::clone(&at_drop),
        },
    )
    .await;
    served.enroll(&key, &[CeilingWord::View]);
    let mut session = connect(&served, &key, Preset::View.grants())
        .await
        .expect("a session");
    assert!(session.call("version", json!({})).await.is_some());
    assert_eq!(served.channel.server.sessions.open(&fingerprint), 1);
    drop(session);
    tokio::time::timeout(Duration::from_secs(5), async {
        while at_drop.lock().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the node drops the connection once the wallet has closed it");
    assert_eq!(
        *at_shutdown.lock().unwrap(),
        Some(0),
        "the node shut the connection down while it counted the session"
    );
    assert_eq!(*at_drop.lock().unwrap(), Some(0));
}

/// A TCP connection that says when it has been dropped: when the task that
/// drives a session over it has ended.
struct Watched {
    io: TcpStream,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl tokio::io::AsyncRead for Watched {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Watched {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    /// As a leg's: a flush, and no half-close.
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
}

impl client::EndWrites for Watched {
    fn poll_end_writes(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_end_writes(cx)
    }
}

/// **A session whose stream has failed is still read until the node has
/// closed its end** (Bugbot on #1642). The stream fails at its own idle
/// while the node answers a slow call, so it cannot send its close record.
/// Its connection ends the transport's writing side instead and reads on:
/// the transport, and with it a pool's place, is held while the node
/// counts the session, and goes only once the node has answered, read the
/// end, and closed. By then the node counts the session no more. Red edit:
/// in `Connection::drive`, return when the close record cannot be sent,
/// and the transport is dropped while the node still counts the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_streams_connection_is_read_until_the_node_has_closed() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (answer, slow) = slow_calls();
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        slow,
    )
    .await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let sessions = Arc::clone(&served.channel.server.sessions);

    let dropped = Arc::new(AtomicBool::new(false));
    let io = Watched {
        io: TcpStream::connect(served.addr).await.expect("connect"),
        dropped: Arc::clone(&dropped),
    };
    let (stream, ceiling) = open_over(io, &served.bundle(), &key, GrantSet::ALL)
        .await
        .expect("the handshake");
    // The stream's idle is shorter than the node's answer, so the stream
    // fails under the call.
    let mut session = client::Session::start(
        client::Opened {
            stream,
            ceiling,
            granted: ceiling,
        },
        Some(Duration::from_millis(300)),
    )
    .await
    .expect("http");
    session
        .post(SLOW_CALL.to_vec(), CALL_WITHIN)
        .await
        .expect_err("the stream fails at its idle, under the call");
    drop(session);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        sessions.open(&fingerprint),
        1,
        "the node is still answering"
    );
    assert!(
        !dropped.load(Ordering::SeqCst),
        "the connection is read while the node counts its session"
    );

    answer.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !dropped.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the connection ends once the node has closed its end");
    assert_eq!(
        sessions.open(&fingerprint),
        0,
        "the node counts a session no more once it has closed its end"
    );
}

/// **A revocation stops the pool, which does not dial again** (§4.5,
/// RT-W11). Enroll, dial, call; remove the key; the next call is refused as
/// revoked, and so is every one after, with no new handshake. Red edit:
/// make `Pool::open_session` report `NotEnrolled` after a held session, and
/// the refusal is not a revocation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_stops_the_pool_and_it_does_not_dial_again() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let call = || {
        let pool = Arc::clone(&pool);
        async move {
            let request = hyper::Request::post("/json_rpc")
                .header("content-type", "application/json")
                .body(hyper::body::Bytes::from_static(
                    br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#,
                ))
                .unwrap();
            pool.send(request, CALL_WITHIN).await
        }
    };
    call().await.expect("an enrolled key is served");
    served
        .channel
        .client_remove(HOST, fingerprint)
        .expect("removed");
    let deadline = Instant::now() + Duration::from_secs(10);
    let refused = loop {
        match call().await {
            Ok(_) => {
                assert!(Instant::now() < deadline, "the pool kept being served");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(client::ChannelFault::Closed) => {}
            Err(fault) => break fault,
        }
    };
    assert_eq!(
        refused,
        client::ChannelFault::Revoked {
            network: super::network(),
            fingerprint
        }
    );
    assert_eq!(
        pool.stopped(),
        Some(client::ChannelFault::Revoked {
            network: super::network(),
            fingerprint
        })
    );
    let before = Instant::now();
    assert_eq!(
        call().await.err(),
        Some(client::ChannelFault::Revoked {
            network: super::network(),
            fingerprint
        })
    );
    assert!(before.elapsed() < Duration::from_millis(100), "no new dial");
}

/// **A pool that has stopped does not lend a session it still holds.**
/// The stop is latched while the parked session is open, so the look sees
/// both. Red edit: in `take_idle`, take the parked session before
/// `allow_lend`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_pool_does_not_lend_the_session_it_holds() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let lent = admitted_lend(Arc::clone(&pool)).await;
    pool.give_back(lent);
    let revoked = client::ChannelFault::Revoked {
        network: super::network(),
        fingerprint: [9; 32],
    };
    pool.stop_for_test(revoked.clone());
    match pool.lend().await {
        Ok(_) => panic!("a stopped pool lent its parked session"),
        Err(fault) => assert_eq!(fault, revoked),
    }
}

/// Fill `pool` to the cap with admitted sessions, held. The node counts
/// them.
async fn at_the_cap(
    served: &Served,
    pool: &Arc<client::Pool>,
    fingerprint: &[u8; 32],
) -> Vec<client::Lent> {
    let mut held = Vec::new();
    for _ in 0..shekyl_rpc_channel::SESSIONS_PER_CLIENT {
        held.push(admitted_lend(Arc::clone(pool)).await);
    }
    open_comes_to(
        &served.channel.server.sessions,
        fingerprint,
        shekyl_rpc_channel::SESSIONS_PER_CLIENT,
    )
    .await;
    held
}

/// A lend past the cap, polled once: it has looked, found nothing parked,
/// and joined the waiters, so a session given back now goes to it. The
/// caller polls it on.
async fn a_waiting_lend(
    pool: &client::Pool,
) -> std::pin::Pin<
    Box<impl std::future::Future<Output = Result<client::Lent, client::ChannelFault>> + '_>,
> {
    let mut waiting = Box::pin(pool.lend());
    assert!(
        tokio::time::timeout(Duration::ZERO, &mut waiting)
            .await
            .is_err(),
        "a lend past the cap waits"
    );
    waiting
}

/// **A lend that comes later does not take a session from one that
/// waits.** At the cap, a lend waits. A session is given back, and at once
/// another lend looks: it finds nothing parked, because the session went
/// to the waiting lend, which is served with it. Nothing more is dialed.
/// Red edit: in `Pool::park`, park the session even while a lend waits
/// (`Some(lent)` for `state.waiting.hand(lent)`): the later lend takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_lend_does_not_take_a_session_from_one_that_waits() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let mut held = at_the_cap(&served, &pool, &fingerprint).await;
    let waiting = a_waiting_lend(&pool).await;
    pool.give_back(held.pop().expect("held"));
    // A zero bound polls the later lend once: it looks, and waits.
    assert!(
        tokio::time::timeout(Duration::ZERO, pool.lend())
            .await
            .is_err(),
        "the later lend took the session the waiting lend was given"
    );
    let served_lend = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the waiting lend is served")
        .expect("a session");
    assert_eq!(
        served.channel.server.sessions.open(&fingerprint),
        shekyl_rpc_channel::SESSIONS_PER_CLIENT,
        "the waiting lend was given the session back, and nothing more was dialed"
    );
    drop((held, served_lend));
}

/// **A stopped pool lends no session it handed.** At the cap, a lend
/// waits; a session is given back, which hands it over; then the pool
/// stops (a revocation), before the waiting lend runs again. The lend is
/// told the stop, not lent the session. Red edit: in `Pool::take_handed`,
/// skip `allow_lend`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_pool_lends_no_session_it_handed() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let mut held = at_the_cap(&served, &pool, &fingerprint).await;
    let waiting = a_waiting_lend(&pool).await;
    pool.give_back(held.pop().expect("held"));
    let revoked = client::ChannelFault::Revoked {
        network: super::network(),
        fingerprint,
    };
    pool.stop_for_test(revoked.clone());
    let answered = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the waiting lend is answered");
    match answered {
        Ok(_) => panic!("a stopped pool lent a session it handed"),
        Err(fault) => assert_eq!(fault, revoked),
    }
    drop(held);
}

/// **A session handed before a renewal is not lent; the lend waits for one
/// of the new generation.** At the cap under the view grant, a lend waits;
/// a session is given back, which hands it over; the operator raises the
/// key's ceiling and the pool is renewed ("Connect again"), before the
/// waiting lend runs again. The lend drops the old session, waits on, and
/// is lent a new one under the raised grant once the old one's place comes
/// back. Red edit: in `AllowedLend::fits`, treat every generation as
/// current: the lend is lent the old session, under the view grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_handed_before_a_renewal_is_not_lent() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, GrantSet::ALL);
    let mut held = at_the_cap(&served, &pool, &fingerprint).await;
    let waiting = a_waiting_lend(&pool).await;
    pool.give_back(held.pop().expect("held"));
    served
        .channel
        .client_set(HOST, fingerprint, &[CeilingWord::Wallet])
        .expect("raised");
    pool.renew();
    let mut lent = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the waiting lend is served")
        .expect("a session of the new generation");
    lent.session()
        .confirm(CALL_WITHIN)
        .await
        .expect("admitted, inside the cap");
    assert_eq!(
        lent.session().granted(),
        Preset::Wallet.grants(),
        "the lend was given a session opened after the renewal"
    );
    drop((held, lent));
}

/// **A session the node closes after its hand-off is not lent.** At the
/// cap under the wallet grant, a lend waits; a session is given back,
/// which hands it over; then the operator lowers the key's ceiling, and the
/// node closes every session of the key, the handed one too, before the
/// waiting lend runs again. The lend drops the closed session, waits on,
/// and is lent a new one under the lowered grant. Red edit: in
/// `AllowedLend::fits`, treat a closed session as open: the lend is lent
/// the closed session, under the wallet grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_the_node_closes_after_its_hand_off_is_not_lent() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let pool = pool_to(&served, key, GrantSet::ALL);
    let mut held = at_the_cap(&served, &pool, &fingerprint).await;
    let waiting = a_waiting_lend(&pool).await;
    pool.give_back(held.pop().expect("held"));
    served
        .channel
        .client_set(HOST, fingerprint, &[CeilingWord::View])
        .expect("lowered");
    // Every connection's task has seen the node's close once its permit
    // is back, the handed session's too. The waiting lend asked for a
    // place before any came back, so the semaphore gives it the first one
    // freed: every place is back when all but that one are free.
    let deadline = Instant::now() + Duration::from_secs(5);
    while pool.free_places() != shekyl_rpc_channel::SESSIONS_PER_CLIENT - 1 {
        assert!(
            Instant::now() < deadline,
            "the node closed the key's sessions"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut lent = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the waiting lend is served")
        .expect("a new session");
    lent.session()
        .confirm(CALL_WITHIN)
        .await
        .expect("admitted, inside the cap");
    assert_eq!(
        lent.session().granted(),
        Preset::View.grants(),
        "the lend was given a session opened after the close"
    );
    drop((held, lent));
}

/// **A session handed as the pool's runtime ends is not lent.** The pool
/// lives on its own runtime, full to the cap; a lend waits, polled on the
/// node's runtime; a session is given back, which hands it over; then the
/// pool's runtime shuts down, before the waiting lend runs again. The
/// runtime's end has ended the session's connection, so the lend drops
/// it and is told `RuntimeGone`, not lent a session whose task has gone.
/// Red edit: in `AllowedLend::fits`, treat a closed session as open.
#[test]
fn a_session_handed_as_the_runtime_ends_is_not_lent() {
    let node = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the node's runtime");
    let home = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("the pool's runtime");
    let served = node.block_on(Served::start(false));
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let (pool, mut held) = home.block_on(async {
        let pool = pool_to(&served, key, Preset::View.grants());
        let held = at_the_cap(&served, &pool, &fingerprint).await;
        (pool, held)
    });
    let waiting = node.block_on(a_waiting_lend(&pool));
    pool.give_back(held.pop().expect("held"));
    drop(home);
    let answered = node.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the waiting lend is answered")
    });
    match answered {
        Ok(_) => panic!("a session handed as the runtime ended was lent"),
        Err(fault) => assert_eq!(fault, client::ChannelFault::RuntimeGone),
    }
    drop(held);
}

/// **A stopped pool whose runtime has gone tells a handed lend so.** The
/// pool lives on its own runtime, full to the cap; a lend waits, polled on
/// the node's runtime; a session is given back, which hands it over; the
/// pool stops (a revocation), and then its runtime shuts down, before the
/// waiting lend runs again. The lend is told `RuntimeGone`, whose remedy is
/// a restart, as a look and an open would tell it, not the revocation,
/// whose remedy (connect again) cannot help. Red edit: in `unless_gone`,
/// say the stop when the runtime has gone.
#[test]
fn a_stopped_pool_whose_runtime_has_gone_tells_a_handed_lend_so() {
    let node = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the node's runtime");
    let home = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("the pool's runtime");
    let served = node.block_on(Served::start(false));
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let (pool, mut held) = home.block_on(async {
        let pool = pool_to(&served, key, Preset::View.grants());
        let held = at_the_cap(&served, &pool, &fingerprint).await;
        (pool, held)
    });
    let waiting = node.block_on(a_waiting_lend(&pool));
    pool.give_back(held.pop().expect("held"));
    pool.stop_for_test(client::ChannelFault::Revoked {
        network: super::network(),
        fingerprint,
    });
    drop(home);
    let answered = node.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the waiting lend is answered")
    });
    match answered {
        Ok(_) => panic!("a stopped pool whose runtime had gone lent a session"),
        Err(fault) => assert_eq!(fault, client::ChannelFault::RuntimeGone),
    }
    drop(held);
}

/// **A session handed to a lend that is then dropped is parked again**,
/// not closed. At the cap, a lend waits. A session is given back, which
/// hands it to that lend, and the lend is dropped before it runs again
/// (its caller gave up). The session is parked, and the next lend takes it
/// in one poll. Red edit: in `Waiting`'s drop, drop what was handed instead
/// of parking it: the next lend finds nothing parked, and a new session
/// cannot open in one poll.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_handed_to_a_lend_that_is_dropped_is_parked_again() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let mut held = at_the_cap(&served, &pool, &fingerprint).await;
    let given_up = a_waiting_lend(&pool).await;
    pool.give_back(held.pop().expect("held"));
    drop(given_up);
    let next = tokio::time::timeout(Duration::ZERO, pool.lend())
        .await
        .expect("the session handed to the dropped lend is parked")
        .expect("a session");
    assert_eq!(
        served.channel.server.sessions.open(&fingerprint),
        shekyl_rpc_channel::SESSIONS_PER_CLIENT,
        "the session was parked again, and nothing more was dialed"
    );
    drop((held, next));
}
