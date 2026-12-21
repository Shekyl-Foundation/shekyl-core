// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node's progress records (`RPC_CHANNEL.md` `RT-O38`), through the
//! channel's own listener and hyper on both sides: a running call sends
//! them and its caller waits; a node that sends none is called silent; a
//! call sends none past its own limit; and a record whose write stalls ends
//! a call that ends with its caller and leaves one that finishes to finish.
//!
//! Each test stops the clock once its call is running at the node, so the
//! intervals pass without the wait. The handshake is over by then.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use shekyl_rpc_channel::handshake::StaticKeypair;
use shekyl_rpc_grants::{GrantSet, Preset};
use shekyl_rpc_stream::{PROGRESS_INTERVAL, PROGRESS_MISSED, WRITE_STALL};
use shekyl_rpc_transport::channel as client;
use shekyl_rpc_types::method::{OnHangUp, CALL_WITHIN};
use shekyl_rpc_types::wire::rpc::CeilingWord;
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore};

use super::pool::open_comes_to;
use super::{connect, pool_to, Served};
use crate::hangup::CallWatch;
use crate::hangup_tests::{a_shard_show, Held};

/// Longer than any wait in this file: the caller's own limit never ends a
/// call here.
const LONG: Duration = Duration::from_secs(60 * 60 / 2);

fn body_of((method, params): (&str, serde_json::Value)) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
    }))
    .unwrap()
}

/// **A call that runs for many intervals is answered**: the node sends a
/// progress record every interval, below HTTP, and the caller, which ends
/// its session after `PROGRESS_MISSED` of silence, is still waiting ten of
/// those later. `shard_show` is the call, with nothing in it that knows of
/// a record. Red edit: drop the `poll_progress` call from
/// `OneMessage::poll_read`, and the caller ends its session at
/// `PROGRESS_MISSED`.
#[tokio::test]
async fn a_long_call_sends_progress_and_is_answered() {
    let held = Held::new();
    let served = Served::start_serving_held(&held).await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::Admin]);
    let mut session = connect(&served, &key, GrantSet::ALL)
        .await
        .expect("a session");
    let call = tokio::spawn(async move { session.inner.post(body_of(a_shard_show()), LONG).await });
    held.started.notified().await;
    tokio::time::pause();

    tokio::time::sleep(PROGRESS_MISSED * 10).await;
    assert!(!call.is_finished(), "the caller stopped waiting");
    assert_eq!(held.outcomes(), (0, 0), "the call is still running");

    held.release();
    let reply = call.await.expect("the caller's task").expect("an answer");
    let reply: serde_json::Value = serde_json::from_slice(&reply).expect("JSON");
    assert!(reply.get("result").is_some(), "{reply}");
    assert_eq!(held.outcomes(), (1, 0));
}

/// **A node that takes a request and sends nothing is called silent**, at
/// `PROGRESS_MISSED`, long before the caller's own limit. No call runs
/// behind this request, so the node's sender sends nothing for it. The
/// pool reports the fault as itself: it does not dial to look for a
/// revocation, and it is not stopped. Red edit: map every end of the
/// exchange to `Closed` in `Session::exchange`.
#[tokio::test]
async fn a_node_that_sends_nothing_is_called_silent() {
    let asked = Arc::new(Notify::new());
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
    let call = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move { pool.post(body_of(("version", json!({}))), LONG).await }
    });
    asked.notified().await;
    tokio::time::pause();
    let began = tokio::time::Instant::now();
    let fault = call
        .await
        .expect("the caller's task")
        .expect_err("no answer came");
    assert_eq!(fault, client::ChannelFault::Silent);
    let waited = began.elapsed();
    assert!(
        waited <= PROGRESS_MISSED && waited + PROGRESS_INTERVAL > PROGRESS_MISSED,
        "the session ended after {waited:?}"
    );
    assert_eq!(pool.stopped(), None, "a silent node is not a refusal");
}

/// A call the test's own layer runs, with a mark and a limit the test
/// names: what the method table's rows are to the daemon's methods.
struct Watched {
    /// The call is running.
    started: Notify,
    /// Let the call answer.
    go: Semaphore,
    /// Calls that answered, and calls dropped before they did.
    finished: AtomicUsize,
    dropped: AtomicUsize,
}

impl Watched {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Notify::new(),
            go: Semaphore::new(0),
            finished: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
        })
    }

    fn outcomes(&self) -> (usize, usize) {
        (
            self.finished.load(Ordering::SeqCst),
            self.dropped.load(Ordering::SeqCst),
        )
    }

    /// The layer: every request is a call of `on_hang_up` with the limit
    /// `within`, held until the test adds a permit.
    fn layer(
        self: &Arc<Self>,
        on_hang_up: OnHangUp,
        within: Duration,
    ) -> impl FnOnce(axum::Router) -> axum::Router {
        let watched = Arc::clone(self);
        move |router: axum::Router| {
            router.layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, _: axum::middleware::Next| {
                    let watched = Arc::clone(&watched);
                    async move {
                        struct Leaving(Arc<Watched>, bool);
                        impl Drop for Leaving {
                            fn drop(&mut self) {
                                let count = if self.1 {
                                    &self.0.finished
                                } else {
                                    &self.0.dropped
                                };
                                count.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                        let watch = request
                            .extensions()
                            .get::<CallWatch>()
                            .cloned()
                            .expect("the channel stamps its watch");
                        let _running = watch.begin(on_hang_up, within);
                        let mut leaving = Leaving(Arc::clone(&watched), false);
                        watched.started.notify_one();
                        watched.go.acquire().await.expect("never closed").forget();
                        leaving.1 = true;
                        axum::response::IntoResponse::into_response("answered")
                    }
                },
            ))
        }
    }
}

/// **A call sends progress records no longer than its own limit**
/// (`RT-O39`): a record proves the node is alive, not that the call is
/// getting anywhere. The call here has a limit of four intervals, so
/// records are due after one, two and three, and none at the fourth. Its
/// caller, which would wait far longer, ends its session `PROGRESS_MISSED`
/// after the third. Red edit: drop the `after >= within` return from
/// `OneMessage::poll_progress`, and the caller is still waiting at its own
/// limit.
#[tokio::test]
async fn a_call_sends_no_progress_past_its_own_limit() {
    let watched = Watched::new();
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        watched.layer(OnHangUp::Ends, PROGRESS_INTERVAL * 4),
    )
    .await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let call = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move { pool.post(body_of(("version", json!({}))), LONG).await }
    });
    watched.started.notified().await;
    tokio::time::pause();
    let began = tokio::time::Instant::now();
    let fault = call
        .await
        .expect("the caller's task")
        .expect_err("no answer came");
    assert_eq!(fault, client::ChannelFault::Silent);
    let waited = began.elapsed();
    let last = PROGRESS_INTERVAL * 3;
    assert!(
        waited + PROGRESS_INTERVAL > last + PROGRESS_MISSED
            && waited <= last + PROGRESS_MISSED + PROGRESS_INTERVAL,
        "the session ended after {waited:?}"
    );
}

/// **A call with the limit a caller gets by naming none sends no record**:
/// that limit is one interval, and no record is due inside it. Red edit:
/// compare with `>` in `OneMessage::poll_progress`, and one record goes at
/// the limit.
#[tokio::test]
async fn a_call_of_one_interval_sends_no_progress() {
    assert_eq!(CALL_WITHIN, PROGRESS_INTERVAL);
    let watched = Watched::new();
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        watched.layer(OnHangUp::Ends, CALL_WITHIN),
    )
    .await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let call = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move { pool.post(body_of(("version", json!({}))), LONG).await }
    });
    watched.started.notified().await;
    tokio::time::pause();
    let began = tokio::time::Instant::now();
    let fault = call
        .await
        .expect("the caller's task")
        .expect_err("no answer came");
    assert_eq!(fault, client::ChannelFault::Silent);
    let waited = began.elapsed();
    assert!(
        waited <= PROGRESS_MISSED && waited + PROGRESS_INTERVAL > PROGRESS_MISSED,
        "the session ended after {waited:?}"
    );
}

/// The channel's listener, each connection's writes taking nothing once
/// the test says the path has stalled.
struct Stalling {
    inner: crate::bind::ChannelListener,
    stalled: Arc<AtomicBool>,
}

impl axum::serve::Listener for Stalling {
    type Io = StallingIo;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, addr) = axum::serve::Listener::accept(&mut self.inner).await;
        let io = StallingIo {
            io,
            stalled: Arc::clone(&self.stalled),
        };
        (io, addr)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        axum::serve::Listener::local_addr(&self.inner)
    }
}

impl crate::conn_limit::AdmitAs for Stalling {
    fn admit_as(addr: &SocketAddr) -> std::net::IpAddr {
        addr.ip()
    }
}

struct StallingIo {
    io: TcpStream,
    stalled: Arc<AtomicBool>,
}

impl tokio::io::AsyncRead for StallingIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for StallingIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.stalled.load(Ordering::SeqCst) {
            // The path takes nothing, and nothing will wake this write.
            // The stream's own stall timer is what ends it.
            return std::task::Poll::Pending;
        }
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
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A call of `on_hang_up` running at a node whose path then takes no
/// bytes: the node, the call's record, the key's fingerprint and the
/// caller's task. The clock is stopped.
async fn a_call_on_a_stalled_path(
    on_hang_up: OnHangUp,
) -> (
    Served,
    Arc<Watched>,
    [u8; 32],
    tokio::task::JoinHandle<Result<Vec<u8>, client::ChannelFault>>,
) {
    let watched = Watched::new();
    let stalled = Arc::new(AtomicBool::new(false));
    let served = Served::start_on(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        watched.layer(on_hang_up, LONG),
        {
            let stalled = Arc::clone(&stalled);
            move |inner, _| Stalling { inner, stalled }
        },
    )
    .await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    let call = tokio::spawn(async move { pool.post(body_of(("version", json!({}))), LONG).await });
    watched.started.notified().await;
    stalled.store(true, Ordering::SeqCst);
    tokio::time::pause();
    (served, watched, fingerprint, call)
}

/// **A call that finishes still completes when its progress write stalls,
/// and its session is counted until it has** (`RT-O38` item 6, ruled
/// 2026-12-19 for the call and 2026-12-21 for the record). The first
/// record's write takes nothing and fails at the write stall. hyper is not
/// told, so the call runs on; its session keeps its place; and when the
/// call is done the session ends. Red edit: return the failed write from
/// `OneMessage::poll_read` whatever the call's mark, and the call is
/// dropped at the first record.
#[tokio::test]
async fn a_call_that_finishes_completes_after_its_progress_write_stalls() {
    let (served, watched, fingerprint, call) = a_call_on_a_stalled_path(OnHangUp::Finishes).await;
    let sessions = &served.channel.sessions;

    // Past the first record and its stall, and many intervals more.
    tokio::time::sleep(PROGRESS_INTERVAL * 10 + WRITE_STALL).await;
    assert_eq!(watched.outcomes(), (0, 0), "the call is still running");
    assert_eq!(sessions.open(&fingerprint), 1, "and still counted");
    // Its caller heard nothing, and has stopped waiting.
    assert_eq!(
        call.await.expect("the caller's task"),
        Err(client::ChannelFault::Silent)
    );
    assert_eq!(watched.outcomes(), (0, 0));
    assert_eq!(sessions.open(&fingerprint), 1);

    watched.go.add_permits(1);
    open_comes_to(sessions, &fingerprint, 0).await;
    assert_eq!(watched.outcomes(), (1, 0), "the call finished");
}

/// **A call that ends with its caller is dropped when its progress write
/// stalls**, and its session closes: the path is dead, which such a call
/// learned before only when it answered. Red edit: in
/// `OneMessage::poll_read`, return `Pending` after a failed progress write
/// whatever the call's mark.
#[tokio::test]
async fn a_call_that_ends_is_dropped_when_its_progress_write_stalls() {
    let (served, watched, fingerprint, _call) = a_call_on_a_stalled_path(OnHangUp::Ends).await;
    let sessions = &served.channel.sessions;

    // Not before the first record is due.
    tokio::time::sleep(PROGRESS_INTERVAL / 2).await;
    assert_eq!(watched.outcomes(), (0, 0));
    assert_eq!(sessions.open(&fingerprint), 1);

    tokio::time::sleep(PROGRESS_INTERVAL / 2 + WRITE_STALL * 2).await;
    open_comes_to(sessions, &fingerprint, 0).await;
    assert_eq!(watched.outcomes(), (0, 1), "the call was dropped");
}
