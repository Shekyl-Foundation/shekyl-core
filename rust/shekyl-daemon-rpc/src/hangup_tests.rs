// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A caller that hangs up mid-call, on a plaintext listener (the owner's
//! leg is served by the same function) with the node's facts held by the
//! test. The channel's half is in `channel/tests/hangup.rs`, over the same
//! facts.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use shekyl_types::{BlockHeight, ShardId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore};

use crate::chain_facts::FactsFault;
use crate::conn_limit::{ConnLimits, ConnTracker};
use crate::handles::DoorFacts;
use crate::mining_facts::{LocalOutcome, Pending, PopOutcome};
use crate::shard_view::{ShardBodyFuture, ShardViewFacts, ShardViewFuture, ShardViewRefusal};

mod scan;

/// A block that parses.
const BLOCK: &[u8] = include_bytes!("../../shekyl-wire/tests/vectors/regtest_coinbase_h1.block");

/// How long a step that is coming may take.
pub(crate) const SOON: Duration = Duration::from_secs(5);

/// Node facts that hold a shard fetch and a block's offer until the test
/// adds a permit, and count what became of them.
pub(crate) struct Held {
    go: Semaphore,
    /// A call reached the facts.
    pub(crate) started: Notify,
    /// A call left the facts, finished or dropped.
    pub(crate) left: Notify,
    finished: AtomicUsize,
    dropped: AtomicUsize,
}

impl Held {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            go: Semaphore::new(0),
            started: Notify::new(),
            left: Notify::new(),
            finished: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
        })
    }

    /// Let one call finish.
    pub(crate) fn release(&self) {
        self.go.add_permits(1);
    }

    /// Calls that finished, and calls dropped before they did.
    pub(crate) fn outcomes(&self) -> (usize, usize) {
        (
            self.finished.load(Ordering::SeqCst),
            self.dropped.load(Ordering::SeqCst),
        )
    }

    async fn hold(&self) {
        struct Leaving<'a> {
            held: &'a Held,
            finished: bool,
        }
        impl Drop for Leaving<'_> {
            fn drop(&mut self) {
                let count = if self.finished {
                    &self.held.finished
                } else {
                    &self.held.dropped
                };
                count.fetch_add(1, Ordering::SeqCst);
                self.held.left.notify_one();
            }
        }
        let mut leaving = Leaving {
            held: self,
            finished: false,
        };
        self.started.notify_one();
        self.go.acquire().await.expect("never closed").forget();
        leaving.finished = true;
    }
}

impl ShardViewFacts for Held {
    fn view(&self, _shard_id: ShardId, _bounded: bool) -> ShardViewFuture<'_> {
        Box::pin(std::future::ready(Err(ShardViewRefusal::Fault(
            FactsFault::NotReady,
        ))))
    }

    fn body(&self, _shard_id: ShardId, _bounded: bool) -> ShardBodyFuture<'_> {
        Box::pin(async {
            self.hold().await;
            Ok(vec![7])
        })
    }
}

impl DoorFacts for Held {
    fn room(&self) -> Result<usize, FactsFault> {
        Err(FactsFault::NotReady)
    }

    fn offer_local(&self, _block: Vec<u8>) -> Pending<'_, LocalOutcome> {
        Box::pin(async {
            self.hold().await;
            Ok(LocalOutcome::AlreadyHeld)
        })
    }

    fn pop(&self, _count: u64) -> Pending<'_, PopOutcome> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }

    fn tip_at_least(&self, _height: BlockHeight) -> Pending<'_, ()> {
        Box::pin(async { Err(FactsFault::NotReady) })
    }
}

/// `shard_show`, which ends with its caller.
pub(crate) fn a_shard_show() -> (&'static str, Value) {
    ("shard_show", json!({ "id": 2 }))
}

/// `block_submit` of a block that parses, which finishes.
pub(crate) fn a_submission() -> (&'static str, Value) {
    let block = shekyl_rpc_types::kinds::Bytes(BLOCK.to_vec());
    ("block_submit", json!({ "body": block }))
}

/// A listener serving [`Held`]'s facts at the host's authority.
struct Listening {
    addr: std::net::SocketAddr,
    tracker: Arc<ConnTracker>,
    stop: tokio::sync::watch::Sender<bool>,
    serving: tokio::task::JoinHandle<Result<(), String>>,
}

async fn serve(held: &Arc<Held>) -> Listening {
    serve_app(crate::server::build_router(
        crate::handlers::rpc::tests::state_holding(held),
        &[],
        crate::authority::Authority::owner(false),
    ))
    .await
}

async fn serve_app(app: axum::Router) -> Listening {
    let bound = crate::bind::bind_listener("127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind");
    let addr = bound.local_addr();
    let tracker = ConnTracker::new(ConnLimits::default());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let serving =
        crate::server::serve_bound((app, vec![bound]), None, None, tracker.clone(), stopped);
    let serving = tokio::spawn(async move { serving.await.map_err(|e| e.to_string()) });
    Listening {
        addr,
        tracker,
        stop,
        serving,
    }
}

async fn ask(addr: std::net::SocketAddr, (method, params): (&str, Value)) -> TcpStream {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let head = format!(
        "POST /json_rpc HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body.as_bytes()).await.unwrap();
    stream
}

async fn connections_come_to(tracker: &ConnTracker, want: u64) {
    tokio::time::timeout(SOON, async {
        while tracker.active_total() != want {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{} connections, not {want}", tracker.active_total()));
}

/// **A `shard_show` ends when its caller hangs up**, and its connection
/// with it. Red edit: mark it `Finishes` in the method table.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hang_up_ends_a_shard_show() {
    let held = Held::new();
    let node = serve(&held).await;
    let caller = ask(node.addr, a_shard_show()).await;
    tokio::time::timeout(SOON, held.started.notified())
        .await
        .expect("the fetch started");
    drop(caller);
    tokio::time::timeout(SOON, held.left.notified())
        .await
        .expect("the hang-up ends the fetch");
    assert_eq!(held.outcomes(), (0, 1));
    connections_come_to(&node.tracker, 0).await;
}

/// **A cancelled submission still completes.** Its caller hangs up while the
/// node is taking the block; the offer runs to its end, and the connection
/// is counted until it has. Red edit: hand hyper the stream without
/// `HoldHangUp`, and the offer is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_submission_finishes_after_its_caller_has_hung_up() {
    let held = Held::new();
    let node = serve(&held).await;
    let caller = ask(node.addr, a_submission()).await;
    tokio::time::timeout(SOON, held.started.notified())
        .await
        .expect("the offer started");
    drop(caller);
    let left = tokio::time::timeout(Duration::from_millis(500), held.left.notified()).await;
    assert!(left.is_err(), "the hang-up ended the offer");
    assert_eq!(node.tracker.active_total(), 1, "the call is still counted");

    held.release();
    tokio::time::timeout(SOON, held.left.notified())
        .await
        .expect("the offer finishes");
    assert_eq!(held.outcomes(), (1, 0));
    connections_come_to(&node.tracker, 0).await;
}

/// A caller that only ends its writing side is still there to be answered:
/// a call that finishes is answered as any other is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_submission_is_answered_after_a_half_close() {
    let held = Held::new();
    let node = serve(&held).await;
    let mut caller = ask(node.addr, a_submission()).await;
    tokio::time::timeout(SOON, held.started.notified())
        .await
        .expect("the offer started");
    caller.shutdown().await.expect("the writing side ends");
    tokio::time::sleep(Duration::from_millis(100)).await;
    held.release();
    let mut reply = String::new();
    tokio::time::timeout(SOON, caller.read_to_string(&mut reply))
        .await
        .expect("the answer")
        .expect("read");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
}

/// The whole answer arrives, one the socket cannot take at once too. Red
/// edit: in `CallWatch::holds`, answer `false` once no call runs, and hyper
/// hears the end while it is still writing and cuts the answer short.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_answer_arrives_whole_after_a_half_close() {
    const REPLY: usize = 32 << 20;
    let held = Held::new();
    let app = axum::Router::new().route(
        "/json_rpc",
        axum::routing::post({
            let held = Arc::clone(&held);
            move |axum::Extension(watch): axum::Extension<
                shekyl_rpc_channel_http::call::CallWatch,
            >| async move {
                let _running = watch.begin(
                    shekyl_rpc_types::method::OnHangUp::Finishes,
                    shekyl_rpc_types::method::CALL_WITHIN,
                );
                held.hold().await;
                vec![b'x'; REPLY]
            }
        }),
    );
    let node = serve_app(app).await;
    let mut caller = ask(node.addr, a_submission()).await;
    tokio::time::timeout(SOON, held.started.notified())
        .await
        .expect("the call started");
    caller.shutdown().await.expect("the writing side ends");
    tokio::time::sleep(Duration::from_millis(100)).await;
    held.release();
    // Nothing is read until the socket is full and the call long done.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut reply = Vec::new();
    tokio::time::timeout(SOON, caller.read_to_end(&mut reply))
        .await
        .expect("the answer")
        .expect("read");
    assert_eq!(reply.iter().filter(|&&b| b == b'x').count(), REPLY);
}

/// **The node's stop waits for a submission whose caller has gone, and then
/// ends.** Nothing but the call holds the stop. Red edit: hand
/// hyper the stream without `HoldHangUp`, and the stop ends with the offer
/// dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_waits_for_the_running_submission_and_no_longer() {
    let held = Held::new();
    let node = serve(&held).await;
    let caller = ask(node.addr, a_submission()).await;
    tokio::time::timeout(SOON, held.started.notified())
        .await
        .expect("the offer started");
    drop(caller);
    node.stop.send_replace(true);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!node.serving.is_finished(), "the stop dropped the offer");
    assert_eq!(held.outcomes(), (0, 0));

    held.release();
    tokio::time::timeout(SOON, node.serving)
        .await
        .expect("the stop ends with the call")
        .expect("joined")
        .expect("a clean stop");
    assert_eq!(held.outcomes(), (1, 0));
}
