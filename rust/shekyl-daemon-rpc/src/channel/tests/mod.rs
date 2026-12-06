// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The channel end to end (RT-W10 step 4). Wallet enrollment is in [`wallet_client`].

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use shekyl_rpc_channel::handshake::{Client, StaticKeypair, StaticPublic, MESSAGE2_LEN};
use shekyl_rpc_channel::NetworkId;
use shekyl_rpc_grants::{Grant, GrantSet, Preset};
use shekyl_rpc_stream::RecordStream;
use shekyl_rpc_transport::channel as client;
use shekyl_rpc_types::wire::rpc::CeilingWord;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Semaphore};

use super::store::Enroller;
use super::{Channel, ChannelSetup};
use crate::authority::Authority;
use crate::conn_limit::{ConnLimits, ConnTracker, LimitedListener};
use crate::handles::Handles;
use crate::hash_budget::HashBudget;
use crate::options::OptionsAbsent;
use crate::server::AppState;
use crate::shard_view::ShardViewAbsent;

fn network_id() -> NetworkId {
    shekyl_network::Network::Regtest.network_id()
}

/// The host's administrator, as the owner's leg stamps it.
pub(super) const HOST: Authority = Authority::owner(false);

/// A served channel and its data directory.
pub(super) struct Served {
    _dir: tempfile::TempDir,
    data_dir: PathBuf,
    channel: Arc<Channel>,
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
    tracker: Arc<ConnTracker>,
}

impl Served {
    async fn start(service: bool) -> Self {
        Self::start_within(service, shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE).await
    }

    /// A listener whose handshakes end at `handshake_deadline`.
    async fn start_within(service: bool, handshake_deadline: Duration) -> Self {
        Self::start_with(service, handshake_deadline, axum::Router::new()).await
    }

    /// A listener that also serves `extra`, a test's own routes beside the
    /// channel's.
    async fn start_with(service: bool, handshake_deadline: Duration, extra: axum::Router) -> Self {
        Self::start_on(service, handshake_deadline, extra, |listener, _| listener).await
    }

    /// As [`Self::start_with`], the channel's listener wrapped by `wrap`,
    /// which is given the channel it serves.
    async fn start_on<L>(
        service: bool,
        handshake_deadline: Duration,
        extra: axum::Router,
        wrap: impl FnOnce(crate::bind::ChannelListener, &Arc<Channel>) -> L,
    ) -> Self
    where
        L: crate::conn_limit::AdmitAs<Addr = SocketAddr> + Send + 'static,
        L::Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let dir = tempfile::tempdir().expect("a directory");
        // The service's data directory is the service account's alone, as
        // the console's leg requires; tempfile leaves it to the umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("the data directory's mode");
        }
        let data_dir = dir.path().to_path_buf();
        let channel = Channel::open(&ChannelSetup {
            data_dir: data_dir.clone(),
            network_id: network_id(),
            service,
            service_rendezvous: None,
            instance: shekyl_rpc_rendezvous::Instance::Default,
        })
        .expect("the channel opens");
        let state = app_state(Arc::clone(&channel));
        let router = crate::server::channel_router(state, &[]).merge(extra);
        let bound = crate::bind::bind_channel_listener("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind");
        let addr = bound.local_addr();
        let (_, listener) = bound.into_parts();
        let listener = wrap(listener, &channel);
        let (stop, mut stopped) = watch::channel(false);
        let tracker = ConnTracker::new(ConnLimits::default());
        let serving = tokio::spawn(super::listener::serve_within(
            LimitedListener::new(listener, Arc::clone(&tracker)),
            super::listener::Leg::Network,
            Arc::clone(&channel),
            router,
            async move {
                drop(stopped.wait_for(|&s| s).await);
            },
            handshake_deadline,
        ));
        Self {
            _dir: dir,
            data_dir,
            channel,
            addr,
            stop,
            serving,
            tracker,
        }
    }

    fn bundle(&self) -> StaticPublic {
        self.channel.key.public().clone()
    }

    fn enroll(&self, client: &StaticKeypair, ceiling: &[CeilingWord]) {
        self.channel
            .client_add(
                HOST,
                Enroller::Host,
                *client.public().fingerprint().as_bytes(),
                ceiling,
            )
            .expect("enrolled");
    }
}

/// The state the router serves: every node handle absent, no submit engine
/// installed, and `channel`.
fn app_state(channel: Arc<Channel>) -> Arc<AppState> {
    Arc::new(AppState {
        conn_tracker: ConnTracker::new(ConnLimits::default()),
        shard_view: Arc::new(ShardViewAbsent),
        options: Arc::new(OptionsAbsent),
        handles: Handles::absent(),
        tor: Arc::new(crate::tor_facts::TorAbsent),
        hash_budget: Arc::new(HashBudget::new(Instant::now())),
        coinbase_reads: Arc::new(Semaphore::new(1)),
        channel: Some(channel),
    })
}

/// A client session over the channel, on RT-W11's production initiator
/// (`shekyl_rpc_transport::channel`): the ceiling message 4 carried, and its
/// HTTP session.
struct Session {
    ceiling: GrantSet,
    inner: client::Session,
}

/// How a connection ended before a session.
#[derive(Debug, PartialEq, Eq)]
enum NoSession {
    /// The daemon closed the connection before message 2: no slot, or no
    /// listener.
    ClosedBeforeMessage2,
    /// The daemon closed the connection before message 4.
    ClosedBeforeMessage4,
}

/// The client's side of the handshake, as a record stream: the
/// initiator's handshake layer, the seam the raw-frame tests write through.
async fn open_stream(
    served: &Served,
    client: &StaticKeypair,
    request: GrantSet,
) -> Result<(RecordStream<TcpStream>, GrantSet), NoSession> {
    let tcp = TcpStream::connect(served.addr).await.expect("connect");
    open_over(tcp, &served.bundle(), client, request).await
}

/// The initiator's handshake layer over `io`, any stream.
async fn open_over<S>(
    io: S,
    daemon: &StaticPublic,
    key: &StaticKeypair,
    request: GrantSet,
) -> Result<(RecordStream<S>, GrantSet), NoSession>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    match client::handshake_over(io, &network_id(), key, daemon, request).await {
        Ok(opened) => Ok((opened.stream, opened.ceiling)),
        Err(client::Attempt::ClosedAfterMessage3) => Err(NoSession::ClosedBeforeMessage4),
        Err(client::Attempt::ClosedAfterMessage1 | client::Attempt::Io(_)) => {
            Err(NoSession::ClosedBeforeMessage2)
        }
        Err(other) => panic!("the handshake: {other:?}"),
    }
}

/// The client's side as RT-W11's initiator runs it.
async fn connect(
    served: &Served,
    key: &StaticKeypair,
    request: GrantSet,
) -> Result<Session, NoSession> {
    let (stream, ceiling) = open_stream(served, key, request).await?;
    session_over(stream, ceiling, request).await
}

/// The initiator's HTTP session over an opened record stream.
async fn session_over<S>(
    stream: RecordStream<S>,
    ceiling: GrantSet,
    request: GrantSet,
) -> Result<Session, NoSession>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + client::EndWrites + Unpin + Send + 'static,
{
    let inner = client::Session::start(
        client::Opened {
            stream,
            ceiling,
            granted: request.intersection(ceiling),
        },
        None,
    )
    .await
    .expect("http");
    Ok(Session { ceiling, inner })
}

impl Session {
    /// One JSON-RPC call; the reply's envelope, or `None` once the session
    /// is closed. A `tx_submit` goes padded, as the initiator sends one.
    async fn call(&mut self, method: &str, params: Value) -> Option<Value> {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        }))
        .unwrap();
        let reply = self
            .inner
            .post(shekyl_rpc_types::endpoint::JSON_RPC_ROUTE, body)
            .await
            .ok()?;
        serde_json::from_slice(&reply).ok()
    }
}

pub(super) fn code(reply: &Value) -> Option<&str> {
    reply["error"]["data"]["code"].as_str()
}

/// **An unenrolled client gets no message 4** (§4.5): the daemon reads its
/// claim after message 3 and closes. Red edit: admit an unknown fingerprint
/// as a `view` client in `Channel::admitted`, and the session opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unenrolled_client_gets_no_message_4() {
    let served = Served::start(false).await;
    let stranger = StaticKeypair::generate().unwrap();
    assert_eq!(
        connect(&served, &stranger, Preset::View.grants())
            .await
            .err(),
        Some(NoSession::ClosedBeforeMessage4)
    );
}

/// **Message 4 carries the ceiling; the connection holds the clamp.** An
/// `admin` client that asks for `view` is told `admin`, and is refused
/// `rpc_bundle_show` (`enroll`) on that connection. Red edit: stamp the
/// ceiling instead of `request ∩ ceiling` in the listener, and the bundle
/// is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_4_carries_the_ceiling_and_the_connection_holds_the_clamp() {
    let served = Served::start(false).await;
    let client = StaticKeypair::generate().unwrap();
    served.enroll(&client, &[CeilingWord::Admin]);

    let mut viewing = connect(&served, &client, Preset::View.grants())
        .await
        .expect("a session");
    assert_eq!(viewing.ceiling, GrantSet::ALL);
    let refused = viewing
        .call("rpc_bundle_show", json!({}))
        .await
        .expect("a reply");
    assert_eq!(code(&refused), Some("grant.outside"), "{refused}");

    let mut admin = connect(&served, &client, GrantSet::ALL)
        .await
        .expect("a session");
    let bundle = admin
        .call("rpc_bundle_show", json!({}))
        .await
        .expect("a reply");
    assert!(bundle["result"]["bundle"].is_string(), "{bundle}");
}

/// **Removing a client closes its live session** (§5; the pre-flight's
/// named edit "revocation"). Red edits: drop `changing.close` from
/// `Channel::client_remove`, and the session keeps answering; drop
/// `biased;` from the connection's select, and the request after the
/// removal is sometimes answered (CI, 2026-11-16: `daemon.unready`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_client_closes_its_live_session() {
    let served = Served::start(false).await;
    let client = StaticKeypair::generate().unwrap();
    served.enroll(&client, &[CeilingWord::View]);
    let mut session = connect(&served, &client, Preset::View.grants())
        .await
        .expect("a session");
    assert!(session.call("version", json!({})).await.is_some());
    let fingerprint = *client.public().fingerprint().as_bytes();
    served
        .channel
        .client_remove(HOST, fingerprint)
        .expect("removed");
    let after = tokio::time::timeout(Duration::from_secs(5), session.call("version", json!({})))
        .await
        .expect("the call ends");
    assert!(
        after.is_none(),
        "the session answered after its removal: {after:?}"
    );
    assert_eq!(
        connect(&served, &client, Preset::View.grants()).await.err(),
        Some(NoSession::ClosedBeforeMessage4)
    );
}

/// **A key holds at most `SESSIONS_PER_CLIENT` sessions** (RT-O37). The
/// next one is told `bound.sessions` on its first request and closed; a
/// session that ends frees its place. Red edit: drop the count test in
/// `Sessions::register`, and the fifth session is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_past_its_session_cap_is_refused_by_name() {
    let served = Served::start(false).await;
    let client = StaticKeypair::generate().unwrap();
    served.enroll(&client, &[CeilingWord::View]);
    let mut held = Vec::new();
    for _ in 0..shekyl_rpc_channel::SESSIONS_PER_CLIENT {
        let mut session = connect(&served, &client, Preset::View.grants())
            .await
            .expect("a session");
        // The test's node has no handles, so a served call is answered
        // not ready; what matters is that the cap did not refuse it.
        let reply = session.call("version", json!({})).await.expect("served");
        assert_ne!(code(&reply), Some("bound.sessions"), "{reply}");
        held.push(session);
    }
    let mut past = connect(&served, &client, Preset::View.grants())
        .await
        .expect("the handshake completes");
    let refused = past.call("version", json!({})).await.expect("a refusal");
    assert_eq!(code(&refused), Some("bound.sessions"), "{refused}");
    assert!(
        past.call("version", json!({})).await.is_none(),
        "a refused session stays open"
    );

    drop(held.pop());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut again = connect(&served, &client, Preset::View.grants())
            .await
            .expect("a session");
        let reply = again.call("version", json!({})).await.expect("an answer");
        if code(&reply) != Some("bound.sessions") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the closed session's place never freed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The pool does not announce a kept session the node refused at the cap.
/// Four sessions of the same key are already admitted; `open_kept` sends
/// `version` as its first record and the node answers `bound.sessions`.
/// Red edit: ignore that code in `admission`, and `open_kept` returns the
/// grants of a session the node did not keep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_session_past_the_cap_is_not_announced() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::View]);
    let mut held = Vec::new();
    for _ in 0..shekyl_rpc_channel::SESSIONS_PER_CLIENT {
        let mut session = connect(&served, &key, Preset::View.grants())
            .await
            .expect("a session");
        session.call("version", json!({})).await.expect("served");
        held.push(session);
    }
    let pool = pool_to(&served, key, Preset::View.grants());
    assert_eq!(
        pool.open_kept().await.expect_err("the cap"),
        client::ChannelFault::SessionCap
    );
    drop(held);
}

/// A pool on this runtime to `served` as `key`, asking for `request`.
fn pool_to(served: &Served, key: StaticKeypair, request: GrantSet) -> Arc<client::Pool> {
    client::Pool::new(
        tokio::runtime::Handle::current(),
        client::ChannelTarget::new(
            network_id(),
            served.bundle(),
            key,
            client::Leg::ip(served.addr, None),
        ),
        request,
    )
}

/// A session parked at open stays open past the handshake deadline. The
/// daemon finishes the handshake only when the client's first record
/// arrives; `version` is that record. Red edit: remove `confirm` from
/// `Session::start`, and this session is gone after the deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_session_outlives_the_handshake_deadline() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, Preset::View.grants());
    pool.open_kept().await.expect("the kept session");
    assert_eq!(served.channel.sessions.open(&fingerprint), 1);
    tokio::time::sleep(shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE + Duration::from_secs(1))
        .await;
    assert_eq!(
        served.channel.sessions.open(&fingerprint),
        1,
        "the daemon closed the parked session at the handshake deadline"
    );
}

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
                shekyl_rpc_types::endpoint::JSON_RPC_ROUTE,
                br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#.to_vec(),
            )
            .await
            .expect("an answer");
        pool.give_back(lent);
    }
    assert_eq!(
        served.channel.sessions.open(&fingerprint),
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
/// old grant); in `take_idle`, mark every session current (the same).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewed_pool_lends_no_old_session_and_stays_inside_the_cap() {
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let pool = pool_to(&served, key, GrantSet::ALL);
    let open_comes_to = |want: usize| {
        let sessions = Arc::clone(&served.channel.sessions);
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
                .confirm()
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
async fn open_comes_to(
    sessions: &Arc<super::sessions::Sessions>,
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
async fn admitted_lend(pool: Arc<client::Pool>) -> client::Lent {
    let mut lent = pool.lend().await.expect("a session");
    lent.session()
        .confirm()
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
/// not bring it back. Red edit: in `Pool::open_session`, spawn the
/// connection with `tokio::spawn`, and the lend opens a session on the
/// caller's runtime.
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
    let sessions = Arc::clone(&served.channel.sessions);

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
    let sessions = Arc::clone(&served.channel.sessions);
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
        Some(client::ChannelFault::Revoked { fingerprint })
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

/// A route, `/slow`, that the node answers only once the test adds a permit.
fn slow_route() -> (Arc<Semaphore>, axum::Router) {
    let answer = Arc::new(Semaphore::new(0));
    let route = {
        let answer = Arc::clone(&answer);
        axum::Router::new().route(
            "/slow",
            axum::routing::post(move || {
                let answer = Arc::clone(&answer);
                async move {
                    drop(answer.acquire_owned().await);
                    "answered"
                }
            }),
        )
    };
    (answer, route)
}

/// A call outlives its bound on a route the node answers only when the test
/// lets it, and the pool abandons it. Three more lends fill the cap, and a
/// fifth waits rather than being refused: the node is still answering the
/// abandoned call, and counts that session until it has answered, read the
/// wallet's close, and closed its end. Once the node answers, the waiting
/// lend is served inside the cap. `proxy`, when given, carries the leg.
async fn an_abandoned_slow_call_holds_its_place(proxy: Option<SocketAddr>) {
    let (answer, slow) = slow_route();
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
            network_id(),
            served.bundle(),
            key,
            client::Leg::ip(served.addr, proxy),
        ),
        GrantSet::ALL,
    );
    let sessions = Arc::clone(&served.channel.sessions);
    let cap = shekyl_rpc_channel::SESSIONS_PER_CLIENT;

    // The session is open and confirmed first, so the bound is the slow
    // call's alone.
    pool.open_kept().await.expect("the kept session");
    assert_eq!(
        pool.post("slow", Vec::new(), Duration::from_millis(500))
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
/// and closed** (Rick's ruling on #1642, option 3), on a direct leg. Red
/// edit: in `Connection::drive`, return once the close record is sent,
/// before the transport is read, and the fifth lend dials while the node
/// still counts the abandoned session, and is refused.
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
    sessions: Arc<super::sessions::Sessions>,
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
    sessions: Arc<super::sessions::Sessions>,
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
        axum::Router::new(),
        |inner, channel| Counting {
            inner,
            sessions: Arc::clone(&channel.sessions),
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
    assert_eq!(served.channel.sessions.open(&fingerprint), 1);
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
    let (answer, slow) = slow_route();
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        slow,
    )
    .await;
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::View]);
    let sessions = Arc::clone(&served.channel.sessions);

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
        .post("slow", Vec::new())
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
            pool.send(request).await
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
    assert_eq!(refused, client::ChannelFault::Revoked { fingerprint });
    assert_eq!(
        pool.stopped(),
        Some(client::ChannelFault::Revoked { fingerprint })
    );
    let before = Instant::now();
    assert_eq!(
        call().await.err(),
        Some(client::ChannelFault::Revoked { fingerprint })
    );
    assert!(before.elapsed() < Duration::from_millis(100), "no new dial");
}

/// **A lowered ceiling closes the session; a raised one does not** (§5:
/// no mid-session downgrade). Red edit: never close in `client_set`, and
/// the lowered session keeps answering.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lowered_ceiling_closes_the_session_and_a_raised_one_does_not() {
    let served = Served::start(false).await;
    let client = StaticKeypair::generate().unwrap();
    let fingerprint = *client.public().fingerprint().as_bytes();
    served.enroll(&client, &[CeilingWord::View]);
    let mut session = connect(&served, &client, Preset::View.grants())
        .await
        .expect("a session");
    served
        .channel
        .client_set(HOST, fingerprint, &[CeilingWord::Wallet])
        .expect("raised");
    assert!(session.call("version", json!({})).await.is_some());
    served
        .channel
        .client_set(HOST, fingerprint, &[CeilingWord::Health])
        .expect("lowered");
    let after = tokio::time::timeout(Duration::from_secs(5), session.call("version", json!({})))
        .await
        .expect("the call ends");
    assert!(
        after.is_none(),
        "the session answered after its ceiling was lowered"
    );
}

/// **An unpadded submission is refused over the channel, and the initiator
/// sends one padded** (RT-O28; the pre-flight's named edit "submission
/// shape"; RT-W11's client contracts). Written raw, unarmed, the call is
/// refused for its shape; through the production `Session`, which arms the
/// mark for a `tx_submit`, it reaches `tx_submit` itself. Red edits: remove
/// the shape check in the dispatch's `TxSubmit` arm, and the raw body is not
/// refused; drop the `arm` in `shekyl_rpc_transport::channel::Session::send`,
/// and the production call is refused as unpadded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unpadded_submission_is_refused_over_the_channel() {
    let served = Served::start(false).await;
    let client = StaticKeypair::generate().unwrap();
    served.enroll(&client, &[CeilingWord::Wallet]);
    // Unpadded: written raw through the handshake layer, the mark not armed.
    let (mut stream, _) = open_stream(&served, &client, Preset::Wallet.grants())
        .await
        .expect("a session");
    stream
        .write_all(&tx_submit_post("AAAA"))
        .await
        .expect("the request");
    stream.flush().await.expect("sealed");
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !got
        .windows(b"submit.unpadded".len())
        .any(|window| window == b"submit.unpadded")
    {
        assert!(deadline > Instant::now(), "the refusal: {got:?}");
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("an answer")
            .expect("read");
        assert!(n > 0, "the daemon closed before refusing: {got:?}");
        got.extend_from_slice(&buf[..n]);
    }
    // Padded: the production initiator arms the mark for a `tx_submit`.
    let mut session = connect(&served, &client, Preset::Wallet.grants())
        .await
        .expect("a session");
    let padded = session
        .call("tx_submit", json!({ "body": "AAAA" }))
        .await
        .expect("a reply");
    assert_ne!(code(&padded), Some("submit.unpadded"), "{padded}");
}

/// **Two `tx_submit` requests in one padded frame are not two submissions.**
/// The frame's payload is one claim. Each request is refused. Red edit:
/// have `tx_submit` read `ends_in_submission` again, and the second request
/// is not `submit.unpadded`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_submissions_in_one_frame_are_both_refused() {
    let served = Served::start(false).await;
    let client = StaticKeypair::generate().unwrap();
    served.enroll(&client, &[CeilingWord::Wallet]);
    let (mut stream, _) = open_stream(&served, &client, Preset::Wallet.grants())
        .await
        .expect("a session");
    let mark = stream.submission_mark();
    let mut bytes = tx_submit_post("aa");
    bytes.extend(tx_submit_post("bb"));
    mark.arm();
    stream.write_all(&bytes).await.expect("the frame");
    stream.flush().await.expect("the frame is sealed");
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while got
        .windows(b"submit.unpadded".len())
        .filter(|window| *window == b"submit.unpadded")
        .count()
        < 2
    {
        assert!(deadline > Instant::now(), "both refusals: {got:?}");
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("a response")
            .expect("the read");
        assert!(n > 0, "the daemon closed before both refusals: {got:?}");
        got.extend_from_slice(&buf[..n]);
    }
}

/// One `tx_submit` HTTP request, as the channel's client writes it.
fn tx_submit_post(body: &str) -> Vec<u8> {
    let json =
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tx_submit","params":{{"body":"{body}"}}}}"#);
    format!(
        "POST /json_rpc HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{json}",
        json.len()
    )
    .into_bytes()
}

/// **The console key is the host's administrator and never an enrollment**
/// (§5). A service makes it on its first start; it connects with every
/// grant and the host's classes; it is not listed, and the enrollment
/// methods cannot name it. Red edit: admit the console key as
/// `Client(ALL)`, and `relay_stats` is refused as host-only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_console_key_is_the_host_and_never_an_enrollment() {
    let served = Served::start(true).await;
    let console = super::files::read_key(&served.data_dir.join(super::files::CONSOLE_KEY_FILE))
        .expect("readable")
        .expect("a service has a console key");
    let fingerprint = *console.public().fingerprint().as_bytes();
    let mut session = connect(&served, &console, GrantSet::ALL)
        .await
        .expect("a session");
    assert_eq!(session.ceiling, GrantSet::ALL);
    let host = session
        .call("relay_stats", json!({}))
        .await
        .expect("a reply");
    assert_ne!(code(&host), Some("grant.host-only"), "{host}");

    assert!(served.channel.client_list(HOST).unwrap().is_empty());
    let removed = served
        .channel
        .client_remove(HOST, fingerprint)
        .expect_err("not an enrollment");
    assert_eq!(removed.diagnostic.code, super::codes::CONSOLE);
}

/// **A service's console leg serves the console key alone, from its own
/// reserve** (RT-O37). Served through `serve_bound`, as a start serves it,
/// with the shared pool already full: the console key is answered as the
/// host; an enrolled key there gets no message 4, whatever its ceiling;
/// the socket is the service account's alone. Red edits: build the console
/// leg's listener with `LimitedListener::new` in `serve_bound`, and the
/// console is closed at accept with the pool; drop the console-only
/// check in the listener's `handshake`, and the enrolled key is answered.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_console_leg_serves_the_console_key_alone_from_its_reserve() {
    use std::os::unix::fs::PermissionsExt;

    let served = Served::start(true).await;
    let tracker = ConnTracker::new(ConnLimits::checked(1, 0, 0).expect("limits"));
    let _pool_full = tracker
        .try_acquire("10.0.0.9".parse().expect("an address"))
        .expect("the one shared slot");
    let console_listener =
        super::console_leg::bind(&served.data_dir).expect("the console's leg binds");
    let place = super::console_leg::place(&served.data_dir);
    let mode = std::fs::metadata(&place)
        .expect("bound")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let router = crate::server::channel_router(app_state(Arc::clone(&served.channel)), &[]);
    let (stop, stopped) = watch::channel(false);
    let serving = tokio::spawn(crate::server::serve_bound(
        (axum::Router::new(), Vec::new()),
        None,
        Some(crate::server::ChannelServed {
            router,
            channel: Arc::clone(&served.channel),
            network: Vec::new(),
            console: Some(console_listener),
        }),
        Arc::clone(&tracker),
        stopped,
    ));

    let console = super::files::read_key(&served.data_dir.join(super::files::CONSOLE_KEY_FILE))
        .expect("readable")
        .expect("a service has a console key");
    let io = tokio::net::UnixStream::connect(&place).await.expect("dial");
    let (stream, ceiling) = open_over(io, &served.bundle(), &console, GrantSet::ALL)
        .await
        .expect("the console is admitted from its reserve");
    let mut session = session_over(stream, ceiling, GrantSet::ALL)
        .await
        .expect("a session");
    let host = session
        .call("relay_stats", json!({}))
        .await
        .expect("a reply");
    assert_ne!(code(&host), Some("grant.host-only"), "{host}");

    let client = StaticKeypair::generate().unwrap();
    served.enroll(&client, &[CeilingWord::Admin]);
    let io = tokio::net::UnixStream::connect(&place).await.expect("dial");
    assert_eq!(
        open_over(io, &served.bundle(), &client, Preset::View.grants())
            .await
            .err(),
        Some(NoSession::ClosedBeforeMessage4)
    );

    drop(session);
    stop.send_replace(true);
    serving.await.expect("joined").expect("served");
}

/// **Enrollment is bounded by the caller's own grant** (RT-O9.1). A key
/// holding `enroll` and `view` may enroll `view`, not `bans`; may not remove
/// or change an `admin` enrollment; and lists only what lies within its
/// grant. Red edit: drop the `within_caller` check on the new ceiling in
/// `client_add`, and the `bans` enrollment is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrollment_is_bounded_by_the_callers_grant() {
    let served = Served::start(false).await;
    let narrow = Authority::channel(
        Preset::View.grants().union(GrantSet::of(&[Grant::Enroll])),
        false,
    );
    let by = Enroller::Client([5; 32]);
    let admin_key = [1u8; 32];
    served
        .channel
        .client_add(HOST, Enroller::Host, admin_key, &[CeilingWord::Admin])
        .unwrap();

    served
        .channel
        .client_add(narrow, by, [2; 32], &[CeilingWord::View])
        .expect("within its grant");
    let beyond = served
        .channel
        .client_add(narrow, by, [3; 32], &[CeilingWord::Bans])
        .expect_err("beyond its grant");
    assert_eq!(beyond.diagnostic.code, super::codes::BEYOND_CALLER);
    assert_eq!(
        served
            .channel
            .client_remove(narrow, admin_key)
            .expect_err("an admin enrollment")
            .diagnostic
            .code,
        super::codes::BEYOND_CALLER
    );
    let listed: Vec<[u8; 32]> = served
        .channel
        .client_list(narrow)
        .unwrap()
        .into_iter()
        .map(|c| c.fingerprint.to_bytes())
        .collect();
    assert_eq!(listed, vec![[2u8; 32]]);
    assert_eq!(
        served
            .channel
            .client_add(HOST, Enroller::Host, [2; 32], &[CeilingWord::View])
            .expect_err("enrolled")
            .diagnostic
            .code,
        super::codes::ENROLLED
    );
}

/// **A silent connection is closed at the message-1 deadline** (§4.3).
/// Red edit: drop the message-1 timeout, and the connection stays open
/// until the 11-second handshake deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_connection_is_closed_at_the_message_1_deadline() {
    let served = Served::start(false).await;
    let mut tcp = TcpStream::connect(served.addr).await.expect("connect");
    let started = Instant::now();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(9), tcp.read(&mut byte))
        .await
        .expect("closed before the handshake deadline");
    assert_eq!(read.ok(), Some(0), "closed, nothing sent");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(3) && waited < Duration::from_secs(8),
        "{waited:?}"
    );
}

/// **A stop waits for every connection** (Copilot's review of #1377,
/// finding 5): the listener returns only once a live session and a
/// connection still in its handshake have both closed, and the handshake
/// ends on the stop rather than at its deadline. The handshaking client has
/// sent message 1 and read message 2, so the daemon waits for message 3
/// under the handshake deadline alone. That deadline is an hour here and
/// the test's limit minutes, so only the stop can end the handshake inside
/// the limit, and a slow host cannot pass or fail it by the clock. Red
/// edit: drop the wait in `listener::serve_within`, and it returns with
/// connections still counted; drop the stop from the handshake's `select!`,
/// and the stop waits past the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_waits_for_every_connection_and_ends_a_handshake() {
    const HANDSHAKE: Duration = Duration::from_secs(3600);
    const WITHIN: Duration = Duration::from_secs(300);
    let served = Served::start_within(false, HANDSHAKE).await;
    let client = StaticKeypair::generate().unwrap();
    served.enroll(&client, &[CeilingWord::View]);
    let mut session = connect(&served, &client, Preset::View.grants())
        .await
        .expect("a session");
    assert!(session.call("version", json!({})).await.is_some());
    let mut handshaking = TcpStream::connect(served.addr).await.expect("connect");
    let other = StaticKeypair::generate().unwrap();
    let (_waiting, message1) =
        Client::start(&network_id(), &other, &served.bundle()).expect("message 1");
    handshaking
        .write_all(&message1)
        .await
        .expect("write message 1");
    let mut message2 = vec![0u8; MESSAGE2_LEN];
    handshaking
        .read_exact(&mut message2)
        .await
        .expect("message 2: the daemon now waits for message 3");
    let counted = Instant::now();
    while served.tracker.active_total() < 2 {
        assert!(counted.elapsed() < WITHIN, "both counted");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    served.stop.send_replace(true);
    tokio::time::timeout(WITHIN, served.serving)
        .await
        .expect("the stop does not wait out the handshake deadline")
        .expect("the listener's task")
        .expect("the listener");
    assert_eq!(
        served.tracker.active_total(),
        0,
        "every connection ended before the listener returned"
    );
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(WITHIN, handshaking.read(&mut byte))
        .await
        .expect("the handshaking connection is closed when the listener returns");
    assert_eq!(read.ok(), Some(0));
    let after = tokio::time::timeout(WITHIN, session.call("version", json!({})))
        .await
        .expect("the session is closed when the listener returns");
    assert!(after.is_none(), "{after:?}");
}

/// **The console key's reset replaces the console enrollment and nothing
/// else** (IG-Q88, §5), run offline as the switch runs it: the old console
/// key is no longer admitted, the new one is, an enrolled client is
/// untouched, and the next start reads the note it left. Red edit: skip
/// the store commit in `console::install`, and the old console key is still
/// admitted.
#[test]
fn the_console_key_reset_replaces_the_console_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let setup = ChannelSetup {
        data_dir: dir.path().to_path_buf(),
        network_id: network_id(),
        service: true,
        service_rendezvous: None,
        instance: shekyl_rpc_rendezvous::Instance::Default,
    };
    let path = dir.path().join(super::files::CONSOLE_KEY_FILE);
    let client = StaticKeypair::generate().unwrap();
    let client_fp = *client.public().fingerprint().as_bytes();
    let old = {
        let channel = Channel::open(&setup).expect("opens");
        channel
            .client_add(HOST, Enroller::Host, client_fp, &[CeilingWord::View])
            .unwrap();
        super::files::read_key(&path)
            .unwrap()
            .expect("the console key")
    };

    let written = super::reset_console_key(dir.path()).expect("reset, offline");
    assert_eq!(written, path);
    let new = super::files::read_key(&path)
        .unwrap()
        .expect("the new console key");
    assert_ne!(new.public().fingerprint(), old.public().fingerprint());
    {
        let store = super::store::Store::open(dir.path()).unwrap();
        assert!(
            store.take_console_reset().unwrap().is_some(),
            "the note is left"
        );
        let fingerprint = store.console().unwrap().expect("the cell");
        store.commit_console(&fingerprint, Some(1)).unwrap();
    }

    let channel = Channel::open(&setup).expect("the next start");
    assert!(
        channel.store.take_console_reset().unwrap().is_none(),
        "the start read the note"
    );
    assert_eq!(
        channel
            .admitted(old.public().fingerprint().as_bytes())
            .unwrap(),
        None
    );
    assert_eq!(
        channel
            .admitted(new.public().fingerprint().as_bytes())
            .unwrap(),
        Some(super::Admitted::Console)
    );
    assert_eq!(
        channel.admitted(&client_fp).unwrap(),
        Some(super::Admitted::Client(Preset::View.grants()))
    );
}

mod wallet_client;
