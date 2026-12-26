// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! Axum HTTP server replacing epee's http_server_impl_base for daemon RPC.

use crate::bind::BoundListener;
use crate::conn_limit::{ConnLimits, ConnTracker, LimitedListener, Reserve};
use crate::handlers::rpc;
use crate::handles::Handles;
use crate::middleware::DEFAULT_BODY_LIMIT;
use crate::options::{OptionsAbsent, OptionsFacts};
use crate::shard_view::ShardViewFacts;

use crate::authority::Authority;
use crate::hash_budget::HashBudget;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::routing::{post, MethodRouter};
use axum::{Json, Router};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{watch, Semaphore};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tracing::info;

pub struct AppState {
    /// Live connection accounting; shared with the [`LimitedListener`] and read
    /// by `daemon_status` to report `rpc_connections`.
    pub conn_tracker: Arc<ConnTracker>,
    /// What `shard_fetch` reads: the node's handle (`shard_view::ShardViewFacts`).
    pub shard_view: Arc<dyn ShardViewFacts>,
    /// What `option_set` and `option_show` read and write
    /// (`options::OptionsFacts`, RT-O26); the composition root supplies it.
    pub options: Arc<dyn OptionsFacts>,
    /// The node's handles (N1): every route reads through them, the p2p
    /// facts included.
    pub handles: Handles,
    /// The daemon's Tor supervisor, as `daemon_status` asks it. Not a node
    /// handle: the node does not run the supervisor. [`TorAbsent`](crate::tor_facts::TorAbsent)
    /// when none was composed.
    pub tor: crate::tor_facts::TorHandle,
    /// One hash budget for every bounded caller (§6.3).
    pub hash_budget: Arc<HashBudget>,
    /// Bounded `chain_coinbase_sum` reads, one at a time. Cold reads wait
    /// on disk; the permit is taken before the blocking-pool task.
    pub coinbase_reads: Arc<Semaphore>,
    /// The RPC channel's state: its key, the enrolled set and the live
    /// sessions (`crate::channel`). `None` serves the enrollment methods as
    /// not ready.
    pub channel: Option<Arc<crate::channel::Channel>>,
    /// The lanes the calls that wait on another owner run on, never the
    /// runtime's one blocking thread ([`crate::lane`]). One set per
    /// server, shared by every listener.
    pub lanes: crate::lane::Lanes,
}

pub struct ServerConfig {
    pub body_limit: usize,
    /// Allow-list from `--rpc-access-control-origins`. Empty = CORS default-deny.
    pub cors_origins: Vec<String>,
    /// Concurrent-connection caps enforced by the [`LimitedListener`].
    pub conn_limits: ConnLimits,
    /// The options handle (RT-O26); the default serves no options.
    pub options: Arc<dyn OptionsFacts>,
    /// The node's handles. The default is absent: every call is not ready.
    pub handles: Handles,
    /// The daemon's Tor supervisor. The default answers not ready.
    pub tor: crate::tor_facts::TorHandle,
    /// The node's armed-lever switch (`dev-rpc`, `RPC_CHANNEL.md` §6.1): the
    /// owner's leg serves the armed test levers only while it is on.
    pub armed: bool,
    /// The RPC channel's state, opened under the data directory's lock.
    pub channel: Option<Arc<crate::channel::Channel>>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            body_limit: DEFAULT_BODY_LIMIT,
            cors_origins: Vec::new(),
            conn_limits: ConnLimits::default(),
            options: Arc::new(OptionsAbsent),
            handles: Handles::absent(),
            tor: Arc::new(crate::tor_facts::TorAbsent),
            armed: false,
            channel: None,
        }
    }
}

fn cors_layer(origins: &[String]) -> CorsLayer {
    // Default-deny: empty allow-list means no ACAO reflection (CorsLayer::new()).
    // When origins are configured, honor them exactly — never `*`.
    if origins.is_empty() {
        return CorsLayer::new();
    }
    let mut allowed: Vec<HeaderValue> = Vec::with_capacity(origins.len());
    for o in origins {
        match HeaderValue::from_str(o) {
            Ok(v) => allowed.push(v),
            // Don't drop a malformed origin silently — a typo/stray space that
            // fails header parsing would otherwise vanish with no diagnostic.
            Err(_) => tracing::warn!(
                origin = %o,
                "ignoring invalid --rpc-access-control-origins entry (not a valid HTTP header value)"
            ),
        }
    }
    if allowed.is_empty() {
        // Every configured origin failed to parse: CORS collapses to deny-all,
        // which looks identical to default-deny. Warn so the operator can tell
        // a broken allow-list from an unset one.
        tracing::warn!(
            "all configured --rpc-access-control-origins were invalid; CORS is \
             default-deny (all cross-origin requests rejected)"
        );
    }
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed))
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers(tower_http::cors::Any)
}

// ---------------------------------------------------------------------------
// The one route (RW-Q1, RW-Q2)
//
// Every method is JSON-RPC on `/json_rpc`, dispatched by the method table
// (`handlers::rpc`), where a table row with no handler does not compile. A
// path that is not `/json_rpc` is not a method: it is the shared 404 body.
// `assemble` takes the handler as a parameter so a test can route the real
// shape without an `AppState`.
// ---------------------------------------------------------------------------

/// The routed-but-unlayered router: `/json_rpc` and the 404 fallback.
fn assemble<S>(json_rpc: MethodRouter<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(shekyl_rpc_types::endpoint::JSON_RPC_PATH, json_rpc)
        // A path no row serves gets the shared answer, which names
        // `/json_rpc`, instead of an empty 404 (the wallet RPC mounts the same).
        .fallback(unrouted)
}

/// The answer to a path no route serves: HTTP 404 with the shared
/// JSON-RPC error body (`shekyl_rpc_types::endpoint`).
async fn unrouted(uri: axum::http::Uri) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(shekyl_rpc_types::endpoint::unrouted_path(uri.path())),
    )
}

/// Build the Axum router for one listener. `cors_origins` empty ⇒
/// default-deny CORS.
///
/// The route comes only from [`assemble`], its handler from [`rpc::handle`].
/// Every request is stamped with `authority`, which every gate reads
/// (`crate::authority`, RT-O32).
pub fn build_router(state: Arc<AppState>, cors_origins: &[String], authority: Authority) -> Router {
    gate(assemble(post(rpc::handle)), authority)
        .layer(RequestBodyLimitLayer::new(DEFAULT_BODY_LIMIT))
        .layer(cors_layer(cors_origins))
        .with_state(state)
}

/// The view listener's router: [`build_router`] at
/// [`Authority::VIEW_LISTENER`], behind the browser boundary.
///
/// The view listener is plaintext HTTP on loopback with no credential, so
/// a web page could make a browser post to it. The boundary
/// (`shekyl_rpc_types::endpoint::browser_boundary`) refuses a body-carrying
/// request that is not `application/json` (415) and one addressed by a
/// name other than an IP literal or `localhost` (421), outermost, before
/// CORS, the body limit or the handler. The owner's socket and the channel
/// are not reachable from a browser and carry no boundary.
pub fn view_router(state: Arc<AppState>, cors_origins: &[String]) -> Router {
    behind_the_browser_boundary(build_router(state, cors_origins, Authority::VIEW_LISTENER))
}

/// `router` behind the browser boundary, judged with
/// [`HostRule::Unrebindable`](shekyl_rpc_types::endpoint::HostRule): no
/// listener it guards has a credential.
fn behind_the_browser_boundary(router: Router) -> Router {
    router.layer(axum::middleware::from_fn(
        |request: axum::extract::Request, next: axum::middleware::Next| async move {
            use axum::response::IntoResponse as _;
            use shekyl_rpc_types::endpoint::{browser_boundary, HostRule};
            // Taken before the await: the request moves into `next.run`.
            let verdict =
                browser_boundary(request.method(), request.headers(), HostRule::Unrebindable);
            match verdict {
                Ok(()) => next.run(request).await,
                Err(refusal) => (refusal.status(), Json(refusal.body())).into_response(),
            }
        },
    ))
}

/// The channel listener's router: the same routes and layers, not stamped.
/// Each channel connection stamps its own authority and caller
/// (`crate::channel::listener`).
pub(crate) fn channel_router(state: Arc<AppState>, cors_origins: &[String]) -> Router {
    assemble(post(rpc::handle))
        .layer(RequestBodyLimitLayer::new(DEFAULT_BODY_LIMIT))
        .layer(cors_layer(cors_origins))
        .with_state(state)
}

/// `router` with the request layer that stamps `authority` and admits each
/// path. One function, so the gate tests apply exactly what ships.
fn gate<S>(router: Router<S>, authority: Authority) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(axum::middleware::from_fn(move |request, next| {
        crate::authority::stamp(authority, request, next)
    }))
}

/// Serves the RPC section's listeners on one node: `view` at the view
/// listener's authority (`crate::authority::Authority::VIEW_LISTENER`), the
/// owner's leg and the channel, with one submit engine and ONE connection
/// tracker between them: the cap is per daemon, as the section says, and
/// `daemon_status` must count every socket. A tracker per listener made a cap of
/// N admit 2N — the same mistake `submit/gate.rs` records for the F39
/// verification cap ("one cap per daemon, not per listener"), re-made here
/// once already. An empty set serves nothing; every set empty is a daemon
/// with no RPC, which returns once the stop arrives. The plaintext admin
/// listener is deleted (RT-W12 step 3).
///
/// `owner` is the owner's socket (`RPC_CHANNEL.md` RT-15, §7.1), served at
/// the owner's authority ([`Authority::owner`]) through the same tracker.
pub async fn serve_listeners(
    config: ServerConfig,
    listeners: Listeners,
    shutdown: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Listeners {
        view,
        owner,
        channel_listen,
        console,
    } = listeners;
    let conn_tracker = ConnTracker::new(config.conn_limits);
    let hash_budget = Arc::new(HashBudget::new(Instant::now()));
    let coinbase_reads = Arc::new(Semaphore::new(1));
    let lanes = crate::lane::Lanes::start()?;
    let state_for = || {
        Arc::new(AppState {
            conn_tracker: conn_tracker.clone(),
            shard_view: Arc::clone(&config.handles.shard_view),
            options: config.options.clone(),
            handles: config.handles.clone(),
            tor: Arc::clone(&config.tor),
            hash_budget: Arc::clone(&hash_budget),
            coinbase_reads: Arc::clone(&coinbase_reads),
            channel: config.channel.clone(),
            lanes: lanes.clone(),
        })
    };
    // Surface the CORS posture at startup. Default-deny is intentional (a
    // browser cannot reach an unconfigured daemon cross-origin), but it changed
    // from the old permissive reflection, so make it observable rather than a
    // silent "my web UI stopped working after upgrade".
    if config.cors_origins.is_empty() {
        info!(
            "RPC CORS: default-deny (no rpc-cors-origin set; browser clients \
             cannot make cross-origin requests to this daemon)"
        );
    } else {
        info!(
            "RPC CORS: allow-list of {} configured origin(s)",
            config.cors_origins.len()
        );
    }
    // The armed test levers' switch, logged at every start whichever way it
    // is set (`RPC_CHANNEL.md` §6.1): only `dev-rpc` enables them, and the
    // operator reads which it is.
    if config.armed {
        tracing::warn!(
            "RPC armed test levers: ON (dev-rpc): dev_block_generate and \
             dev_chain_pop are served to the host's administrator"
        );
    } else {
        info!("RPC armed test levers: off (dev-rpc not set)");
    }
    if config.conn_limits != ConnLimits::default() {
        info!(
            "RPC connection cap: {} (0 = unlimited)",
            config.conn_limits.max_total()
        );
    }

    let owner = owner.map(|listener| {
        // Outside the authority stamp, so it runs first: the owner's leg
        // carries [`OwnerLeg`], and no other listener does.
        let router = build_router(
            state_for(),
            &config.cors_origins,
            Authority::owner(config.armed),
        )
        .layer(axum::middleware::from_fn(
            |mut request: axum::extract::Request, next: axum::middleware::Next| async move {
                request.extensions_mut().insert(crate::authority::OwnerLeg);
                next.run(request).await
            },
        ));
        (router, listener)
    });
    let listens = !channel_listen.is_empty() || console.is_some();
    let channel = match (&config.channel, listens) {
        (Some(channel), true) => Some(ChannelServed {
            router: channel_router(state_for(), &config.cors_origins),
            channel: Arc::clone(channel),
            network: channel_listen,
            console,
        }),
        (None, true) => {
            return Err("the RPC channel's listeners were bound with no channel state".into());
        }
        (_, false) => None,
    };
    serve_bound(
        (view_router(state_for(), &config.cors_origins), view),
        owner,
        channel,
        conn_tracker,
        shutdown,
    )
    .await
}

/// Every listener a start bound, as [`serve_listeners`] takes them.
pub struct Listeners {
    /// The plaintext view listener's sockets.
    pub view: Vec<BoundListener>,
    /// The owner's socket or pipe (RT-15).
    pub owner: Option<crate::owner::ServedListener>,
    /// The channel's `rpc-listen` sockets.
    pub channel_listen: Vec<crate::bind::BoundChannelListener>,
    /// A service's console leg (RT-O37).
    pub console: Option<crate::channel::console_leg::ConsoleListener>,
}

/// The channel's listeners as [`serve_bound`] serves them: the one router,
/// the channel's state, the `rpc-listen` sockets and a service's console
/// leg.
pub(crate) struct ChannelServed {
    pub(crate) router: Router,
    pub(crate) channel: Arc<crate::channel::Channel>,
    pub(crate) network: Vec<crate::bind::BoundChannelListener>,
    pub(crate) console: Option<crate::channel::console_leg::ConsoleListener>,
}

/// The lifecycle half of [`serve_listeners`], independent of the core so it
/// can be tested as one: one HTTP/1 serve per bound socket, every
/// accepted connection admitted through the shared tracker, and every acceptor
/// stopped by the same level-triggered signal — including one that has not
/// been polled when the signal arrives, which is the ordering that used to
/// hang `shekyl_daemon_rpc_stop`. An acceptor that fails must not leave the
/// others serving a half-server until the operator's stop: the first
/// failure raises an internal stop the healthy acceptors drain on, and is
/// returned once every acceptor has finished
/// ([`first_error_stops_the_rest`]).
pub(crate) async fn serve_bound(
    view: (Router, Vec<BoundListener>),
    owner: Option<(Router, crate::owner::ServedListener)>,
    channel: Option<ChannelServed>,
    conn_tracker: Arc<ConnTracker>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (fail_tx, fail_rx) = watch::channel(false);
    let mut serves = tokio::task::JoinSet::new();
    // Either signal is a stop, and either outcome of each is too (the value
    // turned true, or its sender is gone). `wait_for` is level-triggered: a
    // send that happened before this future was first polled is still
    // observed.
    let stop_on = |mut stop: watch::Receiver<bool>, mut fail: watch::Receiver<bool>| async move {
        tokio::select! {
            _signal = stop.wait_for(|&stop| stop) => {}
            _signal = fail.wait_for(|&fail| fail) => {}
        }
    };
    if let Some((app, listener)) = owner {
        // The owner's reserve (RT-O37): a full shared pool does not lock
        // the owner out of its own node.
        serves.spawn(crate::listener_http::serve_plaintext(
            LimitedListener::reserved(listener, conn_tracker.clone(), Reserve::Owner),
            app,
            stop_on(shutdown.clone(), fail_rx.clone()),
        ));
    }
    if let Some(ChannelServed {
        router: app,
        channel,
        network,
        console,
    }) = channel
    {
        if let Some(console) = console {
            info!(target: "global", "shekyl-daemon-rpc listening on the console's leg");
            // The console's reserve (RT-O37): a full shared pool does not
            // lock the administrator out of revoking a key.
            serves.spawn(crate::channel::listener::serve(
                LimitedListener::reserved(console, conn_tracker.clone(), Reserve::Console),
                shekyl_rpc_channel_server::listener::Leg::Console(shekyl_rpc_channel_server::Keyed),
                Arc::clone(&channel),
                app.clone(),
                stop_on(shutdown.clone(), fail_rx.clone()),
            ));
        }
        for bound in network {
            info!(
                target: "global",
                "shekyl-daemon-rpc listening on {} (channel listener)",
                bound.local_addr()
            );
            let (_, listener) = bound.into_parts();
            serves.spawn(crate::channel::listener::serve(
                LimitedListener::new(listener, conn_tracker.clone()),
                shekyl_rpc_channel_server::listener::Leg::Network,
                Arc::clone(&channel),
                app.clone(),
                stop_on(shutdown.clone(), fail_rx.clone()),
            ));
        }
    }
    let (view_app, view) = view;
    for bound in view {
        // The operator's startup line, in the category the daemon shows at
        // default verbosity (`global=info`, where the C++ `MGINFO` this
        // replaced lived); this crate's own target is filtered to errors
        // there, and a bound socket must not need --log-level 1 to be seen.
        info!(
            target: "global",
            "shekyl-daemon-rpc listening on {} (view listener)",
            bound.local_addr()
        );
        let (_, listener) = bound.into_parts();
        // Every accepted connection is admitted through (and accounted in)
        // the one shared tracker.
        let listener = LimitedListener::new(listener, conn_tracker.clone());
        serves.spawn(crate::listener_http::serve_plaintext(
            listener,
            view_app.clone(),
            stop_on(shutdown.clone(), fail_rx.clone()),
        ));
    }
    first_error_stops_the_rest(&mut serves, &fail_tx).await
}

/// Drain a set of acceptors. The first failure — an error, or a task that
/// panicked or was aborted — raises `stop_rest`, so the healthy acceptors
/// drain and exit rather than serving a half-server forever; that failure
/// is returned once every acceptor has finished. No failure: `Ok` once every
/// acceptor has stopped on the operator's signal.
pub(crate) async fn first_error_stops_the_rest<E>(
    serves: &mut tokio::task::JoinSet<Result<(), E>>,
    stop_rest: &watch::Sender<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    let mut first_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
    while let Some(joined) = serves.join_next().await {
        let failure: Option<Box<dyn std::error::Error + Send + Sync>> = match joined {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(Box::new(e)),
            Err(join) => Some(Box::new(join)),
        };
        if let Some(e) = failure {
            if first_err.is_none() {
                stop_rest.send_replace(true);
                first_err = Some(e);
            }
        }
    }
    first_err.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http::{Request, StatusCode};
    use shekyl_rpc_types::endpoint::{unrouted_path, JSON_RPC_PATH};
    use tower::ServiceExt;

    /// Every path the 3.x daemon served as a route of its own, and the
    /// binary sync paths retired before it (RK-4x), written out here rather
    /// than derived: the 4.0 router serves `/json_rpc` alone (RW-Q1), and
    /// each of these is now the shared 404 that names it. Changing what the
    /// router serves must change this list in a diff a reviewer reads.
    const RETIRED_PATHS: &[&str] = &[
        "/get_height",
        "/getheight",
        "/get_transactions",
        "/gettransactions",
        "/is_key_image_spent",
        "/submit_transaction",
        "/get_transaction_pool",
        "/get_transaction_pool_hashes",
        "/get_transaction_pool_stats",
        "/get_info",
        "/getinfo",
        "/get_blocks_by_height.bin",
        "/getblocks_by_height.bin",
        "/get_o_indexes.bin",
        "/get_alt_blocks_hashes",
        "/get_stem_tallies",
        "/start_mining",
        "/stop_mining",
        "/mining_status",
        "/get_peer_list",
        "/stop_daemon",
        "/get_net_stats",
        "/pop_blocks",
        "/get_output_distribution.bin",
        "/get_blocks.bin",
        "/getblocks.bin",
        "/get_hashes.bin",
        "/gethashes.bin",
    ];

    /// A router with the real route, the real fallback and the real gate:
    /// [`build_router`]'s own [`assemble`] and [`gate`] calls, with only the
    /// `/json_rpc` handler swapped for one that answers `ok`, because the
    /// real one needs an `AppState`. What the handler admits is
    /// `handlers::rpc`'s tests' subject.
    fn probe_router(authority: Authority) -> Router {
        gate(assemble(post(|| async { "ok" })), authority)
    }

    /// The status and body a request for `path` gets.
    async fn probe(authority: Authority, method: &str, path: &str) -> (StatusCode, Vec<u8>) {
        let response = probe_router(authority)
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    /// The router serves `/json_rpc` on both listeners and nothing else:
    /// every other path, the anonymity-graph readout and the armed levers
    /// among them, is the shared 404 on both, whichever HTTP method asks.
    /// Gating is on the method row, so what the view listener may call is
    /// asserted at dispatch (`handlers::rpc` tests). Red check run:
    /// routing `/get_info` beside `/json_rpc` in [`assemble`] turns this
    /// red.
    #[tokio::test]
    async fn only_json_rpc_is_routed() {
        for authority in [
            Authority::owner(true),
            Authority::owner(false),
            Authority::VIEW_LISTENER,
        ] {
            assert_eq!(
                probe(authority, "POST", JSON_RPC_PATH).await,
                (StatusCode::OK, b"ok".to_vec()),
                "control: the one route is served"
            );
            for path in RETIRED_PATHS {
                for method in ["GET", "POST"] {
                    let (status, body) = probe(authority, method, path).await;
                    assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
                    let value: serde_json::Value =
                        serde_json::from_slice(&body).expect("the shared JSON body");
                    assert_eq!(value, unrouted_path(path), "{method} {path}");
                }
            }
        }
    }

    /// A path no row serves is told where JSON-RPC is: HTTP 404 with the
    /// shared body, never an empty one. Both listeners, both methods, and a
    /// path the wallet RPC used to serve (`/`) among them.
    #[tokio::test]
    async fn an_unrouted_path_is_told_where_json_rpc_is() {
        for authority in [Authority::owner(false), Authority::VIEW_LISTENER] {
            for (method, path) in [
                ("POST", "/"),
                ("GET", "/no_such_endpoint"),
                ("POST", "/json_rpc/"),
            ] {
                let (status, body) = probe(authority, method, path).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
                let value: serde_json::Value =
                    serde_json::from_slice(&body).expect("a JSON body, not an empty 404");
                assert_eq!(value, unrouted_path(path), "{method} {path}");
            }
        }
    }

    /// A preflight to the one route from an origin nobody configured gets
    /// no allow-origin header.
    #[tokio::test]
    async fn cors_default_deny_omits_allow_origin() {
        // Exercise `cors_layer` without an `AppState`.
        let app = assemble(post(|| async { "ok" })).layer(cors_layer(&[]));
        let res = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri(JSON_RPC_PATH)
                    .header("Origin", "https://evil.example")
                    .header("Access-Control-Request-Method", "POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(res.headers().get("access-control-allow-origin").is_none());
    }

    #[tokio::test]
    async fn cors_allow_list_honors_configured_origin() {
        let origins = vec!["https://wallet.example".to_string()];
        let app = assemble(post(|| async { "ok" })).layer(cors_layer(&origins));
        let res = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri(JSON_RPC_PATH)
                    .header("Origin", "https://wallet.example")
                    .header("Access-Control-Request-Method", "POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://wallet.example")
        );
    }

    /// One `version` call through `router`, sent with `content_type` and
    /// addressed to `host`: the status and the JSON body.
    async fn version_through(
        router: Router,
        content_type: &str,
        host: &str,
    ) -> (StatusCode, serde_json::Value) {
        let response = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(JSON_RPC_PATH)
                    .header("content-type", content_type)
                    .header("host", host)
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"version"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).expect("a JSON body"))
    }

    /// **The view listener keeps the browser boundary** (Rick, 2026-12-06):
    /// it is plaintext on loopback with no credential, so a web page could
    /// make a browser post to it. A `text/plain` POST, which a page can send
    /// cross-origin without a preflight, is 415 with the boundary's body,
    /// and the handler, which would answer it, never runs. A request
    /// addressed by a name DNS could re-point is 421. The IP literals and
    /// `localhost` are served. The owner's socket, which no browser can
    /// reach, carries no boundary. Red edit: build the view listener's
    /// router without `behind_the_browser_boundary` in [`view_router`].
    #[tokio::test]
    async fn the_view_listener_keeps_the_browser_boundary() {
        use shekyl_rpc_types::endpoint::BrowserRefusal;
        let state = crate::handlers::rpc::tests::state();
        let view = || view_router(Arc::clone(&state), &[]);
        let refusals = [
            BrowserRefusal::MediaType.body(),
            BrowserRefusal::Host.body(),
        ];

        let (status, body) = version_through(view(), "text/plain", "127.0.0.1:11029").await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(body, BrowserRefusal::MediaType.body());

        let (status, body) =
            version_through(view(), "application/json", "evil.example:11029").await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(body, BrowserRefusal::Host.body());

        for host in ["127.0.0.1:11029", "[::1]:11029", "localhost:11029"] {
            let (status, body) = version_through(view(), "application/json", host).await;
            assert_eq!(status, StatusCode::OK, "{host}: {body}");
            assert!(body.get("id").is_some_and(|id| id == 1), "{host}: {body}");
            assert!(!refusals.contains(&body), "{host}: {body}");
        }

        let owner = build_router(Arc::clone(&state), &[], Authority::owner(false));
        let (status, body) = version_through(owner, "text/plain", "evil.example").await;
        assert_eq!(status, StatusCode::OK, "the owner's socket: {body}");
    }

    /// Optional live-daemon smoke (Axum-only shekyld). Not run in CI by default.
    #[tokio::test]
    #[ignore = "requires a running Axum-only shekyld; optional e2e smoke"]
    async fn e2e_axum_only_daemon_status_smoke() {
        // Operators: point a client at a local shekyld RPC and call
        // `daemon_status` and `tx_list` on /json_rpc. In-lane coverage is the
        // oneshot/CORS tests above and the dispatch tests in `handlers::rpc`.
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::{first_error_stops_the_rest, serve_bound};
    use crate::bind::bind_listener;
    use crate::conn_limit::{ConnLimits, ConnTracker};
    use std::time::Duration;

    async fn two_loopback_listeners() -> Vec<crate::bind::BoundListener> {
        let mut out = Vec::new();
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            out.push(
                bind_listener(addr.parse().unwrap())
                    .await
                    .unwrap_or_else(|e| panic!("{addr} must bind: {e}")),
            );
        }
        out
    }

    fn router() -> axum::Router {
        axum::Router::new().route("/", axum::routing::get(|| async { "ok" }))
    }

    /// One request over a bound socket; the status line's code.
    #[cfg(unix)]
    async fn status_of(addr: std::net::SocketAddr, path: &str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        reply
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status line")
    }

    /// The owner's socket is served beside the view listener, at the
    /// authority it is given and with its own router, through the one
    /// connection tracker, and stops on the same signal: a path only the
    /// owner's router carries is absent on the view socket. The connection
    /// is counted while it is open and leaves the count once it has
    /// answered its one request. Red edit: drop the owner arm in
    /// `serve_bound` and the dial finds nothing listening.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_owners_socket_is_served_at_its_authority_through_the_one_tracker() {
        use super::gate;
        use crate::authority::Authority;
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("owner.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        // Into the runtime as the start puts it, before the serve.
        let listener = crate::owner::serve_ready(listener).unwrap();
        // The handler reports the authority the gate stamped.
        let owner_app = gate(
            axum::Router::new()
                .route(
                    "/",
                    axum::routing::get(
                        |axum::Extension(a): axum::Extension<Authority>| async move {
                            format!("host={} armed={}", a.host(), a.armed_switch())
                        },
                    ),
                )
                .route("/owner_only", axum::routing::get(|| async { "secret" })),
            Authority::owner(true),
        );
        let view = two_loopback_listeners().await;
        let view_addr = view[0].local_addr();
        let tracker = ConnTracker::new(ConnLimits::default());
        let (tx, rx) = tokio::sync::watch::channel(false);
        let serving = tokio::spawn(serve_bound(
            (router(), view),
            Some((owner_app, listener)),
            None,
            tracker.clone(),
            rx,
        ));
        let counted_at = |want: u64| {
            let tracker = tracker.clone();
            async move {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while tracker.active_total() != want {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .is_ok()
            }
        };
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        assert!(counted_at(1).await, "the owner's connection is counted");
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        // One request per connection: the reply, then the end.
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        let reply = String::from_utf8_lossy(&reply).into_owned();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(reply.ends_with("host=true armed=true"), "{reply}");
        assert!(
            reply.to_ascii_lowercase().contains("connection: close"),
            "the answer says the connection closes: {reply}"
        );
        assert!(
            counted_at(0).await,
            "the owner's connection leaves the count once it has answered"
        );
        drop(stream);
        assert_eq!(status_of(view_addr, "/").await, 200);
        assert_eq!(status_of(view_addr, "/owner_only").await, 404);
        tx.send_replace(true);
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("stops")
            .expect("joins")
            .expect("a clean stop is Ok");
    }

    /// The stop is level-triggered: a waiter that did not exist when the
    /// stop was sent still stops — the ordering that once hung
    /// `shekyl_daemon_rpc_stop`, when a `Notify` stored no permit for a
    /// waiter registered after the signal. Modelled exactly: the acceptors'
    /// receiver is subscribed *after* the send. The edit that turns this red
    /// is waiting with `changed()` (edge-triggered, waits for a *next*
    /// change) instead of `wait_for` (level-triggered, reads the value that
    /// is already there): the late receiver never sees an edge and the
    /// timeout fires.
    #[tokio::test]
    async fn a_stop_sent_before_the_acceptors_poll_still_stops_them() {
        let listeners = two_loopback_listeners().await;
        let (tx, _rx0) = tokio::sync::watch::channel(false);
        tx.send_replace(true);
        let rx = tx.subscribe();
        tokio::time::timeout(
            Duration::from_secs(5),
            serve_bound(
                (router(), listeners),
                None,
                None,
                ConnTracker::new(ConnLimits::default()),
                rx,
            ),
        )
        .await
        .expect("every acceptor must stop on a signal that preceded it")
        .expect("a clean stop is Ok");
    }

    /// One acceptor failing must not leave the rest serving a half-server:
    /// the first failure raises the internal stop, the waiting acceptor
    /// exits on it, and the failure is returned once both have finished.
    /// The edit that turns this red is not raising `stop_rest` on the first
    /// failure — the healthy task then waits forever and the bound fires.
    #[tokio::test]
    async fn a_failing_acceptor_stops_the_rest_and_is_reported() {
        let (fail_tx, fail_rx) = tokio::sync::watch::channel(false);
        let mut set: tokio::task::JoinSet<Result<(), std::io::Error>> = tokio::task::JoinSet::new();
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Err(std::io::Error::other("acceptor died"))
        });
        let mut waits = fail_rx.clone();
        set.spawn(async move {
            // The healthy acceptor: ends only when told to.
            let _signal = waits.wait_for(|&stop| stop).await;
            Ok(())
        });
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            first_error_stops_the_rest(&mut set, &fail_tx),
        )
        .await
        .expect("the healthy acceptor must be stopped by the failure")
        .expect_err("the first failure is reported");
        assert!(err.to_string().contains("acceptor died"), "{err}");
        assert!(*fail_rx.borrow(), "the internal stop was raised");
    }

    /// The ordinary order, and the other stop: a signal after the acceptors
    /// are running stops both, and so does dropping the sender.
    #[tokio::test]
    async fn a_stop_sent_later_and_a_dropped_sender_both_stop_every_acceptor() {
        for drop_instead in [false, true] {
            let listeners = two_loopback_listeners().await;
            let (tx, rx) = tokio::sync::watch::channel(false);
            let serving = tokio::spawn(serve_bound(
                (router(), listeners),
                None,
                None,
                ConnTracker::new(ConnLimits::default()),
                rx,
            ));
            tokio::time::sleep(Duration::from_millis(50)).await;
            if drop_instead {
                drop(tx);
            } else {
                tx.send_replace(true);
            }
            tokio::time::timeout(Duration::from_secs(5), serving)
                .await
                .expect("every acceptor must stop")
                .expect("the serve task must not panic")
                .expect("a clean stop is Ok");
        }
    }
}
