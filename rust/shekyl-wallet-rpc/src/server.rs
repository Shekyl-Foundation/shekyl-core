// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Axum JSON-RPC server: `POST /` over TCP, a Unix domain socket, or on
//! Windows an owner-only named pipe: the in-process host's, or this
//! account's pipe for the network (`rpc-pipe`), named in a record its
//! clients read.
//!
//! Also exposes [`spawn_in_process`] so Shape B (`shekyl-cli`) can host an
//! in-process server without shelling out (`WALLET_REWRITE_PLAN.md` Phase 3).
//!
//! The platform seam is [`BoundListener`]: **one** `cfg` split, at listener
//! construction, shared by [`ArmedServer::serve`] and [`spawn_in_process_with`] so the
//! two cannot drift (`WINDOWS_WALLET_SUPPORT.md` §8.1). Everything
//! Windows-specific below it lives in `shekyl-win-sec`, the crate built to
//! hold the `unsafe` this one denies (WP-D2).

use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::Network;
use shekyl_options::{Code, Diagnostic, Source};
use shekyl_process::stop::{FirstStop, Inherited, Stops};
use shekyl_rpc_transport::listen::{classify_listen, ListenClass, WILDCARD_REASON};
use shekyl_rpc_transport::network_posture::DaemonDisclosures;
use shekyl_rpc_types::endpoint::{unrouted_path, JSON_RPC_PATH};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

use crate::auth::{require_basic_auth, AuthConfig};
use crate::handlers;
use crate::tenant::{DaemonTarget, TenantState};
use crate::types::{JsonRpcRequest, JsonRpcResponse};

#[cfg(unix)]
#[path = "private_socket.rs"]
mod private_socket;

#[cfg(unix)]
pub use private_socket::{DIR_PREFIX, LOCK_FILE, SOCKET_FILE};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

/// Max JSON-RPC body size: a DoS bound. Defined beside the engine's proof
/// caps, which are derived from it so the largest proof's check request
/// fits (`shekyl_engine_core::wallet_rpc_limits`).
pub const DEFAULT_BODY_LIMIT: usize = shekyl_engine_core::wallet_rpc_limits::WALLET_RPC_BODY_LIMIT;

/// Where the server listens.
#[derive(Debug, Clone)]
pub enum ListenAddr {
    /// TCP bind address (e.g. `127.0.0.1:29500`).
    Tcp(SocketAddr),
    /// Unix domain socket path (recommended default for local clients).
    #[cfg(unix)]
    Uds(PathBuf),
    /// The in-process host's named pipe (Windows).
    ///
    /// Not a form of any option, and [`SelfHostedPipe`] has no public
    /// constructor, so no option and no embedder can stand up a pipe server
    /// by a name of its own.
    #[cfg(windows)]
    SelfHostedPipe(SelfHostedPipe),
    /// This account's pipe for the network (`rpc-pipe`, Windows): a pipe
    /// with a random name on each start, named in a record by the network
    /// (`WINDOWS_WALLET_SUPPORT.md` §8.1, `STAKING_WALLET_RESTART.md` §2.3).
    /// [`AccountPipe`] is made from an account's home and a network alone,
    /// so no caller names a pipe or a record path of its own.
    #[cfg(windows)]
    AccountPipe(AccountPipe),
}

/// Where `rpc-pipe`'s record goes: the account's rendezvous directory and
/// the record's path in it, by the network
/// (`shekyl_rpc_rendezvous::wallet_record_path`, the path a client reads).
#[cfg(windows)]
#[derive(Clone, Debug)]
pub struct AccountPipe {
    record: PathBuf,
    dir: PathBuf,
    data_home: PathBuf,
}

#[cfg(windows)]
impl AccountPipe {
    /// This account's pipe for `network`, for the account whose home (its
    /// local application data folder) is `home`: the data home in it, the
    /// rendezvous directory in that, and the network's record there.
    #[must_use]
    pub fn in_home(home: &std::path::Path, network: Network) -> Self {
        let dir = shekyl_rpc_rendezvous::account_dir(home);
        Self {
            record: shekyl_rpc_rendezvous::wallet_record_path(&dir, &network.network_id()),
            dir,
            data_home: shekyl_os_account::per_account_root_in(home),
        }
    }

    /// The record's path.
    #[must_use]
    pub fn record(&self) -> &std::path::Path {
        &self.record
    }

    /// The rendezvous directory the record is in.
    #[must_use]
    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }
}

/// The self-hosted pipe's name, constructible only by [`spawn_in_process`].
#[cfg(windows)]
#[derive(Clone)]
pub struct SelfHostedPipe {
    name: String,
}

/// Redacted: the name embeds the user's SID (WP-D1), and a SID is an account
/// identifier that should not reach logs by accident — the same discipline
/// `shekyl_win_sec::SidString` applies to itself.
#[cfg(windows)]
impl std::fmt::Debug for SelfHostedPipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SelfHostedPipe(<redacted>)")
    }
}

/// The option naming the Tor binary a serving wallet runs, on both wallet
/// binaries (`INPUT_GRAMMAR.md` §12.1, §12.4). Unset is discovery; a path
/// that is relative or names no file refuses the start
/// ([`shekyl_engine_core::TorFile`]).
pub const TOR_FILE_OPTION: &str = "tor-file";

/// The resolved `tor-file` option a host passes in ([`ServerConfig::serving`],
/// [`spawn_in_process`]), its refusal, and the serving options it is one of,
/// re-exported so a host reaches them through this crate.
pub use shekyl_engine_core::{ServeSocketPlace, ServingOptions, TorFile, TorFileRefused};

/// Server configuration.
#[derive(Clone)]
pub struct ServerConfig {
    /// Bind address (TCP, UDS, or the in-process pipe).
    pub listen: ListenAddr,
    /// Directory for wallet files.
    pub wallet_dir: PathBuf,
    /// Network every create/open binds to.
    pub network: Network,
    /// The daemon every wallet connects to: "this computer" with no
    /// `daemon-endpoint`, otherwise that endpoint and its `daemon-socks`.
    pub daemon: DaemonTarget,
    /// HTTP basic auth (disabled for UDS-by-default deployments).
    pub auth: AuthConfig,
    /// Argon2id cost for `create_wallet` / password rotation.
    /// Production uses [`KdfParams::default`]; tests may clamp.
    pub kdf: KdfParams,
    /// The serving host's options, resolved: the Tor binary a serving
    /// wallet runs (`tor-file`), and the directory its serving socket goes
    /// in, which is this server's own socket's directory when the operator
    /// named one (`rpc-socket-file`), and otherwise the account's session
    /// directory (`SERVE_TARGET_SOCKET.md` §4.3). Machine-scoped, so options
    /// of the process, never stored with a wallet.
    pub serving: ServingOptions,
}

/// Manual (not derived): the daemon address may carry digest credentials in
/// its authority, and [`DaemonTarget`]'s `Debug` renders it redacted
/// (`AuthConfig` redacts its own password; the remaining fields are inert).
impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("listen", &self.listen)
            .field("wallet_dir", &self.wallet_dir)
            .field("network", &self.network)
            .field("daemon", &self.daemon)
            .field("auth", &self.auth)
            .field("kdf", &self.kdf)
            .field("serving", &self.serving)
            .finish()
    }
}

/// Shared application state.
pub struct AppState {
    /// Tenant / wallet-dir state.
    pub tenants: tokio::sync::Mutex<TenantState>,
    /// Auth config: the one owned copy — [`AppState::new`] takes the
    /// `ServerConfig` by value and moves the credential out, so the config's
    /// copy does not outlive construction — shared by refcount with the
    /// middlewares that read it.
    pub auth: Arc<AuthConfig>,
    /// Argon2id cost for create / rotate.
    pub kdf: KdfParams,
    /// Signalled to request graceful shutdown.
    pub shutdown: Arc<Notify>,
    /// Notified once the server has stopped and closed the open wallet
    /// ([`serve_then_close`]); a stop-signal watcher that must end the
    /// process waits for it.
    pub closed: Arc<Notify>,
}

// `AppState` fields are public so integration tests can construct a
// state without going through `ServerConfig` bind.

impl AppState {
    /// Consumes the config: the credential moves in, and nothing else holds
    /// it afterwards. Callers bind the listener before calling this — the
    /// one thing that needs the config after validation.
    fn new(config: ServerConfig) -> Arc<Self> {
        Arc::new(Self {
            tenants: tokio::sync::Mutex::new(TenantState::new(
                config.wallet_dir,
                config.network,
                config.daemon,
                config.serving,
            )),
            auth: Arc::new(config.auth),
            kdf: config.kdf,
            shutdown: Arc::new(Notify::new()),
            closed: Arc::new(Notify::new()),
        })
    }
}

/// Axum middleware: the browser boundary
/// (`shekyl_rpc_types::endpoint::browser_boundary`), before the credential
/// check, the body limit, or the body. The `Host` is judged only where
/// authentication is disabled, the loopback exception, where the boundary
/// is the only gate; on an authenticated leg the credential is the gate,
/// and an operator's `wallet.lan:29500` keeps working.
async fn browser_boundary(
    axum::extract::State(auth): axum::extract::State<Arc<AuthConfig>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    use shekyl_rpc_types::endpoint::HostRule;
    let hosts = match &*auth {
        AuthConfig::Disabled => HostRule::Unrebindable,
        AuthConfig::Basic(_) => HostRule::Any,
    };
    // The verdict is taken before the await: a borrow of the request kept
    // alive across `next.run` would make this future `!Send` (`Body` is not
    // `Sync`), and axum's middleware requires `Send`.
    let verdict =
        shekyl_rpc_types::endpoint::browser_boundary(request.method(), request.headers(), hosts);
    match verdict {
        Ok(()) => next.run(request).await,
        Err(refusal) => (refusal.status(), Json(refusal.body())).into_response(),
    }
}

/// Build the axum router (shared by TCP, UDS, the pipe, and in-process tests).
///
/// Layer order, outermost first: CORS (default-deny, so every preflight
/// fails), the browser boundary (`application/json` only; an unrebindable
/// `Host` where auth is disabled), then authentication. The body limit is
/// axum's `DefaultBodyLimit`, enforced where the body is read (the handler's
/// `Bytes` extractor) rather than by a layer that rewraps the body type —
/// so it constrains no middleware order, and a declared oversize length is
/// judged only after every gate. A browser-driven request is refused by the
/// boundary before a credential is compared; a non-JSON request never
/// reaches the handler.
///
/// JSON-RPC is served at [`JSON_RPC_PATH`] only, the path the daemon uses;
/// there is no alias at `/` (rule 83). Any other path gets the shared
/// [`unrouted_path`] answer, behind the same layers: an unauthenticated
/// request is refused before it learns which path is served.
pub fn build_router(state: Arc<AppState>) -> Router {
    let auth = Arc::clone(&state.auth);
    Router::new()
        .route(JSON_RPC_PATH, post(json_rpc_handler))
        .fallback(unrouted)
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&auth),
            require_basic_auth,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(DEFAULT_BODY_LIMIT))
        .layer(axum::middleware::from_fn_with_state(auth, browser_boundary))
        // Default-deny CORS. This process will host spend operations; a
        // permissive ACAO on loopback TCP would let a malicious web page
        // read responses, and — with the JSON gate above — the preflight it
        // forces is what keeps the page from sending the request at all.
        // Reopen only for an explicit web-client deployment (rule 21).
        .layer(CorsLayer::new())
        .with_state(state)
}

/// The answer to a path no route serves: HTTP 404 with the shared
/// JSON-RPC error body, which names [`JSON_RPC_PATH`].
async fn unrouted(uri: axum::http::Uri) -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::NOT_FOUND, Json(unrouted_path(uri.path())))
}

async fn json_rpc_handler(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> (StatusCode, Json<JsonRpcResponse>) {
    // HTTP status is 200 for every JSON-RPC exchange (spec). Distinguish
    // invalid JSON syntax (-32700) from structurally invalid requests
    // (-32600) per JSON-RPC 2.0 §5 / OpenAPI WalletRpcErrorCode.
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (StatusCode::OK, Json(JsonRpcResponse::parse_error()));
        }
    };

    let req = match JsonRpcRequest::try_from_value(value) {
        Ok(req) => req,
        Err((id, err)) => {
            return (StatusCode::OK, Json(JsonRpcResponse::from_error(id, &err)));
        }
    };

    let id = req.id.clone();
    match handlers::dispatch(&state.tenants, &req.method, &req.params, state.kdf).await {
        Ok(result) => (StatusCode::OK, Json(JsonRpcResponse::success(id, result))),
        Err(err) => (StatusCode::OK, Json(JsonRpcResponse::from_error(id, &err))),
    }
}

/// The wallet RPC's socket at its path, and the socket its bind made
/// ([`shekyl_owner_socket::BoundSocket`]). It is removed only while the path
/// is still that socket, so a server that bound the same path after this
/// one's socket was removed keeps its own. Removed before the listener
/// closes: an open listener keeps the socket's inode, so no socket bound
/// at the path since can carry the same device and inode.
#[cfg(unix)]
struct UdsSocket {
    path: PathBuf,
    socket: shekyl_owner_socket::BoundSocket,
}

#[cfg(unix)]
impl UdsSocket {
    /// Remove the socket if it is still this bind's. A removal that leaves
    /// it behind is logged: nothing else would say so (rule 82). A socket
    /// gone, or replaced by another, is not this server's to remove.
    fn remove(&self) {
        if let shekyl_owner_socket::Removal::NotRemoved(e) = self.socket.remove() {
            tracing::warn!(
                path = %self.path.display(),
                error = %e,
                "the wallet RPC socket could not be removed"
            );
        }
    }
}

/// A [`UdsSocket`] removed when it drops, from the bind to the serve, so a
/// start refused in between still removes its socket. The listener is
/// declared after it ([`BoundListener::Uds`]), so it is still open then.
#[cfg(unix)]
struct UdsRemoval {
    socket: UdsSocket,
    on_drop: bool,
}

#[cfg(unix)]
impl UdsRemoval {
    /// This removal, no longer run on drop: the serve removes the socket
    /// itself, at the point it knows the listener is still open.
    fn disarmed(mut self) -> Self {
        self.on_drop = false;
        self
    }
}

#[cfg(unix)]
impl Drop for UdsRemoval {
    fn drop(&mut self) {
        if self.on_drop {
            self.socket.remove();
        }
    }
}

/// Refuse an unreadable node bundle at startup (offline check only — an
/// unreachable daemon stays fine for offline commands). Deferred to first
/// use, a bad bundle would surface on `open_wallet` as "daemon
/// unreachable": the wrong remedy pointer (rule 82 — the failure must name
/// the file, at the moment it can be fixed). The endpoint's and the
/// proxy's shapes are the grammar's, checked when the configuration loads.
fn validate_daemon_endpoint(config: &ServerConfig) -> Result<(), BoxErr> {
    match &config.daemon {
        DaemonTarget::Channel { network, node, .. } => {
            node.bundle(*network)?;
            Ok(())
        }
        // "This computer" has no address to check: its rendezvous is read
        // at each call.
        DaemonTarget::Owner(_) | DaemonTarget::ThisComputer { .. } => Ok(()),
    }
}

/// What `daemon-endpoint` discloses at startup: the network-path warning
/// and, for a daemon that is not loopback, the §1 operator statement
/// (`RPC_TRANSPORT_POSTURE.md`, RT-W7) — discouragement at the point of
/// configuration, which for this binary is the moment it starts. Pure; the
/// caller logs each statement. The channel's leg resolves hostnames at the
/// proxy, so the local-DNS-leak warning never applies here.
///
/// Runs after [`validate_daemon_endpoint`]: a node whose bundle is refused
/// is not one this server uses, so there is nothing to disclose about it.
/// Empty for "this computer", which is no network path.
fn daemon_disclosures(config: &ServerConfig) -> DaemonDisclosures {
    match &config.daemon {
        DaemonTarget::Channel { node, .. } => node.leg.disclosures("daemon-endpoint"),
        DaemonTarget::Owner(_) | DaemonTarget::ThisComputer { .. } => DaemonDisclosures::default(),
    }
}

/// The local alternative the listen refusals point at, per platform: a
/// socket file exists on Unix only, so the hint must not name it
/// elsewhere. One definition, defined on every target.
const LOCAL_ENDPOINT_HINT: &str = if cfg!(unix) {
    " (or rpc-socket-file)"
} else {
    " (or rpc-pipe)"
};

/// Enforce the local-only wallet listener policy during configuration load and at bind.
pub(crate) fn tcp_listen_posture(listen: &ListenAddr, source: Source) -> Result<(), Diagnostic> {
    let addr = match listen {
        ListenAddr::Tcp(addr) => addr,
        #[cfg(unix)]
        ListenAddr::Uds(_) => return Ok(()),
        #[cfg(windows)]
        ListenAddr::SelfHostedPipe(_) | ListenAddr::AccountPipe(_) => return Ok(()),
    };
    let rule = match classify_listen(*addr) {
        ListenClass::Loopback => return Ok(()),
        ListenClass::Wildcard => format!("a wildcard address. {WILDCARD_REASON}. Bind 127.0.0.1 or [::1]{LOCAL_ENDPOINT_HINT}."),
        ListenClass::Addressed => format!("wallet requests and credentials would cross the network in plaintext. Bind 127.0.0.1 or [::1]{LOCAL_ENDPOINT_HINT}. For remote access, forward the local listener over your own encrypted transport, such as SSH or WireGuard."),
    };
    Err(Diagnostic::new(Code::ValueRange, source)
        .option("rpc-listen")
        .param("value", addr.to_string())
        .param("rule", rule))
}

fn validate_listen(config: &ServerConfig) -> Result<(), BoxErr> {
    Ok(tcp_listen_posture(&config.listen, Source::Machine)?)
}

/// The program's name in the line its start says about its stops.
const PROGRAM: &str = "shekyl-wallet-rpc";

/// A checked configuration whose stops are armed, before anything that
/// needs a clean stop to be released exists: a stop from here on, the bind
/// included, is a clean stop that removes the socket.
pub struct ArmedServer {
    config: ServerConfig,
    stops: Stops,
    notice: Option<String>,
}

/// The checks a start makes before it binds, with nothing bound or created:
/// the daemon endpoint and the listen posture. `config-verify` runs exactly
/// these (`INPUT_GRAMMAR.md` IG-Q63).
///
/// # Errors
/// The configuration is refused.
pub fn check_server_config(config: &ServerConfig) -> Result<(), BoxErr> {
    validate_daemon_endpoint(config)?;
    validate_listen(config)
}

/// Check `config` and arm the stops: the first of the server's two start
/// steps, then [`ArmedServer::serve`].
///
/// The stops are `shekyl_process::stop`'s: `SIGTERM`, `SIGINT` and
/// `SIGHUP` on Unix, every console event on Windows. The first stops the
/// listener, lets in-flight requests finish, and closes the wallet through
/// the `close_wallet` choreography with the shutdown save; a second exits
/// at once with status 130 and no cleanup. An inherited ignore is kept,
/// and the line the start owes for it is [`ArmedServer::notice`], for the
/// binary to say on standard error (IG-14; Rick, 2026-11-20).
///
/// # Errors
/// The configuration is refused, or the stops could not be armed.
pub fn arm_server(config: ServerConfig) -> Result<ArmedServer, BoxErr> {
    let inherited = Inherited::at_start();
    check_server_config(&config)?;
    // The binary's own `daemon-endpoint`, said once at startup. The
    // in-process server (`spawn_in_process_with`) does not repeat it: its
    // host, shekyl-cli, discloses the same address on its own stderr first.
    for warning in daemon_disclosures(&config) {
        warn!("{warning}");
    }
    let notice = inherited.line(PROGRAM);
    let stops = Stops::arm(inherited)
        .map_err(|e| format!("the stop signals could not be registered: {e}"))?;
    Ok(ArmedServer {
        config,
        stops,
        notice,
    })
}

impl ArmedServer {
    /// The IG-14 line this start owes about its stops, naming the program:
    /// on Unix when `SIGINT` was ignored, on Windows on every start.
    #[must_use]
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// Bind, open the wallet `open` names, serve until the first stop, then
    /// close the open wallet.
    ///
    /// The open runs after the bind and before the first request
    /// (`crate::open_at_start`): a listener that cannot be bound opens no
    /// wallet, and a refused open serves nothing. The stops are watched from
    /// before the open, so a stop during it ends the start as soon as the
    /// open returns, through the same close.
    ///
    /// # Errors
    /// The listener could not be bound or served, or the wallet could not be
    /// opened ([`crate::open_at_start::WalletRefused`] when the wallet or its
    /// password file is refused).
    pub async fn serve(self, open: Option<crate::config::OpenAtStart>) -> Result<(), BoxErr> {
        let Self { config, stops, .. } = self;
        let bound = BoundListener::bind(&config.listen).await?;
        let ready = bound.ready_line("shekyl-wallet-rpc listening")?;
        let state = AppState::new(config);
        watch_stops(stops, Arc::clone(&state), AfterClose::Return);
        if let Some(open) = open {
            crate::open_at_start::open(&state.tenants, open).await?;
        }
        // Nothing between the open and `serve_then_close` can fail, so an
        // opened wallet is always closed by it.
        let app = build_router(state.clone());
        shekyl_logging::announce(&ready, &ready);
        serve_then_close(bound, app, state).await?;
        Ok(())
    }
}

/// What the watcher does once the wallet is closed.
#[derive(Clone, Copy)]
enum AfterClose {
    /// Nothing: the host's own serve call returns.
    Return,
    /// End the process with [`shekyl_process::stop::EXIT_STOPPED`]. For a host whose main thread
    /// is not waiting on the server (`shekyl-cli`).
    Exit,
}

/// The first stop asks `state`'s server to stop; the serve task closes
/// the open wallet. A second stop is `shekyl_process::stop`'s: it exits at
/// once.
fn watch_stops(mut stops: Stops, state: Arc<AppState>, after: AfterClose) {
    tokio::spawn(async move {
        let FirstStop::Stop(first) = stops.first().await else {
            // A later arm replaced this one. That start has its own watcher.
            return;
        };
        let line = format!(
            "stop requested by {first}: closing the open wallet; a second stop exits at once"
        );
        match after {
            // A server's stop the operator asked for is announced (IG-14).
            AfterClose::Return => shekyl_logging::announce(&format!("{PROGRAM}: {line}"), &line),
            // A hosted server's is its host's to say.
            AfterClose::Exit => info!("{line}"),
        }
        state.shutdown.notify_one();
        if let AfterClose::Exit = after {
            state.closed.notified().await;
            std::process::exit(shekyl_process::stop::EXIT_STOPPED);
        }
    });
}

/// Serve until shutdown is requested, then close the open wallet — the one
/// stopping path both hosts share ([`ArmedServer::serve`], and the in-process
/// server behind [`InProcessHandle::shutdown`]). The wallet is closed even
/// when the serve loop failed, and [`AppState::closed`] is notified last.
async fn serve_then_close(
    bound: BoundListener,
    app: Router,
    state: Arc<AppState>,
) -> std::io::Result<()> {
    let stopping = Arc::clone(&state.tenants.lock().await.stopping);
    let served = bound
        .serve(app, Arc::clone(&state.shutdown), stopping)
        .await;
    crate::lifecycle::close_for_shutdown(&state.tenants).await;
    state.closed.notify_one();
    served
}

/// A listener bound to its address, per platform — **the** `cfg` seam.
///
/// [`ArmedServer::serve`] and [`spawn_in_process_with`] both go through
/// [`Self::bind`] and [`Self::serve`], so there is one place the platform
/// decision is made and one place the serve loop is written. Five `cfg`
/// splits at five call sites would scatter the boundary across a file whose
/// job is the serve loop (`WINDOWS_WALLET_SUPPORT.md` §8.1).
enum BoundListener {
    Tcp(TcpListener),
    /// The socket and its removal. Owned here so a failure between `bind`
    /// and serve still removes the bound socket. Fields drop in the order
    /// they are declared: the removal is declared first, so it runs while
    /// the listener is open.
    #[cfg(unix)]
    Uds {
        /// This bind's socket, removed on drop. Boxed: the socket's recorded
        /// file status is larger than every other variant.
        removal: Box<UdsRemoval>,
        /// The socket's listener.
        listener: UnixListener,
    },
    #[cfg(windows)]
    Pipe(PipeListener),
    /// This account's pipe and its record. The record goes when the
    /// graceful shutdown begins, before the pipe closes, so a client never
    /// finds a record whose pipe is gone from a clean stop. A start that
    /// fails after the bind drops the two here, and fields drop in the
    /// order they are declared: the record is declared first so it goes
    /// first then too.
    #[cfg(windows)]
    AccountPipe {
        /// The record, removed on drop while it is still ours.
        rendezvous: shekyl_rpc_transport::pipe_rendezvous::PipeRendezvous,
        /// The pipe the record names.
        listener: PipeListener,
    },
}

impl BoundListener {
    async fn bind(listen: &ListenAddr) -> Result<Self, BoxErr> {
        match listen {
            ListenAddr::Tcp(addr) => Ok(Self::Tcp(TcpListener::bind(addr).await?)),
            #[cfg(unix)]
            ListenAddr::Uds(path) => {
                let (listener, socket) = bind_uds(path)?.into_tokio_bound()?;
                Ok(Self::Uds {
                    removal: Box::new(UdsRemoval {
                        socket: UdsSocket {
                            path: path.clone(),
                            socket,
                        },
                        on_drop: true,
                    }),
                    listener,
                })
            }
            #[cfg(windows)]
            ListenAddr::SelfHostedPipe(pipe) => {
                // The descriptor (owner-only, logon-SID DACL, Medium label)
                // is applied at creation, and `first_pipe_instance(true)`
                // refuses a name someone else already holds — both inside
                // `shekyl-win-sec`. There is no narrowing to order before a
                // listen, as the Unix bind does, and no directory to mirror
                // the Unix private socket directory: the containment that
                // directory gave the Unix socket is rebuilt as the loud
                // create here plus the peer check at the client's dial (§8.1).
                let listener = shekyl_win_sec::OwnerOnlyPipeListener::bind(pipe.name.clone())?;
                Ok(Self::Pipe(PipeListener(listener)))
            }
            #[cfg(windows)]
            ListenAddr::AccountPipe(at) => bind_account_pipe(at),
        }
    }

    /// Where this listener can be reached.
    fn endpoint(&self) -> std::io::Result<InProcessListen> {
        match self {
            Self::Tcp(listener) => Ok(InProcessListen::Tcp(listener.local_addr()?)),
            #[cfg(unix)]
            Self::Uds { removal, .. } => Ok(InProcessListen::Uds(removal.socket.path.clone())),
            #[cfg(windows)]
            Self::Pipe(listener) | Self::AccountPipe { listener, .. } => {
                Ok(InProcessListen::NamedPipe(listener.0.name().to_owned()))
            }
        }
    }

    /// The line that says where this listener is. The pipe's name is
    /// deliberately left out: it carries the user's SID (see
    /// `SelfHostedPipe`).
    fn ready_line(&self, what: &str) -> std::io::Result<String> {
        Ok(match self {
            Self::Tcp(listener) => format!("{what} (TCP) on {}", listener.local_addr()?),
            #[cfg(unix)]
            Self::Uds { removal, .. } => {
                format!("{what} (UDS) at {}", removal.socket.path.display())
            }
            #[cfg(windows)]
            Self::Pipe(_) => format!("{what} (named pipe)"),
            #[cfg(windows)]
            Self::AccountPipe { rendezvous, .. } => format!(
                "{what} (this account's named pipe; its record is {})",
                rendezvous.path().display()
            ),
        })
    }

    /// The hosted server's line, an `info!` event: its host is the program
    /// the operator ran.
    fn log_ready(&self, what: &str) -> std::io::Result<()> {
        info!("{}", self.ready_line(what)?);
        Ok(())
    }

    /// Serve `app` until `shutdown` fires. `stopping` is set as the graceful
    /// shutdown begins, so a request waiting on the sync leg ends and the
    /// shutdown's wait for in-flight requests ends with it.
    async fn serve(
        self,
        app: Router,
        shutdown: Arc<Notify>,
        stopping: Arc<tokio::sync::watch::Sender<bool>>,
    ) -> std::io::Result<()> {
        let graceful = async move {
            shutdown.notified().await;
            stopping.send_replace(true);
        };
        match self {
            Self::Tcp(listener) => {
                axum::serve(listener, app)
                    .with_graceful_shutdown(graceful)
                    .await
            }
            #[cfg(unix)]
            Self::Uds { removal, listener } => {
                // The socket is the graceful future's: it is removed as the
                // stop begins, before axum drops the listener. A serve that
                // ends any other way leaves it, as a stopped server's
                // socket, which the next start replaces: its listener may be
                // closed by then.
                let removal = (*removal).disarmed();
                let graceful = async move {
                    graceful.await;
                    removal.socket.remove();
                };
                axum::serve(listener, app)
                    .with_graceful_shutdown(graceful)
                    .await
            }
            #[cfg(windows)]
            Self::Pipe(listener) => {
                axum::serve(listener, app)
                    .with_graceful_shutdown(graceful)
                    .await
            }
            #[cfg(windows)]
            Self::AccountPipe {
                rendezvous,
                listener,
            } => {
                // The record is the graceful future's: it is removed as the
                // stop begins, before axum drops the listener, and on any
                // other exit when the future is dropped.
                let graceful = async move {
                    graceful.await;
                    drop(rendezvous);
                };
                axum::serve(listener, app)
                    .with_graceful_shutdown(graceful)
                    .await
            }
        }
    }
}

/// Create this account's pipe and publish its record, after the start-up
/// dial (`shekyl_rpc_transport::pipe_rendezvous::publish`, the daemon's
/// owner's leg's own): a server of this account already serving the
/// network is refused, a record nothing answers is replaced, and a record or
/// pipe that is not this account's is reported and left.
#[cfg(windows)]
fn bind_account_pipe(at: &AccountPipe) -> Result<BoundListener, BoxErr> {
    use shekyl_os_account::private_file::{CommitError, Durability};
    use shekyl_rpc_transport::pipe_rendezvous::{publish, PipePlan, PublishRefusal};

    let record = at.record.display();
    let published = publish(&PipePlan {
        kind: shekyl_rpc_rendezvous::RecordKind::WalletServer,
        path: &at.record,
        dir: &at.dir,
        data_home: Some(&at.data_home),
    })
    .map_err(|refusal| -> BoxErr {
        match refusal {
            PublishRefusal::Running => format!(
                "another shekyl-wallet-rpc of this account serves this network on its pipe \
                 (its record is {record}); stop it first"
            ),
            PublishRefusal::Impostor(found) => format!(
                "{record} is not this account's wallet server record, so it is left alone: \
                 {found}"
            ),
            PublishRefusal::Unusable(found) => {
                format!("{} cannot hold the record: {found}", at.dir.display())
            }
            PublishRefusal::Commit(held @ CommitError::HeldOpen(_)) => format!(
                "{held}, most likely by an antivirus scanner or a search indexer; exclude {} \
                 from scanning and start again",
                at.dir.display()
            ),
            PublishRefusal::Commit(read_only @ CommitError::ReadOnly(_)) => {
                format!("{read_only}; clear its read-only attribute and start again")
            }
            PublishRefusal::Commit(
                CommitError::Io { error: e, .. } | CommitError::Unsynced(_, e),
            ) => format!("the record {record} cannot be published: {e}"),
        }
        .into()
    })?;
    if let Durability::Unconfirmed(why) = &published.durability {
        warn!("the record {record} was written, but its write is not known to be on disk: {why}");
    }
    Ok(BoundListener::AccountPipe {
        rendezvous: published.rendezvous,
        listener: PipeListener(published.listener),
    })
}

/// The self-hosted pipe as an axum [`Listener`](axum::serve::Listener).
///
/// A named pipe has no accept queue; each connection consumes an instance and
/// the server creates the next one itself. That loop lives in
/// `shekyl_win_sec::OwnerOnlyPipeListener::accept` (it is where the `unsafe`
/// create call is); this wrapper only adapts its fallible accept to axum's
/// infallible one, with exactly the retry shape axum gives its own TCP and
/// UDS listeners: log at `error!`, sleep one second, try again — never tear
/// the server down on an accept error.
#[cfg(windows)]
struct PipeListener(shekyl_win_sec::OwnerOnlyPipeListener);

#[cfg(windows)]
impl axum::serve::Listener for PipeListener {
    type Io = shekyl_win_sec::ConnectedPipe;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.0.accept().await {
                Ok(io) => return (io, ()),
                Err(e) => {
                    // axum's `handle_accept_error`, verbatim in shape: `error!`
                    // and a one-second sleep (its hyper-inherited EMFILE
                    // reasoning). A fault that persists stays visible once a
                    // second rather than being rate-limited into silence, and
                    // every CLI call in the meantime fails in the open with
                    // `NotFound` or a refusal — including the case where the
                    // listener is trying to reclaim a squatted name.
                    tracing::error!(error = %e, "named pipe accept error; retrying in 1s");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(())
    }
}

/// Bind the wallet RPC's socket at `path` through the listeners' shared
/// bind (`shekyl_owner_socket::bind_owner_only_socket`): its
/// directory this account's alone, a socket a stopped server left replaced,
/// then the socket bound, 0600, and only then listening. The UDS deployments
/// run with HTTP auth disabled ("auth rides the transport",
/// `wallet_rpc.yaml`), which is sound only because nothing but this account
/// can ever connect to it.
///
/// A missing directory is made owner-only, and a umask that strips the
/// owner's bits refuses (`shekyl_os_account::create_account_dir_all`); an existing one is held
/// to the shared rule, and the refusal names what the directory is.
///
/// Unix only, with no Windows counterpart: `CreateNamedPipe` takes the
/// descriptor at creation (`WINDOWS_WALLET_SUPPORT.md` §8.1).
#[cfg(unix)]
fn bind_uds(path: &Path) -> Result<shekyl_owner_socket::OwnerOnlyListener, BoxErr> {
    use shekyl_owner_socket::{bind_owner_only_socket, ListenerLine};
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Err(e) = std::fs::symlink_metadata(dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(format!("{}: {e}", dir.display()).into());
        }
        shekyl_os_account::create_account_dir_all(dir)?;
    }
    // A socket a server still answers on is not taken over; one a stopped
    // or killed server left was removed. Anything else at the path is not
    // this server's to remove.
    match bind_owner_only_socket(path) {
        Ok(bound) => Ok(bound),
        Err(refusal) => Err(refusal
            .line(
                path,
                dir,
                &ListenerLine {
                    listener: "the wallet RPC's socket",
                    holder: "a server",
                    answers: &format!("another server answers on {}", path.display()),
                    no_directory: &format!(
                        "{} names no directory to hold the socket",
                        path.display()
                    ),
                },
            )
            .into()),
    }
}

/// Per-process spawn counter, so multiple in-process servers in one process
/// (test binaries; future multi-session hosts) never share an endpoint name.
/// Feeds the UDS directory name on Unix and the pipe name on Windows.
fn next_spawn() -> u64 {
    static SPAWN_COUNTER: AtomicU64 = AtomicU64::new(0);
    SPAWN_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Where an in-process server listens.
#[derive(Clone)]
pub enum InProcessListen {
    /// Loopback TCP (explicit opt-in via [`spawn_in_process_with`]).
    Tcp(SocketAddr),
    /// Unix domain socket (the secure default of [`spawn_in_process`]).
    #[cfg(unix)]
    Uds(PathBuf),
    /// The owner-only named pipe (the secure default of
    /// [`spawn_in_process`] on Windows). The in-process client dials this
    /// name through `shekyl_win_sec::open_verified`, which refuses it before
    /// any byte is written unless the owner and integrity are ours.
    #[cfg(windows)]
    NamedPipe(String),
}

/// Manual: the pipe name embeds the user's SID and is redacted, as in
/// `SelfHostedPipe`; the other arms render as derived.
impl std::fmt::Debug for InProcessListen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(addr) => f.debug_tuple("Tcp").field(addr).finish(),
            #[cfg(unix)]
            Self::Uds(path) => f.debug_tuple("Uds").field(path).finish(),
            #[cfg(windows)]
            Self::NamedPipe(_) => f.write_str("NamedPipe(<redacted>)"),
        }
    }
}

/// Handle returned by [`spawn_in_process`] / [`spawn_in_process_with`].
pub struct InProcessHandle {
    /// Shared state (call `shutdown.notify_one()` via [`Self::shutdown`]).
    state: Arc<AppState>,
    /// Background serve task.
    join: JoinHandle<Result<(), std::io::Error>>,
    /// Where the server listens.
    pub listen: InProcessListen,
    /// Private directory and the lock held for its life
    /// ([`spawn_in_process`] only).
    #[cfg(unix)]
    socket: Option<private_socket::PrivateDir>,
}

impl InProcessHandle {
    /// Make the process's stops (`shekyl_process::stop`: SIGTERM, SIGINT,
    /// SIGHUP; on Windows every console event) stop this server, close the
    /// open wallet, and then end the process with status 130; a second
    /// stop ends it at once. For a host whose main thread is not waiting
    /// on the server (`shekyl-cli`), which read `inherited` before
    /// anything installed a handler. Call from inside the host's runtime.
    ///
    /// # Errors
    ///
    /// The stops could not be armed.
    pub fn exit_on_stop_signal(&self, inherited: Inherited) -> std::io::Result<()> {
        let stops = Stops::arm(inherited)?;
        watch_stops(stops, Arc::clone(&self.state), AfterClose::Exit);
        Ok(())
    }

    /// Request graceful shutdown and wait for the serve task to finish; the
    /// serve task closes the open wallet before it ends. Then the private
    /// socket directory [`spawn_in_process`] made is removed, whatever the
    /// serve task's end; a pipe leaves nothing behind.
    ///
    /// # Errors
    ///
    /// The serve task's failure, the directory's removal failing, or both.
    /// A removal failure names its path, including when the serve task
    /// failed as well, so a directory left behind is said.
    pub async fn shutdown(self) -> Result<(), BoxErr> {
        self.state.shutdown.notify_one();
        let served = self.join.await;
        let removed = {
            #[cfg(unix)]
            {
                self.socket.map(|socket| socket.remove().map(|_| ()))
            }
            #[cfg(not(unix))]
            {
                None
            }
        };
        combine_shutdown(served, removed)
    }

    /// UDS socket path (`None` when listening on TCP).
    #[cfg(unix)]
    pub fn socket_path(&self) -> Option<&Path> {
        match &self.listen {
            InProcessListen::Uds(path) => Some(path),
            InProcessListen::Tcp(_) => None,
        }
    }

    /// Named-pipe name (`None` when listening on TCP).
    #[cfg(windows)]
    pub fn pipe_name(&self) -> Option<&str> {
        match &self.listen {
            InProcessListen::NamedPipe(name) => Some(name),
            InProcessListen::Tcp(_) => None,
        }
    }
}

/// Spawn an in-process server on a private local endpoint.
///
/// Shape B entry point: `shekyl-cli` one-shot / REPL hosts a server without
/// a subprocess. Never binds TCP: an auth-less loopback port would let any
/// local process drive the open wallet. The daemon is not dialed until
/// refresh/send, so an unreachable daemon is fine for offline commands.
///
/// **Unix:** the socket lives in a fresh 0700 directory (under
/// `$XDG_RUNTIME_DIR`, temp-dir fallback), published under its final name
/// only while this process holds that directory's lock, and is itself 0600,
/// so only the owning user can connect — that filesystem gate is why
/// [`AuthConfig::Disabled`] is sound here.
///
/// **Windows:** an owner-only named pipe, `\\.\pipe\shekyl-wallet-<sid>-<pid>-<n>`,
/// created with its descriptor and with `first_pipe_instance(true)`, so a
/// name already held fails loud rather than being joined. The 0700
/// directory's containment — nobody else at the name we dial — has no pipe
/// analogue, so `AuthConfig::Disabled` is sound here only together with the
/// client's peer check at the dial (`shekyl_win_sec::open_verified`), which
/// is why that check is load-bearing on this path
/// (`WINDOWS_WALLET_SUPPORT.md` §8.1).
pub async fn spawn_in_process(
    wallet_dir: PathBuf,
    network: Network,
    daemon: DaemonTarget,
    tor_file: shekyl_engine_core::TorFile,
) -> Result<InProcessHandle, BoxErr> {
    #[cfg(unix)]
    {
        let socket = private_socket::create(next_spawn())?;
        let listen = ListenAddr::Uds(socket.path().join(SOCKET_FILE));
        match spawn_in_process_with(private_config(
            listen, wallet_dir, network, daemon, tor_file,
        ))
        .await
        {
            Ok(mut handle) => {
                handle.socket = Some(socket);
                Ok(handle)
            }
            Err(error) => {
                // Nothing is listening. The directory was published; remove it
                // now. Drop only releases the lock, and the next start's sweep
                // is the backstop when this removal fails.
                match socket.remove() {
                    Ok(_) => Err(error),
                    Err(removed) => Err(format!("{error}; {removed}").into()),
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let owner = shekyl_win_sec::current_user_sid()?;
        let name = shekyl_win_sec::self_hosted_pipe_name(&owner, next_spawn());
        let listen = ListenAddr::SelfHostedPipe(SelfHostedPipe { name });
        spawn_in_process_with(private_config(
            listen, wallet_dir, network, daemon, tor_file,
        ))
        .await
    }
}

/// The auth-less configuration [`spawn_in_process`] uses on every platform;
/// only `listen` differs, and it is the caller's.
fn private_config(
    listen: ListenAddr,
    wallet_dir: PathBuf,
    network: Network,
    daemon: DaemonTarget,
    tor_file: shekyl_engine_core::TorFile,
) -> ServerConfig {
    ServerConfig {
        listen,
        wallet_dir,
        network,
        daemon,
        auth: AuthConfig::Disabled,
        kdf: KdfParams::default(),
        // The in-process directory is this server's to delete; a serving
        // socket goes in the session directory.
        serving: ServingOptions::new(tor_file, ServeSocketPlace::Session),
    }
}

/// Spawn an in-process server with a full [`ServerConfig`] (tests / CLI).
///
/// Honors `config.listen`: UDS sockets are chmodded 0600 after bind; TCP
/// is served as configured, within [`validate_listen`]'s refusals — auth-less
/// TCP is accepted on loopback only, and never on a wildcard address (prefer
/// [`spawn_in_process`]).
pub async fn spawn_in_process_with(config: ServerConfig) -> Result<InProcessHandle, BoxErr> {
    validate_daemon_endpoint(&config)?;
    validate_listen(&config)?;
    let bound = BoundListener::bind(&config.listen).await?;
    let state = AppState::new(config);
    let app = build_router(state.clone());

    let listen = bound.endpoint()?;
    bound.log_ready("shekyl-wallet-rpc in-process server started")?;
    let join = tokio::spawn(serve_then_close(bound, app, Arc::clone(&state)));
    Ok(InProcessHandle {
        state,
        join,
        listen,
        #[cfg(unix)]
        socket: None,
    })
}

/// The serve task's end and the directory removal, as one error when both fail.
///
/// The removal's error already names its path. Dropping it because the serve
/// task also failed is how a directory left behind went unsaid.
fn combine_shutdown(
    served: Result<Result<(), std::io::Error>, tokio::task::JoinError>,
    removed: Option<std::io::Result<()>>,
) -> Result<(), BoxErr> {
    let served = match served {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(BoxErr::from(error)),
        Err(error) => Err(BoxErr::from(error)),
    };
    let removed = match removed {
        None | Some(Ok(())) => Ok(()),
        Some(Err(error)) => Err(error),
    };
    combine_ends(served, removed)
}

fn combine_ends(
    served: Result<(), BoxErr>,
    removed: Result<(), std::io::Error>,
) -> Result<(), BoxErr> {
    match (served, removed) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(served), Ok(())) => Err(served),
        (Ok(()), Err(removed)) => Err(removed.into()),
        (Err(served), Err(removed)) => Err(format!("{served}; {removed}").into()),
    }
}

#[cfg(all(test, windows))]
#[path = "account_pipe_tests.rs"]
mod account_pipe_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Both failures are one error, and the removal's path survives the
    /// serve task's failure. Red edit: return `served` and drop `removed`.
    #[test]
    fn a_removal_failure_is_kept_when_the_serve_task_also_fails() {
        let removal = || {
            Err(std::io::Error::other(
                "/tmp/shekyl-rpc-9-1: directory not empty",
            ))
        };
        assert!(combine_ends(Ok(()), Ok(())).is_ok());
        let served = combine_ends(Err("the serve task ended".into()), Ok(())).unwrap_err();
        assert!(served.to_string().contains("the serve task ended"));
        let removed = combine_ends(Ok(()), removal()).unwrap_err();
        assert!(removed.to_string().contains("shekyl-rpc-9-1"), "{removed}");
        let both = combine_ends(Err("the serve task ended".into()), removal()).unwrap_err();
        let text = both.to_string();
        assert!(text.contains("the serve task ended"), "{text}");
        assert!(text.contains("shekyl-rpc-9-1"), "{text}");
    }

    use shekyl_rpc_transport::channel::{Leg, RemoteNode};

    /// The credential-redaction pin: no `Debug` of server configuration —
    /// the shapes that reach logs and panic output — renders the
    /// `rpc-password` value (rules 30/35). A daemon target carries no
    /// credential to redact: a channel names its node by address and bundle
    /// file, and its proxy by address (RT-W12 D1).
    #[test]
    fn debug_of_server_state_never_renders_credentials() {
        let dir = tempfile::tempdir().expect("a test directory");
        let endpoint = channel_to(
            dir.path(),
            Leg::ip(
                "127.0.0.1:28581".parse().expect("an address"),
                Some("127.0.0.1:9050".parse().expect("an address")),
            ),
        );
        let config = ServerConfig {
            listen: ListenAddr::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
            wallet_dir: std::path::PathBuf::from("."),
            network: Network::Stagenet,
            daemon: endpoint.clone(),
            auth: AuthConfig::Basic(
                crate::auth::BasicCredential::new("rpcuser", "opensesame").expect("a credential"),
            ),
            kdf: KdfParams::default(),
            serving: ServingOptions::new(TorFile::discover(), ServeSocketPlace::Session),
        };

        for rendered in [format!("{config:?}"), format!("{:?}", config.auth)] {
            assert!(
                !rendered.contains("opensesame"),
                "a Debug render leaked the password: {rendered}"
            );
        }
        // The non-secret parts survive for diagnostics.
        assert!(format!("{endpoint:?}").contains("127.0.0.1:28581"));
        assert!(format!("{:?}", config.auth).contains("rpcuser"));
    }

    /// An enrolled channel's target at `leg`, its bundle a real one written
    /// in `dir`, so the start's bundle check passes.
    fn channel_to(dir: &std::path::Path, leg: Leg) -> DaemonTarget {
        let (key, _) =
            shekyl_rpc_transport::channel::load_or_create_client_key(&dir.join("daemon.key"))
                .expect("a key");
        let mut bytes = key.public().x25519().to_vec();
        bytes.extend_from_slice(key.public().mlkem_ek());
        let bundle_file = dir.join("bundle");
        std::fs::write(
            &bundle_file,
            shekyl_rpc_transport::channel::bundle_text(&bytes),
        )
        .expect("the bundle");
        DaemonTarget::Channel {
            network: Network::Stagenet,
            node: RemoteNode { leg, bundle_file },
            key_file: None,
        }
    }

    /// A config with the given listen address and auth; everything else is
    /// inert for the listen refusals.
    fn listen_config(listen: &str, auth: AuthConfig) -> ServerConfig {
        ServerConfig {
            listen: ListenAddr::Tcp(listen.parse().expect("listen parses")),
            wallet_dir: std::path::PathBuf::from("."),
            network: Network::Stagenet,
            daemon: DaemonTarget::ThisComputer {
                network: Network::Stagenet,
                key_file: None,
            },
            auth,
            kdf: KdfParams::default(),
            serving: ServingOptions::new(TorFile::discover(), ServeSocketPlace::Session),
        }
    }

    fn basic() -> AuthConfig {
        AuthConfig::Basic(crate::auth::BasicCredential::new("user", "pass").expect("a credential"))
    }

    /// **A stopping server removes only the socket it bound** (Rick,
    /// 2026-12-28). The first server's socket is removed under it, a second
    /// server binds the same path, and the first stops: the second's socket
    /// is still there and answers, and the second removes it when it stops.
    /// Red edit: remove the path in `UdsSocket::remove` with
    /// `std::fs::remove_file`, and the second's socket is gone.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_stopping_server_leaves_a_socket_bound_since() {
        // A directory only this account can enter: the socket is bound
        // nowhere else.
        let dir = shekyl_os_account::test_fixture::tempdir().expect("a test directory");
        // `s`: a socket path must fit `sun_path` (104 bytes on macOS).
        let path = dir.path().join("s");
        let mut config = listen_config("127.0.0.1:0", AuthConfig::Disabled);
        config.listen = ListenAddr::Uds(path.clone());
        let first = spawn_in_process_with(config.clone())
            .await
            .expect("the first server");
        std::fs::remove_file(&path).expect("the first's socket, removed under it");
        let second = spawn_in_process_with(config)
            .await
            .expect("the second server binds the path");
        first.shutdown().await.expect("the first stops");
        assert!(
            std::os::unix::net::UnixStream::connect(&path).is_ok(),
            "the second's socket is still there and answers"
        );
        second.shutdown().await.expect("the second stops");
        assert!(
            std::fs::symlink_metadata(&path).is_err(),
            "the second removes its own socket"
        );
    }

    /// RT-1: every wildcard spelling is refused, with auth *enabled* so the
    /// refusal is provably the wildcard rule and not RT-2.
    #[test]
    fn wildcard_binds_are_refused_even_with_auth() {
        for addr in ["0.0.0.0:29500", "[::]:29500", "[::ffff:0.0.0.0]:29500"] {
            let err = validate_listen(&listen_config(addr, basic()))
                .expect_err("wildcard bind must be refused")
                .to_string();
            assert!(err.contains("wildcard"), "{addr}: {err}");
            assert!(
                err.contains("127.0.0.1"),
                "{addr}: must say what to do: {err}"
            );
        }
    }

    /// Check both authentication settings and all three address spellings.
    #[test]
    fn addressed_binds_are_refused_with_or_without_credentials() {
        for addr in [
            "192.0.2.1:29500",
            "[2001:db8::1]:29500",
            "[::ffff:192.0.2.1]:29500",
        ] {
            for auth in [AuthConfig::Disabled, basic()] {
                let err = validate_listen(&listen_config(addr, auth))
                    .expect_err("network-reachable wallet RPC must refuse before binding")
                    .to_string();
                for advice in [addr, "plaintext", "127.0.0.1", "SSH", "WireGuard"] {
                    assert!(err.contains(advice), "{addr}: {err}");
                }
            }
        }
    }

    #[test]
    fn local_binds_pass_validation() {
        for addr in ["127.0.0.1:0", "[::1]:0", "[::ffff:127.0.0.1]:0"] {
            for auth in [AuthConfig::Disabled, basic()] {
                validate_listen(&listen_config(addr, auth)).expect("loopback is local");
            }
        }
        #[cfg(unix)]
        {
            let mut socket = listen_config("127.0.0.1:0", AuthConfig::Disabled);
            socket.listen = ListenAddr::Uds("/tmp/x.sock".into());
            validate_listen(&socket).expect("the socket carries its own authorization");
        }
    }

    /// The wiring, not the predicate: both bind paths must consult
    /// `validate_listen`. The edit that turns each half red is deleting the
    /// call at that site. The oracle is the wildcard message itself, not a
    /// bare `is_err()`: `validate_daemon_endpoint` runs first on both paths,
    /// and any refusal of the fixture's daemon address would otherwise
    /// satisfy the test with the listen check gone. `arm_server` refuses
    /// before anything binds.
    #[tokio::test]
    async fn both_bind_paths_refuse_a_wildcard_before_binding() {
        let config = listen_config("0.0.0.0:0", basic());
        let Err(err) = spawn_in_process_with(config.clone()).await else {
            panic!("spawn_in_process_with must refuse a wildcard bind");
        };
        let err = err.to_string();
        assert!(err.contains("wildcard"), "spawn_in_process_with: {err}");
        let Err(err) = arm_server(config) else {
            panic!("arm_server must refuse a wildcard bind");
        };
        let err = err.to_string();
        assert!(err.contains("wildcard"), "arm_server: {err}");
    }

    /// RT-W7's binary-specific facts — the predicate itself is pinned in the
    /// transport module: the label names the flag, "this computer" is
    /// silent, and the channel's leg resolves at the proxy, so a proxied
    /// node is not a DNS leak here and must not be reported as one.
    #[test]
    fn daemon_disclosures_name_the_flag_and_never_a_dns_leak() {
        let mut config = listen_config("127.0.0.1:0", AuthConfig::Disabled);
        assert!(
            daemon_disclosures(&config).is_empty(),
            "this computer is no network path"
        );

        let dir = tempfile::tempdir().expect("a test directory");
        let node: std::net::SocketAddr = "203.0.113.7:11029".parse().expect("an address");
        config.daemon = channel_to(dir.path(), Leg::ip(node, None));
        let direct = daemon_disclosures(&config);
        let path = direct.path.as_deref().expect("path warning");
        assert!(path.contains("daemon-endpoint"), "{path}");
        assert!(direct.operator.is_some(), "{direct:?}");

        config.daemon = channel_to(
            dir.path(),
            Leg::ip(node, Some("127.0.0.1:9050".parse().expect("an address"))),
        );
        let proxied = daemon_disclosures(&config);
        assert!(
            proxied.path.is_none(),
            "the scan transport resolves at the proxy: {proxied:?}"
        );
        assert!(proxied.operator.is_some(), "{proxied:?}");
    }

    /// The wiring: the binary's start (`arm_server`, then `serve`) logs the
    /// disclosure before it binds. The edit that turns this red is deleting
    /// the `daemon_disclosures` loop in `arm_server`. This test holds the
    /// listen port first, so `serve` returns (address in use) right after the
    /// disclosure — no timer to
    /// wait out, and "said before bound" is pinned with it.
    ///
    /// The subscriber rides the future rather than this thread: it is the
    /// default on whatever polls the future. An awaited future is polled
    /// by `block_on` on this thread under either runtime flavor, and no
    /// assertion in this test checks that. A capture that cannot be broken
    /// by where the future runs needs one fewer thing held true elsewhere.
    #[tokio::test]
    async fn the_start_logs_the_operator_statement_before_binding() {
        #[derive(Clone)]
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("sink").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Sink(Arc::new(std::sync::Mutex::new(Vec::new())));
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();

        let held = std::net::TcpListener::bind("127.0.0.1:0").expect("hold a port");
        let port = held.local_addr().expect("local addr").port();
        let mut config = listen_config(&format!("127.0.0.1:{port}"), AuthConfig::Disabled);
        let dir = tempfile::tempdir().expect("a test directory");
        config.daemon = channel_to(
            dir.path(),
            Leg::ip("203.0.113.7:11029".parse().expect("an address"), None),
        );
        let err = shekyl_test_log::with_subscriber(subscriber, async {
            arm_server(config)?.serve(None).await
        })
        .await
        .expect_err("the held port refuses the bind");
        drop(held);

        let logged = String::from_utf8(sink.0.lock().expect("sink").clone()).expect("utf-8");
        assert!(
            logged.contains("operates that daemon"),
            "the statement precedes the bind that failed with {err}: {logged}"
        );
    }
}
