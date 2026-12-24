// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! JSON-RPC client session for shekyl-cli (WI-RPC-2a).
//!
//! Shape B (`docs/V3_WALLET_DECISION_LOG.md` 2026-04-25): the CLI is always
//! an RPC client of `shekyl-wallet-rpc` — it holds no Engine and no wallet2
//! FFI handle, and can do nothing the OpenAPI contract
//! (`docs/api/wallet_rpc.yaml`) does not expose.
//!
//! Two transports:
//!
//! - **Self-hosted (default):** the CLI spawns an in-process
//!   `shekyl-wallet-rpc` server over a private, owner-only local endpoint
//!   ([`shekyl_wallet_rpc::spawn_in_process`]) and speaks HTTP/1.1 over it.
//!   On Unix that is a UDS socket in a 0700 directory; on Windows it is an
//!   owner-only named pipe, dialled through `shekyl_win_sec::open_verified`,
//!   which refuses the pipe before a byte is written unless its owner and
//!   integrity are ours (`WINDOWS_WALLET_SUPPORT.md` §8.1 — the directory's
//!   containment has no pipe analogue, so the check is load-bearing here).
//!   One-shot commands and the REPL both use this mode.
//! - **Remote (`wallet-rpc-endpoint`):** the CLI connects to an externally managed
//!   `shekyl-wallet-rpc` **server** over HTTP, or on Unix a `uds://` socket
//!   path (`wallet-rpc-socket-file`; refused at parse on Windows, naming the
//!   platform), or on Windows this account's server for the network
//!   (`wallet-rpc-pipe`): its record is read at each call and its pipe
//!   opened through `shekyl_win_sec::open_verified`
//!   (`shekyl_rpc_transport::pipe_rendezvous::dial`, on Windows only).
//!   "Server" throughout, never "daemon" — in this codebase the daemon is the
//!   *node* (`daemon::DaemonClient`), and the CLI talks to both at once.
//!
//! The session also tracks which wallet the CLI believes is open. That flag
//! is presentation state (prompt text, "no wallet open" preflights) — the
//! server's tenant state is authoritative, and every RPC error from a stale
//! flag is shown to the user as-is.

use std::cell::{Cell, RefCell};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

mod sync_wait;

use serde::Serialize;
use serde_json::{json, Value};
use shekyl_wallet_rpc::{InProcessHandle, InProcessListen, Network, WalletRpcErrorCode};
use zeroize::Zeroizing;

/// Idle read/write timeout for the self-hosted / `uds://` HTTP transport.
/// Bounds an infinite hang against an untrusted `wallet-rpc-socket-file` server
/// that accepts the request but never replies. Applied per read/write
/// syscall (not total), so a slow-but-progressing operation is unaffected;
/// only a genuinely stalled socket trips it.
///
/// Unix only: the Windows dial has no external form to guard, and after the
/// peer check passes the other end is either this process or a §6
/// out-of-scope process (`WINDOWS_WALLET_SUPPORT.md` §8.1).
#[cfg(unix)]
const UDS_IO_TIMEOUT: Duration = Duration::from_secs(600);

/// A wire code as the CLI holds codes.
fn wire(code: WalletRpcErrorCode) -> i64 {
    i64::from(code.as_i32())
}

/// JSON-RPC failure surfaced to command handlers.
#[derive(Debug)]
pub enum RpcError {
    /// The server returned a JSON-RPC error object. Wallet-RPC error
    /// messages are contractually stable and secret-free
    /// (`docs/api/wallet_rpc.yaml`), so they are shown to the user as-is.
    Rpc {
        /// Allocated `WalletRpcErrorCode` value.
        code: i64,
        /// Stable, secret-free message.
        message: String,
        /// Optional structured `error.data`.
        data: Option<Value>,
    },
    /// Transport-level failure (socket, HTTP framing, malformed response).
    Transport(String),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rpc { code, message, .. } => write!(f, "{message} (code {code})"),
            Self::Transport(detail) => write!(f, "RPC transport error: {detail}"),
        }
    }
}

impl std::error::Error for RpcError {}

impl RpcError {
    /// The allocated JSON-RPC error code, when this is a server-side error.
    pub fn code(&self) -> Option<i64> {
        match self {
            Self::Rpc { code, .. } => Some(*code),
            Self::Transport(_) => None,
        }
    }
}

/// Where RPC requests go.
enum Transport {
    /// HTTP/1.1 over a Unix domain socket.
    #[cfg(unix)]
    Uds(PathBuf),
    /// HTTP/1.1 over the self-hosted named pipe (Windows). Opened — and
    /// peer-verified before any byte is written — on every call by
    /// `shekyl_win_sec::open_verified`; the name is the only state held.
    #[cfg(windows)]
    NamedPipe(String),
    /// HTTP/1.1 over this account's wallet server's pipe (Windows,
    /// `wallet-rpc-pipe`). The record at the path is read and its pipe
    /// opened through the peer check on every call; the path is the only
    /// state held, so a server restarted on a new pipe is reached.
    #[cfg(windows)]
    AccountPipe(PathBuf),
    /// An externally hosted wallet. A proxy resolves the target at its far end.
    Http(Box<HttpTransport>),
}

/// An externally hosted wallet's client, and the endpoint and proxy it was
/// made from, so a second connection can be made to the same server.
struct HttpTransport {
    client: shekyl_rpc_transport::wallet_http::WalletHttp,
    endpoint: String,
    proxy: Option<String>,
}

impl HttpTransport {
    fn new(endpoint: &str, proxy: Option<&str>) -> Result<Self, String> {
        Ok(Self {
            client: shekyl_rpc_transport::wallet_http::WalletHttp::new(endpoint, proxy)?,
            endpoint: endpoint.to_owned(),
            proxy: proxy.map(str::to_owned),
        })
    }
}

/// How to reach this session's server afresh: what a second connection is
/// made from, on another thread.
enum Dial {
    #[cfg(unix)]
    Uds(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
    #[cfg(windows)]
    AccountPipe(PathBuf),
    Http {
        endpoint: String,
        proxy: Option<String>,
    },
}

impl Dial {
    /// Open the connection. An HTTP client is made here, on the thread that
    /// uses it.
    fn open(self) -> Result<Transport, String> {
        Ok(match self {
            #[cfg(unix)]
            Self::Uds(path) => Transport::Uds(path),
            #[cfg(windows)]
            Self::NamedPipe(name) => Transport::NamedPipe(name),
            #[cfg(windows)]
            Self::AccountPipe(record) => Transport::AccountPipe(record),
            Self::Http { endpoint, proxy } => {
                Transport::Http(Box::new(HttpTransport::new(&endpoint, proxy.as_deref())?))
            }
        })
    }
}

/// How long a request may wait for its reply.
#[derive(Clone, Copy)]
enum Wait {
    /// A stalled reply ends the request ([`UDS_IO_TIMEOUT`]).
    Bounded,
    /// The request waits on the wallet's sync leg, which takes as long as
    /// the chain it scans: no read timeout. A stop ends the wait on the
    /// server's side (`-29204`).
    OnTheLeg,
}

/// The runtime and server handle backing a self-hosted session.
struct Hosted {
    /// Keeps the in-process server's tasks alive for the session lifetime.
    runtime: tokio::runtime::Runtime,
    handle: Option<InProcessHandle>,
    /// Where the server keeps its wallets; made only to make a wallet
    /// ([`RpcSession::make_wallet_dir`]).
    wallet_dir: PathBuf,
}

/// One CLI session's connection to `shekyl-wallet-rpc`.
pub struct RpcSession {
    transport: Transport,
    hosted: Option<Hosted>,
    next_id: Cell<u64>,
    open_wallet: RefCell<Option<String>>,
    /// The newest staking ending this session has shown, per wire kind: the
    /// default height `stake acknowledge` clears through, so an ending
    /// written after the owner last looked is never cleared unseen.
    shown_endings: RefCell<std::collections::BTreeMap<String, u64>>,
    /// When set, RPC error reports include the structured `error.data`.
    pub debug: bool,
    /// A self-hosted server answered a wait `-29204 REFRESH_CANCELLED`: a
    /// stop is closing the wallet, and the session ends with
    /// [`shekyl_process::stop::EXIT_STOPPED`] ([`RpcSession::end_after_stop`]).
    stopped: Cell<bool>,
}

/// Initial capacity for a serialized request.
///
/// Sized so the largest secret-bearing request — `restore_wallet`, which
/// carries a wallet name, a password and a 25-word mnemonic — serializes
/// without the buffer having to grow at all: envelope ~80 B, name up to a
/// filesystem name's 255 B, mnemonic ~200 B, password typically far less.
/// Growth is safe (see [`WipedBuf`]), so this is an allocation-count choice
/// rather than a correctness bound: a longer password simply grows the
/// buffer, wiping as it goes.
const REQUEST_BUF_CAPACITY: usize = 1024;

/// A byte sink that wipes **every allocation it has ever owned**, not only
/// the last one.
///
/// A `Zeroizing<Vec<u8>>` is not by itself a safe place to serialize a secret
/// *into*. Serializing with serde_json's `to_vec` fills a plain `Vec` and
/// only wraps it afterwards — which rule 35 forbids at point of creation, and
/// which loses on two counts:
///
/// 1. an error partway through serialization drops that bare buffer with the
///    secret fields already written into it, unwiped;
/// 2. worse, and on the *success* path: `Vec` growth copies into a fresh
///    allocation and frees the old one without wiping. The zeroize crate says
///    so itself — "Cannot ensure that previous reallocations did not leave
///    values on the heap." serde_json starts that buffer at 128 bytes, and a
///    `restore_wallet` request exceeds 128 bytes every single time, so the
///    **seed phrase was guaranteed** to be left behind in released heap while
///    the wrapper dutifully wiped the final buffer and reported success.
///
/// This sink grows by hand instead: it allocates the replacement, copies into
/// it, and drops the outgrown `Zeroizing` — wiping it — before the allocator
/// can hand that memory to anything else.
struct WipedBuf(Zeroizing<Vec<u8>>);

impl WipedBuf {
    fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl Write for WipedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let needed = self.0.len() + buf.len();
        if needed > self.0.capacity() {
            // Amortized doubling, performed here rather than left to `Vec` so
            // that the outgrown allocation is wiped rather than merely freed.
            let grown_to = self.0.capacity().saturating_mul(2).max(needed);
            let mut grown = Zeroizing::new(Vec::with_capacity(grown_to));
            grown.extend_from_slice(&self.0);
            self.0 = grown;
        }
        // Within capacity now, so this cannot reallocate behind our back.
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The JSON-RPC request envelope, serialized directly rather than built as a
/// `serde_json::Value` — see [`RpcSession::call`] for why that distinction is
/// a secret-handling one.
#[derive(Serialize)]
struct Request<'a, P> {
    jsonrpc: &'a str,
    id: u64,
    method: &'a str,
    params: P,
}

/// Request shapes for the calls that carry cleartext secrets.
///
/// **Every field is a borrowed `&str`, deliberately.** The caller holds the
/// secret in a `Zeroizing<String>` and lends it; serde copies the bytes
/// straight into the wiped payload buffer, so between the caller's wiped
/// `String` and the wiped request bytes there is no third allocation to
/// forget about. A field typed `String` here would silently reintroduce
/// exactly the copy this module exists to remove.
///
/// These live beside the transport rather than in each command file so the
/// set of secret-bearing requests is enumerable in one place — the thing the
/// original audit could not do, and the reason it undercounted its own work
/// list.
///
/// Rule 35 asks that a `Serialize` derive on a secret-bearing type carry an
/// explicit reason, so: these types exist **only** to be serialized, once,
/// into the wiped sink in [`RpcSession::call`], and that is the whole of
/// their lifetime. They borrow rather than own, so serializing one cannot
/// outlive the caller's secret; and none derives `Debug` or `Clone`, so
/// there is no second path by which a field could reach a log or a copy.
pub mod params {
    use serde::Serialize;

    /// `create_wallet` / `open_wallet`.
    #[derive(Serialize)]
    pub struct NamedPassword<'a> {
        pub name: &'a str,
        pub password: &'a str,
    }

    /// `restore_wallet` — carries the **mnemonic** as well, which is seed
    /// material and rode the same uncleared `Value` path as the password.
    #[derive(Serialize)]
    pub struct Restore<'a> {
        pub name: &'a str,
        pub password: &'a str,
        pub mnemonic: &'a str,
        pub restore_height: u64,
    }

    /// `change_password` — two secrets under two keys, which is why a fix
    /// keyed on the literal `"password"` would have skipped this one.
    #[derive(Serialize)]
    pub struct ChangePassword<'a> {
        pub old_password: &'a str,
        pub new_password: &'a str,
    }

    /// `stake`: what to stake, the posture, D-4's acknowledgment, and the
    /// password (`SINGLE_STAKE_ENTRY.md` SV-Q1).
    #[derive(Serialize)]
    pub struct Stake<'a> {
        #[serde(flatten)]
        pub choice: shekyl_wallet_rpc::stake_request::StakeChoiceParams,
        pub password: &'a str,
        pub posture: &'a str,
        pub acknowledge_non_earning_unbounded: bool,
    }
}

impl RpcSession {
    /// Spawn an in-process `shekyl-wallet-rpc` server over a private local
    /// endpoint (UDS on Unix, an owner-only named pipe on Windows) and connect
    /// to it (the Shape B self-hosted default).
    pub fn host_in_process(
        wallet_dir: PathBuf,
        network: Network,
        daemon: shekyl_wallet_rpc::tenant::DaemonTarget,
        tor_file: shekyl_wallet_rpc::server::TorFile,
        debug: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // What this process can know about an inherited ignore, read before
        // anything in it installs a stop handler (the line editor takes
        // none). On Unix an ignored SIGINT is kept and said once; the
        // operator's console is this program's own, so Windows' every-start
        // line is not said (Rick, 2026-11-20).
        let inherited = shekyl_process::stop::Inherited::at_start();
        if let Some(line) = inherited.observed_line("shekyl-cli") {
            crate::err_line!("shekyl-cli: {line}");
        }
        // Multi-thread runtime: Engine create/open paths use
        // `tokio::task::block_in_place`, which a current-thread runtime
        // does not support.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let handle = runtime
            .block_on(shekyl_wallet_rpc::spawn_in_process(
                wallet_dir.clone(),
                network,
                daemon,
                tor_file,
            ))
            .map_err(|e| format!("failed to start in-process wallet RPC: {e}"))?;
        // A stop (SIGTERM, SIGINT, SIGHUP; every Windows console event)
        // closes the open wallet through the server's own close, then ends
        // the process; a second stop ends it at once. Without this a
        // signal killed the CLI with the wallet open and nothing saved
        // since the last close (A19).
        runtime
            .block_on(async { handle.exit_on_stop_signal(inherited) })
            .map_err(|e| format!("failed to watch stop signals: {e}"))?;
        let transport = match &handle.listen {
            #[cfg(unix)]
            InProcessListen::Uds(path) => Transport::Uds(path.clone()),
            #[cfg(windows)]
            InProcessListen::NamedPipe(name) => Transport::NamedPipe(name.clone()),
            InProcessListen::Tcp(_) => {
                return Err("in-process wallet RPC did not expose a private local endpoint".into())
            }
        };
        Ok(Self {
            transport,
            hosted: Some(Hosted {
                runtime,
                handle: Some(handle),
                wallet_dir,
            }),
            next_id: Cell::new(1),
            open_wallet: RefCell::new(None),
            shown_endings: RefCell::new(std::collections::BTreeMap::new()),
            debug,
            stopped: Cell::new(false),
        })
    }

    /// Makes the directory a self-hosted session's server keeps its wallets in.
    ///
    /// Called immediately before a wallet is created or restored there. The
    /// server refuses a missing directory (`-29009 WALLET_DIR_MISSING`). A
    /// command that makes no wallet makes no folder. An external server
    /// keeps its own directory, and this call makes nothing for it.
    ///
    /// # Errors
    /// A local refusal naming the directory and the system's cause.
    pub fn make_wallet_dir(&self) -> Result<(), crate::outcome::CommandFailed> {
        let Some(hosted) = &self.hosted else {
            return Ok(());
        };
        std::fs::create_dir_all(&hosted.wallet_dir).map_err(|e| {
            crate::outcome::refusal(format!(
                "cannot create wallet dir {}: {e}",
                hosted.wallet_dir.display()
            ))
        })
    }

    /// Connect to an externally managed `shekyl-wallet-rpc` **server** (not the
    /// node daemon — cf. [`crate::daemon::DaemonClient`]).
    ///
    /// Accepts `http://…` URLs or, on Unix, a
    /// `uds:///path/to.sock` socket path. `proxy` (a SOCKS address) applies
    /// **only** to the HTTP(S) transport; a `uds://` session is a local socket
    /// with no network path to route, so the argument is ignored for it.
    pub fn connect(rpc_url: &str, proxy: Option<&str>, debug: bool) -> Result<Self, String> {
        let transport = match parse_rpc_url(rpc_url)? {
            #[cfg(unix)]
            RpcUrlForm::Uds(path) => Transport::Uds(path),
            #[cfg(windows)]
            RpcUrlForm::PipeRecord(record) => Transport::AccountPipe(record),
            // `wallet-rpc-endpoint` names the server; the call goes to the one path
            // both RPC servers take JSON-RPC at.
            RpcUrlForm::Http => Transport::Http(Box::new(HttpTransport::new(rpc_url, proxy)?)),
        };
        let session = Self {
            transport,
            hosted: None,
            next_id: Cell::new(1),
            open_wallet: RefCell::new(None),
            shown_endings: RefCell::new(std::collections::BTreeMap::new()),
            debug,
            stopped: Cell::new(false),
        };
        // A remote server may already have a wallet open (opened by the
        // operator or another client). Probe once so is_open()/require_open()
        // and the prompt reflect the server's actual tenant state — otherwise
        // every wallet command is blocked ("no wallet open") against an
        // already-open remote wallet, with no in-CLI recovery. Best-effort:
        // get_primary_address needs an open wallet but not the daemon, so a
        // success means "open"; any error (including "no wallet open", or a
        // transport failure) leaves the flag closed, which is safe — commands
        // still reach the server and surface its authoritative errors.
        if session.call("get_primary_address", json!({})).is_ok() {
            session.set_open("(remote)");
        }
        Ok(session)
    }

    /// The UDS socket path requests go to, when this is a UDS session.
    #[cfg(unix)]
    pub fn socket_path(&self) -> Option<&Path> {
        match &self.transport {
            Transport::Uds(path) => Some(path),
            Transport::Http(_) => None,
        }
    }

    /// The named-pipe name requests go to, when this is a self-hosted
    /// Windows session.
    #[cfg(windows)]
    pub fn pipe_name(&self) -> Option<&str> {
        match &self.transport {
            Transport::NamedPipe(name) => Some(name),
            Transport::AccountPipe(_) | Transport::Http(_) => None,
        }
    }

    /// Whether the CLI believes a wallet is open on this session.
    pub fn is_open(&self) -> bool {
        self.open_wallet.borrow().is_some()
    }

    /// The open wallet's name, for the prompt (CU-1). `None` when closed.
    pub fn open_wallet_name(&self) -> Option<String> {
        self.open_wallet.borrow().clone()
    }

    /// Record that `name` is now the open wallet.
    pub fn set_open(&self, name: &str) {
        *self.open_wallet.borrow_mut() = Some(name.to_owned());
        self.shown_endings.borrow_mut().clear();
    }

    /// Record that no wallet is open.
    pub fn set_closed(&self) {
        *self.open_wallet.borrow_mut() = None;
        self.shown_endings.borrow_mut().clear();
    }

    /// Record that an ending of `kind` written at `at_height` was shown.
    /// Keeps the newest per kind; another wallet's heights never carry over
    /// (opening or closing a wallet forgets them).
    pub fn note_shown_ending(&self, kind: &str, at_height: u64) {
        let mut shown = self.shown_endings.borrow_mut();
        let entry = shown.entry(kind.to_owned()).or_insert(at_height);
        *entry = (*entry).max(at_height);
    }

    /// The newest ending of `kind` this session has shown, if any.
    pub fn shown_ending_height(&self, kind: &str) -> Option<u64> {
        self.shown_endings.borrow().get(kind).copied()
    }

    /// A session that never dials: for tests of session-side state.
    #[cfg(test)]
    pub(crate) fn offline_for_test() -> Self {
        Self {
            transport: Transport::Http(Box::new(
                HttpTransport::new("http://127.0.0.1:9", None).expect("client"),
            )),
            hosted: None,
            next_id: Cell::new(1),
            open_wallet: RefCell::new(None),
            shown_endings: RefCell::new(std::collections::BTreeMap::new()),
            debug: false,
            stopped: Cell::new(false),
        }
    }

    /// Perform a JSON-RPC call and return the `result` value.
    ///
    /// **Generic over the params rather than taking a `serde_json::Value`,
    /// and that is a secret-handling requirement, not ergonomics (rule 35).**
    /// A `Value` carrying a password or a mnemonic is a heap copy of
    /// cleartext this crate cannot wipe: `Value::String` owns a plain
    /// `String`, nothing zeroizes it on drop, and every call site that built
    /// one with `json!` left the secret in memory *after* its own
    /// `password.zeroize()` had run — the variable was wiped while the copy
    /// inside the `Value` survived.
    ///
    /// Taking `P: Serialize` lets a secret-bearing caller pass a borrowed
    /// struct from [`params`], whose fields are `&str` pointing at the
    /// caller's `Zeroizing<String>`. serde writes those bytes **straight
    /// into the wiped payload buffer below**, so no intermediate copy is
    /// allocated at all. Non-secret callers keep passing `json!(...)`
    /// unchanged — `Value` implements `Serialize`.
    ///
    /// A method that answers from chain state can find the wallet further
    /// behind the daemon than the server waits for (`-29228
    /// WALLET_BEHIND`). The call then catches up
    /// ([`RpcSession::call_on_the_leg`] with `refresh`, its progress on
    /// standard error) and asks again, so a command on a stale wallet
    /// answers at the tip. A refusal of the catch-up itself (the daemon
    /// unreachable or still synchronizing, a stop) is the call's answer,
    /// and so is a refusal whose gap a catch-up did not shrink: the wallet
    /// is not gaining on the daemon, and asking again would never end.
    pub fn call<P: Serialize>(&self, method: &str, params: P) -> Result<Value, RpcError> {
        let mut gap_before = None;
        loop {
            let outcome = self.exchange(method, &params, Wait::Bounded);
            let Some(gap) = sync_wait::blocks_behind(&outcome) else {
                return outcome;
            };
            if gap_before.is_some_and(|before| gap >= before) {
                return outcome;
            }
            gap_before = Some(gap);
            self.call_on_the_leg("refresh", json!({}), "Catching up")?;
        }
    }

    /// A call that waits on the wallet's sync leg (`refresh`,
    /// `rescan_blockchain`): no read timeout, and while it waits a second
    /// connection reads `get_height` every [`sync_wait::PROGRESS_PERIOD`] and says the
    /// wallet's progress on standard error, prefixed with `doing`. Standard
    /// output keeps the one result.
    pub fn call_on_the_leg<P: Serialize>(
        &self,
        method: &str,
        params: P,
        doing: &str,
    ) -> Result<Value, RpcError> {
        let dial = self.dial();
        let (done, waiting) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|scope| {
            scope.spawn(move || sync_wait::show_progress(dial, doing, &waiting));
            let outcome = self.exchange(method, &params, Wait::OnTheLeg);
            drop(done);
            outcome
        })
    }

    /// Whether a stop is closing this self-hosted session's wallet.
    pub fn stopped(&self) -> bool {
        self.stopped.get()
    }

    /// End the session after a stop: the server is closing the wallet and
    /// saving it, so the session waits for that close and exits
    /// [`shekyl_process::stop::EXIT_STOPPED`]. A second stop still exits at
    /// once (`shekyl_process::stop`).
    pub fn end_after_stop(self) -> ! {
        if let Some(mut hosted) = self.hosted {
            if let Some(handle) = hosted.handle.take() {
                if let Err(e) = hosted.runtime.block_on(handle.shutdown()) {
                    crate::err_line!("Warning: in-process wallet RPC shutdown failed: {e}");
                }
            }
        }
        std::process::exit(shekyl_process::stop::EXIT_STOPPED);
    }

    /// How a second connection reaches this session's server.
    fn dial(&self) -> Dial {
        match &self.transport {
            #[cfg(unix)]
            Transport::Uds(path) => Dial::Uds(path.clone()),
            #[cfg(windows)]
            Transport::NamedPipe(name) => Dial::NamedPipe(name.clone()),
            #[cfg(windows)]
            Transport::AccountPipe(record) => Dial::AccountPipe(record.clone()),
            Transport::Http(http) => Dial::Http {
                endpoint: http.endpoint.clone(),
                proxy: http.proxy.clone(),
            },
        }
    }

    /// One request and its reply on this session's connection. A
    /// self-hosted wait that a stop ended marks the session stopped.
    fn exchange<P: Serialize>(
        &self,
        method: &str,
        params: &P,
        wait: Wait,
    ) -> Result<Value, RpcError> {
        let id = self.next_id.get();
        self.next_id.set(id.wrapping_add(1));
        let outcome = exchange_over(&self.transport, id, method, params, wait);
        if let Err(RpcError::Rpc { code, .. }) = &outcome {
            if self.hosted.is_some() && *code == wire(WalletRpcErrorCode::RefreshCancelled) {
                self.stopped.set(true);
            }
        }
        outcome
    }

    /// Record an RPC failure for the printer.
    ///
    /// Server messages are stable and secret-free by contract. `--debug`
    /// shows `error.data` when the printer runs in human mode. The returned
    /// value is what the caller puts in `Err`, so a script stops. Dropping
    /// it is a warning.
    ///
    /// A wait that the user's own stop ended is not a failure to explain:
    /// the server's `-29204` text speaks to a wallet closing under a
    /// client, so this session says [`sync_wait::STOPPED_AT_REQUEST`] instead, keeping
    /// the code for a script.
    #[must_use = "reporting an RPC error fails the command"]
    pub fn report(&self, context: &str, err: &RpcError) -> crate::outcome::CommandFailed {
        let code = err.code().unwrap_or(crate::outcome::TRANSPORT);
        let data = match err {
            RpcError::Rpc { data, .. } => data.clone(),
            RpcError::Transport(_) => None,
        };
        crate::outcome::CommandFailed {
            code,
            message: sync_wait::failure_text(self.stopped(), context, err),
            data,
        }
    }

    /// Shut the session down: close any open wallet and stop the self-hosted
    /// server, removing its socket and private directory.
    ///
    /// A failed close is written to standard error here. The returned value
    /// is what a later line may claim about the wallet: [`WalletClose::Saved`]
    /// is the only result that means the wallet was closed and saved.
    #[must_use = "a closed output says whether the wallet was saved"]
    pub fn shutdown(self) -> WalletClose {
        let close = if self.is_open() {
            match self.call("close_wallet", json!({})) {
                Ok(_) => WalletClose::Saved,
                Err(e) => {
                    crate::err_line!("Warning: failed to close wallet: {e}");
                    WalletClose::Failed
                }
            }
        } else {
            WalletClose::NotOpen
        };
        if let Some(mut hosted) = self.hosted {
            if let Some(handle) = hosted.handle.take() {
                if let Err(e) = hosted.runtime.block_on(handle.shutdown()) {
                    crate::err_line!("Warning: in-process wallet RPC shutdown failed: {e}");
                }
            }
        }
        close
    }
}

/// What [`RpcSession::shutdown`] did with the wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletClose {
    /// No wallet was open.
    NotOpen,
    /// `close_wallet` succeeded.
    Saved,
    /// `close_wallet` failed. The failure is already on standard error.
    Failed,
}

impl WalletClose {
    /// The line a session says when it ends because standard output closed.
    #[must_use]
    pub fn closed_output_line(self) -> &'static str {
        match self {
            Self::Saved => {
                "shekyl-cli: the output was closed, so the session ended; \
                 the open wallet was closed and saved"
            }
            Self::NotOpen => "shekyl-cli: the output was closed, so the session ended",
            Self::Failed => {
                "shekyl-cli: the output was closed, so the session ended; \
                 the open wallet could not be closed"
            }
        }
    }
}

/// Say [`WalletClose::closed_output_line`] and exit [`crate::out::CLOSED_OUTPUT_EXIT`].
pub fn end_for_closed_output(close: WalletClose) -> ! {
    crate::err_line!("{}", close.closed_output_line());
    std::process::exit(crate::out::CLOSED_OUTPUT_EXIT);
}

/// Exit through [`end_for_closed_output`] when a write to standard output has failed.
pub fn exit_if_output_closed(close: WalletClose) {
    if crate::out::output_closed() {
        end_for_closed_output(close);
    }
}

/// One JSON-RPC request and its reply over `transport`.
///
/// The request is serialized once, into a sink that wipes every buffer it
/// touches including any it outgrows (see `WipedBuf`) — the one place the
/// request's cleartext exists. On the error path the sink drops with the
/// partial request inside it, so that wipes too. The transports take these
/// bytes rather than re-serializing, so there is exactly one copy to
/// account for instead of one per transport.
fn exchange_over<P: Serialize>(
    transport: &Transport,
    id: u64,
    method: &str,
    params: &P,
    wait: Wait,
) -> Result<Value, RpcError> {
    let body = Request {
        jsonrpc: "2.0",
        id,
        method,
        params,
    };
    let mut sink = WipedBuf::with_capacity(REQUEST_BUF_CAPACITY);
    serde_json::to_writer(&mut sink, &body)
        .map_err(|e| RpcError::Transport(format!("serialize request: {e}")))?;
    let payload = sink.into_inner();

    // The response buffer holds cleartext secret material for some
    // methods (create_wallet returns the new BIP-39 mnemonic / raw seed).
    // Wrap it so the serialized bytes are wiped on drop (rule 35).
    let raw = match transport {
        #[cfg(unix)]
        Transport::Uds(path) => http_post_uds(path, &payload, wait)?,
        #[cfg(windows)]
        Transport::NamedPipe(name) => {
            // The pipe has no read timeout for either wait (see
            // `http_post_pipe`).
            let _ = wait;
            http_post_pipe(name, &payload)?
        }
        #[cfg(windows)]
        Transport::AccountPipe(record) => {
            // As the self-hosted pipe: no read timeout for either wait.
            let _ = wait;
            http_post_account_pipe(record, &payload)?
        }
        Transport::Http(http) => {
            // An external HTTP server's client has no read timeout for
            // either wait.
            let _ = wait;
            http.client.post(payload).map_err(RpcError::Transport)?
        }
    };

    let parsed: Value = serde_json::from_slice(&raw)
        .map_err(|e| RpcError::Transport(format!("malformed JSON-RPC response: {e}")))?;
    if let Some(err) = parsed.get("error") {
        return Err(RpcError::Rpc {
            code: err.get("code").and_then(Value::as_i64).unwrap_or(-32603),
            message: err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
                .to_owned(),
            data: err.get("data").cloned(),
        });
    }
    parsed
        .get("result")
        .cloned()
        .ok_or_else(|| RpcError::Transport("response missing 'result'".into()))
}

// ---------------------------------------------------------------------------
// HTTP transport
// ---------------------------------------------------------------------------

/// POST the JSON-RPC body over a Unix domain socket (HTTP/1.1,
/// `Connection: close`) and return the response body.
#[cfg(unix)]
fn http_post_uds(path: &Path, payload: &[u8], wait: Wait) -> Result<Zeroizing<Vec<u8>>, RpcError> {
    // Takes the caller's already-serialized bytes: `RpcSession::call` owns the
    // one `Zeroizing` buffer, so this helper cannot make a second copy of a
    // password or mnemonic even by accident.
    let mut stream = std::os::unix::net::UnixStream::connect(path).map_err(|e| {
        RpcError::Transport(format!(
            "cannot connect to wallet RPC socket {}: {e}",
            path.display()
        ))
    })?;
    // Bound an infinite hang against an untrusted `uds://` server that accepts
    // the request but never replies (self-hosted mode is trusted; this guards
    // the external `wallet-rpc-socket-file` path). A wait on the sync leg
    // has no read timeout: it takes as long as the chain it scans, and a
    // stop ends it on the server's side.
    let read_timeout = match wait {
        Wait::Bounded => Some(UDS_IO_TIMEOUT),
        Wait::OnTheLeg => None,
    };
    drop(stream.set_read_timeout(read_timeout));
    drop(stream.set_write_timeout(Some(UDS_IO_TIMEOUT)));
    http_post_over(&mut stream, payload)
}

/// POST the JSON-RPC body over the self-hosted named pipe (HTTP/1.1,
/// `Connection: close`) and return the response body.
///
/// `open_verified` is the only pipe-open path this crate has. It runs the
/// owner + integrity check and hands back a handle only if it passed, so the
/// request bytes below cannot reach a pipe that is not ours — that ordering
/// is the dial-side half of containment (`WINDOWS_WALLET_SUPPORT.md` §8.1),
/// not a courtesy check. No timeout, for the reason at [`UDS_IO_TIMEOUT`].
#[cfg(windows)]
fn http_post_pipe(name: &str, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, RpcError> {
    let mut pipe = shekyl_win_sec::open_verified(name)
        .map_err(|e| RpcError::Transport(format!("cannot connect to the wallet RPC pipe: {e}")))?;
    http_post_over(&mut pipe, payload)
}

/// POST the JSON-RPC body to this account's wallet server for the network
/// (`wallet-rpc-pipe`): read its record, refuse another sign-in session's
/// without dialling, and open the pipe through the peer check, as the
/// daemon's client reaches the owner's leg. No timeout, for the reason at
/// [`UDS_IO_TIMEOUT`].
#[cfg(windows)]
fn http_post_account_pipe(record: &Path, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, RpcError> {
    use shekyl_rpc_transport::pipe_rendezvous::{dial, DialFault};

    let mut pipe = dial(
        shekyl_rpc_rendezvous::RecordKind::WalletServer,
        record,
        None,
    )
    .map_err(|fault| {
        RpcError::Transport(match fault {
            DialFault::NotRunning => format!(
                "no shekyl-wallet-rpc of this account serves this network on its pipe \
                     (there is no record at {}); start one with rpc-pipe",
                record.display()
            ),
            DialFault::Stale => format!(
                "the wallet server's record {} names a pipe nothing listens on: the \
                     server stopped without removing it; start it again",
                record.display()
            ),
            DialFault::OtherSession => "this account's wallet server runs in another \
                     sign-in session, and only that session can reach it"
                .to_owned(),
            DialFault::NotARecord => {
                format!("{} is not a wallet server record", record.display())
            }
            DialFault::Refused(why) => {
                format!("the wallet server's pipe failed the owner check: {why}")
            }
            DialFault::Unreadable(why) | DialFault::Unreachable(why) => {
                format!("cannot connect to the wallet server's pipe: {why}")
            }
        })
    })?;
    http_post_over(&mut pipe, payload)
}

/// The `Connection: close` HTTP/1.1 exchange both local transports speak,
/// the one the daemon's owner's leg speaks too
/// ([`shekyl_rpc_transport::local::post_over`]): write the request, read to
/// EOF, parse. Takes the caller's already-serialized bytes and
/// re-serializes nothing (see [`RpcSession::call`]). The read buffer is
/// wiped on drop: the response can carry secret material (`create_wallet`
/// returns the seed).
fn http_post_over<S: Read + Write>(
    stream: &mut S,
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RpcError> {
    shekyl_rpc_transport::local::post_over(stream, payload).map_err(RpcError::Transport)
}

/// The accepted `wallet-rpc-endpoint` forms.
///
/// `Uds` exists only on Unix. That is the point, not a convenience: the
/// platform constraint used to live in the *implementation* of the transport
/// (`http_post_uds`), one layer below the type that selects it, so a `uds://`
/// URL parsed cleanly on Windows and failed later with something unhelpful.
/// With the variant gated, a Windows arm that returned `Uds` cannot compile
/// (`WINDOWS_WALLET_SUPPORT.md` §8.1, "the parse surface").
enum RpcUrlForm {
    /// A `uds://` socket path, guaranteed non-empty.
    #[cfg(unix)]
    Uds(PathBuf),
    /// This account's wallet server's record (`wallet-rpc-pipe`), at a
    /// path the configuration made: never a form anyone types.
    #[cfg(windows)]
    PipeRecord(PathBuf),
    /// An `http(s)://` URL with a non-empty host.
    Http,
}

/// The internal form `wallet-rpc-pipe` resolves to: the scheme, then the
/// record's path. Made by the configuration alone; no row takes a URL.
#[cfg(windows)]
pub const PIPE_RECORD_SCHEME: &str = "pipe-record://";

/// Parse `wallet-rpc-endpoint` into an accepted form, or explain why it is rejected.
///
/// **Single source of acceptance.** [`RpcSession::connect`] and
/// [`is_supported_rpc_url`] both route through this, so the two cannot disagree
/// about what is acceptable — previously they were only kept in step by a
/// comment and a test name. That gap was reachable: a hostless `http://`,
/// `http:///`, or `http://:29500` passed both the prefix check and `connect`,
/// which then returned `Ok` (the post-connect probe is best-effort and swallows
/// the failure) and left the operator to hit a confusing error later — while the
/// network-posture disclosure, parsing the same string properly, warned about an
/// endpoint with an empty host.
///
/// The host check reuses [`shekyl_rpc_transport::network_posture::host_of`] rather than a
/// second parser, for the same reason: one extractor cannot disagree with
/// itself about what a host is.
fn parse_rpc_url(rpc_url: &str) -> Result<RpcUrlForm, String> {
    if let Some(path) = rpc_url.strip_prefix("uds://") {
        return uds_form(path);
    }
    #[cfg(windows)]
    if let Some(record) = rpc_url.strip_prefix(PIPE_RECORD_SCHEME) {
        if record.is_empty() {
            return Err("the wallet server's record path must not be empty".into());
        }
        return Ok(RpcUrlForm::PipeRecord(PathBuf::from(record)));
    }
    if rpc_url.starts_with("http://") {
        if shekyl_rpc_transport::network_posture::host_of(rpc_url).is_empty() {
            return Err(format!(
                "invalid wallet-rpc-endpoint '{rpc_url}': missing host \
                 (expected http://host:port)"
            ));
        }
        return Ok(RpcUrlForm::Http);
    }
    Err(format!(
        "invalid wallet-rpc-endpoint '{rpc_url}': expected {ACCEPTED_RPC_URL_FORMS}"
    ))
}

/// What the rejection message offers, per platform.
#[cfg(unix)]
const ACCEPTED_RPC_URL_FORMS: &str = "http://host:port, or uds:///path/to.sock";
/// What the rejection message offers, per platform.
#[cfg(windows)]
const ACCEPTED_RPC_URL_FORMS: &str = "http://host:port (uds:// is Unix-only; use wallet-rpc-pipe \
     for this account's server, or leave wallet-rpc-endpoint unset to self-host)";

/// The `uds://` form on Unix: a non-empty socket path.
#[cfg(unix)]
fn uds_form(path: &str) -> Result<RpcUrlForm, String> {
    if path.is_empty() {
        return Err("wallet-rpc-socket-file must not be empty".into());
    }
    Ok(RpcUrlForm::Uds(PathBuf::from(path)))
}

/// The `uds://` form on Windows: refused, naming the platform.
///
/// [`RpcUrlForm`] has no `Uds` variant here, so this arm *cannot* hand back a
/// transport the platform lacks — the parse surface that
/// `WINDOWS_WALLET_SUPPORT.md` §8.1 found invisible to the compiler is now a
/// compile error for anyone who adds one. The message says what works
/// instead (rule 82): this account's server on its pipe, self-hosting, or
/// an address.
#[cfg(windows)]
fn uds_form(_path: &str) -> Result<RpcUrlForm, String> {
    Err(
        "wallet-rpc-socket-file is not available on Windows: a Unix domain socket has \
         no Windows form. Use wallet-rpc-pipe for this account's server, leave it unset \
         to self-host the wallet RPC in-process, or name wallet-rpc-endpoint for an \
         external server."
            .into(),
    )
}

/// Whether `rpc_url` is a form [`RpcSession::connect`] accepts. The
/// network-posture disclosure gates on this so it never warns about an endpoint
/// `connect` will immediately reject — no connection is opened, so there is
/// nothing to disclose.
#[must_use]
pub fn is_supported_rpc_url(rpc_url: &str) -> bool {
    parse_rpc_url(rpc_url).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wait the user's own stop ended says it stopped at their request
    /// and kept what it scanned; the server's `-29204` text, written for a
    /// wallet closing under a client, is not shown for it. Any other
    /// failure, and `-29204` without a stop, keeps the context and the
    /// server's words. Red edit: report every failure as `context: err`.
    #[test]
    fn a_wait_the_user_stopped_reads_as_stopped_not_failed() {
        let cancelled = RpcError::Rpc {
            code: wire(WalletRpcErrorCode::RefreshCancelled),
            message: "the refresh was cancelled before it completed".into(),
            data: None,
        };
        let stopped = sync_wait::failure_text(true, "Refresh failed", &cancelled);
        assert_eq!(stopped, sync_wait::STOPPED_AT_REQUEST);
        assert!(!stopped.contains("failed"), "{stopped}");

        let closed_under = sync_wait::failure_text(false, "Refresh failed", &cancelled);
        assert!(closed_under.starts_with("Refresh failed: the refresh was cancelled"));

        let unreachable = RpcError::Rpc {
            code: wire(WalletRpcErrorCode::DaemonUnreachable),
            message: "the daemon did not answer".into(),
            data: None,
        };
        assert!(
            sync_wait::failure_text(true, "Refresh failed", &unreachable)
                .starts_with("Refresh failed: the daemon did not answer")
        );
    }

    /// A balance that falls short says by how much, from the refusal's data;
    /// one that gives no figures is shown as it came. Red edit: show the
    /// message alone.
    #[test]
    fn a_short_balance_says_how_much_is_missing() {
        let refused = |data| RpcError::Rpc {
            code: -29101,
            message: "insufficient funds".into(),
            data,
        };
        let short = refused(Some(
            json!({ "required": "9000000000", "shortfall": "1000000" }),
        ));
        let said = sync_wait::failure_text(false, "Failed to save the stake", &short);
        assert!(said.contains("9.000000000 SKL in all"), "{said}");
        assert!(said.contains("0.001000000 SKL more"), "{said}");
        let bare = sync_wait::failure_text(false, "Failed", &refused(None));
        assert_eq!(bare, "Failed: insufficient funds (code -29101)");
    }

    /// The line claims a save only when the close succeeded. Red edit: one
    /// sentence for every [`WalletClose`].
    #[test]
    fn the_closed_output_line_matches_the_wallet_close() {
        assert!(WalletClose::Saved
            .closed_output_line()
            .contains("the open wallet was closed and saved"));
        assert!(WalletClose::Failed
            .closed_output_line()
            .contains("could not be closed"));
        assert!(!WalletClose::Failed
            .closed_output_line()
            .contains("was closed and saved"));
        assert!(!WalletClose::NotOpen.closed_output_line().contains("wallet"));
        assert!(WalletClose::NotOpen
            .closed_output_line()
            .contains("the session ended"));
    }

    #[test]
    fn connect_rejects_unknown_scheme() {
        assert!(RpcSession::connect("ftp://host", None, false).is_err());
        assert!(RpcSession::connect("uds://", None, false).is_err());
        // Hostless HTTP(S) forms are rejected up front rather than returning
        // Ok and failing later: the post-connect probe is best-effort and
        // swallows the failure, so a malformed URL would otherwise surface as
        // a confusing error at the first real command — and would reach the
        // network-posture disclosure as an empty host.
        for bad in ["http://", "http:///", "http://:29500"] {
            let err = RpcSession::connect(bad, None, false)
                .err()
                .unwrap_or_else(|| panic!("hostless '{bad}' must be rejected"));
            assert!(err.contains("missing host"), "{bad}: {err}");
        }
        assert!(RpcSession::connect("http://127.0.0.1:29500", None, false).is_ok());
        #[cfg(unix)]
        assert!(RpcSession::connect("uds:///tmp/x.sock", None, false).is_ok());
        // Windows has no `uds://` form. The rejection must name the platform
        // — "parses fine, fails at connect with something unhelpful" is the
        // outcome `WINDOWS_WALLET_SUPPORT.md` §8.1 gated the variant against.
        #[cfg(windows)]
        {
            let err = RpcSession::connect("uds:///tmp/x.sock", None, false)
                .err()
                .expect("uds:// must be rejected on Windows");
            assert!(err.contains("Windows"), "{err}");
            for works in ["wallet-rpc-pipe", "leave it unset", "wallet-rpc-endpoint"] {
                assert!(
                    err.contains(works),
                    "the rejection must say what works ({works}): {err}"
                );
            }
        }
        // A well-formed SOCKS proxy builds the agent (reachability is not
        // checked at connect time — the open-state probe is best-effort).
        assert!(RpcSession::connect(
            "http://127.0.0.1:29500",
            Some("socks5://127.0.0.1:9050"),
            false
        )
        .is_ok());
    }

    #[test]
    fn is_supported_rpc_url_tracks_connect_accepted_forms() {
        // Accepted forms match connect_rejects_unknown_scheme above.
        assert!(is_supported_rpc_url("http://host:1"));
        assert!(!is_supported_rpc_url("https://host:1"));
        #[cfg(unix)]
        assert!(is_supported_rpc_url("uds:///tmp/x.sock"));
        #[cfg(windows)]
        assert!(!is_supported_rpc_url("uds:///tmp/x.sock"));
        // Rejected: empty uds path, unknown scheme, bare host:port, and any
        // hostless HTTP(S) form. This tracks `connect` by construction now —
        // both route through `parse_rpc_url` — so this test documents the rule
        // rather than being the thing that keeps the two in step.
        assert!(!is_supported_rpc_url("uds://"));
        assert!(!is_supported_rpc_url("ftp://host"));
        for bad in ["http://", "http:///", "http://:29500"] {
            assert!(
                !is_supported_rpc_url(bad),
                "hostless '{bad}' must be rejected"
            );
        }
        assert!(!is_supported_rpc_url("host:11028"));
    }

    /// **The reason this PR is not a nine-site edit.** Each secret-bearing
    /// call used to build a `serde_json::Value`, which allocates a `String`
    /// copy of the password (or mnemonic) on the heap and drops it without
    /// wiping — `Value` has no `Zeroize`, and nothing in the type system says
    /// it should. The nine sites were fixed by routing every one through a
    /// borrowed [`params`] shape; this test is what stops a tenth from
    /// appearing, because the next author will reach for `json!` exactly the
    /// way the first nine did.
    ///
    /// The needle is the JSON *key* form — `"password":` and friends — since
    /// that is what a `json!` object literal produces regardless of how the
    /// macro call is wrapped across lines. Needles are assembled with
    /// `concat!` so this test's own text cannot satisfy them.
    #[test]
    fn no_secret_ever_travels_through_a_json_value() {
        // Every file that sends a secret-bearing request. A new one must be
        // added here; the FOLLOWUPS entry undercounted precisely because no
        // such list existed. Startup holds the password and hands it to the
        // command layer; the request is built in the files below.
        let senders = [
            (
                "commands/lifecycle.rs",
                include_str!("commands/lifecycle.rs"),
            ),
            (
                "commands/staking_ask.rs",
                include_str!("commands/staking_ask.rs"),
            ),
            ("commands/scripted.rs", include_str!("commands/scripted.rs")),
        ];

        // `change_password` carries two secrets under two keys, which is why a
        // gate written against the single literal "password" would have let
        // that site through.
        let forbidden_json_fields = [
            concat!("\"pass", "word\":"),
            concat!("\"old_pass", "word\":"),
            concat!("\"new_pass", "word\":"),
            concat!("\"mne", "monic\":"),
        ];

        // The NEGATIVE needles run over every `.rs` in the crate, not just the
        // list. The regression this gate names — "the next author will reach
        // for `json!` exactly the way the first nine did" — produces a file
        // that sends a secret and uses no params shape at all, so a list the
        // author must remember to extend is blind to it by construction, and
        // so is any completeness check written over `params::` (that measures
        // which files already did the right thing, not which ones send
        // secrets). Over-inclusion is the safe direction here: these needles
        // are negative, so scanning too much is a false RED, never a false
        // green. Comment-only lines are dropped because this file's own doc
        // comment spells `"password":` while explaining the needle.
        let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut walked: std::collections::BTreeSet<String> = Default::default();
        let mut stack = vec![src_root.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("the crate's src/ is readable") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let rel = path
                        .strip_prefix(&src_root)
                        .expect("walked under src/")
                        .to_string_lossy()
                        .replace('\\', "/");
                    let text = std::fs::read_to_string(&path).expect("read source");
                    let code: String = text
                        .lines()
                        .filter(|l| !l.trim_start().starts_with("//"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    for field in forbidden_json_fields {
                        assert!(
                            !code.contains(field),
                            "{rel} builds a JSON object with {field} — a secret in \
                             a serde_json::Value is a heap copy that never gets \
                             wiped. Send it through a borrowed rpc_client::params \
                             shape instead."
                        );
                    }
                    walked.insert(rel);
                }
            }
        }

        // Rule 47, and the cross-check the two instruments need: a walk that
        // silently stopped reaching files would pass every assertion above. The
        // hand-written list is the known-good population, so the walk must
        // contain all of it — if it ever doesn't, the walk is broken, not the
        // list.
        for (name, src) in senders {
            assert!(
                walked.contains(name),
                "the src/ walk no longer reaches {name}, so its negative needles \
                 above proved nothing — fix the walk before trusting this gate"
            );
            assert!(
                src.contains(concat!("par", "ams::")),
                "{name} is listed as a secret-bearing sender but no longer uses \
                 a params shape — either it stopped sending secrets (drop it \
                 from this list) or it regressed"
            );
        }
    }

    /// The envelope must serialize once, into the wiped buffer. If `call`
    /// ever routes through `Value` again, every borrowed `params` shape above
    /// silently becomes decorative — the copy just moves one frame inward.
    #[test]
    fn call_serializes_the_request_straight_into_a_wiped_buffer() {
        // `split_once`, not `split(..).next()`: the latter cannot return
        // `None`, so its `expect` was decorative — if the delimiter ever
        // drifted, the whole file (this test module included) would flow into
        // the assertions and the gate would keep passing on its own text.
        // This form fails loudly on the drift instead.
        let (production, _tests) = include_str!("rpc_client.rs")
            .split_once("\n#[cfg(test)]\nmod tests {")
            .expect("rpc_client.rs must keep its production section separable from its tests");

        // Whitespace removed, so the pin describes the *code* and not one
        // rustfmt layout of it. Matching an exact indentation would fail the
        // day `call` moves out of the impl or a line settles differently —
        // and it would fail accusing the author of reintroducing a secret
        // copy they never touched. A gate that cries wolf gets deleted, and
        // then it guards nothing.
        let flat: String = production.chars().filter(|c| !c.is_whitespace()).collect();

        assert!(
            flat.contains(concat!("serde_json::", "to_writer(&mutsink,&body)")),
            "call must serialize *into* the wiped sink. Anything that returns a \
             buffer and wraps it afterwards leaves the secret in a bare \
             allocation first — which is what rule 35 forbids at point of \
             creation, and what leaves seed bytes in released heap when the \
             buffer grows"
        );
        // The two ways the destination gets lost. `to_vec` builds the buffer
        // bare and wraps it after; `to_value` reintroduces the `Value` copy
        // the params shapes exist to avoid. Note the prose above deliberately
        // never spells either path in full, so these needles cannot be
        // satisfied by a doc comment describing the very thing they forbid.
        for forbidden in [
            concat!("serde_json::", "to_vec"),
            concat!("serde_json::", "to_value"),
        ] {
            assert!(
                !flat.contains(forbidden),
                "the request must not travel through {forbidden} — that is an \
                 allocation this crate cannot wipe, and routing through it \
                 makes every borrowed params shape decorative"
            );
        }

        // Deliberately NOT asserted here: that the transport helpers take
        // `&[u8]` rather than `&Value`. The compiler already rejects that
        // change (`call` hands them a `Zeroizing<Vec<u8>>`), and a test that
        // restates a type error is noise that later readers must maintain.
    }

    /// Hand-rolled growth is the price of wiping what we outgrow, and the
    /// risk it introduces is a content bug rather than a leak — the wiping
    /// itself is `Zeroizing`'s contract, but copying the old buffer forward
    /// correctly is ours. Write in many small chunks so the buffer crosses
    /// several growths mid-stream.
    #[test]
    fn wiped_buf_preserves_content_across_repeated_growth() {
        let mut buf = WipedBuf::with_capacity(4);
        let mut expected = Vec::new();
        for i in 0..500u32 {
            let chunk = format!("{i},");
            buf.write_all(chunk.as_bytes()).expect("sink never fails");
            expected.extend_from_slice(chunk.as_bytes());
        }
        let got = buf.into_inner();
        assert_eq!(
            got.as_slice(),
            expected.as_slice(),
            "growth must carry every earlier byte forward intact"
        );
    }

    /// The sink must be usable as a serde_json destination, and must hold the
    /// request the transports are about to send — if `to_writer` and the sink
    /// disagreed about `write`'s contract, `call` would ship a truncated body.
    #[test]
    fn wiped_buf_round_trips_a_request_larger_than_its_capacity() {
        let long_mnemonic = vec!["abandon"; 25].join(" ");
        let body = Request {
            jsonrpc: "2.0",
            id: 7,
            method: "restore_wallet",
            params: params::Restore {
                name: "wallet",
                password: "hunter2",
                mnemonic: &long_mnemonic,
                restore_height: 0,
            },
        };

        // Deliberately smaller than the payload, so the growth path runs.
        let mut sink = WipedBuf::with_capacity(8);
        serde_json::to_writer(&mut sink, &body).expect("envelope serializes");
        let payload = sink.into_inner();

        assert!(
            payload.len() > 8,
            "the fixture must actually exercise growth"
        );
        let parsed: Value = serde_json::from_slice(&payload).expect("valid JSON out");
        assert_eq!(parsed["params"]["mnemonic"], long_mnemonic);
        assert_eq!(parsed["method"], "restore_wallet");
    }
}
