// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stand-in node on "this computer", for tests (`test-override` only).
//!
//! A test that needs a daemon to answer with canned replies serves them on
//! the owner's leg, the door a wallet on this computer uses (RT-15): a Unix
//! socket bound through [`shekyl_owner_socket::bind_owner_only_socket`], or on
//! Windows the owner's pipe ([`shekyl_win_sec::OwnerOnlyPipeListener`]) and
//! the rendezvous record that names it, as the daemon publishes them. The
//! client dials it through [`LocalTarget::test_override`] and its own peer
//! check, so a test passes through the door a binary has. No production
//! client builds a plaintext target (RT-W12 D1).
//!
//! The owner's leg is one connection per call (`Connection: close`), so the
//! handler answers one request per connection. Both doors share one reader:
//! it assembles one request up to a named ceiling, writes the handler's
//! bytes, and closes. Binding and accepting are the platform's.

use std::path::Path;
use std::sync::Arc;

use shekyl_network::Network;
use shekyl_rpc_rendezvous::Instance;

use shekyl_rpc_types::kinds::{Height, Integer};
use shekyl_rpc_types::method::RpcMethod;
use shekyl_rpc_types::nullable::Nullable;
use shekyl_rpc_types::{
    genesis_hash_for, wire, HashHex, CONSENSUS_CONSTANTS_DIGEST_HASH, CORE_RPC_VERSION,
};

use crate::local::{self, LocalRpc, LocalTarget};
use crate::{DaemonTarget, DaemonTransport};

/// One request a fake node received: its path and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The request target, `/json_rpc` for a JSON-RPC call.
    pub path: String,
    /// The body, as sent.
    pub body: Vec<u8>,
}

/// A `200 OK` JSON response carrying `body`, as the daemon frames one.
#[must_use]
pub fn ok_json(body: &[u8]) -> Vec<u8> {
    response("200 OK", body)
}

/// A response with `status` (`"404 Not Found"`, …) and a JSON `body`.
#[must_use]
pub fn response(status: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// The handler: the raw bytes written back for one request. A handler
/// that returns nothing closes the connection unanswered.
pub type Handler = dyn Fn(&Request) -> Vec<u8> + Send + Sync;

/// A node on this computer's owner leg that answers with `handler`, or
/// none at all ([`Self::absent`]). Dropping it removes its directory; the
/// serving thread ends with the test process.
pub struct FakeOwner {
    target: LocalTarget,
    _dir: tempfile::TempDir,
    /// Held calls wait for this to close ([`Self::stalling`]).
    _release: Option<std::sync::mpsc::Sender<()>>,
}

impl FakeOwner {
    /// A node of `network` serving `handler` on the owner's leg.
    ///
    /// # Panics
    ///
    /// The leg cannot be bound: a test setup fault.
    #[must_use]
    pub fn serve(
        network: Network,
        handler: impl Fn(&Request) -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        let (dir, target) = place(network);
        let rendezvous = target.path().expect("a test target names its rendezvous");
        serve_at(rendezvous, Arc::new(handler));
        Self {
            target,
            _dir: dir,
            _release: None,
        }
    }

    /// A node of `network` holding a chain of `count` blocks, in `state`.
    /// It answers the identity handshake (`version`), `daemon_status` and
    /// `chain_height`, and refuses every other call, blocks included, so
    /// every scan here fails: a wallet restored at `count` is at the node's
    /// tip, and one behind it stays behind, its scans failing.
    ///
    /// # Panics
    ///
    /// `count` is zero (a chain holds genesis at least), or the leg cannot
    /// be bound: a test setup fault.
    #[must_use]
    pub fn holding(network: Network, count: u64, state: ChainState) -> Self {
        let refused = serde_json::json!({"jsonrpc": "2.0", "id": "0", "error": {
            "code": -32601, "message": "not served by this stand-in"
        }})
        .to_string();
        Self::with_chain(network, count, state, move || ok_json(refused.as_bytes()))
    }

    /// [`Self::holding`] for a synchronized node that holds every other call
    /// open instead of refusing it, until the node is dropped: a scan here
    /// starts and neither moves on nor fails, so a wallet behind this node
    /// is one whose catch-up is in flight.
    ///
    /// # Panics
    ///
    /// As [`Self::holding`].
    #[must_use]
    pub fn stalling(network: Network, count: u64) -> Self {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        let mut node = Self::with_chain(network, count, ChainState::Synchronized, move || {
            // Nothing is ever sent: the wait ends when the node drops its
            // sender. The call then closes unanswered.
            let held = held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _dropped = held.recv();
            Vec::new()
        });
        node._release = Some(release);
        node
    }

    /// A node of `network` with a chain of `count` blocks in `state`, which
    /// answers every call it does not serve with `other`.
    fn with_chain(
        network: Network,
        count: u64,
        state: ChainState,
        other: impl Fn() -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        let newest = count
            .checked_sub(1)
            .expect("a chain holds genesis at least");
        let version = Self::version_reply(network, newest);
        let status = status_reply(newest, state);
        let height = height_reply(newest);
        let asks = |name: &str| format!("\"method\":\"{name}\"");
        let version_call = asks(<wire::Version as RpcMethod>::NAME);
        let status_call = asks(<wire::DaemonStatus as RpcMethod>::NAME);
        let height_call = asks(<wire::ChainHeight as RpcMethod>::NAME);
        Self::serve(network, move |request| {
            let body = String::from_utf8_lossy(&request.body);
            let reply = if body.contains(&version_call) {
                &version
            } else if body.contains(&status_call) {
                &status
            } else if body.contains(&height_call) {
                &height
            } else {
                return other();
            };
            ok_json(reply.as_bytes())
        })
    }

    /// The identity handshake's reply from a node of `network` whose newest
    /// block is `newest`.
    fn version_reply(network: Network, newest: u64) -> String {
        let reply = wire::chain::Version {
            version: Integer(u64::from(CORE_RPC_VERSION)),
            tagged: false,
            height: Height(newest),
            target_height: Nullable(None),
            consensus_digest: CONSENSUS_CONSTANTS_DIGEST_HASH,
            network,
            genesis: HashHex::from_bytes(genesis_hash_for(network)),
        };
        serde_json::json!({"jsonrpc": "2.0", "id": "0", "result": reply}).to_string()
    }

    /// "This computer" with no node running: the place exists and nothing
    /// is there, so a call fails as the owner leg's not-running fault.
    #[must_use]
    pub fn absent(network: Network) -> Self {
        let (dir, target) = place(network);
        Self {
            target,
            _dir: dir,
            _release: None,
        }
    }

    /// The owner leg's target.
    #[must_use]
    pub fn target(&self) -> LocalTarget {
        self.target.clone()
    }

    /// The wallet's configuration for this node.
    #[must_use]
    pub fn daemon(&self) -> DaemonTarget {
        DaemonTarget::Owner(self.target())
    }

    /// The owner leg's transport to this node, each call bounded by
    /// [`local::CALL_WITHIN`]. Nothing dials until a call; a transport kept
    /// past the [`FakeOwner`] reaches nothing, as a node that stopped.
    #[must_use]
    pub fn transport(&self) -> DaemonTransport {
        DaemonTransport::ThisComputer(LocalRpc::within(self.target(), local::CALL_WITHIN))
    }
}

/// Whether a stand-in node's chain is a tip ([`FakeOwner::holding`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainState {
    /// The node says it is synchronized: its newest block is the tip.
    Synchronized,
    /// The node is still catching up to a peer's longer chain: it has no
    /// tip to give.
    Syncing,
}

/// The blocks a syncing stand-in says its peer's chain holds past its own.
const SYNCING_GAP: u64 = 10_000;

/// `daemon_status` from a node whose newest block is `newest`, with the
/// health and chain parts.
fn status_reply(newest: u64, state: ChainState) -> String {
    let synchronized = state == ChainState::Synchronized;
    let target = if synchronized {
        serde_json::Value::Null
    } else {
        serde_json::json!(newest.saturating_add(SYNCING_GAP))
    };
    let status = serde_json::json!({
        "height": newest,
        "hash": "b1".repeat(32),
        "target_height": target,
        "synchronized": synchronized,
        "syncing": !synchronized,
        "offline": false,
        "degraded": false,
        "peered": true,
        "hiding": false,
        "writer": {"live": null},
        "protocol_version": 3,
        "difficulty": "0x1",
        "difficulty_cumulative": format!("{:#x}", newest.saturating_add(1)),
        "block_spacing": 120,
        "tx_count": 0,
        "block_weight_max": 600_000,
        "block_weight_median": 300_000,
        "time_adjusted": 1_700_000_000_u64,
        "emission": "0",
        "emission_multiplier": 1_000_000,
        "burn": 0,
        "burn_total": "0",
        "stake_share": 0,
        "grant": ["health", "chain"],
    });
    serde_json::json!({"jsonrpc": "2.0", "id": "0", "result": status}).to_string()
}

/// `chain_height` from a node whose newest block is `newest`.
fn height_reply(newest: u64) -> String {
    let tip =
        serde_json::json!({"height": newest, "hash": "b1".repeat(32), "writer": {"live": null}});
    serde_json::json!({"jsonrpc": "2.0", "id": "0", "result": tip}).to_string()
}

/// A private directory, short enough for the socket path limit (104 bytes
/// on macOS), and the target whose rendezvous is in it.
fn place(network: Network) -> (tempfile::TempDir, LocalTarget) {
    let mut builder = tempfile::Builder::new();
    builder.prefix("shk-owner-");
    #[cfg(unix)]
    let dir = builder.tempdir_in("/tmp");
    #[cfg(not(unix))]
    let dir = builder.tempdir();
    let dir = dir.expect("a private test directory");
    // The owner's socket binds only in a directory nobody else can enter,
    // as the daemon's own rendezvous directory is; a temporary directory
    // is created at the umask's mode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("the test directory is the owner's alone");
    }
    let target = LocalTarget::test_override(network, &Instance::Default, Some(dir.path()), None);
    (dir, target)
}

/// The end of the request head.
const HEAD_END: &[u8] = b"\r\n\r\n";

/// A request head that has not ended by here is not one request.
const HEAD_LIMIT: usize = 8 * 1024;

/// A request body. The daemon's door caps a body at 10 MiB
/// (`shekyl_daemon_rpc::middleware::DEFAULT_BODY_LIMIT`); this stand-in
/// stops at the same width, so a body that door accepts fits and a
/// `Content-Length` past it is not assembled.
const BODY_LIMIT: usize = 10 * 1024 * 1024;

/// Bytes held for one request: its head, including the blank line, then its body.
const REQUEST_LIMIT: usize = HEAD_LIMIT + BODY_LIMIT;

/// How many bytes one read asks for.
const READ_CHUNK: usize = 8 * 1024;

/// Where assembly of one request stands.
enum Assemble {
    /// The head and the body it names are in.
    Request(Request),
    /// The bytes so far are a prefix of a request inside the ceiling.
    NeedMore,
    /// The bytes are not one request this stand-in answers.
    Refuse,
}

/// The request `buf` holds, or why it does not yet.
fn assemble(buf: &[u8]) -> Assemble {
    // The head, blank line included, fits in HEAD_LIMIT. A delimiter that
    // would finish past that is not a request, and neither is a head that
    // fills the ceiling without one.
    let Some(end) = buf
        .windows(HEAD_END.len())
        .position(|window| window == HEAD_END)
    else {
        return if buf.len() >= HEAD_LIMIT {
            Assemble::Refuse
        } else {
            Assemble::NeedMore
        };
    };
    let Some(body_at) = end.checked_add(HEAD_END.len()) else {
        return Assemble::Refuse;
    };
    if body_at > HEAD_LIMIT {
        return Assemble::Refuse;
    }
    let Ok(head) = std::str::from_utf8(&buf[..end]) else {
        return Assemble::Refuse;
    };
    let Some(path) = head.split_whitespace().nth(1) else {
        return Assemble::Refuse;
    };
    let Some(length) = declared_body_len(head) else {
        return Assemble::Refuse;
    };
    let Some(total) = body_at.checked_add(length) else {
        return Assemble::Refuse;
    };
    if total > REQUEST_LIMIT {
        return Assemble::Refuse;
    }
    match buf.get(body_at..total) {
        Some(body) => Assemble::Request(Request {
            path: path.to_owned(),
            body: body.to_vec(),
        }),
        None => Assemble::NeedMore,
    }
}

/// The body's length. No `Content-Length` is an empty body, as a request
/// with no length has no body. A length that does not parse, a second
/// length, or a length past [`BODY_LIMIT`] is not a request: this stand-in
/// does not guess which length the caller meant.
fn declared_body_len(head: &str) -> Option<usize> {
    let mut found = None;
    for line in head.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("content-length") {
            continue;
        }
        if found.is_some() {
            return None;
        }
        let length = value.trim().parse::<usize>().ok()?;
        if length > BODY_LIMIT {
            return None;
        }
        found = Some(length);
    }
    Some(found.unwrap_or(0))
}

/// Read one request, or nothing when the peer closes or the bytes are past
/// the ceiling.
async fn read_request<S>(stream: &mut S) -> Option<Request>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        match assemble(&buf) {
            Assemble::Request(request) => return Some(request),
            Assemble::Refuse => return None,
            Assemble::NeedMore => {}
        }
        let room = REQUEST_LIMIT.saturating_sub(buf.len());
        if room == 0 {
            return None;
        }
        let take = READ_CHUNK.min(room);
        match stream.read(&mut chunk[..take]).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// One connection: read one request, write the handler's bytes, close.
/// An empty reply closes unanswered. One write, so a client that hangs up
/// after the head never turns a second write into a reset.
async fn exchange<S>(mut stream: S, handler: Arc<Handler>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    // A handler may block (a test holding one reply): it runs off the
    // serving runtime, so the node answers its other connections meanwhile.
    // A handler that panics closes the connection unanswered.
    let Ok(bytes) = tokio::task::spawn_blocking(move || handler(&request)).await else {
        return;
    };
    if !bytes.is_empty() {
        drop(stream.write_all(&bytes).await);
    }
    drop(stream.shutdown().await);
}

/// The runtime the listener registers with. The bind, or the hand-off of a
/// listener bound without a runtime, happens while this runtime is entered,
/// and the runtime then moves to the detached thread that drives it.
fn serving_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("a test runtime")
}

/// Drive `served` until it ends. The thread is detached: dropping the
/// [`FakeOwner`] removes the directory and does not join the thread, which
/// ends with the test process.
fn detach(
    runtime: tokio::runtime::Runtime,
    served: impl std::future::Future<Output = ()> + Send + 'static,
) {
    std::thread::spawn(move || {
        runtime.block_on(served);
    });
}

#[cfg(unix)]
fn serve_at(socket: &Path, handler: Arc<Handler>) {
    let bound =
        shekyl_owner_socket::bind_owner_only_socket(socket).expect("the owner socket binds");
    let runtime = serving_runtime();
    // The bind is a non-blocking listener with no runtime of its own. It
    // registers with the reactor that serves it, the hand-off the daemon's
    // owner socket uses.
    let listener = {
        let _serving = runtime.enter();
        bound
            .into_tokio()
            .expect("the runtime takes the owner socket")
    };
    detach(runtime, async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                exchange(stream, handler).await;
            });
        }
    });
}

#[cfg(windows)]
fn serve_at(record: &Path, handler: Arc<Handler>) {
    use rand_core::{OsRng, RngCore};

    let mut draw = [0u8; 16];
    OsRng.fill_bytes(&mut draw);
    let pipe = format!(
        "{}{}",
        shekyl_rpc_rendezvous::PIPE_PREFIX,
        hex::encode(draw)
    );
    let session = shekyl_win_sec::current_logon_sid().expect("this logon session");
    // The pipe registers with the reactor that serves it, so it binds
    // inside the serving runtime: a synchronous test has no runtime of its
    // own on this thread.
    let runtime = serving_runtime();
    let listener = {
        let _serving = runtime.enter();
        shekyl_win_sec::OwnerOnlyPipeListener::bind(pipe.clone()).expect("the owner pipe binds")
    };
    let bytes = shekyl_rpc_rendezvous::Record {
        kind: shekyl_rpc_rendezvous::RecordKind::Owner,
        pipe,
        session: session.as_str().to_owned(),
    }
    .bytes();
    shekyl_os_account::private_file::write_private(record, &bytes)
        .expect("the rendezvous record is written");
    detach(runtime, async move {
        let mut listener = listener;
        loop {
            let Ok(pipe) = listener.accept().await else {
                return;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                exchange(pipe, handler).await;
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{assemble, Assemble, Request, BODY_LIMIT, HEAD_LIMIT};

    /// A request split across reads is whole only with its body in.
    #[test]
    fn a_request_is_whole_once_its_body_is_in() {
        let wire = b"POST /json_rpc HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody";
        assert!(matches!(
            assemble(&wire[..wire.len() - 1]),
            Assemble::NeedMore
        ));
        assert!(matches!(
            assemble(wire),
            Assemble::Request(Request { path, body })
                if path == "/json_rpc" && body == b"body"
        ));
    }

    /// A declared body past the ceiling is refused before any of it is read.
    /// A head that fills its own ceiling, and a second length, are not a
    /// request either.
    #[test]
    fn a_request_past_the_ceiling_is_refused() {
        let over = format!(
            "POST /json_rpc HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            BODY_LIMIT + 1
        );
        assert!(matches!(assemble(over.as_bytes()), Assemble::Refuse));

        let full = vec![b'P'; HEAD_LIMIT];
        assert!(matches!(assemble(&full), Assemble::Refuse));
        assert!(matches!(
            assemble(&full[..HEAD_LIMIT - 1]),
            Assemble::NeedMore
        ));

        let twice = b"POST /json_rpc HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx";
        assert!(matches!(assemble(twice), Assemble::Refuse));
    }

    /// The shared reader answers on the owner's socket: one request in, the
    /// handler's bytes back, then the write side closes. Red edit: keep a
    /// platform's own read loop, and this is the loop that drifts.
    #[cfg(unix)]
    #[test]
    fn the_stand_in_answers_one_request_on_the_owner_socket() {
        use std::io::{Read, Write};

        let node = super::FakeOwner::serve(shekyl_network::Network::Regtest, |request| {
            assert_eq!(request.path, "/json_rpc");
            assert_eq!(request.body, b"{}");
            super::ok_json(br#"{"ok":true}"#)
        });
        let target = node.target();
        let path = target.path().expect("the rendezvous is the socket");
        let mut stream = std::os::unix::net::UnixStream::connect(path).expect("the socket accepts");
        let bound = std::time::Duration::from_secs(5);
        stream.set_read_timeout(Some(bound)).expect("a read bound");
        stream
            .set_write_timeout(Some(bound))
            .expect("a write bound");
        stream
            .write_all(b"POST /json_rpc HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
            .expect("the request is written");
        let mut got = Vec::new();
        stream.read_to_end(&mut got).expect("the reply closes");
        let text = String::from_utf8(got).expect("the reply is text");
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains(r#"{"ok":true}"#), "{text}");
    }
}
