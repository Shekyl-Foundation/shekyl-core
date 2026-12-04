// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stand-in node on "this computer", for tests (`test-override` only).
//!
//! A test that needs a daemon to answer with canned replies serves them on
//! the owner's leg, the door a wallet on this computer uses (RT-15): a Unix
//! socket bound through [`crate::listen::bind_owner_only_socket`], or on
//! Windows the owner's pipe ([`shekyl_win_sec::OwnerOnlyPipeListener`]) and
//! the rendezvous record that names it, as the daemon publishes them. The
//! client dials it through [`LocalTarget::test_override`] and its own peer
//! check, so a test passes through the door a binary has. No production
//! client builds a plaintext target (RT-W12 D1).
//!
//! The owner's leg is one connection per call (`Connection: close`), so the
//! handler answers one request per connection.

use std::path::Path;
use std::sync::Arc;

use shekyl_network::Network;
use shekyl_rpc_rendezvous::Instance;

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
        Self { target, _dir: dir }
    }

    /// "This computer" with no node running: the place exists and nothing
    /// is there, so a call fails as the owner leg's not-running fault.
    #[must_use]
    pub fn absent(network: Network) -> Self {
        let (dir, target) = place(network);
        Self { target, _dir: dir }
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

/// The request a head and the bytes after it hold, once `Content-Length`
/// bytes of body are in; `None` while more are needed.
fn parse(buf: &[u8]) -> Option<Request> {
    let end = buf.windows(HEAD_END.len()).position(|w| w == HEAD_END)?;
    let head = std::str::from_utf8(&buf[..end]).ok()?;
    let path = head.split_whitespace().nth(1)?.to_owned();
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let body = buf.get(end + HEAD_END.len()..end + HEAD_END.len() + length)?;
    Some(Request {
        path,
        body: body.to_vec(),
    })
}

#[cfg(unix)]
fn serve_at(socket: &Path, handler: Arc<Handler>) {
    use std::io::{Read, Write};

    let listener = crate::listen::bind_owner_only_socket(socket)
        .expect("the owner socket binds")
        .into_std();
    // The bind hands back a non-blocking listener, for a runtime; this
    // serving thread blocks in `accept`.
    listener.set_nonblocking(false).expect("a blocking accept");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let handler = Arc::clone(&handler);
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let request = loop {
                    if let Some(request) = parse(&buf) {
                        break request;
                    }
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                // One write, so a client that hangs up after the head never
                // turns the body's write into a reset.
                drop(stream.write_all(&handler(&request)));
            });
        }
    });
}

#[cfg(windows)]
fn serve_at(record: &Path, handler: Arc<Handler>) {
    use rand_core::{OsRng, RngCore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("a test runtime");
    let mut listener = {
        let _serving = runtime.enter();
        shekyl_win_sec::OwnerOnlyPipeListener::bind(pipe.clone()).expect("the owner pipe binds")
    };
    let bytes = shekyl_rpc_rendezvous::Record {
        pipe,
        session: session.as_str().to_owned(),
    }
    .bytes();
    shekyl_os_account::private_file::write_private(record, &bytes)
        .expect("the rendezvous record is written");
    std::thread::spawn(move || {
        runtime.block_on(async move {
            loop {
                let Ok(mut pipe) = listener.accept().await else {
                    return;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 8192];
                    let request = loop {
                        if let Some(request) = parse(&buf) {
                            break request;
                        }
                        match pipe.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    drop(pipe.write_all(&handler(&request)).await);
                    drop(pipe.shutdown().await);
                });
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request split across reads is whole only with its body in.
    #[test]
    fn a_request_is_whole_once_its_body_is_in() {
        let wire = b"POST /json_rpc HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody";
        assert_eq!(parse(&wire[..wire.len() - 1]), None);
        assert_eq!(
            parse(wire),
            Some(Request {
                path: "/json_rpc".into(),
                body: b"body".to_vec(),
            })
        );
    }
}
