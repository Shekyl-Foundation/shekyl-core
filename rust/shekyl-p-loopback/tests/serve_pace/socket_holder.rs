// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Serve-pace probe, the socket holder: the Unix-socket diagnostic of
//! `SERVE_TARGET_SOCKET.md` §10 item 2 (Rick, 2026-12-27), `BA-T63`, its
//! run at smaller send buffers, `BA-T64`, the pause measurement, `BA-T65`,
//! and Windows over TCP, `BA-T66`.
//!
//! Ignored by default. A measurement instrument, not a test: it serves
//! until told to stop and asserts only that its own subject exists (the
//! send buffer of an accepted socket is the size asked for, and the onion
//! is uploaded before it says it is ready). Run by hand, in release:
//!
//! ```text
//! SERVE_PACE_TOR=<the pinned tor binary> SERVE_PACE_DIR=<an empty directory> \
//! SERVE_PACE_TARGET=unix [SERVE_PACE_SEND_BUFFER=<bytes>] \
//! [SERVE_PACE_STALL_BOUND=ruled|off] \
//!   cargo test --release --locked -p shekyl-p-loopback \
//!   --test serve_pace serve_pace_socket_holder -- --ignored --nocapture
//! ```
//!
//! `SERVE_PACE_TARGET` is `unix`, the onion's target a Unix stream socket
//! in `SERVE_PACE_DIR`, or `tcp`, a TCP loopback port: the control, the
//! same handler on the socket the endpoint binds today. `SERVE_PACE_DIR`
//! is the account's alone (mode 0700): the Tor refuses a control socket in
//! a directory others can reach. Its path is short, because a Unix
//! socket's path is bounded (`SERVE_TARGET_SOCKET.md` §4.3).
//!
//! On Windows the target is `tcp` only: the pinned Windows Tor does not
//! connect to a Unix socket (`SERVE_TARGET_SOCKET.md` §4.2), and it has no
//! control socket either. There the holder's Tor takes a loopback control
//! port it picks and writes to `ctlport` in `SERVE_PACE_DIR`, with cookie
//! authentication, the cookie written beside it as `cookie`.
//! `SERVE_PACE_DIR` is then a directory under the running account's
//! profile.
//!
//! The endpoint cannot bind a Unix socket until the cutover, so this holder
//! accepts the socket and runs the endpoint's own connection handler
//! ([`serve_accepted`]) on it. That handler is [`handle_connection`]: the
//! head read, the response, the stall rule and the drain. A wrapper records
//! each `write` the handler attempts, including one the stall bound or the
//! whole-response bound drops before it finishes. The bytes and the write
//! boundaries are the endpoint's, not a second composition of them.
//!
//! The send buffer is set on each accepted socket before its first write
//! and read back. Without `SERVE_PACE_SEND_BUFFER` it is the size `SH-Q4`
//! rules (`SERVE_TARGET_SOCKET.md` §5.2), [`EffectiveSendBuffer::ruled`].
//! `SERVE_PACE_SEND_BUFFER` names another effective size in bytes, for
//! `BA-T64`'s choice between buffers. [`EffectiveSendBuffer::apply`] divides
//! by the kernel's scale and is the only `SO_SNDBUF`. The subject of that
//! check is one connection accepted from the listener about to serve,
//! dropped before the run.
//!
//! `SERVE_PACE_STALL_BOUND=off` serves every connection with the
//! endpoint's stall rule off ([`StallBound::Off`]), so a write waits for
//! room as long as the circuit takes, bounded only by the whole-response
//! rule. That is the pause measurement (`SERVE_TARGET_SOCKET.md` §5.5,
//! `BA-T65`): the longest pause of each fetch that finishes, which the
//! ruled 30 s bound would cut short. Without it, or with `ruled`, the
//! rule is the endpoint's.
//!
//! The holder's Tor is the pinned binary, checked and run as its own child,
//! because the managed launch's owning control connection cannot name a
//! `unix:` target yet. The environment, the files tor would otherwise
//! discover, the safe-logging pin and the platform proof-of-work hash are
//! the managed launch's. The control socket is this holder's, with cookie
//! authentication off, because there is no owning file descriptor to hand
//! over. `ADD_ONION` uses `NEW:ED25519-V3` and a `unix:` or TCP port:
//! [`OnionPort`] can only name a loopback TCP address. The flags are the
//! serving host's: `MaxStreamsCloseCircuit`, `DiscardPK`, `MaxStreams=8`,
//! `PoWDefensesEnabled=1`. `tor-command.txt` records the command.
//!
//! What it writes in `SERVE_PACE_DIR`, each file closed by a line `end`
//! where a reader waits for it:
//!
//! - `holder-info.txt`, as [`crate::holder`] writes it, so the requester
//!   and its driver are unchanged, with the target, the send buffer
//!   read back and the stall bound added;
//! - `conns.tsv`, one line per connection when it ends:
//!   `CONN id accept_utc_ms end_utc_ms outcome bytes_written
//!   longest_wait_ms waits_ge_15s waits_ge_20s waits_ge_25s sndbuf`;
//! - `waits-<id>.tsv`, one line per `write`: `utc_ms wait_ms accepted
//!   written`, the time the call returned and how long it waited;
//! - `counters-<label>.txt` for each `want-<label>`, and `stopped.txt`
//!   after `stop`.

use std::fmt::Write as _;
use std::io::Write as _;
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(windows)]
use std::os::windows::io::AsSocket;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};

use crate::holder::{
    env_path, hex, now_ms, publish, say, MAX_STREAMS, POLL, PUBLISH_WAIT, TIP, VIRTUAL_PORT,
};
use crate::shard::{full_shard_body, FULL_SHARD_ID};
use shekyl_curve_tree::BlockHeight;
use shekyl_p_serve::serve::{
    serve_accepted, CompletedResponse, ConnectionDone, EffectiveSendBuffer, InstalledSendBuffer,
    StallBound, ACCEPT_ERROR_BACKOFF,
};
use shekyl_p_serve::{
    HeldShardSource, PassSigner, ServeCounterReader, ShardProvider, StoreShardProvider,
    TestReceiptKeySigner,
};
use shekyl_p_store::{BodyStore, StoreKey};
use shekyl_tor_control_client::binary::{discover_and_verify_at, TorBinary};
use shekyl_tor_control_client::control::{
    append_launch_owned_files, append_platform_proof_of_work, append_safe_logging,
    apply_closed_launch_environment,
};
use shekyl_types::ShardId;

/// The serve socket's name in `SERVE_PACE_DIR`.
#[cfg(unix)]
const SOCKET_NAME: &str = "s.sock";
/// The Tor's control socket's name in `SERVE_PACE_DIR`.
#[cfg(unix)]
const CONTROL_NAME: &str = "ctl";
/// On Windows, where Tor has no control socket: the file Tor writes its
/// loopback control port to, and its cookie, in `SERVE_PACE_DIR`.
#[cfg(windows)]
const CONTROL_PORT_FILE: &str = "ctlport";
#[cfg(windows)]
const COOKIE_NAME: &str = "cookie";
/// How long the holder waits for its Tor's control socket to appear.
const CONTROL_WAIT: Duration = Duration::from_secs(60);
/// The wait lengths `conns.tsv` counts, in milliseconds.
const WAIT_MARKS_MS: [u128; 3] = [15_000, 20_000, 25_000];

/// `SERVE_PACE_SEND_BUFFER`, an effective size in bytes; without it, the
/// endpoint's own.
fn effective_send_buffer_from_env() -> EffectiveSendBuffer {
    match std::env::var("SERVE_PACE_SEND_BUFFER") {
        Err(std::env::VarError::NotPresent) => EffectiveSendBuffer::ruled(),
        Ok(text) => {
            let bytes = text.parse::<usize>().unwrap_or_else(|_| {
                panic!("SERVE_PACE_SEND_BUFFER is a size in bytes, not {text:?}")
            });
            EffectiveSendBuffer::try_from(bytes)
                .unwrap_or_else(|err| panic!("SERVE_PACE_SEND_BUFFER {text:?}: {err}"))
        }
        Err(err) => panic!("SERVE_PACE_SEND_BUFFER: {err}"),
    }
}

/// `SERVE_PACE_STALL_BOUND`: `ruled`, the endpoint's own stall rule, or
/// `off`, for the pause measurement (`BA-T65`); without it, `ruled`.
fn stall_bound_from_env() -> StallBound {
    match std::env::var("SERVE_PACE_STALL_BOUND") {
        Err(std::env::VarError::NotPresent) => StallBound::Ruled,
        Ok(text) => match text.as_str() {
            "ruled" => StallBound::Ruled,
            "off" => StallBound::Off,
            other => panic!("SERVE_PACE_STALL_BOUND is ruled or off, not {other:?}"),
        },
        Err(err) => panic!("SERVE_PACE_STALL_BOUND: {err}"),
    }
}

/// The word `holder-info.txt` records for `stall`.
fn stall_bound_word(stall: StallBound) -> &'static str {
    match stall {
        StallBound::Ruled => "ruled",
        StallBound::Off => "off",
    }
}

/// [`EffectiveSendBuffer::apply`] on `socket`. The holder stops if the
/// socket does not report the effective size.
fn install_send_buffer(socket: &Accepted, effective: EffectiveSendBuffer) -> InstalledSendBuffer {
    effective
        .apply(&socket2::SockRef::from(socket))
        .unwrap_or_else(|err| panic!("the send buffer did not install: {err}"))
}

/// Which socket the onion points at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    #[cfg(unix)]
    Unix,
    Tcp,
}

impl Target {
    fn from_env() -> Self {
        match std::env::var("SERVE_PACE_TARGET").as_deref() {
            #[cfg(unix)]
            Ok("unix") => Self::Unix,
            Ok("tcp") => Self::Tcp,
            other => panic!("SERVE_PACE_TARGET is unix (Unix systems) or tcp, not {other:?}"),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            #[cfg(unix)]
            Self::Unix => "unix",
            Self::Tcp => "tcp",
        }
    }
}

/// How one connection ended, in the words `conns.tsv` already uses.
enum Outcome {
    Whole,
    StallCut,
    WholeResponseCut,
    NoHead(&'static str),
    PeerGone(std::io::ErrorKind),
    Refused(&'static str),
}

impl Outcome {
    fn of(done: &ConnectionDone) -> Self {
        match done {
            ConnectionDone::Completed(CompletedResponse::Served) => Self::Whole,
            ConnectionDone::StallCut => Self::StallCut,
            ConnectionDone::WholeResponseCut => Self::WholeResponseCut,
            ConnectionDone::NoHead(miss) => Self::NoHead(miss.word()),
            ConnectionDone::WriteFailed(kind) => Self::PeerGone(*kind),
            ConnectionDone::Completed(CompletedResponse::NotHeld) => Self::Refused("not-held"),
            ConnectionDone::Completed(CompletedResponse::Unavailable) => {
                Self::Refused("unavailable")
            }
            ConnectionDone::Completed(CompletedResponse::BadRequest) => {
                Self::Refused("bad-request")
            }
            ConnectionDone::Completed(CompletedResponse::LateRefusal) => Self::Refused("unsigned"),
            ConnectionDone::Probe => Self::Refused("probe"),
        }
    }

    fn text(&self) -> String {
        match self {
            Self::Whole => "whole".to_owned(),
            Self::StallCut => "stall-cut".to_owned(),
            Self::WholeResponseCut => "whole-response-cut".to_owned(),
            Self::NoHead(why) => format!("no-head:{why}"),
            Self::PeerGone(kind) => format!("peer-gone:{kind:?}"),
            Self::Refused(what) => format!("refused:{what}"),
        }
    }
}

/// The holder's totals.
#[derive(Default)]
struct Totals {
    conns: u64,
    served: u64,
    stall_cuts: u64,
    whole_response_cuts: u64,
    peer_gone: u64,
    no_head: u64,
    refused: u64,
    longest_wait_ms: u128,
}

impl Totals {
    fn text(&self, label: &str) -> String {
        format!(
            "label {label}\nutc_ms {}\nconns {}\nserved {}\nstall_cuts {}\n\
             whole_response_cuts {}\npeer_gone {}\nno_head {}\nrefused {}\n\
             longest_wait_ms {}\n",
            now_ms(),
            self.conns,
            self.served,
            self.stall_cuts,
            self.whole_response_cuts,
            self.peer_gone,
            self.no_head,
            self.refused,
            self.longest_wait_ms,
        )
    }

    fn count(&mut self, outcome: &Outcome, longest_wait_ms: u128) {
        self.conns += 1;
        self.longest_wait_ms = self.longest_wait_ms.max(longest_wait_ms);
        match outcome {
            Outcome::Whole => self.served += 1,
            Outcome::StallCut => self.stall_cuts += 1,
            Outcome::WholeResponseCut => self.whole_response_cuts += 1,
            Outcome::PeerGone(_) => self.peer_gone += 1,
            Outcome::NoHead(_) => self.no_head += 1,
            Outcome::Refused(_) => self.refused += 1,
        }
    }
}

/// What every connection shares.
struct Shared {
    dir: PathBuf,
    send_buffer: EffectiveSendBuffer,
    stall: StallBound,
    provider: Arc<dyn ShardProvider>,
    signer: Arc<dyn PassSigner>,
    counters: ServeCounterReader,
    totals: Mutex<Totals>,
    conns: Mutex<std::fs::File>,
}

/// One connection's writes, as `waits-<id>.tsv` records them.
struct Waits {
    file: std::fs::File,
    written: usize,
    longest_ms: u128,
    at_marks: [u32; WAIT_MARKS_MS.len()],
}

impl Waits {
    fn create(dir: &Path, id: u64) -> Self {
        Self {
            file: std::fs::File::create(dir.join(format!("waits-{id}.tsv")))
                .expect("create the waits file"),
            written: 0,
            longest_ms: 0,
            at_marks: [0; WAIT_MARKS_MS.len()],
        }
    }

    fn record(&mut self, wait: Duration, accepted: usize) {
        self.written += accepted;
        let wait_ms = wait.as_millis();
        self.longest_ms = self.longest_ms.max(wait_ms);
        for (mark, count) in WAIT_MARKS_MS.iter().zip(&mut self.at_marks) {
            if wait_ms >= *mark {
                *count += 1;
            }
        }
        let micros = wait.as_micros();
        writeln!(
            self.file,
            "{}\t{}.{:03}\t{accepted}\t{}",
            now_ms(),
            micros / 1_000,
            micros % 1_000,
            self.written
        )
        .expect("write waits");
    }
}

/// The accepted socket, one type for both listeners.
enum Accepted {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl AsyncRead for Accepted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Accepted {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

#[cfg(unix)]
impl AsFd for Accepted {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        match self {
            Self::Unix(stream) => stream.as_fd(),
            Self::Tcp(stream) => stream.as_fd(),
        }
    }
}

#[cfg(windows)]
impl AsSocket for Accepted {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        match self {
            Self::Tcp(stream) => stream.as_socket(),
        }
    }
}

/// Records each `write` the endpoint's handler attempts.
///
/// A write that returns is recorded then. A write the handler drops — the
/// stall bound, then the drain's shutdown, or the whole-response bound,
/// which drops the handler — is recorded with nothing accepted. The clock
/// starts at the write's first poll, which is when [`write_bounded`] starts
/// waiting.
struct Recording<S> {
    inner: S,
    waits: Waits,
    writing_since: Option<Instant>,
}

impl<S> Recording<S> {
    fn finish_abandoned(&mut self) {
        let Some(started) = self.writing_since.take() else {
            return;
        };
        self.waits.record(started.elapsed(), 0);
    }

    fn into_waits(mut self) -> Waits {
        self.finish_abandoned();
        self.waits
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Recording<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // The drain reads after it has shut the write half down. A write
        // still open here was dropped, and the shutdown may not have run
        // (the whole-response bound returns before the drain).
        this.finish_abandoned();
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Recording<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.writing_since.is_none() {
            this.writing_since = Some(Instant::now());
        }
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                let started = this
                    .writing_since
                    .take()
                    .expect("a write was polled before it finished");
                let accepted = result.as_ref().copied().unwrap_or(0);
                this.waits.record(started.elapsed(), accepted);
                Poll::Ready(result)
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // The drain shuts the write half down after a returned write, a
        // stall included. The unfinished write is that stall.
        this.finish_abandoned();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Where the buffer probe dials. Split from the listener so the dial and
/// the accept are not two borrows of one socket.
enum Dial {
    #[cfg(unix)]
    Unix(PathBuf),
    Tcp(std::net::SocketAddr),
}

/// The listener, the socket the onion points at.
enum Listener {
    #[cfg(unix)]
    Unix(UnixListener, PathBuf),
    Tcp(TcpListener),
}

impl Listener {
    #[cfg_attr(
        not(unix),
        expect(
            unused_variables,
            reason = "only the Unix socket lives in the directory"
        )
    )]
    async fn bind(target: Target, dir: &Path) -> Self {
        match target {
            #[cfg(unix)]
            Target::Unix => {
                let path = dir.join(SOCKET_NAME);
                assert!(!path.exists(), "{} already exists", path.display());
                Self::Unix(
                    UnixListener::bind(&path).expect("bind the Unix socket"),
                    path,
                )
            }
            Target::Tcp => Self::Tcp(
                TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind the loopback port"),
            ),
        }
    }

    /// One accepted connection, the subject's socket: the same listener the
    /// onion will point at, sized as a served connection is, then dropped.
    async fn read_back_send_buffer(&self, effective: EffectiveSendBuffer) -> InstalledSendBuffer {
        // The dial's address is taken before `accept`, so the two borrows
        // of this listener do not overlap.
        let dial = match self {
            #[cfg(unix)]
            Self::Unix(_, path) => Dial::Unix(path.clone()),
            Self::Tcp(listener) => Dial::Tcp(listener.local_addr().expect("a bound port")),
        };
        let (client_held, accepted) = match dial {
            #[cfg(unix)]
            Dial::Unix(path) => {
                let (client, accepted) = tokio::join!(UnixStream::connect(path), self.accept());
                (
                    Accepted::Unix(client.expect("connect to the Unix socket the onion will use")),
                    accepted.expect("accept the buffer probe"),
                )
            }
            Dial::Tcp(addr) => {
                let (client, accepted) = tokio::join!(TcpStream::connect(addr), self.accept());
                (
                    Accepted::Tcp(client.expect("connect to the TCP port the onion will use")),
                    accepted.expect("accept the buffer probe"),
                )
            }
        };
        let installed = install_send_buffer(&accepted, effective);
        drop(client_held);
        drop(accepted);
        installed
    }

    /// The `ADD_ONION` port argument's target.
    fn onion_target(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(_, path) => format!("unix:{}", path.display()),
            Self::Tcp(listener) => listener.local_addr().expect("a bound port").to_string(),
        }
    }

    async fn accept(&self) -> std::io::Result<Accepted> {
        match self {
            #[cfg(unix)]
            Self::Unix(listener, _) => listener
                .accept()
                .await
                .map(|(stream, _)| Accepted::Unix(stream)),
            Self::Tcp(listener) => listener
                .accept()
                .await
                .map(|(stream, _)| Accepted::Tcp(stream)),
        }
    }

    async fn serve(self, shared: Arc<Shared>) {
        let mut next_id = 0u64;
        loop {
            let accepted = match self.accept().await {
                Ok(stream) => stream,
                Err(err) => {
                    say(&format!("accept failed: {err}"));
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };
            next_id += 1;
            let id = next_id;
            let shared = Arc::clone(&shared);
            tokio::spawn(serve_connection(accepted, id, shared));
        }
    }
}

async fn serve_connection(mut stream: Accepted, id: u64, shared: Arc<Shared>) {
    let accepted_ms = now_ms();
    let sndbuf = install_send_buffer(&stream, shared.send_buffer).reported_bytes();
    let mut recording = Recording {
        inner: &mut stream,
        waits: Waits::create(&shared.dir, id),
        writing_since: None,
    };
    let done = serve_accepted(
        &mut recording,
        Arc::clone(&shared.provider),
        Arc::clone(&shared.signer),
        &shared.counters,
        shared.stall,
    )
    .await;
    let waits = recording.into_waits();
    drop(stream);
    let outcome = Outcome::of(&done);
    let [ge15, ge20, ge25] = waits.at_marks;
    let line = format!(
        "CONN\t{id}\t{accepted_ms}\t{}\t{}\t{}\t{}\t{ge15}\t{ge20}\t{ge25}\t{sndbuf}\n",
        now_ms(),
        outcome.text(),
        waits.written,
        waits.longest_ms,
    );
    shared
        .conns
        .lock()
        .expect("conns lock")
        .write_all(line.as_bytes())
        .expect("write conns.tsv");
    shared
        .totals
        .lock()
        .expect("totals lock")
        .count(&outcome, waits.longest_ms);
    say(&format!("conn {id}: {}", line.trim_end()));
}

/// The holder's Tor: the pinned binary, its own child.
fn launch_tor(tor: &TorBinary, dir: &Path) -> Child {
    let blank = dir.join("blank-torrc");
    std::fs::write(&blank, "").expect("write the blank torrc");
    let data = dir.join("tor");
    let log = format!("notice file {}", dir.join("tor.log").display());
    let mut command = Command::new(tor.as_path());
    apply_closed_launch_environment(&mut command, &blank, tor.library_dir())
        .expect("the managed launch environment");
    command.arg("--DataDirectory").arg(&data);
    append_control(&mut command, dir);
    command.arg("--SocksPort").arg("0").arg("--Log").arg(&log);
    append_safe_logging(&mut command);
    append_platform_proof_of_work(&mut command);
    append_launch_owned_files(&mut command, &blank);
    command.stdin(std::process::Stdio::null());
    command.stdout(std::process::Stdio::null());
    command.stderr(std::process::Stdio::null());
    publish(&dir.join("tor-command.txt"), &format!("{command:?}\n"));
    command.spawn().expect("launch the Tor")
}

/// The control socket, in `SERVE_PACE_DIR`. No owning file descriptor
/// carries it, so the control connection authenticates with an empty
/// secret. The directory is the account's alone, which is what keeps that
/// socket private.
#[cfg(unix)]
fn append_control(command: &mut Command, dir: &Path) {
    command
        .arg("--ControlSocket")
        .arg(dir.join(CONTROL_NAME))
        .arg("--CookieAuthentication")
        .arg("0");
}

/// Windows has no control socket in Tor: a loopback control port Tor picks
/// and writes to a file in `SERVE_PACE_DIR`, with cookie authentication,
/// the cookie written beside it.
#[cfg(windows)]
fn append_control(command: &mut Command, dir: &Path) {
    command
        .arg("--ControlPort")
        .arg("auto")
        .arg("--ControlPortWriteToFile")
        .arg(dir.join(CONTROL_PORT_FILE))
        .arg("--CookieAuthentication")
        .arg("1")
        .arg("--CookieAuthFile")
        .arg(dir.join(COOKIE_NAME));
}

/// The control connection's two halves.
type ControlLines = tokio::io::Lines<tokio::io::BufReader<Box<dyn AsyncRead + Send + Unpin>>>;
type ControlWriter = Box<dyn AsyncWrite + Send + Unpin>;

/// The control connection, held open for the run: the onion is not
/// detached, so it goes when this does.
struct Control {
    lines: ControlLines,
    writer: ControlWriter,
}

impl Control {
    /// Connect to the Tor's control socket in `dir`, waiting for it to
    /// open, and authenticate.
    #[cfg(unix)]
    async fn open(dir: &Path) -> Self {
        let path = dir.join(CONTROL_NAME);
        let waited = Instant::now();
        let stream = loop {
            if let Ok(stream) = UnixStream::connect(&path).await {
                break stream;
            }
            assert!(
                waited.elapsed() < CONTROL_WAIT,
                "the Tor's control socket did not open in {CONTROL_WAIT:?}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let (read, writer) = stream.into_split();
        let mut control = Self {
            lines: tokio::io::BufReader::new(Box::new(read) as Box<dyn AsyncRead + Send + Unpin>)
                .lines(),
            writer: Box::new(writer),
        };
        control.ask("AUTHENTICATE").await;
        control
    }

    /// Connect to the Tor's loopback control port, read from the file Tor
    /// writes in `dir`, waiting for it, and authenticate with the cookie.
    #[cfg(windows)]
    async fn open(dir: &Path) -> Self {
        let port_file = dir.join(CONTROL_PORT_FILE);
        let waited = Instant::now();
        let stream = loop {
            // The file is one line, `PORT=127.0.0.1:<port>`.
            let addr = std::fs::read_to_string(&port_file).ok().and_then(|text| {
                text.lines()
                    .find_map(|line| line.trim().strip_prefix("PORT="))
                    .map(str::to_owned)
            });
            if let Some(addr) = addr {
                if let Ok(stream) = TcpStream::connect(addr.as_str()).await {
                    break stream;
                }
            }
            assert!(
                waited.elapsed() < CONTROL_WAIT,
                "the Tor's control port did not open in {CONTROL_WAIT:?}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let cookie = std::fs::read(dir.join(COOKIE_NAME)).expect("read the control cookie");
        let (read, writer) = stream.into_split();
        let mut control = Self {
            lines: tokio::io::BufReader::new(Box::new(read) as Box<dyn AsyncRead + Send + Unpin>)
                .lines(),
            writer: Box::new(writer),
        };
        control.ask(&format!("AUTHENTICATE {}", hex(&cookie))).await;
        control
    }

    /// Send one command and return its reply's lines, the last `250 ...`
    /// included. Asynchronous events (`650`) met on the way are said.
    async fn ask(&mut self, command: &str) -> Vec<String> {
        self.writer
            .write_all(format!("{command}\r\n").as_bytes())
            .await
            .expect("write to the control socket");
        let mut reply = Vec::new();
        loop {
            let line = self
                .lines
                .next_line()
                .await
                .expect("read the control socket")
                .expect("the control socket stays open");
            if line.starts_with("650") {
                say(&format!("tor-event {line}"));
                continue;
            }
            let last = line.len() >= 4 && line.as_bytes()[3] == b' ';
            reply.push(line);
            if last {
                break;
            }
        }
        let status = reply.last().expect("a reply line");
        assert!(status.starts_with("250"), "{command}: {reply:?}");
        reply
    }

    /// Wait for the first `HS_DESC UPLOADED` of `service_id`.
    async fn uploaded(&mut self, service_id: &str) {
        let waited = Instant::now();
        loop {
            let left = PUBLISH_WAIT.saturating_sub(waited.elapsed());
            assert!(
                !left.is_zero(),
                "the onion was not uploaded in {PUBLISH_WAIT:?}"
            );
            let line = tokio::time::timeout(left, self.lines.next_line())
                .await
                .unwrap_or_else(|_| panic!("the onion was not uploaded in {PUBLISH_WAIT:?}"))
                .expect("read the control socket")
                .expect("the control socket stays open");
            say(&format!("tor-event {line}"));
            if line.starts_with("650 HS_DESC UPLOADED ") && line.contains(service_id) {
                return;
            }
        }
    }
}

#[test]
#[ignore = "STS §10 item 2 socket holder (BA-T63 to BA-T66): a measurement, run by hand with SERVE_PACE_TOR, SERVE_PACE_DIR and SERVE_PACE_TARGET set"]
fn serve_pace_socket_holder() {
    let tor_path = env_path("SERVE_PACE_TOR");
    let dir = env_path("SERVE_PACE_DIR");
    let target = Target::from_env();
    let send_buffer = effective_send_buffer_from_env();
    let stall = stall_bound_from_env();
    assert!(
        tor_path.is_file(),
        "SERVE_PACE_TOR names no file: {}",
        tor_path.display()
    );
    assert!(dir.is_dir(), "SERVE_PACE_DIR is not a directory");
    let tor = discover_and_verify_at(&tor_path)
        .unwrap_or_else(|err| panic!("SERVE_PACE_TOR is not this build's tor: {err}"));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("the probe's runtime");
    runtime.block_on(hold(tor, dir, target, send_buffer, stall));
}

async fn hold(
    tor_binary: TorBinary,
    dir: PathBuf,
    target: Target,
    send_buffer: EffectiveSendBuffer,
    stall: StallBound,
) {
    let body = full_shard_body();
    let bodies = BodyStore::open_ephemeral(StoreKey::from_bytes([0x22; 32])).expect("body store");
    bodies
        .put_shard(ShardId::from_raw(FULL_SHARD_ID), &body)
        .expect("hold the full shard");
    let provider = StoreShardProvider::new(Arc::new(bodies) as Arc<dyn HeldShardSource>);
    assert!(
        provider
            .shard_bytes(FULL_SHARD_ID)
            .expect("read the store")
            .is_some(),
        "the provider holds the shard"
    );
    let signer = TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(TIP));
    let receipt_key = signer.public_key().to_canonical_bytes();
    let signer: Arc<dyn PassSigner> = Arc::new(signer);

    let listener = Listener::bind(target, &dir).await;
    let probe_buffer = listener.read_back_send_buffer(send_buffer).await;

    let mut tor = launch_tor(&tor_binary, &dir);
    let mut control = Control::open(&dir).await;
    control.ask("SETEVENTS HS_DESC").await;
    let added = control
        .ask(&format!(
            "ADD_ONION NEW:ED25519-V3 Flags=MaxStreamsCloseCircuit,DiscardPK \
             MaxStreams={MAX_STREAMS} PoWDefensesEnabled=1 Port={VIRTUAL_PORT},{}",
            listener.onion_target()
        ))
        .await;
    let service_id = added
        .iter()
        .find_map(|line| line.strip_prefix("250-ServiceID="))
        .expect("ADD_ONION names its service")
        .to_owned();
    let onion = format!("{service_id}.onion");
    say(&format!(
        "onion {onion} -> {}; waiting for its upload",
        listener.onion_target()
    ));
    control.uploaded(&service_id).await;

    let shared = Arc::new(Shared {
        dir: dir.clone(),
        send_buffer,
        stall,
        provider: Arc::new(provider) as Arc<dyn ShardProvider>,
        signer,
        counters: ServeCounterReader::bench(),
        totals: Mutex::new(Totals::default()),
        conns: Mutex::new(
            std::fs::OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(dir.join("conns.tsv"))
                .expect("create conns.tsv"),
        ),
    });
    let serving = tokio::spawn(listener.serve(Arc::clone(&shared)));
    // The control socket's later events: said, so the connection stays
    // read and the onion stays up.
    let events = tokio::spawn(async move {
        while let Ok(Some(line)) = control.lines.next_line().await {
            say(&format!("tor-event {line}"));
        }
        control
    });

    let endpoint = shekyl_onion_v3::v3_pubkey(&onion).expect("a v3 hostname");
    publish(
        &dir.join("holder-info.txt"),
        &format!(
            "onion {onion}\nendpoint {}\nreceipt_key {}\ntip {TIP}\nshard {FULL_SHARD_ID}\n\
             body_len {}\nconfirmed_utc_ms {}\ntarget {}\nsndbuf_asked {}\nsndbuf {}\n\
             stall_bound {}\n",
            hex(&endpoint),
            hex(&receipt_key),
            body.len(),
            now_ms(),
            target.name(),
            probe_buffer.asked_bytes(),
            probe_buffer.reported_bytes(),
            stall_bound_word(stall),
        ),
    );
    say("ready: onion uploaded, holder-info.txt written");

    loop {
        for entry in std::fs::read_dir(&dir).expect("read SERVE_PACE_DIR") {
            let entry = entry.expect("a directory entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(label) = name.strip_prefix("want-") {
                let text = shared.totals.lock().expect("totals lock").text(label);
                publish(&dir.join(format!("counters-{label}.txt")), &text);
                std::fs::remove_file(entry.path()).expect("remove the want file");
                say(&format!("read for {label}"));
            }
        }
        if dir.join("stop").exists() {
            break;
        }
        assert!(
            tor.try_wait().expect("poll the Tor").is_none(),
            "the Tor exited during the run"
        );
        tokio::time::sleep(POLL).await;
    }

    serving.abort();
    events.abort();
    tor.start_kill().expect("stop the Tor");
    let status = tor.wait().await.expect("reap the Tor");
    let mut last = shared.totals.lock().expect("totals lock").text("final");
    writeln!(last, "tor_exit {status}").expect("write to a String");
    publish(&dir.join("stopped.txt"), &last);
    say("stopped");
}
