// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Serve-pace probe, the socket holder: the Unix-socket diagnostic of
//! `SERVE_TARGET_SOCKET.md` §10 item 2 (Rick, 2026-12-27), `BA-T63`.
//!
//! Ignored by default. A measurement instrument, not a test: it serves
//! until told to stop and asserts only that its own subject exists (the
//! send buffer is the size asked for, and the onion is uploaded before it
//! says it is ready). Run by hand, in release:
//!
//! ```text
//! SERVE_PACE_TOR=<the pinned tor binary> SERVE_PACE_DIR=<an empty directory> \
//! SERVE_PACE_TARGET=unix \
//!   cargo test --release --locked -p shekyl-p-loopback \
//!   --test serve_pace serve_pace_socket_holder -- --ignored --nocapture
//! ```
//!
//! `SERVE_PACE_TARGET` is `unix`, the onion's target a Unix stream socket
//! in `SERVE_PACE_DIR`, or `tcp`, a TCP loopback port: the control, the
//! same writer on the socket the endpoint binds today. `SERVE_PACE_DIR`
//! is the account's alone (mode 0700): the Tor refuses a control socket in
//! a directory others can reach. Its path is short, because a Unix
//! socket's path is bounded (`SERVE_TARGET_SOCKET.md` §4.3).
//!
//! The endpoint cannot bind a Unix socket until the cutover, so this holder
//! writes the response itself. The bytes are production's:
//! [`serve_one_in_memory`] composes the endpoint's own steps (parse, the
//! anchor gate, the shard open, the head, the body folded into the
//! delivery digest, the countersignature), held to the live endpoint
//! byte for byte by `shekyl-p-serve`'s `serve_bench_seam_tests.rs`. The
//! writer is the endpoint's rule over [`stall_rule`]'s constants, which are
//! the endpoint's own: the head read bounded by `READ_TIMEOUT`, the head,
//! the rest in `WRITE_CHUNK_BYTES` pieces, each `write` bounded by
//! `WRITE_STALL_TIMEOUT` and the whole by `WRITE_TIMEOUT`, and the drain
//! after a whole response. The send buffer is the size `SH-Q4` rules
//! (`SERVE_TARGET_SOCKET.md` §5.2): `SEND_BUFFER_BYTES` effective, so half
//! of it asked on Linux, which doubles what is asked, set on each
//! accepted socket before its first write and read back.
//!
//! The holder's Tor is the pinned binary run as its own child, because the
//! production launch renders no `unix:` target. Its options are the
//! managed launch's that bear on a stream (`--CompiledProofOfWorkHash`, a
//! blank torrc, no SOCKS port), and its `ADD_ONION` is the serving host's:
//! `Flags=MaxStreamsCloseCircuit,DiscardPK`, `MaxStreams=8`,
//! `PoWDefensesEnabled=1`. `tor-command.txt` records the command.
//!
//! What it writes in `SERVE_PACE_DIR`, each file closed by a line `end`
//! where a reader waits for it:
//!
//! - `holder-info.txt`, as [`crate::holder`] writes it, so the requester
//!   and its driver are unchanged, with the target and the send buffer
//!   read back added;
//! - `conns.tsv`, one line per connection when it ends:
//!   `CONN id accept_utc_ms end_utc_ms outcome bytes_written
//!   longest_wait_ms waits_ge_15s waits_ge_20s waits_ge_25s sndbuf`;
//! - `waits-<id>.tsv`, one line per `write`: `utc_ms wait_ms accepted
//!   written`, the time the call returned and how long it waited;
//! - `counters-<label>.txt` for each `want-<label>`, and `stopped.txt`
//!   after `stop`.

use std::fmt::Write as _;
use std::io::Write as _;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};

use crate::holder::{
    env_path, hex, now_ms, publish, say, MAX_STREAMS, POLL, PUBLISH_WAIT, TIP, VIRTUAL_PORT,
};
use crate::shard::{full_shard_body, FULL_SHARD_ID};
use shekyl_curve_tree::BlockHeight;
use shekyl_p_serve::serve::stall_rule::{
    DRAIN_TIMEOUT, READ_TIMEOUT, SEND_BUFFER_BYTES, WRITE_CHUNK_BYTES, WRITE_STALL_TIMEOUT,
    WRITE_TIMEOUT,
};
use shekyl_p_serve::{
    serve_one_in_memory, HeldShardSource, InMemoryServe, ShardProvider, StoreShardProvider,
    TestReceiptKeySigner, MAX_REQUEST_BYTES,
};
use shekyl_p_store::{BodyStore, StoreKey};
use shekyl_types::ShardId;

/// The serve socket's name in `SERVE_PACE_DIR`.
const SOCKET_NAME: &str = "s.sock";
/// The Tor's control socket's name in `SERVE_PACE_DIR`.
const CONTROL_NAME: &str = "ctl";
/// How long the holder waits for its Tor's control socket to appear.
const CONTROL_WAIT: Duration = Duration::from_secs(60);
/// The production launch's proof-of-work hash option
/// (`shekyl-tor-control-client`, `INTERPRETED_PROOF_OF_WORK_HASH`).
const PROOF_OF_WORK_HASH: &str = "0";
/// The wait lengths `conns.tsv` counts, in milliseconds.
const WAIT_MARKS_MS: [u128; 3] = [15_000, 20_000, 25_000];

/// The size asked for so the buffer is [`SEND_BUFFER_BYTES`] once the
/// kernel has done with it: Linux doubles what is asked (`socket(7)`).
fn send_buffer_asked() -> usize {
    let effective = usize::try_from(SEND_BUFFER_BYTES).expect("a u32 fits usize");
    if cfg!(target_os = "linux") {
        effective / 2
    } else {
        effective
    }
}

/// Ask for the send buffer on `socket` and read back what it became.
fn size_send_buffer(socket: &impl AsFd) -> usize {
    let sock = socket2::SockRef::from(socket);
    sock.set_send_buffer_size(send_buffer_asked())
        .expect("set SO_SNDBUF");
    sock.send_buffer_size().expect("read SO_SNDBUF back")
}

/// Which socket the onion points at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Unix,
    Tcp,
}

impl Target {
    fn from_env() -> Self {
        match std::env::var("SERVE_PACE_TARGET").as_deref() {
            Ok("unix") => Self::Unix,
            Ok("tcp") => Self::Tcp,
            other => panic!("SERVE_PACE_TARGET is unix or tcp, not {other:?}"),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Unix => "unix",
            Self::Tcp => "tcp",
        }
    }
}

/// How one connection ended.
enum Outcome {
    /// Every byte written, then the drain.
    Whole,
    /// One write found no room for [`WRITE_STALL_TIMEOUT`].
    StallCut,
    /// The response was not written inside [`WRITE_TIMEOUT`].
    WholeResponseCut,
    /// The request head was not read: timed out, too long, or the peer went.
    NoHead(&'static str),
    /// A write failed: the peer's end went.
    PeerGone(std::io::ErrorKind),
    /// Production's answer was not a served shard.
    Refused(&'static str),
}

impl Outcome {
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
    provider: StoreShardProvider,
    signer: TestReceiptKeySigner,
    totals: Mutex<Totals>,
    conns: Mutex<std::fs::File>,
}

/// One connection's writes, as `waits-<id>.tsv` records them.
struct Waits {
    file: std::fs::File,
    written: usize,
    longest_ms: u128,
    at_marks: [u32; WAIT_MARKS_MS.len()],
    /// When the `write` now waiting began, so a wait the whole-response
    /// bound ends is still recorded.
    pending: Option<Instant>,
}

impl Waits {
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

/// Read the request head: up to `\r\n\r\n`, at most [`MAX_REQUEST_BYTES`].
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, &'static str> {
    let mut head = Vec::with_capacity(1024);
    let mut piece = [0u8; 1024];
    loop {
        let n = stream.read(&mut piece).await.map_err(|_| "read")?;
        if n == 0 {
            return Err("eof");
        }
        head.extend_from_slice(&piece[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(head);
        }
        if head.len() > MAX_REQUEST_BYTES {
            return Err("too-long");
        }
    }
}

/// One `write` call under the stall rule. A wait that ends without bytes
/// accepted is recorded too, with none.
enum Wrote {
    Accepted(usize),
    Stalled,
    Failed(std::io::ErrorKind),
}

async fn write_timed<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    waits: &mut Waits,
) -> Wrote {
    let started = Instant::now();
    waits.pending = Some(started);
    let wrote = match tokio::time::timeout(WRITE_STALL_TIMEOUT, stream.write(bytes)).await {
        Err(_) => Wrote::Stalled,
        Ok(Err(e)) => Wrote::Failed(e.kind()),
        Ok(Ok(0)) => Wrote::Failed(std::io::ErrorKind::WriteZero),
        Ok(Ok(n)) => Wrote::Accepted(n),
    };
    waits.pending = None;
    let accepted = match wrote {
        Wrote::Accepted(n) => n,
        Wrote::Stalled | Wrote::Failed(_) => 0,
    };
    waits.record(started.elapsed(), accepted);
    wrote
}

/// The response's pieces in the endpoint's order: the head, then the rest
/// in [`WRITE_CHUNK_BYTES`] pieces.
fn pieces(response: &[u8]) -> Vec<&[u8]> {
    let head_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(response.len(), |at| at + 4);
    let (head, rest) = response.split_at(head_end);
    std::iter::once(head)
        .chain(rest.chunks(WRITE_CHUNK_BYTES))
        .collect()
}

/// Write every piece, each `write` under the stall rule.
async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    response: &[u8],
    waits: &mut Waits,
) -> Outcome {
    for piece in pieces(response) {
        let mut left = piece;
        while !left.is_empty() {
            match write_timed(stream, left, waits).await {
                Wrote::Accepted(n) => left = &left[n..],
                Wrote::Stalled => return Outcome::StallCut,
                Wrote::Failed(kind) => return Outcome::PeerGone(kind),
            }
        }
    }
    Outcome::Whole
}

/// The endpoint's close after a whole response: shut the write half, then
/// read until the peer's end or [`DRAIN_TIMEOUT`].
async fn drain<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    stream.shutdown().await.ok();
    let mut sink = [0u8; 1024];
    tokio::time::timeout(DRAIN_TIMEOUT, async {
        loop {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await
    .ok();
}

async fn serve_connection<S: AsyncRead + AsyncWrite + AsFd + Unpin>(
    mut stream: S,
    id: u64,
    shared: Arc<Shared>,
) {
    let accepted_ms = now_ms();
    let sndbuf = size_send_buffer(&stream);
    let mut waits = Waits {
        file: std::fs::File::create(shared.dir.join(format!("waits-{id}.tsv")))
            .expect("create the waits file"),
        written: 0,
        longest_ms: 0,
        at_marks: [0; WAIT_MARKS_MS.len()],
        pending: None,
    };
    let outcome = match tokio::time::timeout(READ_TIMEOUT, read_head(&mut stream)).await {
        Err(_) => Outcome::NoHead("timeout"),
        Ok(Err(why)) => Outcome::NoHead(why),
        Ok(Ok(head)) => {
            let worker = Arc::clone(&shared);
            let (served, response) = tokio::task::spawn_blocking(move || {
                let mut out = Vec::new();
                let served = serve_one_in_memory(&worker.provider, &worker.signer, &head, &mut out);
                (served, out)
            })
            .await
            .expect("the composition does not panic");
            let written = tokio::time::timeout(
                WRITE_TIMEOUT,
                write_response(&mut stream, &response, &mut waits),
            )
            .await;
            if let (Err(_), Some(started)) = (&written, waits.pending.take()) {
                waits.record(started.elapsed(), 0);
            }
            match (served, written) {
                (_, Err(_)) => Outcome::WholeResponseCut,
                (InMemoryServe::Served, Ok(Outcome::Whole)) => {
                    drain(&mut stream).await;
                    Outcome::Whole
                }
                (InMemoryServe::Served, Ok(cut)) => cut,
                (InMemoryServe::NotHeld, Ok(_)) => Outcome::Refused("not-held"),
                (InMemoryServe::Unavailable, Ok(_)) => Outcome::Refused("unavailable"),
                (InMemoryServe::BadRequest, Ok(_)) => Outcome::Refused("bad-request"),
                (InMemoryServe::Truncated, Ok(_)) => Outcome::Refused("truncated"),
                (InMemoryServe::Unsigned, Ok(_)) => Outcome::Refused("unsigned"),
            }
        }
    };
    drop(stream);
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

/// The listener, the socket the onion points at.
enum Listener {
    Unix(UnixListener, PathBuf),
    Tcp(TcpListener),
}

impl Listener {
    async fn bind(target: Target, dir: &Path) -> Self {
        match target {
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

    /// The `ADD_ONION` port argument's target.
    fn onion_target(&self) -> String {
        match self {
            Self::Unix(_, path) => format!("unix:{}", path.display()),
            Self::Tcp(listener) => listener.local_addr().expect("a bound port").to_string(),
        }
    }

    async fn serve(self, shared: Arc<Shared>) {
        let mut next_id = 0u64;
        loop {
            next_id += 1;
            let id = next_id;
            let shared = Arc::clone(&shared);
            match &self {
                Self::Unix(listener, _) => match listener.accept().await {
                    Ok((stream, _)) => {
                        tokio::spawn(serve_connection(stream, id, shared));
                    }
                    Err(e) => say(&format!("accept failed: {e}")),
                },
                Self::Tcp(listener) => match listener.accept().await {
                    Ok((stream, _)) => {
                        tokio::spawn(serve_connection(stream, id, shared));
                    }
                    Err(e) => say(&format!("accept failed: {e}")),
                },
            }
        }
    }
}

/// The holder's Tor: the pinned binary, its own child.
fn launch_tor(tor_binary: &Path, dir: &Path) -> Child {
    let blank = dir.join("blank-torrc");
    std::fs::write(&blank, "").expect("write the blank torrc");
    let data = dir.join("tor");
    let control = dir.join(CONTROL_NAME);
    let log = format!("notice file {}", dir.join("tor.log").display());
    let mut command = Command::new(tor_binary);
    command
        .arg("--torrc-file")
        .arg(&blank)
        .arg("--defaults-torrc")
        .arg(&blank)
        .arg("--DataDirectory")
        .arg(&data)
        .arg("--ControlSocket")
        .arg(&control)
        .arg("--CookieAuthentication")
        .arg("0")
        .arg("--SocksPort")
        .arg("0")
        .arg("--Log")
        .arg(&log)
        .arg("--CompiledProofOfWorkHash")
        .arg(PROOF_OF_WORK_HASH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    publish(&dir.join("tor-command.txt"), &format!("{command:?}\n"));
    command.spawn().expect("launch the Tor")
}

/// The control connection, held open for the run: the onion is not
/// detached, so it goes when this does.
struct Control {
    lines: tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

impl Control {
    async fn open(path: &Path) -> Self {
        let waited = Instant::now();
        let stream = loop {
            if let Ok(stream) = UnixStream::connect(path).await {
                break stream;
            }
            assert!(
                waited.elapsed() < CONTROL_WAIT,
                "the Tor's control socket did not open in {CONTROL_WAIT:?}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let (read, writer) = stream.into_split();
        Self {
            lines: BufReader::new(read).lines(),
            writer,
        }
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
#[ignore = "STS §10 item 2 socket holder (BA-T63): a measurement, run by hand with SERVE_PACE_TOR, SERVE_PACE_DIR and SERVE_PACE_TARGET set"]
fn serve_pace_socket_holder() {
    let tor_binary = env_path("SERVE_PACE_TOR");
    let dir = env_path("SERVE_PACE_DIR");
    let target = Target::from_env();
    assert!(
        tor_binary.is_file(),
        "SERVE_PACE_TOR names no file: {}",
        tor_binary.display()
    );
    assert!(dir.is_dir(), "SERVE_PACE_DIR is not a directory");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("the probe's runtime");
    runtime.block_on(hold(tor_binary, dir, target));
}

async fn hold(tor_binary: PathBuf, dir: PathBuf, target: Target) {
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

    let listener = Listener::bind(target, &dir).await;
    // Rule 47: the subject is the ruled buffer. A probe socket sized as a
    // connection will be shows the kernel gives what is asked for.
    let (probe, _peer) = UnixStream::pair().expect("a socket pair");
    let probe_sndbuf = size_send_buffer(&probe);
    let effective = usize::try_from(SEND_BUFFER_BYTES).expect("a u32 fits usize");
    assert_eq!(
        probe_sndbuf, effective,
        "the send buffer read back is not SEND_BUFFER_BYTES"
    );
    drop(probe);

    let mut tor = launch_tor(&tor_binary, &dir);
    let mut control = Control::open(&dir.join(CONTROL_NAME)).await;
    control.ask("AUTHENTICATE").await;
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
        provider,
        signer,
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
             body_len {}\nconfirmed_utc_ms {}\ntarget {}\nsndbuf_asked {}\nsndbuf {probe_sndbuf}\n",
            hex(&endpoint),
            hex(&receipt_key),
            body.len(),
            now_ms(),
            target.name(),
            send_buffer_asked(),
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
    tor.kill().expect("stop the Tor");
    let status = tor.wait().expect("reap the Tor");
    let mut last = shared.totals.lock().expect("totals lock").text("final");
    writeln!(last, "tor_exit {status}").expect("write to a String");
    publish(&dir.join("stopped.txt"), &last);
    say("stopped");
}
