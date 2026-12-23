// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! RT-P11: how long can a healthy onion leg deliver nothing?
//! (`docs/design/RPC_CHANNEL.md` §9, §10 `RT-O38`.)
//!
//! # What runs
//!
//! The real `hybridXK` handshake over one TCP connection per sample, as
//! RT-P9 ran it, and then a [`RecordStream`] on each side, built as the
//! node's listener and a client's handshake build theirs.
//!
//! 1. The client sends one request: a 16-byte head (the request's whole
//!    length, a hold in seconds, the sample's number) and filler up to that
//!    length. An `ordinary` request is cut as any message is; a `submission`
//!    is armed with the stream's submission mark first, and leaves as the
//!    fixed run of largest-class records.
//! 2. The node role reads the whole request and stamps its last byte. That
//!    instant is the origin of the node's schedule, as it is in the node:
//!    the `n`th progress record is due `n`
//!    [`PROGRESS_INTERVAL`](shekyl_rpc_stream::PROGRESS_INTERVAL)s after it.
//! 3. At each due instant short of the hold, the node role seals one
//!    progress record with [`RecordStream::begin_progress`] and flushes it:
//!    the production sealing path. At the first due instant at or past the
//!    hold it writes a short answer instead, which says how many progress
//!    records it sealed, and closes.
//! 4. The client reads until the answer. Under its stream sits a tap on the
//!    transport that stamps every read that returned bytes, with the byte
//!    count. A progress record is 529 bytes on the wire and yields nothing
//!    to the stream's reader, so the tap is where its arrival is seen. A
//!    transport may deliver one record in two reads, or two in one: the
//!    reading counts bytes, and a record has arrived when its last byte has.
//!
//! The client's stream expects progress with a limit longer than any hold,
//! so the probe never ends a silence it is there to measure.
//!
//! # What is written
//!
//! Tab-separated rows, one file per role, appended and flushed row by row.
//! Every time is in nanoseconds on the Unix epoch: the wall clock read once
//! when the role starts, plus a monotonic clock from then on, so a clock
//! step during a run moves nothing. A failure is a row with its reason.
//!
//! `serve.tsv`: `connection`, `sample`, `event`, `n`, `at_ns`, `cpu_ticks`,
//! `note`. `cpu_ticks` is the process's user and system time in clock
//! ticks (`/proc/self/stat`), `-` where there is no such file.
//!
//! `client.tsv`: `sample`, `leg`, `kind`, `event`, `at_ns`, `bytes`, `note`.
//! An `answered` row's `bytes` is the count of progress records the node
//! role says it sealed.
//!
//! Usage:
//!
//! ```text
//! rt_p11_progress_gaps serve  <listen addr> <bundle out file> <out dir>
//! rt_p11_progress_gaps client <leg> <host:port> <socks addr | direct> <bundle file> <out dir> <ordinary | submission> <request bytes> <hold secs> <count>
//! ```

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shekyl_noise::ClassedOpener;
use shekyl_rpc_channel::budget::HandshakeBudget;
use shekyl_rpc_channel::deadline::MESSAGE1_DEADLINE;
use shekyl_rpc_channel::handshake::{
    Client, Daemon, Message1Admission, StaticKeypair, StaticPublic, MESSAGE1_WIRE_LEN,
    MESSAGE2_LEN, MESSAGE3_LEN, MESSAGE4_LEN, PAYLOAD_LEN,
};
use shekyl_rpc_channel::{NetworkId, MLKEM768_EK_LEN, X25519_PUBLIC_LEN};
use shekyl_rpc_stream::{class_table, progress_at, progress_delay, RecordStream, SUBMISSION_CAP};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// Fixed network id. The bytes are not a deployed network, and not RT-P9's.
const BENCH_NETWORK_ID: NetworkId = [0x2b; 16];

/// Message 3's and message 4's payloads: one length for every grant set.
const PAYLOAD: [u8; PAYLOAD_LEN] = [0x5a; PAYLOAD_LEN];

/// The request's head: its whole length, the hold, the sample's number.
const HEAD_LEN: usize = 16;

/// The most bytes the node role reads for one request. The bound comes
/// before the allocation it sizes.
const MAX_REQUEST: usize = 1 << 20;

/// The longest hold the node role takes: a day.
const MAX_HOLD_SECS: u32 = 24 * 60 * 60;

/// The answer's first bytes. After them comes the count of progress
/// records the node role sealed for the sample, so the reading knows how
/// many of the arrivals before the answer were progress records: on the
/// wire the answer's record is as long as one of them.
const ANSWER_TAG: [u8; 4] = *b"done";

/// The answer's length: fixed, so the client knows its end without framing.
const ANSWER_LEN: usize = ANSWER_TAG.len() + 4;

/// How long the handshake and the request's own reading may take. Far past
/// any deadline the run could derive; a connection that does not get this
/// far is a row saying so.
const SETUP_LIMIT: Duration = Duration::from_secs(300);

/// What the client's stream waits past the hold before it gives a sample
/// up: the hold is the node's, and the answer still has the leg to cross.
const PAST_HOLD: Duration = Duration::from_secs(60 * 60);

const SERVE_HEADER: &str = "connection\tsample\tevent\tn\tat_ns\tcpu_ticks\tnote";
const CLIENT_HEADER: &str = "sample\tleg\tkind\tevent\tat_ns\tbytes\tnote";

/// The Unix epoch read once, and a monotonic clock from there.
#[derive(Clone, Copy)]
struct Clock {
    epoch_ns: u128,
    started: Instant,
}

impl Clock {
    fn start() -> Self {
        let epoch_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("a clock after 1970")
            .as_nanos();
        Self {
            epoch_ns,
            started: Instant::now(),
        }
    }

    fn at(&self, instant: Instant) -> u128 {
        self.epoch_ns + instant.saturating_duration_since(self.started).as_nanos()
    }

    fn now(&self) -> u128 {
        self.at(Instant::now())
    }
}

/// One role's rows: appended and flushed one at a time, so a run that is
/// stopped keeps what it saw.
#[derive(Clone)]
struct Rows(Arc<Mutex<File>>);

impl Rows {
    fn create(path: &Path, header: &str, clock: Clock) -> Self {
        let mut file = File::create_new(path).expect("create the rows file");
        writeln!(file, "# start\t{}", clock.epoch_ns).expect("write the start line");
        writeln!(file, "{header}").expect("write the header");
        Self(Arc::new(Mutex::new(file)))
    }

    fn row(&self, cells: &[&dyn std::fmt::Display]) {
        let line = cells
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\t");
        let mut file = self.0.lock().expect("the rows lock");
        writeln!(file, "{line}").expect("write a row");
        file.flush().expect("flush a row");
    }
}

/// A note for a row: one line, no tabs.
fn note(why: impl std::fmt::Display) -> String {
    why.to_string().replace(['\t', '\n', '\r'], " ")
}

/// The request's head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Head {
    /// The whole request's length, the head included.
    len: u32,
    hold_secs: u32,
    sample: u64,
}

impl Head {
    fn encode(self) -> [u8; HEAD_LEN] {
        let mut bytes = [0u8; HEAD_LEN];
        let (len, rest) = bytes.split_at_mut(4);
        let (hold, sample) = rest.split_at_mut(4);
        len.copy_from_slice(&self.len.to_le_bytes());
        hold.copy_from_slice(&self.hold_secs.to_le_bytes());
        sample.copy_from_slice(&self.sample.to_le_bytes());
        bytes
    }

    /// The head a peer sent, refused when its length or hold is outside
    /// what the node role takes.
    fn decode(bytes: &[u8; HEAD_LEN]) -> Result<Self, &'static str> {
        let (len, rest) = bytes.split_at(4);
        let (hold, sample) = rest.split_at(4);
        let head = Self {
            len: u32::from_le_bytes(len.try_into().map_err(|_| "the head's length")?),
            hold_secs: u32::from_le_bytes(hold.try_into().map_err(|_| "the head's hold")?),
            sample: u64::from_le_bytes(sample.try_into().map_err(|_| "the head's sample")?),
        };
        let len = usize::try_from(head.len).map_err(|_| "the request's length")?;
        if !(HEAD_LEN..=MAX_REQUEST).contains(&len) {
            return Err("the request's length is outside the probe's range");
        }
        if head.hold_secs > MAX_HOLD_SECS {
            return Err("the hold is longer than the probe takes");
        }
        Ok(head)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    match args.get(1).map(String::as_str) {
        Some("serve") if args.len() == 5 => runtime.block_on(serve(&args[2], &args[3], &args[4])),
        Some("client") if args.len() == 11 => runtime.block_on(client(&args[2..])),
        _ => {
            eprintln!("usage: see the module documentation");
            ExitCode::from(2)
        }
    }
}

fn fresh_dir(out: &str) -> PathBuf {
    let out = PathBuf::from(out);
    assert!(
        !out.exists(),
        "the output directory exists; a run never writes over another's"
    );
    std::fs::create_dir_all(&out).expect("create the output directory");
    out
}

// -------------------------------------------------------------------- node

/// The process's user and system time, in clock ticks.
#[cfg(target_os = "linux")]
fn cpu_ticks() -> String {
    let ticks = || {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        // The command's name may hold spaces; the fields after it start
        // past its closing parenthesis. `utime` and `stime` are the 14th
        // and 15th of the whole line, so the 12th and 13th from there.
        let (_, rest) = stat.rsplit_once(')')?;
        let mut fields = rest.split_whitespace().skip(11);
        let user: u64 = fields.next()?.parse().ok()?;
        let system: u64 = fields.next()?.parse().ok()?;
        user.checked_add(system)
    };
    ticks().map_or_else(|| "-".to_owned(), |ticks| ticks.to_string())
}

#[cfg(not(target_os = "linux"))]
fn cpu_ticks() -> String {
    "-".to_owned()
}

async fn serve(listen: &str, bundle_out: &str, out: &str) -> ExitCode {
    let out = fresh_dir(out);
    let clock = Clock::start();
    let daemon_id = Arc::new(StaticKeypair::generate().expect("node identity"));
    let public = daemon_id.public();
    std::fs::write(
        bundle_out,
        format!(
            "{}\n{}\n",
            hex::encode(public.x25519()),
            hex::encode(public.mlkem_ek())
        ),
    )
    .expect("write the bundle");
    let budget = Arc::new(HandshakeBudget::new(Instant::now()));
    let rows = Rows::create(&out.join("serve.tsv"), SERVE_HEADER, clock);
    let listener = TcpListener::bind(listen).await.expect("bind");
    for connection in 0u64.. {
        let (io, _) = listener.accept().await.expect("accept");
        let (daemon_id, budget, rows) = (daemon_id.clone(), budget.clone(), rows.clone());
        tokio::spawn(async move {
            let mut sample = None;
            let ended = serve_one(
                io,
                &daemon_id,
                &budget,
                clock,
                connection,
                &rows,
                &mut sample,
            );
            if let Err(why) = ended.await {
                let sample = sample.map_or_else(|| "-".to_owned(), |s: u64| s.to_string());
                rows.row(&[
                    &connection,
                    &sample,
                    &"error",
                    &"-",
                    &clock.now(),
                    &cpu_ticks(),
                    &note(why),
                ]);
            }
        });
    }
    ExitCode::SUCCESS
}

/// The node role's handshake, to a stream that holds the first record.
async fn node_stream(
    mut io: TcpStream,
    daemon_id: &StaticKeypair,
    budget: &HandshakeBudget,
) -> Result<RecordStream<TcpStream>, String> {
    let io_err = |what: &str, e: std::io::Error| format!("{what}: {e}");
    let mut m1 = vec![0u8; MESSAGE1_WIRE_LEN];
    io.read_exact(&mut m1)
        .await
        .map_err(|e| io_err("message 1", e))?;
    let daemon = match Daemon::new(&BENCH_NETWORK_ID, daemon_id).read_message1(
        &m1,
        budget,
        Instant::now(),
    ) {
        Ok(Message1Admission::Continue(daemon)) => daemon,
        Ok(Message1Admission::Busy(reply)) => {
            io.write_all(&reply)
                .await
                .map_err(|e| io_err("the busy reply", e))?;
            return Err("the handshake budget refused message 1".to_owned());
        }
        Err(_) => return Err("message 1 was refused".to_owned()),
    };
    let (daemon, m2) = daemon
        .write_message2()
        .map_err(|_| "message 2 could not be built")?;
    io.write_all(&m2)
        .await
        .map_err(|e| io_err("message 2", e))?;
    let mut m3 = vec![0u8; MESSAGE3_LEN];
    io.read_exact(&mut m3)
        .await
        .map_err(|e| io_err("message 3", e))?;
    let daemon = daemon
        .read_message3(&m3)
        .map_err(|_| "message 3 was refused")?;
    let (pending, m4) = daemon
        .write_message4(&PAYLOAD)
        .map_err(|_| "message 4 could not be built")?;
    io.write_all(&m4)
        .await
        .map_err(|e| io_err("message 4", e))?;
    // The first record, as the node's listener opens it: its header says
    // its length, and the rest follows.
    let (withheld, recv) = pending.lend();
    let mut opener = ClassedOpener::new(recv, class_table());
    let mut header = [0u8; 1];
    io.read_exact(&mut header)
        .await
        .map_err(|e| io_err("the first record's header", e))?;
    let length = opener
        .record_len(header[0])
        .map_err(|_| "the first record's header was refused")?;
    let mut wire = vec![0u8; length];
    *wire.first_mut().ok_or("an empty first record")? = header[0];
    io.read_exact(wire.get_mut(1..).ok_or("an empty first record")?)
        .await
        .map_err(|e| io_err("the first record", e))?;
    let opened = opener.open(&wire);
    let recv = opener.into_direction();
    let (session, first) = withheld
        .release(recv, opened)
        .map_err(|_| "the first record did not confirm the client")?;
    RecordStream::after_first_opened(
        io,
        session.send,
        session.recv,
        first,
        Vec::new(),
        MESSAGE1_DEADLINE,
    )
    .map_err(|e| io_err("the first record's shape", e))
}

async fn serve_one(
    io: TcpStream,
    daemon_id: &StaticKeypair,
    budget: &HandshakeBudget,
    clock: Clock,
    connection: u64,
    rows: &Rows,
    sample: &mut Option<u64>,
) -> Result<(), String> {
    io.set_nodelay(true).ok();
    let setup = async {
        let mut stream = node_stream(io, daemon_id, budget).await?;
        let mut head = [0u8; HEAD_LEN];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| format!("the request's head: {e}"))?;
        let head = Head::decode(&head)?;
        *sample = Some(head.sample);
        let len = usize::try_from(head.len).map_err(|_| "the request's length")?;
        let mut rest = vec![0u8; len.saturating_sub(HEAD_LEN)];
        stream
            .read_exact(&mut rest)
            .await
            .map_err(|e| format!("the request's body: {e}"))?;
        Ok::<_, String>((stream, head))
    };
    let (mut stream, head) = tokio::time::timeout(SETUP_LIMIT, setup)
        .await
        .map_err(|_| "the handshake and the request took longer than the probe waits")??;
    let read_at = Instant::now();
    let sample = head.sample;
    rows.row(&[
        &connection,
        &sample,
        &"request_read",
        &0,
        &clock.at(read_at),
        &cpu_ticks(),
        &head.len,
    ]);
    let hold = Duration::from_secs(u64::from(head.hold_secs));
    let mut sealed = 0u32;
    for n in 1u32.. {
        let due_in = progress_delay(n).ok_or("the schedule overflowed")?;
        tokio::time::sleep_until(tokio::time::Instant::from_std(read_at + due_in)).await;
        // The same instant the node would not seal: outside the call's limit.
        if progress_at(n, hold).is_none() {
            let mut answer = [0u8; ANSWER_LEN];
            let (tag, count) = answer.split_at_mut(ANSWER_TAG.len());
            tag.copy_from_slice(&ANSWER_TAG);
            count.copy_from_slice(&sealed.to_le_bytes());
            stream
                .write_all(&answer)
                .await
                .map_err(|e| format!("the answer: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("the answer's flush: {e}"))?;
            rows.row(&[
                &connection,
                &sample,
                &"answer",
                &n,
                &clock.now(),
                &cpu_ticks(),
                &sealed,
            ]);
            stream.shutdown().await.ok();
            return Ok(());
        }
        match stream.begin_progress() {
            Ok(true) => {
                sealed = sealed.saturating_add(1);
                stream
                    .flush()
                    .await
                    .map_err(|e| format!("progress record {n}'s flush: {e}"))?;
                rows.row(&[
                    &connection,
                    &sample,
                    &"progress",
                    &n,
                    &clock.now(),
                    &cpu_ticks(),
                    &"",
                ]);
            }
            Ok(false) => rows.row(&[
                &connection,
                &sample,
                &"progress_not_sealed",
                &n,
                &clock.now(),
                &cpu_ticks(),
                &"the stream sealed none",
            ]),
            Err(e) => return Err(format!("progress record {n}: {e}")),
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ client

fn read_bundle(path: &str) -> StaticPublic {
    let text = std::fs::read_to_string(path).expect("read the bundle");
    let mut lines = text.lines();
    let x: [u8; X25519_PUBLIC_LEN] = hex::decode(lines.next().expect("x25519 line"))
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let ek: [u8; MLKEM768_EK_LEN] = hex::decode(lines.next().expect("ek line"))
        .expect("hex")
        .try_into()
        .expect("1,184 bytes");
    StaticPublic::from_parts(x, ek).expect("a valid bundle")
}

/// The transport under the client's stream, writing a row for every read
/// that returned bytes. A progress record gives the stream's reader
/// nothing, so this is where its arrival shows. The instant is taken
/// before the row is written.
struct Tap {
    io: TcpStream,
    rows: Rows,
    clock: Clock,
    sample: u64,
    leg: String,
    kind: String,
}

impl AsyncRead for Tap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = read {
            let bytes = buf.filled().len().saturating_sub(before);
            if bytes > 0 {
                let at = self.clock.now();
                self.rows.row(&[
                    &self.sample,
                    &self.leg,
                    &self.kind,
                    &"read",
                    &at,
                    &bytes,
                    &"",
                ]);
            }
        }
        read
    }
}

impl AsyncWrite for Tap {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// What one sample is asked to do.
struct Ask<'a> {
    leg: &'a str,
    kind: &'a str,
    target: &'a str,
    socks: &'a str,
    submission: bool,
    len: u32,
    hold_secs: u32,
}

async fn client(args: &[String]) -> ExitCode {
    let [leg, target, socks, bundle, out, kind, len, hold_secs, count] = args else {
        eprintln!("usage: see the module documentation");
        return ExitCode::from(2);
    };
    let submission = match kind.as_str() {
        "ordinary" => false,
        "submission" => true,
        _ => {
            eprintln!("the kind is `ordinary` or `submission`");
            return ExitCode::from(2);
        }
    };
    let len: u32 = len.parse().expect("the request's bytes");
    let head = Head {
        len,
        hold_secs: hold_secs.parse().expect("the hold's seconds"),
        sample: 0,
    };
    if let Err(why) = Head::decode(&head.encode()) {
        eprintln!("{why}");
        return ExitCode::from(2);
    }
    if submission && usize::try_from(len).is_ok_and(|len| len > SUBMISSION_CAP) {
        eprintln!("a submission holds at most {SUBMISSION_CAP} bytes");
        return ExitCode::from(2);
    }
    let count: u64 = count.parse().expect("a count");
    let out = fresh_dir(out);
    let clock = Clock::start();
    let daemon = read_bundle(bundle);
    let client_id = StaticKeypair::generate().expect("client identity");
    let rows = Rows::create(&out.join("client.tsv"), CLIENT_HEADER, clock);
    let ask = Ask {
        leg,
        kind,
        target,
        socks,
        submission,
        len,
        hold_secs: head.hold_secs,
    };
    let mut failed = false;
    for sample in 0..count {
        let ended = client_one(&ask, &client_id, &daemon, sample, clock, &rows).await;
        match ended {
            Ok((at, sealed)) => {
                rows.row(&[&sample, leg, kind, &"answered", &clock.at(at), &sealed, &""])
            }
            Err(why) => {
                failed = true;
                rows.row(&[&sample, leg, kind, &"error", &clock.now(), &"", &note(why)]);
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// The client's handshake, to a stream over the tapped transport. The tap
/// is put under the stream once the handshake is over, so it stamps the
/// stream's reads alone.
async fn client_stream(
    ask: &Ask<'_>,
    client_id: &StaticKeypair,
    daemon: &StaticPublic,
    sample: u64,
    clock: Clock,
    rows: &Rows,
    stamp: &dyn Fn(&str, Instant),
) -> Result<RecordStream<Tap>, String> {
    let io_err = |what: &str, e: std::io::Error| format!("{what}: {e}");
    let mut io = if ask.socks == "direct" {
        TcpStream::connect(ask.target)
            .await
            .map_err(|e| io_err("connect", e))?
    } else {
        socks5_connect(ask.socks, ask.target, sample)
            .await
            .map_err(|e| io_err("connect through the proxy", e))?
    };
    io.set_nodelay(true).ok();
    stamp("connected", Instant::now());
    let (client, m1) = Client::start(&BENCH_NETWORK_ID, client_id, daemon)
        .map_err(|_| "message 1 could not be built")?;
    io.write_all(&m1)
        .await
        .map_err(|e| io_err("message 1", e))?;
    let mut m2 = vec![0u8; MESSAGE2_LEN];
    io.read_exact(&mut m2)
        .await
        .map_err(|e| io_err("message 2", e))?;
    let client = client
        .read_message2(&m2)
        .map_err(|_| "message 2 did not authenticate the node")?;
    let (client, m3) = client
        .write_message3(&PAYLOAD)
        .map_err(|_| "message 3 could not be built")?;
    io.write_all(&m3)
        .await
        .map_err(|e| io_err("message 3", e))?;
    let mut m4 = vec![0u8; MESSAGE4_LEN];
    io.read_exact(&mut m4)
        .await
        .map_err(|e| io_err("message 4", e))?;
    let (client, _grant) = client
        .read_message4(&m4)
        .map_err(|_| "message 4 was refused")?;
    stamp("handshaken", Instant::now());
    let (send, recv) = client.into_directions();
    let tap = Tap {
        io,
        rows: rows.clone(),
        clock,
        sample,
        leg: ask.leg.to_owned(),
        kind: ask.kind.to_owned(),
    };
    Ok(RecordStream::new(tap, send, recv, MESSAGE1_DEADLINE))
}

/// One sample: the instant its answer was whole and the count of progress
/// records the node role says it sealed, or why there is none.
async fn client_one(
    ask: &Ask<'_>,
    client_id: &StaticKeypair,
    daemon: &StaticPublic,
    sample: u64,
    clock: Clock,
    rows: &Rows,
) -> Result<(Instant, u32), String> {
    let stamp = |event: &str, at: Instant| {
        rows.row(&[
            &sample,
            &ask.leg,
            &ask.kind,
            &event,
            &clock.at(at),
            &"",
            &"",
        ]);
    };
    let opening = client_stream(ask, client_id, daemon, sample, clock, rows, &stamp);
    let mut stream = tokio::time::timeout(SETUP_LIMIT, opening)
        .await
        .map_err(|_| "the handshake took longer than the probe waits")??;
    let waits = Duration::from_secs(u64::from(ask.hold_secs)) + PAST_HOLD;
    stream.set_idle(waits);
    stream.expect_progress(waits);
    let mark = stream.submission_mark();
    let head = Head {
        len: ask.len,
        hold_secs: ask.hold_secs,
        sample,
    };
    let len = usize::try_from(ask.len).map_err(|_| "the request's length")?;
    let mut request = vec![0x5a; len];
    request
        .get_mut(..HEAD_LEN)
        .ok_or("a request shorter than its head")?
        .copy_from_slice(&head.encode());
    if ask.submission {
        mark.arm();
    }
    let sending = async {
        stream.write_all(&request).await?;
        stream.flush().await
    };
    tokio::time::timeout(SETUP_LIMIT, sending)
        .await
        .map_err(|_| "the request took longer to send than the probe waits")?
        .map_err(|e| format!("the request: {e}"))?;
    stamp("sent", Instant::now());
    let mut answer = [0u8; ANSWER_LEN];
    stream
        .read_exact(&mut answer)
        .await
        .map_err(|e| format!("the answer: {e}"))?;
    let answered = Instant::now();
    let (tag, sealed) = answer.split_at(ANSWER_TAG.len());
    if tag != ANSWER_TAG {
        return Err("the answer is not the node role's".to_owned());
    }
    let sealed = u32::from_le_bytes(sealed.try_into().map_err(|_| "the answer's count")?);
    Ok((answered, sealed))
}

/// A SOCKS5 CONNECT to `target` (a host name and port) through `socks`, with
/// a username of its own so Tor isolates the stream on a circuit of its own.
async fn socks5_connect(socks: &str, target: &str, sample: u64) -> std::io::Result<TcpStream> {
    let bad = |what: &str| std::io::Error::other(what.to_owned());
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| bad("target is host:port"))?;
    let port: u16 = port.parse().map_err(|_| bad("target port"))?;
    let mut s = TcpStream::connect(socks).await?;
    // Offer username/password only: it is what isolates the circuit.
    s.write_all(&[5, 1, 2]).await?;
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).await?;
    if reply != [5, 2] {
        return Err(bad("the proxy refused username authentication"));
    }
    // Unique to this connection: the process, the sample, and the instant.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let user = format!("rt-p11-{}-{sample}-{nanos}", std::process::id());
    let mut auth = vec![1, u8::try_from(user.len()).map_err(|_| bad("user"))?];
    auth.extend_from_slice(user.as_bytes());
    auth.extend_from_slice(&[1, b'x']);
    s.write_all(&auth).await?;
    s.read_exact(&mut reply).await?;
    if reply != [1, 0] {
        return Err(bad("the proxy refused the credentials"));
    }
    let mut request = vec![
        5,
        1,
        0,
        3,
        u8::try_from(host.len()).map_err(|_| bad("host"))?,
    ];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    s.write_all(&request).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(bad("the proxy could not connect"));
    }
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            usize::from(len[0]) + 2
        }
        _ => return Err(bad("the proxy's reply has an unknown address type")),
    };
    let mut skip = vec![0u8; rest];
    s.read_exact(&mut skip).await?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_head_reads_back() {
        let head = Head {
            len: 4_096,
            hold_secs: 14_400,
            sample: 0x0102_0304_0506_0708,
        };
        assert_eq!(Head::decode(&head.encode()), Ok(head));
    }

    #[test]
    fn a_head_outside_the_range_is_refused() {
        let head = |len, hold_secs| Head {
            len,
            hold_secs,
            sample: 0,
        };
        let short = u32::try_from(HEAD_LEN - 1).unwrap();
        let long = u32::try_from(MAX_REQUEST + 1).unwrap();
        assert!(Head::decode(&head(short, 0).encode()).is_err());
        assert!(Head::decode(&head(long, 0).encode()).is_err());
        assert!(Head::decode(&head(64, MAX_HOLD_SECS + 1).encode()).is_err());
        assert!(Head::decode(&head(64, MAX_HOLD_SECS).encode()).is_ok());
    }
}
