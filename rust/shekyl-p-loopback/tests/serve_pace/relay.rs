// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The requester's loopback relay: one connection to Tor, the client's
//! bytes forwarded as they arrive, Tor's response handed on at a pace.
//!
//! A stepped pace waits one step after every response write. A silence
//! is not credit. The next write is still one step, whenever the bytes
//! arrive. The handshake is not paced and its gaps are not the body
//! gap: [`crate::socks_reply::SocksReplyCursor`] names the first
//! response byte, and [`ResponseGap`] starts there.
//!
//! Given a timeline path, the relay also writes the response's arrival:
//! one line per response read, `ms bytes`, the milliseconds since the
//! first response byte and the response bytes received so far, then one
//! line `end ms kind`. It is the cutover's acceptance replay (`BA-T67`):
//! a stall cut counts against the bar when the bytes received were below
//! `SH-15`'s pace line at the cut. The holder keeps nothing per request.
//!
//! Given a [`StopAfter`], the relay is a stopped reader (`SH-15`'s
//! acceptance, Rick, 2027-01-01): it reads that many response bytes from
//! Tor and hands them on, then reads nothing and keeps its connection to
//! Tor open, both ways, for [`StopAfter::hold`], even after the client
//! has gone. The kernel's receive buffer under it still fills; the relay
//! asks for [`RELAY_RECEIVE_BUFFER`] of it. After the hold it reads what
//! is left, unpaced and handed to no one, for at most [`DRAIN_LIMIT`]: a
//! holder that cut the response has closed the stream, so the drain ends
//! at Tor's end, and its bytes are the rest of what the holder's socket
//! accepted before the cut. The timeline marks the stop with one line,
//! `stop ms`, and the drain's reads follow it as response reads.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::socks_reply::SocksReplyCursor;

/// Reads a second a stepped pace splits the rate into. The room probe
/// read 500 bytes every tenth of a second; this is that cadence at
/// whatever rate divides evenly into it.
pub(crate) const PACE_STEPS_PER_SECOND: u64 = 10;

/// The relay's receive buffer on its socket to Tor, asked before connect,
/// so the kernel cannot grow a buffer that absorbs the response at Tor's
/// speed.
const RELAY_RECEIVE_BUFFER: u32 = 16_384;

/// The largest read the unthrottled pace makes.
const UNPACED_READ_LEN: usize = 65_536;

/// How long the requester waits for the relay to record its end after
/// the client has dropped the connection. A loopback FIN and one pace
/// step both arrive inside it. A relay still blocked in its read of Tor
/// is [`RelayEnd::StillReading`].
const RELAY_END_WAIT: Duration = Duration::from_secs(1);

/// How long a stopped reader keeps its connection to Tor open, reading
/// nothing: at least 300 s (Rick, 2027-01-01), so a holder's pause limit
/// ends the connection inside it.
pub(crate) const STOPPED_HOLD: Duration = Duration::from_secs(300);

const _: () = assert!(
    STOPPED_HOLD.as_secs() >= 300,
    "the ruled hold is at least 300 s"
);

/// How long a stopped reader reads what is left after its hold. A holder
/// that cut the response has closed it, so the drain ends at Tor's end
/// well inside this; a stream still open when it passes is
/// [`RelayEnd::StillOpen`].
const DRAIN_LIMIT: Duration = Duration::from_secs(60);

/// A stopped reader: the response bytes it reads before it stops, and
/// how long it then holds the connection open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StopAfter {
    bytes: NonZeroU64,
    hold: Duration,
}

impl StopAfter {
    /// `text` is the response bytes to read before stopping, at least
    /// one unpaced read ([`UNPACED_READ_LEN`]), so no read before the
    /// SOCKS reply ends can carry the reader past the stop. The hold is
    /// [`STOPPED_HOLD`].
    ///
    /// # Panics
    ///
    /// Panics when `text` is not that number. The probe's environment is
    /// the caller, and a stop it cannot perform is the end of the run.
    pub(crate) fn from_text(text: &str) -> Self {
        let bytes: u64 = text.parse().unwrap_or_else(|_| {
            panic!("SERVE_PACE_STOP_AFTER is a number of response bytes, not {text}")
        });
        Self::new(bytes, STOPPED_HOLD)
    }

    /// `bytes` response bytes, then a hold of `hold`.
    ///
    /// # Panics
    ///
    /// Panics when `bytes` is below one unpaced read.
    pub(crate) fn new(bytes: u64, hold: Duration) -> Self {
        let floor = u64::try_from(UNPACED_READ_LEN).expect("a read length fits u64");
        assert!(
            bytes >= floor,
            "SERVE_PACE_STOP_AFTER is at least one unpaced read, {floor} bytes, not {bytes}"
        );
        Self {
            bytes: NonZeroU64::new(bytes).expect("at least one unpaced read is positive"),
            hold,
        }
    }

    /// How long the stopped reader holds the connection open.
    pub(crate) fn hold(self) -> Duration {
        self.hold
    }

    /// The response bytes the reader may still read, after `read` of them.
    fn remaining(self, read: u64) -> u64 {
        self.bytes.get().saturating_sub(read)
    }
}

/// A rate the relay can split into [`PACE_STEPS_PER_SECOND`] equal steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EvenPace(NonZeroU64);

impl EvenPace {
    /// `text` is a positive number of bytes a second that divides into
    /// [`PACE_STEPS_PER_SECOND`] equal steps.
    ///
    /// # Panics
    ///
    /// Panics when `text` is not that number. The probe's environment is
    /// the caller, and a pace it cannot perform is the end of the run.
    pub(crate) fn from_text(text: &str) -> Self {
        let rate: u64 = text
            .parse()
            .unwrap_or_else(|_| panic!("SERVE_PACE_RATE is `none` or bytes a second, not {text}"));
        let rate = NonZeroU64::new(rate).expect("SERVE_PACE_RATE is at least one byte a second");
        assert!(
            rate.get().is_multiple_of(PACE_STEPS_PER_SECOND),
            "SERVE_PACE_RATE must divide into {PACE_STEPS_PER_SECOND} equal steps, not {}",
            rate.get()
        );
        Self(rate)
    }

    fn get(self) -> u64 {
        self.0.get()
    }
}

/// How fast the relay hands Tor's response to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pace {
    /// Read up to [`UNPACED_READ_LEN`] and write at once.
    Unthrottled,
    /// Read one step, write it, wait one step.
    Stepped {
        bytes_per_second: u64,
        step: usize,
        pause: Duration,
    },
}

impl Pace {
    pub(crate) fn from_rate_text(text: &str) -> Self {
        if text == "none" {
            Self::Unthrottled
        } else {
            Self::stepped(EvenPace::from_text(text))
        }
    }

    pub(crate) fn stepped(rate: EvenPace) -> Self {
        let bytes_per_second = rate.get();
        let step = usize::try_from(bytes_per_second / PACE_STEPS_PER_SECOND).expect("a step fits");
        let pause = Duration::from_secs(1)
            / u32::try_from(PACE_STEPS_PER_SECOND).expect("the cadence fits");
        Self::Stepped {
            bytes_per_second,
            step,
            pause,
        }
    }

    fn read_len(self) -> usize {
        match self {
            Self::Unthrottled => UNPACED_READ_LEN,
            Self::Stepped { step, .. } => step,
        }
    }

    async fn after_response_write(self) {
        if let Self::Stepped { pause, .. } = self {
            tokio::time::sleep(pause).await;
        }
    }

    pub(crate) fn rate_cell(self) -> String {
        match self {
            Self::Unthrottled => "none".to_owned(),
            Self::Stepped {
                bytes_per_second, ..
            } => bytes_per_second.to_string(),
        }
    }
}

/// How the relay's connection to Tor ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayEnd {
    TorEof,
    TorError,
    ClientGone,
    TorConnectFailed,
    AcceptEnded,
    /// The server's SOCKS reply was not the persona greeting's.
    SocksReply,
    /// The client was gone and the relay was still blocked reading Tor.
    StillReading,
    /// A stopped reader's drain passed [`DRAIN_LIMIT`] with Tor's stream
    /// still open: the holder had not ended it.
    StillOpen,
}

impl RelayEnd {
    pub(crate) const fn row(self) -> &'static str {
        match self {
            Self::TorEof => "tor-eof",
            Self::TorError => "tor-error",
            Self::ClientGone => "client-gone",
            Self::TorConnectFailed => "tor-connect-failed",
            Self::AcceptEnded => "accept-ended",
            Self::SocksReply => "socks-reply",
            Self::StillReading => "still-reading",
            Self::StillOpen => "still-open",
        }
    }
}

/// The longest interval between response reads.
///
/// The first response read is not a gap. The silence before it, including
/// the dial, is the wait for the response to start.
#[derive(Clone, Copy, Debug, Default)]
struct ResponseGap {
    last: Option<Instant>,
    longest: Duration,
}

impl ResponseGap {
    fn observe(&mut self, at: Instant) {
        if let Some(last) = self.last {
            let gap = at.saturating_duration_since(last);
            if gap > self.longest {
                self.longest = gap;
            }
        }
        self.last = Some(at);
    }
}

/// What the relay has seen of one connection. `end_kind` stays unset
/// until the connection ends or the requester stops waiting.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RelayObservation {
    started: Option<Instant>,
    bytes: u64,
    first_byte: Option<Duration>,
    last_byte: Option<Duration>,
    end: Option<Duration>,
    longest_gap: Duration,
    end_kind: Option<RelayEnd>,
    /// When a stopped reader stopped reading.
    stopped: Option<Duration>,
    /// The bytes a stopped reader's drain read after its hold.
    drained: Option<u64>,
}

impl RelayObservation {
    pub(crate) fn bytes(self) -> u64 {
        self.bytes
    }

    pub(crate) fn first_byte(self) -> Option<Duration> {
        self.first_byte
    }

    pub(crate) fn last_byte(self) -> Option<Duration> {
        self.last_byte
    }

    pub(crate) fn end(self) -> Option<Duration> {
        self.end
    }

    pub(crate) fn longest_gap(self) -> Duration {
        self.longest_gap
    }

    pub(crate) fn stopped(self) -> Option<Duration> {
        self.stopped
    }

    pub(crate) fn drained(self) -> Option<u64> {
        self.drained
    }

    pub(crate) fn end_kind(self) -> RelayEnd {
        self.end_kind
            .expect("the relay records an end before its row")
    }
}

/// One relay, accepted on `addr`, running until [`finish`] reads it.
pub(crate) struct RelayRun {
    addr: SocketAddr,
    progress: Arc<Mutex<RelayObservation>>,
    task: JoinHandle<()>,
    /// How long [`finish`] waits for the relay to record its end.
    end_wait: Duration,
}

impl RelayRun {
    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }
}

/// Bind a relay and accept one client. The task connects to `socks` when
/// that client arrives.
///
/// # Panics
///
/// Panics if the relay cannot bind a loopback port.
pub(crate) async fn open_relay(
    socks: SocketAddr,
    pace: Pace,
    stop: Option<StopAfter>,
    timeline: Option<PathBuf>,
) -> RelayRun {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the relay");
    let addr = listener.local_addr().expect("the relay's address");
    let progress = Arc::new(Mutex::new(RelayObservation::default()));
    let live = Arc::clone(&progress);
    let task = tokio::spawn(async move {
        let Ok((client, _)) = listener.accept().await else {
            live.lock().expect("the relay observation").end_kind = Some(RelayEnd::AcceptEnded);
            return;
        };
        relay(client, socks, pace, stop, &live, timeline).await;
    });
    let end_wait = stop.map_or(RELAY_END_WAIT, |stop| {
        RELAY_END_WAIT + stop.hold() + DRAIN_LIMIT
    });
    RelayRun {
        addr,
        progress,
        task,
        end_wait,
    }
}

/// Wait until the relay records its end, or [`RELAY_END_WAIT`] passes
/// with the relay still reading Tor. A stopped reader's relay is waited
/// for through its hold and its drain as well.
pub(crate) async fn finish(mut run: RelayRun) -> RelayObservation {
    let joined = tokio::time::timeout(run.end_wait, &mut run.task).await;
    if joined.is_err() {
        run.task.abort();
        match (&mut run.task).await {
            Ok(()) => {}
            Err(error) if error.is_panic() => panic!("the relay task panicked: {error}"),
            Err(_cancelled) => {}
        }
    } else if let Ok(Err(error)) = joined {
        panic!("the relay task panicked: {error}");
    }
    let mut seen = run.progress.lock().expect("the relay observation");
    if seen.end_kind.is_none() {
        seen.end = seen.started.map(|started| started.elapsed());
        seen.end_kind = Some(RelayEnd::StillReading);
    }
    *seen
}

fn store(slot: &Mutex<RelayObservation>, observation: RelayObservation) {
    *slot.lock().expect("the relay observation") = observation;
}

/// The response's arrival, one line per read, for [`relay`]'s timeline.
#[derive(Default)]
struct Arrival {
    first: Option<Instant>,
    bytes: u64,
    lines: String,
}

impl Arrival {
    fn read(&mut self, at: Instant, response_bytes: usize) {
        let first = *self.first.get_or_insert(at);
        self.bytes += u64::try_from(response_bytes).expect("a read fits u64");
        let ms = at.saturating_duration_since(first).as_millis();
        writeln!(self.lines, "{ms}\t{}", self.bytes).expect("a String takes the line");
    }

    /// The stop of a stopped reader, at `at`.
    fn stop(&mut self, at: Instant) {
        let ms = self.first.map_or_else(
            || "-".to_owned(),
            |first| at.saturating_duration_since(first).as_millis().to_string(),
        );
        writeln!(self.lines, "stop\t{ms}").expect("a String takes the line");
    }

    /// The lines, ended with the relay's end at `at`.
    fn lines(mut self, at: Instant, end: RelayEnd) -> String {
        let ms = self.first.map_or_else(
            || "-".to_owned(),
            |first| at.saturating_duration_since(first).as_millis().to_string(),
        );
        writeln!(self.lines, "end\t{ms}\t{}", end.row()).expect("a String takes the line");
        self.lines
    }
}

async fn relay(
    client: TcpStream,
    socks: SocketAddr,
    pace: Pace,
    stop: Option<StopAfter>,
    slot: &Mutex<RelayObservation>,
    timeline: Option<PathBuf>,
) {
    let started = Instant::now();
    let mut observation = RelayObservation {
        started: Some(started),
        ..RelayObservation::default()
    };
    store(slot, observation);

    let socket = TcpSocket::new_v4().expect("the relay's socket");
    socket
        .set_recv_buffer_size(RELAY_RECEIVE_BUFFER)
        .expect("the relay's receive buffer");
    let Ok(tor) = socket.connect(socks).await else {
        observation.end = Some(started.elapsed());
        observation.end_kind = Some(RelayEnd::TorConnectFailed);
        store(slot, observation);
        return;
    };
    let (mut tor_read, mut tor_write) = tor.into_split();
    let (mut client_read, mut client_write) = client.into_split();

    // The request is not paced. The client's bytes go to Tor as they come.
    // A stopped reader keeps Tor's stream open when the client goes: Tor
    // ends a stream whose writer has shut down, and that end would reach
    // the holder as a closed connection, not a pause.
    let upstream = tokio::spawn(async move {
        let _copied = tokio::io::copy(&mut client_read, &mut tor_write).await;
        if stop.is_some() {
            std::future::pending::<()>().await;
        }
        let _shut = tor_write.shutdown().await;
    });

    let mut buf = vec![0u8; pace.read_len()];
    let mut cursor = SocksReplyCursor::new();
    let mut gap = ResponseGap::default();
    let mut arrival = Arrival::default();
    let mut response_bytes = 0u64;
    let end_kind = loop {
        // A stopped reader reads no more than its stop. Before the SOCKS
        // reply ends no response byte is counted, and the stop is at least
        // one whole read, so only reads after it need the cap.
        let len = match stop {
            Some(stop) if cursor.is_done() => {
                let remaining =
                    usize::try_from(stop.remaining(response_bytes)).unwrap_or(usize::MAX);
                if remaining == 0 {
                    break Read::Stopped(stop);
                }
                buf.len().min(remaining)
            }
            _ => buf.len(),
        };
        let n = match tor_read.read(&mut buf[..len]).await {
            Ok(0) => break Read::Ended(RelayEnd::TorEof),
            Ok(n) => n,
            Err(_) => break Read::Ended(RelayEnd::TorError),
        };
        let at = Instant::now();
        let (next, socks_len) = cursor.take(&buf[..n]);
        cursor = next;
        if cursor.is_refused() {
            let _wrote = client_write.write_all(&buf[..n]).await;
            break Read::Ended(RelayEnd::SocksReply);
        }
        let opens_response = n > socks_len;
        if opens_response {
            gap.observe(at);
            observation.longest_gap = gap.longest;
            arrival.read(at, n - socks_len);
            response_bytes += u64::try_from(n - socks_len).expect("a read fits u64");
        }
        if client_write.write_all(&buf[..n]).await.is_err() {
            break Read::Ended(RelayEnd::ClientGone);
        }
        observation.bytes += u64::try_from(n).expect("a read fits u64");
        let since_start = at.saturating_duration_since(started);
        observation.first_byte.get_or_insert(since_start);
        observation.last_byte = Some(since_start);
        store(slot, observation);
        if opens_response {
            pace.after_response_write().await;
        }
    };
    let end_kind = match end_kind {
        Read::Ended(end_kind) => end_kind,
        Read::Stopped(stop) => {
            let stopped = Instant::now();
            observation.stopped = Some(stopped.saturating_duration_since(started));
            store(slot, observation);
            arrival.stop(stopped);
            tokio::time::sleep(stop.hold()).await;
            drain(&mut tor_read, &mut arrival, &mut observation, slot).await
        }
    };
    upstream.abort();
    let ended = Instant::now();
    observation.end = Some(ended.saturating_duration_since(started));
    observation.end_kind = Some(end_kind);
    store(slot, observation);
    if let Some(path) = timeline {
        std::fs::write(&path, arrival.lines(ended, end_kind)).expect("write the relay's timeline");
    }
}

/// How the relay's reading of the response ended.
enum Read {
    /// The connection ended.
    Ended(RelayEnd),
    /// A stopped reader read its stop.
    Stopped(StopAfter),
}

/// A stopped reader's drain: what is left on Tor's stream after the hold,
/// read unpaced and handed to no one, until Tor's end or [`DRAIN_LIMIT`].
async fn drain(
    tor_read: &mut tokio::net::tcp::OwnedReadHalf,
    arrival: &mut Arrival,
    observation: &mut RelayObservation,
    slot: &Mutex<RelayObservation>,
) -> RelayEnd {
    let mut buf = vec![0u8; UNPACED_READ_LEN];
    observation.drained = Some(0);
    store(slot, *observation);
    let read_to_end = async {
        loop {
            let n = match tor_read.read(&mut buf).await {
                Ok(0) => return RelayEnd::TorEof,
                Ok(n) => n,
                Err(_) => return RelayEnd::TorError,
            };
            arrival.read(Instant::now(), n);
            let bytes = u64::try_from(n).expect("a read fits u64");
            observation.drained = Some(observation.drained.unwrap_or(0) + bytes);
            store(slot, *observation);
        }
    };
    tokio::time::timeout(DRAIN_LIMIT, read_to_end)
        .await
        .unwrap_or(RelayEnd::StillOpen)
}

#[test]
fn a_stepped_pace_is_one_step_of_the_second() {
    let pace = Pace::stepped(EvenPace::from_text("5000"));
    let Pace::Stepped {
        bytes_per_second,
        step,
        pause,
    } = pace
    else {
        panic!("5000 bytes a second is a stepped pace");
    };
    assert_eq!(bytes_per_second, 5_000);
    assert_eq!(step, 500);
    assert_eq!(pause, Duration::from_millis(100));
    assert_eq!(
        u64::try_from(step).expect("the step fits") * PACE_STEPS_PER_SECOND,
        bytes_per_second
    );

    let fast = Pace::stepped(EvenPace::from_text("70000"));
    let Pace::Stepped { step, pause, .. } = fast else {
        panic!("70000 bytes a second is a stepped pace");
    };
    assert_eq!(step, 7_000);
    assert_eq!(pause, Duration::from_millis(100));
}

#[test]
fn none_is_the_unthrottled_pace() {
    assert!(matches!(Pace::from_rate_text("none"), Pace::Unthrottled));
}

#[test]
#[should_panic(expected = "divide into")]
fn an_uneven_pace_is_refused() {
    let _rate = EvenPace::from_text("15");
}

#[test]
#[should_panic(expected = "at least one")]
fn a_zero_pace_is_refused() {
    let _rate = EvenPace::from_text("0");
}

#[test]
fn the_first_response_read_is_not_a_gap() {
    let mut gap = ResponseGap::default();
    let start = Instant::now();
    gap.observe(start);
    assert_eq!(gap.longest, Duration::ZERO);
    gap.observe(start + Duration::from_millis(40));
    assert_eq!(gap.longest, Duration::from_millis(40));
    gap.observe(start + Duration::from_millis(50));
    assert_eq!(gap.longest, Duration::from_millis(40));
}

#[test]
fn the_timeline_counts_response_bytes_from_the_first_response_byte() {
    let mut arrival = Arrival::default();
    let start = Instant::now();
    arrival.read(start, 100);
    arrival.read(start + Duration::from_millis(1_500), 50);
    let lines = arrival.lines(start + Duration::from_millis(31_500), RelayEnd::TorEof);
    assert_eq!(lines, "0\t100\n1500\t150\nend\t31500\ttor-eof\n");
}

#[test]
fn a_stop_below_one_unpaced_read_is_refused() {
    let refused = std::panic::catch_unwind(|| StopAfter::from_text("65535"));
    assert!(refused.is_err(), "a stop inside the first read is refused");
    assert_eq!(StopAfter::from_text("262144").hold(), STOPPED_HOLD);
}

#[test]
fn the_timeline_marks_the_stop() {
    let mut arrival = Arrival::default();
    let start = Instant::now();
    arrival.read(start, 100);
    arrival.stop(start + Duration::from_millis(200));
    arrival.read(start + Duration::from_millis(300_200), 50);
    let lines = arrival.lines(start + Duration::from_millis(300_300), RelayEnd::TorEof);
    assert_eq!(
        lines,
        "0\t100\nstop\t200\n300200\t150\nend\t300300\ttor-eof\n"
    );
}

/// A stopped reader hands on exactly its stop, holds Tor's stream open
/// through its hold after the client has gone, then drains the rest.
/// A stand-in for Tor sends the persona reply and more response than the
/// stop, then ends its stream, as Tor does after a holder's cut.
///
/// Red edits: shutting Tor's write half when the client goes (the
/// non-stopped path) ends the stream before the hold; reading without
/// the cap at the stop hands the client more than the stop.
#[tokio::test]
async fn a_stopped_reader_hands_on_its_stop_and_holds_tor_open() {
    const STOP: u64 = 131_072;
    const SENT: usize = 300_000;
    let hold = Duration::from_millis(400);
    let tor = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the stand-in Tor");
    let socks = tor.local_addr().expect("the stand-in's address");
    let stand_in = tokio::spawn(async move {
        let (stream, _) = tor.accept().await.expect("the relay connects");
        let (mut read, mut write) = stream.into_split();
        let writer = tokio::spawn(async move {
            let reply = crate::socks_reply::persona_v4_reply(&vec![0x5a; SENT]);
            write.write_all(&reply).await.expect("the response is sent");
            write
                .shutdown()
                .await
                .expect("the stand-in ends its stream");
        });
        let mut request = Vec::new();
        let _read = read.read_to_end(&mut request).await;
        let relay_closed = Instant::now();
        writer.await.expect("the stand-in's writer");
        relay_closed
    });

    let t0 = Instant::now();
    let run = open_relay(
        socks,
        Pace::Unthrottled,
        Some(StopAfter::new(STOP, hold)),
        None,
    )
    .await;
    let mut client = TcpStream::connect(run.addr())
        .await
        .expect("connect to the relay");
    let reply_len = crate::socks_reply::persona_v4_reply(&[]).len();
    let stop = usize::try_from(STOP).expect("the stop fits");
    let mut handed = vec![0u8; reply_len + stop];
    client
        .read_exact(&mut handed)
        .await
        .expect("the relay hands on its stop");
    client.shutdown().await.expect("the client gives up");
    let mut more = Vec::new();
    client
        .read_to_end(&mut more)
        .await
        .expect("the relay ends the client's connection");
    assert!(more.is_empty(), "{} bytes past the stop", more.len());

    let seen = finish(run).await;
    let relay_closed = stand_in.await.expect("the stand-in");
    let stopped = seen.stopped().expect("the relay stopped");
    assert_eq!(seen.bytes(), u64::try_from(reply_len).expect("fits") + STOP);
    assert!(
        relay_closed >= t0 + stopped + hold,
        "Tor's stream was closed {:?} after the stop, inside the hold",
        relay_closed.saturating_duration_since(t0 + stopped)
    );
    assert_eq!(
        seen.drained(),
        Some(u64::try_from(SENT).expect("fits") - STOP)
    );
    assert_eq!(seen.end_kind(), RelayEnd::TorEof);
}
