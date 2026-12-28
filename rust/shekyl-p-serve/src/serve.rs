// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's loopback serve endpoint — production successor of the
//! SP-T3 spike's `serve.rs`, whose inbound-hardening shape (decoupled
//! accept, per-step timeouts, pre-allocation request bound, aggregate-only
//! counters) was validated there and carries forward here. The spike's
//! `x-spike/v0` framing does **not** carry forward; the production route
//! is `GET /shard/{id}` (`RF-R1`).
//!
//! Integration point for the serving host (SH-1): [`PServeEndpoint::bind`]
//! plus [`PServeEndpoint::addr`] as the `ADD_ONION` `Port=` target. This
//! module does not speak Tor.
//!
//! # Why hand-rolled HTTP/1.1 rather than a framework
//!
//! Two personas served from one wallet must be **byte-indistinguishable at
//! the header level**. Every mainstream framework emits at least a `date`
//! header (a clock-skew fingerprint and liveness timestamp), most emit
//! `server`, several add `etag` or range support opportunistically. Those
//! defaults are exactly the fingerprint under discipline here, and they
//! are not reliably removable — so the response is written by hand: a
//! fixed status line, a fixed `content-type`, a computed `content-length`,
//! nothing else. [`RESPONSE_HEADER_NAMES`] is the complete set, asserted
//! by test.
//!
//! # The request header and the countersignature (`SF-D5`, `SF-D8`)
//!
//! Every request carries exactly one [`REQUEST_HEADER_NAME`] header whose
//! value decodes canonically to 73 bytes
//! `stream[1] ‖ nonce[32] ‖ anchor_height_le[8] ‖ anchor_hash[32]`. Missing,
//! duplicate, malformed, or wrong-length values are the bare 400, and so is
//! an `anchor_height` outside the persona's gate ([`anchor_within_gate`]).
//! The request is judged before the shard store is consulted, so the 400
//! does not depend on what this persona holds. A valid request for a held
//! shard is answered with the body and then the
//! persona's signature over the 113-byte transcript
//! `stream[1] ‖ nonce[32] ‖ anchor_height_le[8] ‖ anchor_hash[32] ‖ shard_id_le[8] ‖ delivery_digest[32]`
//! — its canonical encoding, the envelope — written **after** the
//! body, as the last bytes of the response, both inside one
//! `content-length`. The signer is the host's ([`PassSigner`]); this crate
//! holds no key.
//!
//! **The envelope is the receipt's.** Every width on this path is
//! [`RECEIPT_ENVELOPE_LEN`]: the envelope written, the term in the content
//! length, and the refusal trailer's fill (`serve_receipt_width_tests.rs`).
//!
//! **What the body is.** Whatever the [`ShardProvider`] holds for the
//! shard: the `shekyl_wire::shard_frame` body over the shard's archival
//! good (`SF-D8` amendment 2026-10-08). This loop neither parses nor
//! frames it — it declares the body's length, streams it, and signs for
//! it. The requester holds the expectation (its own skeleton rows) and
//! refuses a body that does not meet it; nothing this end could prepend
//! would stand in for that check. (The `RF-D4` served frame this loop used
//! to write first is deleted: it described the retired leaf-segment unit.)
//!
//! **What the signature covers.** `delivery_digest` is
//! [`pass_delivery_digest`](shekyl_archival_retention::pass_delivery_digest):
//! a digest of the body this response carries, salted by the request's
//! nonce. The persona reads the shard once, hashes each chunk as it sends
//! it, and signs the finished digest. So the signature commits to the
//! bytes delivered for this request and to no others. It does not show
//! that this persona stores them; the route's topology is what prices a
//! persona that relays.
//!
//! **Why it is last.** It is computed from the bytes ahead of it. A
//! requester holds the signature only once the whole body has crossed
//! this persona's link, and a transfer that fails mid-body yields none.
//!
//! # Five answers to a complete head
//!
//! | Response | Meaning |
//! | --- | --- |
//! | `400`, empty | The request is invalid. Decided from the head and the persona's own height; the shard store is not consulted. |
//! | `404`, empty | Not held. Only a valid request reaches this, and nothing else does. |
//! | `503`, empty | The persona cannot serve right now and the fault is its own: an unreadable tip, a store that failed, or no resident key. |
//! | `200`, body, signature | A good read. |
//! | `200`, body, refusal trailer | The signer failed after the body went out. The envelope holds [`REFUSAL_TRAILER_BYTE`] in place of a signature. |
//!
//! A held shard shows a failure and never a 404. Holdings are
//! chain-public, so a 404 for a bonded shard would already tell anyone
//! watching that the persona is failing, and would say it as "not held".
//! The three bare answers are each one fixed byte string, with the same two
//! headers as a 200 and nothing that names which check or which fault.
//!
//! A 200 is always its full declared length. A response that stops short,
//! at any offset, is transport and is retried; only the trailer says the
//! persona refused. A relay can cut a stream at a byte of its choosing and
//! cannot write into it.
//!
//! # A held shard that does not read back is reported to the store
//!
//! Three faults end a 200 short of its signature: the store fails
//! mid-body, it yields a byte past the length the body was opened at, or
//! the body ends before that length. Each is counted in
//! [`ServeCounterReader::lookup_failure_count`], and each is also reported
//! to the store the body came from
//! ([`HeldShardSource::report_fault`](crate::HeldShardSource::report_fault)),
//! so the wallet's reconcile checks that shard now rather than at its next
//! scheduled pass (`WALLET_SIDE_STORE.md` §6.7.1). The report carries the
//! opened body and nothing of the request. A requester that stops reading
//! is not a fault of the store, and reports nothing.
//!
//! # No request logging, at any level
//!
//! Not the path, not the peer, not the timing. The only observables are
//! nine aggregate monotone counters with no per-request structure:
//! [`ServeCounterReader::served_count`], [`ServeCounterReader::refused_count`],
//! [`ServeCounterReader::not_held_count`],
//! [`ServeCounterReader::lookup_failure_count`],
//! [`ServeCounterReader::sign_failure_count`],
//! [`ServeCounterReader::late_sign_failure_count`],
//! [`ServeCounterReader::accept_error_count`],
//! [`ServeCounterReader::stall_cut_count`],
//! [`ServeCounterReader::whole_response_cut_count`]. The fault report above
//! is not one: it goes to the store's owner in this process, names the
//! opened shard and nothing of the request, and is not logged.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::countersign::{anchor_within_gate, envelope, PassSigner, RECEIPT_ENVELOPE_LEN};
use crate::probe::{recognise, Head, Probes, Recognised};
use crate::provider::{ShardBody, ShardProvider};
use crate::serve_counters::{ServeCounterReader, ServeCounterWriter};
use shekyl_archival_retention::{PassRequestHeader, PassTranscript, PASS_NONCE_LEN};
use shekyl_types::{BlockHeight, SHARD_LENGTH};

// Sibling of this file, not `serve/delivery.rs`: the endpoint stays one
// module, and the digest type is private to it.
#[path = "delivery.rs"]
mod delivery;
use delivery::{read_and_fold, BodyDigest, Folded};

// The route grammar this endpoint answers — `GET /shard/{id}`, the
// `application/octet-stream` content type, the request header's name and
// textual codec, and the complete response header set — is declared once
// in `shekyl_curve_tree::serving_route` and read by both ends of the route
// (`SF-D4`: the fetch client may not depend on this crate, and one
// constant read twice is the ratification two agreeing constants are
// not). Re-exported so this crate's public surface and its tests are
// unchanged.
pub use shekyl_curve_tree::serving_route::{
    decode_request_header, is_refusal_trailer, CONTENT_TYPE, REFUSAL_TRAILER_BYTE,
    REQUEST_HEADER_NAME, RESPONSE_HEADER_NAMES, ROUTE_PREFIX,
};

/// Cap on the request head, applied **while reading** rather than after —
/// the pre-allocation bound. A shard read's request is a request line plus
/// a handful of headers, well under 1 KiB; 8 KiB leaves room for client
/// noise while bounding what a hostile peer can make the endpoint buffer.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// Maximum connections served **at once**; arrivals past the cap are
/// closed, never answered.
///
/// A shard GET carries ~3.33 MB of body. None of the per-connection
/// protections (timeouts, request bound) limits aggregate load; nor does
/// the onion's `MaxStreams`, which is per rendezvous circuit. This cap is
/// that aggregate bound. Over onion the transfer is symmetric (the
/// requester must receive the body), so the cap is concurrent-circuit
/// occupancy, not a one-sided egress tax.
///
/// **Carried placeholder (SPIKE-PIN-2): the value is not a derivation.**
/// The binding resource is *egress*, not memory: a body is streamed in
/// bounded chunks straight from the store ([`ShardBody`]), so concurrency
/// costs descriptors, tasks, and one chunk each — not `N × 3.33 MB`. Keep
/// it that way: a change that materialises whole shards silently
/// reinterprets this constant as a `MAX_INFLIGHT × 3.33 MB` resident-memory
/// budget, which at 64 is 213 MB and does not fit the rule-176 provisioning
/// floor. The W₂ rig derives the real value on that hardware; a rising
/// [`PServeEndpoint::refused_count`] is the operator signal that the
/// placeholder is binding.
pub const MAX_INFLIGHT: usize = 64;

/// Bound on reading the request head from an accepted connection.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Bound on the whole response write (head plus body). Generous because
/// 3.33 MB over a rendezvous circuit *is* the slow path — this is the
/// backstop against a peer that trickles forever, not a latency budget.
const WRITE_TIMEOUT: Duration = Duration::from_secs(600);

/// How long one write may find the socket with no room.
///
/// [`WRITE_TIMEOUT`] alone would let a peer that simply stops reading hold
/// its in-flight slot for that whole bound: [`MAX_INFLIGHT`] such
/// connections deny every witness the persona is bonded to answer, renewed
/// indefinitely for nothing. A peer that stalls blocks the next chunk
/// write, so this — not the total — is what a silent connection costs.
///
/// The clock runs only while [`write_bounded`] waits on a socket that
/// accepted nothing. Bytes accepted start it over, so a peer that keeps
/// draining is served until [`WRITE_TIMEOUT`]. A poll that finds the
/// socket writable writes, however late it is: the serving runtime runs
/// below the daemon (`SH-3`), and that lateness is not a stall.
///
/// The clock can only see what the kernel reports, so it measures the peer
/// only while the send buffer is small: see [`SEND_BUFFER_BYTES`].
const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether a write that finds no room is bounded by [`WRITE_STALL_TIMEOUT`].
///
/// The accept loop serves every connection [`StallBound::Ruled`]. The other
/// arm exists only under test or `bench-internals`, for the serve-pace
/// probe's pause measurement (`SERVE_TARGET_SOCKET.md` §5.5, `BA-T65`): it
/// records how long an honest circuit leaves the socket without room, which
/// the ruled bound would cut short. [`WRITE_TIMEOUT`] bounds both.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StallBound {
    /// One write may find no room for [`WRITE_STALL_TIMEOUT`].
    Ruled,
    /// No bound on one write; [`WRITE_TIMEOUT`] alone.
    #[cfg(any(test, feature = "bench-internals"))]
    Off,
}

/// The send buffer asked for on every accepted connection.
///
/// A full socket is reported writable again only once enough of its buffer
/// has drained: on Linux a third, and nothing here relies on less than all
/// of it. So a buffer has to drain inside [`WRITE_STALL_TIMEOUT`] at the
/// slowest pace this endpoint serves, or that clock runs out on a peer that
/// never stopped reading. That pace is a whole shard in [`WRITE_TIMEOUT`],
/// 5,000 bytes a second, which drains 150,000 bytes in the stall bound.
/// Linux doubles the size asked for (`socket(7)`, `SO_SNDBUF`;
/// [`SEND_BUFFER_KERNEL_SCALE`]), so on Linux the buffer is 131,072 bytes.
///
/// Left alone, Linux grows the buffer to 4 MiB, more than a whole shard.
/// The persona then has most of the body accepted at once and hears nothing
/// for minutes while a slow circuit drains it.
///
/// It is also what keeps the persona from reading, hashing and signing a
/// shard for a requester that has gone: this end's kernel holds no more than
/// this ahead of the peer's.
///
/// **What it does not bound.** The peer's receive buffer is the peer's. One
/// that takes a great deal at once makes its kernel grow that buffer, which
/// then opens its window only after about 260 KB has been read. Such a peer
/// is still cut if it then reads slower than about 9 KB/s. A Tor held to
/// 10 KB/s kept the buffer it started with (measured 2026-12-20, #1928).
const SEND_BUFFER_BYTES: u32 = 64 * 1024;

/// How many times the kernel multiplies the size passed to `SO_SNDBUF`.
/// Linux doubles it (`socket(7)`). Every other system we ship keeps the
/// size asked.
const SEND_BUFFER_KERNEL_SCALE: u32 = if cfg!(target_os = "linux") { 2 } else { 1 };

const _: () = {
    let pace = SHARD_LENGTH.to_raw() / WRITE_TIMEOUT.as_secs();
    // The TCP listener asks for `SEND_BUFFER_BYTES` itself. This target's
    // kernel multiplies that ask by `SEND_BUFFER_KERNEL_SCALE`.
    // `as`: each `u32` widened, in a const.
    assert!(
        SEND_BUFFER_KERNEL_SCALE as u64 * SEND_BUFFER_BYTES as u64
            <= pace * WRITE_STALL_TIMEOUT.as_secs(),
        "the send buffer drains inside the stall bound at the slowest pace served"
    );
    assert!(
        SEND_BUFFER_BYTES.is_multiple_of(SEND_BUFFER_KERNEL_SCALE),
        "the kernel scale divides the send buffer"
    );
};

/// The size a socket reports for `SO_SNDBUF` once it is set.
///
/// This is the buffer the stall rule measures. [`AskedSendBuffer`] is the
/// size passed to `setsockopt` so the socket reports this one, and
/// [`Self::ask`] is that division. The serve-pace probe is the caller
/// until the Unix-socket cutover, which passes the same ask.
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveSendBuffer(usize);

/// The size passed to `SO_SNDBUF`.
///
/// Linux doubles it; every other system we ship keeps it. The only
/// constructor is [`EffectiveSendBuffer::ask`].
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AskedSendBuffer(usize);

/// Why a byte count is not an [`EffectiveSendBuffer`].
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectiveSendBufferError {
    /// Zero is not a buffer.
    Zero,
    /// `bytes` is not a multiple of [`SEND_BUFFER_KERNEL_SCALE`].
    NotMultiple {
        /// The count that was refused.
        bytes: usize,
        /// [`SEND_BUFFER_KERNEL_SCALE`] on this target.
        scale: usize,
    },
}

#[cfg(any(test, feature = "bench-internals"))]
impl std::fmt::Display for EffectiveSendBufferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Zero => f.write_str("an effective send buffer is not zero"),
            Self::NotMultiple { bytes, scale } => write!(
                f,
                "an effective send buffer is a multiple of the kernel scale {scale}, not {bytes}"
            ),
        }
    }
}

#[cfg(any(test, feature = "bench-internals"))]
impl std::error::Error for EffectiveSendBufferError {}

/// [`SEND_BUFFER_KERNEL_SCALE`] as a `usize`. It is 1 or 2.
#[cfg(any(test, feature = "bench-internals"))]
const fn kernel_scale() -> usize {
    // `as`: a `u32` of 1 or 2, widened.
    SEND_BUFFER_KERNEL_SCALE as usize
}

#[cfg(any(test, feature = "bench-internals"))]
impl EffectiveSendBuffer {
    /// [`SEND_BUFFER_BYTES`]: the effective buffer `SH-Q4` rules.
    #[must_use]
    pub fn ruled() -> Self {
        Self::try_from(usize::try_from(SEND_BUFFER_BYTES).expect("the send buffer fits usize"))
            .expect("SEND_BUFFER_BYTES is a positive multiple of the kernel scale")
    }

    /// The size the socket reports.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.0
    }

    /// The size to pass to `SO_SNDBUF` so the socket reports `self`.
    ///
    /// The effective size divided by [`SEND_BUFFER_KERNEL_SCALE`]. Every
    /// constructor refuses a size the scale does not divide, so this
    /// division is exact.
    #[must_use]
    pub const fn ask(self) -> AskedSendBuffer {
        AskedSendBuffer(self.0 / kernel_scale())
    }
}

#[cfg(any(test, feature = "bench-internals"))]
impl AskedSendBuffer {
    /// The size passed to `SO_SNDBUF`.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.0
    }
}

#[cfg(any(test, feature = "bench-internals"))]
impl TryFrom<usize> for EffectiveSendBuffer {
    type Error = EffectiveSendBufferError;

    fn try_from(bytes: usize) -> Result<Self, Self::Error> {
        let scale = kernel_scale();
        if bytes == 0 {
            return Err(EffectiveSendBufferError::Zero);
        }
        if !bytes.is_multiple_of(scale) {
            return Err(EffectiveSendBufferError::NotMultiple { bytes, scale });
        }
        Ok(Self(bytes))
    }
}

/// The size to pass to `SO_SNDBUF` so the effective buffer is
/// [`SEND_BUFFER_BYTES`] (`SH-Q4`).
///
/// [`EffectiveSendBuffer::ask`] of [`send_buffer_effective`]. Today's TCP
/// listener still asks for [`SEND_BUFFER_BYTES`] itself; the Unix-socket
/// cutover is what switches it to this. The serve-pace probe asks for
/// this, or for the ask of another [`EffectiveSendBuffer`], and reads the
/// effective size back.
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
#[must_use]
pub fn send_buffer_to_ask() -> AskedSendBuffer {
    send_buffer_effective().ask()
}

/// The effective buffer `SH-Q4` rules: [`SEND_BUFFER_BYTES`].
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
#[must_use]
pub fn send_buffer_effective() -> EffectiveSendBuffer {
    EffectiveSendBuffer::ruled()
}

/// Internal read/write granularity for the shard body.
///
/// **Not wire framing.** The body's framing is the provider's
/// (`shekyl_wire::shard_frame`); this constant only sets how the body is
/// split across reads and writes, and the wire bytes are identical to a
/// single write.
///
/// The loops are chunked for two reasons: peak memory per in-flight
/// connection is one chunk rather than a whole shard — on the digest read
/// and on the sending read alike — and resumability, which no format round
/// has ruled in, so adding it is still a future format change, becomes a
/// change of framing on top of an already-incremental reader-writer
/// instead of a rewrite. That is the §9.5 discipline that a format
/// property must never be foreclosed by what was convenient to build.
const WRITE_CHUNK_BYTES: usize = 64 * 1024;

/// Backoff when `accept` fails (e.g. transient FD pressure). Prevents a
/// tight spin without logging or changing response shape.
///
/// `doc(hidden)`: the serve-pace probe's accept loop uses the same wait.
/// It is not an operator setting.
#[doc(hidden)]
pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(10);

/// Bound on discarding a peer's unread request bytes before close.
///
/// **Time only, deliberately.** The in-flight permit is still held during the
/// drain, so the drain must be bounded — but slot-squatting is a *duration*
/// property, and this is the bound that measures it. A byte bound does not:
/// a peer trickling a few kilobytes slowly squats the full timeout anyway,
/// while a peer that sent one honest large request gets its drain cut short.
///
/// The invariant [`close_gracefully`] is defending is **an empty receive queue
/// at drop**, not EOF as such: Linux sends RST rather than FIN when a socket
/// is dropped with unread bytes queued, and the RST discards the response
/// still in the send buffer. EOF is simply the one condition that *positively*
/// establishes the queue will stay empty, so the loop reads until it.
///
/// Hitting this timeout is therefore a normal outcome, not a failure: a peer
/// that stops sending but holds its write half open leaves `read` pending on
/// an already-drained queue, and dropping there is clean. What is not safe is
/// stopping while bytes remain — which is what a *byte* bound does. An 8 KiB
/// cap guaranteed the reset for every peer that sent more than 8 KiB, the
/// exact failure this drain exists to prevent, reintroduced by its own bound.
/// Do not add one back.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// An ephemeral loopback listener whose accepted connections have a send
/// buffer of [`SEND_BUFFER_BYTES`].
///
/// The size is set on the listening socket, before anyone knows its port.
/// Accepted sockets inherit it, and setting it turns the kernel's own
/// sizing off.
async fn loopback_listener() -> io::Result<TcpListener> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let bytes = usize::try_from(SEND_BUFFER_BYTES).expect("64 KiB fits usize");
    socket2::SockRef::from(&listener).set_send_buffer_size(bytes)?;
    Ok(listener)
}

/// A running loopback serve endpoint for one persona.
///
/// Dropping it aborts the accept loop; in-flight connection tasks are
/// detached and end at their own timeouts. `shekyl-p-host` keeps that
/// shape and *orders* it: it stops tor first, so the drop happens only
/// once no onion descriptor points at this port.
pub struct PServeEndpoint {
    addr: SocketAddr,
    accept_task: JoinHandle<()>,
    counters: ServeCounterReader,
}

impl PServeEndpoint {
    /// Bind an ephemeral **loopback** port and start answering shard reads
    /// from `provider`, countersigned by `signer`.
    ///
    /// The bind address is `127.0.0.1:0` — never a routable interface,
    /// never a wildcard. A wildcard bind would make the endpoint reachable
    /// without the rendezvous and attributable to the host's IP, the exact
    /// property the onion exists to remove. Enforced here *and*
    /// independently at the `ADD_ONION` target (`OnionPort::loopback`
    /// refuses non-loopback), because the two are separate opportunities
    /// to get it wrong.
    ///
    /// `signer` supplies the persona's height for the `SF-D5` gate and the
    /// `SF-D8` countersignature. A signer that refuses the pre-flight (the
    /// key's owner is gone) keeps the endpoint up: a valid request for a
    /// held shard gets the bare 503 before any shard byte, counted in
    /// [`Self::sign_failure_count`].
    ///
    /// # Errors
    ///
    /// The bind error, verbatim, if the loopback listener cannot be
    /// created.
    pub async fn bind(
        provider: Arc<dyn ShardProvider>,
        signer: Arc<dyn PassSigner>,
    ) -> io::Result<Self> {
        Self::serve(loopback_listener().await?, provider, signer, None)
    }

    /// [`Self::bind`], for a persona whose Tor instance probes its own
    /// onion: a head carrying a nonce held in `probes`' table is that
    /// probe. It is taken from the table and said to `probes`' sink, the
    /// connection is closed with no HTTP byte, and no counter moves
    /// ([`crate::probe`]). Recognition is the connection task's first step
    /// after the head is read, so a probe meets the connection cap as any
    /// caller does and [`Self::refused_count`] counts one that is turned
    /// away there.
    ///
    /// # Errors
    ///
    /// The bind error, verbatim, if the loopback listener cannot be
    /// created.
    pub async fn bind_with_probes(
        provider: Arc<dyn ShardProvider>,
        signer: Arc<dyn PassSigner>,
        probes: Probes,
    ) -> io::Result<Self> {
        Self::serve(loopback_listener().await?, provider, signer, Some(probes))
    }

    /// Start answering on `listener`. The one accept loop, whichever way
    /// the listener was made.
    fn serve(
        listener: TcpListener,
        provider: Arc<dyn ShardProvider>,
        signer: Arc<dyn PassSigner>,
        probes: Option<Probes>,
    ) -> io::Result<Self> {
        let addr = listener.local_addr()?;
        let counters = ServeCounterReader::zeroed();
        let writer = counters.writer();
        // Bounds concurrency without queueing: an arrival past the cap is
        // closed immediately rather than parked, so the refusal costs one
        // accept and frees the descriptor at once.
        let permits = Arc::new(Semaphore::new(MAX_INFLIGHT));
        // Decoupled accept loop: its own task, one spawned task per
        // connection, so a stalled rendezvous circuit blocks only itself.
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    // The peer address is deliberately dropped rather than
                    // bound: it is a forensic surface and nothing here may
                    // record it. Back off on accept failure so FD exhaustion
                    // cannot turn this into a tight CPU spin, and count it —
                    // a listener that has become permanently unusable is
                    // otherwise indistinguishable from a quiet epoch, and
                    // the persona would learn about it from a slash.
                    writer.record_accept_error();
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                };
                // Over capacity: drop the stream, which closes it. Not a
                // 503 — a status code would add a response shape and hand
                // a prober a free capacity oracle; a closed connection is
                // indistinguishable from ordinary circuit failure.
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    writer.record_refused();
                    drop(stream);
                    continue;
                };
                let provider = Arc::clone(&provider);
                let signer = Arc::clone(&signer);
                let connection_writer = writer.clone();
                let probes = probes.clone();
                tokio::spawn(async move {
                    // Errors are swallowed by design: a failed connection
                    // must produce no log line and no differing response,
                    // or the failure itself becomes an observable. `.ok()`
                    // rather than `let _ =` so the discard is explicit.
                    handle_connection(
                        stream,
                        provider,
                        signer,
                        probes,
                        &connection_writer,
                        StallBound::Ruled,
                    )
                    .await
                    .discard();
                    // Held for the whole connection, so the slot reopens
                    // only once the shard has finished sending. What bounds
                    // that hold against a hostile peer is
                    // WRITE_STALL_TIMEOUT, not WRITE_TIMEOUT: a connection
                    // that stops making progress costs the cap 30 s, not
                    // ten minutes.
                    drop(permit);
                });
            }
        });
        Ok(Self {
            addr,
            accept_task,
            counters,
        })
    }

    /// The read side of the counters, detached from this endpoint.
    ///
    /// Clone it to sample the totals from a task that does not hold the
    /// endpoint; the nine `*_count` getters below are the same reads, for a
    /// caller that does.
    #[must_use]
    pub fn counters(&self) -> &ServeCounterReader {
        &self.counters
    }

    /// The bound loopback address — the `ADD_ONION` `Port=` target.
    ///
    /// Bound once per endpoint (`127.0.0.1:0`), so a caller that publishes
    /// an onion against it holds a target that stays valid for as long as
    /// it holds the endpoint. `shekyl-p-host` rests on exactly that.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// See [`ServeCounterReader::served_count`].
    #[must_use]
    pub fn served_count(&self) -> u64 {
        self.counters.served_count()
    }

    /// See [`ServeCounterReader::refused_count`].
    #[must_use]
    pub fn refused_count(&self) -> u64 {
        self.counters.refused_count()
    }

    /// See [`ServeCounterReader::not_held_count`].
    #[must_use]
    pub fn not_held_count(&self) -> u64 {
        self.counters.not_held_count()
    }

    /// See [`ServeCounterReader::lookup_failure_count`].
    #[must_use]
    pub fn lookup_failure_count(&self) -> u64 {
        self.counters.lookup_failure_count()
    }

    /// See [`ServeCounterReader::sign_failure_count`].
    #[must_use]
    pub fn sign_failure_count(&self) -> u64 {
        self.counters.sign_failure_count()
    }

    /// See [`ServeCounterReader::late_sign_failure_count`].
    #[must_use]
    pub fn late_sign_failure_count(&self) -> u64 {
        self.counters.late_sign_failure_count()
    }

    /// See [`ServeCounterReader::accept_error_count`].
    #[must_use]
    pub fn accept_error_count(&self) -> u64 {
        self.counters.accept_error_count()
    }

    /// See [`ServeCounterReader::stall_cut_count`].
    #[must_use]
    pub fn stall_cut_count(&self) -> u64 {
        self.counters.stall_cut_count()
    }

    /// See [`ServeCounterReader::whole_response_cut_count`].
    #[must_use]
    pub fn whole_response_cut_count(&self) -> u64 {
        self.counters.whole_response_cut_count()
    }
}

impl Drop for PServeEndpoint {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl std::fmt::Debug for PServeEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The bound port is the mapping target of a persona's onion;
        // rendering only the shape keeps the type safe in any `{:?}`
        // context.
        f.debug_struct("PServeEndpoint").finish_non_exhaustive()
    }
}

/// Read one request head, answer it, close cleanly.
///
/// No keep-alive: each read is its own connection, which keeps the serve
/// unit unambiguous and removes connection reuse as a cross-persona
/// correlation surface. The close goes through [`close_gracefully`], which
/// is load-bearing rather than tidy — see there.
///
/// # Wire classes
///
/// * **Complete head, invalid request** (wrong path or method, malformed
///   id, a request header that is missing, duplicated or does not decode,
///   an anchor outside the gate) → the bare [`render_bad_request`] 400.
///   One response for every such cause: nothing in it names the check that
///   refused. It is decided before the shard store is consulted, so it is
///   the same whether or not the shard is held.
/// * **Complete head, valid request, shard not held** (unknown or unfrozen
///   shard) → the bare [`render_not_found`] 404.
/// * **Complete head, the persona at fault** (the tip could not be read,
///   the store failed to open the shard, or no key is resident) → the bare
///   [`render_unavailable`] 503. One response for all three; which one is
///   the counters' to say, not the wire's.
/// * **No complete head** (oversized buffer, mid-head EOF, read timeout)
///   or **over capacity** → connection close with no HTTP bytes. Same
///   class as ordinary circuit death; not a status-code oracle. Writing a
///   status after a failed head read would invent a response for peers that
///   never finished speaking HTTP, and would not match the capacity path.
///
/// # After the head of a `200`
///
/// Which of 400, 404, 503 and 200 a complete head gets is decided before
/// any byte is written. Two things can still happen to a 200:
///
/// * it ends short, mid-body — a stalled or vanished peer, or a store that
///   changed under a segment whose servability was already established
///   (corruption, or a prune of a segment being served without a pin). The
///   first is indistinguishable from ordinary circuit death; the second is
///   a store fault this crate does not hide from the operator
///   ([`PServeEndpoint::lookup_failure_count`]). Either way the requester
///   reads a stall;
/// * it completes with the refusal trailer where the signature goes — the
///   signer refused after the body
///   ([`PServeEndpoint::late_sign_failure_count`]).
///
/// Named here so a future change that lets an *ordinary* not-held answer
/// truncate — for instance a body that resolves its own servability lazily
/// — is recognised as widening a probe surface rather than as a refactor.
async fn handle_connection<S>(
    mut stream: S,
    provider: Arc<dyn ShardProvider>,
    signer: Arc<dyn PassSigner>,
    probes: Option<Probes>,
    counters: &ServeCounterWriter,
    stall: StallBound,
) -> ConnectionDone
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = match tokio::time::timeout(READ_TIMEOUT, read_head(&mut stream)).await {
        Err(_) => return ConnectionDone::NoHead(HeadMiss::Timeout),
        Ok(Err(err)) => return ConnectionDone::NoHead(HeadMiss::of(&err)),
        Ok(Ok(head)) => head,
    };

    // The persona's own probe is recognised here, before the head is
    // parsed, the gate, the store, the counters and the signer
    // (`TOR_SUPERVISOR_LIFT_ROUND.md` §4.2). Only the other arm holds a
    // `Head`, which is all the lookup and the signer take. Either arm is
    // something that came in through the onion, and the sink hears it.
    let table = probes.as_ref().map(|probes| &*probes.table);
    let head = match recognise(table, head) {
        Recognised::Probe { minted_at } => {
            if let Some(probes) = &probes {
                probes.sink.arrived(minted_at);
            }
            // The probe's dial waits for this close and reads no reply.
            close_gracefully(&mut stream).await;
            return ConnectionDone::Probe;
        }
        Recognised::Request(head) => {
            if let Some(probes) = &probes {
                probes.sink.request();
            }
            head
        }
    };

    let resolved = resolve(&head, provider, Arc::clone(&signer), counters).await;
    let status = completed_status(&resolved);

    // The two arms drain differently. A whole-response cut has already
    // dropped the write, so the connection returns the bound's error and
    // skips the drain. A write that returned — a stall cut included — is
    // drained, then propagated.
    let written =
        match write_whole_response_bounded(&mut stream, resolved, signer, counters, stall).await {
            ResponseBound::WholeResponseCut(_) => return ConnectionDone::WholeResponseCut,
            ResponseBound::Returned(written) => written,
        };
    // Close cleanly whether or not the response completed: the drain is
    // what keeps a half-read request from turning the bytes already queued
    // into an RST. A stall cut is a returned write, so it drains too.
    close_gracefully(&mut stream).await;
    ConnectionDone::from_write(status, written)
}

/// The bare answer a non-held resolution writes. A held resolution does not
/// use it: [`write_response`] returns [`WroteBody::Status`] only for the
/// three refusals.
fn completed_status(resolved: &Resolved) -> CompletedResponse {
    match resolved {
        Resolved::NotHeld => CompletedResponse::NotHeld,
        Resolved::Unavailable => CompletedResponse::Unavailable,
        Resolved::Invalid | Resolved::Held(_) => CompletedResponse::BadRequest,
    }
}

/// How one accepted connection ended.
///
/// The accept loop discards this. The serve-pace probe matches it, because
/// the handler above is the writer on a socket the endpoint cannot bind yet.
#[doc(hidden)]
#[derive(Debug)]
pub enum ConnectionDone {
    /// No complete head. Nothing was written.
    NoHead(HeadMiss),
    /// [`WRITE_TIMEOUT`] elapsed. Already counted. Not drained.
    WholeResponseCut,
    /// One write found no room for [`WRITE_STALL_TIMEOUT`]. Counted, then drained.
    StallCut,
    /// A write failed. Drained.
    WriteFailed(io::ErrorKind),
    /// A complete response was written and drained.
    Completed(CompletedResponse),
    /// The persona's own reachability probe. Closed with no HTTP bytes.
    Probe,
}

/// Why the request head was not read.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadMiss {
    /// [`READ_TIMEOUT`] elapsed.
    Timeout,
    /// The peer closed before the head ended.
    Closed,
    /// The head passed [`MAX_REQUEST_BYTES`].
    TooLong,
    /// The read failed some other way.
    Read,
}

impl HeadMiss {
    fn of(err: &io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::UnexpectedEof => Self::Closed,
            io::ErrorKind::InvalidData => Self::TooLong,
            _ => Self::Read,
        }
    }

    /// The probe's `no-head:` word.
    #[cfg(any(test, feature = "bench-internals"))]
    #[doc(hidden)]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Closed => "eof",
            Self::TooLong => "too-long",
            Self::Read => "read",
        }
    }
}

/// A response [`write_response`] finished and [`close_gracefully`] drained.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletedResponse {
    /// A 200 closed by the countersignature.
    Served,
    /// A 200 closed by the refusal trailer.
    LateRefusal,
    /// The bare 404.
    NotHeld,
    /// The bare 503.
    Unavailable,
    /// The bare 400.
    BadRequest,
}

/// Which complete body [`write_response`] produced. Errors stay `io::Error`:
/// a stall is [`io::ErrorKind::TimedOut`], and that kind is the stall's alone
/// on this path (`write` is not given `SO_SNDTIMEO`).
enum WroteBody {
    /// The bare 400, 404 or 503.
    Status,
    /// A 200 closed by the countersignature.
    Served,
    /// A 200 closed by the refusal trailer.
    RefusalTrailer,
}

impl ConnectionDone {
    /// The accept loop's end. A connection's outcome is the counters'.
    /// Every arm is named so a new ending is a compile error here.
    fn discard(self) {
        match self {
            Self::NoHead(_)
            | Self::WholeResponseCut
            | Self::StallCut
            | Self::WriteFailed(_)
            | Self::Completed(_)
            | Self::Probe => {}
        }
    }

    fn from_write(status: CompletedResponse, written: io::Result<WroteBody>) -> Self {
        match written {
            Err(err) if err.kind() == io::ErrorKind::TimedOut => Self::StallCut,
            Err(err) => Self::WriteFailed(err.kind()),
            Ok(WroteBody::Served) => Self::Completed(CompletedResponse::Served),
            Ok(WroteBody::RefusalTrailer) => Self::Completed(CompletedResponse::LateRefusal),
            Ok(WroteBody::Status) => Self::Completed(status),
        }
    }
}

/// Run [`handle_connection`] on a socket the endpoint cannot bind yet.
///
/// The serve-pace probe's socket holder (`SERVE_TARGET_SOCKET.md` §10 item 2).
/// No reachability probe: the holder is not a persona dialling itself.
/// `stall` is [`StallBound::Ruled`] for the shipped rule, or
/// [`StallBound::Off`] for the pause measurement.
/// Not part of the shipped surface: `bench-internals` and tests only.
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
pub async fn serve_accepted<S>(
    stream: S,
    provider: Arc<dyn ShardProvider>,
    signer: Arc<dyn PassSigner>,
    counters: &ServeCounterReader,
    stall: StallBound,
) -> ConnectionDone
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_connection(stream, provider, signer, None, &counters.writer(), stall).await
}

/// How [`write_whole_response_bounded`] left the response.
///
/// The arms are exclusive. [`Self::WholeResponseCut`] drops the write and
/// any stall clock still running. A write the stall rule has ended is
/// [`Self::Returned`] before the whole-response bound elapses.
#[must_use = "a whole-response cut skips the drain; a returned write does not"]
enum ResponseBound {
    /// [`write_response`] returned. A stall cut is an error here, already
    /// counted by [`write_bounded`]. The caller drains, then propagates this.
    Returned(io::Result<WroteBody>),
    /// [`WRITE_TIMEOUT`] elapsed. Already counted in
    /// [`ServeCounterReader::whole_response_cut_count`]. The caller does
    /// not drain.
    WholeResponseCut(
        #[cfg_attr(
            not(test),
            allow(
                dead_code,
                reason = "serve_stall_tests reads the bound's error; the accept loop does not"
            )
        )]
        io::Error,
    ),
}

/// The response, under the whole-response bound ([`WRITE_TIMEOUT`]).
///
/// [`ResponseBound::WholeResponseCut`] is that bound, counted where it is
/// decided. [`ResponseBound::Returned`] is the write's own result, a stall
/// cut included.
async fn write_whole_response_bounded<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resolved: Resolved,
    signer: Arc<dyn PassSigner>,
    counters: &ServeCounterWriter,
    stall: StallBound,
) -> ResponseBound {
    match tokio::time::timeout(
        WRITE_TIMEOUT,
        write_response(stream, resolved, signer, counters, stall),
    )
    .await
    {
        Ok(written) => ResponseBound::Returned(written),
        Err(_) => {
            counters.record_whole_response_cut();
            ResponseBound::WholeResponseCut(io::Error::new(
                io::ErrorKind::TimedOut,
                "response write",
            ))
        }
    }
}

/// Half-close, then discard whatever the peer still had in flight.
///
/// Dropping a socket that still has unread bytes in its receive queue makes
/// Linux send RST rather than FIN, and an RST can destroy response bytes
/// still sitting in the send buffer. Any request with a body — every `POST`
/// on the wrong-method path — or a pipelined second request would otherwise
/// see a reset instead of the bare 400, and a witness that pipelines could
/// see a *truncated shard*, failing content verification on bytes this
/// endpoint sent correctly. `connection: close` would say as much in one
/// header, but [`RESPONSE_HEADER_NAMES`] is the cross-persona fingerprint
/// and is closed; this says it at the socket layer, where it costs no
/// observable at all.
async fn close_gracefully<S>(stream: &mut S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.shutdown().await.ok();
    let mut sink = [0u8; 1024];
    tokio::time::timeout(DRAIN_TIMEOUT, async {
        // Discard until the queue is drained: EOF ends the loop, and a peer
        // that merely stops sending leaves `read` pending on an empty queue
        // until DRAIN_TIMEOUT — both are safe to drop on. Stopping while
        // bytes remain is the RST case. See DRAIN_TIMEOUT.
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

/// What a complete request head resolves to, decided before any response
/// byte is written.
enum Resolved {
    /// Not a request this endpoint answers: wrong method or route, a
    /// malformed id, a request header that is missing, duplicated or does
    /// not decode, or an anchor outside the gate. Decided from the head and
    /// the persona's own height, without consulting the shard store. The
    /// bare 400.
    Invalid,
    /// A valid request for a shard this persona does not serve (unknown id,
    /// unfrozen segment). The bare 404, and nothing else is.
    NotHeld,
    /// The persona cannot answer right now and the fault is its own: the
    /// tip the gate needs could not be read, the store failed to open the
    /// shard, or no key is resident to countersign with. The bare 503.
    Unavailable,
    /// A valid request for a held shard, with a signer that says it can
    /// sign: stream it, then countersign.
    Held(Held),
}

/// A held shard and what its countersignature will bind.
struct Held {
    body: ShardBody,
    shard_id: u64,
    fields: PassRequestHeader,
}

/// What the gate-and-lookup hop found, before it is counted.
enum Lookup {
    OutOfGate,
    NotHeld,
    /// The tip or the store could not be read.
    StoreFault,
    /// The shard is held and the signer says it cannot sign.
    NoKey,
    Held(ShardBody),
}

/// The gate, the open and the pre-flight: everything this persona does
/// before its first response byte, as one blocking-pool hop.
///
/// A named function and not a closure, like [`read_and_fold`] and
/// [`sign_envelope`], because the serve path's cost is gated per thread
/// (`benches/serve_response_iai.rs`): Callgrind keeps one collection state
/// per thread, so the gate measures these steps composed on one thread
/// (`serve_one_in_memory`), and a closure has no name to compose.
fn gate_and_open(
    signer: &dyn PassSigner,
    provider: &dyn ShardProvider,
    shard_id: u64,
    anchor_height: BlockHeight,
) -> Lookup {
    let Some(own_height) = signer.own_height() else {
        return Lookup::StoreFault;
    };
    if !anchor_within_gate(own_height, anchor_height) {
        return Lookup::OutOfGate;
    }
    match provider.shard_bytes(shard_id) {
        Err(_) => Lookup::StoreFault,
        Ok(None) => Lookup::NotHeld,
        Ok(Some(body)) => match signer.ready(shard_id, anchor_height) {
            Ok(()) => Lookup::Held(body),
            Err(_) => Lookup::NoKey,
        },
    }
}

/// The countersignature over one transcript, as canonical envelope bytes.
/// `None` when the signer refuses or returns an envelope of another
/// length. The length is the type, so a short or long envelope cannot
/// reach the wire.
fn sign_envelope(
    signer: &dyn PassSigner,
    transcript: &PassTranscript,
) -> Option<[u8; RECEIPT_ENVELOPE_LEN]> {
    envelope(&signer.sign_pass(transcript).ok()?)
}

/// The committed head of a 200: status line and headers as one byte
/// string, with the [`BodyDigest`] the body will fold through.
/// `content-length` is the body's opened length plus the envelope, both
/// exact before a byte is read. `None` if the sum does not fit.
///
/// The loop prepends nothing to the body (`SF-D8` amendment 2026-10-08):
/// the bytes after the head are the provider's, and the requester's
/// expectation of them is built from its own skeleton rows.
fn response_head(
    body_len: u64,
    envelope_len: usize,
    nonce: &[u8; PASS_NONCE_LEN],
) -> Option<(BodyDigest, Vec<u8>)> {
    let content_length = u64::try_from(envelope_len).ok()?.checked_add(body_len)?;
    let running = BodyDigest::start(body_len, nonce);
    Some((running, render_ok(content_length).into_bytes()))
}

/// Complete-head resolution: parse, gate, look up, ask the signer whether
/// it can sign. The last three run on one blocking-pool hop — `own_height`
/// may be a bounded store read (the host's choice) and opening the shard is
/// one regardless.
///
/// The request is judged first and on its own: an invalid head or an
/// out-of-window anchor is [`Resolved::Invalid`] whether or not the shard
/// is held, and never reaches the shard store. Only a valid request for a
/// shard that is not served is [`Resolved::NotHeld`]. A fault of this
/// persona's own is [`Resolved::Unavailable`], and is never dressed as
/// "not held": holdings are chain-public, so a 404 for a bonded shard
/// would tell a requester the same thing and say it falsely.
///
/// Nothing is signed here. The signature covers the bytes that are sent,
/// so it is made after them ([`write_response`]). What *is* settled here is
/// whether the key will sign at all ([`PassKey::ready`]), because that
/// is known before the first byte and a shard that cannot be countersigned
/// is not worth sending.
///
/// [`PassKey::ready`]: crate::countersign::PassKey::ready
async fn resolve(
    head: &Head,
    provider: Arc<dyn ShardProvider>,
    signer: Arc<dyn PassSigner>,
    counters: &ServeCounterWriter,
) -> Resolved {
    let Some(Request::Shard { shard_id, header }) = parse_request(head.bytes()) else {
        return Resolved::Invalid;
    };
    let Some(fields) = PassRequestHeader::from_bytes(&header) else {
        return Resolved::Invalid;
    };
    let anchor_height = fields.anchor_height();
    let looked_up = tokio::task::spawn_blocking(move || {
        gate_and_open(&*signer, &*provider, shard_id, anchor_height)
    })
    .await;
    match looked_up {
        Ok(Lookup::OutOfGate) => Resolved::Invalid,
        Ok(Lookup::NotHeld) => {
            counters.record_not_held();
            Resolved::NotHeld
        }
        Ok(Lookup::Held(body)) => Resolved::Held(Held {
            body,
            shard_id,
            fields,
        }),
        Ok(Lookup::NoKey) => {
            counters.record_sign_failure();
            Resolved::Unavailable
        }
        Ok(Lookup::StoreFault) | Err(_) => {
            counters.record_lookup_failure();
            Resolved::Unavailable
        }
    }
}

/// Write the response a head resolved to.
///
/// For a held shard: the head, the body chunk by chunk as it is read, then
/// the countersignature over what was written. The store is read once.
/// Each chunk is folded into the delivery digest ([`BodyDigest`]) as it
/// goes out, so the digest that is signed is the digest of the bytes on
/// the wire by construction, and no more than one chunk of the shard is
/// resident.
///
/// `content-length` is [`ShardBody::len`] plus the envelope's width ([`RECEIPT_ENVELOPE_LEN`]),
/// both exact before a single byte is read, so the head is committed
/// before the store is touched. Two things can go wrong after it:
///
/// * the store fails mid-body, or yields a body that is not the length it
///   was opened at — the response ends there, short, counted in
///   [`PServeEndpoint::lookup_failure_count`], and the body is reported to
///   its store
///   ([`HeldShardSource::report_fault`](crate::HeldShardSource::report_fault));
/// * the body completes and the signer refuses, or returns an envelope of
///   the wrong length — the envelope is written as the **refusal trailer**
///   ([`REFUSAL_TRAILER_BYTE`] at the envelope's width), so the response
///   is its full declared length and says in the persona's own bytes that
///   it served and did not sign. Counted in
///   [`PServeEndpoint::late_sign_failure_count`].
///
/// The trailer is why a failure is never inferred from a response that
/// stopped. A relay on the circuit can cut a response at any byte it likes,
/// the body's end included, and guard pinning puts the same relay on every
/// retry; it cannot write bytes into the stream. So a short response is
/// always transport, and only the persona can say it refused.
///
/// Generic over the sink so the invariant tests can stand a buffer in for
/// the socket and say exactly how many bytes a requester took before it
/// stopped (`serve_invariant_tests.rs`).
async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resolved: Resolved,
    signer: Arc<dyn PassSigner>,
    counters: &ServeCounterWriter,
    stall: StallBound,
) -> io::Result<WroteBody> {
    let Held {
        mut body,
        shard_id,
        fields,
    } = match resolved {
        Resolved::Invalid => {
            write_bounded(stream, render_bad_request().as_bytes(), counters, stall).await?;
            return Ok(WroteBody::Status);
        }
        Resolved::NotHeld => {
            write_bounded(stream, render_not_found().as_bytes(), counters, stall).await?;
            return Ok(WroteBody::Status);
        }
        Resolved::Unavailable => {
            write_bounded(stream, render_unavailable().as_bytes(), counters, stall).await?;
            return Ok(WroteBody::Status);
        }
        Resolved::Held(held) => held,
    };
    // The head is one write and one commitment point: the status line and
    // the headers are decided together, before the store is read, and
    // nothing of the loop's own follows them — the next byte on the wire
    // is the provider's first. (This is a loopback socket into tor, whose
    // own cell framing quantizes everything downstream, so packet
    // boundaries here are not an observable and no privacy claim rests on
    // the write count.)
    let (mut running, head) = response_head(body.len(), RECEIPT_ENVELOPE_LEN, fields.nonce())
        .ok_or_else(|| io::Error::other("response head"))?;
    write_bounded(stream, &head, counters, stall).await?;
    loop {
        // The store read is synchronous redb and the fold is a hash over
        // the chunk, so both cross to the blocking pool together: this
        // task's executor thread does neither. The body and the digest
        // travel into the hop and come back with what it produced. This
        // function cannot advance the digest itself (`absorb` is private
        // to `delivery`), so the hash cannot drift apart from the read
        // and back onto this thread; keeping the pair inside
        // `spawn_blocking` is this line's job.
        let (returned, digest, folded) =
            tokio::task::spawn_blocking(move || read_and_fold(body, running))
                .await
                .map_err(|_| io::Error::other("shard body task"))?;
        body = returned;
        running = digest;
        match folded {
            Folded::Bytes(bytes) => write_bounded(stream, &bytes, counters, stall).await?,
            Folded::End => break,
            Folded::PastLength => {
                // Do not write a byte the head did not declare, and sign
                // nothing.
                counters.record_lookup_failure();
                body.report_fault();
                return Err(io::Error::other("shard body longer than declared"));
            }
            Folded::StoreFault => {
                // The head is already out; all that is left is to close,
                // count it, and tell the store.
                counters.record_lookup_failure();
                body.report_fault();
                return Err(io::Error::other("shard body read failed mid-stream"));
            }
        }
    }
    let Some(digest) = running.finish() else {
        counters.record_lookup_failure();
        body.report_fault();
        return Err(io::Error::other("shard body shorter than declared"));
    };
    // Every body byte is written and hashed. Sign for exactly those bytes.
    let transcript = fields.transcript(shard_id, digest);
    let signed = tokio::task::spawn_blocking(move || sign_envelope(&*signer, &transcript)).await;
    let Ok(Some(signature)) = signed else {
        // The body is out and cannot be taken back. Say so, in bytes only
        // this end can write.
        counters.record_late_sign_failure();
        write_bounded(
            stream,
            &[REFUSAL_TRAILER_BYTE; RECEIPT_ENVELOPE_LEN],
            counters,
            stall,
        )
        .await?;
        return Ok(WroteBody::RefusalTrailer);
    };
    write_bounded(stream, &signature, counters, stall).await?;
    counters.record_served();
    Ok(WroteBody::Served)
}

/// What one in-memory serve produced. Mirrors the wire, outcome for
/// outcome.
#[cfg(any(test, feature = "bench-internals"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InMemoryServe {
    /// A 200 closed by the countersignature.
    Served,
    /// A 200 closed by the refusal trailer.
    Unsigned,
    /// A 200 that ended short: the store failed, or the body was not the
    /// length it was opened at.
    Truncated,
    /// The bare 400.
    BadRequest,
    /// The bare 404.
    NotHeld,
    /// The bare 503.
    Unavailable,
}

/// The request fields and the opened body of a valid request for a held
/// shard, or the refusal a complete head gets instead.
#[cfg(any(test, feature = "bench-internals"))]
fn admit_in_memory(
    provider: &dyn ShardProvider,
    signer: &dyn PassSigner,
    head: &[u8],
) -> Result<(u64, PassRequestHeader, ShardBody), InMemoryServe> {
    let Some(Request::Shard { shard_id, header }) = parse_request(head) else {
        return Err(InMemoryServe::BadRequest);
    };
    let Some(fields) = PassRequestHeader::from_bytes(&header) else {
        return Err(InMemoryServe::BadRequest);
    };
    match gate_and_open(signer, provider, shard_id, fields.anchor_height()) {
        Lookup::Held(body) => Ok((shard_id, fields, body)),
        Lookup::OutOfGate => Err(InMemoryServe::BadRequest),
        Lookup::NotHeld => Err(InMemoryServe::NotHeld),
        Lookup::StoreFault | Lookup::NoKey => Err(InMemoryServe::Unavailable),
    }
}

/// One response, composed from the steps the endpoint runs, on the calling
/// thread, into `out` instead of a socket.
///
/// For the `BA-T3` drift gate (`benches/serve_response_iai.rs`). Callgrind
/// keeps one collection state per thread and the endpoint's steps run on
/// tokio's blocking pool, whose idle work made per-thread counts drift by
/// up to 14 % between runs of one input. So the gate measures the steps
/// here: [`gate_and_open`], [`response_head`], [`read_and_fold`],
/// [`sign_envelope`], in the order [`resolve`] and [`write_response`]
/// run them. It is not a second serve path. The steps are the endpoint's
/// own functions, and `serve_bench_seam_tests.rs` holds this composition
/// to the live endpoint for every outcome: the same bytes, and the same
/// number of shard opens, chunk reads and signatures.
///
/// It keeps no counters: the endpoint's are per-endpoint state, and a
/// free function has none to keep.
///
/// Not part of the shipped surface: `bench-internals` and tests only.
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
pub fn serve_one_in_memory(
    provider: &dyn ShardProvider,
    signer: &dyn PassSigner,
    head: &[u8],
    out: &mut Vec<u8>,
) -> InMemoryServe {
    let (shard_id, fields, mut body) = match admit_in_memory(provider, signer, head) {
        Ok(admitted) => admitted,
        Err(refusal) => {
            let rendered = match refusal {
                InMemoryServe::NotHeld => render_not_found(),
                InMemoryServe::Unavailable => render_unavailable(),
                _ => render_bad_request(),
            };
            out.extend_from_slice(rendered.as_bytes());
            return refusal;
        }
    };
    let Some((mut running, response_head)) =
        response_head(body.len(), RECEIPT_ENVELOPE_LEN, fields.nonce())
    else {
        return InMemoryServe::Truncated;
    };
    out.extend_from_slice(&response_head);
    loop {
        let (returned, digest, folded) = read_and_fold(body, running);
        body = returned;
        running = digest;
        match folded {
            Folded::Bytes(bytes) => out.extend_from_slice(&bytes),
            Folded::End => break,
            Folded::PastLength | Folded::StoreFault => {
                body.report_fault();
                return InMemoryServe::Truncated;
            }
        }
    }
    let Some(digest) = running.finish() else {
        body.report_fault();
        return InMemoryServe::Truncated;
    };
    match sign_envelope(signer, &fields.transcript(shard_id, digest)) {
        Some(signature) => {
            out.extend_from_slice(&signature);
            InMemoryServe::Served
        }
        None => {
            out.extend_from_slice(&[REFUSAL_TRAILER_BYTE; RECEIPT_ENVELOPE_LEN]);
            InMemoryServe::Unsigned
        }
    }
}

/// Everything the endpoint does for a valid request before its first
/// response byte, on the calling thread: parse, gate, open, pre-flight,
/// and the 200 head rendered into `out`, ready to write. No body byte is
/// read. This is the abuse arm of `BA-T3`: work a requester has not yet
/// paid for by receiving anything, which must not grow with the shard.
///
/// Not part of the shipped surface: `bench-internals` and tests only.
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
pub fn prehead_in_memory(
    provider: &dyn ShardProvider,
    signer: &dyn PassSigner,
    head: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let Ok((_, fields, body)) = admit_in_memory(provider, signer, head) else {
        return false;
    };
    let Some((_, response_head)) = response_head(body.len(), RECEIPT_ENVELOPE_LEN, fields.nonce())
    else {
        return false;
    };
    out.extend_from_slice(&response_head);
    true
}

/// The read-and-fold loop on its own, on the calling thread: open the
/// shard, then read it at [`WRITE_CHUNK_BYTES`] and fold each chunk into
/// the delivery digest, as [`write_response`] does between writes. No
/// gate, no head rendered to a buffer, no copy out, no signature. Returns
/// the digest, or `None` if the shard is not held or is not the length
/// it was opened at.
///
/// `BA-T3` sets this beside the one-shot digest of the same bytes. The
/// difference is what interleaving the hash with the chunked read costs,
/// which the floor run of 2026-10-06 found and could not attribute.
///
/// Not part of the shipped surface: `bench-internals` and tests only.
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
pub fn read_and_fold_in_memory(
    provider: &dyn ShardProvider,
    shard_id: u64,
    nonce: &[u8; PASS_NONCE_LEN],
) -> Option<[u8; shekyl_archival_retention::PASS_DELIVERY_DIGEST_LEN]> {
    let mut body = provider.shard_bytes(shard_id).ok()??;
    let mut running = BodyDigest::start(body.len(), nonce);
    loop {
        let (returned, digest, folded) = read_and_fold(body, running);
        body = returned;
        running = digest;
        match folded {
            Folded::Bytes(_) => {}
            Folded::End => return running.finish(),
            Folded::PastLength | Folded::StoreFault => return None,
        }
    }
}

/// Write `bytes` to completion.
///
/// Each attempt is one [`AsyncWriteExt::write`]: the bytes the socket will
/// take. [`WRITE_STALL_TIMEOUT`] bounds that attempt, and bytes accepted
/// start the bound over. See that constant for why the per-wait bound, not
/// the total, is what a stalled peer costs.
///
/// [`tokio::time::timeout`] polls the write first, so a socket that has
/// room completes even when the wait has already run out. A timeout around
/// [`AsyncWriteExt::write_all`] would stay pending until the whole slice
/// was accepted and would charge that lateness to the peer.
///
/// A stall is counted here, where it is decided
/// ([`ServeCounterReader::stall_cut_count`]), so every response write is
/// one the count sees: a write that does not go through this function is
/// not bounded either.
///
/// [`StallBound::Off`] drops the per-write bound for the pause
/// measurement; the write is then bounded only by the caller's
/// [`WRITE_TIMEOUT`].
async fn write_bounded<S: AsyncWrite + Unpin>(
    stream: &mut S,
    mut bytes: &[u8],
    counters: &ServeCounterWriter,
    stall: StallBound,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let written = match stall {
            StallBound::Ruled => {
                let Ok(written) =
                    tokio::time::timeout(WRITE_STALL_TIMEOUT, stream.write(bytes)).await
                else {
                    counters.record_stall_cut();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "response write stalled",
                    ));
                };
                written
            }
            #[cfg(any(test, feature = "bench-internals"))]
            StallBound::Off => stream.write(bytes).await,
        };
        let accepted = written?;
        if accepted == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "wrote nothing"));
        }
        bytes = &bytes[accepted..];
    }
    Ok(())
}

/// Read until the end of the request head (`\r\n\r\n`), bounded by
/// [`MAX_REQUEST_BYTES`] **as the buffer grows**, so an oversized head is
/// refused before it is fully allocated.
///
/// The terminator scan only examines the newly arrived region (plus a
/// three-byte overlap), so cost stays linear in head size.
async fn read_head<S>(stream: &mut S) -> io::Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    // Index up to which `buf` has already been scanned for the terminator,
    // excluding a 3-byte overlap so a split `\r\n\r\n` across reads is found.
    let mut scanned = 0usize;
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "closed mid-head",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
        }
        let start = scanned.saturating_sub(3);
        if buf[start..].windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        scanned = buf.len();
    }
}

/// What a parsed request asks for.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    /// `GET /shard/{shard_id}` carrying one decoded [`REQUEST_HEADER_NAME`].
    Shard {
        shard_id: u64,
        header: [u8; shekyl_curve_tree::serving_route::REQUEST_HEADER_BYTES],
    },
}

/// Parse the request line and the one required header. Anything not an
/// exact `GET` on the one route, or any deviation in the header (missing,
/// duplicate, non-canonical, wrong length), is `None`, which renders the
/// bare 400.
///
/// Header *names* compare ASCII-case-insensitively and the value's
/// surrounding optional whitespace is trimmed — that is HTTP/1.1's own
/// grammar, not a second encoding. The value itself is the canonical
/// lowercase hex `decode_request_header` accepts, and nothing else.
fn parse_request(head: &[u8]) -> Option<Request> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.lines();
    let line = lines.next()?;
    let mut parts = line.split(' ');
    if parts.next()? != "GET" {
        return None;
    }
    let path = parts.next()?;
    // Require a well-formed request line tail (HTTP version token). Absent
    // or extra shape → miss, same as any other non-route.
    let _version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let shard_id = path.strip_prefix(ROUTE_PREFIX)?;
    // Exact decimal id — no path suffix, no query string.
    let shard_id = shard_id.parse::<u64>().ok()?;

    // Exactly one occurrence of the named header; every other header is
    // ignored (presence, absence, value). The blank line ends the head.
    let mut header = None;
    for field in lines.take_while(|l| !l.is_empty()) {
        let (name, value) = field.split_once(':')?;
        if !name.eq_ignore_ascii_case(REQUEST_HEADER_NAME) {
            continue;
        }
        if header.is_some() {
            return None;
        }
        header = Some(decode_request_header(value.trim_matches([' ', '\t']))?);
    }
    Some(Request::Shard {
        shard_id,
        header: header?,
    })
}

/// Status line plus exactly [`RESPONSE_HEADER_NAMES`]. One function so
/// 200 and the bare answers cannot grow a second fingerprint.
fn render_head(status: &str, len: u64) -> String {
    format!("HTTP/1.1 {status}\r\ncontent-type: {CONTENT_TYPE}\r\ncontent-length: {len}\r\n\r\n")
}

/// The success head. Exactly [`RESPONSE_HEADER_NAMES`], nothing else — no
/// `date` (a clock-skew fingerprint), no `server`, no `etag`, no
/// `accept-ranges`.
fn render_ok(len: u64) -> String {
    render_head("200 OK", len)
}

/// The answer to a valid request for a shard this persona does not hold,
/// byte-identical every time. Built from the same header names/values as
/// success so the declared set stays one source of truth.
fn render_not_found() -> String {
    render_head("404 Not Found", 0)
}

/// The answer when this persona cannot serve and the fault is its own,
/// byte-identical whichever fault: same two headers, empty body.
fn render_unavailable() -> String {
    render_head("503 Service Unavailable", 0)
}

/// The answer to a request that is not valid, byte-identical whichever
/// check refused it: same two headers, empty body, nothing that names the
/// check.
fn render_bad_request() -> String {
    render_head("400 Bad Request", 0)
}

#[cfg(test)]
mod send_buffer_tests {
    use super::{
        EffectiveSendBuffer, EffectiveSendBufferError, SEND_BUFFER_BYTES, SEND_BUFFER_KERNEL_SCALE,
    };

    #[test]
    fn the_ruled_ask_is_the_effective_size_divided_by_the_kernel_scale() {
        let effective = EffectiveSendBuffer::ruled();
        let scale = usize::try_from(SEND_BUFFER_KERNEL_SCALE).expect("the scale fits");
        assert_eq!(
            effective.bytes(),
            usize::try_from(SEND_BUFFER_BYTES).expect("the send buffer fits")
        );
        assert_eq!(effective.ask().bytes() * scale, effective.bytes());
        assert_eq!(super::send_buffer_effective(), effective);
        assert_eq!(super::send_buffer_to_ask(), effective.ask());
    }

    #[test]
    fn a_size_the_kernel_scale_does_not_divide_is_refused() {
        assert_eq!(
            EffectiveSendBuffer::try_from(0),
            Err(EffectiveSendBufferError::Zero)
        );
        let scale = usize::try_from(SEND_BUFFER_KERNEL_SCALE).expect("the scale fits");
        let one_unit = EffectiveSendBuffer::try_from(scale).expect("the scale itself divides");
        assert_eq!(one_unit.ask().bytes(), 1);
        // Scale 1 divides every positive count, so the refusal exists only
        // where the kernel doubles. Dropping the multiple check goes red
        // on Linux.
        let off_scale = EffectiveSendBuffer::try_from(scale + 1);
        if scale == 1 {
            assert_eq!(off_scale.expect("scale 1 divides every count").bytes(), 2);
        } else {
            assert_eq!(
                off_scale,
                Err(EffectiveSendBufferError::NotMultiple {
                    bytes: scale + 1,
                    scale,
                })
            );
        }
    }
}

#[cfg(test)]
#[path = "serve_tests.rs"]
mod tests;
