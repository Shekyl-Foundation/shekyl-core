// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Sans-IO framing for the Tor control protocol's reply stream — the demux at
//! the heart of the SP-T0a control client.
//!
//! # The protocol, in one paragraph
//!
//! The control port speaks line-based ASCII over TCP, each line `CRLF`-terminated
//! ([control-spec] §2.3). A *reply* is one or more framing lines that all begin
//! with the same 3-digit status code; the 4th byte is the separator that drives
//! the state machine:
//!
//! - `XYZ<SP>` — the **last** line of the reply (`"250 OK"`).
//! - `XYZ-` — a **mid** line; more framing lines follow (`"250-key=value"`).
//! - `XYZ+` — the start of a **multi-line data block**: every following line is
//!   verbatim data until a line containing only `"."`, dot-unstuffed (a data line
//!   beginning with `.` was sent with an extra leading `.`).
//!
//! # Why sans-IO
//!
//! Tor multiplexes asynchronous events (status `650`) with command replies on the
//! one socket, and a reader that mis-frames a single event poisons every read
//! after it. So the framing — where the protocol's subtleties live — is isolated
//! here as a pure, synchronous state machine: bytes in via [`ReplyFramer::push_bytes`],
//! complete [`ControlReply`]s out via [`ReplyFramer::next_reply`]. No socket, no
//! `tokio`, no blocking. The async control loop (a later slice) owns the socket
//! and the poll/phase drain and feeds this framer; the consequence is that the
//! bulk of the demux's correctness is pinned by KATs in the normal unit gate, not
//! deferred to a live-Tor integration job.
//!
//! [control-spec]: https://spec.torproject.org/control-spec/

/// Status code Tor stamps on every asynchronous (`SETEVENTS`) event reply, as
/// distinct from a synchronous command reply (control-spec §4.1).
pub const ASYNC_EVENT_STATUS: u16 = 650;

/// Upper bound on the bytes the framer will buffer for an **ordinary** reply —
/// both one un-terminated line and the running total of an un-terminated reply.
/// Past it, [`ReplyFramer::next_reply`] returns [`FramingError::ReplyTooLarge`]
/// so the caller tears the connection down rather than buffering forever.
///
/// Every reply the crate issues except one is tiny (status lines, `STREAM`
/// events, `ADD_ONION`, listener discovery), so this is the bound that holds on
/// essentially the whole connection. The control port is loopback-local, so this
/// is defense-in-depth against a misbehaving — or compromised — local Tor
/// (DoS-never-theft), not an adversarial-network bound.
pub const ORDINARY_REPLY_BYTES: usize = 256 * 1024;

/// Upper bound while a **bulk** command is on the wire — today only `GETINFO
/// ns/all`, which returns the full network-status candidate set for vanguard
/// selection and is multi-megabyte on a live consensus.
///
/// Granted per command by [`ReplyBudget`], never globally: one command's
/// legitimate need must not become every reply path's allowance. The actor arms
/// this the moment the bulk line goes on the wire and drops back to
/// [`ORDINARY_REPLY_BYTES`] as soon as its reply lands.
///
/// **Headroom, stated rather than assumed:** an `ns/all` entry is ~250 bytes
/// over ~8.5 k relays, so a present-day consensus is ~2 MB — roughly 7× under
/// this bound. Exceeding it is not a soft failure: the framer's trip is a stream
/// error, and the actor treats a stream error as a desync it will not reconnect
/// into, so the incarnation dies and the supervisor retries into the same wall.
/// The condition is global (every incarnation sees the same consensus), so the
/// diagnostic has to carry its own remedy — hence `ReplyTooLarge` naming the
/// limit it hit. Growth toward this number is the signal to raise it.
pub const BULK_REPLY_BYTES: usize = 16 * 1024 * 1024;

/// Per-entry cost charged on top of a line's own bytes, so the byte cap bounds
/// the framer's **real** memory rather than only its payload.
///
/// A `Vec<String>` entry costs a `String` header plus its heap allocation; a
/// flood of empty mid-lines (`250-\r\n`, payload `""`) would otherwise grow
/// `lines` by ~24 bytes an entry while the charge stayed at 4. Charging the
/// header makes [`ORDINARY_REPLY_BYTES`] an honest memory bound instead of one a
/// tiny-line flood can multiply.
const PER_LINE_OVERHEAD: usize = std::mem::size_of::<String>();

/// Reclaim the consumed prefix of `buf` once it passes this size, so the buffer
/// does not retain already-returned lines indefinitely. Keeps a steady stream of
/// small replies bounded without compacting on every line.
const COMPACT_THRESHOLD: usize = 8 * 1024;

/// A complete, framed control-port reply — either a synchronous command reply or
/// an asynchronous event (forked apart by [`Self::classify`] into [`Framed`]).
///
/// The payload (`status`, and the lines with status + separator stripped and `+`
/// data blocks folded + dot-unstuffed) is reached through [`Self::status`] /
/// [`Self::lines`], **not** public fields. `lines` is a forensic surface (a
/// `STREAM` event's circuit IDs / targets), so the whole posture — private
/// fields, a borrowing accessor, a redacting `Debug`, no `Clone` — keeps the
/// crate's no-log invariant from being bypassed by a casual `reply.lines`
/// grab-and-log. Same shape as `SocksUsername` in `shekyl-p-transport`.
///
/// Equality is the payload's: two replies with the same status and lines are
/// equal wherever each was read ([`Self::events_before`] and
/// [`Self::drops_before`] aside).
pub struct ControlReply {
    /// The 3-digit status code shared by every framing line of the reply.
    status: u16,
    /// Payload lines, status + separator stripped; data blocks folded in.
    lines: Vec<String>,
    /// How many events the connection's [`EventSink`] had routed before this
    /// reply was read: its place in the stream, against the events. Zero
    /// until the control actor or the sink stamps it.
    ///
    /// [`EventSink`]: super::EventSink
    events_before: u64,
    /// How many events that sink had dropped before this reply was read.
    /// A fetch's window lost an event when the fence's count is past the
    /// `HSFETCH` reply's (`TOR_SUPERVISOR.md` §4.13, `TSR-F2`).
    drops_before: u64,
}

impl PartialEq for ControlReply {
    fn eq(&self, other: &Self) -> bool {
        self.status == other.status && self.lines == other.lines
    }
}

impl Eq for ControlReply {}

impl ControlReply {
    /// The reply's 3-digit status code.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// How many events this connection's sink had routed before this reply
    /// was read: for an event, the events before it; for a command reply,
    /// the events Tor wrote before that reply. An event came after a command
    /// reply exactly when its count is at least the reply's. Both are stamped
    /// on the control read loop, in the order the stream carried them, so
    /// the comparison is the stream's order, not the order a consumer took
    /// them in (`TOR_SUPERVISOR.md` §4.13).
    #[must_use]
    pub fn events_before(&self) -> u64 {
        self.events_before
    }

    /// How many events this connection's sink had dropped before this reply
    /// was read. See [`Self::events_before`] for who stamps it.
    #[must_use]
    pub fn drops_before(&self) -> u64 {
        self.drops_before
    }

    /// Stamp this reply's place among the events, and how many the sink had
    /// already dropped (see [`Self::events_before`]). The read loop and the
    /// sink call it.
    pub(crate) fn stamp(&mut self, events_before: u64, drops_before: u64) {
        self.events_before = events_before;
        self.drops_before = drops_before;
    }

    /// The reply's payload lines (status + separator stripped, `+` data blocks
    /// folded). A **forensic surface** — parse it, never log it.
    #[must_use]
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// `true` iff this is an asynchronous event (status `650`) rather than a
    /// command reply. Private — it is the discriminant [`Self::classify`] uses;
    /// [`Self::classify`] is the intended fork. (`status()` and
    /// [`ASYNC_EVENT_STATUS`] stay public — `status()` is needed to check
    /// command-reply codes — so the split *can* still be re-derived by hand; this
    /// is the canonical fork, not a hard prohibition.)
    #[must_use]
    fn is_async_event(&self) -> bool {
        self.status == ASYNC_EVENT_STATUS
    }

    /// Fork this reply into [`Framed`] (status `650` ⇒ event). Consuming `self`
    /// classifies it exactly once — a `Framed` value cannot be classified twice or
    /// routed to both arms. A consumer that routes on the result (the control actor
    /// does, at its read-loop boundary) then hands its command path an
    /// already-classified reply rather than re-checking the status.
    #[must_use]
    pub fn classify(self) -> Framed {
        if self.is_async_event() {
            Framed::AsyncEvent(self)
        } else {
            Framed::CommandReply(self)
        }
    }
}

/// The two things a control reply can be, separated by [`ControlReply::classify`].
/// A consumer that routes on this enum hands its command path a
/// [`Framed::CommandReply`] — a reply already classified as a command, so an async
/// event cannot reach the command path. The control actor classifies once, at its
/// read-loop boundary, and routes on `Framed` for exactly this reason (rather than
/// re-checking a status at each use site).
///
/// The derived `Debug` delegates to [`ControlReply`]'s redacting one, so the
/// control-port payload stays unlogged here too.
#[derive(Debug, PartialEq, Eq)]
pub enum Framed {
    /// A synchronous command reply (status ≠ `650`) — the answer to the single
    /// in-flight command.
    CommandReply(ControlReply),
    /// An asynchronous `SETEVENTS` event (status `650`) — routed to the event
    /// drain, never matched to a command.
    AsyncEvent(ControlReply),
}

// Redacting `Debug` (not derived): `lines` carries the control-port payload — a
// `STREAM` event's circuit IDs and targets, a `GETINFO` value — and the crate's
// no-log invariant says that must not reach a log, including via a stray `{:?}`,
// an `assert_eq!` failure message, or a panic backtrace. Render only the
// non-sensitive shape (`status` + line count); the `..` marks `lines` omitted.
// Same posture as `SocksUsername` in `shekyl-p-transport`.
impl std::fmt::Debug for ControlReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlReply")
            .field("status", &self.status)
            .field("line_count", &self.lines.len())
            .finish_non_exhaustive()
    }
}

/// A control byte stream could not be framed. Every variant means the stream has
/// desynchronised: there is no safe mid-reply resync point (a mis-framed line
/// poisons all that follow), so the caller must tear the connection down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FramingError {
    /// A reply line was not valid UTF-8.
    InvalidUtf8,
    /// A framing line was shorter than the `XYZ<sep>` minimum (4 bytes).
    ///
    /// Carries only the length — never the bytes. The control port is a forensic
    /// surface: a desynced line may be misaligned payload (circuit IDs, targets)
    /// that must not reach a log via the error's `Display` *or* `Debug`. The other
    /// content-free variants below share this reason.
    ShortLine {
        /// Byte length of the runt line.
        len: usize,
    },
    /// The 3-character status prefix was not three ASCII digits (content-free; see
    /// [`Self::ShortLine`]).
    NonNumericStatus {
        /// Byte length of the offending line.
        len: usize,
    },
    /// The separator (4th byte) was not one of `' '`, `'-'`, `'+'` (content-free;
    /// see [`Self::ShortLine`]).
    BadSeparator {
        /// Byte length of the offending line.
        len: usize,
    },
    /// Two framing lines of one reply disagreed on the status code.
    StatusMismatch {
        /// Status code set by the reply's first framing line.
        first: u16,
        /// Conflicting code on a later framing line.
        found: u16,
    },
    /// A single line, or the running total of one reply, exceeded the buffer cap
    /// in force ([`ReplyBudget`]) without terminating — an un-terminated
    /// line/reply that would otherwise buffer without bound (DoS). Content-free:
    /// only the limit.
    ReplyTooLarge {
        /// The byte cap that was exceeded.
        limit: usize,
    },
}

impl std::fmt::Display for FramingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUtf8 => write!(f, "control reply line was not valid UTF-8"),
            Self::ShortLine { len } => write!(f, "control framing line too short ({len} bytes)"),
            Self::NonNumericStatus { len } => {
                write!(f, "control status prefix not numeric ({len}-byte line)")
            }
            Self::BadSeparator { len } => {
                write!(
                    f,
                    "control framing line has an invalid separator ({len}-byte line)"
                )
            }
            Self::StatusMismatch { first, found } => {
                write!(f, "control reply status codes disagree: {first} != {found}")
            }
            Self::ReplyTooLarge { limit } => {
                write!(f, "control reply exceeded the {limit}-byte buffer cap")
            }
        }
    }
}

impl std::error::Error for FramingError {}

/// The framer's live per-reply byte cap, shared with the actor that knows which
/// command is on the wire.
///
/// A *budget* rather than a constant because exactly one command — `GETINFO
/// ns/all` — legitimately returns megabytes. Sizing a single global cap to that
/// outlier would hand a misbehaving local Tor a 64× larger buffer on every path
/// that does not need it (status lines, `STREAM` events, `ADD_ONION`), so the
/// allowance is granted for the round trip that needs it and withdrawn again.
///
/// Cloning shares the cell: the framer reads it while the actor writes it from
/// its own task, which is why it is an atomic and not a plain field.
///
/// The writer arms the allowance **before** putting the bulk command on the
/// wire, so the store precedes the existence of any byte it governs. `Release`
/// / `Acquire` is what makes that ordering a guarantee rather than an
/// observation about how fast a task gets rescheduled — and on the platforms
/// this runs on it costs nothing over `Relaxed`.
#[derive(Clone, Debug)]
pub struct ReplyBudget(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl ReplyBudget {
    /// A budget holding the ordinary cap.
    #[must_use]
    pub fn new() -> Self {
        Self(std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(
            ORDINARY_REPLY_BYTES,
        )))
    }

    /// Raise the cap to [`BULK_REPLY_BYTES`] for the bulk command about to go on
    /// the wire.
    pub fn arm_bulk(&self) {
        self.0
            .store(BULK_REPLY_BYTES, std::sync::atomic::Ordering::Release);
    }

    /// Drop back to [`ORDINARY_REPLY_BYTES`] — called as soon as the bulk reply
    /// lands (or the command fails), so the wide allowance never outlives the
    /// one round trip that earned it.
    pub fn restore_ordinary(&self) {
        self.0
            .store(ORDINARY_REPLY_BYTES, std::sync::atomic::Ordering::Release);
    }

    /// The cap in force right now.
    fn limit(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Default for ReplyBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// Sans-IO state machine that frames a Tor control byte stream into
/// [`ControlReply`]s. Feed bytes with [`Self::push_bytes`] as the socket yields
/// them; pull complete replies with [`Self::next_reply`] until it returns
/// `Ok(None)` (need more bytes). Reply state persists across calls, so a reply
/// may span any number of `push_bytes` chunks.
#[derive(Default)]
pub struct ReplyFramer {
    /// Raw bytes not yet split into a complete `CRLF`-terminated line.
    buf: Vec<u8>,
    /// Payload lines accumulated for the reply currently being assembled.
    lines: Vec<String>,
    /// Status code of the in-progress reply (set by its first framing line).
    status: Option<u16>,
    /// `true` while inside a `XYZ+ … .` multi-line data block.
    in_data_block: bool,
    /// Running DoS charge for the in-progress reply: each line's **wire length,
    /// `CRLF` stripped** (`line.len()`) **plus [`PER_LINE_OVERHEAD`]**, plus the `\n`
    /// every `+` fold inserts. Charging the per-entry header is what makes the charge
    /// an upper bound on real memory rather than only on payload: empty mid-lines
    /// (`250-\r\n`, payload `""`) cost ~24 bytes of `Vec<String>` each, so a charge of
    /// their 4 wire bytes alone would let a flood grow `lines` sixfold past the cap.
    /// Bounds an un-terminated *reply* (many lines, no end line) against
    /// [`Self::budget`]; reset when a reply completes.
    reply_bytes: usize,
    /// Start of the unconsumed bytes in `buf`. [`Self::take_line`] advances this
    /// rather than front-draining per line, and [`Self::compact`] reclaims the
    /// consumed prefix occasionally — so consuming a burst of buffered lines is
    /// O(n), not O(n²).
    read_pos: usize,
    /// `buf` index (≥ `read_pos`) from which the next `CRLF` search resumes, so a
    /// trickled line is scanned once rather than rescanned each call.
    scan_from: usize,
    /// The live cap, owned by whoever knows which command is on the wire. A
    /// stand-alone framer (the handshake's, and every KAT here) holds its own at
    /// [`ORDINARY_REPLY_BYTES`].
    budget: ReplyBudget,
}

// Redacting `Debug` (not derived): `buf` holds raw control bytes mid-assembly and
// `lines` holds the in-progress reply's payload — circuit IDs / targets — the same
// forensic surface `ControlReply` redacts. The framer is `pub` (and the actor that
// owns one would otherwise expose it), so it must not leak that content via a stray
// `{:?}` or a panic backtrace: render only non-sensitive shape (lengths, offsets,
// the status code), never `buf` or `lines` content.
impl std::fmt::Debug for ReplyFramer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplyFramer")
            .field("buf_len", &self.buf.len())
            .field("line_count", &self.lines.len())
            .field("status", &self.status)
            .field("in_data_block", &self.in_data_block)
            .field("reply_bytes", &self.reply_bytes)
            .field("read_pos", &self.read_pos)
            .field("scan_from", &self.scan_from)
            .finish_non_exhaustive()
    }
}

impl ReplyFramer {
    /// A fresh framer with no buffered bytes and its own ordinary-cap budget.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The budget cell this framer charges against — cloned by the actor so it
    /// can widen the cap for the one bulk command and narrow it again after.
    #[must_use]
    pub fn budget(&self) -> ReplyBudget {
        self.budget.clone()
    }

    /// Append freshly-read socket bytes. Does not parse; call
    /// [`Self::next_reply`] to drain complete replies.
    pub fn push_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Frame and return the next complete reply, or `Ok(None)` if the buffered
    /// bytes do not yet contain one (feed more and retry). `Err` means the stream
    /// desynced — tear the connection down.
    pub fn next_reply(&mut self) -> Result<Option<ControlReply>, FramingError> {
        while let Some(line) = self.take_line()? {
            // Bound an un-terminated reply: many valid lines with no end line grow
            // `self.lines` without bound. (`take_line` separately bounds a single
            // un-terminated *line*.) The per-entry header rides along so the charge
            // bounds real memory, not just payload. `reply_bytes` resets in `finish`.
            self.charge_reply_bytes(line.len() + PER_LINE_OVERHEAD)?;
            // Inside a `+` data block every line is verbatim data until a lone
            // `.`; nothing here is a framing line.
            if self.in_data_block {
                if line == "." {
                    self.in_data_block = false;
                } else {
                    // Dot-unstuff: a data line beginning with `.` was sent with
                    // one extra leading `.` (control-spec §2.4).
                    let data = line.strip_prefix('.').unwrap_or(&line);
                    if let Some(last) = self.lines.last_mut() {
                        last.push('\n');
                        last.push_str(data);
                    }
                    // The folded `\n` is real buffered state the `line.len()` charge
                    // above misses — without it a flood of empty data lines grows
                    // the entry unbounded while `reply_bytes` stays flat. Charge it.
                    self.charge_reply_bytes(1)?;
                }
                continue;
            }

            let bytes = line.as_bytes();
            if bytes.len() < 4 {
                return Err(FramingError::ShortLine { len: bytes.len() });
            }
            if !(bytes[0].is_ascii_digit()
                && bytes[1].is_ascii_digit()
                && bytes[2].is_ascii_digit())
            {
                return Err(FramingError::NonNumericStatus { len: bytes.len() });
            }
            // Three ASCII digits → no overflow (≤ 999) and byte index 4 is a
            // char boundary (digits + an ASCII separator are single-byte).
            let status = (u16::from(bytes[0] - b'0')) * 100
                + (u16::from(bytes[1] - b'0')) * 10
                + u16::from(bytes[2] - b'0');
            match self.status {
                Some(first) if first != status => {
                    return Err(FramingError::StatusMismatch {
                        first,
                        found: status,
                    });
                }
                Some(_) => {}
                None => {
                    self.status = Some(status);
                    // An event is held to the ordinary cap whatever command is in
                    // flight. Its first line was charged before its status was
                    // known, possibly under a bulk allowance, so check it again now.
                    self.charge_reply_bytes(0)?;
                }
            }

            match bytes[3] {
                b' ' => {
                    // End of reply.
                    self.lines.push(line[4..].to_owned());
                    return Ok(Some(self.finish(status)));
                }
                b'-' => self.lines.push(line[4..].to_owned()),
                b'+' => {
                    self.lines.push(line[4..].to_owned());
                    self.in_data_block = true;
                }
                _ => return Err(FramingError::BadSeparator { len: bytes.len() }),
            }
        }
        Ok(None)
    }

    /// Charge `n` bytes toward the in-progress reply and trip the live cap if
    /// exceeded. Called with each line's length **and** the `\n` a data-block fold
    /// inserts, so the running total conservatively bounds the buffered reply
    /// memory — closing the hole where a folded `\n` (e.g. a flood of empty data
    /// lines) would otherwise go uncounted.
    ///
    /// A `650` event never gets the bulk allowance. The allowance is granted to the
    /// command on the wire, and an event is not its reply: an event held in the
    /// event queue is at most [`ORDINARY_REPLY_BYTES`], which is what the queue's
    /// memory bound is stated in.
    fn charge_reply_bytes(&mut self, n: usize) -> Result<(), FramingError> {
        let limit = if self.status == Some(ASYNC_EVENT_STATUS) {
            ORDINARY_REPLY_BYTES.min(self.budget.limit())
        } else {
            self.budget.limit()
        };
        self.reply_bytes = self.reply_bytes.saturating_add(n);
        if self.reply_bytes > limit {
            return Err(FramingError::ReplyTooLarge { limit });
        }
        Ok(())
    }

    /// Take the assembled reply and reset for the next one. `status` is threaded
    /// from the framing line that closed the reply (always `== self.status`), so
    /// there is no status `Option` to unwrap — "a finished reply with no status"
    /// is unrepresentable here, rather than a `0` papered over a logic bug.
    fn finish(&mut self, status: u16) -> ControlReply {
        self.status = None;
        self.reply_bytes = 0;
        let lines = std::mem::take(&mut self.lines);
        ControlReply {
            status,
            lines,
            events_before: 0,
            drops_before: 0,
        }
    }

    /// Split the next `CRLF`-terminated line out of `buf`, or `Ok(None)` if no
    /// complete line is buffered yet. Strict UTF-8 (control replies are ASCII).
    ///
    /// Resumes the `CRLF` search from [`Self::scan_from`] rather than rescanning
    /// the whole buffer, so a trickled, never-terminated line stays O(n).
    fn take_line(&mut self) -> Result<Option<String>, FramingError> {
        let Some(rel) = self.buf[self.scan_from..]
            .windows(2)
            .position(|w| w == b"\r\n")
        else {
            // No terminator yet. Everything from `read_pos` is one partial line; if
            // it already exceeds the cap the peer will never terminate it (or is
            // flooding) — refuse rather than buffer on.
            let limit = self.budget.limit();
            if self.buf.len() - self.read_pos > limit {
                return Err(FramingError::ReplyTooLarge { limit });
            }
            // Resume next time from the last byte: it may be the `\r` of a `\r\n`
            // the next chunk completes (never before `read_pos`).
            self.scan_from = self.buf.len().saturating_sub(1).max(self.read_pos);
            return Ok(None);
        };
        let crlf = self.scan_from + rel;
        // A single terminated line longer than the cap is abuse, too.
        let limit = self.budget.limit();
        if crlf - self.read_pos > limit {
            return Err(FramingError::ReplyTooLarge { limit });
        }
        let line = std::str::from_utf8(&self.buf[self.read_pos..crlf])
            .map_err(|_| FramingError::InvalidUtf8)?
            .to_owned();
        // Advance the cursor past the line + its `CRLF` rather than front-draining,
        // so consuming a burst of buffered lines is O(n); `compact` reclaims the
        // consumed prefix occasionally.
        self.read_pos = crlf + 2;
        self.scan_from = self.read_pos;
        self.compact();
        Ok(Some(line))
    }

    /// Reclaim the consumed prefix `buf[..read_pos]` (already-returned lines) when
    /// it is fully consumed or has grown past [`COMPACT_THRESHOLD`] — keeping the
    /// buffer bounded under a steady stream without compacting on every line.
    fn compact(&mut self) {
        if self.read_pos == 0 {
            return;
        }
        if self.read_pos >= self.buf.len() {
            // Everything consumed — clear outright.
            self.buf.clear();
            self.read_pos = 0;
            self.scan_from = 0;
        } else if self.read_pos >= COMPACT_THRESHOLD {
            self.buf.drain(..self.read_pos);
            self.scan_from = self.scan_from.saturating_sub(self.read_pos);
            self.read_pos = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Push `bytes` in one shot and drain every complete reply.
    fn frame_all(bytes: &[u8]) -> Result<Vec<ControlReply>, FramingError> {
        let mut framer = ReplyFramer::new();
        framer.push_bytes(bytes);
        let mut out = Vec::new();
        while let Some(reply) = framer.next_reply()? {
            out.push(reply);
        }
        Ok(out)
    }

    fn reply(status: u16, lines: &[&str]) -> ControlReply {
        ControlReply {
            status,
            lines: lines.iter().map(|s| (*s).to_owned()).collect(),
            events_before: 0,
            drops_before: 0,
        }
    }

    #[test]
    fn frames_a_single_end_line() {
        assert_eq!(frame_all(b"250 OK\r\n").unwrap(), vec![reply(250, &["OK"])]);
    }

    #[test]
    fn frames_mid_lines_then_end() {
        assert_eq!(
            frame_all(b"250-key=value\r\n250-other=thing\r\n250 OK\r\n").unwrap(),
            vec![reply(250, &["key=value", "other=thing", "OK"])],
        );
    }

    #[test]
    fn folds_a_multiline_data_block() {
        // `250+k=` opens a data block; `abc`/`def` are verbatim data; `.` ends it;
        // `250 OK` closes the reply.
        assert_eq!(
            frame_all(b"250+k=\r\nabc\r\ndef\r\n.\r\n250 OK\r\n").unwrap(),
            vec![reply(250, &["k=\nabc\ndef", "OK"])],
        );
    }

    #[test]
    fn dot_unstuffs_data_lines() {
        // On the wire a data line beginning with `.` carries an extra leading
        // `.`: `..x` -> `.x`, `..` -> `.`.
        assert_eq!(
            frame_all(b"250+k=\r\n..x\r\n..\r\n.\r\n250 OK\r\n").unwrap(),
            vec![reply(250, &["k=\n.x\n.", "OK"])],
        );
    }

    #[test]
    fn treats_status_like_lines_inside_a_data_block_as_data() {
        // Inside a `+` block, everything until a lone `.` is data — including a
        // line that *looks* like a framing line.
        assert_eq!(
            frame_all(b"250+k=\r\n250 not-an-end\r\n.\r\n250 OK\r\n").unwrap(),
            vec![reply(250, &["k=\n250 not-an-end", "OK"])],
        );
    }

    #[test]
    fn classify_forks_async_events_by_status_650() {
        let replies = frame_all(b"650 STREAM 1 NEW 0\r\n250 OK\r\n").unwrap();
        assert_eq!(
            replies,
            vec![reply(650, &["STREAM 1 NEW 0"]), reply(250, &["OK"])],
        );
        // The single fork: 650 ⇒ AsyncEvent, everything else ⇒ CommandReply.
        let mut framed = replies.into_iter().map(ControlReply::classify);
        assert!(
            matches!(framed.next(), Some(Framed::AsyncEvent(_))),
            "650 is an async event",
        );
        assert!(
            matches!(framed.next(), Some(Framed::CommandReply(_))),
            "250 is a command reply",
        );
    }

    #[test]
    fn framed_debug_does_not_leak_the_payload() {
        // The forensic no-log invariant must survive the new wrapper: Framed's
        // derived Debug has to delegate to ControlReply's redacting Debug.
        let framed = frame_all(b"650 STREAM 42 NEW target.example\r\n")
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .classify();
        let rendered = format!("{framed:?}");
        assert!(rendered.contains("AsyncEvent"), "renders the variant/shape");
        assert!(!rendered.contains("STREAM"), "no payload keyword");
        assert!(!rendered.contains("target.example"), "no target");
    }

    #[test]
    fn yields_multiple_replies_from_one_push() {
        assert_eq!(
            frame_all(b"250 OK\r\n650 NOTICE hi\r\n").unwrap(),
            vec![reply(250, &["OK"]), reply(650, &["NOTICE hi"])],
        );
    }

    #[test]
    fn reassembles_a_reply_split_across_pushes() {
        let mut framer = ReplyFramer::new();
        // First chunk: a complete mid line, then a partial end line.
        framer.push_bytes(b"250-key=value\r\n250 ");
        assert_eq!(framer.next_reply().unwrap(), None, "end line incomplete");
        // Second chunk completes it — the mid line is not lost.
        framer.push_bytes(b"OK\r\n");
        assert_eq!(
            framer.next_reply().unwrap(),
            Some(reply(250, &["key=value", "OK"])),
        );
    }

    #[test]
    fn waits_for_a_line_split_mid_token() {
        let mut framer = ReplyFramer::new();
        framer.push_bytes(b"250 O");
        assert_eq!(framer.next_reply().unwrap(), None);
        framer.push_bytes(b"K\r\n");
        assert_eq!(framer.next_reply().unwrap(), Some(reply(250, &["OK"])));
    }

    #[test]
    fn errors_on_mismatched_status_codes() {
        assert_eq!(
            frame_all(b"250-key=value\r\n251 OK\r\n"),
            Err(FramingError::StatusMismatch {
                first: 250,
                found: 251,
            }),
        );
    }

    #[test]
    fn errors_on_non_numeric_status() {
        // "2x0 OK" is 6 bytes; the error carries the length, not the content.
        assert_eq!(
            frame_all(b"2x0 OK\r\n"),
            Err(FramingError::NonNumericStatus { len: 6 }),
        );
    }

    #[test]
    fn errors_on_bad_separator() {
        // "250|OK" is 6 bytes.
        assert_eq!(
            frame_all(b"250|OK\r\n"),
            Err(FramingError::BadSeparator { len: 6 }),
        );
    }

    #[test]
    fn errors_on_short_line() {
        assert_eq!(
            frame_all(b"25\r\n"),
            Err(FramingError::ShortLine { len: 2 })
        );
    }

    #[test]
    fn framing_errors_never_carry_stream_content() {
        // The control port is a forensic surface — circuit IDs / targets must not
        // be logged. A desync error must leak none of the offending line through
        // *either* `Display` or `Debug`; only non-sensitive metadata (a length).
        let mut framer = ReplyFramer::new();
        framer.push_bytes(b"sensitive-target-and-circuit-id|x\r\n");
        let err = framer
            .next_reply()
            .expect_err("a non-numeric prefix desyncs the stream");
        for rendered in [format!("{err}"), format!("{err:?}")] {
            assert!(
                !rendered.contains("sensitive") && !rendered.contains("target"),
                "framing error leaked stream content: {rendered}"
            );
        }
    }

    #[test]
    fn errors_on_invalid_utf8() {
        // 0xFF is never valid UTF-8.
        assert_eq!(frame_all(b"250 \xff\r\n"), Err(FramingError::InvalidUtf8),);
    }

    #[test]
    fn empty_payload_end_line_is_fine() {
        // `250 ` then CRLF: a valid end line with an empty payload.
        assert_eq!(frame_all(b"250 \r\n").unwrap(), vec![reply(250, &[""])]);
    }

    #[test]
    fn control_reply_debug_redacts_the_payload() {
        // `lines` may carry a `STREAM` event's circuit IDs / targets; `Debug` must
        // render only the shape, never the content (the crate's no-log invariant).
        let event = frame_all(b"650 STREAM 42 SENTCONNECT 7 secret-target.onion:80\r\n")
            .unwrap()
            .pop()
            .expect("one event");
        let rendered = format!("{event:?}");
        assert!(
            !rendered.contains("secret-target") && !rendered.contains("STREAM"),
            "ControlReply Debug leaked the payload: {rendered}"
        );
        // The non-sensitive shape stays visible for debugging.
        assert!(rendered.contains("status: 650") && rendered.contains("line_count: 1"));
    }

    #[test]
    fn caps_an_unterminated_line() {
        // A single line that never sends `CRLF` must not buffer without bound.
        let mut framer = ReplyFramer::new();
        framer.push_bytes(&vec![b'x'; ORDINARY_REPLY_BYTES + 1]);
        assert_eq!(
            framer.next_reply(),
            Err(FramingError::ReplyTooLarge {
                limit: ORDINARY_REPLY_BYTES,
            }),
        );
    }

    #[test]
    fn caps_an_unterminated_reply() {
        // Many large *valid* mid-lines with no end line trip the per-reply cap
        // (each line is individually under the per-line cap, so only the running
        // total catches it).
        let chunk = 16 * 1024; // 16 KiB payload per mid-line
        let big_mid = format!("250-{}\r\n", "x".repeat(chunk));
        let pushes_needed = (ORDINARY_REPLY_BYTES / chunk) + 2;
        let mut framer = ReplyFramer::new();
        let mut hit = None;
        for _ in 0..pushes_needed {
            framer.push_bytes(big_mid.as_bytes());
            if let Err(e) = framer.next_reply() {
                hit = Some(e);
                break;
            }
        }
        assert_eq!(
            hit,
            Some(FramingError::ReplyTooLarge {
                limit: ORDINARY_REPLY_BYTES,
            }),
        );
    }

    #[test]
    fn the_bulk_allowance_is_scoped_to_the_command_that_armed_it() {
        // The `GETINFO ns/all` round trip is the ONE case that needs megabytes.
        // A payload over the ordinary cap must be refused before the arm, admitted
        // while armed, and refused again once the budget is restored — the whole
        // point of a per-command budget over a globally-raised constant.
        let over_ordinary = ORDINARY_REPLY_BYTES + 1;
        let body = "x".repeat(over_ordinary);

        let mut framer = ReplyFramer::new();
        framer.push_bytes(format!("250-{body}\r\n").as_bytes());
        assert_eq!(
            framer.next_reply(),
            Err(FramingError::ReplyTooLarge {
                limit: ORDINARY_REPLY_BYTES,
            }),
            "ordinary replies keep the tight bound",
        );

        let mut framer = ReplyFramer::new();
        let budget = framer.budget();
        budget.arm_bulk();
        framer.push_bytes(format!("250-{body}\r\n250 OK\r\n").as_bytes());
        let reply = framer.next_reply().expect("armed").expect("one reply");
        assert_eq!(reply.status(), 250);

        // Withdrawn again the moment the bulk reply lands.
        budget.restore_ordinary();
        framer.push_bytes(format!("250-{body}\r\n").as_bytes());
        assert_eq!(
            framer.next_reply(),
            Err(FramingError::ReplyTooLarge {
                limit: ORDINARY_REPLY_BYTES,
            }),
        );
    }

    /// An event never rides the bulk allowance: while `GETINFO ns/all` is on the
    /// wire, a `650` larger than the ordinary cap is still refused, in one line or
    /// spread over several, while the command's own reply may use the allowance.
    /// The event queue's memory bound (`EVENT_QUEUE_EVENTS` times the ordinary
    /// cap) rests on this.
    #[test]
    fn an_event_is_held_to_the_ordinary_cap_while_the_bulk_allowance_is_armed() {
        let body = "x".repeat(ORDINARY_REPLY_BYTES + 1);
        let half = "x".repeat(ORDINARY_REPLY_BYTES / 2 + 1);
        for event in [
            format!("650 {body}\r\n"),
            format!("650-{half}\r\n650-{half}\r\n650 OK\r\n"),
        ] {
            let mut framer = ReplyFramer::new();
            framer.budget().arm_bulk();
            framer.push_bytes(event.as_bytes());
            assert_eq!(
                framer.next_reply(),
                Err(FramingError::ReplyTooLarge {
                    limit: ORDINARY_REPLY_BYTES,
                }),
                "an event over the ordinary cap is refused while armed",
            );
        }

        let mut framer = ReplyFramer::new();
        framer.budget().arm_bulk();
        framer.push_bytes(format!("650 NOTICE small\r\n250-{body}\r\n250 OK\r\n").as_bytes());
        assert_eq!(
            framer
                .next_reply()
                .expect("frames")
                .expect("the event")
                .status(),
            650
        );
        assert_eq!(
            framer
                .next_reply()
                .expect("armed")
                .expect("the bulk reply")
                .status(),
            250,
            "the command's own reply still has the allowance"
        );
    }

    #[test]
    fn the_charge_bounds_real_memory_not_just_payload() {
        // A flood of empty mid-lines is the amplification case: 4 wire bytes each,
        // but ~24 bytes of `Vec<String>` apiece. Charging `PER_LINE_OVERHEAD` on top
        // is what keeps the cap an honest memory bound — without it the same flood
        // grows `lines` roughly sixfold past the limit before tripping.
        let mut framer = ReplyFramer::new();
        let chunk = b"250-\r\n".repeat(4096);
        let mut entries_at_trip = 0;
        for _ in 0..(ORDINARY_REPLY_BYTES / (4 * 4096) + 4) {
            framer.push_bytes(&chunk);
            if framer.next_reply().is_err() {
                break;
            }
            entries_at_trip = framer.lines.len();
        }
        let entry_bytes = entries_at_trip * PER_LINE_OVERHEAD;
        assert!(
            entry_bytes <= ORDINARY_REPLY_BYTES,
            "{entries_at_trip} entries = {entry_bytes} B of `Vec<String>` outgrew the \
             {ORDINARY_REPLY_BYTES} B cap the charge is supposed to bound",
        );
    }

    #[test]
    fn a_large_batch_of_small_replies_is_not_capped() {
        // Pushing many *complete* small replies at once is the caller's choice, not
        // a never-terminated stream: the counter resets per reply, so none is
        // capped (no false positive).
        let n = 1000;
        let mut batch = Vec::new();
        for _ in 0..n {
            batch.extend_from_slice(b"250 OK\r\n");
        }
        let mut framer = ReplyFramer::new();
        framer.push_bytes(&batch);
        let mut count = 0;
        while framer
            .next_reply()
            .expect("a batch of valid replies must not be capped")
            .is_some()
        {
            count += 1;
        }
        assert_eq!(count, n);
    }

    #[test]
    fn caps_an_unterminated_data_block() {
        // A `+` data block that opens but never sends a closing `.` floods data
        // lines — these count toward `reply_bytes` too, so the same per-reply cap
        // catches it (the twin of `caps_an_unterminated_reply`, different path).
        let mut framer = ReplyFramer::new();
        framer.push_bytes(b"250+k=\r\n");
        assert_eq!(
            framer.next_reply().unwrap(),
            None,
            "block opened, no data yet"
        );
        let chunk = 256 * 1024;
        let big_data = format!("{}\r\n", "x".repeat(chunk));
        let pushes_needed = (ORDINARY_REPLY_BYTES / chunk) + 2;
        let mut hit = None;
        for _ in 0..pushes_needed {
            framer.push_bytes(big_data.as_bytes());
            if let Err(e) = framer.next_reply() {
                hit = Some(e);
                break;
            }
        }
        assert_eq!(
            hit,
            Some(FramingError::ReplyTooLarge {
                limit: ORDINARY_REPLY_BYTES,
            }),
        );
    }

    #[test]
    fn reassembles_a_line_with_crlf_split_across_pushes() {
        // The `\r` and `\n` of one terminator can land in different chunks; the
        // resume cursor must still find it (regression for the take_line offset).
        let mut framer = ReplyFramer::new();
        framer.push_bytes(b"250 OK\r"); // ends mid-CRLF
        assert_eq!(framer.next_reply().unwrap(), None, "CRLF incomplete");
        framer.push_bytes(b"\n");
        assert_eq!(framer.next_reply().unwrap(), Some(reply(250, &["OK"])));
    }

    #[test]
    fn frames_a_byte_at_a_time_trickle() {
        // Bytes arriving one at a time must frame correctly — exercises the O(n)
        // resume path and that the cursor never skips the terminator.
        let wire = b"250-key=value\r\n250 OK\r\n";
        let mut framer = ReplyFramer::new();
        let mut out = Vec::new();
        for b in wire {
            framer.push_bytes(&[*b]);
            if let Some(reply) = framer.next_reply().unwrap() {
                out.push(reply);
            }
        }
        assert_eq!(out, vec![reply(250, &["key=value", "OK"])]);
    }

    #[test]
    fn empty_plus_payload_folds_wire_faithfully() {
        // A `250+` line with an *empty* payload is degenerate — real Tor `+` lines
        // always carry `keyword=`. If it did occur, the fold stays wire-faithful:
        // every wire line is `\n`-joined, so an empty `+` line contributes a
        // leading `\n` before the data (consistent with the non-empty case, where
        // the `+` line's payload precedes the same `\n`). Locked so it can't drift.
        assert_eq!(
            frame_all(b"250+\r\nabc\r\n.\r\n250 OK\r\n").unwrap(),
            vec![reply(250, &["\nabc", "OK"])],
        );
    }

    #[test]
    fn drains_a_large_burst_across_compaction() {
        // A burst larger than COMPACT_THRESHOLD must frame correctly across the
        // mid-stream buffer compaction — i.e. the read cursor and scan cursor
        // survive `compact`'s `drain` and shift. (`a_large_batch_…` stays under the
        // threshold; this one crosses it several times.)
        let n = 4000; // 4000 * 8 B = 32 KiB > COMPACT_THRESHOLD
        let mut batch = Vec::new();
        for _ in 0..n {
            batch.extend_from_slice(b"250 OK\r\n");
        }
        let mut framer = ReplyFramer::new();
        framer.push_bytes(&batch);
        let mut count = 0;
        while let Some(r) = framer.next_reply().expect("burst must frame cleanly") {
            assert_eq!(r, reply(250, &["OK"]), "reply {count} mis-framed");
            count += 1;
        }
        assert_eq!(count, n);
    }

    #[test]
    fn caps_a_flood_of_empty_data_lines() {
        // A `+` data block then endless EMPTY data lines (`\r\n`, each
        // `line.len() == 0`) must still trip the cap: each fold inserts a `\n` —
        // real buffered state the raw `line.len()` charge alone would miss, which
        // would let the entry grow unbounded with `reply_bytes` flat. Regression.
        let mut framer = ReplyFramer::new();
        framer.push_bytes(b"250+k=\r\n");
        let chunk = b"\r\n".repeat(4096);
        let mut hit = None;
        for _ in 0..(ORDINARY_REPLY_BYTES / 4096 + 4) {
            framer.push_bytes(&chunk);
            match framer.next_reply() {
                Err(e) => {
                    hit = Some(e);
                    break;
                }
                Ok(None) => {}
                Ok(Some(_)) => panic!("reply completed before the cap tripped"),
            }
        }
        assert_eq!(
            hit,
            Some(FramingError::ReplyTooLarge {
                limit: ORDINARY_REPLY_BYTES,
            }),
        );
    }

    #[test]
    fn framer_debug_redacts_payload_and_buffer() {
        // The framer holds the same forensic payload `ControlReply` redacts — the
        // in-progress `lines` — plus raw control bytes in `buf` mid-assembly. Its
        // `Debug` must render only shape, never that content (the no-log invariant
        // applies one layer up from `ControlReply`, not just to it).
        let mut framer = ReplyFramer::new();
        // A complete mid-line lands in `lines`; the partial tail stays in `buf`.
        framer.push_bytes(b"250-x=secret-target.onion\r\n650 also-secret");
        assert_eq!(framer.next_reply().unwrap(), None, "reply still incomplete");
        let rendered = format!("{framer:?}");
        assert!(
            !rendered.contains("secret-target") && !rendered.contains("also-secret"),
            "framer Debug leaked content: {rendered}"
        );
        // Non-sensitive shape stays visible.
        assert!(rendered.contains("line_count") && rendered.contains("buf_len"));
    }

    #[test]
    fn caps_a_flood_of_empty_mid_lines() {
        // Empty mid-lines (`250-\r\n`, payload `""`) store an empty entry, but the
        // cap must still trip: `reply_bytes` charges the full wire line plus the
        // per-entry header, which is what the empty payload would otherwise hide.
        // Regression against charging only `line[4..]` (which would be 0 here, so
        // the `Vec` would grow unbounded with the cap flat).
        let mut framer = ReplyFramer::new();
        let chunk = b"250-\r\n".repeat(4096);
        let mut hit = None;
        for _ in 0..(ORDINARY_REPLY_BYTES / (4 * 4096) + 4) {
            framer.push_bytes(&chunk);
            match framer.next_reply() {
                Err(e) => {
                    hit = Some(e);
                    break;
                }
                Ok(None) => {}
                Ok(Some(_)) => panic!("reply completed before the cap tripped"),
            }
        }
        assert_eq!(
            hit,
            Some(FramingError::ReplyTooLarge {
                limit: ORDINARY_REPLY_BYTES,
            }),
        );
    }
}
