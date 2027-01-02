// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pause limit and the pace line (`SERVE_TARGET_SOCKET.md` §5.5,
//! `SH-15`).
//!
//! One response, one [`Pace`]. Each write waits until the earlier of two
//! instants: [`PAUSE_LIMIT`] after the attempt began, and the moment the
//! line reaches the bytes the socket has already accepted. The first is a
//! pause cut, the second a slow cut; when they fall together it is a pause
//! cut. The outcome is a [`WriteFail`], never an [`std::io::Error`] kind.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::serve_counters::ServeCounterWriter;

use super::WRITE_TIMEOUT;

/// How long a response may go with the socket accepting none of it: `P`
/// (`SERVE_TARGET_SOCKET.md` §5.5, `SH-15`, RULED: Rick, 2026-12-28).
///
/// [`WRITE_TIMEOUT`] alone would let a peer that simply stops reading hold
/// its in-flight slot for that whole bound: [`MAX_INFLIGHT`](super::MAX_INFLIGHT)
/// such connections deny every witness the persona is bonded to answer,
/// renewed indefinitely for nothing. A peer that stops reading blocks the
/// next write, so this, or the pace line when it comes first, is what a
/// silent connection costs.
///
/// The clock runs only while [`write_bounded`] waits on a socket that
/// accepted nothing. Bytes accepted start it over. A poll that finds the
/// socket writable writes, however late it is: the serving runtime runs
/// below the daemon (`SH-3`), and that lateness is not a pause.
///
/// It is derived, not picked: the longest pause of a whole fetch through
/// Tor that `BA-T65` measured, 81.57 s, and a margin of about half as long
/// again, because that pause is one event seen by two of 52 fetches and the
/// tail beyond it is not measured. An Assumption: its probe is the alpha.14
/// testnet's cut counters ([`ServeCounterReader::pause_cut_count`](
/// crate::ServeCounterReader::pause_cut_count)). The fetch client's own
/// bound on a gap in the body is this figure (`shekyl-p-fetch`'s
/// `Timeouts::body_stall`), so neither end cuts a pause the other allows.
pub const PAUSE_LIMIT: Duration = Duration::from_secs(120);

/// The pace line's start allowance: `A` (`SERVE_TARGET_SOCKET.md` §5.5,
/// `SH-15`, RULED: Rick, 2026-12-28).
///
/// The line asks nothing of a response for this long after its first
/// write, then rises to the whole shard at [`WRITE_TIMEOUT`]. It is at
/// least [`PAUSE_LIMIT`], so a fetch with one pause of at most that length
/// in its first seconds stays ahead of the line if it would be whole by
/// [`WRITE_TIMEOUT`], the pause included.
const START_ALLOWANCE: Duration = Duration::from_secs(120);

const _: () = assert!(
    START_ALLOWANCE.as_secs() >= PAUSE_LIMIT.as_secs(),
    "the start allowance covers one pause of the pause limit's length"
);
const _: () = assert!(
    START_ALLOWANCE.as_secs() < WRITE_TIMEOUT.as_secs(),
    "the pace line rises before the whole-response bound"
);

/// One response's progress against the pace line and the pause limit.
///
/// Both read the bytes the socket has accepted for this response, counted
/// from its first write. The line: at `t` seconds after that write, at
/// least `S × (t − A) / (W − A)` bytes accepted, where `S` is
/// [`SHARD_LENGTH`](shekyl_types::SHARD_LENGTH), `A` is
/// [`START_ALLOWANCE`] and `W` is [`WRITE_TIMEOUT`]. A response that falls
/// behind it ends. The line never ends a response at `W` or after it: that
/// is the whole-response bound's.
#[derive(Debug, Default)]
pub(super) struct Pace {
    /// When the response's first write was tried. `None` until then.
    first_write: Option<tokio::time::Instant>,
    /// Bytes the socket has accepted for this response.
    accepted: u64,
}

impl Pace {
    /// When the pace line reaches the bytes accepted so far: the last
    /// instant this response is not behind it. `None` when that is at the
    /// whole-response bound or after it.
    fn line_reaches(&self, first_write: tokio::time::Instant) -> Option<tokio::time::Instant> {
        let rise_ns = WRITE_TIMEOUT
            .checked_sub(START_ALLOWANCE)
            .expect("the pace line rises before the whole-response bound")
            .as_nanos();
        let shard = u128::from(shekyl_types::SHARD_LENGTH.to_raw());
        // Accepted bytes times the rise fits `u128`: a response is a few
        // megabytes and the rise is 480 s. Saturation is that bound, not
        // a second rule.
        let after_allowance = u128::from(self.accepted).saturating_mul(rise_ns) / shard;
        let at = START_ALLOWANCE.as_nanos().saturating_add(after_allowance);
        if at >= WRITE_TIMEOUT.as_nanos() {
            return None;
        }
        let at = u64::try_from(at).ok()?;
        Some(first_write + Duration::from_nanos(at))
    }

    /// Count bytes the socket accepted.
    fn accept(&mut self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.accepted = self.accepted.saturating_add(bytes);
    }
}

/// Which rule armed a write's deadline, and which rule ended it when the
/// deadline won (`SERVE_TARGET_SOCKET.md` §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cut {
    /// [`PAUSE_LIMIT`] with the socket accepting nothing.
    Pause,
    /// Behind the pace line.
    Slow,
}

impl Cut {
    /// Count the rule where it is decided.
    fn record(self, counters: &ServeCounterWriter) {
        match self {
            Self::Pause => counters.record_pause_cut(),
            Self::Slow => counters.record_slow_cut(),
        }
    }
}

/// Why [`write_bounded`] stopped before the slice was accepted.
///
/// A cut is [`Self::Cut`]. Anything else the socket returned is
/// [`Self::Io`]. The two do not share an [`io::ErrorKind`].
#[derive(Debug)]
pub(super) enum WriteFail {
    /// The pause limit or the pace line. Already counted.
    Cut(Cut),
    /// The write failed. Not a cut.
    Io(io::Error),
}

impl From<io::Error> for WriteFail {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Write `bytes` to completion, under the response's [`Pace`].
///
/// Each attempt is one [`AsyncWriteExt::write`]: the bytes the socket will
/// take. An attempt waits until the earlier of two instants: [`PAUSE_LIMIT`]
/// after it began, and the moment the pace line reaches the bytes the
/// response has had accepted. The first is a pause cut, the second a slow
/// cut; when they fall together it is a pause cut. Bytes accepted start
/// the pause over and move the line's instant later.
///
/// [`tokio::time::timeout_at`] polls the write first, so a socket that has
/// room completes even when the instant has already passed: a late poll of
/// a writable socket is neither cut. A timeout around
/// [`AsyncWriteExt::write_all`] would stay pending until the whole slice
/// was accepted and would charge that lateness to the peer.
///
/// A cut is counted here, where it is decided
/// ([`ServeCounterReader::pause_cut_count`](crate::ServeCounterReader::pause_cut_count),
/// [`ServeCounterReader::slow_cut_count`](crate::ServeCounterReader::slow_cut_count)),
/// so every response write is one the counts see: a write that does not go
/// through this function is not bounded either.
pub(super) async fn write_bounded<S: AsyncWrite + Unpin>(
    stream: &mut S,
    mut bytes: &[u8],
    counters: &ServeCounterWriter,
    pace: &mut Pace,
) -> Result<(), WriteFail> {
    while !bytes.is_empty() {
        let began = tokio::time::Instant::now();
        let first_write = *pace.first_write.get_or_insert(began);
        let pause_at = began + PAUSE_LIMIT;
        let (deadline, cut) = match pace.line_reaches(first_write) {
            Some(slow_at) if slow_at < pause_at => (slow_at, Cut::Slow),
            _ => (pause_at, Cut::Pause),
        };
        let written = match tokio::time::timeout_at(deadline, stream.write(bytes)).await {
            Err(_elapsed) => {
                cut.record(counters);
                return Err(WriteFail::Cut(cut));
            }
            Ok(ready) => ready?,
        };
        if written == 0 {
            return Err(WriteFail::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "wrote nothing",
            )));
        }
        pace.accept(written);
        bytes = &bytes[written..];
    }
    Ok(())
}

#[cfg(test)]
#[path = "pace_tests.rs"]
mod tests;
