// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The step 7 size record (`NOISE_STEP7_EVALUATION_BRIEF.md`, item 1):
//! one line per cell a clearnet session sends or receives, in a
//! measurement build only.
//!
//! A line carries the cell's length (header and body), its direction, when
//! it was handed to the writer or finished arriving, the session's local
//! number, the cell's kind (dummy, opening, continuing or last) and its
//! message's id, which is zero for a dummy. A message's opening cell also
//! carries the length the message declares, whether it is a reply, whether
//! the cell is the whole message, and the class of its command. Nothing
//! else: no content, no peer address, no command name. The id is the
//! session's own counter; it is there because messages take turns on a
//! session, so a cell is attributed to its message by it. The session
//! number is there because an observer sees each connection's stream on
//! its own, so cells and burst timing are read per session.
//!
//! The record stays on the host that wrote it, as raw captures do.
//!
//! The walker is the link layer's cell decoder (`shekyl_link::decode`): a
//! peer's cell of any legal length is a line. A direction whose walk ends
//! on a header the decoder refuses logs one `cell walk ended` line, with
//! its direction and session: nothing after it in that direction is
//! recorded, and the record counts those sessions rather than reading
//! their silence as no traffic.
//!
//! The tap reads session plaintext, beneath the seam's record layer, so
//! the same lines come from a plain channel and a Noise channel: the
//! plaintext control (item 10) reads them too.
//!
//! A release build's [`SizeTap`] is zero-sized. [`SizeTap::feed`] is empty,
//! and a session future carries no walker. The measurement build is
//! `shekyl-clearnet`'s `measurement-spans` feature, turned on with
//! `shekyl-transport-layer`'s by `cargo xtask --measurement-spans`. The
//! clearnet feature enables no other crate's feature: a Cargo edge onto
//! the transport-layer feature would fail `check_measurement_spans.py`.

/// Which way the cell went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Way {
    /// Handed to this node's writer.
    Sent,
    /// Finished arriving from the peer.
    Received,
}

impl Way {
    #[cfg(any(test, feature = "measurement-spans"))]
    const fn name(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Received => "received",
        }
    }
}

/// Release build: no walker, no log, no state in the session future.
#[cfg(not(any(test, feature = "measurement-spans")))]
mod absent {
    pub(crate) struct SizeTap;

    impl SizeTap {
        pub(crate) fn new(_: super::Way, _: u64) -> Self {
            Self
        }

        // CLIPPY: this method exists so a release session and a measurement
        // session call `feed` the same way. The tap is zero-sized, so there
        // is no field for `self` to read.
        #[allow(clippy::unused_self)]
        pub(crate) fn feed(&mut self, _: &[u8]) {}
    }
}

/// Measurement build, and the crate's own tests. `new` records only when
/// this crate's `measurement-spans` feature is on, so a default `cargo test`
/// builds the walker and still proves a non-measurement `new` logs nothing.
#[cfg(any(test, feature = "measurement-spans"))]
mod present {
    use std::sync::OnceLock;
    use std::time::Instant;

    use shekyl_levin::Command;
    use shekyl_link::{decode, CellBody, Decoded, Flags, MAX_CELL_LEN};

    use super::Way;

    /// The tracing target the lines are written under. It sits under
    /// `shekyl_clearnet`, which the `p2p` log subsystem covers, so a
    /// measurement node keeps the lines with `log-category = { p2p = "info" }`
    /// and a reader selects them by this target.
    const TARGET: &str = "shekyl_clearnet::message_size";

    /// The class of a command: what the record keeps instead of its name.
    ///
    /// Dispatch commands take their class from [`Command`], the protocol's
    /// closed set. A wire id it does not name is [`Class::Unknown`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Class {
        /// The handshake and timed sync.
        Control,
        /// Transaction relay, Dandelion++ stem and fluff alike, and the pool
        /// complement.
        TxRelay,
        /// A new block and the transactions it is missing.
        BlockRelay,
        /// A relayed bundle and the bundle bodies asked for by hash.
        BundleRelay,
        /// Chain sync: chain entries, headers, bodies and objects.
        Sync,
        /// A command the closed set does not name.
        Unknown,
    }

    impl Class {
        pub(crate) const fn of(command: u32) -> Self {
            match Command::from_wire(command) {
                Some(Command::Handshake | Command::TimedSync) => Self::Control,
                Some(
                    Command::NewTransactions
                    | Command::StemTransaction
                    | Command::GetTxpoolComplement
                    | Command::ResponseTxpoolComplement,
                ) => Self::TxRelay,
                Some(Command::NewCompactBlock | Command::RequestCompactMissingTx) => {
                    Self::BlockRelay
                }
                Some(
                    Command::RequestHeaders
                    | Command::ResponseHeaders
                    | Command::RequestBodies
                    | Command::ResponseBodies,
                ) => Self::Sync,
                Some(
                    Command::NewBundle
                    | Command::RequestBundleBodies
                    | Command::ResponseBundleBodies,
                ) => Self::BundleRelay,
                None => Self::Unknown,
            }
        }

        const fn name(self) -> &'static str {
            match self {
                Self::Control => "control",
                Self::TxRelay => "tx_relay",
                Self::BlockRelay => "block_relay",
                Self::BundleRelay => "bundle_relay",
                Self::Sync => "sync",
                Self::Unknown => "unknown",
            }
        }
    }

    /// What a cell is to its message.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Kind {
        /// Filler: it belongs to no message.
        Dummy,
        /// A message's first cell. It may also be its last
        /// ([`Opening::whole`]).
        Opening,
        /// A cell after the first that does not end the message.
        Continuing,
        /// A cell after the first that ends the message.
        Last,
    }

    impl Kind {
        const fn name(self) -> &'static str {
            match self {
                Self::Dummy => "dummy",
                Self::Opening => "opening",
                Self::Continuing => "continuing",
                Self::Last => "last",
            }
        }
    }

    /// What a message's opening cell says of the message.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Opening {
        /// The payload bytes the message declares.
        pub(crate) declared: u32,
        /// Whether the message answers a request.
        pub(crate) reply: bool,
        /// Whether this cell is the whole message.
        pub(crate) whole: bool,
        pub(crate) class: Class,
    }

    /// One cell as the record keeps it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Line {
        pub(crate) way: Way,
        pub(crate) conn: u64,
        /// Header and body, in bytes.
        pub(crate) bytes: u64,
        pub(crate) kind: Kind,
        /// The message's id on its session. Zero for a dummy.
        pub(crate) id: u32,
        /// `Some` at a message's opening cell.
        pub(crate) opening: Option<Opening>,
    }

    /// One direction of one session. [`SizeTap::Quiet`] holds no walker.
    pub(crate) enum SizeTap {
        /// `new` in the crate tests, when the measurement feature is off.
        /// A measurement build never constructs it; the variant stays so
        /// those tests and the measurement build share this enum.
        #[cfg_attr(feature = "measurement-spans", allow(dead_code))]
        Quiet,
        /// Walking this direction's plaintext.
        Recording {
            way: Way,
            conn: u64,
            /// The bytes of a cell that has not wholly arrived: less than
            /// one cell, so at most [`MAX_CELL_LEN`].
            partial: Vec<u8>,
            /// The walk ended on a header the decoder refuses.
            ended: bool,
            /// That end was logged.
            ended_noted: bool,
        },
    }

    impl SizeTap {
        /// A recording tap when this crate's measurement feature is on.
        /// The crate tests compile this module without that feature, and
        /// there `new` is [`Self::Quiet`]: the walker is built, and a
        /// non-measurement session still logs nothing.
        #[cfg(feature = "measurement-spans")]
        pub(crate) fn new(way: Way, conn: u64) -> Self {
            Self::recording(way, conn)
        }

        #[cfg(not(feature = "measurement-spans"))]
        pub(crate) fn new(_: Way, _: u64) -> Self {
            Self::Quiet
        }

        const fn recording(way: Way, conn: u64) -> Self {
            Self::Recording {
                way,
                conn,
                partial: Vec::new(),
                ended: false,
                ended_noted: false,
            }
        }

        /// Walk the next plaintext bytes and log a line for each cell they
        /// complete.
        pub(crate) fn feed(&mut self, plaintext: &[u8]) {
            self.feed_into(plaintext, |line| {
                let t_ns = since_first_line();
                match line.opening {
                    Some(opening) => tracing::info!(
                        target: TARGET,
                        way = line.way.name(),
                        conn = line.conn,
                        bytes = line.bytes,
                        kind = line.kind.name(),
                        id = line.id,
                        declared = opening.declared,
                        reply = opening.reply,
                        whole = opening.whole,
                        class = opening.class.name(),
                        t_ns,
                        "cell"
                    ),
                    None => tracing::info!(
                        target: TARGET,
                        way = line.way.name(),
                        conn = line.conn,
                        bytes = line.bytes,
                        kind = line.kind.name(),
                        id = line.id,
                        t_ns,
                        "cell"
                    ),
                }
            });
            if let Some((way, conn)) = self.note_ended() {
                tracing::info!(
                    target: TARGET,
                    way = way.name(),
                    conn,
                    t_ns = since_first_line(),
                    "cell walk ended"
                );
            }
        }

        /// `Some` once, the first time the walk has ended on a header the
        /// decoder refuses. Every cell after it in this direction goes
        /// unrecorded, so the record counts the sessions whose walk ended
        /// (Rick, 2026-10-31) instead of reading their silence as no traffic.
        fn note_ended(&mut self) -> Option<(Way, u64)> {
            let Self::Recording {
                way,
                conn,
                ended,
                ended_noted,
                ..
            } = self
            else {
                return None;
            };
            if *ended_noted || !*ended {
                return None;
            }
            *ended_noted = true;
            Some((*way, *conn))
        }

        fn feed_into(&mut self, plaintext: &[u8], mut emit: impl FnMut(Line)) {
            let Self::Recording {
                way,
                conn,
                partial,
                ended,
                ..
            } = self
            else {
                return;
            };
            if *ended {
                return;
            }
            let (way, conn) = (*way, *conn);
            // The bytes not yet walked: what an unfinished cell left, then
            // these. With nothing left over, the walk reads `plaintext`
            // in place.
            let joined;
            let mut rest: &[u8] = if partial.is_empty() {
                plaintext
            } else {
                partial.extend_from_slice(plaintext);
                joined = std::mem::take(partial);
                &joined
            };
            loop {
                match decode(rest) {
                    Ok(Decoded::Cell { cell, consumed }) => {
                        emit(line(way, conn, &cell, consumed));
                        // `consumed` is the cell's length, which `decode`
                        // found within `rest`.
                        rest = rest.get(consumed..).unwrap_or_default();
                    }
                    Ok(Decoded::Incomplete) => {
                        debug_assert!(rest.len() < MAX_CELL_LEN);
                        *partial = rest.to_vec();
                        return;
                    }
                    Err(_) => {
                        *ended = true;
                        return;
                    }
                }
            }
        }
    }

    /// The line for one decoded cell of `bytes` bytes.
    fn line(way: Way, conn: u64, cell: &shekyl_link::Cell<'_>, bytes: usize) -> Line {
        let flags = cell.header().flags();
        let last = flags.contains(Flags::LAST);
        let (kind, opening) = match cell.body() {
            CellBody::Dummy => (Kind::Dummy, None),
            CellBody::Opening { message, .. } => (
                Kind::Opening,
                Some(Opening {
                    declared: message.declared.get(),
                    reply: flags.contains(Flags::REPLY),
                    whole: last,
                    class: Class::of(u32::from(message.command.get())),
                }),
            ),
            CellBody::Continuing { .. } if last => (Kind::Last, None),
            CellBody::Continuing { .. } => (Kind::Continuing, None),
        };
        Line {
            way,
            conn,
            bytes: u64::try_from(bytes).unwrap_or(u64::MAX),
            kind,
            id: cell.header().id().get(),
            opening,
        }
    }

    /// Nanoseconds since this process logged its first line, on the monotonic
    /// clock: the lines' order and spacing. The log's own timestamp places
    /// them in wall time.
    ///
    /// The value saturates at [`u64::MAX`]. A `u64` of nanoseconds is about
    /// 584 years, so the record has no separate overflow mark: the clock
    /// stops advancing, and a warning at that point would say the same thing.
    fn since_first_line() -> u64 {
        static FIRST: OnceLock<Instant> = OnceLock::new();
        let elapsed = FIRST.get_or_init(Instant::now).elapsed().as_nanos();
        u64::try_from(elapsed).unwrap_or(u64::MAX)
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;
        use std::time::Duration;

        use super::*;
        use shekyl_link::{
            MessageId, Outgoing, Sender, CELL_HEADER_LEN, SEND_CELL_LEN, WINDOW_CELLS, WINDOW_LEN,
        };
        use shekyl_transport_layer::spans::MEASUREMENT_SPANS;

        /// Every cell of one message, as a sender cuts it.
        fn message(id: u32, reply: bool, command: Command, payload: usize) -> Vec<u8> {
            Outgoing::new(
                MessageId::new(id),
                reply,
                command.link(),
                Arc::from(vec![0u8; payload]),
            )
            .expect("a payload a message declares")
            .cells()
        }

        fn lines_of(way: Way, conn: u64, stream: &[u8], piece: usize) -> Vec<Line> {
            let mut tap = SizeTap::recording(way, conn);
            let mut lines = Vec::new();
            for piece in stream.chunks(piece) {
                tap.feed_into(piece, |line| lines.push(line));
            }
            assert!(tap.note_ended().is_none(), "the walk reads to its end");
            lines
        }

        #[test]
        fn every_protocol_command_has_its_class() {
            for command in Command::ALL {
                assert_ne!(
                    Class::of(command.wire_id()),
                    Class::Unknown,
                    "{command:?} is in the closed set"
                );
            }
            for id in 2011..=2014 {
                assert_eq!(Class::of(id), Class::Sync, "{id} is chain sync");
            }
            // Retired ids: the closed set does not name them. Ping
            // (PWD-B10), support flags, new-block (PWD-B6).
            for retired in [0u32, 1003, 1007, 2001] {
                assert_eq!(Class::of(retired), Class::Unknown, "retired {retired}");
            }
        }

        /// A cell is one line, once, however the stream is split, and a
        /// message's opening cell says what the message is.
        ///
        /// Red edit: in `feed_into`, drop the bytes of an unfinished cell
        /// (`partial.clear()` where it is set). The walk then ends on the
        /// middle of a cell.
        #[test]
        fn a_line_is_one_cell_once_however_the_stream_is_split() {
            let mut stream = message(4, false, Command::NewTransactions, 3_000);
            stream.extend(message(9, true, Command::TimedSync, 10));
            let cell = u64::try_from(SEND_CELL_LEN).expect("small");
            let line = |kind, id, opening| Line {
                way: Way::Received,
                conn: 7,
                bytes: cell,
                kind,
                id,
                opening,
            };
            let expect = [
                line(
                    Kind::Opening,
                    4,
                    Some(Opening {
                        declared: 3_000,
                        reply: false,
                        whole: false,
                        class: Class::TxRelay,
                    }),
                ),
                line(Kind::Continuing, 4, None),
                line(Kind::Last, 4, None),
                line(
                    Kind::Opening,
                    9,
                    Some(Opening {
                        declared: 10,
                        reply: true,
                        whole: true,
                        class: Class::Control,
                    }),
                ),
            ];
            for piece in [1, 13, CELL_HEADER_LEN, SEND_CELL_LEN, stream.len()] {
                assert_eq!(
                    lines_of(Way::Received, 7, &stream, piece),
                    expect,
                    "{piece}"
                );
            }
        }

        /// Two messages that take turns on a session are told apart by
        /// their ids: each cell's line names its message.
        ///
        /// Red edit: in `line`, record id zero for a continuing cell. The
        /// cells after each opening are then nobody's.
        #[test]
        fn an_interleaved_pair_of_messages_is_attributed_by_id() {
            let block = message(21, false, Command::NewCompactBlock, 3 * SEND_CELL_LEN);
            let notice = message(22, false, Command::NewTransactions, 2 * SEND_CELL_LEN);
            let mut turns = Vec::new();
            let (mut a, mut b) = (block.chunks(SEND_CELL_LEN), notice.chunks(SEND_CELL_LEN));
            loop {
                let (x, y) = (a.next(), b.next());
                if x.is_none() && y.is_none() {
                    break;
                }
                turns.extend(x.into_iter().chain(y).flatten().copied());
            }
            let lines = lines_of(Way::Sent, 2, &turns, 100);
            let of = |id: u32| -> Vec<Kind> {
                lines
                    .iter()
                    .filter(|line| line.id == id)
                    .map(|line| line.kind)
                    .collect()
            };
            assert_eq!(
                of(21),
                [
                    Kind::Opening,
                    Kind::Continuing,
                    Kind::Continuing,
                    Kind::Last
                ]
            );
            assert_eq!(of(22), [Kind::Opening, Kind::Continuing, Kind::Last]);
            assert_eq!(lines.len(), 7, "every cell is one of the two messages'");
            let ids: Vec<u32> = lines.iter().map(|line| line.id).collect();
            assert_eq!(ids, [21, 22, 21, 22, 21, 22, 21], "in the order sent");
        }

        /// A carrier window is twenty cells in one piece, and the record
        /// holds twenty lines for it. The window here is the scheduler's
        /// own, of dummies: each carries id zero and no class.
        ///
        /// Red edit: in `feed_into`, return after the first cell of a
        /// piece. The window is then one line.
        #[test]
        fn a_carrier_windows_twenty_cells_are_twenty_lines() {
            let now = Duration::from_secs(1);
            let mut sender = Sender::new(1, &[], now);
            let window = sender.window_taken().window(now, None).into_bytes();
            assert_eq!(window.len(), WINDOW_LEN);
            let mut tap = SizeTap::recording(Way::Sent, 5);
            let mut lines = Vec::new();
            tap.feed_into(&window, |line| lines.push(line));
            assert_eq!(lines.len(), WINDOW_CELLS);
            let cell = u64::try_from(SEND_CELL_LEN).expect("small");
            for line in lines {
                assert_eq!(
                    line,
                    Line {
                        way: Way::Sent,
                        conn: 5,
                        bytes: cell,
                        kind: Kind::Dummy,
                        id: 0,
                        opening: None,
                    }
                );
            }
        }

        /// A peer's cell of any legal length is a line with that length.
        #[test]
        fn a_peers_short_cell_is_recorded_at_its_own_length() {
            let whole = message(3, false, Command::TimedSync, 10);
            // The sender pads its one cell to the send length; a peer need
            // not. The same cell without its padding, its length rewritten.
            let unpadded = shekyl_link::CELL_HEADER_LEN + shekyl_link::MESSAGE_HEADER_LEN + 10;
            let mut short = whole[..unpadded].to_vec();
            let length = u16::try_from(unpadded).expect("small").to_le_bytes();
            short[..length.len()].copy_from_slice(&length);
            let lines = lines_of(Way::Received, 1, &short, short.len());
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0].bytes, u64::try_from(unpadded).expect("small"));
            assert_eq!(lines[0].kind, Kind::Opening);
        }

        /// Red edit: in `feed_into`, skip the refused bytes and go on. The
        /// cell after the bad header is then a line.
        #[test]
        fn a_walk_that_ends_on_a_bad_header_is_noted_once() {
            let good = message(1, false, Command::TimedSync, 4);
            // A dummy that names a message is a header the decoder refuses.
            let now = Duration::from_secs(1);
            let mut bad = Sender::new(1, &[], now)
                .window_taken()
                .window(now, None)
                .into_bytes();
            bad.truncate(SEND_CELL_LEN);
            bad[CELL_HEADER_LEN - 1] = 1;
            let mut tap = SizeTap::recording(Way::Received, 3);
            let mut lines = 0;
            tap.feed_into(&good, |_| lines += 1);
            assert!(tap.note_ended().is_none(), "a walk that reads is not ended");
            let mut stream = good.clone();
            stream.extend(&bad);
            tap.feed_into(&stream, |_| lines += 1);
            assert_eq!(lines, 2, "the cells before the bad header are lines");
            assert!(tap.note_ended().is_some(), "the bad header ends the walk");
            tap.feed_into(&good, |_| lines += 1);
            assert!(tap.note_ended().is_none(), "noted once per direction");
            assert_eq!(lines, 2, "nothing after the end is a line");
        }

        #[test]
        fn new_records_only_in_a_measurement_build() {
            let mut tap = SizeTap::new(Way::Sent, 1);
            let mut lines = 0;
            tap.feed_into(&message(1, false, Command::TimedSync, 0), |_| lines += 1);
            let expect = usize::from(cfg!(feature = "measurement-spans"));
            assert_eq!(lines, expect);
            assert_eq!(cfg!(feature = "measurement-spans"), MEASUREMENT_SPANS);
        }
    }
}

#[cfg(not(any(test, feature = "measurement-spans")))]
pub(crate) use absent::SizeTap;
#[cfg(any(test, feature = "measurement-spans"))]
pub(crate) use present::SizeTap;

/// The xtask turns this crate's feature and the transport-layer feature on
/// together. A build that splits them does not compile: the array length
/// is 1 only when the two switches agree, so the tap cannot be present
/// where the measurement const is off, or absent where it is on.
const MEASUREMENT_TAP: bool = cfg!(feature = "measurement-spans");
const MEASUREMENT_SWITCHES_AGREE: usize =
    if MEASUREMENT_TAP == shekyl_transport_layer::spans::MEASUREMENT_SPANS {
        1
    } else {
        0
    };
const _: [(); 1] = [(); MEASUREMENT_SWITCHES_AGREE];
