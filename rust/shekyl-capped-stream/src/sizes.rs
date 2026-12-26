// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The size record (`NOISE_STEP7_EVALUATION_BRIEF.md`, item 1): one line
//! per cell a session sends or receives, on every connector, in a
//! measurement build only.
//!
//! A line carries the connector (`clearnet` or `tor`), the cell's length
//! (header and body), its direction, the session's local number, the
//! cell's kind (dummy, opening, continuing or last) and its message's id,
//! which is zero for a dummy. A message's opening cell also carries the
//! length the message declares, whether it is a reply, whether the cell is
//! the whole message, and the class of its command. Nothing else: no
//! content, no peer address, no command name. The id is the session's own
//! counter; it is there because messages take turns on a session, so a
//! cell is attributed to its message by it. The session number is the
//! transport layer's socket id, one counter per node across connectors;
//! it is there because an observer sees each connection's stream on its
//! own, so cells and burst timing are read per session.
//!
//! The record stays on the host that wrote it, as raw captures do.
//!
//! The tap sits in the copy both connectors run. [`crate::write_capped`]
//! feeds it each queued buffer before the connector encodes it, and
//! [`crate::read_capped`] each piece the connector's decode returns, so
//! the lines are the session's plaintext on either connector: beneath
//! clearnet's Noise records, and Tor's stream as it is.
//!
//! When a line's time is taken. A sent cell's is when its buffer leaves
//! the session's queue, before the upload limiter and the socket write; the
//! next buffer leaves only once this one is written, so the socket paces
//! the sent lines. Written means taken by the kernel on clearnet, and by the
//! local Tor client on Tor, which holds more behind its own flow control:
//! what a circuit carried is read from the receiving node's lines. A
//! received cell's time is the socket read that completed it, so the cells
//! of one read carry nearly one time.
//!
//! The walker is the link layer's cell decoder (`shekyl_link::decode`): a
//! peer's cell of any legal length is a line. A direction whose walk ends
//! on a header the decoder refuses logs one `cell walk ended` line, with
//! its direction, connector and session: nothing after it in that
//! direction is recorded, and the record counts those sessions rather than
//! reading their silence as no traffic.
//!
//! A release build's [`SizeTap`] is zero-sized, which a constant assertion
//! holds, and [`SizeTap::feed`] is empty. The measurement build is this
//! crate's `measurement-spans` feature, turned on with
//! `shekyl-transport-layer`'s by `cargo xtask --measurement-spans`. This
//! crate's feature enables no other crate's: a Cargo edge onto the
//! transport-layer feature would fail `check_measurement_spans.py`. The
//! crate's own tests build the walker and record, so the copy's tests read
//! the lines.

use shekyl_transport_layer::ConnectorId;

/// Which way the cell went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Way {
    /// Taken from the session's queue by this node's writer.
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

/// The connector's name on a line. Every connector is named here, so a new
/// one cannot record under another's name.
#[cfg(any(test, feature = "measurement-spans"))]
const fn connector_name(connector: ConnectorId) -> &'static str {
    match connector {
        ConnectorId::Clearnet => "clearnet",
        ConnectorId::Tor => "tor",
    }
}

/// Release build: no walker, no log, no state in the session future.
#[cfg(not(any(test, feature = "measurement-spans")))]
mod absent {
    pub(crate) struct SizeTap;

    impl SizeTap {
        pub(crate) fn new(_: super::Way, _: u64, _: super::ConnectorId) -> Self {
            Self
        }

        // CLIPPY: this method exists so a release session and a measurement
        // session call `feed` the same way. The tap is zero-sized, so there
        // is no field for `self` to read.
        #[allow(clippy::unused_self)]
        pub(crate) fn feed(&mut self, _: &[u8]) {}
    }
}

/// Measurement build, and the crate's own tests: both record. A build
/// with neither has the empty tap above, and the constant assertion at
/// the end of this file holds it to zero size.
#[cfg(any(test, feature = "measurement-spans"))]
mod present {
    use std::sync::OnceLock;
    use std::time::Instant;

    use shekyl_levin::Command;
    use shekyl_link::{decode, CellBody, Decoded, Flags, MAX_CELL_LEN};

    use super::{connector_name, ConnectorId, Way};

    /// The tracing target the lines are written under. It sits under
    /// `shekyl_capped_stream`, which the `p2p` log subsystem covers, so a
    /// measurement node keeps the lines with `log-category = { p2p = "info" }`
    /// and a reader selects them by this target.
    const TARGET: &str = "shekyl_capped_stream::message_size";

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
        pub(crate) connector: ConnectorId,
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

    /// One direction of one session, walking its plaintext.
    pub(crate) struct SizeTap {
        connector: ConnectorId,
        way: Way,
        conn: u64,
        /// The bytes of a cell that has not wholly arrived: less than one
        /// cell, so at most [`MAX_CELL_LEN`].
        partial: Vec<u8>,
        /// The walk ended on a header the decoder refuses.
        ended: bool,
        /// That end was logged.
        ended_noted: bool,
    }

    impl SizeTap {
        pub(crate) const fn new(way: Way, conn: u64, connector: ConnectorId) -> Self {
            Self {
                connector,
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
                #[cfg(test)]
                tests::sink(line);
                let t_ns = since_first_line();
                let connector = connector_name(line.connector);
                match line.opening {
                    Some(opening) => tracing::info!(
                        target: TARGET,
                        connector,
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
                        connector,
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
            if self.note_ended() {
                tracing::info!(
                    target: TARGET,
                    connector = connector_name(self.connector),
                    way = self.way.name(),
                    conn = self.conn,
                    t_ns = since_first_line(),
                    "cell walk ended"
                );
            }
        }

        /// True once, the first time the walk has ended on a header the
        /// decoder refuses. Every cell after it in this direction goes
        /// unrecorded, so the record counts the sessions whose walk ended
        /// (Rick, 2026-10-31) instead of reading their silence as no traffic.
        fn note_ended(&mut self) -> bool {
            if self.ended_noted || !self.ended {
                return false;
            }
            self.ended_noted = true;
            true
        }

        fn feed_into(&mut self, plaintext: &[u8], mut emit: impl FnMut(Line)) {
            if self.ended {
                return;
            }
            let (connector, way, conn) = (self.connector, self.way, self.conn);
            // The bytes not yet walked: what an unfinished cell left, then
            // these. With nothing left over, the walk reads `plaintext`
            // in place.
            let joined;
            let mut rest: &[u8] = if self.partial.is_empty() {
                plaintext
            } else {
                self.partial.extend_from_slice(plaintext);
                joined = std::mem::take(&mut self.partial);
                &joined
            };
            loop {
                match decode(rest) {
                    Ok(Decoded::Cell { cell, consumed }) => {
                        emit(line(connector, way, conn, &cell, consumed));
                        // `consumed` is the cell's length, which `decode`
                        // found within `rest`.
                        rest = rest.get(consumed..).unwrap_or_default();
                    }
                    Ok(Decoded::Incomplete) => {
                        debug_assert!(rest.len() < MAX_CELL_LEN);
                        self.partial = rest.to_vec();
                        return;
                    }
                    Err(_) => {
                        self.ended = true;
                        return;
                    }
                }
            }
        }
    }

    /// The line for one decoded cell of `bytes` bytes.
    fn line(
        connector: ConnectorId,
        way: Way,
        conn: u64,
        cell: &shekyl_link::Cell<'_>,
        bytes: usize,
    ) -> Line {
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
            connector,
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
    pub(crate) mod tests {
        use std::sync::{Arc, Mutex, PoisonError};
        use std::time::Duration;

        use super::*;
        use shekyl_link::{
            MessageId, Outgoing, Sender, CELL_HEADER_LEN, SEND_CELL_LEN, WINDOW_CELLS, WINDOW_LEN,
        };

        /// Every line a tap in this test build logged, in order. Tests that
        /// drive the copy read their own session's lines by its number.
        static RECORDED: Mutex<Vec<Line>> = Mutex::new(Vec::new());

        pub(super) fn sink(line: Line) {
            RECORDED
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line);
        }

        /// The lines session `conn` logged, in order.
        pub(crate) fn recorded(conn: u64) -> Vec<Line> {
            RECORDED
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .filter(|line| line.conn == conn)
                .copied()
                .collect()
        }

        /// Every cell of one message, as a sender cuts it.
        pub(crate) fn message(id: u32, reply: bool, command: Command, payload: usize) -> Vec<u8> {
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
            let mut tap = SizeTap::new(way, conn, ConnectorId::Clearnet);
            let mut lines = Vec::new();
            for piece in stream.chunks(piece) {
                tap.feed_into(piece, |line| lines.push(line));
            }
            assert!(!tap.note_ended(), "the walk reads to its end");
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
                connector: ConnectorId::Clearnet,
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
            let mut tap = SizeTap::new(Way::Sent, 5, ConnectorId::Clearnet);
            let mut lines = Vec::new();
            tap.feed_into(&window, |line| lines.push(line));
            assert_eq!(lines.len(), WINDOW_CELLS);
            let cell = u64::try_from(SEND_CELL_LEN).expect("small");
            for line in lines {
                assert_eq!(
                    line,
                    Line {
                        connector: ConnectorId::Clearnet,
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
            let mut tap = SizeTap::new(Way::Received, 3, ConnectorId::Clearnet);
            let mut lines = 0;
            tap.feed_into(&good, |_| lines += 1);
            assert!(!tap.note_ended(), "a walk that reads is not ended");
            let mut stream = good.clone();
            stream.extend(&bad);
            tap.feed_into(&stream, |_| lines += 1);
            assert_eq!(lines, 2, "the cells before the bad header are lines");
            assert!(tap.note_ended(), "the bad header ends the walk");
            tap.feed_into(&good, |_| lines += 1);
            assert!(!tap.note_ended(), "noted once per direction");
            assert_eq!(lines, 2, "nothing after the end is a line");
        }
    }
}

#[cfg(not(any(test, feature = "measurement-spans")))]
pub(crate) use absent::SizeTap;
#[cfg(any(test, feature = "measurement-spans"))]
pub(crate) use present::SizeTap;
#[cfg(test)]
pub(crate) use present::{
    tests::{message, recorded},
    Class, Kind, Line, Opening,
};

/// A build with neither the measurement feature nor this crate's tests
/// carries no walker: the tap a session holds is zero-sized. Red edit:
/// give `absent::SizeTap` a field; a release build then does not compile.
#[cfg(not(any(test, feature = "measurement-spans")))]
const _: () = assert!(std::mem::size_of::<SizeTap>() == 0);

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
