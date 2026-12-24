// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send side's cutting, read back by the receive side: a whole message
//! and a paced one arrive as the message that was sent, and every window is
//! its length whatever it carries. Each test names the edit that turns it
//! red.

use std::time::Duration;

use proptest::prelude::*;

use super::*;
use crate::cell::{decode, CellBody, Decoded};
use crate::receive::{Event, Received, Receiver};
use crate::table::{CapRule, CommandRow, CommandTable, Kind};

const HELLO: Command = Command::new(1);
const NOTE: Command = Command::new(2);
const ANSWER: Command = Command::new(3);
const NOTE_CAP: u32 = 400_000;

const TABLE: CommandTable<()> = CommandTable::new(
    &[
        CommandRow {
            command: HELLO,
            kind: Kind::Request {
                cap: CapRule::Fixed(Cap::of_bytes(10)),
                answer: ANSWER,
                in_flight: 1,
            },
        },
        CommandRow {
            command: NOTE,
            kind: Kind::Notice(CapRule::Fixed(Cap::of_bytes(NOTE_CAP as u64))),
        },
        CommandRow {
            command: ANSWER,
            kind: Kind::Reply,
        },
    ],
    HELLO,
);

fn receiver() -> Receiver {
    let mut receiver = Receiver::new(TABLE.in_force(|()| Cap::of_bytes(0)), Duration::ZERO);
    receiver.establish();
    receiver
}

fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).expect("under 251"))
        .collect()
}

/// Every cell of `stream`: its total length, whether it is a dummy, and
/// whether it is its message's last.
fn cells(mut stream: &[u8]) -> Vec<(usize, bool, bool)> {
    let mut out = Vec::new();
    while !stream.is_empty() {
        let Ok(Decoded::Cell { cell, consumed }) = decode(stream) else {
            panic!("whole cells, each one a reader takes");
        };
        assert!(!cell.under_floor(), "every cell obeys the floor");
        out.push((
            consumed,
            matches!(cell.body(), CellBody::Dummy),
            cell.header().flags().contains(Flags::LAST),
        ));
        stream = &stream[consumed..];
    }
    out
}

/// Feed `stream` to `receiver` and give back the message it delivers, if
/// it delivers one.
fn read(receiver: &mut Receiver, mut stream: &[u8]) -> Option<crate::receive::Message> {
    let mut delivered = None;
    while !stream.is_empty() {
        match receiver.receive(Duration::ZERO, stream).expect("no close") {
            Received::Cell { event, consumed } => {
                if let Event::Delivered(message, _charge) = event {
                    assert!(delivered.is_none(), "one message");
                    delivered = Some(message);
                }
                stream = &stream[consumed..];
            }
            Received::Incomplete => panic!("whole cells"),
        }
    }
    delivered
}

/// A whole message is cells of the largest size and a shorter last one,
/// and the receive side reads back what was sent, at every length around a
/// cell's edge.
///
/// Red edit: cut the first cell at `MAX_CELL_BODY` payload bytes, leaving
/// no room for the message header.
#[test]
fn a_whole_message_is_full_cells_and_a_shorter_last() {
    let first = MAX_CELL_BODY - MESSAGE_HEADER_LEN;
    for len in [
        0,
        1,
        first - 1,
        first,
        first + 1,
        first + MAX_CELL_BODY - 1,
        first + MAX_CELL_BODY,
        first + MAX_CELL_BODY + 1,
        NOTE_CAP as usize,
    ] {
        let sent = payload(len);
        let stream = whole(MessageId::new(9), false, NOTE, &sent).expect("fits");
        let cut = cells(&stream);
        let (last, full) = cut.split_last().expect("a cell");
        assert!(full
            .iter()
            .all(|&(len, _, last)| len == MAX_CELL_LEN && !last));
        assert!(last.2, "the last cell says so");
        assert!(cut.iter().all(|&(_, dummy, _)| !dummy));
        let message = read(&mut receiver(), &stream).expect("delivered");
        assert_eq!(message.command, NOTE);
        assert_eq!(message.id, MessageId::new(9));
        assert!(!message.reply);
        assert_eq!(message.payload, sent, "{len} bytes");
    }
}

/// A reply carries its request's id under `REPLY` on every cell.
///
/// Red edit: set `REPLY` on the opening cell only.
#[test]
fn a_whole_reply_says_so_on_every_cell() {
    let stream = whole(MessageId::new(4), true, ANSWER, &payload(MAX_CELL_BODY * 2)).expect("fits");
    let mut rest = stream.as_slice();
    let mut count = 0;
    while !rest.is_empty() {
        let Ok(Decoded::Cell { cell, consumed }) = decode(rest) else {
            panic!("whole cells");
        };
        assert!(cell.header().flags().contains(Flags::REPLY));
        assert_eq!(cell.header().id(), MessageId::new(4));
        rest = &rest[consumed..];
        count += 1;
    }
    assert_eq!(count, 3);
}

/// Send `sent` a window at a time and give back every window.
fn pace(window: Window, sent: &[u8]) -> Vec<Vec<u8>> {
    let mut paced = Paced::new(MessageId::new(7), NOTE, sent.to_vec()).expect("fits");
    let mut windows = Vec::new();
    assert!(!paced.opened());
    while let Some(piece) = paced.next(window) {
        assert_eq!(
            paced.next(window).as_ref(),
            Some(&piece),
            "taking a window moves nothing"
        );
        assert_eq!(
            paced.windows_left(window),
            window.windows_for(sent.len()) - windows.len()
        );
        paced.sent(window);
        assert!(paced.opened());
        assert_eq!(paced.done(), piece.last);
        windows.push(piece.bytes);
    }
    assert!(paced.done());
    assert_eq!(paced.windows_left(window), 0);
    paced.sent(window);
    assert!(paced.next(window).is_none(), "nothing after the last cell");
    windows
}

/// What the cutting rule promises of `sent` over `window`.
fn check_paced(window: Window, sent: &[u8]) {
    let windows = pace(window, sent);
    assert_eq!(
        windows.len(),
        window.windows_for(sent.len()),
        "{} bytes",
        sent.len()
    );
    let mut receiver = receiver();
    let mut delivered = None;
    for (at, bytes) in windows.iter().enumerate() {
        assert_eq!(
            bytes.len(),
            window.bytes(),
            "window {at} of {} bytes",
            sent.len()
        );
        assert_eq!(
            bytes.len(),
            window.dummy().len(),
            "a piece and a dummy are one length"
        );
        let cut = cells(bytes);
        assert!(cut.len() <= 2, "a message cell, and at most one dummy");
        assert!(!cut[0].1, "the message's cell comes first");
        if let Some(second) = cut.get(1) {
            assert!(second.1, "what fills the window is a dummy");
            assert!(second.0 >= MIN_DUMMY_LEN);
        }
        if let Some(message) = read(&mut receiver, bytes) {
            assert_eq!(at + 1, windows.len(), "delivered by the last window");
            delivered = Some(message);
        }
    }
    assert_eq!(delivered.expect("delivered").payload, sent);
    assert_eq!(receiver.charged().started, 0, "its charge went with it");
}

/// Every emission is exactly the window, for every payload length across
/// three windows of the shortest window there is: each of the four cases
/// of the cutting rule, on an opening cell and on a later one.
///
/// Red edit: in `Window::cut`, end the message whenever it fits (drop the
/// fourth case), which leaves a gap no dummy fills.
#[test]
fn every_window_is_its_length_at_every_payload_length() {
    let window = Window::new(MIN_WINDOW_LEN).expect("the shortest window");
    let most = payload(3 * MIN_WINDOW_LEN);
    for len in 0..=most.len() {
        check_paced(window, &most[..len]);
    }
}

/// The same at the lengths where the rule changes case, on the carrier's
/// window and on the longest window there is.
#[test]
fn every_window_is_its_length_at_the_edges_of_a_real_window() {
    for len in [20_480, MAX_CELL_LEN] {
        let window = Window::new(len).expect("a window");
        let first = len - CELL_HEADER_LEN - MESSAGE_HEADER_LEN;
        let later = len - CELL_HEADER_LEN;
        let most = payload(first + 2 * later + 1);
        let mut edges = vec![0, 1, most.len()];
        for whole in [first, first + later, first + 2 * later] {
            for under in [0, 1, MIN_DUMMY_LEN - 1, MIN_DUMMY_LEN, MIN_DUMMY_LEN + 1] {
                edges.push(whole - under);
            }
            edges.push(whole + 1);
        }
        for len in edges {
            check_paced(window, &most[..len.min(most.len())]);
        }
    }
}

/// A window of filler is one dummy cell of the window's length, which the
/// receive side drops.
///
/// Red edit: build the dummy with a body of the window's length.
#[test]
fn a_dummy_window_is_one_dummy_cell() {
    let window = Window::new(20_480).expect("a window");
    let dummy = window.dummy();
    assert_eq!(dummy.len(), 20_480);
    assert_eq!(cells(&dummy), vec![(20_480, true, false)]);
    let mut receiver = receiver();
    assert!(read(&mut receiver, &dummy).is_none());
    assert_eq!(receiver.charged().started, 0);
}

/// A window too short for the rule, or longer than a cell, is not one.
#[test]
fn a_window_the_rule_does_not_hold_for_is_refused() {
    assert_eq!(MIN_DUMMY_LEN, 519);
    assert_eq!(MIN_WINDOW_LEN, 1_044);
    assert!(Window::new(MIN_WINDOW_LEN - 1).is_none());
    assert!(Window::new(MIN_WINDOW_LEN).is_some());
    assert!(Window::new(MAX_CELL_LEN).is_some());
    assert!(Window::new(MAX_CELL_LEN + 1).is_none());
}

/// The most windows a message within a cap takes is not the windows of a
/// message at the cap: a few bytes under a whole number of windows takes
/// one more. `longest_run` is the most over every length within the cap.
///
/// Red edit: have `Window::longest_run` return `windows_for(cap)`.
#[test]
fn the_longest_run_counts_the_lengths_that_take_one_window_more() {
    let window = Window::new(MIN_WINDOW_LEN).expect("a window");
    let first = MIN_WINDOW_LEN - CELL_HEADER_LEN - MESSAGE_HEADER_LEN;
    let later = MIN_WINDOW_LEN - CELL_HEADER_LEN;
    // Exactly two windows' worth takes two; a byte less takes three.
    let two = first + later;
    assert_eq!(window.windows_for(two), 2);
    assert_eq!(window.windows_for(two - 1), 3);
    for cap in 0..=3 * MIN_WINDOW_LEN {
        let most = (0..=cap)
            .map(|len| window.windows_for(len))
            .max()
            .expect("a length");
        let bytes = u64::try_from(cap).expect("fits");
        assert_eq!(window.longest_run(Cap::of_bytes(bytes)), most, "cap {cap}");
    }
}

/// A payload longer than four bytes declare is not a message.
#[test]
fn a_payload_past_what_a_message_declares_is_refused() {
    // Not built: `declare` is what both senders call.
    let len = usize::try_from(u64::from(u32::MAX) + 1).expect("a 64-bit usize");
    assert_eq!(declare(len), Err(CutError::OverDeclared { len }));
    assert!(declare(len - 1).is_ok());
}

proptest! {
    /// Every emission is exactly the window, for any window and any length.
    #[test]
    fn any_message_over_any_window_is_whole_windows(
        window in MIN_WINDOW_LEN..=MAX_CELL_LEN,
        len in 0usize..=NOTE_CAP as usize,
    ) {
        let window = Window::new(window).expect("in range");
        check_paced(window, &payload(len));
    }
}
