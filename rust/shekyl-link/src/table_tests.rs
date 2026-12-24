// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What is counted from a command table: K, the caps in force and the
//! share. The real table's figures are `shekyl-levin`'s tests.

use super::*;
use crate::message::Declared;

const ASK: Command = Command::new(1);
const ONE_CELL: Command = Command::new(2);
const TWO_CELLS: Command = Command::new(3);
const TIP: Command = Command::new(4);
const ANSWER: Command = Command::new(5);

#[allow(clippy::cast_possible_truncation)] // 65,522.
const CELL: u32 = MAX_ONE_CELL_PAYLOAD as u32;

const fn cap(bytes: u32) -> Cap {
    Cap::new(Declared::new(bytes))
}

const fn row(command: Command, kind: Kind<()>) -> CommandRow<()> {
    CommandRow { command, kind }
}

const TABLE: CommandTable<()> = CommandTable::new(
    &[
        row(
            ASK,
            Kind::Request {
                cap: CapRule::Fixed(cap(10)),
                answer: ANSWER,
                in_flight: 1,
            },
        ),
        row(ONE_CELL, Kind::Notice(CapRule::Fixed(cap(CELL)))),
        row(TWO_CELLS, Kind::Notice(CapRule::Fixed(cap(CELL + 1)))),
        row(TIP, Kind::Notice(CapRule::FollowsTip(()))),
        row(ANSWER, Kind::Reply),
    ],
    ASK,
);

/// K counts every command a peer may start once the handshake is done,
/// whatever its cap: one that fits a cell, one past it and one that follows
/// the tip. It does not count the handshake, nor a reply.
///
/// Red edit: count the handshake, or count only commands past one cell.
#[test]
fn k_counts_every_command_a_peer_may_start_after_the_handshake() {
    const K: usize = TABLE.k();
    assert_eq!(K, 3);
    assert_eq!(TABLE.in_force(|()| cap(7)).k(), K);
}

/// The share is the sum of the caps of every command a peer may start
/// after the handshake, and it moves with the tip by exactly what the
/// tip's cap moves. Before the handshake it is the handshake's cap.
///
/// Red edit: leave a command out of the sum, or count the handshake in it.
#[test]
fn the_share_is_every_startable_cap_and_before_the_handshake_its_own() {
    let cell = u64::from(CELL);
    let small = TABLE.in_force(|()| cap(7));
    assert_eq!(small.share().bytes(), cell + (cell + 1) + 7);
    assert_eq!(small.before_handshake().bytes(), 10);
    let large = TABLE.in_force(|()| cap(5_000_007));
    assert_eq!(large.share().bytes() - small.share().bytes(), 5_000_000);
    assert_eq!(large.before_handshake(), small.before_handshake());
}

/// N is K and R. This table's one request is its handshake, which is
/// outside R: before the handshake completes its request is all there is.
///
/// Red edit: count the handshake's request in `CommandTable::r`.
#[test]
fn the_handshake_is_outside_r() {
    const R: usize = TABLE.r();
    assert_eq!(R, 0);
    assert_eq!(TABLE.in_force(|()| cap(7)).turns(), 3);
}

#[test]
fn a_command_is_started_under_its_cap_or_only_answers_or_is_unknown() {
    let caps = TABLE.in_force(|()| cap(9));
    assert_eq!(caps.start(TIP), Start::Under(cap(9)));
    assert_eq!(caps.start(ASK), Start::Under(cap(10)));
    assert_eq!(caps.start(ANSWER), Start::ReplyOnly);
    assert_eq!(caps.start(Command::new(6)), Start::Unknown);
    assert_eq!(TABLE.answer_to(ASK), Some(ANSWER));
    assert_eq!(TABLE.answer_to(TIP), None);
    assert_eq!(TABLE.answer_to(Command::new(6)), None);
}

/// A cap past what four bytes declare admits every message there is.
#[test]
fn a_cap_past_the_wire_is_the_largest_there_is() {
    let most = u64::from(u32::MAX);
    assert_eq!(Cap::of_bytes(most - 1), cap(u32::MAX - 1));
    assert_eq!(Cap::of_bytes(most), cap(u32::MAX));
    assert_eq!(Cap::of_bytes(most + 1), cap(u32::MAX));
    assert_eq!(Cap::of_bytes(u64::MAX), cap(u32::MAX));
}

const REPLY_NOBODY_ASKED_FOR: &[CommandRow<()>] = &[
    row(
        ASK,
        Kind::Request {
            cap: CapRule::Fixed(cap(1)),
            answer: ASK,
            in_flight: 1,
        },
    ),
    row(ANSWER, Kind::Reply),
];

const MISSING_ANSWER: &[CommandRow<()>] = &[row(
    ASK,
    Kind::Request {
        cap: CapRule::Fixed(cap(1)),
        answer: ANSWER,
        in_flight: 1,
    },
)];

const TWICE: &[CommandRow<()>] = &[
    row(TIP, Kind::Notice(CapRule::FollowsTip(()))),
    row(TIP, Kind::Notice(CapRule::FollowsTip(()))),
];

const LONG_HANDSHAKE: &[CommandRow<()>] = &[row(
    ASK,
    Kind::Request {
        cap: CapRule::Fixed(cap(CELL + 1)),
        answer: ASK,
        in_flight: 1,
    },
)];

#[test]
#[should_panic(expected = "a reply answers no request")]
fn a_reply_nobody_asks_for_is_not_a_table() {
    let _table = CommandTable::new(REPLY_NOBODY_ASKED_FOR, ASK);
}

#[test]
#[should_panic(expected = "a request's answer is not in the table")]
fn a_request_with_no_answer_is_not_a_table() {
    let _table = CommandTable::new(MISSING_ANSWER, ASK);
}

#[test]
#[should_panic(expected = "a command is listed twice")]
fn a_command_listed_twice_is_not_a_table() {
    let _table = CommandTable::new(TWICE, TIP);
}

#[test]
#[should_panic(expected = "the handshake is a request with a fixed one-cell cap")]
fn a_handshake_over_one_cell_is_not_a_table() {
    let _table = CommandTable::new(LONG_HANDSHAKE, ASK);
}

const NO_ROOM: &[CommandRow<()>] = &[row(
    ASK,
    Kind::Request {
        cap: CapRule::Fixed(cap(1)),
        answer: ASK,
        in_flight: 0,
    },
)];

const TWO_HANDSHAKES: &[CommandRow<()>] = &[row(
    ASK,
    Kind::Request {
        cap: CapRule::Fixed(cap(1)),
        answer: ASK,
        in_flight: 2,
    },
)];

#[test]
#[should_panic(expected = "a request no session may send")]
fn a_request_with_room_for_none_is_not_a_table() {
    let _table = CommandTable::new(NO_ROOM, ASK);
}

#[test]
#[should_panic(expected = "the handshake is a request with a fixed one-cell cap and room for one")]
fn a_handshake_sent_twice_is_not_a_table() {
    let _table = CommandTable::new(TWO_HANDSHAKES, ASK);
}
