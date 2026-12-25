// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The peer's whole handshake message, as the transport's gap reads it
//! (Rick, 2026-10-14): the cells it is cut into, however the bytes are
//! split across reads, and only the handshake of the kind the session
//! waits for (Copilot on #1056).

use shekyl_levin::{Command, HandshakeKind, HandshakeMessage};
use shekyl_link::{CellHeader, Flags, MessageHeader, MessageId, Outgoing, CELL_HEADER_LEN};

fn message(id: u32, reply: bool, command: Command, body: usize) -> Vec<u8> {
    Outgoing::new(
        MessageId::new(id),
        reply,
        command.link(),
        vec![7u8; body].into(),
    )
    .expect("a message")
    .cells()
}

fn handshake_request(body: usize) -> Vec<u8> {
    message(1, false, Command::Handshake, body)
}

fn handshake_reply(body: usize) -> Vec<u8> {
    message(1, true, Command::Handshake, body)
}

/// A request for a command other than the handshake.
fn timed_sync_request() -> Vec<u8> {
    message(2, false, Command::TimedSync, 10)
}

/// One cell of message `id`, from its flags and body.
fn cell(flags: Flags, id: u32, body: &[u8]) -> Vec<u8> {
    let mut out = CellHeader::for_body(flags, MessageId::new(id), body.len())
        .expect("a cell")
        .encode()
        .to_vec();
    out.extend_from_slice(body);
    out
}

/// A handshake request of `payload` bytes in two cells: the opening one
/// carries `first` of them.
fn two_cells(reply: bool, payload: usize, first: usize) -> (Vec<u8>, Vec<u8>) {
    let direction = if reply { Flags::REPLY } else { Flags::NONE };
    let mut opening = MessageHeader {
        command: Command::Handshake.link(),
        declared: shekyl_link::Declared::new(u32::try_from(payload).expect("small")),
    }
    .encode()
    .to_vec();
    opening.extend(std::iter::repeat_n(7u8, first));
    (
        cell(Flags::OPEN.union(direction), 1, &opening),
        cell(Flags::LAST.union(direction), 1, &vec![7u8; payload - first]),
    )
}

#[test]
fn a_handshake_request_in_one_read_completes() {
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(seen.feed(&handshake_request(40)));
    assert!(seen.complete());
}

#[test]
fn a_handshake_reply_completes_the_dialer_side() {
    let mut seen = HandshakeMessage::new(HandshakeKind::Reply);
    assert!(seen.feed(&handshake_reply(40)));
}

#[test]
fn a_message_split_byte_by_byte_completes_on_its_last_byte() {
    let bytes = handshake_request(40);
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    for (i, byte) in bytes.iter().enumerate() {
        let done = seen.feed(std::slice::from_ref(byte));
        assert_eq!(done, i + 1 == bytes.len(), "byte {i}");
    }
}

#[test]
fn part_of_a_message_is_not_a_message() {
    let bytes = handshake_request(40);
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(!seen.feed(&bytes[..CELL_HEADER_LEN - 1]));
    assert!(!seen.feed(&bytes[CELL_HEADER_LEN - 1..CELL_HEADER_LEN + 10]));
    assert!(!seen.complete());
}

#[test]
fn a_handshake_with_no_payload_is_a_message() {
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(seen.feed(&handshake_request(0)));
}

/// A handshake cut into two cells is whole at the last byte of its `LAST`
/// cell, and not at the end of its opening cell.
///
/// Red edit: end the wait on the opening cell. The first assert fails.
#[test]
fn a_handshake_in_two_cells_completes_on_its_last_cell() {
    let (opening, last) = two_cells(false, 900, 600);
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(!seen.feed(&opening), "the opening cell is not the message");
    assert!(!seen.feed(&last[..last.len() - 1]));
    assert!(seen.feed(&last[last.len() - 1..]));
}

/// Another message's cells between a handshake's two do not end it, and
/// neither does a last cell of the other direction under the same id.
#[test]
fn only_the_handshake_s_own_last_cell_ends_it() {
    let (opening, last) = two_cells(false, 900, 600);
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(!seen.feed(&opening));
    assert!(!seen.feed(&timed_sync_request()));
    assert!(!seen.feed(&cell(Flags::LAST.union(Flags::REPLY), 1, &[7; 600])));
    assert!(!seen.feed(&cell(Flags::DUMMY, 0, &[0; 64])));
    assert!(seen.feed(&last));
}

#[test]
fn once_complete_it_stays_complete() {
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(seen.feed(&handshake_request(3)));
    assert!(seen.feed(b"anything after"));
    assert!(seen.feed(&[]));
}

/// Bytes a reader refuses end the tracking: here an undefined flag bit.
#[test]
fn a_refused_cell_never_completes() {
    let mut bytes = handshake_request(4);
    bytes[2] |= 0x80;
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(!seen.feed(&bytes));
    assert!(
        !seen.feed(&handshake_request(4)),
        "a later good message does not rescue it"
    );
}

/// A handshake frame of the framing before the cell layer, as a fixed
/// literal: its 29-byte header (signature, a payload length of 40, the
/// expect-response byte, command 1001, the request flag, version 1) and a
/// 40-byte payload. Nothing in the tree builds or reads this framing.
const OLD_FRAME: [u8; 69] = {
    let header: [u8; 29] = [
        0x01, 0x21, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, // signature
        40, 0, 0, 0, 0, 0, 0, 0, // payload length
        1, // expect response
        0xe9, 0x03, 0, 0, // command 1001
        1, 0, 0, 0, // flags: request
        1, 0, 0, 0, // protocol version
    ];
    let mut frame = [7u8; 69];
    let mut i = 0;
    while i < header.len() {
        frame[i] = header[i];
        i += 1;
    }
    frame
};

/// Bytes that are not cells never end the wait: here, a handshake in the
/// framing before the cell layer.
#[test]
fn a_frame_that_is_not_cells_never_completes() {
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(!seen.feed(&OLD_FRAME));
    assert!(!seen.feed(&handshake_request(4)));
}

/// **Another command's request is not the handshake** (Copilot on #1056):
/// a peer that sends one and stops is still silent, so its gap stays
/// armed. The handshake that follows it ends the gap.
///
/// Red edit: count any whole message. The first assert fails.
#[test]
fn a_message_of_another_command_does_not_end_the_wait() {
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(!seen.feed(&timed_sync_request()));
    assert!(!seen.complete());
    assert!(seen.feed(&handshake_request(40)));
}

#[test]
fn messages_in_one_read_are_each_read() {
    let mut bytes = timed_sync_request();
    bytes.extend(message(3, false, Command::TimedSync, 0));
    bytes.extend(cell(Flags::DUMMY, 0, &[0; 32]));
    bytes.extend(handshake_request(40));
    let mut seen = HandshakeMessage::new(HandshakeKind::Request);
    assert!(seen.feed(&bytes));
}

/// Red edit: drop the direction from `HandshakeKind::opens`. Both asserts
/// fail.
#[test]
fn the_other_direction_s_handshake_does_not_count() {
    let mut request_side = HandshakeMessage::new(HandshakeKind::Request);
    assert!(!request_side.feed(&handshake_reply(40)));
    let mut reply_side = HandshakeMessage::new(HandshakeKind::Reply);
    assert!(!reply_side.feed(&handshake_request(40)));
}
