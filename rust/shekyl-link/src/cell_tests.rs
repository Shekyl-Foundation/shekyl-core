// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The cell codec against the layout (`LINK_LAYER_LAYOUT.md` §2, §3, §5
//! transition 1; `LINK_LAYER_SLICE_1_BRIEF.md` §3). The u16 and u8 fields are
//! walked over their whole range; the u32 fields by property and at their
//! bounds.

use proptest::prelude::*;

use super::*;
use crate::message::{Command, Declared, MessageHeader, MESSAGE_HEADER_LEN};

/// A cell's bytes: `header` encoded for a body of `body`.
fn cell_bytes(flags: Flags, id: MessageId, body: &[u8]) -> Vec<u8> {
    let header = CellHeader::for_body(flags, id, body.len()).expect("a cell a reader accepts");
    let mut out = header.encode().to_vec();
    out.extend_from_slice(body);
    out
}

/// An opening cell's body: the message header, then `payload`.
fn opening_body(message: MessageHeader, payload: &[u8]) -> Vec<u8> {
    let mut body = message.encode().to_vec();
    body.extend_from_slice(payload);
    body
}

/// A raw header as a hostile or broken peer may send it.
fn raw_header(length: u16, flags: u8, id: u32) -> [u8; CELL_HEADER_LEN] {
    let mut out = [0; CELL_HEADER_LEN];
    out[..2].copy_from_slice(&length.to_le_bytes());
    out[2] = flags;
    out[3..].copy_from_slice(&id.to_le_bytes());
    out
}

fn decoded(input: &[u8]) -> (Cell<'_>, usize) {
    match decode(input) {
        Ok(Decoded::Cell { cell, consumed }) => (cell, consumed),
        other => panic!("a whole cell: {other:?}"),
    }
}

/// Every `length` a cell can give: under the header it is refused on its
/// first two bytes; from the header up, the cell is exactly that long, and
/// one byte short of it is incomplete. Red edit: drop the check in
/// `CellLength::from_wire`, and lengths 0 to 6 are not refused.
#[test]
fn every_length_is_refused_under_the_header_and_read_exactly_from_it() {
    let mut stream = vec![0u8; MAX_CELL_LEN];
    for length in 0..=u16::MAX {
        stream[..CELL_HEADER_LEN].copy_from_slice(&raw_header(length, Flags::LAST.bits(), 9));
        let whole = usize::from(length);
        if whole < CELL_HEADER_LEN {
            assert_eq!(
                decode(&stream[..2]),
                Err(CellRefusal::LengthUnderHeader { length }),
                "length {length}"
            );
            continue;
        }
        assert_eq!(
            decode(&stream[..whole - 1]),
            Ok(Decoded::Incomplete),
            "length {length}"
        );
        let (cell, consumed) = decoded(&stream);
        assert_eq!(consumed, whole, "length {length}");
        assert_eq!(cell.header().length().get(), length);
        assert_eq!(cell.header().length().body_len(), whole - CELL_HEADER_LEN);
        assert_eq!(
            cell.body(),
            CellBody::Continuing {
                payload: &stream[CELL_HEADER_LEN..whole]
            }
        );
    }
}

/// Every flag byte: a byte with any bit the layout does not define is
/// refused on the cell's third byte, naming only those bits; the sixteen
/// defined unions decode, the body read as the flags say. Red edit: widen
/// `Flags::DEFINED` by one bit, and that bit decodes.
#[test]
fn every_flag_byte_decodes_only_with_defined_bits() {
    let message = MessageHeader {
        command: Command::new(7),
        declared: Declared::new(2),
    };
    let body = opening_body(message, b"ab");
    for raw in 0..=u8::MAX {
        let mut bytes =
            raw_header(u16::try_from(CELL_HEADER_LEN + body.len()).unwrap(), raw, 1).to_vec();
        bytes.extend_from_slice(&body);
        let unknown = raw & !0b1111;
        if unknown != 0 {
            assert_eq!(
                decode(&bytes[..3]),
                Err(CellRefusal::UnknownFlags { unknown }),
                "flags {raw:#04x}"
            );
            continue;
        }
        let (cell, _) = decoded(&bytes);
        let flags = cell.header().flags();
        assert_eq!(flags.bits(), raw);
        let expected = if flags.contains(Flags::DUMMY) {
            CellBody::Dummy
        } else if flags.contains(Flags::OPEN) {
            CellBody::Opening {
                message,
                payload: b"ab",
            }
        } else {
            CellBody::Continuing { payload: &body[..] }
        };
        assert_eq!(cell.body(), expected, "flags {raw:#04x}");
    }
}

/// An opening cell too short for the message header is refused on its
/// third byte, before its body arrives; one with exactly the header's room
/// decodes. Red edit: drop the early check in `decode`, and the three-byte
/// reads come back incomplete instead of refused.
#[test]
fn an_opening_cell_without_room_for_the_message_header_is_refused_early() {
    for body in 0..MESSAGE_HEADER_LEN {
        let length = u16::try_from(CELL_HEADER_LEN + body).unwrap();
        for flags in [
            Flags::OPEN,
            Flags::OPEN | Flags::LAST,
            Flags::OPEN | Flags::REPLY,
        ] {
            let header = raw_header(length, flags.bits(), 3);
            assert_eq!(
                decode(&header[..3]),
                Err(CellRefusal::OpenWithoutMessageHeader { length }),
                "body {body}, flags {flags:?}"
            );
        }
    }
    let message = MessageHeader {
        command: Command::new(u16::MAX),
        declared: Declared::new(0),
    };
    let bytes = cell_bytes(
        Flags::OPEN | Flags::LAST,
        MessageId::new(3),
        &message.encode(),
    );
    let (cell, _) = decoded(&bytes);
    assert_eq!(
        cell.body(),
        CellBody::Opening {
            message,
            payload: &[]
        }
    );
}

/// A `DUMMY` cell's body is never parsed: with `OPEN` set and no room for a
/// message header it still decodes, as a dummy. Red edit: test `OPEN`
/// before `DUMMY` in `Flags::opens_a_message`, and it is refused.
#[test]
fn a_dummy_cell_is_never_parsed_whatever_its_other_flags() {
    for flags in [
        Flags::DUMMY,
        Flags::DUMMY | Flags::OPEN,
        Flags::DUMMY | Flags::OPEN | Flags::LAST | Flags::REPLY,
    ] {
        let bytes = cell_bytes(flags, MessageId::new(5), b"xyz");
        let (cell, consumed) = decoded(&bytes);
        assert_eq!(consumed, CELL_HEADER_LEN + 3);
        assert_eq!(cell.body(), CellBody::Dummy, "flags {flags:?}");
    }
}

/// F: a cell without `LAST` is under the floor one byte below it and not at
/// it; a final cell never is, and a dummy is judged like any cell (transition 1
/// runs before transition 2). The codec reports and does not refuse. Red edit:
/// `<=` for `<` in `Cell::under_floor`, and the cell at F is reported.
#[test]
fn a_non_final_cell_is_under_the_floor_below_f_only() {
    let at = vec![0u8; NON_FINAL_BODY_FLOOR];
    let below = &at[..NON_FINAL_BODY_FLOOR - 1];
    let reading = |flags: Flags, body: &[u8]| {
        let bytes = cell_bytes(flags, MessageId::new(1), body);
        decoded(&bytes).0.under_floor()
    };
    assert!(reading(Flags::NONE, below));
    assert!(!reading(Flags::NONE, &at));
    assert!(reading(Flags::DUMMY, below));
    assert!(!reading(Flags::LAST, &[]));
    assert!(!reading(Flags::LAST, below));
    // An opening cell's message header counts toward the floor.
    let message = MessageHeader {
        command: Command::new(1),
        declared: Declared::new(u32::MAX),
    };
    let short = opening_body(
        message,
        &at[..NON_FINAL_BODY_FLOOR - MESSAGE_HEADER_LEN - 1],
    );
    let met = opening_body(message, &at[..NON_FINAL_BODY_FLOOR - MESSAGE_HEADER_LEN]);
    assert!(reading(Flags::OPEN, &short));
    assert!(!reading(Flags::OPEN, &met));
}

/// A sender cannot build a cell a reader refuses: a body past the largest
/// cell, or an opening cell with no room for its message header. Red edit:
/// drop the `u16` conversion in `CellLength::of_body`, and the oversized
/// body builds.
#[test]
fn a_sender_cannot_build_a_cell_a_reader_refuses() {
    let id = MessageId::new(0);
    assert!(CellHeader::for_body(Flags::LAST, id, MAX_CELL_BODY).is_ok());
    for body in [MAX_CELL_BODY + 1, usize::MAX] {
        assert_eq!(
            CellHeader::for_body(Flags::LAST, id, body),
            Err(CellBuildError::BodyOverCell { body })
        );
    }
    for body in 0..MESSAGE_HEADER_LEN {
        assert_eq!(
            CellHeader::for_body(Flags::OPEN, id, body),
            Err(CellBuildError::OpenWithoutMessageHeader { body })
        );
        assert!(CellHeader::for_body(Flags::OPEN | Flags::DUMMY, id, body).is_ok());
    }
}

/// A stream of cells: each decodes from where the last ended, and no cell
/// reads past its own length.
#[test]
fn cells_in_a_stream_decode_one_after_another() {
    let message = MessageHeader {
        command: Command::new(1001),
        declared: Declared::new(3),
    };
    let mut stream = cell_bytes(Flags::OPEN, MessageId::new(4), &opening_body(message, b"a"));
    stream.extend(cell_bytes(Flags::LAST, MessageId::new(4), b"bc"));
    stream.extend(cell_bytes(Flags::DUMMY, MessageId::new(0), &[0xff; 4]));
    let (first, used) = decoded(&stream);
    assert_eq!(
        first.body(),
        CellBody::Opening {
            message,
            payload: b"a"
        }
    );
    let (second, more) = decoded(&stream[used..]);
    assert_eq!(second.body(), CellBody::Continuing { payload: b"bc" });
    let (third, last) = decoded(&stream[used + more..]);
    assert_eq!(third.body(), CellBody::Dummy);
    assert_eq!(used + more + last, stream.len());
    assert_eq!(decode(&[]), Ok(Decoded::Incomplete));
}

/// The layout's bytes, written out rather than produced by the encoder
/// (`LINK_LAYER_LAYOUT.md` §2, §3). Little-endian. Each multi-byte field is
/// an ascending run, so a swapped endianness moves every byte.
///
/// Cell header: length 13 (`0d 00`, the cell header plus the message
/// header), flags `OPEN|LAST` (`03`), id `0x0a090807` (`07 08 09 0a`).
/// Message header: command `0x0201` (`01 02`), declared `0x06050403`
/// (`03 04 05 06`). Encode and decode are each asserted against the
/// literal. Red edit: `to_be_bytes` in either `encode`, and the literal
/// no longer matches.
#[test]
fn the_wire_bytes_are_the_little_endian_layout() {
    const CELL_HEADER_WIRE: [u8; CELL_HEADER_LEN] = [0x0d, 0x00, 0x03, 0x07, 0x08, 0x09, 0x0a];
    const MESSAGE_HEADER_WIRE: [u8; MESSAGE_HEADER_LEN] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];

    let message = MessageHeader {
        command: Command::new(0x0201),
        declared: Declared::new(0x0605_0403),
    };
    let header = CellHeader::for_body(
        Flags::OPEN | Flags::LAST,
        MessageId::new(0x0a09_0807),
        MESSAGE_HEADER_LEN,
    )
    .expect("the message header fits an opening cell");
    assert_eq!(header.encode(), CELL_HEADER_WIRE);
    assert_eq!(message.encode(), MESSAGE_HEADER_WIRE);
    assert_eq!(MessageHeader::decode(&MESSAGE_HEADER_WIRE), message);

    let mut wire = [0u8; CELL_HEADER_LEN + MESSAGE_HEADER_LEN];
    wire[..CELL_HEADER_LEN].copy_from_slice(&CELL_HEADER_WIRE);
    wire[CELL_HEADER_LEN..].copy_from_slice(&MESSAGE_HEADER_WIRE);
    let (cell, consumed) = decoded(&wire);
    assert_eq!(consumed, wire.len());
    assert_eq!(cell.header(), header);
    assert_eq!(
        cell.body(),
        CellBody::Opening {
            message,
            payload: &[]
        }
    );
}

/// Every command over its whole range, at the declared lengths' bounds.
/// The byte order is `the_wire_bytes_are_the_little_endian_layout`: this
/// walk stays green if both directions swap endianness together.
#[test]
fn every_command_round_trips_through_the_message_header() {
    for raw in 0..=u16::MAX {
        for declared in [0, 1, u32::MAX - 1, u32::MAX] {
            let message = MessageHeader {
                command: Command::new(raw),
                declared: Declared::new(declared),
            };
            assert_eq!(MessageHeader::decode(&message.encode()), message);
        }
    }
}

fn defined_flags() -> impl Strategy<Value = Flags> {
    (0u8..16).prop_map(|bits| {
        [Flags::OPEN, Flags::LAST, Flags::REPLY, Flags::DUMMY]
            .into_iter()
            .enumerate()
            .filter(|(i, _)| bits & (1 << i) != 0)
            .fold(Flags::NONE, |all, (_, flag)| all | flag)
    })
}

fn bounded_u32() -> impl Strategy<Value = u32> {
    prop_oneof![
        Just(0),
        Just(1),
        Just(u32::MAX - 1),
        Just(u32::MAX),
        any::<u32>()
    ]
}

proptest! {
    /// Round trip: whatever a sender builds, a reader decodes to the same
    /// header and the same body, over every flag union, every id and
    /// declared length, and bodies up to the largest cell.
    #[test]
    fn every_cell_decodes_to_what_was_encoded(
        flags in defined_flags(),
        id in bounded_u32(),
        command in any::<u16>(),
        declared in bounded_u32(),
        payload_len in prop_oneof![
            0usize..64,
            Just(MAX_CELL_BODY - MESSAGE_HEADER_LEN),
            0usize..=MAX_CELL_BODY - MESSAGE_HEADER_LEN,
        ],
    ) {
        let payload = vec![0x5a; payload_len];
        let message = MessageHeader { command: Command::new(command), declared: Declared::new(declared) };
        let body = if flags.opens_a_message() { opening_body(message, &payload) } else { payload.clone() };
        let bytes = cell_bytes(flags, MessageId::new(id), &body);
        let (cell, consumed) = decoded(&bytes);
        prop_assert_eq!(consumed, bytes.len());
        prop_assert_eq!(cell.header().flags(), flags);
        prop_assert_eq!(cell.header().id(), MessageId::new(id));
        prop_assert_eq!(&cell.header().encode()[..], &bytes[..CELL_HEADER_LEN]);
        let expected = if flags.contains(Flags::DUMMY) {
            CellBody::Dummy
        } else if flags.contains(Flags::OPEN) {
            CellBody::Opening { message, payload: &payload }
        } else {
            CellBody::Continuing { payload: &payload }
        };
        prop_assert_eq!(cell.body(), expected);
    }
}
