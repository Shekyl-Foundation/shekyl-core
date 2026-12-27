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

/// §2's field widths, written here rather than taken from the codec, so a
/// hostile header is the layout's own bytes.
const SPEC_LENGTH_LEN: usize = 2;
const SPEC_FLAGS_LEN: usize = 1;
const SPEC_ID_LEN: usize = 4;
/// The opening-cell refusal is decided once `length` and `flags` are in.
const THROUGH_FLAGS: usize = SPEC_LENGTH_LEN + SPEC_FLAGS_LEN;
/// The four flag bits §2 defines. Kept off `Flags::DEFINED`: widening that
/// mask without a new bit here is the red edit of the flag walk.
const LAYOUT_FLAG_BITS: u8 =
    Flags::OPEN.bits() | Flags::LAST.bits() | Flags::REPLY.bits() | Flags::DUMMY.bits();

const _: () = assert!(SPEC_LENGTH_LEN + SPEC_FLAGS_LEN + SPEC_ID_LEN == CELL_HEADER_LEN);

/// A raw header as a hostile or broken peer may send it.
fn raw_header(length: u16, flags: u8, id: u32) -> [u8; CELL_HEADER_LEN] {
    let mut out = [0; CELL_HEADER_LEN];
    out[..SPEC_LENGTH_LEN].copy_from_slice(&length.to_le_bytes());
    out[SPEC_LENGTH_LEN] = flags;
    let id_at = SPEC_LENGTH_LEN + SPEC_FLAGS_LEN;
    out[id_at..].copy_from_slice(&id.to_le_bytes());
    out
}

/// A whole cell at the head of `input`, and how many bytes it took: what
/// `decode` left over is the rest.
fn decoded(input: &[u8]) -> (Cell<'_>, usize) {
    match decode(input) {
        Ok(Decoded::Cell { cell, rest }) => (cell, input.len() - rest.len()),
        other => panic!("a whole cell: {other:?}"),
    }
}

/// Every `length` a cell can give: under the header it is refused on its
/// length field alone; from the header up, the cell is exactly that long,
/// and one byte short of it is incomplete. Red edit: drop the check in
/// `CellLength::from_wire`, and lengths 0 to 6 are not refused.
#[test]
fn every_length_is_refused_under_the_header_and_read_exactly_from_it() {
    let mut stream = vec![0u8; MAX_CELL_LEN];
    for length in 0..=u16::MAX {
        stream[..CELL_HEADER_LEN].copy_from_slice(&raw_header(length, Flags::LAST.bits(), 9));
        let whole = usize::from(length);
        if whole < CELL_HEADER_LEN {
            assert_eq!(
                decode(&stream[..SPEC_LENGTH_LEN]),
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
/// refused once the flags byte is in, naming only those bits; so is
/// `DUMMY` with any other flag, naming the others. The nine encodings left
/// decode, the eight unions of `OPEN`, `LAST` and `REPLY` and `DUMMY`
/// alone, the body read as the flags say. Red edits: widen `Flags::DEFINED`
/// by one bit, and that bit decodes; drop the `beside_dummy` check in
/// `decode`, and the dummy unions decode.
#[test]
fn every_flag_byte_decodes_only_with_defined_bits() {
    let message = MessageHeader {
        command: Command::new(7),
        declared: Declared::new(2),
    };
    let body = opening_body(message, b"ab");
    let mut decoded_encodings = 0;
    for raw in 0..=u8::MAX {
        let id = if raw == Flags::DUMMY.bits() {
            MessageId::DUMMY
        } else {
            MessageId::new(1)
        };
        let mut bytes = raw_header(
            u16::try_from(CELL_HEADER_LEN + body.len()).unwrap(),
            raw,
            id.get(),
        )
        .to_vec();
        bytes.extend_from_slice(&body);
        let unknown = raw & !LAYOUT_FLAG_BITS;
        if unknown != 0 {
            assert_eq!(
                decode(&bytes[..THROUGH_FLAGS]),
                Err(CellRefusal::UnknownFlags { unknown }),
                "flags {raw:#04x}"
            );
            continue;
        }
        let beside = raw & !Flags::DUMMY.bits();
        if raw & Flags::DUMMY.bits() != 0 && beside != 0 {
            assert!(
                matches!(
                    decode(&bytes[..THROUGH_FLAGS]),
                    Err(CellRefusal::DummyWithFlags { others }) if others.bits() == beside
                ),
                "flags {raw:#04x}"
            );
            continue;
        }
        decoded_encodings += 1;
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
    assert_eq!(decoded_encodings, 9);
}

/// An opening cell too short for the message header is refused once the
/// flags byte is in, before its body arrives; one with exactly the
/// header's room decodes. Red edit: drop the early check in `decode`, and
/// these reads come back incomplete instead of refused.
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
                decode(&header[..THROUGH_FLAGS]),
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

/// A short read of an opening cell that declares room for the message
/// header is incomplete. The refusal is the declared length, decided at
/// the flags byte; a cell that declares enough room is not refused until
/// its bytes arrive. Red edit: refuse every `OPEN` cell once the flags
/// byte is in, and this read comes back refused.
#[test]
fn a_short_read_of_an_opening_cell_with_room_is_incomplete() {
    let length = u16::try_from(CELL_HEADER_LEN + MESSAGE_HEADER_LEN).unwrap();
    for flags in [Flags::OPEN, Flags::OPEN | Flags::LAST | Flags::REPLY] {
        let header = raw_header(length, flags.bits(), 11);
        assert_eq!(
            decode(&header[..THROUGH_FLAGS]),
            Ok(Decoded::Incomplete),
            "flags {flags:?}"
        );
    }
}

/// A dummy is `DUMMY` alone with id 0 (Rick, 2026-12-07), and its body,
/// of any length, is never parsed. `DUMMY` with another flag is refused
/// once the flags byte is in, naming the others; a dummy with another id
/// once the id is in, before its body. Red edits: drop the id check in
/// `decode`, and the dummies with an id decode; drop the `DUMMY` test in
/// `cell_body`, and a dummy's body is read as a message's.
#[test]
fn a_dummy_is_dummy_alone_with_id_zero_and_never_parsed() {
    for body in [&b""[..], b"xyz", &[0xff; MESSAGE_HEADER_LEN + 1]] {
        let bytes = cell_bytes(Flags::DUMMY, MessageId::DUMMY, body);
        let (cell, consumed) = decoded(&bytes);
        assert_eq!(consumed, CELL_HEADER_LEN + body.len());
        assert_eq!(cell.header().id(), MessageId::DUMMY);
        assert_eq!(cell.body(), CellBody::Dummy, "body {body:?}");
    }
    let length = u16::try_from(CELL_HEADER_LEN + 3).unwrap();
    for others in [
        Flags::OPEN,
        Flags::LAST,
        Flags::REPLY,
        Flags::OPEN | Flags::LAST | Flags::REPLY,
    ] {
        let header = raw_header(
            length,
            (Flags::DUMMY | others).bits(),
            MessageId::DUMMY.get(),
        );
        assert_eq!(
            decode(&header[..THROUGH_FLAGS]),
            Err(CellRefusal::DummyWithFlags { others }),
            "others {others:?}"
        );
    }
    for id in [1, 2, u32::MAX] {
        let header = raw_header(length, Flags::DUMMY.bits(), id);
        assert_eq!(
            decode(&header),
            Err(CellRefusal::DummyWithId {
                id: MessageId::new(id)
            }),
            "id {id}"
        );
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
    let dummy = cell_bytes(Flags::DUMMY, MessageId::DUMMY, below);
    assert!(decoded(&dummy).0.under_floor());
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
/// cell, an opening cell with no room for its message header, `DUMMY` with
/// another flag, or a dummy with another id. Red edits: drop the `u16`
/// conversion in `CellLength::of_body`, and the oversized body builds;
/// drop either dummy check in `CellHeader::for_body`, and that dummy
/// builds.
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
        assert_eq!(
            CellHeader::for_body(Flags::OPEN | Flags::DUMMY, MessageId::DUMMY, body),
            Err(CellBuildError::DummyWithFlags {
                others: Flags::OPEN
            })
        );
        assert!(CellHeader::for_body(Flags::DUMMY, MessageId::DUMMY, body).is_ok());
    }
    for raw in [1, u32::MAX] {
        let id = MessageId::new(raw);
        assert_eq!(
            CellHeader::for_body(Flags::DUMMY, id, 0),
            Err(CellBuildError::DummyWithId { id })
        );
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
    stream.extend(cell_bytes(Flags::DUMMY, MessageId::DUMMY, &[0xff; 4]));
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

/// The nine encodings a reader accepts: a union of `OPEN`, `LAST` and
/// `REPLY` with any id, or `DUMMY` alone with its id.
fn accepted_flags_and_id() -> impl Strategy<Value = (Flags, MessageId)> {
    let message = (0u8..8, bounded_u32()).prop_map(|(bits, id)| {
        let flags = [Flags::OPEN, Flags::LAST, Flags::REPLY]
            .into_iter()
            .enumerate()
            .filter(|(i, _)| bits & (1 << i) != 0)
            .fold(Flags::NONE, |all, (_, flag)| all | flag);
        (flags, MessageId::new(id))
    });
    prop_oneof![8 => message, 1 => Just((Flags::DUMMY, MessageId::DUMMY))]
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
    /// header and the same body, over every accepted flag encoding, every
    /// id and declared length, and bodies up to the largest cell.
    #[test]
    fn every_cell_decodes_to_what_was_encoded(
        (flags, id) in accepted_flags_and_id(),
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
        let bytes = cell_bytes(flags, id, &body);
        let (cell, consumed) = decoded(&bytes);
        prop_assert_eq!(consumed, bytes.len());
        prop_assert_eq!(cell.header().flags(), flags);
        prop_assert_eq!(cell.header().id(), id);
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
