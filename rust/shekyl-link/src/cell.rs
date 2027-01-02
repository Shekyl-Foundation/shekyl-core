// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The cell: a 7-byte header and a body (`LINK_LAYER_LAYOUT.md` §2).
//!
//! | Field | Bytes | Meaning |
//! | --- | --- | --- |
//! | `length` | 2 | The whole cell, header included. At least 7. |
//! | `flags` | 1 | A union of `OPEN`, `LAST` and `REPLY`, or `DUMMY` alone. Any other byte is refused. |
//! | `id` | 4 | The message this cell belongs to. |
//!
//! Every field is little-endian. A cell's body is everything after its
//! header; an opening cell's body begins with the message header
//! ([`crate::MessageHeader`]). A dummy cell is `DUMMY` alone with id
//! [`MessageId::DUMMY`], and its body is never parsed.
//!
//! [`decode`] reads one cell from the head of a stream's bytes. It borrows
//! the input and allocates nothing: a cell's `length` sizes no buffer
//! (rule 44), it only says how far the cell runs. Each refusal a cell shows
//! on its own is a [`CellRefusal`], raised as soon as the bytes that show
//! it have arrived, so a peer cannot make this node wait on a cell it will
//! refuse.

use crate::message::{MessageHeader, MESSAGE_HEADER_LEN};

/// The cell header's length on the wire.
pub const CELL_HEADER_LEN: usize = LENGTH_LEN + FLAGS_LEN + ID_LEN;

/// The largest cell, header included: a two-byte `length` says no more
/// (`WSZ-1`). `as` rather than `usize::from`: [`From`] is not const-stable.
pub const MAX_CELL_LEN: usize = u16::MAX as usize;

/// The largest body a cell can carry.
pub const MAX_CELL_BODY: usize = MAX_CELL_LEN - CELL_HEADER_LEN;

/// The largest payload a message in one cell can carry: an opening cell's
/// body less the message header. A command whose cap is at most this is a
/// one-cell command (`WSZ-6`).
pub const MAX_ONE_CELL_PAYLOAD: usize = MAX_CELL_BODY - MESSAGE_HEADER_LEN;

/// F: the fewest body bytes a cell without `LAST` carries (`WSZ-7`, the
/// layout's transition 1). The body is everything after the cell header, an
/// opening cell's message header included.
///
/// **PROVISIONAL.** No measurement sets it yet. The floor exists so a peer
/// cannot drip a message in cells too small to be worth their header and
/// their record; its value is the cost of many small cells at the sizes the
/// texture run suggests, measured by the CPU and platform tests on the built
/// layer (`WSZ-8` step 5, the floor device among the platforms). The value
/// here is a placeholder at the size of a typical small burst
/// (`docs/benchmarks/cbs_e1_link_texture_20261120.md`: a link's bursts are
/// 187 to 488 bytes in the middle). `docs/RELEASE_CHECKLIST.md` holds the
/// line that clears it.
///
/// The codec only reports a short cell ([`Cell::under_floor`]); the rule
/// that closes the session on one is the receive side's (slice 2).
pub const NON_FINAL_BODY_FLOOR: usize = 512;

const LENGTH_LEN: usize = 2;
const FLAGS_LEN: usize = 1;
const ID_LEN: usize = 4;

// A cell header fits a cell, an opening cell's message header fits its body,
// and F leaves room in the largest body: an honest sender can always cut a
// message into cells that meet the floor.
const _: () = assert!(CELL_HEADER_LEN == 7);
const _: () = assert!(MESSAGE_HEADER_LEN <= MAX_CELL_BODY);
const _: () = assert!(MAX_ONE_CELL_PAYLOAD == 65_522);
const _: () = assert!(MESSAGE_HEADER_LEN <= NON_FINAL_BODY_FLOOR);
const _: () = assert!(NON_FINAL_BODY_FLOOR <= MAX_CELL_BODY);

/// A cell's `length`: the whole cell, header included. At least
/// [`CELL_HEADER_LEN`], at most [`MAX_CELL_LEN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CellLength(u16);

impl CellLength {
    /// The length a cell with a body of `body` bytes has.
    ///
    /// # Errors
    ///
    /// [`CellBuildError::BodyOverCell`] when the cell would exceed
    /// [`MAX_CELL_LEN`].
    pub fn of_body(body: usize) -> Result<Self, CellBuildError> {
        body.checked_add(CELL_HEADER_LEN)
            .and_then(|whole| u16::try_from(whole).ok())
            .map(Self)
            .ok_or(CellBuildError::BodyOverCell { body })
    }

    /// The whole cell's length in bytes.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The body's length: the cell less its header.
    #[must_use]
    pub const fn body_len(self) -> usize {
        // The constructors hold `self.0 >= CELL_HEADER_LEN`. `as` rather
        // than `usize::from`: [`From`] is not const-stable.
        self.0 as usize - CELL_HEADER_LEN
    }

    fn from_wire(raw: u16) -> Result<Self, CellRefusal> {
        if usize::from(raw) < CELL_HEADER_LEN {
            return Err(CellRefusal::LengthUnderHeader { length: raw });
        }
        Ok(Self(raw))
    }
}

/// A body length every cell a sender cuts may have, whatever the cell
/// carries: a cell that long is one a reader takes, and its body holds a
/// message header, so it can open a message. A sender builds it once, in a
/// constant, and its cells' headers are then built without a refusal
/// ([`CellHeader::of_message`], [`CellHeader::dummy`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendBody(CellLength);

impl SendBody {
    /// The length, when a cell with a body of `body` bytes is within
    /// [`MAX_CELL_LEN`] and can hold a message header; `None` otherwise.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // Guarded by the comparison.
    pub const fn new(body: usize) -> Option<Self> {
        if body < MESSAGE_HEADER_LEN || body > MAX_CELL_BODY {
            return None;
        }
        // `body + CELL_HEADER_LEN <= MAX_CELL_LEN`, which is `u16::MAX`.
        // `as` rather than `try_from`: [`TryFrom`] is not const-stable.
        Some(Self(CellLength((body + CELL_HEADER_LEN) as u16)))
    }
}

/// What a message's cell says of its place in the message. A dummy has no
/// marks: it is [`CellHeader::dummy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Marks {
    /// The message's first cell.
    pub open: bool,
    /// The message's final cell.
    pub last: bool,
    /// The message is a reply.
    pub reply: bool,
}

/// A cell's flags: a union of [`Flags::OPEN`], [`Flags::LAST`] and
/// [`Flags::REPLY`], or [`Flags::DUMMY`] alone. [`decode`] refuses any other
/// byte and [`CellHeader::for_body`] any other union.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flags(u8);

impl Flags {
    /// No flag: a cell in the middle of a message.
    pub const NONE: Self = Self(0);
    /// The message's first cell. Its body begins with the message header.
    pub const OPEN: Self = Self(1 << 0);
    /// The message's final cell. A message in one cell has `OPEN` and
    /// `LAST`.
    pub const LAST: Self = Self(1 << 1);
    /// `id` names a request the receiver sent, from the receiver's counter.
    /// Without it, `id` is from the sender's counter.
    pub const REPLY: Self = Self(1 << 2);
    /// A dummy cell: `DUMMY` alone, with id [`MessageId::DUMMY`]. Its body
    /// is discarded and never parsed. Any other encoding that carries
    /// `DUMMY` is refused, so one meaning has one encoding and no ignored
    /// field carries what a peer likes (Rick, 2026-12-07). The format allows
    /// a dummy; whether one is ever sent is `CBS-E3`.
    pub const DUMMY: Self = Self(1 << 3);

    const DEFINED: u8 = Self::OPEN.0 | Self::LAST.0 | Self::REPLY.0 | Self::DUMMY.0;

    /// Both sets of flags.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every flag of `other` is set here.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The wire byte.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether the body begins with a message header: `OPEN` on a cell that
    /// is not `DUMMY`.
    #[must_use]
    pub const fn opens_a_message(self) -> bool {
        self.contains(Self::OPEN) && !self.contains(Self::DUMMY)
    }

    /// The flags set beside `DUMMY`, when a dummy has any. A dummy is
    /// `DUMMY` alone.
    const fn beside_dummy(self) -> Option<Self> {
        let others = self.0 & !Self::DUMMY.0;
        if self.contains(Self::DUMMY) && others != 0 {
            Some(Self(others))
        } else {
            None
        }
    }

    fn from_wire(raw: u8) -> Result<Self, CellRefusal> {
        let unknown = raw & !Self::DEFINED;
        if unknown != 0 {
            return Err(CellRefusal::UnknownFlags { unknown });
        }
        Ok(Self(raw))
    }
}

impl core::ops::BitOr for Flags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

/// The message a cell belongs to: a request id when the cell is a `REPLY`,
/// otherwise an id from the sender's counter (`WSZ-2`; 4 bytes, the §6
/// walk, item 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId(u32);

impl MessageId {
    /// The id a dummy cell carries, and the only one it may (Rick,
    /// 2026-12-07).
    pub const DUMMY: Self = Self(0);

    /// The id whose wire value is `raw`.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// The wire value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A cell's 7-byte header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellHeader {
    length: CellLength,
    flags: Flags,
    id: MessageId,
}

impl CellHeader {
    /// The header of a cell of message `id` whose body is `body` bytes long,
    /// for a sender. An opening cell's body counts its message header.
    ///
    /// # Errors
    ///
    /// [`CellBuildError::BodyOverCell`] past [`MAX_CELL_BODY`];
    /// [`CellBuildError::DummyWithFlags`] for `DUMMY` with another flag;
    /// [`CellBuildError::OpenWithoutMessageHeader`] for an opening cell
    /// whose body cannot hold the message header;
    /// [`CellBuildError::DummyWithId`] for a dummy whose id is not
    /// [`MessageId::DUMMY`]. Each is a cell a reader would refuse, checked
    /// in the order [`decode`] checks it.
    pub fn for_body(flags: Flags, id: MessageId, body: usize) -> Result<Self, CellBuildError> {
        let length = CellLength::of_body(body)?;
        if let Some(others) = flags.beside_dummy() {
            return Err(CellBuildError::DummyWithFlags { others });
        }
        if flags.opens_a_message() && body < MESSAGE_HEADER_LEN {
            return Err(CellBuildError::OpenWithoutMessageHeader { body });
        }
        if flags.contains(Flags::DUMMY) && id != MessageId::DUMMY {
            return Err(CellBuildError::DummyWithId { id });
        }
        Ok(Self { length, flags, id })
    }

    /// The header of a cell of message `id` with a body of `body` bytes,
    /// for a sender that has shown the length to be one every cell of a
    /// message may have ([`SendBody`]). Nothing here is refused: the marks
    /// name no dummy, and the body holds a message header.
    #[must_use]
    pub const fn of_message(marks: Marks, id: MessageId, body: SendBody) -> Self {
        let mut flags = Flags::NONE;
        if marks.open {
            flags = flags.union(Flags::OPEN);
        }
        if marks.last {
            flags = flags.union(Flags::LAST);
        }
        if marks.reply {
            flags = flags.union(Flags::REPLY);
        }
        Self {
            length: body.0,
            flags,
            id,
        }
    }

    /// The header of a dummy cell with a body of `body` bytes: `DUMMY`
    /// alone, under the dummy's id.
    #[must_use]
    pub const fn dummy(body: SendBody) -> Self {
        Self {
            length: body.0,
            flags: Flags::DUMMY,
            id: MessageId::DUMMY,
        }
    }

    /// The whole cell's length.
    #[must_use]
    pub const fn length(&self) -> CellLength {
        self.length
    }

    /// The cell's flags.
    #[must_use]
    pub const fn flags(&self) -> Flags {
        self.flags
    }

    /// The message the cell belongs to.
    #[must_use]
    pub const fn id(&self) -> MessageId {
        self.id
    }

    /// Read a header from its bytes on the wire, for a reader that walks a
    /// stream cell by cell and keeps no body ([`decode`] reads a whole
    /// cell).
    ///
    /// # Errors
    ///
    /// The [`CellRefusal`] [`decode`] gives a cell with this header.
    pub fn decode(bytes: &[u8; CELL_HEADER_LEN]) -> Result<Self, CellRefusal> {
        let (header, _) = header(bytes)?.expect("a header's bytes are a whole header");
        Ok(header)
    }

    /// The header's bytes on the wire.
    #[must_use]
    pub fn encode(&self) -> [u8; CELL_HEADER_LEN] {
        let mut out = [0; CELL_HEADER_LEN];
        let (length, rest) = out.split_at_mut(LENGTH_LEN);
        let (flags, id) = rest.split_at_mut(FLAGS_LEN);
        length.copy_from_slice(&self.length.get().to_le_bytes());
        flags.copy_from_slice(&[self.flags.bits()]);
        id.copy_from_slice(&self.id.get().to_le_bytes());
        out
    }
}

/// What a cell's body holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellBody<'a> {
    /// A dummy cell: `DUMMY` alone, id [`MessageId::DUMMY`]. Its body is
    /// discarded unparsed (the layout's transition 2).
    Dummy,
    /// A message's first cell: its header, then the start of its payload.
    Opening {
        /// The message header.
        message: MessageHeader,
        /// The payload bytes this cell carries.
        payload: &'a [u8],
    },
    /// A later cell of a message: payload only.
    Continuing {
        /// The payload bytes this cell carries.
        payload: &'a [u8],
    },
}

/// One decoded cell, borrowing its body from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell<'a> {
    header: CellHeader,
    body: CellBody<'a>,
}

impl<'a> Cell<'a> {
    /// The cell's header.
    #[must_use]
    pub const fn header(&self) -> CellHeader {
        self.header
    }

    /// The cell's body.
    #[must_use]
    pub const fn body(&self) -> CellBody<'a> {
        self.body
    }

    /// Whether the cell is under F: it lacks `LAST` and its body is shorter
    /// than [`NON_FINAL_BODY_FLOOR`]. Reported, never refused here; the
    /// receive side closes on it (the layout's transition 1).
    #[must_use]
    pub const fn under_floor(&self) -> bool {
        !self.header.flags.contains(Flags::LAST)
            && self.header.length.body_len() < NON_FINAL_BODY_FLOOR
    }
}

/// What [`decode`] found at the head of its input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoded<'a> {
    /// A whole cell, and the input that follows it.
    Cell {
        /// The cell.
        cell: Cell<'a>,
        /// The input after the cell's `length` bytes: where the next cell
        /// starts.
        rest: &'a [u8],
    },
    /// The input ends before the cell does. Nothing is refused yet; read
    /// more and decode again from the same place.
    Incomplete,
}

/// A refusal a cell shows on its own (the layout's §5, transition 1). Each is a
/// reason to close the session; one cause, one variant (Rick, 2026-11-18).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CellRefusal {
    /// `length` is under the cell header it counts.
    #[error("a cell's length of {length} bytes is under its own {CELL_HEADER_LEN}-byte header")]
    LengthUnderHeader {
        /// The length the cell gave.
        length: u16,
    },
    /// A flag bit the layout does not define is set.
    #[error("a cell sets flag bits {unknown:#04x}, which the layout does not define")]
    UnknownFlags {
        /// The undefined bits, and only those.
        unknown: u8,
    },
    /// A `DUMMY` cell sets another flag beside it: a dummy is `DUMMY` alone.
    #[error("a dummy cell sets flag bits {:#04x} beside DUMMY, which stands alone", others.bits())]
    DummyWithFlags {
        /// The flags beside `DUMMY`, and only those.
        others: Flags,
    },
    /// An opening cell's body is too short to hold the message header.
    #[error(
        "an opening cell of {length} bytes has no room for the {MESSAGE_HEADER_LEN}-byte message header"
    )]
    OpenWithoutMessageHeader {
        /// The cell's whole length.
        length: u16,
    },
    /// A dummy cell names a message: its id is not [`MessageId::DUMMY`].
    #[error("a dummy cell gives id {}, where a dummy's id is {}", id.get(), MessageId::DUMMY.get())]
    DummyWithId {
        /// The id the cell gave.
        id: MessageId,
    },
}

/// A cell a sender asked for that a reader would refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CellBuildError {
    /// The body does not fit one cell: the cell would exceed
    /// [`MAX_CELL_LEN`] (`WSZ-1`).
    #[error("a body of {body} bytes does not fit one cell (at most {MAX_CELL_BODY})")]
    BodyOverCell {
        /// The body's length.
        body: usize,
    },
    /// `DUMMY` with another flag beside it: a dummy is `DUMMY` alone.
    #[error("flag bits {:#04x} beside DUMMY, which stands alone", others.bits())]
    DummyWithFlags {
        /// The flags beside `DUMMY`.
        others: Flags,
    },
    /// An opening cell's body cannot hold the message header.
    #[error("an opening cell's body of {body} bytes cannot hold the {MESSAGE_HEADER_LEN}-byte message header")]
    OpenWithoutMessageHeader {
        /// The body's length.
        body: usize,
    },
    /// A dummy with an id other than [`MessageId::DUMMY`].
    #[error("a dummy with id {}, where a dummy's id is {}", id.get(), MessageId::DUMMY.get())]
    DummyWithId {
        /// The id asked for.
        id: MessageId,
    },
}

/// What an opening cell's body holds, once [`decode`] has refused a body
/// shorter than the message header.
///
/// `DUMMY` is decided first; [`decode`] has refused a dummy with any other
/// flag, so a dummy is never read as opening a message. The prefix split is an invariant of the
/// check at the flags byte, so a shortfall panics instead of posing as a
/// second peer refusal.
fn cell_body<'a>(flags: Flags, body: &'a [u8]) -> CellBody<'a> {
    if flags.contains(Flags::DUMMY) {
        CellBody::Dummy
    } else if flags.opens_a_message() {
        let (message, payload) = body.split_first_chunk::<MESSAGE_HEADER_LEN>().expect(
            "an opening cell's body holds the message header: decode refused a shorter one at the flags byte",
        );
        CellBody::Opening {
            message: MessageHeader::decode(message),
            payload,
        }
    } else {
        CellBody::Continuing { payload: body }
    }
}

/// Read one cell's header from the head of `input`, and what follows it.
/// `None` when the input ends before the header does and nothing in it is
/// refused yet.
///
/// The header is walked in the order [`CellHeader::encode`] writes it:
/// `length`, then `flags`, then `id`, each span `LENGTH_LEN`, `FLAGS_LEN`
/// and `ID_LEN`. Checks run as soon as their bytes are in: `length` once
/// its field is in; the flags, a dummy's flags and an opening cell's room
/// for its message header once the flags byte is in; a dummy's id once the
/// id is in.
fn header(input: &[u8]) -> Result<Option<(CellHeader, &[u8])>, CellRefusal> {
    let Some((length_bytes, after_length)) = input.split_first_chunk::<LENGTH_LEN>() else {
        return Ok(None);
    };
    let length = CellLength::from_wire(u16::from_le_bytes(*length_bytes))?;
    let Some((&[raw_flags], after_flags)) = after_length.split_first_chunk::<FLAGS_LEN>() else {
        return Ok(None);
    };
    let flags = Flags::from_wire(raw_flags)?;
    if let Some(others) = flags.beside_dummy() {
        return Err(CellRefusal::DummyWithFlags { others });
    }
    if flags.opens_a_message() && length.body_len() < MESSAGE_HEADER_LEN {
        return Err(CellRefusal::OpenWithoutMessageHeader {
            length: length.get(),
        });
    }
    let Some((id_bytes, after_header)) = after_flags.split_first_chunk::<ID_LEN>() else {
        return Ok(None);
    };
    let id = MessageId::new(u32::from_le_bytes(*id_bytes));
    if flags.contains(Flags::DUMMY) && id != MessageId::DUMMY {
        return Err(CellRefusal::DummyWithId { id });
    }
    Ok(Some((CellHeader { length, flags, id }, after_header)))
}

/// Read one cell from the head of `input`: its header ([`header`]'s walk
/// and checks), then the body, the next `body_len` bytes.
///
/// # Errors
///
/// A [`CellRefusal`] for each refusal a cell shows on its own.
pub fn decode(input: &[u8]) -> Result<Decoded<'_>, CellRefusal> {
    let Some((header, after_header)) = header(input)? else {
        return Ok(Decoded::Incomplete);
    };
    let Some((wire_body, rest)) = after_header.split_at_checked(header.length.body_len()) else {
        return Ok(Decoded::Incomplete);
    };
    Ok(Decoded::Cell {
        cell: Cell {
            header,
            body: cell_body(header.flags, wire_body),
        },
        rest,
    })
}

#[cfg(test)]
#[path = "cell_tests.rs"]
mod tests;
