// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send side's cutting: a message into cells (`WSZ-1`), and a message
//! paced out in fixed-length windows.
//!
//! Nothing here decides when a cell leaves. Until the scheduler is built
//! (`WSZ-8` step 4) a session sends each message whole, in order
//! ([`whole`]). The one message that stays open between sends is the
//! relay's stem notice on a covered link, which leaves one [`Window`] at a
//! time ([`Paced`]).
//!
//! # A window's cutting rule
//!
//! A window is exactly its length in whole cells, whatever it carries, so
//! a window with a piece of a message and a window of filler are the same
//! length. Every cell obeys the floor: a cell that is not its message's
//! last carries at least [`NON_FINAL_BODY_FLOOR`] body bytes, and a dummy
//! has no `LAST`, so the floor is its too. The smallest dummy is therefore
//! [`MIN_DUMMY_LEN`] bytes, and what a window has left beside a message
//! cell is either nothing or at least that.
//!
//! With `room` the payload bytes one message cell filling the window
//! carries, and `left` the payload bytes still to send:
//!
//! 1. `left > room`: one cell that is not the last, filling the window.
//! 2. `left == room`: the last cell, filling the window.
//! 3. `room - left >= MIN_DUMMY_LEN`: the last cell, and one dummy filling
//!    the rest.
//! 4. Otherwise the gap is 1 to `MIN_DUMMY_LEN - 1` bytes, which no dummy
//!    fills. The cut moves back: a cell that is not the last, one smallest
//!    dummy, and `MIN_DUMMY_LEN - gap` bytes held for one more window,
//!    which rule 3 then ends.
//!
//! [`Window::new`] refuses a window too short for rule 4's cell to meet the
//! floor or for the window after it to hold its dummy, and one longer than
//! a cell, which no single cell fills.
//!
//! Rule 4 costs a message one window more than its bytes need, for the
//! `MIN_DUMMY_LEN - 1` lengths just under a whole number of windows. So
//! the most windows a message within a cap takes is counted over those
//! lengths too ([`Window::longest_run`]).

use crate::budget::Cap;
use crate::cell::{
    CellHeader, Flags, MessageId, CELL_HEADER_LEN, MAX_CELL_BODY, MAX_CELL_LEN,
    NON_FINAL_BODY_FLOOR,
};
use crate::message::{Command, Declared, MessageHeader, MESSAGE_HEADER_LEN};

/// The smallest dummy cell, header included: a dummy is never a last cell,
/// so its body meets the floor.
pub const MIN_DUMMY_LEN: usize = CELL_HEADER_LEN + NON_FINAL_BODY_FLOOR;

/// The shortest window the cutting rule holds for. The window after rule
/// 4 holds a cell with at most `MIN_DUMMY_LEN - 1` payload bytes and a
/// dummy beside it; that is the longer of rule 4's two needs.
pub const MIN_WINDOW_LEN: usize = CELL_HEADER_LEN + (MIN_DUMMY_LEN - 1) + MIN_DUMMY_LEN;

// Rule 4's own window: its cell, beside a smallest dummy, meets the floor.
const _: () = assert!(MIN_WINDOW_LEN - MIN_DUMMY_LEN - CELL_HEADER_LEN >= NON_FINAL_BODY_FLOOR);
// And so does an opening cell there, whose body counts its message header.
const _: () = assert!(MIN_WINDOW_LEN - MIN_DUMMY_LEN - CELL_HEADER_LEN >= MESSAGE_HEADER_LEN);
const _: () = assert!(MIN_WINDOW_LEN <= MAX_CELL_LEN);

/// A message that cannot be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CutError {
    /// The payload is longer than a message's four-byte declared length
    /// says (`WSZ-1`).
    #[error("a payload of {len} bytes is longer than a message can declare")]
    OverDeclared {
        /// The payload's length.
        len: usize,
    },
}

/// What a message declares for a payload of `len` bytes.
fn declare(len: usize) -> Result<Declared, CutError> {
    u32::try_from(len)
        .map(Declared::new)
        .map_err(|_| CutError::OverDeclared { len })
}

/// One cell of message `id` onto `out`: an opening cell when `opens` gives
/// its message header.
fn push_cell(
    out: &mut Vec<u8>,
    id: MessageId,
    flags: Flags,
    opens: Option<MessageHeader>,
    payload: &[u8],
) {
    let body = payload.len()
        + if opens.is_some() {
            MESSAGE_HEADER_LEN
        } else {
            0
        };
    let header = CellHeader::for_body(flags, id, body)
        .expect("the cutting rules ask for no cell a reader refuses");
    out.extend_from_slice(&header.encode());
    if let Some(message) = opens {
        out.extend_from_slice(&message.encode());
    }
    out.extend_from_slice(payload);
}

/// Message `id` whole, cut into cells of [`MAX_CELL_LEN`], the last one
/// shorter: the bytes a session queues in one piece, so no other message's
/// cells fall between them.
///
/// `reply` marks an answer, and `id` is then the request's.
///
/// # Errors
///
/// [`CutError::OverDeclared`] for a payload past `u32::MAX` bytes.
pub fn whole(
    id: MessageId,
    reply: bool,
    command: Command,
    payload: &[u8],
) -> Result<Vec<u8>, CutError> {
    let declared = declare(payload.len())?;
    let kind = if reply { Flags::REPLY } else { Flags::NONE };
    let first_room = MAX_CELL_BODY - MESSAGE_HEADER_LEN;
    let cells = 1 + payload
        .len()
        .saturating_sub(first_room)
        .div_ceil(MAX_CELL_BODY);
    let mut out = Vec::with_capacity(payload.len() + MESSAGE_HEADER_LEN + cells * CELL_HEADER_LEN);
    let (first, mut rest) = payload.split_at(payload.len().min(first_room));
    let last = if rest.is_empty() {
        Flags::LAST
    } else {
        Flags::NONE
    };
    push_cell(
        &mut out,
        id,
        Flags::OPEN | kind | last,
        Some(MessageHeader { command, declared }),
        first,
    );
    while !rest.is_empty() {
        let (piece, after) = rest.split_at(rest.len().min(MAX_CELL_BODY));
        let last = if after.is_empty() {
            Flags::LAST
        } else {
            Flags::NONE
        };
        push_cell(&mut out, id, kind | last, None, piece);
        rest = after;
    }
    Ok(out)
}

/// A fixed emission length: every window is exactly this many bytes of
/// whole cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window(usize);

/// What one window holds of a message with `left` payload bytes to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cut {
    /// The payload bytes the window's message cell carries.
    carried: usize,
    /// Whether that cell is the message's last.
    last: bool,
    /// The dummy beside it, whole, or 0 for none.
    dummy: usize,
}

impl Window {
    /// A window of `len` bytes, or `None` for a length the cutting rule
    /// does not hold for: under [`MIN_WINDOW_LEN`], or over
    /// [`MAX_CELL_LEN`].
    #[must_use]
    pub const fn new(len: usize) -> Option<Self> {
        if len < MIN_WINDOW_LEN || len > MAX_CELL_LEN {
            None
        } else {
            Some(Self(len))
        }
    }

    /// The window's length in bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.0
    }

    /// The payload bytes one message cell filling the window carries.
    const fn room(self, opened: bool) -> usize {
        let header = if opened {
            CELL_HEADER_LEN
        } else {
            CELL_HEADER_LEN + MESSAGE_HEADER_LEN
        };
        self.0 - header
    }

    /// The cutting rule (the module's four cases).
    const fn cut(self, left: usize, opened: bool) -> Cut {
        let room = self.room(opened);
        if left > room {
            return Cut {
                carried: room,
                last: false,
                dummy: 0,
            };
        }
        let gap = room - left;
        if gap == 0 || gap >= MIN_DUMMY_LEN {
            Cut {
                carried: left,
                last: true,
                dummy: gap,
            }
        } else {
            Cut {
                carried: left - (MIN_DUMMY_LEN - gap),
                last: false,
                dummy: MIN_DUMMY_LEN,
            }
        }
    }

    /// How many windows a message with a payload of `payload` bytes takes.
    #[must_use]
    pub const fn windows_for(self, payload: usize) -> usize {
        let mut left = payload;
        let mut opened = false;
        let mut windows = 0;
        loop {
            let cut = self.cut(left, opened);
            windows += 1;
            if cut.last {
                return windows;
            }
            left -= cut.carried;
            opened = true;
        }
    }

    /// The most windows any message within `cap` takes. Not the windows of
    /// a message at the cap: one a few bytes shorter can take one more
    /// (rule 4), so every length rule 4 can reach from the cap is counted.
    #[must_use]
    pub const fn longest_run(self, cap: Cap) -> usize {
        let cap = cap.largest().get() as usize;
        let mut most = 0;
        let mut shorter = 0;
        while shorter <= MIN_DUMMY_LEN && shorter <= cap {
            let windows = self.windows_for(cap - shorter);
            if windows > most {
                most = windows;
            }
            shorter += 1;
        }
        most
    }

    /// A window of filler: one dummy cell.
    #[must_use]
    pub fn dummy(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.0);
        push_dummy(&mut out, self.0);
        out
    }
}

/// One dummy cell of `len` bytes, header included, onto `out`.
fn push_dummy(out: &mut Vec<u8>, len: usize) {
    let body = len - CELL_HEADER_LEN;
    let header = CellHeader::for_body(Flags::DUMMY, MessageId::DUMMY, body)
        .expect("the cutting rules ask for no cell a reader refuses");
    out.extend_from_slice(&header.encode());
    out.resize(out.len() + body, 0);
}

/// One window of a [`Paced`] message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Piece {
    /// The window: exactly [`Window::bytes`] bytes of whole cells.
    pub bytes: Vec<u8>,
    /// Whether the window holds the message's last cell.
    pub last: bool,
}

/// A message sent one [`Window`] at a time, open on its session between
/// them.
///
/// Taking a window does not move the message: [`Self::next`] gives the same
/// bytes until [`Self::sent`] says they left. So a send that fails is sent
/// again as it was, and the message resumes where it stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paced {
    id: MessageId,
    header: MessageHeader,
    payload: Vec<u8>,
    /// The payload bytes that have left.
    sent: usize,
    /// Whether the opening cell has left.
    opened: bool,
    done: bool,
}

impl Paced {
    /// Message `id` of `command`, nothing of it sent.
    ///
    /// # Errors
    ///
    /// [`CutError::OverDeclared`] for a payload past `u32::MAX` bytes.
    pub fn new(id: MessageId, command: Command, payload: Vec<u8>) -> Result<Self, CutError> {
        let declared = declare(payload.len())?;
        Ok(Self {
            id,
            header: MessageHeader { command, declared },
            payload,
            sent: 0,
            opened: false,
            done: false,
        })
    }

    /// The message's id.
    #[must_use]
    pub const fn id(&self) -> MessageId {
        self.id
    }

    /// Whether the opening cell has left: the message is open on its
    /// session and must end there.
    #[must_use]
    pub const fn opened(&self) -> bool {
        self.opened
    }

    /// Whether the last cell has left.
    #[must_use]
    pub const fn done(&self) -> bool {
        self.done
    }

    /// How many more windows the message takes.
    #[must_use]
    pub fn windows_left(&self, window: Window) -> usize {
        if self.done {
            return 0;
        }
        let mut left = self.payload.len() - self.sent;
        let mut opened = self.opened;
        let mut windows = 0;
        loop {
            let cut = window.cut(left, opened);
            windows += 1;
            if cut.last {
                return windows;
            }
            left -= cut.carried;
            opened = true;
        }
    }

    /// The message's next window, or `None` once its last cell has left.
    #[must_use]
    pub fn next(&self, window: Window) -> Option<Piece> {
        if self.done {
            return None;
        }
        let left = &self.payload[self.sent..];
        let cut = window.cut(left.len(), self.opened);
        let mut bytes = Vec::with_capacity(window.bytes());
        let open = if self.opened {
            Flags::NONE
        } else {
            Flags::OPEN
        };
        let last = if cut.last { Flags::LAST } else { Flags::NONE };
        push_cell(
            &mut bytes,
            self.id,
            open | last,
            (!self.opened).then_some(self.header),
            &left[..cut.carried],
        );
        if cut.dummy != 0 {
            push_dummy(&mut bytes, cut.dummy);
        }
        debug_assert_eq!(bytes.len(), window.bytes());
        Some(Piece {
            bytes,
            last: cut.last,
        })
    }

    /// The window [`Self::next`] gives for `window` left: the message
    /// moves past it. Nothing moves once the last cell has left.
    pub fn sent(&mut self, window: Window) {
        if self.done {
            return;
        }
        let cut = window.cut(self.payload.len() - self.sent, self.opened);
        self.sent += cut.carried;
        self.opened = true;
        self.done = cut.last;
    }
}

#[cfg(test)]
#[path = "send_tests.rs"]
mod tests;
