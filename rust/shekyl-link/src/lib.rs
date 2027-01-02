// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! The link layer: one layer below messages, shared by every connector
//! (`WSZ-0`, `docs/design/WIRE_SIZE_SYSTEM.md`). A message is cut into
//! cells; each cell carries a 7-byte header naming its message, and a
//! message's first cell carries the 6-byte message header once. The layout
//! is `docs/design/LINK_LAYER_LAYOUT.md`.
//!
//! # What is here
//!
//! The cell codec (slice 1, `docs/design/LINK_LAYER_SLICE_1_BRIEF.md`):
//!
//! - [`cell`]: the cell header ([`CellLength`], [`Flags`], [`MessageId`]),
//!   [`decode`] over a stream's bytes and [`CellHeader::for_body`] for a
//!   sender;
//! - [`message`]: the message header ([`Command`], [`Declared`]).
//!
//! The receive side (slice 2):
//!
//! - [`receive`]: [`Receiver`], the layout's §4 and §5: admission, assembly,
//!   delivery and the deadlines, each refusal one [`Close`];
//! - [`table`]: [`CommandTable`], the closed command set, and what is
//!   counted from it: K and the caps in force;
//! - [`budget`]: [`Cap`], [`Share`] and [`Charge`], the types admission
//!   turns a [`Declared`] into;
//! - [`clock`]: the deadlines, on a clock that stops while an owner holds
//!   the session's permit.
//!
//! The send side (slice 4):
//!
//! - [`sender`]: [`Sender`], the scheduler: one cell size, turns, the
//!   carrier's windows, the room and the deadlines;
//! - [`pace`]: the rate a backlog's age gives, in integers.
//!
//! Every refusal a cell shows on its own is one variant of [`CellRefusal`]
//! (the layout's §5, transition 1). A short non-final cell is reported by
//! the codec ([`Cell::under_floor`]) and closed on by the receiver.
//!
//! # Why one crate for the layer
//!
//! The crate is named for the layer, not for the codec. A [`Charge`] is
//! minted only by admission (§7), so admission lives in the crate that
//! defines it, and the codec, the receive side and the send scheduler
//! (`WSZ-7`) are one layer with one owner. It sits below the session
//! (`shekyl-p2p-session`) and above the connector's channel
//! (`shekyl-p2p-transport`), and depends on neither.
//!
//! The session (`shekyl-p2p-session`) reads and sends through this crate:
//! [`Receiver`] admits and assembles, and [`Sender`] says which cell
//! leaves next, and when (`WSZ-7`). `shekyl-levin` holds the one command
//! table, whose caps it derives, and reads [`MAX_ONE_CELL_PAYLOAD`], which
//! sizes the requests that must fit one cell.

pub mod budget;
pub mod cell;
pub mod clock;
pub mod message;
pub mod pace;
pub mod receive;
pub mod sender;
pub mod table;

pub use budget::{Cap, Charge, Share};
pub use cell::{
    decode, Cell, CellBody, CellBuildError, CellHeader, CellLength, CellRefusal, Decoded, Flags,
    Marks, MessageId, SendBody, CELL_HEADER_LEN, MAX_CELL_BODY, MAX_CELL_LEN, MAX_ONE_CELL_PAYLOAD,
    NON_FINAL_BODY_FLOOR,
};
pub use clock::{
    second_cell_deadline, total_deadline, RunningTime, DEADLINE_ALLOWANCE, LINK_FLOOR_RATE,
};
pub use message::{Command, Declared, MessageHeader, MESSAGE_HEADER_LEN};
pub use pace::{
    cell_interval, A_MAX, DOUBLING, SEND_CELL_BODY, SEND_CELL_LEN, SEND_OPENING_ROOM, START_RATE,
};
pub use receive::{Charged, Close, Entitlement, Event, Message, Received, Receiver};
pub use sender::{
    cells_for, windows_for, CellLane, Class, Cut, CutError, Finished, Fresh, Ids, Late, Name,
    Opened, Outgoing, Place, Placed, Poll, QueueKey, Sender, Spent, Took, Window, WindowCut,
    WindowLane, WINDOW_CELLS, WINDOW_LEN,
};
pub use table::{CapRule, CapsInForce, CommandRow, CommandTable, Kind, Request, PLACES_A_NOTICE};
