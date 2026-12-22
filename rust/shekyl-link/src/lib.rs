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
//! # What is here (slice 1)
//!
//! The cell codec (`docs/design/LINK_LAYER_SLICE_1_BRIEF.md`):
//!
//! - [`cell`]: the cell header ([`CellLength`], [`Flags`], [`MessageId`]),
//!   [`decode`] over a stream's bytes and [`CellHeader::for_body`] for a
//!   sender;
//! - [`message`]: the message header ([`Command`], [`Declared`]);
//! - [`budget`]: [`Cap`] and [`Charge`], the types admission turns a
//!   [`Declared`] into. They are staged for slice 2, the receive side.
//!
//! Every refusal a cell shows on its own is one variant of [`CellRefusal`]
//! (the layout's §5, transition 1). The refusals that need a table or a
//! session's state (an unknown command, a cap, `declared` against the bytes
//! that arrive, K, the share, the deadlines) are slice 2's, in this crate,
//! beside the codec. A short non-final cell is reported
//! ([`Cell::under_floor`]), not refused: the rule that closes on it is
//! slice 2's.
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
//! No session sends or receives a cell yet: it moves onto this crate when the
//! receive side and request ids land (`WSZ-8` step 3). `shekyl-levin` reads
//! [`MAX_ONE_CELL_PAYLOAD`], which sizes the requests that must fit one cell.

pub mod budget;
pub mod cell;
pub mod message;

pub use budget::{Cap, Charge};
pub use cell::{
    decode, Cell, CellBody, CellBuildError, CellHeader, CellLength, CellRefusal, Decoded, Flags,
    MessageId, CELL_HEADER_LEN, MAX_CELL_BODY, MAX_CELL_LEN, MAX_ONE_CELL_PAYLOAD,
    NON_FINAL_BODY_FLOOR,
};
pub use message::{Command, Declared, MessageHeader, MESSAGE_HEADER_LEN};
