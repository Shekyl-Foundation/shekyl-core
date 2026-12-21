// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The message header: 6 bytes at the head of a message's first cell's
//! body, sent once per message (`LINK_LAYER_LAYOUT.md` §3).
//!
//! | Field | Bytes | Meaning |
//! | --- | --- | --- |
//! | `command` | 2 | One of the closed command set. |
//! | `declared` | 4 | The payload length after this header, over all the message's cells. |
//!
//! Both fields are little-endian, as every field of the link layer is.

/// The message header's length on the wire.
pub const MESSAGE_HEADER_LEN: usize = COMMAND_LEN + DECLARED_LEN;

const COMMAND_LEN: usize = 2;
const DECLARED_LEN: usize = 4;

/// A message's command, as the wire carries it.
///
/// The codec does not know the command set: whether a command exists, is a
/// request or a reply, and its cap are the command table's (slice 2). This
/// is the 16-bit value, kept apart from every other integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Command(u16);

impl Command {
    /// The command whose wire value is `raw`.
    #[must_use]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// The wire value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// The payload length a message's first cell declares: the bytes after the
/// message header, over all the message's cells (`WSZ-3`).
///
/// Admission charges it before any buffer exists, so it is never a size to
/// allocate by; it becomes a [`crate::Charge`] only through admission,
/// against the command's [`crate::Cap`] and the session's
/// [`crate::Share`] (§7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Declared(u32);

impl Declared {
    /// A declared length of `bytes`.
    #[must_use]
    pub const fn new(bytes: u32) -> Self {
        Self(bytes)
    }

    /// The length in bytes.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The length as a count of bytes in memory. Every target this crate
    /// builds for addresses at least 32 bits.
    pub(crate) const fn bytes(self) -> usize {
        const { assert!(usize::BITS >= u32::BITS) };
        self.0 as usize
    }
}

/// The 6-byte header at the head of a message (§3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageHeader {
    /// What the message is.
    pub command: Command,
    /// How long its payload is.
    pub declared: Declared,
}

impl MessageHeader {
    /// The header's bytes on the wire.
    #[must_use]
    pub fn encode(&self) -> [u8; MESSAGE_HEADER_LEN] {
        let mut out = [0; MESSAGE_HEADER_LEN];
        out[..COMMAND_LEN].copy_from_slice(&self.command.get().to_le_bytes());
        out[COMMAND_LEN..].copy_from_slice(&self.declared.get().to_le_bytes());
        out
    }

    /// The header these bytes encode. Every 6 bytes are a header: what the
    /// command means and whether `declared` is admissible are admission's
    /// questions, not the codec's.
    #[must_use]
    pub fn decode(bytes: &[u8; MESSAGE_HEADER_LEN]) -> Self {
        let [c0, c1, d0, d1, d2, d3] = *bytes;
        Self {
            command: Command::new(u16::from_le_bytes([c0, c1])),
            declared: Declared::new(u32::from_le_bytes([d0, d1, d2, d3])),
        }
    }
}
