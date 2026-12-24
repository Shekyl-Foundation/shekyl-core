// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The peer's handshake message, as a connector's handshake gap reads it:
//! a walk over the link layer's cells that keeps no body and judges
//! nothing but whether that one message has wholly arrived.

use shekyl_link::{
    CellHeader, Flags, MessageHeader, MessageId, CELL_HEADER_LEN, MESSAGE_HEADER_LEN,
};

use crate::Command;

/// Which handshake message a session waits for: the request on a session
/// the peer opened, the reply on one this node dialed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeKind {
    /// The peer opened the session; its `COMMAND_HANDSHAKE` request ends
    /// the wait.
    Request,
    /// This node dialed; the peer's reply to its `COMMAND_HANDSHAKE`
    /// request ends it.
    Reply,
}

impl HandshakeKind {
    /// Whether a message opened under `flags` with `command` is the
    /// handshake this side waits for.
    fn opens(self, flags: Flags, command: shekyl_link::Command) -> bool {
        command.get() == Command::Handshake.link().get() && self.sent_as(flags)
    }

    /// Whether `flags` are a cell of the direction this side waits for.
    fn sent_as(self, flags: Flags) -> bool {
        flags.contains(Flags::REPLY) == matches!(self, Self::Reply)
    }
}

/// A cell being read past: the body bytes still to come, and whether its
/// last byte is the handshake's.
#[derive(Debug, Clone, Copy)]
struct Body {
    left: usize,
    ends_handshake: bool,
}

/// Whether the peer's whole handshake message has arrived, fed the bytes
/// as they are read. The transport's handshake gap measures the peer's
/// silence up to this point (Rick, 2026-10-14), so it disarms here and not
/// on the strand's verdict, which is this node's own work. The message is
/// whole at the last byte of its `LAST` cell.
///
/// Only the handshake of the expected [`HandshakeKind`] counts. A whole
/// message of any other command is read past: a peer that sends a
/// timed-sync request, or anything else, and never its handshake stays
/// under the gap (Copilot on #1056: one such message had disarmed it, and
/// the session then held an admission slot with no deadline at all). A
/// header a reader refuses ([`CellHeader::decode`]) ends the tracking: the
/// gap stays armed, and the strand closes the connection on the same
/// bytes.
///
/// The walk holds one cell header and one message header, never a body.
#[derive(Debug)]
pub struct HandshakeMessage {
    kind: HandshakeKind,
    /// A cell header, and the message header after it on an opening cell.
    head: [u8; CELL_HEADER_LEN + MESSAGE_HEADER_LEN],
    have: usize,
    /// The cell whose body is being read past.
    body: Option<Body>,
    /// The handshake message that has opened and not ended.
    open: Option<MessageId>,
    complete: bool,
    refused: bool,
}

impl HandshakeMessage {
    /// A tracker of `kind` that has seen no byte.
    #[must_use]
    pub const fn new(kind: HandshakeKind) -> Self {
        Self {
            kind,
            head: [0; CELL_HEADER_LEN + MESSAGE_HEADER_LEN],
            have: 0,
            body: None,
            open: None,
            complete: false,
            refused: false,
        }
    }

    /// Feed the next `bytes` read from the peer. Returns whether the
    /// handshake message has arrived, now or before; once true it stays
    /// true.
    ///
    /// The walk stops at that message's last byte. Bytes after it in the
    /// same slice are not read: the tracker is finished, and a later cell
    /// in the same read is the strand's.
    pub fn feed(&mut self, mut bytes: &[u8]) -> bool {
        while !self.complete && !self.refused {
            if let Some(body) = self.body {
                let taken = body.left.min(bytes.len());
                bytes = &bytes[taken..];
                let left = body.left - taken;
                if left > 0 {
                    self.body = Some(Body { left, ..body });
                    break;
                }
                self.body = None;
                self.complete = body.ends_handshake;
                continue;
            }
            let Some(header) = self.header(&mut bytes) else {
                break;
            };
            let Some(body) = self.start(header, &mut bytes) else {
                break;
            };
            self.body = Some(body);
        }
        self.complete
    }

    /// The next cell's header, once its bytes are in; `None` when `bytes`
    /// ran out first or a reader refuses it.
    fn header(&mut self, bytes: &mut &[u8]) -> Option<CellHeader> {
        if !self.fill(CELL_HEADER_LEN, bytes) {
            return None;
        }
        let (raw, _) = self
            .head
            .split_first_chunk::<CELL_HEADER_LEN>()
            .expect("the buffer holds a cell header and a message header");
        match CellHeader::decode(raw) {
            Ok(header) => Some(header),
            Err(_) => {
                self.refused = true;
                None
            }
        }
    }

    /// What is left of `header`'s cell to read past, once the message
    /// header of an opening cell is in; `None` when `bytes` ran out first.
    fn start(&mut self, header: CellHeader, bytes: &mut &[u8]) -> Option<Body> {
        let flags = header.flags();
        let last = flags.contains(Flags::LAST);
        let (left, ours) = if flags.opens_a_message() {
            if !self.fill(CELL_HEADER_LEN + MESSAGE_HEADER_LEN, bytes) {
                return None;
            }
            let (_, raw) = self
                .head
                .split_last_chunk::<MESSAGE_HEADER_LEN>()
                .expect("the buffer holds a cell header and a message header");
            let ours = self.kind.opens(flags, MessageHeader::decode(raw).command);
            if ours && !last && self.open.is_none() {
                self.open = Some(header.id());
            }
            // `CellHeader::decode` refused an opening cell with no room
            // for its message header.
            (header.length().body_len() - MESSAGE_HEADER_LEN, ours)
        } else {
            let ours = self.open == Some(header.id()) && self.kind.sent_as(flags);
            (header.length().body_len(), ours)
        };
        self.have = 0;
        Some(Body {
            left,
            ends_handshake: ours && last,
        })
    }

    /// Move bytes into the header buffer until it holds `want`. Whether it
    /// does.
    fn fill(&mut self, want: usize, bytes: &mut &[u8]) -> bool {
        let taken = (want - self.have.min(want)).min(bytes.len());
        self.head[self.have..self.have + taken].copy_from_slice(&bytes[..taken]);
        self.have += taken;
        *bytes = &bytes[taken..];
        self.have >= want
    }

    /// Whether the handshake message has arrived.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.complete
    }
}
