// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A scripted peer's side of the link layer: the node's cells put back
//! together into whole messages, and the peer's own messages cut into
//! cells.
//!
//! The far side judges nothing: no cap, no request table, no deadline. It
//! stands in for a peer, and what the harness tests is the node.
//! `shekyl_p2p_session::harness` holds the same reader behind that crate's
//! test-only `harness` feature, which this library does not enable
//! (`check_test_only_features.py`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};

use shekyl_levin::{Command, PortableMap};
use shekyl_link::{decode, CellBody, Decoded, Flags, MessageHeader, MessageId, Outgoing};

/// One whole message the node wrote, as the far side read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    /// Its command.
    pub command: Command,
    /// Its id: the node's own for a notice or a request, and the far
    /// side's request's for a reply.
    pub id: u32,
    /// Whether it answers a request the far side sent.
    pub reply: bool,
    /// Its payload.
    pub payload: Vec<u8>,
}

/// The node wrote something a peer would close for.
#[derive(Debug)]
pub(super) struct NotCells;

/// The node's cells, put back together by id.
#[derive(Default)]
pub(super) struct Reassembly {
    bytes: Vec<u8>,
    open: BTreeMap<(u32, bool), (MessageHeader, Vec<u8>)>,
}

impl Reassembly {
    pub(super) fn feed(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// The next whole message in what was fed, or `None` when what is left
    /// is the start of a cell.
    pub(super) fn next(&mut self) -> Result<Option<Heard>, NotCells> {
        loop {
            let (consumed, done) = match decode(&self.bytes) {
                Ok(Decoded::Incomplete) => return Ok(None),
                Err(_) => return Err(NotCells),
                Ok(Decoded::Cell { cell, rest }) => {
                    let consumed = self.bytes.len() - rest.len();
                    let header = cell.header();
                    let key = (header.id().get(), header.flags().contains(Flags::REPLY));
                    let last = header.flags().contains(Flags::LAST);
                    match cell.body() {
                        CellBody::Dummy => {}
                        CellBody::Opening { message, payload } => {
                            if self.open.insert(key, (message, payload.to_vec())).is_some() {
                                return Err(NotCells);
                            }
                        }
                        CellBody::Continuing { payload } => {
                            self.open
                                .get_mut(&key)
                                .ok_or(NotCells)?
                                .1
                                .extend_from_slice(payload);
                        }
                    }
                    (consumed, last.then_some(key))
                }
            };
            self.bytes.drain(..consumed);
            if let Some(key) = done {
                let (message, mut payload) = self.open.remove(&key).ok_or(NotCells)?;
                // A last cell is padded to the send length: what is past
                // the declared length is not the message's.
                if let Ok(declared) = usize::try_from(message.declared.get()) {
                    payload.truncate(declared);
                }
                let command =
                    Command::from_wire(u32::from(message.command.get())).ok_or(NotCells)?;
                return Ok(Some(Heard {
                    command,
                    id: key.0,
                    reply: key.1,
                    payload,
                }));
            }
        }
    }
}

/// The far sides' message ids: one counter for every channel, which keeps
/// each session's ids distinct and counting up, as a node's are.
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// A message of `command` the far side starts, a notice or a request,
/// whole, from its encoded payload, and the id it went under: the node's
/// reply to a request carries that id.
///
/// # Panics
/// The payload is longer than a message declares.
#[must_use]
pub fn request(command: Command, payload: &[u8]) -> (u32, Vec<u8>) {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let cells = cells(id, false, command.link(), payload);
    (id, cells)
}

/// The cells of one whole message, as a peer's scheduler cuts them.
fn cells(id: u32, reply: bool, command: shekyl_link::Command, payload: &[u8]) -> Vec<u8> {
    Outgoing::new(MessageId::new(id), reply, command, payload.into())
        .expect("a message")
        .cells()
}

/// [`request`] without its id: a notice, or a request whose reply the
/// caller does not match.
///
/// # Panics
/// The payload is longer than a message declares.
#[must_use]
pub fn message(command: Command, payload: &[u8]) -> Vec<u8> {
    request(command, payload).1
}

/// A message the far side starts under any command number, one of the
/// protocol's set or not, whole.
///
/// # Panics
/// The payload is longer than a message declares.
#[must_use]
pub fn message_numbered(command: u16, payload: &[u8]) -> Vec<u8> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    cells(id, false, shekyl_link::Command::new(command), payload)
}

/// The far side's reply of `command` to the node's request `id`, whole,
/// from its encoded payload.
///
/// # Panics
/// The payload is longer than a message declares.
#[must_use]
pub fn reply(id: u32, command: Command, payload: &[u8]) -> Vec<u8> {
    cells(id, true, command.link(), payload)
}

/// A message of `command` the far side starts, carrying `payload`.
///
/// # Panics
/// The payload does not encode.
#[must_use]
pub fn frame(command: Command, payload: &impl PortableMap) -> Vec<u8> {
    message(command, &payload.store().expect("the payload encodes"))
}

/// The far side's reply of `command` to `asked`, the node's request,
/// carrying `payload`.
///
/// # Panics
/// The payload does not encode.
#[must_use]
pub fn answer(asked: &Heard, command: Command, payload: &impl PortableMap) -> Vec<u8> {
    reply(
        asked.id,
        command,
        &payload.store().expect("the payload encodes"),
    )
}
