// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A test peer's side of the link layer on a live daemon's socket: the
//! daemon's cells put back together into whole messages, and the peer's
//! own messages cut into cells under ids that count up from 1, as a
//! node's do.
//!
//! The far side judges nothing: no cap, no request table, no deadline. It
//! stands in for a peer, and what the live tests ask is the daemon.
//!
//! What it owes the daemon it pays ([`FarSide::owed`]): a request the
//! daemon makes of every peer is answered, since a peer that leaves one
//! unanswered past the link's deadline is closed, and a closed peer is
//! not the session a test means to hold.

#![allow(dead_code)]

use std::collections::BTreeMap;

use shekyl_levin::{
    Command, CoreSyncData, PortableMap, ResponseTxpoolComplement, TimedSyncResponse,
};
use shekyl_link::{
    decode, CellBody, CellHeader, Declared, Decoded, Flags, MessageHeader, MessageId, Outgoing,
};

/// The cells of one whole message, as a peer's scheduler cuts them.
fn cells(id: u32, reply: bool, command: Command, payload: &[u8]) -> Vec<u8> {
    Outgoing::new(MessageId::new(id), reply, command.link(), payload.into())
        .expect("a message")
        .cells()
}

/// One whole message the daemon wrote, as the far side read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    /// Its command.
    pub command: Command,
    /// Its id: the daemon's own for a notice or a request, and the far
    /// side's request's for a reply.
    pub id: u32,
    /// Whether it answers a request the far side sent.
    pub reply: bool,
    /// Its payload.
    pub payload: Vec<u8>,
}

/// One peer's end of one session.
#[derive(Default)]
pub struct FarSide {
    bytes: Vec<u8>,
    open: BTreeMap<(u32, bool), (MessageHeader, Vec<u8>)>,
    /// The id the far side's last message went under.
    last_id: u32,
}

impl FarSide {
    /// Bytes the daemon wrote.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// The next whole message in what was fed, or `None` when what is left
    /// is the start of a cell.
    ///
    /// # Errors
    ///
    /// What the daemon wrote that a peer would close for.
    pub fn next(&mut self) -> Result<Option<Heard>, String> {
        loop {
            let (consumed, done) = match decode(&self.bytes) {
                Ok(Decoded::Incomplete) => return Ok(None),
                Err(e) => return Err(format!("a cell that does not decode: {e:?}")),
                Ok(Decoded::Cell { cell, rest }) => {
                    let consumed = self.bytes.len() - rest.len();
                    let header = cell.header();
                    let key = (header.id().get(), header.flags().contains(Flags::REPLY));
                    let last = header.flags().contains(Flags::LAST);
                    match cell.body() {
                        CellBody::Dummy => {}
                        CellBody::Opening { message, payload } => {
                            if self.open.insert(key, (message, payload.to_vec())).is_some() {
                                return Err(format!("message {key:?} opened twice"));
                            }
                        }
                        CellBody::Continuing { payload } => {
                            self.open
                                .get_mut(&key)
                                .ok_or_else(|| format!("message {key:?} continued unopened"))?
                                .1
                                .extend_from_slice(payload);
                        }
                    }
                    (consumed, last.then_some(key))
                }
            };
            self.bytes.drain(..consumed);
            if let Some(key) = done {
                let (message, mut payload) = self
                    .open
                    .remove(&key)
                    .ok_or_else(|| format!("message {key:?} ended unopened"))?;
                // A last cell is padded to the send length: what is past
                // the declared length is not the message's.
                if let Ok(declared) = usize::try_from(message.declared.get()) {
                    payload.truncate(declared);
                }
                let number = message.command.get();
                let command = Command::from_wire(u32::from(number))
                    .ok_or_else(|| format!("command {number} is not one of the protocol's"))?;
                return Ok(Some(Heard {
                    command,
                    id: key.0,
                    reply: key.1,
                    payload,
                }));
            }
        }
    }

    /// A message of `command` the far side starts, a notice or a request,
    /// whole, from its encoded payload, and the id it goes under: the
    /// daemon's reply to a request carries that id.
    ///
    /// # Panics
    /// The payload is longer than a message declares.
    pub fn message(&mut self, command: Command, payload: &[u8]) -> (u32, Vec<u8>) {
        self.last_id += 1;
        let cells = cells(self.last_id, false, command, payload);
        (self.last_id, cells)
    }

    /// One whole message of this peer's in one cell with no padding, and
    /// the id it goes under. A receiver takes any cell the header can
    /// describe (`WSZ-1`): a cell of the send length is this node's
    /// policy as a sender, and a peer need not keep it.
    ///
    /// # Panics
    /// The payload does not fit one cell.
    pub fn short_message(&mut self, command: Command, payload: &[u8]) -> (u32, Vec<u8>) {
        self.last_id += 1;
        let message = MessageHeader {
            command: command.link(),
            declared: Declared::new(u32::try_from(payload.len()).expect("one cell")),
        }
        .encode();
        let header = CellHeader::for_body(
            Flags::OPEN | Flags::LAST,
            MessageId::new(self.last_id),
            message.len() + payload.len(),
        )
        .expect("one cell");
        let mut cell = header.encode().to_vec();
        cell.extend_from_slice(&message);
        cell.extend_from_slice(payload);
        (self.last_id, cell)
    }

    /// The reply this peer owes `heard`, whole, when `heard` is a request
    /// the daemon makes of every peer: its 1002, answered with `claim` and
    /// no peers, and its 2010, answered with an empty complement. `None`
    /// for anything else; a chain request is the test's to answer or not.
    ///
    /// # Panics
    /// A reply that does not encode.
    pub fn owed(heard: &Heard, claim: &CoreSyncData) -> Option<Vec<u8>> {
        if heard.reply {
            return None;
        }
        let (command, payload) = match heard.command {
            Command::TimedSync => (
                Command::TimedSync,
                TimedSyncResponse {
                    payload_data: claim.clone(),
                    local_peerlist_new: Vec::new(),
                }
                .store(),
            ),
            Command::GetTxpoolComplement => (
                Command::ResponseTxpoolComplement,
                ResponseTxpoolComplement {
                    txs: Vec::new(),
                    more: false,
                }
                .store(),
            ),
            _ => return None,
        };
        let payload = payload.expect("a reply encodes");
        Some(cells(heard.id, true, command, &payload))
    }
}
