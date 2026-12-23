// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One session's link state: the receive side, and the ids this node
//! gives the messages it sends (`LINK_LAYER_LAYOUT.md` §5 and §6).
//!
//! The session's task reads through it and every [`crate::SessionHandle`]
//! sends through it, under one lock. A request is registered, queued and,
//! when the queue refuses it, withdrawn without that lock being let go, so
//! a reply can never arrive before its entitlement exists and a request
//! that was never written holds no place.
//!
//! Reading is synchronous: bytes in, and a whole message or a close out.
//! The task's waiting is around it, never inside it.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use shekyl_levin::{Command, PayloadCap, TipCaps, TipCommand, LEVIN_SIGNATURE};
use shekyl_link::{
    Cap, Charge, Close, Entitlement, Event, Message, MessageId, Received, Receiver, RequestRefused,
};
use shekyl_timing_engine::Tick;
use tokio::sync::Notify;

/// The engine's tick as the link layer's time: both count nanoseconds.
pub(crate) const fn at(tick: Tick) -> Duration {
    Duration::from_nanos(tick.get())
}

/// The link layer's time as the engine's tick, saturating.
pub(crate) fn tick(at: Duration) -> Tick {
    Tick::new(u64::try_from(at.as_nanos()).unwrap_or(u64::MAX))
}

/// One session's link, shared by its task and its handles.
pub(crate) struct Link {
    state: Mutex<LinkState>,
    /// Rung when a deadline may have moved off the task: a request was
    /// registered, or an owner let a lease go. The task re-arms.
    pub(crate) rearm: Notify,
}

impl Link {
    /// A session that opens at `now` under the tip caps `caps`, before its
    /// handshake.
    pub(crate) fn new(caps: TipCaps, now: Duration) -> Self {
        Self {
            state: Mutex::new(LinkState {
                receiver: Receiver::new(caps.on_link(), now),
                caps,
                last_id: 0,
                paced: BTreeSet::new(),
            }),
            rearm: Notify::new(),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, LinkState> {
        self.state.lock().expect("a session's link state")
    }
}

/// What [`Link`] guards.
pub(crate) struct LinkState {
    pub(crate) receiver: Receiver,
    /// The tip caps the receiver admits under.
    caps: TipCaps,
    /// The last id this node gave a message on this session. Ids count up
    /// from 1 and are never reused (layout §6 item 2); 0 is the dummy's.
    last_id: u32,
    /// The commands of which this node has a message open across windows
    /// ([`crate::Pacing`]). The peer admits one unfinished message a
    /// command, so a second is refused here before it is sent.
    paced: BTreeSet<Command>,
}

impl LinkState {
    /// The next id, or `None` when the session has used every one. The
    /// caller closes the session: an id is never reused.
    pub(crate) fn mint(&mut self) -> Option<MessageId> {
        let next = self.last_id.checked_add(1)?;
        self.last_id = next;
        Some(MessageId::new(next))
    }

    /// Register one of the session layer's own requests, 1001 or 1002,
    /// sent at `now`, and return the id it goes out under. Its reply is
    /// held to the command's own cap. The caller queues the bytes, and
    /// withdraws the id when the queue refuses them.
    ///
    /// # Errors
    ///
    /// [`Unasked`]: nothing was registered.
    pub(crate) fn ask(&mut self, command: Command, now: Duration) -> Result<MessageId, Unasked> {
        let entitled = self
            .cap_in_force(command)
            .expect("the session layer's two commands have fixed caps");
        let id = self.mint().ok_or(Unasked::IdsSpent)?;
        let entitlement = Entitlement {
            request: command.link(),
            entitled,
        };
        self.receiver
            .request_sent(id, entitlement, now)
            .map_err(Unasked::Refused)?;
        Ok(id)
    }

    /// Admit under `caps` from here on.
    pub(crate) fn set_caps(&mut self, caps: TipCaps) {
        if self.caps != caps {
            self.caps = caps;
            self.receiver.set_caps(caps.on_link());
        }
    }

    /// The largest message of `command` the caps in force admit, for a
    /// command whose cap no request fixes.
    pub(crate) fn cap_in_force(&self, command: Command) -> Option<Cap> {
        match command.payload_cap() {
            PayloadCap::Fixed(bytes) => Some(Cap::of_bytes(bytes)),
            PayloadCap::Tip(TipCommand::CompactBlock) => {
                Some(Cap::of_bytes(self.caps.compact_block))
            }
            PayloadCap::Tip(TipCommand::Bundle) => Some(Cap::of_bytes(self.caps.new_bundle)),
            PayloadCap::Answer(_) => None,
        }
    }

    /// Whether this node has a message of `command` open across windows.
    pub(crate) fn is_paced(&self, command: Command) -> bool {
        self.paced.contains(&command)
    }

    /// A message of `command` opens across windows. `false` when one is
    /// open already.
    pub(crate) fn pace(&mut self, command: Command) -> bool {
        self.paced.insert(command)
    }

    /// The paced message of `command` is finished, or will not be.
    pub(crate) fn paced_done(&mut self, command: Command) {
        self.paced.remove(&command);
    }
}

/// Why a session request was not registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unasked {
    /// The session has used every id. The caller closes it.
    IdsSpent,
    /// The receive side took no entitlement.
    Refused(RequestRefused),
}

/// The bytes a session has been given and has not parsed, and where the
/// next cell starts in them.
#[derive(Debug, Default)]
pub(crate) struct Unread {
    bytes: Vec<u8>,
    at: usize,
    /// Whether a cell has been read from the session yet.
    heard: bool,
}

impl Unread {
    /// Bytes the transport delivered, after what is still unparsed.
    pub(crate) fn push(&mut self, mut frame: Vec<u8>) {
        if self.at == self.bytes.len() {
            self.bytes = std::mem::take(&mut frame);
            self.at = 0;
        } else {
            self.bytes.drain(..self.at);
            self.at = 0;
            self.bytes.append(&mut frame);
        }
    }

    pub(crate) fn rest(&self) -> &[u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }
}

/// What reading found.
#[derive(Debug)]
pub(crate) enum Read {
    /// A whole message, with the charge its bytes are held under.
    Message(Message, Charge),
    /// The bytes given so far end inside a cell, or are used up.
    More,
}

/// Why reading closes the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The session's first bytes are not a cell: the frame signature of
    /// the framing before the cell layer, or bytes the cell codec refuses
    /// before any cell was read. The peer is on another wire, and is not
    /// judged for it.
    NotThisWire,
    /// The link layer's close.
    Link(Close),
}

/// Whether `bytes`, a session's first, open with the frame signature of
/// the framing before the cell layer. Such a frame's first seven bytes
/// read as the header of an 8,449-byte opening cell, so without this the
/// session would wait for a cell that never completes and close on a
/// timer, with a cause that names the wrong thing.
fn is_old_framing(bytes: &[u8]) -> bool {
    bytes.starts_with(&LEVIN_SIGNATURE.to_le_bytes())
}

/// Read cells from `unread` until a message is whole or the bytes run out.
/// A dummy, an opening cell and a continuing cell each change nothing the
/// caller acts on.
///
/// # Errors
///
/// [`Refused`]: the session closes.
pub(crate) fn read(
    state: &mut LinkState,
    now: Duration,
    unread: &mut Unread,
) -> Result<Read, Refused> {
    loop {
        if !unread.heard && is_old_framing(unread.rest()) {
            return Err(Refused::NotThisWire);
        }
        let received = state
            .receiver
            .receive(now, unread.rest())
            .map_err(|close| match close {
                Close::Cell(_) if !unread.heard => Refused::NotThisWire,
                close => Refused::Link(close),
            })?;
        match received {
            Received::Incomplete => return Ok(Read::More),
            Received::Cell { event, consumed } => {
                unread.heard = true;
                unread.at = unread.at.saturating_add(consumed).min(unread.bytes.len());
                if let Event::Delivered(message, charge) = event {
                    return Ok(Read::Message(message, charge));
                }
            }
        }
    }
}
