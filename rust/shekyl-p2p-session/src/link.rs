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
    /// Rung when a deadline moved off the task: a handle registered a
    /// request. The task re-arms. A lease that drops rings nothing: the
    /// permit it frees wakes the task, which arms after every read.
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use shekyl_levin::{Command, RequestBundleBodies, TipCaps};
    use shekyl_link::MessageId;
    use shekyl_transport_layer::{CloseCause, CloseKind, Direction, SocketId};

    use super::{Link, Unasked};
    use crate::endpoint::Endpoint;
    use crate::handle::{Control, Request, RequestId, SendRefused, SessionHandle};

    /// The layer as a handle reaches it: what was queued, and what the
    /// session was asked to close with.
    #[derive(Default)]
    struct Recorded {
        sent: Mutex<Vec<Vec<u8>>>,
        closes: Mutex<Vec<CloseCause>>,
    }

    impl Recorded {
        fn sent(&self) -> usize {
            self.sent.lock().expect("sent").len()
        }

        fn closes(&self) -> Vec<CloseKind> {
            let closes = self.closes.lock().expect("closes");
            closes.iter().map(|cause| cause.kind()).collect()
        }
    }

    impl Control for Recorded {
        fn send(&self, _id: SocketId, bytes: Vec<u8>) -> Result<(), SendRefused> {
            self.sent.lock().expect("sent").push(bytes);
            Ok(())
        }

        fn close(&self, _id: SocketId, cause: CloseCause) {
            self.closes.lock().expect("closes").push(cause);
        }

        fn now(&self) -> Duration {
            Duration::from_secs(1)
        }

        fn held(&self, _command: Command, _held: Duration) {}
    }

    fn session() -> (SessionHandle, Arc<Link>, Arc<Recorded>) {
        let link = Arc::new(Link::new(
            TipCaps::of_empty_sections(),
            Duration::from_secs(1),
        ));
        let recorded = Arc::new(Recorded::default());
        let handle = SessionHandle::new(
            SocketId::from_ffi(1).expect("one is an id"),
            Endpoint::Clearnet {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                port: 18_080,
                direction: Direction::Outbound,
            },
            Arc::clone(&recorded) as Arc<dyn Control>,
            Arc::clone(&link),
        );
        (handle, link, recorded)
    }

    /// A 2016, of which a session may have four awaiting replies.
    fn bundle_bodies() -> Request {
        Request::BundleBodies {
            request: RequestBundleBodies {
                hashes: vec![[1; 32]],
            },
            answer_cap: 100_000,
        }
    }

    /// A session that has given out every message id refuses the next
    /// request as [`SendRefused::Closed`] and asks the layer to close it
    /// as this node's own close, [`CloseKind::LocalClose`]. Nothing is
    /// queued for the refused request, the counter stays at its end, and
    /// the request that still waits under id 1 keeps its place: the id is
    /// not given out a second time. The request before the end goes out
    /// under the last id, `u32::MAX`.
    ///
    /// The counter is put one short of its end here; a session reaches it
    /// only by sending four thousand million messages.
    ///
    /// Red edit: in `LinkState::mint`, `wrapping_add(1)` for
    /// `checked_add(1)?`. The request past the end is then sent, under the
    /// dummy's id 0, and the one after it is given id 1 again.
    #[test]
    fn a_session_out_of_message_ids_refuses_the_request_and_closes() {
        let (handle, link, recorded) = session();
        let first = handle.request(&bundle_bodies()).expect("the first id");
        assert_eq!(first, RequestId::of(MessageId::new(1)), "ids start at 1");

        link.lock().last_id = u32::MAX - 1;
        let last = handle.request(&bundle_bodies()).expect("the last id");
        assert_eq!(last, RequestId::of(MessageId::new(u32::MAX)));
        assert_eq!(recorded.sent(), 2);
        assert!(recorded.closes().is_empty(), "the last id closes nothing");

        // No id is left. Twice: the refusal does not move the counter.
        for _ in 0..2 {
            let refused = handle.request(&bundle_bodies());
            assert!(
                matches!(refused, Err(SendRefused::Closed)),
                "a request past the last id was not refused as closed: {refused:?}"
            );
            assert_eq!(
                recorded.sent(),
                2,
                "a request was queued with no id left to give it"
            );
            assert_eq!(link.lock().last_id, u32::MAX, "the counter left its end");
        }
        assert_eq!(
            recorded.closes(),
            [CloseKind::LocalClose, CloseKind::LocalClose],
            "each refusal asks for the session's close, as this node's own"
        );

        // Ids 1 and `u32::MAX` are the two requests in the table, and the
        // refused ones registered nothing under any id.
        let mut link = link.lock();
        assert!(link.receiver.withdraw(MessageId::new(1)));
        assert!(link.receiver.withdraw(MessageId::new(u32::MAX)));
        assert!(!link.receiver.withdraw(MessageId::DUMMY));
        assert_eq!(link.receiver.charged().requested, 0);
    }

    /// The session's own requests, 1001 and 1002, meet the same end:
    /// [`Unasked::IdsSpent`], on which the task closes the session
    /// (`Task::ask`), and nothing is registered.
    ///
    /// Red edit: as above; the 1002 is then registered under id 0.
    #[test]
    fn a_session_out_of_message_ids_does_not_ask_its_own_request() {
        let (_handle, link, _recorded) = session();
        let mut link = link.lock();
        link.last_id = u32::MAX;
        let asked = link.ask(Command::TimedSync, Duration::from_secs(1));
        assert_eq!(asked, Err(Unasked::IdsSpent));
        assert_eq!(link.last_id, u32::MAX);
        assert_eq!(link.receiver.charged().requested, 0);
    }
}
