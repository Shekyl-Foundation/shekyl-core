// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A host's fetch of another onion's descriptor (`SF-D14`;
//! `TOR_SUPERVISOR.md` §4.13).
//!
//! After a failed dial or a stall, the shard fetch client asks this Tor to
//! fetch the holder's descriptor, then redials whatever comes back. The
//! driver sends `HSFETCH <onion>` off the loop and answers the host when
//! that fetch ends. Tor launches at most one fetch for it, to one directory
//! (tor 0.4.9.18 `hs_client.c:499-510`), and says so with one `REQUESTED`
//! naming that directory; the fetch's end is a `RECEIVED` or `FAILED` from
//! the same directory.
//!
//! **Which events are this fetch's.** Tor's own fetches of the same onion
//! (a dial that found no descriptor) write the same events, and one may be
//! under way when the host asks: its `FAILED` can arrive before the
//! `HSFETCH` reply, or after this fetch's `REQUESTED`. Read as this fetch's
//! end, a stale `FAILED` ends the wait early, so the redial uses the old
//! descriptor. Tor sends the `HSFETCH` reply before it launches
//! (`control_cmd.c:1496-1499`), and flushes the `REQUESTED` from its main
//! loop before it reads the next command (`control_events.c:449-492`). So
//! this fetch's `REQUESTED` is one the stream carries after the `HSFETCH`
//! reply and before the reply to a fence, `GETINFO version`, asked once the
//! `HSFETCH` reply is read. The fence is never pipelined with the
//! `HSFETCH`: Tor would answer both before it flushes the event.
//!
//! The control read loop stamps every event and every command reply with
//! the number of events it routed before it
//! ([`ControlReply::events_before`]), so the window is read from the
//! stream's own order, not from the order the arrivals reach this loop (the
//! task that asked posts the replies; the events come by the feed). A
//! `REQUESTED` outside the window is another fetch's, and so is an end
//! before this fetch's `REQUESTED` or from another directory. A fetch Tor
//! itself launched inside the window is indistinguishable from this one,
//! and its end is as good an answer: a fetch of that onion, from this Tor,
//! after the host asked.
//!
//! Tor may launch none. It picks no directory when every one it would ask
//! was asked for this onion in the last 15 minutes, or when it holds no
//! consensus, and then says nothing at all (`hs_client.c:486-490`): a
//! window with no `REQUESTED` is a fetch not launched.
//!
//! The driver keeps no clock for a fetch. The host bounds its own wait; a
//! host that stops waiting closes its end, and the next ask drops it. An
//! event the full event queue dropped (`TSR-F2`) can leave a fetch open
//! until the host gives up or the incarnation ends.
//!
//! [`ControlReply::events_before`]: shekyl_tor_control_client::control::ControlReply::events_before

use shekyl_tor_control_client::control::{
    Command, HsDescAction, HsDescEvent, RelayFingerprint, ServiceId,
};
use tokio::sync::oneshot;

use super::inbox::{Arrival, Poster};
use crate::{ControlAsker, DescriptorFetched};

/// The key the fence asks: side-effect free, and answered by every Tor.
pub(super) const FENCE_KEY: &str = "version";

/// The most `HS_DESC` events one open fetch holds. Its own are one
/// `REQUESTED` and one end; the rest are other fetches of the same onion,
/// and once the window is known those before it are let go. Past this,
/// later events are not held, and the fetch waits on the host's bound.
const HELD_EVENTS: usize = 32;

/// Where an `HSFETCH` and its fence fell in the stream: the events routed
/// before each reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Window {
    /// Before the `HSFETCH` reply.
    pub(super) asked: u64,
    /// Before the fence's reply.
    pub(super) fenced: u64,
}

/// An `HS_DESC` event for an open onion, and where it fell.
#[derive(Clone, Copy)]
struct Heard {
    /// Events routed before it.
    at: u64,
    action: HsDescAction,
    hsdir: Option<RelayFingerprint>,
}

/// The fetches this Tor has open.
#[derive(Default)]
pub(super) struct Fetches {
    open: Vec<Open>,
    /// The number the next fetch is given.
    next: u64,
}

/// One onion's fetch.
struct Open {
    /// Its number, which the fence's answer names.
    id: u64,
    onion: ServiceId,
    /// The incarnation it was asked of.
    generation: u64,
    /// Where it fell in the stream, once the fence is answered.
    window: Option<Window>,
    /// The onion's `HS_DESC` events since the ask, in stream order.
    heard: Vec<Heard>,
    /// Every host waiting on it. A second ask for the same onion while one
    /// is open waits on that one.
    waiting: Vec<oneshot::Sender<DescriptorFetched>>,
}

impl Open {
    fn end(self, fetched: DescriptorFetched) {
        for done in self.waiting {
            // A host that stopped waiting hears nothing.
            let _unheard = done.send(fetched);
        }
    }

    /// How the fetch ended, once its window is known and the events held
    /// say: the end from its `REQUESTED`'s directory after it, or no
    /// `REQUESTED` in the window.
    fn ended(&self) -> Option<DescriptorFetched> {
        let window = self.window?;
        let Some(requested) = self.heard.iter().find(|heard| {
            heard.action == HsDescAction::Requested
                && heard.at >= window.asked
                && heard.at < window.fenced
        }) else {
            return Some(DescriptorFetched::NotLaunched);
        };
        self.heard
            .iter()
            .filter(|heard| heard.at > requested.at && heard.hsdir == requested.hsdir)
            .find_map(|heard| match heard.action {
                HsDescAction::Received => Some(DescriptorFetched::Received),
                HsDescAction::Failed => Some(DescriptorFetched::Failed),
                _ => None,
            })
    }
}

impl Fetches {
    /// A host asks for `onion`'s descriptor on the incarnation `generation`.
    /// The number to send the fetch under, or `None` when a fetch of that
    /// onion is already open and the host now waits on it.
    pub(super) fn ask(
        &mut self,
        onion: ServiceId,
        done: oneshot::Sender<DescriptorFetched>,
        generation: u64,
    ) -> Option<u64> {
        // Hosts that stopped waiting are dropped, and a fetch nobody waits
        // on with them.
        for open in &mut self.open {
            open.waiting.retain(|done| !done.is_closed());
        }
        self.open.retain(|open| !open.waiting.is_empty());
        if let Some(open) = self
            .open
            .iter_mut()
            .find(|open| open.onion == onion && open.generation == generation)
        {
            open.waiting.push(done);
            return None;
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        self.open.push(Open {
            id,
            onion,
            generation,
            window: None,
            heard: Vec::new(),
            waiting: vec![done],
        });
        Some(id)
    }

    /// An `HS_DESC` event, `at` the events routed before it. Held for the
    /// open fetch of its onion, which ends if it now can.
    pub(super) fn heard(&mut self, event: &HsDescEvent, at: u64) {
        let Some(address) = &event.address else {
            return;
        };
        let Some(index) = self.open.iter().position(|open| &open.onion == address) else {
            return;
        };
        let open = &mut self.open[index];
        if open.heard.len() < HELD_EVENTS {
            open.heard.push(Heard {
                at,
                action: event.action,
                hsdir: event.hsdir,
            });
        }
        self.settle(index);
    }

    /// The fence behind fetch `id` was answered, and `window` is where the
    /// `HSFETCH` and the fence fell. `None` is an `HSFETCH` Tor refused, or
    /// a connection that ended before the fence's answer: this fetch's
    /// events will not be read.
    pub(super) fn fenced(&mut self, id: u64, window: Option<Window>) {
        let Some(index) = self.open.iter().position(|open| open.id == id) else {
            return;
        };
        let Some(window) = window else {
            self.open
                .swap_remove(index)
                .end(DescriptorFetched::NotAsked);
            return;
        };
        let open = &mut self.open[index];
        open.window = Some(window);
        open.heard.retain(|heard| heard.at >= window.asked);
        self.settle(index);
    }

    /// End the fetch at `index` if its events say how it ended.
    fn settle(&mut self, index: usize) {
        if let Some(fetched) = self.open[index].ended() {
            self.open.swap_remove(index).end(fetched);
        }
    }

    /// Every fetch asked of an incarnation other than `generation`: its
    /// answer will not come.
    pub(super) fn end_other_than(&mut self, generation: u64) {
        let (ended, kept) = std::mem::take(&mut self.open)
            .into_iter()
            .partition(|open| open.generation != generation);
        self.open = kept;
        for open in ended {
            open.end(DescriptorFetched::NotAsked);
        }
    }

    /// The stop: no fetch is answered after it.
    pub(super) fn end_all(&mut self) {
        for open in std::mem::take(&mut self.open) {
            open.end(DescriptorFetched::NotAsked);
        }
    }

    /// A host asks for `onion`'s descriptor (§4.13): `HSFETCH`, then the
    /// fence once its reply is read, off the loop. With no Tor running the
    /// host hears at once that nothing was asked. A fetch of this onion
    /// already open takes the host onto that one, and nothing is sent.
    pub(super) fn launch(
        &mut self,
        asker: Option<ControlAsker>,
        poster: Poster,
        generation: u64,
        onion: ServiceId,
        done: oneshot::Sender<DescriptorFetched>,
    ) {
        let Some(asker) = asker else {
            let _unheard = done.send(DescriptorFetched::NotAsked);
            return;
        };
        let Some(id) = self.ask(onion.clone(), done, generation) else {
            return;
        };
        tokio::spawn(async move {
            let window = match asker.ask(Command::HsFetch(onion)).await {
                // Asked only now, with the `HSFETCH` reply read: pipelined,
                // Tor would answer it before the fetch's `REQUESTED`. Any
                // reply to the fence marks the window's end.
                Ok(asked) if asked.status() == 250 => asker
                    .ask(Command::GetInfo(vec![FENCE_KEY.to_owned()]))
                    .await
                    .ok()
                    .map(|fenced| Window {
                        asked: asked.events_before(),
                        fenced: fenced.events_before(),
                    }),
                Ok(_) | Err(_) => None,
            };
            poster.post(Arrival::Fenced { id, window });
        });
    }
}
