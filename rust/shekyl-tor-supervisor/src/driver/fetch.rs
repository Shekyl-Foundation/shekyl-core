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
//! that onion's `HS_DESC` events end. Tor launches at most one fetch for
//! it, to one directory (tor 0.4.9.18 `hs_client.c:499-510`), so the end is
//! that fetch's `RECEIVED` or `FAILED`.
//!
//! Tor may launch none. It picks no directory when every one it would ask
//! was asked for this onion in the last 15 minutes, or when it holds no
//! consensus, and then says nothing at all (`hs_client.c:486-490`). The
//! task therefore asks a fence, `GETINFO version`, once the `HSFETCH` reply
//! is read, and posts when the fence is answered. Tor sends the `250`
//! before it launches (`control_cmd.c:1496-1499`) and flushes the
//! `REQUESTED` event from its main loop before it reads the fence
//! (`control_events.c:449-492`); the control actor routes each event into
//! the inbox before it hands on the reply that follows it. So a
//! `REQUESTED` for the onion, if Tor launched a fetch, is folded before the
//! fence's answer, and a fence with none before it is a fetch not
//! launched. The fence is never pipelined with the `HSFETCH`: Tor would
//! answer both before it flushes the event.
//!
//! The driver keeps no clock for a fetch. The host bounds its own wait; a
//! host that stops waiting closes its end, and the next ask drops it. An
//! event the full event queue dropped (`TSR-F2`) can leave a fetch open
//! until the host gives up or the incarnation ends.

use shekyl_tor_control_client::control::{HsDescAction, HsDescEvent, ServiceId};
use tokio::sync::oneshot;

use crate::DescriptorFetched;

/// The key the fence asks: side-effect free, and answered by every Tor.
pub(super) const FENCE_KEY: &str = "version";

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
    /// A `REQUESTED` for the onion was read before the fence's answer.
    launched: bool,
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
            launched: false,
            waiting: vec![done],
        });
        Some(id)
    }

    /// An `HS_DESC` event. A `REQUESTED` for an open onion before its
    /// fence's answer is its fetch launched; a `RECEIVED` or `FAILED` for a
    /// launched one is its end.
    pub(super) fn heard(&mut self, event: &HsDescEvent) {
        let Some(address) = &event.address else {
            return;
        };
        let Some(at) = self.open.iter().position(|open| &open.onion == address) else {
            return;
        };
        let fetched = match event.action {
            HsDescAction::Requested => {
                self.open[at].launched = true;
                return;
            }
            HsDescAction::Received => DescriptorFetched::Received,
            HsDescAction::Failed => DescriptorFetched::Failed,
            _ => return,
        };
        if self.open[at].launched {
            self.open.swap_remove(at).end(fetched);
        }
    }

    /// The fence behind fetch `id` was answered, or `taken` is false: Tor
    /// refused the `HSFETCH`, or the connection ended before the fence's
    /// answer. A fetch with no `REQUESTED` before that is not launched, or
    /// not asked; a launched one waits for its end.
    pub(super) fn fenced(&mut self, id: u64, taken: bool) {
        let Some(at) = self.open.iter().position(|open| open.id == id) else {
            return;
        };
        if self.open[at].launched {
            return;
        }
        let fetched = if taken {
            DescriptorFetched::NotLaunched
        } else {
            DescriptorFetched::NotAsked
        };
        self.open.swap_remove(at).end(fetched);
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
}
