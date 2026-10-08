// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The local source's stem slot when outbound sessions are mixed.
//!
//! Confirmed by the hidden-stem-slot measurement (`a4987e8e`): one slot
//! drawn uniformly from the hidden-address sessions, the other from the
//! remaining outbound sessions, and the local source mapped onto the
//! hidden slot. Both slots are [`StemMap`] slots, so churn and W3c apply
//! to both. The local pin's allowed set is only the hidden peer, so that
//! peer leaving does not walk the origin onto a clear link.
//!
//! No hidden session, or every session hidden, is the paper's draw: the
//! local source is an ordinary stem. A hidden pool of one cannot rotate
//! the origin's slot. That is reported, and the transaction still leaves
//! on that slot.
//!
//! [`RelayPlan::OwnEdge`] is that hidden slot for a local origin. The
//! plan code stays its own arm so a failed write is not published on a
//! clear link and the pool records `local`. [`RelayPlan::NoOwnEdge`] is
//! the same pin exhausted. It does not refresh and it does not fluff.

use shekyl_relay_privacy::rng::{bounded_uniform, RelayRng};
use shekyl_relay_privacy::stem_map::{ConnectionId, StemMap};

use super::{address_hidden_from_peer, Relay};

impl Relay {
    /// Draw this epoch's stem map.
    ///
    /// Mixed sessions reserve one hidden slot and pin the local source to
    /// it. Anything else is [`StemMap::new`] over the outbound sessions.
    pub(super) fn install_epoch_stems<R: RelayRng + ?Sized>(&mut self, rng: &mut R) {
        let outbound = self.outbound_ids();
        let hidden = self.hidden_outbound_ids();
        if hidden.len() == 1 {
            // Kept. A pool of one has nothing to rotate onto, whether the
            // other slot is clearnet or the pool is the whole outbound set.
            // The transaction still leaves on that slot.
            tracing::error!(
                "hop-0 edge cannot rotate: one outbound connection hides this node's address, so every transaction this node originates uses that connection until another such peer connects"
            );
        }
        if hidden.is_empty() || hidden.len() == outbound.len() {
            self.map = StemMap::new(outbound, self.stems, rng);
            self.hidden_slot = None;
            return;
        }
        let index = usize::try_from(bounded_uniform(rng, (hidden.len() - 1) as u64))
            .expect("the draw is bounded by the hidden pool");
        let hidden_peer = hidden[index];
        let mut rest: Vec<ConnectionId> = outbound
            .into_iter()
            .filter(|id| *id != hidden_peer)
            .collect();
        let take = self.stems.saturating_sub(1).min(rest.len());
        for i in 0..take {
            let remaining = rest.len() - i;
            let pick = i + usize::try_from(bounded_uniform(rng, (remaining - 1) as u64))
                .expect("the draw is bounded by the remaining outbound sessions");
            rest.swap(i, pick);
        }
        let mut slots = Vec::with_capacity(1 + take);
        slots.push(hidden_peer);
        slots.extend(rest.into_iter().take(take));
        let mut map = StemMap::new(slots, self.stems, rng);
        let pinned = map.stem_for_among(None, &[hidden_peer], rng);
        debug_assert_eq!(pinned, Some(hidden_peer));
        self.map = map;
        self.hidden_slot = Some(hidden_peer);
    }

    /// The epoch has not yet reserved a hidden slot, and the sessions are mixed.
    pub(super) fn needs_hidden_slot_draw(&self) -> bool {
        if self.hidden_slot.is_some() {
            return false;
        }
        let hidden = self.hidden_outbound_ids();
        let outbound = self.outbound_ids();
        !hidden.is_empty() && hidden.len() != outbound.len()
    }

    /// Hidden-address outbound sessions, in connection-id order.
    pub(super) fn hidden_outbound_ids(&self) -> Vec<ConnectionId> {
        self.contexts
            .iter()
            .filter(|(_, peer)| {
                Self::stem_candidate(peer) && address_hidden_from_peer(peer.connector)
            })
            .map(|(id, _)| *id)
            .collect()
    }
}
