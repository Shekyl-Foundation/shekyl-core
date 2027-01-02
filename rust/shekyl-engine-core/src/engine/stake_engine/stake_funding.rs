// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A built funding and the hold on its inputs (`OWNERSHIP_ROUND.md`
//! `OW-R5`, package 3).
//!
//! The funding round of the stake lifecycle's owner
//! ([`owner_funding`](super::owner_funding)) builds the open stake's
//! funding in a task of its own and hands it to the owner as a
//! [`BuiltFunding`]. A funding the owner drops unsent releases its inputs;
//! one dropped in its submit is the send journal's, which offers the same
//! bytes again.

use std::ops::Deref;
use std::sync::Arc;

use crate::engine::pending::PendingTx;
use crate::engine::stake_services::StakeServices;

/// A built funding, released when it is dropped before its send is done: a
/// funding task aborted, or an answer the owner dropped unread, does not
/// keep its inputs. One aborted in its submit is the send journal's, and its
/// release finds nothing to do (`StakeServices::discard`). The send's own
/// outcome releases what it did not send ([`Self::sent`]).
pub(crate) struct BuiltFunding {
    funding: PendingTx,
    services: Arc<dyn StakeServices>,
    /// Released on drop: the send is not done.
    unsent: bool,
}

impl BuiltFunding {
    /// `funding`, released through `services` unless its send is done.
    pub(super) fn new(funding: PendingTx, services: Arc<dyn StakeServices>) -> Self {
        Self {
            funding,
            services,
            unsent: true,
        }
    }

    /// The send is done, and its outcome released what it did not send.
    pub(super) fn sent(mut self) {
        self.unsent = false;
    }
}

impl Deref for BuiltFunding {
    type Target = PendingTx;

    fn deref(&self) -> &PendingTx {
        &self.funding
    }
}

impl Drop for BuiltFunding {
    fn drop(&mut self) {
        if self.unsent {
            self.services.discard(self.funding.id);
        }
    }
}

/// How many inputs a built funding spends: the proof's cost grows with it, so
/// the funding step's time is read against it.
pub(super) fn funding_inputs(tx_bytes: &[u8]) -> usize {
    shekyl_wire::Transaction::from_bytes(tx_bytes).map_or(0, |tx| tx.prefix.inputs.len())
}
