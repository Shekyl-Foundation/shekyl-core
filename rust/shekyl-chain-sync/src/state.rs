// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The derived sync state (CS-Q2 step 8). None of these is latched.
//! The alarm is the store's latch, read beside the state, and it never
//! replaces one of these.

use shekyl_difficulty::CumulativeDifficulty;
use shekyl_types::{BlockHeight, ChainCount, SyncPosition};

/// What sync publishes. Derived on every change from verified work, the
/// sessions, the operator's [`Declaration`], the opening and the fill. A
/// claim's value never appears here: a claim can only hold the opening
/// `NoView`, until the first session's header deadline. Past it, only the
/// headers delivered by then hold it, until they are proven. Headers not
/// yet proven hold the node `Behind` only above proven ones that end at the
/// local tip: the rest of a run the node is syncing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncState {
    /// No verified view of the network: an open network with no session,
    /// or sessions whose opening has not resolved.
    NoView,
    /// `work(L)` is less than the best verified work, or equals it while
    /// the run that proved `L` still has headers being proved: a long sync
    /// between two proof jobs, where `have` equals `best`.
    Behind {
        /// Work through the local tip.
        have: CumulativeDifficulty,
        /// Work of the best verified chain.
        best: CumulativeDifficulty,
        /// The best verified chain's block count: what sync works towards.
        target: ChainCount,
    },
    /// On the best verified chain but for its next block (Rick
    /// 2026-12-31): the best verified header is the local tip's child,
    /// the opening is resolved, and no run is proving above that header.
    /// A synced node passes through it at every block: it is not a
    /// catch-up, the wire reads it as `synced`, and the miner keeps its
    /// job. While the fill is short of its checkpoint the node is
    /// [`Self::Following`] instead.
    Arriving,
    /// On the best verified chain, while the backward fill is short of
    /// its checkpoint. `verified_to` is the fill's descending frontier.
    Following {
        /// The fill's frontier.
        verified_to: BlockHeight,
    },
    /// On the best verified chain, with no more of the run that proved it
    /// being proved, and the fill has reached its checkpoint.
    Synced,
}

impl SyncState {
    /// The RPC `sync` parameter under `mine.syncing`.
    ///
    /// The spelling is the contract. The work and frontier payloads stay
    /// off the wire. [`Self::Arriving`] has no spelling of its own: the
    /// wire reads it as `synced` (Rick 2026-12-31).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoView => "no_view",
            Self::Behind { .. } => "behind",
            Self::Following { .. } => "following",
            Self::Arriving | Self::Synced => "synced",
        }
    }

    /// The state without its payloads: the word the relay and the pool
    /// read, each naming what it does at every position.
    #[must_use]
    pub const fn position(self) -> SyncPosition {
        match self {
            Self::NoView => SyncPosition::NoView,
            Self::Behind { .. } => SyncPosition::Behind,
            Self::Following { .. } => SyncPosition::Following,
            Self::Arriving => SyncPosition::Arriving,
            Self::Synced => SyncPosition::Synced,
        }
    }

    /// The best verified chain's block count while this node is [`Self::Behind`].
    ///
    /// Every other state has no chain ahead of this node: it is on the best
    /// verified chain, or it has no view of one. Callers that ask a holder
    /// for a shard read this before they anchor a request at their own tip.
    /// [`Self::Arriving`] is on the best chain: the one block arriving is
    /// not a chain to catch up to, and the facts read it as `Synced` does.
    #[must_use]
    pub const fn chain_ahead(self) -> Option<ChainCount> {
        match self {
            Self::Behind { target, .. } => Some(target),
            Self::NoView | Self::Following { .. } | Self::Arriving | Self::Synced => None,
        }
    }
}

/// The operator's declaration of the node's network (CS-Q2 step 8, Rick
/// 2026-11-01), read from the resolved configuration once at open. It is
/// local configuration, never the network type (rule 171): the same
/// declaration derives the same state on every network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Declaration {
    /// Both connectors off: the node has no network to be behind.
    Offline,
    /// The peer list is closed: the operator has named the node's whole
    /// network, and the node is synced when none of it is up.
    Closed,
    /// Everything else: a node with no session has no view.
    Open,
}

impl Declaration {
    /// The state with no session open: `Offline` and `Closed` are synced,
    /// subject to the backward fill, which is local; `Open` has no view.
    #[must_use]
    pub const fn state_without_sessions(self, following: Option<BlockHeight>) -> SyncState {
        match self {
            Self::Open => SyncState::NoView,
            Self::Offline | Self::Closed => match following {
                Some(verified_to) => SyncState::Following { verified_to },
                None => SyncState::Synced,
            },
        }
    }

    /// The state a node publishes at open, before any session or fill
    /// report: the derivation with no session open and the fill done.
    #[must_use]
    pub const fn state_at_open(self) -> SyncState {
        self.state_without_sessions(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only `Behind` publishes a chain ahead of this node. The work fields
    /// are not the count: `chain_ahead` returns `target`.
    #[test]
    fn only_a_node_behind_has_a_chain_ahead() {
        let target = ChainCount::from_raw(120);
        let behind = SyncState::Behind {
            have: CumulativeDifficulty::from_raw(80),
            best: CumulativeDifficulty::from_raw(120),
            target,
        };
        assert_eq!(behind.chain_ahead(), Some(target));
        assert_eq!(SyncState::NoView.chain_ahead(), None);
        assert_eq!(SyncState::Synced.chain_ahead(), None);
        assert_eq!(SyncState::Arriving.chain_ahead(), None);
        assert_eq!(
            SyncState::Following {
                verified_to: BlockHeight::from_raw(40),
            }
            .chain_ahead(),
            None
        );
    }
}
