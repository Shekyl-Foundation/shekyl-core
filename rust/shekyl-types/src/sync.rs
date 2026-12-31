// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where the node stands against the best chain it knows of: chain sync's
//! published state with its payloads taken off, the word the relay and
//! the pool read (CS-Q2 step 8; the one-block "behind", Rick 2026-12-31).
//!
//! The word lives here and its derivation in chain sync
//! (`SyncState::position`), by rule 118: chain sync owns the state, and
//! its readers, the relay and the pool, depend on neither chain sync nor
//! each other.
//!
//! It is a word and not a decision. No boolean is derived from it here:
//! each reader names what it does at every position, in an exhaustive
//! `match` of its own, so a position added later is a compile error at
//! every reader and never a fall-through.

/// Chain sync's state without its payloads (`shekyl_chain_sync::SyncState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyncPosition {
    /// No verified view of the network.
    NoView,
    /// Catching up: the best verified chain is more than the local tip's
    /// next block, or its run is still being proved.
    Behind,
    /// On the best verified chain while the backward fill is short of its
    /// checkpoint.
    Following,
    /// On the best verified chain but for its next block: one proven
    /// header, whose parent is the local tip, is arriving (Rick
    /// 2026-12-31).
    Arriving,
    /// On the best verified chain, the fill at its checkpoint.
    Synced,
}

impl SyncPosition {
    /// Every position, in declaration order: what a reader's table test
    /// walks.
    pub const ALL: [Self; 5] = [
        Self::NoView,
        Self::Behind,
        Self::Following,
        Self::Arriving,
        Self::Synced,
    ];
}
