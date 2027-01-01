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
//! The word is not the chain-sync derivation (`SyncState::position` is).
//! The pool and the relay share one cut of it, [`SyncStance`]: a new
//! position is classified in [`SyncPosition::stance`], and a new stance
//! is a compile error at every reader that matches it. A reader whose
//! table differs matches [`SyncPosition`] itself.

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

    /// The class the pool and the relay share (CS-Q2 step 8).
    ///
    /// [`SyncStance::Synchronised`] is `Arriving` and `Synced`: the pool
    /// judges a relayed offer, the relay keeps the session's permit until
    /// that judgement, and a local origin leaves at once. The other three
    /// positions park the offer, return the permit, and hold the origin.
    /// A turn is a change of stance, never a change inside one.
    #[must_use]
    pub const fn stance(self) -> SyncStance {
        match self {
            Self::Arriving | Self::Synced => SyncStance::Synchronised,
            Self::NoView | Self::Behind | Self::Following => SyncStance::Unsynchronised,
        }
    }
}

/// The cut of [`SyncPosition`] the pool and the relay share.
///
/// Chain sync derives the position. This is the quotient those two readers
/// are defined to agree on: one classification, so the pool cannot judge
/// where the relay has given the permit back. A reader with another table
/// matches [`SyncPosition`] and does not consult this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyncStance {
    /// `NoView`, `Behind`, `Following`. Relayed offers wait, permits come
    /// back at once, and local origins wait for the turn.
    Unsynchronised,
    /// `Arriving`, `Synced`. Relayed offers are judged, permits stay until
    /// the verdict, and local origins leave at once (Rick 2026-12-31).
    Synchronised,
}

/// How the stance changed. The relay's refill and its held origins move on
/// this and on nothing inside one stance. Its permits follow the stance
/// itself: every unsynchronised observation gives them back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StanceTurn {
    /// The class did not change. A block arriving and connecting
    /// (`Synced`, `Arriving`, `Synced`) is this, and so is a run proving
    /// while behind (`Behind`, `Following`).
    Unchanged,
    /// `Unsynchronised` to `Synchronised`: start a refill and send what
    /// was held.
    Entered,
    /// `Synchronised` to `Unsynchronised`.
    Left,
}

impl SyncStance {
    /// The edge from `self` to `next`.
    #[must_use]
    pub const fn turn(self, next: Self) -> StanceTurn {
        match (self, next) {
            (Self::Synchronised, Self::Synchronised)
            | (Self::Unsynchronised, Self::Unsynchronised) => StanceTurn::Unchanged,
            (Self::Unsynchronised, Self::Synchronised) => StanceTurn::Entered,
            (Self::Synchronised, Self::Unsynchronised) => StanceTurn::Left,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{StanceTurn, SyncPosition, SyncStance};

    /// **The shared cut.** `Arriving` and `Synced` judge and send. The
    /// other three park. A block arriving and connecting is not a turn.
    ///
    /// Red edit: classify `Arriving` as `Unsynchronised`.
    #[test]
    fn arriving_and_synced_are_the_synchronised_stance() {
        for position in SyncPosition::ALL {
            let stance = position.stance();
            match position {
                SyncPosition::Arriving | SyncPosition::Synced => {
                    assert_eq!(stance, SyncStance::Synchronised, "{position:?}");
                }
                SyncPosition::NoView | SyncPosition::Behind | SyncPosition::Following => {
                    assert_eq!(stance, SyncStance::Unsynchronised, "{position:?}");
                }
            }
        }
        assert_eq!(
            SyncStance::Synchronised.turn(SyncStance::Synchronised),
            StanceTurn::Unchanged
        );
        assert_eq!(
            SyncStance::Unsynchronised.turn(SyncStance::Synchronised),
            StanceTurn::Entered
        );
        assert_eq!(
            SyncStance::Synchronised.turn(SyncStance::Unsynchronised),
            StanceTurn::Left
        );
        assert_eq!(
            SyncStance::Unsynchronised.turn(SyncStance::Unsynchronised),
            StanceTurn::Unchanged
        );
    }
}
