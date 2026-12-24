// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send journal's lifecycle state.
//!
//! [`SendState`] is append-only: variants are never removed, renamed, or
//! reordered. A new state appends after the last variant, so an old file
//! reads forward. The discriminant-stability KAT in the journal tests pins
//! the bytes; a failure there is a broken promise, not a snapshot to
//! refresh. (`Abandoned` was the first append, PR-SJ-3; `OutOfView` the
//! second, and version 10 gave that variant its [`WatchOrigin`].)

use serde::{Deserialize, Serialize};
use shekyl_types::BlockHeight;

/// Where a send was when its coins left the ledger.
///
/// Stored on [`SendState::OutOfView`] so the return edge restores the
/// decision the row already held. The wire does not read it: both origins
/// are unwatched, because the wallet cannot tell whether the send was
/// mined. The origin is what keeps a later scan from inventing a decision
/// the user did not make, and from forgetting one they did.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum WatchOrigin {
    /// The send was [`SendState::Dispatched`].
    Dispatched,
    /// The user had abandoned the send.
    Abandoned,
}

/// What a scan found of an out-of-view send once its coins are in the
/// ledger again.
///
/// The journal's return edge takes this, not a boolean: the two findings
/// restore different states, and a swapped flag would tell a user the
/// opposite of what the scan saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoinsReturn {
    /// At least one carried input is present, and none was spent by
    /// another transaction. The row re-enters its origin and locks at its
    /// dispatch height. The accepting baseline was cleared when the coins
    /// left, and that height is not stored anywhere else; dispatch height
    /// is the stamp a verdict-less row already uses.
    Present,
    /// Another transaction spent a carried input. The send cannot be
    /// mined. A dispatched origin becomes [`SendState::PresumedDead`]; an
    /// abandoned origin stays abandoned and locks nothing.
    SpentElsewhere,
}

/// Lifecycle state of a recorded send.
///
/// **Append-only** (see module docs): `ExportedUnsigned` (A4 reopen)
/// appends after the current tail.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum SendState {
    /// Dispatched to the daemon; not yet observed on chain. The F14
    /// lock exists iff the row's `lock_baseline` is `Some`.
    Dispatched,
    /// Refresh observed the spend on chain at `height`
    /// (refresh-authoritative — never set from a daemon verdict, C3).
    Confirmed {
        /// Height the spend was observed at.
        height: BlockHeight,
    },
    /// The daemon definitively refused the dispatch (terminal verdict);
    /// the tx never relayed (single-egress). Kept as failed-send
    /// history (rule 82).
    TerminalRejected,
    /// The F14 locks were released without a confirmation, on evidence
    /// that the send cannot confirm: the tx is presumed dead. Every entry
    /// is the journal's evidence release: the watchdog's terminal refusal
    /// of the bytes offered again, the reconciler when another transaction
    /// spent a carried input, and the end step once the send's end date is
    /// final. A send the wallet has no evidence about is [`Self::OutOfView`],
    /// never this.
    /// **Display state** (P3-1/P3-4): keys and the I-2 reference are
    /// retained; a late confirmation flips this to [`Self::Confirmed`]
    /// loudly.
    PresumedDead,
    /// The user abandoned the send (`abandon_tx`, P3-4). Terminal for
    /// the display machine, with two deliberate non-terminal edges:
    /// a late confirmation still flips this to [`Self::Confirmed`]
    /// loudly (the reconciler's confirm edge — un-abandoned rather
    /// than staying wrong), and carried input locks stay re-derivable
    /// across a rescan wipe while the row's `lock_baseline` is
    /// `Some` (P3-1: an abandoned-but-still-landable send keeps its
    /// self-link defence). Keys are retained (C2); after the abandon
    /// migrates the `pending_tx_hashes` entry, this row **is** the I-2
    /// live reference for the retained tx secret.
    ///
    /// When the coins then leave the ledger, the row becomes
    /// [`Self::OutOfView`] with [`WatchOrigin::Abandoned`]. The user's
    /// decision is the origin. The wire says the wallet cannot see the
    /// send until the coins return, and then this state comes back.
    Abandoned,
    /// The wallet stopped watching the send with no evidence either way
    /// (Rick, 2026-12-23). The ledger holds none of the coins the send
    /// carried: a rescan began above the blocks that funded them, or a
    /// reorg removed those blocks and the chain since has not returned
    /// them. The wallet cannot match their key images, so it cannot see
    /// whether the send was mined.
    ///
    /// [`WatchOrigin`] is the state the row returns to when a later scan
    /// holds a carried input again. Either origin is unwatched on the
    /// wire: telling the user the payment failed is how they pay twice.
    ///
    /// Not [`Self::PresumedDead`]: that state is evidence the send cannot
    /// confirm, and this one is the absence of evidence. The row locks
    /// nothing and keeps its keys, its saved bytes and its I-2 reference.
    /// A confirmation the scan later sees still flips it to
    /// [`Self::Confirmed`]. While the coins stay absent, the end date is
    /// not evidence and does not move the row.
    OutOfView {
        /// The state restored when the coins are visible again.
        origin: WatchOrigin,
    },
}

impl SendState {
    /// Whether a journal row in this state is itself an I-2 live
    /// reference for a retained `tx_keys` entry (P3-4): after
    /// `abandon_send` migrates the pending set, the journal row is what
    /// keeps the secret from being collected as an orphan.
    ///
    /// Distinct from [`Self::locks_carried_inputs`]: `PresumedDead` and
    /// `OutOfView` still hold retention (keys / I-2) but never lock
    /// inputs — their baseline was cleared by the release.
    #[must_use]
    pub const fn holds_tx_key_retention(self) -> bool {
        match self {
            Self::Dispatched | Self::PresumedDead | Self::Abandoned | Self::OutOfView { .. } => {
                true
            }
            Self::Confirmed { .. } | Self::TerminalRejected => false,
        }
    }

    /// Whether a row in this state locks the inputs it carried, given a
    /// stamped `lock_baseline` — i.e. whether its spend is still on the
    /// wire and unsettled, so re-selecting those inputs would build a
    /// same-key-image second transaction. P3-1's set: non-terminal-or-abandoned,
    /// minus states that have deliberately released.
    #[must_use]
    pub const fn locks_carried_inputs(self) -> bool {
        match self {
            Self::Dispatched | Self::Abandoned => true,
            Self::Confirmed { .. }
            | Self::TerminalRejected
            | Self::PresumedDead
            | Self::OutOfView { .. } => false,
        }
    }

    /// Whether the user-authored abandon edge may fire from this state.
    ///
    /// `OutOfView { Dispatched }` is abandonable so the wallet records the
    /// user's decision. The edge stores that decision as
    /// [`WatchOrigin::Abandoned`] and leaves the row out of view: a bare
    /// [`Self::Abandoned`] would tell the list the wallet can still judge
    /// the send. `OutOfView { Abandoned }` is already the user's decision.
    #[must_use]
    pub const fn is_abandonable(self) -> bool {
        match self {
            Self::Dispatched
            | Self::PresumedDead
            | Self::OutOfView {
                origin: WatchOrigin::Dispatched,
            } => true,
            Self::Confirmed { .. }
            | Self::TerminalRejected
            | Self::Abandoned
            | Self::OutOfView {
                origin: WatchOrigin::Abandoned,
            } => false,
        }
    }
}

/// Result of the user-authored abandon edge (`WALLET_SEND_RECORD.md`
/// P3-4 / SJ-DQ-8) on one journal row.
///
/// From `Dispatched` or `PresumedDead` the row becomes `Abandoned`. From
/// `OutOfView { Dispatched }` it becomes `OutOfView { Abandoned }`, so the
/// wire stays unwatched until the coins return. Each other shape is named
/// rather than collapsed, because each is a different user-facing answer
/// (rule 82).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbandonEdge {
    /// The edge applied. `previous` is the state before the edge. `locked`
    /// reports whether the edge placed a baseline on a send still in its
    /// round trip. The fail-closed undo is the pre-image the caller
    /// carries: the end step may also have released this row and every
    /// other send whose end date is already final, and this pair does not
    /// name those rows.
    Applied {
        /// State the row held before the edge.
        previous: SendState,
        /// Whether the edge locked a send still in its round trip at its
        /// dispatch height.
        locked: bool,
    },
    /// The row already records the user's abandon: `Abandoned`, or
    /// `OutOfView` whose origin is [`WatchOrigin::Abandoned`]. Idempotent
    /// no-op (SJ-DQ-8).
    AlreadyAbandoned,
    /// No journal row exists for this txid.
    NotFound,
    /// The row's state forbids abandoning: `Confirmed` is on chain and
    /// `TerminalRejected` was never relayed — neither has anything left
    /// to give up on.
    Forbidden {
        /// The state that refused the edge.
        state: SendState,
    },
}
