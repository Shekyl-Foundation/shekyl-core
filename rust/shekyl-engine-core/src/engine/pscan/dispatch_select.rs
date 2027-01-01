// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! WI-3 dispatch selection (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.2 part 2,
//! gates 1 and 2): which signed post one tick sends, and which slots that
//! tick holds for their onion. The lane is read once into [`OnionUp`];
//! [`choose_send`] partitions that reading. Pure, so the driver in
//! [`super::dispatch`] and its tests read the same partition.

use std::collections::BTreeSet;

use shekyl_engine_state::{PendingBondPost, PendingPostState};
use shekyl_types::{ChainCount, PCanonicalId, PSlot};

use super::offer::can_still_land;
use crate::engine::bond_plan::{canonical_reference, is_due};

/// The slots whose onion one tick's lane reading confirmed.
///
/// Built only by [`Self::read`], which asks once per distinct slot. Selection
/// and the hold log both take this value, so neither can ask the lane again
/// and the two cannot disagree. The send, after the dispersal sleep, asks
/// again on its own: a confirmation says nothing about a later moment
/// (`SINGLE_STAKE_ENTRY.md` SV-Q4).
#[derive(Debug, Clone, Default)]
pub(super) struct OnionUp(BTreeSet<PSlot>);

impl OnionUp {
    /// Ask `confirmed` once for each distinct slot among `posts`.
    pub(super) fn read(posts: &[PendingBondPost], confirmed: impl Fn(PSlot) -> bool) -> Self {
        let slots: BTreeSet<PSlot> = posts.iter().map(|post| post.p_slot).collect();
        Self(slots.into_iter().filter(|slot| confirmed(*slot)).collect())
    }

    /// Every slot of `posts` is up. A test that does not model a lane.
    #[cfg(test)]
    pub(super) fn every(posts: &[PendingBondPost]) -> Self {
        Self(posts.iter().map(|post| post.p_slot).collect())
    }

    fn contains(&self, slot: PSlot) -> bool {
        self.0.contains(&slot)
    }
}

/// What one tick sends, and which of its slots are waiting on an onion.
pub(super) struct SendChoice<'a> {
    /// The one post to mark and send, if any.
    pub(super) candidate: Option<&'a PendingBondPost>,
    /// The hold's bookkeeping. It carries no post borrow, so it leaves the
    /// pending lock with the driver.
    pub(super) onion: OnionWatch,
}

/// The two sets a tick's onion hold is judged by.
///
/// `waiting` is the posts this tick would send if the onion were up: a slot
/// here that the hold does not already know starts the log.
/// `still_down` is every live post whose onion is down, sendable or not: a
/// hold stays while its slot is here, including a tick the post waits on a
/// re-sign and is not in `waiting`.
#[derive(Debug, Default)]
pub(super) struct OnionWatch {
    /// Sendable this tick, onion down.
    pub(super) waiting: BTreeSet<PSlot>,
    /// Live, onion down.
    pub(super) still_down: BTreeSet<PSlot>,
}

/// The slots whose signed post has been held for its onion and still waits
/// on it, so the hold is logged once when it starts, not every tick it lasts.
#[derive(Debug, Default)]
pub(super) struct OnionHolds(BTreeSet<PSlot>);

impl OnionHolds {
    /// Note this tick's [`OnionWatch`]. A slot leaves only once its post is
    /// gone or its onion is up: a tick its post waits on a re-sign does not
    /// end the hold, and does not log it again.
    pub(super) fn note(&mut self, watch: OnionWatch) {
        if watch.waiting.difference(&self.0).next().is_some() {
            tracing::info!(
                "staking: a signed stake is due and is not sent until this wallet can serve \
                 it over Tor; if that takes longer than a few minutes, the wallet's alarms \
                 say why"
            );
        }
        self.0.extend(watch.waiting);
        self.0.retain(|slot| watch.still_down.contains(slot));
    }
}

/// Partition `posts` by `onion_up` (§3.2 part 2).
///
/// Candidates are live signed posts that saw no terminal verdict and whose
/// transaction can still land:
///
/// - [`PendingPostState::Pending`] — the first send, only while its reference
///   is the canonical one for `tip` (BD-Q3 Rule 1: the first send carries
///   reference age 6), and only once it is due ([`is_due`]): a tip a reorg
///   took below the due sends nothing. One whose reference aged is re-signed
///   first, never sent stale;
/// - [`PendingPostState::Dispatched`] — the byte-identical resubmit probe,
///   unless the persona is **held** (a success-equivalent verdict was
///   observed this session; the record is awaiting pscan confirmation and
///   resending adds nothing — F31 early-returns, F40 re-claims).
///
/// Excluded, durably: a post with a **terminal verdict recorded** (BD-Q3
/// Rule 2), held to its end date and never resent; and a post **past its end
/// date** (WR-Q3), first send included. `tip.next_height()` is the earliest
/// height a send can land at, and past the end date every daemon refuses the
/// reference: the send would waste traffic and show one origin re-offering
/// dead bytes. The scan's own frontier, not the tip, decides the release.
///
/// Held back, for the tick: a post whose slot is absent from `onion_up`
/// (`SINGLE_STAKE_ENTRY.md` SV-Q4). The post names the persona to the market,
/// so it goes out only once the persona can be reached; a resubmit waits the
/// same way.
///
/// Ordering: lowest reference height, then persona id — pinned so a backlog
/// replays deterministically. The posts left behind wait for subsequent
/// ticks (one-per-tick: co-launching a backlog links the wallet's personas
/// by simultaneity).
pub(super) fn choose_send<'a>(
    posts: &'a [PendingBondPost],
    tip: ChainCount,
    held: &BTreeSet<PCanonicalId>,
    onion_up: &OnionUp,
) -> SendChoice<'a> {
    let mut candidate: Option<&PendingBondPost> = None;
    let mut waiting = BTreeSet::new();
    let mut still_down = BTreeSet::new();
    for post in posts {
        let up = onion_up.contains(post.p_slot);
        if post.terminal.is_none() && !up {
            still_down.insert(post.p_slot);
        }
        if !sendable(post, tip, held) {
            continue;
        }
        if up {
            let earlier = candidate.is_none_or(|best| {
                (post.reference_height, post.persona) < (best.reference_height, best.persona)
            });
            if earlier {
                candidate = Some(post);
            }
        } else {
            waiting.insert(post.p_slot);
        }
    }
    SendChoice {
        candidate,
        onion: OnionWatch {
            waiting,
            still_down,
        },
    }
}

/// Whether a sealed post would be sent for the first time at `tip`: no
/// terminal verdict, still able to land, still [`PendingPostState::Pending`],
/// at the canonical reference, and due.
///
/// The dispatch tick's selection and `staking_info`'s serve sentence both
/// ask this, so "due and signed" is the send's own gate ([`is_due`],
/// BD-Q3 Rule 1). A resubmit is not this: it was already sent.
pub(crate) fn first_send_ready(post: &PendingBondPost, tip: ChainCount) -> bool {
    matches!(post.state, PendingPostState::Pending)
        && post.terminal.is_none()
        && can_still_land(post.reference_height, tip)
        && Some(post.reference_height) == canonical_reference(tip)
        && is_due(post.due, tip)
}

/// Whether `p` may leave this tick but for its onion: a first send
/// [`first_send_ready`] at `tip`, or a resubmit of a persona not held.
fn sendable(p: &PendingBondPost, tip: ChainCount, held: &BTreeSet<PCanonicalId>) -> bool {
    match p.state {
        PendingPostState::Pending => first_send_ready(p, tip),
        PendingPostState::Dispatched { .. } => {
            p.terminal.is_none()
                && can_still_land(p.reference_height, tip)
                && !held.contains(&p.persona)
        }
    }
}
