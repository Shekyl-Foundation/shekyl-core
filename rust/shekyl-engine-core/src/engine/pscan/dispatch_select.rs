// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! WI-3 dispatch selection (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.2 part 2,
//! gates 1 and 2): which signed post one tick sends. Pure, so the driver in
//! [`super::dispatch`] and its tests read the same predicate.

use std::collections::BTreeSet;

use shekyl_engine_state::{PendingBondPost, PendingPostState};
use shekyl_types::{ChainCount, PCanonicalId, PSlot};

use super::offer::can_still_land;
use crate::engine::bond_plan::{canonical_reference, is_due};

/// Select the single signed post to send this tick, or `None` (§3.2 part 2).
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
/// Held back, for the tick: a post whose persona's onion is not confirmed
/// reachable (`onion_confirmed`, `SINGLE_STAKE_ENTRY.md` SV-Q4). The post names the
/// persona to the market, so it goes out only once the persona can be
/// reached; a resubmit waits the same way.
///
/// Ordering: lowest reference height, then persona id — pinned so a backlog
/// replays deterministically. The posts left behind wait for subsequent
/// ticks (one-per-tick: co-launching a backlog links the wallet's personas
/// by simultaneity).
pub(super) fn select_dispatch_candidate<'a>(
    posts: &'a [PendingBondPost],
    tip: ChainCount,
    held: &BTreeSet<PCanonicalId>,
    onion_confirmed: impl Fn(PSlot) -> bool,
) -> Option<&'a PendingBondPost> {
    posts
        .iter()
        .filter(|p| sendable(p, tip, held))
        .filter(|p| onion_confirmed(p.p_slot))
        .min_by_key(|p| (p.reference_height, p.persona))
}

/// The slots of the posts [`select_dispatch_candidate`] holds back only for
/// their onion: each would be a candidate this tick if its persona's onion
/// were confirmed reachable (`SINGLE_STAKE_ENTRY.md` SV-Q4).
pub(super) fn held_for_onion(
    posts: &[PendingBondPost],
    tip: ChainCount,
    held: &BTreeSet<PCanonicalId>,
    onion_confirmed: impl Fn(PSlot) -> bool,
) -> BTreeSet<PSlot> {
    posts
        .iter()
        .filter(|p| sendable(p, tip, held))
        .filter(|p| !onion_confirmed(p.p_slot))
        .map(|p| p.p_slot)
        .collect()
}

/// The slots among `posts` whose persona's onion `onion_confirmed` confirms,
/// each asked once: one reading of the lane per tick, so the selection and
/// the hold's log judge the same answer.
pub(super) fn onion_up(
    posts: &[PendingBondPost],
    onion_confirmed: impl Fn(PSlot) -> bool,
) -> BTreeSet<PSlot> {
    let slots: BTreeSet<PSlot> = posts.iter().map(|p| p.p_slot).collect();
    slots
        .into_iter()
        .filter(|slot| onion_confirmed(*slot))
        .collect()
}

/// The slots of every live post whose persona's onion is not confirmed,
/// whatever else holds the post. The hold log keeps a slot while it is
/// here, including a tick the post waits on a re-sign and is not sendable.
/// That is a different question from [`held_for_onion`], which is only the
/// posts this tick would send.
pub(super) fn onion_still_down(
    posts: &[PendingBondPost],
    onion_confirmed: impl Fn(PSlot) -> bool,
) -> BTreeSet<PSlot> {
    posts
        .iter()
        .filter(|p| p.terminal.is_none() && !onion_confirmed(p.p_slot))
        .map(|p| p.p_slot)
        .collect()
}

/// The slots whose signed post has been held for its onion and still waits
/// on it, so the hold is logged once when it starts, not every tick it
/// lasts.
#[derive(Debug, Default)]
pub(super) struct OnionHolds(BTreeSet<PSlot>);

impl OnionHolds {
    /// Note this tick's holds: `held` from [`held_for_onion`], `still_down`
    /// from [`onion_still_down`]. A slot leaves only once its post is gone
    /// or its onion is up: a tick its post waits on a re-sign does not end
    /// the hold.
    pub(super) fn note(&mut self, held: BTreeSet<PSlot>, still_down: &BTreeSet<PSlot>) {
        if held.difference(&self.0).next().is_some() {
            tracing::info!(
                "staking: a signed stake is due and is not sent until this wallet can serve \
                 it over Tor; if that takes longer than a few minutes, the wallet's alarms \
                 say why"
            );
        }
        self.0.extend(held);
        self.0.retain(|slot| still_down.contains(slot));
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
