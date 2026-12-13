// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Which persona serves when the wallet opens (`SINGLE_STAKE_ENTRY.md` SV-Q4).
//!
//! The serving persona is the one bonded persona whose bond the sealed record
//! matched with no Release since, and that the user has not stopped. It is
//! read at every open and handed to the stake engine's spawn; no other
//! production path makes a persona active.
//! Two qualifying personas would mean two onions from one wallet, which links
//! them, so the wallet then serves neither and the open raises the
//! serve-persona alarm.

use std::collections::BTreeSet;

use shekyl_operator_alarm::serving_persona::ServingPersonaObservation;
use shekyl_types::{PCanonicalId, PSlot};

/// What the open read from the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ServingAtOpen {
    /// No persona qualifies.
    Idle,
    /// Exactly one persona qualifies, and it serves.
    Serve(PSlot),
    /// More than one qualifies, and none serves.
    Ambiguous {
        /// How many qualify.
        candidates: u64,
    },
}

impl ServingAtOpen {
    /// The slot the stake engine spawns active, if any.
    pub(super) fn slot(self) -> Option<PSlot> {
        match self {
            Self::Serve(slot) => Some(slot),
            Self::Idle | Self::Ambiguous { .. } => None,
        }
    }

    /// The reading the serve-persona row takes.
    pub(super) fn observation(self) -> ServingPersonaObservation {
        match self {
            Self::Idle | Self::Serve(_) => ServingPersonaObservation::Settled,
            Self::Ambiguous { candidates } => ServingPersonaObservation::Ambiguous { candidates },
        }
    }
}

/// Select the serving persona from the bonded slots, the personas whose
/// bond the sealed record matched with no Release since (`live`), and the
/// slots the user stopped (`stopped`).
///
/// A bonded slot whose persona is not in `live` (a post not yet found, or a
/// persona already released) is not a candidate, and neither is a stopped
/// slot: its onion stays down while its cooldown runs. Duplicate slots in the
/// hint count once.
pub(super) fn serving_slot_at_open<E>(
    bonded_slots: &[u32],
    live: &BTreeSet<PCanonicalId>,
    stopped: &BTreeSet<u32>,
    mut id_of_slot: impl FnMut(u32) -> Result<PCanonicalId, E>,
) -> Result<ServingAtOpen, E> {
    let mut candidates = BTreeSet::new();
    for &slot in bonded_slots.iter().collect::<BTreeSet<_>>() {
        if stopped.contains(&slot) {
            continue;
        }
        if live.contains(&id_of_slot(slot)?) {
            candidates.insert(slot);
        }
    }
    let mut it = candidates.iter();
    Ok(match (it.next(), it.next()) {
        (None, _) => ServingAtOpen::Idle,
        (Some(&slot), None) => ServingAtOpen::Serve(PSlot::from_raw(slot)),
        (Some(_), Some(_)) => ServingAtOpen::Ambiguous {
            candidates: u64::try_from(candidates.len()).unwrap_or(u64::MAX),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(slot: u32) -> PCanonicalId {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&slot.to_le_bytes());
        PCanonicalId::from_bytes(bytes)
    }

    fn select(bonded: &[u32], live: &[u32]) -> ServingAtOpen {
        select_stopped(bonded, live, &[])
    }

    fn select_stopped(bonded: &[u32], live: &[u32], stopped: &[u32]) -> ServingAtOpen {
        let live = live.iter().copied().map(id).collect();
        let stopped = stopped.iter().copied().collect();
        serving_slot_at_open(bonded, &live, &stopped, |slot| Ok::<_, ()>(id(slot))).unwrap()
    }

    /// A stopped persona never serves at open, though its bond is still
    /// live through its cooldown; the next staked persona serves in its
    /// place, and the two never count as two candidates. Red edit: drop the
    /// `stopped` check.
    #[test]
    fn a_stopped_persona_does_not_serve() {
        assert_eq!(select_stopped(&[3], &[3], &[3]), ServingAtOpen::Idle);
        assert_eq!(
            select_stopped(&[3, 4], &[3, 4], &[3]),
            ServingAtOpen::Serve(PSlot::from_raw(4))
        );
    }

    /// One live bonded persona serves; a bonded slot whose bond the record
    /// has not matched (a post not yet found) is not a candidate.
    #[test]
    fn the_one_live_bonded_persona_serves() {
        assert_eq!(
            select(&[3, 4], &[3]),
            ServingAtOpen::Serve(PSlot::from_raw(3))
        );
        assert_eq!(
            select(&[3, 4], &[3]).observation(),
            ServingPersonaObservation::Settled
        );
    }

    /// A wallet with no live bond serves nothing and reads settled.
    #[test]
    fn no_live_bond_is_idle() {
        assert_eq!(select(&[], &[]), ServingAtOpen::Idle);
        assert_eq!(select(&[5], &[]), ServingAtOpen::Idle);
        assert_eq!(select(&[5], &[]).slot(), None);
        assert_eq!(
            select(&[5], &[]).observation(),
            ServingPersonaObservation::Settled
        );
    }

    /// A live persona with no bonded slot in the hint is not served: the
    /// spawn can only activate a slot it holds.
    #[test]
    fn a_live_id_outside_the_hint_is_not_served() {
        assert_eq!(select(&[2], &[7]), ServingAtOpen::Idle);
    }

    /// Two live bonded personas: neither serves, and the row raises with
    /// the count. Red edit: return the lowest slot when two qualify.
    #[test]
    fn two_candidates_serve_neither_and_raise() {
        let at_open = select(&[1, 2], &[1, 2]);
        assert_eq!(at_open, ServingAtOpen::Ambiguous { candidates: 2 });
        assert_eq!(at_open.slot(), None);
        assert_eq!(
            at_open.observation(),
            ServingPersonaObservation::Ambiguous { candidates: 2 }
        );
    }

    /// A slot repeated in the hint is one persona, not two.
    #[test]
    fn a_repeated_slot_counts_once() {
        assert_eq!(
            select(&[6, 6], &[6]),
            ServingAtOpen::Serve(PSlot::from_raw(6))
        );
    }

    /// An id that cannot be derived fails the selection rather than
    /// leaving that slot out.
    #[test]
    fn an_id_failure_is_the_callers() {
        let live = BTreeSet::new();
        assert_eq!(
            serving_slot_at_open(&[1], &live, &BTreeSet::new(), |_| {
                Err::<PCanonicalId, _>("derive")
            }),
            Err("derive")
        );
    }
}
