// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Which persona serves when the owner loads (`SINGLE_STAKE_ENTRY.md` SV-Q4).
//!
//! The serving persona is the one bonded persona whose bond the persona
//! scan matched with no Release since, that the user has not stopped, and
//! whose serving the owner has not ended. The owner reads it in every load
//! from that load's own facts and snapshot (`record::decode`): nothing
//! hands the owner a persona that serves. With no such persona, a signed
//! post in the file names its own.
//! Two qualifying personas would mean two onions from one wallet, which links
//! them, so the wallet then serves neither and the load reports it for the
//! serve-persona alarm ([`Effect::ReportServing`](super::Effect)).

use std::collections::{BTreeMap, BTreeSet};

use shekyl_types::{PCanonicalId, PSlot};

/// What a load read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServingAtLoad {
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

impl ServingAtLoad {
    /// The slot that serves, if any.
    pub(super) fn slot(self) -> Option<PSlot> {
        match self {
            Self::Serve(slot) => Some(slot),
            Self::Idle | Self::Ambiguous { .. } => None,
        }
    }
}

/// Select the serving persona from the ledger's bonded slots, the slots the
/// user stopped (`stopped`), and whether a persona's bond is live: the scan
/// matched it with no Release since, and the owner has not ended its
/// serving (`live`).
///
/// A bonded slot whose persona is not live (a post not yet found, a persona
/// already released, a slashed exit) is not a candidate, and neither is a
/// stopped slot: its onion stays down while its cooldown runs.
pub(super) fn serving_at_load(
    bonded: &BTreeMap<PSlot, PCanonicalId>,
    stopped: &BTreeSet<PSlot>,
    live: impl Fn(PSlot, &PCanonicalId) -> bool,
) -> ServingAtLoad {
    let candidates: Vec<PSlot> = bonded
        .iter()
        .filter(|(slot, id)| !stopped.contains(slot) && live(**slot, id))
        .map(|(slot, _)| *slot)
        .collect();
    match candidates.as_slice() {
        [] => ServingAtLoad::Idle,
        [slot] => ServingAtLoad::Serve(*slot),
        many => ServingAtLoad::Ambiguous {
            candidates: u64::try_from(many.len()).unwrap_or(u64::MAX),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(slot: u32) -> PCanonicalId {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&slot.to_le_bytes());
        PCanonicalId::from_bytes(bytes)
    }

    fn select(bonded: &[u32], live: &[u32]) -> ServingAtLoad {
        select_stopped(bonded, live, &[])
    }

    fn select_stopped(bonded: &[u32], live: &[u32], stopped: &[u32]) -> ServingAtLoad {
        let bonded = bonded
            .iter()
            .map(|&slot| (PSlot::from_raw(slot), id(slot)))
            .collect();
        let live: BTreeSet<PCanonicalId> = live.iter().copied().map(id).collect();
        let stopped = stopped.iter().copied().map(PSlot::from_raw).collect();
        serving_at_load(&bonded, &stopped, |_, id| live.contains(id))
    }

    /// A stopped persona never serves at a load, though its bond is still
    /// live through its cooldown; the next staked persona serves in its
    /// place, and the two never count as two candidates. Red edit: drop the
    /// `stopped` check.
    #[test]
    fn a_stopped_persona_does_not_serve() {
        assert_eq!(select_stopped(&[3], &[3], &[3]), ServingAtLoad::Idle);
        assert_eq!(
            select_stopped(&[3, 4], &[3, 4], &[3]),
            ServingAtLoad::Serve(PSlot::from_raw(4))
        );
    }

    #[test]
    fn the_one_live_bonded_persona_serves() {
        assert_eq!(
            select(&[3, 4], &[3]),
            ServingAtLoad::Serve(PSlot::from_raw(3))
        );
    }

    #[test]
    fn no_live_bond_is_idle() {
        assert_eq!(select(&[], &[]), ServingAtLoad::Idle);
        assert_eq!(select(&[5], &[]), ServingAtLoad::Idle);
        assert_eq!(select(&[5], &[]).slot(), None);
    }

    /// A live persona with no bonded slot in the ledger is not served: the
    /// owner holds no persona for it.
    #[test]
    fn a_live_id_outside_the_bonded_slots_is_not_served() {
        assert_eq!(select(&[2], &[7]), ServingAtLoad::Idle);
    }

    /// Two live bonded personas: neither serves, and the reading carries
    /// the count. Red edit: return the lowest slot when two qualify.
    #[test]
    fn two_candidates_serve_neither_and_say_how_many() {
        let at_load = select(&[1, 2], &[1, 2]);
        assert_eq!(at_load, ServingAtLoad::Ambiguous { candidates: 2 });
        assert_eq!(at_load.slot(), None);
        assert_eq!(
            select(&[1, 2, 3], &[1, 2, 3]),
            ServingAtLoad::Ambiguous { candidates: 3 }
        );
    }
}
