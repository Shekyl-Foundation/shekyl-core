// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a stopped persona is still owed back to the principal, read from
//! the sealed scan and the pending file: the question a new stake asks
//! before it is taken (`SINGLE_STAKE_ENTRY.md` SV-Q6).

use std::collections::BTreeMap;

use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::{PCanonicalId, PSlot};

/// Whether the persona at `slot` was found slashed to zero, final, and still
/// holds coins of its own. A released persona holds none: its release spent
/// its two coins and paid the exit keys. A coin anyone else sent to a slashed
/// persona is never returned (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3),
/// so it is not counted.
fn slashed_with_coins(
    pscan: &PScanState,
    pending: Option<&PendingPostBlock>,
    slot: PSlot,
    id: &PCanonicalId,
) -> bool {
    pending.is_some_and(|p| p.has_slashed_exit_for(id)) && pscan.own_coins(slot).next().is_some()
}

/// Whether a stopped persona's funds are still owed back to the principal:
/// it was slashed to zero and still holds coins of its own, with or without
/// a drain sent over them. A new stake waits for it (`SINGLE_STAKE_ENTRY.md`
/// SV-Q6), so the next persona's funding never overlaps the last one's drain
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.6).
pub(crate) fn stopped_drain_owed(
    stopped: &BTreeMap<PSlot, PCanonicalId>,
    pscan: &PScanState,
    pending: Option<&PendingPostBlock>,
) -> bool {
    stopped
        .iter()
        .any(|(&slot, id)| slashed_with_coins(pscan, pending, slot, id))
}

#[cfg(test)]
#[path = "drain_owed_tests.rs"]
mod tests;
