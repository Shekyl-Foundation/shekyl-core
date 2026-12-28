// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The rules between machines (`STAKE_LIFECYCLE_TABLES.md` §6.6). Each is
//! its own exhaustive `match` over the machine states it reads, and `admit`
//! asks it before it makes the delivery the rule gates; the machine does not
//! test the rule again (`SLO-Q3`).

use std::collections::BTreeSet;

use shekyl_types::{GlobalOutputIndex, PSlot};

use super::effect::Refusal;
use super::event::ClaimStanding;
use super::state::{Kind, Record, Stage, State};

/// **Claims first.** A release, or a drain of a `P12` or `P13` persona, does
/// not start while an epoch is settled and unclaimed or a claim record is
/// live, nor on a claim reading taken in an earlier epoch than the one the
/// release would connect in (`STAKE_LIFECYCLE.md` §4).
///
/// `release_epoch` is the settlement epoch of the block that would connect
/// next. A persona that never bonded (`P12`) can owe no claim, so only a
/// live claim record holds its drain.
pub(super) fn claims_first(
    state: &State,
    slot: PSlot,
    standing: Option<ClaimStanding>,
    release_epoch: u64,
) -> bool {
    if state.records.contains_key(&(slot, Kind::Claim)) {
        return false;
    }
    let Some(persona) = state.personas.get(&slot) else {
        return false;
    };
    let reading_current = |standing: Option<ClaimStanding>| {
        standing.is_some_and(|s| !s.owed && s.read_in >= release_epoch)
    };
    match &persona.stage {
        Stage::Ended(_) => true,
        Stage::Stopped | Stage::Slashed(_) => reading_current(standing),
        Stage::Unresolved { .. }
        | Stage::Planned(_)
        | Stage::Proving { .. }
        | Stage::Unsent(_)
        | Stage::Resigning { .. }
        | Stage::Sent(_)
        | Stage::Bonded
        | Stage::Exited
        | Stage::Drained(_) => false,
    }
}

/// **One live record per kind per persona.** A record in its round, or
/// sealed, is live; so is one whose seal is the save in flight, because the
/// slot's change is already in the state.
pub(super) fn record_live(state: &State, slot: PSlot, kind: Kind) -> bool {
    match state.records.get(&(slot, kind)) {
        None => false,
        Some(Record::Proving { .. } | Record::Sealed(_)) => true,
    }
}

/// **Disjoint reservations.** Every output a record, a plan with funding, or
/// a post reserves.
pub(super) fn reserved(state: &State) -> BTreeSet<GlobalOutputIndex> {
    let mut out = BTreeSet::new();
    for record in state.records.values() {
        match record {
            Record::Proving { reserved, .. } => out.extend(reserved.iter().copied()),
            Record::Sealed(sealed) => out.extend(sealed.gindexes.iter().copied()),
        }
    }
    for persona in state.personas.values() {
        match &persona.stage {
            Stage::Planned(plan) | Stage::Proving { plan, .. } => {
                out.extend(plan.funding_gindexes.iter().copied());
            }
            Stage::Unsent(post) | Stage::Resigning { post, .. } => {
                out.extend(post.funding_gindexes.iter().copied());
            }
            Stage::Sent(sent) => out.extend(sent.post.funding_gindexes.iter().copied()),
            Stage::Unresolved { .. }
            | Stage::Bonded
            | Stage::Stopped
            | Stage::Exited
            | Stage::Ended(_)
            | Stage::Slashed(_)
            | Stage::Drained(_) => {}
        }
    }
    out
}

/// Whether a round may take `inputs`: none is reserved already.
pub(super) fn inputs_free(state: &State, inputs: &[GlobalOutputIndex]) -> bool {
    let taken = reserved(state);
    !inputs.is_empty() && inputs.iter().all(|g| !taken.contains(g))
}

/// What `U1` is refused with because of the personas' states (TABLES §6.1):
/// a stake in flight, or an earlier stake's coins still returning. `P11`
/// holds nothing of its own; coins still on the exit keys wait at `G1`.
pub(super) fn stake_refusal(state: &State) -> Option<Refusal> {
    let mut refusal = None;
    for persona in state.personas.values() {
        match &persona.stage {
            Stage::Unresolved { .. }
            | Stage::Planned(_)
            | Stage::Proving { .. }
            | Stage::Unsent(_)
            | Stage::Resigning { .. }
            | Stage::Sent(_) => return Some(Refusal::BondInFlight),
            Stage::Ended(_) | Stage::Slashed(_) | Stage::Drained(_) => {
                refusal = Some(Refusal::EndedStakeReturning);
            }
            Stage::Bonded | Stage::Stopped | Stage::Exited => {}
        }
    }
    refusal
}

/// What `U4` at `slot` is refused with because of the file-save slot
/// (§6.0): the plan's save for that persona is in flight, so its funding is
/// not yet sent and there is no plan to withdraw until the save answers.
pub(super) fn unstake_refusal(state: &State, slot: PSlot) -> Option<Refusal> {
    state
        .save
        .as_ref()
        .filter(|saving| saving.subject.plan == Some(slot))
        .map(|_| Refusal::Stage)
}

/// **One serving persona.** At most one persona serves.
pub(super) fn serving_ok(state: &State, slot: PSlot) -> bool {
    match state.wallet.active {
        None => true,
        Some(active) => active == slot,
    }
}
