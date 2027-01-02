// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The rules between machines (`STAKE_LIFECYCLE_TABLES.md` §6.6). Each is
//! its own exhaustive `match` over the machine states it reads, and `admit`
//! asks it before it makes the delivery the rule gates; the machine does not
//! test the rule again (`SLO-Q3`).

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::PendingBondPost;
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PSlot};

use super::super::bond_plan::{can_still_land, canonical_reference, is_due};

use super::effect::Refusal;
use super::event::{HeldCause, ReleaseWait};
use super::state::{Kind, Persona, Record, Stage, State};

/// **Claims first.** A release, or a drain of a `P12` or `P13` persona, does
/// not start while an epoch is settled and unclaimed or a claim record is
/// live, nor on a claim reading taken in an earlier epoch than the one the
/// release would connect in (`STAKE_LIFECYCLE.md` §4).
///
/// `release_epoch` is the settlement epoch of the block that would connect
/// next. A persona that never bonded (`P12`) can owe no claim, so only a
/// live claim record holds its drain.
pub(super) fn claims_first(state: &State, slot: PSlot, release_epoch: u64) -> bool {
    if state.records.contains_key(&(slot, Kind::Claim)) {
        return false;
    }
    let Some(persona) = state.personas.get(&slot) else {
        return false;
    };
    let reading_current = persona
        .claims_read
        .is_some_and(|read_in| read_in >= release_epoch);
    match &persona.stage {
        Stage::Ended(_) => true,
        Stage::Stopped | Stage::Slashed(_) => reading_current,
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
    reservations(&state.records, &state.personas).collect()
}

/// Each reservation, one item for each output it holds: an output two of
/// them hold comes twice, which the load refuses
/// ([`super::record::LoadError::ReservedTwice`]). The records are keyed by
/// slot in the state, and by persona in a file not yet matched to the
/// ledger's slots (`record::decode_file`).
pub(super) fn reservations<'a, K>(
    records: &'a BTreeMap<K, Record>,
    personas: &'a BTreeMap<PSlot, Persona>,
) -> impl Iterator<Item = GlobalOutputIndex> + 'a {
    let of_records = records.values().flat_map(|record| match record {
        Record::Proving { reserved, .. } => reserved.iter().copied(),
        Record::Sealed(sealed) => sealed.gindexes.iter().copied(),
    });
    let of_stakes = personas.values().flat_map(|persona| {
        let held: &[GlobalOutputIndex] = match &persona.stage {
            Stage::Planned(plan) | Stage::Proving { plan, .. } => &plan.funding_gindexes,
            Stage::Unsent(post) | Stage::Resigning { post, .. } => &post.funding_gindexes,
            Stage::Sent(sent) => &sent.post.funding_gindexes,
            Stage::Unresolved { .. }
            | Stage::Bonded
            | Stage::Stopped
            | Stage::Exited
            | Stage::Ended(_)
            | Stage::Slashed(_)
            | Stage::Drained(_) => &[],
        };
        held.iter().copied()
    });
    of_records.chain(of_stakes)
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

/// **Due still.** A signed post is offered only at a tip where it is due.
/// A reorg can put the tip back below the due of a post already signed;
/// the post then waits for its due again, as its plan did: nothing of a
/// stake leaves before its drawn delay has passed (BD-Q2).
pub(super) fn post_due(post: &PendingBondPost, tip: ChainCount) -> bool {
    is_due(post.due, tip)
}

/// **Still able to land.** A record sent and not yet judged is offered
/// again only at a tip whose next block can still take it. Past its end
/// date every node refuses its reference: the bytes are dead, and the
/// record waits, with its reservation, for the scan to cover the end date
/// (`C3`), however far behind the scan is.
pub(super) fn can_land(reference_height: BlockHeight, tip: ChainCount) -> bool {
    can_still_land(reference_height, tip)
}

/// **Aged.** A post never sent has aged once it is due at `tip` and its
/// reference is no longer the canonical one for `tip` (BD-Q3 Rule 1): it is
/// signed again before it is offered.
pub(super) fn aged(post: &PendingBondPost, tip: ChainCount) -> bool {
    is_due(post.due, tip)
        && canonical_reference(tip).is_some_and(|reference| reference != post.reference_height)
}

/// **Release waits.** Whether the wait a release round's last not-ready
/// answer named has lifted, judged on the tick: at `epoch`, the settlement
/// epoch a release at this tip connects in, and at `tip`. The predicates
/// are consensus's and the producer's own, called, never restated as a
/// boundary (`release_cooldown.rs`). An unrecorded serving end lifts once
/// the ledger records the persona's serving end, `serving_end` (`C12`).
/// Any other held cause lifts only with a fresh reading, which clears it
/// (`records::note_reading`).
pub(super) fn release_wait_over(
    wait: Option<&ReleaseWait>,
    epoch: u64,
    tip: ChainCount,
    serving_end: Option<BlockHeight>,
) -> bool {
    match wait {
        None => true,
        Some(ReleaseWait::Cooldown { last_served }) => {
            shekyl_archival_retention::release_cooldown_elapsed(
                *last_served,
                epoch,
                shekyl_archival_retention::archival_params(),
            )
        }
        Some(ReleaseWait::LastPasses { served_until }) => tip.tip().is_some_and(|tip| {
            shekyl_archival_retention::last_passes_recorded(
                *served_until,
                tip,
                shekyl_archival_retention::SettlementSchedule::effective(),
            )
        }),
        Some(ReleaseWait::Held(HeldCause::ServingEndNotRecorded)) => serving_end.is_some(),
        Some(ReleaseWait::Held(_)) => false,
    }
}
