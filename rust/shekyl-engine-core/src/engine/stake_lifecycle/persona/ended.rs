// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A persona's cells once bonded or ended, `P8` to `P14`, and the ledger
//! park (`STAKE_LIFECYCLE_TABLES.md` §6.2, §6.0).

use super::*;

/// `P8 Bonded`.
pub(super) fn bonded(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    event: &PersonaEvent,
) -> Step {
    match event {
        // `D5` reaches only a persona parked for it.
        PersonaEvent::ScanRetired { .. } => cannot_arise("a scan's answer reaches its park only"),
        // `C12` reaches a stopped persona only.
        PersonaEvent::ServingEnded { .. } => {
            cannot_arise("only a stopped persona's serving end is recorded")
        }
        // `C13`: the ledger holds this persona's stop, and the owner did not
        // hear it saved (the save was not confirmed, or its answer was
        // lost). The ledger owns the stop: the persona is stopped, as a
        // load reads it, and serves no more. No one waits for an answer.
        PersonaEvent::StopSaved => {
            set_stage(state, slot, Stage::Stopped);
            Step::effects(end_serving(state, slot))
        }
        PersonaEvent::Unstake { ask, .. } => {
            if let Some(p) = state.personas.get_mut(&slot) {
                p.park = Some(PersonaPark::Stop { ask: *ask });
            }
            Step::effects(vec![Effect::Ledger {
                slot,
                ask: LedgerAsk::RecordStop,
            }])
        }
        // A final zero while serving (`SLO-C11`).
        PersonaEvent::ZeroJudged { kept, verdict, at } => {
            zero_judged(state, slot, persona, *kept, *verdict, *at)
        }
        PersonaEvent::ServingDown { .. }
        | PersonaEvent::Close
        | PersonaEvent::Fate { .. }
        | PersonaEvent::Fates
        | PersonaEvent::Retired
        | PersonaEvent::NoCoins
        | PersonaEvent::SpentElsewhere { .. } => Step::none(),
        PersonaEvent::Released
        | PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("a bonded persona has no post and no park"),
    }
}

/// `P10 Stopped`.
pub(super) fn stopped(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    event: &PersonaEvent,
) -> Step {
    match event {
        // `D5` reaches only a persona parked for it.
        PersonaEvent::ScanRetired { .. } => cannot_arise("a scan's answer reaches its park only"),
        PersonaEvent::Unstake { ask, .. } => refuse(*ask, Refusal::ExitInProgress),
        PersonaEvent::ZeroJudged { kept, verdict, at } => {
            zero_judged(state, slot, persona, *kept, *verdict, *at)
        }
        // The release confirmed and paid the exit keys: no persona drain
        // starts.
        PersonaEvent::Released => {
            set_stage(state, slot, Stage::Exited);
            Step::none()
        }
        // The host is down: its serving ended at the tick's tip, the block
        // the last passes' wait is measured from (`C12`).
        PersonaEvent::ServingEnded { tip } => {
            Step::effects(vec![Effect::RecordServingEnd { slot, tip: *tip }])
        }
        // `C13` reaches a bonded persona only.
        PersonaEvent::StopSaved => cannot_arise("only a bonded persona's saved stop is read"),
        PersonaEvent::ServingDown { .. }
        | PersonaEvent::Close
        | PersonaEvent::Fate { .. }
        | PersonaEvent::Fates
        | PersonaEvent::Retired
        | PersonaEvent::NoCoins
        | PersonaEvent::SpentElsewhere { .. } => Step::none(),
        PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("a stopped persona has no post and no park"),
    }
}

/// `P11 Exited`.
pub(super) fn exited(
    state: &mut State,
    slot: PSlot,
    _persona: Persona,
    event: &PersonaEvent,
) -> Step {
    match event {
        // `D5` reaches only a persona parked for it.
        PersonaEvent::ScanRetired { .. } => cannot_arise("a scan's answer reaches its park only"),
        // `C12` reaches a stopped persona only.
        PersonaEvent::ServingEnded { .. } => {
            cannot_arise("only a stopped persona's serving end is recorded")
        }
        // `C13` reaches a bonded persona only.
        PersonaEvent::StopSaved => cannot_arise("only a bonded persona's saved stop is read"),
        PersonaEvent::Unstake { ask, .. } => refuse(*ask, Refusal::ExitInProgress),
        PersonaEvent::NoCoins => {
            set_stage(state, slot, Stage::Drained(Drained::Released));
            Step::none()
        }
        PersonaEvent::ServingDown { .. }
        | PersonaEvent::Close
        | PersonaEvent::Fate { .. }
        | PersonaEvent::Fates
        | PersonaEvent::Retired
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::SpentElsewhere { .. } => Step::none(),
        PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("an exited persona has no post and no park"),
    }
}

/// `P12 Ended`.
pub(super) fn ended_plan(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    mut ended: EndedPlan,
    event: PersonaEvent,
) -> Step {
    match event {
        // `D5` reaches only a persona parked for it.
        PersonaEvent::ScanRetired { .. } => cannot_arise("a scan's answer reaches its park only"),
        // `C12` reaches a stopped persona only.
        PersonaEvent::ServingEnded { .. } => {
            cannot_arise("only a stopped persona's serving end is recorded")
        }
        // `C13` reaches a bonded persona only.
        PersonaEvent::StopSaved => cannot_arise("only a bonded persona's saved stop is read"),
        PersonaEvent::Unstake { ask, .. } => refuse(ask, Refusal::ExitInProgress),
        PersonaEvent::FundingFound {
            gindexes,
            funded_through,
        } => {
            if ended.awaiting_funding.is_none() {
                return Step::none();
            }
            ended.funding_gindexes = gindexes;
            ended.funded_through = ended.funded_through.max(funded_through);
            ended.awaiting_funding = None;
            set_stage(state, slot, Stage::Ended(ended));
            Change::new(slot, persona).save()
        }
        PersonaEvent::Fate {
            fate: FundingFateSeen::Unfunded,
            ..
        } => {
            if ended.awaiting_funding.is_none() {
                return Step::none();
            }
            ended.awaiting_funding = None;
            set_stage(state, slot, Stage::Ended(ended));
            Change::new(slot, persona).save()
        }
        PersonaEvent::NoCoins => {
            set_stage(state, slot, Stage::Drained(Drained::Plan(ended)));
            Step::none()
        }
        PersonaEvent::Fates => match ended.awaiting_funding {
            Some(tx) => Step::effects(vec![Effect::AskFates {
                sends: vec![(slot, tx)],
            }]),
            None => Step::none(),
        },
        PersonaEvent::Fate { .. }
        | PersonaEvent::ServingDown { .. }
        | PersonaEvent::Close
        | PersonaEvent::Retired
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::SpentElsewhere { .. } => Step::none(),
        PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("an ended plan has no post and no park"),
    }
}

/// `P13 Slashed`.
pub(super) fn slashed(
    state: &mut State,
    slot: PSlot,
    _persona: Persona,
    exit: SlashedExit,
    event: &PersonaEvent,
) -> Step {
    match event {
        // `D5` reaches only a persona parked for it.
        PersonaEvent::ScanRetired { .. } => cannot_arise("a scan's answer reaches its park only"),
        // `C12` reaches a stopped persona only.
        PersonaEvent::ServingEnded { .. } => {
            cannot_arise("only a stopped persona's serving end is recorded")
        }
        // `C13` reaches a bonded persona only.
        PersonaEvent::StopSaved => cannot_arise("only a bonded persona's saved stop is read"),
        PersonaEvent::Unstake { ask, .. } => refuse(*ask, Refusal::ExitInProgress),
        PersonaEvent::NoCoins => {
            set_stage(state, slot, Stage::Drained(Drained::Slashed(exit)));
            Step::none()
        }
        PersonaEvent::Fate { .. }
        | PersonaEvent::Fates
        | PersonaEvent::ServingDown { .. }
        | PersonaEvent::Close
        | PersonaEvent::Retired
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::SpentElsewhere { .. } => Step::none(),
        PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("a slashed persona has no post and no park"),
    }
}

/// `P14 Drained`.
pub(super) fn drained_persona(
    state: &mut State,
    slot: PSlot,
    _persona: Persona,
    _drained: Drained,
    event: &PersonaEvent,
) -> Step {
    match event {
        // `D5` reaches only a persona parked for it.
        PersonaEvent::ScanRetired { .. } => cannot_arise("a scan's answer reaches its park only"),
        // `C12` reaches a stopped persona only.
        PersonaEvent::ServingEnded { .. } => {
            cannot_arise("only a stopped persona's serving end is recorded")
        }
        // `C13` reaches a bonded persona only.
        PersonaEvent::StopSaved => cannot_arise("only a bonded persona's saved stop is read"),
        // `C7`: retirable, as `admit` judges it. The owner orders the
        // retirement, and the persona scan records it first: each step is
        // durable before the next (Rick, 2027-01-01).
        PersonaEvent::NoCoins => match state.personas.get_mut(&slot) {
            Some(p) => {
                p.park = Some(PersonaPark::ScanRetire);
                Step::effects(vec![Effect::RecordRetirement {
                    slot,
                    persona: p.id,
                }])
            }
            None => cannot_arise("a delivered persona is in the state"),
        },
        // `C6`: the scan recorded a retirement a crash interrupted; the
        // ledger's finishes it.
        PersonaEvent::Retired => retire_in_ledger(state, slot),
        PersonaEvent::Unstake { ask, .. } => refuse(*ask, Refusal::ExitInProgress),
        PersonaEvent::Fate { .. }
        | PersonaEvent::Fates
        | PersonaEvent::ServingDown { .. }
        | PersonaEvent::Close
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::SpentElsewhere { .. } => Step::none(),
        PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("a drained persona has no post and no park"),
    }
}

/// A persona with a ledger ask in flight (`P9`, `P15`).
pub(super) fn parked(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    park: PersonaPark,
    event: PersonaEvent,
) -> Step {
    match (park, event) {
        (PersonaPark::Stop { ask }, PersonaEvent::Ledger { ok }) => {
            let p = state
                .personas
                .get_mut(&slot)
                .expect("the persona was read above");
            p.park = None;
            if !ok {
                return Step::effects(vec![Effect::Answer {
                    ask,
                    answer: Answer::Refused(Refusal::Ledger),
                }]);
            }
            p.stage = Stage::Stopped;
            // The persona never serves again this session. Claim rounds run
            // on (`SLO-C2`).
            let mut effects = end_serving(state, slot);
            effects.push(answer(ask, Done::Stopped));
            Step::effects(effects)
        }
        // `D5`: the scan recorded the retirement. The ledger's is next.
        (PersonaPark::ScanRetire, PersonaEvent::ScanRetired { recorded: true }) => {
            retire_in_ledger(state, slot)
        }
        // The scan recorded nothing: the persona is as it was, and the next
        // tick judges it again.
        (PersonaPark::ScanRetire, PersonaEvent::ScanRetired { recorded: false }) => {
            if let Some(p) = state.personas.get_mut(&slot) {
                p.park = None;
            }
            Step::none()
        }
        (PersonaPark::Stop { .. } | PersonaPark::Retire, PersonaEvent::ScanRetired { .. })
        | (PersonaPark::ScanRetire, PersonaEvent::Ledger { .. }) => {
            cannot_arise("an answer reaches the park that asked for it only")
        }
        (PersonaPark::Retire, PersonaEvent::Ledger { ok }) => {
            if !ok {
                if let Some(p) = state.personas.get_mut(&slot) {
                    p.park = None;
                }
                return Step::none();
            }
            // Drop the ended plan or the slashed exit with the persona, as
            // one file save.
            state.personas.remove(&slot);
            let mut prior = persona;
            prior.park = None;
            Change::new(slot, prior).save()
        }
        (
            PersonaPark::Stop { .. } | PersonaPark::ScanRetire | PersonaPark::Retire,
            PersonaEvent::Unstake { ask, .. },
        ) => refuse(ask, Refusal::ExitInProgress),
        // A tick is admitted as the parked stage, and nothing in it changes
        // a parked persona: a final zero seen while the stop is saved is
        // seen again by the next tick, at `P10`, and a retiring persona
        // waits for its commit.
        (PersonaPark::Stop { .. } | PersonaPark::ScanRetire | PersonaPark::Retire, _) => {
            Step::none()
        }
    }
}

/// `C11` on `P8` or `P10`: keep the reading the judgment kept, and note the
/// slash once it is final. The save's undo restores the persona as it was,
/// its kept reading included, so a failed save is judged again.
fn zero_judged(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    kept: Option<ChainAnchor>,
    verdict: SlashDepth,
    at: BlockHeight,
) -> Step {
    if verdict == SlashDepth::Final {
        return note_slashed(state, slot, persona, at);
    }
    if let Some(p) = state.personas.get_mut(&slot) {
        p.zero_kept = kept;
    }
    Step::none()
}

/// `P15`: park the ledger's retirement of the slot. Its `D1` wipes the
/// slot's keys and drops the persona's pending record in one file save.
fn retire_in_ledger(state: &mut State, slot: PSlot) -> Step {
    if let Some(p) = state.personas.get_mut(&slot) {
        p.park = Some(PersonaPark::Retire);
    }
    Step::effects(vec![Effect::Ledger {
        slot,
        ask: LedgerAsk::Retire,
    }])
}
