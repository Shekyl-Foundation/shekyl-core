// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A persona's cells (`STAKE_LIFECYCLE_TABLES.md` §6.2).

use shekyl_engine_state::pending_post_block::{
    EndedPlan, EntryGap, OutcomeKind, PendingBondPlan, PendingBondPost, PendingPostState,
    PlanEnding, PlanWait, RecordKind, SlashedExit,
};
use shekyl_types::{BlockHeight, ChainCount, PSlot};

use super::super::bond_plan::{is_due, past_max_wait, plan_due};
use super::super::daemon::synced_chain_facts::ChainAnchor;
use super::deliver::PersonaEvent;
use super::effect::{Answer, Done, Effect, LedgerAsk, Refusal, RoundKind};
use super::event::{AskId, FundingFateSeen, FundingSent, NodeAnswer, ProofResult};
use super::rules;
use super::save::{Subject, Undo};
use super::state::{Drained, Heard, Persona, PersonaPark, SentPost, Stage, State};
use super::zero::SlashDepth;
use super::Step;

mod bonding;
mod ended;

use self::bonding::*;
use self::ended::*;

fn refuse(ask: AskId, refusal: Refusal) -> Step {
    Step::effects(vec![Effect::Answer {
        ask,
        answer: Answer::Refused(refusal),
    }])
}

fn answer(ask: AskId, done: Done) -> Effect {
    Effect::Answer {
        ask,
        answer: Answer::Done(done),
    }
}

/// Why a stake that was never sent ended. `NeverLanded` is not in this set:
/// only a post's end date writes it, with the disposition's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnsentEnding {
    SpentElsewhere,
    Withdrawn,
    Unbondable,
    WaitedOut,
    Unfunded,
}

impl UnsentEnding {
    /// The drain label and the outcome the owner is told: one match, so a new
    /// reason names both.
    const fn parts(self) -> (PlanEnding, OutcomeKind) {
        match self {
            Self::SpentElsewhere => (PlanEnding::SpentElsewhere, OutcomeKind::SpentElsewhere),
            Self::Withdrawn => (PlanEnding::Withdrawn, OutcomeKind::Withdrawn),
            Self::Unbondable => (PlanEnding::Unbondable, OutcomeKind::Unbondable),
            Self::WaitedOut => (PlanEnding::WaitedOut, OutcomeKind::WaitedOut),
            Self::Unfunded => (PlanEnding::Unfunded, OutcomeKind::Unfunded),
        }
    }
}

/// The plan ending a post's end date leaves: a partly spent reservation is
/// spent elsewhere, anything else did not land.
fn released_post_ending(outcome: OutcomeKind) -> PlanEnding {
    match outcome {
        OutcomeKind::SpentElsewhere => PlanEnding::SpentElsewhere,
        OutcomeKind::Expired
        | OutcomeKind::Rejected(_)
        | OutcomeKind::EndedUnconfirmed(_)
        | OutcomeKind::Withdrawn
        | OutcomeKind::Unbondable
        | OutcomeKind::WaitedOut
        | OutcomeKind::Unfunded
        | OutcomeKind::Cancelled
        | OutcomeKind::Unheld
        | OutcomeKind::BalanceShort => PlanEnding::NeverLanded,
    }
}

/// A change to one persona, saved. `prior` is the persona as it was, which
/// the undo puts back; `ended` says the change wrote an outcome.
struct Change {
    slot: PSlot,
    prior: Persona,
    ended: Option<Vec<shekyl_engine_state::pending_post_block::StakingOutcome>>,
    active: Option<Option<PSlot>>,
    now: Vec<Effect>,
    commit: Vec<Effect>,
    undo: Vec<Effect>,
}

impl Change {
    fn new(slot: PSlot, prior: Persona) -> Self {
        Self {
            slot,
            prior,
            ended: None,
            active: None,
            now: Vec::new(),
            commit: Vec::new(),
            undo: Vec::new(),
        }
    }

    fn save(self) -> Step {
        Step::save(
            self.now,
            Subject {
                plan: None,
                commit: self.commit,
                undo: Undo {
                    persona: Some((self.slot, Some(self.prior))),
                    outcomes: self.ended,
                    active: self.active,
                    effects: self.undo,
                    ..Undo::default()
                },
            },
        )
    }
}

/// One delivery to the persona at `slot`. The persona exists: `admit`
/// delivers only to a persona it found.
pub(super) fn step(state: &mut State, slot: PSlot, event: PersonaEvent) -> Step {
    let Some(persona) = state.personas.get(&slot).cloned() else {
        return Step::defect("a delivery to a persona the owner does not hold");
    };
    if let PersonaEvent::Unstake {
        ask,
        refusal: Some(refusal),
        ..
    } = event
    {
        return refuse(ask, refusal);
    }
    // `F4` for a persona no longer at `P1` (its funding found, or ended,
    // since the submit began), or parked: the plan does not follow. The
    // submit is told so, and sends nothing under the new id, rather than
    // waiting for a save no one makes.
    if matches!(event, PersonaEvent::FundingRebound { .. })
        && (persona.park.is_some() || !matches!(persona.stage, Stage::Unresolved { .. }))
    {
        return Step::effects(vec![Effect::RebindSaved { slot, saved: false }]);
    }
    // A parked persona takes the park's answer, a tick as its parked stage,
    // and a refusal of anything that would change it (§6.0).
    if let Some(park) = persona.park.clone() {
        return parked(state, slot, persona, park, event);
    }
    match persona.stage.clone() {
        Stage::Unresolved {
            plan,
            funding,
            resent,
        } => unresolved(state, slot, persona, plan, funding, resent, event),
        Stage::Planned(plan) => planned(state, slot, persona, plan, &event),
        Stage::Proving {
            plan,
            round,
            started_at,
            due_at,
        } => proving(state, slot, persona, plan, round, started_at, due_at, event),
        Stage::Unsent(post) => unsent(state, slot, persona, post, &event),
        Stage::Resigning {
            post,
            round,
            started_at,
        } => resigning(state, slot, persona, post, round, started_at, event),
        Stage::Sent(sent) => sent_post(state, slot, persona, sent, &event),
        Stage::Bonded => bonded(state, slot, persona, &event),
        Stage::Stopped => stopped(state, slot, persona, &event),
        Stage::Exited => exited(state, slot, persona, &event),
        Stage::Ended(ended) => ended_plan(state, slot, persona, ended, event),
        Stage::Slashed(exit) => slashed(state, slot, persona, exit, &event),
        Stage::Drained(drained) => drained_persona(state, slot, persona, drained, &event),
    }
}

fn set_stage(state: &mut State, slot: PSlot, stage: Stage) {
    if let Some(persona) = state.personas.get_mut(&slot) {
        persona.stage = stage;
    }
}

/// End a waiting stake without a bond, saved: an [`EndedPlan`] takes its
/// place, its outcome is written, and the persona serves no more.
#[allow(clippy::too_many_arguments)]
fn end_waiting(
    state: &mut State,
    slot: PSlot,
    prior: Persona,
    ending: UnsentEnding,
    funding: (Vec<shekyl_types::GlobalOutputIndex>, BlockHeight),
    awaiting_funding: Option<shekyl_types::TxHash>,
    at: BlockHeight,
    ask: Option<AskId>,
) -> Step {
    let (plan_ending, outcome) = ending.parts();
    let ended = EndedPlan {
        p_slot: slot,
        persona: prior.id,
        ending: plan_ending,
        funding_gindexes: funding.0,
        funded_through: funding.1,
        awaiting_funding,
    };
    let prior_outcomes = state.wallet.outcomes.clone();
    state
        .wallet
        .end(RecordKind::Post, prior.id, outcome, at, false);
    set_stage(state, slot, Stage::Ended(ended));
    let mut change = Change::new(slot, prior);
    change.ended = Some(prior_outcomes);
    change.now.extend(end_serving(state, slot));
    if let Some(ask) = ask {
        // The user's withdrawal: a lost write would post the plan, so it
        // needs a confirmed one (`Subject::needs_confirmed`).
        change.commit.push(answer(ask, Done::Withdrawn));
        change.undo.push(Effect::Answer {
            ask,
            answer: Answer::Refused(Refusal::Persist),
        });
    }
    change.save()
}

/// End a plan without a bond.
fn end_plan(
    state: &mut State,
    slot: PSlot,
    prior: Persona,
    plan: &PendingBondPlan,
    ending: UnsentEnding,
    at: BlockHeight,
    ask: Option<AskId>,
) -> Step {
    // A plan still waiting for its funding leaves the send to be resolved,
    // unless the ending is that the send failed.
    let awaiting = (plan.funding_gindexes.is_empty() && ending != UnsentEnding::Unfunded)
        .then_some(plan.funding_tx);
    end_waiting(
        state,
        slot,
        prior,
        ending,
        (plan.funding_gindexes.clone(), plan.funded_through),
        awaiting,
        at,
        ask,
    )
}

/// End an unsent post without a bond.
fn end_unsent(
    state: &mut State,
    slot: PSlot,
    prior: Persona,
    post: &PendingBondPost,
    ending: UnsentEnding,
    at: BlockHeight,
) -> Step {
    end_waiting(
        state,
        slot,
        prior,
        ending,
        (post.funding_gindexes.clone(), post.funded_through),
        None,
        at,
        None,
    )
}

/// The persona serves no more this session.
fn end_serving(state: &mut State, slot: PSlot) -> Vec<Effect> {
    if state.wallet.active == Some(slot) {
        state.wallet.active = None;
    }
    vec![Effect::EndServing { slot }]
}

/// The judge ended a post at its end date: it ends without a bond, with
/// that outcome.
fn post_end_date(
    state: &mut State,
    slot: PSlot,
    prior: Persona,
    post: &PendingBondPost,
    outcome: OutcomeKind,
    at: BlockHeight,
) -> Step {
    let sent = shekyl_engine_state::pending_post_block::record_was_sent(post.state, post.terminal);
    let ended = EndedPlan {
        p_slot: slot,
        persona: prior.id,
        ending: released_post_ending(outcome),
        funding_gindexes: post.funding_gindexes.clone(),
        funded_through: post.funded_through,
        awaiting_funding: None,
    };
    let prior_outcomes = state.wallet.outcomes.clone();
    state
        .wallet
        .end(RecordKind::Post, prior.id, outcome, at, sent);
    set_stage(state, slot, Stage::Ended(ended));
    let mut change = Change::new(slot, prior);
    change.ended = Some(prior_outcomes);
    change.now = end_serving(state, slot);
    change.save()
}

/// Events the persona's stage cannot see: a defect, changing nothing.
fn cannot_arise(what: &'static str) -> Step {
    Step::defect(what)
}
