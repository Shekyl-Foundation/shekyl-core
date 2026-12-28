// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A persona's records: the claim, the drain and the release share one
//! machine (`STAKE_LIFECYCLE_TABLES.md` §6.3).

use shekyl_engine_state::pending_post_block::{
    record_was_sent, EndDateDisposition, PendingPostState,
};
use shekyl_types::{BlockHeight, PSlot};

use super::deliver::RecordEvent;
use super::effect::{Effect, RoundKind};
use super::event::{NodeAnswer, ProofResult};
use super::save::{Subject, Undo};
use super::state::{Heard, Kind, Record, Sealed, State};
use super::Step;

/// One delivery to the record of `kind` at `slot`.
pub(super) fn step(state: &mut State, slot: PSlot, kind: Kind, event: RecordEvent) -> Step {
    let key = (slot, kind);
    match state.records.get(&key).cloned() {
        None => absent(state, slot, kind, event),
        Some(Record::Proving { round, reserved }) => {
            proving(state, slot, kind, round, &reserved, event)
        }
        Some(Record::Sealed(sealed)) => sealed_record(state, slot, kind, sealed, &event),
    }
}

/// A change to one record, saved; the undo puts `prior` back.
fn save(
    slot: PSlot,
    kind: Kind,
    prior: Option<Record>,
    prior_outcomes: Option<Vec<shekyl_engine_state::pending_post_block::StakingOutcome>>,
    commit: Vec<Effect>,
) -> Step {
    Step::save(
        Vec::new(),
        Subject {
            plan: None,
            stops_a_send: false,
            commit,
            undo: Undo {
                record: Some(((slot, kind), prior)),
                outcomes: prior_outcomes,
                ..Undo::default()
            },
        },
    )
}

/// `R0`.
fn absent(state: &mut State, slot: PSlot, kind: Kind, event: RecordEvent) -> Step {
    match event {
        RecordEvent::Start { reserved } => {
            let round = state.next.round();
            state.records.insert(
                (slot, kind),
                Record::Proving {
                    round,
                    reserved: reserved.clone(),
                },
            );
            Step::effects(vec![
                Effect::AskReference { round },
                Effect::StartRound {
                    round,
                    slot,
                    what: RoundKind::Record { kind, reserved },
                },
            ])
        }
        // An answer or a result for something no longer offered (`SLO-C4`).
        RecordEvent::Answered { .. }
        | RecordEvent::Proved { .. }
        | RecordEvent::Reference { .. }
        | RecordEvent::Close => Step::none(),
        RecordEvent::Settled | RecordEvent::EndDate { .. } | RecordEvent::Select { .. } => {
            Step::defect("tick evidence for a record that does not exist")
        }
    }
}

/// `R1 Proving`.
fn proving(
    state: &mut State,
    slot: PSlot,
    kind: Kind,
    round: super::event::RoundId,
    reserved: &[shekyl_types::GlobalOutputIndex],
    event: RecordEvent,
) -> Step {
    match event {
        RecordEvent::Proved {
            round: seen,
            result,
        } if seen == round => match result {
            ProofResult::Signed {
                tx_bytes,
                reference_height,
                spent,
            } => {
                let Some(persona) = state.personas.get(&slot).map(|p| p.id) else {
                    return Step::defect("a record proved for a persona the owner does not hold");
                };
                if spent.is_empty() || !spent.iter().all(|g| reserved.contains(g)) {
                    // The round spent an output it was not given: nothing is
                    // sealed or sent, and the reservation is released.
                    state.records.remove(&(slot, kind));
                    return Step::defect("a record's round spent outside its reservation");
                }
                let at = state.wallet.tip;
                let prior_outcomes = state.wallet.outcomes.clone();
                state.wallet.replace_outcome(kind.record_kind(), &persona);
                state.records.insert(
                    (slot, kind),
                    Record::Sealed(Sealed {
                        persona,
                        tx_bytes: tx_bytes.clone(),
                        gindexes: spent,
                        state: PendingPostState::Dispatched { at, attempts: 1 },
                        reference_height,
                        terminal: None,
                        heard: Some(Heard::Unjudged),
                    }),
                );
                // The commit submits; the undo releases the reservation.
                save(
                    slot,
                    kind,
                    None,
                    Some(prior_outcomes),
                    vec![Effect::Submit {
                        slot,
                        kind: kind.record_kind(),
                        tx_bytes,
                        delay: shekyl_types::BlockCount::from_raw(0),
                    }],
                )
            }
            // The round did not make a record: release, and the next tick
            // that owes it starts again.
            // The claim's reading: nothing to claim on the chain read in
            // `read_in`. Claims first compares it (§6.6); nothing is sealed.
            ProofResult::NoneOwed { read_in } => {
                state.records.remove(&(slot, kind));
                if kind != Kind::Claim {
                    return Step::defect("a drain or a release round answered as a claim's");
                }
                if let Some(persona) = state.personas.get_mut(&slot) {
                    persona.claims_read =
                        Some(persona.claims_read.map_or(read_in, |r| r.max(read_in)));
                }
                Step::none()
            }
            ProofResult::Wait(_)
            | ProofResult::Gap(_)
            | ProofResult::Unbondable
            | ProofResult::Failed => {
                state.records.remove(&(slot, kind));
                Step::none()
            }
        },
        RecordEvent::Reference { round: seen, block } if seen == round => {
            Step::effects(vec![Effect::HandReference { round, block }])
        }
        // Another round's result or reference, or an answer to nothing sent.
        RecordEvent::Proved { .. }
        | RecordEvent::Reference { .. }
        | RecordEvent::Answered { .. } => Step::none(),
        RecordEvent::Close => {
            state.records.remove(&(slot, kind));
            Step::effects(vec![Effect::EndRound { round }])
        }
        RecordEvent::Start { .. } => {
            Step::defect("a second round of a live record (one live record per kind)")
        }
        RecordEvent::Settled | RecordEvent::EndDate { .. } | RecordEvent::Select { .. } => {
            Step::defect("tick evidence for a record that is not sealed")
        }
    }
}

/// `R3 Offered`, `R4 Admitted`, `R5 Refused`.
fn sealed_record(
    state: &mut State,
    slot: PSlot,
    kind: Kind,
    mut sealed: Sealed,
    event: &RecordEvent,
) -> Step {
    let prior = Some(Record::Sealed(sealed.clone()));
    let admitted = sealed.heard == Some(Heard::Admitted);
    let refused = sealed.refused();
    match event {
        RecordEvent::Answered { answer } if !admitted && !refused => match answer {
            NodeAnswer::Admitted => {
                sealed.heard = Some(Heard::Admitted);
                state.records.insert((slot, kind), Record::Sealed(sealed));
                Step::none()
            }
            NodeAnswer::Unjudged => {
                sealed.heard = Some(Heard::Unjudged);
                state.records.insert((slot, kind), Record::Sealed(sealed));
                Step::none()
            }
            NodeAnswer::Refused(cause) => {
                sealed.terminal = Some(*cause);
                state.records.insert((slot, kind), Record::Sealed(sealed));
                save(slot, kind, prior, None, Vec::new())
            }
            // Not admitted: nothing can land. Remove the record and release
            // its inputs, for all three kinds alike (`SLO-C6`).
            NodeAnswer::OtherPersona | NodeAnswer::NotSent => {
                state.records.remove(&(slot, kind));
                save(slot, kind, prior, None, Vec::new())
            }
        },
        // The record is no longer offered.
        RecordEvent::Answered { .. } => Step::none(),
        RecordEvent::Settled => {
            state.records.remove(&(slot, kind));
            save(slot, kind, prior, None, Vec::new())
        }
        RecordEvent::EndDate { disposition, at } => {
            end_date(state, slot, kind, &sealed, prior, *disposition, *at)
        }
        RecordEvent::Select { delay, tip: _ } => {
            if admitted || refused || sealed.heard != Some(Heard::Unjudged) {
                // Offered in an earlier session, or answered: never again;
                // its end date settles it.
                return Step::none();
            }
            if let PendingPostState::Dispatched { attempts, .. } = &mut sealed.state {
                *attempts = attempts.saturating_add(1);
            }
            let tx_bytes = sealed.tx_bytes.clone();
            state.records.insert((slot, kind), Record::Sealed(sealed));
            save(
                slot,
                kind,
                prior,
                None,
                vec![Effect::Submit {
                    slot,
                    kind: kind.record_kind(),
                    tx_bytes,
                    delay: *delay,
                }],
            )
        }
        RecordEvent::Proved { .. } | RecordEvent::Reference { .. } | RecordEvent::Close => {
            Step::none()
        }
        RecordEvent::Start { .. } => {
            Step::defect("a second round of a live record (one live record per kind)")
        }
    }
}

/// `C3` on a sealed record: remove it with its outcome.
fn end_date(
    state: &mut State,
    slot: PSlot,
    kind: Kind,
    sealed: &Sealed,
    prior: Option<Record>,
    disposition: EndDateDisposition,
    at: BlockHeight,
) -> Step {
    match disposition {
        EndDateDisposition::Release(outcome) => {
            let prior_outcomes = state.wallet.outcomes.clone();
            state.wallet.end(
                kind.record_kind(),
                sealed.persona,
                outcome,
                at,
                record_was_sent(sealed.state, sealed.terminal),
            );
            state.records.remove(&(slot, kind));
            save(slot, kind, prior, Some(prior_outcomes), Vec::new())
        }
        EndDateDisposition::Settled => {
            state.records.remove(&(slot, kind));
            save(slot, kind, prior, None, Vec::new())
        }
        EndDateDisposition::Hold => Step::defect("a record's end date held like a post"),
    }
}
