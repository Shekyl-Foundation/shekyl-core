// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake's cells (`STAKE_LIFECYCLE_TABLES.md` §6.1).

use shekyl_engine_state::pending_post_block::{OutcomeKind, RecordKind};
use shekyl_engine_state::UnfundedEnding;
use shekyl_types::BlockHeight;

use super::deliver::OpenEvent;
use super::effect::{Answer, Done, Effect, GatherShows, LedgerAsk, Refusal};
use super::event::{AskId, FundingBuild, GatherResult};
use super::save::{Subject, Undo};
use super::state::{BondPark, Open, OpenStake, Persona, Stage, State};
use super::Step;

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

fn persist(ask: AskId) -> Effect {
    Effect::Answer {
        ask,
        answer: Answer::Refused(Refusal::Persist),
    }
}

/// One delivery to `O`.
pub(super) fn step(state: &mut State, event: OpenEvent) -> Step {
    let open = std::mem::replace(&mut state.open, Open::None);
    match open {
        Open::None => none(state, event),
        Open::Gathering(stake) => gathering(state, stake, &event),
        Open::Building {
            stake,
            funding,
            park,
        } => building(state, stake, funding, park, event),
    }
}

/// `O0`.
fn none(state: &mut State, event: OpenEvent) -> Step {
    match event {
        OpenEvent::Stake {
            ask,
            stake,
            refusal,
        } => {
            if let Some(refusal) = refusal {
                return refuse(ask, refusal);
            }
            let prior_outcomes = state.wallet.outcomes.clone();
            state
                .wallet
                .replace_outcome(RecordKind::Post, &stake.persona);
            let opening = state.next.opening();
            state.open = Open::Gathering(OpenStake {
                stake: stake.clone(),
                opening,
                approved: true,
                need: None,
            });
            Step::save(
                Vec::new(),
                Subject {
                    plan: None,
                    commit: vec![
                        Effect::StartGather { opening, stake },
                        answer(ask, Done::Saved { opening }),
                    ],
                    undo: Undo {
                        open: Some(Open::None),
                        outcomes: Some(prior_outcomes),
                        effects: vec![persist(ask)],
                        ..Undo::default()
                    },
                },
            )
        }
        OpenEvent::Confirm { ask, .. }
        | OpenEvent::Cancel { ask, .. }
        | OpenEvent::Unstake { ask } => refuse(ask, Refusal::Stage),
        // Nothing open to load or close, and a late result of an ended
        // opening (`SLO-C4`).
        OpenEvent::Load | OpenEvent::Close | OpenEvent::Gathered { .. } => Step::none(),
        OpenEvent::FundingBuilt { funding, .. } => {
            Step::effects(vec![Effect::EndFunding { funding }])
        }
        OpenEvent::Poke => Step::defect("poke delivered with no open stake"),
        OpenEvent::Ledger { .. } => Step::defect("a bond park answered with no open stake"),
    }
}

/// `O1 Gathering{approved}`.
fn gathering(state: &mut State, open: OpenStake, event: &OpenEvent) -> Step {
    let opening = open.opening;
    match event {
        OpenEvent::Stake { ask, .. } => {
            state.open = Open::Gathering(open);
            refuse(*ask, Refusal::BondInFlight)
        }
        OpenEvent::Confirm {
            ask,
            opening: seen,
            amount,
        } => {
            let prior = open.clone();
            if *seen != opening {
                state.open = Open::Gathering(open);
                return refuse(*ask, Refusal::Superseded);
            }
            if let Some(need) = open.need.filter(|need| amount < need) {
                state.open = Open::Gathering(open);
                return refuse(*ask, Refusal::AmountCannotBond { need });
            }
            let mut agreed = open;
            agreed.stake.amount = *amount;
            agreed.approved = true;
            state.open = Open::Gathering(agreed);
            Step::save(
                Vec::new(),
                Subject {
                    plan: None,
                    // The agreement is shown once it is saved: until then
                    // the stake still asks for it.
                    commit: vec![
                        Effect::GatherShows {
                            opening,
                            shows: GatherShows::Agreed,
                        },
                        Effect::PokeGather { opening },
                        answer(*ask, Done::Agreed),
                    ],
                    undo: Undo {
                        open: Some(Open::Gathering(prior)),
                        effects: vec![persist(*ask)],
                        ..Undo::default()
                    },
                },
            )
        }
        OpenEvent::Cancel { ask, synced } => {
            let Some(at) = synced else {
                state.open = Open::Gathering(open);
                return refuse(*ask, Refusal::NotSynced);
            };
            end_unfunded(
                state,
                open,
                UnfundedEnding::Cancelled,
                *at,
                vec![Effect::EndGather { opening }],
                Some(*ask),
            )
        }
        OpenEvent::Unstake { ask } => {
            state.open = Open::Gathering(open);
            refuse(*ask, Refusal::Stage)
        }
        OpenEvent::Load => {
            let stake = open.stake.clone();
            state.open = Open::Gathering(open);
            Step::effects(vec![Effect::StartGather { opening, stake }])
        }
        OpenEvent::Close => {
            state.open = Open::Gathering(open);
            Step::effects(vec![Effect::EndGather { opening }])
        }
        OpenEvent::Poke => {
            state.open = Open::Gathering(open);
            Step::effects(vec![Effect::PokeGather { opening }])
        }
        OpenEvent::Gathered {
            opening: seen,
            result,
            at,
        } if *seen == opening => gathered(state, open, *result, *at),
        // Another opening's result (`SLO-C4`).
        OpenEvent::Gathered { .. } => {
            state.open = Open::Gathering(open);
            Step::none()
        }
        OpenEvent::FundingBuilt { funding, .. } => {
            state.open = Open::Gathering(open);
            Step::effects(vec![Effect::EndFunding { funding: *funding }])
        }
        OpenEvent::Ledger { .. } => {
            state.open = Open::Gathering(open);
            Step::defect("a bond park answered while gathering")
        }
    }
}

/// `G1` and `G2` of this opening at `O1`.
fn gathered(state: &mut State, mut open: OpenStake, result: GatherResult, at: BlockHeight) -> Step {
    let opening = open.opening;
    match result {
        GatherResult::Held {
            need,
            funds_returning,
            claimed,
        } => {
            open.need = Some(need);
            if !open.approved || need > open.stake.amount {
                open.approved = false;
                state.open = Open::Gathering(open);
                return Step::effects(vec![Effect::GatherShows {
                    opening,
                    shows: GatherShows::NeedsAgreement { need },
                }]);
            }
            if funds_returning {
                state.open = Open::Gathering(open);
                return Step::effects(vec![Effect::GatherShows {
                    opening,
                    shows: GatherShows::FundsReturning,
                }]);
            }
            let funding = state.next.funding();
            let stake = open.stake.clone();
            state.open = Open::Building {
                stake: open,
                funding,
                park: None,
            };
            // The gather waits for the funding's answer: it is ended here,
            // and started again if the funding does not end the opening.
            Step::effects(vec![
                Effect::EndGather { opening },
                Effect::StartFunding {
                    funding,
                    opening,
                    stake,
                    need,
                    claimed,
                },
            ])
        }
        // Written at the tip, as `F2`'s ending is. The scan's frontier is
        // absent until its first sweep, and an ending takes no height of 0
        // in its place.
        GatherResult::Unheld => end_unfunded(
            state,
            open,
            UnfundedEnding::Unheld,
            at,
            vec![Effect::EndGather { opening }],
            None,
        ),
    }
}

/// `O2 Building{approved}`.
fn building(
    state: &mut State,
    open: OpenStake,
    funding: super::event::FundingId,
    park: Option<BondPark>,
    event: OpenEvent,
) -> Step {
    let opening = open.opening;
    let parked = park.is_some();
    let keep = |state: &mut State, open: OpenStake, park: Option<BondPark>| {
        state.open = Open::Building {
            stake: open,
            funding,
            park,
        };
    };
    match event {
        OpenEvent::Stake { ask, .. } => {
            keep(state, open, park);
            refuse(ask, Refusal::BondInFlight)
        }
        // While the bond record is parked, the stake is the ledger's to
        // record (§6.0).
        OpenEvent::Confirm { ask, .. }
        | OpenEvent::Cancel { ask, .. }
        | OpenEvent::Unstake { ask }
            if parked =>
        {
            keep(state, open, park);
            refuse(ask, Refusal::Stage)
        }
        OpenEvent::Confirm {
            ask,
            opening: seen,
            amount,
        } => {
            if seen != opening {
                keep(state, open, park);
                return refuse(ask, Refusal::Superseded);
            }
            if let Some(need) = open.need.filter(|need| amount < *need) {
                keep(state, open, park);
                return refuse(ask, Refusal::AmountCannotBond { need });
            }
            // The funding was built for the old terms: the gather prices it
            // again.
            let prior = open.clone();
            let mut agreed = open;
            agreed.stake.amount = amount;
            agreed.approved = true;
            let stake = agreed.stake.clone();
            state.open = Open::Gathering(agreed);
            Step::save(
                vec![Effect::EndFunding { funding }],
                Subject {
                    plan: None,
                    commit: vec![
                        Effect::StartGather {
                            opening,
                            stake: stake.clone(),
                        },
                        answer(ask, Done::Agreed),
                    ],
                    undo: Undo {
                        open: Some(Open::Gathering(prior.clone())),
                        effects: vec![
                            Effect::StartGather {
                                opening,
                                stake: prior.stake,
                            },
                            persist(ask),
                        ],
                        ..Undo::default()
                    },
                },
            )
        }
        OpenEvent::Cancel { ask, synced } => {
            let Some(at) = synced else {
                keep(state, open, park);
                return refuse(ask, Refusal::NotSynced);
            };
            // Cancel while a funding builds: the built funding is discarded
            // when it arrives.
            end_unfunded(
                state,
                open,
                UnfundedEnding::Cancelled,
                at,
                vec![Effect::EndFunding { funding }],
                Some(ask),
            )
        }
        OpenEvent::Unstake { ask } => {
            keep(state, open, park);
            refuse(ask, Refusal::Stage)
        }
        OpenEvent::Load => {
            keep(state, open, park);
            Step::defect("a load delivered while a funding builds")
        }
        OpenEvent::Close => {
            keep(state, open, park);
            Step::effects(vec![Effect::EndFunding { funding }])
        }
        OpenEvent::Poke => {
            keep(state, open, park);
            Step::none()
        }
        OpenEvent::Gathered { opening: seen, .. } => {
            keep(state, open, park);
            if seen == opening {
                Step::defect("a gather answered while its funding builds")
            } else {
                Step::none()
            }
        }
        OpenEvent::FundingBuilt {
            funding: built,
            result,
            at,
        } => {
            if built != funding || parked {
                keep(state, open, park);
                return Step::effects(vec![Effect::EndFunding { funding: built }]);
            }
            match result {
                FundingBuild::Built { plan } => {
                    let slot = plan.p_slot;
                    keep(state, open, Some(BondPark { plan }));
                    Step::effects(vec![Effect::Ledger {
                        slot,
                        ask: LedgerAsk::RecordBond,
                    }])
                }
                FundingBuild::Short => end_unfunded(
                    state,
                    open,
                    UnfundedEnding::BalanceShort,
                    at,
                    Vec::new(),
                    None,
                ),
                // As a refused bond park: the round ends and the gather
                // prices the stake again. No limit: nothing is reserved
                // while it gathers, and the owner can cancel.
                FundingBuild::Failed { wait } => {
                    let stake = open.stake.clone();
                    state.open = Open::Gathering(open);
                    // The gather starts before the reason is shown on it.
                    Step::effects(vec![
                        Effect::EndFunding { funding },
                        Effect::StartGather { opening, stake },
                        Effect::GatherShows {
                            opening,
                            shows: GatherShows::Waiting(wait),
                        },
                    ])
                }
            }
        }
        OpenEvent::Ledger { ok } => {
            let Some(BondPark { plan }) = park else {
                keep(state, open, park);
                return Step::defect("a bond park answered with none parked");
            };
            if !ok {
                // Discard the built funding; the gather prices it again.
                let stake = open.stake.clone();
                state.open = Open::Gathering(open);
                return Step::effects(vec![
                    Effect::EndFunding { funding },
                    Effect::StartGather { opening, stake },
                ]);
            }
            plan_save(state, open, funding, plan)
        }
    }
}

/// The plan's file save, over the unfunded stake (§6.0). Its commit submits
/// the funding; the open stake is `O0` and the persona `P1` from here.
fn plan_save(
    state: &mut State,
    open: OpenStake,
    funding: super::event::FundingId,
    plan: shekyl_engine_state::pending_post_block::PendingBondPlan,
) -> Step {
    let slot = plan.p_slot;
    let opening = open.opening;
    let prior_stake = open.stake.clone();
    let prior_persona = state.personas.get(&slot).cloned();
    state.personas.insert(
        slot,
        Persona {
            id: plan.persona,
            stage: Stage::Unresolved {
                plan,
                funding: Some(funding),
                resent: false,
            },
            park: None,
            claims_read: None,
            reading: None,
            zero_kept: None,
            release_wait: None,
        },
    );
    state.open = Open::None;
    Step::save(
        Vec::new(),
        Subject {
            plan: Some(slot),
            commit: vec![Effect::SubmitFunding { funding, slot }],
            undo: Undo {
                open: Some(Open::Gathering(open)),
                persona: Some((slot, prior_persona)),
                effects: vec![
                    Effect::EndFunding { funding },
                    Effect::StartGather {
                        opening,
                        stake: prior_stake,
                    },
                ],
                ..Undo::default()
            },
        },
    )
}

/// End the unfunded stake with its outcome written, in one save. Its commit
/// answers `ask`, if one asked; its undo puts the stake back and starts its
/// gather again.
fn end_unfunded(
    state: &mut State,
    open: OpenStake,
    ending: UnfundedEnding,
    at: BlockHeight,
    now: Vec<Effect>,
    ask: Option<AskId>,
) -> Step {
    let prior_outcomes = state.wallet.outcomes.clone();
    let opening = open.opening;
    state.wallet.end(
        RecordKind::Post,
        open.stake.persona,
        OutcomeKind::from(ending),
        at,
        false,
    );
    let stake = open.stake.clone();
    state.open = Open::None;
    let mut commit = Vec::new();
    let mut undo_effects = vec![Effect::StartGather { opening, stake }];
    if let Some(ask) = ask {
        commit.push(answer(ask, Done::Cancelled));
        undo_effects.push(persist(ask));
    }
    Step::save(
        now,
        Subject {
            plan: None,
            commit,
            undo: Undo {
                open: Some(Open::Gathering(open)),
                outcomes: Some(prior_outcomes),
                effects: undo_effects,
                ..Undo::default()
            },
        },
    )
}
