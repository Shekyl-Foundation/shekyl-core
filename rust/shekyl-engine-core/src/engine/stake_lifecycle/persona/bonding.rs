// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A persona's cells while its bond is in flight, `P1` to `P7`
//! (`STAKE_LIFECYCLE_TABLES.md` §6.2).

use super::*;

/// `P1 Unresolved`.
#[allow(clippy::too_many_arguments)]
pub(super) fn unresolved(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    mut plan: PendingBondPlan,
    funding: Option<super::super::event::FundingId>,
    resent: bool,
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
        PersonaEvent::Unstake { ask, at, .. } => {
            // A submit still in flight ends first; the send journal settles
            // one already under way, so the withdrawal never lands between
            // the record and the send.
            let mut step = end_plan(
                state,
                slot,
                persona,
                &plan,
                UnsentEnding::Withdrawn,
                at,
                Some(ask),
            );
            if let Some(funding) = funding {
                step.now.insert(0, Effect::EndFunding { funding });
            }
            step
        }
        // A funding whose submit is still running has no journal row yet,
        // and its settlement (`F3`) is its fate: nothing is asked.
        PersonaEvent::Fates if funding.is_some() => Step::none(),
        PersonaEvent::Fates => Step::effects(vec![Effect::AskFates {
            sends: vec![(slot, plan.funding_tx)],
        }]),
        PersonaEvent::FundingFound {
            gindexes,
            funded_through,
        } => {
            plan.funding_gindexes = gindexes;
            plan.funded_through = funded_through;
            set_stage(state, slot, Stage::Planned(plan));
            Change::new(slot, persona).save()
        }
        PersonaEvent::FundingRebound { funding_tx } => {
            plan.funding_tx = funding_tx;
            set_stage(
                state,
                slot,
                Stage::Unresolved {
                    plan,
                    funding,
                    resent,
                },
            );
            let mut change = Change::new(slot, persona);
            change
                .commit
                .push(Effect::RebindSaved { slot, saved: true });
            change.undo.push(Effect::RebindSaved { slot, saved: false });
            change.save()
        }
        PersonaEvent::FundingSettled { fate, at } => match fate {
            // `C4` may already have moved it to `P2`; this does not move it.
            // Still at `P1`, the submit is no longer in flight: the send
            // journal holds the send, and the next `fates` asks (`D3`).
            FundingSent::Sent | FundingSent::InFlight => {
                set_stage(
                    state,
                    slot,
                    Stage::Unresolved {
                        plan,
                        funding: None,
                        resent,
                    },
                );
                Step::none()
            }
            FundingSent::NotSent | FundingSent::NotFollowed => end_plan(
                state,
                slot,
                persona,
                &plan,
                UnsentEnding::Unfunded,
                at,
                None,
            ),
        },
        PersonaEvent::Fate { fate, at } => match fate {
            FundingFateSeen::Pending if !resent => {
                let tx = plan.funding_tx;
                set_stage(
                    state,
                    slot,
                    Stage::Unresolved {
                        plan,
                        funding,
                        resent: true,
                    },
                );
                Step::effects(vec![Effect::ResendFunding { slot, tx }])
            }
            FundingFateSeen::Pending | FundingFateSeen::Landed => Step::none(),
            FundingFateSeen::Unfunded => end_plan(
                state,
                slot,
                persona,
                &plan,
                UnsentEnding::Unfunded,
                at,
                None,
            ),
        },
        // `L2`, `L3`: a submit still in flight ends with the close, as at
        // a withdrawal: the wallet's close meets no funding half made. The
        // send journal settles one already under way, and the next open's
        // `fates` asks it.
        PersonaEvent::Close => funding.map_or_else(Step::none, |funding| {
            Step::effects(vec![Effect::EndFunding { funding }])
        }),
        // None can name a persona with no reserved funding.
        PersonaEvent::SpentElsewhere { .. }
        | PersonaEvent::Retired
        | PersonaEvent::NoCoins
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::ServingDown { .. } => Step::none(),
        PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => {
            cannot_arise("an unresolved plan has no post and no round")
        }
    }
}

/// `P2 Planned`.
pub(super) fn planned(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    mut plan: PendingBondPlan,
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
        PersonaEvent::Unstake { ask, at, .. } => end_plan(
            state,
            slot,
            persona,
            &plan,
            UnsentEnding::Withdrawn,
            *at,
            Some(*ask),
        ),
        PersonaEvent::SpentElsewhere { at } => end_plan(
            state,
            slot,
            persona,
            &plan,
            UnsentEnding::SpentElsewhere,
            *at,
            None,
        ),
        PersonaEvent::Due { tip, funding } => {
            // The plan's time, judged here from the live plan and the tip
            // (Rick, 2027-01-01): its due over its reserved funding; a plan
            // whose funding the scan does not hold has none (`C5` ends it).
            let Some(due_at) = plan_due(&plan, funding, state.wallet.reorg_depth) else {
                return Step::none();
            };
            let at = tip.tip().unwrap_or(BlockHeight::from_raw(0));
            let waited_out =
                plan.wait.is_some_and(PlanWait::is_limited) && past_max_wait(due_at, *tip);
            if waited_out {
                return end_plan(
                    state,
                    slot,
                    persona,
                    &plan,
                    UnsentEnding::WaitedOut,
                    at,
                    None,
                );
            }
            if !is_due(due_at, *tip) {
                return Step::none();
            }
            let other_serves = state.wallet.active.is_some_and(|active| active != slot);
            if other_serves {
                let changed = plan.wait != Some(PlanWait::PredecessorServing)
                    || plan.entry_gap != Some(EntryGap::AwaitingDrop);
                if !changed {
                    return Step::none();
                }
                plan.wait = Some(PlanWait::PredecessorServing);
                plan.entry_gap = Some(EntryGap::AwaitingDrop);
                set_stage(state, slot, Stage::Planned(plan));
                return Change::new(slot, persona).save();
            }
            // A gap that waits for another persona's stop is not reached;
            // a gap with its end is folded into the due.
            if plan.entry_gap == Some(EntryGap::AwaitingDrop) {
                return Step::none();
            }
            let round = state.next.round();
            state.wallet.active = Some(slot);
            set_stage(
                state,
                slot,
                Stage::Proving {
                    plan: plan.clone(),
                    round,
                    started_at: *tip,
                    due_at,
                },
            );
            Step::effects(vec![
                Effect::AskReference { round },
                Effect::StartRound {
                    round,
                    slot,
                    what: RoundKind::Post { plan },
                },
            ])
        }
        PersonaEvent::ServingDown { gap, tip } => {
            if plan.entry_gap != Some(EntryGap::AwaitingDrop) {
                return Step::none();
            }
            // The lane is down at open too, before the persona serving at
            // open has begun its host. A lane down is the drop this plan
            // waits for only once no persona serves: a gap given before
            // then would be spent before the real drop (SV-Q7).
            if state.wallet.active.is_some() {
                return Step::none();
            }
            plan.entry_gap = Some(EntryGap::Until(tip.saturating_add(*gap)));
            // It no longer waits on the other persona, only on its own
            // later due: the staking read stops saying another stake is
            // still served.
            if plan.wait == Some(PlanWait::PredecessorServing) {
                plan.wait = None;
            }
            set_stage(state, slot, Stage::Planned(plan));
            Change::new(slot, persona).save()
        }
        PersonaEvent::Fate { .. } | PersonaEvent::Fates | PersonaEvent::Close => Step::none(),
        PersonaEvent::Retired
        | PersonaEvent::NoCoins
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => {
            cannot_arise("a planned stake is not bonded, sent, proving or parked")
        }
    }
}

/// `P3 Proving`.
#[allow(clippy::too_many_arguments)]
pub(super) fn proving(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    plan: PendingBondPlan,
    round: super::super::event::RoundId,
    started_at: ChainCount,
    due_at: ChainCount,
    event: PersonaEvent,
) -> Step {
    // A save here ends the round, or follows its answer: its undo puts back
    // `P2`, which the next tick's `due` proves again, never `P3`, whose
    // round is gone.
    let mut persona = persona;
    persona.stage = Stage::Planned(plan.clone());
    match event {
        // `D5` reaches only a persona parked for it.
        PersonaEvent::ScanRetired { .. } => cannot_arise("a scan's answer reaches its park only"),
        // `C12` reaches a stopped persona only.
        PersonaEvent::ServingEnded { .. } => {
            cannot_arise("only a stopped persona's serving end is recorded")
        }
        // `C13` reaches a bonded persona only.
        PersonaEvent::StopSaved => cannot_arise("only a bonded persona's saved stop is read"),
        PersonaEvent::Unstake { ask, at, .. } => {
            // The prover skips the proof if it has not started; a late answer
            // is dropped (`SLO-C1`, `SLO-C4`).
            let mut step = end_plan(
                state,
                slot,
                persona,
                &plan,
                UnsentEnding::Withdrawn,
                at,
                Some(ask),
            );
            step.now.insert(0, Effect::EndRound { round });
            step
        }
        PersonaEvent::Proved {
            round: seen,
            result,
            tip,
            at,
        } => {
            if seen != round {
                return Step::none();
            }
            match result {
                ProofResult::Signed {
                    tx_bytes,
                    reference_height,
                    spent,
                } => {
                    if !same_inputs(&spent, &plan.funding_gindexes) {
                        set_stage(state, slot, Stage::Planned(plan));
                        return Step::defect("a post's round spent other than its plan's funding");
                    }
                    if tip != started_at {
                        // The tip moved while it was proved: the next tick
                        // signs again.
                        set_stage(state, slot, Stage::Planned(plan));
                        return Step::none();
                    }
                    let post = PendingBondPost {
                        p_slot: slot,
                        persona: persona.id,
                        tx_bytes,
                        posture: plan.posture.clone(),
                        due: due_at,
                        funded_through: plan.funded_through,
                        funding_gindexes: plan.funding_gindexes.clone(),
                        state: PendingPostState::Pending,
                        reference_height,
                        terminal: None,
                        wait: None,
                    };
                    set_stage(state, slot, Stage::Unsent(post));
                    // The undo is `P2`, the plan with its reservation.
                    Change::new(slot, persona).save()
                }
                ProofResult::Wait(wait) => plan_waits(state, slot, persona, plan, wait),
                ProofResult::Unbondable => end_plan(
                    state,
                    slot,
                    persona,
                    &plan,
                    UnsentEnding::Unbondable,
                    at,
                    None,
                ),
                ProofResult::Failed => {
                    plan_waits(state, slot, persona, plan, PlanWait::AssemblyFailed)
                }
                ProofResult::NoneOwed { .. } | ProofResult::NotReady(_) => {
                    set_stage(state, slot, Stage::Planned(plan));
                    cannot_arise("a post's round answered as a claim's or a release's")
                }
            }
        }
        PersonaEvent::Reference { round: seen, block } if seen == round => {
            Step::effects(vec![Effect::HandReference { round, block }])
        }
        PersonaEvent::Reference { .. } => Step::none(),
        PersonaEvent::SpentElsewhere { at } => {
            let mut step = end_plan(
                state,
                slot,
                persona,
                &plan,
                UnsentEnding::SpentElsewhere,
                at,
                None,
            );
            step.now.insert(0, Effect::EndRound { round });
            step
        }
        PersonaEvent::Close => {
            set_stage(state, slot, Stage::Planned(plan));
            Step::effects(vec![Effect::EndRound { round }])
        }
        PersonaEvent::ServingDown { .. } | PersonaEvent::Fate { .. } | PersonaEvent::Fates => {
            Step::none()
        }
        PersonaEvent::Retired
        | PersonaEvent::NoCoins
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("a proving plan has no post and no park"),
    }
}

/// `P5 Unsent`.
pub(super) fn unsent(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    mut post: PendingBondPost,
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
        PersonaEvent::Unstake { ask, .. } => refuse(*ask, Refusal::BondConfirming),
        PersonaEvent::SpentElsewhere { at } => end_unsent(
            state,
            slot,
            persona,
            &post,
            UnsentEnding::SpentElsewhere,
            *at,
        ),
        PersonaEvent::EndDate { outcome, at } => {
            post_end_date(state, slot, persona, &post, *outcome, *at)
        }
        PersonaEvent::Aged { tip } => {
            let round = state.next.round();
            let what = RoundKind::Resign { post: post.clone() };
            set_stage(
                state,
                slot,
                Stage::Resigning {
                    post,
                    round,
                    started_at: *tip,
                },
            );
            Step::effects(vec![
                Effect::AskReference { round },
                Effect::StartRound { round, slot, what },
            ])
        }
        PersonaEvent::Select { delay, tip } => {
            post.state = PendingPostState::Dispatched {
                at: *tip,
                attempts: 1,
            };
            let tx_bytes = post.tx_bytes.clone();
            set_stage(
                state,
                slot,
                Stage::Sent(SentPost {
                    post,
                    heard: Heard::Unjudged,
                }),
            );
            let mut change = Change::new(slot, persona);
            change.commit.push(Effect::Submit {
                slot,
                kind: RecordKind::Post,
                tx_bytes,
                delay: *delay,
            });
            change.save()
        }
        // A post the scan confirmed before its offer was saved: the bond is
        // on the chain (the seal-before-send crash case).
        PersonaEvent::Confirmed => confirmed(state, slot, persona),
        PersonaEvent::Close
        | PersonaEvent::ServingDown { .. }
        | PersonaEvent::Fate { .. }
        | PersonaEvent::Fates => Step::none(),
        PersonaEvent::Retired
        | PersonaEvent::NoCoins
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("an unsent post has no round and no park"),
    }
}

/// `P6 Resigning`.
/// A post's round answered that the plan waits: the plan is `P2` again with
/// the reason on it, saved. A reason the plan already carries is in the
/// file already and is not written again: a due plan is proved again on
/// every tick it waits, and the file is not written once a sweep for it.
fn plan_waits(
    state: &mut State,
    slot: PSlot,
    prior: Persona,
    mut plan: PendingBondPlan,
    wait: PlanWait,
) -> Step {
    let gap = if wait == PlanWait::PredecessorServing {
        Some(EntryGap::AwaitingDrop)
    } else {
        plan.entry_gap
    };
    let written = plan.wait == Some(wait) && plan.entry_gap == gap;
    plan.wait = Some(wait);
    plan.entry_gap = gap;
    set_stage(state, slot, Stage::Planned(plan));
    if written {
        return Step::none();
    }
    Change::new(slot, prior).save()
}

/// A re-sign's round answered that the post waits: the post is `P5` again
/// with the reason on it, saved, and not written again while the reason is
/// the one it carries ([`plan_waits`]).
fn post_waits(
    state: &mut State,
    slot: PSlot,
    prior: Persona,
    mut post: PendingBondPost,
    wait: PlanWait,
) -> Step {
    let written = post.wait == Some(wait);
    post.wait = Some(wait);
    set_stage(state, slot, Stage::Unsent(post));
    if written {
        return Step::none();
    }
    Change::new(slot, prior).save()
}

pub(super) fn resigning(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    mut post: PendingBondPost,
    round: super::super::event::RoundId,
    started_at: ChainCount,
    event: PersonaEvent,
) -> Step {
    // As at `P3`: the undo puts back `P5`, the post a tick re-signs, never
    // `P6`, whose round is gone.
    let mut persona = persona;
    persona.stage = Stage::Unsent(post.clone());
    match event {
        // `D5` reaches only a persona parked for it.
        PersonaEvent::ScanRetired { .. } => cannot_arise("a scan's answer reaches its park only"),
        // `C12` reaches a stopped persona only.
        PersonaEvent::ServingEnded { .. } => {
            cannot_arise("only a stopped persona's serving end is recorded")
        }
        // `C13` reaches a bonded persona only.
        PersonaEvent::StopSaved => cannot_arise("only a bonded persona's saved stop is read"),
        PersonaEvent::Proved {
            round: seen,
            result,
            tip,
            at,
        } => {
            if seen != round {
                return Step::none();
            }
            match result {
                ProofResult::Signed {
                    tx_bytes,
                    reference_height,
                    spent,
                } => {
                    if !same_inputs(&spent, &post.funding_gindexes) {
                        set_stage(state, slot, Stage::Unsent(post));
                        return Step::defect("a post's round spent other than its plan's funding");
                    }
                    if tip != started_at {
                        set_stage(state, slot, Stage::Unsent(post));
                        return Step::none();
                    }
                    let mut prior = persona;
                    prior.stage = Stage::Unsent(post.clone());
                    post.tx_bytes = tx_bytes;
                    post.reference_height = reference_height;
                    post.wait = None;
                    set_stage(state, slot, Stage::Unsent(post));
                    Change::new(slot, prior).save()
                }
                ProofResult::Wait(wait) => post_waits(state, slot, persona, post, wait),
                ProofResult::Failed => {
                    post_waits(state, slot, persona, post, PlanWait::AssemblyFailed)
                }
                ProofResult::Unbondable => {
                    end_unsent(state, slot, persona, &post, UnsentEnding::Unbondable, at)
                }
                ProofResult::NoneOwed { .. } | ProofResult::NotReady(_) => {
                    set_stage(state, slot, Stage::Unsent(post));
                    cannot_arise("a re-sign answered as a claim's or a release's")
                }
            }
        }
        PersonaEvent::Reference { round: seen, block } if seen == round => {
            Step::effects(vec![Effect::HandReference { round, block }])
        }
        PersonaEvent::Reference { .. } => Step::none(),
        PersonaEvent::Unstake { ask, .. } => refuse(ask, Refusal::BondConfirming),
        PersonaEvent::SpentElsewhere { at } => {
            let mut step = end_unsent(
                state,
                slot,
                persona,
                &post,
                UnsentEnding::SpentElsewhere,
                at,
            );
            step.now.insert(0, Effect::EndRound { round });
            step
        }
        PersonaEvent::Close => {
            set_stage(state, slot, Stage::Unsent(post));
            Step::effects(vec![Effect::EndRound { round }])
        }
        PersonaEvent::ServingDown { .. } | PersonaEvent::Fate { .. } | PersonaEvent::Fates => {
            Step::none()
        }
        PersonaEvent::Retired
        | PersonaEvent::NoCoins
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::Confirmed
        | PersonaEvent::EndDate { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Select { .. }
        | PersonaEvent::Answered { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("a re-sign holds an unsent post only"),
    }
}

/// `C1`: the scan confirmed the post. Remove it, save; the commit is `P8`,
/// and the persona serves.
pub(super) fn confirmed(state: &mut State, slot: PSlot, persona: Persona) -> Step {
    // A post the file kept past the ledger's stop or release lands there:
    // the post is removed, and the persona does not serve.
    if let Some(after) = state.wallet.after_post.get(&slot).copied() {
        let stage = match after {
            super::super::state::AfterPost::Stopped => Stage::Stopped,
            super::super::state::AfterPost::Exited => Stage::Exited,
        };
        set_stage(state, slot, stage);
        return Change::new(slot, persona).save();
    }
    set_stage(state, slot, Stage::Bonded);
    let mut change = Change::new(slot, persona);
    if rules::serving_ok(state, slot) {
        // Who serves is read from the state, and until this save commits
        // the answer is who served before it (`Lifecycle::serving`).
        change.active = Some(state.wallet.active);
        state.wallet.active = Some(slot);
    } else {
        // A persona begins at its due only once the one before it stopped
        // (SV-Q7), so a second serving persona cannot arise (§6.6).
        change.now.push(Effect::Defect {
            what: "a confirmed bond while another persona serves (one serving persona)",
        });
    }
    change.save()
}

/// `P7 Sent`.
pub(super) fn sent_post(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    mut sent: SentPost,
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
        PersonaEvent::Unstake { ask, .. } => refuse(*ask, Refusal::BondConfirming),
        // Admitted this session: a later answer is an older offer's, and
        // does not undo the admission (as a record's, `sealed_record`). A
        // refusal's cause is kept for the ending, should the post not land.
        PersonaEvent::Answered {
            answer: NodeAnswer::Refused(cause),
        } if sent.heard == Heard::Admitted && sent.post.terminal.is_none() => {
            sent.post.terminal = Some(*cause);
            set_stage(state, slot, Stage::Sent(sent));
            Change::new(slot, persona).save()
        }
        PersonaEvent::Answered { .. } if sent.heard == Heard::Admitted => {
            set_stage(state, slot, Stage::Sent(sent));
            Step::none()
        }
        PersonaEvent::Answered { answer } => match answer {
            NodeAnswer::Admitted => {
                sent.heard = Heard::Admitted;
                set_stage(state, slot, Stage::Sent(sent));
                Step::none()
            }
            NodeAnswer::Unjudged | NodeAnswer::NotSent => {
                sent.heard = Heard::Unjudged;
                set_stage(state, slot, Stage::Sent(sent));
                Step::none()
            }
            NodeAnswer::Refused(cause) => {
                if sent.post.terminal.is_some() {
                    return Step::none();
                }
                sent.post.terminal = Some(*cause);
                set_stage(state, slot, Stage::Sent(sent));
                Change::new(slot, persona).save()
            }
            // The post's own cell: nothing was admitted, and it is held to
            // its end date (`SLO-C6` is the three records).
            NodeAnswer::OtherPersona => Step::none(),
        },
        PersonaEvent::Confirmed => confirmed(state, slot, persona),
        PersonaEvent::EndDate { outcome, at } => {
            post_end_date(state, slot, persona, &sent.post, *outcome, *at)
        }
        PersonaEvent::Select { delay, tip: _ } => {
            if sent.heard != Heard::Unjudged || sent.post.terminal.is_some() {
                return Step::none();
            }
            if let PendingPostState::Dispatched { attempts, .. } = &mut sent.post.state {
                *attempts = attempts.saturating_add(1);
            }
            let tx_bytes = sent.post.tx_bytes.clone();
            set_stage(state, slot, Stage::Sent(sent));
            let mut change = Change::new(slot, persona);
            change.commit.push(Effect::Submit {
                slot,
                kind: RecordKind::Post,
                tx_bytes,
                delay: *delay,
            });
            change.save()
        }
        PersonaEvent::Close
        | PersonaEvent::ServingDown { .. }
        | PersonaEvent::Fate { .. }
        | PersonaEvent::Fates
        | PersonaEvent::SpentElsewhere { .. } => Step::none(),
        PersonaEvent::Retired
        | PersonaEvent::NoCoins
        | PersonaEvent::Released
        | PersonaEvent::ZeroJudged { .. }
        | PersonaEvent::FundingFound { .. }
        | PersonaEvent::FundingSettled { .. }
        | PersonaEvent::FundingRebound { .. }
        | PersonaEvent::Due { .. }
        | PersonaEvent::Aged { .. }
        | PersonaEvent::Proved { .. }
        | PersonaEvent::Reference { .. }
        | PersonaEvent::Ledger { .. } => cannot_arise("a sent post has no round and no park"),
    }
}

/// Note a persona slashed to zero, saved: `P13`.
pub(super) fn note_slashed(
    state: &mut State,
    slot: PSlot,
    persona: Persona,
    at: BlockHeight,
) -> Step {
    let exit = SlashedExit {
        p_slot: slot,
        persona: persona.id,
        noted_at: at,
    };
    set_stage(state, slot, Stage::Slashed(exit));
    let mut change = Change::new(slot, persona);
    change.now.extend(end_serving(state, slot));
    change.save()
}

/// Whether a signed post spends exactly its plan's funding: the post keeps
/// the plan's reservation (`K1`), so it may spend nothing else.
fn same_inputs(
    spent: &[shekyl_types::GlobalOutputIndex],
    funding: &[shekyl_types::GlobalOutputIndex],
) -> bool {
    let spent: std::collections::BTreeSet<_> = spent.iter().collect();
    let funding: std::collections::BTreeSet<_> = funding.iter().collect();
    spent == funding
}
