// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stake engine carries the stake lifecycle's effects out
//! (`STAKE_LIFECYCLE.md` §3, `SLO-5`, `SLO-6`).
//!
//! The engine hosts the owner ([`Owner`]). A task's answer comes back as
//! an [`OwnerMsg`]; its handler hands it to the host, and carries out the
//! effects the host's step asks for, each in one of three ways:
//!
//! - as the owner's work, in a task: a save, a gather, a funding, a park, a
//!   round, a submit;
//! - as the engine's own state, in the handler: which persona serves, which
//!   are ended, a recorded bond's tag, a retired persona's keys;
//! - as an event the host takes at once, when the engine can tell now that
//!   the work cannot start (a persona it does not hold).
//!
//! No handler waits on the world (`OW-R4`). The engine's part is what only
//! it holds: the personas' keys and their tags, so the plan's draws, the
//! funding's destination and a round's signer are the engine's.
//!
//! Two effects are the host's and not carried: `Answer` (the host answers
//! asks) and `AskReference` (a round's task asks its own reference, §3).
//! `HoldRaised` and `HoldCleared` are logged by the host; the operator's
//! alarm for them is the save-durability condition, built with the input
//! grammar's Part M.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use kameo::actor::ActorRef;
use kameo::message::{Context, Message};
use shekyl_operator_alarm::serving_persona::ServingPersonaObservation;
use shekyl_types::{PCanonicalId, PSlot};

use super::super::bond_orchestrator::StakeError;
use super::super::owner_world::reference::ReferenceRule;
use super::super::owner_world::release::ReleaseRound;
use super::super::owner_world::OwnerWorld;
use super::super::stake_lifecycle::{
    Effect, FundingBuild, Kind, LedgerAsk, ProofResult, RoundId, RoundKind, ServingAtLoad,
    WorldEvent,
};
use super::open_stake::funding_wait;
use super::owner::{Answers, Owner, OwnerMsg, RoundDone, RoundWork, Taken};
use super::types::RoundEnd;
use super::{StakeEngine, StakeEngineError};

impl Message<OwnerMsg> for StakeEngine {
    type Reply = ();

    async fn handle(&mut self, msg: OwnerMsg, ctx: &mut Context<Self, Self::Reply>) {
        // Not hosting: the wallet is closing, or the owner never started.
        let Some(mut owner) = self.owner.take() else {
            return;
        };
        let msg = self.ledger_answered(msg);
        let effects = match owner.take(msg) {
            Taken::Effects(effects) => effects,
            Taken::Plan(order) => {
                let delay = self.draw_plan(order.slot(), order.admissible_from());
                owner.host.event(order.event(delay))
            }
        };
        self.carry(&mut owner, ctx.actor_ref(), effects);
        self.owner = Some(owner);
    }
}

impl StakeEngine {
    /// The engine's part of a ledger answer (`D1`): a recorded bond tags
    /// its persona bonded, so the scan finds its funding this session
    /// (SV-Q6); a retired slot's keys are wiped (`P14`). A bond the engine
    /// cannot tag answers as refused: the stake gathers again, as today's
    /// funding does when its tag fails.
    fn ledger_answered(&mut self, msg: OwnerMsg) -> OwnerMsg {
        let OwnerMsg::Ledger {
            slot,
            ask,
            ok: true,
        } = msg
        else {
            return msg;
        };
        let ok = match ask {
            LedgerAsk::RecordBond => match self.tag_bonded(slot) {
                Ok(()) => true,
                Err(error) => {
                    tracing::warn!(%error, "staking: a recorded bond's persona could not be tagged; the stake gathers again");
                    false
                }
            },
            LedgerAsk::Retire => {
                self.wipe_retired(slot);
                true
            }
            LedgerAsk::RecordStop => true,
        };
        OwnerMsg::Ledger { slot, ask, ok }
    }

    /// Carry `effects` out with `owner`, and then the effects of any event
    /// the engine answers at once, in order.
    pub(super) fn carry(
        &mut self,
        owner: &mut Owner,
        actor: &ActorRef<Self>,
        effects: Vec<Effect>,
    ) {
        let answers: Answers = actor.clone().recipient::<OwnerMsg>().downgrade();
        let mut queue = VecDeque::from(effects);
        while let Some(effect) = queue.pop_front() {
            let now = self.carry_one(owner, actor, &answers, effect);
            queue.extend(now);
        }
        // Who serves after this turn of the owner, for the serving host's
        // owner: every turn of the owner ends here.
        self.publish_serving(owner.host.serving());
    }

    /// One effect. What it returns are the effects of an event the engine
    /// answered at once.
    fn carry_one(
        &mut self,
        owner: &mut Owner,
        actor: &ActorRef<Self>,
        answers: &Answers,
        effect: Effect,
    ) -> Vec<Effect> {
        match effect {
            Effect::Save { seq, record } => owner.save(answers, seq, record),
            Effect::StartGather { opening, stake } => {
                let ids = self.held_ids();
                owner.start_gather(answers, opening, stake, ids, self.progress.clone());
            }
            Effect::PokeGather { opening } => owner.poke_gather(opening),
            Effect::EndGather { opening } => owner.end_gather(opening),
            Effect::GatherShows { opening, shows } => owner.show_gather(opening, shows),
            Effect::StartFunding {
                funding,
                stake,
                claimed,
                ..
            } => {
                // Today's funding refuses a persona the engine does not hold
                // the same way, and the stake gathers again.
                if !self.held.contains_key(&stake.p_slot) {
                    let error = StakeEngineError::LookaheadExhausted {
                        requested: stake.p_slot,
                    };
                    tracing::warn!(%error, "staking: an open stake's persona is not held; it is priced again");
                    let wait = funding_wait(&StakeError::Engine(error.to_string()));
                    return owner.host.event(WorldEvent::FundingBuilt {
                        funding,
                        result: FundingBuild::Failed { wait },
                    });
                }
                let destination = self.payment_destination_of(stake.p_slot);
                owner.start_funding(answers, funding, stake, claimed, destination);
            }
            Effect::EndFunding { funding } => owner.end_funding(funding),
            Effect::SubmitFunding { funding, slot } => owner.submit_funding(answers, funding, slot),
            Effect::RebindSaved { slot, saved } => owner.rebind_saved(slot, saved),
            Effect::Ledger { slot, ask } => owner.ledger(answers, slot, ask),
            Effect::RecordServingEnd { slot, tip } => owner.record_serving_end(slot, tip),
            Effect::RecordRetirement { slot, persona } => {
                owner.record_retirement(answers, slot, persona);
            }
            Effect::AskFates { sends } => owner.fates(answers, sends),
            Effect::ResendFunding { tx, .. } => owner.resend_funding(tx),
            // The load's reading of who serves, on the serve-persona row:
            // raised while two personas qualify and the wallet serves
            // neither, cleared by a load that reads one or none.
            Effect::ReportServing(read) => {
                let observation = match read {
                    ServingAtLoad::Idle | ServingAtLoad::Serve(_) => {
                        ServingPersonaObservation::Settled
                    }
                    ServingAtLoad::Ambiguous { candidates } => {
                        ServingPersonaObservation::Ambiguous { candidates }
                    }
                };
                shekyl_operator_alarm::serving_persona::apply(owner.world().alarms(), observation);
            }
            // The persona's serving is over for good: its proof rounds end
            // in this step (`proving.rs`).
            Effect::EndServing { slot } => self.end_rounds_of(slot, RoundEnd::PersonaEnded),
            Effect::StartRound { round, slot, what } => {
                return start_owner_round(owner, actor, answers, round, slot, what);
            }
            Effect::HandReference { round, block } => owner.hand_reference(round, block),
            Effect::EndRound { round } => owner.end_round(round),
            Effect::Submit {
                slot,
                kind,
                tx_bytes,
                delay,
            } => match owner.host.persona_of(slot) {
                Some(persona) => owner.submit(answers, slot, persona, kind, tx_bytes, delay),
                None => tracing::error!(
                    "staking: a submit named a persona the owner does not hold; nothing was sent"
                ),
            },
            Effect::Defect { what } => {
                tracing::error!(
                    what,
                    "staking: the stake lifecycle met a defect; nothing changed"
                );
            }
            // The operator's alarm row for these waits for its keyword
            // (the input grammar's): until then the log is where they show.
            Effect::BeyondFinality { frontier } => {
                tracing::error!(
                    height = %frontier.height,
                    hash = %frontier.hash,
                    "staking: the staking scan's last verified block is not in the wallet's \
                     chain, below the reorg depth; no persona is retired while they disagree"
                );
            }
            Effect::BeyondFinalityCleared => {
                tracing::info!(
                    "staking: the staking scan's last verified block is in the wallet's chain \
                     again, or no persona waits to retire"
                );
            }
            // The host's own: asks are answered by the host, a round asks
            // its own reference, and the host logs a hold.
            Effect::Answer { .. }
            | Effect::AskReference { .. }
            | Effect::HoldRaised
            | Effect::HoldCleared => {}
        }
        Vec::new()
    }

    /// The canonical ids of the personas this engine holds. One it cannot
    /// read is left out: a stopped persona's coins read against it refuse
    /// rather than count as drained (`funds_still_returning`).
    fn held_ids(&self) -> BTreeMap<PSlot, PCanonicalId> {
        self.held
            .keys()
            .filter_map(|slot| self.canonical_id(*slot).ok().map(|id| (*slot, id)))
            .collect()
    }
}

/// `StartRound`: the round's work, signed by this engine. A round whose
/// persona the owner does not hold, or whose drain or release has
/// nothing named to spend, fails at once.
fn start_owner_round(
    owner: &mut Owner,
    actor: &ActorRef<StakeEngine>,
    answers: &Answers,
    round: RoundId,
    slot: PSlot,
    what: RoundKind,
) -> Vec<Effect> {
    let failed = |owner: &mut Owner, what: &'static str| {
        tracing::error!(what, "staking: a round could not start; it fails");
        owner.host.event(WorldEvent::Proved {
            round,
            result: ProofResult::Failed,
            reading: None,
        })
    };
    let Some(persona) = owner.host.persona_of(slot) else {
        return failed(owner, "its persona is not the owner's");
    };
    let world = Arc::clone(owner.world());
    let stake = actor.clone();
    let (rule, work): (ReferenceRule, RoundWork) = match what {
        RoundKind::Post { plan } => (
            ReferenceRule::Canonical,
            post_work(
                world,
                stake,
                slot,
                persona,
                plan.posture,
                plan.funding_gindexes,
            ),
        ),
        RoundKind::Resign { post } => (
            ReferenceRule::Canonical,
            post_work(
                world,
                stake,
                slot,
                persona,
                post.posture,
                post.funding_gindexes,
            ),
        ),
        RoundKind::Record {
            kind: Kind::Claim,
            reserved,
        } => {
            owner.start_claim_round(answers, stake, round, slot, persona, reserved);
            return Vec::new();
        }
        RoundKind::Record {
            kind: Kind::Drain,
            reserved,
        } => {
            let Some(coins) = owner.host.drain_coins(slot) else {
                return failed(owner, "no drain is owed for its persona");
            };
            let work: RoundWork = Box::new(move |block| {
                Box::pin(async move {
                    let result = world
                        .drain_round(stake, slot, persona, coins, reserved, block)
                        .await;
                    RoundDone::of(result)
                })
            });
            (ReferenceRule::TwoSided, work)
        }
        RoundKind::Record {
            kind: Kind::Release,
            reserved,
        } => {
            let Some(claims_read_in) = owner.host.claims_read(slot) else {
                return failed(owner, "its persona's claims were not read");
            };
            let work: RoundWork = Box::new(move |block| {
                Box::pin(async move {
                    let ReleaseRound { result, reading } = world
                        .release_round(stake, slot, persona, claims_read_in, reserved, block)
                        .await;
                    RoundDone {
                        result,
                        claim: None,
                        reading,
                    }
                })
            });
            (ReferenceRule::TwoSided, work)
        }
    };
    owner.start_round(answers, round, rule, work, None);
    Vec::new()
}

/// A post's round, at its due (`P3`) or re-signed (`P6`), over its set
/// posture and its own funding `own`.
fn post_work(
    world: Arc<dyn OwnerWorld>,
    stake: ActorRef<StakeEngine>,
    slot: PSlot,
    persona: PCanonicalId,
    posture: shekyl_engine_state::pending_post_block::PlannedPosture,
    own: Vec<shekyl_types::GlobalOutputIndex>,
) -> RoundWork {
    Box::new(move |block| {
        Box::pin(async move {
            let result = world
                .post_round(stake, slot, persona, posture, own, block)
                .await;
            RoundDone::of(result)
        })
    })
}
