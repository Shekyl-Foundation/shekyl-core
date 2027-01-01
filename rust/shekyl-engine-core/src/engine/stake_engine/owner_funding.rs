// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake's funding round, as the owner runs it
//! (`STAKE_LIFECYCLE.md` §5.1: `StartFunding`, `SubmitFunding`,
//! `EndFunding`, `RebindSaved`, answered by `F1` to `F5`).
//!
//! The round is today's funding task (`stake_funding.rs`) with its writes
//! moved to the owner. A task builds the funding and hands it to the owner,
//! and the stake engine takes the plan's draws and answers `F1`
//! ([`PlanOrder`]). The ledger owner then saves the bond record (`D1`) and
//! the owner saves the plan, whose commit is the submit. The submit runs in
//! a task again: a re-anchor has the owner move the plan to the new id
//! (`F4`) and waits for that save (`RebindSaved`), and the submit's end is
//! `F3`.
//!
//! The funding holds the pending-post gauge's foreground from its start to
//! its end, so background claims yield to it, as today's does. A built
//! funding the owner drops unsent releases its inputs ([`BuiltFunding`]).
//! An answer from a funding the owner already ended is dropped, and a built
//! funding in it released with it.

#![expect(
    dead_code,
    reason = "the stake engine carries the owner's effects in a later commit of this change"
)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::pending_post_block::{PendingBondPlan, PlanWait};
use shekyl_engine_state::UnfundedStake;
use shekyl_types::{BlockHeight, ChainCount, PSlot, TxHash};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::super::bond_funding_send::FundingNotFollowed;
use super::super::bond_orchestrator::StakeError;
use super::super::error::SendError;
use super::super::owner_world::{Follow, OwnerWorld};
use super::super::pending_post_gate::ForegroundSession;
use super::super::stake_lifecycle::{
    FundingBuild, FundingId, FundingSent, FundingWait, WorldEvent,
};
use super::super::stake_services::{self, StakeServices};
use super::super::transaction_submitter::canonical_tx_id;
use super::actor::PlannedDelay;
use super::open_stake::funding_wait;
use super::owner::{answer_owner, Answers, Owner, OwnerMsg, Taken};
use super::stake_funding::{funding_inputs, BuiltFunding};
use super::StakeEngineError;

/// A funding round the owner runs, from its start to its end.
pub(super) struct Funding {
    task: JoinHandle<()>,
    stake: UnfundedStake,
    /// The count the stake was priced at: the plan's `planned_at`.
    claimed: ChainCount,
    /// The built funding, held from its build until the submit takes it.
    built: Option<BuiltFunding>,
    /// The submit's wait for the plan's move to a re-anchored id.
    rebind: Option<oneshot::Sender<bool>>,
    /// Background claims yield while the funding runs.
    _foreground: ForegroundSession,
    /// When it started, how long its build took, and when it was built, for
    /// the funding step's log line.
    started: Instant,
    build: Duration,
    built_at: Option<Instant>,
}

/// A funding task's answer.
pub(crate) enum FundingAnswer {
    /// Built through `funded_through`, the wallet's synced height when the
    /// build began; the build took `took`.
    Built {
        built: BuiltFunding,
        funded_through: BlockHeight,
        took: Duration,
    },
    /// `F2`, `F5` or `F3`.
    Event(WorldEvent),
    /// The submit re-anchored the funding to `funding_tx`; `saved` answers
    /// whether the plan's move to it saved (`F4`).
    Rebind {
        funding_tx: TxHash,
        saved: oneshot::Sender<bool>,
    },
}

impl std::fmt::Debug for FundingAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Built { funded_through, .. } => f
                .debug_struct("Built")
                .field("funded_through", funded_through)
                .finish_non_exhaustive(),
            Self::Event(event) => f.debug_tuple("Event").field(event).finish(),
            Self::Rebind { funding_tx, .. } => f
                .debug_struct("Rebind")
                .field("funding_tx", funding_tx)
                .finish_non_exhaustive(),
        }
    }
}

/// A built funding's plan, less the draws the stake engine takes for it.
pub(super) struct PlanOrder {
    funding: FundingId,
    stake: UnfundedStake,
    claimed: ChainCount,
    funding_tx: TxHash,
    funded_through: BlockHeight,
}

impl PlanOrder {
    /// The slot of the persona the plan is for.
    pub(super) fn slot(&self) -> PSlot {
        self.stake.p_slot
    }

    /// The first count at which the stake's join is admissible, if one was
    /// named (`SL-D17`).
    pub(super) fn admissible_from(&self) -> Option<ChainCount> {
        self.stake.admissible_from
    }

    /// `F1` with the plan the draws `delay` complete, or `F5` when they
    /// could not be taken.
    pub(super) fn event(self, delay: Result<PlannedDelay, StakeEngineError>) -> WorldEvent {
        let Self {
            funding,
            stake,
            claimed,
            funding_tx,
            funded_through,
        } = self;
        let result = match delay {
            Ok(delay) => FundingBuild::Built {
                plan: PendingBondPlan {
                    p_slot: stake.p_slot,
                    persona: stake.persona,
                    posture: stake.posture,
                    draw: delay.draw,
                    planned_at: claimed,
                    funding_tx,
                    funding_gindexes: Vec::new(),
                    funded_through,
                    wait: None,
                    entry_gap: None,
                    admission: delay.admission,
                },
            },
            Err(error) => {
                tracing::warn!(%error, "staking: an open stake's plan could not be drawn; it is priced again");
                FundingBuild::Failed {
                    wait: funding_wait(&StakeError::Engine(error.to_string())),
                }
            }
        };
        WorldEvent::FundingBuilt { funding, result }
    }
}

impl Owner {
    /// `StartFunding`: build `stake`'s funding to `destination`, the
    /// persona's payment address; `claimed` is the count it was priced at.
    pub(super) fn start_funding(
        &mut self,
        actor: &Answers,
        funding: FundingId,
        stake: UnfundedStake,
        claimed: ChainCount,
        destination: PersonaDestination,
    ) {
        let services = self.world().services();
        let foreground = services.foreground();
        // A build that panicked is a failed build: the stake is priced
        // again, with nothing reserved.
        let failed = built_event(
            funding,
            FundingBuild::Failed {
                wait: FundingWait::Blocked(PlanWait::AssemblyFailed),
            },
        );
        let task = Self::run(
            actor,
            build(funding, services, destination, stake.clone()),
            failed,
        );
        let started = Funding {
            task,
            stake,
            claimed,
            built: None,
            rebind: None,
            _foreground: foreground,
            started: Instant::now(),
            build: Duration::ZERO,
            built_at: None,
        };
        if let Some(ended) = self.fundings.insert(funding, started) {
            ended.task.abort();
        }
    }

    /// A funding task's answer. One from a funding the owner ended is
    /// dropped, with what it built.
    pub(super) fn funding_answer(&mut self, funding: FundingId, answer: FundingAnswer) -> Taken {
        let Some(running) = self.fundings.get_mut(&funding) else {
            return Taken::Effects(Vec::new());
        };
        match answer {
            FundingAnswer::Built {
                built,
                funded_through,
                took,
            } => {
                running.build = took;
                running.built_at = Some(Instant::now());
                let funding_tx = canonical_tx_id(&built.tx_bytes);
                running.built = Some(built);
                Taken::Plan(PlanOrder {
                    funding,
                    stake: running.stake.clone(),
                    claimed: running.claimed,
                    funding_tx,
                    funded_through,
                })
            }
            FundingAnswer::Rebind { funding_tx, saved } => {
                let slot = running.stake.p_slot;
                running.rebind = Some(saved);
                Taken::Effects(
                    self.host
                        .event(WorldEvent::FundingRebound { slot, funding_tx }),
                )
            }
            // Each ends the round: a build that made no funding (`F2`,
            // `F5`), or the submit's end (`F3`). The lifecycle asks no
            // `EndFunding` of a short balance, so the round is let go here,
            // and with it the foreground.
            FundingAnswer::Event(event) => {
                self.fundings.remove(&funding);
                Taken::Effects(self.host.event(event))
            }
        }
    }

    /// `SubmitFunding`: send the built funding, whose plan saved, for the
    /// persona at `slot`. The lifecycle submits only a funding it holds
    /// built; one the owner does not hold was never sent, and says so.
    pub(super) fn submit_funding(&mut self, actor: &Answers, funding: FundingId, slot: PSlot) {
        let world = Arc::clone(self.world());
        let Some((running, built)) = self
            .fundings
            .get_mut(&funding)
            .and_then(|running| running.built.take().map(|built| (running, built)))
        else {
            tracing::error!("staking: a funding's submit named no built funding; nothing was sent");
            self.fundings.remove(&funding);
            let actor = actor.clone();
            let told = tokio::spawn(async move {
                answer_owner(
                    &actor,
                    OwnerMsg::Event(WorldEvent::FundingSettled {
                        slot,
                        fate: FundingSent::NotSent,
                    }),
                )
                .await;
            });
            Self::keep(&mut self.tasks, told);
            return;
        };
        let log = StepLog {
            started: running.started,
            build: running.build,
            saves: running.built_at.map(|at| at.elapsed()),
        };
        // A submit that panicked may have sent: the send journal holds what
        // it handed the node, and the plan waits for the scan.
        let failed = OwnerMsg::Funding {
            funding,
            answer: FundingAnswer::Event(WorldEvent::FundingSettled {
                slot,
                fate: FundingSent::InFlight,
            }),
        };
        let work = submit(world, actor.clone(), funding, slot, built, log);
        // The build's task has ended; the submit's replaces it.
        running.task = Self::run(actor, work, failed);
    }

    /// `RebindSaved`: tell the submit whether the plan's move to its
    /// re-anchored id saved.
    pub(super) fn rebind_saved(&mut self, slot: PSlot, saved: bool) {
        let waiting = self
            .fundings
            .values_mut()
            .find(|running| running.stake.p_slot == slot)
            .and_then(|running| running.rebind.take());
        if let Some(waiting) = waiting {
            // A submit the owner ended is not waiting.
            waiting.send(saved).ok();
        }
    }

    /// `EndFunding`: end the round. A funding built and not sent is
    /// released; one in its submit is the send journal's.
    pub(super) fn end_funding(&mut self, funding: FundingId) {
        if let Some(ended) = self.fundings.remove(&funding) {
            ended.task.abort();
        }
    }

    /// End every funding round, for the owner's stop.
    pub(super) fn end_fundings(&mut self) {
        for (_, ended) in std::mem::take(&mut self.fundings) {
            ended.task.abort();
        }
    }
}

/// `F1`'s answer for a funding, as an owner message.
fn built_event(funding: FundingId, result: FundingBuild) -> OwnerMsg {
    OwnerMsg::Funding {
        funding,
        answer: FundingAnswer::Event(WorldEvent::FundingBuilt { funding, result }),
    }
}

/// The build: the wallet's synced height, then the funding.
async fn build(
    funding: FundingId,
    services: Arc<dyn StakeServices>,
    destination: PersonaDestination,
    stake: UnfundedStake,
) -> OwnerMsg {
    let failed = |wait| built_event(funding, FundingBuild::Failed { wait });
    // Nothing scanned yet, or a ledger that stopped: the wallet is closing,
    // and the answer finds the owner stopped.
    let Ok(Some(funded_through)) = services.synced_height().await else {
        return failed(FundingWait::Blocked(PlanWait::WalletBehind));
    };
    let building = Instant::now();
    let built = services.build_funding(destination, stake.amount).await;
    let took = building.elapsed();
    match built {
        Ok(built) => OwnerMsg::Funding {
            funding,
            answer: FundingAnswer::Built {
                built: BuiltFunding::new(built, services),
                funded_through,
                took,
            },
        },
        Err(StakeError::FundingBuild(SendError::InsufficientFunds { .. })) => {
            built_event(funding, FundingBuild::Short)
        }
        Err(error) => {
            tracing::warn!(%error, "staking: an open stake's funding could not be built; it is priced again");
            failed(funding_wait(&error))
        }
    }
}

/// The funding step's times, for its log line: from the start, the build,
/// and the two saves between the build and the submit.
struct StepLog {
    started: Instant,
    build: Duration,
    saves: Option<Duration>,
}

/// The submit, bound to the plan's id; a re-anchor waits for the plan's move
/// to the new id (`F4`). Its end is `F3`.
async fn submit(
    world: Arc<dyn OwnerWorld>,
    answers: Answers,
    funding: FundingId,
    slot: PSlot,
    built: BuiltFunding,
    log: StepLog,
) -> OwnerMsg {
    let funding_tx = canonical_tx_id(&built.tx_bytes);
    let follow: Follow = Box::new(move |txid| {
        let answers = answers.clone();
        Box::pin(async move {
            let (saved, said) = oneshot::channel();
            answer_owner(
                &answers,
                OwnerMsg::Funding {
                    funding,
                    answer: FundingAnswer::Rebind {
                        funding_tx: txid,
                        saved,
                    },
                },
            )
            .await;
            match said.await {
                Ok(true) => Ok(()),
                // Not saved, or no save was made for it: nothing is sent
                // under an id the plan does not name.
                Ok(false) | Err(_) => Err(FundingNotFollowed::Store(
                    "the plan's move to the re-anchored funding was not saved".to_owned(),
                )),
            }
        })
    });
    let submitting = Instant::now();
    let sent = world.send_funding(&built, funding_tx, follow).await;
    let inputs = funding_inputs(&built.tx_bytes);
    built.sent();
    tracing::info!(
        inputs,
        build_ms = log.build.as_millis(),
        saves_ms = log.saves.unwrap_or_default().as_millis(),
        submit_ms = submitting.elapsed().as_millis(),
        total_ms = log.started.elapsed().as_millis(),
        "staking: the stake's funding step is done"
    );
    let fate = match sent {
        stake_services::FundingSent::Sent => FundingSent::Sent,
        stake_services::FundingSent::InFlight => FundingSent::InFlight,
        stake_services::FundingSent::NotSent(error) => {
            tracing::warn!(%error, "staking: the stake's funding was not sent");
            FundingSent::NotSent
        }
        stake_services::FundingSent::NotFollowed(error) => {
            tracing::warn!(%error, "staking: the stake's funding was not sent");
            FundingSent::NotFollowed
        }
    };
    OwnerMsg::Funding {
        funding,
        answer: FundingAnswer::Event(WorldEvent::FundingSettled { slot, fate }),
    }
}
