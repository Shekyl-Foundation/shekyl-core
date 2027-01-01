// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake's funding, made outside the stake engine's mailbox
//! (`OWNERSHIP_ROUND.md` `OW-R5`, package 3).
//!
//! [`StakeGathered`](super::open_stake::StakeGathered) orders a funding
//! ([`StakeEngine::order_funding`]) and starts it in a task of its own
//! ([`run_funding`]). The task builds the funding, asks the owner to record
//! it ([`FundingBuilt`]), sends it, and the owner is told when it ends
//! ([`FundingSettled`]). The open stake's story, and why the funding runs
//! here, is [`super::open_stake`]'s.
//!
//! The owner ends the funding itself, in the handler of the message that
//! changes what it funds ([`StakeEngine::end_funding`]): a cancel, a new
//! agreement, a pause, a withdrawal or a stop of its persona, the stake
//! replaced, the stake engine's stop. It aborts the task and answers the
//! gather in the same step, so nothing waits behind a funding, and nothing
//! the funding reads is checked again when it comes back: a [`FundingBuilt`]
//! for a funding that is no longer there is dropped, and its funding with
//! it. A funding dropped unsent releases its inputs ([`BuiltFunding`]); one
//! dropped in its submit is the send journal's, which offers the same bytes
//! again.

use std::ops::Deref;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kameo::actor::{ActorRef, WeakActorRef};
use kameo::message::{Context, Message};
use kameo::reply::ReplySender;
use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::pending_post_block::{PendingBondPlan, PlanWait};
use shekyl_engine_state::{UnfundedEnding, UnfundedStake, Withdrawal};
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId, PSlot, TxHash};
use tokio::task::JoinHandle;

use super::actor::StakeEngine;
use super::open_stake::{GatherNext, GatherWait, StopPersona, WithdrawPlan};
use super::proving::{CatchPanic, TaskPanicked};
use super::types::StakeEngineError;
use crate::engine::bond_orchestrator::StakeError;
use crate::engine::error::{PersistenceError, SendError};
use crate::engine::ledger_owner::LedgerStopped;
use crate::engine::pending::PendingTx;
use crate::engine::stake_services::{FundingSent, FundingTerms, StakeServices, WithdrawFailed};
use crate::engine::transaction_submitter::canonical_tx_id;

/// A funding being built or sent, by [`run_funding`]. The owner ends it
/// ([`StakeEngine::end_funding`], the module doc).
pub(super) struct FundingInFlight {
    /// This funding. A gather that is answered `Again` may start another for
    /// the same opening, and the task's messages name the one they are for.
    serial: u64,
    /// The opening it funds.
    opening: u64,
    /// The persona it pays.
    pub(super) slot: PSlot,
    pub(super) persona: PCanonicalId,
    /// Its plan is saved ([`FundingBuilt`]), and it is being sent.
    pub(super) recorded: bool,
    task: JoinHandle<()>,
    /// The gather's question, answered when the funding is done. `None` when
    /// it was told rather than asked.
    gather: Option<ReplySender<Result<GatherNext, StakeEngineError>>>,
}

/// A built funding, released when it is dropped before its send is done: a
/// funding task aborted, or a [`FundingBuilt`] dropped unread, does not keep
/// its inputs. One aborted in its submit is the send journal's, and its
/// release finds nothing to do (`StakeServices::discard`). The send's own
/// outcome releases what it did not send ([`Self::sent`]).
pub(crate) struct BuiltFunding {
    funding: PendingTx,
    services: Arc<dyn StakeServices>,
    /// Released on drop: the send is not done.
    unsent: bool,
}

impl BuiltFunding {
    /// `funding`, released through `services` unless its send is done.
    pub(super) fn new(funding: PendingTx, services: Arc<dyn StakeServices>) -> Self {
        Self {
            funding,
            services,
            unsent: true,
        }
    }

    /// The send is done, and its outcome released what it did not send.
    pub(super) fn sent(mut self) {
        self.unsent = false;
    }
}

impl Deref for BuiltFunding {
    type Target = PendingTx;

    fn deref(&self) -> &PendingTx {
        &self.funding
    }
}

impl Drop for BuiltFunding {
    fn drop(&mut self) {
        if self.unsent {
            self.services.discard(self.funding.id);
        }
    }
}

/// A funding the owner has ordered: everything [`run_funding`] needs, read
/// while the owner held the stake.
pub(super) struct FundingOrder {
    serial: u64,
    opening: u64,
    stake: UnfundedStake,
    destination: PersonaDestination,
    /// The tree the stake was priced on.
    claimed: ChainCount,
    /// The wallet's synced height when the funding was ordered.
    funded_through: BlockHeight,
    /// When the gather's result was read, for the funding's log line.
    started: Instant,
}

/// A recorded funding, for [`run_funding`] to send.
pub(super) struct FundingToSend {
    funding: BuiltFunding,
    funding_tx: TxHash,
    /// How long the two saves took.
    saved: Duration,
}

/// How many inputs a built funding spends: the proof's cost grows with it, so
/// the funding step's time is read against it.
pub(super) fn funding_inputs(tx_bytes: &[u8]) -> usize {
    shekyl_wire::Transaction::from_bytes(tx_bytes).map_or(0, |tx| tx.prefix.inputs.len())
}

/// Build `order`'s funding, have the owner record it, and send it
/// (`OW-R5` package 3: the proof is made here, never in a handler).
///
/// It holds the actor weakly, like the gather. A funding built after the
/// actor has gone is released. Its owner is told when it ends, from
/// [`StakeEngine::start_funding`] ([`FundingSettled`]), and may abort it at
/// any await: what it holds releases itself.
async fn run_funding(
    actor: WeakActorRef<StakeEngine>,
    services: Arc<dyn StakeServices>,
    order: FundingOrder,
) {
    let FundingOrder {
        serial,
        opening: _,
        stake,
        destination,
        claimed,
        funded_through,
        started,
    } = order;
    let persona = stake.persona;
    let _foreground = services.foreground();
    let building = Instant::now();
    let built = services
        .build_funding(destination, stake.amount)
        .await
        .map(|funding| BuiltFunding::new(funding, Arc::clone(&services)));
    let build = building.elapsed();
    let Some(owner) = actor.upgrade() else {
        return;
    };
    let asked = owner
        .ask(FundingBuilt {
            services: Arc::clone(&services),
            serial,
            stake,
            claimed,
            funded_through,
            built,
        })
        .await;
    drop(owner);
    // `None`: the owner released it or ended the stake. `Err`: it stopped
    // with the funding unread, which released it.
    let Ok(Some(FundingToSend {
        funding,
        funding_tx,
        saved,
    })) = asked
    else {
        return;
    };
    let submitting = Instant::now();
    let sent = services.send_funding(persona, &funding, funding_tx).await;
    let inputs = funding_inputs(&funding.tx_bytes);
    funding.sent();
    tracing::info!(
        inputs,
        build_ms = build.as_millis(),
        saves_ms = saved.as_millis(),
        submit_ms = submitting.elapsed().as_millis(),
        total_ms = started.elapsed().as_millis(),
        "staking: the stake's funding step is done"
    );
    match sent {
        FundingSent::Sent | FundingSent::InFlight => {}
        // Nothing reached the persona: no drain is owed and the slot
        // retires (SV-Q2). The outcome says so.
        FundingSent::NotSent(error) => {
            tracing::warn!(%error, "staking: the stake's funding was not sent");
            services.end_unpaid(persona).await;
        }
        FundingSent::NotFollowed(error) => {
            tracing::warn!(%error, "staking: the stake's funding was not sent");
            services.end_unpaid(persona).await;
        }
    }
}

/// The funding task built a funding, or failed to: record it, or release it
/// and settle the gather.
pub(super) struct FundingBuilt {
    services: Arc<dyn StakeServices>,
    serial: u64,
    stake: UnfundedStake,
    claimed: ChainCount,
    funded_through: BlockHeight,
    built: Result<BuiltFunding, StakeError>,
}

impl Message<FundingBuilt> for StakeEngine {
    /// `Some`: send it. `None`: the funding is settled.
    type Reply = Option<FundingToSend>;

    async fn handle(
        &mut self,
        msg: FundingBuilt,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // Ended while it was built: dropped, and its funding released.
        if self.funding.as_ref().map(|funding| funding.serial) != Some(msg.serial) {
            return None;
        }
        match self.record_built(msg).await {
            Ok(send) => {
                if let Some(funding) = self.funding.as_mut() {
                    funding.recorded = true;
                }
                Some(send)
            }
            Err(next) => {
                self.settle_funding(next);
                None
            }
        }
    }
}

/// The funding task ended: it sent the funding, ended its plan unfunded,
/// or stopped short.
pub(super) struct FundingSettled {
    serial: u64,
    /// It ended in a panic.
    panicked: bool,
}

impl Message<FundingSettled> for StakeEngine {
    /// A panicked funding stops the stake engine ([`TaskPanicked`]).
    type Reply = Result<(), TaskPanicked>;

    async fn handle(
        &mut self,
        msg: FundingSettled,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // A panic is a fault of the code, whatever became of its funding.
        if msg.panicked {
            return Err(TaskPanicked("funding"));
        }
        if self.funding.as_ref().map(|funding| funding.serial) != Some(msg.serial) {
            return Ok(());
        }
        self.settle_funding(GatherNext::Done);
        Ok(())
    }
}

impl StakeEngine {
    /// The identity of the next funding. It is not reused in this process.
    fn take_funding_serial(&mut self) -> u64 {
        let serial = self.next_funding;
        self.next_funding = self.next_funding.wrapping_add(1);
        serial
    }

    /// Order the open stake's funding now that its shards are held, or say
    /// why not.
    ///
    /// The funding is then made in this order, which is the crash story
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q1, SV-Q2):
    ///
    /// 1. The persona's bond record is saved, so the persona is derived and
    ///    scanned at every open from here.
    /// 2. The plan replaces the unfunded stake in one confirmed save, naming
    ///    the funding's id. A crash before it leaves the stake unfunded and
    ///    its slot kept (`stake_slots`); the next session funds the same slot.
    /// 3. The submit saves the funding's bytes in the send journal before
    ///    they leave. A crash between 2 and that save leaves a plan with no
    ///    saved send, which the dispatch driver ends unfunded.
    ///
    /// The build runs first, in [`run_funding`]; 1 and 2 are
    /// [`FundingBuilt`]'s, here; 3 is the funding task's again. A funding that
    /// was built and not recorded is released, with its inputs
    /// ([`BuiltFunding`]).
    pub(super) async fn order_funding(
        &mut self,
        services: &dyn StakeServices,
        stake: UnfundedStake,
        terms: FundingTerms,
        opening: u64,
    ) -> Result<FundingOrder, GatherNext> {
        let started = Instant::now();
        if terms.needed > stake.amount {
            // The owner approved less than it needs now: nothing is sent
            // until they agree to the new amount.
            self.set_approved(false);
        }
        if !self.open.as_ref().is_some_and(|open| open.approved) {
            let amount = stake.amount.max(terms.needed);
            self.progress.send_modify(|progress| {
                if let Some(progress) = progress {
                    progress.note_ready(amount);
                }
            });
            return Err(GatherNext::Again);
        }
        let returning = services
            .stopped_records()
            .await
            .and_then(|records| self.funds_returning(records.as_ref()));
        match returning {
            Ok(false) => {}
            Ok(true) => return Err(self.wait_on(GatherWait::FundsReturning)),
            Err(e) => return Err(self.wait_on_error("earlier stakes", &e)),
        }
        let funded_through = match services.synced_height().await {
            Ok(Some(height)) => height,
            Ok(None) => return Err(self.wait_on(GatherWait::Blocked(PlanWait::WalletBehind))),
            // The wallet is closing. The stake stays saved, and the next
            // open takes it up again.
            Err(LedgerStopped) => return Err(GatherNext::Done),
        };
        if !self.held.contains_key(&stake.p_slot) {
            let e = StakeEngineError::LookaheadExhausted {
                requested: stake.p_slot,
            };
            return Err(
                self.wait_on_error("the stake's persona", &StakeError::Engine(e.to_string()))
            );
        }
        Ok(FundingOrder {
            serial: self.take_funding_serial(),
            opening,
            destination: self.payment_destination_of(stake.p_slot),
            stake,
            claimed: terms.claimed,
            funded_through,
            started,
        })
    }

    /// Start `order`'s funding in a task of its own. `gather` is the gather's
    /// question, answered when the funding is done.
    pub(super) fn start_funding(
        &mut self,
        services: Arc<dyn StakeServices>,
        order: FundingOrder,
        gather: Option<ReplySender<Result<GatherNext, StakeEngineError>>>,
        actor: &ActorRef<Self>,
    ) {
        let (serial, opening) = (order.serial, order.opening);
        let (slot, persona) = (order.stake.p_slot, order.stake.persona);
        let actor = actor.downgrade();
        let task = tokio::spawn(async move {
            let ended = CatchPanic(Box::pin(run_funding(actor.clone(), services, order))).await;
            // The hook has logged a panic; the owner is told so it stops.
            if let Some(owner) = actor.upgrade() {
                let _told = owner
                    .tell(FundingSettled {
                        serial,
                        panicked: ended.is_err(),
                    })
                    .await;
            }
        });
        self.funding = Some(FundingInFlight {
            serial,
            opening,
            slot,
            persona,
            recorded: false,
            task,
            gather,
        });
    }

    /// Steps 1 and 2 of the funding (see [`Self::order_funding`]), for the
    /// funding [`run_funding`] built. `Ok`: it is recorded and is sent next.
    /// `Err`: what the gather does now; the funding, if one was built, is
    /// released.
    ///
    /// The stake is the one the funding was ordered for: a message that
    /// changed it ended the funding in its own handler, and the built
    /// funding was dropped unread.
    async fn record_built(&mut self, msg: FundingBuilt) -> Result<FundingToSend, GatherNext> {
        let FundingBuilt {
            services,
            serial: _,
            stake,
            claimed,
            funded_through,
            built,
        } = msg;
        let funding = match built {
            Ok(funding) => funding,
            Err(StakeError::FundingBuild(SendError::InsufficientFunds { .. })) => {
                return Err(self
                    .end_open(&*services, stake.persona, UnfundedEnding::BalanceShort)
                    .await);
            }
            Err(e) => return Err(self.wait_on_error("building the funding", &e)),
        };
        let saving = Instant::now();
        let recorded = self
            .record_funding(&*services, stake, &funding, claimed, funded_through)
            .await;
        match recorded {
            Ok(true) => {}
            Ok(false) => return Err(GatherNext::Done),
            Err(e) => return Err(self.wait_on_error("recording the funding", &e)),
        }
        Ok(FundingToSend {
            funding_tx: canonical_tx_id(&funding.tx_bytes),
            funding,
            saved: saving.elapsed(),
        })
    }

    /// The funding is done: answer the gather with `next`. A stake that is
    /// done is no longer open.
    fn settle_funding(&mut self, next: GatherNext) {
        if let Some(funding) = self.funding.take() {
            self.answer_gather(funding.opening, funding.gather, next);
        }
    }

    /// Answer the gather of the funding for `opening` with `next`, letting
    /// the open stake go when it is done.
    fn answer_gather(
        &mut self,
        opening: u64,
        gather: Option<ReplySender<Result<GatherNext, StakeEngineError>>>,
        next: GatherNext,
    ) {
        if matches!(next, GatherNext::Done)
            && self
                .open
                .as_ref()
                .is_some_and(|open| open.opening == opening)
        {
            // The gather is waiting for this answer; it ends on it, so it is
            // let go rather than stopped.
            self.open = None;
            self.progress.send_replace(None);
        }
        if let Some(gather) = gather {
            gather.send(Ok(next));
        }
    }

    /// End the funding being made, if `ends` picks it (the module doc):
    /// abort its task, answer its gather with `next`, and forget it. The
    /// handler that changed what it funds calls this in the same step, and
    /// waits until the task is gone, so its own answer never meets a funding
    /// half made.
    pub(super) async fn end_funding(
        &mut self,
        ends: impl FnOnce(&FundingInFlight) -> bool,
        next: GatherNext,
    ) {
        let Some(funding) = self.funding.take_if(|funding| ends(funding)) else {
            return;
        };
        funding.task.abort();
        self.answer_gather(funding.opening, funding.gather, next);
        // Cancelled, or it panicked and the hook has logged it.
        let _ended = funding.task.await;
    }

    /// Withdraw `msg.persona`'s plan. A funding of that plan still being
    /// sent ends first, so the withdrawal never lands between the funding's
    /// record and its send.
    pub(super) async fn withdraw(
        &mut self,
        msg: WithdrawPlan,
    ) -> Result<Withdrawal, WithdrawFailed> {
        self.end_funding(
            |funding| funding.recorded && funding.persona == msg.persona,
            GatherNext::Done,
        )
        .await;
        let withdrawal = msg.services.withdraw_plan(msg.persona, msg.at).await?;
        if let Withdrawal::Withdrawn(ended) = &withdrawal {
            self.end_persona(ended.p_slot);
        }
        Ok(withdrawal)
    }

    /// Stop the persona at `msg.slot` for good. A funding of it ends first:
    /// a stopped persona is not funded.
    pub(super) async fn stop_persona(&mut self, msg: StopPersona) -> Result<(), PersistenceError> {
        self.end_funding(|funding| funding.slot == msg.slot, GatherNext::Done)
            .await;
        msg.services.record_stop(msg.slot).await?;
        self.end_persona(msg.slot);
        Ok(())
    }

    /// Abort the funding and wait until it is gone. Only the actor's stop
    /// does this: the wallet is closing, and a submit dropped before its
    /// verdict is the send journal's to settle.
    pub(super) async fn stop_funding(&mut self) {
        if let Some(funding) = self.funding.take() {
            funding.task.abort();
            // Cancelled, or it panicked and the hook has logged it.
            let _ended = funding.task.await;
        }
    }

    /// Steps 1 and 2 of the funding. `Ok(false)`: the stake is gone.
    async fn record_funding(
        &mut self,
        services: &dyn StakeServices,
        stake: UnfundedStake,
        funding: &PendingTx,
        planned_at: ChainCount,
        funded_through: BlockHeight,
    ) -> Result<bool, StakeError> {
        // The ledger owner saves the bond record; the persona is tagged
        // bonded on its answer, and the plan refuses a persona not tagged
        // (`stake_persist`). The scan reads bonded holds only, so the
        // funding is found this session (SV-Q6).
        services.record_bond(stake.p_slot).await?;
        self.tag_bonded(stake.p_slot)
            .and_then(|()| self.plan_bond_post(stake.p_slot, stake.admissible_from))
            .map_err(|e| StakeError::Engine(e.to_string()))
            .map(|delay| PendingBondPlan {
                p_slot: stake.p_slot,
                persona: stake.persona,
                posture: stake.posture,
                draw: delay.draw,
                planned_at,
                funding_tx: canonical_tx_id(&funding.tx_bytes),
                funding_gindexes: Vec::new(),
                funded_through,
                wait: None,
                entry_gap: None,
                admission: delay.admission,
            })
            .map(|plan| services.record_funding(plan))?
            .await
    }
}
