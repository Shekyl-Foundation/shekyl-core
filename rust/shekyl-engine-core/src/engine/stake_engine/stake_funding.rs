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
//! ([`FundingSettled`]). What must not meet a funding half made waits for
//! that ([`Parked`]). The open stake's story, and why the funding runs
//! here, is [`super::open_stake`]'s.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kameo::actor::{ActorRef, WeakActorRef};
use kameo::error::SendError as AskError;
use kameo::message::{Context, Message};
use kameo::reply::ReplySender;
use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::pending_post_block::{PendingBondPlan, PlanWait};
use shekyl_engine_state::{UnfundedEnding, UnfundedStake, Withdrawal};
use shekyl_types::{BlockHeight, ChainCount, TxHash};
use tokio::task::JoinHandle;

use super::actor::StakeEngine;
use super::open_stake::{GatherNext, GatherWait, StopPersona, WithdrawPlan};
use super::types::StakeEngineError;
use crate::engine::bond_orchestrator::StakeError;
use crate::engine::error::{PersistenceError, SendError};
use crate::engine::ledger_owner::LedgerStopped;
use crate::engine::pending::PendingTx;
use crate::engine::stake_services::{
    FundingSent, FundingTerms, SavedStake, StakeServices, WithdrawFailed,
};
use crate::engine::transaction_submitter::canonical_tx_id;

/// A funding being built or sent, by [`run_funding`]. Nothing aborts it while
/// the wallet is open ([`StakeEngine::stop_funding`]).
pub(super) struct FundingInFlight {
    /// This funding. A gather that is answered `Again` may start another for
    /// the same opening, and the task's messages name the one they are for.
    serial: u64,
    /// The opening it funds. It may have ended since: its funding is then
    /// released when it is built.
    opening: u64,
    task: JoinHandle<()>,
    /// The gather's question, answered when the funding is done. `None` when
    /// it was told rather than asked.
    gather: Option<ReplySender<Result<GatherNext, StakeEngineError>>>,
    /// What came while it ran and waits for it to be done, in arrival
    /// order.
    parked: Vec<Parked>,
}

/// A message that waits for the funding being made, so it never meets one
/// half made: a pause, so the close that follows meets none, and a
/// withdrawal or a stop, so neither lands between the funding's record and
/// its send. `None`: it was told, and nothing waits for its answer.
pub(super) enum Parked {
    Pause(Option<ReplySender<()>>),
    Withdraw(
        WithdrawPlan,
        Option<ReplySender<Result<Withdrawal, WithdrawFailed>>>,
    ),
    Stop(
        StopPersona,
        Option<ReplySender<Result<(), PersistenceError>>>,
    ),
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
    funding: PendingTx,
    funding_tx: TxHash,
    /// How long the two saves took.
    saved: Duration,
}

/// How many inputs a built funding spends: the proof's cost grows with it, so
/// the funding step's time is read against it.
fn funding_inputs(tx_bytes: &[u8]) -> usize {
    shekyl_wire::Transaction::from_bytes(tx_bytes).map_or(0, |tx| tx.prefix.inputs.len())
}

/// Build `order`'s funding, have the owner record it, and send it
/// (`OW-R5` package 3: the proof is made here, never in a handler).
///
/// It holds the actor weakly, like the gather. A funding built after the
/// actor has gone is released. Its owner is told when it ends, from
/// [`StakeEngine::start_funding`] ([`FundingSettled`]).
async fn run_funding(
    actor: WeakActorRef<StakeEngine>,
    services: Arc<dyn StakeServices>,
    order: FundingOrder,
) {
    let FundingOrder {
        serial,
        opening,
        stake,
        destination,
        claimed,
        funded_through,
        started,
    } = order;
    let persona = stake.persona;
    let _foreground = services.foreground();
    let building = Instant::now();
    let built = services.build_funding(destination, stake.amount).await;
    let build = building.elapsed();
    let Some(owner) = actor.upgrade() else {
        if let Ok(funding) = &built {
            services.discard(funding.id);
        }
        return;
    };
    let asked = owner
        .ask(FundingBuilt {
            services: Arc::clone(&services),
            serial,
            opening,
            stake,
            claimed,
            funded_through,
            built,
        })
        .await;
    drop(owner);
    let FundingToSend {
        funding,
        funding_tx,
        saved,
    } = match asked {
        Ok(Some(send)) => send,
        // The owner stopped before it read the funding.
        Err(AskError::ActorNotRunning(unread)) => {
            if let Ok(funding) = &unread.built {
                services.discard(funding.id);
            }
            return;
        }
        // The owner released it or ended the stake; or it stopped with the
        // funding unread, and the session's end takes its reservation.
        Ok(None) | Err(_) => return,
    };
    let submitting = Instant::now();
    let sent = services.send_funding(persona, &funding, funding_tx).await;
    tracing::info!(
        inputs = funding_inputs(&funding.tx_bytes),
        build_ms = build.as_millis(),
        saves_ms = saved.as_millis(),
        submit_ms = submitting.elapsed().as_millis(),
        total_ms = started.elapsed().as_millis(),
        "staking: the stake's funding step is done"
    );
    match sent {
        FundingSent::Sent => {}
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

/// A future that ends with `Err` where the one it runs panics, so the
/// funding's end is told to its owner however it ends. Nothing that waits
/// behind the funding waits for ever.
struct CatchPanic<F>(std::pin::Pin<Box<F>>);

impl<F: std::future::Future> std::future::Future for CatchPanic<F> {
    type Output = Result<F::Output, ()>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let polled =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.0.as_mut().poll(cx)));
        match polled {
            Ok(std::task::Poll::Ready(ended)) => std::task::Poll::Ready(Ok(ended)),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(_panic) => std::task::Poll::Ready(Err(())),
        }
    }
}

/// The funding task built a funding, or failed to: record it, or release it
/// and settle the gather.
pub(super) struct FundingBuilt {
    services: Arc<dyn StakeServices>,
    serial: u64,
    opening: u64,
    stake: UnfundedStake,
    claimed: ChainCount,
    funded_through: BlockHeight,
    built: Result<PendingTx, StakeError>,
}

impl Message<FundingBuilt> for StakeEngine {
    /// `Some`: send it. `None`: the funding is settled.
    type Reply = Option<FundingToSend>;

    async fn handle(
        &mut self,
        msg: FundingBuilt,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if self.funding.as_ref().map(|funding| funding.serial) != Some(msg.serial) {
            // Not the funding this owner started; nothing records it.
            if let Ok(funding) = &msg.built {
                msg.services.discard(funding.id);
            }
            return None;
        }
        match self.record_built(msg).await {
            Ok(send) => Some(send),
            Err(next) => {
                self.settle_funding(next).await;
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

/// The funding task panicked ([`CatchPanic`]). It is told, so the error stops
/// the stake engine (`on_panic`): the fail-stop a panic in its handler would
/// have had.
#[derive(Debug, thiserror::Error)]
#[error("the stake's funding task panicked; the stake engine stops")]
pub(super) struct FundingPanicked;

impl Message<FundingSettled> for StakeEngine {
    type Reply = Result<(), FundingPanicked>;

    async fn handle(
        &mut self,
        msg: FundingSettled,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if self.funding.as_ref().map(|funding| funding.serial) != Some(msg.serial) {
            return Ok(());
        }
        if msg.panicked {
            return Err(FundingPanicked);
        }
        self.settle_funding(GatherNext::Done).await;
        Ok(())
    }
}

/// Answer an ask; a told message has no one to answer.
pub(super) fn answer<R: kameo::Reply>(reply: Option<ReplySender<R>>, value: R) {
    if let Some(reply) = reply {
        reply.send(value);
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
    /// was built and not recorded is released, with its inputs.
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
            task,
            gather,
            parked: Vec::new(),
        });
    }

    /// Steps 1 and 2 of the funding (see [`Self::order_funding`]), for the
    /// funding [`run_funding`] built. `Ok`: it is recorded and is sent next.
    /// `Err`: what the gather does now; the funding, if one was built, is
    /// released.
    async fn record_built(&mut self, msg: FundingBuilt) -> Result<FundingToSend, GatherNext> {
        let FundingBuilt {
            services,
            serial: _,
            opening,
            stake,
            claimed,
            funded_through,
            built,
        } = msg;
        let release = |built: &Result<PendingTx, StakeError>| {
            if let Ok(funding) = built {
                services.discard(funding.id);
            }
        };
        // A cancel replaced or ended the opening while the funding was built.
        if !self
            .open
            .as_ref()
            .is_some_and(|open| open.opening == opening)
        {
            release(&built);
            return Err(GatherNext::Done);
        }
        // A new agreement changed the stake while the funding was built: the
        // gather prices it again.
        match services.saved_stake().await {
            Ok(SavedStake::Unfunded(saved)) if saved == stake => {}
            Ok(SavedStake::Unfunded(saved)) if saved.persona == stake.persona => {
                release(&built);
                return Err(GatherNext::Again);
            }
            Ok(_) => {
                release(&built);
                return Err(GatherNext::Done);
            }
            Err(e) => {
                release(&built);
                return Err(self.wait_on_error("reading the stake", &e));
            }
        }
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
            Ok(false) => {
                services.discard(funding.id);
                return Err(GatherNext::Done);
            }
            Err(e) => {
                services.discard(funding.id);
                return Err(self.wait_on_error("recording the funding", &e));
            }
        }
        Ok(FundingToSend {
            funding_tx: canonical_tx_id(&funding.tx_bytes),
            funding,
            saved: saving.elapsed(),
        })
    }

    /// The funding is done: answer the gather with `next`, then run what
    /// waited for it, in order. A stake that is done is no longer open.
    async fn settle_funding(&mut self, next: GatherNext) {
        let Some(funding) = self.funding.take() else {
            return;
        };
        if matches!(next, GatherNext::Done)
            && self
                .open
                .as_ref()
                .is_some_and(|open| open.opening == funding.opening)
        {
            // The gather is waiting for this answer; it ends on it, so it is
            // let go rather than stopped.
            self.open = None;
            self.progress.send_replace(None);
        }
        if let Some(gather) = funding.gather {
            gather.send(Ok(next));
        }
        for parked in funding.parked {
            match parked {
                Parked::Pause(reply) => answer(reply, ()),
                Parked::Withdraw(msg, reply) => {
                    let withdrawn = self.withdraw(msg).await;
                    answer(reply, withdrawn);
                }
                Parked::Stop(msg, reply) => {
                    let stopped = self.stop_persona(msg).await;
                    answer(reply, stopped);
                }
            }
        }
    }

    /// Park `msg` behind the funding being made, or hand it back when there
    /// is none.
    pub(super) fn park(&mut self, parked: Parked) -> Option<Parked> {
        match self.funding.as_mut() {
            Some(funding) => {
                funding.parked.push(parked);
                None
            }
            None => Some(parked),
        }
    }

    pub(super) async fn withdraw(
        &mut self,
        msg: WithdrawPlan,
    ) -> Result<Withdrawal, WithdrawFailed> {
        let withdrawal = msg.services.withdraw_plan(msg.persona, msg.at).await?;
        if let Withdrawal::Withdrawn(ended) = &withdrawal {
            self.end_persona(ended.p_slot);
        }
        Ok(withdrawal)
    }

    pub(super) async fn stop_persona(&mut self, msg: StopPersona) -> Result<(), PersistenceError> {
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
        let ticket = services.record_bond(stake.p_slot).await?;
        // The scan reads bonded holds only, so the funding is found this
        // session (SV-Q6).
        self.tag_bonded(stake.p_slot)
            .and_then(|()| self.plan_bond_post(stake.p_slot, ticket, stake.admissible_from))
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
