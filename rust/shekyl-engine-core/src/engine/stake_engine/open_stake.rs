// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake: from its request to its funding
//! (`MARKET_STAKE_ENTRY.md` SL-D11, SL-D19).
//!
//! The stake engine owns it. [`RequestStake`] saves the stake and returns.
//! One task then gathers the shards it owes and hands its result back as
//! [`StakeGathered`], whose handler prices the stake and starts its funding.
//! The funding runs in a task of its own
//! ([`stake_funding`](super::stake_funding)): it builds the funding, asks
//! the owner to record it, sends it, and tells the owner it is done. The
//! gather's question is answered then, so the gather never starts a second
//! funding.
//! [`CancelStake`], [`ConfirmStake`] and the withdrawal of a funded plan
//! ([`WithdrawPlan`]) are messages to the same owner. A cancel or a new
//! agreement that lands while the funding is built ends it in its own
//! handler, and the funding is released: nothing is read again when the
//! build comes back. Once it is recorded the stake is no longer unfunded,
//! and a cancel is refused. No step takes the engine's lock.
//!
//! **What is saved and what is not.** The pending block holds the stake
//! ([`UnfundedStake`]): persona, shards, approved amount. Whether *this
//! session* may send the funding, and how far the gather is, live here and
//! end with the session. A stake resumed at open ([`ResumeStake`]) gathers,
//! and is then ready to fund until its owner agrees again (SL-D19).
//!
//! **The inbox** (`OW-R4`). These messages go through the stake engine's one
//! mailbox: 64 messages, and a sender waits for a place when it is full.
//! [`ScanSwept`] alone does not wait: it is dropped, because the gather looks
//! again on its own timer.
//! Nothing that a handler here waits on ever waits on the stake engine: the
//! pending store's lock is held only across its own file access, and the
//! send pipeline, the key, curve-tree and body-store owners and the node
//! hold no handle to it ([`StakeServices`]). The gather and the funding ask,
//! and the actor never waits on either except to stop it, after aborting it.
//!
//! **The funding's proof** (`OW-R2`) is the stake engine's longest work: on
//! the floor device (a Pi 4) a funding took 4.3 s with one input and 81 s at
//! the input cap, almost all of it the proof (`BENCHMARK_ALIGNMENT.md`
//! BA-G13), and a rebind proves again, up to
//! [`FUNDING_REBINDS`](crate::engine::bond_funding_send::FUNDING_REBINDS)
//! times. That is longer than a requester waits for a shard, so no handler
//! here builds or sends a funding: the receipt signatures of a serving
//! persona are answered while it proves (`OWNERSHIP_ROUND.md` `OW-R5`,
//! package 3). The handler of a message that changes what a funding funds
//! ends it at once ([`StakeEngine::end_funding`]):
//! [`CancelStake`], [`ConfirmStake`], [`PauseGather`], [`WithdrawPlan`],
//! [`StopPersona`], the stake replaced, and the actor's stop. A build ended
//! half way holds no inputs (the reservation is the build's last step), one
//! built and not sent releases them, and one ended in its submit is the send
//! journal's, so a close meets no funding half made and neither a withdrawal
//! nor a stop lands between its record and its send.

use std::collections::BTreeMap;
use std::sync::Arc;

use kameo::actor::{ActorRef, WeakActorRef};
use kameo::message::{Context, Message};
use kameo::reply::DelegatedReply;
use shekyl_engine_state::pending_post_block::{PlanWait, PlannedPosture};
use shekyl_engine_state::{UnfundedEnding, UnfundedStake, Withdrawal};
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;

use super::actor::{persona_canonical_id, StakeEngine};
use super::stake_funding::FundingOrder;
use super::types::{ScanSetupError, StakeEngineError};
use crate::engine::bond_due::DueBlock;
use crate::engine::bond_orchestrator::{funds_still_returning, StakeError};
use crate::engine::error::{PersistenceError, SendError};
use crate::engine::ledger_owner::LedgerStopped;
use crate::engine::pscan::start::DEFAULT_PSCAN_CADENCE;
use crate::engine::stake_lifecycle::FundingWait;
use crate::engine::stake_services::{
    FundingTerms, SavedStake, ShardProgress, StakeServices, StoppedRecords, UnfundedEnd,
    WithdrawFailed,
};
use crate::engine::stake_stage::StageMismatch;

/// What an unfunded stake is waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatherWait {
    /// A shard, the node or the wallet is not ready, for this reason.
    Blocked(PlanWait),
    /// The wallet's balance covers the stake, and part of it cannot be spent
    /// yet.
    BalanceNotReady,
    /// Another stake's funds are still returning to the balance, and a new
    /// persona's funding never overlaps them
    /// (`ARCHIVAL_BOND_POST_DELAY.md` §3.6).
    FundsReturning,
}

/// Where an open stake is between passes. A wait and a ready amount cannot
/// both hold: ready means the last pass held every shard and nothing is
/// blocking the funding except the owner's agreement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpenStakePhase {
    /// A pass has not held every shard, or it is still walking them.
    Gathering {
        /// Why the last pass did not finish, kept while the next one runs.
        /// `None` before the first pass ends, and once a pass has held every
        /// shard: from there the stake waits on nothing while it is funded.
        wait: Option<GatherWait>,
    },
    /// Every shard is held. Funded with `amount` once the owner has agreed
    /// to it, before the padding.
    Ready {
        /// What the stake would be funded with, before the padding.
        amount: AtomicUnits,
    },
}

/// How far the open stake is, for the readers that ask no message of the
/// actor (`staking_info`).
///
/// It carries its persona so a reader matches it to the saved stake, and no
/// shard id: nothing that names a bond's set leaves here (SL-D12). The
/// counts in [`Self::shards`] are how many, not which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StakeProgress {
    pub(crate) persona: PCanonicalId,
    /// Which opening this progress belongs to. A later opening of the same
    /// persona has a different one.
    pub(crate) opening: u64,
    /// `None` until the first pass has read which shards are owed.
    pub(crate) shards: Option<ShardProgress>,
    /// Gathering, or ready for the owner's agreement.
    pub(crate) phase: OpenStakePhase,
}

impl StakeProgress {
    pub(super) fn start(persona: PCanonicalId, opening: u64) -> Self {
        Self {
            persona,
            opening,
            shards: None,
            phase: OpenStakePhase::Gathering { wait: None },
        }
    }

    pub(super) fn note_shards(&mut self, shards: ShardProgress) {
        self.shards = Some(shards);
    }

    pub(super) fn note_wait(&mut self, wait: GatherWait) {
        self.phase = OpenStakePhase::Gathering { wait: Some(wait) };
    }

    /// A pass has held every shard, so the last pass's wait no longer holds.
    /// A stake that is [`OpenStakePhase::Ready`] stays ready: the owner's
    /// agreement is still what it waits for.
    pub(super) fn note_held(&mut self) {
        if matches!(self.phase, OpenStakePhase::Gathering { wait: Some(_) }) {
            self.phase = OpenStakePhase::Gathering { wait: None };
        }
    }

    /// The owner has agreed, so a stake that was [`OpenStakePhase::Ready`]
    /// asks nothing of them: the next pass checks its shards and funds it.
    fn note_agreed(&mut self) {
        if matches!(self.phase, OpenStakePhase::Ready { .. }) {
            self.phase = OpenStakePhase::Gathering { wait: None };
        }
    }

    pub(super) fn note_ready(&mut self, amount: AtomicUnits) {
        self.phase = OpenStakePhase::Ready { amount };
    }
}

/// Why the owner's `cancel` or `confirm` was refused.
#[derive(Debug, thiserror::Error)]
pub enum OpenStakeError {
    /// No stake waits to be funded, which `cancel` and `confirm` are for.
    #[error(transparent)]
    Stage(#[from] StageMismatch),
    /// `confirm` read one opening, and a cancel and a new request replaced
    /// it before the agreement was saved. The agreement is not applied.
    #[error("the stake is no longer the one that was shown; look at it again")]
    Superseded,
    /// The wallet or its node refused.
    #[error(transparent)]
    Stake(#[from] StakeError),
}

/// The open stake, as the actor holds it.
pub(super) struct OpenStake {
    services: Arc<dyn StakeServices>,
    persona: PCanonicalId,
    /// This opening. A gather result and a confirm name it, and a
    /// replacement gets the next one ([`StakeEngine::take_opening`]).
    pub(super) opening: u64,
    /// The owner has agreed, in this session, to the amount the saved stake
    /// names (SL-D19).
    pub(super) approved: bool,
    gather: Option<Gather>,
}

struct Gather {
    task: JoinHandle<()>,
    poke: Arc<Notify>,
}

/// What a gather pass came to.
pub(super) enum GatherResult {
    /// Every shard is held, and this is what the stake needs.
    Held(FundingTerms),
    /// Nobody holds a shard the stake owes.
    Unheld,
}

/// What the gather does after its result was handled.
pub(super) enum GatherNext {
    /// The stake was funded or ended: the gather is done.
    Done,
    /// It is not funded yet; look again later.
    Again,
}

impl SavedStake {
    /// The unfunded stake, or why `cancel` and `confirm` have none to act on.
    pub(crate) fn unfunded(self) -> Result<UnfundedStake, OpenStakeError> {
        match self {
            Self::Unfunded(stake) => Ok(stake),
            Self::Other(stage) => Err(stage.into()),
        }
    }
}

impl StakeEngine {
    /// Make `stake` the open one and start its gather.
    ///
    /// A gather already running is stopped and awaited before the new task
    /// starts, so replacing an opening cannot leave the previous task running.
    async fn open_stake(
        &mut self,
        services: Arc<dyn StakeServices>,
        stake: UnfundedStake,
        approved: bool,
        actor: &ActorRef<Self>,
    ) {
        self.stop_gather().await;
        let persona = stake.persona;
        let opening = self.take_opening();
        self.progress
            .send_replace(Some(StakeProgress::start(persona, opening)));
        let poke = Arc::new(Notify::new());
        let task = tokio::spawn(gather(
            actor.downgrade(),
            Arc::clone(&services),
            stake.posture,
            persona,
            opening,
            self.progress.clone(),
            Arc::clone(&poke),
        ));
        self.open = Some(OpenStake {
            services,
            persona,
            opening,
            approved,
            gather: Some(Gather { task, poke }),
        });
    }

    /// The identity of the next opening. It is not reused in this process.
    fn take_opening(&mut self) -> u64 {
        let opening = self.next_opening;
        self.next_opening = self.next_opening.wrapping_add(1);
        opening
    }

    /// Stop the gather and wait until it is gone, keeping the open stake. The
    /// task is aborted first, so this waits for no node and no reply.
    pub(super) async fn stop_gather(&mut self) {
        if let Some(gather) = self.open.as_mut().and_then(|open| open.gather.take()) {
            gather.task.abort();
            // Cancelled, or it panicked and the hook has logged it.
            let _ended = gather.task.await;
        }
    }

    /// Forget the open stake: it was funded, or it ended. A funding of it
    /// still being built ends with it; one being sent is of a stake already
    /// funded, and goes on.
    pub(super) async fn forget_open_stake(&mut self) {
        self.end_funding(|funding| !funding.recorded, GatherNext::Done)
            .await;
        self.stop_gather().await;
        self.open = None;
        self.progress.send_replace(None);
    }

    /// Show what the stake waits for, and have the gather look again later.
    pub(super) fn wait_on(&self, wait: GatherWait) -> GatherNext {
        self.progress.send_modify(|progress| {
            if let Some(progress) = progress {
                progress.note_wait(wait);
            }
        });
        GatherNext::Again
    }

    /// `error` as a wait, logged with its cause. None of these errors names a
    /// shard: the set is chosen, and only the node, the ledger and the send
    /// pipeline are read past this point.
    pub(super) fn wait_on_error(&self, context: &'static str, error: &StakeError) -> GatherNext {
        tracing::warn!(context, %error, "staking: an open stake was not funded; it is tried again");
        self.wait_on(wait_for(error))
    }

    /// Whether a stopped persona's funds are still returning. The same
    /// function answers the request. An id this actor does not hold refuses
    /// rather than being taken as drained; the stake stays unfunded and the
    /// gather looks again, because ending it would guess.
    pub(super) fn funds_returning(
        &self,
        records: Option<&StoppedRecords>,
    ) -> Result<bool, StakeError> {
        let Some(records) = records else {
            return Ok(false);
        };
        let mut ids = BTreeMap::new();
        for raw in &records.slots {
            let slot = PSlot::from_raw(*raw);
            match self.canonical_id(slot) {
                Ok(id) => {
                    ids.insert(slot, id);
                }
                Err(error) => {
                    return funds_still_returning(
                        &ids,
                        Some(&error),
                        &records.pscan,
                        &records.pending,
                    );
                }
            }
        }
        funds_still_returning(&ids, None, &records.pscan, &records.pending)
    }

    /// The canonical id of the held persona at `slot`.
    pub(super) fn canonical_id(&self, slot: PSlot) -> Result<PCanonicalId, StakeEngineError> {
        let held = self
            .held
            .get(&slot)
            .ok_or(StakeEngineError::LookaheadExhausted { requested: slot })?;
        persona_canonical_id(held.keys())
            .map_err(|e| StakeEngineError::ScanSetup(ScanSetupError::CanonicalId(e)))
    }

    pub(super) fn set_approved(&mut self, approved: bool) {
        if let Some(open) = self.open.as_mut() {
            open.approved = approved;
        }
    }

    /// End the open stake with nothing set aside, writing its outcome.
    pub(super) async fn end_open(
        &mut self,
        services: &dyn StakeServices,
        persona: PCanonicalId,
        ending: UnfundedEnding,
    ) -> GatherNext {
        let at = match services.synced_height().await {
            Ok(Some(height)) => height,
            Ok(None) => return self.wait_on(GatherWait::Blocked(PlanWait::WalletBehind)),
            // The wallet is closing. The stake stays saved, and the next
            // open takes it up again.
            Err(LedgerStopped) => return GatherNext::Done,
        };
        match services.end_unfunded(persona, ending, at).await {
            Ok(_) => GatherNext::Done,
            Err(e) => self.wait_on_error("ending the stake", &e),
        }
    }
}

/// What a stake waits for after `error`.
fn wait_for(error: &StakeError) -> GatherWait {
    GatherWait::from(funding_wait(error))
}

/// Why an open stake's funding failed, other than for a short balance: the
/// closed set it shows while it gathers again (`F5`).
pub(crate) fn funding_wait(error: &StakeError) -> FundingWait {
    let blocked = match error {
        StakeError::FundingBuild(
            SendError::SpendUnavailableRebuilding { .. }
            | SendError::OutputNotYetSpendable { .. }
            | SendError::WalletTooYoungToSpend { .. },
        ) => return FundingWait::BalanceNotReady,
        StakeError::NotSynced
        | StakeError::BehindTheNode
        | StakeError::FundingBuild(SendError::NotSynced) => PlanWait::WalletBehind,
        StakeError::Daemon(_)
        | StakeError::FeeEstimate(_)
        | StakeError::FundingBuild(SendError::Fee(_) | SendError::Io(_)) => {
            PlanWait::NodeUnreachable
        }
        StakeError::Persist(_) | StakeError::SealNotSaved(_) => PlanWait::StoreFailed,
        _ => PlanWait::AssemblyFailed,
    };
    FundingWait::Blocked(blocked)
}

impl From<FundingWait> for GatherWait {
    fn from(wait: FundingWait) -> Self {
        match wait {
            FundingWait::BalanceNotReady => Self::BalanceNotReady,
            FundingWait::Blocked(blocked) => Self::Blocked(blocked),
        }
    }
}

/// Gather the shards `posture` owes, then hand the result to the owner, until
/// the stake is funded or ends.
///
/// It holds the actor weakly: an open stake never keeps the personas' keys
/// resident past the wallet's close.
async fn gather(
    actor: WeakActorRef<StakeEngine>,
    services: Arc<dyn StakeServices>,
    posture: PlannedPosture,
    persona: PCanonicalId,
    opening: u64,
    progress: watch::Sender<Option<StakeProgress>>,
    poke: Arc<Notify>,
) {
    let update = |change: &dyn Fn(&mut StakeProgress)| {
        progress.send_if_modified(|published| {
            let Some(published) = published
                .as_mut()
                .filter(|p| p.persona == persona && p.opening == opening)
            else {
                return false;
            };
            let before = *published;
            change(published);
            *published != before
        });
    };
    let blocked = |wait| {
        update(&|p| p.note_wait(wait));
    };
    loop {
        let pass = services
            .gather(&posture, &|shards| update(&|p| p.note_shards(shards)))
            .await;
        let result = match pass {
            Err(DueBlock::Unbondable) => Some(GatherResult::Unheld),
            Err(DueBlock::Wait(wait)) => {
                blocked(GatherWait::Blocked(wait));
                None
            }
            Ok(()) => match services.terms(&posture).await {
                Ok(terms) => {
                    update(&|p| p.note_held());
                    Some(GatherResult::Held(terms))
                }
                Err(error) => {
                    tracing::warn!(%error, "staking: an open stake could not be priced");
                    blocked(wait_for(&error));
                    None
                }
            },
        };
        if let Some(result) = result {
            let Some(owner) = actor.upgrade() else {
                return;
            };
            let next = owner
                .ask(StakeGathered {
                    persona,
                    opening,
                    result,
                })
                .await;
            drop(owner);
            match next {
                Ok(GatherNext::Again) => {}
                Ok(GatherNext::Done) | Err(_) => return,
            }
        }
        // Most of what a gather waits on moves with the staking scan, which
        // wakes it after each sweep ([`ScanSwept`]). The timer covers the
        // rest (the fee, the balance, a shard's holders), and a wallet whose
        // scan is not sweeping.
        tokio::select! {
            () = tokio::time::sleep(DEFAULT_PSCAN_CADENCE) => {}
            () = poke.notified() => {}
        }
    }
}

/// Save a stake its owner has just approved and start gathering its shards.
/// Nothing is funded, and the reply does not wait for a shard.
pub(crate) struct RequestStake {
    pub(crate) services: Arc<dyn StakeServices>,
    pub(crate) slot: PSlot,
    pub(crate) posture: PlannedPosture,
    pub(crate) amount: AtomicUnits,
    pub(crate) admissible_from: Option<ChainCount>,
}

impl Message<RequestStake> for StakeEngine {
    type Reply = Result<(), StakeError>;

    async fn handle(
        &mut self,
        msg: RequestStake,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let persona = self
            .canonical_id(msg.slot)
            .map_err(|e| StakeError::Engine(e.to_string()))?;
        let stake = UnfundedStake {
            p_slot: msg.slot,
            persona,
            posture: msg.posture,
            amount: msg.amount,
            admissible_from: msg.admissible_from,
        };
        msg.services.save_unfunded(stake.clone()).await?;
        self.forget_open_stake().await;
        self.open_stake(msg.services, stake, true, ctx.actor_ref())
            .await;
        Ok(())
    }
}

/// Gather a stake an earlier session left unfunded, if there is one. Its
/// owner has not agreed to it in this session, so it is funded only after
/// [`ConfirmStake`] (SL-D19). A stake this session already has open keeps its
/// approval, and its gather starts again if it was stopped.
pub(crate) struct ResumeStake {
    pub(crate) services: Arc<dyn StakeServices>,
}

impl Message<ResumeStake> for StakeEngine {
    type Reply = Result<(), StakeError>;

    async fn handle(
        &mut self,
        msg: ResumeStake,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let SavedStake::Unfunded(stake) = msg.services.saved_stake().await? else {
            return Ok(());
        };
        let approved = match &self.open {
            Some(open) if open.persona == stake.persona => {
                if open.gather.is_some() {
                    return Ok(());
                }
                open.approved
            }
            _ => false,
        };
        self.open_stake(msg.services, stake, approved, ctx.actor_ref())
            .await;
        Ok(())
    }
}

/// Stop gathering while the wallet tries to close, keeping the open stake and
/// its approval. A funding being made ends ([`StakeEngine::end_funding`]),
/// so once the reply comes no funding of a stake is half made: one being
/// built is released, one being sent is the send journal's.
/// [`ResumeStake`] starts the gather again if the wallet stays open.
pub(crate) struct PauseGather;

impl Message<PauseGather> for StakeEngine {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: PauseGather,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // One being sent is of a stake already funded: its gather is done.
        // One being built leaves the stake unfunded, to be gathered again.
        self.end_funding(|funding| funding.recorded, GatherNext::Done)
            .await;
        self.end_funding(|_| true, GatherNext::Again).await;
        self.stop_gather().await;
    }
}

/// The staking scan finished a sweep and saved it: the gather looks again
/// now.
///
/// A complete tree is gathered only while the scan is level with the node's
/// finality horizon, and the horizon moves with every block. On a timer of its
/// own the gather can keep reading the scan just before its next sweep, behind
/// every time.
pub(super) struct ScanSwept;

impl Message<ScanSwept> for StakeEngine {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: ScanSwept,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if let Some(gather) = self.open.as_ref().and_then(|open| open.gather.as_ref()) {
            gather.poke.notify_one();
        }
    }
}

/// The gather's result (SL-D11). A result that funds starts the funding
/// ([`stake_funding`](super::stake_funding)), and the gather's answer
/// waits for it.
pub(super) struct StakeGathered {
    persona: PCanonicalId,
    /// The opening whose gather produced this. A result from an earlier
    /// opening is dropped, even when the persona was reused.
    opening: u64,
    result: GatherResult,
}

/// What a gather's result comes to.
enum Gathered {
    /// The gather's answer, now.
    Next(GatherNext),
    /// A funding to start; the answer comes when it is done.
    Fund(Arc<dyn StakeServices>, Box<FundingOrder>),
}

impl StakeEngine {
    async fn gathered(&mut self, msg: StakeGathered) -> Gathered {
        // A result queued for an opening that has since been replaced, or
        // whose gather was stopped, is dropped. Persona is not enough: a
        // cancel and a new request reuse it.
        let Some(services) = self
            .open
            .as_ref()
            .filter(|open| {
                open.opening == msg.opening && open.persona == msg.persona && open.gather.is_some()
            })
            .map(|open| Arc::clone(&open.services))
        else {
            return Gathered::Next(GatherNext::Done);
        };
        // An ended opening's funding is still being made: one funding at a
        // time, so its inputs are not counted twice. They are held until it
        // is built and released.
        if self.funding.is_some() {
            return Gathered::Next(self.wait_on(GatherWait::BalanceNotReady));
        }
        let next = match services.saved_stake().await {
            Err(e) => self.wait_on_error("reading the stake", &e),
            Ok(SavedStake::Unfunded(stake)) if stake.persona == msg.persona => match msg.result {
                GatherResult::Held(terms) => {
                    match self
                        .order_funding(&*services, stake, terms, msg.opening)
                        .await
                    {
                        Ok(order) => return Gathered::Fund(services, Box::new(order)),
                        Err(next) => next,
                    }
                }
                GatherResult::Unheld => {
                    self.end_open(&*services, msg.persona, UnfundedEnding::Unheld)
                        .await
                }
            },
            Ok(_) => GatherNext::Done,
        };
        if matches!(next, GatherNext::Done) {
            // The gather is waiting for this reply; it ends on it, so it is
            // let go rather than stopped.
            self.open = None;
            self.progress.send_replace(None);
        }
        Gathered::Next(next)
    }
}

impl Message<StakeGathered> for StakeEngine {
    type Reply = DelegatedReply<Result<GatherNext, StakeEngineError>>;

    async fn handle(
        &mut self,
        msg: StakeGathered,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (delegated, reply) = ctx.reply_sender();
        match self.gathered(msg).await {
            Gathered::Next(next) => {
                if let Some(reply) = reply {
                    reply.send(Ok(next));
                }
            }
            Gathered::Fund(services, order) => {
                self.start_funding(services, *order, reply, ctx.actor_ref());
            }
        }
        delegated
    }
}

/// The owner agrees to fund the open stake for `amount` (SL-D19).
pub(crate) struct ConfirmStake {
    pub(crate) services: Arc<dyn StakeServices>,
    /// What the owner was shown and agreed to.
    pub(crate) amount: AtomicUnits,
    /// What the stake needs, read just before this message.
    pub(crate) needed: AtomicUnits,
    /// The opening the caller read before it asked the node. `None`: there
    /// was no open stake then. A replacement opened since then does not
    /// take this agreement.
    pub(crate) opening: Option<u64>,
}

impl Message<ConfirmStake> for StakeEngine {
    type Reply = Result<(), OpenStakeError>;

    async fn handle(
        &mut self,
        msg: ConfirmStake,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if self.open.as_ref().map(|open| open.opening) != msg.opening {
            return Err(OpenStakeError::Superseded);
        }
        let stake = msg.services.saved_stake().await?.unfunded()?;
        if msg.amount < msg.needed {
            return Err(StakeError::AmountCannotBond {
                amount: msg.amount.to_raw(),
                required: msg.needed.to_raw(),
            }
            .into());
        }
        msg.services.approve(stake.persona, msg.amount).await?;
        // The funding being built was for the stake as it was: the gather
        // prices it again.
        self.end_funding(
            |funding| !funding.recorded && funding.persona == stake.persona,
            GatherNext::Again,
        )
        .await;
        let continued = match &mut self.open {
            Some(OpenStake {
                persona,
                approved,
                gather: Some(gather),
                ..
            }) if *persona == stake.persona => {
                *approved = true;
                self.progress.send_modify(|progress| {
                    if let Some(progress) = progress {
                        progress.note_agreed();
                    }
                });
                gather.poke.notify_one();
                true
            }
            _ => false,
        };
        if !continued {
            self.open_stake(msg.services, stake, true, ctx.actor_ref())
                .await;
        }
        Ok(())
    }
}

/// The owner cancels the open stake before it is funded.
pub(crate) struct CancelStake {
    pub(crate) services: Arc<dyn StakeServices>,
}

impl Message<CancelStake> for StakeEngine {
    type Reply = Result<(), OpenStakeError>;

    async fn handle(
        &mut self,
        msg: CancelStake,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let stake = msg.services.saved_stake().await?.unfunded()?;
        let at = msg
            .services
            .synced_height()
            .await
            .map_err(|e| StakeError::Engine(e.to_string()))?
            .ok_or(StakeError::NotSynced)?;
        match msg
            .services
            .end_unfunded(stake.persona, UnfundedEnding::Cancelled, at)
            .await?
        {
            UnfundedEnd::Ended => {
                self.forget_open_stake().await;
                Ok(())
            }
            UnfundedEnd::Other(stage) => Err(stage.into()),
        }
    }
}

/// The owner withdraws `persona`'s funded stake before its bond is signed
/// (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3, ruled 2026-11-26). Once the ending
/// is durable the persona never serves again; its funding is drained by the
/// staking scan. A funding of the plan still being sent ends first.
pub(crate) struct WithdrawPlan {
    pub(crate) services: Arc<dyn StakeServices>,
    pub(crate) persona: PCanonicalId,
    pub(crate) at: BlockHeight,
}

impl Message<WithdrawPlan> for StakeEngine {
    type Reply = Result<Withdrawal, WithdrawFailed>;

    async fn handle(
        &mut self,
        msg: WithdrawPlan,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.withdraw(msg).await
    }
}

/// The owner stops the persona at `slot` for good (`SINGLE_STAKE_ENTRY.md`
/// SV-Q5): the stop is saved, then the persona stops being the one this
/// wallet serves. A failed or unconfirmed save stops nothing. A funding of
/// the persona ends first.
pub(crate) struct StopPersona {
    pub(crate) services: Arc<dyn StakeServices>,
    pub(crate) slot: PSlot,
}

impl Message<StopPersona> for StakeEngine {
    type Reply = Result<(), PersistenceError>;

    async fn handle(
        &mut self,
        msg: StopPersona,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.stop_persona(msg).await
    }
}

#[cfg(test)]
#[path = "open_stake_tests.rs"]
mod tests;
