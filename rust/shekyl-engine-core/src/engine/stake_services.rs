// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the stake engine reaches outside itself to gather and fund a stake
//! (`MARKET_STAKE_ENTRY.md` SL-D11): the wallet's node, its ledger, its
//! stores and its send pipeline.
//!
//! [`StakeEngine`](super::stake_engine::StakeEngine) owns the open stake, and
//! its handlers and its gather run without the engine's lock. So they hold
//! these parts and never the engine: [`EngineStakeServices`] is the parts,
//! cloned out under one brief read, and [`StakeServices`] is the object-safe
//! face the actor sees, because the actor carries none of the engine's type
//! parameters.
//!
//! Nothing here asks the stake engine anything. That is what keeps the
//! actor's waits free of a cycle (`OW-R4`): every wait a handler makes
//! through this trait ends at an owner that never waits on the actor.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, PoisonError};

use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::pending_post_block::{
    PendingBondPlan, PlanWait, PlannedPosture, UnsentEnding,
};
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::{PendingPostBlock, UnfundedEnding, UnfundedStake, Withdrawal};
use shekyl_standoff::draw_cover_amount;
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId, PSlot, TxHash};
use shekyl_units::AtomicUnits;

use super::bond_due::DueBlock;
use super::bond_funding_send::{follow_reanchored_funding, send_bound_funding, FundingNotFollowed};
use super::bond_orchestrator::{in_flight_refusal, planned_holdings, probe_entropy, StakeError};
use super::curve_tree_actor::CurveTreeHandle;
use super::diagnostics::DiscardReason;
use super::dispatch_durability::require_confirmed;
use super::error::{PersistenceError, ReservationAfterSubmit, SubmitError};
use super::fee_estimator::FeePriority;
use super::holdings_fill::{fill_context, CompleteTreeFillError};
use super::ledger_owner::LedgerStopped;
use super::market_stake::{counted_shards, StakePricer};
use super::pending::{PendingTx, ReservationId, TxDestination, TxRecipient, TxRequest};
use super::pending_post_gate::{ForegroundSession, PendingPostGate, UserPendingPost};
use super::pscan::block_source::daemon_claimed_tip;
use super::pscan::pending_file::WalletFilePendingSealStore;
use super::pscan::pending_store::{PendingPostStore, SealError};
use super::pscan::start::{load_pscan_state, SealedFiles};
use super::signer::EngineSignerKind;
use super::stake_engine::body_store_actor::BodyStoreHandle;
use super::stake_engine::StakeEngineHandle;
use super::stake_stage::StageMismatch;
use super::stake_timing::OsRngGapAdapter;
use super::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use super::{Engine, LedgerHandle};
use shekyl_engine_file::WalletFile;

/// A future behind the object-safe [`StakeServices`].
pub(crate) type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How many of the shards a stake owes are on this computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardProgress {
    /// The owed shards the body store holds.
    pub held: u64,
    /// The shards the stake owes.
    pub owed: u64,
}

impl ShardProgress {
    /// `missing` of `owed` shards are not on this computer yet.
    fn reporting(owed: usize, missing: usize) -> Self {
        let owed = counted_shards(owed);
        let missing = counted_shards(missing);
        Self {
            held: owed
                .checked_sub(missing)
                .expect("the shards still missing are some of the shards owed"),
            owed,
        }
    }
}

/// What a stake needs at the moment it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FundingTerms {
    /// The bond, its post's fee and the exit's fee at today's rate, before
    /// the padding.
    pub(crate) needed: AtomicUnits,
    /// The least fee of the send that funds the persona. It does not depend
    /// on the set.
    pub(crate) funding_fee: AtomicUnits,
    /// The count the wallet's node claims.
    pub(crate) claimed: ChainCount,
}

/// The wallet's stake in flight, by whether its funding has been recorded.
#[derive(Debug)]
pub(crate) enum SavedStake {
    /// Saved at its request, and not funded.
    Unfunded(UnfundedStake),
    /// No stake waits to be funded: this is what the wallet has.
    Other(StageMismatch),
}

impl SavedStake {
    pub(crate) fn of(block: &PendingPostBlock) -> Self {
        match block.unfunded() {
            Some(stake) => Self::Unfunded(stake.clone()),
            None => Self::Other(StageMismatch::of(block, None)),
        }
    }
}

/// What ending an unfunded stake came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnfundedEnd {
    /// It ended, and its outcome is written.
    Ended,
    /// It was not there to end: this is what the wallet has.
    Other(StageMismatch),
}

/// What a stopped persona still owes, read together
/// ([`stopped_drain_owed`](super::cadence::stopped_drain_owed)).
pub(crate) struct StoppedRecords {
    pub(crate) slots: BTreeSet<u32>,
    pub(crate) pscan: PScanState,
    pub(crate) pending: PendingPostBlock,
}

/// The wallet's parts an open stake uses. See the module docs.
pub(crate) trait StakeServices: Send + Sync + 'static {
    /// The wallet ledger's synced height, `None` before its first block.
    fn synced_height(&self) -> Boxed<'_, Result<Option<BlockHeight>, LedgerStopped>>;

    /// Register a user's stake on the pending-post gauge for the span of its
    /// funding (`ENGINE_CADENCE_DRIVER.md` §3): background claims yield, and
    /// the dispatch driver does not judge the funding missing before it is
    /// sent.
    fn foreground(&self) -> ForegroundSession;

    /// The saved stake, read by its stage.
    fn saved_stake(&self) -> Boxed<'_, Result<SavedStake, StakeError>>;

    /// Save `stake`, refusing while another is in flight or its funds are
    /// returning. The check and the save are one cycle under the store's
    /// lock.
    fn save_unfunded(&self, stake: UnfundedStake) -> Boxed<'_, Result<(), StakeError>>;

    /// Save `amount` as what `persona`'s unfunded stake may cost.
    fn approve(
        &self,
        persona: PCanonicalId,
        amount: AtomicUnits,
    ) -> Boxed<'_, Result<(), StakeError>>;

    /// End `persona`'s unfunded stake with its outcome.
    fn end_unfunded(
        &self,
        persona: PCanonicalId,
        ending: UnfundedEnding,
        at: BlockHeight,
    ) -> Boxed<'_, Result<UnfundedEnd, StakeError>>;

    /// Bring every shard `posture` owes into the body store, reporting each
    /// step. Held shards are not fetched again.
    fn gather<'a>(
        &'a self,
        posture: &'a PlannedPosture,
        progress: &'a (dyn Fn(ShardProgress) + Send + Sync),
    ) -> Boxed<'a, Result<(), DueBlock>>;

    /// What `posture` needs now, from the node and the wallet's tree.
    fn terms<'a>(
        &'a self,
        posture: &'a PlannedPosture,
    ) -> Boxed<'a, Result<FundingTerms, StakeError>>;

    /// The stopped personas' records, or `None` when no persona is stopped
    /// or nothing has been scanned.
    fn stopped_records(&self) -> Boxed<'_, Result<Option<StoppedRecords>, StakeError>>;

    /// Build the funding: one output to `destination` carrying `amount` and
    /// the cover.
    fn build_funding(
        &self,
        destination: PersonaDestination,
        amount: AtomicUnits,
    ) -> Boxed<'_, Result<PendingTx, StakeError>>;

    /// Release a built funding's inputs. A funding that was sent, or is
    /// being sent, holds none of its own any more, and this does nothing.
    fn discard(&self, id: ReservationId);

    /// Save the persona's bond record ([`record_bond_in`](super::stake_persist::record_bond_in)).
    fn record_bond(&self, slot: PSlot) -> Boxed<'_, Result<(), StakeError>>;

    /// Replace the unfunded stake with `plan`, in one confirmed save. `false`
    /// when its persona has no unfunded stake any more.
    fn record_funding(&self, plan: PendingBondPlan) -> Boxed<'_, Result<bool, StakeError>>;

    /// Send `funding` under the id the plan of `persona` names.
    fn send_funding<'a>(
        &'a self,
        persona: PCanonicalId,
        funding: &'a PendingTx,
        funding_tx: TxHash,
    ) -> Boxed<'a, FundingSent>;

    /// End `persona`'s plan unfunded: its funding was never sent.
    fn end_unpaid(&self, persona: PCanonicalId) -> Boxed<'_, ()>;

    /// Withdraw `persona`'s planned stake in one confirmed save.
    fn withdraw_plan(
        &self,
        persona: PCanonicalId,
        at: BlockHeight,
    ) -> Boxed<'_, Result<Withdrawal, WithdrawFailed>>;

    /// Save that the persona at `slot` is stopped ([`record_stop_in`](super::stake_persist::record_stop_in)).
    fn record_stop(&self, slot: PSlot) -> Boxed<'_, Result<(), PersistenceError>>;
}

/// What became of a funding handed to the node.
#[derive(Debug)]
pub(crate) enum FundingSent {
    /// The node has it, or may: the plan waits for the scan to find it.
    Sent,
    /// It was handed to the node with no verdict: the send journal holds
    /// it, and the plan waits for the scan.
    InFlight,
    /// It was never sent, for this cause. Its reservation is released.
    NotSent(SubmitError),
    /// The plan could not follow the funding's new id, so nothing was sent.
    /// Its reservation is released.
    NotFollowed(String),
}

/// Why a withdrawal was not saved.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WithdrawFailed {
    /// The ending was written and its save not confirmed.
    #[error("{0}")]
    NotConfirmed(#[source] PersistenceError),
    /// The pending store could not be read or written.
    #[error("{0}")]
    Store(String),
    /// The stake engine is not running.
    #[error("the staking actor has stopped")]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    Stopped,
}

/// [`StakeServices`] over an open wallet's parts.
pub(crate) struct EngineStakeServices<D, P> {
    pub(crate) daemon: D,
    pub(crate) curve_tree: CurveTreeHandle,
    pub(crate) ledger: LedgerHandle,
    pub(crate) pending: Arc<P>,
    pub(crate) files: SealedFiles,
    pub(crate) gate: Arc<PendingPostGate>,
    pub(crate) bodies: BodyStoreHandle,
}

impl<D, P> EngineStakeServices<D, P> {
    fn store(&self) -> PendingPostStore<WalletFilePendingSealStore> {
        self.files.pending_store(self.gate.clone())
    }
}

impl<D: DaemonEngine, P: PendingTxEngine> EngineStakeServices<D, P> {
    /// Send `funding` under `funding_tx`, the id its plan names; `follow`
    /// moves the plan to a re-anchored id with a confirmed save before the
    /// funding leaves under it ([`send_bound_funding`]). What was not sent
    /// is released.
    pub(crate) async fn send_following<Follow, Followed>(
        &self,
        funding: &PendingTx,
        funding_tx: TxHash,
        follow: Follow,
    ) -> FundingSent
    where
        Follow: FnMut(TxHash) -> Followed,
        Followed: Future<Output = Result<(), FundingNotFollowed>>,
    {
        let (id, seen_gen) = (funding.id, funding.content_gen);
        // The plan names its funding by id, and the send must leave under
        // that id: a funding sent under another one is never found by the
        // scan, and the plan would end unfunded with the payment out. A
        // submit-time re-anchor re-proves the funding under a new id; the
        // bound submit then sends nothing, the plan follows the new id with
        // a confirmed save, and the submit is made again bound to it.
        let sent = send_bound_funding(
            funding_tx,
            |bound| self.pending.submit_bound(id, seen_gen, bound),
            follow,
        )
        .await;
        let error = match sent {
            Ok((Ok(_receipt), _)) => return FundingSent::Sent,
            Ok((Err(e), _)) => e,
            Err(detail) => {
                self.discard(id);
                return FundingSent::NotFollowed(detail);
            }
        };
        match error.reservation_after() {
            // The send journal holds it until a verdict, and the plan waits
            // for the scan (W3).
            ReservationAfterSubmit::InFlight => {
                tracing::warn!(%error, "stake funding sent without a verdict; the plan waits");
                FundingSent::InFlight
            }
            ReservationAfterSubmit::Held => {
                self.discard(id);
                FundingSent::NotSent(error)
            }
            ReservationAfterSubmit::Gone => FundingSent::NotSent(error),
        }
    }
}

#[allow(private_bounds)] // same Engine-trait privacy posture as start_pscan_with
impl<S, D, E, R, P> Engine<S, D, LedgerHandle, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Self: Send + Sync,
{
    /// The wallet's parts an open stake of `stake` uses, for a caller that
    /// then lets the engine's lock go.
    pub(crate) fn stake_services(
        &self,
        stake: &StakeEngineHandle,
    ) -> Arc<EngineStakeServices<D, P>> {
        Arc::new(EngineStakeServices {
            daemon: self.daemon().clone(),
            curve_tree: self.curve_tree.clone(),
            ledger: self.ledger.clone(),
            pending: Arc::clone(&self.pending),
            files: self.sealed_files(),
            gate: Arc::clone(&self.pending_gate),
            bodies: stake.bodies.clone(),
        })
    }
}

/// A pending-store failure as a stake answers it. The store names no shard
/// and no amount.
fn store_failed(context: &str, e: impl std::fmt::Display) -> StakeError {
    StakeError::State(format!("{context}: {e}"))
}

/// `amount` plus the funding seam's cover (`ARCHIVAL_COVER_DRAW.md` §8).
///
/// The persona stakes the floor and holds the cover as working capital.
/// Without it the funding carries a clean bond-shaped amount: a direct
/// amount fingerprint tying the principal's send to the public bond. The
/// cover is system-determined, never a caller parameter: a caller-chosen
/// cover is a cross-wallet uniformity break, which is itself the leak.
///
/// The source is probed first so a dead RNG returns a typed refusal; the
/// draw's panic stays the backstop for a source dying between probe and
/// draw, which must never yield a silent low-entropy cover.
fn funded_with_cover(amount: AtomicUnits) -> Result<AtomicUnits, StakeError> {
    probe_entropy()?;
    let cover = AtomicUnits::from_raw(draw_cover_amount(
        &mut OsRngGapAdapter,
        shekyl_archival_retention::archival_params().bond_floor_atomic,
    ));
    amount.checked_add(cover).ok_or(StakeError::CoverOverflow {
        stake: amount.to_raw(),
        cover: cover.to_raw(),
    })
}

/// A stake's funding: one output to the persona, carrying `funded`.
///
/// One recipient, so the persona's funding is one output and its bond
/// post spends one input from it (GF4b-2, `SINGLE_STAKE_ENTRY.md` SV-Q1).
/// A second recipient here would put that count on chain.
pub(super) fn stake_funding_request(
    destination: PersonaDestination,
    funded: AtomicUnits,
) -> TxRequest {
    TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::OwnPersona(destination),
            amount_atomic_units: funded,
            rid: None,
        }],
        priority: FeePriority::Standard,
    }
}

impl<D: DaemonEngine, P: PendingTxEngine> StakeServices for EngineStakeServices<D, P> {
    fn synced_height(&self) -> Boxed<'_, Result<Option<BlockHeight>, LedgerStopped>> {
        Box::pin(self.ledger.synced_height())
    }

    fn foreground(&self) -> ForegroundSession {
        ForegroundSession::enter(UserPendingPost::Stake, &self.gate)
    }

    fn saved_stake(&self) -> Boxed<'_, Result<SavedStake, StakeError>> {
        Box::pin(async move {
            self.store()
                .read(SavedStake::of)
                .await
                .map_err(|e| store_failed("pending read", e))
        })
    }

    fn save_unfunded(&self, stake: UnfundedStake) -> Boxed<'_, Result<(), StakeError>> {
        Box::pin(async move {
            self.store()
                .mutate(|block| {
                    if let Some(refusal) = in_flight_refusal(block) {
                        return (false, Err(refusal));
                    }
                    // Nothing is in flight, so the save is never refused; a
                    // `false` here would still be the in-flight answer.
                    let saved = block.save_unfunded(stake);
                    (saved, saved.then_some(()).ok_or(StakeError::BondInFlight))
                })
                .await
                .map_err(|e| store_failed("saving the stake", e))?
        })
    }

    fn approve(
        &self,
        persona: PCanonicalId,
        amount: AtomicUnits,
    ) -> Boxed<'_, Result<(), StakeError>> {
        Box::pin(async move {
            self.store()
                .mutate(|block| (block.approve_amount(&persona, amount), ()))
                .await
                .map_err(|e| store_failed("saving the approved amount", e))
        })
    }

    fn end_unfunded(
        &self,
        persona: PCanonicalId,
        ending: UnfundedEnding,
        at: BlockHeight,
    ) -> Boxed<'_, Result<UnfundedEnd, StakeError>> {
        Box::pin(async move {
            self.store()
                .mutate(|block| {
                    if block.end_unfunded(&persona, ending, at).is_some() {
                        (true, UnfundedEnd::Ended)
                    } else {
                        (false, UnfundedEnd::Other(StageMismatch::of(block, None)))
                    }
                })
                .await
                .map_err(|e| store_failed("ending the stake", e))
        })
    }

    fn gather<'a>(
        &'a self,
        posture: &'a PlannedPosture,
        progress: &'a (dyn Fn(ShardProgress) + Send + Sync),
    ) -> Boxed<'a, Result<(), DueBlock>> {
        Box::pin(async move {
            let holdings =
                planned_holdings(posture).map_err(|e| DueBlock::assembly("stake posture", e))?;
            let fill_failed = |e| DueBlock::from_fill(CompleteTreeFillError::Fill(e));
            let ctx = fill_context(&self.daemon, self.bodies.clone(), self.files.clone())
                .await
                .map_err(fill_failed)?;
            let owed = match posture {
                PlannedPosture::SupportCompleteTree => {
                    ctx.complete_tree_shards().map_err(DueBlock::from_fill)?
                }
                PlannedPosture::Market { .. } => ctx
                    .named_shards(&holdings)
                    .map_err(DueBlock::from_market_fill)?,
            };
            let mut missing = Vec::new();
            for shard in &owed {
                if !ctx.holds(*shard).await.map_err(fill_failed)? {
                    missing.push(*shard);
                }
            }
            let count = |missing: usize| ShardProgress::reporting(owed.len(), missing);
            progress(count(missing.len()));
            // A shard whose holders did not answer does not hold up the
            // others: what can be gathered now is. Every other failure is the
            // node's or the disk's and would meet the next shard too, so it
            // ends the pass.
            let mut left = missing.len();
            let mut unavailable = false;
            for shard in missing {
                match ctx.fill_one(shard).await.map_err(fill_failed) {
                    Ok(()) => {
                        left -= 1;
                        progress(count(left));
                    }
                    Err(DueBlock::Wait(PlanWait::ShardUnavailable)) => {
                        unavailable = true;
                    }
                    Err(block) => return Err(block),
                }
            }
            if unavailable {
                return Err(DueBlock::Wait(PlanWait::ShardUnavailable));
            }
            Ok(())
        })
    }

    fn terms<'a>(
        &'a self,
        posture: &'a PlannedPosture,
    ) -> Boxed<'a, Result<FundingTerms, StakeError>> {
        Box::pin(async move {
            let holdings =
                planned_holdings(posture).map_err(|e| StakeError::State(e.to_string()))?;
            let pricer = StakePricer::load(&self.daemon, &self.curve_tree).await?;
            let claimed = daemon_claimed_tip(&self.daemon).await.map_err(|e| {
                e.remedy().map_or_else(
                    || StakeError::State(format!("the node's tip: {e}")),
                    StakeError::Daemon,
                )
            })?;
            Ok(FundingTerms {
                needed: pricer.price(&holdings)?.total(),
                funding_fee: pricer.funding_fee()?,
                claimed,
            })
        })
    }

    fn stopped_records(&self) -> Boxed<'_, Result<Option<StoppedRecords>, StakeError>> {
        Box::pin(async move {
            let slots = self
                .ledger
                .stopped_slots()
                .await
                .map_err(|e| StakeError::Persist(e.to_string()))?;
            if slots.is_empty() {
                return Ok(None);
            }
            let Some(pscan) = load_pscan_state(self.files.clone())
                .await
                .map_err(|e| store_failed("staking records read", e))?
            else {
                return Ok(None);
            };
            let pending = self
                .store()
                .read(PendingPostBlock::clone)
                .await
                .map_err(|e| store_failed("pending read", e))?;
            Ok(Some(StoppedRecords {
                slots,
                pscan,
                pending,
            }))
        })
    }

    fn build_funding(
        &self,
        destination: PersonaDestination,
        amount: AtomicUnits,
    ) -> Boxed<'_, Result<PendingTx, StakeError>> {
        Box::pin(async move {
            let funded = funded_with_cover(amount)?;
            self.pending
                .build(stake_funding_request(destination, funded))
                .await
                .map_err(StakeError::FundingBuild)
        })
    }

    fn discard(&self, id: ReservationId) {
        // An unknown id is already released (`Engine::discard_pending_tx`),
        // and one whose submit is awaiting the daemon is the send journal's:
        // a funding released after it was sent finds one or the other.
        match self.pending.discard(id, DiscardReason::ConsumerExplicit) {
            Ok(())
            | Err(
                super::error::PendingTxError::ReservationNotFound { .. }
                | super::error::PendingTxError::DiscardBlockedPendingDaemonAck { .. },
            ) => {}
            Err(e) => {
                tracing::warn!(error = %e, "discarding an unsent stake funding failed");
            }
        }
    }

    fn record_bond(&self, slot: PSlot) -> Boxed<'_, Result<(), StakeError>> {
        Box::pin(async move {
            self.ledger
                .record_bond(slot)
                .await
                .map_err(|e| StakeError::Persist(e.to_string()))?
                .map_err(|e| StakeError::Persist(e.to_string()))
        })
    }

    fn record_funding(&self, plan: PendingBondPlan) -> Boxed<'_, Result<bool, StakeError>> {
        Box::pin(async move {
            // What `fund` replaced, for the undo of a save that was not
            // confirmed: the two closures run one after the other.
            let replaced = std::sync::Mutex::new(None);
            let (funded, durability) = self
                .store()
                .seal_reporting(
                    |block| {
                        let stake = block.fund(plan);
                        let funded = stake.is_some();
                        *replaced.lock().unwrap_or_else(PoisonError::into_inner) = stake;
                        (funded, funded)
                    },
                    |block| {
                        let stake = replaced
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .take();
                        stake.is_some_and(|stake| block.unfund(stake).is_some())
                    },
                )
                .await
                .map_err(|e| match e {
                    SealError::NotSaved(cause) => StakeError::SealNotSaved(cause),
                    SealError::Store(e) => store_failed("saving the funding", e),
                })?;
            require_confirmed(durability).map_err(StakeError::SealNotSaved)?;
            Ok(funded)
        })
    }

    fn send_funding<'a>(
        &'a self,
        persona: PCanonicalId,
        funding: &'a PendingTx,
        funding_tx: TxHash,
    ) -> Boxed<'a, FundingSent> {
        Box::pin(async move {
            let store = self.store();
            self.send_following(funding, funding_tx, |txid| {
                follow_reanchored_funding(&store, &persona, txid)
            })
            .await
        })
    }

    fn end_unpaid(&self, persona: PCanonicalId) -> Boxed<'_, ()> {
        Box::pin(async move {
            // With nothing scanned (a rescan cleared the tip) the outcome has
            // no height to record, and a failed save leaves the plan too: the
            // dispatch driver judges a funding with no live send unfunded the
            // same way.
            let Ok(Some(at)) = self.ledger.synced_height().await else {
                tracing::warn!(
                    "staking: an unfunded plan is left for the dispatch driver; the wallet \
                     has not scanned a block yet"
                );
                return;
            };
            if let Err(end) = self
                .store()
                .mutate(|block| {
                    let ended = block.end_plan(&persona, UnsentEnding::Unfunded, at);
                    (ended.is_some(), ())
                })
                .await
            {
                tracing::warn!(error = %end, "the unfunded stake's plan could not be ended now");
            }
        })
    }

    fn withdraw_plan(
        &self,
        persona: PCanonicalId,
        at: BlockHeight,
    ) -> Boxed<'_, Result<Withdrawal, WithdrawFailed>> {
        Box::pin(async move {
            let (withdrawal, durability) = self
                .store()
                .mutate_reporting(|block| {
                    let withdrawal = block.withdraw_plan(&persona, at);
                    (matches!(withdrawal, Withdrawal::Withdrawn(_)), withdrawal)
                })
                .await
                .map_err(|e| WithdrawFailed::Store(e.to_string()))?;
            if matches!(withdrawal, Withdrawal::Withdrawn(_)) {
                require_confirmed(durability).map_err(WithdrawFailed::NotConfirmed)?;
            }
            Ok(withdrawal)
        })
    }

    fn record_stop(&self, slot: PSlot) -> Boxed<'_, Result<(), PersistenceError>> {
        Box::pin(async move { self.ledger.record_stop(slot).await? })
    }
}

#[cfg(test)]
#[path = "stake_services_tests.rs"]
mod tests;
