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
use std::sync::Arc;

use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::pending_post_block::{PlanWait, PlannedPosture};
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::PendingPostBlock;
use shekyl_standoff::draw_cover_amount;
use shekyl_types::{BlockHeight, ChainCount, TxHash};
use shekyl_units::AtomicUnits;

use super::bond_due::DueBlock;
use super::bond_funding_send::{send_bound_funding, FundingNotFollowed};
use super::bond_orchestrator::{planned_holdings, probe_entropy, StakeError};
use super::curve_tree_actor::CurveTreeHandle;
use super::diagnostics::DiscardReason;
use super::error::{ReservationAfterSubmit, SubmitError};
use super::fee_estimator::FeePriority;
use super::holdings_fill::{fill_context, CompleteTreeFillError};
use super::ledger_owner::LedgerStopped;
use super::market_stake::{counted_shards, StakePricer};
use super::pending::{PendingTx, ReservationId, TxDestination, TxRecipient, TxRequest};
use super::pending_post_gate::{ForegroundSession, PendingPostGate, UserPendingPost};
use super::pscan::block_source::daemon_claimed_tip;
use super::pscan::pending_file::WalletFilePendingSealStore;
use super::pscan::pending_store::PendingPostStore;
use super::pscan::start::{load_pscan_state, SealedFiles};
use super::signer::EngineSignerKind;
use super::stake_engine::body_store_actor::BodyStoreHandle;
use super::stake_engine::StakeEngineHandle;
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

/// What a stopped persona still owes, read together
/// ([`stopped_drain_owed`](super::drain_owed::stopped_drain_owed)).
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
    /// funding (`ENGINE_CADENCE_DRIVER.md` §3): the exit-drain leg yields
    /// while it is in flight.
    fn foreground(&self) -> ForegroundSession;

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
        self.files.pending_store()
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
}

#[cfg(test)]
#[path = "stake_services_tests.rs"]
mod tests;
