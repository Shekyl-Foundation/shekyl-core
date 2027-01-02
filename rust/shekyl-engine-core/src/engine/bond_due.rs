// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Signing a stake at its due block, and draining a persona whose plan ended
//! (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3, §3.6). The dispatch driver decides
//! **when** (`pscan/dispatch.rs`); this module does the work through the
//! engine, and every secret stays inside the stake actor (rule 36). The
//! request's half, the plan, is `bond_orchestrator.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use shekyl_curve_tree::{ClientError, ReferenceBlock};
use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pending_post_block::{
    EntryGap, PendingBondPost, PendingPostState, PlanWait, PlannedPosture, SignAdmission,
};
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_engine_state::{FundingFate, StakeStage};
use shekyl_tx_builder::TreeContext;
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash};
use tokio::sync::RwLock;

use super::bond_assembly::{BondAssemblyError, FundingInputContext, SpentRecordsDurablyPruned};
use super::bond_orchestrator::planned_holdings;
use super::bond_plan::{canonical_reference, PlanAttempt};
use super::curve_tree_actor::{CurveTreeHandle, CurveTreeHandleError};
use super::drain_orchestrator::NoExitOwed;
use super::fee_policy::FeeEstimatorError;
use super::fee_snapshot::map_daemon_engine_fee_error;
use super::holdings_fill::{CompleteTreeFillError, FilledHoldings, MarketFillError};
use super::p_lane_fee::{p_lane_estimates, BondFunding, PricedShape};
use super::pscan::block_source::daemon_claimed_tip;
use super::signer::EngineSignerKind;
use super::signing_assembly::membership_path_from;
use super::stake_engine::serving::lane::ServingLane;
use super::stake_engine::{AssembledBondPost, StakeEngineError};
use super::traits::{DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine};
use super::transaction_submitter::SubmitSuccess;
use super::Engine;

/// Why signing a stake at its due block did not complete: a reason the plan
/// waits on, or an ending. Mapped once, here, from the fill, the funding
/// and the actor (BD-Q3 as ruled 2026-11-26).
#[derive(Debug)]
pub(crate) enum DueBlock {
    /// The plan waits; the reason is recorded.
    Wait(PlanWait),
    /// The shards the bond owes can no longer be bonded.
    Unbondable,
}

/// The staking scan has not reached the block a fill judges its shards at.
///
/// Heights only. A shard id from the selected set is not a parameter: a log
/// that named one would tie this wallet to its staking persona (SL-D12).
fn log_scan_behind(scanned: BlockHeight, needed: BlockHeight) {
    tracing::info!(
        scanned = scanned.to_raw(),
        needed = needed.to_raw(),
        "staking: a stake waits for the staking scan to reach the block its shards \
         are judged at"
    );
}

impl DueBlock {
    /// A failure the wallet cannot name a better reason for: the post could
    /// not be assembled. Logged with its cause, and limited, so a plan that
    /// can never be assembled ends at its maximum and its funding returns.
    pub(crate) fn assembly(context: &'static str, cause: impl std::fmt::Display) -> Self {
        tracing::warn!(context, %cause, "staking: a due stake could not be assembled");
        Self::Wait(PlanWait::AssemblyFailed)
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn into_attempt(self) -> PlanAttempt {
        match self {
            Self::Wait(wait) => PlanAttempt::Wait(wait),
            Self::Unbondable => PlanAttempt::Unbondable,
        }
    }

    /// The fill's failures (`holdings_fill`): a node that disagrees with the
    /// scan, or a store that cannot write are limited; the node's handoff
    /// maps as [`Self::from_handoff`] says; the rest are temporary.
    pub(crate) fn from_fill(e: CompleteTreeFillError) -> Self {
        use super::holdings_fill::FillFailure;
        match e {
            CompleteTreeFillError::ScanBehind { scanned, needed } => {
                log_scan_behind(scanned, needed);
                Self::Wait(PlanWait::WalletBehind)
            }
            CompleteTreeFillError::Fill(f) => match f {
                FillFailure::Handoff { refusal, .. } => Self::from_handoff(&refusal),
                FillFailure::DaemonSyncing => Self::Wait(PlanWait::NodeSyncing),
                FillFailure::Daemon { .. } => Self::Wait(PlanWait::NodeUnreachable),
                FillFailure::ScanStateUnreadable { .. } => Self::Wait(PlanWait::WalletBehind),
                FillFailure::DaemonMismatch { .. } => Self::Wait(PlanWait::NodeMismatch),
                FillFailure::StoreFailed { .. } => Self::Wait(PlanWait::StoreFailed),
            },
        }
    }

    /// The node's refusal to hand over a shard it discarded (`shard_show`),
    /// as `MARKET_STAKE_ENTRY.md` `SL-D11` rules each: a shard nobody holds
    /// ends the plan (`Unbondable`); a failed fetch is a limited wait; a
    /// shard the node calls not final, or open, when the persona scan found
    /// it final is the node disagreeing with the scan (§3.10); no Tor, or
    /// one that is down, is limited; a node behind the chain is the wait a
    /// synchronizing node already is; the node's one bounded fetch being out is
    /// temporary. A refusal outside the method's own is the node breaking its
    /// contract, logged and limited.
    pub(crate) fn from_handoff(refusal: &shekyl_rpc_client::Refusal) -> Self {
        use shekyl_rpc_client::ErrorClass;
        use shekyl_rpc_types::shard_refusal::ShardRefusal;
        match refusal.class {
            ErrorClass::RefusedByMethod => match ShardRefusal::read(&refusal.diagnostic) {
                Some(ShardRefusal::Unheld { .. }) => Self::Unbondable,
                Some(ShardRefusal::Unavailable { .. }) => Self::Wait(PlanWait::ShardUnavailable),
                Some(ShardRefusal::Unfinal { .. } | ShardRefusal::Open { .. }) => {
                    Self::Wait(PlanWait::NodeMismatch)
                }
                Some(ShardRefusal::TorOff) => Self::Wait(PlanWait::NodeTorOff),
                Some(ShardRefusal::TorDown) => Self::Wait(PlanWait::NodeTorDown),
                Some(ShardRefusal::Behind { .. }) => Self::Wait(PlanWait::NodeSyncing),
                None => Self::assembly("shard handoff", &refusal.diagnostic.code),
            },
            ErrorClass::OverResourceBound
                if refusal.diagnostic.code == shekyl_rpc_types::shard_refusal::codes::BOUND =>
            {
                Self::Wait(PlanWait::ShardFetchBusy)
            }
            _ => Self::assembly("shard handoff", &refusal.diagnostic.code),
        }
    }

    /// The market fill's failures: a named shard the scan has not reached is
    /// temporary; the shared failures map as the complete-tree fill's do. The
    /// request names only final shards, so one that is not final at the due
    /// means the wallet's node is on another chain than the one it was chosen
    /// on (`MARKET_STAKE_ENTRY.md` §3.10, SL-D11).
    pub(crate) fn from_market_fill(e: MarketFillError) -> Self {
        match e {
            MarketFillError::ScanBehind {
                shard: _,
                scanned,
                needed,
            } => {
                log_scan_behind(scanned, needed);
                Self::Wait(PlanWait::WalletBehind)
            }
            MarketFillError::NotFinal { .. } => Self::Wait(PlanWait::NodeMismatch),
            MarketFillError::Fill(f) => Self::from_fill(CompleteTreeFillError::Fill(f)),
        }
    }

    /// The funding's refusals: funding short of the bond plus the live fee is
    /// the fee case; a tree, ledger or leaf behind is temporary. So is the
    /// plan's output gone: the dispatch driver ends a plan whose funding was
    /// spent before it signs one, so here the scan is behind it.
    pub(crate) fn from_funding(e: BondAssemblyError) -> Self {
        match e {
            BondAssemblyError::InsufficientFunding { .. } => Self::Wait(PlanWait::FeeAboveFunding),
            BondAssemblyError::ReferenceResyncing { .. }
            | BondAssemblyError::OutputNotYetDrained { .. }
            | BondAssemblyError::FundingNotYetDeep { .. } => Self::Wait(PlanWait::WalletBehind),
            BondAssemblyError::PlanFundingGone => {
                tracing::warn!(reason = %e, "staking: a due stake was not signed");
                Self::Wait(PlanWait::WalletBehind)
            }
            other => Self::assembly("funding", other),
        }
    }

    pub(crate) fn from_engine(e: StakeEngineError) -> Self {
        match e {
            StakeEngineError::Assembly(BondAssemblyError::InsufficientFunding { .. }) => {
                Self::Wait(PlanWait::FeeAboveFunding)
            }
            StakeEngineError::Assembly(
                BondAssemblyError::OutputNotYetDrained { .. }
                | BondAssemblyError::FundingNotYetDeep { .. }
                | BondAssemblyError::OutputNotYetRegistered { .. },
            ) => Self::Wait(PlanWait::WalletBehind),
            other => Self::assembly("bond assembly", other),
        }
    }

    /// The actor's refusal of the due persona's turn to serve, at `step`
    /// (beginning to serve, or drawing the gap after the other's stop):
    /// another persona still serves, so this one waits for it without limit
    /// (SV-Q4, SV-Q7).
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn from_serving_turn(step: &'static str, e: StakeEngineError) -> Self {
        match e {
            StakeEngineError::AnotherPersonaServing { .. } => {
                Self::Wait(PlanWait::PredecessorServing)
            }
            other => Self::assembly(step, other),
        }
    }
}

/// The funding a due-block read takes off the row it is about to sign.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
struct HeldFunding {
    p_slot: PSlot,
    posture: PlannedPosture,
    /// The row's own reservation: the one output the post spends.
    own: Vec<GlobalOutputIndex>,
}

/// What the due-block read took off the row, owned so the pending lock can
/// drop before the fill. A sent post, an ended plan, and a missing row are
/// [`DueRow::NotSignable`]: Rule 1 is decided here, before any fill or proof.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
enum DueRow {
    /// Nothing to sign. The signed bytes are not built.
    NotSignable,
    /// A plan, signed for the first time at this tick's tip. `awaiting_stop`:
    /// it came due while another persona served and has not drawn the gap
    /// after that one's stop (SV-Q7).
    Plan {
        funding: HeldFunding,
        awaiting_stop: bool,
    },
    /// A post never sent, signed again. `due` is the count it was signed at,
    /// which is where its maximum wait is measured.
    Unsent {
        funding: HeldFunding,
        due: ChainCount,
    },
}

#[allow(private_bounds)] // same Engine-trait privacy posture as start_pscan_with
impl<S, D, L, E, R, P> Engine<S, D, L, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Self: Send + Sync,
{
    /// Sign `persona`'s stake at its due block (`ARCHIVAL_BOND_POST_DELAY.md`
    /// BD-Q3): fill the shards the bond owes, quote the fee at the live rate,
    /// take the plan's own funding at a fresh canonical reference, assemble, prove and
    /// sign inside the actor, and seal the signed post in place of the plan.
    /// The same path re-signs a post never sent whose reference has aged
    /// (Rule 1). The dispatch driver sends the sealed post in the same tick.
    ///
    /// The post is signed only at the canonical reference for `tip`, the
    /// daemon-claimed clock the driver sends on, so its first send carries
    /// reference age 6. A wallet whose scan, tree or ledger is behind that
    /// clock waits (a temporary reason) rather than sign at an older one.
    ///
    /// Assembly runs outside the pending lock; the seal is checked
    /// ([`shekyl_engine_state::PendingPostBlock::sign_plan`]): a plan withdrawn while the post was
    /// proved wins, and the signed bytes are dropped unsent.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) async fn sign_bond_at_due(
        self_arc: Arc<RwLock<Self>>,
        persona: PCanonicalId,
        tip: ChainCount,
    ) -> PlanAttempt {
        match Self::try_sign_bond_at_due(self_arc, persona, tip).await {
            Ok(attempt) => attempt,
            Err(blocked) => blocked.into_attempt(),
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    async fn try_sign_bond_at_due(
        self_arc: Arc<RwLock<Self>>,
        persona: PCanonicalId,
        tip: ChainCount,
    ) -> Result<PlanAttempt, DueBlock> {
        let (daemon, store) = {
            let g = self_arc.read().await;
            (g.daemon().clone(), g.pending_store())
        };

        // The row decides what is signed. A sent post is Rule 1 and returns
        // before the fill: the bytes already sealed are the bytes that send.
        let held = store
            .read(|block| match block.stake_stage(&persona) {
                Some(StakeStage::Plan(plan)) => DueRow::Plan {
                    funding: HeldFunding {
                        p_slot: plan.p_slot,
                        posture: plan.posture.clone(),
                        own: plan.funding_gindexes.clone(),
                    },
                    awaiting_stop: plan.entry_gap == Some(EntryGap::AwaitingDrop),
                },
                Some(StakeStage::Unsent(post)) => DueRow::Unsent {
                    funding: HeldFunding {
                        p_slot: post.p_slot,
                        posture: post.posture.clone(),
                        own: post.funding_gindexes.clone(),
                    },
                    due: post.due,
                },
                Some(StakeStage::Unfunded(_) | StakeStage::Sent(_) | StakeStage::Ended(_))
                | None => DueRow::NotSignable,
            })
            .await
            .map_err(|e| DueBlock::assembly("pending read", e))?;
        // A plan is signed at this tick's tip. A post never sent keeps the
        // due it was signed at, which is where its maximum wait is measured.
        let (
            HeldFunding {
                p_slot,
                posture,
                own,
            },
            post_due,
            resign,
            awaiting_stop,
        ) = match held {
            DueRow::NotSignable => return Ok(PlanAttempt::Raced),
            DueRow::Plan {
                funding,
                awaiting_stop,
            } => (funding, tip, false, awaiting_stop),
            DueRow::Unsent { funding, due } => (funding, due, true, false),
        };

        // A persona begins serving at its due, not at its funding, and at
        // most one serves (`SINGLE_STAKE_ENTRY.md` SV-Q4): while another
        // serves, this one waits. A post never sent is begun again too,
        // because a reopen starts with none serving.
        let stake = { self_arc.read().await.stake_handle() }
            .ok_or(DueBlock::Wait(PlanWait::WalletBehind))?;
        // A plan that came due while another served draws the gap after that
        // one's onion has dropped, and begins at the gap's end (SV-Q7). The
        // actor's serving slot clears before the host's shutdown returns, so
        // the draw waits until the lane is down: a gap counted during the
        // teardown would be spent before the drop.
        if awaiting_stop {
            let lane_down = self_arc.read().await.open_slots.serving.is_down();
            if !lane_down {
                return Err(DueBlock::Wait(PlanWait::PredecessorServing));
            }
            return match stake.draw_stop_gap(p_slot).await {
                Ok(gap) => Ok(PlanAttempt::StopGap(gap)),
                // The plan ended (withdrawn) after this attempt read it.
                Err(StakeEngineError::PersonaEnded { .. }) => Ok(PlanAttempt::Raced),
                Err(e) => Err(DueBlock::from_serving_turn("draw stop gap", e)),
            };
        }
        match stake.begin_serving(p_slot).await {
            Ok(_) => {}
            // The plan ended (withdrawn) after this attempt read it: the actor
            // refused in the turn that would have begun it, so nothing serves.
            Err(StakeEngineError::PersonaEnded { .. }) => return Ok(PlanAttempt::Raced),
            Err(e) => return Err(DueBlock::from_serving_turn("begin serving", e)),
        }
        let canonical = canonical_reference(tip).ok_or(DueBlock::Wait(PlanWait::WalletBehind))?;
        // The post spends its funding once it is ready at this reference
        // under the session's reorg depth (`max(17, depth)`).
        let top = tip.tip().ok_or(DueBlock::Wait(PlanWait::WalletBehind))?;
        let horizon = shekyl_engine_state::SpendHorizon::anchored(
            top,
            canonical,
            self_arc.read().await.file().effective_max_reorg_depth(),
        );

        // The live fee snapshot, refused by name when unusable; the post is
        // priced on its own weight from it.
        let estimates = daemon
            .get_fee_estimates()
            .await
            .map_err(|_| DueBlock::Wait(PlanWait::NodeUnreachable))?;
        let estimates = p_lane_estimates(estimates).map_err(|e| match e {
            FeeEstimatorError::DaemonFeeUnreasonable(_) => {
                DueBlock::Wait(PlanWait::FeeAboveFunding)
            }
            _ => DueBlock::Wait(PlanWait::NodeUnreachable),
        })?;

        // Every shard the bond owes at this block, in the body store before
        // anything is signed (WSS-Q4): shards closed while the plan waited
        // are owed too. The fill's horizon is this tick's `tip`, captured
        // before the wait, and is not read again while the fill runs: a
        // block mined during it must not move the horizon past the sealed
        // scan. The refusal would name a shard of the set, and no log does
        // (SL-D12).
        let holdings = planned_holdings(&posture).map_err(|_| {
            DueBlock::assembly(
                "planned holdings",
                "the saved set is not one a bond can hold",
            )
        })?;
        let filled = match &posture {
            PlannedPosture::SupportCompleteTree => {
                Self::fill_complete_tree(self_arc.clone(), holdings.clone(), tip)
                    .await
                    .map_err(DueBlock::from_fill)?
            }
            PlannedPosture::Market { .. } => {
                Self::fill_market(self_arc.clone(), holdings.clone(), tip)
                    .await
                    .map_err(DueBlock::from_market_fill)?
            }
        };

        // The chain as it stands after the fill.
        let (curve_tree, ledger) = {
            let g = self_arc.read().await;
            (g.curve_tree.clone(), g.ledger.clone())
        };
        let closing = |e: crate::engine::ledger_owner::LedgerStopped| {
            DueBlock::assembly("the wallet's ledger", e)
        };
        let snap = ledger.snapshot().await.map_err(closing)?;
        let tip_hash_at = move |h: BlockHeight| snap.block_hash_at(h);

        // The plan's own funding, at this block's reference.
        let witness = SpentRecordsDurablyPruned::arm1_watch_pruning_live();
        let BondFunding {
            record,
            reference,
            snapshot_generation,
            post,
        } = Self::bond_funding_at(
            self_arc.clone(),
            &store,
            &curve_tree,
            horizon,
            tip_hash_at,
            p_slot,
            filled.descriptor(),
            estimates,
            &witness,
            &own,
        )
        .await
        .map_err(DueBlock::from_funding)?;
        // The post anchors at the canonical reference for the clock the
        // driver sends on, so the first send carries reference age 6. The
        // wallet needs only to have reached that reference, not the tip: a
        // wallet whose tree has not reached it waits (`ReferenceResyncing`,
        // `WalletBehind`), and a tip that moves while the post is proved is
        // caught below.
        let funded_through = record.height;

        // The stake engine refuses a slot it does not hold, or one with no
        // saved bond record, when the assembly arrives.
        let assembled = match assemble_signed_bond(
            &curve_tree,
            &stake.actor,
            p_slot,
            filled,
            record,
            reference,
            post,
        )
        .await
        {
            Ok(assembled) => assembled,
            // The slot changed while its post was proved (retired, ended,
            // no longer the one serving, or the engine stopping): this
            // attempt read a state that is gone, and the next tick reads
            // again. Not an assembly failure, so it does not count toward
            // the plan's maximum.
            Err(StakeEngineError::RoundEnded { .. }) => return Ok(PlanAttempt::Raced),
            Err(e) => return Err(DueBlock::from_engine(e)),
        };

        // Proving takes time too: a tip that moved since the tick would send
        // these bytes at an age above 6, so they are dropped and the next
        // tick signs again.
        let now = daemon_claimed_tip(&daemon)
            .await
            .map_err(|_| DueBlock::Wait(PlanWait::NodeUnreachable))?;
        if now != tip {
            return Ok(PlanAttempt::Raced);
        }

        let post = PendingBondPost {
            wait: None,
            p_slot,
            persona: *assembled.bound_tx.persona(),
            tx_bytes: assembled.bound_tx.bytes().to_vec(),
            posture,
            due: post_due,
            funded_through,
            funding_gindexes: assembled.funding_gindexes,
            state: PendingPostState::Pending,
            reference_height: reference.height,
            terminal: None,
        };
        if post.persona != persona {
            return Err(DueBlock::assembly(
                "persona",
                "the signed post names another persona",
            ));
        }
        let admission = store
            .mutate(|block| {
                let admission = if resign {
                    block.resign_post(post, snapshot_generation)
                } else {
                    block.sign_plan(post, snapshot_generation)
                };
                (admission == SignAdmission::Signed, admission)
            })
            .await
            .map_err(|e| DueBlock::assembly("pending seal", e))?;
        Ok(match admission {
            SignAdmission::Signed => PlanAttempt::Signed,
            SignAdmission::PlanGone
            | SignAdmission::AlreadySent
            | SignAdmission::Stale
            | SignAdmission::InputRaced => PlanAttempt::Raced,
        })
    }

    /// Send the drain that empties a persona whose planned stake ended without
    /// a bond (BD-Q3 as ruled 2026-11-26): all of the plan's own funding that is
    /// left, under a [`NoExitOwed`] witness minted from the pending block's [`EndedPlan`](shekyl_engine_state::EndedPlan). Any
    /// refusal — a fee above the funding, a drain already in flight, a node
    /// that cannot be read — waits for the next tick: there is no maximum,
    /// because nothing else can return these funds.
    #[cfg_attr(
        not(all(test, feature = "gf7-hooks")),
        expect(
            dead_code,
            reason = "legacy staking: only the gf7 sealing run reaches it"
        )
    )]
    pub(crate) async fn drain_ended_persona(
        self_arc: Arc<RwLock<Self>>,
        p_slot: PSlot,
        persona: PCanonicalId,
    ) {
        let (daemon, store) = {
            let g = self_arc.read().await;
            (g.daemon().clone(), g.pending_store())
        };
        let witness = match store
            .read(|block| NoExitOwed::for_ended_plan(block, persona))
            .await
        {
            Ok(Some(witness)) => witness,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(%error, "staking: the ended stake's record could not be read");
                return;
            }
        };
        // The drain prices its own weight from the snapshot; a refused rate
        // comes back as the drain's error and is retried next tick.
        let estimates = match daemon.get_fee_estimates().await {
            Ok(estimates) => estimates,
            Err(error) => {
                tracing::info!(
                    error = %map_daemon_engine_fee_error(error),
                    "staking: the returning funds wait for the node"
                );
                return;
            }
        };
        let estimates = match p_lane_estimates(estimates) {
            Ok(estimates) => estimates,
            Err(error) => {
                tracing::info!(
                    error = %error,
                    "staking: the returning funds wait for a usable fee"
                );
                return;
            }
        };
        let pruning = SpentRecordsDurablyPruned::arm1_watch_pruning_live();
        match Self::submit_drain(self_arc, p_slot, witness, estimates, &pruning).await {
            Ok(receipt) => match receipt.submit {
                SubmitSuccess::Queued { .. } => tracing::info!(
                    "staking: the node has queued the return of an ended stake's funds"
                ),
                SubmitSuccess::Broadcast { .. } | SubmitSuccess::AlreadyInChain { .. } => {
                    tracing::info!("staking: an ended stake's funds were sent back to this wallet")
                }
            },
            Err(error) => tracing::info!(
                %error,
                "staking: an ended stake's funds could not be sent back this tick; retrying"
            ),
        }
    }
}

/// Path-assemble the plan's funding at `reference` and have the actor
/// assemble, prove and sign the post: the shared tail of signing at due and
/// of the stake lifecycle's post round.
#[allow(clippy::too_many_arguments)] // the assembly's whole public input
pub(crate) async fn assemble_signed_bond(
    curve_tree: &CurveTreeHandle,
    stake: &kameo::actor::ActorRef<super::stake_engine::StakeEngine>,
    p_slot: PSlot,
    holdings: FilledHoldings,
    record: PFundingOutputRecord,
    reference: ReferenceBlock,
    post: PricedShape,
) -> Result<AssembledBondPost, StakeEngineError> {
    let assemble_inputs = vec![crate::engine::ownership::p_assemble_input(&record)];
    let paths = curve_tree
        .assemble_tx(reference, assemble_inputs)
        .await
        .map_err(|e| match e {
            // The two retryable path-assembly refusals, kept typed across
            // the boundary.
            CurveTreeHandleError::Client(ClientError::OutputNotDrained { gindex, .. }) => {
                BondAssemblyError::OutputNotYetDrained {
                    gindex: gindex.to_raw(),
                }
            }
            CurveTreeHandleError::Client(ClientError::OutputNotRegistered { gindex, .. }) => {
                BondAssemblyError::OutputNotYetRegistered {
                    gindex: gindex.to_raw(),
                }
            }
            other => BondAssemblyError::build("assemble_tx", format!("{other:?}")),
        })?;
    // One path per input asked for (R-26): the one input's own path.
    let tree = paths.tree();
    let tree_ctx = TreeContext {
        reference_block: tree.reference_block,
        tree_root: tree.tree_root,
        tree_depth: tree.tree_depth,
    };
    // The operands copy each path; the batch stays for
    // [`super::signing_assembly::map_path_fault`] if the sign fails.
    let funding: Vec<FundingInputContext> = std::iter::once(record)
        .zip(paths.paths().map(|(_, path)| membership_path_from(path)))
        .map(|(record, path)| FundingInputContext { record, path })
        .collect();
    stake
        .ask(super::stake_engine::AssembleBond {
            p_slot,
            holdings,
            funding,
            tree_ctx,
            post,
        })
        .await
        .map_err(super::stake_engine::collapse_send_error)
        .map_err(|e| {
            let sign_fault = e.sign_fault();
            super::signing_assembly::map_path_fault(e, sign_fault, &paths, |fault| {
                StakeEngineError::from(BondAssemblyError::build(
                    "membership self-check",
                    format!("{:?}", CurveTreeHandleError::Client(fault)),
                ))
            })
        })
}

/// The production [`BondPlanSigner`](super::pscan::plan_tick::BondPlanSigner):
/// the engine signs, drains, and retires, and the dispatch driver decides
/// when. It lives with the methods it calls, not in the scan's start path.
#[allow(clippy::type_complexity)] // the same engine-arc shape as the scan's store
#[cfg_attr(
    not(all(test, feature = "gf7-hooks")),
    expect(
        dead_code,
        reason = "legacy staking: only the gf7 sealing run reaches it"
    )
)]
pub(crate) struct LocalBondSigner<S, D, L, E, R, P>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    engine: Arc<RwLock<Engine<S, D, L, E, R, P, WalletFile>>>,
    /// The session's serving lane, whose holder says whether its onion is up.
    serving: ServingLane,
}

impl<S, D, L, E, R, P> LocalBondSigner<S, D, L, E, R, P>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync,
{
    /// The signer the scan task holds for one wallet session.
    // CLIPPY: the parameter is the engine arc the scan already threads; a
    // type alias would only rename that one shape.
    #[allow(clippy::type_complexity)]
    #[cfg_attr(
        not(all(test, feature = "gf7-hooks")),
        expect(
            dead_code,
            reason = "legacy staking: only the gf7 sealing run reaches it"
        )
    )]
    pub(crate) fn new(
        engine: Arc<RwLock<Engine<S, D, L, E, R, P, WalletFile>>>,
        serving: ServingLane,
    ) -> Self {
        Self { engine, serving }
    }
}

impl<S, D, L, E, R, P> super::pscan::plan_tick::BondPlanSigner for LocalBondSigner<S, D, L, E, R, P>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync,
{
    fn sign_at_due(
        &self,
        persona: PCanonicalId,
        tip: ChainCount,
    ) -> impl std::future::Future<Output = PlanAttempt> + Send {
        let engine = self.engine.clone();
        async move { Engine::sign_bond_at_due(engine, persona, tip).await }
    }

    fn drain_ended(
        &self,
        p_slot: PSlot,
        persona: PCanonicalId,
    ) -> impl std::future::Future<Output = ()> + Send {
        let engine = self.engine.clone();
        async move { Engine::drain_ended_persona(engine, p_slot, persona).await }
    }

    fn persona_ended(&self, p_slot: PSlot) -> impl std::future::Future<Output = ()> + Send {
        let engine = self.engine.clone();
        async move {
            let stake = { engine.read().await.stake_handle() };
            if let Some(stake) = stake {
                if let Err(error) = stake.end_serving(p_slot).await {
                    tracing::warn!(%error, "staking: an ended persona could not stop serving");
                }
            }
        }
    }

    fn persona_serving(&self, p_slot: PSlot) -> impl std::future::Future<Output = ()> + Send {
        let engine = self.engine.clone();
        async move {
            let (stake, ledger) = {
                let guard = engine.read().await;
                (guard.stake_handle(), guard.ledger.clone())
            };
            // A closing wallet begins nothing: its ledger has stopped.
            let Ok(stopped_slots) = ledger.stopped_slots().await else {
                return;
            };
            let stopped = stopped_slots.contains(&p_slot.index());
            // SV-Q5: a stopped persona's post is still live through its
            // cooldown, and its onion stays down.
            if stopped {
                return;
            }
            if let Some(stake) = stake {
                match stake.begin_serving(p_slot).await {
                    // Stopped after the ledger read above: the actor's
                    // refusal is the stop holding, not a fault.
                    Ok(_) | Err(StakeEngineError::PersonaEnded { .. }) => {}
                    Err(error) => {
                        tracing::warn!(%error, "staking: a posted stake could not begin serving");
                    }
                }
            }
        }
    }

    fn onion_confirmed(&self, p_slot: PSlot) -> bool {
        self.serving.onion_confirmed(p_slot)
    }

    fn slot_retired(&self, p_slot: PSlot) -> impl std::future::Future<Output = ()> + Send {
        let engine = self.engine.clone();
        async move {
            let ledger = engine.read().await.ledger.clone();
            // A closing wallet's open-time reconcile retires the slot at the
            // next open, from the same durable record.
            match ledger.retire_bonded_slot(p_slot.index()).await {
                Ok(Ok(())) => {}
                // The open-time reconcile retires the slot at the next open,
                // from the scan's retired record.
                Ok(Err(error)) => {
                    tracing::warn!(%error, "staking: a retired slot's record was not saved; the next open retires it");
                }
                Err(_) => {
                    tracing::debug!(
                        "staking: the wallet closed before a retired slot left its record"
                    );
                }
            }
        }
    }

    fn funding_fates(
        &self,
        txs: BTreeSet<TxHash>,
    ) -> impl std::future::Future<
        Output = Result<BTreeMap<TxHash, FundingFate>, crate::engine::ledger_owner::LedgerStopped>,
    > + Send {
        let engine = self.engine.clone();
        async move {
            let (ledger, judge_missing) = {
                let guard = engine.read().await;
                // A stake in the foreground seals its plan before it saves
                // the funding's row: a row missing while it runs is not yet
                // written.
                (
                    guard.ledger.clone(),
                    !guard.pending_gate.foreground_in_flight(),
                )
            };
            ledger.funding_fates(txs, judge_missing).await
        }
    }

    fn resend_funding(&self, tx: TxHash) -> impl std::future::Future<Output = ()> + Send {
        let engine = self.engine.clone();
        async move {
            let guard = engine.read().await;
            let Some(host) = guard.pending.watchdog_host() else {
                return;
            };
            // A wallet that closed meanwhile has nothing to resend.
            let Ok(facts) = host.held_send_facts().await else {
                return;
            };
            let carried_over = facts
                .iter()
                .any(|fact| fact.tx_hash == tx && !fact.dispatched_this_session);
            if !carried_over {
                return;
            }
            if let Err(error) = guard.resend_held(host, tx).await {
                tracing::warn!(
                    ?error,
                    "staking: the payment that starts a stake could not be offered to the node again"
                );
            }
        }
    }
}

#[cfg(test)]
#[path = "bond_due_tests.rs"]
mod tests;
