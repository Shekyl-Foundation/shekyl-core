// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Signing a stake at its due block, and draining a persona whose plan ended
//! (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3, §3.6). The stake lifecycle's owner
//! decides **when** (`stake_lifecycle/persona/bonding.rs`); this module does the work through the
//! engine, and every secret stays inside the stake actor (rule 36). The
//! request's half, the plan, is `bond_orchestrator.rs`.

use shekyl_curve_tree::{ClientError, ReferenceBlock};
use shekyl_engine_state::pending_post_block::PlanWait;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_tx_builder::TreeContext;
use shekyl_types::{BlockHeight, PSlot};

use super::bond_assembly::{BondAssemblyError, FundingInputContext};
use super::curve_tree_actor::{CurveTreeHandle, CurveTreeHandleError};
use super::holdings_fill::{CompleteTreeFillError, FilledHoldings, MarketFillError};
use super::p_lane_fee::PricedShape;
use super::signing_assembly::membership_path_from;
use super::stake_engine::{AssembledBondPost, StakeEngineError};

/// Why signing a stake at its due block did not complete: a reason the plan
/// waits on, or an ending. Mapped once, here, from the fill, the funding
/// and the actor (BD-Q3 as ruled 2026-11-26).
#[derive(Debug, PartialEq, Eq)]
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
    /// plan's output gone: the owner ends a plan whose funding was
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

#[cfg(test)]
#[path = "bond_due_tests.rs"]
mod tests;
