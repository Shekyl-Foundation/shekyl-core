// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake's progress: how far a stake is between its request and
//! its funding, for the readers that ask no message of the actor
//! (`MARKET_STAKE_ENTRY.md` SL-D11, SL-D19).
//!
//! The stake lifecycle's owner holds the open stake and runs its two
//! rounds: the gather ([`owner_open`](super::owner_open)), which brings the
//! owed shards into the body store and prices the stake, and the funding
//! ([`owner_funding`](super::owner_funding)). The gather writes what a
//! reader may see of it here ([`StakeProgress`]): which pass it is on, why
//! the last one waited, and the amount a ready stake would be funded with.
//!
//! **What is saved and what is not.** The pending file holds the stake
//! (`UnfundedStake`): persona, shards, approved amount. How far the gather
//! is lives here and ends with the session. A stake loaded at open gathers,
//! and is then ready to fund until its owner agrees again (SL-D19).

use shekyl_engine_state::pending_post_block::PlanWait;
use shekyl_types::{PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;

use super::actor::{persona_canonical_id, StakeEngine};
use super::types::{ScanSetupError, StakeEngineError};
use crate::engine::bond_orchestrator::StakeError;
use crate::engine::error::SendError;
use crate::engine::stake_lifecycle::FundingWait;
use crate::engine::stake_services::ShardProgress;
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
    pub(super) fn note_agreed(&mut self) {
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

impl StakeEngine {
    /// The canonical id of the held persona at `slot`.
    pub(super) fn canonical_id(&self, slot: PSlot) -> Result<PCanonicalId, StakeEngineError> {
        let held = self
            .held
            .get(&slot)
            .ok_or(StakeEngineError::LookaheadExhausted { requested: slot })?;
        persona_canonical_id(held.keys())
            .map_err(|e| StakeEngineError::ScanSetup(ScanSetupError::CanonicalId(e)))
    }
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

#[cfg(test)]
#[path = "open_stake_tests.rs"]
mod tests;
