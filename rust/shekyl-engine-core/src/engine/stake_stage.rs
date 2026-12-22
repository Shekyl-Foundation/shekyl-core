// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The one refusal of a staking verb used outside its stage
//! (`MARKET_STAKE_ENTRY.md` SL-D11: each verb refuses outside its stage and
//! names the other).

use shekyl_engine_state::pending_post_block::StakeStage;
use shekyl_engine_state::PendingPostBlock;

use super::stake_engine::{OpenStakePhase, StakeProgress};

/// Where the wallet's stake stands when a verb refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageNow {
    /// No stake is on its way. One may be bonded.
    Idle,
    /// Its shards are being gathered. Nothing is funded.
    Gathering,
    /// Its shards are held, and its owner has not agreed to fund it.
    Ready,
    /// Funded, and its bond not sent.
    Pending,
    /// Its bond was sent and can still land.
    Dispatched,
    /// A node refused its bond, and its end date has not been judged.
    Refused,
}

/// The verb that applies to the stake instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageVerb {
    /// `stake`: there is none, and one can be made.
    Stake,
    /// `stake_cancel`: it is not funded, so it can be ended for nothing.
    Cancel,
    /// `unstake`: it is funded and not signed, so it can be withdrawn.
    Unstake,
}

/// A staking verb was used outside its stage. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the stake is in another stage ({stage:?}); the verb that applies is {verb:?}")]
pub struct StageMismatch {
    /// Where the stake stands.
    pub stage: StageNow,
    /// The verb that applies there. `None`: none does, and the stake or its
    /// returning funds are waited for.
    pub verb: Option<StageVerb>,
}

impl StageMismatch {
    /// No stake, and nothing in the way of one.
    pub(crate) const IDLE: Self = Self {
        stage: StageNow::Idle,
        verb: Some(StageVerb::Stake),
    };

    /// The stage the saved stake is in. The live row is the one a verb acts
    /// on, so a stake on its way outranks an ended one whose funds return.
    pub(crate) fn of(block: &PendingPostBlock, progress: Option<StakeProgress>) -> Self {
        match block.stake_stages().next() {
            None => Self::IDLE,
            Some(StakeStage::Unfunded(_)) => Self::unfunded(progress),
            Some(StakeStage::Plan(_)) => Self {
                stage: StageNow::Pending,
                verb: Some(StageVerb::Unstake),
            },
            // A signed bond is never withdrawn: it lands or it ends.
            Some(StakeStage::Unsent(_)) => Self {
                stage: StageNow::Pending,
                verb: None,
            },
            Some(StakeStage::Sent(post)) => Self {
                stage: if post.terminal.is_some() {
                    StageNow::Refused
                } else {
                    StageNow::Dispatched
                },
                verb: None,
            },
            // Staking again waits for these funds (`ARCHIVAL_BOND_POST_DELAY.md`
            // §3.6).
            Some(StakeStage::Ended(_)) => Self {
                stage: StageNow::Idle,
                verb: None,
            },
        }
    }

    /// An unfunded stake, told apart by what the stake engine shows of it.
    pub(crate) fn unfunded(progress: Option<StakeProgress>) -> Self {
        let ready = progress.is_some_and(|now| matches!(now.phase, OpenStakePhase::Ready { .. }));
        Self {
            stage: if ready {
                StageNow::Ready
            } else {
                StageNow::Gathering
            },
            verb: Some(StageVerb::Cancel),
        }
    }
}
