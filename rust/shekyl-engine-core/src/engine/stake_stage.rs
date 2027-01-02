// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Which stage a saved stake is in, read from what the stake lifecycle's
//! owner last wrote, and the one refusal of a staking verb used outside its
//! stage (`MARKET_STAKE_ENTRY.md` SL-D11: each verb refuses outside its stage
//! and names the other).
//!
//! The owner decides every stage and every move between them
//! (`STAKE_LIFECYCLE.md` `SLO-3`). This reads the record it saved, for the
//! callers that answer before the owner is asked or where none is hosted:
//! a verb's refusal, the first stake's early refusal, and the open's list
//! of slots to keep derivable.

use std::collections::BTreeSet;

use shekyl_engine_state::pending_post_block::{record_was_sent, UnfundedStake};
use shekyl_engine_state::{EndedPlan, PendingBondPlan, PendingBondPost, PendingPostBlock};
use shekyl_types::PSlot;

use super::stake_engine::{OpenStakePhase, StakeProgress};

/// Where one saved stake stands. A persona has one row in the file, so it
/// is in one stage (`ARCHIVAL_BOND_POST_DELAY.md` §3.6).
#[derive(Clone, Copy, Debug)]
pub(crate) enum StakeStage<'a> {
    /// Saved at the request; its shards are being gathered and nothing is
    /// funded.
    Unfunded(&'a UnfundedStake),
    /// Its funding is signed and recorded. The bond is not signed.
    Plan(&'a PendingBondPlan),
    /// Signed, and no submit has been attempted.
    Unsent(&'a PendingBondPost),
    /// A submit was attempted. The bytes are never replaced (BD-Q3 Rule 1).
    Sent(&'a PendingBondPost),
    /// Ended without a bond. Its funding drain is owed.
    Ended(&'a EndedPlan),
}

impl StakeStage<'_> {
    /// The slot this stage keeps derivable.
    fn p_slot(self) -> PSlot {
        match self {
            Self::Unfunded(stake) => stake.p_slot,
            Self::Plan(plan) => plan.p_slot,
            Self::Unsent(post) | Self::Sent(post) => post.p_slot,
            Self::Ended(ended) => ended.p_slot,
        }
    }
}

/// Every stake row of `block`, in stage order: the unfunded stake, then
/// plans, then posts, then ended plans. The live row is the one a verb acts
/// on, so it comes before an ended one whose funds are returning.
pub(crate) fn stake_stages(block: &PendingPostBlock) -> impl Iterator<Item = StakeStage<'_>> + '_ {
    let unfunded = block.unfunded().into_iter().map(StakeStage::Unfunded);
    let plans = block.plans().iter().map(StakeStage::Plan);
    let posts = block.posts().iter().map(|post| {
        if record_was_sent(post.state, post.terminal) {
            StakeStage::Sent(post)
        } else {
            StakeStage::Unsent(post)
        }
    });
    let ended = block.ended_plans().iter().map(StakeStage::Ended);
    unfunded.chain(plans).chain(posts).chain(ended)
}

/// The slots of every stake in `block`, of any stage: the open's phantom
/// reconcile keeps these, because each one's persona must stay derivable (a
/// plan to sign, a post to settle, a drain to sign).
pub(crate) fn stake_slots(block: &PendingPostBlock) -> BTreeSet<PSlot> {
    stake_stages(block).map(StakeStage::p_slot).collect()
}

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
        match stake_stages(block).next() {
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

#[cfg(test)]
mod tests {
    use shekyl_engine_state::pending_post_block::{
        PendingPostParts, PendingPostState, PlanEnding, PlannedPosture, TerminalCause,
    };
    use shekyl_types::{
        BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, TxHash,
    };
    use shekyl_units::AtomicUnits;

    use super::*;

    fn persona(byte: u8) -> PCanonicalId {
        PCanonicalId::from_bytes([byte; 32])
    }

    fn slot(byte: u8) -> PSlot {
        PSlot::from_raw(u32::from(byte))
    }

    fn unfunded(byte: u8) -> UnfundedStake {
        UnfundedStake {
            p_slot: slot(byte),
            persona: persona(byte),
            posture: PlannedPosture::SupportCompleteTree,
            amount: AtomicUnits::from_raw(1_000),
            admissible_from: None,
        }
    }

    fn plan(byte: u8) -> PendingBondPlan {
        PendingBondPlan {
            p_slot: slot(byte),
            persona: persona(byte),
            posture: PlannedPosture::SupportCompleteTree,
            draw: BlockCount::from_raw(37),
            planned_at: ChainCount::from_raw(1_000),
            funding_tx: TxHash::from_bytes([byte; 32]),
            funding_gindexes: vec![GlobalOutputIndex::from_raw(u64::from(byte))],
            funded_through: BlockHeight::from_raw(1_000),
            wait: None,
            entry_gap: None,
            admission: None,
        }
    }

    fn post(byte: u8, state: PendingPostState, terminal: Option<TerminalCause>) -> PendingBondPost {
        PendingBondPost {
            p_slot: slot(byte),
            persona: persona(byte),
            tx_bytes: vec![0xAB; 16],
            posture: PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(1_000),
            funded_through: BlockHeight::from_raw(1_000),
            funding_gindexes: vec![GlobalOutputIndex::from_raw(u64::from(byte))],
            state,
            reference_height: BlockHeight::from_raw(5_000),
            terminal,
            wait: None,
        }
    }

    fn ended(byte: u8) -> EndedPlan {
        EndedPlan {
            p_slot: slot(byte),
            persona: persona(byte),
            ending: PlanEnding::Withdrawn,
            funding_gindexes: vec![GlobalOutputIndex::from_raw(u64::from(byte))],
            funded_through: BlockHeight::from_raw(1_000),
            awaiting_funding: None,
        }
    }

    /// The stage of each row, as one letter, in the order read.
    fn stages(block: &PendingPostBlock) -> String {
        stake_stages(block)
            .map(|stage| match stage {
                StakeStage::Unfunded(_) => 'U',
                StakeStage::Plan(_) => 'P',
                StakeStage::Unsent(_) => 'S',
                StakeStage::Sent(_) => 'D',
                StakeStage::Ended(_) => 'E',
            })
            .collect()
    }

    /// Each saved row is one stage, read live rows first: the unfunded
    /// stake, then plans, then posts, then ended plans. A post is sent once
    /// it was offered to a node or a node refused it, and unsent until then.
    /// Every row's slot is kept derivable, an ended plan's included: its
    /// drain is still to sign.
    ///
    /// Red edit: read the ended plans first in `stake_stages`; call a
    /// refused post unsent.
    #[test]
    fn each_saved_row_is_one_stage_read_live_rows_first() {
        assert_eq!(stages(&PendingPostBlock::empty()), "");
        assert!(stake_slots(&PendingPostBlock::empty()).is_empty());

        let sent = PendingPostState::Dispatched {
            at: ChainCount::from_raw(5_020),
            attempts: 1,
        };
        let block = PendingPostBlock::from_parts(PendingPostParts {
            ended_plans: vec![ended(0xA5)],
            posts: vec![
                post(0xA2, PendingPostState::Pending, None),
                post(0xA3, sent, None),
                post(
                    0xA4,
                    PendingPostState::Pending,
                    Some(TerminalCause::DoubleSpend),
                ),
            ],
            plans: vec![plan(0xA1)],
            unfunded: Some(unfunded(0xA0)),
            ..PendingPostParts::default()
        });
        assert_eq!(stages(&block), "UPSDDE");
        assert_eq!(
            stake_slots(&block),
            [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5].map(slot).into()
        );
        assert!(matches!(
            StageMismatch::of(&block, None).stage,
            StageNow::Gathering
        ));

        let returning = PendingPostBlock::from_parts(PendingPostParts {
            ended_plans: vec![ended(0xA5)],
            ..PendingPostParts::default()
        });
        assert_eq!(stages(&returning), "E");
        assert_eq!(stake_slots(&returning), [slot(0xA5)].into());
    }
}
