// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The process's settlement schedule, for callers that hold no rule set.
//!
//! The validator reads its schedule off the rule set in force
//! (`shekyl_chain_rules::RuleSet::settlement_schedule`). Every other epoch
//! calculation in a process reads the latch here: the genesis pair, or the
//! regtest pair that the process's start armed from its own
//! `dev-settlement-epoch-blocks` and `dev-archival-reorg-depth` rows. The
//! daemon arms it from its rows (`DAEMON_CONFIG_CUTOVER.md` §4.2), and so
//! does `shekyl-wallet-rpc` (`MARKET_STAKE_ENTRY.md` SL-D15, §3.15).
//!
//! The levers are the house pattern for a regtest divergence (rule 171):
//! armed explicitly, pinned once per process, and loud. [`ScheduleLevers::new`]
//! is the one check of the two rows, so a configuration check and a start
//! refuse the same values with the same words. [`ScheduleLevers::arm`] takes
//! only a checked pair, so the one way an arm can fail is a latch that
//! already holds a different pair. The store refuses a different epoch
//! length again at open.

use std::sync::OnceLock;

use shekyl_network::Lever;
use shekyl_types::archival::SettlementEpochBlocks;
use shekyl_types::BlockCount;

use crate::bond_floor::ARCHIVAL_REORG_DEPTH_BLOCKS;
use crate::SettlementSchedule;

/// The shortest settlement epoch a reorg depth admits: strictly above the
/// depth (`SEB > D_max`, which `shekyl_chain_rules::reorg` asserts on the
/// production pair), and never below `2`. At `1` every height closes an
/// epoch and epoch 0 is the genesis block alone, which no close or claim
/// timing was designed against.
#[must_use]
pub const fn settlement_epoch_floor(archival_reorg_depth: BlockCount) -> u64 {
    let above_depth = archival_reorg_depth.to_raw().saturating_add(1);
    if above_depth > 2 {
        above_depth
    } else {
        2
    }
}

/// The two schedule levers, checked as one pair: a settlement epoch length
/// and the archival reorg depth inside it.
///
/// The depth is in `1..=ARCHIVAL_REORG_DEPTH_BLOCKS`. The epoch is in
/// [`settlement_epoch_floor`]`(depth)..=SETTLEMENT_EPOCH_BLOCKS`: a regtest
/// lever only shortens the genesis schedule, and an epoch that does not
/// clear the depth is a configuration no network can reach
/// (`ARCHIVAL_PRUNED_DAEMON_MODE.md` Q2). A value of this type holds both
/// relations, so [`Self::arm`] checks neither again.
///
/// The rule set's own pair is `shekyl_chain_rules::CappedEpoch`, which also
/// holds the seed-epoch and anchor relations. Every pair this type admits
/// passes them; `shekyl-chain-rules` tests that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScheduleLevers {
    settlement_epoch_blocks: SettlementEpochBlocks,
    archival_reorg_depth: BlockCount,
}

/// Why a schedule row was refused. Each variant is the [`Lever`] it names,
/// and its text is the rule the row is held to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScheduleLeverRefused {
    /// `dev-settlement-epoch-blocks` is outside the range the reorg depth
    /// in force admits.
    #[error(
        "an integer from {floor} to {max}, strictly above the archival reorg depth of {depth}",
        floor = settlement_epoch_floor(*archival_reorg_depth),
        max = ScheduleLevers::GENESIS.settlement_epoch_blocks.get(),
        depth = archival_reorg_depth.to_raw()
    )]
    SettlementEpochBlocks {
        /// The depth the epoch was judged against: the row's value, or the
        /// genesis pin when the row is unset.
        archival_reorg_depth: BlockCount,
    },
    /// `dev-archival-reorg-depth` is outside `1..=ARCHIVAL_REORG_DEPTH_BLOCKS`.
    #[error("an integer from 1 to {ARCHIVAL_REORG_DEPTH_BLOCKS}")]
    ArchivalReorgDepth,
}

impl ScheduleLeverRefused {
    /// The row to correct.
    #[must_use]
    pub const fn lever(&self) -> Lever {
        match self {
            Self::SettlementEpochBlocks { .. } => Lever::SettlementEpochBlocks,
            Self::ArchivalReorgDepth => Lever::ArchivalReorgDepth,
        }
    }
}

/// An arm that came after this process had already latched a different
/// pair: an initialization-order fault in the process, which no row owns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the settlement schedule had already latched at {} blocks with an archival reorg depth of \
     {} before startup armed its rows",
    latched.settlement_epoch_blocks.get(),
    latched.archival_reorg_depth.to_raw()
)]
pub struct ScheduleAlreadyLatched {
    /// The pair the process holds.
    pub latched: ScheduleLevers,
}

/// Set by the first [`ScheduleLevers::arm`], or by the first read, which
/// latches [`ScheduleLevers::GENESIS`].
static LATCHED: OnceLock<ScheduleLevers> = OnceLock::new();

impl ScheduleLevers {
    /// The genesis pair: the shipped epoch length and reorg depth.
    pub const GENESIS: Self = Self {
        settlement_epoch_blocks: SettlementSchedule::GENESIS.blocks(),
        archival_reorg_depth: BlockCount::from_raw(ARCHIVAL_REORG_DEPTH_BLOCKS),
    };

    /// The pair two rows name. An unset row is its genesis pin. The depth
    /// is judged first and the epoch against it.
    ///
    /// # Errors
    /// [`ScheduleLeverRefused`], naming the row that is out of range.
    pub fn new(
        settlement_epoch_blocks: Option<u64>,
        archival_reorg_depth: Option<u64>,
    ) -> Result<Self, ScheduleLeverRefused> {
        let archival_reorg_depth = match archival_reorg_depth {
            None => Self::GENESIS.archival_reorg_depth,
            Some(depth) if (1..=ARCHIVAL_REORG_DEPTH_BLOCKS).contains(&depth) => {
                BlockCount::from_raw(depth)
            }
            Some(_) => return Err(ScheduleLeverRefused::ArchivalReorgDepth),
        };
        let admitted = settlement_epoch_floor(archival_reorg_depth)
            ..=Self::GENESIS.settlement_epoch_blocks.get();
        let settlement_epoch_blocks = match settlement_epoch_blocks {
            None => Self::GENESIS.settlement_epoch_blocks,
            Some(blocks) => SettlementEpochBlocks::new(blocks)
                .filter(|epoch| admitted.contains(&epoch.get()))
                .ok_or(ScheduleLeverRefused::SettlementEpochBlocks {
                    archival_reorg_depth,
                })?,
        };
        Ok(Self {
            settlement_epoch_blocks,
            archival_reorg_depth,
        })
    }

    /// Latch this pair for the process, before its first epoch calculation.
    /// Arming the pair the process already holds is not an error.
    ///
    /// # Errors
    /// [`ScheduleAlreadyLatched`] when the process holds a different pair:
    /// an earlier read latched genesis, or an earlier arm another pair.
    pub fn arm(self) -> Result<(), ScheduleAlreadyLatched> {
        let latched = *LATCHED.get_or_init(|| self);
        if latched == self {
            Ok(())
        } else {
            Err(ScheduleAlreadyLatched { latched })
        }
    }

    /// The pair this process holds. The first read of a process that never
    /// armed latches [`Self::GENESIS`].
    #[must_use]
    pub fn latched() -> Self {
        *LATCHED.get_or_init(|| Self::GENESIS)
    }

    /// Blocks per settlement epoch.
    #[must_use]
    pub const fn settlement_epoch_blocks(self) -> SettlementEpochBlocks {
        self.settlement_epoch_blocks
    }

    /// The archival reorg depth.
    #[must_use]
    pub const fn archival_reorg_depth(self) -> BlockCount {
        self.archival_reorg_depth
    }

    /// The epoch geometry over this pair's epoch length.
    #[must_use]
    pub const fn settlement_schedule(self) -> SettlementSchedule {
        SettlementSchedule::new(self.settlement_epoch_blocks)
    }
}

/// [`ScheduleLevers::latched`]'s epoch length, in blocks.
#[must_use]
pub fn effective_settlement_epoch_blocks() -> u64 {
    ScheduleLevers::latched().settlement_epoch_blocks.get()
}

/// [`ScheduleLevers::latched`]'s reorg depth, in blocks.
#[must_use]
pub fn effective_archival_reorg_depth_blocks() -> u64 {
    ScheduleLevers::latched().archival_reorg_depth.to_raw()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SETTLEMENT_EPOCH_BLOCKS;

    fn levers(epoch: u64, depth: u64) -> ScheduleLevers {
        ScheduleLevers {
            settlement_epoch_blocks: SettlementEpochBlocks::new(epoch).expect("a nonzero epoch"),
            archival_reorg_depth: BlockCount::from_raw(depth),
        }
    }

    /// Each row is held to its genesis pin and the epoch to the depth.
    /// Red edit: drop the `admitted.contains` filter in `new`, and the
    /// epochs at or below their depth, and above genesis, are accepted.
    #[test]
    fn each_row_is_held_to_its_pin_and_the_epoch_to_the_depth() {
        let depth = ARCHIVAL_REORG_DEPTH_BLOCKS;
        assert_eq!(settlement_epoch_floor(BlockCount::from_raw(depth)), 721);
        assert_eq!(settlement_epoch_floor(BlockCount::from_raw(1)), 2);
        assert_eq!(settlement_epoch_floor(BlockCount::from_raw(0)), 2);
        assert_eq!(ScheduleLevers::new(None, None), Ok(ScheduleLevers::GENESIS));
        for (epoch, cap) in [
            (depth + 1, depth),
            (SETTLEMENT_EPOCH_BLOCKS, depth),
            (2, 1),
            (300, 10),
        ] {
            assert_eq!(
                ScheduleLevers::new(Some(epoch), Some(cap)),
                Ok(levers(epoch, cap))
            );
        }
        for (epoch, cap) in [
            (depth, depth),
            (SETTLEMENT_EPOCH_BLOCKS + 1, depth),
            (1, 1),
            (9, 10),
            (0, 10),
        ] {
            let refused = ScheduleLevers::new(Some(epoch), Some(cap)).unwrap_err();
            assert_eq!(
                refused,
                ScheduleLeverRefused::SettlementEpochBlocks {
                    archival_reorg_depth: BlockCount::from_raw(cap)
                }
            );
            assert_eq!(refused.lever(), Lever::SettlementEpochBlocks);
        }
        for cap in [0, depth + 1] {
            let refused = ScheduleLevers::new(None, Some(cap)).unwrap_err();
            assert_eq!(refused, ScheduleLeverRefused::ArchivalReorgDepth);
            assert_eq!(refused.lever(), Lever::ArchivalReorgDepth);
        }
    }

    /// The refusal is the row's rule, in the row's terms. An unset depth is
    /// judged as the genesis pin. Red edit: format `floor` as the asked
    /// epoch, 40, instead of the depth's floor, and the first assertion fails.
    #[test]
    fn a_refusal_states_the_rule_of_its_row() {
        assert_eq!(
            ScheduleLevers::new(Some(40), None).unwrap_err().to_string(),
            format!(
                "an integer from 721 to {SETTLEMENT_EPOCH_BLOCKS}, strictly above the archival \
                 reorg depth of {ARCHIVAL_REORG_DEPTH_BLOCKS}"
            )
        );
        assert_eq!(
            ScheduleLevers::new(None, Some(0)).unwrap_err().to_string(),
            format!("an integer from 1 to {ARCHIVAL_REORG_DEPTH_BLOCKS}")
        );
    }

    /// The first read of an unarmed process latches genesis, even after a
    /// check of a shorter pair; a later arm of another pair is refused with
    /// the pair held, and arming the pair held is not an error. The latch is
    /// process-wide: this is the only test in this binary that arms it, and
    /// every other read in the binary latches genesis too. Red edit: make
    /// `arm` accept any pair, and the refused arm succeeds.
    #[test]
    fn an_unarmed_read_latches_genesis_and_a_later_arm_must_agree() {
        let shorter = ScheduleLevers::new(Some(300), Some(10)).expect("a regtest pair");
        assert_eq!(ScheduleLevers::latched(), ScheduleLevers::GENESIS);
        assert_eq!(effective_settlement_epoch_blocks(), SETTLEMENT_EPOCH_BLOCKS);
        assert_eq!(
            effective_archival_reorg_depth_blocks(),
            ARCHIVAL_REORG_DEPTH_BLOCKS
        );
        assert_eq!(
            shorter.arm(),
            Err(ScheduleAlreadyLatched {
                latched: ScheduleLevers::GENESIS
            })
        );
        assert_eq!(ScheduleLevers::GENESIS.arm(), Ok(()));
    }
}
