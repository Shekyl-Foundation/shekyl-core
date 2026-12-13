// Copyright (c) 2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! The section sizes of a body span on a branch below the local tip
//! (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md` §18.4; Rick, 2026-12-12).
//!
//! A branch that leaves the recorded chain at fork point `f` shares every
//! epoch that opened at or below `f`: those sizes are the recorded chain's,
//! read as [`span_section_sizes`](super::span_section_sizes) reads them. An
//! epoch `E′` the branch opens above `f`, at `o = h_open(E′)`, is not
//! opened on the recorded chain the way the branch opens it, and the
//! branch's block `o` connects only at promotion. Its sizes are bounded
//! from what the node holds:
//!
//! ```text
//! D(E′) ≤ P(f) + J(f+1 .. o−1)
//! M(E′) ≤ T(f) + K(f+1 .. o−1)
//! ```
//!
//! - `P(f)` and `T(f)` are the pairs and complete trees held after `f`
//!   connected: the records at tip with every Release and slash journaled
//!   above `f` undone, the walk-back's own fold ([`super::drawable`]) begun
//!   at `f`. After a join nothing adds a pair to a bond (a slash removes a
//!   shard or demotes a tree, a Release empties the record, a Reinstate
//!   changes no holdings, `HoldingsUpdate` is refused), and joins are not
//!   journaled, so the recorded chain's own joins above `f` stay in the
//!   count. That overcount is the estimate's slack, never a shortfall.
//! - `J` and `K` are the shards and the complete trees the JoinMarket posts
//!   of the branch's blocks `f + 1 .. o − 1` claim ([`ClaimedJoins`]). Block
//!   `o`'s own joins belong to `E′ + 1`.
//!
//! **A claim no valid block makes is refused, never clamped** (Rick,
//! 2026-12-12, amended 2026-12-13). [`ClaimedJoins::of_block`] checks each
//! fact a valid block holds to: at most [`MAX_BLOCK_TXS`] transactions, at
//! most one bond post in each (CEN-H6), and a compact JoinMarket naming one
//! to [`MAX_HOLDINGS_SHARDS`] shards (CEN-J14, and the wire's shard cap).
//! The posts are read before the branch is verified at promotion, so the
//! estimate does not depend on whether an arrival check ran: the
//! constructor refuses. Once the facts hold, a block's claim is at most
//! [`ClaimedJoins::CEILING`] and the sum is exact. Each fact is a consensus
//! refusal ([`ClaimRefused::verdict`]), and the body is bound to its header
//! before a claim is read, so a refused block is invalid: it is marked so
//! through the path a refused promotion takes, and `H*` drops to the best
//! valid chain (Rick, 2026-12-13).
//!
//! The counts are typed ([`DrawablePairs`], [`SupportMembers`]): `P(f)` past
//! what bonds can lock is the store's records contradicting consensus, and
//! `P(f) + J` past it is the branch's claims doing so
//! ([`BranchSizesFault::PastBondable`]).
//!
//! The pair and tree counts take no epoch filter and no closed-and-final
//! filter: each filter only lowers the true figure, so leaving it out only
//! raises the bound.

use shekyl_archival_retention::{
    valid_archival_params, DrawablePairs, DrawableSizes, PastBondable, SupportMembers,
};
use shekyl_types::archival::MAX_HOLDINGS_SHARDS;
use shekyl_types::{BlockCount, BlockHeight, SettlementEpoch};
use shekyl_wire::transaction::weight::MAX_BLOCK_TXS;
use shekyl_wire::{BondPostKind, Holdings as WireHoldings, Input, Transaction};

use crate::census::CenRow;
use crate::epoch_floor::{EpochFloor, ReleaseJournalFloor};
use crate::fault::{Corrupt, DrawableEpochFault, ViewRead};
use crate::reorg::SlashLogFloor;
use crate::verdict::{InvalidBlock, Locus, TxSlot};
use crate::view::ChainView;
use shekyl_types::archival::Holdings;

use super::count::IncludingBlocks;
use super::drawable;
use super::memo::DrawableMemo;

/// What one block's JoinMarket posts claim to add to the drawable sizes:
/// the shards their compact holdings name and the complete trees they
/// join, at most [`ClaimedJoins::CEILING`].
///
/// The fields are private and every value comes from [`Self::of_block`]
/// or [`Default`]. A sum of blocks is [`ClaimedTotal`], which is not one
/// block and so is not held to its ceiling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClaimedJoins {
    /// Shards the block's compact joins name: pairs they can add to `D`.
    shards: u64,
    /// Complete trees the block joins: members they can add to the roster.
    trees: u64,
}

impl ClaimedJoins {
    /// The most a valid block claims: [`MAX_BLOCK_TXS`] posts, one a
    /// transaction, each of at most [`MAX_HOLDINGS_SHARDS`] shards or one
    /// complete tree.
    pub const CEILING: Self = {
        // Both limits are a few thousand, so the conversions are exact and
        // the product is far below `u64::MAX`.
        let txs = MAX_BLOCK_TXS as u64;
        let shards = MAX_HOLDINGS_SHARDS as u64;
        Self {
            shards: txs * shards,
            trees: txs,
        }
    };

    /// Shards the posts name.
    #[must_use]
    pub const fn shards(self) -> u64 {
        self.shards
    }

    /// Complete trees the posts join.
    #[must_use]
    pub const fn trees(self) -> u64 {
        self.trees
    }

    /// The claim of a block listing `transactions`: the shards and trees
    /// its JoinMarket posts name, exactly.
    ///
    /// # Errors
    ///
    /// [`ClaimRefused`] for a block no valid chain holds, naming the first
    /// fact it breaks.
    pub fn of_block(transactions: &[Transaction]) -> Result<Self, ClaimRefused> {
        if transactions.len() > MAX_BLOCK_TXS {
            return Err(ClaimRefused::TooManyTransactions {
                listed: transactions.len(),
            });
        }
        let (mut shards, mut trees) = (0usize, 0usize);
        for (slot, tx) in transactions.iter().enumerate() {
            let mut posts = tx
                .prefix
                .inputs
                .iter()
                .enumerate()
                .filter_map(|(input, item)| match item {
                    Input::BondPost(post) => Some((input, post)),
                    _ => None,
                });
            let Some((input, post)) = posts.next() else {
                continue;
            };
            if posts.next().is_some() {
                return Err(ClaimRefused::TwoBondPosts { slot });
            }
            if !matches!(post.kind, BondPostKind::JoinMarket { .. }) {
                continue;
            }
            match &post.holdings {
                WireHoldings::CompleteTree => trees += 1,
                WireHoldings::ShardSetCompact(named) => {
                    if named.is_empty() {
                        return Err(ClaimRefused::NoShards { slot, input });
                    }
                    if named.len() > MAX_HOLDINGS_SHARDS {
                        return Err(ClaimRefused::TooManyShards {
                            slot,
                            input,
                            named: named.len(),
                        });
                    }
                    shards += named.len();
                }
            }
        }
        // At most `MAX_BLOCK_TXS` posts of at most `MAX_HOLDINGS_SHARDS`
        // shards each: `CEILING`, a little over a million.
        let fits = |count: usize| u64::try_from(count).expect("a claim within CEILING fits u64");
        Ok(Self {
            shards: fits(shards),
            trees: fits(trees),
        })
    }
}

/// Why [`ClaimedJoins::of_block`] refused a block: the first fact a valid
/// block holds to that it breaks. The body is bound to its header before
/// any claim is read (CEN-G2 in `form`, and the store's read of alt
/// bodies), so the block itself breaks it. Each fact is a consensus
/// refusal, never a stricter one, and [`Self::verdict`] names the row
/// that refuses the block, so a refused claim marks the block invalid as
/// a refused promotion does (Rick, 2026-12-13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimRefused {
    /// More transactions than a block's weight admits ([`MAX_BLOCK_TXS`]:
    /// the maximum block weight over the lightest transaction's, CEN-H3).
    /// CEN-F14 refuses the block: its limit is the smaller of the median's
    /// multiple and the shipped maximum, the one every network reads.
    /// Judged at promotion, so a fork block can carry it here.
    TooManyTransactions {
        /// The transactions the block lists.
        listed: usize,
    },
    /// A transaction with a second bond post (CEN-H6). `form` refuses it
    /// before a body is stored, so only bodies that did not pass `form`
    /// reach this.
    TwoBondPosts {
        /// The listed slot.
        slot: usize,
    },
    /// A compact JoinMarket naming no shard (CEN-J14,
    /// `ShardSetCompactEmpty`). Judged at promotion, so a fork block can
    /// carry it here.
    NoShards {
        /// The listed slot.
        slot: usize,
        /// The post's input.
        input: usize,
    },
    /// A compact JoinMarket naming more than [`MAX_HOLDINGS_SHARDS`] shards:
    /// CEN-J14, whose post does not convert to the vin it verifies. The
    /// wire refuses it at decode, so only a transaction not decoded from
    /// bytes reaches this.
    TooManyShards {
        /// The listed slot.
        slot: usize,
        /// The post's input.
        input: usize,
        /// The shards it names.
        named: usize,
    },
}

impl ClaimRefused {
    /// The consensus refusal this fact is: the row and the place the
    /// block's own judgment names.
    #[must_use]
    pub const fn verdict(&self) -> InvalidBlock {
        match *self {
            Self::TooManyTransactions { .. } => InvalidBlock::new(CenRow::F14, Locus::Block),
            Self::TwoBondPosts { slot } => InvalidBlock::new(
                CenRow::H6,
                Locus::Tx {
                    slot: TxSlot::Listed(slot),
                },
            ),
            Self::NoShards { slot, input } | Self::TooManyShards { slot, input, .. } => {
                InvalidBlock::new(
                    CenRow::J14,
                    Locus::Input {
                        slot: TxSlot::Listed(slot),
                        input,
                    },
                )
            }
        }
    }
}

impl core::fmt::Display for ClaimRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooManyTransactions { listed } => write!(
                f,
                "the block lists {listed} transactions, past the {MAX_BLOCK_TXS} its weight admits (CEN-F14)"
            ),
            Self::TwoBondPosts { slot } => {
                write!(
                    f,
                    "listed transaction {slot} carries a second bond post (CEN-H6)"
                )
            }
            Self::NoShards { slot, input } => write!(
                f,
                "listed transaction {slot} input {input} joins with a compact set of no shard (CEN-J14)"
            ),
            Self::TooManyShards { slot, input, named } => write!(
                f,
                "listed transaction {slot} input {input} names {named} shards, past {MAX_HOLDINGS_SHARDS} (CEN-J14)"
            ),
        }
    }
}

impl std::error::Error for ClaimRefused {}

// A block's claim is at most `CEILING`, far below what bonds can lock: a
// running total within the bondable maximum plus one block stays inside
// `u64`, since the maximum is at most half of it (the floor is at least 2).
const _: () = assert!(
    ClaimedJoins::CEILING.shards <= valid_archival_params().bondable_max()
        && ClaimedJoins::CEILING.trees <= valid_archival_params().bondable_max()
);

/// The shards and complete trees several blocks claim, each held to what
/// bonds can lock. A sum is not one block, so it is not held to
/// [`ClaimedJoins::CEILING`].
#[derive(Clone, Copy, Debug)]
struct ClaimedTotal {
    shards: DrawablePairs,
    trees: SupportMembers,
}

impl Default for ClaimedTotal {
    fn default() -> Self {
        Self {
            shards: DrawablePairs::ZERO,
            trees: SupportMembers::ZERO,
        }
    }
}

impl ClaimedTotal {
    /// `held` plus these claims: `P(f) + J` and `T(f) + K`.
    ///
    /// Both terms are within the bondable maximum, at most half of `u64`,
    /// so the sum is exact; a sum past the maximum is the claims'
    /// [`PastBondable`].
    fn above(self, held: DrawableSizes) -> Result<DrawableSizes, PastBondable> {
        let params = valid_archival_params();
        Ok(DrawableSizes {
            pairs: DrawablePairs::new(held.pairs.get() + self.shards.get(), params)?,
            support_members: SupportMembers::new(
                held.support_members.get() + self.trees.get(),
                params,
            )?,
        })
    }

    /// This total and `block`'s claim. The total is within the bondable
    /// maximum and a block's claim within [`ClaimedJoins::CEILING`], so the
    /// sum is exact.
    fn add(self, block: ClaimedJoins) -> Result<Self, PastBondable> {
        let params = valid_archival_params();
        Ok(Self {
            shards: DrawablePairs::new(self.shards.get() + block.shards(), params)?,
            trees: SupportMembers::new(self.trees.get() + block.trees(), params)?,
        })
    }
}

/// Why a branch span's sizes did not read.
#[derive(Debug)]
pub enum BranchSizesFault<F> {
    /// A recorded epoch's sizes, or the records and journals at the fork,
    /// did not read.
    Read(ViewRead<F>),
    /// The fork is not a recorded block: there is no state after it to
    /// start the estimate from.
    ForkAboveTip {
        /// The fork the caller named.
        fork: BlockHeight,
        /// The recorded tip, `None` for an empty chain.
        tip: Option<BlockHeight>,
    },
    /// A journal the estimate undoes is retired at or above the fork's
    /// child, so the state after the fork cannot be rebuilt.
    ForkBelowFloor {
        /// The fork the caller named.
        fork: BlockHeight,
        /// The lowest height the journal still keeps.
        floor: BlockHeight,
    },
    /// An epoch the span names opens on the branch above the blocks the
    /// caller holds claims for. Its estimate needs every block from the
    /// fork's child to the block below `opens`.
    Unheld {
        /// The height the epoch opens at on the branch.
        opens: BlockHeight,
        /// The highest branch block the caller holds a claim for: the fork
        /// itself when it holds none.
        held_through: BlockHeight,
    },
    /// The pairs or complete trees held at the fork plus those the branch's
    /// blocks claim are past what bonds can lock: the claims contradict
    /// consensus. The branch's cause, never the store's.
    PastBondable(PastBondable),
}

impl<F> From<ViewRead<F>> for BranchSizesFault<F> {
    fn from(read: ViewRead<F>) -> Self {
        Self::Read(read)
    }
}

/// The drawable sizes every section an including block of `blocks` can
/// name, on a branch that leaves the recorded chain at `fork`, where
/// `branch[i]` is the claim of the branch's block at `fork + 1 + i`
/// (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md` §18.4).
///
/// Each epoch of `[first − W₂, last)` contributes its sizes: an epoch that
/// opened at or below `fork` is the recorded chain's, read and filed into
/// `memo` as [`span_section_sizes`](super::span_section_sizes) reads it;
/// one that opens above `fork` is the estimate of the module docs. The
/// answer is the largest of each. A span on a branch stops at the first
/// opening above the branch blocks the node holds (the chain-sync clip),
/// so `branch` reaches the block below every opening the span names.
///
/// A schedule with no response window admits no reference, and a span whose
/// highest block is genesis names no block below it: both are zero sizes,
/// as for a local-chain span.
///
/// # Errors
///
/// [`BranchSizesFault`]: a recorded read failed, the fork is not recorded
/// or its journals are retired, or `branch` stops below an opening the span
/// names. Never zero sizes for a read that failed: a cap from zero sizes
/// closes every peer that sends a legal section.
pub fn branch_span_section_sizes<'id, V: ChainView<'id>>(
    view: &V,
    fork: BlockHeight,
    branch: &[ClaimedJoins],
    blocks: IncludingBlocks,
    rule_set: &crate::rule_set::RuleSet,
    memo: &mut DrawableMemo,
) -> Result<DrawableSizes, BranchSizesFault<V::Fault>> {
    let schedule = rule_set.settlement_schedule();
    let Some(epochs) = super::count::section_epochs(blocks, schedule) else {
        return Ok(DrawableSizes::ZERO);
    };
    // The recorded epochs rebuild at the snapshot's next block, as
    // `span_section_sizes` does. The span's own end can be a later opening.
    let transition = super::count::snapshot_transition(view, rule_set)?;
    let mut sizes = DrawableSizes::ZERO;
    let mut at_fork = None;
    for epoch in epochs.each() {
        let opens = BlockHeight::from_raw(schedule.open_height(epoch.to_raw()));
        let epoch_sizes = if opens <= fork {
            super::count::recorded_sizes(&transition, view, epoch, memo)?
        } else {
            let claimed = claimed_below(fork, branch, opens)?;
            let held = match at_fork {
                Some(held) => held,
                None => *at_fork.insert(held_at_fork(view, fork, epoch, rule_set)?),
            };
            claimed
                .above(held)
                .map_err(BranchSizesFault::PastBondable)?
        };
        sizes = sizes.covering(epoch_sizes);
    }
    Ok(sizes)
}

/// The summed claims of the branch blocks `fork + 1 .. opens − 1`, or
/// [`BranchSizesFault::Unheld`] when `branch` stops below `opens − 1`.
fn claimed_below<F>(
    fork: BlockHeight,
    branch: &[ClaimedJoins],
    opens: BlockHeight,
) -> Result<ClaimedTotal, BranchSizesFault<F>> {
    // `opens` is above `fork`, so the count is at least zero.
    let needed = opens.to_raw() - fork.to_raw() - 1;
    let held = u64::try_from(branch.len()).unwrap_or(u64::MAX);
    let Some(blocks) = usize::try_from(needed).ok().and_then(|n| branch.get(..n)) else {
        return Err(BranchSizesFault::Unheld {
            opens,
            held_through: fork.saturating_add(BlockCount::from_raw(held)),
        });
    };
    blocks
        .iter()
        .copied()
        .try_fold(ClaimedTotal::default(), ClaimedTotal::add)
        .map_err(BranchSizesFault::PastBondable)
}

/// `P(fork)` and `T(fork)`: every pair and every complete tree held after
/// `fork` connected, from the records at tip with the journals above `fork`
/// undone. The journals' floors are the ones the store keeps at its tip:
/// those of the next block to connect. `epoch` names the estimate a fault
/// reports against.
fn held_at_fork<'id, V: ChainView<'id>>(
    view: &V,
    fork: BlockHeight,
    epoch: SettlementEpoch,
    rule_set: &crate::rule_set::RuleSet,
) -> Result<DrawableSizes, BranchSizesFault<V::Fault>> {
    let tip = view.tip().map_err(ViewRead::View)?.map(|tip| tip.height);
    let Some(next) = tip
        .filter(|tip| fork <= *tip)
        .map(|tip| tip.saturating_add(BlockCount::ONE))
    else {
        return Err(BranchSizesFault::ForkAboveTip { fork, tip });
    };
    let schedule = rule_set.settlement_schedule();
    let journal = ReleaseJournalFloor::of(EpochFloor::under(next, schedule), schedule);
    let slash = SlashLogFloor::under(next, schedule.blocks(), rule_set.reorg_cap());
    for floor in [journal.height(), slash.height()].into_iter().flatten() {
        if drawable::scan_starts_below(fork, floor) {
            return Err(BranchSizesFault::ForkBelowFloor { fork, floor });
        }
    }
    let records = view.bond_records().map_err(ViewRead::View)?;
    let releases = view
        .release_journal_after(fork, journal)
        .map_err(ViewRead::View)?;
    let slashes = view
        .slash_log_rows_after(fork, slash)
        .map_err(ViewRead::View)?;
    let at_fork = drawable::rewind(records, releases, slashes)
        .map_err(|why| ViewRead::Corrupt(Corrupt::DrawableEpoch { epoch, why }))?;
    // The store's records: a count past what bonds can lock is theirs,
    // never the branch's. A record holds at most `MAX_HOLDINGS_SHARDS`
    // shards (its `ShardSet`), so a running total within the bondable
    // maximum plus one record is exact.
    let past = |past: PastBondable| {
        BranchSizesFault::Read(ViewRead::Corrupt(Corrupt::DrawableEpoch {
            epoch,
            why: DrawableEpochFault::PastBondable(past),
        }))
    };
    let params = valid_archival_params();
    let mut held = DrawableSizes::ZERO;
    for record in at_fork.values() {
        match &record.holdings {
            Holdings::CompleteTree => {
                held.support_members =
                    SupportMembers::new(held.support_members.get() + 1, params).map_err(past)?;
            }
            Holdings::ShardSet(set) => {
                let shards =
                    u64::try_from(set.len()).expect("a ShardSet holds at most MAX_HOLDINGS_SHARDS");
                held.pairs = DrawablePairs::new(held.pairs.get() + shards, params).map_err(past)?;
            }
        }
    }
    Ok(held)
}

#[cfg(test)]
#[path = "branch_tests.rs"]
mod tests;
