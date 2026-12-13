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
//! **The clamp.** Each fork block's claim is held to the most a valid block
//! carries: [`MAX_BLOCK_TXS`] transactions, each with at most one bond post
//! of at most [`MAX_HOLDINGS_SHARDS`] shards, and so at most
//! [`MAX_BLOCK_TXS`] complete trees. The posts are read before the branch
//! is verified, and the clamp keeps the estimate from depending on whether
//! an arrival check caught an overweight block (Rick, 2026-12-12).
//!
//! The pair and tree counts take no epoch filter and no closed-and-final
//! filter: each filter only lowers the true figure, so leaving it out only
//! raises the bound.

use shekyl_archival_retention::DrawableSizes;
use shekyl_types::archival::MAX_HOLDINGS_SHARDS;
use shekyl_types::{BlockCount, BlockHeight, SettlementEpoch};
use shekyl_wire::transaction::weight::MAX_BLOCK_TXS;
use shekyl_wire::{BondPostKind, Holdings as WireHoldings, Input, Transaction};

use crate::epoch_floor::{EpochFloor, ReleaseJournalFloor};
use crate::fault::{Corrupt, ViewRead};
use crate::reorg::SlashLogFloor;
use crate::view::ChainView;
use shekyl_types::archival::Holdings;

use super::count::IncludingBlocks;
use super::drawable;
use super::memo::DrawableMemo;

/// What one block's JoinMarket posts claim to add to the drawable sizes:
/// the shards their compact holdings name and the complete trees they
/// join, clamped to [`ClaimedJoins::CEILING`].
///
/// The fields are private and every value comes from [`Self::of_block`]
/// or [`Default`]. A sum of blocks is [`ClaimedTotal`], which is not
/// clamped to one block: clamping the sum would drop joins and the cap
/// would close an honest branch.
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

    /// Shards the posts name, at most [`Self::CEILING`].
    #[must_use]
    pub const fn shards(self) -> u64 {
        self.shards
    }

    /// Complete trees the posts join, at most [`Self::CEILING`].
    #[must_use]
    pub const fn trees(self) -> u64 {
        self.trees
    }

    /// The claim of a block listing `transactions`, clamped to
    /// [`Self::CEILING`] whatever the list holds.
    #[must_use]
    pub fn of_block(transactions: &[Transaction]) -> Self {
        Self::of_inputs(transactions.iter().flat_map(|tx| tx.prefix.inputs.iter()))
    }

    /// The claim of the JoinMarket posts among `inputs`, clamped. Each post
    /// adds its shard count or one tree; any other input adds nothing.
    fn of_inputs<'a>(inputs: impl IntoIterator<Item = &'a Input>) -> Self {
        let mut claimed = Self::default();
        for input in inputs {
            let Input::BondPost(post) = input else {
                continue;
            };
            if !matches!(post.kind, BondPostKind::JoinMarket { .. }) {
                continue;
            }
            match &post.holdings {
                WireHoldings::CompleteTree => claimed.trees = claimed.trees.saturating_add(1),
                WireHoldings::ShardSetCompact(shards) => {
                    // A list's length fits `u64` on every target; a
                    // saturated sum is clamped below in any case.
                    let named = u64::try_from(shards.len()).unwrap_or(u64::MAX);
                    claimed.shards = claimed.shards.saturating_add(named);
                }
            }
            if claimed.shards >= Self::CEILING.shards && claimed.trees >= Self::CEILING.trees {
                break;
            }
        }
        Self {
            shards: claimed.shards.min(Self::CEILING.shards),
            trees: claimed.trees.min(Self::CEILING.trees),
        }
    }
}

/// The shards and complete trees several blocks claim. A sum is not one
/// block, so it is not held to [`ClaimedJoins::CEILING`].
#[derive(Clone, Copy, Debug, Default)]
struct ClaimedTotal {
    shards: u64,
    trees: u64,
}

impl ClaimedTotal {
    /// `held` plus what these blocks claim. The sums saturate: a total
    /// that does not fit `u64` is past any cap the byte bound will accept.
    fn above(self, held: DrawableSizes) -> DrawableSizes {
        DrawableSizes {
            pairs: held.pairs.saturating_add(self.shards),
            support_members: held.support_members.saturating_add(self.trees),
        }
    }

    fn add(self, block: ClaimedJoins) -> Self {
        Self {
            shards: self.shards.saturating_add(block.shards()),
            trees: self.trees.saturating_add(block.trees()),
        }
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
            transition.remember_epoch(view, epoch, memo, super::count::epoch_sizes)?
        } else {
            let claimed = claimed_below(fork, branch, opens)?;
            let held = match at_fork {
                Some(held) => held,
                None => *at_fork.insert(held_at_fork(view, fork, epoch, rule_set)?),
            };
            claimed.above(held)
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
    Ok(blocks
        .iter()
        .copied()
        .fold(ClaimedTotal::default(), ClaimedTotal::add))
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
    let mut held = DrawableSizes {
        pairs: 0,
        support_members: 0,
    };
    for record in at_fork.values() {
        match &record.holdings {
            Holdings::CompleteTree => held.support_members = held.support_members.saturating_add(1),
            Holdings::ShardSet(set) => {
                let pairs = u64::try_from(set.len()).unwrap_or(u64::MAX);
                held.pairs = held.pairs.saturating_add(pairs);
            }
        }
    }
    Ok(held)
}

#[cfg(test)]
#[path = "branch_tests.rs"]
mod tests;
