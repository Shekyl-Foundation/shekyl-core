// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! From a user's choice to the shards a bond will hold (SL-D9, SL-D10).

use std::collections::BTreeMap;

use shekyl_archival_retention::{
    first_admissible_join, HoldingsDescriptor, HoldingsKind, SettlementSchedule, ShardSet,
    ShardSetError, MAX_HOLDINGS_SHARDS,
};
use shekyl_standoff::draw::{bounded_uniform, GapRng};
use shekyl_types::archival::SHARD_LENGTH;
use shekyl_types::{BlockCount, BlockHeight, ChainCount, ShardId};
use shekyl_units::AtomicUnits;

use super::{InvalidShardChoice, NothingToBond, ShardChoice, ShardNotReady};
use crate::engine::bond_orchestrator::StakeError;
use crate::engine::p_lane_fee::StakeRequirement;
use crate::engine::traits::{CoverageRow, ShardCoverage};

/// The schedule facts that say when a final shard can first be bonded.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AdmissionClock {
    /// The settlement schedule in force.
    pub(crate) schedule: SettlementSchedule,
    /// The reorg cap in force.
    pub(crate) reorg_cap: BlockCount,
}

impl AdmissionClock {
    /// The process's latched schedule: the genesis pin, or a regtest
    /// harness's armed lever. The fill reads finality off the same latch.
    pub(crate) fn effective() -> Self {
        Self {
            schedule: SettlementSchedule::effective(),
            reorg_cap: BlockCount::from_raw(
                shekyl_archival_retention::effective_archival_reorg_depth_blocks(),
            ),
        }
    }

    /// The first height a join onto `row`'s shard connects at.
    fn admissible_at(self, row: &CoverageRow) -> BlockHeight {
        first_admissible_join(self.schedule, self.reorg_cap, row.closed_at)
    }
}

/// A market stake with its shards picked and priced. Nothing is saved yet.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ChosenStake {
    /// The shards, as the holdings the bond will post.
    pub(crate) holdings: HoldingsDescriptor,
    /// What the set needs.
    pub(crate) requirement: StakeRequirement,
    /// What the persona is funded with, before the padding.
    pub(crate) amount: AtomicUnits,
    /// The first count the join is admissible at, when a named shard is not
    /// priced yet. `None`: it is admissible now.
    pub(crate) admissible_from: Option<ChainCount>,
    /// What the set would pay over one epoch at the last settled epoch's
    /// budget and work, or `None` when the node cannot estimate it.
    pub(crate) profit: Option<AtomicUnits>,
}

impl std::fmt::Debug for ChosenStake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChosenStake(<redacted shard set>)")
    }
}

/// Pick `choice`'s shards from `coverage` and price them.
///
/// - **A list** is used as given. Every shard must be final; one that is final
///   and not yet priced is taken, and the plan waits for its price (SL-D17).
/// - **Storage** takes as many drawn shards as it holds.
/// - **An amount** draws priced shards until the next one does not fit, the
///   pool is empty, or the set is full. What is left over, less than another
///   shard costs, stays with the persona as fee money. When the shards run
///   out first, only what the set needs is funded: a bond is collateral, not
///   a place to park the rest (SL-D10). The requirement only grows as a shard
///   is added, so the first shard that does not fit ends the set.
///
/// The draw is [`ScarcityDraw`], from priced rows only. A set never exceeds
/// [`MAX_HOLDINGS_SHARDS`].
///
/// Consensus also asks a joining set to earn at least one thousandth of a
/// work unit. A shard gives more than that until about a thousand holders
/// serve it, so no set is checked for it here.
///
/// # Errors
///
/// [`StakeError::InvalidShardChoice`], [`StakeError::ShardNotReady`],
/// [`StakeError::NothingToBond`], [`StakeError::AmountCannotBond`], and
/// whatever `price` answers.
pub(crate) fn choose<R: GapRng + ?Sized>(
    choice: &ShardChoice,
    coverage: &ShardCoverage,
    clock: AdmissionClock,
    price: impl Fn(&HoldingsDescriptor) -> Result<StakeRequirement, StakeError>,
    rng: &mut R,
) -> Result<ChosenStake, StakeError> {
    // The rows, and the money the user put on them: `None` funds exactly what
    // the set needs.
    let (rows, offered) = match choice {
        ShardChoice::Named { shard_ids, amount } => (named_rows(shard_ids, coverage)?, *amount),
        ShardChoice::Storage { bytes } => {
            let shard_count = bytes / SHARD_LENGTH.to_raw();
            if shard_count == 0 {
                return Err(InvalidShardChoice::StorageBelowOneShard {
                    offered: *bytes,
                    shard_bytes: SHARD_LENGTH.to_raw(),
                }
                .into());
            }
            let shard_count = usize::try_from(shard_count).unwrap_or(MAX_HOLDINGS_SHARDS);
            let mut draw = ScarcityDraw::open(coverage, clock)?;
            (draw.draw_up_to(shard_count, rng), None)
        }
        ShardChoice::Amount(amount) => funded_by_amount(coverage, clock, *amount, &price, rng)?,
    };
    let holdings = holdings_of(&rows);
    let requirement = price(&holdings)?;
    let amount = offered.unwrap_or(requirement.total());
    if amount < requirement.total() {
        return Err(cannot_bond(amount, &requirement));
    }
    let admissible_from = rows
        .iter()
        .filter(|row| !row.priced)
        .map(|row| clock.admissible_at(row))
        .max()
        .map(ChainCount::from_next_height);
    let profit = rows
        .iter()
        .try_fold(AtomicUnits::ZERO, |sum, row| sum.checked_add(row.profit?));
    Ok(ChosenStake {
        holdings,
        requirement,
        amount,
        admissible_from,
        profit,
    })
}

/// The rows a user named: every one final, none twice, no more than a bond
/// holds.
fn named_rows(shard_ids: &[u64], coverage: &ShardCoverage) -> Result<Vec<CoverageRow>, StakeError> {
    if shard_ids.is_empty() {
        return Err(InvalidShardChoice::Empty.into());
    }
    ShardSet::new(shard_ids.to_vec()).map_err(|e| match e {
        ShardSetError::CountExceeded { got } => InvalidShardChoice::TooMany {
            named: got,
            limit: MAX_HOLDINGS_SHARDS,
        },
        ShardSetError::Duplicate { shard_id } => InvalidShardChoice::Duplicate {
            shard: ShardId::from_raw(shard_id),
        },
    })?;
    let rows: BTreeMap<ShardId, &CoverageRow> =
        coverage.shards.iter().map(|row| (row.shard, row)).collect();
    shard_ids
        .iter()
        .copied()
        .map(ShardId::from_raw)
        .map(|shard| {
            rows.get(&shard).map(|row| **row).ok_or_else(|| {
                let why = coverage
                    .unfinal
                    .iter()
                    .find(|row| row.shard == shard)
                    .map_or(ShardNotReady::NotClosed, |row| ShardNotReady::NotFinal {
                        closed_at: row.closed_at,
                        final_at: row.final_at,
                        as_of: coverage.as_of,
                    });
                StakeError::ShardNotReady { shard, why }
            })
        })
        .collect()
}

/// Priced rows, drawn without replacement in proportion to join scarcity
/// (SL-D9, SL-D17).
///
/// Never the top of the list: every wallet in the same window would pick the
/// same shards, and a bond's set would show when it was chosen. Each weight is
/// the node's `scarcity` for one more holder, at least one so a priced shard
/// can always be drawn, and capped once for the whole pool so the weights
/// always sum within `u64`. The cap stays the opening one: loosening it as
/// the pool shrinks would reweight the rows still in it.
struct ScarcityDraw {
    /// Priced rows not yet drawn.
    rows: Vec<CoverageRow>,
    /// The largest weight one row may carry.
    weight_cap: u64,
}

impl ScarcityDraw {
    /// The priced rows of `coverage`.
    ///
    /// # Errors
    ///
    /// [`StakeError::NothingToBond`] when no row is priced: the one way a draw
    /// finds nothing (SL-D16).
    fn open(coverage: &ShardCoverage, clock: AdmissionClock) -> Result<Self, StakeError> {
        let rows: Vec<CoverageRow> = coverage
            .shards
            .iter()
            .filter(|row| row.priced)
            .copied()
            .collect();
        if rows.is_empty() {
            return Err(nothing_to_bond(coverage, clock).into());
        }
        // `rows` is non-empty, so the divisor is at least one.
        let count = u64::try_from(rows.len()).unwrap_or(u64::MAX);
        Ok(Self {
            rows,
            weight_cap: u64::MAX / count,
        })
    }

    fn weight(&self, row: &CoverageRow) -> u64 {
        row.scarcity.clamp(1, self.weight_cap)
    }

    /// One row, removed from the pool. `None` when the pool is empty.
    fn draw_one<R: GapRng + ?Sized>(&mut self, rng: &mut R) -> Option<CoverageRow> {
        if self.rows.is_empty() {
            return None;
        }
        // Each weight is at least one and at most `weight_cap`, and no more
        // rows remain than the pool opened with, so the sum fits in `u64`.
        let total: u64 = self.rows.iter().map(|row| self.weight(row)).sum();
        let mut ticket = bounded_uniform(rng, total - 1);
        let picked = self
            .rows
            .iter()
            .position(|row| match ticket.checked_sub(self.weight(row)) {
                Some(rest) => {
                    ticket = rest;
                    false
                }
                None => true,
            })
            .expect("the draw is below the pool's total weight");
        Some(self.rows.swap_remove(picked))
    }

    /// Up to `limit` rows, and never more than one bond holds.
    fn draw_up_to<R: GapRng + ?Sized>(&mut self, limit: usize, rng: &mut R) -> Vec<CoverageRow> {
        let cap = limit.min(MAX_HOLDINGS_SHARDS);
        let mut drawn = Vec::new();
        while drawn.len() < cap {
            let Some(row) = self.draw_one(rng) else {
                break;
            };
            drawn.push(row);
        }
        drawn
    }
}

/// The shards `amount` covers, drawn until the next one does not fit.
///
/// The offer is returned beside the rows only when a further shard was drawn
/// and did not fit: the remainder stays with the persona. When the pool or
/// the cap runs out first, the offer is `None` and the caller funds exactly
/// what the set needs.
///
/// # Errors
///
/// [`StakeError::NothingToBond`] when nothing is priced, and
/// [`StakeError::AmountCannotBond`] when the first shard already costs more
/// than `amount`.
fn funded_by_amount<R: GapRng + ?Sized>(
    coverage: &ShardCoverage,
    clock: AdmissionClock,
    amount: AtomicUnits,
    price: &impl Fn(&HoldingsDescriptor) -> Result<StakeRequirement, StakeError>,
    rng: &mut R,
) -> Result<(Vec<CoverageRow>, Option<AtomicUnits>), StakeError> {
    let mut draw = ScarcityDraw::open(coverage, clock)?;
    let mut rows = Vec::new();
    let mut unaffordable_further_shard = false;
    while rows.len() < MAX_HOLDINGS_SHARDS {
        let Some(next) = draw.draw_one(rng) else {
            break;
        };
        rows.push(next);
        let needed = price(&holdings_of(&rows))?;
        if needed.total() > amount {
            // The shard that did not fit was just pushed, so popping leaves
            // either the prefix that fits or nothing.
            if rows.pop().is_none() || rows.is_empty() {
                return Err(cannot_bond(amount, &needed));
            }
            unaffordable_further_shard = true;
            break;
        }
    }
    let offered = unaffordable_further_shard.then_some(amount);
    Ok((rows, offered))
}

/// Which of SL-D16's three states the chain is in when no row is priced.
fn nothing_to_bond(coverage: &ShardCoverage, clock: AdmissionClock) -> NothingToBond {
    let admissible_at = coverage
        .shards
        .iter()
        .map(|row| clock.admissible_at(row))
        .min();
    if let Some(admissible_at) = admissible_at {
        return NothingToBond::NonePriced { admissible_at };
    }
    coverage
        .unfinal
        .iter()
        .map(|row| row.final_at)
        .min()
        .map_or(NothingToBond::NoneClosed, |final_at| {
            NothingToBond::NoneFinal { final_at }
        })
}

/// `rows` as the holdings a bond posts, ascending.
fn holdings_of(rows: &[CoverageRow]) -> HoldingsDescriptor {
    let mut ids: Vec<u64> = rows.iter().map(|row| row.shard.to_raw()).collect();
    ids.sort_unstable();
    HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(ids).expect("the rows are distinct and no more than a bond holds"),
    }
}

/// The shortfall refusal, naming the requirement.
pub(super) fn cannot_bond(amount: AtomicUnits, requirement: &StakeRequirement) -> StakeError {
    StakeError::AmountCannotBond {
        amount: amount.to_raw(),
        required: requirement.total().to_raw(),
    }
}
