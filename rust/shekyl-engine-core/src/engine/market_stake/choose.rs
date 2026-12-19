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
    /// What the persona is funded with, before the cover.
    pub(crate) amount: AtomicUnits,
    /// The first count the join is admissible at, when a named shard is not
    /// priced yet. `None`: it is admissible now.
    pub(crate) admissible_from: Option<ChainCount>,
    /// What the set would pay over one epoch at the last settled epoch's
    /// budget and work, or `None` when the node cannot estimate it.
    pub(crate) expected_pay: Option<AtomicUnits>,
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
/// - **An amount** takes the most drawn shards it covers, and what is left
///   over, less than another shard costs, stays with the persona as fee
///   money. When the shards run out first, only what the set needs is funded:
///   a bond is collateral, not a place to park the rest (SL-D10).
///
/// The draw is [`draw_shards`], from priced rows only. A set never exceeds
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
            let shards = bytes / SHARD_LENGTH.to_raw();
            if shards == 0 {
                return Err(InvalidShardChoice::StorageBelowOneShard {
                    offered: *bytes,
                    shard_bytes: SHARD_LENGTH.to_raw(),
                }
                .into());
            }
            let shards = usize::try_from(shards).unwrap_or(MAX_HOLDINGS_SHARDS);
            (draw_shards(coverage, clock, shards, rng)?, None)
        }
        ShardChoice::Amount(amount) => {
            let mut drawn = draw_shards(coverage, clock, MAX_HOLDINGS_SHARDS, rng)?;
            let covered = most_covered(&drawn, *amount, &price)?;
            let ran_out = covered == drawn.len();
            drawn.truncate(covered);
            (drawn, (!ran_out).then_some(*amount))
        }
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
    let expected_pay = rows.iter().try_fold(AtomicUnits::ZERO, |sum, row| {
        sum.checked_add(row.expected_pay?)
    });
    Ok(ChosenStake {
        holdings,
        requirement,
        amount,
        admissible_from,
        expected_pay,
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

/// Draw up to `limit` priced rows at random, each in proportion to its join
/// scarcity, without replacement (SL-D9, SL-D17).
///
/// Never the top of the list: every wallet in the same window would pick the
/// same shards, and a bond's set would show when it was chosen. The weight is
/// the node's `scarcity` for one more holder; at least one, so a priced shard
/// can always be drawn, and capped so the weights always sum within `u64`.
///
/// # Errors
///
/// [`StakeError::NothingToBond`] when no row is priced: the one way a draw
/// finds nothing (SL-D16).
fn draw_shards<R: GapRng + ?Sized>(
    coverage: &ShardCoverage,
    clock: AdmissionClock,
    limit: usize,
    rng: &mut R,
) -> Result<Vec<CoverageRow>, StakeError> {
    let mut pool: Vec<CoverageRow> = coverage
        .shards
        .iter()
        .filter(|row| row.priced)
        .copied()
        .collect();
    let Some(heaviest) = u64::MAX.checked_div(pool.len() as u64) else {
        return Err(nothing_to_bond(coverage, clock).into());
    };
    let weight = |row: &CoverageRow| row.scarcity.clamp(1, heaviest);
    let mut total: u64 = pool.iter().map(weight).sum();
    let mut drawn = Vec::new();
    while drawn.len() < limit.min(MAX_HOLDINGS_SHARDS) && !pool.is_empty() {
        let mut at = bounded_uniform(rng, total - 1);
        let picked = pool
            .iter()
            .position(|row| match at.checked_sub(weight(row)) {
                Some(rest) => {
                    at = rest;
                    false
                }
                None => true,
            })
            .expect("the draw is below the pool's total weight");
        let row = pool.swap_remove(picked);
        total -= weight(&row);
        drawn.push(row);
    }
    Ok(drawn)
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

/// The longest prefix of `drawn` that `amount` covers. The requirement only
/// grows with the set, so the prefix is found by halving.
fn most_covered(
    drawn: &[CoverageRow],
    amount: AtomicUnits,
    price: &impl Fn(&HoldingsDescriptor) -> Result<StakeRequirement, StakeError>,
) -> Result<usize, StakeError> {
    let one = price(&holdings_of(&drawn[..1]))?;
    if amount < one.total() {
        return Err(cannot_bond(amount, &one));
    }
    let (mut covered, mut beyond) = (1, drawn.len() + 1);
    while beyond - covered > 1 {
        let middle = covered + (beyond - covered) / 2;
        if price(&holdings_of(&drawn[..middle]))?.total() <= amount {
            covered = middle;
        } else {
            beyond = middle;
        }
    }
    Ok(covered)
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
