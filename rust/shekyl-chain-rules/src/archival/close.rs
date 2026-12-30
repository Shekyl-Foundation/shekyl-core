// Copyright (c) 2025-2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! The epoch close and the open epoch's accrual (CEN-L8, `ARW-Q3`, `ARW-Q4`).
//!
//! The close writes an `RMarket` for every shard in its snapshot, zeros
//! included, and freezes the accrual's post-image as `budget(E)`.

use core::marker::PhantomData;
use std::collections::BTreeMap;

use shekyl_archival_retention::{
    epoch_market, persona_served_work, CreditPair, EpochCloseBond, PersonaServedInputs,
    PersonaShard, SettlementSchedule, ShardClose,
};
use shekyl_economics::ClosedShardCount;
use shekyl_types::archival::{
    BondRecord, RMarket, ServedCount, SettlementOutcome, SettlementRow, SigmaWorkMilli,
};
use shekyl_types::{BlockCount, BlockHeight, PCanonicalId, SettlementEpoch, ShardId};
use shekyl_units::AtomicUnits;

use crate::fault::{Corrupt, SettlementCheck, ViewRead};
use crate::rules::miner::{closed_shards_before, closed_shards_through};
use crate::view::ChainView;

use super::{Accrual, EpochClose, EpochGather};

/// A shard inside the historical closed count must have a close on this branch
/// at or before the block from which the count was read.
fn required_close<'id, V: ChainView<'id>>(
    view: &V,
    shard: ShardId,
    at: BlockHeight,
) -> Result<BlockHeight, ViewRead<V::Fault>> {
    view.shard_close_row(shard)
        .map_err(ViewRead::View)?
        .filter(|height| *height <= at)
        .ok_or(ViewRead::Corrupt(Corrupt::ShardCloseUnplaced { shard, at }))
}

/// Invariant in `'id`: neither shrinks nor grows, so a universe read
/// against one view is not a universe for any other view. The same brand
/// `ChainValid` carries.
type Brand<'id> = PhantomData<fn(&'id ()) -> &'id ()>;

/// Where [`closed_shards_before`] put the closed-shard count, and the
/// parent that read went through.
///
/// One value, produced only by [`ClosedUniverse::before`]. The count and
/// its parent cannot be supplied apart, and the `'id` brand cannot be
/// moved onto another view: the failure Copilot named, a raw `universe`
/// that selects `Open` or `ClosedAt` before the fold is consulted, has no
/// field to be written into. Genesis (`connecting == 0`) is its own arm —
/// [`closed_shards_before`] returns [`ClosedShardCount::ZERO`] there and
/// there is no parent to search.
///
/// # Closed alone, and why that is enough here
///
/// Two bounds exist on this file's reads, one shard-count apart in the
/// common case and `reorg_cap` blocks apart at the frontier: *closed*
/// (this universe) and *closed and final* ([`closed_and_final`]). Which
/// one a read takes is decided by what the read's result becomes, not by
/// which function is nearer (`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md`
/// §7.4): **a recomputed operand may be bounded by closed; a persisted
/// commitment must be bounded by closed and final.**
///
/// The closing block journals its height. Popping that block removes the row,
/// so the close used by the age calculation follows the branch under judgement.
/// The historical count keeps a shard open at epochs before its close.
///
/// A bond's held set is the other kind: the admitting block writes the
/// shard into a record that later blocks read back as settled. That is a
/// commitment, and CEN-J15 bounds it by [`closed_and_final`]. The two
/// bounds are not interchangeable at either site. The reason is written
/// here, beside the bound, because DRS-E4's one-apart defects
/// (`HEIGHT_SEMANTICS.md`, the close height and the slash-log key) were
/// each a reader who found two nearby quantities and no reason, and
/// picked by proximity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosedUniverse<'id> {
    state: UniverseState,
    _brand: Brand<'id>,
}

/// Private so the two arms stay the only ways to hold a count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UniverseState {
    /// `connecting` is genesis. The count is zero; no shard has closed.
    Genesis,
    /// `count` is [`closed_shards_before`] at the block connecting after
    /// `parent`, which is the height that function read.
    At {
        parent: BlockHeight,
        count: ClosedShardCount,
    },
}

impl ClosedUniverse<'_> {
    /// The closed universe for a block connecting at `connecting`:
    /// [`closed_shards_before`] of that height, paired with the parent the
    /// count was read through.
    ///
    /// # Errors
    ///
    /// As [`closed_shards_before`].
    pub fn before<'id, V: ChainView<'id>>(
        view: &V,
        connecting: BlockHeight,
    ) -> Result<ClosedUniverse<'id>, ViewRead<V::Fault>> {
        let count = closed_shards_before(view, connecting)?;
        let state = match connecting.to_raw().checked_sub(1) {
            // The same subtraction `closed_shards_before` makes. Genesis
            // returns `ZERO` and has no parent; a later connecting stores
            // the count beside the parent that function read.
            None => {
                debug_assert_eq!(count, ClosedShardCount::ZERO);
                UniverseState::Genesis
            }
            Some(raw) => UniverseState::At {
                parent: BlockHeight::from_raw(raw),
                count,
            },
        };
        Ok(ClosedUniverse {
            state,
            _brand: PhantomData,
        })
    }

    /// The universe of shards **closed and final** for a block connecting
    /// at `connecting`: the bound a persisted commitment takes (type
    /// docs). The emission gather reads this one
    /// (`ARCHIVAL_SETTLEMENT_WRITER.md` `SO-D11f`): its `RMarket` rows are
    /// what CEN-J15 prices a join by, and a shard that closed inside the
    /// last `reorg_cap` blocks is not yet bondable, so a row for it would
    /// price joins on a shard nobody can hold.
    ///
    /// It is [`closed_and_final`] taken over every shard at once, by that
    /// predicate's own arithmetic. A shard is final as of the parent `p`
    /// iff its close height is at most `p − reorg_cap`, which is to say it
    /// is closed for a block connecting `reorg_cap` lower. So this is
    /// [`Self::before`] at `connecting − reorg_cap`, and empty while the
    /// chain is not `reorg_cap` deep.
    ///
    /// # Errors
    ///
    /// As [`Self::before`].
    pub fn final_before<'id, V: ChainView<'id>>(
        view: &V,
        connecting: BlockHeight,
        reorg_cap: BlockCount,
    ) -> Result<ClosedUniverse<'id>, ViewRead<V::Fault>> {
        match connecting.checked_sub_count(reorg_cap) {
            Some(lowered) => Self::before(view, lowered),
            None => Ok(ClosedUniverse {
                state: UniverseState::Genesis,
                _brand: PhantomData,
            }),
        }
    }

    /// The closed-shard count. Zero at genesis.
    #[must_use]
    pub const fn count(self) -> ClosedShardCount {
        match self.state {
            UniverseState::Genesis => ClosedShardCount::ZERO,
            UniverseState::At { count, .. } => count,
        }
    }
}

/// `g(age)`'s operand for one shard against a [`ClosedUniverse`] (`SHT-Q2`).
///
/// A shard below the universe's count is [`ShardClose::ClosedAt`] the
/// height the shard close row places at the universe's parent. A shard
/// at or beyond the count is [`ShardClose::Open`] and ages nothing. No
/// height closes a shard — only the fold reaching the shard's end does —
/// so this is `SHT-Q1`'s falsifier (i) on the Rust reward path.
/// `ARCHIVAL_SHARD_COUNT_CUTOVER.md` §F's `g(age)` row.
///
/// The close below is the caller that exists today. The producer still in
/// flight reads the operand here, with a universe from [`ClosedUniverse::before`],
/// rather than a second copy of the comparison.
///
/// # Errors
///
/// Those of the shard close row for a closed shard.
pub fn shard_close<'id, V: ChainView<'id>>(
    view: &V,
    shard: ShardId,
    universe: &ClosedUniverse<'id>,
) -> Result<ShardClose, ViewRead<V::Fault>> {
    match universe.state {
        UniverseState::Genesis => Ok(ShardClose::Open),
        UniverseState::At { parent, count } => {
            if shard.to_raw() < count.get() {
                Ok(ShardClose::ClosedAt(required_close(view, shard, parent)?))
            } else {
                Ok(ShardClose::Open)
            }
        }
    }
}

/// Whether `shard` is **closed and final** as of `at` — the bound a
/// persisted commitment to a shard takes (`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md`
/// §8.0 input 4; §7.4's discriminator is on [`ClosedUniverse`]).
///
/// `at` is the last height whose state is read. CEN-J15 passes the
/// admitting block's parent; Slice C's `h_open(E)` will pass its own.
/// Both operands read the cumulative archival fold and nothing else:
///
/// - *closed*: `shard < closed_shards_through(at)` — the fold through
///   `at` has reached the shard's end;
/// - *final*: `required_close(shard) + reorg_cap ≤ at` — the block
///   that reached it is at least `reorg_cap` deep below `at`.
///
/// `reorg_cap` is the in-force [`RuleSet::reorg_cap`](crate::RuleSet::reorg_cap),
/// the reorg-cap job — never the pass-anchor setting it inherits its
/// value from today (`docs/FOLLOWUPS.md`, the count-versus-height row's
/// pass-anchor item). A shard closing at `c` is therefore `false` for
/// every `at < c + reorg_cap` — `at = c` included, the close itself being
/// the newest block — and `true` from `c + reorg_cap` on; monotone in
/// `at`. No slash state is read, so a same-block slash has no side here,
/// and nothing at `at + 1` can change the answer. An open shard is
/// `false` at every height. A close height that `reorg_cap` carries past
/// `u64::MAX` is not final at any representable `at`.
///
/// # Errors
///
/// The view's fault from either operand's read, or
/// [`Corrupt::ShardCloseUnplaced`] if a shard the count says is closed
/// has no height that closed it — a fold SI-13 refuses.
pub fn closed_and_final<'id, V: ChainView<'id>>(
    view: &V,
    shard: ShardId,
    at: BlockHeight,
    reorg_cap: BlockCount,
) -> Result<bool, ViewRead<V::Fault>> {
    Ok(final_close_height(view, shard, at, reorg_cap)?.is_some())
}

/// The height that closed `shard`, when the shard is **closed and final**
/// as of `at` ([`closed_and_final`]'s decision, which reads this); `None`
/// when it is open, or closed less than `reorg_cap` below `at`.
///
/// One placement answers both questions a caller asks of a held shard:
/// whether it is closed and final, and when it closed. CEN-J15 ages the
/// close it returns rather than placing it a second time.
///
/// # Errors
///
/// As [`closed_and_final`].
pub fn final_close_height<'id, V: ChainView<'id>>(
    view: &V,
    shard: ShardId,
    at: BlockHeight,
    reorg_cap: BlockCount,
) -> Result<Option<BlockHeight>, ViewRead<V::Fault>> {
    if shard.to_raw() >= closed_shards_through(view, at)?.get() {
        return Ok(None);
    }
    let closed_at = required_close(view, shard, at)?;
    Ok(final_from(closed_at, reorg_cap)
        .is_some_and(|final_from| final_from <= at)
        .then_some(closed_at))
}

/// The first height a shard that closed at `closed_at` is final as of:
/// [`closed_and_final`]'s *final* operand, stated forward, so a reader that
/// tells a person when a closed shard becomes final never adds the cap
/// itself. `None` when the cap carries the close past `u64::MAX`: that
/// shard is final at no representable height.
#[must_use]
pub fn final_from(closed_at: BlockHeight, reorg_cap: BlockCount) -> Option<BlockHeight> {
    closed_at.checked_add(reorg_cap)
}

/// The settling pass's credited pairs. Shard slots exist only for shards
/// named by a settlement; the closed prefix's zero price rows are emitted separately.
struct EpochSnapshot<'r> {
    bonds: Vec<EpochCloseBond<'r>>,
    personas: Vec<PCanonicalId>,
    shards: Vec<ShardId>,
    pairs: Vec<CreditPair>,
}

fn gather_epoch_snapshot<'r>(
    records: impl Iterator<Item = (&'r PCanonicalId, &'r BondRecord)>,
    mut served: impl FnMut(&PCanonicalId) -> Vec<ShardId>,
) -> EpochSnapshot<'r> {
    let mut snapshot = EpochSnapshot {
        bonds: Vec::new(),
        personas: Vec::new(),
        shards: Vec::new(),
        pairs: Vec::new(),
    };
    let mut shard_slots = BTreeMap::new();
    for (persona, record) in records {
        let credits = served(persona);
        if credits.is_empty() {
            continue;
        }
        let bond_idx = snapshot.bonds.len();
        snapshot.bonds.push(EpochCloseBond {
            join_settlement_epoch: record.join_settlement_epoch.to_raw(),
            bad_intervals: &record.bad_intervals,
        });
        snapshot.personas.push(*persona);
        for shard in credits {
            let shard_idx = *shard_slots.entry(shard).or_insert_with(|| {
                let index = snapshot.shards.len();
                snapshot.shards.push(shard);
                index
            });
            snapshot.pairs.push(CreditPair {
                bond_idx,
                shard_idx,
            });
        }
    }
    snapshot
}

/// The open epoch's accruing budget after adding this block's inflow
/// (§3.5). CEN-L8's overflow clause: a total that does not fit is a fold
/// that ran ahead of the chain, [`Corrupt::AccrualOverflow`].
///
/// # Errors
///
/// [`Corrupt::AccrualOverflow`] on overflow.
pub(crate) fn accrue(
    accrued: AtomicUnits,
    inflow: AtomicUnits,
    epoch: SettlementEpoch,
) -> Result<AtomicUnits, Corrupt> {
    accrued
        .checked_add(inflow)
        .ok_or(Corrupt::AccrualOverflow { epoch })
}

impl super::Transition {
    // ---- phase 9: the block's own writes ---------------------------------

    /// The accrual post-image (§3.5): what the open epoch has accrued so
    /// far plus this block's inflow.
    pub(super) fn accrue<'id, V: ChainView<'id>>(
        &self,
        view: &V,
        inflow: AtomicUnits,
    ) -> Result<Accrual, ViewRead<V::Fault>> {
        let accrued = view
            .budget_accruing(self.epoch)
            .map_err(ViewRead::View)?
            .unwrap_or(AtomicUnits::ZERO);
        let total = accrue(accrued, inflow, self.epoch).map_err(ViewRead::Corrupt)?;
        Ok(Accrual {
            epoch: self.epoch,
            total,
        })
    }

    /// The epoch close, when `count` is a settlement boundary: it freezes
    /// the open epoch's accrual as `budget(E)` and nothing else. The
    /// epoch's co-holder counts and `Σwork` are folded over its settlement
    /// rows, which the slash pass writes an epoch later
    /// ([`Self::gather`]; `SO-D11`).
    pub(super) fn close(&self, accrual: Accrual) -> Option<EpochClose> {
        // The schedule's edge is `u64` (Phase 2g); the count is decoded
        // once, as the count it is.
        let closing = self.schedule.close_due_at_height(self.count().to_raw())?;
        let epoch = SettlementEpoch::from_raw(closing);
        // `count = (E + 1) · SEB` puts `connecting` in `E`, so the open
        // epoch's accrual is the closing epoch's budget.
        debug_assert_eq!(accrual.epoch, epoch, "the close's epoch is the open epoch");
        Some(EpochClose {
            epoch,
            budget: accrual.total,
        })
    }

    /// The emission gather of `epoch`, run by the slash pass after it has
    /// settled the epoch and slashed on it (`SO-D8c`, `SO-D11`).
    ///
    /// A pair is credited iff its settlement row for the epoch is Served
    /// (`SO-D11a`). The records are the transition's post-images, borrowed
    /// where they sit: the state as of the pass (`SO-D11f`), and
    /// specifically **after the epoch's own slashes**. The caller has run
    /// [`Self::merged`] in this pass, so the map holds every recorded bond.
    /// A record slashed for `epoch` has the bad interval that opens at
    /// `epoch`, so it is not in the epoch's market, here or when a claim's
    /// verify re-reads the record later. Gathering before the slashes would
    /// freeze a `Σwork` no later reader could reproduce whenever a record
    /// Served on one shard was slashed on another in the same pass.
    ///
    /// It runs for every settled epoch, Served pairs or none: an epoch
    /// with none gets a zero for each shard and a zero `Σwork` (`ARW-Q4`),
    /// and that row is what lets a claim cite the epoch at all.
    pub(super) fn gather<'id, V: ChainView<'id>>(
        &mut self,
        view: &V,
        epoch: SettlementEpoch,
    ) -> Result<(), ViewRead<V::Fault>> {
        let universe = gather_universe(view, self.schedule, self.reorg_cap, epoch)?;
        let settled = &self.settled;
        let served = |persona: &PCanonicalId| -> Vec<ShardId> {
            settled_for(settled, epoch, persona)
                .filter(|(_, row)| row.outcome() == SettlementOutcome::Served)
                .map(|(shard, _)| shard)
                .collect()
        };
        let records = self
            .posts
            .iter()
            .map(|(persona, post)| (persona, &post.record));
        let snapshot = gather_epoch_snapshot(records, served);
        let gathered = fold_epoch(self.schedule, epoch, &snapshot, universe.count(), |shard| {
            shard_close(view, shard, &universe)
        })?;
        self.gathers.push(gathered);
        Ok(())
    }
}

/// Rows this pass has settled for one persona in one epoch, in shard order.
///
/// The map is keyed `(epoch, persona, shard)`, so one persona's rows are
/// the range that starts at [`ShardId::ZERO`]. The slash scan reads every
/// row; the gather keeps the ones whose outcome is Served.
pub(super) fn settled_for<'a>(
    settled: &'a BTreeMap<(SettlementEpoch, PCanonicalId, ShardId), SettlementRow>,
    epoch: SettlementEpoch,
    persona: &PCanonicalId,
) -> impl Iterator<Item = (ShardId, &'a SettlementRow)> + 'a {
    let persona = *persona;
    settled
        .range((epoch, persona, ShardId::ZERO)..)
        .take_while(move |((row_epoch, row_persona, _), _)| {
            *row_epoch == epoch && *row_persona == persona
        })
        .map(|((_, _, shard), row)| (*shard, row))
}

/// The universe `epoch`'s emission gather reads: every shard **closed and
/// final** as of the block that runs the epoch's slash pass
/// ([`ClosedUniverse::final_before`]; `SO-D11f`).
///
/// One function for the two readers of the gather. The pass freezes what
/// it folds over this; the claim's reads use this same historical universe to price its shards. The height is the epoch's slash deadline — the
/// connecting height of the first block whose count passes it, which is
/// the block that settles the epoch — read off the schedule and not off
/// whichever block the caller is in, so the two cannot name different
/// universes.
///
/// # Errors
///
/// As [`ClosedUniverse::before`].
pub(crate) fn gather_universe<'id, V: ChainView<'id>>(
    view: &V,
    schedule: SettlementSchedule,
    reorg_cap: BlockCount,
    epoch: SettlementEpoch,
) -> Result<ClosedUniverse<'id>, ViewRead<V::Fault>> {
    let settling = BlockHeight::from_raw(schedule.slash_deadline_height(epoch.to_raw()));
    ClosedUniverse::final_before(view, settling, reorg_cap)
}

/// Freeze the same per-member terms a claim will read. Close heights are
/// needed only for distinct shards with a positive market count.
fn fold_epoch<F>(
    schedule: SettlementSchedule,
    epoch: SettlementEpoch,
    snapshot: &EpochSnapshot<'_>,
    closed: ClosedShardCount,
    mut close_of: impl FnMut(ShardId) -> Result<ShardClose, ViewRead<F>>,
) -> Result<EpochGather, ViewRead<F>> {
    let market = epoch_market(
        epoch.to_raw(),
        &snapshot.bonds,
        snapshot.shards.len(),
        &snapshot.pairs,
    )
    .expect("the settling pass assigned each bond and shard index");
    let height = schedule
        .close_height(epoch.to_raw())
        .expect("the later slash deadline fits");
    let mut prices = BTreeMap::new();
    let mut terms = Vec::with_capacity(snapshot.shards.len());
    for (&shard, &holders) in snapshot.shards.iter().zip(&market.r_market_by_shard) {
        let r_market = RMarket::from_raw(holders);
        prices.insert(shard, r_market);
        terms.push(if holders == 0 {
            None
        } else {
            Some(PersonaShard {
                shard,
                r_market,
                close: close_of(shard)?,
            })
        });
    }
    let mut members = Vec::new();
    let mut sigma = 0u64;
    for ((&persona, &member), indices) in snapshot
        .personas
        .iter()
        .zip(&market.member)
        .zip(&market.served_by_bond)
    {
        if !member {
            continue;
        }
        let served = indices.len() as u64;
        let count = ServedCount::new(served).map_err(|_| {
            ViewRead::Corrupt(Corrupt::SettlementIntegrity {
                epoch,
                check: SettlementCheck::ServedPastHoldings { persona, served },
            })
        })?;
        let shards: Vec<_> = indices
            .iter()
            .map(|&index| terms[index].expect("a member counted in this shard's market"))
            .collect();
        let work = persona_served_work(&PersonaServedInputs {
            close_block_height: BlockHeight::from_raw(height),
            settlement_epoch_blocks: schedule.blocks(),
            age_weight_milli: shekyl_archival_retention::archival_params().reward_age_weight_milli,
            shards: &shards,
        });
        sigma = sigma.saturating_add(work.work_milli);
        members.push((persona, count));
    }
    members.sort_unstable_by_key(|(persona, _)| *persona);
    let mut prices = prices.into_iter().peekable();
    let mut r_market: Vec<_> = (0..closed.get())
        .map(ShardId::from_raw)
        .map(|shard| {
            prices
                .next_if(|(id, _)| *id == shard)
                .unwrap_or((shard, RMarket::from_raw(0)))
        })
        .collect();
    r_market.extend(prices);
    Ok(EpochGather {
        epoch,
        r_market,
        sigma_work: SigmaWorkMilli::from_raw(sigma),
        members,
    })
}

#[cfg(test)]
#[path = "close_member_tests.rs"]
mod member_tests;
