//! Pure consensus-state computation for emission reads (ARCHIVAL_CONSENSUS_STATE.md §3–§5).
//!
//! No store. This module is the **single implementation** of the epoch-close
//! consensus semantics: the validator's close (`shekyl-chain-rules`,
//! `archival::close`) gathers the raw rows from its store view, calls
//! [`settle_epoch`], and writes the returned `R_market` / `Σwork`
//! values. The gather performs no consensus arithmetic of its own.

#[cfg(test)]
use crate::constants::SETTLEMENT_EPOCH_BLOCKS;
use crate::reward_arithmetic::{mul_div_floor, WORK_MILLI_SCALE};
#[cfg(test)]
use crate::reward_arithmetic::{scarcity_micro, work_milli_from_micro};
use core::num::NonZeroU64;
pub use shekyl_types::archival::SettlementEpochBlocks;
use shekyl_types::archival::{RMarket, ServedCount, SigmaWorkMilli};
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId, SettlementEpoch, ShardId};
use std::collections::{BTreeMap, BTreeSet};

mod settlement_schedule;
pub use settlement_schedule::SettlementSchedule;

mod persona_served_work;
pub use persona_served_work::{
    EpochClock, EpochTerms, EpochViewError, PersonaEpochView, PersonaShard, WorkMilli,
};

// The process-latched entry points — [`SettlementSchedule::effective`]'s
// geometry, for the wallet, the submit verifier and the other callers that
// hold no rule set. Each is the method of
// the same name on the type; the validator reads the type off `RuleSet`.

/// [`SettlementSchedule::epoch_at_height`] under the process-latched
/// schedule ([`crate::effective_settlement_epoch_blocks`]).
#[must_use]
pub fn settlement_epoch_at_height(block_height: u64) -> u64 {
    SettlementSchedule::effective().epoch_at_height(block_height)
}

/// [`SettlementSchedule::connecting_epoch`] under the process-latched
/// schedule: the epoch of the next block on a chain of `count` blocks.
#[must_use]
pub fn connecting_epoch(count: ChainCount) -> SettlementEpoch {
    SettlementSchedule::effective().connecting_epoch(count)
}

/// [`SettlementSchedule::last_settled_epoch_as_of_parent`] under the
/// process-latched schedule.
#[must_use]
pub fn last_settled_epoch_as_of_parent(parent_height: u64) -> u64 {
    SettlementSchedule::effective().last_settled_epoch_as_of_parent(parent_height)
}

/// [`SettlementSchedule::close_due_at_height`] under the process-latched
/// schedule.
#[must_use]
pub fn epoch_close_due_at_height(block_height: u64) -> Option<u64> {
    SettlementSchedule::effective().close_due_at_height(block_height)
}

/// [`SettlementSchedule::close_height`] under the process-latched schedule.
#[must_use]
pub fn epoch_close_height(epoch: u64) -> Option<u64> {
    SettlementSchedule::effective().close_height(epoch)
}

/// [`SettlementSchedule::open_height`] under the process-latched schedule.
#[must_use]
pub fn settlement_epoch_open_height(epoch: u64) -> u64 {
    SettlementSchedule::effective().open_height(epoch)
}

/// [`SettlementSchedule::last_block`] under the process-latched schedule.
#[must_use]
pub fn settlement_epoch_last_block(epoch: u64) -> u64 {
    SettlementSchedule::effective().last_block(epoch)
}

/// [`SettlementSchedule::prune_below_epoch_at_height`] under the
/// process-latched schedule.
#[must_use]
pub fn prune_below_epoch_at_height(block_height: u64, max_claim_age_w: u64) -> Option<u64> {
    SettlementSchedule::effective().prune_below_epoch_at_height(block_height, max_claim_age_w)
}

// `BadInterval` moved to `shekyl-types` (`DRS_E1_SARCH.md` `SAR-Q2`,
// 2026-09-23): the daemon store persists it and this crate folds over it; the
// two-entry-kinds warning lives on the type there. Re-exported at this path.
pub use shekyl_types::archival::BadInterval;

/// Spec-correct `good_through` (interval semantics at E-close).
#[must_use]
pub fn good_through(
    join_settlement_epoch: u64,
    settlement_epoch: u64,
    bad_intervals: &[BadInterval],
) -> bool {
    if settlement_epoch < join_settlement_epoch.saturating_add(1) {
        return false;
    }
    for iv in bad_intervals {
        if settlement_epoch < iv.start_epoch {
            continue;
        }
        if iv.end_exclusive == u64::MAX || settlement_epoch < iv.end_exclusive {
            return false;
        }
    }
    true
}

/// One archiver's serve-credit row for `R_market` materialization KATs.
#[derive(Debug, Clone)]
pub struct ServeCreditRow {
    pub p_id: [u8; 32],
    pub shard_id: u64,
    pub serve_credit: bool,
    pub join_settlement_epoch: u64,
    pub bad_intervals: Vec<BadInterval>,
}

/// `R_market(shard, E)` — serve-credit-weighted count (Gap 2 pin).
#[must_use]
pub fn r_market_count(rows: &[ServeCreditRow], shard_id: u64, settlement_epoch: u64) -> u64 {
    let mut n = 0u64;
    for row in rows {
        if row.shard_id != shard_id || !row.serve_credit {
            continue;
        }
        if !good_through(
            row.join_settlement_epoch,
            settlement_epoch,
            &row.bad_intervals,
        ) {
            continue;
        }
        n = n.saturating_add(1);
    }
    n
}

/// `Σwork(E)` milli — sum of the credited per-`P` term over market archivers.
///
/// # Panics
///
/// Panics when `per_p_work_milli` and `market_mask` lengths differ — the two
/// slices are parallel per-`P` views and a mismatch is a caller programming
/// error, not a recoverable input state. Both slices must describe the same bond list.
#[must_use]
pub fn sigma_work_milli(per_p_work_milli: &[u64], market_mask: &[bool]) -> u64 {
    assert_eq!(
        per_p_work_milli.len(),
        market_mask.len(),
        "per-P work and market mask must be parallel slices"
    );
    per_p_work_milli
        .iter()
        .zip(market_mask.iter())
        .map(|(&work, &in_market)| credited_work_milli(work, in_market))
        .fold(0u64, u64::saturating_add)
}

/// One `P`'s **credited** work term — the single definition of the per-`P`
/// contribution to `Σwork(E)`.
///
/// **D3/R2: linear in work, gated only by market membership.** The banded-PL
/// plateau was deleted from the reward path (dodgeable at no bond cost,
/// unenforceable above the bond under the privacy architecture, and measurably
/// harmful where it bound — A4 put the capped regime at ROI 1.19 vs 0.67
/// uncapped). Members credit their work unchanged; non-members credit nothing.
/// A zero-work member contributes nothing by arithmetic.
///
/// Sourced here so the persisted denominator ([`sigma_work_milli`]), the
/// emission numerator (once an FFI, deleted by `DEL-008`), and the
/// verify body (`emission_verify`) cannot drift on the membership gate — the
/// M-2 sourcing-divergence the WS-1 design makes unrepresentable rather than
/// tested-against.
#[must_use]
pub fn credited_work_milli(work_milli: u64, is_member: bool) -> u64 {
    if is_member {
        work_milli
    } else {
        0
    }
}

/// Shard age as a **relative depth fraction** in milli at `close_block_height`
/// (ARCHIVAL_REWARD_ARITHMETIC.md §"Shard age", normalization pinned 2026-06-11).
///
/// `age = floor((close − shard_close) / SEB) / floor(close / SEB)` —
/// settlement epochs since the shard closed over chain depth in settlement
/// epochs — scaled by [`WORK_MILLI_SCALE`] and floored, so the result is
/// bounded to `[0, WORK_MILLI_SCALE]` and `g(age)` spans exactly
/// `[1, 1 + age_weight]` for the life of the chain (the scale-free shape the
/// Layer-2 band run sealed; raw epoch counts would grow `g` without bound,
/// concentrating `Σwork` onto oldest-band holders over mission timeframes).
///
/// `shard_close_height` is the height at which the shard **closed** — on
/// `SHT-Q2`'s partition, the block whose archival fold first reached the
/// shard's end, `shekyl_chain_rules::shard_close` (no height closes
/// a shard; bytes do). A shard that is still open has no close height and
/// no age: callers reach this through [`ShardClose::age_milli`], whose
/// `Open` arm is zero without calling here.
///
/// Zero when the shard closed at or after the close height, before the
/// first settlement epoch completes (`chain_epochs = 0` — everything is hot
/// at genesis), or when `settlement_epoch_blocks` is zero.
///
/// Both heights are block **indices** (`HEIGHT_SEMANTICS.md` §3.1 C2/C3);
/// the span between them is the one subtraction here, and the type makes a
/// count-for-index swap a compile error rather than the one-apart defect
/// `ARW-Q16` records three of.
#[must_use]
pub fn shard_age_milli(
    close_block_height: BlockHeight,
    shard_close_height: BlockHeight,
    settlement_epoch_blocks: u64,
) -> u64 {
    if settlement_epoch_blocks == 0 {
        return 0;
    }
    // `None` when the shard closed after the close height; a shard that
    // closed *at* it spans zero blocks and falls out below as zero epochs.
    let Some(age_blocks) = close_block_height.checked_sub(shard_close_height) else {
        return 0;
    };
    let age_epochs = age_blocks.to_raw() / settlement_epoch_blocks;
    let chain_epochs = close_block_height.to_raw() / settlement_epoch_blocks;
    if chain_epochs == 0 {
        return 0;
    }
    // `age_epochs <= chain_epochs` (shard_close_height >= 0, floor is
    // monotone), so the quotient is bounded by WORK_MILLI_SCALE and the
    // fallback is unreachable for in-range inputs.
    mul_div_floor(age_epochs, WORK_MILLI_SCALE, chain_epochs).unwrap_or(WORK_MILLI_SCALE)
}

/// Whether a shard has closed, and where — the one operand `g(age)` reads
/// (`ARCHIVAL_SHARD_COUNT_CUTOVER.md` §F, the `g(age)` row; `SHT-8` item 2).
///
/// On `SHT-Q2`'s partition a shard is a run of `W` archival bytes: it is
/// **open** while the chain's fold has not reached its end, and **closed at**
/// the height of the block whose fold did (`shekyl_chain_rules::shard_close`,
/// a binary search over `cumulative_archival_len`). Nothing closes a shard by
/// height — the `SHT-Q1` falsifier this type makes unrepresentable: there is no
/// field a height-driven closure could be written into.
///
/// An open shard **counts and has no age**: it is credited (its `r_market`
/// is real; it is served) but `g(age) = 1`. That is the former "no frozen
/// segment" branch, re-keyed: a shard with no close is not a shard with a
/// missing row, it is a shard whose bytes are still arriving.
///
/// `Open` is a variant, not a sentinel height, for the reason the admission
/// gather's docs once gave for carrying a presence bit: `0` is a legitimate
/// close height (the genesis band), so presence cannot be recovered from the
/// height, and defaulting an open shard to `0` would score the **maximum**
/// age where the reward path scores zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardClose {
    /// The fold has not reached the shard's end: it counts, it has no age.
    Open,
    /// The shard closed at this height — the block whose archival fold first
    /// reached `shard_start(k + 1)`. Typed: the one block-axis quantity
    /// `g(age)` reads crosses from `shekyl-chain-rules` into this crate
    /// without a `to_raw()`, so the call is defended, not only the name.
    ClosedAt(BlockHeight),
}

/// A shard close as the `(has_segment, freeze_height)` pair the daemon
/// RPC's claim-source `shard` rows carry.
///
/// **CEN-L10** (`CONSENSUS_STORE_RECONCILIATION.md` §5.4.1;
/// `ARCHIVAL_SHARD_COUNT_CUTOVER.md` §F). The field names are the wire's:
/// `freeze_height` carries the archival fold's close height. Rust reads
/// the pair only through [`ShardClose::from_wire`] and writes it only
/// through [`ShardClose::to_wire`]. `has_segment` false is
/// [`ShardClose::Open`] whatever `freeze_height` says — the presence bit
/// decides. Callers: the daemon RPC's claim-source rows, the engine's RPC
/// decoder, and the KAT parser.
///
/// The height column is a bare `u64` because this *is* the wire: the
/// decode to [`BlockHeight`] happens once, in [`ShardClose::from_wire`]
/// (`HEIGHT_SEMANTICS.md` §3.1 C1/C8), and nothing inland reads the column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardCloseWire {
    pub has_segment: bool,
    pub freeze_height: u64,
}

impl ShardCloseWire {
    /// An open shard on the wire. The height column is present because the
    /// ABI has one; [`ShardClose::from_wire`] ignores it, and
    /// [`ShardClose::to_wire`] writes this value so an open shard has one
    /// encoding.
    pub const OPEN: Self = Self {
        has_segment: false,
        freeze_height: 0,
    };

    /// A shard the wire reports closed at `closed_at`: the encode edge.
    #[must_use]
    pub const fn closed(closed_at: BlockHeight) -> Self {
        Self {
            has_segment: true,
            freeze_height: closed_at.to_raw(),
        }
    }
}

impl ShardClose {
    /// The age term [`crate::scarcity_micro`] and the admission gather
    /// feed `g(age)`: zero for an open shard, [`shard_age_milli`] from the
    /// close height otherwise. `judged_at` is the height the age is read
    /// at — the epoch's close block, or the parent at admission.
    #[must_use]
    pub fn age_milli(self, judged_at: BlockHeight, settlement_epoch_blocks: u64) -> u64 {
        match self {
            Self::Open => 0,
            Self::ClosedAt(closed_at) => {
                shard_age_milli(judged_at, closed_at, settlement_epoch_blocks)
            }
        }
    }

    /// Fold a [`ShardCloseWire`] into the operand: the decode edge. The
    /// presence bit decides: a false `has_segment` is [`Self::Open`] and
    /// the height is unread.
    #[must_use]
    pub const fn from_wire(wire: ShardCloseWire) -> Self {
        if wire.has_segment {
            Self::ClosedAt(BlockHeight::from_raw(wire.freeze_height))
        } else {
            Self::Open
        }
    }

    /// The wire pair for this operand. [`Self::Open`] encodes as
    /// [`ShardCloseWire::OPEN`]: the height column is filled, not a close.
    #[must_use]
    pub const fn to_wire(self) -> ShardCloseWire {
        match self {
            Self::ClosedAt(height) => ShardCloseWire::closed(height),
            Self::Open => ShardCloseWire::OPEN,
        }
    }
}

/// Rows frozen by the settling pass for the credited, eligible personas.
#[derive(Debug, PartialEq, Eq)]
pub struct SettledEpoch {
    pub prices: BTreeMap<ShardId, RMarket>,
    pub members: BTreeMap<PCanonicalId, ServedCount>,
    pub sigma_work: SigmaWorkMilli,
}

/// Source row failure, a persona with more served rows than a holding
/// permits, or an epoch whose members' work does not sum to a `u64`.
#[derive(Debug, PartialEq, Eq)]
pub enum SettleError<E> {
    Close(E),
    ServedPastHoldings {
        persona: PCanonicalId,
        served: u64,
    },
    /// `Σwork(E)` does not fit a `u64`: refused, never clamped.
    SigmaWorkOverflow,
}

/// Classify the shard markets, resolve each priced shard's close once and
/// accumulate each member's work after flooring its whole served set.
/// The caller supplies placements as of settlement. The chain pass reads
/// the closed prefix at the slash deadline less the reorg cap, and its
/// placement reader refuses any close after that prefix's parent.
pub fn settle_epoch<E>(
    clock: EpochClock,
    served: &BTreeMap<PCanonicalId, BTreeSet<ShardId>>,
    mut close_of: impl FnMut(ShardId) -> Result<ShardClose, E>,
) -> Result<SettledEpoch, SettleError<E>> {
    let mut members = BTreeMap::new();
    let mut holders = BTreeMap::new();
    for (&persona, shards) in served {
        if shards.is_empty() {
            continue;
        }
        let count = shards.len() as u64;
        let count = ServedCount::new(count).map_err(|_| SettleError::ServedPastHoldings {
            persona,
            served: count,
        })?;
        members.insert(persona, count);
        for &shard in shards {
            holders
                .entry(shard)
                .and_modify(|count: &mut NonZeroU64| *count = count.saturating_add(1))
                .or_insert(NonZeroU64::MIN);
        }
    }
    let mut terms = BTreeMap::new();
    for (shard, count) in holders {
        let close = close_of(shard).map_err(SettleError::Close)?;
        terms.insert(shard, PersonaShard::from_count(shard, count, close));
    }
    let sigma = sigma_work(served.values().map(|shards| {
        let member = shards.iter().map(|shard| &terms[shard]);
        clock.work(member).to_raw()
    }))
    .ok_or(SettleError::SigmaWorkOverflow)?;
    Ok(SettledEpoch {
        prices: terms
            .into_iter()
            .map(|(shard, term)| (shard, term.r_market()))
            .collect(),
        members,
        sigma_work: sigma,
    })
}

/// `Σwork(E)`: the members' floored work, summed, or `None` when the sum
/// does not fit a `u64`. A member's own sum is bounded (CVP-D1,
/// [`WorkMilli`]), but no consensus constant bounds the number of members
/// (personas are free, G-1), so the total is checked and never clamped: a
/// clamped `Σwork(E)` is a smaller denominator, and every claim read
/// against it would be paid more than its work's share of the budget.
fn sigma_work(mut works: impl Iterator<Item = u64>) -> Option<SigmaWorkMilli> {
    works
        .try_fold(0, u64::checked_add)
        .map(SigmaWorkMilli::from_raw)
}

/// Foundation excluded from market_R / Σwork (E-2 footnote).
pub const FOUNDATION_EXCLUDED_FROM_MARKET: bool = true;

#[cfg(test)]
mod tests {
    use super::*;

    /// A block index from a literal, for the tables below.
    const fn bh(index: u64) -> BlockHeight {
        BlockHeight::from_raw(index)
    }

    fn row(shard: u64, serve: bool, bad: Vec<BadInterval>) -> ServeCreditRow {
        ServeCreditRow {
            p_id: [0u8; 32],
            shard_id: shard,
            serve_credit: serve,
            join_settlement_epoch: 0,
            bad_intervals: bad,
        }
    }

    #[test]
    fn bonded_without_serve_credit_not_in_r_market() {
        let shard = 7u64;
        let e = 5u64;
        assert_eq!(r_market_count(&[row(shard, false, vec![])], shard, e), 0);
        assert_eq!(r_market_count(&[row(shard, true, vec![])], shard, e), 1);
    }

    #[test]
    fn partial_slash_bad_interval_excludes_from_r_market() {
        let shard = 3u64;
        let e = 10u64;
        let bad = vec![BadInterval {
            start_epoch: 8,
            end_exclusive: u64::MAX,
        }];
        assert!(!good_through(0, e, &bad));
        assert_eq!(r_market_count(&[row(shard, true, bad)], shard, e), 0);
    }

    #[test]
    fn good_through_before_slash_interval() {
        let bad = vec![BadInterval {
            start_epoch: 11,
            end_exclusive: u64::MAX,
        }];
        assert!(good_through(0, 10, &bad));
        assert!(!good_through(0, 11, &bad));
    }

    fn clock() -> EpochClock {
        EpochClock::new(
            SettlementEpoch::from_raw(5),
            SettlementSchedule::GENESIS,
            crate::ValidArchivalParams::SHIPPED,
        )
        .unwrap()
    }

    fn persona(id: usize) -> PCanonicalId {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&(id as u64).to_le_bytes());
        PCanonicalId::from_bytes(bytes)
    }

    /// `SHT-Q1`'s falsifier for `g(age)`, run (`ARCHIVAL_SHARD_T_DERIVATION.md`
    /// §2's falsifier table, the `g(age)` row): the age operand is a shard's close, and a
    /// shard's close is either a height the fold placed or nothing. An open
    /// shard scores zero age at every height — no height drives it closed —
    /// and a closed shard's age reads off its close height exactly as
    /// [`shard_age_milli`] always did. The wire pair marshals the same way:
    /// the presence bit decides, the height is read only when it is a close.
    #[test]
    fn shard_close_age_is_zero_while_open_and_the_fold_height_once_closed() {
        let seb = 10_000;
        for at in [0, 9_999, 60_000, u64::MAX] {
            assert_eq!(ShardClose::Open.age_milli(bh(at), seb), 0, "open at {at}");
        }
        assert_eq!(
            ShardClose::ClosedAt(bh(20_000)).age_milli(bh(60_000), seb),
            shard_age_milli(bh(60_000), bh(20_000), seb)
        );
        assert_eq!(
            ShardClose::ClosedAt(bh(20_000)).age_milli(bh(60_000), seb),
            666
        );
        // Closed at the height judged, or after it: no age yet.
        assert_eq!(
            ShardClose::ClosedAt(bh(60_000)).age_milli(bh(60_000), seb),
            0
        );
        assert_eq!(
            ShardClose::ClosedAt(bh(70_000)).age_milli(bh(60_000), seb),
            0
        );
        // The genesis band closes at 0 and is the oldest — distinguishable
        // from an open shard only because `Open` is a variant, not a height.
        assert_eq!(
            ShardClose::ClosedAt(bh(0)).age_milli(bh(60_000), seb),
            WORK_MILLI_SCALE
        );
        // The presence bit decides. A height beside `has_segment = false`
        // is unread, and encoding an open shard fills that column with
        // [`ShardCloseWire::OPEN`] rather than preserving the stale height.
        // `ClosedAt(0)` stays distinguishable: genesis-band oldest, not open.
        assert_eq!(
            ShardClose::from_wire(ShardCloseWire {
                has_segment: false,
                freeze_height: 0,
            }),
            ShardClose::Open
        );
        assert_eq!(
            ShardClose::from_wire(ShardCloseWire {
                has_segment: false,
                freeze_height: 20_000,
            }),
            ShardClose::Open
        );
        assert_eq!(ShardClose::Open.to_wire(), ShardCloseWire::OPEN);
        assert_eq!(
            ShardClose::from_wire(ShardCloseWire {
                has_segment: false,
                freeze_height: 20_000,
            })
            .to_wire(),
            ShardCloseWire::OPEN
        );
        let closed = ShardCloseWire::closed(bh(20_000));
        assert_eq!(closed.freeze_height, 20_000);
        assert_eq!(
            ShardClose::from_wire(closed),
            ShardClose::ClosedAt(bh(20_000))
        );
        assert_eq!(ShardClose::ClosedAt(bh(20_000)).to_wire(), closed);
        assert_eq!(
            ShardClose::ClosedAt(bh(0)).to_wire(),
            ShardCloseWire::closed(bh(0))
        );
        assert_ne!(ShardClose::ClosedAt(bh(0)).to_wire(), ShardCloseWire::OPEN);
    }

    fn victim_work_over_crowded_shards(n_shards: usize, crowd: usize) -> u64 {
        let all: BTreeSet<_> = (0..n_shards as u64).map(ShardId::from_raw).collect();
        let members = (0..=crowd)
            .map(|bond| (persona(bond), all.clone()))
            .collect();
        let outcome = settle_epoch(clock(), &members, |_| Ok::<_, ()>(ShardClose::Open)).unwrap();
        let terms: Vec<_> = all
            .iter()
            .map(|&s| PersonaShard::new(s, outcome.prices[&s], ShardClose::Open).unwrap())
            .collect();
        let work = clock().work(&terms).to_raw();
        assert_eq!(outcome.sigma_work.to_raw(), (crowd as u64 + 1) * work);
        work
    }

    #[test]
    fn credited_work_is_linear_no_plateau_compression() {
        const SHARDS: usize = 40;
        assert_eq!(
            victim_work_over_crowded_shards(SHARDS, 0),
            SHARDS as u64 * WORK_MILLI_SCALE
        );
    }

    #[test]
    fn bulk_holder_past_cliff_earns_proportional_not_zero() {
        // crowd = 1000 ⇒ r_market = 1001 > g_milli = 1000 ⇒ the pre-fix per-shard
        // floor was 0 (`floor(1000/1001)`). This is the real fresh-shard cliff.
        const CROWD: usize = 1000;
        let work_10 = victim_work_over_crowded_shards(10, CROWD);
        let work_20 = victim_work_over_crowded_shards(20, CROWD);

        assert!(
            work_10 > 0,
            "a bulk holder of 10 common shards (r_market=1001) must earn > 0, got {work_10} milli"
        );
        assert!(
            work_20 > 0,
            "a bulk holder of 20 common shards must earn > 0, got {work_20} milli"
        );
        // Proportional to shard count: 2x the shards ⇒ ~2x the work (integer
        // floor slack of a few milli is fine — the property is proportionality,
        // not exact doubling).
        assert!(
            work_20 > work_10,
            "work must grow with shard count: 20-shard {work_20} !> 10-shard {work_10}"
        );
        assert!(
            work_20.abs_diff(2 * work_10) <= 2,
            "work should be ~proportional to shard count: 2 x (10-shard {work_10}) vs 20-shard {work_20}"
        );
    }

    /// §11.5 rounding-direction demonstration (ERC-4626 post-mortem discipline):
    /// every rounding in the micro path floors **against the claimant**, so the
    /// residual error always favours the protocol — never the reverse.
    ///
    /// Worked at the fresh-shard cliff (`r_market = 1001`, `g_milli = 1000`):
    /// 1. Per-shard [`scarcity_micro`] floors `10⁶·1000/1001 = 999.0009…` down to
    ///    `999` micro — the claimant loses the `.0009`, not gains a rounded-up
    ///    `1000`.
    /// 2. The single aggregate [`work_milli_from_micro`] floors the 10-shard sum
    ///    `9990` micro `= 9.99` milli down to `9` — the claimant's honest
    ///    `9.99` milli entitlement is truncated to `9`; the dropped `0.99`
    ///    milli stays with the protocol.
    ///
    /// Both directions asserted explicitly (equal to the floor, strictly less
    /// than the round-up) so a future change to `mul_div_floor` or the divide
    /// that silently rounded up would fail here.
    #[test]
    fn micro_path_rounds_against_the_claimant() {
        // Step 1: per-shard scarcity floors down.
        assert_eq!(
            scarcity_micro(1001, 0, 0),
            999,
            "scarcity_micro floors 10^6/1001 = 999.0009… down to 999"
        );
        assert!(
            scarcity_micro(1001, 0, 0) < 1000,
            "must not round up to 1000"
        );

        // Step 2: the single aggregate floor drops the sub-milli remainder.
        let ten_shard_micro = 10 * scarcity_micro(1001, 0, 0); // 9990 micro = 9.99 milli
        assert_eq!(ten_shard_micro, 9_990);
        assert_eq!(
            work_milli_from_micro(ten_shard_micro),
            9,
            "9.99 milli floors down to 9 — the .99 favours the protocol"
        );
        assert!(
            work_milli_from_micro(ten_shard_micro) < 10,
            "must not round up to 10"
        );
    }

    #[test]
    fn the_epochs_work_total_is_refused_past_u64_never_clamped() {
        // CVP-D1: no constant bounds the members, so the total is checked.
        assert_eq!(
            sigma_work([u64::MAX - 1, 1].into_iter()),
            Some(SigmaWorkMilli::from_raw(u64::MAX))
        );
        assert_eq!(sigma_work([u64::MAX, 1].into_iter()), None);
        assert_eq!(sigma_work([u64::MAX / 2 + 1; 2].into_iter()), None);
        assert_eq!(
            sigma_work(core::iter::empty()),
            Some(SigmaWorkMilli::from_raw(0))
        );
    }

    #[test]
    fn settlement_propagates_the_read_fault_for_a_credited_shard() {
        let shard = ShardId::from_raw(7);
        let served = [(persona(0), [shard].into())].into();
        assert_eq!(
            settle_epoch(clock(), &served, Err),
            Err(SettleError::Close(shard))
        );
    }

    #[test]
    fn last_settled_epoch_is_parent_epoch_minus_one() {
        let seb = SETTLEMENT_EPOCH_BLOCKS;
        assert_eq!(last_settled_epoch_as_of_parent(0), 0);
        assert_eq!(last_settled_epoch_as_of_parent(seb - 1), 0);
        // First height of epoch 1: epoch 0 has closed at this height's parent? No —
        // parent_height = SEB is already in epoch 1, so last settled is 0.
        assert_eq!(last_settled_epoch_as_of_parent(seb), 0);
        assert_eq!(last_settled_epoch_as_of_parent(seb + 1), 0);
        assert_eq!(last_settled_epoch_as_of_parent(2 * seb), 1);
        assert_eq!(last_settled_epoch_as_of_parent(2 * seb - 1), 0);
        assert_eq!(last_settled_epoch_as_of_parent(7 * seb + 3), 6);
    }

    #[test]
    fn shard_age_milli_is_relative_depth_fraction() {
        // Genesis-band shard: frozen in the first epoch, age = chain depth → 1000.
        assert_eq!(shard_age_milli(bh(60_000), bh(0), 10_000), 1_000);
        // Frozen this epoch → 0 (epoch floor).
        assert_eq!(shard_age_milli(bh(60_000), bh(55_000), 10_000), 0);
        assert_eq!(shard_age_milli(bh(60_000), bh(60_000), 10_000), 0);
        // Closed after the height judged: no age, not a wrap.
        assert_eq!(shard_age_milli(bh(60_000), bh(70_000), 10_000), 0);
        // Interior depth: age_epochs 4 over chain_epochs 11 → floor(4000/11) = 363.
        assert_eq!(shard_age_milli(bh(110_000), bh(70_000), 10_000), 363);
        assert_eq!(shard_age_milli(bh(110_000), bh(5_000), 10_000), 909);
        // Before the first settlement epoch completes, everything is hot.
        assert_eq!(shard_age_milli(bh(9_999), bh(0), 10_000), 0);
        // Degenerate SEB.
        assert_eq!(shard_age_milli(bh(60_000), bh(0), 0), 0);
        // Bounded at pathological heights — never exceeds WORK_MILLI_SCALE.
        assert_eq!(shard_age_milli(bh(u64::MAX), bh(0), 1), 1_000);
    }

    #[test]
    fn epoch_close_due_only_at_nonzero_boundaries() {
        assert_eq!(epoch_close_due_at_height(0), None);
        assert_eq!(epoch_close_due_at_height(1), None);
        assert_eq!(epoch_close_due_at_height(SETTLEMENT_EPOCH_BLOCKS - 1), None);
        assert_eq!(epoch_close_due_at_height(SETTLEMENT_EPOCH_BLOCKS), Some(0));
        assert_eq!(epoch_close_due_at_height(SETTLEMENT_EPOCH_BLOCKS + 1), None);
        assert_eq!(
            epoch_close_due_at_height(7 * SETTLEMENT_EPOCH_BLOCKS),
            Some(6)
        );
    }

    #[test]
    fn epoch_close_height_is_the_inverse_of_epoch_close_due() {
        // The genesis-frozen close-boundary mapping, single-sourced here so callers don't
        // re-derive `(E+1)·SEB` and drift. Epoch E closes at (E+1)·SEB, and the inverse
        // round-trips.
        for epoch in 0..6u64 {
            let close = epoch_close_height(epoch).expect("no overflow for small epochs");
            assert_eq!(close, (epoch + 1) * SETTLEMENT_EPOCH_BLOCKS);
            assert_eq!(
                epoch_close_due_at_height(close),
                Some(epoch),
                "epoch_close_due_at_height ∘ epoch_close_height is identity at the boundary"
            );
        }
        // Fails closed on overflow rather than wrapping.
        assert_eq!(epoch_close_height(u64::MAX), None);
    }

    #[test]
    fn prune_horizon_opens_after_claim_window() {
        let w = 26;
        assert_eq!(prune_below_epoch_at_height(0, w), None);
        assert_eq!(
            prune_below_epoch_at_height(26 * SETTLEMENT_EPOCH_BLOCKS, w),
            None
        );
        assert_eq!(
            prune_below_epoch_at_height(27 * SETTLEMENT_EPOCH_BLOCKS, w),
            Some(1)
        );
    }

    #[test]
    fn settlement_epoch_at_height_floors() {
        assert_eq!(settlement_epoch_at_height(0), 0);
        assert_eq!(settlement_epoch_at_height(SETTLEMENT_EPOCH_BLOCKS - 1), 0);
        assert_eq!(settlement_epoch_at_height(SETTLEMENT_EPOCH_BLOCKS), 1);
    }

    /// The connecting epoch of a chain is the epoch of its next block. On a
    /// chain whose tip is the last block of an epoch it is the next epoch,
    /// where a release first connects; inside an epoch it is the tip's own.
    /// The counts are built as production builds them, from the daemon's
    /// tip (`ChainCount::with_tip`). Red edit: compute the connecting epoch
    /// from the tip ([`ChainCount::tip`]) instead of
    /// [`ChainCount::next_height`]; the last block asserts apart.
    #[test]
    fn connecting_epoch_is_the_epoch_of_the_next_block() {
        let schedule = SettlementSchedule::GENESIS;
        let count = |tip: u64| ChainCount::with_tip(BlockHeight::from_raw(tip)).expect("a count");
        let mid = schedule.open_height(4) + 10;
        assert_eq!(schedule.connecting_epoch(count(mid)).to_raw(), 4);
        let last = schedule.last_block(4);
        assert_eq!(
            schedule.epoch_at_height(last),
            4,
            "premise: the tip is in 4"
        );
        assert_eq!(schedule.connecting_epoch(count(last)).to_raw(), 5);
        assert_eq!(
            connecting_epoch(count(last)),
            schedule.connecting_epoch(count(last))
        );
        assert_eq!(
            schedule.connecting_epoch(ChainCount::from_raw(0)).to_raw(),
            0
        );
    }

    #[test]
    fn slash_grace_dominates_w2_on_every_schedule() {
        // Where a schedule has a window, the slash grace covers it. An
        // epoch shorter than the divisor has no window: zero is not a
        // count the grace can dominate.
        use crate::constants::{CHALLENGE_RESPONSE_BLOCKS, W2_EPOCH_DIVISOR};
        use shekyl_types::archival::SettlementEpochBlocks;

        let genesis = SettlementSchedule::GENESIS;
        assert_eq!(
            genesis
                .challenge_response_blocks()
                .map(core::num::NonZeroU64::get),
            Some(CHALLENGE_RESPONSE_BLOCKS),
            "the constant is the schedule's method on the genesis pin"
        );
        assert_eq!(
            genesis
                .challenge_response_blocks()
                .map(core::num::NonZeroU64::get),
            Some(500)
        );

        for seb in [SETTLEMENT_EPOCH_BLOCKS, 2_000, 100, 20] {
            let s = SettlementSchedule::new(SettlementEpochBlocks::new(seb).expect("nonzero"));
            let window = s
                .challenge_response_blocks()
                .expect("an epoch at least the divisor covers a window");
            assert_eq!(window.get(), seb / W2_EPOCH_DIVISOR);
            assert!(
                s.slash_grace_blocks() >= window.get(),
                "SEB {seb}: grace {} < W2 {}",
                s.slash_grace_blocks(),
                window.get()
            );
        }
        for seb in [7, 2] {
            let s = SettlementSchedule::new(SettlementEpochBlocks::new(seb).expect("nonzero"));
            assert!(
                s.challenge_response_blocks().is_none(),
                "SEB {seb} is below the divisor and has no window"
            );
        }
        // The levered bench regime, spelled out: the grace is the epoch and
        // W₂ is a twentieth of it — not the production 500.
        let bench = SettlementSchedule::new(SettlementEpochBlocks::new(100).expect("nonzero"));
        assert_eq!(bench.slash_grace_blocks(), 100);
        assert_eq!(
            bench
                .challenge_response_blocks()
                .map(core::num::NonZeroU64::get),
            Some(5)
        );
    }

    /// The block that folds epoch `E` is strictly after the block that
    /// closes it. Equal is not enough: chain-rules' archival transition
    /// scans slashes before it closes, so on one block the slash scan
    /// would read settlement state the close has not written yet.
    ///
    /// The close block ([`SettlementSchedule::last_block`]) and the slash
    /// block ([`SettlementSchedule::slash_deadline_height`]) are separate
    /// derivations, and [`SettlementSchedule::close_height`] is the count
    /// one past the close block. The test fires if any of the three changes
    /// shape. Both blocks are affine in `E` with slope `SEB`, so strictness
    /// at sampled epochs plus an equal difference at every sample holds the
    /// property at every epoch. [`SettlementSchedule::slash_due_at`] is true
    /// on the slash block and false on the block before it.
    #[test]
    fn slash_settle_strictly_follows_close_write_at_every_epoch() {
        let schedule = SettlementSchedule::effective();
        let diff_at = |e: u64| {
            let close_count = epoch_close_height(e).expect("no overflow at test epochs");
            let close_block = schedule.last_block(e);
            let slash_block = schedule.slash_deadline_height(e);
            assert_eq!(
                close_count,
                close_block + 1,
                "epoch {e}: the close count is the height after the close block"
            );
            assert!(
                slash_block > close_block,
                "epoch {e}: slash folds at {slash_block} but close writes at \
                 {close_block} - the slash-then-close order would read unsettled state"
            );
            assert!(schedule.slash_due_at(BlockHeight::from_raw(slash_block), e));
            assert!(!schedule.slash_due_at(BlockHeight::from_raw(slash_block - 1), e));
            slash_block - close_block
        };
        let d0 = diff_at(0);
        for e in [1u64, 2, 25, 10_000] {
            assert_eq!(
                d0,
                diff_at(e),
                "slash/close derivations diverge in slope at epoch {e} - one of \
                 the two separate formulas changed shape"
            );
        }
    }
}
