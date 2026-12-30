//! Pure consensus-state computation for emission reads (ARCHIVAL_CONSENSUS_STATE.md §3–§5).
//!
//! No store. This module is the **single implementation** of the epoch-close
//! consensus semantics: the validator's close (`shekyl-chain-rules`,
//! `archival::close`) gathers the raw rows from its store view, calls
//! [`epoch_close_compute`], and writes the returned `R_market` / `Σwork`
//! values. The gather performs no consensus arithmetic of its own.

#[cfg(test)]
use crate::constants::SETTLEMENT_EPOCH_BLOCKS;
use crate::reward_arithmetic::{
    mul_div_floor, scarcity_micro, work_milli_from_micro, WORK_MILLI_SCALE,
};
pub use shekyl_types::archival::SettlementEpochBlocks;
use shekyl_types::{BlockHeight, ChainCount, SettlementEpoch};

mod settlement_schedule;
pub use settlement_schedule::SettlementSchedule;

mod persona_served_work;
pub use persona_served_work::{
    persona_served_work, PersonaServedInputs, PersonaServedWork, PersonaShard,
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

/// Per-shard work in **micro-units** for one held shard with serve credit —
/// summed per bond and floored to milli once at the aggregate
/// ([`as_of_e_served_work`]). Zero without serve credit or a market co-holder.
#[must_use]
pub fn shard_work_micro(
    r_market: u64,
    age_milli: u64,
    age_weight_milli: u64,
    serve_credit: bool,
) -> u64 {
    if !serve_credit || r_market == 0 {
        return 0;
    }
    scarcity_micro(r_market, age_milli, age_weight_milli)
}

/// `Σwork(E)` milli — sum of the credited per-`P` term over market archivers.
///
/// # Panics
///
/// Panics when `per_p_work_milli` and `market_mask` lengths differ — the two
/// slices are parallel per-`P` views and a mismatch is a caller programming
/// error, not a recoverable input state. [`epoch_close_compute`] builds both
/// from the same bond list, so the contract holds by construction there.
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
/// shard's end, `shekyl_chain_rules::shard_close_height` (no height closes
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
/// the height of the block whose fold did (`shekyl_chain_rules::shard_close_height`,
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
    /// The age term [`shard_contribution_micro`] and the admission gather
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

/// One market candidate's bond fields at epoch close (gather output).
///
/// The gather contract: the caller supplies one entry per **distinct** `P_id`
/// holding at least one serve-credit row for the settlement epoch. Bonded `P`s
/// without credit rows contribute zero to `R_market` and `Σwork` by
/// construction and may be omitted.
///
/// Deliberately **not** carrying the bond's current holdings descriptor
/// (WS-1, `REWARD_EMISSION_E3_GATING_ROUND.md` §5): a serve-credit row is
/// admitted only after the acceptance gate proves `P` held the shard at the
/// challenge fire height, so the credit ledger *is* the as-of-`E`
/// held-and-served witness. Re-filtering credits against tip holdings here
/// was the M2-1 drop-after-serve under-count; the descriptor is out of the
/// work channel's scope entirely so no future edit can reintroduce it.
#[derive(Debug, Clone)]
pub struct EpochCloseBond<'a> {
    pub join_settlement_epoch: u64,
    pub bad_intervals: &'a [BadInterval],
}

/// One shard in the epoch-close snapshot: its id and its [`ShardClose`].
///
/// An open shard (`ShardClose::Open`) is in the snapshot because a credit
/// named it; it counts toward `R_market` and scores age zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochCloseShard {
    pub shard_id: u64,
    pub close: ShardClose,
}

/// One credited (bond, shard) pair at epoch close, as indices into the
/// gather arrays.
///
/// Pairs are **distinct** by construction of the gather fold (`PC-D6`): the
/// ledger holds one row per challenge (keyed `(P_id, shard_id, E, block)`,
/// `PC-D4`), and the C++ gather folds rows sharing a 48-byte pair-epoch
/// prefix into one entry before these indices are built. Duplicates would
/// double-count `R_market` and work — removing the fold turns exactly its
/// own test red.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditPair {
    pub bond_idx: usize,
    pub shard_idx: usize,
}

/// Gathered inputs for [`epoch_close_compute`].
#[derive(Debug, Clone)]
pub struct EpochCloseInputs<'a> {
    pub settlement_epoch: u64,
    pub close_block_height: u64,
    pub settlement_epoch_blocks: u64,
    pub age_weight_milli: u64,
    pub bonds: &'a [EpochCloseBond<'a>],
    pub shards: &'a [EpochCloseShard],
    pub credit_pairs: &'a [CreditPair],
}

impl<'a> EpochCloseInputs<'a> {
    /// The close under `schedule`: the epoch length from the schedule the
    /// caller holds, the age weight from `params` — the
    /// **single** source every view draws from, so the validator's close,
    /// the close FFI shim and the verify views cannot drift on a param (the
    /// `SETTLEMENT_EPOCH_BLOCKS → effective_settlement_epoch_blocks()`
    /// swap once had to edit the FFI's struct literal and this constructor
    /// in lockstep; now the params exist once). The validator passes the
    /// rule set's schedule; [`Self::close_view`] is the same view under the
    /// process-latched one.
    #[must_use]
    pub fn under_schedule(
        schedule: SettlementSchedule,
        settlement_epoch: u64,
        close_block_height: u64,
        bonds: &'a [EpochCloseBond<'a>],
        shards: &'a [EpochCloseShard],
        credit_pairs: &'a [CreditPair],
        params: &crate::ArchivalParams,
    ) -> Self {
        Self {
            settlement_epoch,
            close_block_height,
            settlement_epoch_blocks: schedule.blocks().get(),
            age_weight_milli: params.reward_age_weight_milli,
            bonds,
            shards,
            credit_pairs,
        }
    }

    /// The close-path construction for callers without a rule set (the
    /// close FFI shim): [`Self::under_schedule`] over
    /// [`SettlementSchedule::effective`] and the shipped
    /// [`crate::archival_params`].
    #[must_use]
    pub fn close_view(
        settlement_epoch: u64,
        close_block_height: u64,
        bonds: &'a [EpochCloseBond<'a>],
        shards: &'a [EpochCloseShard],
        credit_pairs: &'a [CreditPair],
    ) -> Self {
        Self::under_schedule(
            SettlementSchedule::effective(),
            settlement_epoch,
            close_block_height,
            bonds,
            shards,
            credit_pairs,
            crate::archival_params(),
        )
    }

    /// The verify-view construction (`EMISSION_CLAIM_BUILDER.md` §7.3):
    /// [`Self::close_view`]'s pinned params — deliberately never a wire
    /// copy, which would be a second source that can drift. Single-sourced
    /// here so the verify FFI shims and the wallet's §2 step-7 self-check
    /// construct byte-identical views and cannot drift. (Identical to the
    /// close view since the M1 gate's retirement removed the close-only
    /// operands; the alias is kept as the verify-side name.)
    #[must_use]
    pub fn verify_view(
        settlement_epoch: u64,
        close_block_height: u64,
        bonds: &'a [EpochCloseBond<'a>],
        shards: &'a [EpochCloseShard],
        credit_pairs: &'a [CreditPair],
    ) -> Self {
        Self::close_view(
            settlement_epoch,
            close_block_height,
            bonds,
            shards,
            credit_pairs,
        )
    }
}

/// Epoch-close outputs: `R_market` per input shard (parallel to
/// `EpochCloseInputs::shards`), the finalized `Σwork(E)` milli value, and
/// each input bond's market membership (parallel to
/// `EpochCloseInputs::bonds`): the one [`good_through`] verdict that
/// counted the bond into `R_market`, which the slash pass stores as
/// `archival_market_member` (`CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCloseResult {
    pub r_market_by_shard: Vec<u64>,
    pub sigma_work_milli: u64,
    pub member: Vec<bool>,
}

/// A credit pair referenced a bond or shard index outside the gather arrays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditIndexOutOfRange {
    pub pair_index: usize,
}

impl core::fmt::Display for CreditIndexOutOfRange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "credit pair {} references a bond/shard index outside the gather arrays",
            self.pair_index
        )
    }
}

impl std::error::Error for CreditIndexOutOfRange {}

/// Per-bond served-work derivation over the frozen serve-credit ledger — the
/// **single sourcing function** for every consensus quantity built from
/// "which shards did `P` hold-and-serve in `E`" (WS-1,
/// `REWARD_EMISSION_E3_GATING_ROUND.md` §5).
///
/// Epoch close calls [`as_of_e_served_work`] to build the stored `Σwork(E)`
/// denominator; the PR-E3 emission verify body calls it with the same frozen
/// gather to build `P`'s credited numerator. Because both sides run this
/// one function over the same as-of-`E` inputs, the numerator is `P`'s exact
/// term in the denominator *by definition* — sourcing divergence (the M-2
/// silent over/under-mint) is unrepresentable rather than tested-against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedWork {
    /// Market membership per input bond (parallel to `EpochCloseInputs::bonds`).
    pub member: Vec<bool>,
    /// `R_market(shard, E)` per input shard (parallel to `EpochCloseInputs::shards`).
    pub r_market_by_shard: Vec<u64>,
    /// `work_P(E)` in **micro-units** per input bond — the un-floored sum of
    /// per-shard [`scarcity_micro`] terms (parallel to `EpochCloseInputs::bonds`).
    /// This is the wire-compare quantity: the emission verify body sums the
    /// claim's per-entry `scarcity_micro` and demands equality with this **before**
    /// any floor, so an omitted or padded shard worth `< 1` milli cannot hide
    /// under a milli-granular total (`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`
    /// F-E, wargame W3).
    pub work_micro_by_bond: Vec<u64>,
    /// `work_P(E)` in **milli** per input bond — `work_micro_by_bond` floored
    /// once via [`work_milli_from_micro`] (the single floor-site). Curve-ready:
    /// `Σwork(E)` ([`sigma_work_milli`]) and the emission numerator consume this.
    pub work_by_bond: Vec<u64>,
}

/// Reject a gather whose credit pairs index outside the bond/shard arrays —
/// the single validation both [`as_of_e_served_work`] and the M1-gated
/// early-return in [`epoch_close_compute`] share, so a malformed gather fails
/// loudly on every path (gated or not) from one source of truth.
fn validate_credit_pair_indices(
    inputs: &EpochCloseInputs<'_>,
) -> Result<(), CreditIndexOutOfRange> {
    for (pair_index, pair) in inputs.credit_pairs.iter().enumerate() {
        if pair.bond_idx >= inputs.bonds.len() || pair.shard_idx >= inputs.shards.len() {
            return Err(CreditIndexOutOfRange { pair_index });
        }
    }
    Ok(())
}

/// Derive [`ServedWork`] from the gathered as-of-`E` inputs.
///
/// The held-and-served set is sourced **solely** from `inputs.credit_pairs`
/// (the serve-credit ledger rows for `E`): acceptance gates every credit on
/// holding at the challenge fire height, so each pair is a proven
/// held-and-served fact for `E`. No holdings descriptor participates — see
/// the [`EpochCloseBond`] doc for the WS-1 rationale.
///
/// Errors on malformed gather indices; performs no reward-gate comparison
/// (the M1 gate is [`epoch_close_compute`]'s zero-at-top concern).
pub fn as_of_e_served_work(
    inputs: &EpochCloseInputs<'_>,
) -> Result<ServedWork, CreditIndexOutOfRange> {
    let bonds = inputs.bonds;
    let shards = inputs.shards;

    validate_credit_pair_indices(inputs)?;

    let member: Vec<bool> = bonds
        .iter()
        .map(|b| {
            good_through(
                b.join_settlement_epoch,
                inputs.settlement_epoch,
                b.bad_intervals,
            )
        })
        .collect();

    let mut r_market_by_shard = vec![0u64; shards.len()];
    for pair in inputs.credit_pairs {
        if member[pair.bond_idx] {
            r_market_by_shard[pair.shard_idx] = r_market_by_shard[pair.shard_idx].saturating_add(1);
        }
    }

    // A member-credited shard's contribution is a pure function of its index
    // (its `r_market`, age, and the epoch's age-weight), so compute it via the
    // single `shard_contribution_micro` source and memoize per shard index — a
    // shard whose only credit comes from a non-member bond never pays the two
    // `shard_age_milli` divisions. Accumulate in **micro** so no shard is
    // floored before the sum (the D1 fix): the pre-fix per-shard milli floor
    // zeroed every shard past the co-holder cliff.
    let mut contribution_by_shard: Vec<Option<u64>> = vec![None; shards.len()];

    let mut work_micro_by_bond = vec![0u64; bonds.len()];
    for pair in inputs.credit_pairs {
        if !member[pair.bond_idx] {
            continue;
        }
        let contribution = *contribution_by_shard[pair.shard_idx].get_or_insert_with(|| {
            shard_contribution_micro(inputs, &r_market_by_shard, pair.shard_idx)
        });
        work_micro_by_bond[pair.bond_idx] =
            work_micro_by_bond[pair.bond_idx].saturating_add(contribution);
    }

    // The single floor-to-milli site (F-E): one `work_milli_from_micro` per
    // bond, shared with the verify body because both reach here through this
    // one function. Floors down (§11.5) — the dropped sub-milli favours the
    // protocol.
    let work_by_bond: Vec<u64> = work_micro_by_bond
        .iter()
        .map(|&micro| work_milli_from_micro(micro))
        .collect();

    Ok(ServedWork {
        member,
        r_market_by_shard,
        work_micro_by_bond,
        work_by_bond,
    })
}

/// The per-shard work term (**micro-units**) for a member-credited shard,
/// exactly as [`as_of_e_served_work`] accumulates it into `work_micro_by_bond`.
/// Single source for the per-shard math so the close's denominator and the
/// verify body's per-shard `ScarcityMismatch` recompute cannot drift (WS-1
/// §5.5): a shard's contribution is `shard_work_micro(r_market[s], age[s],
/// age_weight)` with `age[s] = 0` for an open shard ([`ShardClose::age_milli`]).
/// The caller establishes membership and credit; this computes the term those
/// two facts imply. The claim carries this micro value per entry; the floor to
/// milli is deferred to the per-bond aggregate.
#[must_use]
pub fn shard_contribution_micro(
    inputs: &EpochCloseInputs<'_>,
    r_market_by_shard: &[u64],
    shard_idx: usize,
) -> u64 {
    let shard = &inputs.shards[shard_idx];
    // `close_block_height` is still the ABI's bare `u64` (grandfathered,
    // `check_inland_height_u64.py`); it decodes here, once, into the typed
    // operand.
    let age_milli = shard.close.age_milli(
        BlockHeight::from_raw(inputs.close_block_height),
        inputs.settlement_epoch_blocks,
    );
    shard_work_micro(
        r_market_by_shard[shard_idx],
        age_milli,
        inputs.age_weight_milli,
        true,
    )
}

/// Full epoch-close consensus computation (ARCHIVAL_CONSENSUS_STATE.md §3.3, §3.5).
///
/// Composes the pinned semantics in one deterministic pass:
///
/// 1. **Market membership** per bond — [`good_through`].
/// 2. **`R_market(shard, E)`** — count of serve-credit rows whose `P` is a
///    market member (§3.3 pinned measure).
/// 3. **`work_P`** — Σ over credited shards of [`shard_work_micro`]
///    (scarcity × age weighting) in micro, floored to milli once at the
///    aggregate, saturating. The held-and-served set is the serve-credit ledger
///    itself (WS-1 §5) via [`as_of_e_served_work`], the single sourcing function
///    shared with the emission verify body.
/// 4. **`Σwork(E)`** — [`sigma_work_milli`] over the per-bond credited term.
///
/// Errors (rather than panics) on malformed gather indices so the FFI shim
/// can map the failure to a loud daemon-side abort.
///
/// The retired M1 `K_COVER` gate ran here as a zero-at-top early return
/// (`ARCHIVAL_REWARD_GATE_M1.md`, RETIRED — see its retirement record):
/// reward withholding is individually-caused only (slash/bad-intervals,
/// membership onset, holdings shape, claim expiry); no collective gate
/// precedes the derivation.
pub fn epoch_close_compute(
    inputs: &EpochCloseInputs<'_>,
) -> Result<EpochCloseResult, CreditIndexOutOfRange> {
    // `as_of_e_served_work` validates the gather indices internally.
    let served = as_of_e_served_work(inputs)?;
    let sigma = sigma_work_milli(&served.work_by_bond, &served.member);

    Ok(EpochCloseResult {
        r_market_by_shard: served.r_market_by_shard,
        sigma_work_milli: sigma,
        member: served.member,
    })
}

/// Foundation excluded from market_R / Σwork (E-2 footnote — immediate, not lagged).
pub const FOUNDATION_EXCLUDED_FROM_MARKET: bool = true;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bond_floor::ARCHIVAL_REWARD_AGE_WEIGHT_MILLI;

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

    fn close_inputs<'a>(
        bonds: &'a [EpochCloseBond<'a>],
        shards: &'a [EpochCloseShard],
        pairs: &'a [CreditPair],
    ) -> EpochCloseInputs<'a> {
        EpochCloseInputs {
            settlement_epoch: 5,
            close_block_height: 60_000,
            settlement_epoch_blocks: 10_000,
            age_weight_milli: 0,
            bonds,
            shards,
            credit_pairs: pairs,
        }
    }

    fn shard(shard_id: u64, closed_at: BlockHeight) -> EpochCloseShard {
        EpochCloseShard {
            shard_id,
            close: ShardClose::ClosedAt(closed_at),
        }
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

    #[test]
    fn epoch_close_single_member_full_pipeline() {
        let bonds = [EpochCloseBond {
            join_settlement_epoch: 0,
            bad_intervals: &[],
        }];
        let shards = [shard(7, bh(0))];
        let pairs = [CreditPair {
            bond_idx: 0,
            shard_idx: 0,
        }];
        let out = epoch_close_compute(&close_inputs(&bonds, &shards, &pairs)).unwrap();
        assert_eq!(out.r_market_by_shard, vec![1]);
        // R=1, age_weight=0 → scarcity = 1000 milli; curve below first band → identity.
        assert_eq!(out.sigma_work_milli, 1_000);
    }

    /// `work_P(E)` for one bond that credits `n_shards` **open** shards
    /// (`ShardClose::Open` ⇒ age 0 ⇒ `g_milli == 1000`), each also credited
    /// by `crowd` other market members so `r_market == crowd + 1`. The victim is
    /// bond 0; the crowd is bonds `1..=crowd`. Every bond is a member
    /// (`join_epoch 0`, no bad intervals, not Foundation).
    fn victim_work_over_crowded_shards(n_shards: usize, crowd: usize) -> u64 {
        let bonds: Vec<EpochCloseBond<'_>> = (0..=crowd)
            .map(|_| EpochCloseBond {
                join_settlement_epoch: 0,
                bad_intervals: &[],
            })
            .collect();
        let shards: Vec<EpochCloseShard> = (0..n_shards)
            .map(|i| EpochCloseShard {
                shard_id: i as u64,
                close: ShardClose::Open,
            })
            .collect();
        // Every bond credits every shard ⇒ r_market[s] = crowd + 1.
        let mut pairs = Vec::with_capacity((crowd + 1) * n_shards);
        for bond_idx in 0..=crowd {
            for shard_idx in 0..n_shards {
                pairs.push(CreditPair {
                    bond_idx,
                    shard_idx,
                });
            }
        }
        let inputs = EpochCloseInputs {
            settlement_epoch: 5,
            close_block_height: 60_000,
            settlement_epoch_blocks: 10_000,
            // The real age weight; irrelevant here since fresh shards have age 0
            // (g_milli = 1000 regardless), but faithful to production params.
            age_weight_milli: ARCHIVAL_REWARD_AGE_WEIGHT_MILLI,
            bonds: &bonds,
            shards: &shards,
            credit_pairs: &pairs,
        };
        let served = as_of_e_served_work(&inputs).expect("crowded gather is well-formed");
        assert_eq!(served.r_market_by_shard[0], (crowd + 1) as u64);
        assert!(served.member[0], "victim must be a market member");
        served.work_by_bond[0]
    }

    /// The D1 fix (`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` §7 acceptance
    /// gate): a bulk holder whose shards are each past the co-holder cliff
    /// (`r_market > g_milli`) earns `work_P > 0` and proportional to how many
    /// shards they serve — **not zero**.
    ///
    /// The pre-fix `as_of_e_served_work` summed `floor(g_milli / r_market)` PER
    /// SHARD before aggregating (`Σ floor(1000 / 1001) = Σ 0`), so a holder of
    /// any number of common shards scored exactly 0 — 13.6 GB served, every
    /// challenge passed, no reward (D1). The micro path sums per-shard
    /// [`scarcity_micro`] first and floors **once** at the aggregate, giving a
    /// positive value that grows with the shard count.
    ///
    /// This asserts only the **fix-shape-agnostic** property (non-zero +
    /// proportional), landed here as this crate's §7 red test. Introduced
    /// `#[ignore]`'d (red against the truncating code) and un-ignored in the same
    /// Stage-1 diff that landed the micro fix — the ratified acceptance gate. It
    /// is enabled and green; the history is recorded because it is *why* the test
    /// exists, not a pending step.
    /// **D3/R2 acceptance gate — the plateau is deleted from the reward path.**
    ///
    /// Mirror of [`bulk_holder_past_cliff_earns_proportional_not_zero`] (the
    /// Stage-1 gate): written to be **red against the capping code** and green
    /// only once credited work is linear ([`credited_work_milli`]), so "the
    /// plateau is gone" is a checkmark rather than an absence a reader must
    /// verify by inspection.
    ///
    /// Drives the **production** constructor `EpochCloseInputs::close_view`, whose
    /// signature does not carry the curve — so this test compiles on both sides of
    /// the deletion and the only thing that moves is the verdict.
    ///
    /// The expectation is **derived from the production primitives**
    /// (`scarcity_micro` → `work_milli_from_micro`), never hardcoded, and the test
    /// **arms itself**: it asserts the configuration actually lands past the
    /// plateau knee, so it cannot pass vacuously if the fixture drifts below the
    /// regime it is meant to exercise.
    #[test]
    fn credited_work_is_linear_no_plateau_compression() {
        // Sole holder of many shards ⇒ r_market = 1, maximal per-shard scarcity,
        // and enough shards to land well past the plateau knee.
        const N_SHARDS: usize = 40;
        let bonds = [EpochCloseBond {
            join_settlement_epoch: 0,
            bad_intervals: &[],
        }];
        // `ClosedAt(0)` so the age term is LIVE — open, the age is zeroed
        // (`epoch_close_open_shard_zeroes_age_not_scarcity`) and the fixture
        // would silently exercise a weaker `g`, weakening the arm.
        let shards: Vec<EpochCloseShard> = (0..N_SHARDS)
            .map(|i| EpochCloseShard {
                shard_id: i as u64,
                close: ShardClose::ClosedAt(bh(0)),
            })
            .collect();
        let pairs: Vec<CreditPair> = (0..N_SHARDS)
            .map(|shard_idx| CreditPair {
                bond_idx: 0,
                shard_idx,
            })
            .collect();

        let inputs = EpochCloseInputs::close_view(5, 60_000, &bonds, &shards, &pairs);

        // Linear expectation through the same primitives consensus uses.
        let age = shard_age_milli(bh(60_000), bh(0), inputs.settlement_epoch_blocks);
        let per_shard = scarcity_micro(1, age, inputs.age_weight_milli);
        let linear_milli = work_milli_from_micro(per_shard * N_SHARDS as u64);

        // ARM: the fixture must sit in the regime the plateau *used to* compress,
        // or this test proves nothing. The retired value is carried here as a
        // literal precisely because the constant is deleted — the marker has to
        // outlive the mechanism it marks, else the arm silently stops arming.
        const RETIRED_PLATEAU_VALUE_MILLI: u64 = 8_000;
        assert!(
            linear_milli > RETIRED_PLATEAU_VALUE_MILLI,
            "fixture must exceed the retired plateau value to exercise the \
             compression regime: linear={linear_milli} retired_plateau={RETIRED_PLATEAU_VALUE_MILLI}"
        );

        let sigma = epoch_close_compute(&inputs).unwrap().sigma_work_milli;
        assert_eq!(
            sigma, linear_milli,
            "credited work must be LINEAR: the plateau no longer compresses the \
             reward path (got {sigma}, linear {linear_milli})"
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
    fn drop_after_serve_credit_counts_toward_work() {
        // WS-1 drop-after-serve KAT (REWARD_EMISSION_E3_GATING_ROUND.md §5.6):
        // a serve-credit row is a proven held-and-served-at-fire fact, so it
        // earns work even when `P` no longer holds the shard by close. The
        // retired descriptor filter got exactly this case wrong (under-count →
        // M2-1 over/under-mint once verify copies the sourcing); the work
        // channel now carries no holdings descriptor for any filter to
        // consult, and this KAT is the regression guard on that deletion.
        let bonds = [EpochCloseBond {
            join_settlement_epoch: 0,
            bad_intervals: &[],
        }];
        let shards = [shard(7, bh(0))];
        let pairs = [CreditPair {
            bond_idx: 0,
            shard_idx: 0,
        }];
        let out = epoch_close_compute(&close_inputs(&bonds, &shards, &pairs)).unwrap();
        assert_eq!(out.r_market_by_shard, vec![1]);
        // R=1, age_weight=0 → scarcity 1000 milli; the credit's work is
        // counted from the ledger alone.
        assert_eq!(out.sigma_work_milli, 1_000);
    }

    /// The per-`(P, s, E)` summand weld (TJ §5.5 / deliverable 4,
    /// `ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md`): **a bond with serve-credit
    /// on exactly `j` shards earns work on exactly those `j`** — no
    /// contribution from shards it did not answer, and adding one more
    /// credit adds exactly that shard's per-pair contribution. The adjacent
    /// tests (`bonded_without_serve_credit_not_in_r_market`,
    /// `drop_after_serve_credit_counts_toward_work`) assert membership and
    /// single-credit counting; neither asserts the summand property directly,
    /// and the free-rider ledger's granularity argument stands on it (coverage
    /// is per-pair structurally — it cannot be coarsened to per-`P`).
    #[test]
    fn work_sums_over_exactly_the_answered_pairs() {
        // Five fresh shards; A answers {0, 1}, B answers {2, 3, 4}. Disjoint,
        // uncrowded: every credited shard has r_market = 1 → scarcity 1000
        // milli each, curve below the first band → identity.
        let bonds = [
            EpochCloseBond {
                join_settlement_epoch: 0,
                bad_intervals: &[],
            },
            EpochCloseBond {
                join_settlement_epoch: 0,
                bad_intervals: &[],
            },
        ];
        let shards: Vec<EpochCloseShard> = (0..5).map(|i| shard(i, bh(0))).collect();
        let disjoint = [
            CreditPair {
                bond_idx: 0,
                shard_idx: 0,
            },
            CreditPair {
                bond_idx: 0,
                shard_idx: 1,
            },
            CreditPair {
                bond_idx: 1,
                shard_idx: 2,
            },
            CreditPair {
                bond_idx: 1,
                shard_idx: 3,
            },
            CreditPair {
                bond_idx: 1,
                shard_idx: 4,
            },
        ];
        let out = as_of_e_served_work(&close_inputs(&bonds, &shards, &disjoint)).unwrap();
        // j = 2 and j = 3 at 1000 milli per answered pair — and nothing from
        // the shards each bond did NOT answer.
        assert_eq!(out.work_by_bond, vec![2_000, 3_000]);

        // One more answered pair for A (shard 2, now shared with B): A gains
        // exactly shard 2's per-pair contribution at the SPLIT scarcity
        // (r_market = 2 → 500 milli), and B's shard-2 term drops to the same
        // split — every earning moves per-pair, nothing moves per-P.
        let overlapping = [
            CreditPair {
                bond_idx: 0,
                shard_idx: 0,
            },
            CreditPair {
                bond_idx: 0,
                shard_idx: 1,
            },
            CreditPair {
                bond_idx: 0,
                shard_idx: 2,
            },
            CreditPair {
                bond_idx: 1,
                shard_idx: 2,
            },
            CreditPair {
                bond_idx: 1,
                shard_idx: 3,
            },
            CreditPair {
                bond_idx: 1,
                shard_idx: 4,
            },
        ];
        let out2 = as_of_e_served_work(&close_inputs(&bonds, &shards, &overlapping)).unwrap();
        assert_eq!(out2.work_by_bond, vec![2_500, 2_500]);
    }

    // The close/verify shared-sourcing identity — that summing the emission
    // numerator's per-P `Curve(work_P)` terms reproduces the persisted Σwork(E)
    // denominator exactly — is exercised end-to-end for one bond by
    // `shekyl-chain-ingest`'s `the_drivers_emission_claim_connects_and_pays_the_persona`
    // (ignored lane). No test pins it with distinct per-P terms and non-members
    // zeroed. A unit-level restatement here could only re-run
    // `epoch_close_compute`'s own `sigma_work_milli` + `as_of_e_served_work`
    // expressions against themselves (tautological), so it is not written at
    // this layer.

    #[test]
    fn epoch_close_bad_interval_excludes_bond_everywhere() {
        let bad = [BadInterval {
            start_epoch: 4,
            end_exclusive: u64::MAX,
        }];
        let bonds = [EpochCloseBond {
            join_settlement_epoch: 0,
            bad_intervals: &bad,
        }];
        let shards = [shard(7, bh(0))];
        let pairs = [CreditPair {
            bond_idx: 0,
            shard_idx: 0,
        }];
        let out = epoch_close_compute(&close_inputs(&bonds, &shards, &pairs)).unwrap();
        assert_eq!(out.r_market_by_shard, vec![0]);
        assert_eq!(out.sigma_work_milli, 0);
    }

    #[test]
    fn epoch_close_open_shard_zeroes_age_not_scarcity() {
        let bonds = [EpochCloseBond {
            join_settlement_epoch: 0,
            bad_intervals: &[],
        }];
        let shards = [EpochCloseShard {
            shard_id: 7,
            close: ShardClose::Open,
        }];
        let pairs = [CreditPair {
            bond_idx: 0,
            shard_idx: 0,
        }];
        let mut inputs = close_inputs(&bonds, &shards, &pairs);
        inputs.age_weight_milli = 500;
        let out = epoch_close_compute(&inputs).unwrap();
        // age 0 → g(age) = 1000 milli → scarcity 1000/R = 1000.
        assert_eq!(out.sigma_work_milli, 1_000);
    }

    #[test]
    fn epoch_close_shared_shard_splits_scarcity() {
        let bond = EpochCloseBond {
            join_settlement_epoch: 0,
            bad_intervals: &[],
        };
        let bonds = [bond.clone(), bond];
        let shards = [shard(7, bh(0))];
        let pairs = [
            CreditPair {
                bond_idx: 0,
                shard_idx: 0,
            },
            CreditPair {
                bond_idx: 1,
                shard_idx: 0,
            },
        ];
        let out = epoch_close_compute(&close_inputs(&bonds, &shards, &pairs)).unwrap();
        assert_eq!(out.r_market_by_shard, vec![2]);
        // R=2 → scarcity 500 each; two bonds → Σ curve(500) = 1000.
        assert_eq!(out.sigma_work_milli, 1_000);
    }

    #[test]
    fn epoch_close_rejects_out_of_range_indices() {
        let bonds: [EpochCloseBond<'_>; 0] = [];
        let shards = [shard(7, bh(0))];
        let pairs = [CreditPair {
            bond_idx: 0,
            shard_idx: 0,
        }];
        let err = epoch_close_compute(&close_inputs(&bonds, &shards, &pairs)).unwrap_err();
        assert_eq!(err.pair_index, 0);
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
