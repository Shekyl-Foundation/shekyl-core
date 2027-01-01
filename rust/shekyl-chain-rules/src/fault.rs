// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The faults [`validate`](fn@crate::validate) can return that are **not the
//! view's**: a stateless-stage premise that no longer holds against the
//! committing view ([`Stale`]), and view data no conforming store can hold
//! ([`Corrupt`]). Neither is a verdict (`CHAIN_RULES_SLICE_2.md` §8.1 Q8).
//!
//! # Why a fourth kind
//!
//! `form` judges a block with no view: it computes the longhash under a
//! **seed the caller claims** is the block id at the seed height, and under
//! a rule set the caller claims is in force. `validate` then checks both
//! claims against the transaction that will apply the block. A claim that
//! fails is not a refusal of the block — the block is **unproven, not
//! disproven** — and it is not a validator hole or a store capability
//! limit. It means the world moved between the stages (a reorg at least
//! `SEEDHASH_EPOCH_LAG` deep, or a rule-set boundary), and the remedy is to
//! run `form` again. So it has its own type and its own position, beside
//! the view's fault and never inside `InvalidBlock`.
//!
//! # The conversion ban extends here
//!
//! No `From`/`Into` between [`Stale`] (or [`Fault`]) and `InvalidBlock`, a
//! separate arm at every consumer, and `check_store_error_conversion_ban.py`
//! covers the token. A retry arm is *more* tempting to collapse than a store
//! error, not less — "couldn't prove it" reads like "rejected it" at a
//! glance — which is exactly why the gate names it.
//!
//! # The retry is bounded, and the bound has a terminal name
//!
//! Seed mismatch means redo `form`. Under sustained reorg pressure an
//! adversary can make that loop, and an unbounded redo on an
//! attacker-influenced trigger is a DoS primitive. So the count lives in
//! the type: `form` takes a [`FormAttempt`], a `Stale` carries the
//! [`Retry`] the driver is allowed — [`Retry::Again`] with the next attempt,
//! or [`Retry::Exhausted`] with nothing to pass back in. The driver cannot
//! call `form` a fourth time because it has no `FormAttempt` to call it
//! with; the terminal outcome is a named state, not a counter someone
//! forgot to check.

use core::fmt;

use shekyl_fcmp::LeafInput;
use shekyl_network::ChainNetwork;
use shekyl_types::{
    BlockHash, BlockHeight, GlobalOutputIndex, PCanonicalId, SettlementEpoch, ShardId,
};
use shekyl_units::AtomicUnits;

use crate::block::ReferenceClaim;
use crate::rule_set::RuleSet;
use crate::rules::difficulty::Target;
use crate::tree_growth::FrontierFault;
use crate::verdict::TxSlot;

/// What `validate` can fail with: the view's own fault, or one of the two
/// kinds this crate defines. Matched arm by arm — `?` on the caller's side
/// propagates the whole enum, never a part of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault<V> {
    /// The view's substrate could not answer. Opaque; the store's own
    /// error for its projection.
    View(V),
    /// A stateless-stage premise no longer holds against the committing
    /// view. Remedy: redo `form`, as the payload allows.
    Stale(Stale),
    /// The view answered with data no conforming store can hold (a store
    /// invariant observed broken from the validator's side). Remedy: the
    /// writer halt — this is an `InvariantViolated` the store did not see
    /// itself, and `connect` treats it as one.
    Corrupt(Corrupt),
}

/// A premise `form` was given that the committing view refutes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stale {
    /// The seed `form` computed the longhash under is not the block id at
    /// the seed height on the chain this block is connecting onto (CEN-D3).
    /// The seed height is at least `SEEDHASH_EPOCH_LAG` blocks below the
    /// connecting height, so this fires only on a reorg that deep between
    /// the two stages.
    Seed {
        /// What the caller claimed.
        claimed: BlockHash,
        /// What the view holds at the seed height.
        expected: BlockHash,
        /// Whether `form` may be run again.
        retry: Retry,
    },
    /// The rule set `form` judged under is not the one in force at the
    /// connecting height. Compared by **value** — a levered `Fixed`
    /// target reuses [`RuleSetId::GENESIS`](crate::RuleSetId::GENESIS), so
    /// the id alone cannot tell `GENESIS` from `with_levers(Some(n), …)`,
    /// or two different `n`.
    ///
    /// **This arm is what sized [`Fault`]** (112 bytes at slice 5 with
    /// `RuleSet` at 48): it carries two rule sets by value, so every byte
    /// `RuleSet` gains was charged twice here. That is the first cost slice
    /// 2 Q10 has presented — making the rule set runtime-parameterised made
    /// `RuleSetId` stop being a key, and anything that round-trips a rule
    /// set must carry the value. Not a reason to reverse Q10 (the
    /// fixed-difficulty lever being impossible on public nets *by type* is
    /// worth more than a struct's width). It mattered when `reorg_cap`
    /// joined the set (PR #861: `RuleSet` 56, `Fault` past clippy's 128;
    /// `tx_spendable_age` took it to 64 at DRS-E3 commit 2, absorbed) and
    /// the fix is the one written here in advance — **the payload is
    /// boxed**, which keeps the by-value comparison the lever caveat
    /// requires — not shrinking `RuleSet`, and not keeping limits off it
    /// that a schedule step could vary (slice 5 Q5, corrected). `Fault` and
    /// `Stale` are `Clone`, not `Copy`, for this box.
    RuleSet {
        /// What `form` was given.
        formed_under: Box<RuleSet>,
        /// What `validate` was given.
        in_force: Box<RuleSet>,
        /// Whether `form` may be run again.
        retry: Retry,
    },
    /// The network `form` bound every signature, proof and persona id under
    /// is not the network `validate` was given (`trust.network()`): its
    /// name, its id or both differ. A signature is valid on one network
    /// (NI-Q4), and a persona's id is framed under one name. A mismatch
    /// means the two stages described different networks — a driver
    /// defect, the same class as [`Self::RuleSet`]. A fault, never a
    /// refusal. The value is thirty-two bytes, so both travel by value.
    Network {
        /// What `form` bound.
        formed_under: ChainNetwork,
        /// What `validate` was given.
        in_force: ChainNetwork,
        /// Whether `form` may be run again.
        retry: Retry,
    },
    /// The target `form` judged CEN-D1 against is not the one CEN-D4
    /// derives from the headers below the connecting height on this view.
    /// The target is a function of those headers alone, so the caller
    /// derives the claim from the header chain ahead of connect (the same
    /// [`target_claim`](crate::target_claim) this check runs), and a
    /// mismatch means the two described different chains: a reorg between
    /// the stages, or a driver defect. A fault, never a refusal — the
    /// block was not judged against its real target.
    Target {
        /// What `form` was given.
        claimed: Target,
        /// What the view's headers derive.
        expected: Target,
        /// Whether `form` may be run again.
        retry: Retry,
    },
    /// The reference claim a listed transaction's proof was verified
    /// against in `form` — or the absence of one — is not what this view
    /// holds at the reference: CEN-I10's height and CEN-I12's anchor
    /// disagree with it. `form` verified the proof under the claim; the
    /// chain says the proof should have been verified under something
    /// else, so the block was not judged against its real anchor. A
    /// fault, never a refusal — a wrong claim admits nothing, because the
    /// comparison is what `validate` does instead of verifying again
    /// (`CHAIN_RULES_CRATE.md` §4.6, the third claim). Reachable with a
    /// correct driver only by a reorg between the stages; otherwise a
    /// driver defect, bounded like the seed's and the target's.
    Reference {
        /// The listed slot whose transaction names the reference.
        slot: TxSlot,
        /// The `reference_block` the transaction names.
        reference: BlockHash,
        /// The two claims, boxed so the fault stays small on every path
        /// that carries it.
        claims: Box<ReferenceMismatch>,
        /// Whether `form` may be run again.
        retry: Retry,
    },
    /// The candidate does not carry the body the bundle reference at
    /// `position` names: the bodies are fewer than the references, or the
    /// body at that position is not the one its reference hashes to.
    /// The caller assembles a candidate's bodies by the references'
    /// prunable hashes before `form` (§7.5: a body is accepted on hash
    /// equality), so this is a driver defect, the class of
    /// [`Self::Network`]. A fault, never a refusal: the block committed to
    /// the reference, and the wrong bytes are the caller's, not the
    /// block's (`BundleRefused::BodyNotReferenced`).
    BundleBody {
        /// The reference's position in the section.
        position: usize,
        /// Whether `form` may be run again.
        retry: Retry,
    },
}

/// What [`Stale::Reference`] compared: what `form` verified under against
/// what the view holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceMismatch {
    /// What `form` verified under; `None` when nothing was claimed for
    /// this reference and the proof was not verified.
    pub claimed: Option<ReferenceClaim>,
    /// What the view holds at the reference.
    pub expected: ReferenceClaim,
}

/// Which per-height record a [`Corrupt::HoleBelowTip`] failed to find.
///
/// The fault class is one — a view whose tip and rows disagree (SI-7) —
/// and the record is data, because the store maps it onto the cell that
/// was read. A root hole reported as the block row would halt the writer
/// against the wrong table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerHeightRecord {
    /// [`crate::ChainView::block_at`]. The store's `block_info` cell.
    Block,
    /// [`crate::HeaderView::header_at`]. The same `block_info` cell as
    /// `Block` — the store keeps header facts and executed facts in one
    /// row (DRS-E5 `E5-13`) — named apart so the fault says which read
    /// found the hole: a header rule's, which an alt view also answers.
    Header,
    /// [`crate::ChainView::root_at`]. The store's `curve_tree_roots` cell.
    CurveTreeRoot,
    /// [`crate::ChainView::leaf_count_at`]. The store's
    /// `curve_tree_leaf_counts` cell (DRS-E3).
    LeafCount,
    /// [`crate::ChainView::outputs_at`]. The store's block body and output
    /// rows at a height below the tip (DRS-E3: the drain's two source
    /// blocks).
    Outputs,
}

impl fmt::Display for PerHeightRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Block => "block",
            Self::Header => "block header",
            Self::CurveTreeRoot => "curve-tree root",
            Self::LeafCount => "curve-tree leaf count",
            Self::Outputs => "block outputs",
        })
    }
}

/// View data that violates a store invariant, observed by a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corrupt {
    /// Recorded cumulative work did not **strictly increase** between two
    /// adjacent heights — a decrease *or an equal pair*; every target is at
    /// least one, so both are impossible on a conforming store (SI-10;
    /// overflow of the same fold is SI-8).
    CumulativeDifficultyNotMonotone {
        /// The height whose cumulative difficulty is not above its parent's.
        at: BlockHeight,
    },
    /// The parent's cumulative difficulty plus this block's target does not
    /// fit the type.
    ///
    CumulativeDifficultyOverflow,
    /// The recorded `cumulative_tx_count` **decreased** between two heights
    /// the volume window spans (CEN-F20). A prefix sum the store folds
    /// under SI-8 cannot go backwards (SI-13, the read-side form) on a conforming store; read as a
    /// window it would price a dormant chain, so it is a fault, not a
    /// smaller number.
    TxCountNotMonotone {
        /// The upper height of the pair whose prefix sum is below the lower's.
        at: BlockHeight,
    },
    /// The historical closed prefix includes this shard, but its close row is absent or too late.
    ShardCloseUnplaced {
        /// The shard whose close was asked.
        shard: ShardId,
        /// The parent at which the shard was counted closed.
        at: BlockHeight,
    },
    /// The recorded `total_burned` exceeds the parent's `coins_generated`
    /// (CEN-F17's two operands). Burn destroys issued coins, so the fold
    /// is bounded by the accumulator on every conforming store; a view
    /// where it is not has a fold that ran ahead of the emission it
    /// destroys from. FL-R16c ruled this a store-invariant violation and
    /// never a zero: `shekyl_economics::CirculatingSupply::derive` refuses
    /// it, and the validator halts rather than pricing a burn ratio over a
    /// supply the chain does not have (E6 slice 7 wave B).
    BurnExceedsEmission {
        /// The parent's gross emission.
        coins_generated: AtomicUnits,
        /// The chain's destroyed fold, larger than it.
        total_burned: AtomicUnits,
    },
    /// A per-height read answered `AboveTip` for a height a rule reads as
    /// **below** the connecting height: the parent, a window member, the
    /// seed height, block 0, a spend's reference height. `record` says
    /// which read. A conforming store reports a hole below its tip as
    /// its own fault (SI-7) before a rule can see one; a view that answers
    /// `AboveTip` there is a view whose tip and rows disagree.
    ///
    /// Until 2026-09-24 four sites carried this as `unreachable!`, each
    /// arguing from SI-7 that the arm had no producer. That is a store
    /// invariant defending a validator panic: if the argument is wrong
    /// anywhere, a crafted chain state kills the node instead of halting
    /// the writer. The class that halts — this one — already existed for
    /// SI-10 and SI-13; a rule that observes SI-7 broken uses it too. The
    /// validator's job is to refuse or halt, never to die.
    HoleBelowTip {
        /// The height that should have been recorded.
        at: BlockHeight,
        /// Which record was missing. The store maps this onto the cell.
        record: PerHeightRecord,
    },
    /// The relay floor at a height cannot be priced from the operands the
    /// view holds: `shekyl_economics::relay_floor_from` answered `None`,
    /// because `R·C·w_ref/M²` left its `u128` domain. The parameters' tail
    /// is priced before any rule runs, and `R` and `C` are bounded by the
    /// parameters, so the operand that can leave the domain is the stored
    /// median. A median is a block weight, bounded by the weight limit; a
    /// `block_info` row holding one past the domain is bytes no conforming
    /// store writes — reported as the row's fault, never a panic in the
    /// reader.
    RelayFloorUnpriceable {
        /// The height whose floor was asked for.
        at: BlockHeight,
        /// The operands the view yielded at that height.
        operands: shekyl_economics::FeeOperands,
    },
    /// A recorded output's points do not decompress — `construct_leaf`
    /// refused them (DRS-E3 §3.2). Every admitted output's key, commitment
    /// and `0x07` point were gated as canonical prime-order points at
    /// admission (CEN-L11's argument, made a halt rather than a panic), so
    /// a recorded one that is not is bytes no conforming store holds.
    /// [`LeafInput`] names which point, so the store halts on the cell that
    /// holds it: `O` and `C` live in `output_amounts`, `CM` in the pruned
    /// transaction's `0x07` field.
    LeafNotConstructible {
        /// The output whose leaf could not be made.
        output: GlobalOutputIndex,
        /// Which point did not decompress.
        input: LeafInput,
    },
    /// The frontier the view served could not be grown ([`FrontierFault`]).
    /// An empty batch is not this arm: [`crate::GrowFault::NoLeaves`] is the
    /// caller's, and the drain does not ask `grow` to append nothing.
    TreeUnservable {
        /// What the served frontier refused.
        fault: FrontierFault,
    },
    /// A recorded bond record holds values the retention folds rule out
    /// ([`RecordInvariant`] says which). Every record the store holds was
    /// written from a delta the validator derived through those same folds,
    /// so a record they refuse is bytes no conforming store holds — the
    /// C++ writer's `FATAL: … invariant broken` arms, as a halt on the cell
    /// rather than a process abort (DRS-E4 §3.1; CEN-L9). Not the fold
    /// errors that name the *post* — a debit that is not the record's
    /// total, a Reinstate whose holdings moved — those are CEN-L7's
    /// refusals of the block, and the record is fine.
    BondRecordInvariant {
        /// The persona whose record is inconsistent.
        persona: PCanonicalId,
        /// Which invariant the fold found broken.
        which: RecordInvariant,
    },
    /// The open epoch's accruing budget plus this block's accrual does not
    /// fit the type (CEN-L8's third clause; SI-8 on
    /// `archival_budget_accruing`). The accrual is bounded by the emission
    /// (every block's is a share of a paid reward that fits `u64`), so a
    /// running total that wraps is a fold that ran ahead of the chain, the
    /// class `CumulativeDifficultyOverflow` names — observed by the
    /// validator because the validator computes the post-image (ARW-Q1).
    AccrualOverflow {
        /// The open epoch whose total overflowed.
        epoch: SettlementEpoch,
    },
    /// Settlement of `epoch` found the recorded state it folds unfit to
    /// fold (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §9.5; SI-25). Never a refusal
    /// of the block: the block at the slash height is not invalid, this
    /// node cannot settle it.
    SettlementIntegrity {
        /// The epoch being settled.
        epoch: SettlementEpoch,
        /// Which check failed.
        check: SettlementCheck,
    },
    /// The drawable set of `epoch` cannot be built from the recorded state
    /// (`SO-D12` increment 2; SI-30). Never a refusal of the block: the
    /// block is not invalid, this node's journals or records are.
    DrawableEpoch {
        /// The epoch whose drawable set was being built.
        epoch: SettlementEpoch,
        /// Why it could not be.
        why: DrawableEpochFault,
    },
    /// The draw count of the block at `height` cannot be recorded
    /// (`SO-D12` increment 3; SI-33). Never a refusal of the block: the
    /// block is not invalid, this node's draw rows or journals are.
    DrawCount {
        /// The block whose count was being written.
        height: BlockHeight,
        /// Why it could not be.
        why: DrawCountFault,
    },
    /// The bundle view of the chain a block is connecting to did not
    /// answer for something a chain that holds the referenced block must
    /// hold (`BundleRefused::Unanswered`), or for a drawable epoch the
    /// filing step put in the memo before admission read it (SI-35's
    /// class). Never a refusal of the block: the block is not invalid,
    /// this node's rows are.
    BundleUnanswered {
        /// The block whose section was being admitted.
        including: BlockHeight,
        /// What the view did not answer.
        why: crate::archival::BundleUnanswered,
    },
}

/// Why a block's draw count could not be recorded —
/// [`Corrupt::DrawCount`]'s discriminant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawCountFault {
    /// The block before this one has no draw row. Every height whose count
    /// is computed reads that row: inside an epoch its numbers are the
    /// inputs, and at a later open the read is the hole check. A schedule
    /// with no response window does not compute a count and does not read.
    MissingPrior {
        /// The height whose row is absent.
        prior: BlockHeight,
    },
    /// The prior row's `issued_short` is larger than its shortfall. A
    /// reduction past the shortfall is a row that was rewritten, not a
    /// count to clamp.
    IssuedExceedsShortfall {
        /// What the prior row says was issued.
        issued: u32,
        /// The prior row's visible shortfall.
        shortfall: u64,
    },
    /// The count does not fit the `u32` the row holds. A draw is named by
    /// a 32-bit index, so a wider count cannot be recorded.
    CountPastWidth {
        /// The count that did not fit.
        count: u64,
    },
    /// [`draw_count`](shekyl_archival_retention::draw_count) returned
    /// nothing: the epoch length or the horizon is zero, or the target
    /// does not fit. The schedule pins both above zero.
    NoTarget,
    /// The count at `h_open` was asked for without the post-state set, or
    /// a later height's opening block is not on this view.
    OpenUnrecorded,
    /// The in-flight sum does not fit a `u64`.
    InFlightOverflow,
    /// `COUNTED_DRAWS · |D|` does not fit the shortfall's `u64`.
    ShortfallOverflow,
    /// The carry the row at `h − 1` left owes a tree more than the cap
    /// `c`: no transition writes one.
    SupportCountPastCap {
        /// The count the row holds.
        count: u32,
    },
    /// The block before this one, or the block whose response window
    /// closes here, has no support row: every connected height writes one
    /// (SI-40).
    MissingSeats {
        /// The height whose row is absent.
        at: BlockHeight,
    },
}

impl fmt::Display for DrawCountFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrior { prior } => {
                write!(f, "no draw row is recorded at height {prior}")
            }
            Self::IssuedExceedsShortfall { issued, shortfall } => write!(
                f,
                "the prior row issued {issued} against a shortfall of {shortfall}"
            ),
            Self::CountPastWidth { count } => {
                write!(f, "the count {count} does not fit the row's u32")
            }
            Self::NoTarget => write!(f, "the count rule has no target at this height"),
            Self::OpenUnrecorded => {
                write!(f, "the epoch's opening block has no recorded drawable set")
            }
            Self::InFlightOverflow => write!(f, "the in-flight draws do not fit a u64"),
            Self::ShortfallOverflow => {
                write!(f, "the visible shortfall does not fit a u64")
            }
            Self::SupportCountPastCap { count } => {
                write!(f, "a support row's carry owes {count}, past the cap")
            }
            Self::MissingSeats { at } => {
                write!(f, "no support row is recorded at height {at}")
            }
        }
    }
}

/// Why an epoch's drawable set could not be built —
/// [`Corrupt::DrawableEpoch`]'s discriminant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawableEpochFault {
    /// The walk back from tip would read the bond journals below their
    /// retirement floor, where rows have been deleted. It would undo too
    /// few events and rebuild a set that never was, so it is refused, never
    /// degraded (`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md` §7.4 pin 4). The
    /// walk's span is held inside the floor's window at compile time, so a
    /// hit is a schedule the constants no longer compose.
    BelowFloor {
        /// `h_open(E)`: the walk reads everything strictly above it.
        h_open: BlockHeight,
        /// The lowest retained height.
        floor: BlockHeight,
    },
    /// A journal row names a persona with no bond record. Records are
    /// never deleted, so every persona a Release or a slash was applied to
    /// still has one.
    NoRecord {
        /// The persona the row names.
        persona: PCanonicalId,
    },
    /// A slash cannot be undone on the record as the walk has it: the
    /// record already holds the shard the slash removed, or a complete-tree
    /// demotion meets a record that is not the empty compact set it left.
    SlashNotUndoable {
        /// The slashed persona.
        persona: PCanonicalId,
        /// The shard the slash removed.
        shard: ShardId,
    },
    /// A record holds a receipt key that is not a key, or the builder
    /// refused the set it assembled. CEN-J28 judged every key before its
    /// record was written, and the builder emits each pair once with its
    /// persona's key, so neither is a state a conforming store holds.
    Construction(shekyl_archival_retention::DrawableEpochError),
    /// A digest is recorded for an epoch this view has not opened: the walk
    /// has no post-state to rebuild, and that absence is not a drift. The
    /// open of a settled epoch sits below the tip on every view whose tip
    /// is the chain, so this is a view whose tip and digest disagree.
    Unopened {
        /// `h_open(E)`.
        h_open: BlockHeight,
    },
    /// The snapshot handed in for a height of this epoch is another
    /// epoch's. The memo is keyed by the epoch and its opening hash, so a
    /// conforming lookup cannot return one; a caller that reads the support
    /// seats of a height over the wrong snapshot would seat another epoch's
    /// members.
    OtherEpoch {
        /// The epoch the snapshot is for.
        held: SettlementEpoch,
    },
    /// The set holds more pairs, or its roster more members, than bonds
    /// can lock under the floor (`SO-D12u`, ruled 2026-12-13): the records
    /// contradict consensus, since every pair and every complete tree locks
    /// at least a floor and every amount is a `u64`.
    PastBondable(shekyl_archival_retention::PastBondable),
}

impl fmt::Display for DrawableEpochFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BelowFloor { h_open, floor } => write!(
                f,
                "the walk would start above {h_open}, below the bond journals' floor {floor}; \
                 the schedule is mis-composed, not the data"
            ),
            Self::NoRecord { persona } => {
                write!(f, "a bond journal row names {persona}, which has no record")
            }
            Self::SlashNotUndoable { persona, shard } => write!(
                f,
                "the slash of ({persona}, {shard}) cannot have left the record"
            ),
            Self::Construction(error) => write!(f, "{error}"),
            Self::Unopened { h_open } => write!(
                f,
                "the epoch has not opened: h_open {h_open} is above this view's tip, so there \
                 is no post-state to rebuild"
            ),
            Self::OtherEpoch { held } => write!(
                f,
                "the snapshot read for this epoch's support seats is epoch {held}'s"
            ),
            Self::PastBondable(past) => {
                write!(f, "the set's size {past}; the records contradict consensus")
            }
        }
    }
}

/// Which of settlement's integrity checks failed —
/// [`Corrupt::SettlementIntegrity`]'s discriminant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementCheck {
    /// The epoch's issued-draw rows do not fold to the epoch's running
    /// digest (§9.5 check 1): a row was lost, gained or changed after the
    /// draw was indexed, or the digest was.
    IssuedIndexDigest,
    /// The fold counted more passes for a pair than draws it selected
    /// (§9.5 check 3, in the form the row type holds: `passes ≤ counted`,
    /// with `counted` three, or none below three issued — which implies
    /// `passes ≤ issued`). The fold selects at most three and only then
    /// counts, so this is a defect of the fold and not a state a store can
    /// hold. It halts, and is never clamped and never skipped: a pair with
    /// no row reads as unobserved.
    PassesExceedCounted {
        /// The persona of the pair.
        persona: PCanonicalId,
        /// The shard of the pair.
        shard: ShardId,
    },
    /// The support fold counted more passes for a tree than support draws
    /// it was issued. One row per tree, so the fault names the tree. The
    /// same shape as [`Self::PassesExceedCounted`]: a defect of the fold,
    /// halted on, never clamped.
    SupportPassesExceedCounted {
        /// The tree.
        persona: PCanonicalId,
    },
    /// The emission gather found a market member with more Served rows at
    /// the epoch than a holdings descriptor can name (`MAX_HOLDINGS_SHARDS`;
    /// `CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D2). A persona is Served only on a
    /// shard it held, and it holds at most that many, so the count is not a
    /// state a chain can reach: the rows changed under the pass. It halts,
    /// and is never clamped into an `archival_market_member` row.
    ServedPastHoldings {
        /// The member.
        persona: PCanonicalId,
        /// How many Served rows it has at the epoch.
        served: u64,
    },
    /// The emission gather's members' work does not sum to a `u64`
    /// (`CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D1). A member's own sum is
    /// bounded, but nothing bounds the number of members, so the total is
    /// refused and never clamped into `archival_sigma_work`: a clamped
    /// denominator would pay every claim against it more than its share.
    SigmaWorkOverflow,
    /// A settled member's Served rows disagree with its recorded count.
    MemberCountMismatch {
        persona: shekyl_types::PCanonicalId,
        expected: shekyl_types::archival::ServedCount,
        actual: usize,
    },
    /// A member's settled shard must have a positive market count.
    MemberMarketInvalid {
        shard: shekyl_types::ShardId,
        observed: Option<shekyl_types::archival::RMarket>,
    },
    /// A member row survived without its epoch's frozen budget and work.
    MemberEpochUnsettled { persona: shekyl_types::PCanonicalId },
    /// The slash pass wrote total work without the preceding close's budget.
    SettledWithoutBudget,
    /// A member is recorded for an epoch outside its schedule's height domain.
    UnplaceableMemberEpoch,
    /// The stored facts cannot form a valid priced member view.
    InvalidMemberView {
        persona: shekyl_types::PCanonicalId,
        cause: shekyl_archival_retention::EpochViewError,
    },
    /// The settlement beacon's block is not strictly below the connecting
    /// height. The slash grace is at least the response window on every
    /// schedule that has one, so a passed deadline puts the beacon there.
    /// A re-pin that does not is this halt, not an empty settlement: the
    /// block at the slash height is not invalid, and this node cannot
    /// settle the epoch.
    BeaconNotRecorded,
    /// The drawable set rebuilt from the bond journals does not digest to
    /// the digest written when the epoch opened (§9.5 check 2; SI-30): a
    /// Release pre-image, a slash-log row, a record or the digest changed
    /// after `h_open(E)`, and the set a draw's index was resolved against
    /// is not the one the journals now describe.
    DrawableDrift,
    /// No drawable digest is recorded for the epoch. Every block at an
    /// `h_open(E)` writes one, an empty set included, so an epoch that
    /// settles has one (SI-29).
    DrawableDigestMissing,
}

/// Which of a bond record's invariants a retention fold found broken —
/// [`Corrupt::BondRecordInvariant`]'s discriminant. Each arm names a break
/// in the *record*, not in the post; the store maps the class onto the
/// `archival_bond` cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordInvariant {
    /// `bonded_total` is not the floor its holdings imply
    /// (`ReleaseConnectError::RecordFloorInvariantBroken`,
    /// `ReinstateConnectError::RecordFloorInvariantBroken`).
    FloorBroken,
    /// More than one open bad interval — the P2B-9 Pin 5 coalescing
    /// invariant (`ReinstateConnectError::MultipleOpenIntervals`).
    MultipleOpenIntervals,
    /// The open interval starts at or after the Reinstate that closes it
    /// (`ReinstateConnectError::IntervalOrdering`).
    IntervalOrdering,
    /// Interval or counter arithmetic left the type's range on a fold
    /// (`ReinstateConnectError::CounterRange`).
    CounterRange,
    /// The interval log is at its cap when a slash must append an open
    /// interval. Reinstate verify keeps two entries of headroom below the
    /// cap and a slash appends only when no interval is open, so a valid
    /// chain never reaches this — the C++'s *"a log above the cap cannot
    /// exist on disk"*.
    IntervalLogFull,
    /// A slash lands on a shard the compact record does not hold. The scan
    /// slashes what the record holds, from the record — the two cannot
    /// disagree unless the record changed under the scan.
    ShardNotHeld,
    /// `bonded_total` is below the bond floor a slash burns. The floor
    /// invariant (`FloorBroken`) makes every held shard's floor part of the
    /// total; a total below one floor while a shard is held is the same
    /// invariant, observed at the subtraction.
    BondedUnderflow,
}

impl fmt::Display for RecordInvariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FloorBroken => "bonded_total is not the floor its holdings imply",
            Self::MultipleOpenIntervals => "more than one open bad interval",
            Self::IntervalOrdering => "the open bad interval does not precede the close",
            Self::CounterRange => "interval arithmetic out of range",
            Self::IntervalLogFull => "the bad-interval log is at its cap",
            Self::ShardNotHeld => "a slashed shard is not held",
            Self::BondedUnderflow => "bonded_total is below the bond floor",
        })
    }
}

/// What a **parent-side view read** can raise: the view's own fault, or a
/// store invariant the read observed broken ([`Corrupt`]). Narrower than
/// [`Fault`] — a read has no stale premise to raise — so a caller that is
/// a *definition* rather than a `Fault`-returning stage (F20's window,
/// C3's) matches two arms, not three, and never an arm that cannot occur.
/// Converts into [`Fault`] by `?` where a stage is the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewRead<VF> {
    /// The view faulted.
    View(VF),
    /// The view answered, and the answer breaks an invariant.
    Corrupt(Corrupt),
}

impl<VF> From<ViewRead<VF>> for Fault<VF> {
    fn from(read: ViewRead<VF>) -> Self {
        match read {
            ViewRead::View(fault) => Self::View(fault),
            ViewRead::Corrupt(corrupt) => Self::Corrupt(corrupt),
        }
    }
}

impl<VF> From<VF> for ViewRead<VF> {
    /// A view method's error, lifted into the parent-side read position.
    ///
    /// A block rule returns [`ViewRead`], so `?` on a view method (whose
    /// error is `V::Fault`) becomes [`ViewRead::View`]. This does not lift
    /// a view fault into [`Fault`]: that remains [`Fault::View`] or the
    /// [`From<ViewRead>`] above, and a definition that still returns
    /// `V::Fault` cannot become a halt by `?`.
    fn from(fault: VF) -> Self {
        Self::View(fault)
    }
}

/// The bound on redoing `form` after a [`Stale`] fault.
///
/// A mismatch needs a reorg at least `SEEDHASH_EPOCH_LAG` (64) blocks deep
/// between the two stages; two such reorgs during one block's admission is
/// not an organic condition (rule 175: the rationale for the value). After
/// the last attempt the block is dropped as unproven and the driver does
/// nothing further with it — a fresh relay starts a fresh
/// [`FormAttempt::FIRST`]. The peer that relayed it is not penalised: the
/// block may well be valid.
pub const MAX_FORM_ATTEMPTS: u8 = 3;

/// Which attempt at `form` this is, `1..=MAX_FORM_ATTEMPTS`. The only
/// constructor is [`FIRST`](Self::FIRST); later attempts come from a
/// [`Stale`]'s [`Retry::Again`] and nowhere else.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FormAttempt(u8);

impl FormAttempt {
    /// The first attempt — what a driver starts with.
    pub const FIRST: Self = Self(1);

    /// Which attempt this is, for the driver's log line.
    #[must_use]
    pub const fn number(self) -> u8 {
        self.0
    }

    /// The attempt after this one, for a fixture that wants to start
    /// mid-sequence without a `Stale` to hand it one.
    #[cfg(test)]
    pub(crate) fn next_for_tests(self) -> Self {
        match self.next() {
            Retry::Again(next) => next,
            Retry::Exhausted => panic!("no attempt after the last"),
        }
    }

    /// The final attempt, for the fixture that checks it is terminal.
    #[cfg(test)]
    pub(crate) const fn last_for_tests() -> Self {
        Self(MAX_FORM_ATTEMPTS)
    }

    /// The attempt after this one, or the terminal state.
    pub(crate) const fn next(self) -> Retry {
        if self.0 < MAX_FORM_ATTEMPTS {
            Retry::Again(Self(self.0 + 1))
        } else {
            Retry::Exhausted
        }
    }
}

/// What a driver may do after a [`Stale`] fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Retry {
    /// Run `form` again with this attempt.
    Again(FormAttempt),
    /// The bound is spent. The block is dropped as unproven; there is no
    /// `FormAttempt` to run `form` with, so the terminal state is enforced
    /// by the type, not by the driver remembering to stop.
    Exhausted,
}

impl fmt::Display for Stale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seed {
                claimed,
                expected,
                retry,
            } => write!(
                f,
                "stale seed: formed under {claimed:?}, the chain holds {expected:?} ({retry})"
            ),
            Self::RuleSet {
                formed_under,
                in_force,
                retry,
            } => write!(
                f,
                "stale rule set: formed under {formed_under:?}, {in_force:?} is in force ({retry})"
            ),
            Self::Network {
                formed_under,
                in_force,
                retry,
            } => write!(
                f,
                "stale network: formed under {formed_under:?}, {in_force:?} is in force ({retry})"
            ),
            Self::Target {
                claimed,
                expected,
                retry,
            } => write!(
                f,
                "stale target: formed against {claimed}, the headers derive {expected} ({retry})"
            ),
            Self::Reference {
                slot,
                reference,
                claims,
                retry,
            } => match &claims.claimed {
                Some(claimed) => write!(
                    f,
                    "stale reference at {slot:?}: {reference:?} was verified under height \
                     {} root {:?}, the chain holds height {} root {:?} ({retry})",
                    claimed.height, claimed.root, claims.expected.height, claims.expected.root
                ),
                None => write!(
                    f,
                    "stale reference at {slot:?}: {reference:?} was not claimed, so its proof \
                     was not verified; the chain holds it at height {} root {:?} ({retry})",
                    claims.expected.height, claims.expected.root
                ),
            },
            Self::BundleBody { position, retry } => write!(
                f,
                "stale bundle bodies: the candidate does not carry the body bundle reference \
                 #{position} names ({retry})"
            ),
        }
    }
}

impl fmt::Display for Retry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Again(attempt) => write!(f, "retry as attempt {}", attempt.number()),
            Self::Exhausted => f.write_str("retries exhausted; block dropped as unproven"),
        }
    }
}

impl fmt::Display for Corrupt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CumulativeDifficultyNotMonotone { at } => write!(
                f,
                "cumulative difficulty does not increase at height {at:?} (SI-10)"
            ),
            Self::CumulativeDifficultyOverflow => {
                f.write_str("cumulative difficulty overflows past the parent")
            }
            Self::TxCountNotMonotone { at } => write!(
                f,
                "cumulative transaction count decreases at height {at:?} (SI-13)"
            ),
            Self::ShardCloseUnplaced { shard, at } => write!(
                f,
                "shard {shard:?} has no close row at or before {at:?} (SI-44)"
            ),
            Self::BurnExceedsEmission {
                coins_generated,
                total_burned,
            } => write!(
                f,
                "total_burned {total_burned:?} exceeds coins_generated {coins_generated:?} (FL-R16c: the burned fold is bounded by the emission)"
            ),
            Self::HoleBelowTip { at, record } => write!(
                f,
                "no {record} recorded at height {at:?}, below the connecting height (SI-7)"
            ),
            Self::RelayFloorUnpriceable { at, operands } => write!(
                f,
                "the relay floor at height {at:?} cannot be priced from {operands:?}: the floor's arithmetic leaves its domain (a stored median no block can carry)"
            ),
            Self::LeafNotConstructible { output, input } => write!(
                f,
                "recorded output {output:?} has a {input} that does not decompress; its leaf cannot be constructed"
            ),
            Self::TreeUnservable { fault } => write!(f, "curve tree cannot be grown: {fault}"),
            Self::BondRecordInvariant { persona, which } => {
                write!(f, "bond record of {persona} is inconsistent: {which} (SI-7)")
            }
            Self::AccrualOverflow { epoch } => {
                write!(f, "budget accruing for epoch {epoch} overflows (SI-8)")
            }
            Self::SettlementIntegrity { epoch, check } => match check {
                SettlementCheck::IssuedIndexDigest => write!(
                    f,
                    "the issued draws recorded for epoch {epoch} do not fold to its digest (SI-25)"
                ),
                SettlementCheck::PassesExceedCounted { persona, shard } => write!(
                    f,
                    "settling ({persona}, {shard}) for epoch {epoch} counted more passes than \
                     draws selected (SI-25)"
                ),
                SettlementCheck::SupportPassesExceedCounted { persona } => write!(
                    f,
                    "settling complete tree {persona} for epoch {epoch} counted more passes \
                     than support draws issued (SI-25)"
                ),
                SettlementCheck::MemberCountMismatch { persona, expected, actual } => write!(f, "member {persona} at epoch {epoch} has {actual} Served rows, expected {}", expected.get()),
                SettlementCheck::MemberMarketInvalid { shard, observed } => write!(f, "member shard {shard} at epoch {epoch} has invalid market count {observed:?}"),
                SettlementCheck::MemberEpochUnsettled { persona } => write!(f, "member {persona} at epoch {epoch} has no frozen epoch facts"),
                SettlementCheck::SettledWithoutBudget => write!(f, "settled epoch {epoch} has no frozen budget"),
                SettlementCheck::UnplaceableMemberEpoch => write!(f, "recorded member epoch {epoch} has no closing height"),
                SettlementCheck::InvalidMemberView { persona, cause } => write!(f, "stored member view for {persona} at epoch {epoch}: {cause}"),
                SettlementCheck::ServedPastHoldings { persona, served } => write!(
                    f,
                    "member {persona} has {served} Served rows at epoch {epoch}, more than a \
                     holdings descriptor names (SI-25)"
                ),
                SettlementCheck::SigmaWorkOverflow => write!(
                    f,
                    "the members' work at epoch {epoch} does not sum to a u64 (SI-25)"
                ),
                SettlementCheck::BeaconNotRecorded => write!(
                    f,
                    "the settlement beacon of epoch {epoch} is not a block strictly below \
                     the connecting height (SI-25)"
                ),
                SettlementCheck::DrawableDrift => write!(
                    f,
                    "the drawable set of epoch {epoch} rebuilt from the bond journals is not \
                     the one written when it opened (SI-30)"
                ),
                SettlementCheck::DrawableDigestMissing => write!(
                    f,
                    "no drawable digest is recorded for epoch {epoch} (SI-29)"
                ),
            },
            Self::DrawableEpoch { epoch, why } => {
                write!(f, "the drawable set of epoch {epoch} cannot be built: {why} (SI-30)")
            }
            Self::DrawCount { height, why } => {
                write!(f, "the draw count at height {height} cannot be recorded: {why} (SI-33)")
            }
            Self::BundleUnanswered { including, why } => write!(
                f,
                "admitting the section of the block at height {including}: the view did not \
                 answer {why:?}"
            ),
        }
    }
}

impl<V: fmt::Display> fmt::Display for Fault<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::View(fault) => write!(f, "view fault: {fault}"),
            Self::Stale(stale) => stale.fmt(f),
            Self::Corrupt(corrupt) => write!(f, "corrupt view: {corrupt}"),
        }
    }
}

impl<V: fmt::Debug + fmt::Display> std::error::Error for Fault<V> {}

#[cfg(test)]
#[path = "fault_tests.rs"]
mod fault_tests;
