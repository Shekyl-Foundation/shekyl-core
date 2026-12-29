// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where an output stands for this wallet: one classifier (A17).
//!
//! An output is **spendable** when a send could use it at the wallet's
//! synced tip: it is not spent, not unspendable, not under an in-flight
//! send's lock, its leaf is in the tree of the
//! reference block a wallet at that tip anchors to
//! ([`shekyl_curve_tree::in_tree_at_reference`] on
//! [`shekyl_curve_tree::select_reference_height`]), and its block is the
//! session's reorg depth deep ([`SpendHorizon`]). The tree predicate is the
//! curve tree's; nothing here restates it as a sum of heights.
//!
//! The balance (`shekyl-scanner`'s `BalanceSummary`), the spendable views
//! ([`TransferDetails::is_spendable`], `LedgerBlock::spendable_outputs`) and
//! the send path's candidate partition (`shekyl-engine-core`) all call
//! [`TransferDetails::state`], so the balance says spendable exactly when a
//! build can select the output. The transfer list calls
//! [`TransferDetails::standing`]: confirmed on chain is spendable or
//! incoming, and that split needs the horizon the list does not have. The
//! send path applies its tree gate (is the wallet's copy of the tree built
//! to the reference yet?) after the classifier: that is the wallet's state,
//! not the money's, and an output spendable by the rule stays spendable
//! while the tree catches up.
//!
//! **Placement (rule 118).** An output's state is transform-shaped: a function
//! of its row ([`TransferDetails`], defined here), the journal's locks
//! ([`InFlightSpendLocks`], derived here) and the reference rule (defined in
//! `shekyl-curve-tree`, which this crate depends on; the tree depends on
//! nothing of the wallet's). It lives with the owner of its inputs, below
//! both of its consumers: the scanner's balance and the engine's send path
//! depend on this crate, and neither could host it for the other.

use shekyl_types::{BlockCount, BlockHeight};

use crate::send_journal_block::InFlightSpendLocks;
use crate::transfer::{ReceivedOutput, TransferDetails, SPENDABLE_AGE};

/// The rule a wallet at one synced tip spends against: the tip, the
/// reference block it anchors to, and the session's reorg depth. Built once
/// per read. A walk resolves it once ([`Self::rule`], through
/// [`with_spend_rule`](crate::with_spend_rule)) and hands that rule to
/// [`TransferDetails::state`] for every row, so a balance and a build at
/// the same tip classify by the same rule.
///
/// An output is ready when its leaf is in the reference block's tree and
/// its block is the session's reorg depth deep. The tree alone makes an
/// output wait until its block is
/// [`SPENDABLE_AGE`] + 1 +
/// [`REF_ANCHOR_AGE`](shekyl_curve_tree::REF_ANCHOR_AGE) = 17 blocks deep,
/// deeper than the default depth
/// ([`MIN_REORG_DEPTH`](crate::MIN_REORG_DEPTH)), so the depth binds only
/// for a session that raised it past that: readiness is the larger of the
/// two. The depth never moves the reference block, which every wallet at a
/// tip shares; a raised depth only holds the wallet's own outputs back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendHorizon {
    tip: BlockHeight,
    reference: Option<BlockHeight>,
    reorg_depth: BlockCount,
}

/// Whether `depth` can hold an output back past the reference that sits
/// `behind` the tip. The tree admits a leaf only once its block is the
/// spendable age deep, one block has drained it, and the reference is
/// `behind` the tip. A depth no larger than that sum is already waited.
const fn tree_covers(depth: BlockCount, behind: BlockCount) -> bool {
    let covers = SPENDABLE_AGE
        .to_raw()
        .saturating_add(BlockCount::ONE.to_raw())
        .saturating_add(behind.to_raw());
    depth.to_raw() <= covers
}

impl SpendHorizon {
    /// The horizon of a wallet synced to `tip` whose session follows reorgs
    /// `reorg_depth` deep (`WalletFile::effective_max_reorg_depth`). Below
    /// [`shekyl_curve_tree::REF_ANCHOR_AGE`] the chain anchors no
    /// reference, and nothing is spendable yet.
    #[must_use]
    pub fn at_tip(tip: BlockHeight, reorg_depth: BlockCount) -> Self {
        Self::new(
            tip,
            shekyl_curve_tree::select_reference_height(tip),
            reorg_depth,
        )
    }

    /// The horizon of a spend built at `tip` that anchors to `reference`,
    /// a block the spend chose itself (a persona's spends anchor below
    /// the tree's ingested tip when the tree lags the chain), under the
    /// session's `reorg_depth`. The depth is counted from `tip`, as in
    /// [`Self::at_tip`].
    #[must_use]
    pub fn anchored(tip: BlockHeight, reference: BlockHeight, reorg_depth: BlockCount) -> Self {
        Self::new(tip, Some(reference), reorg_depth)
    }

    /// `behind` is how far `reference` sits behind `tip`. With no reference
    /// yet, the first one the chain anchors is [`REF_ANCHOR_AGE`](shekyl_curve_tree::REF_ANCHOR_AGE) behind
    /// the first tip that has one, and that is the gap the tree's wait uses.
    fn new(tip: BlockHeight, reference: Option<BlockHeight>, reorg_depth: BlockCount) -> Self {
        Self {
            tip,
            reference,
            reorg_depth,
        }
    }

    /// Which [`SpendRule`] this horizon is. The tree's wait is how far the
    /// reference sits behind the tip (the first reference the chain anchors,
    /// when it has none yet). A depth no larger than that wait cannot refuse
    /// an output the tree would already spend, so the horizon is
    /// [`SpendRule::TreeOnly`]; a raised depth is [`SpendRule::TreeAndDepth`].
    ///
    /// A walk calls this once, through [`with_spend_rule`](crate::with_spend_rule).
    /// The choice is a pure function of the three fields, so it is not
    /// stored beside them.
    #[must_use]
    pub const fn rule(self) -> SpendRule {
        let behind = match self.reference {
            Some(reference) => self.tip.saturating_sub(reference),
            None => shekyl_curve_tree::REF_ANCHOR_AGE,
        };
        if tree_covers(self.reorg_depth, behind) {
            SpendRule::TreeOnly(TreeOnly(self))
        } else {
            SpendRule::TreeAndDepth(TreeAndDepth(self))
        }
    }

    /// The synced tip this horizon is at.
    #[must_use]
    pub const fn tip(self) -> BlockHeight {
        self.tip
    }

    /// The reference block a send built at this tip anchors to, if the
    /// chain is long enough to have one.
    #[must_use]
    pub const fn reference(self) -> Option<BlockHeight> {
        self.reference
    }

    /// Whether the reference block's tree holds a leaf eligible at
    /// `eligible_height`; false before the chain anchors a reference.
    #[inline]
    fn in_tree(self, eligible_height: BlockHeight) -> bool {
        self.reference
            .is_some_and(|r| shekyl_curve_tree::in_tree_at_reference(eligible_height, r))
    }

    /// Blocks the tip must advance until an output received in block
    /// `block_height`, eligible at `eligible_height`, is
    /// [`Rule::ready`]: the later of its leaf entering the reference
    /// block's tree and its block reaching the reorg depth. Never less for
    /// a later block or eligible height.
    #[inline]
    #[must_use]
    pub fn wait(self, block_height: BlockHeight, eligible_height: BlockHeight) -> BlockCount {
        self.wait_until(self.ready_at(block_height, eligible_height))
    }

    /// Whether `block_height` has the reorg depth's blocks on top of it:
    /// `tip − block_height ≥ reorg_depth`, the depth the release cadence
    /// counts a slash final at.
    #[inline]
    fn buried(self, block_height: BlockHeight) -> bool {
        block_height.saturating_add(self.reorg_depth) <= self.tip
    }

    /// The first tip at which an output received in block `block_height`,
    /// eligible at `eligible_height`, is [`Rule::ready`]: the later of
    /// the first tip whose reference tree holds its leaf
    /// ([`shekyl_curve_tree::first_tip_holding`]) and its block plus the
    /// reorg depth.
    #[inline]
    #[must_use]
    pub fn ready_at(self, block_height: BlockHeight, eligible_height: BlockHeight) -> BlockHeight {
        shekyl_curve_tree::first_tip_holding(eligible_height)
            .max(block_height.saturating_add(self.reorg_depth))
    }

    /// Blocks the tip must advance to reach `ready_at`, a
    /// [`Self::ready_at`]; zero once it has.
    #[inline]
    #[must_use]
    pub fn wait_until(self, ready_at: BlockHeight) -> BlockCount {
        ready_at.saturating_sub(self.tip)
    }
}

/// A [`SpendHorizon`] resolved to its rule ([`SpendHorizon::rule`]).
///
/// A walk does not match this. [`with_spend_rule`](crate::with_spend_rule)
/// is the one match: it runs the walk's body under whichever arm this is,
/// and the compiler builds that body once per arm. The enum has no row
/// methods, so a walk cannot carry the choice back into its loop. A new
/// rule is a variant here, an impl of [`Rule`], and an arm of
/// [`with_spend_rule`](crate::with_spend_rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendRule {
    /// The tree's wait covers the reorg depth.
    TreeOnly(TreeOnly),
    /// A raised reorg depth can outlast the tree's wait.
    TreeAndDepth(TreeAndDepth),
}

/// What one resolved [`SpendRule`] does to a row: is an output ready, and
/// when is the soonest incoming one. Implemented by [`TreeOnly`] and
/// [`TreeAndDepth`] and by nothing else (sealed), so a walk generic over
/// it has the rule fixed for its whole loop. Per row on every balance
/// read, so each method is `#[inline]`, like
/// [`InFlightSpendLocks::contains`].
pub trait Rule: Copy + sealed::Sealed {
    /// The horizon this rule was resolved from.
    fn horizon(self) -> SpendHorizon;

    /// Whether an output received in block `block_height`, eligible at
    /// `eligible_height`, can be spent at this horizon: its leaf is in the
    /// reference block's tree and its block is the reorg depth deep.
    fn ready(self, block_height: BlockHeight, eligible_height: BlockHeight) -> bool;

    /// The value the balance keeps for one more incoming output, the least
    /// of `least` and this output's.
    fn sooner(
        self,
        least: Option<BlockHeight>,
        block_height: BlockHeight,
        eligible_height: BlockHeight,
    ) -> BlockHeight;

    /// Blocks until the soonest incoming output, the `least` value
    /// [`Self::sooner`] kept, is spendable.
    fn incoming_wait(self, least: BlockHeight) -> BlockCount;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::TreeOnly {}
    impl Sealed for super::TreeAndDepth {}
}

/// The rule when the tree's wait covers the reorg depth: an output's leaf
/// is not in the reference tree until its block is deeper than the depth,
/// so the tree alone decides. The balance keeps the least eligible height
/// and measures the wait once after the walk.
///
/// This holds for an eligible height at least the spendable age past its
/// block, which is every height [`crate::transfer::eligible_height`]
/// returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeOnly(SpendHorizon);

impl Rule for TreeOnly {
    #[inline]
    fn horizon(self) -> SpendHorizon {
        self.0
    }

    #[inline]
    fn ready(self, _block_height: BlockHeight, eligible_height: BlockHeight) -> bool {
        self.0.in_tree(eligible_height)
    }

    /// The eligible height: the least of them is the soonest.
    #[inline]
    fn sooner(
        self,
        least: Option<BlockHeight>,
        _block_height: BlockHeight,
        eligible_height: BlockHeight,
    ) -> BlockHeight {
        least.map_or(eligible_height, |held| held.min(eligible_height))
    }

    #[inline]
    fn incoming_wait(self, least: BlockHeight) -> BlockCount {
        shekyl_curve_tree::tip_blocks_until_in_tree(least, self.0.tip)
    }
}

/// The rule when a session raised its reorg depth past the tree's wait:
/// an output is ready once its leaf is in the reference tree and its
/// block is the depth deep. The balance keeps each incoming row's first
/// ready tip ([`SpendHorizon::ready_at`]), which the two waits do not let
/// the least eligible height stand for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeAndDepth(SpendHorizon);

impl Rule for TreeAndDepth {
    #[inline]
    fn horizon(self) -> SpendHorizon {
        self.0
    }

    #[inline]
    fn ready(self, block_height: BlockHeight, eligible_height: BlockHeight) -> bool {
        self.0.in_tree(eligible_height) && self.0.buried(block_height)
    }

    /// The output's first ready tip.
    #[inline]
    fn sooner(
        self,
        least: Option<BlockHeight>,
        block_height: BlockHeight,
        eligible_height: BlockHeight,
    ) -> BlockHeight {
        let at = self.0.ready_at(block_height, eligible_height);
        least.map_or(at, |held| held.min(at))
    }

    #[inline]
    fn incoming_wait(self, least: BlockHeight) -> BlockCount {
        self.0.wait_until(least)
    }
}

/// Where an unspent output stands, or that it is spent. Exactly one holds
/// for every row; [`TransferDetails::state`] decides in this precedence,
/// top first:
///
/// 1. **Spent** — confirmed evidence outranks everything else.
/// 2. **Unspendable** — received, but its leaf does not open to this
///    wallet's keys; no send can ever use it.
/// 3. **InFlight** — an in-flight send of this wallet carries it (the F14
///    lock); its value is that send's outgoing and change.
/// 4. **Incoming** — received and not yet in the reference block's tree,
///    or not yet the session's reorg depth deep.
///    [`SpendHorizon::wait`] is how many blocks until it is both.
/// 5. **Spendable** — a send could use it now.
///
/// There is no user-set hold: FCMP++ hides which outputs a spend uses, and
/// the wallet's own reservations keep built and staking-held outputs out of
/// selection (`V3_WALLET_DECISION_LOG.md`, 2026-11-15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputState {
    /// Spent on chain.
    Spent,
    /// Received but never spendable by this wallet.
    Unspendable,
    /// Carried by an in-flight send of this wallet.
    InFlight,
    /// Received; spendable once [`SpendHorizon::wait`] reaches zero.
    Incoming,
    /// A send could use it at this tip.
    Spendable,
}

/// What keeps an output out of the reference rule, or that nothing does.
///
/// [`TransferDetails::state`] is this plus the horizon. The transfer list
/// stops here: an [`Self::OnChain`] row is confirmed, whether or not it is
/// spendable yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputStanding {
    /// Spent on chain.
    Spent,
    /// Received but never spendable by this wallet.
    Unspendable,
    /// Carried by an in-flight send of this wallet.
    InFlight,
    /// Received, not spent, not locked, not unspendable. The horizon splits
    /// this into [`OutputState::Spendable`] or [`OutputState::Incoming`].
    OnChain,
}

impl TransferDetails {
    /// This output's standing given the journal's in-flight locks: the
    /// horizon-free half of the classifier (see [`OutputStanding`]).
    #[inline]
    #[must_use]
    pub fn standing(&self, locks: &InFlightSpendLocks) -> OutputStanding {
        standing_of(
            self.spent,
            self.leaf_mark.unspendable().is_some(),
            self.global_output_index,
            locks,
        )
    }

    /// This output's state under `rule`, a resolved [`SpendHorizon`], given
    /// the journal's in-flight locks: [`Self::standing`] plus
    /// [`Rule::ready`] (see the module docs and [`OutputState`] for the
    /// precedence).
    #[inline]
    #[must_use]
    pub fn state<R: Rule>(&self, rule: R, locks: &InFlightSpendLocks) -> OutputState {
        match self.standing(locks) {
            OutputStanding::Spent => OutputState::Spent,
            OutputStanding::Unspendable => OutputState::Unspendable,
            OutputStanding::InFlight => OutputState::InFlight,
            OutputStanding::OnChain if rule.ready(self.block_height, self.eligible_height) => {
                OutputState::Spendable
            }
            OutputStanding::OnChain => OutputState::Incoming,
        }
    }
}

impl ReceivedOutput {
    /// This output's standing given the journal's in-flight locks: the same
    /// classifier as [`TransferDetails::standing`], over the copied facts.
    #[inline]
    #[must_use]
    pub fn standing(&self, locks: &InFlightSpendLocks) -> OutputStanding {
        standing_of(
            self.spent,
            self.leaf_mark.unspendable().is_some(),
            self.global_output_index,
            locks,
        )
    }
}

/// The horizon-free classifier, one definition for the row and its copy.
/// `#[inline]`: the balance walk calls it once per output from another
/// crate, where a plain private function is a real call (about 15
/// instructions an output, doubling `engine_trait_bench_ledger_balance`).
#[inline]
fn standing_of(
    spent: bool,
    unspendable: bool,
    gindex: shekyl_types::GlobalOutputIndex,
    locks: &InFlightSpendLocks,
) -> OutputStanding {
    if spent {
        OutputStanding::Spent
    } else if unspendable {
        OutputStanding::Unspendable
    } else if locks.contains(gindex) {
        OutputStanding::InFlight
    } else {
        OutputStanding::OnChain
    }
}

/// Run `$body` once, under the [`SpendRule`] `$horizon` resolves to.
///
/// `$rule` is that arm ([`TreeOnly`] or [`TreeAndDepth`]). The body is
/// built once per arm, so a walk written here pays the choice once. Walks
/// enter here rather than matching [`SpendRule`], which would name the
/// choice a second time.
#[macro_export]
macro_rules! with_spend_rule {
    ($horizon:expr, |$rule:ident| $body:expr) => {
        match $crate::SpendHorizon::rule($horizon) {
            $crate::SpendRule::TreeOnly($rule) => $body,
            $crate::SpendRule::TreeAndDepth($rule) => $body,
        }
    };
}

#[cfg(test)]
#[path = "output_state_tests.rs"]
mod tests;
