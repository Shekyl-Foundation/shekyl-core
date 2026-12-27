// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stake before it is sent (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q2, BD-Q3,
//! §3.6): the plan the request seals, the post signed at its due block, and
//! the ended row a plan that never bonded leaves behind.
//!
//! One persona is in one stage. The transitions live here so the check a
//! replacement post must pass has one body, and so a blocked attempt records
//! its reason on the row that is actually waiting.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};

use super::{
    record_was_sent, OutcomeKind, PendingBondPost, RecordKind, StakingOutcome, UnfundedStake,
    UnsentEnding,
};
use crate::{SendEndRule, SendRecord, SendState};

/// The obligation a planned stake takes on, as the plan keeps it until it is
/// signed at its due block (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3: "the
/// holdings descriptor (the posture)", new in v15).
///
/// The persisted form of engine-core's `StakeRequest` once its shards are
/// chosen (rule 118: the state-shaped copy lives with the record that
/// persists it), carrying the holdings the bond posts at its due block.
///
/// `Debug` names the kind and never the shards: nothing that names a bond's
/// shard set is ever logged (`MARKET_STAKE_ENTRY.md` SL-D12).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum PlannedPosture {
    /// The whole-corpus backstop (`CompleteTree` holdings).
    SupportCompleteTree,
    /// A market bond over the named shards (`ShardSetCompact` holdings),
    /// chosen at the request and never swapped out (SL-D11).
    Market {
        /// The shard ids, ascending.
        shard_ids: Vec<u64>,
    },
}

impl std::fmt::Debug for PlannedPosture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SupportCompleteTree => "SupportCompleteTree",
            Self::Market { .. } => "Market(<redacted shard set>)",
        })
    }
}

/// Why a plan at or past its due block was not signed on its last attempt
/// (BD-Q3 as ruled 2026-11-26: "`in_flight` shows the reason"). Written
/// when an attempt is blocked, cleared when the plan is signed or ends.
///
/// Two classes, because they end differently. A **temporary** reason is
/// retried every tick with no limit. A **limited** reason is retried every
/// tick until the plan's maximum wait from its due block, and a plan whose
/// attempt is still blocked by one at that point ends as
/// [`PlanEnding::WaitedOut`].
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum PlanWait {
    /// Temporary: the wallet's node could not be read.
    NodeUnreachable,
    /// Temporary: the wallet's node is still synchronizing.
    NodeSyncing,
    /// Temporary: the persona scan, the curve tree or the wallet ledger is
    /// behind the chain, so the funding, the final shards or a canonical
    /// reference cannot be read yet; or the funding is not yet spendable,
    /// in the reference's tree and the session's reorg depth deep.
    WalletBehind,
    /// Limited: the fee at the live rate is above what the funding holds
    /// beyond the bond's floor.
    FeeAboveFunding,
    /// Limited: the node's reply did not match the chain the persona scan
    /// verified.
    NodeMismatch,
    /// Limited: the persona body store could not write a shard.
    StoreFailed,
    /// Limited: the post could not be assembled for a reason this wallet
    /// cannot name more closely (the cause is in the wallet's log). Limited
    /// so a plan that can never be assembled ends and its funding returns.
    AssemblyFailed,
    /// Temporary: another of this wallet's personas is serving, and only one
    /// serves at a time (`SINGLE_STAKE_ENTRY.md` SV-Q4, SV-Q6). This one
    /// begins when that one stops, however long it serves.
    PredecessorServing,
    /// Limited: the wallet's node has discarded a shard the bond owes, and
    /// its fetch of the shard from the holders failed: every holder its
    /// budget allowed was tried and none served it (`SL-D11`: at the due, a
    /// failed fetch is a limited wait).
    ShardUnavailable,
    /// Temporary: the wallet's node has discarded a shard the bond owes,
    /// and its one fetch for a connection like this wallet's is already
    /// out (IG-Q90). The next tick asks again.
    ShardFetchBusy,
    /// Limited: the wallet's node has discarded a shard the bond owes and
    /// runs without Tor, so it cannot fetch the shard from a holder until
    /// its operator turns Tor on.
    NodeTorOff,
    /// Limited: the wallet's node has discarded a shard the bond owes, and
    /// its own Tor was down, so it could not fetch the shard from a holder.
    /// No holder was at fault. The next tick asks again.
    NodeTorDown,
}

impl PlanWait {
    /// Whether this reason counts toward the plan's maximum wait.
    #[must_use]
    pub const fn is_limited(self) -> bool {
        match self {
            Self::NodeUnreachable
            | Self::NodeSyncing
            | Self::WalletBehind
            | Self::PredecessorServing
            | Self::ShardFetchBusy => false,
            Self::FeeAboveFunding
            | Self::NodeMismatch
            | Self::StoreFailed
            | Self::AssemblyFailed
            | Self::ShardUnavailable
            | Self::NodeTorOff
            | Self::NodeTorDown => true,
        }
    }
}

/// The second anchor a plan's due takes when it came due while another of
/// the wallet's personas was serving (`SINGLE_STAKE_ENTRY.md` SV-Q7, built
/// against `DEFAULT_ENTRY_GAP_WINDOW` while the question is proposed): the
/// plan waits for that persona to stop, then for a fresh draw `U[0, W]`
/// counted from the first tick that saw it stopped. A plan whose due found
/// no other persona serving has none.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum EntryGap {
    /// The plan came due while another persona served, and that persona has
    /// not been seen stopped yet.
    AwaitingDrop,
    /// The other persona was seen stopped and the gap was drawn: the plan's
    /// due is no earlier than this count. Drawn once per stop: a second
    /// sample would bias the post earlier (BD-Q2).
    Until(ChainCount),
}

/// The wait a plan takes when a shard it names is final and not yet priced:
/// consensus refuses the join until the settlement pass that prices the shard
/// (CEN-J15; `MARKET_STAKE_ENTRY.md` SL-D17). A plan whose shards were all
/// priced at the request has none.
///
/// Both fields are fixed at the request. The shard was final then, so the
/// block that closed it cannot move and neither can `from`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct AdmissionWait {
    /// The first count at which the join is admissible: the block at that
    /// height is the first that can carry it.
    pub from: ChainCount,
    /// The fresh draw `U[0, W]` the post adds to `from` when its due falls
    /// before it, so posts do not bunch at the block and name the shard that
    /// was waited on. Drawn once, as [`PendingBondPlan::draw`] is.
    pub draw: BlockCount,
}

/// One durable planned stake: the persona, the send that funds it, the
/// funding it reserves once the scan finds that send's output, and what it
/// needs to be signed at its due block (BD-Q2, BD-Q3; `SINGLE_STAKE_ENTRY.md`
/// SV-Q1). Nothing in it is signed and no byte of the bond has been sent, so
/// no bond can land from it.
///
/// The plan is sealed before its funding is sent (SV-Q2), so it starts with
/// no reserved funding: it waits until the sealed scan finds the output
/// [`Self::funding_tx`] paid to its persona, or ends
/// [`PlanEnding::Unfunded`] when that send can no longer land.
///
/// The due is not stored: it is `max(a + 1 + draw, planned_at)` on the
/// daemon-claimed count clock, where `a` is recomputed each tick from the
/// live records of the reserved funding (BD-Q2), so a reorg that moves the
/// funding moves the due with it. A plan with no reserved funding has no due.
/// [`Self::admission`] and [`Self::entry_gap`] can each move it later.
///
/// `P`-side behavioral history, like [`PendingBondPost`]: redacted `Debug`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct PendingBondPlan {
    /// The owning persona's slot ordinal.
    pub p_slot: PSlot,
    /// The persona the stake is for.
    pub persona: PCanonicalId,
    /// The obligation the bond takes on.
    pub posture: PlannedPosture,
    /// The delay draw `s ~ U[0, W]`, taken once, when the funding is signed
    /// and the plan is recorded. Never
    /// re-drawn: a second sample biases the post earlier (BD-Q2).
    pub draw: BlockCount,
    /// The daemon-claimed count when the plan was recorded: the due is never
    /// before it.
    pub planned_at: ChainCount,
    /// The principal's send that funds the persona (SV-Q1): one output, the
    /// stake amount plus the cover, to this persona.
    pub funding_tx: TxHash,
    /// The funding outputs reserved for the bond, empty until the sealed
    /// scan finds the output [`Self::funding_tx`] paid
    /// ([`PendingPostBlock::resolve_funding`](super::PendingPostBlock::resolve_funding)).
    pub funding_gindexes: Vec<GlobalOutputIndex>,
    /// The highest block the reserved funding sits in. An output missing from
    /// the persona scan's live set counts as spent only once the sealed scan
    /// has covered this block: absence from a scan that has not reached it
    /// is not a spend.
    pub funded_through: BlockHeight,
    /// Why the last attempt at or past due was not signed, if it was blocked.
    pub wait: Option<PlanWait>,
    /// The gap after another persona's stop, if the plan came due while
    /// that persona served (SV-Q7).
    pub entry_gap: Option<EntryGap>,
    /// The wait for a named shard to be priced (SL-D17).
    pub admission: Option<AdmissionWait>,
}

impl std::fmt::Debug for PendingBondPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingBondPlan(<redacted pending-plan>)")
    }
}

/// How a stake ended without a bond (BD-Q3 as ruled 2026-11-26). A persona
/// sees at most one funding and one drain, so a stake that ends without a
/// bond ends the persona: its funding is drained to the principal, its slot
/// is retired, and staking again is a new persona.
///
/// This is the drain label on [`EndedPlan`]. What the owner is told is the
/// outcome written beside it. The two are the same fact for an
/// [`UnsentEnding`]. They are not for [`Self::NeverLanded`]: a refused post
/// and a post nobody mined share this label, and the outcome keeps which.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum PlanEnding {
    /// A reserved funding output was spent by another transaction. Nothing
    /// outside the wallet can spend `P`'s outputs. Whatever is left is
    /// drained.
    SpentElsewhere,
    /// The owner withdrew the plan before it was signed.
    Withdrawn,
    /// The shards the bond owes can no longer be bonded: the wallet's node
    /// has discarded their bodies.
    Unbondable,
    /// The plan's maximum wait from its due block passed while its attempts
    /// were still blocked by a limited reason.
    WaitedOut,
    /// The send that funds the persona can no longer land (SV-Q2): its end
    /// is final on the wallet's own chain and it never confirmed, or it was
    /// never saved as dispatched. Nothing reached the persona, so there is
    /// nothing to drain, and its slot retires.
    Unfunded,
    /// A post reached its end date and no block holds it, so no block ever
    /// can. Written only by the end-date release, through
    /// [`PendingPostBlock::record_ended_stake`](super::PendingPostBlock::record_ended_stake).
    /// The outcome written with it is the end-date disposition: expired, or
    /// rejected when a daemon refused the post.
    NeverLanded,
}

/// Where a plan's funding send stands, read from the send journal
/// (SV-Q2). The block acts on it; the journal is the evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FundingFate {
    /// The send may still land: it is in flight, or its end is not final.
    Pending,
    /// The send confirmed at `height`.
    Landed {
        /// The block the send confirmed in.
        height: BlockHeight,
    },
    /// The send can no longer land.
    Unfunded,
}

impl FundingFate {
    /// The fate of a funding send from its journal row (`DAEMON_SUBMIT_VERDICT.md`
    /// §5.3's end rule, #1721's [`SendEndRule`]).
    ///
    /// A confirmed row landed. Any other row is unfunded once its end is
    /// final: the end date plus the reorg depth is behind the synced chain,
    /// and its inputs were never seen spent, since a spend flips the row to
    /// confirmed. A missing row is unfunded only when `judge_missing`: no
    /// first stake is in its foreground, so the row was never saved as
    /// dispatched (a crash before the save) or was undone by a retryable
    /// refusal, and nothing was relayed either way. With nothing scanned
    /// (`synced` is `None`) no end is final.
    #[must_use]
    pub fn of(
        row: Option<&SendRecord>,
        synced: Option<BlockHeight>,
        rule: SendEndRule,
        judge_missing: bool,
    ) -> Self {
        match row {
            Some(SendRecord {
                state: SendState::Confirmed { height },
                ..
            }) => Self::Landed { height: *height },
            Some(row) if synced.is_some_and(|synced| row.end_is_final(synced, rule)) => {
                Self::Unfunded
            }
            None if judge_missing => Self::Unfunded,
            Some(_) | None => Self::Pending,
        }
    }
}

/// A stake that ended without a bond and whose persona still holds funding
/// to drain (v15): "ended, drain owed".
/// [`PendingPostBlock::record_ended_stake`](super::PendingPostBlock::record_ended_stake)
/// writes it in the same seal that removes the plan or the post, so a crash
/// between the ending and the drain leaves a record the next open acts on,
/// never a funded persona with no record.
///
/// It reserves nothing: the drain spends exactly the plan's own funding, and
/// nothing else spends a persona that never bonded (no claim, no exit). It
/// stays until that funding is spent and the persona has no live drain, then
/// its slot is retired. A coin anyone else sent to the persona is neither
/// drained nor waited for (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct EndedPlan {
    /// The persona's slot ordinal, kept derivable until the drain is done.
    pub p_slot: PSlot,
    /// The persona whose plan ended.
    pub persona: PCanonicalId,
    /// How it ended.
    pub ending: PlanEnding,
    /// The plan's own funding: what its drain spends, and what the persona
    /// must no longer hold before its slot is retired. Empty while
    /// [`Self::awaiting_funding`] is unresolved, and for a plan whose send
    /// never landed.
    pub funding_gindexes: Vec<GlobalOutputIndex>,
    /// The highest block the persona's funding sat in when its stake ended.
    /// Its slot counts as drained only once the sealed scan has covered this
    /// block and holds none of its funding.
    pub funded_through: BlockHeight,
    /// The funding send of a plan that ended before the scan found its
    /// output (a withdrawal while it waited). Until the scan finds it or the
    /// send can no longer land, the persona may still receive it, so its
    /// slot is not judged drained.
    pub awaiting_funding: Option<TxHash>,
}

impl EndedPlan {
    /// Whether any of the plan's own funding is still in `live`, the sealed
    /// scan's unspent outputs.
    #[must_use]
    pub fn holds_funding(&self, live: &BTreeSet<GlobalOutputIndex>) -> bool {
        self.funding_gindexes.iter().any(|g| live.contains(g))
    }
}

impl std::fmt::Debug for EndedPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndedPlan")
            .field("p_slot", &"<redacted>")
            .field("persona", &"<redacted>")
            .field("ending", &self.ending)
            .field("funding_gindexes", &"<redacted>")
            .field("funded_through", &self.funded_through)
            .field("awaiting_funding", &self.awaiting_funding.is_some())
            .finish()
    }
}

/// What [`PendingPostBlock::sign_plan`](super::PendingPostBlock::sign_plan) and [`PendingPostBlock::resign_post`](super::PendingPostBlock::resign_post)
/// decided about a post signed outside the pending lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignAdmission {
    /// The signed post took the record's place.
    Signed,
    /// The plan (or the never-sent post) is gone: withdrawn or ended while
    /// the post was proved. The signed bytes are discarded unsent.
    PlanGone,
    /// A submit of the held post was attempted; it is never re-signed.
    AlreadySent,
    /// A reservation was released since the assembly read its funding.
    /// Retry from a fresh read.
    Stale,
    /// Another record reserves one of the post's inputs. Retry from a fresh
    /// read.
    InputRaced,
}

/// What [`PendingPostBlock::withdraw_plan`](super::PendingPostBlock::withdraw_plan) did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Withdrawal {
    /// The plan ended as withdrawn; its funding is drained next.
    Withdrawn(EndedPlan),
    /// The post is already signed: a signed post refuses withdrawal.
    AlreadySigned,
    /// The stake is not funded yet, so there is nothing to withdraw: the
    /// withdrawal is refused and nothing changes. A stake not yet funded is
    /// ended by `stake cancel`
    /// ([`PendingPostBlock::end_unfunded`](super::PendingPostBlock::end_unfunded)).
    NotFunded,
    /// The persona has no plan.
    NoPlan,
}

/// Where one persona's stake stands. One persona is in one stage
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.6). [`PendingPostBlock::stake_stage`](super::PendingPostBlock::stake_stage)
/// is the only scan; a new stage is a new arm, and every transition matches
/// it.
#[derive(Clone, Copy, Debug)]
pub enum StakeStage<'a> {
    /// Saved at the request; its shards are being gathered and nothing is
    /// funded.
    Unfunded(&'a UnfundedStake),
    /// Its funding is signed and recorded. The bond is not signed.
    Plan(&'a PendingBondPlan),
    /// Signed, and no submit has been attempted.
    Unsent(&'a PendingBondPost),
    /// A submit was attempted. The bytes are never replaced (BD-Q3 Rule 1).
    Sent(&'a PendingBondPost),
    /// Ended without a bond. Its funding drain is owed.
    Ended(&'a EndedPlan),
}

impl<'a> StakeStage<'a> {
    /// The persona this stage belongs to.
    #[must_use]
    pub fn persona(self) -> PCanonicalId {
        match self {
            Self::Unfunded(stake) => stake.persona,
            Self::Plan(plan) => plan.persona,
            Self::Unsent(post) | Self::Sent(post) => post.persona,
            Self::Ended(ended) => ended.persona,
        }
    }

    /// The slot this stage keeps derivable.
    #[must_use]
    pub fn p_slot(self) -> PSlot {
        match self {
            Self::Unfunded(stake) => stake.p_slot,
            Self::Plan(plan) => plan.p_slot,
            Self::Unsent(post) | Self::Sent(post) => post.p_slot,
            Self::Ended(ended) => ended.p_slot,
        }
    }

    /// The row the dispatch driver can still sign or end. An unfunded stake
    /// is the stake engine's to fund or end; a sent post and an ended plan
    /// are not waiting.
    #[must_use]
    pub fn waiting(self) -> Option<WaitingStake<'a>> {
        match self {
            Self::Plan(plan) => Some(WaitingStake::Plan(plan)),
            Self::Unsent(post) => Some(WaitingStake::Unsent(post)),
            Self::Unfunded(_) | Self::Sent(_) | Self::Ended(_) => None,
        }
    }
}

/// A stake that has not been sent: a plan, or a post no submit has touched.
/// Endings, the wait reason, and a signature touch only this.
#[derive(Clone, Copy, Debug)]
pub enum WaitingStake<'a> {
    /// Sealed at the request.
    Plan(&'a PendingBondPlan),
    /// Signed, and no submit has been attempted.
    Unsent(&'a PendingBondPost),
}

impl<'a> WaitingStake<'a> {
    /// The persona this row is for.
    #[must_use]
    pub fn persona(self) -> PCanonicalId {
        match self {
            Self::Plan(plan) => plan.persona,
            Self::Unsent(post) => post.persona,
        }
    }

    /// The funding the row reserved.
    #[must_use]
    pub fn funding_gindexes(self) -> &'a [GlobalOutputIndex] {
        match self {
            Self::Plan(plan) => &plan.funding_gindexes,
            Self::Unsent(post) => &post.funding_gindexes,
        }
    }

    /// The highest block that funding sits in.
    #[must_use]
    pub fn funded_through(self) -> BlockHeight {
        match self {
            Self::Plan(plan) => plan.funded_through,
            Self::Unsent(post) => post.funded_through,
        }
    }
}

/// An ended plan whose drain is done. Constructible only by
/// [`PendingPostBlock::drained_plans`](super::PendingPostBlock::drained_plans), so holding one is the predicate:
/// the sealed scan covers the funding block, the slot holds no live funding,
/// and no drain is in flight.
///
/// Not persisted. The actor's funded gate still refuses a slot that gained
/// funding after the read that produced this value.
#[derive(Clone, PartialEq, Eq)]
pub struct DrainedEndedPlan {
    ended: EndedPlan,
}

impl DrainedEndedPlan {
    /// The ended row the drain predicate accepted.
    #[must_use]
    pub fn ended(&self) -> &EndedPlan {
        &self.ended
    }

    /// The persona whose plan ended.
    #[must_use]
    pub fn persona(&self) -> PCanonicalId {
        self.ended.persona
    }

    /// The slot the retirement wipes.
    #[must_use]
    pub fn p_slot(&self) -> PSlot {
        self.ended.p_slot
    }
}

impl std::fmt::Debug for DrainedEndedPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("DrainedEndedPlan")
            .field(&self.ended)
            .finish()
    }
}

/// Write `wait` into `slot` when it differs. One comparison for the plan
/// and the unsent post.
fn assign_wait(slot: &mut Option<PlanWait>, wait: Option<PlanWait>) -> bool {
    if *slot == wait {
        return false;
    }
    *slot = wait;
    true
}

/// Which row [`PendingPostBlock::stake_stage`](super::PendingPostBlock::stake_stage) names. The index is the
/// scan's result, so a mutation does not scan again.
enum StakeAt {
    Unfunded,
    Plan(usize),
    Unsent(usize),
    Sent(usize),
    Ended(usize),
}

impl super::PendingPostBlock {
    /// The one scan of `persona`'s stake. A plan outranks a post, and a post
    /// outranks an ended row: the live row is what a transition acts on.
    fn locate(&self, persona: &PCanonicalId) -> Option<StakeAt> {
        if self
            .unfunded
            .as_ref()
            .is_some_and(|s| &s.persona == persona)
        {
            return Some(StakeAt::Unfunded);
        }
        if let Some(idx) = self.plans.iter().position(|p| &p.persona == persona) {
            return Some(StakeAt::Plan(idx));
        }
        if let Some(idx) = self.posts.iter().position(|p| &p.persona == persona) {
            let post = &self.posts[idx];
            return Some(if record_was_sent(post.state, post.terminal) {
                StakeAt::Sent(idx)
            } else {
                StakeAt::Unsent(idx)
            });
        }
        self.ended_plans
            .iter()
            .position(|p| &p.persona == persona)
            .map(StakeAt::Ended)
    }

    /// Where `persona`'s stake stands, if it has one.
    #[must_use]
    pub fn stake_stage(&self, persona: &PCanonicalId) -> Option<StakeStage<'_>> {
        Some(match self.locate(persona)? {
            StakeAt::Unfunded => StakeStage::Unfunded(self.unfunded.as_ref()?),
            StakeAt::Plan(idx) => StakeStage::Plan(&self.plans[idx]),
            StakeAt::Unsent(idx) => StakeStage::Unsent(&self.posts[idx]),
            StakeAt::Sent(idx) => StakeStage::Sent(&self.posts[idx]),
            StakeAt::Ended(idx) => StakeStage::Ended(&self.ended_plans[idx]),
        })
    }

    /// Stakes that have not been sent: the rows an ending, a wait, or a
    /// signature may touch.
    pub fn waiting_stakes(&self) -> impl Iterator<Item = WaitingStake<'_>> + '_ {
        self.stake_stages().filter_map(StakeStage::waiting)
    }

    /// Every stake row, in stage order: unfunded, then plans, then posts,
    /// then ended plans.
    pub fn stake_stages(&self) -> impl Iterator<Item = StakeStage<'_>> + '_ {
        let plans = self.plans.iter().map(StakeStage::Plan);
        let posts = self.posts.iter().map(|post| {
            if record_was_sent(post.state, post.terminal) {
                StakeStage::Sent(post)
            } else {
                StakeStage::Unsent(post)
            }
        });
        let ended = self.ended_plans.iter().map(StakeStage::Ended);
        let unfunded = self.unfunded.iter().map(StakeStage::Unfunded);
        unfunded.chain(plans).chain(posts).chain(ended)
    }

    /// Replace `persona`'s plan with the post signed at its due block, in one
    /// mutation (BD-Q3). Checked, because assembly runs outside the pending
    /// lock and the plan can change under it:
    ///
    /// - the plan must still be there: an owner who withdrew it while the
    ///   post was being proved wins, and the signed bytes are discarded
    ///   unsent ([`SignAdmission::PlanGone`]);
    /// - no reservation may have been released since the assembly read its
    ///   funding ([`SignAdmission::Stale`]);
    /// - the post's inputs must be free of every other record's reservation
    ///   ([`SignAdmission::InputRaced`]). The plan's own reservation does not
    ///   count against it: the post takes the plan's place.
    ///
    /// The plan's removal releases nothing (the post holds the funding in the
    /// same mutation), so the generation does not move.
    #[must_use]
    pub fn sign_plan(
        &mut self,
        mut post: PendingBondPost,
        snapshot_generation: u64,
    ) -> SignAdmission {
        let Some(idx) = self.plans.iter().position(|p| p.persona == post.persona) else {
            return SignAdmission::PlanGone;
        };
        let own = self.plans[idx].funding_gindexes.clone();
        if let Some(refused) =
            self.replacement_refused(&own, &post.funding_gindexes, snapshot_generation)
        {
            return refused;
        }
        // A post that just signed is not waiting.
        post.wait = None;
        self.plans.remove(idx);
        self.posts.push(post);
        SignAdmission::Signed
    }

    /// Replace `persona`'s signed post with one signed again at a canonical
    /// reference, iff no submit of it was ever attempted (BD-Q3 Rule 1: a
    /// post never sent may be re-signed; a sent one never is). The reservation
    /// check is [`Self::sign_plan`]'s, against the post's own reservation.
    #[must_use]
    pub fn resign_post(
        &mut self,
        mut post: PendingBondPost,
        snapshot_generation: u64,
    ) -> SignAdmission {
        let Some(idx) = self.posts.iter().position(|p| p.persona == post.persona) else {
            return SignAdmission::PlanGone;
        };
        if record_was_sent(self.posts[idx].state, self.posts[idx].terminal) {
            return SignAdmission::AlreadySent;
        }
        let own = self.posts[idx].funding_gindexes.clone();
        if let Some(refused) =
            self.replacement_refused(&own, &post.funding_gindexes, snapshot_generation)
        {
            return refused;
        }
        post.wait = None;
        self.posts[idx] = post;
        SignAdmission::Signed
    }

    /// Whether a post signed outside the lock may take `own`'s place.
    /// `None` admits it. The generation and the other records' reservations
    /// are the whole check; the caller's row is excluded because the post
    /// replaces it in the same mutation.
    fn replacement_refused(
        &self,
        own: &[GlobalOutputIndex],
        incoming: &[GlobalOutputIndex],
        snapshot_generation: u64,
    ) -> Option<SignAdmission> {
        if snapshot_generation != self.generation {
            return Some(SignAdmission::Stale);
        }
        let others: BTreeSet<GlobalOutputIndex> = self
            .reserved_gindexes()
            .into_iter()
            .filter(|g| !own.contains(g))
            .collect();
        incoming
            .iter()
            .any(|g| others.contains(g))
            .then_some(SignAdmission::InputRaced)
    }

    /// Record why `persona`'s stake was not signed on this attempt, on the
    /// plan or on the post never sent. A sent post is not waiting, and
    /// neither is an ended plan. Returns `true` when the stored reason
    /// changed (the caller seals only then).
    #[must_use]
    pub fn set_sign_wait(&mut self, persona: &PCanonicalId, wait: Option<PlanWait>) -> bool {
        match self.locate(persona) {
            Some(StakeAt::Plan(idx)) => assign_wait(&mut self.plans[idx].wait, wait),
            Some(StakeAt::Unsent(idx)) => assign_wait(&mut self.posts[idx].wait, wait),
            Some(StakeAt::Unfunded | StakeAt::Sent(_) | StakeAt::Ended(_)) | None => false,
        }
    }

    /// Record that `persona`'s plan came due while another persona served
    /// (SV-Q7): it waits for that one's stop, and any gap drawn for an
    /// earlier stop is void, because a new stop draws a new one. Only a plan
    /// takes the gap; a post never sent was signed with its onion already up.
    /// Returns `true` when the record changed.
    #[must_use]
    pub fn await_predecessor_stop(&mut self, persona: &PCanonicalId) -> bool {
        let Some(StakeAt::Plan(idx)) = self.locate(persona) else {
            return false;
        };
        let gap = &mut self.plans[idx].entry_gap;
        if *gap == Some(EntryGap::AwaitingDrop) {
            return false;
        }
        *gap = Some(EntryGap::AwaitingDrop);
        true
    }

    /// Start the gap of `persona`'s plan, which was awaiting another
    /// persona's stop and has now seen it: the due is no earlier than
    /// `until` (SV-Q7). A plan not awaiting a stop keeps what it has, so a
    /// gap is drawn once per stop. Returns `true` when the record changed.
    #[must_use]
    pub fn start_entry_gap(&mut self, persona: &PCanonicalId, until: ChainCount) -> bool {
        let Some(StakeAt::Plan(idx)) = self.locate(persona) else {
            return false;
        };
        let gap = &mut self.plans[idx].entry_gap;
        if *gap != Some(EntryGap::AwaitingDrop) {
            return false;
        }
        *gap = Some(EntryGap::Until(until));
        true
    }

    /// End `persona`'s stake without a bond, in one mutation: its plan, or its
    /// signed post if no submit of it was ever attempted, goes with its
    /// reservation; an [`EndedPlan`] takes its place until the persona's
    /// funding is drained; and the outcome is written (BD-Q3 as ruled
    /// 2026-11-26). Nothing was sent, so no bond can land and the outcome is
    /// not a sent one. `None` when the persona has neither, or its post was
    /// sent (a sent post ends at its end date, never here).
    #[must_use]
    pub fn end_plan(
        &mut self,
        persona: &PCanonicalId,
        unsent: UnsentEnding,
        at_height: BlockHeight,
    ) -> Option<EndedPlan> {
        let (ending, outcome) = unsent.parts();
        // A sent post ends at its end date. An ended plan is already ended.
        let (p_slot, funding_gindexes, funded_through, awaiting_funding) = match self
            .locate(persona)?
        {
            StakeAt::Plan(idx) => {
                let plan = self.plans.remove(idx);
                // A plan still waiting for its funding leaves the send to
                // be resolved, unless the ending is that the send failed.
                let awaiting = (plan.funding_gindexes.is_empty() && ending != PlanEnding::Unfunded)
                    .then_some(plan.funding_tx);
                (
                    plan.p_slot,
                    plan.funding_gindexes,
                    plan.funded_through,
                    awaiting,
                )
            }
            StakeAt::Unsent(idx) => {
                let post = self.posts.remove(idx);
                (
                    post.p_slot,
                    post.funding_gindexes,
                    post.funded_through,
                    None,
                )
            }
            StakeAt::Unfunded | StakeAt::Sent(_) | StakeAt::Ended(_) => return None,
        };
        let ended = EndedPlan {
            p_slot,
            persona: *persona,
            ending,
            funding_gindexes,
            funded_through,
            awaiting_funding,
        };
        self.record_ended_stake(ended.clone(), outcome, false, at_height);
        // One ending releases one reservation, so the snapshot epoch moves
        // once. A batch release moves it once for the whole batch instead.
        self.generation += 1;
        Some(ended)
    }

    /// The one write of an ended stake: the drain record and the post
    /// outcome, together. `end_plan` calls it for a stake that was never
    /// sent. The end-date release calls it for a post that did not land.
    ///
    /// Does not move the snapshot epoch. The caller does, once per ending
    /// or once for a batch of releases.
    pub(super) fn record_ended_stake(
        &mut self,
        ended: EndedPlan,
        outcome: OutcomeKind,
        sent: bool,
        at_height: BlockHeight,
    ) {
        let persona = ended.persona;
        self.ended_plans.push(ended);
        self.write_ending(StakingOutcome {
            kind: RecordKind::Post,
            persona,
            outcome,
            at_height,
            sent,
        });
    }

    /// The owner withdraws `persona`'s stake (BD-Q3 as ruled 2026-11-26):
    /// allowed at any time before the post is signed, including while the
    /// plan waits past its due block; refused once it is signed.
    #[must_use]
    pub fn withdraw_plan(&mut self, persona: &PCanonicalId, at_height: BlockHeight) -> Withdrawal {
        match self.stake_stage(persona) {
            // Signed, sent or not: the ruling refuses withdrawal once the
            // post exists. The unsent post still ends on its own terms.
            Some(StakeStage::Unsent(_) | StakeStage::Sent(_)) => Withdrawal::AlreadySigned,
            Some(StakeStage::Unfunded(_)) => Withdrawal::NotFunded,
            Some(StakeStage::Plan(_)) => {
                match self.end_plan(persona, UnsentEnding::Withdrawn, at_height) {
                    Some(ended) => Withdrawal::Withdrawn(ended),
                    None => Withdrawal::NoPlan,
                }
            }
            Some(StakeStage::Ended(_)) | None => Withdrawal::NoPlan,
        }
    }

    /// The funding sends still to be resolved: every plan's that the scan has
    /// not found, and every ended plan's that ended while it waited.
    #[must_use]
    pub fn awaiting_funding_txs(&self) -> BTreeSet<TxHash> {
        let plans = self
            .plans
            .iter()
            .filter(|plan| plan.funding_gindexes.is_empty())
            .map(|plan| plan.funding_tx);
        let ended = self
            .ended_plans
            .iter()
            .filter_map(|ended| ended.awaiting_funding);
        plans.chain(ended).collect()
    }

    /// Point `persona`'s plan at the funding send that was actually sent.
    /// A send re-proved at a fresh reference before it went out carries a
    /// new transaction id, and the plan must follow it: judged by the old
    /// id, the send it waits for has no journal row. Returns whether the
    /// plan changed.
    #[must_use]
    pub fn rebind_funding_tx(&mut self, persona: &PCanonicalId, sent: TxHash) -> bool {
        match self
            .plans
            .iter_mut()
            .find(|plan| plan.persona == *persona && plan.funding_gindexes.is_empty())
        {
            Some(plan) if plan.funding_tx != sent => {
                plan.funding_tx = sent;
                true
            }
            _ => false,
        }
    }

    /// Take up what the scan found and what the journal says about each
    /// funding send (SV-Q1, SV-Q2), in one mutation:
    ///
    /// - a plan with no reserved funding reserves the output its own send
    ///   paid once the scan finds it, and its due runs from there (BD-Q2).
    ///   Any other coin at the persona's address is left where it is
    ///   (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3);
    /// - a plan whose send can no longer land ends
    ///   [`PlanEnding::Unfunded`]: nothing reached the persona, so nothing is
    ///   drained and its slot retires;
    /// - an ended plan still waiting for its send stops waiting once the
    ///   scan finds the funding (it is drained like any other) or the send
    ///   can no longer land (there is nothing to drain). A send that landed
    ///   where the scan has not yet reached keeps it waiting: which output
    ///   to return is the scan's to say.
    ///
    /// `landed` is the sealed scan's live coins by the slot they were paid to
    /// and the transaction that paid them, each with the block it is in.
    /// Returns whether the block changed and the plans that ended.
    #[must_use]
    pub fn resolve_funding(
        &mut self,
        landed: &BTreeMap<(PSlot, TxHash), Vec<(GlobalOutputIndex, BlockHeight)>>,
        fates: &BTreeMap<TxHash, FundingFate>,
        at_height: BlockHeight,
    ) -> (bool, Vec<EndedPlan>) {
        let found = |slot: PSlot, tx: TxHash| {
            let outputs = landed.get(&(slot, tx))?;
            let through = outputs.iter().map(|(_, height)| *height).max()?;
            let gindexes = outputs.iter().map(|(gindex, _)| *gindex).collect();
            Some((gindexes, through))
        };
        let mut changed = false;
        for plan in self
            .plans
            .iter_mut()
            .filter(|p| p.funding_gindexes.is_empty())
        {
            let Some((gindexes, through)) = found(plan.p_slot, plan.funding_tx) else {
                continue;
            };
            plan.funding_gindexes = gindexes;
            plan.funded_through = through;
            changed = true;
        }
        let unfunded: Vec<PCanonicalId> = self
            .plans
            .iter()
            .filter(|plan| {
                plan.funding_gindexes.is_empty()
                    && fates.get(&plan.funding_tx) == Some(&FundingFate::Unfunded)
            })
            .map(|plan| plan.persona)
            .collect();
        let ended: Vec<EndedPlan> = unfunded
            .iter()
            .filter_map(|persona| self.end_plan(persona, UnsentEnding::Unfunded, at_height))
            .collect();
        changed |= !ended.is_empty();
        for row in &mut self.ended_plans {
            let Some(tx) = row.awaiting_funding else {
                continue;
            };
            if let Some((gindexes, through)) = found(row.p_slot, tx) {
                row.funding_gindexes = gindexes;
                row.funded_through = row.funded_through.max(through);
            } else if fates.get(&tx) != Some(&FundingFate::Unfunded) {
                continue;
            }
            row.awaiting_funding = None;
            changed = true;
        }
        (changed, ended)
    }

    /// Ended plans whose own funding is no longer live and whose persona has
    /// no live drain, judged only once the sealed scan has covered the block
    /// the funding sat in (absence from a scan short of it is not a spend),
    /// and never while the persona's funding send may still land. A coin
    /// anyone else sent to the persona does not hold its slot. Each
    /// item is a [`DrainedEndedPlan`]: the only way to mint one, so a
    /// retirement witness built from it is this predicate. The caller retires
    /// the persona durably, then [`Self::drop_retired_plans`] removes the record.
    pub fn drained_plans<'a>(
        &'a self,
        live_funding: &'a BTreeSet<GlobalOutputIndex>,
        scanned_through: Option<BlockHeight>,
    ) -> impl Iterator<Item = DrainedEndedPlan> + 'a {
        self.ended_plans
            .iter()
            .filter(move |ended| {
                ended.awaiting_funding.is_none()
                    && scanned_through.is_some_and(|s| s >= ended.funded_through)
                    && !ended.holds_funding(live_funding)
                    && !self.has_live_drain_for(&ended.persona)
            })
            .cloned()
            .map(|ended| DrainedEndedPlan { ended })
    }

    /// Remove every ended plan whose persona is durably retired: the retired
    /// record now carries the slot's retirement, so the pending record has
    /// served its purpose. Retire first, remove second, so a crash between
    /// the two leaves a record that re-fires the retirement, never a funded
    /// or unretired persona with no record. An ended plan reserves nothing,
    /// so the generation does not move.
    #[must_use]
    pub fn drop_retired_plans(&mut self, retired: &BTreeSet<PCanonicalId>) -> Vec<EndedPlan> {
        let mut out = Vec::new();
        self.ended_plans.retain(|ended| {
            if retired.contains(&ended.persona) {
                out.push(ended.clone());
                false
            } else {
                true
            }
        });
        out
    }
}

#[cfg(test)]
#[path = "plan_block_tests.rs"]
mod plan_block_tests;
