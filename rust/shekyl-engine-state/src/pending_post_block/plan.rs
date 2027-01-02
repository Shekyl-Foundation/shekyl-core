// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stake before it is sent (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q2, BD-Q3,
//! §3.6): the plan the request seals, the post signed at its due block, and
//! the ended row a plan that never bonded leaves behind.
//!
//! These are the saved rows and nothing else. Which stage a persona is in,
//! and every move from one to the next, is the stake lifecycle owner's
//! (`STAKE_LIFECYCLE.md` `SLO-3`).

use serde::{Deserialize, Serialize};
use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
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
/// `P`-side behavioral history, like [`PendingBondPost`](super::PendingBondPost):
/// redacted `Debug`.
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
    /// scan finds the output [`Self::funding_tx`] paid.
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
/// outcome written beside it. The two are the same fact for a stake that
/// ended before it was sent. They are not for [`Self::NeverLanded`]: a
/// refused post and a post nobody mined share this label, and the outcome
/// keeps which.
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
    /// can. Written only at a post's end date. The outcome written with it is the end-date disposition: expired, or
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
/// to drain (v15): "ended, drain owed". It is written in the same save
/// that removes the plan or the post, so a crash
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

#[cfg(test)]
#[path = "plan_block_tests.rs"]
mod plan_block_tests;
