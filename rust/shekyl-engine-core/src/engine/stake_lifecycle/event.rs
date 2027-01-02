// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The world events the owner admits (`STAKE_LIFECYCLE.md` §5.4), and the
//! identities that tie a result to the round, save or ask it answers.
//!
//! Every random draw a cell needs arrives in the event that needs it, drawn by
//! the owner from the OS (TABLES "How to read a cell"), so `step` draws
//! nothing and a table test replays a cell exactly.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::{PendingBondPlan, PlanWait, RecordKind};
use shekyl_engine_state::UnfundedStake;
use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};
use shekyl_units::AtomicUnits;

use crate::engine::emission_source::BondReading;
use crate::engine::pscan::end_date::StakeScan;
use crate::engine::refresh::LedgerSnapshot;

/// A user ask. The owner answers each exactly once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct AskId(pub(crate) u64);

/// A round the owner started (a gather, a funding, a proof).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RoundId(pub(crate) u64);

/// The sequence of a file save (`S1(n)`, `S2(n)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SaveSeq(pub(crate) u64);

/// One opening of the open stake. A gather result and a confirm name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OpeningId(pub(crate) u64);

/// One funding round of the open stake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct FundingId(pub(crate) u64);

/// A world event, before admission (§6.0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WorldEvent {
    /// `U1`: a stake request, its own checks passed.
    Stake { ask: AskId, stake: UnfundedStake },
    /// `U2`: the owner agrees to `amount` for the opening they saw.
    Confirm {
        ask: AskId,
        opening: OpeningId,
        amount: AtomicUnits,
    },
    /// `U3`: `stake cancel`.
    Cancel { ask: AskId },
    /// `U4`: `unstake` of the persona at `slot`.
    Unstake { ask: AskId, slot: PSlot },
    /// `U6`: clear the outcomes of `kind` through `through`.
    Acknowledge {
        ask: AskId,
        kind: RecordKind,
        through: BlockHeight,
    },
    /// `L2`: the wallet closes; rounds end.
    Close,
    /// `L3`: the owner stops.
    Shutdown,
    /// The scan swept; the gather looks again (today `ScanSwept`).
    Poke,
    /// `T1`: the persona scan's tick.
    Tick(Box<Tick>),
    /// `G1`, `G2`: the gather's result.
    Gathered {
        opening: OpeningId,
        result: GatherResult,
    },
    /// `F1`, `F2`: the funding's build.
    FundingBuilt {
        funding: FundingId,
        result: FundingBuild,
    },
    /// `F3`: the funding's submit settled.
    FundingSettled { slot: PSlot, fate: FundingSent },
    /// `F4`: the funding was re-anchored before its submit.
    FundingRebound { slot: PSlot, funding_tx: TxHash },
    /// `K1`, `K2`: a proof round's result, and the persona's bond record
    /// as a claim or a release round read it, whatever the round came to
    /// (`None` for a post's or a drain's round, or one that read none it
    /// may act on).
    Proved {
        round: RoundId,
        result: ProofResult,
        reading: Option<BondReading>,
    },
    /// `N1` to `N5`: the node's answer to a submit.
    Answered {
        slot: PSlot,
        kind: RecordKind,
        answer: NodeAnswer,
    },
    /// `S1`, `S2`: a file save's outcome.
    Saved { seq: SaveSeq, outcome: SaveOutcome },
    /// `D1`, `D2`: the ledger owner's answer to a park.
    Ledger { slot: PSlot, ok: bool },
    /// `D3`: the funding fates of the plans at `P1` and `P12`.
    Fates(BTreeMap<PSlot, FundingFateSeen>),
    /// `D5`: the persona scan's answer to a retirement the owner ordered:
    /// `recorded` once it pruned the persona's rows and sealed its retired
    /// record, `false` when it recorded nothing.
    ScanRetired { slot: PSlot, recorded: bool },
    /// `D4`: the reference block a round is anchored to.
    Reference {
        round: RoundId,
        block: ReferenceBlock,
    },
    /// `E1`: the serving lane is down (the predecessor stopped serving),
    /// with the entry gap drawn for a waiting plan.
    ServingDown { gap: BlockCount },
}

/// What a file save's write did (`S1`, `S2`). An applied write whose
/// durability is unconfirmed commits a save that does not need a confirmed
/// one, and is undone for one that does: one that sends, as a broadcast
/// requires a confirmed save, or one that stops a send (Rick, 2026-11-18
/// and 2026-11-19; `dispatch_durability.rs`'s `require_confirmed` and
/// `accept_applied`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SaveOutcome {
    /// The write is applied and confirmed durable.
    Confirmed,
    /// The write is applied, and its durability is not confirmed.
    Unconfirmed,
    /// Nothing was written: the file holds what it held.
    Failed,
}

/// The block a proof round's reference is anchored to (`D4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReferenceBlock {
    pub(crate) height: BlockHeight,
    pub(crate) hash: [u8; 32],
}

/// What a gather pass came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GatherResult {
    /// `G1`: every shard is held.
    Held {
        /// What the stake needs now, before the padding.
        need: AtomicUnits,
        /// An earlier stake's coins are still returning: a stopped persona
        /// was slashed to zero and still holds coins of its own
        /// (`stopped_drain_owed`).
        funds_returning: bool,
        /// The count the node claimed when the stake was priced: the plan's
        /// `planned_at`, the earliest its due can be.
        claimed: ChainCount,
    },
    /// `G2`: a shard has no holder.
    Unheld,
}

/// What a funding build came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FundingBuild {
    /// `F1`: built; the plan it records, its draws taken by the owner.
    Built { plan: PendingBondPlan },
    /// `F2`: the balance cannot fund it.
    Short,
    /// `F5`: the build failed for a reason that lifts, which the open stake
    /// shows while it gathers again.
    Failed { wait: FundingWait },
}

/// Why a funding build failed other than for a short balance: the closed
/// set of reasons the open stake shows (`stake_engine::open_stake`'s
/// `wait_for`). Never a string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FundingWait {
    /// The balance covers the stake, and part of it cannot be spent yet.
    BalanceNotReady,
    /// The node, the wallet's sync or its storage was not ready, for this
    /// reason.
    Blocked(PlanWait),
}

/// `F3`'s closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FundingSent {
    Sent,
    InFlight,
    NotSent,
    NotFollowed,
}

/// `D3`'s reading of one plan's funding send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FundingFateSeen {
    /// The send may still land; `resend` once a session.
    Pending,
    /// The send confirmed.
    Landed,
    /// The send can no longer land.
    Unfunded,
}

/// `K1`'s closed set and `K2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProofResult {
    /// `K1` signed: the record's bytes, proved at `reference_height`,
    /// spending `spent`, which is within the round's reservation. A claim
    /// spends some of the coins its round reserved; the seal keeps only
    /// those, so `C2` settles it once they are spent.
    Signed {
        tx_bytes: Vec<u8>,
        reference_height: BlockHeight,
        spent: Vec<GlobalOutputIndex>,
    },
    /// `K1` wait.
    Wait(PlanWait),
    /// `K1` unbondable.
    Unbondable,
    /// `K2`.
    Failed,
    /// A claim round found nothing to claim on the chain it read, in the
    /// settlement epoch `read_in`: nothing claimable, or every claimable
    /// epoch held below the claim's own fee (`ValueDeferred`). The reading
    /// claims first compares (§6.6). Only a claim's round answers it.
    NoneOwed { read_in: u64 },
    /// A release round read the persona's record and its exit is not ready,
    /// for a reason the owner schedules the next round from (Rick,
    /// 2027-01-01). Only a release's round answers it.
    NotReady(ReleaseWait),
}

/// Why a release round found the exit not ready, in the terms `step`
/// schedules the persona's next release round from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseWait {
    /// The release cooldown has not elapsed past the record's last served
    /// epoch (`None`: no pass in the cooldown's window). The next round
    /// waits for the epoch it elapses in
    /// (`shekyl_archival_retention::release_cooldown_elapsed`).
    Cooldown { last_served: Option<u64> },
    /// A pass the persona signed before it stopped serving at
    /// `served_until` can still be recorded. The next round waits for the
    /// block by which every such pass is recorded
    /// (`shekyl_archival_retention::last_passes_recorded`).
    LastPasses { served_until: BlockHeight },
    /// A cause no block lifts. Proposed to Rick, not ruled: no round starts
    /// again until a fresh reading of the record.
    Held(HeldCause),
}

/// The not-ready causes no block lifts (`ReleaseNotReady`'s names). Each
/// lifts with a fresh reading of the record, but
/// [`Self::ServingEndNotRecorded`], which lifts once the tick carries the
/// persona's serving end (`C12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeldCause {
    IntervalLogFull,
    PaysUnregisteredOutputs,
    JoinRegisteredOtherOutputs,
    ServingEndNotRecorded,
}

/// The node's answer to a submit (`owner_world/submit.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeAnswer {
    /// `N1`: admitted (broadcast, or already in the chain).
    Admitted,
    /// `N2`: unjudged (queued, retryable, ambiguous).
    Unjudged,
    /// `N3`: refused with a terminal cause.
    Refused(shekyl_engine_state::pending_post_block::TerminalCause),
    /// `N4`: refused as another persona's.
    OtherPersona,
    /// `N5`: not sent; the transport refused before the wire, or a post's
    /// onion was not confirmed at its send.
    NotSent,
}

/// `T1`: one persona-scan sweep, carrying the evidence in §5.4's order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tick {
    /// The daemon-claimed tip. The tick the scan's start loads the owner
    /// with carries the count of blocks the wallet has verified itself
    /// instead, and is never of an empty chain (`pscan/owner_feed.rs`).
    pub(crate) tip: ChainCount,
    /// The saved scan's evidence (`StakeScan::from_saved`): its frontier,
    /// every persona's unspent coin, the stakes it confirmed and the
    /// releases it matched (`C9`, `C10`: `P10` to `P11`). The end-date judge
    /// reads it for `C1`, `C2`, and `C3`; `C5`, `C7`, and `C10` read its
    /// coins and frontier.
    pub(crate) scan: StakeScan,
    /// `C6`: the personas the saved scan holds a retired record for. Each is
    /// the scan's record of a retirement the owner ordered, read back so the
    /// owner can finish one a crash interrupted. It is not chain evidence,
    /// and nothing here decides that a persona retires.
    pub(crate) retired: BTreeSet<PCanonicalId>,
    /// The wallet ledger's verified height and the hashes of its reorg
    /// window. `C11` judges a kept zero reading's depth against it
    /// ([`super::zero::slash_depth`]), and `C6` and `C7` judge the depth of
    /// the scan's last verified block against it before a retirement; the
    /// daemon's claimed tip is not used for either.
    pub(crate) ledger: LedgerSnapshot,
    /// The slots whose persona's onion the serving lane confirmed this tick,
    /// one reading per slot. A post, first sent or sent again, leaves only
    /// once its persona can be reached over Tor (`SINGLE_STAKE_ENTRY.md`
    /// SV-Q4): the post names the persona to the market.
    pub(crate) onion_up: BTreeSet<PSlot>,
    /// The slots whose persona's serving host the serving lane shows down
    /// and proven gone this tick (`ServingLane::wait_down`, no wait). A
    /// host not proven gone may still publish its onion, and is not down.
    pub(crate) serving_down: BTreeSet<PSlot>,
    /// The serving ends the ledger's staking block records, by slot: the
    /// tip a stopped persona's serving was recorded as ended at. The
    /// release's last wait is measured from it (`C12`).
    pub(crate) serving_ends: BTreeMap<PSlot, BlockHeight>,
    /// The slots the ledger's staking block holds a stop for (`C13`). A
    /// stop is the ledger's: the owner asks for one and hears it saved, and
    /// this reading is how it learns of one saved that it did not hear (a
    /// save not confirmed durable answers as refused and stays saved).
    pub(crate) stopped: BTreeSet<PSlot>,
    /// The dispersal delay of this tick's one send, drawn by the owner:
    /// uniform below the tick interval, from the OS
    /// (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.2).
    pub(crate) dispersal: std::time::Duration,
}
