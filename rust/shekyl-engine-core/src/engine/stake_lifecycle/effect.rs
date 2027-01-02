// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a step asks the owner to do, and the answers it sends out.
//!
//! An effect that acts on the world (a submit, an offer) is emitted only by
//! the step that takes the `saved` event of the record describing it
//! (`SLO-4`).

use crate::engine::daemon::synced_chain_facts::ChainAnchor;
use shekyl_engine_state::pending_post_block::{
    PendingBondPlan, PendingBondPost, PendingPostBlock, RecordKind,
};
use shekyl_engine_state::UnfundedStake;
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash};
use shekyl_units::AtomicUnits;

use super::event::{AskId, FundingId, OpeningId, RoundId, SaveSeq};
use super::state::Kind;

/// One thing the owner does after a step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Effect {
    /// Answer a user ask. Each ask is answered exactly once.
    Answer { ask: AskId, answer: Answer },
    /// Seal `record` and hand the write to a task; its outcome comes back
    /// as `S1(seq)` or `S2(seq)`.
    Save {
        seq: SaveSeq,
        record: Box<PendingPostBlock>,
    },
    /// Start the open stake's gather round.
    StartGather {
        opening: OpeningId,
        stake: UnfundedStake,
    },
    /// Have the gather look again now.
    PokeGather { opening: OpeningId },
    /// End the gather round.
    EndGather { opening: OpeningId },
    /// Start building the funding of the open stake.
    StartFunding {
        funding: FundingId,
        opening: OpeningId,
        stake: UnfundedStake,
        need: AtomicUnits,
        /// The count the stake was priced at (`G1`).
        claimed: ChainCount,
    },
    /// End a funding round; a built funding is discarded (its inputs go
    /// back to the pending-tx owner).
    EndFunding { funding: FundingId },
    /// Submit the built funding whose plan just saved.
    SubmitFunding { funding: FundingId, slot: PSlot },
    /// Ask the ledger owner; the answer comes back as `D1` or `D2`.
    Ledger { slot: PSlot, ask: LedgerAsk },
    /// `C12`: have the ledger owner record the stopped persona's serving as
    /// ended at `tip`. Nothing answers: the next tick carries the record,
    /// or asks again.
    RecordServingEnd { slot: PSlot, tip: BlockHeight },
    /// Have the persona scan record the retirement of `persona`, at `slot`,
    /// that the owner ordered: prune its rows and seal its retired record.
    /// The answer comes back as `D5`.
    RecordRetirement { slot: PSlot, persona: PCanonicalId },
    /// Ask the fates of these plans' funding sends, by slot (`D3`).
    AskFates { sends: Vec<(PSlot, TxHash)> },
    /// Resend a pending funding, `tx`, once this session.
    ResendFunding { slot: PSlot, tx: TxHash },
    /// What a load read of who serves, for the serve-persona alarm
    /// (`serving.rs`).
    ReportServing(super::serving::ServingAtLoad),
    /// The persona at `slot` ends serving for good this session.
    EndServing { slot: PSlot },
    /// Ask the reference block for a round (`D4`).
    AskReference { round: RoundId },
    /// Hand a round its reference block.
    HandReference {
        round: RoundId,
        block: super::event::ReferenceBlock,
    },
    /// Tell the funding's submit whether its re-anchored transaction saved
    /// (`F4`): it submits only after a saved one.
    RebindSaved { slot: PSlot, saved: bool },
    /// Start a proof round: the post at its due, a re-sign, or a record.
    StartRound {
        round: RoundId,
        slot: PSlot,
        what: RoundKind,
    },
    /// End a proof round; the prover skips it if it has not started.
    EndRound { round: RoundId },
    /// Submit a saved record's bytes after `delay`, the send-time
    /// dispersal (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.2): a time below one
    /// tick, so the send is not phase-locked to the sweep.
    Submit {
        slot: PSlot,
        kind: RecordKind,
        tx_bytes: Vec<u8>,
        delay: std::time::Duration,
    },
    /// Show the reader of the open stake what it waits for.
    GatherShows {
        opening: OpeningId,
        shows: GatherShows,
    },
    /// An invariant was broken: an event `step` treats as a defect. Nothing
    /// changed; the owner raises the internal-fault alarm.
    Defect { what: &'static str },
    /// A save that needs a confirmed write came back applied and
    /// unconfirmed, and the owner holds (`STAKE_LIFECYCLE.md` §6.0): staking
    /// cannot go on until the wallet's storage confirms writes, and a due
    /// bond post may be missed. The owner raises the operator's alarm.
    /// Raised once for a hold, however many writes stay unconfirmed in it.
    HoldRaised,
    /// A write was confirmed while the owner held: the alarm clears, and
    /// what the hold kept from starting is built again.
    HoldCleared,
    /// A persona is ready to retire, and the wallet's own chain holds
    /// another block where the staking scan's last verified block is
    /// (`C11`'s `Replaced`, §6.0 "Retirement"). The two disagree below the
    /// reorg depth, so no persona is retired. The owner raises the
    /// operator's alarm: once for a frontier, and again if the frontier
    /// moves and is still replaced.
    BeyondFinality { frontier: ChainAnchor },
    /// The scan's last verified block is in the wallet's chain again, or
    /// no persona waits to retire: the alarm clears.
    BeyondFinalityCleared,
}

impl Effect {
    /// Whether this effect acts on the world, as `SLO-4` names an act: a
    /// send, or the go-ahead for one. A save whose commit holds one runs
    /// it only on a confirmed write.
    pub(crate) fn is_act(&self) -> bool {
        match self {
            Self::SubmitFunding { .. } | Self::ResendFunding { .. } | Self::Submit { .. } => true,
            // The funding's submit sends once told its transaction saved.
            Self::RebindSaved { saved, .. } => *saved,
            Self::Answer { .. }
            | Self::Save { .. }
            | Self::StartGather { .. }
            | Self::PokeGather { .. }
            | Self::EndGather { .. }
            | Self::StartFunding { .. }
            | Self::EndFunding { .. }
            | Self::Ledger { .. }
            | Self::RecordServingEnd { .. }
            | Self::RecordRetirement { .. }
            | Self::AskFates { .. }
            | Self::ReportServing(_)
            | Self::EndServing { .. }
            | Self::AskReference { .. }
            | Self::HandReference { .. }
            | Self::StartRound { .. }
            | Self::EndRound { .. }
            | Self::GatherShows { .. }
            | Self::Defect { .. }
            | Self::HoldRaised
            | Self::HoldCleared
            | Self::BeyondFinality { .. }
            | Self::BeyondFinalityCleared => false,
        }
    }

    /// Whether this effect starts building a funding or a proof, which a
    /// hold keeps from starting (§6.0): the work whose save would need a
    /// confirmed write to send what it built.
    pub(super) fn starts_work(&self) -> bool {
        match self {
            Self::StartFunding { .. } | Self::StartRound { .. } | Self::ResendFunding { .. } => {
                true
            }
            Self::Answer { .. }
            | Self::Save { .. }
            | Self::StartGather { .. }
            | Self::PokeGather { .. }
            | Self::EndGather { .. }
            | Self::EndFunding { .. }
            | Self::SubmitFunding { .. }
            | Self::Ledger { .. }
            | Self::RecordServingEnd { .. }
            | Self::RecordRetirement { .. }
            | Self::AskFates { .. }
            | Self::ReportServing(_)
            | Self::EndServing { .. }
            | Self::AskReference { .. }
            | Self::HandReference { .. }
            | Self::RebindSaved { .. }
            | Self::EndRound { .. }
            | Self::Submit { .. }
            | Self::GatherShows { .. }
            | Self::Defect { .. }
            | Self::HoldRaised
            | Self::HoldCleared
            | Self::BeyondFinality { .. }
            | Self::BeyondFinalityCleared => false,
        }
    }
}

/// What an open stake shows while it is not funded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GatherShows {
    /// Every shard is held; funding waits for the owner to agree to this
    /// amount, before the padding.
    NeedsAgreement { need: AtomicUnits },
    /// The owner agreed to the amount: nothing is asked of them, and the
    /// stake gathers on to its funding.
    Agreed,
    /// An earlier stake's coins are still returning.
    FundsReturning,
    /// The last funding build failed for this reason; the stake gathers
    /// again.
    Waiting(super::event::FundingWait),
}

/// A proof round's subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RoundKind {
    /// The post's round at its due (`P3`).
    Post { plan: PendingBondPlan },
    /// The re-sign of an unsent post (`P6`), over the funding it holds.
    Resign { post: PendingBondPost },
    /// A claim, a drain or a release (`R1`), over these reserved inputs.
    Record {
        kind: Kind,
        reserved: Vec<GlobalOutputIndex>,
    },
}

/// A ledger ask (§6.0, "The ledger park").
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LedgerAsk {
    /// Record the bond of a built funding.
    RecordBond,
    /// Record the stop of a bonded persona.
    RecordStop,
    /// Retire the slot and wipe its keys.
    Retire,
}

/// The owner's answer to an ask: an owned value describing the state when
/// it answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The ask was done.
    Done(Done),
    /// The ask was refused, and nothing changed.
    Refused(Refusal),
}

/// What a done ask did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Done {
    /// `U1`: the stake is saved and its gather runs.
    Saved { opening: OpeningId },
    /// `U2`: the agreement is saved.
    Agreed,
    /// `U3`: the stake is cancelled.
    Cancelled,
    /// `U4`: the plan is withdrawn; its funding is drained next.
    Withdrawn,
    /// `U4`: the persona is stopped.
    Stopped,
    /// `U6`: this many outcomes were cleared.
    Acknowledged(usize),
}

/// Why an ask was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A stake is in flight on some persona.
    BondInFlight,
    /// The stake is not in a stage this ask acts on.
    Stage,
    /// The opening the owner saw has been replaced.
    Superseded,
    /// The amount is below what the stake needs.
    AmountCannotBond { need: AtomicUnits },
    /// The scan has no synced height yet.
    NotSynced,
    /// The save failed, or applied unconfirmed when its commit would have
    /// sent (§6.0). The owner answers it with the save's own cause.
    Persist,
    /// An earlier stake's coins are still returning.
    EndedStakeReturning,
    /// The post is signed.
    BondConfirming,
    /// The persona is exiting.
    ExitInProgress,
    /// The ledger owner refused or failed.
    Ledger,
    /// An invariant was broken; the internal-fault alarm is raised.
    InternalFault,
}
