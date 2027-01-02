// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The deliveries `admit` makes of a world event (`STAKE_LIFECYCLE.md`
//! §5.6, §6.0): each names one machine, and each machine's event type is the
//! set §5.6 delivers to it, so an event that never arrives is not an arm.

use std::collections::BTreeMap;

use shekyl_engine_state::pending_post_block::OutcomeKind;
use shekyl_engine_state::UnfundedStake;
use shekyl_types::{BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PSlot, TxHash};
use shekyl_units::AtomicUnits;

use super::super::bond_plan::FundingPlace;
use super::super::daemon::synced_chain_facts::ChainAnchor;
use super::super::emission_source::BondReading;
use super::effect::Refusal;
use super::event::{
    AskId, FundingBuild, FundingFateSeen, FundingId, FundingSent, GatherResult, NodeAnswer,
    OpeningId, ProofResult, ReferenceBlock, RoundId, SaveOutcome, SaveSeq,
};
use super::state::Kind;
use super::zero::SlashDepth;

/// One delivery: a machine, and its event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Delivery {
    /// The open stake (`O`).
    Open(OpenEvent),
    /// The persona at a slot (`P`).
    Persona(PSlot, PersonaEvent),
    /// A persona's record of a kind (`R`).
    Record(PSlot, Kind, RecordEvent),
    /// The wallet's own facts (`W`).
    Wallet(WalletEvent),
    /// The file-save slot.
    Saved { seq: SaveSeq, outcome: SaveOutcome },
}

impl Delivery {
    /// Whether this is a user's ask (`U1` to `U4`, `U6`). An ask is
    /// answered from the state as it stands (§6.0, "While the slot is
    /// full"): the machine refuses what the slot's save forbids, and an
    /// ask that acts saves, so it waits behind the slot like any save.
    pub(super) fn is_ask(&self) -> bool {
        matches!(
            self,
            Self::Open(
                OpenEvent::Stake { .. }
                    | OpenEvent::Confirm { .. }
                    | OpenEvent::Cancel { .. }
                    | OpenEvent::Unstake { .. }
            ) | Self::Persona(_, PersonaEvent::Unstake { .. })
                | Self::Wallet(WalletEvent::Acknowledge { .. })
        )
    }
}

/// What reaches `O` (§5.6: `U1`–`U3`, `G1`, `G2`, `F1`, `F2`, `poke`, a
/// `U4` for a persona that does not exist yet, the bond park's `D1`/`D2`,
/// `L1`–`L3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OpenEvent {
    /// `U1`. `refusal` is what the other personas' states refuse it with
    /// (TABLES §6.1), decided by `admit`.
    Stake {
        ask: AskId,
        stake: UnfundedStake,
        refusal: Option<super::effect::Refusal>,
    },
    /// `U2`.
    Confirm {
        ask: AskId,
        opening: OpeningId,
        amount: AtomicUnits,
    },
    /// `U3`, with the scan's synced height.
    Cancel {
        ask: AskId,
        synced: Option<BlockHeight>,
    },
    /// `U4` for a persona that has no stake yet.
    Unstake { ask: AskId },
    /// `L1`: start the gather of a loaded unfunded stake.
    Load,
    /// `L2`, `L3`.
    Close,
    /// `poke`.
    Poke,
    /// `G1`, `G2`, with the tip `G2`'s ending is written at.
    Gathered {
        opening: OpeningId,
        result: GatherResult,
        at: BlockHeight,
    },
    /// `F1`, `F2`, with the tip `F2`'s ending is written at.
    FundingBuilt {
        funding: FundingId,
        result: FundingBuild,
        at: BlockHeight,
    },
    /// `D1`, `D2` of the bond park.
    Ledger { ok: bool },
}

/// What reaches a persona's `P` (§5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PersonaEvent {
    /// `U4`, with the tip an ending is written at.
    /// `U4`; `refusal` is the file-save slot's (§6.0), when it has one.
    Unstake {
        ask: AskId,
        at: BlockHeight,
        refusal: Option<Refusal>,
    },
    /// `C1`: the scan confirmed the post.
    Confirmed,
    /// `C3`: the judge ended the post at its end date, with this outcome.
    /// A held post takes no event: it stays as it is.
    EndDate {
        outcome: OutcomeKind,
        at: BlockHeight,
    },
    /// `C4`: the outputs the plan's funding transaction paid its slot, as
    /// the scan holds them, and the highest block they are in.
    FundingFound {
        gindexes: Vec<GlobalOutputIndex>,
        funded_through: BlockHeight,
    },
    /// `C5`: a waiting row's funding spent elsewhere.
    SpentElsewhere { at: BlockHeight },
    /// `C6`: the scan retired the persona.
    Retired,
    /// `C7`: the persona holds none of its coins.
    NoCoins,
    /// `C10` on `P10`: the release confirmed.
    Released,
    /// `C11`: the kept zero reading, judged against the wallet's chain:
    /// the reading to keep (`None` once a reorg replaced it), and whether
    /// it is final at `at`.
    ZeroJudged {
        kept: Option<ChainAnchor>,
        verdict: SlashDepth,
        at: BlockHeight,
    },
    /// `due`: the tip, and where the scan holds each output the plan
    /// reserves. The persona judges its due, gap, wait and age from its live
    /// plan and these observations (Rick, 2027-01-01).
    Due {
        tip: ChainCount,
        funding: BTreeMap<GlobalOutputIndex, FundingPlace>,
    },
    /// `aged`: an unsent post's reference aged, at this tip.
    Aged { tip: ChainCount },
    /// `select`: this tick's one send, after `delay`, at this tip.
    Select {
        delay: std::time::Duration,
        tip: ChainCount,
    },
    /// `fates`: ask the funding fates.
    Fates,
    /// `D3`.
    Fate {
        fate: FundingFateSeen,
        at: BlockHeight,
    },
    /// `F3`.
    FundingSettled { fate: FundingSent, at: BlockHeight },
    /// `F4`.
    FundingRebound { funding_tx: TxHash },
    /// `K1`, `K2` of the persona's round, with the tip it arrived at.
    Proved {
        round: RoundId,
        result: ProofResult,
        tip: ChainCount,
        at: BlockHeight,
    },
    /// `D4` of the persona's round.
    Reference {
        round: RoundId,
        block: ReferenceBlock,
    },
    /// `N1`–`N5` for the post.
    Answered { answer: NodeAnswer },
    /// `D1`, `D2` of the persona's park.
    Ledger { ok: bool },
    /// `D5` of the persona's park.
    ScanRetired { recorded: bool },
    /// `E1`, with the entry gap drawn.
    ServingDown { gap: BlockCount, tip: ChainCount },
    /// `C12`: the stopped persona's serving host is down and its end is not
    /// recorded; record it at `tip`.
    ServingEnded { tip: BlockHeight },
    /// `C13`: the ledger holds the bonded persona's stop.
    StopSaved,
    /// `L2`, `L3`.
    Close,
}

/// What reaches a record's `R` (§5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RecordEvent {
    /// `C8`, `C9`, `C10` once §6.6 lets it start: the inputs to reserve.
    Start { reserved: Vec<GlobalOutputIndex> },
    /// `K1`, `K2`.
    Proved {
        round: RoundId,
        result: ProofResult,
        reading: Option<BondReading>,
    },
    /// `D4`.
    Reference {
        round: RoundId,
        block: ReferenceBlock,
    },
    /// `N1`–`N5`.
    Answered { answer: NodeAnswer },
    /// `C2`: every reserved input is spent.
    Settled,
    /// `C3`: the judge ended the record at its end date, with this outcome.
    EndDate {
        outcome: OutcomeKind,
        at: BlockHeight,
    },
    /// `select`: offered again, after `delay`, at this tip.
    Select {
        delay: std::time::Duration,
        tip: ChainCount,
    },
    /// `L2`, `L3`.
    Close,
}

/// What reaches `W` (§6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WalletEvent {
    /// `U6`.
    Acknowledge {
        ask: AskId,
        kind: shekyl_engine_state::pending_post_block::RecordKind,
        through: BlockHeight,
    },
}
