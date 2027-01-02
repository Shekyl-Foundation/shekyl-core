// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The lifecycle's state (`STAKE_LIFECYCLE.md` §4): a product of machines,
//! each with its own stages.
//!
//! Private to [`super`]. The persisted record (`PendingPostBlock`) is decoded
//! into this once, at `L1`, and this is encoded into it at every save
//! ([`super::record`]). Nothing outside the module names these types
//! (`SLO-3`).

use std::collections::BTreeMap;

use shekyl_engine_state::pending_post_block::{
    EndedPlan, PendingBondPlan, PendingBondPost, PendingPostState, RecordKind, SlashedExit,
    StakingOutcome, TerminalCause,
};
use shekyl_engine_state::UnfundedStake;
use shekyl_types::{BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;

use super::super::daemon::synced_chain_facts::ChainAnchor;
use super::super::emission_source::BondReading;
use super::event::{AskId, FundingId, OpeningId, ReleaseWait, RoundId, SaveSeq};

/// The whole state the owner holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct State {
    /// The open stake (`O`), at most one per wallet.
    pub(super) open: Open,
    /// Every persona from its plan to its retirement (`P`), by slot.
    pub(super) personas: BTreeMap<PSlot, Persona>,
    /// A persona's records (`R`), one machine per kind per persona. An
    /// absent key is `R0`.
    pub(super) records: BTreeMap<(PSlot, Kind), Record>,
    /// The wallet's own facts (`W`).
    pub(super) wallet: Wallet,
    /// The file save in flight, if one is (§6.0, "The file-save slot").
    pub(super) save: Option<SaveSlot>,
    /// The identities the next round, save, opening and funding take. Not
    /// persisted; they are unique within a session.
    pub(super) next: Counters,
    /// `L2` or `L3` arrived: every round is ended and every later delivery
    /// but a save's outcome is dropped. What is saved stays saved.
    pub(super) closed: bool,
}

/// The identities a session hands out, in order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Counters {
    pub(super) round: u64,
    pub(super) save: u64,
    pub(super) opening: u64,
    pub(super) funding: u64,
}

impl Counters {
    pub(super) fn round(&mut self) -> RoundId {
        self.round = self.round.wrapping_add(1);
        RoundId(self.round)
    }

    pub(super) fn save(&mut self) -> SaveSeq {
        self.save = self.save.wrapping_add(1);
        SaveSeq(self.save)
    }

    pub(super) fn opening(&mut self) -> OpeningId {
        self.opening = self.opening.wrapping_add(1);
        OpeningId(self.opening)
    }

    pub(super) fn funding(&mut self) -> FundingId {
        self.funding = self.funding.wrapping_add(1);
        FundingId(self.funding)
    }
}

/// The open stake (§5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Open {
    /// `O0`: no open stake.
    None,
    /// `O1`: the unfunded stake is saved and its gather round runs.
    Gathering(OpenStake),
    /// `O2`: the gather found its shards held; the funding round builds.
    Building {
        stake: OpenStake,
        funding: FundingId,
        /// The ledger owner is recording the bond (the ledger park on `O2`,
        /// §6.0). `None` until `F1`.
        park: Option<BondPark>,
    },
}

/// What the open stake is, in either stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OpenStake {
    /// The saved stake.
    pub(super) stake: UnfundedStake,
    /// This opening. A gather result and a confirm name it.
    pub(super) opening: OpeningId,
    /// The owner's agreement this session (`SL-D19`; not saved).
    pub(super) approved: bool,
    /// What the last gather pass priced the stake at, before the padding;
    /// `None` before one has. Not saved.
    pub(super) need: Option<AtomicUnits>,
}

/// The bond record the ledger owner is saving for a built funding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BondPark {
    /// The plan the funding records, saved when the ledger commits.
    pub(super) plan: PendingBondPlan,
}

/// One persona's stake (§5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Persona {
    pub(super) id: PCanonicalId,
    pub(super) stage: Stage,
    /// A ledger ask in flight for this persona (§6.0, "The ledger park").
    pub(super) park: Option<PersonaPark>,
    /// The settlement epoch of the chain the last claim round read and found
    /// nothing owed on (`NoneOwed`). This session's only: after a load the
    /// persona has no reading, and its release and drain wait for one
    /// (rule 43).
    pub(super) claims_read: Option<u64>,
    /// The persona's bond record as the last claim or release round read
    /// it (§6.0). This session's only: after a load the first claim round
    /// reads it again.
    pub(super) reading: Option<BondReading>,
    /// The block of the earliest zero reading since the record last read
    /// non-zero, which `C11` judges against the wallet's chain. This
    /// session's only, with the reading.
    pub(super) zero_kept: Option<ChainAnchor>,
    /// What the last release round's not-ready answer said to wait for;
    /// no release round starts until it lifts (`rules::release_wait_over`).
    /// This session's only: after a load the first release round reads the
    /// record again.
    pub(super) release_wait: Option<ReleaseWait>,
}

/// The stages of §5.2. `P4`, `P9` and `P15` are labels of the save slot and
/// the ledger park, not stages here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    /// `P1`: the plan is saved; the scan has not found its funding's output.
    Unresolved {
        plan: PendingBondPlan,
        /// The funding round whose submit this session runs; `None` after a
        /// load, when the send journal holds the send.
        funding: Option<FundingId>,
        /// Whether a pending funding was resent this session.
        resent: bool,
    },
    /// `P2`: the plan reserves its funding and waits for its due.
    Planned(PendingBondPlan),
    /// `P3`: the post's round runs. Resumes as `P2`.
    Proving {
        plan: PendingBondPlan,
        round: RoundId,
        /// The tip the round started at: a signed result at another tip is
        /// dropped (today `Raced`).
        started_at: ChainCount,
        /// The plan's due count, which the signed post keeps.
        due_at: ChainCount,
    },
    /// `P5`: the post is signed and saved; no submit attempted.
    Unsent(PendingBondPost),
    /// `P6`: an unsent post's reference aged; the new post's round runs.
    /// Resumes as `P5`.
    Resigning {
        post: PendingBondPost,
        round: RoundId,
        started_at: ChainCount,
    },
    /// `P7`: a submit was attempted; the bytes never change.
    Sent(SentPost),
    /// `P8`: the scan confirmed the post; the persona may serve.
    Bonded,
    /// `P10`: the stop is saved; claims are owed, then the release.
    Stopped,
    /// `P11`: the release confirmed and paid the exit keys.
    Exited,
    /// `P12`: the stake ended without a bond; its drain is owed.
    Ended(EndedPlan),
    /// `P13`: the bond was slashed to zero; the drain of the pair is owed.
    Slashed(SlashedExit),
    /// `P14`: the persona holds none of its coins; its retirement is owed.
    Drained(Drained),
}

/// A sent post and what this session heard about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SentPost {
    pub(super) post: PendingBondPost,
    /// The node's last answer this session (`N1`, `N2`, `N5`). A post marked
    /// sent has no answer yet, at its first send and after a load alike, so
    /// it is [`Heard::Unjudged`]: the next `select` offers its bytes again
    /// (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.4, "Resubmit cadence"). A post
    /// marked sent whose submit never ran (the wallet closed inside the
    /// send's dispersal delay) leaves this way after the restart. A
    /// record's answer is kept otherwise (§6.3, "At `L1`").
    pub(super) heard: Heard,
}

/// What a drained persona was, so its retirement drops the right record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Drained {
    /// An ended plan.
    Plan(EndedPlan),
    /// A slashed exit.
    Slashed(SlashedExit),
    /// A released persona: the release paid the exit keys.
    Released,
}

/// An ask in flight for a persona: the ledger's, or the persona scan's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PersonaPark {
    /// `P9`: recording the stop of a bonded persona.
    Stop { ask: AskId },
    /// `P14`: the persona scan recording the retirement the owner ordered.
    ScanRetire,
    /// `P15`: retiring the slot.
    Retire,
}

/// The three kinds of record the `R` machine holds (§5.3). A post is the
/// persona's stage, not one of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Kind {
    Claim,
    Drain,
    Release,
}

impl Kind {
    /// The kind as the outcomes and the offer book name it.
    pub(crate) const fn record_kind(self) -> RecordKind {
        match self {
            Self::Claim => RecordKind::Claim,
            Self::Drain => RecordKind::Drain,
            Self::Release => RecordKind::Release,
        }
    }
}

/// One record of a persona (§5.3). `R0` is the absent key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Record {
    /// `R1`: the round runs; its inputs are reserved here.
    Proving {
        round: RoundId,
        reserved: Vec<GlobalOutputIndex>,
    },
    /// `R3`, `R4`, `R5`: sealed and submitted.
    Sealed(Sealed),
}

/// A sealed record of any of the three kinds, and where it stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Sealed {
    pub(super) persona: PCanonicalId,
    pub(super) tx_bytes: Vec<u8>,
    /// The inputs it spends: its reservation while it lives.
    pub(super) gindexes: Vec<GlobalOutputIndex>,
    pub(super) state: PendingPostState,
    pub(super) reference_height: BlockHeight,
    pub(super) terminal: Option<TerminalCause>,
    /// What this session heard (`R3` with an answer, `R4`). `None` after a
    /// load: the record is held to its end date and never offered again.
    pub(super) heard: Option<Heard>,
}

/// The node's answer to a submit, as the session keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Heard {
    /// `N1`: the node took it; no resend (`R4`).
    Admitted,
    /// `N2`, `N5`: no judgement; the next `select` may offer it again.
    Unjudged,
}

impl Sealed {
    /// `R5`: a terminal cause is recorded.
    pub(super) fn refused(&self) -> bool {
        self.terminal.is_some()
    }
}

/// The wallet's own facts (§6.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Wallet {
    /// The serving persona (`One serving persona`, §6.6).
    pub(super) active: Option<PSlot>,
    /// How records ended.
    pub(super) outcomes: Vec<StakingOutcome>,
    /// The scan's synced height from the last tick, the spawn's snapshot
    /// first; `None` while the scan holds no block.
    pub(super) synced: Option<BlockHeight>,
    /// The daemon-claimed tip from the last tick, the spawn's snapshot first.
    pub(super) tip: ChainCount,
    /// The session's reorg depth (`max(17, depth)`), fixed at load: a plan's
    /// due waits for its funding's block to be this deep in the scan
    /// (`bond_plan::plan_due`).
    pub(super) reorg_depth: BlockCount,
    /// What the ledger held at the load for a persona the file still held a
    /// post for: its stop, or its release. The post's confirmation (`C1`)
    /// lands there, not at `P8`, so a persona the ledger stopped never
    /// serves again.
    pub(super) after_post: BTreeMap<PSlot, AfterPost>,
}

/// Where a loaded post's confirmation lands when the ledger holds more than
/// its bond.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AfterPost {
    /// `P9`: the ledger holds the persona's stop.
    Stopped,
    /// `P10`: the persona scan saw its release confirm.
    Exited,
}

/// The one file save in flight (§6.0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SaveSlot {
    pub(super) seq: SaveSeq,
    /// What runs on `S1`, and what runs on `S2`.
    pub(super) subject: super::save::Subject,
}
