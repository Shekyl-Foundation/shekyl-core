// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`PendingPostBlock`]: the wallet's outstanding staking records, as
//! `.wallet.pending` holds them (`ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.5,
//! discharging SP-T4 §3.1.1 pin P-2; `STAKE_LIFECYCLE.md` `SLO-3`).
//!
//! Plain data. The stake lifecycle's owner in `shekyl-engine-core` holds the
//! state and decides every move, and builds this block from its state at
//! each save ([`PendingPostBlock::from_parts`]). Nothing here changes a
//! record or says which stage a stake is in.
//!
//! A **sibling sealed block** beside the `.wallet.pscan` seal — deliberately
//! *not* a field inside `PScanState`. The pscan seal is rewritten every sweep
//! batch by the pscan task under its single-flight slot; this file is
//! written by the owner — a different writer on a different cadence. Two
//! writers racing one read-modify-seal cycle is the bug class the slot
//! exists to prevent, so each seal stays single-writer by construction.
//!
//! ## Persist-before-dispatch (the load-bearing invariant)
//!
//! No transaction bytes reach any submitter unless the saved record already
//! holds them. The owner saves a [`PendingBondPost`] carrying the **exact**
//! bound bytes before they are sent, and every send, a resend included,
//! sends the *stored* value (pin P-2), never a re-encode.
//!
//! ## Rule-118 note on the bound-bytes twin
//!
//! Engine-core's `PBoundBytes` is the transform-shaped byte↔persona pairing;
//! this block persists its state-shaped twin as `(persona, tx_bytes)` fields.
//! The re-lift into `PBoundBytes` on load happens in engine-core's assemble
//! module (the P-1 provenance boundary) — trusting our own prior seal exactly
//! as `PScanAccrual::from_state` trusts the sealed frontier.

use serde::{Deserialize, Serialize};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};

use crate::error::WalletLedgerError;

mod outcomes;
pub use outcomes::{
    end_date, every_reserved_spent, record_was_sent, Judge, Judged, LiveFunding, OutcomeKind,
    RecordKind, SealedRecord, StakingOutcome, Verdict,
};

mod plan;
pub use plan::{
    AdmissionWait, EndedPlan, EntryGap, FundingFate, PendingBondPlan, PlanEnding, PlanWait,
    PlannedPosture,
};

mod saved_outcomes;
pub use saved_outcomes::{StakingOutcomes, STAKING_OUTCOMES_BLOCK, STAKING_OUTCOMES_VERSION};

mod unfunded;
pub use unfunded::{UnfundedEnding, UnfundedStake};

mod slashed_exit;
pub use slashed_exit::SlashedExit;

/// Schema version of the durable pending-post block. **v13** gives every
/// record its end date and every ending a durable outcome
/// (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q2, WR-Q3, WR-Q4; the amendment of
/// `ARCHIVAL_BOND_POST_DELAY.md` BD-Q3 Rule 2): each of the four record kinds
/// gains `reference_height` (the FCMP++ reference its proof was built at, so
/// its end date is `reference_height + FCMP_REFERENCE_BLOCK_MAX_AGE`) and
/// `terminal` (the cause of a terminal daemon verdict, once one is seen; the
/// record is held, not removed), and the block gains `outcomes`. A
/// `(kind, persona)` has one ending, except `spent_elsewhere`, which stays
/// beside a later ending of the same pair until it is acknowledged.
/// Pre-genesis: refuse, don't
/// migrate. **v12** retypes
/// `PendingBondPost::bond_post_offset_blocks` (deleted in v15) from bare `u64` to
/// [`BlockCount`](shekyl_types::BlockCount) (height-semantics Phase 2e, C4; postcard bytes of the
/// transparent `u64` are identical; the schema type-name change still
/// bumps per rule 142). Pre-genesis: refuse, don't migrate. **v11** retypes the
/// dispatch-clock stamp fields (`anchor_t0`, `Dispatched::at`) from
/// ordinal `BlockHeight` to [`ChainCount`] (height-semantics Phase 2b;
/// postcard bytes of the transparent `u64` are identical; the schema
/// type-name change still bumps per rule 142). Pre-genesis: refuse, don't
/// migrate. **v10** renames the
/// v9 `PendingUnbond` record set to [`PendingRelease`] (the internal
/// Unbond → Release vocabulary rename; wire `BondPostKind` discriminant `2`
/// unchanged) — the terminal exit's persist-before-dispatch
/// sibling (the `submit_release` dispatch seam): a `Release` spends `P`-funding
/// inputs, so all of its input gindexes must be reserved durably **before**
/// the bytes reach any submitter, exactly as a drain reserves its inputs. It
/// is deliberately NOT a [`PendingBondPost`]: the exit draws no decorrelation
/// offset (its trigger — a cooldown expiring — is already public), so it must
/// not enter WI-3's due-check/dispatch plan, and its confirmation observable
/// is reservation-shaped (its reserved inputs are gone) rather than a
/// pscan bond-post match. **v8** adds
/// the persisted `generation` reservation-release counter (see its field
/// docs): release-then-reseal races are invisible to the set-union check, so
/// the seal compares against the count the assembly snapshotted. **v6** REMOVES
/// `PendingBondPost::entry_offset_blocks` — the offset for a second entry-seam
/// event that does not exist: at entry only the bond post is attributable, so
/// there was never an entry event to schedule against it
/// (`ARCHIVAL_FIREWALL_GATE6.md` §10.12 pass-4 (d) + method note 8). The field
/// carried no dispatch decision — `due` was always
/// `anchor_t0 + bond_post_offset_blocks` — so nothing is lost with it. **v7**
/// removes dead fields (SA-4 dead persisted-field sweep, rule-15): the
/// unread `p_slot` ordinal from [`PendingEmissionClaim`] and [`PendingDrain`]
/// (every path keys on `persona`, `PCanonicalId`) and the unread
/// `claimed_epochs` from [`PendingEmissionClaim`] (the sealed tx bytes bind
/// the epochs; the dedup is per-persona, not per-epoch). Reopen: a
/// per-epoch or per-slot pending-post reader that `persona` + the sealed
/// bytes cannot serve. **v5**
/// adds the [`PendingDrain`] record set — the F-D2 drain's
/// persist-before-dispatch sibling (DS-PR-1): a drain spends `P`-funding
/// inputs, so all of its input gindexes must be reserved durably **before** the
/// bytes reach any submitter, exactly as a bond post reserves its funding.
/// **v4** adds the
/// [`PendingEmissionClaim`] record set — the emission-claim sibling of the
/// bond post's persist-before-dispatch discipline (CB-3 dispatch seam): the
/// claim's fee-gindex reservation and claimed-epoch dedup facts must exist
/// durably **before** the bytes reach any submitter. **v3** domain-newtypes
/// `funding_gindexes` as [`GlobalOutputIndex`] (WI-2 orchestrator carrier;
/// postcard-transparent). **v2** is the WI-3
/// dispatch shape: v1's JoinMarket-only record plus the
/// [`PendingPostState::Dispatched`] arm (`ARCHIVAL_BOND_WI3_DISPATCH.md`
/// §3.3). Any field addition / removal / renaming bumps this; loads that see
/// a different version **refuse rather than migrate** — pre-genesis, a v4
/// seal under a v5 binary fails closed and the operator re-assembles
/// (rule 15).
/// **v14** appends [`TerminalCause::ConsensusRule`] with its row (the flip,
/// 2026-10-29).
/// **v15** signs the stake at its due block (`ARCHIVAL_BOND_POST_DELAY.md`
/// BD-Q2, BD-Q3, ruled 2026-10-16; how a plan ends, ruled 2026-11-26): the
/// request seals a [`PendingBondPlan`] (posture, draw, request count,
/// reservation, wait reason) and no bytes; a plan that ends without a bond
/// becomes an [`EndedPlan`] until its persona's funding is drained;
/// [`PendingBondPost`] loses `bond_post_offset_blocks` and `anchor_t0` (the
/// due is the plan's, recomputed from the funding) and gains `posture` and
/// `wait` (why a post never sent could not be signed again);
/// [`OutcomeKind`] gains `Withdrawn`, `Unbondable` and `WaitedOut`.
/// **v16** puts the same wait reason on a post never sent
/// ([`PendingBondPost::wait`]), so a blocked re-sign shows it. A file
/// sealed at v15 has no such field and is refused.
/// **v17** removes `PlanWait::NodeNotLocal`: a wallet's node is this
/// computer or an enrolled channel, never a plaintext address that could be
/// another host (`RPC_CHANNEL.md` RT-W12 D1), so no fill waits on it. The
/// reasons after it move up one index, and a v16 file is refused.
/// **v18** seals a plan before its funding is sent
/// (`SINGLE_STAKE_ENTRY.md` SV-Q1, SV-Q2): [`PendingBondPlan`] gains
/// `funding_tx` and starts with no reserved funding, [`EndedPlan`] gains
/// `awaiting_funding`, [`PlanEnding`] and [`OutcomeKind`] gain
/// `Unfunded`, [`PlanWait`] gains `PredecessorServing` (SV-Q4: a due
/// stake waits while another persona serves), and [`PendingBondPlan`]
/// gains `entry_gap` (SV-Q7: the gap after that persona's stop). A v17
/// file is refused.
/// **v19** gives a due stake the three ways the node's handoff of a
/// discarded shard can fail (`MARKET_STAKE_ENTRY.md` `SL-D11`, `SL-D18`):
/// [`PlanWait`] gains `ShardUnavailable`, `ShardFetchBusy` and
/// `NodeTorOff`. A v18 file is refused.
/// **v20** tells the node's own Tor being down apart from holders that did
/// not serve the shard (`MARKET_STAKE_ENTRY.md` `SL-D18`): [`PlanWait`]
/// gains `NodeTorDown`. A v19 file is refused.
/// **v21** renames [`PendingEmissionClaim`]'s reservation to
/// `spent_gindexes`: a claim spends the persona's two coins, the backing
/// among them (`MARKET_STAKE_ENTRY.md` SL-D13), so it reserves both. It also
/// gives [`EndedPlan`] its plan's `funding_gindexes`: its drain spends those
/// and nothing else at the persona's address (condition 3). A v20 file is
/// refused.
/// **v22** gives [`PlanEnding`] `NeverLanded`: a post that reaches its end
/// date without landing leaves an [`EndedPlan`], so its funding is drained
/// to the principal. A v21 file is refused.
/// **v23** lets a plan wait for a named shard to be priced
/// (`MARKET_STAKE_ENTRY.md` SL-D17): [`PendingBondPlan`] gains `admission`,
/// the first count its join is admissible at and the fresh draw taken from
/// it. A v22 file is refused.
/// **v24** saves a stake before it is funded (`MARKET_STAKE_ENTRY.md`
/// SL-D11): the block gains `unfunded`, the one stake whose shards are being
/// gathered, and [`OutcomeKind`] gains `Cancelled`, `Unheld` and
/// `BalanceShort`, the ways it ends with nothing set aside. The endings leave
/// the block for their own file ([`StakingOutcomes`]), and the file exists
/// only while it holds a live entry ([`PendingPostBlock::has_live_entry`]). A
/// v23 file is refused.
/// **v25** saves the finding that a stopped persona's bond was slashed to
/// zero (`MARKET_STAKE_ENTRY.md` SL-D13, "A fully slashed persona exits with
/// no release"): the block gains `slashed_exits`, each a [`SlashedExit`]
/// kept until its persona's drain is done and its slot retired. A v24 file
/// is refused.
/// **v26** (2026-12-27): a persona's id is framed under the network's name
/// (`archival-p-id-v2`), so every persona id the block holds is another
/// value in the same layout. A v25 file is refused.
/// Pre-genesis: refuse, don't migrate.
pub const PENDING_POST_VERSION: u32 = 26;

/// The block's name in a version refusal, which is how a caller tells the
/// pending file from the wallet's other files.
pub const PENDING_POST_BLOCK: &str = "pending_post_block";

/// Dispatch state of a pending record. A signed bond post is saved
/// [`Self::Pending`] and becomes [`Self::Dispatched`] in the save before
/// its first send (seal-before-send, WI-3 §3.3); a claim, a drain and a
/// release are saved already [`Self::Dispatched`]. The stake lifecycle's
/// owner makes each move and counts the attempts.
///
/// There is deliberately **no persisted `Confirmed` arm**: confirmation
/// *removes* the record (§3.5) — retirement and reservation release are one
/// atomic seal, so a live record always means a live reservation.
///
/// **Removal-ordering contract (binding on the GF-7 dispatch driver):** a
/// record's durable removal must not become visible before the
/// match-bearing pscan-state seal that justified it is itself durable — the
/// live record is the bridge the open-time phantom `bonded_slots` GC relies
/// on across the scan lag (see `shekyl-engine-core`'s
/// `reconcile_phantom_bonded_slots`); removing it first opens a crash
/// window where a real on-chain bond is GC'd as a phantom.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum PendingPostState {
    /// Assembled and sealed; not yet handed to any submitter.
    Pending,
    /// Sealed as dispatched **before** the first network send
    /// (seal-before-send): a crash after this seal resumes as "maybe sent",
    /// which is safe because every resend is byte-identical (pin P-2).
    Dispatched {
        /// Claimed chain **count** the due-check fired against at the first
        /// send (WI-3 R2-1 clock; not an ordinal).
        at: ChainCount,
        /// Total send attempts (first send inclusive); bumped on every
        /// byte-identical resubmit, bounded by the record's end date.
        attempts: u32,
    },
}

/// The name of a consensus row the daemon refused under, as the wire
/// carries it (`"CEN-J15"`), small enough to travel inside a `Copy` kind
/// and to persist in a [`TerminalCause`] (v14).
/// A name longer than the buffer is not a row this wallet can name, and
/// the mapping treats the cause as unrecognised rather than truncate.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, postcard_schema::Schema)]
pub struct CenRowName {
    bytes: [u8; CenRowName::CAPACITY],
    len: u8,
}

impl CenRowName {
    /// The longest row name carried whole (`CEN-J15` is seven bytes).
    pub const CAPACITY: usize = 16;

    /// `name` if it fits whole and is ASCII; `None` otherwise.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        if name.is_empty() || name.len() > Self::CAPACITY || !name.is_ascii() {
            return None;
        }
        let mut bytes = [0u8; Self::CAPACITY];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Some(Self {
            bytes,
            len: u8::try_from(name.len()).expect("CAPACITY fits a u8"),
        })
    }

    /// The row name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).expect("ASCII at parse")
    }
}

impl core::fmt::Debug for CenRowName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::fmt::Display for CenRowName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The cause of a terminal daemon verdict, as the pending record keeps it.
///
/// The persisted twin of engine-core's `TerminalErrorKind`, which this crate
/// cannot name (rule 118: the state-shaped copy lives with the record that
/// persists it). Engine-core converts into it; a cause that conversion does
/// not know becomes [`Self::Unrecognized`], so a future engine-side variant
/// can never fail to persist.
///
/// A recorded cause never ends a record (BD-Q3 Rule 2): the chain decides at
/// the end date. It decides only what the outcome says if the record did not
/// land, and it stops further sends.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum TerminalCause {
    /// An input was already spent on the chain the daemon saw.
    DoubleSpend,
    /// The fee was below the daemon's relay floor.
    FeeTooLow,
    /// The daemon found the transaction structurally invalid.
    Malformed,
    /// The daemon gave a cause this wallet build does not know.
    Unrecognized,
    /// A refusal pre-flip daemons gave: the C++ commit step could not
    /// hold a JoinMarket bond post. Nothing produces it; a record sealed
    /// before the flip may still carry it, so the variant and its index
    /// stay.
    JoinMarketUnsupported,
    /// A consensus row refused the post against the chain when the pool
    /// committed it (`RejectCause::ConsensusRule`, RPC 3.63): the bytes are
    /// sound and the chain decided. `row` is the row as the daemon named it
    /// (`"CEN-J15"`), kept so the record can say why to its end date. v14.
    ConsensusRule {
        /// The row, as the daemon named it.
        row: CenRowName,
    },
}

/// One durable pending bond post: the bytes signed at the plan's due block,
/// bound to their persona, and the funding reservation they hold.
///
/// Every field is `P`-side behavioral history (persona, funding placement) —
/// the same class as the pscan state's persona-history rows — so the type
/// carries the redacted-`Debug` discipline (contents *and* count at the
/// block level).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct PendingBondPost {
    /// The owning persona's slot ordinal.
    pub p_slot: PSlot,
    /// The persona the transaction bytes are bound to — must match the
    /// binding engine-core's `PBoundBytes` carries when the record is
    /// re-lifted for dispatch.
    pub persona: PCanonicalId,
    /// The fully-assembled, signed, wire-encoded transaction bytes — the
    /// value itself, per pin P-2: retries re-send these stored bytes.
    pub tx_bytes: Vec<u8>,
    /// The obligation the bytes post, kept so a post never sent can be
    /// signed again at a canonical reference (BD-Q3 Rule 1).
    pub posture: PlannedPosture,
    /// The plan's due count when it was signed. A post never sent whose
    /// re-sign stays blocked for a limited reason past the plan's maximum
    /// wait from this count ends as its plan would have.
    pub due: ChainCount,
    /// The highest block the funding it spends sits in (see
    /// [`PendingBondPlan::funded_through`]).
    pub funded_through: BlockHeight,
    /// Global output indexes of the funding outputs this post spends — the
    /// reservation set: funding selection excludes these while the post is
    /// live (`ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.2 rule 1).
    pub funding_gindexes: Vec<GlobalOutputIndex>,
    /// Dispatch state (WI-2: always [`PendingPostState::Pending`]).
    pub state: PendingPostState,
    /// The height of the FCMP++ reference the bytes were proved against. The
    /// record's end date is [`end_date`] of it (WR-Q3).
    pub reference_height: BlockHeight,
    /// The cause of a terminal daemon verdict, once one is seen. The record
    /// is held to its end date regardless (BD-Q3 Rule 2); this only stops
    /// further sends and names the outcome.
    pub terminal: Option<TerminalCause>,
    /// Why the last re-sign was blocked, when no submit has been attempted.
    /// A sent post carries none: it is no longer waiting to be signed.
    /// Cleared when the post is signed again.
    pub wait: Option<PlanWait>,
}

impl std::fmt::Debug for PendingBondPost {
    /// **Redacted on purpose** — a pending post is a row of `P`'s imminent
    /// on-chain activity (persona, timing plan, funding placement); rendering
    /// it through a log / error / `{:?}` path is exactly the off-chain
    /// correlation the firewall exists to prevent.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingBondPost(<redacted pending-post>)")
    }
}

/// One durable pending **emission claim**: the assembled, signed,
/// wire-encoded claim bytes bound to their persona, the reservation they
/// hold, and the epochs they claim — sealed **before** dispatch (the CB-3
/// seam's persist-before-dispatch, pin P-2's sibling: retries re-send these
/// stored bytes, and the reservation/dedup facts exist durably before any
/// network send).
///
/// A live claim record means its `spent_gindexes` are reserved (no post,
/// release, drain or second claim can spend them) and the persona has a
/// claim in flight: the epoch-dedup is the **one-live-claim-per-persona**
/// refusal, because a second claim while one is live would
/// re-derive and re-claim the same epochs by construction — the sealed tx
/// bytes already bind the exact claimed epochs, so no separate epoch list
/// need be persisted. Retirement (confirmation observe / terminal reject)
/// is the claim dispatch driver's slice, mirroring WI-3's bond retire.
///
/// Same redacted-`Debug` class as [`PendingBondPost`]: persona, funding
/// placement, and claim timing are `P`-side behavioral history.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct PendingEmissionClaim {
    /// The persona the claim bytes are bound to. Keyed on throughout — the
    /// owning slot ordinal
    /// is not persisted separately (SA-4: it had no reader; the persona is
    /// the identity every path uses).
    pub persona: PCanonicalId,
    /// The fully-assembled, signed, wire-encoded claim bytes — the value
    /// itself: retries re-send these stored bytes, never a re-encode.
    pub tx_bytes: Vec<u8>,
    /// Global output indexes of the persona's two coins the claim spends,
    /// the backing included — the reservation this claim holds while live.
    pub spent_gindexes: Vec<GlobalOutputIndex>,
    /// Dispatch state — same lifecycle as the bond post's.
    pub state: PendingPostState,
    /// The height of the FCMP++ reference the bytes were proved against:
    /// both coins' membership paths are assembled against it (see
    /// [`PendingBondPost::reference_height`]).
    pub reference_height: BlockHeight,
    /// A terminal verdict's cause, once seen (see [`PendingBondPost::terminal`]).
    pub terminal: Option<TerminalCause>,
}

impl std::fmt::Debug for PendingEmissionClaim {
    /// Redacted for the same reason as [`PendingBondPost`].
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingEmissionClaim(<redacted pending-claim>)")
    }
}

/// One durable pending **`P`→principal drain** (F-D2 / DS-PR-1): the
/// assembled, signed, wire-encoded drain bytes bound to their persona and the
/// funding reservation they hold — sealed **before** dispatch (the DS-PR-2
/// drain-dispatch seam's persist-before-dispatch, the claim/bond sibling: a
/// retry re-sends these stored bytes, and the reservation exists durably
/// before any network send).
///
/// A drain spends every one of its funding inputs, so `funding_gindexes` is
/// the whole input set and the whole reservation. It carries no `claimed_epochs`: a drain is a
/// value-out crossing, not an epoch claim, so there is no epoch-dedup fact.
/// A live drain record means those gindexes are reserved: no post, claim,
/// release or second drain can spend an in-flight input.
///
/// Same redacted-`Debug` class as [`PendingBondPost`]: persona, funding
/// placement, and drain timing are `P`-side behavioral history.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct PendingDrain {
    /// The persona the drain bytes are bound to. Keyed on throughout; the
    /// owning slot ordinal is
    /// not persisted separately (SA-4: it had no reader).
    pub persona: PCanonicalId,
    /// The fully-assembled, signed, wire-encoded drain bytes — the value
    /// itself: retries re-send these stored bytes, never a re-encode.
    pub tx_bytes: Vec<u8>,
    /// Global output indexes of the funding outputs this drain spends — the
    /// reservation this drain holds while live. A drain spends *all* its
    /// inputs (no proven-not-spent backing), so this is the full input set.
    pub funding_gindexes: Vec<GlobalOutputIndex>,
    /// Dispatch state — same lifecycle as the bond post's / claim's.
    pub state: PendingPostState,
    /// The height of the FCMP++ reference the bytes were proved against
    /// (see [`PendingBondPost::reference_height`]).
    pub reference_height: BlockHeight,
    /// A terminal verdict's cause, once seen (see [`PendingBondPost::terminal`]).
    pub terminal: Option<TerminalCause>,
}

impl std::fmt::Debug for PendingDrain {
    /// Redacted for the same reason as [`PendingBondPost`].
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingDrain(<redacted pending-drain>)")
    }
}

/// One durable pending **`Release` exit** (gate-4 §3.5 / the `submit_release`
/// dispatch seam): the assembled, signed, wire-encoded exit bytes bound to
/// their persona and the funding reservation they hold — sealed **before**
/// dispatch (persist-before-dispatch, the drain's sibling: a retry re-sends
/// these stored bytes, and the reservation exists durably before any network
/// send).
///
/// Like [`PendingDrain`] (and unlike a claim's proven-not-spent backing), an
/// exit **spends every one of its funding inputs**, so `funding_gindexes` is
/// the whole input set and the whole reservation — the released bond
/// collateral is a *debit term inside the tx*, not an input with a gindex. It
/// carries no timing plan: the exit deliberately draws no decorrelation
/// offset (the event it follows — a release cooldown expiring — is already
/// public on-chain), which is why this is not a [`PendingBondPost`] and never
/// enters WI-3's due-check. A live release record means those gindexes are
/// reserved and the persona has its one terminal exit in flight.
///
/// Same redacted-`Debug` class as [`PendingBondPost`]: persona, funding
/// placement, and exit timing are `P`-side behavioral history.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct PendingRelease {
    /// The persona the exit bytes are bound to. Keyed on throughout.
    pub persona: PCanonicalId,
    /// The fully-assembled, signed, wire-encoded exit bytes — the value
    /// itself: retries re-send these stored bytes, never a re-encode.
    pub tx_bytes: Vec<u8>,
    /// Global output indexes of the funding outputs this exit spends — the
    /// reservation this exit holds while live (the full input set; the
    /// released collateral is a debit term, not an input).
    pub funding_gindexes: Vec<GlobalOutputIndex>,
    /// Dispatch state — same lifecycle as the drain's.
    pub state: PendingPostState,
    /// The height of the FCMP++ reference the bytes were proved against
    /// (see [`PendingBondPost::reference_height`]).
    pub reference_height: BlockHeight,
    /// A terminal verdict's cause, once seen (see [`PendingBondPost::terminal`]).
    pub terminal: Option<TerminalCause>,
}

impl std::fmt::Debug for PendingRelease {
    /// Redacted for the same reason as [`PendingBondPost`].
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingRelease(<redacted pending-release>)")
    }
}

/// The wallet's outstanding staking records: what `.wallet.pending` holds,
/// and beside it how the ones that ended did ([`StakingOutcomes`]), which is
/// its own sealed file.
///
/// The two are one value in memory, so a transition that ends a record and
/// writes its ending is one mutation. On disk they part, because they live
/// for different lengths: the pending file exists only while it holds a live
/// entry ([`Self::has_live_entry`]), and a wallet of another version refuses
/// it; an ending is history, and never stands in the way of an open
/// (Rick, 2026-12-19).
///
/// `Debug` is hand-written to redact the posts (contents and count) — the
/// number of in-flight posts alone is `P`-activity volume.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingPostBlock {
    /// Per-block schema version — [`PENDING_POST_VERSION`] on construction,
    /// version-gated on load.
    version: u32,
    /// Saved as zero and read by nothing: the stake lifecycle's owner holds
    /// one reserved set in one turn, so no save races an assembly's read.
    generation: u64,
    /// The stake whose shards are being gathered, with nothing funded yet
    /// (v24). One per wallet.
    unfunded: Option<UnfundedStake>,
    /// The live planned stakes, not yet signed (v15). A persona holds at
    /// most one plan or one post, never both: signing replaces the plan
    /// with the post in one mutation.
    plans: Vec<PendingBondPlan>,
    /// Plans that ended without a bond and whose persona's funding is still
    /// being drained (v15). Reserves nothing.
    ended_plans: Vec<EndedPlan>,
    /// Stopped personas found slashed to zero whose drain or retirement is
    /// still owed (v25). Reserves nothing.
    slashed_exits: Vec<SlashedExit>,
    /// The live pending posts. At most one per persona at genesis
    /// (JoinMarket-only; the assemble path refuses a second — `ARCHIVAL_BOND_WI2_ASSEMBLY.md`
    /// §3.5 "one live post per persona").
    posts: Vec<PendingBondPost>,
    /// The live pending emission claims. At most one per persona (the
    /// claim seam refuses a second — a live claim is the in-flight
    /// epoch-dedup fact).
    claims: Vec<PendingEmissionClaim>,
    /// The live pending `P`→principal drains. At most one per persona (the
    /// drain seam refuses a second — a live drain reserves the inputs a
    /// second would race for).
    drains: Vec<PendingDrain>,
    /// The live pending terminal `Release` exits. At most one per persona
    /// (the exit seam refuses a second — the exit debits the record's whole
    /// bonded total, so a second is doomed by construction).
    releases: Vec<PendingRelease>,
    /// How records ended ([`StakingOutcomes`]).
    outcomes: Vec<StakingOutcome>,
}

/// What `.wallet.pending` holds: [`PendingPostBlock`] without its endings,
/// field for field in this order.
#[derive(Serialize, Deserialize, postcard_schema::Schema)]
pub(crate) struct PendingPostBody {
    version: u32,
    generation: u64,
    unfunded: Option<UnfundedStake>,
    plans: Vec<PendingBondPlan>,
    ended_plans: Vec<EndedPlan>,
    slashed_exits: Vec<SlashedExit>,
    posts: Vec<PendingBondPost>,
    claims: Vec<PendingEmissionClaim>,
    drains: Vec<PendingDrain>,
    releases: Vec<PendingRelease>,
}

/// What [`PendingPostBlock`] holds, as plain data: the stake owner decodes
/// the block into this once and builds the block from it at every save
/// (`STAKE_LIFECYCLE.md` `SLO-3`). It decides nothing.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PendingPostParts {
    /// The stake whose shards are being gathered, with nothing funded yet.
    pub unfunded: Option<UnfundedStake>,
    /// The live planned stakes, not yet signed.
    pub plans: Vec<PendingBondPlan>,
    /// Plans that ended without a bond, their drain owed.
    pub ended_plans: Vec<EndedPlan>,
    /// Personas slashed to zero, their drain or retirement owed.
    pub slashed_exits: Vec<SlashedExit>,
    /// The live pending posts.
    pub posts: Vec<PendingBondPost>,
    /// The live pending emission claims.
    pub claims: Vec<PendingEmissionClaim>,
    /// The live pending drains.
    pub drains: Vec<PendingDrain>,
    /// The live pending releases.
    pub releases: Vec<PendingRelease>,
    /// How records ended.
    pub outcomes: Vec<StakingOutcome>,
}

impl std::fmt::Debug for PendingPostParts {
    /// Redacted as [`PendingPostBlock`] is.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingPostParts(<redacted>)")
    }
}

impl PendingPostBlock {
    /// The block holding `parts`, at this build's version.
    #[must_use]
    pub fn from_parts(parts: PendingPostParts) -> Self {
        let PendingPostParts {
            unfunded,
            plans,
            ended_plans,
            slashed_exits,
            posts,
            claims,
            drains,
            releases,
            outcomes,
        } = parts;
        Self {
            version: PENDING_POST_VERSION,
            generation: 0,
            unfunded,
            plans,
            ended_plans,
            slashed_exits,
            posts,
            claims,
            drains,
            releases,
            outcomes,
        }
    }

    /// What the block holds.
    #[must_use]
    pub fn into_parts(self) -> PendingPostParts {
        let Self {
            version: _,
            generation: _,
            unfunded,
            plans,
            ended_plans,
            slashed_exits,
            posts,
            claims,
            drains,
            releases,
            outcomes,
        } = self;
        PendingPostParts {
            unfunded,
            plans,
            ended_plans,
            slashed_exits,
            posts,
            claims,
            drains,
            releases,
            outcomes,
        }
    }
}

impl std::fmt::Debug for PendingPostBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPostBlock")
            .field("version", &self.version)
            // Redacted like the record collections, and for the same reason
            // this type already gives above: a count IS `P`-activity volume.
            // This one is a lifetime total of settled records, so it is
            // strictly more telling than the in-flight count the doc names.
            // The field is kept so a reader can see the guard exists.
            .field("generation", &"<redacted release count>")
            .field("unfunded", &"<redacted unfunded-stake>")
            .field("plans", &"<redacted pending-plans>")
            .field("ended_plans", &"<redacted ended-plans>")
            .field("slashed_exits", &"<redacted slashed-exits>")
            .field("posts", &"<redacted pending-posts>")
            .field("claims", &"<redacted pending-claims>")
            .field("drains", &"<redacted pending-drains>")
            .field("releases", &"<redacted pending-releases>")
            .field("outcomes", &"<redacted outcomes>")
            .finish()
    }
}

impl Default for PendingPostBlock {
    fn default() -> Self {
        Self::empty()
    }
}

impl PendingPostBlock {
    /// A fresh block with no pending posts, claims, drains, or releases.
    pub fn empty() -> Self {
        Self {
            version: PENDING_POST_VERSION,
            generation: 0,
            unfunded: None,
            plans: Vec::new(),
            ended_plans: Vec::new(),
            slashed_exits: Vec::new(),
            posts: Vec::new(),
            claims: Vec::new(),
            drains: Vec::new(),
            releases: Vec::new(),
            outcomes: Vec::new(),
        }
    }

    /// The on-block schema version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The live pending posts (signed at due).
    pub fn posts(&self) -> &[PendingBondPost] {
        &self.posts
    }

    /// The live planned stakes (not yet signed).
    pub fn plans(&self) -> &[PendingBondPlan] {
        &self.plans
    }

    /// The plans that ended without a bond and still owe their persona's
    /// drain.
    pub fn ended_plans(&self) -> &[EndedPlan] {
        &self.ended_plans
    }

    /// The live pending emission claims.
    pub fn claims(&self) -> &[PendingEmissionClaim] {
        &self.claims
    }

    /// The live pending drains.
    pub fn drains(&self) -> &[PendingDrain] {
        &self.drains
    }

    /// The live pending terminal `Release` exits.
    pub fn releases(&self) -> &[PendingRelease] {
        &self.releases
    }

    /// Whether the pending file is still needed: something in the block is
    /// unfinished. An ended plan counts, because its persona's funding is
    /// still being drained, and so does a slashed exit, for its persona's two
    /// coins; an ending does not.
    ///
    /// Destructured, so a field added to the block is decided here.
    #[must_use]
    pub fn has_live_entry(&self) -> bool {
        let Self {
            version: _,
            generation: _,
            unfunded,
            plans,
            ended_plans,
            slashed_exits,
            posts,
            claims,
            drains,
            releases,
            outcomes: _,
        } = self;
        unfunded.is_some()
            || !plans.is_empty()
            || !ended_plans.is_empty()
            || !slashed_exits.is_empty()
            || !posts.is_empty()
            || !claims.is_empty()
            || !drains.is_empty()
            || !releases.is_empty()
    }

    /// The endings, as their own file holds them.
    #[must_use]
    pub fn endings(&self) -> StakingOutcomes {
        StakingOutcomes::of(self.outcomes.clone())
    }

    /// This block with the endings its own file holds. An ending whose record
    /// is still here was saved just before the record was to go, and that
    /// save did not land: the record is not over, so the ending is left out
    /// until the record ends again.
    #[must_use]
    pub fn with_endings(mut self, endings: StakingOutcomes) -> Self {
        self.outcomes = endings.into_vec();
        let live: Vec<(RecordKind, PCanonicalId)> = self
            .plans
            .iter()
            .map(|plan| (RecordKind::Post, plan.persona))
            .chain(
                self.unfunded
                    .iter()
                    .map(|stake| (RecordKind::Post, stake.persona)),
            )
            .chain(self.sealed_records().map(|r| (r.kind, *r.persona)))
            .collect();
        for (kind, persona) in &live {
            self.replace_outcome(*kind, persona);
        }
        self
    }

    /// Serialize what `.wallet.pending` holds (the inner half of the seal;
    /// the engine layer applies the AEAD and the atomic write). The endings
    /// are not in it: [`Self::endings`].
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, WalletLedgerError> {
        let Self {
            version,
            generation,
            unfunded,
            plans,
            ended_plans,
            slashed_exits,
            posts,
            claims,
            drains,
            releases,
            outcomes: _,
        } = self.clone();
        postcard::to_allocvec(&PendingPostBody {
            version,
            generation,
            unfunded,
            plans,
            ended_plans,
            slashed_exits,
            posts,
            claims,
            drains,
            releases,
        })
        .map_err(Into::into)
    }

    /// Deserialize from [`Self::to_postcard_bytes`] output. **Refuses a
    /// version mismatch before decoding the body** (refuse-not-migrate, rules
    /// 15/60), so a blob written by any other schema version names its version
    /// instead of surfacing as an opaque postcard EOF/layout error — e.g. a v4
    /// blob has no `drains` field, so a full v5 decode would EOF. This block
    /// was the first to need that ordering; [`crate::version_gate`] now owns it
    /// for every persisted block.
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, WalletLedgerError> {
        crate::version_gate::gate_leading_version(bytes, PENDING_POST_BLOCK, PENDING_POST_VERSION)?;
        let PendingPostBody {
            version,
            generation,
            unfunded,
            plans,
            ended_plans,
            slashed_exits,
            posts,
            claims,
            drains,
            releases,
        } = postcard::from_bytes(bytes)?;
        Ok(Self {
            version,
            generation,
            unfunded,
            plans,
            ended_plans,
            slashed_exits,
            posts,
            claims,
            drains,
            releases,
            outcomes: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reference every test record is built at.
    const TEST_REFERENCE: BlockHeight = BlockHeight::from_raw(5_000);

    fn post(persona_byte: u8, gindexes: &[u64]) -> PendingBondPost {
        PendingBondPost {
            wait: None,
            p_slot: PSlot::from_raw(0),
            persona: PCanonicalId::from_bytes([persona_byte; 32]),
            tx_bytes: vec![0xAB; 16],
            posture: PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(1_000),
            funded_through: BlockHeight::from_raw(1_000),
            funding_gindexes: gindexes
                .iter()
                .copied()
                .map(GlobalOutputIndex::from_raw)
                .collect(),
            state: PendingPostState::Pending,
            reference_height: TEST_REFERENCE,
            terminal: None,
        }
    }

    /// A record sent once, at tip count 1 012.
    const SENT: PendingPostState = PendingPostState::Dispatched {
        at: ChainCount::from_raw(1_012),
        attempts: 1,
    };

    /// One record of every kind comes back from the file's bytes as it went
    /// in: the post never sent, and the claim, the drain and the release
    /// sent, each over its own coins.
    #[test]
    fn round_trips_through_postcard() {
        let block = PendingPostBlock::from_parts(PendingPostParts {
            posts: vec![post(0xAA, &[1, 2])],
            claims: vec![PendingEmissionClaim {
                state: SENT,
                ..claim(0xAB, &[3, 4])
            }],
            drains: vec![PendingDrain {
                state: SENT,
                ..drain(0xAC, &[5])
            }],
            releases: vec![PendingRelease {
                state: SENT,
                ..release(0xAD, &[6, 7])
            }],
            ..PendingPostParts::default()
        });
        let bytes = block.to_postcard_bytes().expect("encode");
        let back = PendingPostBlock::from_postcard_bytes(&bytes).expect("decode");
        assert_eq!(back, block);
        assert_eq!(back.posts(), [post(0xAA, &[1, 2])]);
        assert_eq!(
            back.claims()[0].spent_gindexes,
            block.claims()[0].spent_gindexes
        );
        assert_eq!(back.drains()[0].state, SENT);
        assert_eq!(back.releases()[0].funding_gindexes.len(), 2);
    }

    /// Gate 7 (WI-3 §5): the `Dispatched` arm round-trips with its `at` /
    /// `attempts` payload intact.
    #[test]
    fn dispatched_arm_round_trips_through_postcard() {
        let block = PendingPostBlock::from_parts(PendingPostParts {
            posts: vec![PendingBondPost {
                state: SENT,
                ..post(0xAA, &[1, 2])
            }],
            ..PendingPostParts::default()
        });
        let bytes = block.to_postcard_bytes().expect("encode");
        let back = PendingPostBlock::from_postcard_bytes(&bytes).expect("decode");
        assert_eq!(back, block);
        assert_eq!(
            back.posts()[0].state,
            PendingPostState::Dispatched {
                at: ChainCount::from_raw(1_012),
                attempts: 1
            }
        );
    }

    #[test]
    fn version_mismatch_fails_closed() {
        let wrong = PendingPostBlock {
            version: PENDING_POST_VERSION + 1,
            generation: 0,
            unfunded: None,
            plans: Vec::new(),
            ended_plans: Vec::new(),
            slashed_exits: Vec::new(),
            posts: Vec::new(),
            claims: Vec::new(),
            drains: Vec::new(),
            releases: Vec::new(),
            outcomes: Vec::new(),
        };
        let bytes = wrong.to_postcard_bytes().expect("encode");
        let err = PendingPostBlock::from_postcard_bytes(&bytes).expect_err("must refuse");
        assert!(matches!(
            err,
            WalletLedgerError::UnsupportedBlockVersion {
                block: "pending_post_block",
                ..
            }
        ));
    }

    /// The previous version's seal under this binary fails closed on the
    /// version gate (v12 had no `reference_height`, WR-Q3; v13 had no
    /// `ConsensusRule` cause). Refuse-not-migrate; re-assemble.
    #[test]
    fn the_previous_versions_seal_fails_closed_under_this_binary() {
        const PREVIOUS: u32 = PENDING_POST_VERSION - 1;
        let mut bytes = PendingPostBlock::empty()
            .to_postcard_bytes()
            .expect("encode");
        // The leading varint is the version; both fit one byte.
        assert_eq!(u32::from(bytes[0]), PENDING_POST_VERSION);
        bytes[0] = u8::try_from(PREVIOUS).expect("one byte");
        let err = PendingPostBlock::from_postcard_bytes(&bytes)
            .expect_err("the previous version must refuse");
        assert!(matches!(
            err,
            WalletLedgerError::UnsupportedBlockVersion {
                block: "pending_post_block",
                file: PREVIOUS,
                binary: PENDING_POST_VERSION,
            }
        ));
    }

    /// Gate 7 (WI-3 §5): a WI-2 **v1** seal under this v2 binary fails
    /// closed on the version gate — refuse-not-migrate; the operator
    /// re-assembles (rule 15, pre-genesis).
    #[test]
    fn v1_seal_fails_closed_under_v2_binary() {
        let v1 = PendingPostBlock {
            version: 1,
            generation: 0,
            unfunded: None,
            plans: Vec::new(),
            ended_plans: Vec::new(),
            slashed_exits: Vec::new(),
            posts: Vec::new(),
            claims: Vec::new(),
            drains: Vec::new(),
            releases: Vec::new(),
            outcomes: Vec::new(),
        };
        let bytes = v1.to_postcard_bytes().expect("encode");
        let err = PendingPostBlock::from_postcard_bytes(&bytes).expect_err("v1 must refuse");
        assert!(matches!(
            err,
            WalletLedgerError::UnsupportedBlockVersion {
                block: "pending_post_block",
                file: 1,
                binary: PENDING_POST_VERSION,
            }
        ));
    }

    fn claim(persona_byte: u8, spent_gindexes: &[u64]) -> PendingEmissionClaim {
        PendingEmissionClaim {
            persona: PCanonicalId::from_bytes([persona_byte; 32]),
            tx_bytes: vec![0xCD; 16],
            spent_gindexes: spent_gindexes
                .iter()
                .copied()
                .map(GlobalOutputIndex::from_raw)
                .collect(),
            state: PendingPostState::Pending,
            reference_height: TEST_REFERENCE,
            terminal: None,
        }
    }

    fn drain(persona_byte: u8, funding_gindexes: &[u64]) -> PendingDrain {
        PendingDrain {
            persona: PCanonicalId::from_bytes([persona_byte; 32]),
            tx_bytes: vec![0xDE; 16],
            funding_gindexes: funding_gindexes
                .iter()
                .copied()
                .map(GlobalOutputIndex::from_raw)
                .collect(),
            state: PendingPostState::Pending,
            reference_height: TEST_REFERENCE,
            terminal: None,
        }
    }

    fn release(persona_byte: u8, funding_gindexes: &[u64]) -> PendingRelease {
        PendingRelease {
            persona: PCanonicalId::from_bytes([persona_byte; 32]),
            tx_bytes: vec![0xEB; 16],
            funding_gindexes: funding_gindexes
                .iter()
                .copied()
                .map(GlobalOutputIndex::from_raw)
                .collect(),
            state: PendingPostState::Pending,
            reference_height: TEST_REFERENCE,
            terminal: None,
        }
    }

    /// A v8 seal (no release set) under this v9 binary fails closed on the
    /// version gate — refuse-not-migrate (rule 15, pre-genesis). Models REAL
    /// v8 bytes the way the v4 test below does: a v8 binary never wrote an
    /// `releases` field, so the tuple form is byte-identical to a v8 layout
    /// with empty sets, and the gate must refuse on the leading `8` before it
    /// ever tries (and fails at EOF) to read the absent field.
    #[test]
    fn v8_seal_fails_closed_under_v9_binary() {
        let v8_bytes = postcard::to_allocvec(&(
            8u32,
            0u64, // generation
            Vec::<PendingBondPost>::new(),
            Vec::<PendingEmissionClaim>::new(),
            Vec::<PendingDrain>::new(),
        ))
        .expect("encode v8-shaped bytes");
        let err = PendingPostBlock::from_postcard_bytes(&v8_bytes).expect_err("v8 must refuse");
        assert!(matches!(
            err,
            WalletLedgerError::UnsupportedBlockVersion {
                block: "pending_post_block",
                file: 8,
                binary: PENDING_POST_VERSION,
            }
        ));
    }

    /// A v4 seal (no drain set) under this v5 binary fails closed on the
    /// version gate — refuse-not-migrate (rule 15, pre-genesis).
    #[test]
    fn v4_seal_fails_closed_under_v5_binary() {
        // Model REAL v4 bytes, not a v5 struct with an empty `drains` vec: a v4
        // binary never wrote a `drains` field at all. postcard encodes a struct
        // as its fields concatenated with no framing, so a `(version, posts,
        // claims)` tuple is byte-identical to what the v4 layout produced. The
        // version prefix gate must refuse this on the leading `4` before it ever
        // tries (and fails at EOF) to read the absent `drains` field.
        let v4_bytes = postcard::to_allocvec(&(
            4u32,
            Vec::<PendingBondPost>::new(),
            Vec::<PendingEmissionClaim>::new(),
        ))
        .expect("encode v4-shaped bytes");
        let err = PendingPostBlock::from_postcard_bytes(&v4_bytes).expect_err("v4 must refuse");
        assert!(matches!(
            err,
            WalletLedgerError::UnsupportedBlockVersion {
                block: "pending_post_block",
                file: 4,
                binary: PENDING_POST_VERSION,
            }
        ));
    }

    #[test]
    fn debug_is_redacted_including_count() {
        let block = PendingPostBlock::from_parts(PendingPostParts {
            posts: vec![post(0xAA, &[1])],
            ..PendingPostParts::default()
        });
        let rendered = format!("{block:?}");
        assert!(rendered.contains("<redacted pending-posts>"));
        assert!(!rendered.contains("0xAA") && !rendered.contains("170"));
        let one = post(0xCC, &[4]);
        assert_eq!(
            format!("{one:?}"),
            "PendingBondPost(<redacted pending-post>)"
        );
    }
}
