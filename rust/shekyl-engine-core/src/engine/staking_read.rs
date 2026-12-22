// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Read-only staked-balance / staked-output aggregation (WI-RPC-1).
//!
//! One authoritative Engine read helper the wallet-RPC staking queries
//! project from. Aggregates exclusively from the **authoritative** durable
//! records — the sealed [`PScanState`] (funding outputs, bond-post reconcile
//! evidence, pending releases, retired ledger) and the sealed
//! [`PendingPostBlock`] (in-flight bond posts) — **never** from
//! `StakingBlock::bonded_slots`, which is a hint, not truth
//! (`shekyl-engine-state/src/staking_block.rs`). The only `StakingBlock`
//! field consumed is `staking_enabled`, which that type documents as the
//! authoritative re-derivation gate.
//!
//! # Read-only, fail-closed
//!
//! Everything here takes `&self` and mutates nothing. A corrupt or
//! version-mismatched seal is an error, never an empty view (a staker must
//! not be shown a zero staked balance over a bad seal); money sums use
//! checked arithmetic and fail closed on overflow.
//!
//! # Semantics (WI-RPC-1 DECISION default)
//!
//! Three fields, never conflated:
//!
//! - **`bonded_principal_confirmed`** — Σ what each bond locked
//!   ([`BondPostRecord::bonded_total`](shekyl_engine_state::pscan_state::BondPostRecord::bonded_total))
//!   over distinct personas with a confirmed JoinMarket bond post
//!   ([`PScanState::bond_post_matches`], `is_join_market_post_kind`) that are neither
//!   pending-release nor retired.
//! - **`bonded_principal_pending`** — Σ the consensus bond floor of the
//!   holdings each stake names, over plans and in-flight posts in
//!   the sealed [`PendingPostBlock`] (Pending or Dispatched) **whose bond has
//!   not yet been observed confirmed on-chain**. A post that has confirmed is
//!   kept in the block only transiently (the removal-ordering contract's
//!   phantom-GC bridge); it is counted as confirmed, never as both — the two
//!   principal legs are disjoint across the whole reconcile window.
//! - **`rewards_received_unspent`** — Σ amount over **unspent** `P`-funding
//!   outputs whose mint lineage is
//!   [`MintLineageOutput::EmissionReward`]. This is *received* reward money
//!   still sitting in `P`-owned outputs — **not** "accrued but unclaimed"
//!   rewards, which require a daemon claimable-epoch query and are a separate
//!   design item (see `docs/FOLLOWUPS.md`).

use std::collections::{BTreeMap, BTreeSet};

use shekyl_archival_retention::bond_floor;
use shekyl_engine_file::WalletFileError;
use shekyl_engine_state::pscan_state::{MintLineageOutput, PScanState};
use shekyl_engine_state::{PendingPostBlock, PlannedPosture, WalletLedger, WalletLedgerError};
#[cfg(test)]
use shekyl_types::ChainCount;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;

use super::bond_orchestrator::planned_holdings;
use super::local_ledger::LocalLedger;
use super::pscan::pending_file::{open_pending_records, PendingFileError};
use super::signer::EngineSignerKind;
use super::staking_outcomes::{self, InFlightRecord, ReportedOutcome};
use super::traits::{DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine};
use super::Engine;

/// Staked-balance breakdown (WI-RPC-1 DECISION default). See the module docs
/// for the field semantics; the three components are deliberately never
/// summed into one number here — conflation is the projection layer's choice
/// to make explicitly, not this type's default.
///
/// Amounts alone (no persona/placement pairing) are the same public class as
/// the wallet's liquid balance, so this type keeps its derived `Debug`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakedBalance {
    /// Bond principal locked under confirmed live bonds.
    pub bonded_principal_confirmed: AtomicUnits,
    /// Bond principal committed by in-flight (sealed, unconfirmed) posts.
    pub bonded_principal_pending: AtomicUnits,
    /// Emission-reward money received and still unspent in `P`-owned outputs.
    pub rewards_received_unspent: AtomicUnits,
}

impl StakedBalance {
    /// The all-zero balance of a wallet with no staking history.
    pub const ZERO: Self = Self {
        bonded_principal_confirmed: AtomicUnits::ZERO,
        bonded_principal_pending: AtomicUnits::ZERO,
        rewards_received_unspent: AtomicUnits::ZERO,
    };
}

/// One staked (P-owned, unspent) funding output, projected from the
/// authoritative [`PScanState::funding_outputs`] record.
///
/// Carries the public identity subset a balance UI needs — no output keys,
/// no ciphertexts, no derived secrets. The *set* still ties amounts to
/// persona slots (`P`'s funding history), so the type carries the same
/// redacted-`Debug` discipline as its source record.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StakedOutput {
    /// The global (chain-wide) output index.
    pub gindex: GlobalOutputIndex,
    /// The recovered cleartext amount.
    pub amount: AtomicUnits,
    /// The owning persona's slot ordinal.
    pub p_slot: PSlot,
    /// The height at which the output becomes spendable (its curve-tree
    /// eligibility height — the source record's `spendable_height`).
    pub unlock_height: BlockHeight,
    /// Whether the output is finality-confirmed. Always `true` at V3.0: the
    /// P-scan records outputs only behind the reorg/finality horizon, so an
    /// unconfirmed row cannot exist in the authoritative set. The field is
    /// part of the spec'd wire shape; it becomes load-bearing if a
    /// tip-following staking scan ever lands.
    pub confirmed: bool,
}

impl std::fmt::Debug for StakedOutput {
    /// **Redacted on purpose** — a row of `P`'s funding history (slot,
    /// amount, placement); same discipline as
    /// [`PFundingOutputRecord`](shekyl_engine_state::pscan_state::PFundingOutputRecord).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StakedOutput(<redacted funding-history>)")
    }
}

/// The aggregate staking read view: everything the wallet-RPC staking
/// queries (`get_staked_balance` / `get_staked_outputs` / `staking_info`)
/// project from, computed in one pass over the authoritative records.
#[derive(Clone, PartialEq, Eq)]
pub struct StakingReadView {
    /// Whether staking is enabled for this wallet (the `StakingBlock` gate —
    /// the one field of that block that is authoritative).
    pub staking_enabled: bool,
    /// The staked-balance breakdown.
    pub balance: StakedBalance,
    /// The unspent `P`-owned funding outputs, in scan order.
    pub outputs: Vec<StakedOutput>,
    /// The P-scan's sealed frontier height (`None` when the wallet has never
    /// scanned as `P` — a non-staker, or a staker before its first sweep).
    pub pscan_synced_height: Option<BlockHeight>,
    /// Whether the bond watch recovered (adopted) a staked slot **this
    /// session** that cannot become operational until the wallet is next
    /// opened. Model D drops the seed after open, so a mid-session adoption
    /// cannot derive its persona or reach the StakeEngine actor — staking
    /// operations against the recovered slot fail until reopen, and this is
    /// the surface that tells the embedder to say so (rule 82) instead of
    /// leaving a wallet that claims staker-hood but cannot stake.
    pub recovery_pending_reopen: bool,
    /// Every live pending record and where it stands, judged at the wallet
    /// ledger's synced tip (WR-Q1).
    pub in_flight: Vec<InFlightRecord>,
    /// The last ending per record kind and persona (WR-Q2).
    pub outcomes: Vec<ReportedOutcome>,
}

impl std::fmt::Debug for StakingReadView {
    /// Redacts the output rows, the in-flight records and the outcomes
    /// (contents *and* counts — a count alone is `P`-activity volume); the
    /// balance totals render like any balance.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StakingReadView")
            .field("staking_enabled", &self.staking_enabled)
            .field("balance", &self.balance)
            .field("outputs", &"<redacted funding-history>")
            .field("pscan_synced_height", &self.pscan_synced_height)
            .field("recovery_pending_reopen", &self.recovery_pending_reopen)
            .field("in_flight", &"<redacted pending-posts>")
            .field("outcomes", &"<redacted outcomes>")
            .finish()
    }
}

/// The ledger facts a staking read takes under the ledger guard, so a caller
/// that already holds the guard can snapshot them, drop it, and read the
/// seals without nesting a second `ledger.read()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakingLedgerSnapshot {
    /// `StakingBlock::staking_enabled`.
    pub staking_enabled: bool,
    /// Whether bond watch adopted a slot this session
    /// ([`StakingReadView::recovery_pending_reopen`]).
    pub recovery_pending_reopen: bool,
    /// The wallet ledger's synced tip, inclusive: the clock `in_flight`'s
    /// `Expired` is judged by (WR-Q1). `None` before the first block is
    /// scanned.
    pub ledger_tip: Option<BlockHeight>,
}

/// Why the staking read view could not be produced. Fail-closed by design:
/// a bad seal surfaces here rather than reading as "nothing staked."
#[derive(Debug, thiserror::Error)]
pub enum StakingReadError {
    /// The `.wallet.pscan` / `.wallet.pending` seal could not be opened
    /// (envelope, I/O, swap-refusal).
    #[error("staking read: sealed file: {0}")]
    File(#[from] WalletFileError),
    /// A sealed body failed to decode (corrupt bytes or a fail-closed
    /// schema-version refusal).
    #[error("staking read: sealed state codec: {0}")]
    Codec(#[from] WalletLedgerError),
    /// A money sum overflowed `u64`. Never wrap a money total.
    #[error("staking read: balance arithmetic overflowed")]
    Overflow,
    /// A stake in flight names shards that are not a valid set, so what it
    /// will lock cannot be priced: a corrupt record.
    #[error("staking read: a stake in flight names no valid set of shards")]
    InvalidHoldings,
}

impl From<PendingFileError> for StakingReadError {
    fn from(error: PendingFileError) -> Self {
        match error {
            PendingFileError::File(file) => Self::File(file),
            PendingFileError::Codec(codec) => Self::Codec(codec),
        }
    }
}

/// Compute the [`StakedBalance`] from the authoritative records. Pure —
/// separated from the sealed-file plumbing so the semantics are unit-testable
/// against constructed states (including the pin-2 hint-divergence KAT).
/// The **live-bond set**: distinct personas with a confirmed JoinMarket bond
/// post (`is_join_market_post_kind`) that are neither pending-release nor durably
/// retired — the set the SP-6 reconcile evidence supports. The single
/// derivation both the WI-RPC-1 balance and the `unstake` slot resolution
/// read, so "who still holds a live bond" cannot drift between the query
/// surface and the exit verb.
pub(crate) fn live_bonded_personas(state: &PScanState) -> BTreeSet<PCanonicalId> {
    let mut live: BTreeSet<PCanonicalId> = state
        .bond_post_matches()
        .iter()
        .filter(|m| shekyl_wire::transaction::is_join_market_post_kind(m.post_kind))
        .map(|m| m.p_canonical_id)
        .collect();
    for released in state.pending_releases().keys() {
        live.remove(released);
    }
    for retired in state.retired_records() {
        live.remove(&retired.p_canonical_id);
    }
    live
}

pub(crate) fn staked_balance_from_records(
    pscan: Option<&PScanState>,
    pending: Option<&PendingPostBlock>,
) -> Result<StakedBalance, StakingReadError> {
    // Distinct personas with a confirmed JoinMarket bond post
    // (`is_join_market_post_kind`)
    // observed on-chain. This is the single source both principal legs derive
    // from: the live subset (below) is the confirmed principal, and membership
    // here is exactly what disqualifies an in-flight post from the *pending*
    // principal. A pending post whose bond has confirmed is kept in the sealed
    // `PendingPostBlock` only transiently — the removal-ordering contract holds
    // its record live as the phantom-`bonded_slots` GC bridge until the
    // match-bearing pscan seal is durable (`pending_post_block.rs`) — so
    // counting it as pending *and* confirmed would report one physical bond as
    // both for the whole reconcile window (2× the floor to a UI summing them).
    //
    // Each maps to what its bond locked. A persona carries one bond, so a
    // later match of the same persona is the one that stands.
    let confirmed_bonds: BTreeMap<PCanonicalId, AtomicUnits> = match pscan {
        None => BTreeMap::new(),
        Some(state) => state
            .bond_post_matches()
            .iter()
            .filter(|m| shekyl_wire::transaction::is_join_market_post_kind(m.post_kind))
            .map(|m| (m.p_canonical_id, m.bonded_total))
            .collect(),
    };

    let bonded_principal_confirmed = match pscan {
        None => AtomicUnits::ZERO,
        Some(state) => {
            let live = live_bonded_personas(state);
            AtomicUnits::checked_sum(
                confirmed_bonds
                    .iter()
                    .filter(|(persona, _)| live.contains(persona))
                    .map(|(_, locked)| *locked),
            )
            .ok_or(StakingReadError::Overflow)?
        }
    };

    let bonded_principal_pending = match pending {
        None => AtomicUnits::ZERO,
        Some(block) => {
            // Only posts whose bond has not yet been observed confirmed
            // on-chain. A post whose persona is already in `confirmed_bonds`
            // is counted as confirmed (or excluded there as releasing/retired)
            // and must not be re-counted here — key on the raw match set, not
            // the live set, so a bond that confirmed *and* is already
            // releasing is excluded from pending too.
            // A plan (not yet signed) will bond its holdings at its due
            // block, so it is pending principal too.
            let locked = block
                .posts()
                .iter()
                .map(|post| (post.persona, &post.posture))
                .chain(
                    block
                        .plans()
                        .iter()
                        .map(|plan| (plan.persona, &plan.posture)),
                )
                .filter(|(persona, _)| !confirmed_bonds.contains_key(persona))
                .map(|(_, posture)| principal_of(posture))
                .collect::<Result<Vec<_>, _>>()?;
            AtomicUnits::checked_sum(locked).ok_or(StakingReadError::Overflow)?
        }
    };

    let rewards_received_unspent = match pscan {
        None => AtomicUnits::ZERO,
        Some(state) => AtomicUnits::checked_sum(
            state
                .funding_outputs()
                .iter()
                .filter(|o| o.lineage == MintLineageOutput::EmissionReward)
                .map(|o| o.amount),
        )
        .ok_or(StakingReadError::Overflow)?,
    };

    Ok(StakedBalance {
        bonded_principal_confirmed,
        bonded_principal_pending,
        rewards_received_unspent,
    })
}

/// What a stake in flight will lock: the consensus bond floor of the
/// holdings it names, which is exactly what the assemble path bonds. A floor
/// of zero is consensus's answer for holdings no bond can name.
fn principal_of(posture: &PlannedPosture) -> Result<AtomicUnits, StakingReadError> {
    let holdings = planned_holdings(posture).map_err(|_| StakingReadError::InvalidHoldings)?;
    match bond_floor(&holdings, shekyl_archival_retention::archival_params()) {
        0 => Err(StakingReadError::InvalidHoldings),
        floor => Ok(AtomicUnits::from_raw(floor)),
    }
}

/// Project the unspent funding outputs. `PScanState::funding_outputs` is
/// already the *unspent* set (SP-R0 arm #1 prunes a record when its spend is
/// observed), recorded behind the finality horizon (hence `confirmed: true`).
fn staked_outputs_from_state(state: &PScanState) -> Vec<StakedOutput> {
    state
        .funding_outputs()
        .iter()
        .map(|o| StakedOutput {
            gindex: o.gindex,
            amount: o.amount,
            p_slot: o.p_slot,
            unlock_height: o.spendable_height,
            confirmed: true,
        })
        .collect()
}

// `F = WalletFile`, any ledger: the two sealed sibling files raw, for the
// cadence driver's outcome leg (its legs are generic over the ledger) and the
// exit resolutions.
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        L: LedgerEngine,
        E: EconomicsEngine,
        R: RefreshEngine,
        P: PendingTxEngine,
    > Engine<S, D, L, E, R, P, shekyl_engine_file::WalletFile>
{
    /// Open the two sealed sibling files raw — the decoded [`PScanState`] and
    /// [`PendingPostBlock`] — for consumers that need the **sets** rather
    /// than the aggregated view (the `unstake_facade` resolutions and the
    /// cadence driver's outcome leg, whose legs are generic over the ledger).
    /// Same fail-closed posture as the staking read view: an absent seal is
    /// the ordinary empty case; a corrupt or version-mismatched one errors.
    /// A plain read, not the dispatch seams' generation-coherent basis —
    /// callers that only *propose* on it must leave every race to the seam's
    /// seal admission.
    pub(crate) fn sealed_staking_records(
        &self,
    ) -> Result<(Option<PScanState>, Option<PendingPostBlock>), StakingReadError> {
        let wrap_key = self.state_wrap_key().as_bytes();
        let pscan = match self.persistence.open_pscan_state(wrap_key)? {
            Some(body) => Some(PScanState::from_postcard_bytes(&body)?),
            None => None,
        };
        let pending = open_pending_records(&self.persistence, wrap_key)?;
        Ok((pscan, pending))
    }
}

// `F = WalletFile` specialization: the sealed `.wallet.pscan` /
// `.wallet.pending` files are a concrete `WalletFile` concern (the same seam-b
// rationale as `start_pscan`, `pscan/start.rs`); `L = LocalLedger` for the
// `staking_enabled` read (same specialization as `Engine::ledger`).
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: EconomicsEngine,
        R: RefreshEngine,
        P: PendingTxEngine,
    > Engine<S, D, LocalLedger, E, R, P, shekyl_engine_file::WalletFile>
{
    /// Whether bond-watch adopted a recovered staked slot this session
    /// (see [`StakingReadView::recovery_pending_reopen`]). Takes a brief
    /// ledger read guard — callers already holding a
    /// [`crate::engine::LedgerReadGuard`] must drop it first (non-reentrant
    /// lock).
    pub fn staking_recovery_pending_reopen(&self) -> bool {
        self.ledger.read().recovery_pending_reopen()
    }

    /// Ledger facts under one read guard, then the sealed staking read.
    ///
    /// `under_guard` runs while the guard is held, so its result is coherent
    /// with `staking_enabled` and [`StakingReadView::recovery_pending_reopen`].
    /// The guard drops before the seals open. The closure's value comes back
    /// even when the seal read fails, so a caller can still serve the ledger
    /// half (the balance view's degrade arm).
    ///
    /// The closure must not take the ledger lock: `std::sync::RwLock` is not
    /// re-entrant.
    pub(super) fn staking_read_with_ledger<T>(
        &self,
        under_guard: impl FnOnce(&WalletLedger) -> T,
    ) -> (T, Result<StakingReadView, StakingReadError>) {
        let (snapshot, extra) = {
            let guard = self.ledger.read();
            (
                StakingLedgerSnapshot {
                    staking_enabled: guard.ledger.staking.staking_enabled,
                    recovery_pending_reopen: guard.recovery_pending_reopen(),
                    ledger_tip: guard.ledger.ledger.height(),
                },
                under_guard(&guard.ledger),
            )
        };
        let view = self.staking_read_view_with_snapshot(snapshot);
        (extra, view)
    }

    /// Compute the authoritative [`StakingReadView`] — staked balance,
    /// unspent staked outputs, staking-enabled flag, and P-scan frontier.
    ///
    /// **Read-only**: one brief ledger read guard for the staking flags, then
    /// the two sealed sibling files (`.wallet.pscan`, `.wallet.pending`).
    /// An absent seal is the ordinary non-staker / never-scanned case and
    /// reads as empty; a corrupt or version-mismatched seal **fails closed**
    /// as [`StakingReadError`] — the caller must not render "nothing staked"
    /// over a bad seal.
    ///
    /// Callers that already hold a [`crate::engine::LedgerReadGuard`] must
    /// **not** call this method while that guard is live: `std::sync::RwLock`
    /// is not re-entrant. Snapshot the flags, drop the guard, then call
    /// [`Self::staking_read_view_with_snapshot`]. A caller in this crate who
    /// also needs its own read under that same guard uses
    /// `staking_read_with_ledger`.
    ///
    /// Small synchronous file I/O (the same class as
    /// [`WalletFile::open_pscan_state`](shekyl_engine_file::WalletFile::open_pscan_state)'s other callers); async callers on a
    /// multi-threaded runtime should treat it like the other sealed-file
    /// opens.
    ///
    /// # Errors
    ///
    /// [`StakingReadError`] on seal-open failure, codec/version refusal, or
    /// money-sum overflow.
    pub fn staking_read_view(&self) -> Result<StakingReadView, StakingReadError> {
        let ((), view) = self.staking_read_with_ledger(|_| ());
        view
    }

    /// Like [`Self::staking_read_view`], but uses a caller-supplied
    /// ledger snapshot (`staking_enabled` + the session-adoption flag)
    /// instead of taking the ledger lock.
    ///
    /// Use this when the caller already observed the flags under a
    /// [`crate::engine::LedgerReadGuard`] and has dropped that guard —
    /// the sealed-file opens do not need the ledger lock, and nesting a
    /// second `ledger.read()` under a live guard deadlocks.
    ///
    /// # Errors
    ///
    /// [`StakingReadError`] on seal-open failure, codec/version refusal, or
    /// money-sum overflow.
    pub fn staking_read_view_with_snapshot(
        &self,
        snapshot: StakingLedgerSnapshot,
    ) -> Result<StakingReadView, StakingReadError> {
        let StakingLedgerSnapshot {
            staking_enabled,
            recovery_pending_reopen,
            ledger_tip,
        } = snapshot;
        // No key copy: the region-2 wrap key is borrowed straight from its
        // owner for the two seal opens.
        let wrap_key = self.state_wrap_key().as_bytes();
        let pscan = match self.persistence.open_pscan_state(wrap_key)? {
            Some(body) => Some(PScanState::from_postcard_bytes(&body)?),
            None => None,
        };
        let pending = open_pending_records(&self.persistence, wrap_key)?;

        let balance = staked_balance_from_records(pscan.as_ref(), pending.as_ref())?;
        let outputs = pscan
            .as_ref()
            .map(staked_outputs_from_state)
            .unwrap_or_default();
        let pscan_synced_height = pscan.as_ref().map(PScanState::synced_height);
        let (in_flight, outcomes) = match pending.as_ref() {
            None => (Vec::new(), Vec::new()),
            Some(block) => {
                let scan = staking_outcomes::FundingScan::from_seal(pscan.as_ref());
                (
                    staking_outcomes::in_flight(
                        block,
                        ledger_tip,
                        scan.evidence(),
                        self.stake_handle().and_then(|stake| stake.stake_progress()),
                    )
                    .map_err(|_| StakingReadError::Overflow)?,
                    staking_outcomes::outcomes(block),
                )
            }
        };

        Ok(StakingReadView {
            staking_enabled,
            balance,
            outputs,
            pscan_synced_height,
            recovery_pending_reopen,
            in_flight,
            outcomes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_constants::ARCHIVAL_BOND_FLOOR_ATOMIC;

    use std::collections::BTreeMap;

    use shekyl_engine_state::pending_post_block::SealAdmission;
    use shekyl_engine_state::pscan_cursor::PScanCursor;
    use shekyl_engine_state::pscan_state::{
        BondPostRecord, PFundingOutputRecord, RetiredPersonaRecord,
    };
    use shekyl_engine_state::{PendingBondPost, PendingPostState};
    use shekyl_types::{PCanonicalId, SettlementEpoch};

    fn persona(b: u8) -> PCanonicalId {
        PCanonicalId::from_bytes([b; 32])
    }

    /// The JoinMarket's wire byte, as the extractor records it.
    const JOIN: u8 = shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET;

    fn bond_match(id: u8, kind: u8) -> BondPostRecord {
        BondPostRecord {
            height: BlockHeight::from_raw(1_000),
            p_canonical_id: persona(id),
            post_kind: kind,
            bonded_total: AtomicUnits::from_raw(ARCHIVAL_BOND_FLOOR_ATOMIC),
        }
    }

    fn funding(
        slot: u32,
        gindex: u64,
        amount: u64,
        lineage: MintLineageOutput,
    ) -> PFundingOutputRecord {
        PFundingOutputRecord {
            p_slot: PSlot::from_raw(slot),
            tx_hash: shekyl_types::TxHash::from_bytes([0xF7; 32]),
            index_in_transaction: 0,
            gindex: GlobalOutputIndex::from_raw(gindex),
            output_key: [0; 32],
            commitment: [0; 32],
            ciphertext_x25519: [0; 32],
            ciphertext_ml_kem: Vec::new(),
            amount: AtomicUnits::from_raw(amount),
            height: BlockHeight::from_raw(2_000),
            epoch: SettlementEpoch::from_raw(1),
            lineage,
            spendable_height: BlockHeight::from_raw(2_010),
        }
    }

    fn state(
        matches: Vec<BondPostRecord>,
        pending_releases: BTreeMap<PCanonicalId, SettlementEpoch>,
        retired: Vec<RetiredPersonaRecord>,
        outputs: Vec<PFundingOutputRecord>,
    ) -> PScanState {
        PScanState::new(
            PScanCursor::at(
                BlockHeight::from_raw(5_000),
                [0x11; 32],
                shekyl_engine_state::pscan_cursor::ArchivalFold::genesis(),
            ),
            BTreeMap::new(),
            pending_releases,
            matches,
            outputs,
            retired,
            BTreeMap::new(),
        )
    }

    /// A post in flight for a stake on one shard, so its bond is one floor.
    fn pending_post(id: u8) -> PendingBondPost {
        PendingBondPost {
            wait: None,
            p_slot: PSlot::from_raw(0),
            persona: persona(id),
            tx_bytes: vec![0xAB; 4],
            posture: PlannedPosture::Market { shard_ids: vec![4] },
            due: ChainCount::from_raw(1),
            funded_through: shekyl_types::BlockHeight::from_raw(0),
            funding_gindexes: Vec::new(),
            state: PendingPostState::Pending,
            reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
            terminal: None,
        }
    }

    /// Empty wallet (no seals): zeros and empty output list.
    #[test]
    fn no_records_reads_as_all_zero() {
        let b = staked_balance_from_records(None, None).expect("balance");
        assert_eq!(b, StakedBalance::ZERO);
    }

    /// Confirmed principal counts distinct live JoinMarket personas ×
    /// the bond floor: non-JoinMarket kinds, pending releases, retired
    /// personas, and duplicate matches for one persona are all excluded.
    #[test]
    fn confirmed_principal_counts_distinct_live_joinmarket_bonds() {
        let mut releases = BTreeMap::new();
        releases.insert(persona(3), SettlementEpoch::from_raw(9));
        let retired = vec![RetiredPersonaRecord {
            p_slot: PSlot::from_raw(4),
            p_canonical_id: persona(4),
            release_epoch: SettlementEpoch::from_raw(1),
            retired_epoch: SettlementEpoch::from_raw(2),
        }];
        let s = state(
            vec![
                bond_match(1, JOIN), // live
                bond_match(1, JOIN), // duplicate of live — counted once
                bond_match(2, 2),    // non-JoinMarket kind — excluded
                bond_match(3, JOIN), // pending release — excluded
                bond_match(4, JOIN), // retired — excluded
            ],
            releases,
            retired,
            Vec::new(),
        );
        let b = staked_balance_from_records(Some(&s), None).expect("balance");
        assert_eq!(
            b.bonded_principal_confirmed,
            AtomicUnits::from_raw(ARCHIVAL_BOND_FLOOR_ATOMIC),
            "exactly one live persona × the bond floor"
        );
    }

    /// Pending principal is the in-flight post count × the bond floor,
    /// regardless of Pending vs. Dispatched.
    #[test]
    fn pending_principal_counts_inflight_posts() {
        let mut block = PendingPostBlock::empty();
        let g = block.generation();
        assert_eq!(block.seal_post(pending_post(1), g), SealAdmission::Admit);
        assert_eq!(block.seal_post(pending_post(2), g), SealAdmission::Admit);
        let b = staked_balance_from_records(None, Some(&block)).expect("balance");
        assert_eq!(
            b.bonded_principal_pending,
            AtomicUnits::from_raw(2 * ARCHIVAL_BOND_FLOOR_ATOMIC)
        );
        assert_eq!(b.bonded_principal_confirmed, AtomicUnits::ZERO);
    }

    /// A market bond locks one floor per shard, so the principal is what the
    /// bond locked and never the number of bonds.
    ///
    /// Red edit: count bonds times one floor, in either leg.
    #[test]
    fn a_market_bond_s_principal_is_every_shard_s_floor() {
        let three = AtomicUnits::from_raw(3 * ARCHIVAL_BOND_FLOOR_ATOMIC);
        let mut on_chain = bond_match(1, JOIN);
        on_chain.bonded_total = three;
        let s = state(vec![on_chain], BTreeMap::new(), Vec::new(), Vec::new());

        let mut block = PendingPostBlock::empty();
        let g = block.generation();
        let mut post = pending_post(2);
        post.posture = PlannedPosture::Market {
            shard_ids: vec![4, 7],
        };
        assert_eq!(block.seal_post(post, g), SealAdmission::Admit);

        let b = staked_balance_from_records(Some(&s), Some(&block)).expect("balance");
        assert_eq!(b.bonded_principal_confirmed, three);
        assert_eq!(
            b.bonded_principal_pending,
            AtomicUnits::from_raw(2 * ARCHIVAL_BOND_FLOOR_ATOMIC)
        );
    }

    /// A complete tree locks its own bond, whatever the archive holds.
    ///
    /// Red edit: price it as one shard's floor.
    #[test]
    fn a_complete_tree_s_pending_principal_is_the_tree_bond() {
        let mut block = PendingPostBlock::empty();
        let g = block.generation();
        let mut post = pending_post(1);
        post.posture = PlannedPosture::SupportCompleteTree;
        assert_eq!(block.seal_post(post, g), SealAdmission::Admit);
        let b = staked_balance_from_records(None, Some(&block)).expect("balance");
        assert_eq!(
            b.bonded_principal_pending,
            AtomicUnits::from_raw(shekyl_archival_retention::ARCHIVAL_TREE_BOND_ATOMIC)
        );
    }

    /// Reconcile-window disjointness: a bond whose post has confirmed on-chain
    /// (a JoinMarket match in the pscan seal) but whose `PendingPostBlock`
    /// record is still live (the removal-ordering GC bridge) is counted as
    /// confirmed **only** — never in both legs. A distinct persona with an
    /// in-flight post but no match yet still counts as pending.
    #[test]
    fn confirmed_bond_not_double_counted_as_pending() {
        // pscan: persona 1's bond has confirmed on-chain.
        let s = state(
            vec![bond_match(1, JOIN)],
            BTreeMap::new(),
            Vec::new(),
            Vec::new(),
        );
        // pending block: persona 1's record is still live (GC bridge) and
        // persona 2 has a genuinely unconfirmed in-flight post.
        let mut block = PendingPostBlock::empty();
        let g = block.generation();
        assert_eq!(block.seal_post(pending_post(1), g), SealAdmission::Admit);
        assert_eq!(block.seal_post(pending_post(2), g), SealAdmission::Admit);

        let b = staked_balance_from_records(Some(&s), Some(&block)).expect("balance");
        let floor = AtomicUnits::from_raw(ARCHIVAL_BOND_FLOOR_ATOMIC);
        assert_eq!(
            b.bonded_principal_confirmed, floor,
            "persona 1 counts once, as confirmed"
        );
        assert_eq!(
            b.bonded_principal_pending, floor,
            "only persona 2 (no match yet) is pending; persona 1 is not re-counted"
        );
    }

    /// A confirmed JoinMarket — a match recorded with the JoinMarket's wire
    /// byte, 5, what the wallet's own builder emits — is a live bond, in
    /// the live set and in the balance. A match recorded with the retired
    /// keyless byte (0), a Release (2) or a refused byte (3, 4) is no bond.
    ///
    /// Red edit: filter `m.post_kind == 0` in `live_bonded_personas` or
    /// `staked_balance_from_records` — the byte a JoinMarket had before the
    /// receipt key became mandatory — and the wallet's bond vanishes from
    /// the live set, or is reported as pending beside its own confirmation.
    #[test]
    fn a_join_market_match_is_a_confirmed_live_bond_and_byte_0_is_not() {
        let floor = AtomicUnits::from_raw(ARCHIVAL_BOND_FLOOR_ATOMIC);
        let of_kind = |kind: u8| {
            state(
                vec![bond_match(1, kind)],
                BTreeMap::new(),
                Vec::new(),
                Vec::new(),
            )
        };
        let mut block = PendingPostBlock::empty();
        let g = block.generation();
        assert_eq!(block.seal_post(pending_post(1), g), SealAdmission::Admit);

        assert_eq!(JOIN, 5);
        let s = of_kind(JOIN);
        assert_eq!(live_bonded_personas(&s), BTreeSet::from([persona(1)]));
        let b = staked_balance_from_records(Some(&s), Some(&block)).expect("balance");
        assert_eq!(b.bonded_principal_confirmed, floor);
        assert_eq!(
            b.bonded_principal_pending,
            AtomicUnits::ZERO,
            "the confirmed bond is not also pending"
        );
        for kind in [0u8, 1, 2, 3, 4, 6] {
            let s = of_kind(kind);
            assert!(live_bonded_personas(&s).is_empty(), "post_kind {kind}");
            let b = staked_balance_from_records(Some(&s), Some(&block)).expect("balance");
            assert_eq!(
                b.bonded_principal_confirmed,
                AtomicUnits::ZERO,
                "post_kind {kind}"
            );
        }
    }

    /// A bond that has confirmed **and** entered pending-release within the
    /// reconcile window is excluded from pending (keyed on the raw match set,
    /// not the live set) — it counts in neither leg, not as phantom pending.
    #[test]
    fn confirmed_then_releasing_post_is_not_pending() {
        let mut releases = BTreeMap::new();
        releases.insert(persona(1), SettlementEpoch::from_raw(9));
        let s = state(vec![bond_match(1, JOIN)], releases, Vec::new(), Vec::new());
        let mut block = PendingPostBlock::empty();
        let g = block.generation();
        assert_eq!(block.seal_post(pending_post(1), g), SealAdmission::Admit);

        let b = staked_balance_from_records(Some(&s), Some(&block)).expect("balance");
        assert_eq!(
            b.bonded_principal_confirmed,
            AtomicUnits::ZERO,
            "confirmed-but-releasing is excluded from confirmed"
        );
        assert_eq!(
            b.bonded_principal_pending,
            AtomicUnits::ZERO,
            "and its still-live post is not counted as pending"
        );
    }

    /// Rewards-received-unspent sums exactly the EmissionReward-lineage
    /// unspent outputs — never bond-post change or external funding.
    #[test]
    fn rewards_received_unspent_sums_only_emission_lineage() {
        let s = state(
            Vec::new(),
            BTreeMap::new(),
            Vec::new(),
            vec![
                funding(0, 10, 111, MintLineageOutput::EmissionReward),
                funding(0, 11, 222, MintLineageOutput::EmissionReward),
                funding(0, 12, 400, MintLineageOutput::BondPostChange),
                funding(0, 13, 800, MintLineageOutput::ExternalTransfer),
            ],
        );
        let b = staked_balance_from_records(Some(&s), None).expect("balance");
        assert_eq!(b.rewards_received_unspent, AtomicUnits::from_raw(333));
    }

    /// WI-RPC-1 pin 2 (hint-not-truth): when the `StakingBlock::bonded_slots`
    /// hint diverges from the authoritative reconcile evidence — e.g. phantom
    /// slots left by a crash in the persist-before-use window — the staked
    /// reads report the authoritative value, never the hint.
    ///
    /// This bites against any future change that routes `bonded_slots` (or a
    /// count derived from it) into the balance aggregation; it does NOT cover
    /// the `staking_enabled` gate (the one `StakingBlock` field that *is*
    /// authoritative and is read by `staking_read_view` directly).
    #[test]
    fn hint_divergence_reads_authoritative_not_bonded_slots() {
        use shekyl_engine_state::staking_block::StakingBlock;

        // Hint claims three live-bonded slots…
        let hint = StakingBlock::new(true, 3, vec![0, 1, 2]);
        assert_eq!(hint.bonded_slots.len(), 3);

        // …but the authoritative evidence supports exactly one live bond.
        let s = state(
            vec![bond_match(1, JOIN)],
            BTreeMap::new(),
            Vec::new(),
            Vec::new(),
        );
        let b = staked_balance_from_records(Some(&s), None).expect("balance");

        let authoritative = AtomicUnits::from_raw(ARCHIVAL_BOND_FLOOR_ATOMIC);
        let hint_derived =
            AtomicUnits::from_raw(hint.bonded_slots.len() as u64 * ARCHIVAL_BOND_FLOOR_ATOMIC);
        assert_eq!(b.bonded_principal_confirmed, authoritative);
        assert_ne!(
            b.bonded_principal_confirmed, hint_derived,
            "divergence fixture degenerate: hint and authoritative agree"
        );
    }

    /// Money sums fail closed on overflow, never wrap.
    #[test]
    fn overflow_fails_closed() {
        let s = state(
            Vec::new(),
            BTreeMap::new(),
            Vec::new(),
            vec![
                funding(0, 10, u64::MAX, MintLineageOutput::EmissionReward),
                funding(0, 11, 1, MintLineageOutput::EmissionReward),
            ],
        );
        assert!(matches!(
            staked_balance_from_records(Some(&s), None),
            Err(StakingReadError::Overflow)
        ));
    }

    /// The staked-output projection carries the public identity subset and
    /// redacts its `Debug` (funding-history discipline).
    #[test]
    fn staked_output_projection_and_debug_redaction() {
        let s = state(
            Vec::new(),
            BTreeMap::new(),
            Vec::new(),
            vec![funding(7, 42, 999, MintLineageOutput::ExternalTransfer)],
        );
        let outs = staked_outputs_from_state(&s);
        assert_eq!(outs.len(), 1);
        let o = outs[0];
        assert_eq!(o.gindex, GlobalOutputIndex::from_raw(42));
        assert_eq!(o.amount, AtomicUnits::from_raw(999));
        assert_eq!(o.p_slot, PSlot::from_raw(7));
        assert_eq!(o.unlock_height, BlockHeight::from_raw(2_010));
        assert!(o.confirmed);

        let rendered = format!("{o:?}");
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(
            !rendered.contains("999") && !rendered.contains("42"),
            "neither amount nor gindex may render: {rendered}"
        );

        let view = StakingReadView {
            staking_enabled: true,
            balance: StakedBalance::ZERO,
            outputs: outs,
            pscan_synced_height: Some(BlockHeight::from_raw(5_000)),
            recovery_pending_reopen: false,
            in_flight: vec![InFlightRecord {
                kind: shekyl_engine_state::pending_post_block::RecordKind::Post,
                state: super::super::staking_outcomes::InFlightState::Pending,
                sends: None,
                reserved: Some(AtomicUnits::from_raw(4_242)),
            }],
            outcomes: vec![ReportedOutcome {
                kind: shekyl_engine_state::pending_post_block::RecordKind::Drain,
                outcome: shekyl_engine_state::pending_post_block::OutcomeKind::Expired,
                at_height: BlockHeight::from_raw(5_001),
                sent: true,
            }],
        };
        let rendered = format!("{view:?}");
        assert!(
            rendered.contains("<redacted funding-history>") && !rendered.contains("StakedOutput"),
            "the view must redact output contents and count: {rendered}"
        );
        assert!(
            !rendered.contains("InFlightRecord")
                && !rendered.contains("ReportedOutcome")
                && !rendered.contains("5001")
                && !rendered.contains("4242"),
            "the view must redact in-flight records and outcomes, counts included: {rendered}"
        );
    }
}
