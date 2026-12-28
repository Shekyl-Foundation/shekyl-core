// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Engine-side merge of [`crate::scan::ScanResult`] into the
//! persisted ledger plus the runtime indexes.
//!
//! [`Engine::apply_scan_result`] is the only audited code path that
//! mutates `WalletLedger`'s scanner-derived slice and the runtime
//! `LedgerIndexes` during refresh. As of Stage 1 PR 2, it takes
//! `&self` and the interior [`super::LedgerHandle`] `RwLock` provides
//! the audited single-flight enforcement: each merge call acquires
//! the LedgerHandle write guard for the duration of the merge, then
//! drops it before returning. The JSON-RPC binary wraps `Engine<S>`
//! in `Arc<RwLock<…>>` for cross-thread access; the outer borrow is
//! shared (`read`) for the merge call because mutation is now
//! interior to `LedgerHandle`.
//!
//! # Three-stage merge
//!
//! 1. **Snapshot invariants.** Reject with
//!    [`RefreshError::ConcurrentMutation`] if the scan result was
//!    produced against a wallet snapshot that no longer matches the
//!    current `Engine<S>` state. Two checks fire:
//!
//!    - `processed_height_range.start` is the ledger's next scan height
//!      (genesis when nothing is scanned)
//!    - `parent_hash == self.ledger.ledger.block_hash_at(start - 1)`
//!      (or `None` matching `start == 0`: genesis has no parent)
//!
//!    The two checks together cover both racing-mutation and
//!    silent-reorg gaps; see
//!    `docs/V3_WALLET_DECISION_LOG.md`
//!    (`Engine::apply_scan_result invariants`, 2026-04-26) for the
//!    full rationale.
//!
//! 2. **Producer-contract invariants.** Reject with
//!    [`RefreshError::MalformedScanResult`] if the result's internal
//!    shape disagrees with itself: `block_hashes` carries an
//!    out-of-range height, a duplicate height, or a height count that
//!    does not match the range length; or `new_transfers` /
//!    `spent_key_images` carry a height outside
//!    `processed_height_range`. These are scanner-bug signals, not
//!    races; the [`super::Engine::refresh`] retry loop does not retry
//!    on them. The post-loop assertion that the per-height transfer
//!    and key-image maps are empty is the audit witness for "every
//!    in-range entry was consumed exactly once."
//!
//!    See `docs/V3_WALLET_DECISION_LOG.md`
//!    (`MalformedScanResult: producer-bug signal vs. ConcurrentMutation`,
//!    2026-04-26) for the rationale.
//!
//! 3. **Apply.** With both invariant gates satisfied, the merge runs
//!    in a fixed order so reorg-rewind always precedes per-height
//!    additive events:
//!
//!    a. If `reorg_rewind` is `Some`, drop wallet state at and
//!    above its `fork_height` (single `LedgerIndexes::handle_reorg`
//!    call).
//!    b. Per height in `processed_height_range`, in ascending
//!    order: ingest the block (advances `synced_height` and
//!    records the block hash, even when no events fired), process
//!    detected outputs for that height, mark spent key images for
//!    that height.
//!
//! # Internal helper for tests
//!
//! [`apply_scan_result_to_state`] is the same merge body, exposed
//! `pub(crate)` so tests can drive it against a free
//! `(LedgerBlock, LedgerIndexes)` pair without standing up a full
//! `Engine<S>` (whose lifecycle methods land in a later commit).
//! `Engine::apply_scan_result` is a one-line wrapper that acquires
//! the [`super::LedgerHandle`] write guard and calls the helper
//! against the guarded `(LedgerBlock, LedgerIndexes)` pair.

use std::collections::{BTreeMap, HashMap};

use shekyl_crypto_pq::kem::HybridCiphertext;
use shekyl_curve_tree::{OwnershipSync, REORG_HASH_WINDOW_BLOCKS};
use shekyl_engine_state::{ExitTransfer, LedgerBlock, LedgerIndexes};
use shekyl_scanner::{LedgerIndexesExt, RecoveredWalletOutput, Timelocked};
use shekyl_types::{BlockCount, BlockHash, BlockHeight};

use crate::{
    attribution::{
        apply_receive_attributions, collect_label_residue,
        rewind_matched_payment_requests_after_reorg,
    },
    engine::{
        error::KeyEngineError,
        key_actor::key_set::KeySet,
        ledger_owner::{LedgerHandle, LedgerStopped, MergeSeal},
        local_ledger::LedgerState,
        traits::{
            key::{OutputPosition, OutputPositions},
            DaemonEngine,
        },
        Engine, EngineSignerKind, RefreshError,
    },
    scan::ScanResult,
};

#[path = "merge_tree_ingest.rs"]
mod tree_ingest;
use tree_ingest::curve_tree_ingest_scan_result;
pub(super) use tree_ingest::{
    curve_tree_ingest_scan_result_with_recovery, index_block_leaves, map_curve_tree_handle_error,
};

// `D: DaemonEngine` private-bound: see the rationale on the
// `pub struct Engine` definition in `engine/mod.rs`. The
// `L = LedgerHandle` specialization remains because the merge is a message
// to the ledger owner ([`LedgerHandle::merge`]) that carries each new
// output's handle, derived here with the engine's view secret: the owner
// holds no secret.
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: super::traits::EconomicsEngine,
        R: super::traits::RefreshEngine,
        P: super::traits::PendingTxEngine,
    > Engine<S, D, LedgerHandle, E, R, P>
{
    /// Current scanned-chain height: the highest block height the
    /// wallet's persisted ledger has fully ingested. `None` for a
    /// freshly-created wallet that has never refreshed; `Some(0)` once
    /// it has scanned genesis. A question to the ledger owner.
    ///
    /// ```
    /// async fn assert_ordinal(engine: &shekyl_engine_core::Engine<shekyl_engine_core::SoloSigner>) {
    ///     let _: Option<shekyl_types::BlockHeight> = engine.synced_height().await.unwrap();
    /// }
    /// ```
    /// ```compile_fail
    /// // HEIGHT_SEMANTICS.md C9: wallet-ledger tip is ordinal, not a count.
    /// fn needs_count(_: shekyl_types::ChainCount) {}
    /// async fn check(engine: &shekyl_engine_core::Engine<shekyl_engine_core::SoloSigner>) {
    ///     needs_count(engine.synced_height().await.unwrap().unwrap());
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`] when the wallet is closing.
    pub async fn synced_height(&self) -> Result<Option<BlockHeight>, LedgerStopped> {
        self.ledger.synced_height().await
    }

    /// Apply a scanner-produced [`ScanResult`] to the wallet's
    /// persisted ledger and runtime indexes, as one message to the ledger
    /// owner, and return the ledger the owner sealed after it (`OW-R6`: a
    /// merge always saves; the caller writes the seal).
    ///
    /// This is the single audited mutation point for the
    /// scanner-derived slice of [`WalletLedger`](shekyl_engine_state::WalletLedger)
    /// and for [`LedgerIndexes`]. The full merge contract is
    /// described in this module's docstring.
    ///
    /// # Errors
    ///
    /// Returns [`RefreshError::ConcurrentMutation`] when either
    /// the start-height or the parent-hash invariant fails. The
    /// caller should retry refresh — the failure indicates that
    /// the wallet's recorded state moved between the snapshot the
    /// scanner saw and the merge.
    ///
    /// Returns [`RefreshError::MalformedScanResult`] when the result's
    /// internal shape disagrees with itself (out-of-range or
    /// duplicate heights, missing per-height block hash, residual
    /// per-height entries after the apply loop). This is a
    /// scanner-bug signal; the caller should **not** retry the
    /// refresh, because re-running the scan against the same daemon
    /// will produce the same contract violation.
    ///
    /// Returns [`RefreshError::LedgerStopped`] or
    /// [`RefreshError::KeyOwnerStopped`] when the wallet is closing: the
    /// owner asked had stopped, and nothing was merged.
    ///
    /// # Handles before the message
    ///
    /// Each new output's [`shekyl_crypto_pq::handle::OutputHandle`] comes
    /// from the key owner before the merge message
    /// ([`Self::detection_residue`]), into the [`DetectionResidue`] the
    /// ledger owner applies. The ledger owner's one step then runs the
    /// bookkeeping merge and the handle population together, so no reader
    /// sees a freshly-merged transfer whose handle is still `None`, and the
    /// ledger owner waits on no other owner (`OWNERSHIP_ROUND.md` `OW-R4`).
    pub(crate) async fn apply_scan_result(
        &self,
        result: ScanResult,
    ) -> Result<MergeSeal, RefreshError> {
        let residue = self.detection_residue(&result).await?;
        let exit_rows = self.recognized_exit_rows(&result).await?;
        self.ledger.merge(result, residue, exit_rows).await?
    }

    /// The exit-key scan's half of a batch: what each release the producer
    /// saw paid to its slot's exit keys.
    ///
    /// One [`KeyEngineHandle::recognize_outputs`](super::key_actor::KeyEngineHandle::recognize_outputs)
    /// message for each release, which is one transaction's outputs; the
    /// key owner reads them under the slot's exit keys and answers with
    /// rows that hold no secret. The engine holds no exit key for this.
    /// A release that paid nothing to the exit keys answers with no row.
    ///
    /// # Errors
    ///
    /// [`RefreshError::KeyOwnerStopped`] when the key owner has stopped;
    /// [`RefreshError::MalformedScanResult`] when the scanner refused the
    /// release's shape, which consensus does not admit; and
    /// [`RefreshError::InternalInvariantViolation`] when the key owner
    /// refused a slot the release watch named: the watch and the exit keys
    /// are built from one list at open, so that is a fault of this program.
    pub(super) async fn recognized_exit_rows(
        &self,
        result: &ScanResult,
    ) -> Result<Vec<ExitTransfer>, RefreshError> {
        let mut rows = Vec::new();
        for release in &result.exit_releases {
            let found = self
                .key
                .recognize_outputs(KeySet::ExitSlot(release.slot), release.candidates.clone())
                .await
                .map_err(|refused| match refused {
                    KeyEngineError::KeyActorUnavailable => {
                        RefreshError::KeyOwnerStopped(super::error::KeyOwnerStopped)
                    }
                    // The scanner refused the transaction's shape, as it
                    // refuses the block for the wallet's own scan: the
                    // batch is not merged, and the refusal is loud.
                    KeyEngineError::Primitive { .. } => RefreshError::MalformedScanResult {
                        reason: "a release could not be read under the exit keys",
                    },
                    _ => RefreshError::InternalInvariantViolation {
                        context: "the key owner refused a slot the release watch named",
                    },
                })?;
            rows.extend(
                found
                    .into_iter()
                    .map(|output| output.into_exit_transfer(release.slot)),
            );
        }
        Ok(rows)
    }

    /// The residue of `result`'s detected outputs: each one's on-chain
    /// ciphertext, and its handle from the key owner.
    ///
    /// One [`KeyEngineHandle::output_handles`](super::key_actor::KeyEngineHandle::output_handles)
    /// message for the batch, which holds no more than
    /// [`MAX_OUTPUT_POSITIONS`](super::traits::key::MAX_OUTPUT_POSITIONS)
    /// positions; a batch that detected more is asked in parts of that
    /// size, so the key owner's step does not grow with what the node's
    /// blocks hold. The engine holds no view secret for this.
    ///
    /// # Errors
    ///
    /// [`RefreshError::KeyOwnerStopped`] when the key owner has stopped, and
    /// [`RefreshError::InternalInvariantViolation`] if the owner answered
    /// with another number of handles than outputs detected.
    pub(super) async fn detection_residue(
        &self,
        result: &ScanResult,
    ) -> Result<DetectionResidue, RefreshError> {
        let positions = detected_positions(result);
        let mut handles = Vec::with_capacity(positions.len());
        for part in OutputPositions::parts(&positions) {
            handles.extend(self.key.output_handles(part).await?);
        }
        collect_detection_residue(result, &handles)
    }

    /// Feed the curve tree the heights carried by `result` **before** the
    /// ledger merge commits them — the ack-before-commit half of CT-5 §3.2
    /// (R1-Q2) under the fork-three genesis-anchored feed (§3.2.1). The tree
    /// is updated and acknowledged here so [`Self::apply_scan_result`] can
    /// advance the ledger knowing the tree already covers the range; the
    /// ledger tip never outruns the tree (O2).
    ///
    /// # Cursor-driven (D2)
    ///
    /// Every iteration reads the tree's own
    /// [`super::curve_tree_actor::CurveTreeHandle::ingested_tip_height`] and
    /// ingests `tip + 1` (`BlockHeight::from_raw(0)` when the tree is fresh). The
    /// driver holds **no** local fetch frontier, which makes counter/cursor
    /// drift unrepresentable: it is idempotent under the refresh retry loop
    /// (a merge that failed [`RefreshError::ConcurrentMutation`] left the tree
    /// ahead of the ledger; the re-produced result is skipped up to the tip)
    /// and resumes correctly after a reorg rollback.
    ///
    /// # Two leaf sources, one consecutive feed (§3.2.1 R3-Q1)
    ///
    /// - Heights below the producer's floored range — the genesis/birthday
    ///   backfill, `[tip + 1, range.start)` — are daemon-fetched and decoded
    ///   here (tree-only fetch; the owned-output scanner never descends here).
    /// - Heights in `[range.start, range.end)` reuse the producer's
    ///   already-materialized `result.block_leaves` (fetch-once).
    ///
    /// # Reorg
    ///
    /// When `result.reorg_rewind` is present its `fork_height` is the first
    /// *divergent* height (`find_fork_point` returns `h + 1`); the tree is
    /// rolled back to keep `fork_height - 1` (the last common height) so the
    /// cursor-driven loop re-ingests the new fork's blocks. The rollback fires
    /// only when the tree actually holds an orphaned suffix
    /// (`tip >= fork_height`); a tree still backfilling below the fork has
    /// nothing to drop (R3-Q6).
    ///
    /// # Errors
    ///
    /// - Daemon transport failure during the backfill fetch
    ///   (`fetch_scannable_block`) → [`RefreshError::Io`]
    ///   (`IoError::Daemon`).
    /// - A `block_leaves` height missing from the producer range →
    ///   [`RefreshError::MalformedScanResult`] (a producer-contract defect,
    ///   same class as the in-range checks in [`apply_scan_result_to_state`]).
    /// - Backfill block decode, or the actor ingest/rollback handshake →
    ///   [`RefreshError::CurveTreeIngest`].
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn ingest_scan_result_into_curve_tree(
        &self,
        result: &mut ScanResult,
    ) -> Result<OwnershipSync, RefreshError> {
        let producer_leaves = index_block_leaves(std::mem::take(&mut result.block_leaves))?;
        let owned = self.owned_outputs(result).await?;
        curve_tree_ingest_scan_result(
            &self.curve_tree,
            &self.daemon,
            result,
            &producer_leaves,
            &owned,
        )
        .await
    }

    /// Ingest a scan result into the curve tree, healing a single poisoned
    /// client with an in-place rebuild and one retry (§3.3 happy path).
    ///
    /// It drains `result.block_leaves` once into an `Arc`-shared, height-keyed
    /// map and delegates to `curve_tree_ingest_scan_result_with_recovery`. On
    /// a rebuild-eligible failure ([`RefreshError::CurveTreeIngest`] whose
    /// fault is
    /// [`CurveTreeIngestFault::recoverable_by_rebuild`](super::CurveTreeIngestFault::recoverable_by_rebuild))
    /// that helper asks the actor to rebuild its client in place
    /// ([`CurveTreeHandle::recover`](super::curve_tree_actor::CurveTreeHandle::recover))
    /// and re-runs the cursor-driven ingest **once** against the *same* drained
    /// leaves (the `Arc` map is retained across the retry). The retry is
    /// correct because the rebuilt client resumes from the persisted store
    /// cursor (D2): the loop skips already-ingested heights and continues from
    /// the tree's own tip, so a re-run never double-ingests. Re-invoking
    /// [`ingest_scan_result_into_curve_tree`](Self::ingest_scan_result_into_curve_tree)
    /// itself would *not* heal — it would `take` the now-empty `block_leaves`;
    /// the drained map is the retry's source of truth.
    ///
    /// **One retry only.** The bounded retry budget that distinguishes a
    /// transient persistence hiccup from a deterministically-corrupt store —
    /// which would otherwise livelock reopen → poison → reopen (O3-sub) — is
    /// CT-5d, coupled to the existing refresh retry/cancel budget (O6). Here a
    /// rebuild whose retry also fails surfaces terminally, and a non-recoverable
    /// failure passes straight through without a rebuild.
    ///
    /// This is the curve-tree ingest entry point the refresh path calls; the
    /// inner [`ingest_scan_result_into_curve_tree`](Self::ingest_scan_result_into_curve_tree)
    /// stays `pub(crate)` for the tests that drive the bare ingest/rollback
    /// pre-pass. Test-only: production's one caller was the synchronous
    /// `Engine::refresh`, which is test-only since the sync leg became the
    /// wallet's only scanner; the producer task calls the free function.
    #[cfg(test)]
    pub(crate) async fn ingest_scan_result_with_recovery(
        &self,
        result: &mut ScanResult,
    ) -> Result<OwnershipSync, RefreshError> {
        let producer_leaves = index_block_leaves(std::mem::take(&mut result.block_leaves))?;
        let owned = self.owned_outputs(result).await?;
        curve_tree_ingest_scan_result_with_recovery(
            &self.curve_tree,
            &self.daemon,
            result,
            &producer_leaves,
            &owned,
        )
        .await
    }
}

/// The merge the ledger owner runs for [`LedgerHandle::merge`]: the
/// bookkeeping merge ([`apply_scan_result_to_state`]), the handle and
/// attribution post-passes, bond watch and the send journal's reconcile, in
/// one step on the owner's state.
///
/// # Errors
///
/// As [`Engine::apply_scan_result`]; a refused result changes nothing.
pub(crate) fn merge_scan_result(
    state: &mut LedgerState,
    mut result: ScanResult,
    residue: &DetectionResidue,
    exit_rows: Vec<ExitTransfer>,
) -> Result<(), RefreshError> {
    let label_residue = collect_label_residue(&result.new_transfers);
    let reorg_fork_height = result.reorg_rewind.as_ref().map(|r| r.fork_height);
    let scanned = result.processed_height_range.clone();

    // Bond-watch sightings ride the same result but mutate the STAKING
    // block, which `apply_scan_result_to_state` (LedgerBlock-scoped)
    // cannot reach — validated here (cache membership needs the staking
    // block) *before* the ledger apply, so a malformed slot cannot advance
    // the tip.
    super::bond_watch::validate_bond_sightings(&result, &state.ledger.staking)?;
    let bond_sightings = std::mem::take(&mut result.bond_sightings);
    let inserted = apply_scan_result_to_state(
        &mut state.ledger.ledger,
        &mut state.indexes,
        result,
        exit_rows,
    )?;
    if reorg_fork_height.is_some() {
        rewind_matched_payment_requests_after_reorg(
            &mut state.ledger.bookkeeping.payment_requests,
            &state.ledger.ledger,
            crate::attribution::unix_now(),
        );
    }

    // Engine post-pass: idempotent population of the engine-derived
    // fields on the freshly-merged transfers, from the handles derived
    // before the message. Walks only the inserted indices in O(k) per
    // PERF_MERGE_INSERTION_INDICES_PREFLIGHT.md §1.
    populate_engine_handle_fields(&mut state.ledger.ledger, residue, &inserted);
    apply_receive_attributions(
        &mut state.ledger.bookkeeping.payment_requests,
        &mut state.ledger.ledger,
        &label_residue,
        &inserted,
    );
    // Bond watch (SA-R-6): reorg hygiene, then adopt + raise, in the same
    // step — the whole `WalletLedger` serializes atomically at every save
    // site, so no save can persist a synced tip past a sighted block
    // without its adoption.
    //
    // A rewind first invalidates every stored sighting at/above the fork:
    // those rows name orphaned blocks, and a stale height would poison
    // arm #3's height-gated verdict (a re-mined post sits elsewhere).
    // The re-scan's own sightings — adopted
    // next — re-insert every surviving post at its canonical height.
    if let Some(fork) = reorg_fork_height {
        let dropped = state.ledger.staking.discard_sightings_at_or_above(fork);
        if !dropped.is_empty() {
            tracing::info!(
                dropped = dropped.len(),
                fork_height = fork.to_raw(),
                "bond watch: reorg orphaned sighting rows discarded at merge"
            );
        }
    }
    // The scan writes the height it found (rule 148). A row it read stays
    // only where it sighted the post; a row it has not reached takes a
    // lower sighting. The insert below does not rewrite.
    let sighted = super::bond_watch::first_sighting_per_slot(&bond_sightings);
    let update = state
        .ledger
        .staking
        .apply_scan_sightings(&scanned, &sighted);
    if !update.removed.is_empty() {
        tracing::info!(
            removed = update.removed.len(),
            "bond watch: sighting rows the scan read and did not find"
        );
    }
    if !update.rewritten.is_empty() {
        tracing::info!(
            rewritten = update.rewritten.len(),
            "bond watch: sighting rows rewritten to the height the scan found"
        );
    }
    let newly_adopted =
        super::bond_watch::adopt_bond_sightings(&mut state.ledger.staking, &bond_sightings);
    // The wallet's check of each join this scan sighted (`STAKING_SERVICE.md`
    // STS-F26): the hash the row now holds against the one the seed gives
    // the slot. The rows are the ones the scan wrote, so a row it moved is
    // judged at the hash of the post it found.
    state.expected_exit_outputs.warn_differing(
        state
            .ledger
            .staking
            .bond_sightings
            .iter()
            .filter(|(slot, _)| sighted.contains_key(slot)),
        "sighting",
    );
    // Session record for the status surface: an adopted persona cannot
    // become operational this session (Model D — no seed, no actor
    // respawn), so the wallet reports staking recovery as pending until
    // the next open re-derives and spawns over the updated record.
    state.slots_adopted_this_session.extend(newly_adopted);
    // WI-RPC-3 retention reconciler (`docs/api/wallet_rpc.yaml`
    // OUTBOUND PREREQUISITE pins 2–3 + PR-SJ-1 P3-1: after the merge
    // and the post-passes, retire retention orphans the chain now
    // references and run the send-journal reorg / confirm /
    // evidence-bound-release edges, then end every send whose end date
    // is final on this chain. Same step so I-2 and the journal's
    // lifecycle states hold atomically with the scan merge
    // (see `WalletLedger::reconcile_after_scan_merge`).
    state.reconcile_after_scan_merge(reorg_fork_height);
    Ok(())
}

/// Merge body shared between [`Engine::apply_scan_result`] and the
/// in-crate tests that operate on a free
/// `(LedgerBlock, LedgerIndexes)` pair.
///
/// `pub(crate)`: callers outside `shekyl-engine-core` go through
/// [`Engine::apply_scan_result`].
///
/// On success, returns the flat list of `ledger.transfers` indices
/// into which freshly-scanned transfers were appended across every
/// height in `result.processed_height_range`. The list is the
/// concatenation of the per-height [`LedgerIndexes::ingest_block`]
/// ranges; its length is the total accepted-transfer count after
/// burning-bug duplicates are dropped, and its entries are
/// monotonically increasing. The engine post-pass at
/// [`populate_engine_handle_fields`] uses this list to walk only the
/// freshly-merged transfers (O(k)) rather than the entire ledger
/// (O(n)) — closing the FOLLOWUPS V3.0 entry on
/// `populate_engine_handle_fields` cost.
///
/// The empty-range fast path returns `Ok(Vec::new())`.
///
/// **This function is `LedgerBlock`-scoped by design** — it cannot reach the
/// staking block, so it does not (and must not) process `bond_sightings`.
/// [`Engine::apply_scan_result`] validates and takes them under the same
/// write guard before calling here; a result arriving with sightings still
/// attached is a caller that skipped that seam, refused loudly below rather
/// than silently dropping chain evidence.
///
/// # The exit-key scan's rows
///
/// `exit_rows` is what the key owner found under the exit keys in the same
/// batch ([`Engine::recognized_exit_rows`]). The rows join the ledger once
/// every check on the result has passed and before its first block is
/// applied: under the same tip and the same stamp as the transfers, and
/// early enough that a drain mined later in the same batch marks them
/// spent. A refused result adds none. A row outside the batch's heights is
/// a producer fault and refuses the whole result.
pub(crate) fn apply_scan_result_to_state(
    ledger: &mut LedgerBlock,
    indexes: &mut LedgerIndexes,
    result: ScanResult,
    exit_rows: Vec<ExitTransfer>,
) -> Result<Vec<usize>, RefreshError> {
    if exit_rows.iter().any(|row| {
        !result
            .processed_height_range
            .contains(&row.details.block_height)
    }) {
        return Err(RefreshError::MalformedScanResult {
            reason: "an exit output outside processed_height_range",
        });
    }

    // Bond sightings mutate the STAKING block, which this LedgerBlock-scoped
    // body cannot reach — the caller (`Engine::apply_scan_result`) validates
    // and takes them first. A populated field here means a direct caller
    // bypassed that seam; refusing turns what would be a silent drop of
    // chain evidence (an unadopted real bond) into a loud contract error.
    if !result.bond_sightings.is_empty() {
        return Err(RefreshError::MalformedScanResult {
            reason: "bond_sightings must be taken by the engine seam before the ledger apply",
        });
    }

    // Start-height invariant. When `reorg_rewind` is present the
    // result is replayed from the fork height, so the expected start
    // is `fork_height` rather than the ledger's next scan height.
    // Without rewind the result must continue exactly where the wallet
    // left off: genesis when nothing is scanned.
    let expected = match result.reorg_rewind {
        Some(rewind) => rewind.fork_height,
        // A tip at the last representable height has no next block, so
        // no result continues it; no chain reaches that height.
        None => ledger
            .next_scan_height()
            .ok_or(RefreshError::InternalInvariantViolation {
                context: "the ledger's tip is the last representable height",
            })?,
    };
    if result.processed_height_range.start != expected {
        return Err(RefreshError::ConcurrentMutation {
            expected,
            result: result.processed_height_range.start,
        });
    }

    // Parent-hash invariant. Heights `< fork_height` survive a
    // reorg rewind unchanged, so this check applies in both branches:
    // the wallet's recorded `block_hash_at(start - 1)` must match the
    // result's claim. Genesis has no parent, so for `start == 0` both
    // sides must be `None`.
    let start = result.processed_height_range.start;
    if let Some(parent) = start.checked_sub_count(BlockCount::ONE) {
        let stored = ledger.block_hash_at(parent).copied();
        match (stored, result.parent_hash) {
            (Some(stored_hash), Some(claimed_hash)) if stored_hash == claimed_hash => {}
            // Stored / claimed disagree, or one side is `None` and the
            // other is `Some`. Both cases are concurrent-mutation: the
            // chain at `start - 1` shifted under the scanner, or the
            // scanner produced a result against a wallet snapshot the
            // current wallet no longer matches.
            _ => {
                return Err(RefreshError::ConcurrentMutation {
                    expected,
                    result: start,
                });
            }
        }
    } else if result.parent_hash.is_some() {
        // start == 0 means the scanner ran from genesis, which has no
        // parent, so a `Some` parent_hash here is itself a
        // snapshot-disagreement signal.
        return Err(RefreshError::ConcurrentMutation {
            expected,
            result: start,
        });
    }

    let ScanResult {
        processed_height_range,
        parent_hash: _,
        block_hashes,
        new_transfers,
        spent_key_images,
        reorg_rewind,
        // CT-5 §3.2 transit fields. `block_leaves` is consumed by the
        // curve-tree ingest pre-pass (`ingest_scan_result_into_curve_tree`,
        // CT-5a commit 4) that runs *before* this merge; it is ignored here
        // because `apply_scan_result_to_state` only advances ledger/index
        // state. `block_curve_tree_roots` is the write-but-not-read transit
        // field (E6b): the producer populates it; the §3.3 ingest-time verify
        // that consumes it lands in CT-5b, so nothing reads it yet.
        block_leaves: _,
        block_curve_tree_roots: _,
        // Taken by the outer `apply_scan_result` before this call (they
        // mutate the staking block, out of this fn's LedgerBlock scope);
        // enforced empty by the refusal at the top of this function.
        bond_sightings: _,
        // Read by the key owner before this call
        // ([`Engine::recognized_exit_rows`]); what it found is `exit_rows`.
        exit_releases: _,
    } = result;

    if let Some(rewind) = reorg_rewind {
        indexes.handle_reorg(ledger, rewind.fork_height);
    }

    if processed_height_range.start == processed_height_range.end {
        // Empty range — every per-height vector must also be empty;
        // a non-empty vector against a zero-length range is a
        // producer-contract violation, not a no-op.
        if !block_hashes.is_empty() {
            return Err(RefreshError::MalformedScanResult {
                reason: "block_hashes non-empty for empty processed_height_range",
            });
        }
        if !new_transfers.is_empty() {
            return Err(RefreshError::MalformedScanResult {
                reason: "new_transfers non-empty for empty processed_height_range",
            });
        }
        if !spent_key_images.is_empty() {
            return Err(RefreshError::MalformedScanResult {
                reason: "spent_key_images non-empty for empty processed_height_range",
            });
        }
        ledger.reorg_blocks.retain_recent(REORG_HASH_WINDOW_BLOCKS);
        return Ok(Vec::new());
    }

    // Pre-size the inserted-index list against the upper-bound
    // `new_transfers.len()`. Burning-bug duplicates dropped at
    // `LedgerIndexes::ingest_block` narrow the actual count; the
    // pre-sized capacity keeps the allocation hot-path-friendly even
    // when no duplicates fire.
    let mut inserted = Vec::with_capacity(new_transfers.len());

    // --- Producer-contract gate ----------------------------------------
    //
    // The remaining checks ensure the result's internal shape is
    // self-consistent. Failures are
    // `RefreshError::MalformedScanResult` (producer bug, not race),
    // distinct from the snapshot-disagreement gate above.

    // `block_hashes` length must match the range length, every entry
    // must lie inside the range, and no height may repeat. Together
    // with len-equality these three rules pigeonhole into "exactly one
    // entry per height in range," which is what the per-height apply
    // loop relies on.
    // `start == end` returned early above, but an inverted range
    // (`start > end`) is a producer-contract violation, not a panic — a
    // hostile daemon must not be able to crash the merge with `start > end`
    // (X7). Treat it as `MalformedScanResult`, like the shape checks below.
    let range_len = processed_height_range
        .end
        .checked_sub(processed_height_range.start)
        .ok_or(RefreshError::MalformedScanResult {
            reason: "processed_height_range end precedes start",
        })?;
    let expected_len =
        usize::try_from(range_len.to_raw()).map_err(|_| RefreshError::MalformedScanResult {
            reason: "processed_height_range length exceeds usize",
        })?;
    if block_hashes.len() != expected_len {
        return Err(RefreshError::MalformedScanResult {
            reason: "block_hashes length does not match processed_height_range length",
        });
    }

    let mut hash_at: BTreeMap<BlockHeight, BlockHash> = BTreeMap::new();
    for (h, hash) in block_hashes {
        if !processed_height_range.contains(&h) {
            return Err(RefreshError::MalformedScanResult {
                reason: "block_hashes entry outside processed_height_range",
            });
        }
        if hash_at.insert(h, hash).is_some() {
            return Err(RefreshError::MalformedScanResult {
                reason: "block_hashes contains duplicate height",
            });
        }
    }

    let mut transfers_by_height: BTreeMap<BlockHeight, Vec<RecoveredWalletOutput>> =
        BTreeMap::new();
    for dt in new_transfers {
        if !processed_height_range.contains(&dt.block_height) {
            return Err(RefreshError::MalformedScanResult {
                reason: "new_transfers entry outside processed_height_range",
            });
        }
        transfers_by_height
            .entry(dt.block_height)
            .or_default()
            .push(dt.output);
    }

    // Each observation pairs the key image with its containing txid so
    // `detect_spends` can record the spend-quadruple leg (F-9:
    // `TransferDetails::spending_tx_hash`).
    let mut key_images_by_height: BTreeMap<
        BlockHeight,
        Vec<(shekyl_crypto_pq::key_image::KeyImage, shekyl_types::TxHash)>,
    > = BTreeMap::new();
    for ki in spent_key_images {
        if !processed_height_range.contains(&ki.block_height) {
            return Err(RefreshError::MalformedScanResult {
                reason: "spent_key_images entry outside processed_height_range",
            });
        }
        key_images_by_height
            .entry(ki.block_height)
            .or_default()
            .push((ki.key_image, ki.containing_tx_hash));
    }

    // --- Apply phase ---------------------------------------------------

    // Every check has passed, so the result will be applied whole. The
    // exit-key scan's rows go in first: a drain mined later in this batch
    // then finds the row it spends.
    indexes.ingest_exit_transfers(ledger, exit_rows);

    for h in processed_height_range
        .start
        .ordinals_until(processed_height_range.end)
    {
        let Some(block_hash) = hash_at.remove(&h) else {
            // Defensive: pre-validation (length match + in-range +
            // no-duplicates) makes this branch unreachable. We keep it
            // and surface as `MalformedScanResult` so audit can read a
            // typed contract failure rather than a panic if the
            // pre-validation logic ever drifts.
            return Err(RefreshError::MalformedScanResult {
                reason: "block_hashes missing entry for processed height",
            });
        };

        let outputs = transfers_by_height.remove(&h).unwrap_or_default();
        let timelocked = Timelocked::from_vec(outputs);
        let inserted_range = indexes.process_scanned_outputs(ledger, h, block_hash, timelocked);
        // Per-height ranges are contiguous suffixes of
        // `ledger.transfers`, monotonically advancing across the loop
        // (each iteration appends, never reorders). Flattening to a
        // Vec gives the post-pass an O(k) iteration domain.
        inserted.extend(inserted_range);

        if let Some(kis) = key_images_by_height.remove(&h) {
            let _spent = indexes.detect_spends(ledger, h, &kis);
        }
    }

    // Post-loop residue check: pre-validation rejects out-of-range
    // entries, and the loop consumes every in-range one, so all three
    // maps must be empty here. The audit witness for "every entry was
    // consumed exactly once."
    if !hash_at.is_empty() {
        return Err(RefreshError::MalformedScanResult {
            reason: "block_hashes had residual entries after per-height apply loop",
        });
    }
    if !transfers_by_height.is_empty() {
        return Err(RefreshError::MalformedScanResult {
            reason: "new_transfers had residual entries after per-height apply loop",
        });
    }
    if !key_images_by_height.is_empty() {
        return Err(RefreshError::MalformedScanResult {
            reason: "spent_key_images had residual entries after per-height apply loop",
        });
    }

    ledger.reorg_blocks.retain_recent(REORG_HASH_WINDOW_BLOCKS);
    Ok(inserted)
}

/// Each detected output's on-chain ciphertext and its handle, keyed by
/// `(tx_hash, internal_output_index)`, collected before the merge.
///
/// This is the side-channel the engine post-pass
/// ([`populate_engine_handle_fields`]) consumes after
/// [`apply_scan_result_to_state`] has destructured the
/// [`ScanResult`]. The key matches the corresponding fields on
/// [`shekyl_engine_state::TransferDetails`] post-merge. Both values are
/// public: the ciphertext is on chain, and a handle names an output
/// without revealing the key it was derived under.
pub(crate) type DetectionResidue =
    HashMap<(shekyl_types::TxHash, shekyl_types::OutputIndexInTx), DetectedOutput>;

/// One detected output's residue ([`DetectionResidue`]).
#[derive(Clone, Debug)]
pub(crate) struct DetectedOutput {
    /// The output's on-chain hybrid ciphertext.
    pub(crate) ciphertext: HybridCiphertext,
    /// The output's handle
    /// ([`derive_output_handle`](shekyl_crypto_pq::handle::derive_output_handle)).
    pub(crate) handle: shekyl_crypto_pq::handle::OutputHandle,
}

/// Where one detected output sits. [`detected_positions`] asks the key
/// owner in this order, and [`collect_detection_residue`] keys the residue
/// by the same function, so the ciphertext and the handle cannot be stored
/// under another output's position.
fn position_of(output: &RecoveredWalletOutput) -> OutputPosition {
    let wallet_output = output.wallet_output();
    (
        wallet_output.transaction(),
        shekyl_types::OutputIndexInTx::from_raw(wallet_output.index_in_transaction()),
    )
}

/// The on-chain position of each of `result`'s detected outputs, in the
/// order the scan found them: what the key owner derives handles from.
pub(crate) fn detected_positions(result: &ScanResult) -> Vec<OutputPosition> {
    result
        .new_transfers
        .iter()
        .map(|detected| position_of(&detected.output))
        .collect()
}

/// Build a [`DetectionResidue`] map from a [`ScanResult`]'s detected
/// transfers before they are consumed by
/// [`apply_scan_result_to_state`].
///
/// The on-chain hybrid ciphertext is preserved on each
/// [`shekyl_scanner::RecoveredWalletOutput`]. `handles` is the key owner's
/// answer for [`detected_positions`] of `result`, one each in that order.
/// The map key is the transfer's own position ([`position_of`]), not a
/// second slice that could be reordered. Runs on the caller's side of the
/// merge message, and neither it nor the ledger owner holds the view secret.
///
/// # Errors
///
/// [`RefreshError::InternalInvariantViolation`] when `handles` is not one
/// per detected output: a row would merge without its handle.
pub(crate) fn collect_detection_residue(
    result: &ScanResult,
    handles: &[shekyl_crypto_pq::handle::OutputHandle],
) -> Result<DetectionResidue, RefreshError> {
    if handles.len() != result.new_transfers.len() {
        return Err(RefreshError::InternalInvariantViolation {
            context: "the key owner's handles do not match the batch's detected outputs",
        });
    }
    let mut map = HashMap::with_capacity(handles.len());
    for (detected, handle) in result.new_transfers.iter().zip(handles) {
        map.insert(
            position_of(&detected.output),
            DetectedOutput {
                ciphertext: detected.output.source_ciphertext().clone(),
                handle: *handle,
            },
        );
    }
    Ok(map)
}

/// Engine post-pass for the M3b scanner reroute (per
/// `docs/design/STAGE_1_PR_3_M3B_PREFLIGHT.md` §3).
///
/// Populates `td.source_ciphertext` and `td.output_handle` on each
/// freshly-merged `TransferDetails` whose
/// `(tx_hash, internal_output_index)` matches an entry in `residue`.
///
/// **Idempotent.** Transfers whose fields are already populated
/// (e.g., a prior merge that observed the same outputs, or the M3d
/// fallback path before legacy fields are dropped) are left
/// untouched.
///
/// # Where the handle comes from
///
/// The handle is derived by the key owner before the merge message
/// ([`Engine::detection_residue`]), from the view secret, the transaction
/// hash and the output's index. This post-pass only copies it onto the
/// matching row, inside the ledger owner's merge step: the ledger owner
/// never holds the view secret, and no reader sees a row without its
/// handle.
///
/// # Permanent sync/async split
///
/// Per `STAGE_1_PR_3_M3B_PREFLIGHT.md` §3 disposition (δ), the
/// engine post-pass is layered atop the existing sync
/// [`apply_scan_result_to_state`] body rather than absorbed into it.
/// Both halves have legitimate consumers: the sync substrate serves
/// the bookkeeping pipeline (in-crate tests where engine integration is
/// not in scope); the engine post-pass
/// layers handle population on top. The split is **load-bearing and
/// intentional**, not a transitional shape pending convergence — a
/// future maintainer reading "why two helpers?" finds the
/// load-bearing answer here rather than re-litigating it as
/// transitional drift.
///
/// **Visibility.** `pub(crate)` (rather than module-private) so the
/// merge-path bench fixture (`merge_projection_bench`, gated behind
/// `bench-internals`) can drive this exact post-pass over a synthetic
/// batch — the bench measures the real post-pass, not a
/// re-implementation. Production callers still reach it only through
/// [`Engine::apply_scan_result`].
pub(crate) fn populate_engine_handle_fields(
    ledger: &mut LedgerBlock,
    residue: &DetectionResidue,
    inserted: &[usize],
) {
    if residue.is_empty() || inserted.is_empty() {
        return;
    }
    // O(k) iteration domain: `inserted` is the flat index list
    // `apply_scan_result_to_state` returned for this merge. Indices
    // are post-burning-bug-drop and post-reorg-rewind by construction
    // (they were captured during the apply loop, after
    // `LedgerIndexes::handle_reorg` ran), and they remain valid for
    // the post-pass because the same write guard owns
    // `ledger.transfers` between `apply_scan_result_to_state`'s
    // return and this call.
    //
    // Caller-supplied invariant: every index in `inserted` is in
    // bounds for `ledger.transfers`. The `apply_scan_result_to_state`
    // construction site enforces this; the `debug_assert!` below
    // pins the contract for any future caller that constructs
    // `inserted` independently. Out-of-bounds indices fail loud at
    // the indexing site below rather than silently skipping — a
    // silent skip would leave engine-derived fields un-populated
    // for transfers the caller intended to process, an
    // audit-invisible corruption.
    //
    // Closes FOLLOWUPS V3.0 entry "populate_engine_handle_fields
    // O(n) → O(k) per scan" — see PERF_MERGE_INSERTION_INDICES_PREFLIGHT.md
    // §1 for the historical O(n × B) refresh shape this fixes.
    debug_assert!(
        inserted.iter().all(|&i| i < ledger.transfers.len()),
        "populate_engine_handle_fields: every inserted index must be in bounds for ledger.transfers",
    );
    for &i in inserted {
        let td = &mut ledger.transfers[i];
        // `residue` is keyed by the scanner's raw `[u8; 32]` txid; convert.
        let key = (td.tx_hash, td.internal_output_index);
        let Some(detected) = residue.get(&key) else {
            continue;
        };
        // Per-field idempotency: respect already-populated values
        // independently. Skipping only when *both* are `Some` would
        // overwrite a partial population, contradicting the "leaves
        // populated fields untouched" contract above. The two fields
        // are derived from disjoint inputs (`source_ciphertext` from
        // residue; `output_handle` from cSHAKE256 over the view
        // secret + tx_hash + index), so partial-population is
        // possible if a future caller writes one without the other.
        if td.source_ciphertext.is_none() {
            td.source_ciphertext = Some(detected.ciphertext.clone());
        }
        if td.output_handle.is_none() {
            td.output_handle = Some(detected.handle);
        }
    }
}

#[cfg(test)]
#[path = "merge_tests.rs"]
mod tests;
