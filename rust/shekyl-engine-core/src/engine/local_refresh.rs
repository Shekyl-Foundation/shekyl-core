// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`LocalRefresh`]: the in-process [`RefreshEngine`] implementor
//! (Phase 0b binding form per [`docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md`]
//! §4 + §7.X C4).
//!
//! `LocalRefresh` is the Stage 1 production [`RefreshEngine`] body
//! — an aggregate that owns its [`ViewMaterial`] for the
//! a-instance-scoped lifetime per §5.4.7 R4 and implements the
//! producer-side contract on top of [`shekyl_scanner::Scanner`].
//! Stage 4 swaps `LocalRefresh` for an `ActorRef<RefreshActor>`
//! that wraps an actor body around the same logic; the trait
//! surface holds across the swap.
//!
//! # Status (PR 4 C4)
//!
//! C4 introduces the aggregate but **does not** wire it into
//! [`Engine`](super::Engine)'s dispatch path; that lands at C5 as
//! the load-bearing trait-dispatch commit (§7.X C5). At C4 the
//! aggregate sits in the crate unconsumed except by future
//! trait-dispatch sites and by the C7 property tests
//! (`AssertionSink` / `PanickingSink` / coherence-pair).
//!
//! # Implementation outline
//!
//! [`LocalRefresh::produce_scan_result`] owns the producer-side
//! work for one refresh attempt:
//!
//! 1. **Cancellation checkpoint 2** (pre-fetch) — observed at
//!    method entry, before the daemon-tip read.
//! 2. **Daemon tip read** — [`get_height`](shekyl_rpc_client::Rpc::get_height) for the
//!    attempt's scan ceiling. RPC failure surfaces as
//!    [`LocalRefreshError::DaemonUnreachable`] or
//!    [`LocalRefreshError::DaemonProtocol`]; the
//!    [`RefreshDiagnostic::DaemonProtocolError`] classification at
//!    this site lands at C5 alongside the `RpcError → ProtocolErrorKind`
//!    classifier (per §7.X C5 "Producer-side `RpcError`
//!    classification").
//! 3. **Scanner construction** — a fresh
//!    [`shekyl_scanner::Scanner`] is built from
//!    [`LocalRefresh::view_material`] per attempt (the view-material
//!    bytes are copied into [`Zeroizing<…>`](Zeroizing) wrappers
//!    the scanner takes ownership of; the scanner's
//!    [`ZeroizeOnDrop`](zeroize::ZeroizeOnDrop) chain wipes them
//!    at attempt end).
//! 4. **Cancellation checkpoint 3** (pre-scan) — observed before
//!    the per-block scan loop begins.
//! 5. **Per-block scan loop** — for each height from
//!    [`LedgerSnapshot::next_scan_height`] (genesis when nothing is
//!    scanned) up to the tip:
//!    - per-attempt [`EmitState`] resets per-block emission
//!      counters at the block boundary;
//!    - [`fetch_block_with_retry`] fetches the block;
//!    - reorg-detection compares the daemon's
//!      `block.header.previous` against `snapshot.block_hash_at`;
//!      on mismatch [`fork::restart_after_divergence`] walks back to the
//!      fork.
//!      A fork inside finality rewinds the accumulators and emits
//!      [`RefreshDiagnostic::ReorgObserved`]; a walk that passes
//!      finality returns [`LocalRefreshError::PastFinality`] and
//!      emits no rewind;
//!    - producer-side per-tx excessive-outputs pre-pass: every
//!      transaction whose `outputs.len() >
//!      shekyl_scanner::MAX_OUTPUTS` emits
//!      [`RefreshDiagnostic::DaemonMalformed`]`{ kind:
//!      MalformedKind::ExcessiveOutputs }` and the producer
//!      returns [`LocalRefreshError::Malformed`] (the scanner's
//!      own size gate at
//!      [`Scanner::scan_with_cancel`](shekyl_scanner::Scanner::scan_with_cancel)
//!      entry is redundant defense-in-depth);
//!    - [`Scanner::scan_with_cancel`](shekyl_scanner::Scanner::scan_with_cancel)
//!      scans the block with **cancellation checkpoint 5** firing
//!      at the per-output safe-point (per the F11-S §7.Y
//!      disposition that escalated checkpoint 5 from
//!      per-transaction to per-output granularity);
//!    - scanner-side structural rejection
//!      ([`ScanError::InvalidScannableBlock`])
//!      emits [`RefreshDiagnostic::DaemonMalformed`]`{ kind:
//!      MalformedKind::InvalidBlockStructure }` and the producer
//!      returns [`LocalRefreshError::Malformed`];
//!    - on per-block success
//!      [`RefreshDiagnostic::ScanProgress`] emits with
//!      `(height, candidates)` (rate-limited per the producer-side
//!      per-class emission budget; the first per-block ceiling
//!      breach for a class within an attempt latches the
//!      [`SuppressedRateLimit`](RefreshDiagnostic::SuppressedRateLimit)
//!      notice and subsequent breaches drop silently per the F13-S
//!      latch).
//! 6. **Atomicity-under-cancellation (R7)** — at any
//!    cancellation observation (checkpoints 2, 3, or 5), all
//!    in-flight per-block partial state is discarded; the
//!    [`Scanner`]'s [`ZeroizeOnDrop`](zeroize::ZeroizeOnDrop)
//!    chain handles the per-block secret-bearing materials.
//!    [`LocalRefreshError::Cancelled`] propagates to the
//!    orchestrator.
//!
//! # Per-attempt emission budget — F6 / F13-S latch (§5.4.8 #5)
//!
//! [`EmitState`] tracks per-class `(u32 counter, bool
//! notice_emitted)` state for the five rate-limitable classes
//! (`DaemonMalformed`, `DaemonTimeout`, `DaemonProtocolError`,
//! `ReorgObserved`, `ScanProgress`). The counter clears at every
//! block boundary; the latch clears at attempt start and never
//! clears mid-attempt. The first per-block ceiling breach for a
//! class within an attempt emits one
//! [`RefreshDiagnostic::SuppressedRateLimit`] notice and sets the
//! latch; subsequent breaches drop silently. This closes the
//! emission-cadence covert channel per §5.4.8 #5's
//! emission-cadence sub-pin.
//!
//! Cross-attempt cadence (adversarial daemons forcing many
//! attempts via `ConcurrentMutation`-driven retries) is bounded
//! at the orchestrator's retry-loop policy layer; no
//! producer-side state survives across attempts per
//! [`DiagnosticSink`]'s restart-amnesia pin (`§5.4.6 R5`).
//!
//! # Cancellation checkpoint 5 — per-output safe-point (F11 + F11-S)
//!
//! Per the F11-S §7.Y measurement disposition, checkpoint 5
//! fires at the **per-output safe-point** between consecutive
//! per-output decap iterations within a transaction's scan loop.
//! The safe-point is the iteration boundary AFTER the prior
//! per-output [`Zeroizing<…>`](Zeroizing) materials drop and
//! BEFORE the next per-output view-tag / hybrid-decap / key-image
//! derivation begins. Mid-derivation firing is forbidden;
//! the per-output drop window is the audited safe-point pin.
//!
//! The mechanism: [`LocalRefresh::produce_scan_result`] calls
//! [`Scanner::scan_with_cancel`](shekyl_scanner::Scanner::scan_with_cancel)
//! with a closure that reads [`CancellationToken::is_cancelled`].
//! The scanner-side helper exposes per-output safe-points by
//! evaluating the closure at the top of each output iteration in
//! its inner per-transaction loop (added in PR 4 C4 prep #1 at
//! `rust/shekyl-scanner/src/scan.rs:scan_transaction_with_cancel`).
//! On `is_cancelled() == true` the scanner returns
//! [`ScanOutcome::Cancelled`] without exposing partial state;
//! the producer translates to [`LocalRefreshError::Cancelled`].
//!
//! # Why the producer error carries no daemon string
//!
//! [`LocalRefreshError`] carries no attacker-controlled `String`
//! (§2.3 + §5.4.7 R6, pinned on
//! [`RefreshEngine::Error`]).
//! Per-event detail flows through the [`DiagnosticSink`] channel.
//! [`LocalRefreshError::PastFinality`] is the exception with fields,
//! and they are a [`FinalityStop`](super::error::FinalityStop): two
//! block-counts and a closed breach. The remedy is a function of that
//! span, and a daemon payload cannot land in it.
//!
//! [`docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md`]: ../../../../docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md
//! [`Scanner`]: shekyl_scanner::Scanner
//! [`ScanError::InvalidScannableBlock`]: shekyl_scanner::ScanError
//! [`Zeroizing`]: zeroize::Zeroizing

use std::time::Duration;

use curve25519_dalek::edwards::CompressedEdwardsY;
use shekyl_scanner::{ScanError, ScanOutcome, ScannableBlock, Scanner, ViewPair, MAX_OUTPUTS};
use shekyl_types::{BlockCount, BlockHash, BlockHeight, CurveTreeRoot, PCanonicalId};
use shekyl_wire::Input;
use std::collections::BTreeMap;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, warn};
use zeroize::Zeroizing;

use super::curve_tree_decode;
use super::diagnostics::{DiagnosticSink, MalformedKind, RefreshDiagnostic, SuppressedClass};
use super::refresh::{LedgerSnapshot, RefreshOptions, RefreshPhase, RefreshProgress};
use super::traits::daemon::DaemonEngine;
use super::traits::refresh::RefreshEngine;
use super::view_material::ViewMaterial;
use crate::engine::bond_watch::{release_slots_in, sightings_in};
use crate::engine::key_actor::key_set::OutputCandidates;
use crate::scan::ExitReleaseObserved;
use crate::scan::{
    BondSightingObserved, DetectedTransfer, KeyImageObserved, OwnedTxLeaves, ReorgRewind,
    ScanResult,
};

/// Maximum retries for transient per-block RPC failures.
///
/// Mirrors the constant of the same name in
/// [`crate::engine::refresh`] (kept independent at C4 to bound the
/// "moves not rewrites" diff scope; C5 collapses the two
/// definitions when the legacy free `produce_scan_result` is
/// deleted).
const MAX_BLOCK_FETCH_RETRIES: u32 = 5;

/// Initial backoff for block-fetch retries; doubles per attempt
/// up to [`MAX_RETRY_DELAY`].
const INITIAL_RETRY_DELAY: Duration = Duration::from_millis(500);

/// Upper bound on the per-attempt backoff.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Per-block ceiling for adversarial event classes per §5.4.8 #5.
/// `ScanProgress` is one-per-block by construction (the producer
/// emits at most one per block); the adversarial classes
/// (`DaemonMalformed`, `DaemonTimeout`, `DaemonProtocolError`,
/// `ReorgObserved`) cap at one per class per block. Excess
/// emissions within the same block drop silently after the
/// first-per-class `SuppressedRateLimit` notice for the attempt.
const PER_BLOCK_CEILING: u32 = 1;

/// Upper bound on intra-attempt reorg rewinds absorbed by a single
/// `produce_scan_result` call. Each detected reorg rewinds `h` backward,
/// so an *unbounded* count would let a daemon that reorgs between every
/// pair of fetches — a reorg storm, or a hostile daemon deliberately
/// spinning the wallet — stall one attempt forever. The common real case
/// is a single reorg per attempt; this budget covers legitimate
/// multi-reorg bursts while the bound guarantees termination.
///
/// Detection stays armed past the budget; only *rewinding* is bounded. A
/// reorg detected with the budget spent **fails the attempt**
/// ([`LocalRefreshError::ReorgStorm`]) rather than scanning on with
/// detection disarmed: blocks accumulated blind would merge, and while
/// ledger state is reorg-rewindable at the next refresh, the bond watch's
/// sightings are not — adoption raises the monotone cursor permanently,
/// so a stale abandoned-fork sighting collected in a blind region would
/// pass the merge's O5 checks and burn cursor slots on fork-only
/// evidence. Failing the attempt keeps every consumer consistent; the
/// retry starts clean once the chain calms.
const MAX_REORG_REWINDS_PER_ATTEMPT: u32 = 8;

// ============================================================================
// LocalRefresh aggregate
// ============================================================================

/// The Stage 1 production [`RefreshEngine`] implementor.
///
/// Holds [`ViewMaterial`] for the a-instance-scoped lifetime per
/// §5.4.7 R4; each call to
/// [`Self::produce_scan_result`] builds a fresh
/// [`shekyl_scanner::Scanner`] from the view material, runs the
/// producer-side scan loop, and returns either a complete
/// [`ScanResult`] or [`LocalRefreshError`]. See the module-level
/// rustdoc for the full per-attempt flow.
///
/// # Construction
///
/// [`Self::new`] consumes a [`ViewMaterial`] by move (the type is
/// not [`Clone`]) and is the empty-watch constructor. The assemble
/// path uses [`Self::with_bond_watch`] to arm the probe-id map.
/// Once constructed, `LocalRefresh` is shared `&LocalRefresh` for
/// the orchestrator's lifetime — calls are `&self`, with all
/// per-attempt state living in local variables of
/// [`Self::produce_scan_result`].
///
/// # `#[non_exhaustive]` not used
///
/// Every `LocalRefresh` field is private (`view_material`,
/// `scan_start_floor`, `bond_watch`). External callers cannot
/// construct or pattern-match against the struct shape regardless
/// of the outer `pub` visibility — they reach the type only through
/// [`Self::new`] / [`Self::with_bond_watch`]. The public-API surface
/// is the constructor signatures plus the (`pub(crate)`)
/// [`RefreshEngine`] impl, not the struct shape itself.
///
/// # Trait-implementation visibility
///
/// `LocalRefresh` is `pub` so external callers can name the type
/// in the orchestrator's `Engine<S, D, L, R = LocalRefresh>`
/// default (C5). The
/// [`RefreshEngine`] trait
/// it implements is itself `pub(crate)` per
/// `V3_ENGINE_TRAIT_BOUNDARIES.md` §1.4, so external callers can
/// name `LocalRefresh` but cannot reach its trait surface
/// directly — only through the inherent methods on `Engine` that
/// the C5 dispatch lands. Stage 4's trait promotion deletes the
/// `pub(crate)` annotation on the trait without changing
/// anything in this file.
pub struct LocalRefresh {
    /// View-and-spend material handed in at construction. Owned
    /// for the implementor's lifetime; the
    /// [`ZeroizeOnDrop`](zeroize::ZeroizeOnDrop) chain wipes the
    /// secret bytes when the implementor drops.
    view_material: ViewMaterial,
    /// Minimum block height for the producer scan loop (wallet
    /// birthday + session overrides). Zero means scan from
    /// `synced_height + 1` only. The orchestrator anchors the ledger
    /// when this exceeds `synced_height + 1` before taking a
    /// snapshot; see [`super::scan_floor`].
    scan_start_floor: shekyl_types::BlockHeight,
    /// The bond watch's candidate set (SA-R-6): persona canonical id →
    /// slot, inverted from the open-built `StakingBlock::persona_id_cache`
    /// (durably-retired slots already excluded at open). Public
    /// identifiers, no secret, no zeroize burden — but the id↔slot
    /// association is persona history, so the map never renders through
    /// `Debug` (the enclosing engine's hand-written `Debug` skips the
    /// refresh aggregate entirely). Empty for a wallet whose window has
    /// no cached ids; the per-block cost of a populated watch is a map
    /// lookup only for transactions that carry `Input::BondPost` (rare).
    bond_watch: BTreeMap<PCanonicalId, u32>,
    /// The release watch: persona canonical id → slot for every slot in
    /// the probe-id cache, retired ones included
    /// ([`bond_watch::release_watch_map`](crate::engine::bond_watch::release_watch_map)).
    /// A release of one of these slots is carried out to the merge, where
    /// the key owner recognises its outputs under the slot's exit keys.
    /// The same `Debug` discipline as `bond_watch`.
    release_watch: BTreeMap<PCanonicalId, u32>,
}

impl LocalRefresh {
    /// Construct a [`LocalRefresh`] from owned [`ViewMaterial`] and the
    /// scan floor, with an empty bond watch. Test doubles and wrappers
    /// that do not reconstruct staking use this; assemble uses
    /// [`Self::with_bond_watch`] — EXCEPT when the sealed staking
    /// evidence is unreadable, where assemble deliberately falls back
    /// here: the retired refusal set is unknown, so an armed watch could
    /// re-adopt durably retired slots (see the open-time reconcile in
    /// `lifecycle.rs`).
    ///
    /// The view material is held for `LocalRefresh`'s lifetime
    /// per §5.4.7 R4 a-instance-scoped; on drop the embedded
    /// [`ViewMaterial`]'s [`ZeroizeOnDrop`](zeroize::ZeroizeOnDrop)
    /// chain wipes the secret bytes.
    pub const fn new(
        view_material: ViewMaterial,
        scan_start_floor: shekyl_types::BlockHeight,
    ) -> Self {
        Self::with_bond_watch(view_material, scan_start_floor, BTreeMap::new())
    }

    /// Arm the principal scan's bond watch (SA-R-6): `id → slot` inverted
    /// from the open-built probe-id cache. The only production caller is
    /// `assemble`, the seam that already holds the cache.
    pub const fn with_bond_watch(
        view_material: ViewMaterial,
        scan_start_floor: shekyl_types::BlockHeight,
        bond_watch: BTreeMap<PCanonicalId, u32>,
    ) -> Self {
        Self {
            view_material,
            scan_start_floor,
            bond_watch,
            release_watch: BTreeMap::new(),
        }
    }

    /// Arm the release watch. The only production caller is `assemble`.
    #[must_use]
    pub fn with_release_watch(mut self, release_watch: BTreeMap<PCanonicalId, u32>) -> Self {
        self.release_watch = release_watch;
        self
    }

    /// Persisted/session scan floor wired at wallet open.
    pub(crate) const fn scan_start_floor(&self) -> shekyl_types::BlockHeight {
        self.scan_start_floor
    }

    /// Test-only oracle for the open path's watch gating: whether this
    /// instance was armed with a non-empty watch map. Production code
    /// never branches on this — the empty map already behaves as "off".
    #[cfg(test)]
    pub(crate) fn bond_watch_is_armed(&self) -> bool {
        !self.bond_watch.is_empty()
    }

    /// Build a fresh [`Scanner`] from
    /// [`Self::view_material`]. Called once per
    /// [`Self::produce_scan_result`] attempt; the scanner's
    /// secret-bearing internal copies are wiped via
    /// [`ZeroizeOnDrop`](zeroize::ZeroizeOnDrop) at attempt end.
    ///
    /// Returns [`LocalRefreshError::Internal`] if scanner
    /// construction fails. Scanner construction failure is not
    /// reachable from adversarial input: the view-material is the
    /// wallet's own key material, validated at wallet open time;
    /// failure here indicates a structural invariant violation
    /// rather than a daemon-driven failure mode.
    fn build_scanner(&self) -> Result<Scanner, LocalRefreshError> {
        let spend_pub =
            CompressedEdwardsY::from_slice(self.view_material.spend_pub.compress().as_bytes())
                .map_err(|_| LocalRefreshError::Internal)?
                .decompress()
                .ok_or(LocalRefreshError::Internal)?;

        // The view material's `view_scalar` is already a
        // `Zeroizing<Scalar>`. The scanner needs a `Zeroizing<Scalar>`
        // by value; copy the inner scalar/bytes into fresh
        // wrappers so the originals remain owned by `ViewMaterial`
        // for the implementor's lifetime. `Zeroizing<T>` derefs
        // to `T` via `Deref`; `Scalar` and `[u8; 32]` are `Copy`
        // so `*` alone suffices, while `Vec<u8>` needs `.clone()`
        // on the dereferenced inner.
        let view_scalar = Zeroizing::new(*self.view_material.view_scalar);
        let x25519_sk: Zeroizing<[u8; 32]> = Zeroizing::new(*self.view_material.x25519_sk);
        let ml_kem_dk: Zeroizing<Vec<u8>> = Zeroizing::new((*self.view_material.ml_kem_dk).clone());

        let view_pair = ViewPair::new(spend_pub, view_scalar, x25519_sk, ml_kem_dk)
            .map_err(|_| LocalRefreshError::Internal)?;

        let spend_secret: Zeroizing<[u8; 32]> = Zeroizing::new(*self.view_material.spend_secret);
        Ok(Scanner::new(view_pair, spend_secret))
    }
}

// The producer's error vocabulary (§5.4.7 R6: no attacker-controlled
// string; `PastFinality` carries the measured stop) and the bounded
// `RpcError` classification for the diagnostic stream.
#[path = "local_refresh_error.rs"]
mod producer_error;
use producer_error::classify_rpc_error;

// Where an attempt restarts after a divergence: the walk back to the fork
// and the rewind it owes the merge.
#[path = "local_refresh_fork.rs"]
mod fork;
pub(crate) use producer_error::LocalRefreshError;

// ============================================================================
// EmitState — per-attempt per-class emission budget (§5.4.8 #5 + F13-S)
// ============================================================================

/// Per-class emission state: a per-block counter and a per-attempt
/// `notice_emitted` latch.
#[derive(Debug, Default)]
struct PerClass {
    /// Per-block count of emit attempts (successful + suppressed);
    /// cleared at every block boundary by [`EmitState::reset_block`].
    counter: u32,
    /// `true` once a [`RefreshDiagnostic::SuppressedRateLimit`]
    /// notice has been emitted for this class within the current
    /// attempt. Cleared at attempt start (via
    /// [`EmitState::new`]) and **never cleared mid-attempt** — the
    /// F13-S latch.
    notice_emitted: bool,
}

/// Per-attempt per-class emission budget state.
///
/// Per §5.4.8 #5 + F6 + F13-S sub-pin: each rate-limitable
/// diagnostic class carries a per-block emission counter (cleared
/// at block boundary) and a per-attempt `notice_emitted` latch
/// (cleared at attempt start, never cleared mid-attempt). On the
/// first per-block ceiling breach for a class within an attempt,
/// [`Self::try_emit`] emits one
/// [`RefreshDiagnostic::SuppressedRateLimit`] notice and sets the
/// latch; subsequent in-class breaches within the same attempt
/// drop silently to close the emission-cadence covert channel.
///
/// [`SuppressedRateLimit`](RefreshDiagnostic::SuppressedRateLimit)
/// itself is NOT rate-limited (it exists to signal suppression;
/// rate-limiting it would defeat the purpose).
#[derive(Debug, Default)]
struct EmitState {
    daemon_malformed: PerClass,
    daemon_timeout: PerClass,
    daemon_protocol_error: PerClass,
    reorg_observed: PerClass,
    scan_progress: PerClass,
}

impl EmitState {
    /// Fresh per-attempt state: every counter at zero, every
    /// latch unset.
    fn new() -> Self {
        Self::default()
    }

    /// Clear every per-block counter. Called at the top of each
    /// per-block scan iteration. Does NOT clear the per-attempt
    /// latches (F13-S).
    fn reset_block(&mut self) {
        self.daemon_malformed.counter = 0;
        self.daemon_timeout.counter = 0;
        self.daemon_protocol_error.counter = 0;
        self.reorg_observed.counter = 0;
        self.scan_progress.counter = 0;
    }

    /// Attempt to emit `event` onto `sink` under the per-class
    /// per-block ceiling.
    ///
    /// - If the per-block counter for the event's class is below
    ///   [`PER_BLOCK_CEILING`], emit and increment.
    /// - If at-or-above the ceiling and the per-attempt latch is
    ///   unset: emit a single
    ///   [`RefreshDiagnostic::SuppressedRateLimit`] notice for
    ///   the class, set the latch, and drop the would-be event.
    /// - If at-or-above the ceiling and the latch is set: drop
    ///   the would-be event silently (F13-S latch closed).
    ///
    /// [`SuppressedRateLimit`](RefreshDiagnostic::SuppressedRateLimit)
    /// events pass through without rate-limiting (the notice
    /// itself must reach the sink to satisfy the §5.4.8 #5
    /// emission-cadence sub-pin's "exactly once per class per
    /// attempt" contract).
    fn try_emit(&mut self, sink: &dyn DiagnosticSink, event: RefreshDiagnostic) {
        let (per_class, suppressed_class) = match &event {
            RefreshDiagnostic::DaemonMalformed { .. } => {
                (&mut self.daemon_malformed, SuppressedClass::DaemonMalformed)
            }
            RefreshDiagnostic::DaemonTimeout { .. } => {
                (&mut self.daemon_timeout, SuppressedClass::DaemonTimeout)
            }
            RefreshDiagnostic::DaemonProtocolError { .. } => (
                &mut self.daemon_protocol_error,
                SuppressedClass::DaemonProtocolError,
            ),
            RefreshDiagnostic::ReorgObserved { .. } => {
                (&mut self.reorg_observed, SuppressedClass::ReorgObserved)
            }
            RefreshDiagnostic::ScanProgress { .. } => {
                (&mut self.scan_progress, SuppressedClass::ScanProgress)
            }
            RefreshDiagnostic::SuppressedRateLimit { .. } => {
                // The notice itself is never rate-limited; emit
                // directly. Bookkeeping for the suppressed class
                // happened on the suppression-triggering call.
                sink.emit(event);
                return;
            }
            RefreshDiagnostic::PersonaSealUnreadable => {
                // The orchestrator's, at most once per attempt; the
                // producer never raises it, and it has no class to budget.
                sink.emit(event);
                return;
            }
        };

        if per_class.counter < PER_BLOCK_CEILING {
            per_class.counter = per_class.counter.saturating_add(1);
            sink.emit(event);
        } else if !per_class.notice_emitted {
            per_class.counter = per_class.counter.saturating_add(1);
            per_class.notice_emitted = true;
            sink.emit(RefreshDiagnostic::SuppressedRateLimit {
                class: suppressed_class,
            });
        } else {
            per_class.counter = per_class.counter.saturating_add(1);
        }
    }
}

// ============================================================================
// RefreshEngine impl
// ============================================================================

impl RefreshEngine for LocalRefresh {
    type Error = LocalRefreshError;

    #[allow(clippy::too_many_lines)]
    // The trait method explicitly uses `-> impl Future + Send` (not
    // `async fn`) so the `Send` bound is part of the trait
    // contract per `engine/traits/refresh.rs` rustdoc. `async fn`
    // syntax would drop the explicit `+ Send` bound.
    #[allow(clippy::manual_async_fn)]
    fn produce_scan_result<D: DaemonEngine>(
        &self,
        snapshot: LedgerSnapshot,
        daemon: &D,
        opts: RefreshOptions,
        cancel: CancellationToken,
        progress: watch::Sender<RefreshProgress>,
        diagnostics: &dyn DiagnosticSink,
    ) -> impl std::future::Future<Output = Result<ScanResult, Self::Error>> + Send {
        async move {
            let mut emit_state = EmitState::new();

            // Checkpoint 2: pre-fetch.
            if cancel.is_cancelled() {
                return Err(LocalRefreshError::Cancelled);
            }

            // Daemon-tip read. Per §5.4.7 R6 memory-amplifier
            // closure: the upstream `RpcError`'s `String` payload
            // is NOT propagated; the bounded
            // `ProtocolErrorKind` classification is emitted via
            // the rate-limited diagnostic stream (per-block
            // ceiling + F13-S latch handled by `emit_state`).
            let chain_tip = match daemon.get_height().await {
                Ok(count) => count,
                Err(e) => {
                    error!(error = %e, "LocalRefresh: get_height failed");
                    emit_state.try_emit(
                        diagnostics,
                        RefreshDiagnostic::DaemonProtocolError {
                            kind: classify_rpc_error(&e),
                        },
                    );
                    return Err(LocalRefreshError::from_daemon_fault(e.fault()));
                }
            };

            // Checkpoint 3: pre-scan.
            if cancel.is_cancelled() {
                return Err(LocalRefreshError::Cancelled);
            }

            let mut scanner = self.build_scanner()?;

            // Scan from the snapshot's next scan height: genesis when
            // nothing is scanned, otherwise the block after the tip. The
            // birthday floor skip is realized entirely by the orchestrator's
            // pre-scan anchor (`scan_floor::ensure_birthday_anchor`), which
            // places the tip at the floor boundary — clamped to the daemon's
            // highest block — before this snapshot is taken. Deriving the
            // start from the anchored tip rather than re-applying the floor
            // against a freshly fetched tip keeps the start gate-consistent
            // (the merge expects the same next scan height) by construction:
            // a re-derivation could disagree with the anchored height if the
            // daemon advanced between the anchor's height read and this one,
            // breaking the merge gate. Caught up: `has_block` rejects the next
            // ordinal. A tip at the last representable height has no next
            // block, which no daemon chain reaches.
            let scan_start = snapshot
                .next_scan_height()
                .ok_or(LocalRefreshError::Internal)?;
            // `chunk` is the most this produce scans. The sync leg sets one
            // chunk and saves before the next produce, so a scan never runs
            // further than a chunk ahead of what the wallet has saved.
            // `None` scans to the node's tip: one produce, the caller's.
            let mut tip = chain_tip.next_height();
            // With no block above the tip there is no parent to check, so
            // the ledger's stamp is checked against the daemon's top
            // instead (`fork::fork_under_the_daemon_top`). A top that moved
            // without growing is a fork: the scan restarts at it, under a
            // rewind, up to the daemon's own count.
            let mut start = scan_start;
            let mut opening_rewind: Option<ReorgRewind> = None;
            if !chain_tip.has_block(scan_start) {
                match fork::fork_under_the_daemon_top(
                    daemon,
                    &snapshot,
                    &cancel,
                    &mut emit_state,
                    diagnostics,
                )
                .await?
                {
                    None => {
                        let parent_hash = parent_hash_for_start(&snapshot, scan_start);
                        return Ok(ScanResult::empty_at(scan_start, parent_hash));
                    }
                    Some((fork_height, daemon_count)) => {
                        warn!(
                            fork_height = fork_height.to_raw(),
                            daemon_count = daemon_count.to_raw(),
                            "LocalRefresh: the daemon's top no longer matches the ledger's \
                             tip and the chain did not grow past it; rewinding to the fork",
                        );
                        start = fork_height;
                        tip = daemon_count.next_height();
                        opening_rewind = Some(ReorgRewind { fork_height });
                    }
                }
            }
            let scan_end = match opts.chunk {
                Some(chunk) => start
                    .checked_add(chunk)
                    .map_or(tip, |chunk_end| chunk_end.min(tip)),
                None => tip,
            };

            // Per-block scan loop with checkpoint-5 per-output
            // cancellation via Scanner::scan_with_cancel.
            let mut effective_start = start;
            let mut block_hashes: Vec<(BlockHeight, BlockHash)> = Vec::new();
            let mut new_transfers: Vec<DetectedTransfer> = Vec::new();
            let mut spent_key_images: Vec<KeyImageObserved> = Vec::new();
            let mut bond_sightings: Vec<BondSightingObserved> = Vec::new();
            let mut exit_releases: Vec<ExitReleaseObserved> = Vec::new();
            let mut sighted_slots: std::collections::BTreeSet<u32> =
                std::collections::BTreeSet::new();
            // The rewind target carried out to the merge (the *latest* fork, which
            // is always the correct one — `fork::find_fork_point` re-measures divergence
            // from the fixed persisted window each call). `reorg_rewinds` bounds how
            // many times detection may re-fire this attempt (termination).
            // A rewind found at the top counts against the attempt's budget.
            let mut reorg_rewinds: u32 = u32::from(opening_rewind.is_some());
            let mut reorg_rewind: Option<ReorgRewind> = opening_rewind;
            // CT-5 §3.2 transit fields (A1 frozen-contract): the full per-block
            // leaf set and the consensus header `curve_tree_root`, materialized
            // here where the `ScannableBlock` is in hand and carried on
            // `ScanResult` for the merge-driven ingest (CT-5a commit 4).
            let mut block_leaves: Vec<(BlockHeight, Vec<OwnedTxLeaves>)> = Vec::new();
            let mut block_curve_tree_roots: Vec<(BlockHeight, CurveTreeRoot)> = Vec::new();

            let mut h = start;
            while h < scan_end {
                // Per-block boundary: clear per-block emission
                // counters (F13-S latches remain set).
                emit_state.reset_block();

                if cancel.is_cancelled() {
                    return Err(LocalRefreshError::Cancelled);
                }

                let scannable =
                    fetch_block_with_retry(daemon, h, &cancel, &mut emit_state, diagnostics)
                        .await?;

                // Reorg detection via running prev-hash linkage. The
                // expected parent of `h` is the hash of `h - 1` from
                // wherever it was most recently seen: the block fetched
                // earlier *in this attempt* (a reorg can land between two
                // consecutive single-height fetches — the intra-attempt
                // straddle; each fetch is atomic, but atomic reads do not
                // make the *sequence* coherent), else the persisted reorg
                // window (a reorg that landed between attempts; a birthday
                // anchor records its own parent there).
                // The running-tail and window sources are disjoint by
                // construction (tail heights are > `synced_height`, the
                // window's are ≤ it).
                //
                // BOUND: up to `MAX_REORG_REWINDS_PER_ATTEMPT` reorgs are
                // absorbed per attempt, not just the first. Each detection
                // rewinds and re-scans; a *further* reorg landing during
                // that re-scan is caught the same way. This is sound
                // because the fork walk anchors at `synced_height`, so
                // every `fork_height <= synced_height + 1 <= every block
                // this attempt accumulated` — the `clear()` below therefore
                // empties the accumulators on every reorg, and the re-scan
                // re-derives `effective_start`, keeping the result
                // internally consistent no matter how many times detection
                // fires. Detection itself is NEVER disarmed: the counter
                // bounds only how many *rewinds* the attempt absorbs, and a
                // detection past the budget aborts the attempt (`ReorgStorm`
                // below) — scanning on blind would merge blocks no linkage
                // check vouched for, which the bond watch's monotone
                // sighting adoption cannot survive (a stale fork sighting
                // would pass O5 and burn cursor slots permanently).
                // Genesis is the one block with no parent to link to.
                if !h.is_zero() {
                    let expected_parent = match block_hashes.last() {
                        Some(&(prev_h, prev_hash)) if prev_h + BlockCount::ONE == h => {
                            Some(prev_hash)
                        }
                        _ => parent_hash_for_start(&snapshot, h),
                    };
                    if let Some(expected_parent) = expected_parent {
                        if expected_parent != scannable.block.header.previous {
                            // Budget check FIRST: a further divergence with the
                            // rewind budget spent is the reorg-storm abort. The
                            // attempt merges nothing (all-or-nothing result), so
                            // no consumer sees the blind region.
                            if reorg_rewinds == MAX_REORG_REWINDS_PER_ATTEMPT {
                                warn!(
                                    height = h.to_raw(),
                                    max = MAX_REORG_REWINDS_PER_ATTEMPT,
                                    "LocalRefresh: reorg detected after the rewind budget was \
                                     spent; aborting the attempt (reorg storm)",
                                );
                                return Err(LocalRefreshError::ReorgStorm);
                            }
                            warn!(
                                height = h.to_raw(),
                                "LocalRefresh: chain reorg detected at parent of {h}, walking fork point",
                            );

                            // The fork is where the daemon diverges from the
                            // persisted window (`fork::restart_after_divergence`).
                            // The latest fork wins: it is the current
                            // divergence-from-window, so it is the correct merge
                            // rewind target even after earlier reorgs.
                            let (fork_height, rewind) = fork::restart_after_divergence(
                                daemon,
                                &snapshot,
                                scan_start,
                                h,
                                &cancel,
                                &mut emit_state,
                                diagnostics,
                            )
                            .await?;
                            reorg_rewind = rewind.or(reorg_rewind);
                            reorg_rewinds += 1;
                            if reorg_rewinds == MAX_REORG_REWINDS_PER_ATTEMPT {
                                warn!(
                                    fork_height = fork_height.to_raw(),
                                    max = MAX_REORG_REWINDS_PER_ATTEMPT,
                                    "LocalRefresh: reorg-rewind budget spent; a further \
                                     divergence this attempt aborts as a reorg storm",
                                );
                            }
                            effective_start = fork_height;

                            // Discard every block accumulated this attempt and
                            // restart from the fork. On the first reorg
                            // `fork_height <= scan_start <= every accumulated
                            // height`, so `clear()` matches the height-keyed
                            // `retain(< fork_height)` it replaces. It is also
                            // correct across a *second, shallower* reorg (a fork
                            // above the first's): there a height-keyed retain would
                            // keep now-stale lower blocks from the first-reorg
                            // chain, while the truth on that range is the new chain
                            // — which the re-scan re-fetches from `fork_height`.
                            block_hashes.clear();
                            new_transfers.clear();
                            spent_key_images.clear();
                            block_leaves.clear();
                            block_curve_tree_roots.clear();
                            // Bond sightings from the abandoned fork must go
                            // with it: their heights sit inside the final
                            // processed range, so a stale row would pass the
                            // merge's O5 contract checks and be ADOPTED as
                            // chain evidence — wrongly re-arming staking and
                            // permanently burning cursor slots (the raise is
                            // monotone by design). The canonical chain's posts
                            // are re-sighted by the re-scan from the fork
                            // (the dedup set resets with it, else the re-sight
                            // would be suppressed as a duplicate).
                            bond_sightings.clear();
                            sighted_slots.clear();
                            // A release on the abandoned fork goes with it.
                            exit_releases.clear();

                            h = fork_height;
                            continue;
                        }
                    }
                }

                // Producer-side excessive-outputs pre-pass.
                // Defense-in-depth check: every transaction whose
                // outputs.len() > MAX_OUTPUTS is rejected before
                // entering the scanner (which would also reject it
                // at scan_transaction_with_cancel entry). The
                // pre-pass exists so the producer can emit a
                // typed DaemonMalformed { ExcessiveOutputs }
                // diagnostic carrying the producer's adversarial
                // hypothesis (per-tx scan-budget inflation) rather
                // than relying on the scanner-side InvalidScannableBlock
                // catch-all.
                let miner_tx = &scannable.block.miner_transaction;
                if miner_tx.prefix.outputs.len() > MAX_OUTPUTS {
                    emit_state.try_emit(
                        diagnostics,
                        RefreshDiagnostic::DaemonMalformed {
                            kind: MalformedKind::ExcessiveOutputs,
                        },
                    );
                    return Err(LocalRefreshError::Malformed);
                }
                for tx in &scannable.transactions {
                    if tx.tx().prefix.outputs.len() > MAX_OUTPUTS {
                        emit_state.try_emit(
                            diagnostics,
                            RefreshDiagnostic::DaemonMalformed {
                                kind: MalformedKind::ExcessiveOutputs,
                            },
                        );
                        return Err(LocalRefreshError::Malformed);
                    }
                }

                let block_hash = scannable.block.hash();
                block_hashes.push((h, block_hash));

                // Collect every input's key image unfiltered. The
                // merge matches against the live wallet's
                // owned-output set; we do not pre-filter here
                // because the snapshot deliberately does not carry
                // the wallet's owned-output index.
                // The containing txid rides along (spend-quadruple leg,
                // F-9): the merge writes it into the spent row's
                // `spending_tx_hash`. Miner txs carry no wire hash, so
                // hash lazily — a `ToKey` input in a miner tx is not a
                // shape Shekyl produces, but the collection is
                // deliberately unfiltered (see comment above).
                let mut miner_tx_hash: Option<shekyl_types::TxHash> = None;
                for input in &miner_tx.prefix.inputs {
                    if let Input::ToKey { key_image, .. } = input {
                        let containing_tx_hash =
                            *miner_tx_hash.get_or_insert_with(|| miner_tx.hash());
                        spent_key_images.push(KeyImageObserved {
                            block_height: h,
                            key_image: shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
                                *key_image,
                            ),
                            containing_tx_hash,
                        });
                    }
                }
                // `Block::transaction_hashes` pairs positionally with
                // `scannable.transactions` (the scanner enforces the
                // length match at construction).
                // The chain-wide index of the next transaction's first
                // output: the block's first, past the miner transaction's.
                // The scanner walks the same order. `None` when the node
                // gave no index for the block, or the count overflows; the
                // scanner reads nothing from such a block either.
                let mut next_output_index = scannable.first_output_index.and_then(|first| {
                    first.checked_add(u64::try_from(miner_tx.prefix.outputs.len()).ok()?)
                });
                for (tx, tx_hash) in scannable
                    .transactions
                    .iter()
                    .zip(&scannable.block.transaction_hashes)
                {
                    let first_output_index = next_output_index;
                    next_output_index = next_output_index.and_then(|first| {
                        first.checked_add(u64::try_from(tx.tx().prefix.outputs.len()).ok()?)
                    });
                    // Exit-key scan: a release of one of this wallet's
                    // slots, known by its bond input (`STS-F18`). Its
                    // outputs go to the merge, where the key owner reads
                    // them under the slot's exit keys.
                    for slot in release_slots_in(tx.tx(), &self.release_watch) {
                        let candidates = first_output_index.and_then(|first| {
                            OutputCandidates::of(*tx_hash, h, first, tx.tx().clone())
                        });
                        if let Some(candidates) = candidates {
                            exit_releases.push(ExitReleaseObserved { slot, candidates });
                        }
                    }
                    for input in &tx.tx().prefix.inputs {
                        if let Input::ToKey { key_image, .. } = input {
                            spent_key_images.push(KeyImageObserved {
                                block_height: h,
                                key_image:
                                    shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
                                        *key_image,
                                    ),
                                containing_tx_hash: *tx_hash,
                            });
                        }
                    }
                    // Bond watch (SA-R-6): match against the probe-id map
                    // (`bond_watch::sightings_in`). One row per slot per
                    // attempt: the scan walks heights ascending, so the
                    // first occurrence is the earliest height — the one
                    // the merge's first-sighting semantics would keep —
                    // and duplicates stay off the channel.
                    for sighting in sightings_in(tx.tx(), h, &self.bond_watch) {
                        if sighted_slots.insert(sighting.slot) {
                            bond_sightings.push(sighting);
                        }
                    }
                }

                // CT-5 §3.2 (R1-Q2/Q3): materialize the full per-block leaf
                // set and capture the consensus header `curve_tree_root`
                // *before* `scan_with_cancel` consumes `scannable`. The decode
                // reproduces the daemon's drain order; the per-tx X7 buffer
                // bound is defense-in-depth behind the excessive-outputs
                // pre-pass above, so a `DecodeError` here maps to the same
                // `Malformed` disposition.
                let leaves = curve_tree_decode::decode_block_leaves(&scannable).map_err(|e| {
                    let kind = match e {
                        curve_tree_decode::DecodeError::ExcessiveOutputs { .. } => {
                            MalformedKind::ExcessiveOutputs
                        }
                        // The scanner refuses the same block as
                        // `InvalidScannableBlock`; the decoder sees it first.
                        curve_tree_decode::DecodeError::TransactionHashCountMismatch { .. } => {
                            MalformedKind::InvalidBlockStructure
                        }
                    };
                    emit_state.try_emit(diagnostics, RefreshDiagnostic::DaemonMalformed { kind });
                    LocalRefreshError::Malformed
                })?;
                block_leaves.push((h, leaves));
                block_curve_tree_roots.push((h, scannable.block.header.curve_tree_root));

                // Per-output safe-point cancellation (checkpoint 5)
                // via Scanner::scan_with_cancel. The closure reads
                // cancel.is_cancelled() at the top of each output
                // iteration inside scan_transaction_with_cancel
                // (the prep-1 API): after prior per-output
                // Zeroizing materials drop, before next iteration's
                // secret derivation begins.
                let mut is_cancelled_closure = || cancel.is_cancelled();
                let outcome = scanner
                    .scan_with_cancel(scannable, &mut is_cancelled_closure)
                    .map_err(|source| {
                        // Scanner-side structural rejection. Emit
                        // a typed DaemonMalformed { InvalidBlockStructure }
                        // diagnostic and return Malformed; the
                        // ExcessiveOutputs class is handled in the
                        // pre-pass above (the scanner gate is
                        // defense-in-depth).
                        debug!(height = h.to_raw(), error = %source, "LocalRefresh: scanner rejected block");
                        emit_state.try_emit(
                            diagnostics,
                            RefreshDiagnostic::DaemonMalformed {
                                kind: scanner_error_to_malformed_kind(&source),
                            },
                        );
                        LocalRefreshError::Malformed
                    })?;

                let timelocked = match outcome {
                    ScanOutcome::Completed(t) => t,
                    ScanOutcome::Cancelled => return Err(LocalRefreshError::Cancelled),
                };

                let recovered = timelocked.into_inner();
                let candidates_count = recovered.len();
                for output in recovered {
                    new_transfers.push(DetectedTransfer {
                        block_height: h,
                        output,
                    });
                }

                // ScanProgress emission at the per-block boundary
                // (rate-limited per §5.4.8 #5 / F13-S latch).
                emit_state.try_emit(
                    diagnostics,
                    RefreshDiagnostic::ScanProgress {
                        height: h,
                        candidates: candidates_count,
                    },
                );

                // Publish per-block progress on the watch channel
                // for orchestrator-side subscribers. Best-effort:
                // `watch::Sender::send` returns `Err(_)` only when
                // every receiver has been dropped, in which case
                // the producer is being cancelled anyway.
                // Per-block scanning ping: the pending-incoming summary is
                // assembled once at the orchestrator from the full
                // `ScanResult` (see `run_refresh_task`), so the streaming
                // per-block frame carries the zeroed display fields.
                _ = progress.send(RefreshProgress::phase_only(
                    Some(h),
                    block_hashes.len() as u64,
                    scan_end.saturating_sub(start).to_raw(),
                    RefreshPhase::Scanning,
                ));

                h = h + BlockCount::ONE;
            }

            Ok(ScanResult {
                processed_height_range: effective_start..scan_end,
                parent_hash: parent_hash_for_start(&snapshot, effective_start),
                block_hashes,
                new_transfers,
                spent_key_images,
                reorg_rewind,
                block_leaves,
                block_curve_tree_roots,
                bond_sightings,
                exit_releases,
            })
        }
    }
}

/// Parent hash of a scan that starts at `start`: the hash the snapshot
/// recorded one block below it.
///
/// `None` for genesis, which has no parent, and for a parent outside the
/// snapshot's window. Genesis is scanned like any other block, so a start
/// at height 1 reads genesis's recorded hash.
fn parent_hash_for_start(snapshot: &LedgerSnapshot, start: BlockHeight) -> Option<BlockHash> {
    let parent = start.checked_sub_count(BlockCount::ONE)?;
    snapshot.block_hash_at(parent)
}

/// Map a [`ScanError`] to the corresponding [`MalformedKind`]
/// diagnostic variant.
///
/// At C4 the only scanner-rejection path the producer surfaces
/// here is the catch-all `InvalidBlockStructure`. The
/// `UnsupportedProtocolVersion` variant lands at the
/// `Scanner::scan_with_cancel` entry where the producer cannot
/// observe its discriminant directly; C5/C6 may surface the
/// finer split through an extended scanner-error surface if
/// adversarial telemetry warrants.
const fn scanner_error_to_malformed_kind(_err: &ScanError) -> MalformedKind {
    MalformedKind::InvalidBlockStructure
}

/// Fetch a block at `height` with exponential backoff on
/// transient RPC failures. Cancellation is honoured both before
/// each attempt and during the inter-attempt backoff.
///
/// On any per-attempt `RpcError` (retry-eligible or terminal),
/// emits one [`RefreshDiagnostic::DaemonProtocolError`] carrying
/// the bounded [`classify_rpc_error`] classification. The
/// emission flows through `emit_state.try_emit`, so the per-block
/// ceiling + F13-S latch (§5.4.8 #5) close the
/// emission-cadence covert channel when the retry budget triggers
/// many emissions in a single block window.
async fn fetch_block_with_retry<R: DaemonEngine>(
    rpc: &R,
    height: BlockHeight,
    cancel: &CancellationToken,
    emit_state: &mut EmitState,
    diagnostics: &dyn DiagnosticSink,
) -> Result<ScannableBlock, LocalRefreshError> {
    let height_usize =
        usize::try_from(height.to_raw()).expect("block height fits in usize on 64-bit targets");

    let mut delay = INITIAL_RETRY_DELAY;
    for attempt in 0..MAX_BLOCK_FETCH_RETRIES {
        if cancel.is_cancelled() {
            return Err(LocalRefreshError::Cancelled);
        }

        match rpc.fetch_scannable_block(height_usize).await {
            Ok(b) => return Ok(b),
            Err(e) if e.fault().is_retryable() && attempt + 1 < MAX_BLOCK_FETCH_RETRIES => {
                warn!(
                    height = height.to_raw(),
                    attempt = attempt + 1,
                    max = MAX_BLOCK_FETCH_RETRIES,
                    error = %e,
                    "LocalRefresh::fetch_block_with_retry: block fetch failed, retrying",
                );
                emit_state.try_emit(
                    diagnostics,
                    RefreshDiagnostic::DaemonProtocolError {
                        kind: classify_rpc_error(&e),
                    },
                );
                tokio::select! {
                    () = cancel.cancelled() => return Err(LocalRefreshError::Cancelled),
                    () = tokio::time::sleep(delay) => {}
                }
                delay = std::cmp::min(delay * 2, MAX_RETRY_DELAY);
            }
            Err(e) => {
                error!(
                    height = height.to_raw(),
                    attempts = attempt + 1,
                    error = %e,
                    "LocalRefresh::fetch_block_with_retry: block fetch failed",
                );
                emit_state.try_emit(
                    diagnostics,
                    RefreshDiagnostic::DaemonProtocolError {
                        kind: classify_rpc_error(&e),
                    },
                );
                return Err(LocalRefreshError::from_daemon_fault(e.fault()));
            }
        }
    }

    unreachable!("fetch_block_with_retry: loop body always returns within MAX_BLOCK_FETCH_RETRIES");
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[path = "local_refresh_tests.rs"]
mod tests;

// ============================================================================
// Producer property tests (§5.4.6: emission/return coherence +
// producer-panic-safety)
// ============================================================================

/// End-to-end property tests for [`LocalRefresh::produce_scan_result`].
///
/// These tests are the **executable definition** of two §5.4.6
/// producer-side contracts:
///
/// 1. **Emission/return coherence** ([`§5.4.6 emission/return
///    coherence pin`]): every non-[`RefreshError::Cancelled`]
///    [`LocalRefreshError`] return is preceded by at least one
///    corresponding [`RefreshDiagnostic`] emission of the
///    appropriate class; no error-class
///    `RefreshDiagnostic` (`DaemonProtocolError`, `DaemonMalformed`,
///    `DaemonTimeout`) is followed by an `Ok` return. The
///    [`coherence_*`](self) tests pin specific classes; the
///    [`coherence_proptest_fuzz_chain_and_injection`](self) proptest
///    fuzzes the input space.
/// 2. **Producer-panic-safety** ([`§5.4.6 producer-panic-safety pin`]):
///    a [`PanickingSink`] that unwinds at the first emission
///    propagates the panic out of `produce_scan_result` without
///    leaking half-emitted scan state and without leaving the
///    cancellation token in an inconsistent state. The
///    [`panic_safety_*`](self) tests pin one scenario per
///    [`PanickingSinkTrigger`] class.
///
/// Per the §5.4.6 canonical-reference pin: when prose and test
/// behavior diverge, test behavior is authoritative; a PR that
/// changes producer-side error/emission shapes must re-anchor the
/// prose against the test, not the reverse.
///
/// [`§5.4.6 emission/return coherence pin`]: ../../../../../../../docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md
/// [`§5.4.6 producer-panic-safety pin`]: ../../../../../../../docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md
#[cfg(test)]
#[path = "local_refresh_property_tests.rs"]
mod producer_property_tests;
