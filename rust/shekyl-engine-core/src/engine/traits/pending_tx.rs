// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `PendingTxEngine` trait surface.
//!
//! Per [`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`] §2.4 and
//! [`docs/design/STAGE_1_PR_5_PENDING_TX_ENGINE.md`] §4 (Phase 0a +
//! 0e + 0f + 0m binding form), `PendingTxEngine` owns the reservation
//! lifecycle for the wallet's `PendingTx` flow: `build` reserves
//! inputs against the current ledger snapshot and produces a
//! caller-visible `PendingTx` handle; `submit` dispatches the
//! reservation's tx bytes to the daemon and resolves the in-flight
//! state per the (γ) lean state shape; `discard` releases a
//! consumer-held reservation; `signal_mempool_evicted` admits a
//! consumer-observed mempool eviction per the F2 ownership-boundary
//! adjudication (segment-2i G1); `outstanding_reservations` reports the
//! reservations awaiting resolution.
//!
//! # Round 3 disposition: `&self` over `&mut self`
//!
//! All mutating methods take `&self`, not `&mut self`, per
//! [`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`] §2 `&mut → &self` sweep.
//! The Stage 1 implementor [`LocalPendingTx`] carries
//! `Mutex<PendingTxState>` for interior mutability over the
//! (γ) three-collection shape (`output_locks` / `consumer_held` /
//! `in_flight`); every mutating handler acquires the mutex once and
//! holds it across the lock claim/release + collection move + sink
//! emit per the **handler-atomicity discipline (segment-2h P7 pin)**.
//! Stage 4's `ActorRef<PendingTxActor>` replaces the runtime mutex
//! with mailbox-FIFO serialization; the trait surface is identical
//! across both stages.
//!
//! # Poisoning-handling asymmetry (deliberate)
//!
//! The Stage 1 implementor handles a poisoned `Mutex<PendingTxState>`
//! two different ways by method, and the split is intentional. The
//! mutators (`build` / `submit` / `discard` / `signal_mempool_evicted`)
//! map a poisoned lock to a domain error
//! (`SendError::BuildInvariant`, `SubmitError::ReservationNotFound`,
//! `PendingTxError::ReservationNotFound`) so the failure surfaces on
//! the fallible path the caller is already handling. `outstanding` —
//! an infallible `usize` read with no error channel — instead panics
//! on poisoning (`.expect("pending-tx state lock poisoned")`). A
//! poisoned lock means a prior holder panicked mid-mutation; the read
//! cannot invent a meaningful count from torn state, so it fails
//! loudly rather than returning a number computed from it. Each
//! method's `# Panics` section states which disposition it takes.
//!
//! # Concrete-typed returns (segment-2h `Self::Error` retirement)
//!
//! The trait does NOT declare an associated `Error` type. The
//! `build` / `submit` / `discard` / `signal_mempool_evicted` methods
//! return concrete types directly:
//!
//! - `build → Result<PendingTx, SendError>` — build-time validation
//!   vocabulary (insufficient funds, no spendable outputs, selector
//!   contract violation per F4).
//! - `submit → Result<SubmitOutcome, SubmitError>` — submit-time
//!   outcome: success is the identity-bearing
//!   [`SubmitOutcome`](crate::engine::pending::SubmitOutcome)
//!   (`Accepted` / `AlreadyInPool` / `AlreadyInChain { height }`, all
//!   sharing the §2.5 lock disposition); errors discriminate
//!   `TerminalErrorKind` (drops from `in_flight` on resolution) vs.
//!   `AmbiguousErrorKind` (R9 daemon-side-authority preserved; rid
//!   stays `in_flight`) vs. `SnapshotInvalidated` (segment-2h F1 lazy
//!   R5 disposition).
//! - `discard → Result<(), PendingTxError>` — F2 ownership-boundary
//!   discrimination (`DiscardBlockedPendingDaemonAck` vs.
//!   `ReservationNotFound`).
//! - `signal_mempool_evicted → Result<(), PendingTxError>` — Phase
//!   0m surface; emits `Discarded { reason: MempoolEvicted }` on
//!   success.
//!
//! The split exists because the four vocabularies cover distinct
//! domains; collapsing them into a single associated type would
//! force consumers to discriminate by variant rather than by error
//! type (Round 2 Q9.8 closure).
//!
//! # `Send + Sync + 'static` supertrait
//!
//! The supertrait bound supports the Stage 4 `kameo`-equivalent
//! actor wrap of [`LocalPendingTx`] as the actor body. Listing it
//! at the trait surface catches the common failure mode where a
//! trait that "happens to be `Send + Sync + 'static` today" gains
//! a non-`Send` field (a `Signer` impl holding a non-`Send` HSM
//! handle, a `FeeEstimator` impl holding a non-`Send` RPC client)
//! before the actor wrap forces the issue.
//!
//! # Visibility (`pub(crate)`)
//!
//! Per [`super`]'s visibility doc: traits ship `pub(crate)`; consumers
//! reach functionality via [`Engine<S>`](super::super::Engine)'s
//! inherent methods, not via direct trait dispatch.
//!
//! [`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`]: ../../../../../docs/V3_ENGINE_TRAIT_BOUNDARIES.md
//! [`docs/design/STAGE_1_PR_5_PENDING_TX_ENGINE.md`]: ../../../../../docs/design/STAGE_1_PR_5_PENDING_TX_ENGINE.md
//! [`LocalPendingTx`]: super::super::local_pending_tx::LocalPendingTx

use std::future::Future;

use crate::engine::diagnostics::DiscardReason;
use crate::engine::dispatch_durability::LedgerCommit;
use crate::engine::error::{PendingTxError, SendError, SubmitError};
use crate::engine::pending::{
    OutstandingReservations, PendingTx, ReservationId, SubmitReceipt, TxRequest,
};

/// Engine-side surface for the [`PendingTx`] lifecycle (§2.4).
///
/// Implementors carry the (γ) three-collection state
/// (`output_locks` / `consumer_held` / `in_flight`) under interior
/// mutability (Stage 1) or actor-local state (Stage 4) and serve
/// the five-method surface uniformly across both stages.
///
/// # Supertrait bounds
///
/// - `Send + Sync + 'static` — see module-level rustdoc.
/// - **Not** `Clone` — implementors hold `Arc<S: Signer>` (spend
///   material; not safely `Clone`-derived per the architectural-
///   inheritance discipline) so a forced `Clone` would re-introduce
///   the secret-duplication hazard.
///
/// # Trait-parameter taxonomy
///
/// The Stage 1 implementor [`LocalPendingTx`] is parameterized on
/// the secondary-engine trait surfaces (`Signer` / `OutputSelector`
/// / `FeeEstimator`) plus the `LedgerEngine` handle for
/// snapshot-id reads at submit-time; the parameterization is an
/// implementor concern, not a trait-surface concern (the trait
/// itself takes no generic parameters).
///
/// [`LocalPendingTx`]: super::super::local_pending_tx::LocalPendingTx
pub(crate) trait PendingTxEngine: Send + Sync + 'static {
    /// Build a pending transaction against the current ledger
    /// snapshot; reserves the selected inputs in `consumer_held`
    /// and returns the [`PendingTx`] handle to the caller.
    ///
    /// On success the rid is inserted into `consumer_held` with
    /// the build-time `Instant`; the selected outputs are locked
    /// in `output_locks` (`output → rid` keying enforces the
    /// no-double-spend P6 invariant). A
    /// `PendingTxDiagnostic::BuildSucceeded` is emitted via the
    /// constructor-bound `DiagnosticSink` (per §5.0.3
    /// emission/return coherence R8 pin).
    ///
    /// # Errors
    ///
    /// Returns [`SendError`] for build-time validation failures
    /// (insufficient funds, no spendable outputs, selector
    /// rejected the request per the F4 caller-side subset
    /// re-verification discipline, fee estimator unavailable,
    /// etc.). Per the Round 2 Q9.8 closure, [`SendError`] is the
    /// build-time vocabulary; runtime invariants surface through
    /// [`PendingTxError`] on later trait calls.
    ///
    /// # `Send` futures via `impl Future + Send`
    ///
    /// Uses the explicit
    /// `-> impl Future<Output = Result<PendingTx, SendError>> + Send`
    /// return type rather than `async fn` so the `Send` bound on
    /// the returned future is part of the trait contract (callers
    /// `tokio::spawn` the future and need `Send` propagation
    /// through monomorphization). Matches the
    /// [`RefreshEngine`](super::refresh::RefreshEngine) and
    /// [`LedgerEngine`](super::ledger::LedgerEngine) precedents.
    ///
    /// # Cancellation
    ///
    /// Class **b** per §4: `build` allocates a reservation and
    /// mutates the (γ) tracker. The Stage 1 implementor's
    /// `build_sync` runs fully synchronously under one
    /// `Mutex<PendingTxState>` guard, wrapped in eager
    /// [`std::future::ready`], so the reservation is created at call
    /// time with no torn-state window. A future dropped/abandoned
    /// before the returned [`PendingTx`] handle is consumed leaves a
    /// reservation with no holder; the **R8 TTL safety-net**
    /// (`ReservationTTLConfig`, keyed off each entry's `created_at`)
    /// reclaims it — see [`submit`](Self::submit)'s staleness note.
    /// At Stage 4 a drop after the message reaches the mailbox is
    /// observation-only.
    ///
    /// # Idempotency
    ///
    /// **No** per §4: each call mints a fresh, monotonic
    /// [`ReservationId`] and reserves inputs anew. Repeated builds do
    /// not coalesce.
    ///
    /// # Panics
    ///
    /// **Does not panic on mutex poisoning** — the Stage 1
    /// implementor maps a poisoned `Mutex<PendingTxState>` to
    /// [`SendError::BuildInvariant`]. The only panic is the
    /// `state.next_id` `u64`-overflow `.expect(...)`, unreachable in
    /// practice (a single engine handle cannot mint 2⁶⁴
    /// reservations). Contrast [`outstanding`](Self::outstanding),
    /// which panics on poisoning; the asymmetry is deliberate (see
    /// the module-level rustdoc).
    fn build(
        &self,
        request: TxRequest,
    ) -> impl Future<Output = Result<PendingTx, SendError>> + Send;

    /// Submit the named reservation to the daemon.
    ///
    /// **Collection-move discipline (segment-2h P4 table).** On
    /// entry, `id` MUST be in `consumer_held` (else returns
    /// `SubmitError::ReservationNotFound` or
    /// `SubmitError::SubmitAlreadyPending` per the P3 / P2
    /// discriminating switch). On `submit` dispatch, the rid
    /// moves from `consumer_held` to `in_flight`; on daemon
    /// resolution, the rid either (a) drops from `in_flight` on
    /// `TerminalErrorKind` outcomes (and the engine emits
    /// `Discarded { rid, DaemonRejectedTerminal { kind } }`), or
    /// (b) drops from `in_flight` on `AmbiguousErrorKind` outcomes
    /// once the send journal's row holds the inputs at its dispatch
    /// height (R9 daemon-side-authority per Finding 2: the submit
    /// watchdog re-offers the same bytes until a verdict; the engine
    /// emits `SubmitPendingResolution { rid, tx_hash, kind }`), or (c)
    /// drops from `in_flight` on accept, once the journal's row holds
    /// them (and the engine emits `SubmitSucceeded { rid, tx_hash }`).
    /// A submit dropped before its verdict hands over the same way.
    ///
    /// **Staleness + re-anchor (CT-5d, `docs/design/CT5D_REANCHOR.md`).** The
    /// *reference block* the proof is anchored to is the staleness authority
    /// (this replaces the older `SnapshotId` check, which invalidated on every
    /// tip advance). Before dispatch the handler tests `should_reanchor(tip,
    /// reference) || reference_orphaned(reference)`; a still-canonical, in-window
    /// reference broadcasts as-is. When stale, the handler **re-anchors** in
    /// place (the reprove path: fresh reference, re-assemble, re-sign) and
    /// gates the broadcast on consent: `seen_gen` — the `content_gen` the
    /// consumer last reviewed on the [`PendingTx`] handle — must match the
    /// reservation's current `content_gen`. A re-anchor that changes the realized
    /// `(fee, recipients, change)` advances `content_gen` and returns
    /// [`SubmitError::ContentChanged`] (carrying the advanced generation)
    /// **without broadcasting**; the reservation stays `consumer_held` (no
    /// auto-release, lazy R5) with the fresh proof, and the consumer resubmits
    /// with the advanced `content_gen` to broadcast. A reference that cannot
    /// anchor yet returns [`SubmitError::ReanchorUnavailable`];
    /// one needing reselection (deep reorg / fee escalation) returns
    /// [`SubmitError::ReselectionRequired`]. R8 TTL handles abandonment.
    ///
    /// # Errors
    ///
    /// Returns [`SubmitError`] for the full submit-time outcome
    /// taxonomy; see [`SubmitError`]'s rustdoc.
    ///
    /// # Cancellation
    ///
    /// Class **b** per §4: the system's network-side-effecting method
    /// alongside `DaemonEngine::submit_transaction`. Before dispatch
    /// the rid moves `consumer_held → in_flight`; a drop *after*
    /// dispatch does **not** un-send — the rid stays `in_flight` and
    /// the daemon owns resolution authority (R9). The Stage 1 body is
    /// synchronous under eager [`std::future::ready`]; at Stage 4 a
    /// drop after the message reaches the mailbox is observation-only.
    ///
    /// # Idempotency
    ///
    /// **Conditionally** per §4: a second `submit` on a rid already
    /// `in_flight` returns [`SubmitError::SubmitAlreadyPending`] (P2)
    /// rather than re-dispatching, and the daemon de-duplicates by tx
    /// hash downstream. Caller-driven retry is therefore safe.
    ///
    /// # Panics
    ///
    /// **Does not panic on mutex poisoning** — the Stage 1
    /// implementor maps a poisoned `Mutex<PendingTxState>` to
    /// [`SubmitError::ReservationNotFound`]. The only panic is the
    /// at-most-one-collection internal invariant
    /// (`panic!("invariant: rid is in at most one of consumer_held /
    /// in_flight")`), unreachable unless the collection-move
    /// discipline above is violated. Contrast
    /// [`outstanding`](Self::outstanding), which panics on poisoning;
    /// the asymmetry is deliberate (see the module-level rustdoc).
    /// `seen_gen` is the `content_gen` the consumer last reviewed on the
    /// [`PendingTx`] handle (CT-5d §4); it gates broadcast so a re-anchor cannot
    /// silently change the authorized content out from under the consumer.
    ///
    /// Success is the identity-bearing [`SubmitOutcome`](crate::engine::pending::SubmitOutcome): a fresh accept,
    /// a pool-resident duplicate, or the daemon's already-in-chain claim
    /// with its claimed height. All three share the §2.5 lock disposition
    /// — the verdict informs the consumer, it never changes what the
    /// engine does with the reservation or the F14 lock.
    ///
    /// `commit` is the durable-save capability the engine lends for this
    /// one call: the dispatch record is saved through it before the bytes
    /// can leave ([`commit_dispatch`](crate::engine::dispatch_durability::commit_dispatch)),
    /// and a failed save returns [`SubmitError::DispatchNotSaved`] with
    /// nothing sent. A definite verdict's journal edit is saved through
    /// the same `commit`, under one ledger write guard, before this
    /// returns. [`SubmitReceipt::verdict_saved`] reports that save.
    fn submit<C: LedgerCommit>(
        &self,
        id: ReservationId,
        seen_gen: u64,
        commit: &C,
    ) -> impl Future<Output = Result<SubmitReceipt, SubmitError>> + Send;

    /// Discard the named reservation with an explicit reason.
    ///
    /// **F2 ownership-boundary discipline (segment-2h pin).**
    /// Consumer-initiated `discard` on a reservation in
    /// `in_flight` returns
    /// `PendingTxError::DiscardBlockedPendingDaemonAck`; the
    /// daemon owns the resolution authority while the rid is
    /// `in_flight` (Finding-2 ambiguous-outcome handling). On
    /// `consumer_held` rids, the handler atomically removes the
    /// rid from `consumer_held`, releases `output_locks` for the
    /// rid, and emits `PendingTxDiagnostic::Discarded { rid,
    /// reason }`.
    ///
    /// # Errors
    ///
    /// - [`PendingTxError::ReservationNotFound`] if `id` is not in
    ///   `consumer_held` (either never existed or already
    ///   resolved).
    /// - [`PendingTxError::DiscardBlockedPendingDaemonAck`] if
    ///   `id` is in `in_flight` (F2 ownership-boundary rejection).
    ///
    /// # Cancellation
    ///
    /// **Not a concept** per §4: `discard` is a synchronous `fn` (not
    /// `async`), so it cannot be cancelled mid-call. Listed as `n/a`
    /// in the async-story table.
    ///
    /// # Idempotency
    ///
    /// **No** per §4: a second `discard` of the same rid returns
    /// [`PendingTxError::ReservationNotFound`] (the rid left
    /// `consumer_held` on the first call). The *end state* is
    /// unchanged across the repeat, but the return value is not a
    /// success — callers that treat "already gone" as success must
    /// map [`ReservationNotFound`](PendingTxError::ReservationNotFound)
    /// themselves.
    ///
    /// # Panics
    ///
    /// **Does not panic on mutex poisoning** — the Stage 1
    /// implementor maps a poisoned `Mutex<PendingTxState>` to
    /// [`PendingTxError::ReservationNotFound`]. The only panic is the
    /// at-most-one-collection internal invariant
    /// (`panic!("invariant: rid is in at most one of consumer_held /
    /// in_flight")`), unreachable unless the collection-move
    /// discipline is violated.
    fn discard(&self, id: ReservationId, reason: DiscardReason) -> Result<(), PendingTxError>;

    /// Signal that a previously-submitted reservation's tx has
    /// been observed evicted from the daemon's mempool (Phase 0m
    /// per segment-2i G1 disposition).
    ///
    /// **F2 ownership-boundary adjudication (segment-2i G1 pin).**
    /// Mempool eviction is an *observation* the consumer made
    /// that the actor couldn't make itself (the actor has no
    /// direct visibility into the daemon's mempool state); the
    /// observation is *of a state already terminal at the network
    /// level* (the tx is gone from the mempool; the daemon will
    /// never `Accept` it). The signal admits one specific
    /// observation under F2; it does NOT admit consumer-side
    /// terminal *decisions* (a hypothetical
    /// `signal_user_force_cancel` shape that F2 forbids). The
    /// narrow-vs-wide method-shape question is adjudicated
    /// per-method: each new "consumer signals terminal"
    /// candidate gets its own narrow method and its own F2
    /// adjudication entry. A wider
    /// `signal_external_terminal(rid, reason)` shape would
    /// silently admit decision-class signals; the narrow shape
    /// preserves the per-method F2 adjudication grep-ability
    /// that the wider shape forecloses.
    ///
    /// On success: the rid drops from `in_flight`, `output_locks`
    /// are released for the rid, and the engine emits
    /// `PendingTxDiagnostic::Discarded { rid, reason:
    /// DiscardReason::MempoolEvicted }` (all within a single
    /// P7-atomic handler step).
    ///
    /// # Errors
    ///
    /// - [`PendingTxError::ReservationNotFound`] if `rid` is not in
    ///   `in_flight` — including rids in `consumer_held` (eviction
    ///   is meaningful only for in-flight reservations; consumer-
    ///   held reservations were never submitted to the daemon).
    ///
    /// # Cancellation
    ///
    /// **Not a concept** per §4: a synchronous `fn` (not `async`);
    /// listed as `n/a` in the async-story table.
    ///
    /// # Idempotency
    ///
    /// **No** per §4: a second call for the same rid returns
    /// [`PendingTxError::ReservationNotFound`] (the rid left
    /// `in_flight` on the first call). The end state is unchanged
    /// across the repeat.
    ///
    /// # Panics
    ///
    /// **Does not panic.** The Stage 1 implementor maps a poisoned
    /// `Mutex<PendingTxState>` to
    /// [`PendingTxError::ReservationNotFound`] and otherwise returns a
    /// domain error for a missing rid; there is no `panic!` or
    /// poisoning-`expect` on this path (eviction targets `in_flight`
    /// only, so it has no at-most-one collection-move branch to
    /// assert).
    // STAGED: consumer of record is the Stage-4 `MempoolMonitorActor`
    // (STAGE_1_PR_5_PENDING_TX_ENGINE.md §5.6.10 G1; FOLLOWUPS
    // "`MempoolMonitorActor` consumer actor", pre-genesis). Not the cadence
    // driver's job — ENGINE_CADENCE_DRIVER.md §6.
    #[allow(dead_code)]
    fn signal_mempool_evicted(&self, rid: ReservationId) -> Result<(), PendingTxError>;

    /// The in-process reservations awaiting resolution, split as
    /// [`OutstandingReservations`]: `consumer_held`'s ids (built, not
    /// submitted) and `in_flight`'s count (submits still running), per
    /// the (γ) lean state shape. Both halves are read under one lock, so
    /// a reservation moving between them is counted once.
    ///
    /// # Cancellation
    ///
    /// Synchronous read with no side effect; not awaitable.
    ///
    /// # Idempotency
    ///
    /// **Yes**: a snapshot read of the current `consumer_held` and
    /// `in_flight` collections. Repeated calls observe whatever
    /// value the last mutating call left in place.
    ///
    /// # Panics
    ///
    /// The Stage 1 implementor panics on mutex poisoning
    /// (`.expect("pending-tx state lock poisoned")`). This is the
    /// **one** method that genuinely panics on poisoning — the
    /// mutators ([`build`](Self::build), [`submit`](Self::submit),
    /// [`discard`](Self::discard),
    /// [`signal_mempool_evicted`](Self::signal_mempool_evicted)) map
    /// poisoning to a domain error instead. The asymmetry is
    /// deliberate; see the module-level rustdoc.
    fn outstanding_reservations(&self) -> OutstandingReservations;

    /// How many reservations [`outstanding_reservations`] reports.
    ///
    /// [`outstanding_reservations`]: Self::outstanding_reservations
    fn outstanding(&self) -> usize {
        self.outstanding_reservations().count()
    }

    /// Test-only: mint a dummy consumer-held reservation so tests can
    /// exercise reservation-gated refusals (the `-29202` reservations
    /// half) without a funded build harness. Default no-op; the Stage 1
    /// implementor overrides.
    #[cfg(test)]
    fn test_hold_reservation(&self) {}
}
