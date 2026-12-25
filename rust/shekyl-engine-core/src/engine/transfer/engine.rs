// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`LocalPendingTx`] — production pending-tx implementor.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use shekyl_curve_tree::{
    should_reanchor, two_sided_reference_height, AssembleInput, BlockHash, BlockHeight,
    CurveTreeRoot, ReferenceBlock, TwoSidedRefusal, REF_ANCHOR_AGE,
};
use shekyl_units::AtomicUnits;

use super::super::curve_tree_actor::{CurveTreeHandle, CurveTreeHandleError};
use super::super::diagnostics::{
    emit_pending_tx_diagnostic, BuildErrorKind, BuildRequestSummary, DiagnosticSink, DiscardReason,
    PendingTxDiagnostic,
};
use super::super::error::{
    OutputSelectorError, PendingTxError, SendError, SignerError, SubmitError,
};
use super::super::fee_estimator::{FeeEstimationContext, FeeEstimator};
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::ledger_owner::{LedgerHandle, LedgerStopped};
use super::super::ledger_spend::SpendView;
use super::super::network::Network;
use super::super::output_selector::{transfer_input_limit, OutputSelector, SelectedOutputs};
use super::super::pending::{
    InFlightSubmit, PendingTx, ReservationId, ReservationTTLConfig, SubmitReceipt, TxHash,
    TxRecipient, TxRecipientSummary, TxRequest,
};
use super::super::refresh::{derive_snapshot_id, LedgerSnapshot};
use super::super::signer::{SignedTransfer, Signer, TransferSigningContext};
use super::super::signing_assembly::assemble_tx_to_sign;
use super::super::traits::key::FeeDirective;
use super::super::transaction_submitter::{canonical_tx_id, wire_fee};
use super::super::transaction_submitter::{SubmitSuccess, SubmitterError, TransactionSubmitter};
use super::super::tx_counts::{InputCount, OutputCount};
use super::super::tx_fee_model::build_fee_directive;

use super::super::fee_convergence::{converge_transfer, Converged, DustRules, TransferFault};
use super::super::fee_variant::selection_target;
use super::candidates::{CandidatePartition, SelectionFunds};
use super::dispatch::DispatchFacts;
use super::reservation_cleanup::UnverdictedDispatchGuard;
use super::support::{
    build_error_kind, fail_build_after_attempted, map_fee_estimator_error,
    map_handle_err_to_reanchor, map_signer_error, release_output_locks_for,
    selector_subset_violation, sign_fault_of, with_pending_tx_state_mut, TreeSpendGate,
};
use super::types::{
    ConsumerHeldEntry, ContentFingerprint, HeldInput, OutputId, PendingTxState, ReanchorError,
    ReanchorOutcome, RescanRequest, SubmitLoopBreaker, REANCHOR_MAX_RETRIES,
};

// ============================================================================
// LocalPendingTx aggregate
// ============================================================================

/// Stage 1 production [`PendingTxEngine`](super::super::traits::PendingTxEngine) implementor.
///
/// Holds the four constructor-bound dependencies (signer, output
/// selector, fee estimator, ledger handle), the diagnostic sink, the
/// per-collection TTL config, the wallet network, and the engine's
/// `Mutex<PendingTxState>` per the (γ) lean shape.
///
/// # Construction
///
/// [`Self::new`] is the only constructor; it consumes the
/// `Arc<S: Signer>` (the secrets-holding signer per §5.4 R11 (b);
/// `LocalPendingTx` delegates all spend-secret access through the
/// `Signer` trait surface and never holds spend material directly),
/// owns the `O: OutputSelector` and `F: FeeEstimator` aggregates by
/// value, and takes the ledger owner's [`LedgerHandle`] by value.
/// Every ledger read and edit is a question to that owner, asked
/// while this engine's lock is not held.
///
/// # `#[non_exhaustive]` not used
///
/// `LocalPendingTx` fields are all private (`pub(crate)` at most for
/// test introspection). External callers cannot construct or
/// pattern-match against the struct shape regardless of the outer
/// `pub` visibility — they reach the type only through
/// [`Self::new`]. Future revisions add fields through `Self::new`
/// API revisions; the public-API surface is the constructor
/// signature plus the (`pub(crate)`)
/// [`PendingTxEngine`](super::super::traits::PendingTxEngine) impl, not the
/// struct shape itself.
///
/// # Not `Debug`
///
/// `LocalPendingTx` does not derive [`Debug`] because the
/// `signer: Arc<S>` field's implementor (the default
/// [`LocalSigner`](super::super::signer::LocalSigner)) holds sensitive
/// material (`AllKeysBlob`) and is explicitly non-`Debug` per F3
/// sensitive-material discipline. The pattern matches
/// [`LocalRefresh`](super::super::local_refresh::LocalRefresh) and
/// [`Engine`](super::super::Engine).
///
/// # Trait-implementation visibility
///
/// `LocalPendingTx` is `pub` so external callers can name the type
/// in the orchestrator's `Engine<S, D, L, R, P = LocalPendingTx<…>>`
/// default (C6). The
/// [`PendingTxEngine`](super::super::traits::PendingTxEngine) trait it
/// implements is itself `pub(crate)` per `V3_ENGINE_TRAIT_BOUNDARIES.md`
/// §1.4, so external callers can name `LocalPendingTx` but cannot
/// reach its trait surface directly — only through the inherent
/// methods on `Engine` that the C6 dispatch lands.
//
// `private_bounds` allow: the constructor bounds (`Signer`,
// `OutputSelector`, and the rest) are `pub(crate)` traits. External
// callers name `LocalPendingTx` in `Engine`'s default and cannot reach
// those traits. The same allow lives on `Engine` for the same reason.
//
#[allow(private_bounds)]
pub struct LocalPendingTx<S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    /// Spend-secret holder. `Arc<S>` because the constructor takes
    /// a pre-`Arc`'d signer (the default
    /// [`LocalSigner`](super::super::signer::LocalSigner) is held under
    /// `Arc<AllKeysBlob>` per §5.4 R11 (b); the surrounding Arc lets
    /// the engine clone-share the signer with future spawn sites
    /// without re-cloning the secret bytes).
    pub(crate) signer: Arc<S>,
    /// Output-selection strategy; held by value because typical
    /// implementors (e.g., the default
    /// [`WalletGreedyOutputSelector`](super::super::output_selector::WalletGreedyOutputSelector))
    /// are zero-sized and need no sharing semantics.
    pub(crate) output_selector: O,
    /// Fee-estimation strategy; held by value for the same reason
    /// as `output_selector`.
    pub(crate) fee_estimator: F,
    /// Atomic fee-snapshot source (§3.2 / PF2); separate from `F`.
    pub(crate) fee_snapshot_source: FS,
    /// Daemon (or test) transaction broadcaster.
    pub(crate) submitter: Arc<TS>,
    /// The ledger owner's handle (a clone of [`Engine`](super::super::Engine)'s).
    /// Every ledger read and edit is a question to the owner, asked while
    /// this engine's lock is not held ([`super::super::ledger_spend`]).
    pub(crate) ledger: LedgerHandle,
    /// Clone of [`Engine`](super::super::Engine)'s FCMP++ curve-tree actor handle, used
    /// to read the tree's `ingested_tip_height` at build time and gate the
    /// spendable set on `min(synced_height, tree_cursor)` (CT-5 §3.2.1 D1/D3,
    /// commit 4b). `None` only in direct-construction unit tests that exercise
    /// selection/fee logic without a tree; the production assembly site
    /// (`engine/lifecycle.rs`) always supplies `Some`. When `None` the spend
    /// gate is inert (every matured output is selectable, the pre-4b behavior).
    pub(crate) curve_tree: Option<CurveTreeHandle>,
    /// Diagnostic sink (segment-2f §5.0.2.1 sink-binding closure).
    pub(crate) sink: Arc<dyn DiagnosticSink>,
    /// Per-collection reservation TTL config (Phase 0l). Consumed by
    /// the C7 R8 TTL sweep; constructor-held at C5β.
    #[allow(dead_code)]
    pub(crate) ttl: ReservationTTLConfig,
    /// Network the wallet was opened against; consumed when decoding
    /// recipient addresses at signing time.
    pub(crate) network: Network,
    /// Engine state guarded by [`Mutex`] for interior mutability;
    /// see [`PendingTxState`] rustdoc.
    pub(crate) state: Arc<Mutex<PendingTxState>>,
    /// Woken when a rescan's wipe mark drops: a build that found the mark
    /// set waits here ([`PendingTxState::wiping`]).
    pub(crate) wipe_done: tokio::sync::Notify,
    /// Build-serialization permit (W-B step 1, `docs/FOLLOWUPS.md`
    /// "build concurrency permit stays 1"): exactly one `build` runs at
    /// a time, **engine-owned** so every embedder — wallet-rpc under a
    /// read lock, the in-process GUI — inherits the serialization now
    /// that `Engine::build_pending_tx` takes `&self`. This
    /// preserves the pre-relaxation network observable: one
    /// `AssembleTx` membership round-trip against the segment layer at
    /// a time. Raising the count is a rule-21 reopen gated on
    /// anonymized segment fetch (correlated-burst observable) — never a
    /// throughput tweak.
    pub(crate) build_permit: tokio::sync::Semaphore,
    /// Test-only: overrides the Phase 1 daemon stub on the next
    /// `submit` after `SubmitAttempted` (PR 5 C7 R9 per-error-class
    /// coverage). FIFO not required — one slot consumed per submit.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) submit_daemon_outcome: Mutex<Option<Result<SubmitSuccess, SubmitterError>>>,
}

pub(super) struct BuiltPendingMeta {
    pub(super) fee: AtomicUnits,
    pub(super) selected: SelectedOutputs,
    pub(super) synced: shekyl_types::BlockHeight,
    pub(super) tip_hash: BlockHash,
    /// Output locks are held from assembly until `consumer_held` commit.
    pub(super) reservation_id: ReservationId,
    /// The key set the selected inputs are owned under
    /// ([`SpendView::source`]).
    pub(super) source: shekyl_engine_state::KeySet,
}

/// The output of the synchronous selection phase (CT-5c): the reserved inputs
/// and the fee directive, decided under the state lock so the re-check, the
/// `AssembleTx` round-trip and the fold run without it. The inputs are named
/// by global index; the owner answers their identities (the re-check,
/// [`LedgerHandle::hold_inputs`]) before the paths are asked for.
#[allow(private_bounds)]
pub(super) struct BuildSelected {
    /// The request as built: a sweep's payments carry the amounts the
    /// selection set.
    pub(super) request: TxRequest,
    /// One `(global index, amount)` per selected input, in transaction input
    /// order: the inputs the reservation's `output_locks` hold.
    pub(super) picks: Vec<(OutputId, AtomicUnits)>,
    /// The fee directive sized against the real tree depth.
    pub(super) fee_directive: super::super::traits::key::FeeDirective,
    pub(super) meta: BuiltPendingMeta,
    /// The selection's figures, for the refusal if the tree then cannot
    /// serve the spend ([`SelectionFunds::not_ready`],
    /// [`SelectionFunds::none_ready`]).
    pub(super) funds: SelectionFunds,
}

/// A selection with its amounts and its fee, ready to reserve.
///
/// A payment and a sweep reach this the same way from here: the inputs
/// are locked, and the build that follows does not know which selection
/// produced them.
pub(super) struct PricedSelection {
    /// The request as it will be signed. A sweep's payments already carry
    /// the amounts the selection set.
    pub(super) request: TxRequest,
    /// The inputs, as indexes into the spend view.
    pub(super) selection: SelectedOutputs,
    /// The fee those inputs were priced at.
    pub(super) fee: AtomicUnits,
    /// What a later refusal names if the tree cannot serve the spend. A
    /// payment's is its target; a sweep's is what the inputs hold.
    pub(super) needed: u64,
    /// The fee directive sized against the real tree depth.
    pub(super) fee_directive: FeeDirective,
}

#[allow(private_bounds)]
impl<S, O, F, FS, TS> LocalPendingTx<S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    /// Wait until no rescan's wipe is under way, and answer how many wipes
    /// had started: the build checks it again when it reserves
    /// ([`PendingTxState::wipe_epoch`]).
    pub(super) async fn wait_out_wipe(&self) -> Result<u64, SendError> {
        loop {
            let notified = self.wipe_done.notified();
            {
                let state = self.state.lock().map_err(|_| SendError::BuildInvariant {
                    reason: "pending-tx state lock poisoned",
                })?;
                if !state.wiping {
                    return Ok(state.wipe_epoch);
                }
            }
            // `notified` was made before the mark was read, so a drop
            // between the read and this wait still wakes it.
            notified.await;
        }
    }

    #[allow(clippy::unused_self)] // `self` is used only under `test` / `test-helpers` cfgs.
    pub(super) fn take_queued_submit_outcome(
        &self,
    ) -> Option<Result<SubmitSuccess, SubmitterError>> {
        #[cfg(any(test, feature = "test-helpers"))]
        {
            self.submit_daemon_outcome
                .lock()
                .expect("submit_daemon_outcome lock poisoned")
                .take()
        }
        #[cfg(not(any(test, feature = "test-helpers")))]
        {
            None
        }
    }

    /// Drain the F40 targeted re-scan queue (decision 3), returning the
    /// pending requests for the driver to execute this tick and leaving
    /// the queue empty. One lock acquisition.
    pub(crate) fn drain_rescan_queue(&self) -> Vec<RescanRequest> {
        std::mem::take(
            &mut self
                .state
                .lock()
                .expect("pending-tx state lock poisoned")
                .rescan_queue,
        )
    }

    #[allow(clippy::too_many_arguments)] // one build's inputs, each read before the lock.
    pub(super) fn build_select_sync(
        &self,
        request: &TxRequest,
        sweep: bool,
        fee_snapshot: super::super::fee_policy::ValidatedFeeEstimates,
        tree_gate: &TreeSpendGate,
        view: &SpendView,
        reference: Option<ReferenceBlock>,
        layers: Option<shekyl_tx_weight::SpendLayers>,
        wipe_epoch: u64,
    ) -> Result<BuildSelected, SendError> {
        if let Err(err) = request.check_recipients(self.network) {
            emit_pending_tx_diagnostic(
                self.sink.as_ref(),
                PendingTxDiagnostic::BuildFailed {
                    kind: build_error_kind(&err),
                },
            );
            return Err(err);
        }

        let recipient_count = u32::try_from(request.recipients.len()).map_err(|_| {
            fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::InvalidRecipient {
                    reason: "recipient count overflowed u32",
                },
            )
        })?;
        emit_pending_tx_diagnostic(
            self.sink.as_ref(),
            PendingTxDiagnostic::BuildAttempted {
                request_summary: BuildRequestSummary {
                    recipient_count,
                    priority: request.priority,
                },
            },
        );

        let mut state = self.state.lock().map_err(|_| {
            fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::BuildInvariant {
                    reason: "pending-tx state lock poisoned",
                },
            )
        })?;
        // A rescan's wipe started after the owner answered `view`: the
        // outputs it named are gone, and the wallet is resyncing.
        if state.wiping || state.wipe_epoch != wipe_epoch {
            return Err(fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::NotSynced,
            ));
        }
        refresh_current_snapshot(&mut state, &view.snapshot);

        // C2 (2A §3.7.5): when a curve tree is enforced the build anchors to
        // the view's horizon, the tip the owner classified at, and every
        // output was classified there (A17): the balance and the build
        // decide spendability by one predicate at one tip. Without a tree
        // there is no FCMP reference, so C2 does not apply.
        let horizon = view.horizon;
        let c2_active = matches!(tree_gate, TreeSpendGate::Enforced(_));
        let reference_height = if c2_active { horizon.reference() } else { None };
        debug_assert!(
            reference
                .as_ref()
                .is_none_or(|r| Some(r.height) == horizon.reference()),
            "the bound reference comes from the build's horizon"
        );
        let synced = horizon.tip();
        let tip_hash = view.snapshot.block_hash_at(synced);
        let partition = {
            let reserved: HashSet<OutputId> = state.output_locks.keys().copied().collect();
            CandidatePartition::of(&view.outputs, &reserved)
        };
        let candidates = &partition.candidates;

        let Some(tip_hash) = tip_hash else {
            let err = SendError::NotSynced;
            emit_pending_tx_diagnostic(
                self.sink.as_ref(),
                PendingTxDiagnostic::BuildFailed {
                    kind: build_error_kind(&err),
                },
            );
            return Err(err);
        };

        // Pre-maturity (C2): a curve tree is enforced but the chain is too short
        // to anchor a reference block (`synced < REF_ANCHOR_AGE`) — nothing is
        // spendable yet. Clean, self-resolving as the tip advances; checked
        // after the tip-hash guard so a truly empty wallet still reports the
        // "no block yet" condition.
        if c2_active && reference_height.is_none() {
            let err = SendError::WalletTooYoungToSpend {
                synced_height: synced,
                ref_anchor_age: REF_ANCHOR_AGE,
            };
            emit_pending_tx_diagnostic(
                self.sink.as_ref(),
                PendingTxDiagnostic::BuildFailed {
                    kind: build_error_kind(&err),
                },
            );
            return Err(err);
        }

        // CT-5 §3.2.1 D3 + C2: an insufficiency names what is in the way
        // (`CandidatePartition::refusal`), never a bare `InsufficientFunds`
        // when waiting would cover it. A returned index outside the
        // candidate set is a selector-contract violation.
        let resolve_insufficiency =
            |needed_raw: u64| -> SendError { partition.refusal(needed_raw, horizon) };
        let group_payees = request.group_payee_sizes();
        let max_inputs = transfer_input_limit(request.recipients.len(), layers, &group_payees);
        let map_select_err =
            |err: OutputSelectorError, needed_raw: u64| -> (SendError, BuildErrorKind) {
                match err {
                    OutputSelectorError::ReturnedIndicesNotSubset { .. } => (
                        selector_subset_violation(),
                        BuildErrorKind::SelectorContractViolation,
                    ),
                    // Shortest cover past one transaction: the signer's fault, unreserved.
                    OutputSelectorError::TooManyInputs { count } => (
                        SendError::Sign(shekyl_tx_builder::SignFault::TooManyInputs {
                            count,
                            limit: max_inputs,
                        }),
                        BuildErrorKind::TransactionTooLarge,
                    ),
                    OutputSelectorError::InsufficientFunds { .. }
                    | OutputSelectorError::NoEligibleOutputs => {
                        let mapped = resolve_insufficiency(needed_raw);
                        let kind = build_error_kind(&mapped);
                        (mapped, kind)
                    }
                }
            };

        let mut total_amount = AtomicUnits::ZERO;
        for recipient in &request.recipients {
            total_amount = total_amount
                .checked_add(recipient.amount_atomic_units)
                .ok_or_else(|| {
                    fail_build_after_attempted(
                        self.sink.as_ref(),
                        SendError::InvalidRecipient {
                            reason: "recipient amount sum overflowed u64",
                        },
                    )
                })?;
        }

        let ledger_snapshot = &view.snapshot;
        let payment_count = request.recipients.len();
        let rate = fee_snapshot.rate(request.priority);

        // A spend depth prices the fee. No spend depth is the formula's
        // one-layer length: that build does not assemble.
        let fee_layers = layers
            .map(shekyl_tx_weight::SpendLayers::as_proof)
            .unwrap_or(shekyl_tx_weight::ProofLayers::ONE);
        let estimate = |input_count: usize, output_count: usize| {
            self.fee_estimator
                .estimate_fee(
                    request.priority,
                    &FeeEstimationContext {
                        ledger: ledger_snapshot,
                        recipient_count: payment_count,
                        input_count: InputCount::clamped(input_count),
                        output_count: OutputCount::clamped(output_count),
                        fee_snapshot,
                        layers: fee_layers,
                        group_payees: &group_payees,
                    },
                )
                .map_err(|err| map_fee_estimator_error(&err.into()))
        };

        // The change floor, above the selector: a change under one input's
        // marginal fee at the rung this send pays takes one more input when
        // that input lifts the change to the floor. The fault is this path's
        // error and diagnostic.
        let rules = DustRules::for_transfer(
            &rate,
            OutputCount::clamped(payment_count.saturating_add(1)),
            fee_layers,
            &group_payees,
        )
        .ok_or_else(|| {
            fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::BuildInvariant {
                    reason: "the fee does not fit in u64",
                },
            )
        })?;
        if sweep {
            return self.sweep_selected(
                request,
                view,
                &partition,
                max_inputs,
                state,
                (synced, tip_hash),
                |inputs| {
                    build_fee_directive(
                        &rate,
                        InputCount::clamped(inputs),
                        OutputCount::clamped(payment_count),
                        fee_layers,
                        &group_payees,
                    )
                },
            );
        }
        let Converged {
            selection: selected,
            fee,
            ..
        } = converge_transfer(
            candidates,
            total_amount,
            max_inputs,
            rules,
            |input_count| estimate(input_count, payment_count.saturating_add(1)),
            &self.output_selector,
        )
        .map_err(|fault| match fault {
            TransferFault::Fee(err) | TransferFault::Target(err) => {
                fail_build_after_attempted(self.sink.as_ref(), err)
            }
            TransferFault::Selector { error, target } => {
                let (mapped, kind) = map_select_err(error, target.to_raw());
                emit_pending_tx_diagnostic(
                    self.sink.as_ref(),
                    PendingTxDiagnostic::BuildFailed { kind },
                );
                mapped
            }
            TransferFault::Short(required) => {
                let err = resolve_insufficiency(required.to_raw());
                emit_pending_tx_diagnostic(
                    self.sink.as_ref(),
                    PendingTxDiagnostic::BuildFailed {
                        kind: build_error_kind(&err),
                    },
                );
                err
            }
        })?;

        let fee_directive = build_fee_directive(
            &rate,
            InputCount::clamped(selected.indices.len()),
            OutputCount::clamped(payment_count),
            fee_layers,
            &group_payees,
        )
        .ok_or(SendError::BuildInvariant {
            reason: "the fee does not fit in u64",
        })?;

        let needed = selection_target(total_amount, fee)?.to_raw();
        self.reserve_selected(
            PricedSelection {
                request: request.clone(),
                selection: selected,
                fee,
                needed,
                fee_directive,
            },
            view,
            &partition,
            state,
            synced,
            tip_hash,
        )
    }

    /// Lock `priced`'s inputs and hand the build the reservation.
    ///
    /// A candidate's index is its place in `view.outputs`. An index outside
    /// the candidate set is a selector-contract violation, for a payment's
    /// selector and for a sweep's own selection alike.
    pub(super) fn reserve_selected(
        &self,
        priced: PricedSelection,
        view: &SpendView,
        partition: &CandidatePartition,
        mut state: std::sync::MutexGuard<'_, PendingTxState>,
        synced: shekyl_types::BlockHeight,
        tip_hash: shekyl_types::BlockHash,
    ) -> Result<BuildSelected, SendError> {
        let PricedSelection {
            request,
            selection,
            fee,
            needed,
            fee_directive,
        } = priced;
        let candidate_indices: HashSet<usize> = partition
            .candidates
            .iter()
            .map(|candidate| candidate.index)
            .collect();
        let mut picks = Vec::with_capacity(selection.indices.len());
        for &index in &selection.indices {
            let fact = view
                .outputs
                .get(index)
                .filter(|_| candidate_indices.contains(&index));
            let Some(fact) = fact else {
                let err = selector_subset_violation();
                emit_pending_tx_diagnostic(
                    self.sink.as_ref(),
                    PendingTxDiagnostic::BuildFailed {
                        kind: BuildErrorKind::SelectorContractViolation,
                    },
                );
                return Err(err);
            };
            picks.push((fact.gindex, fact.amount));
        }
        let selected_amounts = picks
            .iter()
            .map(|(gindex, amount)| (*gindex, amount.to_raw()))
            .collect();
        let funds = SelectionFunds {
            needed,
            spendable_now: partition.spendable_now,
            pending_rebuild: partition.pending_rebuild,
            selected: selected_amounts,
        };

        let reservation_id = ReservationId::new(state.next_id);
        state.next_id = state
            .next_id
            .checked_add(1)
            .expect("ReservationId u64 counter overflowed within a single engine handle");
        for (gindex, _) in &picks {
            state.output_locks.insert(*gindex, reservation_id);
        }
        drop(state);

        Ok(BuildSelected {
            request,
            picks,
            fee_directive,
            meta: BuiltPendingMeta {
                fee,
                selected: selection,
                synced,
                tip_hash,
                reservation_id,
                source: view.source,
            },
            funds,
        })
    }

    pub(super) fn release_build_reservation(&self, reservation_id: ReservationId) {
        with_pending_tx_state_mut(&self.state, |state| {
            release_output_locks_for(state, reservation_id);
        });
    }

    /// Re-validate the selected inputs at build's commit boundary, then
    /// commit the built transaction to `consumer_held`.
    ///
    /// Selection is separated from commit by the lock-free prover window
    /// (`AssembleTx` + signing), and a refresh can merge inside it. Two
    /// things a merge does invalidate a build in flight:
    ///
    /// - **an input left or changed** (a reorg rolled back and replayed
    ///   blocks), so the outputs the paths were assembled for are not the
    ///   ledger's any more — committing would bind the reservation to the
    ///   wrong outputs. Detected by the whole identity, global index, output
    ///   key and commitment ([`LedgerHandle::inputs_unspent`]);
    /// - **an input was observed spent**, i.e. a co-spend from another copy
    ///   of the seed landed on chain. The signed transaction is already
    ///   dead — the daemon will reject it as a double spend.
    ///
    /// Either way, refuse. The user gets a clean build failure and the
    /// reservation cleanup releases the output locks, instead of a
    /// `PendingTx` we already know cannot be submitted. This bounds the
    /// build to what was still true at commit: a merge the owner applies
    /// after it answers the re-check is indistinguishable from a spend
    /// confirming after build returns, which the daemon's terminal
    /// double-spend reject handles, as it must. The re-check and the
    /// snapshot are asked before this engine's lock is taken, never under
    /// it.
    pub(super) async fn commit_built(
        &self,
        request: &TxRequest,
        meta: &BuiltPendingMeta,
        inputs: Vec<HeldInput>,
        reference: ReferenceBlock,
        signed: SignedTransfer,
    ) -> Result<PendingTx, SendError> {
        // WI-RPC-3 retention: take the whole `SignedTransfer` so the
        // per-tx secret rides into `consumer_held` alongside the bytes
        // (persisted at submit-accepted, wiped with the entry on
        // discard). Destructure once; the secret moves, never copies.
        let SignedTransfer { tx_bytes, tx_key } = signed;
        let fail = |err: SendError| fail_build_after_attempted(self.sink.as_ref(), err);
        self.ledger
            .inputs_unspent(meta.source, inputs.iter().map(|held| held.input).collect())
            .await
            .map_err(|stopped| fail(stopped.into()))?
            .map_err(fail)?;
        // Snapshot freshness is diagnostics, not the staleness authority
        // (that is the reference block).
        let snapshot = self
            .ledger
            .snapshot()
            .await
            .map_err(|stopped| fail(stopped.into()))?;
        let mut state = self.state.lock().map_err(|_| {
            fail(SendError::BuildInvariant {
                reason: "pending-tx state lock poisoned",
            })
        })?;
        refresh_current_snapshot(&mut state, &snapshot);

        let id = meta.reservation_id;
        let snapshot_id = state.current_snapshot;
        let created_at = Instant::now();

        let summary: Vec<TxRecipientSummary> = request
            .recipients
            .iter()
            .map(TxRecipient::summary)
            .collect();

        // CT-5d: the realized content fingerprint `content_gen` advances against
        // (§4 F-G). Built with checked arithmetic — the balance was validated in
        // `build_select_sync`, so a failure here is corrupt state and must fail
        // the build rather than feed a wrong value into a consent decision.
        // Ledger-independent, so it runs before the guard to keep the guarded
        // section minimal.
        let fingerprint = ContentFingerprint::from_build(
            meta.fee,
            &request.recipients,
            meta.selected.total_covered,
        )
        .map_err(|err| fail_build_after_attempted(self.sink.as_ref(), err))?;

        state.consumer_held.insert(
            id,
            ConsumerHeldEntry {
                created_at,
                snapshot_id,
                built_at_height: meta.synced,
                built_at_tip_hash: meta.tip_hash,
                tx_bytes: tx_bytes.clone(),
                request: request.clone(),
                reference,
                // A fresh build is generation 0; re-anchor bumps it (§4).
                content_gen: 0,
                fingerprint,
                tx_key,
                inputs,
                source: meta.source,
            },
        );
        drop(state);

        let pending = PendingTx {
            id,
            built_at_height: meta.synced,
            built_at_tip_hash: meta.tip_hash,
            fee_atomic_units: meta.fee,
            snapshot_id,
            tx_bytes,
            recipients: summary,
            // Fresh build: generation 0, anchored at the resolved reference.
            content_gen: 0,
            reference_height: reference.height,
        };

        emit_pending_tx_diagnostic(
            self.sink.as_ref(),
            PendingTxDiagnostic::BuildSucceeded {
                reservation_id: id,
                snapshot_id,
                outputs_count: u32::try_from(meta.selected.indices.len()).unwrap_or(u32::MAX),
            },
        );

        Ok(pending)
    }

    /// CT-5d re-anchor — **reprove** path (`docs/design/CT5D_REANCHOR.md` §3/§3a):
    /// refresh a `consumer_held` proof against a fresh reference without changing
    /// its inputs.
    ///
    /// Three-phase so the FCMP++ prover never holds the state lock (mirrors
    /// `build`, and the shape the Stage-4 `PendingTxActor` migration needs):
    ///
    /// 1. **async pre-phase** (no state lock) — select the fresh reference under
    ///    the two-sided ingested-tip gate (§3b) and compute the fixed-input fee
    ///    at the fresh depth.
    /// 2. **prover** (lock-free) — `assemble_tx` + fold + sign.
    /// 3. **lock₂** (sync) — re-validate the reference is still canonical (the
    ///    TOCTOU the lock-drop opens, §5, against a snapshot the owner answers —
    ///    F-J) and swap `tx_bytes` / `reference` / `fingerprint` / `content_gen`
    ///    in place. `content_gen` advances iff the realized content changed (§4).
    ///
    /// Reselection (a deep reorg that orphaned a selected output, or a fresh-depth
    /// fee the fixed inputs cannot cover — F-I) is the CT-5d-deferred path: it
    /// surfaces as [`ReanchorError::ReselectionRequired`] so the consumer
    /// discards and rebuilds — never a bad proof, never a silent mutation.
    ///
    /// Runs under [`Self::build_permit`]: the prover phase issues the same
    /// `AssembleTx` membership round-trip `build` does, so it belongs to the
    /// same serialized network observable. Acquired once for the whole retry
    /// loop — each attempt is another round-trip. Nothing on this path calls
    /// `build`, so the single permit cannot be re-entered.
    pub(super) async fn reanchor_consumer_held(
        &self,
        id: ReservationId,
    ) -> Result<ReanchorOutcome, ReanchorError> {
        let handle =
            self.curve_tree
                .as_ref()
                .ok_or(ReanchorError::Failed(SendError::BuildInvariant {
                    reason: "curve tree required to re-anchor a membership proof",
                }))?;

        let _build_permit = self
            .build_permit
            .acquire()
            .await
            .expect("build permit is never closed");

        // The lock-free prover run can re-stale the freshly-anchored reference
        // (the lock₂ TOCTOU); retry the whole loop a bounded number of times
        // before surfacing a clean "resyncing" (§3a).
        let mut last_resync: Option<ReanchorError> = None;
        for _attempt in 0..REANCHOR_MAX_RETRIES {
            // --- lock₀ (sync): snapshot the entry's rebuild context ---
            // Only the rebuild *inputs* are snapshotted here. The consent baseline
            // (the entry's current fingerprint / content_gen) is deliberately NOT
            // captured at lock₀: a concurrent re-anchor can advance it while the
            // prover runs, so it is re-read authoritatively at lock₂ (§4 F-G) to
            // keep content_gen monotonic.
            let (request, held_inputs, source) = {
                let state = self.state.lock().map_err(|_| {
                    ReanchorError::Failed(SendError::BuildInvariant {
                        reason: "pending-tx state lock poisoned",
                    })
                })?;
                let held = state.consumer_held.get(&id).ok_or(ReanchorError::Failed(
                    SendError::BuildInvariant {
                        reason: "reservation is no longer consumer_held",
                    },
                ))?;
                // Reprove keeps the same inputs, in the same order: the ones
                // the entry was built and signed over.
                (held.request.clone(), held.inputs.clone(), held.source)
            };
            let stopped = |stopped: LedgerStopped| ReanchorError::Failed(stopped.into());

            // --- phase 0 (async, no state lock): fresh reference + fixed-input fee ---
            let fee_snapshot = self
                .fee_snapshot_source
                .fetch()
                .await
                .map_err(|err| ReanchorError::Failed(map_fee_estimator_error(&err)))?;
            let covered_through = handle
                .ingested_tip_height()
                .await
                .map_err(|err| map_handle_err_to_reanchor(&err))?;
            let ingested = covered_through.ok_or(ReanchorError::ReferenceResyncing {
                detail: "curve tree has not ingested any block yet",
            })?;
            let ledger_snapshot = self.ledger.snapshot().await.map_err(stopped)?;
            let chain_tip =
                ledger_snapshot
                    .synced_height
                    .ok_or(ReanchorError::ReferenceResyncing {
                        detail: "wallet has not scanned any block yet",
                    })?;
            // Two-sided ingested-tip gate (§3b, F-C) — the shared
            // [`two_sided_reference_height`] definition (also the emission
            // claim orchestrator's): the lower arm anchors at or below the
            // ingested tip; the upper arm refuses a reference already past
            // the rebuild threshold — same predicate the lock₂
            // re-validation uses (`should_reanchor`, inclusive at
            // REBUILD_AT), so a reference that passes here can never
            // immediately fail lock₂ on the age criterion and burn a
            // prover attempt. Both are never-submit-a-bad-proof gates.
            let reference_height =
                two_sided_reference_height(chain_tip, ingested).map_err(|refusal| {
                    ReanchorError::ReferenceResyncing {
                        detail: match refusal {
                            TwoSidedRefusal::ChainTooShort => {
                                "chain too short to anchor a reference"
                            }
                            TwoSidedRefusal::TreeTooFarBehind => {
                                "tree too far behind to anchor a submittable reference; resync"
                            }
                        },
                    }
                })?;
            let reference_ordinal = reference_height;
            let (curve_tree_root, depth) = handle
                .reference_root_and_depth(reference_ordinal)
                .await
                .map_err(|err| map_handle_err_to_reanchor(&err))?;
            let reference = match ledger_snapshot.block_hash_at(reference_ordinal) {
                Some(block_hash) => ReferenceBlock {
                    height: reference_ordinal,
                    curve_tree_root: CurveTreeRoot::from_bytes(curve_tree_root),
                    block_hash,
                },
                None => {
                    return Err(ReanchorError::ReferenceResyncing {
                        detail: "reference-height block hash missing from ledger",
                    })
                }
            };

            // Fixed-input fee at the fresh depth (F-I). The inputs do not change
            // on the reprove path, so `input_count` is the already-selected set;
            // a fee the current inputs cannot cover escalates to reselection.
            let payment_count = request.recipients.len();
            let group_payees = request.group_payee_sizes();
            let rate = fee_snapshot.rate(request.priority);
            let fee_layers = shekyl_tx_weight::ProofLayers::new(depth).ok_or(
                ReanchorError::Failed(SendError::BuildInvariant {
                    reason: "the reference tree depth is outside the layers a proof can use",
                }),
            )?;
            let fee = self
                .fee_estimator
                .estimate_fee(
                    request.priority,
                    &FeeEstimationContext {
                        ledger: &ledger_snapshot,
                        recipient_count: payment_count,
                        input_count: InputCount::clamped(held_inputs.len()),
                        output_count: OutputCount::clamped(payment_count.saturating_add(1)),
                        fee_snapshot,
                        layers: fee_layers,
                        group_payees: &group_payees,
                    },
                )
                .map_err(|err| ReanchorError::Failed(map_fee_estimator_error(&err.into())))?;

            let mut total_amount = AtomicUnits::ZERO;
            for recipient in &request.recipients {
                total_amount = total_amount
                    .checked_add(recipient.amount_atomic_units)
                    .ok_or(ReanchorError::Failed(SendError::InvalidRecipient {
                        reason: "recipient amount sum overflowed u64",
                    }))?;
            }
            let required = selection_target(total_amount, fee).map_err(ReanchorError::Failed)?;

            // The selected inputs' coverage and identities, as the entry
            // holds them.
            let total_covered = AtomicUnits::checked_sum(
                held_inputs.iter().map(|held| held.amount),
            )
            .ok_or(ReanchorError::Failed(SendError::BuildInvariant {
                reason: "selected-input sum overflowed during re-anchor",
            }))?;
            let assemble_inputs: Vec<AssembleInput> =
                held_inputs.iter().map(|held| held.input).collect();

            if total_covered < required {
                return Err(ReanchorError::ReselectionRequired {
                    detail:
                        "fresh-depth fee exceeds the selected inputs' coverage; discard and rebuild",
                });
            }
            let fee_directive = build_fee_directive(
                &rate,
                InputCount::clamped(held_inputs.len()),
                OutputCount::clamped(payment_count),
                fee_layers,
                &group_payees,
            )
            .ok_or(ReanchorError::Failed(SendError::BuildInvariant {
                reason: "the fee does not fit in u64",
            }))?;

            // --- phase 2 (prover, lock-free): assemble + fold + sign ---
            let paths = handle
                .assemble_tx(reference, assemble_inputs.clone())
                .await
                .map_err(|err| map_handle_err_to_reanchor(&err))?;
            // The batch is to one tree by construction (R-26), so its depth is
            // every path's (the per-input branch-layer count is authoritatively
            // re-checked downstream in tx-builder's `validate_inputs`; this is
            // the fee-sizing pre-check).
            if paths.tree().tree_depth != depth {
                // The tree moved under the reference between the depth read and
                // the assemble — re-stale; retry the whole loop.
                last_resync = Some(ReanchorError::ReferenceResyncing {
                    detail: "assembled tree depth diverged from the fresh reference",
                });
                continue;
            }
            // Each input's facts, read by the identity its path was
            // assembled for: an input a reorg took or changed is refused,
            // never mis-signed.
            let spend_inputs = self
                .ledger
                .spend_inputs(source, assemble_inputs)
                .await
                .map_err(stopped)?
                .map_err(ReanchorError::Failed)?;
            let tx_to_sign = assemble_tx_to_sign(
                self.network,
                &request,
                source,
                spend_inputs,
                &paths,
                fee_directive,
            )
            .map_err(ReanchorError::Failed)?;
            let signed = self
                .signer
                .sign_transfer(TransferSigningContext::from_tx(tx_to_sign))
                .await
                .map_err(|err| {
                    let signer_err: SignerError = err.into();
                    super::super::signing_assembly::map_path_fault(
                        ReanchorError::Failed(map_signer_error(&signer_err)),
                        sign_fault_of(&signer_err),
                        &paths,
                        |fault| map_handle_err_to_reanchor(&CurveTreeHandleError::Client(fault)),
                    )
                })?;
            // WI-RPC-3 retention: a reprove re-mints the per-tx secret
            // (fresh scalar → fresh output derivations → fresh bytes),
            // so the swap below replaces the entry's held secret too;
            // the superseded secret zeroizes on drop. A `continue`
            // retry drops this pair the same way — no residue.
            let SignedTransfer { tx_bytes, tx_key } = signed;
            // Checked + single-sourced with the fresh-build path (§4 F-G); the
            // fee-coverage check above guarantees this succeeds here.
            let new_fingerprint =
                ContentFingerprint::from_build(fee, &request.recipients, total_covered)
                    .map_err(ReanchorError::Failed)?;

            // --- lock₂ (sync): authoritative re-validation + commit the swap ---
            // The snapshot is the owner's answer, asked before the lock.
            let current = self.ledger.snapshot().await.map_err(stopped)?;
            let mut state = self.state.lock().map_err(|_| {
                ReanchorError::Failed(SendError::BuildInvariant {
                    reason: "pending-tx state lock poisoned",
                })
            })?;
            // A concurrent submit/discard could have removed the entry while the
            // prover ran (we held no lock). Fail clean, leaving nothing changed.
            if !state.consumer_held.contains_key(&id) {
                return Err(ReanchorError::Failed(SendError::BuildInvariant {
                    reason: "reservation left consumer_held during re-anchor",
                }));
            }
            // Authoritative staleness re-derivation at commit (the lock₂ TOCTOU,
            // §3a/§5): the fresh reference must still be canonical and not itself
            // already due for re-anchor, in the snapshot answered just before.
            let Some(current_tip) = fresh_tip_for(&current, &reference) else {
                last_resync = Some(ReanchorError::ReferenceResyncing {
                    detail: "reference re-staled during the prover run",
                });
                continue;
            };
            let Some(current_tip_hash) = current.block_hash_at(current_tip) else {
                return Err(ReanchorError::Failed(SendError::BuildInvariant {
                    reason: "current tip block hash missing from ledger",
                }));
            };
            refresh_current_snapshot(&mut state, &current);
            let snapshot_id = state.current_snapshot;

            let entry = state
                .consumer_held
                .get_mut(&id)
                .expect("consumer_held membership re-checked above");

            // `content_gen` advances iff the realized content changed — measured
            // against the entry's CURRENT materialized fingerprint and generation,
            // read here under lock₂, never `seen_gen` and never the lock₀ snapshot
            // (§4 F-G). Reading the committed state at commit keeps the
            // advancement monotonic when a concurrent re-anchor advanced the entry
            // while this attempt's prover ran.
            let content_changed = new_fingerprint != entry.fingerprint;
            // `checked_add`, not saturating: `content_gen` is the consent counter,
            // so a saturated value would silently stop advancing and defeat the
            // must-re-confirm invariant. Overflow is unreachable in practice (a
            // u64 of content-changing re-anchors), but fail clean if it ever
            // occurs — the entry is left untouched (still the prior proof).
            let content_gen = if content_changed {
                entry
                    .content_gen
                    .checked_add(1)
                    .ok_or(ReanchorError::Failed(SendError::BuildInvariant {
                        reason: "content_gen overflow on re-anchor (consent counter exhausted)",
                    }))?
            } else {
                entry.content_gen
            };

            entry.tx_bytes = tx_bytes;
            entry.tx_key = tx_key;
            entry.reference = reference;
            entry.fingerprint = new_fingerprint;
            entry.content_gen = content_gen;
            entry.built_at_height = current_tip;
            entry.built_at_tip_hash = current_tip_hash;
            entry.snapshot_id = snapshot_id;

            return Ok(if content_changed {
                ReanchorOutcome::ContentChanged { content_gen }
            } else {
                ReanchorOutcome::Reproved { content_gen }
            });
        }

        // Retries exhausted: the tip/tree is moving faster than the prover can
        // anchor against it. A clean "retry later" beats spinning (§3a).
        Err(last_resync.unwrap_or(ReanchorError::ReferenceResyncing {
            detail: "re-anchor retries exhausted; tip moving too fast, retry later",
        }))
    }

    pub(super) async fn submit_async(
        &self,
        id: ReservationId,
        seen_gen: u64,
        bound: Option<TxHash>,
    ) -> Result<SubmitReceipt, SubmitError> {
        let stopped = |_: LedgerStopped| SubmitError::LedgerStopped { reservation_id: id };
        // The owner's snapshot, asked before the lock is taken.
        let snapshot = self.ledger.snapshot().await.map_err(stopped)?;
        // --- pre-flight: membership under the state lock, staleness outside it
        // (CT-5d §5). The reference is the staleness authority — it *replaces* the
        // SnapshotId / built_at_tip_hash checks, so a benign tip advance no longer
        // invalidates a still-canonical proof; only an aged-out or reorg-orphaned
        // reference triggers a re-anchor. Only the membership classification and
        // the `ReferenceBlock` copy need the pending-tx lock; the staleness reads
        // hit the ledger (a different lock) and are re-validated authoritatively at
        // the re-anchor's lock₂ regardless, so the state lock is dropped before
        // touching the ledger (F5: no nested lock, less contention).
        let reference = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| SubmitError::ReservationNotFound { reservation_id: id })?;
            refresh_current_snapshot(&mut state, &snapshot);

            let in_consumer = state.consumer_held.contains_key(&id);
            let in_flight = state.in_flight.contains_key(&id);
            match (in_consumer, in_flight) {
                (false, false) => {
                    return Err(SubmitError::ReservationNotFound { reservation_id: id });
                }
                // A re-submit while in_flight is await/query the daemon, never a
                // rebuild (F-E): the daemon owns the resolution authority.
                (false, true) => {
                    return Err(SubmitError::SubmitAlreadyPending { reservation_id: id });
                }
                (true, true) => {
                    panic!("invariant: rid is in at most one of consumer_held / in_flight");
                }
                (true, false) => {}
            }

            state
                .consumer_held
                .get(&id)
                .expect("consumer_held membership established above")
                .reference
        };

        // Staleness decision — the owner's snapshot, no pending-tx lock held (F-J).
        let stale = fresh_tip_for(&snapshot, &reference).is_none();

        // --- re-anchor if stale (three-phase, lock-free prover) ---
        if stale {
            // Reproved or ContentChanged: the entry now carries a fresh proof and
            // a possibly-advanced content_gen. The broadcast gate below enforces
            // consent uniformly via seen_gen, so both fall through.
            if let Err(reanchor) = self.reanchor_consumer_held(id).await {
                // The state lock was released across the re-anchor, so a
                // concurrent submit or discard may have moved the entry, and
                // the re-anchor's own failure may be that it found it gone. Its
                // errors say the reservation is still held (`Held`), so they
                // stand only while it is: otherwise the error says where it
                // went, in flight or gone.
                let state = self
                    .state
                    .lock()
                    .map_err(|_| SubmitError::ReservationNotFound { reservation_id: id })?;
                if let Some(moved) = left_consumer_held(&state, id) {
                    return Err(moved);
                }
                return Err(match reanchor {
                    ReanchorError::ReselectionRequired { .. } => {
                        SubmitError::ReselectionRequired { reservation_id: id }
                    }
                    ReanchorError::Failed(SendError::LedgerStopped(_)) => {
                        SubmitError::LedgerStopped { reservation_id: id }
                    }
                    ReanchorError::ReferenceResyncing { .. } | ReanchorError::Failed(_) => {
                        SubmitError::ReanchorUnavailable { reservation_id: id }
                    }
                });
            }
        }

        // --- broadcast gate (sync): content_gen consent + atomic flip ---
        let snapshot = self.ledger.snapshot().await.map_err(stopped)?;
        let dispatch = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| SubmitError::ReservationNotFound { reservation_id: id })?;
            refresh_current_snapshot(&mut state, &snapshot);

            // The entry can leave `consumer_held` between the pre-flight read and
            // here: the lock is released across the (possible) re-anchor, and the
            // engine is `&self` + `Mutex` — a *concurrent* `submit(id)` may have
            // already flipped it to `in_flight` (the re-anchor itself never does).
            // Preserve the P2 contract uniformly: a flipped entry is
            // `SubmitAlreadyPending`, a vanished one is discarded / never-existed.
            // Peek `content_gen` only (a `Copy`, no entry clone); the entry is
            // moved out below iff the consent gate passes.
            if let Some(moved) = left_consumer_held(&state, id) {
                return Err(moved);
            }
            let content_gen = state
                .consumer_held
                .get(&id)
                .expect("consumer_held membership established above")
                .content_gen;

            // CT-5d (§4): broadcast only what the consumer authorized. `seen_gen`
            // must match the materialized `content_gen`; a mismatch means a
            // re-anchor (this submit's, or a prior one the consumer has not
            // re-confirmed) advanced the realized content — withhold and return
            // the advanced generation. Makes broadcasting unauthorized content
            // unrepresentable. The entry stays `consumer_held` (not moved).
            if seen_gen != content_gen {
                return Err(SubmitError::ContentChanged {
                    reservation_id: id,
                    content_gen,
                });
            }

            // A bound submit sends only the id its caller recorded. A
            // re-anchor (this submit's, or an earlier one) gave the bytes
            // another id: withhold them, as the content gate does, so the
            // caller can move its record before anything leaves. The entry
            // stays `consumer_held` with the re-anchored bytes.
            if let Some(bound) = bound {
                let txid = canonical_tx_id(
                    &state
                        .consumer_held
                        .get(&id)
                        .expect("consumer_held membership established above")
                        .tx_bytes,
                );
                if txid != bound {
                    return Err(SubmitError::BoundIdChanged {
                        reservation_id: id,
                        txid,
                    });
                }
            }

            // Consent satisfied. Move the entry out of `consumer_held` and flip it
            // to `in_flight` atomically under the lock (F-H): from here a
            // concurrent submit is `SubmitAlreadyPending` and a discard is
            // refused, so the save below can run without the state lock.
            // `in_flight` preserves the *whole* entry (re-anchor substrate
            // included) so a failed save or a §2.5 retryable rejection can
            // restore it to `consumer_held` losslessly.
            let held = state
                .consumer_held
                .remove(&id)
                .expect("consumer_held membership established above, lock held throughout");
            // The inputs the bytes spend, as the build selected and signed
            // them: the row records exactly what was signed.
            let inputs = held
                .inputs
                .iter()
                .map(|held| shekyl_engine_state::SendInputRef {
                    gindex: held.input.gindex.to_raw(),
                    amount: held.amount.to_raw(),
                })
                .collect();
            let dispatch = DispatchFacts {
                txid: canonical_tx_id(&held.tx_bytes),
                // PR-SJ-1 (`WALLET_SEND_RECORD.md` R-4): the realized fee is
                // read from the wire bytes — the same cleartext value the
                // chain sees — never an estimator output. Wallet-built bytes
                // are canonical wire by construction (the `canonical_tx_id`
                // contract).
                fee: wire_fee(&held.tx_bytes),
                tx_bytes: held.tx_bytes.clone(),
                inputs,
                signer: held.source,
                retained: shekyl_engine_state::TxSecretKey::new(held.tx_key.store()),
                recipients: held.request.journal_recipients(),
                reference_height: held.reference.height,
            };
            state.in_flight.insert(
                id,
                InFlightSubmit {
                    entry: held,
                    submitted_at: Instant::now(),
                },
            );
            dispatch
        };

        // --- save before send: only a saved dispatch can be handed over ---
        let dispatch_txid = dispatch.txid;
        let durable = self.save_dispatch(id, dispatch).await?;
        // From here the bytes may be out. If this submit ends before a
        // verdict is named (its future dropped at the round trip, or the
        // state lock poisoned), the guard locks the inputs at the dispatch
        // height and hands the reservation to the journal, exactly as a lost
        // answer does: the watchdog then settles the send.
        let mut unverdicted = UnverdictedDispatchGuard::new(self, id, dispatch_txid);

        // The daemon round-trip does not hold the pending-tx lock. A
        // test-injected reply takes the same path as the transport, and
        // its bytes are dropped unsent.
        let daemon_result = {
            let state = self
                .state
                .lock()
                .map_err(|_| SubmitError::ReservationNotFound { reservation_id: id })?;
            if let Some(outcome) = self.take_queued_submit_outcome() {
                drop(durable);
                outcome
            } else {
                drop(state);
                let submitter = Arc::clone(&self.submitter);
                submitter.submit(durable).await
            }
        };

        // State edits under the pending-tx lock. The journal edit is
        // named here and committed below, after this lock drops: a build
        // holds the state lock across a ledger read, and the save must
        // not nest the other way either.
        let (result, edit) = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| SubmitError::ReservationNotFound { reservation_id: id })?;
            match daemon_result {
                Ok(success) => {
                    let (outcome, edit) = self.finalize_submit_success(&mut state, id, success);
                    (Ok(outcome), Some(edit))
                }
                Err(err) => {
                    let (error, edit) = self.finalize_submit_error(&mut state, id, &err);
                    (Err(error), edit)
                }
            }
        };
        // A verdict is named; the owner applies and saves it below. The
        // guard stays armed until the owner has answered: a submit dropped
        // while it waits still locks the send. The owner leaves a row that
        // has its verdict as it is, so a lock after the verdict changes
        // nothing.
        let applied = if let Some(edit) = edit {
            let applied = match self.ledger.commit_verdict(edit).await {
                Ok(applied) => applied,
                // The wallet closed before the verdict was applied; the next
                // open locks the row as an unverdicted dispatch.
                Err(LedgerStopped) => super::super::dispatch_durability::AppliedVerdict {
                    saved: false,
                    rescan: None,
                },
            };
            unverdicted.disarm();
            // The journal holds the inputs now (the edit stays in memory
            // even when its save failed), so the reservation lets them go.
            if edit.places_lock() {
                self.hand_over_to_journal(id);
            }
            applied
        } else {
            unverdicted.disarm();
            super::super::dispatch_durability::AppliedVerdict {
                saved: true,
                rescan: None,
            }
        };

        if let Some((txid, claimed_height)) = applied.rescan {
            let mut state = self
                .state
                .lock()
                .map_err(|_| SubmitError::ReservationNotFound { reservation_id: id })?;
            let tx_hash = TxHash::from_bytes(txid);
            state.rescan_queue.push(RescanRequest {
                tx_hash,
                claimed_height,
            });
            emit_pending_tx_diagnostic(
                self.sink.as_ref(),
                PendingTxDiagnostic::TargetedRescanRequested {
                    reservation_id: id,
                    tx_hash,
                    claimed_height,
                },
            );
        }

        match result {
            Ok(outcome) => Ok(SubmitReceipt {
                outcome,
                verdict_saved: applied.saved,
            }),
            Err(error) => Err(error),
        }
    }

    pub(super) fn discard_sync(
        &self,
        id: ReservationId,
        reason: DiscardReason,
    ) -> Result<(), PendingTxError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PendingTxError::ReservationNotFound { reservation_id: id })?;

        let in_consumer = state.consumer_held.contains_key(&id);
        let in_flight = state.in_flight.contains_key(&id);
        match (in_consumer, in_flight) {
            (false, false) => {
                return Err(PendingTxError::ReservationNotFound { reservation_id: id });
            }
            (false, true) => {
                return Err(PendingTxError::DiscardBlockedPendingDaemonAck { reservation_id: id });
            }
            (true, true) => {
                panic!("invariant: rid is in at most one of consumer_held / in_flight");
            }
            (true, false) => {}
        }

        state.consumer_held.remove(&id);
        release_output_locks_for(&mut state, id);

        emit_pending_tx_diagnostic(
            self.sink.as_ref(),
            PendingTxDiagnostic::Discarded {
                reservation_id: id,
                reason,
            },
        );

        Ok(())
    }

    /// Operator acknowledgment of a tripped F28/F37 loop-breaker
    /// (`DAEMON_SUBMIT_VERDICT.md` §2.5): clears the tripped state and
    /// the consecutive-rejection streak, re-enabling `build`. The
    /// operator investigates the systematic disagreement the alarm
    /// named *before* acknowledging — the breaker cannot distinguish a
    /// fixed root cause from an unfixed one.
    ///
    /// `dead_code` allow: the consumer-facing wiring (CLI/RPC operator
    /// surface) lands with the §5.3 watchdog; the reset path exists now
    /// so the breaker's lifecycle is complete and testable.
    #[allow(dead_code)]
    pub(crate) fn acknowledge_submit_loop_breaker(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.loop_breaker.acknowledge();
        }
    }
    /// Construct a new [`LocalPendingTx`].
    ///
    /// **Pre-condition (Stage 1).** The constructor reads
    /// `ledger.snapshot()` once to seed the engine's
    /// `current_snapshot` field; the seed is refreshed on every
    /// mutating call's first step (so an opener that
    /// constructs the engine before applying scan results
    /// observes an outdated seed only until the first call, not
    /// indefinitely).
    ///
    /// # Construction site
    ///
    /// The orchestrator constructs `LocalPendingTx` in
    /// `Engine::create` / `Engine::open_*` (`engine/lifecycle.rs`),
    /// which is the production assembly site.
    #[allow(clippy::too_many_arguments)] // mirrors `Engine::open_*` assembly arity.
    pub(crate) fn new(
        signer: Arc<S>,
        output_selector: O,
        fee_estimator: F,
        fee_snapshot_source: FS,
        submitter: Arc<TS>,
        ledger: LedgerHandle,
        opened: &LedgerSnapshot,
        curve_tree: Option<CurveTreeHandle>,
        sink: Arc<dyn DiagnosticSink>,
        ttl: ReservationTTLConfig,
        network: Network,
    ) -> Self {
        let current_snapshot = derive_snapshot_id(opened);
        let state = Arc::new(Mutex::new(PendingTxState {
            current_snapshot,
            output_locks: HashMap::new(),
            consumer_held: HashMap::new(),
            in_flight: HashMap::new(),
            next_id: 0,
            loop_breaker: SubmitLoopBreaker::default(),
            dispatched_this_session: HashSet::new(),
            raised_alarms: HashMap::new(),
            resubmits_stopped: HashSet::new(),
            rescan_queue: Vec::new(),
            wiping: false,
            wipe_epoch: 0,
        }));
        Self {
            signer,
            output_selector,
            fee_estimator,
            fee_snapshot_source,
            submitter,
            ledger,
            curve_tree,
            sink,
            ttl,
            network,
            state,
            wipe_done: tokio::sync::Notify::new(),
            build_permit: tokio::sync::Semaphore::new(1),
            #[cfg(any(test, feature = "test-helpers"))]
            submit_daemon_outcome: Mutex::new(None),
        }
    }

    /// Queue the daemon round-trip outcome for the next `submit`
    /// (test / `test-helpers` only). Consumed after
    /// `SubmitAttempted` is emitted and the rid moves to `in_flight`.
    #[cfg(any(test, feature = "test-helpers"))]
    #[allow(dead_code)] // Canonical C7 R9 test-driver API; hybrid tests land in C7.
    pub(crate) fn queue_submit_daemon_outcome(
        &self,
        outcome: Result<SubmitSuccess, SubmitterError>,
    ) {
        *self
            .submit_daemon_outcome
            .lock()
            .expect("submit_daemon_outcome lock poisoned") = Some(outcome);
    }
}

/// Where `id` went once it left `consumer_held`: in flight (a concurrent
/// submit flipped it) or gone (discarded, or never issued). `None` while it
/// is still `consumer_held`. A submit that released the state lock (across
/// a re-anchor) reads this before it reports anything about the entry, so
/// it never says a reservation is held that is not.
fn left_consumer_held(state: &PendingTxState, id: ReservationId) -> Option<SubmitError> {
    if state.consumer_held.contains_key(&id) {
        return None;
    }
    Some(if state.in_flight.contains_key(&id) {
        SubmitError::SubmitAlreadyPending { reservation_id: id }
    } else {
        SubmitError::ReservationNotFound { reservation_id: id }
    })
}

/// Refresh the engine's view of the latest [`SnapshotId`](super::super::pending::SnapshotId)
/// from a snapshot the owner answered before the lock was taken.
pub(super) fn refresh_current_snapshot(state: &mut PendingTxState, snapshot: &LedgerSnapshot) {
    state.current_snapshot = derive_snapshot_id(snapshot);
}

/// CT-5d (`docs/design/CT5D_REANCHOR.md` §5): the wallet's tip in
/// `snapshot`, while `reference` still anchors a submittable proof; `None`
/// once it is stale. Stale is any of: no tip (a rollback past every kept
/// block took the reference with the rest of the scanned chain), a reference
/// due for re-anchor at this tip ([`should_reanchor`]), or an orphaned one —
/// the canonical block at its height is no longer the one the proof was
/// anchored against. Comparing against the *current* canonical hash handles
/// any number of intervening reorgs without a retained fork history.
pub(super) fn fresh_tip_for(
    snapshot: &LedgerSnapshot,
    reference: &ReferenceBlock,
) -> Option<BlockHeight> {
    let tip = snapshot.synced_height?;
    let canonical = snapshot.block_hash_at(reference.height) == Some(reference.block_hash);
    (canonical && !should_reanchor(tip, reference.height)).then_some(tip)
}
