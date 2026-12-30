// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One build, from its plan to the held transaction: a payment from the
//! wallet's own outputs, or a sweep of another key set's
//! ([`BuildPlan`]). The two differ in the key set they spend from and in
//! the selection; everything after the selection is one path.

use shekyl_curve_tree::{CurveTreeRoot, ReferenceBlock};

use super::super::curve_tree_actor::CurveTreeHandleError;
use super::super::diagnostics::{emit_pending_tx_diagnostic, PendingTxDiagnostic};
use super::super::error::{SendError, SignerError};
use super::super::fee_estimator::FeeEstimator;
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::output_selector::OutputSelector;
use super::super::pending::PendingTx;
use super::super::signer::{Signer, TransferSigningContext};
use super::super::signing_assembly::assemble_tx_to_sign;
use super::super::spend_readiness::{unserved, Unserved};
use super::super::transaction_submitter::TransactionSubmitter;
use super::engine::{BuildSelected, LocalPendingTx};
use super::reservation_cleanup::BuildReservationCleanup;
use super::support::{
    build_error_kind, emit_build_failed, fail_build_after_attempted,
    map_curve_tree_handle_error_for_send, map_fee_estimator_error, map_signer_error, sign_fault_of,
    TreeSpendGate,
};
use super::sweep::BuildPlan;
use super::types::HeldInput;

#[allow(private_bounds)]
impl<S, O, F, FS, TS> LocalPendingTx<S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    /// Build what `plan` asks for. `candidates_left` is meaningful for a
    /// sweep and zero for a payment.
    pub(super) async fn build_planned(&self, plan: BuildPlan) -> Result<PlannedBuild, SendError> {
        // The key set the build spends from. Every question about its
        // inputs names it from here on.
        let source = plan.source();
        let sweep = plan.is_sweep();
        let request = plan.into_request();
        // Refusals that need the wallet's network but no daemon and no
        // permit run first. An empty list, an address that cannot be
        // paid, or an unechoable rid is a malformed request
        // (`TxRequest::check_recipients`), and a tripped
        // F28/F37 loop breaker exists precisely to refuse *fast*
        // (§2.5 — the alarm was raised at trip time and only operator
        // acknowledgment re-enables building). Queueing either behind a
        // concurrent build's `AssembleTx` round-trip would make the
        // breaker cost a full build's latency per refused attempt, and
        // would make the sync `Engine::build_pending_tx` wrapper report
        // permit contention (`BuildInvariant`) instead of the real error.
        if let Err(err) = request.check_recipients(self.network) {
            emit_pending_tx_diagnostic(
                self.sink.as_ref(),
                PendingTxDiagnostic::BuildFailed {
                    kind: build_error_kind(&err),
                },
            );
            return Err(err);
        }

        {
            let tripped = self
                .state
                .lock()
                .map_err(|_| SendError::BuildInvariant {
                    reason: "pending-tx state lock poisoned",
                })?
                .loop_breaker
                .tripped();
            if let Some(kind) = tripped {
                let err = SendError::SubmitLoopBreakerTripped { kind };
                emit_build_failed(self.sink.as_ref(), &err);
                return Err(err);
            }
        }

        // W-B step 1: serialize the rest of the build on the
        // engine-owned permit — held from here through selection, the
        // `AssembleTx` round-trip, and the `consumer_held` commit that
        // finishes this method, then released when this future returns
        // (or on drop if it is cancelled after acquiring; a cancel while
        // still parked on `acquire` holds nothing to release). The
        // permit does **not** span any post-return caller work on the
        // returned `PendingTx` handle; that is the consumer's
        // reservation lifecycle (`submit` / `discard`), which takes the
        // same permit at its own `AssembleTx` site
        // (`reanchor_consumer_held`). One membership round-trip at a
        // time regardless of how many shared borrows the embedder hands
        // out, so relaxing the Engine surface to `&self` changed no
        // network observable.
        //
        // The permit is never closed (no `Semaphore::close` call site);
        // a closed permit is an invariant break, not a domain error.
        let _build_permit = self
            .build_permit
            .acquire()
            .await
            .expect("build permit is never closed");

        let fee_snapshot = self.fee_snapshot_source.fetch().await.map_err(|err| {
            fail_build_after_attempted(self.sink.as_ref(), map_fee_estimator_error(&err))
        })?;
        // CT-5 §3.2.1 D1/D3, `CA-7`: read what the curve tree can serve,
        // the heights its ring anchors and the outputs it holds resolved, in one actor
        // round-trip *before* the synchronous selection. This is the only
        // `.await` the gate needs — `build_assemble_sync` then runs entirely
        // under the state lock with the snapshot in hand. A failed read is the
        // hard-failure path (`CurveTreeUnavailable`), distinct from the benign
        // "tree behind" lag the gate itself surfaces
        // (`SpendUnavailableRebuilding`). The spend path neither registers nor
        // rebuilds, so an output the refresh has not registered and resolved
        // is left out of the selection and counted with the rebuild's money.
        let tree_gate = match &self.curve_tree {
            None => TreeSpendGate::Unenforced,
            Some(handle) => {
                let fail = |err: &CurveTreeHandleError| {
                    fail_build_after_attempted(
                        self.sink.as_ref(),
                        map_curve_tree_handle_error_for_send(err),
                    )
                };
                let readiness = handle.spend_readiness().await.map_err(|e| fail(&e))?;
                TreeSpendGate::Enforced(readiness)
            }
        };
        // CT-5b §3.2 / CT-5c: bind the reference block the proof anchors to and
        // read the tree depth there. The reference root is never persisted
        // (derive>hold, R1-Q6) — read `(root, depth)` from the actor at
        // `reference_height = tip − REF_ANCHOR_AGE` in one snapshot
        // (`reference_root_and_depth`, Q1). Only when a tree is enforced, the
        // chain is old enough, and the tree has reached the reference height (so
        // the root is reconstructable); otherwise leave it unresolved and the
        // synchronous selection classifies the condition (`WalletTooYoungToSpend`
        // / `SpendUnavailableRebuilding`) or, with no tree, the assembly step
        // below refuses (a spend requires the curve tree — no synthetic
        // fallback). The depth sizes the input limit. Unresolved, and a tree
        // with nothing to spend, are `None`: selection uses the count cap and
        // does not invent a spend depth.
        // One horizon for the build (A17): the reference it binds and the
        // classifier that picks its candidates both come from this tip.
        // Nothing scanned holds nothing to spend: the build is refused
        // before it binds a reference.
        //
        // A rescan's wipe under way is waited out first. The owner then
        // classifies at its own tip and returns that horizon with the
        // outputs, in one question, before this engine's lock is taken.
        // The selection checks that no wipe started in between.
        let wipe_epoch = self
            .wait_out_wipe()
            .await
            .map_err(|err| fail_build_after_attempted(self.sink.as_ref(), err))?;
        let view = self
            .ledger
            .spend_view(source, tree_gate.clone())
            .await
            .map_err(|stopped| fail_build_after_attempted(self.sink.as_ref(), stopped.into()))?
            .ok_or_else(|| fail_build_after_attempted(self.sink.as_ref(), SendError::NotSynced))?;
        let horizon = view.horizon;
        let (reference, layers) = match &self.curve_tree {
            Some(handle) => match horizon.reference() {
                Some(rh) if tree_gate.covers(rh) => {
                    let (curve_tree_root, depth) =
                        handle.reference_root_and_depth(rh).await.map_err(|err| {
                            fail_build_after_attempted(
                                self.sink.as_ref(),
                                map_curve_tree_handle_error_for_send(&err),
                            )
                        })?;
                    let block_hash = view.snapshot.block_hash_at(rh).ok_or_else(|| {
                        fail_build_after_attempted(
                            self.sink.as_ref(),
                            SendError::BuildInvariant {
                                reason: "reference-height block hash missing from ledger",
                            },
                        )
                    })?;
                    (
                        Some(ReferenceBlock {
                            height: rh,
                            curve_tree_root: CurveTreeRoot::from_bytes(curve_tree_root),
                            block_hash,
                        }),
                        shekyl_tx_weight::SpendLayers::new(depth),
                    )
                }
                _ => (None, None),
            },
            None => (None, None),
        };
        let BuildSelected {
            request,
            picks,
            fee_directive,
            meta,
            funds,
            candidates_left,
        } = self.build_select_sync(
            &request,
            sweep,
            fee_snapshot,
            &tree_gate,
            &view,
            reference,
            layers,
            wipe_epoch,
        )?;
        let mut reservation_cleanup = BuildReservationCleanup::new(self, meta.reservation_id);

        // Reserved, then re-checked: the owner answers whether each pick is
        // still the output the selection counted, spendable at the horizon,
        // on the chain the selection read, and gives each one's identity for
        // its path. A refusal drops the cleanup, which releases the locks.
        let assemble_inputs = self
            .ledger
            .hold_inputs(source, picks.clone(), horizon, tree_gate, meta.tip_hash)
            .await
            .map_err(|stopped| fail_build_after_attempted(self.sink.as_ref(), stopped.into()))?
            .map_err(|err| fail_build_after_attempted(self.sink.as_ref(), err))?;
        let held_inputs: Vec<HeldInput> = assemble_inputs
            .iter()
            .zip(&picks)
            .map(|(input, (_, amount))| HeldInput {
                input: *input,
                amount: *amount,
            })
            .collect();

        // CT-5c: assemble the real FCMP++ membership paths for the whole tx in
        // one actor round-trip (`AssembleTx`, T3), then fold them into the
        // signing context. A spend requires the curve tree and a resolved
        // reference; both hold whenever the C2 gate admitted a candidate, so
        // their absence here is a not-yet-spendable / no-tree condition the gate
        // already classified — a defensive refusal, not a user-facing path. The
        // reservation cleanup (armed above) releases the output locks if any of
        // these steps fail.
        let handle = self.curve_tree.as_ref().ok_or_else(|| {
            fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::BuildInvariant {
                    reason: "curve tree required to assemble a membership proof",
                },
            )
        })?;
        let reference = reference.ok_or_else(|| {
            fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::BuildInvariant {
                    reason: "no reference block resolved for membership assembly",
                },
            )
        })?;
        // The tree refusing what it cannot serve, an input or the reference,
        // is the backstop to the selection's readiness (`CA-7`): not ready to
        // spend yet, still syncing, never a tree fault.
        let paths = handle
            .assemble_tx(reference, assemble_inputs.clone())
            .await
            .map_err(|err| {
                let mapped = match unserved(&err) {
                    Some(Unserved::Input(gindex)) => funds.not_ready(gindex),
                    Some(Unserved::Reference) => funds.none_ready(),
                    None => map_curve_tree_handle_error_for_send(&err),
                };
                fail_build_after_attempted(self.sink.as_ref(), mapped)
            })?;
        // Q1: the assembled depth must equal the depth the fee was sized against.
        // Both are read at the one reference height, so a divergence means the
        // tree moved under the reference — refuse rather than sign a proof whose
        // weight the fee did not cover. Holds as a tautology under a valid
        // reference; never fires benignly. The batch is to one tree by
        // construction (R-26), so its depth is every path's.
        let priced_depth = layers.map(shekyl_tx_weight::SpendLayers::get).unwrap_or(1);
        if paths.tree().tree_depth != priced_depth {
            return Err(fail_build_after_attempted(
                self.sink.as_ref(),
                SendError::BuildInvariant {
                    reason: "assembled tree depth diverged from the fee estimate",
                },
            ));
        }
        // Fold the real paths into the signing context. The owner reads each
        // input's facts by the identity its path was assembled for, so an
        // input a reorg took or changed during the assemble round-trip is
        // refused, not mis-signed; the paths never enter the question.
        let spend_inputs = self
            .ledger
            .spend_inputs(source, assemble_inputs)
            .await
            .map_err(|stopped| fail_build_after_attempted(self.sink.as_ref(), stopped.into()))?
            .map_err(|err| fail_build_after_attempted(self.sink.as_ref(), err))?;
        let tx_to_sign = assemble_tx_to_sign(
            self.network,
            &request,
            source,
            spend_inputs,
            &paths,
            fee_directive,
        )
        .map_err(|err| fail_build_after_attempted(self.sink.as_ref(), err))?;
        let signed = self
            .signer
            .sign_transfer(TransferSigningContext::from_tx(tx_to_sign))
            .await
            .map_err(|err| {
                let signer_err: SignerError = err.into();
                let send_err = super::super::signing_assembly::map_path_fault(
                    map_signer_error(&signer_err),
                    sign_fault_of(&signer_err),
                    &paths,
                    |fault| {
                        map_curve_tree_handle_error_for_send(&CurveTreeHandleError::Client(fault))
                    },
                );
                fail_build_after_attempted(self.sink.as_ref(), send_err)
            })?;
        let pending = self
            .commit_built(&request, &meta, held_inputs, reference, signed)
            .await?;
        reservation_cleanup.disarm();
        Ok(PlannedBuild {
            pending,
            candidates_left,
        })
    }
}

/// [`LocalPendingTx::build_planned`]'s answer.
pub(super) struct PlannedBuild {
    /// The reservation.
    pub(super) pending: PendingTx,
    /// Candidates a sweep left. Zero for a payment.
    pub(super) candidates_left: usize,
}
