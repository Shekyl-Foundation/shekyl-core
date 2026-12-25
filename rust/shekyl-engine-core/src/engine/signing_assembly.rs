// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Orchestrator-side signing-context assembly (Phase 2a §3.4 / CT-5c).
//!
//! Builds a populated [`TxToSign`] from the selected ledger [`TransferDetails`]
//! and the real FCMP++ membership paths the curve-tree client assembled, as
//! one sealed batch (`shekyl_curve_tree::CurveTreeClient::assemble_paths`,
//! delivered as the `AssembleTx` reply — see [`super::curve_tree_actor`]).
//! The per-input secret-pathway fields (`handle`, `key_image`,
//! `source_ciphertext`) come from the transfer; the public membership
//! material (leaf chunk, branch layers) comes from each assembled path and
//! the tree context from the batch — a field copy across the curve-tree →
//! tx-builder type boundary, no transform. Secrets are added only later, in
//! [`super::sign_bridge`] → `SpendInput`, so this stays on the public side
//! of the secret-locality boundary ([`36-secret-locality`]).
//!
//! [`36-secret-locality`]: ../../../../../.cursor/rules/36-secret-locality.mdc

use shekyl_curve_tree::{
    AssembleInput, AssembledPath, AssembledPaths, ClientError, CommitmentBytes, OneTimePubkey,
    TreeContext as CurveTreeContext, WidePath,
};
use shekyl_engine_state::{KeySet, LedgerBlock, TransferDetails};
use shekyl_tx_builder::{InternalSignFault, SignFault, TreeContext};

use super::error::SendError;
use super::network::Network;
use super::pending::TxRequest;
use super::traits::key::{
    FcmpPlusPlusContext, FeeDirective, OutputDestination, TxInputSigningContext, TxOutputContext,
    TxToSign,
};

/// Faults after which the wallet folds the batch to name the layer.
///
/// Membership self-verify is the spend's own check. [`InternalSignFault::FcmpProveError`]
/// is a prove that failed before that check, which is where a path whose
/// child is absent from its branch now surfaces. The fold's time follows
/// the spent output's position, so it runs only for these faults, once,
/// and no caller retries around it (`CA-7`).
fn fold_names_the_layer(sign_fault: Option<SignFault>) -> bool {
    matches!(
        sign_fault,
        Some(SignFault::Internal(
            InternalSignFault::MembershipSelfCheck | InternalSignFault::FcmpProveError
        ))
    )
}

/// Fold `paths` when `sign_fault` is one [`fold_names_the_layer`] admits.
///
/// `Some` is the first path that does not fold
/// ([`ClientError::PathRootMismatch`]). `None` means the refusal is not one
/// of those faults, or every path folds and the signer's own fault stands.
pub(crate) fn path_fault_after_sign(
    sign_fault: Option<SignFault>,
    paths: &AssembledPaths,
) -> Option<ClientError> {
    if fold_names_the_layer(sign_fault) {
        paths.diagnose().err()
    } else {
        None
    }
}

/// Replace `err` with `on_path_fault` when [`path_fault_after_sign`] names a
/// layer. Every spending flow calls this one function.
pub(crate) fn map_path_fault<E>(
    err: E,
    sign_fault: Option<SignFault>,
    paths: &AssembledPaths,
    on_path_fault: impl FnOnce(ClientError) -> E,
) -> E {
    match path_fault_after_sign(sign_fault, paths) {
        Some(fault) => on_path_fault(fault),
        None => err,
    }
}

/// The emission backing check refuses cause-blind (CB-5). Fold the batch so
/// an operator log can name a path that does not reach its root. The error
/// the caller returns stays the cause-blind refusal.
pub(crate) fn log_backing_path_fault(paths: &AssembledPaths) {
    if let Err(fault) = paths.diagnose() {
        tracing::error!(
            ?fault,
            "emission self-check refused; a membership path does not fold onto its root"
        );
    }
}

/// One selected input's facts from the ledger, read by the owner for the
/// input the batch's path was assembled for: everything
/// [`TxInputSigningContext`] carries except the path. Public material and
/// opaque handles only; the per-input secrets are derived later, in
/// [`super::sign_bridge`].
pub(crate) struct SpendInput {
    /// The input the path was asked for: the identity this read matched.
    asked: AssembleInput,
    handle: shekyl_crypto_pq::handle::OutputHandle,
    tx_hash: shekyl_types::TxHash,
    internal_output_index: u64,
    amount: shekyl_units::AtomicUnits,
    key_image: shekyl_crypto_pq::key_image::KeyImage,
    source_ciphertext: shekyl_crypto_pq::kem::HybridCiphertext,
}

// CLIPPY: the redaction renders the identity only, as
// [`TxInputSigningContext`]'s does.
#[allow(clippy::missing_fields_in_debug)]
impl std::fmt::Debug for SpendInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpendInput")
            .field("gindex", &self.asked.gindex)
            .field("handle", &self.handle)
            .field("amount", &"[REDACTED]")
            .finish()
    }
}

/// Read the facts of the output of `source` that `asked` names, matched by its whole
/// identity: the global index, the output key and the commitment (X3). A
/// reorg can give a global index to another output, so a match on the
/// index alone could bind the wrong output to the path.
///
/// # Errors
///
/// [`SendError::BuildInvariant`] when no transfer has that identity (the
/// output left the ledger under a reorg between selection and this read),
/// or when the transfer lacks a field the scan and its post-pass fill.
pub(crate) fn spend_input_of(
    ledger: &LedgerBlock,
    source: KeySet,
    asked: &AssembleInput,
) -> Result<SpendInput, SendError> {
    let td = ledger
        .outputs_of(source)
        .find(|td| td.global_output_index == asked.gindex)
        .ok_or(SendError::BuildInvariant {
            reason: "a selected input left the ledger during assembly",
        })?;
    if assemble_input(td) != *asked {
        return Err(SendError::BuildInvariant {
            reason: "selected transfer shifted under the transaction during assembly",
        });
    }
    let key_image = td.key_image.ok_or(SendError::BuildInvariant {
        reason: "transfer missing key_image (scanner/indexes not populated)",
    })?;
    let handle = td.output_handle.ok_or(SendError::BuildInvariant {
        reason: "transfer missing output_handle (engine post-pass not run)",
    })?;
    let source_ciphertext = td
        .source_ciphertext
        .clone()
        .ok_or(SendError::BuildInvariant {
            reason: "transfer missing source_ciphertext",
        })?;
    Ok(SpendInput {
        asked: *asked,
        handle,
        tx_hash: td.tx_hash,
        internal_output_index: td.internal_output_index.to_raw(),
        amount: td.amount(),
        key_image,
        source_ciphertext,
    })
}

/// The public identity a membership path is assembled for: `gindex` is the
/// resolution key, `(output_key, commitment)` the post-resolution
/// consistency pair (X3). The commitment is a curve computation, so it is
/// made for selected inputs only.
pub(crate) fn assemble_input(td: &TransferDetails) -> AssembleInput {
    AssembleInput {
        gindex: td.global_output_index,
        output_key: OneTimePubkey::from_bytes(td.key.compress().to_bytes()),
        commitment: CommitmentBytes::from_bytes(td.commitment.calculate().compress().to_bytes()),
    }
}

/// Assemble a [`TxToSign`] from the selected inputs' facts and the batch of
/// their membership paths.
///
/// Input `i` is `inputs[i]`, and the batch's `i`-th path is the one
/// assembled for it (the batch keeps the order its inputs were asked for).
/// Each input's facts were read for the identity the path was asked for
/// ([`spend_input_of`]); the pairing is checked again here, so a read that
/// answered another input is refused, not mis-signed. The batch is to one
/// tree by construction (R-26), so the tx's `FcmpPlusPlusContext` takes the
/// batch's tree context.
pub(crate) fn assemble_tx_to_sign(
    network: Network,
    request: &TxRequest,
    signer: KeySet,
    inputs: Vec<SpendInput>,
    paths: &AssembledPaths,
    fee_directive: FeeDirective,
) -> Result<TxToSign, SendError> {
    // The selection and the batch are built in lockstep (selection → one
    // `AssembleInput` per input → one path per input), so a length mismatch
    // is an internal plumbing bug, not a runtime condition. The
    // `debug_assert` surfaces the actual counts in dev/CI (where it would be
    // diagnosed); the release guard refuses gracefully rather than letting
    // the `zip` below silently truncate to a shorter — and unsound —
    // transaction. (`BuildInvariant`'s reason is `&'static str`, so the
    // counts ride the assert rather than the error.)
    debug_assert_eq!(
        inputs.len(),
        paths.len(),
        "assembled path count must equal selected input count",
    );
    if inputs.len() != paths.len() {
        return Err(SendError::BuildInvariant {
            reason: "assembled path count does not match selected input count",
        });
    }

    let mut contexts = Vec::with_capacity(inputs.len());
    for (input, (asked, path)) in inputs.into_iter().zip(paths.paths()) {
        if input.asked != *asked {
            return Err(SendError::BuildInvariant {
                reason: "selected transfer shifted under the transaction during assembly",
            });
        }
        contexts.push(TxInputSigningContext {
            handle: input.handle,
            tx_hash: input.tx_hash,
            internal_output_index: input.internal_output_index,
            amount: input.amount,
            key_image: input.key_image,
            source_ciphertext: input.source_ciphertext,
            output_key: input.asked.output_key.to_bytes(),
            commitment: input.asked.commitment.to_bytes(),
            // The chunk carries the path node's full child set, including the
            // spent output; the signer (tx-builder) re-derives this input's
            // own PQC leaf commitment from its secrets and checks it against
            // that entry before proving (`PL-D3`; a mismatch is the typed
            // received-but-unspendable refusal), so nothing about the own
            // leaf is read here.
            path: membership_path_from(path),
        });
    }

    let tree = tree_context_from(&paths.tree());

    let mut outputs = Vec::with_capacity(request.recipients.len() + 1);
    for recipient in &request.recipients {
        outputs.push(TxOutputContext::Payment {
            dest: OutputDestination {
                destination: recipient.destination.clone(),
                rid: recipient.rid,
            },
            amount: recipient.amount_atomic_units.to_raw(),
        });
    }
    outputs.push(TxOutputContext::Change {
        subaddress_index: 0,
    });

    Ok(TxToSign {
        network,
        inputs: contexts,
        outputs,
        fcmp_plus_plus_context: FcmpPlusPlusContext { tree },
        fee: fee_directive,
        signer,
    })
}

/// One path's public material across the curve-tree → tx-builder boundary:
/// the leaf chunk and both branch sets, each already at the circuit's width
/// (`CA-7`), so the copy is the whole transform. Every spending flow copies
/// its paths through this one function and keeps the
/// batch it read them from for [`map_path_fault`], so no flow copies a
/// batch for the failure-only fold.
pub(crate) fn membership_path_from(path: &AssembledPath) -> WidePath {
    path.wide().clone()
}

/// Field copy for the tree context half of the same boundary (see
/// [`membership_path_from`]).
pub(crate) fn tree_context_from(tree: &CurveTreeContext) -> TreeContext {
    TreeContext {
        reference_block: tree.reference_block,
        tree_root: tree.tree_root,
        tree_depth: tree.tree_depth,
    }
}

#[cfg(test)]
mod tests {
    use super::{path_fault_after_sign, SignFault};
    use shekyl_curve_tree::{
        AssembleInput, AssembledPaths, BlockHash, BlockHeight, CommitmentBytes, CurveTreeRoot,
        Gindex, OneTimePubkey, ReferenceBlock, WidePath, PADDING_LEAF,
    };
    use shekyl_tx_builder::InternalSignFault;

    fn batch_that_does_not_fold() -> AssembledPaths {
        let input = AssembleInput {
            gindex: Gindex::from_raw(1),
            output_key: OneTimePubkey::from_bytes([0u8; 32]),
            commitment: CommitmentBytes::from_bytes([0u8; 32]),
        };
        AssembledPaths::from_parts_unchecked(
            ReferenceBlock {
                height: BlockHeight::from_raw(1),
                curve_tree_root: CurveTreeRoot::from_bytes([0u8; 32]),
                block_hash: BlockHash::NULL,
            },
            3,
            vec![(
                input,
                WidePath::from_narrow(&[PADDING_LEAF], &[], &[]).expect("one leaf fits a chunk"),
            )],
        )
    }

    #[test]
    fn a_failed_prove_and_a_failed_self_verify_fold_the_batch() {
        let batch = batch_that_does_not_fold();
        let prove = Some(SignFault::Internal(InternalSignFault::FcmpProveError));
        let check = Some(SignFault::Internal(InternalSignFault::MembershipSelfCheck));
        let balance = Some(SignFault::Internal(InternalSignFault::BalanceSelfCheck));
        assert!(path_fault_after_sign(prove, &batch).is_some());
        assert!(path_fault_after_sign(check, &batch).is_some());
        assert!(path_fault_after_sign(balance, &batch).is_none());
        assert!(path_fault_after_sign(None, &batch).is_none());
    }
}
