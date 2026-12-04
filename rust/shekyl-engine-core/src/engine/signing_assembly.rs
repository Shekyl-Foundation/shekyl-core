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
    AssembledPath, AssembledPaths, ChunkLeaf, ClientError, TreeContext as CurveTreeContext,
};
use shekyl_engine_state::TransferDetails;
use shekyl_tx_builder::{InternalSignFault, LeafEntry, SignFault, TreeContext};

use super::backing_set::MembershipPath;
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

/// Assemble a [`TxToSign`] from the selected transfers and the batch of
/// their membership paths.
///
/// Input `i` is the transfer at `transfers[selected_indices[i]]`, and the
/// batch's `i`-th path is the one assembled for it (the batch keeps the
/// order its inputs were asked for). [`TransferDetails`] is not `Clone` (it
/// is secret-bearing), so the transfers are read here by index rather than
/// captured at selection time; each re-read is guarded by a `gindex` check
/// against the input the batch's path was assembled for, so an index shift
/// under a reorg between selection and this fold is refused, not
/// mis-signed. The batch is to one tree by construction (R-26), so the
/// tx's `FcmpPlusPlusContext` takes the batch's tree context.
pub(crate) fn assemble_tx_to_sign(
    network: Network,
    request: &TxRequest,
    selected_indices: &[usize],
    transfers: &[TransferDetails],
    paths: &AssembledPaths,
    fee_directive: FeeDirective,
) -> Result<TxToSign, SendError> {
    // The selection and the batch are built in lockstep (selection → one
    // `AssembleInput` per index → one path per input), so a length mismatch
    // is an internal plumbing bug, not a runtime condition. The
    // `debug_assert` surfaces the actual counts in dev/CI (where it would be
    // diagnosed); the release guard refuses gracefully rather than letting
    // the `zip` below silently truncate to a shorter — and unsound —
    // transaction. (`BuildInvariant`'s reason is `&'static str`, so the
    // counts ride the assert rather than the error.)
    debug_assert_eq!(
        selected_indices.len(),
        paths.len(),
        "assembled path count must equal selected input count",
    );
    if selected_indices.len() != paths.len() {
        return Err(SendError::BuildInvariant {
            reason: "assembled path count does not match selected input count",
        });
    }

    let mut inputs = Vec::with_capacity(selected_indices.len());
    for (&index, (asked, path)) in selected_indices.iter().zip(paths.paths()) {
        let td = transfers.get(index).ok_or(SendError::BuildInvariant {
            reason: "selected transfer index out of range",
        })?;
        // Index-stability guard: the transfer at this index must still be the
        // output its path was assembled for. A `gindex` mismatch means the
        // transfer vector shifted under the tx between selection and fold (a
        // reorg during the AssembleTx round-trip) — refuse rather than bind the
        // wrong secrets to this path.
        if td.global_output_index != asked.gindex {
            return Err(SendError::BuildInvariant {
                reason: "selected transfer shifted under the transaction during assembly",
            });
        }
        inputs.push(input_context_from_transfer(td, path)?);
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
        inputs,
        outputs,
        fcmp_plus_plus_context: FcmpPlusPlusContext { tree },
        fee: fee_directive,
    })
}

fn input_context_from_transfer(
    td: &TransferDetails,
    path: &AssembledPath,
) -> Result<TxInputSigningContext, SendError> {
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
    let output_key = td.key.compress().to_bytes();
    let commitment = td.commitment.calculate().compress().to_bytes();

    // The chunk carries the path node's full child set, including the spent
    // output; the signer (tx-builder) re-derives this input's own PQC leaf
    // commitment from its secrets and checks it against that entry before
    // proving (`PL-D3`; a mismatch is the typed received-but-unspendable
    // refusal), so nothing about the own leaf is read here.
    let MembershipPath {
        leaf_chunk,
        c1_layers,
        c2_layers,
    } = membership_path_from(path);

    Ok(TxInputSigningContext {
        handle,
        tx_hash: td.tx_hash,
        internal_output_index: td.internal_output_index.to_raw(),
        amount: td.amount(),
        key_image,
        source_ciphertext,
        output_key,
        commitment,
        leaf_chunk,
        c1_layers,
        c2_layers,
    })
}

/// One path's public material across the curve-tree → tx-builder boundary:
/// the leaf chunk as tx-builder's entries and both branch sets. Every
/// spending flow copies its paths through this one function and keeps the
/// batch it read them from for [`map_path_fault`], so no flow copies a
/// batch for the failure-only fold.
pub(crate) fn membership_path_from(path: &AssembledPath) -> MembershipPath {
    MembershipPath {
        leaf_chunk: path
            .leaf_chunk()
            .iter()
            .map(leaf_entry_from_chunk)
            .collect(),
        c1_layers: path.c1_layers().to_vec(),
        c2_layers: path.c2_layers().to_vec(),
    }
}

/// Field copy of one leaf across the same boundary (mirror types, no
/// transform).
fn leaf_entry_from_chunk(cl: &ChunkLeaf) -> LeafEntry {
    LeafEntry {
        output_key: cl.output_key.to_bytes(),
        key_image_gen: cl.key_image_gen,
        commitment: cl.commitment.to_bytes(),
        cm_x: cl.cm_x,
    }
}

/// Field copy for the tree context half of the same boundary (see
/// [`leaf_entry_from_chunk`]).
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
        Gindex, OneTimePubkey, PathParts, ReferenceBlock,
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
                PathParts {
                    leaf_chunk: Vec::new(),
                    c1_layers: Vec::new(),
                    c2_layers: Vec::new(),
                },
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
