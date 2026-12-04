// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CA-7's sub-step diagnostic: [`CurveTreeClient::assemble_paths`] for one
//! input, step by step, with a timestamp after each step
//! (`docs/design/CRYPTO_AUDIT.md` §7, the fourth registered session).
//!
//! The steps are the assembler's own, in its order, over the same store and
//! snapshot, so each step meets the caches the steps before it left. The
//! diagnostic asserts that the path it builds equals the assembler's, so a
//! step that drifted from the production code fails before it is timed.

use std::time::Instant;

use super::{
    curve_element_at, push_branch, seal_path, tree_at, AssembledPath, ChunkSpan, ClientError,
    CurveTreeClient, CAPTURED_IDENTITY_BYTES, CAPTURED_IDENTITY_CM_X_AT,
    CAPTURED_IDENTITY_COMMITMENT_AT, CAPTURED_IDENTITY_OUTPUT_KEY_AT, NODE_CHILD_BYTES,
};
use crate::assemble_width::{owned_position, select_layer_source};
use crate::store::HeldBody;
use crate::types::{
    AssembleInput, ChunkLeaf, CommitmentBytes, OneTimePubkey, ReferenceBlock, TreePosition,
};
use shekyl_fcmp::fixed_width::select_word;
use shekyl_fcmp::tree::{key_image_generator, SELENE_CHUNK_WIDTH};
use subtle::{Choice, ConditionallySelectable, ConstantTimeLess};

/// The steps, in the order they run. A tree of depth 3 has two branch
/// layers; each contributes its pass over the held captures, its source
/// selection and its conversion.
pub(crate) const STEPS: [&str; 13] = [
    "gate",
    "owned",
    "snapshot",
    "leaf_held",
    "leaf_rows",
    "leaf_select",
    "leaf_kig",
    "l1_held",
    "l1_select",
    "l1_convert",
    "l2_held",
    "l2_select",
    "l2_convert",
];

impl CurveTreeClient {
    /// One input's path, as [`Self::assemble_paths`] makes it, with
    /// `marks[k]` the time step `k` ended ([`STEPS`]); the caller takes the
    /// time the first began. Depth 3 only: the diagnostic's tree.
    pub(crate) fn assemble_marked(
        &self,
        input: &AssembleInput,
        reference: &ReferenceBlock,
        marks: &mut [Instant; STEPS.len()],
    ) -> Result<AssembledPath, ClientError> {
        let (got, depth) = self.root_and_depth_at(reference.height)?;
        assert_eq!(got, reference.curve_tree_root, "the diagnostic's reference");
        assert_eq!(depth, 3, "the diagnostic's tree has depth 3");
        let tree = tree_at(reference, depth);
        marks[0] = Instant::now();

        let position = owned_position(&self.owned_positions, input.gindex)
            .expect("the diagnostic's inputs are owned");
        marks[1] = Instant::now();

        let cutoff = crate::reference::drained_through(reference.height);
        let drained_count = self.drained_leaf_count_at(cutoff);
        let snapshot = self
            .snapshot_at(reference.height)?
            .expect("the reference is in the ring");
        let open = snapshot.open_branches().expect("the snapshot's branches");
        marks[2] = Instant::now();

        // `leaf_chunk_at`, split at its steps.
        let span = ChunkSpan::covering(position, 0);
        let width = SELENE_CHUNK_WIDTH;
        let closed = span.end_leaf().ct_lt(&drained_count);
        let HeldBody {
            body,
            held: captured,
        } = self
            .store
            .held_bodies(0, &[span.end_leaf()])?
            .pop()
            .expect("one body per target");
        let captured = bool::from(captured);
        marks[3] = Instant::now();

        let tail = drained_count.saturating_sub(span.start()).min(width as u64);
        let count = u64::conditional_select(&tail, &(width as u64), closed);
        let slots: Vec<TreePosition> = (0..width as u64)
            .map(|j| {
                let real = j.ct_lt(&count);
                TreePosition::from_raw(u64::conditional_select(
                    &span.start(),
                    &(span.start() + j),
                    real,
                ))
            })
            .collect();
        let rows = self.store.read_leaf_rows(&slots)?;
        marks[4] = Instant::now();

        let mut fields: Vec<[[u8; 32]; 3]> = Vec::with_capacity(width);
        for (j, row) in rows.iter().enumerate() {
            let at = j * CAPTURED_IDENTITY_BYTES;
            let from_capture = [
                curve_element_at(&body[at..], CAPTURED_IDENTITY_OUTPUT_KEY_AT),
                curve_element_at(&body[at..], CAPTURED_IDENTITY_COMMITMENT_AT),
                curve_element_at(&body[at..], CAPTURED_IDENTITY_CM_X_AT),
            ];
            let from_rows = row.as_ref().map_or([[0u8; 32]; 3], |entry| {
                [
                    *entry.identity.output_key.as_bytes(),
                    *entry
                        .identity
                        .commitment
                        .expect("the store decodes no leaf row without a commitment")
                        .as_bytes(),
                    entry.cm_x(),
                ]
            });
            let mut slot = [[0u8; 32]; 3];
            for (out, (row_word, capture_word)) in
                slot.iter_mut().zip(from_rows.iter().zip(&from_capture))
            {
                *out = select_word(row_word, capture_word, closed);
            }
            fields.push(slot);
        }
        assert!(
            !(bool::from(closed) & !captured),
            "a closed chunk has its row"
        );
        let first = fields[0];
        let mut chosen_slots = Vec::with_capacity(width);
        for (j, slot) in fields.iter().enumerate() {
            let real = (j as u64).ct_lt(&count);
            let mut chosen = [[0u8; 32]; 3];
            for (out, (slot_word, first_word)) in chosen.iter_mut().zip(slot.iter().zip(&first)) {
                *out = select_word(first_word, slot_word, real);
            }
            chosen_slots.push(chosen);
        }
        marks[5] = Instant::now();

        let mut leaves = Vec::with_capacity(width);
        for [output_key, commitment, cm_x] in chosen_slots {
            leaves.push(ChunkLeaf {
                output_key: OneTimePubkey::from_bytes(output_key),
                key_image_gen: key_image_generator(&output_key),
                commitment: CommitmentBytes::from_bytes(commitment),
                cm_x,
            });
        }
        leaves.truncate(usize::try_from(count).expect("a chunk's width fits usize"));
        marks[6] = Instant::now();

        let mut c1_layers: Vec<Vec<[u8; 32]>> = Vec::new();
        let mut c2_layers: Vec<Vec<[u8; 32]>> = Vec::new();
        for layer in 1..depth {
            let base = 7 + 3 * usize::from(layer - 1);
            let span = ChunkSpan::covering(position, layer);
            let closed: Choice = span.end_leaf().ct_lt(&drained_count);
            let HeldBody {
                body,
                held: captured,
            } = self
                .store
                .held_bodies(layer, &[span.end_leaf()])?
                .pop()
                .expect("one body per target");
            let captured = bool::from(captured);
            marks[base] = Instant::now();

            let children: Vec<[u8; 32]> = body
                .chunks_exact(NODE_CHILD_BYTES)
                .map(|node| curve_element_at(node, 0))
                .collect();
            let frontier = open
                .get(usize::from(layer) - 1)
                .cloned()
                .unwrap_or_default();
            let (selected, count) = select_layer_source(closed, &children, &frontier, layer);
            assert!(
                !(bool::from(closed) & !captured),
                "a closed chunk has its row"
            );
            marks[base + 1] = Instant::now();

            push_branch(layer, &selected, count, &mut c1_layers, &mut c2_layers)?;
            marks[base + 2] = Instant::now();
        }

        Ok(seal_path(leaves, c1_layers, c2_layers, &tree))
    }
}
