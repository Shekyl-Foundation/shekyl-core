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
    CurveTreeClient, NODE_CHILD_BYTES,
};
use crate::assemble_width::{owned_position, select_layer_source};
use crate::client::{
    CAPTURED_IDENTITY_BYTES, CAPTURED_IDENTITY_CM_X_AT, CAPTURED_IDENTITY_COMMITMENT_AT,
    CAPTURED_IDENTITY_OUTPUT_KEY_AT,
};
use crate::store::HeldBody;
use crate::types::{AssembleInput, ReferenceBlock};
use shekyl_fcmp::fixed_width::select_word;
use shekyl_fcmp::tree::{key_image_generator, SELENE_CHUNK_WIDTH};
use shekyl_fcmp::wide_path::{LeafCount, LeafSlot, WideLeafChunk, WidePath, PADDING_LEAF};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};

/// The steps, in the order they run. A tree of depth 3 has two branch
/// layers; each contributes its pass over the held captures, its source
/// selection and its conversion.
pub(crate) const STEPS: [&str; 13] = [
    "gate",
    "owned",
    "snapshot",
    "leaf_held",
    "tail",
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
        let (got, depth, snapshot) = self.reading_at(reference.height)?;
        assert_eq!(got, reference.curve_tree_root, "the diagnostic's reference");
        assert_eq!(depth, 3, "the diagnostic's tree has depth 3");
        let tree = tree_at(reference, depth);
        marks[0] = Instant::now();

        let position = owned_position(&self.owned_positions, input.gindex)
            .expect("the diagnostic's inputs are owned");
        marks[1] = Instant::now();

        let cutoff = crate::reference::drained_through(reference.height);
        let drained_count = self.drained_leaf_count_at(cutoff);
        let snapshot = snapshot.expect("the reference is in the ring");
        let open = snapshot.open_branches().expect("the snapshot's branches");
        marks[2] = Instant::now();

        // `leaf_chunk_at`, split at its steps.
        let span = ChunkSpan::covering(position, 0);
        let width = SELENE_CHUNK_WIDTH;
        let closed = span.end_leaf().ct_lt(&drained_count);
        let held = self
            .store
            .held_bodies(0, &[span.end_leaf()])?
            .pop()
            .expect("one body per target");
        marks[3] = Instant::now();

        let open_leaf = self
            .open_tail
            .open_chunk(drained_count)
            .expect("the tail holds the reference's open chunk");
        marks[4] = Instant::now();

        let count = u64::conditional_select(&open_leaf.count, &(width as u64), closed);
        let offset = position - span.start();
        let mut chosen_slots = Vec::with_capacity(width);
        let mut at_offset = [[0u8; 32]; 2];
        for (j, open_slot) in open_leaf.slots.iter().enumerate() {
            let at = j * CAPTURED_IDENTITY_BYTES;
            let from_capture = [
                curve_element_at(&held.body[at..], CAPTURED_IDENTITY_OUTPUT_KEY_AT),
                curve_element_at(&held.body[at..], CAPTURED_IDENTITY_COMMITMENT_AT),
                curve_element_at(&held.body[at..], CAPTURED_IDENTITY_CM_X_AT),
            ];
            let mut chosen = [[0u8; 32]; 3];
            for (out, (open_word, capture_word)) in
                chosen.iter_mut().zip(open_slot.iter().zip(&from_capture))
            {
                *out = select_word(open_word, capture_word, closed);
            }
            let here = (j as u64).ct_eq(&offset);
            at_offset[0] = select_word(&at_offset[0], &chosen[0], here);
            at_offset[1] = select_word(&at_offset[1], &chosen[1], here);
            chosen_slots.push(chosen);
        }
        assert!(
            !bool::from(closed & !held.held),
            "a closed chunk has its held body"
        );
        assert_eq!(
            (at_offset[0], at_offset[1]),
            (*input.output_key.as_bytes(), *input.commitment.as_bytes()),
            "the diagnostic's inputs resolve to their own leaves"
        );
        marks[5] = Instant::now();

        let mut slots = [PADDING_LEAF; SELENE_CHUNK_WIDTH];
        for (slot, [output_key, commitment, cm_x]) in slots.iter_mut().zip(chosen_slots) {
            *slot = LeafSlot {
                output_key,
                key_image_gen: key_image_generator(&output_key),
                commitment,
                cm_x,
            };
        }
        let count = LeafCount::new(usize::try_from(count).expect("a chunk's width fits usize"))
            .expect("the diagnostic's chunk holds its input");
        let mut path = WidePath {
            leaf: WideLeafChunk::new(slots, count),
            c1: Vec::new(),
            c2: Vec::new(),
        };
        marks[6] = Instant::now();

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
            // The refusals as `assemble_paths` decides them, combined as a
            // `Choice` before one conversion: a check that converts `closed`
            // and `captured` separately compiles to branches on them, whose
            // direction follows the spent output's position, inside this
            // timed step (the 2026-12-05 x86 session's `l1_select` A-vs-P).
            let missing_capture = bool::from(closed & !captured);
            let empty_open = !bool::from(closed) & frontier.is_empty();
            assert!(!missing_capture, "a closed chunk has its row");
            assert!(!empty_open, "an open chunk has its frontier branch");
            marks[base + 1] = Instant::now();

            push_branch(layer, &selected, count, &mut path)?;
            marks[base + 2] = Instant::now();
        }

        Ok(seal_path(path, &tree))
    }
}
