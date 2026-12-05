// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CA-7's sub-step diagnostic: [`CurveTreeClient::assemble_paths`] for one
//! input, step by step, with a timestamp after each step
//! (`docs/design/CRYPTO_AUDIT.md` §7, the fourth registered session).
//!
//! Each stamp falls between calls the spend makes. The leaf select, the
//! key-image walk, the missing-body refusal and each layer's source are
//! [`select_leaf_identities`], [`wide_leaf_from_identities`],
//! [`refuse_missing_leaf`] and [`super::take_layer`]. The diagnostic does
//! not decide a slot or a refusal itself, so a step cannot drift from the
//! code a spend runs. It asserts that the path it builds equals the
//! assembler's, and that its inputs resolve to their own leaves.

use std::time::Instant;

use super::{
    push_branch, seal_path, take_layer, tree_at, AssembledPath, ChunkSpan, ClientError,
    CurveTreeClient,
};
use crate::assemble_width::{
    owned_position, refuse_missing_leaf, select_leaf_identities, wide_leaf_from_identities,
};
use crate::store::HeldBody;
use crate::types::{AssembleInput, ReferenceBlock};
use shekyl_fcmp::wide_path::WidePath;
use subtle::ConstantTimeLess;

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

        let span = ChunkSpan::covering(position, 0);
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

        let selected = select_leaf_identities(
            span,
            drained_count,
            position - span.start(),
            &held,
            &open_leaf,
        );
        refuse_missing_leaf(span, drained_count, &held)?;
        assert_eq!(
            (selected.at_offset[0], selected.at_offset[1]),
            (*input.output_key.as_bytes(), *input.commitment.as_bytes()),
            "the diagnostic's inputs resolve to their own leaves"
        );
        marks[5] = Instant::now();

        let (leaf, _, _) = wide_leaf_from_identities(&selected)?;
        let mut path = WidePath {
            leaf,
            c1: Vec::new(),
            c2: Vec::new(),
        };
        marks[6] = Instant::now();

        for layer in 1..depth {
            let base = 7 + 3 * usize::from(layer - 1);
            let span = ChunkSpan::covering(position, layer);
            let closed = span.end_leaf().ct_lt(&drained_count);
            let HeldBody {
                body,
                held: captured,
            } = self
                .store
                .held_bodies(layer, &[span.end_leaf()])?
                .pop()
                .expect("one body per target");
            marks[base] = Instant::now();

            let frontier = open
                .get(usize::from(layer) - 1)
                .cloned()
                .unwrap_or_default();
            let (selected, count) = take_layer(
                closed,
                &body,
                captured,
                &frontier,
                layer,
                span.end_leaf(),
                reference.height,
            )?;
            marks[base + 1] = Instant::now();

            push_branch(layer, &selected, count, &mut path)?;
            marks[base + 2] = Instant::now();
        }

        Ok(seal_path(path, &tree))
    }
}
