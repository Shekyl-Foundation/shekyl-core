// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Fixed-width selection for one spend's path (`CA-7`).
//!
//! Which source is live, and how full an open chunk is, follow the spent
//! output's position. Both sources are presented at the layer's width, one
//! is selected, and every slot past the live count holds slot 0 so the
//! conversion that follows walks the whole width. Each layer's selection
//! and refusals live here, the leaf layer's ([`leaf_chunk_at`]) and the
//! branch layers' ([`take_layer`]), so the branch gate's `ca7-spend` subject
//! reads every one of them.

use std::collections::BTreeMap;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};

use crate::assemble::curve_element_at;
use crate::client::{
    ChunkSpan, ClientError, IdentitySlot, OpenChunk, CAPTURED_IDENTITY_BYTES,
    CAPTURED_IDENTITY_CM_X_AT, CAPTURED_IDENTITY_COMMITMENT_AT, CAPTURED_IDENTITY_OUTPUT_KEY_AT,
    NODE_CHILD_BYTES, PADDING_SLOT,
};
use crate::store::{HeldBody, StoreError};
use crate::types::{CommitmentBytes, Gindex, OneTimePubkey};
use crate::BlockHeight;
use shekyl_fcmp::fixed_width::{cover_tail_with_first, fill_prefix, select_word};
use shekyl_fcmp::tree::{chunk_width, key_image_generator, SELENE_CHUNK_WIDTH};
use shekyl_fcmp::wide_path::{LeafCount, LeafSlot, WideLeafChunk, PADDING_LEAF};

/// The tree position the wallet holds for `gindex`.
///
/// Every owned entry is compared. The first match in position order wins:
/// the map is ordered by position, and a later duplicate must not move the
/// spend. The lookup this replaced stopped at the first match.
pub(crate) fn owned_position(owned: &BTreeMap<u64, Gindex>, gindex: Gindex) -> Option<u64> {
    let mut found = Choice::from(0);
    let mut position = 0u64;
    let want = gindex.to_raw();
    for (at, held) in owned {
        let hit = held.to_raw().ct_eq(&want) & !found;
        position = u64::conditional_select(&position, at, hit);
        found |= hit;
    }
    bool::from(found).then_some(position)
}

/// Whether `child` is among the branch's children. Every child is compared.
pub(crate) fn branch_holds(branch: &[[u8; 32]], child: &[u8; 32]) -> Choice {
    let mut found = Choice::from(0);
    for slot in branch {
        found |= slot.ct_eq(child);
    }
    found
}

/// The layer's children from the held capture when `closed`, otherwise from
/// the frontier's open branch.
///
/// `captured` is the held capture's children at the layer's full width,
/// zeros when the row is absent; the frontier is widened to that width. An
/// absent row or an empty branch contributes zeros, and the caller refuses
/// those states on the selected source. The returned vector is the full
/// width, and the `usize` beside it is the live count. A slot past that
/// count holds slot 0.
pub(crate) fn select_layer_source(
    closed: Choice,
    captured: &[[u8; 32]],
    frontier: &[[u8; 32]],
    layer: u8,
) -> (Vec<[u8; 32]>, usize) {
    let width = chunk_width(layer);
    let mut from_capture = vec![[0u8; 32]; width];
    let mut from_frontier = vec![[0u8; 32]; width];
    fill_prefix(&mut from_capture, captured);
    fill_prefix(&mut from_frontier, frontier);
    let mut selected = Vec::with_capacity(width);
    for j in 0..width {
        selected.push(select_word(&from_frontier[j], &from_capture[j], closed));
    }
    let live = u64::conditional_select(&(frontier.len() as u64), &(captured.len() as u64), closed)
        .min(width as u64);
    cover_tail_with_first(&mut selected, live);
    (
        selected,
        usize::try_from(live).expect("a chunk's width fits usize"),
    )
}

/// One full width of leaf identities `(O, C, CM.x)`, selected before any
/// key-image generator is derived.
///
/// The select and the generators are two walks ([`select_leaf_identities`],
/// [`wide_leaf_from_identities`]) so a caller that times them calls the same
/// functions the spend does, in the same order. [`leaf_chunk_at`] is that
/// order.
pub(crate) struct SelectedLeaf {
    /// Every slot, real and padding. A padding slot holds the open tail's
    /// [`PADDING_SLOT`] until the closed source replaces it.
    pub(crate) slots: [IdentitySlot; SELENE_CHUNK_WIDTH],
    /// `(O, C)` at the spent output's offset in the chunk.
    pub(crate) at_offset: [[u8; 32]; 2],
    /// Live leaves: the open chunk's count, or the full width once closed.
    pub(crate) count: u64,
}

/// The identities over `span` at a height with `drained_count` leaves, and
/// `(O, C)` at `offset`: the held capture body when the span has closed, the
/// reference's open leaf chunk while it is still open.
///
/// Fixed work whatever the fill (Rick, 2026-11-30 and 2026-12-04, `CA-7`):
/// whether the span has closed and where the spent output sits follow the
/// spent output's position. Both sources are one full width, each slot's
/// three fields are selected in constant time, the count is selected the
/// same way, and the identity at `offset` is taken by comparing every slot.
/// Nothing here reads the store or derives a key-image generator.
pub(crate) fn select_leaf_identities(
    span: ChunkSpan,
    drained_count: u64,
    offset: u64,
    held: &HeldBody,
    open: &OpenChunk,
) -> SelectedLeaf {
    let width = SELENE_CHUNK_WIDTH;
    let closed = span.end_leaf().ct_lt(&drained_count);
    let count = u64::conditional_select(&open.count, &(width as u64), closed);

    let mut slots = [PADDING_SLOT; SELENE_CHUNK_WIDTH];
    let mut at_offset = [[0u8; 32]; 2];
    for (j, (open_slot, slot)) in open.slots.iter().zip(slots.iter_mut()).enumerate() {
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
        let [output_key, commitment, cm_x] = chosen;
        let here = (j as u64).ct_eq(&offset);
        at_offset[0] = select_word(&at_offset[0], &output_key, here);
        at_offset[1] = select_word(&at_offset[1], &commitment, here);
        *slot = [output_key, commitment, cm_x];
    }
    SelectedLeaf {
        slots,
        at_offset,
        count,
    }
}

/// Refuse a closed leaf chunk whose held body is absent.
///
/// The one leaf-layer refusal, after [`select_leaf_identities`] has done its
/// fixed work. A spend that proceeds always falls through.
pub(crate) fn refuse_missing_leaf(
    span: ChunkSpan,
    drained_count: u64,
    held: &HeldBody,
) -> Result<(), ClientError> {
    let closed = span.end_leaf().ct_lt(&drained_count);
    // The one refusal, on the selected source only: a closed chunk with no
    // held body.
    if bool::from(closed & !held.held) {
        return Err(ClientError::CaptureMissing {
            end_leaf: span.end_leaf(),
            layer: 0,
        });
    }
    Ok(())
}

/// The wide leaf chunk of `selected`: a key-image generator for every slot,
/// then the chunk's constructor, which writes [`PADDING_LEAF`] past the count.
///
/// # Errors
///
/// [`ClientError::Store`] ([`StoreError::CorruptMeta`]) when the selected
/// count is zero. A spent output's chunk holds a leaf.
pub(crate) fn wide_leaf_from_identities(
    selected: &SelectedLeaf,
) -> Result<(WideLeafChunk, OneTimePubkey, CommitmentBytes), ClientError> {
    let mut slots = [PADDING_LEAF; SELENE_CHUNK_WIDTH];
    for (slot, &[output_key, commitment, cm_x]) in slots.iter_mut().zip(&selected.slots) {
        *slot = LeafSlot {
            output_key,
            key_image_gen: key_image_generator(&output_key),
            commitment,
            cm_x,
        };
    }
    // The chunk's one constructor writes the padding leaf over every slot
    // past the count, by a constant-time select over all of them. A count of
    // zero is a chunk with no leaf, which a spent output's chunk is not.
    let count =
        LeafCount::new(usize::try_from(selected.count).expect("a chunk's width fits usize"))
            .ok_or(StoreError::CorruptMeta(
                "the spent output's leaf chunk has no leaf",
            ))?;
    let [output_key, commitment] = selected.at_offset;
    Ok((
        WideLeafChunk::new(slots, count),
        OneTimePubkey::from_bytes(output_key),
        CommitmentBytes::from_bytes(commitment),
    ))
}

/// The leaf chunk over `span` at a height with `drained_count` leaves, and
/// the identity `(O, C)` at `offset` in it.
///
/// [`select_leaf_identities`], then [`refuse_missing_leaf`], then
/// [`wide_leaf_from_identities`]. The three are the leaf layer's whole work.
pub(crate) fn leaf_chunk_at(
    span: ChunkSpan,
    drained_count: u64,
    offset: u64,
    held: &HeldBody,
    open: &OpenChunk,
) -> Result<(WideLeafChunk, OneTimePubkey, CommitmentBytes), ClientError> {
    let selected = select_leaf_identities(span, drained_count, offset, held, open);
    refuse_missing_leaf(span, drained_count, held)?;
    wide_leaf_from_identities(&selected)
}

/// One layer above the leaves: the held body when `closed`, otherwise the
/// frontier's open branch, then the two refusals on the selected source.
///
/// The refusals are this function's, so the spend and the sub-step diagnostic
/// decide them the same way. Each is combined as a [`Choice`] (`closed`,
/// whether a body is held, whether the frontier is empty) and converted
/// once, so neither is a branch on `closed` by itself. A spend that
/// proceeds always falls through both: an open chunk's frontier holds its
/// branch, and a closed chunk's body is held.
///
/// # Errors
///
/// [`ClientError::CaptureMissing`] for a closed chunk with no held body;
/// [`ClientError::Frontier`] for an open chunk the frontier holds nothing
/// for, a state the advance cannot produce.
pub(crate) fn take_layer(
    closed: Choice,
    body: &[u8],
    captured: Choice,
    frontier: &[[u8; 32]],
    layer: u8,
    end_leaf: u64,
    height: BlockHeight,
) -> Result<(Vec<[u8; 32]>, usize), ClientError> {
    let children: Vec<[u8; 32]> = body
        .chunks_exact(NODE_CHILD_BYTES)
        .map(|node| curve_element_at(node, 0))
        .collect();
    let (selected, count) = select_layer_source(closed, &children, frontier, layer);
    // The frontier is the tree's public open state at the reference, the
    // same for every spend there.
    let frontier_empty = Choice::from(u8::from(frontier.is_empty()));
    if bool::from(closed & !captured) {
        return Err(ClientError::CaptureMissing { end_leaf, layer });
    }
    if bool::from(!closed & frontier_empty) {
        return Err(ClientError::Frontier {
            height,
            source: crate::frontier::FrontierError::EmptyWithLeaves,
        });
    }
    Ok((selected, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_position_returns_the_first_match_and_refuses_an_absent_one() {
        let owned: BTreeMap<u64, Gindex> = [(5u64, 10u64), (9, 10), (40, 30)]
            .into_iter()
            .map(|(position, gindex)| (position, Gindex::from_raw(gindex)))
            .collect();
        assert_eq!(owned_position(&owned, Gindex::from_raw(10)), Some(5));
        assert_eq!(owned_position(&owned, Gindex::from_raw(30)), Some(40));
        assert_eq!(owned_position(&owned, Gindex::from_raw(99)), None);
        assert_eq!(owned_position(&BTreeMap::new(), Gindex::from_raw(10)), None);
    }

    #[test]
    fn an_open_layer_is_selected_at_full_width_padded_with_slot_zero() {
        let layer = 1u8;
        let width = chunk_width(layer);
        let frontier = [[1u8; 32], [2u8; 32]];
        let captured = vec![[7u8; 32]; width];

        let (open, count) = select_layer_source(Choice::from(0), &captured, &frontier, layer);
        assert_eq!(count, 2);
        assert_eq!(open.len(), width);
        assert_eq!(&open[..2], &frontier);
        assert!(open[2..].iter().all(|slot| *slot == frontier[0]));

        let (closed, count) = select_layer_source(Choice::from(1), &captured, &frontier, layer);
        assert_eq!(count, width);
        assert_eq!(closed, captured);
    }

    /// An absent held capture reaches the selection as one full width of
    /// zeros, so the open edge walks the same width a closed chunk does.
    #[test]
    fn an_absent_row_is_a_full_width_of_zeros_and_the_frontier_is_selected() {
        let layer = 2u8;
        let width = chunk_width(layer);
        let frontier = [[3u8; 32]];
        let absent = vec![[0u8; 32]; width];

        let (open, count) = select_layer_source(Choice::from(0), &absent, &frontier, layer);
        assert_eq!(count, 1);
        assert_eq!(open, vec![frontier[0]; width]);
    }
}
