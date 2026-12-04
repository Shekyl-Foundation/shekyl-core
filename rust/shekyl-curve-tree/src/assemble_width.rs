// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Fixed-width selection for one spend's path (`CA-7`).
//!
//! Which source is live, and how full an open chunk is, follow the spent
//! output's position. Both sources are presented at the layer's width, one
//! is selected, and every slot past the live count holds slot 0 so the
//! conversion that follows walks the whole width.

use std::collections::BTreeMap;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use crate::types::Gindex;
use shekyl_fcmp::fixed_width::{cover_tail_with_first, fill_prefix, select_word};
use shekyl_fcmp::tree::chunk_width;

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
