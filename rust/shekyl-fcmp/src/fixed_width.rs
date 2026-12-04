// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Fixed-width walks for a chunk whose live prefix is shorter than the
//! circuit width (`CA-7`).
//!
//! The live count follows the spent output's position when the chunk is the
//! tree's newest edge. Every function here walks the caller's bound, and a
//! slot past the live prefix keeps what the destination already held.

use subtle::{Choice, ConditionallySelectable, ConstantTimeLess};

/// Index `index` when `live`, otherwise 0. Both fit in `usize`: a chunk
/// slot is far below `u32::MAX`.
#[must_use]
pub fn live_index(live: Choice, index: usize) -> usize {
    usize::try_from(u64::conditional_select(&0, &(index as u64), live))
        .expect("a chunk slot fits usize")
}

/// `take` when `take_it` is set, otherwise `keep`.
#[must_use]
pub fn select_word<const N: usize>(keep: &[u8; N], take: &[u8; N], take_it: Choice) -> [u8; N] {
    let mut out = [0u8; N];
    for (byte, (kept, taken)) in out.iter_mut().zip(keep.iter().zip(take.iter())) {
        *byte = u8::conditional_select(kept, taken, take_it);
    }
    out
}

/// Write `src`'s live prefix into `dst`. `dst` is walked whole. An empty
/// `src` leaves `dst` as it stands. A `src` longer than `dst` contributes
/// only its first `dst.len()` words.
pub fn fill_prefix(dst: &mut [[u8; 32]], src: &[[u8; 32]]) {
    if src.is_empty() {
        return;
    }
    let live_count = src.len() as u64;
    for (j, slot) in dst.iter_mut().enumerate() {
        let live = (j as u64).ct_lt(&live_count);
        let idx = live_index(live, j);
        *slot = select_word(slot, &src[idx], live);
    }
}

/// Slots at and after `live` become slot 0. `slots` is walked whole.
pub fn cover_tail_with_first(slots: &mut [[u8; 32]], live: u64) {
    if slots.is_empty() {
        return;
    }
    let first = slots[0];
    for (j, slot) in slots.iter_mut().enumerate() {
        let real = (j as u64).ct_lt(&live);
        *slot = select_word(&first, slot, real);
    }
}

/// Walk `bound` indexes. `slot` receives the index to read and whether it
/// is inside the live prefix `real`.
///
/// `real` must be non-zero: a past-the-end index reads index 0, which has
/// to exist. A live prefix longer than `bound` is visited only up to
/// `bound`.
pub fn for_each_slot(bound: usize, real: usize, mut slot: impl FnMut(usize, Choice)) {
    debug_assert!(real > 0, "a fixed-width walk reads index 0");
    let live_count = u64::try_from(real).unwrap_or(u64::MAX);
    for j in 0..bound {
        let live = (j as u64).ct_lt(&live_count);
        let idx = live_index(live, j);
        slot(idx, live);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_prefix_fills_the_bound_and_leaves_the_tail() {
        let src = [[1u8; 32], [2u8; 32]];
        let mut dst = [[9u8; 32]; 4];
        fill_prefix(&mut dst, &src);
        assert_eq!(&dst[..2], &src);
        assert!(dst[2..].iter().all(|slot| *slot == [9u8; 32]));

        let mut untouched = [[9u8; 32]; 4];
        fill_prefix(&mut untouched, &[]);
        assert!(untouched.iter().all(|slot| *slot == [9u8; 32]));
    }

    #[test]
    fn the_tail_takes_slot_zero() {
        let mut slots = [[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]];
        cover_tail_with_first(&mut slots, 2);
        assert_eq!(slots[0], [1u8; 32]);
        assert_eq!(slots[1], [2u8; 32]);
        assert_eq!(slots[2], [1u8; 32]);
        assert_eq!(slots[3], [1u8; 32]);
    }

    #[test]
    fn every_index_of_the_bound_is_visited_and_past_the_prefix_is_not_live() {
        let mut seen = Vec::new();
        for_each_slot(4, 2, |idx, live| seen.push((idx, bool::from(live))));
        assert_eq!(seen, vec![(0, true), (1, true), (0, false), (0, false)]);
    }
}
