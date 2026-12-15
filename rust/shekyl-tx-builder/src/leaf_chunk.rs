// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Membership of one output in its leaf chunk, walked at the circuit's
//! width (`CA-7`).
//!
//! The chunk reaches the signer already widened ([`WideLeafChunk`]): every
//! slot past the real leaves is the padding leaf, and the count says which
//! slots are real. Every walk here reads all of them, so a one-leaf chunk
//! costs the same comparisons as a full one and the time does not follow
//! where the match sits.

use shekyl_fcmp::wide_path::WideLeafChunk;
use subtle::{Choice, ConstantTimeEq};

/// Whether any real slot carries `output_key`.
#[must_use]
pub fn chunk_holds_output(chunk: &WideLeafChunk, output_key: &[u8; 32]) -> bool {
    bool::from(chunk.holds(|slot| slot.output_key.ct_eq(output_key)))
}

/// Whether any real slot matches `(output_key, commitment)`, and whether
/// any of those also matches `cm_x`.
///
/// Duplicate `(O, C)` pairs are an OR. One openable slot is enough, and a
/// slot that matches the output but not the opening does not hide a later
/// slot that does. Consensus allows those duplicates; only `CM.x` names
/// the spent leaf.
#[must_use]
pub fn chunk_opening(
    chunk: &WideLeafChunk,
    output_key: &[u8; 32],
    commitment: &[u8; 32],
    cm_x: &[u8; 32],
) -> (bool, bool) {
    let mut saw_output = Choice::from(0);
    let mut saw_openable = Choice::from(0);
    chunk.for_each(|slot, real| {
        let same = real & slot.output_key.ct_eq(output_key) & slot.commitment.ct_eq(commitment);
        saw_output |= same;
        saw_openable |= same & slot.cm_x.ct_eq(cm_x);
    });
    (bool::from(saw_output), bool::from(saw_openable))
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_fcmp::tree::SELENE_CHUNK_WIDTH;
    use shekyl_fcmp::wide_path::{LeafSlot, PADDING_LEAF_POINT};

    fn entry(output_key: u8, commitment: u8, cm_x: u8) -> LeafSlot {
        LeafSlot {
            output_key: [output_key; 32],
            key_image_gen: [0u8; 32],
            commitment: [commitment; 32],
            cm_x: [cm_x; 32],
        }
    }

    fn wide(leaves: &[LeafSlot]) -> WideLeafChunk {
        WideLeafChunk::from_prefix(leaves).expect("the chunk fits its width")
    }

    #[test]
    fn a_match_at_either_end_of_a_full_chunk_is_found() {
        let mut chunk = vec![entry(1, 1, 1); SELENE_CHUNK_WIDTH];
        chunk[0] = entry(2, 3, 4);
        assert!(chunk_holds_output(&wide(&chunk), &[2u8; 32]));
        let (saw, openable) = chunk_opening(&wide(&chunk), &[2u8; 32], &[3u8; 32], &[4u8; 32]);
        assert!(saw && openable);

        chunk[0] = entry(1, 1, 1);
        chunk[SELENE_CHUNK_WIDTH - 1] = entry(2, 3, 4);
        assert!(chunk_holds_output(&wide(&chunk), &[2u8; 32]));
        let (saw, openable) = chunk_opening(&wide(&chunk), &[2u8; 32], &[3u8; 32], &[4u8; 32]);
        assert!(saw && openable);
    }

    #[test]
    fn a_one_leaf_chunk_matches_only_its_leaf() {
        let chunk = wide(&[entry(2, 3, 4)]);
        assert!(chunk_holds_output(&chunk, &[2u8; 32]));
        assert!(!chunk_holds_output(&chunk, &[9u8; 32]));
        let (saw, openable) = chunk_opening(&chunk, &[2u8; 32], &[3u8; 32], &[4u8; 32]);
        assert!(saw && openable);
        let (saw, openable) = chunk_opening(&chunk, &[2u8; 32], &[3u8; 32], &[5u8; 32]);
        assert!(saw && !openable);
    }

    /// The first `(O, C)` is not the opening. A later duplicate is. Both
    /// are reported; the scan does not stop at the first output match.
    #[test]
    fn a_later_duplicate_opening_is_not_hidden_by_an_earlier_output() {
        let chunk = wide(&[entry(2, 3, 1), entry(2, 3, 4)]);
        let (saw, openable) = chunk_opening(&chunk, &[2u8; 32], &[3u8; 32], &[4u8; 32]);
        assert!(saw && openable);
    }

    /// A padding slot is never a match, even for the padding leaf's own key:
    /// the count, not the slot's bytes, says which slots are real.
    #[test]
    fn a_padding_slot_holds_nothing() {
        let chunk = wide(&[entry(2, 3, 4)]);
        assert!(!chunk_holds_output(&chunk, &PADDING_LEAF_POINT));
        assert_eq!(
            chunk_opening(&chunk, &PADDING_LEAF_POINT, &PADDING_LEAF_POINT, &[0u8; 32]),
            (false, false)
        );
    }
}
