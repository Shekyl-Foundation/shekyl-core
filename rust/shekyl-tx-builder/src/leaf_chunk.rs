// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Membership of one output in its leaf chunk, walked at the chunk width
//! (`CA-7`).
//!
//! The chunk the wallet hands the signer is the tree's stored width, which
//! is short at the newest edge. The walk is one Selene chunk anyway, so a
//! one-leaf chunk costs the same comparisons as a full one. An over-wide
//! chunk, which a well-formed tree does not produce, is walked at its own
//! length so a match past the width is not dropped.

use subtle::{Choice, ConstantTimeEq};

use crate::types::LeafEntry;
use shekyl_fcmp::fixed_width::for_each_slot;
use shekyl_fcmp::tree::SELENE_CHUNK_WIDTH;

/// Visit one Selene chunk width of `chunk`'s slots, each with whether it
/// is live. A slot past the chunk reads slot 0 and is not live. An empty
/// chunk visits nothing.
fn walk<T>(chunk: &[T], mut visit: impl FnMut(&T, Choice)) {
    if chunk.is_empty() {
        return;
    }
    let width = SELENE_CHUNK_WIDTH.max(chunk.len());
    for_each_slot(width, chunk.len(), |idx, live| visit(&chunk[idx], live));
}

/// Whether any live slot is one `matches` accepts. Every slot of the width
/// is compared and the results folded, so the time does not follow where
/// the match sits. For a chunk of any entry type: the signer's
/// [`LeafEntry`] and the curve tree's own leaves walk the same width.
#[must_use]
pub fn chunk_holds<T>(chunk: &[T], mut matches: impl FnMut(&T) -> Choice) -> bool {
    let mut found = Choice::from(0);
    walk(chunk, |entry, live| found |= live & matches(entry));
    bool::from(found)
}

/// Whether any live slot carries `output_key`.
#[must_use]
pub fn chunk_holds_output(chunk: &[LeafEntry], output_key: &[u8; 32]) -> bool {
    chunk_holds(chunk, |entry| entry.output_key.ct_eq(output_key))
}

/// Whether any live slot matches `(output_key, commitment)`, and whether
/// any of those also matches `cm_x`.
///
/// Duplicate `(O, C)` pairs are an OR. One openable slot is enough, and a
/// slot that matches the output but not the opening does not hide a later
/// slot that does. Consensus allows those duplicates; only `CM.x` names
/// the spent leaf.
#[must_use]
pub fn chunk_opening(
    chunk: &[LeafEntry],
    output_key: &[u8; 32],
    commitment: &[u8; 32],
    cm_x: &[u8; 32],
) -> (bool, bool) {
    let mut saw_output = Choice::from(0);
    let mut saw_openable = Choice::from(0);
    walk(chunk, |entry, live| {
        let same = live & entry.output_key.ct_eq(output_key) & entry.commitment.ct_eq(commitment);
        saw_output |= same;
        saw_openable |= same & entry.cm_x.ct_eq(cm_x);
    });
    (bool::from(saw_output), bool::from(saw_openable))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(output_key: u8, commitment: u8, cm_x: u8) -> LeafEntry {
        LeafEntry {
            output_key: [output_key; 32],
            key_image_gen: [0u8; 32],
            commitment: [commitment; 32],
            cm_x: [cm_x; 32],
        }
    }

    #[test]
    fn a_match_at_either_end_of_a_full_chunk_is_found() {
        let mut chunk = vec![entry(1, 1, 1); SELENE_CHUNK_WIDTH];
        chunk[0] = entry(2, 3, 4);
        assert!(chunk_holds_output(&chunk, &[2u8; 32]));
        let (saw, openable) = chunk_opening(&chunk, &[2u8; 32], &[3u8; 32], &[4u8; 32]);
        assert!(saw && openable);

        chunk[0] = entry(1, 1, 1);
        chunk[SELENE_CHUNK_WIDTH - 1] = entry(2, 3, 4);
        assert!(chunk_holds_output(&chunk, &[2u8; 32]));
        let (saw, openable) = chunk_opening(&chunk, &[2u8; 32], &[3u8; 32], &[4u8; 32]);
        assert!(saw && openable);
    }

    #[test]
    fn a_one_leaf_chunk_matches_only_its_leaf() {
        let chunk = vec![entry(2, 3, 4)];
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
        let chunk = vec![entry(2, 3, 1), entry(2, 3, 4)];
        let (saw, openable) = chunk_opening(&chunk, &[2u8; 32], &[3u8; 32], &[4u8; 32]);
        assert!(saw && openable);
    }

    /// The walk takes any entry type (the multisig derivation passes the
    /// curve tree's own leaves): a match in a full chunk's last slot is
    /// found, and a short chunk's padding slots are not live.
    #[test]
    fn chunk_holds_walks_any_entry_type() {
        let mut chunk = vec![[1u8; 32]; SELENE_CHUNK_WIDTH];
        chunk[SELENE_CHUNK_WIDTH - 1] = [7u8; 32];
        assert!(chunk_holds(&chunk, |slot| slot.ct_eq(&[7u8; 32])));
        assert!(!chunk_holds(&chunk, |slot| slot.ct_eq(&[9u8; 32])));

        let short = vec![[1u8; 32]];
        assert!(chunk_holds(&short, |slot| slot.ct_eq(&[1u8; 32])));
        assert!(!chunk_holds(&short, |slot| slot.ct_eq(&[7u8; 32])));
        assert!(!chunk_holds(&Vec::<[u8; 32]>::new(), |_| Choice::from(1)));
    }

    #[test]
    fn an_empty_chunk_holds_nothing() {
        assert!(!chunk_holds_output(&[], &[2u8; 32]));
        assert_eq!(
            chunk_opening(&[], &[2u8; 32], &[3u8; 32], &[4u8; 32]),
            (false, false)
        );
    }
}
