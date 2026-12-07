// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The drained leaves' identities near the tip, held in memory by position
//! (`CA-7`).
//!
//! An open leaf chunk has no capture row: its leaves are still arriving, so
//! the spend takes its identities from the leaves themselves. Reading them
//! from the leaf table by key made the read's time follow the keys, so Rick
//! ruled on 2026-12-04 that the spend reads no leaf row. The open leaf chunk
//! at a reference block is the rightmost chunk under that block's drained
//! count, so it is the same for every spend at that reference. The spend
//! copies it from this tail by the reference's drained count, never by the
//! spent output's position.
//!
//! The tail covers every reference the frontier ring can serve. The ring
//! keeps no row below the tip minus [`SEGMENT_FREEZE_REORG_MARGIN_BLOCKS`]
//! (the store deletes those as each row is written, a rollback only removes
//! rows above the fork, and a truncation removes them all), and the drained
//! count only grows with the height. So the tail starts at the open chunk
//! under the drained count at that height, and runs to the tip. It does not
//! grow with the wallet, only with the outputs the ring's span of blocks
//! drains.

use crate::client::ChunkSpan;
use crate::segment::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS;
use crate::types::{BlockHeight, LeafEntry};
use shekyl_fcmp::tree::SELENE_CHUNK_WIDTH;

/// One leaf's identity as a slot holds it: `O`, `C`, `CM.x`.
pub(crate) type IdentitySlot = [[u8; 32]; 3];

/// The slot past an open chunk's last leaf. The spend derives a key-image
/// generator for every slot, real or not, so the work does not follow the
/// chunk's fill; this slot's leaf is dropped after. Fixed bytes, never a
/// re-read row: the time a slot takes does not depend on which leaf it
/// would have read.
pub(crate) const PADDING_SLOT: IdentitySlot = [[0u8; 32]; 3];

/// The open leaf chunk at one reference: one full width of slots, the real
/// leaves first and [`PADDING_SLOT`] after, and how many are real.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpenChunk {
    /// One full leaf-chunk width of slots.
    pub(crate) slots: [IdentitySlot; SELENE_CHUNK_WIDTH],
    /// The real leaves, a prefix of `slots`.
    pub(crate) count: u64,
}

/// The identities of the drained leaves at positions `start..start + len`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OpenLeafTail {
    /// The first position held: the start of a leaf chunk.
    start: u64,
    /// `slots[i]` is the identity at position `start + i`.
    slots: Vec<IdentitySlot>,
}

impl OpenLeafTail {
    /// The tail of `drained`, whose entry `i` is the leaf at position `i`,
    /// from the leaf chunk that holds position `floor`.
    pub(crate) fn from_drained(drained: &[LeafEntry], floor: u64) -> Self {
        let start = ChunkSpan::covering(floor, 0).start();
        let skip = usize::try_from(start).expect("a position fits usize");
        Self {
            start,
            slots: drained.iter().skip(skip).map(identity_slot).collect(),
        }
    }

    /// The position after the last held leaf: the drained count.
    pub(crate) fn end(&self) -> u64 {
        self.start + u64::try_from(self.slots.len()).expect("the tail's length fits u64")
    }

    /// Append a block's newly drained leaves, in position order: the first
    /// is at [`Self::end`].
    pub(crate) fn push_drained(&mut self, drained: &[LeafEntry]) {
        self.slots.extend(drained.iter().map(identity_slot));
    }

    /// Drop what no reference the ring can serve needs: every position
    /// below the leaf chunk that holds `floor_drained`, the drained count at
    /// the ring's floor ([`ring_floor`]). `None` while the chain is shorter
    /// than the horizon keeps everything.
    pub(crate) fn trim_to(&mut self, floor_drained: Option<u64>) {
        let Some(floor_drained) = floor_drained else {
            return;
        };
        let keep_from = ChunkSpan::covering(floor_drained, 0).start();
        if keep_from <= self.start {
            return;
        }
        let drop = usize::try_from(keep_from - self.start)
            .expect("a position fits usize")
            .min(self.slots.len());
        self.slots.drain(..drop);
        self.start += u64::try_from(drop).expect("a count fits u64");
    }

    /// The open leaf chunk at a reference whose drained count is
    /// `drained_count`: the leaves from the chunk's start up to the count,
    /// then [`PADDING_SLOT`]. Which slots are copied follows the reference
    /// only.
    ///
    /// `None` when the tail does not hold that chunk, which a reference the
    /// ring serves never asks for.
    pub(crate) fn open_chunk(&self, drained_count: u64) -> Option<OpenChunk> {
        let start = ChunkSpan::covering(drained_count, 0).start();
        if start < self.start || drained_count > self.end() {
            return None;
        }
        let from = usize::try_from(start - self.start).expect("a position fits usize");
        let count = drained_count - start;
        let real = usize::try_from(count).expect("a count fits usize");
        let mut slots = [PADDING_SLOT; SELENE_CHUNK_WIDTH];
        slots[..real].copy_from_slice(&self.slots[from..from + real]);
        Some(OpenChunk { slots, count })
    }

    /// The first position held, for the tests.
    #[cfg(test)]
    pub(crate) fn start(&self) -> u64 {
        self.start
    }

    /// The held identities, for the tests.
    #[cfg(test)]
    pub(crate) fn slots(&self) -> &[IdentitySlot] {
        &self.slots
    }
}

/// The lowest height the frontier ring can hold a row for once the block at
/// `tip` is written: `tip` minus the horizon, the deepest legal reorg's
/// fork height. `None` while the chain is shorter than the horizon.
pub(crate) fn ring_floor(tip: BlockHeight) -> Option<BlockHeight> {
    tip.to_raw()
        .checked_sub(SEGMENT_FREEZE_REORG_MARGIN_BLOCKS)
        .map(BlockHeight::from_raw)
}

/// A drained leaf's identity.
pub(crate) fn identity_slot(entry: &LeafEntry) -> IdentitySlot {
    [
        *entry.identity.output_key.as_bytes(),
        *entry
            .identity
            .commitment
            .expect("the store holds no drained leaf without a commitment")
            .as_bytes(),
        entry.cm_x(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(position: u64) -> IdentitySlot {
        let byte = u8::try_from(position % 251).expect("fits u8") + 1;
        [[byte; 32]; 3]
    }

    fn tail(start: u64, end: u64) -> OpenLeafTail {
        OpenLeafTail {
            start,
            slots: (start..end).map(slot).collect(),
        }
    }

    /// The open chunk is the leaves from the chunk's start to the count,
    /// then the padding slot; a whole chunk has no open leaves.
    #[test]
    fn the_open_chunk_is_the_leaves_up_to_the_count_then_padding() {
        let width = SELENE_CHUNK_WIDTH as u64;
        let held = tail(width, 3 * width);
        let open = held.open_chunk(2 * width + 5).expect("held");
        assert_eq!(open.count, 5);
        for (j, got) in open.slots.iter().enumerate() {
            let want = if j < 5 {
                slot(2 * width + j as u64)
            } else {
                PADDING_SLOT
            };
            assert_eq!(*got, want, "slot {j}");
        }
        let whole = held.open_chunk(2 * width).expect("held");
        assert_eq!(whole.count, 0);
        assert!(whole.slots.iter().all(|s| *s == PADDING_SLOT));
    }

    /// A chunk below the tail's start, or a count past its end, is not
    /// served.
    #[test]
    fn a_chunk_the_tail_does_not_hold_is_not_served() {
        let width = SELENE_CHUNK_WIDTH as u64;
        let held = tail(width, 2 * width + 3);
        assert!(held.open_chunk(width - 1).is_none(), "below the start");
        assert!(held.open_chunk(2 * width + 4).is_none(), "past the end");
        assert!(held.open_chunk(2 * width + 3).is_some(), "at the end");
    }

    /// Trimming keeps the leaf chunk that holds the floor's count and
    /// everything after; a floor at or below the start keeps all.
    #[test]
    fn trimming_keeps_the_chunk_under_the_floor() {
        let width = SELENE_CHUNK_WIDTH as u64;
        let mut held = tail(0, 3 * width);
        held.trim_to(None);
        assert_eq!(held.start(), 0);
        held.trim_to(Some(2 * width + 7));
        assert_eq!(held.start(), 2 * width);
        assert_eq!(held.slots(), tail(2 * width, 3 * width).slots());
        held.trim_to(Some(width));
        assert_eq!(held.start(), 2 * width, "a lower floor drops nothing");
    }
}
