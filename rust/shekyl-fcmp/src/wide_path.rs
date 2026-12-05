// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A membership path at the circuit's width (`CA-7`).
//!
//! The tree stores a chunk narrow while it is filling, so a path on the
//! newest edge has fewer leaves (and fewer siblings at the right of a
//! layer) than one deeper in. A copy that walks only the real entries takes
//! a time that says which kind of path it is. Every chunk here is held at
//! the circuit's width from the assembler to the prover, so every copy moves
//! the same bytes and a short chunk cannot be built.
//!
//! - A leaf chunk ([`WideLeafChunk`]) is [`SELENE_CHUNK_WIDTH`] slots and the
//!   number of real leaves ([`LeafCount`], never zero). Every slot past the
//!   real leaves holds [`PADDING_LEAF`], written by the one constructor over
//!   every slot in constant time. The count marks the padding: a slot's bytes
//!   never do (`43`).
//! - A branch chunk ([`WideBranch`]) is its layer's width of child scalars,
//!   zero past the real children. Zero is the tree's own padding
//!   (`hash_grow([c]) == hash_grow([c, 0…])`), so a branch chunk needs no
//!   count.
//!
//! No method hands out the real leaves as a shorter slice: a reader walks
//! every slot with whether it is real ([`WideLeafChunk::for_each`]). The
//! count stays out of `Debug` and out of every error.

use subtle::{Choice, ConstantTimeLess};

use crate::fixed_width::{fill_prefix, select_word};
use crate::tree::{HELIOS_CHUNK_WIDTH, SELENE_CHUNK_WIDTH};

/// The padding leaf's point, compressed: the Ed25519 point whose Wei25519 `x`
/// is zero, with even Edwards `x`.
///
/// A slot past a chunk's real leaves holds `(P, P, P)` with a zero `CM.x`
/// ([`PADDING_LEAF`]), so it flattens to the four zero scalars the circuit
/// pads a leaf layer with, and the proof is the one the narrow chunk gives.
/// `P` is outside the prime-order subgroup, so no output can be it (the
/// prover refuses a real leaf with torsion), and a padding slot never matches
/// the spent output.
pub const PADDING_LEAF_POINT: [u8; 32] = [
    0x52, 0x78, 0xd5, 0x45, 0xcf, 0x9c, 0x85, 0x9b, 0xb5, 0xce, 0x01, 0xdc, 0x6c, 0x8b, 0x8d, 0x4e,
    0x3a, 0x02, 0x27, 0x1c, 0xa6, 0xd5, 0x29, 0xc8, 0x35, 0xe0, 0x5a, 0x64, 0x98, 0x1f, 0xcb, 0x0c,
];

/// One leaf as a chunk holds it: `O`, `I = Hp(O)`, `C` (compressed Ed25519)
/// and `CM.x`, the Wei25519 x-coordinate of its PQC leaf commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafSlot {
    /// The output's one-time key `O`.
    pub output_key: [u8; 32],
    /// Its key-image generator `I = Hp(O)`.
    pub key_image_gen: [u8; 32],
    /// Its Pedersen commitment `C`.
    pub commitment: [u8; 32],
    /// Its 4th leaf scalar, `CM.x` (`PL-D3`).
    pub cm_x: [u8; 32],
}

/// The slot past a chunk's real leaves. The only padding a [`WideLeafChunk`]
/// holds.
pub const PADDING_LEAF: LeafSlot = LeafSlot {
    output_key: PADDING_LEAF_POINT,
    key_image_gen: PADDING_LEAF_POINT,
    commitment: PADDING_LEAF_POINT,
    cm_x: [0u8; 32],
};

impl LeafSlot {
    /// `keep`, or `take` where `take_it`, field by field in constant time.
    #[must_use]
    pub fn select(keep: &Self, take: &Self, take_it: Choice) -> Self {
        Self {
            output_key: select_word(&keep.output_key, &take.output_key, take_it),
            key_image_gen: select_word(&keep.key_image_gen, &take.key_image_gen, take_it),
            commitment: select_word(&keep.commitment, &take.commitment, take_it),
            cm_x: select_word(&keep.cm_x, &take.cm_x, take_it),
        }
    }
}

/// How many of a leaf chunk's slots are real: `1..=SELENE_CHUNK_WIDTH`. A
/// path's chunk holds at least the spent output, so zero is not a count.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LeafCount(u8);

impl LeafCount {
    /// `None` for zero or more than [`SELENE_CHUNK_WIDTH`].
    #[must_use]
    pub fn new(count: usize) -> Option<Self> {
        (1..=SELENE_CHUNK_WIDTH)
            .contains(&count)
            .then(|| Self(u8::try_from(count).expect("the chunk width fits u8")))
    }

    /// Whether slot `slot` is a real leaf, in constant time.
    #[must_use]
    pub fn is_real(self, slot: usize) -> Choice {
        (slot as u64).ct_lt(&u64::from(self.0))
    }

    /// The count. For a caller that hands it to code outside this crate's
    /// fixed-width walk, which then owns keeping it out of loop bounds.
    #[must_use]
    pub fn get(self) -> usize {
        usize::from(self.0)
    }
}

/// The count is what a position-revealing timing measures, so it is not
/// printed.
impl core::fmt::Debug for LeafCount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LeafCount(..)")
    }
}

/// A leaf chunk at the circuit's width: [`SELENE_CHUNK_WIDTH`] slots, the
/// real leaves first and [`PADDING_LEAF`] after, and how many are real.
#[derive(Clone, PartialEq, Eq)]
pub struct WideLeafChunk {
    slots: [LeafSlot; SELENE_CHUNK_WIDTH],
    count: LeafCount,
}

/// What a narrow input to [`WideLeafChunk::from_prefix`] or
/// [`WideBranch::from_prefix`] was: empty, or wider than the chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WidthError {
    /// A leaf chunk with no leaf.
    Empty,
    /// More entries than the chunk's width.
    TooWide {
        /// The entries given.
        len: usize,
        /// The chunk's width.
        max: usize,
    },
}

impl WideLeafChunk {
    /// The chunk whose first `count` slots are `slots`' and whose others are
    /// [`PADDING_LEAF`]. Every slot is written by a constant-time select,
    /// whatever `count` is, so the padding is this constructor's and never
    /// the caller's.
    #[must_use]
    pub fn new(slots: [LeafSlot; SELENE_CHUNK_WIDTH], count: LeafCount) -> Self {
        let mut chunk = Self {
            slots: [PADDING_LEAF; SELENE_CHUNK_WIDTH],
            count,
        };
        for (j, (slot, given)) in chunk.slots.iter_mut().zip(slots.iter()).enumerate() {
            *slot = LeafSlot::select(&PADDING_LEAF, given, count.is_real(j));
        }
        chunk
    }

    /// The chunk of `leaves`, a narrow chunk as the tree stores it. For
    /// decoding and tests: the input's length is already visible to whoever
    /// built it, so this walks it; the production path builds with
    /// [`Self::new`].
    ///
    /// # Errors
    ///
    /// [`WidthError`] for no leaf or more than [`SELENE_CHUNK_WIDTH`].
    pub fn from_prefix(leaves: &[LeafSlot]) -> Result<Self, WidthError> {
        if leaves.len() > SELENE_CHUNK_WIDTH {
            return Err(WidthError::TooWide {
                len: leaves.len(),
                max: SELENE_CHUNK_WIDTH,
            });
        }
        let count = LeafCount::new(leaves.len()).ok_or(WidthError::Empty)?;
        let mut slots = [PADDING_LEAF; SELENE_CHUNK_WIDTH];
        slots[..leaves.len()].copy_from_slice(leaves);
        Ok(Self::new(slots, count))
    }

    /// Every slot, real and padding.
    #[must_use]
    pub fn slots(&self) -> &[LeafSlot; SELENE_CHUNK_WIDTH] {
        &self.slots
    }

    /// How many slots are real.
    #[must_use]
    pub fn count(&self) -> LeafCount {
        self.count
    }

    /// Visit every slot in order with whether it is real. The walk is the
    /// full width whatever the count.
    pub fn for_each(&self, mut visit: impl FnMut(&LeafSlot, Choice)) {
        for (j, slot) in self.slots.iter().enumerate() {
            visit(slot, self.count.is_real(j));
        }
    }

    /// Whether some real slot satisfies `matches`, in constant time over
    /// every slot.
    #[must_use]
    pub fn holds(&self, mut matches: impl FnMut(&LeafSlot) -> Choice) -> Choice {
        let mut found = Choice::from(0);
        self.for_each(|slot, real| found |= real & matches(slot));
        found
    }
}

/// The slots are printed; the count is not.
/// Opaque: the slots past the count are the padding leaf, so printing them
/// would print the count, which follows the spent output's position at the
/// tree's newest edge (`CA-7`).
impl core::fmt::Debug for WideLeafChunk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WideLeafChunk(..)")
    }
}

/// A branch chunk at its layer's width `W`: the children's x-coordinates,
/// zero past the real ones.
#[derive(Clone, PartialEq, Eq)]
pub struct WideBranch<const W: usize> {
    children: [[u8; 32]; W],
}

/// Opaque, as [`WideLeafChunk`]'s: the zero children past the real ones
/// would print how many are real.
impl<const W: usize> core::fmt::Debug for WideBranch<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WideBranch(..)")
    }
}

/// A Selene (C1) layer's chunk.
pub type C1Branch = WideBranch<SELENE_CHUNK_WIDTH>;
/// A Helios (C2) layer's chunk.
pub type C2Branch = WideBranch<HELIOS_CHUNK_WIDTH>;

impl<const W: usize> WideBranch<W> {
    /// A chunk already at its width; zero is padding.
    #[must_use]
    pub fn new(children: [[u8; 32]; W]) -> Self {
        Self { children }
    }

    /// The chunk of `children`, a narrow chunk as the tree stores it,
    /// zero-filled to `W` by a walk of the full width.
    ///
    /// # Errors
    ///
    /// [`WidthError::TooWide`] for more than `W` children.
    pub fn from_prefix(children: &[[u8; 32]]) -> Result<Self, WidthError> {
        if children.len() > W {
            return Err(WidthError::TooWide {
                len: children.len(),
                max: W,
            });
        }
        let mut full = [[0u8; 32]; W];
        fill_prefix(&mut full, children);
        Ok(Self { children: full })
    }

    /// Every child slot, zero past the real ones.
    #[must_use]
    pub fn children(&self) -> &[[u8; 32]; W] {
        &self.children
    }
}

/// One input's membership path at the circuit's width: its leaf chunk and
/// both branch sets, bottom to top. How many layers there are is the tree's
/// depth at the reference block, the same for every path of a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WidePath {
    /// The leaf chunk holding the spent output.
    pub leaf: WideLeafChunk,
    /// Selene (C1) branch chunks, bottom to top.
    pub c1: Vec<C1Branch>,
    /// Helios (C2) branch chunks, bottom to top.
    pub c2: Vec<C2Branch>,
}

impl WidePath {
    /// The path of a narrow leaf chunk and narrow branch chunks, as the tree
    /// stores them. For decoding and tests; the production path is built
    /// wide by the assembler.
    ///
    /// # Errors
    ///
    /// [`WidthError`] for an empty leaf chunk or any chunk wider than its
    /// layer.
    pub fn from_narrow(
        leaves: &[LeafSlot],
        c1: &[Vec<[u8; 32]>],
        c2: &[Vec<[u8; 32]>],
    ) -> Result<Self, WidthError> {
        Ok(Self {
            leaf: WideLeafChunk::from_prefix(leaves)?,
            c1: c1
                .iter()
                .map(|chunk| C1Branch::from_prefix(chunk))
                .collect::<Result<_, _>>()?,
            c2: c2
                .iter()
                .map(|chunk| C2Branch::from_prefix(chunk))
                .collect::<Result<_, _>>()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(byte: u8) -> LeafSlot {
        LeafSlot {
            output_key: [byte; 32],
            key_image_gen: [byte.wrapping_add(1); 32],
            commitment: [byte.wrapping_add(2); 32],
            cm_x: [byte.wrapping_add(3); 32],
        }
    }

    /// The constructor writes the padding over every slot past the count,
    /// whatever the caller left there.
    #[test]
    fn every_slot_past_the_count_is_the_padding_leaf() {
        let given: [LeafSlot; SELENE_CHUNK_WIDTH] =
            core::array::from_fn(|j| leaf(u8::try_from(j).expect("fits u8") + 1));
        for count in [1, 5, SELENE_CHUNK_WIDTH - 1, SELENE_CHUNK_WIDTH] {
            let chunk = WideLeafChunk::new(given, LeafCount::new(count).expect("in range"));
            for (j, slot) in chunk.slots().iter().enumerate() {
                let want = if j < count { given[j] } else { PADDING_LEAF };
                assert_eq!(*slot, want, "count {count}, slot {j}");
            }
        }
    }

    /// A narrow chunk widens to the same chunk the constructor builds, and
    /// an empty or over-wide one is refused.
    #[test]
    fn a_narrow_chunk_widens_or_is_refused() {
        let leaves = [leaf(7), leaf(9), leaf(11)];
        let wide = WideLeafChunk::from_prefix(&leaves).expect("fits");
        assert_eq!(wide.count().get(), 3);
        assert_eq!(&wide.slots()[..3], &leaves);
        assert!(wide.slots()[3..].iter().all(|s| *s == PADDING_LEAF));
        assert_eq!(WideLeafChunk::from_prefix(&[]), Err(WidthError::Empty));
        let over = vec![leaf(1); SELENE_CHUNK_WIDTH + 1];
        assert_eq!(
            WideLeafChunk::from_prefix(&over),
            Err(WidthError::TooWide {
                len: SELENE_CHUNK_WIDTH + 1,
                max: SELENE_CHUNK_WIDTH
            })
        );
    }

    /// `holds` sees real slots only: a padding slot never matches.
    #[test]
    fn holds_reads_real_slots_only() {
        let chunk = WideLeafChunk::from_prefix(&[leaf(7), leaf(9)]).expect("fits");
        let is = |want: [u8; 32]| move |s: &LeafSlot| Choice::from(u8::from(s.output_key == want));
        assert!(bool::from(chunk.holds(is([9; 32]))));
        assert!(!bool::from(chunk.holds(is([4; 32]))));
        assert!(!bool::from(chunk.holds(is(PADDING_LEAF_POINT))));
    }

    /// The count is not printed.
    #[test]
    fn debug_does_not_print_the_count() {
        let chunk = WideLeafChunk::from_prefix(&[leaf(7)]).expect("fits");
        assert_eq!(format!("{chunk:?}"), "WideLeafChunk(..)");
        assert_eq!(format!("{:?}", chunk.count()), "LeafCount(..)");
        let branch = C2Branch::from_prefix(&[[1u8; 32]]).expect("fits");
        assert_eq!(format!("{branch:?}"), "WideBranch(..)");
    }

    /// The padding leaf flattens to the four zero scalars the circuit pads a
    /// leaf layer with, so a full-width chunk hashes as its narrow one. Its
    /// point is outside the prime-order subgroup, so it is admitted only on a
    /// padding slot, and the real-leaf reading refuses it: no output can be it.
    #[test]
    fn the_padding_leaf_is_four_zero_scalars() {
        let leaf = crate::tree::leaf_from_chunk_slot(&PADDING_LEAF, Choice::from(1))
            .expect("a padding slot admits the padding point");
        assert_eq!(leaf, [0u8; 128]);
        assert_eq!(
            crate::tree::leaf_from_chunk_slot(&PADDING_LEAF, Choice::from(0)),
            None,
            "a real slot refuses a point outside the prime-order subgroup"
        );
        assert_eq!(
            crate::tree::leaf_from_chunk_entry(
                &PADDING_LEAF.output_key,
                &PADDING_LEAF.key_image_gen,
                &PADDING_LEAF.commitment,
                &PADDING_LEAF.cm_x,
            ),
            None,
            "the real-leaf reading refuses the padding point"
        );
    }

    /// A branch chunk zero-fills to its width and refuses more children.
    #[test]
    fn a_branch_chunk_zero_fills_to_its_width() {
        let narrow = [[5u8; 32], [6u8; 32]];
        let c2 = C2Branch::from_prefix(&narrow).expect("fits");
        assert_eq!(&c2.children()[..2], &narrow);
        assert!(c2.children()[2..].iter().all(|c| *c == [0u8; 32]));
        let over = vec![[1u8; 32]; HELIOS_CHUNK_WIDTH + 1];
        assert!(C2Branch::from_prefix(&over).is_err());
    }
}
