// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A bundle section's byte bound, as the framing crate takes it
//! (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.3, §18.5; `SO-D12u`).
//!
//! `shekyl-archival-retention` computes it (`section_byte_bound`,
//! `bundle_byte_bound`) at the sizes a node holds, and `shekyl-levin` turns
//! it into the caps of the commands that carry a section. The framing crate
//! does not take the retention stack, so the value lives here, below both,
//! and carries the bound both rely on: references and bodies together at
//! most [`SECTION_BYTES_MAX`], and at most [`MAX_SECTION_REFERENCES`]
//! elements. The retention crate's `ArchivalParams::validate` refuses a
//! set whose bound at the bondable maximum passes it, and the framing crate
//! const-asserts that every cap at twice it, beside its own fixed parts,
//! fits `u64`.

use super::MAX_SECTION_REFERENCES;

/// The most bytes a section's references and bodies come to together: a
/// third of `u64`. A cap adds a section's references and its bodies at
/// most once each; each is at most this, so the two take at most two
/// thirds, and the framing crate's fixed parts (the block and its
/// transactions under block weight, the bodies budget, the framing of at
/// most [`MAX_SECTION_REFERENCES`] elements) fit in the third left.
pub const SECTION_BYTES_MAX: u64 = u64::MAX / 3;

/// A byte bound on a section's bundles, or on one bundle: the most
/// reference bytes, the most body bytes, and the most elements (references,
/// and bodies) it carries. References and bodies together are at most
/// [`SECTION_BYTES_MAX`], and the elements at most
/// [`MAX_SECTION_REFERENCES`]; [`Self::new`] is the one way to build one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SectionBytes {
    references: u64,
    bodies: u64,
    elements: u64,
}

impl SectionBytes {
    /// A section with nothing in it: the bound where no epoch it can name
    /// holds a drawable pair (no recorded tip, or no bond yet).
    pub const EMPTY: Self = Self {
        references: 0,
        bodies: 0,
        elements: 0,
    };

    /// The bound of `references` reference bytes and `bodies` body bytes
    /// over `elements` references; `None` past [`SECTION_BYTES_MAX`] or
    /// [`MAX_SECTION_REFERENCES`].
    #[must_use]
    pub const fn new(references: u64, bodies: u64, elements: u64) -> Option<Self> {
        let Some(both) = references.checked_add(bodies) else {
            return None;
        };
        if both > SECTION_BYTES_MAX || elements > MAX_SECTION_REFERENCES as u64 {
            return None;
        }
        Some(Self {
            references,
            bodies,
            elements,
        })
    }

    /// Every reference's encoded bytes together.
    #[must_use]
    pub const fn references(&self) -> u64 {
        self.references
    }

    /// Every body's bytes together.
    #[must_use]
    pub const fn bodies(&self) -> u64 {
        self.bodies
    }

    /// The most references the section carries, and the most bodies: a
    /// caller adds its own framing per element.
    #[must_use]
    pub const fn elements(&self) -> u64 {
        self.elements
    }

    /// References and bodies together, at most [`SECTION_BYTES_MAX`].
    #[must_use]
    pub const fn references_and_bodies(&self) -> u64 {
        // `new` held the sum to `SECTION_BYTES_MAX`.
        self.references + self.bodies
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bound at the maximum builds, and one byte or one element past it
    /// does not.
    ///
    /// Red edit: drop the sum check from `new`; the byte past it builds.
    #[test]
    fn a_bound_is_held_to_its_maximum() {
        let max = MAX_SECTION_REFERENCES as u64;
        let at = SectionBytes::new(SECTION_BYTES_MAX - 7, 7, max).expect("at the maximum");
        assert_eq!(at.references_and_bodies(), SECTION_BYTES_MAX);
        assert_eq!(SectionBytes::new(SECTION_BYTES_MAX - 7, 8, max), None);
        assert_eq!(SectionBytes::new(u64::MAX, 1, 0), None);
        assert_eq!(SectionBytes::new(0, 0, max + 1), None);
        assert_eq!(SectionBytes::new(0, 0, 0), Some(SectionBytes::EMPTY));
    }
}
