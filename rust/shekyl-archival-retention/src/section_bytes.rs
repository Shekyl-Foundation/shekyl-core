// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A bundle section's byte bound, from the drawable sizes the receiver
//! holds (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md` §18).
//!
//! A section is outside block weight (`SCS-P21`), so its bytes are bounded
//! only by the epoch's sizes: the drawable pairs `D` and the support
//! roster's members `M`. There is no ceiling on either; the bound moves
//! with them.
//!
//! - **Economy draws** are charged to the section budget
//!   ([`crate::section_budget`]): their counts sum to at most `B`, and each
//!   reference is charged at least one, so a section names at most
//!   `R = min(MAX_SECTION_REFERENCES, B)` bundles.
//! - **Support draws are outside the budget.** A block seats at most one per
//!   complete tree, and a tree is seated at most
//!   [`SUPPORT_DRAWS_PER_EPOCH`] times an epoch on its schedule. A carried
//!   seat uses one unit owed by an earlier unfiled seat, counted only when
//!   that seat's window closes `W₂ + 1` blocks later, so a tree's seats
//!   form at most [`SUPPORT_DRAWS_PER_EPOCH`] chains an epoch with at most
//!   one seat per chain in any `W₂ + 1` blocks. A section names blocks of
//!   one `W₂` window across at most two epochs: at most
//!   `2 · SUPPORT_DRAWS_PER_EPOCH · M` support draws, and at most `M` per
//!   bundle.
//!
//! A reference is [`REFERENCE_FIXED_BYTES`] plus one bit per draw of each
//! stream, each bitmap rounded up to a byte. A body is the witness plus one
//! record per set bit.
//!
//! The arithmetic is in `u128` and checked. A bound past `u64::MAX` is
//! [`SectionBytesTooLarge`]: a cap must neither wrap nor clamp.

use shekyl_types::archival::{SettlementEpochBlocks, MAX_SECTION_REFERENCES};

use crate::bundle::{
    count_cap, section_budget_exact, BUNDLE_RECORD_LEN, BUNDLE_REF_FIXED_LEN, BUNDLE_WITNESS_LEN,
};
use crate::params::ArchivalParams;
use crate::support_draw::SUPPORT_DRAWS_PER_EPOCH;

/// The bytes of a reference that do not depend on its counts: the kept
/// part's fixed fields, the prunable hash, and the support count's four
/// little-endian bytes ([`crate::BundleRef::encode`]).
pub const REFERENCE_FIXED_BYTES: u64 = BUNDLE_REF_FIXED_LEN as u64 + SUPPORT_COUNT_BYTES;

/// The support count's width in a reference: `support_count_le[4]`.
const SUPPORT_COUNT_BYTES: u64 = 4;

/// Epochs one section can name: its references sit inside one `W₂`
/// window, and `W₂ < SEB`.
const EPOCHS_PER_SECTION: u64 = 2;

/// The sizes of the drawable epochs a section, or a bundle, can name: each
/// the largest over those epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DrawableSizes {
    /// `D`: drawable pairs ([`crate::DrawableEpoch::len`]).
    pub pairs: u64,
    /// `M`: the support roster's members
    /// ([`crate::SupportRoster::members`]); zero when the epoch has no
    /// roster.
    pub support_members: u64,
}

impl DrawableSizes {
    /// No pairs and no support members: a section that names no epoch.
    pub const ZERO: Self = Self {
        pairs: 0,
        support_members: 0,
    };

    /// The sizes that cover both. Each count is the larger of the two.
    /// The pair is not ordered: a roster can fall while `D` rises.
    #[must_use]
    pub fn covering(self, other: Self) -> Self {
        Self {
            pairs: self.pairs.max(other.pairs),
            support_members: self.support_members.max(other.support_members),
        }
    }
}

/// A byte bound on a section's bundles, or on one bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SectionBytes {
    /// Every reference's encoded bytes together.
    pub references: u64,
    /// Every body's bytes together.
    pub bodies: u64,
    /// The most references the section carries, and the most bodies: a
    /// caller adds its own framing per element.
    pub elements: u64,
}

impl SectionBytes {
    /// References and bodies together.
    ///
    /// # Errors
    ///
    /// [`SectionBytesTooLarge`] when the sum passes `u64::MAX`.
    pub fn references_and_bodies(&self) -> Result<u64, SectionBytesTooLarge> {
        self.references
            .checked_add(self.bodies)
            .ok_or(SectionBytesTooLarge)
    }
}

/// A byte bound that does not fit `u64`. The sizes are past anything a
/// node could hold, and the caller refuses to set a cap from them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SectionBytesTooLarge;

impl core::fmt::Display for SectionBytesTooLarge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the section byte bound does not fit 64 bits")
    }
}

impl std::error::Error for SectionBytesTooLarge {}

/// The most bytes a block's bundle section can carry, over epochs of at
/// most `sizes` (module docs).
///
/// # Errors
///
/// [`SectionBytesTooLarge`] when a term passes `u64::MAX`.
pub fn section_byte_bound(
    params: &ArchivalParams,
    sizes: DrawableSizes,
    seb: SettlementEpochBlocks,
) -> Result<SectionBytes, SectionBytesTooLarge> {
    let budget =
        u128::from(section_budget_exact(params, sizes.pairs, seb).ok_or(SectionBytesTooLarge)?);
    let references = budget.min(MAX_SECTION_REFERENCES as u128);
    let members = u128::from(sizes.support_members);
    let support_window = members
        .checked_mul(u128::from(
            EPOCHS_PER_SECTION * u64::from(SUPPORT_DRAWS_PER_EPOCH),
        ))
        .ok_or(SectionBytesTooLarge)?;
    let support = support_window.min(
        references
            .checked_mul(members)
            .ok_or(SectionBytesTooLarge)?,
    );
    bound(references, budget, support)
}

/// The most bytes one bundle can carry, over an epoch of at most `sizes`:
/// what a 2015 relays (module docs).
///
/// # Errors
///
/// [`SectionBytesTooLarge`] when a term passes `u64::MAX`.
pub fn bundle_byte_bound(
    params: &ArchivalParams,
    sizes: DrawableSizes,
    seb: SettlementEpochBlocks,
) -> Result<SectionBytes, SectionBytesTooLarge> {
    bound(
        1,
        count_cap(params, sizes.pairs, seb),
        u128::from(sizes.support_members),
    )
}

/// The bytes of `references` bundles whose economy counts sum to at most
/// `economy` and whose support counts sum to at most `support`. A bitmap of
/// `n` bits is `⌈n / 8⌉` bytes, and a sum of ceilings over `r` bitmaps is at
/// most `⌊(Σn + 7·r) / 8⌋`.
fn bound(
    references: u128,
    economy: u128,
    support: u128,
) -> Result<SectionBytes, SectionBytesTooLarge> {
    let bitmap = |bits: u128| -> Option<u128> {
        bits.checked_add(references.checked_mul(7)?)
            .map(|padded| padded / 8)
    };
    let reference_bytes = references
        .checked_mul(u128::from(REFERENCE_FIXED_BYTES))
        .and_then(|fixed| fixed.checked_add(bitmap(economy)?))
        .and_then(|bytes| bytes.checked_add(bitmap(support)?));
    let body_bytes = references
        .checked_mul(BUNDLE_WITNESS_LEN as u128)
        .and_then(|witness| {
            let records = economy.checked_add(support)?;
            witness.checked_add(records.checked_mul(BUNDLE_RECORD_LEN as u128)?)
        });
    let narrow = |bytes: Option<u128>| -> Result<u64, SectionBytesTooLarge> {
        bytes
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(SectionBytesTooLarge)
    };
    Ok(SectionBytes {
        references: narrow(reference_bytes)?,
        bodies: narrow(body_bytes)?,
        elements: narrow(Some(references))?,
    })
}

#[cfg(test)]
#[path = "section_bytes_tests.rs"]
mod tests;
