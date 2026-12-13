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
//! The counts are typed: [`DrawablePairs`] and [`SupportMembers`] refuse
//! a count above what bonds can lock, `u64::MAX ÷ bond_floor_atomic`, where
//! the count enters (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.3, ruled
//! 2026-12-13). [`ArchivalParams::validate`] refuses a set whose bound at
//! that maximum, at one block an epoch, does not fit `u64`, so for a
//! [`ValidArchivalParams`] the bound is exact and infallible: no epoch a
//! chain can hold makes it overflow, and there is no error to class. The
//! set is a type the counts carry ([`ParamSet`]; production reads
//! [`Shipped`]), and the bounds read it from the sizes, so counts held to
//! one set's maximum cannot meet a bound taken under another.

use core::marker::PhantomData;

use shekyl_types::archival::{SettlementEpochBlocks, MAX_SECTION_REFERENCES};

use crate::bundle::{count_cap, BUNDLE_RECORD_LEN, BUNDLE_REF_FIXED_LEN, BUNDLE_WITNESS_LEN};
use crate::params::{ArchivalParams, ValidArchivalParams};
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

/// A count of drawable pairs or support members above what bonds can lock
/// under the set's floor ([`ValidArchivalParams::bondable_max`]). A chain
/// cannot hold it: on the main chain the store's records contradict
/// consensus, and on a branch the claims do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PastBondable {
    /// The count refused.
    pub count: u64,
    /// The most bonds can lock.
    pub max: u64,
}

impl core::fmt::Display for PastBondable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} is past the {} that bonds can lock at the floor",
            self.count, self.max
        )
    }
}

impl std::error::Error for PastBondable {}

/// An archival parameter set, as a type: the sizes are built under it and
/// carry it ([`DrawableSizes`]), and the byte bounds read it from them, so
/// a bound cannot be taken under a set other than the one its counts were
/// held to (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.3, ruled 2026-12-13). Its
/// [`Self::SET`] passed [`ArchivalParams::validate`], as every
/// [`ValidArchivalParams`] did. Production reads [`Shipped`].
pub trait ParamSet: Copy + Eq + Ord + core::hash::Hash + core::fmt::Debug + 'static {
    /// The set.
    const SET: ValidArchivalParams;
}

/// The shipped set ([`ValidArchivalParams::SHIPPED`]): the one production
/// read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Shipped;

impl ParamSet for Shipped {
    const SET: ValidArchivalParams = ValidArchivalParams::SHIPPED;
}

/// `D`: drawable pairs ([`crate::DrawableEpoch::len`]), at most what bonds
/// can lock under `P`: every pair locks at least the floor for its shard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DrawablePairs<P: ParamSet = Shipped>(u64, PhantomData<P>);

/// `M`: the support roster's members ([`crate::SupportRoster::members`]),
/// at most what bonds can lock under `P`: every complete tree locks at
/// least one floor. Zero when the epoch has no roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SupportMembers<P: ParamSet = Shipped>(u64, PhantomData<P>);

/// `count`, or [`PastBondable`] above `P`'s bondable maximum.
const fn bonded<P: ParamSet>(count: u64) -> Result<u64, PastBondable> {
    let max = P::SET.bondable_max();
    if count > max {
        Err(PastBondable { count, max })
    } else {
        Ok(count)
    }
}

impl<P: ParamSet> DrawablePairs<P> {
    /// No pairs.
    pub const ZERO: Self = Self(0, PhantomData);

    /// `count` pairs.
    ///
    /// # Errors
    ///
    /// [`PastBondable`] above `P`'s bondable maximum.
    pub const fn new(count: u64) -> Result<Self, PastBondable> {
        match bonded::<P>(count) {
            Ok(count) => Ok(Self(count, PhantomData)),
            Err(past) => Err(past),
        }
    }

    /// The count.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl<P: ParamSet> SupportMembers<P> {
    /// No members.
    pub const ZERO: Self = Self(0, PhantomData);

    /// `count` members.
    ///
    /// # Errors
    ///
    /// [`PastBondable`] above `P`'s bondable maximum.
    pub const fn new(count: u64) -> Result<Self, PastBondable> {
        match bonded::<P>(count) {
            Ok(count) => Ok(Self(count, PhantomData)),
            Err(past) => Err(past),
        }
    }

    /// The count.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// The sizes of the drawable epochs a section, or a bundle, can name: each
/// the largest over those epochs, held to `P`'s bondable maximum. The two
/// counts carry `P`, so sizes under one set cannot be built from counts,
/// or covered by sizes, under another:
///
/// ```compile_fail
/// use shekyl_archival_retention::{
///     ArchivalParams, DrawablePairs, DrawableSizes, ParamSet, Shipped, SupportMembers,
///     ValidArchivalParams,
/// };
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// struct Lower;
///
/// impl ParamSet for Lower {
///     const SET: ValidArchivalParams = match ValidArchivalParams::new(ArchivalParams {
///         bond_floor_atomic: 1_000_000,
///         ..ArchivalParams::SHIPPED
///     }) {
///         Ok(set) => set,
///         Err(_) => panic!("valid"),
///     };
/// }
///
/// // Counts held to the lower floor's larger maximum, in sizes whose
/// // bound is taken under the shipped set.
/// let _ = DrawableSizes::<Shipped> {
///     pairs: DrawablePairs::<Lower>::ZERO,
///     support_members: SupportMembers::ZERO,
/// };
/// ```
///
/// The same sizes under one set compile:
///
/// ```
/// use shekyl_archival_retention::{
///     ArchivalParams, DrawablePairs, DrawableSizes, ParamSet, Shipped, SupportMembers,
///     ValidArchivalParams,
/// };
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// struct Lower;
///
/// impl ParamSet for Lower {
///     const SET: ValidArchivalParams = match ValidArchivalParams::new(ArchivalParams {
///         bond_floor_atomic: 1_000_000,
///         ..ArchivalParams::SHIPPED
///     }) {
///         Ok(set) => set,
///         Err(_) => panic!("valid"),
///     };
/// }
///
/// let _ = DrawableSizes::<Lower> {
///     pairs: DrawablePairs::<Lower>::ZERO,
///     support_members: SupportMembers::ZERO,
/// };
/// let _ = DrawableSizes::<Shipped> {
///     pairs: DrawablePairs::<Shipped>::ZERO,
///     support_members: SupportMembers::ZERO,
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DrawableSizes<P: ParamSet = Shipped> {
    /// `D`: drawable pairs.
    pub pairs: DrawablePairs<P>,
    /// `M`: the support roster's members.
    pub support_members: SupportMembers<P>,
}

impl<P: ParamSet> DrawableSizes<P> {
    /// No pairs and no support members: a section that names no epoch.
    pub const ZERO: Self = Self {
        pairs: DrawablePairs::ZERO,
        support_members: SupportMembers::ZERO,
    };

    /// `pairs` and `support_members`, each held to `P`'s bondable maximum.
    ///
    /// # Errors
    ///
    /// [`PastBondable`] for the first count above it.
    pub const fn new(pairs: u64, support_members: u64) -> Result<Self, PastBondable> {
        let pairs = match DrawablePairs::new(pairs) {
            Ok(pairs) => pairs,
            Err(past) => return Err(past),
        };
        match SupportMembers::new(support_members) {
            Ok(support_members) => Ok(Self {
                pairs,
                support_members,
            }),
            Err(past) => Err(past),
        }
    }

    /// The sizes that cover both, under the same set. Each count is the
    /// larger of the two. The pair is not ordered: a roster can fall while
    /// `D` rises.
    #[must_use]
    pub fn covering(self, other: Self) -> Self {
        Self {
            pairs: self.pairs.max(other.pairs),
            support_members: self.support_members.max(other.support_members),
        }
    }
}

/// A byte bound on a section's bundles, or on one bundle. Built only by
/// [`section_byte_bound`] and [`bundle_byte_bound`], so the two parts and
/// their sum fit `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SectionBytes {
    references: u64,
    bodies: u64,
    elements: u64,
}

impl SectionBytes {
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

    /// References and bodies together.
    #[must_use]
    pub const fn references_and_bodies(&self) -> u64 {
        // `narrow` built both from a sum `validate` holds inside `u64`.
        self.references + self.bodies
    }

    /// The bound's parts, held to `u64`. The bound is taken under the set
    /// the sizes carry ([`ParamSet`]), whose `validate` holds references
    /// plus bodies inside `u64` at its bondable maximum and one block an
    /// epoch ([`fits_at_bondable_max`]). Every term grows with `D`, with
    /// `M` and as the epoch shortens, and the counts' type holds `D` and
    /// `M` to that same set's maximum, so each part fits: the types
    /// guarantee it, and no input reaches the `expect`.
    fn narrow((references, bodies): (u128, u128), elements: u128) -> Self {
        let fits = |part: u128| -> u64 {
            u64::try_from(part).expect(
                "the sizes carry the set the bound is taken under, whose validate holds the bound inside u64 at its bondable maximum",
            )
        };
        // The sum is what `validate` checks; the parts are below it.
        let _ = fits(references + bodies);
        Self {
            references: fits(references),
            bodies: fits(bodies),
            elements: fits(elements),
        }
    }
}

/// `R`, the economy budget `B` and the support draws `S` of a section, in
/// `u128`: `B = c · count_cap`, `R = min(MAX_SECTION_REFERENCES, B)`,
/// `S = min(2 · SUPPORT_DRAWS_PER_EPOCH · M, R · M)` (module docs). For a
/// valid set (`c < W₂ ≤ 500`, a count cap below `2⁷⁶`) every term is below
/// `2⁹⁰`.
const fn section_terms(
    params: &ArchivalParams,
    count_cap: u128,
    members: u64,
) -> (u128, u128, u128) {
    let budget = (params.bundle_section_budget_multiple as u128) * count_cap;
    let references = if budget < MAX_SECTION_REFERENCES as u128 {
        budget
    } else {
        MAX_SECTION_REFERENCES as u128
    };
    let members = members as u128;
    let window = members * ((EPOCHS_PER_SECTION * SUPPORT_DRAWS_PER_EPOCH as u64) as u128);
    let carried = references * members;
    let support = if window < carried { window } else { carried };
    (references, budget, support)
}

/// The bytes of `references` bundles whose economy counts sum to at most
/// `economy` and whose support counts sum to at most `support`: (the
/// references' bytes, the bodies' bytes). A bitmap of `n` bits is
/// `⌈n / 8⌉` bytes, and a sum of ceilings over `r` bitmaps is at most
/// `⌊(Σn + 7·r) / 8⌋`. Every caller's terms are below `2⁹⁰`, so no step
/// leaves `u128`.
const fn bound_wide(references: u128, economy: u128, support: u128) -> (u128, u128) {
    let padding = references * 7;
    let reference_bytes = references * (REFERENCE_FIXED_BYTES as u128)
        + (economy + padding) / 8
        + (support + padding) / 8;
    let body_bytes = references * (BUNDLE_WITNESS_LEN as u128)
        + (economy + support) * (BUNDLE_RECORD_LEN as u128);
    (reference_bytes, body_bytes)
}

/// Whether the section bound fits `u64` at `params`' bondable maximum for
/// `D` and `M`, at one block an epoch, the shortest schedule a
/// [`SettlementEpochBlocks`] admits. [`ArchivalParams::validate`] calls it
/// after it has checked the floor (at least 2), the cap multiple (at most
/// 1000) and the section multiple (below `W₂`), so every term is inside
/// `u128`. One bundle's bound is below a section's at the same sizes (one
/// reference, its economy at most the budget, its support at most `S`), so
/// this covers both.
pub(crate) const fn fits_at_bondable_max(params: &ArchivalParams) -> bool {
    let max = u64::MAX / params.bond_floor_atomic;
    let Some(one) = SettlementEpochBlocks::new(1) else {
        return false;
    };
    let (references, budget, support) = section_terms(params, count_cap(params, max, one), max);
    let (reference_bytes, body_bytes) = bound_wide(references, budget, support);
    reference_bytes + body_bytes <= u64::MAX as u128
}

/// The most bytes a block's bundle section can carry, over epochs of at
/// most `sizes`, under the set they carry (module docs).
#[must_use]
pub fn section_byte_bound<P: ParamSet>(
    sizes: DrawableSizes<P>,
    seb: SettlementEpochBlocks,
) -> SectionBytes {
    let set = P::SET.params();
    let (references, budget, support) = section_terms(
        set,
        count_cap(set, sizes.pairs.get(), seb),
        sizes.support_members.get(),
    );
    SectionBytes::narrow(bound_wide(references, budget, support), references)
}

/// The most bytes one bundle can carry, over an epoch of at most `sizes`,
/// under the set they carry: what a 2015 relays (module docs).
#[must_use]
pub fn bundle_byte_bound<P: ParamSet>(
    sizes: DrawableSizes<P>,
    seb: SettlementEpochBlocks,
) -> SectionBytes {
    let set = P::SET.params();
    SectionBytes::narrow(
        bound_wide(
            1,
            count_cap(set, sizes.pairs.get(), seb),
            u128::from(sizes.support_members.get()),
        ),
        1,
    )
}

// The shipped set's bound at the bondable maximum fits, at one block an
// epoch: `validate` holds it, and this names it where the bound lives.
const _: () = assert!(fits_at_bondable_max(Shipped::SET.params()));

#[cfg(test)]
#[path = "section_bytes_tests.rs"]
mod tests;
