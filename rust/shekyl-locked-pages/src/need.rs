// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One unit's need: the slots one unit of a crate holds, declared as a
//! constant beside the unit's type (`SECRET_STORAGE.md` §16.6, `LS-Q12`).
//!
//! A unit is what one admission brings in: an open wallet, a persona's
//! custody keys, a Noise session. A binary's [`crate::Plan`] is its fixed
//! units plus each counted unit times its cap ([`crate::Plan::need`]), and
//! each admission reserves one unit's need before it builds anything
//! ([`crate::Arena::reserve`]).

use crate::slot::HeapSecret;
use crate::SLOT_ALIGN;

/// The most entries one [`Need`] holds. A unit with more kinds of secret
/// than this is refused when its constant is built.
pub const MAX_ENTRIES: usize = 16;

/// One kind of secret in a unit: its slot length, how many the unit holds,
/// and the type's name.
#[derive(Clone, Copy)]
pub(crate) struct Entry {
    /// The slot length: the type's size rounded up to [`SLOT_ALIGN`].
    pub(crate) stride: usize,
    /// How many slots of it one unit holds.
    pub(crate) count: usize,
    /// The type's name, for the over-draw message and the inventory gate.
    pub(crate) type_name: fn() -> &'static str,
}

/// The slots one unit holds, by type. Built in a `const`:
///
/// ```
/// use shekyl_locked_pages::Need;
///
/// struct Session([u8; 96]);
///
/// pub const ONE_SESSION: Need = Need::new("a session")
///     .bytes::<32>(2)
///     .values::<Session>(1);
/// assert_eq!(ONE_SESSION.unit(), "a session");
/// assert_eq!(ONE_SESSION.slots(), 3);
/// ```
#[derive(Clone, Copy)]
pub struct Need {
    unit: &'static str,
    entries: [Option<Entry>; MAX_ENTRIES],
    used: usize,
}

impl Need {
    /// A unit named `unit`, holding nothing yet. The name is what a refusal
    /// and an over-draw say.
    #[must_use]
    pub const fn new(unit: &'static str) -> Self {
        Self {
            unit,
            entries: [None; MAX_ENTRIES],
            used: 0,
        }
    }

    /// `count` more [`HeapSecret<N>`] slots.
    ///
    /// # Panics
    ///
    /// When the unit already has [`MAX_ENTRIES`] entries; in a `const`, a
    /// compile error.
    #[must_use]
    pub const fn bytes<const N: usize>(self, count: usize) -> Self {
        const { assert!(N > 0, "a slot of no bytes holds nothing") };
        self.entry(N, count, core::any::type_name::<HeapSecret<N>>)
    }

    /// `count` more slots that each hold one `T`, for [`crate::Locked`].
    ///
    /// # Panics
    ///
    /// When the unit already has [`MAX_ENTRIES`] entries; in a `const`, a
    /// compile error.
    #[must_use]
    pub const fn values<T>(self, count: usize) -> Self {
        const {
            assert!(size_of::<T>() > 0, "a slot of no bytes holds nothing");
            assert!(
                align_of::<T>() <= SLOT_ALIGN,
                "a slot is aligned to SLOT_ALIGN bytes"
            );
        };
        self.entry(size_of::<T>(), count, core::any::type_name::<T>)
    }

    const fn entry(mut self, len: usize, count: usize, type_name: fn() -> &'static str) -> Self {
        // A length within `SLOT_ALIGN` of `usize::MAX` saturates to a slot
        // no plan can map; `start` refuses such a plan, and `reserve` finds
        // no such length.
        let stride = match len.checked_next_multiple_of(SLOT_ALIGN) {
            Some(stride) => stride,
            None => usize::MAX,
        };
        assert!(
            self.used < MAX_ENTRIES,
            "a Need holds at most MAX_ENTRIES kinds of secret"
        );
        self.entries[self.used] = Some(Entry {
            stride,
            count,
            type_name,
        });
        self.used += 1;
        self
    }

    /// The unit's name.
    #[must_use]
    pub const fn unit(&self) -> &'static str {
        self.unit
    }

    /// How many slots one unit holds, of every length. It saturates at
    /// `usize::MAX`.
    #[must_use]
    pub fn slots(&self) -> usize {
        self.entries()
            .fold(0usize, |sum, entry| sum.saturating_add(entry.count))
    }

    /// The type names this unit holds, one per entry, for the inventory
    /// gate (`LS-Q8`).
    pub fn type_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.entries().map(|entry| (entry.type_name)())
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = Entry> + '_ {
        self.entries[..self.used].iter().flatten().copied()
    }

    /// The slots by length: each stride once, its entries' counts summed
    /// (saturating), strides ascending, zero counts left out.
    pub(crate) fn by_stride(&self) -> Vec<(usize, usize)> {
        let mut strides: Vec<(usize, usize)> = Vec::with_capacity(self.used);
        for entry in self.entries() {
            if entry.count == 0 {
                continue;
            }
            match strides
                .iter_mut()
                .find(|(stride, _)| *stride == entry.stride)
            {
                Some((_, count)) => *count = count.saturating_add(entry.count),
                None => strides.push((entry.stride, entry.count)),
            }
        }
        strides.sort_unstable_by_key(|(stride, _)| *stride);
        strides
    }
}

impl core::fmt::Debug for Need {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut list = f.debug_struct("Need");
        list.field("unit", &self.unit);
        for entry in self.entries() {
            list.field((entry.type_name)(), &entry.count);
        }
        // `entries` and `used` are what the loop above prints.
        list.finish_non_exhaustive()
    }
}
