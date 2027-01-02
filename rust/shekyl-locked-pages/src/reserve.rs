// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Reservations (`SECRET_STORAGE.md` §16.5, `LS-Q11`).
//!
//! Where a count enters a process (a wallet opened, a persona's handoff
//! accepted, a connection admitted, a channel opened, a pending transaction
//! started), the admitting code reserves one unit's [`Need`] before it
//! builds anything. That step can be refused ([`Full`]); every draw after
//! it cannot, so a secret is never built into memory nobody chose. A
//! reservation dropped gives back what it did not draw.
//!
//! A desk wallet, started [`crate::OnRefusal::RunUnlocked`], holds the
//! [`Unprotected`] capability. With it, and only with it, the wallet calls
//! [`crate::Arena::reserve_or_unprotected`], which tries the arena and
//! reserves the unit in ordinary heap memory only when the arena refuses it
//! (Rick, 2027-01-01). Each handle drawn from such a reservation is counted
//! in [`ordinary_memory_record`] until it is wiped and dropped, so the
//! wallet's status read says so for as long as it is true (`LS-Q3`). A
//! service never holds the capability, so it has no call that yields
//! ordinary memory.

use core::ptr::NonNull;
use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::need::Need;
use crate::{Arena, SlotIndex, SLOT_ALIGN};

/// The capability to hold a secret in ordinary memory: [`crate::start`]
/// returns it only to a process started [`crate::OnRefusal::RunUnlocked`],
/// the desk wallet (`LS-Q3`), whether or not its arena locked. Nothing
/// outside this crate can make one.
pub struct Unprotected(());

impl Unprotected {
    /// The process's capability, made once by `start`; the crate's tests
    /// make their own.
    pub(crate) const fn new() -> Self {
        Self(())
    }
}

impl core::fmt::Debug for Unprotected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Unprotected")
    }
}

/// An admission the arena cannot meet: the first length, ascending, of
/// which the unit needs more slots than are free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full {
    /// The unit refused.
    pub unit: &'static str,
    /// The slot length short.
    pub len: usize,
    /// The slots of that length one unit needs.
    pub needed: usize,
    /// The slots of that length free when it was refused.
    pub free: usize,
    /// The slots of that length the plan counted; 0 when it counted none.
    pub planned: usize,
}

impl core::fmt::Display for Full {
    /// The refusal's facts. The admitting code words it for its operator
    /// (rule 82, `LS-Q3`).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.planned == 0 {
            write!(
                f,
                "the locked arena was planned with no {}-byte slot, and {} needs {}",
                self.len, self.unit, self.needed
            )
        } else {
            write!(
                f,
                "the locked arena is full: {} needs {} slots of {} bytes, and {} of the {} \
                 planned are free",
                self.unit, self.needed, self.len, self.free, self.planned
            )
        }
    }
}

/// One unit's slots, set aside at admission. Handles are drawn from it
/// ([`crate::HeapSecret::zeroed_in`], [`crate::Locked::new_in`]) and cannot
/// fail; a draw past it is a defect in the unit's declared [`Need`] and
/// panics, naming the unit and the type. Dropping it gives back what it did
/// not draw; what it drew lives on in its handles.
pub struct Reservation {
    unit: &'static str,
    from: From,
}

enum From {
    /// Slots taken from the arena's free lists at admission: per class, the
    /// indices not yet drawn.
    Arena {
        arena: &'static Arena,
        held: Vec<(usize, Vec<SlotIndex>)>,
    },
    /// Ordinary heap memory: per slot length, how many are left to draw.
    Ordinary { left: Vec<(usize, usize)> },
}

impl Reservation {
    /// One unit's need in ordinary heap memory. Only
    /// [`crate::Arena::reserve_or_unprotected`] makes one, after the arena
    /// refused the unit, and only with the [`Unprotected`] capability. Each
    /// handle drawn from it is counted in [`ordinary_memory_record`] until
    /// it is dropped.
    pub(crate) fn ordinary(need: &Need) -> Self {
        Self {
            unit: need.unit(),
            from: From::Ordinary {
                left: need.by_stride(),
            },
        }
    }

    /// Take every slot `need` counts from `arena`'s free lists, or none.
    pub(crate) fn from_arena(arena: &'static Arena, need: &Need) -> Result<Self, Full> {
        let wanted = need.by_stride();
        let _reserving = arena
            .reserving
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Only a reservation takes from a free list, and `reserving` is
        // held, so what is free now is free when it is taken below.
        let mut classes = Vec::with_capacity(wanted.len());
        for &(stride, count) in &wanted {
            let Some(class) = arena.class_of(stride) else {
                return Err(Full {
                    unit: need.unit(),
                    len: stride,
                    needed: count,
                    free: 0,
                    planned: 0,
                });
            };
            let free = arena.free_count(class);
            if free < count {
                return Err(Full {
                    unit: need.unit(),
                    len: stride,
                    needed: count,
                    free,
                    planned: arena.planned_count(class),
                });
            }
            classes.push((class, count));
        }
        let held = classes
            .into_iter()
            .map(|(class, count)| (class, arena.take_free(class, count)))
            .collect();
        Ok(Self {
            unit: need.unit(),
            from: From::Arena { arena, held },
        })
    }

    /// The unit this reservation is for.
    #[must_use]
    pub fn unit(&self) -> &'static str {
        self.unit
    }

    /// The slots not yet drawn. A unit's gate builds one unit through its
    /// production constructor against a reservation of exactly its need,
    /// and asserts this is 0 (`LS-Q12`). It saturates at `usize::MAX`, as
    /// [`Need::slots`] does: a reservation in ordinary memory holds counts,
    /// not slots, so its lengths' counts can sum past `usize`.
    #[must_use]
    pub fn undrawn(&self) -> usize {
        match &self.from {
            From::Arena { held, .. } => held
                .iter()
                .map(|(_, free)| free.len())
                .fold(0, usize::saturating_add),
            From::Ordinary { left } => left
                .iter()
                .map(|(_, count)| *count)
                .fold(0, usize::saturating_add),
        }
    }

    /// Draw one slot of `len` bytes for a `type_name`.
    ///
    /// # Panics
    ///
    /// When no slot of that length is left: the unit drew past its need.
    pub(crate) fn draw(&mut self, len: usize, type_name: &'static str) -> (Home, NonNull<u8>) {
        let unit = self.unit;
        let Some(stride) = crate::os::round_up(len, SLOT_ALIGN) else {
            over_draw(unit, type_name, len);
        };
        match &mut self.from {
            From::Arena { arena, held } => {
                let arena: &'static Arena = arena;
                let Some(index) = held
                    .iter_mut()
                    .find(|(class, _)| arena.slot_len(*class) == stride)
                    .and_then(|(class, free)| free.pop().map(|index| (*class, index)))
                else {
                    over_draw(unit, type_name, stride);
                };
                let (class, index) = index;
                (
                    Home::Slot {
                        arena,
                        class,
                        index,
                    },
                    arena.slot_address(class, index),
                )
            }
            From::Ordinary { left } => {
                let Some((_, count)) = left
                    .iter_mut()
                    .find(|(length, count)| *length == stride && *count > 0)
                else {
                    over_draw(unit, type_name, stride);
                };
                *count -= 1;
                let at = allocate_ordinary(stride);
                record(unit, stride, Change::Drawn);
                (Home::Ordinary { unit, stride }, at)
            }
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let From::Arena { arena, held } = &mut self.from {
            for (class, free) in held.drain(..) {
                arena.give_back_all(class, free);
            }
        }
    }
}

impl core::fmt::Debug for Reservation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let place = match self.from {
            From::Arena { .. } => "arena",
            From::Ordinary { .. } => "ordinary memory",
        };
        f.debug_struct("Reservation")
            .field("unit", &self.unit)
            .field("in", &place)
            .field("undrawn", &self.undrawn())
            .finish()
    }
}

/// A draw past the reservation: a defect in the unit's declared need, not a
/// runtime condition. It ends the process as an allocation failure does,
/// with a message naming the type and the unit.
fn over_draw(unit: &str, type_name: &str, len: usize) -> ! {
    panic!(
        "{unit} drew a {type_name} ({len}-byte slot) past its declared need; its Need must \
         count every slot it draws"
    )
}

/// Where a handle's slot is, and what giving it back means.
pub(crate) enum Home {
    /// A slot of the process's arena.
    Slot {
        arena: &'static Arena,
        class: usize,
        index: SlotIndex,
    },
    /// An allocation of `stride` bytes of ordinary heap memory, counted in
    /// the record under `unit` until it is freed.
    Ordinary { unit: &'static str, stride: usize },
}

impl Home {
    /// The slot's length.
    pub(crate) fn stride(&self) -> usize {
        match self {
            Self::Slot { arena, class, .. } => arena.slot_len(*class),
            Self::Ordinary { stride, .. } => *stride,
        }
    }

    /// Give the slot at `at` back. The handle has wiped it.
    #[allow(unsafe_code)]
    pub(crate) fn release(&self, at: NonNull<u8>) {
        match *self {
            Self::Slot {
                arena,
                class,
                index,
            } => arena.give_back(class, index),
            Self::Ordinary { unit, stride } => {
                if let Ok(layout) = Layout::from_size_align(stride, SLOT_ALIGN) {
                    // SAFETY: `at` came from `allocate_ordinary(stride)`,
                    // which allocated it with this layout, and its handle
                    // frees it once, here, at its drop.
                    unsafe { dealloc(at.as_ptr(), layout) };
                }
                record(unit, stride, Change::Freed);
            }
        }
    }
}

/// `stride` zero bytes of ordinary heap memory, aligned as an arena slot.
#[allow(unsafe_code)]
fn allocate_ordinary(stride: usize) -> NonNull<u8> {
    // `stride` is a non-zero multiple of `SLOT_ALIGN` no larger than
    // `usize::MAX` rounded down to it, so this layout is valid; a length
    // that is not was refused by `round_up` in `draw`.
    let layout = Layout::from_size_align(stride, SLOT_ALIGN)
        .unwrap_or_else(|_| unreachable!("a slot length is a valid layout"));
    // SAFETY: the layout is not empty: a slot holds at least one byte.
    let at = unsafe { alloc_zeroed(layout) };
    NonNull::new(at).unwrap_or_else(|| handle_alloc_error(layout))
}

/// What a handle did to the record.
#[derive(Clone, Copy)]
enum Change {
    Drawn,
    Freed,
}

/// The secrets held in ordinary memory now, by unit and slot length.
static ORDINARY: Mutex<BTreeMap<(&'static str, usize), usize>> = Mutex::new(BTreeMap::new());

fn record(unit: &'static str, stride: usize, change: Change) {
    let mut held = ORDINARY.lock().unwrap_or_else(PoisonError::into_inner);
    match change {
        Change::Drawn => {
            let count = held.entry((unit, stride)).or_insert(0);
            *count = count.saturating_add(1);
        }
        Change::Freed => {
            if let Some(count) = held.get_mut(&(unit, stride)) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    held.remove(&(unit, stride));
                }
            }
        }
    }
}

/// Secrets of one unit and length held in ordinary memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// The unit that drew them.
    pub unit: &'static str,
    /// Their slot length.
    pub len: usize,
    /// How many are live.
    pub count: usize,
}

/// Every secret this process holds in ordinary memory now: live handles
/// drawn from a reservation in ordinary memory, by unit and slot
/// length. Empty in a service, which cannot make one. A desk wallet's
/// status read shows it for as long as it is not empty (`LS-Q3`, A3: a
/// call on the crate, with no wire field yet).
#[must_use]
pub fn ordinary_memory_record() -> Vec<Held> {
    ORDINARY
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|(&(unit, len), &count)| Held { unit, len, count })
        .collect()
}
