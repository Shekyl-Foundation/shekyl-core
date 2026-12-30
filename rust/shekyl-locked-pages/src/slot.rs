// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The handles to a slot. Each owns one slot of the process's arena, which
//! lives for the rest of the process (`&'static Arena`), so a handle needs
//! no lifetime and the arena's pages outlive every handle.
//!
//! A handle reaches its slot through the address the arena gave it, and
//! through nothing else: no reference is ever made over more of the arena
//! than one slot. The reads and writes through that address are the only
//! `unsafe` here, each item allowing it for itself (rule 145).

use core::marker::PhantomData;
use core::ptr::NonNull;

use zeroize::Zeroize;

use crate::{Arena, SlotIndex};

/// One slot of `N` bytes, all zero when it is handed out, wiped and given
/// back when it is dropped.
///
/// There is no `Deref` and no `Clone`: the bytes are reached through
/// [`LockedBytes::as_array`] and [`LockedBytes::as_array_mut`] and never
/// copied by the handle. `Debug` prints the length only. A forked child
/// must not touch it (see the crate's documentation).
pub struct LockedBytes<const N: usize> {
    arena: &'static Arena,
    class: usize,
    index: SlotIndex,
    bytes: NonNull<[u8; N]>,
}

// SAFETY: the handle owns its slot as a `Box<[u8; N]>` owns its bytes: no
// other handle reaches them, and the arena's own record of the slot is
// behind a lock. Sending the handle sends that ownership.
#[allow(unsafe_code)]
unsafe impl<const N: usize> Send for LockedBytes<N> {}

// SAFETY: `&LockedBytes` gives only `&[u8; N]`, which is `Sync`.
#[allow(unsafe_code)]
unsafe impl<const N: usize> Sync for LockedBytes<N> {}

impl<const N: usize> LockedBytes<N> {
    /// Wrap the slot `Arena::take` handed out. Its length is at least `N`
    /// (`N` rounded up to `SLOT_ALIGN`), so the bytes lie inside it.
    pub(crate) fn new(arena: &'static Arena, class: usize, index: SlotIndex) -> Self {
        let bytes = arena.slot_address(class, index).cast::<[u8; N]>();
        Self {
            arena,
            class,
            index,
            bytes,
        }
    }

    /// The bytes.
    #[allow(unsafe_code)]
    pub fn as_array(&self) -> &[u8; N] {
        // SAFETY: the address is `N` bytes inside this handle's slot, which
        // stays mapped readable and writable for the rest of the process
        // (the arena is `'static`, `start` never drops it, and the tests
        // leak theirs). The slot is reached only through this handle, and
        // the borrow of `self` keeps any `&mut` from being made meanwhile.
        // `[u8; N]` has alignment 1.
        unsafe { self.bytes.as_ref() }
    }

    /// The bytes, to write.
    #[allow(unsafe_code)]
    pub fn as_array_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as `as_array`; the `&mut self` borrow makes this the only
        // reference to the slot while it lives.
        unsafe { self.bytes.as_mut() }
    }
}

impl<const N: usize> Drop for LockedBytes<N> {
    fn drop(&mut self) {
        self.as_array_mut().zeroize();
        self.arena.give_back(self.class, self.index);
    }
}

impl<const N: usize> core::fmt::Debug for LockedBytes<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LockedBytes<{N}>(..)")
    }
}

/// One slot holding a `T`, whose bytes all live in the slot.
///
/// `T` must keep its secret inline: a type that owns heap memory (a `Vec`,
/// a `Box`, an `Arc`) leaves what it points to outside the arena. Which
/// foreign types are inline is recorded per type, and the gate carries the
/// answer (`SECRET_STORAGE.md` §9, `LS-Q6`).
///
/// Dropping the handle drops the `T` in place, then wipes the whole slot
/// and gives it back. `Debug` prints the type's size only.
///
/// A forked child must exec or exit without touching it: there the slot
/// holds zeros (Linux, FreeBSD) or is unmapped (macOS), and all-zero bytes
/// need not be a valid `T`, so reading or dropping it would be undefined
/// behaviour.
pub struct Locked<T> {
    arena: &'static Arena,
    class: usize,
    index: SlotIndex,
    value: NonNull<T>,
    /// The handle owns a `T`, for the drop checker and auto traits.
    owns: PhantomData<T>,
}

// SAFETY: the handle owns its `T` as a `Box<T>` does; it is `Send` when `T`
// is.
#[allow(unsafe_code)]
unsafe impl<T: Send> Send for Locked<T> {}

// SAFETY: `&Locked<T>` gives only `&T`; it is `Sync` when `T` is.
#[allow(unsafe_code)]
unsafe impl<T: Sync> Sync for Locked<T> {}

impl<T> Locked<T> {
    /// Move `value` into the slot `Arena::take` handed out. The slot is at
    /// least `size_of::<T>()` bytes, starts at a multiple of `SLOT_ALIGN`,
    /// and `Arena::hold` refused at compile time a `T` aligned to more.
    #[allow(unsafe_code)]
    pub(crate) fn new(arena: &'static Arena, class: usize, index: SlotIndex, value: T) -> Self {
        let slot = arena.slot_address(class, index).cast::<T>();
        // SAFETY: the slot is free (the arena handed it out once, and a
        // freed slot is given back only after its value was dropped), so
        // writing does not overwrite a live `T`. It is large enough and
        // aligned for `T`, as above, and mapped readable and writable.
        unsafe { slot.as_ptr().write(value) };
        Self {
            arena,
            class,
            index,
            value: slot,
            owns: PhantomData,
        }
    }
}

impl<T> core::ops::Deref for Locked<T> {
    type Target = T;

    #[allow(unsafe_code)]
    fn deref(&self) -> &T {
        // SAFETY: `new` wrote a `T` here and only `drop` ends it; the slot
        // is reached only through this handle, and the borrow of `self`
        // keeps any `&mut` from being made meanwhile.
        unsafe { self.value.as_ref() }
    }
}

impl<T> core::ops::DerefMut for Locked<T> {
    #[allow(unsafe_code)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as `deref`; `&mut self` makes this the only reference.
        unsafe { self.value.as_mut() }
    }
}

impl<T> Drop for Locked<T> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the `T` that `new` wrote is still here and is dropped
        // once, now; nothing reads it after.
        unsafe { self.value.as_ptr().drop_in_place() };
        let len = self.arena.slot_len(self.class);
        // SAFETY: the slot is `len` bytes at this address, inside the
        // arena's body and reached only through this handle. Its `T` has
        // just been dropped, so the bytes are no longer a `T` and are
        // written as plain bytes.
        let bytes =
            unsafe { core::slice::from_raw_parts_mut(self.value.as_ptr().cast::<u8>(), len) };
        bytes.zeroize();
        self.arena.give_back(self.class, self.index);
    }
}

impl<T> core::fmt::Debug for Locked<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Locked<{} bytes>(..)", size_of::<T>())
    }
}
