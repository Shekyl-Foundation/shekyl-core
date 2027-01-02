// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The handles. Each owns one slot, drawn from a [`Reservation`]: a slot of
//! the process's arena, which lives for the rest of the process
//! (`&'static Arena`), or, from a desk wallet's unprotected reservation, a
//! run of ordinary heap memory that is recorded for as long as the handle
//! lives ([`crate::ordinary_memory_record`]). Either way a handle needs no
//! lifetime, and its memory outlives it.
//!
//! A handle reaches its slot through the address it was given, and through
//! nothing else: no reference is ever made over more of the arena than one
//! slot. The reads and writes through that address are the only `unsafe`
//! here, each item allowing it for itself (rule 145).

use core::marker::PhantomData;
use core::ptr::NonNull;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::reserve::{Home, Reservation};

/// `N` secret bytes in a slot, all zero when drawn, wiped and given back
/// when dropped (`SECRET_STORAGE.md` `LS-Q13`: the one type for a secret of
/// fixed length).
///
/// There is no `Deref` and no `Clone`: `[u8; N]` is `Copy`, and a deref
/// would let `*secret` rebuild the stack copy a slot exists to prevent. The
/// bytes are reached through [`HeapSecret::as_array`] and
/// [`HeapSecret::as_array_mut`]; a copy is `*secret.as_array()`, which is
/// visible at the call. Moving the handle moves a pointer, never the bytes.
/// `Debug` prints the length only. A forked child must not touch it (see
/// the crate's documentation).
pub struct HeapSecret<const N: usize> {
    home: Home,
    bytes: NonNull<[u8; N]>,
}

// SAFETY: the handle owns its slot as a `Box<[u8; N]>` owns its bytes: no
// other handle reaches them, and the arena's record of the slot, or the
// ordinary-memory record, is behind a lock. Sending the handle sends that
// ownership.
#[allow(unsafe_code)]
unsafe impl<const N: usize> Send for HeapSecret<N> {}

// SAFETY: `&HeapSecret` gives only `&[u8; N]`, which is `Sync`.
#[allow(unsafe_code)]
unsafe impl<const N: usize> Sync for HeapSecret<N> {}

impl<const N: usize> HeapSecret<N> {
    /// A slot of `N` zero bytes, drawn from `reservation`.
    ///
    /// # Panics
    ///
    /// When `reservation` holds no slot of this length left: the unit drew
    /// past its declared [`crate::Need`]. The message names the unit and the
    /// type.
    #[must_use]
    pub fn zeroed_in(reservation: &mut Reservation) -> Self {
        const { assert!(N > 0, "a slot of no bytes holds nothing") };
        let (home, at) = reservation.draw(N, core::any::type_name::<Self>());
        Self {
            home,
            bytes: at.cast::<[u8; N]>(),
        }
    }

    /// A copy of `bytes` in a slot drawn from `reservation`. The source is
    /// borrowed, so whoever owns it still owns wiping it.
    ///
    /// # Panics
    ///
    /// As [`HeapSecret::zeroed_in`].
    #[must_use]
    pub fn copied_from_in(reservation: &mut Reservation, bytes: &[u8; N]) -> Self {
        let mut secret = Self::zeroed_in(reservation);
        secret.as_array_mut().copy_from_slice(bytes);
        secret
    }

    /// The bytes. A copy of the secret is `*secret.as_array()`.
    #[allow(unsafe_code)]
    #[must_use]
    pub fn as_array(&self) -> &[u8; N] {
        // SAFETY: the address is `N` bytes inside this handle's slot, which
        // stays mapped, or allocated, readable and writable until this
        // handle's drop: an arena is `'static` (`start` never drops it, and
        // the tests leak theirs), and ordinary memory is freed only by the
        // drop. The slot is reached only through this handle, and the
        // borrow of `self` keeps any `&mut` from being made meanwhile.
        // `[u8; N]` has alignment 1.
        unsafe { self.bytes.as_ref() }
    }

    /// The bytes, to write. Key generation writes through this rather than
    /// returning an array.
    #[allow(unsafe_code)]
    pub fn as_array_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as `as_array`; the `&mut self` borrow makes this the only
        // reference to the slot while it lives.
        unsafe { self.bytes.as_mut() }
    }
}

impl<const N: usize> Zeroize for HeapSecret<N> {
    fn zeroize(&mut self) {
        // `&mut [u8; N]` into the slot. `*self.as_array()` would copy the
        // array and wipe the copy.
        self.as_array_mut().zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for HeapSecret<N> {}

impl<const N: usize> Drop for HeapSecret<N> {
    fn drop(&mut self) {
        self.zeroize();
        self.home.release(self.bytes.cast::<u8>());
    }
}

impl<const N: usize> core::fmt::Debug for HeapSecret<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HeapSecret<{N}>(..)")
    }
}

/// One slot holding a `T`, whose bytes all live in the slot.
///
/// `T` must keep its secret inline: a type that owns heap memory (a `Vec`,
/// a `Box`, an `Arc`) leaves what it points to outside the slot. Which
/// foreign types are inline is recorded per type, and the gate carries the
/// answer (`SECRET_STORAGE.md` §9, `LS-Q6`).
///
/// Dropping the handle drops the `T` in place, then wipes the whole slot
/// and gives it back. `Debug` prints the type's size only.
///
/// A forked child must exec or exit without touching it: there an arena
/// slot holds zeros (Linux, FreeBSD) or is unmapped (macOS), and all-zero
/// bytes need not be a valid `T`, so reading or dropping it would be
/// undefined behaviour.
pub struct Locked<T> {
    home: Home,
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
    /// A slot drawn from `reservation`, holding `empty`, moved in.
    ///
    /// `empty` should hold no secret: the move copies it through the stack
    /// on its way into the slot. Set the secret afterwards, through the
    /// handle (as the receipt signer does with an `Option` that starts
    /// `None`). A key whose constructor returns it by value can still leave
    /// a copy in that constructor's stack frame on its way in, which no wipe
    /// reaches (`SECRET_STORAGE.md` §9 shows the receipt signer's path).
    ///
    /// # Panics
    ///
    /// When `reservation` holds no slot for a `T` left: the unit drew past
    /// its declared [`crate::Need`]. The message names the unit and the
    /// type. `empty` is dropped first.
    #[allow(unsafe_code)]
    pub fn new_in(reservation: &mut Reservation, empty: T) -> Self {
        const {
            assert!(size_of::<T>() > 0, "a slot of no bytes holds nothing");
            assert!(
                align_of::<T>() <= crate::SLOT_ALIGN,
                "a slot is aligned to SLOT_ALIGN bytes"
            );
        };
        let (home, at) = reservation.draw(size_of::<T>(), core::any::type_name::<T>());
        let value = at.cast::<T>();
        // SAFETY: the slot was just drawn, so no live `T` is there (a slot
        // goes back to the arena, or its ordinary memory is freed, only
        // after its value was dropped). It is at least `size_of::<T>()`
        // bytes, starts at a multiple of `SLOT_ALIGN`, and `T` is aligned to
        // no more (checked above), and it is readable and writable.
        unsafe { value.as_ptr().write(empty) };
        Self {
            home,
            value,
            owns: PhantomData,
        }
    }
}

impl<T> core::ops::Deref for Locked<T> {
    type Target = T;

    #[allow(unsafe_code)]
    fn deref(&self) -> &T {
        // SAFETY: `new_in` wrote a `T` here and only `drop` ends it; the
        // slot is reached only through this handle, and the borrow of
        // `self` keeps any `&mut` from being made meanwhile.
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
        // SAFETY: the `T` that `new_in` wrote is still here and is dropped
        // once, now; nothing reads it after.
        unsafe { self.value.as_ptr().drop_in_place() };
        let len = self.home.stride();
        // SAFETY: the slot is `len` bytes at this address, reached only
        // through this handle, inside the arena's body or the ordinary
        // allocation `draw` made for it. Its `T` has just been dropped, so
        // the bytes are no longer a `T` and are written as plain bytes.
        let bytes =
            unsafe { core::slice::from_raw_parts_mut(self.value.as_ptr().cast::<u8>(), len) };
        bytes.zeroize();
        self.home.release(self.value.cast::<u8>());
    }
}

impl<T> core::fmt::Debug for Locked<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Locked<{} bytes>(..)", size_of::<T>())
    }
}
