// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Under Miri: ordinary heap memory in place of a mapping.
//!
//! Miri cannot run `mmap`, `mlock` or `VirtualLock`. It checks what the
//! arena does with the memory it is given: slot arithmetic, alignment,
//! wiping, and every pointer the handles hold. This backing gives it that
//! memory from the global allocator, page-aligned, and answers every
//! request to lock or mark it with success. It exists only in a Miri build.

use core::ptr::NonNull;
use std::alloc::{alloc_zeroed, dealloc, Layout};

use super::OsFailure;
use crate::{LockLimit, Step};

pub(super) const EXCLUSION_IS_REGISTERED: bool = false;

// Every request below succeeds under Miri, so most return `Ok` always: the
// signatures are the platforms', where each can fail.

/// A page length Miri builds with; the arena reads it like any other.
const PAGE: usize = 4096;

pub(super) fn page_size() -> usize {
    PAGE
}

/// The body alone, as an allocation of its own: a slot's address then
/// carries the body's bounds, so a run off either end of the body is out of
/// bounds to Miri, as the guard pages make it a fault outside Miri. There
/// are no guard pages to allocate.
#[allow(unsafe_code)]
pub(super) fn map(body_len: usize, _total: usize, page: usize) -> Result<NonNull<u8>, OsFailure> {
    let layout =
        Layout::from_size_align(body_len, page).map_err(|_| OsFailure::no_code(Step::Map))?;
    // SAFETY: the body is at least one page, so the layout is not empty.
    let body = unsafe { alloc_zeroed(layout) };
    NonNull::new(body).ok_or(OsFailure::no_code(Step::Map))
}

#[allow(clippy::unnecessary_wraps, reason = "the platforms' signature")]
pub(super) fn lock(_body: NonNull<u8>, _len: usize) -> Result<(), OsFailure> {
    Ok(())
}

pub(super) fn unlock(_body: NonNull<u8>, _len: usize) {}

#[allow(clippy::unnecessary_wraps, reason = "the platforms' signature")]
pub(super) fn keep_out_of_dumps(_body: NonNull<u8>, _len: usize) -> Result<(), OsFailure> {
    Ok(())
}

pub(super) fn unregister_exclusion(_body: NonNull<u8>) {}

#[allow(clippy::unnecessary_wraps, reason = "the platforms' signature")]
pub(super) fn wipe_in_children(_body: NonNull<u8>, _len: usize) -> Result<(), OsFailure> {
    Ok(())
}

#[allow(unsafe_code)]
pub(super) fn wipe(body: NonNull<u8>, len: usize) {
    // SAFETY: the body is `len` bytes of the allocation `map` made, and its
    // owner is being dropped.
    let bytes = unsafe { core::slice::from_raw_parts_mut(body.as_ptr(), len) };
    zeroize::Zeroize::zeroize(bytes);
}

#[allow(unsafe_code)]
pub(super) fn unmap(body: NonNull<u8>, body_len: usize, page: usize) {
    if let Ok(layout) = Layout::from_size_align(body_len, page) {
        // SAFETY: `body` came from `alloc_zeroed` with this layout and is
        // freed once, at its owner's drop.
        unsafe { dealloc(body.as_ptr(), layout) };
    }
}

pub(super) fn lock_limit() -> LockLimit {
    LockLimit::Unlimited
}

pub(super) fn working_set() -> Option<Result<(usize, usize), OsFailure>> {
    None
}

#[allow(clippy::unnecessary_wraps, reason = "the platforms' signature")]
pub(super) fn set_working_set(_min: usize, _max: usize) -> Result<(), OsFailure> {
    Ok(())
}
