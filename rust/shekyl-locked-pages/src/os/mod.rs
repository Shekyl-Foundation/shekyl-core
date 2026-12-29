// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The operating system's half: one mapping at a time, and what is asked of
//! it. Every system call the crate makes is in this module and its
//! platform files, each item allowing `unsafe_code` for itself (rule 145).
//!
//! A [`Mapping`] is three runs of pages: a guard page, the body, a guard
//! page. The guards are mapped with no access, so a read or a write that
//! runs off either end of the body faults instead of reaching another
//! mapping. Only the body is locked, kept out of core dumps and wiped in a
//! forked child; the guards hold nothing.
//!
//! [`Backing`] names the kind of memory a mapping is made of. There is one
//! kind today, anonymous pages. `memfd_secret` was ruled out for now
//! (`LS-Q4`), and the enum is where another kind is added without changing
//! a caller of the arena.

#[cfg(miri)]
mod heap;
#[cfg(all(unix, not(miri)))]
mod unix;
#[cfg(all(windows, not(miri)))]
mod windows;

#[cfg(miri)]
use heap as platform;
#[cfg(all(unix, not(miri)))]
use unix as platform;
#[cfg(all(windows, not(miri)))]
use windows as platform;

use core::ptr::NonNull;

use crate::{LockLimit, Step};

/// The kind of memory a mapping is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backing {
    /// Private anonymous pages: `mmap` on Unix, `VirtualAlloc` on Windows.
    Anonymous,
}

/// A step that failed: which step, and the code the system gave (`errno`
/// on Unix, `GetLastError` or an `HRESULT` on Windows). `code` is `None`
/// when no system call reported the failure (see [`OsFailure::no_code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OsFailure {
    pub(crate) step: Step,
    pub(crate) code: Option<i64>,
}

impl OsFailure {
    /// A failure no system call reported: a length past `usize`, or a null
    /// address from a call that reported success.
    pub(crate) const fn no_code(step: Step) -> Self {
        Self { step, code: None }
    }
}

/// One mapping: a guard page, `body_len` bytes of body, a guard page.
///
/// The body's address is page-aligned and stays where it is until the
/// mapping is dropped; moving the `Mapping` moves only this record.
pub(crate) struct Mapping {
    base: NonNull<u8>,
    total: usize,
    page: usize,
    /// Whether the body was locked, so the drop unlocks only what it
    /// locked.
    locked: bool,
    /// Whether the body was registered with Windows Error Reporting, so the
    /// drop unregisters only what it registered.
    excluded: bool,
}

// SAFETY: a `Mapping` owns its pages outright and no thread-local state
// refers to them; sending the record sends that ownership.
#[allow(unsafe_code)]
unsafe impl Send for Mapping {}

// SAFETY: every method that takes `&self` reads the record's own fields,
// which do not change after `map`, and returns addresses; none reads or
// writes the pages. The bytes of a slot are reached only through the handle
// the arena gave out for it, one handle per slot.
#[allow(unsafe_code)]
unsafe impl Sync for Mapping {}

impl Mapping {
    /// Map a guard page, `body_len` bytes rounded up to whole pages, and a
    /// guard page, with the body readable, writable and zero.
    pub(crate) fn map(backing: Backing, body_len: usize) -> Result<Self, OsFailure> {
        let Backing::Anonymous = backing;
        let page = page_size();
        let too_long = OsFailure::no_code(Step::Map);
        let body = round_up(body_len.max(1), page).ok_or(too_long)?;
        let total = page
            .checked_mul(2)
            .and_then(|guards| body.checked_add(guards))
            .ok_or(too_long)?;
        let base = platform::map(total, page)?;
        Ok(Self {
            base,
            total,
            page,
            locked: false,
            excluded: false,
        })
    }

    /// The body's first byte.
    pub(crate) fn body(&self) -> NonNull<u8> {
        // The body starts one page in; `map` made `total` at least three
        // pages, so the offset is inside the mapping.
        offset_by(self.base, self.page)
    }

    /// The address `offset` bytes into the body, for a run of `len` bytes
    /// that ends inside it; `None` when it would not.
    pub(crate) fn at(&self, offset: usize, len: usize) -> Option<NonNull<u8>> {
        let end = offset.checked_add(len)?;
        if end > self.body_len() {
            return None;
        }
        // The body starts one page in and `offset` is inside it, so the sum
        // is inside the mapping.
        Some(offset_by(self.base, self.page.checked_add(offset)?))
    }

    /// The body's length in bytes, a whole number of pages.
    pub(crate) fn body_len(&self) -> usize {
        self.total - 2 * self.page
    }

    /// Lock the body's pages in memory, out of swap.
    pub(crate) fn lock(&mut self) -> Result<(), OsFailure> {
        platform::lock(self.body(), self.body_len())?;
        self.locked = true;
        Ok(())
    }

    /// Keep the body out of a core dump: `MADV_DONTDUMP` on Linux,
    /// `MADV_NOCORE` on FreeBSD, an exclusion from Windows Error Reporting.
    /// macOS has no per-page mark; there the process's core limit, which
    /// `harden_process` sets to zero, is all there is (`LS-R2` is not met on
    /// macOS until it is measured, `SECRET_STORAGE.md` §1).
    pub(crate) fn keep_out_of_dumps(&mut self) -> Result<(), OsFailure> {
        platform::keep_out_of_dumps(self.body(), self.body_len())?;
        self.excluded = platform::EXCLUSION_IS_REGISTERED;
        Ok(())
    }

    /// Hand a forked child zeros, or nothing, in place of the body:
    /// `MADV_WIPEONFORK` on Linux, `INHERIT_ZERO` on FreeBSD,
    /// `VM_INHERIT_NONE` on macOS. Windows does not fork.
    pub(crate) fn wipe_in_children(&mut self) -> Result<(), OsFailure> {
        platform::wipe_in_children(self.body(), self.body_len())
    }

    /// The guard pages' addresses and the page length, for the tests that
    /// read their protection back from the system (Linux and Windows).
    #[cfg(all(test, not(miri), any(target_os = "linux", windows)))]
    pub(crate) fn guards(&self) -> (NonNull<u8>, NonNull<u8>, usize) {
        let last = self.total - self.page;
        (self.base, offset_by(self.base, last), self.page)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // The slots were wiped as they were freed; the body is wiped once
        // more as a whole, so a slot the arena never handed back is not
        // left for the next owner of these pages.
        platform::wipe(self.body(), self.body_len());
        if self.excluded {
            platform::unregister_exclusion(self.body());
        }
        if self.locked {
            platform::unlock(self.body(), self.body_len());
        }
        platform::unmap(self.base, self.total);
    }
}

/// The page length, read from the system each time it is asked: 4 KiB on
/// most hosts, 16 KiB on Apple silicon.
pub(crate) fn page_size() -> usize {
    platform::page_size()
}

/// The most this process may lock, as the system reports it now.
pub(crate) fn lock_limit() -> LockLimit {
    platform::lock_limit()
}

/// The process's working-set minimum and maximum (Windows); `None` where
/// there is no such setting.
pub(crate) fn working_set() -> Option<Result<(usize, usize), OsFailure>> {
    platform::working_set()
}

/// Set the process's working-set minimum and maximum (Windows).
pub(crate) fn set_working_set(min: usize, max: usize) -> Result<(), OsFailure> {
    platform::set_working_set(min, max)
}

/// `base` advanced by `by` bytes. Every caller passes an offset inside the
/// mapping `base` starts: the body's start (one page in), a run that
/// [`Mapping::at`] checked ends inside the body, or the last guard
/// (`total - page`).
#[allow(unsafe_code)]
fn offset_by(base: NonNull<u8>, by: usize) -> NonNull<u8> {
    // SAFETY: `by` is less than the mapping's length (see above), so the
    // result is inside the same allocation and cannot be null.
    unsafe { base.add(by) }
}

/// `len` rounded up to a multiple of `page`, or `None` past `usize`.
pub(crate) fn round_up(len: usize, page: usize) -> Option<usize> {
    let extra = len % page;
    if extra == 0 {
        Some(len)
    } else {
        len.checked_add(page - extra)
    }
}
