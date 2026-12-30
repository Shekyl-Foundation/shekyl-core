// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Linux, FreeBSD and macOS: `mmap`, `mprotect`, `mlock`, `madvise` and
//! `minherit`.

use core::ffi::c_void;
use core::ptr::NonNull;

use super::OsFailure;
use crate::{LockLimit, Step};

#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
compile_error!(
    "shekyl-locked-pages knows how to keep a page out of a core dump and out of a forked \
     child on Linux, FreeBSD and macOS only"
);

/// The code the last call reported, or no code when it reported none.
/// A missing code is not `0`: `0` is a success code.
fn failed(step: Step) -> OsFailure {
    match std::io::Error::last_os_error().raw_os_error() {
        Some(code) => OsFailure::with_code(step, i64::from(code)),
        None => OsFailure::no_code(step),
    }
}

#[allow(unsafe_code)]
pub(super) fn page_size() -> Option<usize> {
    // SAFETY: `sysconf` reads a configuration value and touches no memory
    // of ours. `-1` is its failure, and it is not a page length.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(page).ok().filter(|p| *p > 0)
}

/// Map `total` bytes, readable and writable, then take every access from
/// the first page and the last; the body, `body_len` bytes one page in, is
/// returned.
#[allow(unsafe_code)]
pub(super) fn map(body_len: usize, total: usize, page: usize) -> Result<NonNull<u8>, OsFailure> {
    // SAFETY: an anonymous private mapping at an address of the kernel's
    // choosing; nothing of ours is at the address it returns.
    let base = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            total,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(failed(Step::Map));
    }
    let base = NonNull::new(base.cast::<u8>()).ok_or(OsFailure::no_code(Step::Map))?;
    let last = total - page;
    // SAFETY: the first and the last page are inside the mapping just made,
    // and nothing refers to them yet.
    let guarded = unsafe {
        libc::mprotect(base.as_ptr().cast::<c_void>(), page, libc::PROT_NONE) == 0
            && libc::mprotect(
                base.as_ptr().add(last).cast::<c_void>(),
                page,
                libc::PROT_NONE,
            ) == 0
    };
    if !guarded {
        let failure = failed(Step::Guard);
        // SAFETY: as above: the mapping just made, which nothing refers to.
        let _ = unsafe { libc::munmap(base.as_ptr().cast::<c_void>(), total) };
        return Err(failure);
    }
    debug_assert_eq!(total, body_len + 2 * page);
    // SAFETY: one page in is inside the mapping, which is `total` bytes,
    // at least three pages.
    Ok(unsafe { base.add(page) })
}

#[allow(unsafe_code)]
pub(super) fn lock(body: NonNull<u8>, len: usize) -> Result<(), OsFailure> {
    // SAFETY: `body` and `len` are a mapped body's; locking changes no byte.
    if unsafe { libc::mlock(body.as_ptr().cast::<c_void>(), len) } == 0 {
        Ok(())
    } else {
        Err(failed(Step::Lock))
    }
}

#[allow(unsafe_code)]
pub(super) fn unlock(body: NonNull<u8>, len: usize) {
    // SAFETY: as `lock`. The unmap that follows releases the lock anyway;
    // the result is not needed.
    let _ = unsafe { libc::munlock(body.as_ptr().cast::<c_void>(), len) };
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn mark_out_of_dumps(body: NonNull<u8>, len: usize) -> Result<(), OsFailure> {
    // SAFETY: advice on a mapped body; it changes no byte.
    if unsafe { libc::madvise(body.as_ptr().cast::<c_void>(), len, libc::MADV_DONTDUMP) } == 0 {
        Ok(())
    } else {
        Err(failed(Step::ExcludeFromDump))
    }
}

#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
fn mark_out_of_dumps(body: NonNull<u8>, len: usize) -> Result<(), OsFailure> {
    // SAFETY: advice on a mapped body; it changes no byte.
    if unsafe { libc::madvise(body.as_ptr().cast::<c_void>(), len, libc::MADV_NOCORE) } == 0 {
        Ok(())
    } else {
        Err(failed(Step::ExcludeFromDump))
    }
}

/// macOS has no per-page core-dump mark. The process's core limit is what
/// keeps the body out of a core file there, so the step succeeds only when
/// the hard limit is zero (`harden_process` sets soft and hard to zero; a
/// soft limit alone could be raised again). Otherwise it fails with no
/// system code, and a desk wallet reports itself unprotected for as long
/// as that is true (`LS-Q3`).
#[cfg(target_os = "macos")]
fn mark_out_of_dumps(_body: NonNull<u8>, _len: usize) -> Result<(), OsFailure> {
    if core_limit_is_zero() {
        Ok(())
    } else {
        Err(OsFailure::no_code(Step::ExcludeFromDump))
    }
}

/// Whether this process's hard core limit is zero; `false` when it cannot
/// be read.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn core_limit_is_zero() -> bool {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes the struct it is given.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut limit) };
    read == 0 && limit.rlim_max == 0
}

/// Unix marks the pages, or reads the core limit; nothing is registered
/// that the drop must undo.
pub(super) fn keep_out_of_dumps(body: NonNull<u8>, len: usize) -> (bool, Result<(), OsFailure>) {
    (false, mark_out_of_dumps(body, len))
}

pub(super) fn unregister_exclusion(_body: NonNull<u8>) {}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(super) fn wipe_in_children(body: NonNull<u8>, len: usize) -> Result<(), OsFailure> {
    // SAFETY: advice on a mapped body; in this process it changes no byte.
    if unsafe { libc::madvise(body.as_ptr().cast::<c_void>(), len, libc::MADV_WIPEONFORK) } == 0 {
        Ok(())
    } else {
        Err(failed(Step::WipeInChildren))
    }
}

#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
pub(super) fn wipe_in_children(body: NonNull<u8>, len: usize) -> Result<(), OsFailure> {
    // SAFETY: an inheritance mark on a mapped body; in this process it
    // changes no byte.
    if unsafe { libc::minherit(body.as_ptr().cast::<c_void>(), len, libc::INHERIT_ZERO) } == 0 {
        Ok(())
    } else {
        Err(failed(Step::WipeInChildren))
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(super) fn wipe_in_children(body: NonNull<u8>, len: usize) -> Result<(), OsFailure> {
    // SAFETY: an inheritance mark on a mapped body: a child gets no mapping
    // there. In this process it changes no byte.
    if unsafe { libc::minherit(body.as_ptr().cast::<c_void>(), len, libc::VM_INHERIT_NONE) } == 0 {
        Ok(())
    } else {
        Err(failed(Step::WipeInChildren))
    }
}

#[allow(unsafe_code)]
pub(super) fn wipe(body: NonNull<u8>, len: usize) {
    // SAFETY: the body is mapped readable and writable for `len` bytes and
    // the arena that owned it is being dropped, so no slot refers to it.
    let bytes = unsafe { core::slice::from_raw_parts_mut(body.as_ptr(), len) };
    zeroize::Zeroize::zeroize(bytes);
}

#[allow(unsafe_code)]
pub(super) fn unmap(body: NonNull<u8>, body_len: usize, page: usize) {
    // SAFETY: `body` is one page into a mapping `map` made of a guard page,
    // `body_len` bytes and a guard page; it is unmapped once, at its owner's
    // drop. A failure leaves the pages mapped and wiped; there is nothing
    // further to do with it.
    let _ = unsafe {
        libc::munmap(
            body.as_ptr().sub(page).cast::<c_void>(),
            body_len + 2 * page,
        )
    };
}

#[allow(unsafe_code)]
#[allow(
    clippy::useless_conversion,
    reason = "rlim_t is u64 on Linux and macOS, and i64 on FreeBSD"
)]
pub(super) fn lock_limit() -> LockLimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes the struct it is given.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) } != 0 {
        return LockLimit::Unreadable;
    }
    if limit.rlim_cur == libc::RLIM_INFINITY {
        return LockLimit::Unlimited;
    }
    match u64::try_from(limit.rlim_cur) {
        Ok(bytes) => LockLimit::Bytes(bytes),
        Err(_) => LockLimit::Unreadable,
    }
}

pub(super) fn working_set() -> Option<Result<(usize, usize), OsFailure>> {
    None
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "one signature for every platform; Windows can fail here"
)]
pub(super) fn set_working_set(_min: usize, _max: usize) -> Result<(), OsFailure> {
    Ok(())
}
