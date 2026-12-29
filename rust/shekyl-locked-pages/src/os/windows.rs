// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Windows: `VirtualAlloc`, `VirtualProtect`, `VirtualLock`, the working
//! set, and Windows Error Reporting's exclusions.

use core::ffi::c_void;
use core::ptr::NonNull;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::ErrorReporting::{
    WerRegisterExcludedMemoryBlock, WerUnregisterExcludedMemoryBlock,
};
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualLock, VirtualProtect, VirtualUnlock, MEM_COMMIT, MEM_RELEASE,
    MEM_RESERVE, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READWRITE,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
};

use super::OsFailure;
use crate::{LockLimit, Step};

/// An exclusion is registered with Windows Error Reporting and is removed
/// at the drop.
pub(super) const EXCLUSION_IS_REGISTERED: bool = true;

#[allow(unsafe_code)]
fn failed(step: Step) -> OsFailure {
    // SAFETY: reads the calling thread's last-error value.
    let code = unsafe { GetLastError() };
    OsFailure {
        step,
        code: Some(i64::from(code)),
    }
}

#[allow(unsafe_code)]
pub(super) fn page_size() -> usize {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: `GetSystemInfo` fills the struct it is given.
    unsafe { GetSystemInfo(&raw mut info) };
    usize::try_from(info.dwPageSize)
        .ok()
        .filter(|p| *p > 0)
        .unwrap_or(4096)
}

/// Reserve and commit `total` bytes, readable and writable, then take every
/// access from the first page and the last; the body, `body_len` bytes one
/// page in, is returned.
#[allow(unsafe_code)]
pub(super) fn map(body_len: usize, total: usize, page: usize) -> Result<NonNull<u8>, OsFailure> {
    // SAFETY: a fresh allocation at an address of the system's choosing.
    let base = unsafe {
        VirtualAlloc(
            core::ptr::null(),
            total,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    let base = NonNull::new(base.cast::<u8>()).ok_or_else(|| failed(Step::Map))?;
    let last = total - page;
    let mut old: PAGE_PROTECTION_FLAGS = 0;
    // SAFETY: the first and the last page are inside the allocation just
    // made, and nothing refers to them yet.
    let guarded = unsafe {
        VirtualProtect(
            base.as_ptr().cast::<c_void>(),
            page,
            PAGE_NOACCESS,
            &raw mut old,
        ) != 0
            && VirtualProtect(
                base.as_ptr().add(last).cast::<c_void>(),
                page,
                PAGE_NOACCESS,
                &raw mut old,
            ) != 0
    };
    if !guarded {
        let failure = failed(Step::Guard);
        // SAFETY: as above: the allocation just made, which nothing refers
        // to. `MEM_RELEASE` takes a size of zero.
        let _ = unsafe { VirtualFree(base.as_ptr().cast::<c_void>(), 0, MEM_RELEASE) };
        return Err(failure);
    }
    debug_assert_eq!(total, body_len + 2 * page);
    // SAFETY: one page in is inside the allocation, which is `total` bytes,
    // at least three pages.
    Ok(unsafe { base.add(page) })
}

#[allow(unsafe_code)]
pub(super) fn lock(body: NonNull<u8>, len: usize) -> Result<(), OsFailure> {
    // SAFETY: `body` and `len` are a committed body's; locking changes no
    // byte.
    if unsafe { VirtualLock(body.as_ptr().cast::<c_void>(), len) } != 0 {
        Ok(())
    } else {
        Err(failed(Step::Lock))
    }
}

#[allow(unsafe_code)]
pub(super) fn unlock(body: NonNull<u8>, len: usize) {
    // SAFETY: as `lock`. The release that follows ends the lock anyway; the
    // result is not needed.
    let _ = unsafe { VirtualUnlock(body.as_ptr().cast::<c_void>(), len) };
}

#[allow(unsafe_code)]
pub(super) fn keep_out_of_dumps(body: NonNull<u8>, len: usize) -> Result<(), OsFailure> {
    let Ok(size) = u32::try_from(len) else {
        return Err(OsFailure::no_code(Step::ExcludeFromDump));
    };
    // SAFETY: registers an address range with Windows Error Reporting; it
    // changes no byte.
    let result = unsafe { WerRegisterExcludedMemoryBlock(body.as_ptr().cast::<c_void>(), size) };
    if result >= 0 {
        Ok(())
    } else {
        Err(OsFailure {
            step: Step::ExcludeFromDump,
            code: Some(i64::from(result)),
        })
    }
}

#[allow(unsafe_code)]
pub(super) fn unregister_exclusion(body: NonNull<u8>) {
    // SAFETY: removes the registration `keep_out_of_dumps` made for this
    // body; the result is not needed.
    let _ = unsafe { WerUnregisterExcludedMemoryBlock(body.as_ptr().cast::<c_void>()) };
}

/// Windows has no `fork`: a child process starts from its own image.
#[allow(
    clippy::unnecessary_wraps,
    reason = "one signature for every platform; Linux, FreeBSD and macOS can fail here"
)]
pub(super) fn wipe_in_children(_body: NonNull<u8>, _len: usize) -> Result<(), OsFailure> {
    Ok(())
}

#[allow(unsafe_code)]
pub(super) fn wipe(body: NonNull<u8>, len: usize) {
    // SAFETY: the body is committed readable and writable for `len` bytes
    // and the arena that owned it is being dropped, so no slot refers to it.
    let bytes = unsafe { core::slice::from_raw_parts_mut(body.as_ptr(), len) };
    zeroize::Zeroize::zeroize(bytes);
}

#[allow(unsafe_code)]
pub(super) fn unmap(body: NonNull<u8>, _body_len: usize, page: usize) {
    // SAFETY: `body` is one page into an allocation `map` made, released
    // once, at its owner's drop. `MEM_RELEASE` takes the allocation's base
    // and a size of zero.
    let _ = unsafe { VirtualFree(body.as_ptr().sub(page).cast::<c_void>(), 0, MEM_RELEASE) };
}

/// A Windows process sets its own working set, which bounds what it may
/// lock.
pub(super) fn lock_limit() -> LockLimit {
    LockLimit::OwnToSet
}

#[allow(unsafe_code)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "one signature for every platform; Unix has no working set"
)]
pub(super) fn working_set() -> Option<Result<(usize, usize), OsFailure>> {
    let (mut min, mut max) = (0usize, 0usize);
    // SAFETY: the pseudo-handle of this process, and two outputs it writes.
    let ok =
        unsafe { GetProcessWorkingSetSize(GetCurrentProcess(), &raw mut min, &raw mut max) } != 0;
    Some(if ok {
        Ok((min, max))
    } else {
        Err(failed(Step::WorkingSet))
    })
}

#[allow(unsafe_code)]
pub(super) fn set_working_set(min: usize, max: usize) -> Result<(), OsFailure> {
    // SAFETY: the pseudo-handle of this process and two sizes.
    if unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), min, max) } != 0 {
        Ok(())
    } else {
        Err(failed(Step::WorkingSet))
    }
}
