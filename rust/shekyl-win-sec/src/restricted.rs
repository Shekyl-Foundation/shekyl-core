// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A closure run on this thread as an account restricted to one SID, or to
//! a restricted service's SIDs, for tests only: what that account may open is what the operating system's
//! own access check says, not a reading of a descriptor.
//!
//! The token is this process's, with `sid` as its one restricting SID. The
//! system grants an access only when the token's own groups and the
//! restricting SID are each granted it. An elevated test's token holds
//! Administrators, so what the closure may open is what `sid` is granted.
//! A service's token holds its service SID and groups such as Everyone and
//! Users. On a descriptor that names only that SID, Administrators and
//! SYSTEM, what the closure may read is what the service may read. Behind
//! `test-utils`: production never acts as another account.

use std::ffi::c_void;
use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DuplicateToken, RevertToSelf, SecurityImpersonation, PSID,
    SID_AND_ATTRIBUTES, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, SetThreadToken};

/// A handle closed on drop.
struct Owned(HANDLE);

impl Drop for Owned {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: an open handle this module created, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// A SID `ConvertStringSidToSidW` built, freed on drop.
struct Sid(PSID);

impl Drop for Sid {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: allocated by `ConvertStringSidToSidW` with `LocalAlloc`,
        // freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// Everyone (`S-1-1-0`).
const EVERYONE: &str = "S-1-1-0";

/// `NT AUTHORITY\WRITE RESTRICTED` (`S-1-5-33`).
const WRITE_RESTRICTED: &str = "S-1-5-33";

/// Run `f` on this thread as this process's account restricted to `sid`
/// (`S-1-5-80-...` for a service), then return to this process's own token.
///
/// # Errors
///
/// `sid` is not a SID, or a token could not be made or set. The closure
/// has not run.
pub fn as_restricted_to<R>(sid: &str, f: impl FnOnce() -> R) -> io::Result<R> {
    as_restricted_to_each(&[sid], f)
}

/// Run `f` as a restricted service SID type's token restricts its service:
/// to `sid`, Everyone and `WRITE RESTRICTED`, the restricting SIDs such a
/// service's token holds but its logon session's, which is made per sign-in
/// and which no descriptor names. A descriptor that grants Everyone or
/// `WRITE RESTRICTED` an access grants it to every such service, and this
/// token shows that where [`as_restricted_to`] does not.
///
/// # Errors
///
/// As [`as_restricted_to`].
pub fn as_restricted_service<R>(sid: &str, f: impl FnOnce() -> R) -> io::Result<R> {
    as_restricted_to_each(&[sid, EVERYONE, WRITE_RESTRICTED], f)
}

/// Run `f` as this process's account restricted to each of `sids`.
#[allow(unsafe_code)]
fn as_restricted_to_each<R>(sids: &[&str], f: impl FnOnce() -> R) -> io::Result<R> {
    let mut restricting = Vec::with_capacity(sids.len());
    for sid in sids {
        let wide: Vec<u16> = sid.encode_utf16().chain(std::iter::once(0)).collect();
        let mut raw: PSID = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated and outlives the call; `raw` is a
        // local the call fills.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &raw mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        restricting.push(Sid(raw));
    }
    let mut process: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo-handle needs no close; `process` is a local the
    // call fills, closed by `Owned`.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY,
            &raw mut process,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let process = Owned(process);
    let each: Vec<SID_AND_ATTRIBUTES> = restricting
        .iter()
        .map(|sid| SID_AND_ATTRIBUTES {
            Sid: sid.0.cast::<c_void>(),
            Attributes: 0,
        })
        .collect();
    let count = u32::try_from(each.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many restricting SIDs"))?;
    let mut restricted: HANDLE = std::ptr::null_mut();
    // SAFETY: `count` restricting SIDs in `each`, which `restricting` keeps
    // alive through the call; nothing disabled and no privilege deleted.
    if unsafe {
        CreateRestrictedToken(
            process.0,
            0,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            count,
            each.as_ptr(),
            &raw mut restricted,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let restricted = Owned(restricted);
    let mut impersonation: HANDLE = std::ptr::null_mut();
    // SAFETY: `restricted` is open with duplicate access; the output is a
    // local closed by `Owned`.
    if unsafe { DuplicateToken(restricted.0, SecurityImpersonation, &raw mut impersonation) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let impersonation = Owned(impersonation);
    // SAFETY: a null thread is the calling thread; the token is an
    // impersonation token of this process's own account.
    if unsafe { SetThreadToken(std::ptr::null(), impersonation.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    /// Back to this process's own token when the closure returns or
    /// unwinds.
    struct Revert;
    impl Drop for Revert {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: ends this thread's impersonation; no argument.
            unsafe { RevertToSelf() };
        }
    }
    let _revert = Revert;
    Ok(f())
}
