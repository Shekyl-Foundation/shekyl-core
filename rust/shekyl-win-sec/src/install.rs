// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a service install needs from Windows besides the service manager
//! (RT-W14, `RPC_CHANNEL_RT_W14_PREFLIGHT.md` D2, D3): whether this process
//! is elevated, an account's SID, a directory and a registry key created
//! with their final descriptor in the create call itself, each read back,
//! and who besides the platform may write a path.
//!
//! Each create refuses what already exists rather than adopting it: an
//! object found in place was made by someone else, with a descriptor this
//! install did not choose.

#![cfg(windows)]

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use crate::dacl::{is_platform_principal, read_descriptor, DaclError};
use crate::sddl::{sddl_of, OwnerOnlyDescriptor};
use crate::sid::{last_error, sid_to_string, SidString};
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_NO_MORE_ITEMS, HANDLE,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SE_FILE_OBJECT, SE_OBJECT_TYPE, SE_REGISTRY_WOW64_64KEY,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, LookupAccountNameW, WinBuiltinAdministratorsSid,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_MAX_SID_SIZE, SID_NAME_USE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, GetFileAttributesW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegEnumKeyExW, RegOpenKeyExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_READ, KEY_WOW64_64KEY, REG_CREATED_NEW_KEY,
    REG_OPTION_NON_VOLATILE,
};

/// Whether this process may act as Administrators: `BUILTIN\Administrators`
/// is enabled in its token. That is what an install needs, since it makes
/// objects owned by Administrators. UAC's filtered token holds the group
/// deny-only. So does a restricted token made from an elevated one
/// (`runas /trustlevel:0x20000`), whose `TokenIsElevated` still reads true,
/// as a Windows host's run showed. The token's membership is the answer;
/// its elevation flag is not.
///
/// # Errors
///
/// The token could not be read.
pub fn is_elevated() -> io::Result<bool> {
    // No token: the calling thread's impersonation token, or else the
    // process's own.
    administrators_enabled(std::ptr::null_mut())
}

/// The SID buffer [`CreateWellKnownSid`] fills: `SECURITY_MAX_SID_SIZE`
/// bytes, in `u32`s so a SID's sub-authorities are aligned.
type SidBuffer = [u32; SECURITY_MAX_SID_SIZE as usize / 4];

/// `BUILTIN\Administrators`, built by the system, never parsed.
#[allow(unsafe_code)]
fn administrators_sid() -> io::Result<SidBuffer> {
    let mut sid: SidBuffer = [0; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut len = SECURITY_MAX_SID_SIZE;
    // SAFETY: `sid` is a local of `len` bytes; no domain SID is needed for a
    // builtin group.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast::<c_void>(),
            &raw mut len,
        )
    } == 0
    {
        return Err(os_error(last_error()));
    }
    Ok(sid)
}

/// Whether `token` (an impersonation token, or null for this thread's or
/// process's own) has `BUILTIN\Administrators` enabled. A group held
/// deny-only is not membership.
#[allow(unsafe_code)]
fn administrators_enabled(token: HANDLE) -> io::Result<bool> {
    let mut sid = administrators_sid()?;
    let mut member = 0;
    // SAFETY: `sid` is a valid SID the system built; `member` is a local.
    if unsafe { CheckTokenMembership(token, sid.as_mut_ptr().cast::<c_void>(), &raw mut member) }
        == 0
    {
        return Err(os_error(last_error()));
    }
    Ok(member != 0)
}

/// The SID of the account `name` (`NT SERVICE\shekyld-testnet`,
/// `MACHINE\user`), or `None` when no such account exists. A service's
/// virtual account resolves once the service is registered.
///
/// # Errors
///
/// The lookup failed for another reason.
#[allow(unsafe_code)]
pub fn account_sid(name: &str) -> io::Result<Option<SidString>> {
    use windows_sys::Win32::Foundation::ERROR_NONE_MAPPED;
    let wide_name = wide(name);
    let mut sid_len: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: a size query: null buffers with zero lengths.
    unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            wide_name.as_ptr(),
            std::ptr::null_mut(),
            &raw mut sid_len,
            std::ptr::null_mut(),
            &raw mut domain_len,
            &raw mut kind,
        )
    };
    match last_error() {
        ERROR_INSUFFICIENT_BUFFER => {}
        ERROR_NONE_MAPPED => return Ok(None),
        code => return Err(os_error(code)),
    }
    let mut sid = vec![0u64; (sid_len as usize).div_ceil(8)];
    let mut domain = vec![0u16; domain_len as usize];
    // SAFETY: both buffers are the sizes the query reported.
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            wide_name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut sid_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut kind,
        )
    };
    if ok == 0 {
        return match last_error() {
            ERROR_NONE_MAPPED => Ok(None),
            code => Err(os_error(code)),
        };
    }
    sid_to_string(sid.as_mut_ptr().cast())
        .map(Some)
        .map_err(|e| io::Error::other(e.to_string()))
}

/// Why [`create_directory`] or [`create_key`] made nothing.
#[derive(Debug)]
pub enum CreateFault {
    /// Something already exists at that name; it is not adopted.
    Exists,
    /// The descriptor did not parse, or the OS refused (its error).
    Os(io::Error),
}

impl std::fmt::Display for CreateFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exists => f.write_str("it already exists"),
            Self::Os(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CreateFault {}

/// Create the directory `path` with the descriptor `sddl`, applied by the
/// create call itself, so the directory never exists under another
/// descriptor. An existing entry is [`CreateFault::Exists`].
///
/// # Errors
///
/// [`CreateFault`].
#[allow(unsafe_code)]
pub fn create_directory(path: &Path, sddl: &str) -> Result<(), CreateFault> {
    let descriptor = OwnerOnlyDescriptor::from_sddl(sddl)
        .map_err(|e| CreateFault::Os(io::Error::other(e.to_string())))?;
    let name = wide_path(path);
    // SAFETY: `name` is NUL-terminated; the descriptor outlives the call.
    if unsafe { CreateDirectoryW(name.as_ptr(), descriptor.attributes_ptr()) } == 0 {
        return Err(match last_error() {
            ERROR_ALREADY_EXISTS => CreateFault::Exists,
            code => CreateFault::Os(os_error(code)),
        });
    }
    Ok(())
}

/// What is at a path, before its descriptor is trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    /// Nothing.
    Missing,
    /// A directory that is not a reparse point.
    Directory,
    /// A reparse point: a junction, a symbolic link or a mount point.
    ReparsePoint,
    /// A file.
    File,
}

/// What is at `path`, its own entry, a link not followed.
///
/// # Errors
///
/// The attributes could not be read for a reason other than absence.
#[allow(unsafe_code)]
pub fn path_kind(path: &Path) -> io::Result<PathKind> {
    let name = wide_path(path);
    // SAFETY: `name` is NUL-terminated.
    let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return match last_error() {
            ERROR_FILE_NOT_FOUND | windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND => {
                Ok(PathKind::Missing)
            }
            code => Err(os_error(code)),
        };
    }
    Ok(if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        PathKind::ReparsePoint
    } else if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        PathKind::Directory
    } else {
        PathKind::File
    })
}

/// Move `from` to `to` on the same volume, never over an existing `to`:
/// a data home found in place goes aside whole, its contents kept.
///
/// # Errors
///
/// The OS error; `to` existing is one.
#[allow(unsafe_code)]
pub fn move_aside(from: &Path, to: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    let (from, to) = (wide_path(from), wide_path(to));
    // SAFETY: both are NUL-terminated; no flag, so an existing `to` fails
    // the call rather than being replaced.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
        return Err(os_error(last_error()));
    }
    Ok(())
}

/// The owner and DACL of the file or directory `path`, as SDDL in the OS's
/// canonical form, for comparison with [`canonical_sddl`] of what was asked.
///
/// # Errors
///
/// The descriptor could not be read.
pub fn path_sddl(path: &Path) -> io::Result<String> {
    object_sddl(&wide_path(path), SE_FILE_OBJECT)
}

/// The owner and DACL of the key `subkey` under `HKEY_LOCAL_MACHINE`, in the
/// 64-bit view, as [`path_sddl`] reads a path.
///
/// # Errors
///
/// The descriptor could not be read.
pub fn key_sddl(subkey: &str) -> io::Result<String> {
    object_sddl(
        &wide(&format!(r"MACHINE\{subkey}")),
        SE_REGISTRY_WOW64_64KEY,
    )
}

/// `sddl`'s owner and DACL as the OS writes them back: what [`path_sddl`]
/// and [`key_sddl`] return for an object carrying exactly that descriptor.
///
/// # Errors
///
/// The descriptor does not parse.
#[allow(unsafe_code)]
pub fn canonical_sddl(sddl: &str) -> io::Result<String> {
    let descriptor =
        OwnerOnlyDescriptor::from_sddl(sddl).map_err(|e| io::Error::other(e.to_string()))?;
    // SAFETY: the descriptor is live for the call.
    unsafe {
        sddl_of(
            descriptor.descriptor_ptr(),
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        )
    }
    .map_err(|e| io::Error::other(e.to_string()))
}

#[allow(unsafe_code)]
fn object_sddl(name: &[u16], object: SE_OBJECT_TYPE) -> io::Result<String> {
    let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `name` is NUL-terminated; the descriptor is freed below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            object,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut psd,
        )
    };
    if rc != 0 {
        return Err(os_error(rc));
    }
    // SAFETY: `psd` is the descriptor just read.
    let sddl = unsafe { sddl_of(psd, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION) };
    // SAFETY: allocated by `GetNamedSecurityInfoW`, freed once.
    unsafe { LocalFree(psd) };
    sddl.map_err(|e| io::Error::other(e.to_string()))
}

/// Create the key `subkey` under `HKEY_LOCAL_MACHINE`, in the 64-bit view,
/// with the descriptor `sddl`. Its parent must exist: the create would
/// otherwise make the parent too, with the child's descriptor. An existing
/// key is [`CreateFault::Exists`], and its descriptor is left as it is.
///
/// # Errors
///
/// [`CreateFault`].
#[allow(unsafe_code)]
pub fn create_key(subkey: &str, sddl: &str) -> Result<(), CreateFault> {
    if let Some((parent, _)) = subkey.rsplit_once('\\') {
        if !key_exists(parent).map_err(CreateFault::Os)? {
            return Err(CreateFault::Os(io::Error::new(
                io::ErrorKind::NotFound,
                format!(r"HKEY_LOCAL_MACHINE\{parent} does not exist"),
            )));
        }
    }
    let descriptor = OwnerOnlyDescriptor::from_sddl(sddl)
        .map_err(|e| CreateFault::Os(io::Error::other(e.to_string())))?;
    let name = wide(subkey);
    let mut key: HKEY = std::ptr::null_mut();
    let mut disposition: u32 = 0;
    // SAFETY: `name` is NUL-terminated; the descriptor outlives the call;
    // `key` and `disposition` are locals; the handle is closed below.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            name.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WOW64_64KEY,
            descriptor.attributes_ptr(),
            &raw mut key,
            &raw mut disposition,
        )
    };
    if rc != 0 {
        return Err(CreateFault::Os(os_error(rc)));
    }
    // SAFETY: the handle just returned, closed once.
    unsafe { RegCloseKey(key) };
    if disposition != REG_CREATED_NEW_KEY {
        return Err(CreateFault::Exists);
    }
    Ok(())
}

/// Whether the key `subkey` exists under `HKEY_LOCAL_MACHINE`, in the
/// 64-bit view.
///
/// # Errors
///
/// The key could not be read for a reason other than absence.
pub fn key_exists(subkey: &str) -> io::Result<bool> {
    match read_descriptor(
        &wide(&format!(r"MACHINE\{subkey}")),
        SE_REGISTRY_WOW64_64KEY,
    ) {
        Ok(_) => Ok(true),
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND => Ok(false),
        Err(e) => Err(os_error(e.code())),
    }
}

/// Delete the key `subkey` under `HKEY_LOCAL_MACHINE`, in the 64-bit view.
/// It must have no subkeys; an absent key is done.
///
/// # Errors
///
/// The OS error.
#[allow(unsafe_code)]
pub fn delete_key(subkey: &str) -> io::Result<()> {
    let name = wide(subkey);
    // SAFETY: `name` is NUL-terminated.
    let rc = unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), KEY_WOW64_64KEY, 0) };
    match rc {
        0 | ERROR_FILE_NOT_FOUND => Ok(()),
        code => Err(os_error(code)),
    }
}

/// The names of the subkeys of the key `subkey` under `HKEY_LOCAL_MACHINE`,
/// in the 64-bit view, sorted: what deleting it would delete with it.
///
/// # Errors
///
/// The OS error, an absent key's included.
#[allow(unsafe_code)]
pub fn subkeys(subkey: &str) -> io::Result<Vec<String>> {
    // A key's name is at most 255 characters; one more for the NUL.
    const NAME_CAPACITY: usize = 256;
    let capacity = u32::try_from(NAME_CAPACITY).map_err(io::Error::other)?;
    let name = wide(subkey);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: `name` is NUL-terminated; `key` is a local, closed below.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            name.as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY,
            &raw mut key,
        )
    };
    if rc != 0 {
        return Err(os_error(rc));
    }
    let mut names = Vec::new();
    let mut buffer = [0u16; NAME_CAPACITY];
    let mut index: u32 = 0;
    let end = loop {
        let mut length = capacity;
        // SAFETY: `key` is the handle opened above; `buffer` holds
        // `length` characters; the optional outputs are null.
        let rc = unsafe {
            RegEnumKeyExW(
                key,
                index,
                buffer.as_mut_ptr(),
                &raw mut length,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        match rc {
            0 => {
                let read = usize::try_from(length)
                    .ok()
                    .and_then(|length| buffer.get(..length))
                    .unwrap_or(&buffer);
                names.push(String::from_utf16_lossy(read));
                index = index.saturating_add(1);
            }
            ERROR_NO_MORE_ITEMS => break Ok(()),
            code => break Err(os_error(code)),
        }
    };
    // SAFETY: the handle opened above, closed once.
    unsafe { RegCloseKey(key) };
    end?;
    names.sort();
    Ok(names)
}

/// Write the access list of the key `subkey` under `HKEY_LOCAL_MACHINE`
/// again, from `sddl`'s DACL, through `SetNamedSecurityInfoW`: the way a
/// tool that edits a key's permissions writes one. Windows then marks the
/// list auto-inherited (`AI`), which a list given at [`create_key`] does
/// not carry. For a test's own key.
///
/// # Errors
///
/// `sddl` holds no DACL, or the OS error.
#[cfg(any(test, feature = "test-utils"))]
#[allow(unsafe_code)]
pub fn rewrite_key_dacl(subkey: &str, sddl: &str) -> io::Result<()> {
    use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    let descriptor =
        OwnerOnlyDescriptor::from_sddl(sddl).map_err(|e| io::Error::other(e.to_string()))?;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: the descriptor is live for the call; every out-parameter is
    // a local, and `dacl` points into the descriptor.
    let read = unsafe {
        GetSecurityDescriptorDacl(
            descriptor.descriptor_ptr(),
            &raw mut present,
            &raw mut dacl,
            &raw mut defaulted,
        )
    };
    if read == 0 || present == 0 {
        return Err(io::Error::other(format!("{sddl} holds no DACL")));
    }
    let name = wide(&format!(r"MACHINE\{subkey}"));
    // SAFETY: `name` is NUL-terminated; `dacl` points into the descriptor,
    // alive across the call; the owner, group and SACL are not set.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_REGISTRY_WOW64_64KEY,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(os_error(rc));
    }
    Ok(())
}

/// Everyone, the group a path with no access-control list admits.
const EVERYONE_SID: &str = "S-1-1-0";

/// Which rights a path's writers are judged on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A file the service runs or loads: any write.
    File,
    /// The directory holding one: adding a file or a subdirectory (a
    /// planted DLL, or a `tor` directory that is not there yet), deleting a
    /// child, renaming or deleting it, or taking its descriptor.
    Holder,
    /// A directory above that: deleting a child, renaming or deleting it,
    /// or taking its descriptor. Adding a subdirectory is not judged here:
    /// a default `C:\` grants Authenticated Users exactly that, and it
    /// replaces nothing that exists.
    Above,
}

/// Who besides SYSTEM, Administrators and TrustedInstaller may write `path`
/// as `entry` says: its owner, and each allow entry that applies to it and
/// carries such a right, each by its account's name with its SID
/// ([`crate::sid::named`]), so an operator reads "Authenticated Users" and
/// not `S-1-5-11` alone. Unlike [`crate::dacl::write_grantees`], the
/// calling account is not exempt: an administrator's own account can write
/// a file it owns without elevation.
///
/// # Errors
///
/// The descriptor could not be read.
pub fn foreign_writers(path: &Path, entry: Entry) -> Result<Vec<String>, DaclError> {
    use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
        WRITE_DAC, WRITE_OWNER,
    };
    let above = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    let mask = match entry {
        Entry::File => {
            FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_WRITE_EA
                | FILE_WRITE_ATTRIBUTES
                | DELETE
                | WRITE_DAC
                | WRITE_OWNER
                | GENERIC_WRITE
                | GENERIC_ALL
        }
        // On a directory `FILE_WRITE_DATA` adds a file and
        // `FILE_APPEND_DATA` adds a subdirectory.
        Entry::Holder => above | FILE_WRITE_DATA | FILE_APPEND_DATA,
        Entry::Above => above,
    };
    let view = read_descriptor(&wide_path(path), SE_FILE_OBJECT)?;
    // Collected by SID, so an account that is both the owner and an entry
    // is named once, and named for the operator only at the end.
    let mut sids: Vec<SidString> = Vec::new();
    {
        let mut note = |sid: &SidString| {
            if !is_platform_principal(sid) && !sids.contains(sid) {
                sids.push(sid.clone());
            }
        };
        if let Some(owner) = &view.owner {
            note(owner);
        }
        match &view.allowed {
            // No access-control list at all admits everyone.
            None => note(&SidString::from_raw(EVERYONE_SID.to_owned())),
            Some(allowed) => {
                for (sid, granted) in allowed {
                    if granted & mask != 0 {
                        note(sid);
                    }
                }
            }
        }
    }
    let mut writers: Vec<String> = sids.iter().map(crate::sid::named).collect();
    // A conditional or object entry can grant a write the plain entries
    // do not show. The path is then not one this install can judge.
    if view.opaque {
        writers.push("a conditional access entry".to_owned());
    }
    Ok(writers)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, DuplicateToken, SecurityImpersonation, SID_AND_ATTRIBUTES,
        TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::*;

    /// This process's token, and the same token with `BUILTIN\Administrators`
    /// made deny-only (what `runas /trustlevel:0x20000` makes), each as an
    /// impersonation token [`CheckTokenMembership`] reads.
    #[allow(unsafe_code)]
    fn own_and_restricted() -> (HANDLE, HANDLE) {
        let mut process: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo-handle needs no close; `process` is closed below.
        let opened = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY,
                &raw mut process,
            )
        };
        assert_ne!(opened, 0);
        let mut sid = administrators_sid().unwrap();
        let disable = SID_AND_ATTRIBUTES {
            Sid: sid.as_mut_ptr().cast::<c_void>(),
            Attributes: 0,
        };
        let mut restricted: HANDLE = std::ptr::null_mut();
        // SAFETY: one SID to disable, a local the system built; no
        // privileges deleted, no SIDs restricted.
        let made = unsafe {
            CreateRestrictedToken(
                process,
                0,
                1,
                &raw const disable,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &raw mut restricted,
            )
        };
        assert_ne!(made, 0);
        let impersonation = |token: HANDLE| {
            let mut out: HANDLE = std::ptr::null_mut();
            // SAFETY: `token` is open with duplicate access; `out` a local.
            let duplicated = unsafe { DuplicateToken(token, SecurityImpersonation, &raw mut out) };
            assert_ne!(duplicated, 0);
            out
        };
        let own = impersonation(process);
        let deny_only = impersonation(restricted);
        // SAFETY: both opened above, each closed once.
        unsafe {
            CloseHandle(restricted);
            CloseHandle(process);
        }
        (own, deny_only)
    }

    /// A token holding Administrators deny-only is not elevated, whatever
    /// its elevation flag says; this process's own token reads as
    /// [`is_elevated`] does. Run elevated (CI's Windows daemon job), the
    /// first assertion is the bug a Windows host found. Red edit: answer
    /// with `TokenIsElevated`, and an elevated run reads the restricted
    /// token as elevated.
    #[test]
    #[allow(unsafe_code)]
    fn administrators_held_deny_only_is_not_elevated() {
        let (own, deny_only) = own_and_restricted();
        let restricted_reads = administrators_enabled(deny_only).unwrap();
        let own_reads = administrators_enabled(own).unwrap();
        // SAFETY: both duplicated above, each closed once.
        unsafe {
            CloseHandle(own);
            CloseHandle(deny_only);
        }
        assert!(
            !restricted_reads,
            "Administrators deny-only reads as elevated"
        );
        assert_eq!(own_reads, is_elevated().unwrap());
    }
}
