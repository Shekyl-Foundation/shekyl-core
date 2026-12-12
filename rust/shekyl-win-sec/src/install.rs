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

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    HANDLE,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SE_FILE_OBJECT, SE_OBJECT_TYPE, SE_REGISTRY_WOW64_64KEY,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountNameW, TokenElevation, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SID_NAME_USE, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, GetFileAttributesW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    KEY_WOW64_64KEY, REG_CREATED_NEW_KEY, REG_OPTION_NON_VOLATILE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::dacl::{is_platform_principal, read_descriptor, DaclError};
use crate::sddl::{sddl_of, OwnerOnlyDescriptor};
use crate::sid::{last_error, sid_to_string, SidString};

/// Whether this process runs elevated: its token is the full administrator
/// token, not UAC's filtered one.
///
/// # Errors
///
/// The token could not be read.
#[allow(unsafe_code)]
pub fn is_elevated() -> io::Result<bool> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo-handle needs no close; `token` is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(os_error(last_error()));
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len: u32 = 0;
    // SAFETY: `elevation` is a local of the size passed; `len` a local.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast::<c_void>(),
            u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).expect("fits"),
            &raw mut len,
        )
    };
    let code = last_error();
    // SAFETY: the token handle opened above, closed once.
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(os_error(code));
    }
    Ok(elevation.TokenIsElevated != 0)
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
/// carries such a right, by SID. Unlike [`crate::dacl::write_grantees`], the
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
    let mut writers: Vec<String> = Vec::new();
    {
        let mut note = |sid: &SidString| {
            if !is_platform_principal(sid) && !writers.iter().any(|w| w == sid.as_str()) {
                writers.push(sid.as_str().to_owned());
            }
        };
        if let Some(owner) = &view.owner {
            note(owner);
        }
        match &view.allowed {
            None => writers.push("S-1-1-0".to_owned()),
            Some(allowed) => {
                for (sid, granted) in allowed {
                    if granted & mask != 0 {
                        note(sid);
                    }
                }
            }
        }
    }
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
