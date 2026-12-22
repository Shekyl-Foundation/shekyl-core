// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The Windows half of the serving store's disk-headroom probe (**WP-D9**).
//!
//! # Why this lives here rather than beside its caller
//!
//! Its one consumer is `shekyl-engine-core`, and locality would normally put
//! it there. `shekyl-engine-core` is `#![deny(unsafe_code)]`, and this needs
//! `unsafe` for a Win32 call.
//!
//! WP-D2 already decided how that resolves: **the dedicated `cfg(windows)`
//! crate carries the `unsafe`, rather than a crate-level `deny` being relaxed
//! or punctured at the call site.** The security primitives were the first two
//! cases; this is the third, and the rule does not change because the subject
//! is a disk rather than a descriptor.
//!
//! Moving it here also deleted a gate. While this lived in `shekyl-engine-core`
//! — a crate that cannot be cross-compiled from Linux, because its graph
//! reaches `ring` — the probe suite held a *copy* of it, and a CI gate existed
//! solely to prove the copy had not drifted. Here the real function is
//! compiled, clippy'd and tested directly for `x86_64-pc-windows-gnu`, so the
//! copy and its gate are gone rather than maintained
//! (`delete-the-duplicate-dont-synchronize-it`).

use std::path::Path;

/// The longest path Win32 takes, in UTF-16 units with its NUL (the `\\?\`
/// limit). The volume root [`GetVolumePathNameW`] writes is never longer,
/// so a buffer this size cannot be the reason the call fails.
///
/// [`GetVolumePathNameW`]: windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW
const MAX_WIDE_PATH: usize = 32_768;

/// Free space available *to this writer*, in bytes, on the volume that holds
/// `path`.
///
/// `path` is any existing path on the volume, a file or a directory, as
/// `statvfs` takes it on Unix. `GetDiskFreeSpaceExW` takes only a directory
/// and answers a file with `ERROR_DIRECTORY` (267), so the probe first reads
/// the root of the volume the path is on ([`volume_root`]) and asks about
/// that. A caller that hands over the file whose disk it watches, as the
/// serving store does with the wallet file, gets a reading rather than an
/// error on every tick. A path that does not exist is an error, as
/// `statvfs` makes it.
///
/// `GetDiskFreeSpaceExW`'s `lpFreeBytesAvailableToCaller` — the exact semantic
/// analog of `statvfs`'s `f_bavail`, which is what the Unix half reads. It
/// already accounts for per-user disk quotas, so it answers "how much can the
/// process filling this disk actually write" rather than "how much is
/// unallocated on the volume". `lpTotalNumberOfFreeBytes` would be the
/// `f_bfree` mistake: space that exists but this caller may not have. A quota
/// is per volume, so the root gives the same figure as any directory on it.
///
/// An error is returned rather than a guess: the caller's contract keeps
/// "the disk has room" and "I cannot tell" apart, and a fabricated figure
/// would collapse them.
#[allow(unsafe_code)]
pub fn free_bytes_available(path: &Path) -> std::io::Result<u64> {
    let root = volume_root(path)?;
    let mut available: u64 = 0;
    // SAFETY: `root` is NUL-terminated and outlives the call; `available` is a
    // local. The two unused out-params are documented as optional and are
    // passed null because this probe deliberately wants only the
    // available-to-caller figure.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            root.as_ptr(),
            &raw mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(available)
}

/// The root of the volume `path` is on, as `GetVolumePathNameW` names it
/// (`C:\`, a mount-point folder, or a share's root), NUL-terminated.
///
/// The path is first checked to exist, since `GetVolumePathNameW` names a
/// volume for a path that is not there. It is then made absolute against
/// the current directory, as `metadata` and `GetDiskFreeSpaceExW` read it:
/// `GetVolumePathNameW` answers a relative path with the boot volume, so a
/// wallet named relative to a directory on another volume would otherwise
/// be measured on the wrong disk. It goes through `OsStrExt::encode_wide`
/// rather than a lossy `to_string_lossy`, so a wallet path containing
/// unpaired surrogates probes the path the user actually named.
#[allow(unsafe_code)]
fn volume_root(path: &Path) -> std::io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;

    std::fs::metadata(path)?;
    let absolute = std::path::absolute(path)?;
    let wide: Vec<u16> = absolute
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut root = vec![0u16; MAX_WIDE_PATH];
    let capacity = u32::try_from(root.len()).map_err(std::io::Error::other)?;
    // SAFETY: `wide` is NUL-terminated and outlives the call; `root` is a
    // writable buffer of exactly `capacity` UTF-16 units, which the call
    // never writes past.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW(
            wide.as_ptr(),
            root.as_mut_ptr(),
            capacity,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let end = root
        .iter()
        .position(|&unit| unit == 0)
        .ok_or_else(|| std::io::Error::other("the volume root came back without its NUL"))?;
    root.truncate(end + 1);
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::{free_bytes_available, volume_root};

    // The serving store hands the probe the wallet file, not its directory.
    // Before the probe read the file's volume, every tick on Windows failed
    // with ERROR_DIRECTORY (267).
    #[test]
    fn a_file_is_read_on_its_volume() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let file = dir.path().join("probe.wallet");
        std::fs::write(&file, b"x").expect("a file to probe");
        let of_file = free_bytes_available(&file).expect("a file's volume is read");
        let of_dir = free_bytes_available(dir.path()).expect("a directory's volume is read");
        assert!(of_file > 0 && of_dir > 0, "{of_file} {of_dir}");
    }

    // A relative path is on the current directory's volume. Without making
    // it absolute, `GetVolumePathNameW` names the boot volume, which differs
    // whenever the working directory is on another drive (a CI checkout on
    // `D:`, a wallet run from a data drive).
    #[test]
    fn a_relative_path_is_read_on_the_current_directory_s_volume() {
        let here = std::env::current_dir().expect("the current directory");
        assert_eq!(
            volume_root(std::path::Path::new(".")).expect("`.` resolves"),
            volume_root(&here).expect("the current directory resolves"),
        );
    }

    #[test]
    fn a_path_that_is_not_there_is_an_error() {
        let dir = tempfile::tempdir().expect("a temp dir");
        assert!(free_bytes_available(&dir.path().join("absent")).is_err());
    }
}
