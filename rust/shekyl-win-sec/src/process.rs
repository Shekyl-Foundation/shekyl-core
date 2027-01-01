// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A process handle, held so the process's id names it and no other.
//!
//! An id is reused only once every handle to the process it named is
//! closed, so while one of these is open the id it was opened by is that
//! process's, whether the process still runs or has exited.

use std::io;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};

use crate::sid::last_error;

/// A process handle, closed on drop. Opened with at least `SYNCHRONIZE`.
pub(crate) struct ProcessHandle(pub(crate) HANDLE);

// A process handle is a kernel object's reference, usable from any thread;
// `HANDLE` is a raw pointer only by its type.
#[allow(unsafe_code)]
// SAFETY: the handle is used only through calls that take it by value and
// are safe from any thread (`WaitForSingleObject`, `CloseHandle`), and it is
// closed once, by its owner's drop.
unsafe impl Send for ProcessHandle {}

impl ProcessHandle {
    /// Whether the process exited within `within`.
    #[allow(unsafe_code)]
    pub(crate) fn wait(&self, within: Duration) -> io::Result<bool> {
        // `INFINITE` is a wait without end; any longer bound is cut to the
        // longest finite one.
        let millis =
            u32::try_from(within.as_millis()).map_or(INFINITE - 1, |m| m.min(INFINITE - 1));
        // SAFETY: the handle is open with `SYNCHRONIZE`.
        match unsafe { WaitForSingleObject(self.0, millis) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(os_error(last_error())),
        }
    }
}

impl Drop for ProcessHandle {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: a handle `OpenProcess` returned, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

pub(crate) fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
}
