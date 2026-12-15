// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A Shekyl program's process (`DAEMON_CONFIG_CUTOVER.md` §2.2 step 1):
//! what every program's entry does before it reads an argument, and the
//! facts it takes from the operating system rather than the environment.
//!
//! - [`start`]: the first statement of every program's entry. It applies
//!   [`harden`]'s hardening, then installs the panic hook, whose line names
//!   the program (DC-Q21, DC-F46).
//! - [`harden`]: no core, and a same-account process cannot attach.
//! - `panic_hook`: a panic is never silent under `panic = "abort"`, and on
//!   Windows it ends the process the way a fault does, without a dump.
//!   [`start`] is its one installer.
//! - [`platform`]: the account's home and the machine's roots from the
//!   account interface, never `HOME`, `XDG_*` or `%APPDATA%` (IG-13).
//! - [`stop`]: the stop triggers every Shekyl program takes, one owner
//!   for the process's life; a second stop exits at once, and an inherited
//!   ignore is kept.
//!
//! The `unsafe` here is the operating-system calls these modules make; the
//! programs that call them are safe Rust.

#![deny(unsafe_code)]

pub mod harden;
mod panic_hook;
pub mod platform;
pub mod stop;

/// The first statement of a Shekyl program's entry, before an argument is
/// read, a file opened or a key derived: the process hardening
/// ([`harden::harden_process`]), then the panic hook, whose line starts with
/// `program` (DC-Q21, DC-F46). Every shipped program calls this and nothing
/// else installs the hook, so no program hardens without it: on Windows a
/// panic outside the hook would end through `abort`'s `__fastfail`, which
/// no top-level filter sees. A program calls it once, from its entry; a
/// library never does, since the hook speaks for the one program.
///
/// # Errors
///
/// The hardening step that failed. The hook is not installed, and `start`
/// writes nothing: the caller reports the step on standard error and does
/// not start, as every shipped program does.
pub fn start(program: &'static str) -> Result<(), harden::HardenError> {
    harden::harden_process()?;
    panic_hook::install(program);
    Ok(())
}
