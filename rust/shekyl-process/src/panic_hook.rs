// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The panic hook every Shekyl program installs through [`crate::start`]
//! (`DAEMON_CONFIG_CUTOVER.md` §2.2 step 1, DC-F46).
//!
//! The workspace's `dev` and `release` profiles build with
//! `panic = "abort"` (a test build unwinds, as `cargo test` requires), so in
//! a program a panic cannot be caught and turned into an exit status. What
//! can be done is to make the panic never silent: the hook records the
//! program, the panicking thread's name, the message and the location,
//! writes them to standard error first, directly and with no lock taken,
//! then offers them to the log through a call that never blocks (every log
//! sink is queued, #1069). On Unix the hook then returns, and the abort
//! follows (in a test build, the unwind). On Windows it ends the process
//! itself, in every build, as the next paragraph says. The abort's status
//! is distinct from the configuration refusal's 2 and the runtime
//! failure's 1, so a supervisor tells the three apart. The log line's target is `daemon`, the process subsystem
//! (`shekyl_logging::Subsystem::Daemon`), which every program's
//! `log-category` lists. A program with no standard error and no log, a
//! Windows GUI process, still ends the way the next paragraph says.
//!
//! On Windows the hook does not return. It ends the process with
//! `TerminateProcess` and `0xC0000409` (`STATUS_STACK_BUFFER_OVERRUN`),
//! the status `abort` would report. `abort` on MSVC is `__fastfail`, which
//! passes no top-level exception filter, so [`crate::harden`]'s filter is
//! not on that path. `TerminateProcess` is an ordinary termination the
//! fault-reporting path never sees.

use std::panic::PanicHookInfo;

/// Installs the hook for `program`, the name its line starts with. Called
/// once, by [`crate::start`].
pub(crate) fn install(program: &'static str) {
    std::panic::set_hook(Box::new(move |info| report(program, info)));
}

/// The one line the hook writes for `program`.
fn describe(program: &str, info: &PanicHookInfo<'_>) -> String {
    let thread = std::thread::current();
    let name = thread.name().unwrap_or("<unnamed>");
    let message = info
        .payload()
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "<no message>".to_owned());
    let location = info.location().map_or_else(
        || "<unknown>".to_owned(),
        |l| format!("{}:{}", l.file(), l.line()),
    );
    format!("{program}: panic in thread '{name}' at {location}: {message}; aborting\n")
}

fn report(program: &str, info: &PanicHookInfo<'_>) {
    let line = describe(program, info);
    write_stderr_raw(line.as_bytes());
    // Queued sinks: this call hands the line to a writer thread and returns.
    tracing::error!(target: "daemon", "{}", line.trim_end());
    #[cfg(windows)]
    crate::harden::end_process(windows_sys::Win32::Foundation::STATUS_STACK_BUFFER_OVERRUN);
}

/// A write that takes no lock: the panicking thread may hold the standard
/// library's stderr lock.
#[cfg(unix)]
#[allow(unsafe_code)]
fn write_stderr_raw(bytes: &[u8]) {
    let mut rest = bytes;
    while !rest.is_empty() {
        // SAFETY: `rest` is a live slice; `write(2)` reads at most its
        // length and writes nothing of ours.
        let n = unsafe { libc::write(libc::STDERR_FILENO, rest.as_ptr().cast(), rest.len()) };
        if n <= 0 {
            return;
        }
        let Ok(n) = usize::try_from(n) else { return };
        rest = &rest[n.min(rest.len())..];
    }
}

#[cfg(windows)]
fn write_stderr_raw(bytes: &[u8]) {
    shekyl_win_sec::console::write_stderr_raw(bytes);
}
