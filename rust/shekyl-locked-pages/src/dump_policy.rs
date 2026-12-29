// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Whether a crash on Windows could write the arena to disk (`LS-Q5`).
//!
//! `WerRegisterExcludedMemoryBlock` keeps the arena out of the reports
//! Windows Error Reporting sends; it does not keep it out of the dump a
//! `LocalDumps` policy writes (`SECRET_STORAGE.md` §15). So the dump step
//! reads the two controls that decide whether such a dump is written and
//! what it holds, and passes only when both say the arena stays out:
//!
//! 1. The process is hardened: the error mode `harden_process` sets
//!    (`shekyl_process::start`, `DC-Q21`) reads back. With it, a fault ends
//!    the process with its code before Windows Error Reporting sees it.
//! 2. No `LocalDumps` policy in force would capture the arena, read from
//!    `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps`
//!    in the 64-bit view: the global values, then the subkey named for the
//!    program's file, whose values override the global ones one by one.
//!
//! The judging is here, apart from the reads, so every case is a unit test
//! on every platform and under Miri; `os::windows` makes the reads.

use crate::DumpCause;

/// The error mode `harden_process` sets: `SEM_FAILCRITICALERRORS` (0x1),
/// `SEM_NOGPFAULTERRORBOX` (0x2) and `SEM_NOOPENFILEERRORBOX` (0x8000).
/// `os::windows` checks the sum against `windows-sys`'s constants at
/// compile time.
pub(crate) const HARDENED_MODE: u32 = 0x8003;

/// `DumpType` 1: a minidump. It is also what a policy that sets no
/// `DumpType` writes.
pub(crate) const MINIDUMP: u32 = 1;

/// A registry value as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    /// The key holds no value of that name.
    Absent,
    /// A `REG_DWORD`.
    Dword(u32),
    /// The read failed with this code, or (`None`) the value is not a
    /// four-byte `REG_DWORD`.
    Unreadable(Option<i64>),
}

/// A `LocalDumps` key as read: whether it exists, and its `DumpType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    /// The key does not exist.
    Absent,
    /// The key exists; its `DumpType` value.
    Present { dump_type: Value },
    /// The key could not be opened, with the registry's code.
    Unreadable(i64),
    /// The program's subkey only: the program's file name, which names
    /// it, could not be read.
    Unnamed,
}

/// The `LocalDumps` policy as read: the key, and the program's subkey of
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalDumps {
    pub(crate) global: Key,
    pub(crate) program: Key,
}

/// Whether a crash could write the arena to disk, from the process's error
/// mode and the `LocalDumps` policy. The error mode is judged first: a
/// process that is not hardened is this program's own fault, whatever the
/// policy.
pub(crate) fn judge(error_mode: u32, policy: LocalDumps) -> Result<(), DumpCause> {
    if error_mode & HARDENED_MODE != HARDENED_MODE {
        return Err(DumpCause::NotHardened { mode: error_mode });
    }
    let global = match policy.global {
        // No policy: Windows Error Reporting writes no local dump.
        Key::Absent => return Ok(()),
        Key::Unreadable(code) => {
            return Err(DumpCause::KeyUnreadable {
                code,
                in_program_key: false,
            })
        }
        // The global key is named by the system, never by the program.
        Key::Unnamed => return Err(DumpCause::ProgramUnnamed),
        Key::Present { dump_type } => dump_type,
    };
    // The program's subkey's values override the global ones, one by one;
    // a subkey without a `DumpType` leaves the global one in force.
    let (dump_type, in_program_key) = match policy.program {
        Key::Absent
        | Key::Present {
            dump_type: Value::Absent,
        } => (global, false),
        Key::Unreadable(code) => {
            return Err(DumpCause::KeyUnreadable {
                code,
                in_program_key: true,
            })
        }
        Key::Unnamed => return Err(DumpCause::ProgramUnnamed),
        Key::Present { dump_type } => (dump_type, true),
    };
    match dump_type {
        // A policy that sets no `DumpType` writes a minidump. A minidump
        // passes on what was observed (`SECRET_STORAGE.md` §15), with that
        // section's reopen condition.
        Value::Absent | Value::Dword(MINIDUMP) => Ok(()),
        // 2 is a full dump, which holds every committed page. 0 is a custom
        // dump: it would pass only with `CustomDumpFlags` shown not to
        // capture private memory, and none has been shown, so it fails.
        // Any other value is one this check does not know to leave the
        // arena out.
        Value::Dword(dump_type) => Err(DumpCause::Captures {
            dump_type,
            in_program_key,
        }),
        Value::Unreadable(code) => Err(DumpCause::ValueUnreadable {
            code,
            in_program_key,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{judge, Key, LocalDumps, Value, HARDENED_MODE};
    use crate::DumpCause;

    fn policy(global: Key, program: Key) -> LocalDumps {
        LocalDumps { global, program }
    }

    fn present(dump_type: Value) -> Key {
        Key::Present { dump_type }
    }

    #[test]
    fn an_unhardened_process_fails_whatever_the_policy() {
        for mode in [0, 0x1, 0x2, 0x8000, 0x3, 0x8001, 0x8002] {
            assert_eq!(
                judge(mode, policy(Key::Absent, Key::Absent)),
                Err(DumpCause::NotHardened { mode }),
                "mode {mode:#x}"
            );
        }
        // Flags beyond the three do not matter.
        assert_eq!(
            judge(HARDENED_MODE | 0x4, policy(Key::Absent, Key::Absent)),
            Ok(())
        );
    }

    #[test]
    fn no_localdumps_key_passes() {
        assert_eq!(
            judge(HARDENED_MODE, policy(Key::Absent, Key::Absent)),
            Ok(())
        );
        // With no `LocalDumps` key, the subkey is not consulted.
        for program in [Key::Unreadable(5), Key::Unnamed] {
            assert_eq!(judge(HARDENED_MODE, policy(Key::Absent, program)), Ok(()));
        }
    }

    #[test]
    fn a_global_policy_passes_only_at_a_minidump() {
        let m = HARDENED_MODE;
        let captures = |dump_type| {
            Err(DumpCause::Captures {
                dump_type,
                in_program_key: false,
            })
        };
        let unreadable = |code| {
            Err(DumpCause::ValueUnreadable {
                code,
                in_program_key: false,
            })
        };
        for (global, expected) in [
            (Value::Absent, Ok(())),
            (Value::Dword(1), Ok(())),
            (Value::Dword(2), captures(2)),
            (Value::Dword(0), captures(0)),
            (Value::Dword(3), captures(3)),
            (Value::Unreadable(None), unreadable(None)),
            (Value::Unreadable(Some(5)), unreadable(Some(5))),
        ] {
            assert_eq!(
                judge(m, policy(present(global), Key::Absent)),
                expected,
                "global DumpType {global:?}, no subkey"
            );
            // A subkey that sets no `DumpType` leaves the global one.
            assert_eq!(
                judge(m, policy(present(global), present(Value::Absent))),
                expected,
                "global DumpType {global:?}, a subkey without one"
            );
        }
    }

    #[test]
    fn the_programs_dump_type_overrides_the_global_one() {
        let m = HARDENED_MODE;
        // A full dump globally, a minidump for the program: passes.
        assert_eq!(
            judge(
                m,
                policy(present(Value::Dword(2)), present(Value::Dword(1)))
            ),
            Ok(())
        );
        // A minidump globally (or by default), a full dump for the program.
        for global in [Value::Absent, Value::Dword(1)] {
            assert_eq!(
                judge(m, policy(present(global), present(Value::Dword(2)))),
                Err(DumpCause::Captures {
                    dump_type: 2,
                    in_program_key: true,
                })
            );
        }
        // The global value is not read when the program's decides.
        assert_eq!(
            judge(
                m,
                policy(present(Value::Unreadable(None)), present(Value::Dword(1)))
            ),
            Ok(())
        );
        assert_eq!(
            judge(
                m,
                policy(
                    present(Value::Dword(1)),
                    present(Value::Unreadable(Some(234)))
                )
            ),
            Err(DumpCause::ValueUnreadable {
                code: Some(234),
                in_program_key: true,
            })
        );
    }

    #[test]
    fn a_key_that_cannot_be_opened_fails_and_names_itself() {
        let m = HARDENED_MODE;
        assert_eq!(
            judge(m, policy(Key::Unreadable(5), Key::Absent)),
            Err(DumpCause::KeyUnreadable {
                code: 5,
                in_program_key: false,
            })
        );
        assert_eq!(
            judge(m, policy(present(Value::Dword(1)), Key::Unreadable(5))),
            Err(DumpCause::KeyUnreadable {
                code: 5,
                in_program_key: true,
            })
        );
        assert_eq!(
            judge(m, policy(present(Value::Dword(1)), Key::Unnamed)),
            Err(DumpCause::ProgramUnnamed)
        );
    }
}
