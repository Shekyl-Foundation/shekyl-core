// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The arena's tests. Each makes its own arena and keeps it for the rest of
//! the test binary, as `start` keeps the process's: a handle borrows its
//! arena for `'static`. Only `start_makes_one_arena_per_process` calls
//! `start`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use super::*;

/// The arenas the tests made, kept reachable for the rest of the run so
/// that nothing reports them as leaked.
static KEPT: Mutex<Vec<&'static Arena>> = Mutex::new(Vec::new());

/// An arena for one test, kept for the rest of the run. Logic tests run it
/// unprotected if the host will not lock it; the tests of the protection
/// itself ask for `OnRefusal::Refuse`.
fn kept(plan: &Plan, on_refusal: OnRefusal) -> &'static Arena {
    let arena = Arena::new(plan, on_refusal).expect("the test arena maps");
    let arena: &'static Arena = Box::leak(Box::new(arena));
    KEPT.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(arena);
    arena
}

fn address<const N: usize>(slot: &LockedBytes<N>) -> usize {
    slot.as_array().as_ptr().addr()
}

#[test]
fn a_plan_rounds_lengths_to_the_slot_alignment_and_runs_to_pages() {
    let plan = Plan::new()
        .bytes::<32>(3)
        .bytes::<20>(2) // 20 rounds to 32: one count of 5
        .bytes::<2400>(1)
        .bytes::<64>(0); // a count of zero takes no run
    let layout = plan.layout(4096).expect("fits");
    let runs: Vec<(usize, usize, usize)> = layout
        .runs
        .iter()
        .map(|run| (run.stride, run.offset, run.count))
        .collect();
    assert_eq!(runs, vec![(32, 0, 5), (2400, 4096, 1)]);
    assert_eq!(layout.body_len, 8192);
}

#[test]
fn a_plan_too_long_to_map_is_refused_not_wrapped() {
    let plan = Plan::new().bytes::<4096>(usize::MAX);
    assert!(plan.layout(4096).is_none());
    assert!(plan.locked_len().is_none());
    let refused = Arena::new(&plan, OnRefusal::RunUnlocked).expect_err("cannot map");
    assert_eq!(refused.step, Step::Map);
    assert_eq!(refused.code, None);
    assert_eq!(refused.needed, None);

    // A slot index is a `u32`.
    let plan = Plan::new().bytes::<16>(usize::try_from(u64::from(u32::MAX) + 1).expect("64-bit"));
    assert!(plan.layout(4096).is_none());
}

#[test]
fn a_slot_starts_zero_and_is_wiped_when_dropped() {
    let arena = kept(&Plan::new().bytes::<32>(1), OnRefusal::RunUnlocked);
    let mut slot = arena.bytes::<32>().expect("planned");
    assert_eq!(slot.as_array(), &[0u8; 32]);
    slot.as_array_mut().fill(0xa5);
    let at = address(&slot);
    drop(slot);

    // The one slot is handed out again: the same bytes, now zero.
    let again = arena.bytes::<32>().expect("given back");
    assert_eq!(address(&again), at);
    assert_eq!(again.as_array(), &[0u8; 32]);
}

#[test]
fn a_full_length_is_all_held_and_an_unplanned_one_is_not_planned() {
    let arena = kept(&Plan::new().bytes::<64>(2), OnRefusal::RunUnlocked);
    let first = arena.bytes::<64>().expect("first");
    let second = arena.bytes::<64>().expect("second");
    assert_eq!(arena.bytes::<64>().map(drop), Err(Unavailable::AllHeld));
    assert_eq!(arena.bytes::<128>().map(drop), Err(Unavailable::NotPlanned));
    drop(first);
    let third = arena.bytes::<64>().expect("a slot was given back");
    drop((second, third));
}

#[test]
fn slots_are_aligned_apart_and_inside_the_body() {
    let arena = kept(
        &Plan::new().bytes::<48>(100).bytes::<16>(300),
        OnRefusal::RunUnlocked,
    );
    let wide: Vec<LockedBytes<48>> = (0..100).map(|_| arena.bytes().expect("planned")).collect();
    let narrow: Vec<LockedBytes<16>> = (0..300).map(|_| arena.bytes().expect("planned")).collect();
    let body = arena.mapping().body().as_ptr().addr();
    let end = body + arena.locked_len();

    let mut starts: Vec<(usize, usize)> = wide
        .iter()
        .map(|slot| (address(slot), 48))
        .chain(narrow.iter().map(|slot| (address(slot), 16)))
        .collect();
    starts.sort_unstable();
    for &(at, len) in &starts {
        assert_eq!(at % SLOT_ALIGN, 0, "aligned");
        assert!(at >= body && at + len <= end, "inside the body");
    }
    for pair in starts.windows(2) {
        assert!(pair[0].0 + pair[0].1 <= pair[1].0, "no two slots overlap");
    }
}

/// How many `Counted` values were dropped.
static DROPPED: AtomicUsize = AtomicUsize::new(0);

/// An inline value that counts its drops.
struct Counted {
    bytes: [u8; 40],
}

impl Drop for Counted {
    fn drop(&mut self) {
        DROPPED.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn a_held_value_is_written_in_place_dropped_once_and_wiped() {
    // `Counted` is 40 bytes; a 48-byte run holds it.
    let arena = kept(&Plan::new().values::<Counted>(1), OnRefusal::RunUnlocked);
    let mut held = arena.hold(Counted { bytes: [0; 40] }).expect("planned");
    held.bytes.fill(0x5a);
    let at = (&raw const *held).addr();
    assert_eq!(at % SLOT_ALIGN, 0);
    let before = DROPPED.load(Ordering::SeqCst);
    drop(held);
    assert_eq!(DROPPED.load(Ordering::SeqCst), before + 1);

    // The slot is the one 48-byte slot, and it is zero.
    let again = arena.bytes::<48>().expect("the slot was given back");
    assert_eq!(address(&again), at);
    assert_eq!(again.as_array(), &[0u8; 48]);
}

#[test]
fn the_receipt_signers_pattern_starts_empty_and_writes_in_place() {
    let arena = kept(
        &Plan::new().values::<Option<[u8; 64]>>(1),
        OnRefusal::RunUnlocked,
    );
    let mut held = arena.hold::<Option<[u8; 64]>>(None).expect("planned");
    assert!(held.is_none());
    let key = held.insert([0u8; 64]);
    key[0] = 7;
    assert_eq!(held.as_ref().map(|key| key[0]), Some(7));
}

#[test]
fn handles_cross_threads_and_slots_are_taken_and_given_back_concurrently() {
    let arena = kept(&Plan::new().bytes::<32>(8), OnRefusal::RunUnlocked);
    let threads: Vec<_> = (0u8..8)
        .map(|n| {
            std::thread::spawn(move || {
                for _ in 0..50 {
                    let mut slot = arena.bytes::<32>().expect("eight threads, eight slots");
                    slot.as_array_mut().fill(n);
                    assert!(
                        slot.as_array().iter().all(|byte| *byte == n),
                        "no other thread wrote it"
                    );
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("the thread ran");
    }
    let all: Vec<LockedBytes<32>> = (0..8)
        .map(|_| arena.bytes().expect("all given back"))
        .collect();
    assert!(all.iter().all(|slot| slot.as_array() == &[0u8; 32]));
}

#[test]
fn start_makes_one_arena_per_process() {
    let plan = Plan::new().bytes::<32>(1);
    let arena = start(&plan, OnRefusal::RunUnlocked).expect("the first start");
    assert!(core::ptr::eq(arena, crate::arena().expect("started")));
    assert_eq!(
        start(&plan, OnRefusal::RunUnlocked).map(drop),
        Err(StartError::AlreadyStarted)
    );
}

#[test]
fn debug_prints_no_byte_of_a_slot() {
    let arena = kept(
        &Plan::new().bytes::<16>(1).values::<[u8; 16]>(1),
        OnRefusal::RunUnlocked,
    );
    let mut slot = arena.bytes::<16>().expect("planned");
    slot.as_array_mut().fill(0x41);
    assert_eq!(format!("{slot:?}"), "LockedBytes<16>(..)");
    drop(slot);
    let held = arena.hold([0x41u8; 16]).expect("planned");
    assert_eq!(format!("{held:?}"), "Locked<16 bytes>(..)");
}

/// Linux: the kernel's own account of the arena's pages. The body is
/// locked (`lo`), kept out of a core dump (`dd`) and wiped in a forked
/// child (`wf`); each guard page has no access (`---p`).
#[cfg(all(target_os = "linux", not(miri)))]
#[test]
fn linux_reports_the_body_locked_marked_and_the_guards_inaccessible() {
    let arena = kept(&Plan::new().bytes::<4096>(2), OnRefusal::Refuse);
    assert_eq!(arena.protection(), Protection::Protected);
    let body = arena.mapping().body().as_ptr().addr();
    let (first, last, page) = arena.mapping().guards();

    let smaps = std::fs::read_to_string("/proc/self/smaps").expect("/proc/self/smaps");
    let regions = smaps_regions(&smaps);
    let find = |at: usize| {
        regions
            .iter()
            .find(|region| region.start <= at && at < region.end)
            .unwrap_or_else(|| panic!("no mapping holds {at:#x}"))
    };

    let body_region = find(body);
    assert!(
        body_region.end >= body + arena.locked_len(),
        "the body is one region"
    );
    for flag in ["lo", "dd", "wf"] {
        assert!(
            body_region.flags.iter().any(|f| f == flag),
            "the body's VmFlags lack {flag}: {:?}",
            body_region.flags
        );
    }
    for guard in [first, last] {
        let region = find(guard);
        assert_eq!(region.perms, "---p", "the guard at {guard:#x}");
        assert!(region.end >= guard + page);
    }
}

#[cfg(all(target_os = "linux", not(miri)))]
struct SmapsRegion {
    start: usize,
    end: usize,
    perms: String,
    flags: Vec<String>,
}

#[cfg(all(target_os = "linux", not(miri)))]
fn smaps_regions(smaps: &str) -> Vec<SmapsRegion> {
    let mut regions: Vec<SmapsRegion> = Vec::new();
    for line in smaps.lines() {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            if let Some(region) = regions.last_mut() {
                region.flags = flags.split_whitespace().map(str::to_owned).collect();
            }
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            continue;
        };
        regions.push(SmapsRegion {
            start,
            end,
            perms: perms.to_owned(),
            flags: Vec::new(),
        });
    }
    assert!(!regions.is_empty(), "smaps listed no mapping");
    regions
}

/// Unix: with a lock limit of zero the arena is refused at the lock, and a
/// desk wallet's arena runs unprotected and says why. The limit is lowered
/// in a child process, so no other test runs under it.
#[cfg(all(unix, not(miri)))]
#[test]
fn a_lock_the_limit_does_not_allow_is_refused() {
    let output = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args([
            "tests::child_under_a_lock_limit_of_zero",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ZERO_LIMIT_CHILD, "1")
        .output()
        .expect("the child runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    // A child whose filter matched no test also exits 0: the line naming
    // the child's own test is the proof it ran.
    assert!(
        stdout.contains("test tests::child_under_a_lock_limit_of_zero ... ok"),
        "the child test did not run: {stdout}"
    );
}

#[cfg(all(unix, not(miri)))]
const ZERO_LIMIT_CHILD: &str = "SHEKYL_LOCKED_PAGES_ZERO_LIMIT_CHILD";

/// The child of `a_lock_the_limit_does_not_allow_is_refused`. Without its
/// parent's mark it does nothing: it is not a test of its own.
#[cfg(all(unix, not(miri)))]
#[test]
#[ignore = "the child process of the lock-limit test; run by its parent"]
#[allow(unsafe_code)]
fn child_under_a_lock_limit_of_zero() {
    if std::env::var_os(ZERO_LIMIT_CHILD).is_none() {
        return;
    }
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: sets this child process's own lock limit from a struct it
    // reads.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const zero) };
    assert_eq!(set, 0, "the child lowered its lock limit");
    assert_eq!(lock_limit(), LockLimit::Bytes(0));

    let plan = Plan::new().bytes::<32>(1);
    let Err(refused) = Arena::new(&plan, OnRefusal::Refuse) else {
        panic!(
            "the lock was not refused at a limit of zero: the test runs as root or with \
             CAP_IPC_LOCK, and proves nothing there"
        );
    };
    assert_eq!(refused.step, Step::Lock);
    assert!(refused.code.is_some(), "the system's code is kept");
    assert_eq!(refused.limit, LockLimit::Bytes(0));
    assert_eq!(refused.needed, Some(page_size()));

    let arena = kept(&plan, OnRefusal::RunUnlocked);
    match arena.protection() {
        Protection::Unprotected(why) => assert_eq!(why.step, Step::Lock),
        Protection::Protected => panic!("an arena past the lock limit reported protected"),
    }
    // It still hands out slots.
    let slot = arena.bytes::<32>().expect("planned");
    assert_eq!(slot.as_array(), &[0u8; 32]);
}

/// Windows: the system's own account of the arena's pages. Each body page
/// is in the working set and locked; each guard page has no access.
#[cfg(all(windows, not(miri)))]
#[test]
#[allow(unsafe_code)]
fn windows_reports_the_body_locked_and_the_guards_inaccessible() {
    use windows_sys::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, PAGE_NOACCESS, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // The dump step reads this process's error mode and the host's
    // `LocalDumps` policy, which a test binary does not control (the child
    // test below reads those back). Every step before it must hold.
    let arena = kept(&Plan::new().bytes::<4096>(2), OnRefusal::RunUnlocked);
    assert!(
        matches!(
            arena.protection(),
            Protection::Protected
                | Protection::Unprotected(Refusal {
                    step: Step::ExcludeFromDump,
                    dump: Some(_),
                    ..
                })
        ),
        "the working set, the lock and the registration hold: {:?}",
        arena.protection()
    );
    assert!(
        arena.working_set_margin().is_some(),
        "the minimum the arena raised from is kept"
    );
    let (first, last, page) = arena.mapping().guards();
    let body = arena.mapping().body();

    let protect = |at: *const u8| {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: asks about an address of this process and writes the
        // struct it is given.
        let written = unsafe {
            VirtualQuery(
                at.cast(),
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        assert_ne!(written, 0, "VirtualQuery answered");
        info.Protect
    };
    assert_eq!(protect(core::ptr::without_provenance(first)), PAGE_NOACCESS);
    assert_eq!(protect(core::ptr::without_provenance(last)), PAGE_NOACCESS);
    assert_eq!(protect(body.as_ptr()), PAGE_READWRITE);

    let pages = arena.locked_len() / page;
    let mut infos: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = (0..pages)
        .map(|n| PSAPI_WORKING_SET_EX_INFORMATION {
            VirtualAddress: body.as_ptr().wrapping_add(n * page).cast(),
            ..Default::default()
        })
        .collect();
    let bytes = u32::try_from(size_of_val(infos.as_slice())).expect("a few pages");
    // SAFETY: asks about this process's own pages and writes the entries
    // it is given, `bytes` long.
    let ok = unsafe { QueryWorkingSetEx(GetCurrentProcess(), infos.as_mut_ptr().cast(), bytes) };
    assert_ne!(ok, 0, "QueryWorkingSetEx answered");
    for info in &infos {
        // SAFETY: every bit pattern of the union is a `usize`.
        let flags = unsafe { info.VirtualAttributes.Flags };
        assert_eq!(flags & 1, 1, "the page is in the working set");
        assert_eq!((flags >> 22) & 1, 1, "the page is locked");
    }
}

/// Windows: the dump step reads back the error mode `harden_process` sets
/// (`LS-Q5`). With the error mode cleared, the step fails as not hardened,
/// and the registration it still made is undone at the drop; once the
/// process hardens as `shekyl_process::start` does, the error mode no
/// longer fails it (the host's `LocalDumps` policy may; `dump_policy`'s
/// tests judge every policy). The modes are set in a child process, so no
/// other test runs under them.
#[cfg(all(windows, not(miri)))]
#[test]
fn windows_the_dump_step_reads_back_the_error_mode() {
    let output = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args([
            "tests::child_under_error_modes",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ERROR_MODE_CHILD, "1")
        .output()
        .expect("the child runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    // The child prints the policy it read, which `--nocapture` puts inside
    // its own `... ok` line; its last line and that print are the proof it
    // ran.
    assert!(
        stdout.contains("hardened; this host's LocalDumps policy:")
            && stdout.contains("test result: ok. 1 passed"),
        "the child test did not run: {stdout}"
    );
}

#[cfg(all(windows, not(miri)))]
const ERROR_MODE_CHILD: &str = "SHEKYL_LOCKED_PAGES_ERROR_MODE_CHILD";

/// The child of `windows_the_dump_step_reads_back_the_error_mode`. Without
/// its parent's mark it does nothing: it is not a test of its own.
#[cfg(all(windows, not(miri)))]
#[test]
#[ignore = "the child process of the Windows error-mode test; run by its parent"]
#[allow(unsafe_code)]
fn child_under_error_modes() {
    use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SetErrorMode};

    if std::env::var_os(ERROR_MODE_CHILD).is_none() {
        return;
    }
    // SAFETY: sets and reads this child process's own error mode.
    let cleared = unsafe {
        SetErrorMode(0);
        GetErrorMode()
    };
    assert_eq!(cleared, 0, "the child cleared its error mode");
    let not_hardened = Err(DumpCause::NotHardened { mode: 0 });
    assert_eq!(os::dump_decision(), not_hardened);
    let mut mapping = os::Mapping::map(os::Backing::Anonymous, 1).expect("maps");
    let failure = mapping
        .keep_out_of_dumps()
        .expect_err("a process that is not hardened is refused at the dump step");
    assert_eq!(failure.step, Step::ExcludeFromDump);
    assert_eq!(Err(failure.dump.expect("the cause is kept")), not_hardened);
    drop(mapping);

    shekyl_process::harden::harden_process().expect("the child hardens");
    let decided = os::dump_decision();
    assert!(
        !matches!(decided, Err(DumpCause::NotHardened { .. })),
        "a hardened process read back as not hardened: {decided:?}"
    );
    println!("hardened; this host's LocalDumps policy: {decided:?}");
}

/// A refusal's message names what failed; for a crash-dump policy, the key
/// and the fix in the program's own subkey (`LS-Q5`).
#[test]
fn a_refusals_message_names_the_key_and_the_fix() {
    let program = "shekyld.exe";
    let key = r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps";
    let refusal = |dump| Refusal {
        step: Step::ExcludeFromDump,
        code: None,
        limit: LockLimit::OwnToSet,
        needed: Some(4096),
        dump,
    };
    let fix = format!("Set DumpType to 1 (a minidump) in {key}\\{program}");
    let text = |refusal: Refusal| {
        let mut text = String::new();
        refusal.describe(&mut text, program).expect("writes");
        text
    };

    let global = text(refusal(Some(DumpCause::Captures {
        dump_type: 2,
        in_program_key: false,
    })));
    assert!(
        global.contains(&format!("{key} sets DumpType 2")),
        "{global}"
    );
    assert!(global.ends_with(&fix), "{global}");

    let own = text(refusal(Some(DumpCause::Captures {
        dump_type: 0,
        in_program_key: true,
    })));
    assert!(
        own.contains(&format!("{key}\\{program} sets DumpType 0")),
        "{own}"
    );
    assert!(own.ends_with(&fix), "{own}");

    // A key that cannot be opened: that key, and to make it readable,
    // nothing else (Rick, 2026-12-29).
    for (in_program_key, named) in [(false, key.to_owned()), (true, format!("{key}\\{program}"))] {
        let message = text(refusal(Some(DumpCause::KeyUnreadable {
            code: 5,
            in_program_key,
        })));
        assert_eq!(
            message,
            format!(
                "the crash-dump policy key {named} could not be opened (error 5). Make it readable"
            )
        );
    }

    // The global `DumpType` unreadable: the program's own overrides it, so
    // the fix is kept.
    let global_value = text(refusal(Some(DumpCause::ValueUnreadable {
        code: None,
        in_program_key: false,
    })));
    assert!(
        global_value.starts_with(&format!(
            "DumpType in the crash-dump policy key {key} could not be read (it is not a \
             four-byte REG_DWORD)"
        )),
        "{global_value}"
    );
    assert!(
        global_value.ends_with(&format!("as a REG_DWORD in {key}\\{program}")),
        "{global_value}"
    );

    // The program's own `DumpType` unreadable: only making it readable.
    let own_value = text(refusal(Some(DumpCause::ValueUnreadable {
        code: Some(13),
        in_program_key: true,
    })));
    assert_eq!(
        own_value,
        format!(
            "DumpType in the crash-dump policy key {key}\\{program} could not be read (error \
             13). Make it readable"
        )
    );

    let unnamed = text(refusal(Some(DumpCause::ProgramUnnamed)));
    assert_eq!(
        unnamed,
        format!(
            "this program's file name, which names its crash-dump policy key under {key}, \
             could not be read, so that policy could not be read"
        )
    );

    let unhardened = text(refusal(Some(DumpCause::NotHardened { mode: 0 })));
    assert!(unhardened.contains("error mode 0x0"), "{unhardened}");
    assert!(unhardened.contains("shekyl_process::start"), "{unhardened}");

    let lock = text(Refusal {
        step: Step::Lock,
        code: Some(12),
        limit: LockLimit::Bytes(0),
        needed: Some(4096),
        dump: None,
    });
    assert_eq!(
        lock,
        "the locked arena could not be set up: Lock failed (system code 12); lock limit \
         Bytes(0), 4096 bytes needed"
    );
}

/// macOS: the body is kept out of a core file only by a hard core limit of
/// zero, so an arena started with a core limit above zero reports itself
/// unprotected at that step, and one started at zero does not. The limits
/// are set in a child process, so no other test runs under them.
#[cfg(all(target_os = "macos", not(miri)))]
#[test]
fn macos_a_core_limit_above_zero_is_unprotected() {
    let output = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args([
            "tests::child_under_core_limits",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CORE_LIMIT_CHILD, "1")
        .output()
        .expect("the child runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("test tests::child_under_core_limits ... ok"),
        "the child test did not run: {stdout}"
    );
}

#[cfg(all(target_os = "macos", not(miri)))]
const CORE_LIMIT_CHILD: &str = "SHEKYL_LOCKED_PAGES_CORE_LIMIT_CHILD";

/// The child of `macos_a_core_limit_above_zero_is_unprotected`. Without its
/// parent's mark it does nothing: it is not a test of its own.
#[cfg(all(target_os = "macos", not(miri)))]
#[test]
#[ignore = "the child process of the macOS core-limit test; run by its parent"]
#[allow(unsafe_code)]
fn child_under_core_limits() {
    if std::env::var_os(CORE_LIMIT_CHILD).is_none() {
        return;
    }
    let set = |soft: libc::rlim_t, hard: libc::rlim_t| {
        let limit = libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        // SAFETY: sets this child process's own core limit from a struct it
        // reads.
        let set = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) };
        assert_eq!(set, 0, "the child set its core limit");
    };
    // The dump step itself, on a mapping of its own: the arena records only
    // the first step that fails, and on this host the lock may fail first.
    let dump_step = || {
        let mut mapping = os::Mapping::map(os::Backing::Anonymous, 1).expect("maps");
        mapping.keep_out_of_dumps().map_err(|failure| failure.step)
    };
    let plan = Plan::new().bytes::<32>(1);

    // A soft limit of zero under a hard limit above it can be raised again.
    set(0, 1 << 20);
    assert_eq!(dump_step(), Err(Step::ExcludeFromDump));
    assert!(
        matches!(
            kept(&plan, OnRefusal::RunUnlocked).protection(),
            Protection::Unprotected(_)
        ),
        "an arena with a hard core limit above zero reported protected"
    );

    // Soft and hard at zero, as `harden_process` sets them.
    set(0, 0);
    assert_eq!(dump_step(), Ok(()));
}
