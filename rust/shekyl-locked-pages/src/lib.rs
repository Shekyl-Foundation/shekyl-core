// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The locked arena: the one place in Shekyl that asks the operating system
//! to keep a secret's pages out of swap, out of a core dump and out of a
//! forked child (`docs/design/SECRET_STORAGE.md`, `LS-Q1`, `LS-Q2`).
//!
//! A process has one arena. It is sized once, at start, from a [`Plan`]
//! that counts every slot the process will hold: its fixed secrets, and for
//! each count the network drives, the cap on that count. [`start`] maps the
//! whole arena as one run of pages with a guard page at each end, locks it,
//! keeps it out of core dumps and wipes it in a forked child, and then never
//! maps, locks or grows anything again. An admission the plan did not count
//! room for is refused ([`Full`]); it is never met from memory the process
//! did not lock at start. What `start` returns, [`Started`], is the only way
//! to the arena, so nothing reserves a slot without it.
//!
//! A service that cannot lock its arena refuses to start
//! ([`OnRefusal::Refuse`]). A desk wallet runs without the lock
//! ([`OnRefusal::RunUnlocked`]) and reports, for as long as it is true,
//! that its secrets are not protected ([`Arena::protection`], `LS-Q3`).
//!
//! Slots are reached only through a [`Reservation`]: where a count enters
//! the process, the admitting code reserves one unit's [`Need`] with
//! [`Arena::reserve`], which can be refused ([`Full`]), and then draws the
//! unit's handles from it, which cannot fail. Handles are [`HeapSecret`] (a
//! fixed run of bytes) and [`Locked`] (a value of a type whose bytes are
//! all inline). A handle owns its slot: dropping it wipes the slot and
//! gives it back. The arena keeps no bookkeeping inside a slot; which slots
//! are free is recorded in ordinary memory outside the arena, and a free
//! slot holds zeros.
//!
//! A desk wallet started [`OnRefusal::RunUnlocked`] also holds the
//! [`Unprotected`] capability, and with it alone can call
//! [`Arena::reserve_or_unprotected`], which reserves a unit in ordinary
//! memory only when the arena refuses it.
//! Every such secret is counted in [`ordinary_memory_record`] for as long as
//! it lives (`LS-Q3`).
//!
//! **A forked child must exec or exit without touching any handle.** In a
//! child the arena's body is zeros (Linux, FreeBSD) or unmapped (macOS), so
//! a handle there refers to bytes that are no longer its value. Nothing in
//! the tree forks without an exec.
//!
//! **A program calls `shekyl_process::start` before [`start`].** On
//! Windows the arena's dump step reads back the error mode that hardening
//! sets, and refuses a process that is not hardened ([`DumpCause`],
//! `LS-Q5`).
//!
//! Every system call is in the `os` module, each item there allowing
//! `unsafe_code` for itself; the handles' pointer reads are in `slot`, item
//! by item (rule 145).

#![deny(unsafe_code)]

#[cfg(any(windows, test))]
mod dump_policy;
mod need;
mod os;
mod reserve;
mod slot;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};

pub use need::{Need, MAX_ENTRIES};
pub use reserve::{ordinary_memory_record, Full, Held, Reservation, Unprotected};
pub use slot::{HeapSecret, Locked};

use os::{Mapping, OsFailure};

/// Every slot starts at a multiple of this many bytes, so a value whose
/// alignment is at most this sits aligned in its slot. [`Locked`] refuses,
/// at compile time, a type whose alignment is more.
pub const SLOT_ALIGN: usize = 16;

/// A slot's length: a non-zero multiple of [`SLOT_ALIGN`] that
/// [`std::alloc::Layout`] accepts. Built only by [`Stride::of`], so a
/// length that does not fit is not a stride and never enters a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Stride(usize);

impl Stride {
    /// `len` rounded up to [`SLOT_ALIGN`], or `None` when that multiple is
    /// zero or does not fit a layout.
    pub(crate) const fn of(len: usize) -> Option<Self> {
        let Some(rounded) = os::round_up(len, SLOT_ALIGN) else {
            return None;
        };
        // `Layout` accepts a size that fits `isize`, and a slot of no bytes
        // holds nothing. A `usize` fits `isize` when its high bit is clear.
        let fits_layout = rounded >> (usize::BITS - 1) == 0;
        if rounded == 0 || !fits_layout {
            return None;
        }
        Some(Self(rounded))
    }

    /// The length in bytes.
    pub(crate) const fn get(self) -> usize {
        self.0
    }
}

/// The step of setting up the arena that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Mapping the arena's pages, or a plan whose length does not fit.
    Map,
    /// Taking every access from the guard pages at the arena's two ends.
    Guard,
    /// Raising the process's working-set minimum to hold the arena
    /// (Windows).
    WorkingSet,
    /// Locking the arena's pages out of swap.
    Lock,
    /// Keeping the arena's pages out of a core dump.
    ExcludeFromDump,
    /// Handing a forked child zeros, or nothing, in place of the arena.
    WipeInChildren,
}

/// The most this process may lock, as the system reported it when the
/// arena was set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockLimit {
    /// A limit in bytes (`RLIMIT_MEMLOCK` on Unix).
    Bytes(u64),
    /// No limit (`RLIM_INFINITY`).
    Unlimited,
    /// The process sets its own limit, by its working set (Windows).
    OwnToSet,
    /// The system would not say.
    Unreadable,
}

/// Why the arena is not protected: the step that failed, the system's code
/// for it, and what the arena needed against what the system allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The step that failed.
    pub step: Step,
    /// The system's code (`errno`, `GetLastError` or an `HRESULT`); `None`
    /// when no system call reported the failure, as for a plan too long to
    /// map.
    pub code: Option<i64>,
    /// The lock limit when the step failed.
    pub limit: LockLimit,
    /// The bytes the arena needed locked: its body, a whole number of
    /// pages. `None` when the plan's length does not fit.
    pub needed: Option<usize>,
    /// Why a crash could write the arena to disk, when that is what failed
    /// the dump step (Windows, `LS-Q5`); `None` for every other failure.
    pub dump: Option<DumpCause>,
}

/// The `LocalDumps` key a crash-dump policy is read from, under `HKLM` in
/// its 64-bit view (Windows).
pub(crate) const LOCAL_DUMPS: &str =
    r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps";

/// Why a crash on Windows could write the arena to disk (`LS-Q5`). The dump
/// step reads the controls that decide a dump at [`start`]; a policy set
/// later is not seen until the next start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DumpCause {
    /// The process is not hardened: the error mode `harden_process` sets
    /// (`SEM_FAILCRITICALERRORS`, `SEM_NOGPFAULTERRORBOX`,
    /// `SEM_NOOPENFILEERRORBOX`) does not read back, so a fault reaches
    /// Windows Error Reporting. `mode` is what was read. The program did not
    /// call `shekyl_process::start` before the arena's [`start`].
    NotHardened {
        /// The error mode read.
        mode: u32,
    },
    /// A `LocalDumps` policy would write a dump that holds the arena:
    /// `DumpType` 2 (a full dump), 0 (a custom dump), or a value this check
    /// does not know.
    Captures {
        /// The `DumpType` in force.
        dump_type: u32,
        /// Whether it is the program's own subkey's value, or the global
        /// one.
        in_program_key: bool,
    },
    /// A `LocalDumps` key exists but could not be opened: the global key,
    /// or the program's subkey. A key that cannot be read is taken to
    /// capture the arena, and the only fix is to make that key readable.
    KeyUnreadable {
        /// The registry's error code.
        code: i64,
        /// Whether it is the program's own subkey, or the global key.
        in_program_key: bool,
    },
    /// The `DumpType` in force could not be read: the registry's code, or
    /// `None` when it is not a four-byte `REG_DWORD`. It is taken to capture
    /// the arena.
    ValueUnreadable {
        /// The registry's error code.
        code: Option<i64>,
        /// Whether it is the program's own subkey's value, or the global
        /// one.
        in_program_key: bool,
    },
    /// The program's file name, which names its `LocalDumps` subkey, could
    /// not be read, so the subkey could not be. It is taken to capture the
    /// arena.
    ProgramUnnamed,
}

impl core::fmt::Display for Refusal {
    /// A service's refusal message: what failed, and for a crash-dump
    /// policy, the key and the fix (`LS-Q5`).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let program = program_file_name();
        self.describe(
            f,
            program.as_deref().unwrap_or("<this program's file name>"),
        )
    }
}

impl Refusal {
    /// The message, for a program whose file is `program`.
    fn describe(&self, f: &mut impl core::fmt::Write, program: &str) -> core::fmt::Result {
        match self.dump {
            Some(DumpCause::Captures {
                dump_type,
                in_program_key,
            }) => {
                let key = if in_program_key {
                    format!("HKLM\\{LOCAL_DUMPS}\\{program}")
                } else {
                    format!("HKLM\\{LOCAL_DUMPS}")
                };
                write!(
                    f,
                    "a crash-dump policy would write the locked arena to disk: {key} sets \
                     DumpType {dump_type}. Set DumpType to 1 (a minidump) in \
                     HKLM\\{LOCAL_DUMPS}\\{program}"
                )
            }
            Some(DumpCause::KeyUnreadable {
                code,
                in_program_key,
            }) => {
                let key = if in_program_key {
                    format!("HKLM\\{LOCAL_DUMPS}\\{program}")
                } else {
                    format!("HKLM\\{LOCAL_DUMPS}")
                };
                write!(
                    f,
                    "the crash-dump policy key {key} could not be opened (error {code}). Make \
                     it readable"
                )
            }
            Some(DumpCause::ValueUnreadable {
                code,
                in_program_key,
            }) => {
                let key = if in_program_key {
                    format!("HKLM\\{LOCAL_DUMPS}\\{program}")
                } else {
                    format!("HKLM\\{LOCAL_DUMPS}")
                };
                write!(
                    f,
                    "DumpType in the crash-dump policy key {key} could not be read"
                )?;
                match code {
                    Some(code) => write!(f, " (error {code})")?,
                    None => write!(f, " (it is not a four-byte REG_DWORD)")?,
                }
                if in_program_key {
                    write!(f, ". Make it readable")
                } else {
                    // The program's own `DumpType` overrides the global one.
                    write!(
                        f,
                        ". Make it readable, or set DumpType to 1 (a minidump) as a REG_DWORD \
                         in HKLM\\{LOCAL_DUMPS}\\{program}"
                    )
                }
            }
            Some(DumpCause::ProgramUnnamed) => write!(
                f,
                "this program's file name, which names its crash-dump policy key under \
                 HKLM\\{LOCAL_DUMPS}, could not be read, so that policy could not be read"
            ),
            Some(DumpCause::NotHardened { mode }) => write!(
                f,
                "the process is not hardened (error mode {mode:#x}), so a fault would reach \
                 Windows Error Reporting: the program must call shekyl_process::start before \
                 it starts the locked arena"
            ),
            None => {
                write!(
                    f,
                    "the locked arena could not be set up: {:?} failed",
                    self.step
                )?;
                if let Some(code) = self.code {
                    write!(f, " (system code {code})")?;
                }
                write!(f, "; lock limit {:?}", self.limit)?;
                if let Some(needed) = self.needed {
                    write!(f, ", {needed} bytes needed")?;
                }
                Ok(())
            }
        }
    }
}

/// The program's file name, which names its `LocalDumps` subkey on Windows;
/// `None` when the system will not say.
pub(crate) fn program_file_name() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.file_name()?.to_str()?.to_owned())
}

/// What [`start`] does when the arena cannot be locked, kept out of a core
/// dump, or wiped in a forked child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnRefusal {
    /// Refuse: [`start`] returns the refusal and the process does not
    /// start. Every service.
    Refuse,
    /// Run with the arena unprotected, and say so in
    /// [`Arena::protection`] for as long as the process runs. The desk
    /// wallet only (`LS-Q3`).
    RunUnlocked,
}

/// Whether the arena's pages are protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// Locked out of swap, kept out of a core dump where the system has a
    /// per-page mark, and wiped in a forked child where the system forks.
    Protected,
    /// A step failed under [`OnRefusal::RunUnlocked`]; the refusal is the
    /// first step that failed. Every step after it was still tried.
    Unprotected(Refusal),
}

/// Why [`start`] did not return an arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    /// This process's arena was already started; there is one per process.
    AlreadyStarted,
    /// The arena could not be set up. Under [`OnRefusal::Refuse`] any step;
    /// under [`OnRefusal::RunUnlocked`] only the mapping itself.
    Refused(Refusal),
}

/// The slots a process will hold, counted before the arena exists.
///
/// A plan is only a sum of units: [`Plan::need`] counts one [`Need`]
/// `units` times. A length is rounded in the `Need`, so two types that
/// round to the same slot share one count, and a length that does not fit
/// a slot never becomes a count. Each count is a cap: a slot past it is
/// refused, never mapped later.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Slot length to the number of slots. A count that would pass `usize`
    /// saturates, and a saturated plan's length does not fit, so it is
    /// refused at [`start`] ([`Step::Map`]).
    counts: BTreeMap<Stride, usize>,
}

impl Plan {
    /// A plan with no slots.
    pub fn new() -> Self {
        Self::default()
    }

    /// Count `units` of `need`: each of its slots, times `units`. A fixed
    /// unit is counted once; a unit the network drives is counted at its
    /// cap (`LS-Q12`). This is the only way a length enters a plan.
    #[must_use]
    pub fn need(mut self, need: &Need, units: usize) -> Self {
        for entry in need.entries() {
            self = self.counted(entry.stride, entry.count.saturating_mul(units));
        }
        self
    }

    fn counted(mut self, stride: Stride, count: usize) -> Self {
        let held = self.counts.entry(stride).or_insert(0);
        *held = held.saturating_add(count);
        self
    }

    /// The bytes this plan locks on this system: its slots, each length's
    /// run rounded up to whole pages. `None` when it does not fit `usize`,
    /// or when the system will not say its page length. The guard pages
    /// are mapped but never locked, so they are not counted.
    pub fn locked_len(&self) -> Option<usize> {
        self.layout(os::page_size()?).map(|layout| layout.body_len)
    }

    /// Where each length's run of slots starts, and the body's length.
    fn layout(&self, page: usize) -> Option<Layout> {
        let mut runs = Vec::with_capacity(self.counts.len());
        let mut at = 0usize;
        for (&stride, &count) in &self.counts {
            if count == 0 {
                continue;
            }
            // A slot's index is a [`SlotIndex`], so a count that does not
            // fit one is a plan that does not fit.
            let count = SlotCount::from_usize(count)?;
            let len = stride.get().checked_mul(count.as_usize())?;
            runs.push(Run {
                stride,
                offset: at,
                count,
            });
            at = at.checked_add(os::round_up(len, page)?)?;
        }
        Some(Layout { runs, body_len: at })
    }
}

/// A `u32` widened to a `usize`. Every host Shekyl builds for has a
/// `usize` at least this wide; a narrower host cannot build the arena.
fn usize_from_slot(n: u32) -> usize {
    usize::try_from(n).expect("a slot index fits a usize")
}

/// Which length's run a slot belongs to. Not a [`SlotIndex`]: a class
/// names a run, and an index names one slot of that run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClassIndex(usize);

impl ClassIndex {
    fn as_usize(self) -> usize {
        self.0
    }
}

/// One slot's place in its run. Not a [`SlotCount`]: an index names one
/// slot, and a count says how many the run holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SlotIndex(u32);

impl SlotIndex {
    fn as_usize(self) -> usize {
        usize_from_slot(self.0)
    }
}

/// How many slots a run holds. Every index of the run is a [`SlotIndex`],
/// so a count that does not fit is refused by [`Plan::layout`] and never
/// becomes a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotCount(u32);

impl SlotCount {
    fn from_usize(count: usize) -> Option<Self> {
        u32::try_from(count).ok().map(Self)
    }

    fn as_usize(self) -> usize {
        usize_from_slot(self.0)
    }

    /// `0..self`, highest first, so the free list hands out the lowest.
    fn indices_highest_first(self) -> impl Iterator<Item = SlotIndex> {
        (0..self.0).rev().map(SlotIndex)
    }
}

/// One length's run of slots inside the body.
#[derive(Clone, Copy, Debug)]
struct Run {
    stride: Stride,
    offset: usize,
    count: SlotCount,
}

#[derive(Debug)]
struct Layout {
    runs: Vec<Run>,
    body_len: usize,
}

/// One length's run in a live arena. The free indices of every run live
/// together in [`FreeLists`]: an admission takes every length or none, so
/// the lists are one resource and one lock.
struct Class {
    run: Run,
}

/// The free slots of every class, parallel to [`Arena`]'s classes. Each
/// list was allocated at start with room for every slot of its run, so
/// giving one back never allocates.
struct FreeLists {
    by_class: Vec<Vec<SlotIndex>>,
}

impl FreeLists {
    /// One list per run, highest index first, so a pop hands out the lowest
    /// while nothing has been given back.
    fn from_runs(runs: &[Run]) -> Self {
        let by_class = runs
            .iter()
            .map(|run| {
                let mut free = Vec::with_capacity(run.count.as_usize());
                free.extend(run.count.indices_highest_first());
                free
            })
            .collect();
        Self { by_class }
    }

    fn count(&self, class: ClassIndex) -> usize {
        self.by_class[class.as_usize()].len()
    }

    /// Take `count` slots of `class`. The caller has just seen at least
    /// `count` free under this same borrow.
    ///
    /// The returned list is `count` pops of the free list: drawing from its
    /// end continues in that order. It is the lowest indices only while
    /// nothing has been given back.
    ///
    /// # Panics
    ///
    /// When fewer than `count` are free. A short take would be an admission
    /// that reported success and held less than the unit's need.
    fn take(&mut self, class: ClassIndex, count: usize) -> Vec<SlotIndex> {
        let free = &mut self.by_class[class.as_usize()];
        let from = free
            .len()
            .checked_sub(count)
            .expect("admission takes only slots it just saw free");
        free.split_off(from)
    }

    fn give(&mut self, class: ClassIndex, index: SlotIndex) {
        self.by_class[class.as_usize()].push(index);
    }

    fn give_all(&mut self, class: ClassIndex, slots: impl IntoIterator<Item = SlotIndex>) {
        self.by_class[class.as_usize()].extend(slots);
    }
}

/// The process's locked memory. See the crate's documentation.
pub struct Arena {
    mapping: Mapping,
    classes: Vec<Class>,
    protection: Protection,
    /// The working-set minimum the arena's was added to (Windows).
    margin: Option<usize>,
    /// The free slots of every class. Held across an admission's check and
    /// its take, so two admissions at once are each whole or refused, and
    /// across giving slots back.
    free: Mutex<FreeLists>,
}

impl core::fmt::Debug for Arena {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Arena")
            .field("locked_len", &self.mapping.body_len())
            .field("protection", &self.protection)
            .field("margin", &self.margin)
            .finish_non_exhaustive()
    }
}

/// The process's one arena, once [`start`] has made it.
static ARENA: OnceLock<Arena> = OnceLock::new();

/// The desk wallet's capability, once [`start`] has made it under
/// [`OnRefusal::RunUnlocked`].
static UNPROTECTED: OnceLock<Unprotected> = OnceLock::new();

/// What [`start`] made: the process's arena and, in a process started
/// [`OnRefusal::RunUnlocked`], the [`Unprotected`] capability.
#[derive(Clone, Copy, Debug)]
pub struct Started {
    arena: &'static Arena,
    unprotected: Option<&'static Unprotected>,
}

impl Started {
    /// The process's arena.
    #[must_use]
    pub fn arena(&self) -> &'static Arena {
        self.arena
    }

    /// The capability to hold a secret in ordinary memory: `Some` in a
    /// process started [`OnRefusal::RunUnlocked`] (the desk wallet), whether
    /// or not its arena locked, and `None` in every service.
    #[must_use]
    pub fn unprotected(&self) -> Option<&'static Unprotected> {
        self.unprotected
    }
}

/// Held across [`start`], so two calls cannot both make an arena.
static STARTING: Mutex<()> = Mutex::new(());

/// Held while an arena reads and raises the process's working set
/// (Windows), so two arenas made at once (the crate's tests) each add their
/// own length to what the other set.
static WORKING_SET: Mutex<()> = Mutex::new(());

/// Make this process's arena from `plan`, once, and under
/// [`OnRefusal::RunUnlocked`] the [`Unprotected`] capability with it.
///
/// # Errors
///
/// [`StartError::AlreadyStarted`] on a second call, and
/// [`StartError::Refused`] when the arena could not be set up (see
/// [`OnRefusal`]).
pub fn start(plan: &Plan, on_refusal: OnRefusal) -> Result<Started, StartError> {
    let _starting = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
    if ARENA.get().is_some() {
        return Err(StartError::AlreadyStarted);
    }
    let arena = Arena::new(plan, on_refusal).map_err(StartError::Refused)?;
    // `STARTING` is held and the cell was empty, so this sets it.
    let arena = ARENA.get_or_init(|| arena);
    let unprotected = match on_refusal {
        OnRefusal::Refuse => None,
        OnRefusal::RunUnlocked => Some(UNPROTECTED.get_or_init(Unprotected::new)),
    };
    Ok(Started { arena, unprotected })
}

/// The system's page length, in bytes: 4 KiB on most hosts, 16 KiB on
/// Apple silicon. `None` when the system will not say. A mapping then
/// refuses ([`Step::Map`]) rather than assume a length.
pub fn page_size() -> Option<usize> {
    os::page_size()
}

/// The most this process may lock, as the system reports it now.
pub fn lock_limit() -> LockLimit {
    os::lock_limit()
}

impl Arena {
    /// Map, lock and mark the whole arena. The process's arena is made by
    /// [`start`]; the crate's tests make others.
    fn new(plan: &Plan, on_refusal: OnRefusal) -> Result<Self, Refusal> {
        let Some(page) = os::page_size() else {
            return Err(refusal(OsFailure::no_code(Step::Map), None));
        };
        let Some(layout) = plan.layout(page) else {
            return Err(refusal(OsFailure::no_code(Step::Map), None));
        };
        let needed = Some(layout.body_len);
        let mut mapping =
            Mapping::map(layout.body_len).map_err(|failure| refusal(failure, needed))?;
        // `map` rounds the body up to a page; with no slots, it is one page.
        let needed = Some(mapping.body_len());

        let mut first = None;
        let mut margin = None;
        let mut step = |result: Result<(), OsFailure>| -> Result<(), Refusal> {
            if let Err(failure) = result {
                let refused = refusal(failure, needed);
                match on_refusal {
                    OnRefusal::Refuse => return Err(refused),
                    OnRefusal::RunUnlocked => {
                        first.get_or_insert(refused);
                    }
                }
            }
            Ok(())
        };
        step(raise_working_set(mapping.body_len()).map(|raised_from| margin = raised_from))?;
        step(mapping.lock())?;
        step(mapping.keep_out_of_dumps())?;
        step(mapping.wipe_in_children())?;
        let protection = first.map_or(Protection::Protected, Protection::Unprotected);

        let free = FreeLists::from_runs(&layout.runs);
        let classes = layout.runs.into_iter().map(|run| Class { run }).collect();
        Ok(Self {
            mapping,
            classes,
            protection,
            margin,
            free: Mutex::new(free),
        })
    }

    /// Whether the arena's pages are protected; a desk wallet shows
    /// [`Protection::Unprotected`] in its status read for as long as it
    /// runs (`LS-Q3`).
    pub fn protection(&self) -> Protection {
        self.protection
    }

    /// The margin the arena's working-set minimum was raised over: the
    /// process's own minimum before the arena (Windows, `LS-Q5`). `None`
    /// where there is no working set, or the raise failed.
    pub fn working_set_margin(&self) -> Option<usize> {
        self.margin
    }

    /// The bytes the arena holds locked: its body, a whole number of pages.
    pub fn locked_len(&self) -> usize {
        self.mapping.body_len()
    }

    /// Reserve every slot one unit of `need` holds, or none: the admission
    /// step (`LS-Q11`). Handles are then drawn from the reservation, and
    /// cannot fail; what it does not draw goes back when it is dropped.
    ///
    /// # Errors
    ///
    /// [`Full`] when some length the unit needs has fewer slots free than
    /// it needs, or the plan counted none. The arena never meets a unit
    /// from other memory; a desk wallet may then reserve it in ordinary
    /// memory with its [`Unprotected`] capability.
    pub fn reserve(&'static self, need: &Need) -> Result<Reservation, Full> {
        let mut lists = self.free.lock().unwrap_or_else(PoisonError::into_inner);
        Reservation::from_lists(self, &mut lists, need)
    }

    /// Reserve one unit of `need` in the arena, or, only when the arena
    /// refuses it, in ordinary heap memory: the desk wallet's admission
    /// (`LS-Q3`, Rick, 2027-01-01). It takes the [`Unprotected`] capability,
    /// which only a process started [`OnRefusal::RunUnlocked`] holds, so a
    /// service has no call that reaches ordinary memory. It cannot be
    /// refused. With room free the slots come from the arena and nothing is
    /// recorded; past the arena, each handle drawn is in
    /// [`ordinary_memory_record`] for as long as it lives.
    #[must_use]
    pub fn reserve_or_unprotected(
        &'static self,
        need: &Need,
        _capability: &Unprotected,
    ) -> Reservation {
        self.reserve(need)
            .unwrap_or_else(|_| Reservation::ordinary(need))
    }

    /// The class of slots `stride` long, if the plan counted any.
    fn class_of(&self, stride: Stride) -> Option<ClassIndex> {
        self.classes
            .iter()
            .position(|class| class.run.stride == stride)
            .map(ClassIndex)
    }

    /// How many slots of `class` are free. The tests read it; an admission
    /// counts under the lock it already holds.
    #[cfg(test)]
    fn free_count(&self, class: ClassIndex) -> usize {
        self.free
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .count(class)
    }

    /// How many slots of `class` the plan counted.
    fn planned_count(&self, class: ClassIndex) -> usize {
        self.classes[class.as_usize()].run.count.as_usize()
    }

    /// The address of a slot. `class` and `index` came from a reservation,
    /// which took them from [`FreeLists::take`], so the slot is inside the
    /// body.
    fn slot_address(&self, class: ClassIndex, index: SlotIndex) -> core::ptr::NonNull<u8> {
        let run = self.classes[class.as_usize()].run;
        let stride = run.stride.get();
        let at = index
            .as_usize()
            .checked_mul(stride)
            .and_then(|by| run.offset.checked_add(by))
            .and_then(|offset| self.mapping.at(offset, stride));
        // `layout` placed every slot of every run inside the body, and
        // `FreeLists::take` hands out only indices below the run's count,
        // so `at` is always `Some`. Anything else is a bug in this crate,
        // not a state a caller can reach.
        at.unwrap_or_else(|| unreachable!("a slot the arena handed out lies inside its body"))
    }

    /// The length of a slot of `class`.
    fn slot_len(&self, class: ClassIndex) -> Stride {
        self.classes[class.as_usize()].run.stride
    }

    /// Give a wiped slot back.
    fn give_back(&self, class: ClassIndex, index: SlotIndex) {
        self.free
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .give(class, index);
    }

    /// Give back the slots a reservation did not draw, under one lock. They
    /// were never written, so they still hold zeros.
    fn give_back_undrawn(&self, held: impl IntoIterator<Item = (ClassIndex, Vec<SlotIndex>)>) {
        let mut lists = self.free.lock().unwrap_or_else(PoisonError::into_inner);
        for (class, slots) in held {
            lists.give_all(class, slots);
        }
    }

    /// The protections the system reports for the arena, for the tests.
    #[cfg(test)]
    fn mapping(&self) -> &Mapping {
        &self.mapping
    }
}

fn refusal(failure: OsFailure, needed: Option<usize>) -> Refusal {
    Refusal {
        step: failure.step,
        code: failure.code,
        limit: os::lock_limit(),
        needed,
        dump: failure.dump,
    }
}

/// On Windows, raise the working-set minimum by the arena's length before
/// locking it: `VirtualLock` locks at most the minimum, less a few pages.
/// The new minimum is the process's minimum before the arena (the margin
/// `LS-Q5` names) plus the arena's length; the maximum is raised to match
/// when it is lower. Returns the minimum it raised from, kept as
/// [`Arena::working_set_margin`] so each run states its margin. Elsewhere
/// there is no working set to raise, and it returns `None`.
fn raise_working_set(len: usize) -> Result<Option<usize>, OsFailure> {
    let _held = WORKING_SET.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(current) = os::working_set() else {
        return Ok(None);
    };
    let (before, max) = current?;
    let min = before
        .checked_add(len)
        .ok_or(OsFailure::no_code(Step::WorkingSet))?;
    os::set_working_set(min, max.max(min))?;
    Ok(Some(before))
}
