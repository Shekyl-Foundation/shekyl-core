// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The timing engine from `P2P_TIMING_ENGINE.md`.
//!
//! The core stores wake hints ordered by time and hands back the ones that
//! are due. A newer arming drops the older one by generation. The clock is
//! passed in. [`EngineService`] is the thread around that core: homes send
//! commands and never wait for them to be applied.
//!
//! A [`Tick`] is nanoseconds since the clock's origin. [`MonotonicClock`] is
//! the production clock, one origin for the whole process. [`ManualClock`]
//! is the one tests move by hand.
//!
//! A tick counts awake time. [`Asleep`] is the other half: how long the
//! machine has slept since the origin. A span that must count a sleep (the
//! age of a fact someone else's clock is ageing) adds the sleep between its
//! two ends to the ticks between them.

#![deny(unsafe_code)]

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Nanoseconds since the clock's origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tick(u64);

impl Tick {
    pub const fn new(nanos: u64) -> Self {
        Self(nanos)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    fn saturating_since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// An instant a [`Clock`] read, and nothing else can make.
///
/// A [`Tick`] can be built from any number, so two of them say nothing
/// about whether they are comparable. This one is minted only by
/// [`Clock::stamp`], and only this crate's two clocks implement
/// [`Clock`]. Every [`MonotonicClock`] in a process reads from the one
/// process origin, so a stamp the dialer takes and one the Tor supervisor
/// takes are on one timeline whichever clock each was handed
/// (`DIALER_OUTAGE_EVIDENCE.md` §6.1). A [`ManualClock`] keeps its own
/// time, for tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stamp(Tick);

impl Stamp {
    /// The instant, as the clock's tick.
    pub const fn tick(self) -> Tick {
        self.0
    }
}

/// How long the machine has been asleep since the clock's origin, in
/// nanoseconds: what a [`Tick`] leaves out.
///
/// It only grows. A reading says nothing by itself; two of them give the
/// sleep between the moments they were read ([`Self::since`]). Minted by
/// [`Clock::asleep`]; [`Self::NONE`] is the reading of a machine that has
/// not slept, for a caller with no clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Asleep(u64);

impl Asleep {
    /// No sleep since the origin.
    pub const NONE: Self = Self(0);

    /// The total, in nanoseconds.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Nanoseconds slept between `earlier` and this reading. Zero when
    /// `earlier` is the later one.
    pub const fn since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

mod sealed {
    /// Only this crate's clocks are clocks: a [`super::Stamp`] is then
    /// always one a real clock read.
    pub trait Sealed {}
    impl Sealed for super::ManualClock {}
    impl Sealed for super::MonotonicClock {}
}

/// Something that can say what time it is.
///
/// `wait_for` is how the service thread sleeps. `set_now` is how a test
/// moves a hand clock. A clock that advances by itself ignores `set_now`.
/// Sealed: [`ManualClock`] and [`MonotonicClock`] are the clocks.
pub trait Clock: sealed::Sealed {
    fn now(&self) -> Tick;

    /// [`Self::now`], as an instant only a clock can mint.
    fn stamp(&self) -> Stamp {
        Stamp(self.now())
    }

    /// How long the machine has slept since this clock's origin.
    fn asleep(&self) -> Asleep;

    /// How long to sleep before `deadline`.
    ///
    /// `Some(Duration::ZERO)` means the deadline is already due.
    /// `Some(wait)` means this clock moves by itself. `None` means it does
    /// not: block until the next command.
    fn wait_for(&self, deadline: Tick) -> Option<Duration>;

    fn set_now(&self, now: Tick) {
        let _ = now;
    }
}

/// A clock the test moves by hand. Not behind a cargo feature.
///
/// A clone shares the instant. Homes and the engine read the same one.
#[derive(Clone, Debug)]
pub struct ManualClock {
    now: Arc<AtomicU64>,
    asleep: Arc<AtomicU64>,
}

impl ManualClock {
    pub fn new(now: Tick) -> Self {
        Self {
            now: Arc::new(AtomicU64::new(now.get())),
            asleep: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn set(&self, now: Tick) {
        self.set_now(now);
    }

    /// The machine slept for `nanos`: the tick stays where it is, as it
    /// does across a real sleep.
    pub fn sleep(&self, nanos: u64) {
        let total = self.asleep.load(Ordering::Acquire);
        self.asleep
            .store(total.saturating_add(nanos), Ordering::Release);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Tick {
        Tick::new(self.now.load(Ordering::Acquire))
    }

    fn asleep(&self) -> Asleep {
        Asleep(self.asleep.load(Ordering::Acquire))
    }

    fn wait_for(&self, deadline: Tick) -> Option<Duration> {
        if deadline.get() <= self.now().get() {
            Some(Duration::ZERO)
        } else {
            None
        }
    }

    fn set_now(&self, now: Tick) {
        self.now.store(now.get(), Ordering::Release);
    }
}

/// The process origin every [`MonotonicClock`] measures from: the first
/// reading any of them took.
static PROCESS_ORIGIN: OnceLock<Origin> = OnceLock::new();

/// The largest sleep total any [`MonotonicClock`] has read, so a reading
/// never goes back ([`MonotonicClock::asleep`]).
static ASLEEP: AtomicU64 = AtomicU64::new(0);

/// The process origin, read once on both sources.
#[derive(Debug)]
struct Origin {
    /// The source that counts a sleep. Read first: see
    /// [`MonotonicClock::asleep`].
    through: through::Reading,
    awake: source::Reading,
}

impl Origin {
    fn now() -> Self {
        let through = through::Reading::now();
        Self {
            through,
            awake: source::Reading::now(),
        }
    }
}

/// Production clock. Every instance reads the one process origin, so two
/// clocks built at different times give comparable ticks; the instance
/// holds no time of its own.
///
/// It counts awake time: it does not advance while the machine is
/// suspended, so a deadline is not late by the time the machine spent
/// suspended, and a span it measures leaves the sleep out. On Linux it is
/// `Instant`, which is `CLOCK_MONOTONIC`; on macOS it is `Instant`, which is
/// `CLOCK_UPTIME_RAW`. On Windows `Instant` counts through every sleep, so
/// the clock reads the unbiased interrupt time instead, which leaves out S3
/// sleep and hibernation. Of a Modern Standby (S0 low-power idle, the only
/// sleep most current Windows laptops offer) it leaves out most of the time
/// in DRIPS, the deep idle, and counts the active time
/// (`TOR_SUPERVISOR.md` §10, `TSR-M8`). A process frozen across a standby
/// finds its deadlines late at the wake by the active time, and the Tor
/// supervisor's resume check reads that as a wake once it passes 10 s.
#[derive(Clone, Debug)]
pub struct MonotonicClock {
    origin: &'static Origin,
}

impl MonotonicClock {
    pub fn new() -> Self {
        Self {
            origin: PROCESS_ORIGIN.get_or_init(Origin::now),
        }
    }
}

/// The source that counts a sleep, one per platform. Each is the clock the
/// platform documents, or was measured, to keep counting while the machine
/// is suspended:
///
/// - **Linux:** `CLOCK_BOOTTIME`, "identical to `CLOCK_MONOTONIC`, except
///   that it also includes any time that the system is suspended"
///   (`clock_gettime(2)`).
/// - **macOS:** `CLOCK_MONOTONIC`, which "will continue to increment while
///   the system is asleep" (`clock_gettime(3)`); `Instant` there is
///   `CLOCK_UPTIME_RAW`, which does not.
/// - **Windows:** `Instant`, which counts through S3 sleep, hibernation and
///   Modern Standby (`TOR_SUPERVISOR.md` §10, `TSR-M8`, measured).
/// - **Elsewhere on Unix:** `CLOCK_MONOTONIC`. On FreeBSD it "increments in
///   SI seconds, even while the system is suspended" (`clock_gettime(2)`),
///   and `Instant` reads the same clock there, so the tick already counts
///   the sleep and [`Asleep`] stays at nothing.
mod through {
    /// A reading of the sleep-counting source.
    #[cfg(unix)]
    #[derive(Debug)]
    pub(super) struct Reading(rustix::time::Timespec);

    #[cfg(unix)]
    impl Reading {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const CLOCK: rustix::time::ClockId = rustix::time::ClockId::Boottime;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const CLOCK: rustix::time::ClockId = rustix::time::ClockId::Monotonic;

        pub(super) fn now() -> Self {
            Self(rustix::time::clock_gettime(Self::CLOCK))
        }

        /// Nanoseconds since this reading, the machine's sleep included.
        pub(super) fn elapsed_nanos(&self) -> u64 {
            let now = rustix::time::clock_gettime(Self::CLOCK);
            let whole = i128::from(now.tv_sec) - i128::from(self.0.tv_sec);
            let part = i128::from(now.tv_nsec) - i128::from(self.0.tv_nsec);
            let nanos = whole.saturating_mul(1_000_000_000).saturating_add(part);
            u64::try_from(nanos.max(0)).unwrap_or(u64::MAX)
        }
    }

    /// A reading of the sleep-counting source.
    #[cfg(not(unix))]
    #[derive(Debug)]
    pub(super) struct Reading(std::time::Instant);

    #[cfg(not(unix))]
    impl Reading {
        pub(super) fn now() -> Self {
            Self(std::time::Instant::now())
        }

        /// Nanoseconds since this reading, the machine's sleep included.
        pub(super) fn elapsed_nanos(&self) -> u64 {
            u64::try_from(self.0.elapsed().as_nanos()).unwrap_or(u64::MAX)
        }
    }
}

/// The awake-time source, one per platform.
mod source {
    /// A reading of the awake-time source.
    #[cfg(not(windows))]
    #[derive(Debug)]
    pub(super) struct Reading(std::time::Instant);

    #[cfg(not(windows))]
    impl Reading {
        pub(super) fn now() -> Self {
            Self(std::time::Instant::now())
        }

        /// Nanoseconds of awake time since this reading.
        pub(super) fn elapsed_nanos(&self) -> u64 {
            u64::try_from(self.0.elapsed().as_nanos()).unwrap_or(u64::MAX)
        }
    }

    /// A reading of the unbiased interrupt time, in 100 ns units. The count
    /// leaves out S3 sleep and hibernation, and most of a Modern Standby's
    /// time in DRIPS; it counts the standby's active time. The precise call
    /// reads the timer hardware, so a short span keeps its resolution where
    /// the plain call moves only at each clock tick (0.5 to 15.6 ms). It
    /// needs Windows 10 or Windows Server 2016, which every Shekyl Windows
    /// build already does: Rust's `x86_64-pc-windows-msvc` target supports
    /// nothing older since 1.78, and the workspace pins 1.97.1.
    #[cfg(windows)]
    #[derive(Debug)]
    pub(super) struct Reading(u64);

    #[cfg(windows)]
    impl Reading {
        pub(super) fn now() -> Self {
            Self(unbiased_interrupt_time())
        }

        /// Nanoseconds of awake time since this reading.
        pub(super) fn elapsed_nanos(&self) -> u64 {
            unbiased_interrupt_time()
                .saturating_sub(self.0)
                .saturating_mul(100)
        }

        /// The unbiased units stored at this reading. The Windows clock
        /// test reads them, so an origin that is an `Instant` does not
        /// compile: an `Instant` has no unbiased units.
        #[cfg(test)]
        pub(super) fn units(&self) -> u64 {
            self.0
        }
    }

    /// The unbiased interrupt time, in 100 ns units.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub(super) fn unbiased_interrupt_time() -> u64 {
        let mut units = 0u64;
        // SAFETY: the call writes one `u64` through the pointer, which is a
        // live, aligned local; it has no other effect and cannot fail
        // (`QueryUnbiasedInterruptTimePrecise` returns nothing).
        unsafe {
            windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTimePrecise(
                &raw mut units,
            );
        }
        units
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    fn now(&self) -> Tick {
        Tick(self.origin.awake.elapsed_nanos())
    }

    /// The sleep-counting source's time since the origin, less the awake
    /// source's. The sleep-counting source is read first, here and at the
    /// origin, so the gap between the two reads only ever makes the
    /// difference smaller; and the largest total read so far is kept, so a
    /// reading never goes back. What is left is the gap between the
    /// origin's two reads, a constant, and it leaves with the subtraction
    /// in [`Asleep::since`].
    fn asleep(&self) -> Asleep {
        let through = self.origin.through.elapsed_nanos();
        let awake = self.origin.awake.elapsed_nanos();
        let total = through.saturating_sub(awake);
        Asleep(ASLEEP.fetch_max(total, Ordering::AcqRel).max(total))
    }

    fn wait_for(&self, deadline: Tick) -> Option<Duration> {
        let now = self.now().get();
        let deadline = deadline.get();
        if deadline <= now {
            Some(Duration::ZERO)
        } else {
            Some(Duration::from_nanos(deadline - now))
        }
    }
}

/// Why an owner exists. Lateness is kept per class, not per fire.
///
/// Housekeeping is the only class that may later take timer slack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OwnerClass {
    Relay,
    Transport,
    TimedSync,
    Peerlist,
    Discovery,
    Housekeeping,
    Interim,
    /// Chain sync's request deadlines (`P2P_3_CHAIN_SYNC_BRIEF.md` CS-Q8).
    Sync,
}

const CLASS_COUNT: usize = 8;

impl OwnerClass {
    /// Every class, in index order: what a periodic lateness report walks.
    pub const ALL: [Self; CLASS_COUNT] = [
        Self::Relay,
        Self::Transport,
        Self::TimedSync,
        Self::Peerlist,
        Self::Discovery,
        Self::Housekeeping,
        Self::Interim,
        Self::Sync,
    ];

    const fn index(self) -> usize {
        match self {
            Self::Relay => 0,
            Self::Transport => 1,
            Self::TimedSync => 2,
            Self::Peerlist => 3,
            Self::Discovery => 4,
            Self::Housekeeping => 5,
            Self::Interim => 6,
            Self::Sync => 7,
        }
    }

    #[cfg(test)]
    fn from_index(index: u8) -> Self {
        match index % 8 {
            0 => Self::Relay,
            1 => Self::Transport,
            2 => Self::TimedSync,
            3 => Self::Peerlist,
            4 => Self::Discovery,
            5 => Self::Housekeeping,
            6 => Self::Interim,
            _ => Self::Sync,
        }
    }
}

/// One owner. Read off an [`OwnerMint`].
///
/// The field stays private. There is no public constructor, and
/// [`Engine::register`] does not accept an [`OwnerId`]. Copying an id
/// does not confer the right to register it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerId(u64);

/// One-shot right to register an [`OwnerId`] from one [`IdSource`].
///
/// [`IdSource::mint`] is the only production constructor. [`Engine::register`]
/// consumes the token. The id can be copied off; the token cannot. A second
/// [`IdSource`] has a different identity, and an engine that has accepted
/// one source refuses the other, so a stale hint cannot be revived by a
/// counter that starts again at 1.
#[derive(Debug)]
pub struct OwnerMint {
    source: u64,
    id: OwnerId,
}

impl OwnerMint {
    /// The id this token registers. Copying it does not copy the token.
    pub fn id(&self) -> OwnerId {
        self.id
    }

    /// End the token and return its source and id.
    fn take(self) -> (u64, OwnerId) {
        (self.source, self.id)
    }

    /// A second token for an id the live map may already hold, from the
    /// same source.
    ///
    /// Production minting cannot build one. Tests use it only for an id
    /// that is still live.
    #[cfg(test)]
    fn duplicate(source: &IdSource, id: OwnerId) -> Self {
        Self {
            source: source.identity,
            id,
        }
    }
}

/// Hands out [`OwnerMint`]s from an atomic counter, starting at 1.
///
/// A clone shares the counter and the identity. [`IdSource::new`] is a
/// different source. The service handle holds one, so registering is not
/// a round trip. The core's own bench holds one too, because it calls
/// [`Engine::register`] directly. The counter stops when the next mint
/// would wrap, so one source never issues an id twice.
#[derive(Clone, Debug)]
pub struct IdSource {
    identity: u64,
    /// Next id to issue. `0` means the space is exhausted: `0` itself is
    /// never an id, and it is what remains after `u64::MAX` is issued.
    next: Arc<AtomicU64>,
}

fn next_source_identity() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl IdSource {
    pub fn new() -> Self {
        Self {
            identity: next_source_identity(),
            next: Arc::new(AtomicU64::new(1)),
        }
    }

    /// The next id, or [`EngineError::IdsExhausted`] when the counter
    /// has already issued `u64::MAX`.
    pub fn mint(&self) -> Result<OwnerMint, EngineError> {
        loop {
            let current = self.next.load(Ordering::Relaxed);
            if current == 0 {
                return Err(EngineError::IdsExhausted);
            }
            if self
                .next
                .compare_exchange_weak(
                    current,
                    current.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                return Ok(OwnerMint {
                    source: self.identity,
                    id: OwnerId(current),
                });
            }
        }
    }

    /// `next` is the counter [`mint`](Self::mint) reads. `0` is exhausted.
    #[cfg(test)]
    fn with_next(next: u64) -> Self {
        Self {
            identity: next_source_identity(),
            next: Arc::new(AtomicU64::new(next)),
        }
    }
}

impl Default for IdSource {
    fn default() -> Self {
        Self::new()
    }
}

/// One arming. A later arming of the same owner makes the earlier one stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(u64);

impl Generation {
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A due hint, for the caller to deliver to the owner's home.
///
/// When several owners are due at the same [`Tick`], the lower [`OwnerId`]
/// comes first. That order is fixed. It is not a fairness policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wake {
    pub owner: OwnerId,
    pub class: OwnerClass,
    pub generation: Generation,
    pub deadline: Tick,
    pub fired_at: Tick,
}

/// How many power-of-two buckets each lateness histogram has.
///
/// Bucket 0 counts a delay of exactly 0. Bucket `k` for `k` in `1..=62`
/// counts delays in `[2^(k-1), 2^k)`. Bucket 63 counts delays of at least
/// `2^62` nanoseconds. A tail summed from a power-of-two threshold is exact.
pub const LATENESS_BUCKETS: usize = 64;

/// Which histogram bucket holds `delay`. See [`LATENESS_BUCKETS`].
#[must_use]
pub fn lateness_bucket(delay: u64) -> usize {
    if delay == 0 {
        0
    } else {
        usize::try_from(delay.ilog2())
            .unwrap_or(LATENESS_BUCKETS - 1)
            .saturating_add(1)
            .min(LATENESS_BUCKETS - 1)
    }
}

/// Lateness for one [`OwnerClass`].
///
/// The sums give the mean. The buckets and the maximum give the tail:
/// how often a wake was late by at least a power-of-two threshold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassLateness {
    pub fires: u64,
    pub wake_delay: u64,
    pub max_wake_delay: u64,
    pub wake_buckets: [u64; LATENESS_BUCKETS],
    pub home_reports: u64,
    pub home_delay: u64,
    pub max_home_delay: u64,
    pub home_buckets: [u64; LATENESS_BUCKETS],
    /// A new wake replaced one whose home had not reported.
    pub replaced_wakes: u64,
}

impl Default for ClassLateness {
    fn default() -> Self {
        Self {
            fires: 0,
            wake_delay: 0,
            max_wake_delay: 0,
            wake_buckets: [0; LATENESS_BUCKETS],
            home_reports: 0,
            home_delay: 0,
            max_home_delay: 0,
            home_buckets: [0; LATENESS_BUCKETS],
            replaced_wakes: 0,
        }
    }
}

impl ClassLateness {
    /// Fires whose bucket starts at or above `delay`.
    ///
    /// Exact when `delay` is 0 or a power of two. A threshold inside a
    /// bucket also counts the smaller delays that share that bucket.
    #[must_use]
    pub fn wakes_at_least(&self, delay: u64) -> u64 {
        tail(&self.wake_buckets, delay)
    }

    /// Home reports whose bucket starts at or above `delay`. Same rule as
    /// [`Self::wakes_at_least`].
    #[must_use]
    pub fn homes_at_least(&self, delay: u64) -> u64 {
        tail(&self.home_buckets, delay)
    }
}

fn tail(buckets: &[u64; LATENESS_BUCKETS], delay: u64) -> u64 {
    buckets[lateness_bucket(delay)..]
        .iter()
        .copied()
        .fold(0, u64::saturating_add)
}

fn record_sample(sum: &mut u64, max: &mut u64, buckets: &mut [u64; LATENESS_BUCKETS], delay: u64) {
    *sum = sum.saturating_add(delay);
    *max = (*max).max(delay);
    let index = lateness_bucket(delay);
    buckets[index] = buckets[index].saturating_add(1);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineError {
    UnknownOwner,
    /// This id is already in the live map. A second [`OwnerMint`] for it
    /// was consumed.
    DuplicateOwner,
    /// The token was minted by a different [`IdSource`] from the one this
    /// engine has already accepted.
    ForeignMint,
    /// [`IdSource`] has issued `u64::MAX` and will not wrap.
    IdsExhausted,
    Closed,
    /// `polled_at` is before the wake was handed out.
    HomeBeforeFire,
    /// No outstanding wake matches this owner and generation.
    NoSuchWake,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Hint {
    when: Tick,
    owner: OwnerId,
    generation: u64,
}

impl Ord for Hint {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.when
            .cmp(&other.when)
            .then(self.owner.cmp(&other.owner))
            .then(self.generation.cmp(&other.generation))
    }
}

impl PartialOrd for Hint {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct Owner {
    class: OwnerClass,
    generation: u64,
    /// The live hint, if this owner is armed.
    deadline: Option<Tick>,
    /// The one wake whose home has not reported.
    pending: Option<PendingHome>,
}

#[derive(Clone, Copy)]
struct PendingHome {
    generation: u64,
    fired_at: Tick,
}

/// Wake hints. The clock is owned here so a test clock cannot be a feature flag.
pub struct Engine<C: Clock> {
    clock: C,
    closed: bool,
    /// Owners whose `deadline` is `Some`. Maintained, never scanned.
    live: usize,
    /// Owners with an outstanding home report.
    pending_count: usize,
    /// The [`IdSource`] whose tokens this engine accepts. Set by the first
    /// successful register. One `u64`, not a record of every id.
    bound_source: Option<u64>,
    owners: HashMap<OwnerId, Owner>,
    heap: BinaryHeap<Reverse<Hint>>,
    by_class: [ClassLateness; CLASS_COUNT],
}

impl<C: Clock> Engine<C> {
    pub fn new(clock: C) -> Self {
        Self {
            clock,
            closed: false,
            live: 0,
            pending_count: 0,
            bound_source: None,
            owners: HashMap::new(),
            heap: BinaryHeap::new(),
            by_class: std::array::from_fn(|_| ClassLateness::default()),
        }
    }

    pub fn clock(&self) -> &C {
        &self.clock
    }

    pub fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    /// Consume `minted` and accept its id.
    ///
    /// The token is spent on every path, including [`EngineError::Closed`].
    /// The first token binds this engine to that [`IdSource`]. A token from
    /// any other source is [`EngineError::ForeignMint`], so a second counter
    /// that starts again at 1 cannot revive a stale hint. A second token for
    /// an id the map still holds is [`EngineError::DuplicateOwner`].
    pub fn register(&mut self, minted: OwnerMint, class: OwnerClass) -> Result<(), EngineError> {
        let (source, id) = minted.take();
        if self.closed {
            return Err(EngineError::Closed);
        }
        if let Some(bound) = self.bound_source {
            if bound != source {
                return Err(EngineError::ForeignMint);
            }
        }
        if self.owners.contains_key(&id) {
            return Err(EngineError::DuplicateOwner);
        }
        self.bound_source = Some(source);
        self.owners.insert(
            id,
            Owner {
                class,
                generation: 0,
                deadline: None,
                pending: None,
            },
        );
        Ok(())
    }

    /// Forget an owner. Its one outstanding wake goes with it. Hints still
    /// in the heap are dropped when they reach the front.
    pub fn deregister(&mut self, owner: OwnerId) -> Result<(), EngineError> {
        let Some(removed) = self.owners.remove(&owner) else {
            return Err(EngineError::UnknownOwner);
        };
        if removed.deadline.is_some() {
            self.live -= 1;
        }
        if removed.pending.is_some() {
            self.pending_count -= 1;
        }
        self.compact_if_stale();
        Ok(())
    }

    /// Arm `deadline`.
    ///
    /// If this owner is already armed at `deadline` or earlier, this is a
    /// no-op and returns the current generation. A later deadline is not a
    /// new hint. An owner that is not armed (it fired, or it was cleared)
    /// takes `deadline` as its first hint.
    pub fn arm(&mut self, owner: OwnerId, deadline: Tick) -> Result<Generation, EngineError> {
        if self.closed {
            return Err(EngineError::Closed);
        }
        let slot = self
            .owners
            .get_mut(&owner)
            .ok_or(EngineError::UnknownOwner)?;
        if let Some(current) = slot.deadline {
            if deadline >= current {
                return Ok(Generation(slot.generation));
            }
        }
        let was_armed = slot.deadline.is_some();
        slot.generation = slot.generation.saturating_add(1);
        let generation = slot.generation;
        slot.deadline = Some(deadline);
        if !was_armed {
            self.live += 1;
        }
        self.heap.push(Reverse(Hint {
            when: deadline,
            owner,
            generation,
        }));
        self.compact_if_stale();
        Ok(Generation(generation))
    }

    /// Drop this owner's hint. A later pop of an older arming is ignored.
    pub fn clear(&mut self, owner: OwnerId) -> Result<(), EngineError> {
        if self.closed {
            return Err(EngineError::Closed);
        }
        let slot = self
            .owners
            .get_mut(&owner)
            .ok_or(EngineError::UnknownOwner)?;
        if slot.deadline.is_none() {
            return Ok(());
        }
        slot.generation = slot.generation.saturating_add(1);
        slot.deadline = None;
        self.live -= 1;
        self.compact_if_stale();
        Ok(())
    }

    /// Refuse new owners and new armings. Due hints are dropped, not delivered.
    pub fn close(&mut self) {
        self.closed = true;
        self.heap.clear();
        self.live = 0;
        self.pending_count = 0;
        for owner in self.owners.values_mut() {
            owner.deadline = None;
            owner.pending = None;
        }
    }

    /// The earliest live deadline, after stale hints at the front are discarded.
    ///
    /// `None` means there is nothing to wait for. That is how long the engine thread sleeps.
    pub fn next_deadline(&mut self) -> Option<Tick> {
        if self.closed {
            return None;
        }
        self.discard_stale_front();
        self.heap.peek().map(|Reverse(hint)| hint.when)
    }

    /// Hand back every live hint that is due.
    ///
    /// Equal deadlines come out in [`OwnerId`] order, oldest first. An owner
    /// has one outstanding wake: a new one replaces an unreported one, and
    /// that replacement is counted on the owner's class.
    pub fn poll(&mut self) -> Vec<Wake> {
        if self.closed {
            return Vec::new();
        }
        let now = self.clock.now();
        let mut due = Vec::new();
        while let Some(Reverse(hint)) = self.heap.peek().copied() {
            if hint.when > now {
                break;
            }
            self.heap.pop();
            let Some(owner) = self.owners.get_mut(&hint.owner) else {
                continue;
            };
            if owner.deadline.is_none() || owner.generation != hint.generation {
                continue;
            }
            owner.deadline = None;
            let class = owner.class;
            let replaced = owner.pending.is_some();
            owner.pending = Some(PendingHome {
                generation: hint.generation,
                fired_at: now,
            });
            self.live -= 1;
            if replaced {
                self.by_class[class.index()].replaced_wakes = self.by_class[class.index()]
                    .replaced_wakes
                    .saturating_add(1);
            } else {
                self.pending_count += 1;
            }
            let wake_delay = now.saturating_since(hint.when);
            let totals = &mut self.by_class[class.index()];
            totals.fires = totals.fires.saturating_add(1);
            record_sample(
                &mut totals.wake_delay,
                &mut totals.max_wake_delay,
                &mut totals.wake_buckets,
                wake_delay,
            );
            due.push(Wake {
                owner: hint.owner,
                class,
                generation: Generation(hint.generation),
                deadline: hint.when,
                fired_at: now,
            });
        }
        // Firing lowers the live count and leaves superseded hints behind
        // the deadlines that are not yet due. Those hints are not at the
        // front, so the next sleep cannot see them.
        self.compact_if_stale();
        due
    }

    /// The owner's home has polled this generation.
    pub fn note_home(
        &mut self,
        owner: OwnerId,
        generation: Generation,
        polled_at: Tick,
    ) -> Result<(), EngineError> {
        let slot = self
            .owners
            .get_mut(&owner)
            .ok_or(EngineError::UnknownOwner)?;
        let Some(pending) = slot.pending else {
            return Err(EngineError::NoSuchWake);
        };
        if pending.generation != generation.get() {
            return Err(EngineError::NoSuchWake);
        }
        if polled_at < pending.fired_at {
            return Err(EngineError::HomeBeforeFire);
        }
        let class = slot.class;
        let delay = polled_at.saturating_since(pending.fired_at);
        slot.pending = None;
        self.pending_count -= 1;
        let totals = &mut self.by_class[class.index()];
        totals.home_reports = totals.home_reports.saturating_add(1);
        record_sample(
            &mut totals.home_delay,
            &mut totals.max_home_delay,
            &mut totals.home_buckets,
            delay,
        );
        Ok(())
    }

    pub fn lateness(&self, class: OwnerClass) -> &ClassLateness {
        &self.by_class[class.index()]
    }

    /// Wakes handed out whose home has not reported yet. At most one per owner.
    pub fn pending_homes(&self) -> usize {
        self.pending_count
    }

    fn is_live(&self, hint: &Hint) -> bool {
        self.owners
            .get(&hint.owner)
            .is_some_and(|owner| owner.deadline.is_some() && owner.generation == hint.generation)
    }

    fn discard_stale_front(&mut self) {
        while let Some(Reverse(hint)) = self.heap.peek().copied() {
            if self.is_live(&hint) {
                break;
            }
            self.heap.pop();
        }
    }

    /// Rebuild when stale hints outnumber live ones: one rebuild per doubling.
    ///
    /// The new heap is allocated for the live hints only. Filtering the old
    /// vector in place would keep the capacity those stale hints occupied.
    fn compact_if_stale(&mut self) {
        if self.heap.len() <= self.live.saturating_mul(2) {
            return;
        }
        let stale = std::mem::take(&mut self.heap).into_vec();
        let mut keep = Vec::with_capacity(self.live);
        for Reverse(hint) in stale {
            if self.is_live(&hint) {
                keep.push(Reverse(hint));
            }
        }
        self.heap = BinaryHeap::from(keep);
    }
}

mod service;

pub use service::{EngineService, Handle, OwnerHandle, WakeWait};

#[cfg(test)]
mod model;

#[cfg(test)]
mod engine_tests;

#[cfg(test)]
mod clock_tests;
