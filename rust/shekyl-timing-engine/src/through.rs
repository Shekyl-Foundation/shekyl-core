// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The source that counts a sleep, one per platform. Each is the clock the
//! platform documents, or was measured, to keep counting while the machine
//! is suspended:
//!
//! - **Linux:** `CLOCK_BOOTTIME`, "identical to `CLOCK_MONOTONIC`, except
//!   that it also includes any time that the system is suspended"
//!   (`clock_gettime(2)`).
//! - **macOS:** `CLOCK_MONOTONIC`, which "will continue to increment while
//!   the system is asleep" (`clock_gettime(3)`); `Instant` there is
//!   `CLOCK_UPTIME_RAW`, which does not.
//! - **Windows:** `Instant`, which counts through S3 sleep, hibernation and
//!   Modern Standby (`TOR_SUPERVISOR.md` §10, `TSR-M8`, measured).
//! - **Elsewhere on Unix:** `CLOCK_MONOTONIC`. On FreeBSD it "increments in
//!   SI seconds, even while the system is suspended" (`clock_gettime(2)`),
//!   and `Instant` reads the same clock there, so the tick already counts
//!   the sleep and [`super::Asleep`] stays at nothing.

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
