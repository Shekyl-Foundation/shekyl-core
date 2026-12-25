// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The hand clock. Tests move it; it does not advance by itself.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::{Asleep, Clock, Tick};

/// A clock the test moves by hand. Not behind a cargo feature.
///
/// A clone shares the instant, and a suspend armed between two reads.
/// Homes and the engine read the same one.
#[derive(Clone, Debug)]
pub struct ManualClock {
    now: Arc<AtomicU64>,
    asleep: Arc<AtomicU64>,
    /// Nanos added to the sleep total after the next [`Self::now`] or
    /// [`Self::asleep`], once. Zero is none armed.
    between: Arc<AtomicU64>,
}

impl ManualClock {
    pub fn new(now: Tick) -> Self {
        Self {
            now: Arc::new(AtomicU64::new(now.get())),
            asleep: Arc::new(AtomicU64::new(0)),
            between: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn set(&self, now: Tick) {
        self.set_now(now);
    }

    /// Move the clock forward by `nanos`, in one step: a second hand that
    /// moves it at the same moment is not undone.
    pub fn advance(&self, nanos: u64) {
        let _was = self
            .now
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |now| {
                Some(now.saturating_add(nanos))
            });
    }

    /// Move the clock forward to `to`. A clock already past it stays.
    pub fn advance_to(&self, to: Tick) {
        self.now.fetch_max(to.get(), Ordering::AcqRel);
    }

    /// The machine slept for `nanos`: the tick stays where it is, as it
    /// does across a real sleep.
    pub fn sleep(&self, nanos: u64) {
        let total = self.asleep.load(Ordering::Acquire);
        self.asleep
            .store(total.saturating_add(nanos), Ordering::Release);
    }

    /// A suspend that falls between the two halves of the next paired read.
    ///
    /// [`Clock::asleep_then_now`] and [`Clock::now_then_asleep`] each read
    /// the tick and the sleep total. This adds `nanos` to the sleep total
    /// after the first of those reads and before the second, once. The tick
    /// does not advance. A real suspend between the two syscalls is this
    /// shape: only the half read second observes the sleep.
    pub fn suspend_between_reads(&self, nanos: u64) {
        self.between.store(nanos, Ordering::Release);
    }

    /// Apply an armed suspend, once, after the half that just returned.
    fn take_between(&self) {
        let gap = self.between.swap(0, Ordering::AcqRel);
        if gap != 0 {
            let total = self.asleep.load(Ordering::Acquire);
            self.asleep
                .store(total.saturating_add(gap), Ordering::Release);
        }
    }
}

impl super::sealed::Sealed for ManualClock {}

impl Clock for ManualClock {
    fn now(&self) -> Tick {
        let tick = Tick::new(self.now.load(Ordering::Acquire));
        self.take_between();
        tick
    }

    fn asleep(&self) -> Asleep {
        let total = Asleep::from_total(self.asleep.load(Ordering::Acquire));
        self.take_between();
        total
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

#[cfg(test)]
mod tests {
    use super::ManualClock;
    use crate::{Clock, Tick};

    /// **A suspend between the two reads follows the order they are taken
    /// in.** The half read first does not observe it; the half read second
    /// does; the tick does not advance. Fails if either paired read counts
    /// the suspend in the wrong half, which is how an anchor drops a sleep
    /// or a reading of age now misses one.
    #[test]
    fn a_suspend_between_the_reads_follows_the_order() {
        let clock = ManualClock::new(Tick::new(10));
        clock.suspend_between_reads(40);
        let (tick, asleep) = clock.asleep_then_now();
        assert_eq!(tick.get(), 10);
        assert_eq!(asleep.get(), 0, "the total was read first");
        assert_eq!(clock.asleep().get(), 40);

        let clock = ManualClock::new(Tick::new(10));
        clock.suspend_between_reads(40);
        let (tick, asleep) = clock.now_then_asleep();
        assert_eq!(tick.get(), 10);
        assert_eq!(asleep.get(), 40, "the total was read second");
    }
}
