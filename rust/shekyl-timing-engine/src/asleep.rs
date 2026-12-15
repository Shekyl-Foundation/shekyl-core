// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How long the machine has slept since the clock's origin.
//!
//! A [`Tick`](super::Tick) counts awake time. [`Asleep`] is the other half.
//! A span that must count a sleep — the age of a fact someone else's clock
//! is ageing — adds the sleep between its two ends to the ticks between
//! them. [`Asleep::since`] is that sleep. [`Asleep::elapsed`] is the span.
//! [`Asleep::due`] is the awake-clock instant when a span has passed: the
//! sleep already taken moves it earlier, so one timer, on the awake clock,
//! still fires when the other clock's span runs out.

/// How long the machine has been asleep since the clock's origin, in
/// nanoseconds: what a [`Tick`](super::Tick) leaves out.
///
/// It only grows. A reading says nothing by itself; two of them give the
/// sleep between the moments they were read ([`Self::since`]). Minted by
/// [`super::Clock::asleep`]; [`Self::NONE`] is the reading of a machine
/// that has not slept, for a caller with no clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Asleep(u64);

impl Asleep {
    /// No sleep since the origin.
    pub const NONE: Self = Self(0);

    /// A total this crate's clocks have read.
    pub(crate) const fn from_total(nanos: u64) -> Self {
        Self(nanos)
    }

    /// The total, in nanoseconds.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Nanoseconds slept between `earlier` and this reading. Zero when
    /// `earlier` is the later one.
    pub const fn since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    /// Nanoseconds from the moment `(earlier_at, earlier)` to
    /// `(later_at, self)`: the awake time between the ticks, plus the
    /// sleep between the readings.
    pub const fn elapsed(self, earlier_at: u64, earlier: Self, later_at: u64) -> u64 {
        later_at
            .saturating_sub(earlier_at)
            .saturating_add(self.since(earlier))
    }

    /// The awake-clock instant when `span` nanoseconds have passed since
    /// `(earlier_at, earlier)`, this reading being the sleep now. Sleep
    /// already taken moves that instant earlier.
    pub const fn due(self, earlier_at: u64, earlier: Self, span: u64) -> u64 {
        earlier_at
            .saturating_add(span)
            .saturating_sub(self.since(earlier))
    }
}

#[cfg(test)]
mod tests {
    use super::Asleep;

    /// The span and the instant are one subtraction. Where the instant
    /// does not saturate, reading the span back from it returns `span`.
    /// A sleep longer than the span leaves the instant at the origin and
    /// the span still counts the sleep. Fails if either formula drops the
    /// sleep, or counts it twice.
    #[test]
    fn elapsed_and_due_are_one_subtraction() {
        let earlier = Asleep::from_total(10);
        let now = Asleep::from_total(40);
        let at = 100;
        let span = 50;
        let due = now.due(at, earlier, span);
        assert_eq!(due, 120);
        assert_eq!(now.elapsed(at, earlier, due), span);

        let none = Asleep::NONE;
        assert_eq!(none.elapsed(10, none, 12), 2);
        assert_eq!(now.since(earlier), 30);
        assert_eq!(earlier.since(now), 0);

        let huge = Asleep::from_total(1_000);
        assert_eq!(huge.due(10, none, 20), 0);
        assert_eq!(huge.elapsed(10, none, 10), 1_000);
    }
}
