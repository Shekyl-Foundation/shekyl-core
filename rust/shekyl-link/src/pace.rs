// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send side's pace (`WSZ-7`, amended 2026-12-24): how long after one
//! paced cell the next may leave.
//!
//! The pace reads one number, the backlog's age: how long the sender has
//! held unsent bytes, less how long it has held none, within
//! `[0, A_MAX]`. The rate is [`START_RATE`] × 2^(age ÷ [`DOUBLING`]).
//! Nothing else enters it: not a command, not how many messages are open,
//! not their sizes.
//!
//! The arithmetic is in integers, so every platform paces alike. The
//! power of two is split at the doubling: whole doublings shift, and the
//! fraction is a product of square roots of two, each rounded down once
//! when this crate is built.

use std::time::Duration;

use crate::cell::{SendBody, CELL_HEADER_LEN, NON_FINAL_BODY_FLOOR};
use crate::clock::{DEADLINE_ALLOWANCE, LINK_FLOOR_RATE};
use crate::message::MESSAGE_HEADER_LEN;

/// The length of every cell this node sends, header included (`WSZ-7`,
/// S1). A message's last cell is padded up to it. A sender's policy, not a
/// wire rule: a receiver takes any cell the header can describe (`WSZ-1`).
///
/// **PROVISIONAL** until the CPU and platform tests on the built layer
/// (`WSZ-8` step 5). At [`START_RATE`] a cell leaves about every 60 ms;
/// the header is 0.7 % of it; it is twice the receiver's floor.
pub const SEND_CELL_LEN: usize = 1024;

/// The body bytes of one cell this node sends.
pub const SEND_CELL_BODY: usize = SEND_CELL_LEN - CELL_HEADER_LEN;

/// The payload bytes a message's opening cell carries beside its header.
pub const SEND_OPENING_ROOM: usize = SEND_CELL_BODY - MESSAGE_HEADER_LEN;

// A cell that is not a message's last, and a dummy, meet the floor.
const _: () = assert!(SEND_CELL_BODY >= NON_FINAL_BODY_FLOOR);

/// The send cell's body, shown at compile time to be one every cell of a
/// message may have.
pub(crate) const SEND_BODY: SendBody = match SendBody::new(SEND_CELL_BODY) {
    Some(body) => body,
    None => panic!("a cell of the send length is one a reader takes"),
};

/// The bytes a second a link with no backlog sends at, on the wire
/// (`WSZ-7`, S2).
///
/// **PROVISIONAL** until the "after" texture run and `CBS-E5`: the first
/// build's figure. The pace is there so a transaction's cells look like
/// the link's other traffic; the time a message takes to leave is its
/// cost, and the run looks for the fastest pace that keeps the shape.
pub const START_RATE: u64 = 16 * 1024;

/// How long a backlog takes to double the rate (`WSZ-7`, S2).
///
/// **PROVISIONAL** until the "after" texture run and `CBS-E5`.
pub const DOUBLING: Duration = Duration::from_secs(1);

/// A rate no link this node is on carries: 10 Gbit/s. Past it the pace
/// does not bind, so the backlog's age stops there.
const FASTER_THAN_ANY_LINK: u64 = 1_250_000_000;

/// How many doublings take [`START_RATE`] to [`FASTER_THAN_ANY_LINK`].
const MOST_DOUBLINGS: u32 = {
    let mut doublings = 0;
    while (START_RATE << doublings) < FASTER_THAN_ANY_LINK {
        doublings += 1;
    }
    doublings
};

/// The oldest a backlog's age gets: where the rate passes what any link
/// carries.
pub const A_MAX: Duration = DOUBLING.saturating_mul(MOST_DOUBLINGS);

const _: () = assert!(DOUBLING.as_nanos() > 0 && DOUBLING.as_nanos() <= u64::MAX as u128 / 64);
// With a backlog the sender is never slower than the slowest honest link
// (`WSZ-7`, amended 2026-12-22).
const _: () = assert!(START_RATE >= LINK_FLOOR_RATE);
// And the same in the bytes a receiver's deadlines count, a message's
// declared ones: what is left of the starting rate once each cell's
// header is taken out is still the floor.
const _: () = assert!(
    START_RATE as u128 * SEND_CELL_BODY as u128 >= LINK_FLOOR_RATE as u128 * SEND_CELL_LEN as u128
);

/// The wire bytes a message's length does not count that are not a share
/// of it: its header and the padding of its last cell, at most one cell.
/// With `turns` messages open, that cell's turn comes round within this.
#[must_use]
pub const fn fixed_cost(turns: usize) -> Duration {
    let nanos =
        (SEND_CELL_LEN as u128 * turns as u128 * NANOS as u128).div_ceil(START_RATE as u128);
    let secs = nanos / NANOS as u128;
    if secs > u64::MAX as u128 {
        Duration::MAX
    } else {
        #[allow(clippy::cast_possible_truncation)] // Both guarded above.
        Duration::new(secs as u64, (nanos % NANOS as u128) as u32)
    }
}

/// Whether a link with `turns` messages open, each sent in its turn at the
/// starting rate, meets every one's deadline: the cell a message's length
/// does not count fits the allowance.
#[must_use]
pub const fn meets_deadlines(turns: usize) -> bool {
    fixed_cost(turns).as_nanos() <= DEADLINE_ALLOWANCE.as_nanos()
}

const NANOS: u64 = 1_000_000_000;

/// One, in the fixed point the fraction of a doubling is worked in.
const ONE: u128 = 1 << 32;

/// The bits of a doubling's fraction that are read.
const FRACTION_BITS: usize = 16;

/// The largest integer whose square is at most `n`.
const fn isqrt(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    // Newton's step from above: it falls to the root and stops.
    let mut x = 1u128 << (u128::BITS - n.leading_zeros()).div_ceil(2);
    loop {
        let next = (x + n / x) / 2;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// 2^(1/2), 2^(1/4), … 2^(1/2^16), each times [`ONE`], rounded down.
const ROOTS: [u128; FRACTION_BITS] = {
    let mut roots = [0; FRACTION_BITS];
    let mut last = 2 * ONE;
    let mut i = 0;
    while i < FRACTION_BITS {
        last = isqrt(last * ONE);
        roots[i] = last;
        i += 1;
    }
    roots
};

/// The age a rate is read at: `age`, and no more than [`A_MAX`].
const fn within(age: Duration) -> Duration {
    if age.as_nanos() > A_MAX.as_nanos() {
        A_MAX
    } else {
        age
    }
}

/// How long after a paced cell the next may leave, with the backlog `age`
/// old: one cell at [`START_RATE`] × 2^(`age` ÷ [`DOUBLING`]), rounded
/// up, so no cell leaves before the rate has earned it.
#[must_use]
pub const fn cell_interval(age: Duration) -> Duration {
    let age = within(age).as_nanos();
    let doubling = DOUBLING.as_nanos();
    #[allow(clippy::cast_possible_truncation)] // At most `MOST_DOUBLINGS`.
    let whole = (age / doubling) as u32;
    // Under `doubling`, which is under 2^58, so the shift fits.
    let fraction = ((age % doubling) << FRACTION_BITS) / doubling;
    let mut scale = ONE;
    let mut i = 0;
    while i < FRACTION_BITS {
        if fraction & (1 << (FRACTION_BITS - 1 - i)) != 0 {
            scale = scale * ROOTS[i] / ONE;
        }
        i += 1;
    }
    // Under 2^10 × 2^30 × 2^32 over a divisor of at least 2^14 × 2^32.
    let nanos = (SEND_CELL_LEN as u128 * NANOS as u128 * ONE)
        .div_ceil((START_RATE as u128 * scale) << whole);
    #[allow(clippy::cast_possible_truncation)] // At most one cell at the starting rate.
    Duration::from_nanos(nanos as u64)
}

/// The backlog's age, and the instant it was last read at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Age {
    age: Duration,
    at: Duration,
}

impl Age {
    /// No backlog yet, at `now`.
    pub(crate) const fn new(now: Duration) -> Self {
        Self {
            age: Duration::ZERO,
            at: now,
        }
    }

    /// Bring the age to `now`. `backlog` is whether unsent bytes were held
    /// since the last reading: it rises with the clock while they were,
    /// and falls at the same speed while they were not.
    pub(crate) fn read(&mut self, now: Duration, backlog: bool) -> Duration {
        let passed = now.saturating_sub(self.at);
        self.age = if backlog {
            within(self.age.saturating_add(passed))
        } else {
            self.age.saturating_sub(passed)
        };
        self.at = self.at.max(now);
        self.age
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        cell_interval, fixed_cost, Age, A_MAX, DOUBLING, FASTER_THAN_ANY_LINK, MOST_DOUBLINGS,
        NANOS, ROOTS, SEND_CELL_LEN, START_RATE,
    };

    /// [`SEND_CELL_LEN`] and [`START_RATE`], for the formula.
    const CELL: f64 = 1024.0;
    const START: f64 = 16_384.0;

    /// The bytes a second one cell every `interval` is.
    fn rate(interval: Duration) -> f64 {
        CELL / interval.as_secs_f64()
    }

    /// The figures the pace is built from, as the brief states them.
    #[test]
    fn the_figures() {
        assert_eq!(SEND_CELL_LEN, 1024);
        assert_eq!(START_RATE, 16 * 1024);
        assert_eq!(DOUBLING, Duration::from_secs(1));
        assert_eq!(MOST_DOUBLINGS, 17);
        assert_eq!(A_MAX, Duration::from_secs(17));
        const { assert!(START_RATE << MOST_DOUBLINGS >= FASTER_THAN_ANY_LINK) };
        const { assert!(START_RATE << (MOST_DOUBLINGS - 1) < FASTER_THAN_ANY_LINK) };
        // 2^(1/2) to nine places.
        assert_eq!((ROOTS[0] * 1_000_000_000) >> 32, 1_414_213_562);
        // One cell with 21 messages open: about 1.3 s of the 30 s.
        assert_eq!(fixed_cost(21), Duration::from_nanos(1_312_500_000));
    }

    /// With no backlog a cell leaves every 62.5 ms; each doubling halves
    /// that exactly; and the rate at every age is the formula's, to two
    /// parts in a hundred thousand (the fraction of a doubling is read to
    /// sixteen bits) and a nanosecond an interval, and never above it.
    ///
    /// Red edit: in `cell_interval`, read `fraction` as zero. The rate
    /// then steps at each doubling and the ages between are wrong.
    #[test]
    fn the_rate_is_the_start_rate_doubled_each_doubling() {
        assert_eq!(cell_interval(Duration::ZERO), Duration::from_micros(62_500));
        for doublings in 0..=MOST_DOUBLINGS {
            let age = DOUBLING * doublings;
            let exact = (SEND_CELL_LEN as u64 * NANOS).div_ceil(START_RATE << doublings);
            assert_eq!(cell_interval(age), Duration::from_nanos(exact));
        }
        let mut age = Duration::ZERO;
        while age <= A_MAX {
            let formula = START * 2f64.powf(age.as_secs_f64() / DOUBLING.as_secs_f64());
            let got = rate(cell_interval(age));
            assert!(
                got <= formula * (1.0 + 1e-9),
                "faster than the rate at {age:?}"
            );
            // And an interval is whole nanoseconds, rounded up.
            let rounded = CELL / (CELL / formula + 1e-9);
            assert!(
                got >= rounded * (1.0 - 2e-5),
                "slower than the rate at {age:?}"
            );
            age += Duration::from_millis(37);
        }
    }

    /// Past `A_MAX` the rate does not move.
    #[test]
    fn the_rate_stops_at_the_oldest_age() {
        assert_eq!(cell_interval(A_MAX * 4), cell_interval(A_MAX));
        assert_eq!(cell_interval(Duration::MAX), cell_interval(A_MAX));
    }

    /// The age rises with a backlog, falls at the same speed without one,
    /// and stays within its range.
    ///
    /// Red edit: in `Age::read`, drop the age to zero when there is no
    /// backlog.
    #[test]
    fn the_age_rises_with_a_backlog_and_falls_as_fast_without() {
        let s = Duration::from_secs;
        let mut age = Age::new(s(100));
        assert_eq!(age.read(s(103), true), s(3));
        assert_eq!(age.read(s(104), false), s(2));
        assert_eq!(age.read(s(105), false), s(1));
        assert_eq!(age.read(s(110), false), s(0));
        assert_eq!(age.read(s(200), true), A_MAX);
        assert_eq!(age.read(s(205), false), A_MAX.saturating_sub(s(5)));
        // A clock that reads earlier moves nothing.
        assert_eq!(age.read(s(204), true), A_MAX.saturating_sub(s(5)));
    }
}
