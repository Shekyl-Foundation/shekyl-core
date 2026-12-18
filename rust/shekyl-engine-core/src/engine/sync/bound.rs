// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The bound between waiting on the sync leg and refusing as behind
//! (`ENGINE_CADENCE_DRIVER.md` §3 leg 7, "The bound"; ruled 2026-12-16).
//!
//! A healthy wallet server is behind the node only by the blocks that
//! arrived since the leg's last poll. Blocks arrive as a Poisson process at
//! one per block target, so over one poll period the count is Poisson with
//! mean `poll / target`. The bound is the smallest count whose tail beyond
//! it is under [`SYNC_MISS_RATE`]: on a healthy server, a call meets the
//! refusal less often than that. The two clocks are read from their owners,
//! so a change to either moves the bound with it.

use std::time::Duration;

use shekyl_types::BlockCount;

use crate::engine::cadence::DEFAULT_CADENCE_POLL;

/// The share of calls on a healthy server that may meet the "behind"
/// refusal: one in a thousand (the stated input of the ruling, 2026-12-16).
///
/// **Rationale.** The refusal tells a client to wait and ask again; meeting
/// it now and then costs a retry, never a wrong answer, so the rate trades
/// that retry against how long a call within the bound may wait. One in a
/// thousand keeps the retry rare while the bound stays a handful of blocks.
///
/// **Bounds.** Above one in a hundred the refusal becomes routine on a
/// healthy server; below one in a million the bound grows past what a call
/// should wait inline.
pub(crate) const SYNC_MISS_RATE: f64 = 1e-3;

/// The most a count may reach before the tail sum gives up: the bound for
/// any mean the two clocks can produce is far below it, and the loop must
/// end whatever its inputs.
const MAX_BOUND: u64 = 1_000;

/// The bound for a poll period, a block target and a miss rate: the
/// smallest `k` with `P(X > k) < miss_rate` for `X ~ Poisson(poll / target)`.
///
/// A zero block target has no rate to speak of; it yields [`MAX_BOUND`],
/// as does a miss rate the tail never gets under.
#[must_use]
pub(crate) fn wait_bound_for(poll: Duration, block_target: Duration, miss_rate: f64) -> BlockCount {
    if block_target.is_zero() {
        return BlockCount::from_raw(MAX_BOUND);
    }
    let mean = poll.as_secs_f64() / block_target.as_secs_f64();
    // P(X = 0); each later term is the one before times mean / k.
    let mut term = (-mean).exp();
    let mut below = term;
    for k in 0..MAX_BOUND {
        if 1.0 - below < miss_rate {
            return BlockCount::from_raw(k);
        }
        let next = k.saturating_add(1);
        // `next` stays under `MAX_BOUND`, far inside `f64`'s exact integers.
        #[allow(clippy::cast_precision_loss)]
        let next_f = next as f64;
        term *= mean / next_f;
        below += term;
    }
    BlockCount::from_raw(MAX_BOUND)
}

/// The bound this build runs at: the leg's poll period over the chain's
/// block target, at [`SYNC_MISS_RATE`].
#[must_use]
pub fn wait_bound() -> BlockCount {
    wait_bound_for(
        DEFAULT_CADENCE_POLL,
        Duration::from_secs(shekyl_economics::economic_params().daa_target_seconds),
        SYNC_MISS_RATE,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The calculation the ruling pins: a 60 s poll over a 120 s target at
    /// one in a thousand is 4. More than 4 blocks in half a target happens
    /// about 1.7 times in 10,000; more than 3 about 1.75 in 1,000, over the
    /// rate.
    #[test]
    fn the_bound_at_a_minute_poll_and_a_two_minute_target_is_four() {
        let bound = wait_bound_for(Duration::from_secs(60), Duration::from_secs(120), 1e-3);
        assert_eq!(bound, BlockCount::from_raw(4));
    }

    /// The build's own clocks give the same 4, so the constants this bound
    /// is read from are the ones the test above pins.
    #[test]
    fn the_build_runs_at_the_pinned_bound() {
        assert_eq!(wait_bound(), BlockCount::from_raw(4));
    }

    /// A faster poll needs a smaller bound, a slower one a larger: the bound
    /// moves with its clocks.
    #[test]
    fn the_bound_moves_with_the_poll() {
        let target = Duration::from_secs(120);
        let fast = wait_bound_for(Duration::from_secs(10), target, 1e-3);
        let slow = wait_bound_for(Duration::from_secs(300), target, 1e-3);
        assert!(fast < BlockCount::from_raw(4), "{fast:?}");
        assert!(slow > BlockCount::from_raw(4), "{slow:?}");
    }

    #[test]
    fn a_zero_target_yields_the_ceiling() {
        let bound = wait_bound_for(Duration::from_secs(60), Duration::ZERO, 1e-3);
        assert_eq!(bound, BlockCount::from_raw(MAX_BOUND));
    }
}
