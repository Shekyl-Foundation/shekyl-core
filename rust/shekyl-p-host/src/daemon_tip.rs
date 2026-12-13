// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon tip the `SF-D5` anchor gate runs against, and the freshness
//! policy that decides when it is too old to gate on (`WSS-24`).
//!
//! # Why the daemon and not the store
//!
//! The gate is `anchor ∈ [p − 720 − L, p − 720 + L]` for the persona's own
//! height `p`, with `L = 4`. `p` used to be the **principal's block-scan
//! tip** — how far the wallet's own ingest had advanced the serving store.
//! Nothing bounds that lag below `L`: the only freshness check on the
//! serving side (`caught_up`, slack 64) feeds the operator alarm board and
//! gates nothing. So an honest `P` whose wallet refresh was five blocks
//! behind at challenge time refused a *valid* challenge, missed the pass,
//! and was slashed for its own scanner's cadence.
//!
//! The subject of the gate is the chain, so the reading must come from the
//! thing that tracks the chain: the configured daemon, read over `P`'s own
//! transport. A scan tip is a fact about the wallet; a daemon tip is a fact
//! about the chain, and only the second is what the anchor is anchored to.
//!
//! # Heights here are BLOCK heights, never chain heights
//!
//! A requester anchors at its top block's height minus 720
//! (`pass_anchor::PASS_ANCHOR_DEPTH_BLOCKS`). `P`'s gate centres on
//! `own_height − 720`, so the two coincide only when `own_height` is the
//! **top block's height**.
//!
//! The daemon's `daemon_status.height` is the top block's height (IG-Q45),
//! but a chain *count* — top block height plus one — is what several readers
//! carry. A caller that stamped a count would centre `P`'s gate one block
//! high and let it sign anchors that admission then refuses.
//! [`DaemonTipCache::stamp_synced`] therefore names its parameter
//! `top_block_height`, and the conversion belongs to whoever reads the RPC.
//!
//! # Why a cache, and why age is the thing bounded
//!
//! [`PassSigner::own_height`](shekyl_p_serve::PassSigner::own_height) is
//! synchronous — it is called from the serve loop's blocking pool, once per
//! fetch, and must not become a network round trip on the serving path. A
//! producer stamps this cache on a cadence and the gate reads it, which is
//! the shape that trait's doc already anticipates ("a host that stamps an
//! atomic is also fine").
//!
//! A cached height is wrong by however many BLOCKS have arrived while it
//! sat, and that count is not something a wall clock bounds — block arrival
//! is Poisson, so any number can arrive in any interval and only the
//! probability falls off. The age bound therefore buys a *residual*, not a
//! guarantee, and the caller that sets it owns both: it knows the block
//! target, and its own doc states the probability its choice leaves. This
//! type holds the policy's consequence, not its justification.
//!
//! Past `max_age` the reading is [`None`], which is the same answer as
//! "unreadable" and takes the same path: the 503 plus a
//! `ServeCounters` lookup failure. No new error surface.
//!
//! # The age counts a sleep
//!
//! The chain does not stop when this machine sleeps. A stamp's age is the
//! awake time since it plus the sleep since it
//! ([`shekyl_timing_engine::Asleep::elapsed`]), so a tip stamped before a
//! sleep longer than `max_age` is expired at the first read after the wake.
//! Measured on awake time alone, that tip would read fresh, the gate would
//! centre on a height the chain left behind while the machine slept, and an
//! honest challenge would be answered with a 400 against a stale tip where
//! the honest answer is the 503.
//!
//! A shorter sleep is refused as well. A stamp with more than
//! [`RESUMED_AFTER`] of sleep behind it was read before a wake, by the same
//! rule the persona's Tor instance calls a wake
//! (`shekyl_tor_supervisor::driver::wake::lead`), and nothing read before a
//! wake is evidence about the chain after it. The read decides this from
//! the clock, so it holds before any wake is announced; the producer's part
//! at a wake is [`DaemonTipCache::clear`] and reading the daemon again at
//! once.
//!
//! A reading is dated when its read **began** ([`DaemonTipCache::begin_read`]),
//! not when the reply arrived. A reply the daemon sent before a sleep can be
//! received after the wake; dated at its arrival it would carry the
//! post-wake sleep total and read as fresh, even after the producer cleared
//! the cache at the wake. Dated at its start, it has the sleep behind it, and
//! the cache refuses to hold it by the same two rules the read applies
//! ([`Stamp::Stale`]): the producer reports it as no reading.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use shekyl_timing_engine::{Asleep, Clock, MonotonicClock, Tick};
use shekyl_tor_control_client::control::RESUMED_AFTER;
use shekyl_types::BlockHeight;

/// The clock a cache dates its stamps on: awake time, and the sleep total
/// beside it.
type TipClock = Arc<dyn Clock + Send + Sync>;

/// One stamp: the tip, and the moment on both halves of the clock.
#[derive(Clone, Copy, Debug)]
struct Stamped {
    top_block_height: BlockHeight,
    at: Tick,
    asleep: Asleep,
}

/// The moment a read of the daemon began, on the cache's clock: what a
/// reading is dated by ([`DaemonTipCache::stamp_synced_read_at`]).
#[derive(Clone, Copy, Debug)]
pub struct ReadBegan {
    at: Tick,
    asleep: Asleep,
}

/// What [`DaemonTipCache::stamp_synced_read_at`] did with a reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "a stale reading is no reading of the chain now"]
pub enum Stamp {
    /// The reading is held, and gates.
    Held,
    /// The read began before a wake, or longer ago than `max_age`: it is not
    /// held, and the cache keeps what it had.
    Stale,
}

/// The daemon's tip as of a moment, or nothing.
///
/// `None` from [`height`](Self::height) means the gate must refuse, and it
/// means it for four different reasons that the serve loop deliberately
/// does not distinguish (all four render the same 503):
///
/// - nothing has been stamped yet — the wallet has just started serving;
/// - the daemon last said something that means it is **not following the
///   chain**, so its tip is not the chain's tip;
/// - the last stamp is older than `max_age`, the machine's sleep counted;
/// - the machine has slept more than [`RESUMED_AFTER`] since the last
///   stamp: it was read before a wake.
///
/// # Reachability is absence of a fact, not a fact
///
/// A failed poll does **not** clear the cache: an unreachable daemon has
/// told us nothing, and the age bound already covers "nobody has confirmed
/// this recently". Clearing on a single transient RPC blip would refuse
/// every challenge in that window and slash an honest `P` for a dropped
/// loopback connection — the exact failure `WSS-24` exists to remove, coming
/// back through a different door.
///
/// A daemon that reports itself **not following the chain** is the opposite
/// case: that is an affirmative statement about its own tip, so
/// [`stamp_not_following`](Self::stamp_not_following) clears immediately
/// regardless of age. What counts as such a statement is the producer's to
/// decide — this type holds the consequence, not the diagnosis.
pub struct DaemonTipCache {
    /// How old a stamp may be and still gate. Supplied by the caller that
    /// knows the block target (see the module doc).
    max_age: Duration,
    /// Where stamps are dated and ages read.
    clock: TipClock,
    /// The last stamp, or `None` for "no usable tip". Plain data with no
    /// invariant across its fields, which is why a poisoned lock is
    /// recovered rather than propagated.
    state: Mutex<Option<Stamped>>,
}

impl std::fmt::Debug for DaemonTipCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonTipCache")
            .field("max_age", &self.max_age)
            .field("state", &*self.guard())
            .finish_non_exhaustive()
    }
}

impl DaemonTipCache {
    /// An empty cache whose stamps expire after `max_age`, on the process
    /// clock.
    ///
    /// Until the first [`stamp_synced`](Self::stamp_synced) the gate refuses
    /// everything, which is the correct direction: a persona that cannot say
    /// where the chain is must not certify where it was 720 blocks ago.
    #[must_use]
    pub fn new(max_age: Duration) -> Self {
        Self::on_clock(max_age, MonotonicClock::new())
    }

    /// [`Self::new`], on a clock the caller holds: a test moves a
    /// [`ManualClock`](shekyl_timing_engine::ManualClock) and puts the
    /// machine to sleep with it.
    #[must_use]
    pub fn on_clock(max_age: Duration, clock: impl Clock + Send + Sync + 'static) -> Self {
        Self {
            max_age,
            clock: Arc::new(clock),
            state: Mutex::new(None),
        }
    }

    /// Mark the start of a read of the daemon. The reading it returns is
    /// stamped with [`stamp_synced_read_at`](Self::stamp_synced_read_at), and
    /// dated by this moment.
    #[must_use]
    pub fn begin_read(&self) -> ReadBegan {
        // The sleep total first: a sleep between the two reads is then
        // counted in the reading's age, never left out of both halves.
        let (at, asleep) = self.clock.asleep_then_now();
        ReadBegan { at, asleep }
    }

    /// Record the daemon's tip from a read that began at `began`, of a
    /// daemon that reported itself synchronized.
    ///
    /// The reading's age runs from `began`, so a reply that crossed a sleep
    /// carries that sleep (see the module doc), and one the read would
    /// refuse at once is not held: [`Stamp::Stale`]. `top_block_height` is
    /// the height of the **top block**, not the chain height an info surface
    /// reports; getting this wrong centres the gate one block high.
    pub fn stamp_synced_read_at(&self, began: ReadBegan, top_block_height: BlockHeight) -> Stamp {
        if !self.gates(began.at, began.asleep) {
            return Stamp::Stale;
        }
        *self.guard() = Some(Stamped {
            top_block_height,
            at: began.at,
            asleep: began.asleep,
        });
        Stamp::Held
    }

    /// Record the daemon's tip, read at this moment from a daemon that
    /// reported itself synchronized: a read with nothing awaited between
    /// its start and its answer. A reply that was awaited is stamped with
    /// [`stamp_synced_read_at`](Self::stamp_synced_read_at).
    pub fn stamp_synced(&self, top_block_height: BlockHeight) {
        // Dated now, so it gates: `max_age` and `RESUMED_AFTER` are not zero.
        let _held = self.stamp_synced_read_at(self.begin_read(), top_block_height);
    }

    /// Record that the daemon is **not following the chain** — it is still
    /// syncing, has no peers, is offline, or knows it refused a switch.
    ///
    /// Clears any held tip: the daemon has affirmatively said its height is
    /// not the chain's, and a stale-but-young stamp from before it stopped
    /// following is not evidence about the chain now.
    ///
    /// Deliberately **not** called for an unreachable or unreadable daemon —
    /// see this type's doc: absence of a fact is not a fact.
    pub fn stamp_not_following(&self) {
        *self.guard() = None;
    }

    /// Forget the held tip: the machine slept, or the persona's Tor was
    /// started again, and what was read before is not evidence now. The
    /// caller reads the daemon again at once; until that stamp the gate
    /// answers the 503.
    pub fn clear(&self) {
        *self.guard() = None;
    }

    /// The tip to gate on, or `None` per [`DaemonTipCache`]'s contract.
    ///
    /// A clock that reads before the stamp reads as age zero
    /// (`Asleep::elapsed` saturates) rather than as an enormous age — the
    /// tip is not *less* trustworthy for the clock having moved the wrong
    /// way, and the next stamp fixes it.
    #[must_use]
    pub fn height(&self) -> Option<BlockHeight> {
        let stamped = (*self.guard())?;
        self.gates(stamped.at, stamped.asleep)
            .then_some(stamped.top_block_height)
    }

    /// Whether a reading dated `at`, with the sleep total `asleep` then,
    /// gates now: no wake since it, and no older than `max_age`.
    fn gates(&self, at: Tick, asleep_then: Asleep) -> bool {
        // The tick first: a sleep between the two reads is then in the
        // total, so this age counts it.
        let (now, asleep) = self.clock.now_then_asleep();
        if Duration::from_nanos(asleep.since(asleep_then)) > RESUMED_AFTER {
            return false;
        }
        let age = Duration::from_nanos(asleep.elapsed(at.get(), asleep_then, now.get()));
        age <= self.max_age
    }

    /// The state, recovering a poisoned lock.
    ///
    /// The guarded value is `Copy` data with no invariant spanning its
    /// fields, so a panic elsewhere cannot have left it half-written. The
    /// alternative — propagating the poison — would turn an unrelated panic
    /// into a permanent refusal to serve, which is a slash.
    fn guard(&self) -> std::sync::MutexGuard<'_, Option<Stamped>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_timing_engine::ManualClock;

    const MAX_AGE: Duration = Duration::from_secs(120);

    fn nanos(span: Duration) -> u64 {
        u64::try_from(span.as_nanos()).expect("a test span fits u64 nanoseconds")
    }

    /// A cache on a hand clock that starts well past its origin, so a test
    /// can also read before a stamp.
    fn cache() -> (DaemonTipCache, ManualClock) {
        let clock = ManualClock::new(Tick::new(nanos(Duration::from_secs(3_600))));
        (DaemonTipCache::on_clock(MAX_AGE, clock.clone()), clock)
    }

    /// Move the hand clock `span` of awake time on.
    fn awake(clock: &ManualClock, span: Duration) {
        clock.set(Tick::new(clock.now().get() + nanos(span)));
    }

    #[test]
    fn an_unstamped_cache_refuses() {
        assert_eq!(
            cache().0.height(),
            None,
            "a persona that has never read a tip must not gate on one"
        );
    }

    #[test]
    fn a_fresh_stamp_is_the_tip_it_recorded() {
        let (c, _clock) = cache();
        c.stamp_synced(BlockHeight::from_raw(9_000));
        assert_eq!(c.height(), Some(BlockHeight::from_raw(9_000)));
    }

    /// The age bound is a boundary, and the boundary is inclusive: a stamp
    /// exactly `max_age` old still gates, one tick past it does not. Asserted
    /// on both sides so a `<` / `<=` flip cannot pass.
    #[test]
    fn a_stamp_gates_until_max_age_and_not_past_it() {
        let (c, clock) = cache();
        c.stamp_synced(BlockHeight::from_raw(9_000));

        awake(&clock, MAX_AGE);
        assert_eq!(
            c.height(),
            Some(BlockHeight::from_raw(9_000)),
            "exactly at the bound is still fresh"
        );
        awake(&clock, Duration::from_millis(1));
        assert_eq!(
            c.height(),
            None,
            "past the bound the tip is too old to centre a +/-4 block gate"
        );
    }

    /// Re-stamping is what keeps a persona serving: the age is measured from
    /// the latest stamp, not the first.
    #[test]
    fn restamping_restarts_the_age() {
        let (c, clock) = cache();
        c.stamp_synced(BlockHeight::from_raw(9_000));
        awake(&clock, MAX_AGE);
        c.stamp_synced(BlockHeight::from_raw(9_001));
        awake(&clock, MAX_AGE);
        assert_eq!(
            c.height(),
            Some(BlockHeight::from_raw(9_001)),
            "the second stamp's age, not the first's"
        );
    }

    /// A daemon that says it has stopped following invalidates the tip immediately —
    /// the distinguishing case against a plain age-out, which would have
    /// kept gating on the pre-sync stamp for the rest of its window.
    #[test]
    fn a_daemon_that_stopped_following_clears_a_stamp_that_is_still_young() {
        let (c, _clock) = cache();
        c.stamp_synced(BlockHeight::from_raw(9_000));
        c.stamp_not_following();
        assert_eq!(
            c.height(),
            None,
            "not-following is an affirmative fact about the tip, not a stale reading"
        );
    }

    /// The counterpart to the test above, and the reason the producer must
    /// *not* call `stamp_not_following` when a poll simply fails: an unreachable
    /// daemon leaves the held tip alone, and it ages out on schedule.
    #[test]
    fn a_held_tip_survives_until_it_ages_out_when_nothing_is_stamped() {
        let (c, clock) = cache();
        c.stamp_synced(BlockHeight::from_raw(9_000));
        // No stamp at all — the producer's poll failed.
        awake(&clock, MAX_AGE);
        assert_eq!(
            c.height(),
            Some(BlockHeight::from_raw(9_000)),
            "a dropped loopback poll must not refuse an in-window challenge"
        );
        awake(&clock, Duration::from_secs(1));
        assert_eq!(c.height(), None);
    }

    /// A clock that moves backwards must not read as an enormous age.
    #[test]
    fn a_reading_before_the_stamp_is_age_zero_not_expired() {
        let (c, clock) = cache();
        c.stamp_synced(BlockHeight::from_raw(9_000));
        clock.set(Tick::new(clock.now().get() - nanos(Duration::from_secs(5))));
        assert_eq!(c.height(), Some(BlockHeight::from_raw(9_000)));
    }

    /// **A tip stamped before a sleep longer than `max_age` is expired at
    /// the first read after the wake**, with no awake time passed and
    /// nothing having told the cache of the wake. The chain moved on while
    /// the machine slept; a gate centred on the stamped height would answer
    /// an honest challenge with a 400.
    ///
    /// Red edit: take the age from the ticks alone (`now - at`, as
    /// `std::time::Instant` would on Linux and macOS) and the tip reads
    /// fresh here.
    #[test]
    fn a_stamp_ages_by_the_sleep_and_expires() {
        let (c, clock) = cache();
        c.stamp_synced(BlockHeight::from_raw(9_000));
        clock.sleep(nanos(MAX_AGE + Duration::from_secs(1)));
        assert_eq!(
            c.height(),
            None,
            "the machine slept past the bound and the tip read fresh"
        );
        c.stamp_synced(BlockHeight::from_raw(9_050));
        assert_eq!(
            c.height(),
            Some(BlockHeight::from_raw(9_050)),
            "the daemon was read again after the wake"
        );
    }

    /// **A stamp from before a wake is refused, however short the sleep was
    /// against `max_age`.** More than `RESUMED_AFTER` of sleep is a wake by
    /// the Tor instance's own rule, and a tip read before a wake is not a
    /// reading of the chain after it. Exactly `RESUMED_AFTER` is not a wake:
    /// the boundary is the instance's.
    ///
    /// Red edit: drop the `RESUMED_AFTER` check in `height` and the first
    /// assertion fails, the sleep being far inside `max_age`.
    #[test]
    fn a_stamp_from_before_a_wake_is_refused() {
        let (c, clock) = cache();
        c.stamp_synced(BlockHeight::from_raw(9_000));
        clock.sleep(nanos(RESUMED_AFTER));
        assert_eq!(
            c.height(),
            Some(BlockHeight::from_raw(9_000)),
            "a sleep the instance does not call a wake"
        );
        clock.sleep(1);
        assert_eq!(c.height(), None, "a stamp from before a wake gated");
    }

    /// **A reply that crossed a wake is refused, though it arrived after
    /// the cache was cleared.** The read began, the machine slept past a
    /// wake, and the reply came after: dated at its start, it has the sleep
    /// behind it, so it is not held and the stamp says so. A read that
    /// crossed no sleep is held, and its age runs from its start.
    ///
    /// Red edit: date the stamp at its arrival (`stamp_synced` in place of
    /// `stamp_synced_read_at`) and the first assertion reads the stale
    /// height.
    #[test]
    fn a_reply_that_crossed_a_wake_is_refused() {
        let (c, clock) = cache();
        let began = c.begin_read();
        clock.sleep(nanos(RESUMED_AFTER) + 1);
        c.clear();
        let stamp = c.stamp_synced_read_at(began, BlockHeight::from_raw(9_000));
        assert_eq!(c.height(), None, "a reply read before the wake gated");
        assert_eq!(stamp, Stamp::Stale);

        let began = c.begin_read();
        awake(&clock, MAX_AGE);
        let stamp = c.stamp_synced_read_at(began, BlockHeight::from_raw(9_050));
        assert_eq!(stamp, Stamp::Held);
        assert_eq!(c.height(), Some(BlockHeight::from_raw(9_050)));
        awake(&clock, Duration::from_millis(1));
        assert_eq!(c.height(), None, "the age runs from the read's start");
    }

    /// A stale reply leaves the held tip as it was: absence of a fact.
    #[test]
    fn a_stale_reply_keeps_the_held_tip() {
        let (c, clock) = cache();
        let began = c.begin_read();
        awake(&clock, MAX_AGE + Duration::from_millis(1));
        c.stamp_synced(BlockHeight::from_raw(9_100));
        let stamp = c.stamp_synced_read_at(began, BlockHeight::from_raw(9_000));
        assert_eq!(stamp, Stamp::Stale);
        assert_eq!(c.height(), Some(BlockHeight::from_raw(9_100)));
    }

    /// The producer's part at a wake or a Tor restart: the held tip is
    /// forgotten at once, young as it is.
    #[test]
    fn clear_forgets_a_young_stamp() {
        let (c, _clock) = cache();
        c.stamp_synced(BlockHeight::from_raw(9_000));
        c.clear();
        assert_eq!(c.height(), None);
    }
}
