// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The carrier's two **derived** sizes — the emission window and the fragment
//! cap.
//!
//! # Not `inherited`, and the distinction is the point
//!
//! [`super::inherited`] holds the values the C++ relay block carried. These
//! two are **not** inherited: they replace
//! `CRYPTONOTE_NOISE_BYTES` (3 KiB) and `CRYPTONOTE_MAX_FRAGMENTS` (20), both
//! of which are deleted from C++ by the same change that adds this module —
//! discharging the FOLLOWUP `levin_notify.cpp` recorded beside its own guard
//! ("*the constants should cross to Rust and `NoiseQueues`' window should be
//! derived from them, at which point this assertion moves with them*").
//!
//! # Why the inherited pair could not stay
//!
//! Neither had a derivation. The 3 KiB window was a Monero cadence artifact,
//! and **`CRYPTONOTE_MAX_FRAGMENTS` was set equal to
//! [`noise_windows_in_epoch`]`(300)`** — the epoch *ceiling*
//! on the cap rather than a cap derived from the transactions it has to carry.
//! It was a number satisfying a constraint nobody had connected to its
//! subject, so it was unattached rather than wrong.

/// Bytes in one noise emission — every send, real fragment and dummy alike.
///
/// # A construction parameter, NOT a runtime reference
///
/// This sizes the dummy a caller hands to `NoiseQueues::new`. The queue's
/// own `window()` is `dummy.len()` **and nothing else**, deliberately: one
/// source of truth inside the queue is what makes the length property
/// checkable there. **Nothing may read this constant at send time.** If a
/// caller ever compares `queue.window()` against this value, the duplicate
/// that design removed is back — and the two can then disagree, which is
/// the length leak the invariant exists to prevent.
///
/// # Derivation
///
/// The modal transaction whole at **every** tree depth, plus its levin
/// envelope, plus margin:
///
/// | term | bytes |
/// | --- | --- |
/// | modal tx (1-in/2-out) at `MAX_TREE_DEPTH`, widest fee varint | 17,080 |
/// | `NOTIFY_NEW_TRANSACTIONS` envelope | 73 |
/// | **required** | **17,153** |
/// | this window | 20,480 |
/// | margin | 3,327 (19.4 %) |
///
/// The envelope is **not** a constant: it steps 70 → 71 → 73 B as the
/// blob's length varint widens (at 64 B and at 16 KiB), and each
/// additional transaction in a batch adds 2 B below 16 KiB and 4 B at or
/// above it. 73 is its value for one transaction anywhere above the 16 KiB
/// varint boundary, which covers this whole range — but the test measures
/// it rather than assuming it, because a
/// single reading at one blob size would have embedded a shape into a
/// shape-independent number.
///
/// Sized at *max* depth rather than genesis depth so the fragment count
/// cannot flip from 1 to 2 as the curve tree deepens: a hop that doubles on
/// a chain-state threshold is exactly the timing-observable drift a fixed
/// window exists to avoid.
///
/// **Not sized to hold the largest admissible transaction.** That is the
/// fragment cap's job ([`MAX_FRAGMENTS`]); conflating the two forces a
/// ~98 KiB window, which breaches
/// [`PER_NODE_CEILING_BYTES_PER_SEC`] — 39,063 B/s with Tor's two channels
/// against the 16,384 B/s cap. `tests/carrier_window.rs` asserts that
/// breach as the negative control, rather than leaving it as an assertion
/// in prose.
///
/// *(This cited "the pre-registered 8 KiB/s ceiling" until 2026-08-28, when
/// the denominator was ruled per node at 16 KiB/s. The conclusion is
/// unchanged — a ~98 KiB window breaches either figure by a wide margin — but
/// the constant is named now instead of a literal, so the next ceiling
/// change does not leave this paragraph behind.)*
///
/// The derivation is **enforced, not performed** — `tests/carrier_window.rs`
/// builds a real stem notice at the predicted size and asserts the link
/// layer cuts it into one window, so a proof-size change reds a test naming
/// this constant instead of silently eroding the margin. Both numbers above
/// are read back from `predict_size_and_weight` and the notice's encoder
/// there; neither is a literal the test could agree with by construction.
pub const WINDOW_BYTES: usize = 20_480;

/// The most windows one stem notice may occupy on a noise channel.
///
/// # Derived
///
/// The longest run of windows the link layer cuts a stem notice within its
/// cap into: `Window::longest_run` over `CAP_STEM_TRANSACTION`, a notice
/// carrying a transaction at the weight limit. Neither fact is linked by
/// this crate's default build, so the equality is held where both are:
/// at compile time in `shekyl-relay`'s `noise_queue`, and in
/// `tests/carrier_window.rs`, which also checks that every mineable shape
/// is within the cap. The byte figures live there, not here.
///
/// The weight limit is the right basis *here*, where it is a correctness
/// bound that does not drift as the tree deepens — unlike the window, which
/// is sized for the latency of the common case.
///
/// The same count is the grace a rebind waits (`REBIND_GRACE`), so one
/// ceiling sits above it: an epoch must afford a grace and a full run, twice
/// this constant, against [`noise_windows_in_epoch`]`(300) = 44`. Asserted in
/// `tests/carrier_window.rs`, and `shekyl-relay` refuses a shorter epoch at
/// construction.
pub const MAX_FRAGMENTS: u32 = 8;

/// Minimum gap between covert emissions, in **milliseconds**.
///
/// # No longer inherited, which is why it lives here
///
/// This was `inherited::NOISE_MIN_DELAY_SECS`, mirroring
/// `CRYPTONOTE_NOISE_MIN_DELAY` (10 s). That `#define` and
/// `CRYPTONOTE_NOISE_DELAY_RANGE` are **deleted from C++ by the same change
/// that moves the pair here** — they had zero readers, so keeping them would
/// have left two copies of a privacy constant with nothing forcing them to
/// agree, and this change makes them disagree. A mirror of nothing is not a
/// mirror; [`super::inherited`]'s own rule puts it in this module.
///
/// # Milliseconds, and the unit change is the safety mechanism
///
/// The shipped cadence is 3.333 s, which is not a whole number of seconds, so
/// seconds stopped being able to express it. Renaming `_SECS` to `_MS` is not
/// cosmetic: every consumer multiplied by 1 000, and a consumer missed during
/// a value-only edit would have compiled and run **1 000× wrong**. Renamed,
/// each one fails to build until it is read.
pub const NOISE_MIN_DELAY_MS: u32 = 3_333;

/// Width of the uniform jitter added to [`NOISE_MIN_DELAY_MS`], in
/// milliseconds. The draw is inclusive — `U[0, NOISE_DELAY_JITTER_MS]`.
///
/// **Must stay non-zero, and the reason is §56 rather than arithmetic.** At
/// zero the cadence has no width, the covert channel becomes a **metronome**,
/// and Q-11 Unit 2 disqualified that shape at a **1.000** re-identification
/// rate under the strong matcher — a fixed period is a permanent per-stream
/// identifier. The build fails rather than the daemon degrading, because the
/// failure is silent in both places it would land: the daemon would emit a
/// perfectly periodic carrier while still calling it jittered, and the Unit 2
/// sweep would run its `BoundedUniform` and `Metronome` arms on the *same law
/// under two names*.
///
/// # The jitter-to-base ratio is DOUBLED, deliberately — not preserved
///
/// Shipped was `10 s + U[0, 5 s]`: a ratio of **0.5**. This is
/// `3 333 + U[0, 3 334]`: a ratio of **1.0**. The cadence round was specified
/// as "preserving §56's ratio" and the numbers given did not preserve it — a
/// ratio-preserving 5 s mean would have been `4 000 + U[0, 2 000]`. Corrected
/// in the record rather than in the constants, because the doubling is in the
/// safe direction and is **measured**: more relative jitter is stronger
/// against a matcher, and §56.7's bounded residual falling 0.120 → 0.058 at a
/// 10 s blackout is that effect.
///
/// **Do not read 1.0 as the invariant.** §56 constrains the jitter to be
/// non-zero, and the real standing requirement is that jitter **scales with
/// the base rather than staying fixed** — a fixed width against a shrinking
/// base is the path back to the metronome. Neither 0.5 nor 1.0 is a derived
/// quantity; the warrant for this one is the linkage measurement, and a future
/// cadence should re-measure rather than copy the number.
///
/// # Why 3 334 and not 3 333
///
/// The odd split is what makes the mean **exactly** 5 000 ms:
/// `3 333 + 3 334/2`. A symmetric `3 333 + U[0, 3 333]` means 4 999.5 ms,
/// which puts the worst-posture node rate at 16 385.6 B/s — **1.6 B/s above**
/// [`PER_NODE_CEILING_BYTES_PER_SEC`], so the ceiling assert below would fail
/// on a rounding artifact rather than on a design decision. Half a
/// millisecond of asymmetry is not a privacy quantity; a ceiling that holds
/// by construction is.
pub const NOISE_DELAY_JITTER_MS: u32 = 3_334;

const _: () = assert!(
    NOISE_DELAY_JITTER_MS > 0,
    "covert cadence jitter must be non-zero: at zero the carrier is a \
     metronome, which Q-11 Unit 2 (§56) disqualified at a 1.000 \
     re-identification rate"
);

/// Mean covert cadence, in milliseconds: `min + width/2`, the jitter being
/// uniform and inclusive.
pub const MEAN_CADENCE_MS: u32 = NOISE_MIN_DELAY_MS + NOISE_DELAY_JITTER_MS / 2;

/// The mean wait, in milliseconds, of a stem arriving at a random moment
/// for the carrier's next window on its link (Rick, 2027-01-02).
///
/// Not [`MEAN_CADENCE_MS`], the mean gap between windows, and not half of
/// it: a stem lands partway through a gap, and more often in a long gap
/// than a short one. Its mean wait is the residual of the gap, `E[X²] /
/// 2E[X]`, for a gap `X` of [`NOISE_MIN_DELAY_MS`] (`a`) plus a uniform
/// jitter up to [`NOISE_DELAY_JITTER_MS`] (`b`). With `E[X] = a + b/2` and
/// `E[X²] = a² + ab + b²/3`, that is `(3a² + 3ab + b²) / (3(2a + b))`,
/// rounded to the nearest millisecond: 2,593 ms at today's cadence. It is
/// derived from the two cadence constants, so a cadence change moves it.
///
/// One window a hop: a stem notice longer than one window waits for more.
/// An **assumption** awaiting the carrier's test (`BA-T69`), which reads
/// the wait a stem actually spends.
///
/// Computed in `u32` without a cast: the numerator is about 78 million at
/// today's cadence, and a cadence large enough to overflow it fails the
/// build, since overflow in a constant is a compile error.
pub const MEAN_STEM_WINDOW_WAIT_MS: u32 = {
    let a = NOISE_MIN_DELAY_MS;
    let b = NOISE_DELAY_JITTER_MS;
    let numerator = 3 * a * a + 3 * a * b + b * b;
    let denominator = 3 * (2 * a + b);
    (numerator + denominator / 2) / denominator
};

const _: () = assert!(
    MEAN_CADENCE_MS == 5_000,
    "the cadence mean is the bandwidth denominator and every rate figure in \
     COVER_TRAFFIC_RESTORATION.md sec 3.3 is stated against exactly 5 000 ms"
);

/// Open links one node may put a substitution envelope on.
///
/// Clearnet today, so the count is 1 and a per-link rate is the node rate.
/// `NOISE_CHANNELS` is documented as *"max outbound connections **per
/// zone**"*; the node rate is this count times that. The multiplier stays
/// because the next open link is a ceiling change, not because a second
/// one is live.
///
/// # Not a count of encrypted networks
///
/// Tor is encrypted and takes no envelope (`TOR_COVER_POSTURE.md`). This
/// crate cannot import `ConnectorId`, so the number is stated here.
/// `shekyl-relay` asserts it equals the open-link walk over that enum.
/// Counting encrypted networks would bill Tor and omit the link the
/// envelope actually runs on.
pub const CEILING_ZONES: u32 = 1;

/// SUSTAINED cover-bandwidth ceiling, **per node**, in bytes per second.
///
/// # The denominator is per NODE, ruled 2026-08-28
///
/// `COVER_TRAFFIC_RESTORATION.md` §3.3 recorded the two halves of the old
/// comparison sitting on different denominators — an 8 KiB/s ceiling checked
/// against a per-*zone* figure — and left the ruling owed. It is per node.
/// One open link exists today, so the node rate is the per-link rate. The
/// signed cap remains 16 KiB/s, the figure ruled when two networks were
/// counted; today's emitter sits at half of it. A per-link ceiling would
/// leave the per-node total unbounded in the number of open links.
///
/// # SUSTAINED, and the word is load-bearing
///
/// The denominator is [`MEAN_CADENCE_MS`], so this bounds the **long-run mean**
/// the link is provisioned against: the signed cap, not the rate Tor emits
/// today. It is **not** an instantaneous cap. A jittered emitter's shortest
/// interval is [`NOISE_MIN_DELAY_MS`], so today's burst runs at
/// [`PER_NODE_PEAK_BYTES_PER_SEC`] — `mean / min` ≈ 1.50015× the 8 192 B/s
/// Tor sustains, and under this cap. Over any finite window the realised
/// average sits either side of that mean rather than under it.
///
/// That is inherent to a jittered cadence rather than a defect in the budget:
/// removing the overshoot means removing the jitter, which is the metronome
/// §56 disqualified. Both numbers are stated so a reader pricing a month uses
/// the mean and a reader sizing for burst uses the peak, instead of one number
/// being asked to do both jobs.
///
/// **Both are NODE-level.** Sizing a single circuit needs
/// [`PER_CIRCUIT_PEAK_BYTES_PER_SEC`], which is half the node peak — a
/// circuit carries one of Tor's two channels.
///
/// # It is a statement of maximum cost, not a bound with slack
///
/// The 2026-08-28 ruling set this at exact equality with two encrypted
/// networks: `20 480 B × 2 channels × 2 networks ÷ 5 s = 16 384 B/s`. One
/// encrypted network remains, so the emitter sustains
/// `20 480 × 2 × 1 ÷ 5 s = 8 192 B/s` and the assert below is `<=`. A second
/// encrypted network meets the cap. A third exceeds it and fails the build.
/// Shortening the cadence or widening the window does the same. The counted
/// pin in `tests/carrier_window.rs` is what makes the second network a
/// visible ceiling change rather than slack these constants absorb. Moving
/// the cap is an explicit edit with a reason, not a figure going stale in
/// a table.
pub const PER_NODE_CEILING_BYTES_PER_SEC: u32 = 16 * 1024;

// Cross-multiplied rather than divided, and the reason is the claim above.
// `PER_NODE_CEILING_BYTES_PER_SEC` says the ceiling holds *by construction*;
// an integer division floors, so a breach smaller than 1 B/s would satisfy a
// `rate <= ceiling` form while the true average sat over it. The rational
// comparison has no such gap — and a check that rounds cannot support a claim
// that the constants were chosen to avoid rounding.
const _: () = assert!(
    (WINDOW_BYTES as u64)
        * (super::inherited::NOISE_CHANNELS as u64)
        * (CEILING_ZONES as u64)
        * 1_000
        <= (PER_NODE_CEILING_BYTES_PER_SEC as u64) * (MEAN_CADENCE_MS as u64),
    "worst-posture cover bandwidth exceeds the per-node ceiling: WINDOW_BYTES \
     x NOISE_CHANNELS x CEILING_ZONES / mean cadence must stay at or under \
     PER_NODE_CEILING_BYTES_PER_SEC (COVER_TRAFFIC_RESTORATION.md sec 3.3)"
);

/// Peak cover bandwidth **per node**, in bytes per second — the aggregate
/// burst across every channel, as opposed to the sustained load the node is
/// provisioned for.
///
/// **NOT a circuit requirement.** A Tor circuit carries **one** of the two
/// channels, so sizing a circuit against this figure over-provisions it
/// by 2×. [`PER_CIRCUIT_PEAK_BYTES_PER_SEC`] is that number. The two were
/// conflated here in an earlier draft, which is easy to do and expensive in
/// the direction that wastes capacity.
///
/// Every channel emitting at [`NOISE_MIN_DELAY_MS`], the shortest interval the
/// cadence can draw. Derived rather than written, so it cannot drift from the
/// cadence it comes out of.
///
/// **Rounded UP, because it is advertised as an upper bound.** The exact value
/// is 12 289.23 B/s; flooring it to 12 289 publishes a "peak" the emitter
/// actually exceeds, which is the one direction a sizing figure must not err
/// in. `mean / min` is likewise **1.50015×** rather than exactly 1.5× — the
/// asymmetric jitter that makes the mean exact makes this ratio inexact, and
/// the two cannot both be round.
///
/// **Deliberately not asserted against a ceiling of its own.** No peak budget
/// has ever been pre-registered, and inventing one here would be a constant
/// with no warrant — the kind of number a later reader treats as derived
/// because it sits next to derived ones. What it is for is disclosure: §3.3's
/// figures are sustained, and an operator sizing a NODE's uplink needs this
/// one; a circuit probe wants [`PER_CIRCUIT_PEAK_BYTES_PER_SEC`].
pub const PER_NODE_PEAK_BYTES_PER_SEC: u32 = {
    let numerator = (WINDOW_BYTES as u64)
        * (super::inherited::NOISE_CHANNELS as u64)
        * (CEILING_ZONES as u64)
        * 1_000;
    let denominator = NOISE_MIN_DELAY_MS as u64;
    let raw = numerator.div_ceil(denominator);
    // Checked rather than assumed. Unlike `noise_windows_in_epoch`, the fit is
    // NOT provable from the shape of the expression: `peak = sustained x
    // mean/min`, and `mean/min` is unbounded as the jitter grows against the
    // base. It is ~1.50015x today; an assert is what keeps that from becoming a
    // silent truncation if it ever is not.
    assert!(
        raw <= u32::MAX as u64,
        "peak cover bandwidth no longer fits u32"
    );
    #[allow(clippy::cast_possible_truncation)]
    {
        raw as u32
    }
};

/// Peak cover bandwidth **per circuit**, in bytes per second.
///
/// One channel at the shortest interval the cadence can draw. This is the
/// figure a Tor **circuit** probe sizes against, because a circuit
/// carries one channel — [`PER_NODE_PEAK_BYTES_PER_SEC`] is two of these
/// aggregated and over-provisions a single circuit by 2×.
///
/// Exists as a constant rather than a division a reader performs, because the
/// two were conflated in prose across two documents one review round apart:
/// `COVER_TRAFFIC_RESTORATION.md`'s rig spec correctly wanted the per-channel
/// rate while this module described the node aggregate as "the burst a circuit
/// has to absorb". A named value cannot be picked up by the wrong reader as
/// easily as a sentence can.
///
/// **Rounds UP** for the same reason as the node figure: it is advertised as
/// an upper bound, and the exact rate is 6 144.61 B/s — a 6 KiB/s cap would be
/// 0.61 B/s under what one channel actually emits.
pub const PER_CIRCUIT_PEAK_BYTES_PER_SEC: u32 = {
    let raw = (WINDOW_BYTES as u64) * 1_000;
    let denominator = NOISE_MIN_DELAY_MS as u64;
    let ceil = raw.div_ceil(denominator);
    assert!(
        ceil <= u32::MAX as u64,
        "peak per-circuit bandwidth no longer fits u32"
    );
    #[allow(clippy::cast_possible_truncation)]
    {
        ceil as u32
    }
};

/// Sustained cover bandwidth **per circuit**, in bytes per second — one
/// channel at the mean cadence. The rig spec in
/// `COVER_TRAFFIC_RESTORATION.md` axis 2 sizes against this.
pub const PER_CIRCUIT_SUSTAINED_BYTES_PER_SEC: u32 = {
    let raw = (WINDOW_BYTES as u64) * 1_000 / (MEAN_CADENCE_MS as u64);
    assert!(
        raw <= u32::MAX as u64,
        "sustained per-circuit bandwidth no longer fits u32"
    );
    #[allow(clippy::cast_possible_truncation)]
    {
        raw as u32
    }
};

const _: () = assert!(
    (PER_CIRCUIT_PEAK_BYTES_PER_SEC as u64)
        * (super::inherited::NOISE_CHANNELS as u64)
        * (CEILING_ZONES as u64)
        >= PER_NODE_PEAK_BYTES_PER_SEC as u64,
    "the per-circuit peak times the channel count must cover the node peak: \
     if it does not, one of the two is derived from the wrong denominator"
);

/// Windows an epoch of `min_epoch_secs` affords at the **slowest** cadence
/// (`NOISE_MIN_DELAY_MS + NOISE_DELAY_JITTER_MS`).
///
/// Integer division: one window short of `MAX_FRAGMENTS * per_send` drops a
/// whole window. A roll that hands a channel to a different peer takes
/// effect after a grace of [`MAX_FRAGMENTS`] windows, in which a message in
/// flight finishes on the session it started on; a message queued behind it
/// needs one more run on the new binding. An epoch must afford both, or a
/// queued full-size message could wait across rolls without end.
///
/// This is the **ceiling** twice [`MAX_FRAGMENTS`] must stay under, not its
/// definition.
///
/// Moved here with the cadence it divides by, and now in milliseconds.
///
/// Widened to `u64` internally: `min_epoch_secs * 1_000` in `u32` caps the
/// domain at ~49 days of epoch and panics in debug above it. The epoch is a
/// security parameter that this arc has already discussed lengthening (§57's
/// second exit), so a silent domain limit on the function that prices it is
/// the wrong place to economise.
#[must_use]
// The `as u32` cannot truncate: `per_send` is 6 667 ms, comfortably over
// 1 000, so the quotient is strictly LESS than `min_epoch_secs` — which is
// already a `u32`. Widening the numerator removes the overflow without
// widening the result.
#[allow(clippy::cast_possible_truncation)]
pub const fn noise_windows_in_epoch(min_epoch_secs: u32) -> u32 {
    let per_send = (NOISE_MIN_DELAY_MS + NOISE_DELAY_JITTER_MS) as u64;
    ((min_epoch_secs as u64 * 1_000) / per_send) as u32
}
