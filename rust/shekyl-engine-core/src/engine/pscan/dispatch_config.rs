// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The dispatch driver's tuning: the reservation-stall alarm horizon and
//! its rationale, the send-time dispersal bound, and the finality depth a
//! plan's anchor reads (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.2, §6(b)).
//! [`super::dispatch`] re-exports [`DispatchConfig`].

use std::time::Duration;

use shekyl_archival_retention::ARCHIVAL_REORG_DEPTH_BLOCKS;
use shekyl_types::BlockCount;

/// The reservation-stall alarm horizon, in blocks past the tip a record was
/// first dispatched at (`Dispatched::at`). A dispatched claim, drain or exit
/// whose reservation has not settled after this many blocks raises the
/// operator alarm once per session.
///
/// It no longer governs bond posts (WR-Q3): a post's end date,
/// `reference_height + FCMP_REFERENCE_BLOCK_MAX_AGE`, always comes first,
/// and the driver stops sending at it. The rationale below was written for
/// the post and still sizes this horizon against the confirmation floor.
///
/// **Default rationale (rule 175), resolving `ARCHIVAL_BOND_WI3_DISPATCH.md`
/// §6(b).** §6(b) proposed reusing the submit-watchdog's escape horizon;
/// verification at source rejects that: the watchdog's block ceiling
/// (`WatchdogConfig::production`, the dispatched proof's life minus one block)
/// measures a probe of bytes still in the pool, but the pscan cannot confirm
/// a reservation until it is **reorg-deep** — at least
/// [`ARCHIVAL_REORG_DEPTH_BLOCKS`] (720) blocks behind tip — so a normally-mined
/// record would trip the watchdog's horizon before confirmation is
/// *possible*, a guaranteed false alarm. The bound here is derived instead,
/// with `P`'s own constants:
///
/// - *Lower bound:* strictly above `ARCHIVAL_REORG_DEPTH_BLOCKS` (720, the
///   confirmation floor) plus ordinary mine latency and a sweep cadence of
///   slack — anything lower alarms on the normal path.
/// - *What lies past it:* a dispatched transaction mines within
///   `PROOF_VALIDITY_HORIZON` (94) blocks of its build or never — after
///   that its reference has left the window and the pool removes it
///   (CEN-M10). So a reservation still unsettled at 720 + 94 = 814 blocks
///   cannot settle; an alarm past that is late, never false.
///
/// The default is the confirmation floor plus a 25 % margin: 900 blocks
/// (~30 h at 120 s), above both.
#[cfg_attr(
    not(all(test, feature = "gf7-hooks")),
    expect(
        dead_code,
        reason = "legacy staking: only the gf7 sealing run reaches it"
    )
)]
pub(crate) const DISPATCH_ALARM_HORIZON_BLOCKS: u64 =
    ARCHIVAL_REORG_DEPTH_BLOCKS + ARCHIVAL_REORG_DEPTH_BLOCKS / 4;

/// Tuning knobs for the dispatch driver.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DispatchConfig {
    /// Blocks past `Dispatched::at` after which an unsettled claim, drain or
    /// exit raises the reservation-stall alarm. Production is
    /// [`DISPATCH_ALARM_HORIZON_BLOCKS`]; see its rationale.
    pub alarm_horizon_blocks: BlockCount,
    /// Upper bound (exclusive) of the send-time dispersal draw (§3.2
    /// part 3): each dispatch sleeps `U[0, bound)` before the submit call,
    /// decorrelating the send from the sweep's tick phase. Production is
    /// the sweep cadence; `Duration::ZERO` disables the sleep (tests).
    pub dispersal_bound: Duration,
    /// The persona scan's finality depth: a plan's anchor term (BD-Q2).
    pub reorg_depth: BlockCount,
}

impl DispatchConfig {
    /// The production config: the derived alarm horizon + a dispersal draw
    /// spanning the sweep cadence (the tick interval is exactly the phase
    /// window the draw must cover).
    #[cfg_attr(
        not(all(test, feature = "gf7-hooks")),
        expect(
            dead_code,
            reason = "legacy staking: only the gf7 sealing run reaches it"
        )
    )]
    pub(crate) fn production(tick_interval: Duration) -> Self {
        Self {
            alarm_horizon_blocks: BlockCount::from_raw(DISPATCH_ALARM_HORIZON_BLOCKS),
            dispersal_bound: tick_interval,
            reorg_depth: BlockCount::from_raw(
                shekyl_archival_retention::effective_archival_reorg_depth_blocks(),
            ),
        }
    }
}
