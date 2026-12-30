// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Release-cooldown gate for `Release` (gate-4 §4.3; `PHASE_2B_FSM_RETOOL.md`
//! P2B-8 Q1/Q2). *(As written it also gated "`HoldingsUpdate`-drop (gate-4
//! §4.4)"; that kind is REJECTED 2026-09-20 and `Release` is the only exit.)*
//!
//! The cooldown anchor is a persona's **last-served settlement epoch**, and it is
//! *derived*, never stored (P2B-8 Q1/Q2 — "derive from the landed source of truth,
//! don't add a mutable field"). The caller derives it
//! (`shekyl-chain-rules`'s `release_last_served`) from the issued-draw index
//! over the cooldown's window, the epochs `current − (RELEASE_COOLDOWN_EPOCHS −
//! 1)` through `current`: for a compact holding, each held shard's latest epoch
//! in that window with a passed economy draw; for a complete tree, the latest
//! epoch with a passed support draw. A shard with no pass in the window is
//! omitted, so an empty result means no pass **in the window**, not that the
//! persona never served: an earlier pass has had its cooldown elapse and its
//! epoch reach its slash deadline, so it changes neither predicate. This module
//! owns the decisions on top: the whole-record anchor (max over shards, for
//! `Release`) and the cooldown predicate.
//!
//! ## The guarantee (ratified 2026-07-12, maintainer)
//!
//! **At `Release` legality, every settlement epoch up to and including the
//! record's last-served anchor has passed its slash deadline and been processed by
//! the deterministic slash scheduler**: any held-but-unserved failure at or before
//! the last serve has already been slashed on still-bonded collateral. Epochs
//! *after* the last serve (at most the cooldown window, unserved by definition,
//! earning nothing) are **exit-forgiven by construction**: slashability ends at the
//! `Release` connect, and the refund is never clawed back.
//!
//! [`release_cooldown_elapsed`] and the L16 pin hold it together, on every
//! schedule. The fold for epoch `E` runs in the block at
//! `slash_deadline_height(E) = last_block(E + k)`, `k` the slash grace
//! ([`SLASH_GRACE_EPOCHS`](crate::constants::SLASH_GRACE_EPOCHS)): the scheduler
//! folds every epoch whose deadline the connecting count (height plus one)
//! passes, with no cap per block. The cooldown first admits a `Release` for
//! anchor `L` in the first block of epoch `L + c`, `c` the cooldown in epochs. A
//! `Release` is judged against its parent's state (CEN-J16 reads the parent), and
//! that parent is `last_block(L + c − 1)`, at or past `last_block(L + k)` exactly
//! when `c > k`: the L16 pin (`ARCHIVAL_TIMING_CONSTANTS.md` §2.2), refused by
//! [`ArchivalParams::validate`](crate::ArchivalParams::validate) and asserted at
//! compile time beside `k ≥ 1` (`failure_window.rs`). So the block that folds
//! the anchor epoch has connected before any `Release` the cooldown admits.
//!
//! ## What the anchor cannot see: a pass not yet recorded (ruled 2026-12-23)
//!
//! The anchor is read from recorded passes, and a pass is recorded only when a
//! block admits its bundle, up to `W₂` blocks after the draw's own block
//! ([`SettlementSchedule::challenge_response_blocks`](crate::SettlementSchedule::challenge_response_blocks)).
//! So **a `Release` can connect while a pass from a draw within `W₂` is
//! unrecorded, and that pass then settles nothing**: the anchor is read without
//! it, the cooldown may count as elapsed, and the pass is recorded against a
//! record that holds no shard any more, which the fold of its epoch does not
//! count. This is accepted consensus behaviour, for compact records and
//! complete trees alike, at an epoch's start and in its middle. The only thing
//! lost is the releasing persona's own settlement of that epoch: no other
//! reader of a recorded pass exists (`ARCHIVAL_CONSENSUS_STATE.md`, "Readers of
//! a recorded pass"). A consensus rule that refused a `Release` over an open
//! draw could hold a stopped persona's bond for good, so there is none.
//!
//! The wait is the producer's. [`last_passes_recorded`] is the one predicate:
//! a wallet or a staking service posts no `Release` until it holds, and then
//! the anchor it reads counts every pass the persona earned.

use shekyl_types::BlockHeight;

use crate::consensus_state::SettlementSchedule;
use crate::pass_anchor::PASS_ANCHOR_LAG_BLOCKS;

/// The whole-record last-served settlement epoch: the max over the record's current
/// shards of each shard's last-served epoch (P2B-8 Q2 — the `Release` cooldown
/// anchor). `None` when no held shard has a pass in the cooldown's window.
///
/// `per_shard_served` carries each held shard's latest passed epoch in the window;
/// a shard with no pass there is omitted by the caller, so it cannot lower the max.
/// An empty slice therefore means no pass in the window (module docs), folding to
/// `None`.
#[must_use]
pub fn whole_record_last_served(per_shard_served: &[u64]) -> Option<u64> {
    per_shard_served.iter().copied().max()
}

/// Whether the release cooldown has elapsed at `current_settlement_epoch`, given the
/// derived `last_served_epoch` anchor (gate-4 §4.3: the cooldown is the grace window
/// *past* the last served epoch — sized so every epoch up to the anchor reaches its
/// slash deadline before the release can verify).
///
/// Elapsed iff `current_settlement_epoch >= last_served_epoch + cooldown`, the cooldown
/// `params`' (`RELEASE_COOLDOWN_EPOCHS` at the shipped set).
/// `RELEASE_COOLDOWN_EPOCHS` covers the slash grace by construction
/// (`ARCHIVAL_TIMING_CONSTANTS.md` §2.2 L16 pin: `RELEASE_COOLDOWN_EPOCHS >
/// SLASH_GRACE_EPOCHS`, both in epochs, so it holds on every schedule). A
/// persona with no **recorded** pass in the window (`None`) has no anchor to
/// wait for — every epoch it held without a recorded pass either was already
/// slashed at its deadline while bonded or falls in the exit-forgiven tail
/// (module docs) — so the cooldown is vacuously elapsed.
///
/// `None` does not say the persona earned nothing. A `Release` can connect
/// while a pass from a draw within `W₂` is unrecorded, and that pass then
/// settles nothing (module docs, "What the anchor cannot see"). The producer
/// waits it out with [`last_passes_recorded`]; consensus does not.
///
/// With the L16 pin it is the whole guarantee (module docs): every `Release` it
/// admits connects after the block that folds the anchor epoch.
#[must_use]
pub fn release_cooldown_elapsed(
    last_served_epoch: Option<u64>,
    current_settlement_epoch: u64,
    params: &crate::ArchivalParams,
) -> bool {
    match last_served_epoch {
        None => true,
        // `checked_add` keeps the documented predicate exactly: if the boundary epoch
        // `last + RELEASE_COOLDOWN_EPOCHS` overflows `u64` it is unreachable, so the
        // cooldown is reported not-elapsed (fail-closed) rather than saturating to a
        // false "elapsed" that would let a `Release` dodge the slashing window.
        Some(last) => match last.checked_add(params.release_cooldown_epochs) {
            Some(boundary) => current_settlement_epoch >= boundary,
            None => false,
        },
    }
}

/// How many blocks past the tip a persona stopped serving at one of its passes
/// can still be recorded: `L + W₂`.
///
/// The two terms, each from its owner:
///
/// - **`L`** ([`PASS_ANCHOR_LAG_BLOCKS`]). A persona signs a pass only for an
///   anchor within `L` of its own node's tip less the anchor depth (`SF-D5`,
///   `shekyl_p_serve::anchor_within_gate`), and a requester anchors at its own
///   tip less that depth. So the requester's tip, and with it the block whose
///   draw it read, is at most `L` above the persona's node's tip. This is also
///   what bounds a lagging node: a node more than `L` behind the network signs
///   nothing a requester asks, so its lag cannot put a pass further out than
///   `L` above the tip it reports.
/// - **`W₂`** ([`SettlementSchedule::challenge_response_blocks`](crate::SettlementSchedule::challenge_response_blocks)).
///   Admission records a pass for block `h`'s draw in a block at most `W₂`
///   above `h`.
///
/// The schedule is the caller's, as it is for every height-to-epoch question
/// (rule 171): a chain judged under another schedule has another `W₂`.
#[must_use]
pub fn late_pass_reach(schedule: SettlementSchedule) -> LatePassReach {
    match schedule.challenge_response_blocks() {
        None => LatePassReach::NoWindow,
        Some(window) => match window.get().checked_add(PASS_ANCHOR_LAG_BLOCKS.to_raw()) {
            Some(blocks) => LatePassReach::Blocks(blocks),
            None => LatePassReach::Unrepresentable,
        },
    }
}

/// [`late_pass_reach`]'s answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LatePassReach {
    /// The schedule has no response window: no pass is ever recorded, so
    /// there is nothing to wait for.
    NoWindow,
    /// A pass can be recorded up to this many blocks above the tip the
    /// persona stopped serving at.
    Blocks(u64),
    /// `L + W₂` does not fit a `u64`. Unreachable on any schedule a rule set
    /// admits; kept so the predicate refuses and never wraps.
    Unrepresentable,
}

/// The first height a record may be read at with every pass of a persona that
/// stopped serving at `served_until` already recorded: `served_until + L + W₂`
/// ([`late_pass_reach`]). `None` when that height does not fit, which
/// [`last_passes_recorded`] reads as not yet.
#[must_use]
pub fn last_passes_recorded_from(
    served_until: BlockHeight,
    schedule: SettlementSchedule,
) -> Option<BlockHeight> {
    match late_pass_reach(schedule) {
        LatePassReach::NoWindow => Some(served_until),
        LatePassReach::Blocks(blocks) => served_until
            .to_raw()
            .checked_add(blocks)
            .map(BlockHeight::from_raw),
        LatePassReach::Unrepresentable => None,
    }
}

/// Whether every pass a stopped persona signed is recorded in the chain state
/// read at `read_at` (ruled 2026-12-23; module docs, "What the anchor cannot
/// see").
///
/// **Not a consensus rule.** It is the producer's wait before a `Release`: the
/// wallet's exit-readiness check calls it, and a staking service that posts a
/// persona's `Release` calls the same function. Once it holds, the cooldown
/// anchor read from that same state counts every pass the persona earned, so
/// [`release_cooldown_elapsed`] on it cannot admit an exit that outruns one.
///
/// `served_until` is the tip of the persona's own node, read **after** the
/// persona's host stopped answering reads, and from a node that reports itself
/// synchronized. Read after, so it is at or above every tip the host gated a
/// signature on; the `L` term then covers the requester's side
/// ([`late_pass_reach`]). A requester that anchors deeper than its own tip is
/// outside the gate's bound and is held only by the node being synchronized at
/// that read, which is why a reading from a syncing node is not recorded.
///
/// `read_at` is the height of the block the bond record was read at, so the
/// wait and the anchor are judged on one view.
#[must_use]
pub fn last_passes_recorded(
    served_until: BlockHeight,
    read_at: BlockHeight,
    schedule: SettlementSchedule,
) -> bool {
    last_passes_recorded_from(served_until, schedule).is_some_and(|from| read_at >= from)
}

// A `release_cooldown_anchor_height` helper (the earliest block height at which
// `release_cooldown_elapsed` verifies — `(last_served + RELEASE_COOLDOWN_EPOCHS) × SEB`,
// the F-D6 anchor of `ARCHIVAL_EXIT_STANDOFF_FD4_WINDOW.md` §1.1) lived here from
// 2026-07-16 to 2026-07-17. Its only consumer was the F-D4 exit-standoff draw, deleted
// at Gate-6 §12.9 decision 5, which left it an armed primitive with no trigger — so it
// was deleted too (rule 15: dead code is audit surface). Reopen criterion (rule 21): a
// production caller that needs an earliest-spend *height* re-derives from the named
// consts at its own site, boundary-tests against `release_cooldown_elapsed` (the two
// must agree at the boundary, including the overflow arm), and specs its own
// requirements — this comment is the pointer, git history is the reference.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bond_floor::RELEASE_COOLDOWN_EPOCHS;

    // `RELEASE_COOLDOWN_EPOCHS` is generated from config (genesis value 2); the tests
    // read the constant rather than the literal so a re-pin re-derives them.
    const COOLDOWN: u64 = RELEASE_COOLDOWN_EPOCHS;

    #[test]
    fn genesis_cooldown_is_two_epochs() {
        // Guards the config-generated value against silent drift.
        assert_eq!(RELEASE_COOLDOWN_EPOCHS, 2);
    }

    #[test]
    fn whole_record_last_served_is_max_over_served_shards() {
        assert_eq!(whole_record_last_served(&[4, 9, 7]), Some(9));
    }

    #[test]
    fn whole_record_last_served_ignores_omitted_never_served_shards() {
        // Shards with no pass in the window are omitted by the caller, so the fold
        // sees only the passed maxima and cannot be lowered by an omitted shard.
        assert_eq!(whole_record_last_served(&[9, 3]), Some(9));
    }

    #[test]
    fn whole_record_last_served_none_when_never_served() {
        // Empty slice = the persona has served no shard at all.
        assert_eq!(whole_record_last_served(&[]), None);
    }

    #[test]
    fn cooldown_elapsed_at_the_boundary_epoch() {
        // Anchor E: earliest Release epoch is E + COOLDOWN (inclusive).
        let e = 100;
        assert!(release_cooldown_elapsed(
            Some(e),
            e + COOLDOWN,
            &crate::ArchivalParams::SHIPPED
        ));
    }

    #[test]
    fn cooldown_not_elapsed_one_epoch_before_the_boundary() {
        let e = 100;
        assert!(!release_cooldown_elapsed(
            Some(e),
            e + COOLDOWN - 1,
            &crate::ArchivalParams::SHIPPED
        ));
        assert!(!release_cooldown_elapsed(
            Some(e),
            e,
            &crate::ArchivalParams::SHIPPED
        )); // same epoch as last serve
    }

    #[test]
    fn cooldown_elapsed_well_past_the_boundary() {
        assert!(release_cooldown_elapsed(
            Some(100),
            1_000,
            &crate::ArchivalParams::SHIPPED
        ));
    }

    #[test]
    fn never_served_cooldown_is_vacuously_elapsed() {
        assert!(release_cooldown_elapsed(
            None,
            0,
            &crate::ArchivalParams::SHIPPED
        ));
    }

    #[test]
    fn cooldown_not_elapsed_when_boundary_overflows_u64() {
        // A last-served anchor so high that `last + RELEASE_COOLDOWN_EPOCHS` overflows
        // u64 has an unreachable boundary epoch: report not-elapsed (fail-closed), never
        // a saturated false "elapsed".
        assert!(!release_cooldown_elapsed(
            Some(u64::MAX),
            u64::MAX,
            &crate::ArchivalParams::SHIPPED
        ));
        assert!(!release_cooldown_elapsed(
            Some(u64::MAX - 1),
            u64::MAX,
            &crate::ArchivalParams::SHIPPED
        ));
    }

    /// The shipped reach is `L + W₂`, each read from its owner: the schedule's
    /// window and the pass anchor's lag. No literal stands in for either.
    #[test]
    fn the_late_pass_reach_is_the_lag_plus_the_response_window() {
        let schedule = crate::ArchivalParams::SHIPPED.schedule();
        let window = schedule
            .challenge_response_blocks()
            .expect("the shipped schedule has a response window")
            .get();
        assert_eq!(
            late_pass_reach(schedule),
            LatePassReach::Blocks(window + PASS_ANCHOR_LAG_BLOCKS.to_raw())
        );
    }

    /// The wait holds from `served_until + L + W₂`, and not one block before.
    #[test]
    fn the_last_passes_are_recorded_from_the_reach_and_not_a_block_before() {
        let schedule = crate::ArchivalParams::SHIPPED.schedule();
        let LatePassReach::Blocks(reach) = late_pass_reach(schedule) else {
            panic!("the shipped schedule has a reach");
        };
        let stopped = BlockHeight::from_raw(120_000);
        let from = BlockHeight::from_raw(120_000 + reach);
        assert_eq!(last_passes_recorded_from(stopped, schedule), Some(from));
        assert!(!last_passes_recorded(stopped, stopped, schedule));
        assert!(!last_passes_recorded(
            stopped,
            BlockHeight::from_raw(from.to_raw() - 1),
            schedule
        ));
        assert!(last_passes_recorded(stopped, from, schedule));
        assert!(last_passes_recorded(
            stopped,
            BlockHeight::from_raw(from.to_raw() + 1),
            schedule
        ));
    }

    /// A schedule too short to have a response window records no pass at all,
    /// so there is nothing to wait for (rule 43: no window is not a zero one).
    #[test]
    fn a_schedule_with_no_response_window_has_nothing_to_wait_for() {
        let short = crate::ArchivalParams {
            settlement_epoch_blocks: crate::constants::W2_EPOCH_DIVISOR - 1,
            ..crate::ArchivalParams::SHIPPED
        }
        .schedule();
        assert_eq!(short.challenge_response_blocks(), None);
        assert_eq!(late_pass_reach(short), LatePassReach::NoWindow);
        let stopped = BlockHeight::from_raw(7);
        assert!(last_passes_recorded(stopped, stopped, short));
    }

    /// The first block above `after` that a `Release` with cooldown anchor
    /// `anchor` can connect in, by [`release_cooldown_elapsed`] on each
    /// connecting height's epoch (CEN-J16 judges the block it connects in).
    fn first_release_block(
        anchor: u64,
        after: u64,
        schedule: SettlementSchedule,
        params: &crate::ArchivalParams,
    ) -> u64 {
        let mut h = after + 1;
        let boundary = schedule.open_height(anchor + params.release_cooldown_epochs);
        if h < boundary {
            assert!(!release_cooldown_elapsed(
                Some(anchor),
                schedule.epoch_at_height(boundary - 1),
                params
            ));
            h = boundary;
        }
        assert!(release_cooldown_elapsed(
            Some(anchor),
            schedule.epoch_at_height(h),
            params
        ));
        h
    }

    /// **Every epoch a stopped persona served is claimable by the first block
    /// its `Release` can connect in** (`STAKE_LIFECYCLE.md` §4, claims first).
    /// So claims first need not count an epoch served and not yet settled.
    ///
    /// On the shipped schedule, at both ends of the band the W₂ pin admits,
    /// and on levered regtest epochs with and without a response window: the
    /// persona's last pass is drawn at `d`, any block of its last epoch `A`,
    /// and its host goes down at `d` (the worst case is `d = last_block(A)`).
    ///
    /// 1. The pass is recorded by `d + L + W₂`, at or before the block that
    ///    folds `A`, so `Σwork(A)` counts it. That row is CEN-J23's citing
    ///    gate: `A` is claimable from the block after the fold.
    /// 2. The producer reads the record from [`last_passes_recorded_from`],
    ///    where the cooldown anchor counts that pass: it is `A`.
    /// 3. The first block a `Release` can connect in after that read is at
    ///    or after the first block a claim of `A` can.
    /// 4. The pins leave one cooldown, the slash grace plus one, and at it
    ///    the two first blocks are the same block: no slack.
    ///
    /// Red edit: read the record at `d`, dropping the producer's wait. The
    /// read misses the late pass and anchors on the persona's previous epoch,
    /// and at `d = last_block(A)` the `Release` is legal in the next block,
    /// a whole epoch before `A` is claimable.
    #[test]
    fn every_served_epoch_is_claimable_by_the_first_block_a_release_can_join() {
        let shipped = crate::ArchivalParams::SHIPPED;
        assert_eq!(shipped.validate(), Ok(()));
        assert_eq!(
            shipped.release_cooldown_epochs,
            crate::constants::SLASH_GRACE_EPOCHS + 1,
            "the two cooldown pins leave exactly the slash grace plus one"
        );
        let band_ends = [
            crate::constants::W2_MIN_DEFENSIBLE_BLOCKS * crate::constants::W2_EPOCH_DIVISOR,
            crate::constants::W2_MAX_DEFENSIBLE_BLOCKS * crate::constants::W2_EPOCH_DIVISOR,
        ];
        for seb in band_ends {
            let params = crate::ArchivalParams {
                settlement_epoch_blocks: seb,
                ..shipped
            };
            assert_eq!(params.validate(), Ok(()), "{seb} is inside the pins");
        }
        // The epoch the persona served last; it also served the one before.
        let served = 3;
        for seb in [
            2,
            crate::constants::W2_EPOCH_DIVISOR - 1,
            crate::constants::W2_EPOCH_DIVISOR,
            100,
            band_ends[0],
            band_ends[1],
            shipped.settlement_epoch_blocks,
        ] {
            let params = crate::ArchivalParams {
                settlement_epoch_blocks: seb,
                ..shipped
            };
            let schedule = params.schedule();
            let reach = match late_pass_reach(schedule) {
                LatePassReach::NoWindow => 0,
                LatePassReach::Blocks(blocks) => blocks,
                LatePassReach::Unrepresentable => panic!("{seb}: the reach fits"),
            };
            let fold = schedule.slash_deadline_height(served);
            let first_claimable = fold + 1;
            assert_eq!(
                schedule.open_height(served + params.release_cooldown_epochs),
                first_claimable,
                "{seb}: a Release is first legal in the block a claim of `A` is"
            );
            for d in schedule.open_height(served)..=schedule.last_block(served) {
                let recorded_by = d + reach;
                assert!(
                    recorded_by <= fold,
                    "{seb}, stop {d}: the last pass is recorded by {recorded_by}, after the fold \
                     at {fold}"
                );
                let read_at = last_passes_recorded_from(BlockHeight::from_raw(d), schedule)
                    .expect("the reach fits")
                    .to_raw();
                let anchor = if read_at >= recorded_by {
                    served
                } else {
                    served - 1
                };
                let release = first_release_block(anchor, read_at, schedule, &params);
                assert!(
                    release >= first_claimable,
                    "{seb}, stop {d}: a Release connects at {release}, and `A` is claimable from \
                     {first_claimable}"
                );
            }
        }
    }

    /// A stop so high the reach does not fit refuses; it never wraps to an
    /// early height.
    #[test]
    fn a_reach_past_u64_is_never_recorded() {
        let schedule = crate::ArchivalParams::SHIPPED.schedule();
        let stopped = BlockHeight::from_raw(u64::MAX - 1);
        assert_eq!(last_passes_recorded_from(stopped, schedule), None);
        assert!(!last_passes_recorded(
            stopped,
            BlockHeight::from_raw(u64::MAX),
            schedule
        ));
    }
}
