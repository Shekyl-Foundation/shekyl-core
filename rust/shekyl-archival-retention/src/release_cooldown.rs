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
/// persona with no pass in the window (`None`) has earned
/// nothing whose settlement the exit could outrun — every epoch it held without
/// serving either was already slashed at its deadline while bonded or falls in the
/// exit-forgiven tail (module docs) — so the cooldown is vacuously elapsed.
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
}
