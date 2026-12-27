// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The classifier, directly: a pure function of the row, the locks and the
//! horizon.

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
use shekyl_curve_primitives::Commitment;
use shekyl_types::{BlockCount, BlockHeight, GlobalOutputIndex, OutputIndexInTx, TxHash};

use super::{OutputState, Readiness, SpendHorizon, SpendReadiness};
use crate::send_journal_block::{InFlightSpendLocks, SendInputRef, SendJournalBlock};
use crate::transfer::{TransferDetails, UnspendableReason};

fn row(gindex: u64, eligible: u64) -> TransferDetails {
    TransferDetails {
        tx_hash: TxHash::from_bytes([1; 32]),
        internal_output_index: OutputIndexInTx::from_raw(0),
        global_output_index: GlobalOutputIndex::from_raw(gindex),
        block_height: BlockHeight::from_raw(eligible.saturating_sub(10)),
        key: ED25519_BASEPOINT_POINT,
        commitment: crate::OutputCommitment::of(&Commitment::new(Scalar::ZERO, 1_000)),
        payment_id: None,
        spent: false,
        spent_height: None,
        key_image: None,
        spending_tx_hash: None,
        source_ciphertext: None,
        output_handle: None,
        eligible_height: BlockHeight::from_raw(eligible),
        unspendable: None,
        fcmp_precomputed_path: None,
        receive_attribution: crate::ReceiveAttribution::default(),
    }
}

/// The lock set of one accepted in-flight send carrying `gindex`.
fn locked(gindex: u64) -> InFlightSpendLocks {
    let mut journal = SendJournalBlock::empty();
    journal.record_dispatched(
        [7; 32],
        crate::DispatchHeights {
            dispatched_at: BlockHeight::from_raw(90),
            reference: BlockHeight::from_raw(90),
        },
        0,
        Vec::new(),
        crate::SentInputs {
            signer: crate::KeySet::Principal,
            refs: vec![SendInputRef {
                gindex,
                amount: 1_000,
            }],
        },
        vec![0xAA],
    );
    assert!(journal.stamp_lock_baseline(&[7; 32], 90));
    journal.spend_locks()
}

fn none() -> InFlightSpendLocks {
    SendJournalBlock::empty().spend_locks()
}

/// `td`'s state at `h`, the rule resolved for one row.
fn state_at(td: &TransferDetails, h: SpendHorizon, locks: &InFlightSpendLocks) -> OutputState {
    match h.readiness() {
        SpendReadiness::TreeOnly(r) => td.state(r, locks),
        SpendReadiness::TreeAndDepth(r) => td.state(r, locks),
    }
}

/// Whether `h`'s rule spends a row of block `b`, eligible at `e`.
fn ready(h: SpendHorizon, b: BlockHeight, e: BlockHeight) -> bool {
    match h.readiness() {
        SpendReadiness::TreeOnly(r) => r.ready(b, e),
        SpendReadiness::TreeAndDepth(r) => r.ready(b, e),
    }
}

/// `ready_at` is the first tip at which a row is ready, for rows whose
/// eligible height is not their block's plus one fixed age (a timelock), at
/// the default and a raised reorg depth: the row is ready from that tip and
/// not before, the wait is its distance from the tip, and the wait is the
/// later of the tree's wait and the depth's. The balance keeps the least
/// `ready_at` over its incoming rows and measures the wait once
/// (`BalanceSummary::compute`). Bites if `ready_at` drifts from `ready`
/// or from the tree's own wait (`tip_blocks_until_in_tree`).
#[test]
fn ready_at_is_the_first_tip_a_row_is_ready() {
    for depth in [crate::MIN_REORG_DEPTH, BlockCount::from_raw(25)] {
        for block in 0..40u64 {
            for lock in [0u64, 3, 30] {
                let b = BlockHeight::from_raw(block);
                let e = BlockHeight::from_raw(block + 10 + lock);
                let at = SpendHorizon::at_tip(BlockHeight::ZERO, depth).ready_at(b, e);
                for tip in 0..120u64 {
                    let h = SpendHorizon::at_tip(BlockHeight::from_raw(tip), depth);
                    assert_eq!(
                        h.ready_at(b, e),
                        at,
                        "block {block}, lock {lock}, tip {tip}"
                    );
                    assert_eq!(
                        ready(h, b, e),
                        tip >= at.to_raw(),
                        "block {block}, lock {lock}, tip {tip}"
                    );
                    assert_eq!(h.wait(b, e), h.wait_until(at));
                    let depth_wait = (block + depth.to_raw()).saturating_sub(tip);
                    assert_eq!(
                        h.wait(b, e),
                        shekyl_curve_tree::tip_blocks_until_in_tree(e, h.tip())
                            .max(BlockCount::from_raw(depth_wait)),
                        "block {block}, lock {lock}, tip {tip}"
                    );
                }
            }
        }
    }
}

/// [`SpendHorizon::wait`] counts down one block per tip block and reaches
/// zero exactly at the first tip whose state is `Spendable`. That tip is
/// where a build first selects the output: the balance and the send path
/// decide by the same predicate. Bites if the balance's rule drifts from
/// the reference rule (the pre-A17 `tip >= eligible` read spendable 7
/// blocks early here).
///
/// Under the default reorg depth the tree decides that tip; under a depth
/// raised past the tree's wait, the depth does, and the wait counts down
/// to it the same way.
#[test]
fn the_wait_counts_down_to_the_tip_that_spends() {
    let eligible = 120;
    let td = row(5, eligible);
    let in_tree_from = eligible + shekyl_curve_tree::REF_ANCHOR_AGE.to_raw() + 1;
    let raised = BlockCount::from_raw(25);
    for depth in [crate::MIN_REORG_DEPTH, raised] {
        let mut spendable_at = None;
        let mut last_wait = None;
        for tip in 0..200u64 {
            let horizon = SpendHorizon::at_tip(BlockHeight::from_raw(tip), depth);
            match state_at(&td, horizon, &none()) {
                OutputState::Incoming => {
                    let wait = horizon.wait(td.block_height, td.eligible_height);
                    assert!(spendable_at.is_none(), "incoming again at {tip}");
                    if let Some(prev) = last_wait {
                        assert_eq!(wait, prev - BlockCount::ONE, "tip {tip}");
                    }
                    last_wait = Some(wait);
                }
                OutputState::Spendable => {
                    if spendable_at.is_none() {
                        assert_eq!(last_wait, Some(BlockCount::ONE), "one block before, wait 1");
                        assert_eq!(
                            horizon.wait(td.block_height, td.eligible_height),
                            BlockCount::ZERO
                        );
                        spendable_at = Some(tip);
                    }
                }
                other => panic!("tip {tip}: {other:?}"),
            }
        }
        let first = spendable_at.expect("spendable at some tip");
        assert_eq!(
            first,
            in_tree_from.max(td.block_height.to_raw() + depth.to_raw()),
            "depth {depth:?}: the later of the tree and the depth"
        );
        assert!(ready(
            SpendHorizon::at_tip(BlockHeight::from_raw(first), depth),
            td.block_height,
            td.eligible_height
        ));
    }
}

/// Below the anchoring floor no reference exists: every unspent, unlocked
/// output is incoming, with the wait counted through the first
/// reference.
#[test]
fn below_the_anchoring_floor_nothing_is_spendable() {
    let td = row(5, 1);
    let at = SpendHorizon::at_tip(BlockHeight::ZERO, crate::MIN_REORG_DEPTH);
    assert_eq!(at.reference(), None);
    assert_eq!(state_at(&td, at, &none()), OutputState::Incoming);
    assert!(at.wait(td.block_height, td.eligible_height) > BlockCount::ZERO);
}

/// The precedence: spent, unspendable, in flight, incoming, spendable.
/// Each flag outranks every flag below it, so a locked output that is
/// immature is in flight.
#[test]
fn each_state_outranks_the_ones_below_it() {
    let at = SpendHorizon::at_tip(BlockHeight::from_raw(500), crate::MIN_REORG_DEPTH);
    let immature = 499;

    let mut td = row(5, immature);
    assert!(matches!(state_at(&td, at, &none()), OutputState::Incoming));
    assert_eq!(state_at(&td, at, &locked(5)), OutputState::InFlight);
    td.unspendable = Some(UnspendableReason::PqcLeafMismatch);
    assert_eq!(state_at(&td, at, &locked(5)), OutputState::Unspendable);
    td.spent = true;
    assert_eq!(state_at(&td, at, &locked(5)), OutputState::Spent);

    let mature = row(6, 100);
    assert_eq!(state_at(&mature, at, &none()), OutputState::Spendable);
    let SpendReadiness::TreeOnly(rule) = at.readiness() else {
        panic!("the default depth is within the tree's wait");
    };
    assert!(mature.is_spendable(rule, &none()));
    assert_eq!(state_at(&mature, at, &locked(6)), OutputState::InFlight);
    assert!(!mature.is_spendable(rule, &locked(6)));
    assert_eq!(state_at(&mature, at, &locked(7)), OutputState::Spendable);
}

/// The plain rule a resolved rule stands for: the leaf in the reference
/// tree and the block the reorg depth deep.
fn plain_ready(h: SpendHorizon, b: BlockHeight, e: BlockHeight) -> bool {
    h.reference()
        .is_some_and(|r| shekyl_curve_tree::in_tree_at_reference(e, r))
        && b.saturating_add(h.reorg_depth) <= h.tip()
}

/// Each rule a horizon resolves to spends exactly what the plain rule
/// does, over tips below and past the anchoring floor, references at the
/// tip's anchor and lagging it, depths at the tree's wait and one either
/// side, and eligible heights the spendable age and 60 blocks past their
/// block. At the tip's anchor, the soonest wait a walk keeps
/// ([`Readiness::sooner`], [`Readiness::incoming_wait`]) is the least
/// [`SpendHorizon::wait`] of its incoming rows. Bites if the tree's rule
/// drops the depth where it binds, or a horizon resolves a binding depth
/// to the tree's rule.
#[test]
fn each_resolved_rule_is_the_plain_rule() {
    let cover =
        crate::transfer::SPENDABLE_AGE.to_raw() + 1 + shekyl_curve_tree::REF_ANCHOR_AGE.to_raw();
    let age = crate::transfer::SPENDABLE_AGE.to_raw();
    let mut resolved = [0u32; 2];
    for tip in 0..150u64 {
        let at = BlockHeight::from_raw(tip);
        for depth in [cover - 1, cover, cover + 1, 40].map(BlockCount::from_raw) {
            let mut horizons = vec![SpendHorizon::at_tip(at, depth)];
            for lag in [0u64, 5, 30] {
                if let Some(reference) = tip.checked_sub(lag) {
                    horizons.push(SpendHorizon::anchored(
                        at,
                        BlockHeight::from_raw(reference),
                        depth,
                    ));
                }
            }
            for (i, h) in horizons.into_iter().enumerate() {
                match h.readiness() {
                    SpendReadiness::TreeOnly(_) => resolved[0] += 1,
                    SpendReadiness::TreeAndDepth(_) => resolved[1] += 1,
                }
                let mut rows = Vec::new();
                for block in 0..140u64 {
                    for past in [age, 60] {
                        let (b, e) = (
                            BlockHeight::from_raw(block),
                            BlockHeight::from_raw(block + past),
                        );
                        assert_eq!(
                            ready(h, b, e),
                            plain_ready(h, b, e),
                            "tip {tip}, depth {depth:?}, horizon {i}, block {block}, eligible +{past}"
                        );
                        if !plain_ready(h, b, e) {
                            rows.push((b, e));
                        }
                    }
                }
                // The walk's soonest wait, at the tip's anchor (the
                // balance's horizon), over every incoming row.
                if i == 0 && !rows.is_empty() {
                    let least = rows.iter().map(|&(b, e)| h.wait(b, e)).min();
                    let kept = match h.readiness() {
                        SpendReadiness::TreeOnly(r) => soonest_wait(r, &rows),
                        SpendReadiness::TreeAndDepth(r) => soonest_wait(r, &rows),
                    };
                    assert_eq!(kept, least, "tip {tip}, depth {depth:?}");
                }
            }
        }
    }
    assert!(
        resolved.iter().all(|&n| n > 0),
        "both rules exercised: {resolved:?}"
    );
}

/// The wait a balance walk keeps for `rows`, all incoming.
fn soonest_wait<R: Readiness>(rule: R, rows: &[(BlockHeight, BlockHeight)]) -> Option<BlockCount> {
    rows.iter()
        .fold(None, |least, &(b, e)| Some(rule.sooner(least, b, e)))
        .map(|least| rule.incoming_wait(least))
}
