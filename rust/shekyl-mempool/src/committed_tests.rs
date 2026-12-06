// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The ledger alone: when it hands a reconcile an [`Extension`], and what
//! the extension looks up. That the lookup's judgements are the door's is
//! `reconcile_tests.rs`'s.

use super::*;

/// The block at `height` on branch `branch`: its hash names both.
fn tip(height: u64, branch: u8) -> Tip {
    let mut hash = [branch; 32];
    hash[..8].copy_from_slice(&height.to_le_bytes());
    Tip {
        height: BlockHeight::from_raw(height),
        hash: BlockHash::from_bytes(hash),
    }
}

/// The block `at` on top of `parent`, spending the key images `spent`.
fn block(at: Tip, parent: Tip, spent: &[u8]) -> CommittedBlock {
    CommittedBlock {
        at,
        parent: parent.hash,
        spent: spent.iter().copied().map(image).collect(),
    }
}

/// Key image `n`.
fn image(n: u8) -> KeyImage {
    KeyImage::from_bytes([n; 32])
}

/// `count` blocks on branch `branch` above `from`, each spending nothing.
fn run(from: Tip, count: u64, branch: u8) -> Vec<CommittedBlock> {
    let mut parent = from;
    (1..=count)
        .map(|step| {
            let at = tip(from.height.to_raw() + step, branch);
            let made = block(at, parent, &[]);
            parent = at;
            made
        })
        .collect()
}

/// A ledger whose last reconcile was at `base`.
fn reconciled_at(base: Tip) -> Committed {
    let mut ledger = Committed::default();
    ledger.reconciled(Some(base));
    ledger
}

#[test]
fn the_blocks_from_the_base_to_the_tip_are_looked_up_in() {
    let base = tip(10, 0xA0);
    let (b11, b12) = (tip(11, 0xA0), tip(12, 0xA0));
    let mut ledger = reconciled_at(base);
    ledger.note(TipChange::Extended(vec![block(b11, base, &[0x11])]));
    ledger.note(TipChange::Extended(vec![block(b12, b11, &[0x12, 0x13])]));

    let to_12 = ledger
        .extension_to(Some(b12))
        .expect("every block on the way was told");
    assert!(to_12.spent_any(&[image(0x11)]));
    assert!(to_12.spent_any(&[image(0x50), image(0x13)]));
    assert!(!to_12.spent_any(&[image(0x50)]));
    assert!(!to_12.spent_any(&[]));

    // A reconcile at a tip the ledger passes through looks up only the
    // blocks below it.
    let to_11 = ledger.extension_to(Some(b11)).expect("on the way");
    assert!(to_11.spent_any(&[image(0x11)]));
    assert!(!to_11.spent_any(&[image(0x12)]));

    // At the base itself nothing happened on the way.
    let at_base = ledger
        .extension_to(Some(base))
        .expect("the base is on the way");
    assert!(!at_base.spent_any(&[image(0x11)]));
}

#[test]
fn a_block_the_pool_was_not_told_of_leaves_no_extension() {
    let base = tip(10, 0xA0);
    let blocks = run(base, 3, 0xA0);
    let mut ledger = reconciled_at(base);
    // The middle block's message never arrived.
    ledger.note(TipChange::Extended(vec![blocks[0].clone()]));
    ledger.note(TipChange::Extended(vec![blocks[2].clone()]));
    assert!(ledger.extension_to(Some(blocks[2].at)).is_none());
    // Nor does a tip the ledger never reached.
    assert!(ledger.extension_to(Some(tip(14, 0xA0))).is_none());
    // Nor a tip on another branch at a told height.
    assert!(ledger.extension_to(Some(tip(11, 0xB0))).is_none());
}

#[test]
fn a_rewind_leaves_no_extension_until_a_reconcile_finishes() {
    let base = tip(10, 0xA0);
    let b11 = tip(11, 0xA0);
    let mut ledger = reconciled_at(base);
    ledger.note(TipChange::Extended(vec![block(b11, base, &[])]));
    ledger.note(TipChange::Rewound);
    // The same block connected again: the chain under the pool did not
    // only grow, whatever the hashes say.
    ledger.note(TipChange::Extended(vec![block(b11, base, &[])]));
    assert!(ledger.extension_to(Some(b11)).is_none());
    assert!(ledger.extension_to(Some(base)).is_none());
    // A finished reconcile is the new base.
    ledger.reconciled(Some(b11));
    let b12 = tip(12, 0xA0);
    ledger.note(TipChange::Extended(vec![block(b12, b11, &[])]));
    assert!(ledger.extension_to(Some(b12)).is_some());
}

#[test]
fn an_admission_off_the_way_leaves_no_extension() {
    let base = tip(10, 0xA0);
    let b11 = tip(11, 0xA0);
    let mut ledger = reconciled_at(base);
    ledger.note(TipChange::Extended(vec![block(b11, base, &[])]));
    // Admitted at the base and at a block on the way: still looked up.
    ledger.admitted(base);
    ledger.admitted(b11);
    assert!(ledger.extension_to(Some(b11)).is_some());
    // A body a pop returned, admitted at the parent of the base: its
    // judgement stands on a chain the lookup does not walk.
    ledger.admitted(tip(9, 0xA0));
    assert!(ledger.extension_to(Some(b11)).is_none());
    // A finished reconcile judged it too.
    ledger.reconciled(Some(b11));
    assert!(ledger.extension_to(Some(b11)).is_some());
}

#[test]
fn a_pool_never_reconciled_has_no_extension() {
    let mut ledger = Committed::default();
    let b1 = tip(1, 0xA0);
    ledger.note(TipChange::Extended(vec![block(b1, tip(0, 0xA0), &[])]));
    assert!(ledger.extension_to(Some(b1)).is_none());
    // Nor one last reconciled at an empty chain.
    ledger.reconciled(None);
    assert!(ledger.extension_to(Some(b1)).is_none());
    assert!(ledger.extension_to(None).is_none());
}

#[test]
fn a_finished_reconcile_keeps_only_the_blocks_above_it() {
    let base = tip(10, 0xA0);
    let blocks = run(base, 3, 0xA0);
    let mut ledger = reconciled_at(base);
    ledger.note(TipChange::Extended(blocks.clone()));
    // The reconcile judged at 11 while 12 and 13 were committed.
    ledger.reconciled(Some(blocks[0].at));
    assert_eq!(ledger.blocks.len(), 2);
    assert!(
        ledger.extension_to(Some(blocks[2].at)).is_some(),
        "12 and 13 were told"
    );
}

#[test]
fn past_the_windows_span_the_ledger_forgets_its_base() {
    let base = tip(10, 0xA0);
    let reach = usize::try_from(LEDGER_REACH).expect("the span fits a count");
    let mut ledger = reconciled_at(base);
    let within = run(base, LEDGER_REACH, 0xA0);
    let last = within[reach - 1].at;
    ledger.note(TipChange::Extended(within));
    assert!(ledger.extension_to(Some(last)).is_some());
    let past = tip(last.height.to_raw() + 1, 0xA0);
    ledger.note(TipChange::Extended(vec![block(past, last, &[])]));
    assert!(ledger.blocks.is_empty());
    assert!(ledger.extension_to(Some(past)).is_none());
}
