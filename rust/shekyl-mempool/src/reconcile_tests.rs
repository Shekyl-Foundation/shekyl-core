// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A reconcile whose chain read faults changes nothing, and the next one
//! makes the same judgements. Reconciling real entries (mined, admitted
//! again, refused) needs real spends and is `shekyl-chain-ingest`'s.

use shekyl_chain_rules::harness::fixture::{listed_on, spendable_chain};
use shekyl_chain_rules::harness::FaultingView;
use shekyl_chain_rules::{AdmissionPolicy, RuleSet};
use shekyl_types::{KeyImage, TxHash};

use crate::pool::{Pool, PoolFault};
use crate::record::{PoolRecord, ReceivedHour};

const ADMITTED: PoolRecord = PoolRecord {
    received: ReceivedHour::from_raw(1),
    public: true,
};

/// A pool holding two fixture spends as admitted entries — each refused on
/// its bytes when judged again, so a reconcile removes both.
fn two_planted() -> (Pool, [TxHash; 2]) {
    let chain = spendable_chain();
    let mut pool = Pool::with_limits(
        crate::Limits {
            max_weight: u64::MAX,
        },
        shekyl_chain_rules::HARNESS_NETWORK_ID,
    );
    let a = pool.plant(listed_on(&chain, [0x41; 32]), ADMITTED);
    let b = pool.plant(listed_on(&chain, [0x42; 32]), ADMITTED);
    (pool, [a, b])
}

#[test]
fn a_chain_fault_mid_reconcile_leaves_the_pool_as_it_was() {
    let (mut pool, held) = two_planted();
    let images = pool.key_images().len();
    // The tip's facts are read off a chain that answers; the reconcile's
    // own view then faults.
    let at = spendable_chain().with_view(|view| {
        crate::door::AtTip::read(&view, RuleSet::GENESIS).expect("the tip's facts")
    });
    let fault = pool.reconcile(&FaultingView::default(), &at, &AdmissionPolicy::GENESIS);
    assert!(matches!(fault, Err(PoolFault::Chain(_))), "{fault:?}");
    assert_eq!(pool.len(), 2, "the index still holds both entries");
    assert_eq!(pool.key_images().len(), images, "and their key images");
    assert!(held.iter().all(|txid| pool.record(txid) == Some(ADMITTED)));
    assert_eq!(
        pool.key_images().spender(&KeyImage::from_bytes([0x41; 32])),
        Some(held[0])
    );

    // The retry makes the judgements the faulted one would have.
    let chain = spendable_chain();
    let reconciled = chain.with_view(|view| {
        let at = crate::door::AtTip::read(&view, RuleSet::GENESIS).expect("the tip's facts");
        pool.reconcile(&view, &at, &AdmissionPolicy::GENESIS)
            .unwrap()
    });
    assert_eq!(reconciled.removed.len(), 2);
    assert!(pool.is_empty() && pool.key_images().is_empty());
}
