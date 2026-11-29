// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool's own bookkeeping over the harness chain: CEN-M1 before the
//! door, and a refusal that leaves no trace.

use shekyl_chain_rules::harness::fixture::{listed_on, spendable_chain};
use shekyl_chain_rules::{AdmissionPolicy, RuleSet, Tip};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_types::{BlockHash, BlockHeight, UnixSeconds};

use super::{Admission, Arrival, Duplicate, Pool, Step1};
use crate::door::Judged;

/// CEN-M1 answers before the door: a transaction the chain holds is a
/// duplicate even when its bytes would be refused — nothing is judged.
#[test]
fn a_transaction_the_chain_holds_is_a_duplicate_and_is_not_judged() {
    let base = spendable_chain();
    let tx = listed_on(&base, [0x41; 32]);
    let chain = base.with_transaction(tx.txid_parts().hash);
    let admission = chain.with_view(|view| {
        let mut pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        pool.admit(
            tx,
            UnixSeconds::from_raw(1),
            &view,
            &RuleSet::GENESIS,
            &AdmissionPolicy::GENESIS,
        )
        .unwrap()
    });
    assert_eq!(admission, Admission::Duplicate(Duplicate::OnChain));
}

/// The door's question before it verifies: a transaction the chain carries
/// is a duplicate, one it does not is not. Neither answer judges anything.
#[test]
fn duplicate_names_a_transaction_the_chain_carries_and_nothing_else() {
    let base = spendable_chain();
    let tx = listed_on(&base, [0x42; 32]);
    let txid = tx.txid_parts().hash;
    let chain = base.clone().with_transaction(txid);
    let (carried, absent) = chain.with_view(|view| {
        let pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        let carried = pool.duplicate(&txid, &view).unwrap();
        let absent = base.with_view(|bare| pool.duplicate(&txid, &bare).unwrap());
        (carried, absent)
    });
    assert_eq!(carried, Some(Duplicate::OnChain));
    assert_eq!(absent, None);
}

#[test]
fn a_refused_transaction_leaves_no_trace() {
    let chain = spendable_chain();
    let tx = listed_on(&chain, [0x42; 32]);
    chain.with_view(|view| {
        let mut pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        let admission = pool
            .admit_from(
                tx,
                Step1::Judge(None),
                Arrival::Carried,
                UnixSeconds::from_raw(1),
                &view,
                &RuleSet::GENESIS,
                &AdmissionPolicy::GENESIS,
            )
            .unwrap();
        // A block-carried body the door refuses is not held, whatever
        // refused it (CEN-K10: no reorg retention).
        assert!(
            matches!(admission, Admission::Refused(Judged::Stateless(_))),
            "a fixture body is refused on its bytes: {admission:?}"
        );
        assert!(pool.is_empty());
        assert!(pool.key_images().is_empty());
    });
}

fn marker(height: u64, byte: u8, work: u128) -> super::JudgedTip {
    super::JudgedTip {
        tip: Tip {
            height: BlockHeight::from_raw(height),
            hash: BlockHash::from_bytes([byte; 32]),
        },
        work: CumulativeDifficulty::from_raw(work),
    }
}

/// Fork-choice work orders the judged tip. A same-height reorg is heavier,
/// so it replaces the marker and a template on the old tip no longer
/// matches it. A lighter snapshot does not put the old tip back, and equal
/// work under two hashes clears the marker.
#[test]
fn work_orders_the_judged_tip_across_a_reorg() {
    let old = marker(4, 0xA1, 100);
    let same_height = marker(4, 0xB2, 140);
    let shorter = marker(3, 0xC3, 180);
    let tie = marker(4, 0xD4, 140);
    assert_eq!(super::judged_tip_after(None, old), Some(old));
    assert_eq!(super::judged_tip_after(Some(old), old), Some(old));
    assert_eq!(
        super::judged_tip_after(Some(old), same_height),
        Some(same_height)
    );
    assert_eq!(super::judged_tip_after(Some(old), shorter), Some(shorter));
    assert_eq!(
        super::judged_tip_after(Some(same_height), old),
        Some(same_height)
    );
    assert_eq!(super::judged_tip_after(Some(same_height), tie), None);
}

/// A refill does not make a held entry public: the entry may be this node's
/// own unbroadcast send, and a refill's sender is not trusted to say it is
/// out. A block carrying it does publish it.
/// Red edit: publish a duplicate for every public arrival, the refill's
/// included.
#[test]
fn a_refill_of_a_held_entry_leaves_it_unpublished_and_a_block_publishes_it() {
    let chain = spendable_chain();
    let tx = listed_on(&chain, [0x43; 32]);
    let unpublished = crate::record::PoolRecord {
        received: crate::record::ReceivedHour::from_raw(1),
        public: false,
    };
    chain.with_view(|view| {
        let mut pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        let txid = pool.plant(tx.clone(), unpublished);
        for (arrival, public) in [(Arrival::Refill, false), (Arrival::Carried, true)] {
            let admission = pool
                .admit_from(
                    tx.clone(),
                    Step1::Judge(None),
                    arrival,
                    UnixSeconds::from_raw(1),
                    &view,
                    &RuleSet::GENESIS,
                    &AdmissionPolicy::GENESIS,
                )
                .unwrap();
            assert_eq!(admission, Admission::Duplicate(Duplicate::InPool));
            assert_eq!(pool.record(&txid).map(|record| record.public), Some(public));
        }
    });
}

/// F41 (`POOL_OWNER_ROUND.md` §5f): an offer through a door of a
/// transaction the pool holds unshown walks a fresh offer's path and is
/// answered concealed; the pool holds nothing new and the entry stays
/// unshown. A shown entry, a refill and a block's carriage are plain
/// duplicates, with no walk. The fixture body fails step 1, so the walk
/// stops there; a real spend reaching `Room` is chain-ingest's
/// (`pool_door_tests`, `pool_owner_tests`). Red edit: answer a relayed
/// duplicate as `Duplicate::InPool` again.
#[test]
fn only_a_relayed_offer_of_an_unshown_entry_walks_the_fresh_path() {
    let chain = spendable_chain();
    let tx = listed_on(&chain, [0x44; 32]);
    let unpublished = crate::record::PoolRecord {
        received: crate::record::ReceivedHour::from_raw(1),
        public: false,
    };
    chain.with_view(|view| {
        let mut pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        let txid = pool.plant(tx.clone(), unpublished);
        let offer = |pool: &mut Pool, arrival| {
            pool.admit_from(
                tx.clone(),
                Step1::Judge(None),
                arrival,
                UnixSeconds::from_raw(2),
                &view,
                &RuleSet::GENESIS,
                &AdmissionPolicy::GENESIS,
            )
            .unwrap()
        };
        match offer(&mut pool, Arrival::Relayed) {
            Admission::Concealed(work) => {
                assert_eq!(work.end(), super::fresh::WalkEnd::StepOne);
            }
            other => panic!("a relayed offer of an unshown entry: {other:?}"),
        }
        assert_eq!(pool.len(), 1, "the walk holds nothing new");
        assert_eq!(pool.record(&txid), Some(unpublished), "nor shows the entry");
        assert_eq!(
            offer(&mut pool, Arrival::Refill),
            Admission::Duplicate(Duplicate::InPool),
            "a refill does not walk"
        );
        assert_eq!(
            offer(&mut pool, Arrival::Carried),
            Admission::Duplicate(Duplicate::InPool),
            "nor a block's carriage, which shows it"
        );
        assert_eq!(
            offer(&mut pool, Arrival::Relayed),
            Admission::Duplicate(Duplicate::InPool),
            "a shown entry is a plain duplicate"
        );
    });
}
