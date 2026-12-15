// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool's own bookkeeping over the harness chain: CEN-M1 before the
//! door, and a refusal that leaves no trace.

use std::collections::BTreeMap;

use shekyl_chain_rules::harness::fixture::{listed_on, paying_fee, spendable_chain};
use shekyl_chain_rules::{AdmissionPolicy, RuleSet, Tip};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_types::{BlockHash, BlockHeight, UnixSeconds};

use super::{Admission, Arrival, Duplicate, Pool, ReadScope, Step1};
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
            ReadScope::Shown,
            UnixSeconds::from_raw(1),
            &view,
            &crate::door::AtTip::read(&view, RuleSet::GENESIS).expect("the tip's facts"),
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
        let carried = pool.duplicate(&txid, ReadScope::Shown, &view).unwrap();
        let absent = base.with_view(|bare| pool.duplicate(&txid, ReadScope::Shown, &bare).unwrap());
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
                ReadScope::Held,
                UnixSeconds::from_raw(1),
                &view,
                &crate::door::AtTip::read(&view, RuleSet::GENESIS).expect("the tip's facts"),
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

/// The record a test plants an entry under, shown or not.
const fn planted(public: bool) -> crate::record::PoolRecord {
    crate::record::PoolRecord {
        received: crate::record::ReceivedHour::from_raw(1),
        public,
    }
}

/// CEN-M1 by what the caller may know (F41): an entry held unshown is a
/// duplicate to the operator and none to anyone else, until it is shown.
/// Red edit: answer `InPool` for every held entry whatever the scope.
#[test]
fn an_unshown_entry_is_a_duplicate_only_to_a_caller_who_may_know() {
    let chain = spendable_chain();
    let tx = listed_on(&chain, [0x45; 32]);
    chain.with_view(|view| {
        let mut pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        let txid = pool.plant(tx, planted(false));
        let asked = |pool: &Pool, scope| pool.duplicate(&txid, scope, &view).unwrap();
        assert_eq!(asked(&pool, ReadScope::Held), Some(Duplicate::InPool));
        assert_eq!(
            asked(&pool, ReadScope::Shown),
            None,
            "unshown: no duplicate"
        );
        assert!(pool.publish(&txid));
        assert_eq!(asked(&pool, ReadScope::Shown), Some(Duplicate::InPool));
    });
}

/// F41's final check: an offer is hidden when it is an entry held unshown
/// or spends a key image one spends; a shown entry's conflict and an offer
/// that touches nothing held are not. Red edit: read the shown map in
/// place of the whole one for the spent test: the conflict is not hidden.
#[test]
fn the_final_check_hides_an_unshown_entry_and_its_conflicts_only() {
    let chain = spendable_chain();
    let stem = listed_on(&chain, [0x50; 32]);
    let shown = listed_on(&chain, [0x51; 32]);
    chain.with_view(|view| {
        let mut pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        pool.plant(stem.clone(), planted(false));
        pool.plant(shown.clone(), planted(true));
        let hides = |tx: &shekyl_wire::Transaction| pool.hides(&tx.txid_parts().hash, tx);
        let stem_twin = paying_fee(listed_on(&chain, [0x50; 32]), 9);
        let shown_twin = paying_fee(listed_on(&chain, [0x51; 32]), 9);
        assert_ne!(stem_twin.txid_parts().hash, stem.txid_parts().hash);
        assert!(hides(&stem), "the unshown entry itself");
        assert!(hides(&stem_twin), "a conflict with it");
        assert!(!hides(&shown), "a shown entry is public");
        assert!(!hides(&shown_twin), "and so is a conflict with it");
        assert!(!hides(&listed_on(&chain, [0x52; 32])), "nothing held");
    });
}

/// The shown map is the key images of the public entries after every write
/// that holds, shows, drops or reinstalls one. Red edit: leave the shown
/// map alone in `publish`: the second check fails.
#[test]
fn the_shown_map_follows_every_write() {
    let chain = spendable_chain();
    let (stem, shown) = (listed_on(&chain, [0x53; 32]), listed_on(&chain, [0x54; 32]));
    chain.with_view(|view| {
        let mut pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        let stem = pool.plant(stem, planted(false));
        let shown = pool.plant(shown, planted(true));
        assert!(pool.shown_images_agree(), "held");
        assert!(pool.fluffed(&stem));
        assert!(pool.shown_images_agree(), "shown");
        assert!(!pool.shown_images.is_empty());
        pool.drop_held(&shown);
        assert!(pool.shown_images_agree(), "dropped");
        let mut key_images = pool.key_images().clone();
        key_images.remove(&stem, super::key_images_of(&pool.held()[&stem].tx));
        pool.install(&BTreeMap::from([(stem, None)]), key_images);
        assert!(pool.shown_images_agree(), "reinstalled");
        assert!(pool.shown_images.is_empty());
    });
}

/// A refill does not make a held entry public: the entry may be this node's
/// own unbroadcast send, and a refill's sender is not trusted to say it is
/// out. A block carrying it does publish it. The refill comes from a peer,
/// who may not know the entry, so it is no duplicate to the refill; the
/// fixture body fails step 1 there.
/// Red edit: publish every carried or refilled body.
#[test]
fn a_refill_of_a_held_entry_leaves_it_unpublished_and_a_block_publishes_it() {
    let chain = spendable_chain();
    let tx = listed_on(&chain, [0x43; 32]);
    chain.with_view(|view| {
        let mut pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        let txid = pool.plant(tx.clone(), planted(false));
        let mut offer = |arrival, scope| {
            pool.admit_from(
                tx.clone(),
                Step1::Judge(None),
                arrival,
                scope,
                UnixSeconds::from_raw(1),
                &view,
                &crate::door::AtTip::read(&view, RuleSet::GENESIS).expect("the tip's facts"),
                &AdmissionPolicy::GENESIS,
            )
            .unwrap()
        };
        assert!(matches!(
            offer(Arrival::Refill, ReadScope::Shown),
            Admission::Refused(Judged::Stateless(_))
        ));
        assert_eq!(
            offer(Arrival::Carried, ReadScope::Held),
            Admission::Duplicate(Duplicate::InPool)
        );
        assert!(pool.shown_images_agree());
        assert_eq!(pool.record(&txid).map(|record| record.public), Some(true));
    });
}

/// F41 (`POOL_OWNER_ROUND.md` §5f): an offer of an entry held unshown, from
/// a caller who may not know it, is judged as a fresh offer is and takes
/// the walk's answer: the fixture body fails step 1, as it does fresh. The
/// pool holds nothing new and the entry stays unshown. The operator is
/// told the duplicate, and so is anyone once the entry is shown. A real
/// spend that finds room is concealed (chain-ingest's `pool_door_tests`,
/// `pool_owner_tests`). Red edit: answer every held entry as
/// `Duplicate::InPool`.
#[test]
fn an_unshown_entry_offered_by_a_caller_who_may_not_know_is_judged_fresh() {
    let chain = spendable_chain();
    let tx = listed_on(&chain, [0x44; 32]);
    let fresh = listed_on(&chain, [0x46; 32]);
    chain.with_view(|view| {
        let mut pool = Pool::empty(&view, shekyl_chain_rules::HARNESS_NETWORK_ID).unwrap();
        let txid = pool.plant(tx.clone(), planted(false));
        let offer = |pool: &mut Pool, tx: &shekyl_wire::Transaction, scope| {
            pool.admit_from(
                tx.clone(),
                Step1::Judge(None),
                Arrival::Relayed,
                scope,
                UnixSeconds::from_raw(2),
                &view,
                &crate::door::AtTip::read(&view, RuleSet::GENESIS).expect("the tip's facts"),
                &AdmissionPolicy::GENESIS,
            )
            .unwrap()
        };
        let as_fresh = offer(&mut pool, &fresh, ReadScope::Shown);
        let held = offer(&mut pool, &tx, ReadScope::Shown);
        assert!(
            matches!(
                (&as_fresh, &held),
                (
                    Admission::Refused(Judged::Stateless(a)),
                    Admission::Refused(Judged::Stateless(b)),
                ) if a.rule == b.rule
            ),
            "the held entry is answered as a fresh body is: {as_fresh:?} / {held:?}"
        );
        assert_eq!(pool.len(), 1, "the walk holds nothing new");
        assert_eq!(
            pool.record(&txid),
            Some(planted(false)),
            "nor shows the entry"
        );
        assert_eq!(
            offer(&mut pool, &tx, ReadScope::Held),
            Admission::Duplicate(Duplicate::InPool),
            "the operator may know"
        );
        assert!(pool.fluffed(&txid));
        assert_eq!(
            offer(&mut pool, &tx, ReadScope::Shown),
            Admission::Duplicate(Duplicate::InPool),
            "a shown entry is a plain duplicate"
        );
    });
}
