// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool across a block and across a restart. The pool has no file
//! (Rick, 2026-11-28): a restarted node starts with an empty pool and
//! admits again what it held when it arrives again. While it runs, the
//! reconcile at the tip brings what the pool holds up to the chain as it
//! stands (`DRS_E1_SPOOL.md` SPL-7).

use shekyl_chain_rules::AdmissionPolicy;
use shekyl_mempool::{Admission, Pool, ReadScope, Removed};
use shekyl_types::UnixSeconds;

use crate::pool_door_tests::{matured, paying_the_floor};

/// An empty pool over the scenario's chain, as a starting node makes one.
fn empty_pool(view: &shekyl_chain_store::store::SnapshotView<'_>) -> Pool {
    Pool::empty(view, shekyl_network::ChainNetwork::HARNESS).expect("the limits read")
}

/// Two spends held, one shown; a block mines the other; the reconcile at
/// the new tip removes the mined one, keeps the other admitted with its
/// public bit, and a second reconcile finds nothing left to do.
#[tokio::test]
async fn a_reconcile_brings_the_pool_up_to_the_chain() {
    let (mut scenario, mined) = matured("pool-restart").await;
    let a = paying_the_floor(&mut scenario, &mined, 0).await;
    let b = paying_the_floor(&mut scenario, &mined, 1).await;
    let (ida, idb) = (a.txid_parts().hash, b.txid_parts().hash);
    let policy = AdmissionPolicy::GENESIS;
    let mut pool = None;
    scenario
        .read_chain(|view, rule_set| {
            let mut held = empty_pool(view);
            for tx in [a.clone(), b] {
                assert_eq!(
                    held.admit(
                        tx,
                        ReadScope::Shown,
                        UnixSeconds::from_raw(1),
                        view,
                        &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                        &policy
                    )
                    .expect("no fault"),
                    Admission::Admitted {
                        evicted: Vec::new()
                    }
                );
            }
            assert!(held.fluffed(&idb), "b is shown");
            pool = Some(held);
        })
        .await;
    let mut pool = pool.expect("built");
    let _mined = scenario
        .mine_listing(vec![a])
        .await
        .unwrap_or_else(|o| panic!("a connects: {o}"));
    let (first, held, second) = scenario
        .read_chain(|view, rule_set| {
            let first = pool
                .reconcile(
                    view,
                    &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                    &policy,
                )
                .expect("reconciled");
            let held = (
                pool.relay_view().record(&ida).is_some(),
                pool.relay_view().record(&idb).map(|r| r.public),
            );
            let second = pool
                .reconcile(
                    view,
                    &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                    &policy,
                )
                .expect("again");
            (first, held, second)
        })
        .await;
    assert_eq!(first.removed, vec![(ida, Removed::Mined)]);
    assert_eq!(first.admitted, vec![idb]);
    assert_eq!(held, (false, Some(true)), "a gone, b held and still public");
    assert!(second.removed.is_empty(), "reconciled the first time");
    assert_eq!(second.admitted, vec![idb]);
    scenario.close().await;
}

/// A restart starts with an empty pool: what the last run held, a spend in
/// its stem phase included, is gone, the chain is untouched, and the spend
/// is admitted again when it arrives again (the wallet re-offers its own;
/// a peer's refill brings the rest).
#[tokio::test]
async fn a_restarted_pool_is_empty_and_admits_again_what_the_last_one_held() {
    let (mut scenario, mined) = matured("pool-discard").await;
    let spend = paying_the_floor(&mut scenario, &mined, 0).await;
    let txid = spend.txid_parts().hash;
    let policy = AdmissionPolicy::GENESIS;
    let digest_before = scenario.digest().await.expect("digest");
    scenario
        .read_chain(|view, rule_set| {
            let mut pool = empty_pool(view);
            let admitted = pool
                .admit(
                    spend.clone(),
                    ReadScope::Shown,
                    UnixSeconds::from_raw(1),
                    view,
                    &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                    &policy,
                )
                .expect("no fault");
            assert!(matches!(admitted, Admission::Admitted { .. }));
            assert!(
                pool.relay_view().record(&txid).is_some_and(|r| !r.public),
                "held in its stem phase when the node stops"
            );
        })
        .await;
    let readmitted = scenario
        .read_chain(|view, rule_set| {
            let mut pool = empty_pool(view);
            assert!(pool.relay_view().is_empty(), "the restart holds nothing");
            pool.admit(
                spend,
                ReadScope::Shown,
                UnixSeconds::from_raw(2),
                view,
                &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                &policy,
            )
            .expect("no fault")
        })
        .await;
    assert_eq!(
        readmitted,
        Admission::Admitted {
            evicted: Vec::new()
        }
    );
    assert_eq!(
        scenario.digest().await.expect("digest"),
        digest_before,
        "the chain is untouched"
    );
    scenario.close().await;
}

/// The reconcile removes an entry the door now refuses (the review of
/// #1102, S4): a spend held above the floor, then another body over the
/// same coinbase's image is mined; at the next reconcile the held one is
/// refused by CEN-I7, the door's answer, and leaves.
#[tokio::test]
async fn a_reconcile_removes_an_admitted_entry_the_chain_now_refuses() {
    use shekyl_chain_rules::CenRow;
    use shekyl_harness_spender::Spender;
    use shekyl_mempool::Judged;

    use crate::pool_door_tests::AT;
    use crate::test_support::h;

    let (mut scenario, mined) = matured("pool-keep-policy").await;
    let good = paying_the_floor(&mut scenario, &mined, 0).await;
    let fee = good.fee().expect("a spend carries a fee");
    let paid = {
        let spender = Spender::on(scenario.network_id(), &mined);
        spender.spend_coinbase(scenario.wallet(), h(0), h(AT), fee + 1_000)
    };
    let idp = paid.txid_parts().hash;
    let policy = AdmissionPolicy::GENESIS;
    let mut pool = None;
    scenario
        .read_chain(|view, rule_set| {
            let mut held = empty_pool(view);
            let admitted = held
                .admit(
                    paid,
                    ReadScope::Shown,
                    UnixSeconds::from_raw(1),
                    view,
                    &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                    &policy,
                )
                .expect("no fault");
            assert!(
                matches!(admitted, Admission::Admitted { .. }),
                "{admitted:?}"
            );
            pool = Some(held);
        })
        .await;
    let mut pool = pool.expect("built");
    let _mined = scenario
        .mine_listing(vec![good])
        .await
        .unwrap_or_else(|o| panic!("the other body connects: {o}"));
    let reconciled = scenario
        .read_chain(|view, rule_set| {
            pool.reconcile(
                view,
                &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                &policy,
            )
            .expect("reconciled")
        })
        .await;
    assert!(reconciled.admitted.is_empty());
    match reconciled.removed.as_slice() {
        [(id, Removed::Refused(Judged::Chain(refused)))] => {
            assert_eq!(*id, idp);
            assert_eq!(refused.rule, CenRow::I7);
        }
        other => panic!("it leaves on the door's answer: {other:?}"),
    }
    scenario.close().await;
}
