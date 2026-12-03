// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool's owner over real spends, at its doors (`POOL_OWNER_ROUND.md`
//! §5a): who pays for the proofs (A2, A3), what a malformed verdict takes
//! with it (A5), and a held relayed lane that still serves reads and takes
//! other sources' offers (RV-9's second proof, in its owner-level form).
//!
//! Proofs are counted as step-1 runs on the owner's workers
//! ([`OnCopy::proofs_run`]); an answer comes after its proofs, so a count
//! read after the answer includes them.

use std::sync::mpsc::TryRecvError;

use shekyl_chain_rules::CenRow;
use shekyl_harness_spender::Spender;
use shekyl_mempool::owner::{Answer, Carriage, Outside, PROOF_WORKERS};
use shekyl_mempool::{Admission, Duplicate, Judged};
use shekyl_wire::{Ct, Transaction};

use crate::pool_door_tests::{matured, paying_the_floor, paying_the_floor_at, AT};
use crate::pool_owner_support::{held, offer, offer_from, offer_through, OnCopy, WAIT};
use crate::scenario::Scenario;
use crate::test_support::h;

fn admitted(answer: &Answer) -> bool {
    matches!(answer, Answer::Settled(Admission::Admitted { .. }))
}

/// `tx`'s answer from `door` as `carriage`, and the proofs it ran.
fn counted(
    pool: &OnCopy,
    door: &shekyl_mempool::owner::OutsideDoor,
    tx: &Transaction,
    carriage: Carriage,
) -> (Answer, u64) {
    let before = pool.proofs_run();
    let answer = offer_from(door, tx.clone(), carriage);
    (answer, pool.proofs_run() - before)
}

/// `tx` with one byte of its membership proof flipped: the same weight and
/// fee, so it passes the policy step, and refused on its bytes at step 1.
fn garbled(tx: &Transaction) -> Transaction {
    let mut tx = tx.clone();
    let Ct::Fcmp {
        prunable: Some(prunable),
        ..
    } = &mut tx.ct
    else {
        panic!("a spend carries its proof");
    };
    prunable.fcmp_proof[0] ^= 0x01;
    tx
}

/// A2 (amends RV-7): a peer's duplicate of a transaction this node holds
/// unpublished pays for its proofs in full and walks as a fresh offer does,
/// against what the peer may know, and is answered as concealed once the
/// walk finds it room (F41); once the transaction is shown, the peer's
/// duplicate runs none and is a plain duplicate. A free duplicate of an
/// unpublished transaction would tell the peer this node holds it. Red
/// edits: answer every held entry as a duplicate in `Pool::duplicate`: the
/// first count is 0; judge the walk against the whole key-image map: the
/// duplicate is refused at I7.
#[tokio::test]
async fn a_peers_duplicate_pays_for_its_proofs_until_the_transaction_is_shown() {
    let (mut scenario, mined) = matured("owner-a2").await;
    let paid = paying_the_floor(&mut scenario, &mined, 0).await;
    let pool = OnCopy::of(&mut scenario, "owner-a2-copy").await;
    assert!(admitted(&offer(&pool.owner.operator(), paid.clone())));
    let peer = pool.owner.outside(Outside::Peer(1));
    let unpublished = counted(&pool, &peer, &paid, Carriage::Stem);
    pool.owner.node().shown(paid.txid_parts().hash);
    let shown = counted(&pool, &peer, &paid, Carriage::Stem);
    drop(peer);
    drop(pool);
    scenario.close().await;
    assert!(
        matches!(unpublished.0, Answer::Settled(Admission::Concealed(_))),
        "unpublished: the duplicate's walk found it room: {:?}",
        unpublished.0
    );
    assert!(
        matches!(
            shown.0,
            Answer::Settled(Admission::Duplicate(Duplicate::InPool))
        ),
        "shown: {:?}",
        shown.0
    );
    assert_eq!(unpublished.1, 1, "an unpublished duplicate pays in full");
    assert_eq!(shown.1, 0, "a shown duplicate runs no proof");
}

/// A3 (amends RV-8): a proof result is kept only for a transaction refused
/// after it arrived as a broadcast. A twin over a shown spend's key image,
/// refused on CEN-I7 after its proofs, pays again on every stem resend;
/// sent as a broadcast it pays once, and its broadcast resend runs none.
/// A free stem resend would show this node had seen it. Red edit: keep a
/// stem's result (drop the carriage from the kept-result condition): the
/// second stem count is 0.
#[tokio::test]
async fn a_stem_resend_pays_again_and_a_broadcast_resend_does_not() {
    let (mut scenario, mined) = matured("owner-a3").await;
    let paid = paying_the_floor(&mut scenario, &mined, 0).await;
    let twin = {
        let fee = paid.fee().expect("a spend carries a fee");
        Spender::on(scenario.network_id(), &mined).spend_coinbase(
            scenario.wallet(),
            h(0),
            h(AT),
            fee + 1_000,
        )
    };
    let pool = OnCopy::of(&mut scenario, "owner-a3-copy").await;
    let paid_id = paid.txid_parts().hash;
    assert!(admitted(&offer(&pool.owner.operator(), paid)));
    // Shown, so its conflict is public: one held unshown is concealed
    // (`a_conflict_with_an_unshown_spend_is_concealed_from_a_peer_only`).
    pool.owner.node().shown(paid_id);
    let peer = pool.owner.outside(Outside::Peer(1));
    let stems = [
        counted(&pool, &peer, &twin, Carriage::Stem),
        counted(&pool, &peer, &twin, Carriage::Stem),
    ];
    let broadcasts = [
        counted(&pool, &peer, &twin, Carriage::Broadcast),
        counted(&pool, &peer, &twin, Carriage::Broadcast),
    ];
    drop(peer);
    drop(pool);
    scenario.close().await;
    for (answer, _) in stems.iter().chain(&broadcasts) {
        assert!(
            matches!(
                answer,
                Answer::Settled(Admission::Refused(Judged::Chain(refused)))
                    if refused.rule == CenRow::I7
            ),
            "refused for state, on the held spend's image: {answer:?}"
        );
    }
    assert_eq!(
        (stems[0].1, stems[1].1),
        (1, 1),
        "a stem pays on every send"
    );
    assert_eq!(
        (broadcasts[0].1, broadcasts[1].1),
        (1, 0),
        "a broadcast pays once; its resend reuses the kept result"
    );
}

/// F41 (`POOL_OWNER_ROUND.md` §5f), one rule for a duplicate and a
/// conflict: a twin over the key image of a spend this node holds unshown
/// is judged against what its caller may know. A peer, who may not know
/// the spend, is answered as the walk would have it admitted, and nothing
/// is held; the operator is told the conflict (CEN-I7). Once the spend is
/// shown the conflict is public, and the peer is told it too. The held
/// spend stays the one spender: the operator's offer of it is still a
/// duplicate. Red edit: drop the final check in `Pool::admit_from`: the
/// peer's twin reaches the key-image map as a second spender, and a debug
/// build's assertion stops the owner.
#[tokio::test]
async fn a_conflict_with_an_unshown_spend_is_concealed_from_a_peer_only() {
    let (mut scenario, mined) = matured("owner-f41-conflict").await;
    let paid = paying_the_floor(&mut scenario, &mined, 0).await;
    let twin = {
        let fee = paid.fee().expect("a spend carries a fee");
        Spender::on(scenario.network_id(), &mined).spend_coinbase(
            scenario.wallet(),
            h(0),
            h(AT),
            fee + 1_000,
        )
    };
    let pool = OnCopy::of(&mut scenario, "owner-f41-conflict-copy").await;
    let operator = pool.owner.operator();
    assert!(admitted(&offer(&operator, paid.clone())));
    let peer = pool.owner.outside(Outside::Peer(1));
    let unshown = offer_from(&peer, twin.clone(), Carriage::Stem);
    let to_operator = offer(&operator, twin.clone());
    let still_held = offer(&operator, paid.clone());
    pool.owner.node().shown(paid.txid_parts().hash);
    let shown = offer_from(&peer, twin, Carriage::Stem);
    drop(peer);
    drop(operator);
    drop(pool);
    scenario.close().await;
    assert!(
        matches!(unshown, Answer::Settled(Admission::Concealed(_))),
        "a peer is answered as an admission: {unshown:?}"
    );
    for (who, answer) in [
        ("the operator", &to_operator),
        ("a shown spend's peer", &shown),
    ] {
        assert!(
            matches!(
                answer,
                Answer::Settled(Admission::Refused(Judged::Chain(refused)))
                    if refused.rule == CenRow::I7
            ),
            "{who} is told the conflict: {answer:?}"
        );
    }
    assert!(
        matches!(
            still_held,
            Answer::Settled(Admission::Duplicate(Duplicate::InPool))
        ),
        "the spend is still the one held: {still_held:?}"
    );
}

/// A5 (the owner's half): a peer whose offer is refused on its bytes has
/// its other waiting offers answered `Dropped` — the relay closes the
/// session on that verdict, and what it sent behind the bad offer goes with
/// it. The three offers are queued deterministically: the node is behind,
/// so the relayed lane is not served, and a read sent after them is
/// answered only once all three are in the lane. Caught up, the lane takes
/// the bad offer first (one relayed proof at a time), and the other two
/// wait behind it. Red edit: drop the lane close on a `Stateless` verdict
/// from a peer: the two good offers are judged and admitted.
#[tokio::test]
async fn a_malformed_offer_takes_its_peers_waiting_offers() {
    let (mut scenario, mined) = matured("owner-a5").await;
    let good = [
        paying_the_floor(&mut scenario, &mined, 0).await,
        paying_the_floor(&mut scenario, &mined, 1).await,
    ];
    let bad = garbled(&paying_the_floor(&mut scenario, &mined, 2).await);
    let pool = OnCopy::of(&mut scenario, "owner-a5-copy").await;
    let node = pool.owner.node();
    let operator = pool.owner.operator();
    let peer = pool.owner.outside(Outside::Peer(1));
    node.set_behind(true);
    let bad_answer = offer_through(&peer, bad, Carriage::Stem);
    let waiting: Vec<_> = good
        .iter()
        .map(|tx| offer_through(&peer, tx.clone(), Carriage::Stem))
        .collect();
    let rows = held(&operator);
    assert!(rows.is_empty(), "nothing judged while behind");
    for answer in waiting.iter().chain([&bad_answer]) {
        assert_eq!(answer.try_recv().err(), Some(TryRecvError::Empty), "queued");
    }
    node.set_behind(false);
    let bad_answer = bad_answer.recv_timeout(WAIT).expect("answered");
    let waited: Vec<Answer> = waiting
        .iter()
        .map(|answer| answer.recv_timeout(WAIT).expect("answered"))
        .collect();
    let rows = held(&operator);
    drop(peer);
    drop(pool);
    scenario.close().await;
    assert!(
        matches!(
            bad_answer,
            Answer::Settled(Admission::Refused(Judged::Stateless(_)))
        ),
        "refused on its bytes: {bad_answer:?}"
    );
    for answer in &waited {
        assert!(matches!(answer, Answer::Dropped), "{answer:?}");
    }
    assert!(rows.is_empty(), "nothing the peer sent is held");
}

/// RV-9's second proof, at the owner: a held relayed lane does not hold the
/// owner. With one peer's offer waiting (the node behind, so no relayed
/// proof runs), another session's `read_shown` is answered, another
/// source's offer is taken into the lane — held, not ignored and not
/// answered — and the operator's reads are served; caught up, both waiting
/// offers are judged and admitted. The owner's thread runs no proof, so
/// nothing a proof waits on is what a read waits on.
///
/// A worker held mid-proof is
/// `a_worker_held_mid_proof_leaves_the_owner_serving`'s.
#[tokio::test]
async fn a_held_relayed_lane_still_serves_reads_and_takes_offers() {
    let (mut scenario, mined) = matured("owner-rv9").await;
    let first = paying_the_floor(&mut scenario, &mined, 0).await;
    let second = paying_the_floor(&mut scenario, &mined, 1).await;
    let pool = OnCopy::of(&mut scenario, "owner-rv9-copy").await;
    let node = pool.owner.node();
    let operator = pool.owner.operator();
    let held_peer = pool.owner.outside(Outside::Peer(1));
    let other = pool.owner.outside(Outside::Peer(2));
    node.set_behind(true);
    let waiting = offer_through(&held_peer, first, Carriage::Stem);
    let shown = other
        .read_shown()
        .expect("one read in flight")
        .recv_timeout(WAIT)
        .expect("a read is answered while the lane holds");
    let taken = offer_through(&other, second, Carriage::Stem);
    let rows = held(&operator);
    let still = (waiting.try_recv().err(), taken.try_recv().err());
    node.set_behind(false);
    let answers = (
        waiting.recv_timeout(WAIT).expect("answered"),
        taken.recv_timeout(WAIT).expect("answered"),
    );
    let after = held(&operator).len();
    drop((held_peer, other));
    drop(pool);
    scenario.close().await;
    assert!(shown.is_empty(), "the read answers: nothing is shown");
    assert!(rows.is_empty(), "the operator's read answers too");
    assert_eq!(
        still,
        (Some(TryRecvError::Empty), Some(TryRecvError::Empty)),
        "both offers wait in the lane: neither ignored nor answered"
    );
    assert!(admitted(&answers.0) && admitted(&answers.1), "{answers:?}");
    assert_eq!(after, 2, "both are held once judged");
}

/// RV-9's second proof with the relayed workers held mid-proof: one peer's
/// offer on each proof worker the relayed lane may take, each held by the
/// test, and one more source's offer taken into the lane, held too if it
/// ever reaches a worker. While they are held another session's read is
/// answered, the operator's read is answered, the chain's reconcile at the
/// tip is answered, and a body a block carried is proved on the chain's
/// lane and answered: the chain keeps its own worker, so the relayed lane
/// never took it. Released, every offer is admitted.
/// Red edits: run step 1 on the owner's thread (every read then waits on
/// the held proofs); let the relayed lane take the chain's worker (the last
/// offer holds it, and the carried body is never answered).
#[tokio::test]
async fn a_worker_held_mid_proof_leaves_the_owner_serving() {
    let relayed = u64::try_from(PROOF_WORKERS - 1).expect("a handful of workers");
    // One coinbase per relayed worker, one for the offer that waits and one
    // for the carried body: one block past `AT` matures the fourth.
    let mut scenario = Scenario::open("owner-held-worker");
    let mined = scenario.mine(AT + 1).await;
    let mut spends = Vec::new();
    for coinbase in 0..=relayed {
        spends.push(paying_the_floor_at(&mut scenario, &mined, coinbase, h(AT + 1)).await);
    }
    let carried_body = paying_the_floor_at(&mut scenario, &mined, relayed + 1, h(AT + 1)).await;
    let last = spends.pop().expect("one spend past the relayed workers");
    let pool = OnCopy::of(&mut scenario, "owner-held-worker-copy").await;
    let node = pool.owner.node();
    let operator = pool.owner.operator();
    let held_peers: Vec<_> = (0..relayed)
        .map(|peer| pool.owner.outside(Outside::Peer(peer + 1)))
        .collect();
    let other = pool.owner.outside(Outside::Peer(relayed + 1));
    pool.probe.hold_only(
        spends
            .iter()
            .chain(std::iter::once(&last))
            .map(|tx| tx.txid_parts().hash),
    );
    let waiting: Vec<_> = held_peers
        .iter()
        .zip(spends)
        .map(|(door, tx)| offer_through(door, tx, Carriage::Stem))
        .collect();
    await_runs(&pool, relayed);
    let shown = other
        .read_shown()
        .expect("one read in flight")
        .recv_timeout(WAIT)
        .expect("a read is answered while the workers are held");
    let rows = held(&operator);
    let reconciled = node
        .tip_moved()
        .expect("the owner runs")
        .recv_timeout(WAIT)
        .expect("the reconcile is answered while the relayed workers are held");
    let taken = offer_through(&other, last, Carriage::Stem);
    let _round_trip = held(&operator);
    // Kept, not asserted yet: a panic while the workers are held would hang
    // the owner's stop on them.
    let carried = node
        .carried(vec![carried_body])
        .expect("the owner runs")
        .recv_timeout(WAIT);
    let still: Vec<_> = waiting
        .iter()
        .chain(std::iter::once(&taken))
        .map(|answer| answer.try_recv().err())
        .collect();
    let runs_while_held = pool.probe.runs();
    pool.probe.release();
    let answers: Vec<_> = waiting
        .iter()
        .chain(std::iter::once(&taken))
        .map(|answer| answer.recv_timeout(WAIT).expect("answered"))
        .collect();
    let after = held(&operator).len();
    drop((held_peers, other));
    drop(pool);
    scenario.close().await;
    assert!(shown.is_empty(), "the read answers: nothing is shown");
    assert!(rows.is_empty(), "the operator's read answers too");
    assert!(reconciled.is_ok(), "{reconciled:?}");
    let carried =
        carried.expect("the chain's carried body is proved while the relayed workers are held");
    assert!(
        matches!(
            carried.offers.admissions.as_slice(),
            [(_, Admission::Admitted { .. })]
        ),
        "{:?}",
        carried.offers.admissions
    );
    assert!(
        still
            .iter()
            .all(|answer| *answer == Some(TryRecvError::Empty)),
        "the held offers are on their workers and the last waits in the lane: {still:?}"
    );
    assert_eq!(
        runs_while_held,
        relayed + 1,
        "the relayed lane's held runs and the chain's carried body, no other"
    );
    assert!(answers.iter().all(admitted), "{answers:?}");
    assert_eq!(
        after,
        PROOF_WORKERS + 1,
        "every offer and the carried body are held"
    );
}

/// Wait until the owner's workers have started `runs` proofs.
fn await_runs(pool: &OnCopy, runs: u64) {
    let deadline = std::time::Instant::now() + WAIT;
    while pool.probe.runs() < runs {
        assert!(
            std::time::Instant::now() < deadline,
            "proof {runs} never started"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// A4 with an offer already on a worker: the node falls behind while a
/// peer's proof runs. That offer finishes and is answered; another
/// source's offer, waiting in the relayed lane, is not judged while the
/// node is behind, and is once it is synchronised again. Red edit: let
/// `behind` stop an offer already dispatched (drop its answer): the first
/// is never answered.
#[tokio::test]
async fn an_offer_on_a_worker_finishes_when_the_node_falls_behind_and_the_rest_wait() {
    let (mut scenario, mined) = matured("owner-behind-mid-proof").await;
    let first = paying_the_floor(&mut scenario, &mined, 0).await;
    let second = paying_the_floor(&mut scenario, &mined, 1).await;
    let pool = OnCopy::of(&mut scenario, "owner-behind-mid-proof-copy").await;
    let node = pool.owner.node();
    let operator = pool.owner.operator();
    let (a, b) = (
        pool.owner.outside(Outside::Peer(1)),
        pool.owner.outside(Outside::Peer(2)),
    );
    pool.probe.hold();
    let on_worker = offer_through(&a, first, Carriage::Stem);
    await_runs(&pool, 1);
    let waiting = offer_through(&b, second, Carriage::Stem);
    let _round_trip = held(&operator);
    node.set_behind(true);
    let _round_trip = held(&operator);
    pool.probe.release();
    let finished = on_worker
        .recv_timeout(WAIT)
        .expect("the dispatched offer answers");
    let while_behind = waiting.recv_timeout(std::time::Duration::from_millis(500));
    let runs_behind = pool.probe.runs();
    node.set_behind(false);
    let served = waiting
        .recv_timeout(WAIT)
        .expect("served once synchronised");
    drop((a, b, operator, node));
    drop(pool);
    scenario.close().await;
    assert!(admitted(&finished), "{finished:?}");
    assert!(
        while_behind.is_err(),
        "nothing waiting is judged while behind: {while_behind:?}"
    );
    assert_eq!(runs_behind, 1, "no second proof while behind");
    assert!(admitted(&served), "{served:?}");
}

/// A5 in a running owner, and the worker a closed source holds: a peer
/// whose session closes while its first offer is on a worker has the
/// offer behind it answered `Dropped` at once. The proof already running
/// is not given back early: another source's offer waits for that worker
/// until the proof returns, and only then is judged (the RPC gate's
/// "the permit is held until the work returns, not the handler"). Red
/// edits: free the capacity when the source closes (the third offer is
/// judged while the proof runs); keep a closed source's waiting offers
/// (the second is never dropped).
#[tokio::test]
async fn a_closed_source_loses_its_waiting_offers_and_keeps_its_worker_to_the_end() {
    let (mut scenario, mined) = matured("owner-closed-mid-proof").await;
    let first = paying_the_floor(&mut scenario, &mined, 0).await;
    let second = paying_the_floor(&mut scenario, &mined, 1).await;
    let third = paying_the_floor(&mut scenario, &mined, 2).await;
    let pool = OnCopy::of(&mut scenario, "owner-closed-mid-proof-copy").await;
    let operator = pool.owner.operator();
    let closing = pool.owner.outside(Outside::Peer(1));
    let other = pool.owner.outside(Outside::Peer(2));
    pool.probe.hold();
    let on_worker = offer_through(&closing, first, Carriage::Stem);
    await_runs(&pool, 1);
    let behind_it = offer_through(&closing, second, Carriage::Stem);
    let _round_trip = held(&operator);
    drop(closing);
    let dropped = behind_it
        .recv_timeout(WAIT)
        .expect("the waiting offer answers");
    let later = offer_through(&other, third, Carriage::Stem);
    let _round_trip = held(&operator);
    let still = later.try_recv().err();
    let runs_while_held = pool.probe.runs();
    pool.probe.release();
    let finished = on_worker
        .recv_timeout(WAIT)
        .expect("the running proof answers");
    let served = later
        .recv_timeout(WAIT)
        .expect("the other source is served");
    drop((other, operator));
    drop(pool);
    scenario.close().await;
    assert!(matches!(dropped, Answer::Dropped), "{dropped:?}");
    assert_eq!(
        (still, runs_while_held),
        (Some(TryRecvError::Empty), 1),
        "the closed source's proof still holds its worker"
    );
    assert!(
        matches!(finished, Answer::Settled(_)),
        "the running proof is answered: {finished:?}"
    );
    assert!(admitted(&served), "{served:?}");
}

/// What runs no proof (ruling C; `POOL_OWNER_ROUND.md` §5b point 3): the
/// operator's duplicate is answered before the proofs, and so is a fee
/// the policy step refuses. Red edits: answer the operator's duplicate
/// after the proofs (the second count is 1); run the policy step after
/// step 1 (the third count is 1).
#[tokio::test]
async fn the_operators_duplicate_and_a_refused_fee_run_no_proof() {
    use shekyl_chain_rules::PolicyRow;

    let (mut scenario, mined) = matured("owner-no-proof").await;
    let paid = paying_the_floor(&mut scenario, &mined, 0).await;
    let cheap = Spender::on(scenario.network_id(), &mined).spend_coinbase(
        scenario.wallet(),
        h(1),
        h(AT),
        1,
    );
    let pool = OnCopy::of(&mut scenario, "owner-no-proof-copy").await;
    let operator = pool.owner.operator();
    let counted = |tx: &Transaction| {
        let before = pool.proofs_run();
        let answer = offer(&operator, tx.clone());
        (answer, pool.proofs_run() - before)
    };
    let first = counted(&paid);
    let again = counted(&paid);
    let refused = counted(&cheap);
    drop(operator);
    drop(pool);
    scenario.close().await;
    assert!(admitted(&first.0), "{:?}", first.0);
    assert_eq!(first.1, 1, "an admission runs its proofs");
    assert!(
        matches!(
            again.0,
            Answer::Settled(Admission::Duplicate(Duplicate::InPool))
        ),
        "{:?}",
        again.0
    );
    assert_eq!(again.1, 0, "the operator's duplicate runs none");
    assert!(
        matches!(
            &refused.0,
            Answer::Settled(Admission::Refused(Judged::Policy(r))) if r.rule == PolicyRow::M3
        ),
        "{:?}",
        refused.0
    );
    assert_eq!(refused.1, 0, "a refused fee runs none");
}

/// A pass is used only under the claim it was proved against
/// (`DAEMON_SUBMIT_VERDICT.md` §3.5 item 2, the deleted certificate's
/// binding): while a peer's proof runs, the chain under the owner is
/// rewound below the spend's reference block. The owner, applying the
/// pass, finds the claim gone, proves the spend again against the chain as
/// it is, and answers that judgement, a refusal. Red edit: drop the
/// `holds_under` re-check in `apply`; one proof runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_whose_claim_moved_under_it_is_proved_again() {
    use crate::service::{Follow, PoolWiring, Service};

    let (mut scenario, mined) = matured("owner-claim-moved").await;
    let spend = paying_the_floor(&mut scenario, &mined, 0).await;
    let pool = OnCopy::of(&mut scenario, "owner-claim-moved-copy").await;
    let service = Service::start(
        std::sync::Arc::clone(&pool.store),
        crate::scenario::RULES,
        std::sync::Arc::new(crate::service::service_tests::Gated::new()),
        crate::service::ServiceConfig::default(),
        Follow {
            job: None,
            pool: Some(PoolWiring {
                node: pool.owner.node(),
            }),
            ..Default::default()
        },
    );
    let peer = pool.owner.outside(Outside::Peer(1));
    pool.probe.hold();
    let answered = offer_through(&peer, spend, Carriage::Stem);
    await_runs(&pool, 1);
    service
        .rewinder()
        .pop_blocks(8)
        .await
        .expect("the chain under the owner rewinds");
    pool.probe.release();
    let answer = answered.recv_timeout(WAIT).expect("answered");
    let runs = pool.probe.runs();
    drop(peer);
    drop(service);
    drop(pool);
    scenario.close().await;
    assert_eq!(runs, 2, "the moved claim was proved again");
    assert!(
        matches!(answer, Answer::Settled(Admission::Refused(_))),
        "the spend's reference is gone: {answer:?}"
    );
}
