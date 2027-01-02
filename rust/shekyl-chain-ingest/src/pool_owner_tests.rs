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

use shekyl_types::SyncPosition;
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex};

use shekyl_chain_rules::CenRow;
use shekyl_harness_spender::Spender;
use shekyl_mempool::owner::{
    Answer, Carriage, Facts, NodeDoor, OfferReply, OperatorDoor, Outside, PoolRead,
};
use shekyl_mempool::{Admission, Duplicate, Judged};
use shekyl_wire::{Ct, Transaction};

use crate::pool_door_tests::{matured, paying_the_floor, paying_the_floor_at, AT};
use crate::pool_owner_support::{held, offer, offer_from, offer_through, OnCopy, Under, WAIT};
use crate::scenario::{FreeHash, Mined, Scenario};
use crate::test_support::{h, FIRST_SPEND_HEIGHT};
use shekyl_processor_budget::testing::{floor_budget, HeldElsewhere};
use shekyl_processor_budget::{Budget, Class};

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

/// `n` spends paying the relay floor, one coinbase each (`0..n`), priced for
/// the block connecting at the first height where all `n` have matured: a
/// coinbase is spendable from `FIRST_SPEND_HEIGHT` on, one more each block.
/// The tests that fill every relayed worker and queue more behind them need
/// more coinbases than `AT` matures.
async fn floor_spends(
    name: &str,
    n: u64,
) -> (Scenario<FreeHash>, Vec<Mined>, u64, Vec<Transaction>) {
    let at = AT.max(FIRST_SPEND_HEIGHT + n.saturating_sub(1));
    let mut scenario = Scenario::open(name);
    let mined = scenario.mine(at).await;
    let mut spends = Vec::new();
    for coinbase in 0..n {
        spends.push(paying_the_floor_at(&mut scenario, &mined, coinbase, h(at)).await);
    }
    (scenario, mined, at, spends)
}

/// The relayed lane's workers: every proof worker but the chain's.
fn relayed_workers() -> u64 {
    u64::try_from(Under::harness().workers - 1).expect("a handful of workers")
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

/// F41, the relay's half (Rick, 2027-01-02, #2205 item 1): a peer's copy
/// of a transaction this node holds unshown, as a stem or as a broadcast,
/// is verified in full every time it comes, as its first receipt would be.
/// The relay takes the concealed answer as a first receipt and routes it;
/// if a second copy ran fewer proofs than the first, the time to the
/// answer would tell the peer this node held it. Each of two stems and two
/// broadcasts runs the one proof the transaction carries, as a first
/// receipt of a transaction the pool never held does. Red edit: keep a
/// proof result for a concealed answer (insert `kept_candidate` into
/// `kept` for `Admission::Concealed` in `note_admission`): the second
/// broadcast runs none.
#[tokio::test]
async fn a_peers_copy_of_an_unshown_transaction_pays_in_full_every_time() {
    let (mut scenario, mined) = matured("owner-f41-every-time").await;
    let held = paying_the_floor(&mut scenario, &mined, 0).await;
    let fresh = paying_the_floor(&mut scenario, &mined, 1).await;
    let pool = OnCopy::of(&mut scenario, "owner-f41-every-time-copy").await;
    assert!(admitted(&offer(&pool.owner.operator(), held.clone())));
    let peer = pool.owner.outside(Outside::Peer(1));
    let copies = [
        counted(&pool, &peer, &held, Carriage::Stem),
        counted(&pool, &peer, &held, Carriage::Stem),
        counted(&pool, &peer, &held, Carriage::Broadcast),
        counted(&pool, &peer, &held, Carriage::Broadcast),
    ];
    let first_receipt = counted(&pool, &peer, &fresh, Carriage::Stem);
    drop(peer);
    drop(pool);
    scenario.close().await;
    for (answer, _) in &copies {
        assert!(
            matches!(answer, Answer::Settled(Admission::Concealed(_))),
            "a held copy is answered as a first receipt: {answer:?}"
        );
    }
    assert!(
        admitted(&first_receipt.0),
        "fixture: the fresh spend is a first receipt: {:?}",
        first_receipt.0
    );
    assert_eq!(
        first_receipt.1, 1,
        "fixture: a first receipt runs its proof"
    );
    assert_eq!(
        copies.map(|(_, proofs)| proofs),
        [first_receipt.1; 4],
        "every copy runs what a first receipt runs"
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
/// it. The offers are queued deterministically: the node is behind, so the
/// relayed lane is not served, and a read sent after them is answered only
/// once all are in the lane. Caught up, the lane hands its offers to the
/// relayed workers in one pass, the bad one first: the good offers a worker
/// took beside it are judged, and the one still waiting when the verdict
/// lands is dropped. The bad offer here breaks its proof, so its verdict
/// comes from a worker; one that breaks its form is refused before any
/// worker (`a_malformed_underpaying_offer_is_refused_on_its_form_and_takes_its_peers_waiting_offers`).
/// Red edit: drop the lane close on a `Stateless` verdict from a peer: the
/// waiting good offer is judged and admitted.
#[tokio::test]
async fn a_malformed_offer_takes_its_peers_waiting_offers() {
    let relayed = relayed_workers();
    let (mut scenario, _mined, _at, mut good) = floor_spends("owner-a5", relayed + 1).await;
    let bad = garbled(&good.pop().expect("one spend for the bad offer"));
    let pool = OnCopy::of(&mut scenario, "owner-a5-copy").await;
    let node = pool.owner.node();
    let operator = pool.owner.operator();
    let peer = pool.owner.outside(Outside::Peer(1));
    node.set_position(SyncPosition::Behind);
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
    node.set_position(SyncPosition::Synced);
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
    let (beside, behind) = waited.split_at(waited.len() - 1);
    assert!(
        beside.iter().all(admitted),
        "the offers a worker took beside the bad one are judged: {beside:?}"
    );
    assert!(
        matches!(behind, [Answer::Dropped]),
        "the offer still waiting goes with the session: {behind:?}"
    );
    assert_eq!(
        u64::try_from(rows.len()).expect("a few rows"),
        relayed - 1,
        "only what a worker took is held"
    );
}

/// Form before fee (Rick, 2026-12-01; `POOL_OWNER_ROUND.md` §5g): the owner
/// runs `tx_form` before the fee step. Peer 1 offers a spend padded past
/// the size cap, which is malformed and no longer pays the floor for its
/// weight, then two good spends; peer 2 offers a well-formed spend wrong on
/// fee and on its proof, then a good one. All are queued while the node is
/// behind. Caught up, peer 1's padded spend is refused on its form before
/// any worker, and its waiting offers go with the session (A5); peer 2's is
/// refused for its fee and the session stays open (the ruled change of
/// §5b), so its good spend is judged. One proof runs in all. Red edit: run
/// `tx_form` after the fee step: the padded spend is refused for its fee,
/// and peer 1's good spends are judged.
#[tokio::test]
async fn a_malformed_underpaying_offer_is_refused_on_its_form_and_takes_its_peers_waiting_offers() {
    use shekyl_chain_rules::PolicyRow;

    let (mut scenario, mined, at, spends) = floor_spends("owner-form-first", 3).await;
    let mut heavy = spends[0].clone();
    heavy.prefix.extra.extend(std::iter::repeat_n(
        0u8,
        shekyl_wire::transaction::MAX_TX_SIZE,
    ));
    let cheap_and_broken = garbled(&Spender::on(scenario.network_id(), &mined).spend_coinbase(
        scenario.wallet(),
        h(2),
        h(at),
        1,
    ));
    let pool = OnCopy::of(&mut scenario, "owner-form-first-copy").await;
    let node = pool.owner.node();
    let operator = pool.owner.operator();
    let (one, two) = (
        pool.owner.outside(Outside::Peer(1)),
        pool.owner.outside(Outside::Peer(2)),
    );
    node.set_position(SyncPosition::Behind);
    let heavy_answer = offer_through(&one, heavy, Carriage::Stem);
    let behind_heavy: Vec<_> = spends[..2]
        .iter()
        .map(|tx| offer_through(&one, tx.clone(), Carriage::Stem))
        .collect();
    let cheap_answer = offer_through(&two, cheap_and_broken, Carriage::Stem);
    let behind_cheap = offer_through(&two, spends[2].clone(), Carriage::Stem);
    let rows = held(&operator);
    assert!(rows.is_empty(), "nothing judged while behind");
    let proofs_before = pool.proofs_run();
    node.set_position(SyncPosition::Synced);
    let heavy_answer = heavy_answer.recv_timeout(WAIT).expect("answered");
    let behind_heavy: Vec<Answer> = behind_heavy
        .iter()
        .map(|answer| answer.recv_timeout(WAIT).expect("answered"))
        .collect();
    let cheap_answer = cheap_answer.recv_timeout(WAIT).expect("answered");
    let behind_cheap = behind_cheap.recv_timeout(WAIT).expect("answered");
    let proofs = pool.proofs_run() - proofs_before;
    let rows = held(&operator);
    drop((one, two, operator, node));
    drop(pool);
    scenario.close().await;
    assert!(
        matches!(
            &heavy_answer,
            Answer::Settled(Admission::Refused(Judged::Stateless(r)))
                if matches!(r.rule, CenRow::H1 | CenRow::H3 | CenRow::I4)
        ),
        "refused on its form, not its fee: {heavy_answer:?}"
    );
    assert!(
        behind_heavy
            .iter()
            .all(|answer| matches!(answer, Answer::Dropped)),
        "the malformed peer's waiting offers go with it: {behind_heavy:?}"
    );
    assert!(
        matches!(
            &cheap_answer,
            Answer::Settled(Admission::Refused(Judged::Policy(r))) if r.rule == PolicyRow::M3
        ),
        "well formed, refused for its fee: {cheap_answer:?}"
    );
    assert!(
        admitted(&behind_cheap),
        "its session stays open: {behind_cheap:?}"
    );
    assert_eq!(proofs, 1, "only the admitted spend is proved");
    assert_eq!(rows.len(), 1, "only the admitted spend is held");
}

/// Queues an operator read and pauses the lane when its offer is answered.
/// Both sends run on the owner's thread, before the pass returns, so both
/// messages are handled before the next pass. The pause holds the lane
/// there: the count of answers at the read cannot move until the test
/// lets the lane run again.
struct ReadAndPause {
    answer: mpsc::Sender<Answer>,
    operator: OperatorDoor,
    node: NodeDoor,
    read: Arc<Mutex<Option<shekyl_mempool::owner::Awaited<PoolRead>>>>,
}

impl OfferReply for ReadAndPause {
    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let read = self.operator.read_held().expect("the owner runs");
        self.node.set_position(SyncPosition::Behind);
        *self.read.lock().expect("the read slot") = Some(read);
        let _gone = self.answer.send(answer);
    }
}

/// A pass of offers answered before the proofs yields to the inbox (§5g):
/// a form or fee refusal holds no worker, so the workers alone would never
/// end the pass, and the chain's messages would wait behind every offer the
/// lane holds, each one's form check run on the owner's thread. Twenty
/// passes' worth of fee-refused offers are queued while the node is behind.
/// The first offer answered asks for a read and pauses the lane, on the
/// owner's thread, before that pass returns. The read is answered with
/// exactly one pass done, and every later offer is still waiting. Red edit:
/// drop the bound on a pass: the read is answered only after the whole run.
#[tokio::test]
async fn a_run_of_offers_answered_before_the_proofs_yields_to_the_inbox() {
    use shekyl_mempool::owner::OFFERS_PER_SERVE;

    let run = 20 * OFFERS_PER_SERVE;
    let (mut scenario, mined) = matured("owner-early-run").await;
    let cheap = Spender::on(scenario.network_id(), &mined).spend_coinbase(
        scenario.wallet(),
        h(0),
        h(AT),
        1,
    );
    // Each peer queues what its source bound holds, and no more.
    let per_peer = (1 << 20) / cheap.serialized_len();
    let pool = OnCopy::of(&mut scenario, "owner-early-run-copy").await;
    let node = pool.owner.node();
    let operator = pool.owner.operator();
    let peers: Vec<_> = (0..run.div_ceil(per_peer))
        .map(|peer| {
            pool.owner
                .outside(Outside::Peer(u64::try_from(peer).expect("few peers") + 1))
        })
        .collect();
    let asked = Arc::new(Mutex::new(None));
    node.set_position(SyncPosition::Behind);
    let (sent, first) = mpsc::channel();
    peers[0].offer(
        cheap.clone(),
        Carriage::Stem,
        Box::new(ReadAndPause {
            answer: sent,
            operator: operator.clone(),
            node: node.clone(),
            read: Arc::clone(&asked),
        }),
    );
    let answers: Vec<_> = (1..run)
        .map(|offer| offer_through(&peers[offer / per_peer], cheap.clone(), Carriage::Stem))
        .collect();
    let rows = held(&operator);
    assert!(rows.is_empty(), "nothing judged while behind");
    node.set_position(SyncPosition::Synced);
    let first = first.recv_timeout(WAIT).expect("the run starts");
    let read = asked
        .lock()
        .expect("the read slot")
        .take()
        .expect("the first offer asked")
        .recv_timeout(WAIT)
        .expect("the read is answered at the pass boundary");
    let early: Vec<Option<Answer>> = answers
        .iter()
        .map(|answer| answer.try_recv().ok())
        .collect();
    let in_the_pass = 1 + early.iter().flatten().count();
    node.set_position(SyncPosition::Synced);
    let rest: Vec<Answer> = answers
        .iter()
        .zip(early)
        .map(|(answer, early)| {
            early.unwrap_or_else(|| answer.recv_timeout(WAIT).expect("answered"))
        })
        .collect();
    drop((peers, operator, node));
    drop(pool);
    scenario.close().await;
    assert!(read.is_empty(), "nothing is held: {}", read.len());
    assert_eq!(
        in_the_pass, OFFERS_PER_SERVE,
        "one pass is answered when the read returns; {run} were queued"
    );
    for answer in std::iter::once(&first).chain(rest.iter()) {
        assert!(
            matches!(
                answer,
                Answer::Settled(Admission::Refused(Judged::Policy(_)))
            ),
            "every offer is refused for its fee: {answer:?}"
        );
    }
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
    node.set_position(SyncPosition::Behind);
    let waiting = offer_through(&held_peer, first, Carriage::Stem);
    let shown = other
        .read_shown()
        .expect("one read in flight")
        .recv_timeout(WAIT)
        .expect("a read is answered while the lane holds");
    let taken = offer_through(&other, second, Carriage::Stem);
    let rows = held(&operator);
    let still = (waiting.try_recv().err(), taken.try_recv().err());
    node.set_position(SyncPosition::Synced);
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
    let relayed = relayed_workers();
    // One spend per relayed worker, one for the offer that waits and one for
    // the carried body.
    let (mut scenario, _mined, _at, mut spends) =
        floor_spends("owner-held-worker", relayed + 2).await;
    let carried_body = spends.pop().expect("one spend for the carried body");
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
        Under::harness().workers + 1,
        "every offer and the carried body are held"
    );
}

/// Rick's test for the pool's two classes (`OW-R7`), through the owner, on
/// the floor device's four permits, with one worker more than production
/// so a relayed offer reaches a worker past the relayed lane's permits.
/// One `Chain` permit is held elsewhere, and the relayed lane holds the two
/// permits it is granted, each proof held by the test. A third relayed
/// offer is on a worker and waits for its permit: one is free, and it is
/// never granted. A body a block carried is proved on the chain lane, which
/// is granted that last permit, and answered. Once the `Chain` permit is
/// given back, the third relayed proof runs.
/// Nothing is asserted while the test holds proofs: a panic then would hang
/// the owner's stop on them, so what is seen is kept and asserted after
/// the release.
/// Red edits: let the relayed lane take a permit with one free (the third
/// relayed proof takes the last: no relayed proof waits, and the carried
/// body is not answered while the `Chain` permit is held); put the pool's
/// relayed class above its chain class (the waiting relayed proof holds the
/// carried body off the free permit: it is not answered).
#[tokio::test]
async fn the_chain_lane_is_granted_the_last_permit_and_the_relayed_lane_never_is() {
    let budget = floor_budget();
    let under = Under {
        workers: Under::harness().workers + 1,
        budget: budget.clone(),
        ..Under::harness()
    };
    let relayed = u64::try_from(under.workers - 1).expect("a handful of workers");
    let (mut scenario, _mined, _at, mut spends) =
        floor_spends("owner-last-permit", relayed + 1).await;
    let carried_body = spends.pop().expect("one spend for the carried body");
    let pool = OnCopy::under(&mut scenario, "owner-last-permit-copy", under).await;
    let node = pool.owner.node();
    let chain = HeldElsewhere::acquire(&budget, Class::Chain);
    let peers: Vec<_> = (0..relayed)
        .map(|peer| pool.owner.outside(Outside::Peer(peer + 1)))
        .collect();
    pool.probe
        .hold_only(spends.iter().map(|tx| tx.txid_parts().hash));
    let waiting: Vec<_> = peers
        .iter()
        .zip(spends)
        .map(|(door, tx)| offer_through(door, tx, Carriage::Stem))
        .collect();
    let granted_ran = runs_reached(&pool, relayed - 1);
    let third_waited = permit_waiters_reached(&budget, Class::PoolRelayed, 1);
    let carried = node
        .carried(vec![carried_body])
        .expect("the owner runs")
        .recv_timeout(WAIT);
    let runs_while_held = pool.probe.runs();
    let relayed_held = budget.held(Class::PoolRelayed);
    let relayed_waiting = budget.waiting(Class::PoolRelayed);
    drop(chain);
    let third_ran = runs_reached(&pool, relayed + 1);
    pool.probe.release();
    let answers: Vec<_> = waiting
        .iter()
        .map(|answer| answer.recv_timeout(WAIT).expect("answered"))
        .collect();
    drop(peers);
    drop(pool);
    scenario.close().await;
    assert!(
        granted_ran,
        "the relayed lane's two granted proofs never ran"
    );
    assert!(
        third_waited,
        "no relayed proof waited for its permit: the relayed lane took the last"
    );
    let carried = carried.expect("the chain lane is granted the last permit");
    assert!(
        matches!(
            carried.offers.admissions.as_slice(),
            [(_, Admission::Admitted { .. })]
        ),
        "{:?}",
        carried.offers.admissions
    );
    assert_eq!(
        (relayed_held, relayed_waiting),
        (2, 1),
        "the relayed lane holds two permits and its third proof waits"
    );
    assert_eq!(
        runs_while_held, relayed,
        "the relayed lane's two granted runs and the chain's carried body, no other"
    );
    assert!(
        third_ran,
        "the third relayed proof runs once a second permit is free"
    );
    assert!(answers.iter().all(admitted), "{answers:?}");
}

/// A proof worker waiting for its permit stops waiting when the owner
/// stops: every permit is held elsewhere, a relayed offer is on a worker
/// waiting for one, and the owner's stop still returns.
/// Red edit: drop the owner thread's stop flag and wake (its join waits on
/// the worker, which waits on a permit nothing frees).
#[tokio::test]
async fn a_worker_waiting_for_its_permit_ends_when_the_owner_stops() {
    let budget = floor_budget();
    let (mut scenario, _mined, _at, mut spends) = floor_spends("owner-stop-permit", 1).await;
    let tx = spends.pop().expect("one spend");
    let pool = OnCopy::under(
        &mut scenario,
        "owner-stop-permit-copy",
        Under {
            budget: budget.clone(),
            ..Under::harness()
        },
    )
    .await;
    let every: Vec<_> = (0..budget.permits())
        .map(|_| HeldElsewhere::acquire(&budget, Class::Chain))
        .collect();
    let peer = pool.owner.outside(Outside::Peer(1));
    let _unanswered = offer_through(&peer, tx, Carriage::Stem);
    assert!(
        permit_waiters_reached(&budget, Class::PoolRelayed, 1),
        "the relayed proof never waited for a permit"
    );
    drop(peer);
    let (stopped_tx, stopped) = mpsc::channel();
    let stopping = std::thread::spawn(move || {
        drop(pool);
        let _sent = stopped_tx.send(());
    });
    let ended = stopped.recv_timeout(WAIT);
    drop(every);
    stopping.join().expect("the stop joins");
    scenario.close().await;
    assert!(
        ended.is_ok(),
        "the owner's stop waited on a worker waiting for a permit"
    );
    assert_eq!(budget.waiting(Class::PoolRelayed), 0);
}

/// Whether `count` threads of `class` came to wait for a permit within
/// [`WAIT`]. A bool, not a panic, for a test that holds proofs.
fn permit_waiters_reached(budget: &Budget, class: Class, count: usize) -> bool {
    let deadline = std::time::Instant::now() + WAIT;
    while budget.waiting(class) < count {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    true
}

/// Whether the owner's workers started `runs` proofs within [`WAIT`]. A
/// bool, not a panic, for a test that holds proofs.
fn runs_reached(pool: &OnCopy, runs: u64) -> bool {
    let deadline = std::time::Instant::now() + WAIT;
    while pool.probe.runs() < runs {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    true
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

/// A4 with offers already on the workers: the node falls behind while the
/// relayed workers' proofs run. Those offers finish and are answered;
/// another source's offer, waiting in the relayed lane behind them, is not
/// judged while the node is behind, and is once it is synchronised again.
/// Red edit: let `behind` stop an offer already dispatched (drop its
/// answer): the offers on the workers are never answered.
#[tokio::test]
async fn an_offer_on_a_worker_finishes_when_the_node_falls_behind_and_the_rest_wait() {
    let relayed = relayed_workers();
    let (mut scenario, _mined, _at, mut spends) =
        floor_spends("owner-behind-mid-proof", relayed + 1).await;
    let second = spends.pop().expect("one spend to wait");
    let pool = OnCopy::of(&mut scenario, "owner-behind-mid-proof-copy").await;
    let node = pool.owner.node();
    let operator = pool.owner.operator();
    let on_peers: Vec<_> = (0..relayed)
        .map(|peer| pool.owner.outside(Outside::Peer(peer + 1)))
        .collect();
    let b = pool.owner.outside(Outside::Peer(relayed + 1));
    pool.probe.hold();
    let on_workers: Vec<_> = on_peers
        .iter()
        .zip(spends)
        .map(|(door, tx)| offer_through(door, tx, Carriage::Stem))
        .collect();
    await_runs(&pool, relayed);
    let waiting = offer_through(&b, second, Carriage::Stem);
    let _round_trip = held(&operator);
    node.set_position(SyncPosition::Behind);
    let _round_trip = held(&operator);
    pool.probe.release();
    let finished: Vec<_> = on_workers
        .iter()
        .map(|answer| {
            answer
                .recv_timeout(WAIT)
                .expect("a dispatched offer answers")
        })
        .collect();
    let while_behind = waiting.recv_timeout(std::time::Duration::from_millis(500));
    let runs_behind = pool.probe.runs();
    node.set_position(SyncPosition::Synced);
    let served = waiting
        .recv_timeout(WAIT)
        .expect("served once synchronised");
    drop((on_peers, b, operator, node));
    drop(pool);
    scenario.close().await;
    assert!(finished.iter().all(admitted), "{finished:?}");
    assert!(
        while_behind.is_err(),
        "nothing waiting is judged while behind: {while_behind:?}"
    );
    assert_eq!(runs_behind, relayed, "no further proof while behind");
    assert!(admitted(&served), "{served:?}");
}

/// A5 in a running owner, and the worker a closed source holds: a peer
/// whose session closes while its first offer is on a worker has the
/// offer behind it answered `Dropped` at once. The proof already running
/// is not given back early: with every other relayed worker busy too,
/// another source's offer waits for that worker until the proof returns,
/// and only then is judged (the RPC gate's "the permit is held until the
/// work returns, not the handler"). Red edits: free the capacity when the
/// source closes (the last offer is judged while the proofs run); keep a
/// closed source's waiting offers (the second is never dropped).
#[tokio::test]
async fn a_closed_source_loses_its_waiting_offers_and_keeps_its_worker_to_the_end() {
    let relayed = relayed_workers();
    let (mut scenario, _mined, _at, mut spends) =
        floor_spends("owner-closed-mid-proof", relayed + 2).await;
    let third = spends.pop().expect("the other source's spend");
    let second = spends.pop().expect("the closing source's second");
    let first = spends.pop().expect("the closing source's first");
    let pool = OnCopy::of(&mut scenario, "owner-closed-mid-proof-copy").await;
    let operator = pool.owner.operator();
    let fillers: Vec<_> = (0..relayed - 1)
        .map(|peer| pool.owner.outside(Outside::Peer(peer + 3)))
        .collect();
    let closing = pool.owner.outside(Outside::Peer(1));
    let other = pool.owner.outside(Outside::Peer(2));
    pool.probe.hold();
    let filled: Vec<_> = fillers
        .iter()
        .zip(spends)
        .map(|(door, tx)| offer_through(door, tx, Carriage::Stem))
        .collect();
    let on_worker = offer_through(&closing, first, Carriage::Stem);
    await_runs(&pool, relayed);
    let behind_it = offer_through(&closing, second, Carriage::Stem);
    let _round_trip = held(&operator);
    drop(closing);
    // Kept, not asserted yet: a panic while the workers are held would hang
    // the owner's stop on them.
    let dropped = behind_it.recv_timeout(WAIT);
    let later = offer_through(&other, third, Carriage::Stem);
    let _round_trip = held(&operator);
    let still = later.try_recv().err();
    let runs_while_held = pool.probe.runs();
    pool.probe.release();
    let finished = on_worker
        .recv_timeout(WAIT)
        .expect("the running proof answers");
    let filled: Vec<_> = filled
        .iter()
        .map(|answer| answer.recv_timeout(WAIT).expect("a filler answers"))
        .collect();
    let served = later
        .recv_timeout(WAIT)
        .expect("the other source is served");
    drop((fillers, other, operator));
    drop(pool);
    scenario.close().await;
    assert!(matches!(dropped, Ok(Answer::Dropped)), "{dropped:?}");
    assert_eq!(
        (still, runs_while_held),
        (Some(TryRecvError::Empty), relayed),
        "the closed source's proof still holds its worker"
    );
    assert!(
        matches!(finished, Answer::Settled(_)),
        "the running proof is answered: {finished:?}"
    );
    assert!(filled.iter().all(admitted), "{filled:?}");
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

/// How many blocks the chain under the owner is rewound by while a spend's
/// proof is in flight: enough to take the spend's reference block with
/// them ([`paying_the_floor`] references the newest block admissible at
/// [`AT`]).
const BELOW_THE_REFERENCE: u64 = 8;

/// A matured chain, a spend on it, and a pool on a copy of it whose
/// connector tells the pool's owner what it commits.
async fn a_spend_on_a_followed_copy(
    name: &str,
) -> (
    Scenario<FreeHash>,
    Vec<Mined>,
    Transaction,
    OnCopy,
    crate::service::Service<crate::service::service_tests::Gated>,
) {
    use crate::service::{Follow, PoolWiring, Service};

    let (mut scenario, mined) = matured(name).await;
    let spend = paying_the_floor(&mut scenario, &mined, 0).await;
    let pool = OnCopy::of(&mut scenario, &format!("{name}-copy")).await;
    let service = Service::start(
        Arc::clone(&pool.store),
        crate::scenario::RULES,
        Arc::new(crate::service::service_tests::Gated::new()),
        crate::service::ServiceConfig::default(),
        Follow {
            job: None,
            pool: Some(PoolWiring {
                node: pool.owner.node(),
            }),
            ..Default::default()
        },
    )
    .expect("the service starts");
    (scenario, mined, spend, pool, service)
}

/// A pass is used only under the claim it was proved against
/// (`DAEMON_SUBMIT_VERDICT.md` §3.5 item 2, the deleted certificate's
/// binding). While a peer's proof runs, the chain under the owner is
/// rewound below the spend's reference block. Applying the pass, the owner
/// finds no claim for the reference: the pass stands without it
/// (`StatelessPass::standing_under`), so step 1 does not run again, and the
/// door refuses the spend at CEN-I10. A reference names a block by its
/// hash, which fixes the claim, so a rewind takes a claim away and never
/// moves it. Red edit: `apply` on `holds_under`; a second proof runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_whose_reference_left_under_it_is_refused_without_a_second_proof() {
    let (scenario, _, spend, pool, service) =
        a_spend_on_a_followed_copy("owner-reference-left").await;
    let peer = pool.owner.outside(Outside::Peer(1));
    pool.probe.hold();
    let answered = offer_through(&peer, spend, Carriage::Stem);
    await_runs(&pool, 1);
    service
        .rewinder()
        .pop_blocks(BELOW_THE_REFERENCE)
        .await
        .expect("the chain under the owner rewinds");
    pool.probe.release();
    let answer = answered.recv_timeout(WAIT).expect("answered");
    let runs = pool.probe.runs();
    drop(peer);
    drop(service);
    drop(pool);
    scenario.close().await;
    assert!(
        matches!(
            &answer,
            Answer::Settled(Admission::Refused(Judged::Chain(refused))) if refused.rule == CenRow::I10
        ),
        "the spend's reference is gone: {answer:?}"
    );
    assert_eq!(runs, 1, "a reference that left is not proved again");
}

/// The other side of the same reading: a spend proved while its reference
/// block was not in the chain under the owner, so its pass holds no claim,
/// and the block connects while the proof runs. Applying the pass, the
/// owner finds a claim the proof was not verified against, so step 1 runs
/// again and the spend is admitted on that second pass. The chain is
/// rewound before the offer, and the very blocks it lost are offered back
/// to the connector. Red edit: `apply` keeping a pass `standing_under`
/// refuses. The door is still sound: it reads the pass through the same
/// `standing_under` and runs step 1 itself, so the spend is admitted, but
/// that proof runs on the owner's thread, which never runs one, and no
/// second worker run is counted.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_proved_before_its_reference_connected_is_proved_again() {
    let (scenario, mined, spend, pool, service) =
        a_spend_on_a_followed_copy("owner-reference-arrived").await;
    service
        .rewinder()
        .pop_blocks(BELOW_THE_REFERENCE)
        .await
        .expect("the chain under the owner rewinds");
    let peer = pool.owner.outside(Outside::Peer(1));
    pool.probe.hold();
    let answered = offer_through(&peer, spend, Carriage::Stem);
    await_runs(&pool, 1);
    let lost = usize::try_from(BELOW_THE_REFERENCE).expect("a few blocks");
    let replies =
        crate::service::service_tests::offer_all(&service, 1, &mined[mined.len() - lost..]).await;
    assert!(
        replies
            .iter()
            .all(|reply| matches!(reply, crate::service::Reply::Connected { .. })),
        "the lost blocks connect again: {replies:?}"
    );
    pool.probe.release();
    let answer = answered.recv_timeout(WAIT).expect("answered");
    let runs = pool.probe.runs();
    drop(peer);
    drop(service);
    drop(pool);
    scenario.close().await;
    assert!(
        admitted(&answer),
        "proved against the claim it now has: {answer:?}"
    );
    assert_eq!(runs, 2, "a claim the proof did not see is proved again");
}
