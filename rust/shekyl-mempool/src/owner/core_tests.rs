// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's doors and its handling of what it cannot judge.
//!
//! The doors are tested against a bare inbox: what reaches the owner, and
//! what is answered where it is offered. The owner is tested running, over
//! an empty chain store and a pool with planted entries, with the lone
//! check replaced by one that refuses or faults on the chain read, named
//! by transaction. A panic is not tested: the daemon is built with
//! `panic = "abort"`, and a test that caught one would prove a behaviour
//! the daemon does not have. Admitting real spends needs a chain that carries
//! them, and is the callers' conversion's to test.

use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::record::{PoolRecord, ReceivedHour};
use shekyl_chain_rules::harness::fixture::{listed_on, spendable_chain};
use shekyl_chain_rules::{AdmissionPolicy, CenRow, InvalidBlock, Locus, RuleSet, TxSlot};
use shekyl_chain_store::store::ChainStore;
use shekyl_types::archival::SettlementEpochBlocks;
use shekyl_types::{KeyImage, TxHash, UnixSeconds};
use shekyl_wire::Transaction;

use super::super::doors::{Msg, OutsideDoor};
use super::super::proof::Judge;
use super::super::reading::{
    Answer, Carriage, CarriedAnswer, EventSink, Facts, FirstReading, NotRead, NotReconciled,
    OfferReply, PoolEvent, PoolRead,
};
use super::{spawn_judged, Inboxes, OwnerParts, OwnerThread, MESSAGES_PER_SERVE};
use crate::owner::lanes::{Capacity, Outside, Source, PROOF_WORKERS};
use crate::pool::Pool;
use crate::pool::ReadScope;
use crate::test_paths::{tmp, TestPath};

/// How long a test waits for the owner's answer before it fails.
const WAIT: Duration = Duration::from_secs(60);

/// A planted entry: admitted, public.
const ADMITTED: PoolRecord = PoolRecord {
    received: ReceivedHour::from_raw(1),
    public: true,
};

/// A planted entry this node holds in its stem phase: not shown.
const UNPUBLISHED: PoolRecord = PoolRecord {
    received: ReceivedHour::from_raw(1),
    public: false,
};

/// The name of an answer, for a reply to send back.
const fn name(answer: &Answer) -> &'static str {
    match answer {
        Answer::Settled(_) => "settled",
        Answer::Ignored => "ignored",
        Answer::Dropped => "dropped",
        Answer::Fault => "fault",
    }
}

/// A reply that sends back the name of its answer.
struct Told(mpsc::Sender<&'static str>);

impl OfferReply for Told {
    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let _gone = self.0.send(name(&answer));
    }
}

/// A door over a bare inbox, for `source` with a bound of `budget`.
fn door(source: Source, budget: usize) -> (OutsideDoor, crossbeam_channel::Receiver<Msg>) {
    let (inbox, received) = crossbeam_channel::unbounded();
    (OutsideDoor::on_inbox(source, budget, inbox), received)
}

/// The lone check, replaced: a chain-read fault for the ids in `faults`, a
/// refusal for everything else.
fn judge(faults: Vec<TxHash>) -> Judge {
    Arc::new(move |tx: &Transaction, _view, _rules, _network| {
        let txid = tx.txid_parts().hash;
        if faults.contains(&txid) {
            return Err(());
        }
        Ok(Err(InvalidBlock::new(
            CenRow::C1,
            Locus::Tx { slot: TxSlot::Lone },
        )))
    })
}

/// A running owner over an empty chain, its pool holding `planted`. Fields
/// drop in order: the owner stops before its files go.
struct Rig {
    owner: OwnerThread,
    _chain_path: TestPath,
}

fn rig(name: &str, planted: Vec<Transaction>, judge: &Judge) -> Rig {
    let planted = planted.into_iter().map(|tx| (tx, ADMITTED)).collect();
    rig_planting(name, planted, judge)
}

fn rig_planting(name: &str, planted: Vec<(Transaction, PoolRecord)>, judge: &Judge) -> Rig {
    rig_told(name, planted, judge, Arc::new(|_| {}))
}

/// [`rig_planting`], with the owner's events told to `events`.
fn rig_told(
    name: &str,
    planted: Vec<(Transaction, PoolRecord)>,
    judge: &Judge,
    events: EventSink,
) -> Rig {
    let chain_path = tmp(&format!("{name}-chain"));
    let epoch = SettlementEpochBlocks::new(10_000).expect("non-zero");
    let store = ChainStore::create(&chain_path, epoch).expect("an empty chain");
    let mut pool = Pool::with_limits(
        crate::Limits {
            max_weight: u64::MAX,
        },
        shekyl_chain_rules::HARNESS_NETWORK_ID,
    );
    for (tx, record) in planted {
        let _txid = pool.plant(tx, record);
    }
    let owner = spawn_judged(
        OwnerParts {
            pool,
            store: Arc::new(store),
            rules: Arc::new(|_| RuleSet::GENESIS),
            policy: AdmissionPolicy::GENESIS,
            wall: Arc::new(|| UnixSeconds::from_raw(7_200)),
            events,
            source_budget: 1 << 20,
            workers: Capacity::new(PROOF_WORKERS).expect("PROOF_WORKERS is at least two"),
        },
        judge,
    )
    .expect("the owner starts");
    Rig {
        owner,
        _chain_path: chain_path,
    }
}

impl Rig {
    /// What the pool holds, by id.
    fn held(&self) -> Vec<TxHash> {
        let read = self.owner.node().read_held().expect("running");
        let rows: PoolRead = read.recv_timeout(WAIT).expect("answered");
        rows.iter().map(|row| row.id).collect()
    }
}

/// F1: an offer past its source's bound is ignored where it is made and
/// never reaches the owner's inbox; the bound is released when the owner
/// drops the offer, and the next one is sent.
/// Red edit: send the offer first and charge it when the owner takes it.
#[test]
fn an_outside_door_charges_its_source_before_anything_reaches_the_owner() {
    let tx = listed_on(&spendable_chain(), [0x51; 32]);
    let (door, received) = door(Source::Peer(1), tx.serialized_len());
    let (told, answers) = mpsc::channel();
    door.offer(
        tx.clone(),
        Carriage::Broadcast,
        Box::new(Told(told.clone())),
    );
    door.offer(
        tx.clone(),
        Carriage::Broadcast,
        Box::new(Told(told.clone())),
    );
    assert_eq!(
        answers.try_recv(),
        Ok("ignored"),
        "the second is past the bound and is answered at the door"
    );
    let first = received.try_recv().expect("the first was sent");
    assert!(matches!(first, Msg::Offer(_)));
    assert!(
        received.try_recv().is_err(),
        "the ignored offer never reached the inbox"
    );
    drop(first);
    door.offer(tx, Carriage::Broadcast, Box::new(Told(told)));
    assert!(
        matches!(received.try_recv(), Ok(Msg::Offer(_))),
        "the first released its charge when it was dropped"
    );
}

/// F2: an outside door reads what is shown and nothing else, one read at
/// a time, and closing its source is dropping it: no caller names a
/// source or a scope.
/// Red edit: let a second read go while the first is unanswered.
#[test]
fn an_outside_door_reads_shown_one_at_a_time_and_closes_its_own_source() {
    let (door, received) = door(Source::Rpc(7), 10);
    let _first = door.read_shown().expect("the first read is sent");
    assert_eq!(door.read_shown().err(), Some(NotRead::Waiting));
    let Ok(Msg::Read { scope, pending, .. }) = received.try_recv() else {
        panic!("a read was sent");
    };
    assert_eq!(scope, ReadScope::Shown);
    // What the owner does once it has answered.
    pending
        .expect("an outside read is counted")
        .store(false, Ordering::Release);
    let _second = door.read_shown().expect("answered, the next is sent");
    assert!(matches!(received.try_recv(), Ok(Msg::Read { .. })));
    drop(door);
    assert!(matches!(
        received.try_recv(),
        Ok(Msg::SourceClosed(Source::Rpc(7)))
    ));
}

/// F4: a worker cannot read the chain for one entry. The round does not
/// happen and says so, and the entry stays, to be judged at the next tip.
/// Red edit: answer the waiters `Ok(Reconciled::default())`.
#[test]
fn an_entry_the_chain_cannot_be_read_for_leaves_the_round_unreconciled_and_says_so() {
    let chain = spendable_chain();
    let a = listed_on(&chain, [0x63; 32]);
    let id_a = a.txid_parts().hash;
    let rig = rig("reconcile-fault", vec![a], &judge(vec![id_a]));
    let done = rig
        .owner
        .node()
        .tip_moved()
        .expect("running")
        .recv_timeout(WAIT)
        .expect("every waiter is answered");
    assert_eq!(done, Err(NotReconciled::Unjudged));
    assert!(rig.held().contains(&id_a), "kept for the next tip");
}

/// Item 3: a carried body the chain cannot be read for is parked for the
/// next reconcile and named, never skipped silently; a body the check
/// judged is offered.
/// Red edit: drop the bodies no worker could judge, as before.
#[test]
fn a_carried_body_the_chain_cannot_be_read_for_is_parked_and_named() {
    let chain = spendable_chain();
    let (c, d) = (listed_on(&chain, [0x64; 32]), listed_on(&chain, [0x65; 32]));
    let (id_c, id_d) = (c.txid_parts().hash, d.txid_parts().hash);
    let rig = rig("carried", Vec::new(), &judge(vec![id_d]));
    let answer = rig
        .owner
        .node()
        .carried(vec![c, d])
        .expect("running")
        .recv_timeout(WAIT)
        .expect("answered");
    let CarriedAnswer { offers, parked } = answer;
    assert_eq!(parked, vec![id_d]);
    assert!(offers.admissions.iter().any(|(id, _)| *id == id_c));
}

/// A reply that reports, at its first reading, whether it could see one
/// entry's record and the spender of one key image.
struct Probes {
    id: TxHash,
    image: KeyImage,
    saw: mpsc::Sender<(bool, bool)>,
}

impl OfferReply for Probes {
    fn first_reading(&mut self, reading: &FirstReading<'_, '_>) {
        let _gone = self.saw.send((
            reading.pool.record(&self.id).is_some(),
            reading.pool.spender(&self.image).is_some(),
        ));
    }

    fn answered(self: Box<Self>, _answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {}
}

/// Ruling C: what a caller may know is what is in chain, what is shown, and
/// the operator's own. An entry held unpublished is in neither an outside
/// door's read nor an outside offer's first reading (its record, the
/// spender of its key image); the operator and the node see it.
/// Red edit: give every source the held scope at the first reading, or
/// read held for an outside door.
#[test]
fn an_outside_caller_never_sees_an_entry_held_unpublished() {
    let chain = spendable_chain();
    let held = listed_on(&chain, [0x67; 32]);
    let id = held.txid_parts().hash;
    let image = *crate::pool::key_images_of(&held)
        .first()
        .expect("a spend has a key image");
    let rig = rig_planting("scope", vec![(held, UNPUBLISHED)], &judge(Vec::new()));
    let outside = rig.owner.outside(Outside::Peer(9));
    let shown = outside
        .read_shown()
        .expect("sent")
        .recv_timeout(WAIT)
        .expect("answered");
    let rows: PoolRead = shown;
    assert!(rows.iter().all(|row| row.id != id), "not in the shown read");
    assert!(rig.held().contains(&id), "the node's read holds it");
    let (saw, seen) = mpsc::channel();
    let offered = || listed_on(&chain, [0x68; 32]);
    outside.offer(
        offered(),
        Carriage::Broadcast,
        Box::new(Probes {
            id,
            image,
            saw: saw.clone(),
        }),
    );
    assert_eq!(
        seen.recv_timeout(WAIT),
        Ok((false, false)),
        "an outside caller"
    );
    rig.owner.operator().offer(
        offered(),
        Carriage::Stem,
        Box::new(Probes { id, image, saw }),
    );
    assert_eq!(seen.recv_timeout(WAIT), Ok((true, true)), "the operator");
}

/// A4: while the node is behind, offers that will be relayed wait at the
/// owner and are not judged, the operator's among them (A1: one source
/// among the others); reads are still answered. Once it is synchronised
/// again they are served. A held offer never answers while behind, so the
/// wait below cannot pass by chance.
/// Red edit: serve the relayed lane while behind.
#[test]
fn relayed_offers_wait_while_the_node_is_behind() {
    let chain = spendable_chain();
    let rig = rig("behind", Vec::new(), &judge(Vec::new()));
    let node = rig.owner.node();
    node.set_behind(true);
    let (told, answers) = mpsc::channel();
    let peer = rig.owner.outside(Outside::Peer(3));
    peer.offer(
        listed_on(&chain, [0x71; 32]),
        Carriage::Broadcast,
        Box::new(Told(told.clone())),
    );
    rig.owner.operator().offer(
        listed_on(&chain, [0x72; 32]),
        Carriage::Stem,
        Box::new(Told(told)),
    );
    assert!(rig.held().is_empty(), "a read is answered while behind");
    assert_eq!(
        answers.recv_timeout(Duration::from_millis(300)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "nothing relayed is judged while behind"
    );
    node.set_behind(false);
    for _ in 0..2 {
        answers
            .recv_timeout(WAIT)
            .expect("served once synchronised");
    }
}

/// RV-4 at the inbox: the owner reads the node's inbox before the outside
/// one, message by message. The owner is held inside its event sink while
/// it handles an operator's flush; meanwhile twice a serve's worth of
/// outside messages (more flushes) queue, then the node says it showed an
/// entry. The node's message is handled next: when its event is told, not
/// one of the outside flushes queued ahead of it has been answered.
/// Red edit: poll the outside inbox before the node's (or send every door
/// to one inbox): the node's message is handled after all of them.
#[test]
fn a_node_message_is_read_before_outside_messages_queued_ahead_of_it() {
    let chain = spendable_chain();
    let stall = listed_on(&chain, [0x73; 32]);
    let stall_id = stall.txid_parts().hash;
    let unshown = listed_on(&chain, [0x74; 32]);
    let unshown_id = unshown.txid_parts().hash;
    let absent = listed_on(&chain, [0x75; 32]).txid_parts().hash;
    let (entered, stalled) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    let queued: Arc<Mutex<Vec<mpsc::Receiver<Vec<TxHash>>>>> = Arc::default();
    let (told_order, order) = mpsc::channel();
    let seen = Arc::clone(&queued);
    let events: EventSink = Arc::new(move |event| match event {
        PoolEvent::Departed(_) => {
            let _gone = entered.send(());
            let _released = released
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .recv();
        }
        PoolEvent::ShownChanged => {
            let answered = seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .filter(|reply| reply.try_recv().is_ok())
                .count();
            let _gone = told_order.send(answered);
        }
        PoolEvent::Admitted { .. } => {}
    });
    let rig = rig_told(
        "node-first",
        vec![(stall, ADMITTED), (unshown, UNPUBLISHED)],
        &judge(Vec::new()),
        events,
    );
    let operator = rig.owner.operator();
    let first = operator.flush(Some(vec![stall_id])).expect("running");
    stalled
        .recv_timeout(WAIT)
        .expect("the owner is held in its sink");
    let ahead = 2 * MESSAGES_PER_SERVE;
    for _ in 0..ahead {
        let reply = operator.flush(Some(vec![absent])).expect("running");
        queued
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(reply);
    }
    rig.owner.node().shown(unshown_id);
    release.send(()).expect("the sink waits");
    assert_eq!(
        first.recv_timeout(WAIT),
        Ok(vec![stall_id]),
        "the held flush"
    );
    assert_eq!(
        order.recv_timeout(WAIT),
        Ok(0),
        "outside flushes answered before the node's message, of {ahead} queued ahead of it"
    );
}

/// Stopping answers every offer still in the outside inbox as a fault, as
/// the lane's are: the stop comes through the node's inbox, which is read
/// first, so outside offers can be left unread when it arrives.
/// Red edit: drop what is left in the outside inbox without answering it.
#[test]
fn an_offer_left_in_the_outside_inbox_at_a_stop_is_answered_as_a_fault() {
    let chain = spendable_chain();
    let (outside, received) = door(Source::Operator, 1 << 20);
    let (told, answers) = mpsc::channel();
    outside.offer(
        listed_on(&chain, [0x76; 32]),
        Carriage::Stem,
        Box::new(Told(told)),
    );
    let (_node, node_inbox) = crossbeam_channel::unbounded();
    Inboxes {
        node: node_inbox,
        outside: received,
    }
    .drain_outside_on_stop();
    assert_eq!(answers.recv_timeout(WAIT), Ok("fault"));
}
