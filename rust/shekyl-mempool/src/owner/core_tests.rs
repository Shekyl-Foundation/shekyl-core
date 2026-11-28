// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's doors and its handling of what it cannot judge.
//!
//! The doors are tested against a bare inbox: what reaches the owner, and
//! what is answered where it is offered. The owner is tested running, over
//! an empty chain store and a pool with planted entries, with the lone
//! check replaced by one that refuses, faults on the chain read, or panics,
//! named by transaction. Admitting real spends needs a chain that carries
//! them, and is the callers' conversion's to test.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_chain_rules::harness::fixture::{listed_on, spendable_chain};
use shekyl_chain_rules::{AdmissionPolicy, CenRow, InvalidBlock, Locus, RuleSet, TxSlot};
use shekyl_chain_store::pool::{PoolRecord, PoolStore, ReceivedHour};
use shekyl_chain_store::store::ChainStore;
use shekyl_types::archival::SettlementEpochBlocks;
use shekyl_types::{KeyImage, TxHash, UnixSeconds};
use shekyl_wire::Transaction;

use super::{
    spawn_judged, Answer, Carriage, CarriedAnswer, Facts, FirstReading, Judge, Msg, NotRead,
    NotReconciled, OfferReply, OutsideDoor, OwnerParts, OwnerThread, PoolEvent, PoolRead,
    ReadScope,
};
use crate::owner::lanes::{Capacity, Outside, Source, SourceBound, PROOF_WORKERS};
use crate::pool::Pool;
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

/// A reply whose first reading panics, and which sends back its answer.
struct PanicsAtFirstReading(mpsc::Sender<&'static str>);

impl OfferReply for PanicsAtFirstReading {
    fn first_reading(&mut self, _reading: &FirstReading<'_, '_>) {
        panic!("the caller's first reading panics");
    }

    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let _gone = self.0.send(name(&answer));
    }
}

/// A door over a bare inbox, for `source` with a bound of `budget`.
fn door(source: Source, budget: usize) -> (OutsideDoor, mpsc::Receiver<Msg>) {
    let (inbox, received) = mpsc::channel();
    let door = OutsideDoor {
        source,
        bound: SourceBound::new(budget),
        reading: Arc::new(AtomicBool::new(false)),
        inbox,
    };
    (door, received)
}

/// The lone check, replaced: a panic for the ids in `panics`, a chain-read
/// fault for those in `faults`, a refusal for everything else.
fn judge(panics: Vec<TxHash>, faults: Vec<TxHash>) -> Judge {
    Arc::new(move |tx: &Transaction, _view, _rules, _network| {
        let txid = tx.txid_parts().hash;
        assert!(!panics.contains(&txid), "the check panics on this one");
        if faults.contains(&txid) {
            return Err(());
        }
        Ok(Err(InvalidBlock::new(
            CenRow::C1,
            Locus::Tx { slot: TxSlot::Lone },
        )))
    })
}

/// A running owner over an empty chain, its pool holding `planted`. The
/// sink records every event; `sink_panics` makes it panic after recording
/// a [`PoolEvent::ReplyPanicked`]. Fields drop in order: the owner stops
/// before its files go.
struct Rig {
    owner: OwnerThread,
    events: Arc<Mutex<Vec<PoolEvent>>>,
    pool_path: TestPath,
    _chain_path: TestPath,
}

fn rig(name: &str, planted: Vec<Transaction>, judge: &Judge, sink_panics: bool) -> Rig {
    let planted = planted.into_iter().map(|tx| (tx, ADMITTED)).collect();
    rig_planting(name, planted, judge, sink_panics)
}

fn rig_planting(
    name: &str,
    planted: Vec<(Transaction, PoolRecord)>,
    judge: &Judge,
    sink_panics: bool,
) -> Rig {
    let chain_path = tmp(&format!("{name}-chain"));
    let pool_path = tmp(&format!("{name}-pool"));
    let epoch = SettlementEpochBlocks::new(10_000).expect("non-zero");
    let store = ChainStore::create(&chain_path, epoch).expect("an empty chain");
    let (mut pool, _) = Pool::create(
        &pool_path,
        crate::Limits {
            max_weight: u64::MAX,
        },
        shekyl_chain_rules::HARNESS_NETWORK_ID,
    )
    .expect("a pool");
    for (tx, record) in planted {
        let _txid = pool.plant(tx, record);
    }
    let events = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&events);
    let owner = spawn_judged(
        OwnerParts {
            pool,
            store: Arc::new(store),
            rules: Arc::new(|_| RuleSet::GENESIS),
            policy: AdmissionPolicy::GENESIS,
            wall: Arc::new(|| UnixSeconds::from_raw(7_200)),
            events: Arc::new(move |event| {
                let panics = sink_panics && matches!(event, PoolEvent::ReplyPanicked(_));
                recorded.lock().expect("not poisoned").push(event);
                assert!(!panics, "the node's sink panics");
            }),
            source_budget: 1 << 20,
            workers: Capacity::new(PROOF_WORKERS).expect("two"),
            worker_count: PROOF_WORKERS,
        },
        judge,
    )
    .expect("the owner starts");
    Rig {
        owner,
        events,
        pool_path,
        _chain_path: chain_path,
    }
}

impl Rig {
    /// What the pool holds, by id.
    fn held(&self) -> Vec<TxHash> {
        let read = self.owner.node().read_held().expect("running");
        let PoolRead::Live(rows) = read.recv_timeout(WAIT).expect("answered") else {
            panic!("the pool is not retired");
        };
        rows.iter().map(|row| row.id).collect()
    }

    /// Whether the sink was told the check panicked on `txid`.
    fn told_panicked(&self, txid: TxHash) -> bool {
        self.events
            .lock()
            .expect("not poisoned")
            .iter()
            .any(|event| matches!(event, PoolEvent::ProofPanicked(id) if *id == txid))
    }

    /// Stop the owner and list what the pool file holds.
    fn stop_and_read_the_file(self) -> Vec<TxHash> {
        let Self {
            owner, pool_path, ..
        } = self;
        owner.stop();
        let (store, _) = PoolStore::create(&pool_path).expect("the file opens");
        let snapshot = store.begin_read().expect("readable");
        let filed = snapshot
            .entries()
            .expect("entries")
            .map(|entry| entry.expect("an entry").txid)
            .collect();
        filed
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

/// F4: the check panics on one entry at a reconcile. That entry leaves the
/// pool and its file, the sink is told, and the round goes on for the
/// rest: one entry does not leave the whole pool unjudged.
/// Red edit: treat a panic as a view fault (the round fails, the entry
/// stays).
#[test]
fn an_entry_the_check_panics_on_leaves_the_pool_and_the_round_goes_on() {
    let chain = spendable_chain();
    let (a, b) = (listed_on(&chain, [0x61; 32]), listed_on(&chain, [0x62; 32]));
    let (id_a, id_b) = (a.txid_parts().hash, b.txid_parts().hash);
    let rig = rig(
        "reconcile-panic",
        vec![a, b],
        &judge(vec![id_a], Vec::new()),
        false,
    );
    let done = rig
        .owner
        .node()
        .tip_moved()
        .expect("running")
        .recv_timeout(WAIT)
        .expect("every waiter is answered");
    assert_ne!(done, Err(NotReconciled::Unjudged), "the round went on");
    assert!(rig.told_panicked(id_a));
    assert!(!rig.told_panicked(id_b));
    assert!(!rig.held().contains(&id_a), "gone from the pool");
    assert!(
        !rig.stop_and_read_the_file().contains(&id_a),
        "and from its file, so a reload cannot bring it back"
    );
}

/// F4: a worker cannot read the chain for one entry. The round does not
/// happen and says so; the entry stays, to be judged at the next tip, and
/// nothing is told as a panic.
/// Red edit: answer the waiters `Ok(Reconciled::default())`.
#[test]
fn an_entry_the_chain_cannot_be_read_for_leaves_the_round_unreconciled_and_says_so() {
    let chain = spendable_chain();
    let a = listed_on(&chain, [0x63; 32]);
    let id_a = a.txid_parts().hash;
    let rig = rig(
        "reconcile-fault",
        vec![a],
        &judge(Vec::new(), vec![id_a]),
        false,
    );
    let done = rig
        .owner
        .node()
        .tip_moved()
        .expect("running")
        .recv_timeout(WAIT)
        .expect("every waiter is answered");
    assert_eq!(done, Err(NotReconciled::Unjudged));
    assert!(!rig.told_panicked(id_a));
    assert!(rig.held().contains(&id_a), "kept for the next tip");
}

/// Item 3: carried bodies. One the check panics on is named and told, never
/// skipped silently; one the chain cannot be read for is parked for the
/// next reconcile and named.
/// Red edit: drop the bodies no worker could judge, as before.
#[test]
fn a_carried_body_that_panics_is_told_and_one_unread_is_parked() {
    let chain = spendable_chain();
    let (c, d) = (listed_on(&chain, [0x64; 32]), listed_on(&chain, [0x65; 32]));
    let (id_c, id_d) = (c.txid_parts().hash, d.txid_parts().hash);
    let rig = rig("carried", Vec::new(), &judge(vec![id_c], vec![id_d]), false);
    let answer = rig
        .owner
        .node()
        .carried(vec![c, d])
        .expect("running")
        .recv_timeout(WAIT)
        .expect("answered");
    let CarriedAnswer::Offered {
        parked, panicked, ..
    } = answer
    else {
        panic!("the pool is not retired");
    };
    assert_eq!(panicked, vec![id_c]);
    assert_eq!(parked, vec![id_d]);
    assert!(rig.told_panicked(id_c));
}

/// F3: a reply whose code panics on the owner's thread is answered as a
/// fault, the sink is told, and a sink that panics on that event loses only
/// the event: the owner keeps serving.
/// Red edit: call the reply and the sink without catching.
#[test]
fn a_panicking_reply_or_sink_cannot_take_the_owner_down() {
    let tx = listed_on(&spendable_chain(), [0x66; 32]);
    let rig = rig(
        "reply-panic",
        Vec::new(),
        &judge(Vec::new(), Vec::new()),
        true,
    );
    let door = rig.owner.outside(Outside::Peer(3));
    let (told, answers) = mpsc::channel();
    door.offer(
        tx,
        Carriage::Broadcast,
        Box::new(PanicsAtFirstReading(told)),
    );
    assert_eq!(answers.recv_timeout(WAIT), Ok("fault"));
    assert!(rig
        .events
        .lock()
        .expect("not poisoned")
        .iter()
        .any(|event| matches!(event, PoolEvent::ReplyPanicked(Source::Peer(3)))));
    assert!(rig.held().is_empty(), "the owner still answers");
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
    let rig = rig_planting(
        "scope",
        vec![(held, UNPUBLISHED)],
        &judge(Vec::new(), Vec::new()),
        false,
    );
    let outside = rig.owner.outside(Outside::Peer(9));
    let shown = outside
        .read_shown()
        .expect("sent")
        .recv_timeout(WAIT)
        .expect("answered");
    let PoolRead::Live(rows) = shown else {
        panic!("the pool is not retired");
    };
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
