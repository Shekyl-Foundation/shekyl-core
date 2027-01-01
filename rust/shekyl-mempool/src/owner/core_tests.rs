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

use shekyl_types::SyncPosition;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use crate::record::{PoolRecord, ReceivedHour};
use shekyl_chain_rules::harness::fixture::{listed_on, spendable_chain};
use shekyl_chain_rules::{AdmissionPolicy, CenRow, InvalidBlock, Locus, RuleSet, TxSlot};
use shekyl_chain_store::store::ChainStore;
use shekyl_types::archival::SettlementEpochBlocks;
use shekyl_types::{KeyImage, TxHash, UnixSeconds};
use shekyl_wire::Transaction;

use super::super::doors::{NodeMsg, OutsideDoor, OutsideMsg};
use super::super::proof::Judge;
use super::super::reading::{
    Answer, Carriage, CarriedAnswer, EventSink, Facts, FirstReading, NotRead, NotReconciled,
    OfferReply, PoolEvent, PoolRead,
};
use super::{
    spawn_judged, Closed, Inbound, Inboxes, Owner, OwnerParts, OwnerThread, MESSAGES_PER_SERVE,
};
use crate::owner::lanes::{Capacity, Outside, Source};
use crate::owner::relayed::{asks_age, InFlight};
use crate::pool::Pool;
use crate::pool::ReadScope;
use crate::test_paths::{tmp, TestPath};

/// How long a test waits for the owner's answer before it fails.
const WAIT: Duration = Duration::from_secs(60);

/// A source bound no test's offers come near.
const ROOMY_SOURCE_BUDGET: usize = 1 << 20;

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
        Answer::AgedOut => "aged-out",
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

/// A reply that sends back `queued` when told its offer waits, then the
/// name of its answer: who offered it, and what it was told.
struct ToldWaiting(&'static str, mpsc::Sender<(&'static str, &'static str)>);

impl OfferReply for ToldWaiting {
    fn queued(&mut self) {
        let _gone = self.1.send((self.0, "queued"));
    }

    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let _gone = self.1.send((self.0, name(&answer)));
    }
}

/// What each of `who` was told, in order, until each was answered.
fn told_until_answered(
    answers: &mpsc::Receiver<(&'static str, &'static str)>,
    who: &[&'static str],
) -> std::collections::BTreeMap<&'static str, Vec<&'static str>> {
    let mut told: std::collections::BTreeMap<_, Vec<_>> =
        who.iter().map(|who| (*who, Vec::new())).collect();
    while told
        .values()
        .any(|said| said.last().is_none_or(|last| *last == "queued"))
    {
        let (who, said) = answers.recv_timeout(WAIT).expect("every offer is answered");
        told.get_mut(who).expect("a known offer").push(said);
    }
    told
}

/// The lone check, held until `gate` opens: each run tells `entered` it
/// started, then refuses. A test holds every proof worker this way.
fn gated_judge(gate: &Arc<(Mutex<bool>, Condvar)>, entered: mpsc::Sender<()>) -> Judge {
    let (gate, entered) = (Arc::clone(gate), Mutex::new(entered));
    Arc::new(move |_tx: &Transaction, _view, _rules, _network| {
        let _gone = entered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(());
        let (open, opened) = &*gate;
        let mut open = open.lock().unwrap_or_else(PoisonError::into_inner);
        while !*open {
            open = opened.wait(open).unwrap_or_else(PoisonError::into_inner);
        }
        Ok(Err(InvalidBlock::new(
            CenRow::C1,
            Locus::Tx { slot: TxSlot::Lone },
        )))
    })
}

/// A [`gated_judge`]'s gate, opened when dropped: a test that fails while
/// the workers are held still lets them go, so its owner can stop. Made
/// after the rig, so it drops first.
struct OpenOnDrop(Arc<(Mutex<bool>, Condvar)>);

impl OpenOnDrop {
    fn open(&self) {
        let (open, opened) = &*self.0;
        *open.lock().unwrap_or_else(PoisonError::into_inner) = true;
        opened.notify_all();
    }
}

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.open();
    }
}

/// A door over a bare inbox, for `source` with a bound of `budget`.
fn door(source: Source, budget: usize) -> (OutsideDoor, crossbeam_channel::Receiver<OutsideMsg>) {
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
    rig_told(name, planted, judge, Arc::new(|_| {}), ROOMY_SOURCE_BUDGET)
}

/// [`rig_planting`], with the owner's events told to `events`.
fn rig_told(
    name: &str,
    planted: Vec<(Transaction, PoolRecord)>,
    judge: &Judge,
    events: EventSink,
    source_budget: usize,
) -> Rig {
    let (parts, chain_path) = parts(name, planted, events, source_budget);
    let owner = spawn_judged(parts, judge).expect("the owner starts");
    Rig {
        owner,
        _chain_path: chain_path,
    }
}

/// An owner's parts over an empty chain, its pool holding `planted`.
fn parts(
    name: &str,
    planted: Vec<(Transaction, PoolRecord)>,
    events: EventSink,
    source_budget: usize,
) -> (OwnerParts, TestPath) {
    let chain_path = tmp(&format!("{name}-chain"));
    let epoch = SettlementEpochBlocks::new(10_000).expect("non-zero");
    let store = ChainStore::create(&chain_path, epoch).expect("an empty chain");
    let mut pool = Pool::with_limits(
        crate::Limits {
            max_weight: u64::MAX,
        },
        shekyl_chain_rules::HARNESS_NETWORK,
    );
    for (tx, record) in planted {
        let _txid = pool.plant(tx, record);
    }
    let budget = shekyl_processor_budget::testing::floor_budget();
    let parts = OwnerParts {
        pool,
        store: Arc::new(store),
        rules: Arc::new(|_| RuleSet::GENESIS),
        policy: AdmissionPolicy::GENESIS,
        wall: Arc::new(|| UnixSeconds::from_raw(7_200)),
        events,
        source_budget,
        workers: Capacity::for_budget(&budget),
        budget,
    };
    (parts, chain_path)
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
    assert!(matches!(first, OutsideMsg::Offer(_)));
    assert!(
        received.try_recv().is_err(),
        "the ignored offer never reached the inbox"
    );
    drop(first);
    door.offer(tx, Carriage::Broadcast, Box::new(Told(told)));
    assert!(
        matches!(received.try_recv(), Ok(OutsideMsg::Offer(_))),
        "the first released its charge when it was dropped"
    );
}

/// F-A: a charge carries the offered transaction only when it is the
/// blob's length. A transaction offered under a charge of a few bytes is
/// charged by its own length: once it is sent, the source holds its bytes,
/// and another transaction's worth no longer fits.
/// Red edit: in `offer_charged`, send every offer under its charge.
#[test]
fn a_charge_carries_only_a_transaction_of_its_blobs_length() {
    const RESERVED: usize = 16;
    let chain = spendable_chain();
    let tx = listed_on(&chain, [0x79; 32]);
    let len = tx.serialized_len();
    assert!(
        len > RESERVED,
        "the transaction is longer than the reservation"
    );
    let (outside, _received) = door(Source::Peer(6), len + RESERVED);
    let intake = outside.intake();
    let (told, answers) = mpsc::channel();
    outside.offer_charged(
        intake
            .reserve(RESERVED)
            .expect("within the bound")
            .parsed(tx),
        Carriage::Broadcast,
        Box::new(Told(told)),
    );
    assert_eq!(
        answers.try_recv(),
        Err(mpsc::TryRecvError::Empty),
        "sent, charged by its own length"
    );
    assert!(
        intake.reserve(len).is_none(),
        "the source holds the transaction's bytes, not the reservation's"
    );
}

/// F-A: a charge carries its transaction only through its own source's
/// door. One taken on another source's bound is charged to the door's own
/// source, by its own length, and its first charge goes back: the bound a
/// door's offers hold is its own source's, whichever intake charged them.
/// Red edit: in `offer_charged`, drop the `is_of` check.
#[test]
fn a_charge_from_another_source_is_charged_to_the_doors_own() {
    let chain = spendable_chain();
    let tx = listed_on(&chain, [0x7a; 32]);
    let len = tx.serialized_len();
    let (own, _received) = door(Source::Peer(7), len);
    let (other, _other_received) = door(Source::Peer(8), len);
    let (told, answers) = mpsc::channel();
    own.offer_charged(
        other
            .intake()
            .reserve(len)
            .expect("within the bound")
            .parsed(tx),
        Carriage::Broadcast,
        Box::new(Told(told)),
    );
    assert_eq!(
        answers.try_recv(),
        Err(mpsc::TryRecvError::Empty),
        "sent, charged to the door's own source"
    );
    assert!(
        own.intake().reserve(1).is_none(),
        "the door's own source holds the transaction's bytes"
    );
    assert!(
        other.intake().reserve(len).is_some(),
        "the other source's charge went back"
    );
}

/// What a caller does that offers again the moment its verdict arrives:
/// tell the verdict, then offer `next` through `door`, its answer told too.
struct OffersAgain {
    told: mpsc::Sender<&'static str>,
    door: Arc<OutsideDoor>,
    next: Transaction,
}

impl OfferReply for OffersAgain {
    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let _gone = self.told.send(name(&answer));
        self.door
            .offer(self.next, Carriage::Stem, Box::new(Told(self.told)));
    }
}

/// An offer's charge is given back as its verdict is given, never after:
/// a caller whose source is bounded to one message, and that offers again
/// the moment its verdict arrives (an RPC connection submits one at a time,
/// on the last one's verdict), has its next offer taken. Here the verdict
/// is a duplicate's, given before the proofs, on the owner's thread.
/// Red edit: release the charge after the verdict: the next offer is
/// ignored, its source still holding the last one's bytes.
#[test]
fn an_offer_made_on_the_last_ones_verdict_finds_its_bound_given_back() {
    let chain = spendable_chain();
    let held = listed_on(&chain, [0x7a; 32]);
    let next = listed_on(&chain, [0x7b; 32]);
    let one_message = held.serialized_len().max(next.serialized_len());
    let rig = rig_told(
        "offer-on-verdict",
        vec![(held.clone(), ADMITTED)],
        &judge(Vec::new()),
        Arc::new(|_| {}),
        one_message,
    );
    let door = Arc::new(rig.owner.outside(Outside::Rpc(9)));
    let (told, answers) = mpsc::channel();
    door.offer(
        held,
        Carriage::Stem,
        Box::new(OffersAgain {
            told,
            door: Arc::clone(&door),
            next,
        }),
    );
    assert_eq!(answers.recv_timeout(WAIT), Ok("settled"), "the duplicate");
    assert_ne!(
        answers.recv_timeout(WAIT),
        Ok("ignored"),
        "the next offer found its source's bound given back"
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
    let Ok(OutsideMsg::Read { ask, latch }) = received.try_recv() else {
        panic!("a read was sent");
    };
    assert_eq!(ask.scope, ReadScope::Shown);
    assert!(latch.is_some(), "an outside read is counted");
    // What the owner does once it has answered: the read drops.
    drop(latch);
    let _second = door.read_shown().expect("answered, the next is sent");
    assert!(matches!(received.try_recv(), Ok(OutsideMsg::Read { .. })));
    drop(door);
    assert!(matches!(
        received.try_recv(),
        Ok(OutsideMsg::SourceClosed(Source::Rpc(7)))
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

/// While the next block is arriving the pool judges a relayed offer, as
/// it does when synchronised (Rick 2026-12-31). `Arriving` is
/// `SyncStance::Synchronised`.
///
/// Red edit: classify `Arriving` as `Unsynchronised` in `SyncPosition::stance`.
#[test]
fn relayed_offers_are_judged_while_the_next_block_arrives() {
    let chain = spendable_chain();
    let rig = rig("arriving", Vec::new(), &judge(Vec::new()));
    let node = rig.owner.node();
    node.set_position(SyncPosition::Arriving);
    let (told, answers) = mpsc::channel();
    let peer = rig.owner.outside(Outside::Peer(4));
    peer.offer(
        listed_on(&chain, [0x91; 32]),
        Carriage::Broadcast,
        Box::new(Told(told)),
    );
    answers
        .recv_timeout(WAIT)
        .expect("judged while the next block arrives");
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
    node.set_position(SyncPosition::Behind);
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
    node.set_position(SyncPosition::Synced);
    for _ in 0..2 {
        answers
            .recv_timeout(WAIT)
            .expect("served once synchronised");
    }
}

/// A caller's offer the owner cannot judge while the node is behind is
/// told it waits, once, and judged once the node is synchronised again: its
/// call answers `queued` and holds nothing. A peer's offer is never told:
/// it waits as it always has (A4). Both callers are told, the operator and
/// a foreign connection.
/// Red edit: drop `tell_callers_queued` as the owner goes idle, and no
/// caller is told before its verdict.
#[test]
fn a_callers_offer_is_told_it_waits_while_behind_and_a_peers_is_not() {
    let chain = spendable_chain();
    let rig = rig("told-behind", Vec::new(), &judge(Vec::new()));
    let node = rig.owner.node();
    node.set_position(SyncPosition::Behind);
    let (told, answers) = mpsc::channel();
    let peer = rig.owner.outside(Outside::Peer(5));
    peer.offer(
        listed_on(&chain, [0x81; 32]),
        Carriage::Broadcast,
        Box::new(ToldWaiting("peer", told.clone())),
    );
    rig.owner.operator().offer(
        listed_on(&chain, [0x82; 32]),
        Carriage::Stem,
        Box::new(ToldWaiting("operator", told.clone())),
    );
    let caller = rig.owner.outside(Outside::Rpc(6));
    caller.offer(
        listed_on(&chain, [0x83; 32]),
        Carriage::Stem,
        Box::new(ToldWaiting("caller", told)),
    );
    let mut queued = [(); 2].map(|()| answers.recv_timeout(WAIT).expect("told"));
    queued.sort_unstable();
    assert_eq!(
        queued,
        [("caller", "queued"), ("operator", "queued")],
        "both callers are told, while behind"
    );
    assert_eq!(
        answers.recv_timeout(Duration::from_millis(300)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "the peer is never told, and nothing is judged while behind"
    );
    node.set_position(SyncPosition::Synced);
    let told = told_until_answered(&answers, &["peer", "operator", "caller"]);
    assert_eq!(told["peer"], ["settled"], "{told:?}");
    assert_eq!(told["operator"], ["settled"], "told once: {told:?}");
    assert_eq!(told["caller"], ["settled"], "told once: {told:?}");
}

/// A waiting offer is asked its age once as it starts to wait, and again
/// only when the tip moves. An arrival so costs one lookup, however many
/// offers its source has waiting.
/// Red edit: ask every waiting offer of a source that sent one.
#[test]
fn a_waiting_offer_is_asked_its_age_again_only_when_the_tip_moves() {
    let chain = spendable_chain();
    let (door, received) = door(Source::Rpc(4), ROOMY_SOURCE_BUDGET);
    let (told, _answers) = mpsc::channel();
    door.offer(
        listed_on(&chain, [0x7a; 32]),
        Carriage::Stem,
        Box::new(ToldWaiting("caller", told)),
    );
    let Ok(OutsideMsg::Offer(mut offer)) = received.try_recv() else {
        panic!("the door sends the offer");
    };
    assert!(asks_age(false, &offer.reply), "as it starts to wait");
    offer.reply.note_age_asked();
    assert!(!asks_age(false, &offer.reply), "asked, and nothing moved");
    assert!(asks_age(true, &offer.reply), "the tip moved");
}

/// A caller's offer is told it waits while every proof worker is busy,
/// here with a block's carried bodies held in their proofs: the second
/// cause of a held session, with the node synchronised. Its verdict comes
/// once a worker is free.
/// Red edit: as above; the caller is not told before its verdict.
#[test]
fn a_callers_offer_is_told_it_waits_while_the_workers_are_busy() {
    let chain = spendable_chain();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (entered, started) = mpsc::channel();
    let rig = rig("told-busy", Vec::new(), &gated_judge(&gate, entered));
    let gate = OpenOnDrop(gate);
    let workers = Capacity::for_budget(&shekyl_processor_budget::testing::floor_budget()).workers();
    let carried = rig
        .owner
        .node()
        .carried(
            (0..workers)
                .map(|nth| listed_on(&chain, [0x84 + u8::try_from(nth).expect("a few"); 32]))
                .collect(),
        )
        .expect("running");
    for _ in 0..workers {
        started.recv_timeout(WAIT).expect("every worker is held");
    }
    let (told, answers) = mpsc::channel();
    rig.owner.operator().offer(
        listed_on(&chain, [0x8a; 32]),
        Carriage::Stem,
        Box::new(ToldWaiting("operator", told)),
    );
    assert_eq!(
        answers.recv_timeout(WAIT),
        Ok(("operator", "queued")),
        "told while every worker is held"
    );
    gate.open();
    carried
        .recv_timeout(WAIT)
        .expect("the carried bodies are judged");
    assert_eq!(
        told_until_answered(&answers, &["operator"])["operator"],
        ["settled"]
    );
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
    let queued: Arc<Mutex<Vec<crate::owner::Awaited<Vec<TxHash>>>>> = Arc::default();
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
                .iter_mut()
                .map(crate::owner::Awaited::answered_now)
                .filter(|answered| *answered)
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
        ROOMY_SOURCE_BUDGET,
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

/// An offer dropped unanswered is answered as a fault as it drops: here,
/// one left in the outside inbox when the owner stops and drops its
/// inboxes, or sent after, which no drain could reach.
/// Red edit: let an `OwedReply` drop without answering.
#[test]
fn an_offer_left_in_the_outside_inbox_when_the_owner_stops_is_answered_as_a_fault() {
    let chain = spendable_chain();
    let (outside, received) = door(Source::Operator, ROOMY_SOURCE_BUDGET);
    let (told, answers) = mpsc::channel();
    outside.offer(
        listed_on(&chain, [0x76; 32]),
        Carriage::Stem,
        Box::new(Told(told)),
    );
    assert_eq!(
        answers.try_recv(),
        Err(mpsc::TryRecvError::Empty),
        "sent, not yet answered"
    );
    drop(received);
    assert_eq!(answers.try_recv(), Ok("fault"));
}

/// A stopped owner answers every relayed offer it holds as a fault: here,
/// two waiting in the lane while the node is behind.
/// Red edit: let an `OwedReply` drop without answering.
#[test]
fn a_stopped_owner_answers_the_offers_it_holds_as_faults() {
    let chain = spendable_chain();
    let rig = rig("stopped", Vec::new(), &judge(Vec::new()));
    rig.owner.node().set_position(SyncPosition::Behind);
    let (told, answers) = mpsc::channel();
    let peer = rig.owner.outside(Outside::Peer(4));
    peer.offer(
        listed_on(&chain, [0x77; 32]),
        Carriage::Broadcast,
        Box::new(Told(told.clone())),
    );
    rig.owner.operator().offer(
        listed_on(&chain, [0x78; 32]),
        Carriage::Stem,
        Box::new(Told(told)),
    );
    // The operator's read comes through the outside inbox behind both
    // offers: once it is answered, both wait in the lane.
    let read = rig.owner.operator().read_held().expect("running");
    assert!(read.recv_timeout(WAIT).expect("answered").is_empty());
    rig.owner.stop();
    for _ in 0..2 {
        assert_eq!(answers.recv_timeout(WAIT), Ok("fault"));
    }
}

/// `LO-4`: the node's read by call is made on the owner's thread with what
/// the pool shows, nothing waiting on it, and while the node is behind as
/// at any other time: a session's pool question is answered whatever the
/// node's sync state.
/// Red edit: have `CallOnce::make` drop the call unmade. It is then made
/// by its drop, with nothing in it.
#[test]
fn a_read_by_call_is_made_with_what_the_pool_shows() {
    let tx = listed_on(&spendable_chain(), [0x79; 32]);
    let id = tx.txid_parts().hash;
    let rig = rig("call", vec![tx], &judge(Vec::new()));
    let node = rig.owner.node();
    node.set_position(SyncPosition::Behind);
    let (made, read) = mpsc::channel();
    node.read_shown_then(Box::new(move |rows: PoolRead| {
        let _gone = made.send(rows.iter().map(|row| row.id).collect::<Vec<_>>());
    }));
    assert_eq!(read.recv_timeout(WAIT), Ok(vec![id]));
}

/// A read by call that no owner will build is still made, once, with
/// nothing in it: nothing waits on it, so nothing else would answer.
/// Red edit: drop `CallOnce`'s `Drop`. The call is then never made.
#[test]
fn a_read_by_call_to_a_stopped_owner_is_made_with_nothing() {
    let tx = listed_on(&spendable_chain(), [0x7A; 32]);
    let rig = rig("call-stopped", vec![tx], &judge(Vec::new()));
    let node = rig.owner.node();
    rig.owner.stop();
    let (made, read) = mpsc::channel();
    node.read_shown_then(Box::new(move |rows: PoolRead| {
        let _gone = made.send(rows.len());
    }));
    assert_eq!(read.recv_timeout(WAIT), Ok(0));
    assert!(read.recv_timeout(WAIT).is_err(), "made once");
}

/// An outside door's read that the owner drops unread, as a stopping owner
/// drops what is left in its inboxes, releases the door's one read in
/// flight: the door's next read is told the owner stopped, not that its
/// last read is still waiting.
/// Red edit: release the latch only when the owner answers the read.
#[test]
fn a_read_dropped_unread_releases_its_doors_read_in_flight() {
    let (door, received) = door(Source::Rpc(8), 10);
    let first = door.read_shown().expect("the first read is sent");
    drop(received);
    assert!(first.recv().is_err(), "the read was dropped unanswered");
    assert_eq!(door.read_shown().err(), Some(NotRead::Stopped));
}

/// An outside door may read again the moment its answer arrives: the owner
/// releases the door's read in flight once the read is built, before the
/// answer is sent. Many reads in a row, each sent on the last one's
/// answer, are each let through.
/// Red edit: release the latch after the answer is sent (the window is the
/// owner's few instructions between the two; the reads below find it).
#[test]
fn an_outside_door_may_read_again_on_its_answer() {
    const READS_ON_ANSWERS: usize = 20_000;
    let rig = rig("read-on-answer", Vec::new(), &judge(Vec::new()));
    let door = rig.owner.outside(Outside::Peer(5));
    for read in 0..READS_ON_ANSWERS {
        let answer = door
            .read_shown()
            .unwrap_or_else(|refused| panic!("read {read} was refused: {refused:?}"));
        answer.recv_timeout(WAIT).expect("answered");
    }
}

/// The owner ends only when the node's inbox closes, never because the
/// outside one did: with no outside sender left, it reads the node's alone,
/// waiting and polling, and does not turn on the closed side.
/// Red edit: end the owner when either inbox closes.
#[test]
fn a_closed_outside_inbox_leaves_the_node_served() {
    let (node, node_inbox) = crossbeam_channel::unbounded();
    let (outside, outside_inbox) = crossbeam_channel::unbounded::<OutsideMsg>();
    let mut inboxes = Inboxes::new(node_inbox, outside_inbox);
    drop(outside);
    assert!(
        matches!(inboxes.poll(), Ok(None)),
        "the closed side is empty"
    );
    node.send(NodeMsg::Position(SyncPosition::Behind))
        .expect("the node's inbox is open");
    assert!(matches!(
        inboxes.wait(),
        Ok(Inbound::Node(NodeMsg::Position(SyncPosition::Behind)))
    ));
    node.send(NodeMsg::Position(SyncPosition::Synced))
        .expect("the node's inbox is open");
    assert!(matches!(
        inboxes.poll(),
        Ok(Some(Inbound::Node(NodeMsg::Position(SyncPosition::Synced))))
    ));
    drop(node);
    assert!(matches!(inboxes.wait(), Err(Closed)));
}

/// A closed source takes every offer of its that waits (A5): the one in its
/// lane, and the one waiting to be proved again because its claim moved.
/// Another source's stays where it is. The owner is built and not run, so
/// what waits is set down as the owner holds it.
/// Red edit: drop the lane's offers alone.
#[test]
fn a_closed_source_takes_its_offers_waiting_to_be_proved_again() {
    let chain = spendable_chain();
    let (parts, _chain_path) = parts("closed-again", Vec::new(), Arc::new(|_| {}), 0);
    let (jobs, _queue) = mpsc::channel();
    let mut owner = Owner::new(parts, jobs);
    let (told, answers) = mpsc::channel();
    let (gone, stays) = (Source::Rpc(1), Source::Rpc(2));
    let offered = |source, who, key: u8| {
        let (door, received) = door(source, ROOMY_SOURCE_BUDGET);
        door.offer(
            listed_on(&chain, [key; 32]),
            Carriage::Stem,
            Box::new(ToldWaiting(who, told.clone())),
        );
        match received.try_recv() {
            Ok(OutsideMsg::Offer(offer)) => *offer,
            _ => panic!("the door sends the offer"),
        }
    };
    owner.lane.offer(gone, offered(gone, "waiting", 0x91));
    for (source, who, key) in [(gone, "again", 0x92), (stays, "another's", 0x93)] {
        let offer = offered(source, who, key);
        owner.rerun.push_back(InFlight {
            tx: Arc::new(offer.tx),
            source: offer.source,
            carriage: offer.carriage,
            reply: offer.reply,
        });
    }

    owner.handle_outside(OutsideMsg::SourceClosed(gone));

    let mut dropped: Vec<_> = answers.try_iter().collect();
    dropped.sort_unstable();
    assert_eq!(dropped, [("again", "dropped"), ("waiting", "dropped")]);
    let left: Vec<_> = owner.rerun.iter().map(|again| again.source).collect();
    assert_eq!(left, [stays], "another source's offer still waits");
}
