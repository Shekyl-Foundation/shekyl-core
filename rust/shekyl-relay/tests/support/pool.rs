// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool the relay rig stands in for: scripted per blob, with the
//! intake and the charge a session's task would hold, and the gates a
//! test uses to hold the relay task or the session's task.

#![allow(
    dead_code,
    reason = "each relay test binary compiles this module and calls a different part"
)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

use shekyl_p2p_session::SocketId;
use shekyl_relay::owner::{
    Admit, Answered, Arrival, Charged, Complement, ComplementAnswer, Intake, PoolDoor, SessionDoor,
    SessionIntake, ShownAnswer, Unsent,
};
use shekyl_relay::TxId;

/// What the fake pool was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    Admit(Vec<u8>, Arrival),
    Shown(TxId),
    Complement(Vec<TxId>),
}

/// An offer waiting for its answer: its blob and where the answer goes.
type Deferred = (Vec<u8>, Answered);

/// The pool as the owner sees it, scripted per blob.
pub struct FakePool {
    me: Weak<FakePool>,
    verdicts: Mutex<HashMap<Vec<u8>, Admit>>,
    complement: Mutex<Vec<Vec<u8>>>,
    /// How many of the complement's transactions an answer measured and
    /// how many it serialized, over every answer.
    complement_reads: Arc<ComplementReads>,
    shown_ids: Mutex<Vec<TxId>>,
    asked: Mutex<Vec<Asked>>,
    /// Every blob a session's intake took, in order, on the session's task.
    taken: Mutex<Vec<Vec<u8>>>,
    /// The blobs whose offer blocks the relay task until
    /// [`FakePool::release_offers`]: a step of the task held, while what
    /// reaches it queues.
    offer_gate: (Mutex<HashSet<Vec<u8>>>, Condvar),
    /// Every blob the relay task began to offer, held or not.
    offering: Mutex<Vec<Vec<u8>>>,
    /// The blobs whose take blocks, as a slow parse would, until
    /// [`FakePool::release_takes`]: the backpressure test's gate. It blocks
    /// the session's own task.
    gate: (Mutex<HashSet<Vec<u8>>>, Condvar),
    /// While closed, [`PoolDoor::complement`] is answered only when the
    /// gate opens: a pool slow to say what it shows.
    complement_gate: Mutex<Option<Vec<ComplementAnswer>>>,
    /// While `Some`, offers are answered later, as the real pool answers
    /// from its own thread: each waits here until [`FakePool::answer_deferred`].
    deferred: Mutex<Option<Vec<Deferred>>>,
    /// The session doors made and not yet dropped.
    doors_open: AtomicUsize,
    /// A gate's hold lapsed at [`HELD_AT_MOST`] before the test let it go.
    lapsed: AtomicBool,
}

/// One session's door to the fake pool: counted while the relay task holds
/// it.
struct FakeDoor {
    pool: Arc<FakePool>,
}

impl Drop for FakeDoor {
    fn drop(&mut self) {
        self.pool.doors_open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// How long a gate holds a blob at most: past every wait a test makes. A
/// test whose thread is stuck while a gate holds then reports, at the rig's
/// drop, that the hold lapsed, instead of hanging on the held task.
const HELD_AT_MOST: Duration = Duration::from_secs(15);

/// Block while `gate` holds `blob`, at most [`HELD_AT_MOST`]. A hold that
/// lapses is recorded in `lapsed`: what the test held was let go by the
/// clock, not by the test, and the rig's drop fails the test for it.
fn held_until_released(
    gate: &(Mutex<HashSet<Vec<u8>>>, Condvar),
    blob: &[u8],
    lapsed: &AtomicBool,
) {
    let held = gate.0.lock().expect("gate");
    let (_held, waited) = gate
        .1
        .wait_timeout_while(held, HELD_AT_MOST, |held| held.contains(blob))
        .expect("gate");
    if waited.timed_out() {
        lapsed.store(true, Ordering::SeqCst);
    }
}
/// One session's intake: it takes every blob, after the gate.
struct FakeIntake {
    pool: Arc<FakePool>,
}

impl SessionIntake for FakeIntake {
    fn take(&self, blob: &[u8]) -> Result<Box<dyn Charged>, Admit> {
        self.pool.taken.lock().expect("taken").push(blob.to_vec());
        held_until_released(&self.pool.gate, blob, &self.pool.lapsed);
        Ok(Box::new(FakeCharged {
            pool: Arc::clone(&self.pool),
            blob: blob.to_vec(),
        }))
    }
}

/// A blob the fake intake took. Its verdict is the script's, given when
/// it is offered.
struct FakeCharged {
    pool: Arc<FakePool>,
    blob: Vec<u8>,
}

impl Charged for FakeCharged {
    fn id(&self) -> TxId {
        super::id_of(&self.blob)
    }

    fn offer(self: Box<Self>, arrival: Arrival, answered: Answered) {
        let Self { pool, blob } = *self;
        pool.offering.lock().expect("offering").push(blob.clone());
        held_until_released(&pool.offer_gate, &blob, &pool.lapsed);
        pool.record(Asked::Admit(blob.clone(), arrival));
        let mut deferred = pool.deferred.lock().expect("deferred");
        if let Some(waiting) = deferred.as_mut() {
            waiting.push((blob, answered));
            return;
        }
        drop(deferred);
        answered(pool.verdict(&blob));
    }
}

impl FakePool {
    pub fn new() -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            verdicts: Mutex::new(HashMap::new()),
            complement: Mutex::new(Vec::new()),
            complement_reads: Arc::new(ComplementReads::default()),
            shown_ids: Mutex::new(Vec::new()),
            asked: Mutex::new(Vec::new()),
            taken: Mutex::new(Vec::new()),
            gate: (Mutex::new(HashSet::new()), Condvar::new()),
            offer_gate: (Mutex::new(HashSet::new()), Condvar::new()),
            offering: Mutex::new(Vec::new()),
            complement_gate: Mutex::new(None),
            deferred: Mutex::new(None),
            doors_open: AtomicUsize::new(0),
            lapsed: AtomicBool::new(false),
        })
    }

    /// How many session doors are open: made and not yet dropped.
    pub fn doors_open(&self) -> usize {
        self.doors_open.load(Ordering::SeqCst)
    }

    /// Whether a gate's hold lapsed before the test let it go.
    pub fn hold_lapsed(&self) -> bool {
        self.lapsed.load(Ordering::SeqCst)
    }

    /// From now on, offers are answered only at [`Self::answer_deferred`].
    pub fn defer_answers(&self) {
        *self.deferred.lock().expect("deferred") = Some(Vec::new());
    }

    /// Answer every deferred offer, and answer at once from now on.
    pub fn answer_deferred(&self) {
        let waiting = self
            .deferred
            .lock()
            .expect("deferred")
            .take()
            .unwrap_or_default();
        for (blob, answered) in waiting {
            answered(self.verdict(&blob));
        }
    }

    /// The scripted verdict for `blob`: admitted under [`id_of`] unless
    /// scripted otherwise.
    fn verdict(&self, blob: &[u8]) -> Admit {
        self.verdicts
            .lock()
            .expect("verdicts")
            .get(blob)
            .copied()
            .unwrap_or(Admit::Admitted(super::id_of(blob)))
    }

    /// Every blob a session's intake took, offered or not yet.
    pub fn taken(&self) -> Vec<Vec<u8>> {
        self.taken.lock().expect("taken").clone()
    }

    /// What this node's own 2010 names.
    pub fn set_shown_ids(&self, ids: Vec<TxId>) {
        *self.shown_ids.lock().expect("shown ids") = ids;
    }

    /// What `admit` answers for `blob`. Unscripted blobs are admitted
    /// under [`id_of`].
    pub fn script(&self, blob: &[u8], verdict: Admit) {
        self.verdicts
            .lock()
            .expect("verdicts")
            .insert(blob.to_vec(), verdict);
    }

    pub fn set_complement(&self, txs: Vec<Vec<u8>>) {
        *self.complement.lock().expect("complement") = txs;
    }

    /// How many of the complement's transactions the answers measured.
    pub fn complement_measured(&self) -> usize {
        self.complement_reads.measured.load(Ordering::SeqCst)
    }

    /// How many of the complement's transactions the answers serialized.
    pub fn complement_serialized(&self) -> usize {
        self.complement_reads.serialized.load(Ordering::SeqCst)
    }

    pub fn asked(&self) -> Vec<Asked> {
        self.asked.lock().expect("asked").clone()
    }

    /// Every blob offered, however it arrived.
    pub fn admits(&self) -> Vec<Vec<u8>> {
        self.asked()
            .into_iter()
            .filter_map(|asked| match asked {
                Asked::Admit(blob, _) => Some(blob),
                _ => None,
            })
            .collect()
    }

    /// The blobs offered as a refill.
    pub fn refills(&self) -> Vec<Vec<u8>> {
        self.asked()
            .into_iter()
            .filter_map(|asked| match asked {
                Asked::Admit(blob, Arrival::Refill) => Some(blob),
                _ => None,
            })
            .collect()
    }

    pub fn shown(&self) -> Vec<TxId> {
        self.asked()
            .into_iter()
            .filter_map(|asked| match asked {
                Asked::Shown(tx) => Some(tx),
                _ => None,
            })
            .collect()
    }

    /// Hold `blob`'s take: an intake taking it blocks until
    /// [`Self::release_takes`].
    pub fn hold_take(&self, blob: &[u8]) {
        self.gate.0.lock().expect("gate").insert(blob.to_vec());
    }

    /// Hold `blob`'s offer: the relay task, offering it, blocks until
    /// [`Self::release_offers`].
    pub fn hold_offer(&self, blob: &[u8]) {
        self.offer_gate
            .0
            .lock()
            .expect("offer gate")
            .insert(blob.to_vec());
    }

    /// Let `blob`'s held offer go on, and no other.
    pub fn release_offer(&self, blob: &[u8]) {
        self.offer_gate.0.lock().expect("offer gate").remove(blob);
        self.offer_gate.1.notify_all();
    }

    /// Every blob the relay task began to offer, held or not.
    pub fn offering(&self) -> Vec<Vec<u8>> {
        self.offering.lock().expect("offering").clone()
    }

    /// Let every held offer go on.
    pub fn release_offers(&self) {
        self.offer_gate.0.lock().expect("offer gate").clear();
        self.offer_gate.1.notify_all();
    }

    /// Let every held take go on.
    pub fn release_takes(&self) {
        self.gate.0.lock().expect("gate").clear();
        self.gate.1.notify_all();
    }

    /// Close the complement's gate: [`PoolDoor::complement`] is recorded
    /// as asked and answered only at [`Self::open_complement_gate`].
    pub fn close_complement_gate(&self) {
        *self.complement_gate.lock().expect("complement gate") = Some(Vec::new());
    }

    /// Answer every question the closed gate held, with what the pool
    /// shows now, and answer at once from now on.
    pub fn open_complement_gate(&self) {
        let waiting = self
            .complement_gate
            .lock()
            .expect("complement gate")
            .take()
            .unwrap_or_default();
        for answer in waiting {
            self.answer_complement(answer);
        }
    }

    fn answer_complement(&self, answer: ComplementAnswer) {
        let txs = self.complement.lock().expect("complement").clone();
        let reads = Arc::clone(&self.complement_reads);
        answer(Box::new(move || -> Complement {
            Box::new(txs.into_iter().map(move |bytes| {
                Box::new(Counted {
                    bytes,
                    reads: Arc::clone(&reads),
                }) as Box<dyn Unsent>
            }))
        }));
    }

    fn record(&self, asked: Asked) {
        self.asked.lock().expect("asked").push(asked);
    }
}

impl PoolDoor for FakePool {
    fn session(&self, _id: SocketId) -> (SessionDoor, Intake) {
        self.doors_open.fetch_add(1, Ordering::SeqCst);
        let pool = self.me.upgrade().expect("the pool is alive");
        (
            SessionDoor::new(FakeDoor {
                pool: Arc::clone(&pool),
            }),
            Arc::new(FakeIntake { pool }),
        )
    }

    fn shown(&self, tx: &TxId) {
        self.record(Asked::Shown(*tx));
    }

    fn complement(&self, known: Vec<TxId>, answer: ComplementAnswer) {
        self.record(Asked::Complement(known));
        let mut gate = self.complement_gate.lock().expect("complement gate");
        if let Some(waiting) = gate.as_mut() {
            waiting.push(answer);
            return;
        }
        drop(gate);
        self.answer_complement(answer);
    }

    fn shown_then(&self, answer: ShownAnswer) {
        let ids = self.shown_ids.lock().expect("shown ids").clone();
        answer(Box::new(move || ids));
    }
}

/// What the answers did with the complement's transactions.
#[derive(Default)]
struct ComplementReads {
    measured: AtomicUsize,
    serialized: AtomicUsize,
}

/// One of the complement's transactions, counting what is done with it.
struct Counted {
    bytes: Vec<u8>,
    reads: Arc<ComplementReads>,
}

impl Unsent for Counted {
    fn serialized_len(&self) -> usize {
        self.reads.measured.fetch_add(1, Ordering::SeqCst);
        self.bytes.len()
    }

    fn serialize(self: Box<Self>) -> Vec<u8> {
        self.reads.serialized.fetch_add(1, Ordering::SeqCst);
        self.bytes
    }
}

/// Opens the pool's complement gate when dropped, a panic's unwinding
/// included: a session left waiting on a closed gate would keep the rig
/// from ending.
pub struct AnswersOnDrop<'a>(pub &'a FakePool);

impl Drop for AnswersOnDrop<'_> {
    fn drop(&mut self) {
        self.0.open_complement_gate();
    }
}
