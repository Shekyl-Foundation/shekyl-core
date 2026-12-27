// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's seat: the session layer's `RelayOwner`, called from each
//! session's own task.
//!
//! **Each session offers through a pool door of its own** ([`SessionPool`]),
//! made when the session is established and dropped when it closes, so what
//! a session sends is charged to that session alone and its waiting offers
//! leave with it. A fluff notice (2002) is offered blob by blob and a stem
//! notice (2019) is its one transaction; which it was comes from the
//! command, and neither carries a flag. The pool answers each later, on
//! its own thread, and the batch's arrival goes to the task once every
//! answer is in. While the node is synchronised the session's `Taken` is
//! held until then: one batch per session with the pool, the backpressure
//! the brief names (§2 rule 6). A blob that is not a transaction closes
//! the session.
//!
//! **The pool, not the relay, holds what arrives while the node is behind**:
//! its relayed lane waits while the node is not synchronised, each session
//! within its own bound, and judges once the node is synchronised again.
//! **The permit is not kept while the node is behind**: the block the node
//! is waiting for may be the next frame on this very session, and a session
//! that could not read it would never let the node catch up. A batch that
//! arrives while the node is behind gives its permit back at once, and the
//! task gives back every held permit when the node falls behind ([`Held`]).
//! Whether the node is behind is read under that list's lock
//! ([`hold_unless_behind`]), so a batch is never left holding a permit
//! the task has already swept for.
//!
//! A 2010 is answered with one 2018, as the reply to that request: the
//! transactions the pool shows that the asker lacks, as many as one answer
//! carries, and whether more remain. **The session does not wait on the
//! pool** (`LO-4`): the question goes to the pool, its answer is made into
//! the reply on the runtime, and the reply goes back through the request's
//! `Asked`. Its `Taken` is held until the answer is queued. A 2018 goes to
//! the task with the key of the request it answers and that request's
//! place ([`Cmd::Refill`]). Everything that touches relay state goes to
//! the task as a [`Cmd`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use shekyl_levin::{
    GetTxpoolComplement, NewTransactions, ResponseTxpoolComplement, ResponseTxpoolComplementSize,
    StemTransaction, CAP_RESPONSE_TXPOOL_COMPLEMENT,
};
use shekyl_p2p_session::{
    Asked, CloseCause, CloseKind, Complement, DialEnd, Established, RelayOwner, RelayPlace,
    RelayPlaces, Reply, RequestPlace, SessionFacts, Taken,
};
use tokio::sync::{mpsc, watch};

use super::actor::{connection_id, Cmd, RefillKey};
use super::pool::{Admit, Arrival, MakeComplement, PoolDoor, SessionPool};
use crate::graph::{NodeSync, TxBlob};
use crate::stem_watch::TxId;

/// Every established session's pool door, by its socket id's number. The
/// port offers through them; the task offers a refill through them.
pub(super) type Doors = Arc<Mutex<HashMap<u64, Arc<dyn SessionPool>>>>;

/// The batches holding their session's permit while the pool answers. The
/// task gives every permit back when the node falls behind.
pub(super) type Held = Arc<Mutex<Vec<Weak<Mutex<Batch>>>>>;

/// Give back every permit a batch holds: the node fell behind, and the pool
/// answers nothing until it is synchronised again.
pub(super) fn release_held(held: &Held) {
    for batch in lock(held).drain(..) {
        if let Some(batch) = batch.upgrade() {
            drop(lock(&batch).taken.take());
        }
    }
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Decide whether a batch holds its session's permit, and list it if it
/// does. `make` builds the batch from the permit it keeps: the one given
/// while the node is synchronised, none while it is behind.
///
/// **`behind` is read under the list's lock.** The task sweeps the list
/// when the node falls behind ([`release_held`]), after the sync watch has
/// turned. Read outside the lock, a batch could see "synchronised", lose
/// the race to that sweep, and then list itself holding a permit nothing
/// sweeps again: its session would not read the block the node waits for.
/// Under the lock, either the sweep comes after the batch is listed and
/// takes its permit, or it came before and the watch already reads behind.
fn hold_unless_behind<T, P>(
    held: &Mutex<Vec<Weak<Mutex<T>>>>,
    behind: impl FnOnce() -> bool,
    taken: P,
    make: impl FnOnce(Option<P>) -> T,
) -> Arc<Mutex<T>> {
    let mut held = lock(held);
    if behind() {
        // Behind, the permit goes back at once: the block the node waits
        // for may be this session's next frame.
        drop(taken);
        return Arc::new(Mutex::new(make(None)));
    }
    let state = Arc::new(Mutex::new(make(Some(taken))));
    held.retain(|batch| batch.strong_count() > 0);
    held.push(Arc::downgrade(&state));
    state
}

/// One batch with the pool: what its answers have said so far.
pub(super) struct Batch {
    session: Established,
    arrival: Arrival,
    remaining: usize,
    parsed: Vec<TxId>,
    stem: Vec<(TxId, TxBlob)>,
    fluffed: Vec<(TxId, TxBlob)>,
    severs: bool,
    taken: Option<Taken>,
    inbox: mpsc::UnboundedSender<Cmd>,
}

impl Batch {
    /// One answer in. The last one sends the arrival to the task, and
    /// closes the session if a blob was not a transaction.
    fn answered(&mut self, admit: Admit, blob: TxBlob) {
        let id = self.session.id();
        match admit {
            Admit::Admitted(tx) => {
                self.parsed.push(tx);
                match self.arrival {
                    Arrival::Stem => self.stem.push((tx, blob)),
                    Arrival::Fluff | Arrival::Refill => self.fluffed.push((tx, blob)),
                }
            }
            Admit::Held(tx) | Admit::RefusedState(tx) => self.parsed.push(tx),
            Admit::RefusedForm => self.severs = true,
            Admit::Ignored => {
                tracing::debug!(
                    ?id,
                    "a received transaction was past the session's bound; ignored"
                );
            }
            Admit::Dropped => {
                tracing::debug!(
                    ?id,
                    "a received transaction was dropped unjudged: its session closed, or sent a malformed one"
                );
            }
            Admit::Fault => {
                tracing::error!(?id, "the pool could not judge a received transaction");
            }
        }
        self.remaining = self.remaining.saturating_sub(1);
        if self.remaining > 0 {
            return;
        }
        if self.severs {
            tracing::debug!(
                ?id,
                "a received transaction was malformed; closing the session"
            );
            self.session
                .close(CloseCause::new(CloseKind::SessionRefused));
        }
        let taken = self.taken.take();
        if self.parsed.is_empty() {
            drop(taken);
            return;
        }
        let admitted = self.stem.len() + self.fluffed.len();
        tracing::debug!(
            ?id,
            arrival = ?self.arrival,
            admitted,
            known = self.parsed.len() - admitted,
            txs = TxId::measured_list(&self.parsed).as_deref(),
            "transactions received"
        );
        let _gone = self.inbox.send(Cmd::Arrived {
            source: connection_id(id),
            parsed: std::mem::take(&mut self.parsed),
            stem: std::mem::take(&mut self.stem),
            fluff: std::mem::take(&mut self.fluffed),
            taken,
        });
    }
}

/// The relay owner as the session layer holds it (`Owners::relay`).
pub struct Port {
    inbox: mpsc::UnboundedSender<Cmd>,
    pool: Arc<dyn PoolDoor>,
    doors: Doors,
    node_sync: watch::Receiver<NodeSync>,
    held: Held,
    /// Where a pool answer is made into its reply: neither the pool's
    /// thread nor the asking session's task.
    runtime: tokio::runtime::Handle,
}

impl std::fmt::Debug for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Port")
            .field("sessions", &lock(&self.doors).len())
            .finish_non_exhaustive()
    }
}

impl Port {
    pub(super) fn new(
        inbox: mpsc::UnboundedSender<Cmd>,
        pool: Arc<dyn PoolDoor>,
        doors: Doors,
        node_sync: watch::Receiver<NodeSync>,
        held: Held,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            inbox,
            pool,
            doors,
            node_sync,
            held,
            runtime,
        }
    }

    fn post(&self, cmd: Cmd) {
        // The task has ended: the daemon is stopping on that end, and the
        // session layer closes with it.
        let _gone = self.inbox.send(cmd);
    }

    /// Offer what one notice carried to the pool through its session's
    /// door: a fluff notice's batch, or a stem notice's one transaction.
    fn admit(&self, session: &Established, blobs: Vec<Vec<u8>>, arrival: Arrival, taken: Taken) {
        let id = session.id();
        if blobs.is_empty() {
            return;
        }
        let Some(door) = lock(&self.doors).get(&id.get()).cloned() else {
            // Established before any of its frames reach this owner.
            tracing::debug!(?id, "a batch from a session with no pool door");
            return;
        };
        let state = hold_unless_behind(
            &self.held,
            || *self.node_sync.borrow() == NodeSync::Unsynchronised,
            taken,
            |taken| Batch {
                session: session.clone(),
                arrival,
                remaining: blobs.len(),
                parsed: Vec::new(),
                stem: Vec::new(),
                fluffed: Vec::new(),
                severs: false,
                taken,
                inbox: self.inbox.clone(),
            },
        );
        for blob in blobs {
            let relayed: TxBlob = blob.into();
            let lent = Arc::clone(&relayed);
            let state = Arc::clone(&state);
            door.offer(
                &lent,
                arrival,
                Box::new(move |admit| lock(&state).answered(admit, relayed)),
            );
        }
    }
}

/// One answer's worth of `txs`, in order, whose encoded answer is within
/// `cap`, and whether any transaction one answer could carry was left for
/// the next. Filled by the answer's exact encoded size
/// ([`ResponseTxpoolComplementSize`]), so at [`CAP_RESPONSE_TXPOOL_COMPLEMENT`]
/// every transaction of up to `MAX_TX_SIZE` bytes is carried. A blob no
/// answer can carry is left out, and does not count as more: the pool holds
/// none, and the asker would otherwise ask for ever.
fn first_batch(txs: Vec<Vec<u8>>, cap: u64) -> (Vec<Vec<u8>>, bool) {
    let mut batch = Vec::new();
    let mut size = ResponseTxpoolComplementSize::EMPTY;
    let mut more = false;
    for tx in txs {
        if ResponseTxpoolComplementSize::EMPTY
            .with(tx.len())
            .encoded_len()
            > cap
        {
            continue;
        }
        let with = size.with(tx.len());
        if !more && with.encoded_len() <= cap {
            size = with;
            batch.push(tx);
        } else {
            more = true;
        }
    }
    (batch, more)
}

/// Make the pool's answer to a 2010 into its one 2018, and send it as the
/// reply `asked` owes. `taken` is held until the reply is queued.
fn answer_complement(session: &Established, made: MakeComplement, asked: Asked, taken: Taken) {
    let (txs, more) = first_batch(made(), CAP_RESPONSE_TXPOOL_COMPLEMENT);
    // One request, one answer: the asker asks again, naming what it now
    // holds, for the next batch.
    let reply = Reply::TxpoolComplement(ResponseTxpoolComplement { txs, more });
    // The reply has its place from the request's delivery, so it is not
    // refused for room. One the session does refuse (it is over its cap, or
    // the session closed) leaves the session closed. One that does not
    // encode closes it here: the asker's request can no longer be answered.
    match reply.encode() {
        Ok(encoded) => {
            if let Err(refused) = asked.reply(&encoded) {
                tracing::debug!(id = ?session.id(), %refused, "the pool complement was not sent");
            }
        }
        Err(err) => {
            tracing::error!(id = ?session.id(), %err, "the pool complement did not encode; closing the session");
            session.close(CloseCause::new(CloseKind::LocalClose));
        }
    }
    // Held until the answer is queued.
    drop(taken);
}

impl RelayOwner for Port {
    type Ask = RefillKey;

    fn new_transactions(&self, session: &Established, batch: NewTransactions, taken: Taken) {
        let id = session.id();
        // A blob repeated in one batch is the peer's fault, and offering it
        // twice would cost the pool twice.
        let mut seen = HashSet::with_capacity(batch.txs.len());
        if !batch.txs.iter().all(|blob| seen.insert(blob.as_slice())) {
            tracing::debug!(
                ?id,
                "a transaction batch repeated a blob; closing the session"
            );
            session.close(CloseCause::new(CloseKind::SessionRefused));
            return;
        }
        drop(seen);
        self.admit(session, batch.txs, Arrival::Fluff, taken);
    }

    fn stem_transaction(&self, session: &Established, stem: StemTransaction, taken: Taken) {
        self.admit(session, vec![stem.tx], Arrival::Stem, taken);
    }

    fn txpool_complement(
        &self,
        session: &Established,
        request: GetTxpoolComplement,
        asked: Asked,
        taken: Taken,
    ) {
        let known: Vec<TxId> = request.hashes.into_iter().map(TxId::from_bytes).collect();
        let session = session.clone();
        let runtime = self.runtime.clone();
        // The pool answers on its own thread, which only hands the read on:
        // the reply is made on the runtime, as the session's own work once
        // was, and nothing waits for it meanwhile.
        self.pool.complement(
            known,
            Box::new(move |made| {
                drop(runtime.spawn(async move {
                    answer_complement(&session, made, asked, taken);
                }));
            }),
        );
    }

    fn txpool_refill(
        &self,
        session: &Established,
        key: RefillKey,
        place: RequestPlace<Complement, RefillKey>,
        reply: ResponseTxpoolComplement,
        taken: Taken,
    ) {
        self.post(Cmd::Refill {
            session: session.clone(),
            key,
            place,
            reply,
            taken,
        });
    }

    fn on_established(&self, session: &Established, places: RelayPlaces<RefillKey>) {
        let door = self.pool.session(session.id());
        lock(&self.doors).insert(session.id().get(), door);
        self.post(Cmd::Established(session.clone(), places));
    }

    fn returned(&self, session: &Established, place: RelayPlace) {
        self.post(Cmd::Returned(session.id(), place));
    }

    fn on_closed(&self, facts: &SessionFacts, _end: DialEnd) {
        // The door's drop takes the session's waiting offers with it.
        lock(&self.doors).remove(&facts.id.get());
        self.post(Cmd::Closed(facts.id));
    }
}

#[cfg(test)]
mod tests {
    use shekyl_levin::{
        PortableMap, ResponseTxpoolComplement, ResponseTxpoolComplementSize,
        CAP_RESPONSE_TXPOOL_COMPLEMENT,
    };
    use shekyl_wire::transaction::MAX_TX_SIZE;

    use std::sync::{Mutex, Weak};

    use super::{first_batch, hold_unless_behind, lock};

    /// The hold race. Whether the node is behind is read while the hold
    /// list is locked, so the task's sweep of that list cannot fall
    /// between the read and the batch listing itself. A batch that reads
    /// "synchronised" keeps its permit and is listed; one that reads
    /// "behind" gives the permit back and is not.
    ///
    /// Red edit: call `behind()` before `lock(held)` in
    /// `hold_unless_behind`. The list is then free when the flag is read.
    #[test]
    fn whether_the_node_is_behind_is_read_under_the_hold_lists_lock() {
        let held: Mutex<Vec<Weak<Mutex<Option<u8>>>>> = Mutex::new(Vec::new());
        let synchronised = || {
            assert!(
                held.try_lock().is_err(),
                "the flag is read with the hold list locked"
            );
            false
        };
        let kept = hold_unless_behind(&held, synchronised, 7u8, |permit| permit);
        assert_eq!(*lock(&kept), Some(7), "synchronised: the permit is kept");
        assert_eq!(lock(&held).len(), 1, "and the batch is listed");

        let given_back = hold_unless_behind(&held, || true, 8u8, |permit| permit);
        assert_eq!(*lock(&given_back), None, "behind: the permit goes back");
        assert_eq!(lock(&held).len(), 1, "and the batch is not listed");
    }

    fn stored_len(txs: &[Vec<u8>], more: bool) -> u64 {
        let answer = ResponseTxpoolComplement {
            txs: txs.to_vec(),
            more,
        };
        u64::try_from(answer.store().expect("stores").len()).expect("fits")
    }

    #[test]
    fn an_empty_complement_is_one_empty_answer_with_nothing_more() {
        assert_eq!(first_batch(Vec::new(), 1024), (Vec::new(), false));
    }

    /// The bug this replaces: the batch was filled against the cap less a
    /// guessed 1,024-byte envelope, so a legal transaction within 1,024
    /// bytes of `MAX_TX_SIZE` was left out of every refill, silently. Now a
    /// transaction of exactly `MAX_TX_SIZE` is carried, and the answer the
    /// encoder writes for it is exactly the cap.
    ///
    /// Red edit: take any envelope allowance off the cap in `first_batch`.
    #[test]
    fn a_largest_transaction_is_carried_in_an_answer_of_exactly_the_cap() {
        let largest = vec![0xA5; MAX_TX_SIZE];
        let (batch, more) = first_batch(vec![largest.clone()], CAP_RESPONSE_TXPOOL_COMPLEMENT);
        assert_eq!(batch, vec![largest]);
        assert!(!more);
        assert_eq!(stored_len(&batch, more), CAP_RESPONSE_TXPOOL_COMPLEMENT);
        assert_eq!(stored_len(&batch, true), CAP_RESPONSE_TXPOOL_COMPLEMENT);
    }

    /// One answer's worth, in order, no answer over the cap, and `more`
    /// exactly when a transaction one answer could carry was left. The
    /// answer the encoder writes is within the cap.
    /// Red edit: say `more` only when the next transaction does not fit, so
    /// a smaller one after it is sent out of order.
    #[test]
    fn a_complement_over_the_cap_answers_its_first_batch_and_says_more() {
        let txs: Vec<Vec<u8>> = (0..10u8).map(|n| vec![n; 100]).collect();
        let budget = ResponseTxpoolComplementSize::EMPTY
            .with(100)
            .with(100)
            .with(100)
            .encoded_len();
        let (batch, more) = first_batch(txs.clone(), budget);
        assert_eq!(
            stored_len(&batch, more),
            budget,
            "the counter is the encoder"
        );
        assert_eq!(batch, txs[..3].to_vec());
        assert!(more);
        let (rest, more) = first_batch(txs[3..].to_vec(), budget);
        assert_eq!(rest, txs[3..6].to_vec());
        assert!(more);
        let (last, more) = first_batch(txs[9..].to_vec(), budget);
        assert_eq!(last, txs[9..].to_vec());
        assert!(!more);
    }

    /// A blob no answer can carry is left out and is not `more`: the asker
    /// would otherwise ask for ever.
    /// Red edit: count the uncarriable blob as more.
    #[test]
    fn a_blob_no_answer_can_carry_is_left_out_and_is_not_more() {
        let txs = vec![vec![1u8; 10], vec![2u8; 5000], vec![3u8; 10]];
        let cap = ResponseTxpoolComplementSize::EMPTY.with(1000).encoded_len();
        assert_eq!(
            first_batch(txs, cap),
            (vec![vec![1u8; 10], vec![3u8; 10]], false)
        );
    }
}
