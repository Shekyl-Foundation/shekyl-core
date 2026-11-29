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
//! leave with it. A 2002 batch is offered blob by blob; the pool answers
//! each later, on its own thread, and the batch's arrival goes to the task
//! once every answer is in. While the node is synchronised the session's
//! `Taken` is held until then: one batch per session with the pool, the
//! backpressure the brief names (§2 rule 6). A blob that is not a
//! transaction closes the session.
//!
//! **The pool, not the relay, holds what arrives while the node is behind**:
//! its relayed lane waits while the node is not synchronised, each session
//! within its own bound, and judges once the node is synchronised again.
//! **The permit is not kept while the node is behind**: the block the node
//! is waiting for may be the next frame on this very session, and a session
//! that could not read it would never let the node catch up. A batch that
//! arrives while the node is behind gives its permit back at once, and the
//! task gives back every held permit when the node falls behind ([`Held`]).
//!
//! A 2010 is answered here with one 2018: the transactions the pool shows
//! that the asker lacks, as many as one answer carries, and whether more
//! remain. A 2018 goes to the task, which decides whether this node asked
//! this session for it ([`Cmd::Refill`]). Everything that touches relay
//! state goes to the task as a [`Cmd`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use shekyl_levin::{
    GetTxpoolComplement, NewTransactions, ResponseTxpoolComplement, CAP_RESPONSE_TXPOOL_COMPLEMENT,
};
use shekyl_p2p_session::{
    CloseCause, CloseKind, DialEnd, Established, Message, RelayOwner, SessionFacts, Taken,
};
use tokio::sync::{mpsc, watch};

use super::actor::{connection_id, Cmd};
use super::pool::{Admit, Arrival, PoolDoor, SessionPool};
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

/// One 2002 batch with the pool: what its answers have said so far.
pub(super) struct Batch {
    session: Established,
    fluff: bool,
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
                if self.fluff {
                    self.fluffed.push((tx, blob));
                } else {
                    self.stem.push((tx, blob));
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
            fluff = self.fluff,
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
    ) -> Self {
        Self {
            inbox,
            pool,
            doors,
            node_sync,
            held,
        }
    }

    fn post(&self, cmd: Cmd) {
        // The task has ended: the daemon is stopping on that end, and the
        // session layer closes with it.
        let _gone = self.inbox.send(cmd);
    }
}

/// The payload bytes one 2018 may hold: its cap less room for the envelope
/// (the `more` member, the array's own header) and a length prefix per
/// entry, which [`first_batch`] charges separately.
fn complement_budget() -> usize {
    usize::try_from(CAP_RESPONSE_TXPOOL_COMPLEMENT)
        .unwrap_or(usize::MAX)
        .saturating_sub(COMPLEMENT_ENVELOPE)
}

/// Headroom for a 2018's envelope, well above what portable storage writes
/// around the array.
const COMPLEMENT_ENVELOPE: usize = 1024;

/// What one entry costs beyond its bytes: a portable-storage length prefix
/// is at most 9 bytes.
const COMPLEMENT_ENTRY: usize = 9;

/// One answer's worth of `txs`, in order, within `budget`, and whether any
/// transaction one answer could carry was left for the next. A blob no
/// answer can carry is left out, and does not count as more.
fn first_batch(txs: Vec<Vec<u8>>, budget: usize) -> (Vec<Vec<u8>>, bool) {
    let mut batch = Vec::new();
    let mut used = 0usize;
    let mut more = false;
    for tx in txs {
        let cost = tx.len().saturating_add(COMPLEMENT_ENTRY);
        if cost > budget {
            continue;
        }
        if used.saturating_add(cost) <= budget && !more {
            used += cost;
            batch.push(tx);
        } else {
            more = true;
        }
    }
    (batch, more)
}

impl RelayOwner for Port {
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
        if batch.txs.is_empty() {
            return;
        }
        let Some(door) = lock(&self.doors).get(&id.get()).cloned() else {
            // Established before any of its frames reach this owner.
            tracing::debug!(?id, "a batch from a session with no pool door");
            return;
        };
        let arrival = if batch.dandelionpp_fluff {
            Arrival::Fluff
        } else {
            Arrival::Stem
        };
        // Behind, the permit goes back at once: the block the node waits
        // for may be this session's next frame.
        let behind = *self.node_sync.borrow() == NodeSync::Unsynchronised;
        let state = Arc::new(Mutex::new(Batch {
            session: session.clone(),
            fluff: batch.dandelionpp_fluff,
            remaining: batch.txs.len(),
            parsed: Vec::new(),
            stem: Vec::new(),
            fluffed: Vec::new(),
            severs: false,
            taken: (!behind).then_some(taken),
            inbox: self.inbox.clone(),
        }));
        if !behind {
            let mut held = lock(&self.held);
            held.retain(|batch| batch.strong_count() > 0);
            held.push(Arc::downgrade(&state));
        }
        for blob in batch.txs {
            let relayed: TxBlob = blob.clone().into();
            let state = Arc::clone(&state);
            door.offer(
                blob,
                arrival,
                Box::new(move |admit| lock(&state).answered(admit, relayed)),
            );
        }
    }

    fn txpool_complement(
        &self,
        session: &Established,
        request: GetTxpoolComplement,
        _taken: Taken,
    ) {
        let known: Vec<TxId> = request.hashes.into_iter().map(TxId::from_bytes).collect();
        let (txs, more) = first_batch(self.pool.complement(&known), complement_budget());
        // One request, one answer: the asker asks again, naming what it now
        // holds, for the next batch.
        let reply = Message::ResponseTxpoolComplement(ResponseTxpoolComplement { txs, more });
        if let Err(refused) = session.send(&reply) {
            tracing::debug!(id = ?session.id(), %refused, "the pool complement was not sent");
        }
    }

    fn txpool_refill(&self, session: &Established, reply: ResponseTxpoolComplement, taken: Taken) {
        self.post(Cmd::Refill {
            session: session.clone(),
            reply,
            taken,
        });
    }

    fn on_established(&self, session: &Established) {
        let door = self.pool.session(session.id());
        lock(&self.doors).insert(session.id().get(), door);
        self.post(Cmd::Established(session.clone()));
    }

    fn on_closed(&self, facts: &SessionFacts, _end: DialEnd) {
        // The door's drop takes the session's waiting offers with it.
        lock(&self.doors).remove(&facts.id.get());
        self.post(Cmd::Closed(facts.id));
    }
}

#[cfg(test)]
mod tests {
    use super::{first_batch, COMPLEMENT_ENTRY};

    #[test]
    fn an_empty_complement_is_one_empty_answer_with_nothing_more() {
        assert_eq!(first_batch(Vec::new(), 1024), (Vec::new(), false));
    }

    /// One answer's worth, in order, no answer over the budget, and `more`
    /// exactly when a transaction one answer could carry was left.
    /// Red edit: say `more` only when the next transaction does not fit, so
    /// a smaller one after it is sent out of order.
    #[test]
    fn a_complement_over_the_budget_answers_its_first_batch_and_says_more() {
        let txs: Vec<Vec<u8>> = (0..10u8).map(|n| vec![n; 100]).collect();
        let budget = 3 * (100 + COMPLEMENT_ENTRY);
        let (batch, more) = first_batch(txs.clone(), budget);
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
        assert_eq!(
            first_batch(txs, 1000),
            (vec![vec![1u8; 10], vec![3u8; 10]], false)
        );
    }
}
