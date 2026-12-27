// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's seat: the session layer's `RelayOwner`, called from each
//! session's own task.
//!
//! **The port holds no relay state** (`OWNERSHIP_ROUND.md` package 8).
//! What it is told goes to the relay task as a [`Cmd`], and the task alone
//! holds each session's pool door, each batch with the pool, and the
//! permits those batches hold. The port judges only what the frame itself
//! says: a fluff notice (2002) that repeats a blob closes its session.
//!
//! **Each session has a pool door of its own, made on its task when it is
//! established.** The door goes to the relay task, which drops it when the
//! session closes, so its waiting offers leave with it. The intake stays
//! with the session's task ([`RelayOwner::Intake`]), and **the per-session
//! byte charge is taken there**: each blob of a 2002, a 2019 or a 2018 is
//! charged to the session's own bound by its length, then parsed and
//! hashed, on the session's own task, before the relay task sees it. A blob
//! past the bound is not parsed (F-A). The relay task never parses a
//! peer's bytes. A fluff notice is taken blob by blob and a stem notice is
//! its one transaction; which it was comes from the command, and neither
//! carries a flag. The session's `Taken` goes to the task with the batch,
//! and while the node is synchronised it is held until the pool has
//! answered: one batch per session, the backpressure the brief names (§2
//! rule 6).
//!
//! A 2010 is answered with one 2018, as the reply to that request: the
//! transactions the pool shows that the asker lacks, as many as one answer
//! carries, and whether more remain. **The session does not wait on the
//! pool** (`LO-4`): the question goes to the pool, its answer is made into
//! the reply on the runtime, and the reply goes back through the request's
//! `Asked`. Its `Taken` is held until the answer is queued. A 2018 goes to
//! the task, charged and parsed, with the key of the request it answers and
//! that request's place ([`Cmd::Refill`]).

use std::collections::HashSet;
use std::sync::Arc;

use shekyl_levin::{
    GetTxpoolComplement, NewTransactions, ResponseTxpoolComplement, ResponseTxpoolComplementSize,
    StemTransaction, CAP_RESPONSE_TXPOOL_COMPLEMENT,
};
use shekyl_p2p_session::{
    Asked, CloseCause, CloseKind, Complement, DialEnd, Established, RelayOwner, RelayPlace,
    RelayPlaces, Reply, RequestPlace, SessionFacts, Taken,
};
use tokio::sync::mpsc;

use super::actor::{Cmd, Received, RefillKey};
use super::pool::{Arrival, Intake, MakeComplement, PoolDoor, Unsent};
use crate::stem_watch::TxId;

/// The relay owner as the session layer holds it (`Owners::relay`).
pub struct Port {
    inbox: mpsc::UnboundedSender<Cmd>,
    pool: Arc<dyn PoolDoor>,
    /// Where a pool answer is made into its reply: neither the pool's
    /// thread nor the asking session's task.
    runtime: tokio::runtime::Handle,
}

impl std::fmt::Debug for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Port").finish_non_exhaustive()
    }
}

impl Port {
    pub(super) fn new(
        inbox: mpsc::UnboundedSender<Cmd>,
        pool: Arc<dyn PoolDoor>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            inbox,
            pool,
            runtime,
        }
    }

    fn post(&self, cmd: Cmd) {
        // The task has ended: the daemon is stopping on that end, and the
        // session layer closes with it. The command drops, and a permit it
        // carries with it.
        let _gone = self.inbox.send(cmd);
    }

    /// Charge and parse what one notice carried, on the session's task,
    /// and hand it to the relay task with the permit its delivery took:
    /// the task offers it through the session's door.
    fn offer(
        &self,
        session: &Established,
        intake: &Intake,
        blobs: Vec<Vec<u8>>,
        arrival: Arrival,
        taken: Taken,
    ) {
        if blobs.is_empty() {
            return;
        }
        let received: Vec<Received> = blobs
            .into_iter()
            .map(|blob| {
                let charged = intake.take(&blob)?;
                Ok((charged, blob.into()))
            })
            .collect();
        self.post(Cmd::Offer {
            session: session.clone(),
            received,
            arrival,
            taken,
        });
    }
}

/// One answer's worth of what the asker lacks, in order, whose encoded
/// answer is within `cap`, and whether any transaction one answer could
/// carry was left for the next. Filled by the answer's exact encoded size
/// ([`ResponseTxpoolComplementSize`]), so at [`CAP_RESPONSE_TXPOOL_COMPLEMENT`]
/// every transaction of up to `MAX_TX_SIZE` bytes is carried. A transaction
/// no answer can carry is left out, and does not count as more: the pool
/// holds none, and the asker would otherwise ask for ever.
///
/// The batch is chosen by length, and only what it carries is serialized
/// ([`Unsent`]): each transaction is measured as the walk reaches it, and
/// the walk ends at the first one that another answer could carry, which
/// is `more`. A pool many answers deep costs one answer's serializing.
fn first_batch(
    lacking: impl IntoIterator<Item = Box<dyn Unsent>>,
    cap: u64,
) -> (Vec<Vec<u8>>, bool) {
    let mut batch = Vec::new();
    let mut size = ResponseTxpoolComplementSize::EMPTY;
    for tx in lacking {
        let len = tx.serialized_len();
        if ResponseTxpoolComplementSize::EMPTY.with(len).encoded_len() > cap {
            continue;
        }
        let with = size.with(len);
        if with.encoded_len() > cap {
            return (batch, true);
        }
        size = with;
        batch.push(tx.serialize());
    }
    (batch, false)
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
    type Intake = Intake;

    fn new_transactions(
        &self,
        session: &Established,
        intake: &Intake,
        batch: NewTransactions,
        taken: Taken,
    ) {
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
        self.offer(session, intake, batch.txs, Arrival::Fluff, taken);
    }

    fn stem_transaction(
        &self,
        session: &Established,
        intake: &Intake,
        stem: StemTransaction,
        taken: Taken,
    ) {
        self.offer(session, intake, vec![stem.tx], Arrival::Stem, taken);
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
        intake: &Intake,
        key: RefillKey,
        place: RequestPlace<Complement, RefillKey>,
        reply: ResponseTxpoolComplement,
        taken: Taken,
    ) {
        let received = reply.txs.iter().map(|blob| intake.take(blob)).collect();
        self.post(Cmd::Refill {
            session: session.clone(),
            key,
            place,
            received,
            more: reply.more,
            taken,
        });
    }

    fn on_established(&self, session: &Established, places: RelayPlaces<RefillKey>) -> Intake {
        let (door, intake) = self.pool.session(session.id());
        self.post(Cmd::Established(session.clone(), places, door));
        intake
    }

    fn returned(&self, session: &Established, place: RelayPlace) {
        self.post(Cmd::Returned(session.id(), place));
    }

    fn on_closed(&self, facts: &SessionFacts, _end: DialEnd) {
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

    use super::{first_batch, Unsent};

    /// A transaction already in bytes, as these tests hand them over.
    struct Blob(Vec<u8>);

    impl Unsent for Blob {
        fn serialized_len(&self) -> usize {
            self.0.len()
        }

        fn serialize(self: Box<Self>) -> Vec<u8> {
            self.0
        }
    }

    fn unsent(txs: Vec<Vec<u8>>) -> Vec<Box<dyn Unsent>> {
        txs.into_iter()
            .map(|tx| Box::new(Blob(tx)) as Box<dyn Unsent>)
            .collect()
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
        assert_eq!(first_batch(unsent(Vec::new()), 1024), (Vec::new(), false));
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
        let (batch, more) = first_batch(
            unsent(vec![largest.clone()]),
            CAP_RESPONSE_TXPOOL_COMPLEMENT,
        );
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
        let (batch, more) = first_batch(unsent(txs.clone()), budget);
        assert_eq!(
            stored_len(&batch, more),
            budget,
            "the counter is the encoder"
        );
        assert_eq!(batch, txs[..3].to_vec());
        assert!(more);
        let (rest, more) = first_batch(unsent(txs[3..].to_vec()), budget);
        assert_eq!(rest, txs[3..6].to_vec());
        assert!(more);
        let (last, more) = first_batch(unsent(txs[9..].to_vec()), budget);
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
            first_batch(unsent(txs), cap),
            (vec![vec![1u8; 10], vec![3u8; 10]], false)
        );
    }
}
