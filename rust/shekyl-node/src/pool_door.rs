// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node's pool as the relay owner reaches it
//! (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §2.1, "2002", "2010" and "2018").
//!
//! **Each session has its own door at the pool's owner**: what it sends is
//! charged to that session alone, and the door's drop at its close takes
//! the session's waiting offers with it. A received blob is charged to the
//! session's bound by its length first, and one past the bound is ignored
//! unparsed (F-A, `POOL_OWNER_ROUND.md` §5h): the parse runs on the transport
//! threads that also answer handshakes, and while the node is behind the
//! relay hands the read permit straight back, so only the bound limits it.
//! A charged blob is parsed here and offered through the session's door,
//! stemmed, broadcast or as a refill, as the relay received it; the owner
//! answers later, on its own thread, and the answer goes back to the relay
//! as its verdict.
//!
//! A transaction the relay has shown moves to shown at the owner, which
//! tells the tip follower (`DRS_X_STORE_FLIP.md` Q9) through its own event.
//! The 2010 answer and this node's own 2010 read what the pool shows.
//!
//! Departures (an eviction, a reconcile, a flush) reach the relay owner
//! through [`Departures`], told by the owner's events. The count the
//! operator sees is made here: one `info` line per batch, and no line at
//! any level names a transaction (`RPC_CHANNEL.md` §6.4, RT-O27). The relay
//! owner starts after the pool's owner, so the hook is a slot the node
//! fills once the network is up. A departure before that is still counted
//! and has nothing to forget.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use shekyl_mempool::owner::{
    Answer, Carriage, DoorMaker, Facts, NodeDoor, OfferReply, Outside, OutsideDoor, PoolRead,
};
use shekyl_mempool::{Admission, Departure, Judged};
use shekyl_relay::owner::{
    Admit, Answered, Arrival, ComplementAnswer, PoolDoor, RelayHandle, SessionPool,
};
use shekyl_relay::TxId;
use shekyl_transport_layer::SocketId;
use shekyl_types::TxHash;
use shekyl_wire::Transaction;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where departures go: the relay owner's handle, once the network starts.
#[derive(Default)]
pub(crate) struct Departures {
    relay: Mutex<Option<RelayHandle>>,
}

impl Departures {
    /// The network is up: departures reach its relay owner from here on.
    pub(crate) fn attach(&self, relay: RelayHandle) {
        *lock(&self.relay) = Some(relay);
    }

    /// Count the drops for the operator, then tell the relay owner each id
    /// left, mined ones included.
    ///
    /// The count is one `info` line. No line at any level names a hash
    /// (`RPC_CHANNEL.md` §6.4, RT-O27): that line would be a record of which
    /// transactions this node held, those in their stem phase included, and
    /// when each left. A departure before the relay is up is still counted.
    pub(crate) fn departed(&self, left: &[(TxHash, Departure)]) {
        if left.is_empty() {
            return;
        }
        // The pool tests in this binary also reach the line below, and
        // tracing keeps the first answer it got for a callsite. The capture
        // subscriber is in place before the line, so a test that opened a
        // buffer sees the count whichever test logs first.
        #[cfg(test)]
        log_tests::install();
        if let Some(counts) = shekyl_mempool::departure::tally(left.iter().map(|(_, why)| *why)) {
            tracing::info!(target: "txpool", "the pool dropped transactions: {counts}");
        }
        let relay = lock(&self.relay).clone();
        if let Some(relay) = relay {
            relay.departed(
                left.iter()
                    .map(|(id, _)| TxId::from_bytes(id.to_bytes()))
                    .collect(),
            );
        }
    }
}

/// The node's pool behind the relay owner's door.
pub(crate) struct NodePoolDoor {
    doors: DoorMaker,
    node: NodeDoor,
}

impl NodePoolDoor {
    pub(crate) fn new(doors: DoorMaker) -> Self {
        Self {
            node: doors.node(),
            doors,
        }
    }

    /// What the pool shows now. Empty once the owner has stopped.
    fn shown_rows(&self) -> Option<PoolRead> {
        self.node.read_shown()?.recv().ok()
    }
}

impl PoolDoor for NodePoolDoor {
    fn session(&self, id: SocketId) -> Arc<dyn SessionPool> {
        Arc::new(NodeSession {
            door: self.doors.outside(Outside::Peer(id.get())),
        })
    }

    fn shown(&self, tx: &TxId) {
        self.node.shown(TxHash::from_bytes(*tx.as_bytes()));
    }

    fn complement(&self, known: Vec<TxId>, answer: ComplementAnswer) {
        // The pool hands its read over on its own thread and returns; the
        // filtering and the serializing are the answer's, where the relay
        // makes it (`LO-4`).
        self.node.read_shown_then(Box::new(move |rows: PoolRead| {
            answer(Box::new(move || {
                // The request names up to `MAX_POOL_TXS` ids and the pool
                // shows as many, so each row is a lookup, never a scan of
                // the request.
                let known: HashSet<&[u8; 32]> = known.iter().map(TxId::as_bytes).collect();
                rows.iter()
                    .filter(|row| !known.contains(&row.id.to_bytes()))
                    .map(|row| row.tx.serialize())
                    .collect()
            }));
        }));
    }

    fn shown_ids(&self) -> Vec<TxId> {
        self.shown_rows()
            .map(|rows| {
                rows.iter()
                    .map(|row| TxId::from_bytes(row.id.to_bytes()))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// One session's door.
struct NodeSession {
    door: OutsideDoor,
}

impl SessionPool for NodeSession {
    fn offer(&self, blob: &[u8], arrival: Arrival, answered: Answered) {
        let Some(reserved) = self.door.reserve(blob.len()) else {
            answered(Admit::Ignored);
            return;
        };
        let Some(tx) = parse(blob) else {
            drop(reserved);
            answered(Admit::RefusedForm);
            return;
        };
        let id = TxId::from_bytes(tx.hash().to_bytes());
        let carriage = match arrival {
            Arrival::Stem => Carriage::Stem,
            Arrival::Fluff => Carriage::Broadcast,
            Arrival::Refill => Carriage::Refill,
        };
        reserved.offer(tx, carriage, Box::new(RelayReply { id, answered }));
    }
}

/// The owner's answer, as the relay's verdict.
struct RelayReply {
    id: TxId,
    answered: Answered,
}

impl OfferReply for RelayReply {
    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let admit = match answer {
            Answer::Settled(Admission::Admitted { .. }) => Admit::Admitted(self.id),
            // A transaction the pool holds, unshown or not: the relay
            // treats both alike, so a peer learns nothing from which.
            Answer::Settled(Admission::Duplicate(_) | Admission::Concealed(_)) => {
                Admit::Held(self.id)
            }
            // A rule no state could change: the peer's fault.
            Answer::Settled(Admission::Refused(Judged::Stateless(_))) => Admit::RefusedForm,
            Answer::Settled(Admission::Refused(_) | Admission::PoolFull) => {
                Admit::RefusedState(self.id)
            }
            Answer::Ignored => Admit::Ignored,
            Answer::Dropped => Admit::Dropped,
            // Only a caller's offer ages out; a peer's waits as it always
            // has, so an aged-out one here is the pool's fault.
            Answer::AgedOut | Answer::Fault => Admit::Fault,
        };
        (self.answered)(admit);
    }
}

/// The blob as a transaction this chain can admit: canonical bytes, valid
/// form, not a coinbase, no unlock time.
fn parse(blob: &[u8]) -> Option<Transaction> {
    let tx = Transaction::from_bytes(blob).ok()?;
    if tx.serialize() != blob || tx.validate().is_err() || tx.is_coinbase() {
        return None;
    }
    if tx.prefix.unlock_time != 0 {
        return None;
    }
    Some(tx)
}

#[cfg(test)]
#[path = "pool_door_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "pool_door_log_tests.rs"]
mod log_tests;
