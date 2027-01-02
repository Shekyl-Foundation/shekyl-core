// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node's pool as the relay owner reaches it
//! (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §2.1, "2002", "2010" and "2018").
//!
//! **Each session has its own door at the pool's owner**: what it sends is
//! charged to that session alone, and the door's drop at its close takes
//! the session's waiting offers with it. The relay task holds the door;
//! the session's own task holds its intake ([`NodeIntake`]). A received
//! blob is charged to the session's bound by its length first, on the
//! session's task, and one past the bound is ignored unparsed (F-A,
//! `POOL_OWNER_ROUND.md` §5h): the parse runs on the transport threads that
//! also answer handshakes, and while the node is behind the relay hands the
//! read permit straight back, so only the bound limits it. A charged blob
//! is parsed and hashed there too, and the relay task hands the parsed
//! transaction on through the session's door, stemmed, broadcast or as a
//! refill, as the relay received it; the owner answers later, on its own
//! thread, and the answer goes back to the relay as its verdict.
//!
//! A transaction the relay has shown moves to shown at the owner, which
//! tells the tip follower (`DRS_X_STORE_FLIP.md` Q9) through its own event.
//! The 2010 answer and this node's own 2010 read what the pool shows, and
//! neither waits for the read (`LO-4`, `OW-R4`).
//!
//! Departures (an eviction, a reconcile, a flush) reach the relay owner
//! through [`Departures`], told by the owner's events. The count the
//! operator sees is made here: one `info` line per batch, and no line at
//! any level names a transaction (`RPC_CHANNEL.md` §6.4, RT-O27). The relay
//! owner starts after the pool's owner, so the hook is a slot the node
//! fills once the network is up. A departure before that is still counted
//! and has nothing to forget.

use std::collections::HashSet;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use shekyl_mempool::owner::{
    Answer, Carriage, Charged as PoolCharged, DoorMaker, Facts, Intake as PoolIntake, NodeDoor,
    OfferReply, Outside, OutsideDoor, PoolRead,
};
use shekyl_mempool::{Admission, Departure, Judged};
use shekyl_relay::owner::{
    Admit, Answered, Arrival, Charged, ComplementAnswer, Intake, PoolDoor, RelayHandle,
    SessionDoor, SessionIntake, ShownAnswer,
};
use shekyl_relay::{EmbargoShape, TxId};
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
}

impl PoolDoor for NodePoolDoor {
    fn session(&self, id: SocketId) -> (SessionDoor, Intake) {
        session_of(self.doors.outside(Outside::Peer(id.get())))
    }

    fn shown(&self, tx: &TxId) {
        self.node.shown(TxHash::from_bytes(*tx.as_bytes()));
    }

    fn complement(&self, known: Vec<TxId>, answer: ComplementAnswer) {
        // The pool hands its read over on its own thread and returns. The
        // filtering and the serializing run where the relay makes the
        // answer (`LO-4`), one transaction at a time, and stop when the
        // answer is full.
        self.node.read_shown_then(Box::new(move |rows: PoolRead| {
            answer(Box::new(move || Box::new(lacking(rows, known))));
        }));
    }

    fn shown_then(&self, answer: ShownAnswer) {
        // The pool hands its read over on its own thread and returns; the
        // ids are read out where the relay makes its request (`LO-4`).
        self.node.read_shown_then(Box::new(move |rows: PoolRead| {
            answer(Box::new(move || {
                rows.iter()
                    .map(|row| TxId::from_bytes(row.id.to_bytes()))
                    .collect()
            }));
        }));
    }
}

/// The rows of `rows` whose ids are not in `known`, in the pool's order.
///
/// The request names up to `MAX_POOL_TXS` ids and the pool shows as many,
/// so each row is a lookup, never a scan of the request.
fn lacking(rows: PoolRead, known: Vec<TxId>) -> Lacking {
    Lacking {
        rows,
        known: known.into_iter().collect(),
        next: 0,
        #[cfg(test)]
        serialized: Arc::new(AtomicUsize::new(0)),
    }
}

/// The rows of a pool read a 2010's asker lacks, in the pool's order.
/// A row is serialized when the answer reaches it. A row the answer does
/// not reach is not serialized.
struct Lacking {
    rows: PoolRead,
    known: HashSet<TxId>,
    next: usize,
    /// How many rows this walk has serialized. The production answer does
    /// not read it; the tests do, so a walk that serializes the pool before
    /// it chooses is visible.
    #[cfg(test)]
    serialized: Arc<AtomicUsize>,
}

impl Iterator for Lacking {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(row) = self.rows.get(self.next) {
            self.next += 1;
            if !self.known.contains(&TxId::from_bytes(row.id.to_bytes())) {
                #[cfg(test)]
                self.serialized.fetch_add(1, Ordering::SeqCst);
                return Some(row.tx.serialize());
            }
        }
        None
    }
}

/// A session's two parts over its `door`: the door, for the relay task, and
/// the intake, for the session's own task, which reaches the door only
/// while the relay task holds it.
fn session_of(door: OutsideDoor) -> (SessionDoor, Intake) {
    let door = Arc::new(door);
    let intake = Arc::new(NodeIntake {
        bound: door.intake(),
        door: Arc::downgrade(&door),
    });
    (SessionDoor::new(door), intake)
}

/// One session's intake, on the session's own task: its bound at the pool,
/// and its door, which the relay task holds.
pub(crate) struct NodeIntake {
    bound: PoolIntake,
    door: Weak<OutsideDoor>,
}

impl SessionIntake for NodeIntake {
    fn take(&self, blob: &[u8]) -> Result<Box<dyn Charged>, Admit> {
        let reserved = self.bound.reserve(blob.len()).ok_or(Admit::Ignored)?;
        // Refused, the reservation drops here and gives its bytes back.
        let tx = parse(blob).ok_or(Admit::RefusedForm)?;
        let id = TxId::from_bytes(tx.hash().to_bytes());
        Ok(Box::new(NodeCharged {
            id,
            charged: reserved.parsed(tx),
            door: Weak::clone(&self.door),
        }))
    }
}

/// The shape the relay prices a transaction's embargo by: its verification
/// cost at every hop. A spend whose every input is a key input, proven by an
/// FCMP++ proof under solo hybrid authorization, is priced from its input
/// count, proof layers and output count; anything else is a shape the
/// verification table did not measure, and the relay prices it at its
/// costliest cell. The proof's depth counts layers above the leaves; the
/// table counts the leaf layer too, so the depth is read through
/// [`TreeDepth::fcmp_layers`](shekyl_chain_store::codec::TreeDepth::fcmp_layers).
pub(crate) fn embargo_shape(tx: &Transaction) -> EmbargoShape {
    use shekyl_wire::transaction::{Ct, Input};
    let Ct::Fcmp {
        pqc_auths,
        prunable: Some(proof),
        ..
    } = &tx.ct
    else {
        return EmbargoShape::Persona;
    };
    if !tx
        .prefix
        .inputs
        .iter()
        .all(|input| matches!(input, Input::ToKey { .. }))
    {
        return EmbargoShape::Persona;
    }
    if pqc_auths.iter().any(|auth| {
        auth.scheme_id != shekyl_crypto_pq::signature::HYBRID_SCHEME_ID_ED25519_ML_DSA_65
    }) {
        return EmbargoShape::OtherAuthorization;
    }
    let Ok(depth) = u8::try_from(proof.tree_depth) else {
        return EmbargoShape::InvalidWireDepth;
    };
    let layers = shekyl_chain_store::codec::TreeDepth::from_raw(depth).fcmp_layers();
    EmbargoShape::Spend {
        inputs: tx.prefix.inputs.len(),
        layers: u32::from(layers),
        outputs: tx.prefix.outputs.len(),
    }
}

/// A received transaction, charged and parsed on its session's task.
struct NodeCharged {
    id: TxId,
    charged: PoolCharged,
    door: Weak<OutsideDoor>,
}

impl Charged for NodeCharged {
    fn id(&self) -> TxId {
        self.id
    }

    fn offer(self: Box<Self>, arrival: Arrival, answered: Answered) {
        let Self { id, charged, door } = *self;
        // The relay task dropped the door at the session's close: the pool
        // has dropped what the session had waiting, and this goes with it.
        let Some(door) = door.upgrade() else {
            answered(Admit::Dropped);
            return;
        };
        let carriage = match arrival {
            Arrival::Stem => Carriage::Stem,
            Arrival::Fluff => Carriage::Broadcast,
            Arrival::Refill => Carriage::Refill,
        };
        let shape = embargo_shape(charged.tx());
        door.offer_charged(
            charged,
            carriage,
            Box::new(RelayReply {
                id,
                shape,
                answered,
            }),
        );
    }
}

/// The owner's answer, as the relay's verdict.
struct RelayReply {
    id: TxId,
    shape: EmbargoShape,
    answered: Answered,
}

impl OfferReply for RelayReply {
    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let admit = match answer {
            Answer::Settled(Admission::Admitted { .. }) => Admit::Admitted(self.id, self.shape),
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

#[cfg(test)]
#[path = "pool_door_owners_tests.rs"]
mod owners_tests;
