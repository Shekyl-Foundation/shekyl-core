// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The doors. Each one is made for a source and sends that source's
//! messages. A door does not judge.
//!
//! An outside door offers as its own source only, reads what this node
//! shows only, and holds one read in flight. Dropping it closes the source,
//! and the source's waiting offers go with it (A5): a peer's door is
//! dropped with its session, an RPC client key's when the key is removed or
//! the node stops, never with one of its sessions. The operator's doors
//! share one bound. The node's door is the chain's: ingest, the template,
//! and the sync state.
//!
//! The owner has two inboxes, each with its own message type. The node's
//! door and the proof workers send [`NodeMsg`] to the node's; the outside
//! doors and the operator's send [`OutsideMsg`] to the outside one. The
//! owner reads the node's first, message by message, so a flood of offers
//! never stands between the chain and the pool (RV-4, at the inbox). An
//! offer can only be sent to the outside inbox, and the stop only to the
//! node's: the operator's offers wait their turn like any source's (A1),
//! and nothing outside can stop the owner.
//!
//! What a message owes its sender is paid when it drops, wherever it is
//! dropped: an unanswered offer gives its charge back and is answered as a
//! fault ([`OwedReply`]), and an outside door's read in flight is released
//! ([`ReadLatch`]). A stopped owner drops what is left
//! in its inboxes, so stopping needs no path of its own.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use crossbeam_channel::SendError;
use shekyl_types::{BlockHash, TxHash};
use shekyl_wire::Transaction;

use super::lanes::{Charge, Outside, Source, SourceBound};
use super::proof::ProofDone;
use super::reading::{
    Answer, Carriage, CarriedAnswer, EvictAnswer, NotRead, OfferReply, OwedReply, PoolRead,
    ShownAnswer, TipDone,
};
use crate::committed::TipChange;
use crate::pool::ReadScope;

/// The node's inbox: where the node's door and the proof workers send.
pub(super) type NodeInbox = crossbeam_channel::Sender<NodeMsg>;

/// The outside inbox: where every outside door and the operator's send.
pub(super) type OutsideInbox = crossbeam_channel::Sender<OutsideMsg>;

/// One transaction offered to the pool, as a door sends it.
pub(super) struct Offer {
    pub(super) tx: Transaction,
    pub(super) source: Source,
    pub(super) carriage: Carriage,
    /// Its verdict, and its share of the source's bound, given back as the
    /// verdict is given.
    pub(super) reply: OwedReply,
}

/// A read of the pool, and where its answer goes.
pub(super) struct ReadAsk {
    pub(super) scope: ReadScope,
    pub(super) reply: Sender<PoolRead>,
}

impl ReadAsk {
    /// Send `read` back. An asker that has gone is not waited for.
    pub(super) fn answered(self, read: PoolRead) {
        let _gone = self.reply.send(read);
    }
}

/// An outside door's one read in flight. The door sets it when it sends the
/// read; dropping this releases it, so the door may read again, wherever
/// the read ends: answered, dropped unread when the owner stops, or refused
/// at the send. The owner releases it once the read is built, before the
/// answer is sent, so an asker that reads again on its answer is never told
/// its last read is still waiting.
pub(super) struct ReadLatch(Arc<AtomicBool>);

impl Drop for ReadLatch {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// What the node's door and the proof workers send.
pub(super) enum NodeMsg {
    Behind(bool),
    Shown(TxHash),
    Committed(TipChange),
    TipMoved(Sender<TipDone>),
    ProofDone(ProofDone),
    Read(ReadAsk),
    TakeShown {
        parent: BlockHash,
        reply: Sender<ShownAnswer>,
    },
    EvictSelected {
        parent: BlockHash,
        refused: Vec<TxHash>,
        listed: Vec<TxHash>,
        reply: Sender<EvictAnswer>,
    },
    Carried {
        bodies: Vec<Transaction>,
        reply: Sender<CarriedAnswer>,
    },
    #[cfg(feature = "owner-test-seams")]
    Plant {
        tx: Transaction,
        record: crate::PoolRecord,
        reply: Sender<TxHash>,
    },
    /// Sent by the owner's handle when it stops. The node's messages queued
    /// before it are handled first, and the owner ends on it; one a node
    /// door or a worker sends after it is dropped with the inbox, unhandled,
    /// and its reply, if it has one, disconnects.
    Stop,
}

/// What an outside door and the operator's send.
pub(super) enum OutsideMsg {
    /// Boxed: a slot of the channel is the size of its largest message, and
    /// the reads, flushes and closes queued beside the offers carry no
    /// transaction.
    Offer(Box<Offer>),
    SourceClosed(Source),
    Read {
        /// An outside door's read in flight; the operator's reads have none.
        /// Declared first, so a read dropped unread releases it before its
        /// asker's reply is disconnected: an asker woken by that sees the
        /// door free.
        latch: Option<ReadLatch>,
        ask: ReadAsk,
    },
    Flush {
        ids: Option<Vec<TxHash>>,
        reply: Sender<Vec<TxHash>>,
    },
}

/// Charge `tx` to `bound` and send it, or answer it here: past the bound it
/// is ignored without reaching the owner, and a stopped owner is a fault.
pub(super) fn send_offer(
    inbox: &OutsideInbox,
    bound: &Arc<SourceBound>,
    source: Source,
    tx: Transaction,
    carriage: Carriage,
    reply: Box<dyn OfferReply>,
) {
    let Some(charge) = bound.charge(tx.serialized_len()) else {
        reply.answered(Answer::Ignored, None);
        return;
    };
    send_charged(inbox, source, charge, tx, carriage, reply);
}

/// Send `tx` under a `charge` already taken, or answer a stopped owner's
/// fault here.
fn send_charged(
    inbox: &OutsideInbox,
    source: Source,
    charge: Charge,
    tx: Transaction,
    carriage: Carriage,
    reply: Box<dyn OfferReply>,
) {
    let offer = Offer {
        tx,
        source,
        carriage,
        reply: OwedReply::new(charge, reply),
    };
    if let Err(SendError(OutsideMsg::Offer(offer))) = inbox.send(OutsideMsg::Offer(Box::new(offer)))
    {
        offer.reply.answered(Answer::Fault, None);
    }
}

/// Send a read of `scope`, made into a message by `msg`. `None` if the owner
/// has stopped.
fn ask_read<M>(
    inbox: &crossbeam_channel::Sender<M>,
    scope: ReadScope,
    msg: impl FnOnce(ReadAsk) -> M,
) -> Option<Receiver<PoolRead>> {
    let (reply, wait) = mpsc::channel();
    inbox.send(msg(ReadAsk { scope, reply })).ok()?;
    Some(wait)
}

/// A read through the outside inbox, without a latch: the operator's.
fn outside_read(inbox: &OutsideInbox, scope: ReadScope) -> Option<Receiver<PoolRead>> {
    ask_read(inbox, scope, |ask| OutsideMsg::Read { latch: None, ask })
}

/// A share of an outside source's bound, taken for a blob before it is
/// parsed (F-A, `POOL_OWNER_ROUND.md` §5h). A blob past the bound is never
/// parsed, so a flood costs a source its reads, not the parsing, once its
/// bound is full; while the node is behind its offers wait holding their
/// charges, so the bound fills with its first message's worth.
///
/// Offer the parsed transaction with it, or drop it, the parse having
/// refused the blob, to release the bytes. The charge carries the offered
/// transaction when its canonical bytes are as long as the blob, as a
/// canonical parse's are; any other is charged by its own length, as an
/// offer made without a reservation is. So the bound holds what the owner
/// is sent, whatever the caller offers.
///
/// It borrows its door, so the door cannot close while it is held: a
/// door's drop tells the owner its source closed, and the owner drops the
/// offers it then holds for it. An offer sent after that would be held for
/// a source that no longer exists, so no reservation outlives the close.
#[must_use = "dropping it releases the bytes without an offer"]
pub struct Reserved<'door> {
    charge: Charge,
    door: &'door OutsideDoor,
}

impl Reserved<'_> {
    /// Offer `tx`, the blob this was reserved for, parsed. Its verdict goes
    /// to its reply: at once, on this thread, when it is not the blob's
    /// length and its own would take the source past its bound, or when the
    /// owner has stopped.
    pub fn offer(self, tx: Transaction, carriage: Carriage, reply: Box<dyn OfferReply>) {
        let Self { charge, door } = self;
        if tx.serialized_len() == charge.amount() {
            send_charged(&door.inbox, door.source, charge, tx, carriage, reply);
            return;
        }
        drop(charge);
        door.offer(tx, carriage, reply);
    }
}

/// A door for one source from outside this node: a peer's session or a
/// foreign RPC caller's client key. Make one for each, and drop it when the
/// session ends or the key is removed: its waiting offers go with it.
pub struct OutsideDoor {
    source: Source,
    bound: Arc<SourceBound>,
    reading: Arc<AtomicBool>,
    inbox: OutsideInbox,
}

impl OutsideDoor {
    /// The source this door is for.
    #[must_use]
    pub const fn source(&self) -> Source {
        self.source
    }

    /// A door on a bare `inbox`, for a test of what the door sends before
    /// an owner runs. `budget` is the source's bound, in bytes.
    #[cfg(test)]
    pub(super) fn on_inbox(source: Source, budget: usize, inbox: OutsideInbox) -> Self {
        Self {
            source,
            bound: SourceBound::new(budget),
            reading: Arc::new(AtomicBool::new(false)),
            inbox,
        }
    }

    /// Charge a blob of `len` bytes to this source before it is parsed
    /// ([`Reserved`]). `None` when it would take the source past its bound:
    /// the blob is ignored, unparsed.
    #[must_use]
    pub fn reserve(&self, len: usize) -> Option<Reserved<'_>> {
        Some(Reserved {
            charge: self.bound.charge(len)?,
            door: self,
        })
    }

    /// Offer a transaction. Its verdict goes to its reply: at once, on this
    /// thread, when it would take the source past its bound or the owner
    /// has stopped.
    pub fn offer(&self, tx: Transaction, carriage: Carriage, reply: Box<dyn OfferReply>) {
        send_offer(&self.inbox, &self.bound, self.source, tx, carriage, reply);
    }

    /// What this node shows.
    ///
    /// # Errors
    ///
    /// [`NotRead::Waiting`] while this door's previous read is unanswered;
    /// [`NotRead::Stopped`] once the owner has stopped.
    pub fn read_shown(&self) -> Result<Receiver<PoolRead>, NotRead> {
        if self.reading.swap(true, Ordering::AcqRel) {
            return Err(NotRead::Waiting);
        }
        let latch = ReadLatch(Arc::clone(&self.reading));
        // Refused, the message drops here and its latch with it.
        ask_read(&self.inbox, ReadScope::Shown, |ask| OutsideMsg::Read {
            latch: Some(latch),
            ask,
        })
        .ok_or(NotRead::Stopped)
    }
}

impl Drop for OutsideDoor {
    fn drop(&mut self) {
        let _stopped = self.inbox.send(OutsideMsg::SourceClosed(self.source));
    }
}

/// The operator's door: one source, shared by every operator connection.
#[derive(Clone)]
pub struct OperatorDoor {
    bound: Arc<SourceBound>,
    inbox: OutsideInbox,
}

impl OperatorDoor {
    /// Offer a transaction, as the operator. It waits its turn like any
    /// source's.
    pub fn offer(&self, tx: Transaction, carriage: Carriage, reply: Box<dyn OfferReply>) {
        send_offer(
            &self.inbox,
            &self.bound,
            Source::Operator,
            tx,
            carriage,
            reply,
        );
    }

    /// What the pool shows: what any caller may read. `None` if the owner
    /// has stopped.
    #[must_use]
    pub fn read_shown(&self) -> Option<Receiver<PoolRead>> {
        outside_read(&self.inbox, ReadScope::Shown)
    }

    /// Everything the pool holds. `None` if the owner has stopped.
    #[must_use]
    pub fn read_held(&self) -> Option<Receiver<PoolRead>> {
        outside_read(&self.inbox, ReadScope::Held)
    }

    /// Remove `ids`, or everything for `None`. The answer is what left.
    #[must_use]
    pub fn flush(&self, ids: Option<Vec<TxHash>>) -> Option<Receiver<Vec<TxHash>>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(OutsideMsg::Flush { ids, reply }).ok()?;
        Some(wait)
    }
}

/// The node's own door: block ingest, the template, the relay and the sync
/// state. Every answer it asks for is given. It sends to the node's inbox,
/// which the owner reads before the outside one.
#[derive(Clone)]
pub struct NodeDoor {
    inbox: NodeInbox,
}

impl NodeDoor {
    /// What the pool shows. `None` if the owner has stopped.
    #[must_use]
    pub fn read_shown(&self) -> Option<Receiver<PoolRead>> {
        ask_read(&self.inbox, ReadScope::Shown, NodeMsg::Read)
    }

    /// The node is behind the chain it knows of, or is synchronised again
    /// (A4). While behind, relayed offers wait and are not judged.
    pub fn set_behind(&self, behind: bool) {
        let _stopped = self.inbox.send(NodeMsg::Behind(behind));
    }

    /// The relay showed `txid`.
    pub fn shown(&self, txid: TxHash) {
        let _stopped = self.inbox.send(NodeMsg::Shown(txid));
    }

    /// Everything the pool holds. `None` if the owner has stopped.
    #[must_use]
    pub fn read_held(&self) -> Option<Receiver<PoolRead>> {
        ask_read(&self.inbox, ReadScope::Held, NodeMsg::Read)
    }

    /// The shown bodies, if the pool was judged at `parent`.
    #[must_use]
    pub fn take_shown(&self, parent: BlockHash) -> Option<Receiver<ShownAnswer>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(NodeMsg::TakeShown { parent, reply }).ok()?;
        Some(wait)
    }

    /// Evict what a template refused, if the pool is still judged at
    /// `parent` and still shows everything in `listed`.
    #[must_use]
    pub fn evict_selected(
        &self,
        parent: BlockHash,
        refused: Vec<TxHash>,
        listed: Vec<TxHash>,
    ) -> Option<Receiver<EvictAnswer>> {
        let (reply, wait) = mpsc::channel();
        self.inbox
            .send(NodeMsg::EvictSelected {
                parent,
                refused,
                listed,
                reply,
            })
            .ok()?;
        Some(wait)
    }

    /// Bodies a block returned or listed, on the chain's lane.
    #[must_use]
    pub fn carried(&self, bodies: Vec<Transaction>) -> Option<Receiver<CarriedAnswer>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(NodeMsg::Carried { bodies, reply }).ok()?;
        Some(wait)
    }

    /// What a write the connector committed did to the tip
    /// ([`crate::Pool::note_committed`]), sent after the write commits and
    /// before the tip it left is published, so the reconcile that tip asks
    /// for finds it. Not answered; an owner that has stopped is not told.
    pub fn committed(&self, change: TipChange) {
        let _stopped = self.inbox.send(NodeMsg::Committed(change));
    }

    /// The tip moved: reconcile, and answer when done. `None` if the owner
    /// has stopped.
    #[must_use]
    pub fn tip_moved(&self) -> Option<Receiver<TipDone>> {
        let (done, wait) = mpsc::channel();
        self.inbox.send(NodeMsg::TipMoved(done)).ok()?;
        Some(wait)
    }

    /// Hold `tx` under `record` without the door ([`crate::Pool::plant`]).
    /// Test builds only (`owner-test-seams`). The answer is its id.
    #[cfg(feature = "owner-test-seams")]
    #[must_use]
    pub fn plant(&self, tx: Transaction, record: crate::PoolRecord) -> Option<Receiver<TxHash>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(NodeMsg::Plant { tx, record, reply }).ok()?;
        Some(wait)
    }
}

/// What makes the doors: cloned to every part of the node that makes one.
/// Only the node's wiring hands it out.
#[derive(Clone)]
pub struct DoorMaker {
    /// The node's inbox: the node's door sends here.
    pub(super) node: NodeInbox,
    /// The outside inbox: every outside door and the operator's.
    pub(super) outside: OutsideInbox,
    pub(super) source_budget: usize,
    pub(super) operator: Arc<SourceBound>,
}

impl DoorMaker {
    /// A door for `who`, with a bound of its own. Make one for each peer
    /// session and each RPC client key: two doors for one source would share
    /// its queue but not its bound, and dropping either closes the source.
    #[must_use]
    pub fn outside(&self, who: Outside) -> OutsideDoor {
        OutsideDoor {
            source: who.into(),
            bound: SourceBound::new(self.source_budget),
            reading: Arc::new(AtomicBool::new(false)),
            inbox: self.outside.clone(),
        }
    }

    /// The operator's door. Every one shares the operator's one bound.
    #[must_use]
    pub fn operator(&self) -> OperatorDoor {
        OperatorDoor {
            bound: Arc::clone(&self.operator),
            inbox: self.outside.clone(),
        }
    }

    /// The node's own door.
    #[must_use]
    pub fn node(&self) -> NodeDoor {
        NodeDoor {
            inbox: self.node.clone(),
        }
    }
}
