// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The doors. Each one is made for a source and sends that source's
//! messages. A door does not judge.
//!
//! An outside door offers as its own source only, reads what this node
//! shows only, and holds one read in flight. Dropping it closes the source,
//! and the source's waiting offers go with it (A5). The operator's doors
//! share one bound. The node's door is the chain's: ingest, the template,
//! and the sync state.
//!
//! The owner has two inboxes. The node's door and the proof workers send to
//! the node's; the outside doors and the operator's send to the outside
//! one. The owner reads the node's first, message by message, so a flood of
//! offers never stands between the chain and the pool (RV-4, at the inbox).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};

use crossbeam_channel::SendError;
use std::sync::Arc;

use shekyl_types::{BlockHash, TxHash};
use shekyl_wire::Transaction;

use super::lanes::{Charge, Outside, Source, SourceBound};
use super::proof::ProofDone;
use super::reading::{
    Answer, Carriage, CarriedAnswer, EvictAnswer, NotRead, OfferReply, PoolRead, ShownAnswer,
    TipDone,
};
use crate::pool::ReadScope;

/// Where a door's messages go: one of the owner's two inboxes.
pub(super) type Inbox = crossbeam_channel::Sender<Msg>;

/// One transaction offered to the pool, as a door sends it.
pub(super) struct Offer {
    pub(super) tx: Transaction,
    pub(super) source: Source,
    pub(super) carriage: Carriage,
    /// Its share of the source's bound, released when the offer is dropped.
    pub(super) charge: Charge,
    pub(super) reply: Box<dyn OfferReply>,
}

pub(super) enum Msg {
    Offer(Offer),
    Behind(bool),
    SourceClosed(Source),
    Shown(TxHash),
    TipMoved(Sender<TipDone>),
    ProofDone(ProofDone),
    Read {
        scope: ReadScope,
        reply: Sender<PoolRead>,
        /// An outside door's one read in flight, cleared once answered.
        pending: Option<Arc<AtomicBool>>,
    },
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
    Flush {
        ids: Option<Vec<TxHash>>,
        reply: Sender<Vec<TxHash>>,
    },
    #[cfg(feature = "owner-test-seams")]
    Plant {
        tx: Transaction,
        record: crate::PoolRecord,
        reply: Sender<TxHash>,
    },
    Stop,
}

/// Charge `tx` to `bound` and send it, or answer it here: past the bound it
/// is ignored without reaching the owner, and a stopped owner is a fault.
pub(super) fn send_offer(
    inbox: &Inbox,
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
    inbox: &Inbox,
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
        charge,
        reply,
    };
    if let Err(SendError(Msg::Offer(offer))) = inbox.send(Msg::Offer(offer)) {
        offer.reply.answered(Answer::Fault, None);
    }
}

pub(super) fn read(inbox: &Inbox, scope: ReadScope) -> Option<Receiver<PoolRead>> {
    let (reply, wait) = mpsc::channel();
    inbox
        .send(Msg::Read {
            scope,
            reply,
            pending: None,
        })
        .ok()?;
    Some(wait)
}

/// A share of an outside source's bound, taken for a blob before it is
/// parsed (F-A, `POOL_OWNER_ROUND.md` §5h). A blob past the bound is never
/// parsed, so a flood costs a source its reads, not the parsing, once its
/// bound is full; while the node is behind its offers wait holding their
/// charges, so the bound fills with its first message's worth.
///
/// Offer the parsed transaction with it, or drop it, the parse having
/// refused the blob, to release the bytes. It is the blob's length that is
/// charged: the caller offers only the transaction whose canonical bytes
/// are the blob.
#[must_use = "dropping it releases the bytes without an offer"]
pub struct Reserved {
    charge: Charge,
    source: Source,
    inbox: Inbox,
}

impl Reserved {
    /// Offer `tx`, the blob this was reserved for, parsed. Its verdict goes
    /// to its reply: at once, on this thread, when the owner has stopped.
    pub fn offer(self, tx: Transaction, carriage: Carriage, reply: Box<dyn OfferReply>) {
        send_charged(&self.inbox, self.source, self.charge, tx, carriage, reply);
    }
}

/// A door for one source from outside this node: a peer's session or a
/// foreign caller's connection. Make one for each, and drop it when the
/// session or the connection ends.
pub struct OutsideDoor {
    source: Source,
    bound: Arc<SourceBound>,
    reading: Arc<AtomicBool>,
    inbox: Inbox,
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
    pub(super) fn on_inbox(source: Source, budget: usize, inbox: Inbox) -> Self {
        Self {
            source,
            bound: SourceBound::new(budget),
            reading: Arc::new(AtomicBool::new(false)),
            inbox,
        }
    }

    /// Charge a blob of `len` bytes to this source before it is parsed
    /// ([`Reserved`]). `None` when it would take the source past its bound:
    /// the blob is ignored, unread.
    #[must_use]
    pub fn reserve(&self, len: usize) -> Option<Reserved> {
        Some(Reserved {
            charge: self.bound.charge(len)?,
            source: self.source,
            inbox: self.inbox.clone(),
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
        let (reply, wait) = mpsc::channel();
        let sent = self.inbox.send(Msg::Read {
            scope: ReadScope::Shown,
            reply,
            pending: Some(Arc::clone(&self.reading)),
        });
        if sent.is_err() {
            self.reading.store(false, Ordering::Release);
            return Err(NotRead::Stopped);
        }
        Ok(wait)
    }
}

impl Drop for OutsideDoor {
    fn drop(&mut self) {
        let _stopped = self.inbox.send(Msg::SourceClosed(self.source));
    }
}

/// The operator's door: one source, shared by every operator connection.
#[derive(Clone)]
pub struct OperatorDoor {
    bound: Arc<SourceBound>,
    inbox: Inbox,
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
        read(&self.inbox, ReadScope::Shown)
    }

    /// Everything the pool holds. `None` if the owner has stopped.
    #[must_use]
    pub fn read_held(&self) -> Option<Receiver<PoolRead>> {
        read(&self.inbox, ReadScope::Held)
    }

    /// Remove `ids`, or everything for `None`. The answer is what left.
    #[must_use]
    pub fn flush(&self, ids: Option<Vec<TxHash>>) -> Option<Receiver<Vec<TxHash>>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(Msg::Flush { ids, reply }).ok()?;
        Some(wait)
    }
}

/// The node's own door: block ingest, the template, the relay and the sync
/// state. Every answer it asks for is given. It sends to the node's inbox,
/// which the owner reads before the outside one.
#[derive(Clone)]
pub struct NodeDoor {
    inbox: Inbox,
}

impl NodeDoor {
    /// What the pool shows. `None` if the owner has stopped.
    #[must_use]
    pub fn read_shown(&self) -> Option<Receiver<PoolRead>> {
        read(&self.inbox, ReadScope::Shown)
    }

    /// The node is behind the chain it knows of, or is synchronised again
    /// (A4). While behind, relayed offers wait and are not judged.
    pub fn set_behind(&self, behind: bool) {
        let _stopped = self.inbox.send(Msg::Behind(behind));
    }

    /// The relay showed `txid`.
    pub fn shown(&self, txid: TxHash) {
        let _stopped = self.inbox.send(Msg::Shown(txid));
    }

    /// Everything the pool holds. `None` if the owner has stopped.
    #[must_use]
    pub fn read_held(&self) -> Option<Receiver<PoolRead>> {
        read(&self.inbox, ReadScope::Held)
    }

    /// The shown bodies, if the pool was judged at `parent`.
    #[must_use]
    pub fn take_shown(&self, parent: BlockHash) -> Option<Receiver<ShownAnswer>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(Msg::TakeShown { parent, reply }).ok()?;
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
            .send(Msg::EvictSelected {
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
        self.inbox.send(Msg::Carried { bodies, reply }).ok()?;
        Some(wait)
    }

    /// The tip moved: reconcile, and answer when done. `None` if the owner
    /// has stopped.
    #[must_use]
    pub fn tip_moved(&self) -> Option<Receiver<TipDone>> {
        let (done, wait) = mpsc::channel();
        self.inbox.send(Msg::TipMoved(done)).ok()?;
        Some(wait)
    }

    /// Hold `tx` under `record` without the door ([`crate::Pool::plant`]).
    /// Test builds only (`owner-test-seams`). The answer is its id.
    #[cfg(feature = "owner-test-seams")]
    #[must_use]
    pub fn plant(&self, tx: Transaction, record: crate::PoolRecord) -> Option<Receiver<TxHash>> {
        let (reply, wait) = mpsc::channel();
        self.inbox.send(Msg::Plant { tx, record, reply }).ok()?;
        Some(wait)
    }
}

/// What makes the doors: cloned to every part of the node that makes one.
/// Only the node's wiring hands it out.
#[derive(Clone)]
pub struct DoorMaker {
    /// The node's inbox: the node's door sends here.
    pub(super) node: Inbox,
    /// The outside inbox: every outside door and the operator's.
    pub(super) outside: Inbox,
    pub(super) source_budget: usize,
    pub(super) operator: Arc<SourceBound>,
}

impl DoorMaker {
    /// A door for `who`, with a bound of its own. Make one for each session
    /// or connection: two doors for one source would share its queue but not
    /// its bound, and dropping either closes the source.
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
