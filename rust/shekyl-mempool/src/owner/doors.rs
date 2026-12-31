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

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::task::{Context, Poll};

use crossbeam_channel::SendError;
use shekyl_types::{BlockHash, SyncPosition, TxHash};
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

/// The owner's answer to one ask, to be awaited. It is a future and
/// offers no blocking wait of its own: a caller that awaits it holds no
/// thread while the owner works, so an owner slow to answer holds up only
/// the asks that need its answer. Handing it to a blocking executor
/// (`block_on`) would hold that thread again; the RPC and the node await
/// it. The operator's door answers
/// with it, as does the chain's ask about carried bodies, which an
/// operator's pop makes on the RPC's runtime. It resolves to `None` when
/// the owner stopped before it answered.
#[must_use = "an answer not awaited is dropped unread"]
pub struct Awaited<T> {
    wait: futures_channel::oneshot::Receiver<T>,
    /// A value taken by `answered_now` (a test seam). A later wait returns it.
    /// Observing the answer does not consume it.
    held: Option<T>,
    /// The sender dropped, or a wait already delivered the value.
    finished: bool,
}

impl<T> Awaited<T> {
    fn pair() -> (futures_channel::oneshot::Sender<T>, Self) {
        let (reply, wait) = futures_channel::oneshot::channel();
        (
            reply,
            Self {
                wait,
                held: None,
                finished: false,
            },
        )
    }
}

// `held` is moved out; it is not pinned in place. The oneshot receiver is
// itself `Unpin`, so the answer can be moved after this value is pinned.
impl<T> Unpin for Awaited<T> {}

impl<T> Future for Awaited<T> {
    type Output = Option<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        if let Some(value) = self.held.take() {
            self.finished = true;
            return Poll::Ready(Some(value));
        }
        if self.finished {
            return Poll::Ready(None);
        }
        match Pin::new(&mut self.wait).poll(cx) {
            Poll::Ready(Ok(value)) => {
                self.finished = true;
                Poll::Ready(Some(value))
            }
            Poll::Ready(Err(_canceled)) => {
                self.finished = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// An [`Awaited`] not answered within a test's bound, or whose owner
/// stopped first. Test builds only (`owner-test-seams`).
#[cfg(any(test, feature = "owner-test-seams"))]
#[derive(Debug, PartialEq, Eq)]
pub struct Unanswered;

#[cfg(any(test, feature = "owner-test-seams"))]
impl<T> Awaited<T> {
    /// Wait for the answer on this thread, at most `within`: a test that
    /// runs no runtime. Test builds only (`owner-test-seams`).
    ///
    /// # Errors
    ///
    /// [`Unanswered`] past `within`, or when the owner stopped first.
    pub fn recv_timeout(mut self, within: std::time::Duration) -> Result<T, Unanswered> {
        struct Unpark(std::thread::Thread);
        impl std::task::Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = std::task::Waker::from(Arc::new(Unpark(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        let deadline = std::time::Instant::now() + within;
        loop {
            if let Poll::Ready(answer) = Pin::new(&mut self).poll(&mut cx) {
                return answer.ok_or(Unanswered);
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(Unanswered);
            }
            std::thread::park_timeout(left);
        }
    }

    /// Whether the answer has come, without waiting for it. A `true` result
    /// keeps the value: a later [`Self::recv_timeout`] or await still
    /// returns it. Red edit: `try_recv` the oneshot and drop what it took.
    pub fn answered_now(&mut self) -> bool {
        if self.held.is_some() {
            return true;
        }
        if self.finished {
            return false;
        }
        match self.wait.try_recv() {
            Ok(Some(value)) => {
                self.held = Some(value);
                true
            }
            Ok(None) => false,
            Err(_canceled) => {
                self.finished = true;
                false
            }
        }
    }
}

/// Where a read's answer goes: a thread's receiver, an [`Awaited`], or a
/// call made on the owner's thread.
pub(super) enum ReadReply {
    Thread(Sender<PoolRead>),
    Awaited(futures_channel::oneshot::Sender<PoolRead>),
    Call(CallOnce),
}

/// A read's answer as a call, made on the owner's thread when the read is
/// built ([`NodeDoor::read_shown_then`]). It must be quick and must not
/// block: the owner reads its next message when it returns. The read is
/// an `Arc`, so a call that hands it on copies nothing.
pub type ReadCall = Box<dyn FnOnce(PoolRead) + Send>;

/// A [`ReadCall`] made exactly once: with the read, or with an empty one
/// when the read is dropped unbuilt (the owner stopped). Nothing waits on
/// it, so nothing else would ever answer.
pub(super) struct CallOnce(Option<ReadCall>);

impl CallOnce {
    fn make(mut self, read: PoolRead) {
        if let Some(call) = self.0.take() {
            call(read);
        }
    }
}

impl Drop for CallOnce {
    fn drop(&mut self) {
        if let Some(call) = self.0.take() {
            call(PoolRead::from(Vec::new()));
        }
    }
}

/// A read of the pool, and where its answer goes.
pub(super) struct ReadAsk {
    pub(super) scope: ReadScope,
    pub(super) reply: ReadReply,
}

impl ReadAsk {
    /// Send `read` back. An asker that has gone is not waited for.
    pub(super) fn answered(self, read: PoolRead) {
        match self.reply {
            ReadReply::Thread(reply) => {
                let _gone = reply.send(read);
            }
            ReadReply::Awaited(reply) => {
                let _gone = reply.send(read);
            }
            ReadReply::Call(call) => call.make(read),
        }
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

/// Whether relayed offers are judged at `position`, or wait until the
/// node is on the best chain (A4).
///
/// Behind, a relayed transaction is judged against a chain the node is
/// leaving, and the work its proofs take is work the catch-up wants. While
/// only the next block is arriving the node is on the best chain but for
/// that block, and the pool judges as usual (Rick 2026-12-31): a block
/// arriving holds no offer. The relay's `keeps_offer_permits` is this
/// answer as the relay reads it; the node's test holds the two to one
/// answer at every position.
#[must_use]
pub const fn judges_relayed(position: SyncPosition) -> bool {
    match position {
        SyncPosition::NoView | SyncPosition::Behind | SyncPosition::Following => false,
        SyncPosition::Arriving | SyncPosition::Synced => true,
    }
}

/// What the node's door and the proof workers send.
pub(super) enum NodeMsg {
    Position(SyncPosition),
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
        reply: futures_channel::oneshot::Sender<CarriedAnswer>,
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
        reply: futures_channel::oneshot::Sender<Vec<TxHash>>,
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
    inbox
        .send(msg(ReadAsk {
            scope,
            reply: ReadReply::Thread(reply),
        }))
        .ok()?;
    Some(wait)
}

/// A read through the outside inbox, without a latch: the operator's,
/// answered to be awaited.
fn outside_read(inbox: &OutsideInbox, scope: ReadScope) -> Option<Awaited<PoolRead>> {
    let (reply, wait) = Awaited::pair();
    inbox
        .send(OutsideMsg::Read {
            latch: None,
            ask: ReadAsk {
                scope,
                reply: ReadReply::Awaited(reply),
            },
        })
        .ok()?;
    Some(wait)
}

/// An outside source's bound, apart from its door: what charges a blob
/// before it is parsed (F-A, `POOL_OWNER_ROUND.md` §5h), on the thread that
/// read the blob. A blob past the bound is never parsed, so a flood costs a
/// source its reads, not the parsing, once its bound is full; while the node
/// is behind its offers wait holding their charges, so the bound fills with
/// its first message's worth.
///
/// It is the bound only: what it charges reaches the owner through the
/// source's door ([`OutsideDoor::offer_charged`]), so the thread that
/// parses and the owner of the door may be two.
#[derive(Clone)]
pub struct Intake {
    bound: Arc<SourceBound>,
}

impl Intake {
    /// Charge a blob of `len` bytes to the source before it is parsed.
    /// `None` when it would take the source past its bound: the blob is
    /// ignored, unparsed.
    #[must_use]
    pub fn reserve(&self, len: usize) -> Option<Reserved> {
        Some(Reserved {
            charge: self.bound.charge(len)?,
        })
    }
}

/// A share of an outside source's bound, taken for one blob before it is
/// parsed. Make the parsed transaction a [`Charged`] with it, or drop it,
/// the parse having refused the blob, to release the bytes.
#[must_use = "dropping it releases the bytes without an offer"]
pub struct Reserved {
    charge: Charge,
}

impl Reserved {
    /// The blob this was reserved for, parsed as `tx`.
    pub fn parsed(self, tx: Transaction) -> Charged {
        Charged {
            charge: self.charge,
            tx,
        }
    }
}

/// A parsed transaction under the charge its blob took.
///
/// **It reaches the owner only through a door** ([`OutsideDoor::offer_charged`]),
/// and is held for that door's source. A door's drop tells the owner its
/// source closed, and the owner drops the offers it then holds for it; an
/// offer needs a door that is open, so none is held for a source that no
/// longer exists. One whose door closed first is dropped, and its bytes go
/// back to the bound.
///
/// The charge carries the transaction when it is the door's own source's
/// and the canonical bytes are as long as the blob, as a canonical parse's
/// are; any other is charged by its own length, as an offer made without a
/// charge is. So the bound holds what the owner is sent, whatever the
/// caller offers.
#[must_use = "dropping it releases the bytes without an offer"]
pub struct Charged {
    charge: Charge,
    tx: Transaction,
}

impl Charged {
    /// The parsed transaction.
    #[must_use]
    pub const fn tx(&self) -> &Transaction {
        &self.tx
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

    /// This source's bound, for the thread that reads its blobs: a blob is
    /// charged there before it is parsed ([`Intake`]).
    #[must_use]
    pub fn intake(&self) -> Intake {
        Intake {
            bound: Arc::clone(&self.bound),
        }
    }

    /// Offer a transaction charged before it was parsed ([`Charged`]). Its
    /// verdict goes to its reply: at once, on this thread, when it is not
    /// charged to this source or not by its own length and its own would
    /// take the source past its bound, or when the owner has stopped.
    pub fn offer_charged(&self, charged: Charged, carriage: Carriage, reply: Box<dyn OfferReply>) {
        let Charged { charge, tx } = charged;
        if charge.is_of(&self.bound) && tx.serialized_len() == charge.amount() {
            send_charged(&self.inbox, self.source, charge, tx, carriage, reply);
            return;
        }
        drop(charge);
        self.offer(tx, carriage, reply);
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
/// Its answers are [`Awaited`]: the operator's calls run on the RPC's
/// runtime, and none of them may hold a thread its other calls share
/// while the owner works.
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
    pub fn read_shown(&self) -> Option<Awaited<PoolRead>> {
        outside_read(&self.inbox, ReadScope::Shown)
    }

    /// Everything the pool holds. `None` if the owner has stopped.
    pub fn read_held(&self) -> Option<Awaited<PoolRead>> {
        outside_read(&self.inbox, ReadScope::Held)
    }

    /// Remove `ids`, or everything for `None`. The answer is what left.
    pub fn flush(&self, ids: Option<Vec<TxHash>>) -> Option<Awaited<Vec<TxHash>>> {
        let (reply, wait) = Awaited::pair();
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

    /// What the pool shows, handed to `call` on the owner's thread: a read
    /// that nothing waits on (`LO-4`). The owner answers it when it reads
    /// it, before the outside inbox, whether or not the node is behind.
    /// `call` is made once whatever happens: with an empty read, here or
    /// when the read is dropped, if the owner has stopped.
    pub fn read_shown_then(&self, call: ReadCall) {
        // A refused send drops the message, and the call with it, which
        // makes it with the empty read.
        let _stopped = self.inbox.send(NodeMsg::Read(ReadAsk {
            scope: ReadScope::Shown,
            reply: ReadReply::Call(CallOnce(Some(call))),
        }));
    }

    /// Where the node stands against the chain it knows of, as chain
    /// sync publishes it (A4). Relayed offers are judged or wait as
    /// [`judges_relayed`] reads it.
    pub fn set_position(&self, position: SyncPosition) {
        let _stopped = self.inbox.send(NodeMsg::Position(position));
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

    /// Bodies a block returned or listed, on the chain's lane. The answer
    /// waits for their proofs, and an operator's pop asks it on the RPC's
    /// runtime: it is [`Awaited`].
    pub fn carried(&self, bodies: Vec<Transaction>) -> Option<Awaited<CarriedAnswer>> {
        let (reply, wait) = Awaited::pair();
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Awaited;

    /// Looking at an answer keeps it for the wait that follows.
    /// Red edit: `try_recv` and drop the value.
    #[test]
    fn an_answer_observed_early_is_still_there_to_wait_for() {
        let (reply, mut wait) = Awaited::pair();
        assert!(!wait.answered_now(), "nothing has been sent");
        reply.send(7).expect("the waiter is held");
        assert!(wait.answered_now(), "the answer has come");
        assert!(wait.answered_now(), "looking again keeps the value");
        assert_eq!(wait.recv_timeout(Duration::from_secs(1)), Ok(7));
    }
}
