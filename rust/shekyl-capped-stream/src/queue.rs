// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The outbound cap. Bytes stay counted until the writer finishes them,
//! so a peer that stops reading cannot grow the queue past the cap.
//!
//! The queue holds at most its room ([`QueueRoom`]) in bytes. A send that
//! does not fit is refused and nothing else happens: the sender keeps the
//! bytes and offers them again when [`ByteQueue::turned`] says the writer
//! finished some.
//!
//! A link session queues through a [`LinkHalf`] instead: each cell its
//! sender cut carries the cell lane's report, the queue alone opens the
//! cell with the sender's key, and the report comes back once the writer
//! has released the cell. The queue then holds one cell, and nothing a
//! link session queues is refused for room.
//!
//! A queue closes once, and **why** it closed is recorded in the same
//! step, under its lock: a writer that finds it closed reads the reason
//! with the fact.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};

use shekyl_link::{CellLane, Cut, QueueKey, Took};
use shekyl_transport_layer::{CloseCause, CloseKind, MessageClass};
use tokio::sync::Notify;

struct Item {
    class: MessageClass,
    bytes: Vec<u8>,
    report: Option<Report>,
}

/// A link cell's report: what the sender cut the cell with, back to it
/// once the writer has taken the cell.
#[derive(Debug)]
struct Report(Took<CellLane>);

impl PartialEq for Report {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Report {}

/// What the writer has done since the session last asked
/// ([`LinkHalf::collect`]): the cell lane's report, when the cell it held
/// was taken, and whether the writer waits on this node's own upload
/// limiter.
#[derive(Debug)]
pub struct Reported {
    /// The cell lane's report: the cell it held was taken.
    pub cell: Option<Took<CellLane>>,
    /// Whether the writer waits on the upload limiter now.
    pub limited: bool,
}

/// The bytes a queue holds at most.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueRoom {
    /// The room, in bytes.
    pub bytes: usize,
}

/// One buffer taken from a queue. Its bytes stay counted until
/// [`ByteQueue::release`] is given it back.
#[derive(Debug, PartialEq, Eq)]
pub struct Taken {
    /// The class the sender named.
    pub class: MessageClass,
    /// The buffer.
    pub bytes: Vec<u8>,
    report: Option<Report>,
}

/// Outbound bytes. The cap is the only storage limit. A send that does
/// not fit is not stored.
#[derive(Clone)]
pub struct ByteQueue {
    inner: Arc<Mutex<ByteQueueInner>>,
    data: Arc<Notify>,
    /// Wakes [`Self::pop_blocking`]. The async path uses [`Self::data`].
    parked: Arc<Condvar>,
    /// Rung when something a sender waits for changed: the writer
    /// finished a buffer, or began or ended a wait on this node's own
    /// upload limiter.
    turn: Arc<Notify>,
}

struct ByteQueueInner {
    limit: usize,
    used: usize,
    /// Whether the writer is waiting on this node's own upload limiter.
    limited: bool,
    /// Whether [`ByteQueue::discard`] dropped the tail.
    discarded: bool,
    /// `Some` once the queue is closed, with why. Set once; the first
    /// reason stands.
    closed: Option<CloseReason>,
    items: VecDeque<Item>,
    /// The cell lane's report, once its cell was released.
    returned_cell: Option<Took<CellLane>>,
}

/// Why a [`ByteQueue`] stopped taking bytes — what a writer that finds it
/// closed and empty reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// An end of the connection closed it without naming a cause: the
    /// caller's [`crate::Session`] or the connection task's
    /// [`crate::QueueHold`] was dropped.
    Local,
    /// The connector closed this end with `cause`.
    Named(CloseCause),
}

impl CloseReason {
    /// The D12 close kind this reason records.
    #[must_use]
    pub const fn kind(self) -> CloseKind {
        match self {
            Self::Local => CloseKind::LocalClose,
            Self::Named(cause) => cause.kind(),
        }
    }
}

/// A push could not store the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushError {
    /// `bytes` would pass the queue's room. Nothing was stored, and the
    /// queue is as it was.
    Full,
    /// The queue was closed. Nothing was stored.
    Closed,
}

impl ByteQueue {
    pub(crate) fn new(room: QueueRoom) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ByteQueueInner {
                limit: room.bytes,
                used: 0,
                limited: false,
                discarded: false,
                closed: None,
                items: VecDeque::new(),
                returned_cell: None,
            })),
            data: Arc::new(Notify::new()),
            parked: Arc::new(Condvar::new()),
            turn: Arc::new(Notify::new()),
        }
    }

    /// Wait until something a sender waits for changed since the last
    /// wait returned: the writer finished a buffer, so the queue may
    /// have room, or [`Self::limited`] changed. One waiter.
    pub async fn turned(&self) {
        self.turn.notified().await;
    }

    /// Whether the writer is waiting on this node's own upload limiter:
    /// what holds the queued bytes is then this node, not the peer.
    #[must_use]
    pub fn limited(&self) -> bool {
        self.inner.lock().expect("outbound").limited
    }

    /// The writer began, or ended, a wait on the upload limiter. The
    /// writer's own call; a harness that stands in for a writer makes it
    /// too.
    pub fn set_limited(&self, limited: bool) {
        let mut inner = self.inner.lock().expect("outbound");
        if inner.limited != limited {
            inner.limited = limited;
            drop(inner);
            self.turn.notify_one();
        }
    }

    /// Wait until the queue's tail is discarded ([`Self::discard`]), and
    /// say why the queue closed. A write in progress selects on this, so
    /// a session this node closes does not wait for a peer that has
    /// stopped reading. A close that keeps the tail does not end it: the
    /// writer drains what is queued.
    pub(crate) async fn discarded(&self) -> CloseReason {
        loop {
            let mut notified = std::pin::pin!(self.data.notified());
            notified.as_mut().enable();
            {
                let inner = self.inner.lock().expect("outbound");
                if let (true, Some(reason)) = (inner.discarded, inner.closed) {
                    return reason;
                }
            }
            notified.await;
        }
    }

    /// Whether the queue is closed: no send is taken any more.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.lock().expect("outbound").closed.is_some()
    }

    /// Whether `n` more bytes fit now.
    #[must_use]
    pub fn fits(&self, n: usize) -> bool {
        let inner = self.inner.lock().expect("outbound");
        inner.closed.is_none() && inner.fits(n)
    }

    fn wake(&self) {
        self.data.notify_waiters();
        self.parked.notify_all();
    }

    pub(crate) fn try_push(&self, bytes: Vec<u8>) -> Result<(), PushError> {
        let n = bytes.len();
        let mut inner = self.inner.lock().expect("outbound");
        if inner.closed.is_some() {
            return Err(PushError::Closed);
        }
        if n == 0 {
            return Ok(());
        }
        if !inner.fits(n) {
            return Err(PushError::Full);
        }
        inner.used += n;
        inner.items.push_back(Item {
            class: MessageClass::Session,
            bytes,
            report: None,
        });
        drop(inner);
        self.data.notify_one();
        self.parked.notify_all();
        Ok(())
    }

    /// Queue one cell a link sender cut, opened with its key. Its report
    /// rides with it to the writer. Nothing is refused for room: the
    /// report proves the cell lane empty. A closed queue drops it, report
    /// and all: the session has ended.
    fn push_unit(&self, bytes: Vec<u8>, report: Report) {
        let mut inner = self.inner.lock().expect("outbound");
        if inner.closed.is_some() {
            return;
        }
        inner.used = inner.used.saturating_add(bytes.len());
        inner.items.push_back(Item {
            class: MessageClass::Session,
            bytes,
            report: Some(report),
        });
        drop(inner);
        self.data.notify_one();
        self.parked.notify_all();
    }

    /// Return a buffer's bytes to the room after the writer finishes it,
    /// and tell the sender.
    pub fn release(&self, taken: Taken) {
        let mut inner = self.inner.lock().expect("outbound");
        inner.used = inner.used.saturating_sub(taken.bytes.len());
        if let Some(Report(took)) = taken.report {
            inner.returned_cell = Some(took);
        }
        drop(inner);
        self.turn.notify_one();
    }

    /// The cell lane's report the writer released, and the limiter's
    /// state.
    fn collect(&self) -> Reported {
        let mut inner = self.inner.lock().expect("outbound");
        Reported {
            cell: inner.returned_cell.take(),
            limited: inner.limited,
        }
    }

    /// Close from an end of the connection. A reason already stored
    /// stands.
    pub(crate) fn close(&self) {
        self.inner
            .lock()
            .expect("outbound")
            .closed
            .get_or_insert(CloseReason::Local);
        self.wake();
    }

    /// Close with the connector's cause. A reason already stored stands.
    pub(crate) fn close_named(&self, cause: CloseCause) {
        self.inner
            .lock()
            .expect("outbound")
            .closed
            .get_or_insert(CloseReason::Named(cause));
        self.wake();
    }

    /// Close and drop the pending tail. The writer's next pop is the close
    /// reason at once, not after draining what is queued.
    ///
    /// This is the local-close path: a ban, a protocol refusal, or
    /// `del_in_connections` has nothing it needs delivered, so the tail is
    /// dropped, not flushed. A reason already stored stands. A write
    /// already in progress is cut off ([`Self::discarded`]), so a peer
    /// that has stopped reading does not hold the socket.
    pub(crate) fn discard(&self) {
        let mut inner = self.inner.lock().expect("outbound");
        inner.closed.get_or_insert(CloseReason::Local);
        inner.items.clear();
        inner.discarded = true;
        inner.used = 0;
        drop(inner);
        self.wake();
    }

    /// The next buffer, or why the queue closed once it is closed and
    /// empty. The byte count stays until [`Self::release`].
    pub(crate) async fn pop(&self) -> Result<Taken, CloseReason> {
        loop {
            let mut notified = std::pin::pin!(self.data.notified());
            notified.as_mut().enable();
            if let Some(next) = self.inner.lock().expect("outbound").next() {
                return next;
            }
            notified.await;
        }
    }

    /// The next buffer, or why the queue closed once it is closed and
    /// empty. Blocks the calling thread. The byte count stays until
    /// [`Self::release`].
    ///
    /// [`crate::write_capped`] waits the same way on a task. This is the
    /// wait for a thread that is not a task: a harness's writer.
    ///
    /// # Errors
    ///
    /// The [`CloseReason`] once the queue is closed and empty.
    pub fn pop_blocking(&self) -> Result<Taken, CloseReason> {
        let mut inner = self.inner.lock().expect("outbound");
        loop {
            if let Some(next) = inner.next() {
                return next;
            }
            inner = self
                .parked
                .wait(inner)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// The next buffer if one is queued, without waiting: for a harness
    /// that drains by hand, with no thread and no task.
    #[must_use]
    pub fn pop_now(&self) -> Option<Taken> {
        self.inner.lock().expect("outbound").next()?.ok()
    }
}

impl ByteQueueInner {
    fn fits(&self, n: usize) -> bool {
        self.used
            .checked_add(n)
            .is_some_and(|next| next <= self.limit)
    }

    /// What a pop takes now: the next buffer, or the close reason once the
    /// queue is closed and empty; `None` to wait. One reading for both
    /// pops, under the lock that set the reason.
    fn next(&mut self) -> Option<Result<Taken, CloseReason>> {
        match self.items.pop_front() {
            Some(Item {
                class,
                bytes,
                report,
            }) => Some(Ok(Taken {
                class,
                bytes,
                report,
            })),
            None => self.closed.map(Err),
        }
    }
}

/// The send half a link session drives: its queue, with the key that
/// opens its sender's units. Only [`crate::SendHalf::link`] makes one, and
/// the key never leaves it, so the cell lane's report comes back to the
/// session only through the writer taking the cell ([`Self::collect`]).
pub struct LinkHalf {
    queue: ByteQueue,
    key: QueueKey,
}

impl LinkHalf {
    pub(crate) const fn new(queue: ByteQueue, key: QueueKey) -> Self {
        Self { queue, key }
    }

    /// Queue one cell.
    pub fn push_cell(&self, cut: Cut<CellLane>) {
        let (bytes, took) = cut.open(&self.key);
        self.queue.push_unit(bytes, Report(took));
    }

    /// The reports the writer released since the last call, and whether
    /// it waits on the upload limiter.
    #[must_use]
    pub fn collect(&self) -> Reported {
        self.queue.collect()
    }

    /// Wait until the writer released a cell or the limiter's state moved.
    /// One waiter.
    pub async fn turned(&self) {
        self.queue.turned().await;
    }

    /// Whether the queue is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.queue.is_closed()
    }

    /// As [`crate::SendHalf::discard`].
    pub fn discard(&self) {
        self.queue.discard();
    }
}

#[cfg(test)]
mod tests {
    use shekyl_transport_layer::CloseKind;

    use std::time::Duration;

    use std::sync::Arc;

    use shekyl_link::{Cap, Command, Declared, MessageId, Outgoing, Poll, Sender, SEND_CELL_LEN};

    use super::{ByteQueue, CloseReason, LinkHalf, PushError, QueueRoom};

    fn queue(bytes: usize) -> ByteQueue {
        ByteQueue::new(QueueRoom { bytes })
    }

    /// A link cell's report comes back to the session only once the
    /// writer has released the cell: not when it is queued, nor when the
    /// writer has popped it and not yet written it. Until then the sender
    /// cuts nothing more (`LO-7`, Rick 2026-12-26).
    ///
    /// Red edit: in `ByteQueue::release`, keep the report in the queue
    /// (drop the `inner.returned_cell = Some(took)` line).
    #[test]
    fn a_cells_report_comes_back_when_the_writer_releases_it() {
        let now = Duration::ZERO;
        let queue = queue(SEND_CELL_LEN);
        let mut opened = Sender::open(1, &[2], now);
        let half = LinkHalf::new(queue.clone(), opened.key);
        for id in [1, 2] {
            let place = opened.places[0].pop().expect("a place");
            let message = Outgoing::new(
                MessageId::new(id),
                false,
                Command::new(1),
                Arc::from(vec![0u8; 10]),
            )
            .expect("a small payload")
            .under(Cap::new(Declared::new(1_000)))
            .expect("under its cap");
            opened.sender.push(now, place, message);
        }
        let Poll::Cell { cut, .. } = opened.sender.poll(now) else {
            panic!("a cell is held and the lane is empty");
        };
        half.push_cell(cut);
        assert!(
            matches!(opened.sender.poll(now), Poll::Untaken),
            "one at a time"
        );
        assert!(half.collect().cell.is_none(), "queued, not taken");
        let taken = queue.pop_now().expect("the cell");
        assert_eq!(taken.bytes.len(), SEND_CELL_LEN);
        assert!(half.collect().cell.is_none(), "taken, not yet written");
        queue.release(taken);
        opened
            .sender
            .cell_taken(half.collect().cell.expect("the cell's report"));
        assert!(half.collect().cell.is_none(), "collected once");
        assert!(
            matches!(opened.sender.poll(now), Poll::Cell { .. }),
            "the lane is free"
        );
    }

    #[test]
    fn the_cap_counts_bytes_and_holds_more_than_one_buffer() {
        let queue = queue(4);
        queue.try_push(b"ab".to_vec()).expect("first");
        let first = queue.pop_now().expect("queued");
        queue.release(first);
        queue
            .try_push(b"cdef".to_vec())
            .expect("the release freed the cap");
    }

    /// A send that does not fit is refused and the queue is as
    /// it was: open, holding what it held, and taking the next send that
    /// fits. Bytes a writer took stay counted until it gives them back.
    ///
    /// Red edit: in `try_push`, close the queue on `Full`
    /// (`inner.closed = Some(CloseReason::Local)` before the return).
    #[test]
    fn a_send_that_does_not_fit_is_refused_and_closes_nothing() {
        let queue = queue(4);
        queue.try_push(b"ab".to_vec()).expect("fits");
        assert_eq!(queue.try_push(b"cde".to_vec()), Err(PushError::Full));
        assert!(queue.fits(2));
        assert!(!queue.fits(3));
        queue.try_push(b"cd".to_vec()).expect("fits");
        let first = queue.pop_now().expect("queued");
        assert_eq!(first.bytes, b"ab");
        assert!(!queue.fits(1), "taken, not yet written");
        queue.release(first);
        assert!(queue.fits(2));
    }

    /// A release and a change of the limiter's hold each ring the
    /// sender's wait; a hold that does not change rings nothing.
    #[tokio::test]
    async fn a_release_and_a_limiter_change_wake_the_sender() {
        let queue = queue(4);
        queue.try_push(b"ab".to_vec()).expect("fits");
        let taken = queue.pop_now().expect("queued");
        queue.release(taken);
        queue.turned().await;

        assert!(!queue.limited());
        queue.set_limited(false);
        queue.set_limited(true);
        assert!(queue.limited());
        queue.turned().await;
        queue.set_limited(true);
        let quiet = tokio::time::timeout(std::time::Duration::from_millis(20), queue.turned());
        assert!(quiet.await.is_err(), "nothing changed");
    }

    #[test]
    fn a_local_close_is_local() {
        let queue = queue(4);
        queue.try_push(b"ab".to_vec()).expect("fits");
        queue.close();
        assert_eq!(queue.try_push(b"c".to_vec()), Err(PushError::Closed));
        assert_eq!(queue.pop_blocking().map(|t| t.bytes), Ok(b"ab".to_vec()));
        assert_eq!(queue.pop_blocking(), Err(CloseReason::Local));
        assert_eq!(CloseReason::Local.kind(), CloseKind::LocalClose);
    }

    /// A local close drops the tail. The next pop is the reason, not the
    /// bytes that were queued.
    #[test]
    fn a_discard_drops_the_tail() {
        let queue = queue(8);
        queue.try_push(b"ab".to_vec()).expect("fits");
        queue.discard();
        assert_eq!(queue.pop_blocking(), Err(CloseReason::Local));
    }
}
