// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One connection's two ends. The session is the caller's. The hold is
//! the connection task's. Dropping either one closes the queue.

use std::sync::{Arc, Mutex};

use shekyl_transport_layer::{CloseCause, DialEnd};
use tokio::sync::mpsc;

use crate::queue::{ByteQueue, Lane, LinkHalf, PushError, QueueRoom};

/// The sender the connector's reader uses, and the end that closes it.
///
/// [`Self::close`] records the first end: the connector's own stamp of how
/// the stream ended. Dropping every clone ends [`Session::recv`]. A drop
/// that never called [`Self::close`] is this node's own close, not a peer
/// close.
#[derive(Clone)]
pub struct InboundEnd {
    tx: mpsc::Sender<Vec<u8>>,
    end: Arc<Mutex<Option<DialEnd>>>,
}

impl InboundEnd {
    /// Record `end` if none is recorded yet.
    pub fn close(&self, end: DialEnd) {
        let mut slot = self.end.lock().expect("inbound end");
        if slot.is_none() {
            *slot = Some(end);
        }
    }

    /// Record `end` on this end, and its D12 cause on the outbound queue.
    ///
    /// The first end on each side stands. The connection task calls this
    /// once, then aborts the other half. A later drop does not replace it.
    pub fn seal(&self, hold: &QueueHold, end: DialEnd) {
        self.close(end);
        hold.close_with(end.cause());
    }

    /// Hand one decoded frame to the session.
    pub async fn send(&self, frame: Vec<u8>) -> Result<(), mpsc::error::SendError<Vec<u8>>> {
        self.tx.send(frame).await
    }

    /// [`Self::send`] for a thread that is not a task. The harness injects
    /// a frame this way.
    pub fn blocking_send(&self, frame: Vec<u8>) -> Result<(), mpsc::error::SendError<Vec<u8>>> {
        self.tx.blocking_send(frame)
    }
}

/// The sender the connector's reader uses to hand one frame to the session.
pub type FrameSender = mpsc::Sender<Vec<u8>>;

/// The send half of a session. Dropping it does not close the queue.
/// [`Session`] and [`QueueHold`] do.
#[derive(Clone)]
pub struct SendHalf {
    queue: ByteQueue,
}

impl SendHalf {
    /// Queue one buffer in `lane`. A buffer that does not fit is not
    /// stored and nothing closes: the sender offers it again after
    /// [`Self::turned`].
    ///
    /// # Errors
    ///
    /// [`PushError::Full`]: the lane has no room for it.
    /// [`PushError::Closed`]: the queue is closed.
    pub fn try_send(&self, lane: Lane, bytes: Vec<u8>) -> Result<(), PushError> {
        self.queue.try_push(lane, bytes)
    }

    /// Whether `n` more bytes fit `lane` now.
    #[must_use]
    pub fn fits(&self, lane: Lane, n: usize) -> bool {
        self.queue.fits(lane, n)
    }

    /// This half, for a link session whose sender made `key`: the queue
    /// keeps the key, so only it opens the sender's units.
    #[must_use]
    pub fn link(self, key: shekyl_link::QueueKey) -> LinkHalf {
        LinkHalf::new(self.queue, key)
    }

    /// Whether the queue is closed: no send is taken any more.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.queue.is_closed()
    }

    /// Whether the writer is waiting on this node's own upload limiter.
    #[must_use]
    pub fn limited(&self) -> bool {
        self.queue.limited()
    }

    /// Wait until the writer finished a buffer or [`Self::limited`]
    /// changed. One waiter.
    pub async fn turned(&self) {
        self.queue.turned().await;
    }

    /// Close the queue and drop the pending tail; the writer then finishes,
    /// and the connection task drops the socket.
    ///
    /// This is how a close that started on the caller's side reaches the
    /// wire. Without it the socket stays open until the peer next sends:
    /// the [`Session`] whose drop would close the queue is held by the
    /// inbound drive, parked in [`Session::recv`] waiting for that frame.
    ///
    /// The tail is discarded, not drained: a ban, a protocol refusal, or
    /// `del_in_connections` has nothing queued that it needs delivered.
    /// A write the writer has already begun is cut off too
    /// ([`crate::write_capped`] selects on the close), so a peer that has
    /// stopped reading does not hold the socket open.
    pub fn discard(&self) {
        self.queue.discard();
    }
}

/// Decoded frames waiting on [`Session::recv`].
///
/// One frame: a slow caller stops the reader, and TCP pushes back on
/// the peer. A second slot would hide that stall.
pub const UNREAD_FRAMES: usize = 1;

/// Closes the queue when the connection task ends.
///
/// The caller may still hold the [`Session`]. Further sends then fail,
/// and a writer waiting for bytes — [`crate::write_capped`] or
/// [`ByteQueue::pop_blocking`] — wakes with [`crate::CloseReason::Local`].
pub struct QueueHold {
    queue: ByteQueue,
}

impl QueueHold {
    /// Close the outbound end with the connector's cause. A later drop
    /// does not replace it.
    pub fn close_with(&self, cause: CloseCause) {
        self.queue.close_named(cause);
    }
}

impl Drop for QueueHold {
    fn drop(&mut self) {
        self.queue.close();
    }
}

/// The caller's end of one connection.
pub struct Session {
    inbound: mpsc::Receiver<Vec<u8>>,
    queue: ByteQueue,
    /// The end [`InboundEnd::close`] stored. Read after [`Self::recv`]
    /// returns `None`.
    end: Arc<Mutex<Option<DialEnd>>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.queue.close();
    }
}

impl Session {
    /// The next frame the connector decoded. `None` means the inbound end
    /// closed. [`Self::close_end`] is the end the connector stored.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.inbound.recv().await
    }

    /// [`Self::recv`] for a thread that is not a task.
    #[must_use]
    pub fn recv_blocking(&mut self) -> Option<Vec<u8>> {
        self.inbound.blocking_recv()
    }

    /// The end that closed this session, as the connector stamped it. A
    /// close that stored nothing is this node's own close after the
    /// channel.
    #[must_use]
    pub fn close_end(&self) -> DialEnd {
        self.stored_end()
            .unwrap_or_else(DialEnd::local_close_after_channel)
    }

    /// [`Self::close_end`]'s D12 cause: [`shekyl_transport_layer::CloseKind::PeerClosed`] only when
    /// the connector saw end-of-file and stored that end, and
    /// [`shekyl_transport_layer::CloseKind::LocalClose`] when nothing was stored.
    #[must_use]
    pub fn close_cause(&self) -> CloseCause {
        self.close_end().cause()
    }

    /// The end the connector stored when it closed the inbound end, if it
    /// has: a peer that closed is seen without reading the frames still
    /// queued. `None` while the inbound end is open, and after a close that
    /// stored nothing.
    #[must_use]
    pub fn stored_end(&self) -> Option<DialEnd> {
        *self.end.lock().expect("inbound end")
    }

    /// [`Self::stored_end`]'s D12 cause.
    #[must_use]
    pub fn stored_cause(&self) -> Option<CloseCause> {
        self.stored_end().map(DialEnd::cause)
    }

    /// A send handle that does not close the queue when dropped.
    #[must_use]
    pub fn send_half(&self) -> SendHalf {
        SendHalf {
            queue: self.queue.clone(),
        }
    }

    /// [`SendHalf::try_send`] on this session's queue.
    ///
    /// # Errors
    ///
    /// As [`SendHalf::try_send`].
    pub fn try_send(&self, lane: Lane, bytes: Vec<u8>) -> Result<(), PushError> {
        self.send_half().try_send(lane, bytes)
    }
}

/// The pieces of one connection. [`Self::open`] is the only constructor,
/// so the session, the writer, and the hold share one queue.
pub struct StreamEnds {
    /// What the connector hands the caller.
    pub session: Session,
    /// A clone that does not close the queue on drop. The writer holds it.
    pub writer_queue: ByteQueue,
    /// Drop this when the connection task ends.
    pub hold: QueueHold,
    /// The reader sends decoded frames here. [`InboundEnd::close`] records
    /// how the session ended, before the last sender is dropped.
    pub inbound: InboundEnd,
}

impl StreamEnds {
    /// `room` is the outbound cap, a lane at a time.
    #[must_use]
    pub fn open(room: QueueRoom) -> Self {
        let queue = ByteQueue::new(room);
        let (tx, inbound_rx) = mpsc::channel(UNREAD_FRAMES);
        let end = Arc::new(Mutex::new(None));
        let session = Session {
            inbound: inbound_rx,
            queue: queue.clone(),
            end: Arc::clone(&end),
        };
        Self {
            session,
            writer_queue: queue.clone(),
            hold: QueueHold { queue },
            inbound: InboundEnd { tx, end },
        }
    }
}
