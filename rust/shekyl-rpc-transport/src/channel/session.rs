// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One HTTP connection over one record stream.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_stream::{RecordStream, SubmissionMark};
use shekyl_rpc_types::method::RpcMethod;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{oneshot, watch, OwnedSemaphorePermit};

use super::handshake::Opened;
use super::ChannelFault;

/// One HTTP connection over one record stream (§13, RT-W11's client
/// contracts): hyper's `client::conn::http1`, never a pooled client.
pub struct Session {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    /// Dropped with the session, which closes it: the task driving the
    /// connection then ends its side and reads until the node has closed
    /// its end ([`drive`]). A request still on it is abandoned.
    _close: oneshot::Sender<()>,
    /// The pool's place this session takes while it is lent or closing
    /// ([`Place`]).
    place: Place,
    /// Ends when the task driving the connection drops its half
    /// ([`unless_ended`]).
    connection_end: ConnectionEnd,
    mark: SubmissionMark,
    ceiling: GrantSet,
    granted: GrantSet,
    /// The daemon has opened this session's first record. A session that
    /// will sit idle must send one (`version`) before it is parked; a
    /// session whose caller sends at once uses that request as the record.
    confirmed: bool,
}

/// The session's half of the connection task's lifetime. [`ConnectionEnd::wait`]
/// completes when the task drops [`ConnectionHeld`], as hyper's connection
/// ends or the session closes, and before the task reads the stream to the
/// node's close. The task drops it as well when the task itself is dropped.
/// A response the connection already delivered is taken first
/// ([`unless_ended`]).
///
/// The watch sender lives here, and the receiver with the task. `closed`
/// waits until every receiver is gone, which is the task's half. A fresh
/// receiver's `changed` completes at once on the value it was created with,
/// so that future cannot mean "the task ended".
struct ConnectionEnd {
    waiter: watch::Sender<()>,
}

/// The task's half. Dropping it is the connection ending.
struct ConnectionHeld {
    _receiver: watch::Receiver<()>,
}

impl ConnectionEnd {
    fn hold() -> (Self, ConnectionHeld) {
        let (waiter, receiver) = watch::channel(());
        (
            Self { waiter },
            ConnectionHeld {
                _receiver: receiver,
            },
        )
    }

    /// Completes once the task has dropped its half. Cancel-safe: dropping
    /// the future leaves the sender as it was.
    fn wait(&self) -> impl Future<Output = ()> + '_ {
        self.waiter.closed()
    }
}

/// A pool's permit for one of the node's sessions for this key, and where
/// it goes if it is lost ([`LostPlaces`]).
pub(super) struct Slot {
    permit: OwnedSemaphorePermit,
    lost: LostPlaces,
}

impl Slot {
    pub(super) fn new(permit: OwnedSemaphorePermit, lost: &LostPlaces) -> Self {
        Self {
            permit,
            lost: lost.clone(),
        }
    }

    /// Free the permit once the node has closed its end; keep it from the
    /// pool when the connection's task ended before that.
    fn settle(self, end: End) {
        match end {
            End::NodeClosed => drop(self.permit),
            End::TaskGone => self.lost.keep(self.permit),
        }
    }
}

/// Permits whose connection's task ended before the node closed its end,
/// as when the task's runtime shut down. The node may still count those
/// sessions, so their places stay taken until the pool is renewed
/// (`Pool::renew`), rather than being freed early.
#[derive(Clone, Default)]
pub(super) struct LostPlaces(Arc<Mutex<Vec<OwnedSemaphorePermit>>>);

impl LostPlaces {
    fn permits(&self) -> MutexGuard<'_, Vec<OwnedSemaphorePermit>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keep(&self, permit: OwnedSemaphorePermit) {
        self.permits().push(permit);
    }

    /// How many places are lost.
    pub(super) fn count(&self) -> usize {
        self.permits().len()
    }

    /// Give every lost place back to the pool.
    pub(super) fn restore(&self) {
        let restored = std::mem::take(&mut *self.permits());
        drop(restored);
    }
}

/// How a connection's task ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// The node closed its end: it no longer counts the session.
    NodeClosed,
    /// The task was dropped first, with its runtime: the node may still
    /// count the session.
    TaskGone,
}

/// A session's place: the pool's permit while the session is lent or
/// closing ([`Session::take_place`]), shared by the session and the task
/// driving its connection. The place is freed only once the node has
/// closed its end of the connection, never when the session is dropped and
/// never on a timer of the client's: the node counts the session until
/// then. A task dropped before that, with its runtime, loses the place to
/// the pool until it is renewed ([`LostPlaces`]).
#[derive(Clone)]
struct Place(Arc<Mutex<PlaceState>>);

enum PlaceState {
    /// The connection is open, or closing: the permit, while the session
    /// holds one.
    Open(Option<Slot>),
    /// The connection's task has ended: a permit given now is settled at
    /// once.
    Ended(End),
}

impl Default for Place {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(PlaceState::Open(None))))
    }
}

impl Place {
    fn state(&self) -> MutexGuard<'_, PlaceState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&self, slot: Slot) {
        match &mut *self.state() {
            PlaceState::Open(held) => *held = Some(slot),
            PlaceState::Ended(end) => slot.settle(*end),
        }
    }

    fn leave(&self) -> Option<Slot> {
        match &mut *self.state() {
            PlaceState::Open(held) => held.take(),
            PlaceState::Ended(_) => None,
        }
    }

    fn end(&self, end: End) {
        let was = std::mem::replace(&mut *self.state(), PlaceState::Ended(end));
        if let PlaceState::Open(Some(slot)) = was {
            slot.settle(end);
        }
    }
}

/// The task's hold on its session's place, settled as the task ends: the
/// node's close when the task has read it, otherwise [`End::TaskGone`].
struct Draining {
    place: Place,
    end: End,
}

impl Drop for Draining {
    fn drop(&mut self) {
        self.place.end(self.end);
    }
}

/// How much of a closed session's transport one read discards.
const DISCARD_CHUNK: usize = 4096;

/// Drive `connection` until it ends or its session is closed (`close`).
/// Then end this side, and read the transport until the node has closed
/// its end, which is the only point at which the session's place is freed.
///
/// The node holds a session until it has answered the message in flight:
/// it reads nothing more until then (`OneMessage`), so it sees the close
/// only after its answer, which is read here and discarded. The read is
/// the raw transport's, with no stall or idle limit of the record stream's,
/// so no client timer frees the place first. It ends at the node's close,
/// as the transport reports it (an end of stream or a reset), or when the
/// transport itself gives the connection up.
async fn drive<S>(
    mut connection: hyper::client::conn::http1::Connection<TokioIo<RecordStream<S>>, Full<Bytes>>,
    held: ConnectionHeld,
    close: oneshot::Receiver<()>,
    mut draining: Draining,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::select! {
        ended = std::future::poll_fn(|cx| connection.poll_without_shutdown(cx)) => {
            if let Err(error) = ended {
                tracing::debug!("channel session ended: {error}");
            }
        }
        _closed = close => {}
    }
    // A response hyper delivered is already there for the biased select.
    drop(held);
    let mut stream = connection.into_parts().io.into_inner();
    // The close record, then the transport's write side. A stream that
    // cannot send its close still ends the transport's write side, so the
    // node reads an end either way.
    let shut = stream.shutdown().await;
    let mut transport = stream.into_transport();
    if let Err(error) = shut {
        tracing::debug!("channel session's close was not sent: {error}");
        if let Err(error) = transport.shutdown().await {
            tracing::debug!("channel session's transport did not shut down: {error}");
        }
    }
    let mut discard = [0_u8; DISCARD_CHUNK];
    while let Ok(read) = transport.read(&mut discard).await {
        if read == 0 {
            break;
        }
    }
    draining.end = End::NodeClosed;
}

/// `response`, or `None` once the task driving the connection has ended,
/// when no response can come. hyper can report a connection ready as it
/// shuts down, and a request sent in that moment is then never answered: on
/// a session idle for up to an hour, the call would wait that long. A
/// response already here is taken first, so a delivered answer is not lost
/// to a connection that ends in the same poll.
async fn unless_ended<F: Future>(response: F, end: &ConnectionEnd) -> Option<F::Output> {
    tokio::select! {
        biased;
        output = response => Some(output),
        () = end.wait() => None,
    }
}

/// Whether a JSON-RPC body calls `tx_submit`: the one method whose message
/// is padded to the submission's fixed size (RT-O28).
#[must_use]
pub fn is_submission(body: &[u8]) -> bool {
    use shekyl_rpc_types::method::RpcMethod;
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|request| {
            request
                .get("method")
                .and_then(serde_json::Value::as_str)
                .map(|method| method == shekyl_rpc_types::wire::TxSubmit::NAME)
        })
        .unwrap_or(false)
}

impl Session {
    /// Start HTTP over `opened`. The first record is not sent here: the
    /// daemon finishes the handshake, and starts the session's idle, only
    /// when that record arrives (`RPC_CHANNEL.md` §4.3). A caller that
    /// sends at once uses its request as the record. A caller that parks
    /// the session sends one first, with [`Self::confirm`].
    ///
    /// `idle` is how long the session may wait between records before the
    /// stream closes it; `None` keeps the stream's own limit.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::Closed`] when hyper cannot start on the stream.
    pub async fn start<S>(opened: Opened<S>, idle: Option<Duration>) -> Result<Self, ChannelFault>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Opened {
            mut stream,
            ceiling,
            granted,
        } = opened;
        if let Some(idle) = idle {
            stream.set_idle(idle);
        }
        let mark = stream.submission_mark();
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| ChannelFault::Closed)?;
        let place = Place::default();
        let (connection_end, held) = ConnectionEnd::hold();
        let (close, closed) = oneshot::channel();
        let draining = Draining {
            place: place.clone(),
            end: End::TaskGone,
        };
        drop(tokio::spawn(drive(connection, held, closed, draining)));
        Ok(Self {
            sender,
            _close: close,
            place,
            connection_end,
            mark,
            ceiling,
            granted,
            confirmed: false,
        })
    }

    /// Send the first record when this session would otherwise sit idle.
    ///
    /// The record is `version`, which every admitted key may call. A
    /// session that has already sent is left as it is. The daemon closes a
    /// session that never sends one, at the handshake deadline, so a parked
    /// session would be opened again forever.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::Closed`] when the node drops the session before
    /// `version` is answered. [`ChannelFault::SessionCap`] when that answer
    /// is `bound.sessions`: the session was not admitted.
    /// [`ChannelFault::Local`] when the request cannot be built.
    pub async fn confirm(&mut self) -> Result<(), ChannelFault> {
        if self.confirmed {
            return Ok(());
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": "1",
            "method": shekyl_rpc_types::wire::Version::NAME,
            "params": {}
        }))
        .map_err(|error| ChannelFault::Local(error.to_string()))?;
        // A close before any answer is `Closed`. A `bound.sessions` answer
        // means this session was not admitted. Any other answer, including
        // a method refusal, means the node admitted the session.
        let response = self
            .post(shekyl_rpc_types::endpoint::JSON_RPC_ROUTE, body)
            .await?;
        admission(&response)?;
        self.confirmed = true;
        Ok(())
    }

    /// This client's ceiling on the daemon.
    #[must_use]
    pub fn ceiling(&self) -> GrantSet {
        self.ceiling
    }

    /// What this session holds.
    #[must_use]
    pub fn granted(&self) -> GrantSet {
        self.granted
    }

    /// Whether the daemon has closed the session.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Take `slot` as this session's place ([`Place`]): it is freed when
    /// [`Self::leave_place`] returns it, or else once the node has closed its
    /// end of this session's connection.
    pub(super) fn take_place(&self, slot: Slot) {
        self.place.take(slot);
    }

    /// The place this session took, given up as the session goes idle,
    /// where the pool counts it without a permit.
    pub(super) fn leave_place(&self) -> Option<Slot> {
        self.place.leave()
    }

    /// Send one request, its body whole, and read its whole response. A
    /// body that calls `tx_submit` is sent with the submission mark armed,
    /// as one complete body (`Full`); the session carries nothing else
    /// until the response.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::Closed`] when the session ends under the request.
    pub async fn send(
        &mut self,
        request: hyper::Request<Bytes>,
    ) -> Result<hyper::Response<Bytes>, ChannelFault> {
        self.sender
            .ready()
            .await
            .map_err(|_| ChannelFault::Closed)?;
        if request.method() == hyper::Method::POST && is_submission(request.body()) {
            self.mark.arm();
        }
        let response = unless_ended(
            self.sender.send_request(request.map(Full::new)),
            &self.connection_end,
        )
        .await
        .ok_or(ChannelFault::Closed)?
        .map_err(|_| ChannelFault::Closed)?;
        let (parts, body) = response.into_parts();
        let body = body
            .collect()
            .await
            .map_err(|_| ChannelFault::Closed)?
            .to_bytes();
        // The first record has been opened. A session-cap refusal is not
        // admission: the node closed this connection, and a later confirm
        // must not treat the session as established.
        if admission(&body).is_ok() {
            self.confirmed = true;
        }
        Ok(hyper::Response::from_parts(parts, body))
    }

    /// POST `body` to `route` and return the response's body.
    ///
    /// `route` is relative, with no leading slash, and is sent as `/{route}`:
    /// the join every transport makes ([`shekyl_rpc_client::Rpc::post`]), so
    /// a path passed as a route is `//json_rpc` on this leg as on the others.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::Closed`] when the session ends under the request.
    pub async fn post(&mut self, route: &str, body: Vec<u8>) -> Result<Vec<u8>, ChannelFault> {
        let request = hyper::Request::post(format!("/{route}"))
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .header(hyper::header::HOST, "localhost")
            .body(Bytes::from(body))
            .map_err(|e| ChannelFault::Local(e.to_string()))?;
        Ok(self.send(request).await?.into_body().to_vec())
    }
}

/// The diagnostic a session past its key's cap carries (`IG-Q79`). The
/// daemon spells it `methods::codes::BOUND_SESSIONS`; this is that spelling
/// on the wire.
const BOUND_SESSIONS: &str = "bound.sessions";

/// Whether `body` shows the node admitted the session.
///
/// `bound.sessions` is the one refusal that means it did not: the first
/// request was answered and the connection closed. A result, and every
/// other method refusal, means the session is in the node's index.
fn admission(body: &[u8]) -> Result<(), ChannelFault> {
    let code = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("error")?
                .get("data")?
                .get("code")?
                .as_str()
                .map(str::to_owned)
        });
    if code.as_deref() == Some(BOUND_SESSIONS) {
        Err(ChannelFault::SessionCap)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request left on a dead connection must end inside this. The idle
    /// it replaces is an hour.
    const DEAD_CONNECTION_BOUND: Duration = Duration::from_secs(60);

    /// A request ends when its connection does, rather than waiting for a
    /// response nothing will send, and not before the connection does.
    /// Once ended, it stays ended. Red edit: drop the `end.wait()` branch
    /// in `unless_ended`, and this waits out its limit.
    #[tokio::test]
    async fn a_request_ends_when_its_connection_does() {
        let (end, held) = ConnectionEnd::hold();
        let mut waiting = std::pin::pin!(unless_ended(std::future::pending::<u8>(), &end));
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("the request ended before its connection"),
            () = tokio::task::yield_now() => {}
        }
        drop(held);
        let got = tokio::time::timeout(DEAD_CONNECTION_BOUND, waiting).await;
        assert_eq!(got.expect("the request ended with its connection"), None);
        assert_eq!(unless_ended(std::future::pending::<u8>(), &end).await, None);
    }

    /// A response that has arrived is kept when the connection has ended
    /// too. Red edit: drop `biased` in `unless_ended`, and it is lost.
    #[tokio::test]
    async fn a_response_already_here_outlives_its_connection() {
        let (end, held) = ConnectionEnd::hold();
        drop(held);
        assert_eq!(unless_ended(std::future::ready(7_u8), &end).await, Some(7));
    }

    /// A place is freed only once the node has closed its end, whichever
    /// comes first of the place arriving and the connection ending. A task
    /// that ends any other way loses the place until the pool restores it.
    /// A place the session leaves is the pool's, whatever the task does
    /// next. Red edits: settle [`End::TaskGone`] as the node's close in
    /// `Slot::settle` (a dropped task frees its place); store the slot in an
    /// ended place in `Place::take` (a place given after the end is never
    /// settled, and frees only when the last holder drops it).
    #[test]
    fn a_place_is_freed_only_once_the_node_has_closed_its_end() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let lost = LostPlaces::default();
        let slot = || {
            Slot::new(
                Arc::clone(&slots)
                    .try_acquire_owned()
                    .expect("the place is free"),
                &lost,
            )
        };
        let free = || slots.available_permits() == 1;

        // The place arrives, then the node closes.
        let place = Place::default();
        place.take(slot());
        assert!(!free(), "the connection is open");
        place.end(End::NodeClosed);
        assert!(free(), "the node has closed its end");

        // The node has closed before the place arrives: freed at once,
        // while the session still holds the place.
        let place = Place::default();
        place.end(End::NodeClosed);
        place.take(slot());
        assert!(free(), "the node had already closed its end");
        drop(place);

        // The task is dropped holding the place: lost until restored.
        let place = Place::default();
        place.take(slot());
        place.end(End::TaskGone);
        assert!(!free(), "a dropped task's place is not freed");
        assert_eq!(lost.count(), 1);
        drop(place);
        assert!(!free(), "nor when the session goes too");
        lost.restore();
        assert!(free() && lost.count() == 0, "the pool restores it");

        // The task was dropped before the place arrived: lost the same.
        let place = Place::default();
        place.end(End::TaskGone);
        place.take(slot());
        assert!(!free() && lost.count() == 1);
        lost.restore();

        // A place the session leaves is the pool's to free.
        let place = Place::default();
        place.take(slot());
        let left = place.leave().expect("the place");
        place.end(End::TaskGone);
        assert_eq!(lost.count(), 0, "the task had no place to lose");
        drop(left);
        assert!(free());
        assert!(
            place.leave().is_none(),
            "an ended place has nothing to leave"
        );
    }

    /// The task's hold settles as the task ends: a task dropped before it
    /// read the node's close loses the place. Red edit: give `Draining` the
    /// end `End::NodeClosed` in `Session::start`, and it is freed.
    #[test]
    fn a_task_dropped_before_the_close_loses_its_place() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let lost = LostPlaces::default();
        let place = Place::default();
        place.take(Slot::new(
            Arc::clone(&slots).try_acquire_owned().expect("free"),
            &lost,
        ));
        drop(Draining {
            place: place.clone(),
            end: End::TaskGone,
        });
        assert_eq!((slots.available_permits(), lost.count()), (0, 1));
    }

    /// A `tx_submit` body is a submission; another method, or a body that
    /// is not JSON-RPC, is not. Red edit: compare against `"tx_relay"` in
    /// `is_submission`, and a submission goes unpadded.
    #[test]
    fn a_submission_is_known_by_its_method() {
        assert!(is_submission(
            br#"{"jsonrpc":"2.0","id":1,"method":"tx_submit","params":{"body":"aa"}}"#
        ));
        assert!(!is_submission(
            br#"{"jsonrpc":"2.0","id":1,"method":"tx_relay","params":{}}"#
        ));
        assert!(!is_submission(b"not json"));
    }

    /// `bound.sessions` is not admission. Another refusal, and a result,
    /// are. Red edit: treat every error object as success in `admission`,
    /// and the cap refusal confirms the session.
    #[test]
    fn a_session_cap_refusal_is_not_admission() {
        let cap = br#"{"jsonrpc":"2.0","id":"1","error":{"code":-32003,"message":"over","data":{"code":"bound.sessions"}}}"#;
        assert_eq!(admission(cap), Err(ChannelFault::SessionCap));
        let unready = br#"{"jsonrpc":"2.0","id":"1","error":{"code":-32001,"message":"not ready","data":{"code":"daemon.unready"}}}"#;
        assert!(admission(unready).is_ok());
        assert!(admission(br#"{"jsonrpc":"2.0","id":"1","result":{"version":1}}"#).is_ok());
    }
}
