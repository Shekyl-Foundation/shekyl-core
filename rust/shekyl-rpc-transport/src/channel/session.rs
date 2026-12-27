// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One HTTP connection over one record stream.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_stream::{RecordStream, SilenceMark, SubmissionMark};
use shekyl_rpc_types::method::RpcMethod;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{oneshot, watch};

use super::handshake::Opened;
use super::leg::EndWrites;
use super::ChannelFault;
use crate::reply_bound::Bounded;
use crate::ReplyBound;

/// One HTTP connection over one record stream (§13, RT-W11's client
/// contracts): hyper's `client::conn::http1`, never a pooled client.
///
/// A session is a handle. The connection itself belongs to the task that
/// drives it (`Connection::drive`), and dropping the session is the one
/// way to close it.
pub struct Session {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    /// Dropped with the session, which tells the connection's task to
    /// close: it ends its side and reads until the node has closed its
    /// end. A request still on the session is abandoned.
    _close: oneshot::Sender<()>,
    /// Ends when the task driving the connection drops its half
    /// ([`unless_ended`]).
    connection_end: ConnectionEnd,
    mark: SubmissionMark,
    /// Whether the stream ended this session at its limit on silence.
    silence: SilenceMark,
    ceiling: GrantSet,
    granted: GrantSet,
    /// The daemon has opened this session's first record. A session that
    /// will sit idle must send one (`version`) before it is parked; a
    /// session whose caller sends at once uses that request as the record.
    confirmed: bool,
}

/// The session's half of the connection task's lifetime. [`ConnectionEnd::wait`]
/// completes when the task drops [`ConnectionHeld`], as hyper's connection
/// ends or the session is dropped, and before the task reads the transport
/// to the node's close. The task drops it as well when the task itself is
/// dropped.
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

/// The connection's task's side of a [`Session`]: the HTTP connection, and
/// the two signals the task shares with the session.
pub(super) struct Connection<S>
where
    S: AsyncRead + AsyncWrite + EndWrites + Unpin,
{
    http: hyper::client::conn::http1::Connection<TokioIo<RecordStream<S>>, Full<Bytes>>,
    held: ConnectionHeld,
    /// Completes when the session is dropped.
    close: oneshot::Receiver<()>,
}

/// How much of a closed session's transport one read discards.
const DISCARD_CHUNK: usize = 4096;

impl<S> Connection<S>
where
    S: AsyncRead + AsyncWrite + EndWrites + Unpin + Send + 'static,
{
    /// Drive the connection until it ends or its session is dropped. Then
    /// say the session's end, and read the transport until the node has
    /// closed its end. This returns only then, save on the one kind of
    /// transport named below: its caller holds whatever counts the
    /// connection (a pool's permit) across the whole call.
    ///
    /// The end is the record stream's close record. The node sees it while
    /// it answers. A call its method marks as ending with its caller is
    /// dropped there, and the node closes. Any other call runs to its end,
    /// and the node holds the session until it has answered; that answer is
    /// read here and discarded. The transport is not half-closed after the
    /// record: through Tor that would end the stream both ways before the
    /// node's answer.
    ///
    /// A stream that has failed (the node's own fault, a stall, its idle)
    /// cannot send the record. The transport's writing side is ended
    /// instead ([`EndWrites`]), which the node reads as the close. A proxy
    /// with no half-close then ends the stream both ways, and a transport
    /// that cannot end one side is dropped: on those two, a failed stream's
    /// connection ends here while the node may still be answering. That is
    /// the transport's limit, and no timer of the wallet's.
    ///
    /// The read is the raw transport's, with no stall or idle limit of the
    /// record stream's, so no client timer ends it. It ends at the node's
    /// close, as the transport reports it (an end of stream or a reset),
    /// or when the transport gives a dead path up (`leg::DEAD_PATH`).
    pub(super) async fn drive(self) {
        let Self {
            mut http,
            held,
            close,
        } = self;
        tokio::select! {
            ended = std::future::poll_fn(|cx| http.poll_without_shutdown(cx)) => {
                if let Err(error) = ended {
                    tracing::debug!("channel session ended: {error}");
                }
            }
            // The session was dropped. Either way the receiver completes.
            _dropped = close => {}
        }
        // hyper's half of the session goes with `into_parts`, so a call
        // that wakes at `held` reads the session as closed. A response
        // hyper delivered is already there for the biased select.
        let mut stream = http.into_parts().io.into_inner();
        drop(held);
        // The close record. A leg's transport is not half-closed after it
        // (`LegStream`'s shutdown): the record is the session's end, and
        // the node's close is read on the same transport.
        let closed = stream.shutdown().await;
        let mut transport = stream.into_transport();
        if let Err(error) = closed {
            tracing::debug!("channel session's close record was not sent: {error}");
            let ended =
                std::future::poll_fn(|cx| Pin::new(&mut transport).poll_end_writes(cx)).await;
            if let Err(error) = ended {
                tracing::debug!("channel session's transport was dropped to close it: {error}");
                return;
            }
        }
        let mut discard = [0_u8; DISCARD_CHUNK];
        while let Ok(read) = transport.read(&mut discard).await {
            if read == 0 {
                break;
            }
        }
    }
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
    /// HTTP over `opened`: the session, and its connection for a task to
    /// drive. The first record is not sent here: the daemon finishes the
    /// handshake, and starts the session's idle, only when that record
    /// arrives (`RPC_CHANNEL.md` §4.3). A caller that sends at once uses
    /// its request as the record. A caller that parks the session sends
    /// one first, with [`Self::confirm`].
    ///
    /// `idle` is how long the session may wait between records before the
    /// stream closes it; `None` keeps the stream's own limit.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::Closed`] when hyper cannot start on the stream.
    pub(super) async fn over<S>(
        opened: Opened<S>,
        idle: Option<Duration>,
    ) -> Result<(Self, Connection<S>), ChannelFault>
    where
        S: AsyncRead + AsyncWrite + EndWrites + Unpin + Send + 'static,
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
        let silence = stream.silence_mark();
        let (sender, http) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| ChannelFault::Closed)?;
        let (connection_end, held) = ConnectionEnd::hold();
        let (close, closed) = oneshot::channel();
        Ok((
            Self {
                sender,
                _close: close,
                connection_end,
                mark,
                silence,
                ceiling,
                granted,
                confirmed: false,
            },
            Connection {
                http,
                held,
                close: closed,
            },
        ))
    }

    /// A session with no pool, its connection driven on the runtime that
    /// starts it: a test's own initiator. A program's sessions are a
    /// pool's (`Pool::lend`), whose connections run on the pool's runtime
    /// and are counted by it.
    ///
    /// # Errors
    ///
    /// As [`Self::over`].
    #[cfg(any(test, feature = "test-override"))]
    pub async fn start<S>(opened: Opened<S>, idle: Option<Duration>) -> Result<Self, ChannelFault>
    where
        S: AsyncRead + AsyncWrite + EndWrites + Unpin + Send + 'static,
    {
        let (session, connection) = Self::over(opened, idle).await?;
        drop(tokio::spawn(connection.drive()));
        Ok(session)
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
    /// [`ChannelFault::Budget`] when it is not answered inside `within`.
    /// [`ChannelFault::PastBound`] when the answer runs past the bound any
    /// answer to `version` has, its refusal included: the session still
    /// owes the rest of the body, and its holder drops it.
    /// [`ChannelFault::Local`] when the request cannot be built.
    pub async fn confirm(&mut self, within: Duration) -> Result<(), ChannelFault> {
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
        let bound = ReplyBound::of::<shekyl_rpc_types::wire::Version>()
            .ok_or_else(|| ChannelFault::Local("version states no reply bound".to_owned()))?;
        let response = match self.post_within(body, within, Some(bound)).await? {
            Bounded::Within(response) => response,
            Bounded::Over(bound) => return Err(ChannelFault::PastBound(bound)),
        };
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

    /// Send one request, its body whole, and read its whole response
    /// inside `within`. A body that calls `tx_submit` is sent with the
    /// submission mark armed, as one complete body (`Full`); the session
    /// carries nothing else until the response.
    ///
    /// Every request a session carries goes through here, so none is sent
    /// without a limit (`RPC_CHANNEL.md` `RT-O39`). A session whose limit
    /// ran out still owes an answer and cannot carry another request: its
    /// holder drops it.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::Closed`] when the session ends under the request.
    /// [`ChannelFault::Silent`] when this side ended it because the node
    /// sent nothing for `PROGRESS_MISSED`.
    /// [`ChannelFault::Budget`] when the response is not whole inside
    /// `within`.
    pub async fn send(
        &mut self,
        request: hyper::Request<Bytes>,
        within: Duration,
    ) -> Result<hyper::Response<Bytes>, ChannelFault> {
        match self.send_within(request, within, None).await? {
            Bounded::Within(response) => Ok(response),
            // No bound was asked, and a reply read with none is never over
            // one; the arm is the type's, not a path.
            Bounded::Over(bound) => Err(ChannelFault::Local(bound.exceeded().to_string())),
        }
    }

    /// [`Self::send`] with the response's body read no further than
    /// `bound`. A session whose reply passed it still owes the rest of the
    /// body and cannot carry another request: its holder drops it.
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub(crate) async fn send_within(
        &mut self,
        request: hyper::Request<Bytes>,
        within: Duration,
        bound: Option<ReplyBound>,
    ) -> Result<Bounded<hyper::Response<Bytes>>, ChannelFault> {
        tokio::time::timeout(within, self.exchange(request, bound))
            .await
            .unwrap_or(Err(ChannelFault::Budget))
    }

    /// How a session that ended under a request ended. hyper reports every
    /// end as a closed connection; the stream says whether it was this
    /// side's own limit on silence.
    fn ended(&self) -> ChannelFault {
        if self.silence.fell_silent() {
            ChannelFault::Silent
        } else {
            ChannelFault::Closed
        }
    }

    /// [`Self::send`]'s exchange, which only it may call: the one place a
    /// request is written.
    async fn exchange(
        &mut self,
        request: hyper::Request<Bytes>,
        bound: Option<ReplyBound>,
    ) -> Result<Bounded<hyper::Response<Bytes>>, ChannelFault> {
        self.sender.ready().await.map_err(|_| self.ended())?;
        if request.method() == hyper::Method::POST && is_submission(request.body()) {
            self.mark.arm();
        }
        let response = unless_ended(
            self.sender.send_request(request.map(Full::new)),
            &self.connection_end,
        )
        .await
        .ok_or_else(|| self.ended())?
        .map_err(|_| self.ended())?;
        let (parts, body) = response.into_parts();
        let body = match bound {
            None => body.collect().await.map_err(|_| self.ended())?.to_bytes(),
            Some(bound) => match Limited::new(body, bound.get()).collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => {
                    return Ok(Bounded::Over(bound))
                }
                Err(_) => return Err(self.ended()),
            },
        };
        // The first record has been opened. A session-cap refusal is not
        // admission: the node closed this connection, and a later confirm
        // must not treat the session as established.
        if admission(&body).is_ok() {
            self.confirmed = true;
        }
        Ok(Bounded::Within(hyper::Response::from_parts(parts, body)))
    }

    /// POST `body` to the JSON-RPC path and return the response's body,
    /// inside `within`.
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub async fn post(&mut self, body: Vec<u8>, within: Duration) -> Result<Vec<u8>, ChannelFault> {
        let request = json_rpc_request(body)?;
        Ok(self.send(request, within).await?.into_body().to_vec())
    }

    /// [`Self::post`] with the reply read no further than `bound`
    /// ([`Self::send_within`]).
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub(crate) async fn post_within(
        &mut self,
        body: Vec<u8>,
        within: Duration,
        bound: Option<ReplyBound>,
    ) -> Result<Bounded<Vec<u8>>, ChannelFault> {
        let request = json_rpc_request(body)?;
        Ok(match self.send_within(request, within, bound).await? {
            Bounded::Within(response) => Bounded::Within(response.into_body().to_vec()),
            Bounded::Over(bound) => Bounded::Over(bound),
        })
    }
}

/// A POST of `body` to the JSON-RPC path.
fn json_rpc_request(body: Vec<u8>) -> Result<hyper::Request<Bytes>, ChannelFault> {
    hyper::Request::post(shekyl_rpc_types::endpoint::JSON_RPC_PATH)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(hyper::header::HOST, "localhost")
        .body(Bytes::from(body))
        .map_err(|e| ChannelFault::Local(e.to_string()))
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
        // Unbiased, `select!` picks a ready branch at random: repeated, the
        // red edit cannot pass by chance.
        for _ in 0..64 {
            assert_eq!(unless_ended(std::future::ready(7_u8), &end).await, Some(7));
        }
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
