// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The seam's recording host.
//!
//! Until zone bind, the socket is [`shekyl_clearnet::listen`]: the public
//! listener, not the connector's tests, so the channel is Noise. The bytes
//! on that session are what the seam delivers to the Levin handler. This
//! host does not link epee and does not open a second admission table.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use shekyl_clearnet::{listen, Config, Lane, Listener, PushError, QueueRoom, Session};
use shekyl_levin::{
    response, BucketReader, HandshakeRequest, PortableMap, ReceiveCaps, Received, COMMAND_HANDSHAKE,
};
use shekyl_peer_policy::InboundCeiling;
use shekyl_runtime::{runtime, RuntimeBudget, ThreadName};
use shekyl_timing_engine::{EngineService, MonotonicClock, Tick};
use shekyl_transport_layer::{CloseCause, ConnectorId, Sockets};

use crate::script::{
    host_caps, script, AfterHandshake, Script, READ_PAUSE, SEAM_NETWORK_ID, SEND_OVER_SETTLE,
    SEND_QUEUE_BYTES,
};
use crate::transcript::{End, Event, Role, Transcript, TranscriptVersion};
use crate::Error;

const HOST_ACCEPT_WAIT: Duration = Duration::from_secs(8);
const HOST_READ_WAIT: Duration = Duration::from_secs(8);
const HOST_SHUTDOWN: Duration = Duration::from_millis(50);
const HOST_ACCEPT_BACKOFF: Duration = Duration::from_millis(1);
const HOST_HANDSHAKE_NS: u64 = 5_000_000_000;
const HOST_WORKERS: usize = 2;
const HOST_BLOCKING: usize = 1;
const HOST_INBOUND_CEILING: u32 = 4;

/// One connection, then the host stops.
pub struct SeamHost {
    addr: SocketAddr,
    done: JoinHandle<Result<Transcript, Error>>,
}

impl SeamHost {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn finish(self) -> Result<Transcript, Error> {
        self.done
            .join()
            .map_err(|_| Error::new("seam host thread"))?
    }
}

/// What a send-over host waits for before the send its cap refuses. The
/// refusal drops the queue's tail, so an answer still queued is lost.
pub(crate) enum RefusalAfter {
    /// The peer, in this process, says it has read the answers.
    AnswersRead(Receiver<()>),
    /// The peer is another process: [`SEND_OVER_SETTLE`].
    Settle,
}

/// Bind on loopback and serve one seeded handshake to a peer in another
/// process.
pub fn serve_seam_once(seed: u64) -> Result<SeamHost, Error> {
    serve_seam(seed, RefusalAfter::Settle)
}

pub(crate) fn serve_seam(seed: u64, refusal: RefusalAfter) -> Result<SeamHost, Error> {
    let plan = script(seed)?;
    let engine = EngineService::start(MonotonicClock::new());
    let pool = runtime(
        RuntimeBudget {
            workers: nonzero(HOST_WORKERS)?,
            blocking: nonzero(HOST_BLOCKING)?,
        },
        &ThreadName::new("p2p-harness").map_err(|err| Error::new(err.to_string()))?,
    )?;
    let on_cause: Arc<dyn Fn(CloseCause) + Send + Sync> = Arc::new(|_| {});
    let mut listener = listen(
        pool,
        &engine.handle(),
        Sockets::new(),
        &Config {
            listen: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            column: ConnectorId::Clearnet.column(),
            network_id: SEAM_NETWORK_ID,
            ceiling: InboundCeiling::Bounded(HOST_INBOUND_CEILING),
            handshake_within: Tick::new(HOST_HANDSHAKE_NS),
            shutdown_timeout: HOST_SHUTDOWN,
            send_queue: QueueRoom {
                paced: SEND_QUEUE_BYTES,
                window: 0,
            },
            accept_backoff: HOST_ACCEPT_BACKOFF,
            on_cause,
        },
    )?;
    let addr = listener.local_addr();
    let done = std::thread::spawn(move || {
        let result = serve(&mut listener, seed, &plan, &refusal);
        listener.shutdown();
        drop(engine);
        result
    });
    Ok(SeamHost { addr, done })
}

fn serve(
    listener: &mut Listener<MonotonicClock>,
    seed: u64,
    plan: &Script,
    refusal: &RefusalAfter,
) -> Result<Transcript, Error> {
    let handle = listener.runtime_handle().clone();
    let mut session = handle.block_on(async {
        tokio::time::timeout(HOST_ACCEPT_WAIT, listener.sessions.recv())
            .await
            .map_err(|_| Error::new("seam host timed out"))?
            .ok_or_else(|| Error::new("seam host session closed"))
    })?;
    let mut reader = BucketReader::new();
    let mut delivered = Vec::new();
    let mut sent = Vec::new();
    let mut events = Vec::new();
    let mut end = End::Closed;
    let mut raised = false;
    // A frame can be larger than the pre-session ceiling. The suffix waits
    // here until the handshake parses and the ceiling lifts.
    let mut pending = Vec::new();
    loop {
        let framed = match read_one(
            &handle,
            &mut session,
            &mut reader,
            &mut delivered,
            &mut pending,
        ) {
            Read::Message(framed) => framed,
            Read::Closed => break,
            Read::Failed(err) => return Err(err),
        };
        if plan.version() == TranscriptVersion::V2 {
            events.push(Event::Read(framed.bytes.clone()));
        }
        match answer(&framed.received, &plan.invoke_reply) {
            Answer::Handshake(bytes) => {
                session
                    .try_send(Lane::Paced, bytes.clone())
                    .map_err(|_| Error::new("send refused"))?;
                sent.extend_from_slice(&bytes);
                if plan.version() == TranscriptVersion::V2 {
                    events.push(Event::Wrote(bytes));
                }
                end = End::Established;
                if !raised {
                    reader.complete_handshake(ReceiveCaps::new(host_caps()));
                    raised = true;
                }
                apply_after(&mut session, plan, refusal, &mut sent, &mut events)?;
            }
            Answer::EmptyInvoke(bytes) => {
                session
                    .try_send(Lane::Paced, bytes.clone())
                    .map_err(|_| Error::new("send refused"))?;
                sent.extend_from_slice(&bytes);
                if end != End::Established {
                    end = End::Refused;
                }
            }
            Answer::Notify => {
                if end != End::Established {
                    end = End::Refused;
                }
            }
        }
    }
    if sent.is_empty() {
        end = End::Closed;
    }
    Ok(Transcript {
        version: plan.version(),
        seed,
        role: Role::Host,
        sent,
        recv: delivered,
        end,
        events,
    })
}

fn apply_after(
    session: &mut Session,
    plan: &Script,
    refusal: &RefusalAfter,
    sent: &mut Vec<u8>,
    events: &mut Vec<Event>,
) -> Result<(), Error> {
    match plan.after {
        AfterHandshake::None => Ok(()),
        AfterHandshake::Follow => {
            let follow = plan
                .follow_bytes()
                .ok_or_else(|| Error::new("follow plan without bytes"))?;
            session
                .try_send(Lane::Paced, follow.clone())
                .map_err(|_| Error::new("send refused"))?;
            sent.extend_from_slice(&follow);
            Ok(())
        }
        AfterHandshake::SendOver => {
            match refusal {
                RefusalAfter::AnswersRead(read) => read
                    .recv_timeout(HOST_READ_WAIT)
                    .map_err(|_| Error::new("the peer never read the answers"))?,
                RefusalAfter::Settle => std::thread::sleep(SEND_OVER_SETTLE),
            }
            let over = vec![0u8; SEND_QUEUE_BYTES + 1];
            match session.try_send(Lane::Paced, over) {
                // The queue refuses it and closes nothing. This host then
                // closes, which is the script's end for the peer.
                Err(PushError::Full) => {
                    session.send_half().discard();
                    Ok(())
                }
                Ok(()) => Err(Error::new("oversize send was accepted")),
                Err(PushError::Closed) => Err(Error::new("oversize send: the queue is closed")),
            }
        }
        AfterHandshake::Pause => {
            if plan.version() == TranscriptVersion::V2 {
                events.push(Event::Stalled);
            }
            std::thread::sleep(READ_PAUSE);
            if plan.version() == TranscriptVersion::V2 {
                events.push(Event::Resumed);
            }
            Ok(())
        }
    }
}

enum Read {
    Message(Framed),
    Closed,
    Failed(Error),
}

struct Framed {
    received: Received,
    bytes: Vec<u8>,
}

enum Answer {
    Handshake(Vec<u8>),
    EmptyInvoke(Vec<u8>),
    Notify,
}

fn read_one(
    handle: &tokio::runtime::Handle,
    session: &mut Session,
    reader: &mut BucketReader,
    raw: &mut Vec<u8>,
    pending: &mut Vec<u8>,
) -> Read {
    let start = raw.len();
    loop {
        match reader.next_message() {
            Ok(Some(received)) => {
                return Read::Message(Framed {
                    received,
                    bytes: raw[start..].to_vec(),
                })
            }
            Ok(None) => {}
            Err(err) => return Read::Failed(Error::from(err)),
        }
        if pending.is_empty() {
            let waited: Result<Option<Vec<u8>>, tokio::time::error::Elapsed> = handle
                .block_on(async { tokio::time::timeout(HOST_READ_WAIT, session.recv()).await });
            match waited {
                Err(_) => return Read::Failed(Error::new("seam host read timed out")),
                Ok(None) => return Read::Closed,
                Ok(Some(chunk)) => {
                    raw.extend_from_slice(&chunk);
                    pending.extend_from_slice(&chunk);
                }
            }
        }
        if let Err(err) = reader.feed_pending(pending) {
            return Read::Failed(Error::from(err));
        }
    }
}

fn answer(received: &Received, invoke_reply: &[u8]) -> Answer {
    match received {
        Received::Request { command, payload }
            if *command == COMMAND_HANDSHAKE && HandshakeRequest::load(payload).is_ok() =>
        {
            Answer::Handshake(invoke_reply.to_vec())
        }
        Received::Request { command, .. } => Answer::EmptyInvoke(response(*command, &[])),
        Received::Notification { .. } | Received::Response { .. } => Answer::Notify,
    }
}

fn nonzero(n: usize) -> Result<NonZeroUsize, Error> {
    NonZeroUsize::new(n).ok_or_else(|| Error::new("zero workers"))
}
