// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The channel listener (`rpc-listen`; `RPC_CHANNEL.md` §4, §6.2, §7).
//!
//! Each accepted connection is admitted through the daemon's one connection
//! tracker, then runs the handshake under its deadlines from the instant
//! `accept` returned: message 1 whole within [`MESSAGE1_DEADLINE`], the
//! client's first record opened within [`HANDSHAKE_DEADLINE`]. Message 1 is
//! paid for from the daemon's one handshake budget, and an empty budget is
//! answered busy. After message 3 the claimed fingerprint is looked up: an
//! unenrolled client gets no message 4 and the connection closes (§4.5);
//! an admitted one gets its ceiling in message 4 (RT-O30, RT-O31). The
//! first record authenticates the client against both primitives; only
//! then is the request read, clamped to the ceiling, and the session
//! registered under the index's lock. The record stream then carries HTTP
//! into the router, every request stamped with the connection's authority
//! and its [`ChannelCall`] (RT-O32).
//!
//! The client of a handshake that fails is told little or nothing, so the
//! diagnosis is in this node's log (§4.5). A message 1 that is not accepted
//! is one line with every cause in it: which check refused it is said
//! nowhere (§4.3). What a sender can repeat at will is written at most once
//! a minute for one address (`repeats`).
//!
//! **A stop waits for every connection**, as a plaintext listener's does:
//! each connection task holds the stop's receiver, and [`serve`] returns
//! only when the last one has dropped it, so the runtime is never dropped
//! under a handler still draining. A session is shut down gracefully; a
//! connection still in its handshake ends at once rather than holding the
//! stop for its deadline.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use shekyl_noise::ClassedOpener;
use shekyl_rpc_channel::deadline::{HANDSHAKE_DEADLINE, MESSAGE1_DEADLINE};
use shekyl_rpc_channel::handshake::{
    AuthenticatedSession, Daemon, Message1Admission, MESSAGE1_WIRE_LEN, MESSAGE3_LEN,
};
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_stream::{class_table, RecordStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use shekyl_rpc_channel::SESSIONS_PER_CLIENT;
use shekyl_rpc_types::errors::RpcError;

use super::repeats::{Awaited, Kind};
use super::sessions::Registration;
use super::{Admitted, Channel, ChannelCall};
use crate::authority::Authority;

/// What the handshake hands the session.
struct Handshaken {
    session: AuthenticatedSession,
    first: shekyl_noise::Opened,
    admitted: Admitted,
    request: GrantSet,
}

/// Which of the channel's legs a listener is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Leg {
    /// `rpc-listen`: every enrolled key and the console key.
    Network,
    /// A service's console leg (RT-O37): the console key alone, at a socket
    /// or pipe only the service account and an administrator can open. Any
    /// other claim is closed at message 3.
    Console,
}

/// How a connection's peer is named in the node's log.
pub(crate) trait PeerLabel {
    fn label(&self) -> String;

    /// The label without what differs between one sender's connections.
    fn source(&self) -> String {
        self.label()
    }
}

impl PeerLabel for SocketAddr {
    fn label(&self) -> String {
        self.to_string()
    }

    fn source(&self) -> String {
        self.ip().to_string()
    }
}

/// A connection's peer, as the log names it.
struct Peer {
    label: String,
    source: String,
}

#[cfg(unix)]
impl PeerLabel for tokio::net::unix::SocketAddr {
    fn label(&self) -> String {
        "the console's socket".to_owned()
    }
}

#[cfg(windows)]
impl PeerLabel for () {
    fn label(&self) -> String {
        "the console's pipe".to_owned()
    }
}

/// Serve the channel's `leg` on `listener` until `signal` completes, then
/// wait for every connection to end. `router` is the one router, not yet
/// stamped: each connection stamps its own authority.
pub(crate) async fn serve<L>(
    listener: crate::conn_limit::LimitedListener<L>,
    leg: Leg,
    channel: Arc<Channel>,
    router: Router,
    signal: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()>
where
    L: crate::conn_limit::AdmitAs,
    L::Addr: PeerLabel + std::fmt::Debug,
    L::Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_within(listener, leg, channel, router, signal, HANDSHAKE_DEADLINE).await
}

/// [`serve`], each handshake bounded by `handshake_deadline`. A test gives
/// a deadline far past its own limit, so that only the stop can end a
/// handshake inside that limit, however slow the host.
pub(super) async fn serve_within<L>(
    mut listener: crate::conn_limit::LimitedListener<L>,
    leg: Leg,
    channel: Arc<Channel>,
    router: Router,
    signal: impl std::future::Future<Output = ()> + Send + 'static,
    handshake_deadline: std::time::Duration,
) -> std::io::Result<()>
where
    L: crate::conn_limit::AdmitAs,
    L::Addr: PeerLabel + std::fmt::Debug,
    L::Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut signal = std::pin::pin!(signal);
    loop {
        let (io, peer) = tokio::select! {
            accepted = axum::serve::Listener::accept(&mut listener) => accepted,
            () = &mut signal => break,
        };
        let at = Instant::now();
        let accepted = Accepted {
            at,
            handshake_by: tokio::time::Instant::from_std(at + handshake_deadline),
        };
        tokio::spawn(connection(
            stop_rx.clone(),
            io,
            Peer {
                label: peer.label(),
                source: peer.source(),
            },
            leg,
            accepted,
            Arc::clone(&channel),
            router.clone(),
        ));
    }
    stop_tx.send_replace(true);
    drop(stop_rx);
    drop(listener);
    stop_tx.closed().await;
    Ok(())
}

/// When a connection was accepted, and when its handshake must be done.
struct Accepted {
    at: Instant,
    handshake_by: tokio::time::Instant,
}

/// One connection, from `accept` to its close. `stop` is the first
/// parameter so it is the last value dropped: parameters drop in reverse
/// order, and [`serve`] counts this connection as ended only when its
/// receiver is gone, by which time the connection's socket is closed.
async fn connection<S>(
    mut stop: watch::Receiver<bool>,
    mut io: S,
    peer: Peer,
    leg: Leg,
    accepted: Accepted,
    channel: Arc<Channel>,
    router: Router,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut awaited = Awaited::Message1;
    let handshaken = tokio::select! {
        result = tokio::time::timeout_at(
            accepted.handshake_by,
            handshake(&mut io, &channel, accepted.at, &peer, leg, &mut awaited),
        ) => result,
        _stopped = stop.wait_for(|&stopped| stopped) => return,
    };
    let handshaken = match handshaken {
        Ok(Some(handshaken)) => handshaken,
        Ok(None) => return,
        Err(_elapsed) => {
            note_out_of_time(&channel, &peer, awaited);
            return;
        }
    };
    let Handshaken {
        session,
        first,
        admitted,
        request,
    } = handshaken;
    let fingerprint = *session.client.fingerprint().as_bytes();
    // Registered under the index's lock, admitted again there: a removal
    // or a lowered ceiling since message 4 is seen, and the session closed
    // as it would have been (§5). A raised ceiling keeps it: the grant it
    // holds still lies within.
    // The key's place at the pool is taken under the same lock, so a key
    // being removed never gets one after it gave its up.
    let console = admitted == Admitted::Console;
    let mut place = None;
    let registered = match channel.sessions.register(fingerprint, || {
        let admitted = channel
            .admitted(&fingerprint)
            .ok()
            .flatten()
            .is_some_and(|now| still_admitted(admitted, now));
        if admitted && !console {
            place = crate::submit::client_place(fingerprint);
        }
        admitted
    }) {
        Registration::Registered(registered) => registered,
        Registration::NotAdmitted => return,
        Registration::AtCap => {
            tracing::info!(
                target: "global",
                "refused client {} from {}: it already holds {SESSIONS_PER_CLIENT} sessions",
                hex::encode(fingerprint),
                peer.label
            );
            refuse_at_cap(io, session, first).await;
            return;
        }
    };
    let authority = Authority::channel(request.intersection(admitted.ceiling()), console);
    // The transport holds the session's place from here, and gives it up
    // before it is closed (`Counted`): at the record stream's shutdown, at
    // its drop, and when the first record is refused below.
    let mut closing = registered.closing();
    let io = super::sessions::Counted::new(registered, io);
    let Ok(stream) = RecordStream::after_first_opened(
        io,
        session.send,
        session.recv,
        first,
        Vec::new(),
        MESSAGE1_DEADLINE,
    ) else {
        return;
    };
    // One HTTP message at a time. The submission claim is that message's
    // bytes, not the last record hyper would otherwise read ahead into.
    let shape = stream.inbound_shape();
    let watch = crate::hangup::CallWatch::default();
    let stream = super::message::OneMessage::new(stream, watch.clone());
    let call = ChannelCall {
        client: fingerprint,
        console,
        shape,
    };
    let app = router.layer(axum::middleware::from_fn(move |request, next| {
        crate::authority::stamp_channel(authority, call.clone(), request, next)
    }));
    // The client key's one place at the pool, shared by its sessions. The
    // console offers through the operator's.
    let app = match place {
        Some(place) => app.layer(axum::Extension(place)),
        None => app,
    }
    .layer(axum::Extension(watch.clone()));
    // No hyper timer: the record stream owns the idle and the stalls (§6.3,
    // step 2), so a session is not opened again through a new handshake.
    let mut served =
        std::pin::pin!(http1::Builder::new()
            .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app)));
    let mut shutting_down = false;
    loop {
        // The removal is read first: a session whose key was removed or
        // lowered serves no request that reaches it afterwards (§5). Polled
        // in random order, hyper could read and answer that request in the
        // same wake that also saw the close.
        tokio::select! {
            biased;
            () = closing.closed() => break,
            _stopped = stop.wait_for(|&stopped| stopped), if !shutting_down => {
                shutting_down = true;
                watch.stop();
                served.as_mut().graceful_shutdown();
            }
            result = served.as_mut() => {
                if let Err(error) = result {
                    tracing::trace!("channel connection ended: {error:#}");
                }
                break;
            }
        }
    }
}

/// A session past its key's cap (RT-O37): its first request is answered
/// with `bound.sessions` and the connection closes. The client is
/// authenticated by now, so it is told why rather than closed in silence.
/// The answer is bounded by the handshake deadline, so a refused connection
/// cannot keep its slot.
async fn refuse_at_cap<S>(io: S, session: AuthenticatedSession, first: shekyl_noise::Opened)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(stream) = RecordStream::after_first_opened(
        io,
        session.send,
        session.recv,
        first,
        Vec::new(),
        MESSAGE1_DEADLINE,
    ) else {
        return;
    };
    let app = Router::new().fallback(|body: axum::body::Bytes| async move {
        let id = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|request| request.get("id").cloned())
            .unwrap_or(serde_json::Value::Null);
        axum::Json(crate::authority::refusal(id, &at_cap()))
    });
    let served = http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
    drop(tokio::time::timeout(HANDSHAKE_DEADLINE, served).await);
}

/// The refusal a session past its key's cap is answered with.
fn at_cap() -> RpcError {
    crate::methods::over_bound(
        crate::methods::codes::BOUND_SESSIONS,
        "sessions held by one client key",
        u64::try_from(SESSIONS_PER_CLIENT).unwrap_or(u64::MAX),
        u64::try_from(SESSIONS_PER_CLIENT + 1).unwrap_or(u64::MAX),
    )
}

/// Whether a session admitted as `then` is still admitted as `now`: the
/// same kind of key, with a ceiling that still holds the one message 4
/// carried.
fn still_admitted(then: Admitted, now: Admitted) -> bool {
    match (then, now) {
        (Admitted::Console, Admitted::Console) => true,
        (Admitted::Client(then), Admitted::Client(now)) => then.within(now),
        _ => false,
    }
}

/// A handshake the client did not finish in time, and what the node was
/// waiting for.
fn note_out_of_time(channel: &Channel, peer: &Peer, awaited: Awaited) {
    let kind = Kind::OutOfTime(awaited);
    if let Some(said) = channel.repeats.say(kind, &peer.source, Instant::now()) {
        tracing::info!(
            target: "global",
            "channel handshake from {} not finished in time: this node was waiting for \
             {awaited}{said}",
            peer.source
        );
    }
}

/// The names of the grants in `set`, as the enrollment commands spell them.
fn grant_names(set: GrantSet) -> String {
    let names: Vec<&str> = set.iter().map(shekyl_rpc_grants::Grant::name).collect();
    if names.is_empty() {
        return "nothing".to_owned();
    }
    names.join(", ")
}

/// The handshake, through the client's first record. `None` closes the
/// connection: every refusal looks the same from outside. `awaited` follows
/// what the node is waiting for, for a deadline that ends it.
async fn handshake<S>(
    io: &mut S,
    channel: &Channel,
    accepted_at: Instant,
    peer: &Peer,
    leg: Leg,
    awaited: &mut Awaited,
) -> Option<Handshaken>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let message1_by = tokio::time::Instant::from_std(accepted_at + MESSAGE1_DEADLINE);
    let mut message1 = vec![0u8; MESSAGE1_WIRE_LEN];
    let Ok(read) = tokio::time::timeout_at(message1_by, io.read_exact(&mut message1)).await else {
        note_out_of_time(channel, peer, *awaited);
        return None;
    };
    read.ok()?;
    let daemon = match Daemon::new(&channel.network_id, &channel.key).read_message1(
        &message1,
        &channel.budget,
        Instant::now(),
    ) {
        Ok(Message1Admission::Continue(daemon)) => daemon,
        Ok(Message1Admission::Busy(reply)) => {
            if let Some(said) = channel
                .repeats
                .say(Kind::Busy, &peer.source, Instant::now())
            {
                tracing::info!(
                    target: "global",
                    "answered a channel handshake from {} busy: this node's budget of {} \
                     handshakes a second is spent{said}",
                    peer.source,
                    channel.budget.burst_admissions()
                );
            }
            drop(io.write_all(&reply).await);
            return None;
        }
        Err(_) => {
            if let Some(said) = channel
                .repeats
                .say(Kind::NotAccepted, &peer.source, Instant::now())
            {
                tracing::info!(
                    target: "global",
                    "unauthenticated channel handshake from {}: the sender does not hold this \
                     node's current key, is on another network, speaks another channel \
                     version, or sent a message this node has seen before{said}",
                    peer.source
                );
            }
            return None;
        }
    };
    *awaited = Awaited::Message3;
    let (daemon, message2) = daemon.write_message2().ok()?;
    io.write_all(&message2).await.ok()?;

    let mut message3 = vec![0u8; MESSAGE3_LEN];
    io.read_exact(&mut message3).await.ok()?;
    let daemon = daemon.read_message3(&message3).ok()?;
    let claim = *daemon.fingerprint().as_bytes();
    let admitted = match channel.admitted(&claim) {
        Ok(Some(admitted)) => admitted,
        Ok(None) => {
            // A claim, not an authenticated client: the operator's remedy
            // names it (§4.5).
            tracing::info!(
                target: "global",
                "refused unenrolled client {} from {}",
                hex::encode(claim),
                peer.label
            );
            return None;
        }
        Err(error) => {
            tracing::error!(target: "global", "the RPC channel's enrolled set: {error}");
            return None;
        }
    };
    if leg == Leg::Console && admitted != Admitted::Console {
        // The console's leg serves the console key alone (RT-O37): another
        // claim there gets no message 4, as an unenrolled one does not.
        tracing::info!(
            target: "global",
            "refused client {} on {}: only the console key is served there",
            hex::encode(claim),
            peer.label
        );
        return None;
    }
    let (pending, message4) = daemon
        .write_message4(&admitted.ceiling().to_payload())
        .ok()?;
    io.write_all(&message4).await.ok()?;
    *awaited = Awaited::FirstRecord;

    // The first record: its header says its length; the rest follows.
    let (withheld, recv) = pending.lend();
    let mut opener = ClassedOpener::new(recv, class_table());
    let mut header = [0u8; 1];
    io.read_exact(&mut header).await.ok()?;
    let length = opener.record_len(header[0]).ok()?;
    let mut wire = vec![0u8; length];
    *wire.first_mut()? = header[0];
    io.read_exact(wire.get_mut(1..)?).await.ok()?;
    let opened = opener.open(&wire);
    let recv = opener.into_direction();
    // Message 3 authenticated the classical static. The first record is
    // the post-quantum confirmation (§4.5): a failure here is a warning,
    // and the connection still closes with nothing further sent.
    let Ok((session, first)) = withheld.release(recv, opened) else {
        tracing::warn!(
            target: "global",
            "client {} from {} passed classical authentication and failed post-quantum \
             confirmation",
            hex::encode(claim),
            peer.label
        );
        return None;
    };
    let request = GrantSet::from_payload(&session.request).ok()?;
    let ceiling = admitted.ceiling();
    if !request.within(ceiling) {
        let client = hex::encode(claim);
        if let Some(said) = channel.repeats.say(Kind::Clamped, &client, Instant::now()) {
            tracing::info!(
                target: "global",
                "client {client} from {} requested {}, granted {}{said}",
                peer.label,
                grant_names(request),
                grant_names(request.intersection(ceiling))
            );
        }
    }
    Some(Handshaken {
        session,
        first,
        admitted,
        request,
    })
}
