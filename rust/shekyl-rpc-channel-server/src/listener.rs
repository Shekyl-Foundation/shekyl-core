// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The channel listener (`rpc-listen`; `RPC_CHANNEL.md` §4, §6.2, §7).
//!
//! Each connection the host's listener accepts ([`Accept`]) runs the
//! handshake under its deadlines from the instant `accept` returned:
//! message 1 whole within [`MESSAGE1_DEADLINE`], the client's first record
//! opened within [`HANDSHAKE_DEADLINE`]. Message 1 is paid for from the
//! server's one handshake budget, and an empty budget is answered busy. After message 3 the claimed fingerprint is looked up: an
//! unenrolled client gets no message 4 and the connection closes (§4.5);
//! an admitted one gets its ceiling in message 4 (RT-O30, RT-O31). The
//! first record authenticates the client against both primitives; only
//! then is the request read, clamped to the ceiling, and the session
//! registered under the index's lock. The record stream is then the
//! host's ([`Host::serve`]), with the session's effective grant.
//!
//! The client of a handshake that fails is told little or nothing, so the
//! diagnosis is in the server's log (§4.5), which names the serving program
//! in its host's words ([`Host::NAME`]). A message 1 that is not accepted
//! is one line with every cause in it: which check refused it is said
//! nowhere (§4.3). What a sender can repeat at will is written at most once
//! a minute for one address (`repeats`).
//!
//! **A stop waits for every connection**: each connection task holds the
//! stop's receiver, and [`serve`] returns only when the last one has
//! dropped it, so the runtime is never dropped under a handler still
//! draining. A session is the host's to shut down gracefully
//! ([`crate::Stop`]); a connection still in its handshake ends at once
//! rather than holding the stop for its deadline.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use shekyl_noise::ClassedOpener;
use shekyl_rpc_channel::deadline::{HANDSHAKE_DEADLINE, MESSAGE1_DEADLINE};
use shekyl_rpc_channel::handshake::{
    AuthenticatedSession, Daemon, Message1Admission, MESSAGE1_WIRE_LEN, MESSAGE3_LEN,
};
use shekyl_rpc_channel::SESSIONS_PER_CLIENT;
use shekyl_rpc_stream::{class_table, RecordStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use crate::repeats::{Awaited, Kind};
use crate::sessions::{Counted, Registration};
use crate::{Admitted, Grants, Host, Opened, Server, Stop};

/// What the handshake hands the session.
struct Handshaken<G> {
    session: AuthenticatedSession,
    first: shekyl_noise::Opened,
    admitted: Admitted<G>,
    request: G,
}

/// Which of the channel's legs a listener is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leg {
    /// The server's listener: every enrolled key and the console key.
    Network,
    /// A console leg (RT-O37): the console key alone, at a socket or pipe
    /// only the serving account and an administrator can open. Any other
    /// claim is closed at message 3.
    Console,
}

/// Where a host's connections come from: its bound listener, behind
/// whatever admits a connection to the program at all (a daemon's
/// connection tracker).
pub trait Accept: Send {
    /// One connection's transport.
    type Io: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// How the listener names a connection's peer.
    type Addr: PeerLabel;

    /// The next connection. A listener retries what it can recover from,
    /// so this has no error.
    fn accept(&mut self) -> impl Future<Output = (Self::Io, Self::Addr)> + Send;
}

/// How a connection's peer is named in the server's log.
pub trait PeerLabel {
    /// The peer, as a line about one connection names it.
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

/// Serve the channel's `leg` on `listener` for `host` until `signal`
/// completes, then wait for every connection to end.
pub async fn serve<L, H>(
    listener: L,
    leg: Leg,
    host: Arc<H>,
    signal: impl Future<Output = ()> + Send + 'static,
) where
    L: Accept,
    H: Host,
{
    serve_within(listener, leg, host, signal, HANDSHAKE_DEADLINE).await;
}

/// [`serve`], each handshake bounded by `handshake_deadline`. A test gives
/// a deadline far past its own limit, so that only the stop can end a
/// handshake inside that limit, however slow the machine.
pub async fn serve_within<L, H>(
    mut listener: L,
    leg: Leg,
    host: Arc<H>,
    signal: impl Future<Output = ()> + Send + 'static,
    handshake_deadline: std::time::Duration,
) where
    L: Accept,
    H: Host,
{
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut signal = std::pin::pin!(signal);
    loop {
        let (io, peer) = tokio::select! {
            accepted = listener.accept() => accepted,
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
            Arc::clone(&host),
        ));
    }
    stop_tx.send_replace(true);
    drop(stop_rx);
    drop(listener);
    stop_tx.closed().await;
}

/// When a connection was accepted, and when its handshake must be done.
struct Accepted {
    at: Instant,
    handshake_by: tokio::time::Instant,
}

/// One connection, from `accept` to its close. `stop` is the first
/// parameter so it is the last value dropped: parameters drop in reverse
/// order, and [`serve`] counts this connection as ended only when its
/// receiver is gone, by which time the connection's socket is closed. The
/// host reads the stop through a receiver of its own ([`Stop`]), which goes
/// with the session.
async fn connection<S, H>(
    mut stop: watch::Receiver<bool>,
    mut io: S,
    peer: Peer,
    leg: Leg,
    accepted: Accepted,
    host: Arc<H>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Host,
{
    let server = host.server();
    let mut awaited = Awaited::Message1;
    let handshaken = tokio::select! {
        result = tokio::time::timeout_at(
            accepted.handshake_by,
            handshake::<S, H>(&mut io, server, accepted.at, &peer, leg, &mut awaited),
        ) => result,
        _stopped = stop.wait_for(|&stopped| stopped) => return,
    };
    let handshaken = match handshaken {
        Ok(Some(handshaken)) => handshaken,
        Ok(None) => return,
        Err(_elapsed) => {
            note_out_of_time::<H>(server, &peer, awaited);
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
    // holds still lies within. The value the host takes comes back with
    // the session, and is dropped under the lock when the key is at its cap.
    let (registered, place) =
        match server.register(fingerprint, admitted, || host.place(&fingerprint, admitted)) {
            Registration::Registered(registered, place) => (registered, place),
            Registration::NotAdmitted => return,
            Registration::AtCap => {
                tracing::info!(
                    target: "global",
                    "refused client {} from {}: it already holds {SESSIONS_PER_CLIENT} sessions",
                    hex::encode(fingerprint),
                    peer.label
                );
                refuse_at_cap(&*host, io, session, first).await;
                return;
            }
            Registration::Unread(error) => {
                tracing::error!(target: "global", "the RPC channel's enrolled set: {error}");
                return;
            }
        };
    // The transport holds the session's place from here, and gives it up
    // before it is closed (`Counted`): at the record stream's shutdown, at
    // its drop, and when the first record is refused below.
    let closing = registered.closing();
    let io = Counted::new(registered, io);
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
    host.serve(Opened {
        client: fingerprint,
        admitted,
        grant: request.intersection(admitted.ceiling()),
        place,
        stream,
        closing,
        stop: Stop(stop.clone()),
    })
    .await;
}

/// A session past its key's cap (RT-O37): the host answers its first
/// request and the connection closes. The answer is bounded by the
/// handshake deadline, so a refused connection cannot keep its slot.
async fn refuse_at_cap<S, H>(
    host: &H,
    io: S,
    session: AuthenticatedSession,
    first: shekyl_noise::Opened,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Host,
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
    drop(tokio::time::timeout(HANDSHAKE_DEADLINE, host.refuse_at_cap(stream)).await);
}

/// A handshake the client did not finish in time, and what the server was
/// waiting for.
/// An authenticated request this server's grants do not read. The client
/// is known, so the line names it, and a repeat from that client is counted.
fn note_unreadable<H: Host>(server: &Server<H::Grants>, peer: &Peer, client: &str) {
    if let Some(said) = server.repeats.say(Kind::Unreadable, client, Instant::now()) {
        tracing::info!(
            target: "global",
            "client {client} from {} authenticated, and its request is not a grant {} reads{said}",
            peer.label,
            H::NAME,
        );
    }
}

fn note_out_of_time<H: Host>(server: &Server<H::Grants>, peer: &Peer, awaited: Awaited) {
    let kind = Kind::OutOfTime(awaited);
    if let Some(said) = server.repeats.say(kind, &peer.source, Instant::now()) {
        tracing::info!(
            target: "global",
            "channel handshake from {} not finished in time: {} was waiting for \
             {awaited}{said}",
            peer.source,
            H::NAME
        );
    }
}

/// The names of the grants in `set`, as the host's commands spell them.
fn grant_names<G: Grants>(set: G) -> String {
    let names = set.names();
    if names.is_empty() {
        return "nothing".to_owned();
    }
    names.join(", ")
}

/// The handshake, through the client's first record. `None` closes the
/// connection: every refusal looks the same from outside. `awaited` follows
/// what the server is waiting for, for a deadline that ends it.
async fn handshake<S, H>(
    io: &mut S,
    server: &Server<H::Grants>,
    accepted_at: Instant,
    peer: &Peer,
    leg: Leg,
    awaited: &mut Awaited,
) -> Option<Handshaken<H::Grants>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: Host,
{
    let message1_by = tokio::time::Instant::from_std(accepted_at + MESSAGE1_DEADLINE);
    let mut message1 = vec![0u8; MESSAGE1_WIRE_LEN];
    let Ok(read) = tokio::time::timeout_at(message1_by, io.read_exact(&mut message1)).await else {
        note_out_of_time::<H>(server, peer, *awaited);
        return None;
    };
    read.ok()?;
    let daemon = match Daemon::new(&server.network_id, &server.key).read_message1(
        &message1,
        &server.budget,
        Instant::now(),
    ) {
        Ok(Message1Admission::Continue(daemon)) => daemon,
        Ok(Message1Admission::Busy(reply)) => {
            if let Some(said) = server.repeats.say(Kind::Busy, &peer.source, Instant::now()) {
                tracing::info!(
                    target: "global",
                    "answered a channel handshake from {} busy: {}'s budget of {} \
                     handshakes a second is spent{said}",
                    peer.source,
                    H::NAME,
                    server.budget.burst_admissions()
                );
            }
            drop(io.write_all(&reply).await);
            return None;
        }
        Err(_) => {
            if let Some(said) = server
                .repeats
                .say(Kind::NotAccepted, &peer.source, Instant::now())
            {
                tracing::info!(
                    target: "global",
                    "unauthenticated channel handshake from {}: the sender does not hold \
                     {name}'s current key, is on another network, speaks another channel \
                     version, or sent a message {name} has seen before{said}",
                    peer.source,
                    name = H::NAME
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
    let admitted = match server.admitted(&claim) {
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
    let Some(request) = H::Grants::from_payload(&session.request) else {
        note_unreadable::<H>(server, peer, &hex::encode(claim));
        return None;
    };
    let ceiling = admitted.ceiling();
    if !request.within(ceiling) {
        let client = hex::encode(claim);
        if let Some(said) = server.repeats.say(Kind::Clamped, &client, Instant::now()) {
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
