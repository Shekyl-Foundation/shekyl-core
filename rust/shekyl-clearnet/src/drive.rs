// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One accepted socket. The write half has one task. The handshake
//! deadline is armed at accept, before any read, so time in the
//! blocking queue counts.

use std::borrow::Cow;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Poll};
use std::time::{Duration, Instant};

use shekyl_capped_stream::{
    accept_error_is_transient, node_gate, read_capped, write_capped, ByteQueue, InboundEnd,
    Overfull, QueueHold, StreamEnds,
};
use shekyl_levin::{HandshakeKind, HandshakeMessage};
use shekyl_net_address::NetworkAddress;
use shekyl_p2p_transport::{NetworkId, INITIATOR_FLIGHT_LEN};
use shekyl_peer_policy::InboundCeiling;
use shekyl_socks::{connect as socks_connect, Destination, Proxy, ProxyWarn, SocksError};
use shekyl_timing_engine::{Clock, Handle, OwnerClass, OwnerHandle, Tick};
use shekyl_transport_layer::{
    check_dial, CloseCause, CloseKind, CloseResult, ConnectorId, DialEnd, OpenError, OpenSocket,
    Sockets,
};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};

use crate::handshake::{self, Setup};
use crate::linger::Linger;
use crate::seam::{SeamRecv, SeamSend};
use crate::sizes::{SizeTap, Way};
use crate::stamping::{read_side_end, write_side_end, Observed};
use crate::{ChannelChoice, HandshakeTally, Session};

#[derive(Clone, Copy)]
pub(crate) enum Role {
    Responder,
    Initiator,
}

/// One admitted clearnet connection.
///
/// `open` is a clone of the reservation the connection task also holds.
/// The task closes its clone when the socket ends. The recipient may
/// close this one earlier. Dropping it leaves that task to close.
/// `gap` disarms the Levin deadline. `None` means there is no deadline.
pub struct Admitted {
    pub open: OpenSocket,
    pub session: Session,
    pub ip: IpAddr,
    pub port: u16,
    /// Fired when the Levin handshake completes. `None` when this
    /// connection has no gap deadline. Dropping the sender is what ends
    /// the wait; the sender itself lives on the seam row after publish.
    pub gap: Option<oneshot::Sender<()>>,
}

/// Where a connected socket is published.
///
/// Called on the accept or dial task. `false` means the publisher is gone
/// and the connector ends the connection as its own failure.
pub type Publish = Arc<dyn Fn(Admitted) -> bool + Send + Sync>;

/// Publish onto a channel. `false` is a closed receiver.
#[must_use]
pub fn publish_on(tx: mpsc::UnboundedSender<Admitted>) -> Publish {
    Arc::new(move |admitted| tx.send(admitted).is_ok())
}

pub struct Dial {
    pub address: NetworkAddress,
    pub proxy: Option<Proxy>,
    pub sockets: Sockets,
    pub kind: ChannelChoice,
    pub network_id: NetworkId,
    /// A direct clearnet dial. The three clearnet distributions.
    pub dial_within: Tick,
    /// A dial through `proxy`. The worst measured SOCKS path until that
    /// path has its own distribution. A longer deadline costs only the dialer.
    pub proxied_dial_within: Tick,
    pub handshake_within: Tick,
    /// `Some` arms the Levin gap once the channel is up. `None` publishes
    /// the connection with no gap: the library listener has no handshake
    /// waiting on this socket.
    pub gap_within: Option<Tick>,
    pub tally: Arc<HandshakeTally>,
    /// How the dial ended, stamped by this connector: the first call is the
    /// dial's failure before the channel, or the session's end after it.
    pub on_end: Arc<dyn Fn(DialEnd) + Send + Sync>,
    pub send_queue_bytes: usize,
    /// The one place a connected socket is published.
    pub admitted: Publish,
}

pub struct Accept {
    pub stream: TcpStream,
    /// Where a refused accept is closed: half-closed until its first
    /// flight arrives (D10.2).
    pub linger: Linger,
    pub sockets: Sockets,
    pub ceiling: InboundCeiling,
    pub kind: ChannelChoice,
    pub network_id: NetworkId,
    pub handshake_within: Tick,
    /// See [`Dial::gap_within`].
    pub gap_within: Option<Tick>,
    pub tally: Arc<HandshakeTally>,
    pub on_cause: Arc<dyn Fn(CloseCause) + Send + Sync>,
    pub send_queue_bytes: usize,
    /// The one place a connected socket is published.
    pub admitted: Publish,
}

/// What an accept loop needs besides the socket it just took.
///
/// `ceiling` is read on every accept, so a later change is visible.
/// `gap_within` of `None` publishes the connection with no Levin deadline.
/// `linger` is the connector's one task (D10.2): every accept loop clones
/// the same handle, so the cap the daemon reserved once is the cap they
/// share.
pub struct Inbound<F> {
    pub sockets: Sockets,
    pub ceiling: F,
    pub kind: ChannelChoice,
    pub network_id: NetworkId,
    pub handshake_within: Tick,
    pub gap_within: Option<Tick>,
    pub tally: Arc<HandshakeTally>,
    pub on_cause: Arc<dyn Fn(CloseCause) + Send + Sync>,
    pub send_queue_bytes: usize,
    pub admitted: Publish,
    pub linger: Linger,
    pub backoff: Duration,
}

pub async fn accept_inbound<C, F>(listener: TcpListener, inbound: Inbound<F>, engine: Handle<C>)
where
    C: Clock + Clone + Send + Sync + 'static,
    F: Fn() -> InboundCeiling + Send,
{
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) if accept_error_is_transient(&error) => {
                (inbound.on_cause)(CloseCause::new(CloseKind::IoError));
                tokio::time::sleep(inbound.backoff).await;
                continue;
            }
            Err(_) => {
                (inbound.on_cause)(CloseCause::new(CloseKind::IoError));
                break;
            }
        };
        let accept = Accept {
            stream,
            linger: inbound.linger.clone(),
            sockets: inbound.sockets.clone(),
            ceiling: (inbound.ceiling)(),
            kind: inbound.kind,
            network_id: inbound.network_id,
            handshake_within: inbound.handshake_within,
            gap_within: inbound.gap_within,
            tally: Arc::clone(&inbound.tally),
            on_cause: Arc::clone(&inbound.on_cause),
            send_queue_bytes: inbound.send_queue_bytes,
            admitted: inbound.admitted.clone(),
        };
        tokio::spawn(accept_one(accept, engine.clone()));
    }
}

pub async fn accept_one<C>(accept: Accept, engine: Handle<C>)
where
    C: Clock + Clone + Send + 'static,
{
    let Accept {
        stream,
        linger,
        sockets,
        ceiling,
        kind,
        network_id,
        handshake_within,
        gap_within,
        tally,
        on_cause,
        send_queue_bytes,
        admitted,
    } = accept;
    let Ok(peer) = stream.peer_addr() else {
        finish_before_channel(stream, &on_cause, CloseKind::TransportHandshakeFailed).await;
        return;
    };
    let now = engine.clock().now();
    let reserved = match sockets.accept_clearnet(peer.ip(), ceiling, now) {
        Ok(open) => open,
        Err(OpenError::Refused(cause)) => {
            linger.close(stream).await;
            on_cause(cause);
            return;
        }
        Err(OpenError::Exhausted) => {
            linger.close(stream).await;
            on_cause(CloseCause::new(CloseKind::AdmissionRefused));
            return;
        }
    };
    let end = serve(
        stream,
        engine,
        &reserved,
        &admitted,
        ChannelOpen {
            kind,
            network_id,
            handshake_within,
            gap_within,
            tally,
            send_queue_bytes,
            peer,
            role: Role::Responder,
        },
    )
    .await;
    settle(reserved, end.cause());
    on_cause(end.cause());
}

/// The operator's clearnet SOCKS proxy refused the dial's authentication,
/// named once a minute at most.
static AUTH_WARN: std::sync::Mutex<ProxyWarn> = std::sync::Mutex::new(ProxyWarn::new());

/// The proxy refused this node's authentication (`DAEMON_CONFIG_CUTOVER.md`
/// DC-Q7): this node's own proxy failing, so it names the rows that fix it
/// and not the peer, and its kind does not feed the peer's forget.
fn proxy_refused_authentication(proxy: &Proxy, error: &SocksError) -> Observed {
    let due = AUTH_WARN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .due(Instant::now());
    if let (Some(unnamed), Some(text)) =
        (due, proxy.authentication_refused(error, "clearnet-socks"))
    {
        tracing::warn!(failed_dials_since_last_warning = unnamed, "{text}");
    }
    Observed::ProxyAuthentication
}

pub async fn dial_one<C>(dial: Dial, engine: Handle<C>)
where
    C: Clock + Clone + Send + 'static,
{
    let Dial {
        address,
        proxy,
        sockets,
        kind,
        network_id,
        dial_within,
        proxied_dial_within,
        handshake_within,
        gap_within,
        tally,
        on_end,
        send_queue_bytes,
        admitted,
    } = dial;
    // An address this connector cannot dial is this node's own failure.
    if check_dial(ConnectorId::Clearnet, &address).is_err() {
        on_end(Observed::OwnFailure.end());
        return;
    }
    let Some((ip, port)) = socket_of(&address) else {
        on_end(Observed::OwnFailure.end());
        return;
    };
    let dest = SocketAddr::new(ip, port);
    let target = proxy.as_ref().map_or(dest, Proxy::at);
    // Admission before the connect: a host banned between the draw and
    // here is refused with no SYN sent, and the socket's slot is held for
    // the connect as its descriptor is.
    let reserved = match sockets.open_clearnet(ip) {
        Ok(open) => open,
        Err(OpenError::Refused(cause)) => {
            on_end(Observed::RefusedHere(cause).end());
            return;
        }
        Err(OpenError::Exhausted) => {
            on_end(Observed::OwnFailure.end());
            return;
        }
    };
    // The engine refused. That is the host, not the peer, so it does not
    // feed the address forget the way DialFailed does.
    let Ok(owner) = engine.register(OwnerClass::Transport) else {
        settle_dial(reserved, Observed::OwnFailure.end(), &on_end);
        return;
    };
    let now = owner.clock().now();
    // A proxied dial is the SOCKS exchange plus the proxy's path. The
    // clearnet distributions had no proxy, and a Tor exit is a 3–6 s dial,
    // so the direct clock would time it out. The proxied clock is the
    // worst measured SOCKS path, pending its own distribution.
    let within = if proxy.is_some() {
        proxied_dial_within
    } else {
        dial_within
    };
    let deadline = Tick::new(now.get().saturating_add(within.get()));
    if owner.arm(deadline).is_err() {
        ignore(owner.deregister());
        settle_dial(reserved, Observed::OwnFailure.end(), &on_end);
        return;
    }
    tracing::debug!(
        owner = ?owner.id(),
        armed_at = now.get(),
        deadline = deadline.get(),
        "clearnet dial armed"
    );
    let mut wake = std::pin::pin!(owner.wait_wake_async());
    let connect = async {
        let dialed = Instant::now();
        // `target` is the proxy when one is configured, and the peer when it
        // is not (`Observed::connect_error`). A socket the system cannot make
        // is read as the connect's own error, as `TcpStream::connect` reported
        // it: an address family this host lacks depends on the destination.
        let socket = match dial_socket(target, proxy.is_none()) {
            Ok(socket) => socket,
            Err(err) => return Err(Observed::connect_error(err.kind(), proxy.is_some())),
        };
        let mut stream = match socket.connect(target).await {
            Ok(stream) => stream,
            Err(err) => return Err(Observed::connect_error(err.kind(), proxy.is_some())),
        };
        if let Some(proxy) = &proxy {
            match socks_connect(&mut stream, proxy.isolation(), Destination::Ip(dest)).await {
                Ok(()) => {}
                Err(SocksError::Refused { reply }) => {
                    drop(stream.shutdown().await);
                    return Err(Observed::ProxyReply(reply));
                }
                Err(error @ (SocksError::AuthRejected { .. } | SocksError::AuthFailed { .. })) => {
                    drop(stream.shutdown().await);
                    return Err(proxy_refused_authentication(proxy, &error));
                }
                Err(SocksError::Io(_) | SocksError::Malformed) => {
                    drop(stream.shutdown().await);
                    return Err(Observed::ProxyMalformed);
                }
            }
        }
        Ok((stream, handshake::span_ns(dialed.elapsed())))
    };
    tokio::pin!(connect);
    let connected = tokio::select! {
        biased;
        result = wake.as_mut() => Err(match result {
            Ok(_) => Observed::Deadline,
            Err(_) => Observed::OwnFailure,
        }),
        result = &mut connect => result,
    };
    ignore(owner.deregister());
    let (stream, connect_ns) = match connected {
        Ok(pair) => pair,
        Err(observed) => {
            settle_dial(reserved, observed.end(), &on_end);
            return;
        }
    };
    tracing::info!(
        conn = reserved.id().get(),
        connect_ns,
        proxied = proxy.is_some(),
        "clearnet dial connected"
    );
    let end = serve(
        stream,
        engine,
        &reserved,
        &admitted,
        ChannelOpen {
            kind,
            network_id,
            handshake_within,
            gap_within,
            tally,
            send_queue_bytes,
            peer: dest,
            role: Role::Initiator,
        },
    )
    .await;
    settle_dial(reserved, end, &on_end);
}

fn settle_dial(open: OpenSocket, end: DialEnd, on_end: &Arc<dyn Fn(DialEnd) + Send + Sync>) {
    settle(open, end.cause());
    on_end(end);
}

fn settle(open: OpenSocket, cause: CloseCause) {
    match open.close(cause) {
        CloseResult::Recorded(_) | CloseResult::AlreadyClosed => {}
    }
}

fn socket_of(address: &NetworkAddress) -> Option<(IpAddr, u16)> {
    match address {
        NetworkAddress::Ipv4 { ip, port } => Some((IpAddr::V4(*ip), *port)),
        NetworkAddress::Ipv6 { ip, port } => Some((IpAddr::V6(*ip), *port)),
        NetworkAddress::Tor { .. } => None,
    }
}

async fn finish_before_channel(
    stream: TcpStream,
    on_cause: &Arc<dyn Fn(CloseCause) + Send + Sync>,
    kind: CloseKind,
) {
    close_before_channel(stream).await;
    on_cause(CloseCause::new(kind));
}

/// Close a connection refused at accept: FIN after zero bytes written, and
/// never RST (D10.2's one behaviour for every failure before the channel).
///
/// Linux answers a close with unread bytes in the receive queue with RST,
/// and a peer refused at accept has usually sent its first flight already.
/// So the write side is shut first (the FIN), then what has already
/// arrived, at most one initiator flight (D10.1), is read and dropped
/// without waiting, and only then is the socket closed. Nothing here
/// waits for the peer: a refused connection holds no task.
pub(crate) async fn close_before_channel(mut stream: TcpStream) {
    drop(stream.shutdown().await);
    // `into_std` leaves the socket non-blocking, so each read takes only
    // what the kernel already holds.
    let Ok(socket) = stream.into_std() else {
        return;
    };
    drain_initiator_flight(socket, INITIATOR_FLIGHT_LEN);
}

/// Drop up to `left` bytes the kernel already holds, without waiting.
///
/// The socket is non-blocking (`TcpStream::into_std` extracts the fd and
/// does not clear that flag). A read therefore takes only what has
/// arrived. Bytes still unread when the socket is dropped are what Linux
/// answers with RST (D10.2), so both closes that must end in FIN — a
/// refusal that does not linger, and a linger that has finished — drain
/// here before the drop.
pub(crate) fn drain_initiator_flight(mut socket: std::net::TcpStream, left: usize) {
    let mut flight = [0u8; INITIATOR_FLIGHT_LEN];
    let mut left = left.min(flight.len());
    while left > 0 {
        match std::io::Read::read(&mut socket, &mut flight[..left]) {
            Ok(0) => break,
            Ok(read) => left = left.saturating_sub(read),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

struct ChannelOpen {
    kind: ChannelChoice,
    network_id: NetworkId,
    handshake_within: Tick,
    gap_within: Option<Tick>,
    tally: Arc<HandshakeTally>,
    send_queue_bytes: usize,
    peer: SocketAddr,
    role: Role,
}

enum GapEnd {
    /// The peer's whole handshake message arrived: the gap ends.
    HandshakeMessage,
    Dropped,
    Timeout,
    Closed,
}

struct GapWatch<C: Clock> {
    owner: OwnerHandle<C>,
    rx: oneshot::Receiver<()>,
}

struct ArmedGap<C: Clock> {
    watch: GapWatch<C>,
    established: oneshot::Sender<()>,
}

fn arm_gap<C>(engine: &Handle<C>, within: Option<Tick>) -> Result<Option<ArmedGap<C>>, Observed>
where
    C: Clock + Clone,
{
    let Some(within) = within else {
        return Ok(None);
    };
    let owner = engine
        .register(OwnerClass::Transport)
        .map_err(|_| Observed::OwnFailure)?;
    let now = owner.clock().now();
    let deadline = Tick::new(now.get().saturating_add(within.get()));
    if owner.arm(deadline).is_err() {
        ignore(owner.deregister());
        return Err(Observed::OwnFailure);
    }
    tracing::debug!(
        owner = ?owner.id(),
        armed_at = now.get(),
        deadline = deadline.get(),
        "clearnet gap armed"
    );
    let (established, rx) = oneshot::channel();
    Ok(Some(ArmedGap {
        watch: GapWatch { owner, rx },
        established,
    }))
}

/// The wake future is pinned once inside this function. Rebuilding it on
/// each poll of the outer select would drop a wake the slot had stored.
///
/// The gap measures the peer's silence (Rick, 2026-10-14): it ends at the
/// peer's first complete handshake frame (`frame`, set by the reader), and a
/// fired wake waits one IO driver turn for it (`SilenceGap`). The strand's
/// verdict is this node's own work and only logs here.
async fn watch_gap<C: Clock>(watch: Option<GapWatch<C>>, frame: Arc<AtomicBool>) -> GapEnd {
    let Some(watch) = watch else {
        return std::future::pending().await;
    };
    let mut wake = std::pin::pin!(watch.owner.wait_wake_async());
    let mut rx = watch.rx;
    let mut verdict_open = true;
    let mut gap = shekyl_capped_stream::SilenceGap::new();
    let end = std::future::poll_fn(|cx| {
        if verdict_open {
            if let Poll::Ready(result) = Pin::new(&mut rx).poll(cx) {
                verdict_open = false;
                if result.is_err() {
                    return Poll::Ready(GapEnd::Dropped);
                }
                tracing::debug!("clearnet session established (the strand's verdict)");
            }
        }
        match ready!(gap.poll(&frame, wake.as_mut(), cx)) {
            None => Poll::Ready(GapEnd::HandshakeMessage),
            Some(Ok(_)) => Poll::Ready(GapEnd::Timeout),
            Some(Err(_)) => Poll::Ready(GapEnd::Closed),
        }
    })
    .await;
    ignore(watch.owner.deregister());
    end
}

async fn serve<C>(
    stream: TcpStream,
    engine: Handle<C>,
    open: &OpenSocket,
    admitted: &Publish,
    job: ChannelOpen,
) -> DialEnd
where
    C: Clock + Clone + Send + 'static,
{
    let conn = open.id().get();
    let (mut read, write) = stream.into_split();
    let StreamEnds {
        session,
        writer_queue,
        hold,
        overfull,
        inbound,
    } = StreamEnds::open(job.send_queue_bytes);
    let opened = open_channel(
        &job,
        &mut read,
        write,
        &engine,
        writer_queue,
        Arc::clone(&overfull),
        conn,
    )
    .await;
    let (mut writer, recv) = match opened {
        Ok(opened) => opened,
        Err(observed) => {
            let end = observed.end();
            inbound.seal(&hold, end);
            drop(hold);
            return end;
        }
    };
    let (watch, gap_tx) = match arm_gap(&engine, job.gap_within) {
        Ok(Some(armed)) => (Some(armed.watch), Some(armed.established)),
        Ok(None) => (None, None),
        Err(observed) => {
            return end_connection(
                hold,
                &inbound,
                WriteJoin::Pending(&mut writer),
                observed.end(),
            )
            .await;
        }
    };
    let published = Admitted {
        open: open.clone(),
        session,
        ip: job.peer.ip(),
        port: job.peer.port(),
        gap: gap_tx,
    };
    if !admitted(published) {
        return end_connection(
            hold,
            &inbound,
            WriteJoin::Pending(&mut writer),
            Observed::OwnFailure.end(),
        )
        .await;
    }
    let inbound_close = inbound.clone();
    let frame = Arc::new(AtomicBool::new(false));
    let handshake = match job.role {
        Role::Responder => HandshakeKind::Request,
        Role::Initiator => HandshakeKind::Reply,
    };
    let read_fut = read_half(
        read,
        recv,
        inbound,
        Arc::clone(&overfull),
        conn,
        HandshakeMessage::new(handshake),
        Arc::clone(&frame),
    );
    tokio::pin!(read_fut);
    let mut gap_open = watch.is_some();
    let gap_fut = watch_gap(watch, frame);
    tokio::pin!(gap_fut);
    loop {
        // Buffered input first: a frame that arrived before the deadline is
        // read even when this task resumes after it, then the gap is looked
        // at (Rick, 2026-10-14).
        tokio::select! {
            biased;
            read_cause = &mut read_fut => {
                return end_connection(
                    hold,
                    &inbound_close,
                    WriteJoin::Pending(&mut writer),
                    read_side_end(read_cause),
                )
                .await;
            }
            end = gap_fut.as_mut(), if gap_open => {
                gap_open = false;
                match end {
                    GapEnd::HandshakeMessage => {
                        tracing::debug!(conn, "clearnet handshake frame received; the gap ends");
                    }
                    GapEnd::Dropped | GapEnd::Closed => {
                        return end_connection(
                            hold,
                            &inbound_close,
                            WriteJoin::Pending(&mut writer),
                            DialEnd::local_close_after_channel(),
                        )
                        .await;
                    }
                    GapEnd::Timeout => {
                        return end_connection(
                            hold,
                            &inbound_close,
                            WriteJoin::Pending(&mut writer),
                            DialEnd::levin_handshake_timeout(),
                        )
                        .await;
                    }
                }
            }
            write_cause = &mut writer => {
                let end = write_cause
                    .ok()
                    .flatten()
                    .map_or_else(DialEnd::local_close_after_channel, write_side_end);
                return end_connection(hold, &inbound_close, WriteJoin::Finished, end).await;
            }
        }
    }
}

/// Whether `select` has already polled the writer to completion.
///
/// A completed [`tokio::task::JoinHandle`] panics if it is polled again.
/// [`WriteJoin::Finished`] is that arm. The others still hold a running task.
enum WriteJoin<'a> {
    Pending(&'a mut tokio::task::JoinHandle<Option<CloseCause>>),
    Finished,
}

/// Seal both ends. Abort the writer only when this select has not joined it.
async fn end_connection(
    hold: QueueHold,
    inbound: &InboundEnd,
    writer: WriteJoin<'_>,
    end: DialEnd,
) -> DialEnd {
    inbound.seal(&hold, end);
    drop(hold);
    if let WriteJoin::Pending(writer) = writer {
        writer.abort();
        drop(writer.await);
    }
    end
}

async fn open_channel<C>(
    job: &ChannelOpen,
    read: &mut OwnedReadHalf,
    write: OwnedWriteHalf,
    engine: &Handle<C>,
    outbound: ByteQueue,
    overfull: Arc<Overfull>,
    conn: u64,
) -> Result<(tokio::task::JoinHandle<Option<CloseCause>>, SeamRecv), Observed>
where
    C: Clock + Clone + Send + 'static,
{
    let started = Instant::now();
    let role_name = match job.role {
        Role::Responder => "responder",
        Role::Initiator => "initiator",
    };
    let kind_name = match job.kind {
        ChannelChoice::Native => "native",
        ChannelChoice::Noise => "noise",
    };
    let opened = match (job.kind, job.role) {
        (ChannelChoice::Native, _) => {
            let (setup_tx, setup_rx) = tokio::sync::oneshot::channel();
            let writer = tokio::spawn(write_half(write, setup_rx, outbound, overfull, conn));
            drop(setup_tx.send(Setup::Native));
            Ok((writer, SeamRecv::Native))
        }
        (ChannelChoice::Noise, Role::Responder) => {
            let (setup_tx, setup_rx) = tokio::sync::oneshot::channel();
            let writer = tokio::spawn(write_half(
                write,
                setup_rx,
                outbound,
                Arc::clone(&overfull),
                conn,
            ));
            let mut setup_tx = Some(setup_tx);
            match handshake::noise_handshake(
                read,
                engine,
                &job.network_id,
                job.handshake_within,
                &job.tally,
                &mut setup_tx,
                conn,
            )
            .await
            {
                Ok(recv) => Ok((writer, recv)),
                Err(observed) => {
                    drop(setup_tx);
                    drop(writer.await);
                    Err(observed)
                }
            }
        }
        (ChannelChoice::Noise, Role::Initiator) => {
            let (write, send, recv) = handshake::initiator_handshake(
                read,
                write,
                engine,
                &job.network_id,
                job.handshake_within,
                &job.tally,
                conn,
            )
            .await?;
            let (setup_tx, setup_rx) = tokio::sync::oneshot::channel();
            let writer = tokio::spawn(write_half(write, setup_rx, outbound, overfull, conn));
            if setup_tx
                .send(Setup::Noise {
                    flight: Vec::new(),
                    send,
                })
                .is_err()
            {
                return Err(Observed::OwnFailure);
            }
            Ok((writer, recv))
        }
    };
    if opened.is_ok() {
        tracing::info!(
            conn,
            role = role_name,
            kind = kind_name,
            handshake_ns = handshake::span_ns(started.elapsed()),
            "clearnet channel established"
        );
    }
    opened
}

async fn write_half(
    mut write: OwnedWriteHalf,
    setup: tokio::sync::oneshot::Receiver<Setup>,
    outbound: ByteQueue,
    overfull: Arc<Overfull>,
    conn: u64,
) -> Option<CloseCause> {
    let setup = setup.await.ok()?;
    let mut seam = match setup {
        Setup::Native => SeamSend::Native,
        Setup::Noise { flight, send } => {
            if !flight.is_empty() {
                let started = Instant::now();
                if !handshake::write_budgeted(&mut write, conn, &flight).await {
                    return Some(CloseCause::new(CloseKind::IoError));
                }
                tracing::info!(
                    conn,
                    write_ns = handshake::span_ns(started.elapsed()),
                    "clearnet responder message2"
                );
            }
            SeamSend::Noise(send)
        }
    };
    let mut stall = shekyl_capped_stream::WriteStall::new(conn);
    let mut sizes = SizeTap::new(Way::Sent, conn);
    let cause = write_capped(
        &mut write,
        &outbound,
        &overfull,
        &node_gate(),
        &mut stall,
        |plain| {
            sizes.feed(plain);
            seam.encode(plain)
                .map(Cow::Owned)
                .map_err(|_| CloseKind::RecordRejected)
        },
    )
    .await;
    tracing::info!(conn, stall = %stall, "write stall");
    Some(cause)
}

async fn read_half(
    mut read: OwnedReadHalf,
    mut seam: SeamRecv,
    inbound: shekyl_capped_stream::InboundEnd,
    overfull: Arc<Overfull>,
    conn: u64,
    mut handshake: HandshakeMessage,
    frame: Arc<AtomicBool>,
) -> CloseCause {
    // The responder's timestamps (Rick, 2026-10-14): first byte read.
    let mut first_read = true;
    let mut sizes = SizeTap::new(Way::Received, conn);
    // The peer's handshake message, over the plaintext the seam hands up:
    // it ends the handshake gap.
    read_capped(&mut read, inbound, &overfull, &node_gate(), conn, |chunk| {
        if first_read {
            first_read = false;
            tracing::debug!(conn, "clearnet first bytes read");
        }
        let plain = seam.push(chunk).map_err(|_| CloseKind::RecordRejected)?;
        for piece in &plain {
            sizes.feed(piece);
        }
        if !handshake.complete() && plain.iter().any(|piece| handshake.feed(piece)) {
            frame.store(true, Ordering::Release);
        }
        Ok(plain)
    })
    .await
}

fn ignore<E>(result: Result<(), E>) {
    if let Err(_err) = result {}
}

impl HandshakeTally {
    pub(crate) fn queue(&self) {
        self.queued.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn dequeue(&self) {
        self.queued.fetch_sub(1, Ordering::Release);
    }

    pub(crate) fn compute(&self) {
        self.computed.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn skip(&self) {
        self.skipped.fetch_add(1, Ordering::Release);
    }
}

pub fn zero_tally() -> HandshakeTally {
    HandshakeTally {
        computed: AtomicU64::new(0),
        skipped: AtomicU64::new(0),
        queued: AtomicU64::new(0),
    }
}

/// A direct dial's SYN retransmissions, where the system lets the dial set
/// them (Windows): one resend of a lost SYN, at +1.0 s inside the 1.415 s
/// direct dial deadline, as Linux makes, and one retry after a reset, so a
/// refusal is reported in about 0.5 s. Windows' default retries a refusal for
/// about 2.0 s, past that deadline, and a refusing peer then ended as the
/// deadline's timeout instead of its refusal (measured on Windows 11,
/// shekyl-dev `data/windows-refused-connect/`, 2026-11-03). The value is the
/// direct deadline's: a dial to the operator's proxy runs against the proxied
/// deadline, the Tor dial's 120 s, which the system's own retries fit inside,
/// so its socket keeps them.
#[cfg(windows)]
const SYN_RETRANSMISSIONS: u8 = 1;

/// The socket for one dial to `target`: the peer when `direct`, or the
/// operator's proxy. Only a direct dial's socket takes
/// `SYN_RETRANSMISSIONS`.
fn dial_socket(target: SocketAddr, direct: bool) -> std::io::Result<TcpSocket> {
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(windows)]
    if direct {
        cap_syn_retransmissions(&socket);
    }
    #[cfg(not(windows))]
    let _ = direct;
    Ok(socket)
}

/// Apply [`SYN_RETRANSMISSIONS`]. A system that refuses the option still
/// dials, with its default retries, and says so once.
#[cfg(windows)]
fn cap_syn_retransmissions(socket: &TcpSocket) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if let Err(err) = shekyl_win_sec::cap_syn_retransmissions(socket, SYN_RETRANSMISSIONS) {
        if !WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "clearnet: the system refused the dial socket's SYN retry cap ({err}); a refused connect then takes about 2 s and ends as the dial deadline's timeout"
            );
        }
    }
}

#[cfg(test)]
#[path = "close_tests.rs"]
mod close_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// How long a connect from a `dial_socket` takes to be refused, and what
    /// it ends with.
    #[cfg(windows)]
    /// `direct`'s socket, refused by a port this test holds bound and not
    /// listening. The port stays ours through the connect, so a parallel test
    /// cannot accept it, including between Windows' SYN retries.
    async fn refused_after(direct: bool) -> (std::io::ErrorKind, Duration) {
        let refusing = TcpSocket::new_v4().expect("socket");
        refusing
            .bind(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)))
            .expect("bind");
        let target = refusing.local_addr().expect("addr");
        let started = Instant::now();
        let err = dial_socket(target, direct)
            .expect("a socket")
            .connect(target)
            .await
            .expect_err("nothing listens");
        drop(refusing);
        (err.kind(), started.elapsed())
    }

    /// On Windows a direct dial's refused connect is reported well inside the
    /// 1.415 s dial deadline: about 0.5 s at the cap of one SYN retry, where
    /// the system's default takes about 2.0 s. Dropping the cap from
    /// `dial_socket` makes this red on Windows.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_refused_direct_connect_is_reported_inside_the_dial_deadline() {
        let (kind, took) = refused_after(true).await;
        assert_eq!(kind, std::io::ErrorKind::ConnectionRefused);
        assert!(took < Duration::from_secs(1), "refused after {took:?}");
    }

    /// A dial to the operator's proxy keeps the system's SYN retries: its
    /// deadline is the proxied one, which they fit inside. On Windows the
    /// default refusal takes about 2.0 s. Capping the proxy's socket too makes
    /// this red on Windows.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_proxy_dial_keeps_the_systems_syn_retries() {
        let (kind, took) = refused_after(false).await;
        assert_eq!(kind, std::io::ErrorKind::ConnectionRefused);
        assert!(took >= Duration::from_secs(1), "refused after {took:?}");
    }

    #[tokio::test]
    async fn a_joined_writer_is_not_polled_again() {
        let ends = StreamEnds::open(8);
        let mut writer = tokio::spawn(async { Some(CloseCause::new(CloseKind::IoError)) });
        let joined = (&mut writer).await.ok().flatten().expect("writer cause");
        let end = end_connection(
            ends.hold,
            &ends.inbound,
            WriteJoin::Finished,
            write_side_end(joined),
        )
        .await;
        assert_eq!(end.cause().kind(), CloseKind::IoError);
    }
}
