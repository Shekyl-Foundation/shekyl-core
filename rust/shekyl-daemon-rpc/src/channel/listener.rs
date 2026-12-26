// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon as the channel's host (`rpc-listen`; `RPC_CHANNEL.md` §4,
//! §6.2, §7).
//!
//! The handshake, the admission and the session's registration are the
//! channel server's ([`shekyl_rpc_channel_server::listener`]). Each
//! accepted connection is admitted through the daemon's one connection
//! tracker first. What the daemon does with a session is here: the record
//! stream carries HTTP into the router, every request stamped with the
//! connection's authority and its [`ChannelCall`] (RT-O32).
//!
//! **A stop waits for every connection**, as a plaintext listener's does.
//! A session is shut down gracefully.

use std::sync::Arc;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE;
use shekyl_rpc_channel::SESSIONS_PER_CLIENT;
use shekyl_rpc_channel_server::listener::{Accept, PeerLabel};
use shekyl_rpc_channel_server::{Admitted, Host, Keyed, Opened, Server};
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_stream::RecordStream;
use shekyl_rpc_types::errors::RpcError;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Channel, ChannelCall};
use crate::authority::Authority;
use crate::conn_limit::{AdmitAs, LimitedListener};

/// The daemon's legs: its listeners, and the console's.
type Leg = shekyl_rpc_channel_server::listener::Leg<Keyed>;

/// A connection's peer at one of the daemon's listeners, as the daemon's
/// log names it. The console's leg is a socket or a pipe only the serving
/// account and an administrator can open, with no address worth a line:
/// the words for it are the daemon's.
pub struct Peer<A>(A);

impl PeerLabel for Peer<std::net::SocketAddr> {
    fn label(&self) -> String {
        self.0.label()
    }

    fn source(&self) -> String {
        self.0.source()
    }
}

#[cfg(unix)]
impl PeerLabel for Peer<tokio::net::unix::SocketAddr> {
    fn label(&self) -> String {
        "the console's socket".to_owned()
    }
}

#[cfg(windows)]
impl PeerLabel for Peer<()> {
    fn label(&self) -> String {
        "the console's pipe".to_owned()
    }
}

/// The daemon's connections come through its one connection tracker.
impl<L> Accept for LimitedListener<L>
where
    L: AdmitAs,
    L::Addr: std::fmt::Debug,
    Peer<L::Addr>: PeerLabel,
    L::Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Io = <Self as axum::serve::Listener>::Io;
    type Addr = Peer<L::Addr>;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, addr) = axum::serve::Listener::accept(self).await;
        (io, Peer(addr))
    }
}

/// One listener's host: the channel, and the one router, not yet stamped.
/// Each connection stamps its own authority.
struct Serving {
    channel: Arc<Channel>,
    router: Router,
}

/// Serve the channel's `leg` on `listener` until `signal` completes, then
/// wait for every connection to end. `router` is the one router, not yet
/// stamped: each connection stamps its own authority.
pub(crate) async fn serve<L>(
    listener: LimitedListener<L>,
    leg: Leg,
    channel: Arc<Channel>,
    router: Router,
    signal: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()>
where
    L: AdmitAs,
    L::Addr: std::fmt::Debug,
    Peer<L::Addr>: PeerLabel,
    L::Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_within(listener, leg, channel, router, signal, HANDSHAKE_DEADLINE).await
}

/// [`serve`], each handshake bounded by `handshake_deadline`. A test gives
/// a deadline far past its own limit, so that only the stop can end a
/// handshake inside that limit, however slow the host.
pub(super) async fn serve_within<L>(
    listener: LimitedListener<L>,
    leg: Leg,
    channel: Arc<Channel>,
    router: Router,
    signal: impl std::future::Future<Output = ()> + Send + 'static,
    handshake_deadline: std::time::Duration,
) -> std::io::Result<()>
where
    L: AdmitAs,
    L::Addr: std::fmt::Debug,
    Peer<L::Addr>: PeerLabel,
    L::Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    shekyl_rpc_channel_server::listener::serve_within(
        listener,
        leg,
        Arc::new(Serving { channel, router }),
        signal,
        handshake_deadline,
    )
    .await;
    Ok(())
}

impl Host for Serving {
    type Grants = GrantSet;

    /// The client key's one place at the pool, shared by its sessions. The
    /// console offers through the operator's.
    type Place = Option<crate::submit::ClientPlace>;

    const NAME: &'static str = "this node";

    fn server(&self) -> &Server<GrantSet> {
        &self.channel.server
    }

    fn place(&self, client: &[u8; 32], admitted: Admitted<GrantSet>) -> Self::Place {
        match admitted {
            Admitted::Console(Keyed) => None,
            Admitted::Client(_) => crate::submit::client_place(*client),
        }
    }

    async fn serve<S>(&self, session: Opened<GrantSet, Self::Place, S>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Opened {
            client,
            admitted,
            grant,
            place,
            stream,
            mut closing,
            mut stop,
        } = session;
        let console = admitted == Admitted::Console(Keyed);
        let authority = Authority::channel(grant, console);
        // One HTTP message at a time. The submission claim is that message's
        // bytes, not the last record hyper would otherwise read ahead into.
        let shape = stream.inbound_shape();
        let watch = crate::hangup::CallWatch::default();
        let stream = super::message::OneMessage::new(stream, watch.clone());
        let call = ChannelCall {
            client,
            console,
            shape,
        };
        let app = self
            .router
            .clone()
            .layer(axum::middleware::from_fn(move |request, next| {
                crate::authority::stamp_channel(authority, call.clone(), request, next)
            }));
        let app = match place {
            Some(place) => app.layer(axum::Extension(place)),
            None => app,
        }
        .layer(axum::Extension(watch.clone()));
        // No hyper timer: the record stream owns the idle and the stalls (§6.3,
        // step 2), so a session is not opened again through a new handshake.
        let mut served = std::pin::pin!(http1::Builder::new()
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
                () = stop.stopped(), if !shutting_down => {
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
    /// with `bound.sessions` and the connection closes.
    async fn refuse_at_cap<S>(&self, stream: RecordStream<S>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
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
        drop(served.await);
    }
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
