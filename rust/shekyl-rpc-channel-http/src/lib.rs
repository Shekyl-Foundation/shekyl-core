// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! HTTP over an RPC channel session (`docs/design/RPC_CHANNEL.md` §6.3),
//! for any program that serves the channel. The daemon is the first; the
//! staking service is the second, and its channel carries the same HTTP
//! JSON-RPC with the same time-limit header and the same progress records
//! (`docs/design/STAKING_SERVICE.md` STS-Q6).
//!
//! The handshake, the admission and the session's place in the index are
//! [`shekyl_rpc_channel_server`]'s, which holds no HTTP. A host's
//! `Host::serve` is handed an opened session and calls [`serve`] with it.
//!
//! - **One message at a time.** [`serve`] reads only the bytes of the
//!   request it is serving, and the next request is not read until this
//!   one is answered. The wrapper that does this is not a host's to build:
//!   a host that served the stream itself would skip the removal check.
//! - **The running call** ([`call`]). What a hang-up does to it and how
//!   long it may run, told by the handler. The channel's reader and the
//!   plaintext reader ([`hangup`]) act on it. A host does not: the
//!   plaintext hold is the wrong question on a session that serves many
//!   requests.
//! - **The loop** ([`serve`]). The session's removal is read before
//!   anything else, the listener's stop shuts the session down gracefully,
//!   and no timer of hyper's is set.
//!
//! **What a host brings.** A service, in hyper's sense, that answers one
//! request: its router, with whatever it stamps on each request already
//! layered on. Its methods, its authority, the answer to a session past
//! its key's cap, and every reader of a message's submission claim stay
//! the host's. A plaintext listener brings [`hangup::HoldHangUp`] around
//! its socket and the same [`call::CallWatch`] its handlers begin.

#![deny(unsafe_code)]

pub mod call;
pub mod hangup;
mod message;

use std::error::Error as StdError;

use hyper::body::{Body, Incoming};
use hyper::server::conn::http1;
use hyper::service::HttpService;
use hyper_util::rt::TokioIo;
use shekyl_rpc_channel_server::sessions::Closing;
use shekyl_rpc_channel_server::Stop;
use shekyl_rpc_stream::RecordStream;
use tokio::io::{AsyncRead, AsyncWrite};

use call::CallWatch;
use message::OneMessage;

/// Serve HTTP on one session until it ends: `service` answers each
/// request, one message at a time, and `watch` is the connection's running
/// call.
///
/// `watch` is the value the host gives its handlers. The loop's reader and
/// those handlers are the two sides of one call; a second watch would send
/// no progress and would never see a hang-up. The one-message wrapper is
/// built here. A host does not wrap the stream itself.
///
/// - `closing` is read first. A session whose key was removed or lowered
///   serves no request that reaches it afterwards (§5), and returns here.
/// - At `stop` the watch is told, hyper stops reading after the request it
///   is serving, and the call running is waited for.
/// - No hyper timer is set: the record stream owns the idle and the stalls
///   (§6.3), so a session is not opened again through a new handshake.
///
/// The stream is dropped when this returns, and with it the session's
/// place in the index.
pub async fn serve<T, S, B>(
    stream: RecordStream<T>,
    service: S,
    watch: CallWatch,
    mut closing: Closing,
    mut stop: Stop,
) where
    T: AsyncRead + AsyncWrite + Unpin,
    S: HttpService<Incoming, ResBody = B>,
    S::Error: Into<Box<dyn StdError + Send + Sync>>,
    B: Body + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    // One HTTP message at a time. A message's submission claim is that
    // message's bytes, not the last record hyper would otherwise read
    // ahead into.
    let stream = OneMessage::new(stream, watch.clone());
    let mut served =
        std::pin::pin!(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
    let mut shutting_down = false;
    loop {
        // The removal is read first. Polled in random order, hyper could
        // read and answer a request in the same wake that also saw the
        // close.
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

/// Answer the first request on `stream` with `service` and close: what a
/// host does with a session it will not keep, such as one past its key's
/// cap (RT-O37). The client is authenticated, so it is told why. The body
/// is the host's.
pub async fn answer_once<T, S, B>(stream: RecordStream<T>, service: S)
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: HttpService<Incoming, ResBody = B>,
    S::Error: Into<Box<dyn StdError + Send + Sync>>,
    B: Body + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    let served = http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service);
    drop(served.await);
}
