// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Copy socket bytes through the cap.
//!
//! `encode` and `decode` are the connector's framing. An identity pair
//! copies the bytes. A seam seals and opens them. The queue's discard is
//! selected beside the socket write, so a session this node closes does
//! not wait for a peer that has stopped reading.
//!
//! A grant is held only across the socket call. Drop returns whatever
//! the socket did not take, including when the call is cancelled.

use std::borrow::Cow;

use shekyl_transport_layer::{
    CloseCause, CloseKind, LinkDirection, MessageClass, SocketId, SocketName,
};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::gate::{HeldGrant, LinkGate};
use crate::queue::ByteQueue;
use crate::read::{read_socket, ReadyRead, SocketStop};
use crate::session::InboundEnd;
use crate::sizes::{SizeTap, Way};
use crate::stall::WriteStall;

/// Write every byte of `bytes` under the up budget.
///
/// One message is recorded when the whole buffer has been accepted.
/// `false` is a socket that stopped first; the grant has already returned
/// what that socket did not take. Dropping this future does the same.
pub async fn write_granted<W>(
    write: &mut W,
    bytes: &[u8],
    gate: &LinkGate,
    conn: SocketId,
    class: MessageClass,
) -> bool
where
    W: AsyncWrite + Unpin,
{
    let mut off = 0usize;
    while off < bytes.len() {
        let grant = HeldGrant::acquire(
            gate,
            LinkDirection::Up,
            conn,
            class,
            u64::try_from(bytes.len() - off).unwrap_or(u64::MAX),
        )
        .await;
        match write_accepted(write, &bytes[off..], grant, || {}).await {
            Ok(0) => continue,
            Ok(n) => off += n,
            Err(()) => return false,
        }
    }
    gate.record_message(LinkDirection::Up, conn);
    true
}

/// Write every byte, and call `on_accept` with each slice the socket took.
///
/// The hook runs before the next attempt. A prefix is therefore counted
/// when a later write in the same grant fails, at the instant that slice
/// was accepted.
async fn write_counted<W, F>(write: &mut W, bytes: &[u8], mut on_accept: F) -> Result<(), usize>
where
    W: AsyncWrite + Unpin,
    F: FnMut(u64),
{
    let mut wrote = 0usize;
    while wrote < bytes.len() {
        match write.write(&bytes[wrote..]).await {
            Ok(0) | Err(_) => return Err(wrote),
            Ok(n) => {
                wrote += n;
                on_accept(u64::try_from(n).unwrap_or(u64::MAX));
            }
        }
    }
    Ok(())
}

/// Write `bytes` up to `grant`, and accept each slice the socket takes.
///
/// `Ok(0)` is a grant that covered nothing. `Ok(n)` is a grant that was
/// fully accepted. `Err` is a socket that stopped; the grant's drop
/// returns the tail.
async fn write_accepted<W, F>(
    write: &mut W,
    bytes: &[u8],
    mut grant: HeldGrant,
    mut on_accept: F,
) -> Result<usize, ()>
where
    W: AsyncWrite + Unpin,
    F: FnMut(),
{
    let room = grant.room(bytes.len());
    if room == 0 {
        return Ok(0);
    }
    write_counted(write, &bytes[..room], |n| {
        on_accept();
        grant.accept(n);
    })
    .await
    .map(|()| room)
    .map_err(|_| ())
}

/// Bytes read from the socket in one turn.
///
/// This is not a frame size. The connector's `decode` decides where a
/// frame ends. Both connectors share this buffer so the read size cannot
/// drift between them.
pub const READ_CHUNK_BYTES: usize = 8 * 1024;

/// Write queued bytes until the queue closes.
///
/// `stall` names the socket, as the socket table minted it: the budget
/// keys on its id, and the size record's lines carry its id and connector.
/// Each queued buffer is fed to the tap before `encode` sees it.
/// `encode` turns one queued buffer into the socket bytes. An empty
/// encoding is not written. A buffer's bytes go back to its lane when its
/// write finishes. While the writer waits on the up budget the queue says
/// so ([`ByteQueue::limited`]): what holds the bytes is then this node.
pub async fn write_capped<W, F>(
    write: &mut W,
    outbound: &ByteQueue,
    gate: &LinkGate,
    stall: &mut WriteStall,
    mut encode: F,
) -> CloseCause
where
    W: AsyncWrite + Unpin,
    F: for<'a> FnMut(&'a [u8]) -> Result<Cow<'a, [u8]>, CloseKind>,
{
    let socket = stall.socket();
    let _lease = gate.lease(LinkDirection::Up, socket.id());
    let mut sizes = SizeTap::new(Way::Sent, socket);
    let cause = write_queued(write, outbound, gate, stall, &mut sizes, &mut encode).await;
    outbound.set_limited(false);
    stall.fold();
    cause
}

/// The up grant for `want` bytes. A wait for it is marked on `outbound`
/// from the first poll that does not grant to the grant.
async fn grant_up(
    outbound: &ByteQueue,
    gate: &LinkGate,
    conn: SocketId,
    class: MessageClass,
    want: usize,
) -> HeldGrant {
    let mut acquire = std::pin::pin!(HeldGrant::acquire(
        gate,
        LinkDirection::Up,
        conn,
        class,
        u64::try_from(want).unwrap_or(u64::MAX),
    ));
    let grant = tokio::select! {
        biased;
        grant = &mut acquire => Some(grant),
        () = std::future::ready(()) => None,
    };
    match grant {
        Some(grant) => grant,
        None => {
            outbound.set_limited(true);
            let grant = acquire.await;
            outbound.set_limited(false);
            grant
        }
    }
}

async fn write_queued<W, F>(
    write: &mut W,
    outbound: &ByteQueue,
    gate: &LinkGate,
    stall: &mut WriteStall,
    sizes: &mut SizeTap,
    encode: &mut F,
) -> CloseCause
where
    W: AsyncWrite + Unpin,
    F: for<'a> FnMut(&'a [u8]) -> Result<Cow<'a, [u8]>, CloseKind>,
{
    let conn = stall.socket().id();
    let stamp = gate.byte_stamp(LinkDirection::Up, conn);
    loop {
        let taken = match outbound.pop().await {
            Ok(taken) => taken,
            Err(closed) => {
                shutdown(write).await;
                return CloseCause::new(closed.kind());
            }
        };
        sizes.feed(&taken.bytes);
        let wire = match encode(&taken.bytes) {
            Ok(wire) => wire,
            Err(kind) => {
                outbound.release(taken);
                shutdown(write).await;
                return CloseCause::new(kind);
            }
        };
        let mut off = 0usize;
        while off < wire.len() {
            let grant = tokio::select! {
                biased;
                closed = outbound.discarded() => {
                    shutdown(write).await;
                    return CloseCause::new(closed.kind());
                }
                grant = grant_up(outbound, gate, conn, taken.class, wire.len() - off) => grant,
            };
            if grant.room(wire.len() - off) == 0 {
                continue;
            }
            stall.begin();
            // The pinned write owns the grant. The block ends, and drops
            // that write, before anything else borrows the socket.
            let result = {
                let mut attempt =
                    std::pin::pin!(write_accepted(write, &wire[off..], grant, || stamp.store(),));
                tokio::select! {
                    biased;
                    closed = outbound.discarded() => Err(Some(closed.kind())),
                    result = &mut attempt => result.map_err(|()| None),
                }
            };
            match result {
                Ok(wrote) => {
                    stall.complete();
                    off += wrote;
                }
                Err(closed) => {
                    // A write this node's close cut off is not a stall the
                    // peer made; one the socket ended is complete.
                    if closed.is_some() {
                        stall.cancel();
                    } else {
                        stall.complete();
                    }
                    shutdown(write).await;
                    return CloseCause::new(closed.unwrap_or(CloseKind::IoError));
                }
            }
        }
        if !wire.is_empty() {
            gate.record_message(LinkDirection::Up, conn);
        }
        drop(wire);
        outbound.release(taken);
    }
}

/// Read socket bytes until the peer or the caller stops.
///
/// `socket` is the name the socket table minted: the budget keys on its
/// id, and the size record's lines carry its id and connector. Each piece
/// `decode` returns is fed to the tap before it is queued for the session.
/// `decode` turns one read into session frames. A slow [`crate::Session::recv`]
/// stops this function on a full inbound queue, and TCP pushes back on
/// the peer.
///
/// The returned cause is what this shared code observed. It is not stored
/// on `inbound`: the connector stamps it with its own table and seals the
/// session, so the first end a session holds is the connector's.
pub async fn read_capped<R, F>(
    read: &mut R,
    inbound: InboundEnd,
    gate: &LinkGate,
    socket: SocketName,
    mut decode: F,
) -> CloseCause
where
    R: ReadyRead + Unpin,
    F: FnMut(&[u8]) -> Result<Vec<Vec<u8>>, CloseKind>,
{
    let _lease = gate.lease(LinkDirection::Down, socket.id());
    let mut sizes = SizeTap::new(Way::Received, socket);
    read_queued(read, &inbound, gate, socket.id(), &mut sizes, &mut decode).await
}

async fn read_queued<R, F>(
    read: &mut R,
    inbound: &InboundEnd,
    gate: &LinkGate,
    conn: SocketId,
    sizes: &mut SizeTap,
    decode: &mut F,
) -> CloseCause
where
    R: ReadyRead + Unpin,
    F: FnMut(&[u8]) -> Result<Vec<Vec<u8>>, CloseKind>,
{
    let mut buf = [0u8; READ_CHUNK_BYTES];
    let stamp = gate.byte_stamp(LinkDirection::Down, conn);
    loop {
        let n = match read_socket(read, &mut buf, gate, conn, MessageClass::Session).await {
            Ok(n) => n,
            Err(SocketStop::Eof) => return CloseCause::new(CloseKind::PeerClosed),
            Err(SocketStop::Failed) => return CloseCause::new(CloseKind::IoError),
        };
        stamp.store();
        gate.record_message(LinkDirection::Down, conn);
        let pieces = match decode(&buf[..n]) {
            Ok(pieces) => pieces,
            Err(kind) => return CloseCause::new(kind),
        };
        for piece in pieces {
            sizes.feed(&piece);
            if inbound.send(piece).await.is_err() {
                return CloseCause::new(CloseKind::LocalClose);
            }
        }
    }
}

async fn shutdown<W: AsyncWrite + Unpin>(write: &mut W) {
    drop(write.shutdown().await);
}

#[cfg(test)]
#[path = "copy_tests.rs"]
mod tests;
