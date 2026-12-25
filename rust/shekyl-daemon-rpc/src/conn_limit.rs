// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! Purpose-built connection limiting and accounting for the Axum daemon RPC.
//!
//! Inbound daemon RPC caps concurrent TCP connections in three dimensions —
//! `--rpc-max-connections` (total), `--rpc-max-connections-per-public-ip`, and
//! `--rpc-max-connections-per-private-ip`. This is a native Rust implementation
//! layered on `axum::serve`'s [`Listener`] trait, not a port of the inherited
//! epee acceptor: a [`LimitedListener`] wraps the TCP listener and admits or
//! rejects each connection against a shared [`ConnTracker`], handing accepted
//! sockets back as a [`CountedStream`] whose drop (connection close) releases
//! the slot. The same tracker's live total is what `daemon_status` reports as
//! `rpc_connections_count`.
//!
//! **Two reserves sit outside the caps** (`RPC_CHANNEL.md` RT-O37, ruled
//! 2026-11-15): the owner's leg and a service's console leg each hold
//! [`RESERVED_SLOTS`] beyond `rpc-connections-max`, drawn only by their own
//! listener, after the shared pool is full. A compromised enrolled host on
//! the operator's network can fill the shared pool with silent connections;
//! it cannot reach either leg, so the administrator can still revoke it. The
//! owner's reserve also keeps the owner's leg open to its owner while any
//! local account can reach the plaintext view listener (until RT-W12).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use axum::serve::Listener;
use shekyl_rpc_channel::SESSIONS_PER_CLIENT;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// Per-server connection caps — one [`ConnTracker`] for every socket of a
/// start, so `--rpc-max-connections N` means N, not N per family. `0` means
/// "unlimited" for that dimension, matching the daemon CLI convention for
/// `--rpc-max-connections*`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// Fields are private: [`ConnLimits::checked`] (or `Default`, all
/// unlimited) is the only way to build one, so an unchecked cap set cannot
/// reach the tracker that enforces it.
pub struct ConnLimits {
    max_total: u64,
    max_per_public_ip: u64,
    max_per_private_ip: u64,
}

impl ConnLimits {
    /// The caps as the operator gave them (`0` = unlimited), checked for the
    /// one way they can contradict each other: a per-IP cap above a bounded
    /// total can never be reached, so it is a misconfiguration named by flag.
    /// An unbounded total (`0`) contradicts nothing. This check used to live
    /// in C++ `core_rpc_server::init`, where it also refused a per-IP cap
    /// under an unbounded total; the rule is stated once, here, where the
    /// caps are enforced.
    /// `--rpc-max-connections` (0 = unlimited).
    #[must_use]
    pub fn max_total(&self) -> u64 {
        self.max_total
    }

    /// `--rpc-max-connections-per-public-ip` (0 = unlimited).
    #[must_use]
    pub fn max_per_public_ip(&self) -> u64 {
        self.max_per_public_ip
    }

    /// `--rpc-max-connections-per-private-ip` (0 = unlimited).
    #[must_use]
    pub fn max_per_private_ip(&self) -> u64 {
        self.max_per_private_ip
    }

    pub fn checked(
        max_total: u64,
        max_per_public_ip: u64,
        max_per_private_ip: u64,
    ) -> Result<Self, String> {
        if max_total != 0 {
            for (name, cap) in [
                ("--rpc-max-connections-per-public-ip", max_per_public_ip),
                ("--rpc-max-connections-per-private-ip", max_per_private_ip),
            ] {
                if cap > max_total {
                    return Err(format!(
                        "{name} ({cap}) is bigger than --rpc-max-connections ({max_total}): the \
                         per-IP cap could never be reached"
                    ));
                }
            }
        }
        Ok(Self {
            max_total,
            max_per_public_ip,
            max_per_private_ip,
        })
    }
}

/// Shared connection accounting for one server — every socket of a start
/// admits through the same tracker, and `daemon_status` counts them all.
///
/// Constructed via [`ConnTracker::new`], which returns an `Arc` because the
/// tracker is shared between the [`LimitedListener`] (admission) and the
/// `daemon_status` handler (which reads [`ConnTracker::active_total`]).
#[derive(Debug)]
pub struct ConnTracker {
    limits: ConnLimits,
    /// Live connections in the owner's reserve and the console's reserve.
    /// Mutated only under `per_ip`'s lock, as `total` is. Each counter is
    /// named: a new reserve is a new field, and [`ConnTracker::slots`] does
    /// not compile until it is.
    owner: AtomicU64,
    console: AtomicU64,
    /// Live connection total. Mutated only while `per_ip`'s lock is held so it
    /// stays coherent with the map; read lock-free for the `daemon_status` metric.
    total: AtomicU64,
    /// Per-IP live counts, in the same `u64` width as the caps so comparisons
    /// need no cast (a per-IP count is bounded by ports/FDs far below `u32`, but
    /// matching the limit type keeps the check clean).
    per_ip: Mutex<HashMap<IpAddr, u64>>,
}

impl ConnTracker {
    pub fn new(limits: ConnLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            owner: AtomicU64::new(0),
            console: AtomicU64::new(0),
            total: AtomicU64::new(0),
            per_ip: Mutex::new(HashMap::new()),
        })
    }

    /// Current number of live connections — the value reported as
    /// `rpc_connections_count`.
    pub fn active_total(&self) -> u64 {
        self.total.load(Ordering::Relaxed) + self.reserved_total()
    }

    /// Admit a connection on a leg with `reserve`: from the shared pool
    /// while it has room, otherwise from the reserve. A reserve is not
    /// subject to the per-address caps: its callers are on this computer.
    pub fn try_acquire_reserved(
        self: &Arc<Self>,
        ip: IpAddr,
        reserve: Reserve,
    ) -> Option<ConnGuard> {
        if let Some(guard) = self.try_acquire(ip) {
            return Some(guard);
        }
        let _map = self
            .per_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = self.slots(reserve);
        if held.load(Ordering::Relaxed) >= RESERVED_SLOTS {
            return None;
        }
        held.fetch_add(1, Ordering::Relaxed);
        Some(ConnGuard {
            tracker: Arc::clone(self),
            held: Held::Reserve(reserve),
        })
    }

    /// Try to admit a connection from `ip`. On success returns a [`ConnGuard`]
    /// that releases the slot on drop; returns `None` if the total cap or the
    /// applicable per-IP cap (public vs private, selected by [`ip_is_local`])
    /// is already reached.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        // Canonicalize IPv4-mapped IPv6 (::ffff:a.b.c.d) up front so a
        // dual-stack ([::]) listener classifies and counts a v4 client the same
        // whether it arrives mapped or native — and so the guard releases under
        // the same key it acquired.
        let ip = canonical_ip(ip);
        let per_ip_cap = if ip_is_local(ip) {
            self.limits.max_per_private_ip
        } else {
            self.limits.max_per_public_ip
        };

        // The map lock serializes acquire/release, so `total` (mutated only
        // here and in `release`) stays consistent with the per-IP counts.
        let mut map = self
            .per_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if self.limits.max_total != 0 && self.total.load(Ordering::Relaxed) >= self.limits.max_total
        {
            return None;
        }
        let slot = map.entry(ip).or_insert(0);
        if per_ip_cap != 0 && *slot >= per_ip_cap {
            return None;
        }
        *slot += 1;
        self.total.fetch_add(1, Ordering::Relaxed);
        Some(ConnGuard {
            tracker: Arc::clone(self),
            held: Held::Shared(ip),
        })
    }

    fn release(&self, held: Held) {
        let mut map = self
            .per_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ip = match held {
            Held::Shared(ip) => ip,
            Held::Reserve(reserve) => {
                // Held only while counted, so this cannot wrap.
                self.slots(reserve).fetch_sub(1, Ordering::Relaxed);
                return;
            }
        };
        let Some(slot) = map.get_mut(&ip) else {
            // Unreachable given the guard lifecycle (a ConnGuard exists iff
            // try_acquire inserted this canonical IP). Fail safe if that
            // invariant is ever broken: never decrement `total` for a slot we
            // did not find, so a desync cannot wrap the count into a huge value
            // that would wrongly reject all connections. Surface it loudly.
            tracing::error!("connection release for untracked IP {ip}: accounting desync");
            return;
        };
        // `slot` is >= 1 here (kept only while non-zero), so this cannot wrap.
        *slot -= 1;
        if *slot == 0 {
            map.remove(&ip);
        }
        self.total.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The connections each reserve holds beyond the caps: one client key's
/// sessions (`SESSIONS_PER_CLIENT`, RT-O37).
pub const RESERVED_SLOTS: u64 = SESSIONS_PER_CLIENT as u64;

/// Enrolled clients [`default_connection_cap`] is built to serve.
///
/// **Assumption** (Rick, 2026-11-15, RT-O37). Not a measurement.
/// `RPC_CHANNEL.md` §6.3.
pub const DEFAULT_CAP_CLIENTS: u64 = 5;

/// Connections [`default_connection_cap`] holds past those clients'
/// sessions: one-request connections on the plaintext view listeners, and
/// handshakes still in progress.
///
/// **Assumption** (same ruling). `RPC_CHANNEL.md` §6.3.
pub const DEFAULT_CAP_SPARE: u64 = 5;

/// `rpc-connections-max`'s default: [`DEFAULT_CAP_CLIENTS`] clients at
/// [`shekyl_rpc_channel::SESSIONS_PER_CLIENT`] sessions, plus
/// [`DEFAULT_CAP_SPARE`].
///
/// The option table holds this number's decimal spelling.
/// `the_table_spells_the_default_cap` is the one comparison, so a change
/// to either side fails that test.
#[must_use]
pub const fn default_connection_cap() -> u64 {
    DEFAULT_CAP_CLIENTS * (SESSIONS_PER_CLIENT as u64) + DEFAULT_CAP_SPARE
}

/// A leg that holds slots beyond the caps (RT-O37).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reserve {
    /// The owner's socket or pipe (RT-15).
    Owner,
    /// A service's console leg: the channel at a socket in the data home.
    Console,
}

impl Reserve {
    /// Every reserve. A leg that gains one joins here, and
    /// [`connections_held_max`] counts it.
    pub const ALL: [Self; 2] = [Self::Owner, Self::Console];
}

/// The most connections the RPC listeners hold at once under a cap of
/// `max`: the shared pool and every reserve beyond it, each one
/// descriptor. The daemon's descriptor reservation reads this, so a full
/// pool with both reserves drawn is inside what the process set aside.
/// A node that serves no console leg reserves that leg's slots and does
/// not use them.
#[must_use]
pub const fn connections_held_max(max: u64) -> u64 {
    max.saturating_add(RESERVED_SLOTS.saturating_mul(Reserve::ALL.len() as u64))
}

impl ConnTracker {
    fn slots(&self, reserve: Reserve) -> &AtomicU64 {
        match reserve {
            Reserve::Owner => &self.owner,
            Reserve::Console => &self.console,
        }
    }

    fn reserved_total(&self) -> u64 {
        Reserve::ALL
            .iter()
            .map(|&reserve| self.slots(reserve).load(Ordering::Relaxed))
            .sum()
    }
}

/// Which slot a guard holds.
#[derive(Clone, Copy, Debug)]
enum Held {
    /// One of the shared pool's, counted under this address.
    Shared(IpAddr),
    /// One of a reserve's.
    Reserve(Reserve),
}

/// Releases one connection slot from its [`ConnTracker`] on drop.
#[derive(Debug)]
pub struct ConnGuard {
    tracker: Arc<ConnTracker>,
    held: Held,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.tracker.release(self.held);
    }
}

/// Canonicalize an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to its IPv4
/// form. A dual-stack (`[::]`) listener surfaces IPv4 clients as mapped
/// addresses; canonicalizing means they classify under the IPv4 rules and share
/// a per-IP slot with any native-IPv4 arrival. All other addresses are returned
/// unchanged.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(a),
        },
        v4 => v4,
    }
}

/// Classify an address as local/private (loopback / RFC1918 / link-local /
/// unique-local) vs. public, which selects the per-IP cap that applies. IPv4
/// (including IPv4-mapped IPv6, via [`canonical_ip`]) uses the std helpers;
/// other IPv6 ranges are checked by prefix to stay independent of
/// still-evolving `std::net` classification helpers.
fn ip_is_local(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(a) => a.is_loopback() || a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => {
            if a.is_loopback() {
                return true;
            }
            let o = a.octets();
            // fc00::/7 (unique-local) or fe80::/10 (link-local).
            (o[0] & 0xfe) == 0xfc || (o[0] == 0xfe && (o[1] & 0xc0) == 0x80)
        }
    }
}

/// An [`axum::serve::Listener`] that admits connections through a
/// [`ConnTracker`]. A connection over a configured cap is dropped (closed
/// immediately) and accepting continues; an admitted connection is wrapped in a
/// [`CountedStream`] so its slot is released when it closes.
///
/// The owner's socket (`RPC_CHANNEL.md` RT-15) is admitted through the same
/// tracker, so the cap stays one per daemon and `daemon_status` counts every
/// socket. Its caller is on this computer, so it is admitted as loopback.
pub struct LimitedListener<L = TcpListener> {
    inner: L,
    tracker: Arc<ConnTracker>,
    reserve: Option<Reserve>,
}

impl<L> LimitedListener<L> {
    pub fn new(inner: L, tracker: Arc<ConnTracker>) -> Self {
        Self {
            inner,
            tracker,
            reserve: None,
        }
    }

    /// A leg that draws on `reserve` once the shared pool is full (RT-O37).
    pub fn reserved(inner: L, tracker: Arc<ConnTracker>, reserve: Reserve) -> Self {
        Self {
            inner,
            tracker,
            reserve: Some(reserve),
        }
    }
}

/// What a listener's connection is admitted as.
pub trait AdmitAs: Listener {
    /// The address the tracker counts this connection under.
    fn admit_as(addr: &Self::Addr) -> IpAddr;
}

impl AdmitAs for TcpListener {
    fn admit_as(addr: &SocketAddr) -> IpAddr {
        addr.ip()
    }
}

impl AdmitAs for crate::bind::ChannelListener {
    fn admit_as(addr: &SocketAddr) -> IpAddr {
        addr.ip()
    }
}

#[cfg(unix)]
impl AdmitAs for tokio::net::UnixListener {
    /// The owner's caller is on this computer.
    fn admit_as(_addr: &tokio::net::unix::SocketAddr) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    }
}

#[cfg(windows)]
impl AdmitAs for crate::owner::OwnerListener {
    /// The owner's caller is on this computer.
    fn admit_as((): &()) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    }
}

impl<L> Listener for LimitedListener<L>
where
    L: AdmitAs,
    L::Addr: std::fmt::Debug,
{
    type Io = CountedStream<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // Delegate to the listener's own axum `Listener` impl, which
            // logs and backs off on transient accept errors and only yields
            // on a real connection.
            let (stream, addr) = self.inner.accept().await;
            let ip = L::admit_as(&addr);
            let admitted = match self.reserve {
                None => self.tracker.try_acquire(ip),
                Some(reserve) => self.tracker.try_acquire_reserved(ip, reserve),
            };
            match admitted {
                Some(guard) => {
                    return (
                        CountedStream {
                            inner: stream,
                            _guard: guard,
                        },
                        addr,
                    )
                }
                None => {
                    tracing::debug!(
                        peer = ?addr,
                        "daemon RPC connection rejected: connection limit reached"
                    );
                    // `stream` drops here → the socket is closed. Keep accepting.
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// A stream paired with a [`ConnGuard`]; dropping it (connection close)
/// releases the tracked slot. Read/write are delegated verbatim to the inner
/// stream.
pub struct CountedStream<S = TcpStream> {
    inner: S,
    _guard: ConnGuard,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table's spelling of `rpc-connections-max` is
    /// [`super::default_connection_cap`]. A missing row, a default that is
    /// not a value, or a spelling that is not that number fails this.
    #[test]
    fn the_table_spells_the_default_cap() {
        let row = shekyl_daemon_config::TABLE
            .row("rpc-connections-max")
            .expect("the daemon table has rpc-connections-max");
        let shekyl_options::Default::Value(text) = row.default else {
            panic!("rpc-connections-max's default is a value");
        };
        let spelled: u64 = text.parse().expect("the default spells a decimal");
        assert_eq!(spelled, default_connection_cap());
    }

    /// The cap rule, stated once: a per-IP cap above a bounded total is a
    /// contradiction named by flag; an unbounded total contradicts nothing.
    #[test]
    fn caps_are_checked_where_they_are_enforced() {
        assert!(ConnLimits::checked(100, 10, 50).is_ok());
        assert!(ConnLimits::checked(0, 10, 50).is_ok(), "unbounded total");
        assert!(ConnLimits::checked(100, 0, 0).is_ok(), "unbounded per-IP");
        let err = ConnLimits::checked(10, 11, 5).expect_err("public cap over total");
        assert!(err.contains("--rpc-max-connections-per-public-ip"), "{err}");
        let err = ConnLimits::checked(10, 5, 11).expect_err("private cap over total");
        assert!(
            err.contains("--rpc-max-connections-per-private-ip"),
            "{err}"
        );
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The owner's and the console's legs hold their reserves when the
    /// shared pool is full, each `RESERVED_SLOTS` deep and apart from the
    /// other; a plain listener gets nothing; `active_total` counts every
    /// slot, and a dropped reserve slot is free again. Red edit: make
    /// `try_acquire_reserved` return `try_acquire`'s answer, and the owner
    /// is locked out with the pool.
    #[test]
    fn a_full_pool_leaves_the_owner_and_the_console_their_reserves() {
        let t = ConnTracker::new(ConnLimits::checked(1, 0, 0).unwrap());
        let shared = t.try_acquire(ip("10.0.0.5")).unwrap();
        assert!(t.try_acquire(ip("10.0.0.6")).is_none(), "the pool is full");
        let local = ip("127.0.0.1");
        let owner: Vec<ConnGuard> = (0..RESERVED_SLOTS)
            .map(|_| {
                t.try_acquire_reserved(local, Reserve::Owner)
                    .expect("the owner's reserve")
            })
            .collect();
        assert!(
            t.try_acquire_reserved(local, Reserve::Owner).is_none(),
            "the owner's reserve is RESERVED_SLOTS deep"
        );
        let console = t
            .try_acquire_reserved(local, Reserve::Console)
            .expect("the console's reserve is its own");
        assert_eq!(t.active_total(), 1 + RESERVED_SLOTS + 1);
        drop(owner);
        let _again = t
            .try_acquire_reserved(local, Reserve::Owner)
            .expect("a dropped reserve slot is free");
        assert!(
            t.try_acquire(ip("10.0.0.6")).is_none(),
            "the pool is still full"
        );
        drop((shared, console));
        assert_eq!(t.active_total(), 1);
    }

    /// With the pool and every reserve full, the tracker holds exactly
    /// [`connections_held_max`] connections and admits no other on any leg.
    /// The daemon reserves that many descriptors. Red edit: return `max`
    /// from `connections_held_max`, and the count is the reserves short.
    #[test]
    fn the_held_maximum_is_the_pool_and_every_reserve() {
        let cap = 3;
        let t = ConnTracker::new(ConnLimits::checked(cap, 0, 0).unwrap());
        let local = ip("127.0.0.1");
        let mut held: Vec<ConnGuard> = (0..cap)
            .map(|_| t.try_acquire(local).expect("the pool"))
            .collect();
        for reserve in Reserve::ALL {
            held.extend(
                (0..RESERVED_SLOTS)
                    .map(|_| t.try_acquire_reserved(local, reserve).expect("a reserve")),
            );
        }
        assert_eq!(t.active_total(), connections_held_max(cap));
        assert_eq!(connections_held_max(cap), cap + 2 * RESERVED_SLOTS);
        assert!(t.try_acquire(local).is_none());
        for reserve in Reserve::ALL {
            assert!(t.try_acquire_reserved(local, reserve).is_none());
        }
        drop(held);
        assert_eq!(t.active_total(), 0);
    }

    #[test]
    fn total_cap_is_enforced_and_released() {
        let t = ConnTracker::new(ConnLimits::checked(2, 0, 0).unwrap());
        let g1 = t.try_acquire(ip("1.1.1.1")).unwrap();
        let g2 = t.try_acquire(ip("2.2.2.2")).unwrap();
        assert_eq!(t.active_total(), 2);
        assert!(t.try_acquire(ip("3.3.3.3")).is_none(), "total cap reached");

        drop(g1);
        assert_eq!(t.active_total(), 1);
        let _g3 = t.try_acquire(ip("3.3.3.3")).expect("slot freed by drop");
        assert_eq!(t.active_total(), 2);
        drop(g2);
    }

    #[test]
    fn per_public_ip_cap_is_enforced_per_ip() {
        let t = ConnTracker::new(ConnLimits::checked(0, 1, 0).unwrap());
        let _a = t.try_acquire(ip("8.8.8.8")).unwrap();
        assert!(
            t.try_acquire(ip("8.8.8.8")).is_none(),
            "same public IP over its cap"
        );
        assert!(
            t.try_acquire(ip("9.9.9.9")).is_some(),
            "a different public IP is unaffected"
        );
    }

    #[test]
    fn private_ips_use_the_private_cap_not_the_public_one() {
        let t = ConnTracker::new(ConnLimits::checked(0, 1, 3).unwrap());
        // Loopback is local, so the private cap (3) applies, not the public (1).
        let _a = t.try_acquire(ip("127.0.0.1")).unwrap();
        let _b = t.try_acquire(ip("127.0.0.1")).unwrap();
        let _c = t.try_acquire(ip("127.0.0.1")).unwrap();
        assert!(
            t.try_acquire(ip("127.0.0.1")).is_none(),
            "private cap reached"
        );
    }

    #[test]
    fn zero_limits_mean_unlimited() {
        let t = ConnTracker::new(ConnLimits::default());
        let guards: Vec<_> = (0u16..64)
            .map(|i| {
                // Deliberate u16->byte split: both halves of `i` are kept.
                #[allow(clippy::cast_possible_truncation)]
                let addr = IpAddr::from([10, 0, (i >> 8) as u8, i as u8]);
                t.try_acquire(addr).expect("unlimited")
            })
            .collect();
        assert_eq!(t.active_total(), 64);
        drop(guards);
        assert_eq!(t.active_total(), 0, "all slots released on drop");
    }

    #[test]
    fn ip_classification_matches_public_private_split() {
        for local in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            // IPv4-mapped IPv6 (as a dual-stack [::] listener surfaces v4
            // clients) must classify by the embedded IPv4.
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(ip_is_local(ip(local)), "{local} should classify as local");
        }
        for public in [
            "8.8.8.8",
            "1.1.1.1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            assert!(
                !ip_is_local(ip(public)),
                "{public} should classify as public"
            );
        }
    }

    #[test]
    fn ipv4_mapped_and_native_share_one_per_ip_slot() {
        let t = ConnTracker::new(ConnLimits::checked(0, 1, 0).unwrap());
        let _mapped = t.try_acquire(ip("::ffff:8.8.8.8")).unwrap();
        // The same underlying IPv4, arriving natively, must hit the same slot.
        assert!(
            t.try_acquire(ip("8.8.8.8")).is_none(),
            "mapped and native forms of one IP must not double the cap"
        );
    }
}
