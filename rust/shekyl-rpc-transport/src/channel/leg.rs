// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where a daemon's channel is, and the stream a dial produces.
//!
//! A leg is the route, not a string to be parsed again. An IP may be
//! direct or through a SOCKS5 proxy. An onion has no direct route, so its
//! proxy is part of the leg. A service's console leg is a Unix socket or a
//! Windows pipe.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::ChannelFault;

/// How long a channel's TCP connection may carry nothing before the kernel
/// asks the far end whether it is still there. It asks again every
/// [`KEEPALIVE_INTERVAL`], and gives the connection up after
/// [`KEEPALIVE_PROBES`] asks unanswered: [`DEAD_PATH`] in all. Both ends of
/// the channel set the same probe ([`probed`]): the wallet on a leg it
/// dials, the node on every connection its channel listener accepts, so
/// both drop a dead path together.
///
/// A closed session's connection is read until the node closes its end
/// (`session::Connection::drive`), and the node holds a session until its
/// client closes or its idle passes. On a path that has died, only the
/// transport's own verdict ends either wait. Through a proxy the probe
/// reaches the proxy alone, which ends the stream itself when its path
/// dies.
///
/// **Assumption** (2026-12-06): the transport's verdict on a dead path, not
/// a timer on the session: a peer that answers the probe keeps its session
/// however long its answer takes.
pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);

/// See [`KEEPALIVE_IDLE`].
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// See [`KEEPALIVE_IDLE`].
pub const KEEPALIVE_PROBES: u32 = 3;

/// How long a path may answer nothing before a channel's TCP connection
/// over it is given up: the idle, then every probe unanswered.
///
/// The kernel probes only a connection with nothing of its own waiting to
/// be acknowledged. One that has sent into a dead path (a request, or a
/// session's close record) is given up by the kernel's retransmission
/// limit instead, which is many minutes by default. So where the system
/// has the setting (Linux), [`probed`] bounds that case by this same
/// length. Elsewhere the system's own limit ends it: later than this,
/// never sooner.
pub const DEAD_PATH: Duration =
    KEEPALIVE_IDLE.saturating_add(KEEPALIVE_INTERVAL.saturating_mul(KEEPALIVE_PROBES));

/// `tcp`, given up once its path has answered nothing for [`DEAD_PATH`]:
/// the one setting both ends of a channel's TCP connection carry.
///
/// # Errors
///
/// A socket option's own error.
pub fn probed(tcp: tokio::net::TcpStream) -> std::io::Result<tokio::net::TcpStream> {
    {
        let socket = socket2::SockRef::from(&tcp);
        socket.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(KEEPALIVE_IDLE)
                .with_interval(KEEPALIVE_INTERVAL)
                .with_retries(KEEPALIVE_PROBES),
        )?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        socket.set_tcp_user_timeout(Some(DEAD_PATH))?;
    }
    Ok(tcp)
}

/// A transport that can end its writing side and still be read.
///
/// A session ends with its record stream's close record, and its transport
/// stays open both ways until the node has closed its end. A stream that
/// has failed cannot send that record, and this is the one close left to
/// it: the node reads the end of the transport once it has answered, and
/// closes, which the connection still reads.
pub trait EndWrites {
    /// End the writing side. The reading side stays open.
    ///
    /// # Errors
    ///
    /// The transport cannot end one side alone, or has already failed. Its
    /// holder drops it, which ends both sides at once.
    fn poll_end_writes(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>>;
}

impl EndWrites for tokio::net::TcpStream {
    fn poll_end_writes(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_shutdown(cx)
    }
}

#[cfg(unix)]
impl EndWrites for tokio::net::UnixStream {
    fn poll_end_writes(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_shutdown(cx)
    }
}

impl EndWrites for LegStream {
    /// TCP and a Unix socket end their writing side. Through a proxy that
    /// has no half-close (Tor's), the proxy then ends the stream both
    /// ways, so the read that follows ends at once. A Windows pipe has no
    /// half-close at all.
    fn poll_end_writes(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(io) => std::pin::Pin::new(io).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(io) => std::pin::Pin::new(io).poll_shutdown(cx),
            #[cfg(windows)]
            Self::Pipe(_) => {
                std::task::Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::Unsupported)))
            }
        }
    }
}

/// Where the daemon's channel is.
#[derive(Clone, Debug)]
pub enum Leg {
    /// An IP address and a port. `proxy` is set when that address is
    /// reached through a SOCKS5 proxy.
    Ip {
        /// The node's address.
        addr: SocketAddr,
        /// The SOCKS5 proxy, when there is one.
        proxy: Option<SocketAddr>,
    },
    /// A v3 onion and a port, reached through `proxy`. An onion without a
    /// proxy is not a leg.
    Onion {
        /// The onion host, without a port.
        host: String,
        /// The onion's port.
        port: u16,
        /// The SOCKS5 proxy, which resolves the name.
        proxy: SocketAddr,
    },
    /// A Unix socket: a service's console leg (RT-O37).
    #[cfg(unix)]
    Socket(std::path::PathBuf),
    /// A Windows pipe: a service's console leg (RT-O37).
    #[cfg(windows)]
    Pipe(String),
}

impl Leg {
    /// An IP address, directly or through `proxy`.
    #[must_use]
    pub fn ip(addr: SocketAddr, proxy: Option<SocketAddr>) -> Self {
        Self::Ip { addr, proxy }
    }

    /// The proxy used to reach this endpoint, if configured.
    #[must_use]
    pub fn proxy(&self) -> Option<SocketAddr> {
        match self {
            Self::Ip { proxy, .. } => *proxy,
            Self::Onion { proxy, .. } => Some(*proxy),
            #[cfg(unix)]
            Self::Socket(_) => None,
            #[cfg(windows)]
            Self::Pipe(_) => None,
        }
    }

    /// Whether this leg is this computer: an IP address, reached directly,
    /// that [`crate::listen::is_loopback_ip`] accepts.
    ///
    /// An onion, a local socket, a pipe, and any address reached through a
    /// proxy are another machine. The proxy may itself sit on this computer;
    /// the node it reaches does not. A new leg kind has to say which it is.
    #[must_use]
    pub fn on_this_computer(&self) -> bool {
        match self {
            Self::Ip { addr, proxy: None } => crate::listen::is_loopback_ip(addr.ip()),
            Self::Ip { .. } | Self::Onion { .. } => false,
            #[cfg(unix)]
            Self::Socket(_) => false,
            #[cfg(windows)]
            Self::Pipe(_) => false,
        }
    }

    /// The network exposure warnings for a configured channel endpoint.
    #[must_use]
    pub fn disclosures(&self, label: &str) -> crate::network_posture::DaemonDisclosures {
        crate::network_posture::daemon_disclosures(
            label,
            &self.to_string(),
            self.proxy().map(|p| format!("socks5h://{p}")).as_deref(),
            crate::network_posture::ProxyResolution::AlwaysRemote,
        )
    }

    /// An onion through `proxy`.
    #[must_use]
    pub fn onion(host: String, port: u16, proxy: SocketAddr) -> Self {
        Self::Onion { host, port, proxy }
    }
}

impl std::fmt::Display for Leg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip { addr, .. } => write!(f, "{addr}"),
            Self::Onion { host, port, .. } => write!(f, "{host}:{port}"),
            #[cfg(unix)]
            Self::Socket(path) => write!(f, "{}", path.display()),
            #[cfg(windows)]
            Self::Pipe(name) => f.write_str(name),
        }
    }
}

/// A dialed leg.
pub enum LegStream {
    /// TCP, direct or through SOCKS.
    Tcp(tokio::net::TcpStream),
    /// A Unix socket.
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    /// A Windows pipe.
    #[cfg(windows)]
    Pipe(tokio::net::windows::named_pipe::NamedPipeClient),
}

macro_rules! each_leg {
    ($self:ident, $io:ident => $body:expr) => {
        match $self.get_mut() {
            LegStream::Tcp($io) => $body,
            #[cfg(unix)]
            LegStream::Unix($io) => $body,
            #[cfg(windows)]
            LegStream::Pipe($io) => $body,
        }
    };
}

impl AsyncRead for LegStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        each_leg!(self, io => std::pin::Pin::new(io).poll_read(cx, buf))
    }
}

impl AsyncWrite for LegStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        each_leg!(self, io => std::pin::Pin::new(io).poll_write(cx, buf))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        each_leg!(self, io => std::pin::Pin::new(io).poll_flush(cx))
    }

    /// Flushes, and leaves the transport open both ways. A record stream
    /// shuts its transport down after its close record, and a leg is not
    /// half-closed then: Tor has no half-close, and its proxy ends a stream
    /// both ways once its client ends its side, so a closed session could
    /// no longer read the node's close. The close record is the session's
    /// end. Only a stream that could not send it ends the leg's writing
    /// side ([`EndWrites`]).
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        each_leg!(self, io => std::pin::Pin::new(io).poll_flush(cx))
    }
}

impl Leg {
    /// Connect to the leg.
    ///
    /// # Errors
    ///
    /// [`ChannelFault::Unreachable`].
    pub async fn dial(&self) -> Result<LegStream, ChannelFault> {
        let unreachable = |cause: String| ChannelFault::Unreachable {
            at: self.to_string(),
            cause,
        };
        match self {
            Self::Ip { addr, proxy: None } => tokio::net::TcpStream::connect(addr)
                .await
                .and_then(probed)
                .map(LegStream::Tcp)
                .map_err(|e| unreachable(e.to_string())),
            Self::Ip {
                addr,
                proxy: Some(proxy),
            } => {
                self.through_proxy(proxy, shekyl_socks::Destination::Ip(*addr))
                    .await
            }
            Self::Onion { host, port, proxy } => {
                self.through_proxy(proxy, shekyl_socks::Destination::Name { host, port: *port })
                    .await
            }
            #[cfg(unix)]
            Self::Socket(path) => tokio::net::UnixStream::connect(path)
                .await
                .map(LegStream::Unix)
                .map_err(|e| unreachable(e.to_string())),
            #[cfg(windows)]
            Self::Pipe(name) => tokio::net::windows::named_pipe::ClientOptions::new()
                .open(name)
                .map(LegStream::Pipe)
                .map_err(|e| unreachable(e.to_string())),
        }
    }

    async fn through_proxy(
        &self,
        proxy: &SocketAddr,
        destination: shekyl_socks::Destination<'_>,
    ) -> Result<LegStream, ChannelFault> {
        let mut tcp = tokio::net::TcpStream::connect(proxy)
            .await
            .and_then(probed)
            .map_err(|e| ChannelFault::Unreachable {
                at: self.to_string(),
                cause: format!("the SOCKS proxy {proxy}: {e}"),
            })?;
        shekyl_socks::connect(&mut tcp, shekyl_socks::Isolation::Principal, destination)
            .await
            .map_err(|e| ChannelFault::Unreachable {
                at: self.to_string(),
                cause: format!("the SOCKS proxy {proxy}: {e}"),
            })?;
        Ok(LegStream::Tcp(tcp))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::Leg;

    /// **A direct leg's connection carries the channel's keepalive**, the
    /// one the node sets on the connections it accepts. Red edit: dial in
    /// `Leg::dial` without `probed`.
    #[tokio::test]
    async fn a_dialed_tcp_leg_carries_the_keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let at = listener.local_addr().expect("the address");
        let super::LegStream::Tcp(dialed) = Leg::ip(at, None).dial().await.expect("dial") else {
            panic!("an IP leg dials TCP");
        };
        let socket = socket2::SockRef::from(&dialed);
        assert!(socket.keepalive().expect("the option reads"));
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                socket.tcp_keepalive_time().expect("idle"),
                super::KEEPALIVE_IDLE
            );
            assert_eq!(
                socket.tcp_keepalive_interval().expect("interval"),
                super::KEEPALIVE_INTERVAL
            );
            assert_eq!(
                socket.tcp_keepalive_retries().expect("probes"),
                super::KEEPALIVE_PROBES
            );
            assert_eq!(
                socket.tcp_user_timeout().expect("the unacknowledged bound"),
                Some(super::DEAD_PATH)
            );
        }
    }

    /// **A dead path is given up after the idle and every probe**, and the
    /// bound on what was sent into it is that same length. Red edit: give
    /// `DEAD_PATH` a length of its own.
    #[test]
    fn a_dead_path_is_the_idle_and_every_probe() {
        assert_eq!(
            super::DEAD_PATH,
            super::KEEPALIVE_IDLE + super::KEEPALIVE_INTERVAL * super::KEEPALIVE_PROBES
        );
    }

    fn v4(octets: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port)
    }

    /// This computer is an unproxied loopback IP, including the mapped
    /// spelling of the same address. A proxy, a public address, an onion,
    /// and a local socket or pipe are another machine. Red edit: decide
    /// this from [`Leg`]'s display, and a proxied loopback prints as
    /// loopback.
    #[test]
    fn this_computer_is_an_unproxied_loopback_address() {
        let loopback = v4([127, 0, 0, 1], 11_029);
        let proxy = v4([127, 0, 0, 1], 9050);
        assert!(Leg::ip(loopback, None).on_this_computer());
        assert!(Leg::ip(v4([127, 0, 0, 2], 1), None).on_this_computer());
        assert!(
            Leg::ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1), None).on_this_computer()
        );
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:1".parse().expect("a mapped address");
        assert!(Leg::ip(mapped, None).on_this_computer());

        assert!(!Leg::ip(loopback, Some(proxy)).on_this_computer());
        assert!(!Leg::ip(v4([10, 0, 0, 5], 1), None).on_this_computer());
        assert!(!Leg::onion(format!("{}.onion", "a".repeat(56)), 11_029, proxy).on_this_computer());
        #[cfg(unix)]
        assert!(!Leg::Socket(std::path::PathBuf::from("/tmp/shk.sock")).on_this_computer());
        #[cfg(windows)]
        assert!(!Leg::Pipe(r"\\.\pipe\shekyl".into()).on_this_computer());
    }
}
