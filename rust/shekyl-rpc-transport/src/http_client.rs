// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Minimal hyper plaintext HTTP client with an **optional SOCKS5h** connector.
//!
//! The direct (no-proxy) path is a port of the vendored `simple-request` client
//! (which this crate was relocated from; see the crate root): a pooled
//! `hyper-util` client over a bare `HttpConnector` / `SocksConnector`. There
//! is no TLS: a wallet reaches a daemon over the channel (RT-W12, RT-O8
//! deleted the `https://` arm), and this client serves the readers left on
//! plain HTTP, the view listener's and a wallet server's own.
//! `simple-request`'s connector is private and un-injectable, so proxy
//! support could not be added to it externally — re-absorbing the client
//! here lets us add the one thing it could not do.
//!
//! # Why the proxy is SOCKS5**h**
//!
//! [`SocksConnector`] hands the proxy a hostname (`Destination::Name`),
//! so the **proxy** resolves the daemon hostname, not the local resolver. A
//! `socks5` (local-resolving) connector would hand the proxy an IP it resolved
//! itself, leaking the hostname in cleartext DNS before the proxy is involved —
//! the exact leak [`crate::network_posture`] warns about. Remote resolution
//! is the only mode built here.
//!
//! This client performs **no** SOCKS authentication: the principal daemon's
//! access control is the operator's own node / the proxy, not a per-connection
//! SOCKS identity. Per-persona SOCKS-username isolation is a *different*
//! transport (`shekyl-p-transport`) and does not share this client. Persona
//! peer circuits stay there. Daemon chain reads use the operator's node.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::http::uri::Authority;
use hyper::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::{TokioExecutor, TokioIo};
use shekyl_socks::{connect as socks_connect, Destination, Isolation};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tower_service::Service;

use crate::channel::KEEPALIVE_IDLE;

/// How many `source()` hops a fault walk will follow. A longer chain is a
/// bug in a wrapper, not a cause the operator can act on.
const FAULT_SOURCE_HOPS: u8 = 16;

/// A SOCKS handshake that failed. The connector stores this inside the
/// `io::Error` it returns, so a later walk classifies the fault by type.
#[derive(Debug)]
pub(crate) struct SocksTunnel {
    detail: String,
}

impl std::fmt::Display for SocksTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "socks: {}", self.detail)
    }
}

impl std::error::Error for SocksTunnel {}

/// Errors constructing or using the client.
#[derive(Debug)]
pub(crate) enum HttpError {
    /// The `daemon-socks` value was not a usable SOCKS5 `host:port`.
    InvalidProxy(String),
    /// The SOCKS tunnel refused the dial. The string is the cause chain.
    ProxyTunnel(String),
    /// A request failed at the hyper layer, and it was not a tunnel fault.
    Request(String),
}

impl HttpError {
    /// The connection fault this error is, named where it is raised.
    pub(crate) fn fault(self) -> crate::TransportFault {
        match self {
            Self::InvalidProxy(detail) => crate::TransportFault::Proxy(format!(
                "invalid daemon-socks for the daemon transport: {detail}"
            )),
            Self::ProxyTunnel(detail) => crate::TransportFault::Proxy(detail),
            Self::Request(detail) => crate::TransportFault::Unreachable(detail),
        }
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidProxy(detail) => {
                write!(f, "invalid daemon-socks for the daemon transport: {detail}")
            }
            Self::ProxyTunnel(detail) | Self::Request(detail) => write!(f, "{detail}"),
        }
    }
}

/// Local newtype over the tunneled `TcpStream`. `hyper-util` needs
/// `Connection` on the connector's output, and `TokioIo<T>` derives
/// `Read`/`Write` from `T: AsyncRead/AsyncWrite` and `Connection` from
/// `T: Connection`. The handshake has already finished; what remains is
/// the TCP stream.
pub(crate) struct SocksStream(TcpStream);

impl AsyncRead for SocksStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for SocksStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Connection for SocksStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

/// A `tower` connector that dials the target **through a SOCKS5h proxy**,
/// letting the proxy resolve the hostname (`TargetAddr::Domain`) — never the
/// local resolver.
#[derive(Clone, Debug)]
pub(crate) struct SocksConnector {
    /// `host:port` of the SOCKS proxy (scheme stripped).
    proxy: Arc<str>,
}

impl SocksConnector {
    fn new(proxy: &str) -> Result<Self, HttpError> {
        // Accept `socks5h://host:port`, `socks5://host:port`, or a bare
        // `host:port`. The scheme is advisory — this connector is *always*
        // remote-resolving, so a `socks5://` (local-resolving) label does not
        // weaken it — but every OTHER scheme refuses here: silently speaking
        // SOCKS5 to an `http://` (or `socks4://`) proxy would instead fail on
        // every request with an opaque handshake error, pointing the operator
        // at the network instead of the flag.
        let hostport = match proxy.split_once("://") {
            None => proxy,
            // Scheme comparison is case-insensitive (RFC 3986 §3.1) — the
            // canonical form is lowercase, but `SOCKS5H://` is the same
            // scheme and refusing it would be grammar pedantry, not safety.
            Some((scheme, rest))
                if scheme.eq_ignore_ascii_case("socks5")
                    || scheme.eq_ignore_ascii_case("socks5h") =>
            {
                rest
            }
            Some((scheme, _)) => {
                return Err(HttpError::InvalidProxy(format!(
                    "unsupported scheme {scheme:?} — this transport speaks SOCKS5 only \
                     (socks5h://host:port, socks5://host:port, or bare host:port)"
                )))
            }
        };
        // Userinfo before the grammar check, and never echoed: it may carry a
        // credential, and this client performs no SOCKS authentication anyway
        // (see the module doc — per-persona SOCKS identities are
        // `shekyl-p-transport`'s, deliberately not this transport's).
        if hostport.contains('@') {
            return Err(HttpError::InvalidProxy(
                "userinfo is not accepted — this transport performs no SOCKS authentication"
                    .to_string(),
            ));
        }
        // `Authority` is the exact grammar of what may follow the scheme: the
        // parse rejects a path, query, fragment, or whitespace outright. It
        // accepts a missing port, so that is refused explicitly —
        // The dial takes a literal `host:port` (the old `contains(':')`
        // check falsely accepted `[::1]`).
        let authority: Authority = hostport.parse().map_err(|_| {
            HttpError::InvalidProxy(format!("expected host:port, got {hostport:?}"))
        })?;
        if authority.port_u16().is_none() {
            return Err(HttpError::InvalidProxy(format!(
                "missing port in {hostport:?} — expected host:port"
            )));
        }
        Ok(Self {
            proxy: authority.as_str().into(),
        })
    }
}

impl Service<Uri> for SocksConnector {
    type Response = TokioIo<SocksStream>;
    type Error = io::Error;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, io::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let proxy = self.proxy.clone();
        Box::pin(async move {
            let host = dst
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target has no host"))?
                .to_owned();
            // The client is `http://` alone, so a URI without a port is 80.
            let port = dst.port_u16().unwrap_or(80);
            // `Destination::Name` is ATYP=DOMAIN: the proxy resolves the
            // name (SOCKS5h). Never pass a pre-resolved `SocketAddr` here.
            // `Isolation::Principal` is this transport: no SOCKS
            // authentication. A persona username belongs to
            // `shekyl-p-transport`.
            let mut stream = TcpStream::connect(&*proxy).await?;
            socks_connect(
                &mut stream,
                Isolation::Principal,
                Destination::Name {
                    host: host.as_str(),
                    port,
                },
            )
            .await
            .map_err(|err| {
                io::Error::other(SocksTunnel {
                    detail: err.to_string(),
                })
            })?;
            Ok(TokioIo::new(SocksStream(stream)))
        })
    }
}

/// How long the pool keeps a connection that carries no request before it
/// drops it. A node's plaintext listeners close each connection once they
/// have answered (`RPC_CHANNEL.md` §6.3), so against a node this keeps
/// nothing; it bounds what another server leaves open.
const POOLED_CONNECTION_IDLE: Duration = Duration::from_secs(60);

/// The direct connector, with the settings `simple-request` used.
/// `enforce_http(true)`: it refuses an `https://` request URI outright
/// instead of speaking plaintext to a TLS port. The TCP keepalive's idle is
/// the channel's ([`KEEPALIVE_IDLE`]); this connector sets the idle alone,
/// so the system's probe interval and count apply.
fn plain_http_connector() -> HttpConnector {
    let mut http = HttpConnector::new();
    http.set_keepalive(Some(KEEPALIVE_IDLE));
    http.set_nodelay(true);
    http.set_reuse_address(true);
    http.enforce_http(true);
    http
}

fn pooled<C>(connector: C) -> HyperClient<C, Full<Bytes>>
where
    C: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
    HyperClient::builder(TokioExecutor::new())
        .pool_idle_timeout(POOLED_CONNECTION_IDLE)
        .build(connector)
}

/// A pooled plaintext HTTP client — direct or through a SOCKS5h proxy.
#[derive(Clone)]
pub(crate) enum HttpClient {
    /// Plaintext `http://` endpoint, no proxy: no TLS layer is built.
    PlainDirect(HyperClient<HttpConnector, Full<Bytes>>),
    /// Plaintext `http://` endpoint through a SOCKS5h proxy: no TLS layer.
    PlainSocks(HyperClient<SocksConnector, Full<Bytes>>),
}

impl std::fmt::Debug for HttpClient {
    // Manual (not derived) so `HttpRpc: Debug` does not hinge on the
    // hyper client's Debug bounds; the transport mode is all that's useful here.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::PlainDirect(_) => "HttpClient::PlainDirect",
            Self::PlainSocks(_) => "HttpClient::PlainSocks",
        })
    }
}

impl HttpClient {
    /// Build the client, selecting the SOCKS path when `proxy` is `Some`.
    pub(crate) fn new(proxy: Option<&str>) -> Result<Self, HttpError> {
        match proxy {
            None => Ok(Self::PlainDirect(pooled(plain_http_connector()))),
            Some(p) => Ok(Self::PlainSocks(pooled(SocksConnector::new(p)?))),
        }
    }

    /// Send `request` and return the response.
    ///
    /// The request URI must be absolute (carry an authority): the pooled client
    /// selects the connection from it. `hyper` rewrites it to origin-form on the
    /// wire, so a digest-auth `uri=` computed over the path still matches.
    ///
    /// A non-`http` URI is refused here, before the connector: `PlainDirect`
    /// also has `enforce_http(true)` on the connector, but `SocksConnector`
    /// has no scheme check of its own, so this is the one place both arms
    /// share.
    pub(crate) async fn request(
        &self,
        request: hyper::Request<Full<Bytes>>,
    ) -> Result<hyper::Response<Incoming>, HttpError> {
        if request.uri().scheme_str() != Some("http") {
            return Err(HttpError::Request(format!(
                "scheme is not http: {}",
                request.uri().scheme_str().unwrap_or("<none>")
            )));
        }
        let res = match self {
            Self::PlainDirect(c) => c.request(request).await,
            Self::PlainSocks(c) => c.request(request).await,
        };
        res.map_err(|e| fault_from_hyper(&e))
    }
}

/// A hyper failure is a proxy fault when the cause chain holds a
/// [`SocksTunnel`], and an unreachable daemon otherwise. The prose is the
/// chain either way; the variant is what a caller matches.
fn fault_from_hyper(err: &(dyn std::error::Error + 'static)) -> HttpError {
    let chain = error_chain(err);
    if chain_holds_socks(err) {
        HttpError::ProxyTunnel(chain)
    } else {
        HttpError::Request(chain)
    }
}

/// Whether `err` or one of its causes is a [`SocksTunnel`].
///
/// `io::Error::source` returns the payload's source and skips the payload.
/// A tunnel stored with `Error::other` is that payload, and a payload that
/// is itself an `io::Error` hides the tunnel from a walk that only calls
/// `source`. Entering `get_ref` is how the type stays visible.
fn chain_holds_socks(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    for _ in 0..FAULT_SOURCE_HOPS {
        let Some(cause) = current else {
            return false;
        };
        if cause.downcast_ref::<SocksTunnel>().is_some() {
            return true;
        }
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            if let Some(payload) = io_err.get_ref() {
                current = Some(payload);
                continue;
            }
        }
        current = cause.source();
    }
    false
}

/// Render an error with its full `source()` chain (`kind: cause: root`).
/// hyper-util's legacy client `Display` prints only the error *kind*
/// (`client error (Connect)`); the actionable cause — "Connection refused",
/// the TLS failure, the SOCKS refusal — lives down the chain, and dropping it
/// makes a down node, a bad proxy, and a broken TLS setup indistinguishable.
/// (`pub(crate)`: `lib.rs` renders hyper body errors through the same chain.)
pub(crate) fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut rendered = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        rendered.push_str(": ");
        rendered.push_str(&cause.to_string());
        source = cause.source();
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The proxy selects the arm: direct without one, SOCKS5h with one.
    #[test]
    fn the_proxy_selects_the_arm() {
        assert!(matches!(
            HttpClient::new(None).expect("plain direct"),
            HttpClient::PlainDirect(_)
        ));
        assert!(matches!(
            HttpClient::new(Some("127.0.0.1:9050")).expect("plain socks"),
            HttpClient::PlainSocks(_)
        ));
    }

    /// The plaintext client's choice is structural, not advisory: handed an
    /// `https://` request URI it refuses before the connector rather than
    /// opening a cleartext socket to a TLS port. Shared by both plaintext
    /// arms — `PlainDirect` also has `enforce_http(true)`, but `PlainSocks`
    /// would otherwise speak SOCKS to an `https://` URI. The target port
    /// is one nothing listens on, so a client that had tried to dial would
    /// have failed differently.
    async fn plaintext_refuses_https(client: HttpClient) {
        let err = client
            .request(
                hyper::Request::post("https://127.0.0.1:1/json_rpc")
                    .body(Full::new(Bytes::new()))
                    .expect("request"),
            )
            .await
            .expect_err("an https URI on a plaintext client must refuse");
        assert!(
            format!("{err}").contains("scheme is not http"),
            "expected the plaintext scheme refusal, got: {err}"
        );
    }

    #[tokio::test]
    async fn plaintext_direct_client_refuses_a_tls_uri() {
        plaintext_refuses_https(HttpClient::new(None).expect("plain direct")).await;
    }

    #[tokio::test]
    async fn plaintext_socks_client_refuses_a_tls_uri() {
        plaintext_refuses_https(HttpClient::new(Some("127.0.0.1:1")).expect("plain socks")).await;
    }

    #[test]
    fn socks_connector_parses_and_strips_scheme() {
        // Bare host:port, and each socks5 scheme, all accepted and normalized.
        for input in [
            "127.0.0.1:9050",
            "socks5://127.0.0.1:9050",
            "socks5h://127.0.0.1:9050",
        ] {
            let c = SocksConnector::new(input).expect("valid proxy");
            assert_eq!(&*c.proxy, "127.0.0.1:9050");
        }
        // Bracketed IPv6 keeps its brackets (what a `host:port` dial needs).
        let c = SocksConnector::new("socks5h://[::1]:9050").expect("IPv6 proxy");
        assert_eq!(&*c.proxy, "[::1]:9050");
        // Schemes are case-insensitive (RFC 3986 §3.1).
        for input in ["SOCKS5H://127.0.0.1:9050", "Socks5://127.0.0.1:9050"] {
            let c = SocksConnector::new(input).expect("uppercase scheme");
            assert_eq!(&*c.proxy, "127.0.0.1:9050");
        }
    }

    #[test]
    fn socks_connector_rejects_hostless() {
        assert!(SocksConnector::new("socks5://").is_err());
        assert!(SocksConnector::new("9050").is_err());
        assert!(SocksConnector::new("").is_err());
    }

    /// The accepted surface is exactly `[socks5[h]://]host:port` — every
    /// shape that would only fail later (inside the per-request SOCKS
    /// handshake, with an opaque error) refuses at construction instead.
    #[test]
    fn socks_connector_rejects_malformed_and_unsupported_forms() {
        // A ':' with no port after it — the old `contains(':')` check's
        // false accept — and other port-less forms.
        for input in ["[::1]", "socks5h://[::1]", "socks5://host"] {
            assert!(
                SocksConnector::new(input).is_err(),
                "{input:?} has no port and must refuse"
            );
        }
        // Path / query / fragment / whitespace are not part of host:port.
        for input in [
            "socks5h://host:9050/",
            "socks5h://host:9050?x=1",
            "socks5h://host:9050#f",
            "host:9050 ",
        ] {
            assert!(SocksConnector::new(input).is_err(), "{input:?} must refuse");
        }
        // Non-SOCKS5 schemes refuse loudly instead of being spoken SOCKS5 to.
        for input in [
            "http://127.0.0.1:8080",
            "https://127.0.0.1:8080",
            "socks4://127.0.0.1:9050",
            "socks4a://127.0.0.1:9050",
        ] {
            let err = SocksConnector::new(input).expect_err("unsupported scheme");
            assert!(
                format!("{err}").contains("SOCKS5"),
                "{input:?}: the refusal names what is supported: {err}"
            );
        }
        // SOCKS auth is unsupported; the refusal must never echo the
        // credential the userinfo may carry.
        let err = SocksConnector::new("socks5h://user:hunter2@127.0.0.1:9050")
            .expect_err("userinfo refuses");
        assert!(
            !format!("{err}").contains("hunter2"),
            "the error must not render a credential: {err}"
        );
    }

    /// The crate's central privacy property, pinned on the wire: the
    /// connector hands the proxy the daemon *hostname* (SOCKS5 ATYP=DOMAIN,
    /// 0x03) for the proxy to resolve — never an address it resolved
    /// locally (ATYP 0x01/0x04), which is the exact DNS leak this transport
    /// exists to close. A refactor that resolves before
    /// the SOCKS handshake fails here.
    #[tokio::test]
    async fn socks_connector_sends_the_hostname_for_the_proxy_to_resolve() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let proxy_addr = listener.local_addr().expect("addr");
        // A minimal SOCKS5 acceptor: greet, then capture the CONNECT
        // request's address type and target before replying success.
        let acceptor = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 2];
            s.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting[0], 5, "SOCKS version");
            let mut methods = vec![0u8; usize::from(greeting[1])];
            s.read_exact(&mut methods).await.expect("methods");
            s.write_all(&[5, 0]).await.expect("no-auth accepted");

            let mut request = [0u8; 4];
            s.read_exact(&mut request).await.expect("request head");
            assert_eq!(request[1], 1, "CONNECT");
            let atyp = request[3];
            // Read the destination per ATYP so every form terminates: were a
            // regression to send IPv4/IPv6 here, misreading its first address
            // byte as a domain length would block this acceptor — and hang
            // the test — on bytes that never come. Completing the handshake
            // instead lets the main body's `atyp == 3` assert fire with its
            // diagnostic.
            let name = match atyp {
                // DOMAIN: length-prefixed name.
                3 => {
                    let mut len = [0u8; 1];
                    s.read_exact(&mut len).await.expect("domain length");
                    let mut name = vec![0u8; usize::from(len[0])];
                    s.read_exact(&mut name).await.expect("domain");
                    name
                }
                // IPv4 / IPv6: fixed-width address.
                1 | 4 => {
                    let mut addr = vec![0u8; if atyp == 1 { 4 } else { 16 }];
                    s.read_exact(&mut addr).await.expect("address");
                    addr
                }
                other => panic!("unknown SOCKS5 ATYP {other:#04x}"),
            };
            let mut port_bytes = [0u8; 2];
            s.read_exact(&mut port_bytes).await.expect("port");
            // Success, bound to 0.0.0.0:0.
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .expect("reply");
            (atyp, name, u16::from_be_bytes(port_bytes))
        });

        let mut connector =
            SocksConnector::new(&proxy_addr.to_string()).expect("proxy addr parses");
        // `.invalid` (RFC 2606): if anything tried to resolve this locally,
        // the resolution itself would fail — the name must reach the proxy.
        let stream = connector
            .call("http://node.invalid:11029".parse().expect("uri"))
            .await
            .expect("handshake completes");
        drop(stream);

        let (atyp, name, port) = acceptor.await.expect("acceptor");
        assert_eq!(atyp, 3, "ATYP must be DOMAIN (0x03), got {atyp:#04x}");
        assert_eq!(name, b"node.invalid");
        assert_eq!(port, 11029);
    }

    /// A tunnel failure is a proxy fault because the error is a
    /// [`SocksTunnel`]. The same words inside an ordinary I/O error are
    /// not: the classifier does not read the prose.
    #[test]
    fn a_socks_tunnel_is_a_proxy_fault_and_the_prose_is_not() {
        let tunnel = io::Error::other(SocksTunnel {
            detail: "refused".to_owned(),
        });
        let wrapped = io::Error::other(tunnel);
        assert!(
            matches!(
                fault_from_hyper(&wrapped).fault(),
                crate::TransportFault::Proxy(_)
            ),
            "a SocksTunnel in the cause chain is a proxy fault"
        );

        let prose = io::Error::other("socks: this string is not a tunnel");
        assert!(
            matches!(
                fault_from_hyper(&prose).fault(),
                crate::TransportFault::Unreachable(_)
            ),
            "the word socks in an ordinary error is not a proxy fault"
        );

        let proxy = HttpError::InvalidProxy("missing port".to_owned()).fault();
        assert!(matches!(proxy, crate::TransportFault::Proxy(_)));
    }
}
