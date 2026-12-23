// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tunnel at work (`RPC_CHANNEL.md` §8): a local listener a consumer
//! reaches in plaintext, and a pool of channel sessions to the node.
//!
//! - **The listener is local.** A loopback address (RT-14: never a
//!   wildcard; the table's endpoint rule refuses any other), a socket in
//!   a directory only this account can enter, or on Windows a named pipe
//!   that only the accounts listed can open. A socket another tunnel
//!   answers on is not taken over, nor is a pipe's name another process
//!   holds.
//! - **A request is carried whole.** The tunnel reads a consumer's request
//!   to its end, at most a submission's cap, and sends it on a pooled
//!   session as one complete body; a `tx_submit` goes padded, on a session
//!   that carries nothing else until its response (§13's client contracts,
//!   kept by `shekyl_rpc_transport::channel::Session`).
//! - **A revocation ends the tunnel.** The pool stops and does not dial
//!   again; the tunnel answers the request that met it, stops accepting,
//!   and exits with the node's reason, so a supervisor shows it.

use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use shekyl_rpc_channel::deadline::MESSAGE1_DEADLINE;
use shekyl_rpc_channel::SESSIONS_PER_CLIENT;
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_stream::WRITE_STALL;
use shekyl_rpc_transport::channel::{ChannelFault, ChannelTarget, Pool};
use shekyl_rpc_types::endpoint::{browser_boundary, BrowserRefusal, HostRule, JSON_MEDIA_TYPE};
use shekyl_rpc_types::operator::{Ceiling, Command};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{watch, Semaphore};
use tokio::time::{sleep, sleep_until, Instant, Sleep};

use crate::config::{Config, Listen};
#[cfg(windows)]
use crate::table::TABLE;
use shekyl_process::stop::{FirstStop, Inherited, Stops};

/// A grant set, as `rpc client list` names one.
fn names(set: GrantSet) -> String {
    let names: Vec<&str> = set.iter().map(shekyl_rpc_grants::Grant::name).collect();
    if names.is_empty() {
        "nothing".to_owned()
    } else {
        names.join(", ")
    }
}

/// Why the channel failed, in the words this tunnel's operator acts on. The
/// shared sentences enroll a wallet, so the two that name a command name
/// this tunnel's: the grants its sessions ask for (`rpc-grant`), no more. A
/// tunnel that asks for none leaves the choice to the reader, since an
/// enrollment names at least one.
fn said(fault: &ChannelFault, asks: GrantSet) -> String {
    let ceiling = if asks == GrantSet::EMPTY {
        Ceiling::Chosen
    } else {
        Ceiling::Grants(asks)
    };
    let enroll = |network: shekyl_daemon_config::Network, fingerprint: &[u8; 32]| {
        Command::ClientAddFor {
            fingerprint: &hex::encode(fingerprint),
            ceiling,
        }
        .invocation(network)
    };
    match fault {
        ChannelFault::NotEnrolled {
            network,
            fingerprint,
        } => format!(
            "Enroll this tunnel on the node with: {}",
            enroll(*network, fingerprint)
        ),
        ChannelFault::Revoked {
            network,
            fingerprint,
        } => format!(
            "The node revoked this tunnel's enrollment. Enroll it again with: {}",
            enroll(*network, fingerprint)
        ),
        other => other.to_string(),
    }
}

/// Serve until a stop signal, or until the node revokes this tunnel.
///
/// `say` carries the lines the operator reads (the grants connected with,
/// the listener bound); the binary's `main` prints them. `listening` is
/// called once consumers can connect: a service then reports it runs.
///
/// # Errors
///
/// What ended the tunnel, in the words its operator acts on: the key, the
/// first session, the listener, or the node's revocation.
pub async fn run(
    config: Config,
    inherited: Inherited,
    key: shekyl_rpc_channel::handshake::StaticKeypair,
    say: fn(&str),
    listening: impl FnOnce(),
) -> Result<(), String> {
    let fingerprint = shekyl_rpc_transport::channel::fingerprint_hex(key.public());
    let target = ChannelTarget::new(
        config.network,
        config.bundle.clone(),
        key,
        config.leg.clone(),
    );
    let pool = Pool::new(tokio::runtime::Handle::current(), target, config.request);
    let (ceiling, granted) = pool
        .open_kept()
        .await
        .map_err(|fault| said(&fault, config.request))?;
    tracing::info!(
        target: "global",
        "connected to {} as {fingerprint} with {}; this client is enrolled for at most {}",
        config.leg,
        names(granted),
        names(ceiling)
    );
    say(&format!(
        "Connected with {}; this client is enrolled for at most {}.",
        names(granted),
        names(ceiling)
    ));
    let (ended_tx, ended_rx) = watch::channel(None::<ChannelFault>);
    pool.keep(ended_tx.clone());
    // One local connection per channel session. A place is taken before a
    // connection is accepted, so a caller beyond them waits in the kernel's
    // accept queue and the tunnel holds nothing for it (§8).
    let local = Arc::new(Semaphore::new(SESSIONS_PER_CLIENT));
    // Armed before the listener exists: from "Listening on" a stop signal
    // is a clean stop that removes the socket, never the signal's default
    // death.
    let mut stops = Stops::arm(inherited)
        .map_err(|e| format!("the stop signals could not be registered: {e}"))?;
    let result = match &config.listen {
        Listen::Tcp(addr) => {
            listen_check(*addr)?;
            let mut listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("the listener {addr} could not be bound: {e}"))?;
            say(&format!(
                "Listening on {}.",
                listener.local_addr().map_or(*addr, |bound| bound)
            ));
            listening();
            accept_loop(
                &mut listener,
                Reach::Loopback,
                &pool,
                &local,
                &mut stops,
                ended_tx,
                ended_rx,
            )
            .await
        }
        #[cfg(unix)]
        Listen::Socket(path) => {
            let mut listener = bind_socket(path)?;
            say(&format!("Listening on {}.", path.display()));
            listening();
            let served = accept_loop(
                &mut listener,
                Reach::ThisAccount,
                &pool,
                &local,
                &mut stops,
                ended_tx,
                ended_rx,
            )
            .await;
            drop(std::fs::remove_file(path));
            served
        }
        #[cfg(windows)]
        Listen::Pipe { name, accounts } => {
            let mut listener = bind_pipe(name, accounts)?;
            say(&format!("Listening on {name}."));
            listening();
            accept_loop(
                &mut listener,
                Reach::ListedAccounts,
                &pool,
                &local,
                &mut stops,
                ended_tx,
                ended_rx,
            )
            .await
        }
    };
    result
}

/// Who can reach a local listener, and so whether its requests pass the
/// browser boundary (`shekyl_rpc_types::endpoint::browser_boundary`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    /// A loopback TCP port: every program on this computer, a browser a web
    /// page drives among them. The tunnel has no credential on this side,
    /// so the boundary judges the media type and the `Host`.
    Loopback,
    /// A socket in a directory only this account can enter: no browser
    /// reaches it, and no boundary is kept.
    #[cfg(unix)]
    ThisAccount,
    /// A pipe Windows opens only for the accounts listed: no web page
    /// reaches it, since no browser opens a pipe for one, and no boundary
    /// is kept.
    #[cfg(windows)]
    ListedAccounts,
}

/// What the accept loop takes connections from.
///
/// `accept` is cancel-safe: the loop drops a wait whenever another of its
/// events comes first, and a connection must not go with it.
trait Listener {
    type Io: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Io>> + Send;
}

impl Listener for tokio::net::TcpListener {
    type Io = tokio::net::TcpStream;

    async fn accept(&mut self) -> io::Result<Self::Io> {
        tokio::net::TcpListener::accept(self)
            .await
            .map(|(io, _)| io)
    }
}

#[cfg(unix)]
impl Listener for tokio::net::UnixListener {
    type Io = tokio::net::UnixStream;

    async fn accept(&mut self) -> io::Result<Self::Io> {
        tokio::net::UnixListener::accept(self)
            .await
            .map(|(io, _)| io)
    }
}

#[cfg(windows)]
impl Listener for shekyl_win_sec::ListedPipeListener {
    type Io = tokio::net::windows::named_pipe::NamedPipeServer;

    async fn accept(&mut self) -> io::Result<Self::Io> {
        shekyl_win_sec::ListedPipeListener::accept(self).await
    }
}

/// How long the loop waits before it accepts again once an accept has
/// failed twice running. One failure is a connection that went away, and
/// costs the next one nothing; a listener that keeps failing (no file
/// descriptor left, no memory for a pipe) is tried again at this pace, and
/// does not fill the log or a core.
const ACCEPT_AGAIN: Duration = Duration::from_secs(1);

async fn accept_loop<L: Listener>(
    listener: &mut L,
    reach: Reach,
    pool: &Arc<Pool>,
    local: &Arc<Semaphore>,
    stops: &mut Stops,
    ended_tx: watch::Sender<Option<ChannelFault>>,
    mut ended_rx: watch::Receiver<Option<ChannelFault>>,
) -> Result<(), String> {
    let ended_tx = Arc::new(ended_tx);
    let mut serving = tokio::task::JoinSet::new();
    let mut failures: u32 = 0;
    let mut again = Instant::now();
    let ended = loop {
        // The place first, then the connection: while every place is held,
        // nothing is accepted. Both waits are cancel-safe, so another arm
        // that completes drops a place taken here with no connection lost.
        let placed = async {
            let place = Arc::clone(local).acquire_owned().await;
            sleep_until(again).await;
            (place, listener.accept().await)
        };
        tokio::select! {
            (place, accepted) = placed => {
                // The places are never closed, so a place is always given.
                let Ok(permit) = place else {
                    break Err("the tunnel's local places were closed".to_owned());
                };
                let io = match accepted {
                    Ok(io) => {
                        failures = 0;
                        io
                    }
                    Err(error) => {
                        tracing::warn!("the tunnel's listener: {error}");
                        failures = failures.saturating_add(1);
                        if failures > 1 {
                            again = Instant::now() + ACCEPT_AGAIN;
                        }
                        continue;
                    }
                };
                let pool = Arc::clone(pool);
                let ended = Arc::clone(&ended_tx);
                serving.spawn(async move {
                    let _permit = permit;
                    serve_local(io, reach, pool, ended).await;
                });
            }
            ended = ended_rx.wait_for(Option::is_some) => {
                let fault = ended.ok().and_then(|value| value.clone());
                break Err(fault.map_or_else(String::new, |fault| said(&fault, pool.request())));
            }
            // `Replaced` does not complete: this tunnel armed once, and a
            // later arm is not a stop. The accept loop still ends on revocation.
            () = until_stop(stops) => break Ok(()),
            Some(_) = serving.join_next(), if !serving.is_empty() => {}
        }
    };
    // The requests in flight are answered before the tunnel ends, the one
    // that met a revocation among them, within the handshake deadline.
    drop(
        tokio::time::timeout(shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE, async {
            while serving.join_next().await.is_some() {}
        })
        .await,
    );
    ended
}

/// The first stop. A replaced arm does not end this wait: the accept loop
/// has the revocation to end on, and a replacement is not a stop.
async fn until_stop(stops: &mut Stops) {
    if let FirstStop::Replaced = stops.first().await {
        std::future::pending::<()>().await;
    }
}

/// One local connection, served until it closes.
async fn serve_local<S>(
    io: S,
    reach: Reach,
    pool: Arc<Pool>,
    ended: Arc<watch::Sender<Option<ChannelFault>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |request| {
        forward(Arc::clone(&pool), Arc::clone(&ended), reach, request)
    });
    let io = StallWrite::new(io, WRITE_STALL);
    if let Err(error) = local_builder()
        .serve_connection(TokioIo::new(io), service)
        .await
    {
        tracing::debug!("a local connection ended: {error}");
    }
}

/// One local request, carried whole to the node and its response back. On
/// a [`Reach::Loopback`] listener the browser boundary judges it first,
/// before its body is read: a refused request never reaches the node.
async fn forward(
    pool: Arc<Pool>,
    ended: Arc<watch::Sender<Option<ChannelFault>>>,
    reach: Reach,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    if reach == Reach::Loopback {
        if let Err(refusal) =
            browser_boundary(request.method(), request.headers(), HostRule::Unrebindable)
        {
            return Ok(refused(refusal));
        }
    }
    let (parts, body) = request.into_parts();
    let body = match tokio::time::timeout(
        MESSAGE1_DEADLINE,
        Limited::new(body, shekyl_rpc_stream::SUBMISSION_CAP).collect(),
    )
    .await
    {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(_)) => {
            return Ok(answer(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request is larger than the node accepts",
            ))
        }
        Err(_) => {
            return Ok(answer(
                StatusCode::REQUEST_TIMEOUT,
                "the request was not received in time",
            ))
        }
    };
    // The forwarded request waits as long as the method it names may take,
    // and no longer (`RPC_CHANNEL.md` `RT-O39`).
    let within = shekyl_rpc_types::wire::within_of(&body);
    let mut forwarded = Request::new(body);
    *forwarded.method_mut() = parts.method;
    *forwarded.uri_mut() = parts.uri;
    if let Some(kind) = parts.headers.get(hyper::header::CONTENT_TYPE) {
        forwarded
            .headers_mut()
            .insert(hyper::header::CONTENT_TYPE, kind.clone());
    }
    match pool.send(forwarded, within).await {
        Ok(response) => {
            let (parts, body) = response.into_parts();
            Ok(Response::from_parts(parts, Full::new(body)))
        }
        Err(fault) => {
            if pool.stopped().is_some() {
                ended.send_replace(Some(fault.clone()));
            }
            // A node that did not answer in time, by the call's limit or
            // by the limit on silence, is a gateway's timeout; any other
            // fault is the leg to the node failing. The body says which.
            let status = if matches!(fault, ChannelFault::Budget | ChannelFault::Silent) {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            Ok(answer(status, &said(&fault, pool.request())))
        }
    }
}

/// The browser boundary's refusal: its status, and its JSON-RPC body.
fn refused(refusal: BrowserRefusal) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(refusal.body().to_string())));
    *response.status_mut() = refusal.status();
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(JSON_MEDIA_TYPE),
    );
    response
}

fn answer(status: StatusCode, text: &str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(text.to_owned())));
    *response.status_mut() = status;
    response
}

/// A socket at `path`, in a directory only this account can enter (R0
/// §1.1's construction), bound through the listeners' shared bind
/// (`shekyl_rpc_transport::listen::bind_owner_only_socket`): 0600 from
/// before it listens. A socket there that a tunnel answers on, or one whose
/// server cannot be shown gone, is not taken over; one left by a stopped
/// tunnel (the connection refused) is replaced.
#[cfg(unix)]
fn bind_socket(path: &std::path::Path) -> Result<tokio::net::UnixListener, String> {
    use shekyl_rpc_transport::listen::{bind_owner_only_socket, ListenerLine};
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    match bind_owner_only_socket(path) {
        Ok(bound) => bound
            .into_tokio()
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(refusal) => Err(refusal.line(
            path,
            directory,
            &ListenerLine {
                listener: "the tunnel's socket",
                holder: "a tunnel",
                answers: &format!("another tunnel answers on {}", path.display()),
                no_directory: &format!("{} names no directory", path.display()),
            },
        )),
    }
}

/// The pipe `name`, open to `accounts`, each announced with the SID its
/// name resolved to, which is what Windows compares a client with: a
/// required line (IG-Q125), on standard error and in the log at any level.
#[cfg(windows)]
fn bind_pipe(
    name: &str,
    accounts: &[crate::config::PipeAccount],
) -> Result<shekyl_win_sec::ListedPipeListener, String> {
    use shekyl_win_sec::PipeBindError;
    for account in accounts {
        let line = format!("{name} admits {} ({})", account.name, account.sid.as_str());
        shekyl_logging::announce(&format!("{}: {line}", TABLE.binary), &line);
    }
    let sids: Vec<_> = accounts.iter().map(|account| account.sid.clone()).collect();
    shekyl_win_sec::ListedPipeListener::bind(name.to_owned(), &sids).map_err(|why| match why {
        PipeBindError::Create(error) if error.kind() == io::ErrorKind::PermissionDenied => format!(
            "the pipe {name} is already held by another process: another tunnel to this \
             network's node runs on this computer, or another program has taken the name"
        ),
        PipeBindError::Create(error) => format!("the pipe {name} could not be made: {error}"),
        PipeBindError::Sid(error) => {
            format!("the pipe {name} could not be made: this account cannot be read: {error}")
        }
        PipeBindError::Descriptor(error) => {
            format!("the pipe {name} could not be made: {error}")
        }
    })
}

/// A local consumer's connection: one request, its headers read within
/// the channel's message-1 deadline, answered with `Connection: close`,
/// and then closed, as the daemon's plaintext listeners do. A connection
/// that sends nothing does not hold a local slot, and no idle connection
/// is left for a consumer's pool to send on as the tunnel closes it (the
/// race behind stressnet issue 02's ambiguous submits).
fn local_builder() -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Some(MESSAGE1_DEADLINE))
        .keep_alive(false);
    builder
}

/// Closes a local connection whose response write makes no progress for
/// `bound`. The bound is [`WRITE_STALL`], the same one the daemon's
/// listeners use.
struct StallWrite<T> {
    inner: T,
    bound: Duration,
    wait: Option<Pin<Box<Sleep>>>,
}

impl<T> StallWrite<T> {
    fn new(inner: T, bound: Duration) -> Self {
        Self {
            inner,
            bound,
            wait: None,
        }
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        if self.wait.is_none() {
            self.wait = Some(Box::pin(sleep(self.bound)));
        }
        let wait = self.wait.as_mut().expect("the stall sleep was just armed");
        if wait.as_mut().poll(cx).is_ready() {
            self.wait = None;
            Poll::Ready(io::Error::new(
                io::ErrorKind::TimedOut,
                "the response write made no progress",
            ))
        } else {
            Poll::Pending
        }
    }

    fn drive<R>(
        &mut self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>>
    where
        T: Unpin,
    {
        match poll(Pin::new(&mut self.inner), cx) {
            Poll::Pending => match self.poll_pending(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(error) => Poll::Ready(Err(error)),
            },
            ready => {
                self.wait = None;
                ready
            }
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StallWrite<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StallWrite<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .drive(cx, |inner, cx| inner.poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().drive(cx, AsyncWrite::poll_flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().drive(cx, AsyncWrite::poll_shutdown)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .drive(cx, |inner, cx| inner.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// The one listen classifier every Shekyl listener passes (§8, RT-14),
/// beside the table's own loopback rule: loopback, the IPv4-mapped
/// spelling included, and nothing else.
fn listen_check(addr: std::net::SocketAddr) -> Result<(), String> {
    use shekyl_rpc_transport::listen::{classify_listen, ListenClass, WILDCARD_REASON};
    match classify_listen(addr) {
        ListenClass::Loopback => Ok(()),
        ListenClass::Wildcard => Err(format!(
            "the listener {addr} is a wildcard: {WILDCARD_REASON}"
        )),
        ListenClass::Addressed => Err(format!(
            "the listener {addr} is not loopback: the tunnel serves its consumers in \
             plaintext, on this host only"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loopback is served, the IPv4-mapped spelling included; a wildcard
    /// and an addressed listener are refused. Red edit: accept
    /// `ListenClass::Addressed` in `listen_check`, and the LAN address is
    /// served.
    #[test]
    fn the_tunnel_listens_on_loopback_alone() {
        for good in ["127.0.0.1:1", "[::1]:1", "[::ffff:127.0.0.1]:1"] {
            assert!(listen_check(good.parse().unwrap()).is_ok(), "{good}");
        }
        for bad in ["0.0.0.0:1", "[::]:1", "192.0.2.7:1"] {
            assert!(listen_check(bad.parse().unwrap()).is_err(), "{bad}");
        }
    }

    /// **A local connection closes once it has answered** (stressnet issue
    /// 02). The answer says `Connection: close`, and the tunnel ends the
    /// connection at once, well inside the header bound it would otherwise
    /// idle to: no idle connection is left for a consumer's pool to send on
    /// as the tunnel closes it. Red edit: in `local_builder`,
    /// `keep_alive(true)`.
    #[tokio::test]
    async fn a_local_connection_closes_once_it_has_answered() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut consumer, tunnel) = tokio::io::duplex(1024);
        let service = hyper::service::service_fn(|_request| async {
            Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(
                hyper::body::Bytes::from_static(b"{}"),
            )))
        });
        let serve = tokio::spawn(async move {
            local_builder()
                .serve_connection(TokioIo::new(tunnel), service)
                .await
        });
        consumer
            .write_all(b"POST /json_rpc HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("the request fits the duplex");
        let mut answer = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            consumer.read_to_end(&mut answer),
        )
        .await
        .expect("the tunnel ends the connection at once, not at the header bound")
        .expect("the answer, then the end of the connection");
        let answer = String::from_utf8_lossy(&answer).to_ascii_lowercase();
        assert!(answer.starts_with("http/1.1 200"), "answered: {answer}");
        assert!(
            answer.contains("connection: close"),
            "the answer says the connection closes: {answer}"
        );
        serve
            .await
            .expect("the serve task")
            .expect("the connection ends cleanly after its one answer");
    }

    /// A tunnel the node does not hold is told to enroll for the grants it
    /// asks for, never as a wallet, which may submit and more. Red edit: say
    /// the shared sentence.
    #[test]
    fn an_enrollment_named_to_the_operator_is_the_tunnels_own() {
        let network = shekyl_daemon_config::Network::Testnet;
        let fingerprint = [0x2a; 32];
        let asks = GrantSet::of(&[
            shekyl_rpc_grants::Grant::Chain,
            shekyl_rpc_grants::Grant::Pool,
        ]);
        let command = Command::ClientAddFor {
            fingerprint: &"2a".repeat(32),
            ceiling: Ceiling::Grants(asks),
        }
        .invocation(network);
        assert!(command.ends_with(" --ceiling chain --ceiling pool"));
        assert_eq!(
            super::said(
                &ChannelFault::NotEnrolled {
                    network,
                    fingerprint
                },
                asks
            ),
            format!("Enroll this tunnel on the node with: {command}")
        );
        assert_eq!(
            super::said(
                &ChannelFault::Revoked {
                    network,
                    fingerprint
                },
                asks
            ),
            format!("The node revoked this tunnel's enrollment. Enroll it again with: {command}")
        );
        assert!(super::said(
            &ChannelFault::NotEnrolled {
                network,
                fingerprint
            },
            GrantSet::EMPTY
        )
        .ends_with(" --ceiling <grant>..."));
        assert_eq!(
            super::said(&ChannelFault::Busy, asks),
            ChannelFault::Busy.to_string()
        );
    }

    /// A pool to a node at `at`, where nothing but a TCP port waits.
    fn pool_at(at: std::net::SocketAddr) -> Arc<Pool> {
        use shekyl_rpc_channel::handshake::StaticKeypair;
        Pool::new(
            tokio::runtime::Handle::current(),
            ChannelTarget::new(
                shekyl_daemon_config::Network::Regtest,
                StaticKeypair::generate()
                    .expect("a node key")
                    .public()
                    .clone(),
                StaticKeypair::generate().expect("a client key"),
                shekyl_rpc_transport::channel::Leg::ip(at, None),
            ),
            GrantSet::EMPTY,
        )
    }

    /// One `version` request on a local connection served as `reach` is,
    /// sent with `content_type` and addressed to `host`: the status and
    /// the body.
    async fn through(
        pool: &Arc<Pool>,
        reach: Reach,
        content_type: &str,
        host: &str,
    ) -> (u16, String) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut consumer, served) = tokio::io::duplex(64 * 1024);
        let (ended, _) = watch::channel(None::<ChannelFault>);
        let serving = tokio::spawn(serve_local(
            served,
            reach,
            Arc::clone(pool),
            Arc::new(ended),
        ));
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"version"}"#;
        consumer
            .write_all(
                format!(
                    "POST /json_rpc HTTP/1.1\r\nhost: {host}\r\ncontent-type: {content_type}\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .expect("the request");
        let mut reply = String::new();
        consumer
            .read_to_string(&mut reply)
            .await
            .expect("the reply");
        serving.await.expect("the connection's task");
        let status = reply
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        let body = reply
            .split("\r\n\r\n")
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        (status, body)
    }

    /// **The TCP listener keeps the browser boundary** (Rick, 2026-12-06):
    /// any program on this computer, a browser a web page drives among
    /// them, can post to it, and the tunnel has no credential on this
    /// side. A `text/plain` POST is 415 and a request addressed by a name
    /// DNS could re-point is 421, each with the boundary's body, and the
    /// node sees no connection. The IP literals and `localhost` are carried
    /// to the node (here a closed port, so the answer is the tunnel's 502).
    /// Red edit: drop the boundary's check in `forward`.
    #[tokio::test]
    async fn the_tcp_listener_keeps_the_browser_boundary() {
        let node = std::net::TcpListener::bind("127.0.0.1:0").expect("the node's port");
        node.set_nonblocking(true).expect("non-blocking");
        let pool = pool_at(node.local_addr().expect("its address"));
        for (content_type, host, refusal) in [
            ("text/plain", "127.0.0.1", BrowserRefusal::MediaType),
            (
                "application/json",
                "evil.example:18029",
                BrowserRefusal::Host,
            ),
        ] {
            let (status, body) = through(&pool, Reach::Loopback, content_type, host).await;
            assert_eq!(
                status,
                refusal.status().as_u16(),
                "{content_type} {host}: {body}"
            );
            assert_eq!(body, refusal.body().to_string());
        }
        assert!(
            matches!(node.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "a refused request reached the node"
        );

        let nothing = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free loopback port");
        let pool = pool_at(nothing);
        for host in ["127.0.0.1:18029", "[::1]:18029", "localhost:18029"] {
            let (status, body) = through(&pool, Reach::Loopback, "application/json", host).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY.as_u16(), "{host}: {body}");
        }
    }

    /// A local request as a consumer sends it, on a fresh connection to the
    /// tunnel at `tunnel`.
    async fn ask(tunnel: std::net::SocketAddr) -> tokio::net::TcpStream {
        use tokio::io::AsyncWriteExt as _;
        let mut stream = tokio::net::TcpStream::connect(tunnel)
            .await
            .expect("the kernel takes the connection");
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"version"}"#;
        stream
            .write_all(
                format!(
                    "POST /json_rpc HTTP/1.1\r\nhost: 127.0.0.1\r\n\
                     content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .expect("the request");
        stream
    }

    /// **A local connection beyond the cap waits; it is never closed**
    /// (Rick, 2026-12-11; §8). With every place held by a request the node
    /// has not answered, a fifth connection is not accepted: it waits in
    /// the kernel's accept queue with no answer and no close, and its
    /// request does not reach the node. Once one held request ends, the
    /// fifth is accepted, carried to the node and answered whole (the
    /// stand-in node then closes every new connection, so the answer is
    /// the tunnel's 502), while the other three are still held.
    ///
    /// Red edit: in `accept_loop`, accept first and take the place with
    /// `try_acquire_owned`, closing a connection that finds none (the
    /// fifth's wait).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_beyond_the_cap_waits_and_is_served_once_a_place_frees() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::AsyncReadExt as _;
        /// How long each step may take, well inside the handshake deadline
        /// that would end the held requests on its own.
        const STEP: Duration = Duration::from_secs(5);
        /// How long the fifth connection is watched for an answer or a
        /// close while every place is held.
        const WATCHED: Duration = Duration::from_millis(500);

        // The node holds each connection unanswered, and once `closing` is
        // set closes every new one at once. Each connection it takes is
        // reported on `dialled`. It runs on the test's runtime, so it and
        // its port end with the test.
        let node = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the node's port");
        let at = node.local_addr().expect("its address");
        let held = Arc::new(std::sync::Mutex::new(Vec::new()));
        let closing = Arc::new(AtomicBool::new(false));
        let (dialled_tx, mut dialled) = tokio::sync::mpsc::unbounded_channel();
        let standing = {
            let held = Arc::clone(&held);
            let closing = Arc::clone(&closing);
            tokio::spawn(async move {
                while let Ok((stream, _)) = node.accept().await {
                    if !closing.load(Ordering::SeqCst) {
                        held.lock().expect("the held list").push(stream);
                    }
                    if dialled_tx.send(()).is_err() {
                        break;
                    }
                }
            })
        };

        let mut listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the tunnel's port");
        let tunnel = listener.local_addr().expect("its address");
        let pool = pool_at(at);
        let local = Arc::new(Semaphore::new(SESSIONS_PER_CLIENT));
        let mut stops = Stops::arm(Inherited::none()).expect("the stop signals");
        let (ended_tx, ended_rx) = watch::channel(None::<ChannelFault>);
        let serving = tokio::spawn(async move {
            accept_loop(
                &mut listener,
                Reach::Loopback,
                &pool,
                &local,
                &mut stops,
                ended_tx,
                ended_rx,
            )
            .await
        });

        let mut first = Vec::new();
        for _ in 0..SESSIONS_PER_CLIENT {
            first.push(ask(tunnel).await);
        }
        for n in 0..SESSIONS_PER_CLIENT {
            tokio::time::timeout(STEP, dialled.recv())
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| panic!("the node took {n} of the held requests"));
        }

        let mut fifth = ask(tunnel).await;
        let mut byte = [0_u8; 1];
        assert!(
            tokio::time::timeout(WATCHED, fifth.read(&mut byte))
                .await
                .is_err(),
            "the fifth connection was answered or closed while every place was held"
        );
        assert!(
            dialled.try_recv().is_err(),
            "the fifth request reached the node while every place was held"
        );

        closing.store(true, Ordering::SeqCst);
        drop(held.lock().expect("the held list").remove(0));
        let mut answer = Vec::new();
        tokio::time::timeout(STEP, fifth.read_to_end(&mut answer))
            .await
            .expect("the fifth connection is served once a place frees")
            .expect("the fifth connection is never reset");
        let answer = String::from_utf8_lossy(&answer);
        assert!(
            answer.starts_with("HTTP/1.1 502"),
            "the fifth request was carried to the node and answered: {answer}"
        );

        let mut still_held = 0;
        for mut consumer in first {
            if tokio::time::timeout(WATCHED, consumer.read(&mut byte))
                .await
                .is_err()
            {
                still_held += 1;
            }
        }
        assert_eq!(
            still_held,
            SESSIONS_PER_CLIENT - 1,
            "the fifth took the place one finished request freed"
        );
        serving.abort();
        standing.abort();
        held.lock().expect("the held list").clear();
    }

    /// A listener whose every accept fails, counting them.
    struct Failing(Arc<std::sync::atomic::AtomicU32>);

    impl Listener for Failing {
        type Io = tokio::io::DuplexStream;

        async fn accept(&mut self) -> io::Result<Self::Io> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(io::Error::other("no connection"))
        }
    }

    /// **A listener that keeps failing is tried again, at a pace.** The
    /// first failure costs no wait; every one after it waits
    /// `ACCEPT_AGAIN`, so ten paces hold about ten tries, not a busy core's
    /// millions. Red edit: drop the wait before the accept.
    #[tokio::test(start_paused = true)]
    async fn a_listener_that_keeps_failing_is_tried_at_a_pace() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let tries = Arc::new(AtomicU32::new(0));
        let mut listener = Failing(Arc::clone(&tries));
        let pool = pool_at("127.0.0.1:1".parse().expect("an address"));
        let local = Arc::new(Semaphore::new(SESSIONS_PER_CLIENT));
        let mut stops = Stops::arm(Inherited::none()).expect("the stop signals");
        let (ended_tx, ended_rx) = watch::channel(None::<ChannelFault>);
        let ended = tokio::time::timeout(
            ACCEPT_AGAIN * 10 + ACCEPT_AGAIN / 2,
            accept_loop(
                &mut listener,
                Reach::Loopback,
                &pool,
                &local,
                &mut stops,
                ended_tx,
                ended_rx,
            ),
        )
        .await;
        assert!(ended.is_err(), "a failing listener does not end the tunnel");
        let tries = tries.load(Ordering::SeqCst);
        assert!((10..=13).contains(&tries), "{tries} tries in ten paces");
    }

    /// A socket only this account can enter keeps no boundary: no browser
    /// reaches it, so a `text/plain` POST addressed by any name is carried
    /// to the node.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_socket_keeps_no_browser_boundary() {
        let nothing = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free loopback port");
        let pool = pool_at(nothing);
        let (status, body) = through(&pool, Reach::ThisAccount, "text/plain", "evil.example").await;
        assert_eq!(status, StatusCode::BAD_GATEWAY.as_u16(), "{body}");
    }

    /// **The log names each account's SID at the default level** (IG-Q125):
    /// it is what Windows compares a caller with, and what a renamed
    /// account's refusal is explained by. Red edit: say it at `info`, and
    /// the default, `warn`, drops it.
    #[cfg(windows)]
    #[tokio::test]
    async fn the_log_names_each_pipe_account_at_the_default_level() {
        use crate::config::{load, Action, Listen};
        let home = tempfile::tempdir().expect("a directory");
        let log = home.path().join("t.log");
        let bundle = home.path().join("node.bundle");
        let key = shekyl_rpc_channel::handshake::StaticKeypair::generate().expect("a key");
        let mut bytes = key.public().x25519().to_vec();
        bytes.extend_from_slice(key.public().mlkem_ek());
        std::fs::write(&bundle, shekyl_rpc_transport::channel::bundle_text(&bytes))
            .expect("written");
        let platform = shekyl_daemon_config::Platform {
            home: Some(home.path().to_path_buf()),
            ..Default::default()
        };
        let line = [
            "--daemon-endpoint",
            "203.0.113.5:29501",
            "--daemon-bundle-file",
            bundle.to_str().expect("a UTF-8 path"),
            "--log-file",
            log.to_str().expect("a UTF-8 path"),
            "--listen-pipe",
            "--listen-pipe-account",
            r"NT AUTHORITY\SYSTEM",
        ];
        let Ok(Action::Run(config)) = load(line.map(std::ffi::OsString::from), &platform) else {
            panic!("a whole configuration");
        };
        let Listen::Pipe { accounts, .. } = &config.listen else {
            panic!("a pipe");
        };
        // The one test of this crate that starts the process's logger.
        let _guard = shekyl_logging::init(shekyl_logging::Config {
            file_sink: Some(config.logging.file_sink()),
            directive: config.logging.directive(),
        })
        .expect("the log starts");
        let name = format!(r"\\.\pipe\shekyl-tunnel-test-{}", std::process::id());
        let _listener = bind_pipe(&name, accounts).expect("bound");
        let flushed = shekyl_logging::flush(shekyl_logging::FLUSH_WITHIN);
        assert_eq!(flushed, shekyl_logging::Flushed::Done);
        let said = std::fs::read_to_string(&log).expect("the log");
        assert!(
            said.contains(&format!(r"{name} admits NT AUTHORITY\SYSTEM (S-1-5-18)")),
            "{said}"
        );
    }

    /// **The tunnel's socket is never bound in a directory others can
    /// enter**, and the refusal names the directory; in an owner-only one
    /// it is bound 0600 (Rick, 2026-11-22). Red edit: bind without the
    /// shared bind's directory check.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_socket_is_bound_only_in_an_owner_only_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("tunnel.sock");
        for mode in [0o750, 0o755, 0o770] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode))
                .expect("chmod");
            let refused = bind_socket(&path).expect_err("refused");
            assert!(
                refused.contains(&dir.path().display().to_string())
                    && refused.contains("other accounts can enter")
                    && refused.contains("the tunnel's socket is not bound there"),
                "mode {mode:o}: {refused}"
            );
            assert!(!path.exists(), "nothing was bound under mode {mode:o}");
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 700");
        let _listener = bind_socket(&path).expect("bound in an owner-only directory");
        let mode = std::fs::metadata(&path)
            .expect("the socket")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the tunnel's socket is the owner's");
    }
}
