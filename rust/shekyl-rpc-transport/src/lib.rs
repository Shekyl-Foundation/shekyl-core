// Provenance: forked from monero-oxide (Shekyl-Foundation/monero-oxide, fcmp++ lineage),
// originally `shekyl-oxide/rpc/simple-request`, last vendored at 2753111c50. Relocated to
// a first-party shekyl-* crate in the shekyl-oxide un-vendor (slice 2); upstream changes
// are read through the upstream watch (rust/UPSTREAM_WATCH.toml). Implements
// shekyl-rpc-client's `Rpc` trait over a small hyper client (`http_client`, re-absorbed
// from the external simple-request so it can carry an optional SOCKS5h proxy). See
// docs/completed/SHEKYL_OXIDE_UNVENDOR.md.

#![cfg_attr(docsrs, feature(doc_auto_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![deny(unsafe_code)]

use core::future::Future;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::Request;

use shekyl_rpc_client::{Rpc, RpcError};
use shekyl_rpc_types::endpoint::JSON_RPC_PATH;

pub mod channel;
#[cfg(any(test, feature = "test-override"))]
pub mod fake_owner;
mod http_client;
pub mod listen;
pub mod local;
pub mod network_posture;
#[cfg(windows)]
pub mod pipe_rendezvous;
mod reply_bound;
mod target;
pub mod wallet_http;

pub use shekyl_rpc_client::ReplyBound;

use http_client::{error_chain, HttpClient, HttpError};
pub use target::{
    service_channel, service_channel_held, DaemonTarget, OwnerUntilService, ResolveFault,
    ResolvedDaemon,
};

/// A failure of a view reader's connection, classified where it is raised.
/// [`HttpRpc`] folds it into its [`RpcError`].
#[derive(Clone, Debug)]
pub(crate) enum TransportFault {
    /// `daemon-socks` does not parse, or the SOCKS tunnel refused the dial.
    Proxy(String),
    /// The daemon did not answer: refused, timed out, or the body could not be read.
    Unreachable(String),
}

impl std::fmt::Display for TransportFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Proxy(detail) | Self::Unreachable(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for TransportFault {}

/// Why a view reader's post did not return a body.
///
/// [`TransportFault`] is the connection. [`PostFault::Protocol`] is a
/// failure of this side of the request — a header that would not encode —
/// which [`HttpRpc`] reports as its own [`RpcError`] variant.
#[derive(Clone, Debug)]
pub(crate) enum PostFault {
    /// The connection failed.
    Connection(TransportFault),
    /// Not a connection fault. The wallet keeps this variant.
    Protocol(RpcError),
}

impl From<HttpError> for PostFault {
    fn from(error: HttpError) -> Self {
        Self::Connection(error.fault())
    }
}

impl From<PostFault> for RpcError {
    fn from(fault: PostFault) -> Self {
        match fault {
            PostFault::Connection(other) => RpcError::ConnectionError(other.to_string()),
            PostFault::Protocol(error) => error,
        }
    }
}

impl std::fmt::Display for PostFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connection(fault) => write!(f, "{fault}"),
            Self::Protocol(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for PostFault {}

/// The RPC connection chosen for one wallet. A local owner uses its private
/// rendezvous. An enrolled wallet uses an authenticated channel. There is no
/// plaintext arm: no wallet sends plaintext HTTP to a daemon (RT-W12 D1).
#[derive(Clone, Debug)]
pub enum DaemonTransport {
    /// "This computer": the owner's socket or pipe ([`local::LocalRpc`]).
    ThisComputer(local::LocalRpc),
    /// An enrolled channel to the operator’s node.
    Channel(channel::WalletChannel),
    /// "This computer" opened when no service was there: the owner's
    /// socket until a call finds this computer's service, then its channel
    /// for life ([`OwnerUntilService`], Rick 2026-12-14).
    OwnerUntilService(OwnerUntilService),
}

impl From<local::LocalRpc> for DaemonTransport {
    fn from(rpc: local::LocalRpc) -> Self {
        Self::ThisComputer(rpc)
    }
}

impl DaemonTransport {
    /// This connection with each later call bounded by `within`. A clone
    /// shares what the connection holds: the channel's pool, or the owner
    /// socket's latched refusal. A read that needs a longer or shorter bound
    /// than the wallet's calls uses it, and reads through the wallet's one
    /// connection (RT-W12).
    #[must_use]
    pub fn bounded(&self, within: Duration) -> Self {
        match self {
            Self::ThisComputer(rpc) => Self::ThisComputer(rpc.bounded(within)),
            Self::Channel(rpc) => Self::Channel(rpc.bounded(within)),
            Self::OwnerUntilService(rpc) => Self::OwnerUntilService(rpc.bounded(within)),
        }
    }

    /// This connection with each later call reading no more than `bound`
    /// of the daemon's reply: what [`Rpc::post_bounded`] posts on. A clone
    /// shares what the connection holds, as [`Self::bounded`].
    fn reply_bounded(&self, bound: ReplyBound) -> Self {
        match self {
            Self::ThisComputer(rpc) => Self::ThisComputer(rpc.reply_bounded(bound)),
            Self::Channel(rpc) => Self::Channel(rpc.reply_bounded(bound)),
            Self::OwnerUntilService(rpc) => Self::OwnerUntilService(rpc.reply_bounded(bound)),
        }
    }
}

impl Rpc for DaemonTransport {
    fn post(&self, body: Vec<u8>) -> impl Send + Future<Output = Result<Vec<u8>, RpcError>> {
        async move {
            match self {
                Self::ThisComputer(rpc) => rpc.post(body).await,
                Self::Channel(rpc) => rpc.answer(body).await,
                Self::OwnerUntilService(rpc) => rpc.post(body).await,
            }
        }
    }

    /// The reply is read no further than `bound`, on the owner's leg and
    /// on the channel alike: a daemon that sends more is refused before the
    /// rest is read ([`ReplyBound::exceeded`]).
    fn post_bounded(
        &self,
        body: Vec<u8>,
        bound: ReplyBound,
    ) -> impl Send + Future<Output = Result<Vec<u8>, RpcError>> {
        let bounded = self.reply_bounded(bound);
        async move { bounded.post(body).await }
    }
}

/// A plaintext HTTP client for a daemon's view listener.
///
/// For readers that are not wallets: explorers, monitoring, the chain
/// replay tool and the benches. No wallet reaches a daemon with it (RT-W12
/// D1): a wallet uses the owner's leg or the channel ([`DaemonTransport`]).
/// No credentials and no TLS: the view listener serves loopback, and the
/// `https://` arm is deleted (RT-O8).
///
/// Formerly `SimpleRequestRpc`, after the vendored `simple-request` client it
/// wrapped; renamed when that dependency was dropped and its client
/// re-absorbed into `http_client` (see the crate-root provenance note).
#[derive(Clone, Debug)]
pub struct HttpRpc {
    client: HttpClient,
    /// The daemon base URL, normalized to no trailing `/`.
    url: String,
    request_timeout: Duration,
}

/// Parse a view listener's base URL: `http://host[:port][/path]`, with no
/// credentials, query or fragment, normalized to no trailing `/` so a route
/// joins with exactly one separator.
pub(crate) fn parse_endpoint(url: String) -> Result<String, RpcError> {
    let mut url = url;
    while url.ends_with('/') {
        url.pop();
    }
    let parsed: hyper::Uri = url
        .parse()
        .map_err(|e| RpcError::ConnectionError(format!("invalid daemon URL: {e}")))?;
    if parsed.scheme_str() != Some("http") || parsed.authority().is_none() {
        return Err(RpcError::ConnectionError(
            "daemon URL must be http://host[:port][/path]".to_string(),
        ));
    }
    if parsed.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err(RpcError::ConnectionError(
            "daemon URL must not carry credentials: the view listener takes none".to_string(),
        ));
    }
    // `Uri` keeps a query but silently *drops* a fragment, so the fragment
    // check must run on the string.
    if parsed.query().is_some() || url.contains('#') {
        return Err(RpcError::ConnectionError(
            "daemon URL must not carry a query or fragment — it is a base URL the \
             JSON-RPC path is appended to"
                .to_string(),
        ));
    }
    Ok(url)
}

impl HttpRpc {
    /// The absolute request URI of the JSON-RPC path under the base URL (the
    /// pooled client selects the connection from its authority; hyper sends
    /// origin-form on the wire).
    fn request_target(&self) -> String {
        format!("{}{JSON_RPC_PATH}", self.url)
    }

    /// A client for the view listener at `url`. Nothing is dialed here.
    ///
    /// # Errors
    ///
    /// `url` is not a plain `http://` base URL.
    pub fn new(url: String) -> Result<HttpRpc, RpcError> {
        Self::with_custom_timeout(url, local::CALL_WITHIN)
    }

    /// [`Self::new`] with `request_timeout` bounding each call.
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn with_custom_timeout(
        url: String,
        request_timeout: Duration,
    ) -> Result<HttpRpc, RpcError> {
        let url = parse_endpoint(url)?;
        let client =
            HttpClient::new(None).map_err(|e| RpcError::from(PostFault::Connection(e.fault())))?;
        Ok(HttpRpc {
            client,
            url,
            request_timeout,
        })
    }

    async fn inner_post(&self, body: Vec<u8>) -> Result<Vec<u8>, PostFault> {
        // Every daemon call is JSON-RPC (`RPC_WIRE.md` RW-Q2, RW-Q5: no
        // binary method remains).
        let request = Request::post(self.request_target())
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| {
                PostFault::Protocol(RpcError::ConnectionError(format!(
                    "couldn't make request: {e}"
                )))
            })?;
        let response: hyper::Response<Incoming> = self.client.request(request).await?;
        // No streaming size cap (matches prior behavior): daemon block
        // responses are large and the node is operator-selected.
        let collected = response
            .into_body()
            .collect()
            .await
            .map_err(|e| PostFault::Connection(TransportFault::Unreachable(error_chain(&e))))?;
        Ok(collected.to_bytes().to_vec())
    }
}

impl Rpc for HttpRpc {
    fn post(&self, body: Vec<u8>) -> impl Send + Future<Output = Result<Vec<u8>, RpcError>> {
        async move {
            match tokio::time::timeout(self.request_timeout, self.inner_post(body)).await {
                Ok(result) => result.map_err(RpcError::from),
                // `Elapsed`'s Debug is the unreadable `Elapsed(())`; say what
                // actually happened, with the bound that was exceeded.
                Err(_) => Err(RpcError::ConnectionError(format!(
                    "request timed out after {:?}",
                    self.request_timeout
                ))),
            }
        }
    }
}

/// One call of method `M` over `post`, whatever carries it: the envelope,
/// the reply's shape check and the refusal's reading, once for every
/// transport.
pub(crate) fn call_via<M, T>(
    request: &M::Request,
    post: impl FnOnce(Vec<u8>) -> Result<Vec<u8>, T>,
) -> Result<M::Reply, JsonRpcError<T>>
where
    M: shekyl_rpc_client::RpcMethod,
{
    let params = serde_json::to_value(request)
        .map_err(|error| JsonRpcError::Malformed(error.to_string()))?;
    let reply_shape = <M::Reply as shekyl_rpc_types::schema::Schema>::shape();
    // The switches this request turned on: the reply carries the fields
    // they select, and no field a switch left off (RW-Q4).
    let on = shekyl_rpc_types::schema::switches_on(&params, &reply_shape);
    let result = json_rpc_result_via(M::NAME, &params, post)?;
    shekyl_rpc_types::schema::conforms_presence(&result, &reply_shape, &on)
        .map_err(|why| JsonRpcError::Malformed(format!("malformed {} reply: {why}", M::NAME)))?;
    serde_json::from_value(result)
        .map_err(|error| JsonRpcError::Malformed(format!("malformed {} reply: {error}", M::NAME)))
}

/// One JSON-RPC call by name over `post`, its result decoded as `Reply`.
pub(crate) fn json_rpc_via<Req, Reply, T>(
    method: &str,
    request: &Req,
    post: impl FnOnce(Vec<u8>) -> Result<Vec<u8>, T>,
) -> Result<Reply, JsonRpcError<T>>
where
    Req: serde::Serialize,
    Reply: serde::de::DeserializeOwned,
{
    let result = json_rpc_result_via(method, request, post)?;
    serde_json::from_value(result)
        .map_err(|error| JsonRpcError::Malformed(format!("malformed {method} reply: {error}")))
}

/// One JSON-RPC call's `result`, undecoded.
fn json_rpc_result_via<Req: serde::Serialize, T>(
    method: &str,
    request: &Req,
    post: impl FnOnce(Vec<u8>) -> Result<Vec<u8>, T>,
) -> Result<serde_json::Value, JsonRpcError<T>> {
    let body = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": method,
        "params": request,
    }))
    .map_err(|error| JsonRpcError::Malformed(error.to_string()))?;
    let raw = post(body).map_err(JsonRpcError::Transport)?;
    let envelope: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| JsonRpcError::Malformed(format!("malformed {method} reply")))?;
    if let Some(error) = envelope.get("error") {
        if shekyl_rpc_types::errors::is_method_not_found(error) {
            return Err(JsonRpcError::NoSuchMethod(method.to_owned()));
        }
        return Err(match shekyl_rpc_types::errors::read_error_object(error) {
            Some(refusal) => JsonRpcError::Refusal(refusal),
            None => JsonRpcError::Malformed(format!("{method} failed")),
        });
    }
    envelope
        .get("result")
        .cloned()
        .ok_or_else(|| JsonRpcError::Malformed(format!("malformed {method} reply: no result")))
}

/// A JSON-RPC call that did not return a reply. `T` is the transport's own
/// failure: [`local::LocalFault`] for "this computer", the channel's fault
/// for an enrolled channel, so neither is folded into the other.
#[derive(Debug)]
pub enum JsonRpcError<T> {
    /// The post failed.
    Transport(T),
    /// The daemon refused. The class and the diagnostic are the refusal.
    Refusal(shekyl_rpc_types::errors::RpcError),
    /// The daemon serves no method by this name: a daemon of another RPC
    /// version.
    NoSuchMethod(String),
    /// The body was not a reply of the requested type.
    Malformed(String),
}

/// A JSON-RPC `result` envelope, for a test that answers a daemon route.
/// `id` is `0`, the same value [`call_via`] posts.
#[must_use]
pub fn json_rpc_result_body(result: &impl serde::Serialize) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 0,
        "result": result,
    })
    .to_string()
}

impl<T: std::fmt::Display> std::fmt::Display for JsonRpcError<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "{error}"),
            Self::Refusal(refusal) => write!(f, "{}", refusal.report()),
            Self::NoSuchMethod(method) => write!(f, "the daemon has no method {method}"),
            Self::Malformed(detail) => write!(f, "{detail}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The base-URL contract: a trailing '/' (or several) normalizes away so
    /// the wire path is `/json_rpc`, never `//json_rpc`, and a path prefix is
    /// kept. Red edit: join the base and the path with another '/'.
    #[test]
    fn a_base_url_joins_the_json_rpc_path_with_one_separator() {
        let rpc =
            HttpRpc::new("http://127.0.0.1:1/".to_string()).expect("trailing slash constructs");
        assert_eq!(rpc.request_target(), "http://127.0.0.1:1/json_rpc");
        let rpc =
            HttpRpc::new("http://127.0.0.1:1/prefix/".to_string()).expect("path prefix constructs");
        assert_eq!(rpc.request_target(), "http://127.0.0.1:1/prefix/json_rpc");
    }

    /// Only a plain `http://` base URL is a view listener's: `https://`,
    /// credentials, a query, a fragment and other shapes are refused before
    /// anything is dialed, and a refusal never echoes a credential.
    #[test]
    fn only_a_plain_http_base_url_constructs() {
        for url in [
            "https://127.0.0.1:1",
            "http://user:hunter2@127.0.0.1:1",
            "http://127.0.0.1:1/route?tag=user@host",
            "http://127.0.0.1:1#frag",
            "localhost:11030",
            "ftp://127.0.0.1:1",
            "http://",
        ] {
            let err = HttpRpc::new(url.to_string()).expect_err("not a view listener's base URL");
            let rendered = format!("{err}");
            assert!(rendered.contains("daemon URL"), "{url}: {err}");
            assert!(!rendered.contains("hunter2"), "{url}: echoes a credential");
        }
    }

    /// A header inside a list, missing `pow` the request asked for, is
    /// refused before decode (RW-Q4). The slot's other alternative is a
    /// state, and this header is not one.
    #[test]
    fn a_listed_header_missing_an_asked_pow_is_refused() {
        let header = serde_json::json!({
            "version_major": 3, "version_minor": 3, "time": 1_700_000_000,
            "parent": "11".repeat(32), "nonce": 7, "orphan": false, "height": 9,
            "depth": 0, "hash": "22".repeat(32), "difficulty": "0x1",
            "difficulty_cumulative": "0xa", "reward": "1000", "weight": 400,
            "weight_longterm": 400, "tx_count": 0, "coinbase": "33".repeat(32),
            "curve_root": "44".repeat(32), "section_root": "55".repeat(32),
        });
        let body = json_rpc_result_body(&serde_json::json!([header]));
        let err = call_via::<shekyl_rpc_client::wire::BlockHeaderList, std::convert::Infallible>(
            &shekyl_rpc_types::wire::block::HeaderRange {
                select: shekyl_rpc_types::wire::block::HeaderRangeSelect::Range {
                    from: shekyl_rpc_types::kinds::Height(1),
                    to: shekyl_rpc_types::kinds::Height(1),
                },
                pow: true,
            },
            |_| Ok(body.into_bytes()),
        )
        .expect_err("pow was asked for and the header has none");
        let message = err.to_string();
        assert!(
            message.contains("`pow`") && message.contains("missing"),
            "{message}"
        );
    }
}
