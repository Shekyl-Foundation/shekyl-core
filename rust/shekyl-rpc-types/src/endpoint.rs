// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where a JSON-RPC call is posted, the answer to a path no route serves,
//! and the browser boundary every plaintext loopback listener keeps.
//!
//! The daemon and the wallet RPC take JSON-RPC calls at one path,
//! [`JSON_RPC_PATH`], spelled the same on both (rule 83: one spelling, no
//! alias). A request to any path a server does not route gets HTTP 404 with
//! [`unrouted_path`]'s body instead of an empty one, so a script posting to
//! the wrong path is told which path the server answers on.
//!
//! [`browser_boundary`] is the one judgment of a request a web page could
//! have made a browser send to a listener on this computer. The wallet RPC,
//! the daemon's view listener and the tunnel's TCP listener each call it
//! before anything else reads the request, and answer its refusal with
//! [`BrowserRefusal::status`] and [`BrowserRefusal::body`].
//!
//! The answers are built here, beside the error registry. The servers are
//! built on different frameworks (axum, hyper), so each mounts them in its
//! own handler or middleware; what they say is this module's.

use crate::errors::Diagnostic;

/// The path a JSON-RPC call is posted to, on the daemon and the wallet RPC.
pub const JSON_RPC_PATH: &str = "/json_rpc";

/// The JSON-RPC code of a name a server does not serve.
///
/// Both servers already answer a method that is not in their table with
/// it; a path that is not in the route table is the same answer one level
/// up.
pub const METHOD_NOT_FOUND: i64 = -32_601;

/// The diagnostic code of a request to a path the server does not route.
pub const UNROUTED_PATH: &str = "rpc.path.unrouted";

/// The body a server sends, under HTTP 404, for a request to `path` when
/// no route serves it.
///
/// A JSON-RPC 2.0 error object with a null `id` (no request was read). Its
/// `data` is a [`Diagnostic`] naming the path asked for and
/// [`JSON_RPC_PATH`].
#[must_use]
pub fn unrouted_path(path: &str) -> serde_json::Value {
    let diagnostic = Diagnostic::new(
        UNROUTED_PATH,
        format!("no RPC is served at {path}; this server takes JSON-RPC calls at {JSON_RPC_PATH}"),
    )
    .param("path", path)
    .param("json_rpc", JSON_RPC_PATH);
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": METHOD_NOT_FOUND,
            "message": diagnostic.wire_message(),
            "data": diagnostic,
        },
    })
}

/// The JSON-RPC code of a request the server will not read: JSON-RPC
/// 2.0's "Invalid Request". The browser boundary's refusals carry it; the
/// diagnostic in their `data` says which refusal it is.
pub const INVALID_REQUEST: i64 = -32_600;

/// The one body media type a JSON-RPC listener accepts.
///
/// A web page can make a browser send a cross-origin POST to `127.0.0.1`
/// without a preflight as long as the request is "simple": `text/plain` or
/// a form type. Default-deny CORS hides only the **response** from the
/// page; the request still runs. So on a listener with no credential, a
/// page could drive the server with a `no-cors` `text/plain` POST carrying
/// JSON-RPC. `application/json` is not a simple type: a browser must
/// preflight it, and the servers' CORS refuses every preflight from an
/// origin it does not list, so the request is never sent. Every client
/// sends `application/json` anyway. The other half is
/// [`host_is_unrebindable`].
pub const JSON_MEDIA_TYPE: &str = "application/json";

/// The diagnostic code of a body-carrying request whose `Content-Type` is
/// not [`JSON_MEDIA_TYPE`] (HTTP 415).
pub const MEDIA_TYPE_REFUSED: &str = "rpc.request.media-type";

/// The diagnostic code of a request addressed by a name DNS could re-point
/// (HTTP 421).
pub const HOST_REFUSED: &str = "rpc.request.host";

/// Which `Host` a listener answers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostRule {
    /// Any: a credential gates the listener, and an operator's
    /// `wallet.lan:29500` keeps working.
    Any,
    /// An IP literal or `localhost` only ([`host_is_unrebindable`]): the
    /// listener has no credential, so the boundary is its only gate.
    Unrebindable,
}

/// What [`browser_boundary`] refuses. Each has its own HTTP status and its
/// own diagnostic code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserRefusal {
    /// A POST, PUT or PATCH whose `Content-Type` is not
    /// [`JSON_MEDIA_TYPE`], or that has none.
    MediaType,
    /// A `Host` that is not an IP literal or `localhost`, or none, on a
    /// listener whose rule is [`HostRule::Unrebindable`].
    Host,
}

impl BrowserRefusal {
    /// The HTTP status the refusal is answered with: 415 Unsupported Media
    /// Type, or 421 Misdirected Request.
    #[must_use]
    pub const fn status(self) -> http::StatusCode {
        match self {
            Self::MediaType => http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Host => http::StatusCode::MISDIRECTED_REQUEST,
        }
    }

    /// The refusal's diagnostic code: [`MEDIA_TYPE_REFUSED`] or
    /// [`HOST_REFUSED`].
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MediaType => MEDIA_TYPE_REFUSED,
            Self::Host => HOST_REFUSED,
        }
    }

    /// The body sent under [`Self::status`]: a JSON-RPC 2.0 error object
    /// with a null `id` (no request was read), code [`INVALID_REQUEST`], and
    /// a [`Diagnostic`] as its `data`.
    #[must_use]
    pub fn body(self) -> serde_json::Value {
        let diagnostic = match self {
            Self::MediaType => Diagnostic::new(
                MEDIA_TYPE_REFUSED,
                format!("this endpoint accepts only Content-Type: {JSON_MEDIA_TYPE}"),
            )
            .param("accepted", JSON_MEDIA_TYPE),
            Self::Host => Diagnostic::new(
                HOST_REFUSED,
                "this endpoint answers only to its IP address or `localhost` (a hostname can \
                 be rebound to this computer by a web page)",
            ),
        };
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {
                "code": INVALID_REQUEST,
                "message": diagnostic.wire_message(),
                "data": diagnostic,
            },
        })
    }
}

/// The browser boundary: whether a request a web page could have made a
/// browser send is refused, judged on its method and headers alone, before
/// a credential, the body limit or the body.
///
/// - A POST, PUT or PATCH whose `Content-Type` is not [`JSON_MEDIA_TYPE`] is
///   [`BrowserRefusal::MediaType`]. A request with no body has no media type
///   to judge; the router's own answer to it stands.
/// - Under [`HostRule::Unrebindable`], a request whose `Host` is not an IP
///   literal or `localhost` is [`BrowserRefusal::Host`], whatever its
///   method: a rebound page could read as well as call.
///
/// # Errors
///
/// The refusal, when the request is one this boundary keeps out.
pub fn browser_boundary(
    method: &http::Method,
    headers: &http::HeaderMap,
    hosts: HostRule,
) -> Result<(), BrowserRefusal> {
    let carries_body = matches!(
        *method,
        http::Method::POST | http::Method::PUT | http::Method::PATCH
    );
    let named =
        |name: http::header::HeaderName| headers.get(name).and_then(|value| value.to_str().ok());
    if carries_body && !named(http::header::CONTENT_TYPE).is_some_and(is_json_media_type) {
        return Err(BrowserRefusal::MediaType);
    }
    if hosts == HostRule::Unrebindable
        && !named(http::header::HOST).is_some_and(host_is_unrebindable)
    {
        return Err(BrowserRefusal::Host);
    }
    Ok(())
}

/// `Content-Type`'s media type is [`JSON_MEDIA_TYPE`]: parameters
/// (`; charset=utf-8`) ignored, case folded (RFC 9110 §8.3.1).
#[must_use]
pub fn is_json_media_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(JSON_MEDIA_TYPE))
}

/// The other half of the browser boundary: **DNS rebinding**. A page served
/// from `evil.example` can have that name re-pointed at `127.0.0.1` after it
/// loads; the browser then treats an `application/json` fetch to
/// `evil.example:29500` as same-origin, sends no preflight, and the media
/// type alone does not stop it. Rebinding needs a DNS *name*, so the
/// request carries one in its `Host`, and a listener bound to a numeric
/// loopback address has no reason to be addressed by a name other than
/// `localhost`.
///
/// Accepted: an IP literal (`127.0.0.1:29500`, `[::1]:29500`) or
/// `localhost`, port optional, case folded, parsed strictly as an
/// authority: a bracketed IPv6 literal may be followed by nothing or
/// `:<port>`, and so may an IPv4 literal or `localhost`, with the port
/// numeric. Anything else, a name DNS could re-point or non-authority
/// syntax such as `[::1]evil`, is a request routed here by a name this
/// listener never answered to.
#[must_use]
pub fn host_is_unrebindable(host: &str) -> bool {
    /// Nothing, or `:<u16>`: the only suffix an authority's host may carry.
    fn port_suffix_ok(suffix: &str) -> bool {
        suffix.is_empty()
            || suffix
                .strip_prefix(':')
                .is_some_and(|port| port.parse::<u16>().is_ok())
    }
    let host = host.trim();
    if let Some(rest) = host.strip_prefix('[') {
        // `[v6]` or `[v6]:port`; the brackets are the v6 literal's syntax.
        return rest.split_once(']').is_some_and(|(inner, after)| {
            inner.parse::<std::net::Ipv6Addr>().is_ok() && port_suffix_ok(after)
        });
    }
    let (name, suffix) = host.split_at(host.find(':').unwrap_or(host.len()));
    (name.eq_ignore_ascii_case("localhost") || name.parse::<std::net::Ipv4Addr>().is_ok())
        && port_suffix_ok(suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::errors::read_error_object;

    #[test]
    fn the_body_names_the_path_asked_for_and_the_one_served() {
        let body = unrouted_path("/");
        assert_eq!(body["jsonrpc"], "2.0");
        assert!(body["id"].is_null());
        assert_eq!(body["error"]["code"], -32_601);
        assert_eq!(body["error"]["data"]["code"], "rpc.path.unrouted");
        let parameter = &body["error"]["data"]["parameter"];
        assert_eq!(parameter["path"], "/");
        assert_eq!(parameter["json_rpc"], "/json_rpc");
        assert_eq!(
            body["error"]["message"],
            "no RPC is served at /; this server takes JSON-RPC calls at /json_rpc"
        );
    }

    /// A path is the caller's, and the body names it twice; the error
    /// object stays inside [`crate::errors::ERROR_OBJECT_JSON_MAX`] however
    /// long the path is.
    #[test]
    fn a_long_path_is_named_inside_the_maximums() {
        let body = unrouted_path(&format!("/{}", "p".repeat(1 << 16)));
        let error = serde_json::to_string(&body["error"]).expect("serializes");
        assert!(
            error.len() <= crate::errors::ERROR_OBJECT_JSON_MAX,
            "{} bytes",
            error.len()
        );
        assert!(body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.ends_with('\u{2026}')));
    }

    /// The data round-trips as the typed diagnostic every other refusal
    /// carries, so a client reads it with the code it already has.
    #[test]
    fn the_data_is_a_diagnostic() {
        let body = unrouted_path("/wallet");
        let diagnostic: Diagnostic =
            serde_json::from_value(body["error"]["data"].clone()).expect("a Diagnostic");
        assert_eq!(diagnostic.code, UNROUTED_PATH);
        // -32601 is JSON-RPC's own "method not found", not an RW-Q3 class:
        // the registry reader does not claim it.
        assert!(read_error_object(&body["error"]).is_none());
    }

    /// The browser boundary's media-type predicate: the JSON media type
    /// with or without parameters, any case, and nothing a browser can send
    /// without a preflight.
    #[test]
    fn only_the_json_media_type_passes_the_gate() {
        for ok in [
            "application/json",
            "application/json; charset=utf-8",
            "Application/JSON",
            " application/json ;charset=utf-8",
        ] {
            assert!(is_json_media_type(ok), "{ok:?}");
        }
        for bad in [
            "text/plain",
            "text/plain;charset=UTF-8",
            "application/x-www-form-urlencoded",
            "multipart/form-data; boundary=x",
            "application/jsonx",
            "application/json-rpc",
            "",
        ] {
            assert!(!is_json_media_type(bad), "{bad:?}");
        }
    }

    /// The rebinding half's predicate: IP literals and `localhost`, with or
    /// without a port, any case; never a name that DNS could re-point.
    #[test]
    fn only_ip_literals_and_localhost_are_unrebindable() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:29500",
            "[::1]",
            "[::1]:29500",
            "localhost",
            "LOCALHOST:29500",
            "192.168.1.20:29500",
        ] {
            assert!(host_is_unrebindable(ok), "{ok:?}");
        }
        for bad in [
            "",
            "evil.example",
            "evil.example:29500",
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "[evil.example]:29500",
            "::1",
            // Non-authority syntax: the boundary must not be parsable around.
            "[::1]evil",
            "[::1]:notaport",
            "[::1]:",
            "127.0.0.1:notaport",
            "localhost:",
            "localhost:29500:evil",
        ] {
            assert!(!host_is_unrebindable(bad), "{bad:?}");
        }
    }

    /// A header map of `(name, value)` pairs.
    fn headers(pairs: &[(&'static str, &str)]) -> http::HeaderMap {
        pairs
            .iter()
            .map(|&(name, value)| {
                (
                    http::header::HeaderName::from_static(name),
                    http::HeaderValue::from_str(value).expect("a header value"),
                )
            })
            .collect()
    }

    /// The boundary judges the media type only on a body-carrying method,
    /// and the `Host` only under [`HostRule::Unrebindable`], on every
    /// method. The media type is judged first.
    #[test]
    fn the_boundary_judges_what_each_rule_names() {
        use http::Method;
        let json = ("content-type", "application/json");
        let plain = ("content-type", "text/plain");
        let local = ("host", "127.0.0.1:29500");
        let evil = ("host", "evil.example:29500");
        let judged = |method: &Method, pairs: &[(&'static str, &str)], rule| {
            browser_boundary(method, &headers(pairs), rule)
        };
        for method in [Method::POST, Method::PUT, Method::PATCH] {
            for rule in [HostRule::Any, HostRule::Unrebindable] {
                assert_eq!(
                    judged(&method, &[plain, local], rule),
                    Err(BrowserRefusal::MediaType)
                );
                assert_eq!(
                    judged(&method, &[local], rule),
                    Err(BrowserRefusal::MediaType),
                    "no Content-Type is not the JSON media type"
                );
                assert_eq!(
                    judged(&method, &[plain, evil], rule),
                    Err(BrowserRefusal::MediaType),
                    "the media type is judged first"
                );
            }
        }
        for method in [Method::GET, Method::OPTIONS, Method::POST] {
            assert_eq!(
                judged(&method, &[json, evil], HostRule::Unrebindable),
                Err(BrowserRefusal::Host),
                "{method}"
            );
            assert_eq!(
                judged(&method, &[json], HostRule::Unrebindable),
                Err(BrowserRefusal::Host),
                "{method}: no Host is not an unrebindable one"
            );
            assert_eq!(judged(&method, &[json, evil], HostRule::Any), Ok(()));
            assert_eq!(
                judged(&method, &[json, local], HostRule::Unrebindable),
                Ok(())
            );
        }
        assert_eq!(
            judged(&Method::GET, &[plain, local], HostRule::Unrebindable),
            Ok(()),
            "a request with no body has no media type to judge"
        );
    }

    /// Each refusal has its own status and its own code, and its body is a
    /// JSON-RPC error whose `data` is the typed diagnostic.
    #[test]
    fn each_refusal_says_its_own_code() {
        for (refusal, status, code) in [
            (BrowserRefusal::MediaType, 415, "rpc.request.media-type"),
            (BrowserRefusal::Host, 421, "rpc.request.host"),
        ] {
            assert_eq!(refusal.status().as_u16(), status);
            assert_eq!(refusal.code(), code);
            let body = refusal.body();
            assert_eq!(body["jsonrpc"], "2.0");
            assert!(body["id"].is_null());
            assert_eq!(body["error"]["code"], -32_600);
            let diagnostic: Diagnostic =
                serde_json::from_value(body["error"]["data"].clone()).expect("a Diagnostic");
            assert_eq!(diagnostic.code, code);
            assert_eq!(body["error"]["message"], diagnostic.message);
        }
        assert_eq!(
            BrowserRefusal::MediaType.body()["error"]["data"]["parameter"]["accepted"],
            "application/json"
        );
    }
}
