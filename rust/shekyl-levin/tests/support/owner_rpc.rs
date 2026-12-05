// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A live test's JSON-RPC call on its regtest daemon's owner leg: the
//! socket (Unix) or the pipe its record names (Windows), in the directory
//! the test named with `--rpc-socket-dir`. The owner's leg is the host's
//! posture, every grant, which the plaintext admin listener served before
//! RT-W12 deleted it. A support module the live tests include by
//! `#[path]`; under `tests/support/` it is not a test target of its own.

use std::path::Path;
use std::time::Duration;

use shekyl_network::Network;
use shekyl_rpc_rendezvous::Instance;
use shekyl_rpc_transport::local::LocalTarget;

/// One call's bound, connect to last byte.
const CALL_WITHIN: Duration = Duration::from_secs(2);

/// The body of a `json_rpc` call of `method` with no parameters on the
/// regtest daemon whose owner leg is in `socket_dir`, or `None` when the
/// daemon did not answer.
#[must_use]
pub fn json_rpc_body(socket_dir: &Path, method: &str) -> Option<String> {
    let target =
        LocalTarget::test_override(Network::Regtest, &Instance::Default, Some(socket_dir), None);
    let body = format!(r#"{{"jsonrpc":"2.0","id":0,"method":"{method}"}}"#);
    let reply = target
        .post(
            shekyl_rpc_types::endpoint::JSON_RPC_ROUTE,
            body.as_bytes(),
            CALL_WITHIN,
        )
        .ok()?;
    String::from_utf8(reply.to_vec()).ok()
}
