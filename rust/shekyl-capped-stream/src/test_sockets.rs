// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Socket ids and names for this crate's tests.
//!
//! A name has no public constructor: the socket table mints it with the
//! reservation, as it does for a connector. One table serves every test in
//! the process, so two tests never hold the same id, and the size record's
//! lines of one test are its own.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use shekyl_peer_policy::InboundCeiling;
use shekyl_transport_layer::{ConnectorId, SocketId, SocketName, Sockets};

static SOCKETS: LazyLock<Sockets> = LazyLock::new(Sockets::new);

/// A socket id for a test that does not need the table: the budget keys
/// on it and nothing else.
pub(crate) fn id(n: u64) -> SocketId {
    SocketId::from_ffi(n).expect("a test id is not zero")
}

/// A fresh socket on `connector`, named by the table. The reservation is
/// released at once; the table never reuses the id.
pub(crate) fn name(connector: ConnectorId) -> SocketName {
    let open = match connector {
        ConnectorId::Clearnet => SOCKETS.open_clearnet(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ConnectorId::Tor => SOCKETS.accept_tor(InboundCeiling::Bounded(u32::MAX)),
    }
    .expect("the test table has room");
    open.name()
}
