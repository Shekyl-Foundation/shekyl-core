// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The Unix socket only its account can reach.
//!
//! One bind for every Shekyl listener on a Unix socket
//! ([`bind_owner_only_socket`]): the wallet RPC, the daemon's owner socket,
//! the daemon's console leg, the tunnel, and the serving host. It is a
//! crate of its own so a listener that is not an RPC binds the same way,
//! and the RPC transport's client stack stays out of the serving host's
//! graph.
//!
//! On Windows this crate is empty. The owner-only pipe is `shekyl-win-sec`'s.

#![deny(unsafe_code)]

/// How long a start waits for the server at a socket file to accept its
/// probe, and how long it waits to take the directory while another start
/// holds it.
#[cfg(unix)]
pub const SOCKET_PROBE_BOUND: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(unix)]
mod bound;
#[cfg(unix)]
mod socket;

#[cfg(unix)]
pub use bound::{BoundFile, BoundSocket, Removal};
#[cfg(unix)]
pub use socket::{
    bind_owner_only_socket, Cleared, ListenerLine, OwnerOnlyListener, OwnerSocketRefusal,
    SocketRefusal, OWNER_ONLY_SOCKET_MODE,
};
