// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Serve-pace probe, `REQUESTER_PROGRESS.md` §8 item 1.
//!
//! Three ignored tests, run by hand. [`holder::serve_pace_holder`] serves
//! one full shard. [`requester::serve_pace_requester`] fetches it through
//! the operator's Tor at a pace. On Unix systems,
//! `socket_holder::serve_pace_socket_holder` serves the same shard over a
//! Unix socket or a TCP port, writing the response itself under the
//! endpoint's stall rule and recording each wait for room
//! (`SERVE_TARGET_SOCKET.md` §10 item 2). The corpus and the relay's pace
//! are checked by the ordinary tests in this crate.

mod holder;
mod relay;
mod requester;
mod shard;
#[cfg(unix)]
mod socket_holder;
mod socks_reply;
