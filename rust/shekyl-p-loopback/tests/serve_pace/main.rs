// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Serve-pace probe, `REQUESTER_PROGRESS.md` §8 item 1.
//!
//! Three ignored tests, run by hand. [`holder::serve_pace_holder`] serves
//! one full shard. [`requester::serve_pace_requester`] fetches it through
//! the operator's Tor at a pace.
//! `socket_holder::serve_pace_socket_holder` serves the same shard over a
//! Unix socket (on Unix systems) or a TCP port, running the endpoint's connection handler
//! on that socket and recording each wait for room
//! (`SERVE_TARGET_SOCKET.md` §10 item 2). The corpus and the relay's pace
//! are checked by the ordinary tests in this crate.

mod holder;
mod relay;
mod requester;
mod shard;
mod socket_holder;
mod socks_reply;
