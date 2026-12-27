// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Serve-pace probe, `REQUESTER_PROGRESS.md` §8 item 1.
//!
//! Two ignored tests, run by hand. [`holder::serve_pace_holder`] serves
//! one full shard. [`requester::serve_pace_requester`] fetches it through
//! the operator's Tor at a pace. The corpus and the relay's pace are
//! checked by the ordinary tests in this crate.

mod holder;
mod relay;
mod requester;
mod shard;
mod socks_reply;
