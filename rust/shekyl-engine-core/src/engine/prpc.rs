// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a persona's chain reads go through.
//!
//! A persona reads on-chain state from the wallet's own daemon: this
//! computer, or an enrolled channel (RT-W12 D1: there is no plaintext
//! target). It reads through the wallet's one connection, re-bounded for the
//! read ([`DaemonEngine::bounded`](super::traits::DaemonEngine::bounded)),
//! never a connection of its own: a second pool would compete for the key's
//! sessions at the node, and would dial a key the wallet's pool has stopped
//! on (RT-W12). A channel failure stays a channel failure.

use shekyl_rpc_client::Rpc;

/// A daemon a persona reads chain state from: the wallet's own
/// ([`DaemonClient`](super::DaemonClient)), and the test doubles that stand
/// in for it. The plaintext view reader
/// ([`HttpRpc`](shekyl_rpc_transport::HttpRpc)) does not implement it, so no
/// persona read can be written over plaintext.
pub(crate) trait WalletChainReader: Rpc {}
