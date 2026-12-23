// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! The daemon's RPC server: Axum over the node's handles.
//!
//! Native methods live in [`methods`] over [`chain_facts`]; every read
//! reaches the node through [`handles::Handles`], the p2p facts included.
//! This crate owns HTTP, dispatch, restricted mode and every method.
//! [`run::start`] binds and serves the configured section.
#![deny(unsafe_code)]

// The submit fixtures name this crate as the integration tests do, and the
// unit tests read them too.
#[cfg(test)]
extern crate self as shekyl_daemon_rpc;

pub mod authority;
pub mod ban_methods;
pub mod bind;
pub mod chain_facts;
pub mod channel;

/// The consensus constants this crate reads, generated from the JSON
/// authority (`config/consensus_constants.json`) by `build.rs` — the same
/// source every other crate's generated constants come from, so no two
/// crates can disagree on one.
///
/// **At the crate root rather than under `submit`,** because the submit
/// engine is no longer the only reader: the daemon console renders block
/// statistics against `DAA_TARGET_SECONDS`, and a constant with a single
/// authority should not be reached through the module that happened to need
/// it first.
///
/// Nothing here comes off the wire. `daemon_status` does report `block_spacing`, and a
/// console that read it would give one genesis-frozen constant two sources —
/// one of them a remote daemon that could report anything. Comparing the two
/// is a real check and belongs to the client-side version-and-constants
/// validation round; taking the remote value as the answer is not.
pub mod consensus {
    include!(concat!(env!("OUT_DIR"), "/consensus_constants.rs"));

    // Decision-14 sentinels, mirroring the static_asserts in
    // src/cryptonote_config.h: a JSON bump must be a reviewed consensus
    // change, not a silent parameter drift.
    const _: () = assert!(
        FCMP_REFERENCE_BLOCK_MIN_AGE == 5,
        "FCMP_REFERENCE_BLOCK_MIN_AGE diverged from Decision 14 baseline (5); \
         review consensus implications before updating the sentinel"
    );
    const _: () = assert!(
        FCMP_REFERENCE_BLOCK_MAX_AGE == 100,
        "FCMP_REFERENCE_BLOCK_MAX_AGE diverged from baseline (100); \
         review consensus implications before updating the sentinel"
    );
    const _: () = assert!(
        DAA_TARGET_SECONDS == 120,
        "DAA_TARGET_SECONDS diverged from the LWMA-1 ratified T (120); \
         review consensus implications before updating the sentinel"
    );
}

pub mod conn_limit;
pub mod core;
pub mod handlers;
pub mod handles;
pub mod hangup;
#[cfg(test)]
mod hangup_tests;
pub mod hash_budget;
pub mod info;
pub mod info_facts;
#[cfg(test)]
mod installed_pool_tests;
pub mod lane;
mod listener_http;
pub mod methods;
pub mod middleware;
pub mod mining_facts;
pub mod mining_methods;
pub mod node_methods;
pub mod options;
pub mod owner;
pub mod pool_methods;
pub mod read_facts;
pub mod reads;
pub mod run;
pub mod server;
pub mod shard_view;
pub mod store_facts;
pub mod submit;
pub mod sync_facts;
pub mod tor_facts;
pub mod types;
