// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The chain-sync loopback harness (`CS-Q11`).
//!
//! Scripted sync peers speak the link layer's cells to real nodes on a
//! seam dialer: each node has its own store, ingest service, hasher
//! budget and RandomX. The `chain_sync_*` tests run on it, and the
//! `cs2-long-run` workflow runs the long ones.
//!
//! Everything is in [`sync`].

#![deny(unsafe_code)]

pub mod sync;
