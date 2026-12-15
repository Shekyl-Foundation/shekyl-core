// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tor control-protocol **client**. Any caller. Not an owner of a Tor instance.
//!
//! [`awake`] waits on the process clock. A tokio timer on Windows counts
//! through every sleep; these waits end when that clock says so.
//!
//! # Capability families
//!
//! Two identities in this tree speak the control protocol, and they must not
//! share a Tor **instance** (PWD-E9): archival-serving **P** (wallet) and
//! **Principal**'s P2P onion (daemon). Sharing code is not crossover; sharing
//! a process, control session, data directory, or onion key is.
//!
//! | Family | Crate | Capability type | Instance |
//! |---|---|---|---|
//! | **client** (this crate) | `shekyl-tor-control-client` | [`TorControlClient`](control::TorControlClient) | none — data directory, control port and service key are parameters |
//! | **supervisor** | `shekyl-tor-supervisor` (`TSR-W2`) | `Instance` | one managed Tor per host: the daemon's (a per-boot onion, or a persistent one whose guards are pinned, `TSR-W1`) and a persona's (`shekyl-p-host`, `TSR-W3`: a durable archival-P onion behind managed guards) |
//!
//! This crate does not know which host is talking to it. A function that
//! defaulted, inferred, or discovered the instance cannot compile.

#![deny(unsafe_code)]

pub mod awake;
pub mod binary;
pub mod control;
pub mod directory_cache;
pub mod onion_identity;
#[cfg(any(test, feature = "unpinned-tor-for-tests"))]
pub mod outside_kill;
pub mod supervisor;
pub mod vanguard_rotation;

#[cfg(test)]
mod test_support;
