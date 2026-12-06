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
//! | **wallet** | `shekyl-tor-control-wallet` | `WalletTorControl` | durable archival-P onion, vanguards, SP-T0 supervisor |
//! | **daemon** | `shekyl-tor-supervisor` (PWD-E7 piece 2; `TSR-W2`) | `DaemonTorControl` | a per-boot onion, or a persistent one whose guards are pinned (`TSR-W1`) |
//!
//! `DaemonTorControl` is named so the sibling is grepable. It is **not**
//! stubbed here: an empty daemon crate would be speculative scaffolding
//! (rules 15/21). It lands with the daemon consumer, not ahead of it.
//!
//! This crate does not know which family is talking to it. A function that
//! defaulted, inferred, or discovered the instance cannot compile.
//!
//! The wallet crate does **not** re-export [`control::TorControlClient`],
//! `ManagedTor`, or `AddOnion`. A caller that wants to launch or speak the protocol names
//! this crate. A caller that only needs types already on `WalletTorControl`'s
//! public surface names the wallet crate.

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
