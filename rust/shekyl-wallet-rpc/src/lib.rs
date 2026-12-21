// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Shekyl-native wallet JSON-RPC server (Phase 4).
//!
//! Implements the contract in [`docs/api/wallet_rpc.yaml`](../../docs/api/wallet_rpc.yaml).
//! This crate is Engine-backed and Shekyl-native. The transitional
//! `shekyl-engine-rpc` wallet2 FFI bridge it used to be confused with is
//! deleted (roadmap B1); this crate is the only Rust wallet RPC server.
//!
//! # Phase 4b / 4c
//!
//! Lifecycle, read queries, refresh, send lifecycle, WI-RPC-1/2a/3, and
//! Phase 4c `rescan_blockchain`, both requests to the cadence driver's
//! sync leg, the wallet's only scanner (`ENGINE_CADENCE_DRIVER.md` §3
//! leg 7).

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod config;
/// The contract's error vocabulary and the engine-error mapping onto it,
/// owned by `shekyl-wallet-contract` so embedders answer with the same codes.
pub use shekyl_wallet_contract::error;
pub use shekyl_wallet_contract::stake_request;
pub mod fees;
pub mod handlers;
pub mod lifecycle;
pub mod message_signing;
mod method;
pub mod notes;
pub mod open_at_start;
pub mod operator_alarm;
pub mod params;
pub mod project;
pub mod proofs;
pub mod queries;
pub mod receiving;
pub mod send;
pub mod server;
pub mod shard_view;
pub mod staking;
pub mod staking_actions;
pub mod sync;
pub mod table;
pub mod tenant;
pub mod types;

pub use auth::AuthConfig;
pub use error::{WalletRpcError, WalletRpcErrorCode, FOUNDATION_POSTURE_WARNING};
pub use server::{
    arm_server, build_router, check_server_config, spawn_in_process, spawn_in_process_with,
    AppState, InProcessHandle, InProcessListen, ListenAddr, ServerConfig,
};
#[cfg(unix)]
pub use server::{DIR_PREFIX, LOCK_FILE, SOCKET_FILE};
// Re-exported so in-process hosts (shekyl-cli) can name the network a
// spawned server binds to without a direct shekyl-engine-core dependency.
pub use shekyl_engine_core::Network;
// Part of the `stake` contract surface: the funding transfer carries
// `amount + cover` with the cover strictly under
// `archival_params().bond_floor_atomic`. Clients that disclose the debit
// before confirmation (the CLI does; wrappers should) render the bound from
// it, never a hardcoded twin.
pub use shekyl_engine_core::archival_params;
pub use tenant::{DaemonTarget, SharedEngine, Tenant, TenantState};
pub use types::{GetVersionResult, JsonRpcRequest, JsonRpcResponse, WalletHandle, API_VERSION};

/// The release version `shekyl-wallet-rpc` and `shekyl-cli` print, the
/// daemon's string (`3.1.0-alpha.11-release`): `shekyl_version::VERSION_FULL`,
/// read from the one home of the build identity, `rust/xtask`
/// (DC-Q20). A bare `cargo build` cannot name its release and says so with
/// `-unknown` rather than passing the crate's `3.1.0` off as one.
pub const VERSION: &str = shekyl_version::VERSION_FULL;
