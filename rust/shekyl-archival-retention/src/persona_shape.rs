// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona transactions' fixed shapes (`MARKET_STAKE_ENTRY.md` SL-D13,
//! release amended 2026-12-18).
//!
//! Every persona transaction has one count, so none is told apart from
//! another of its kind by its inputs or outputs:
//!
//! - a bond post (market or complete tree) issues [`PERSONA_OUTPUTS`];
//! - a claim spends [`PERSONA_SPENDS`] beside its emission input (the
//!   previous reward and the running change) and issues [`PERSONA_OUTPUTS`],
//!   exactly [`CLAIM_PUBLIC_OUTPUTS`] of them with a public amount;
//! - a release spends [`PERSONA_SPENDS`] beside its bond input (the last
//!   reward and the change) and issues [`PERSONA_OUTPUTS`];
//! - the exit drain spends [`PERSONA_SPENDS`] (wallet policy: consensus
//!   cannot tell a drain from any spend).
//!
//! Consensus enforces the post's, the claim's and the release's counts
//! (`CEN-H21`, `CEN-H22`). Which coins a membership proof spends it cannot
//! see; that the claim pair is what is spent is the wallet's policy.

/// Ordinary spends a claim or a release carries beside its archival input,
/// and the inputs of the exit drain: the persona's two coins.
pub const PERSONA_SPENDS: usize = 2;

/// Outputs of a bond post, a claim and a release.
pub const PERSONA_OUTPUTS: usize = 2;

/// Outputs of a claim that carry a public amount: the new reward. The other
/// is the confidential change.
pub const CLAIM_PUBLIC_OUTPUTS: usize = 1;
