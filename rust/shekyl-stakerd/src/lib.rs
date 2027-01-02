// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `shekyl-stakerd`, the staking service's custody half
//! (`docs/design/STAKING_SERVICE.md` STS-Q17): it holds every persona key
//! but the serving half's two, takes the wallet's channel, posts through
//! its node, runs no Tor and answers nothing on the network. This build is
//! the half's process (§8, slice 5): its options, its data directory, the
//! arena and the root that starts and stops it.
//!
//! - [`table`]: its options (`INPUT_GRAMMAR.md` IG-Q132).
//! - [`HALF`]: what the shared frame (`shekyl-staking-shell`) reads.

#![deny(unsafe_code)]

pub mod table;

use shekyl_staking_shell::half::Half;

/// The program's name: its help, its lines on standard error and its panic
/// hook's line begin with it.
pub const PROGRAM: &str = table::TABLE.binary;

/// The custody half. No unit's count is fixed for the process's life: the
/// slots it holds are counted from the count the wallet states, in the
/// slice that keeps that count (`STAKING_SERVICE.md` §8, slice 5).
pub const HALF: Half = Half {
    table: &table::TABLE,
    purpose: "The staking service's custody half: holds the staking keys a wallet hands it.",
    fixed_units: &[],
};
