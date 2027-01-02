// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `shekyl-shardd`, the staking service's serving half
//! (`docs/design/STAKING_SERVICE.md` STS-Q17): it holds the onion keypair
//! and the receipt key, runs the personas' Tor, and holds and serves their
//! shards. The custody half dials it; it never dials the custody half. This
//! build is the half's process (§8, slice 5): its options, its data
//! directory, the arena and the root that starts and stops it.
//!
//! - [`table`]: its options (`INPUT_GRAMMAR.md` IG-Q137).
//! - [`HALF`]: what the shared frame (`shekyl-staking-shell`) reads.

#![deny(unsafe_code)]

pub mod table;

use shekyl_staking_shell::half::Half;

/// The program's name: its help, its lines on standard error and its panic
/// hook's line begin with it.
pub const PROGRAM: &str = table::TABLE.binary;

/// The serving half. No unit's count is fixed for the process's life: the
/// slots it holds are counted from the count the custody half states, in
/// the slice that keeps that count (`STAKING_SERVICE.md` §8, slice 5).
pub const HALF: Half = Half {
    table: &table::TABLE,
    purpose: "The staking service's serving half: serves the shards of the personas it is handed.",
    fixed_units: &[],
};
