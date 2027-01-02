// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the staking service's two halves share as processes
//! (`docs/design/STAKING_SERVICE.md` §8, slice 5; STS-Q17): the custody
//! half, `shekyl-stakerd`, and the serving half, `shekyl-shardd`, are two
//! binaries under two accounts, and each is started, checked and stopped
//! the same way.
//!
//! - [`half`]: what tells the halves apart here: the table, the words the
//!   help prints, and the units the plan step counts.
//! - [`config`]: the command line and the file, read against the half's
//!   table as the daemon reads its own, and what a run does.
//! - [`directory`]: the half's data directory, checked and never created,
//!   and the lock one running half holds on it.
//! - [`start`]: a run, from its arguments to its exit status: the plan step,
//!   the arena's start, and the root, which starts and stops the half.
//!
//! Each half's `main` calls [`shekyl_process::start`] first, then hands its
//! arguments to [`start::sequence`]. Nothing here holds a persona key, runs
//! Tor, builds a transaction or serves a shard: those are each half's own,
//! and `scripts/ci/check_staking_halves_apart.py` holds the two dependency
//! trees apart.

#![deny(unsafe_code)]

pub mod config;
pub mod directory;
pub mod half;
pub mod start;
