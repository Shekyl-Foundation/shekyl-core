// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The staking service's keystore (`STAKING_SERVICE.md` §8, slice 4;
//! STS-Q7, STS-Q17, STS-Q18).
//!
//! Each half of the service runs a keystore of its own, under its own
//! account. This crate does two things and no more: it keeps one file for
//! each sealed block, and it fetches the half's wrapping key from the
//! platform's store. `shekyl-crypto-pq` seals and opens every block, and no
//! seed is read here (rule 36). What this crate reads and writes are the
//! sealed bytes, which are ciphertext under a header.
//!
//! [`BlockStore`] holds the files. A block is named by its kind and, for a
//! persona's two kinds, its slot ([`StoredBlock`]); the store opens a block
//! by name and never lists its directory, so it takes any number of them.
//! A file is created whole and never replaced, read at no more than its
//! kind's sealed length and one byte more, and removed when the persona
//! ends. The slot a block belongs to is the one in its authenticated
//! header, which `shekyl-crypto-pq` checks against the slot of the file it
//! was read from (Rick, 2026-12-26); the file name only says where to look.

#![deny(unsafe_code)]

mod block_store;

pub use block_store::{BlockStore, Removed, StoreError, StoredBlock};
