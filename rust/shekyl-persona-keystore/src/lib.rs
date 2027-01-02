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
//!
//! On Unix, the half's wrapping key comes from the store the install
//! recorded ([`BlockStore::wrapping_key`]): on Linux a systemd credential,
//! chosen by systemd's version at install ([`WrappingStore::choose`]), and
//! a key file where there is none. The fetch is a method of the store the
//! half opened, so it runs only in a directory that open has judged, and
//! the install judges that same directory before it writes a key.
//! Windows' store, in `shekyl-win-sec`, is the next PR of slice 4. A
//! Windows build has the block files and the directory judgment, and no
//! wrapping-key fetch until that PR.

#![deny(unsafe_code)]

mod block_store;
// The wrapping key's tests are its only reader.
#[cfg(all(test, unix))]
mod test_arena;
#[cfg(unix)]
mod wrapping;

pub use block_store::{BlockStore, Removed, StoreError, StoredBlock};
#[cfg(unix)]
pub use wrapping::{
    detect_host, install, unit_credential_file, Absent, CredentialBinding, DetectError, Fetched,
    HalfAccount, Host, InstallError, RecordError, Refusal, UnitName, WrappingStore,
    ACCOUNT_CREDENTIAL_FILE, CREDENTIAL_NAME, FIRST_ACCOUNT_CREDENTIAL_SYSTEMD,
    FIRST_UNIT_CREDENTIAL_SYSTEMD, KEY_FILE, RECORD_FILE, UNIT_CREDENTIAL_DIRECTORY,
};
