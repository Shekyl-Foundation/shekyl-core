// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! On-disk orchestrator for the Shekyl v1 two-file wallet envelope.
//!
//! This crate is the glue between three layers:
//!
//! 1. [`shekyl_crypto_pq::wallet_envelope`] — the cryptographic envelope
//!    that owns `file_kek` derivation, AEAD sealing of the seed block
//!    (region 1) and state block (region 2), and the anti-swap AAD
//!    binding between `.wallet.keys` and `.wallet`.
//! 2. [`shekyl_engine_state`] — the canonical wallet ledger types: the
//!    postcard-serialized `WalletLedger` (ledger + bookkeeping +
//!    tx-meta + sync-state blocks).
//! 3. The filesystem: atomic `tmp → fsync → rename → fsync(parent)`
//!    writes, advisory locking, companion-path discipline, and
//!    write-once enforcement on `.wallet.keys`.
//!
//! The public surface is deliberately small: one struct
//! ([`WalletFile`]), lifecycle methods (`create`, `open`, `save_state`,
//! `rotate_password`, …), and a dedicated error type
//! ([`WalletFileError`]).
//!
//! # What lives where
//!
//! | Concern                                      | Module                     |
//! |----------------------------------------------|----------------------------|
//! | SWSP payload framing (`SWSP` magic, kind, len) | [`payload`]              |
//! | Atomic write with parent-dir fsync             | [`atomic`] (private)      |
//! | Advisory lock (`flock` / `LockFileEx`)         | [`lock`] (private)        |
//! | Companion-path rules (`.wallet` ↔ `.wallet.keys`), the default wallet directory | [`paths`] |
//! | `WalletFile` lifecycle                   | [`handle`]                |
//! | Error type & `From` impls                      | [`error`]                 |
//!
//! # Rule compliance
//!
//! - **[rule 30 — cryptography](../../../.cursor/rules/30-cryptography.mdc):**
//!   this crate does not implement any crypto; every AEAD call lives
//!   in `shekyl-crypto-pq::wallet_envelope`.
//! - **[rule 35 — secure memory](../../../.cursor/rules/35-secure-memory.mdc):**
//!   [`OpenedKeysFile`] stays in a [`Zeroizing`] container for the
//!   handle's lifetime; passwords are borrowed, never cached.
//!
//! [`OpenedKeysFile`]: shekyl_crypto_pq::wallet_envelope::OpenedKeysFile
//! [`Zeroizing`]: zeroize::Zeroizing

mod atomic;
pub mod capability;
pub mod error;
pub mod family;
mod handle;
mod lock;
pub mod overrides;
pub mod paths;
pub mod payload;
pub mod secrets_transitional;
pub mod tx_key_store;

pub use atomic::{Durability, Unconfirmed};
pub use capability::Capability;
pub use error::WalletFileError;
pub use family::FamilyFile;
pub use handle::{
    CreateParams, GroupCreateParams, GroupOpenOutcome, GroupWalletFile, OpenOutcome,
    SealedKeysEnvelope, SealedStateFile, StateWrite, WalletFile,
};
pub use overrides::SafetyOverrides;
pub use payload::{
    decode_payload, encode_payload, DecodedPayload, PayloadError, PayloadKind,
    CURRENT_PAYLOAD_VERSION, PAYLOAD_BODY_MAX, PAYLOAD_HEADER_LEN, PAYLOAD_MAGIC,
};
pub use secrets_transitional::RederivationInputs;

// Re-export `Network` so consumers do not have to depend on
// `shekyl-address` directly just to satisfy `open`'s signature.
pub use shekyl_address::Network;
// Re-export the envelope error [`WalletFileError::Envelope`] carries, so a
// consumer can name its variants without depending on `shekyl-crypto-pq`.
pub use shekyl_crypto_pq::wallet_envelope::WalletEnvelopeError;
// Re-export what [`WalletFileError::HeldOpen`] and
// [`WalletFileError::SaveStep`] carry, so a consumer can read them without
// depending on `shekyl-os-account`.
pub use shekyl_os_account::private_file::{HeldOpen, KeepError, Step};
