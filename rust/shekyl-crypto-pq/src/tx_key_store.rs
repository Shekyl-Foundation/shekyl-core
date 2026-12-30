// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The sealing of the sent transactions' keys: the cryptography of the key
//! owner's own file, `<name>.wallet.txkeys` (`WALLET_FILE_FORMAT_V1.md` §3.1;
//! `SECRET_STORAGE.md` §4, ruled 2026-12-29).
//!
//! The wallet keeps each send's [`StoredTxKey`] so it can prove the payment
//! later. The key owner holds the keys that seal them; nothing else does. A
//! sealed record is opened one at a time, for one proof, and dropped.
//!
//! # The two held keys
//!
//! Both are derived once, at open, from the master seed under
//! [`crate::account::salt_for`] and moved into the key owner, which holds
//! them for the session (rule 30: one produce site, derived once and held):
//!
//! | key | HKDF-SHA-512 info | use |
//! |---|---|---|
//! | the seal key | [`LABEL_TX_KEY_STORE_SEAL_KEY`] | XChaCha20-Poly1305 over each record and the file's header |
//! | the lookup key | [`LABEL_TX_KEY_STORE_LOOKUP_KEY`] | keys the lookup tag of a txid |
//!
//! # A record
//!
//! - **Lookup tag:** `cSHAKE256(`[`DOMAIN_TX_KEY_STORE_LOOKUP_TAG`]`,
//!   lookup_key ‖ txid)`, 32 bytes. The file never holds a txid: the tag
//!   tells only whether two records name the same transaction, and a proof
//!   and the compaction match tags without opening anything.
//! - **Sealed key:** the 32-byte seed under the seal key, a random 24-byte
//!   nonce per record, and associated data `magic ‖ txid ‖ binding ‖
//!   record_version`. The txid is in the associated data and not in the tag's
//!   place: a record moved under another tag opens against the other txid
//!   and is refused.
//!
//! `binding` is the keys file's region-1 Poly1305 tag (its last 16 bytes),
//! the binding `.wallet` uses ([`crate::wallet_envelope`]): fixed for the
//! wallet's life, password rotations included.
//!
//! # The header
//!
//! The seal key's Poly1305 over an empty plaintext, with associated data
//! `magic ‖ file_version ‖ binding`. Another wallet's file, or this wallet's
//! file against another keys file, does not verify, and is refused before any
//! record is read.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use rand::{rngs::OsRng, RngCore};
use shekyl_crypto_hash::cshake256_32;
use shekyl_heap_secret::HeapSecret;

use crate::account::{Network, SaltForKey, MASTER_SEED_BYTES};
use crate::tx_key::{RandomnessUnavailable, StoredTxKey, TX_KEY_LEN};

/// HKDF-SHA-512 info of the seal key, under `salt_for(network)` over the
/// master seed.
pub const LABEL_TX_KEY_STORE_SEAL_KEY: &[u8] = b"shekyl/tx-key-store-seal-key-v1";

/// HKDF-SHA-512 info of the lookup key, under `salt_for(network)` over the
/// master seed.
pub const LABEL_TX_KEY_STORE_LOOKUP_KEY: &[u8] = b"shekyl/tx-key-store-lookup-key-v1";

/// cSHAKE256 customization of a record's lookup tag.
pub const DOMAIN_TX_KEY_STORE_LOOKUP_TAG: &[u8] = b"shekyl/tx-key-store-lookup-tag-v1";

/// The file's magic, first in the header and in every associated data.
pub const TX_KEY_STORE_MAGIC: [u8; 8] = *b"SHEKYLTK";

/// Length of the binding: the keys file's region-1 Poly1305 tag.
pub const BINDING_LEN: usize = 16;

/// XChaCha20-Poly1305 nonce length.
pub const NONCE_LEN: usize = 24;

/// Poly1305 tag length.
pub const AEAD_TAG_LEN: usize = 16;

/// Length of a record's lookup tag.
pub const LOOKUP_TAG_LEN: usize = 32;

/// Length of a sealed key: the 32-byte seed and its Poly1305 tag.
pub const SEALED_KEY_LEN: usize = TX_KEY_LEN + AEAD_TAG_LEN;

/// The binding of a file to its wallet: the keys file's region-1 Poly1305
/// tag, the last [`BINDING_LEN`] bytes of `.wallet.keys`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WalletBinding([u8; BINDING_LEN]);

impl WalletBinding {
    /// The binding of the keys file whose bytes are `keys_file_bytes`: its
    /// last [`BINDING_LEN`] bytes. `None` for a file too short to hold one.
    #[must_use]
    pub fn of_keys_file(keys_file_bytes: &[u8]) -> Option<Self> {
        let start = keys_file_bytes.len().checked_sub(BINDING_LEN)?;
        let mut out = [0u8; BINDING_LEN];
        out.copy_from_slice(&keys_file_bytes[start..]);
        Some(Self(out))
    }

    fn as_bytes(&self) -> &[u8; BINDING_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for WalletBinding {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WalletBinding(..)")
    }
}

/// A record's lookup tag: whether two records name one transaction, and
/// nothing else.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LookupTag([u8; LOOKUP_TAG_LEN]);

impl LookupTag {
    /// The tag as the file holds it.
    #[must_use]
    pub fn from_bytes(bytes: [u8; LOOKUP_TAG_LEN]) -> Self {
        Self(bytes)
    }

    /// The tag's bytes, as the file holds them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; LOOKUP_TAG_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for LookupTag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LookupTag({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

/// A sealed key as a record holds it: its nonce, and the seed's ciphertext
/// with its Poly1305 tag.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedTxKey {
    /// The record's nonce, drawn at random when it was sealed.
    pub nonce: [u8; NONCE_LEN],
    /// The seed's ciphertext followed by its Poly1305 tag.
    pub sealed: [u8; SEALED_KEY_LEN],
}

impl core::fmt::Debug for SealedTxKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SealedTxKey(..)")
    }
}

/// The header's check: the seal key's Poly1305 over an empty plaintext.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeaderCheck {
    /// The check's nonce.
    pub nonce: [u8; NONCE_LEN],
    /// The Poly1305 tag.
    pub tag: [u8; AEAD_TAG_LEN],
}

impl core::fmt::Debug for HeaderCheck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HeaderCheck(..)")
    }
}

/// A sealed record did not open: its key, its txid or its file is not the
/// one it was sealed with. Corruption or tampering, never a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a stored transaction key did not open: the record is corrupt or was altered")]
pub struct SealedTxKeyRefused;

/// The key owner's two held keys (module docs). Moved, never copied: no
/// `Clone`, no `Debug` bytes, wiped on drop.
pub struct TxKeyStoreKeys {
    seal: SaltForKey<32>,
    lookup: SaltForKey<32>,
}

impl core::fmt::Debug for TxKeyStoreKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TxKeyStoreKeys([REDACTED])")
    }
}

impl TxKeyStoreKeys {
    /// Derive both keys from the master seed, once, at open.
    #[must_use]
    pub fn derive(master_seed: &[u8; MASTER_SEED_BYTES], network: Network) -> Self {
        Self {
            seal: SaltForKey::derive(master_seed, network, LABEL_TX_KEY_STORE_SEAL_KEY),
            lookup: SaltForKey::derive(master_seed, network, LABEL_TX_KEY_STORE_LOOKUP_KEY),
        }
    }

    /// The lookup tag of `txid`.
    #[must_use]
    pub fn lookup_tag(&self, txid: &[u8; 32]) -> LookupTag {
        let mut input = HeapSecret::<64>::zeroed();
        input.as_array_mut()[..32].copy_from_slice(self.lookup.as_bytes());
        input.as_array_mut()[32..].copy_from_slice(txid);
        LookupTag(cshake256_32(
            DOMAIN_TX_KEY_STORE_LOOKUP_TAG,
            input.as_array(),
        ))
    }

    /// Seal `key`, the key of transaction `txid`, for a record of
    /// `record_version` in the file bound by `binding`. Each call draws a
    /// fresh nonce from the OS.
    ///
    /// # Errors
    ///
    /// [`RandomnessUnavailable`] when the OS random source fails. No
    /// stand-in nonce is used: a repeated XChaCha20-Poly1305 nonce under
    /// one key loses both records' confidentiality, so the send ends.
    pub fn seal(
        &self,
        txid: &[u8; 32],
        binding: &WalletBinding,
        record_version: u8,
        key: &StoredTxKey,
    ) -> Result<SealedTxKey, RandomnessUnavailable> {
        let nonce = fresh_nonce()?;
        Ok(self.seal_with_nonce(txid, binding, record_version, key, nonce))
    }

    /// [`Self::seal`] under a caller's nonce, for the pinned vectors
    /// (`docs/test_vectors/TX_KEY_STORE_V1.json`). Compiled only under the
    /// TEST_ONLY `test-utils` feature: a production seal always draws its
    /// nonce.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn seal_with_nonce_for_tests(
        &self,
        txid: &[u8; 32],
        binding: &WalletBinding,
        record_version: u8,
        key: &StoredTxKey,
        nonce: [u8; NONCE_LEN],
    ) -> SealedTxKey {
        self.seal_with_nonce(txid, binding, record_version, key, nonce)
    }

    fn seal_with_nonce(
        &self,
        txid: &[u8; 32],
        binding: &WalletBinding,
        record_version: u8,
        key: &StoredTxKey,
        nonce: [u8; NONCE_LEN],
    ) -> SealedTxKey {
        let aad = record_aad(txid, binding, record_version);
        let mut buf = HeapSecret::<TX_KEY_LEN>::copied_from(key.seed_bytes());
        let tag = self
            .cipher()
            .encrypt_in_place_detached(&XNonce::from(nonce), &aad, buf.as_array_mut())
            .expect("XChaCha20-Poly1305 seals 32 bytes");
        let mut sealed = [0u8; SEALED_KEY_LEN];
        sealed[..TX_KEY_LEN].copy_from_slice(buf.as_array());
        sealed[TX_KEY_LEN..].copy_from_slice(&tag);
        SealedTxKey { nonce, sealed }
    }

    /// Open `sealed`, the record of transaction `txid` in the file bound by
    /// `binding`. Refused unless every one of them is the one it was sealed
    /// with.
    pub fn open(
        &self,
        txid: &[u8; 32],
        binding: &WalletBinding,
        record_version: u8,
        sealed: &SealedTxKey,
    ) -> Result<StoredTxKey, SealedTxKeyRefused> {
        let aad = record_aad(txid, binding, record_version);
        let mut buf = HeapSecret::<TX_KEY_LEN>::copied_from(
            sealed.sealed[..TX_KEY_LEN]
                .try_into()
                .expect("the ciphertext is the seed's length"),
        );
        let tag = Tag::clone_from_slice(&sealed.sealed[TX_KEY_LEN..]);
        self.cipher()
            .decrypt_in_place_detached(&XNonce::from(sealed.nonce), &aad, buf.as_array_mut(), &tag)
            .map_err(|_| SealedTxKeyRefused)?;
        Ok(StoredTxKey::from_opened(buf))
    }

    /// The header check of a file of `file_version` bound by `binding`, with
    /// a fresh nonce from the OS.
    ///
    /// # Errors
    ///
    /// [`RandomnessUnavailable`] when the OS random source fails, as
    /// [`Self::seal`].
    pub fn header_check(
        &self,
        file_version: u8,
        binding: &WalletBinding,
    ) -> Result<HeaderCheck, RandomnessUnavailable> {
        let nonce = fresh_nonce()?;
        Ok(self.header_check_with_nonce(file_version, binding, nonce))
    }

    /// [`Self::header_check`] under a caller's nonce, for the pinned
    /// vectors. TEST_ONLY, as [`Self::seal_with_nonce_for_tests`].
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn header_check_with_nonce_for_tests(
        &self,
        file_version: u8,
        binding: &WalletBinding,
        nonce: [u8; NONCE_LEN],
    ) -> HeaderCheck {
        self.header_check_with_nonce(file_version, binding, nonce)
    }

    fn header_check_with_nonce(
        &self,
        file_version: u8,
        binding: &WalletBinding,
        nonce: [u8; NONCE_LEN],
    ) -> HeaderCheck {
        let aad = header_aad(file_version, binding);
        let tag = self
            .cipher()
            .encrypt_in_place_detached(&XNonce::from(nonce), &aad, &mut [])
            .expect("XChaCha20-Poly1305 seals an empty plaintext");
        let mut out = [0u8; AEAD_TAG_LEN];
        out.copy_from_slice(&tag);
        HeaderCheck { nonce, tag: out }
    }

    /// Whether `check` is this key owner's header for a file of
    /// `file_version` bound by `binding`.
    #[must_use]
    pub fn header_verifies(
        &self,
        file_version: u8,
        binding: &WalletBinding,
        check: &HeaderCheck,
    ) -> bool {
        let aad = header_aad(file_version, binding);
        self.cipher()
            .decrypt_in_place_detached(
                &XNonce::from(check.nonce),
                &aad,
                &mut [],
                &Tag::from(check.tag),
            )
            .is_ok()
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.seal.as_bytes().into())
    }
}

/// A nonce of the OS's random source, or the source's failure: never a
/// stand-in (rng.rs's no-panic policy; `archival_p_seal`'s `fresh_nonce`).
fn fresh_nonce() -> Result<[u8; NONCE_LEN], RandomnessUnavailable> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|e| RandomnessUnavailable(e.to_string()))?;
    Ok(nonce)
}

/// `magic ‖ txid ‖ binding ‖ record_version`.
fn record_aad(txid: &[u8; 32], binding: &WalletBinding, record_version: u8) -> Vec<u8> {
    let mut aad = Vec::with_capacity(TX_KEY_STORE_MAGIC.len() + 32 + BINDING_LEN + 1);
    aad.extend_from_slice(&TX_KEY_STORE_MAGIC);
    aad.extend_from_slice(txid);
    aad.extend_from_slice(binding.as_bytes());
    aad.push(record_version);
    aad
}

/// `magic ‖ file_version ‖ binding`.
fn header_aad(file_version: u8, binding: &WalletBinding) -> Vec<u8> {
    let mut aad = Vec::with_capacity(TX_KEY_STORE_MAGIC.len() + 1 + BINDING_LEN);
    aad.extend_from_slice(&TX_KEY_STORE_MAGIC);
    aad.push(file_version);
    aad.extend_from_slice(binding.as_bytes());
    aad
}

#[cfg(test)]
#[path = "tx_key_store_tests.rs"]
mod tests;
