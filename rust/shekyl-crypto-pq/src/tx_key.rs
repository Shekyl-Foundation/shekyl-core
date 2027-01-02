// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The transaction key (R-21; `SECRET_STORAGE.md` SSR-Q3).
//!
//! A transaction draws one 32-byte seed, and everything secret its outputs
//! are built from is a separately labelled HKDF-SHA-512 output of it (no
//! salt, the seed as IKM):
//!
//! | value | label | read as |
//! |---|---|---|
//! | the scalar `r`, whose `R = r·G` rides in the `0x01` extra field and which signs an outbound payment proof | [`LABEL_TX_SEED_KEY`] | 64 bytes, reduced mod ℓ |
//! | the KEM root, from which each output's encapsulation to its recipient derives (`derivation::derive_kem_seed`) | [`LABEL_TX_SEED_KEM_ROOT`] | 32 bytes |
//! | the output order's stream ([`crate::output_order`]) | [`LABEL_TX_OUTPUT_ORDER`] | 64-byte blocks |
//!
//! `R` is on the chain, so whoever can take a discrete logarithm reads `r`.
//! Nothing else is derived from `r`: the KEM root and the order stream are
//! siblings of it under the seed, and HKDF's outputs under different labels
//! tell nothing about each other or about the seed (HMAC-SHA-512 as a PRF).
//! Reading `r` from the chain therefore gives no output's encapsulation.
//!
//! [`TxKey`] holds the seed, and this module is the only place one is made:
//!
//! - [`TxKey::hedged`] — every transaction a wallet builds, and a
//!   persona's bond post, emission claim and drain: the OS's draw mixed
//!   with the spend's intent under a key the signer holds
//!   ([`crate::tx_seed_hedge`]).
//! - [`TxKey::random`] — the coinbase template, which no wallet key
//!   builds.
//! - [`TxKey::from_genesis_seed`] — the genesis transaction, from the
//!   network's name and its recipients ([`GENESIS_TX_SEED`]).
//! - [`TxKey::from_intent_seed`] — a multisig spend, from its intent's seed,
//!   so every member builds the same outputs
//!   ([`crate::multisig_intent::LABEL_INTENT_TX_SEED`]).
//! - [`TxKey::from_release_seed`] — a persona's release, from its slot's
//!   seed, so the outputs a bond post registers can be rebuilt by any
//!   restore ([`crate::archival_p::ARCHIVAL_P_RELEASE_TX_SEED_INFO`]).
//! - `TxKey::seeded` — only under the TEST_ONLY `seeded-rng` feature, so a
//!   fixture can pin a key.
//!
//! Each of them ends in the one split ([`Split`]).
//!
//! A key never hands out its bytes. It gives `R` ([`TxKey::public`]), it
//! places and builds outputs (`crate::output::construct_output` and its kin
//! take an [`crate::output_order::OutputPosition`], which carries the key and
//! the index its order gives, R-34), and it has two named exits, each with
//! its own type:
//!
//! - [`StoredTxKey`] — what the wallet keeps inside its sealed record so it
//!   can prove a payment later: the seed. Opened back into a key only here
//!   ([`TxKey::open`]).
//! - [`DisclosedTxKey`] — what an OUTBOUND payment proof publishes. The
//!   proof's wire format carries the seed itself, so the verifier can derive
//!   `r`, check it against the transaction's `R`, and re-derive each
//!   output's encapsulation; once disclosed the seed is no longer a secret,
//!   and its type says so ([`TxKey::disclose`]).
//!
//! Any 32 bytes are a seed, so neither exit has a form to refuse.

use std::fmt;

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use rand::RngCore as _;
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha512;
use shekyl_heap_secret::HeapSecret;
use shekyl_network::envelope::{Framed32, NameDomain};
use shekyl_network::NameId;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::archival_p::ReleaseTxKeySeed;
use crate::derivation::{expand_wide_scalar, make_info};
use crate::error::CryptoError;
use crate::kem::SharedSecret;
use crate::multisig_intent::IntentSeed;
use crate::schnorr;
use crate::tx_seed_hedge::{hedged_seed, SpendIntent, TxSeedHedgeKeyRef};

/// The length of a transaction's seed, and of its stored and disclosed
/// forms.
pub const TX_KEY_LEN: usize = 32;

/// The genesis transaction's seed: `frame(this domain, name_id,
/// [recipients])`, read to 32 bytes. The recipients field is payment
/// identity (spend key, view key, ML-KEM key) and amount, never an
/// address's spelling; genesis commits to the network's name through
/// `name_id` (NI-R12; the signing envelope §2.4).
pub const GENESIS_TX_SEED: NameDomain<1> = NameDomain::new(b"shekyl/genesis-tx-seed-v1");

/// HKDF info for the transaction's scalar `r` (module docs): 64 expanded
/// bytes, reduced mod ℓ.
pub const LABEL_TX_SEED_KEY: &[u8] = b"shekyl/tx-seed-key-v1";

/// HKDF info for the transaction's KEM root (module docs): 32 expanded
/// bytes, the IKM of every output's `derivation::derive_kem_seed`.
pub const LABEL_TX_SEED_KEM_ROOT: &[u8] = b"shekyl/tx-seed-kem-root-v1";

/// HKDF info prefix of the output-order stream's blocks (module docs):
/// each block is [`OUTPUT_ORDER_BLOCK_LEN`] bytes, `info = label ‖ u64_le(block)`.
pub const LABEL_TX_OUTPUT_ORDER: &[u8] = b"shekyl/tx-output-order-v2";

/// One block of [`LABEL_TX_OUTPUT_ORDER`].
pub(crate) const OUTPUT_ORDER_BLOCK_LEN: usize = 64;

/// A transaction seed's HKDF (module docs): the one instance every value
/// derived from the seed expands from.
fn seed_hkdf(seed: &[u8; TX_KEY_LEN]) -> Hkdf<Sha512> {
    Hkdf::<Sha512>::new(None, seed)
}

/// The output-order stream of one seed. Holds the seed's HKDF so a caller
/// expands blocks and cannot expand a new label.
pub(crate) struct OutputOrderBlocks {
    hk: Hkdf<Sha512>,
}

impl OutputOrderBlocks {
    /// Block `index`: [`OUTPUT_ORDER_BLOCK_LEN`] bytes under
    /// [`LABEL_TX_OUTPUT_ORDER`] `‖ u64_le(index)`.
    pub(crate) fn fill(&self, index: u64, out: &mut [u8; OUTPUT_ORDER_BLOCK_LEN]) {
        self.hk
            .expand(&make_info(LABEL_TX_OUTPUT_ORDER, index), out)
            .expect("64 bytes is a valid HKDF-SHA-512 output length");
    }
}

/// The scalar and the KEM root of a seed (module docs). The one place
/// those two labels are read, for the key and for its disclosed form
/// alike. The output-order stream is the third label, expanded by
/// [`OutputOrderBlocks`].
struct Split {
    r: Zeroizing<Scalar>,
    kem_root: Zeroizing<[u8; TX_KEY_LEN]>,
}

impl Split {
    fn of(seed: &[u8; TX_KEY_LEN]) -> Self {
        let hk = seed_hkdf(seed);
        let mut kem_root = Zeroizing::new([0u8; TX_KEY_LEN]);
        hk.expand(LABEL_TX_SEED_KEM_ROOT, kem_root.as_mut())
            .expect("32 bytes is a valid HKDF-SHA-512 output length");
        Self {
            r: expand_wide_scalar(&hk, LABEL_TX_SEED_KEY),
            kem_root,
        }
    }
}

/// The KEM root of the transaction whose seed is `seed`, for the KEM
/// derivation's vectors (`derivation.rs`), which run from a seed to a
/// shared secret.
#[cfg(test)]
pub(crate) fn kem_root_of(seed: &[u8; TX_KEY_LEN]) -> Zeroizing<[u8; TX_KEY_LEN]> {
    Split::of(seed).kem_root
}

/// A transaction's seed, with its public key `R = r·G`.
///
/// Wiped on drop, never cloned, never printed, and no accessor returns its
/// bytes (module docs). The seed sits behind a pointer ([`HeapSecret`]),
/// so moving a key copies no secret. A caller that builds from one key more
/// than once borrows it.
pub struct TxKey {
    seed: HeapSecret<TX_KEY_LEN>,
    public: EdwardsPoint,
}

impl TxKey {
    /// The key whose seed is `seed`. The one place a key is assembled.
    fn from_seed(seed: &[u8; TX_KEY_LEN]) -> Self {
        let split = Split::of(seed);
        Self {
            seed: HeapSecret::copied_from(seed),
            public: &*split.r * ED25519_BASEPOINT_TABLE,
        }
    }

    /// A fresh key: 32 bytes from the OS's CSPRNG.
    ///
    /// # Errors
    ///
    /// [`RandomnessUnavailable`] when the OS's random source fails; no key
    /// is made from a partial draw.
    pub fn random() -> Result<Self, RandomnessUnavailable> {
        let mut seed = Zeroizing::new([0u8; TX_KEY_LEN]);
        rand::rngs::OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|e| RandomnessUnavailable(e.to_string()))?;
        Ok(Self::from_seed(&seed))
    }

    /// A wallet's key for the spend `intent`: 32 bytes from the OS's CSPRNG,
    /// mixed with the intent under the wallet's `hedge` key
    /// ([`crate::tx_seed_hedge`]). A repeated draw still gives each spend
    /// its own seed, and a predictable one gives no seed to anyone without
    /// the hedge key.
    ///
    /// # Errors
    ///
    /// [`RandomnessUnavailable`] when the OS's random source fails; no key
    /// is made without a fresh draw.
    pub fn hedged(
        hedge: TxSeedHedgeKeyRef<'_>,
        intent: &SpendIntent,
    ) -> Result<Self, RandomnessUnavailable> {
        let fresh =
            crate::rng::key_material32().map_err(|e| RandomnessUnavailable(e.to_string()))?;
        Ok(Self::from_seed(&hedged_seed(
            hedge.key(),
            &fresh,
            intent.as_bytes(),
        )))
    }

    /// The genesis transaction's key for the network named `name`, paying
    /// `recipients` (the genesis tool's encoding of its recipient list):
    /// its seed is [`GENESIS_TX_SEED`]'s frame. Deterministic: anyone can
    /// rebuild a genesis transaction from its recipients file, and so
    /// anyone holds this seed.
    #[must_use]
    pub fn from_genesis_seed(name: &NameId, recipients: &[u8]) -> Self {
        let seed = Zeroizing::new(GENESIS_TX_SEED.frame(name, [recipients]).into_bytes());
        Self::from_seed(&seed)
    }

    /// A multisig spend's key, its seed derived from the intent's seed under
    /// [`crate::multisig_intent::LABEL_INTENT_TX_SEED`] (R-14): every member
    /// holding the intent derives the same key, and so builds the same
    /// outputs.
    #[must_use]
    pub fn from_intent_seed(seed: &IntentSeed) -> Self {
        Self::from_seed(&seed.tx_seed())
    }

    /// A persona's release key, its seed derived from the slot's under
    /// [`crate::archival_p::ARCHIVAL_P_RELEASE_TX_SEED_INFO`]
    /// ([`crate::archival_p::derive_release_tx_key_seed`], `STAKING_SERVICE.md`
    /// STS-F19): the wallet that holds the seed and the service it hands
    /// the key to build the same two outputs, the ones the bond post
    /// registered.
    #[must_use]
    pub fn from_release_seed(seed: &ReleaseTxKeySeed) -> Self {
        Self::from_seed(seed.tx_seed())
    }

    /// The key whose seed is `bytes`, so a fixture can pin its transaction
    /// key. Only under the TEST_ONLY `seeded-rng` feature, which no build
    /// that ships enables (`CF-R9`).
    #[cfg(feature = "seeded-rng")]
    #[must_use]
    pub fn seeded(bytes: [u8; TX_KEY_LEN]) -> Self {
        let bytes = Zeroizing::new(bytes);
        Self::from_seed(&bytes)
    }

    /// The key a wallet stored ([`TxKey::store`]).
    #[must_use]
    pub fn open(stored: &StoredTxKey) -> Self {
        Self::from_seed(stored.0.as_array())
    }

    /// The transaction's public key `R = r·G`.
    #[must_use]
    pub fn public(&self) -> EdwardsPoint {
        self.public
    }

    /// `R`, compressed: the `0x01` extra field's bytes.
    #[must_use]
    pub fn public_bytes(&self) -> [u8; 32] {
        self.public.compress().to_bytes()
    }

    /// The form the wallet keeps so it can prove this transaction's
    /// payments later.
    #[must_use]
    pub fn store(&self) -> StoredTxKey {
        StoredTxKey(HeapSecret::copied_from(self.seed.as_array()))
    }

    /// Publish this key in an OUTBOUND payment proof: the seed, disclosed,
    /// and a Schnorr signature by `r` over `message` under `domain`.
    ///
    /// Disclosing the seed lets anyone who holds the proof re-derive the
    /// encapsulation of every output of the transaction, so it is done only
    /// to prove a payment, and only by the wallet that sent it.
    #[must_use]
    pub fn disclose(&self, domain: &[u8], message: &Framed32) -> Disclosure {
        let split = Split::of(self.seed.as_array());
        Disclosure {
            key: DisclosedTxKey::from_bytes(self.seed.as_array()),
            signature: schnorr::sign(domain, &split.r, &self.public, message.as_bytes()),
        }
    }

    /// Re-derive output `output_index`'s encapsulation to the recipient's
    /// keys: the combined shared secret, the X25519 ephemeral public key and
    /// the ML-KEM ciphertext the output carries.
    ///
    /// # Errors
    ///
    /// As [`DisclosedTxKey::rederive_combined_ss`].
    pub fn rederive_combined_ss(
        &self,
        x25519_pk: &[u8; 32],
        ml_kem_ek: &[u8],
        output_index: u64,
    ) -> Result<(SharedSecret, [u8; 32], Vec<u8>), CryptoError> {
        crate::output::rederive_combined_ss(&self.kem_root(), x25519_pk, ml_kem_ek, output_index)
    }

    /// The KEM root (module docs), for `derivation::derive_kem_seed`.
    pub(crate) fn kem_root(&self) -> Zeroizing<[u8; TX_KEY_LEN]> {
        Split::of(self.seed.as_array()).kem_root
    }

    /// The output-order stream (module docs). One extract of this seed;
    /// [`OutputOrderBlocks::fill`] is the only expansion it offers.
    pub(crate) fn output_order_blocks(&self) -> OutputOrderBlocks {
        OutputOrderBlocks {
            hk: seed_hkdf(self.seed.as_array()),
        }
    }
}

impl fmt::Debug for TxKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxKey")
            .field("seed", &"[REDACTED]")
            .field("public", &self.public.compress())
            .finish()
    }
}

/// The OS's random source failed, so no fresh key was made
/// ([`TxKey::hedged`], [`TxKey::random`]). Carries the source's own report.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the OS random source failed: {0}")]
pub struct RandomnessUnavailable(pub String);

/// A transaction key as the wallet keeps it ([`TxKey::store`]), opened
/// only by [`TxKey::open`].
///
/// Its serialized form is the seed's 32 bytes as a byte string. Any 32
/// bytes are a seed, so a record that reads opens. Held behind a pointer,
/// wiped on drop, never cloned, never printed; two compare in constant
/// time.
pub struct StoredTxKey(HeapSecret<TX_KEY_LEN>);

impl StoredTxKey {
    /// The seed, for [`crate::tx_key_store`] to seal.
    pub(crate) fn seed_bytes(&self) -> &[u8; TX_KEY_LEN] {
        self.0.as_array()
    }

    /// A seed [`crate::tx_key_store`] opened from a sealed record.
    pub(crate) fn from_opened(seed: HeapSecret<TX_KEY_LEN>) -> Self {
        Self(seed)
    }

    /// A stored key holding `seed`, for the pinned vectors of
    /// [`crate::tx_key_store`]. TEST_ONLY (`test-utils`): a wallet's stored
    /// key is made only by [`TxKey::store`].
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn from_seed_for_tests(seed: &[u8; TX_KEY_LEN]) -> Self {
        Self(HeapSecret::copied_from(seed))
    }

    /// The seed's bytes, for a test that a sealed key opened to the key it
    /// sealed. TEST_ONLY (`test-utils`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn seed_for_tests(&self) -> [u8; TX_KEY_LEN] {
        *self.0.as_array()
    }
}

impl PartialEq for StoredTxKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_array().ct_eq(other.0.as_array()).into()
    }
}

impl Eq for StoredTxKey {}

impl fmt::Debug for StoredTxKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredTxKey([REDACTED])")
    }
}

impl Serialize for StoredTxKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0.as_array())
    }
}

impl<'de> Deserialize<'de> for StoredTxKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_bytes(StoredBytes).map(Self)
    }
}

/// Reads a stored key's bytes straight into its heap cell; a buffer the
/// deserializer allocated is wiped before it is freed.
struct StoredBytes;

impl<'de> Visitor<'de> for StoredBytes {
    type Value = HeapSecret<TX_KEY_LEN>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{TX_KEY_LEN} bytes")
    }

    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        if v.len() != TX_KEY_LEN {
            return Err(E::invalid_length(v.len(), &self));
        }
        let mut cell = HeapSecret::zeroed();
        cell.as_array_mut().copy_from_slice(v);
        Ok(cell)
    }

    fn visit_borrowed_bytes<E: serde::de::Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
        self.visit_bytes(v)
    }

    fn visit_byte_buf<E: serde::de::Error>(self, mut v: Vec<u8>) -> Result<Self::Value, E> {
        let cell = self.visit_bytes(&v);
        v.zeroize();
        cell
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut cell = HeapSecret::zeroed();
        for (i, slot) in cell.as_array_mut().iter_mut().enumerate() {
            *slot = seq
                .next_element()?
                .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
        }
        if seq.next_element::<u8>()?.is_some() {
            return Err(serde::de::Error::invalid_length(TX_KEY_LEN + 1, &self));
        }
        Ok(cell)
    }
}

/// What [`TxKey::disclose`] publishes: the seed and `r`'s signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disclosure {
    /// The transaction's seed, disclosed.
    pub key: DisclosedTxKey,
    /// `r`'s Schnorr signature over the caller's message.
    pub signature: [u8; schnorr::SIG_LEN],
}

/// A transaction seed an OUTBOUND payment proof published: no longer a
/// secret, so it reads and prints freely. It gives the `R` its scalar
/// makes, re-derives outputs' encapsulations and verifies the proof's
/// signature; it builds nothing.
///
/// A verifier compares [`Self::public`] with the transaction's own `R`
/// before it believes anything else: the seed is the transaction's only if
/// its scalar is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisclosedTxKey {
    seed: [u8; TX_KEY_LEN],
    public: EdwardsPoint,
    kem_root: [u8; TX_KEY_LEN],
}

impl DisclosedTxKey {
    /// The disclosed seed a proof carries. Any 32 bytes are one.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; TX_KEY_LEN]) -> Self {
        let split = Split::of(bytes);
        Self {
            seed: *bytes,
            public: &*split.r * ED25519_BASEPOINT_TABLE,
            kem_root: *split.kem_root,
        }
    }

    /// The bytes a proof carries.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; TX_KEY_LEN] {
        self.seed
    }

    /// The public key `R = r·G` of the scalar this seed gives.
    #[must_use]
    pub fn public(&self) -> EdwardsPoint {
        self.public
    }

    /// Whether `signature` is this key's over `message` under `domain`.
    #[must_use]
    pub fn signed(
        &self,
        domain: &[u8],
        message: &Framed32,
        signature: &[u8; schnorr::SIG_LEN],
    ) -> bool {
        schnorr::verify(domain, &self.public, message.as_bytes(), signature)
    }

    /// Re-derive output `output_index`'s encapsulation to the recipient's
    /// keys, as the sender did: the combined shared secret, the X25519
    /// ephemeral public key and the ML-KEM ciphertext.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKeyMaterial`] for an ML-KEM key of the wrong
    /// length, [`CryptoError::LowOrderPoint`] for a low-order X25519 key,
    /// and [`CryptoError::EncapsulationFailed`] for an ML-KEM key that does
    /// not parse.
    pub fn rederive_combined_ss(
        &self,
        x25519_pk: &[u8; 32],
        ml_kem_ek: &[u8],
        output_index: u64,
    ) -> Result<(SharedSecret, [u8; 32], Vec<u8>), CryptoError> {
        crate::output::rederive_combined_ss(&self.kem_root, x25519_pk, ml_kem_ek, output_index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::{HybridX25519MlKem, KeyEncapsulation};

    const TEST_FRAME: NameDomain<1> = NameDomain::new(b"shekyl/tx-key-disclosure-test");

    fn message(byte: u8) -> Framed32 {
        TEST_FRAME.frame(&NameId::from_bytes([0; 16]), [&[byte]])
    }

    #[test]
    fn a_keys_point_is_its_seeds_scalar_times_g() {
        for _ in 0..64 {
            let key = TxKey::random().expect("the OS draws a key");
            let split = Split::of(key.seed.as_array());
            assert_eq!(key.public(), &*split.r * ED25519_BASEPOINT_TABLE);
        }
    }

    /// The scalar, the KEM root and the seed are three different values,
    /// and the scalar's bytes are not the KEM root's input: reading `r`
    /// from `R` gives no encapsulation.
    #[test]
    fn the_seeds_outputs_are_distinct_from_each_other_and_from_it() {
        let key = TxKey::random().expect("the OS draws a key");
        let seed = *key.seed.as_array();
        let split = Split::of(&seed);
        assert_ne!(split.r.to_bytes(), seed);
        assert_ne!(*split.kem_root, seed);
        assert_ne!(*split.kem_root, split.r.to_bytes());
        let (pk, _) = HybridX25519MlKem.keypair_generate().expect("a keypair");
        let (from_root, _, _) =
            crate::output::rederive_combined_ss(&split.kem_root, &pk.x25519, &pk.ml_kem, 0)
                .expect("rederives");
        let (from_r, _, _) =
            crate::output::rederive_combined_ss(&split.r.to_bytes(), &pk.x25519, &pk.ml_kem, 0)
                .expect("rederives");
        assert_ne!(from_root.0, from_r.0);
    }

    /// The split against the independent oracle's pinned vectors
    /// (`scripts/kat/tx_seed_oracle.py`, which the docs gates run): the
    /// scalar, its point, the KEM root, and one output's KEM seed from it.
    #[test]
    fn the_seed_split_matches_the_oracle() {
        let corpus: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/test_vectors/TX_SEED_V1.json"))
                .expect("the corpus parses");
        let vectors = corpus["vectors"].as_array().expect("a vector list");
        assert!(!vectors.is_empty(), "the corpus pins no vector");
        let bytes = |v: &serde_json::Value| hex::decode(v.as_str().expect("hex")).expect("hex");
        let bytes32 =
            |v: &serde_json::Value| -> [u8; 32] { bytes(v).try_into().expect("32 bytes") };
        for (n, v) in vectors.iter().enumerate() {
            let seed = bytes32(&v["tx_seed_hex"]);
            let split = Split::of(&seed);
            assert_eq!(
                split.r.to_bytes(),
                bytes32(&v["tx_key_scalar_hex"]),
                "vector {n}: r"
            );
            assert_eq!(
                *split.kem_root,
                bytes32(&v["kem_root_hex"]),
                "vector {n}: KEM root"
            );
            let key = TxKey::from_seed(&seed);
            let public = bytes32(&v["tx_key_public_hex"]);
            assert_eq!(key.public_bytes(), public, "vector {n}: R");
            assert_eq!(
                DisclosedTxKey::from_bytes(&seed)
                    .public()
                    .compress()
                    .to_bytes(),
                public,
                "vector {n}: the disclosed seed's R"
            );
            let x25519_pk = bytes32(&v["x25519_pk_hex"]);
            let ml_kem_ek = bytes(&v["ml_kem_ek_hex"]);
            let index = v["output_index"].as_u64().expect("an index");
            let kem_seed =
                crate::derivation::derive_kem_seed(&key.kem_root(), &x25519_pk, &ml_kem_ek, index);
            assert_eq!(
                kem_seed.to_vec(),
                bytes(&v["per_output_seed_hex"]),
                "vector {n}: the output's KEM seed"
            );
            // What the split is for: `r`'s bytes do not give it.
            let from_r = crate::derivation::derive_kem_seed(
                &split.r.to_bytes(),
                &x25519_pk,
                &ml_kem_ek,
                index,
            );
            assert_eq!(
                from_r.to_vec(),
                bytes(&v["per_output_seed_from_scalar_hex"]),
                "vector {n}: the KEM seed r would give"
            );
            assert_ne!(kem_seed.to_vec(), from_r.to_vec(), "vector {n}");
        }
    }

    #[test]
    fn a_stored_key_opens_to_the_same_key() {
        let key = TxKey::random().expect("the OS draws a key");
        let opened = TxKey::open(&key.store());
        assert_eq!(opened.public(), key.public());
        assert_eq!(opened.seed.as_array(), key.seed.as_array());
    }

    // The wallet record's byte shape is held by `shekyl-engine-state`'s
    // `TxSecretKey` tests, over postcard; these read the sequence form.
    #[test]
    fn a_stored_key_serializes_as_its_seed_and_reads_back() {
        let key = TxKey::random().expect("the OS draws a key");
        let stored = key.store();
        let json = serde_json::to_string(&stored).expect("serializes");
        let read: StoredTxKey = serde_json::from_str(&json).expect("reads back");
        assert_eq!(read, stored);
        let bytes: Vec<u8> = serde_json::from_str(&json).expect("a byte list");
        assert_eq!(bytes, key.seed.as_array().to_vec());
    }

    #[test]
    fn a_stored_key_of_the_wrong_length_does_not_read() {
        for len in [TX_KEY_LEN - 1, TX_KEY_LEN + 1] {
            let json = serde_json::to_string(&vec![7u8; len]).expect("serializes");
            assert!(serde_json::from_str::<StoredTxKey>(&json).is_err(), "{len}");
        }
    }

    #[test]
    fn no_form_of_the_key_prints_its_secret() {
        let key = TxKey::random().expect("the OS draws a key");
        let split = Split::of(key.seed.as_array());
        let printed = format!("{key:?} {:?}", key.store());
        for secret in [
            hex::encode(key.seed.as_array()),
            hex::encode(split.r.to_bytes()),
            hex::encode(*split.kem_root),
        ] {
            assert!(!printed.contains(&secret), "{printed}");
        }
        assert!(printed.contains("REDACTED"));
    }

    #[test]
    fn a_disclosed_key_is_the_seed_and_verifies_its_signature() {
        let key = TxKey::random().expect("the OS draws a key");
        let domain = b"shekyl-tx-key-disclosure-test";
        let signed_over = message(9);
        let disclosure = key.disclose(domain, &signed_over);
        assert_eq!(&disclosure.key.to_bytes(), key.seed.as_array());
        assert_eq!(disclosure.key.public(), key.public());
        assert!(disclosure
            .key
            .signed(domain, &signed_over, &disclosure.signature));
        let other = message(10);
        assert!(!disclosure.key.signed(domain, &other, &disclosure.signature));
        let read = DisclosedTxKey::from_bytes(&disclosure.key.to_bytes());
        assert_eq!(read, disclosure.key);
    }

    /// A disclosed seed that is not the transaction's gives another `R`:
    /// the comparison a verifier makes.
    #[test]
    fn another_seed_discloses_another_public_key() {
        let key = TxKey::random().expect("the OS draws a key");
        let mut bytes = key.disclose(b"d", &message(0)).key.to_bytes();
        bytes[0] ^= 1;
        assert_ne!(DisclosedTxKey::from_bytes(&bytes).public(), key.public());
    }

    #[test]
    fn the_key_and_its_disclosure_rederive_the_same_encapsulation() {
        let (pk, _) = HybridX25519MlKem.keypair_generate().expect("a keypair");
        let key = TxKey::random().expect("the OS draws a key");
        let disclosed = key.disclose(b"d", &message(0)).key;
        let (own_ss, own_eph, own_ct) = key
            .rederive_combined_ss(&pk.x25519, &pk.ml_kem, 3)
            .expect("rederives");
        let (ss, eph, ct) = disclosed
            .rederive_combined_ss(&pk.x25519, &pk.ml_kem, 3)
            .expect("rederives");
        assert_eq!(own_ss.0, ss.0);
        assert_eq!(own_eph, eph);
        assert_eq!(own_ct, ct);
    }

    /// A pinned seed is the seed: nothing reduces it.
    #[cfg(feature = "seeded-rng")]
    #[test]
    fn a_pinned_seed_is_kept_as_given() {
        let key = TxKey::seeded([0xFF; TX_KEY_LEN]);
        assert_eq!(key.seed.as_array(), &[0xFF; TX_KEY_LEN]);
        let disclosure = key.disclose(b"d", &message(1));
        assert_eq!(disclosure.key.to_bytes(), [0xFF; TX_KEY_LEN]);
        assert_eq!(disclosure.key.public(), key.public());
    }

    #[test]
    fn the_genesis_key_is_bound_to_the_network_name() {
        let a = TxKey::from_genesis_seed(&NameId::from_bytes([1; 16]), b"recipients");
        let b = TxKey::from_genesis_seed(&NameId::from_bytes([2; 16]), b"recipients");
        let again = TxKey::from_genesis_seed(&NameId::from_bytes([1; 16]), b"recipients");
        assert_ne!(a.public(), b.public());
        assert_eq!(a.public(), again.public());
    }
}
