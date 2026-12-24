// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A slot's exit keys, control key and release transaction key
//! (`STAKING_SERVICE.md` STS-Q12, STS-Q16, STS-F19).
//!
//! None of these is part of the persona bundle [`super::ArchivalPKeys`]. The
//! persona's holder is the staking service, and these are what the service
//! must not hold or must not make. They expand under the same salt and the
//! same `LABEL ‖ 0x00 ‖ p_slot` info as the persona, through labels of
//! [`super::ARCHIVAL_P_LABELS`].

use curve25519_dalek::scalar::Scalar;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    build_hybrid, p_expand_32, p_expand_64, payment_keys_from, PaymentKeys,
    ARCHIVAL_P_CONTROL_ED_INFO, ARCHIVAL_P_CONTROL_ML_DSA_INFO, ARCHIVAL_P_EXIT_KEM_INFO,
    ARCHIVAL_P_EXIT_SPEND_INFO, ARCHIVAL_P_EXIT_VIEW_INFO, ARCHIVAL_P_RELEASE_TX_KEY_INFO,
};
use crate::account::{wide_reduce_to_scalar, Network, MASTER_SEED_BYTES};
use crate::kem::ML_KEM_768_EK_LEN;
use crate::keys::{MlKem768DecapKey, SpendPublicKey, SpendSecret, ViewPublicKey, ViewSecret};
use crate::signature::{HybridPublicKey, HybridSecretKey};
use crate::CryptoError;

/// A slot's **exit keys**: where its release returns the bond, and where the
/// staking service sends coins that never became one (`STAKING_SERVICE.md`
/// STS-Q4, STS-Q12). The wallet's, and only the wallet's: the service holds
/// the public half, [`ExitDestination`], and by its type can hold no more.
///
/// The keys are a [`PaymentKeys`] value, the same assembly a persona's
/// payment keys use, under three labels of their own. Rederived from the
/// seed for the slot; never persisted.
///
/// Every secret wipes on drop through its own type, as in
/// [`super::ArchivalPKeys`]. The type is not `Clone` and has no `Debug`.
pub struct ExitKeys {
    /// The slot these keys belong to.
    p_slot: u32,
    keys: PaymentKeys,
}

impl ExitKeys {
    /// The slot these keys belong to.
    #[must_use]
    pub fn p_slot(&self) -> u32 {
        self.p_slot
    }

    /// Ed25519 spend public key.
    #[must_use]
    pub fn spend_pk(&self) -> &SpendPublicKey {
        &self.keys.spend_pk
    }

    /// Ed25519 spend secret scalar.
    #[must_use]
    pub fn spend_sk(&self) -> &SpendSecret {
        &self.keys.spend_sk
    }

    /// Ed25519 view public key.
    #[must_use]
    pub fn view_pk(&self) -> &ViewPublicKey {
        &self.keys.view_pk
    }

    /// Ed25519 view secret scalar.
    #[must_use]
    pub fn view_sk(&self) -> &ViewSecret {
        &self.keys.view_sk
    }

    /// ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ml_kem_ek(&self) -> &[u8; ML_KEM_768_EK_LEN] {
        &self.keys.ml_kem_ek
    }

    /// ML-KEM-768 decapsulation key.
    #[must_use]
    pub fn ml_kem_dk(&self) -> &MlKem768DecapKey {
        &self.keys.ml_kem_dk
    }

    /// X25519 public key, `montgomery(view_pk)`.
    #[must_use]
    pub fn x25519_pk(&self) -> &[u8; 32] {
        &self.keys.x25519_pk
    }

    /// The public half: what the staking service is handed, and what an
    /// output to these keys is built to. The only producer of
    /// [`ExitDestination`], so its three keys are one slot's by construction.
    #[must_use]
    pub fn destination(&self) -> ExitDestination {
        ExitDestination {
            spend_pk: self.keys.spend_pk,
            x25519_pk: self.keys.x25519_pk,
            ml_kem_ek: Box::new(self.keys.ml_kem_ek),
        }
    }
}

/// The public half of a slot's [`ExitKeys`]: its spend key, its X25519 key
/// and its ML-KEM-768 encapsulation key. A holder can pay the exit keys and
/// can spend nothing from them.
///
/// Fields are private and the sole producer is [`ExitKeys::destination`].
/// `Debug` names the kind and prints no key.
#[derive(Clone, PartialEq, Eq)]
pub struct ExitDestination {
    spend_pk: SpendPublicKey,
    x25519_pk: [u8; 32],
    ml_kem_ek: Box<[u8; ML_KEM_768_EK_LEN]>,
}

impl ExitDestination {
    /// The exit keys' Ed25519 spend public key.
    #[must_use]
    pub fn spend_pk(&self) -> &SpendPublicKey {
        &self.spend_pk
    }

    /// The exit keys' X25519 public key, the Montgomery image of the view key.
    #[must_use]
    pub fn x25519_pk(&self) -> &[u8; 32] {
        &self.x25519_pk
    }

    /// The exit keys' ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ml_kem_ek(&self) -> &[u8; ML_KEM_768_EK_LEN] {
        &self.ml_kem_ek
    }
}

impl std::fmt::Debug for ExitDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExitDestination(..)")
    }
}

/// Derive slot `p_slot`'s [`ExitKeys`]. Deterministic across architectures;
/// pinned by the `ARCHIVAL_EXIT_DERIVE_V1` vectors.
///
/// # Errors
///
/// As [`super::derive_archival_p_keys`]'s payment keys.
pub fn derive_exit_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Result<ExitKeys, CryptoError> {
    let keys = payment_keys_from(
        &p_expand_64(master_seed, net, ARCHIVAL_P_EXIT_SPEND_INFO, p_slot),
        &p_expand_64(master_seed, net, ARCHIVAL_P_EXIT_VIEW_INFO, p_slot),
        &p_expand_64(master_seed, net, ARCHIVAL_P_EXIT_KEM_INFO, p_slot),
    )?;
    Ok(ExitKeys { p_slot, keys })
}

/// The public half of a slot's **control key** (`STAKING_SERVICE.md`
/// STS-Q16): what the staking service is handed, to check that a message
/// which stops a persona or ends its plan came from the seed's holder.
///
/// A hybrid Ed25519 + ML-DSA-65 key, the scheme of the persona's identity
/// key. Its type is its own, so it cannot be passed where the identity key
/// or the bond-spend key is taken, nor either of them here.
///
/// `Debug` names the kind and prints no key: the service holds this value,
/// and a log line is not where a hybrid public key belongs.
#[derive(Clone)]
pub struct ControlPublicKey(HybridPublicKey);

impl ControlPublicKey {
    /// The key's canonical bytes, the hybrid scheme's encoding.
    ///
    /// # Errors
    ///
    /// As [`HybridPublicKey::to_canonical_bytes`]; a derived key encodes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.0.to_canonical_bytes()
    }
}

impl std::fmt::Debug for ControlPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ControlPublicKey(..)")
    }
}

/// The secret half of a slot's control key. The wallet's: rederived from the
/// seed when a stop is signed, wiped on drop, never cloned, never printed.
///
/// It signs nothing yet. The stop message's signing domain and preimage
/// land with the code that signs and checks them; until then the key can be
/// derived and pinned, and no accessor returns its bytes outside the tests.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ControlSecretKey(HybridSecretKey);

impl ControlSecretKey {
    /// The key's canonical bytes, for the known-answer tests that pin them.
    /// Compiled only for this crate's tests and under `test-utils`.
    ///
    /// # Errors
    ///
    /// As [`HybridSecretKey::to_canonical_bytes`]; a derived key encodes.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn canonical_bytes_for_tests(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.0.to_canonical_bytes().map(Zeroizing::new)
    }
}

impl std::fmt::Debug for ControlSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ControlSecretKey([REDACTED])")
    }
}

/// Derive slot `p_slot`'s control key, public and secret halves.
///
/// # Errors
///
/// As the hybrid key generation ([`super::derive_archival_p_keys`]).
pub fn derive_control_key(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> Result<(ControlPublicKey, ControlSecretKey), CryptoError> {
    let ed_seed = p_expand_32(master_seed, net, ARCHIVAL_P_CONTROL_ED_INFO, p_slot);
    let ml_dsa_seed = p_expand_32(master_seed, net, ARCHIVAL_P_CONTROL_ML_DSA_INFO, p_slot);
    let (public, secret) = build_hybrid(&ed_seed, &ml_dsa_seed)?;
    Ok((ControlPublicKey(public), ControlSecretKey(secret)))
}

/// The seed of a slot's **release transaction key** (`STAKING_SERVICE.md`
/// STS-F19): 64 bytes under their own label. The release's two output keys
/// follow from its transaction key, and the bond post registers them, so the
/// key has to be one any restore can rebuild.
///
/// [`crate::TxKey::from_release_seed`] is the one place it becomes a key.
/// Wiped on drop, never cloned, never printed; no accessor returns its bytes.
pub struct ReleaseTxKeySeed(Zeroizing<[u8; 64]>);

impl ReleaseTxKeySeed {
    /// The transaction key's scalar: the 64 bytes reduced mod ℓ, so the
    /// scalar is uniform and canonical. For
    /// [`crate::TxKey::from_release_seed`] alone.
    pub(crate) fn tx_key_scalar(&self) -> Zeroizing<Scalar> {
        Zeroizing::new(wide_reduce_to_scalar(&self.0))
    }
}

impl std::fmt::Debug for ReleaseTxKeySeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReleaseTxKeySeed([REDACTED])")
    }
}

/// Derive slot `p_slot`'s release transaction key seed.
#[must_use]
pub fn derive_release_tx_key_seed(
    master_seed: &[u8; MASTER_SEED_BYTES],
    net: Network,
    p_slot: u32,
) -> ReleaseTxKeySeed {
    ReleaseTxKeySeed(p_expand_64(
        master_seed,
        net,
        ARCHIVAL_P_RELEASE_TX_KEY_INFO,
        p_slot,
    ))
}
