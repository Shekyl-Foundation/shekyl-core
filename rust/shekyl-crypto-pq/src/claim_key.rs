// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Claim keys and their anchor (`PQ_OUTPUT_KEY_CUSTODY.md` §12, `OKC-D2`).
//!
//! An output's record will bind a 32-byte **anchor** of two claim keys that
//! only its recipient holds, one ML-DSA-65 and one SLH-DSA-SHA2-192s, so that
//! after a break of the classical curve a claim on the output needs a
//! signature its creator cannot make (`OKC-Q1`, ruled 2026-12-23). V3 never
//! signs with a claim key: it needs only the public keys, for the anchor
//! (§12.8).
//!
//! The derivation is one HKDF-SHA-512 instance, salted by
//! [`salt_for`]`(network)` as every other wallet key is, with two expands:
//!
//! ```text
//! ξ        = expand("shekyl/claim-key-ml-dsa-65-v1", 32)   FIPS 204 KeyGen_internal(ξ)
//! slh_seed = expand("shekyl/claim-key-slh-dsa-v1",   72)   SK.seed ‖ SK.prf ‖ PK.seed
//! anchor   = frame("shekyl/claim-anchor-v1", name_id, [ml_dsa_pk, slh_dsa_pk])   32 bytes
//! ```
//!
//! The anchor is framed under the network's name (ruled 2026-12-25), so an
//! anchor from one network cannot stand on another whatever its keys: a V4
//! verifier recomputes it with the network's `name_id`.
//!
//! The ML-DSA key is FIPS 204's key generation from `ξ` itself
//! (`ml_dsa_65::KG::keygen_from_seed`, held to NIST's vectors by
//! `tests/acvp_ml_dsa_65.rs`), not [`crate::derivation::keygen_from_seed`],
//! which draws `ξ` from a ChaCha20 stream: any FIPS 204 implementation can
//! rebuild a claim key from its 32 bytes. The SLH-DSA split is
//! [`crate::message_signing`]'s one split of a 72-byte expansion.
//!
//! The input keying material is the account's master seed. A multisig
//! member expands its own 32-byte claim seed through the same derivation
//! (§12.8; the multisig slice of the build).
//!
//! **Staged** (rule 23): the consumer is the address's anchor field and the
//! record's `-v2` preimage, the byte-moving slice of the `OKC-Q1` build
//! (`PQ_OUTPUT_KEY_CUSTODY.md` §12.1, §12.10).

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _};
use fips205::traits::SerDes as _;
use hkdf::Hkdf;
use sha2::Sha512;
use shekyl_network::envelope::NameDomain;
use zeroize::Zeroizing;

use crate::account::{salt_for, Network, MASTER_SEED_BYTES};
use crate::message_signing::{slh_identity_from_okm, MSG_SIGN_IDENTITY_SEED_LEN, SLH_192S_PK_LEN};
use crate::signature::ML_DSA_65_PUBLIC_KEY_LENGTH;
use crate::CryptoError;

/// HKDF `info` for a claim's ML-DSA-65 key: the 32-byte `ξ` of FIPS 204's
/// key generation. The salt is [`salt_for`]`(network)`.
pub const CLAIM_KEY_ML_DSA_65_INFO: &[u8] = b"shekyl/claim-key-ml-dsa-65-v1";

/// HKDF `info` for a claim's SLH-DSA-SHA2-192s key: one 72-byte expand,
/// `SK.seed ‖ SK.prf ‖ PK.seed`, as the message-signing key's (SM-R-4).
/// Same salt.
pub const CLAIM_KEY_SLH_DSA_INFO: &[u8] = b"shekyl/claim-key-slh-dsa-v1";

/// The anchor's domain: the frame of `[ml_dsa_pk, slh_dsa_pk]` under the
/// network's `name_id`, 32 bytes (`OKC-D2`).
pub const CLAIM_ANCHOR: NameDomain<2> = NameDomain::new(b"shekyl/claim-anchor-v1");

/// Bytes of `ξ`, FIPS 204's key-generation seed.
pub const ML_DSA_65_XI_LEN: usize = 32;

/// Bytes of an anchor.
pub const CLAIM_ANCHOR_LEN: usize = 32;

/// An anchor: the 32 bytes an output's record and the recipient's address
/// will carry. Its own type so the build's later slices cannot pass some
/// other 32 bytes where an anchor goes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ClaimAnchor([u8; CLAIM_ANCHOR_LEN]);

impl ClaimAnchor {
    /// The anchor's bytes.
    pub fn as_bytes(&self) -> &[u8; CLAIM_ANCHOR_LEN] {
        &self.0
    }
}

/// A claim's two public keys, and the network they were derived for.
/// Public data: the secret halves exist only inside
/// [`account_claim_public_keys`] and are wiped there.
#[derive(Clone, PartialEq, Eq)]
pub struct ClaimPublicKeys {
    network: Network,
    ml_dsa_65: [u8; ML_DSA_65_PUBLIC_KEY_LENGTH],
    slh_dsa: [u8; SLH_192S_PK_LEN],
}

impl std::fmt::Debug for ClaimPublicKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let anchor: String = self
            .anchor()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        f.debug_struct("ClaimPublicKeys")
            .field("anchor", &anchor)
            .finish_non_exhaustive()
    }
}

impl ClaimPublicKeys {
    /// The ML-DSA-65 public key, FIPS 204's encoding.
    pub fn ml_dsa_65(&self) -> &[u8; ML_DSA_65_PUBLIC_KEY_LENGTH] {
        &self.ml_dsa_65
    }

    /// The SLH-DSA-SHA2-192s public key, `PK.seed ‖ PK.root`.
    pub fn slh_dsa(&self) -> &[u8; SLH_192S_PK_LEN] {
        &self.slh_dsa
    }

    /// The anchor: the frame of `[ml_dsa_pk, slh_dsa_pk]` under
    /// [`CLAIM_ANCHOR`] and the network's `name_id`.
    pub fn anchor(&self) -> ClaimAnchor {
        ClaimAnchor(
            CLAIM_ANCHOR
                .frame(&self.network.name_id(), [&self.ml_dsa_65, &self.slh_dsa])
                .into_bytes(),
        )
    }
}

/// The account's claim keys, from its master seed under the network's salt.
///
/// Runs a full SLH-DSA-192s key generation (about 415 ms on the floor
/// device), so it belongs on the open path beside the message-signing key,
/// never on a per-request path (§12.8).
///
/// # Errors
///
/// [`CryptoError::KeyGenerationFailed`] if an HKDF expand refuses its
/// length: unreachable at 32 and 72 bytes, surfaced rather than unwrapped.
pub fn account_claim_public_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    network: Network,
) -> Result<ClaimPublicKeys, CryptoError> {
    claim_public_keys_from_ikm(master_seed, network)
}

// The secret halves of both claim keys are generated and dropped inside
// `claim_public_keys_from_ikm`; only the public halves leave it. Both crates'
// private key types wipe themselves on drop (fips204 0.5.2 `types.rs:84`,
// whose polynomial fields `R` and `T` wipe too, `types.rs:110,117`; fips205
// 0.5.0 `lib.rs:147` over `SlhPrivateKey`, `types.rs:108`). This bound
// makes a version that drops the derive fail to build here, rather than
// leave the halves in freed memory.
const _: fn() = || {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<ml_dsa_65::PrivateKey>();
    wiped_on_drop::<fips205::slh_dsa_sha2_192s::PrivateKey>();
};

/// The one derivation, over any input keying material: the account's
/// master seed, or a multisig member's claim seed (§12.8).
fn claim_public_keys_from_ikm(
    ikm: &[u8],
    network: Network,
) -> Result<ClaimPublicKeys, CryptoError> {
    let hk = Hkdf::<Sha512>::new(Some(&salt_for(network)), ikm);

    let mut xi = Zeroizing::new([0u8; ML_DSA_65_XI_LEN]);
    hk.expand(CLAIM_KEY_ML_DSA_65_INFO, xi.as_mut())
        .map_err(|_| {
            CryptoError::KeyGenerationFailed("HKDF expand for the ML-DSA claim key".into())
        })?;
    // `_ml_sk` and `_slh_sk` wipe themselves when this function returns
    // (the bound above `claim_public_keys_from_ikm`).
    let (ml_pk, _ml_sk) = ml_dsa_65::KG::keygen_from_seed(&xi);

    let mut slh_seed = Zeroizing::new([0u8; MSG_SIGN_IDENTITY_SEED_LEN]);
    hk.expand(CLAIM_KEY_SLH_DSA_INFO, slh_seed.as_mut())
        .map_err(|_| {
            CryptoError::KeyGenerationFailed("HKDF expand for the SLH-DSA claim key".into())
        })?;
    let (slh_pk, _slh_sk) = slh_identity_from_okm(&slh_seed);

    Ok(ClaimPublicKeys {
        network,
        ml_dsa_65: ml_pk.into_bytes(),
        slh_dsa: slh_pk.into_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_signing::{derive_message_signing_public_key, SLH_192S_N};

    const SEED: [u8; MASTER_SEED_BYTES] = [0x42; MASTER_SEED_BYTES];

    #[test]
    fn anchor_is_the_frame_of_both_public_keys_in_order_under_the_name() {
        let keys = account_claim_public_keys(&SEED, Network::Mainnet).unwrap();
        let name = Network::Mainnet.name_id();
        let in_order = CLAIM_ANCHOR.frame(&name, [keys.ml_dsa_65(), keys.slh_dsa()]);
        assert_eq!(keys.anchor().as_bytes(), in_order.as_bytes());
        let swapped = CLAIM_ANCHOR.frame(&name, [keys.slh_dsa(), keys.ml_dsa_65()]);
        assert_ne!(keys.anchor().as_bytes(), swapped.as_bytes());
        // The same keys under another network's name give another anchor.
        let other = CLAIM_ANCHOR.frame(
            &Network::Testnet.name_id(),
            [keys.ml_dsa_65(), keys.slh_dsa()],
        );
        assert_ne!(keys.anchor().as_bytes(), other.as_bytes());
    }

    #[test]
    fn the_keys_are_deterministic_and_bound_to_seed_and_network() {
        let a = account_claim_public_keys(&SEED, Network::Mainnet).unwrap();
        assert_eq!(
            a,
            account_claim_public_keys(&SEED, Network::Mainnet).unwrap()
        );

        let mut other = SEED;
        other[0] ^= 1;
        let b = account_claim_public_keys(&other, Network::Mainnet).unwrap();
        assert_ne!(a.ml_dsa_65(), b.ml_dsa_65());
        assert_ne!(a.slh_dsa(), b.slh_dsa());

        let anchors: Vec<_> = [
            Network::Mainnet,
            Network::Testnet,
            Network::Stagenet,
            Network::Regtest,
        ]
        .into_iter()
        .map(|net| account_claim_public_keys(&SEED, net).unwrap().anchor())
        .collect();
        for (i, x) in anchors.iter().enumerate() {
            for y in &anchors[i + 1..] {
                assert_ne!(x, y, "one seed's anchor must differ by network");
            }
        }
    }

    #[test]
    fn the_claim_slh_key_is_not_the_message_signing_key() {
        let keys = account_claim_public_keys(&SEED, Network::Mainnet).unwrap();
        let msg = derive_message_signing_public_key(&SEED, Network::Mainnet).unwrap();
        assert_ne!(keys.slh_dsa(), &msg);
        // Different PK.seed: the two keys come from different expands, not
        // one expand read twice.
        assert_ne!(keys.slh_dsa()[..SLH_192S_N], msg[..SLH_192S_N]);
    }

    #[test]
    fn the_two_infos_are_distinct_and_not_the_message_signing_info() {
        let infos = [
            CLAIM_KEY_ML_DSA_65_INFO,
            CLAIM_KEY_SLH_DSA_INFO,
            crate::message_signing::MSG_SIGN_SEED_DOMAIN,
        ];
        for (i, x) in infos.iter().enumerate() {
            for y in &infos[i + 1..] {
                assert_ne!(x, y);
            }
        }
    }

    #[test]
    fn the_ml_dsa_key_is_fips_204_keygen_from_xi_itself() {
        // FIPS 204 Algorithm 6: the public key begins with ρ, the first 32
        // bytes of SHAKE256(ξ ‖ k ‖ l) (k = 6, l = 5 for ML-DSA-65). A key
        // made from a ChaCha20 stream of ξ would not.
        use sha3::digest::{ExtendableOutput as _, Update as _, XofReader as _};
        let hk = Hkdf::<Sha512>::new(Some(&salt_for(Network::Mainnet)), &SEED);
        let mut xi = [0u8; ML_DSA_65_XI_LEN];
        hk.expand(CLAIM_KEY_ML_DSA_65_INFO, &mut xi).unwrap();
        let mut h = sha3::Shake256::default();
        h.update(&xi);
        h.update(&[6, 5]);
        let mut rho = [0u8; 32];
        h.finalize_xof().read(&mut rho);
        let keys = account_claim_public_keys(&SEED, Network::Mainnet).unwrap();
        assert_eq!(keys.ml_dsa_65()[..32], rho);
    }
}
