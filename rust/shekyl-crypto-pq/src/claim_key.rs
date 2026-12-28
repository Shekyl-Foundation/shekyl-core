// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Claim keys and their anchor (`PQ_OUTPUT_KEY_CUSTODY.md` §12, `OKC-D2`).
//!
//! An output's record binds a 32-byte **anchor** of two claim keys that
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
//! member expands its own 32-byte [`MemberClaimSeed`], drawn at setup and
//! kept in its member file, through the same derivation (§12.8). A persona
//! slot's two pairs, its persona destination's and its exit keys', run the
//! same two key generations over seeds expanded under the slot's own labels
//! (`archival_p_slot`, §12.4). The
//! group's anchor frames the group's two points, its threshold and size,
//! and its members' anchors (§12.3, [`group_anchor`]):
//!
//! ```text
//! group_anchor = frame("shekyl/multisig-claim-anchor-v1", name_id,
//!                      [B_group, Y_group, m ‖ n, a_1 ‖ … ‖ a_n])   32 bytes
//! ```
//!
//! An address carries its account's or its group's anchor, and the record
//! of an output paid to it binds that anchor and the amount
//! (`shekyl/pqc-leaf-record-v2`, [`crate::leaf_commitment`];
//! `PQ_OUTPUT_KEY_CUSTODY.md` §12.1, §12.10).

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _};
use fips205::traits::SerDes as _;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use shekyl_network::envelope::NameDomain;
use zeroize::Zeroizing;

use crate::account::{salt_for, Network, MASTER_SEED_BYTES};
use crate::message_signing::{slh_identity_from_okm, MSG_SIGN_IDENTITY_SEED_LEN, SLH_192S_PK_LEN};
use crate::multisig::{MAX_MULTISIG_PARTICIPANTS, MIN_MULTISIG_THRESHOLD};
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
///
/// Serialized as its 32 bytes and nothing else (`serde(transparent)`), for
/// the wallet's cache of each persona slot's anchors (§12.8). A decoded
/// anchor is as unverified as [`Self::from_wire_unverified`]'s.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Debug,
    Serialize,
    Deserialize,
    postcard_schema::Schema,
)]
#[serde(transparent)]
pub struct ClaimAnchor([u8; CLAIM_ANCHOR_LEN]);

impl ClaimAnchor {
    /// The anchor's bytes.
    pub fn as_bytes(&self) -> &[u8; CLAIM_ANCHOR_LEN] {
        &self.0
    }

    /// 32 bytes read off the wire (a group descriptor, an address) as an
    /// anchor, unverified: nothing here checks that they are the name
    /// frame of any two keys. An anchor that is not can be written into a
    /// record but can never be claimed, since a claim's verifier
    /// recomputes the frame with the network's `name_id` (§12.2).
    pub const fn from_wire_unverified(bytes: [u8; CLAIM_ANCHOR_LEN]) -> Self {
        Self(bytes)
    }
}

/// A claim's two public keys, and the network they were derived for.
/// Public data: the secret halves are wiped before the derivation that
/// returns them does ([`account_claim_public_keys`],
/// [`MemberClaimSeed::claim_public_keys`], and a persona slot's two pairs,
/// [`crate::archival_p::derive_persona_claim_public_keys`] and
/// [`crate::archival_p::derive_exit_claim_public_keys`]).
#[derive(Clone, PartialEq, Eq)]
pub struct ClaimPublicKeys {
    network: Network,
    ml_dsa_65: [u8; ML_DSA_65_PUBLIC_KEY_LENGTH],
    slh_dsa: [u8; SLH_192S_PK_LEN],
}

impl std::fmt::Debug for ClaimPublicKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Two-byte prefixes, as the crate's other public keys print them.
        // The anchor is ClaimPublicKeys::anchor; formatting does not recompute it.
        write!(
            f,
            "ClaimPublicKeys {{ network: {:?}, ml_dsa_65: {:02x}{:02x}.., slh_dsa: {:02x}{:02x}.. }}",
            self.network,
            self.ml_dsa_65[0],
            self.ml_dsa_65[1],
            self.slh_dsa[0],
            self.slh_dsa[1],
        )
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
/// length: unreachable at [`ML_DSA_65_XI_LEN`] and
/// [`MSG_SIGN_IDENTITY_SEED_LEN`], surfaced rather than unwrapped.
pub fn account_claim_public_keys(
    master_seed: &[u8; MASTER_SEED_BYTES],
    network: Network,
) -> Result<ClaimPublicKeys, CryptoError> {
    claim_public_keys_from_ikm(master_seed, network)
}

/// Bytes of a multisig member's claim seed (§12.8).
pub const MEMBER_CLAIM_SEED_LEN: usize = 32;

/// A multisig member's claim seed: 32 bytes from the system's random
/// source, kept in the member's file, from which its claim keys expand
/// through the account's derivation (§12.8, `OKC-Q3` (i)). A member file
/// is not derived from a seed, so losing it loses the claim, as it loses
/// the share. No `Debug`, wiped on drop (rule 35).
pub struct MemberClaimSeed(Zeroizing<[u8; MEMBER_CLAIM_SEED_LEN]>);

impl MemberClaimSeed {
    /// A fresh seed from `rng`. The member calls this once, at setup.
    pub fn generate(rng: &mut (impl rand::RngCore + rand::CryptoRng)) -> Self {
        let mut seed = Zeroizing::new([0u8; MEMBER_CLAIM_SEED_LEN]);
        rng.fill_bytes(seed.as_mut());
        Self(seed)
    }

    /// The seed as the member file stores it.
    pub fn from_bytes(bytes: Zeroizing<[u8; MEMBER_CLAIM_SEED_LEN]>) -> Self {
        Self(bytes)
    }

    /// The seed's bytes, for the member file's encrypted body.
    pub fn as_bytes(&self) -> &[u8; MEMBER_CLAIM_SEED_LEN] {
        &self.0
    }

    /// The member's claim keys: the account's derivation with this seed as
    /// the input keying material, under the network's salt (§12.8).
    ///
    /// # Errors
    ///
    /// As [`account_claim_public_keys`].
    pub fn claim_public_keys(&self, network: Network) -> Result<ClaimPublicKeys, CryptoError> {
        claim_public_keys_from_ikm(self.0.as_ref(), network)
    }
}

/// The group anchor's domain: the frame of
/// `[B_group, Y_group, m ‖ n, a_1 ‖ … ‖ a_n]` under the network's
/// `name_id`, 32 bytes (§12.3).
pub const MULTISIG_CLAIM_ANCHOR: NameDomain<4> =
    NameDomain::new(b"shekyl/multisig-claim-anchor-v1");

/// Why a group anchor was refused (§12.3).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GroupAnchorError {
    /// `n` is outside the group sizes Shekyl forms.
    #[error(
        "group size {n} is outside {min}..={max}",
        min = MIN_MULTISIG_THRESHOLD,
        max = MAX_MULTISIG_PARTICIPANTS
    )]
    GroupSize {
        /// The group's size.
        n: u8,
    },
    /// The members' anchors are not `n` in number.
    #[error("the group has {n} members but {got} anchors")]
    MemberCount {
        /// The group's size.
        n: u8,
        /// The anchors given.
        got: usize,
    },
    /// The threshold is outside [`MIN_MULTISIG_THRESHOLD`]..=`n`.
    #[error(
        "threshold {m} of {n} is outside {min}..={n}",
        min = MIN_MULTISIG_THRESHOLD
    )]
    Threshold {
        /// The threshold.
        m: u8,
        /// The group's size.
        n: u8,
    },
    /// Two members sent the same anchor, which would let one member's
    /// claim keys count twice toward `m`.
    #[error("members {first} and {second} have the same claim anchor")]
    RepeatedAnchor {
        /// The first member holding it, in member order.
        first: usize,
        /// The second.
        second: usize,
    },
}

/// The group anchor of an `m`-of-`n` group: the frame of its two points,
/// its threshold and size, and its members' anchors in member order,
/// under the network's name (§12.3). `m ‖ n` is one two-byte field and
/// the members' anchors one field of `32·n` bytes.
///
/// `n` is a group size ([`MIN_MULTISIG_THRESHOLD`]..=[`MAX_MULTISIG_PARTICIPANTS`])
/// and `m` is a threshold of that group. A 1-of-N is not a group this
/// function will anchor.
///
/// # Errors
///
/// [`GroupAnchorError`]: `n` is not a group size, the anchors are not `n`,
/// `m` is outside the threshold range, or two members' anchors are the same.
pub fn group_anchor(
    network: Network,
    b_group: &[u8; 32],
    y_group: &[u8; 32],
    m: u8,
    n: u8,
    members: &[ClaimAnchor],
) -> Result<ClaimAnchor, GroupAnchorError> {
    if !(MIN_MULTISIG_THRESHOLD..=MAX_MULTISIG_PARTICIPANTS).contains(&n) {
        return Err(GroupAnchorError::GroupSize { n });
    }
    if members.len() != usize::from(n) {
        return Err(GroupAnchorError::MemberCount {
            n,
            got: members.len(),
        });
    }
    if !(MIN_MULTISIG_THRESHOLD..=n).contains(&m) {
        return Err(GroupAnchorError::Threshold { m, n });
    }
    refuse_repeated_anchor(members).map_err(|RepeatedAnchor { first, second }| {
        GroupAnchorError::RepeatedAnchor { first, second }
    })?;
    let joined: Vec<u8> = members.iter().flat_map(|a| a.0).collect();
    Ok(ClaimAnchor(
        MULTISIG_CLAIM_ANCHOR
            .frame(&network.name_id(), [b_group, y_group, &[m, n], &joined])
            .into_bytes(),
    ))
}

/// Two members of a list hold the same anchor: the first pair, in member
/// order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("members {first} and {second} have the same claim anchor")]
pub struct RepeatedAnchor {
    /// The first member holding it.
    pub first: usize,
    /// The second.
    pub second: usize,
}

/// Refuses a member list in which an anchor repeats (§12.3): the dealer
/// at setup, a wallet when it loads a descriptor.
///
/// # Errors
///
/// [`RepeatedAnchor`] naming the first pair, in member order.
pub fn refuse_repeated_anchor(members: &[ClaimAnchor]) -> Result<(), RepeatedAnchor> {
    for (first, a) in members.iter().enumerate() {
        if let Some(offset) = members[first + 1..].iter().position(|b| b == a) {
            return Err(RepeatedAnchor {
                first,
                second: first + 1 + offset,
            });
        }
    }
    Ok(())
}

// Both crates' private keys wipe on drop (fips204 0.5.2 `types.rs:84`,
// whose polynomial fields `R` and `T` wipe too, `types.rs:110,117`; fips205
// 0.5.0 `lib.rs:147` over `SlhPrivateKey`, `types.rs:108`). A version that
// drops the derive fails to build here.
const _: fn() = || {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<ml_dsa_65::PrivateKey>();
    wiped_on_drop::<fips205::slh_dsa_sha2_192s::PrivateKey>();
};

/// HKDF-SHA-512 expand of `info` to `N` bytes, wiped on drop.
///
/// The two claim expands are [`ML_DSA_65_XI_LEN`] and
/// [`MSG_SIGN_IDENTITY_SEED_LEN`]. HKDF-SHA-512 accepts both.
fn expand<const N: usize>(
    hk: &Hkdf<Sha512>,
    info: &'static [u8],
) -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut out = Zeroizing::new([0u8; N]);
    hk.expand(info, out.as_mut()).map_err(|_| {
        let label = std::str::from_utf8(info).expect("a claim-key info is ASCII");
        CryptoError::KeyGenerationFailed(format!("HKDF expand of {N} bytes under {label}"))
    })?;
    Ok(out)
}

/// The ML-DSA-65 public key from `ξ` (`ml_dsa_65::KG::keygen_from_seed`).
/// The secret half is wiped before this returns.
fn ml_dsa_claim_public(
    xi: &Zeroizing<[u8; ML_DSA_65_XI_LEN]>,
) -> [u8; ML_DSA_65_PUBLIC_KEY_LENGTH] {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(xi);
    let bytes = pk.into_bytes();
    // The wipe is fips204's `ZeroizeOnDrop` on the secret key (asserted above).
    drop(sk);
    bytes
}

/// The SLH-DSA-SHA2-192s public key from the identity-seed expand
/// ([`MSG_SIGN_IDENTITY_SEED_LEN`] bytes). The secret half is wiped
/// before this returns.
fn slh_claim_public(seed: &Zeroizing<[u8; MSG_SIGN_IDENTITY_SEED_LEN]>) -> [u8; SLH_192S_PK_LEN] {
    let (pk, sk) = slh_identity_from_okm(seed);
    let bytes = pk.into_bytes();
    // The wipe is fips205's `ZeroizeOnDrop` on the secret key (asserted above).
    drop(sk);
    bytes
}

/// The account's derivation, over any input keying material: the
/// account's master seed, or a multisig member's claim seed (§12.8).
///
/// The member slice passes its own 32-byte seed here; its public door
/// takes that length, and this function stays private.
fn claim_public_keys_from_ikm(
    ikm: &[u8],
    network: Network,
) -> Result<ClaimPublicKeys, CryptoError> {
    let hk = Hkdf::<Sha512>::new(Some(&salt_for(network)), ikm);
    claim_public_keys_from_expand_results(
        network,
        || expand(&hk, CLAIM_KEY_ML_DSA_65_INFO),
        || expand(&hk, CLAIM_KEY_SLH_DSA_INFO),
    )
}

/// The claim keys' one key generation over expands that cannot fail: FIPS
/// 204's from `ξ` and the SLH-DSA-SHA2-192s split of a 72-byte seed. A
/// persona slot's two label pairs (`archival_p_slot`, §12.4) are the
/// caller. The account's infos go through
/// [`claim_public_keys_from_expand_results`], the same sequence with the
/// HKDF length error surfaced.
///
/// Each expand runs only when its key is generated, and the seed and the
/// secret half it produces are dropped before the other key's expand, so
/// one claim secret at a time is in memory.
pub(crate) fn claim_public_keys_from_expands(
    network: Network,
    xi: impl FnOnce() -> Zeroizing<[u8; ML_DSA_65_XI_LEN]>,
    slh_seed: impl FnOnce() -> Zeroizing<[u8; MSG_SIGN_IDENTITY_SEED_LEN]>,
) -> ClaimPublicKeys {
    match claim_public_keys_from_expand_results::<core::convert::Infallible>(
        network,
        || Ok(xi()),
        || Ok(slh_seed()),
    ) {
        Ok(keys) => keys,
        // Both closures return `Ok`. The error cannot be constructed.
        Err(err) => match err {},
    }
}

/// [`claim_public_keys_from_expands`], over expands that may refuse.
/// `E` is that refusal: [`CryptoError`] for an account HKDF length, and
/// uninhabited when the expand cannot fail. The uninhabited case is
/// eliminated in [`claim_public_keys_from_expands`], so a caller whose
/// expands cannot fail does not name an error.
fn claim_public_keys_from_expand_results<E>(
    network: Network,
    xi: impl FnOnce() -> Result<Zeroizing<[u8; ML_DSA_65_XI_LEN]>, E>,
    slh_seed: impl FnOnce() -> Result<Zeroizing<[u8; MSG_SIGN_IDENTITY_SEED_LEN]>, E>,
) -> Result<ClaimPublicKeys, E> {
    // Each block is its seed's lifetime: `ξ` is wiped before the SLH expand.
    let ml_dsa_65 = {
        let xi = xi()?;
        ml_dsa_claim_public(&xi)
    };
    let slh_dsa = {
        let seed = slh_seed()?;
        slh_claim_public(&seed)
    };
    Ok(ClaimPublicKeys {
        network,
        ml_dsa_65,
        slh_dsa,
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

        let anchors: Vec<_> = Network::ALL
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
        // `tests/acvp_ml_dsa_65.rs` holds `keygen_from_seed` to NIST. This
        // holds the claim key to that function: the public bytes are
        // `keygen_from_seed(ξ)` for the ξ this label expands. A ChaCha20
        // stream of ξ would not match.
        let hk = Hkdf::<Sha512>::new(Some(&salt_for(Network::Mainnet)), &SEED);
        let mut xi = [0u8; ML_DSA_65_XI_LEN];
        hk.expand(CLAIM_KEY_ML_DSA_65_INFO, &mut xi).unwrap();
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
        let from_xi = pk.into_bytes();
        drop(sk);
        let keys = account_claim_public_keys(&SEED, Network::Mainnet).unwrap();
        assert_eq!(keys.ml_dsa_65(), &from_xi);
    }

    fn anchor_of(byte: u8) -> ClaimAnchor {
        ClaimAnchor::from_wire_unverified([byte; CLAIM_ANCHOR_LEN])
    }

    #[test]
    fn a_member_seed_expands_through_the_account_derivation() {
        let seed = MemberClaimSeed::from_bytes(Zeroizing::new([0x5a; MEMBER_CLAIM_SEED_LEN]));
        let keys = seed.claim_public_keys(Network::Testnet).unwrap();
        assert_eq!(
            keys,
            claim_public_keys_from_ikm(&[0x5a; MEMBER_CLAIM_SEED_LEN], Network::Testnet).unwrap()
        );
        assert_ne!(
            keys,
            account_claim_public_keys(&SEED, Network::Testnet).unwrap()
        );
        assert_ne!(
            keys.anchor(),
            seed.claim_public_keys(Network::Mainnet).unwrap().anchor()
        );
    }

    #[test]
    fn a_generated_member_seed_is_the_generator_s_32_bytes() {
        use rand::SeedableRng as _;
        let mut a = rand_chacha::ChaCha20Rng::from_seed([7; 32]);
        let mut b = rand_chacha::ChaCha20Rng::from_seed([7; 32]);
        let mut expect = [0u8; MEMBER_CLAIM_SEED_LEN];
        rand::RngCore::fill_bytes(&mut b, &mut expect);
        assert_eq!(MemberClaimSeed::generate(&mut a).as_bytes(), &expect);
    }

    #[test]
    fn the_group_anchor_frames_points_counts_and_anchors_in_order() {
        let (b, y) = ([1u8; 32], [2u8; 32]);
        let members = [anchor_of(10), anchor_of(11), anchor_of(12)];
        let got = group_anchor(Network::Mainnet, &b, &y, 2, 3, &members).unwrap();
        let joined: Vec<u8> = members.iter().flat_map(|a| *a.as_bytes()).collect();
        let name = Network::Mainnet.name_id();
        let expect = MULTISIG_CLAIM_ANCHOR.frame(&name, [&b, &y, &[2, 3], &joined]);
        assert_eq!(got.as_bytes(), &expect.into_bytes());

        let swapped = [anchor_of(11), anchor_of(10), anchor_of(12)];
        assert_ne!(
            got,
            group_anchor(Network::Mainnet, &b, &y, 2, 3, &swapped).unwrap(),
            "member order is bound"
        );
        assert_ne!(
            got,
            group_anchor(Network::Mainnet, &b, &y, 3, 3, &members).unwrap(),
            "the threshold is bound"
        );
        assert_ne!(
            got,
            group_anchor(Network::Testnet, &b, &y, 2, 3, &members).unwrap(),
            "the network's name is bound"
        );
        assert_ne!(
            got,
            group_anchor(Network::Mainnet, &y, &b, 2, 3, &members).unwrap(),
            "B_group and Y_group are not interchangeable"
        );
    }

    #[test]
    fn the_group_anchor_refuses_a_repeated_anchor_a_short_list_and_a_bad_threshold() {
        let (b, y) = ([1u8; 32], [2u8; 32]);
        let repeated = [anchor_of(10), anchor_of(11), anchor_of(10)];
        assert_eq!(
            group_anchor(Network::Mainnet, &b, &y, 2, 3, &repeated),
            Err(GroupAnchorError::RepeatedAnchor {
                first: 0,
                second: 2
            })
        );
        assert_eq!(
            refuse_repeated_anchor(&repeated),
            Err(RepeatedAnchor {
                first: 0,
                second: 2
            })
        );
        let two = [anchor_of(10), anchor_of(11)];
        assert_eq!(
            group_anchor(Network::Mainnet, &b, &y, 2, 3, &two),
            Err(GroupAnchorError::MemberCount { n: 3, got: 2 })
        );
        assert_eq!(
            group_anchor(Network::Mainnet, &b, &y, 0, 2, &two),
            Err(GroupAnchorError::Threshold { m: 0, n: 2 })
        );
        assert_eq!(
            group_anchor(Network::Mainnet, &b, &y, 3, 2, &two),
            Err(GroupAnchorError::Threshold { m: 3, n: 2 })
        );
        assert_eq!(
            group_anchor(Network::Mainnet, &b, &y, 1, 2, &two),
            Err(GroupAnchorError::Threshold { m: 1, n: 2 })
        );
        assert_eq!(
            group_anchor(Network::Mainnet, &b, &y, 1, 1, &[anchor_of(10)]),
            Err(GroupAnchorError::GroupSize { n: 1 })
        );
        assert_eq!(
            group_anchor(Network::Mainnet, &b, &y, 2, 6, &[]),
            Err(GroupAnchorError::GroupSize { n: 6 })
        );
        assert_eq!(refuse_repeated_anchor(&two), Ok(()));
    }
}
