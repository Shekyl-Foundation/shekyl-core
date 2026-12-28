// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The member file: what the dealer gives one member of an Option E′ group
//! (`docs/PQC_MULTISIG.md` §6.6).
//!
//! It holds everything that member needs to receive and to sign:
//!
//! - the group's address payload (its public state and identity);
//! - the member's index;
//! - `b`, the group-plaintext spend scalar every member holds (scan,
//!   balance and key images are local);
//! - the member's share of `y_group` and every member's verification share;
//! - the group hybrid KEM secret (every member holds it; the output's one
//!   `0x06` ciphertext is to it);
//! - the member's own hybrid KEM secret (its per-output signing keys come
//!   from the `0x0D` ciphertext to it);
//! - the group transport secret, which keys the ceremony files (slice 3);
//! - the member's long-term envelope secret, and every member's envelope
//!   public key: a ceremony file's sender signs it with the first, and every
//!   other member checks it with the second (R-6).
//!
//! This module defines the plaintext serialization, versioned. Keeping the
//! file encrypted at rest is the wallet's job (slice 4), as it is for every
//! other key file. Every secret field is `Zeroizing`, and `Debug` prints no
//! secret.
//!
//! Byte validity of the scalars and points (canonical, on the curve) is
//! checked where they are used — the scanner, and the FROST key share
//! (`shekyl_fcmp::frost_sal::threshold_keys`, which also turns the 0-based
//! `member_index` into the 1-based FROST participant) — so this crate does
//! no curve arithmetic, as `shekyl-address` does none.
//!
//! Layout, version 3:
//!
//! ```text
//! magic "SKMF" ‖ version(3) ‖ u32_le(len) ‖ address payload(len) ‖
//! member_index(1) ‖ b(32) ‖ y_share(32) ‖ verification_share × n (32 each) ‖
//! group_kem_secret(HYBRID_KEM_SECRET_LEN) ‖ member_kem_secret(HYBRID_KEM_SECRET_LEN) ‖
//! transport_secret(32) ‖ envelope_secret(ENVELOPE_SECRET_LEN) ‖ claim_seed(32) ‖
//! envelope_public_key × n (HybridPublicKey::CANONICAL_LEN each) ‖
//! claim_anchor × n (32 each)
//! ```
//!
//! The dealer prepares a [`MemberHandover`]: every secret the dealer
//! generated, and every member's claim anchor. The handover has no byte
//! encoding, so the dealer cannot write the file. The member binds its
//! claim seed ([`MemberHandover::bind_claim_seed`]) and that finished
//! [`MemberFile`] is what is written (`PQ_OUTPUT_KEY_CUSTODY.md` §12.3,
//! §12.8, `OKC-Q3` (i)). Like the envelope keys, the file is checked to
//! hold its own anchor at its index and no anchor twice. A member file is
//! not derived from a seed: losing it loses the claim as it loses the share.
//!
//! Version 1 had no envelope keys, version 2 no claim seed or anchors.
//! Pre-genesis, both are refused, not migrated.

use shekyl_address::multisig_address::{MultisigAddressError, MultisigAddressPayload};
use shekyl_crypto_pq::claim_key::{
    group_anchor, refuse_repeated_anchor, ClaimAnchor, MemberClaimSeed, RepeatedAnchor,
    CLAIM_ANCHOR_LEN, MEMBER_CLAIM_SEED_LEN,
};
use shekyl_crypto_pq::kem::{HybridKemSecretKey, HYBRID_KEM_SECRET_LEN};
use shekyl_crypto_pq::member_file_layout::{
    group_member_content_len, layout_for_version, CURRENT_MEMBER_FILE_LAYOUT,
};
use shekyl_crypto_pq::multisig_envelope::{MultisigEnvelopeSecret, ENVELOPE_SECRET_LEN};
use shekyl_crypto_pq::multisig_output::{MultisigGroupKey, MultisigMemberView};
use shekyl_crypto_pq::signature::HybridPublicKey;
use shekyl_network::NetworkId;
use zeroize::Zeroizing;

/// The file's first four bytes.
pub const MEMBER_FILE_MAGIC: [u8; 4] = *b"SKMF";
/// The layout version this module writes and reads.
pub const MEMBER_FILE_VERSION: u8 = CURRENT_MEMBER_FILE_LAYOUT.version();
/// Bytes of a scalar, a point, or the transport secret.
const FIELD_LEN: usize = 32;

/// Why a member file cannot be built or read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MemberFileError {
    #[error("not a member file (bad magic)")]
    Magic,
    /// A member file of an earlier layout version, from an earlier Shekyl
    /// version: version 1 had no envelope keys, version 2 no claim seed or
    /// anchors. Pre-genesis it is refused, not migrated.
    #[error("member file version {0} is from an earlier Shekyl version; this one reads version {current}", current = MEMBER_FILE_VERSION)]
    EarlierVersion(u8),
    /// A version byte that names no layout this or an earlier Shekyl wrote.
    #[error("unsupported member file version {0}")]
    UnsupportedVersion(u8),
    /// Too short to hold the fixed prefix and the address payload it
    /// announces, so no group size is known yet.
    #[error("member file truncated")]
    Truncated,
    /// A current-version file whose length is not its layout's for the
    /// group its address names: malformed, refused before any field past
    /// the address is read.
    #[error("member file is {got} bytes; a version {current} file of a {n}-member group is {expected}", current = MEMBER_FILE_VERSION)]
    Length { n: u8, expected: usize, got: usize },
    #[error("address payload: {0}")]
    Address(String),
    #[error("member index {index} is not below the group size {n}")]
    MemberIndex { index: u8, n: u8 },
    #[error("expected {expected} verification shares, got {got}")]
    VerificationShareCount { expected: u8, got: usize },
    #[error("a hybrid KEM secret is not in its canonical form")]
    KemSecret,
    #[error("expected {expected} envelope public keys, got {got}")]
    EnvelopeKeyCount { expected: u8, got: usize },
    #[error("member {member}'s envelope public key is malformed")]
    EnvelopeKey { member: u8 },
    #[error("two members have the same envelope public key")]
    DuplicateEnvelopeKeys,
    #[error("this member's envelope secret does not match its public key in the list")]
    EnvelopeKeyMismatch,
    #[error("expected {expected} claim anchors, got {got}")]
    ClaimAnchorCount { expected: u8, got: usize },
    #[error("members {first} and {second} have the same claim anchor")]
    RepeatedClaimAnchor { first: usize, second: usize },
    #[error("this member's claim seed does not give its anchor in the list")]
    ClaimAnchorMismatch,
    /// The address's group anchor is not the frame of the members' anchors
    /// the file lists, over the address's group keys and threshold (§12.3):
    /// the address and the anchors are not one group's.
    #[error("the address's group anchor is not the members' anchors' frame")]
    GroupAnchorMismatch,
    #[error("the claim keys could not be derived: {0}")]
    ClaimKeys(String),
}

impl From<MultisigAddressError> for MemberFileError {
    fn from(err: MultisigAddressError) -> Self {
        Self::Address(err.to_string())
    }
}

/// One member's key file. The member finishes it
/// ([`MemberHandover::bind_claim_seed`]) or reads it back
/// ([`MemberFile::from_bytes`]). Both check every length and that the index
/// names a member.
pub struct MemberFile {
    address: MultisigAddressPayload,
    member_index: u8,
    b: Zeroizing<[u8; FIELD_LEN]>,
    y_share: Zeroizing<[u8; FIELD_LEN]>,
    verification_shares: Vec<[u8; FIELD_LEN]>,
    group_kem_secret: HybridKemSecretKey,
    member_kem_secret: HybridKemSecretKey,
    transport_secret: Zeroizing<[u8; FIELD_LEN]>,
    envelope_secret: MultisigEnvelopeSecret,
    claim_seed: MemberClaimSeed,
    envelope_public_keys: Vec<HybridPublicKey>,
    claim_anchors: Vec<ClaimAnchor>,
}

impl std::fmt::Debug for MemberFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberFile")
            .field("n_total", &self.address.n_total())
            .field("m_required", &self.address.m_required())
            .field("member_index", &self.member_index)
            .field("secrets", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// The secrets the dealer generated. The claim seed is not among them:
/// the member drew it and binds it onto the handover.
pub struct MemberSecrets {
    /// `b`, the group-plaintext spend scalar.
    pub b: Zeroizing<[u8; FIELD_LEN]>,
    /// This member's share of `y_group`.
    pub y_share: Zeroizing<[u8; FIELD_LEN]>,
    /// The group hybrid KEM secret.
    pub group_kem_secret: HybridKemSecretKey,
    /// This member's own hybrid KEM secret.
    pub member_kem_secret: HybridKemSecretKey,
    /// The group transport secret. The dealer derives it and passes the
    /// bytes in; this file stores them and does not derive them.
    pub transport_secret: Zeroizing<[u8; FIELD_LEN]>,
    /// This member's long-term envelope secret, minted by the dealer
    /// (`shekyl_crypto_pq::multisig_envelope::mint_multisig_envelope_keypair`).
    pub envelope_secret: MultisigEnvelopeSecret,
}

/// What the dealer can prepare for one member. It holds no claim seed and
/// has no byte encoding: [`Self::bind_claim_seed`] is the only way to a
/// [`MemberFile`], and the member is who calls it.
pub struct MemberHandover {
    address: MultisigAddressPayload,
    member_index: u8,
    b: Zeroizing<[u8; FIELD_LEN]>,
    y_share: Zeroizing<[u8; FIELD_LEN]>,
    verification_shares: Vec<[u8; FIELD_LEN]>,
    group_kem_secret: HybridKemSecretKey,
    member_kem_secret: HybridKemSecretKey,
    transport_secret: Zeroizing<[u8; FIELD_LEN]>,
    envelope_secret: MultisigEnvelopeSecret,
    envelope_public_keys: Vec<HybridPublicKey>,
    claim_anchors: Vec<ClaimAnchor>,
}

impl std::fmt::Debug for MemberHandover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberHandover")
            .field("n_total", &self.address.n_total())
            .field("m_required", &self.address.m_required())
            .field("member_index", &self.member_index)
            .field("secrets", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl MemberHandover {
    /// Assemble the dealer's package.
    ///
    /// # Errors
    ///
    /// [`MemberFileError::MemberIndex`] unless `member_index < n`;
    /// [`MemberFileError::VerificationShareCount`] unless there are `n`
    /// verification shares; [`MemberFileError::KemSecret`] for a KEM secret
    /// not in its canonical form; [`MemberFileError::EnvelopeKeyCount`]
    /// unless there are `n` envelope public keys;
    /// [`MemberFileError::DuplicateEnvelopeKeys`] if two are equal (a file
    /// could not then say which of them sent it); and
    /// [`MemberFileError::EnvelopeKeyMismatch`] unless this member's
    /// envelope secret is the one behind its own public key. The claim
    /// anchors are held the same way: [`MemberFileError::ClaimAnchorCount`]
    /// unless there are `n`, and [`MemberFileError::RepeatedClaimAnchor`]
    /// if two are equal (one member's claim keys would count twice toward `m`);
    /// and [`MemberFileError::GroupAnchorMismatch`] unless the address's
    /// group anchor is their frame over its group keys and threshold.
    pub fn new(
        address: MultisigAddressPayload,
        member_index: u8,
        verification_shares: Vec<[u8; FIELD_LEN]>,
        envelope_public_keys: Vec<HybridPublicKey>,
        claim_anchors: Vec<ClaimAnchor>,
        secrets: MemberSecrets,
    ) -> Result<Self, MemberFileError> {
        let n = address.n_total();
        if member_index >= n {
            return Err(MemberFileError::MemberIndex {
                index: member_index,
                n,
            });
        }
        if verification_shares.len() != usize::from(n) {
            return Err(MemberFileError::VerificationShareCount {
                expected: n,
                got: verification_shares.len(),
            });
        }
        for secret in [&secrets.group_kem_secret, &secrets.member_kem_secret] {
            secret
                .to_canonical_bytes()
                .map_err(|_| MemberFileError::KemSecret)?;
        }
        if envelope_public_keys.len() != usize::from(n) {
            return Err(MemberFileError::EnvelopeKeyCount {
                expected: n,
                got: envelope_public_keys.len(),
            });
        }
        let mut canonical = Vec::with_capacity(envelope_public_keys.len());
        for (member, key) in (0u8..).zip(&envelope_public_keys) {
            let bytes = key
                .to_canonical_bytes()
                .map_err(|_| MemberFileError::EnvelopeKey { member })?;
            if canonical.contains(&bytes) {
                return Err(MemberFileError::DuplicateEnvelopeKeys);
            }
            canonical.push(bytes);
        }
        let own = secrets
            .envelope_secret
            .public_key()
            .and_then(|key| key.to_canonical_bytes())
            .map_err(|_| MemberFileError::EnvelopeKeyMismatch)?;
        if own != canonical[usize::from(member_index)] {
            return Err(MemberFileError::EnvelopeKeyMismatch);
        }
        if claim_anchors.len() != usize::from(n) {
            return Err(MemberFileError::ClaimAnchorCount {
                expected: n,
                got: claim_anchors.len(),
            });
        }
        refuse_repeated_anchor(&claim_anchors).map_err(|RepeatedAnchor { first, second }| {
            MemberFileError::RepeatedClaimAnchor { first, second }
        })?;
        // The address constructor already refused a group size or a threshold
        // `group_anchor` refuses, and the count and the repeats were refused
        // above. Those four are the frame's whole `Err`. What this file still
        // decides is whether the address's anchor is that frame.
        let framed = group_anchor(
            address.network(),
            address.b_group(),
            address.y_group(),
            address.m_required(),
            n,
            &claim_anchors,
        )
        .expect("the address and the anchor list already passed the frame's checks");
        if framed.as_bytes() != address.group_anchor() {
            return Err(MemberFileError::GroupAnchorMismatch);
        }
        Ok(Self {
            address,
            member_index,
            b: secrets.b,
            y_share: secrets.y_share,
            verification_shares,
            group_kem_secret: secrets.group_kem_secret,
            member_kem_secret: secrets.member_kem_secret,
            transport_secret: secrets.transport_secret,
            envelope_secret: secrets.envelope_secret,
            envelope_public_keys,
            claim_anchors,
        })
    }

    /// The member binds the claim seed it drew. This is the only constructor
    /// of a [`MemberFile`] besides reading one back.
    ///
    /// # Errors
    ///
    /// [`MemberFileError::ClaimKeys`] when the seed does not expand, and
    /// [`MemberFileError::ClaimAnchorMismatch`] unless the seed's anchor on
    /// the address's network is the one at this member's index. The check
    /// runs one SLH-DSA-192s key generation, about 415 ms on the floor
    /// device, on a path the file's Argon2 already dominates.
    pub fn bind_claim_seed(
        self,
        claim_seed: MemberClaimSeed,
    ) -> Result<MemberFile, MemberFileError> {
        let own_anchor = claim_seed
            .claim_public_keys(self.address.network())
            .map_err(|e| MemberFileError::ClaimKeys(e.to_string()))?
            .anchor();
        if own_anchor != self.claim_anchors[usize::from(self.member_index)] {
            return Err(MemberFileError::ClaimAnchorMismatch);
        }
        Ok(MemberFile {
            address: self.address,
            member_index: self.member_index,
            b: self.b,
            y_share: self.y_share,
            verification_shares: self.verification_shares,
            group_kem_secret: self.group_kem_secret,
            member_kem_secret: self.member_kem_secret,
            transport_secret: self.transport_secret,
            envelope_secret: self.envelope_secret,
            claim_seed,
            envelope_public_keys: self.envelope_public_keys,
            claim_anchors: self.claim_anchors,
        })
    }
}

impl MemberFile {
    /// The group's address payload.
    #[must_use]
    pub fn address(&self) -> &MultisigAddressPayload {
        &self.address
    }

    /// This member's index, `0..n`.
    #[must_use]
    pub const fn member_index(&self) -> u8 {
        self.member_index
    }

    /// `b`.
    #[must_use]
    pub fn b(&self) -> &[u8; FIELD_LEN] {
        &self.b
    }

    /// This member's share of `y_group`.
    #[must_use]
    pub fn y_share(&self) -> &[u8; FIELD_LEN] {
        &self.y_share
    }

    /// Every member's verification share, member order.
    #[must_use]
    pub fn verification_shares(&self) -> &[[u8; FIELD_LEN]] {
        &self.verification_shares
    }

    /// The group hybrid KEM secret.
    #[must_use]
    pub fn group_kem_secret(&self) -> &HybridKemSecretKey {
        &self.group_kem_secret
    }

    /// This member's own hybrid KEM secret.
    #[must_use]
    pub fn member_kem_secret(&self) -> &HybridKemSecretKey {
        &self.member_kem_secret
    }

    /// The group's key, typed: the group KEM secret and `b`, which a
    /// spend's derivation re-derives each input's secrets under.
    #[must_use]
    pub fn group_key(&self) -> MultisigGroupKey<'_> {
        MultisigGroupKey::new(&self.group_kem_secret, &self.b)
    }

    /// This member as the multisig signer sees it on `network`: its index,
    /// the group's size and threshold, and its own KEM secret, typed.
    pub(crate) fn signing_view<'a>(&'a self, network: &'a NetworkId) -> MultisigMemberView<'a> {
        let address = self.address();
        MultisigMemberView {
            member_index: self.member_index(),
            n_total: address.n_total(),
            m_required: address.m_required(),
            member_kem_secret: &self.member_kem_secret,
            network,
            group_anchor: ClaimAnchor::from_wire_unverified(*address.group_anchor()),
        }
    }

    /// The group transport secret.
    #[must_use]
    pub fn transport_secret(&self) -> &[u8; FIELD_LEN] {
        &self.transport_secret
    }

    /// This member's envelope secret.
    #[must_use]
    pub fn envelope_secret(&self) -> &MultisigEnvelopeSecret {
        &self.envelope_secret
    }

    /// Every member's envelope public key, member order.
    #[must_use]
    pub fn envelope_public_keys(&self) -> &[HybridPublicKey] {
        &self.envelope_public_keys
    }

    /// This member's claim seed.
    #[must_use]
    pub fn claim_seed(&self) -> &MemberClaimSeed {
        &self.claim_seed
    }

    /// Every member's claim anchor, member order.
    #[must_use]
    pub fn claim_anchors(&self) -> &[ClaimAnchor] {
        &self.claim_anchors
    }

    /// The version 3 bytes. Secret-bearing, so returned `Zeroizing`.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let address = self.address.to_canonical_bytes();
        let address_len = u32::try_from(address.len()).expect("an address payload is a few KiB");
        let mut out = Zeroizing::new(Vec::with_capacity(group_member_content_len(
            self.address.n_total(),
        )));
        out.extend_from_slice(&MEMBER_FILE_MAGIC);
        out.push(MEMBER_FILE_VERSION);
        out.extend_from_slice(&address_len.to_le_bytes());
        out.extend_from_slice(&address);
        out.push(self.member_index);
        out.extend_from_slice(self.b.as_ref());
        out.extend_from_slice(self.y_share.as_ref());
        for share in &self.verification_shares {
            out.extend_from_slice(share);
        }
        for secret in [&self.group_kem_secret, &self.member_kem_secret] {
            out.extend_from_slice(
                &secret
                    .to_canonical_bytes()
                    .expect("new() refused a KEM secret not in its canonical form"),
            );
        }
        out.extend_from_slice(self.transport_secret.as_ref());
        out.extend_from_slice(self.envelope_secret.as_bytes());
        out.extend_from_slice(self.claim_seed.as_bytes());
        for key in &self.envelope_public_keys {
            out.extend_from_slice(
                &key.to_canonical_bytes()
                    .expect("new() checked every envelope public key encodes"),
            );
        }
        for anchor in &self.claim_anchors {
            out.extend_from_slice(anchor.as_bytes());
        }
        out
    }

    /// Read a version 3 member file.
    ///
    /// # Errors
    ///
    /// A [`MemberFileError`] naming the first defect: magic, version,
    /// truncation, the address payload's own refusal, the index, or trailing
    /// bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MemberFileError> {
        let mut r = Reader(bytes);
        if r.take(4)? != MEMBER_FILE_MAGIC {
            return Err(MemberFileError::Magic);
        }
        // The version is read before anything its layout decides, so an
        // earlier file is refused by its version, never by a length or a
        // field it happens to misalign. A version-3 file whose bytes do not
        // fit the layout is refused as malformed once its address names the
        // group's size: [`MemberFileError::Length`].
        let version = r.byte()?;
        match layout_for_version(version) {
            Some(layout) if layout == CURRENT_MEMBER_FILE_LAYOUT => {}
            Some(_) => return Err(MemberFileError::EarlierVersion(version)),
            None => return Err(MemberFileError::UnsupportedVersion(version)),
        }
        let address_len: [u8; 4] = r.take(4)?.try_into().expect("four bytes");
        let address_len = usize::try_from(u32::from_le_bytes(address_len))
            .map_err(|_| MemberFileError::Truncated)?;
        let address = MultisigAddressPayload::from_canonical_bytes(r.take(address_len)?)?;
        let n = address.n_total();
        let expected = group_member_content_len(n);
        if bytes.len() != expected {
            return Err(MemberFileError::Length {
                n,
                expected,
                got: bytes.len(),
            });
        }
        let member_index = r.byte()?;
        let b = Zeroizing::new(r.field()?);
        let y_share = Zeroizing::new(r.field()?);
        let verification_shares = (0..address.n_total())
            .map(|_| r.field())
            .collect::<Result<Vec<_>, _>>()?;
        let mut kem_secret = || {
            HybridKemSecretKey::from_canonical_bytes(r.take(HYBRID_KEM_SECRET_LEN)?)
                .map_err(|_| MemberFileError::KemSecret)
        };
        let group_kem_secret = kem_secret()?;
        let member_kem_secret = kem_secret()?;
        let transport_secret = Zeroizing::new(r.field()?);
        let envelope_secret = MultisigEnvelopeSecret::from_bytes(Zeroizing::new(
            r.take(ENVELOPE_SECRET_LEN)?
                .try_into()
                .expect("ENVELOPE_SECRET_LEN bytes"),
        ));
        let claim_seed = MemberClaimSeed::from_bytes(Zeroizing::new(r.field()?));
        let envelope_public_keys = (0..address.n_total())
            .map(|member| {
                HybridPublicKey::from_canonical_bytes(r.take(HybridPublicKey::CANONICAL_LEN)?)
                    .map_err(|_| MemberFileError::EnvelopeKey { member })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let claim_anchors = (0..address.n_total())
            .map(|_| r.field().map(ClaimAnchor::from_wire_unverified))
            .collect::<Result<Vec<_>, _>>()?;
        MemberHandover::new(
            address,
            member_index,
            verification_shares,
            envelope_public_keys,
            claim_anchors,
            MemberSecrets {
                b,
                y_share,
                group_kem_secret,
                member_kem_secret,
                transport_secret,
                envelope_secret,
            },
        )?
        .bind_claim_seed(claim_seed)
    }
}

const _: () = assert!(MEMBER_CLAIM_SEED_LEN == FIELD_LEN && CLAIM_ANCHOR_LEN == FIELD_LEN);

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], MemberFileError> {
        if self.0.len() < n {
            return Err(MemberFileError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, MemberFileError> {
        Ok(self.take(1)?[0])
    }

    fn field(&mut self) -> Result<[u8; FIELD_LEN], MemberFileError> {
        Ok(self.take(FIELD_LEN)?.try_into().expect("FIELD_LEN bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use shekyl_address::multisig_address::HYBRID_KEM_PUBKEY_LEN;
    use shekyl_address::Network;
    use shekyl_crypto_pq::member_file_layout::{
        group_member_content_len_for, MemberFileLayout, MEMBER_FILE_LAYOUTS,
    };
    use shekyl_crypto_pq::multisig_envelope::mint_multisig_envelope_keypair;

    /// Every member's envelope keypair, as the dealer mints them.
    fn envelope_keys(n: u8) -> Vec<(HybridPublicKey, MultisigEnvelopeSecret)> {
        (0..n)
            .map(|_| mint_multisig_envelope_keypair(&mut OsRng).unwrap())
            .collect()
    }

    /// The test group's address, its group anchor framed over
    /// [`anchors`] as a dealer frames it.
    fn address(n: u8) -> MultisigAddressPayload {
        let (b, y) = ([0xB1; 32], [0x71; 32]);
        let group = group_anchor(Network::Testnet, &b, &y, 2, n, &anchors(n)).unwrap();
        MultisigAddressPayload::new(
            Network::Testnet,
            n,
            2,
            b,
            y,
            *group.as_bytes(),
            vec![0x40; HYBRID_KEM_PUBKEY_LEN],
            (0..n).map(|i| vec![i; HYBRID_KEM_PUBKEY_LEN]).collect(),
        )
        .unwrap()
    }

    /// Member `index`'s claim seed in every test group.
    fn claim_seed(index: u8) -> MemberClaimSeed {
        MemberClaimSeed::from_bytes(Zeroizing::new([0xC0 + index; 32]))
    }

    /// Every member's claim anchor, as the dealer collects them.
    fn anchors(n: u8) -> Vec<ClaimAnchor> {
        (0..n)
            .map(|i| {
                claim_seed(i)
                    .claim_public_keys(Network::Testnet)
                    .unwrap()
                    .anchor()
            })
            .collect()
    }

    fn secrets(envelope_secret: MultisigEnvelopeSecret) -> MemberSecrets {
        MemberSecrets {
            b: Zeroizing::new([0x0B; 32]),
            y_share: Zeroizing::new([0x0F; 32]),
            group_kem_secret: HybridKemSecretKey::from_canonical_bytes(
                &[0x6A; HYBRID_KEM_SECRET_LEN],
            )
            .unwrap(),
            member_kem_secret: HybridKemSecretKey::from_canonical_bytes(
                &[0x6B; HYBRID_KEM_SECRET_LEN],
            )
            .unwrap(),
            transport_secret: Zeroizing::new([0x5E; 32]),
            envelope_secret,
        }
    }

    /// The dealer's package for member `index`. It holds no claim seed.
    fn handover(
        n: u8,
        index: u8,
        list: Vec<ClaimAnchor>,
    ) -> Result<MemberHandover, MemberFileError> {
        let mut keys = envelope_keys(n);
        let publics = keys.iter().map(|(pk, _)| pk.clone()).collect();
        let (_, own) = keys.swap_remove(usize::from(index));
        MemberHandover::new(
            address(n),
            index,
            (0..n).map(|i| [0x50 + i; 32]).collect(),
            publics,
            list,
            secrets(own),
        )
    }

    /// Member `index`'s file in a new `n`-member group. The member binds
    /// its own seed after the dealer has built the handover.
    fn file(n: u8, index: u8) -> MemberFile {
        handover(n, index, anchors(n))
            .unwrap()
            .bind_claim_seed(claim_seed(index))
            .unwrap()
    }

    fn canonical(keys: &[HybridPublicKey]) -> Vec<Vec<u8>> {
        keys.iter()
            .map(|k| k.to_canonical_bytes().unwrap())
            .collect()
    }

    #[test]
    fn member_file_round_trips() {
        for (n, index) in [(2u8, 0u8), (3, 2), (5, 4)] {
            let original = file(n, index);
            let bytes = original.to_bytes();
            let read = MemberFile::from_bytes(&bytes).unwrap();
            assert_eq!(read.address(), original.address());
            assert_eq!(read.member_index(), index);
            assert_eq!(read.b(), original.b());
            assert_eq!(read.y_share(), original.y_share());
            assert_eq!(read.verification_shares(), original.verification_shares());
            for (read, original) in [
                (read.group_kem_secret(), original.group_kem_secret()),
                (read.member_kem_secret(), original.member_kem_secret()),
            ] {
                assert_eq!(
                    *read.to_canonical_bytes().unwrap(),
                    *original.to_canonical_bytes().unwrap()
                );
            }
            assert_eq!(read.transport_secret(), original.transport_secret());
            assert_eq!(
                read.envelope_secret().as_bytes(),
                original.envelope_secret().as_bytes()
            );
            assert_eq!(
                canonical(read.envelope_public_keys()),
                canonical(original.envelope_public_keys())
            );
            assert_eq!(
                read.claim_seed().as_bytes(),
                original.claim_seed().as_bytes()
            );
            assert_eq!(read.claim_anchors(), original.claim_anchors());
            assert_eq!(*read.to_bytes(), *bytes);
        }
    }

    /// The envelope's closed set of `0x04` lengths is this layout's length.
    #[test]
    fn a_member_file_is_the_length_the_envelope_admits() {
        use shekyl_address::multisig_address::{MAX_MULTISIG_PARTICIPANTS, MIN_MULTISIG_THRESHOLD};
        for n in MIN_MULTISIG_THRESHOLD..=MAX_MULTISIG_PARTICIPANTS {
            assert_eq!(file(n, 0).to_bytes().len(), group_member_content_len(n));
        }
    }

    #[test]
    fn a_damaged_member_file_is_refused_by_name() {
        let bytes = file(3, 1).to_bytes().to_vec();
        let mut magic = bytes.clone();
        magic[0] = b'X';
        assert_eq!(
            MemberFile::from_bytes(&magic).unwrap_err(),
            MemberFileError::Magic
        );
        // Every layout this build no longer writes is refused by its
        // version. A version byte Shekyl never wrote is unsupported.
        for layout in MEMBER_FILE_LAYOUTS {
            if layout == CURRENT_MEMBER_FILE_LAYOUT {
                continue;
            }
            let mut version = bytes.clone();
            version[4] = layout.version();
            assert_eq!(
                MemberFile::from_bytes(&version).unwrap_err(),
                MemberFileError::EarlierVersion(layout.version())
            );
        }
        for v in [0, 4, 0xFF] {
            let mut version = bytes.clone();
            version[4] = v;
            assert_eq!(
                MemberFile::from_bytes(&version).unwrap_err(),
                MemberFileError::UnsupportedVersion(v)
            );
        }
        let len = group_member_content_len(3);
        assert_eq!(
            MemberFile::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
            MemberFileError::Length {
                n: 3,
                expected: len,
                got: len - 1
            }
        );
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(
            MemberFile::from_bytes(&long).unwrap_err(),
            MemberFileError::Length {
                n: 3,
                expected: len,
                got: len + 1
            }
        );
        let index_at = 4 + 1 + 4 + MultisigAddressPayload::canonical_len_for(3);
        let mut index = bytes.clone();
        index[index_at] = 3;
        assert_eq!(
            MemberFile::from_bytes(&index).unwrap_err(),
            MemberFileError::MemberIndex { index: 3, n: 3 }
        );
        // The last envelope public key with its version byte edited.
        let mut key = bytes.clone();
        let last_key_at = key.len() - HybridPublicKey::CANONICAL_LEN - 3 * CLAIM_ANCHOR_LEN;
        key[last_key_at] ^= 0xFF;
        assert_eq!(
            MemberFile::from_bytes(&key).unwrap_err(),
            MemberFileError::EnvelopeKey { member: 2 }
        );
    }

    /// The dealer's list must hold `n` distinct keys, and the member's own
    /// secret must be the one behind its own slot.
    #[test]
    fn the_envelope_keys_are_checked_on_assembly() {
        let build = |publics: Vec<HybridPublicKey>, own: MultisigEnvelopeSecret| {
            MemberHandover::new(
                address(3),
                1,
                (0..3).map(|i| [0x50 + i; 32]).collect(),
                publics,
                anchors(3),
                secrets(own),
            )
            .err()
        };
        let mut keys = envelope_keys(3);
        let publics: Vec<_> = keys.iter().map(|(pk, _)| pk.clone()).collect();

        assert_eq!(
            build(publics[..2].to_vec(), keys.swap_remove(1).1),
            Some(MemberFileError::EnvelopeKeyCount {
                expected: 3,
                got: 2
            })
        );

        let keys = envelope_keys(3);
        let mut repeated: Vec<_> = keys.iter().map(|(pk, _)| pk.clone()).collect();
        repeated[2] = repeated[0].clone();
        let (_, own) = keys.into_iter().nth(1).unwrap();
        assert_eq!(
            build(repeated, own),
            Some(MemberFileError::DuplicateEnvelopeKeys)
        );

        // Member 1's file holding member 0's secret.
        let keys = envelope_keys(3);
        let publics: Vec<_> = keys.iter().map(|(pk, _)| pk.clone()).collect();
        let (_, someone_else) = keys.into_iter().next().unwrap();
        assert_eq!(
            build(publics, someone_else),
            Some(MemberFileError::EnvelopeKeyMismatch)
        );
    }

    /// The handover refuses a short or repeated anchor list, and a list the
    /// address's group anchor is not the frame of, before any seed is
    /// bound. Binding refuses a seed whose anchor is not this member's.
    #[test]
    fn the_claim_anchors_are_checked_on_assembly() {
        let build = |list: Vec<ClaimAnchor>, seed_of: u8| {
            handover(3, 1, list)
                .and_then(|prepared| prepared.bind_claim_seed(claim_seed(seed_of)))
                .err()
        };
        let prepared = handover(3, 1, anchors(3)).expect("the dealer builds without the seed");
        assert!(format!("{prepared:?}").contains("REDACTED"));
        assert_eq!(prepared.bind_claim_seed(claim_seed(1)).err(), None);
        assert_eq!(
            build(anchors(2), 1),
            Some(MemberFileError::ClaimAnchorCount {
                expected: 3,
                got: 2
            })
        );
        let mut repeated = anchors(3);
        repeated[2] = repeated[0];
        assert_eq!(
            build(repeated, 1),
            Some(MemberFileError::RepeatedClaimAnchor {
                first: 0,
                second: 2
            })
        );
        // Member 1's file holding member 0's claim seed.
        assert_eq!(
            build(anchors(3), 0),
            Some(MemberFileError::ClaimAnchorMismatch)
        );
        // The right seed, its anchor taken on another network: the list is
        // not the one the address's group anchor frames.
        let mut other_network = anchors(3);
        other_network[1] = claim_seed(1)
            .claim_public_keys(Network::Mainnet)
            .unwrap()
            .anchor();
        assert_eq!(
            build(other_network, 1),
            Some(MemberFileError::GroupAnchorMismatch)
        );
        // The members' anchors in another order frame another group anchor.
        let mut reordered = anchors(3);
        reordered.swap(0, 2);
        assert_eq!(
            build(reordered, 1),
            Some(MemberFileError::GroupAnchorMismatch)
        );
    }

    /// An address whose group anchor is not the frame of the members'
    /// anchors is refused, and the group anchor round-trips in the address's
    /// canonical bytes.
    #[test]
    fn the_address_group_anchor_is_the_members_frame() {
        let good = address(3);
        let bytes = good.to_canonical_bytes();
        let back = MultisigAddressPayload::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(back.group_anchor(), good.group_anchor());
        let mut altered = *good.group_anchor();
        altered[0] ^= 1;
        let wrong = MultisigAddressPayload::new(
            Network::Testnet,
            3,
            2,
            *good.b_group(),
            *good.y_group(),
            altered,
            good.group_kem_pubkey().to_vec(),
            good.hybrid_kem_pubkeys().to_vec(),
        )
        .unwrap();
        let mut keys = envelope_keys(3);
        let publics = keys.iter().map(|(pk, _)| pk.clone()).collect();
        let (_, own) = keys.swap_remove(1);
        assert_eq!(
            MemberHandover::new(
                wrong,
                1,
                (0..3).map(|i| [0x50 + i; 32]).collect(),
                publics,
                anchors(3),
                secrets(own),
            )
            .err(),
            Some(MemberFileError::GroupAnchorMismatch)
        );
    }

    /// A version-2 file as it was laid out (the current file without the
    /// claim seed and anchors) is refused by its version, not its length; a
    /// version-3 file of a length its layout does not fit is refused as
    /// malformed.
    #[test]
    fn an_earlier_file_is_refused_by_version_and_a_misfit_one_as_malformed() {
        let n = 3u8;
        let current = file(n, 1).to_bytes().to_vec();
        let anchors_at = current.len() - usize::from(n) * CLAIM_ANCHOR_LEN;
        let publics_at = anchors_at - usize::from(n) * HybridPublicKey::CANONICAL_LEN;
        let seed_at = publics_at - MEMBER_CLAIM_SEED_LEN;
        let mut v2 = current[..seed_at].to_vec();
        v2.extend_from_slice(&current[publics_at..anchors_at]);
        let envelope = MemberFileLayout::Envelope;
        v2[4] = envelope.version();
        assert_eq!(v2.len(), group_member_content_len_for(envelope, n));
        assert_eq!(
            MemberFile::from_bytes(&v2).unwrap_err(),
            MemberFileError::EarlierVersion(envelope.version())
        );
        // The same bytes marked version 3: they do not fit, and say so.
        let mut misfit = v2.clone();
        misfit[4] = MEMBER_FILE_VERSION;
        assert_eq!(
            MemberFile::from_bytes(&misfit).unwrap_err(),
            MemberFileError::Length {
                n,
                expected: group_member_content_len(n),
                got: v2.len()
            }
        );
        // Shorter than the version byte: nothing to read a version from.
        assert_eq!(
            MemberFile::from_bytes(&current[..4]).unwrap_err(),
            MemberFileError::Truncated
        );
    }

    /// A file whose own anchor or claim seed was altered on disk is refused:
    /// an altered anchor no longer frames to the address's group anchor.
    #[test]
    fn an_altered_claim_seed_or_anchor_is_refused_on_reading() {
        let bytes = file(3, 1).to_bytes().to_vec();
        let own_anchor_at = bytes.len() - 2 * CLAIM_ANCHOR_LEN;
        let mut anchor = bytes.clone();
        anchor[own_anchor_at] ^= 1;
        assert_eq!(
            MemberFile::from_bytes(&anchor).unwrap_err(),
            MemberFileError::GroupAnchorMismatch
        );
        let seed_at = bytes.len()
            - 3 * CLAIM_ANCHOR_LEN
            - 3 * HybridPublicKey::CANONICAL_LEN
            - MEMBER_CLAIM_SEED_LEN;
        let mut seed = bytes.clone();
        seed[seed_at] ^= 1;
        assert_eq!(
            MemberFile::from_bytes(&seed).unwrap_err(),
            MemberFileError::ClaimAnchorMismatch
        );
        let mut repeated = bytes.clone();
        let (head, tail) = repeated.split_at_mut(bytes.len() - CLAIM_ANCHOR_LEN);
        tail.copy_from_slice(&head[bytes.len() - 3 * CLAIM_ANCHOR_LEN..][..CLAIM_ANCHOR_LEN]);
        assert_eq!(
            MemberFile::from_bytes(&repeated).unwrap_err(),
            MemberFileError::RepeatedClaimAnchor {
                first: 0,
                second: 2
            }
        );
    }

    #[test]
    fn debug_prints_no_secret() {
        let shown = format!("{:?}", file(2, 0));
        assert!(shown.contains("REDACTED"));
        assert!(!shown.contains("11, 11"), "{shown}");
    }
}
