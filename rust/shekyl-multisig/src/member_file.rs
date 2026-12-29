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
use shekyl_crypto_pq::account::SaltForKey;
use shekyl_crypto_pq::claim_key::{
    group_anchor, refuse_repeated_anchor, ClaimAnchor, GroupAnchorError, MemberClaimSeed,
    RepeatedAnchor, CLAIM_ANCHOR_LEN, MEMBER_CLAIM_SEED_LEN,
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
    transport_secret: SaltForKey<FIELD_LEN>,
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
    /// The group transport secret. The dealer derives it
    /// (`shekyl_crypto_pq::derivation::derive_group_transport_secret`) and
    /// passes it in; this file stores it and does not derive it.
    pub transport_secret: SaltForKey<FIELD_LEN>,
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
    transport_secret: SaltForKey<FIELD_LEN>,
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
        // `group_anchor` re-checks the size, the threshold, the count and
        // the repeats. A file this function did not produce is refused as
        // the same error those checks already return, never panicked.
        let framed = match group_anchor(
            address.network(),
            address.b_group(),
            address.y_group(),
            address.m_required(),
            n,
            &claim_anchors,
        ) {
            Ok(anchor) => anchor,
            Err(GroupAnchorError::MemberCount { n, got }) => {
                return Err(MemberFileError::ClaimAnchorCount { expected: n, got });
            }
            Err(GroupAnchorError::RepeatedAnchor { first, second }) => {
                return Err(MemberFileError::RepeatedClaimAnchor { first, second });
            }
            Err(
                err @ (GroupAnchorError::GroupSize { .. } | GroupAnchorError::Threshold { .. }),
            ) => {
                return Err(MemberFileError::Address(err.to_string()));
            }
        };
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
    pub fn transport_secret(&self) -> &SaltForKey<FIELD_LEN> {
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
        out.extend_from_slice(self.transport_secret.as_bytes());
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
        let transport_secret = SaltForKey::from_stored(&Zeroizing::new(r.field()?));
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
#[path = "member_file_tests.rs"]
mod tests;
