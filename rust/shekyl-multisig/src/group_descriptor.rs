// Copyright (c) 2025-2026, The Shekyl Foundation
// All rights reserved. BSD-3-Clause

//! Group descriptor: one file of a multisig group's public identity.
//!
//! It holds the threshold, the participants' public keys, the group KEM
//! public key, the address fingerprint and the members' claim anchors
//! (`PQ_OUTPUT_KEY_CUSTODY.md` §12.3), which a claim reveals to open the
//! group anchor. It does not hold a FROST share, a claim seed,
//! `b`, or a KEM secret. Those live in the member file (`member_file`),
//! and a wallet seed does not regenerate them. Restoring a member is that
//! file plus a rescan (`PQC_MULTISIG.md` §6.6, §8.4).

use serde::{Deserialize, Serialize};
use shekyl_address::multisig_address::{MAX_MULTISIG_PARTICIPANTS, MIN_MULTISIG_THRESHOLD};
use shekyl_crypto_pq::claim_key::{
    refuse_repeated_anchor, ClaimAnchor, RepeatedAnchor, CLAIM_ANCHOR_LEN,
};

/// Version 1: threshold, participant keys, and the address fingerprint.
pub const GROUP_DESCRIPTOR_VERSION_BASE: u8 = 1;
/// Version 2: adds the group KEM public key.
pub const GROUP_DESCRIPTOR_VERSION_GROUP_KEM: u8 = 2;
/// Version 3: adds the members' claim anchors. The version this module writes.
///
/// The three are one contiguous family. [`GroupDescriptor::from_json`] reads
/// the version before the rest of the schema: an earlier one is
/// [`GroupDescriptorError::EarlierVersion`], and a byte this family never
/// wrote is [`GroupDescriptorError::UnsupportedVersion`].
pub const GROUP_DESCRIPTOR_VERSION: u8 = 3;

const _: () = assert!(GROUP_DESCRIPTOR_VERSION_GROUP_KEM == GROUP_DESCRIPTOR_VERSION_BASE + 1);
const _: () = assert!(GROUP_DESCRIPTOR_VERSION == GROUP_DESCRIPTOR_VERSION_GROUP_KEM + 1);

/// The one field every descriptor version shares. Serde ignores the rest.
#[derive(Deserialize)]
struct VersionProbe {
    version: u8,
}

/// The group's public identity, in one file.
///
/// Importing one restores the public fields a wallet shows and compares.
/// Spending still needs that member's file: the share and the KEM secrets
/// are not in this file and are not derived from a seed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupDescriptor {
    pub version: u8,
    pub m_required: u8,
    pub n_total: u8,
    pub spend_auth_version: u8,
    pub participant_pubkeys: Vec<String>,
    /// The group's hybrid KEM public key (hex): the key a payer's `0x06`
    /// ciphertext goes to. Every member holds its secret. Absent reads as
    /// empty, so [`GroupDescriptor::from_json`] names it missing.
    #[serde(default)]
    pub group_kem_pubkey: String,
    /// The group's identity: the hex of `shekyl_address::address_fingerprint`
    /// over the group's `MultisigAddressPayload`. This is the single group
    /// identifier — it replaces the former opaque `group_id: String`, which was
    /// carried but never produced by anything (the synthesis: one value, one
    /// producer, independently derivable by every participant from the address).
    /// Absent reads as empty, so [`GroupDescriptor::from_json`] names it missing.
    #[serde(default)]
    pub address_fingerprint: String,
    /// Each member's claim anchor (hex), in member order: the anchor over
    /// the claim keys the member generated and sent the dealer
    /// (`OKC-Q3` (i)). Public. Absent reads as empty, so
    /// [`GroupDescriptor::from_json`] refuses it as a count mismatch.
    #[serde(default)]
    pub claim_anchors: Vec<String>,
    pub created_at: u64,
    pub notes: Option<String>,
}

impl GroupDescriptor {
    pub fn new(
        m_required: u8,
        n_total: u8,
        spend_auth_version: u8,
        participant_pubkeys: Vec<String>,
        group_kem_pubkey: String,
        address_fingerprint: String,
        claim_anchors: &[ClaimAnchor],
    ) -> Result<Self, GroupDescriptorError> {
        let desc = Self {
            version: GROUP_DESCRIPTOR_VERSION,
            m_required,
            n_total,
            spend_auth_version,
            participant_pubkeys,
            group_kem_pubkey,
            address_fingerprint,
            claim_anchors: claim_anchors.iter().map(claim_anchor_hex).collect(),
            created_at: 0,
            notes: None,
        };
        desc.check()?;
        Ok(desc)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(json: &str) -> Result<Self, GroupDescriptorError> {
        let parse_failed = |e: serde_json::Error| GroupDescriptorError::ParseFailed(e.to_string());
        let VersionProbe { version } = serde_json::from_str(json).map_err(parse_failed)?;
        if (GROUP_DESCRIPTOR_VERSION_BASE..GROUP_DESCRIPTOR_VERSION).contains(&version) {
            return Err(GroupDescriptorError::EarlierVersion(version));
        }
        if version != GROUP_DESCRIPTOR_VERSION {
            return Err(GroupDescriptorError::UnsupportedVersion(version));
        }
        let desc: Self = serde_json::from_str(json).map_err(parse_failed)?;
        desc.check()?;
        Ok(desc)
    }

    /// The checks a descriptor must pass to be written or read: a group
    /// this codebase can form, and `n` distinct claim anchors.
    fn check(&self) -> Result<(), GroupDescriptorError> {
        if !(MIN_MULTISIG_THRESHOLD..=MAX_MULTISIG_PARTICIPANTS).contains(&self.n_total) {
            return Err(GroupDescriptorError::GroupSize { n: self.n_total });
        }
        if !(MIN_MULTISIG_THRESHOLD..=self.n_total).contains(&self.m_required) {
            return Err(GroupDescriptorError::InvalidThreshold {
                m: self.m_required,
                n: self.n_total,
            });
        }
        if self.participant_pubkeys.len() != usize::from(self.n_total) {
            return Err(GroupDescriptorError::PubkeyCountMismatch {
                expected: self.n_total,
                // Diagnostic-only field on an error we are already returning;
                // saturate rather than widen the error type (house telemetry
                // idiom). n_total is u8, so any real mismatch is representable.
                got: u8::try_from(self.participant_pubkeys.len()).unwrap_or(u8::MAX),
            });
        }
        if self.group_kem_pubkey.is_empty() {
            return Err(GroupDescriptorError::MissingGroupKemPubkey);
        }
        if self.address_fingerprint.is_empty() {
            return Err(GroupDescriptorError::MissingFingerprint);
        }
        self.claim_anchors()?;
        Ok(())
    }

    /// The members' claim anchors, in member order: `n_total` of them, each
    /// 64 lowercase hex digits, no two the same (§12.3).
    ///
    /// # Errors
    ///
    /// [`GroupDescriptorError::ClaimAnchorCountMismatch`],
    /// [`GroupDescriptorError::BadClaimAnchor`] or
    /// [`GroupDescriptorError::RepeatedClaimAnchor`].
    pub fn claim_anchors(&self) -> Result<Vec<ClaimAnchor>, GroupDescriptorError> {
        if self.claim_anchors.len() != usize::from(self.n_total) {
            return Err(GroupDescriptorError::ClaimAnchorCountMismatch {
                expected: self.n_total,
                got: self.claim_anchors.len(),
            });
        }
        let anchors = self
            .claim_anchors
            .iter()
            .enumerate()
            .map(|(member, text)| {
                claim_anchor_from_hex(text).ok_or(GroupDescriptorError::BadClaimAnchor { member })
            })
            .collect::<Result<Vec<_>, _>>()?;
        refuse_repeated_anchor(&anchors).map_err(|RepeatedAnchor { first, second }| {
            GroupDescriptorError::RepeatedClaimAnchor { first, second }
        })?;
        Ok(anchors)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GroupDescriptorError {
    /// A descriptor of an earlier layout. Version 1 had no group KEM key,
    /// version 2 no claim anchors. Pre-genesis it is refused, not migrated.
    #[error(
        "group descriptor version {0} is from an earlier Shekyl version; this one reads version {current}",
        current = GROUP_DESCRIPTOR_VERSION
    )]
    EarlierVersion(u8),
    #[error("unsupported descriptor version: {0}")]
    UnsupportedVersion(u8),
    #[error(
        "group size {n} is outside {min}..={max}",
        min = MIN_MULTISIG_THRESHOLD,
        max = MAX_MULTISIG_PARTICIPANTS
    )]
    GroupSize {
        /// The group's size.
        n: u8,
    },
    #[error("failed to parse descriptor: {0}")]
    ParseFailed(String),
    #[error("invalid threshold: m={m} must be {min}..=n={n}", min = MIN_MULTISIG_THRESHOLD)]
    InvalidThreshold { m: u8, n: u8 },
    #[error("pubkey count mismatch: expected {expected}, got {got}")]
    PubkeyCountMismatch { expected: u8, got: u8 },
    #[error("group_kem_pubkey is required")]
    MissingGroupKemPubkey,
    #[error("address_fingerprint is required")]
    MissingFingerprint,
    #[error("claim anchor count mismatch: expected {expected}, got {got}")]
    ClaimAnchorCountMismatch { expected: u8, got: usize },
    #[error("member {member}'s claim anchor is not 64 lowercase hex digits")]
    BadClaimAnchor { member: usize },
    /// Two members' anchors are the same, which would let one member's
    /// claim keys count twice toward the threshold.
    #[error("members {first} and {second} have the same claim anchor")]
    RepeatedClaimAnchor { first: usize, second: usize },
}

/// The anchor's one spelling in a descriptor: 64 lowercase hex digits.
fn claim_anchor_hex(anchor: &ClaimAnchor) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(CLAIM_ANCHOR_LEN * 2);
    for byte in anchor.as_bytes() {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Lowercase hex of [`CLAIM_ANCHOR_LEN`] bytes. Uppercase is a second
/// spelling and is refused.
fn claim_anchor_from_hex(text: &str) -> Option<ClaimAnchor> {
    let digits = text.as_bytes();
    if digits.len() != 2 * CLAIM_ANCHOR_LEN {
        return None;
    }
    let mut out = [0u8; CLAIM_ANCHOR_LEN];
    for (byte, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        let hi = hex_digit(pair[0])?;
        let lo = hex_digit(pair[1])?;
        *byte = (hi << 4) | lo;
    }
    Some(ClaimAnchor::from_wire_unverified(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(member: u8) -> ClaimAnchor {
        ClaimAnchor::from_wire_unverified([0xa0 + member; 32])
    }

    fn make_test_descriptor() -> GroupDescriptor {
        GroupDescriptor {
            version: GROUP_DESCRIPTOR_VERSION,
            m_required: 2,
            n_total: 3,
            spend_auth_version: 2,
            participant_pubkeys: vec!["pk1".into(), "pk2".into(), "pk3".into()],
            group_kem_pubkey: "gk".into(),
            address_fingerprint: "deadbeef".into(),
            claim_anchors: (0..3).map(|i| claim_anchor_hex(&anchor(i))).collect(),
            created_at: 1713000000,
            notes: Some("Test group".into()),
        }
    }

    #[test]
    fn json_roundtrip() {
        let desc = make_test_descriptor();
        let json = desc.to_json().unwrap();
        let parsed = GroupDescriptor::from_json(&json).unwrap();
        assert_eq!(parsed.address_fingerprint, desc.address_fingerprint);
        assert_eq!(parsed.m_required, 2);
        assert_eq!(parsed.n_total, 3);
        assert_eq!(parsed.participant_pubkeys.len(), 3);
    }

    #[test]
    fn rejects_wrong_version() {
        let mut desc = make_test_descriptor();
        desc.version = 99;
        let json = serde_json::to_string(&desc).unwrap();
        assert!(matches!(
            GroupDescriptor::from_json(&json),
            Err(GroupDescriptorError::UnsupportedVersion(99))
        ));
    }

    #[test]
    fn rejects_invalid_threshold() {
        // Above n, and R-11's 1-of-N.
        for m in [5, 1] {
            let mut desc = make_test_descriptor();
            desc.m_required = m;
            let json = serde_json::to_string(&desc).unwrap();
            assert!(matches!(
                GroupDescriptor::from_json(&json),
                Err(GroupDescriptorError::InvalidThreshold { m: got, .. }) if got == m
            ));
        }
    }

    #[test]
    fn rejects_pubkey_count_mismatch() {
        let mut desc = make_test_descriptor();
        desc.participant_pubkeys = vec!["pk1".into(), "pk2".into()];
        let json = serde_json::to_string(&desc).unwrap();
        assert!(matches!(
            GroupDescriptor::from_json(&json),
            Err(GroupDescriptorError::PubkeyCountMismatch { .. })
        ));
    }

    /// The descriptor as JSON with `field` removed and `version` set.
    fn json_without(field: &str, version: u8) -> String {
        let mut value = serde_json::to_value(make_test_descriptor()).unwrap();
        let object = value.as_object_mut().unwrap();
        assert!(object.remove(field).is_some(), "no field {field}");
        object.insert("version".into(), version.into());
        value.to_string()
    }

    #[test]
    fn a_version_1_file_is_refused_by_its_version() {
        assert!(matches!(
            GroupDescriptor::from_json(&json_without(
                "group_kem_pubkey",
                GROUP_DESCRIPTOR_VERSION_BASE
            )),
            Err(GroupDescriptorError::EarlierVersion(
                GROUP_DESCRIPTOR_VERSION_BASE
            ))
        ));
        assert!(matches!(
            GroupDescriptor::from_json(&json_without(
                "claim_anchors",
                GROUP_DESCRIPTOR_VERSION_GROUP_KEM
            )),
            Err(GroupDescriptorError::EarlierVersion(
                GROUP_DESCRIPTOR_VERSION_GROUP_KEM
            ))
        ));
        for version in [0u8, GROUP_DESCRIPTOR_VERSION + 1] {
            let json = format!(r#"{{"version": {version}}}"#);
            assert!(matches!(
                GroupDescriptor::from_json(&json),
                Err(GroupDescriptorError::UnsupportedVersion(v)) if v == version
            ));
        }
    }

    #[test]
    fn a_file_without_a_version_does_not_parse() {
        let mut value = serde_json::to_value(make_test_descriptor()).unwrap();
        value.as_object_mut().unwrap().remove("version");
        assert!(matches!(
            GroupDescriptor::from_json(&value.to_string()),
            Err(GroupDescriptorError::ParseFailed(_))
        ));
    }

    #[test]
    fn rejects_a_missing_group_kem_pubkey() {
        assert!(matches!(
            GroupDescriptor::from_json(&json_without("group_kem_pubkey", GROUP_DESCRIPTOR_VERSION)),
            Err(GroupDescriptorError::MissingGroupKemPubkey)
        ));
        let mut desc = make_test_descriptor();
        desc.group_kem_pubkey = String::new();
        let json = serde_json::to_string(&desc).unwrap();
        assert!(matches!(
            GroupDescriptor::from_json(&json),
            Err(GroupDescriptorError::MissingGroupKemPubkey)
        ));
    }

    #[test]
    fn rejects_an_absent_address_fingerprint() {
        assert!(matches!(
            GroupDescriptor::from_json(&json_without(
                "address_fingerprint",
                GROUP_DESCRIPTOR_VERSION
            )),
            Err(GroupDescriptorError::MissingFingerprint)
        ));
    }

    #[test]
    fn rejects_empty_address_fingerprint() {
        let mut desc = make_test_descriptor();
        desc.address_fingerprint = String::new();
        let json = serde_json::to_string(&desc).unwrap();
        assert!(matches!(
            GroupDescriptor::from_json(&json),
            Err(GroupDescriptorError::MissingFingerprint)
        ));
    }

    #[test]
    fn the_claim_anchors_round_trip_in_member_order() {
        let anchors = [anchor(0), anchor(1), anchor(2)];
        let desc = GroupDescriptor::new(
            2,
            3,
            2,
            vec!["pk1".into(), "pk2".into(), "pk3".into()],
            "gk".into(),
            "deadbeef".into(),
            &anchors,
        )
        .unwrap();
        let parsed = GroupDescriptor::from_json(&desc.to_json().unwrap()).unwrap();
        assert_eq!(parsed.claim_anchors().unwrap(), anchors);
    }

    #[test]
    fn rejects_absent_or_miscounted_claim_anchors() {
        assert!(matches!(
            GroupDescriptor::from_json(&json_without("claim_anchors", GROUP_DESCRIPTOR_VERSION)),
            Err(GroupDescriptorError::ClaimAnchorCountMismatch {
                expected: 3,
                got: 0
            })
        ));
        let mut desc = make_test_descriptor();
        desc.claim_anchors.pop();
        assert!(matches!(
            GroupDescriptor::from_json(&desc.to_json().unwrap()),
            Err(GroupDescriptorError::ClaimAnchorCountMismatch {
                expected: 3,
                got: 2
            })
        ));
    }

    #[test]
    fn rejects_a_claim_anchor_that_is_not_64_lowercase_hex_digits() {
        let mut desc = make_test_descriptor();
        desc.claim_anchors[1] = "zz".repeat(32);
        assert!(matches!(
            GroupDescriptor::from_json(&desc.to_json().unwrap()),
            Err(GroupDescriptorError::BadClaimAnchor { member: 1 })
        ));
        desc.claim_anchors[1] = claim_anchor_hex(&anchor(1)).to_uppercase();
        assert!(
            matches!(
                GroupDescriptor::from_json(&desc.to_json().unwrap()),
                Err(GroupDescriptorError::BadClaimAnchor { member: 1 })
            ),
            "uppercase is a second spelling"
        );
    }

    #[test]
    fn new_refuses_a_repeated_anchor_and_a_group_this_codebase_does_not_form() {
        let repeated = [anchor(0), anchor(1), anchor(0)];
        assert!(matches!(
            GroupDescriptor::new(
                2,
                3,
                2,
                vec!["pk1".into(), "pk2".into(), "pk3".into()],
                "gk".into(),
                "deadbeef".into(),
                &repeated,
            ),
            Err(GroupDescriptorError::RepeatedClaimAnchor {
                first: 0,
                second: 2
            })
        ));
        assert!(matches!(
            GroupDescriptor::new(
                1,
                1,
                2,
                vec!["pk".into()],
                "gk".into(),
                "ab".into(),
                &[anchor(0)]
            ),
            Err(GroupDescriptorError::GroupSize { n: 1 })
        ));
    }

    #[test]
    fn rejects_a_repeated_claim_anchor() {
        let mut desc = make_test_descriptor();
        desc.claim_anchors[2] = desc.claim_anchors[0].clone();
        assert!(matches!(
            GroupDescriptor::from_json(&desc.to_json().unwrap()),
            Err(GroupDescriptorError::RepeatedClaimAnchor {
                first: 0,
                second: 2
            })
        ));
    }
}
