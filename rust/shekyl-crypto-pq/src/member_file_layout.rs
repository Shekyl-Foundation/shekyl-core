// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The member file's layouts, and the one length of each.
//!
//! Shekyl has written three layouts. The current one carries the member's
//! claim seed and every member's claim anchor. The two earlier ones are
//! still named, so a keys file of that exact length reaches the member-file
//! decoder and is refused by its version. The wallet envelope admits a
//! group member's content only at one of these lengths
//! ([`member_file_length_is_admitted`]). The formula lives here because the
//! envelope and the member file both need it, and the member-file crate
//! depends on this one.
//!
//! A new layout is a variant, one arm of [`MemberFileLayout::version`], and
//! one arm of [`group_member_content_len_for`]. [`MEMBER_FILE_LAYOUTS`] is
//! what the envelope admits, oldest first, and
//! [`CURRENT_MEMBER_FILE_LAYOUT`] is the one this build writes.

use shekyl_address::multisig_address::MultisigAddressPayload;

use crate::kem::HYBRID_KEM_SECRET_LEN;
use crate::multisig::{MAX_MULTISIG_PARTICIPANTS, MIN_MULTISIG_THRESHOLD};
use crate::multisig_envelope::ENVELOPE_SECRET_LEN;
use crate::signature::HybridPublicKey;

/// Magic, the version byte, and the address payload's length.
const PREFIX_LEN: usize = 4 + 1 + 4;
/// A scalar, a point, the transport secret, the claim seed, or one claim anchor.
const FIELD_LEN: usize = 32;

/// A member-file layout Shekyl has written. The variants are a family:
/// each one adds a tail to [`MemberFileLayout::Base`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberFileLayout {
    /// Version 1. No envelope keys.
    Base,
    /// Version 2. Adds the envelope secret and every member's envelope public key.
    Envelope,
    /// Version 3. Adds the member's claim seed and every member's claim anchor.
    Claim,
}

/// Every layout Shekyl has written, oldest first. The envelope's closed set.
pub const MEMBER_FILE_LAYOUTS: [MemberFileLayout; 3] = [
    MemberFileLayout::Base,
    MemberFileLayout::Envelope,
    MemberFileLayout::Claim,
];

/// The layout this build writes.
pub const CURRENT_MEMBER_FILE_LAYOUT: MemberFileLayout = MemberFileLayout::Claim;

impl MemberFileLayout {
    /// The version byte at the front of a file of this layout.
    ///
    /// The bytes are contiguous from 1. [`layout_for_version`] is the
    /// inverse, so the two cannot name different versions.
    #[must_use]
    pub const fn version(self) -> u8 {
        match self {
            Self::Base => 1,
            Self::Envelope => 2,
            Self::Claim => 3,
        }
    }
}

/// The layout whose version byte is `version`. `None` for a byte Shekyl
/// never wrote.
#[must_use]
pub fn layout_for_version(version: u8) -> Option<MemberFileLayout> {
    MEMBER_FILE_LAYOUTS
        .into_iter()
        .find(|layout| layout.version() == version)
}

/// Bytes the envelope layout adds to [`MemberFileLayout::Base`]: the
/// envelope secret and one envelope public key per member.
const fn envelope_tail(n_members: usize) -> usize {
    ENVELOPE_SECRET_LEN + HybridPublicKey::CANONICAL_LEN * n_members
}

/// Bytes the claim layout adds to the envelope layout: the member's claim
/// seed and one claim anchor per member.
const fn claim_tail(n_members: usize) -> usize {
    FIELD_LEN + FIELD_LEN * n_members
}

/// The version-1 body: the fixed prefix, the address, the index, `b`, the
/// `y` share, a verification share per member, both KEM secrets, and the
/// transport secret.
const fn base_len(n_total: u8) -> usize {
    let n_members = n_total as usize;
    PREFIX_LEN
        + MultisigAddressPayload::canonical_len_for(n_total)
        + 1
        + FIELD_LEN * (3 + n_members)
        + 2 * HYBRID_KEM_SECRET_LEN
}

/// The exact length of `layout` for an `n_total`-member group.
#[must_use]
pub const fn group_member_content_len_for(layout: MemberFileLayout, n_total: u8) -> usize {
    let n_members = n_total as usize;
    let base = base_len(n_total);
    match layout {
        MemberFileLayout::Base => base,
        MemberFileLayout::Envelope => base + envelope_tail(n_members),
        MemberFileLayout::Claim => base + envelope_tail(n_members) + claim_tail(n_members),
    }
}

/// The length of the layout this build writes.
#[must_use]
pub const fn group_member_content_len(n_total: u8) -> usize {
    group_member_content_len_for(CURRENT_MEMBER_FILE_LAYOUT, n_total)
}

/// Whether `len` is the length of some layout Shekyl has written, for a
/// group of [`MIN_MULTISIG_THRESHOLD`] to [`MAX_MULTISIG_PARTICIPANTS`]
/// members. The wallet envelope admits a group member's content exactly
/// when this is true.
#[must_use]
pub fn member_file_length_is_admitted(len: usize) -> bool {
    (MIN_MULTISIG_THRESHOLD..=MAX_MULTISIG_PARTICIPANTS).any(|n_total| {
        MEMBER_FILE_LAYOUTS
            .into_iter()
            .any(|layout| group_member_content_len_for(layout, n_total) == len)
    })
}

// `cap_content_len` is a `u16`: the largest group's current file must fit.
const _: () = assert!(group_member_content_len(MAX_MULTISIG_PARTICIPANTS) <= u16::MAX as usize);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_bytes_are_one_contiguous_family() {
        let versions: Vec<u8> = MEMBER_FILE_LAYOUTS
            .iter()
            .map(|layout| layout.version())
            .collect();
        let contiguous: Vec<u8> = (1..=u8::try_from(versions.len()).unwrap()).collect();
        assert_eq!(versions, contiguous);
        assert!(MEMBER_FILE_LAYOUTS.contains(&CURRENT_MEMBER_FILE_LAYOUT));
        for layout in MEMBER_FILE_LAYOUTS {
            assert_eq!(layout_for_version(layout.version()), Some(layout));
        }
        assert_eq!(layout_for_version(0), None);
        assert_eq!(
            layout_for_version(CURRENT_MEMBER_FILE_LAYOUT.version() + 1),
            None
        );
    }

    #[test]
    fn each_layout_adds_only_its_own_tail_and_only_those_lengths_are_admitted() {
        for n_total in MIN_MULTISIG_THRESHOLD..=MAX_MULTISIG_PARTICIPANTS {
            let n_members = usize::from(n_total);
            let base = group_member_content_len_for(MemberFileLayout::Base, n_total);
            let envelope = group_member_content_len_for(MemberFileLayout::Envelope, n_total);
            let claim = group_member_content_len_for(MemberFileLayout::Claim, n_total);
            assert_eq!(envelope - base, super::envelope_tail(n_members));
            assert_eq!(claim - envelope, super::claim_tail(n_members));
            assert_eq!(claim, group_member_content_len(n_total));
            for layout in MEMBER_FILE_LAYOUTS {
                let len = group_member_content_len_for(layout, n_total);
                assert!(member_file_length_is_admitted(len));
                assert!(
                    !member_file_length_is_admitted(len - 1),
                    "{layout:?} {n_total}"
                );
                assert!(
                    !member_file_length_is_admitted(len + 1),
                    "{layout:?} {n_total}"
                );
            }
        }
        assert!(!member_file_length_is_admitted(0));
        assert!(!member_file_length_is_admitted(super::PREFIX_LEN));
    }
}
