// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How a published `0x07` entry stands against the entry a key set derives.
//!
//! The entry is the leaf point `CM` then the record
//! ([`PQC_LEAF_POINT_LEN`](shekyl_crypto_pq::leaf_commitment::PQC_LEAF_POINT_LEN),
//! [`PQC_LEAF_RECORD_LEN`](shekyl_crypto_pq::leaf_commitment::PQC_LEAF_RECORD_LEN)).
//! The point is what a spend signs for. The record is what an exit output's
//! registered hash leaves out (`REGISTERED_EXIT_OUTPUTS.md` `REO-Q3`).
//! This type is that fact. Whether the output can be spent is a policy of
//! the key set that read it, applied by the caller:
//! [`LeafPublication::own_keys_reason`] for the wallet's own keys, and the
//! exit-key scan's match for a slot's exit keys.

use shekyl_crypto_pq::leaf_commitment::{PQC_LEAF_ENTRY_LEN, PQC_LEAF_POINT_LEN};
use shekyl_engine_state::UnspendableReason;
use subtle::ConstantTimeEq;

/// How the published `0x07` entry stands against one key set's derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafPublication {
    /// The published entry is this derivation.
    Matches,
    /// The transaction carries no `0x07` entry at this output's index.
    Absent,
    /// The point matches. The record does not.
    RecordDiffers,
    /// The point is not this derivation's point.
    PointDiffers,
}

impl LeafPublication {
    /// Classify `published` against `derived`.
    ///
    /// Both compares are constant time: `derived` is a function of secret
    /// scan material, so a variable-time compare would leak where the
    /// bytes differ. The branch on the result is the classification.
    pub(crate) fn of(
        derived: &[u8; PQC_LEAF_ENTRY_LEN],
        published: Option<&[u8; PQC_LEAF_ENTRY_LEN]>,
    ) -> Self {
        let Some(published) = published else {
            return Self::Absent;
        };
        if bool::from(published.ct_eq(derived)) {
            return Self::Matches;
        }
        let point_matches =
            bool::from(published[..PQC_LEAF_POINT_LEN].ct_eq(&derived[..PQC_LEAF_POINT_LEN]));
        if point_matches {
            Self::RecordDiffers
        } else {
            Self::PointDiffers
        }
    }

    /// The wallet's own keys (`PL-D3` §6.2). Any published entry that is
    /// not this derivation keeps the output, and the output is never spent.
    /// A record that differs and a point that differs are the same refusal:
    /// the own-keys scan checks the whole entry.
    #[must_use]
    pub fn own_keys_reason(self) -> Option<UnspendableReason> {
        match self {
            Self::Matches => None,
            Self::Absent => Some(UnspendableReason::PqcLeafEntryAbsent),
            Self::RecordDiffers | Self::PointDiffers => Some(UnspendableReason::PqcLeafMismatch),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The own-keys policy is one match. A record that differs is the same
    /// refusal as a point that differs; only a matching entry is spendable.
    #[test]
    fn own_keys_spend_a_matching_entry_and_refuse_every_other_publication() {
        assert_eq!(LeafPublication::Matches.own_keys_reason(), None);
        assert_eq!(
            LeafPublication::Absent.own_keys_reason(),
            Some(UnspendableReason::PqcLeafEntryAbsent)
        );
        assert_eq!(
            LeafPublication::RecordDiffers.own_keys_reason(),
            Some(UnspendableReason::PqcLeafMismatch)
        );
        assert_eq!(
            LeafPublication::PointDiffers.own_keys_reason(),
            Some(UnspendableReason::PqcLeafMismatch)
        );
    }
}
