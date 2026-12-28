// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How a published `0x07` entry stands against the entry a key set derives.
//!
//! The entry is the leaf point `CM` then the record
//! ([`PQC_LEAF_POINT_LEN`],
//! [`PQC_LEAF_RECORD_LEN`](shekyl_crypto_pq::leaf_commitment::PQC_LEAF_RECORD_LEN)).
//! The point is what a spend signs for. The record binds the recipient's
//! claim anchor and the amount, and a claim after a break would need it
//! (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5). One policy reads it for every key
//! set the wallet scans: [`LeafPublication::unspendable`] and
//! [`LeafPublication::record_differs`].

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

    /// Why the output can never be spent, when it cannot
    /// (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5): no entry, or a point that is not
    /// this derivation's, since a spend signs for the point. A matching
    /// entry and a record that differs beside the derived point are
    /// spendable.
    #[must_use]
    pub fn unspendable(self) -> Option<UnspendableReason> {
        match self {
            Self::Matches | Self::RecordDiffers => None,
            Self::Absent => Some(UnspendableReason::PqcLeafEntryAbsent),
            Self::PointDiffers => Some(UnspendableReason::PqcLeafMismatch),
        }
    }

    /// The point is this derivation's and the record is not: the output is
    /// owned and spendable, and marked to be moved (§12.5).
    #[must_use]
    pub fn record_differs(self) -> bool {
        matches!(self, Self::RecordDiffers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three outcomes of §12.5: a matching entry is owned; no entry or
    /// another point is unspendable; another record beside the derived
    /// point is owned and marked to be moved, and is never a mismatch.
    #[test]
    fn each_publication_has_its_section_12_5_outcome() {
        let outcome = |p: LeafPublication| (p.unspendable(), p.record_differs());
        assert_eq!(outcome(LeafPublication::Matches), (None, false));
        assert_eq!(
            outcome(LeafPublication::Absent),
            (Some(UnspendableReason::PqcLeafEntryAbsent), false)
        );
        assert_eq!(
            outcome(LeafPublication::PointDiffers),
            (Some(UnspendableReason::PqcLeafMismatch), false)
        );
        assert_eq!(outcome(LeafPublication::RecordDiffers), (None, true));
    }
}
