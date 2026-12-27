// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An output's commitment as the wallet keeps it: the point the chain holds
//! and the amount the scan recovered, without the mask that opens it.
//!
//! The mask is a secret of the output's, derived with the others from the
//! output's shared secret. The scan derives it, forms the point, and keeps
//! neither: a spend derives it again, in the key owner, from the output's
//! secrets (`OWNERSHIP_ROUND.md` `OW-R5` package 3; Rick, 2026-12-25). So
//! no ledger row, scan reply or wallet file holds a mask.

use serde::{Deserialize, Serialize};
use shekyl_curve_primitives::Commitment;
use shekyl_units::AtomicUnits;
use zeroize::Zeroize;

/// An output's commitment point, compressed, and the amount it commits to.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, postcard_schema::Schema, Zeroize)]
pub struct OutputCommitment {
    /// The commitment point, compressed: public, as the chain holds it.
    point: [u8; 32],
    /// The amount, in atomic units.
    amount: u64,
}

impl OutputCommitment {
    /// The commitment `opening` opens: its point, and its amount. The mask
    /// is not kept.
    #[must_use]
    pub fn of(opening: &Commitment) -> Self {
        Self {
            point: opening.calculate().compress().to_bytes(),
            amount: opening.amount,
        }
    }

    /// A commitment read back from `point` and `amount`, as a writer of
    /// [`Self::point`] and [`Self::amount`] wrote it.
    #[must_use]
    pub const fn from_parts(point: [u8; 32], amount: u64) -> Self {
        Self { point, amount }
    }

    /// The commitment point, compressed.
    #[must_use]
    pub const fn point(&self) -> [u8; 32] {
        self.point
    }

    /// The amount committed to.
    #[must_use]
    pub const fn amount(&self) -> AtomicUnits {
        AtomicUnits::from_raw(self.amount)
    }
}

/// The point only: an amount is the wallet's own to show.
impl core::fmt::Debug for OutputCommitment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OutputCommitment")
            .field("point", &hex::encode(self.point))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::Scalar;

    /// The kept commitment is the opening's point and amount, and two
    /// masks for one amount keep two points: the point is the mask's.
    #[test]
    fn the_point_is_the_opening_s_and_the_mask_is_not_kept() {
        let opening = Commitment::new(Scalar::from(7u64), 1_000);
        let kept = OutputCommitment::of(&opening);
        assert_eq!(kept.point(), opening.calculate().compress().to_bytes());
        assert_eq!(kept.amount(), AtomicUnits::from_raw(1_000));
        assert_ne!(
            OutputCommitment::of(&Commitment::new(Scalar::from(8u64), 1_000)).point(),
            kept.point()
        );
    }
}
