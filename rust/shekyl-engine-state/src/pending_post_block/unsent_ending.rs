// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The endings [`super::PendingPostBlock::end_plan`] can write.
//!
//! A sent post is not one of them. It ends at its end date, and
//! [`super::PlanEnding::NeverLanded`] is the drain label that release
//! writes. Keeping that label out of this type means `end_plan` cannot
//! record a refused post as merely expired.

use super::{OutcomeKind, PlanEnding};

/// Why `end_plan` ended a stake that was never sent.
///
/// Not persisted. [`PlanEnding::NeverLanded`] is not in this set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsentEnding {
    /// [`PlanEnding::SpentElsewhere`].
    SpentElsewhere,
    /// [`PlanEnding::Withdrawn`].
    Withdrawn,
    /// [`PlanEnding::Unbondable`].
    Unbondable,
    /// [`PlanEnding::WaitedOut`].
    WaitedOut,
    /// [`PlanEnding::Unfunded`].
    Unfunded,
}

impl UnsentEnding {
    /// The persisted drain label and the outcome the owner is told.
    /// One match, so a new unsent reason names both.
    pub(crate) fn parts(self) -> (PlanEnding, OutcomeKind) {
        match self {
            Self::SpentElsewhere => (PlanEnding::SpentElsewhere, OutcomeKind::SpentElsewhere),
            Self::Withdrawn => (PlanEnding::Withdrawn, OutcomeKind::Withdrawn),
            Self::Unbondable => (PlanEnding::Unbondable, OutcomeKind::Unbondable),
            Self::WaitedOut => (PlanEnding::WaitedOut, OutcomeKind::WaitedOut),
            Self::Unfunded => (PlanEnding::Unfunded, OutcomeKind::Unfunded),
        }
    }
}
