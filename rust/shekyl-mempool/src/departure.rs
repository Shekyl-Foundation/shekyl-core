// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Why a transaction left the pool (shekyl-dev #46; Rick, 2026-12-23).
//!
//! Every departure the owner reports carries its reason, so the one place
//! that tells the operator can count them. A node's log at `info` holds a
//! count per reason. A mined transaction is the pool's ordinary leaving and
//! is not counted.
//!
//! The node logs no transaction hashes, at any level: a log that named them
//! would be a record of which transactions this node held, those in their
//! stem phase included, and when each left. A send's fate is read from the
//! wallet's send journal.
//!
//! The pool keeps no record of what it dropped, and the RPC says nothing
//! more about a transaction it no longer holds. A send whose reference block
//! is too old to be mined is ended by the wallet itself, once its chain is
//! past the reference height plus `REFERENCE_BLOCK_MAX_AGE` (WR-Q3).

use core::fmt;

use shekyl_chain_rules::{CenRow, PolicyRow};

use crate::door::Judged;
use crate::evict::Evicted;
use crate::reconcile::Removed;

/// Why a transaction left the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Departure {
    /// A block holds it.
    Mined,
    /// CEN-I11: its reference block is now older than consensus allows
    /// (`REFERENCE_BLOCK_MAX_AGE`), so no block can include it.
    ReferenceAge,
    /// CEN-I7: a block spent one of its inputs.
    InputSpent,
    /// CEN-M3: its fee is below the relay floor at the new tip.
    BelowFeeFloor,
    /// Another consensus row refused it at the new tip.
    Consensus(CenRow),
    /// Another admission-policy row refused it at the new tip.
    Policy(PolicyRow),
    /// CEN-M10: refused against the parent of the block being built.
    TemplateRefused,
    /// CEN-M10: the pool was over its weight limit, and the cheapest per
    /// weight left first.
    OverWeight,
    /// CEN-M10: the pool was full, and a transaction paying more per weight
    /// took its place.
    MadeRoom,
    /// The host's administrator flushed it.
    Flushed,
}

impl Departure {
    /// Why a reconcile at the tip removed an entry. `None` for a removal the
    /// door admitted, which a reconcile never makes.
    #[must_use]
    pub const fn of_removed(removed: &Removed) -> Option<Self> {
        Some(match removed {
            Removed::Mined => Self::Mined,
            Removed::Refused(Judged::Chain(refused) | Judged::Stateless(refused)) => {
                match refused.rule {
                    CenRow::I11 => Self::ReferenceAge,
                    CenRow::I7 => Self::InputSpent,
                    rule => Self::Consensus(rule),
                }
            }
            Removed::Refused(Judged::Policy(refused)) => match refused.rule {
                PolicyRow::M3 => Self::BelowFeeFloor,
                rule => Self::Policy(rule),
            },
            Removed::Refused(Judged::Admitted { .. }) => return None,
        })
    }

    /// Why an eviction removed an entry.
    #[must_use]
    pub const fn of_evicted(evicted: Evicted) -> Self {
        match evicted {
            Evicted::Refused => Self::TemplateRefused,
            Evicted::OverWeight => Self::OverWeight,
            Evicted::Flushed => Self::Flushed,
        }
    }

    /// Whether the operator is told of it: every departure but a mined one.
    #[must_use]
    pub const fn is_dropped(self) -> bool {
        !matches!(self, Self::Mined)
    }
}

impl fmt::Display for Departure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mined => f.write_str("mined"),
            Self::ReferenceAge => f.write_str("expired by reference age"),
            Self::InputSpent => f.write_str("an input spent by a block"),
            Self::BelowFeeFloor => f.write_str("below the fee floor"),
            Self::Consensus(rule) => write!(f, "refused by {}", rule.as_str()),
            Self::Policy(rule) => write!(f, "refused by admission policy {}", rule.as_str()),
            Self::TemplateRefused => f.write_str("refused against the template's parent"),
            Self::OverWeight => f.write_str("over the pool's weight limit"),
            Self::MadeRoom => f.write_str("made room for a better-paying transaction"),
            Self::Flushed => f.write_str("flushed by the administrator"),
        }
    }
}

/// The dropped departures counted by reason, in the order each reason
/// first appears: "expired by reference age: 3, below the fee floor: 1".
/// `None` when nothing was dropped.
#[must_use]
pub fn tally(departures: impl IntoIterator<Item = Departure>) -> Option<String> {
    let mut counts: Vec<(Departure, usize)> = Vec::new();
    for departure in departures.into_iter().filter(|d| d.is_dropped()) {
        match counts.iter_mut().find(|(seen, _)| *seen == departure) {
            Some((_, count)) => *count += 1,
            None => counts.push((departure, 1)),
        }
    }
    (!counts.is_empty()).then(|| {
        counts
            .iter()
            .map(|(departure, count)| format!("{departure}: {count}"))
            .collect::<Vec<_>>()
            .join(", ")
    })
}

#[cfg(test)]
#[path = "departure_tests.rs"]
mod tests;
