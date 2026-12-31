// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The seed-epoch levers the daemon judges in their rows' terms
//! (`DAEMON_CONFIG_CUTOVER.md` §4.2, §6). The settlement rows are judged and
//! armed by their owner, `shekyl_archival_retention::ScheduleLevers`, which
//! `shekyl-wallet-rpc` shares.
//!
//! The seed-epoch rows (`dev-pow-seed-epoch-blocks`,
//! `dev-pow-seed-epoch-lag`) are judged and not armed: the Rust validator
//! pins the epoch constants (`shekyl-chain-rules`, CEN-D3) and reads no
//! lever, and the C++ seed-height export that read the recorded pair went
//! with the remnant (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §3). The rows keep
//! their refusals so the grammar's contract holds until they are ruled.

use shekyl_difficulty::{SEEDHASH_EPOCH_BLOCKS, SEEDHASH_EPOCH_LAG};

/// Why the daemon's seed-epoch rows were refused. Each arm names the row
/// it is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedEpochRefusal {
    /// `dev-pow-seed-epoch-blocks` is not a power of two in range.
    Blocks(String),
    /// `dev-pow-seed-epoch-lag` is not a power of two at most the lag.
    Lag(String),
}

impl SeedEpochRefusal {
    /// The option the refusal is about.
    #[must_use]
    pub const fn row(&self) -> Option<&'static str> {
        match self {
            Self::Blocks(_) => Some("dev-pow-seed-epoch-blocks"),
            Self::Lag(_) => Some("dev-pow-seed-epoch-lag"),
        }
    }

    /// The rule the diagnostic prints.
    #[must_use]
    pub fn rule(&self) -> &str {
        match self {
            Self::Blocks(rule) | Self::Lag(rule) => rule,
        }
    }
}

impl std::fmt::Display for SeedEpochRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.rule())
    }
}

impl std::error::Error for SeedEpochRefusal {}

/// The schedule the daemon's seed-epoch rows name, or the row's refusal.
/// Pure. `None` is the mainnet value.
///
/// # Errors
/// [`SeedEpochRefusal::Blocks`] when the length is not a power of two in
/// `2..=SEEDHASH_EPOCH_BLOCKS`, [`SeedEpochRefusal::Lag`] when the lag is
/// not a power of two at most `SEEDHASH_EPOCH_LAG`.
pub fn check_seed_epoch(
    blocks: Option<u64>,
    lag: Option<u64>,
) -> Result<(u64, u64), SeedEpochRefusal> {
    let blocks = match blocks {
        Some(b) if (2..=SEEDHASH_EPOCH_BLOCKS).contains(&b) && b.is_power_of_two() => b,
        Some(_) => {
            return Err(SeedEpochRefusal::Blocks(format!(
                "a power of two from 2 to {SEEDHASH_EPOCH_BLOCKS}"
            )))
        }
        None => SEEDHASH_EPOCH_BLOCKS,
    };
    let lag = match lag {
        Some(l) if l <= SEEDHASH_EPOCH_LAG && l.is_power_of_two() => l,
        Some(_) => {
            return Err(SeedEpochRefusal::Lag(format!(
                "a power of two at most {SEEDHASH_EPOCH_LAG}"
            )))
        }
        None => SEEDHASH_EPOCH_LAG,
    };
    Ok((blocks, lag))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seed-epoch rows are judged in their own terms: a length that is
    /// not a power of two in range names its row, a lag above the pin
    /// names its, and unset is the mainnet pair.
    #[test]
    fn the_seed_epoch_rows_are_refused_in_their_terms_and_unset_is_the_pin() {
        let e = check_seed_epoch(Some(3), None).unwrap_err();
        assert!(matches!(e, SeedEpochRefusal::Blocks(_)));
        assert_eq!(e.row(), Some("dev-pow-seed-epoch-blocks"));
        assert_eq!(
            e.rule(),
            format!("a power of two from 2 to {SEEDHASH_EPOCH_BLOCKS}")
        );
        let e = check_seed_epoch(None, Some(SEEDHASH_EPOCH_LAG * 2)).unwrap_err();
        assert!(matches!(e, SeedEpochRefusal::Lag(_)));
        assert_eq!(e.row(), Some("dev-pow-seed-epoch-lag"));
        assert_eq!(
            check_seed_epoch(None, None),
            Ok((SEEDHASH_EPOCH_BLOCKS, SEEDHASH_EPOCH_LAG))
        );
        assert_eq!(check_seed_epoch(Some(16), Some(4)), Ok((16, 4)));
    }
}
