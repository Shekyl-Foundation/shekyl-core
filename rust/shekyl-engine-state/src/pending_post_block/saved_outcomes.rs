// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`StakingOutcomes`]: what `.wallet.outcomes` holds (WR-Q2, with the file's
//! lifetime ruled 2026-12-19).
//!
//! The endings sit in their own file because they outlive the records they
//! are about. Nothing in it is money or work in progress, so a wallet that
//! cannot read it opens and stakes as if it held none.

use serde::{Deserialize, Serialize};

use super::StakingOutcome;
use crate::error::WalletLedgerError;

/// Schema version of the endings file. **v2** (2026-12-27): a persona's id
/// is framed under the network's name (`archival-p-id-v2`), so the id each
/// ending names is another value in the same layout; a v1 file is refused.
/// Pre-genesis: refuse, don't migrate.
pub const STAKING_OUTCOMES_VERSION: u32 = 2;

/// The file's name in a version refusal.
pub const STAKING_OUTCOMES_BLOCK: &str = "staking_outcomes";

/// How staking records ended. A `(kind, persona)` has one entry, except
/// `spent-elsewhere`: that integrity signal stays when a later seal or a
/// later ending of the same pair is written, and only an acknowledgement
/// removes it. The two can therefore sit side by side.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct StakingOutcomes {
    version: u32,
    outcomes: Vec<StakingOutcome>,
}

impl std::fmt::Debug for StakingOutcomes {
    /// Redacted as [`StakingOutcome`] is, the count with it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StakingOutcomes")
            .field("version", &self.version)
            .field("outcomes", &"<redacted outcomes>")
            .finish()
    }
}

impl StakingOutcomes {
    pub(super) fn of(outcomes: Vec<StakingOutcome>) -> Self {
        Self {
            version: STAKING_OUTCOMES_VERSION,
            outcomes,
        }
    }

    /// No ending to report.
    #[must_use]
    pub fn none() -> Self {
        Self::of(Vec::new())
    }

    /// Whether there is no ending, so the file is not needed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.outcomes.is_empty()
    }

    pub(super) fn into_vec(self) -> Vec<StakingOutcome> {
        self.outcomes
    }

    /// Serialize to postcard bytes, the inner half of the seal.
    ///
    /// # Errors
    ///
    /// [`WalletLedgerError`] if the encoder fails.
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, WalletLedgerError> {
        postcard::to_allocvec(self).map_err(Into::into)
    }

    /// Deserialize from [`Self::to_postcard_bytes`] output, the version
    /// checked before the body is decoded.
    ///
    /// # Errors
    ///
    /// [`WalletLedgerError`]: another version's file, or bytes that do not
    /// decode.
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, WalletLedgerError> {
        crate::version_gate::gate_leading_version(
            bytes,
            STAKING_OUTCOMES_BLOCK,
            STAKING_OUTCOMES_VERSION,
        )?;
        Ok(postcard::from_bytes(bytes)?)
    }
}
