// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The fates of plans' funding sends (`STAKE_LIFECYCLE.md` §5.4 `D3`).
//!
//! A persona at `P1` asks what became of its funding's send, from the send
//! journal the ledger owner keeps (`SINGLE_STAKE_ENTRY.md` SV-Q2). The owner
//! asks only for a funding whose submit is not running: a running submit's
//! funding has no journal row yet, and its settlement (`F3`) is its fate. So
//! a send missing from the journal is judged, never waited for.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::FundingFate;
use shekyl_types::{PSlot, TxHash};

use super::super::ledger_owner::{LedgerHandle, LedgerStopped};
use super::super::stake_lifecycle::FundingFateSeen;

/// The fate of each send in `sends`, by the slot whose plan it funds. A send
/// the journal answers nothing for is left out.
pub(crate) async fn funding_fates(
    ledger: &LedgerHandle,
    sends: &[(PSlot, TxHash)],
) -> Result<BTreeMap<PSlot, FundingFateSeen>, LedgerStopped> {
    let txs: BTreeSet<TxHash> = sends.iter().map(|(_, tx)| *tx).collect();
    let fates = ledger.funding_fates(txs, true).await?;
    Ok(sends
        .iter()
        .filter_map(|(slot, tx)| fates.get(tx).map(|fate| (*slot, seen(*fate))))
        .collect())
}

/// The owner's reading of a journal fate.
fn seen(fate: FundingFate) -> FundingFateSeen {
    match fate {
        FundingFate::Pending => FundingFateSeen::Pending,
        FundingFate::Landed { .. } => FundingFateSeen::Landed,
        FundingFate::Unfunded => FundingFateSeen::Unfunded,
    }
}
