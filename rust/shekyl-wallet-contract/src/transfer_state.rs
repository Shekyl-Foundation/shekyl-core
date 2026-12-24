// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The contract's transfer state, the one map from the send journal's
//! lifecycle onto it, and the inclusion height its confirmed arm carries.

use serde::{Deserialize, Serialize};
use shekyl_engine_state::SendState;
use shekyl_types::BlockHeight;

/// Transfer confirmation state (OpenAPI `Transfer.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransferState {
    /// Network-exposed spend awaiting confirmation (or still unsettled).
    Pending,
    /// Confirmed on chain, unspent (receive) or observed spent-on-chain (send).
    Confirmed,
    /// Spent (receive-side output consumed).
    Spent,
    /// Received but unspendable (INCOMING only; `PL-D3`,
    /// `FCMP_SPEND_LINKABILITY.md` §6.2): the sender's transaction
    /// published a `tx_extra` `0x07` leaf entry that does not open to this
    /// wallet's derivation for the output, so the chain leaf can never be
    /// proven by this wallet. The money is on chain and the row names the
    /// sender's transaction (`tx_hash`); it is excluded from every
    /// spendable balance (rule 82: a failure mode is first-class, not a
    /// log line). `unspendable_reason` names which check failed.
    Unspendable,
    /// Terminal failure: daemon refused the dispatch; the tx never mined
    /// (OUTGOING journal `TerminalRejected` only — rule 82 failed-send history).
    Failed,
    /// The send ended without reaching the chain, on evidence: the
    /// network refused its bytes when they were offered again, another
    /// transaction spent one of its coins, or its end date passed. The
    /// input locks are released (OUTGOING journal `PresumedDead` only).
    ///
    /// Distinct from [`Self::Pending`] because the wallet has stopped
    /// waiting — reporting PENDING would contradict the balance the
    /// same wallet reports — and distinct from [`Self::Failed`] because
    /// no daemon refused the dispatch: a late confirmation still flips
    /// this row to CONFIRMED (rule 82).
    Dropped,
    /// The user abandoned the send (`abandon_tx`; OUTGOING journal
    /// `Abandoned` only).
    ///
    /// Distinct from [`Self::Dropped`] because the release came from
    /// user intent, not confirmed-absent evidence — the carried input
    /// locks may still be held until the watchdog resolves — and, as
    /// with DROPPED, a late confirmation still flips this row to
    /// CONFIRMED loudly rather than staying wrong (rule 82 / P3-4).
    Abandoned,
    /// The wallet stopped watching the send and holds no evidence whether
    /// it was mined: its ledger holds none of the coins the send spent
    /// (OUTGOING journal `OutOfView` only; Rick, 2026-12-23).
    ///
    /// Distinct from [`Self::Dropped`], which is evidence the send did
    /// not reach the chain. A user who reads "dropped" here and sends
    /// again may pay the recipient twice, so the words for this state say
    /// to ask the recipient first. A confirmation the scan later sees
    /// flips this row to CONFIRMED.
    Unwatched,
}

impl TransferState {
    /// OpenAPI / JSON-RPC wire string (`SCREAMING_SNAKE_CASE`). Single
    /// owner of that vocabulary so error data and `get_transfers` never
    /// diverge.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Confirmed => "CONFIRMED",
            Self::Spent => "SPENT",
            Self::Unspendable => "UNSPENDABLE",
            Self::Failed => "FAILED",
            Self::Dropped => "DROPPED",
            Self::Abandoned => "ABANDONED",
            Self::Unwatched => "UNWATCHED",
        }
    }
}

impl std::fmt::Display for TransferState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Map journal lifecycle onto the OpenAPI `TransferState` enum.
///
/// Every arm is a distinct user-facing situation; none collapses into
/// another, because each collapse is a different lie (rule 82):
///
/// - `Dispatched` → `PENDING` (in flight; the wallet is still waiting).
/// - `Confirmed` → `CONFIRMED` (refresh observed the spend on chain).
/// - `TerminalRejected` → `FAILED` (daemon refused; never mined — never
///   collapse into `CONFIRMED`).
/// - `PresumedDead` → `DROPPED` (evidence that the send cannot confirm
///   released the input locks — never collapse into `PENDING`, which
///   would say the wallet is still waiting while the same wallet reports
///   those funds spendable again).
/// - `Abandoned` → `ABANDONED` (user-authored give-up, P3-4 — never
///   collapse into `DROPPED`, whose release claim is evidence-backed;
///   an abandoned send's input locks may still be held).
/// - `OutOfView { .. }` → `UNWATCHED`, whichever state the send returns
///   to (the wallet cannot see the send's coins — never collapse into
///   `DROPPED`, which says the send did not reach the chain; this one
///   may have, and an abandoned origin is the same situation until the
///   coins return).
///
/// This is the **single owner** of the journal → wire state map: the error
/// mapping and the RPC server's history filters call here rather than
/// re-listing the arms.
#[must_use]
pub fn outgoing_transfer_state_of(state: SendState) -> TransferState {
    match state {
        SendState::Dispatched => TransferState::Pending,
        SendState::Confirmed { .. } => TransferState::Confirmed,
        SendState::TerminalRejected => TransferState::Failed,
        SendState::PresumedDead => TransferState::Dropped,
        SendState::Abandoned => TransferState::Abandoned,
        SendState::OutOfView { .. } => TransferState::Unwatched,
    }
}

/// Inclusion height of a send, or `None` when it is not on chain.
///
/// Only a refresh-observed [`SendState::Confirmed`] yields a height. The
/// journal also records the height the wallet had synced to when it
/// dispatched, and that is a local counter, not an inclusion height:
/// projecting it would put a plausible block number beside a send that
/// was never mined, and would make the projected height move backwards
/// when a reorg flips a confirmed row back to [`SendState::Dispatched`].
///
/// This is the single owner of that fact, beside
/// [`outgoing_transfer_state_of`]. A surface that shows a send's height
/// calls here rather than matching [`SendState`] again.
#[must_use]
pub fn outgoing_block_height(state: SendState) -> Option<BlockHeight> {
    match state {
        SendState::Confirmed { height } => Some(height),
        SendState::Dispatched
        | SendState::TerminalRejected
        | SendState::PresumedDead
        | SendState::Abandoned
        | SendState::OutOfView { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use shekyl_engine_state::WatchOrigin;

    use super::*;

    #[test]
    fn inclusion_height_is_only_a_confirmed_send() {
        let height = BlockHeight::from_raw(99);
        assert_eq!(
            outgoing_block_height(SendState::Confirmed { height }),
            Some(height)
        );
        for state in [
            SendState::Dispatched,
            SendState::TerminalRejected,
            SendState::PresumedDead,
            SendState::Abandoned,
            SendState::OutOfView {
                origin: WatchOrigin::Dispatched,
            },
            SendState::OutOfView {
                origin: WatchOrigin::Abandoned,
            },
        ] {
            assert_eq!(outgoing_block_height(state), None, "{state:?}");
        }
    }
}
