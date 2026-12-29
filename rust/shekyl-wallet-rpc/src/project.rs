// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Domain → OpenAPI projections (accounting facts only; no secrets).

use shekyl_engine_core::engine::{HeldSend, WatchdogAlarmReason};
use shekyl_engine_core::BalanceView;
use shekyl_engine_core::PendingTx;
use shekyl_engine_core::RefreshSummary;
use shekyl_engine_core::{SubmitOutcome, SubmitReceipt};
use shekyl_engine_state::{
    DisputeReason, InFlightSpendLocks, OutputStanding, ReceiveAttribution, ReceivedOutput,
    SendRecord,
};
use shekyl_types::{BlockHeight, ChainCount, TxHash};
use shekyl_units::AtomicUnits;

use crate::error::WalletRpcError;
use crate::types::{
    BuildPendingTxResult, DisputeReasonWord, GetBalanceResult, ReceiveAttributionKind,
    ReceiveAttributionView, RefreshResult, RescanBlockchainResult, ShardAlarmCauseView,
    ShardAlarmResult, ShardAlarmView, ShardCheckView, ShardRefillView, SubmitPendingTxResult,
    SubmitVerdictView, TransferDirection, TransferState, TransferView, TxAlarmCause, TxAlarmView,
};
use shekyl_wallet_contract::wire_words::UnspendableReasonWord;

/// Serialize the engine's one-glance balance ([`BalanceView`]) as the
/// contract's `get_balance` result. Pure wire shaping: the ledger's legs,
/// how the bonded legs sum, and what an unreadable staking seal does to the
/// staking fields are decided by [`shekyl_engine_core::StakeFacade::balance_view`],
/// once, for every consumer. This function spells the decimal strings and
/// carries the engine's absence onto the wire as absence.
pub fn get_balance_result(view: &BalanceView) -> GetBalanceResult {
    let legs = &view.legs;
    GetBalanceResult {
        balance: legs.balance().into(),
        spendable: legs.spendable.into(),
        syncing: legs.syncing.into(),
        incoming: legs.incoming.into(),
        incoming_wait: legs.incoming_wait.map(shekyl_types::BlockCount::to_raw),
        outgoing: legs.outgoing.into(),
        unspendable: legs.unspendable.into(),
        staked: view.staking.map(|s| s.staked.into()),
        claimable_rewards: view.staking.map(|s| s.claimable_rewards.into()),
    }
}

/// Stable transfer id: `{tx_hash_hex}:{internal_output_index}`.
///
/// The grammar's parser lives in `shekyl-wallet-contract` (re-exported
/// below) so the RPC server and the desktop wallet accept the same
/// strings. This function is what that parser accepts.
pub fn transfer_id(td: &ReceivedOutput) -> String {
    format!("{}:{}", td.tx_hash, td.internal_output_index)
}

pub use shekyl_wallet_contract::transfer_id::{
    parse_lookup_id, parse_transfer_id, TransferLookupId, LOOKUP_ID_GRAMMAR,
};

/// Confirmation / spend state of a ledger row.
///
/// Shared by [`transfer_view`] and the `get_transfers` filter so both agree on
/// how a row maps to [`TransferState`] without re-projecting the whole row.
/// `spend_locks` is the journal-derived lock map (PR-SJ-1b): a locked,
/// unspent receive row is a spend in flight, so it reads `pending`.
pub fn transfer_state(td: &ReceivedOutput, spend_locks: &InFlightSpendLocks) -> TransferState {
    // The list has no horizon: confirmed is on chain, spendable or not.
    // The standing's precedence is the classifier's, so an unspendable row
    // is never CONFIRMED (PL-D3 §6.2).
    match td.standing(spend_locks) {
        OutputStanding::Spent => TransferState::Spent,
        OutputStanding::Unspendable => TransferState::Unspendable,
        OutputStanding::InFlight => TransferState::Pending,
        OutputStanding::OnChain => TransferState::Confirmed,
    }
}

/// Wire string for a row's received-but-unspendable reason
/// (`TransferView::unspendable_reason`); `None` for a spendable row.
pub fn unspendable_reason_word(td: &ReceivedOutput) -> Option<UnspendableReasonWord> {
    td.unspendable().map(UnspendableReasonWord::from)
}

/// Project ledger receive-attribution to the RPC view (no cleartext labels).
pub fn attribution_view(attr: &ReceiveAttribution) -> ReceiveAttributionView {
    match attr {
        ReceiveAttribution::Unattributed => ReceiveAttributionView {
            kind: ReceiveAttributionKind::Unattributed,
            request_id: None,
            echoed_label_hash: None,
            dispute_reason: None,
        },
        ReceiveAttribution::Matched(id) => ReceiveAttributionView {
            kind: ReceiveAttributionKind::Matched,
            request_id: Some(id.as_u64().to_string()),
            echoed_label_hash: None,
            dispute_reason: None,
        },
        ReceiveAttribution::LabelUnknown { echoed_label_hash } => ReceiveAttributionView {
            kind: ReceiveAttributionKind::LabelUnknown,
            request_id: None,
            echoed_label_hash: Some(hex::encode(echoed_label_hash)),
            dispute_reason: None,
        },
        ReceiveAttribution::ManualMatch(id) => ReceiveAttributionView {
            kind: ReceiveAttributionKind::ManualMatch,
            request_id: Some(id.as_u64().to_string()),
            echoed_label_hash: None,
            dispute_reason: None,
        },
        ReceiveAttribution::Disputed { reason } => ReceiveAttributionView {
            kind: ReceiveAttributionKind::Disputed,
            request_id: None,
            echoed_label_hash: None,
            dispute_reason: Some(dispute_reason_word(reason)),
        },
    }
}

fn dispute_reason_word(reason: &DisputeReason) -> DisputeReasonWord {
    match reason {
        DisputeReason::WrongLabel => DisputeReasonWord::WrongLabel,
        DisputeReason::WrongAmount => DisputeReasonWord::WrongAmount,
        DisputeReason::Other(_) => DisputeReasonWord::Other,
    }
}

/// Whether a ledger row matches an optional attribution filter.
pub fn attribution_matches(
    attr: &ReceiveAttribution,
    filter: crate::types::ReceiveAttributionFilter,
) -> bool {
    use crate::types::ReceiveAttributionFilter as F;
    matches!(
        (filter, attr),
        (F::Unattributed, ReceiveAttribution::Unattributed)
            | (F::Matched, ReceiveAttribution::Matched(_))
            | (F::LabelUnknown, ReceiveAttribution::LabelUnknown { .. })
            | (F::ManualMatch, ReceiveAttribution::ManualMatch(_))
            | (F::Disputed, ReceiveAttribution::Disputed { .. })
    )
}

/// Project a ledger transfer to the RPC view (no key material).
/// `spend_locks` is the journal-derived lock map (PR-SJ-1b).
/// `tx_notes` is the per-txid annotation map (SJ-DQ-7); looked up here so
/// every call site shares the same projection.
pub fn transfer_view(
    td: &ReceivedOutput,
    spend_locks: &InFlightSpendLocks,
    tx_notes: &std::collections::BTreeMap<[u8; 32], String>,
) -> TransferView {
    TransferView {
        id: transfer_id(td),
        // Ledger rows are receive-side outputs, so this projection is
        // always INCOMING; outgoing history is projected from the send
        // journal (`outgoing_transfer_view`).
        direction: TransferDirection::Incoming,
        tx_hash: td.tx_hash.to_string(),
        amount: td.amount.into(),
        fee: AtomicUnits::ZERO.into(),
        // Ledger rows are scanner-observed, so they are always mined.
        block_height: Some(i64::try_from(td.block_height.to_raw()).unwrap_or(i64::MAX)),
        state: transfer_state(td, spend_locks),
        spent_height: td
            .spent_height
            .map(|h| i64::try_from(h.to_raw()).unwrap_or(i64::MAX)),
        unspendable_reason: unspendable_reason_word(td),
        // Receive-side row, so attribution is always meaningful here.
        attribution: Some(attribution_view(&td.receive_attribution)),
        // Per-txid note (SJ-DQ-7); shared across both directions of a txid.
        note: tx_notes.get(&td.tx_hash.to_bytes()).cloned(),
    }
}

/// Txid-keyed id for an OUTGOING journal row (SJ-DQ-7 / PR-SJ-2).
pub fn outgoing_transfer_id(txid: &TxHash) -> String {
    txid.to_string()
}

/// Inclusion height of a send, as the raw count the wire encodes, or
/// `None` when the send is not on chain.
///
/// Which states have a height is
/// [`shekyl_wallet_contract::outgoing_block_height`]. This is that height
/// as the `u64` OpenAPI encodes as int64.
#[must_use]
pub fn outgoing_block_height(row: &SendRecord) -> Option<u64> {
    shekyl_wallet_contract::outgoing_block_height(row.state).map(BlockHeight::to_raw)
}

/// The journal → wire state map, single-owned by the contract crate.
pub use shekyl_wallet_contract::outgoing_transfer_state_of;

/// Convenience: [`outgoing_transfer_state_of`] for a full journal row.
#[must_use]
pub fn outgoing_transfer_state(row: &SendRecord) -> TransferState {
    outgoing_transfer_state_of(row.state)
}

/// Project a send-journal row as an OUTGOING `TransferView` (PR-SJ-2).
///
/// Fails rather than panics when the row's recipient amounts do not sum
/// (`SendRecord::sent_amount`): this runs on the read path, and the
/// workspace builds with `panic = "abort"`, so a panic here would take
/// the wallet-rpc process down on a history query.
pub fn outgoing_transfer_view(
    txid: &TxHash,
    row: &SendRecord,
    tx_notes: &std::collections::BTreeMap<[u8; 32], String>,
) -> Result<TransferView, WalletRpcError> {
    let sent = row.sent_amount().ok_or_else(|| {
        WalletRpcError::InternalError(format!(
            "send journal row {txid} has recipient amounts that do not sum"
        ))
    })?;
    Ok(TransferView {
        id: outgoing_transfer_id(txid),
        direction: TransferDirection::Outgoing,
        tx_hash: txid.to_string(),
        amount: AtomicUnits::from_raw(sent).into(),
        fee: AtomicUnits::from_raw(row.fee).into(),
        // Crate-wide height projection idiom: OpenAPI heights are int64.
        block_height: outgoing_block_height(row).map(|h| i64::try_from(h).unwrap_or(i64::MAX)),
        state: outgoing_transfer_state(row),
        spent_height: None,
        // OUTGOING rows are never received-but-unspendable.
        unspendable_reason: None,
        // Receive attribution is documented "Present on INCOMING rows
        // only" — a send has no receive side to attribute.
        attribution: None,
        // Per-txid note (SJ-DQ-7); shared across both directions of a txid.
        note: tx_notes.get(&txid.to_bytes()).cloned(),
    })
}

/// The wallet's height on the wire: `wallet_height` (`get_height`,
/// `get_wallet_info`, and `-29228`'s data) and `synced_height` (`refresh`,
/// `rescan_blockchain`). It is the engine's
/// [`Engine::wallet_position`](shekyl_engine_core::Engine::wallet_position),
/// the one number the catch-up gate counts: the blocks scanned, or the
/// birthday floor while that is higher. A chain count like
/// `daemon_height`, so a synced wallet reports its daemon's number.
pub fn wallet_height(position: ChainCount) -> Result<i64, WalletRpcError> {
    i64::try_from(position.to_raw()).map_err(|_| {
        WalletRpcError::InternalError("the wallet's position names no wire height".into())
    })
}

/// Project [`RefreshSummary`] + post-refresh [`wallet_height`] to OpenAPI.
pub fn refresh_result(summary: &RefreshSummary, synced_height: i64) -> RefreshResult {
    RefreshResult {
        blocks_processed: i64::try_from(summary.blocks_processed).unwrap_or(i64::MAX),
        transfers_detected: i64::try_from(summary.transfers_detected).unwrap_or(i64::MAX),
        synced_height,
        reorg_fork_height: summary
            .reorg
            .as_ref()
            .map(|r| i64::try_from(r.fork_height.to_raw()).unwrap_or(i64::MAX)),
    }
}

/// Project a rescan summary — OpenAPI omits `reorg_fork_height`.
pub fn rescan_result(summary: &RefreshSummary, synced_height: i64) -> RescanBlockchainResult {
    RescanBlockchainResult {
        blocks_processed: i64::try_from(summary.blocks_processed).unwrap_or(i64::MAX),
        transfers_detected: i64::try_from(summary.transfers_detected).unwrap_or(i64::MAX),
        synced_height,
    }
}

/// Project the Engine's identity-bearing [`SubmitOutcome`] to OpenAPI
/// `SubmitPendingTxResult` — the projection that makes the contract's
/// `already-in-pool` / `already-in-chain` verdicts reachable
/// (`docs/FOLLOWUPS.md` "Phase 4b: `submit_pending_tx` verdict is
/// flattened to `accepted`", closed with this projection).
///
/// `confirmed_height` is **verdict-scoped**: present iff
/// `already-in-chain`, carrying the daemon-claimed confirming height.
/// The claim is untrusted display metadata (`DAEMON_SUBMIT_VERDICT.md`
/// §7.2 rider) — refresh remains the settlement authority, and the
/// field exists only on `SubmitPendingTxResult` (structurally — no
/// refresh-populated view shares it), so a client cannot mistake it
/// for a refresh-observed confirmation.
///
/// `verdict_saved` is the receipt's (A19): `false` when the send stands
/// but saving what its verdict changed failed.
pub fn submit_pending_tx_result(receipt: &SubmitReceipt) -> SubmitPendingTxResult {
    let outcome = &receipt.outcome;
    let tx_hash = outcome.hash().to_string();
    let verdict_saved = receipt.verdict_saved;
    match outcome {
        SubmitOutcome::Accepted { .. } => SubmitPendingTxResult {
            tx_hash,
            verdict_saved,
            verdict: SubmitVerdictView::Accepted,
            confirmed_height: None,
        },
        SubmitOutcome::AlreadyInPool { .. } => SubmitPendingTxResult {
            tx_hash,
            verdict_saved,
            verdict: SubmitVerdictView::AlreadyInPool,
            confirmed_height: None,
        },
        SubmitOutcome::Queued { .. } => SubmitPendingTxResult {
            tx_hash,
            verdict_saved,
            verdict: SubmitVerdictView::Queued,
            confirmed_height: None,
        },
        SubmitOutcome::AlreadyInChain { height, .. } => SubmitPendingTxResult {
            tx_hash,
            verdict_saved,
            verdict: SubmitVerdictView::AlreadyInChain,
            confirmed_height: Some(i64::try_from(*height).unwrap_or(i64::MAX)),
        },
    }
}

/// Project the body store's report to `shard_alarm`'s result.
pub fn shard_alarm_result(report: &shekyl_engine_core::ShardAlarmReport) -> ShardAlarmResult {
    ShardAlarmResult {
        last_check: report.last_check.map(|check| ShardCheckView {
            height: check.height,
            shards: check.shards,
        }),
        alarms: report.alarms.iter().map(shard_alarm_view).collect(),
    }
}

/// Project one shard alarm to `shard_alarm`'s element. Exhaustive, so a
/// new cause or refill outcome cannot reach the wire unnamed.
pub fn shard_alarm_view(alarm: &shekyl_engine_core::ShardAlarm) -> ShardAlarmView {
    use shekyl_engine_core::{ShardAlarmCause as C, ShardRefill as F};
    ShardAlarmView {
        shard: alarm.shard,
        alarm: match alarm.alarm {
            C::Missing => ShardAlarmCauseView::Missing,
            C::Corrupt => ShardAlarmCauseView::Corrupt,
        },
        refill: match alarm.refill {
            F::Pending => ShardRefillView::Pending,
            F::Refilled => ShardRefillView::Refilled,
            F::Unheld => ShardRefillView::Unheld,
            F::Failed => ShardRefillView::Failed,
        },
    }
}

/// Project one held send to `tx_alarm`'s element. The one mapping from the
/// engine's alarm reasons to the contract's keywords; exhaustive, so a new
/// reason cannot reach the wire unnamed.
pub fn tx_alarm_view(send: &HeldSend) -> TxAlarmView {
    let alarm = match send.alarm {
        WatchdogAlarmReason::DispatchedBeforeThisSession => TxAlarmCause::EarlierSession,
        WatchdogAlarmReason::HeldOverdue => TxAlarmCause::Overdue,
        WatchdogAlarmReason::OriginUntracked => TxAlarmCause::Untracked,
        WatchdogAlarmReason::PublishedUnmined => TxAlarmCause::PublishedPastLookback,
        WatchdogAlarmReason::DaemonPeerless => TxAlarmCause::Peerless,
        WatchdogAlarmReason::DaemonOffline => TxAlarmCause::Offline,
        WatchdogAlarmReason::ReferenceStaleNeedsRebuild => TxAlarmCause::ReferenceStale,
        WatchdogAlarmReason::HeldBytesMissing => TxAlarmCause::BytesMissing,
    };
    TxAlarmView {
        id: send.tx_hash.to_string(),
        alarm,
        sent_height: i64::try_from(send.sent_height.to_raw()).unwrap_or(i64::MAX),
    }
}

/// Project [`PendingTx`] to OpenAPI `BuildPendingTxResult`.
pub fn pending_tx_result(tx: &PendingTx) -> BuildPendingTxResult {
    BuildPendingTxResult {
        pending_tx_id: tx.id.raw().to_string(),
        built_at_height: i64::try_from(tx.built_at_height.to_raw()).unwrap_or(i64::MAX),
        built_at_tip_hash: hex::encode(tx.built_at_tip_hash),
        fee: tx.fee_atomic_units.into(),
        content_gen: i64::try_from(tx.content_gen).unwrap_or(i64::MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_engine_state::SendState;
    use shekyl_units::AtomicUnits;

    #[test]
    fn attribution_view_and_filter_cover_fa8_kinds() {
        use shekyl_engine_state::PaymentRequestId;

        assert_eq!(
            attribution_view(&ReceiveAttribution::Unattributed).kind,
            ReceiveAttributionKind::Unattributed
        );
        assert!(attribution_matches(
            &ReceiveAttribution::Unattributed,
            crate::types::ReceiveAttributionFilter::Unattributed
        ));
        assert!(!attribution_matches(
            &ReceiveAttribution::Unattributed,
            crate::types::ReceiveAttributionFilter::Matched
        ));

        let matched = ReceiveAttribution::Matched(PaymentRequestId(42));
        let view = attribution_view(&matched);
        assert_eq!(view.kind, ReceiveAttributionKind::Matched);
        assert_eq!(view.request_id.as_deref(), Some("42"));
        assert!(attribution_matches(
            &matched,
            crate::types::ReceiveAttributionFilter::Matched
        ));

        let unknown = ReceiveAttribution::LabelUnknown {
            echoed_label_hash: [0xab; 32],
        };
        let view = attribution_view(&unknown);
        assert_eq!(view.kind, ReceiveAttributionKind::LabelUnknown);
        let expected_hash = "ab".repeat(32);
        assert_eq!(
            view.echoed_label_hash.as_deref(),
            Some(expected_hash.as_str())
        );
        assert!(attribution_matches(
            &unknown,
            crate::types::ReceiveAttributionFilter::LabelUnknown
        ));

        // ManualMatch carries the rid like Matched, but under its own kind:
        // a user-authored link must stay distinguishable from a cooperative
        // label match, because only one of them is evidence from the sender.
        let manual = ReceiveAttribution::ManualMatch(PaymentRequestId(7));
        let view = attribution_view(&manual);
        assert_eq!(view.kind, ReceiveAttributionKind::ManualMatch);
        assert_eq!(view.request_id.as_deref(), Some("7"));
        assert_eq!(view.echoed_label_hash, None);
        assert_eq!(view.dispute_reason, None);
        assert!(attribution_matches(
            &manual,
            crate::types::ReceiveAttributionFilter::ManualMatch
        ));
        assert!(!attribution_matches(
            &manual,
            crate::types::ReceiveAttributionFilter::Matched
        ));

        // Disputed renders every DisputeReason arm. The free-form one is the
        // keyword `other`: the owner's own words stay in the wallet.
        for (reason, expected) in [
            (DisputeReason::WrongLabel, "wrong-label"),
            (DisputeReason::WrongAmount, "wrong-amount"),
            (DisputeReason::Other("paid twice".to_owned()), "other"),
        ] {
            let disputed = ReceiveAttribution::Disputed { reason };
            let view = attribution_view(&disputed);
            assert_eq!(view.kind, ReceiveAttributionKind::Disputed);
            assert_eq!(
                view.dispute_reason.map(DisputeReasonWord::as_str),
                Some(expected)
            );
            assert_eq!(view.request_id, None);
            assert!(attribution_matches(
                &disputed,
                crate::types::ReceiveAttributionFilter::Disputed
            ));
            assert!(!attribution_matches(
                &disputed,
                crate::types::ReceiveAttributionFilter::Unattributed
            ));
        }

        // Wire pins for the two kinds the filter newly distinguishes.
        let json = serde_json::to_value(attribution_view(&manual)).expect("serialize");
        assert_eq!(json["kind"], "manual-match");
        let json = serde_json::to_value(attribution_view(&ReceiveAttribution::Disputed {
            reason: DisputeReason::WrongAmount,
        }))
        .expect("serialize");
        assert_eq!(json["kind"], "disputed");
        assert_eq!(json["dispute_reason"], "wrong-amount");
    }

    #[test]
    fn parse_transfer_id_roundtrips_canonical_form() {
        let hash_hex = "0a".repeat(32);
        let (hash, idx) = parse_transfer_id(&format!("{hash_hex}:7")).expect("canonical id");
        assert_eq!(hash, TxHash::from_bytes([0x0a; 32]));
        assert_eq!(idx, 7);
        // The parse must accept exactly what transfer_id emits.
        assert_eq!(format!("{hash}:{idx}"), format!("{hash_hex}:7"));

        let (_, zero_idx) = parse_transfer_id(&format!("{hash_hex}:0")).expect("index 0 is valid");
        assert_eq!(zero_idx, 0);
    }

    /// The three Engine verdicts project 1:1 onto the OpenAPI verdict
    /// strings, with `confirmed_height` verdict-scoped: absent on
    /// `accepted` / `already-in-pool` (the negative control — nothing
    /// but an already-in-chain claim may populate the field), present
    /// with the claimed height on `already-in-chain`. Expected wire
    /// strings come from the OpenAPI contract (`wallet_rpc.yaml`
    /// `SubmitPendingTxResult.verdict` enum), not from the projection
    /// code under test.
    fn receipt(outcome: SubmitOutcome) -> SubmitReceipt {
        SubmitReceipt {
            outcome,
            verdict_saved: true,
        }
    }

    /// A19: the receipt's `verdict_saved` reaches the wire as a required
    /// key, `false` included (the send stands; the save failed).
    #[test]
    fn verdict_saved_rides_the_submit_result() {
        let hash = TxHash::from_bytes([0x2d; 32]);
        let unsaved = submit_pending_tx_result(&SubmitReceipt {
            outcome: SubmitOutcome::Accepted { hash },
            verdict_saved: false,
        });
        let json = serde_json::to_value(&unsaved).expect("serialize");
        assert_eq!(json["verdict_saved"], false);
        assert_eq!(json["verdict"], "accepted");
        let saved = serde_json::to_value(submit_pending_tx_result(&receipt(
            SubmitOutcome::Accepted { hash },
        )))
        .expect("serialize");
        assert_eq!(saved["verdict_saved"], true);
    }

    /// Every engine alarm reason has its own `tx_alarm` keyword (the
    /// mapping is exhaustive; no two reasons share a keyword), and the
    /// element carries the id and the height the send left at.
    #[test]
    fn shard_alarm_view_names_every_cause_and_outcome() {
        use shekyl_engine_core::{ShardAlarm, ShardAlarmCause, ShardRefill};
        let wire = |alarm, refill| {
            serde_json::to_value(shard_alarm_view(&ShardAlarm {
                shard: 7,
                alarm,
                refill,
            }))
            .expect("serialize")
        };
        assert_eq!(
            wire(ShardAlarmCause::Missing, ShardRefill::Pending),
            serde_json::json!({"shard": 7, "alarm": "missing", "refill": "pending"})
        );
        assert_eq!(
            wire(ShardAlarmCause::Corrupt, ShardRefill::Refilled),
            serde_json::json!({"shard": 7, "alarm": "corrupt", "refill": "refilled"})
        );
        assert_eq!(
            wire(ShardAlarmCause::Missing, ShardRefill::Unheld)["refill"],
            "unheld"
        );
        assert_eq!(
            wire(ShardAlarmCause::Missing, ShardRefill::Failed)["refill"],
            "failed"
        );
    }

    #[test]
    fn shard_alarm_before_the_first_check_carries_no_check() {
        use shekyl_engine_core::ShardAlarmReport;
        assert_eq!(
            serde_json::to_value(shard_alarm_result(&ShardAlarmReport::default()))
                .expect("serialize"),
            serde_json::json!({"alarms": []}),
            "an empty reply before a check completes has no last_check, so it cannot be read \
             as a clean store"
        );
    }

    #[test]
    fn shard_alarm_carries_the_last_check_beside_the_alarms() {
        use shekyl_engine_core::{
            ShardAlarm, ShardAlarmCause, ShardAlarmReport, ShardCheck, ShardRefill,
        };
        let report = ShardAlarmReport {
            last_check: Some(ShardCheck {
                height: 3_001,
                shards: 2,
            }),
            alarms: vec![ShardAlarm {
                shard: 1,
                alarm: ShardAlarmCause::Corrupt,
                refill: ShardRefill::Refilled,
            }],
        };
        assert_eq!(
            serde_json::to_value(shard_alarm_result(&report)).expect("serialize"),
            serde_json::json!({
                "last_check": {"height": 3_001, "shards": 2},
                "alarms": [{"shard": 1, "alarm": "corrupt", "refill": "refilled"}],
            })
        );
    }

    #[test]
    fn tx_alarm_view_names_every_reason() {
        use shekyl_engine_core::engine::{HeldSend, WatchdogAlarmReason as R};
        let reasons = [
            (R::DispatchedBeforeThisSession, "earlier-session"),
            (R::HeldOverdue, "overdue"),
            (R::OriginUntracked, "untracked"),
            (R::PublishedUnmined, "published-past-lookback"),
            (R::DaemonPeerless, "peerless"),
            (R::DaemonOffline, "offline"),
            (R::ReferenceStaleNeedsRebuild, "reference-stale"),
            (R::HeldBytesMissing, "bytes-missing"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (reason, keyword) in reasons {
            let view = tx_alarm_view(&HeldSend {
                tx_hash: TxHash::from_bytes([0x3a; 32]),
                alarm: reason,
                sent_height: shekyl_types::BlockHeight::from_raw(77),
            });
            let json = serde_json::to_value(&view).expect("serialize");
            assert_eq!(json["alarm"], keyword);
            assert_eq!(json["id"], "3a".repeat(32));
            assert_eq!(json["sent_height"], 77);
            assert!(seen.insert(keyword), "{keyword} named twice");
        }
    }

    #[test]
    fn submit_verdicts_project_one_to_one_with_verdict_scoped_height() {
        let hash = TxHash::from_bytes([0x2b; 32]);
        let hash_hex = "2b".repeat(32);

        let accepted = submit_pending_tx_result(&receipt(SubmitOutcome::Accepted { hash }));
        assert_eq!(accepted.tx_hash, hash_hex);
        assert_eq!(accepted.verdict, SubmitVerdictView::Accepted);
        assert_eq!(accepted.confirmed_height, None);

        let in_pool = submit_pending_tx_result(&receipt(SubmitOutcome::AlreadyInPool { hash }));
        assert_eq!(in_pool.tx_hash, hash_hex);
        assert_eq!(in_pool.verdict, SubmitVerdictView::AlreadyInPool);
        assert_eq!(in_pool.confirmed_height, None);

        let in_chain = submit_pending_tx_result(&receipt(SubmitOutcome::AlreadyInChain {
            hash,
            height: 4242,
        }));
        assert_eq!(in_chain.tx_hash, hash_hex);
        assert_eq!(in_chain.verdict, SubmitVerdictView::AlreadyInChain);
        assert_eq!(in_chain.confirmed_height, Some(4242));

        // Wire pins, derived from the contract: the lower-case,
        // hyphenated verdict strings (IG-Q86), and `confirmed_height` present as a JSON key
        // iff already-in-chain ("Present iff verdict is already-in-chain").
        let accepted_json = serde_json::to_value(&accepted).expect("serialize");
        assert_eq!(accepted_json["verdict"], "accepted");
        assert!(
            accepted_json.get("confirmed_height").is_none(),
            "accepted must not serialize a confirmed_height key: {accepted_json}"
        );
        let in_pool_json = serde_json::to_value(&in_pool).expect("serialize");
        assert_eq!(in_pool_json["verdict"], "already-in-pool");
        assert!(
            in_pool_json.get("confirmed_height").is_none(),
            "already-in-pool must not serialize a confirmed_height key: {in_pool_json}"
        );
        let in_chain_json = serde_json::to_value(&in_chain).expect("serialize");
        assert_eq!(in_chain_json["verdict"], "already-in-chain");
        assert_eq!(in_chain_json["confirmed_height"], 4242);
    }

    /// A daemon-claimed height beyond `i64` saturates instead of
    /// wrapping or erroring — the projection idiom shared with the
    /// other height fields (`i64::try_from(...).unwrap_or(i64::MAX)`).
    #[test]
    fn submit_claimed_height_beyond_i64_saturates() {
        let hash = TxHash::from_bytes([0x2c; 32]);
        let projected = submit_pending_tx_result(&receipt(SubmitOutcome::AlreadyInChain {
            hash,
            height: u64::MAX,
        }));
        assert_eq!(projected.confirmed_height, Some(i64::MAX));
    }

    /// `PL-D3` §6.2 (rule 82): a received-but-unspendable row projects as
    /// `unspendable` with its reason and the sender's transaction hash, and
    /// the verdict outranks both the in-flight lock and `confirmed`.
    #[test]
    fn unspendable_row_projects_state_reason_and_sender() {
        use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
        use shekyl_curve_primitives::Commitment;
        use shekyl_engine_state::{SendJournalBlock, TransferDetails, UnspendableReason};
        use shekyl_scanner::{TransferDetailsExt, WalletOutput};

        let sender_tx = [0x5au8; 32];
        let out = WalletOutput::new_for_test(
            shekyl_types::TxHash::from_bytes(sender_tx),
            1,
            9,
            ED25519_BASEPOINT_POINT,
            &Commitment::new(Scalar::ONE, 1_000),
        );
        // The copy the ledger owner hands a reader, as `get_transfers` sees it.
        let mut td =
            TransferDetails::from_wallet_output(&out, shekyl_types::BlockHeight::from_raw(5))
                .received();
        let no_locks = SendJournalBlock::empty().spend_locks();
        assert_eq!(transfer_state(&td, &no_locks), TransferState::Confirmed);
        assert_eq!(unspendable_reason_word(&td), None);

        td.leaf_mark =
            shekyl_engine_state::LeafMark::Unspendable(UnspendableReason::PqcLeafMismatch);
        assert_eq!(transfer_state(&td, &no_locks), TransferState::Unspendable);
        let view = transfer_view(&td, &no_locks, &std::collections::BTreeMap::new());
        assert_eq!(view.state, TransferState::Unspendable);
        assert_eq!(view.state.as_str(), "unspendable");
        assert_eq!(
            view.unspendable_reason.map(UnspendableReasonWord::as_str),
            Some("pqc-leaf-mismatch")
        );
        assert_eq!(
            view.tx_hash,
            td.tx_hash.to_string(),
            "the sender's tx is named"
        );

        td.leaf_mark =
            shekyl_engine_state::LeafMark::Unspendable(UnspendableReason::PqcLeafEntryAbsent);
        assert_eq!(
            unspendable_reason_word(&td).map(UnspendableReasonWord::as_str),
            Some("pqc-leaf-entry-absent")
        );
    }

    #[test]
    fn balance_result_spells_the_engine_view_and_keeps_absence_absent() {
        use shekyl_engine_core::StakedTotals;
        let view = BalanceView {
            legs: shekyl_scanner::BalanceSummary {
                spendable: AtomicUnits::from_raw(40),
                syncing: AtomicUnits::from_raw(11),
                incoming: AtomicUnits::from_raw(9),
                incoming_wait: Some(shekyl_types::BlockCount::from_raw(3)),
                outgoing: AtomicUnits::from_raw(5),
                unspendable: AtomicUnits::from_raw(7),
            },
            staking: Some(StakedTotals {
                staked: AtomicUnits::from_raw(100_000),
                claimable_rewards: AtomicUnits::from_raw(1_234),
            }),
        };
        let r = get_balance_result(&view);
        assert_eq!(
            r.balance.to_string(),
            "60",
            "spendable + syncing + incoming"
        );
        assert_eq!(r.spendable.to_string(), "40");
        assert_eq!(r.syncing.to_string(), "11");
        assert_eq!(r.incoming.to_string(), "9");
        assert_eq!(r.incoming_wait, Some(3));
        assert_eq!(r.outgoing.to_string(), "5");
        assert_eq!(r.unspendable.to_string(), "7");
        assert_eq!(r.staked.map(|s| s.to_string()).as_deref(), Some("100000"));
        assert_eq!(
            r.claimable_rewards.map(|s| s.to_string()).as_deref(),
            Some("1234")
        );

        // The degrade arm: absence crosses the wire as absence, never "0";
        // and a wait with no on-chain incoming output is absent too.
        let degraded = BalanceView {
            legs: shekyl_scanner::BalanceSummary {
                incoming_wait: None,
                ..view.legs
            },
            staking: None,
        };
        let r = get_balance_result(&degraded);
        assert_eq!(r.staked, None);
        assert_eq!(r.claimable_rewards, None);
        assert_eq!(
            r.spendable.to_string(),
            "40",
            "the ledger legs stay authoritative"
        );
        let json = serde_json::to_value(&r).unwrap();
        assert!(json.get("staked").is_none() && json.get("claimable_rewards").is_none());
        assert!(json.get("incoming_wait").is_none(), "absent, not 0");
        for gone in ["liquid", "unlocked", "pending"] {
            assert!(json.get(gone).is_none(), "{gone} is deleted");
        }
    }

    fn sample_send_record(state: SendState) -> SendRecord {
        use shekyl_engine_state::{SendInputRef, SendRecipient};
        SendRecord {
            signer: shekyl_engine_state::KeySet::Principal,
            dispatched_at_height: shekyl_types::BlockHeight::from_raw(100),
            reference_height: shekyl_types::BlockHeight::from_raw(100),
            fee: 700,
            recipients: vec![
                SendRecipient {
                    destination: shekyl_engine_state::SendDestination::Address(
                        "shekyl1a".to_owned(),
                    ),
                    amount: 1_000,
                    rid: None,
                },
                SendRecipient {
                    destination: shekyl_engine_state::SendDestination::Address(
                        "shekyl1b".to_owned(),
                    ),
                    amount: 2_500,
                    rid: None,
                },
            ],
            change_amount: 100,
            inputs: vec![SendInputRef {
                gindex: 7,
                amount: 4_300,
            }],
            lock_baseline: None,
            state,
            tx_bytes: None,
        }
    }

    /// Every journal lifecycle state gets its own wire value. The two
    /// collapses that rule 82 forbids are pinned negatively: a refused
    /// send must never read CONFIRMED, and a send the watchdog already
    /// gave up on must never read PENDING — the wallet has stopped
    /// waiting and has released those funds for re-spending, so PENDING
    /// would contradict the balance the same wallet reports.
    #[test]
    fn outgoing_state_map_is_honest_for_every_send_state() {
        assert_eq!(
            outgoing_transfer_state(&sample_send_record(SendState::Dispatched)),
            TransferState::Pending
        );
        assert_eq!(
            outgoing_transfer_state(&sample_send_record(SendState::PresumedDead)),
            TransferState::Dropped
        );
        assert_eq!(
            outgoing_transfer_state(&sample_send_record(SendState::Confirmed {
                height: shekyl_types::BlockHeight::from_raw(200)
            })),
            TransferState::Confirmed
        );
        assert_eq!(
            outgoing_transfer_state(&sample_send_record(SendState::TerminalRejected)),
            TransferState::Failed
        );
        // ABANDONED is its own value: collapsing it into DROPPED would
        // claim confirmed-absent evidence the wallet never observed.
        assert_eq!(
            outgoing_transfer_state(&sample_send_record(SendState::Abandoned)),
            TransferState::Abandoned
        );
        assert_eq!(
            outgoing_transfer_state_of(SendState::Abandoned),
            TransferState::Abandoned
        );
        assert_eq!(
            serde_json::to_value(TransferState::Abandoned).expect("serialize"),
            serde_json::json!("abandoned")
        );
        assert_eq!(TransferState::Abandoned.as_str(), "abandoned");
        assert_eq!(TransferState::Dropped.as_str(), "dropped");
        // UNWATCHED is its own value: read as DROPPED it would say a
        // payment was not made that may have been.
        assert_eq!(
            outgoing_transfer_state(&sample_send_record(SendState::OutOfView {
                origin: shekyl_engine_state::WatchOrigin::Dispatched,
            })),
            TransferState::Unwatched
        );
        assert_eq!(
            serde_json::to_value(TransferState::Unwatched).expect("serialize"),
            serde_json::json!("unwatched")
        );
        assert_eq!(TransferState::Unwatched.as_str(), "unwatched");
    }

    /// Only a refresh-observed confirmation yields a height. The
    /// journal's `dispatched_at_height` is a local sync counter, and
    /// projecting it would both invent a block number for a tx that was
    /// never mined and make the projected height move backwards when a
    /// reorg flips a confirmed row back to `Dispatched`.
    #[test]
    fn only_confirmed_sends_have_an_inclusion_height() {
        assert_eq!(
            outgoing_block_height(&sample_send_record(SendState::Confirmed {
                height: shekyl_types::BlockHeight::from_raw(250)
            })),
            Some(250)
        );
        for unmined in [
            SendState::Dispatched,
            SendState::TerminalRejected,
            SendState::PresumedDead,
            SendState::Abandoned,
            SendState::OutOfView {
                origin: shekyl_engine_state::WatchOrigin::Abandoned,
            },
        ] {
            assert_eq!(
                outgoing_block_height(&sample_send_record(unmined)),
                None,
                "{unmined:?} must not report an inclusion height"
            );
        }
    }

    #[test]
    fn outgoing_view_projects_txid_id_fee_and_recipient_sum() {
        let txid = TxHash::from_bytes([0xab; 32]);
        let mut notes = std::collections::BTreeMap::new();
        notes.insert([0xab; 32], "rent".to_owned());
        let empty = std::collections::BTreeMap::new();

        let view = outgoing_transfer_view(
            &txid,
            &sample_send_record(SendState::Confirmed {
                height: shekyl_types::BlockHeight::from_raw(250),
            }),
            &notes,
        )
        .expect("project");
        assert_eq!(view.id, "ab".repeat(32));
        assert_eq!(view.tx_hash, view.id);
        assert_eq!(view.direction, TransferDirection::Outgoing);
        assert_eq!(view.amount.to_string(), "3500"); // 1000 + 2500
        assert_eq!(view.fee.to_string(), "700");
        assert_eq!(view.block_height, Some(250));
        assert_eq!(view.state, TransferState::Confirmed);
        assert_eq!(view.spent_height, None);
        // The per-txid note is projected onto the OUTGOING view (SJ-DQ-7).
        assert_eq!(view.note.as_deref(), Some("rent"));

        let failed = outgoing_transfer_view(
            &txid,
            &sample_send_record(SendState::TerminalRejected),
            &empty,
        )
        .expect("project");
        assert_eq!(failed.state, TransferState::Failed);
        assert_eq!(failed.block_height, None);

        // Wire pins: FAILED is a first-class OpenAPI enum value, and a
        // send that was never mined serializes no `block_height` key at
        // all rather than a plausible-looking height (rule 82).
        let json = serde_json::to_value(&failed).expect("serialize");
        assert_eq!(json["state"], "failed");
        assert_eq!(json["direction"], "outgoing");
        assert!(
            json.get("block_height").is_none(),
            "unmined send must not carry a block_height: {json}"
        );

        let dropped =
            outgoing_transfer_view(&txid, &sample_send_record(SendState::PresumedDead), &empty)
                .expect("project");
        let json = serde_json::to_value(&dropped).expect("serialize");
        assert_eq!(json["state"], "dropped");

        // A send the wallet stopped watching may be in a block, but the
        // wallet holds no height for it, so it reports none.
        let unwatched = outgoing_transfer_view(
            &txid,
            &sample_send_record(SendState::OutOfView {
                origin: shekyl_engine_state::WatchOrigin::Dispatched,
            }),
            &empty,
        )
        .expect("project");
        let json = serde_json::to_value(&unwatched).expect("serialize");
        assert_eq!(json["state"], "unwatched");
        assert!(json.get("block_height").is_none(), "{json}");
    }

    /// A row whose recipient amounts do not sum cannot have come from
    /// the journal write path, so the read side reports it rather than
    /// panicking — the workspace builds `panic = "abort"`, which would
    /// turn a history query into a daemon outage.
    #[test]
    fn unsummable_recipient_amounts_do_not_panic_the_read_path() {
        let mut row = sample_send_record(SendState::Dispatched);
        row.recipients[0].amount = u64::MAX;
        let empty = std::collections::BTreeMap::new();
        let err = outgoing_transfer_view(&TxHash::from_bytes([0xab; 32]), &row, &empty)
            .expect_err("overflowing recipient sum must not project");
        assert!(matches!(err, WalletRpcError::InternalError(_)), "{err:?}");
    }
}
