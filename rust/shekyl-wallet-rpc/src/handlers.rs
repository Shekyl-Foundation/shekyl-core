// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! JSON-RPC method dispatch.
//!
//! Phase 4b + WI-RPC-1/2a/3/4 + Phase 4c `rescan_blockchain`.

use serde_json::Value;
use shekyl_crypto_pq::wallet_envelope::KdfParams;

use crate::error::WalletRpcError;
use crate::fees;
use crate::lifecycle;
use crate::message_signing;
use crate::method::Method;
use crate::notes;
use crate::proofs;
use crate::queries;
use crate::receiving;
use crate::send;
use crate::shard_view;
use crate::staking;
use crate::staking_actions;
use crate::sync;
use crate::tenant::{AtTip, TenantState};
use crate::types::{GetVersionResult, API_VERSION};
use crate::VERSION;

/// Dispatch a validated JSON-RPC method call.
///
/// A method that answers from chain state (the `gate: AT_TIP` rows of the
/// contract's method registry, and [`Method`]'s table) is handed the
/// catch-up gate, [`AtTip`] (`ENGINE_CADENCE_DRIVER.md` §3 leg 7), which it
/// passes once its params are read: the wallet answers at the node's tip,
/// waits on the sync leg when it is within the bound, and otherwise refuses
/// as behind; a syncing or unreachable node refuses.
pub async fn dispatch(
    tenants: &tokio::sync::Mutex<TenantState>,
    method: &str,
    params: &Value,
    kdf: KdfParams,
) -> Result<Value, WalletRpcError> {
    let Some(method) = Method::parse(method) else {
        return Err(
            match shekyl_wallet_contract::rejected::rejected_method(method) {
                Some(reason) => WalletRpcError::MethodRejected {
                    method: method.to_owned(),
                    reason,
                },
                None => WalletRpcError::MethodNotFound(method.to_owned()),
            },
        );
    };
    // Single routing table: [`Method`] → leaf handler, with no catch-all,
    // so a method in the table without a handler does not compile.
    match method {
        Method::GetVersion => get_version(params),
        Method::CreateWallet => lifecycle::create_wallet(tenants, params, kdf).await,
        Method::RestoreWallet => lifecycle::restore_wallet(tenants, params, kdf).await,
        Method::OpenWallet => lifecycle::open_wallet(tenants, params).await,
        Method::CloseWallet => lifecycle::close_wallet(tenants, params).await,
        Method::ChangePassword => lifecycle::change_password(tenants, params).await,
        Method::GetBalance => queries::get_balance(params, AtTip::new(tenants)).await,
        Method::GetPrimaryAddress => queries::get_primary_address(tenants, params).await,
        Method::GetWalletInfo => queries::get_wallet_info(tenants, params).await,
        Method::GetTransfers => queries::get_transfers(params, AtTip::new(tenants)).await,
        Method::GetTransferById => queries::get_transfer_by_id(params, AtTip::new(tenants)).await,
        Method::GetHeight => queries::get_height(tenants, params).await,
        Method::Refresh => sync::refresh(tenants, params).await,
        Method::RescanBlockchain => sync::rescan_blockchain(tenants, params).await,
        Method::BuildPendingTx => {
            send::build_pending_tx(tenants, params, AtTip::new(tenants)).await
        }
        // SL-D10: what a stake would commit to, read before `stake` is called.
        Method::StakeQuote => staking::stake_quote(params, AtTip::new(tenants)).await,
        Method::StakeConfirm => staking::stake_confirm(params, AtTip::new(tenants)).await,
        Method::StakeCancel => staking::stake_cancel(tenants, params).await,
        Method::Stake => lifecycle::stake(tenants, params, AtTip::new(tenants)).await,
        Method::SubmitPendingTx => send::submit_pending_tx(tenants, params).await,
        Method::DiscardPendingTx => send::discard_pending_tx(tenants, params).await,
        Method::AbandonTx => send::abandon_tx(tenants, params).await,
        Method::TxAlarm => send::tx_alarm(tenants, params).await,
        Method::TxResend => send::tx_resend(tenants, params).await,
        Method::SetTxNote => notes::set_tx_note(tenants, params).await,
        Method::GetTxNote => notes::get_tx_note(tenants, params).await,
        // WI-RPC-1 receiving (FA-8d projection; `rid` on the URI — no
        // subaddress/account model exists in Shekyl).
        Method::CreatePaymentRequest => receiving::create_payment_request(tenants, params).await,
        Method::ListPaymentRequests => receiving::list_payment_requests(tenants, params).await,
        Method::MakeUri => receiving::make_uri(tenants, params).await,
        Method::ParseUri => receiving::parse_uri(tenants, params),
        // WI-RPC-1 fees (projection of the one Phase-2a byte/fee model).
        Method::EstimateTxSizeAndWeight => fees::estimate_tx_size_and_weight(tenants, params).await,
        Method::GetDefaultFeePriority => fees::get_default_fee_priority(tenants, params).await,
        // WI-RPC-1 staking reads (authoritative pscan/pending aggregation —
        // never the `bonded_slots` hint).
        Method::GetStakedBalance => staking::get_staked_balance(params, AtTip::new(tenants)).await,
        Method::GetStakedOutputs => staking::get_staked_outputs(params, AtTip::new(tenants)).await,
        Method::StakingInfo => staking::staking_info(tenants, params, AtTip::new(tenants)).await,
        Method::ShardAlarm => staking::shard_alarm(tenants, params).await,
        // OA-1: the wallet's operator alarm board, and acknowledging a fault
        // whose condition cleared while its damage stands.
        Method::OperatorAlarm => crate::operator_alarm::operator_alarm(tenants, params).await,
        Method::OperatorAlarmAcknowledge => {
            crate::operator_alarm::operator_alarm_acknowledge(tenants, params).await
        }
        // WI-RPC-5 archival principal staking actions + PR-C exit pair.
        // `unstake` / `collect_unstaked` shipped; the wire never names a slot.
        Method::GetDrainBalance => {
            staking_actions::get_drain_balance(params, AtTip::new(tenants)).await
        }
        Method::Drain => staking_actions::drain(params, AtTip::new(tenants)).await,
        Method::Unstake => staking_actions::unstake(params, AtTip::new(tenants)).await,
        Method::CollectUnstaked => {
            staking_actions::collect_unstaked(params, AtTip::new(tenants)).await
        }
        // WR-Q2: clear the active persona's last staking ending of a kind.
        Method::AcknowledgeStakingOutcome => {
            staking_actions::acknowledge_staking_outcome(tenants, params).await
        }
        // WI-RPC-3 proofs. The `get_*` pair requires an open wallet; the
        // `check_*` pair is WALLET-LESS by contract (a verifier checks
        // someone else's proof against the chain).
        Method::GetTxProof => proofs::get_tx_proof(tenants, params, AtTip::new(tenants)).await,
        Method::CheckTxProof => proofs::check_tx_proof(tenants, params).await,
        Method::GetReserveProof => proofs::get_reserve_proof(params, AtTip::new(tenants)).await,
        Method::CheckReserveProof => proofs::check_reserve_proof(tenants, params).await,
        // PR-SM-2 message signing. `sign_message` requires the open
        // wallet; `verify_message` is SESSION-LESS by contract (SM-R-6) —
        // all its inputs are public and caller-supplied.
        Method::SignMessage => message_signing::sign_message(tenants, params).await,
        Method::VerifyMessage => message_signing::verify_message(tenants, params).await,
        // SV-D shard view: forwarded to the open wallet's daemon, which
        // fetches the shard body from a holder and answers the aggregate.
        Method::GetShardView => shard_view::get_shard_view(tenants, params).await,
    }
}

fn get_version(params: &Value) -> Result<Value, WalletRpcError> {
    match params {
        Value::Null => {}
        Value::Object(map) if map.is_empty() => {}
        Value::Object(_) => {
            return Err(WalletRpcError::InvalidParams(
                "get_version takes no parameters".into(),
            ));
        }
        _ => {
            return Err(WalletRpcError::InvalidParams(
                "get_version params must be an object or omitted".into(),
            ));
        }
    }

    let result = GetVersionResult {
        version: VERSION.to_owned(),
        api_version: API_VERSION,
    };
    serde_json::to_value(result)
        .map_err(|e| WalletRpcError::InternalError(format!("serialize get_version: {e}")))
}

/// Convenience for tests / docs: the success payload shape.
pub fn get_version_result() -> GetVersionResult {
    GetVersionResult {
        version: VERSION.to_owned(),
        api_version: API_VERSION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::WalletRpcErrorCode;
    use crate::tenant::TenantState;
    use serde_json::json;
    use shekyl_engine_core::Network;

    fn test_tenants() -> tokio::sync::Mutex<TenantState> {
        tokio::sync::Mutex::new(TenantState::new(
            std::env::temp_dir(),
            Network::Stagenet,
            shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet).daemon(),
            crate::server::TorFile::discover(),
        ))
    }

    #[tokio::test]
    async fn get_version_null_params() {
        let tenants = test_tenants();
        let v = dispatch(&tenants, "get_version", &Value::Null, KdfParams::default())
            .await
            .expect("ok");
        assert_eq!(v["api_version"], API_VERSION);
        assert_eq!(v["version"], VERSION);
    }

    #[tokio::test]
    async fn get_version_empty_object() {
        let tenants = test_tenants();
        let v = dispatch(&tenants, "get_version", &json!({}), KdfParams::default())
            .await
            .expect("ok");
        assert_eq!(v["api_version"], API_VERSION);
    }

    #[tokio::test]
    async fn get_version_rejects_extra_fields() {
        let tenants = test_tenants();
        let err = dispatch(
            &tenants,
            "get_version",
            &json!({"x": 1}),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::InvalidParams);
    }

    #[tokio::test]
    async fn rescan_without_open_wallet_is_wallet_not_open() {
        let tenants = test_tenants();
        let err = dispatch(
            &tenants,
            "rescan_blockchain",
            &json!({}),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletNotOpen);
    }

    /// A RESERVED-but-unimplemented method still falls through to
    /// `MethodNotFound`. Kept alongside the rescan case above: routing
    /// new methods must not blur the line between "designed but not
    /// built" (`-32601`) and "built, but the call is refused". (The
    /// example was `sign_message` until PR-SM-2 implemented it, then
    /// `unstake` until PR-C did — each lift correctly turned this test red
    /// on the old name, which is the reachability gate observed flipping.)
    #[tokio::test]
    async fn unimplemented_reserved_method_is_method_not_found() {
        let tenants = test_tenants();
        let err = dispatch(
            &tenants,
            "match_transfer_to_request",
            &json!({}),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::MethodNotFound);
    }

    /// The names a Monero client would try for the user freeze are REJECTED
    /// (decision log 2026-11-15): each is answered `-32601`, and the
    /// message states why. Bites if the fallthrough loses the reason (a
    /// bare "method not found").
    #[tokio::test]
    async fn the_user_freeze_names_are_refused_with_their_reason() {
        let tenants = test_tenants();
        for method in ["freeze", "thaw", "frozen"] {
            let err = dispatch(&tenants, method, &json!({}), KdfParams::default())
                .await
                .unwrap_err();
            assert_eq!(err.code(), WalletRpcErrorCode::MethodNotFound, "{method}");
            let message = err.message();
            assert!(
                message.starts_with(&format!("{method} is not offered")),
                "{message}"
            );
            assert!(message.contains("no user-set hold"), "{message}");
            assert!(message.contains("2026-11-15"), "{message}");
        }
    }

    /// `stake_in` is REJECTED: staking is one verb, `stake`, which funds
    /// the persona itself (`SINGLE_STAKE_ENTRY.md` SV-Q1). The refusal
    /// names `stake`, so a client knows what to call instead. Red edit:
    /// route `stake_in` again.
    #[tokio::test]
    async fn stake_in_is_refused_with_its_reason() {
        let tenants = test_tenants();
        let err = dispatch(
            &tenants,
            "stake_in",
            &json!({ "amount": "5" }),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::MethodNotFound);
        let message = err.message();
        assert!(message.starts_with("stake_in is not offered"), "{message}");
        assert!(message.contains("stake funds a new persona"), "{message}");
    }

    /// The inverse of the RESERVED fallthrough, pinned at the moment it
    /// flipped: `unstake` and `collect_unstaked` are ROUTED — with no
    /// wallet open the answer is the wallet gate, never `-32601`. This is
    /// PR-C's reachability lift as a wire observable.
    #[tokio::test]
    async fn exit_verbs_are_routed_not_reserved() {
        let tenants = test_tenants();
        for method in ["unstake", "collect_unstaked"] {
            let err = dispatch(&tenants, method, &json!({}), KdfParams::default())
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                WalletRpcErrorCode::WalletNotOpen,
                "{method} must hit the wallet gate, not MethodNotFound"
            );
        }
    }

    /// `sign_message` is routed: with no wallet open the answer is the
    /// wallet gate, never the `-32601` fallthrough. Params must be valid —
    /// parsing runs ahead of the gate.
    #[tokio::test]
    async fn sign_message_without_open_wallet_is_wallet_not_open() {
        let tenants = test_tenants();
        let err = dispatch(
            &tenants,
            "sign_message",
            &json!({ "message": "m" }),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletNotOpen);
    }

    /// `verify_message` is SESSION-LESS (SM-R-6): with no wallet open it
    /// must never answer `WalletNotOpen`. A malformed signature string is
    /// the shape-first `-32602` refusal.
    ///
    /// Deliberately the default (current-thread) test flavor: the
    /// handler moves the verify pipeline through `spawn_blocking`, which
    /// works on every runtime flavor — this annotation is the pin that
    /// no flavor-sensitive primitive (`block_in_place`) creeps back in.
    #[tokio::test]
    async fn verify_message_is_session_less_and_shape_gates_first() {
        let tenants = test_tenants();
        let err = dispatch(
            &tenants,
            "verify_message",
            &json!({ "address": "x", "message": "m", "signature": "junk" }),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::InvalidParams);
    }

    #[tokio::test]
    async fn send_without_open_wallet_is_wallet_not_open() {
        let tenants = test_tenants();
        let err = dispatch(
            &tenants,
            "discard_pending_tx",
            &json!({ "pending_tx_id": "1" }),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletNotOpen);
    }

    #[tokio::test]
    async fn refresh_without_open_wallet_is_wallet_not_open() {
        let tenants = test_tenants();
        let err = dispatch(&tenants, "refresh", &json!({}), KdfParams::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletNotOpen);
    }

    #[tokio::test]
    async fn get_tx_proof_without_open_wallet_is_wallet_not_open() {
        // Params, the address among them, are checked before the wallet
        // gate, so supply valid ones: a full address on the tenants'
        // network.
        let address = shekyl_address::ShekylAddress::new(
            Network::Stagenet,
            [0xAA; 32],
            [0xBB; 32],
            [0xEE; 48],
            vec![0xCC; 1184],
        )
        .encode()
        .expect("encode");
        let tenants = test_tenants();
        let err = dispatch(
            &tenants,
            "get_tx_proof",
            &json!({ "txid": "ab".repeat(32), "address": address }),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletNotOpen);
    }

    #[tokio::test]
    async fn check_tx_proof_is_wallet_less_and_gates_on_params_first() {
        // No wallet is open; the wallet-less check must NOT answer
        // WalletNotOpen. With an undecodable address it refuses -29100
        // before dialing the (unreachable) test daemon.
        let tenants = test_tenants();
        let err = dispatch(
            &tenants,
            "check_tx_proof",
            &json!({ "txid": "ab".repeat(32), "address": "junk", "proof": "junk" }),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::InvalidRecipient);
    }

    /// Both note methods are routed, not RESERVED.
    ///
    /// The pin that matters is `WalletNotOpen` rather than `MethodNotFound`:
    /// dropping either arm from the table above sends the call to the
    /// `other =>` fallthrough, and every client loses the ability to annotate
    /// or read back a transaction while the crate's tests stay green. The
    /// `set_tx_note` params must be *valid* — parsing and the length bound run
    /// ahead of the wallet gate, so junk params would answer `InvalidParams`
    /// and pin nothing about routing.
    #[tokio::test]
    async fn tx_note_methods_without_open_wallet_are_wallet_not_open() {
        let tenants = test_tenants();

        let err = dispatch(
            &tenants,
            "set_tx_note",
            &json!({ "tx_hash": "ab".repeat(32), "note": "rent" }),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletNotOpen);

        let err = dispatch(
            &tenants,
            "get_tx_note",
            &json!({ "tx_hash": "ab".repeat(32) }),
            KdfParams::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletNotOpen);
    }

    /// The WI-RPC-5 staking actions are routed, not RESERVED: with no
    /// wallet open the answer is the wallet gate, never the `-32601`
    /// fallthrough. Params must be valid — parsing runs ahead of the gate.
    #[tokio::test]
    async fn staking_actions_without_open_wallet_are_wallet_not_open() {
        let tenants = test_tenants();
        for (method, params) in [
            ("get_drain_balance", json!({})),
            ("drain", json!({ "amount": "5" })),
            ("unstake", json!({})),
            ("collect_unstaked", json!({})),
            ("stake_quote", json!({})),
            ("stake_confirm", json!({ "amount": "5" })),
            ("stake_cancel", json!({})),
        ] {
            let err = dispatch(&tenants, method, &params, KdfParams::default())
                .await
                .unwrap_err();
            assert_eq!(err.code(), WalletRpcErrorCode::WalletNotOpen, "{method}");
        }
    }

    /// F-1 at the dispatch surface: a client steering `drain` with `fee` /
    /// `destination` / `p_slot` (or any key at all on `get_drain_balance`)
    /// is refused `-32602` — the extra key is never
    /// silently dropped, and the refusal fires ahead of the wallet gate.
    #[tokio::test]
    async fn staking_action_extra_fields_are_invalid_params() {
        let tenants = test_tenants();
        for (method, params) in [
            ("drain", json!({ "amount": "5", "fee": "1" })),
            ("drain", json!({ "amount": "5", "destination": "shekyl1x" })),
            ("drain", json!({ "amount": "5", "p_slot": 0 })),
            ("get_drain_balance", json!({ "p_slot": 0 })),
            ("unstake", json!({ "p_slot": 0 })),
            ("unstake", json!({ "amount": "5" })),
            ("unstake", json!({ "fee": "1" })),
            ("stake_confirm", json!({})),
            ("stake_confirm", json!({ "amount": "5", "shard": [1] })),
            ("stake_cancel", json!({ "p_slot": 0 })),
            ("collect_unstaked", json!({ "p_slot": 0 })),
            ("collect_unstaked", json!({ "amount": "all" })),
        ] {
            let err = dispatch(&tenants, method, &params, KdfParams::default())
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                WalletRpcErrorCode::InvalidParams,
                "{method} {params}"
            );
        }
    }

    #[tokio::test]
    async fn unknown_method_is_method_not_found() {
        let tenants = test_tenants();
        let err = dispatch(&tenants, "getbalance", &Value::Null, KdfParams::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::MethodNotFound);
    }

    #[tokio::test]
    async fn query_without_open_wallet_is_wallet_not_open() {
        let tenants = test_tenants();
        let err = dispatch(&tenants, "get_balance", &json!({}), KdfParams::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletNotOpen);
    }
}
