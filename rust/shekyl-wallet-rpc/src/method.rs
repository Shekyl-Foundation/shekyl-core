// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Every wallet-RPC method, and whether it meets the catch-up gate
//! (`ENGINE_CADENCE_DRIVER.md` §3 leg 7).
//!
//! One table: a method is added here with its gate stated, or it does not
//! dispatch. [`crate::handlers::dispatch`] matches on [`Method`] without a
//! catch-all, so a method in the table with no handler does not compile
//! either.

/// Whether a method answers from chain state, and so meets the gate. The
/// column states the contract; the handlers carry it, each gated one taking
/// [`crate::tenant::AtTip`] from [`crate::handlers::dispatch`], and the
/// service test `http_catch_up_gate` holds every `AT_TIP` row to a refusal
/// while the wallet is behind.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// The method answers from the wallet's view of the chain: balance,
    /// transfers, a send's selection, the staking reads and actions, a
    /// proof. It answers only at the node's tip.
    AtTip,
    /// Everything else: status reads (`get_height` is the progress read),
    /// requests to the sync leg that meet the node's refusals themselves,
    /// work on a send already built, local records, and the wallet-less
    /// checks, which read the node directly.
    None,
}

macro_rules! methods {
    ($($variant:ident = $name:literal => $gate:ident,)*) => {
        /// A wallet-RPC method.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Method {
            $($variant,)*
        }

        impl Method {
            /// Every method, in table order.
            #[cfg(test)]
            pub(crate) const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The method a request names, if this server has it.
            pub(crate) fn parse(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$variant),)*
                    _ => None,
                }
            }

            /// The method's wire name.
            #[cfg(test)]
            pub(crate) const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            /// Whether the method meets the catch-up gate.
            #[cfg(test)]
            pub(crate) const fn gate(self) -> Gate {
                match self {
                    $(Self::$variant => Gate::$gate,)*
                }
            }
        }
    };
}

methods! {
    GetVersion = "get_version" => None,
    CreateWallet = "create_wallet" => None,
    RestoreWallet = "restore_wallet" => None,
    OpenWallet = "open_wallet" => None,
    CloseWallet = "close_wallet" => None,
    ChangePassword = "change_password" => None,
    GetBalance = "get_balance" => AtTip,
    GetPrimaryAddress = "get_primary_address" => None,
    GetWalletInfo = "get_wallet_info" => None,
    GetTransfers = "get_transfers" => AtTip,
    GetTransferById = "get_transfer_by_id" => AtTip,
    GetHeight = "get_height" => None,
    Refresh = "refresh" => None,
    RescanBlockchain = "rescan_blockchain" => None,
    BuildPendingTx = "build_pending_tx" => AtTip,
    StakeQuote = "stake_quote" => AtTip,
    Stake = "stake" => AtTip,
    StakeConfirm = "stake_confirm" => AtTip,
    StakeCancel = "stake_cancel" => None,
    SubmitPendingTx = "submit_pending_tx" => None,
    DiscardPendingTx = "discard_pending_tx" => None,
    AbandonTx = "abandon_tx" => None,
    TxAlarm = "tx_alarm" => None,
    TxResend = "tx_resend" => None,
    SetTxNote = "set_tx_note" => None,
    GetTxNote = "get_tx_note" => None,
    CreatePaymentRequest = "create_payment_request" => None,
    ListPaymentRequests = "list_payment_requests" => None,
    MakeUri = "make_uri" => None,
    ParseUri = "parse_uri" => None,
    EstimateTxSizeAndWeight = "estimate_tx_size_and_weight" => None,
    GetDefaultFeePriority = "get_default_fee_priority" => None,
    GetStakedBalance = "get_staked_balance" => AtTip,
    GetStakedOutputs = "get_staked_outputs" => AtTip,
    StakingInfo = "staking_info" => AtTip,
    ShardAlarm = "shard_alarm" => None,
    OperatorAlarm = "operator_alarm" => None,
    OperatorAlarmAcknowledge = "operator_alarm_acknowledge" => None,
    GetDrainBalance = "get_drain_balance" => AtTip,
    Drain = "drain" => AtTip,
    Unstake = "unstake" => AtTip,
    CollectUnstaked = "collect_unstaked" => AtTip,
    AcknowledgeStakingOutcome = "acknowledge_staking_outcome" => None,
    GetTxProof = "get_tx_proof" => AtTip,
    CheckTxProof = "check_tx_proof" => None,
    GetReserveProof = "get_reserve_proof" => AtTip,
    CheckReserveProof = "check_reserve_proof" => None,
    SignMessage = "sign_message" => None,
    VerifyMessage = "verify_message" => None,
    GetShardView = "get_shard_view" => None,
}

#[cfg(test)]
mod tests {
    use super::{Gate, Method};

    /// The gated set is the one the design names (`ENGINE_CADENCE_DRIVER.md`
    /// §3 leg 7, "On the wire"), and the contract lists both refusals for
    /// exactly these methods.
    #[test]
    fn the_gated_methods_are_the_ones_the_design_names() {
        let gated: Vec<&str> = Method::ALL
            .iter()
            .filter(|m| m.gate() == Gate::AtTip)
            .map(|m| m.name())
            .collect();
        assert_eq!(
            gated,
            [
                "get_balance",
                "get_transfers",
                "get_transfer_by_id",
                "build_pending_tx",
                "stake_quote",
                "stake",
                "stake_confirm",
                "get_staked_balance",
                "get_staked_outputs",
                "staking_info",
                "get_drain_balance",
                "drain",
                "unstake",
                "collect_unstaked",
                "get_tx_proof",
                "get_reserve_proof",
            ]
        );
    }

    /// The progress read never waits on the leg it reports on.
    #[test]
    fn the_progress_read_is_never_gated() {
        for name in [
            "get_height",
            "get_wallet_info",
            "refresh",
            "rescan_blockchain",
        ] {
            let method = Method::parse(name).expect(name);
            assert_eq!(method.gate(), Gate::None, "{name}");
        }
    }

    /// The table's gates are the contract's `gate` column: every SPECIFIED
    /// row of `x-shekyl-method-registry` names `AT_TIP` or `NONE`, and the
    /// server gates exactly the methods the contract does. Bites when a
    /// method's gate changes on one side only, and when a SPECIFIED row
    /// carries no gate.
    #[test]
    fn the_gates_are_the_contracts_gate_column() {
        let contract = include_str!("../../../docs/api/wallet_rpc.yaml");
        let start = contract
            .find("\nx-shekyl-method-registry:\n")
            .expect("the contract declares its method registry");
        let mut column = std::collections::BTreeMap::new();
        for line in contract[start + 1..].lines().skip(1) {
            if !line.starts_with("  ") {
                break;
            }
            let Some((name, row)) = line.trim().split_once(": ") else {
                continue;
            };
            let Some(rest) = row.strip_prefix("{ status: SPECIFIED") else {
                continue;
            };
            let gate = match rest {
                ", gate: AT_TIP }" => Gate::AtTip,
                ", gate: NONE }" => Gate::None,
                _ => panic!("{name}: a SPECIFIED row carries its gate: {row}"),
            };
            column.insert(name, gate);
        }
        let table: std::collections::BTreeMap<&str, Gate> =
            Method::ALL.iter().map(|m| (m.name(), m.gate())).collect();
        assert!(
            column.len() > 40,
            "the parse found the registry: {column:?}"
        );
        assert_eq!(table, column);
    }

    #[test]
    fn every_name_parses_to_its_own_method() {
        for method in Method::ALL {
            assert_eq!(Method::parse(method.name()), Some(*method));
        }
        assert_eq!(Method::parse("no_such_method"), None);
    }
}
