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
//!
//! A row also names the method's parameter and reply types, so the field
//! names on this wire are reachable from the table. A keyword and an error's
//! `data` are not (`INPUT_GRAMMAR.md` §16.11). The committed list,
//! `docs/generated/wallet_rpc_names.tsv`, is this table's rendering, and the
//! grammar's walk gate reads it.

#[cfg(test)]
use crate::{
    fees, lifecycle, message_signing, notes, proofs, queries, receiving, send, staking,
    staking_actions, types::*,
};
#[cfg(test)]
use shekyl_wallet_contract::{
    names::Names,
    shard_view::{GetShardViewParams, ShardViewResult},
    stake_request::{StakeChoiceParams, StakeConfirmParams, StakeQuoteResult},
};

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
    ($($variant:ident = $name:literal ($params:ty) -> $reply:ty => $gate:ident,)*) => {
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

            /// The names of the method's parameters and of its reply.
            #[cfg(test)]
            pub(crate) fn wire_names(self) -> (Names, Names) {
                match self {
                    $(Self::$variant => (Names::of::<$params>(), Names::of::<$reply>()),)*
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
    GetVersion = "get_version"(()) -> GetVersionResult => None,
    CreateWallet = "create_wallet"(lifecycle::CreateWalletParams) -> CreateWalletResult => None,
    RestoreWallet = "restore_wallet"(lifecycle::RestoreWalletParams) -> OpenWalletResult => None,
    OpenWallet = "open_wallet"(lifecycle::OpenWalletParams) -> OpenWalletResult => None,
    CloseWallet = "close_wallet"(()) -> () => None,
    ChangePassword = "change_password"(lifecycle::ChangePasswordParams) -> () => None,
    GetBalance = "get_balance"(()) -> GetBalanceResult => AtTip,
    GetPrimaryAddress = "get_primary_address"(()) -> GetPrimaryAddressResult => None,
    GetWalletInfo = "get_wallet_info"(()) -> GetWalletInfoResult => None,
    GetTransfers = "get_transfers"(queries::GetTransfersParams) -> GetTransfersResult => AtTip,
    GetTransferById = "get_transfer_by_id"(queries::GetTransferByIdParams)
        -> GetTransferByIdResult => AtTip,
    GetHeight = "get_height"(()) -> GetHeightResult => None,
    Refresh = "refresh"(()) -> RefreshResult => None,
    RescanBlockchain = "rescan_blockchain"(()) -> RescanBlockchainResult => None,
    BuildPendingTx = "build_pending_tx"(send::BuildPendingTxParams)
        -> BuildPendingTxResult => AtTip,
    StakeQuote = "stake_quote"(StakeChoiceParams) -> StakeQuoteResult => AtTip,
    Stake = "stake"(lifecycle::StakeParams) -> StakeResult => AtTip,
    StakeConfirm = "stake_confirm"(StakeConfirmParams) -> () => AtTip,
    StakeCancel = "stake_cancel"(()) -> () => None,
    SubmitPendingTx = "submit_pending_tx"(send::SubmitPendingTxParams)
        -> SubmitPendingTxResult => None,
    DiscardPendingTx = "discard_pending_tx"(send::DiscardPendingTxParams)
        -> DiscardPendingTxResult => None,
    AbandonTx = "abandon_tx"(send::AbandonTxParams) -> AbandonTxResult => None,
    TxAlarm = "tx_alarm"(()) -> Vec<TxAlarmView> => None,
    TxResend = "tx_resend"(send::TxResendParams) -> SubmitPendingTxResult => None,
    SetTxNote = "set_tx_note"(notes::SetTxNoteParams) -> SetTxNoteResult => None,
    GetTxNote = "get_tx_note"(notes::GetTxNoteParams) -> GetTxNoteResult => None,
    CreatePaymentRequest = "create_payment_request"(receiving::CreatePaymentRequestParams)
        -> CreatePaymentRequestResult => None,
    ListPaymentRequests = "list_payment_requests"(receiving::ListPaymentRequestsParams)
        -> ListPaymentRequestsResult => None,
    MakeUri = "make_uri"(receiving::MakeUriParams) -> MakeUriResult => None,
    ParseUri = "parse_uri"(receiving::ParseUriParams) -> ParseUriResult => None,
    EstimateTxSizeAndWeight = "estimate_tx_size_and_weight"(fees::EstimateTxSizeAndWeightParams)
        -> EstimateTxSizeAndWeightResult => None,
    GetDefaultFeePriority = "get_default_fee_priority"(fees::GetDefaultFeePriorityParams)
        -> GetDefaultFeePriorityResult => None,
    GetStakedBalance = "get_staked_balance"(()) -> GetStakedBalanceResult => AtTip,
    GetStakedOutputs = "get_staked_outputs"(staking::GetStakedOutputsParams)
        -> GetStakedOutputsResult => AtTip,
    StakingInfo = "staking_info"(()) -> StakingInfoDetailResult => AtTip,
    ShardAlarm = "shard_alarm"(()) -> ShardAlarmResult => None,
    OperatorAlarm = "operator_alarm"(()) -> OperatorAlarmResult => None,
    OperatorAlarmAcknowledge = "operator_alarm_acknowledge"(OperatorAlarmAcknowledgeParams)
        -> OperatorAlarmAcknowledgeResult => None,
    Unstake = "unstake"(staking_actions::ExitParams) -> UnstakeResult => AtTip,
    CollectUnstaked = "collect_unstaked"(staking_actions::ExitParams)
        -> CollectUnstakedResult => AtTip,
    AcknowledgeStakingOutcome = "acknowledge_staking_outcome"(AcknowledgeStakingOutcomeParams)
        -> AcknowledgeStakingOutcomeResult => None,
    GetTxProof = "get_tx_proof"(proofs::GetTxProofParams) -> GetTxProofResult => AtTip,
    CheckTxProof = "check_tx_proof"(proofs::CheckTxProofParams) -> CheckTxProofResult => None,
    GetReserveProof = "get_reserve_proof"(proofs::GetReserveProofParams)
        -> GetReserveProofResult => AtTip,
    CheckReserveProof = "check_reserve_proof"(proofs::CheckReserveProofParams)
        -> CheckReserveProofResult => None,
    SignMessage = "sign_message"(message_signing::SignMessageParams) -> SignMessageResult => None,
    VerifyMessage = "verify_message"(message_signing::VerifyMessageParams)
        -> VerifyMessageResult => None,
    GetShardView = "get_shard_view"(GetShardViewParams) -> ShardViewResult => None,
}

#[cfg(test)]
mod tests {
    use super::{Gate, Method};
    use std::path::PathBuf;

    /// The committed list of the names on this wire.
    fn names_file() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/generated/wallet_rpc_names.tsv")
    }

    /// One line per method, parameter and reply field, in table order, and
    /// every type whose listed names are not the ones serde reads.
    fn render_names() -> (String, Vec<String>) {
        let mut out = String::from("# method\tkind\tholder\tname\n");
        let mut faults = Vec::new();
        for method in Method::ALL {
            let name = method.name();
            out.push_str(&format!("{name}\tmethod\t\t{name}\n"));
            let (parameters, mut fields) = method.wire_names();
            // `create_wallet` moves the seed in after encoding. The table
            // publishes the keys of a value that function produced.
            if *method == Method::CreateWallet {
                crate::lifecycle::hold_create_wallet_names(&mut fields);
            }
            let mut keywords: Vec<String> = Vec::new();
            for (kind, names) in [("parameter", parameters), ("field", fields)] {
                for row in names.rows {
                    out.push_str(&format!("{name}\t{kind}\t{}\t{}\n", row.holder, row.name));
                }
                for word in names.keywords {
                    if !keywords.contains(&word) {
                        keywords.push(word);
                    }
                }
                faults.extend(names.faults);
            }
            for word in keywords {
                out.push_str(&format!("{name}\tkeyword\t\t{word}\n"));
            }
        }
        // An error's `data` is not reachable from the table; its keywords are
        // the sets `WalletRpcError::data` writes (`INPUT_GRAMMAR.md` §16.14).
        let mut data = shekyl_wallet_contract::names::Names::default();
        shekyl_wallet_contract::error::WalletRpcError::data_keywords(&mut data);
        for word in data.keywords {
            out.push_str(&format!("error\tkeyword\t\t{word}\n"));
        }
        faults.extend(data.faults);
        // Every error code's name, which a client reads beside its number:
        // the walk gate holds each segment to IG-4 (`INPUT_GRAMMAR.md`
        // §16.14, IG-Q86).
        for code in shekyl_wallet_contract::error::WalletRpcErrorCode::ALL {
            out.push_str(&format!("error\tcode\t\t{}\n", code.name()));
        }
        (out, faults)
    }

    /// The committed list is this table's rendering. After a change to a
    /// wire type, run the ignored writer below.
    #[test]
    fn the_committed_names_are_the_tables() {
        let (rendered, faults) = render_names();
        assert!(faults.is_empty(), "{}", faults.join("\n"));
        let committed = std::fs::read_to_string(names_file()).expect("the committed names");
        assert_eq!(
            committed.replace("\r\n", "\n"),
            rendered,
            "run: cargo test -p shekyl-wallet-rpc --lib -- --ignored write_the_names"
        );
    }

    /// `LONGEST_KEYWORD`, from which a reader's kept-word maximum is
    /// derived, is the longest keyword the table publishes. Red edit: give
    /// a set a longer word.
    #[test]
    fn the_longest_keyword_is_the_stated_one() {
        let (rendered, _) = render_names();
        let longest = rendered
            .lines()
            .filter_map(|line| {
                let cells: Vec<&str> = line.split('\t').collect();
                (cells.get(1) == Some(&"keyword"))
                    .then(|| cells.get(3).map_or(0, |word| word.len()))
            })
            .max()
            .expect("the table publishes keywords");
        assert_eq!(longest, shekyl_wallet_contract::keyword::LONGEST_KEYWORD);
    }

    #[test]
    #[ignore = "writes docs/generated/; run on purpose after a change to a wire type"]
    fn write_the_names() {
        let (rendered, faults) = render_names();
        assert!(faults.is_empty(), "{}", faults.join("\n"));
        std::fs::write(names_file(), rendered).expect("write the names");
    }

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
