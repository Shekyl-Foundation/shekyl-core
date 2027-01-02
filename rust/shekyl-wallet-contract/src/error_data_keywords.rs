// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Every keyword an error's `data` writes is one `data_keywords` publishes
//! (`INPUT_GRAMMAR.md` §16.14).
//!
//! One error of each variant, and of each member of a set a variant
//! carries, is built and its `data` read. Every string in it is a keyword
//! the names table lists under `error`, unless its code and key are named
//! below as holding something else. Red edit: drop a set from
//! `WalletRpcError::data_keywords`, and its words are missing.

use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use serde_json::Value;

use super::*;
use crate::names::{Names, WireNames};
use crate::wire_words::{InternalSignFaultWord, SignFaultWord, SignerFaultWord};

/// The strings an error's `data` writes that are not keywords: the code,
/// the key, and what the value is. Free text, a method name, a hash, a
/// number written as a string, an address or a file name is not a keyword.
/// A row no sample writes is refused, so the table shrinks with `data`.
const NOT_KEYWORDS: &[(&str, &str, &str)] = &[
    (
        "DAEMON_FEE_UNREASONABLE",
        "reason",
        "free text: a sentence (-29109)",
    ),
    (
        "STAKE_STAGE_MISMATCH",
        "verb",
        "a method name, which is snake_case (-29555)",
    ),
    ("RESCAN_BLOCKED", "detail", "free text"),
    ("SHARD_STILL_OPEN", "detail", "free text"),
    ("SHARD_UNFINAL", "detail", "free text"),
    ("SHARD_UNHELD", "detail", "free text"),
    ("SHARD_UNAVAILABLE", "detail", "free text"),
    ("SHARD_VIEW_UNSERVED", "detail", "free text"),
    ("SHARD_NODE_TOR_DOWN", "detail", "free text"),
    ("SHARD_VIEW_BUSY", "detail", "free text"),
    ("STAKE_DAEMON_UNREACHABLE", "detail", "free text"),
    (
        "DERIVATION_SELF_CHECK_FAILED",
        "platform",
        "free text: the platform's own name",
    ),
    (
        "SAVE_DURABILITY_UNCONFIRMED",
        "file_system",
        "free text: the volume's file system, as the OS names it",
    ),
    ("SAVE_IO_FAILED", "error", "free text: the system's words"),
    (
        "CHANNEL_UNENROLLED",
        "fingerprint",
        "hex: the client's fingerprint",
    ),
    (
        "CHANNEL_REVOKED",
        "fingerprint",
        "hex: the client's fingerprint",
    ),
    (
        "DAEMON_RULES_MISMATCH",
        "wallet_digest",
        "hex: a rules digest",
    ),
    (
        "DAEMON_RULES_MISMATCH",
        "daemon_digest",
        "hex: a rules digest",
    ),
    (
        "DAEMON_CHAIN_MISMATCH",
        "wallet_genesis",
        "hex: a genesis hash",
    ),
    (
        "DAEMON_CHAIN_MISMATCH",
        "daemon_genesis",
        "hex: a genesis hash",
    ),
    (
        "DAEMON_VERSION_MISMATCH",
        "wallet_version",
        "a version number",
    ),
    (
        "DAEMON_VERSION_MISMATCH",
        "daemon_version",
        "a version number",
    ),
    ("DAEMON_IS_A_SERVICE", "view", "an address"),
    (
        "INSUFFICIENT_FUNDS",
        "required",
        "an amount, in atomic units",
    ),
    (
        "INSUFFICIENT_FUNDS",
        "shortfall",
        "an amount, in atomic units",
    ),
    (
        "STAKE_AMOUNT_CANNOT_BOND",
        "required",
        "an amount, in atomic units",
    ),
    (
        "STAKE_AMOUNT_CANNOT_BOND",
        "shortfall",
        "an amount, in atomic units",
    ),
    ("STAKE_STATE_UNREADABLE", "file", "a file name"),
    ("STAKE_PENDING_VERSION_UNSUPPORTED", "file", "a file name"),
    (
        "SUBMIT_REJECTED",
        "row",
        "the chain rule that refused it, the node's identifier",
    ),
    (
        "WALLET_CLOSE_BLOCKED",
        "unsubmitted",
        "hex: transaction hashes",
    ),
];

/// One error of each variant. The match makes the list exhaustive: a new
/// variant does not compile until it has a sample here.
macro_rules! one_of_each {
    ($($variant:ident => $samples:expr),+ $(,)?) => {{
        #[allow(dead_code)]
        fn every_variant_has_a_sample(err: &WalletRpcError) {
            match err {
                $(WalletRpcError::$variant { .. } => {})+
            }
        }
        let mut all: Vec<WalletRpcError> = Vec::new();
        $(
            let samples: Vec<WalletRpcError> = $samples.into_iter().collect();
            assert!(!samples.is_empty(), "{} has no sample", stringify!($variant));
            for sample in samples {
                assert!(
                    matches!(sample, WalletRpcError::$variant { .. }),
                    "{}'s sample is {sample:?}",
                    stringify!($variant)
                );
                all.push(sample);
            }
        )+
        all
    }};
}

/// Every member of a keyword set, read from the words the set itself
/// publishes, so the samples do not depend on `data_keywords`.
fn every<T: DeserializeOwned + WireNames>() -> Vec<T> {
    Names::of::<T>()
        .keywords
        .iter()
        .map(|word| serde_json::from_value(Value::from(word.as_str())).expect(word))
        .collect()
}

fn samples() -> Vec<WalletRpcError> {
    use WalletRpcError as E;
    let text = || "words".to_owned();
    let hash = || HashHex::from_bytes([7; 32]);
    let height = shekyl_types::BlockHeight::from_raw;
    let stages = [
        StageNow::Idle,
        StageNow::Gathering,
        StageNow::Ready,
        StageNow::Pending,
        StageNow::Dispatched,
        StageNow::Refused,
    ];
    let verbs = [
        None,
        Some(StageVerb::Stake),
        Some(StageVerb::Cancel),
        Some(StageVerb::Unstake),
    ];
    let files = [
        FamilyFile::Wallet,
        FamilyFile::Keys,
        FamilyFile::CurveTree,
        FamilyFile::PStore,
        FamilyFile::PScan,
        FamilyFile::Pending,
        FamilyFile::Outcomes,
        FamilyFile::Multisig,
        FamilyFile::TxKeys,
    ];
    let attempts = shekyl_rpc_types::shard_refusal::AttemptOutcome::ALL.to_vec();
    one_of_each! {
        Channel => [
            E::Channel(shekyl_rpc_client::WalletChannelFault::NotEnrolled {
                network: Network::Testnet,
                fingerprint: [1; 32],
            }),
            E::Channel(shekyl_rpc_client::WalletChannelFault::Revoked {
                network: Network::Mainnet,
                fingerprint: [2; 32],
            }),
            E::Channel(shekyl_rpc_client::WalletChannelFault::Unreachable),
        ],
        ParseError => [E::ParseError],
        InvalidRequest => [E::InvalidRequest(text())],
        MethodUnknown => [E::MethodUnknown(text())],
        MethodRejected => [E::MethodRejected { method: text(), reason: "a reason" }],
        InvalidParams => [E::InvalidParams(text())],
        InternalError => [E::InternalError(text())],
        Unauthorized => [E::Unauthorized],
        WalletAlreadyOpen => [E::WalletAlreadyOpen],
        WalletClosed => [E::WalletClosed],
        WalletFileExists => files.map(|file| E::WalletFileExists { file }),
        WalletFileMissing => [E::WalletFileMissing],
        InvalidPassword => [E::InvalidPassword],
        WalletSessionEnded => [E::WalletSessionEnded],
        WalletNetworkMismatch => every::<Network>()
            .into_iter()
            .map(|wallet| E::WalletNetworkMismatch { wallet, expected: wallet }),
        WalletLockedElsewhere => [E::WalletLockedElsewhere],
        WalletDirMissing => [E::WalletDirMissing],
        WalletFileAccessDenied => [E::WalletFileAccessDenied],
        WalletFileCorrupt => [E::WalletFileCorrupt],
        WalletFileVersionUnsupported => [E::WalletFileVersionUnsupported],
        WalletFileIoFailed => [E::WalletFileIoFailed],
        WalletCloseBlocked => [E::WalletCloseBlocked {
            unsubmitted: vec![hash().to_string()],
            submitting: 1,
        }],
        CurveTreeUnavailable => [E::CurveTreeUnavailable],
        CurveTreeStoreUnusable => CurveTreeStoreCause::MEMBERS
            .iter()
            .map(|&cause| E::CurveTreeStoreUnusable { cause }),
        RandomSourceCheckFailed => [E::RandomSourceCheckFailed],
        SpendKeyDerivationFailed => [E::SpendKeyDerivationFailed],
        DerivationSelfCheckFailed => [E::DerivationSelfCheckFailed { platform: text() }],
        WalletInUse => [E::WalletInUse],
        WalletChanged => [E::WalletChanged],
        WalletFileUnusable => files.map(|file| E::WalletFileUnusable { file }),
        BodyStoreIncomplete => [E::BodyStoreIncomplete],
        DaemonUnreachable => [E::DaemonUnreachable],
        DaemonSyncing => [E::DaemonSyncing],
        WalletBehind => [E::WalletBehind {
            wallet_height: 1,
            daemon_height: 2,
            blocks_behind: 1,
        }],
        RescanIncomplete => [E::RescanIncomplete],
        RescanBlocked => [E::RescanBlocked { detail: text() }],
        RefreshCancelled => [E::RefreshCancelled],
        DaemonProtocolViolation => [E::DaemonProtocolViolation],
        DaemonVersionMismatch => [
            E::DaemonVersionMismatch { wallet_version: 2, daemon_version: Some(1) },
            E::DaemonVersionMismatch { wallet_version: 1, daemon_version: Some(2) },
            E::DaemonVersionMismatch { wallet_version: 1, daemon_version: None },
        ],
        DaemonRulesMismatch => [E::DaemonRulesMismatch {
            wallet_digest: hash(),
            daemon_digest: hash(),
        }],
        DaemonNetworkMismatch => every::<Network>()
            .into_iter()
            .map(|wallet| E::DaemonNetworkMismatch { wallet, daemon: wallet }),
        DaemonChainMismatch => every::<Network>().into_iter().map(|network| {
            E::DaemonChainMismatch {
                network,
                wallet_genesis: hash(),
                daemon_genesis: hash(),
            }
        }),
        DaemonIsAService => [
            E::DaemonIsAService { view: None },
            E::DaemonIsAService { view: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 1))) },
        ],
        DaemonGrantRefused => [E::DaemonGrantRefused],
        DaemonPeerCheckFailed => [E::DaemonPeerCheckFailed],
        ChainUnstable => [E::ChainUnstable],
        ResyncRequired => [FinalityBreach::Measured, FinalityBreach::RecordEnded].map(|breach| {
            E::ResyncRequired {
                depth: 1,
                finality_depth: 2,
                breach,
                history_cleared: true,
            }
        }),
        InvalidRecipient => [E::InvalidRecipient],
        Address => shekyl_engine_core::engine::AddressClass::ALL
            .into_iter()
            .map(|class| E::Address { class }),
        InsufficientFunds => [E::InsufficientFunds {
            short: FundsShort { required: 2, shortfall: 1 },
        }],
        FeeEstimationFailed => [E::FeeEstimationFailed],
        DaemonFeeUnreasonable => [E::DaemonFeeUnreasonable {
            reason: "a reason",
            rate: 1,
            bound: 2,
        }],
        WalletUnsynced => [E::WalletUnsynced],
        OutputTooFresh => [E::OutputTooFresh { wait_blocks: 1 }],
        ChainTooShortToSpend => [E::ChainTooShortToSpend {
            synced_height: 1,
            ref_anchor_age: 2,
        }],
        SpendUnavailableRebuilding => [E::SpendUnavailableRebuilding],
        SubmitAlreadyPending => [E::SubmitAlreadyPending],
        SubmitLoopBreakerTripped => every::<RejectCause>()
            .into_iter()
            .map(|cause| E::SubmitLoopBreakerTripped { cause }),
        ReanchorUnavailable => [E::ReanchorUnavailable],
        ReselectionRequired => [E::ReselectionRequired],
        DaemonFeeResponseInvalid => [E::DaemonFeeResponseInvalid],
        SignerFailed => SignerFaultWord::MEMBERS
            .iter()
            .map(|&word| SignFaultWord::Signer(word))
            .chain(InternalSignFaultWord::MEMBERS.iter().map(|&word| SignFaultWord::Builder(word)))
            .map(|fault| E::SignerFailed { fault }),
        TooManyInputs => [E::TooManyInputs { count: 2, limit: 1 }],
        TooManyOutputs => [E::TooManyOutputs { count: 2, limit: 1 }],
        InputPathMismatch => [E::InputPathMismatch { input: 0 }],
        InputUnspendable => [E::InputUnspendable { input: 0 }],
        SaveUnwritable => SaveTarget::MEMBERS
            .iter()
            .map(|&target| E::SaveUnwritable { target, of: SaveOf::Send }),
        SaveDurabilityUnconfirmed => [E::SaveDurabilityUnconfirmed {
            file_system: text(),
            of: SaveOf::Staking,
        }],
        SaveDiskFull => [E::SaveDiskFull { of: SaveOf::Send }],
        SaveFileHeld => [E::SaveFileHeld { of: SaveOf::Send }],
        SaveIoFailed => SaveStep::MEMBERS.iter().map(|&step| E::SaveIoFailed {
            step,
            error: text(),
            of: SaveOf::Send,
        }),
        SaveRenameUnconfirmed => [E::SaveRenameUnconfirmed { of: SaveOf::Send }],
        SaveInternalFault => [E::SaveInternalFault { of: SaveOf::Send }],
        SaveOnNetworkDrive => [E::SaveOnNetworkDrive { of: SaveOf::Send }],
        TxBytesMissing => [E::TxBytesMissing],
        TxUnheld => [E::TxUnheld { words: "words" }],
        ReservationUnknown => [E::ReservationUnknown],
        SnapshotInvalidated => [E::SnapshotInvalidated],
        ContentGenMismatch => [E::ContentGenMismatch { content_gen: 1 }],
        SubmitAmbiguous => [E::SubmitAmbiguous],
        SubmitRejected => every::<RejectCause>().into_iter().flat_map(|cause| {
            [
                E::SubmitRejected { cause, row: None, ended: None },
                E::SubmitRejected { cause, row: Some(hash().to_string()), ended: Some(true) },
            ]
        }),
        ProofMalformed => [E::ProofMalformed],
        ProofTxSecretUnavailable => [E::ProofTxSecretUnavailable],
        ProofTxKeysUnavailable => TxKeysCause::MEMBERS
            .iter()
            .map(|&cause| E::ProofTxKeysUnavailable { cause }),
        TxKeyUnstored => TxKeyUnstoredCause::MEMBERS
            .iter()
            .map(|&cause| E::TxKeyUnstored { cause }),
        ProofOutputsEmpty => [E::ProofOutputsEmpty],
        ProofTxUnknown => [E::ProofTxUnknown],
        ProofTxUnconfirmed => [E::ProofTxUnconfirmed],
        ProofDaemonSyncing => [E::ProofDaemonSyncing],
        ProofDamaged => [E::ProofDamaged],
        UnknownTransferId => [E::UnknownTransferId],
        AbandonStateForbids => every::<crate::TransferState>()
            .into_iter()
            .map(|state| E::AbandonStateForbids { state }),
        StakeInFlight => [E::StakeInFlight],
        StakeRecordMoved => [E::StakeRecordMoved],
        StakeRecoveredPendingReopen => [E::StakeRecoveredPendingReopen],
        StakeSuperseded => [E::StakeSuperseded],
        StakeFoundationUnacknowledged => [E::StakeFoundationUnacknowledged],
        StakeNothingToBond => [
            NothingToBond::NoneClosed,
            NothingToBond::NoneFinal { final_at: height(5) },
            NothingToBond::NonePriced { admissible_at: height(6) },
        ]
        .map(E::StakeNothingToBond),
        StakeStageMismatch => stages.iter().flat_map(|&stage| {
            verbs.map(|verb| E::StakeStageMismatch(StageMismatch { stage, verb }))
        }),
        StakeEngineAbsent => [E::StakeEngineAbsent],
        UnstakeNothingStaked => [E::UnstakeNothingStaked],
        UnstakeBondConfirming => [E::UnstakeBondConfirming],
        UnstakeExitInProgress => [E::UnstakeExitInProgress],
        CollectExitMissing => [E::CollectExitMissing],
        CollectImmature => [E::CollectImmature],
        CollectDustRemainder => [E::CollectDustRemainder],
        CollectPassInFlight => [E::CollectPassInFlight],
        StakeRecordsUnloaded => StakeRecordsCause::MEMBERS
            .iter()
            .map(|&cause| E::StakeRecordsUnloaded { cause }),
        StakeStateVersionUnsupported => [E::StakeStateVersionUnsupported {
            file: text(),
            found: 1,
            expected: 2,
        }],
        StakePendingVersionUnsupported => [
            E::StakePendingVersionUnsupported { file: Some(text()), found: 1, expected: 2 },
            E::StakePendingVersionUnsupported { file: None, found: 1, expected: 2 },
        ],
        StakeStateUnreadable => [E::StakeStateUnreadable],
        ShardStillOpen => [E::ShardStillOpen { shard_id: 1, detail: text() }],
        ShardUnfinal => [E::ShardUnfinal {
            shard_id: 1,
            close_height: 2,
            final_height: 3,
            current_height: 2,
        }],
        ShardUnheld => [E::ShardUnheld { shard_id: 1 }],
        ShardUnavailable => [E::ShardUnavailable {
            shard_id: 1,
            failed: shekyl_rpc_types::shard_refusal::FetchFailed::new(1, attempts)
                .expect("one holder, every outcome"),
        }],
        ShardViewUnserved => ShardViewUnservedCause::MEMBERS
            .iter()
            .map(|&cause| E::ShardViewUnserved { cause, detail: text() }),
        ShardNodeTorDown => [E::ShardNodeTorDown { detail: text() }],
        ShardViewBusy => [E::ShardViewBusy { detail: text() }],
        StakeDaemonUnreachable => [E::StakeDaemonUnreachable { detail: text() }],
        StakeAmountCannotBond => [E::StakeAmountCannotBond { required: 2, shortfall: 1 }],
        ServingTorUnusable => [E::ServingTorUnusable],
        ServingIdentityUnavailable => [E::ServingIdentityUnavailable],
        StakeFundsReturning => [E::StakeFundsReturning],
        MessageSigUnsupportedScheme => [E::MessageSigUnsupportedScheme { scheme: 9 }],
        MessageSigVerifyFailed => [E::MessageSigVerifyFailed],
        MessageSigCorrupted => [E::MessageSigCorrupted],
    }
}

/// The strings at `value`, each with the key it sits under.
fn strings<'a>(key: &'a str, value: &'a Value, out: &mut Vec<(&'a str, &'a str)>) {
    match value {
        Value::String(word) => out.push((key, word)),
        Value::Array(items) => items.iter().for_each(|item| strings(key, item, out)),
        Value::Object(fields) => fields
            .iter()
            .for_each(|(key, item)| strings(key, item, out)),
        _ => {}
    }
}

#[test]
fn every_keyword_an_errors_data_writes_is_published() {
    let mut names = Names::default();
    WalletRpcError::data_keywords(&mut names);
    let published: BTreeSet<&str> = names.keywords.iter().map(String::as_str).collect();
    let mut used = BTreeSet::new();
    let mut faults = Vec::new();
    for err in samples() {
        let Some(data) = err.data() else { continue };
        let code = err.code().name();
        let mut found = Vec::new();
        strings("", &data, &mut found);
        for (key, word) in found {
            if let Some(row) = NOT_KEYWORDS
                .iter()
                .find(|(c, k, _)| *c == code && *k == key)
            {
                used.insert((row.0, row.1));
                continue;
            }
            if !published.contains(word) {
                faults.push(format!("{code} data.{key}: `{word}` is not published"));
            }
        }
    }
    for (code, key, _) in NOT_KEYWORDS {
        if !used.contains(&(*code, *key)) {
            faults.push(format!(
                "NOT_KEYWORDS names {code} data.{key}, which no sample writes"
            ));
        }
    }
    faults.sort();
    faults.dedup();
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}
