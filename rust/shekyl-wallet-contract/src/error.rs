// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `WalletRpcError` and the stable JSON-RPC error-code table from
//! `docs/api/wallet_rpc.yaml` (`WalletRpcErrorCode`).

use crate::staking_wire::{StakeStageWord, StakeVerbWord};
use serde_json::{json, Value};
use shekyl_engine_core::engine::error::{
    FeeEstimatorError, FinalityBreach, FinalityStop, RetryableRejectCause, TerminalErrorKind,
};
use shekyl_engine_core::engine::sync::{RescanFailure, TipRefusal};
use shekyl_engine_core::engine::{AddressClass, ResendError, SubmitError};
use shekyl_engine_core::CreatePaymentRequestError;
use shekyl_engine_core::{
    CurveTreeIngestFault, IoError, KeyError, NothingToBond, OpenError, PScanStartError,
    PendingTxError, PersistenceError, RefreshError, SendError, ServingStartError, SetTxNoteError,
    ShardNotReady, SignFault, StageMismatch, StageNow, StageVerb, StakeError, StoreOpenFault,
    MAX_OUTPUTS,
};
use shekyl_engine_file::{FamilyFile, PayloadError, WalletEnvelopeError, WalletFileError};
use shekyl_engine_state::WalletLedgerError;
use shekyl_engine_state::{PaymentRequestLabelTooLong, SetNoteError, TxNoteTooLong};
use shekyl_rpc_client::{DaemonFault, HashHex, IdentityMismatch, Network};
use shekyl_types::ShardId;
use thiserror::Error;

pub use crate::shard_view::ShardViewUnservedCause;
pub use shekyl_rpc_types::shard_refusal::FetchFailed;

/// A definite daemon rejection as the wallet RPC contract names it: the
/// `-29106` data's `cause` and `-29114`'s (`docs/api/wallet_rpc.yaml`).
///
/// The wallet contract's own vocabulary. The daemon's wire spells its
/// causes as one-key states since `CORE_RPC_VERSION` 4.0 (IG-Q76); this
/// contract keeps the words its callers read until it is renamed in its
/// own right.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RejectCause {
    /// The bytes do not parse, or break a structural or static rule.
    Malformed,
    /// Below the fee floor.
    FeeTooLow,
    /// Another transaction consumes one of this one's inputs.
    DoubleSpendConflict,
    /// The FCMP++ reference block's root is no longer the chain's.
    StaleRoot,
    /// The reference block is younger than the minimum age.
    ReferenceTooRecent,
    /// The daemon does not know the reference block.
    ReferenceUnknown,
    /// A consensus row refused the transaction; the row rides beside it.
    ConsensusRule,
    /// A cause this build does not know: the fail-safe disposition.
    Unrecognized,
}

impl RejectCause {
    /// Why the node refused, in words for the person who sent the payment:
    /// `-29106`'s message, and the only copy of these words. What to do
    /// next is the client's to add, since it depends on what the client
    /// did with the reservation.
    ///
    /// `row` is the consensus row beside [`Self::ConsensusRule`].
    #[must_use]
    pub fn reason(self, row: Option<&str>) -> String {
        match self {
            Self::Malformed => "the node could not accept the payment as it was built",
            Self::FeeTooLow => "the fee is below what the network accepts now",
            Self::DoubleSpendConflict => {
                "some of the money in this payment is already being spent by another \
                 transaction, either an earlier send of yours or one from another copy of this \
                 wallet"
            }
            Self::StaleRoot => {
                "this payment was prepared from an older view of the chain, which the node no \
                 longer accepts"
            }
            Self::ReferenceTooRecent => {
                "this payment was prepared from a block that is still too new for the node to \
                 accept"
            }
            Self::ReferenceUnknown => {
                "this payment was prepared from a block the node does not have"
            }
            Self::ConsensusRule => {
                let rule = row.map_or_else(String::new, |row| format!(" (rule {row})"));
                return format!("the network's rules do not allow this payment{rule}");
            }
            Self::Unrecognized => {
                "the node refused this payment for a reason this version of the wallet does not \
                 know"
            }
        }
        .to_owned()
    }
}

/// The Foundation CompleteTree terms, stated to the operator on the path
/// that would take them on (`COMPLETETREE_ACTIVATION.md` §5).
///
/// Item 5 ("durability credit is genesis-gated") was removed on 2026-12-09
/// with the genesis identity set, and the reinstatement sentence says a
/// fresh CompleteTree bond. A wording change lands in this constant, in
/// `docs/api/wallet_rpc.yaml`, and in §5 together.
///
/// # One text, two surfaces, and a gate that keeps them one
///
/// This constant is the body of [`WalletRpcError::StakeFoundationUnacknowledged`]
/// (`-29506`) and what the CLI prints before it will accept the typed
/// phrase. Both read *this*; neither keeps a copy. The contract carries the
/// same words in `docs/api/wallet_rpc.yaml`, and
/// `foundation_warning_matches_the_published_contract` compares the two
/// whitespace-normalized — so a wording change that lands in only one of
/// them fails the suite instead of leaving a client implementer reading
/// terms the server no longer states.
///
/// It is deliberately not a `format!` with substituted numbers: every
/// figure it could have interpolated (a bond floor, a disk estimate) would
/// be a second thing to keep true, and the terms that matter here are
/// structural — never earns, grows forever, slash side live — not
/// numeric.
pub const FOUNDATION_POSTURE_WARNING: &str = "\
Foundation CompleteTree posture — read before confirming.
This bond declares your node a whole-corpus archival backstop. It is not a staking product:
1. It never earns. CompleteTree holdings are excluded from the reward market by holdings shape, permanently. This is not a phase or a promotion path.
2. The obligation grows forever. You commit to storing and serving every frozen shard the chain ever produces. Disk consumption is unbounded and monotone. Your drive space is your commitment.
3. The penalty side is fully live. You are challenged like any archiver, over the entire frozen corpus. Missed service inside the tolerance window is absorbed; crossing it burns your whole bond and clears your holdings, and nothing reinstates this record. Serving again, as a CompleteTree or in the market, requires a fresh bond under a new persona.
4. Capital is locked at zero yield. The bond floor is nominal, but it is collateral against the largest possible obligation.
To proceed, confirm that you are choosing a non-earning, unbounded-storage service posture.
CLI: type exactly: `serve without reward` — RPC: set `acknowledge_non_earning_unbounded: true`.";

/// Declare the code table once: the enum, [`WalletRpcErrorCode::ALL`] and
/// [`WalletRpcErrorCode::name`] come from the same list, so the set a test
/// compares with the contract is the set the server can emit, under the
/// names the contract spells.
macro_rules! wallet_rpc_error_codes {
    ($($(#[$doc:meta])* $name:ident = $value:literal => $wire:literal,)*) => {
        /// Allocated application / protocol error codes (spec enum).
        ///
        /// Emitting a code outside this set is a conformance failure. RESERVED-range
        /// codes land in the sub-PR that implements their method (rule 21).
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(i32)]
        pub enum WalletRpcErrorCode {
            $($(#[$doc])* $name = $value,)*
        }

        impl WalletRpcErrorCode {
            /// Every allocated code, in declaration order: exactly the
            /// contract's `WalletRpcErrorCode` enum
            /// (`docs/api/wallet_rpc.yaml`), both directions, by test.
            pub const ALL: &'static [Self] = &[$(Self::$name,)*];

            /// The contract's name for this code (the comment beside it in
            /// `wallet_rpc.yaml`'s enum), for a surface that reports a code by
            /// name rather than number.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$name => $wire,)*
                }
            }
        }
    };
}

wallet_rpc_error_codes! {
    /// JSON-RPC parse error.
    ParseError = -32700 => "PARSE_ERROR",
    /// JSON-RPC invalid request.
    InvalidRequest = -32600 => "INVALID_REQUEST",
    /// JSON-RPC method not found (also covers RESERVED / not-yet-implemented).
    MethodUnknown = -32601 => "METHOD_UNKNOWN",
    /// JSON-RPC invalid params.
    InvalidParams = -32602 => "INVALID_PARAMS",
    /// JSON-RPC internal error.
    InternalError = -32603 => "INTERNAL_ERROR",
    /// A wallet is already open; close first.
    WalletAlreadyOpen = -29000 => "WALLET_ALREADY_OPEN",
    /// No wallet is open.
    WalletClosed = -29001 => "WALLET_CLOSED",
    /// Create refused: wallet file already exists.
    WalletFileExists = -29002 => "WALLET_FILE_EXISTS",
    /// Open failed: no such wallet file.
    WalletFileMissing = -29003 => "WALLET_FILE_MISSING",
    /// Open / change_password: MAC / password failure.
    InvalidPassword = -29004 => "INVALID_PASSWORD",
    // -29005 CAPABILITY_FORBIDS is RETIRED (never reuse): FULL is the
    // only capability (rule 23), so no operation can be refused on
    // capability grounds. The number stays recorded in wallet_rpc.yaml
    // so it is never reallocated with a new meaning.
    /// The open wallet's session has ended (its key actor or its ledger
    /// owner stopped; the key material is wiped); close and reopen the
    /// wallet, then retry.
    WalletSessionEnded = -29006 => "WALLET_SESSION_ENDED",
    /// Open: the wallet file belongs to a different network than this
    /// server runs (`data`: `wallet`, `expected`).
    WalletNetworkMismatch = -29007 => "WALLET_NETWORK_MISMATCH",
    /// Open / create: another process holds the wallet's lock — it is
    /// open elsewhere.
    WalletLockedElsewhere = -29008 => "WALLET_LOCKED_ELSEWHERE",
    /// Create: the wallet directory does not exist.
    WalletDirMissing = -29009 => "WALLET_DIR_MISSING",
    /// Wallet files: the filesystem refused access.
    WalletFileAccessDenied = -29010 => "WALLET_FILE_ACCESS_DENIED",
    /// Wallet files: the contents are damaged or not a wallet's.
    WalletFileCorrupt = -29011 => "WALLET_FILE_CORRUPT",
    /// Wallet files: written by a version or in a shape this build cannot
    /// read.
    WalletFileVersionUnsupported = -29012 => "WALLET_FILE_VERSION_UNSUPPORTED",
    /// Wallet files: a read or write failed underneath (disk, filesystem).
    WalletFileIoFailed = -29013 => "WALLET_FILE_IO_FAILED",
    /// Close: transactions are in flight (`data`: `count`); submit or
    /// discard them first.
    WalletCloseBlocked = -29014 => "WALLET_CLOSE_BLOCKED",
    /// The wallet's curve-tree membership data is unavailable for this
    /// session; close and reopen the wallet.
    CurveTreeUnavailable = -29015 => "CURVE_TREE_UNAVAILABLE",
    /// Open: the wallet's curve-tree store (`.curvetree`) is damaged, from
    /// a version this build cannot read, from another chain, or not a store
    /// at all. It is rebuilt from the chain once deleted; `data.cause` says
    /// which.
    CurveTreeStoreUnusable = -29016 => "CURVE_TREE_STORE_UNUSABLE",
    /// Open: this computer's random-number source failed the wallet's
    /// check, so the wallet did not open. Only a `conformance` build runs
    /// the check.
    RandomSourceCheckFailed = -29017 => "RANDOM_SOURCE_CHECK_FAILED",
    /// Create, restore, open: this binary failed its address-derivation
    /// self-check, so nothing was derived or written. `data.platform` names
    /// the build to replace.
    DerivationSelfCheckFailed = -29018 => "DERIVATION_SELF_CHECK_FAILED",
    /// Create, restore, open: the spend key this binary derived from the
    /// seed is not a valid key, so the wallet was not created or opened.
    SpendKeyDerivationFailed = -29019 => "SPEND_KEY_DERIVATION_FAILED",
    /// Close, stake: a request in progress is using the open wallet, so
    /// this request did nothing and the wallet stays open; wait for that
    /// request to finish, then send this one again.
    WalletInUse = -29020 => "WALLET_IN_USE",
    /// Stake: the open wallet changed while the request was in flight, so
    /// it did nothing; open the wallet meant, then stake again.
    WalletChanged = -29021 => "WALLET_CHANGED",
    /// Open: the file of the shard bodies a staking wallet serves
    /// (`.pstore`) is not a store. Such a file holds nothing; it is made
    /// again once deleted.
    BodyStoreIncomplete = -29022 => "BODY_STORE_INCOMPLETE",
    /// Open, create: the wallet could not make one of its own files this
    /// account's alone (a link, another account's file, a file that would
    /// not take the change), and did not open. `data.file` says which file.
    WalletFileUnusable = -29023 => "WALLET_FILE_UNUSABLE",
    /// Build: address parse / network check failed.
    InvalidRecipient = -29100 => "INVALID_RECIPIENT",
    /// Build: spendable balance too low.
    InsufficientFunds = -29101 => "INSUFFICIENT_FUNDS",
    /// Build: daemon fee query failed.
    FeeEstimationFailed = -29102 => "FEE_ESTIMATION_FAILED",
    /// Submit: unknown / expired reservation handle.
    ReservationUnknown = -29103 => "RESERVATION_UNKNOWN",
    /// Submit: reorg raced the reservation.
    SnapshotInvalidated = -29104 => "SNAPSHOT_INVALIDATED",
    /// Submit: `seen_gen` ≠ `content_gen` (CT-5d).
    ContentGenMismatch = -29105 => "CONTENT_GEN_MISMATCH",
    /// Submit: definite daemon rejection.
    SubmitRejected = -29106 => "SUBMIT_REJECTED",
    /// Submit: transport-level ambiguity.
    SubmitAmbiguous = -29107 => "SUBMIT_AMBIGUOUS",
    /// `abandon_tx`: the send's state forbids abandoning (`confirmed`
    /// is on chain; `failed` was never relayed). A state conflict, not
    /// a bad request — refresh the view and re-decide.
    AbandonStateForbids = -29108 => "ABANDON_STATE_FORBIDS",
    /// Build / fee quote: the daemon's fee snapshot failed
    /// well-formedness (non-monotonic tier band, or a tier above the
    /// absolute per-weight cap). The daemon *answered*; the wallet
    /// refused what it said — distinct from `-29102`'s "the fee query
    /// itself failed" (rule 82).
    DaemonFeeUnreasonable = -29109 => "DAEMON_FEE_UNREASONABLE",
    /// Build: the wallet has not synced any blocks yet.
    WalletUnsynced = -29110 => "WALLET_UNSYNCED",
    /// Build: funds exist but wait on the membership-data rebuild.
    SpendUnavailableRebuilding = -29111 => "SPEND_UNAVAILABLE_REBUILDING",
    /// Build: an output is too fresh for the reference block
    /// (`data`: `wait_blocks`).
    OutputTooFresh = -29112 => "OUTPUT_TOO_FRESH",
    /// Build: the chain is too short to anchor a reference block
    /// (`data`: `synced_height`, `ref_anchor_age`).
    ChainTooShortToSpend = -29113 => "CHAIN_TOO_SHORT_TO_SPEND",
    /// Build: the rebuild-loop breaker is tripped (`data`: `kind`); the
    /// operator acknowledges it before builds resume.
    SubmitLoopBreakerTripped = -29114 => "SUBMIT_LOOP_BREAKER_TRIPPED",
    /// Submit: a submit for this reservation is already in progress.
    SubmitAlreadyPending = -29115 => "SUBMIT_ALREADY_PENDING",
    /// Submit: the proof needs re-anchoring and cannot be right now;
    /// the reservation is kept — retry.
    ReanchorUnavailable = -29116 => "REANCHOR_UNAVAILABLE",
    /// Submit: the proof cannot be re-anchored content-preservingly;
    /// discard and rebuild.
    ReselectionRequired = -29117 => "RESELECTION_REQUIRED",
    /// Build: the daemon's fee answer could not be read.
    DaemonFeeResponseInvalid = -29118 => "DAEMON_FEE_RESPONSE_INVALID",
    /// Build: the wallet's own signer hit an internal fault; `data.fault`
    /// names which.
    SignerFailed = -29119 => "SIGNER_FAILED",
    /// Submit: the send's record could not be saved because the wallet's
    /// folder, file or drive is not writable (`data`: `target`), so nothing
    /// was sent; the reservation is kept (A19). The save's other causes
    /// have their own codes, `-29128` to `-29134` (Rick, 2026-11-18 and
    /// 2026-11-19).
    SaveUnwritable = -29120 => "SAVE_UNWRITABLE",
    /// `tx_resend`: no held send has this id.
    TxUnheld = -29121 => "TX_UNHELD",
    /// `tx_resend`: the held send has no saved bytes to resend.
    TxBytesMissing = -29122 => "TX_BYTES_MISSING",
    /// Build: the spend needs more inputs than one transaction may carry.
    TooManyInputs = -29123 => "TOO_MANY_INPUTS",
    /// Build: the request has more recipients than one transaction may
    /// carry with its change.
    TooManyOutputs = -29124 => "TOO_MANY_OUTPUTS",
    /// Build: an input's tree path does not hold the output it spends.
    InputPathMismatch = -29125 => "INPUT_PATH_MISMATCH",
    /// Build: an input was received but can never be spent.
    InputUnspendable = -29126 => "INPUT_UNSPENDABLE",
    // -29127 OUTPUTS_PARKED is RETIRED (never reuse): the wallet has no
    // user-set hold on outputs (V3_WALLET_DECISION_LOG.md, 2026-11-15).
    // The number stays recorded in wallet_rpc.yaml so it is never
    // reallocated with a new meaning.
    /// Submit: the send was saved on a volume whose file system Windows
    /// cannot confirm survives a power cut, so nothing was sent; the
    /// reservation is kept (`data`: `file_system`).
    SaveDurabilityUnconfirmed = -29128 => "SAVE_DURABILITY_UNCONFIRMED",
    /// Submit: the disk holding the wallet is full, so the send was not
    /// saved and nothing was sent; the reservation is kept.
    SaveDiskFull = -29129 => "SAVE_DISK_FULL",
    /// Submit: another program held the wallet's file open past the save's
    /// wait (a scanner), so nothing was sent; the reservation is kept.
    SaveFileHeld = -29130 => "SAVE_FILE_HELD",
    /// Submit: the disk reported an error at a step of saving the send, so
    /// nothing was sent; the reservation is kept (`data`: `step`, `error`).
    SaveIoFailed = -29131 => "SAVE_IO_FAILED",
    /// Submit: the wallet's local NTFS drive refused the rename Windows
    /// confirms, so nothing was sent; the reservation is kept. Windows
    /// builds observed to give it: none observed.
    SaveRenameUnconfirmed = -29132 => "SAVE_RENAME_UNCONFIRMED",
    /// Submit: the wallet could not prepare the send's record to save (a
    /// fault in the wallet, not the disk), so nothing was sent; the
    /// reservation is kept.
    SaveInternalFault = -29133 => "SAVE_INTERNAL_FAULT",
    /// Submit: the wallet is on a network drive, where no save is confirmed
    /// to survive a power cut, so nothing was sent; the reservation is kept
    /// (Rick, 2026-11-19).
    SaveOnNetworkDrive = -29134 => "SAVE_ON_NETWORK_DRIVE",
    /// An address (a send's recipient, a proof's, a signed message's
    /// signer) was written by an earlier Shekyl version: ask its owner for
    /// a current one. -29135 to -29142 are the address classes
    /// (`AddressClass`), one code each.
    AddressEarlierVersion = -29135 => "ADDRESS_EARLIER_VERSION",
    /// An address of another Shekyl network: check which network was meant.
    AddressOtherNetwork = -29136 => "ADDRESS_OTHER_NETWORK",
    /// An address changed or cut on its way here: copy it again.
    AddressDamaged = -29137 => "ADDRESS_DAMAGED",
    /// An address whose PQC segments are not its classical segment's: do
    /// not pay it; get it again from its source.
    AddressSpliced = -29138 => "ADDRESS_SPLICED",
    /// The display form, which carries no encapsulation key: ask for the
    /// full address.
    AddressDisplayOnly = -29139 => "ADDRESS_DISPLAY_ONLY",
    /// An address version this wallet does not read: update the wallet.
    AddressLaterVersion = -29140 => "ADDRESS_LATER_VERSION",
    /// A string whose prefix is no Shekyl network's.
    AddressForeign = -29141 => "ADDRESS_FOREIGN",
    /// A complete address written entirely in capitals, valid once
    /// lowercased: write it in lowercase. Mixed case is -29137.
    AddressUppercase = -29142 => "ADDRESS_UPPERCASE",
    /// Submit: the send's key was not stored, so nothing was sent.
    /// `data.cause` names which repair (IG-Q144). The disk's own refusals
    /// stay the save codes.
    TxKeyUnstored = -29143 => "TX_KEY_UNSTORED",
    // -29200 REFRESH_IN_PROGRESS is RETIRED (never reuse): it refused a
    // refresh while another scan ran. The sync leg is the wallet's only
    // scanner (`ENGINE_CADENCE_DRIVER.md` §3 leg 7, ruled 2026-12-16): a
    // refresh or rescan is a request to it and waits its turn, so there is
    // no second scanner to refuse.
    /// Refresh / rescan / proofs / build: the daemon did not answer.
    ///
    /// For `rescan_blockchain` only the **preflight** refusal uses this code
    /// (wallet untouched). A scan that fails *after* the reset is durable
    /// emits [`Self::RescanIncomplete`] instead — same daemon class of
    /// failure, opposite durability claim.
    DaemonUnreachable = -29201 => "DAEMON_UNREACHABLE",
    /// Rescan: refused — transactions in flight whose spend record a chain
    /// replay cannot rebuild. A resolvable state conflict, not a bad request.
    RescanBlocked = -29202 => "RESCAN_BLOCKED",
    /// Rescan: the reset persisted, then the producer failed before the
    /// ledger was rebuilt. History is empty until a rescan finishes; retry.
    RescanIncomplete = -29203 => "RESCAN_INCOMPLETE",
    /// Refresh: cancelled before it completed (the wallet is closing).
    RefreshCancelled = -29204 => "REFRESH_CANCELLED",
    /// The daemon speaks another RPC version than this wallet: update the
    /// older side (`VC-4` wire axis).
    DaemonVersionMismatch = -29205 => "DAEMON_VERSION_MISMATCH",
    /// The daemon was built from other consensus rules than this wallet
    /// (`VC-4` rules axis).
    DaemonRulesMismatch = -29206 => "DAEMON_RULES_MISMATCH",
    /// The daemon runs another network than this wallet (`VC-4` network
    /// axis). Distinct from `-29007`, which is the wallet *file's* network.
    DaemonNetworkMismatch = -29207 => "DAEMON_NETWORK_MISMATCH",
    /// The daemon follows another chain than this wallet's: its genesis
    /// block differs (`VC-4` genesis axis).
    DaemonChainMismatch = -29208 => "DAEMON_CHAIN_MISMATCH",
    /// The daemon answered with something that breaks the RPC contract.
    DaemonProtocolViolation = -29209 => "DAEMON_PROTOCOL_VIOLATION",
    /// Refresh: the chain kept reorganizing past the rewind budget; nothing
    /// was merged.
    ChainUnstable = -29210 => "CHAIN_UNSTABLE",
    /// Refresh: a rollback would pass the finality window, so the
    /// curve-tree store has to be removed and rebuilt. Terminal for this
    /// store. Distinct from [`Self::RescanIncomplete`]: a rescan leaves
    /// the tree untouched, and this code says so even when the rescan
    /// already cleared history.
    ResyncRequired = -29211 => "RESYNC_REQUIRED",
    /// The daemon refused a call as outside this wallet's grant: the
    /// connection holds no grant the operation needs.
    DaemonGrantRefused = -29212 => "DAEMON_GRANT_REFUSED",
    /// Something other than this account's node answers at "this
    /// computer"'s rendezvous (`RPC_CHANNEL.md` RT-15): a security failure.
    /// The wallet did not connect, and does not retry or try another leg.
    DaemonPeerCheckFailed = -29213 => "DAEMON_PEER_CHECK_FAILED",
    /// "This computer"'s node runs as a service, which a wallet reaches
    /// over the enrolled channel. Nothing was dialled.
    DaemonIsAService = -29214 => "DAEMON_IS_A_SERVICE",
    /// Enroll this wallet on your node with: shekyl-cli rpc client add the client fingerprint wallet, --network before rpc naming the wallet's network unless it is mainnet
    ChannelUnenrolled = -29215 => "CHANNEL_UNENROLLED",
    /// The daemon proof does not match daemon-bundle-file. Check the endpoint and obtain the bundle from your node.
    ChannelProofMismatch = -29216 => "CHANNEL_PROOF_MISMATCH",
    /// The node closed before sending its proof. Check daemon-bundle-file, the network and the channel version against your node.
    ChannelUnrecognised = -29217 => "CHANNEL_UNRECOGNISED",
    /// The channel endpoint did not answer. Check the node, daemon-endpoint and daemon-socks.
    ChannelUnreachable = -29218 => "CHANNEL_UNREACHABLE",
    /// The channel handshake timed out. Check the connection to your node.
    ChannelTimedOut = -29219 => "CHANNEL_TIMED_OUT",
    /// The node is busy. Try again shortly.
    ChannelBusy = -29220 => "CHANNEL_BUSY",
    /// All this wallet's channel connections are busy. Wait for an outstanding call to finish.
    ChannelPoolFull = -29221 => "CHANNEL_POOL_FULL",
    /// This account has reached the node's channel session limit. Close an unused client session.
    ChannelSessionCap = -29222 => "CHANNEL_SESSION_CAP",
    /// The node closed the connection during the call. Check its status before repeating a submission.
    ChannelClosed = -29223 => "CHANNEL_CLOSED",
    /// The wallet could not open the channel. Check its key and daemon bundle files and the local log.
    ChannelLocal = -29224 => "CHANNEL_LOCAL",
    /// The call exceeded its time limit. The node may still be working. Check its status before repeating a submission.
    ChannelBudget = -29225 => "CHANNEL_BUDGET",
    /// The node revoked this client's enrollment. Enroll it again with: shekyl-cli rpc client add the client fingerprint wallet, --network before rpc naming the wallet's network unless it is mainnet
    ChannelRevoked = -29226 => "CHANNEL_REVOKED",
    /// This program's connection to the node has stopped working and cannot be opened again. Restart the program.
    ChannelRuntimeGone = -29227 => "CHANNEL_RUNTIME_GONE",
    /// A call that answers from chain state: the wallet is further behind
    /// the node's tip than the wait bound, so it refuses rather than block
    /// on the catch-up. The wallet is already catching up; ask again
    /// (`ENGINE_CADENCE_DRIVER.md` §3 leg 7).
    WalletBehind = -29228 => "WALLET_BEHIND",
    /// A call that answers from chain state, a refresh or a rescan: the
    /// node says it is still synchronizing, so the wallet cannot name the
    /// chain's tip and does not act on the height it reports.
    DaemonSyncing = -29229 => "DAEMON_SYNCING",
    /// The node sent nothing while the call waited for its answer, and the wallet ended the connection. The node may have stopped, or the connection to it may have failed. Check its status before repeating a submission.
    ChannelSilent = -29230 => "CHANNEL_SILENT",
    /// `check_*`: proof string failed decode / framing / size caps.
    ProofMalformed = -29300 => "PROOF_MALFORMED",
    /// `get_tx_proof` OUTBOUND: no retained per-tx secret for the txid.
    ProofTxSecretUnavailable = -29301 => "PROOF_TX_SECRET_UNAVAILABLE",
    /// `get_tx_proof` INBOUND / `get_reserve_proof`: nothing to prove.
    ProofOutputsEmpty = -29302 => "PROOF_OUTPUTS_EMPTY",
    /// Proofs: a txid named by the request is unknown to the daemon.
    ProofTxUnknown = -29303 => "PROOF_TX_UNKNOWN",
    /// Proofs: a reserve-proof locator names a tx the daemon holds only
    /// in its pool — unconfirmed money cannot back a reserve claim.
    ProofTxUnconfirmed = -29304 => "PROOF_TX_UNCONFIRMED",
    /// Proof **verification** was asked of a daemon that is not
    /// synchronized: the chain facts a proof is checked against would not
    /// be the chain's, and "not found" / a short confirmation count from a
    /// daemon mid-sync is indistinguishable from a forged proof. Retryable
    /// once the daemon catches up.
    ProofDaemonSyncing = -29305 => "PROOF_DAEMON_SYNCING",
    /// Proofs: the proof string is of the kind checked, but its checksum
    /// does not match: a character changed on its way here. Copy the
    /// proof again from its source.
    ProofDamaged = -29306 => "PROOF_DAMAGED",
    /// `get_tx_proof` OUTBOUND: the wallet cannot read the key of one of
    /// its sends: its key file is missing or damaged, or holds no record of
    /// the send (IG-Q142).
    ProofTxKeysUnavailable = -29307 => "PROOF_TX_KEYS_UNAVAILABLE",
    /// `get_transfer_by_id`: no match.
    UnknownTransferId = -29400 => "UNKNOWN_TRANSFER_ID",
    // -29500 STAKE_NOT_READY is RETIRED (never reuse): it refused a stake
    // whose persona was not yet funded, and `stake_in`'s funding of an
    // existing persona. `stake` now funds the persona itself
    // (`SINGLE_STAKE_ENTRY.md` SV-Q1), so neither refusal has a producer.
    /// Stake: a stake is already in flight (a plan waiting for its due
    /// block, or a signed post awaiting its send).
    StakeInFlight = -29501 => "STAKE_IN_FLIGHT",
    // -29502 ALREADY_STAKED is RETIRED (never reuse): a staker may stake
    // again, each stake a new persona (`SINGLE_STAKE_ENTRY.md` SV-Q6).
    /// Stake: the wallet's persona record moved during the credentialed
    /// reopen; nothing was written — re-invoke `stake`.
    StakeRecordMoved = -29503 => "STAKE_RECORD_MOVED",
    /// Stake: this session's scan recovered a staked slot; staking becomes
    /// operational at the next wallet open — close and reopen, then retry.
    StakeRecoveredPendingReopen = -29504 => "STAKE_RECOVERED_PENDING_REOPEN",
    // -29505 STAKE_NO_SHARDS_AVAILABLE is RETIRED (never reuse): a market
    // stake now chooses its shards (`MARKET_STAKE_ENTRY.md` SL-D9), and a
    // chain with nothing to bond answers -29550, which says when that ends
    // (SL-D16). The number stays recorded in wallet_rpc.yaml so it is never
    // reallocated.
    /// Stake: the foundation posture was requested without the
    /// acknowledgment; the refusal message is the warning itself (D-4).
    StakeFoundationUnacknowledged = -29506 => "STAKE_FOUNDATION_UNACKNOWLEDGED",
    // -29512 STAKE_FUNDING_FRAGMENTED is RETIRED (never reuse): a stake's
    // funding is one structured output to its new persona
    // (`SINGLE_STAKE_ENTRY.md` SV-Q1), so it cannot arrive fragmented.
    // -29507 DRAIN_NOT_STAKER, -29508 DRAIN_NO_ACTIVE_PERSONA, -29509
    // DRAIN_RESERVE_BREACHED, -29510 DRAIN_UNANCHORABLE and -29511
    // DRAIN_IN_FLIGHT are RETIRED (never reuse): they answered `drain`, which
    // moved a serving persona's money by hand. A persona pays its stake back
    // once, after its exit (`MARKET_STAKE_ENTRY.md` SL-D13), and
    // `collect_unstaked` has its own codes. The numbers stay recorded in
    // wallet_rpc.yaml so they are never reallocated.
    /// Unstake/collect: this wallet runs no stake engine — the exit lane
    /// does not exist here (shared by both exit verbs, which are one lane).
    /// `collect_unstaked` answers it only while the wallet's exit keys were
    /// never paid: a wallet opened after its last persona was retired is
    /// answered from what they hold.
    StakeEngineAbsent = -29513 => "STAKE_ENGINE_ABSENT",
    /// Unstake: no persona holds a live confirmed bond and nothing is
    /// mid-exit — there is nothing to unstake.
    UnstakeNothingStaked = -29514 => "UNSTAKE_NOTHING_STAKED",
    /// Unstake: the only bond activity is a confirming bond post — wait
    /// for it to confirm, then unstake.
    UnstakeBondConfirming = -29515 => "UNSTAKE_BOND_CONFIRMING",
    /// Unstake: an exit is already in progress for every bonded persona
    /// (stopped, or its exit in flight) — wait, then `collect_unstaked`.
    UnstakeExitInProgress = -29516 => "UNSTAKE_EXIT_IN_PROGRESS",
    // -29517 UNSTAKE_NOT_READY through -29522 UNSTAKE_FATE_UNKNOWN are
    // RETIRED (never reuse): they answered the exit `unstake` assembled and
    // sent. `unstake` now stops the persona and sends nothing; the cadence
    // sends the exit once consensus admits it (SINGLE_STAKE_ENTRY.md SV-Q5),
    // so no `unstake` call can meet a readiness, funding, transport or fate
    // refusal. The numbers stay recorded in wallet_rpc.yaml so they are
    // never reallocated.
    /// Collect: no confirmed exit awaits collection — unstake first, or
    /// wait for the exit to confirm and be observed.
    CollectExitMissing = -29523 => "COLLECT_EXIT_MISSING",
    /// Collect: the released collateral is not spendable yet — wait for
    /// maturity and retry.
    CollectImmature = -29524 => "COLLECT_IMMATURE",
    /// Collect: what the exit keys hold cannot pay the drain's fee — the
    /// named dust residual; it stays on the exit keys until the fee falls.
    CollectDustRemainder = -29525 => "COLLECT_DUST_REMAINDER",
    /// Collect: a drain this wallet sent is in flight and holds the exit
    /// keys' outputs — wait for it to settle.
    CollectPassInFlight = -29526 => "COLLECT_PASS_IN_FLIGHT",
    // -29527 COLLECT_SYNCING, -29529 COLLECT_DAEMON_UNREACHABLE and -29557
    // COLLECT_CLAIMS_OWED are RETIRED (never reuse): they answered the
    // collection that drained a released persona's own keys. A release now
    // pays the stake's exit keys (`STAKING_SERVICE.md` §7) and the collection
    // drains those on the ordinary send path, whose refusals answer with the
    // send path's own codes; no claim is owed after a release (STS-Q14). The
    // numbers stay recorded in wallet_rpc.yaml so they are never reallocated.
    // -29528 UNSTAKE_LOCAL_NODE_REQUIRED is RETIRED (never reuse): it
    // refused a plaintext daemon address on another computer. RT-W12
    // deleted the plaintext target (a wallet's node is this computer or an
    // enrolled channel), so the refusal is unreachable. The number stays
    // recorded in wallet_rpc.yaml so it is never reallocated.
    /// Open (staker): the sealed staking-scan state could not be loaded;
    /// the wallet refuses to open without its scan.
    StakeStateUnreadable = -29530 => "STAKE_STATE_UNREADABLE",
    /// Open (staker): the wallet's Tor configuration is unusable, so the
    /// serving host cannot start.
    ServingTorUnusable = -29531 => "SERVING_TOR_UNUSABLE",
    /// Open (staker): the persona's serving identity is unavailable.
    ServingIdentityUnavailable = -29532 => "SERVING_IDENTITY_UNAVAILABLE",
    // -29533 SERVING_LOCAL_NODE_REQUIRED is RETIRED (never reuse): it
    // refused a plaintext daemon address on another computer. RT-W12
    // deleted the plaintext target (a wallet's node is this computer or an
    // enrolled channel), so the refusal is unreachable. The number stays
    // recorded in wallet_rpc.yaml so it is never reallocated.
    /// `get_shard_view`, and `stake` or `stake_quote` for a shard the
    /// caller named: the shard is still open — the chain has not filled it,
    /// so it has no view (the daemon's `shard.open`) and nothing to bond.
    /// Wait for it to close. A shard the wallet's own scan verified closed
    /// and the node then calls open is `STAKE_DAEMON_MISMATCH`.
    ShardStillOpen = -29534 => "SHARD_STILL_OPEN",
    /// `get_shard_view`: the shard is final, the daemon tried holders and none of them served it
    /// (the daemon's `shard.unavailable`).
    /// `data` carries how many holders, how many attempts, and how each
    /// attempt ended. Transient; retry.
    ShardUnavailable = -29535 => "SHARD_UNAVAILABLE",
    /// `get_shard_view`, and `stake` for a shard its node had discarded: the
    /// daemon this wallet uses does not fetch shards from their holders —
    /// the call is outside the wallet's grant there (`OutsideTheGrant`), or
    /// it runs with Tor off (`shard.tor-off`).
    /// `data.cause` says which; the remedy is another daemon, not a retry.
    ShardViewUnserved = -29536 => "SHARD_VIEW_UNSERVED",
    /// `get_shard_view`, and `stake` for a shard its node had discarded: the
    /// daemon is already running as many shard fetches as it may: one for
    /// its bounded callers, and one handoff whoever asks (`bound.shard`).
    /// Transient; retry shortly.
    ShardViewBusy = -29537 => "SHARD_VIEW_BUSY",
    // -29538 STAKE_SCAN_BEHIND is RETIRED (never reuse): `stake` waited for
    // the persona scan before it could fetch a bond's shards. They are fetched
    // after the stake is saved (SL-D11), so that is a wait `staking_info`
    // shows. -29540 STAKE_DAEMON_MISMATCH, -29542 STAKE_BODY_STORE_FAILED and
    // -29543 STAKE_DAEMON_SYNCING are RETIRED for the same reason, and -29547
    // STAKE_FUNDING_REANCHORED because the funding is sent after the reply.
    // Each number stays recorded in wallet_rpc.yaml.
    // -29539 STAKE_SHARD_DISCARDED is RETIRED (never reuse): it refused a
    // bond whose shard the wallet's node had discarded, because the node
    // could not hand the bodies back. The node's handoff (`shard_show`,
    // SL-D18) now fetches them from a holder, and its refusals take the
    // shard codes below. The number stays recorded in wallet_rpc.yaml so it
    // is never reallocated.
    // -29541 STAKE_LOCAL_NODE_REQUIRED is RETIRED (never reuse): it
    // refused a plaintext daemon address on another computer. RT-W12
    // deleted the plaintext target (a wallet's node is this computer or an
    // enrolled channel), so the refusal is unreachable. The number stays
    // recorded in wallet_rpc.yaml so it is never reallocated.
    /// `stake` and `stake_quote`: the node's shard list could not be read.
    /// Nothing was saved; check the node and retry.
    StakeDaemonUnreachable = -29544 => "STAKE_DAEMON_UNREACHABLE",
    /// Stake: a stake ended without bonding and its funds are still
    /// returning to the principal balance; staking again waits until they
    /// arrive (`ARCHIVAL_BOND_POST_DELAY.md` §3.6).
    StakeFundsReturning = -29545 => "STAKE_FUNDS_RETURNING",
    /// `stake`: the amount cannot bond — it is below the cheapest bond
    /// plus the fees of its post, its exit and the collect at today's rate
    /// (`ARCHIVAL_BOND_POST_DELAY.md` §3.7). Local; nothing was built.
    StakeAmountCannotBond = -29546 => "STAKE_AMOUNT_CANNOT_BOND",
    /// `get_shard_view`, and `stake` or `stake_quote` for a shard the
    /// caller named: the shard is closed and not final yet, so nobody holds
    /// it (`shard.unfinal`) and no bond may name it. `data` carries the
    /// height it becomes final at. Wait for that height.
    ShardUnfinal = -29548 => "SHARD_UNFINAL",
    /// `get_shard_view`: the shard is final and no bonded persona holds it, so there is nobody to
    /// fetch it from (`shard.unheld`).
    ShardUnheld = -29549 => "SHARD_UNHELD",
    /// `stake` and `stake_quote`: the chain has no shard a bond can hold
    /// yet (`MARKET_STAKE_ENTRY.md` SL-D16). `data.cause` says which of three
    /// things is missing, and `data.height` the block that ends it. Nothing
    /// was written.
    StakeNothingToBond = -29550 => "STAKE_NOTHING_TO_BOND",
    // -29551 STAKE_NOT_FUNDED, -29552 STAKE_ALREADY_FUNDED and -29553
    // STAKE_NONE_OPEN are RETIRED (never reuse): each said a verb was used
    // outside its stage, which -29555 STAKE_STAGE_MISMATCH says with the
    // stage and the verb in its data. The numbers stay recorded in
    // wallet_rpc.yaml so they are never reallocated.
    /// `stake_confirm`: the stake that was shown was replaced before the
    /// agreement was saved. Show the quote again.
    StakeSuperseded = -29554 => "STAKE_SUPERSEDED",
    /// `unstake`, `stake_cancel`, `stake_confirm`, and `stake_quote` with no
    /// parameters: the stake is in another stage than the verb is for
    /// (`MARKET_STAKE_ENTRY.md` SL-D11). `data.stage` says which, and
    /// `data.verb` the method that applies, or `null` when none does.
    StakeStageMismatch = -29555 => "STAKE_STAGE_MISMATCH",
    /// Opening a wallet: its file of stakes in progress was written by
    /// another version of the wallet. The file exists only while something in
    /// it is unfinished, so it is never to be moved or deleted; the stakes
    /// are finished or cancelled in the version that wrote it. `data` names
    /// the file and both format versions.
    StakePendingVersionUnsupported = -29556 => "STAKE_PENDING_VERSION_UNSUPPORTED",
    /// `get_shard_view`: the daemon runs with Tor on and its own Tor was
    /// down, so it could not fetch the shard (`shard.tor-down`). It says nothing about the shard
    /// or its holders. Transient; retry once the node's Tor is back.
    ShardNodeTorDown = -29558 => "SHARD_NODE_TOR_DOWN",
    /// `stake`, `stake_confirm`, `stake_cancel`, `stake_quote` with no
    /// parameters, `unstake`, `staking_info` and
    /// `acknowledge_staking_outcome`: the wallet's staking records did not
    /// load, so nothing can be said or done about its stakes (Rick,
    /// 2027-01-02). `data.cause` says why: a saved file did not read
    /// (`unreadable`), or the saved files disagree (`conflicting`). Never
    /// the not-synced answer: waiting for the wallet to sync does not lift
    /// it. The wallet's other funds are reached as before.
    StakeRecordsUnusable = -29559 => "STAKE_RECORDS_UNUSABLE",
    /// `verify_message`: well-formed, intact, and **not** a valid signature
    /// by the claimed address over this message on this network. An answer,
    /// not a fault (SM-R-6).
    MessageSigVerifyFailed = -29800 => "MSG_SIG_VERIFY_FAILED",
    /// `verify_message`: the armored string's checksum does not match — the
    /// paste was corrupted in transit. Distinct from
    /// [`Self::MessageSigVerifyFailed`] by ruling (rule 82): "your copy is
    /// damaged" and "not from that address" are different sentences.
    MessageSigCorrupted = -29801 => "MSG_SIG_CORRUPTED",
    /// `verify_message`: the scheme byte names a signature scheme this
    /// build does not implement (SM-R-5's append-only forward-compat
    /// field) — "this wallet is too old to check it", not "malformed".
    MessageSigUnsupportedScheme = -29802 => "MSG_SIG_UNSUPPORTED_SCHEME",
    /// Server: wallet-dir tenancy unavailable.
    TenantUnavailable = -29900 => "TENANT_UNAVAILABLE",
}

impl WalletRpcErrorCode {
    /// Stable numeric code for the JSON-RPC `error.code` field.
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// How far a balance falls short of what it was asked to cover, in atomic
/// units: `-29101`'s `data`, by `-29546`'s names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundsShort {
    /// All of it: the amount, its fees, and for a stake the most padding it
    /// can draw.
    pub required: u64,
    /// How far the balance falls short of [`Self::required`].
    pub shortfall: u64,
}

/// Unified RPC-boundary error. Domain errors from `shekyl-engine-core`
/// convert into this enum at the lifecycle / send boundary.
#[derive(Debug, Error)]
pub enum WalletRpcError {
    /// The authenticated wallet-to-node connection failed.
    #[error("{0}")]
    Channel(shekyl_rpc_client::WalletChannelFault),
    /// JSON body could not be parsed.
    #[error("parse error")]
    ParseError,
    /// Request failed JSON-RPC 2.0 structural checks.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// Method name is unknown, RESERVED, or not yet implemented.
    #[error("method not found: {0}")]
    MethodUnknown(String),
    /// Method name is REJECTED in the contract
    /// ([`crate::rejected::REJECTED_METHODS`]): answered `-32601` like any
    /// name the server does not serve, with the reason it is refused.
    #[error("{method} is not offered: {reason}")]
    MethodRejected {
        /// The name the caller sent.
        method: String,
        /// Why the contract refuses it.
        reason: &'static str,
    },
    /// Params failed schema / type checks.
    #[error("invalid params: {0}")]
    InvalidParams(String),
    /// Unexpected internal failure.
    #[error("internal error: {0}")]
    InternalError(String),
    /// HTTP basic auth failed or was missing when required.
    #[error("unauthorized")]
    Unauthorized,
    /// A wallet is already open on this tenant.
    #[error("wallet already open")]
    WalletAlreadyOpen,
    /// No wallet is open on this tenant.
    #[error("wallet not open")]
    WalletClosed,
    /// Create refused: a file under the new wallet's name is in the way —
    /// its keys file, or a transaction-key file that is not the new wallet's
    /// (Rick, 2026-12-29: never deleted or renamed).
    #[error("{}", wallet_file_exists_message(*file))]
    WalletFileExists {
        /// The file in the way.
        file: FamilyFile,
    },
    /// Open failed: keys file not found.
    #[error("wallet file not found")]
    WalletFileMissing,
    /// Open / change_password: wrong password (or corrupt envelope).
    #[error("invalid password")]
    InvalidPassword,
    /// The open wallet's session has ended: its key actor stopped and the
    /// key blob is already zeroized, so **no retry inside this session can
    /// succeed**. Terminal-with-remedy, its own code rather than `-32603`
    /// because the user action differs from every other internal failure —
    /// close and reopen the wallet, then retry (rule 82; the same ruling
    /// that gives the stake path's pending-reopen state `-29504`).
    /// Every method that asks the key actor or the wallet's ledger owner
    /// maps a stopped owner here.
    #[error("wallet session ended — close and reopen the wallet, then retry")]
    WalletSessionEnded,
    /// `-29007`: the wallet file was made for another network. Network names
    /// are public, so both ride `data`.
    #[error("this wallet belongs to {wallet}, but this server runs {expected}")]
    WalletNetworkMismatch {
        /// The network the wallet file declares.
        wallet: Network,
        /// The network this server runs.
        expected: Network,
    },
    /// `-29008`: another process holds the wallet's lock.
    #[error("the wallet is open in another process — close it there first")]
    WalletLockedElsewhere,
    /// `-29009`: create was pointed at a directory that does not exist.
    #[error("the wallet directory does not exist — create it, then retry")]
    WalletDirMissing,
    /// `-29010`: the filesystem refused access to a wallet file.
    #[error("access to the wallet's files was denied — check their permissions")]
    WalletFileAccessDenied,
    /// `-29011`: a wallet file is damaged, or is not a wallet's.
    #[error("the wallet's files are damaged or are not a Shekyl wallet — restore from your seed")]
    WalletFileCorrupt,
    /// `-29012`: a wallet file was written by a version, or in a shape, this
    /// build cannot read.
    #[error(
        "the wallet's files were written by a version this build cannot read — open them \
         with the build that wrote them, or restore the wallet from your seed; your send \
         history, proofs for earlier sends, notes and payment requests are not restored"
    )]
    WalletFileVersionUnsupported,
    /// `-29013`: a read or write of the wallet's files failed underneath —
    /// disk full, filesystem error. The cause stays in the server log.
    #[error("reading or writing the wallet's files failed — check the disk, then retry")]
    WalletFileIoFailed,
    /// `-29014`: close refused while transactions are unfinished. A built
    /// one the caller has not submitted is named, to submit or discard; a
    /// submit still running is counted, to wait for. A sent transaction
    /// never blocks a close: once its submit returns, the wallet holds it
    /// across the close.
    #[error(
        "{} built transaction(s) are not submitted and {submitting} are still submitting \
         — submit or discard each built one, let the others finish, then close",
        .unsubmitted.len()
    )]
    WalletCloseBlocked {
        /// The built transactions' `pending_tx_id`s, ascending.
        unsubmitted: Vec<String>,
        /// Submits still running.
        submitting: usize,
    },
    /// `-29015`: the curve-tree membership data is unavailable for this
    /// session — its actor stopped, or its store would not rebuild.
    #[error("the wallet's membership data is unavailable — close and reopen the wallet")]
    CurveTreeUnavailable,
    /// `-29016`: the curve-tree store cannot be used. It holds no keys and
    /// no balance — the wallet rebuilds it from the chain — so the remedy is
    /// to delete it, never to restore the wallet.
    #[error("{}", curve_tree_store_message(*cause))]
    CurveTreeStoreUnusable {
        /// Why the store cannot be used.
        cause: CurveTreeStoreCause,
    },
    /// `-29017`: this computer's random-number source failed the check the
    /// wallet runs before it stakes (the `conformance` build's self-cert,
    /// S6). The wallet did not open: staking on numbers that fail it could
    /// link the wallet's stakes. The grade stays in the server log. The
    /// check's false-alarm rate is about one in a million, so one retry is
    /// the first remedy; a second failure means this computer.
    #[error(
        "this computer's random-number source failed the wallet's safety check, so the \
         wallet did not open — try once more; if it fails again, open the wallet on \
         another computer"
    )]
    RandomSourceCheckFailed,
    /// `-29018`: this binary's address-derivation corpus does not match its
    /// pin, so the addresses it would derive cannot be trusted. Checked
    /// before any derivation, so no wallet was created, restored or opened
    /// and no file was touched. The wallet and its seed are not at fault;
    /// the binary is.
    #[error(
        "this {platform} build of Shekyl failed its address-derivation check, so it derived \
         no keys and changed no file — your wallet is not damaged; do not use this copy, \
         install the {platform} release again"
    )]
    DerivationSelfCheckFailed {
        /// The platform the binary was built for, as `<os> <arch>`.
        platform: String,
    },
    /// `-29019`: the spend key derived from the seed is not a valid key
    /// (`KeyError::SpendKeyNotPrimeOrder`). The file does not store it and
    /// every seed derives a valid one, so the binary or the computer is at
    /// fault, not the wallet or its seed. Refused before the wallet file is
    /// created and before the wallet opens.
    #[error(
        "this copy of Shekyl derived a spend key from your seed that is not valid, so the \
         wallet was not created or opened — your wallet and seed are not damaged; install \
         the release again, and if this happens again, report it"
    )]
    SpendKeyDerivationFailed,
    /// `-29020`: a request that closes the open wallet (`close_wallet`, and
    /// `stake`, which closes and reopens it) found another request still
    /// using it (its engine still has another holder), so the wallet stays
    /// open and nothing was saved or released. An expected refusal, not a
    /// fault: the remedy is to wait for that request and send this one
    /// again, never to restart. The sentence names no close, since a
    /// `stake` caller did not ask for one.
    #[error(
        "a request in progress is using the wallet, so this one did nothing and the wallet \
         stays open — wait for that request to finish, then send this one again"
    )]
    WalletInUse,
    /// `-29021`: a close bound to one wallet (the `stake` reopen) found
    /// another open, because the open wallet changed while the request was
    /// in flight. Nothing was closed, and the sentence names no close.
    #[error(
        "the open wallet changed while this request was in flight, so it did nothing — open \
         the wallet you meant, then send it again"
    )]
    WalletChanged,
    /// `-29022`: the file of the shard bodies a staking wallet serves is not
    /// a store: empty, or without redb's magic number, which redb writes
    /// before any commit. A build that made the file in steps, stopped while
    /// it was making it, leaves one. It holds nothing.
    #[error(
        "the file of the shards this wallet serves (the .pstore file beside it) is not a \
         store — a wallet stopped while it was making that file can leave one, and it holds \
         nothing. Delete that file and open the wallet again"
    )]
    BodyStoreIncomplete,
    /// `-29023`: one of the wallet's own files could not be made this
    /// account's alone. A file other accounts can read is tightened at every
    /// open without a word; this is the file that cannot be: a link, or a
    /// file another account owns. The path stays in nobody's message.
    #[error("{}", wallet_file_unusable_message(*file))]
    WalletFileUnusable {
        /// Which of the wallet's files.
        file: FamilyFile,
    },
    /// `-29201`: the daemon did not answer.
    #[error(
        "the daemon did not answer — check that it is running and its address is right, then retry"
    )]
    DaemonUnreachable,
    /// `-29228`: further behind the daemon than the wait bound.
    #[error(
        "syncing: {blocks_behind} blocks behind — the wallet is catching up with the daemon; \
         ask again when it has"
    )]
    WalletBehind {
        /// The chain count the wallet has scanned through.
        wallet_height: u64,
        /// The daemon's chain count.
        daemon_height: u64,
        /// Blocks the wallet has still to scan.
        blocks_behind: u64,
    },
    /// `-29229`: the daemon is still synchronizing.
    #[error(
        "the daemon is still synchronizing, so the wallet cannot answer at the chain's tip — \
         retry once the daemon has caught up"
    )]
    DaemonSyncing,
    /// Rescan refused: outstanding pending-tx reservations (consumer-held
    /// or in-flight) hold in-memory output locks into transfer rows the
    /// reset would destroy. Transient and client-resolvable — submit or
    /// discard the reservations, then retry. Unconfirmed *submitted* txs
    /// no longer refuse (send-journal re-derivation; PR-SJ-1).
    #[error(
        "cannot rescan while pending-tx reservations are held: {detail}; \
         submit or discard pending reservations, then retry"
    )]
    RescanBlocked {
        /// Server-side counts (`error.data.detail`) — no amounts, no txids.
        detail: String,
    },
    /// Rescan reset is durable but the subsequent scan failed. History is
    /// empty until a rescan finishes; the wallet is re-runnable.
    #[error(
        "rescan reset completed but the scan failed; history is empty until a \
         rescan finishes — retry once the problem is resolved"
    )]
    RescanIncomplete,
    /// `-29204`: the refresh was cancelled before it completed.
    #[error("the refresh was cancelled before it completed — retry once the wallet is open")]
    RefreshCancelled,
    /// `-29205`: the daemon speaks another RPC version. `daemon_version` is
    /// `None` when its reply could not be read at all.
    #[error("{}", daemon_version_message(*wallet_version, *daemon_version))]
    DaemonVersionMismatch {
        /// This wallet's packed RPC version.
        wallet_version: u32,
        /// The daemon's packed RPC version, when its reply could be read.
        daemon_version: Option<u32>,
    },
    /// `-29206`: the daemon was built from other consensus rules. The two
    /// digests are public build facts, so they ride `data`.
    #[error(
        "the daemon was built with different consensus rules from this wallet — \
         connect to a daemon from the same release"
    )]
    DaemonRulesMismatch {
        /// This wallet's consensus-constants digest.
        wallet_digest: HashHex,
        /// The daemon's consensus-constants digest.
        daemon_digest: HashHex,
    },
    /// `-29207`: the daemon runs another network. Network names are public,
    /// so both ride `data`.
    #[error(
        "the daemon you connected to runs {daemon}, but this wallet is for {wallet} — \
         connect to a {wallet} daemon"
    )]
    DaemonNetworkMismatch {
        /// The network this wallet is for.
        wallet: Network,
        /// The network the daemon runs.
        daemon: Network,
    },
    /// `-29208`: the daemon's chain starts at another genesis block.
    #[error(
        "the daemon you connected to follows a different {network} chain from this \
         wallet's (their first blocks differ) — connect to a daemon on this wallet's chain"
    )]
    DaemonChainMismatch {
        /// The network whose genesis was compared.
        network: Network,
        /// The genesis block this wallet expects.
        wallet_genesis: HashHex,
        /// The daemon's genesis block.
        daemon_genesis: HashHex,
    },
    /// `-29209`: the daemon answered with something that breaks the RPC
    /// contract. What it sent stays in the server log.
    #[error(
        "the daemon's reply did not follow the RPC contract — it may be faulty or an \
         incompatible build; try another daemon"
    )]
    DaemonProtocolViolation,
    /// `-29212`: the daemon refused the call as outside this connection's
    /// grant. The same call on the same connection repeats the refusal.
    #[error(
        "the daemon refused the call as outside this wallet's grant — connect with a key \
         that holds it, or to your own node"
    )]
    DaemonGrantRefused,
    /// `-29213`: something other than this account's node answers at "this
    /// computer"'s rendezvous. A security failure: never retried.
    #[error(
        "something other than your Shekyl node is answering at its local address on this \
         computer — the wallet did not connect. Check what is running as your node"
    )]
    DaemonPeerCheckFailed,
    /// `-29214`: "this computer"'s node runs as a service. `view` is its
    /// view listener when it has one: the `daemon-address` to set.
    #[error("{}", shekyl_rpc_client::service_refusal(*view))]
    DaemonIsAService {
        /// The service's view listener, as its rendezvous record names it.
        view: Option<std::net::SocketAddr>,
    },
    /// `-29210`: the chain kept reorganizing during refresh.
    #[error(
        "the chain kept reorganizing during refresh and nothing was merged — retry once it settles"
    )]
    ChainUnstable,
    /// `-29211`: the finality window refused a rollback. The walk reads the
    /// ledger's hash record before ingest, and the tree file is a separate
    /// store, so the remedy clears both: delete `.curvetree`, then rescan.
    /// `history_cleared` is the rescan path, where the ledger is already
    /// empty and the file is the part still left.
    #[error("{}", resync_required_message(*depth, *finality_depth, *breach, *history_cleared))]
    ResyncRequired {
        /// Blocks the rollback would drop, or how far the hash record reached.
        depth: u64,
        /// `W`, in blocks.
        finality_depth: u64,
        /// Whether the depth was measured or the hash record ended first.
        breach: FinalityBreach,
        /// The refusing call was a rescan whose reset had already cleared history.
        history_cleared: bool,
    },
    /// Build: the request cannot be paid for a reason other than how an
    /// address string decodes (no recipient, a group address of another
    /// network, keys no output can be built to, a `rid` the label cannot
    /// echo).
    #[error("invalid recipient")]
    InvalidRecipient,
    /// An address string was refused. `class` is what its holder should do,
    /// and each class has its own code (-29135 to -29142). The message names
    /// the class and never the address.
    #[error("address refused: {}", address_class_keyword(*class))]
    Address {
        /// What the address's holder should do.
        class: AddressClass,
    },
    /// Build and `stake`: the balance does not cover it. The message carries
    /// no amount; `data` does.
    #[error("insufficient funds")]
    InsufficientFunds {
        /// What it needs and how far the balance falls short.
        short: FundsShort,
    },
    /// Build: daemon fee query failed.
    #[error("fee estimation failed")]
    FeeEstimationFailed,
    /// Build / quote (`-29109`): the daemon's fee snapshot was refused
    /// as ill-formed (non-monotonic or over the absolute cap). `data`
    /// carries the numeric facts; the message stays category-only.
    #[error("daemon fee estimate refused by the wallet's sanity ceiling ({reason})")]
    DaemonFeeUnreasonable {
        /// Which interim check refused (engine-supplied static string).
        reason: &'static str,
        /// Offending per-weight rate (atomic units).
        rate: u64,
        /// The violated bound (atomic units per weight).
        bound: u64,
    },
    /// `-29110`: the wallet has not synced a block yet.
    #[error("the wallet has not synced any blocks yet — refresh, then retry")]
    WalletUnsynced,
    /// `-29111`: the funds exist but wait on the membership-data rebuild.
    /// Amounts stay off the wire.
    #[error(
        "spending is temporarily unavailable while the wallet rebuilds its membership \
         data — retry when the rebuild finishes"
    )]
    SpendUnavailableRebuilding,
    /// `-29112`: an output is too fresh for the reference block.
    #[error("funds are not spendable yet — they become spendable in about {wait_blocks} block(s)")]
    OutputTooFresh {
        /// Blocks the tip must advance first.
        wait_blocks: u64,
    },
    /// `-29113`: the chain is too short to anchor a reference block.
    #[error("the chain is too short to spend from yet — wait for more blocks")]
    ChainTooShortToSpend {
        /// The wallet's synced height.
        synced_height: u64,
        /// The minimum synced height a reference block needs.
        ref_anchor_age: u64,
    },
    /// `-29114`: the rebuild-loop breaker is tripped; builds stop until the
    /// operator acknowledges it (`acknowledge_submit_loop_breaker`).
    #[error(
        "sends are paused: the daemon refused the same kind of transaction twice — \
         investigate (data.cause), then call acknowledge_submit_loop_breaker"
    )]
    SubmitLoopBreakerTripped {
        /// The rejection the breaker tripped on, in the `-29106` vocabulary.
        cause: RejectCause,
    },
    /// `-29115`: a submit for this reservation is already running.
    #[error("a submit for this transaction is already in progress — wait for its result")]
    SubmitAlreadyPending,
    /// `-29116`: re-anchoring cannot complete right now; the reservation is
    /// kept.
    #[error("the transaction could not be refreshed for submission right now — retry")]
    ReanchorUnavailable,
    /// `-29117`: the proof cannot be re-anchored content-preservingly.
    #[error("the transaction can no longer be submitted as built — discard it and build again")]
    ReselectionRequired,
    /// `-29118`: the daemon answered the fee query with something the wallet
    /// could not read. Distinct from `-29102` (no answer) and `-29109` (an
    /// answer refused as unreasonable).
    #[error("the daemon's fee answer could not be read")]
    DaemonFeeResponseInvalid,
    /// `-29119`: the wallet's own signer hit an internal fault, named by
    /// one keyword: a builder invariant ([`InternalSignFault`](shekyl_engine_core::InternalSignFault)) or the
    /// wallet state signing reads. A bug, never the request's doing.
    #[error("the wallet's signer hit an internal fault ({fault}) — report it; the wallet log has the detail")]
    SignerFailed {
        /// The fault, a word of the signer's set or of the builder's.
        fault: crate::wire_words::SignFaultWord,
    },
    /// `-29123`: the amount needs more inputs than one transaction spends.
    #[error(
        "this send needs {count} inputs and one transaction spends at most {limit} — send less, \
         or first send part of your balance to yourself to merge small amounts"
    )]
    TooManyInputs {
        /// The inputs the build needed.
        count: usize,
        /// The most this transaction's shape can spend: at most
        /// the consensus cap, fewer in a deep tree.
        limit: usize,
    },
    /// `-29124`: more recipients than one transaction carries.
    #[error(
        "this send has {count} outputs with its change and one transaction carries at most \
         {limit} — split the recipients across two sends"
    )]
    TooManyOutputs {
        /// The outputs the request needs, change included.
        count: usize,
        /// [`MAX_OUTPUTS`].
        limit: usize,
    },
    /// `-29125`: an input's assembled tree path does not hold it — the
    /// wallet's copy of the membership data disagrees with the output.
    #[error(
        "the wallet's membership data does not hold an output this send spends — refresh the \
         wallet and build again"
    )]
    InputPathMismatch {
        /// The input's position in the transaction.
        input: usize,
    },
    /// `-29126`: an input was received but its leaf does not open to this
    /// wallet's keys, so it can never be spent.
    #[error(
        "an output this send would spend was received but can never be spent by this wallet \
         (its sender published a leaf this wallet cannot open) — report it"
    )]
    InputUnspendable {
        /// The input's position in the transaction.
        input: usize,
    },
    /// `-29120`: the record of a send or a staking transaction (its signed
    /// bytes, and a send's tx secret) could not be saved because `target`
    /// is not writable for this account, so the wallet sent nothing (A19).
    /// A send's reservation is kept: fix the cause and submit it again, or
    /// discard it; a staking seal was removed, so the call is retried. Each
    /// other cause of an unsaved record is its own code, `-29128` to
    /// `-29134` (Rick, 2026-11-18 and 2026-11-19).
    #[error(
        "{} was not saved, so it was not sent — {} and {}",
        of.subject(),
        target.advice(),
        of.retry()
    )]
    SaveUnwritable {
        /// What could not be written: the folder, the file or the drive.
        target: SaveTarget,
        /// What the save was of.
        of: SaveOf,
    },
    /// `-29128`: the record was saved on a volume whose file system Windows
    /// cannot confirm keeps a save through a power cut (anything but NTFS:
    /// FAT32, exFAT, ReFS), so the wallet sent nothing (Rick, 2026-11-18).
    #[error(
        "{} was not sent — the wallet is on a {file_system} volume, where Windows cannot \
         confirm that a save survives a power cut; move the wallet to an NTFS volume and {}",
        of.subject(),
        of.retry()
    )]
    SaveDurabilityUnconfirmed {
        /// The volume's file system, as Windows names it.
        file_system: String,
        /// What the save was of.
        of: SaveOf,
    },
    /// `-29129`: the disk holding the wallet is full (or this account's
    /// quota on it is), so the record was not saved and the wallet sent
    /// nothing.
    #[error(
        "{} was not saved, so it was not sent — the disk holding the wallet is full; free \
         disk space and {}",
        of.subject(),
        of.retry()
    )]
    SaveDiskFull {
        /// What the save was of.
        of: SaveOf,
    },
    /// `-29130`: another program held the wallet's file (or the save's
    /// staged copy of it) open past the save's wait, so the record was not
    /// saved and the wallet sent nothing. A read-only file is `-29120` with
    /// `target: file`: the save reads the attribute to tell the two apart
    /// (Rick, 2026-11-19). The wording follows the daemon's
    /// `config.replace.held-open`.
    #[error(
        "{} was not saved, so it was not sent — another program, most likely an antivirus \
         scanner or a search indexer, held the wallet's file open; exclude the wallet's \
         folder from scanning and {}",
        of.subject(),
        of.retry()
    )]
    SaveFileHeld {
        /// What the save was of.
        of: SaveOf,
    },
    /// `-29131`: the disk reported an error at `step` of saving or
    /// confirming the record, so the wallet sent nothing. `error` is the
    /// system's words for it, never a path.
    #[error(
        "{} was not sent — the disk holding the wallet reported an error while {} \
         ({error}); check the disk and {}",
        of.subject(),
        step.words(),
        of.retry()
    )]
    SaveIoFailed {
        /// The step the disk failed.
        step: SaveStep,
        /// The system's description of the error, without a path.
        error: String,
        /// What the save was of.
        of: SaveOf,
    },
    /// `-29132`: the wallet is on a local NTFS drive that refused the
    /// rename Windows confirms survives a power cut, and the classic rename
    /// saved it, so the wallet sent nothing. Windows builds observed to give
    /// it: none observed (Rick, 2026-11-19).
    #[error(
        "{} was not sent — the wallet's NTFS drive refused the kind of save Windows can \
         confirm survives a power cut; move the wallet to another local NTFS drive and {}",
        of.subject(),
        of.retry()
    )]
    SaveRenameUnconfirmed {
        /// What the save was of.
        of: SaveOf,
    },
    /// `-29133`: the wallet could not prepare the record to save (its state
    /// failed a check, or could not be encoded or sealed): a fault in the
    /// wallet, not the disk, so the wallet sent nothing. The wallet's log
    /// has the detail.
    #[error(
        "{} was not sent — the wallet could not prepare its record to save (a fault in the \
         wallet, not the disk); {}",
        of.subject(),
        of.fault_remedy()
    )]
    SaveInternalFault {
        /// What the save was of.
        of: SaveOf,
    },
    /// `-29134`: the wallet is on a network drive, where no save is
    /// confirmed to survive a power cut whatever file system the drive
    /// reports (a Samba share reports NTFS), so the wallet sent nothing
    /// (Rick, 2026-11-19).
    #[error(
        "{} was not sent — the wallet is on a network drive, where no save is confirmed to \
         survive a power cut; move the wallet to a local drive and {}",
        of.subject(),
        of.retry()
    )]
    SaveOnNetworkDrive {
        /// What the save was of.
        of: SaveOf,
    },
    /// `-29143`: the send's key was not stored, so nothing was sent
    /// (IG-Q144). `cause` names the repair. A disk error at the write is a
    /// save code, not this one.
    #[error("{}", tx_key_unstored_message(*cause))]
    TxKeyUnstored {
        /// Why the key was not stored.
        cause: TxKeyUnstoredCause,
    },
    /// `-29121`: `tx_resend` named a transaction that is not a held send.
    /// `words` is [`shekyl_engine_core::engine::UnheldSend::words`]: what
    /// the journal holds, and what to do.
    #[error("{words}")]
    TxUnheld {
        /// The sentence for this standing.
        words: &'static str,
    },
    /// `-29122`: the held send's record holds no bytes to resend.
    #[error(
        "this held send has no saved bytes to resend — abandon it, or wait for refresh to \
         settle it"
    )]
    TxBytesMissing,
    /// Submit: unknown / expired reservation handle.
    #[error("reservation not found")]
    ReservationUnknown,
    /// Submit: reorg raced the reservation.
    #[error("snapshot invalidated")]
    SnapshotInvalidated,
    /// Submit: `seen_gen` ≠ `content_gen` (CT-5d).
    #[error("content generation mismatch")]
    ContentGenMismatch {
        /// Current content generation the client must re-confirm.
        content_gen: u64,
    },
    /// Submit: definite daemon rejection. The message is the reason
    /// ([`RejectCause::reason`]).
    #[error("{}", cause.reason(row.as_deref()))]
    SubmitRejected {
        /// Why the daemon refused it.
        cause: RejectCause,
        /// The chain row that refused it, beside
        /// [`RejectCause::ConsensusRule`].
        row: Option<String>,
        /// `tx_resend` only: whether the refusal ended the send and
        /// released its inputs. `None` on a submit.
        ended: Option<bool>,
    },
    /// Submit: transport-level ambiguity.
    #[error("submit ambiguous")]
    SubmitAmbiguous,
    /// `abandon_tx`: the send's current state forbids abandoning.
    /// `state` is the projected [`TransferState`](crate::TransferState) so the client hears
    /// the same vocabulary `get_transfers` speaks.
    #[error("cannot abandon: the send is {state}")]
    AbandonStateForbids {
        /// Projected [`TransferState`](crate::TransferState) of the refusing row.
        state: crate::TransferState,
    },
    /// `check_*`: the string is not a proof of the kind checked (another
    /// kind's prefix or none, longer than the cap, not canonical
    /// base64url), or its wire framing did not parse. The client message
    /// is deliberately stable and detail-free — the framing detail can
    /// echo client-controlled values and is logged server-side at the
    /// mapping site instead.
    #[error("proof string malformed")]
    ProofMalformed,
    /// `get_tx_proof` OUTBOUND: this wallet holds no retained per-tx
    /// secret for the txid (it did not send the tx, or another copy did).
    #[error("no retained tx secret for this transaction")]
    ProofTxSecretUnavailable,
    /// `get_tx_proof` OUTBOUND: the wallet sent this transaction, or its
    /// key file says so, and cannot read its key (IG-Q142).
    #[error("{}", tx_keys_unavailable_message(*cause))]
    ProofTxKeysUnavailable {
        /// Why the key cannot be read.
        cause: TxKeysCause,
    },
    /// `get_tx_proof` INBOUND with no owned outputs in the tx, or
    /// `get_reserve_proof` with zero eligible outputs / unspent total
    /// below the requested amount.
    #[error("no provable outputs")]
    ProofOutputsEmpty,
    /// Proofs: a txid named by the request (or embedded in a reserve
    /// proof's locators) is unknown to the daemon.
    #[error("transaction not found")]
    ProofTxUnknown,
    /// Proofs: a reserve-proof locator names an unconfirmed (pooled) tx.
    #[error("transaction is unconfirmed")]
    ProofTxUnconfirmed,
    /// Proofs: verification was asked of a daemon that is not synchronized.
    #[error("daemon is syncing; retry proof verification once it has caught up")]
    ProofDaemonSyncing,
    /// Proofs: the proof's checksum does not match; the copy is damaged.
    #[error(
        "the proof is damaged: a character changed on its way here; copy it again from its source"
    )]
    ProofDamaged,
    /// `get_transfer_by_id`: no match.
    #[error("unknown transfer id")]
    UnknownTransferId,
    /// Stake: a stake is already in flight — a plan waiting for its due
    /// block, or a signed post awaiting its send; no action needed.
    #[error("a stake is already in flight: its bond is signed and sent at its due time")]
    StakeInFlight,
    /// Stake: the wallet's own persona record advanced between the request
    /// and the credentialed reopen, so the slot chosen before it is stale.
    ///
    /// Three SP-R0 open-time reconcile outcomes reach this code:
    /// - **arm #3 (phantom GC)** collected the slot the request had picked,
    ///   while other bonded slots survive;
    /// - **arm #2 (retired burn)** advanced the monotone cursor past the
    ///   pre-read value;
    /// - **arm #4 (adoption)** raised the cursor past a chain-proven bond at
    ///   the picked slot. A staker may stake again, each stake a new persona
    ///   (`SINGLE_STAKE_ENTRY.md` SV-Q6), so no already-staked refusal
    ///   answers first, and the re-invoke funds the slot after the adopted one.
    ///
    /// A **domain** refusal, not a fault: nothing durable was written and a
    /// plain re-invoke picks up the reconciled record. Deliberately carries
    /// no slot index — persona numbering is wallet-internal (rule 81) and
    /// the operator's remedy does not depend on it.
    #[error("staking record changed while opening; nothing was written — call stake again")]
    StakeRecordMoved,

    /// `stake` (`-29504`): the wallet's scan recovered a previously-staked
    /// slot **this session** (the from-seed bond watch), and a recovered
    /// slot becomes operational only when the wallet is next opened — the
    /// keys it needs are derived at open, never mid-session. A **domain**
    /// refusal with a self-contained remedy (rule 82): close and reopen the
    /// wallet, then retry; no protocol knowledge required (rule 81).
    #[error(
        "staking was recovered during this session's scan; close and reopen \
         the wallet to finish recovery, then retry"
    )]
    StakeRecoveredPendingReopen,

    /// `stake` and `stake_quote` (`-29550`): there is no shard a bond can
    /// hold yet. Its own code because "fund and retry" is the wrong
    /// instruction for a wallet whose money is fine (rule 82): the remedy is
    /// to wait, and the cause says for what.
    #[error("there is nothing to stake on yet: {0}. Nothing was sent")]
    StakeNothingToBond(NothingToBond),

    /// A staking verb used outside its stage (`-29555`). Nothing was
    /// changed; the sentence names what applies instead.
    #[error("{}", stage_mismatch_sentence(.0))]
    StakeStageMismatch(StageMismatch),

    /// `stake_confirm` (`-29554`): the agreement was for a stake that has
    /// since been replaced. Nothing was changed. Show the quote again.
    #[error("the stake is no longer the one that was shown; look at it again")]
    StakeSuperseded,

    /// `stake` (`-29506`): posture `support_complete_tree` was requested
    /// without `acknowledge_non_earning_unbounded`.
    ///
    /// **The message is the warning** ([`FOUNDATION_POSTURE_WARNING`]), not
    /// a pointer to it. That is D-4's whole mechanism: the terms of an
    /// unbounded, non-earning, slash-exposed obligation reach the operator
    /// on the path that would have taken it on, and a third-party wrapper
    /// that wants to skip them has to echo an acknowledgment it was handed
    /// rather than simply omit a field. Nothing was written.
    #[error("{}", FOUNDATION_POSTURE_WARNING)]
    StakeFoundationUnacknowledged,

    /// `unstake`/`collect_unstaked` (`-29513`): no stake engine runs here.
    /// `collect_unstaked` answers it only while the exit keys were never
    /// paid.
    #[error("this wallet is not a staker: no stake engine is running")]
    StakeEngineAbsent,
    /// `unstake` (`-29514`): nothing is staked.
    #[error("nothing is staked: no persona holds a live bond")]
    UnstakeNothingStaked,
    /// `unstake` (`-29515`): the bond post is still confirming.
    #[error(
        "your stake is still confirming: a bond post is in flight — wait for \
         it to confirm, then unstake"
    )]
    UnstakeBondConfirming,
    /// `unstake` (`-29516`): an exit is already in progress.
    #[error(
        "an exit is already in progress — the stake is stopped and its exit is \
         sent on its own once its cooldown ends; collect the released \
         collateral with collect_unstaked once the exit confirms"
    )]
    UnstakeExitInProgress,
    /// `collect_unstaked` (`-29523`): nothing awaits collection.
    #[error(
        "no confirmed exit awaits collection — unstake first, or wait for \
         the exit to confirm and the wallet to observe it"
    )]
    CollectExitMissing,
    /// `collect_unstaked` (`-29524`): not spendable yet — wait for maturity.
    #[error("the released collateral is not spendable yet — wait for maturity and retry")]
    CollectImmature,
    /// `collect_unstaked` (`-29525`): the dust residual, named (scalar-free).
    #[error(
        "the remaining residue is too small to move (it cannot fund the fee \
         plus a payable amount); it stays on the stake's exit keys"
    )]
    CollectDustRemainder,
    /// `collect_unstaked` (`-29526`): a drain is already in flight.
    #[error("a sweep pass is already in flight for this stake; wait for it to settle")]
    CollectPassInFlight,
    /// `-29559`: the wallet's staking records did not load at its open, or
    /// when its staking started (Rick, 2027-01-02). The detail, which can
    /// name a file, stays in the server's log.
    #[error("{}", stake_records_unusable(*.cause))]
    StakeRecordsUnusable {
        /// Why they did not load.
        cause: StakeRecordsCause,
    },
    /// `-29530`: a staker's sealed scan state would not load, and a staker
    /// does not open without its scan (privacy is not a degraded mode).
    #[error(
        "the wallet's staking scan state could not be loaded, so it will not open \
         without it — see the server log"
    )]
    StakeStateUnreadable,
    /// `-29530`, the form with a remedy: the staker's scan state file was
    /// written by another wallet version, older or newer, and this one
    /// refuses it rather than migrate it (rule 15; `FN_DSA_HYBRID.md` `FND-18` for the move off
    /// [`PSCAN_STATE_VERSION_KEYLESS_JOIN`](shekyl_engine_state::pscan_state::PSCAN_STATE_VERSION_KEYLESS_JOIN)).
    /// Shares the code with [`StakeStateUnreadable`](Self::StakeStateUnreadable)
    /// — both are "the scan state would not load, so the wallet will not
    /// open" — and `data` carries the file name and both versions so a client
    /// can tell the two apart without parsing prose.
    /// `file` is the name only. The directory stays on
    /// [`PScanStartError::StateFileVersionUnsupported`],
    /// which is what the server log prints. The remedy is the only one that
    /// exists today — nothing rewrites the file, `rescan_blockchain` needs an
    /// open wallet, and the wallet opens once the file is out of the way,
    /// after which the staking scan rebuilds it from the chain.
    #[error(
        "the wallet will not open: its staking scan file {file} was written by another \
         version of this wallet (file format {found}; this version reads format {expected}). \
         Move that one file out of the wallet's folder and open the wallet again; the staking \
         scan rebuilds it from the chain. Leave every other wallet file where it is"
    )]
    StakeStateVersionUnsupported {
        /// The scan state file's name (`<wallet>.wallet.pscan`).
        file: String,
        /// The format version the file carries.
        found: u32,
        /// The format version this wallet reads.
        expected: u32,
    },
    /// `-29556`: another version of the wallet wrote the file that holds the
    /// wallet's stakes in progress (Rick, 2026-12-19). Not the `-29530`
    /// remedy: that file is rebuilt from the chain, and this one is the only
    /// record of what it holds.
    #[error(
        "the wallet will not open: {} holds stakes in progress and was written by another \
         version of this wallet (file format {found}; this version reads format {expected}). \
         Do not move or delete it: nothing else records those stakes. Open the wallet in the \
         version that wrote it and finish or cancel them there",
        .file.as_deref().unwrap_or("its file ending in .pending")
    )]
    StakePendingVersionUnsupported {
        /// The file's name, or `None` when the name is not Unicode.
        file: Option<String>,
        /// The format version the file carries.
        found: u32,
        /// The format version this wallet reads.
        expected: u32,
    },
    /// `-29531`: the wallet's Tor configuration is unusable.
    #[error("the wallet's Tor configuration is unusable, so serving cannot start")]
    ServingTorUnusable,
    /// `-29532`: the persona's serving identity is unavailable.
    #[error("the persona's serving identity is unavailable, so serving cannot start")]
    ServingIdentityUnavailable,

    /// `get_shard_view` (`-29534`): the shard is still open. Its picture
    /// would change every block, so no view exists until it closes
    /// (`SHARD_VIEW_FETCH.md` `SV-D5`). `data.detail` is the daemon's own
    /// sentence, which names how far the open shard is from closing.
    #[error("this shard is still open: it has no view, and cannot be staked on, until it closes")]
    ShardStillOpen {
        /// The shard asked for.
        shard_id: u64,
        /// The daemon's message (secret-free by contract).
        detail: String,
    },
    /// `get_shard_view` (`-29548`): the shard closed and the chain can
    /// still undo the block that closed it. Nobody holds it yet and nobody
    /// was dialled.
    #[error(
        "shard {shard_id} closed at block {close_height} and becomes final at block \
         {final_height}; the chain is at block {current_height} — it can be fetched or staked on \
         once it is final"
    )]
    ShardUnfinal {
        /// The shard asked for.
        shard_id: u64,
        /// The block that closed it.
        close_height: u64,
        /// The first height it is final as of.
        final_height: u64,
        /// The daemon's chain height when it refused.
        current_height: u64,
    },
    /// `get_shard_view` (`-29549`): the shard is final and nobody is bonded
    /// to it. Nobody was dialled.
    #[error("shard {shard_id} is final and nobody holds it yet, so it cannot be fetched")]
    ShardUnheld {
        /// The shard asked for.
        shard_id: u64,
    },
    /// `get_shard_view` (`-29535`): the shard is final and no holder the
    /// daemon tried served it. Transient: the holder set and the network
    /// change; retry later. It says how many holders were tried and how
    /// each attempt ended, and never which holder: the daemon does not send
    /// that (`SHARD_VIEW_FETCH.md` `SV-D5`).
    #[error("shard {shard_id} could not be fetched: {} — try again later", .failed.summary())]
    ShardUnavailable {
        /// The shard asked for.
        shard_id: u64,
        /// The holders and the attempts.
        failed: FetchFailed,
    },
    /// `get_shard_view` (`-29536`): the daemon this wallet is pointed at
    /// does not serve shard views. Two causes, one remedy (another
    /// daemon): the call is outside the wallet's grant there, or it runs
    /// with Tor off and has no client to fetch through (IG-Q90).
    #[error(
        "this daemon does not fetch shards from their holders — point the wallet at a node that \
         does"
    )]
    ShardViewUnserved {
        /// Why: `restricted` or `tor-off`.
        cause: ShardViewUnservedCause,
        /// The daemon's message.
        detail: String,
    },
    /// `get_shard_view` (`-29558`): the daemon's own Tor was down, so it
    /// could not fetch the shard. Transient, and another daemon is not the
    /// remedy: retry once this one's Tor is back.
    #[error(
        "your node's Tor is not running, so it could not fetch the shard — try again once it is"
    )]
    ShardNodeTorDown {
        /// The daemon's message.
        detail: String,
    },
    /// `get_shard_view` (`-29537`): the daemon is already fetching a shard
    /// for a bounded caller and opens one such fetch at a time
    /// (`RPC_CHANNEL.md` §6.3, IG-Q90). A view it already holds would have
    /// answered. Transient: retry shortly.
    #[error("the daemon is fetching another shard — try again shortly")]
    ShardViewBusy {
        /// The daemon's message.
        detail: String,
    },
    /// `stake` and `stake_quote` (`-29544`): the node's shard list could not
    /// be read.
    #[error("your node could not be read, so nothing was saved — check the node and retry")]
    StakeDaemonUnreachable {
        /// The transport's reason.
        detail: String,
    },
    /// `stake` (`-29545`): an ended stake's funds are still returning.
    #[error(
        "your last stake ended without bonding and its funds are still returning to your \
         balance; you can stake again once they arrive. While the network fee is above what \
         they hold, they return once the fee falls"
    )]
    StakeFundsReturning,
    /// `stake` (`-29546`): the amount cannot bond.
    #[error(
        "this amount cannot become a stake: a bond and its network fees need {} SKL at \
         today's fee, {} SKL more than the amount. Nothing was sent",
        shekyl_units::AtomicUnits::from_raw(*required).to_skl_string(),
        shekyl_units::AtomicUnits::from_raw(*shortfall).to_skl_string()
    )]
    StakeAmountCannotBond {
        /// The cheapest bond and the fees of its post, its exit and the
        /// collect at today's rate, atomic units.
        required: u64,
        /// How far the amount falls short of `required`, atomic units.
        shortfall: u64,
    },

    /// `verify_message` (`-29800`): the signature is well-formed and intact
    /// but does not verify for that address, message, and network. This is
    /// the method's honest negative *answer* (SM-R-6), carried as its own
    /// code so automated clients can branch on it without string-matching.
    #[error("signature does not verify for this address and message")]
    MessageSigVerifyFailed,
    /// `verify_message` (`-29801`): checksum mismatch — the pasted string
    /// was damaged in transit. The remedy is "re-copy the signature", which
    /// is why it must never be conflated with
    /// [`Self::MessageSigVerifyFailed`] (rule 82).
    #[error("signature string corrupted — re-copy it and try again")]
    MessageSigCorrupted,
    /// `verify_message` (`-29802`): the scheme byte is not one this build
    /// implements. `data.scheme` carries the byte (public wire data) so a
    /// client can report which scheme its wallet is missing.
    #[error("unsupported signature scheme — this wallet is too old to check it")]
    MessageSigUnsupportedScheme {
        /// The unrecognized scheme byte from the decoded canonical header.
        scheme: u8,
    },
}

impl WalletRpcError {
    /// Map to the allocated JSON-RPC error code.
    pub fn code(&self) -> WalletRpcErrorCode {
        match self {
            Self::ParseError => WalletRpcErrorCode::ParseError,
            Self::InvalidRequest(_) | Self::Unauthorized => WalletRpcErrorCode::InvalidRequest,
            Self::MethodUnknown(_) | Self::MethodRejected { .. } => {
                WalletRpcErrorCode::MethodUnknown
            }
            Self::InvalidParams(_) => WalletRpcErrorCode::InvalidParams,
            Self::InternalError(_) => WalletRpcErrorCode::InternalError,
            Self::WalletAlreadyOpen => WalletRpcErrorCode::WalletAlreadyOpen,
            Self::WalletClosed => WalletRpcErrorCode::WalletClosed,
            Self::WalletFileExists { .. } => WalletRpcErrorCode::WalletFileExists,
            Self::WalletFileMissing => WalletRpcErrorCode::WalletFileMissing,
            Self::InvalidPassword => WalletRpcErrorCode::InvalidPassword,
            Self::WalletSessionEnded => WalletRpcErrorCode::WalletSessionEnded,
            Self::WalletNetworkMismatch { .. } => WalletRpcErrorCode::WalletNetworkMismatch,
            Self::WalletLockedElsewhere => WalletRpcErrorCode::WalletLockedElsewhere,
            Self::WalletDirMissing => WalletRpcErrorCode::WalletDirMissing,
            Self::WalletFileAccessDenied => WalletRpcErrorCode::WalletFileAccessDenied,
            Self::WalletFileCorrupt => WalletRpcErrorCode::WalletFileCorrupt,
            Self::WalletFileVersionUnsupported => WalletRpcErrorCode::WalletFileVersionUnsupported,
            Self::WalletFileIoFailed => WalletRpcErrorCode::WalletFileIoFailed,
            Self::WalletCloseBlocked { .. } => WalletRpcErrorCode::WalletCloseBlocked,
            Self::CurveTreeUnavailable => WalletRpcErrorCode::CurveTreeUnavailable,
            Self::CurveTreeStoreUnusable { .. } => WalletRpcErrorCode::CurveTreeStoreUnusable,
            Self::RandomSourceCheckFailed => WalletRpcErrorCode::RandomSourceCheckFailed,
            Self::DerivationSelfCheckFailed { .. } => WalletRpcErrorCode::DerivationSelfCheckFailed,
            Self::SpendKeyDerivationFailed => WalletRpcErrorCode::SpendKeyDerivationFailed,
            Self::WalletInUse => WalletRpcErrorCode::WalletInUse,
            Self::WalletChanged => WalletRpcErrorCode::WalletChanged,
            Self::BodyStoreIncomplete => WalletRpcErrorCode::BodyStoreIncomplete,
            Self::WalletFileUnusable { .. } => WalletRpcErrorCode::WalletFileUnusable,
            Self::DaemonUnreachable => WalletRpcErrorCode::DaemonUnreachable,
            Self::WalletBehind { .. } => WalletRpcErrorCode::WalletBehind,
            Self::DaemonSyncing => WalletRpcErrorCode::DaemonSyncing,
            Self::RescanBlocked { .. } => WalletRpcErrorCode::RescanBlocked,
            Self::RescanIncomplete => WalletRpcErrorCode::RescanIncomplete,
            Self::RefreshCancelled => WalletRpcErrorCode::RefreshCancelled,
            Self::DaemonVersionMismatch { .. } => WalletRpcErrorCode::DaemonVersionMismatch,
            Self::DaemonRulesMismatch { .. } => WalletRpcErrorCode::DaemonRulesMismatch,
            Self::DaemonNetworkMismatch { .. } => WalletRpcErrorCode::DaemonNetworkMismatch,
            Self::DaemonChainMismatch { .. } => WalletRpcErrorCode::DaemonChainMismatch,
            Self::DaemonProtocolViolation => WalletRpcErrorCode::DaemonProtocolViolation,
            Self::DaemonGrantRefused => WalletRpcErrorCode::DaemonGrantRefused,
            Self::DaemonPeerCheckFailed => WalletRpcErrorCode::DaemonPeerCheckFailed,
            Self::Channel(fault) => channel_rpc_code(*fault),
            Self::DaemonIsAService { .. } => WalletRpcErrorCode::DaemonIsAService,
            Self::ChainUnstable => WalletRpcErrorCode::ChainUnstable,
            Self::ResyncRequired { .. } => WalletRpcErrorCode::ResyncRequired,
            Self::InvalidRecipient => WalletRpcErrorCode::InvalidRecipient,
            Self::Address { class } => address_class_code(*class),
            Self::InsufficientFunds { .. } => WalletRpcErrorCode::InsufficientFunds,
            Self::FeeEstimationFailed => WalletRpcErrorCode::FeeEstimationFailed,
            Self::DaemonFeeUnreasonable { .. } => WalletRpcErrorCode::DaemonFeeUnreasonable,
            Self::WalletUnsynced => WalletRpcErrorCode::WalletUnsynced,
            Self::SpendUnavailableRebuilding => WalletRpcErrorCode::SpendUnavailableRebuilding,
            Self::OutputTooFresh { .. } => WalletRpcErrorCode::OutputTooFresh,
            Self::ChainTooShortToSpend { .. } => WalletRpcErrorCode::ChainTooShortToSpend,
            Self::SubmitLoopBreakerTripped { .. } => WalletRpcErrorCode::SubmitLoopBreakerTripped,
            Self::SubmitAlreadyPending => WalletRpcErrorCode::SubmitAlreadyPending,
            Self::ReanchorUnavailable => WalletRpcErrorCode::ReanchorUnavailable,
            Self::ReselectionRequired => WalletRpcErrorCode::ReselectionRequired,
            Self::DaemonFeeResponseInvalid => WalletRpcErrorCode::DaemonFeeResponseInvalid,
            Self::SignerFailed { .. } => WalletRpcErrorCode::SignerFailed,
            Self::TooManyInputs { .. } => WalletRpcErrorCode::TooManyInputs,
            Self::TooManyOutputs { .. } => WalletRpcErrorCode::TooManyOutputs,
            Self::InputPathMismatch { .. } => WalletRpcErrorCode::InputPathMismatch,
            Self::InputUnspendable { .. } => WalletRpcErrorCode::InputUnspendable,
            Self::SaveUnwritable { .. } => WalletRpcErrorCode::SaveUnwritable,
            Self::SaveDurabilityUnconfirmed { .. } => WalletRpcErrorCode::SaveDurabilityUnconfirmed,
            Self::SaveDiskFull { .. } => WalletRpcErrorCode::SaveDiskFull,
            Self::SaveFileHeld { .. } => WalletRpcErrorCode::SaveFileHeld,
            Self::SaveIoFailed { .. } => WalletRpcErrorCode::SaveIoFailed,
            Self::SaveRenameUnconfirmed { .. } => WalletRpcErrorCode::SaveRenameUnconfirmed,
            Self::SaveInternalFault { .. } => WalletRpcErrorCode::SaveInternalFault,
            Self::SaveOnNetworkDrive { .. } => WalletRpcErrorCode::SaveOnNetworkDrive,
            Self::TxKeyUnstored { .. } => WalletRpcErrorCode::TxKeyUnstored,
            Self::TxUnheld { .. } => WalletRpcErrorCode::TxUnheld,
            Self::TxBytesMissing => WalletRpcErrorCode::TxBytesMissing,
            Self::ReservationUnknown => WalletRpcErrorCode::ReservationUnknown,
            Self::SnapshotInvalidated => WalletRpcErrorCode::SnapshotInvalidated,
            Self::ContentGenMismatch { .. } => WalletRpcErrorCode::ContentGenMismatch,
            Self::SubmitRejected { .. } => WalletRpcErrorCode::SubmitRejected,
            Self::SubmitAmbiguous => WalletRpcErrorCode::SubmitAmbiguous,
            Self::AbandonStateForbids { .. } => WalletRpcErrorCode::AbandonStateForbids,
            Self::ProofMalformed => WalletRpcErrorCode::ProofMalformed,
            Self::ProofTxSecretUnavailable => WalletRpcErrorCode::ProofTxSecretUnavailable,
            Self::ProofTxKeysUnavailable { .. } => WalletRpcErrorCode::ProofTxKeysUnavailable,
            Self::ProofOutputsEmpty => WalletRpcErrorCode::ProofOutputsEmpty,
            Self::ProofTxUnknown => WalletRpcErrorCode::ProofTxUnknown,
            Self::ProofTxUnconfirmed => WalletRpcErrorCode::ProofTxUnconfirmed,
            Self::ProofDaemonSyncing => WalletRpcErrorCode::ProofDaemonSyncing,
            Self::ProofDamaged => WalletRpcErrorCode::ProofDamaged,
            Self::UnknownTransferId => WalletRpcErrorCode::UnknownTransferId,
            Self::StakeInFlight => WalletRpcErrorCode::StakeInFlight,
            Self::StakeRecordMoved => WalletRpcErrorCode::StakeRecordMoved,
            Self::StakeRecoveredPendingReopen => WalletRpcErrorCode::StakeRecoveredPendingReopen,
            Self::StakeFoundationUnacknowledged => {
                WalletRpcErrorCode::StakeFoundationUnacknowledged
            }
            Self::StakeEngineAbsent => WalletRpcErrorCode::StakeEngineAbsent,
            Self::UnstakeNothingStaked => WalletRpcErrorCode::UnstakeNothingStaked,
            Self::UnstakeBondConfirming => WalletRpcErrorCode::UnstakeBondConfirming,
            Self::UnstakeExitInProgress => WalletRpcErrorCode::UnstakeExitInProgress,
            Self::CollectExitMissing => WalletRpcErrorCode::CollectExitMissing,
            Self::CollectImmature => WalletRpcErrorCode::CollectImmature,
            Self::CollectDustRemainder => WalletRpcErrorCode::CollectDustRemainder,
            Self::CollectPassInFlight => WalletRpcErrorCode::CollectPassInFlight,
            Self::StakeStateUnreadable | Self::StakeStateVersionUnsupported { .. } => {
                WalletRpcErrorCode::StakeStateUnreadable
            }
            Self::ServingTorUnusable => WalletRpcErrorCode::ServingTorUnusable,
            Self::ServingIdentityUnavailable => WalletRpcErrorCode::ServingIdentityUnavailable,
            Self::ShardStillOpen { .. } => WalletRpcErrorCode::ShardStillOpen,
            Self::ShardUnfinal { .. } => WalletRpcErrorCode::ShardUnfinal,
            Self::ShardUnheld { .. } => WalletRpcErrorCode::ShardUnheld,
            Self::StakeNothingToBond(_) => WalletRpcErrorCode::StakeNothingToBond,
            Self::StakeStageMismatch(_) => WalletRpcErrorCode::StakeStageMismatch,
            Self::StakePendingVersionUnsupported { .. } => {
                WalletRpcErrorCode::StakePendingVersionUnsupported
            }
            Self::StakeRecordsUnusable { .. } => WalletRpcErrorCode::StakeRecordsUnusable,
            Self::StakeSuperseded => WalletRpcErrorCode::StakeSuperseded,
            Self::ShardUnavailable { .. } => WalletRpcErrorCode::ShardUnavailable,
            Self::ShardViewUnserved { .. } => WalletRpcErrorCode::ShardViewUnserved,
            Self::ShardViewBusy { .. } => WalletRpcErrorCode::ShardViewBusy,
            Self::ShardNodeTorDown { .. } => WalletRpcErrorCode::ShardNodeTorDown,
            Self::StakeDaemonUnreachable { .. } => WalletRpcErrorCode::StakeDaemonUnreachable,
            Self::StakeFundsReturning => WalletRpcErrorCode::StakeFundsReturning,
            Self::StakeAmountCannotBond { .. } => WalletRpcErrorCode::StakeAmountCannotBond,
            Self::MessageSigVerifyFailed => WalletRpcErrorCode::MessageSigVerifyFailed,
            Self::MessageSigCorrupted => WalletRpcErrorCode::MessageSigCorrupted,
            Self::MessageSigUnsupportedScheme { .. } => {
                WalletRpcErrorCode::MessageSigUnsupportedScheme
            }
        }
    }

    /// Human-readable message. Never carries secrets, counterparty
    /// addresses, or amounts (spec: error text is the most-logged surface).
    pub fn message(&self) -> String {
        self.to_string()
    }

    /// Optional structured `error.data` object.
    pub fn data(&self) -> Option<Value> {
        match self {
            Self::AbandonStateForbids { state } => Some(json!({ "state": state })),
            Self::ContentGenMismatch { content_gen } => Some(json!({ "content_gen": content_gen })),
            Self::SubmitRejected { cause, row, ended } => {
                let mut data = json!({ "verdict": RefusedVerdict::Rejected, "cause": cause });
                if let Some(row) = row {
                    data["row"] = json!(row);
                }
                if let Some(ended) = ended {
                    data["ended"] = json!(ended);
                }
                Some(data)
            }
            Self::RescanBlocked { detail }
            | Self::ShardViewBusy { detail }
            | Self::ShardNodeTorDown { detail }
            | Self::StakeDaemonUnreachable { detail } => Some(json!({ "detail": detail })),
            Self::ShardStillOpen { shard_id, detail } => Some(json!({
                "shard_id": shard_id,
                "detail": detail,
            })),
            Self::StakeAmountCannotBond {
                required,
                shortfall,
            }
            | Self::InsufficientFunds {
                short:
                    FundsShort {
                        required,
                        shortfall,
                    },
            } => Some(json!({
                "required": required.to_string(),
                "shortfall": shortfall.to_string(),
            })),
            Self::StakeNothingToBond(why) => {
                let (cause, height) = nothing_to_bond_data(why);
                Some(json!({ "cause": cause, "height": height }))
            }
            Self::StakeStageMismatch(at) => Some(json!({
                "stage": StakeStageWord::from(at.stage),
                "verb": at.verb.map(|verb| StakeVerbWord::from(verb).as_str()),
            })),
            Self::ShardUnfinal {
                shard_id,
                close_height,
                final_height,
                current_height,
            } => Some(json!({
                "shard_id": shard_id,
                "close_height": close_height,
                "final_height": final_height,
                "current_height": current_height,
                "detail": self.to_string(),
            })),
            Self::ShardUnheld { shard_id } => Some(json!({
                "shard_id": shard_id,
                "detail": self.to_string(),
            })),
            Self::ShardUnavailable { shard_id, failed } => Some(json!({
                "shard_id": shard_id,
                "holders": failed.holders(),
                "attempts": failed.attempts(),
                "outcomes": failed.outcomes().iter().map(|o| o.word()).collect::<Vec<_>>(),
                "detail": failed.summary(),
            })),
            Self::ShardViewUnserved { cause, detail } => {
                Some(json!({ "cause": cause, "detail": detail }))
            }
            // The `-29530` pair: the version form carries what the client
            // needs to show the remedy; the unreadable form carries nothing
            // (its cause is in the server log), so `data` is absent there.
            Self::StakeStateVersionUnsupported {
                file,
                found,
                expected,
            } => Some(json!({ "file": file, "found": found, "expected": expected })),
            Self::StakePendingVersionUnsupported {
                file,
                found,
                expected,
            } => Some(json!({ "file": file, "found": found, "expected": expected })),
            // `-29526`'s structured cause (F-2): one cause remains, `pending`;
            // `raced` is retired with the persona-key drain.
            Self::CollectPassInFlight => Some(json!({ "cause": CollectRefusal::Pending })),
            Self::StakeRecordsUnusable { cause } => Some(json!({ "cause": cause })),
            Self::MessageSigUnsupportedScheme { scheme } => Some(json!({ "scheme": scheme })),
            Self::WalletNetworkMismatch { wallet, expected } => {
                Some(json!({ "wallet": wallet, "expected": expected }))
            }
            Self::WalletCloseBlocked {
                unsubmitted,
                submitting,
            } => Some(json!({
                "count": unsubmitted.len() + submitting,
                "unsubmitted": unsubmitted,
                "submitting": submitting,
            })),
            Self::DerivationSelfCheckFailed { platform } => Some(json!({ "platform": platform })),
            Self::CurveTreeStoreUnusable { cause } => Some(json!({ "cause": cause })),
            Self::WalletFileUnusable { file } | Self::WalletFileExists { file } => {
                Some(json!({ "file": crate::wire_words::WalletFileWord::from(*file) }))
            }
            Self::ProofTxKeysUnavailable { cause } => Some(json!({ "cause": cause })),
            Self::TxKeyUnstored { cause } => Some(json!({ "cause": cause })),
            Self::DaemonVersionMismatch {
                wallet_version,
                daemon_version,
            } => Some(json!({
                "wallet_version": IdentityMismatch::version_display(*wallet_version),
                "daemon_version": daemon_version.map(IdentityMismatch::version_display),
                "update": daemon_version.map(|theirs| OlderSide::of(*wallet_version, theirs)),
            })),
            Self::DaemonRulesMismatch {
                wallet_digest,
                daemon_digest,
            } => Some(json!({
                "wallet_digest": wallet_digest.to_string(),
                "daemon_digest": daemon_digest.to_string(),
            })),
            Self::DaemonNetworkMismatch { wallet, daemon } => {
                Some(json!({ "wallet": wallet, "daemon": daemon }))
            }
            Self::DaemonChainMismatch {
                network,
                wallet_genesis,
                daemon_genesis,
            } => Some(json!({
                "network": network,
                "wallet_genesis": wallet_genesis.to_string(),
                "daemon_genesis": daemon_genesis.to_string(),
            })),
            Self::OutputTooFresh { wait_blocks } => Some(json!({ "wait_blocks": wait_blocks })),
            Self::WalletBehind {
                wallet_height,
                daemon_height,
                blocks_behind,
            } => Some(json!({
                "wallet_height": wallet_height,
                "daemon_height": daemon_height,
                "blocks_behind": blocks_behind,
            })),
            Self::SignerFailed { fault } => Some(json!({ "fault": fault })),
            Self::SaveDurabilityUnconfirmed { file_system, .. } => {
                Some(json!({ "file_system": file_system }))
            }
            Self::SaveUnwritable { target, .. } => Some(json!({ "target": target })),
            Self::SaveIoFailed { step, error, .. } => Some(json!({ "step": step, "error": error })),
            Self::TooManyInputs { count, limit } | Self::TooManyOutputs { count, limit } => {
                Some(json!({ "count": count, "limit": limit }))
            }
            Self::InputPathMismatch { input } | Self::InputUnspendable { input } => {
                Some(json!({ "input": input }))
            }
            Self::ChainTooShortToSpend {
                synced_height,
                ref_anchor_age,
            } => Some(json!({
                "synced_height": synced_height,
                "ref_anchor_age": ref_anchor_age,
            })),
            Self::SubmitLoopBreakerTripped { cause } => Some(json!({ "cause": cause })),
            Self::Channel(
                shekyl_rpc_client::WalletChannelFault::NotEnrolled { fingerprint, .. }
                | shekyl_rpc_client::WalletChannelFault::Revoked { fingerprint, .. },
            ) => Some(serde_json::json!({"fingerprint": HashHex::from_bytes(*fingerprint)})),
            Self::DaemonIsAService { view } => {
                Some(json!({ "view": view.map(|view| view.to_string()) }))
            }
            Self::DaemonFeeUnreasonable {
                reason,
                rate,
                bound,
            } => Some(json!({ "reason": reason, "rate": rate, "bound": bound })),
            Self::ResyncRequired {
                depth,
                finality_depth,
                breach,
                history_cleared,
            } => Some(json!({
                "depth": depth,
                "finality_depth": finality_depth,
                "breach": crate::wire_words::FinalityBreachWord::from(*breach),
                "history_cleared": history_cleared,
            })),
            _ => None,
        }
    }

    fn submit_rejected(cause: RejectCause, row: Option<String>) -> Self {
        Self::SubmitRejected {
            cause,
            row,
            ended: None,
        }
    }

    /// `tx_resend`'s `-29106`: the submit's data, plus `ended`, whether the
    /// refusal ended the send and released its inputs.
    fn resend_rejected(cause: RejectCause, row: Option<String>, ended: bool) -> Self {
        Self::SubmitRejected {
            cause,
            row,
            ended: Some(ended),
        }
    }

    /// Map a producer failure that arrives **after** `start_rescan` returned
    /// a handle — i.e. after the reset is durable.
    ///
    /// The durability claim is the load-bearing axis, not the failure class:
    /// `-29201` means "wallet untouched" (preflight only). A join-path
    /// failure means history is empty until a rescan finishes, so those
    /// failures emit [`WalletRpcErrorCode::RescanIncomplete`]. A rollback
    /// past finality is the exception: finishing the rescan cannot repair
    /// the curve tree, so it emits [`WalletRpcErrorCode::ResyncRequired`]
    /// with `history_cleared`. Mapping only Io /
    /// Cancelled / Malformed / CurveTree and leaving ConcurrentMutation /
    /// InternalInvariantViolation to `-32603` was the same bug class as
    /// reusing `-29201` — clients that branch on the durability code would
    /// miss an incomplete rescan. Exhaustive match (no catch-all): a new
    /// [`RefreshError`] variant fails to compile here until its durability
    /// claim is named.
    ///
    /// For a server or embedder that reports a rescan's result after its
    /// reset ([`RescanFailure::AfterReset`]); by reference because the sync
    /// leg reports one rescan to every request it took.
    #[must_use]
    pub fn from_rescan_failure_after_reset(err: &RefreshError) -> Self {
        match err {
            // The ledger owner or the key owner stopped: the session ended (`-29006`).
            RefreshError::LedgerStopped(_) | RefreshError::KeyOwnerStopped(_) => {
                Self::WalletSessionEnded
            }
            // Start-only refusals — unreachable on the join path. Preserve
            // their codes if they appear rather than inventing a third story.
            // And a tree built on another chain, which finishing the rescan
            // does not repair either: the store's own code, whose remedy is
            // to delete it.
            RefreshError::AlreadyRunning
            | RefreshError::RescanBlocked { .. }
            | RefreshError::RescanPersist(_)
            | RefreshError::CurveTreeIngest {
                fault: CurveTreeIngestFault::OtherChain,
            } => Self::from_refresh_failure(err),

            // The other producer failures after a durable reset share one wire
            // code so durability-branching clients cannot miss a subclass.
            // A past-finality rollback is the arm below (`-29211`), not this
            // one. Detail stays server-side (`message()` contract / rule 30).
            RefreshError::Io(io) => {
                tracing::warn!(detail = %io, "rescan scan failed after durable reset");
                Self::RescanIncomplete
            }
            // A past-finality rollback is not repaired by finishing the
            // rescan: the reset emptied history and left the curve tree
            // where it was. Same code as a refresh, and the message says
            // the history is already gone so a client does not retry the
            // rescan expecting the tree to move.
            RefreshError::ReorgDeeperThanFinality { stop } => {
                tracing::warn!(?stop, "rescan hit a rollback past finality");
                resync_required(*stop, true)
            }
            RefreshError::Cancelled
            | RefreshError::ReorgStorm
            | RefreshError::MalformedScanResult { .. }
            | RefreshError::CurveTreeIngest { .. }
            | RefreshError::ConcurrentMutation { .. }
            | RefreshError::InternalInvariantViolation { .. } => {
                tracing::warn!(?err, "rescan scan failed after durable reset");
                Self::RescanIncomplete
            }
        }
    }
}

impl From<OpenError> for WalletRpcError {
    /// Every arm named: an open failure reaches `-32603` only when it is a
    /// bug (a key-derivation primitive failing), never as a guess.
    fn from(err: OpenError) -> Self {
        match err {
            OpenError::IncorrectPassword => Self::InvalidPassword,
            OpenError::OutstandingPendingTx { outstanding } => Self::WalletCloseBlocked {
                unsubmitted: outstanding
                    .unsubmitted
                    .iter()
                    .map(|id| id.raw().to_string())
                    .collect(),
                submitting: outstanding.submitting,
            },
            OpenError::NetworkMismatch { wallet, expected } => {
                Self::WalletNetworkMismatch { wallet, expected }
            }
            OpenError::Io(io) => from_io_error(&io),
            OpenError::Key(e) => from_key_error(&e),
            OpenError::Persistence(e) => e.into(),
            // The grade was logged where the check ran. The wire carries the
            // remedy only.
            OpenError::StakeRngSelfCertFailed => Self::RandomSourceCheckFailed,
            OpenError::DerivationSelfCheckFailed { platform } => {
                Self::DerivationSelfCheckFailed { platform }
            }
            OpenError::TxKeysLeftover { cause } => {
                tracing::warn!(
                    file = "tx-keys",
                    %cause,
                    "a transaction-key file under the new wallet's name is not its own"
                );
                Self::WalletFileExists {
                    file: FamilyFile::TxKeys,
                }
            }
            OpenError::PendingStakeVersionUnsupported {
                path,
                found,
                expected,
            } => {
                tracing::error!(
                    path = %path.display(),
                    found,
                    expected,
                    "the wallet's stakes in progress were written by another version"
                );
                Self::StakePendingVersionUnsupported {
                    file: wallet_file_name(&path),
                    found,
                    expected,
                }
            }
        }
    }
}

impl From<RefreshError> for WalletRpcError {
    fn from(err: RefreshError) -> Self {
        Self::from_refresh_failure(&err)
    }
}

impl WalletRpcError {
    /// A refresh's failure, by reference: the sync leg reports one pass to
    /// every request it took, so the error is shared, not owned.
    #[must_use]
    pub fn from_refresh_failure(err: &RefreshError) -> Self {
        match err {
            // The ledger owner or the key owner stopped: the session ended (`-29006`).
            RefreshError::LedgerStopped(_) | RefreshError::KeyOwnerStopped(_) => {
                Self::WalletSessionEnded
            }
            // The sync leg is the only scanner, so a second claim of its slot
            // is an embedder's defect, not a state a client can remedy
            // (`-29200` is retired).
            RefreshError::AlreadyRunning => internal_detail("refresh", "a second scanner"),
            // The merge lost its race with another writer every time its
            // budget allowed: a livelock, reported rather than retried.
            RefreshError::ConcurrentMutation { expected, result } => internal_detail(
                "refresh",
                format!("merge retries exhausted (expected {expected}, result {result})"),
            ),
            // A state conflict, not a malformed request: `rescan_blockchain`
            // takes an empty params object, so the params were by definition
            // correct. `-32602` here would tell an automated client its
            // request shape is permanently wrong when the truth is "retry
            // once the in-flight transactions settle".
            RefreshError::RescanBlocked { reservations } => Self::RescanBlocked {
                detail: format!("{reservations} reservation(s)"),
            },
            // The reset's durable save failed: a storage failure. The detail
            // can carry a local filesystem path, so it stays in the log.
            RefreshError::RescanPersist(detail) => {
                tracing::warn!(detail = %detail, "rescan reset persistence failed");
                Self::WalletFileIoFailed
            }
            RefreshError::Io(io) => from_io_error(io),
            RefreshError::Cancelled => Self::RefreshCancelled,
            RefreshError::ReorgStorm => Self::ChainUnstable,
            RefreshError::CurveTreeIngest { fault } => from_curve_tree_ingest_fault(*fault),
            // Producer bugs (decision log, 2026-04-26), not states a client
            // can remedy.
            RefreshError::MalformedScanResult { reason } => {
                internal_detail("malformed scan result", reason)
            }
            RefreshError::InternalInvariantViolation { context } => {
                internal_detail("refresh invariant", context)
            }
            // The remedy is the whole point of the error, so it does not go
            // through `internal_detail` (that keeps its detail server-side).
            RefreshError::ReorgDeeperThanFinality { stop } => resync_required(*stop, false),
        }
    }
}

impl From<TipRefusal> for WalletRpcError {
    /// One code per remedy (`ENGINE_CADENCE_DRIVER.md` §3 leg 7).
    fn from(refusal: TipRefusal) -> Self {
        match refusal {
            // The node read's own fault: an unreachable node is `-29201`,
            // one this wallet refuses keeps its identity code.
            TipRefusal::Node(io) => from_io_error(&io),
            TipRefusal::NodeSyncing => Self::DaemonSyncing,
            TipRefusal::Behind {
                wallet_height,
                node_height,
                blocks_behind,
            } => Self::WalletBehind {
                wallet_height: wallet_height.to_raw(),
                daemon_height: node_height.to_raw(),
                blocks_behind: blocks_behind.to_raw(),
            },
            TipRefusal::Pass(err) => Self::from_refresh_failure(&err),
            // The wallet is closing or its host is stopping: the wait ended
            // without the pass.
            TipRefusal::Stopped => Self::RefreshCancelled,
            // The wallet's ledger owner stopped: its session ended (`-29006`).
            TipRefusal::LedgerStopped => Self::WalletSessionEnded,
            TipRefusal::NotFollowing => {
                internal_detail("sync", "the engine was shared without its cadence driver")
            }
        }
    }
}

impl From<RescanFailure> for WalletRpcError {
    /// The durability claim decides the code: refusals before the reset say
    /// the wallet is untouched, failures after it say history is empty.
    fn from(failure: RescanFailure) -> Self {
        match failure {
            RescanFailure::Refused(refusal) => refusal.into(),
            RescanFailure::RefusedAtReset(err) => Self::from_refresh_failure(&err),
            RescanFailure::AfterReset(err) => Self::from_rescan_failure_after_reset(&err),
        }
    }
}

impl From<PScanStartError> for WalletRpcError {
    fn from(err: PScanStartError) -> Self {
        match err {
            // The wallet's ledger owner stopped: its session ended (`-29006`).
            PScanStartError::LedgerStopped(_) => Self::WalletSessionEnded,
            // The auto-start (`start_pscan_if_staker`) guards on the stake
            // engine before spawning, and a fresh open holds a fresh
            // single-flight slot, so neither is reachable on the lifecycle
            // path: reaching one is a bug.
            PScanStartError::NoStakeEngine => internal_detail("p-scan start", "no stake engine"),
            PScanStartError::AlreadyRunning => {
                internal_detail("p-scan start", "task already running")
            }
            // A mid-session bond-watch recovery: a domain state with a
            // user-doable remedy (reopen), never an internal fault.
            PScanStartError::RecoveredPendingReopen => Self::StakeRecoveredPendingReopen,
            // A corrupt seal, or a nested cursor version. The boxed cause can carry a local path; it is
            // logged at the reachable call site (`lifecycle::wrap_and_start_tasks`),
            // not handed to the client.
            PScanStartError::LoadFailed(_source) => Self::StakeStateUnreadable,
            // The outer schema word. The engine error carries the path, which
            // the log already printed. The client gets the file's name when
            // that name is Unicode; otherwise the detail-free form, never a
            // replacement character or a directory.
            PScanStartError::StateFileVersionUnsupported {
                path,
                found,
                expected,
            } => match wallet_file_name(&path) {
                Some(file) => Self::StakeStateVersionUnsupported {
                    file,
                    found,
                    expected,
                },
                None => Self::StakeStateUnreadable,
            },
        }
    }
}

/// A wallet file's name, for the client. `None` when the path has no
/// final component, that component is empty, or it is not Unicode.
fn wallet_file_name(path: &std::path::Path) -> Option<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

impl From<ServingStartError> for WalletRpcError {
    fn from(err: ServingStartError) -> Self {
        match err {
            // The wallet's ledger owner stopped: its session ended (`-29006`).
            ServingStartError::LedgerStopped => Self::WalletSessionEnded,
            ServingStartError::NoStakeEngine => internal_detail("serving start", "no stake engine"),
            ServingStartError::AlreadyRunning => {
                internal_detail("serving start", "task already running")
            }
            ServingStartError::RecoveredPendingReopen => Self::StakeRecoveredPendingReopen,
            // Each source can name a local path (the derived tor directory) or
            // the refused URL; those stay in the server log.
            ServingStartError::TorConfig(source) => {
                tracing::warn!(error = %source, "serving start: tor configuration unusable");
                Self::ServingTorUnusable
            }
            ServingStartError::Identity(source) => {
                tracing::warn!(error = %source, "serving start: persona identity unavailable");
                Self::ServingIdentityUnavailable
            }
        }
    }
}

impl From<FeeEstimatorError> for WalletRpcError {
    fn from(err: FeeEstimatorError) -> Self {
        match err {
            // The fee query's own "no answer" code (`-29102`); every other
            // daemon fault names its cause.
            FeeEstimatorError::Daemon(DaemonFault::Unreachable) => Self::FeeEstimationFailed,
            FeeEstimatorError::Daemon(fault) => from_daemon_fault(fault, "fee query"),
            FeeEstimatorError::DaemonResponseInvalid { reason } => {
                tracing::warn!(reason = %reason, "daemon fee response invalid");
                Self::DaemonFeeResponseInvalid
            }
            FeeEstimatorError::DaemonFeeUnreasonable(v) => Self::DaemonFeeUnreasonable {
                reason: v.reason(),
                rate: v.rate(),
                bound: v.bound(),
            },
            // `FeeEstimatorError` is `#[non_exhaustive]` (Phase 0a, semver for
            // consumers outside the workspace), so this arm is forced. Inside
            // one workspace build it is unreachable: every variant is named
            // above. A new variant lands here until it is named.
            other => internal_detail("fee estimator variant unmapped at the RPC boundary", other),
        }
    }
}

impl From<SendError> for WalletRpcError {
    /// Every arm named (no fall-through): each build refusal carries the
    /// remedy it names, and `-32603` is left to proof / signature
    /// construction failing and broken build preconditions — bugs.
    fn from(err: SendError) -> Self {
        match err {
            SendError::InvalidRecipient { .. } => Self::InvalidRecipient,
            SendError::RecipientAddress(err) => Self::Address { class: err.class() },
            SendError::Fee(e) => e.into(),
            SendError::InsufficientFunds { needed, available } => Self::InsufficientFunds {
                short: FundsShort {
                    required: needed,
                    shortfall: needed.saturating_sub(available),
                },
            },
            SendError::Io(io) => from_io_error(&io),
            SendError::Sign(fault) => fault.into(),
            SendError::NotSynced => Self::WalletUnsynced,
            // The session ended: its signer is gone (no spend-key material
            // in scope), or its ledger owner or prover stopped. `-29006`
            // names that — reopen the wallet.
            SendError::SignerUnavailable
            | SendError::LedgerStopped(_)
            | SendError::ProverStopped => Self::WalletSessionEnded,
            SendError::SignerFailed { fault } => Self::SignerFailed {
                fault: fault.into(),
            },
            SendError::BuildInvariant { reason } => internal_detail("build invariant", reason),
            SendError::SpendUnavailableRebuilding { .. } => Self::SpendUnavailableRebuilding,
            SendError::CurveTreeUnavailable { detail } => {
                tracing::warn!(detail = %detail, "curve-tree actor unavailable at build");
                Self::CurveTreeUnavailable
            }
            SendError::OutputNotYetSpendable { wait_blocks, .. } => Self::OutputTooFresh {
                wait_blocks: wait_blocks.to_raw(),
            },
            SendError::WalletTooYoungToSpend {
                synced_height,
                ref_anchor_age,
            } => Self::ChainTooShortToSpend {
                synced_height: synced_height.to_raw(),
                ref_anchor_age: ref_anchor_age.to_raw(),
            },
            SendError::SubmitLoopBreakerTripped { kind } => Self::SubmitLoopBreakerTripped {
                cause: terminal_to_reject_cause(kind),
            },
        }
    }
}

/// The signing pass's fault to its code: the four the user acts on each
/// get their own, with the limit or the input named; every internal
/// invariant is `-29119`, named by its keyword (A16). The one mapping for
/// every path that signs: a transfer, a stake, an unstake and a collect.
impl From<SignFault> for WalletRpcError {
    fn from(fault: SignFault) -> Self {
        match fault {
            SignFault::TooManyInputs { count, limit } => Self::TooManyInputs { count, limit },
            SignFault::TooManyOutputs { count } => Self::TooManyOutputs {
                count,
                limit: MAX_OUTPUTS,
            },
            SignFault::SpentOutputNotInLeafChunk { input } => Self::InputPathMismatch { input },
            SignFault::PqcLeafMismatch { input } => Self::InputUnspendable { input },
            SignFault::Internal(internal) => Self::SignerFailed {
                fault: internal.into(),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// The daemon: each fault, named where it was raised, to its own code.
// ---------------------------------------------------------------------------

/// The code of an address class: one each, no catch-all.
const fn address_class_code(class: AddressClass) -> WalletRpcErrorCode {
    match class {
        AddressClass::EarlierVersion => WalletRpcErrorCode::AddressEarlierVersion,
        AddressClass::WrongNetwork => WalletRpcErrorCode::AddressOtherNetwork,
        AddressClass::Damaged => WalletRpcErrorCode::AddressDamaged,
        AddressClass::Spliced => WalletRpcErrorCode::AddressSpliced,
        AddressClass::DisplayOnly => WalletRpcErrorCode::AddressDisplayOnly,
        AddressClass::NewerVersion => WalletRpcErrorCode::AddressLaterVersion,
        AddressClass::NotShekyl => WalletRpcErrorCode::AddressForeign,
        AddressClass::Uppercase => WalletRpcErrorCode::AddressUppercase,
    }
}

/// The class's keyword in a refusal's message (IG-1: lowercase, `-`-joined).
const fn address_class_keyword(class: AddressClass) -> &'static str {
    match class {
        AddressClass::EarlierVersion => "earlier-version",
        AddressClass::WrongNetwork => "other-network",
        AddressClass::Damaged => "damaged",
        AddressClass::Spliced => "spliced",
        AddressClass::DisplayOnly => "display-only",
        AddressClass::NewerVersion => "later-version",
        AddressClass::NotShekyl => "foreign",
        AddressClass::Uppercase => "uppercase",
    }
}

/// The wallet RPC code for a channel failure. A new fault is named here.
/// [`WalletRpcError::code`] does not grow an inner match.
const fn channel_rpc_code(fault: shekyl_rpc_client::WalletChannelFault) -> WalletRpcErrorCode {
    use shekyl_rpc_client::WalletChannelFault as Fault;
    match fault {
        Fault::NotEnrolled { .. } => WalletRpcErrorCode::ChannelUnenrolled,
        Fault::NotTheDaemon => WalletRpcErrorCode::ChannelProofMismatch,
        Fault::NotRecognised => WalletRpcErrorCode::ChannelUnrecognised,
        Fault::Unreachable => WalletRpcErrorCode::ChannelUnreachable,
        Fault::TimedOut => WalletRpcErrorCode::ChannelTimedOut,
        Fault::Busy => WalletRpcErrorCode::ChannelBusy,
        Fault::PoolFull => WalletRpcErrorCode::ChannelPoolFull,
        Fault::SessionCap => WalletRpcErrorCode::ChannelSessionCap,
        Fault::Closed => WalletRpcErrorCode::ChannelClosed,
        Fault::Silent => WalletRpcErrorCode::ChannelSilent,
        Fault::Budget => WalletRpcErrorCode::ChannelBudget,
        Fault::Revoked { .. } => WalletRpcErrorCode::ChannelRevoked,
        Fault::RuntimeGone => WalletRpcErrorCode::ChannelRuntimeGone,
        Fault::Local => WalletRpcErrorCode::ChannelLocal,
    }
}

/// A daemon failure by its [`DaemonFault`]. `detail` is the failure's own
/// rendering and can carry text the daemon sent, so it goes to the log
/// only. The "no answer" arm is `-29201`; a caller whose contract names a
/// narrower "no answer" code (the fee query's `-29102`) matches that arm
/// before delegating here.
pub fn from_daemon_fault(fault: DaemonFault, detail: &str) -> WalletRpcError {
    match fault {
        DaemonFault::Unreachable => {
            tracing::info!(detail, "daemon did not answer");
            WalletRpcError::DaemonUnreachable
        }
        DaemonFault::Identity(mismatch) => {
            tracing::warn!(axis = %mismatch.axis(), detail, "daemon refused on identity");
            from_identity_mismatch(mismatch)
        }
        DaemonFault::Protocol => {
            tracing::warn!(detail, "daemon reply broke the RPC contract");
            WalletRpcError::DaemonProtocolViolation
        }
        DaemonFault::FeeResponse => {
            tracing::warn!(detail, "daemon fee response unusable");
            WalletRpcError::DaemonFeeResponseInvalid
        }
        DaemonFault::Internal => internal_detail("daemon request", detail),
        DaemonFault::NotPermitted => {
            tracing::warn!(detail, "daemon refused the call as outside the grant");
            WalletRpcError::DaemonGrantRefused
        }
        DaemonFault::Channel(channel) => {
            tracing::info!(%channel, detail, "daemon channel call failed");
            WalletRpcError::Channel(channel)
        }
        DaemonFault::PeerCheck => {
            tracing::error!(
                detail,
                "the peer at this computer's rendezvous failed the check"
            );
            WalletRpcError::DaemonPeerCheckFailed
        }
        DaemonFault::Service(view) => {
            tracing::warn!(detail, "this computer's node is a service; nothing dialled");
            WalletRpcError::DaemonIsAService { view }
        }
    }
}

/// A curve-tree ingest failure that survived the engine's one rebuild, by
/// its remedy. Reopening helps only where the session's tree is what
/// failed; a fault a reopen reproduces never answers "close and reopen".
fn from_curve_tree_ingest_fault(fault: CurveTreeIngestFault) -> WalletRpcError {
    tracing::warn!(%fault, "curve-tree ingest failed");
    match fault {
        // The actor, or the store under it, would not come back for this
        // session. A reopen reopens the store, which names its own fault.
        CurveTreeIngestFault::ActorUnavailable
        | CurveTreeIngestFault::ClientPoisoned
        | CurveTreeIngestFault::RebuildFailed => WalletRpcError::CurveTreeUnavailable,
        // The daemon's data broke the contract: leaves its own header does not
        // commit to, or a block that does not decode.
        CurveTreeIngestFault::RootMismatch | CurveTreeIngestFault::BackfillBlockUndecodable => {
            WalletRpcError::DaemonProtocolViolation
        }
        // The daemon's chain moved while the tree followed it: the chain is
        // moving, not the daemon lying, and a later refresh follows it.
        CurveTreeIngestFault::ChainMoved => WalletRpcError::ChainUnstable,
        // The tree's genesis is not the chain's: the store is unusable for
        // this chain, and the remedy is the store's, delete and reopen.
        CurveTreeIngestFault::OtherChain => WalletRpcError::CurveTreeStoreUnusable {
            cause: CurveTreeStoreCause::OtherChain,
        },
        // Contract and arithmetic faults a resume reproduces: bugs.
        CurveTreeIngestFault::ClientRejected
        | CurveTreeIngestFault::TipHeightOverflow
        | CurveTreeIngestFault::BackfillHeightOverflow => {
            internal_detail("curve-tree ingest", fault)
        }
    }
}

/// A daemon RPC failure a caller holds untyped by [`IoError`] (the proof
/// path keeps the upstream error). For any surface that holds a bare
/// [`RpcError`](shekyl_rpc_client::RpcError).
pub fn from_daemon_rpc_error(err: &shekyl_rpc_client::RpcError) -> WalletRpcError {
    from_daemon_fault(err.fault(), &err.to_string())
}

/// One code per identity axis, because each has its own remedy.
fn from_identity_mismatch(mismatch: IdentityMismatch) -> WalletRpcError {
    match mismatch {
        IdentityMismatch::Wire { ours, theirs } => WalletRpcError::DaemonVersionMismatch {
            wallet_version: ours,
            daemon_version: Some(theirs),
        },
        IdentityMismatch::WireUnreadable { ours } => WalletRpcError::DaemonVersionMismatch {
            wallet_version: ours,
            daemon_version: None,
        },
        IdentityMismatch::Rules { ours, theirs } => WalletRpcError::DaemonRulesMismatch {
            wallet_digest: ours,
            daemon_digest: theirs,
        },
        IdentityMismatch::Network { ours, theirs } => WalletRpcError::DaemonNetworkMismatch {
            wallet: ours,
            daemon: theirs,
        },
        IdentityMismatch::Genesis {
            ours,
            theirs,
            network,
        } => WalletRpcError::DaemonChainMismatch {
            network,
            wallet_genesis: ours,
            daemon_genesis: theirs,
        },
    }
}

crate::keyword_set! {
    /// Which side of an RPC version mismatch to update: the older one.
    enum OlderSide {
        Daemon = "daemon",
        Wallet = "wallet",
    }
}

impl OlderSide {
    /// The two versions differ, or there would be no mismatch.
    const fn of(wallet_version: u32, daemon_version: u32) -> Self {
        if daemon_version < wallet_version {
            Self::Daemon
        } else {
            Self::Wallet
        }
    }
}

/// `-29211`: the measured stop, plus whether this call already cleared history.
fn resync_required(stop: FinalityStop, history_cleared: bool) -> WalletRpcError {
    WalletRpcError::ResyncRequired {
        depth: stop.depth.to_raw(),
        finality_depth: stop.finality_depth.to_raw(),
        breach: stop.breach,
        history_cleared,
    }
}

fn resync_required_message(
    depth: u64,
    finality_depth: u64,
    breach: FinalityBreach,
    history_cleared: bool,
) -> String {
    let cause = match breach {
        FinalityBreach::Measured => format!(
            "a rollback of {depth} blocks is outside the {finality_depth}-block window this \
             wallet treats as final ({breach})"
        ),
        // `depth` here is how far the record reached. It can be smaller than
        // the window, so it is not "a rollback outside the window".
        FinalityBreach::RecordEnded => format!(
            "the hash record ended after {depth} mismatches, before a common ancestor inside \
             the {finality_depth}-block window was confirmed ({breach})"
        ),
    };
    let remedy = if history_cleared {
        "Wallet history is already empty from this rescan. Close the wallet, delete its \
         .curvetree file, and open it again. The next refresh rebuilds the tree from genesis. \
         Running rescan_blockchain again while that file is still there leaves the same tree \
         in place"
    } else {
        "Close the wallet, delete its .curvetree file, open it again, and run \
         rescan_blockchain — in that order. The rescan rebuilds scan history from genesis, \
         and it rebuilds the tree only once that file is gone"
    };
    format!("{cause}. {remedy}")
}

/// `-29205`'s message: the remedy is to update whichever side is older, or,
/// when the daemon's reply could not be read, to run matching releases.
fn daemon_version_message(wallet_version: u32, daemon_version: Option<u32>) -> String {
    let ours = IdentityMismatch::version_display(wallet_version);
    match daemon_version {
        Some(theirs) => {
            let (newer_or_older, update) = match OlderSide::of(wallet_version, theirs) {
                OlderSide::Daemon => ("older", "the daemon"),
                OlderSide::Wallet => ("newer", "this wallet"),
            };
            format!(
                "the daemon runs a {newer_or_older} RPC version ({}) than this wallet ({ours}) — \
                 update {update}",
                IdentityMismatch::version_display(theirs),
            )
        }
        None => format!(
            "the daemon's version reply could not be read, so it is not the RPC version this \
             wallet ({ours}) was built for — run matching releases"
        ),
    }
}

// ---------------------------------------------------------------------------
// The wallet's storage: typed causes to named codes. Every path, the file
// store's and the curve-tree store's, stays in the server log.
// ---------------------------------------------------------------------------

/// An [`IoError`] by its typed cause. Every arm carries what it means for
/// the remedy, classified where it was raised, so the same failure answers
/// the same code whichever operation met it.
fn from_io_error(io: &IoError) -> WalletRpcError {
    match io {
        IoError::WalletFile(e) => from_wallet_file_error(e),
        IoError::CurveTreeStore { fault, detail } => from_store_open_fault(*fault, detail),
        IoError::PStore { detail } => internal_detail("p-store", detail),
        IoError::BodyStoreNotAStore { detail } => {
            tracing::warn!(detail = %detail, "the persona body store is not a store");
            WalletRpcError::BodyStoreIncomplete
        }
        IoError::Daemon { fault, detail } => from_daemon_fault(*fault, detail),
        // Only this wallet's own view material reaches here as a scanner
        // failure (a daemon's malformed block is a `Daemon` protocol fault):
        // a bug, not a state a client can remedy.
        IoError::Scanner { detail } => internal_detail("scanner", detail),
    }
}

/// A wallet-file failure, variant by variant. The upstream `Display`s name
/// paths (`… at {path}`), so no message is taken from them; the detail is
/// logged here.
fn from_wallet_file_error(err: &WalletFileError) -> WalletRpcError {
    use WalletFileError as F;
    let code = match err {
        F::Envelope(e) => return from_envelope_error(e, err),
        F::Payload(PayloadError::UnsupportedVersion { .. }) => {
            WalletRpcError::WalletFileVersionUnsupported
        }
        // A file that parsed and cannot be this wallet's state: a damaged
        // frame, a network byte this build does not know, a postcard body
        // that does not decode, or records that contradict each other. A
        // group ledger that holds one output twice is that last case, the
        // same class as a solo ledger that breaks an invariant.
        F::Payload(
            PayloadError::TooShort { .. }
            | PayloadError::BadMagic
            | PayloadError::UnknownPayloadKind(_)
            | PayloadError::NonZeroReserved
            | PayloadError::BodyLenMismatch { .. }
            | PayloadError::BodyLenTooLarge { .. },
        )
        | F::UnexpectedPayloadKind { .. }
        | F::UnknownNetwork(_)
        | F::Ledger(
            WalletLedgerError::Postcard(_)
            | WalletLedgerError::InvariantFailed { .. }
            | WalletLedgerError::GroupInvariantFailed { .. },
        ) => WalletRpcError::WalletFileCorrupt,
        F::Ledger(
            WalletLedgerError::UnsupportedFormatVersion { .. }
            | WalletLedgerError::UnsupportedGroupFormatVersion { .. }
            | WalletLedgerError::UnsupportedBlockVersion { .. },
        )
        | F::UnknownCapability(_)
        | F::GroupWalletKeysFile
        | F::NotAGroupWalletKeysFile => WalletRpcError::WalletFileVersionUnsupported,
        F::Io(e) => from_io_kind(e.kind()),
        F::KeysFileAlreadyExists { .. } => WalletRpcError::WalletFileExists {
            file: FamilyFile::Keys,
        },
        F::DirectoryMissing { .. } => WalletRpcError::WalletDirMissing,
        F::AlreadyLocked { .. } => WalletRpcError::WalletLockedElsewhere,
        // The step's error by its kind, as an untyped one is; a read-only
        // file is this account's access refused.
        F::SaveStep { source, .. } => from_io_kind(source.kind()),
        F::ReadOnly { .. } => WalletRpcError::WalletFileAccessDenied,
        // Its `Display` names the file's kind and the cause, never a path.
        F::NotPrivate { file, .. } => WalletRpcError::WalletFileUnusable { file: *file },
        F::HeldOpen(_) => WalletRpcError::WalletFileIoFailed,
        F::NetworkMismatch { expected, found } => WalletRpcError::WalletNetworkMismatch {
            wallet: *found,
            expected: *expected,
        },
        // A write-once violation is a bug by the variant's own contract.
        F::KeysFileWriteOnceViolation { .. } => {
            return internal_detail("wallet file", err);
        }
    };
    tracing::warn!(error = %err, code = code.code().as_i32(), "wallet file refused");
    code
}

fn from_envelope_error(e: &WalletEnvelopeError, whole: &WalletFileError) -> WalletRpcError {
    use WalletEnvelopeError as E;
    let code = match e {
        E::InvalidPasswordOrCorrupt => WalletRpcError::InvalidPassword,
        E::TooShort
        | E::BadMagic
        | E::KdfParamsOutOfRange { .. }
        | E::CapContentLenMismatch { .. }
        | E::StateSeedBlockMismatch => WalletRpcError::WalletFileCorrupt,
        E::FormatVersionTooNew { .. }
        | E::FormatVersionRetired { .. }
        | E::UnsupportedKdfAlgo(_)
        | E::UnsupportedWrapCount(_)
        | E::UnknownCapabilityMode(_) => WalletRpcError::WalletFileVersionUnsupported,
        E::Internal(_) => return internal_detail("wallet envelope", whole),
    };
    tracing::warn!(error = %whole, code = code.code().as_i32(), "wallet envelope refused");
    code
}

/// A filesystem failure by kind. `NotFound` is the file-level answer: a
/// missing *directory* on create is named before any write
/// ([`WalletFileError::DirectoryMissing`]).
fn from_io_kind(kind: std::io::ErrorKind) -> WalletRpcError {
    match kind {
        std::io::ErrorKind::NotFound => WalletRpcError::WalletFileMissing,
        std::io::ErrorKind::PermissionDenied => WalletRpcError::WalletFileAccessDenied,
        // `io::ErrorKind` is foreign and `#[non_exhaustive]`: every other kind
        // is the filesystem failing underneath (disk full, I/O error, …).
        _ => WalletRpcError::WalletFileIoFailed,
    }
}

impl From<PersistenceError> for WalletRpcError {
    fn from(err: PersistenceError) -> Self {
        match err {
            // The wallet's ledger owner stopped: its session ended (`-29006`).
            PersistenceError::LedgerStopped => Self::WalletSessionEnded,
            PersistenceError::WalletFile(e) => from_wallet_file_error(&e),
            // A dispatch whose rename landed but whose durability was not
            // confirmed. Nothing was sent. The submit path reports this as
            // `DispatchNotSaved`; this arm is the same answer, by cause, if
            // the error reaches the boundary on its own.
            err @ PersistenceError::DurabilityUnconfirmed(_) => {
                from_unsaved_send(&err, SaveOf::Send)
            }
        }
    }
}

crate::keyword_set! {
    /// What a send's save could not write: `-29120`'s `data.target`, a closed
    /// set, each with its own advice (Rick, 2026-11-19).
    pub enum SaveTarget {
        /// The wallet's folder: this account may not create or replace a file
        /// in it.
        Folder = "folder",
        /// The wallet's file: its read-only attribute is set (Windows).
        File = "file",
        /// The drive holding the wallet: read-only, or write-protected.
        Volume = "volume",
    }
}

impl SaveTarget {
    /// The cause and the remedy, for the message; the retry follows.
    const fn advice(self) -> &'static str {
        match self {
            Self::Folder => {
                "the wallet's folder is not writable; make it writable for this account"
            }
            Self::File => "the wallet's file is read-only; clear its read-only attribute",
            Self::Volume => {
                "the drive holding the wallet is read-only; make it writable, or move the wallet \
                 to a writable drive,"
            }
        }
    }
}

crate::keyword_set! {
    /// The step of a send's save the disk failed: `-29131`'s `data.step`, a
    /// closed set (Rick, 2026-11-19).
    pub enum SaveStep {
        /// Writing the record's staged file: removing a leftover, creating,
        /// writing and syncing it.
        Write = "write",
        /// Renaming the staged file over the wallet's file.
        Rename = "rename",
        /// Syncing the wallet's folder, before the rename or after it (Unix).
        FolderSync = "folder-sync",
        /// Flushing the wallet's file after the rename (Windows).
        Flush = "flush",
        /// Asking the wallet's drive what it is: its device and its file system
        /// (Windows).
        VolumeQuery = "volume-query",
    }
}

impl SaveStep {
    /// The step, as the message names it.
    const fn words(self) -> &'static str {
        match self {
            Self::Write => "writing the record",
            Self::Rename => "putting the record in place of the wallet's file",
            Self::FolderSync => "syncing the wallet's folder",
            Self::Flush => "flushing the wallet's file to the disk",
            Self::VolumeQuery => "asking the wallet's drive what it is",
        }
    }
}

/// What an unsaved record was of: the subject and the remedy's last words
/// differ, the code and its `data` do not (Rick, 2026-11-19: a staking
/// seal answers through the send's mapping, by cause).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveOf {
    /// A send (`submit_pending_tx`, `tx_resend`): its reservation is kept,
    /// so it is submitted again or discarded.
    Send,
    /// A staking transaction (`stake`, `unstake`, `collect_unstaked`): its
    /// seal was removed and its lane reopened, so the call is retried.
    Staking,
}

impl SaveOf {
    /// What was not sent, as the message names it.
    const fn subject(self) -> &'static str {
        match self {
            Self::Send => "the send",
            Self::Staking => "the staking transaction",
        }
    }

    /// The remedy's last words, once the cause is fixed.
    const fn retry(self) -> &'static str {
        match self {
            Self::Send => "submit again, or discard the send",
            Self::Staking => "try again",
        }
    }

    /// The remedy for a fault in the wallet.
    const fn fault_remedy(self) -> &'static str {
        match self {
            Self::Send => "report it, and discard the send",
            Self::Staking => "report it",
        }
    }
}

impl From<shekyl_engine_file::Step> for SaveStep {
    fn from(step: shekyl_engine_file::Step) -> Self {
        use shekyl_engine_file::Step as S;
        match step {
            S::Write => Self::Write,
            S::FolderSync => Self::FolderSync,
            S::Rename => Self::Rename,
        }
    }
}

/// A record that was not saved, or not confirmed on disk, so nothing was
/// sent (A19): a send's, whose reservation is kept, or a staking seal's,
/// which was removed so its lane reopens ([`SaveOf`]). Every cause is its own
/// code and advice (Rick, 2026-11-18 and 2026-11-19): a folder, file or
/// drive this account cannot write (`-29120`, `data.target`), a full disk
/// (`-29129`), another program holding the file (`-29130`), the disk's
/// error at a step (`-29131`, `data.step`), a network drive (`-29134`), a
/// volume Windows does not confirm (`-29128`), a local NTFS drive that
/// refused the confirmed rename (`-29132`), and a fault in the wallet
/// before the disk was touched (`-29133`). The whole error, paths and all,
/// goes to the wallet's log only.
pub fn from_unsaved_send(err: &PersistenceError, of: SaveOf) -> WalletRpcError {
    tracing::error!(error = %err, ?of, "the record could not be saved; nothing was sent");
    match err {
        // The wallet's ledger owner stopped: its session ended (`-29006`).
        PersistenceError::LedgerStopped => WalletRpcError::WalletSessionEnded,
        PersistenceError::WalletFile(file) => from_unsaved_file(file, of),
        PersistenceError::DurabilityUnconfirmed(why) => from_unconfirmed_save(why, of),
    }
}

/// A save of `of` the wallet-file layer refused.
fn from_unsaved_file(file: &WalletFileError, of: SaveOf) -> WalletRpcError {
    use WalletFileError as F;
    match file {
        F::SaveStep { step, source, .. } => from_save_io((*step).into(), source, of),
        F::ReadOnly { .. } => WalletRpcError::SaveUnwritable {
            target: SaveTarget::File,
            of,
        },
        F::HeldOpen(_) => WalletRpcError::SaveFileHeld { of },
        // Before any file is touched the ledger's own check, its
        // encoding, the frame or the seal failed; a target with no
        // parent directory is the caller's; and a state save never
        // names the rest, so each would be a fault too.
        F::Io(_)
        | F::Ledger(_)
        | F::Payload(_)
        | F::Envelope(_)
        | F::UnexpectedPayloadKind { .. }
        | F::KeysFileAlreadyExists { .. }
        | F::KeysFileWriteOnceViolation { .. }
        | F::DirectoryMissing { .. }
        | F::AlreadyLocked { .. }
        | F::UnknownNetwork(_)
        | F::NetworkMismatch { .. }
        | F::UnknownCapability(_)
        | F::GroupWalletKeysFile
        | F::NotAGroupWalletKeysFile
        // Raised at open and create alone; a save makes its file private.
        | F::NotPrivate { .. } => WalletRpcError::SaveInternalFault { of },
    }
}

/// A save of `of` that landed with its durability unconfirmed.
fn from_unconfirmed_save(why: &shekyl_engine_file::Unconfirmed, of: SaveOf) -> WalletRpcError {
    use shekyl_engine_file::Unconfirmed as U;
    match why {
        U::Remote(_) => WalletRpcError::SaveOnNetworkDrive { of },
        U::FileSystem(name) => WalletRpcError::SaveDurabilityUnconfirmed {
            file_system: name.clone(),
            of,
        },
        U::ClassicRename => WalletRpcError::SaveRenameUnconfirmed { of },
        U::DirectoryNotSynced(error) => from_save_io(SaveStep::FolderSync, error, of),
        U::Flush(error) => from_save_io(SaveStep::Flush, error, of),
        U::VolumeUnread(error) => from_save_io(SaveStep::VolumeQuery, error, of),
        // A wallet save stages a fresh file through its creating handle
        // every time and never resumes one a previous process left, so
        // it never reports this; if it did, that would be a fault.
        U::Reopened => WalletRpcError::SaveInternalFault { of },
    }
}

/// The disk's error at `step` of a save of `of`, by what the user does
/// about it: a denial is the folder (the staged file is created and renamed
/// in it; a read-only file is its own variant upstream), a read-only or
/// write-protected drive the volume, a full disk or quota the space, and
/// anything else the step, named.
fn from_save_io(step: SaveStep, error: &std::io::Error, of: SaveOf) -> WalletRpcError {
    use std::io::ErrorKind as K;
    match error.kind() {
        K::PermissionDenied => WalletRpcError::SaveUnwritable {
            target: SaveTarget::Folder,
            of,
        },
        K::ReadOnlyFilesystem => WalletRpcError::SaveUnwritable {
            target: SaveTarget::Volume,
            of,
        },
        K::StorageFull | K::QuotaExceeded => WalletRpcError::SaveDiskFull { of },
        // `io::ErrorKind` is foreign and `#[non_exhaustive]`: every other
        // kind is the disk failing the step, named in `step` and `error`.
        _ => WalletRpcError::SaveIoFailed {
            step,
            error: system_words(error),
            of,
        },
    }
}

/// The system's words for `error`, never a path: an OS error's own text
/// (`Input/output error (os error 5)`), and for an error this process made
/// up, which may name a path, only its kind.
fn system_words(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => std::io::Error::from_raw_os_error(code).to_string(),
        None => error.kind().to_string(),
    }
}

fn from_key_error(err: &KeyError) -> WalletRpcError {
    match err {
        // The keys file declares public material its seed does not derive:
        // damaged or tampered.
        KeyError::PublicBytesMismatch => {
            tracing::warn!("keys file public material does not match its seed");
            WalletRpcError::WalletFileCorrupt
        }
        KeyError::Primitive { detail } => internal_detail("key derivation primitive", detail),
        // Derived from the seed, never read from the file: the binary or
        // the computer, not a damaged file.
        KeyError::SpendKeyNotPrimeOrder => WalletRpcError::SpendKeyDerivationFailed,
        // The open names its bundle and exit-key slots in one function, so
        // a bundle with no exit keys is this build's defect.
        KeyError::BundleSlotWithoutExitKeys { slot } => internal_detail(
            "persona bundle",
            format_args!("slot {slot} has no exit keys"),
        ),
    }
}

crate::keyword_set! {
    /// Why the key of one of the wallet's sends cannot be read:
    /// `PROOF_TX_KEYS_UNAVAILABLE`'s `data.cause` (IG-Q142).
    pub enum TxKeysCause {
        /// The wallet has no transaction-key file.
        Missing = "missing",
        /// The file does not open, or the record of this send does not.
        Damaged = "damaged",
        /// The file opens and holds no record of this send.
        Unrecorded = "unrecorded",
    }
}

impl From<shekyl_engine_core::engine::TxKeysCause> for TxKeysCause {
    fn from(cause: shekyl_engine_core::engine::TxKeysCause) -> Self {
        use shekyl_engine_core::engine::TxKeysCause as C;
        match cause {
            C::Missing => Self::Missing,
            C::Damaged => Self::Damaged,
            C::Unrecorded => Self::Unrecorded,
        }
    }
}

/// `PROOF_TX_KEYS_UNAVAILABLE`'s message, by cause.
fn tx_keys_unavailable_message(cause: TxKeysCause) -> String {
    let why = match cause {
        TxKeysCause::Missing => {
            "the wallet has no transaction-key file (.txkeys, beside the wallet file)"
        }
        TxKeysCause::Damaged => {
            "the wallet's transaction-key file (.txkeys) or its record for this payment \
             cannot be read"
        }
        TxKeysCause::Unrecorded => {
            "the wallet sent it, and its transaction-key file (.txkeys) holds no record of it"
        }
    };
    format!("this payment cannot be proven: {why}")
}

/// `-29002`'s message, by the file in the way.
fn wallet_file_exists_message(file: FamilyFile) -> String {
    match file {
        FamilyFile::TxKeys => "a transaction-key file (.txkeys) under this wallet's name holds \
                               another wallet's keys, or is not one this build reads. It is \
                               not removed: move it away, or choose another name"
            .to_owned(),
        FamilyFile::Wallet => "the wallet file is already there: choose another name".to_owned(),
        other => format!(
            "a .{other} file under this wallet's name is already there: choose another name"
        ),
    }
}

crate::keyword_set! {
    /// Why a send's key was not stored: `-29143`'s `data.cause` (IG-Q144).
    /// One word for each repair.
    pub enum TxKeyUnstoredCause {
        /// The file did not open, no longer verifies as this wallet's, or is
        /// no longer the file this session opened.
        Damaged = "damaged",
        /// A write could not be undone. The next open drops the torn tail.
        Torn = "torn",
        /// The system's random source did not answer, so nothing was sealed.
        Undrawn = "undrawn",
        /// The file holds as many records as it may.
        Capped = "capped",
    }
}

/// `-29143`'s message, by cause. Nothing was sent.
fn tx_key_unstored_message(cause: TxKeyUnstoredCause) -> String {
    let why = match cause {
        TxKeyUnstoredCause::Damaged => {
            "the transaction-key file (.txkeys, beside the wallet file) did not open, or is no \
             longer the file this wallet opened. Make it a file this wallet can read, then open \
             the wallet again"
        }
        TxKeyUnstoredCause::Torn => {
            "a write to the transaction-key file (.txkeys) could not be undone. Open the wallet \
             again"
        }
        TxKeyUnstoredCause::Undrawn => {
            "the system could not draw a random value, so the key was not sealed. Try the send \
             again"
        }
        TxKeyUnstoredCause::Capped => {
            "the transaction-key file (.txkeys) holds as many records as it may"
        }
    };
    format!("nothing was sent — {why}")
}

fn tx_key_unstored(cause: TxKeyUnstoredCause) -> WalletRpcError {
    WalletRpcError::TxKeyUnstored { cause }
}

/// A send whose key was not stored. The disk's own refusals are the save
/// codes: the same send, the same disk, the same remedy. Everything else
/// names its repair (IG-Q144). Nothing was sent.
fn from_unstored_tx_key(err: &shekyl_engine_core::engine::TxKeyNotStored) -> WalletRpcError {
    use shekyl_engine_core::engine::TxKeyNotStored as N;
    use shekyl_engine_file::tx_key_store::TxKeyStoreError as T;
    tracing::error!(error = %err, "the send's key could not be stored; nothing was sent");
    let of = SaveOf::Send;
    match err {
        N::OwnerStopped => WalletRpcError::WalletSessionEnded,
        N::Damaged => tx_key_unstored(TxKeyUnstoredCause::Damaged),
        N::Store(store) => match store {
            T::Io { source, .. } => from_save_io(SaveStep::Write, source, of),
            T::Write(file) => from_unsaved_file(file, of),
            T::Unconfirmed(why) => from_unconfirmed_save(why, of),
            T::Randomness(_) => tx_key_unstored(TxKeyUnstoredCause::Undrawn),
            T::Poisoned => tx_key_unstored(TxKeyUnstoredCause::Torn),
            T::Full => tx_key_unstored(TxKeyUnstoredCause::Capped),
            // The file on disk is no longer one this wallet can extend.
            T::HeaderShort
            | T::NotAStore
            | T::UnknownFileVersion(_)
            | T::OtherWallet
            | T::TooManyRecords(_)
            | T::DamagedRecord { .. }
            | T::UnknownRecordVersion { .. }
            | T::RecordRefused { .. }
            | T::Changed => tx_key_unstored(TxKeyUnstoredCause::Damaged),
        },
    }
}

crate::keyword_set! {
    /// Why the curve-tree store cannot be used (`-29016`'s `data.cause`). The
    /// remedy is the same for each — delete the store and reopen — so they share
    /// a code; the message says which.
    pub enum CurveTreeStoreCause {
        /// The store's contents contradict themselves.
        Corrupt = "corrupt",
        /// The store was written by a version this build cannot read.
        Unsupported = "unsupported",
        /// The store was built on another chain: its genesis is not the
        /// daemon's.
        OtherChain = "other-chain",
        /// The file is not a store at all: empty, or without redb's magic
        /// number, which redb writes last when it makes a file. A wallet stopped
        /// while it was being created by a build that made the store in steps
        /// leaves one.
        Incomplete = "incomplete",
    }
}

/// `-29023`'s message: which file, by what it is and the name it has beside
/// the wallet file, and what to make of it. A file that is only loose never
/// reaches here; the wallet tightens it.
fn wallet_file_unusable_message(file: FamilyFile) -> String {
    let what = match file {
        FamilyFile::Wallet => "the wallet file".to_owned(),
        other => format!("its .{other} file (beside the wallet file)"),
    };
    format!(
        "the wallet did not open: it could not make sure that only your account can read \
         {what}. That file is a link, belongs to another account, or would not take the \
         change. Make it a plain file that only your account can read and write, then open \
         the wallet again"
    )
}

/// `-29016`'s message. A wallet that holds its keys and balance elsewhere must
/// not be told to restore from its seed for a cache it can rebuild.
fn curve_tree_store_message(cause: CurveTreeStoreCause) -> String {
    let what = match cause {
        CurveTreeStoreCause::Corrupt => "is damaged",
        CurveTreeStoreCause::Unsupported => "was written by a version this build cannot read",
        CurveTreeStoreCause::OtherChain => "was built on another chain than the daemon's",
        CurveTreeStoreCause::Incomplete => {
            "is not a store (a wallet stopped while it was being created can leave one)"
        }
    };
    format!(
        "the wallet's membership data (the .curvetree file beside it) {what} — delete that \
         file and open the wallet again. It is rebuilt from the chain; your keys and balance \
         are not in it, and sending waits until the rebuild finishes"
    )
}

fn from_store_open_fault(fault: StoreOpenFault, detail: &str) -> WalletRpcError {
    tracing::warn!(?fault, detail = %detail, "curve-tree store would not open");
    match fault {
        StoreOpenFault::LockedElsewhere => WalletRpcError::WalletLockedElsewhere,
        StoreOpenFault::Corrupt => WalletRpcError::CurveTreeStoreUnusable {
            cause: CurveTreeStoreCause::Corrupt,
        },
        StoreOpenFault::Unsupported => WalletRpcError::CurveTreeStoreUnusable {
            cause: CurveTreeStoreCause::Unsupported,
        },
        StoreOpenFault::NotAStore => WalletRpcError::CurveTreeStoreUnusable {
            cause: CurveTreeStoreCause::Incomplete,
        },
        StoreOpenFault::Io => WalletRpcError::WalletFileIoFailed,
        StoreOpenFault::NotPrivate => WalletRpcError::WalletFileUnusable {
            file: FamilyFile::CurveTree,
        },
        StoreOpenFault::Internal => WalletRpcError::InternalError("curve-tree store open".into()),
    }
}

impl From<shekyl_engine_core::UnstakeError> for WalletRpcError {
    /// The `unstake` code table: `-29513..-29516`, the shared not-synced
    /// `-29110` and the save's own codes, every arm named — no engine refusal falls through to `-32603`. The
    /// call sends nothing (`SINGLE_STAKE_ENTRY.md` SV-Q5), so it has no
    /// readiness, funding, transport or fate codes (`-29517..-29522`,
    /// retired).
    fn from(err: shekyl_engine_core::UnstakeError) -> Self {
        use shekyl_engine_core::UnstakeError as E;
        match err {
            // The wallet's ledger owner stopped: its session ended (`-29006`).
            E::LedgerStopped(_) => Self::WalletSessionEnded,
            E::NotStaker => Self::StakeEngineAbsent,
            // The staking records did not load: its own code, never the
            // not-synced one (Rick, 2027-01-02).
            E::RecordsNotLoaded(fault) => fault.into(),
            E::NothingStaked => Self::UnstakeNothingStaked,
            E::BondConfirming => Self::UnstakeBondConfirming,
            E::ExitInProgress => Self::UnstakeExitInProgress,
            E::Stage(at) => Self::StakeStageMismatch(at),
            // A withdrawal waits for the wallet's first scanned block: the
            // shared not-synced refusal, the stake and send paths' code.
            E::NotSynced => Self::WalletUnsynced,
            // The stop's save was not confirmed: the persona was not
            // stopped and still serves. The save's cause answers (Rick,
            // 2026-11-19).
            E::SealNotSaved(error) => from_unsaved_send(&error, SaveOf::Staking),
            E::Engine { context, detail } => internal_detail(context, detail),
        }
    }
}

impl From<shekyl_engine_core::CollectUnstakedError> for WalletRpcError {
    /// The `collect_unstaked` code table: `-29513` and `-29523..-29526` for
    /// the collection's own judgement of the exit keys; the drain is an
    /// ordinary send, so a refused build or submit answers with the send
    /// path's own code, as a transfer's does.
    fn from(err: shekyl_engine_core::CollectUnstakedError) -> Self {
        use shekyl_engine_core::CollectUnstakedError as E;
        match err {
            // The wallet's ledger owner stopped: its session ended (`-29006`).
            E::LedgerStopped(_) => Self::WalletSessionEnded,
            E::NotStaker => Self::StakeEngineAbsent,
            E::NoExitToCollect => Self::CollectExitMissing,
            E::NothingSpendableYet => Self::CollectImmature,
            E::DustRemainder => Self::CollectDustRemainder,
            E::PassInFlight => Self::CollectPassInFlight,
            E::Send(refused) => refused.into(),
            E::NotSent(refused) => refused.into(),
        }
    }
}

impl From<SubmitError> for WalletRpcError {
    fn from(err: SubmitError) -> Self {
        match err {
            SubmitError::ReservationNotFound { .. } => Self::ReservationUnknown,
            SubmitError::SnapshotInvalidated { .. } => Self::SnapshotInvalidated,
            SubmitError::ContentChanged { content_gen, .. } => {
                Self::ContentGenMismatch { content_gen }
            }
            SubmitError::DaemonRejectedTerminal { kind } => Self::submit_rejected(
                terminal_to_reject_cause(kind),
                match kind {
                    TerminalErrorKind::ConsensusRule { row } => Some(row.as_str().to_owned()),
                    _ => None,
                },
            ),
            SubmitError::DaemonRejectedRetryable { cause, .. } => {
                Self::submit_rejected(retryable_to_reject_cause(cause), None)
            }
            SubmitError::DaemonAmbiguous { .. } => Self::SubmitAmbiguous,
            SubmitError::SubmitAlreadyPending { .. } => Self::SubmitAlreadyPending,
            SubmitError::ReanchorUnavailable { .. } => Self::ReanchorUnavailable,
            SubmitError::ReselectionRequired { .. } => Self::ReselectionRequired,
            // The wallet's ledger owner stopped: its session ended (`-29006`).
            SubmitError::LedgerStopped { .. } => Self::WalletSessionEnded,
            SubmitError::DispatchNotSaved { source, .. } => {
                from_unsaved_send(&source, SaveOf::Send)
            }
            SubmitError::TxKeyNotStored { source, .. } => from_unstored_tx_key(&source),
            // Only the stake engine binds its submit, and it reads this
            // itself: no front end's submit can answer it.
            bound @ SubmitError::BoundIdChanged { .. } => {
                internal_detail("a bound submit outside the stake engine", bound)
            }
            // `SubmitError` is `#[non_exhaustive]` (Phase 0a); every variant is
            // named above, so inside one workspace build this is unreachable.
            other => internal_detail("submit variant unmapped at the RPC boundary", other),
        }
    }
}

impl From<ResendError> for WalletRpcError {
    /// A resend's refusals speak the submit's vocabulary: a daemon refusal
    /// is `-29106` with the same `data` (`verdict`, `cause`, and `row` for
    /// a consensus refusal), and no verdict is `-29107`. A resend's refusal
    /// data also always carries `ended`: whether that refusal released the
    /// inputs. A terminal refusal does. A retryable refusal does not — a
    /// stale root stops the wallet's resubmits and asks for a new payment,
    /// and a reference the daemon has not reached is offered again. A send
    /// the end step has already released is not held (`-29121`). The
    /// message says the funds are free when those outputs are still
    /// unspent.
    fn from(err: ResendError) -> Self {
        match err {
            // The wallet's ledger owner stopped: its session ended (`-29006`).
            ResendError::LedgerStopped(_) => Self::WalletSessionEnded,
            ResendError::NotHeld(standing) => Self::TxUnheld {
                words: standing.words(),
            },
            ResendError::BytesMissing => Self::TxBytesMissing,
            ResendError::RejectedTerminal { kind, released } => Self::resend_rejected(
                terminal_to_reject_cause(kind),
                match kind {
                    TerminalErrorKind::ConsensusRule { row } => Some(row.as_str().to_owned()),
                    _ => None,
                },
                // Durable release only. A save that failed restored the
                // lock; one whose durability was not confirmed has not
                // freed the inputs across a crash.
                released,
            ),
            ResendError::RejectedRetryable { cause } => {
                Self::resend_rejected(retryable_to_reject_cause(cause), None, false)
            }
            ResendError::Ambiguous { .. } => Self::SubmitAmbiguous,
        }
    }
}

/// Map Engine terminal reject kinds onto the contract's [`RejectCause`].
fn terminal_to_reject_cause(kind: TerminalErrorKind) -> RejectCause {
    match kind {
        TerminalErrorKind::DoubleSpend => RejectCause::DoubleSpendConflict,
        TerminalErrorKind::FeeTooLow => RejectCause::FeeTooLow,
        TerminalErrorKind::Malformed => RejectCause::Malformed,
        TerminalErrorKind::ConsensusRule { .. } => RejectCause::ConsensusRule,
        // `TerminalErrorKind` is `#[non_exhaustive]`; `Unrecognized` and any
        // unknown future kinds take the fail-safe Unrecognized disposition
        // (DAEMON_SUBMIT_VERDICT §2.5).
        _ => RejectCause::Unrecognized,
    }
}

/// Map Engine retryable reject causes onto the contract's [`RejectCause`].
fn retryable_to_reject_cause(cause: RetryableRejectCause) -> RejectCause {
    match cause {
        RetryableRejectCause::StaleRoot => RejectCause::StaleRoot,
        RetryableRejectCause::ReferenceTooRecent => RejectCause::ReferenceTooRecent,
        RetryableRejectCause::ReferenceNotFound => RejectCause::ReferenceUnknown,
        _ => RejectCause::Unrecognized,
    }
}

impl From<shekyl_engine_core::AbandonTxError> for WalletRpcError {
    fn from(err: shekyl_engine_core::AbandonTxError) -> Self {
        use shekyl_engine_core::AbandonTxError as E;
        match err {
            // Same answer shape as `get_transfer_by_id` for an id the
            // wallet does not know (rule 82: "no send record" is the
            // truth, not an internal error).
            E::NotFound => Self::UnknownTransferId,
            E::StateForbids { state } => Self::AbandonStateForbids {
                // Single owner of the journal → wire map (`project`).
                state: crate::outgoing_transfer_state_of(state),
            },
            // Fail-closed rollback already ran; what is left is the storage
            // failure, named by its cause (paths stay in the log).
            E::Persistence(e) => e.into(),
        }
    }
}

impl From<shekyl_engine_core::engine::TxKeysStatusUnavailable> for WalletRpcError {
    /// The store's status could not be read because the wallet is closing:
    /// the session ended (`-29006`).
    fn from(_: shekyl_engine_core::engine::TxKeysStatusUnavailable) -> Self {
        Self::WalletSessionEnded
    }
}

impl From<shekyl_engine_core::LedgerStopped> for WalletRpcError {
    /// A read the wallet's ledger owner could not answer because it stopped:
    /// the session ended (`-29006`), the same answer as each operation's own
    /// stopped variant.
    fn from(_: shekyl_engine_core::LedgerStopped) -> Self {
        Self::WalletSessionEnded
    }
}

impl From<TxNoteTooLong> for WalletRpcError {
    /// The one place an over-length note becomes a wire error, so the
    /// boundary's pre-lock fast-fail and the engine's write-path refusal
    /// cannot answer the same request differently.
    ///
    /// Counts only — [`TxNoteTooLong`]'s `Display` never carries the note
    /// body (rules 35/36).
    fn from(err: TxNoteTooLong) -> Self {
        Self::InvalidParams(err.to_string())
    }
}

impl From<PaymentRequestLabelTooLong> for WalletRpcError {
    /// Counts only: the label is never in the words.
    fn from(err: PaymentRequestLabelTooLong) -> Self {
        Self::InvalidParams(err.to_string())
    }
}

impl From<CreatePaymentRequestError> for WalletRpcError {
    fn from(err: CreatePaymentRequestError) -> Self {
        match err {
            CreatePaymentRequestError::LabelTooLong(e) => e.into(),
            CreatePaymentRequestError::Persistence(e) => e.into(),
        }
    }
}

impl From<SetNoteError> for WalletRpcError {
    fn from(err: SetNoteError) -> Self {
        match err {
            // A note targets a transaction of this wallet; a txid it has no
            // part in is a bad request, not an internal error. Message names
            // no txid (never an existence oracle) and no note body.
            SetNoteError::UnknownTransaction => Self::InvalidParams(err.to_string()),
            SetNoteError::NoteTooLong(e) => e.into(),
        }
    }
}

impl From<SetTxNoteError> for WalletRpcError {
    fn from(err: SetTxNoteError) -> Self {
        match err {
            SetTxNoteError::Note(e) => e.into(),
            // Fail-closed rollback already ran; what is left is the storage
            // failure, named by its cause (paths stay in the log).
            SetTxNoteError::Persistence(e) => e.into(),
        }
    }
}

impl From<PendingTxError> for WalletRpcError {
    fn from(err: PendingTxError) -> Self {
        match err {
            PendingTxError::ReservationNotFound { .. } | PendingTxError::UnknownHandle => {
                Self::ReservationUnknown
            }
            PendingTxError::ChainStateChanged { .. } | PendingTxError::TooOld { .. } => {
                Self::SnapshotInvalidated
            }
            // A daemon failure at submit is ambiguous whatever its fault: the
            // bytes may have gone out. An identity refusal cannot first
            // appear here — the build's fee query ran the handshake on the
            // same client, which caches its verdict.
            PendingTxError::DiscardBlockedPendingDaemonAck { .. }
            | PendingTxError::Io(IoError::Daemon { .. }) => Self::SubmitAmbiguous,
            PendingTxError::SubmitAlreadyPending { .. } => Self::SubmitAlreadyPending,
            PendingTxError::Io(io) => from_io_error(&io),
            // `PendingTxError` is `#[non_exhaustive]` (Phase 0a); every variant
            // is named above, so inside one workspace build this is unreachable.
            other => internal_detail("pending-tx variant unmapped at the RPC boundary", other),
        }
    }
}

/// What a verb used outside its stage says (rule 81): where the stake stands,
/// and what to do with it instead.
fn stage_mismatch_sentence(at: &StageMismatch) -> &'static str {
    match (at.verb, at.stage) {
        (Some(StageVerb::Cancel), _) => {
            "the stake has not been funded yet, so there is nothing to release; cancel it instead"
        }
        (Some(StageVerb::Unstake), _) => "the stake has been funded; release it instead",
        (Some(StageVerb::Stake), _) => "no stake is waiting to be funded",
        (None, StageNow::Idle) => {
            "no stake is waiting to be funded; the last one's funds are still returning to your \
             balance"
        }
        (None, _) => "the stake has been funded and signed; wait until it confirms or ends",
    }
}

/// The answer for a refused `stake_cancel` or `stake_confirm`.
impl From<shekyl_engine_core::OpenStakeError> for WalletRpcError {
    fn from(error: shekyl_engine_core::OpenStakeError) -> Self {
        use shekyl_engine_core::OpenStakeError as E;
        match error {
            E::Stage(at) => Self::StakeStageMismatch(at),
            E::Superseded => Self::StakeSuperseded,
            E::Stake(e) => e.into(),
        }
    }
}

/// The answer for a refused `stake`, the one mapping every front end uses
/// (the wallet RPC and the desktop wallet), so each refusal answers the
/// same code wherever it is made.
impl From<StakeError> for WalletRpcError {
    fn from(error: StakeError) -> Self {
        use StakeError as E;
        match error {
            // The wallet's ledger owner stopped: its session ended (`-29006`).
            E::LedgerStopped(_) => WalletRpcError::WalletSessionEnded,
            E::BondInFlight => WalletRpcError::StakeInFlight,
            E::EndedStakeReturning => WalletRpcError::StakeFundsReturning,
            // The amount cannot pay the cheapest bond and its three fees:
            // `-29546`, which names the shortfall (§3.7).
            E::AmountCannotBond { amount, required } => WalletRpcError::StakeAmountCannotBond {
                required,
                shortfall: required.saturating_sub(amount),
            },
            // Building the funding is an ordinary transfer build: its
            // refusals answer the send path's codes (funds, fee, sync).
            E::FundingBuild(e) => e.into(),
            // Category-only on the wire: the overflow's Display carries the
            // stake and its padding, which never leave the wallet's own log.
            E::RngSourceFailed(e) => {
                tracing::warn!(error = %e, "stake: entropy source unavailable");
                WalletRpcError::InternalError(
                    "entropy source unavailable for the padding draw".into(),
                )
            }
            e @ E::CoverOverflow { .. } => {
                tracing::warn!(error = %e, "stake: padding arithmetic overflow");
                WalletRpcError::InternalError("stake padding arithmetic overflow".into())
            }
            // A failed fee query: the build path's mapping, so the same
            // cause answers the same code — never the "fund and retry"
            // misdiagnosis (rule 82).
            E::Daemon(fault) => from_daemon_fault(fault, "stake"),
            E::FeeEstimate(e) => e.into(),
            // The daemon ANSWERED and the wallet refused the answer. The
            // same -29102/-29109 split the send path draws, for the same
            // reason: "check the connection and retry" is the wrong
            // remedy when the connection worked (rule 82). The bond fee
            // is charged to persona working capital with no user-facing
            // control, so this refusal is the only place the operator
            // ever learns the daemon quoted an absurd rate — it has to
            // say which check fired and what the bound was.
            E::FeeUnreasonable(v) => WalletRpcError::DaemonFeeUnreasonable {
                reason: v.reason(),
                rate: v.rate(),
                bound: v.bound(),
            },
            // The wallet has not synced a block, or the node is ahead of
            // its scans (its shard list is not read past the wallet's
            // bound): the same readiness state, and the same remedy, as a
            // send's (rule 82), never -32603.
            E::NotSynced | E::BehindTheNode => WalletRpcError::WalletUnsynced,
            // The staking records did not load: waiting for a sync does
            // not lift it, so it is never the code above (Rick, 2027-01-02).
            E::RecordsNotLoaded(fault) => fault.into(),
            // W1-clean internal failures: state file / persona-id reads.
            E::State(d) => WalletRpcError::InternalError(format!(
                "stake preflight failed ({d}); nothing durable was written"
            )),
            E::NoStakeEngine => {
                WalletRpcError::InternalError("stake: no stake engine after intent open".into())
            }
            E::RecoveredPendingReopen => WalletRpcError::StakeRecoveredPendingReopen,
            // NOT an internal fault: the slot above is read from the engine
            // BEFORE the credentialed reopen, and that reopen runs the SP-R0
            // open-time reconcile — which can GC the picked slot as a phantom
            // (arm #3) or burn the cursor past it for a retired persona
            // (arm #2), either of which moves the record out from under the
            // read. The engine refuses fail-closed; the operator's remedy is to
            // call `stake` again, which reads the reconciled record. Rule 82: a
            // legitimate domain state gets a domain code, never `-32603`.
            E::WrongSlot { .. } => WalletRpcError::StakeRecordMoved,
            // The plan's seal was not confirmed on disk: the funding was
            // not sent and its inputs were released (SV-Q2 W1), and the
            // save's cause answers (Rick, 2026-11-19).
            E::SealNotSaved(error) => from_unsaved_send(&error, SaveOf::Staking),
            // Nothing was sent and the funding's inputs were released.
            E::Persist(d) | E::Engine(d) => WalletRpcError::InternalError(format!(
                "stake failed before the funding was sent ({d}); nothing was sent"
            )),
            // What to bond (SL-D9, SL-D16). A request no chain could meet is
            // the caller's to correct; a shard that is not ready, and a
            // chain with none ready, are each waited out and say until when.
            E::InvalidShardChoice(why) => WalletRpcError::InvalidParams(why.to_string()),
            E::ShardNotReady { shard, why } => shard_not_ready(shard, why),
            E::NothingToBond(why) => WalletRpcError::StakeNothingToBond(why),
            // A plain miss is this verb's unreachable code. A fault that names
            // its own remedy uses the shared catalog, so enrollment is not
            // reported as "the node could not be read".
            E::NodeRead {
                fault: shekyl_rpc_client::DaemonFault::Unreachable,
                detail,
            } => WalletRpcError::StakeDaemonUnreachable { detail },
            E::NodeRead { fault, detail } => from_daemon_fault(fault, &detail),
        }
    }
}

/// A shard the caller named and cannot bond yet: the same two facts, and the
/// same remedy, as `get_shard_view` answers for it.
fn shard_not_ready(shard: ShardId, why: ShardNotReady) -> WalletRpcError {
    match why {
        ShardNotReady::NotClosed => WalletRpcError::ShardStillOpen {
            shard_id: shard.to_raw(),
            detail: format!("shard {shard} {why}"),
        },
        ShardNotReady::NotFinal {
            closed_at,
            final_at,
            as_of,
        } => WalletRpcError::ShardUnfinal {
            shard_id: shard.to_raw(),
            close_height: closed_at.to_raw(),
            final_height: final_at.to_raw(),
            current_height: as_of.to_raw(),
        },
    }
}

/// `-29550`'s `data`: the cause's wire word, and the block that ends it.
/// `None` while the first shard is still filling: how long that takes
/// depends on the transactions to come, so no height is known.
fn nothing_to_bond_data(why: &NothingToBond) -> (NothingToBondCause, Option<u64>) {
    match why {
        NothingToBond::NoneClosed => (NothingToBondCause::Open, None),
        NothingToBond::NoneFinal { final_at } => {
            (NothingToBondCause::Unfinal, Some(final_at.to_raw()))
        }
        NothingToBond::NonePriced { admissible_at } => {
            (NothingToBondCause::Unpriced, Some(admissible_at.to_raw()))
        }
    }
}

crate::keyword_set! {
    /// Why no shard can be bonded now (`-29556`'s `data.cause`).
    pub enum NothingToBondCause {
        /// Every shard is still open.
        Open = "open",
        /// No closed shard is final yet; `data.height` is when one is.
        Unfinal = "unfinal",
        /// No final shard is priced yet; `data.height` is when one is.
        Unpriced = "unpriced",
    }
}

crate::keyword_set! {
    /// Why a collect pass was refused (`-29526`'s `data.cause`): wait for
    /// the drain in flight. `raced` is RETIRED (never reuse): it answered an
    /// input raced in the persona-key drain, which the collection no longer
    /// runs.
    pub enum CollectRefusal {
        /// A drain is already in flight.
        Pending = "pending",
    }
}

crate::keyword_set! {
    /// Why the wallet's staking records are not loaded (`-29559`'s
    /// `data.cause`).
    pub enum StakeRecordsCause {
        /// A saved file could not be read or decoded.
        Unreadable = "unreadable",
        /// The saved files do not match this wallet: one names what another,
        /// or the wallet's ledger and keys, do not hold. A file copied in
        /// from a backup or another wallet reads so, as a fault of the
        /// wallet software does.
        Conflicting = "conflicting",
    }
}

/// `-29559`'s sentence: what is wrong, and what to do (rule 82).
fn stake_records_unusable(cause: StakeRecordsCause) -> &'static str {
    match cause {
        StakeRecordsCause::Unreadable => {
            "the wallet's staking records could not be read, so nothing can be done with its \
             stakes in this session. The wallet's other funds are not affected. Close the \
             wallet and open it again; if this repeats, one of the wallet's staking files \
             is damaged: do not move or delete any of the wallet's files, since nothing \
             else records those stakes"
        }
        StakeRecordsCause::Conflicting => {
            "the wallet's saved staking records do not match this wallet, so nothing can be \
             done with its stakes in this session. The wallet's other funds are not \
             affected. If any of this wallet's files were copied in from a backup or another \
             computer, that is the likely cause; otherwise report this, since it is a fault \
             of the wallet software. Do not move or delete the wallet's files"
        }
    }
}

impl From<shekyl_engine_core::StakeRecordsFault> for WalletRpcError {
    /// The fault's kind is the wire's cause. Its detail can name a file,
    /// so it goes to the server's log and never to the client.
    fn from(fault: shekyl_engine_core::StakeRecordsFault) -> Self {
        use shekyl_engine_core::StakeRecordsFault as F;
        tracing::warn!(%fault, "a staking call was refused: the wallet's staking records are not loaded");
        Self::StakeRecordsUnusable {
            cause: match fault {
                F::Unreadable(_) => StakeRecordsCause::Unreadable,
                F::Disagree(_) => StakeRecordsCause::Conflicting,
            },
        }
    }
}

crate::keyword_set! {
    /// A refused send's `data.verdict` (`-29106`), the one failure arm of
    /// the submit verdict.
    pub enum RefusedVerdict {
        /// The node refused the transaction.
        Rejected = "rejected",
    }
}

crate::wire_keywords!(RejectCause);

impl WalletRpcError {
    /// The keyword sets [`WalletRpcError::data`] writes, for the wire's
    /// names table (`INPUT_GRAMMAR.md` §16.14). `data` writes each keyword
    /// by serde from one of these types; a `data` arm that adds a keyword
    /// adds its set here. A test builds every variant and refuses a word
    /// `data` writes that this list does not publish (`error_data_keywords.rs`).
    pub fn data_keywords(names: &mut crate::names::Names) {
        use crate::names::WireNames;
        use crate::wire_words::{foreign_words, FinalityBreachWord, WalletFileWord};
        crate::TransferState::collect(names);
        RefusedVerdict::collect(names);
        RejectCause::collect(names);
        NothingToBondCause::collect(names);
        StakeStageWord::collect(names);
        foreign_words(
            names,
            &shekyl_rpc_types::shard_refusal::AttemptOutcome::ALL,
            shekyl_rpc_types::shard_refusal::AttemptOutcome::word,
        );
        ShardViewUnservedCause::collect(names);
        CollectRefusal::collect(names);
        StakeRecordsCause::collect(names);
        Network::collect(names);
        CurveTreeStoreCause::collect(names);
        WalletFileWord::collect(names);
        OlderSide::collect(names);
        crate::wire_words::SignFaultWord::collect(names);
        SaveTarget::collect(names);
        SaveStep::collect(names);
        FinalityBreachWord::collect(names);
        TxKeysCause::collect(names);
        TxKeyUnstoredCause::collect(names);
    }
}

/// Map an internal error to a category-only RPC message, logging the raw cause
/// server-side. `message()` is the most-logged surface and, in remote mode,
/// crosses to the client, so it must never carry a local filesystem path or
/// internal schema (rule 30; the `message()` contract). The full detail is
/// preserved in the server's own logs for diagnosis.
///
/// Reserved for what is a bug or an unrecoverable internal state: anything a
/// user or operator can act on has its own code.
fn internal_detail(category: &'static str, detail: impl std::fmt::Display) -> WalletRpcError {
    tracing::warn!(category, detail = %detail, "wallet-rpc internal error");
    WalletRpcError::InternalError(category.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_engine_core::{OutstandingReservations, ReservationId, MAX_INPUTS};

    #[test]
    fn maps_incorrect_password() {
        let err: WalletRpcError = OpenError::IncorrectPassword.into();
        assert_eq!(err.code(), WalletRpcErrorCode::InvalidPassword);
    }

    #[test]
    fn maps_keys_already_exists_by_type() {
        let err: WalletRpcError = OpenError::Io(IoError::WalletFile(
            WalletFileError::KeysFileAlreadyExists {
                path: "/tmp/x.wallet.keys".into(),
            },
        ))
        .into();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletFileExists);
        assert!(!err.message().contains("/tmp"), "{}", err.message());
    }

    /// Every address class answers its own code and its own keyword, so a
    /// client can tell its user what to do from the code alone.
    #[test]
    fn every_address_class_has_its_own_code() {
        let mut codes = std::collections::BTreeSet::new();
        let mut keywords = std::collections::BTreeSet::new();
        for class in AddressClass::ALL {
            let err = WalletRpcError::Address { class };
            assert!(codes.insert(err.code().as_i32()), "{class:?}");
            assert!(keywords.insert(address_class_keyword(class)), "{class:?}");
            assert!(
                err.message().ends_with(address_class_keyword(class)),
                "{}",
                err.message()
            );
        }
        assert_eq!(
            WalletRpcError::Address {
                class: AddressClass::Uppercase
            }
            .code()
            .as_i32(),
            -29142
        );
    }

    /// A second claim of the scanner's slot is a defect, not a client's
    /// state: `-29200` is retired, so it reaches the wire as internal.
    #[test]
    fn a_second_scanner_is_internal() {
        let err: WalletRpcError = RefreshError::AlreadyRunning.into();
        assert_eq!(err.code(), WalletRpcErrorCode::InternalError);
        assert!(
            !WalletRpcErrorCode::ALL
                .iter()
                .any(|code| code.as_i32() == -29200),
            "-29200 is retired and must not come back"
        );
    }

    /// Each refusal of the catch-up gate reaches its own code
    /// (`ENGINE_CADENCE_DRIVER.md` §3 leg 7).
    #[test]
    fn the_catch_up_gate_refusals_keep_their_codes() {
        use shekyl_types::{BlockCount, ChainCount};
        let behind: WalletRpcError = TipRefusal::Behind {
            wallet_height: ChainCount::from_raw(90),
            node_height: ChainCount::from_raw(100),
            blocks_behind: BlockCount::from_raw(10),
        }
        .into();
        assert_eq!(behind.code(), WalletRpcErrorCode::WalletBehind);
        assert_eq!(behind.code().as_i32(), -29228);
        assert_eq!(
            behind.data(),
            Some(json!({"wallet_height": 90, "daemon_height": 100, "blocks_behind": 10}))
        );
        assert!(
            behind.message().starts_with("syncing: 10 blocks behind"),
            "{}",
            behind.message()
        );

        let syncing: WalletRpcError = TipRefusal::NodeSyncing.into();
        assert_eq!(syncing.code(), WalletRpcErrorCode::DaemonSyncing);
        assert_eq!(syncing.code().as_i32(), -29229);
        assert_eq!(syncing.data(), None);

        let unreachable: WalletRpcError = TipRefusal::Node(std::sync::Arc::new(IoError::Daemon {
            fault: DaemonFault::Unreachable,
            detail: "connection refused".into(),
        }))
        .into();
        assert_eq!(unreachable.code(), WalletRpcErrorCode::DaemonUnreachable);

        let stopped: WalletRpcError = TipRefusal::Stopped.into();
        assert_eq!(stopped.code(), WalletRpcErrorCode::RefreshCancelled);
    }

    /// A rescan's durability claim survives the leg: refused before the
    /// reset is untouched, failed after it is incomplete.
    #[test]
    fn a_rescan_failure_keeps_its_durability_code() {
        let before: WalletRpcError =
            RescanFailure::RefusedAtReset(std::sync::Arc::new(RefreshError::RescanBlocked {
                reservations: 1,
            }))
            .into();
        assert_eq!(before.code(), WalletRpcErrorCode::RescanBlocked);
        let node: WalletRpcError = RescanFailure::Refused(TipRefusal::NodeSyncing).into();
        assert_eq!(node.code(), WalletRpcErrorCode::DaemonSyncing);
        let after: WalletRpcError =
            RescanFailure::AfterReset(std::sync::Arc::new(RefreshError::Cancelled)).into();
        assert_eq!(after.code(), WalletRpcErrorCode::RescanIncomplete);
    }

    #[test]
    fn maps_refresh_daemon_io() {
        let err: WalletRpcError = RefreshError::Io(IoError::Daemon {
            fault: DaemonFault::Unreachable,
            detail: "connection refused".into(),
        })
        .into();
        assert_eq!(err.code(), WalletRpcErrorCode::DaemonUnreachable);
    }

    /// Join-path failures after a durable reset must not reuse `-29201`:
    /// that code's rescan contract is "wallet untouched" (preflight only).
    #[test]
    fn post_reset_daemon_io_is_rescan_incomplete_not_unreachable() {
        let err =
            WalletRpcError::from_rescan_failure_after_reset(&RefreshError::Io(IoError::Daemon {
                fault: DaemonFault::Unreachable,
                detail: "/tmp/wallet.keys connection refused".into(),
            }));
        assert_eq!(err.code(), WalletRpcErrorCode::RescanIncomplete);
        assert!(
            !err.message().contains("/tmp"),
            "post-reset scan failure must not echo local paths: {}",
            err.message()
        );
    }

    fn finality_stop(depth: u64, breach: FinalityBreach) -> FinalityStop {
        FinalityStop {
            depth: shekyl_types::BlockCount::from_raw(depth),
            // The fixture's window. The policy's real `W` is pinned in the
            // engine; this test checks that the number it is handed is the
            // number the caller reads.
            finality_depth: shekyl_types::BlockCount::from_raw(730),
            breach,
        }
    }

    /// `CT-6` C7 / rule 82. The remedy has to reach the caller, which is the
    /// half that was missing: `internal_detail` logs its detail and returns
    /// only the category, so a refusal routed through it would have told the
    /// user "curve-tree ingest" and put the remedy in a server log.
    #[test]
    fn a_reorg_past_finality_tells_the_caller_to_resync() {
        let err = WalletRpcError::from(RefreshError::ReorgDeeperThanFinality {
            stop: finality_stop(1_000, FinalityBreach::Measured),
        });
        assert_eq!(err.code(), WalletRpcErrorCode::ResyncRequired);
        assert_eq!(WalletRpcErrorCode::ResyncRequired as i32, -29211);

        let message = err.to_string();
        assert!(
            message.contains(".curvetree") && message.contains("rescan_blockchain"),
            "the remedy clears the file and the scan history: {message}"
        );
        assert!(
            message.contains("in that order"),
            "the file has to be gone before the rescan: {message}"
        );
        assert!(
            message.contains("1000") && message.contains("730"),
            "the cause must travel with the remedy: {message}"
        );
        assert!(
            !message.contains("already empty"),
            "an ordinary refresh has not cleared history: {message}"
        );
        let data = err.data().expect("structured depth");
        assert_eq!(data["depth"], 1_000);
        assert_eq!(data["finality_depth"], 730);
        assert_eq!(data["breach"], "measured");
        assert_eq!(data["history_cleared"], false);
    }

    /// A scan file from a newer wallet is refused with the same remedy as
    /// a stale one, and the message does not call it older: it names both
    /// formats and says another version wrote it. Red edit: the earlier
    /// wording, "written by an earlier version", which is false here.
    #[test]
    fn a_scan_file_from_a_newer_wallet_is_not_called_older() {
        use shekyl_engine_state::pscan_state::PSCAN_STATE_VERSION;

        let err = WalletRpcError::from(PScanStartError::StateFileVersionUnsupported {
            path: std::path::PathBuf::from("/home/alice/wallets/primary.wallet.pscan"),
            found: PSCAN_STATE_VERSION + 1,
            expected: PSCAN_STATE_VERSION,
        });
        let message = err.to_string();
        assert!(!message.contains("earlier"), "{message}");
        assert!(message.contains("another version"), "{message}");
        assert!(
            message.contains(&format!("file format {}", PSCAN_STATE_VERSION + 1)),
            "{message}"
        );
        assert!(message.contains("Move that one file"), "{message}");
    }

    /// Rules 80–82 on the `-29530` refusal. A staker whose `.wallet.pscan`
    /// was written under an earlier `PSCAN_STATE_VERSION` cannot open the
    /// wallet, `rescan_blockchain` needs an open wallet, and nothing rewrites
    /// the file — so the refusal has to name the file, both versions and
    /// the one remedy that exists. The engine error keeps the directory for
    /// the server log; this mapping is the only user sentence. A path with
    /// no Unicode file name falls back to the detail-free form rather than
    /// inventing a name. This bites against a mapping that drops the engine's
    /// typed refusal back into `StakeStateUnreadable` for a normal path, and
    /// against one that forwards the directory. It does NOT cover the engine
    /// producing that refusal from a real seal (`lifecycle_tests::
    /// a_stale_pscan_seal_refuses_the_staker_start_naming_the_file_and_versions`).
    #[test]
    fn a_stale_staking_scan_file_is_named_with_both_versions_and_the_remedy() {
        use shekyl_engine_state::pscan_state::{
            PSCAN_STATE_VERSION, PSCAN_STATE_VERSION_KEYLESS_JOIN,
        };

        // Sibling of the documented `/home/alice/wallets/primary.wallet` base.
        // `alice` names nobody; a personal home is not a fixture this repo can publish.
        let path = std::path::PathBuf::from("/home/alice/wallets/primary.wallet.pscan");
        let engine_err = PScanStartError::StateFileVersionUnsupported {
            path: path.clone(),
            found: PSCAN_STATE_VERSION_KEYLESS_JOIN,
            expected: PSCAN_STATE_VERSION,
        };
        let logged = engine_err.to_string();
        let rendered = path.display().to_string();
        assert!(
            logged.contains(&rendered),
            "the log line carries the seal path: {logged}"
        );
        assert!(
            !logged.contains("Move that"),
            "the remedy is the client sentence, not the log line: {logged}"
        );

        let err = WalletRpcError::from(engine_err);
        assert_eq!(err.code(), WalletRpcErrorCode::StakeStateUnreadable);
        assert_eq!(WalletRpcErrorCode::StakeStateUnreadable as i32, -29530);

        let message = err.to_string();
        assert!(
            message.contains("primary.wallet.pscan"),
            "the refusal names the file the user has to find: {message}"
        );
        assert!(
            message.contains(&format!("format {PSCAN_STATE_VERSION_KEYLESS_JOIN}"))
                && message.contains(&format!("format {PSCAN_STATE_VERSION}")),
            "the refusal names the version found and the version expected: {message}"
        );
        assert!(
            message.contains("Move that one file out of the wallet's folder")
                && message.contains("open the wallet again"),
            "the refusal says what to do: {message}"
        );
        let directory = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .expect("the fixture path has a directory")
            .display()
            .to_string();
        assert!(
            !message.contains(&directory),
            "the directory stays in the server log: {message}"
        );

        let data = err
            .data()
            .expect("the version form carries structured data");
        assert_eq!(data["file"], "primary.wallet.pscan");
        assert_eq!(data["found"], PSCAN_STATE_VERSION_KEYLESS_JOIN);
        assert_eq!(data["expected"], PSCAN_STATE_VERSION);

        let unnamed = WalletRpcError::from(PScanStartError::StateFileVersionUnsupported {
            path: std::path::PathBuf::from(".."),
            found: PSCAN_STATE_VERSION_KEYLESS_JOIN,
            expected: PSCAN_STATE_VERSION,
        });
        assert!(
            matches!(unnamed, WalletRpcError::StakeStateUnreadable),
            "a path with no file name is the detail-free form"
        );
        assert!(unnamed.data().is_none());

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut bytes = b"/tmp/".to_vec();
            bytes.extend_from_slice(&[0xff, 0xfe]);
            bytes.extend_from_slice(b".wallet.pscan");
            let non_unicode = WalletRpcError::from(PScanStartError::StateFileVersionUnsupported {
                path: std::path::PathBuf::from(std::ffi::OsString::from_vec(bytes)),
                found: PSCAN_STATE_VERSION_KEYLESS_JOIN,
                expected: PSCAN_STATE_VERSION,
            });
            assert!(
                matches!(non_unicode, WalletRpcError::StakeStateUnreadable),
                "a non-Unicode file name is not shown to the client"
            );
            assert!(non_unicode.data().is_none());
        }

        // Control: the cause-unknown form keeps the detail-free message and
        // no data, so the two are told apart by `data`, not by prose.
        let unreadable = WalletRpcError::from(PScanStartError::LoadFailed(Box::new(
            std::io::Error::other("sealed state did not open"),
        )));
        assert_eq!(unreadable.code(), WalletRpcErrorCode::StakeStateUnreadable);
        assert!(unreadable.data().is_none());
        assert!(unreadable.to_string().contains("see the server log"));
    }

    /// The same refusal during a rescan still names the tree. History is
    /// already empty, and retrying the rescan leaves the tree in place, so
    /// the durability fact is a clause of this code rather than a different
    /// one. The depth here is only what the record reached.
    #[test]
    fn during_a_rescan_the_tree_still_has_to_be_removed() {
        let err = WalletRpcError::from_rescan_failure_after_reset(
            &RefreshError::ReorgDeeperThanFinality {
                stop: finality_stop(40, FinalityBreach::RecordEnded),
            },
        );
        assert_eq!(err.code(), WalletRpcErrorCode::ResyncRequired);
        let message = err.to_string();
        assert!(message.contains(".curvetree"), "{message}");
        assert!(message.contains("already empty"), "{message}");
        assert!(
            message.contains("while that file is still there"),
            "{message}"
        );
        assert!(
            message.contains("40") && message.contains("730"),
            "{message}"
        );
        assert!(message.contains("hash record ended"), "{message}");
        assert!(
            !message.contains("outside"),
            "a short record is not a measured rollback: {message}"
        );
        let data = err.data().expect("structured depth");
        assert_eq!(data["breach"], "record-ended");
        assert_eq!(data["history_cleared"], true);
    }

    /// A scan whose merge found the key owner stopped ended with the
    /// session, as one that found the ledger owner stopped did: both are
    /// `-29006`, on the refresh path and after a rescan's reset.
    #[test]
    fn a_stopped_owner_during_a_merge_ends_the_session() {
        let stopped = || {
            [
                RefreshError::KeyOwnerStopped(shekyl_engine_core::KeyOwnerStopped),
                RefreshError::LedgerStopped(shekyl_engine_core::LedgerStopped),
            ]
        };
        for err in stopped() {
            let shown = format!("{err}");
            assert_eq!(
                WalletRpcError::from_rescan_failure_after_reset(&err).code(),
                WalletRpcErrorCode::WalletSessionEnded,
                "after a reset: {shown}"
            );
            assert_eq!(
                WalletRpcError::from(err).code(),
                WalletRpcErrorCode::WalletSessionEnded,
                "{shown}"
            );
        }
    }

    /// Durability is the axis, not the failure subclass: ConcurrentMutation
    /// and InternalInvariantViolation after a durable reset are still
    /// `-29203`, never the catch-all `-32603`.
    #[test]
    fn post_reset_producer_failures_are_all_rescan_incomplete() {
        let cases = [
            RefreshError::Cancelled,
            RefreshError::MalformedScanResult {
                reason: "test malformed",
            },
            RefreshError::ConcurrentMutation {
                expected: shekyl_types::BlockHeight::from_raw(1),
                result: shekyl_types::BlockHeight::from_raw(2),
            },
            RefreshError::InternalInvariantViolation {
                context: "test invariant",
            },
            RefreshError::CurveTreeIngest {
                fault: CurveTreeIngestFault::ClientRejected,
            },
            RefreshError::Io(IoError::Scanner {
                detail: "scan budget exhausted".into(),
            }),
        ];
        for err in cases {
            let mapped = WalletRpcError::from_rescan_failure_after_reset(&err);
            assert_eq!(
                mapped.code(),
                WalletRpcErrorCode::RescanIncomplete,
                "expected -29203 for {mapped:?}"
            );
        }
    }

    #[test]
    fn rescan_persist_is_a_storage_failure_without_the_path() {
        let err: WalletRpcError =
            RefreshError::RescanPersist("/home/user/.shekyl/wallet.keys: ENOSPC".into()).into();
        assert_eq!(err.code(), WalletRpcErrorCode::WalletFileIoFailed);
        assert!(
            !err.message().contains("/home"),
            "persist failure must not leak filesystem paths"
        );
    }

    /// `abandon_tx` mapping (PR-SJ-3): unknown txid answers with the
    /// same shape `get_transfer_by_id` uses; a state refusal carries
    /// `-29108` with the refusing state in `get_transfers` vocabulary
    /// (via `outgoing_transfer_state_of`, not a parallel string table);
    /// a persistence failure is category-only (rolled back engine-side).
    #[test]
    fn abandon_errors_map_to_their_own_shapes() {
        use shekyl_engine_core::AbandonTxError;
        use shekyl_engine_state::SendState;

        use crate::TransferState;

        let err: WalletRpcError = AbandonTxError::NotFound.into();
        assert_eq!(err.code(), WalletRpcErrorCode::UnknownTransferId);

        let err: WalletRpcError = AbandonTxError::StateForbids {
            state: SendState::Confirmed {
                height: shekyl_types::BlockHeight::from_raw(42),
            },
        }
        .into();
        assert_eq!(err.code(), WalletRpcErrorCode::AbandonStateForbids);
        assert_eq!(err.code().as_i32(), -29108);
        assert_eq!(err.data().expect("data")["state"], "confirmed");
        assert!(
            matches!(
                err,
                WalletRpcError::AbandonStateForbids {
                    state: TransferState::Confirmed
                }
            ),
            "refusal carries the typed TransferState, not a parallel string"
        );
        assert!(
            !err.message().contains("42"),
            "the refusal names the state, not chain detail: {}",
            err.message()
        );

        let err: WalletRpcError = AbandonTxError::StateForbids {
            state: SendState::TerminalRejected,
        }
        .into();
        assert_eq!(err.data().expect("data")["state"], "failed");
        assert_eq!(
            err.message(),
            "cannot abandon: the send is failed",
            "Display uses TransferState::as_str"
        );
    }

    /// **The published contract and the served text are one text.**
    ///
    /// D-4's mechanism is that the refusal body *is* the warning, and a
    /// client implementer reads the contract rather than this crate — so a
    /// wording change in one place and not the other would leave wrappers
    /// rendering terms the server no longer states. The comparison is
    /// whitespace-normalized because YAML block scalars carry indentation
    /// the wire text does not; every other character must match, which is
    /// what makes this a wording gate rather than a formatting one.
    #[test]
    fn foundation_warning_matches_the_published_contract() {
        let contract = include_str!("../../../docs/api/wallet_rpc.yaml");
        let squash = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");

        let served = squash(FOUNDATION_POSTURE_WARNING);
        assert!(
            squash(contract).contains(&served),
            "the -29506 body has drifted from docs/api/wallet_rpc.yaml; the \
             contract is the spec (RR-4, spec-first) — update it, or fix the \
             constant to match it"
        );

        // A negative control: the gate must be able to FAIL. If the
        // normalizer collapsed everything to a substring of the document,
        // the assertion above would pass over any text at all.
        assert!(
            !squash(contract).contains(&squash(
                "Foundation CompleteTree posture — it earns competitive yield."
            )),
            "the comparison must reject text the contract does not contain"
        );
    }

    /// The refusal body is the warning itself, not a pointer to it — the
    /// one property D-4 rests on, asserted through the public `message()`
    /// projection a client actually receives.
    #[test]
    fn unacknowledged_foundation_refusal_carries_the_terms() {
        let err = WalletRpcError::StakeFoundationUnacknowledged;
        assert_eq!(
            err.code(),
            WalletRpcErrorCode::StakeFoundationUnacknowledged
        );
        assert_eq!(err.code() as i32, -29506);

        let message = err.message();
        assert_eq!(message, FOUNDATION_POSTURE_WARNING);
        // The load-bearing clauses, named individually: a future edit that
        // trims the message to a summary keeps the equality above (it
        // would move with the constant) but loses these.
        assert!(message.contains("It never earns"));
        assert!(message.contains("grows forever"));
        assert!(message.contains("penalty side is fully live"));
        assert!(message.contains("serve without reward"));
    }

    #[test]
    fn submit_rejected_data_is_the_contracts_verdict() {
        use shekyl_engine_core::engine::error::TerminalErrorKind;
        use shekyl_engine_core::engine::SubmitError;

        let err: WalletRpcError = SubmitError::DaemonRejectedTerminal {
            kind: TerminalErrorKind::FeeTooLow,
        }
        .into();
        assert_eq!(err.code(), WalletRpcErrorCode::SubmitRejected);
        let data = err.data().expect("data");
        assert_eq!(data["verdict"], "rejected");
        assert_eq!(data["cause"], "fee-too-low");
        assert!(
            data.get("row").is_none(),
            "no row for a cause that has none"
        );

        let row = shekyl_engine_core::engine::error::CenRowName::parse("CEN-J15").expect("fits");
        let err: WalletRpcError = SubmitError::DaemonRejectedTerminal {
            kind: TerminalErrorKind::ConsensusRule { row },
        }
        .into();
        let data = err.data().expect("data");
        assert_eq!(data["cause"], "consensus-rule");
        assert_eq!(
            data["row"], "CEN-J15",
            "the row rides to the wallet's caller"
        );
    }

    /// The message says why, for every cause and in different words for
    /// each: a client that shows only the message still gives the reason.
    #[test]
    fn a_refusals_message_is_its_reason() {
        let message = |cause, row: Option<&str>| {
            let submit = WalletRpcError::submit_rejected(cause, row.map(str::to_owned));
            let resend = WalletRpcError::resend_rejected(cause, row.map(str::to_owned), false);
            assert_eq!(submit.message(), resend.message());
            submit.message()
        };
        let causes = [
            RejectCause::Malformed,
            RejectCause::FeeTooLow,
            RejectCause::DoubleSpendConflict,
            RejectCause::StaleRoot,
            RejectCause::ReferenceTooRecent,
            RejectCause::ReferenceUnknown,
            RejectCause::ConsensusRule,
            RejectCause::Unrecognized,
        ];
        let said: std::collections::BTreeSet<String> =
            causes.iter().map(|cause| message(*cause, None)).collect();
        assert_eq!(said.len(), causes.len(), "{said:?}");
        assert!(message(RejectCause::StaleRoot, None).contains("an older view of the chain"));
        assert_eq!(
            message(RejectCause::ConsensusRule, Some("CEN-J15")),
            "the network's rules do not allow this payment (rule CEN-J15)"
        );
        assert_eq!(
            message(RejectCause::ConsensusRule, None),
            "the network's rules do not allow this payment"
        );
    }

    /// A resend's refusal says whether that refusal released the inputs.
    /// A terminal refusal did. A stale refusal did not: the send ends at
    /// its end date, and a resend of that id is not held.
    #[test]
    fn a_resend_refusal_says_whether_it_released_the_inputs() {
        use shekyl_engine_core::engine::error::TerminalErrorKind;
        use shekyl_engine_core::engine::{ResendError, UnheldSend};

        let ended = |err: ResendError| {
            let err: WalletRpcError = err.into();
            assert_eq!(err.code(), WalletRpcErrorCode::SubmitRejected);
            let data = err.data().expect("data");
            (data["cause"].clone(), data["ended"].clone())
        };
        assert_eq!(
            ended(ResendError::RejectedRetryable {
                cause: RetryableRejectCause::StaleRoot,
            }),
            (json!("stale-root"), json!(false))
        );
        assert_eq!(
            ended(ResendError::RejectedRetryable {
                cause: RetryableRejectCause::ReferenceTooRecent,
            }),
            (json!("reference-too-recent"), json!(false))
        );
        assert_eq!(
            ended(ResendError::RejectedTerminal {
                kind: TerminalErrorKind::FeeTooLow,
                released: true,
            }),
            (json!("fee-too-low"), json!(true))
        );
        assert_eq!(
            ended(ResendError::RejectedTerminal {
                kind: TerminalErrorKind::FeeTooLow,
                released: false,
            }),
            (json!("fee-too-low"), json!(false)),
            "a release the save did not confirm does not say the inputs are free"
        );

        let released: WalletRpcError = ResendError::NotHeld(UnheldSend::Released).into();
        assert_eq!(released.code(), WalletRpcErrorCode::TxUnheld);
        assert!(
            released.message().contains("funds are free"),
            "{}",
            released.message()
        );
        let unknown: WalletRpcError = ResendError::NotHeld(UnheldSend::Unknown).into();
        assert!(
            unknown.message().contains("tx_alarm"),
            "{}",
            unknown.message()
        );
    }

    /// One code refuses a staking verb outside its stage, and its data names
    /// the stage and the verb that applies, or `null` when none does (SL-D11).
    /// Red edit: name `unstake` for a stake that is not funded.
    #[test]
    fn a_verb_outside_its_stage_names_the_stage_and_the_verb_that_applies() {
        use shekyl_engine_core::{OpenStakeError, UnstakeError};
        let rows = [
            (
                StageNow::Idle,
                Some(StageVerb::Stake),
                "idle",
                json!("stake"),
                "no stake",
            ),
            (
                StageNow::Gathering,
                Some(StageVerb::Cancel),
                "gathering",
                json!("stake_cancel"),
                "cancel",
            ),
            (
                StageNow::Ready,
                Some(StageVerb::Cancel),
                "ready",
                json!("stake_cancel"),
                "cancel",
            ),
            (
                StageNow::Pending,
                Some(StageVerb::Unstake),
                "pending",
                json!("unstake"),
                "release",
            ),
            (
                StageNow::Pending,
                None,
                "pending",
                serde_json::Value::Null,
                "wait",
            ),
            (
                StageNow::Dispatched,
                None,
                "dispatched",
                serde_json::Value::Null,
                "wait",
            ),
            (
                StageNow::Refused,
                None,
                "refused",
                serde_json::Value::Null,
                "wait",
            ),
            (
                StageNow::Idle,
                None,
                "idle",
                serde_json::Value::Null,
                "returning",
            ),
        ];
        for (stage, verb, word, named, says) in rows {
            let at = StageMismatch { stage, verb };
            for refusal in [
                WalletRpcError::from(OpenStakeError::from(at)),
                WalletRpcError::from(UnstakeError::from(at)),
            ] {
                assert_eq!(refusal.code().as_i32(), -29555);
                assert_eq!(
                    refusal.data(),
                    Some(json!({ "stage": word, "verb": named }))
                );
                assert!(refusal.message().contains(says), "{refusal}");
            }
        }
        let replaced = WalletRpcError::from(OpenStakeError::Superseded);
        assert_eq!(replaced.code().as_i32(), -29554);
        assert!(
            replaced.message().contains("look at it again"),
            "{replaced}"
        );
        let short = WalletRpcError::from(OpenStakeError::Stake(StakeError::AmountCannotBond {
            amount: 5,
            required: 7,
        }));
        assert_eq!(short.code().as_i32(), -29546);
    }

    /// A balance that falls short says by how much, in `data` and never in the
    /// message, for a send and for a stake's funding alike. Red edit: drop the
    /// engine's amounts.
    #[test]
    fn insufficient_funds_says_how_short_the_balance_is() {
        let short = || SendError::InsufficientFunds {
            needed: 9_000_000_000,
            available: 8_999_999_993,
        };
        for refusal in [
            WalletRpcError::from(short()),
            WalletRpcError::from(StakeError::FundingBuild(short())),
        ] {
            assert_eq!(refusal.code().as_i32(), -29101);
            assert_eq!(
                refusal.data(),
                Some(json!({ "required": "9000000000", "shortfall": "7" }))
            );
            assert_eq!(refusal.message(), "insufficient funds");
        }
    }

    /// Every `unstake` refusal maps to its own named code, never `-32603`.
    /// Red edit: map an arm to `internal_detail`, and its code is `-32603`.
    #[test]
    fn every_unstake_refusal_has_a_named_code() {
        use shekyl_engine_core::UnstakeError as E;
        let cases: Vec<(WalletRpcError, i32)> = vec![
            (E::NotStaker.into(), -29513),
            (E::NothingStaked.into(), -29514),
            (E::BondConfirming.into(), -29515),
            (E::ExitInProgress.into(), -29516),
            (
                E::Stage(StageMismatch {
                    stage: StageNow::Gathering,
                    verb: Some(StageVerb::Cancel),
                })
                .into(),
                -29555,
            ),
            (E::NotSynced.into(), -29110),
            (
                E::RecordsNotLoaded(shekyl_engine_core::StakeRecordsFault::Unreadable(
                    "a path".into(),
                ))
                .into(),
                -29559,
            ),
            (
                E::RecordsNotLoaded(shekyl_engine_core::StakeRecordsFault::Disagree(
                    "a slot".into(),
                ))
                .into(),
                -29559,
            ),
        ];
        for (err, code) in &cases {
            assert_eq!(err.code().as_i32(), *code, "{err}");
            assert_ne!(err.code().as_i32(), -32603, "no fall-through: {err}");
        }
    }

    /// The `collect_unstaked` table: named codes for the collection's own
    /// judgement of the exit keys, the send path's own codes for a refused
    /// build or submit, and a scalar-free dust rendering. Red edit: map
    /// `Send` to an internal fault, and a fee the node will not quote
    /// answers `-32603`.
    #[test]
    fn collect_unstaked_codes_and_scalar_free_dust() {
        use shekyl_engine_core::CollectUnstakedError as E;
        let cases: Vec<(WalletRpcError, i32)> = vec![
            (E::NotStaker.into(), -29513),
            (E::NoExitToCollect.into(), -29523),
            (E::NothingSpendableYet.into(), -29524),
            (E::DustRemainder.into(), -29525),
            (E::PassInFlight.into(), -29526),
            (
                E::Send(SendError::Fee(FeeEstimatorError::Daemon(
                    DaemonFault::Unreachable,
                )))
                .into(),
                -29102,
            ),
            (
                E::NotSent(SubmitError::ReanchorUnavailable {
                    reservation_id: shekyl_engine_core::ReservationId::from_raw(7),
                })
                .into(),
                WalletRpcErrorCode::ReanchorUnavailable.as_i32(),
            ),
        ];
        for (err, code) in &cases {
            assert_eq!(err.code().as_i32(), *code, "{err}");
            assert_ne!(err.code().as_i32(), -32603, "no fall-through: {err}");
        }
        let dust: WalletRpcError = E::DustRemainder.into();
        assert!(
            !dust.to_string().chars().any(|c| c.is_ascii_digit()),
            "the dust rendering is scalar-free: {dust}"
        );
        let pending: WalletRpcError = E::PassInFlight.into();
        assert_eq!(pending.data().expect("data")["cause"], "pending");
    }

    // ---------------------------------------------------------------------
    // Specific causes, specific codes (the catch-all audit)
    // ---------------------------------------------------------------------

    const LOCAL_PATH: &str = "/home/user/.shekyl/wallets/w";

    fn file_err(e: WalletFileError) -> WalletRpcError {
        OpenError::Io(IoError::WalletFile(e)).into()
    }

    /// Every wallet-file variant lands on its named code, and no message
    /// carries a path — even when the upstream `Display` does.
    #[test]
    fn every_wallet_file_failure_has_its_own_code_and_no_path() {
        use std::io::{Error as IoErr, ErrorKind};
        use std::path::PathBuf;
        let path = || PathBuf::from(LOCAL_PATH);
        let cases: Vec<(WalletFileError, WalletRpcErrorCode)> = vec![
            (
                WalletFileError::DirectoryMissing { dir: path() },
                WalletRpcErrorCode::WalletDirMissing,
            ),
            (
                WalletFileError::AlreadyLocked { path: path() },
                WalletRpcErrorCode::WalletLockedElsewhere,
            ),
            (
                WalletFileError::KeysFileAlreadyExists { path: path() },
                WalletRpcErrorCode::WalletFileExists,
            ),
            (
                WalletFileError::Io(IoErr::from(ErrorKind::NotFound)),
                WalletRpcErrorCode::WalletFileMissing,
            ),
            (
                WalletFileError::Io(IoErr::from(ErrorKind::PermissionDenied)),
                WalletRpcErrorCode::WalletFileAccessDenied,
            ),
            (
                WalletFileError::Io(IoErr::other("disk full")),
                WalletRpcErrorCode::WalletFileIoFailed,
            ),
            (
                WalletFileError::SaveStep {
                    step: shekyl_engine_file::Step::Rename,
                    target: path(),
                    source: IoErr::other("EXDEV"),
                },
                WalletRpcErrorCode::WalletFileIoFailed,
            ),
            (
                // A step's denial is the access code, as an untyped one is.
                WalletFileError::SaveStep {
                    step: shekyl_engine_file::Step::Write,
                    target: path(),
                    source: IoErr::from(ErrorKind::PermissionDenied),
                },
                WalletRpcErrorCode::WalletFileAccessDenied,
            ),
            (
                WalletFileError::ReadOnly { target: path() },
                WalletRpcErrorCode::WalletFileAccessDenied,
            ),
            (
                // Outside a send, a file another program held past the
                // replace's wait stays the file-I/O code; its `Display`
                // names both paths, which must stay in the log.
                WalletFileError::HeldOpen(shekyl_engine_file::HeldOpen {
                    held: path(),
                    live: path(),
                }),
                WalletRpcErrorCode::WalletFileIoFailed,
            ),
            (
                WalletFileError::Envelope(WalletEnvelopeError::InvalidPasswordOrCorrupt),
                WalletRpcErrorCode::InvalidPassword,
            ),
            (
                WalletFileError::Envelope(WalletEnvelopeError::BadMagic),
                WalletRpcErrorCode::WalletFileCorrupt,
            ),
            (
                WalletFileError::Envelope(WalletEnvelopeError::FormatVersionTooNew {
                    got: 9,
                    max: 1,
                }),
                WalletRpcErrorCode::WalletFileVersionUnsupported,
            ),
            (
                WalletFileError::Envelope(WalletEnvelopeError::FormatVersionRetired {
                    got: 1,
                    current: 2,
                }),
                WalletRpcErrorCode::WalletFileVersionUnsupported,
            ),
            (
                WalletFileError::Payload(PayloadError::BadMagic),
                WalletRpcErrorCode::WalletFileCorrupt,
            ),
            (
                WalletFileError::Payload(PayloadError::UnsupportedVersion { file: 9, binary: 1 }),
                WalletRpcErrorCode::WalletFileVersionUnsupported,
            ),
            (
                WalletFileError::Ledger(WalletLedgerError::UnsupportedFormatVersion {
                    file: 9,
                    binary: 1,
                }),
                WalletRpcErrorCode::WalletFileVersionUnsupported,
            ),
            (
                WalletFileError::Ledger(WalletLedgerError::GroupInvariantFailed {
                    invariant: "group-outputs-unique",
                    detail: "two group outputs share an output key".into(),
                }),
                WalletRpcErrorCode::WalletFileCorrupt,
            ),
            (
                WalletFileError::NetworkMismatch {
                    expected: shekyl_engine_file::Network::Testnet,
                    found: shekyl_engine_file::Network::Mainnet,
                },
                WalletRpcErrorCode::WalletNetworkMismatch,
            ),
            (
                WalletFileError::KeysFileWriteOnceViolation { path: path() },
                WalletRpcErrorCode::InternalError,
            ),
        ];
        for (cause, expected) in cases {
            let shown = format!("{cause}");
            let err = file_err(cause);
            assert_eq!(err.code(), expected, "{shown}");
            assert!(
                !err.message().contains("/home"),
                "{expected:?} leaked a path: {}",
                err.message()
            );
        }
    }

    /// A wallet file whose ledger block an earlier build wrote (version 14,
    /// before the user freeze was removed) is refused `-29012`, and the
    /// message names the remedy, restoring the wallet from its seed, and
    /// what that restore does not bring back (rule 82).
    #[test]
    fn an_earlier_ledger_version_is_refused_with_the_remedy() {
        let err = file_err(WalletFileError::Ledger(
            WalletLedgerError::UnsupportedBlockVersion {
                block: "ledger",
                file: 14,
                binary: 15,
            },
        ));
        assert_eq!(err.code(), WalletRpcErrorCode::WalletFileVersionUnsupported);
        let message = err.message();
        assert!(
            message.contains("restore the wallet from your seed"),
            "{message}"
        );
        assert!(
            message.contains(
                "your send history, proofs for earlier sends, notes and payment requests are \
                 not restored"
            ),
            "{message}"
        );
    }

    /// The network mismatch names both networks (public), in `data` too.
    #[test]
    fn a_network_mismatch_names_both_networks() {
        let err: WalletRpcError = OpenError::NetworkMismatch {
            wallet: shekyl_engine_file::Network::Mainnet,
            expected: shekyl_engine_file::Network::Testnet,
        }
        .into();
        assert_eq!(err.code().as_i32(), -29007);
        let data = err.data().expect("data");
        assert_ne!(data["wallet"], data["expected"]);
    }

    /// The stake random-number check's refusal is `-29017`, with the remedy
    /// and no grade on the wire. The variant is a unit, so this build can
    /// construct it and the conversion is the real `From` arm.
    #[test]
    fn a_failed_random_source_check_names_its_remedy() {
        let err: WalletRpcError = OpenError::StakeRngSelfCertFailed.into();
        assert_eq!(err.code(), WalletRpcErrorCode::RandomSourceCheckFailed);
        assert_eq!(err.code().as_i32(), -29017);
        assert_eq!(err.data(), None);
        let message = err.message();
        assert!(!message.contains("chi-square"), "{message}");
        for remedy in ["did not open", "try once more", "another computer"] {
            assert!(message.contains(remedy), "{remedy}: {message}");
        }
    }

    /// A spend key derived from the seed that is not a valid key is
    /// `-29019`, carries no data, and says the wallet and seed are fine.
    #[test]
    fn an_invalid_derived_spend_key_is_its_own_code() {
        let err: WalletRpcError = OpenError::Key(KeyError::SpendKeyNotPrimeOrder).into();
        assert_eq!(err.code(), WalletRpcErrorCode::SpendKeyDerivationFailed);
        assert_eq!(err.code().as_i32(), -29019);
        assert_eq!(err.data(), None);
        let message = err.message();
        assert!(!message.contains("prime"), "{message}");
        for part in ["not damaged", "install", "report"] {
            assert!(message.contains(part), "{part}: {message}");
        }
    }

    /// A build that fails its derivation check is `-29018`, names its
    /// platform in the message and in `data`, and says the wallet is fine.
    #[test]
    fn a_failed_derivation_check_names_the_platform() {
        let err: WalletRpcError = OpenError::DerivationSelfCheckFailed {
            platform: "linux aarch64".into(),
        }
        .into();
        assert_eq!(err.code(), WalletRpcErrorCode::DerivationSelfCheckFailed);
        assert_eq!(err.code().as_i32(), -29018);
        assert_eq!(err.data().expect("data")["platform"], "linux aarch64");
        let message = err.message();
        for part in ["linux aarch64", "not damaged", "install"] {
            assert!(message.contains(part), "{part}: {message}");
        }
    }

    /// Issue 04 (alpha.12 stressnet): the refusal told the caller to
    /// "submit or discard" every reservation, and named none, so a caller
    /// that had lost its handles, or whose reservations were mid-submit,
    /// could not follow it. It names the built handles in the build's own
    /// `pending_tx_id` form and counts the running submits apart.
    #[test]
    fn a_blocked_close_names_the_built_handles_and_counts_running_submits() {
        let err: WalletRpcError = OpenError::OutstandingPendingTx {
            outstanding: OutstandingReservations {
                unsubmitted: vec![ReservationId::from_raw(3), ReservationId::from_raw(7)],
                submitting: 1,
            },
        }
        .into();
        assert_eq!(err.code().as_i32(), -29014);
        assert_eq!(
            err.data().expect("data"),
            json!({ "count": 3, "unsubmitted": ["3", "7"], "submitting": 1 })
        );
        let message = err.message();
        for part in [
            "2 built",
            "1 are still submitting",
            "submit or discard each built one",
        ] {
            assert!(message.contains(part), "{part}: {message}");
        }
    }

    /// The curve-tree store's classified fault reaches its code; the store's
    /// own diagnosis (which can name a path) stays off the wire.
    #[test]
    fn a_store_open_fault_names_its_remedy() {
        let unusable = |cause| Some(json!({ "cause": cause }));
        for (fault, expected, data) in [
            (
                StoreOpenFault::LockedElsewhere,
                WalletRpcErrorCode::WalletLockedElsewhere,
                None,
            ),
            (
                StoreOpenFault::Corrupt,
                WalletRpcErrorCode::CurveTreeStoreUnusable,
                unusable("corrupt"),
            ),
            (
                StoreOpenFault::Unsupported,
                WalletRpcErrorCode::CurveTreeStoreUnusable,
                unusable("unsupported"),
            ),
            (
                StoreOpenFault::NotAStore,
                WalletRpcErrorCode::CurveTreeStoreUnusable,
                unusable("incomplete"),
            ),
            (
                StoreOpenFault::Io,
                WalletRpcErrorCode::WalletFileIoFailed,
                None,
            ),
            (
                StoreOpenFault::NotPrivate,
                WalletRpcErrorCode::WalletFileUnusable,
                Some(json!({ "file": "curve-tree" })),
            ),
            (
                StoreOpenFault::Internal,
                WalletRpcErrorCode::InternalError,
                None,
            ),
        ] {
            let err: WalletRpcError = OpenError::Io(IoError::CurveTreeStore {
                fault,
                detail: LOCAL_PATH.into(),
            })
            .into();
            assert_eq!(err.code(), expected, "{fault:?}");
            assert_eq!(err.data(), data, "{fault:?}");
            let message = err.message();
            assert!(!message.contains("/home"), "{message}");
            // The store is a rebuildable cache: its remedy is to delete it,
            // never to restore the wallet from its seed.
            assert!(!message.contains("seed"), "{message}");
        }
    }

    /// One of the wallet's files that could not be made the account's alone
    /// answers its own code, with the file's kind in `data.file` and in the
    /// message, whichever open met it: the wallet file's sweep or a store's
    /// own. Red edit: answer `WalletFileAccessDenied`, and a link reads as
    /// a permission the person should loosen.
    #[test]
    fn a_wallet_file_that_cannot_be_made_private_names_the_file() {
        use shekyl_engine_file::KeepError;
        for (file, cause, name, said) in [
            (
                FamilyFile::Keys,
                KeepError::NotPlain,
                "keys",
                "its .keys file",
            ),
            (
                FamilyFile::Wallet,
                KeepError::OtherOwner,
                "wallet",
                "the wallet file",
            ),
            (
                FamilyFile::PStore,
                KeepError::Io(std::io::Error::other(LOCAL_PATH)),
                "persona-store",
                "its .pstore file",
            ),
        ] {
            let err: WalletRpcError =
                OpenError::Io(IoError::WalletFile(WalletFileError::NotPrivate {
                    file,
                    cause,
                }))
                .into();
            assert_eq!(err.code().as_i32(), -29023, "{name}");
            assert_eq!(err.data(), Some(json!({ "file": name })));
            let message = err.message();
            for part in [said, "is a link, belongs to another account", "plain file"] {
                assert!(message.contains(part), "{part}: {message}");
            }
            assert!(!message.contains("/home"), "{message}");
            assert!(!message.contains("seed"), "{message}");
            assert!(!message.contains("  "), "a run of spaces: {message}");
        }
    }

    /// A body store that is not a store answers its own code, whose message
    /// names the file and the remedy; the path stays off the wire. Red edit:
    /// map it to `internal_detail` like the other body-store faults.
    #[test]
    fn a_body_store_that_is_not_a_store_names_its_remedy() {
        let err: WalletRpcError = OpenError::Io(IoError::BodyStoreNotAStore {
            detail: LOCAL_PATH.into(),
        })
        .into();
        assert_eq!(err.code().as_i32(), -29022);
        assert_eq!(err.data(), None);
        let message = err.message();
        for part in [".pstore", "holds nothing", "Delete that file"] {
            assert!(message.contains(part), "{part}: {message}");
        }
        assert!(!message.contains("/home"), "{message}");
        assert!(!message.contains("seed"), "{message}");
    }

    /// Each build refusal a user or operator can act on has its own code;
    /// `-32603` is left to construction failing and broken preconditions.
    #[test]
    fn every_build_refusal_names_its_remedy() {
        use shekyl_types::{BlockCount, BlockHeight};
        let cases: Vec<(SendError, WalletRpcErrorCode)> = vec![
            (SendError::NotSynced, WalletRpcErrorCode::WalletUnsynced),
            (
                SendError::SignerUnavailable,
                WalletRpcErrorCode::WalletSessionEnded,
            ),
            (
                SendError::ProverStopped,
                WalletRpcErrorCode::WalletSessionEnded,
            ),
            (
                SendError::SignerFailed {
                    fault: shekyl_engine_core::SignerFault::HandleMismatch,
                },
                WalletRpcErrorCode::SignerFailed,
            ),
            (
                SendError::Sign(SignFault::TooManyInputs {
                    count: MAX_INPUTS + 1,
                    limit: MAX_INPUTS,
                }),
                WalletRpcErrorCode::TooManyInputs,
            ),
            (
                SendError::Sign(SignFault::TooManyOutputs { count: 17 }),
                WalletRpcErrorCode::TooManyOutputs,
            ),
            (
                SendError::Sign(SignFault::SpentOutputNotInLeafChunk { input: 1 }),
                WalletRpcErrorCode::InputPathMismatch,
            ),
            (
                SendError::Sign(SignFault::PqcLeafMismatch { input: 0 }),
                WalletRpcErrorCode::InputUnspendable,
            ),
            (
                SendError::Sign(SignFault::Internal(
                    shekyl_engine_core::InternalSignFault::BalanceSelfCheck,
                )),
                WalletRpcErrorCode::SignerFailed,
            ),
            (
                SendError::SpendUnavailableRebuilding {
                    needed: 9,
                    spendable_now: 1,
                    pending_rebuild: 8,
                },
                WalletRpcErrorCode::SpendUnavailableRebuilding,
            ),
            (
                SendError::CurveTreeUnavailable {
                    detail: "actor stopped".into(),
                },
                WalletRpcErrorCode::CurveTreeUnavailable,
            ),
            (
                SendError::OutputNotYetSpendable {
                    eligible_height: BlockHeight::from_raw(110),
                    reference_block_height: BlockHeight::from_raw(100),
                    wait_blocks: BlockCount::from_raw(10),
                },
                WalletRpcErrorCode::OutputTooFresh,
            ),
            (
                SendError::WalletTooYoungToSpend {
                    synced_height: BlockHeight::from_raw(3),
                    ref_anchor_age: BlockCount::from_raw(10),
                },
                WalletRpcErrorCode::ChainTooShortToSpend,
            ),
            (
                SendError::SubmitLoopBreakerTripped {
                    kind: TerminalErrorKind::FeeTooLow,
                },
                WalletRpcErrorCode::SubmitLoopBreakerTripped,
            ),
            (
                SendError::Io(IoError::Daemon {
                    fault: DaemonFault::Unreachable,
                    detail: "connection refused".into(),
                }),
                WalletRpcErrorCode::DaemonUnreachable,
            ),
            (
                SendError::BuildInvariant {
                    reason: "lock poisoned",
                },
                WalletRpcErrorCode::InternalError,
            ),
        ];
        for (cause, expected) in cases {
            let shown = format!("{cause}");
            let err: WalletRpcError = cause.into();
            assert_eq!(err.code(), expected, "{shown}");
        }
        // Amounts stay off the wire even when the engine's Display has them.
        let rebuilding: WalletRpcError = SendError::SpendUnavailableRebuilding {
            needed: 123_456,
            spendable_now: 1,
            pending_rebuild: 8,
        }
        .into();
        assert!(
            !rebuilding.message().contains("123456"),
            "{}",
            rebuilding.message()
        );
        let wait: WalletRpcError = SendError::OutputNotYetSpendable {
            eligible_height: BlockHeight::from_raw(110),
            reference_block_height: BlockHeight::from_raw(100),
            wait_blocks: BlockCount::from_raw(10),
        }
        .into();
        assert_eq!(wait.data().expect("data")["wait_blocks"], 10);
    }

    /// The submit and pending-tx refusals that used to share `-32603`.
    #[test]
    fn submit_refusals_have_their_own_codes() {
        use shekyl_engine_core::ReservationId;
        let rid = ReservationId::from_raw(7);
        let cases: Vec<(WalletRpcError, WalletRpcErrorCode)> = vec![
            (
                SubmitError::SubmitAlreadyPending {
                    reservation_id: rid,
                }
                .into(),
                WalletRpcErrorCode::SubmitAlreadyPending,
            ),
            (
                SubmitError::ReanchorUnavailable {
                    reservation_id: rid,
                }
                .into(),
                WalletRpcErrorCode::ReanchorUnavailable,
            ),
            (
                SubmitError::ReselectionRequired {
                    reservation_id: rid,
                }
                .into(),
                WalletRpcErrorCode::ReselectionRequired,
            ),
            (
                PendingTxError::SubmitAlreadyPending {
                    reservation_id: rid,
                }
                .into(),
                WalletRpcErrorCode::SubmitAlreadyPending,
            ),
            (
                FeeEstimatorError::DaemonResponseInvalid { reason: "not json" }.into(),
                WalletRpcErrorCode::DaemonFeeResponseInvalid,
            ),
            (
                RefreshError::Cancelled.into(),
                WalletRpcErrorCode::RefreshCancelled,
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(err.code(), expected, "{err:?}");
        }
    }

    /// A submit refused because the send's save was not confirmed.
    fn unsaved(source: PersistenceError) -> WalletRpcError {
        SubmitError::DispatchNotSaved {
            reservation_id: shekyl_engine_core::ReservationId::from_raw(7),
            source,
        }
        .into()
    }

    /// A send saved on a FAT32 or exFAT volume is refused `-29128`, naming
    /// the file system in `data` and the message, and the fix, an NTFS
    /// volume (Rick, 2026-11-18). The same refusal reaching the boundary on
    /// its own answers the same. Red edit: map the unconfirmed save to
    /// `-29120` again, and the code, the data and the advice all differ.
    #[test]
    fn a_save_on_a_volume_windows_cannot_confirm_names_it_and_ntfs() {
        use shekyl_engine_file::Unconfirmed;
        for file_system in ["FAT32", "exFAT"] {
            let refusal = || {
                PersistenceError::DurabilityUnconfirmed(Unconfirmed::FileSystem(
                    file_system.to_owned(),
                ))
            };
            for err in [unsaved(refusal()), WalletRpcError::from(refusal())] {
                assert_eq!(
                    err.code(),
                    WalletRpcErrorCode::SaveDurabilityUnconfirmed,
                    "{err:?}"
                );
                assert_eq!(err.code().as_i32(), -29128);
                assert_eq!(err.data(), Some(json!({ "file_system": file_system })));
                let message = err.message();
                assert!(
                    message.contains(&format!("{file_system} volume"))
                        && message.contains("move the wallet to an NTFS volume")
                        && message.contains("not sent"),
                    "{message}"
                );
            }
        }
    }

    /// A staking seal whose save was not confirmed answers with the save's
    /// own code, by cause, from every staking call that seals (Rick,
    /// 2026-11-19): never `-29107`, whose "sent, held" and
    /// "may have propagated" are false when nothing was sent. The words are
    /// a staking transaction's: the seal was removed, so the remedy ends in
    /// a retry, never "discard the send". Red edit: map `SealNotSaved` to
    /// the old arms, or pass `SaveOf::Send`, and the code or the words
    /// differ.
    #[test]
    fn an_unconfirmed_staking_seal_answers_its_save_code() {
        use shekyl_engine_core::UnstakeError;
        use shekyl_engine_file::Unconfirmed;
        let unconfirmed =
            || PersistenceError::DurabilityUnconfirmed(Unconfirmed::FileSystem("FAT32".to_owned()));
        let answers = [WalletRpcError::from(UnstakeError::SealNotSaved(
            unconfirmed(),
        ))];
        for err in answers {
            assert_eq!(err.code().as_i32(), -29128, "{err:?}");
            assert_eq!(err.data(), Some(json!({ "file_system": "FAT32" })));
            let message = err.message();
            assert!(
                message.starts_with("the staking transaction was not sent")
                    && message.ends_with("move the wallet to an NTFS volume and try again")
                    && !message.contains("discard"),
                "{message}"
            );
        }
        let network = WalletRpcError::from(UnstakeError::SealNotSaved(
            PersistenceError::DurabilityUnconfirmed(Unconfirmed::Remote("NTFS".to_owned())),
        ));
        assert_eq!(network.code().as_i32(), -29134, "{network:?}");
        // A seal whose save failed outright answers by cause too, never as
        // an internal fault: here a read-only wallet file.
        let read_only = WalletRpcError::from(UnstakeError::SealNotSaved(
            PersistenceError::WalletFile(shekyl_engine_file::WalletFileError::ReadOnly {
                target: std::path::PathBuf::from("wallet.pending"),
            }),
        ));
        assert_eq!(read_only.code().as_i32(), -29120, "{read_only:?}");
        assert_eq!(read_only.data(), Some(json!({ "target": "file" })));
        assert!(
            read_only
                .message()
                .starts_with("the staking transaction was not saved")
                && !read_only.message().contains("wallet.pending"),
            "{}",
            read_only.message()
        );
    }

    /// Every cause of an unsaved send has its own code, `data` and advice,
    /// and none of them leaks a path (Rick, 2026-11-18: the audit of
    /// `-29120`; 2026-11-19: its target, the step, the network drive). A
    /// cause is what the user does differently: make the folder writable,
    /// clear the file's read-only attribute, make the drive writable, free
    /// disk space, exclude the folder from scanning, check the disk, move
    /// the wallet, or report a fault.
    #[test]
    fn every_cause_of_an_unsaved_send_has_its_own_code_and_advice() {
        use shekyl_engine_file::{HeldOpen, Step, Unconfirmed};
        use std::io::{Error as IoErr, ErrorKind};
        use std::path::PathBuf;
        use WalletRpcErrorCode as C;
        let path = || PathBuf::from(LOCAL_PATH);
        let file = PersistenceError::WalletFile;
        let unconfirmed = PersistenceError::DurabilityUnconfirmed;
        let at = |step, source| {
            file(WalletFileError::SaveStep {
                step,
                target: path(),
                source,
            })
        };
        // A generic disk error and a "not a directory's place" error, each
        // in the OS's own text, which names no path. The raw numbers are the
        // platform's: Linux's `EIO` (5) is Windows' `ERROR_ACCESS_DENIED`,
        // which the mapping rightly reads as not writable, so Windows uses
        // `ERROR_IO_DEVICE` (1117), its generic I/O device error (measured
        // on the Windows host at 42f306f11f).
        #[cfg(windows)]
        const GENERIC_IO_ERROR: i32 = 1117;
        #[cfg(not(windows))]
        const GENERIC_IO_ERROR: i32 = 5;
        // `EISDIR` on Unix, `ERROR_NOT_READY` on Windows: either is a disk
        // error the mapping sends to SAVE_IO_FAILED.
        const OTHER_IO_ERROR: i32 = 21;
        let eio = || IoErr::from_raw_os_error(GENERIC_IO_ERROR);
        let eio_words = IoErr::from_raw_os_error(GENERIC_IO_ERROR).to_string();
        let eisdir_words = IoErr::from_raw_os_error(OTHER_IO_ERROR).to_string();
        let failed = |step: &str, words: &str| Some(json!({ "step": step, "error": words }));
        let cases: Vec<(PersistenceError, C, Option<Value>, &str)> = vec![
            (
                at(Step::Write, IoErr::from(ErrorKind::PermissionDenied)),
                C::SaveUnwritable,
                Some(json!({ "target": "folder" })),
                "the wallet's folder is not writable; make it writable",
            ),
            (
                file(WalletFileError::ReadOnly { target: path() }),
                C::SaveUnwritable,
                Some(json!({ "target": "file" })),
                "the wallet's file is read-only; clear its read-only attribute",
            ),
            (
                at(Step::Rename, IoErr::from(ErrorKind::ReadOnlyFilesystem)),
                C::SaveUnwritable,
                Some(json!({ "target": "volume" })),
                "the drive holding the wallet is read-only; make it writable",
            ),
            (
                at(Step::Write, IoErr::from(ErrorKind::StorageFull)),
                C::SaveDiskFull,
                None,
                "free disk space",
            ),
            (
                at(Step::Write, IoErr::from(ErrorKind::QuotaExceeded)),
                C::SaveDiskFull,
                None,
                "free disk space",
            ),
            (
                file(WalletFileError::HeldOpen(HeldOpen {
                    held: path(),
                    live: path(),
                })),
                C::SaveFileHeld,
                None,
                "exclude the wallet's folder from scanning",
            ),
            (
                at(Step::Write, eio()),
                C::SaveIoFailed,
                failed("write", &eio_words),
                "while writing the record",
            ),
            (
                at(Step::FolderSync, eio()),
                C::SaveIoFailed,
                failed("folder-sync", &eio_words),
                "while syncing the wallet's folder",
            ),
            (
                // The rename refused, the regtest gate's blocked state path.
                at(Step::Rename, IoErr::from_raw_os_error(OTHER_IO_ERROR)),
                C::SaveIoFailed,
                failed("rename", &eisdir_words),
                "while putting the record in place of the wallet's file",
            ),
            (
                // An error this process made up may carry a path; only its
                // kind is shown.
                at(
                    Step::Write,
                    IoErr::new(ErrorKind::InvalidData, format!("{LOCAL_PATH} is odd")),
                ),
                C::SaveIoFailed,
                failed("write", &ErrorKind::InvalidData.to_string()),
                "check the disk",
            ),
            (
                unconfirmed(Unconfirmed::DirectoryNotSynced(eio())),
                C::SaveIoFailed,
                failed("folder-sync", &eio_words),
                "while syncing the wallet's folder",
            ),
            (
                unconfirmed(Unconfirmed::Flush(eio())),
                C::SaveIoFailed,
                failed("flush", &eio_words),
                "while flushing the wallet's file to the disk",
            ),
            (
                unconfirmed(Unconfirmed::VolumeUnread(eio())),
                C::SaveIoFailed,
                failed("volume-query", &eio_words),
                "while asking the wallet's drive what it is",
            ),
            (
                // A Samba share reports NTFS: the network drive decides.
                unconfirmed(Unconfirmed::Remote("NTFS".to_owned())),
                C::SaveOnNetworkDrive,
                None,
                "move the wallet to a local drive",
            ),
            (
                unconfirmed(Unconfirmed::FileSystem("ReFS".to_owned())),
                C::SaveDurabilityUnconfirmed,
                Some(json!({ "file_system": "ReFS" })),
                "move the wallet to an NTFS volume",
            ),
            (
                unconfirmed(Unconfirmed::ClassicRename),
                C::SaveRenameUnconfirmed,
                None,
                "move the wallet to another local NTFS drive",
            ),
            (
                unconfirmed(Unconfirmed::Reopened),
                C::SaveInternalFault,
                None,
                "report it",
            ),
            (
                // A target with no parent directory is the caller's fault,
                // not the disk's.
                file(WalletFileError::Io(IoErr::new(
                    ErrorKind::InvalidInput,
                    format!("target {LOCAL_PATH} has no parent directory"),
                ))),
                C::SaveInternalFault,
                None,
                "report it",
            ),
            (
                file(WalletFileError::Ledger(
                    WalletLedgerError::InvariantFailed {
                        invariant: "I-1",
                        detail: "tip below a transfer".into(),
                    },
                )),
                C::SaveInternalFault,
                None,
                "report it",
            ),
            (
                file(WalletFileError::KeysFileWriteOnceViolation { path: path() }),
                C::SaveInternalFault,
                None,
                "report it",
            ),
        ];
        for (cause, code, data, advice) in cases {
            let shown = format!("{cause}");
            let err = unsaved(cause);
            assert_eq!(err.code(), code, "{shown}");
            assert_eq!(err.data(), data, "{shown}");
            let message = err.message();
            assert!(
                message.contains("not sent") && message.contains(advice),
                "{shown}: {message}"
            );
            assert!(
                !message.contains("/home"),
                "{shown} leaked a path: {message}"
            );
        }
    }

    /// The code table here and the contract's `WalletRpcErrorCode` enum are
    /// one set, both directions: a code the server can emit that the contract
    /// does not list is a conformance failure, and a contract code with no
    /// variant is a promise nothing keeps.
    /// Text a daemon controls, with a path in it: none of it may reach a
    /// message.
    const DAEMON_TEXT: &str = "reply from /home/user/.shekyl: missing field `nettype`";

    fn wire(ours: u32, theirs: u32) -> DaemonFault {
        DaemonFault::Identity(IdentityMismatch::Wire { ours, theirs })
    }

    /// Every daemon fault, the code it answers, and the `data` it carries.
    fn every_daemon_fault() -> Vec<(DaemonFault, WalletRpcErrorCode, Option<Value>)> {
        use WalletRpcErrorCode as C;
        let digest = |b| HashHex::from_bytes([b; 32]);
        use shekyl_rpc_client::WalletChannelFault as Channel;
        vec![
            (
                DaemonFault::Channel(Channel::NotEnrolled {
                    network: shekyl_rpc_client::Network::Testnet,
                    fingerprint: [9; 32],
                }),
                C::ChannelUnenrolled,
                Some(json!({"fingerprint": digest(9)})),
            ),
            (
                DaemonFault::Channel(Channel::NotTheDaemon),
                C::ChannelProofMismatch,
                None,
            ),
            (
                DaemonFault::Channel(Channel::NotRecognised),
                C::ChannelUnrecognised,
                None,
            ),
            (
                DaemonFault::Channel(Channel::Unreachable),
                C::ChannelUnreachable,
                None,
            ),
            (
                DaemonFault::Channel(Channel::TimedOut),
                C::ChannelTimedOut,
                None,
            ),
            (DaemonFault::Channel(Channel::Busy), C::ChannelBusy, None),
            (
                DaemonFault::Channel(Channel::PoolFull),
                C::ChannelPoolFull,
                None,
            ),
            (
                DaemonFault::Channel(Channel::SessionCap),
                C::ChannelSessionCap,
                None,
            ),
            (
                DaemonFault::Channel(Channel::Closed),
                C::ChannelClosed,
                None,
            ),
            (
                DaemonFault::Channel(Channel::Silent),
                C::ChannelSilent,
                None,
            ),
            (
                DaemonFault::Channel(Channel::Budget),
                C::ChannelBudget,
                None,
            ),
            (
                DaemonFault::Channel(Channel::Revoked {
                    network: shekyl_rpc_client::Network::Testnet,
                    fingerprint: [9; 32],
                }),
                C::ChannelRevoked,
                Some(json!({"fingerprint": digest(9)})),
            ),
            (DaemonFault::Channel(Channel::Local), C::ChannelLocal, None),
            (
                DaemonFault::Channel(Channel::RuntimeGone),
                C::ChannelRuntimeGone,
                None,
            ),
            (DaemonFault::Unreachable, C::DaemonUnreachable, None),
            (
                wire(0x0003_001d, 0x0003_001c),
                C::DaemonVersionMismatch,
                Some(json!({
                    "wallet_version": "3.29", "daemon_version": "3.28", "update": "daemon",
                })),
            ),
            (
                wire(0x0003_001d, 0x0003_001e),
                C::DaemonVersionMismatch,
                Some(json!({
                    "wallet_version": "3.29", "daemon_version": "3.30", "update": "wallet",
                })),
            ),
            (
                DaemonFault::Identity(IdentityMismatch::WireUnreadable { ours: 0x0003_001d }),
                C::DaemonVersionMismatch,
                Some(json!({
                    "wallet_version": "3.29", "daemon_version": null, "update": null,
                })),
            ),
            (
                DaemonFault::Identity(IdentityMismatch::Rules {
                    ours: digest(1),
                    theirs: digest(2),
                }),
                C::DaemonRulesMismatch,
                Some(json!({
                    "wallet_digest": digest(1).to_string(),
                    "daemon_digest": digest(2).to_string(),
                })),
            ),
            (
                DaemonFault::Identity(IdentityMismatch::Network {
                    ours: Network::Mainnet,
                    theirs: Network::Testnet,
                }),
                C::DaemonNetworkMismatch,
                Some(json!({ "wallet": "mainnet", "daemon": "testnet" })),
            ),
            (
                DaemonFault::Identity(IdentityMismatch::Genesis {
                    ours: digest(3),
                    theirs: digest(4),
                    network: Network::Testnet,
                }),
                C::DaemonChainMismatch,
                Some(json!({
                    "network": "testnet",
                    "wallet_genesis": digest(3).to_string(),
                    "daemon_genesis": digest(4).to_string(),
                })),
            ),
            (DaemonFault::Protocol, C::DaemonProtocolViolation, None),
            (DaemonFault::FeeResponse, C::DaemonFeeResponseInvalid, None),
            (DaemonFault::Internal, C::InternalError, None),
            (DaemonFault::NotPermitted, C::DaemonGrantRefused, None),
            (DaemonFault::PeerCheck, C::DaemonPeerCheckFailed, None),
            (
                DaemonFault::Service(Some("127.0.0.1:11030".parse().unwrap())),
                C::DaemonIsAService,
                Some(json!({ "view": "127.0.0.1:11030" })),
            ),
            (
                DaemonFault::Service(None),
                C::DaemonIsAService,
                Some(json!({ "view": null })),
            ),
        ]
    }

    /// A service at "this computer" is reached over its channel. The view
    /// address stays in `data` and is not a `daemon-address` to set. A
    /// failed peer check is reported as the security failure it is.
    #[test]
    fn a_service_here_names_the_setting_and_a_peer_check_is_a_security_failure() {
        let view = from_daemon_fault(
            DaemonFault::Service(Some("127.0.0.1:11030".parse().unwrap())),
            DAEMON_TEXT,
        );
        assert!(view.message().contains("channel"), "{}", view.message());
        assert!(
            !view.message().contains("daemon-address"),
            "{}",
            view.message()
        );
        let none = from_daemon_fault(DaemonFault::Service(None), DAEMON_TEXT).message();
        assert!(none.contains("rpc-listen"), "{none}");
        assert!(!none.contains("daemon-address"), "{none}");
        let peer = from_daemon_fault(DaemonFault::PeerCheck, DAEMON_TEXT).message();
        assert!(peer.contains("did not connect"), "{peer}");
    }

    /// A daemon fault answers the same code whichever operation met it, and
    /// none of the daemon's text reaches the message.
    #[test]
    fn every_daemon_fault_names_its_remedy_on_every_path() {
        let io = |fault| IoError::Daemon {
            fault,
            detail: DAEMON_TEXT.to_owned(),
        };
        for (fault, code, data) in every_daemon_fault() {
            let paths: [(&str, WalletRpcError); 4] = [
                ("open", OpenError::Io(io(fault)).into()),
                ("refresh", RefreshError::Io(io(fault)).into()),
                ("build", SendError::Io(io(fault)).into()),
                ("storage", from_io_error(&io(fault))),
            ];
            for (path, err) in paths {
                assert_eq!(err.code(), code, "{path}: {fault:?}");
                assert_eq!(err.data(), data, "{path}: {fault:?}");
                let message = err.message();
                assert!(
                    !message.contains("/home/user") && !message.contains("missing field"),
                    "{path}: the daemon's text stays in the log: {message}"
                );
            }
        }
    }

    /// The identity messages name the remedy, not only the disagreement.
    #[test]
    fn a_version_mismatch_says_which_side_to_update() {
        let older: WalletRpcError = from_daemon_fault(wire(0x0003_001d, 0x0003_001c), DAEMON_TEXT);
        assert!(older.message().contains("update the daemon"), "{older}");
        let newer: WalletRpcError = from_daemon_fault(wire(0x0003_001d, 0x0003_001e), DAEMON_TEXT);
        assert!(newer.message().contains("update this wallet"), "{newer}");
        let network = from_daemon_fault(
            DaemonFault::Identity(IdentityMismatch::Network {
                ours: Network::Stagenet,
                theirs: Network::Mainnet,
            }),
            DAEMON_TEXT,
        );
        assert!(
            network
                .message()
                .contains("runs mainnet, but this wallet is for stagenet"),
            "{network}"
        );
    }

    /// SL-D16: a chain with nothing to bond answers one code whose data says
    /// which of three things is missing and the block that ends it; only a
    /// chain whose first shard is still filling names none.
    #[test]
    fn nothing_to_bond_names_its_cause_and_the_block_that_ends_it() {
        let at = shekyl_types::BlockHeight::from_raw(41);
        for (why, cause, height) in [
            (NothingToBond::NoneClosed, "open", None),
            (
                NothingToBond::NoneFinal { final_at: at },
                "unfinal",
                Some(41),
            ),
            (
                NothingToBond::NonePriced { admissible_at: at },
                "unpriced",
                Some(41),
            ),
        ] {
            let err: WalletRpcError = StakeError::NothingToBond(why).into();
            assert_eq!(err.code() as i32, -29550);
            assert_eq!(
                err.data(),
                Some(json!({ "cause": cause, "height": height })),
                "{why}"
            );
        }
    }

    /// A shortfall reads in SKL, the unit the user typed; `data` keeps atomic
    /// units for a program (SL-D10). Red edit: print the raw numbers.
    #[test]
    fn a_stake_that_falls_short_says_so_in_skl() {
        let err: WalletRpcError = StakeError::AmountCannotBond {
            amount: 500_000_000,
            required: 1_600_000_000,
        }
        .into();
        assert!(
            err.message()
                .contains("need 1.600000000 SKL at today's fee, 1.100000000 SKL more"),
            "{err}"
        );
        assert_eq!(
            err.data(),
            Some(json!({ "required": "1600000000", "shortfall": "1100000000" }))
        );
    }

    /// A named shard that is not ready answers the codes `get_shard_view`
    /// gives for it, with the same data; a list no bond could hold is the
    /// caller's to correct (SL-D9).
    #[test]
    fn a_named_shard_that_is_not_ready_is_refused_by_name() {
        let at = shekyl_types::BlockHeight::from_raw;
        let refuse = |why| -> WalletRpcError {
            StakeError::ShardNotReady {
                shard: ShardId::from_raw(7),
                why,
            }
            .into()
        };
        let open = refuse(ShardNotReady::NotClosed);
        assert_eq!(open.code(), WalletRpcErrorCode::ShardStillOpen);
        assert_eq!(
            open.data(),
            Some(json!({ "shard_id": 7, "detail": "shard 7 has not closed yet" }))
        );
        let unfinal = refuse(ShardNotReady::NotFinal {
            closed_at: at(30),
            final_at: at(50),
            as_of: at(40),
        });
        assert_eq!(unfinal.code(), WalletRpcErrorCode::ShardUnfinal);
        let data = unfinal.data().expect("data");
        assert_eq!(
            (
                &data["shard_id"],
                &data["close_height"],
                &data["final_height"],
                &data["current_height"]
            ),
            (&json!(7), &json!(30), &json!(50), &json!(40))
        );
        let twice: WalletRpcError =
            StakeError::InvalidShardChoice(shekyl_engine_core::InvalidShardChoice::Duplicate {
                shard: ShardId::from_raw(7),
            })
            .into();
        assert_eq!(twice.code(), WalletRpcErrorCode::InvalidParams);
        assert!(twice.message().contains("shard 7"), "{twice}");
    }

    /// The fee query keeps its own "no answer" code (`-29102`); every other
    /// daemon fault behind it names its cause, on the send path and on each
    /// staking lane that quotes a fee.
    #[test]
    fn a_failed_fee_query_names_its_cause() {
        use shekyl_engine_core::{CollectUnstakedError, StakeError};
        let wrong_network = DaemonFault::Identity(IdentityMismatch::Network {
            ours: Network::Mainnet,
            theirs: Network::Testnet,
        });
        for (fault, code) in [
            (
                DaemonFault::Unreachable,
                WalletRpcErrorCode::FeeEstimationFailed,
            ),
            (wrong_network, WalletRpcErrorCode::DaemonNetworkMismatch),
            (
                DaemonFault::Protocol,
                WalletRpcErrorCode::DaemonProtocolViolation,
            ),
            (
                DaemonFault::FeeResponse,
                WalletRpcErrorCode::DaemonFeeResponseInvalid,
            ),
        ] {
            let fee = FeeEstimatorError::Daemon(fault);
            let lanes: [(&str, WalletRpcError); 2] = [
                ("send", SendError::Fee(fee).into()),
                (
                    "collect",
                    CollectUnstakedError::Send(SendError::Fee(fee)).into(),
                ),
            ];
            for (lane, err) in lanes {
                assert_eq!(err.code(), code, "{lane}: {fault:?}");
            }
            // First-stake maps inside its handler; its payload is the same
            // typed error the lanes above carry.
            assert!(matches!(
                StakeError::FeeEstimate(fee),
                StakeError::FeeEstimate(FeeEstimatorError::Daemon(f)) if f == fault
            ));
        }
    }

    /// A stake on a wallet that has not synced a block answers the send
    /// path's not-synced code, `-29110`, whose remedy is the same: let the
    /// wallet sync, then retry. Red edit: map `StakeError::NotSynced` to an
    /// internal error, and the stake answers `-32603`.
    #[test]
    fn an_unsynced_stake_answers_the_send_paths_not_synced_code() {
        let send: WalletRpcError = SendError::NotSynced.into();
        for stake in [StakeError::NotSynced, StakeError::BehindTheNode] {
            let stake: WalletRpcError = stake.into();
            assert_eq!(stake.code(), WalletRpcErrorCode::WalletUnsynced);
            assert_eq!(stake.code(), send.code());
        }
    }

    /// Staking records that did not load answer their own code on every
    /// staking path, `-29559`, with the kind of the fault as `data.cause`
    /// and never the fault's detail, which can name a file. Red edit: map
    /// `StakeError::RecordsNotLoaded` to `WalletUnsynced`, and the stake
    /// answers `-29110`.
    #[test]
    fn records_that_did_not_load_answer_their_own_code_and_cause() {
        use shekyl_engine_core::{OpenStakeError, StakeRecordsFault, UnstakeError};
        let detail = "/a/path/to/the.wallet.pending";
        for (fault, cause) in [
            (StakeRecordsFault::Unreadable(detail.into()), "unreadable"),
            (StakeRecordsFault::Disagree(detail.into()), "conflicting"),
        ] {
            let lanes: [(&str, WalletRpcError); 4] = [
                ("stake", StakeError::RecordsNotLoaded(fault.clone()).into()),
                (
                    "the open stake",
                    OpenStakeError::Stake(StakeError::RecordsNotLoaded(fault.clone())).into(),
                ),
                (
                    "unstake",
                    UnstakeError::RecordsNotLoaded(fault.clone()).into(),
                ),
                ("a read", fault.clone().into()),
            ];
            for (lane, err) in lanes {
                assert_eq!(
                    err.code(),
                    WalletRpcErrorCode::StakeRecordsUnusable,
                    "{lane}: {err}"
                );
                assert_eq!(err.code().as_i32(), -29559, "{lane}");
                assert_eq!(
                    err.data(),
                    Some(serde_json::json!({ "cause": cause })),
                    "{lane}"
                );
                assert!(
                    !err.message().contains(detail),
                    "{lane}: the detail stays in the server's log: {}",
                    err.message()
                );
            }
        }
    }

    /// A signer fault answers the same on every path that signs: an internal
    /// one is `-29119` with its keyword, and one the user can act on keeps
    /// its own code. Red edit: map a lane's `Signer` arm to an internal error.
    #[test]
    fn a_signer_fault_answers_the_same_on_every_signing_path() {
        use shekyl_engine_core::{CollectUnstakedError, InternalSignFault};
        let internal = SignFault::Internal(InternalSignFault::MembershipSelfCheck);
        for (fault, code) in [
            (internal, WalletRpcErrorCode::SignerFailed),
            (
                SignFault::PqcLeafMismatch { input: 1 },
                WalletRpcErrorCode::InputUnspendable,
            ),
        ] {
            let lanes: [(&str, WalletRpcError); 2] = [
                ("send", SendError::Sign(fault).into()),
                (
                    "collect",
                    CollectUnstakedError::Send(SendError::Sign(fault)).into(),
                ),
            ];
            for (lane, err) in lanes {
                assert_eq!(err.code(), code, "{lane}: {fault:?}");
                if fault == internal {
                    assert!(
                        matches!(
                            err,
                            WalletRpcError::SignerFailed {
                                fault: crate::wire_words::SignFaultWord::Builder(
                                    crate::wire_words::InternalSignFaultWord::MembershipSelfCheck
                                )
                            }
                        ),
                        "{lane}: {err:?}"
                    );
                }
            }
        }
    }

    /// A curve-tree ingest failure answers "close and reopen" only where a
    /// reopen can help; a daemon's bad data and a bug each keep their own.
    #[test]
    fn a_curve_tree_ingest_failure_names_its_remedy() {
        use CurveTreeIngestFault as F;
        use WalletRpcErrorCode as C;
        for (fault, code) in [
            (F::ActorUnavailable, C::CurveTreeUnavailable),
            (F::ClientPoisoned, C::CurveTreeUnavailable),
            (F::RebuildFailed, C::CurveTreeUnavailable),
            (F::RootMismatch, C::DaemonProtocolViolation),
            (F::BackfillBlockUndecodable, C::DaemonProtocolViolation),
            (F::ChainMoved, C::ChainUnstable),
            (F::OtherChain, C::CurveTreeStoreUnusable),
            (F::ClientRejected, C::InternalError),
            (F::TipHeightOverflow, C::InternalError),
            (F::BackfillHeightOverflow, C::InternalError),
        ] {
            let err: WalletRpcError = RefreshError::CurveTreeIngest { fault }.into();
            assert_eq!(err.code(), code, "{fault:?}");
        }
    }

    /// A tree built on another chain is the store's failure, with the
    /// store's remedy, during a refresh and after a rescan's reset alike: a
    /// finished rescan would meet the same tree.
    #[test]
    fn a_tree_on_another_chain_is_an_unusable_store_before_and_after_a_reset() {
        let fault = || RefreshError::CurveTreeIngest {
            fault: CurveTreeIngestFault::OtherChain,
        };
        for err in [
            WalletRpcError::from(fault()),
            WalletRpcError::from_rescan_failure_after_reset(&fault()),
        ] {
            assert_eq!(err.code(), WalletRpcErrorCode::CurveTreeStoreUnusable);
            assert_eq!(err.data(), Some(json!({ "cause": "other-chain" })));
            let message = err.message();
            assert!(message.contains("another chain"), "{message}");
            assert!(!message.contains("seed"), "{message}");
        }
    }

    /// A chain that kept reorganizing is its own remedy — wait for it to
    /// settle — and after a durable rescan reset it is still "incomplete".
    #[test]
    fn a_reorg_storm_is_not_an_outage() {
        let err: WalletRpcError = RefreshError::ReorgStorm.into();
        assert_eq!(err.code(), WalletRpcErrorCode::ChainUnstable);
        let err = WalletRpcError::from_rescan_failure_after_reset(&RefreshError::ReorgStorm);
        assert_eq!(err.code(), WalletRpcErrorCode::RescanIncomplete);
    }

    #[test]
    fn the_code_table_is_the_contracts() {
        let contract = include_str!("../../../docs/api/wallet_rpc.yaml");
        let schema = contract
            .find("\n    WalletRpcErrorCode:\n")
            .expect("the contract declares WalletRpcErrorCode");
        let after = &contract[schema..];
        let list = after.find("enum:").expect("an enum list") + "enum:".len();
        // Each entry is `- <code>   # <NAME>[ — prose]`: the name is the
        // comment's first word.
        let mut listed = std::collections::BTreeSet::new();
        for line in after[list..].lines().skip(1) {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let Some(rest) = t.strip_prefix("- ") else {
                break;
            };
            let (number, comment) = rest.split_once('#').expect("a named entry");
            let name = comment.split_whitespace().next().expect("a name");
            listed.insert((
                number.trim().parse::<i32>().expect("a numeric code"),
                name.to_owned(),
            ));
        }
        assert!(listed.len() > 50, "the parse found the list: {listed:?}");
        let emitted: std::collections::BTreeSet<(i32, String)> = WalletRpcErrorCode::ALL
            .iter()
            .map(|c| (c.as_i32(), c.name().to_owned()))
            .collect();
        let unlisted: Vec<_> = emitted.difference(&listed).collect();
        let unbacked: Vec<_> = listed.difference(&emitted).collect();
        assert!(
            unlisted.is_empty() && unbacked.is_empty(),
            "emitted but not in the contract: {unlisted:?}; in the contract with no variant: {unbacked:?}"
        );
    }

    /// `-29119`'s `data.fault` is one keyword of a closed set: the builder's
    /// invariants and the wallet-side faults. The contract and the input
    /// grammar list that set; both lists are the two enums' keywords. Bites
    /// when a fault is added, renamed or removed in the code without the
    /// docs, or the docs name a keyword nothing emits.
    #[test]
    fn the_signer_fault_keywords_are_the_documented_set() {
        use crate::wire_words::{InternalSignFaultWord, SignerFaultWord};
        use std::collections::BTreeSet;
        let emitted: BTreeSet<&str> = InternalSignFaultWord::WORDS
            .iter()
            .chain(SignerFaultWord::WORDS)
            .copied()
            .collect();
        assert_eq!(
            emitted.len(),
            InternalSignFaultWord::WORDS.len() + SignerFaultWord::WORDS.len(),
            "no keyword names two faults, so `data.fault` needs no tag"
        );

        fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
            let from = text.find(start).expect(start) + start.len();
            let len = text[from..].find(end).expect(end);
            &text[from..from + len]
        }

        let contract = include_str!("../../../docs/api/wallet_rpc.yaml");
        // The entry wraps across the YAML's description column: one space
        // between words, so a phrase reads whole.
        let entry = between(contract, "-29119 SIGNER_FAILED", "-29120 SAVE_UNWRITABLE")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let builder = between(&entry, "a builder invariant — ", " — or the wallet");
        let wallet = between(&entry, "signing reads — ", ").");
        let listed: BTreeSet<&str> = builder
            .split(',')
            .chain(wallet.split(','))
            .map(str::trim)
            .collect();
        assert_eq!(listed, emitted, "wallet_rpc.yaml's -29119 keywords");

        let grammar = include_str!("../../../docs/design/INPUT_GRAMMAR.md");
        let sentence = between(
            grammar,
            "`-29119 SIGNER_FAILED` gains `data.fault`, one keyword of a closed set:",
            "(the wallet state signing reads",
        );
        let listed: BTreeSet<&str> = sentence.split('`').skip(1).step_by(2).collect();
        assert_eq!(listed, emitted, "INPUT_GRAMMAR.md's -29119 keywords");
    }

    /// A send whose key was not stored names the repair. The file that did
    /// not open is not `-29023`, and a torn write is not an internal fault.
    #[test]
    fn a_send_whose_key_was_not_stored_names_the_repair() {
        use shekyl_engine_core::engine::TxKeyNotStored as N;
        use shekyl_engine_file::tx_key_store::TxKeyStoreError as T;

        let cases = [
            (N::Damaged, "damaged", "did not open"),
            (N::Store(T::Poisoned), "torn", "could not be undone"),
            (N::Store(T::Full), "capped", "as many records"),
            (
                N::Store(T::Randomness(
                    shekyl_crypto_pq::tx_key::RandomnessUnavailable("source".into()),
                )),
                "undrawn",
                "random value",
            ),
            (N::Store(T::HeaderShort), "damaged", "did not open"),
            (N::Store(T::NotAStore), "damaged", "did not open"),
            (N::Store(T::Changed), "damaged", "no longer the file"),
        ];
        for (err, cause, sentence) in cases {
            let mapped = from_unstored_tx_key(&err);
            assert_eq!(mapped.code(), WalletRpcErrorCode::TxKeyUnstored, "{cause}");
            assert_eq!(mapped.data(), Some(json!({ "cause": cause })));
            let message = mapped.message();
            assert!(message.starts_with("nothing was sent"), "{message}");
            assert!(message.contains(sentence), "{message}");
            assert!(!message.contains("another account"), "{message}");
            assert!(!message.contains("fault in the wallet"), "{message}");
        }
    }
}

#[cfg(test)]
#[path = "error_data_keywords.rs"]
mod data_keywords_tests;
