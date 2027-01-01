// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! JSON-RPC 2.0 wire types conforming to `docs/api/wallet_rpc.yaml`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use shekyl_engine_core::{Capability, Network};
use shekyl_rpc_types::Nullable;
use shekyl_wallet_contract::keyword::Open;
use shekyl_wallet_contract::wire_words::{
    ProofDirection, ServingPostureWord, TxKeysStateWord, UnspendableReasonWord,
};
use shekyl_wallet_contract::{
    wire_keywords, wire_names, wire_values, StakingOutcome, StakingOutcomeFunds, StakingRecordKind,
    StakingRecordState,
};

use crate::error::WalletRpcError;

/// Monotonic API contract version. Pre-genesis this stays `1` — incompatible
/// changes are atomic cutovers, not versioned skew (rule 16 user-absent
/// context inversion; `GetVersionResult.api_version` in the OpenAPI spec).
pub const API_VERSION: u32 = 1;

/// Incoming JSON-RPC 2.0 request (validated against the OpenAPI contract).
#[derive(Debug, Clone)]
pub struct JsonRpcRequest {
    /// Must be `"2.0"`.
    pub jsonrpc: String,
    /// Client-supplied id: string or integer only (OpenAPI `oneOf`).
    pub id: Value,
    /// Method name.
    pub method: String,
    /// Per-method params object; `null` when omitted.
    pub params: Value,
}

/// Outgoing JSON-RPC 2.0 response. Exactly one of `result` / `error` is set
/// (JSON-RPC 2.0 §5).
#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: &'static str,
    /// Echo of the request id, or `null` when the request id was absent /
    /// invalid (JSON-RPC 2.0 §5 / §5.1).
    pub id: Value,
    /// Success payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcErrorBody>,
}

/// JSON-RPC `error` object.
#[derive(Debug, Serialize)]
pub struct JsonRpcErrorBody {
    /// Allocated code from `WalletRpcErrorCode`.
    pub code: i32,
    /// Human-readable summary (no secrets / amounts / counterparty addresses).
    pub message: String,
    /// Optional structured detail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcResponse {
    /// Build a success response.
    pub fn success(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Build an error response from a [`WalletRpcError`].
    pub fn from_error(id: Value, err: &WalletRpcError) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcErrorBody {
                code: err.code().as_i32(),
                message: err.message(),
                data: err.data(),
            }),
        }
    }

    /// `-32700` parse error (invalid JSON syntax). Always `id: null`.
    pub fn parse_error() -> Self {
        Self::from_error(Value::Null, &WalletRpcError::ParseError)
    }
}

impl JsonRpcRequest {
    /// Validate a parsed JSON value as a JSON-RPC request.
    ///
    /// On failure returns `(response_id, error)` where `response_id` is the
    /// request's id when it was a valid string/integer, otherwise `null`
    /// (JSON-RPC 2.0 §5.1 — do not echo an invalid id).
    pub fn try_from_value(value: Value) -> Result<Self, (Value, WalletRpcError)> {
        let Value::Object(map) = value else {
            return Err((
                Value::Null,
                WalletRpcError::InvalidRequest("request must be a JSON object".into()),
            ));
        };

        let response_id = extract_valid_id(&map).unwrap_or(Value::Null);

        let jsonrpc = match map.get("jsonrpc") {
            Some(Value::String(s)) if s == "2.0" => s.clone(),
            Some(Value::String(_)) => {
                return Err((
                    response_id,
                    WalletRpcError::InvalidRequest("jsonrpc must be \"2.0\"".into()),
                ));
            }
            Some(_) => {
                return Err((
                    response_id,
                    WalletRpcError::InvalidRequest("jsonrpc must be a string".into()),
                ));
            }
            None => {
                return Err((
                    response_id,
                    WalletRpcError::InvalidRequest("missing jsonrpc".into()),
                ));
            }
        };

        // OpenAPI requires `id`. Absent → invalid request with id:null.
        // Present but wrong type → invalid request with id:null (do not echo).
        let id = match map.get("id") {
            None => {
                return Err((
                    Value::Null,
                    WalletRpcError::InvalidRequest("missing id".into()),
                ));
            }
            Some(v) if is_valid_request_id(v) => v.clone(),
            Some(_) => {
                return Err((
                    Value::Null,
                    WalletRpcError::InvalidRequest("id must be a string or integer".into()),
                ));
            }
        };

        let method = match map.get("method") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            Some(Value::String(_)) => {
                return Err((
                    id,
                    WalletRpcError::InvalidRequest("method must be non-empty".into()),
                ));
            }
            Some(_) => {
                return Err((
                    id,
                    WalletRpcError::InvalidRequest("method must be a string".into()),
                ));
            }
            None => {
                return Err((id, WalletRpcError::InvalidRequest("missing method".into())));
            }
        };

        let params = map.get("params").cloned().unwrap_or(Value::Null);

        Ok(Self {
            jsonrpc,
            id,
            method,
            params,
        })
    }
}

/// OpenAPI / JSON-RPC request `id`: string or integer (not float, bool,
/// null, object, or array).
fn is_valid_request_id(v: &Value) -> bool {
    match v {
        Value::String(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}

fn extract_valid_id(map: &Map<String, Value>) -> Option<Value> {
    map.get("id").filter(|v| is_valid_request_id(v)).cloned()
}

/// `get_version` result (`GetVersionResult` in the OpenAPI spec).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetVersionResult {
    /// `shekyl-wallet-rpc` semver.
    pub version: String,
    /// Monotonic API contract version (see [`API_VERSION`]).
    pub api_version: u32,
}
wire_names!(["version"] struct GetVersionResult { version, api_version });

shekyl_wallet_contract::keyword_set! {
    /// OpenAPI `CapabilityMode`: what an open wallet can do. `full` is the
    /// only capability (rule 23).
    pub enum CapabilityMode {
        /// A wallet that holds its own keys.
        Full = "full",
    }
}

impl From<Capability> for CapabilityMode {
    /// Exhaustive, so a ratified future capability is given its word here.
    fn from(capability: Capability) -> Self {
        match capability {
            Capability::Full => Self::Full,
        }
    }
}

/// `WalletHandle` returned by lifecycle methods that leave a wallet open.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletHandle {
    /// Wallet file stem within the served wallet directory.
    pub name: String,
    /// Capability mode. Always `full` — the only capability (rule 23).
    pub capability: CapabilityMode,
    /// Network (`mainnet` / `testnet` / `stagenet` / `regtest`).
    pub network: Network,
    /// Present when open reconstructed state from `restore_height_hint`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_height_hint: Option<i64>,
}
wire_names!(["wallet"] struct WalletHandle { name, capability, network, restore_height_hint });

/// `create_wallet`'s reply. [`crate::lifecycle::create_wallet_reply`] moves
/// the new seed into [`Self::SEED_KEY`] after encoding this struct, so the
/// words are not a field serde would copy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateWalletResult {
    /// The wallet, now open.
    pub wallet: WalletHandle,
    /// The height its scan starts at.
    pub restore_height: u32,
}

impl CreateWalletResult {
    /// The key the reply function moves the new seed into.
    pub(crate) const SEED_KEY: &'static str = "mnemonic";

    /// Every key that function adds beside the fields serde reads.
    /// One element: the function moves one seed. [`SEED_KEY`](Self::SEED_KEY)
    /// is that element's spelling.
    pub(crate) const ASSEMBLED_KEYS: [&'static str; 1] = [Self::SEED_KEY];
}

wire_names!(["wallet"] struct CreateWalletResult { wallet, restore_height });

/// The reply of `open_wallet` and `restore_wallet`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenWalletResult {
    /// The wallet, now open.
    pub wallet: WalletHandle,
}

wire_names!(["wallet"] struct OpenWalletResult { wallet });

/// `stake`'s reply: the stake is saved and nothing has been sent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StakeResult {
    /// The persona slot the stake is saved for.
    pub slot: u32,
    /// The shards the bond will hold (`MARKET_STAKE_ENTRY.md` SL-D9); empty
    /// for a complete tree.
    pub shard: Vec<u64>,
    /// The saved stake's state, the word `staking_info` reads for it.
    pub state: Open<StakingRecordState>,
}

wire_names!(["stake"] struct StakeResult { slot, shard, state });

/// Atomic-units amount as a decimal string (OpenAPI `AtomicUnits`): the
/// one wire newtype, shared with the desktop wallet's Tauri edge.
pub use shekyl_units::AtomicUnitsString;

/// `get_balance` result.
///
/// As of WI-RPC-5 the staking fields carry the engine's
/// [`shekyl_engine_core::BalanceView`] (see `project::get_balance_result`),
/// projected from the same staking read `get_staked_balance` uses. For a
/// non-staker wallet they are a genuine `"0"` — nothing is staked — never
/// a placeholder.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetBalanceResult {
    /// The balance: `spendable + syncing + incoming`. The only field that
    /// is a sum of others (A17).
    pub balance: AtomicUnitsString,
    /// What a send could use now.
    pub spendable: AtomicUnitsString,
    /// Spendable by the rule and not yet: the wallet is still syncing the
    /// output's membership data, and a send leaves it out (`CA-7`). In the
    /// balance. Always present; `"0"` is a true zero.
    pub syncing: AtomicUnitsString,
    /// Received and not yet spendable, plus in-flight sends' change.
    pub incoming: AtomicUnitsString,
    /// Blocks until the soonest on-chain incoming output is spendable.
    /// **Absent (not `0`)** when no incoming output is on chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incoming_wait: Option<u64>,
    /// Σ (recipients + fee) of the in-flight sends. Beside the balance.
    pub outgoing: AtomicUnitsString,
    /// Money in received-but-unspendable outputs (`TransferState::Unspendable`;
    /// `PL-D3` §6.2): on chain, retained, never spendable by this wallet.
    /// Beside the balance. Always present; `"0"` is a true zero.
    pub unspendable: AtomicUnitsString,
    /// Bond principal under confirmed live bonds PLUS principal committed
    /// by in-flight sealed posts — the sum of `get_staked_balance`'s two
    /// bonded legs (the legs stay separate on that method).
    ///
    /// **Absent (not `"0"`) when the wallet's sealed staking state cannot
    /// be read**: the ledger's legs stay authoritative while the staking
    /// projection degrades, and absence is structurally distinct from a
    /// zero — the engine pin "never render nothing-staked over a bad seal"
    /// holds on the wire. A non-staker's `"0"` is a true zero and is
    /// always present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staked: Option<AtomicUnitsString>,
    /// Emission-reward money received and still unspent in staking-side
    /// outputs — the same quantity as
    /// `get_staked_balance.rewards_received_unspent`; NOT a claim-era
    /// "accrued but unclaimed" entitlement (no such user-visible quantity
    /// exists in the archival design). Absent exactly when `staked` is
    /// (unreadable staking seal — degrade, never a fabricated zero).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimable_rewards: Option<AtomicUnitsString>,
}
wire_names!(["balance"] struct GetBalanceResult {
    balance, spendable, syncing, incoming, incoming_wait, outgoing, unspendable, staked,
    claimable_rewards,
});

/// `get_primary_address` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetPrimaryAddressResult {
    /// Canonical Shekyl address string.
    pub address: String,
}
wire_names!(["wallet"] struct GetPrimaryAddressResult { address });

/// `sign_message` result (PR-SM-2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignMessageResult {
    /// The armored signature: a single-line `shekylmsgsig1.` string,
    /// ~21.7 KB for the ratified SLH-DSA-192s scheme (SM-R-5/R-8).
    pub signature: String,
}
wire_names!(["sign"] struct SignMessageResult { signature });

/// Marker that `verify_message` succeeded. The contract field is
/// `const: true`; this type cannot represent `verified: false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Verified;

impl Serialize for Verified {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(true)
    }
}

impl<'de> Deserialize<'de> for Verified {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = bool::deserialize(deserializer)?;
        if value {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(
                "verify_message is success-only; verified must be true",
            ))
        }
    }
}

/// `verify_message` result (PR-SM-2).
///
/// Success-only by contract: every negative outcome is one of the
/// `-29800`-band error codes (SM-R-6's taxonomy needs four distinct
/// sentences — mismatch, corruption, unknown scheme, unbound address —
/// which a `valid: false` boolean cannot carry). This deliberately
/// diverges from `check_tx_proof`'s `{"valid": false}` shape, which
/// predates that ruling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyMessageResult {
    /// Always `true`: the signature verifies for the address, message,
    /// and network. Present so scripted callers read a self-describing
    /// field rather than inferring success from an empty object.
    pub verified: Verified,
}
wire_names!(["verify"] struct VerifyMessageResult { verified });

/// `get_height` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetHeightResult {
    /// Blocks the wallet has scanned through, counted like `daemon_height`:
    /// `0` before the first scan, and equal to `daemon_height` once synced
    /// (always available — read from local state).
    pub wallet_height: i64,
    /// Daemon chain height (its block count), or `null` when the daemon is unreachable. The
    /// wallet height is still returned in that case so an offline/​syncing
    /// node does not hide the wallet's own status.
    pub daemon_height: Option<i64>,
}
wire_names!(["wallet"] struct GetHeightResult { wallet_height, daemon_height });

/// Transfer direction (OpenAPI `Transfer.direction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransferDirection {
    /// Received output (ledger / scan-derived row).
    Incoming,
    /// Sent transfer (send-journal row; SJ-DQ-7 / PR-SJ-2).
    Outgoing,
}

/// Transfer confirmation state (OpenAPI `Transfer.state`). Owned by the
/// contract crate, beside the journal → wire projection and the error that
/// carries it.
pub use shekyl_wallet_contract::TransferState;

/// Receive-attribution kind for INCOMING transfer rows (FA-8 / WI-RPC-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiveAttributionKind {
    /// No cooperative label echo.
    Unattributed,
    /// Matched a payment-request rid exactly.
    Matched,
    /// Label echoed but no unambiguous request match.
    LabelUnknown,
    /// User manually linked the transfer to a request.
    ManualMatch,
    /// User flagged the receive as disputed.
    Disputed,
}

/// Client-facing attribution projection (OpenAPI `ReceiveAttribution`).
///
/// Never carries cleartext request labels — those stay on
/// `list_payment_requests`. `request_id` is the decimal rid when known.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiveAttributionView {
    /// Attribution kind.
    pub kind: ReceiveAttributionKind,
    /// Decimal payment-request id when `matched` / `manual-match`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// 64-char lowercase hex of the echoed label hash when `label-unknown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub echoed_label_hash: Option<String>,
    /// Why the payment is disputed, when `disputed`: `wrong-label`,
    /// `wrong-amount` or `other`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispute_reason: Option<DisputeReasonWord>,
}
wire_names!(["tx"] struct ReceiveAttributionView {
    kind, request_id, echoed_label_hash, dispute_reason,
});

shekyl_wallet_contract::keyword_set! {
    /// Why a receive is disputed (`attribution.dispute_reason`).
    pub enum DisputeReasonWord {
        /// The label the payer echoed is not the request's.
        WrongLabel = "wrong-label",
        /// The amount is not the request's.
        WrongAmount = "wrong-amount",
        /// Another reason, which the owner wrote down; the wire carries
        /// only that there is one.
        Other = "other",
    }
}

/// Optional `get_transfers` filter on receive attribution (WI-RPC-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiveAttributionFilter {
    /// `ReceiveAttribution::Unattributed` only.
    Unattributed,
    /// Any `Matched(...)` row.
    Matched,
    /// `LabelUnknown { .. }`.
    LabelUnknown,
    /// `ManualMatch(...)`.
    ManualMatch,
    /// `Disputed { .. }`.
    Disputed,
}

/// Client-facing transfer projection (OpenAPI `Transfer`).
///
/// Accounting facts only — no key material, offsets, or commitments.
/// INCOMING rows project scan ledger outputs; OUTGOING rows project
/// send-journal records (SJ-DQ-7).
///
/// One transaction can produce several rows: its receive-side outputs
/// (including the change output of the wallet's own send) each project
/// an INCOMING row, and its journal record projects an OUTGOING row.
/// So [`Self::tx_hash`] is **not** unique across the result set —
/// [`Self::id`] is the unique key, and a client grouping history by
/// transaction must expect both directions under one hash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferView {
    /// Stable per-wallet id: `{tx_hash_hex}:{internal_output_index}` for
    /// INCOMING; bare `{tx_hash_hex}` for OUTGOING journal rows (SJ-DQ-7).
    pub id: String,
    /// Incoming / outgoing.
    pub direction: TransferDirection,
    /// Transaction hash (lowercase hex).
    pub tx_hash: String,
    /// Output amount.
    pub amount: AtomicUnitsString,
    /// Fee when known; `"0"` for receive-side ledger rows.
    pub fee: AtomicUnitsString,
    /// Inclusion height — the height the transaction was mined at.
    ///
    /// Absent exactly when the wallet has not seen the transaction on
    /// chain: an outgoing row in `pending`, `failed`, `dropped`,
    /// `abandoned` or `unwatched`. The wallet knows the height it
    /// dispatched at, but that is not an inclusion height and emitting it
    /// here would render a plausible block number beside a send the wallet
    /// never saw mined (rule 82). INCOMING rows are always mined, so the
    /// field is always present for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<i64>,
    /// Confirmation / spend / failure state.
    pub state: TransferState,
    /// Height at which the output was spent, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spent_height: Option<i64>,
    /// Why the output is `unspendable` (present exactly when `state` is
    /// `unspendable`). Solo: `pqc-leaf-mismatch` — the published leaf entry
    /// is not this wallet's derivation; `pqc-leaf-entry-absent` — the
    /// transaction carries no leaf entry for the output. Multisig:
    /// `multisig-entry-absent`, `multisig-group-size`,
    /// `multisig-hashes-undecryptable`, `multisig-member-decap`,
    /// `multisig-member-key-hash`, `multisig-duplicate-key-hash`,
    /// `multisig-leaf-mismatch` — the check of that name failed, and the
    /// output can never be spent from this wallet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unspendable_reason: Option<UnspendableReasonWord>,
    /// Receive attribution (WI-RPC-4).
    ///
    /// Present on INCOMING rows only. Receive attribution answers "which
    /// payment request did this arrive against", which has no meaning for
    /// a row the wallet sent, so an OUTGOING row omits the field rather
    /// than carrying an invented `unattributed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution: Option<ReceiveAttributionView>,
    /// User-authored note for this transaction (SJ-DQ-7), set via
    /// `set_tx_note`.
    ///
    /// Keyed by the bare txid, so it annotates the transaction rather than
    /// one output row: both directions of a self-send surface the same
    /// note. Absent when no note is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}
wire_names!(["tx"] struct TransferView {
    id, direction, tx_hash, amount, fee, block_height, state, spent_height, unspendable_reason,
    attribution, note,
});

/// `get_wallet_info` result — one-round-trip aggregate of live read surfaces
/// (WI-RPC-4). CLI `engine_info` projects this.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetWalletInfoResult {
    /// Wallet file stem within the served wallet directory.
    pub name: String,
    /// Capability mode. Always `full` — the only capability (rule 23).
    pub capability: CapabilityMode,
    /// Network (`mainnet` / `testnet` / `stagenet` / `regtest`).
    pub network: Network,
    /// Primary address.
    pub address: String,
    /// Wallet synced height, counted like `daemon_height` (as `get_height`).
    pub wallet_height: i64,
    /// Daemon height (its block count), or `null` when unreachable.
    pub daemon_height: Option<i64>,
    /// Scan floor (`restore_from_height`) for this wallet.
    pub restore_height: i64,
    /// Balance projection (same shape as `get_balance`).
    pub balance: GetBalanceResult,
    /// Staking read projection (same shape as `staking_info`). **Absent
    /// when the wallet's sealed staking state cannot be read** — the
    /// liquid identity/height/balance fields stay served (degrade, never
    /// a whole-surface `-32603` and never zeros over a bad seal); absent
    /// together with `balance.staked` / `balance.claimable_rewards`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staking: Option<StakingInfoResult>,
    /// The transaction-key store: its state, and how many of the wallet's
    /// sends it cannot prove (IG-Q143).
    pub tx_keys: TxKeysInfo,
}
wire_names!(["wallet"] struct GetWalletInfoResult {
    name, capability, network, address, wallet_height, daemon_height, restore_height, balance,
    staking, tx_keys,
});

/// `get_wallet_info`'s `tx_keys`: the store of the keys of the transactions
/// the wallet sent, beside the wallet in `.wallet.txkeys` (IG-Q143).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxKeysInfo {
    /// `present`, `missing` or `damaged`.
    pub state: TxKeysStateWord,
    /// How many of the wallet's own sends have no key the wallet can read:
    /// the payments it cannot prove.
    pub unprovable_count: u64,
}
wire_names!(["tx keys"] struct TxKeysInfo { state, unprovable_count });

/// `get_transfers` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetTransfersResult {
    /// Matching transfers.
    pub transfers: Vec<TransferView>,
}
wire_names!(["tx"] struct GetTransfersResult { transfers });

/// `get_transfer_by_id` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetTransferByIdResult {
    /// The matching transfer.
    pub transfer: TransferView,
}
wire_names!(["tx"] struct GetTransferByIdResult { transfer });

/// `refresh` result (OpenAPI `RefreshResult`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshResult {
    /// Heights scanned this call.
    pub blocks_processed: i64,
    /// Detected transfers ingested this call.
    pub transfers_detected: i64,
    /// Wallet synced height after the refresh, counted as `get_height`'s
    /// `wallet_height`.
    pub synced_height: i64,
    /// Present iff a reorg was detected and rewound this refresh.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reorg_fork_height: Option<i64>,
}
wire_names!(["wallet"] struct RefreshResult {
    blocks_processed, transfers_detected, synced_height, reorg_fork_height,
});

/// `rescan_blockchain` result (OpenAPI `RescanBlockchainResult`).
///
/// Same counters as [`RefreshResult`] but **without** `reorg_fork_height` —
/// a full rescan rebuilds from the wallet's scan floor rather than rewinding
/// a fork tip, so there is no fork to report.
///
/// Deliberately a distinct type rather than a reuse of [`RefreshResult`]
/// (whose `reorg_fork_height` is `skip_serializing_if`, so today the two
/// serialize identically). The contract declares two schemas; mirroring them
/// one-to-one is what keeps a future change to one from silently rewriting
/// the other's wire shape.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RescanBlockchainResult {
    /// Heights scanned this call.
    pub blocks_processed: i64,
    /// Detected transfers ingested this call.
    pub transfers_detected: i64,
    /// Wallet synced height after the rescan, counted as `get_height`'s
    /// `wallet_height`.
    pub synced_height: i64,
}
wire_names!(["wallet"] struct RescanBlockchainResult {
    blocks_processed, transfers_detected, synced_height,
});

/// `build_pending_tx` result (OpenAPI `BuildPendingTxResult`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildPendingTxResult {
    /// Opaque reservation handle (`ReservationId::raw` decimal string).
    pub pending_tx_id: String,
    /// Engine synced height at build time.
    pub built_at_height: i64,
    /// Tip hash at build height (lowercase hex).
    pub built_at_tip_hash: String,
    /// Fee in atomic units.
    pub fee: AtomicUnitsString,
    /// CT-5d content generation; pass back as `seen_gen` on submit.
    pub content_gen: i64,
}
wire_names!(["tx"] struct BuildPendingTxResult {
    pending_tx_id, built_at_height, built_at_tip_hash, fee, content_gen,
});

/// Success verdict projection for `submit_pending_tx` — the client image
/// of the Engine's [`shekyl_engine_core::SubmitOutcome`], 1:1 with the
/// wire `SubmitVerdict` success arms (`DAEMON_SUBMIT_VERDICT.md` §2.1;
/// projected by `project::submit_pending_tx_result`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SubmitVerdictView {
    /// Fresh accept / broadcast success.
    Accepted,
    /// Already in the mempool: an earlier submit of these bytes reached
    /// the network (e.g. a retry after a transport-ambiguous attempt).
    AlreadyInPool,
    /// Already confirmed on chain per the daemon's claim;
    /// `confirmed_height` carries the claimed height (display metadata —
    /// refresh remains the settlement authority).
    AlreadyInChain,
    /// Delivered, verdict pending: the daemon holds the bytes and has not
    /// judged them yet (it is behind the chain, or busy). The send is held
    /// as an accepted one is, and the wallet collects the verdict by
    /// offering the same bytes again.
    Queued,
}

/// `submit_pending_tx` result, and `tx_resend`'s.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubmitPendingTxResult {
    /// Transaction hash (lowercase hex).
    pub tx_hash: String,
    /// `false` when the bytes left and the verdict stands, but saving what
    /// the verdict changed failed (A19). The send is not undone; the
    /// next successful save writes it, and until then a restart lists the
    /// send under `tx_alarm`. The cause is in the wallet's log.
    pub verdict_saved: bool,
    /// Success verdict.
    pub verdict: SubmitVerdictView,
    /// Present iff verdict is `already-in-chain`: the daemon-claimed
    /// confirming height (untrusted display metadata,
    /// `DAEMON_SUBMIT_VERDICT.md` §7.2 — never settlement truth). The
    /// field exists only on this result type — no refresh-populated
    /// view shares it, structurally.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed_height: Option<i64>,
}
wire_names!(["tx"] struct SubmitPendingTxResult {
    tx_hash, verdict_saved, verdict, confirmed_height,
});

/// Why a held send needs the user's decision (`tx_alarm`; A19,
/// `DAEMON_SUBMIT_VERDICT.md` §5.3 rung 2). Keywords per IG-Q86.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TxAlarmCause {
    /// Sent before this session (a restart crossed the verdict).
    /// Resending — perhaps to a different daemon — is the user's
    /// decision, never the wallet's own.
    EarlierSession,
    /// The daemon holds the transaction past its own publication budget.
    Overdue,
    /// Pool-resident, and the daemon has no record of publishing it.
    Untracked,
    /// Published, and not mined within the fee ladder's lookback.
    PublishedPastLookback,
    /// The daemon has no peers: it cannot relay.
    Peerless,
    /// The daemon was started offline: it relays nothing.
    Offline,
    /// The daemon refused the bytes for a stale reference: they cannot be
    /// offered again as they are. Rebuilding is the user's decision.
    ReferenceStale,
    /// The send's record holds no bytes to resend.
    BytesMissing,
}

/// One held send that needs the user's decision (`tx_alarm`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxAlarmView {
    /// The send's transaction id (lowercase hex).
    pub id: String,
    /// Why it needs a decision.
    pub alarm: TxAlarmCause,
    /// The wallet's synced height when the send left.
    pub sent_height: i64,
}
wire_names!(["tx"] struct TxAlarmView { id, alarm, sent_height });

/// What the reconcile found wrong with a shard the bond owes (`shard_alarm`,
/// `WSS-Q17`). Keywords per IG-Q86.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShardAlarmCauseView {
    /// The body store does not hold it.
    Missing,
    /// The body store holds it, and its body does not verify.
    Corrupt,
}

/// What the refill an alarm started did (`shard_alarm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShardRefillView {
    /// Not finished yet.
    Pending,
    /// Refilled from the node, or found held by a later pass; held and
    /// verified.
    Refilled,
    /// The node had discarded the shard and no bonded persona holds it, so
    /// its handoff has nobody to fetch it from (`shard.unheld`). Not
    /// retried until someone holds it.
    Unheld,
    /// Failed for another reason; the next pass retries.
    Failed,
}

/// One shard the bond owes that needs the operator (`shard_alarm`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardAlarmView {
    /// The shard's id.
    pub shard: u64,
    /// What was wrong.
    pub alarm: ShardAlarmCauseView,
    /// What the refill did about it.
    pub refill: ShardRefillView,
}
wire_names!(["shard"] struct ShardAlarmView { shard, alarm, refill });

/// The last check of the body store that completed this session
/// (`shard_alarm`): every shard the bond owed, read and verified.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardCheckView {
    /// The chain height the check ran at.
    pub height: u64,
    /// How many shards the bond owed, every one of them read.
    pub shards: u64,
}
wire_names!(["shard"] struct ShardCheckView { height, shards });

/// `shard_alarm` result (`WSS-Q17`): the last completed check and the
/// session's alarms. An empty `alarms` says nothing on its own; `last_check`
/// says whether a check has completed and when.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardAlarmResult {
    /// Absent until a check completes this session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check: Option<ShardCheckView>,
    /// The alarms, ascending by shard.
    pub alarms: Vec<ShardAlarmView>,
}
wire_names!(["shard"] struct ShardAlarmResult { last_check, alarms });

/// `wallet_alarm`'s types live in the contract, which builds them for
/// every reader of the board (`shekyl_wallet_contract::wallet_alarm`).
pub use shekyl_wallet_contract::wallet_alarm::{
    AlarmConditionView, AlarmIncidentView, AlarmOutstandingView, AlarmRowView, AlarmView,
    ArmingView, DisarmedReasonView, ServeHoldCauseView, ServeSocketCauseView, TransportCauseView,
    WalletAlarmAcknowledgeParams, WalletAlarmAcknowledgeResult, WalletAlarmResult,
};

/// `discard_pending_tx` result (empty object).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DiscardPendingTxResult {}
wire_names!(["tx"] struct DiscardPendingTxResult {});

/// `abandon_tx` result (PR-SJ-3): the row's resulting state — always
/// `abandoned` on success (fresh abandon and idempotent re-abandon
/// answer identically, SJ-DQ-8).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AbandonTxResult {
    /// Resulting journal state, in `get_transfers` vocabulary.
    pub state: TransferState,
}
wire_names!(["tx"] struct AbandonTxResult { state });

/// `set_tx_note` result (SJ-DQ-7): the note as stored after the write.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetTxNoteResult {
    /// The transaction the note is attached to (lowercase hex).
    pub tx_hash: String,
    /// The note as stored after the write. **Omitted** (not serialized as
    /// JSON `null`) when the note was cleared — an empty input removes the
    /// entry rather than storing `""`, matching the OpenAPI shape and the
    /// `skip_serializing_if` on `TransferView.note`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}
wire_names!(["tx"] struct SetTxNoteResult { tx_hash, note });

/// `get_tx_note` result (SJ-DQ-7): the note currently stored for a txid.
///
/// Deliberately the same shape as [`SetTxNoteResult`] — a read-back answers
/// in the vocabulary the write echoed, so a client can compare them directly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetTxNoteResult {
    /// The transaction queried (lowercase hex).
    pub tx_hash: String,
    /// The stored note. **Omitted** (not serialized as JSON `null`) when
    /// there is none — which is also the answer for a txid the wallet has
    /// never seen; a note carries no existence claim about the transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}
wire_names!(["tx"] struct GetTxNoteResult { tx_hash, note });

/// Payment-request lifecycle state (WI-RPC-1 receiving).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PaymentRequestStateView {
    /// Awaiting a matching incoming payment.
    Pending,
    /// Matched to an incoming transfer.
    Matched,
    /// Expiry height passed without a match.
    Expired,
    /// Cancelled by the user.
    Cancelled,
}

/// One payment request (WI-RPC-1 receiving; bookkeeping facts only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaymentRequestView {
    /// Opaque request id (`rid`; non-zero u48, decimal string).
    pub id: String,
    /// Merchant-local label (may be empty).
    pub label: String,
    /// Requested amount.
    pub amount: AtomicUnitsString,
    /// Wall-clock Unix seconds at creation (UTC).
    pub created_at: i64,
    /// Absolute expiry as Unix seconds (UTC), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry: Option<i64>,
    /// Lifecycle state.
    pub state: PaymentRequestStateView,
    /// Matching transaction hash (lowercase hex), when matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_tx_hash: Option<String>,
    /// Output index within the matching transaction, when matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_output_index: Option<i64>,
}
wire_names!(["request"] struct PaymentRequestView {
    id, label, amount, created_at, expiry, state, matched_tx_hash, matched_output_index,
});

/// `create_payment_request` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreatePaymentRequestResult {
    /// Opaque request id (`rid`, decimal string).
    pub id: String,
    /// `shekyl:` URI carrying the wallet's primary address and this `rid`
    /// (composed from the stored request, so the two cannot drift).
    pub uri: String,
}
wire_names!(["request"] struct CreatePaymentRequestResult { id, uri });

/// `list_payment_requests` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListPaymentRequestsResult {
    /// Matching requests, in creation order.
    pub payment_requests: Vec<PaymentRequestView>,
}
wire_names!(["request"] struct ListPaymentRequestsResult { payment_requests });

/// `make_uri` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MakeUriResult {
    /// The composed `shekyl:` payment URI.
    pub uri: String,
}
wire_names!(["uri"] struct MakeUriResult { uri });

/// `parse_uri` result (the parsed query components; address format is not
/// validated at parse time, mirroring `shekyl_address::parse_payment_uri`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParseUriResult {
    /// Address string from the URI path.
    pub address: String,
    /// `amount` query parameter, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<AtomicUnitsString>,
    /// `label` query parameter, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `rid` query parameter (decimal string), if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rid: Option<String>,
    /// `expiry` query parameter (Unix seconds, UTC), if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry: Option<i64>,
}
wire_names!(["uri"] struct ParseUriResult { address, amount, label, rid, expiry });

/// `estimate_tx_size_and_weight` result (WI-RPC-1 fees).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EstimateTxSizeAndWeightResult {
    /// Serialized transaction size in bytes.
    pub size: i64,
    /// Fee weight in bytes (`size` + Bp+ verification clawback; equals
    /// `Transaction::weight()`).
    pub weight: i64,
    /// Curve-tree depth the FCMP++ proof-size term was evaluated at.
    pub tree_depth: i64,
}
wire_names!(["tx"] struct EstimateTxSizeAndWeightResult { size, weight, tree_depth });

/// `get_default_fee_priority` result (WI-RPC-1 fees).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetDefaultFeePriorityResult {
    /// Converged fee at the economy rung for the given shape.
    pub economy: AtomicUnitsString,
    /// Converged fee at the standard rung.
    pub standard: AtomicUnitsString,
    /// Converged fee at the high rung.
    pub high: AtomicUnitsString,
    /// Curve-tree depth the quotes were evaluated at.
    pub tree_depth: i64,
}
wire_names!(["fee"] struct GetDefaultFeePriorityResult { economy, standard, high, tree_depth });

/// Staked-balance breakdown (WI-RPC-1 staking; fields never conflated).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetStakedBalanceResult {
    /// Bond principal locked under confirmed live bonds.
    pub bonded_principal_confirmed: AtomicUnitsString,
    /// Bond principal committed by in-flight (sealed, unconfirmed) posts.
    pub bonded_principal_pending: AtomicUnitsString,
    /// Emission-reward money received and still unspent in staking-side
    /// outputs. Not "accrued but unclaimed" — that is a separate surface.
    pub rewards_received_unspent: AtomicUnitsString,
}
wire_names!(["stake balance"] struct GetStakedBalanceResult {
    bonded_principal_confirmed, bonded_principal_pending, rewards_received_unspent,
});

/// One staked (unspent staking-side) output (WI-RPC-1 staking).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StakedOutputView {
    /// Global (chain-wide) output index, decimal string.
    pub gindex: String,
    /// Recovered cleartext amount.
    pub amount: AtomicUnitsString,
    /// Owning persona slot ordinal.
    pub p_slot: i64,
    /// Height at which the output becomes spendable.
    pub unlock_height: i64,
    /// Whether the output is finality-confirmed (always `true` at V3.0: the
    /// staking scan records outputs only behind the finality horizon).
    pub confirmed: bool,
}
wire_names!(["stake"] struct StakedOutputView { gindex, amount, p_slot, unlock_height, confirmed });

/// `get_staked_outputs` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetStakedOutputsResult {
    /// Unspent staking-side outputs, in scan order.
    pub staked_outputs: Vec<StakedOutputView>,
}
wire_names!(["stake"] struct GetStakedOutputsResult { staked_outputs });

/// `staking_info` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StakingInfoResult {
    /// Whether staking is enabled for this wallet.
    pub staking_enabled: bool,
    /// The staked-balance breakdown.
    pub balance: GetStakedBalanceResult,
    /// Count of unspent staking-side outputs.
    pub staked_output_count: i64,
    /// The first height the staking scan has not yet covered (its sealed
    /// frontier, exclusive); `null` when the wallet has never scanned as a
    /// staker. Required: "never scanned" is an answer (rule 43).
    pub pscan_synced_height: Nullable<i64>,
    /// `true` when this session's scan recovered a staked slot that becomes
    /// operational at the next wallet open — close and reopen the wallet to
    /// finish staking recovery. `false` in the steady state. Required.
    pub recovery_pending_reopen: bool,
    /// Every staking record still in flight (WR-Q1). Empty means none.
    pub in_flight: Vec<InFlightEntry>,
    /// The last ending per kind of staking action (WR-Q2). Empty means none.
    pub outcomes: Vec<StakingOutcomeEntry>,
    /// What the serving host is currently obligated to serve
    /// (`"market"` / `"support-complete-tree"`), or `null` when no host
    /// is running — see the contract's `StakingInfoResult.posture`.
    /// Required: "no host" is an answer (rule 43).
    ///
    /// `null` for a bonded wallet is a legitimate reading, not a gap: the
    /// field reports the live serving truth, and a host inside its launch
    /// standoff is not yet serving anything.
    pub posture: Nullable<Open<ServingPostureWord>>,
    /// Serving-runtime threads currently at normal priority because the OS
    /// refused to lower them (`SH-3`: serving runs below the daemon's
    /// priority by default). It reports the result of that call for the
    /// threads that are still running, and nothing more. A thread that
    /// has exited leaves the count, including a blocking thread the
    /// runtime retires after it has been idle. Absent when no serving
    /// lifecycle is parked. `0` is the steady reading: every serving
    /// thread that is running was lowered. Blocking threads start only
    /// when a connection needs one, so zero does not claim every thread
    /// that will ever exist. A positive count means that many threads
    /// run at normal priority, serving continues, and the wallet logged
    /// one warning naming the cause. It does not say whether the daemon
    /// received more CPU (`ARCHIVAL_CHALLENGE_MECHANISM.md` §9.8).
    /// Required, and `null` when no serving process is running (rule 43).
    pub serving_priority_not_lowered: Nullable<u32>,
}
wire_names!(["stake"] struct StakingInfoResult {
    staking_enabled, balance, staked_output_count, pscan_synced_height, recovery_pending_reopen,
    in_flight, outcomes, posture, serving_priority_not_lowered,
});

/// `staking_info` result: the staking block `get_wallet_info` also carries,
/// and the detailed level only this read shows (`STAKING_SERVICE.md`
/// STS-Q8).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StakingInfoDetailResult {
    /// The staking block, the same one `get_wallet_info.staking` carries.
    #[serde(flatten)]
    pub staking: StakingInfoResult,
    /// What only the detailed level shows.
    #[serde(flatten)]
    pub detail: StakingDetail,
}
wire_names!(struct StakingInfoDetailResult flat { staking, detail });

/// The detailed level of the staking status read (STS-Q8). Not on
/// `get_wallet_info`: the serving endpoint's cut totals are shown here and
/// nowhere else, and nothing logs them when they move
/// (`REQUESTER_PROGRESS.md` §3.6, invariant 5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StakingDetail {
    /// The serving endpoint's three cut totals for the host that is up, or
    /// `null` when no host is up. Required: "no host" is an answer (rule
    /// 43). Zero is a reading.
    pub serving_cuts: Nullable<ServingCutsView>,
}
wire_names!(["stake"] struct StakingDetail { serving_cuts });

/// The serving endpoint's three cut totals since its host started.
/// Aggregate and monotone; a connection is counted in one of them only. They name no
/// peer, shard or time, and they raise no alarm: a requester that stops
/// reading moves them as surely as a slow circuit.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServingCutsView {
    /// Connections ended because the holder's socket accepted none of the
    /// response for the pause limit.
    pub pause: u64,
    /// Connections ended because, after the start allowance, the bytes the
    /// holder's socket accepted fell behind the pace that finishes the
    /// response in time.
    pub slow: u64,
    /// Connections ended because the response was not finished within 600
    /// seconds.
    pub overrun: u64,
}
wire_names!(["stake serving cuts"] struct ServingCutsView { pause, slow, overrun });

/// One `staking_info.in_flight` entry (WR-Q1). `kind` and `state` are open
/// strings: a reader renders an unknown value as-is (the `posture`
/// precedent). Nothing that identifies the staking identity behind the
/// record, its funds or its timing beyond the heights below is carried
/// (WR-Q5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InFlightEntry {
    /// `stake`, `claim`, `drain` or `exit`.
    pub kind: Open<StakingRecordKind>,
    /// `pending`, `dispatched`, `refused`, `expired` or `held`.
    pub state: Open<StakingRecordState>,
    /// The tip height the record was first offered to the node at; `null`
    /// when it was never offered.
    pub dispatched_at_height: Nullable<i64>,
    /// Times it was offered to the node, the first included; `0` when never
    /// offered.
    pub attempts: u32,
    /// For `refused` and `expired`: the end date, after which the
    /// transaction can never be mined. What the record holds (`reserved`)
    /// returns once `pscan_synced_height` is greater than it. `null` in the other states,
    /// where no return is expected.
    pub funds_return_at: Nullable<i64>,
    /// What the record still holds (WR-Q6): the amounts of its reserved
    /// inputs that are still unspent, `"0"` when nothing is held. `null`
    /// when the staking scan has not run yet, so what is held cannot be
    /// read.
    pub reserved: Nullable<AtomicUnitsString>,
    /// What a node said, whenever one refused the record (`refused`, and
    /// `expired` after a refusal), and for `held` why the stake is kept, as a
    /// user sentence. `null` otherwise.
    pub reason: Nullable<String>,
}
wire_names!(["stake"] struct InFlightEntry {
    kind, state, dispatched_at_height, attempts, funds_return_at, reserved, reason,
});

/// One `staking_info.outcomes` entry (WR-Q2): how a record ended. Open
/// strings, as [`InFlightEntry`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StakingOutcomeEntry {
    /// `stake`, `claim`, `drain` or `exit`.
    pub kind: Open<StakingRecordKind>,
    /// How it ended: `rejected`, `expired`, `ended-unconfirmed`,
    /// `spent-elsewhere`, and the planned stake's endings.
    pub outcome: Open<StakingOutcome>,
    /// A user sentence; never an enum name.
    pub reason: String,
    /// The tip height when the ending was written.
    pub at_height: i64,
    /// `returned`, or `none-held` when the record held no funds.
    pub funds: Open<StakingOutcomeFunds>,
}
wire_names!(["stake"] struct StakingOutcomeEntry { kind, outcome, reason, at_height, funds });

/// `acknowledge_staking_outcome` params (WR-Q2, ruled 2026-10-17): clear
/// every ending of `kind`, for every staking identity the wallet holds,
/// written at or below `through_height`. Nothing names an identity, slot or
/// record (WR-Q5): a request carrying anything else is refused.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeStakingOutcomeParams {
    /// Which kind of ending to clear: `staking_info`'s own kinds. Closed:
    /// an unknown kind in a request is an error, not something to ignore.
    pub kind: StakingRecordKind,
    /// The newest `at_height` the owner was shown, so an ending written
    /// after it is never cleared unseen.
    pub through_height: u64,
}
wire_names!(["stake"] struct AcknowledgeStakingOutcomeParams { kind, through_height });

/// `acknowledge_staking_outcome` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcknowledgeStakingOutcomeResult {
    /// How many endings were cleared; `0` when there were none, so a
    /// repeated acknowledgement is harmless.
    pub cleared: u64,
}
wire_names!(["stake"] struct AcknowledgeStakingOutcomeResult { cleared });

/// A stopped persona (`unstake`, verdict `stopped`). A plain struct so
/// `onion_down` is a name serde reads; the result enum flattens it beside
/// `verdict`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnstakeStopped {
    /// Whether its onion was seen taken down before the reply. `false`
    /// means the host did not report down in time; it is not served at
    /// the next open either way.
    pub onion_down: bool,
}
wire_names!(["stake"] struct UnstakeStopped { onion_down });

/// `unstake` result: the persona was stopped, or a stake that was still a
/// plan was withdrawn (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3 as ruled
/// 2026-11-26). Neither sends a transaction: a stopped persona's exit is sent
/// by the wallet on its own once consensus admits it
/// (`SINGLE_STAKE_ENTRY.md` SV-Q5). Internally tagged on `verdict`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "verdict", rename_all = "kebab-case")]
pub enum UnstakeResult {
    /// The persona was stopped: its stop is saved and it is not served
    /// again. Its exit follows once its cooldown ends and its slashes are
    /// settled; collect the released collateral with `collect_unstaked`.
    Stopped(UnstakeStopped),
    /// The stake was still a plan and was withdrawn. Nothing was sent; its
    /// funds return to this wallet.
    Withdrawn,
}
wire_names!(["stake"] enum UnstakeResult tag "verdict" {
    Stopped(stopped),
    Withdrawn,
} witness {
    Self::Stopped(UnstakeStopped { onion_down: false }),
    Self::Withdrawn,
});

/// One pass of `collect_unstaked`, as its `swept` and `queued` arms carry it:
/// the drain of one slot's exit keys. [`Self::another_pool_remains`] is the
/// completion fact.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SweepPassView {
    /// The pass's transaction hash (lowercase hex).
    pub tx_hash: String,
    /// What this pass pays the wallet's own address: everything this sweep
    /// could spend, less the fee.
    pub swept: AtomicUnitsString,
    /// Whether anything is left to collect: another slot's exit keys, or
    /// this slot's outputs the sweep did not take (still maturing, waiting
    /// on the tree, in an earlier send, past the input limit, or too small
    /// to move).
    /// `false` means the collection is complete; `true` means call
    /// `collect_unstaked` again later.
    pub another_pool_remains: bool,
}
wire_names!(["stake"] struct SweepPassView {
    tx_hash, swept, another_pool_remains,
});

/// `collect_unstaked` result (PR-C). Internally tagged to match
/// [`shekyl_engine_core::CollectOutcome`]: the `swept` and `queued` arms
/// *require* `tx_hash`, `swept` and `another_pool_remains`. A pass spends
/// every output the slot's exit keys can spend, so there is no residue
/// field. Omitting `another_pool_remains` would let one slot's collection
/// read as the whole collection being done.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum CollectUnstakedResult {
    /// The drain was sent: the daemon admitted it, or already had it.
    Swept(SweepPassView),
    /// The drain was delivered, and the daemon has not judged it yet. The
    /// wallet offers the same bytes again until it has.
    Queued(SweepPassView),
    /// The exit keys were paid and every output on them is spent:
    /// collection is complete.
    NothingLeft,
}
/// A pass with nothing in it. The tag witness encodes it; the server never sends it.
fn witness_pass() -> SweepPassView {
    SweepPassView {
        tx_hash: String::new(),
        swept: shekyl_units::AtomicUnits::from_raw(0).into(),
        another_pool_remains: false,
    }
}

wire_names!(["stake"] enum CollectUnstakedResult tag "status" {
    Swept(swept),
    Queued(queued),
    NothingLeft,
} witness {
    Self::Swept(witness_pass()),
    Self::Queued(witness_pass()),
    Self::NothingLeft,
});

/// `get_tx_proof` result (WI-RPC-3 proofs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetTxProofResult {
    /// Proof string, prefix `shekyltxproof1.`. A disclosure artifact —
    /// OUTBOUND strings carry the tx key in signed plaintext (contract
    /// DISCLOSURE SEMANTICS); share only with the intended verifier.
    pub proof: String,
    /// `outbound` / `inbound`, selected by decoded-address ownership.
    pub direction: ProofDirection,
}
wire_names!(["tx"] struct GetTxProofResult { proof, direction });

/// One verified output in a valid `check_tx_proof` (WI-RPC-3 proofs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxProofOutputView {
    /// The output's vout position in the proven transaction.
    pub output_index: u64,
    /// The output's decrypted amount.
    pub amount: AtomicUnitsString,
}
wire_names!(["tx output"] struct TxProofOutputView { output_index, amount });

/// `check_tx_proof` result (WI-RPC-3 proofs). `valid: false` means the
/// proof parsed but its cryptographic content does not verify against
/// this (txid, address, message) — all other fields are present only
/// when `valid` is true (contract `CheckTxProofResult`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckTxProofResult {
    /// Whether the proof verifies.
    pub valid: bool,
    /// `outbound` / `inbound`, read from the proof payload (never guessed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<ProofDirection>,
    /// Sum of the verified outputs' decrypted amounts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received: Option<AtomicUnitsString>,
    /// Per-output verification detail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outputs: Option<Vec<TxProofOutputView>>,
    /// Whether the tx is still in the mempool.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_pool: Option<bool>,
    /// Daemon chain height (block COUNT) minus the tx's block height
    /// (0-based index): a tip-block tx reports 1; 0 only while pool-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<u64>,
}
wire_names!(["tx"] struct CheckTxProofResult {
    valid, direction, received, outputs, in_pool, confirmations,
});

/// `get_reserve_proof` result (WI-RPC-3 proofs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GetReserveProofResult {
    /// Proof string, prefix `shekylreserveproof1.`. A disclosure
    /// artifact — holders learn amounts and gain permanent
    /// spend-detection on the disclosed outputs (contract DISCLOSURE
    /// SEMANTICS); prefer amount-bounded proofs.
    pub proof: String,
    /// Sum of the amounts the proof actually discloses.
    pub total: AtomicUnitsString,
    /// Number of outputs disclosed.
    pub output_count: u64,
}
wire_names!(["balance"] struct GetReserveProofResult { proof, total, output_count });

/// `check_reserve_proof` result (WI-RPC-3 proofs). Same valid/invalid
/// contract as [`CheckTxProofResult`]; the provable live reserve is
/// `total - spent`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckReserveProofResult {
    /// Whether the proof verifies.
    pub valid: bool,
    /// Sum of all verified outputs in the proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<AtomicUnitsString>,
    /// Portion of `total` whose key images the daemon reports spent at
    /// verification time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spent: Option<AtomicUnitsString>,
    /// Number of outputs the proof discloses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_count: Option<u64>,
}
wire_names!(["balance"] struct CheckReserveProofResult { valid, total, spent, output_count });

// `verified` is the constant `true`, a scalar.
wire_values!(Verified);

wire_keywords!(
    TransferDirection,
    ReceiveAttributionKind,
    ReceiveAttributionFilter,
    SubmitVerdictView,
    TxAlarmCause,
    ShardAlarmCauseView,
    ShardRefillView,
    PaymentRequestStateView,
);

#[cfg(test)]
mod tests {
    use super::*;

    /// The fee reply prints the three tiers by their one name each, the
    /// fees under `economy`, `standard`, `high`, and nothing else.
    #[test]
    fn the_fee_reply_prints_the_three_tier_names() {
        use shekyl_units::AtomicUnits;
        let reply = GetDefaultFeePriorityResult {
            economy: AtomicUnits::from_raw(1).into(),
            standard: AtomicUnits::from_raw(4).into(),
            high: AtomicUnits::from_raw(8).into(),
            tree_depth: 3,
        };
        let json = serde_json::to_value(&reply).unwrap();
        assert!(
            json.get("default_priority").is_none(),
            "no front end reads it"
        );
        assert_eq!(json["economy"], "1");
        assert_eq!(json["standard"], "4");
        assert_eq!(json["high"], "8");
        for gone in ["economy_fee", "standard_fee", "priority_fee"] {
            assert!(json.get(gone).is_none(), "{gone}");
        }
    }

    use crate::error::WalletRpcErrorCode;
    use serde_json::json;

    fn staking_info_reply() -> Value {
        json!({
            "staking_enabled": true,
            "balance": {
                "bonded_principal_confirmed": "0",
                "bonded_principal_pending": "0",
                "rewards_received_unspent": "0"
            },
            "staked_output_count": 0,
            "pscan_synced_height": null,
            "recovery_pending_reopen": false,
            "posture": null,
            "serving_priority_not_lowered": null,
            "in_flight": [{
                "kind": "stake",
                "state": "refused",
                "dispatched_at_height": 5_010,
                "attempts": 1,
                "funds_return_at": 5_100,
                "reserved": "350",
                "reason": "The node refused it."
            }],
            "outcomes": [{
                "kind": "drain",
                "outcome": "expired",
                "reason": "Withdrawn.",
                "at_height": 5_900,
                "funds": "returned"
            }]
        })
    }

    /// WR-Q1's decode falsifiers: the lists and the two tightened fields are
    /// required; `null` is an answer only where the contract says so.
    #[test]
    fn staking_info_refuses_a_reply_missing_a_required_member() {
        let ok: StakingInfoResult =
            serde_json::from_value(staking_info_reply()).expect("the full reply decodes");
        assert_eq!(ok.pscan_synced_height, Nullable::NULL);
        assert_eq!(ok.in_flight[0].funds_return_at, Nullable::value(5_100));
        assert_eq!(
            ok.in_flight[0].reserved,
            Nullable::value(AtomicUnitsString::from(
                shekyl_units::AtomicUnits::from_raw(350)
            ))
        );
        // WR-Q6: `null` is "not known yet", an answer; an amount is a
        // decimal string, never a JSON number.
        let mut unknown = staking_info_reply();
        unknown["in_flight"][0]["reserved"] = Value::Null;
        assert_eq!(
            serde_json::from_value::<StakingInfoResult>(unknown)
                .expect("a null reserved decodes")
                .in_flight[0]
                .reserved,
            Nullable::NULL
        );
        let mut number = staking_info_reply();
        number["in_flight"][0]["reserved"] = json!(350);
        assert!(serde_json::from_value::<StakingInfoResult>(number).is_err());
        // A later contract may add a state; an unknown value still decodes.
        let mut later = staking_info_reply();
        later["in_flight"][0]["state"] = json!("some_later_state");
        assert!(serde_json::from_value::<StakingInfoResult>(later).is_ok());

        assert_eq!(ok.posture, Nullable::NULL);
        assert_eq!(ok.serving_priority_not_lowered, Nullable::NULL);
        for field in [
            "in_flight",
            "outcomes",
            "pscan_synced_height",
            "recovery_pending_reopen",
            "posture",
            "serving_priority_not_lowered",
        ] {
            let mut missing = staking_info_reply();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<StakingInfoResult>(missing).is_err(),
                "a reply without `{field}` must not decode"
            );
        }
        for field in ["in_flight", "outcomes", "recovery_pending_reopen"] {
            let mut null = staking_info_reply();
            null[field] = Value::Null;
            assert!(
                serde_json::from_value::<StakingInfoResult>(null).is_err(),
                "`{field}: null` must not decode"
            );
        }
        for field in [
            "dispatched_at_height",
            "funds_return_at",
            "reserved",
            "reason",
        ] {
            let mut missing = staking_info_reply();
            missing["in_flight"][0]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(
                serde_json::from_value::<StakingInfoResult>(missing).is_err(),
                "an entry without `{field}` must not decode"
            );
        }
    }

    /// WR-Q5's falsifiers: the request names no slot, and neither wire type
    /// carries a persona, slot, delay or funding-output field.
    #[test]
    fn staking_outcome_wire_names_no_persona_slot_or_funding_output() {
        for refused in [
            json!({"kind": "stake", "through_height": 9, "p_slot": 0}),
            json!({"kind": "stake", "through_height": 9, "persona": "00"}),
            json!({"kind": "exit"}),
            json!({"kind": "exit", "through_height": -1}),
        ] {
            assert!(
                serde_json::from_value::<AcknowledgeStakingOutcomeParams>(refused.clone()).is_err(),
                "{refused}"
            );
        }
        assert!(serde_json::from_value::<AcknowledgeStakingOutcomeParams>(
            json!({"kind": "exit", "through_height": 9})
        )
        .is_ok());
        let reply = staking_info_reply();
        let keys: Vec<&String> = [&reply["in_flight"][0], &reply["outcomes"][0]]
            .iter()
            .flat_map(|e| e.as_object().unwrap().keys())
            .collect();
        for key in keys {
            for banned in ["p_slot", "persona", "anchor_t0", "offset", "gindex"] {
                assert!(!key.contains(banned), "`{key}` names {banned}");
            }
        }
    }

    #[test]
    fn accepts_string_and_integer_ids() {
        let r = JsonRpcRequest::try_from_value(json!({
            "jsonrpc": "2.0",
            "id": "abc",
            "method": "get_version"
        }))
        .expect("string id");
        assert_eq!(r.id, json!("abc"));

        let r = JsonRpcRequest::try_from_value(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "get_version"
        }))
        .expect("int id");
        assert_eq!(r.id, json!(7));
    }

    #[test]
    fn rejects_null_id_with_null_response_id() {
        let (id, err) = JsonRpcRequest::try_from_value(json!({
            "jsonrpc": "2.0",
            "id": null,
            "method": "get_version"
        }))
        .unwrap_err();
        assert!(id.is_null());
        assert_eq!(err.code(), WalletRpcErrorCode::InvalidRequest);
    }

    #[test]
    fn rejects_float_id() {
        let (id, err) = JsonRpcRequest::try_from_value(json!({
            "jsonrpc": "2.0",
            "id": 1.5,
            "method": "get_version"
        }))
        .unwrap_err();
        assert!(id.is_null());
        assert_eq!(err.code(), WalletRpcErrorCode::InvalidRequest);
    }

    #[test]
    fn missing_method_echoes_valid_id() {
        let (id, err) = JsonRpcRequest::try_from_value(json!({
            "jsonrpc": "2.0",
            "id": 9,
        }))
        .unwrap_err();
        assert_eq!(id, json!(9));
        assert_eq!(err.code(), WalletRpcErrorCode::InvalidRequest);
    }

    #[test]
    fn non_object_is_invalid_request() {
        let (id, err) = JsonRpcRequest::try_from_value(json!([1, 2, 3])).unwrap_err();
        assert!(id.is_null());
        assert_eq!(err.code(), WalletRpcErrorCode::InvalidRequest);
    }
}
