// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tx-proof / reserve-proof workflows (WI-RPC-3, Phase 2c).
//!
//! Implements the four `docs/api/wallet_rpc.yaml` proof methods over the
//! `rust/shekyl-proofs` primitives:
//!
//! - **`get_tx_proof`** — direction by decoded-address ownership (own
//!   primary address ⇒ INBOUND, anything else ⇒ OUTBOUND). INBOUND signs
//!   inside the key actor over per-output secrets re-derived from stored
//!   source ciphertexts; OUTBOUND signs with the retained per-tx secret
//!   (`TxMetaBlock.tx_keys`) engine-side — see
//!   [`super::proof_bridge`]'s module docs for the split rationale.
//! - **`get_reserve_proof`** — selects from every on-chain output in the
//!   balance: spendable and incoming (`reserve_candidates`),
//!   largest-first — the contract's fewest-beacons choice — and signs
//!   inside the key actor. Every wallet is FULL (rule 23), so there is
//!   no capability gate.
//! - **`check_tx_proof` / `check_reserve_proof`** — WALLET-LESS: free
//!   functions over any [`Rpc`] implementor, no `Engine` in sight. They
//!   fetch on-chain data from the verifier's daemon and verify the
//!   decoded proof against it.
//!
//! # Decomposition shape (`ENGINE_COMPOSITION_DECOMPOSITION.md` §4)
//!
//! Workflow functions take an explicit `ProofsCtx`, never `&Engine`:
//! the data dependencies (key handle, daemon, ledger, primary
//! address) are visible in the ctx fields, and a new dependency
//! is a reviewable ctx-field addition rather than a silent `self.foo`.
//! The `Engine` methods in this file are thin delegators that assemble
//! the ctx and forward.
//!
//! # Wire framing (contract "Proofs" section)
//!
//! A proof is an armored string (`shekyl_encoding::armor`, the message
//! signature's codec): `<prefix><base64url(payload ‖ checksum)>`, with a
//! cSHAKE256 checksum under the kind's own domain.
//!
//! ```text
//! tx proof       prefix "shekyltxproof1."
//!                payload: direction[1] ‖ proof_bytes
//! reserve proof  prefix "shekylreserveproof1."
//!                payload: count[u32 LE]
//!                         ‖ (txid[32] ‖ vout_index[u32 LE]) × count
//!                         ‖ proof_bytes
//! ```
//!
//! A proof of one kind given to the other's check is refused by its
//! prefix. A copy whose checksum does not match is [`ProofsError::Damaged`],
//! told apart from a string that was never a proof.
//!
//! # Caps
//!
//! The largest proof must fit the request that carries it to a verifier
//! (`crate::wallet_rpc_limits`). [`MAX_RESERVE_PROOF_LOCATORS`] is the most
//! outputs whose `check_reserve_proof` request, with the longest address
//! and the longest message, fits [`WALLET_RPC_BODY_LIMIT`];
//! [`MAX_DECODED_PROOF_BYTES`] is that proof's payload; a tx proof's cap
//! comes from the most outputs a transaction has. Each fit is a
//! compile-time assertion. The armor's length ceiling is enforced before
//! decoding, and the locator count before any daemon fetch: the u32 count
//! otherwise admits four billion tx fetches against the verifier's
//! daemon off one hostile string.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_address::ShekylAddress;
use shekyl_crypto_pq::kem::{HybridCiphertext, SharedSecret};
use shekyl_crypto_pq::key_image::KeyImage;
use shekyl_crypto_pq::montgomery::ed25519_pk_to_x25519_pk;
use shekyl_crypto_pq::tx_key::StoredKeyError;
use shekyl_crypto_pq::TxKey;
use shekyl_encoding::armor::{Armor, ArmorError};
use shekyl_proofs::error::ProofError;
use shekyl_proofs::reserve_proof::{
    reserve_proof_size, verify_reserve_proof, ReserveOnChainOutput,
};
use shekyl_proofs::tx_proof::{
    generate_outbound_proof_with_secrets, inbound_proof_size, outbound_proof_size,
    verify_inbound_proof, verify_outbound_proof, OnChainOutput,
};
use shekyl_rpc_client::{Rpc, RpcError};
use shekyl_types::TxHash;
use shekyl_units::AtomicUnits;

use super::error::KeyEngineError;
use super::key_actor::KeyEngineHandle;
use super::local_ledger::LocalLedger;
use super::proof_bridge::{
    InboundProofOutput, InboundProofRequest, ReserveProofOutput, ReserveProofRequest,
};
use super::proofs_chain_facts::{
    confirmations_of, fetch_proof_tx, on_chain_outputs_of, ProofChainView,
};
use super::signer::EngineSignerKind;
use super::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use super::Engine;
use crate::wallet_rpc_limits::{json_request_len, JSON_ESCAPE_MAX, WALLET_RPC_BODY_LIMIT};
use shekyl_address::MAX_ADDRESS_LEN;
use shekyl_rpc_types::wire::chain::Spent;
use shekyl_wire::transaction::MAX_OUTPUTS;

// ── Wire-framing constants (contract "Proofs" section) ──────────────

/// Direction byte for an OUTBOUND tx proof (prover = sender).
const DIRECTION_OUTBOUND: u8 = 0x01;
/// Direction byte for an INBOUND tx proof (prover = recipient).
const DIRECTION_INBOUND: u8 = 0x02;

/// One reserve-proof locator on the wire: `txid[32] ‖ vout_index[u32 LE]`.
const LOCATOR_BYTES: usize = 32 + 4;

/// The reserve payload's leading locator count, `u32` LE.
const LOCATOR_COUNT_BYTES: usize = core::mem::size_of::<u32>();

/// The tx-proof payload's leading direction byte.
const DIRECTION_BYTES: usize = 1;

/// The longest message a proof binds, in bytes of UTF-8. A verifier's
/// request carries it beside the proof, so it is part of the budget.
pub const MAX_PROOF_MESSAGE_BYTES: usize = 1024;

/// A tx proof's string prefix: the kind and its armor version.
pub const TX_PROOF_PREFIX: &str = "shekyltxproof1.";
/// A reserve proof's string prefix: the kind and its armor version.
pub const RESERVE_PROOF_PREFIX: &str = "shekylreserveproof1.";

/// The tx proof's armor checksum domain. A checksum, not a security
/// check: the proof is that.
pub const TX_PROOF_CHECKSUM_DOMAIN: &[u8] = b"shekyl/tx-proof-ck-v1";
/// The reserve proof's armor checksum domain.
pub const RESERVE_PROOF_CHECKSUM_DOMAIN: &[u8] = b"shekyl/reserve-proof-ck-v1";

/// The payload of a reserve proof disclosing `outputs` outputs.
const fn reserve_payload_len(outputs: usize) -> usize {
    LOCATOR_COUNT_BYTES + outputs * LOCATOR_BYTES + reserve_proof_size(outputs)
}

/// The length of a reserve proof string of `outputs` outputs.
const fn reserve_proof_len(outputs: usize) -> usize {
    RESERVE_PROOF_PREFIX.len()
        + shekyl_encoding::armor::base64url_len(
            reserve_payload_len(outputs) + shekyl_encoding::armor::CHECKSUM_LEN,
        )
}

/// The size of a `check_reserve_proof` request carrying a reserve proof of
/// `outputs` outputs, the longest address and the longest message.
const fn check_reserve_request_len(outputs: usize) -> usize {
    json_request_len(
        "check_reserve_proof",
        &[
            ("address", MAX_ADDRESS_LEN),
            ("proof", reserve_proof_len(outputs)),
            ("message", MAX_PROOF_MESSAGE_BYTES * JSON_ESCAPE_MAX),
        ],
    )
}

/// The most outputs whose `check_reserve_proof` request fits
/// [`WALLET_RPC_BODY_LIMIT`].
const fn reserve_outputs_that_fit() -> usize {
    let mut outputs = 0;
    while check_reserve_request_len(outputs + 1) <= WALLET_RPC_BODY_LIMIT {
        outputs += 1;
    }
    outputs
}

/// The most outputs a reserve proof discloses: the most whose verifier's
/// request fits the wallet RPC's request limit. Enforced by the generator
/// (it never emits more) and by the verifier **before any daemon fetch**.
pub const MAX_RESERVE_PROOF_LOCATORS: usize = reserve_outputs_that_fit();

/// The largest reserve-proof payload, in bytes: that of
/// [`MAX_RESERVE_PROOF_LOCATORS`] outputs.
pub const MAX_DECODED_PROOF_BYTES: usize = reserve_payload_len(MAX_RESERVE_PROOF_LOCATORS);

/// The largest tx-proof payload, in bytes: a direction byte and the
/// longer of the two proofs over a transaction's most outputs.
pub const MAX_TX_PROOF_BYTES: usize = DIRECTION_BYTES
    + if outbound_proof_size(MAX_OUTPUTS) > inbound_proof_size(MAX_OUTPUTS) {
        outbound_proof_size(MAX_OUTPUTS)
    } else {
        inbound_proof_size(MAX_OUTPUTS)
    };

/// The tx proof's armor.
const TX_PROOF_ARMOR: Armor = Armor::new(
    TX_PROOF_PREFIX,
    TX_PROOF_CHECKSUM_DOMAIN,
    MAX_TX_PROOF_BYTES,
);
/// The reserve proof's armor.
pub(crate) const RESERVE_PROOF_ARMOR: Armor = Armor::new(
    RESERVE_PROOF_PREFIX,
    RESERVE_PROOF_CHECKSUM_DOMAIN,
    MAX_DECODED_PROOF_BYTES,
);

// The cap fits, and one more output does not: the cap is the limit's,
// not a number beside it.
const _: () =
    assert!(check_reserve_request_len(MAX_RESERVE_PROOF_LOCATORS) <= WALLET_RPC_BODY_LIMIT);
const _: () =
    assert!(check_reserve_request_len(MAX_RESERVE_PROOF_LOCATORS + 1) > WALLET_RPC_BODY_LIMIT);
const _: () =
    assert!(reserve_proof_len(MAX_RESERVE_PROOF_LOCATORS) == RESERVE_PROOF_ARMOR.max_armored_len());
// The largest tx proof's request fits too.
const _: () = assert!(
    json_request_len(
        "check_tx_proof",
        &[
            ("txid", 2 * 32),
            ("address", MAX_ADDRESS_LEN),
            ("proof", TX_PROOF_ARMOR.max_armored_len()),
            ("message", MAX_PROOF_MESSAGE_BYTES * JSON_ESCAPE_MAX),
        ],
    ) <= WALLET_RPC_BODY_LIMIT
);

// ── Errors ───────────────────────────────────────────────────────────

/// Failures across the four proof workflows. Variants map one-to-one
/// onto the contract's error codes (`docs/api/wallet_rpc.yaml` §error
/// registry). That map lives in `shekyl-wallet-contract`, so the RPC
/// server and the desktop wallet cannot answer a different code.
#[derive(Debug, thiserror::Error)]
pub enum ProofsError {
    /// The proof string is not a proof of this kind: another kind's or no
    /// prefix, longer than the cap, not canonical base64url, or its wire
    /// framing did not parse.
    /// Contract `-29300 PROOF_MALFORMED`. Distinct from a valid framing
    /// that fails cryptographic verification — that is `valid: false`,
    /// not an error.
    #[error("malformed proof: {0}")]
    Malformed(String),

    /// `get_tx_proof` OUTBOUND: this wallet holds no retained per-tx
    /// secret for the txid (it did not send the tx, or another wallet
    /// copy sent it). Contract `-29301 PROOF_TX_SECRET_UNAVAILABLE`.
    #[error("no retained tx secret for this transaction (not sent by this wallet)")]
    TxSecretUnavailable,
    /// `get_tx_proof` OUTBOUND: the retained per-tx secret is present but
    /// does not open as a transaction key (`TxKey::open`): the record was
    /// not written by this wallet's key mint. An internal failure, not a
    /// contract code of its own.
    #[error("the retained tx secret does not open: {0}")]
    TxSecretUnreadable(#[from] StoredKeyError),

    /// Nothing to prove: INBOUND with no owned outputs in the tx,
    /// OUTBOUND where no output derives to the given address under the
    /// retained tx key, or a reserve request with zero eligible outputs
    /// / unspent total below the requested amount. Contract
    /// `-29302 PROOF_NO_PROVABLE_OUTPUTS`.
    #[error("no provable outputs: {0}")]
    NoProvableOutputs(String),

    /// A txid named by the request (or embedded in a reserve proof's
    /// locators) is unknown to the daemon. Contract
    /// `-29303 PROOF_TX_NOT_FOUND`. Carries the hex txid.
    #[error("transaction {0} is unknown to the daemon")]
    TxNotFound(String),

    /// A txid embedded in a reserve proof's locators is in the daemon's
    /// pool, not the chain. Reserve is a claim about confirmed funds —
    /// `CheckedReserveProof` has no pool dimension, so an unconfirmed
    /// output counted into `total - spent` would present mempool money
    /// (still erasable by a competing spend) as live reserve. Refused
    /// with the txid so an honest-but-early prover knows to wait for
    /// confirmation and regenerate. Contract
    /// `-29304 PROOF_TX_UNCONFIRMED`.
    #[error("transaction {0} is unconfirmed (in the pool, not the chain)")]
    TxUnconfirmed(String),

    /// Verification was asked of a daemon that is not synchronized.
    /// Contract `-29305 PROOF_DAEMON_SYNCING`.
    ///
    /// Raised by [`ProofChainView::open`] after local decode and before
    /// any tx fetch, so a malformed proof still reports malformed.
    #[error("daemon is syncing; proof verification needs a synchronized chain view")]
    DaemonSyncing,

    /// The counterparty address carries non-canonical key material (its
    /// Ed25519 view key does not map to an X25519 point). Contract
    /// `-29100 INVALID_RECIPIENT`.
    #[error("invalid recipient address key material")]
    InvalidRecipient,

    /// Money-sum overflow while totalling selected/verified outputs.
    #[error("amount sum overflow")]
    AmountOverflow,

    /// Daemon RPC failure (tx-body fetch, height query, spent-set
    /// query). Contract `-29201 DAEMON_UNREACHABLE`.
    #[error("daemon RPC failure: {0}")]
    Daemon(#[from] RpcError),

    /// Key-engine failure during actor-side proof generation. Carries
    /// the rendered [`KeyEngineError`] (that type is crate-private).
    #[error("key engine failure: {0}")]
    Key(String),

    /// `shekyl-proofs` refused generation (engine-side OUTBOUND path).
    #[error("proof generation failed: {0}")]
    Generate(#[from] ProofError),

    /// The armor refused to write a proof (generation side). The
    /// generator caps what it proves at the armor's payload, so this is
    /// a broken cap, not a user error.
    #[error("proof encoding failed: {0}")]
    Encoding(#[from] ArmorError),

    /// The proof string is one this kind writes, but its checksum does
    /// not match: the copy was damaged on its way here. Distinct from
    /// [`Self::Malformed`], a string that was never a proof (rule 82).
    /// Contract `-29306 PROOF_DAMAGED`.
    #[error(
        "the proof is damaged: its checksum does not match, so a character changed on the way"
    )]
    Damaged,

    /// The message is longer than [`MAX_PROOF_MESSAGE_BYTES`]. A request
    /// error: contract `-32602 INVALID_PARAMS`.
    #[error("the message is {len} bytes; a proof's message is at most {max}")]
    MessageTooLong { len: usize, max: usize },
}

impl From<KeyEngineError> for ProofsError {
    /// Actor-side proof generation keeps its typed [`ProofError`]
    /// (mapped to [`ProofsError::Generate`], the proof-generation error
    /// class) so structural rejections stay discriminable from crypto
    /// failures — the promise documented on `KeyEngineError::Proof`.
    /// Every other key-engine failure is rendered into the opaque
    /// [`ProofsError::Key`] string (that type is crate-private).
    fn from(e: KeyEngineError) -> Self {
        match e {
            KeyEngineError::Proof(p) => ProofsError::Generate(p),
            other => ProofsError::Key(other.to_string()),
        }
    }
}

// ── Result types ─────────────────────────────────────────────────────

/// Which side of the payment the proof attests. On the wire this is the
/// payload's leading direction byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxProofDirection {
    /// Prover = sender (`0x01`). The proof carries the tx key in
    /// plaintext — see the contract's DISCLOSURE SEMANTICS block.
    Outbound,
    /// Prover = recipient (`0x02`). Scoped to the disclosed outputs.
    Inbound,
}

impl TxProofDirection {
    /// The contract's enum string (`OUTBOUND` / `INBOUND`).
    pub fn as_contract_str(self) -> &'static str {
        match self {
            Self::Outbound => "OUTBOUND",
            Self::Inbound => "INBOUND",
        }
    }

    fn byte(self) -> u8 {
        match self {
            Self::Outbound => DIRECTION_OUTBOUND,
            Self::Inbound => DIRECTION_INBOUND,
        }
    }

    fn from_byte(b: u8) -> Result<Self, ProofsError> {
        match b {
            DIRECTION_OUTBOUND => Ok(Self::Outbound),
            DIRECTION_INBOUND => Ok(Self::Inbound),
            other => Err(ProofsError::Malformed(format!(
                "unknown tx-proof direction byte 0x{other:02x}"
            ))),
        }
    }
}

/// `get_tx_proof` result (contract `GetTxProofResult`).
#[derive(Debug)]
pub struct GeneratedTxProof {
    /// Armored string, prefix `shekyltxproof1.`. A disclosure artifact —
    /// OUTBOUND strings carry the tx key in signed plaintext.
    pub proof: String,
    /// Which direction was selected by address ownership.
    pub direction: TxProofDirection,
}

/// `get_reserve_proof` result (contract `GetReserveProofResult`).
#[derive(Debug)]
pub struct GeneratedReserveProof {
    /// Armored string, prefix `shekylreserveproof1.`. A disclosure artifact —
    /// holders learn amounts and gain permanent spend-detection on the
    /// disclosed outputs.
    pub proof: String,
    /// Sum of the amounts the proof actually discloses (≥ the requested
    /// bound; amount-bounding is output selection).
    pub total: AtomicUnits,
    /// Number of outputs disclosed.
    pub output_count: usize,
}

/// One verified output in a valid tx-proof check.
#[derive(Debug, Clone, Copy)]
pub struct CheckedTxOutput {
    /// The output's vout position in the proven transaction.
    pub output_index: u64,
    /// The output's decrypted amount.
    pub amount: AtomicUnits,
}

/// `check_tx_proof` outcome (contract `CheckTxProofResult`). `Invalid`
/// means the proof parsed but its cryptographic content does not verify
/// against the (txid, address, message) triple — the method succeeded
/// at answering the question. Framing failures are [`ProofsError::Malformed`]
/// instead.
#[derive(Debug)]
pub enum CheckedTxProof {
    /// Parsed but cryptographically refused.
    Invalid,
    /// Verified.
    Valid {
        /// Direction read from the proof payload (never guessed).
        direction: TxProofDirection,
        /// Sum of the verified outputs' decrypted amounts.
        received: AtomicUnits,
        /// Per-output verification detail.
        outputs: Vec<CheckedTxOutput>,
        /// Whether the tx is still in the mempool.
        in_pool: bool,
        /// Daemon chain height (block COUNT) minus the tx's block height
        /// (0-based index): a tx in the tip block reports 1; 0 is
        /// reported only while the tx is pool-only.
        confirmations: u64,
    },
}

/// `check_reserve_proof` outcome (contract `CheckReserveProofResult`).
/// Same valid/invalid contract as [`CheckedTxProof`]; the provable live
/// reserve is `total - spent`.
#[derive(Debug)]
pub enum CheckedReserveProof {
    /// Parsed but cryptographically refused.
    Invalid,
    /// Verified.
    Valid {
        /// Sum of all verified outputs in the proof.
        total: AtomicUnits,
        /// Portion of `total` whose key images the daemon reports spent
        /// at verification time.
        spent: AtomicUnits,
        /// Number of outputs the proof discloses.
        output_count: usize,
    },
}

// ── Canonical address bytes ──────────────────────────────────────────

/// The canonical decoded-address byte form both proof sides bind to:
/// `spend_key[32] ‖ view_key[32] ‖ ml_kem_encap_key`.
///
/// An address, and only an address: the network a proof is valid on is
/// the envelope's binding, the address network's genesis-derived id at
/// position 0 of the frame each proof signs (the signing envelope §2.3;
/// `NETWORK_IDENTITY.md` NI-R15). Proof version 2 carried the id inside
/// these bytes, which made them mean two things.
///
/// This is **payment identity**, not the full address string.
/// `msg_sign_pk` is the message-signing anchor (SM-R-8); it is not a
/// payment key. Honest derivation ties it to the same seed as
/// spend/view, so two addresses that differ only there cannot arise
/// from one wallet. An adversarially constructed string with the same
/// spend/view/ek and a foreign `msg_sign_pk` is the same payment
/// destination — proofs correctly treat it as such. Binding the
/// signing key here would be a proof-wire change with no payment-
/// security content.
///
/// Deliberately the **decoded** form, never the Bech32m string — the
/// contract pins the ownership comparison and proof binding to decoded
/// addresses because Bech32m admits an all-uppercase encoding of the
/// same address (a string binding would let re-encodings break
/// verification of an honest proof).
pub fn canonical_address_bytes(address: &ShekylAddress) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 32 + address.ml_kem_encap_key.len());
    out.extend_from_slice(&address.spend_key);
    out.extend_from_slice(&address.view_key);
    out.extend_from_slice(&address.ml_kem_encap_key);
    out
}

/// Derive the recipient's X25519 view public key from the decoded
/// address's Ed25519 view key (RFC 7748 birational map — the address
/// format carries the Ed25519 form only).
fn address_x25519_pk(address: &ShekylAddress) -> Result<[u8; 32], ProofsError> {
    ed25519_pk_to_x25519_pk(&address.view_key).map_err(|_| ProofsError::InvalidRecipient)
}

// ── Workflow context (ENGINE_COMPOSITION_DECOMPOSITION.md §4) ────────

/// Explicit context for the proof-generation workflows. Fields are the
/// complete dependency set; a new dependency is a new field, not a
/// reach into `Engine`.
pub(crate) struct ProofsCtx<'a, D> {
    /// Key-actor handle: INBOUND/reserve proofs sign inside the actor.
    pub key: &'a KeyEngineHandle,
    /// Daemon RPC: OUTBOUND generation fetches the tx body to enumerate
    /// outputs.
    pub daemon: &'a D,
    /// Wallet ledger: owned-output enumeration, retained tx secrets,
    /// reserve selection.
    pub ledger: &'a LocalLedger,
    /// The wallet's own primary address (INBOUND binding + direction
    /// selection).
    pub primary_address: ShekylAddress,
}

// ── get_tx_proof workflow ────────────────────────────────────────────

/// Generate a payment proof for `txid` bound to `counterparty`.
/// Direction is selected by decoded-address ownership: the wallet's own
/// primary address ⇒ INBOUND, anything else ⇒ OUTBOUND (contract
/// `GetTxProofParams`).
pub(crate) async fn get_tx_proof<D: Rpc>(
    ctx: &ProofsCtx<'_, D>,
    txid: TxHash,
    counterparty: &ShekylAddress,
    message: &str,
) -> Result<GeneratedTxProof, ProofsError> {
    check_proof_message(message)?;
    if *counterparty == ctx.primary_address {
        generate_inbound(ctx, txid, message).await
    } else {
        generate_outbound(ctx, txid, counterparty, message).await
    }
}

/// INBOUND: enumerate this wallet's owned outputs in `txid` from the
/// ledger (stored source ciphertexts), then sign inside the key actor
/// with view material. Permitted on VIEW_ONLY wallets (the
/// auditor-wallet use case, deliberate per the contract).
async fn generate_inbound<D: Rpc>(
    ctx: &ProofsCtx<'_, D>,
    txid: TxHash,
    message: &str,
) -> Result<GeneratedTxProof, ProofsError> {
    // Collect under a short read guard, dropped before the actor await.
    let mut outputs: Vec<InboundProofOutput> = {
        let state = ctx.ledger.read();
        state
            .ledger
            .ledger
            .transfers
            .iter()
            .filter(|td| td.tx_hash == txid)
            .filter_map(|td| {
                // Scanner invariant: every recorded incoming transfer
                // carries a source ciphertext (merge.rs populates it on
                // every incoming path); a vout above u32::MAX cannot
                // occur in a canonical tx.
                let ciphertext = td.source_ciphertext.clone()?;
                let vout_index = u32::try_from(td.internal_output_index.to_raw()).ok()?;
                Some(InboundProofOutput {
                    vout_index,
                    ciphertext,
                })
            })
            .collect()
    };
    if outputs.is_empty() {
        return Err(ProofsError::NoProvableOutputs(
            "this wallet owns no outputs in the named transaction".into(),
        ));
    }
    // The proofs wire format requires strictly increasing vout order.
    outputs.sort_by_key(|o| o.vout_index);

    let proof_bytes = ctx
        .key
        .generate_inbound_proof(InboundProofRequest {
            network_id: ctx.primary_address.network.network_id(),
            txid: txid.to_bytes(),
            address_bytes: canonical_address_bytes(&ctx.primary_address),
            message: message.as_bytes().to_vec(),
            outputs,
        })
        .await?;

    Ok(GeneratedTxProof {
        proof: encode_tx_proof(TxProofDirection::Inbound, &proof_bytes)?,
        direction: TxProofDirection::Inbound,
    })
}

/// OUTBOUND: read the retained per-tx secret from `tx_meta.tx_keys`
/// (`-29301` when absent — this wallet did not send the tx, or it
/// predates retention), fetch the tx body from the daemon to enumerate
/// outputs, discover which outputs derive to `counterparty` under the
/// tx key, and sign engine-side (the secret is engine state, not actor
/// key material).
async fn generate_outbound<D: Rpc>(
    ctx: &ProofsCtx<'_, D>,
    txid: TxHash,
    counterparty: &ShekylAddress,
    message: &str,
) -> Result<GeneratedTxProof, ProofsError> {
    // Short read guard; the stored key is opened into its own wiped cell
    // so the guard is not held across the daemon fetch.
    let tx_key: TxKey = {
        let state = ctx.ledger.read();
        match state.ledger.tx_meta.tx_keys.get(txid.as_bytes()) {
            Some(keys) => TxKey::open(keys.primary.stored())?,
            None => return Err(ProofsError::TxSecretUnavailable),
        }
    };

    let fetched = fetch_proof_tx(ctx.daemon, txid.to_bytes()).await?;
    let on_chain = on_chain_outputs_of(&fetched.tx)?;

    let recipient_x25519 = address_x25519_pk(counterparty)?;
    let recipient_outputs = discover_recipient_outputs(
        &tx_key,
        &recipient_x25519,
        &counterparty.ml_kem_encap_key,
        &on_chain,
    );
    if recipient_outputs.is_empty() {
        return Err(ProofsError::NoProvableOutputs(
            "no output of the named transaction pays the given address under the retained tx key"
                .into(),
        ));
    }

    let proof_bytes = generate_outbound_proof_with_secrets(
        &counterparty.network.network_id(),
        &tx_key,
        &txid.to_bytes(),
        &canonical_address_bytes(counterparty),
        message.as_bytes(),
        &recipient_outputs,
    )?;

    Ok(GeneratedTxProof {
        proof: encode_tx_proof(TxProofDirection::Outbound, &proof_bytes)?,
        direction: TxProofDirection::Outbound,
    })
}

/// Which outputs of `on_chain` derive to the recipient under `tx_key` —
/// exactly the verifier's KEM re-derivation check
/// (`verify_outbound_proof` compares the re-derived ephemeral key and
/// ML-KEM ciphertext against chain data), run generator-side so the
/// proof names precisely the outputs that will verify.
///
/// Returns `(vout_index, combined_ss)` pairs (strictly increasing by
/// index, by construction) so generation can reuse the derived shared
/// secrets via [`generate_outbound_proof_with_secrets`] instead of
/// running the hybrid KEM a second time per output. Each returned
/// `SharedSecret` is `ZeroizeOnDrop`; non-matching derivations drop —
/// and wipe — inside the loop.
fn discover_recipient_outputs(
    tx_key: &TxKey,
    recipient_x25519_pk: &[u8; 32],
    recipient_ml_kem_ek: &[u8],
    on_chain: &[OnChainOutput],
) -> Vec<(u64, SharedSecret)> {
    let mut recipient_outputs = Vec::new();
    for (i, out) in on_chain.iter().enumerate() {
        let idx = i as u64;
        let Ok((ss, eph_pk, ml_kem_ct)) =
            tx_key.rederive_combined_ss(recipient_x25519_pk, recipient_ml_kem_ek, idx)
        else {
            continue;
        };
        if eph_pk == out.x25519_eph_pk && ml_kem_ct == out.ml_kem_ct {
            recipient_outputs.push((idx, ss));
        }
    }
    recipient_outputs
}

fn encode_tx_proof(direction: TxProofDirection, proof_bytes: &[u8]) -> Result<String, ProofsError> {
    let mut payload = Vec::with_capacity(DIRECTION_BYTES + proof_bytes.len());
    payload.push(direction.byte());
    payload.extend_from_slice(proof_bytes);
    Ok(TX_PROOF_ARMOR.encode(&payload)?)
}

// ── get_reserve_proof workflow ───────────────────────────────────────

/// One eligible unspent output, projected out of the ledger for
/// selection. Pure data so the selection policy is unit-testable.
struct ReserveCandidate {
    txid: [u8; 32],
    vout: u32,
    amount: AtomicUnits,
    ciphertext: HybridCiphertext,
    key_image: KeyImage,
    output_key: [u8; 32],
}

/// The outputs a reserve proof may disclose: every on-chain output in the
/// balance (A17) — spendable, and incoming, which is on chain and
/// not yet in the reference block's tree. A reserve proof shows money held:
/// it needs each output's key image and location, not membership in a
/// reference tree. An in-flight send's inputs are out (their money is that
/// send's outgoing and change), as are unspendable outputs and spent ones.
/// Rows missing a key image or a source ciphertext cannot be disclosed and
/// are skipped rather than failing the proof.
fn reserve_candidates(
    transfers: &[shekyl_engine_state::TransferDetails],
    horizon: shekyl_engine_state::SpendHorizon,
    locks: &shekyl_engine_state::InFlightSpendLocks,
) -> Vec<ReserveCandidate> {
    use shekyl_engine_state::OutputState;
    transfers
        .iter()
        .filter(|td| {
            matches!(
                td.state(horizon, locks),
                OutputState::Spendable | OutputState::Incoming
            )
        })
        .filter_map(|td| {
            Some(ReserveCandidate {
                txid: td.tx_hash.to_bytes(),
                vout: u32::try_from(td.internal_output_index.to_raw()).ok()?,
                amount: td.amount(),
                ciphertext: td.source_ciphertext.clone()?,
                key_image: td.key_image?,
                output_key: td.key.compress().to_bytes(),
            })
        })
        .collect()
}

/// Prove control of unspent balance (contract `GetReserveProofParams`).
/// `amount = None` proves every eligible output (prove-all, capped at
/// [`MAX_RESERVE_PROOF_LOCATORS`] largest); `Some` selects a minimal
/// largest-first subset covering at least that amount.
pub(crate) async fn get_reserve_proof<D: Rpc>(
    ctx: &ProofsCtx<'_, D>,
    amount: Option<AtomicUnits>,
    message: &str,
) -> Result<GeneratedReserveProof, ProofsError> {
    check_proof_message(message)?;
    // Project candidates under a short read guard.
    let candidates: Vec<ReserveCandidate> = {
        let state = ctx.ledger.read();
        // Nothing scanned holds no outputs, so there is nothing to prove.
        match state.ledger.ledger.height() {
            Some(tip) => reserve_candidates(
                state.ledger.ledger.transfers(),
                shekyl_engine_state::SpendHorizon::at_tip(tip),
                &state.ledger.spend_locks(),
            ),
            None => Vec::new(),
        }
    };

    let (selected, total) = select_reserve_outputs(candidates, amount)?;

    let proof_bytes = ctx
        .key
        .generate_reserve_proof(ReserveProofRequest {
            network_id: ctx.primary_address.network.network_id(),
            address_bytes: canonical_address_bytes(&ctx.primary_address),
            message: message.as_bytes().to_vec(),
            outputs: selected
                .iter()
                .map(|c| ReserveProofOutput {
                    vout_index: u64::from(c.vout),
                    ciphertext: c.ciphertext.clone(),
                    key_image: c.key_image,
                    output_key: c.output_key,
                })
                .collect(),
        })
        .await?;

    // Locator section, in the exact per-output order of the proof
    // entries (the verifier's fetch order is the positional map).
    let mut payload = Vec::with_capacity(4 + selected.len() * LOCATOR_BYTES + proof_bytes.len());
    let count = u32::try_from(selected.len())
        .expect("selection is capped at MAX_RESERVE_PROOF_LOCATORS, which fits u32");
    payload.extend_from_slice(&count.to_le_bytes());
    for c in &selected {
        payload.extend_from_slice(&c.txid);
        payload.extend_from_slice(&c.vout.to_le_bytes());
    }
    payload.extend_from_slice(&proof_bytes);

    Ok(GeneratedReserveProof {
        proof: RESERVE_PROOF_ARMOR.encode(&payload)?,
        total,
        output_count: selected.len(),
    })
}

/// Largest-first selection (the contract's deliberate fewest-beacons
/// policy: every disclosed output is a permanent spend-detection
/// beacon, so beacon COUNT is minimized). Deterministic tie-break on
/// `(txid, vout)`. Prove-all is capped at
/// [`MAX_RESERVE_PROOF_LOCATORS`] largest outputs; an amount that the
/// cap-largest outputs cannot cover is unprovable within the locator
/// cap and refuses `-29302`.
fn select_reserve_outputs(
    mut candidates: Vec<ReserveCandidate>,
    target: Option<AtomicUnits>,
) -> Result<(Vec<ReserveCandidate>, AtomicUnits), ProofsError> {
    if candidates.is_empty() {
        return Err(ProofsError::NoProvableOutputs(
            "the wallet has no eligible unspent outputs".into(),
        ));
    }
    candidates.sort_by(|a, b| {
        b.amount
            .cmp(&a.amount)
            .then_with(|| (a.txid, a.vout).cmp(&(b.txid, b.vout)))
    });
    candidates.truncate(MAX_RESERVE_PROOF_LOCATORS);

    let mut selected = Vec::new();
    let mut total = AtomicUnits::ZERO;
    for c in candidates {
        let covered = target.is_some_and(|t| total >= t);
        if covered {
            break;
        }
        total = total
            .checked_add(c.amount)
            .ok_or(ProofsError::AmountOverflow)?;
        selected.push(c);
    }
    if let Some(t) = target {
        if total < t {
            return Err(ProofsError::NoProvableOutputs(
                "unspent total below the requested amount".into(),
            ));
        }
    }
    // A zero target is "covered" before anything is selected. An empty
    // selection proves nothing and the key actor would reject the empty
    // entry set as an internal error, so refuse with the contract's
    // no-provable-outputs shape here regardless of caller-side
    // validation (the RPC params surface refuses `amount = "0"` too).
    if selected.is_empty() {
        return Err(ProofsError::NoProvableOutputs(
            "a zero requested amount selects no outputs".into(),
        ));
    }
    Ok((selected, total))
}

// ── Wallet-less check workflows ──────────────────────────────────────

/// WALLET-LESS verification of a `shekyltxproof1.` string against the
/// chain (contract `CheckTxProofParams`). `rpc` is the verifier's
/// daemon; no wallet state is touched.
pub async fn check_tx_proof<R: Rpc>(
    rpc: &R,
    txid: [u8; 32],
    address: &ShekylAddress,
    message: &str,
    proof: &str,
) -> Result<CheckedTxProof, ProofsError> {
    check_proof_message(message)?;
    let payload = decode_proof_payload(proof, ProofKind::Tx)?;
    let (&direction_byte, proof_bytes) = payload
        .split_first()
        .ok_or_else(|| ProofsError::Malformed("empty tx-proof payload".into()))?;
    let direction = TxProofDirection::from_byte(direction_byte)?;

    let chain = ProofChainView::open(rpc).await?;
    let fetched = chain.tx(rpc, txid).await?;
    let on_chain = on_chain_outputs_of(&fetched.tx)?;
    let address_bytes = canonical_address_bytes(address);
    let network_id = address.network.network_id();

    let verify_result = match direction {
        TxProofDirection::Outbound => {
            let recipient_x25519 = address_x25519_pk(address)?;
            verify_outbound_proof(
                &network_id,
                proof_bytes,
                &txid,
                &address_bytes,
                message.as_bytes(),
                &address.spend_key,
                &recipient_x25519,
                &address.ml_kem_encap_key,
                &on_chain,
            )
        }
        TxProofDirection::Inbound => verify_inbound_proof(
            &network_id,
            proof_bytes,
            &txid,
            &address_bytes,
            message.as_bytes(),
            &address.view_key,
            &address.spend_key,
            &on_chain,
        ),
    };
    let verified = match verify_result {
        Ok(v) => v,
        // Framing failures inside proof_bytes are -29300; every other
        // refusal is the cryptographic verdict the method exists to give.
        Err(ProofError::InvalidFormat(m)) => return Err(ProofsError::Malformed(m)),
        Err(_) => return Ok(CheckedTxProof::Invalid),
    };

    let mut received = AtomicUnits::ZERO;
    let mut outputs = Vec::with_capacity(verified.len());
    for v in &verified {
        let amount = AtomicUnits::from_raw(v.amount);
        received = received
            .checked_add(amount)
            .ok_or(ProofsError::AmountOverflow)?;
        outputs.push(CheckedTxOutput {
            output_index: v.output_index as u64,
            amount,
        });
    }

    let (in_pool, confirmations) = confirmations_of(&fetched.state);
    let seal = chain.seal(rpc).await?;

    Ok(sealed_tx_verdict(
        seal,
        direction,
        received,
        outputs,
        in_pool,
        confirmations,
    ))
}

fn sealed_tx_verdict(
    _seal: super::proofs_chain_facts::SealedProofView,
    direction: TxProofDirection,
    received: AtomicUnits,
    outputs: Vec<CheckedTxOutput>,
    in_pool: bool,
    confirmations: u64,
) -> CheckedTxProof {
    CheckedTxProof::Valid {
        direction,
        received,
        outputs,
        in_pool,
        confirmations,
    }
}

/// WALLET-LESS verification of a `shekylreserveproof1.` string (contract
/// `CheckReserveProofParams`). Size caps are enforced before any daemon
/// traffic; the spent-set query forwards the proof's key images to the
/// verifier's daemon (the standard remote-daemon caveat).
pub async fn check_reserve_proof<R: Rpc>(
    rpc: &R,
    address: &ShekylAddress,
    message: &str,
    proof: &str,
) -> Result<CheckedReserveProof, ProofsError> {
    check_proof_message(message)?;
    let payload = decode_proof_payload(proof, ProofKind::Reserve)?;
    let (locators, proof_bytes) = parse_reserve_locators(&payload)?;

    let chain = ProofChainView::open(rpc).await?;

    // Fetch each locator-named tx once, in chunked batched calls
    // (pruned bodies carry everything a reserve verification needs),
    // then resolve the named outputs per locator from the map. Unique
    // txids are collected in first-seen locator order so error
    // surfacing tracks the proof's own ordering.
    let unique_txids: Vec<[u8; 32]> = {
        let mut seen = BTreeSet::new();
        locators
            .iter()
            .filter_map(|&(txid, _)| seen.insert(txid).then_some(txid))
            .collect()
    };
    let bodies = chain.txs(rpc, &unique_txids).await?;
    let mut tx_outputs: BTreeMap<[u8; 32], Vec<OnChainOutput>> = BTreeMap::new();
    for (txid, tx) in unique_txids.iter().zip(&bodies) {
        tx_outputs.insert(*txid, on_chain_outputs_of(tx)?);
    }

    let mut on_chain = Vec::with_capacity(locators.len());
    for &(txid, vout) in &locators {
        let outputs = &tx_outputs[&txid];
        let out = outputs.get(vout as usize).ok_or_else(|| {
            ProofsError::Malformed(format!(
                "locator names output {vout} of a transaction with {} outputs",
                outputs.len()
            ))
        })?;
        on_chain.push(ReserveOnChainOutput {
            output_key: out.output_key,
            commitment: out.commitment,
            enc_amount: out.enc_amount,
        });
    }

    let address_bytes = canonical_address_bytes(address);
    let verified = match verify_reserve_proof(
        &address.network.network_id(),
        proof_bytes,
        &address_bytes,
        message.as_bytes(),
        &address.spend_key,
        &on_chain,
    ) {
        Ok(v) => v,
        Err(ProofError::InvalidFormat(m)) => return Err(ProofsError::Malformed(m)),
        Err(_) => return Ok(CheckedReserveProof::Invalid),
    };

    // Cross-entry key-image uniqueness: each entry verifies
    // independently, so a proof listing the same output N times would
    // sum its amount N times — for an UNSPENT output the spent-set
    // subtraction never corrects it, and the proven reserve inflates
    // N-fold, which is exactly the claim a reserve proof exists to
    // refute. The key image is the dedup key (it is what makes an
    // entry economically distinct and what the spent set is keyed
    // on); a duplicate-bearing proof is malformed by construction —
    // the honest generator selects each output at most once.
    let mut seen_key_images = BTreeSet::new();
    for v in &verified {
        if !seen_key_images.insert(*v.key_image.as_bytes()) {
            return Err(ProofsError::Malformed(
                "reserve proof lists the same output (key image) more than once".into(),
            ));
        }
    }

    // Spent-set query: a proof over spent outputs verifies
    // cryptographically, but the spent portion is reported so the
    // verifier can subtract it.
    let key_images = verified
        .iter()
        .map(|v| shekyl_rpc_types::hash::HashHex::from_bytes(*v.key_image.as_bytes()))
        .collect();
    let statuses = chain.key_image_status(rpc, key_images).await?;

    let mut total = AtomicUnits::ZERO;
    let mut spent = AtomicUnits::ZERO;
    for (v, status) in verified.iter().zip(statuses) {
        let amount = AtomicUnits::from_raw(v.amount);
        total = total
            .checked_add(amount)
            .ok_or(ProofsError::AmountOverflow)?;
        // Typed: a fourth value is a malformed reply refused at the boundary,
        // not an integer this comparison has to guess about.
        if status != Spent::Unspent {
            spent = spent
                .checked_add(amount)
                .ok_or(ProofsError::AmountOverflow)?;
        }
    }

    let seal = chain.seal(rpc).await?;

    Ok(sealed_reserve_verdict(seal, total, spent, verified.len()))
}

fn sealed_reserve_verdict(
    _seal: super::proofs_chain_facts::SealedProofView,
    total: AtomicUnits,
    spent: AtomicUnits,
    output_count: usize,
) -> CheckedReserveProof {
    CheckedReserveProof::Valid {
        total,
        spent,
        output_count,
    }
}

// ── Framing helpers ──────────────────────────────────────────────────

/// The two kinds of proof string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProofKind {
    Tx,
    Reserve,
}

impl ProofKind {
    fn armor(self) -> Armor {
        match self {
            Self::Tx => TX_PROOF_ARMOR,
            Self::Reserve => RESERVE_PROOF_ARMOR,
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Tx => Self::Reserve,
            Self::Reserve => Self::Tx,
        }
    }

    /// What the kind is called where a user reads it.
    fn noun(self) -> &'static str {
        match self {
            Self::Tx => "payment proof",
            Self::Reserve => "reserve proof",
        }
    }
}

/// Read a proof string of `kind`: its prefix, its length (before any
/// decoding, against the kind's cap), its base64url and its checksum.
fn decode_proof_payload(proof: &str, kind: ProofKind) -> Result<Vec<u8>, ProofsError> {
    let armor = kind.armor();
    let malformed = |why: String| ProofsError::Malformed(why);
    let unarmored = armor.decode(proof).map_err(|e| match e {
        ArmorError::MissingPrefix if proof.trim().starts_with(kind.other().armor().prefix()) => {
            malformed(format!(
                "this is a {}, not a {}",
                kind.other().noun(),
                kind.noun()
            ))
        }
        ArmorError::MissingPrefix => malformed(format!(
            "not a {}: it does not start with {}",
            kind.noun(),
            armor.prefix()
        )),
        ArmorError::OverCeiling => malformed(format!(
            "longer than the largest {} ({} characters)",
            kind.noun(),
            armor.max_armored_len()
        )),
        other => malformed(format!("not a {}: {other}", kind.noun())),
    })?;
    unarmored.into_payload().map_err(|e| match e {
        ArmorError::Damaged => ProofsError::Damaged,
        other => malformed(format!("not a {}: {other}", kind.noun())),
    })
}

/// Refuse a message longer than [`MAX_PROOF_MESSAGE_BYTES`]. Each of the
/// four workflows calls it; a server checking its parameters before it
/// waits on anything calls it too, so the refusal has one text.
///
/// # Errors
///
/// [`ProofsError::MessageTooLong`].
pub fn check_proof_message(message: &str) -> Result<(), ProofsError> {
    if message.len() > MAX_PROOF_MESSAGE_BYTES {
        return Err(ProofsError::MessageTooLong {
            len: message.len(),
            max: MAX_PROOF_MESSAGE_BYTES,
        });
    }
    Ok(())
}

/// One reserve-proof locator: `(txid, vout_index)`.
type ReserveLocator = ([u8; 32], u32);

/// Parse the reserve-proof locator section
/// (`count[u32 LE] ‖ (txid[32] ‖ vout[u32 LE]) × count`), enforcing the
/// locator-count cap **before any daemon fetch**, and return the
/// locators plus the trailing `shekyl-proofs` wire blob.
fn parse_reserve_locators(payload: &[u8]) -> Result<(Vec<ReserveLocator>, &[u8]), ProofsError> {
    if payload.len() < 4 {
        return Err(ProofsError::Malformed(
            "reserve payload too short for the locator count".into(),
        ));
    }
    let count = u32::from_le_bytes(payload[..4].try_into().expect("4-byte slice")) as usize;
    if count == 0 {
        return Err(ProofsError::Malformed(
            "reserve proof discloses zero outputs".into(),
        ));
    }
    if count > MAX_RESERVE_PROOF_LOCATORS {
        return Err(ProofsError::Malformed(format!(
            "locator count {count} exceeds the {MAX_RESERVE_PROOF_LOCATORS} cap"
        )));
    }
    let locator_section = count * LOCATOR_BYTES;
    let Some(proof_bytes) = payload.get(4 + locator_section..) else {
        return Err(ProofsError::Malformed(
            "reserve payload too short for its locator section".into(),
        ));
    };
    let mut locators = Vec::with_capacity(count);
    for i in 0..count {
        let off = 4 + i * LOCATOR_BYTES;
        let txid: [u8; 32] = payload[off..off + 32].try_into().expect("32-byte slice");
        let vout = u32::from_le_bytes(
            payload[off + 32..off + 36]
                .try_into()
                .expect("4-byte slice"),
        );
        locators.push((txid, vout));
    }
    Ok((locators, proof_bytes))
}

// ── Engine delegators (thin shell; assemble the ctx and forward) ─────

// `L = LocalLedger` and `F = WalletFile`: the workflows read through
// `LocalLedger`'s lock (the same specialization as `Engine::ledger` and
// the `staking_read` impl block, which also pins this `allow` shape —
// the engine-composition traits are deliberately crate-private).
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: EconomicsEngine,
        R: RefreshEngine,
        P: PendingTxEngine,
    > Engine<S, D, LocalLedger, E, R, P, shekyl_engine_file::WalletFile>
{
    /// Assemble the proofs workflow context from engine capabilities.
    fn proofs_ctx(&self) -> ProofsCtx<'_, D> {
        ProofsCtx {
            key: &self.key,
            daemon: &self.daemon,
            ledger: self.ledger.as_ref(),
            primary_address: self.primary_address(),
        }
    }

    /// Generate a payment proof for `txid` bound to `counterparty`
    /// (contract `get_tx_proof`). Direction is selected by
    /// decoded-address ownership — the wallet's own primary address
    /// selects INBOUND, anything else OUTBOUND. See [`ProofsError`] for
    /// the refusal cases and their contract codes.
    pub async fn get_tx_proof(
        &self,
        txid: TxHash,
        counterparty: &ShekylAddress,
        message: &str,
    ) -> Result<GeneratedTxProof, ProofsError> {
        get_tx_proof(&self.proofs_ctx(), txid, counterparty, message).await
    }

    /// Prove control of unspent balance (contract `get_reserve_proof`).
    /// FULL wallets only; `amount = None` proves the full eligible
    /// balance. The proof string is a permanent disclosure artifact —
    /// see the contract's DISCLOSURE SEMANTICS block.
    pub async fn get_reserve_proof(
        &self,
        amount: Option<AtomicUnits>,
        message: &str,
    ) -> Result<GeneratedReserveProof, ProofsError> {
        get_reserve_proof(&self.proofs_ctx(), amount, message).await
    }
}

#[cfg(test)]
#[path = "proofs_tests.rs"]
mod tests;
