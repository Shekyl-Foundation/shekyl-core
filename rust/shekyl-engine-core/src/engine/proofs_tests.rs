// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the Engine proofs workflow (`engine/proofs.rs`).
//!
//! Wired as a `#[path]` child of `proofs::tests`, so `use super::*`
//! resolves into the workflow module and private items stay testable;
//! the sibling file exists so the decomposition ratchet counts the
//! workflow file, not its test suite (the
//! `transfer/transfer_pending_tx_tests.rs` pattern).

use super::*;
// Named rather than inherited through `use super::*`: these are wire types
// the fixtures build with, not workflow items, and the proofs module no
// longer imports them now that the chain-facing half owns that work.
use shekyl_types::{ArchivalLength, BlockHash, PrunableHash};
use shekyl_wire::{Ct, Transaction};

use shekyl_address::Network;
use shekyl_encoding::armor::Armor;

fn test_address() -> ShekylAddress {
    ShekylAddress::new(
        Network::Mainnet,
        [0xAA; 32],
        [0xBB; 32],
        [0xEE; 48],
        [0xa5; shekyl_address::CLAIM_ANCHOR_LEN],
        vec![0xCC; 1184],
    )
}

// ── canonical address bytes ──────────────────────────────────────

#[test]
fn canonical_address_bytes_layout_is_pinned() {
    let addr = test_address();
    let bytes = canonical_address_bytes(&addr);
    assert_eq!(bytes.len(), 32 + 32 + 1184);
    assert_eq!(&bytes[..32], &[0xAA; 32]);
    assert_eq!(&bytes[32..64], &[0xBB; 32]);
    assert_eq!(&bytes[64..], &[0xCC; 1184][..]);
    // An address and only an address: the network a proof is valid on is the
    // envelope's binding, not these bytes (the signing envelope §2.3), so the
    // same keys on another network are the same bytes.
    let mut other = addr.clone();
    other.network = Network::Testnet;
    assert_eq!(canonical_address_bytes(&other), bytes);
}

// ── tx-proof framing ─────────────────────────────────────────────

#[test]
fn tx_proof_direction_bytes_round_trip() {
    for d in [TxProofDirection::Outbound, TxProofDirection::Inbound] {
        assert_eq!(TxProofDirection::from_byte(d.byte()).unwrap(), d);
    }
    assert!(matches!(
        TxProofDirection::from_byte(0x00),
        Err(ProofsError::Malformed(_))
    ));
    assert!(matches!(
        TxProofDirection::from_byte(0x03),
        Err(ProofsError::Malformed(_))
    ));
}

#[test]
fn tx_proof_encoding_round_trips_direction_and_body() {
    let body = vec![0x42u8; 101];
    let encoded = encode_tx_proof(TxProofDirection::Outbound, &body).unwrap();
    let payload = decode_proof_payload(&encoded, ProofKind::Tx).unwrap();
    assert_eq!(payload[0], DIRECTION_OUTBOUND);
    assert_eq!(&payload[1..], &body[..]);
}

/// A reserve proof given to the payment check, and a payment proof given
/// to the reserve check, are refused by their prefix, and the refusal
/// says which kind the string is.
#[test]
fn a_proof_of_the_other_kind_is_refused_by_its_prefix() {
    let reserve = RESERVE_PROOF_ARMOR.encode(&[1, 2, 3]).unwrap();
    let tx = TX_PROOF_ARMOR.encode(&[DIRECTION_INBOUND, 2, 3]).unwrap();
    let Err(ProofsError::Malformed(detail)) = decode_proof_payload(&reserve, ProofKind::Tx) else {
        panic!("a reserve proof is not a payment proof");
    };
    assert_eq!(detail, "this is a reserve proof, not a payment proof");
    let Err(ProofsError::Malformed(detail)) = decode_proof_payload(&tx, ProofKind::Reserve) else {
        panic!("a payment proof is not a reserve proof");
    };
    assert_eq!(detail, "this is a payment proof, not a reserve proof");
}

/// A Bech32m proof, the form before the armor, is not read: there is no
/// reader for it.
#[test]
fn a_bech32m_proof_is_not_a_proof() {
    let old = shekyl_encoding::encode_blob("shekylreserveproof", &[1, 2, 3]).unwrap();
    assert!(matches!(
        decode_proof_payload(&old, ProofKind::Reserve),
        Err(ProofsError::Malformed(_))
    ));
}

/// A proof has one string, as an address does (R-23): the upper-cased
/// spelling of a valid proof is refused.
#[test]
fn decode_refuses_an_uppercase_spelling() {
    let encoded = encode_tx_proof(TxProofDirection::Inbound, &[7u8; 10]).unwrap();
    assert!(matches!(
        decode_proof_payload(&encoded.to_uppercase(), ProofKind::Tx),
        Err(ProofsError::Malformed(_))
    ));
    let payload = decode_proof_payload(&encoded, ProofKind::Tx).unwrap();
    assert_eq!(payload[0], DIRECTION_INBOUND);
}

/// A string one character longer than the largest reserve proof is
/// refused for its length, before it is decoded: the string is otherwise
/// valid, its checksum included, so only the length check refuses it.
#[test]
fn a_proof_one_character_over_the_limit_is_refused_before_decoding() {
    let wider = Armor::new(
        RESERVE_PROOF_PREFIX,
        RESERVE_PROOF_CHECKSUM_DOMAIN,
        MAX_DECODED_PROOF_BYTES + 3,
    );
    // Over by whole bytes until the string is over by one character.
    let mut extra = 1;
    let over = loop {
        let s = wider
            .encode(&vec![0u8; MAX_DECODED_PROOF_BYTES + extra])
            .unwrap();
        if s.len() > RESERVE_PROOF_ARMOR.max_armored_len() {
            break s;
        }
        extra += 1;
    };
    assert_eq!(over.len(), RESERVE_PROOF_ARMOR.max_armored_len() + 1);
    assert!(wider.decode(&over).unwrap().payload().is_ok());
    let Err(ProofsError::Malformed(detail)) = decode_proof_payload(&over, ProofKind::Reserve)
    else {
        panic!("one character over the limit must be refused");
    };
    assert_eq!(
        detail,
        format!(
            "longer than the largest reserve proof ({} characters)",
            RESERVE_PROOF_ARMOR.max_armored_len()
        )
    );
}

/// The largest reserve proof is the cap's, and is read.
#[test]
fn the_largest_reserve_proof_is_read() {
    let largest = RESERVE_PROOF_ARMOR
        .encode(&vec![0u8; MAX_DECODED_PROOF_BYTES])
        .unwrap();
    assert_eq!(largest.len(), RESERVE_PROOF_ARMOR.max_armored_len());
    assert_eq!(
        decode_proof_payload(&largest, ProofKind::Reserve)
            .unwrap()
            .len(),
        MAX_DECODED_PROOF_BYTES
    );
}

/// A message longer than the bound is refused on all four methods' path.
#[test]
fn a_message_over_the_bound_is_refused() {
    assert!(check_proof_message(&"m".repeat(MAX_PROOF_MESSAGE_BYTES)).is_ok());
    assert!(matches!(
        check_proof_message(&"m".repeat(MAX_PROOF_MESSAGE_BYTES + 1)),
        Err(ProofsError::MessageTooLong { len, max })
            if len == MAX_PROOF_MESSAGE_BYTES + 1 && max == MAX_PROOF_MESSAGE_BYTES
    ));
}

// ── reserve locator framing ──────────────────────────────────────

fn locator_payload(locators: &[([u8; 32], u32)], proof: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&u32::try_from(locators.len()).unwrap().to_le_bytes());
    for (txid, vout) in locators {
        payload.extend_from_slice(txid);
        payload.extend_from_slice(&vout.to_le_bytes());
    }
    payload.extend_from_slice(proof);
    payload
}

#[test]
fn reserve_locators_round_trip() {
    let locators = vec![([0x11; 32], 0u32), ([0x22; 32], 7u32)];
    let proof = vec![0xEE; 64];
    let payload = locator_payload(&locators, &proof);
    let (parsed, rest) = parse_reserve_locators(&payload).unwrap();
    assert_eq!(parsed, locators);
    assert_eq!(rest, &proof[..]);
}

#[test]
fn reserve_locators_reject_zero_count() {
    let payload = locator_payload(&[], &[0xEE; 8]);
    assert!(matches!(
        parse_reserve_locators(&payload),
        Err(ProofsError::Malformed(_))
    ));
}

#[test]
fn reserve_locators_enforce_count_cap_before_parsing() {
    // Claims u32::MAX locators with a tiny body: must refuse on the
    // count alone (the four-billion-fetch amplification lever).
    let mut payload = u32::MAX.to_le_bytes().to_vec();
    payload.extend_from_slice(&[0u8; 40]);
    assert!(matches!(
        parse_reserve_locators(&payload),
        Err(ProofsError::Malformed(_))
    ));
}

#[test]
fn reserve_locators_reject_truncated_section() {
    // Claims 2 locators but carries only one.
    let mut payload = 2u32.to_le_bytes().to_vec();
    payload.extend_from_slice(&[0x11; LOCATOR_BYTES]);
    assert!(matches!(
        parse_reserve_locators(&payload),
        Err(ProofsError::Malformed(_))
    ));
}

// ── reserve selection policy ─────────────────────────────────────

fn candidate(tag: u8, amount: u64) -> ReserveCandidate {
    ReserveCandidate {
        txid: [tag; 32],
        vout: u32::from(tag),
        amount: AtomicUnits::from_raw(amount),
        ciphertext: HybridCiphertext {
            x25519: [tag; 32],
            ml_kem: vec![tag; 4],
        },
        key_image: KeyImage::from_canonical_bytes([tag; 32]),
        output_key: [tag; 32],
    }
}

/// One ledger row, disclosable (key image and source ciphertext set),
/// eligible at `eligible` (tagged `tag` throughout).
fn row(tag: u8, amount: u64, eligible: u64) -> shekyl_engine_state::TransferDetails {
    shekyl_engine_state::TransferDetails {
        tx_hash: shekyl_types::TxHash::from_bytes([tag; 32]),
        internal_output_index: shekyl_types::OutputIndexInTx::from_raw(0),
        global_output_index: shekyl_types::GlobalOutputIndex::from_raw(u64::from(tag)),
        block_height: shekyl_types::BlockHeight::from_raw(eligible.saturating_sub(10)),
        key: curve25519_dalek::constants::ED25519_BASEPOINT_POINT,
        commitment: shekyl_engine_state::OutputCommitment::of(
            &shekyl_curve_primitives::Commitment::new(curve25519_dalek::Scalar::ZERO, amount),
        ),
        payment_id: None,
        spent: false,
        spent_height: None,
        key_image: Some(KeyImage::from_canonical_bytes([tag; 32])),
        spending_tx_hash: None,
        source_ciphertext: Some(HybridCiphertext {
            x25519: [tag; 32],
            ml_kem: vec![tag; 4],
        }),
        output_handle: None,
        eligible_height: shekyl_types::BlockHeight::from_raw(eligible),
        leaf_mark: shekyl_engine_state::LeafMark::Spendable,
        fcmp_precomputed_path: None,
        receive_attribution: shekyl_engine_state::ReceiveAttribution::default(),
    }
}

/// A reserve proof discloses money held: every on-chain output in the
/// balance. An output still incoming (on chain, not yet in the reference
/// block's tree) is a candidate, as is a spendable one; an
/// in-flight send's input, an unspendable output and a spent one are not.
/// Bites if the candidates go back to the spendable set (the incoming
/// output drops out).
#[test]
fn a_reserve_proof_includes_money_still_incoming() {
    use shekyl_engine_state::{SendInputRef, SendJournalBlock, SpendHorizon, UnspendableReason};
    let tip = 1_000;
    let spendable = row(1, 100, 10);
    let incoming = row(2, 200, tip - 1);
    let in_flight = row(4, 400, 10);
    let mut unspendable = row(5, 500, 10);
    unspendable.leaf_mark =
        shekyl_engine_state::LeafMark::Unspendable(UnspendableReason::PqcLeafMismatch);
    let mut spent = row(6, 600, 10);
    spent.spent = true;

    let mut journal = SendJournalBlock::empty();
    journal.record_dispatched(
        [9; 32],
        shekyl_engine_state::DispatchHeights {
            dispatched_at: shekyl_types::BlockHeight::from_raw(tip),
            reference: shekyl_types::BlockHeight::from_raw(tip),
        },
        0,
        Vec::new(),
        shekyl_engine_state::SentInputs {
            signer: shekyl_engine_state::KeySet::Principal,
            refs: vec![SendInputRef {
                gindex: 4,
                amount: 400,
            }],
        },
        vec![0xAA],
    );
    assert!(journal.stamp_lock_baseline(&[9; 32], tip));

    let candidates = reserve_candidates(
        &[spendable, incoming, in_flight, unspendable, spent],
        SpendHorizon::at_tip(
            shekyl_types::BlockHeight::from_raw(tip),
            shekyl_engine_state::MIN_REORG_DEPTH,
        ),
        &journal.spend_locks(),
    );
    let mut tags: Vec<u8> = candidates.iter().map(|c| c.txid[0]).collect();
    tags.sort_unstable();
    assert_eq!(tags, vec![1, 2], "spendable and incoming");
}

#[test]
fn selection_is_largest_first_and_minimal_for_amount_bounds() {
    let candidates = vec![candidate(1, 100), candidate(2, 500), candidate(3, 300)];
    let (selected, total) =
        select_reserve_outputs(candidates, Some(AtomicUnits::from_raw(600))).unwrap();
    // 500 + 300 covers 600; the 100 output stays undisclosed.
    assert_eq!(selected.len(), 2);
    assert_eq!(selected[0].amount, AtomicUnits::from_raw(500));
    assert_eq!(selected[1].amount, AtomicUnits::from_raw(300));
    assert_eq!(total, AtomicUnits::from_raw(800));
}

#[test]
fn selection_prove_all_takes_everything() {
    let candidates = vec![candidate(1, 100), candidate(2, 500)];
    let (selected, total) = select_reserve_outputs(candidates, None).unwrap();
    assert_eq!(selected.len(), 2);
    assert_eq!(total, AtomicUnits::from_raw(600));
}

#[test]
fn selection_refuses_insufficient_total() {
    let candidates = vec![candidate(1, 100)];
    assert!(matches!(
        select_reserve_outputs(candidates, Some(AtomicUnits::from_raw(200))),
        Err(ProofsError::NoProvableOutputs(_))
    ));
}

#[test]
fn selection_refuses_empty_candidate_set() {
    assert!(matches!(
        select_reserve_outputs(Vec::new(), None),
        Err(ProofsError::NoProvableOutputs(_))
    ));
}

#[test]
fn selection_refuses_zero_amount_target() {
    // A zero target is "covered" before anything is selected; the
    // empty selection must refuse as NoProvableOutputs here rather
    // than reach the key actor with zero entries and surface as an
    // internal key-engine error.
    let candidates = vec![candidate(1, 100)];
    assert!(matches!(
        select_reserve_outputs(candidates, Some(AtomicUnits::ZERO)),
        Err(ProofsError::NoProvableOutputs(_))
    ));
}

// ── KeyEngineError → ProofsError mapping ─────────────────────────

#[test]
fn key_engine_proof_errors_keep_their_typed_class() {
    // The KeyEngineError::Proof wrap exists so structural proof
    // rejections stay discriminable from crypto failures: it must
    // map to the typed Generate arm, not stringify into Key.
    let structural =
        KeyEngineError::Proof(ProofError::InvalidFormat("no outputs specified".into()));
    assert!(matches!(
        ProofsError::from(structural),
        ProofsError::Generate(ProofError::InvalidFormat(_))
    ));

    // Every other actor failure stays in the rendered Key class.
    let stopped = KeyEngineError::KeyActorUnavailable;
    assert!(matches!(ProofsError::from(stopped), ProofsError::Key(_)));
}

// ── wallet-less check workflows over a mock daemon ───────────────
//
// End-to-end round trips for `check_tx_proof` / `check_reserve_proof`:
// real key material (`LocalKeys::from_test_seed`), real constructed
// outputs, a real serialized pruned wire transaction served by a mock
// `Rpc`, and the full armor + locator framing in between. This is
// the WI-RPC-3 generate→check gate at the workflow layer (the RPC
// handler above it is a thin parameter mapper with its own tests).
mod check_workflows {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    use shekyl_proofs::tx_proof::{generate_outbound_proof, generate_outbound_proof_with_secrets};

    use shekyl_crypto_pq::output::{
        compute_output_key_image, construct_output, recover_combined_ss, OutputData,
    };
    use shekyl_curve_generators::biased_hash_to_point;
    use shekyl_scanner::extra::ExtraField;
    use shekyl_wire::{CtBase, Input, Output, TxPrefix};

    use crate::engine::local_keys::LocalKeys;
    use crate::engine::proof_bridge;
    use crate::engine::proof_bridge::discover_recipient_outputs;
    use shekyl_rpc_types::hash::HashHex;
    use shekyl_rpc_types::kinds::{Bytes, Count, Height, Size, Time};
    use shekyl_rpc_types::nullable::Nullable;

    /// Deterministic wallet under test (testnet raw-seed derivation).
    const TEST_SEED: [u8; 32] = [0xA7; 32];
    /// Sender-side tx key for `construct_output` — the retained
    /// secret an OUTBOUND proof signs with.
    const TX_KEY_SECRET: [u8; 32] = [11u8; 32];
    /// Challenge message bound into every generated proof.
    const MSG: &str = "WI-RPC-3 check round trip";
    /// Mock daemon chain height (block COUNT, per `get_height`; the wire
    /// carries the tip, one less).
    const CHAIN_HEIGHT: usize = 108;
    /// The fixture tx's 0-based block height; with the height above
    /// the contract pin yields 8 confirmations.
    const TX_BLOCK_HEIGHT: u64 = 100;
    /// Amounts paid to the wallet at vout 0 and vout 1.
    const AMOUNTS: [u64; 2] = [5_000, 7_500];

    /// Canned daemon: serves `tx_list` (pruned bodies by
    /// txid hex, `{"missing": null}` for anything else), `chain_height`, and
    /// `chain_spent` from fixed tables. Counts
    /// `tx_list` calls so tests can pin the batching
    /// behavior (one chunked call, not one call per txid).
    #[derive(Clone)]
    struct MockRpc {
        /// txid hex → pruned body hex.
        txs: Arc<BTreeMap<String, String>>,
        /// `chain_spent` reply, positional (0 unspent, 1 chain, 2 txpool).
        spent_status: Arc<Vec<u64>>,
        height: usize,
        /// Number of `tx_list` requests served.
        tx_list_calls: Arc<AtomicUsize>,
        /// txid hexes the daemon reports from its POOL rather than the
        /// chain — the reserve path must refuse these, the tx-proof
        /// path must report them honestly.
        pooled: Arc<std::collections::BTreeSet<String>>,
        /// Selects [`crate::engine::test_support::daemon_status`]'s
        /// syncing reply. This double does not build a status document.
        synchronized: bool,
        /// The re-read of the witness tip returns a different hash than
        /// `daemon_status` recorded. A verdict from this double is a failed seal.
        witness_replaced: bool,
    }

    /// A `block_header_show` reply for the witness re-read: the header at
    /// `height` under `hash`, every other member unremarkable.
    fn witness_block_header(height: u64, hash: [u8; 32]) -> serde_json::Value {
        let zero = "00".repeat(32);
        serde_json::json!({
            "height": height, "hash": hex::encode(hash), "parent": zero,
            "version_major": 1, "version_minor": 1, "time": 0, "nonce": 0,
            "orphan": false, "depth": 0, "difficulty": "0x1",
            "difficulty_cumulative": "0x1", "reward": "0", "weight": 0,
            "weight_longterm": null, "tx_count": 0, "coinbase": zero,
            "curve_root": zero, "section_root": zero,
        })
    }

    impl Rpc for MockRpc {
        async fn post(&self, body: Vec<u8>) -> Result<Vec<u8>, RpcError> {
            use crate::engine::test_support::{
                method_name, requested_method, requested_params, result_envelope,
            };
            use shekyl_rpc_client::wire;
            let method = requested_method(&body);
            let params = requested_params(&body);
            let result = if method == method_name::<wire::TxList>() {
                self.tx_list_calls.fetch_add(1, Ordering::SeqCst);
                let ids = params["id"].as_array().expect("tx_list names ids").clone();
                let slots: Vec<serde_json::Value> = ids
                    .iter()
                    .map(|id| {
                        let h = id.as_str().expect("an id is hex");
                        match self.txs.get(h) {
                            // Built from the wire type, so the double cannot
                            // describe a shape the daemon does not produce.
                            Some(body_hex) => {
                                let pooled = self.pooled.contains(h);
                                serde_json::to_value(wire::tx::TxEntry {
                                    id: HashHex::from_hex(h).expect("txid is 32 bytes of hex"),
                                    body: Bytes(hex::decode(body_hex).expect("fixture hex")),
                                    // The proofs read asks with `prune`.
                                    prunable_hash: shekyl_rpc_types::kinds::Asked::Present(
                                        HashHex::ZERO,
                                    ),
                                    pqc_auth_hash: shekyl_rpc_types::kinds::Asked::Present(
                                        Nullable(None),
                                    ),
                                    archival_size: shekyl_rpc_types::kinds::Asked::Present(Size(0)),
                                    pooled,
                                    mined_height: (!pooled)
                                        .then_some(Height(TX_BLOCK_HEIGHT))
                                        .into(),
                                    // Derived, not invented: the daemon
                                    // computes this against the tip it read
                                    // for the whole gather.
                                    confirmations: (!pooled)
                                        .then_some(Count(CHAIN_HEIGHT as u64 - TX_BLOCK_HEIGHT))
                                        .into(),
                                    mined_time: (!pooled).then_some(Time(0)).into(),
                                    output_index: Vec::new(),
                                    public: pooled.then_some(true).into(),
                                })
                                .expect("wire type serializes")
                            }
                            None => serde_json::json!({ "missing": null }),
                        }
                    })
                    .collect();
                serde_json::Value::Array(slots)
            } else if method == method_name::<wire::DaemonStatus>() {
                crate::engine::test_support::daemon_status(self.height as u64, !self.synchronized)
            } else if method == method_name::<wire::BlockHeaderShow>() {
                let height = params["height"].as_u64().expect("height is a number");
                let mut hash = crate::engine::test_support::test_block_hash_at(height).to_bytes();
                if self.witness_replaced {
                    hash[0] ^= 0xff;
                }
                witness_block_header(height, hash)
            } else if method == method_name::<wire::ChainHeight>() {
                serde_json::json!({
                    "height": self.height as u64 - 1,
                    "hash": "00".repeat(32),
                    "writer": {"live": null},
                })
            } else if method == method_name::<wire::ChainSpent>() {
                let asked = params["key_image"].as_array().expect("key images").len();
                let spent: Vec<&str> = (0..asked)
                    .map(|i| match self.spent_status.get(i).copied().unwrap_or(0) {
                        0 => "unspent",
                        1 => "chain",
                        2 => "txpool",
                        other => panic!("fixture status {other} is not a state"),
                    })
                    .collect();
                serde_json::json!(spent)
            } else {
                panic!("mock daemon does not serve {method}")
            };
            Ok(result_envelope(&result))
        }
    }

    struct CheckFixture {
        local: LocalKeys,
        address: ShekylAddress,
        txid: [u8; 32],
        outputs: Vec<OutputData>,
        rpc: MockRpc,
    }

    fn ciphertext_of(od: &OutputData) -> HybridCiphertext {
        HybridCiphertext {
            x25519: od.kem_ciphertext_x25519,
            ml_kem: od.kem_ciphertext_ml_kem.clone(),
        }
    }

    /// Build the wallet, a canonical 2-output pruned spend paying it
    /// at vout 0 and 1, and a mock daemon serving that tx.
    fn make_fixture(spent_status: Vec<u64>) -> CheckFixture {
        let local = LocalKeys::from_test_seed(TEST_SEED);
        let keys = local.keys();

        let tx_key = shekyl_crypto_pq::TxKey::seeded(TX_KEY_SECRET);
        let positions = tx_key.output_positions(AMOUNTS.len());
        let outputs: Vec<OutputData> = AMOUNTS
            .iter()
            .enumerate()
            .map(|(i, &amount)| {
                construct_output(
                    positions.at(u64::try_from(i).unwrap()).unwrap(),
                    shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                        keys.spend_pk.as_canonical_bytes(),
                        &keys.x25519_pk,
                        &keys.ml_kem_ek,
                        keys.claim_anchor(),
                    ),
                    amount,
                )
                .expect("construct_output succeeds for synthetic outputs")
            })
            .collect();

        // One concatenated hybrid KEM blob (x25519 ‖ ml_kem per
        // output, vout order) in a single 0x06 extra field — the
        // layout `chain_tx_of` slices at the wire `0x06` field's
        // offsets — plus the 0x07 leaf entries the same transaction must
        // carry (CEN-I19: one field of each, 1120·n and 64·n). The KEM
        // payloads are the real per-output ciphertexts this test needs;
        // the leaf entries are the outputs' real `CM ‖ record` (PL-D3), since
        // admission checks every entry's commitment point.
        let mut kem_blob = Vec::new();
        let mut leaf_blob = Vec::new();
        for od in &outputs {
            kem_blob.extend_from_slice(&od.kem_ciphertext_x25519);
            kem_blob.extend_from_slice(&od.kem_ciphertext_ml_kem);
            leaf_blob.extend_from_slice(&od.pqc_leaf.entry_bytes());
        }
        // `R` first, as the builder writes it: an OUTBOUND proof's seed is
        // checked against it.
        let mut extra = ExtraField::PublicKey(tx_key.public()).serialize();
        extra.extend_from_slice(&ExtraField::PqcKemCiphertext(kem_blob).serialize());
        extra.extend_from_slice(&ExtraField::PqcLeafEntries(leaf_blob).serialize());

        let tx = Transaction {
            prefix: TxPrefix {
                unlock_time: TxPrefix::NO_UNLOCK_TIME,
                inputs: vec![Input::fcmp_spend(shekyl_types::KeyImage::from_bytes(
                    [0x42u8; 32],
                ))],
                outputs: outputs
                    .iter()
                    .map(|od| Output {
                        amount: 0,
                        key: od.output_key,
                        view_tag: od.view_tag_prefilter,
                    })
                    .collect(),
                extra,
            },
            ct: Ct::Fcmp {
                fee: 0,
                reference_block: BlockHash::NULL,
                base: CtBase {
                    enc_amounts: outputs
                        .iter()
                        .map(|od| od.enc_amount_wire().to_bytes())
                        .collect(),
                    enc_labels: outputs
                        .iter()
                        .map(|od| od.enc_label_wire().to_bytes())
                        .collect(),
                    commitments: outputs.iter().map(|od| od.commitment).collect(),
                },
                pqc_auths: vec![],
                prunable: None,
            },
        };

        // The txid is DERIVED from the body, not chosen. `parse_tx_batch`
        // used to associate a pruned reply by the daemon's `tx_hash` label
        // alone, and this fixture's previous `[0x77; 32]` was simple only
        // because of it — a body under a label that was not its own is the
        // substitution a hostile daemon performs, and the proofs path is
        // exactly where it lands. The mock serves `prunable_hash: ZERO`, so
        // that is the digest the identity mixes.
        let txid = tx
            .hash_with_supplied_components(
                None,
                PrunableHash::from_bytes([0u8; 32]),
                ArchivalLength::ZERO,
            )
            .to_bytes();
        let mut txs = BTreeMap::new();
        txs.insert(hex::encode(txid), hex::encode(tx.serialize()));

        let address = keys.to_address(Network::Testnet);

        CheckFixture {
            address,
            txid,
            outputs,
            rpc: MockRpc {
                txs: Arc::new(txs),
                spent_status: Arc::new(spent_status),
                height: CHAIN_HEIGHT,
                tx_list_calls: Arc::new(AtomicUsize::new(0)),
                pooled: Arc::new(std::collections::BTreeSet::new()),
                synchronized: true,
                witness_replaced: false,
            },
            local,
        }
    }

    /// Generate the wallet's INBOUND proof over both fixture outputs
    /// and frame it exactly as the workflow does.
    fn inbound_proof_string(fx: &CheckFixture) -> String {
        let bytes = proof_bridge::generate_inbound_proof(
            &fx.local,
            &InboundProofRequest {
                network_id: fx.address.network.network_id(),
                txid: fx.txid,
                address_bytes: canonical_address_bytes(&fx.address),
                message: MSG.as_bytes().to_vec(),
                outputs: fx
                    .outputs
                    .iter()
                    .enumerate()
                    .map(|(i, od)| InboundProofOutput {
                        vout_index: u32::try_from(i).unwrap(),
                        ciphertext: ciphertext_of(od),
                    })
                    .collect(),
            },
        )
        .expect("inbound generation succeeds");
        encode_tx_proof(TxProofDirection::Inbound, &bytes).expect("armor encode")
    }

    /// The wallet's canonical key image for a fixture output —
    /// recipient-side decap + `x = ho + b` key-image computation,
    /// the same chain the claim path runs.
    fn key_image_of(fx: &CheckFixture, vout: u64) -> KeyImage {
        let od = &fx.outputs[usize::try_from(vout).unwrap()];
        let keys = &fx.local.keys();
        let ss = recover_combined_ss(
            keys.view_sk.as_canonical_bytes(),
            keys.ml_kem_dk.as_canonical_bytes(),
            &od.kem_ciphertext_x25519,
            &od.kem_ciphertext_ml_kem,
        )
        .expect("decap of a self-paid ciphertext succeeds");
        let hp = biased_hash_to_point(od.output_key).compress().to_bytes();
        compute_output_key_image(&ss.0, vout, keys.spend_sk.as_canonical_bytes(), &hp)
            .expect("key image computes")
            .key_image
    }

    /// Generate a reserve proof over both fixture outputs and frame
    /// it (locator section + armor) exactly as the workflow does.
    fn reserve_proof_string(fx: &CheckFixture) -> String {
        let bytes = proof_bridge::generate_reserve_proof(
            &fx.local,
            &ReserveProofRequest {
                network_id: fx.address.network.network_id(),
                address_bytes: canonical_address_bytes(&fx.address),
                message: MSG.as_bytes().to_vec(),
                outputs: fx
                    .outputs
                    .iter()
                    .enumerate()
                    .map(|(i, od)| {
                        let vout = u64::try_from(i).unwrap();
                        ReserveProofOutput {
                            vout_index: vout,
                            ciphertext: ciphertext_of(od),
                            key_image: key_image_of(fx, vout),
                            output_key: od.output_key,
                        }
                    })
                    .collect(),
            },
        )
        .expect("reserve generation succeeds");
        let payload = locator_payload(&[(fx.txid, 0), (fx.txid, 1)], &bytes);
        RESERVE_PROOF_ARMOR.encode(&payload).expect("armor encode")
    }

    #[tokio::test]
    async fn check_inbound_tx_proof_round_trips_over_the_mock_daemon() {
        let fx = make_fixture(vec![]);
        let proof = inbound_proof_string(&fx);

        let checked = check_tx_proof(&fx.rpc, fx.txid, &fx.address, MSG, &proof)
            .await
            .expect("check succeeds");
        let CheckedTxProof::Valid {
            direction,
            received,
            outputs,
            in_pool,
            confirmations,
        } = checked
        else {
            panic!("expected Valid, got Invalid");
        };
        assert_eq!(direction, TxProofDirection::Inbound);
        assert_eq!(received, AtomicUnits::from_raw(12_500));
        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[0].output_index, 0);
        assert_eq!(outputs[0].amount, AtomicUnits::from_raw(5_000));
        assert_eq!(outputs[1].output_index, 1);
        assert_eq!(outputs[1].amount, AtomicUnits::from_raw(7_500));
        assert!(!in_pool);
        // Contract pin: chain height (block count) minus 0-based
        // block height — 108 - 100 = 8.
        assert_eq!(confirmations, CHAIN_HEIGHT as u64 - TX_BLOCK_HEIGHT);
    }

    #[tokio::test]
    async fn check_outbound_tx_proof_round_trips_over_the_mock_daemon() {
        let fx = make_fixture(vec![]);
        let keys = &fx.local.keys();
        // The sender's side: sign with the (retained) tx key over
        // both outputs, exactly what `generate_outbound` produces
        // after vout discovery.
        let bytes = generate_outbound_proof(
            &fx.address.network.network_id(),
            &shekyl_crypto_pq::TxKey::seeded(TX_KEY_SECRET),
            &fx.txid,
            &canonical_address_bytes(&fx.address),
            MSG.as_bytes(),
            &keys.x25519_pk,
            &keys.ml_kem_ek,
            &[0, 1],
        )
        .expect("outbound generation succeeds");
        let proof = encode_tx_proof(TxProofDirection::Outbound, &bytes).expect("armor encode");

        let checked = check_tx_proof(&fx.rpc, fx.txid, &fx.address, MSG, &proof)
            .await
            .expect("check succeeds");
        let CheckedTxProof::Valid {
            direction,
            received,
            outputs,
            ..
        } = checked
        else {
            panic!("expected Valid, got Invalid");
        };
        assert_eq!(direction, TxProofDirection::Outbound);
        assert_eq!(received, AtomicUnits::from_raw(12_500));
        assert_eq!(outputs.len(), 2);
    }

    #[tokio::test]
    async fn check_tx_proof_with_a_tampered_message_is_invalid_not_error() {
        let fx = make_fixture(vec![]);
        let proof = inbound_proof_string(&fx);

        let checked = check_tx_proof(&fx.rpc, fx.txid, &fx.address, "a different message", &proof)
            .await
            .expect("the method answers the question rather than erroring");
        assert!(matches!(checked, CheckedTxProof::Invalid));
    }

    #[tokio::test]
    async fn check_tx_proof_against_the_wrong_address_is_invalid() {
        let fx = make_fixture(vec![]);
        let proof = inbound_proof_string(&fx);

        // A different wallet's address: same network, wrong keys.
        let other = LocalKeys::from_test_seed([0x5C; 32]);
        let wrong = other.keys().to_address(Network::Testnet);

        let checked = check_tx_proof(&fx.rpc, fx.txid, &wrong, MSG, &proof)
            .await
            .expect("check succeeds");
        assert!(matches!(checked, CheckedTxProof::Invalid));
    }

    #[tokio::test]
    async fn check_tx_proof_for_an_unknown_txid_is_tx_not_found() {
        let fx = make_fixture(vec![]);
        let proof = inbound_proof_string(&fx);

        let err = check_tx_proof(&fx.rpc, [0x99; 32], &fx.address, MSG, &proof)
            .await
            .expect_err("unknown txid refuses");
        assert!(matches!(err, ProofsError::TxNotFound(_)));
    }

    /// One character in the middle changed to another base64url
    /// character: the string is still canonical, and the checksum says
    /// the copy is damaged. Both kinds.
    #[tokio::test]
    async fn one_changed_character_is_damaged() {
        fn change_one(proof: &str) -> String {
            let at = proof.len() / 2;
            let mut bytes = proof.as_bytes().to_vec();
            bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
            String::from_utf8(bytes).unwrap()
        }
        let fx = make_fixture(vec![]);
        let proof = change_one(&inbound_proof_string(&fx));
        let err = check_tx_proof(&fx.rpc, fx.txid, &fx.address, MSG, &proof)
            .await
            .expect_err("a damaged payment proof refuses");
        assert!(matches!(err, ProofsError::Damaged), "{err:?}");

        let proof = change_one(&reserve_proof_string(&fx));
        let err = check_reserve_proof(&fx.rpc, &fx.address, MSG, &proof)
            .await
            .expect_err("a damaged reserve proof refuses");
        assert!(matches!(err, ProofsError::Damaged), "{err:?}");
    }

    /// A hard-wrapped proof, as a mail client leaves it, checks.
    #[tokio::test]
    async fn a_hard_wrapped_proof_verifies() {
        let fx = make_fixture(vec![0, 1]);
        let proof = reserve_proof_string(&fx);
        let (prefix, body) = proof.split_at(RESERVE_PROOF_PREFIX.len());
        let wrapped = body
            .as_bytes()
            .chunks(76)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n");
        let pasted = format!("{prefix}{wrapped}\n");
        let checked = check_reserve_proof(&fx.rpc, &fx.address, MSG, &pasted)
            .await
            .expect("a wrapped proof checks");
        assert!(matches!(checked, CheckedReserveProof::Valid { .. }));
    }

    #[tokio::test]
    async fn check_reserve_proof_round_trips_and_reports_the_spent_portion() {
        // The daemon reports vout 1 (7,500) spent: the proof still
        // verifies, and the spent portion is reported for
        // subtraction (the contract's live-reserve semantics).
        let fx = make_fixture(vec![0, 1]);
        let proof = reserve_proof_string(&fx);

        let checked = check_reserve_proof(&fx.rpc, &fx.address, MSG, &proof)
            .await
            .expect("check succeeds");
        let CheckedReserveProof::Valid {
            total,
            spent,
            output_count,
        } = checked
        else {
            panic!("expected Valid, got Invalid");
        };
        assert_eq!(total, AtomicUnits::from_raw(12_500));
        assert_eq!(spent, AtomicUnits::from_raw(7_500));
        assert_eq!(output_count, 2);

        // Message binding: a tampered challenge is Invalid, not an
        // error.
        let tampered = check_reserve_proof(&fx.rpc, &fx.address, "not the message", &proof)
            .await
            .expect("the method answers the question rather than erroring");
        assert!(matches!(tampered, CheckedReserveProof::Invalid));
    }

    #[tokio::test]
    async fn check_reserve_proof_locator_out_of_range_is_malformed() {
        let fx = make_fixture(vec![]);
        // Valid proof bytes, but the second locator names vout 7 of
        // a 2-output tx.
        let decoded = decode_proof_payload(&reserve_proof_string(&fx), ProofKind::Reserve)
            .expect("fixture proof decodes");
        let (_, proof_bytes) = parse_reserve_locators(&decoded).expect("fixture parses");
        let payload = locator_payload(&[(fx.txid, 0), (fx.txid, 7)], proof_bytes);
        let proof = RESERVE_PROOF_ARMOR.encode(&payload).expect("armor encode");

        let err = check_reserve_proof(&fx.rpc, &fx.address, MSG, &proof)
            .await
            .expect_err("out-of-range locator refuses");
        assert!(matches!(err, ProofsError::Malformed(_)));
    }

    #[tokio::test]
    async fn check_reserve_proof_duplicated_output_is_malformed_not_doubled() {
        // F-13 regression: a proof listing the SAME unspent output
        // twice — every entry verifies (same output key, same DLEQ,
        // same x), the spent set reports both copies unspent, and
        // without the key-image uniqueness guard the proven reserve
        // would be 2x the real balance. The verifier must refuse
        // (Malformed), not double `total`.
        let fx = make_fixture(vec![]);
        let dup = |vout: u64| {
            let od = &fx.outputs[usize::try_from(vout).unwrap()];
            ReserveProofOutput {
                vout_index: vout,
                ciphertext: ciphertext_of(od),
                key_image: key_image_of(&fx, vout),
                output_key: od.output_key,
            }
        };
        let bytes = proof_bridge::generate_reserve_proof(
            &fx.local,
            &ReserveProofRequest {
                network_id: fx.address.network.network_id(),
                address_bytes: canonical_address_bytes(&fx.address),
                message: MSG.as_bytes().to_vec(),
                outputs: vec![dup(0), dup(0)],
            },
        )
        .expect("generation is per-entry and does not itself dedup");
        let payload = locator_payload(&[(fx.txid, 0), (fx.txid, 0)], &bytes);
        let proof = RESERVE_PROOF_ARMOR.encode(&payload).expect("armor encode");

        let err = check_reserve_proof(&fx.rpc, &fx.address, MSG, &proof)
            .await
            .expect_err("duplicated output refuses instead of inflating the reserve");
        assert!(matches!(err, ProofsError::Malformed(_)));
    }

    #[tokio::test]
    async fn check_reserve_proof_batches_unique_tx_fetches_into_one_call() {
        // F2 regression: locators spanning multiple txids must
        // resolve in chunked batched tx_list calls, not
        // one awaited call per unique txid.
        let mut fx = make_fixture(vec![]);
        // A SECOND, genuinely different transaction under its own hash, so
        // the locators span two txids. Serving one body under a borrowed
        // second label is what `parse_tx_batch` now refuses — the association
        // is the body's identity, not the daemon's label. Only `unlock_time`
        // differs, so the outputs the proof entries reference are unchanged
        // and the subject of this test stays the batching.
        let base: Transaction = {
            let hex_body = fx.rpc.txs[&hex::encode(fx.txid)].clone();
            Transaction::read(
                &mut hex::decode(hex_body)
                    .expect("fixture body is hex")
                    .as_slice(),
            )
            .expect("fixture body parses")
        };
        let mut second = base.clone();
        second.prefix.unlock_time = 1;
        let txid2 = second
            .hash_with_supplied_components(
                None,
                PrunableHash::from_bytes([0u8; 32]),
                ArchivalLength::ZERO,
            )
            .to_bytes();
        assert_ne!(txid2, fx.txid, "the second body must be a different tx");
        let mut txs = (*fx.rpc.txs).clone();
        txs.insert(hex::encode(txid2), hex::encode(second.serialize()));
        fx.rpc.txs = Arc::new(txs);

        let decoded = decode_proof_payload(&reserve_proof_string(&fx), ProofKind::Reserve)
            .expect("fixture proof decodes");
        let (_, proof_bytes) = parse_reserve_locators(&decoded).expect("fixture parses");
        let payload = locator_payload(&[(fx.txid, 0), (txid2, 1)], proof_bytes);
        let proof = RESERVE_PROOF_ARMOR.encode(&payload).expect("armor encode");

        let checked = check_reserve_proof(&fx.rpc, &fx.address, MSG, &proof)
            .await
            .expect("check succeeds");
        assert!(matches!(checked, CheckedReserveProof::Valid { .. }));
        // Two unique txids fit one TXS_PER_REQUEST chunk: exactly
        // one tx_list round trip.
        assert_eq!(fx.rpc.tx_list_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fetch_proof_txs_chunks_at_the_daemon_batch_cap() {
        // 250 unique txids must resolve in ceil(250 / TXS_PER_REQUEST)
        // batched calls, not 250.
        let fx = make_fixture(vec![]);
        // 250 DISTINCT bodies, each under the hash its own bytes produce.
        // Synthesising ids against one shared body is no longer expressible:
        // `parse_tx_batch` binds the body to the requested hash, so one body
        // has one identity. `unlock_time` is the cheapest field to vary that
        // the pruned validator still accepts.
        let base: Transaction = {
            let hex_body = fx.rpc.txs[&hex::encode(fx.txid)].clone();
            Transaction::read(
                &mut hex::decode(hex_body)
                    .expect("fixture body is hex")
                    .as_slice(),
            )
            .expect("fixture body parses")
        };
        let mut txs = BTreeMap::new();
        let mut ids: Vec<[u8; 32]> = Vec::with_capacity(250);
        for i in 0..250u64 {
            let mut tx = base.clone();
            tx.prefix.unlock_time = i;
            let id = tx
                .hash_with_supplied_components(
                    None,
                    PrunableHash::from_bytes([0u8; 32]),
                    ArchivalLength::ZERO,
                )
                .to_bytes();
            ids.push(id);
            txs.insert(hex::encode(id), hex::encode(tx.serialize()));
        }
        assert_eq!(ids.len(), 250, "each body must have produced its own id");
        let rpc = MockRpc {
            txs: Arc::new(txs),
            spent_status: Arc::new(vec![]),
            height: CHAIN_HEIGHT,
            tx_list_calls: Arc::new(AtomicUsize::new(0)),
            pooled: Arc::new(std::collections::BTreeSet::new()),
            synchronized: true,
            witness_replaced: false,
        };

        let chain = ProofChainView::open(&rpc)
            .await
            .expect("fixture daemon is synchronized");
        let bodies = chain.txs(&rpc, &ids).await.expect("all txs served");
        assert_eq!(bodies.len(), 250);
        assert_eq!(
            rpc.tx_list_calls.load(Ordering::SeqCst),
            250_usize.div_ceil(crate::engine::daemon::reply_bounds::TXS_PER_REQUEST)
        );
    }

    /// Verification refuses while the daemon reports syncing, on both
    /// check paths, and does not fetch a tx to do it.
    ///
    /// Bites against deleting [`ProofChainView::open`] from either check.
    /// It does **not** cover the sync predicate's arms (those are
    /// `synced_chain_facts_tests`) and it does **not** cover a daemon that
    /// lies `synchronized`.
    #[tokio::test]
    async fn verification_refuses_while_the_daemon_is_syncing() {
        let fx = make_fixture(vec![]);
        let syncing = MockRpc {
            synchronized: false,
            ..fx.rpc.clone()
        };

        // Control: the same proof over the synchronized daemon is not an
        // error, so a red below is the gate and not the fixture.
        let proof = inbound_proof_string(&fx);
        check_tx_proof(&fx.rpc, fx.txid, &fx.address, MSG, &proof)
            .await
            .expect("a synchronized daemon verifies");
        let fetches_after_control = fx.rpc.tx_list_calls.load(Ordering::SeqCst);

        let err = check_tx_proof(&syncing, fx.txid, &fx.address, MSG, &proof)
            .await
            .expect_err("a syncing daemon must refuse tx-proof verification");
        assert!(
            matches!(err, ProofsError::DaemonSyncing),
            "expected DaemonSyncing, got {err:?}"
        );
        assert_eq!(
            syncing.tx_list_calls.load(Ordering::SeqCst),
            fetches_after_control,
            "tx-proof verification must refuse before tx_list"
        );

        let reserve = reserve_proof_string(&fx);
        let err = check_reserve_proof(&syncing, &fx.address, MSG, &reserve)
            .await
            .expect_err("a syncing daemon must refuse reserve verification");
        assert!(
            matches!(err, ProofsError::DaemonSyncing),
            "expected DaemonSyncing, got {err:?}"
        );
        assert_eq!(
            syncing.tx_list_calls.load(Ordering::SeqCst),
            fetches_after_control,
            "reserve verification must refuse before tx_list"
        );
    }

    /// A witness tip that was replaced after the reads is not a verdict.
    ///
    /// The mock returns `daemon_status`'s tip hash with one byte flipped on
    /// `block_header_show`. Bites against `seal` returning a
    /// token without calling `bracket`: both checks then return `Valid`.
    /// It does **not** cover a gather that is merely shorter than the
    /// witness, which is the next test.
    #[tokio::test]
    async fn a_replaced_witness_block_is_not_a_verdict() {
        let mut fx = make_fixture(vec![]);
        fx.rpc.witness_replaced = true;
        let proof = inbound_proof_string(&fx);
        let err = check_tx_proof(&fx.rpc, fx.txid, &fx.address, MSG, &proof)
            .await
            .expect_err("a replaced witness block must refuse tx-proof verification");
        assert!(
            matches!(err, ProofsError::Daemon(_)),
            "expected Daemon, got {err:?}"
        );

        let reserve = reserve_proof_string(&fx);
        let err = check_reserve_proof(&fx.rpc, &fx.address, MSG, &reserve)
            .await
            .expect_err("a replaced witness block must refuse reserve verification");
        assert!(
            matches!(err, ProofsError::Daemon(_)),
            "expected Daemon, got {err:?}"
        );
    }

    /// A mined reply gathered below the witness count is not a verdict.
    ///
    /// The fixture's implied gather is `CHAIN_HEIGHT` (`TX_BLOCK_HEIGHT`
    /// plus the confirmation count the mock derives from it). One count
    /// higher is the rollback direction. Bites against removing
    /// `admit_mined_against_witness` from either check. It does **not**
    /// cover the syncing refusal above.
    #[tokio::test]
    async fn a_tx_read_below_the_witness_count_is_not_a_verdict() {
        let mut fx = make_fixture(vec![]);
        fx.rpc.height = CHAIN_HEIGHT + 1;
        let proof = inbound_proof_string(&fx);
        let err = check_tx_proof(&fx.rpc, fx.txid, &fx.address, MSG, &proof)
            .await
            .expect_err("a rolled-back tx read must not verify");
        assert!(
            matches!(err, ProofsError::Daemon(_)),
            "expected Daemon, got {err:?}"
        );

        let reserve = reserve_proof_string(&fx);
        let err = check_reserve_proof(&fx.rpc, &fx.address, MSG, &reserve)
            .await
            .expect_err("a rolled-back reserve read must not verify");
        assert!(
            matches!(err, ProofsError::Daemon(_)),
            "expected Daemon, got {err:?}"
        );
    }

    /// Outbound generation reads a body through [`fetch_proof_tx`], which
    /// does not open a view. Bites against moving the sync gate into that
    /// fetch. It does **not** cover `get_tx_proof`'s ledger path.
    #[tokio::test]
    async fn an_authored_body_is_fetched_while_the_daemon_is_syncing() {
        let fx = make_fixture(vec![]);
        let syncing = MockRpc {
            synchronized: false,
            ..fx.rpc.clone()
        };
        let fetched = fetch_proof_tx(&syncing, fx.txid)
            .await
            .expect("generation's body fetch is not the verification gate");
        assert!(matches!(
            fetched.state,
            crate::engine::proofs_chain_facts::TxChainState::Mined { .. }
        ));
    }

    /// A malformed proof still reports malformed, even while syncing.
    ///
    /// The gate sits after decode deliberately: decode is local and its
    /// verdict holds whatever the daemon is doing, so gating before it would
    /// replace a precise, actionable error with a retry suggestion that never
    /// succeeds.
    #[tokio::test]
    async fn a_malformed_proof_is_malformed_even_while_syncing() {
        let fx = make_fixture(vec![]);
        let syncing = MockRpc {
            synchronized: false,
            ..fx.rpc.clone()
        };
        let err = check_tx_proof(&syncing, fx.txid, &fx.address, MSG, "not-a-proof")
            .await
            .expect_err("a malformed proof is refused");
        assert!(
            matches!(err, ProofsError::Malformed(_)),
            "expected Malformed, got {err:?} — the sync gate ran before decode"
        );
    }

    #[tokio::test]
    async fn check_reserve_proof_unknown_locator_txid_is_tx_not_found() {
        // Batched fetching must preserve the per-tx error
        // semantics: a locator naming a txid the daemon does not
        // know refuses TxNotFound carrying that txid.
        let fx = make_fixture(vec![]);
        let decoded = decode_proof_payload(&reserve_proof_string(&fx), ProofKind::Reserve)
            .expect("fixture proof decodes");
        let (_, proof_bytes) = parse_reserve_locators(&decoded).expect("fixture parses");
        let unknown = [0x99u8; 32];
        let payload = locator_payload(&[(unknown, 0), (fx.txid, 1)], proof_bytes);
        let proof = RESERVE_PROOF_ARMOR.encode(&payload).expect("armor encode");

        let err = check_reserve_proof(&fx.rpc, &fx.address, MSG, &proof)
            .await
            .expect_err("unknown locator txid refuses");
        match err {
            ProofsError::TxNotFound(hex) => assert_eq!(hex, hex::encode(unknown)),
            other => panic!("expected TxNotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn check_reserve_proof_pooled_locator_txid_is_tx_unconfirmed() {
        // A reserve proof is a claim about CONFIRMED funds, and
        // `CheckedReserveProof` has no pool dimension — so a locator
        // naming a tx the daemon serves from its pool must refuse
        // loudly, carrying the txid, rather than let an unconfirmed
        // output (still erasable by a competing spend) count into
        // `total - spent` as live reserve. The refusal fires even
        // though the very same proof verifies once the tx confirms:
        // the fixture below is the standard valid fixture, with the
        // daemon's answer — not the proof — moved to the pool.
        let mut fx = make_fixture(vec![]);
        fx.rpc.pooled = Arc::new(std::collections::BTreeSet::from([hex::encode(fx.txid)]));
        let proof = reserve_proof_string(&fx);

        let err = check_reserve_proof(&fx.rpc, &fx.address, MSG, &proof)
            .await
            .expect_err("a pooled locator tx refuses");
        match err {
            ProofsError::TxUnconfirmed(hex) => assert_eq!(hex, hex::encode(fx.txid)),
            other => panic!("expected TxUnconfirmed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn discovered_secrets_generate_a_verifying_outbound_proof() {
        // F3 regression: the OUTBOUND generation path reuses the
        // shared secrets derived during recipient-output discovery
        // (one hybrid-KEM run per output, not two). The
        // with-secrets proof must be byte-identical to the
        // derive-again entry point outside the randomized 64-byte
        // Schnorr signature at [33..97), and must verify.
        let fx = make_fixture(vec![]);
        let keys = &fx.local.keys();
        let fetched = fetch_proof_tx(&fx.rpc, fx.txid)
            .await
            .expect("fixture tx fetches");
        let on_chain = chain_tx_of(&fetched.tx).expect("outputs project").outputs;

        let discovered = discover_recipient_outputs(
            &shekyl_crypto_pq::TxKey::seeded(TX_KEY_SECRET),
            &keys.x25519_pk,
            &keys.ml_kem_ek,
            &on_chain,
        );
        let vouts: Vec<u64> = discovered.iter().map(|(i, _)| *i).collect();
        assert_eq!(vouts, vec![0, 1], "both fixture outputs pay the wallet");

        let address_bytes = canonical_address_bytes(&fx.address);
        let with_secrets = generate_outbound_proof_with_secrets(
            &shekyl_network::HARNESS_NETWORK_ID,
            &shekyl_crypto_pq::TxKey::seeded(TX_KEY_SECRET),
            &fx.txid,
            &address_bytes,
            MSG.as_bytes(),
            &discovered,
        )
        .expect("with-secrets generation succeeds");
        let rederived = generate_outbound_proof(
            &shekyl_network::HARNESS_NETWORK_ID,
            &shekyl_crypto_pq::TxKey::seeded(TX_KEY_SECRET),
            &fx.txid,
            &address_bytes,
            MSG.as_bytes(),
            &keys.x25519_pk,
            &keys.ml_kem_ek,
            &vouts,
        )
        .expect("derive-again generation succeeds");

        assert_eq!(with_secrets.len(), rederived.len());
        assert_eq!(with_secrets[..33], rederived[..33]);
        assert_eq!(with_secrets[97..], rederived[97..]);

        let verified = verify_outbound_proof(
            &shekyl_network::HARNESS_NETWORK_ID,
            &with_secrets,
            &fx.txid,
            &shekyl_crypto_pq::TxKey::seeded(TX_KEY_SECRET).public_bytes(),
            &address_bytes,
            MSG.as_bytes(),
            keys.spend_pk.as_canonical_bytes(),
            &keys.x25519_pk,
            &keys.ml_kem_ek,
            &on_chain,
        )
        .expect("with-secrets proof verifies");
        assert_eq!(verified.len(), 2);
    }

    /// The send journal row a dispatch writes for the fixture's
    /// transaction (`WalletLedger::record_dispatched_send`); an outbound
    /// proof reads only that it is there.
    fn sent_row() -> shekyl_engine_state::SendRecord {
        shekyl_engine_state::SendRecord {
            signer: shekyl_engine_state::KeySet::Principal,
            dispatched_at_height: shekyl_types::BlockHeight::from_raw(7),
            reference_height: shekyl_types::BlockHeight::from_raw(7),
            fee: 700,
            recipients: vec![shekyl_engine_state::SendRecipient {
                destination: shekyl_engine_state::SendDestination::Address(
                    "shekyl1example".to_owned(),
                ),
                amount: 7_000,
                rid: None,
            }],
            change_amount: 0,
            inputs: vec![shekyl_engine_state::SendInputRef {
                gindex: 11,
                amount: 7_700,
            }],
            lock_baseline: None,
            state: shekyl_engine_state::SendState::Dispatched,
            tx_bytes: None,
        }
    }

    /// What the fixture's ledger holds of the fixture's transaction: the
    /// journal row and the stored key a dispatch writes together, or one of
    /// them alone.
    struct Sent {
        row: bool,
        retained: Option<shekyl_engine_state::TxSecretKey>,
    }

    impl Sent {
        /// A send as a dispatch records it: its row and its key.
        fn dispatched(retained: shekyl_engine_state::TxSecretKey) -> Self {
            Self {
                row: true,
                retained: Some(retained),
            }
        }
    }

    /// The sender's key owner and a ledger holding `sent` under the fixture's
    /// txid, with the sender's own address.
    fn sender_with(
        fx: &CheckFixture,
        sent: Sent,
    ) -> (KeyEngineHandle, LedgerHandle, ShekylAddress) {
        const SENDER_SEED: [u8; 32] = [0x5C; 32];
        let (_, blob) =
            shekyl_crypto_pq::account::account_from_seed(&SENDER_SEED, Network::Testnet)
                .expect("the sender's account derives");
        let key = KeyEngineHandle::spawn(
            crate::engine::local_keys::CheckedKeys::check(blob)
                .expect("a seed derives a valid spend key"),
            crate::engine::key_actor::key_set::ExitKeySets::none(),
            crate::engine::prover_owner::ProverHandle::spawn(),
            crate::engine::key_actor::test_hedge_key(),
        );
        let sender = LocalKeys::from_test_seed(SENDER_SEED);
        let ledger = LedgerHandle::empty_for_test();
        let txid = fx.txid;
        ledger.with_state(move |state| {
            if sent.row {
                state.ledger.send_journal.rows.insert(txid, sent_row());
            }
            if let Some(retained) = sent.retained {
                state.ledger.record_retained_tx_key(txid, retained);
            }
        });
        (key, ledger, sender.keys().to_address(Network::Testnet))
    }

    /// The key the fixture's transaction was made with, as the ledger stores
    /// it.
    fn retained() -> shekyl_engine_state::TxSecretKey {
        shekyl_engine_state::TxSecretKey::new(
            shekyl_crypto_pq::TxKey::seeded(TX_KEY_SECRET).store(),
        )
    }

    /// What `get_tx_proof` reads for an OUTBOUND proof: the fixture's
    /// ledger holding `sent` under the fixture's txid, a key owner for
    /// another wallet (the sender), and that wallet's address as the
    /// primary, so the fixture's own address is a counterparty.
    async fn outbound_from_ledger(
        fx: &CheckFixture,
        sent: Sent,
    ) -> Result<GeneratedTxProof, ProofsError> {
        let (key, ledger, primary_address) = sender_with(fx, sent);
        let ctx = ProofsCtx {
            key: &key,
            daemon: &fx.rpc,
            ledger: &ledger,
            primary_address,
        };
        get_tx_proof(&ctx, TxHash::from_bytes(fx.txid), &fx.address, MSG).await
    }

    /// The request `generate_outbound` builds for the fixture's transaction
    /// and address, with the row `ledger` answers.
    async fn outbound_request(fx: &CheckFixture, ledger: &LedgerHandle) -> OutboundProofRequest {
        let row = ledger
            .send_row(TxHash::from_bytes(fx.txid))
            .await
            .expect("the ledger owner runs")
            .expect("the ledger holds the send's row");
        let fetched = fetch_proof_tx(&fx.rpc, fx.txid)
            .await
            .expect("fixture tx fetches");
        OutboundProofRequest {
            network_id: fx.address.network.network_id(),
            row,
            chain: chain_tx_of(&fetched.tx).expect("the fixture's tx projects"),
            address_bytes: canonical_address_bytes(&fx.address),
            recipient_x25519_pk: address_x25519_pk(&fx.address).expect("a canonical address"),
            recipient_ml_kem_ek: fx.address.ml_kem_encap_key.clone(),
            message: MSG.as_bytes().to_vec(),
        }
    }

    /// The key owner's transaction-key operation waits on the ledger owner
    /// inside its handler (`OW-R4`'s one wallet edge): while the ledger owner
    /// is held the proof is not made, and once it lets go the proof is made
    /// and checks. Red edit: answer `TxSecretUnavailable` in the handler
    /// without asking the ledger.
    #[tokio::test]
    async fn the_key_owner_waits_on_a_held_ledger_then_proves() {
        let fx = make_fixture(vec![]);
        let (key, ledger, _) = sender_with(&fx, Sent::dispatched(retained()));
        let req = outbound_request(&fx, &ledger).await;
        let hold = ledger.hold_for_test().await;
        let proving = {
            let key = key.clone();
            let ledger = ledger.clone();
            tokio::spawn(async move { key.generate_outbound_proof(req, &ledger).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !proving.is_finished(),
            "the key owner waits for the ledger owner's answer"
        );
        hold.release().await;
        let bytes = proving
            .await
            .expect("the proof task ran")
            .expect("the stored key proves the payment");
        let proof = encode_tx_proof(TxProofDirection::Outbound, &bytes).expect("armor encode");
        let checked = check_tx_proof(&fx.rpc, fx.txid, &fx.address, MSG, &proof)
            .await
            .expect("check succeeds");
        assert!(
            matches!(checked, CheckedTxProof::Valid { .. }),
            "the proof made after the wait checks"
        );
    }

    /// A ledger owner that has stopped answers the key owner's read with
    /// `LedgerStopped`, and the key owner runs on: its next operation, against
    /// a ledger that runs, makes the proof. Red edit: `expect` the ledger's
    /// answer in the handler.
    #[tokio::test]
    async fn a_stopped_ledger_answers_ledger_stopped_and_the_key_owner_runs_on() {
        let fx = make_fixture(vec![]);
        let (key, stopped, _) = sender_with(&fx, Sent::dispatched(retained()));
        let req = outbound_request(&fx, &stopped).await;
        stopped.shutdown().await;
        let err = key
            .generate_outbound_proof(req, &stopped)
            .await
            .expect_err("a stopped ledger proves nothing");
        assert!(
            matches!(err, ProofsError::LedgerStopped(_)),
            "expected LedgerStopped, got {err:?}"
        );

        let (_, running, _) = sender_with(&fx, Sent::dispatched(retained()));
        let req = outbound_request(&fx, &running).await;
        key.generate_outbound_proof(req, &running)
            .await
            .expect("the key owner still answers");
    }

    /// The OUTBOUND ledger path end to end: the key the sender retained,
    /// stored and opened again, proves both outputs, and the proof checks.
    #[tokio::test]
    async fn an_outbound_proof_from_the_retained_key_checks() {
        let fx = make_fixture(vec![]);
        let generated = outbound_from_ledger(&fx, Sent::dispatched(retained()))
            .await
            .expect("the retained key proves the payment");
        assert_eq!(generated.direction, TxProofDirection::Outbound);
        let checked = check_tx_proof(&fx.rpc, fx.txid, &fx.address, MSG, &generated.proof)
            .await
            .expect("check succeeds");
        let CheckedTxProof::Valid {
            direction, outputs, ..
        } = checked
        else {
            panic!("expected Valid, got Invalid");
        };
        assert_eq!(direction, TxProofDirection::Outbound);
        assert_eq!(outputs.len(), 2);
    }

    /// A retained record that is not this transaction's key opens (any 32
    /// bytes are a seed) but does not make the transaction's `R`, and the
    /// proof is refused by name.
    #[tokio::test]
    async fn a_retained_key_that_is_not_the_transactions_is_refused() {
        let fx = make_fixture(vec![]);
        // The record's bytes, read as the ledger reads any record (its
        // serialized form is the 32 bytes); only `TxKey::store` writes one in
        // code.
        let anothers: shekyl_engine_state::TxSecretKey =
            serde_json::from_value(serde_json::json!([0xFFu8; 32].to_vec()))
                .expect("the record reads");
        let err = outbound_from_ledger(&fx, Sent::dispatched(anothers))
            .await
            .expect_err("another transaction's record proves nothing");
        assert!(
            matches!(err, ProofsError::TxSecretMismatch),
            "expected TxSecretMismatch, got {err:?}"
        );
    }

    /// No row and no key: this wallet did not send the transaction.
    #[tokio::test]
    async fn an_outbound_proof_with_no_retained_key_is_unavailable() {
        let fx = make_fixture(vec![]);
        let err = outbound_from_ledger(
            &fx,
            Sent {
                row: false,
                retained: None,
            },
        )
        .await
        .expect_err("no retained key proves nothing");
        assert!(
            matches!(err, ProofsError::TxSecretUnavailable),
            "expected TxSecretUnavailable, got {err:?}"
        );
    }

    /// The row is there and its key is not: the ledger's retention of the
    /// key ended. The key owner's operation asks for the key and refuses.
    #[tokio::test]
    async fn a_send_whose_key_the_ledger_no_longer_holds_is_unavailable() {
        let fx = make_fixture(vec![]);
        let err = outbound_from_ledger(
            &fx,
            Sent {
                row: true,
                retained: None,
            },
        )
        .await
        .expect_err("a row with no key proves nothing");
        assert!(
            matches!(err, ProofsError::TxSecretUnavailable),
            "expected TxSecretUnavailable, got {err:?}"
        );
    }

    /// The operation takes the send's journal row: a stored key with no row
    /// proves nothing. A dispatch writes the two together and only its undo
    /// removes the row, with the key, so the ledger never holds this; the
    /// test pins that the key alone is not asked for.
    #[tokio::test]
    async fn a_stored_key_with_no_journal_row_proves_nothing() {
        let fx = make_fixture(vec![]);
        let err = outbound_from_ledger(
            &fx,
            Sent {
                row: false,
                retained: Some(retained()),
            },
        )
        .await
        .expect_err("a key with no row proves nothing");
        assert!(
            matches!(err, ProofsError::TxSecretUnavailable),
            "expected TxSecretUnavailable, got {err:?}"
        );
    }
}

/// **`confirmations` is carried, not recomputed.**
///
/// The round-trip test above cannot tell the two apart: its mock is
/// self-consistent, so reading the daemon's number and re-deriving it from
/// a second `get_height` both yield 8. This pins the contract directly —
/// the value the daemon computed under its gather lock is the value the
/// caller sees, unaltered — by handing the reader a number that no height
/// subtraction available to the wallet would produce.
///
/// The regression it guards is a silent one: re-deriving would still look
/// right on a quiet chain and drift only when a block lands between the two
/// requests, which is exactly when a confirmations count is being watched.
mod confirmations_are_read_not_recomputed {
    use crate::engine::proofs_chain_facts::{confirmations_of, TxChainState};

    #[test]
    fn a_mined_tx_reports_the_daemons_own_count() {
        let (in_pool, confirmations) = confirmations_of(&TxChainState::Mined {
            block_height: 0,
            confirmations: 4_242,
        });
        assert!(!in_pool);
        assert_eq!(
            confirmations, 4_242,
            "the daemon's gather-lock count must reach the caller unaltered"
        );
    }

    #[test]
    fn a_pooled_tx_reports_zero_and_no_depth() {
        let (in_pool, confirmations) = confirmations_of(&TxChainState::Pooled);
        assert!(in_pool);
        assert_eq!(confirmations, 0, "a pooled tx has no depth");
    }
}
