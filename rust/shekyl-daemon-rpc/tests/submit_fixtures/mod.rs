// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Shared fixtures for the submit test suites: synthetic transactions with
//! **valid key images** (real prime-order points, unlike `shekyl-wire`'s
//! serializer fixtures) and the facts under which the spend is admissible,
//! the race suite's substrate (`docs/design/DAEMON_SUBMIT_VERDICT.md` §10
//! item 2).

#![allow(dead_code)] // each test binary uses a subset

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use shekyl_daemon_rpc::submit::{KeyImageConflict, ParsedSubmission, ReferenceFacts, SubmitFacts};
use shekyl_types::{BlockHash, BlockHeight, ChainCount};
use shekyl_wire::transaction::PQC_HYBRID_SINGLE_KEY_LEN;
use shekyl_wire::{BpPlus, Ct, CtBase, Input, Output, PqcAuth, Prunable, Transaction, TxPrefix};

/// The curve-tree root the fixture facts report at the reference height.
pub const FIXTURE_ROOT: [u8; 32] = [0xAA; 32];
/// The fixture reference-block hash carried by the synthetic spends.
pub const FIXTURE_REF_BLOCK: BlockHash = BlockHash::from_bytes([0x44; 32]);
/// The curve tree's depth the synthetic spends declare, and the fixture
/// facts report at the reference: the depth the door holds a proof to.
pub const FIXTURE_TREE_DEPTH: u8 = 3;

/// `n` valid key images — distinct prime-order, non-identity points
/// (basepoint multiples), ordered **strictly descending** by compressed
/// bytes as `Transaction::validate` requires (§12).
pub fn valid_key_images(n: usize) -> Vec<[u8; 32]> {
    let mut images = Vec::with_capacity(n);
    let mut point = ED25519_BASEPOINT_POINT;
    for _ in 0..n {
        images.push(point.compress().to_bytes());
        point += ED25519_BASEPOINT_POINT;
    }
    images.sort_unstable();
    images.reverse();
    images
}

fn pqc_auth() -> PqcAuth {
    PqcAuth {
        auth_version: PqcAuth::VERSION,
        scheme_id: shekyl_crypto_pq::signature::HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
        flags: PqcAuth::NO_FLAGS,
        hybrid_public_key: vec![0xAB; PQC_HYBRID_SINGLE_KEY_LEN],
        hybrid_signature: vec![0xCD; 3385],
    }
}

fn bp_plus() -> BpPlus {
    BpPlus {
        a: [0x10; 32],
        a1: [0x11; 32],
        b: [0x12; 32],
        r1: [0x13; 32],
        s1: [0x14; 32],
        d1: [0x15; 32],
        l: vec![[0x20; 32]; 7],
        r: vec![[0x21; 32]; 7],
    }
}

fn two_outputs_base() -> (Vec<Output>, CtBase) {
    let outputs = vec![
        Output {
            amount: 0,
            key: [0x22; 32],
            view_tag: 7,
        },
        Output {
            amount: 0,
            key: [0x33; 32],
            view_tag: 9,
        },
    ];
    let base = CtBase {
        enc_amounts: vec![[1u8; 9], [2u8; 9]],
        enc_labels: vec![[3u8; 9], [4u8; 9]],
        commitments: vec![[5u8; 32], [6u8; 32]],
    };
    (outputs, base)
}

/// A structurally valid FCMP++ spend over the given key images (vin
/// order): per-input pqc_auths and pseudo-outs, one Bp+, two outputs,
/// non-empty proof bytes. Passes `Transaction::validate()` and every
/// Phase-A static.
pub fn spend_tx_with_kis(key_images: &[[u8; 32]], fee: u64) -> Transaction {
    let (outputs, base) = two_outputs_base();
    Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: key_images
                .iter()
                .map(|ki| Input::fcmp_spend(shekyl_types::KeyImage::from_bytes(*ki)))
                .collect(),
            outputs,
            // Two outputs, so the PQC scan fields must both be present and
            // correctly sized. This was `vec![0x06, 0xAA, 0xBB, 0xCC]`, a
            // truncated varint that no parser ever accepted; it survived only
            // while `validate_context_free_pruned` skipped the field-shape rule
            // on an unparseable `extra`.
            extra: conforming_pqc_extra(2),
        },
        ct: Ct::Fcmp {
            fee,
            reference_block: FIXTURE_REF_BLOCK,
            base,
            pqc_auths: key_images.iter().map(|_| pqc_auth()).collect(),
            prunable: Some(Prunable {
                bulletproofs: vec![bp_plus()],
                tree_depth: u64::from(FIXTURE_TREE_DEPTH),
                fcmp_proof: vec![0xEF; 2500],
                pseudo_outs: key_images.iter().map(|_| [0x30; 32]).collect(),
            }),
        },
    }
}

/// The default 2-input spend fixture.
pub fn spend_tx(fee: u64) -> Transaction {
    spend_tx_with_kis(&valid_key_images(2), fee)
}

/// A synthetic-but-decodable emission vin (the retention `emission_wire`
/// sample-vin shape: canonical key/sig lengths, strictly increasing epochs,
/// aligned per-epoch claims) serialized to `canonical_bytes`.
pub fn emission_vin_bytes() -> Vec<u8> {
    use shekyl_archival_retention::{
        ArchivalRewardEmissionVin, HoldingsDescriptor, HoldingsKind, MembershipOnlyBacking,
        ShardSet, ShardWorkEntry, WorkEpochClaim,
    };
    use shekyl_crypto_pq::multisig::{SINGLE_KEY_CANONICAL_LEN, SINGLE_SIG_CANONICAL_LEN};
    let vin = ArchivalRewardEmissionVin {
        p_pubkey: vec![0xA1; SINGLE_KEY_CANONICAL_LEN],
        holdings: HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::new(vec![7, 42]).unwrap(),
        },
        settlement_epochs: vec![11, 12],
        work_claim: vec![
            WorkEpochClaim {
                epoch: 11,
                shard_entries: vec![ShardWorkEntry {
                    shard_id: 7,
                    serve_credit_bit: true,
                    scarcity_micro: 850_000,
                }],
            },
            WorkEpochClaim {
                epoch: 12,
                shard_entries: vec![],
            },
        ],
        backing: MembershipOnlyBacking {
            proof: vec![0xEE; 512],
            pseudo_out: [0x22; 32],
            backing_pubkey: vec![0xB2; SINGLE_KEY_CANONICAL_LEN],
            tree_depth: FIXTURE_TREE_DEPTH,
        },
        reward_amount_plain: vec![1_000_000, 2_000_000],
        auth_backing: vec![0xC3; SINGLE_SIG_CANONICAL_LEN],
        auth_claim: vec![0xD4; SINGLE_SIG_CANONICAL_LEN],
    };
    vin.serialize().expect("sample emission vin serializes")
}

/// An emission-shaped tx that clears Phase A: the decodable emission vin,
/// one `ToKey` fee input, one loud reward vout + one confidential change
/// vout, per-slot pqc_auths, `pseudoOuts == ToKey subset`, non-empty
/// FCMP++ proof.
pub fn emission_tx(fee: u64) -> Transaction {
    // The claim's fixed shape (SL-D13): the persona's two spends beside the
    // emission input.
    let ki = valid_key_images(2);
    let (mut outputs, base) = two_outputs_base();
    // One loud reward vout (EV3's non-zero sum static).
    outputs[0].amount = 3_000_000;
    Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![
                Input::fcmp_spend(shekyl_types::KeyImage::from_bytes(ki[0])),
                Input::fcmp_spend(shekyl_types::KeyImage::from_bytes(ki[1])),
                Input::ArchivalRewardEmission {
                    canonical_bytes: emission_vin_bytes(),
                },
            ],
            extra: conforming_pqc_extra(outputs.len()),
            outputs,
        },
        ct: Ct::Fcmp {
            fee,
            reference_block: FIXTURE_REF_BLOCK,
            base,
            pqc_auths: vec![pqc_auth(), pqc_auth(), pqc_auth()],
            prunable: Some(Prunable {
                // Spend fixture: no pass records (RF-D1).
                bulletproofs: vec![bp_plus()],
                tree_depth: u64::from(FIXTURE_TREE_DEPTH),
                fcmp_proof: vec![0xEF; 2500],
                pseudo_outs: vec![[0x30; 32], [0x31; 32]],
            }),
        },
    }
}

/// A transaction's bytes, as `parse_submission` / `SubmitEngine::submit`
/// take them.
pub fn tx_bytes(tx: &Transaction) -> Vec<u8> {
    tx.serialize()
}

/// Facts under which the spend fixture is fully admissible: no identity
/// hit, all key images free, the reference known at an in-window height
/// with a tree as deep as the spend declares.
pub fn admitting_facts(parsed: &ParsedSubmission) -> SubmitFacts {
    SubmitFacts {
        in_pool: false,
        in_pool_broadcast: false,
        origin_publication: None,
        in_chain: None,
        key_image_conflicts: vec![KeyImageConflict::Free; parsed.key_images.len()],
        reference: Some(ReferenceFacts {
            height: BlockHeight::from_raw(150),
            root: shekyl_types::CurveTreeRoot::from_bytes(FIXTURE_ROOT),
            tree_depth: FIXTURE_TREE_DEPTH,
        }),
        chain_height: ChainCount::from_raw(200),
        bond_record_exists: None,
        bond_record_bonded_total: None,
        emission_claim_conflict: None,
    }
}

/// The `tx_extra` a transaction with `n` outputs must carry (CEN-I19,
/// `GENESIS_TX_WIRE_FORMAT.md` §9.6a): exactly one `0x06` of `1120·n` bytes and
/// one `0x07` of `64·n`, and neither when `n == 0`. Payloads are filler — the
/// shape rule reads counts and lengths only. A fixture must be a *valid*
/// transaction in every respect but the one under test; before this rule these
/// built transactions with outputs and an empty `extra`, a shape no builder has
/// ever produced.
pub fn conforming_pqc_extra(n_outputs: usize) -> Vec<u8> {
    if n_outputs == 0 {
        return Vec::new();
    }
    shekyl_wire::tx_extra::serialize(&[
        shekyl_wire::tx_extra::TxExtraField::PqcKemCiphertext(vec![
            0x6a;
            shekyl_wire::tx_extra::HYBRID_KEM_CT_BYTES
                * n_outputs
        ]),
        shekyl_wire::tx_extra::TxExtraField::PqcLeafEntries(
            shekyl_wire::tx_extra::conforming_pqc_leaf_blob(n_outputs),
        ),
    ])
    .expect("conforming PQC tx_extra serializes")
}

/// The `tx_extra` a coinbase with `n` outputs must carry (CEN-I20,
/// `GENESIS_TX_WIRE_FORMAT.md` §9.6b): exactly `[0x01 pubkey, 0x02 nonce(8),
/// 0x0C commitment(32), 0x06 KEM(1120·n), 0x07 leaf(64·n)]` in that order, the
/// PQC pair absent when
/// `n == 0`. A coinbase fixture that carries only the I19 pair fails the wire
/// validator on the grammar before it reaches the refusal under test.
pub fn conforming_coinbase_extra(n_outputs: usize) -> Vec<u8> {
    use shekyl_wire::tx_extra::{
        self, COINBASE_NONCE_BYTES, CONFORMING_DRAW_COMMITMENT, HYBRID_KEM_CT_BYTES,
        TX_EXTRA_PUBKEY_LEN,
    };
    let kem = vec![0x6au8; HYBRID_KEM_CT_BYTES * n_outputs];
    let leaf = if n_outputs == 0 {
        Vec::new()
    } else {
        tx_extra::conforming_pqc_leaf_blob(n_outputs)
    };
    tx_extra::build_coinbase_extra(
        [0x11; TX_EXTRA_PUBKEY_LEN],
        &[0; COINBASE_NONCE_BYTES],
        CONFORMING_DRAW_COMMITMENT,
        n_outputs,
        &kem,
        &leaf,
    )
    .expect("conforming coinbase tx_extra builds")
}
