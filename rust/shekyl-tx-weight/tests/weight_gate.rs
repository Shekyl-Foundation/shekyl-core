// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! **The weight gate** (`FEE_LADDER_DERIVATION.md` §11.6 PR B item 3).
//!
//! `predict_weight` prices a transaction the wallet has not built yet. Until
//! FL-R20 that prediction had a 2% cushion: admission allowed
//! `needed - needed/50`, so a one-byte prediction error cost nothing. FL-R23
//! pins `RELAY_ADMISSION_SLACK_BP = 0`, and at zero slack a one-byte error on
//! any shape is a hard bounce — one the lookback-min admission cannot absorb,
//! because the shortfall is structural, not temporal.
//!
//! The whole justification for deleting that cushion rested on a **single**
//! equality assertion, at one shape, in
//! `shekyl-engine-core/src/engine/transfer/transfer_pending_tx_tests.rs`. This
//! file replaces that one point with the shape space.
//!
//! # Why this needs no proving, and where the circularity is
//!
//! Weight is a property of the *serialization*, and
//! [`shekyl_tx_weight::predict_weight`] is pure arithmetic over counts: nothing
//! in it consults a proof's validity, only its **length**. So the builder can
//! be fed proof bytes of the right length and the assembly it produces is
//! byte-exact — real `Extra` serializer, real Bp+ (`prove_plus`), real PQC
//! field lengths, real `Transaction::write`.
//!
//! One term is stubbed, and it is the one that would otherwise make this
//! circular: the FCMP++ proof blob's length comes from
//! [`shekyl_tx_weight::fcmp_proof_size`], which `predict_weight` also reads. A
//! test that supplied the length from the table it is checking would assert
//! nothing about that table (rule 47). It is anchored **elsewhere**, by real
//! proving, and this file deliberately does not duplicate that oracle
//! (rule 15):
//!
//! * `kat_fcmp_proof_size_grid` (engine-core `tx_fee_model.rs`, `#[ignore]`d as
//!   slow) re-measures every cell of the `1..=8 x 1..=24` table against
//!   `measure_fcmp_proof_len`, which does real proving;
//! * `kat_fcmp_proof_size_depth1_row` guards the depth-1 column in CI.
//!
//! This file therefore asserts the **assembly**: given a correct proof size,
//! does every other field of the predictor match the bytes the builder emits.
//!
//! The same grid pins [`shekyl_tx_weight::predict_archival_len`] against
//! `Transaction::archival_len()` — the `|pqc_auths| + |prunable|` the shard
//! partition folds (SHT-Q2). It is the weight predictor's archival half over
//! the same fields, so it is gated here, on the same built bytes, rather than
//! in a second file with a second assembly.
//!
//! # Coverage boundary, stated rather than implied
//!
//! `predict_weight`'s `tree_depth` is the FCMP++ **layer count** `L`; the wire
//! field is the consensus depth `L - 1`. `build_wire_tx` rejects `L < 2`, so a
//! spend at `L = 1` is unbuildable and the gate covers `2..=MAX_TREE_DEPTH`.
//! The `L = 1` column of the proof-size table is covered by the KATs above,
//! which measure the prover directly and are not bound by the builder's floor.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use shekyl_bulletproofs::Bulletproof;
use shekyl_crypto_pq::kem::HYBRID_KEM_CT_LEN;
use shekyl_crypto_pq::output::EncryptedOutputField;
use shekyl_scanner::extra::Extra;
use shekyl_tx_builder::{encode_final_tx, PqcAuth, WireEncodeInput};
use shekyl_tx_weight::{
    fcmp_proof_size, predict_archival_len, predict_weight, InputCount, OutputCount, ProofLayers,
    MAX_OUTPUTS, MAX_TREE_DEPTH,
};
use shekyl_wire::transaction::{PQC_HYBRID_SINGLE_KEY_LEN, PQC_HYBRID_SINGLE_SIG_LEN};
use shekyl_wire::Transaction;

/// The claim anchor every output here is paid under. Nothing here scans
/// an output, so its record need only be well formed; any 32 bytes serve.
const TEST_CLAIM_ANCHOR: shekyl_crypto_pq::claim_key::ClaimAnchor =
    shekyl_crypto_pq::claim_key::ClaimAnchor::from_wire_unverified([0xa5; 32]);

/// `MAX_INPUTS` is crate-internal to `shekyl-tx-weight` on purpose (it comes
/// from `shekyl-fcmp`, its upstream home). Read it from that home, not from a
/// re-export, for the same reason the crate itself does.
const MAX_INPUTS: usize = shekyl_wire::transaction::MAX_FCMP_INPUTS;

/// Distinct filler byte for index `i`. Weight depends only on field LENGTHS,
/// never on their contents, so these bytes carry no meaning beyond being
/// distinct — but they are derived rather than cast, because `i` is bounded by
/// `MAX_INPUTS` / `MAX_OUTPUTS` and a silent truncation would make two indices
/// collide without saying so.
fn filler(i: usize, tag: u8) -> u8 {
    u8::try_from(i).expect("index is bounded by MAX_INPUTS / MAX_OUTPUTS") ^ tag
}

/// `EncryptedOutputField` has no byte constructor, deliberately (a test-only
/// one could not be gated out of the production archive): a real output's
/// field, built in process by `construct_output`, the builder's fixtures' route.
fn enc_field() -> EncryptedOutputField {
    use shekyl_crypto_pq::kem::{HybridX25519MlKem, KeyEncapsulation};
    let (pk, _sk) = HybridX25519MlKem
        .keypair_generate()
        .expect("a KEM keypair generates");
    let spend = curve25519_dalek::constants::ED25519_BASEPOINT_POINT
        .compress()
        .to_bytes();
    let tx_key = shekyl_crypto_pq::TxKey::random().expect("the OS draws a key");
    shekyl_crypto_pq::output::construct_output(
        tx_key.output_positions(1).at(0).unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &spend,
            &pk.x25519,
            &pk.ml_kem,
            TEST_CLAIM_ANCHOR,
        ),
        1,
    )
    .expect("an output constructs")
    .enc_amount_wire()
}

/// A real Bp+ over `n_out` commitments. Proving is the one genuinely slow part
/// here and depends only on `n_out`, so callers cache one per count.
fn bulletproof_for(n_out: usize) -> Bulletproof {
    let commitments = (0..n_out)
        .map(|i| {
            shekyl_curve_primitives::Commitment::new(
                curve25519_dalek::scalar::Scalar::from(u64::from(filler(i, 0)) + 1),
                100,
            )
        })
        .collect();
    Bulletproof::prove_plus(&mut rand_core::OsRng, commitments).expect("bp+ prove")
}

/// The `tx_extra` the transfer path actually appends (`sign_bridge.rs`): the
/// hybrid-transfer pubkey + per-output KEM ciphertexts, plus the `0x07`
/// leaf-hash blob. Real serializer — so the `tx_extra` term is validated
/// against bytes, not against the predictor's own model of them.
fn transfer_extra(n_out: usize) -> Vec<u8> {
    let mut e = Extra::for_hybrid_transfer(
        ED25519_BASEPOINT_POINT,
        (0..n_out).map(|_| vec![0u8; HYBRID_KEM_CT_LEN]),
    );
    e.push_pqc_leaf_entries(vec![0u8; n_out * shekyl_wire::tx_extra::PQC_LEAF_ENTRY_LEN]);
    e.serialize()
}

/// What the gate reads off a built transaction: its canonical `weight()` and
/// its `archival_len()`, both from the one re-parsed body.
#[derive(Debug, PartialEq, Eq)]
struct Built {
    weight: usize,
    archival_len: usize,
}

/// Assemble the transaction the builder would produce for this shape and
/// return its canonical `weight()` and `archival_len()`.
fn built(n_in: usize, n_out: usize, layers: u8, fee: u64, bp: &Bulletproof) -> Built {
    let input = WireEncodeInput {
        key_images: (0..n_in).map(|i| [filler(i, 0x00); 32]).collect(),
        extra_inputs: Vec::new(),
        output_keys: (0..n_out).map(|i| [filler(i, 0x5A); 32]).collect(),
        output_amounts: vec![0; n_out],
        view_tags: vec![Some(3); n_out],
        tx_extra: transfer_extra(n_out),
        fee,
        enc_amounts: vec![enc_field(); n_out],
        enc_labels: vec![enc_field(); n_out],
        out_commitments: (0..n_out).map(|i| [filler(i, 0xA5); 32]).collect(),
        pseudo_outs: (0..n_in).map(|i| [filler(i, 0x3C); 32]).collect(),
        bulletproof: bp.clone(),
        reference_block: shekyl_types::BlockHash::from_bytes([0xAB; 32]),
        // The one stubbed term. Length from the table; the table is anchored by
        // real proving in the KATs named in this file's header.
        fcmp_proof: vec![
            0xCC;
            fcmp_proof_size(InputCount::clamped(n_in), ProofLayers::known(layers))
        ],
        pqc_auths: (0..n_in)
            .map(|_| PqcAuth {
                auth_version: shekyl_tx_builder::PQC_AUTH_VERSION,
                scheme: shekyl_tx_builder::PqcScheme::Single,
                signature: vec![0xDD; PQC_HYBRID_SINGLE_SIG_LEN],
                public_key: vec![0xEE; PQC_HYBRID_SINGLE_KEY_LEN],
            })
            .collect(),
        fcmp_layers: layers,
    };

    let bytes = encode_final_tx(&input).expect("the builder must encode every in-range shape");
    let tx = Transaction::from_bytes(&bytes).expect("the builder's own bytes must re-parse");
    Built {
        weight: tx.weight(),
        archival_len: usize::try_from(tx.archival_len().to_raw())
            .expect("a built transaction's archival length fits usize"),
    }
}

/// Every `n_in x n_out x L` the builder can produce, asserted exactly — the
/// weight, and the archival length on the same bytes.
///
/// `n_out` spans both sides of every power-of-two Bp+ clawback boundary
/// (1, 2 | 3, 4 | 5..8 | 9..16), which is the term most likely to drift: the
/// clawback is zero at `n_padded <= 2` and steps at each doubling.
#[test]
fn predict_weight_and_archival_len_equal_built_over_the_shape_space() {
    let bps: Vec<Bulletproof> = (1..=MAX_OUTPUTS).map(bulletproof_for).collect();
    let mut checked = 0usize;

    for n_in in 1..=MAX_INPUTS {
        for n_out in 1..=MAX_OUTPUTS {
            for layers in 2..=MAX_TREE_DEPTH {
                let fee = 1_000_000u64;
                let predicted = Built {
                    weight: predict_weight(
                        InputCount::clamped(n_in),
                        OutputCount::clamped(n_out),
                        ProofLayers::known(layers),
                        fee,
                    ),
                    archival_len: predict_archival_len(
                        InputCount::clamped(n_in),
                        OutputCount::clamped(n_out),
                        ProofLayers::known(layers),
                    ),
                };
                let built = built(n_in, n_out, layers, fee, &bps[n_out - 1]);
                assert_eq!(
                    predicted, built,
                    "mismatch at n_in={n_in} n_out={n_out} L={layers} fee={fee}: \
                     predicted {predicted:?}, built {built:?}"
                );
                checked += 1;
            }
        }
    }

    // Rule 47: the gate asserts its own subject exists. An empty enumeration
    // would pass silently and read as coverage.
    assert_eq!(
        checked,
        MAX_INPUTS * MAX_OUTPUTS * usize::from(MAX_TREE_DEPTH - 1),
        "the shape enumeration must cover the full grid"
    );
}

/// The fee is a *field of the thing it prices*: the wire carries `varint(fee)`,
/// so the predicted weight steps at every `2^(7k)`. This is the axis
/// engine-core's `converge_fee` iterates to a fixed point, and at zero relay
/// slack a one-byte error here is exactly the hard bounce FL-R23 cannot cover.
///
/// Swept on both sides of every varint boundary a `u64` fee can reach.
#[test]
fn predict_weight_equals_built_weight_across_every_fee_varint_boundary() {
    let shapes = [(1usize, 1usize, 2u8), (2, 2, 8), (8, 16, MAX_TREE_DEPTH)];
    let bps: Vec<Bulletproof> = (1..=MAX_OUTPUTS).map(bulletproof_for).collect();

    let mut fees = vec![0u64, 1];
    for bits in [7u32, 14, 21, 28, 35, 42, 49, 56, 63] {
        let b = 1u64 << bits;
        fees.extend_from_slice(&[b - 1, b, b + 1]);
    }
    fees.push(u64::MAX);

    let mut varint_lengths = std::collections::BTreeSet::new();
    for &(n_in, n_out, layers) in &shapes {
        for &fee in &fees {
            let predicted = predict_weight(
                InputCount::clamped(n_in),
                OutputCount::clamped(n_out),
                ProofLayers::known(layers),
                fee,
            );
            let built = built(n_in, n_out, layers, fee, &bps[n_out - 1]).weight;
            assert_eq!(
                predicted, built,
                "weight mismatch at n_in={n_in} n_out={n_out} L={layers} fee={fee}: \
                 predicted {predicted}, built {built}"
            );
            varint_lengths.insert(shekyl_curve_io::varint_len(fee));
        }
    }

    // Rule 47 again, and on the axis that matters: sweeping a hundred fees that
    // all encode to four bytes would assert nothing about the boundaries. A
    // `u64` varint is 1..=10 bytes and every length must have been reached.
    assert_eq!(
        varint_lengths.into_iter().collect::<Vec<_>>(),
        (1..=10).collect::<Vec<_>>(),
        "the fee sweep must reach every u64 varint length"
    );
}

/// `MIN_TX_WEIGHT` against built bytes of each non-coinbase class. The lightest
/// spend the writer emits (one solo input, two outputs, a one-byte fee, and
/// the `0x01` transaction pubkey) is the floor plus that pubkey, at its
/// lightest depth. The floor omits the pubkey because a listed transaction
/// does not have to carry it. A bond post (a `Release` beside one funding
/// spend) and an emission claim with no fee spend weigh more. The emission
/// input is the shortest `shekyl-archival-retention`'s writer accepts: one
/// epoch, empty holdings, a one-byte backing proof, and its two hybrid keys
/// and two hybrid signatures at canonical length, so every legal claim weighs
/// at least this. Bites if the floor drifts from the codec either way: above
/// a shape that builds, or away from the lightest spend the writer emits.
#[test]
fn every_class_weighs_at_least_the_floor_and_the_lightest_spend_is_it() {
    use shekyl_archival_retention::bond_wire::{HoldingsDescriptor, HoldingsKind, ShardSet};
    use shekyl_archival_retention::emission_wire::{
        ArchivalRewardEmissionVin, MembershipOnlyBacking, WorkEpochClaim,
    };
    use shekyl_crypto_pq::multisig::{SINGLE_KEY_CANONICAL_LEN, SINGLE_SIG_CANONICAL_LEN};
    use shekyl_wire::transaction::weight::{EXTRA_PUBKEY_FIELD_WEIGHT, MIN_TX_WEIGHT};
    use shekyl_wire::transaction::MIN_NON_COINBASE_OUTPUTS;
    use shekyl_wire::{BondPost, BondPostKind, Holdings, Input};

    let n_out = MIN_NON_COINBASE_OUTPUTS;
    let bp = bulletproof_for(n_out);
    let solo = || PqcAuth {
        auth_version: shekyl_tx_builder::PQC_AUTH_VERSION,
        scheme: shekyl_tx_builder::PqcScheme::Single,
        signature: vec![0xDD; PQC_HYBRID_SINGLE_SIG_LEN],
        public_key: vec![0xEE; PQC_HYBRID_SINGLE_KEY_LEN],
    };
    // A transaction of `n_out` outputs beside `extra_inputs`, with `spends`
    // funding spends at `layers`.
    let beside = |spends: usize, extra_inputs: Vec<Input>, amounts: u64, layers: u8| {
        let slots = spends + extra_inputs.len();
        let input = WireEncodeInput {
            key_images: (0..spends).map(|i| [filler(i, 0x00); 32]).collect(),
            extra_inputs,
            output_keys: (0..n_out).map(|i| [filler(i, 0x5A); 32]).collect(),
            output_amounts: vec![amounts; n_out],
            view_tags: vec![Some(3); n_out],
            tx_extra: transfer_extra(n_out),
            fee: 0,
            enc_amounts: vec![enc_field(); n_out],
            enc_labels: vec![enc_field(); n_out],
            out_commitments: (0..n_out).map(|i| [filler(i, 0xA5); 32]).collect(),
            pseudo_outs: (0..spends).map(|i| [filler(i, 0x3C); 32]).collect(),
            bulletproof: bp.clone(),
            reference_block: shekyl_types::BlockHash::from_bytes([0xAB; 32]),
            fcmp_proof: if spends == 0 {
                Vec::new()
            } else {
                vec![0xCC; fcmp_proof_size(InputCount::clamped(spends), ProofLayers::known(layers))]
            },
            pqc_auths: (0..slots).map(|_| solo()).collect(),
            fcmp_layers: layers,
        };
        let bytes = encode_final_tx(&input).expect("every class's lightest shape encodes");
        Transaction::from_bytes(&bytes)
            .expect("the builder's own bytes re-parse")
            .weight()
    };

    let mut checked = 0usize;
    let mut lightest_spend = usize::MAX;
    for layers in 2..=MAX_TREE_DEPTH {
        let spend = built(1, n_out, layers, 0, &bp).weight;
        assert!(
            spend >= MIN_TX_WEIGHT,
            "spend at L={layers}: {spend} < {MIN_TX_WEIGHT}"
        );
        lightest_spend = lightest_spend.min(spend);

        let release = Input::BondPost(Box::new(BondPost {
            hybrid_public_key: vec![0; PQC_HYBRID_SINGLE_KEY_LEN],
            p_canonical_id: shekyl_types::PCanonicalId::from_bytes([0; 32]),
            kind: BondPostKind::Other(2),
            holdings: Holdings::ShardSetCompact(Vec::new()),
            bonded_total_atomic: 0,
            bond_credit: 0,
            bond_debit: 1,
        }));
        let post = beside(1, vec![release], 0, layers);
        assert!(
            post > MIN_TX_WEIGHT,
            "bond post at L={layers}: {post} <= {MIN_TX_WEIGHT}"
        );
        checked += 2;
    }
    assert_eq!(
        lightest_spend,
        MIN_TX_WEIGHT + EXTRA_PUBKEY_FIELD_WEIGHT,
        "the writer emits the tx pubkey the floor omits"
    );

    let vin = ArchivalRewardEmissionVin {
        p_pubkey: vec![0xA1; SINGLE_KEY_CANONICAL_LEN],
        holdings: HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::new(Vec::new()).expect("an empty compact set is a set"),
        },
        settlement_epochs: vec![1],
        work_claim: vec![WorkEpochClaim {
            epoch: 1,
            shard_entries: Vec::new(),
        }],
        backing: MembershipOnlyBacking {
            proof: vec![0xEE; 1],
            pseudo_out: [0x22; 32],
            backing_pubkey: vec![0xB2; SINGLE_KEY_CANONICAL_LEN],
            tree_depth: 2,
        },
        reward_amount_plain: vec![1],
        auth_backing: vec![0xC3; SINGLE_SIG_CANONICAL_LEN],
        auth_claim: vec![0xD4; SINGLE_SIG_CANONICAL_LEN],
    };
    let mut canonical_bytes = Vec::new();
    vin.write(&mut canonical_bytes)
        .expect("the shortest emission input the writer accepts");
    let emission = beside(
        0,
        vec![Input::ArchivalRewardEmission { canonical_bytes }],
        1,
        2,
    );
    assert!(
        emission > MIN_TX_WEIGHT,
        "emission: {emission} <= {MIN_TX_WEIGHT}"
    );
    checked += 1;

    // Rule 47: every case ran.
    assert_eq!(checked, 2 * usize::from(MAX_TREE_DEPTH - 1) + 1);
}
