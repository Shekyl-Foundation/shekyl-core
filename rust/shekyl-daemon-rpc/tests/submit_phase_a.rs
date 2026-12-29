// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Phase-A admission tests (`docs/design/DAEMON_SUBMIT_VERDICT.md` §3.1
//! Phase A; §10 item 1's Rust-native half).
//!
//! Every rejection here must hold **without any shim** in play — Phase A
//! is Rust-native by construction, and these tests exercise it through the
//! same `parse_submission` entry the engine calls.

mod submit_fixtures;

use shekyl_daemon_rpc::submit::{parse_submission, SubmitTxKind};
use shekyl_rpc_types::wire::tx::{Rejection, Verdict};
use shekyl_types::PCanonicalId;
use shekyl_wire::transaction::{MAX_TX_SIZE, PQC_HYBRID_SINGLE_KEY_LEN};
use shekyl_wire::{
    BondPost, BondPostKind, Ct, CtBase, Holdings, Input, Output, Transaction, TxPrefix,
};
use submit_fixtures::{
    emission_tx, emission_vin_bytes, spend_tx, spend_tx_with_kis, tx_bytes, valid_key_images,
    FIXTURE_REF_BLOCK,
};

fn reject_reason(tx: &[u8]) -> String {
    let reject = parse_submission(tx).expect_err("expected Phase-A rejection");
    assert_eq!(
        reject.verdict(),
        Verdict::Rejected {
            cause: Rejection::Malformed,
        },
        "every Phase-A failure maps to Rejected{{Malformed}}"
    );
    reject.reason().to_owned()
}

// ── The admit path ──────────────────────────────────────────────────────

#[test]
fn valid_spend_parses_with_extracted_facts() {
    let kis = valid_key_images(2);
    let tx = spend_tx_with_kis(&kis, 12_345);
    let blob = tx.serialize();

    let parsed = parse_submission(&tx_bytes(&tx)).expect("valid spend must clear Phase A");

    assert_eq!(parsed.blob, blob, "blob must be the exact decoded bytes");
    assert_eq!(parsed.tx, tx);
    assert_eq!(
        parsed.txid,
        tx.hash(),
        "txid must be the canonical shekyl-wire hash (§3.4)"
    );
    assert_eq!(parsed.key_images, kis, "key images in vin order");
    assert_eq!(parsed.reference_block, FIXTURE_REF_BLOCK);
    assert_eq!(parsed.fee, 12_345);
    assert_eq!(parsed.weight, tx.weight() as u64, "row I3 weight");
    assert_eq!(parsed.kind, SubmitTxKind::Spend);
}

// ── Transport-shape rejects (rows T2 / I1 / I2) ─────────────────────────

/// Bytes that are no transaction reject at the parse. The 4.0 port of the
/// 3.x `non_hex_rejects` and `odd_length_hex_rejects`: the body reaches
/// Phase A as bytes, and what is not base64 never does — it is `rpc.params`
/// at dispatch (`handlers::rpc` tests).
#[test]
fn bytes_that_are_no_transaction_reject() {
    for bytes in [&b"zz not hex"[..], &b"abc"[..], &[][..]] {
        let reason = reject_reason(bytes);
        assert!(
            reason.contains("parse failed"),
            "unexpected reason: {reason}"
        );
    }
}

#[test]
fn oversized_body_rejects_before_parsing() {
    // One byte over the cap: over any admissible blob. The reject must fire
    // on the *length*, before the copy (row I1's DoS-bounded-decode
    // property).
    let oversized = vec![0u8; MAX_TX_SIZE + 1];
    let reason = reject_reason(&oversized);
    assert!(reason.contains("cap"), "unexpected reason: {reason}");
}

#[test]
fn trailing_bytes_reject() {
    let mut blob = spend_tx(1000).serialize();
    blob.push(0x00);
    let reason = reject_reason(&blob);
    assert!(reason.contains("trailing"), "unexpected reason: {reason}");
}

#[test]
fn truncated_blob_rejects() {
    let blob = spend_tx(1000).serialize();
    let truncated = &blob[..blob.len() - 10];
    let reason = reject_reason(truncated);
    assert!(
        reason.contains("parse failed"),
        "unexpected reason: {reason}"
    );
}

// ── Statically-rejected shapes ──────────────────────────────────────────

#[test]
fn coinbase_submission_rejects() {
    // A structurally valid coinbase (sole gen input, Null ct, the CEN-I20
    // extra grammar) — parses and validates, but RPC submission of a miner
    // tx is the live tx_sanity_check residue (§8.8) and must refuse.
    let coinbase = Transaction {
        prefix: TxPrefix {
            unlock_time: 60,
            inputs: vec![Input::Gen(42)],
            outputs: vec![Output {
                amount: 1_000_000,
                key: [0x22; 32],
                view_tag: 7,
            }],
            extra: submit_fixtures::conforming_coinbase_extra(1),
        },
        ct: Ct::Null(CtBase {
            enc_amounts: vec![[0u8; 9]],
            enc_labels: vec![[0u8; 9]],
            commitments: vec![[0u8; 32]],
        }),
    };
    let reason = reject_reason(&tx_bytes(&coinbase));
    assert!(reason.contains("coinbase"), "unexpected reason: {reason}");
}

#[test]
fn nonzero_unlock_time_rejects() {
    // Pool-policy row P1: unlock_time == 0 exactly. 500 is a valid
    // block-height form (validate() passes it); the pool static must not.
    let mut tx = spend_tx(1000);
    tx.prefix.unlock_time = 500;
    let reason = reject_reason(&tx_bytes(&tx));
    assert!(
        reason.contains("unlock_time"),
        "unexpected reason: {reason}"
    );
}

#[test]
fn empty_fcmp_proof_rejects() {
    let mut tx = spend_tx(1000);
    if let Ct::Fcmp {
        prunable: Some(prunable),
        ..
    } = &mut tx.ct
    {
        prunable.fcmp_proof.clear();
    }
    let reason = reject_reason(&tx_bytes(&tx));
    assert!(
        reason.contains("empty FCMP++ proof"),
        "unexpected reason: {reason}"
    );
}

// ── Key-image rules (rows M6/M8, §12 ordering) ──────────────────────────

#[test]
fn ascending_key_images_reject() {
    let mut kis = valid_key_images(2);
    kis.reverse(); // strictly ascending now — violates §12
    let reason = reject_reason(&tx_bytes(&spend_tx_with_kis(&kis, 1000)));
    assert!(reason.contains("descending"), "unexpected reason: {reason}");
}

#[test]
fn duplicate_key_images_reject() {
    let ki = valid_key_images(1)[0];
    let reason = reject_reason(&tx_bytes(&spend_tx_with_kis(&[ki, ki], 1000)));
    assert!(reason.contains("descending"), "unexpected reason: {reason}");
}

#[test]
fn identity_key_image_rejects() {
    // Canonical identity encoding (y = 1): in the prime-order subgroup but
    // explicitly excluded (cryptonote_core.cpp:1051-1052).
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let reason = reject_reason(&tx_bytes(&spend_tx_with_kis(&[identity], 1000)));
    assert!(reason.contains("identity"), "unexpected reason: {reason}");
}

#[test]
fn small_order_key_image_rejects() {
    // (0, -1): the canonical order-2 point — decompresses, non-identity,
    // outside the prime-order subgroup (`l·ki != identity`,
    // cryptonote_core.cpp:1053-1054).
    let mut order_two = [0xFF; 32];
    order_two[0] = 0xEC;
    order_two[31] = 0x7F;
    let reason = reject_reason(&tx_bytes(&spend_tx_with_kis(&[order_two], 1000)));
    assert!(
        reason.contains("prime-order subgroup"),
        "unexpected reason: {reason}"
    );
}

#[test]
fn non_canonical_key_image_encoding_rejects() {
    // y = 1 with the sign bit set: either a decompress failure or a
    // non-canonical encoding of the identity depending on the backend —
    // both must refuse (the engine requires canonical encodings, stricter
    // than the C++ oracle by design; see phase_a.rs M8 note).
    let mut non_canonical = [0u8; 32];
    non_canonical[0] = 1;
    non_canonical[31] = 0x80;
    let reason = reject_reason(&tx_bytes(&spend_tx_with_kis(&[non_canonical], 1000)));
    assert!(reason.contains("key image"), "unexpected reason: {reason}");
}

// ── Bond-post structural statics (row N7's context-free legs) ───────────

fn bond_post_input() -> Input {
    Input::BondPost(Box::new(BondPost {
        hybrid_public_key: vec![0xAB; PQC_HYBRID_SINGLE_KEY_LEN],
        p_canonical_id: PCanonicalId::from_bytes([0x77; 32]),
        kind: BondPostKind::JoinMarket {
            bond_spend_pk: vec![0xCD; PQC_HYBRID_SINGLE_KEY_LEN],
            receipt_sign_pk: shekyl_types::archival::ReceiptSignPk::from_bytes(
                [0x5c; shekyl_types::archival::RECEIPT_SIGN_PK_LEN],
            ),
            endpoint: [0xEE; 32],
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
        },
        holdings: Holdings::ShardSetCompact(vec![1, 2, 3, 9]),
        bonded_total_atomic: 750_000_000 * 4,
        bond_credit: 750_000_000 * 4,
        bond_debit: 0,
    }))
}

/// A bond-post tx with `n_funding` txin_to_key inputs and `n_pseudo`
/// pseudo-outs. Built by reshaping the spend fixture: swap one input for
/// the bond-post arm, resize the pseudo-outs.
///
/// Since the §13 (F1/F3) coupling closure (`GENESIS_TX_WIRE_FORMAT.md`
/// §1.1, 2026-07-05) wire and consensus agree: `n_pseudo == n_funding`
/// (the ToKey subset) is the only parseable-and-valid shape; the bond-post
/// vin occupies a pqc_auths slot but no pseudo-out slot. Both the admit
/// and the mis-sized reject are exercised below.
fn bond_post_tx(n_funding: usize, n_pseudo: usize) -> Transaction {
    // Start from a spend with n_funding + 1 inputs so the pqc_auths / base
    // shapes are already right, then replace the last input (lowest key
    // image, keeping the descending order over the funding prefix intact).
    let mut tx = spend_tx_with_kis(&valid_key_images(n_funding + 1), 1000);
    *tx.prefix.inputs.last_mut().expect("n_funding + 1 inputs") = bond_post_input();
    if let Ct::Fcmp {
        prunable: Some(prunable),
        ..
    } = &mut tx.ct
    {
        prunable.pseudo_outs = (0..n_pseudo).map(|_| [0x30; 32]).collect();
    }
    tx
}

#[test]
fn bond_post_without_funding_input_rejects() {
    // ver_non_input_consensus:151-152: spend_input_count == 0 rejects.
    // (Zero pseudo-outs — the spend-subset shape for zero funding inputs —
    // so the wire parses cleanly and the *engine* static is what fires.)
    let reason = reject_reason(&tx_bytes(&bond_post_tx(0, 0)));
    assert!(reason.contains("funding"), "unexpected reason: {reason}");
}

#[test]
fn funded_bond_post_with_spend_subset_pseudo_outs_admits() {
    // The §13 (F1/F3) coupling closure made the funded bond-post
    // admissible: pseudoOuts == funding (ToKey) count parses, validates,
    // and clears Phase A as a BondPost. (Before the closure the wire
    // demanded == vin count while consensus demanded == funding count, so
    // no funded bond-post could admit; that contradiction is gone.)
    let parsed = parse_submission(&tx_bytes(&bond_post_tx(1, 1)))
        .expect("funded bond-post must clear Phase A");
    assert_eq!(parsed.kind, SubmitTxKind::BondPost);
    assert_eq!(
        parsed.key_images.len(),
        1,
        "key images come from the funding inputs only"
    );

    // Per-vin pseudo-outs (the pre-closure wire shape) no longer parse:
    // the reader consumes exactly the spend subset, so the extra chunk is
    // trailing garbage.
    let reason = reject_reason(&tx_bytes(&bond_post_tx(1, 2)));
    assert!(reason.contains("trailing"), "unexpected reason: {reason}");
}

// ─── The emission arm (§8.7.2 rows E1/EV3/E11 — Phase-A statics) ────────

#[test]
fn emission_tx_classifies_and_carries_the_decoded_vin() {
    let parsed =
        parse_submission(&tx_bytes(&emission_tx(1_000))).expect("emission tx clears Phase A");
    assert_eq!(parsed.kind, SubmitTxKind::Emission);
    assert_eq!(
        parsed.key_images.len(),
        shekyl_archival_retention::persona_shape::PERSONA_SPENDS,
        "key images come from the claim's two spends only"
    );
    // E1: the vin decoded once at admission; the probe accessor exposes the
    // derived claimant id + claimed epochs for Phase B.
    let (p_id, epochs) = parsed
        .emission_probe(shekyl_network::ChainNetwork::HARNESS.name())
        .expect("probe facts present");
    assert_eq!(epochs, &[11, 12]);
    assert_ne!(p_id, [0u8; 32], "the claimant id is derived, never zero");
}

#[test]
fn emission_vin_that_fails_the_codec_rejects() {
    // E1: a blob that clears the wire transport bound but not the
    // emission_wire codec is Malformed at admission.
    let mut tx = emission_tx(1_000);
    for input in &mut tx.prefix.inputs {
        if let Input::ArchivalRewardEmission { canonical_bytes } = input {
            canonical_bytes.truncate(canonical_bytes.len() / 2);
        }
    }
    let reason = reject_reason(&tx_bytes(&tx));
    assert!(
        reason.contains("emission vin"),
        "unexpected reason: {reason}"
    );
}

#[test]
fn emission_vin_with_trailing_bytes_rejects() {
    // E1 is length-exact (the C++ oracle's parse_emission_vin bound):
    // trailing bytes inside the opaque blob are invisible to the outer
    // tx's byte-canonicality check and would only surface at the
    // commit-path re-extract — as an internal fault, not a verdict —
    // so Phase A forecloses them.
    let mut tx = emission_tx(1_000);
    for input in &mut tx.prefix.inputs {
        if let Input::ArchivalRewardEmission { canonical_bytes } = input {
            canonical_bytes.push(0x00);
        }
    }
    let reason = reject_reason(&tx_bytes(&tx));
    assert!(reason.contains("trailing"), "unexpected reason: {reason}");
}

#[test]
fn emission_with_zero_loud_vout_sum_rejects() {
    // EV3: the mint must be loud — an all-confidential vout set cannot
    // carry an emission claim.
    let mut tx = emission_tx(1_000);
    for output in &mut tx.prefix.outputs {
        output.amount = 0;
    }
    let reason = reject_reason(&tx_bytes(&tx));
    assert!(
        reason.contains("loud reward"),
        "unexpected reason: {reason}"
    );
}

#[test]
fn an_emission_claim_spends_exactly_the_personas_two_coins() {
    // SL-D13: every claim spends the persona's two coins. The old Q11
    // mint-pays-fee form (no spends, empty proof, empty pseudo-outs), the
    // same with a proof, and a claim of one spend all refuse on the count.
    let no_spends = |keep_proof: bool| {
        let mut tx = emission_tx(1_000);
        tx.prefix
            .inputs
            .retain(|i| !matches!(i, Input::ToKey { .. }));
        if let Ct::Fcmp {
            pqc_auths,
            prunable: Some(prunable),
            ..
        } = &mut tx.ct
        {
            pqc_auths.truncate(1); // one slot: the emission vin
            if !keep_proof {
                prunable.fcmp_proof.clear();
            }
            prunable.pseudo_outs.clear();
        }
        tx
    };
    let mut one_spend = emission_tx(1_000);
    one_spend.prefix.inputs.remove(1);
    if let Ct::Fcmp {
        pqc_auths,
        prunable: Some(prunable),
        ..
    } = &mut one_spend.ct
    {
        pqc_auths.truncate(2);
        prunable.pseudo_outs.truncate(1);
    }
    for (name, tx) in [
        ("no spends, no proof", no_spends(false)),
        ("no spends, a proof", no_spends(true)),
        ("one spend", one_spend),
    ] {
        let reason = reject_reason(&tx_bytes(&tx));
        assert!(
            reason.contains("not the persona's 2"),
            "{name}: unexpected reason: {reason}"
        );
    }
}

/// `tx`, of two outputs, with its last one once more in every per-output
/// field and a range proof of the length three need.
fn with_another_output(mut tx: Transaction) -> Transaction {
    let last = tx.prefix.outputs.last().expect("an output").clone();
    tx.prefix.outputs.push(last);
    tx.prefix.extra = submit_fixtures::conforming_pqc_extra(tx.prefix.outputs.len());
    if let Ct::Fcmp { base, prunable, .. } = &mut tx.ct {
        base.enc_amounts
            .push(*base.enc_amounts.last().expect("an amount"));
        base.enc_labels
            .push(*base.enc_labels.last().expect("a label"));
        base.commitments
            .push(*base.commitments.last().expect("a commitment"));
        for proof in prunable.iter_mut().flat_map(|p| &mut p.bulletproofs) {
            proof.l.push(proof.l[0]);
            proof.r.push(proof.r[0]);
        }
    }
    tx
}

#[test]
fn a_persona_transaction_has_its_fixed_outputs() {
    // SL-D13's shapes, refused here from the constants CEN-H21 and CEN-H22
    // judge: a claim and a bond post issue two outputs, and one of a
    // claim's is loud.
    let reason = reject_reason(&tx_bytes(&with_another_output(emission_tx(1_000))));
    assert!(
        reason.contains("emission claim has 3 outputs, not 2"),
        "unexpected reason: {reason}"
    );
    let mut two_loud = emission_tx(1_000);
    for output in &mut two_loud.prefix.outputs {
        output.amount = 7;
    }
    let reason = reject_reason(&tx_bytes(&two_loud));
    assert!(
        reason.contains("2 loud reward vouts, not 1"),
        "unexpected reason: {reason}"
    );
    let reason = reject_reason(&tx_bytes(&with_another_output(bond_post_tx(1, 1))));
    assert!(
        reason.contains("bond-post has 3 outputs, not 2"),
        "unexpected reason: {reason}"
    );
    let mut release = bond_post_tx(1, 1);
    for input in &mut release.prefix.inputs {
        if let Input::BondPost(post) = input {
            post.kind = BondPostKind::Other(shekyl_archival_retention::BondPostKind::Release as u8);
            post.bond_credit = 0;
            post.bond_debit = post.bonded_total_atomic;
        }
    }
    let reason = reject_reason(&tx_bytes(&release));
    assert!(
        reason.contains("release spends 1 txin_to_key inputs, not the persona's 2"),
        "unexpected reason: {reason}"
    );
}

#[test]
fn an_emission_claim_carries_a_proof_over_its_spends() {
    // Spending-shaped like every other kind: spends with an empty FCMP++
    // proof refuse.
    let mut tx = emission_tx(1_000);
    if let Ct::Fcmp {
        prunable: Some(prunable),
        ..
    } = &mut tx.ct
    {
        prunable.fcmp_proof.clear();
    }
    let reason = reject_reason(&tx_bytes(&tx));
    assert!(
        reason.contains("empty FCMP++ proof"),
        "unexpected reason: {reason}"
    );
}

#[test]
fn emission_vin_bytes_decode_under_the_retention_codec() {
    // Fixture sanity: the synthetic vin is decodable (the Phase-A E1 leg's
    // positive control), tag byte included.
    let bytes = emission_vin_bytes();
    assert_eq!(bytes[0], 0x04, "leading wire tag");
    let mut cursor = bytes.as_slice();
    let vin = shekyl_archival_retention::ArchivalRewardEmissionVin::read(&mut cursor)
        .expect("fixture vin decodes");
    assert!(cursor.is_empty(), "fixture vin decodes exactly");
    vin.validate().expect("fixture vin validates");
}
