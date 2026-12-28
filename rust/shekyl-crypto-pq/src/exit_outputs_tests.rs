// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A slot's exit keys, control key and release transaction key, the
//! release's outputs built ahead, and their hash.

use super::*;
use crate::account::{Network, MASTER_SEED_BYTES};
use crate::archival_p::{
    derive_archival_p_keys, derive_control_key, derive_exit_keys, derive_release_tx_key_seed,
    derive_slot_claim_anchors, ExitKeys,
};
use crate::kem::{ML_KEM_768_CT_LEN, X25519_KEM_CT_LEN};
use crate::leaf_commitment::PQC_LEAF_POINT_LEN;
use crate::output::{construct_output, scan_output_recover, OutputData};

const MASTER: [u8; MASTER_SEED_BYTES] = [0x33u8; MASTER_SEED_BYTES];
const NET: Network = Network::Testnet;
const SLOT: u32 = 5;

fn release_key(net: Network, slot: u32) -> TxKey {
    TxKey::from_release_seed(&derive_release_tx_key_seed(&MASTER, net, slot))
}

fn exit(net: Network, slot: u32) -> ExitKeys {
    derive_exit_keys(&MASTER, net, slot).expect("exit keys derive")
}

fn control_pk(net: Network, slot: u32) -> Vec<u8> {
    derive_control_key(&MASTER, net, slot)
        .expect("a control key derives")
        .0
        .to_canonical_bytes()
        .expect("a derived key encodes")
}

/// Everything public a slot derives in this module, as labelled byte strings.
fn public_material(net: Network, slot: u32) -> Vec<(&'static str, Vec<u8>)> {
    let keys = exit(net, slot);
    vec![
        ("exit spend", keys.spend_pk().as_canonical_bytes().to_vec()),
        ("exit view", keys.view_pk().as_canonical_bytes().to_vec()),
        ("exit x25519", keys.x25519_pk().to_vec()),
        ("exit ml-kem", keys.ml_kem_ek().to_vec()),
        ("control", control_pk(net, slot)),
        (
            "release key",
            release_key(net, slot).public_bytes().to_vec(),
        ),
    ]
}

fn ahead(net: Network, slot: u32) -> [AmountFreeOutput; RELEASE_OUTPUTS] {
    release_outputs_ahead(
        &release_key(net, slot),
        &exit(net, slot).destination(&derive_slot_claim_anchors(&MASTER, net, slot)),
    )
    .expect("the outputs build ahead")
}

/// The release as a builder makes it: both outputs to the exit keys, placed
/// by the key, paying `amounts`.
fn built(net: Network, slot: u32, amounts: [u64; RELEASE_OUTPUTS]) -> Vec<OutputData> {
    let tx_key = release_key(net, slot);
    let dest = exit(net, slot).destination(&derive_slot_claim_anchors(&MASTER, net, slot));
    tx_key
        .place(amounts.to_vec())
        .into_iter()
        .map(|(position, amount)| {
            construct_output(
                position,
                dest.x25519_pk(),
                dest.ml_kem_ek(),
                dest.spend_pk().as_canonical_bytes(),
                dest.anchor(),
                amount,
            )
            .expect("an output builds")
        })
        .collect()
}

#[test]
fn another_slot_or_network_changes_every_key() {
    let base = public_material(NET, SLOT);
    let mut others = vec![("slot", public_material(NET, SLOT + 1))];
    for net in Network::ALL {
        if net != NET {
            others.push(("network", public_material(net, SLOT)));
        }
    }
    assert_eq!(others.len(), Network::ALL.len());
    for (what, other) in others {
        for ((name, a), (_, b)) in base.iter().zip(&other) {
            assert_ne!(a, b, "{name} is the same under another {what}");
        }
    }
    assert_eq!(base, public_material(NET, SLOT), "derivation repeats");
}

#[test]
fn exit_and_control_keys_are_not_the_personas() {
    let persona = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, NET, SLOT).expect("exit keys derive"),
        &derive_slot_claim_anchors(&MASTER, NET, SLOT),
    )
    .expect("a persona derives");
    let exit = exit(NET, SLOT);
    assert_ne!(exit.spend_pk(), &persona.custody.spend_pk);
    assert_ne!(exit.view_pk(), &persona.custody.view_pk);
    assert_ne!(exit.x25519_pk(), &persona.custody.x25519_pk);
    assert_ne!(exit.ml_kem_ek(), &persona.custody.ml_kem_ek);
    assert_ne!(
        exit.spend_sk().as_canonical_bytes(),
        persona.custody.spend_sk.as_canonical_bytes()
    );
    assert_ne!(
        exit.view_sk().as_canonical_bytes(),
        persona.custody.view_sk.as_canonical_bytes()
    );

    let control = control_pk(NET, SLOT);
    for theirs in [
        &persona.custody.hybrid_sign_pk,
        &persona.custody.bond_spend_pk,
    ] {
        assert_ne!(control, theirs.to_canonical_bytes().expect("encodes"));
    }
}

/// A restore rebuilds the release's key: the same slot gives the same `R`
/// and the same KEM root, and another slot gives neither.
#[test]
fn the_release_key_repeats() {
    let a = release_key(NET, SLOT);
    let b = release_key(NET, SLOT);
    assert_eq!(a.public_bytes(), b.public_bytes());
    assert_eq!(*a.kem_root(), *b.kem_root());
    let other = release_key(NET, SLOT + 1);
    assert_ne!(a.public_bytes(), other.public_bytes());
    assert_ne!(*a.kem_root(), *other.kem_root());
}

/// The hash covers the leaf point and not the entry's record (REO-Q3): a
/// built output whose record is changed carries the same covered bytes, and
/// one whose point is changed does not.
#[test]
fn the_hash_reads_the_leaf_point_and_not_the_record() {
    let registered = ahead(NET, SLOT);
    let mut outputs = built(NET, SLOT, [7, 9]);

    outputs[0].pqc_leaf.record[0] ^= 1;
    outputs[1].pqc_leaf.record[31] ^= 1;
    assert_eq!(AmountFreeOutput::from_output(&outputs[0]), registered[0]);
    assert_eq!(AmountFreeOutput::from_output(&outputs[1]), registered[1]);

    outputs[0].pqc_leaf.point[0] ^= 1;
    assert_ne!(AmountFreeOutput::from_output(&outputs[0]), registered[0]);
}

/// The constructor and the ahead parts are one body: whatever a release
/// pays, the fields the hash covers are the ones built ahead.
#[test]
fn a_built_release_carries_the_ahead_parts_for_any_amount() {
    let ahead = ahead(NET, SLOT);
    let registered = exit_outputs_hash(&NET.network_id(), &ahead);
    let amounts = [
        [0, 0],
        [1, 2],
        [2, 1],
        [u64::MAX, 0],
        [u64::MAX / 2, u64::MAX / 2 + 1],
        [50_000_000_000, 49_999_999_999],
        [0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210],
    ];
    let mut commitments = Vec::new();
    for pair in amounts {
        let outputs = built(NET, SLOT, pair);
        let carried: [AmountFreeOutput; RELEASE_OUTPUTS] = [
            AmountFreeOutput::from_output(&outputs[0]),
            AmountFreeOutput::from_output(&outputs[1]),
        ];
        assert_eq!(carried, ahead, "amounts {pair:?}");
        assert_eq!(exit_outputs_hash(&NET.network_id(), &carried), registered);
        commitments.push((outputs[0].commitment, outputs[0].enc_amount_bytes()));
    }
    // The amounts did reach the outputs: the uncovered fields moved.
    commitments.sort_unstable();
    commitments.dedup();
    assert!(commitments.len() > 1);
}

/// The exit keys, and not the persona's, receive what was built ahead.
#[test]
fn the_exit_keys_scan_the_built_release() {
    let keys = exit(NET, SLOT);
    let persona = derive_archival_p_keys(
        &MASTER,
        &derive_exit_keys(&MASTER, NET, SLOT).expect("exit keys derive"),
        &derive_slot_claim_anchors(&MASTER, NET, SLOT),
    )
    .expect("a persona derives");
    let amounts = [700, 900];
    // The key places the outputs, so an index says nothing of which amount
    // it holds: the two recovered amounts are the two paid.
    let mut recovered_amounts = Vec::new();
    for (index, output) in built(NET, SLOT, amounts).iter().enumerate() {
        let scan = |view_sk: &[u8; 32], dk: &[u8]| {
            scan_output_recover(
                view_sk,
                dk,
                &output.kem_ciphertext_x25519,
                &output.kem_ciphertext_ml_kem,
                &output.output_key,
                &output.commitment,
                &output.enc_amount_bytes(),
                output.amount_tag(),
                &output.enc_label_bytes(),
                output.label_tag(),
                output.view_tag_prefilter,
                u64::try_from(index).expect("an index fits"),
            )
        };
        let recovered = scan(
            keys.view_sk().as_canonical_bytes(),
            keys.ml_kem_dk().as_canonical_bytes(),
        )
        .expect("the exit keys scan their output");
        recovered_amounts.push(recovered.amount);
        assert_eq!(
            &recovered.recovered_spend_key,
            keys.spend_pk().as_canonical_bytes()
        );
        // The record binds the exit keys' anchor: the one the destination
        // carries, which the exit keys' own scan rebuilds the entry with.
        let anchors = derive_slot_claim_anchors(&MASTER, NET, SLOT);
        assert_eq!(
            recovered.leaf_entry(&anchors.exit()).to_bytes(),
            output.pqc_leaf.entry_bytes()
        );
        assert_ne!(
            recovered.leaf_entry(&anchors.persona()).to_bytes(),
            output.pqc_leaf.entry_bytes()
        );
        assert!(scan(
            persona.custody.view_sk.as_canonical_bytes(),
            persona.custody.ml_kem_dk.as_canonical_bytes()
        )
        .is_err());
    }
    recovered_amounts.sort_unstable();
    assert_eq!(recovered_amounts, amounts);
}

#[test]
fn the_encoding_is_the_fields_in_order() {
    let output = AmountFreeOutput {
        key: [1; OUTPUT_KEY_LEN],
        view_tag: 2,
        amount_tag: 3,
        enc_label: [4; ENC_LABEL_LEN],
        kem_x25519: [5; X25519_KEM_CT_LEN],
        kem_ml_kem: [6; ML_KEM_768_CT_LEN],
        pqc_leaf_point: [7; PQC_LEAF_POINT_LEN],
    };
    let mut expected = Vec::new();
    for (byte, len) in [
        (1u8, OUTPUT_KEY_LEN),
        (2, VIEW_TAG_LEN),
        (3, AMOUNT_TAG_LEN),
        (4, ENC_LABEL_LEN),
        (5, X25519_KEM_CT_LEN),
        (6, ML_KEM_768_CT_LEN),
        (7, PQC_LEAF_POINT_LEN),
    ] {
        expected.extend(std::iter::repeat_n(byte, len));
    }
    assert_eq!(expected.len(), AMOUNT_FREE_OUTPUT_LEN);
    assert_eq!(output.encode().to_vec(), expected);
}

/// One covered field's name, and an edit that changes it.
type Edit = (&'static str, fn(&mut AmountFreeOutput));

/// One edit of an output for each covered field.
fn edits() -> Vec<Edit> {
    vec![
        ("key", |o| o.key[31] ^= 1),
        ("view_tag", |o| o.view_tag ^= 1),
        ("amount_tag", |o| o.amount_tag ^= 1),
        ("enc_label", |o| o.enc_label[0] ^= 1),
        ("enc_label tag", |o| o.enc_label[8] ^= 1),
        ("kem_x25519", |o| o.kem_x25519[0] ^= 1),
        ("kem_ml_kem first", |o| o.kem_ml_kem[0] ^= 1),
        ("kem_ml_kem last", |o| {
            o.kem_ml_kem[ML_KEM_768_CT_LEN - 1] ^= 1;
        }),
        ("leaf point first", |o| o.pqc_leaf_point[0] ^= 1),
        ("leaf point last", |o| {
            o.pqc_leaf_point[PQC_LEAF_POINT_LEN - 1] ^= 1;
        }),
    ]
}

#[test]
fn the_hash_moves_with_every_covered_field_of_either_output() {
    let network = NET.network_id();
    let ahead = ahead(NET, SLOT);
    let registered = exit_outputs_hash(&network, &ahead);
    let mut seen = vec![registered];
    for which in 0..RELEASE_OUTPUTS {
        for (name, edit) in edits() {
            let mut outputs = ahead.clone();
            edit(&mut outputs[which]);
            let hash = exit_outputs_hash(&network, &outputs);
            assert!(!seen.contains(&hash), "output {which}, {name}");
            seen.push(hash);
        }
    }
    assert_eq!(seen.len(), 1 + RELEASE_OUTPUTS * edits().len());
}

#[test]
fn the_hash_moves_when_the_outputs_swap_and_with_the_network() {
    let network = NET.network_id();
    let ahead = ahead(NET, SLOT);
    let registered = exit_outputs_hash(&network, &ahead);
    assert_ne!(ahead[0], ahead[1], "the two outputs differ");
    let swapped = [ahead[1].clone(), ahead[0].clone()];
    assert_ne!(exit_outputs_hash(&network, &swapped), registered);
    assert_ne!(
        exit_outputs_hash(&Network::Mainnet.network_id(), &ahead),
        registered
    );
    assert_eq!(
        ExitOutputsHash::from_bytes(*registered.as_bytes()),
        registered
    );
}

#[test]
fn another_slot_builds_other_outputs() {
    let network = NET.network_id();
    assert_ne!(
        exit_outputs_hash(&network, &ahead(NET, SLOT)),
        exit_outputs_hash(&network, &ahead(NET, SLOT + 1))
    );
}
