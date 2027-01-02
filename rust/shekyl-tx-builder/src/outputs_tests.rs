// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use super::*;
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::Scalar;
use rand::rngs::OsRng;
use shekyl_address::Network;
use shekyl_crypto_pq::kem::{HybridKemPublicKey, HybridX25519MlKem, KeyEncapsulation};
use shekyl_crypto_pq::label::sentinel_plaintext;
use shekyl_wire::tx_extra::{check_tx_extra_shape, parse, ExtraSubject};

/// The claim anchor the single-signer payee here is paid under. Nothing
/// here scans the output, so any 32 bytes serve.
const TEST_CLAIM_ANCHOR: ClaimAnchor = ClaimAnchor::from_wire_unverified([0xa5; 32]);

const NET: NetworkId = [0x4E; 16];

fn kem_bytes(pk: &HybridKemPublicKey) -> Vec<u8> {
    [pk.x25519.as_slice(), &pk.ml_kem].concat()
}

fn group(n: u8, m: u8) -> MultisigAddressPayload {
    let kem = HybridX25519MlKem;
    let point = |base: curve25519_dalek::EdwardsPoint| {
        (base * Scalar::random(&mut OsRng)).compress().to_bytes()
    };
    MultisigAddressPayload::new(
        Network::Testnet,
        n,
        m,
        point(ED25519_BASEPOINT_POINT),
        point(*shekyl_curve_generators::T),
        [0xA7; shekyl_address::CLAIM_ANCHOR_LEN],
        kem_bytes(&kem.keypair_generate().unwrap().0),
        (0..n)
            .map(|_| kem_bytes(&kem.keypair_generate().unwrap().0))
            .collect(),
    )
    .unwrap()
}

/// A spend paying one address and one group: the group output carries
/// its `0x0D` entry, named by the position it landed at, and the
/// `tx_extra` the builder writes is the shape consensus admits
/// (CEN-I19).
#[test]
fn a_spend_paying_a_group_carries_its_member_entries() {
    let tx_key = TxKey::random().unwrap();
    let (single_pk, _) = HybridX25519MlKem.keypair_generate().unwrap();
    let label = sentinel_plaintext();
    let spend_key = ED25519_BASEPOINT_POINT.compress().to_bytes();
    let address = group(3, 2);
    let spend = BuiltSpend::build(
        &tx_key,
        &[
            Recipient {
                payee: Payee::solo(
                    SoloRecipient::mapped(
                        &spend_key,
                        &single_pk.x25519,
                        &single_pk.ml_kem,
                        TEST_CLAIM_ANCHOR,
                    ),
                    &label,
                ),
                amount: 500,
            },
            Recipient {
                payee: Payee::Group {
                    address: &address,
                    network: &NET,
                },
                amount: 700,
            },
        ],
    )
    .unwrap();
    let group_position = spend.position_of(1).unwrap();
    assert!(spend.output_for(0).unwrap().multisig_entry.is_none());
    assert_eq!(
        usize::from(
            spend
                .output_for(1)
                .unwrap()
                .multisig_entry
                .as_ref()
                .unwrap()
                .out_idx()
        ),
        group_position
    );

    let fields = parse(spend.extra()).unwrap();
    check_tx_extra_shape(&fields, spend.outputs().len(), ExtraSubject::General).unwrap();
    assert!(fields
        .iter()
        .any(|f| matches!(f, TxExtraField::PqcMultisig(entries) if entries.len() == 1)));
}

/// A spend's outputs, each holding its mask, are allocated once, at
/// their count, so no grown-out buffer of masks is freed unwiped: at
/// three outputs a vector that grew would hold four slots.
#[test]
fn a_spends_outputs_are_allocated_once() {
    let address = group(3, 2);
    let payee = Payee::Group {
        address: &address,
        network: &NET,
    };
    let recipients = [400, 600, 800].map(|amount| Recipient { payee, amount });
    let spend = BuiltSpend::build(&TxKey::random().unwrap(), &recipients).unwrap();
    assert_eq!(spend.outputs.capacity(), recipients.len());
}

/// The outputs as the transaction carries them: each prefix output is
/// confidential under its built key and tag, the base holds each
/// output's commitment and encrypted fields in position order, and
/// `tx_extra` is the builder's.
#[test]
fn a_spends_outputs_are_its_built_outputs_in_order() {
    let tx_key = TxKey::random().unwrap();
    let address = group(3, 2);
    let payee = Payee::Group {
        address: &address,
        network: &NET,
    };
    let recipients = [400, 600, 800].map(|amount| Recipient { payee, amount });
    let spend = BuiltSpend::build(&tx_key, &recipients).unwrap();
    let wire = spend.wire();
    for ((output, built), i) in wire.outputs().iter().zip(spend.outputs()).zip(0..) {
        assert_eq!(
            output,
            &Output::confidential(built.output_key, built.view_tag)
        );
        assert_eq!(wire.base().commitments[i], built.commitment);
        assert_eq!(wire.base().enc_amounts[i], built.info.enc_amount.to_bytes());
        assert_eq!(wire.base().enc_labels[i], built.info.enc_label.to_bytes());
    }
    assert_eq!(wire.outputs().len(), recipients.len());
    assert_eq!(
        wire.extra(),
        build_tx_extra(&tx_key, spend.outputs()).unwrap()
    );
}

/// Recipient `i` sits at position `π(i)`, the key's order, and is built
/// with derivation index `π(i)`: the output a caller asks for by
/// recipient is the one the order puts there, and building it alone at
/// that index gives the same bytes.
#[test]
fn recipient_i_is_the_output_at_its_position_in_the_keys_order() {
    let tx_key = TxKey::random().unwrap();
    let address = group(3, 2);
    let payee = Payee::Group {
        address: &address,
        network: &NET,
    };
    let recipients: Vec<Recipient<'_>> = (1..=5)
        .map(|n| Recipient {
            payee,
            amount: 100 * n,
        })
        .collect();
    let spend = BuiltSpend::build(&tx_key, &recipients).unwrap();
    let positions = tx_key.output_positions(recipients.len());
    for (recipient, r) in recipients.iter().enumerate() {
        let position = positions.of_recipient(recipient).unwrap();
        assert_eq!(
            spend.position_of(recipient),
            Some(usize::try_from(position.index()).unwrap())
        );
        let built = spend.output_for(recipient).unwrap();
        assert_eq!(built.info.amount.to_raw(), r.amount);
        let alone = build_output(position, payee, r.amount).unwrap();
        assert_eq!(built.output_key, alone.output_key);
        assert_eq!(built.commitment, alone.commitment);
    }
    assert_eq!(spend.position_of(recipients.len()), None);
}

/// No recipient, fewer than consensus admits (CEN-I1), or more than a
/// transaction carries, builds nothing.
#[test]
fn a_spend_pays_the_minimum_to_max_outputs() {
    let tx_key = TxKey::random().unwrap();
    assert!(matches!(
        BuiltSpend::build(&tx_key, &[]),
        Err(BuildSpendError::NoOutputs)
    ));
    let address = group(3, 2);
    let payee = Payee::Group {
        address: &address,
        network: &NET,
    };
    let under = vec![Recipient { payee, amount: 1 }; MIN_NON_COINBASE_OUTPUTS - 1];
    assert!(matches!(
        BuiltSpend::build(&tx_key, &under),
        Err(BuildSpendError::TooFewOutputs { count }) if count == MIN_NON_COINBASE_OUTPUTS - 1
    ));
    let least = vec![Recipient { payee, amount: 1 }; MIN_NON_COINBASE_OUTPUTS];
    assert!(BuiltSpend::build(&tx_key, &least).is_ok());
    let over = vec![Recipient { payee, amount: 1 }; MAX_OUTPUTS + 1];
    assert!(matches!(
        BuiltSpend::build(&tx_key, &over),
        Err(BuildSpendError::TooManyOutputs { count }) if count == MAX_OUTPUTS + 1
    ));
}

/// The same transaction key, payee and index build the same output:
/// the property a multisig spend's members rely on to build one
/// transaction apart.
#[test]
fn an_output_is_a_function_of_its_transaction_key() {
    let tx_key = TxKey::random().unwrap();
    let address = group(3, 2);
    let payee = Payee::Group {
        address: &address,
        network: &NET,
    };
    let positions = tx_key.output_positions(1);
    let [a, b] = [0, 1].map(|_| build_output(positions.at(0).unwrap(), payee, 900).unwrap());
    assert_eq!(a.output_key, b.output_key);
    assert_eq!(a.commitment, b.commitment);
    assert_eq!(a.kem_blob, b.kem_blob);
    assert_eq!(a.pqc_leaf, b.pqc_leaf);
}

/// A spend's intent names every public value its outputs are built
/// from, and their order: a change to any one is another intent, so a
/// rebuilt send hedges its seed afresh.
#[test]
fn an_intent_names_every_payee_value_and_the_order() {
    let (pk, _) = HybridX25519MlKem.keypair_generate().unwrap();
    let (other_pk, _) = HybridX25519MlKem.keypair_generate().unwrap();
    let spend_key = ED25519_BASEPOINT_POINT.compress().to_bytes();
    let other_spend = (ED25519_BASEPOINT_POINT * Scalar::from(2u8))
        .compress()
        .to_bytes();
    let label = sentinel_plaintext();
    let other_label = [0x55; 8];
    let address = group(2, 2);
    let single = |spend: &[u8; 32], x: &[u8; 32], ek: &[u8], anchor, label: &[u8; 8], amount| {
        (
            Payee::solo(SoloRecipient::mapped(spend, x, ek, anchor), label).intent_bytes(),
            amount,
        )
    };
    let base = single(
        &spend_key,
        &pk.x25519,
        &pk.ml_kem,
        TEST_CLAIM_ANCHOR,
        &label,
        5,
    );
    let other_anchor = ClaimAnchor::from_wire_unverified([0xa6; 32]);
    let variants = [
        single(
            &other_spend,
            &pk.x25519,
            &pk.ml_kem,
            TEST_CLAIM_ANCHOR,
            &label,
            5,
        ),
        single(
            &spend_key,
            &other_pk.x25519,
            &pk.ml_kem,
            TEST_CLAIM_ANCHOR,
            &label,
            5,
        ),
        single(
            &spend_key,
            &pk.x25519,
            &other_pk.ml_kem,
            TEST_CLAIM_ANCHOR,
            &label,
            5,
        ),
        single(&spend_key, &pk.x25519, &pk.ml_kem, other_anchor, &label, 5),
        single(
            &spend_key,
            &pk.x25519,
            &pk.ml_kem,
            TEST_CLAIM_ANCHOR,
            &other_label,
            5,
        ),
        single(
            &spend_key,
            &pk.x25519,
            &pk.ml_kem,
            TEST_CLAIM_ANCHOR,
            &label,
            6,
        ),
        (
            Payee::Group {
                address: &address,
                network: &NET,
            }
            .intent_bytes(),
            5,
        ),
    ];
    let change = single(
        &spend_key,
        &pk.x25519,
        &pk.ml_kem,
        TEST_CLAIM_ANCHOR,
        &label,
        1,
    );
    let intent = |outputs: &[&(Vec<u8>, u64)]| {
        let outputs: Vec<IntentOutput<'_>> = outputs
            .iter()
            .map(|(payee, amount)| IntentOutput {
                payee,
                amount: *amount,
            })
            .collect();
        SpendIntent::new(&NET, &[[7; 32]], &outputs, 9)
    };
    let base_intent = intent(&[&base, &change]);
    for (n, variant) in variants.iter().enumerate() {
        assert_ne!(intent(&[variant, &change]), base_intent, "variant {n}");
    }
    assert_ne!(intent(&[&change, &base]), base_intent, "the order");
}

/// A group output is built under the spend's network. Another network
/// on the payee is refused before a key is drawn.
#[test]
fn a_hedged_spend_refuses_a_group_on_another_network() {
    use shekyl_crypto_pq::account::{Network as AccountNetwork, MASTER_SEED_BYTES};
    use shekyl_crypto_pq::tx_seed_hedge::TxSeedHedgeKey;

    let hedge = TxSeedHedgeKey::derive(&[0x11; MASTER_SEED_BYTES], AccountNetwork::Regtest);
    let address = group(2, 2);
    let other_network = [0x22; 16];
    match BuiltSpend::hedged(
        hedge.lend(),
        &NET,
        &[[1; 32]],
        &[Recipient {
            payee: Payee::Group {
                address: &address,
                network: &other_network,
            },
            amount: 5,
        }],
        1,
    ) {
        Err(HedgedSpendError::Build(BuildSpendError::GroupNetwork)) => {}
        Err(err) => panic!("the refusal names the network, got {err}"),
        Ok(_) => panic!("a group on another network was built"),
    }
}
