// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A release built by the production builder, read back off the wire, is
//! the release the wallet registers ahead.

use shekyl_crypto_pq::account::{Network, MASTER_SEED_BYTES};
use shekyl_crypto_pq::archival_p::{derive_exit_keys, derive_release_tx_key_seed, ExitDestination};
use shekyl_crypto_pq::exit_outputs::RELEASE_OUTPUTS;
use shekyl_crypto_pq::exit_outputs::{exit_outputs_hash, release_outputs_ahead};
use shekyl_crypto_pq::label::sentinel_plaintext;
use shekyl_crypto_pq::tx_key::TxKey;
use shekyl_tx_builder::outputs::{BuiltSpend, Payee, Recipient};
use shekyl_types::{BlockHash, KeyImage};
use shekyl_wire::exit_outputs::release_exit_outputs;
use shekyl_wire::transaction::{Ct, Input, Transaction, TxPrefix};
use shekyl_wire::tx_extra::{parse, serialize, TxExtraField};

const MASTER: [u8; MASTER_SEED_BYTES] = [0x5au8; MASTER_SEED_BYTES];
const NET: Network = Network::Testnet;
const SLOT: u32 = 3;

fn release_key() -> TxKey {
    TxKey::from_release_seed(&derive_release_tx_key_seed(&MASTER, NET, SLOT))
}

fn exit() -> ExitDestination {
    derive_exit_keys(&MASTER, NET, SLOT)
        .expect("exit keys derive")
        .destination()
}

/// The release as the builder makes it: both outputs to the exit keys under
/// the slot's release key, paying `amounts`, in an FCMP++ transaction.
fn built_release(amounts: [u64; RELEASE_OUTPUTS]) -> Transaction {
    let exit = exit();
    let label = sentinel_plaintext();
    let spend_key = *exit.spend_pk().as_canonical_bytes();
    let payee = || Payee::Single {
        spend_key: &spend_key,
        view_x25519: exit.x25519_pk(),
        ml_kem_ek: exit.ml_kem_ek(),
        label_plaintext: &label,
    };
    let recipients = amounts.map(|amount| Recipient {
        payee: payee(),
        amount,
    });
    let built = BuiltSpend::build(&release_key(), &recipients).expect("the release builds");
    let wire = built.wire();
    Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![Input::fcmp_spend(KeyImage::from_bytes([0x42u8; 32]))],
            outputs: wire.outputs().to_vec(),
            extra: wire.extra().to_vec(),
        },
        ct: Ct::Fcmp {
            fee: 0,
            reference_block: BlockHash::NULL,
            base: wire.base().clone(),
            pqc_auths: Vec::new(),
            prunable: None,
        },
    }
}

/// Red if the reader takes any field from another place than the builder
/// writes it (another output's, the amount's first byte, the record half of
/// the leaf entry), or if the builder and the ahead path drift apart.
#[test]
fn a_built_release_reads_back_as_its_registered_outputs() {
    let ahead = release_outputs_ahead(&release_key(), &exit()).expect("the outputs build ahead");
    for amounts in [[1, 2], [7_000_000, 0], [u64::MAX / 4, 12_345]] {
        let read = release_exit_outputs(&built_release(amounts)).expect("a release reads");
        assert_eq!(read, ahead, "amounts {amounts:?}");
    }
    let network = NET.network_id();
    assert_eq!(
        exit_outputs_hash(
            &network,
            &release_exit_outputs(&built_release([3, 4])).unwrap()
        ),
        exit_outputs_hash(&network, &ahead),
    );
}

/// Red if a missing field is indexed rather than refused.
#[test]
fn a_transaction_without_a_releases_fields_reads_as_none() {
    let release = built_release([1, 2]);
    let mut cases: Vec<(&str, Transaction)> = Vec::new();

    let mut one_output = release.clone();
    one_output.prefix.outputs.pop();
    cases.push(("one output", one_output));

    let mut three_outputs = release.clone();
    let extra = three_outputs.prefix.outputs[0].clone();
    three_outputs.prefix.outputs.push(extra);
    cases.push(("three outputs", three_outputs));

    let mut coinbase_ct = release.clone();
    let Ct::Fcmp { base, .. } = &release.ct else {
        unreachable!("built as FCMP++")
    };
    coinbase_ct.ct = Ct::Null(base.clone());
    cases.push(("a Null ct", coinbase_ct));

    for (name, edit) in [("no encrypted amount", 0usize), ("no encrypted label", 1)] {
        let mut short = release.clone();
        let Ct::Fcmp { base, .. } = &mut short.ct else {
            unreachable!("built as FCMP++")
        };
        if edit == 0 {
            base.enc_amounts.pop();
        } else {
            base.enc_labels.pop();
        }
        cases.push((name, short));
    }

    let fields = parse(&release.prefix.extra).expect("the built extra parses");
    for (name, keep) in [
        (
            "no KEM field",
            (|f: &TxExtraField| !matches!(f, TxExtraField::PqcKemCiphertext(_)))
                as fn(&TxExtraField) -> bool,
        ),
        ("no leaf field", |f: &TxExtraField| {
            !matches!(f, TxExtraField::PqcLeafEntries(_))
        }),
    ] {
        let mut missing = release.clone();
        let kept: Vec<TxExtraField> = fields.iter().filter(|f| keep(f)).cloned().collect();
        missing.prefix.extra = serialize(&kept).expect("the extra writes");
        cases.push((name, missing));
    }

    let mut short_leaf = release.clone();
    let shortened: Vec<TxExtraField> = fields
        .iter()
        .map(|f| match f {
            TxExtraField::PqcLeafEntries(blob) => {
                TxExtraField::PqcLeafEntries(blob[..blob.len() - 64].to_vec())
            }
            other => other.clone(),
        })
        .collect();
    short_leaf.prefix.extra = serialize(&shortened).expect("the extra writes");
    cases.push(("one leaf entry", short_leaf));

    let mut garbled = release;
    garbled.prefix.extra = vec![0xff];
    cases.push(("an extra that does not parse", garbled));

    for (name, tx) in cases {
        assert!(release_exit_outputs(&tx).is_none(), "{name}");
    }
}

/// `release` with a second copy of its KEM field (`kem`) or its leaf field,
/// placed right after the first and differing from it in its first byte.
fn with_a_second_field(release: &Transaction, kem: bool) -> Transaction {
    let mut fields = parse(&release.prefix.extra).expect("the built extra parses");
    let at = fields
        .iter()
        .position(|f| match f {
            TxExtraField::PqcKemCiphertext(_) => kem,
            TxExtraField::PqcLeafEntries(_) => !kem,
            _ => false,
        })
        .expect("the built release carries the field");
    let mut second = fields[at].clone();
    match &mut second {
        TxExtraField::PqcKemCiphertext(blob) | TxExtraField::PqcLeafEntries(blob) => blob[0] ^= 1,
        _ => unreachable!("picked by its tag"),
    }
    fields.insert(at + 1, second);
    let mut tx = release.clone();
    tx.prefix.extra = serialize(&fields).expect("the extra writes");
    tx
}

/// A release that carries two KEM fields or two leaf fields has no one set
/// of outputs, so it reads as `None`, whichever copy matches the
/// registration. Red if the reader takes the first field and ignores the
/// rest.
#[test]
fn a_release_with_a_second_kem_or_leaf_field_reads_as_none() {
    let release = built_release([1, 2]);
    assert!(release_exit_outputs(&release).is_some());
    for (name, kem) in [("a second KEM field", true), ("a second leaf field", false)] {
        let doubled = with_a_second_field(&release, kem);
        assert_eq!(
            parse(&doubled.prefix.extra)
                .expect("the doubled extra parses")
                .len(),
            parse(&release.prefix.extra).expect("parses").len() + 1,
            "{name}: the fixture carries both copies"
        );
        assert!(release_exit_outputs(&doubled).is_none(), "{name}");
    }
}
