// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CEN-J38 (`REGISTERED_EXIT_OUTPUTS.md` REO-D3): a release pays the outputs
//! its join registered. A `#[path]` child of [`super`], so the file that
//! holds J13–J18 stays under a thousand lines.

use core::cell::Cell;

use shekyl_crypto_pq::exit_outputs::exit_outputs_hash;
use shekyl_types::archival::BondRecord;
use shekyl_types::ExitOutputsHash;
use shekyl_wire::exit_outputs::release_exit_outputs;
use shekyl_wire::transaction::CtBase;
use shekyl_wire::transaction::Holdings;
use shekyl_wire::tx_extra::{parse, serialize, TxExtraField};
use shekyl_wire::{BondPostKind, Ct, Transaction};

use shekyl_archival_retention::BondPostKind as RetentionKind;

use crate::census::CenRow;
use crate::harness::assert_refused;
use crate::verdict::InvalidBlock;

use super::{
    join_edited, judged_post, judged_post_on, spendable_chain, tree_record, MockChain,
    PlantedRecord, POST_VIN, TREE_BOND,
};

/// A whole exit of [`WHO`]'s tree bond: the post a Release carries, riding
/// the fixture's two-output spend.
fn whole_release(chain: &MockChain) -> Transaction {
    join_edited(chain, |post| {
        post.kind = BondPostKind::Other(RetentionKind::Release as u8);
        post.holdings = Holdings::ShardSetCompact(Vec::new());
        post.bonded_total_atomic = 0;
        post.bond_credit = 0;
        post.bond_debit = TREE_BOND;
    })
}

/// The hash `tx`'s two outputs register on the harness network.
fn registered_by(tx: &Transaction) -> ExitOutputsHash {
    let outputs = release_exit_outputs(tx).expect("the fixture's spend carries a release's fields");
    exit_outputs_hash(&crate::HARNESS_NETWORK_ID, &outputs)
}

/// [`tree_record`] registering `exit_outputs`.
fn registering(exit_outputs: ExitOutputsHash) -> BondRecord {
    BondRecord {
        exit_outputs,
        ..tree_record(TREE_BOND, 0)
    }
}

/// `tx` with `edit` applied to its `extra`'s field of tag `0x06` (KEM
/// ciphertexts) or `0x07` (leaf entries).
fn extra_edited(tx: &Transaction, kem: bool, edit: impl FnOnce(&mut Vec<u8>)) -> Transaction {
    let mut tx = tx.clone();
    let mut fields = parse(&tx.prefix.extra).expect("the fixture's extra parses");
    let blob = fields
        .iter_mut()
        .find_map(|field| match field {
            TxExtraField::PqcKemCiphertext(blob) if kem => Some(blob),
            TxExtraField::PqcLeafEntries(blob) if !kem => Some(blob),
            _ => None,
        })
        .expect("the field is there");
    edit(blob);
    tx.prefix.extra = serialize(&fields).expect("the extra writes");
    tx
}

/// `tx` with `edit` applied to its committed base.
fn base_edited(tx: &Transaction, edit: impl FnOnce(&mut CtBase)) -> Transaction {
    let mut tx = tx.clone();
    let Ct::Fcmp { base, .. } = &mut tx.ct else {
        panic!("the fixture's spend is FCMP++");
    };
    edit(base);
    tx
}

/// `tx` with a second copy of its KEM field (`kem`) or its leaf field right
/// after the first, differing from it in its first byte, so the first copy
/// is still the registered one.
fn with_a_second_field(tx: &Transaction, kem: bool) -> Transaction {
    let mut fields = parse(&tx.prefix.extra).expect("the fixture's extra parses");
    let at = fields
        .iter()
        .position(|field| match field {
            TxExtraField::PqcKemCiphertext(_) => kem,
            TxExtraField::PqcLeafEntries(_) => !kem,
            _ => false,
        })
        .expect("the field is there");
    let mut second = fields[at].clone();
    match &mut second {
        TxExtraField::PqcKemCiphertext(blob) | TxExtraField::PqcLeafEntries(blob) => blob[0] ^= 1,
        _ => unreachable!("picked by its tag"),
    }
    fields.insert(at + 1, second);
    let mut tx = tx.clone();
    tx.prefix.extra = serialize(&fields).expect("the extra writes");
    tx
}

/// CEN-J38 (`REGISTERED_EXIT_OUTPUTS.md` REO-D3): a Release passes when
/// its two outputs hash to the record's registered hash, and refuses on
/// J38 when any covered field of either output differs: the output key,
/// the view tag, the amount's tag byte, the encrypted label, either half
/// of the KEM ciphertext, the leaf point. Red edit: drop
/// `pays_registered_outputs` from `judge_release`: every edited release
/// passes.
#[test]
fn j38_a_release_pays_only_the_outputs_its_join_registered() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    let (verdict, coverage) = chain.with_view(|view| {
        let view = PlantedRecord {
            inner: view,
            record: record.clone(),
            scanned: Cell::new(0),
        };
        judged_post(&release, &view)
    });
    assert_eq!(verdict, Ok(()), "the registered release passes");
    assert!(coverage.contains(CenRow::J38));

    // One byte of one covered field of output `at`, for each output.
    let kem_len = shekyl_crypto_pq::kem::X25519_KEM_CT_LEN;
    let kem_entry = shekyl_crypto_pq::kem::HYBRID_KEM_CT_LEN;
    let leaf_entry = shekyl_wire::tx_extra::PQC_LEAF_ENTRY_LEN;
    let mut edited: Vec<(String, Transaction)> = Vec::new();
    for at in 0..2usize {
        let mut key = release.clone();
        key.prefix.outputs[at].key[0] ^= 1;
        edited.push((format!("output {at}'s key"), key));
        let mut tag = release.clone();
        tag.prefix.outputs[at].view_tag ^= 1;
        edited.push((format!("output {at}'s view tag"), tag));
        edited.push((
            format!("output {at}'s amount tag byte"),
            base_edited(&release, |base| base.enc_amounts[at][8] ^= 1),
        ));
        edited.push((
            format!("output {at}'s encrypted label"),
            base_edited(&release, |base| base.enc_labels[at][3] ^= 1),
        ));
        edited.push((
            format!("output {at}'s X25519 ciphertext"),
            extra_edited(&release, true, |blob| blob[at * kem_entry] ^= 1),
        ));
        edited.push((
            format!("output {at}'s ML-KEM ciphertext"),
            extra_edited(&release, true, |blob| blob[at * kem_entry + kem_len] ^= 1),
        ));
        edited.push((
            format!("output {at}'s leaf point"),
            extra_edited(&release, false, |blob| blob[at * leaf_entry] ^= 1),
        ));
    }
    let mut swapped = release.clone();
    swapped.prefix.outputs.swap(0, 1);
    edited.push(("the outputs' keys swapped".to_owned(), swapped));
    for (name, tx) in edited {
        let verdict = chain.with_view(|view| {
            let view = PlantedRecord {
                inner: view,
                record: record.clone(),
                scanned: Cell::new(0),
            };
            judged_post(&tx, &view).0
        });
        assert_eq!(
            verdict,
            Err(InvalidBlock::new(CenRow::J38, POST_VIN)),
            "{name}"
        );
    }
}

/// The amount is free (REO-Q1, REO-Q3): a Release that pays the registered
/// outputs with other commitments, other encrypted amount bytes or another
/// leaf record passes J38. Red edit: cover the commitments or the record
/// in `AmountFreeOutput`.
#[test]
fn j38_the_amount_fields_are_not_registered() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    let leaf_entry = shekyl_wire::tx_extra::PQC_LEAF_ENTRY_LEN;
    for (name, tx) in [
        (
            "another commitment",
            base_edited(&release, |base| base.commitments[0][5] ^= 1),
        ),
        (
            "other encrypted amount bytes",
            base_edited(&release, |base| base.enc_amounts[1][0] ^= 1),
        ),
        (
            "another leaf record",
            extra_edited(&release, false, |blob| blob[leaf_entry + 40] ^= 1),
        ),
    ] {
        let verdict = chain.with_view(|view| {
            let view = PlantedRecord {
                inner: view,
                record: record.clone(),
                scanned: Cell::new(0),
            };
            judged_post(&tx, &view).0
        });
        assert_eq!(verdict, Ok(()), "{name}");
    }
}

/// The hash binds the chain: the release that pays the registered outputs
/// on one network refuses on J38 judged under another. Red edit: hash
/// under a fixed id in `pays_registered_outputs`.
#[test]
fn j38_the_registered_hash_binds_the_network() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    let mut other_id = crate::HARNESS_NETWORK_ID;
    other_id[0] ^= 1;
    let other = shekyl_network::ChainNetwork::for_tests(*crate::HARNESS_NETWORK.name(), other_id);
    let verdict = chain.with_view(|view| {
        let view = PlantedRecord {
            inner: view,
            record,
            scanned: Cell::new(0),
        };
        judged_post_on(&release, &view, other).0
    });
    assert_refused(verdict, CenRow::J38, POST_VIN);
}

/// A release missing a field J38 reads refuses on J38 and does not panic
/// (rule 44): one output, three, no `0x06` or `0x07` field, a short field,
/// an `extra` that does not parse. Red edit: index the outputs in
/// `release_exit_outputs` instead of `get`.
#[test]
fn j38_a_release_missing_a_field_refuses_without_a_panic() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    let mut one = release.clone();
    one.prefix.outputs.pop();
    let mut three = release.clone();
    let extra_output = three.prefix.outputs[0].clone();
    three.prefix.outputs.push(extra_output);
    let mut garbled = release.clone();
    garbled.prefix.extra = vec![0xff];
    let no_kem = {
        let mut tx = release.clone();
        let fields: Vec<TxExtraField> = parse(&tx.prefix.extra)
            .expect("the fixture's extra parses")
            .into_iter()
            .filter(|field| !matches!(field, TxExtraField::PqcKemCiphertext(_)))
            .collect();
        tx.prefix.extra = serialize(&fields).expect("the extra writes");
        tx
    };
    let leaf_entry = shekyl_wire::tx_extra::PQC_LEAF_ENTRY_LEN;
    for (name, tx) in [
        ("one output", one),
        ("three outputs", three),
        ("an extra that does not parse", garbled),
        ("no KEM field", no_kem),
        (
            "one leaf entry",
            extra_edited(&release, false, |blob| blob.truncate(leaf_entry)),
        ),
        (
            "one encrypted label",
            base_edited(&release, |base| {
                base.enc_labels.pop();
            }),
        ),
    ] {
        let verdict = chain.with_view(|view| {
            let view = PlantedRecord {
                inner: view,
                record: record.clone(),
                scanned: Cell::new(0),
            };
            judged_post(&tx, &view).0
        });
        assert_eq!(
            verdict,
            Err(InvalidBlock::new(CenRow::J38, POST_VIN)),
            "{name}"
        );
    }
}

/// CEN-J38's reader refuses a duplicate itself (Rick, 2026-12-26): a release
/// whose first leaf field is the registered one and whose second differs is
/// refused under J38, and so is the same with a second KEM field. The
/// fixture judges the post through `judge_bond_post` alone, so CEN-I19,
/// which refuses a second `0x06` or `0x07` field on the form path, is not
/// run: J38 does not rely on it. Red edit: make `shekyl-wire`'s
/// `release_exit_outputs` take the first field and ignore the rest (its
/// `the_one` returning the first match): both releases then pass.
#[test]
fn j38_a_release_with_a_second_leaf_or_kem_field_refuses_without_i19() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    for (name, kem) in [("a second leaf field", false), ("a second KEM field", true)] {
        let doubled = with_a_second_field(&release, kem);
        let verdict = chain.with_view(|view| {
            let view = PlantedRecord {
                inner: view,
                record: record.clone(),
                scanned: Cell::new(0),
            };
            judged_post(&doubled, &view).0
        });
        assert_eq!(
            verdict,
            Err(InvalidBlock::new(CenRow::J38, POST_VIN)),
            "{name}"
        );
    }
}
