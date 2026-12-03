// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a parsed transaction holds in memory against the bytes its source
//! is charged for it (`POOL_OWNER_ROUND.md` §5g).

use std::mem::size_of;

use shekyl_chain_rules::harness::fixture;
use shekyl_mempool::owner::PARSED_HELD_PER_CHARGED_BYTE;
use shekyl_types::archival::MAX_HOLDINGS_SHARDS;
use shekyl_types::archival::RECEIPT_SIGN_PK_LEN;
use shekyl_wire::transaction::{
    BondPost, BondPostKind, BpPlus, Ct, CtBase, Holdings, Input, Output, PqcAuth, Prunable,
    TxPrefix, MAX_FCMP_INPUTS, MAX_OUTPUTS,
};
use shekyl_wire::Transaction;

use super::parse;

fn vec_heap<T>(v: &Vec<T>) -> usize {
    v.capacity() * size_of::<T>()
}

/// Every byte `tx` holds: its own size and every allocation it owns, by
/// capacity. Each type is taken apart field by field, so a field added
/// later fails to compile here until it is counted.
fn held(tx: &Transaction) -> usize {
    let Transaction { prefix, ct } = tx;
    let TxPrefix {
        unlock_time: _,
        inputs,
        outputs,
        extra,
    } = prefix;
    size_of::<Transaction>()
        + vec_heap(inputs)
        + inputs.iter().map(input_heap).sum::<usize>()
        + vec_heap(outputs)
        + outputs
            .iter()
            .map(
                |Output {
                     amount: _,
                     key: _,
                     view_tag: _,
                 }| 0,
            )
            .sum::<usize>()
        + vec_heap(extra)
        + ct_heap(ct)
}

fn input_heap(input: &Input) -> usize {
    match input {
        Input::Gen(_) => 0,
        Input::ToKey {
            amount: _,
            key_offsets,
            key_image: _,
        } => vec_heap(key_offsets),
        Input::BondPost(post) => {
            let BondPost {
                hybrid_public_key,
                p_canonical_id: _,
                kind,
                holdings,
                bonded_total_atomic: _,
                bond_credit: _,
                bond_debit: _,
            } = post.as_ref();
            size_of::<BondPost>()
                + vec_heap(hybrid_public_key)
                + match kind {
                    BondPostKind::JoinMarket {
                        bond_spend_pk,
                        receipt_sign_pk: _,
                        endpoint: _,
                    } => vec_heap(bond_spend_pk) + RECEIPT_SIGN_PK_LEN,
                    BondPostKind::Other(_) => 0,
                }
                + match holdings {
                    Holdings::ShardSetCompact(ids) => vec_heap(ids),
                    Holdings::CompleteTree => 0,
                }
        }
        Input::ArchivalRewardEmission { canonical_bytes } => vec_heap(canonical_bytes),
    }
}

fn base_heap(base: &CtBase) -> usize {
    let CtBase {
        enc_amounts,
        enc_labels,
        commitments,
    } = base;
    vec_heap(enc_amounts) + vec_heap(enc_labels) + vec_heap(commitments)
}

fn ct_heap(ct: &Ct) -> usize {
    match ct {
        Ct::Null(base) => base_heap(base),
        Ct::Fcmp {
            fee: _,
            reference_block: _,
            base,
            pqc_auths,
            prunable,
        } => {
            base_heap(base)
                + vec_heap(pqc_auths)
                + pqc_auths
                    .iter()
                    .map(
                        |PqcAuth {
                             auth_version: _,
                             scheme_id: _,
                             flags: _,
                             hybrid_public_key,
                             hybrid_signature,
                         }| {
                            vec_heap(hybrid_public_key) + vec_heap(hybrid_signature)
                        },
                    )
                    .sum::<usize>()
                + prunable.as_ref().map_or(0, prunable_heap)
        }
    }
}

fn prunable_heap(prunable: &Prunable) -> usize {
    let Prunable {
        bulletproofs,
        tree_depth: _,
        fcmp_proof,
        pseudo_outs,
    } = prunable;
    vec_heap(bulletproofs)
        + bulletproofs
            .iter()
            .map(
                |BpPlus {
                     a: _,
                     a1: _,
                     b: _,
                     r1: _,
                     s1: _,
                     d1: _,
                     l,
                     r,
                 }| vec_heap(l) + vec_heap(r),
            )
            .sum::<usize>()
        + vec_heap(fcmp_proof)
        + vec_heap(pseudo_outs)
}

/// A spend of `inputs` inputs and `outputs` outputs that the door's parse
/// takes: the harness fixture's spend, with its input, its PQC
/// authorisation and its pseudo-out repeated under distinct, descending
/// key images. Parse checks counts, layouts and canonical lengths, not
/// signatures, so a shape no wallet would sign still reaches the lane.
fn spend_shape(inputs: usize, outputs: usize) -> Transaction {
    let mut tx = fixture::spend([7; 32], outputs);
    tx.prefix.inputs = (0..inputs)
        .map(|index| {
            let mut key_image = [0u8; 32];
            key_image[..8]
                .copy_from_slice(&(u64::MAX - u64::try_from(index).expect("fits")).to_be_bytes());
            Input::ToKey {
                amount: 0,
                key_offsets: Vec::new(),
                key_image,
            }
        })
        .collect();
    let Ct::Fcmp {
        pqc_auths,
        prunable: Some(prunable),
        ..
    } = &mut tx.ct
    else {
        panic!("the fixture spend carries its proofs");
    };
    *pqc_auths = (0..inputs).map(|_| fixture::pqc_auth_filler()).collect();
    let pseudo_out = prunable.pseudo_outs[0];
    prunable.pseudo_outs = vec![pseudo_out; inputs];
    tx
}

/// A bond post carrying `shards` shard ids under the fixture persona's
/// canonical key: the one input whose list costs more parsed than on the
/// wire (a shard id is a varint of one or two bytes for small ids, eight
/// bytes parsed).
fn bond_post_shape(shards: u64) -> Transaction {
    let who = fixture::persona([0xa1; 32]);
    fixture::balanced_bond_post(
        [7; 32],
        BondPost {
            hybrid_public_key: who.identity,
            p_canonical_id: who.id,
            kind: BondPostKind::Other(0),
            holdings: Holdings::ShardSetCompact((0..shards).collect()),
            bonded_total_atomic: 0,
            bond_credit: 0,
            bond_debit: 0,
        },
    )
}

/// Parse `tx`'s bytes as the door does, and the bytes' length.
fn at_the_door(tx: &Transaction) -> (Transaction, usize) {
    let bytes = tx.serialize();
    let parsed =
        parse(&bytes).unwrap_or_else(|| panic!("the door parses a {}-byte shape", bytes.len()));
    (parsed, bytes.len())
}

/// An emission claim spend: the fixture's balanced emission over a vin
/// claiming one epoch, for the emission input's arm of the walk.
fn emission_shape() -> Transaction {
    let Input::ArchivalRewardEmission { canonical_bytes } = fixture::emission_vin(0x23, &[1])
    else {
        panic!("the fixture's emission vin is an emission input");
    };
    fixture::balanced_emission([7; 32], canonical_bytes, 5)
}

/// What a parsed transaction holds against its charge (Rick, 2026-12-01;
/// `POOL_OWNER_ROUND.md` §5g): every shape the door's parse admits, each
/// read from its bytes as the door reads it, holds at most
/// `PARSED_HELD_PER_CHARGED_BYTE` times those bytes. The shapes are every
/// spend from one input to the input cap by two outputs to the output cap,
/// a bond post at every holdings count up to the cap, and an emission claim.
/// The subject exists: the worst is the bond post at the holdings cap, more
/// than twice its bytes. Red edit: read a bond post's holdings by pushes, without the
/// exact capacity; a post past 2,048 ids holds 3.3 times its bytes.
#[test]
fn every_shape_the_door_admits_holds_at_most_its_bound_per_charged_byte() {
    let mut worst = (0, 1, String::new());
    let mut judge = |label: String, tx: Transaction| {
        let (parsed, len) = at_the_door(&tx);
        let held = held(&parsed);
        assert!(
            held <= PARSED_HELD_PER_CHARGED_BYTE * len,
            "{label}: {len} bytes hold {held}, past {PARSED_HELD_PER_CHARGED_BYTE} times"
        );
        // held / len against worst.0 / worst.1, without dividing.
        if held * worst.1 > worst.0 * len {
            worst = (held, len, label);
        }
    };
    for inputs in 1..=MAX_FCMP_INPUTS {
        for outputs in 2..=MAX_OUTPUTS {
            judge(
                format!("a spend of {inputs} by {outputs}"),
                spend_shape(inputs, outputs),
            );
        }
    }
    for shards in 0..=u64::try_from(MAX_HOLDINGS_SHARDS).expect("fits") {
        judge(
            format!("a bond post holding {shards} shards"),
            bond_post_shape(shards),
        );
    }
    judge("an emission claim".to_owned(), emission_shape());
    let (held, len, label) = worst;
    assert!(
        label.ends_with(&format!("holding {MAX_HOLDINGS_SHARDS} shards")) && held > 2 * len,
        "the worst shape is the bond post at the holdings cap, more than twice its bytes: \
         {label}, {len} bytes hold {held}"
    );
}
