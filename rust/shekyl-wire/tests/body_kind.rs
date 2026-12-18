// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One kind per transaction body (`GENESIS_TX_WIRE_FORMAT.md` §2.5).
//!
//! [`Transaction::body_kind`] is the one place that decides whether a body
//! is a coinbase (a sole `gen` input and a `Null` ct) or an FCMP body (no
//! `gen` input and an `Fcmp` ct). `is_coinbase`, the context-free validator
//! and the identity binding all read it, so they cannot disagree on a body
//! the two old predicates split: one read the inputs (`[gen]`), the other
//! the ct (`Null`).
//!
//! Red edit: restore `is_coinbase` as `matches!(inputs, [Input::Gen(_)])`
//! and have `BoundBody::bind` choose its identity rule by it; the
//! `[gen] + Fcmp` body then reads as a coinbase and binds by its own bytes.

use shekyl_types::{BlockHash, KeyImage, TxHash};
use shekyl_wire::{
    BoundBody, Ct, CtBase, Input, Output, SpendOperands, Transaction, TxBodyKind, TxPrefix,
};

fn outputs(n: usize) -> (Vec<Output>, CtBase) {
    let outputs = (0..n)
        .map(|i| Output {
            amount: 0,
            key: [u8::try_from(i).expect("a small fixture") + 1; 32],
            view_tag: 0,
        })
        .collect();
    let base = CtBase {
        enc_amounts: vec![[0u8; 9]; n],
        enc_labels: vec![[0u8; 9]; n],
        commitments: vec![[2u8; 32]; n],
    };
    (outputs, base)
}

fn null_ct() -> Ct {
    Ct::Null(outputs(1).1)
}

fn fcmp_ct() -> Ct {
    Ct::Fcmp {
        fee: 0,
        reference_block: BlockHash::NULL,
        base: outputs(1).1,
        pqc_auths: vec![],
        prunable: None,
    }
}

fn body(inputs: Vec<Input>, ct: Ct) -> Transaction {
    Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs,
            outputs: outputs(1).0,
            extra: vec![],
        },
        ct,
    }
}

fn spend_input() -> Input {
    Input::fcmp_spend(KeyImage::from_bytes([0x42u8; 32]))
}

/// The operands a node holding the whole body serves beside it.
fn served(tx: &Transaction) -> SpendOperands {
    let parts = tx.txid_parts();
    SpendOperands {
        prunable_hash: parts.prunable_hash,
        pqc_auth_hash: parts.pqc_auth_hash,
        archival_len: parts.archival_len,
    }
}

/// The identity those operands name for this body. A coinbase's is its
/// own hash whatever is served; a spend's mixes them.
fn named(tx: &Transaction) -> TxHash {
    let operands = served(tx);
    tx.hash_with_supplied_components(
        operands.pqc_auth_hash,
        operands.prunable_hash,
        operands.archival_len,
    )
}

/// Bind `tx` to the identity a node serving it would name.
fn bind_as_served(tx: &Transaction) -> std::io::Result<BoundBody> {
    BoundBody::bind(tx.clone(), named(tx), served(tx))
}

#[test]
fn a_coinbase_and_a_spend_each_have_one_kind() {
    let coinbase = body(vec![Input::Gen(7)], null_ct());
    assert_eq!(coinbase.body_kind().ok(), Some(TxBodyKind::Coinbase));
    assert!(coinbase.is_coinbase());
    let bound = bind_as_served(&coinbase).expect("a coinbase binds by its own bytes");
    assert_eq!(bound.kind(), TxBodyKind::Coinbase);
    assert_eq!(bound.txid(), coinbase.hash());
    assert!(
        bound.into_listed().is_err(),
        "a coinbase is not a listed transaction"
    );

    let spend = body(vec![spend_input()], fcmp_ct());
    assert_eq!(spend.body_kind().ok(), Some(TxBodyKind::Fcmp));
    assert!(!spend.is_coinbase());
    let bound = bind_as_served(&spend).expect("a spend binds by its operands");
    assert_eq!(bound.kind(), TxBodyKind::Fcmp);
    let listed = bound
        .into_listed()
        .expect("a spend is a listed transaction");
    assert_eq!(listed.txid(), named(&spend));
}

/// Every shape the two old predicates split is no kind: `is_coinbase`
/// says no, the validator refuses it, and it binds to no identity. The
/// validator may refuse on a check it runs first (the `[gen] + Fcmp`
/// fixture carries no per-output key material); the §2.5 words are pinned
/// on `body_kind`, which the validator reads.
#[test]
fn a_mixed_shape_is_no_kind_and_binds_to_nothing() {
    let shapes: [(&str, Transaction, &str); 4] = [
        (
            "[gen] + Fcmp",
            body(vec![Input::Gen(7)], fcmp_ct()),
            "coinbase must carry a Null ct",
        ),
        (
            "[key] + Null",
            body(vec![spend_input()], null_ct()),
            "Null ct is coinbase-only",
        ),
        (
            "[gen, key] + Fcmp",
            body(vec![Input::Gen(7), spend_input()], fcmp_ct()),
            "gen input must be the sole input",
        ),
        (
            "[gen, gen] + Null",
            body(vec![Input::Gen(7), Input::Gen(8)], null_ct()),
            "gen input must be the sole input",
        ),
    ];
    for (shape, tx, words) in shapes {
        let refused = tx.body_kind().expect_err(shape);
        assert!(
            refused.to_string().contains(words),
            "{shape}: refused as {refused}"
        );
        assert!(!tx.is_coinbase(), "{shape}: not a coinbase");
        assert!(
            tx.validate_context_free_pruned().is_err(),
            "{shape}: the validator refuses it"
        );
        assert!(
            bind_as_served(&tx).is_err(),
            "{shape}: binds to no identity"
        );
        let mut other = tx.hash().to_bytes();
        other[0] ^= 0x01;
        assert!(
            BoundBody::bind(tx.clone(), TxHash::from_bytes(other), served(&tx)).is_err(),
            "{shape}: binds to no other identity either"
        );
    }
}
