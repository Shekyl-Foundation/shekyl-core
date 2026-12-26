// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A release's two outputs as the registered hash reads them
//! (`REGISTERED_EXIT_OUTPUTS.md` REO-D3).
//!
//! The hash is `shekyl-crypto-pq`'s
//! ([`exit_outputs_hash`](shekyl_crypto_pq::exit_outputs::exit_outputs_hash)),
//! over each output's [`AmountFreeOutput`]. The wallet fills those from
//! the outputs it built ahead; this module fills them from a transaction
//! on the wire, for consensus (CEN-J38) and for any reader that checks a
//! release against its record. One reader, so the rule and the wallet's
//! check cannot read different bytes.
//!
//! The bytes are untrusted (rule 44): every field is taken by position
//! with a checked read, and a transaction that lacks any of them yields
//! `None`, never a panic. A second KEM or leaf field is `None` too. CEN-H21
//! and CEN-I19 already hold a release's shape before the rule runs; this
//! does not rely on them.

use shekyl_crypto_pq::exit_outputs::{AmountFreeOutput, RELEASE_OUTPUTS};
use shekyl_crypto_pq::leaf_commitment::PQC_LEAF_POINT_LEN;

use crate::transaction::{Ct, CtBase, Transaction, CT_ENC_FIELD_LEN};
use crate::tx_extra::{
    parse, pqc_kem_per_output, pqc_leaf_entries_per_output, KemCiphertext, TxExtraField,
};

/// The encrypted amount's tag byte: the last of its nine. It comes from the
/// output's shared secret, not the amount, so the hash covers it.
const AMOUNT_TAG_AT: usize = CT_ENC_FIELD_LEN - 1;

/// The two outputs of `tx`, in the order it carries them, as the registered
/// hash reads them. `None` when `tx` does not carry exactly
/// [`RELEASE_OUTPUTS`] outputs, is not an FCMP++ transaction, carries no or
/// more than one KEM field or leaf field in its extra, or lacks any output's
/// encrypted amount, encrypted label, KEM ciphertext or leaf entry.
#[must_use]
pub fn release_exit_outputs(tx: &Transaction) -> Option<[AmountFreeOutput; RELEASE_OUTPUTS]> {
    if tx.prefix.outputs.len() != RELEASE_OUTPUTS {
        return None;
    }
    let Ct::Fcmp { base, .. } = &tx.ct else {
        return None;
    };
    let fields = parse(&tx.prefix.extra).ok()?;
    let kems = pqc_kem_per_output(the_one(&fields, |field| match field {
        TxExtraField::PqcKemCiphertext(blob) => Some(blob),
        _ => None,
    })?)
    .ok()?;
    let leaves = pqc_leaf_entries_per_output(the_one(&fields, |field| match field {
        TxExtraField::PqcLeafEntries(blob) => Some(blob),
        _ => None,
    })?)
    .ok()?;
    let one = |at: usize| output_at(tx, base, &kems, &leaves, at);
    Some([one(0)?, one(1)?])
}

/// The one field `pick` selects from `fields`: `None` when there is none, and
/// `None` when there are two or more. A release that carries a second KEM or
/// leaf field has no one set of outputs to read, and which copy another
/// reader would take is not this reader's to guess; CEN-I19 refuses the
/// duplicate too, and this does not rely on it.
fn the_one<'f, T: ?Sized>(
    fields: &'f [TxExtraField],
    pick: impl Fn(&'f TxExtraField) -> Option<&'f T>,
) -> Option<&'f T> {
    let mut picked = fields.iter().filter_map(pick);
    let one = picked.next()?;
    picked.next().is_none().then_some(one)
}

/// Output `at`'s amount-free fields, or `None` when any is missing.
fn output_at(
    tx: &Transaction,
    base: &CtBase,
    kems: &[KemCiphertext],
    leaves: &[[u8; crate::tx_extra::PQC_LEAF_ENTRY_LEN]],
    at: usize,
) -> Option<AmountFreeOutput> {
    let output = tx.prefix.outputs.get(at)?;
    let kem = kems.get(at)?;
    let (pqc_leaf_point, _record) = leaves.get(at)?.split_first_chunk::<PQC_LEAF_POINT_LEN>()?;
    Some(AmountFreeOutput {
        key: output.key,
        view_tag: output.view_tag,
        amount_tag: *base.enc_amounts.get(at)?.get(AMOUNT_TAG_AT)?,
        enc_label: *base.enc_labels.get(at)?,
        kem_x25519: kem.x25519,
        kem_ml_kem: kem.ml_kem,
        pqc_leaf_point: *pqc_leaf_point,
    })
}
