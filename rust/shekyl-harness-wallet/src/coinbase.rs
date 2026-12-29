// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A coinbase as the miner's wallet will scan it: one real output paying
//! a [`Recipient`], composed from the two owners the block template
//! composes from and nothing above them (the crate docs' second-oracle
//! property).
//!
//! The tx secret is a function of the height ([`tx_key`]), so for one
//! recipient at one height the output key, the view tag, the KEM
//! ciphertexts and the leaf entry's point are fixed whatever the amount.
//! The amount moves exactly four fields: the amount itself, the
//! commitment, the encrypted amount, and the leaf entry's record, which
//! binds the amount (`PQ_OUTPUT_KEY_CUSTODY.md` §12.10). [`repay`]
//! re-derives those four and touches nothing else, which is what lets a
//! pricer settle a fixture's coinbase after the fact without rebuilding
//! the block around it.

use shekyl_crypto_pq::output::{construct_output, OutputData};
use shekyl_crypto_pq::output_order::OutputPosition;
use shekyl_crypto_pq::TxKey;
use shekyl_wire::tx_extra::{self, TxExtraField, COINBASE_NONCE_BYTES, CONFORMING_DRAW_COMMITMENT};
use shekyl_wire::{Ct, CtBase, Input, Output, Transaction, TxPrefix};

use crate::Recipient;

/// The coinbase's transaction key for a block at `height`: the height in
/// the low eight bytes under a fixed `0x0A` fill. The fill keeps the value
/// below the group order with a non-zero top, so the scalar is the bytes as
/// written and never zero — no reduction step whose output a reader would
/// have to reason about.
#[must_use]
pub fn tx_key(height: u64) -> TxKey {
    let mut r = [0x0A; 32];
    r[..8].copy_from_slice(&height.to_le_bytes());
    TxKey::seeded(r)
}

/// The output paying `amount` to `recipient` at `height`, as output `0`.
///
/// # Panics
///
/// A recipient whose spend key is not a canonical, torsion-free,
/// non-identity point, or whose ML-KEM key is not 1184 bytes, is not a
/// wallet this crate derived — a harness bug, not an input to handle.
fn output(recipient: &Recipient, tx_key: &TxKey, amount: u64) -> OutputData {
    // R-34: a coinbase's one output sits at position 0, fixed.
    construct_output(
        OutputPosition::for_block_producer(tx_key, 0),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &recipient.spend_public,
            &recipient.x25519_pk,
            &recipient.ml_kem_ek,
            recipient.claim_anchor,
        ),
        amount,
    )
    .expect("a harness-derived recipient is a valid output target")
}

/// A coinbase for a block at `height` paying `amount` to `recipient` in
/// one output, with the given `unlock_time`.
///
/// Shaped as the census asks of a coinbase and as the template builds
/// one: one `Input::Gen(height)` (CEN-F1, F5), one output (F4) whose key
/// and mask are the shared secret's (F9, F10), `Ct::Null` with one
/// committed base (F3), and the grammar's `extra` for one output —
/// `[0x01 r·G, 0x02 nonce(8), 0x0C commitment, 0x06 KEM, 0x07 leaf]` —
/// built by the grammar's one constructor (I19, I20). The nonce is zero and
/// the commitment is the fixtures' conforming one: no rule reads either
/// value. `unlock_time` is the caller's: CEN-F6 says what it must be
/// for a block the validator will pass, and a fixture built to exercise
/// the store at the top of the height range needs the bytes, not the
/// verdict.
///
/// # Panics
///
/// As `output` (the private composer); and the grammar constructor
/// refuses nothing a one-output composition hands it.
#[must_use]
pub fn paying(recipient: &Recipient, height: u64, unlock_time: u64, amount: u64) -> Transaction {
    let tx_key = tx_key(height);
    let od = output(recipient, &tx_key, amount);
    let mut kem_blob =
        Vec::with_capacity(od.kem_ciphertext_x25519.len() + od.kem_ciphertext_ml_kem.len());
    kem_blob.extend_from_slice(&od.kem_ciphertext_x25519);
    kem_blob.extend_from_slice(&od.kem_ciphertext_ml_kem);
    let leaf_blob = od.pqc_leaf.entry_bytes();
    let extra = tx_extra::build_coinbase_extra(
        tx_key.public_bytes(),
        &[0; COINBASE_NONCE_BYTES],
        CONFORMING_DRAW_COMMITMENT,
        1,
        &kem_blob,
        &leaf_blob,
    )
    .expect("the grammar's one layout builds for one output");
    Transaction {
        prefix: TxPrefix {
            unlock_time,
            inputs: vec![Input::Gen(height)],
            outputs: vec![Output {
                amount,
                key: od.output_key,
                view_tag: od.view_tag_prefilter,
            }],
            extra,
        },
        ct: Ct::Null(CtBase {
            enc_amounts: vec![od.enc_amount_wire().to_bytes()],
            enc_labels: vec![od.enc_label_wire().to_bytes()],
            commitments: vec![od.commitment],
        }),
    }
}

/// What a coinbase pays, read back off the transaction: the fields a
/// store records for its one output and a spender later needs. The
/// read-side mirror of [`repay`], which writes the amount-bound half of
/// these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paid {
    /// The height the coinbase claims (`Input::Gen`).
    pub height: u64,
    /// Output `0`'s cleartext amount.
    pub amount: u64,
    /// Output `0`'s one-time key.
    pub key: [u8; 32],
    /// Output `0`'s commitment, from the `Null` ct base.
    pub commitment: [u8; 32],
}

/// Read [`Paid`] off `tx`, or `None` when `tx` is not shaped as a
/// coinbase with a committed output — the same shape test [`repay`]
/// applies before it writes.
pub fn paid(tx: &Transaction) -> Option<Paid> {
    let Some(Input::Gen(height)) = tx.prefix.inputs.first() else {
        return None;
    };
    let first = tx.prefix.outputs.first()?;
    let Ct::Null(base) = &tx.ct else {
        return None;
    };
    Some(Paid {
        height: *height,
        amount: first.amount,
        key: first.key,
        commitment: *base.commitments.first()?,
    })
}

/// Re-pay output `0` of a coinbase built by [`paying`] with `amount`:
/// the amount, the commitment, the encrypted amount and the record half of
/// output `0`'s leaf entry in `extra` are re-derived for the height the
/// coinbase claims; the key, the view tag, the label, the leaf entry's
/// point and the rest of `extra` do not depend on the amount and are left
/// as they stand.
///
/// Returns `false`, having written nothing, when `tx` is not shaped as a
/// coinbase with an output — no `Input::Gen` first, no output, a `Ct`
/// that is not `Null` with a committed base for output `0`, or an `extra`
/// with no leaf entry for output `0`. Such a transaction has nothing this
/// function can price.
pub fn repay(tx: &mut Transaction, recipient: &Recipient, amount: u64) -> bool {
    let Some(Input::Gen(height)) = tx.prefix.inputs.first() else {
        return false;
    };
    let od = output(recipient, &tx_key(*height), amount);
    let Some(extra) = with_first_leaf_entry(&tx.prefix.extra, &od.pqc_leaf.entry_bytes()) else {
        return false;
    };
    let Some(first) = tx.prefix.outputs.first_mut() else {
        return false;
    };
    let Ct::Null(base) = &mut tx.ct else {
        return false;
    };
    let (Some(commitment), Some(enc_amount)) =
        (base.commitments.first_mut(), base.enc_amounts.first_mut())
    else {
        return false;
    };
    first.amount = amount;
    *commitment = od.commitment;
    *enc_amount = od.enc_amount_wire().to_bytes();
    tx.prefix.extra = extra;
    true
}

/// `extra` with output `0`'s leaf entry replaced by `entry`, every other
/// field as it was; `None` when `extra` does not parse or carries no leaf
/// entry for output `0`.
fn with_first_leaf_entry(extra: &[u8], entry: &[u8]) -> Option<Vec<u8>> {
    let mut fields = tx_extra::parse(extra).ok()?;
    let leaf = fields.iter_mut().find_map(|field| match field {
        TxExtraField::PqcLeafEntries(blob) => Some(blob),
        _ => None,
    })?;
    leaf.get_mut(..entry.len())?.copy_from_slice(entry);
    tx_extra::serialize(&fields).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MinerWallet;

    #[test]
    fn repay_moves_exactly_the_four_amount_fields() {
        let who = MinerWallet::harness().recipient();
        let built = paying(who, 7, 67, 500);
        let mut repaid = paying(who, 7, 67, 0);
        assert!(repay(&mut repaid, who, 500));
        assert_eq!(repaid, built);
    }

    #[test]
    fn paid_reads_back_what_paying_wrote() {
        let who = MinerWallet::harness().recipient();
        let tx = paying(who, 11, 71, 42);
        let got = paid(&tx).expect("a coinbase");
        assert_eq!(got.height, 11);
        assert_eq!(got.amount, 42);
        assert_eq!(got.key, tx.prefix.outputs[0].key);
        let Ct::Null(base) = &tx.ct else {
            panic!("coinbase ct is Null")
        };
        assert_eq!(got.commitment, base.commitments[0]);
    }

    #[test]
    fn a_different_amount_moves_only_the_leaf_record_in_extra() {
        use shekyl_crypto_pq::leaf_commitment::PQC_LEAF_POINT_LEN;
        let who = MinerWallet::harness().recipient();
        let a = paying(who, 3, 63, 1);
        let b = paying(who, 3, 63, 2);
        assert_eq!(a.prefix.outputs[0].key, b.prefix.outputs[0].key);
        assert_eq!(a.prefix.outputs[0].view_tag, b.prefix.outputs[0].view_tag);
        let (fa, fb) = (
            tx_extra::parse(&a.prefix.extra).expect("parses"),
            tx_extra::parse(&b.prefix.extra).expect("parses"),
        );
        assert_eq!(fa.len(), fb.len());
        for (x, y) in fa.iter().zip(&fb) {
            match (x, y) {
                (TxExtraField::PqcLeafEntries(x), TxExtraField::PqcLeafEntries(y)) => {
                    assert_eq!(x[..PQC_LEAF_POINT_LEN], y[..PQC_LEAF_POINT_LEN]);
                    assert_ne!(x[PQC_LEAF_POINT_LEN..], y[PQC_LEAF_POINT_LEN..]);
                }
                _ => assert_eq!(x, y),
            }
        }
        assert_ne!(a.ct, b.ct);
    }

    #[test]
    fn repay_declines_what_is_not_a_coinbase() {
        let who = MinerWallet::harness().recipient();
        let mut no_outputs = paying(who, 1, 61, 0);
        no_outputs.prefix.outputs.clear();
        assert!(!repay(&mut no_outputs, who, 9));

        let mut no_leaf = paying(who, 1, 61, 0);
        no_leaf.prefix.extra.clear();
        let cleared = no_leaf.clone();
        assert!(!repay(&mut no_leaf, who, 9));
        assert_eq!(no_leaf, cleared, "a declined repay writes nothing");
    }
}
