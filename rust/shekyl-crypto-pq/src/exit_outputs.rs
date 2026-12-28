// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The release's registered exit outputs (`STAKING_SERVICE.md` STS-Q12, §7).
//!
//! A persona's bond post registers one 32-byte hash, [`ExitOutputsHash`] (the
//! word is `shekyl-types`', so the record and the post can carry it), and
//! the release that returns the bond must carry two outputs that hash to it.
//! The wallet computes the hash ahead, from the slot's exit keys and the
//! release's transaction key ([`release_outputs_ahead`]); a verifier computes
//! it from the release on the wire. Both call [`exit_outputs_hash`], over
//! public bytes.
//!
//! # What is covered
//!
//! Every part of an output that does not depend on its amount
//! ([`AmountFreeOutput`]): the output key, the view tag, the encrypted
//! amount's tag byte, the encrypted label, the KEM ciphertext and the leaf
//! point `CM` of the `0x07` PQC leaf entry. The amount is free, because the
//! fee and the slashes that set it are not known when the bond is posted, so
//! the commitment and the eight encrypted amount bytes are not covered, and
//! neither is the entry's 32-byte record, which is to bind the amount
//! (`REGISTERED_EXIT_OUTPUTS.md` REO-Q3, `PQ_OUTPUT_KEY_CUSTODY.md` OKC-F6).
//!
//! The output keys alone would not do. Spending an output takes a signature
//! under the key its leaf point commits to, and consensus admits a leaf at
//! creation without comparing it with the output key. A release that kept
//! the registered keys and published another leaf would return the bond to
//! outputs the exit keys cannot spend.
//!
//! # What this does not do
//!
//! It does not bind the amount-dependent fields: a release whose commitment
//! or encrypted amount is wrong is refused by the recipient's scan, and one
//! whose leaf record is wrong spends today and fails a later claim. And the
//! holder of the release's transaction key can derive each output's
//! per-output PQC key, as any sender can; what keeps a sender from spending
//! is the recipient's spend key.

use shekyl_network::envelope::IdDomain;
use shekyl_network::NetworkId;
use shekyl_types::ExitOutputsHash;

use crate::archival_p::ExitDestination;
use crate::kem::{ML_KEM_768_CT_LEN, X25519_KEM_CT_LEN};
use crate::label::sentinel_plaintext;
use crate::leaf_commitment::PQC_LEAF_POINT_LEN;
use crate::output::{solo_output_ahead, AmountIndependent, OutputData, SoloOutputAhead};
use crate::tx_key::TxKey;
use crate::CryptoError;

/// The number of outputs a release carries (`CEN-H21`).
pub const RELEASE_OUTPUTS: usize = 2;

/// A compressed Edwards output key.
const OUTPUT_KEY_LEN: usize = 32;

/// The view tag, one byte on the wire.
const VIEW_TAG_LEN: usize = 1;

/// The amount-tag byte of the encrypted amount. The eight ciphertext bytes
/// take the amount and are not covered.
const AMOUNT_TAG_LEN: usize = 1;

/// An encrypted label: eight ciphertext bytes and one tag byte.
const LABEL_CIPHERTEXT_LEN: usize = 8;
const LABEL_TAG_LEN: usize = 1;
const ENC_LABEL_LEN: usize = LABEL_CIPHERTEXT_LEN + LABEL_TAG_LEN;

/// The length of [`AmountFreeOutput::encode`].
pub const AMOUNT_FREE_OUTPUT_LEN: usize = OUTPUT_KEY_LEN
    + VIEW_TAG_LEN
    + AMOUNT_TAG_LEN
    + ENC_LABEL_LEN
    + X25519_KEM_CT_LEN
    + ML_KEM_768_CT_LEN
    + PQC_LEAF_POINT_LEN;

const _: () = assert!(VIEW_TAG_LEN == 1 && AMOUNT_TAG_LEN == 1);

/// The frame of [`ExitOutputsHash`]: `frame(this domain, network_id,
/// [output at position 0, output at position 1])`, each field one output's
/// [`AmountFreeOutput::encode`]. Consensus checks it at a release, so it
/// binds the chain's network id (registry row
/// `shekyl/release-exit-outputs-v1`, binding `id`).
pub const RELEASE_EXIT_OUTPUTS: IdDomain<RELEASE_OUTPUTS> =
    IdDomain::new(b"shekyl/release-exit-outputs-v1");

/// The public parts of one output that do not depend on its amount, as the
/// wire carries them. Every field is public data: a wallet fills it from the
/// output it built ahead, a verifier from the transaction it reads.
#[derive(Clone, PartialEq, Eq)]
pub struct AmountFreeOutput {
    /// The one-time output key.
    pub key: [u8; OUTPUT_KEY_LEN],
    /// The view tag.
    pub view_tag: u8,
    /// The tag byte of the encrypted amount (byte 8 of the wire field). It
    /// is derived from the output's shared secret, not from the amount.
    pub amount_tag: u8,
    /// The encrypted label, ciphertext and tag.
    pub enc_label: [u8; ENC_LABEL_LEN],
    /// The KEM ciphertext's X25519 half.
    pub kem_x25519: [u8; X25519_KEM_CT_LEN],
    /// The KEM ciphertext's ML-KEM-768 half.
    pub kem_ml_kem: [u8; ML_KEM_768_CT_LEN],
    /// The leaf point `CM`, the first 32 bytes of the `0x07` PQC leaf entry.
    /// The entry's record is not covered.
    pub pqc_leaf_point: [u8; PQC_LEAF_POINT_LEN],
}

impl AmountFreeOutput {
    /// The fields, concatenated in declaration order. Every field has a
    /// fixed width, so the encoding has one reading.
    #[must_use]
    pub fn encode(&self) -> [u8; AMOUNT_FREE_OUTPUT_LEN] {
        let mut out = [0u8; AMOUNT_FREE_OUTPUT_LEN];
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            out[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        put(&self.key);
        put(&[self.view_tag]);
        put(&[self.amount_tag]);
        put(&self.enc_label);
        put(&self.kem_x25519);
        put(&self.kem_ml_kem);
        put(&self.pqc_leaf_point);
        debug_assert_eq!(at, AMOUNT_FREE_OUTPUT_LEN);
        out
    }

    /// The owned record from an output's amount-independent bytes. The one
    /// assembly: ahead of the amount ([`Self::from_ahead`]) and after it
    /// ([`Self::from_output`]) both come through here.
    fn from_parts(parts: &AmountIndependent<'_>) -> Self {
        Self {
            key: *parts.output_key,
            view_tag: parts.view_tag,
            amount_tag: parts.amount_tag,
            enc_label: parts.enc_label.to_bytes(),
            kem_x25519: *parts.kem_x25519,
            kem_ml_kem: parts
                .kem_ml_kem
                .try_into()
                .expect("an ML-KEM-768 encapsulation is ML_KEM_768_CT_LEN bytes"),
            pqc_leaf_point: *parts.pqc_leaf_point,
        }
    }

    /// The record for an output built ahead of its amount.
    pub(crate) fn from_ahead(ahead: &SoloOutputAhead) -> Self {
        Self::from_parts(&ahead.amount_independent())
    }

    /// The record for an output whose amount is already set. The covered
    /// bytes do not read that amount.
    #[must_use]
    pub fn from_output(output: &OutputData) -> Self {
        Self::from_parts(&output.amount_independent())
    }
}

impl std::fmt::Debug for AmountFreeOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AmountFreeOutput")
            .field("key", &self.key)
            .field("view_tag", &self.view_tag)
            .finish_non_exhaustive()
    }
}

/// The hash of a release's two outputs, in the order the transaction carries
/// them. The one function: the wallet hashes what it built ahead, a verifier
/// what the release carries, and a release is the registered one when the
/// two are equal. It reads public bytes only.
#[must_use]
pub fn exit_outputs_hash(
    network: &NetworkId,
    outputs: &[AmountFreeOutput; RELEASE_OUTPUTS],
) -> ExitOutputsHash {
    let [first, second] = outputs;
    ExitOutputsHash::from_bytes(
        RELEASE_EXIT_OUTPUTS
            .frame(network, [&first.encode(), &second.encode()])
            .into_bytes(),
    )
}

/// The release's two outputs before their amounts, in the order `tx_key`
/// places them, both paying `exit`.
///
/// This runs the output constructor's own amount-free part, so a release
/// built later from the same key to the same destination carries these
/// fields whatever it pays. Both outputs have one recipient, so the order
/// the key draws places them at positions 0 and 1 either way; they are
/// placed through [`TxKey::place`] all the same, as the builder places them.
///
/// # Errors
///
/// As [`crate::output::construct_output`]: a destination whose keys do not
/// parse, or an output key outside the prime-order subgroup.
pub fn release_outputs_ahead(
    tx_key: &TxKey,
    exit: &ExitDestination,
) -> Result<[AmountFreeOutput; RELEASE_OUTPUTS], CryptoError> {
    let label = sentinel_plaintext();
    let mut placed = tx_key.place(vec![(); RELEASE_OUTPUTS]).into_iter();
    let mut next = || -> Result<AmountFreeOutput, CryptoError> {
        let (position, ()) = placed
            .next()
            .expect("a placement holds every output it was given");
        Ok(AmountFreeOutput::from_ahead(&solo_output_ahead(
            position,
            exit.x25519_pk(),
            exit.ml_kem_ek(),
            exit.spend_pk().as_canonical_bytes(),
            exit.anchor(),
            &label,
        )?))
    };
    Ok([next()?, next()?])
}

#[cfg(test)]
#[path = "exit_outputs_tests.rs"]
mod tests;
