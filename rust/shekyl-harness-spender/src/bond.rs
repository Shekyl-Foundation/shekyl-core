// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A bond post riding a spend. The spender lists it as the transaction's
//! `Input::BondPost`, balances the cleartext term on the side the kind
//! fixes, and has it sign the bond slot (the last `pqc_auths` entry) over
//! the same phase-1 payload hash the spend's inputs sign.
//!
//! The persona that builds the post — the vin constructors, the keys, the
//! holdings — lives with the ingest's archival driver; what the spender
//! needs is only the input, the term, and the signer, which is this type.

use shekyl_crypto_pq::archival_p::PersonaCustodyKeys;
use shekyl_crypto_pq::signature::{HybridSecretKey, SCHEME_DOMAIN_PQC_AUTH_TX};
use shekyl_harness_wallet::Recipient;
use shekyl_tx_builder::{InputTerm, OutputTerm};
use shekyl_types::SigningPayloadHash;
use shekyl_wire::Input;

use crate::draw::MlDsaDraw;

/// A bond post riding a spend: the prefix input, the cleartext term on the
/// side the kind fixes, and the key that signs the bond `pqc_auths` slot.
///
/// The term is two `Option`s, not one signed amount, for the reason the
/// production assembler gives: swapping the sides balances a different
/// transaction than the one being built.
pub struct PostedBond<'a> {
    /// The `Input::BondPost` as it goes on the wire.
    pub input: Input,
    /// A debit — released collateral entering as a **source** (Release).
    pub debit: Option<InputTerm>,
    /// A credit — the bond leaving as a **sink** (JoinMarket).
    pub credit: Option<OutputTerm>,
    /// The public key occupying the bond slot (the last `pqc_auths` entry).
    pub slot_pk: Vec<u8>,
    /// The key that signs the slot: the identity key for a credit,
    /// `bond_spend_sk` for a debit.
    slot_sk: &'a HybridSecretKey,
    /// Where the slot signature's ML-DSA randomness comes from: the OS, or
    /// the persona's signing seed (`seeded-rng`).
    draw: MlDsaDraw,
    /// A release's outputs: built under the slot's release key, both to its
    /// exit keys, so they are the outputs the join registered (CEN-J38).
    /// `None` on every other post.
    pub(crate) release_outputs: Option<ReleaseOutputs<'a>>,
}

/// What a release's two outputs are built under and paid to
/// (`REGISTERED_EXIT_OUTPUTS.md` REO-D4).
pub(crate) struct ReleaseOutputs<'a> {
    /// The slot's custody half: the release key and the exit destination.
    pub(crate) custody: &'a PersonaCustodyKeys,
    /// The custody half's exit destination, as a recipient.
    pub(crate) exit: Recipient,
}

impl<'a> PostedBond<'a> {
    /// A post whose slot `slot_sk` signs. `slot_pk` is the public half the
    /// vin carries — the identity key for a join or a reinstate, the bond
    /// spend key for a release; the caller pairs them, as the production
    /// assembler does.
    #[must_use]
    pub fn signed_by(
        input: Input,
        debit: Option<InputTerm>,
        credit: Option<OutputTerm>,
        slot_pk: Vec<u8>,
        slot_sk: &'a HybridSecretKey,
    ) -> Self {
        Self {
            input,
            debit,
            credit,
            slot_pk,
            slot_sk,
            draw: MlDsaDraw::default(),
            release_outputs: None,
        }
    }

    /// This post is a release whose outputs are built under `seed`'s key and
    /// paid to `exit`, the slot's exit keys.
    pub(crate) fn paying_exit(mut self, custody: &'a PersonaCustodyKeys) -> Self {
        let exit = Recipient::exit(custody.exit_destination());
        self.release_outputs = Some(ReleaseOutputs { custody, exit });
        self
    }

    /// This post's slot signs with `draw`'s randomness (the persona's).
    pub(crate) fn drawing(mut self, draw: &MlDsaDraw) -> Self {
        self.draw = draw.clone();
        self
    }

    /// The bond slot's signature over its phase-1 payload hash — the
    /// production assembler's `sign_bond_slot`, with ML-DSA's randomness
    /// from the OS or, for a seeded persona, its signing seed.
    #[must_use]
    pub fn sign_slot(&self, payload: &SigningPayloadHash) -> Vec<u8> {
        self.draw
            .sign(self.slot_sk, SCHEME_DOMAIN_PQC_AUTH_TX, payload.as_bytes())
    }
}
