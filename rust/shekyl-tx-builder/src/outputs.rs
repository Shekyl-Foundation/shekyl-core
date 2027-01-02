// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A spend's outputs and the `tx_extra` that carries them: the one builder
//! every spend path uses (the transfer, the drain, the bond post and the
//! emission claim in the wallet, and the multisig spend).
//!
//! Output construction is deterministic given the transaction key: the
//! key, the payee and the output's index fix its one-time key, its KEM
//! ciphertexts, its commitment mask and its encrypted fields (the
//! deterministic encapsulation, `PQC_MULTISIG.md` §7.3). A wallet spend and
//! a persona's bond post, claim and drain call [`BuiltSpend::hedged`]: one
//! recipient list is framed into the spend's intent and built, under the
//! signer's hedge key. A multisig spend and a persona's release call
//! [`BuiltSpend::build`] with a key they already hold. The coinbase
//! template draws its own key and does not use this builder. A group's
//! transaction is built by the same code as a solo one.
//!
//! **Order (R-24).** A caller hands [`BuiltSpend::build`] its recipients
//! and never a position: the builder places recipient `i` at position
//! `π(i)`, the order the transaction key derives
//! ([`TxKey::output_order`]), and builds the output at position `p` with
//! derivation index `p`. Nothing else in this crate builds an output, so
//! no wallet-built transaction says by its layout which output is the
//! change. A caller that needs one recipient's output asks for it by
//! recipient ([`BuiltSpend::output_for`]).
//!
//! ```compile_fail,E0603
//! use shekyl_crypto_pq::TxKey;
//! use shekyl_tx_builder::outputs::{build_output, BuiltOutput, Payee};
//!
//! // An output at a position of the caller's choosing.
//! fn place(key: &TxKey, payee: Payee<'_>) -> BuiltOutput {
//!     build_output(key, payee, 1, 0).unwrap()
//! }
//! ```
//!
//! `tx_extra` carries the transaction public key, every output's hybrid
//! KEM ciphertext in one `0x06` field, every output's `0x07` leaf entry,
//! and, when an output pays a group, the `0x0D` member entries (CEN-I19),
//! written by the wire crate's own codec.

use std::borrow::Cow;

use shekyl_address::multisig_address::MultisigAddressPayload;
use shekyl_address::ShekylAddress;
use shekyl_crypto_pq::claim_key::ClaimAnchor;
use shekyl_crypto_pq::multisig_output::{construct_multisig_output, MultisigOutputData};
use shekyl_crypto_pq::output::construct_output_with_label_plaintext;
use shekyl_crypto_pq::output_mask::OutputMask;
use shekyl_crypto_pq::output_order::{OutputOrder, OutputPosition};
use shekyl_crypto_pq::recipient::SoloRecipient;
use shekyl_crypto_pq::tx_key::RandomnessUnavailable;
use shekyl_crypto_pq::tx_seed_hedge::{IntentOutput, SpendIntent, TxSeedHedgeKey};
use shekyl_crypto_pq::{CryptoError, TxKey};
use shekyl_network::NetworkId;
use shekyl_units::AtomicUnits;
use shekyl_wire::tx_extra::{self, KemCiphertext, MultisigEntry, TxExtraField};
use shekyl_wire::{CtBase, Output};

use crate::types::OutputInfo;
use crate::wire::committed_base;
use crate::{TxBuilderError, MAX_OUTPUTS};
use shekyl_wire::transaction::MIN_NON_COINBASE_OUTPUTS;

/// Who an output pays.
#[derive(Clone, Copy)]
pub enum Payee<'a> {
    /// A single signer. Built by [`Payee::solo`] or [`RecipientKeys::payee`],
    /// so the spend point, the Montgomery image, the encapsulation key and
    /// the claim anchor arrive as one [`SoloRecipient`].
    Single {
        /// Who the output pays.
        recipient: SoloRecipient<'a>,
        /// The 8-byte block the output's label encrypts: a payment
        /// request's echo, or the sentinel.
        label_plaintext: &'a [u8; 8],
    },
    /// A multisig group, on the chain whose id is `network` (its members'
    /// key hashes bind it).
    Group {
        /// The group's address.
        address: &'a MultisigAddressPayload,
        /// The chain's network id.
        network: &'a NetworkId,
    },
}

/// A single-signer recipient's keys as its output is built to them.
///
/// An address carries its **Edwards** view key. [`SoloRecipient::of_edwards`]
/// maps it once; this type holds the mapped keys so a [`Payee`] can borrow
/// them. Passing the Edwards bytes straight through would encapsulate to a
/// wrong point: the daemon still accepts the transaction (the sender's own
/// proofs re-derive consistently), but the recipient's decapsulation fails
/// silently and the output is lost.
pub struct RecipientKeys<'a> {
    spend_key: [u8; 32],
    view_x25519: [u8; 32],
    ml_kem_ek: Cow<'a, [u8]>,
    claim_anchor: ClaimAnchor,
}

impl<'a> RecipientKeys<'a> {
    /// A recipient with spend key `spend_key`, Edwards view key `view_key`,
    /// ML-KEM-768 encapsulation key `ml_kem_ek` and claim anchor
    /// `claim_anchor`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKeyMaterial`] for a view key that is not a
    /// canonical point other than the identity.
    pub fn from_edwards(
        spend_key: [u8; 32],
        view_key: &[u8; 32],
        ml_kem_ek: Cow<'a, [u8]>,
        claim_anchor: ClaimAnchor,
    ) -> Result<Self, CryptoError> {
        let (view_x25519, claim_anchor) = {
            let solo =
                SoloRecipient::of_edwards(&spend_key, view_key, ml_kem_ek.as_ref(), claim_anchor)?;
            (solo.view_x25519(), solo.claim_anchor())
        };
        Ok(Self {
            spend_key,
            view_x25519,
            ml_kem_ek,
            claim_anchor,
        })
    }

    /// The keys of a recipient that is already mapped
    /// ([`PersonaDestination::recipient`](shekyl_crypto_pq::archival_p::PersonaDestination::recipient),
    /// [`SoloRecipient::mapped`]).
    #[must_use]
    pub fn from_solo(recipient: SoloRecipient<'a>) -> Self {
        Self {
            spend_key: *recipient.spend_key(),
            view_x25519: recipient.view_x25519(),
            ml_kem_ek: Cow::Borrowed(recipient.ml_kem_ek()),
            claim_anchor: recipient.claim_anchor(),
        }
    }

    /// The keys `address` names.
    ///
    /// # Errors
    ///
    /// As [`Self::from_edwards`].
    pub fn of_address(address: &'a ShekylAddress) -> Result<Self, CryptoError> {
        Self::from_edwards(
            address.spend_key,
            &address.view_key,
            Cow::Borrowed(&address.ml_kem_encap_key),
            ClaimAnchor::from_wire_unverified(address.claim_anchor),
        )
    }

    /// The recipient's spend key.
    #[must_use]
    pub fn spend_key(&self) -> &[u8; 32] {
        &self.spend_key
    }

    /// The recipient's view key, mapped to X25519.
    #[must_use]
    pub fn view_x25519(&self) -> &[u8; 32] {
        &self.view_x25519
    }

    /// The recipient's ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ml_kem_ek(&self) -> &[u8] {
        &self.ml_kem_ek
    }

    /// Whether an output can be built to these keys: the refusals output
    /// construction would make, before any input is selected
    /// ([`shekyl_crypto_pq::output::check_recipient_keys`]).
    ///
    /// # Errors
    ///
    /// As [`shekyl_crypto_pq::output::check_recipient_keys`].
    pub fn check(&self) -> Result<(), CryptoError> {
        shekyl_crypto_pq::output::check_recipient_keys(
            &self.spend_key,
            &self.view_x25519,
            &self.ml_kem_ek,
        )
    }

    /// This recipient as the payee of an output whose label encrypts
    /// `label_plaintext`.
    #[must_use]
    pub fn payee<'p>(&'p self, label_plaintext: &'p [u8; 8]) -> Payee<'p> {
        Payee::solo(self.as_solo(), label_plaintext)
    }

    fn as_solo(&self) -> SoloRecipient<'_> {
        SoloRecipient::mapped(
            &self.spend_key,
            &self.view_x25519,
            &self.ml_kem_ek,
            self.claim_anchor,
        )
    }
}

impl<'a> Payee<'a> {
    /// A single signer: `recipient` is who the output pays, and
    /// `label_plaintext` is the block its label encrypts.
    #[must_use]
    pub fn solo(recipient: SoloRecipient<'a>, label_plaintext: &'a [u8; 8]) -> Self {
        Self::Single {
            recipient,
            label_plaintext,
        }
    }
}

/// One output, built: what the transaction's prefix, base and `tx_extra`
/// carry for it. Made only by [`BuiltSpend::build`].
#[derive(Clone)]
pub struct BuiltOutput {
    /// What the signer needs: the one-time key, the amount, the commitment
    /// mask and the encrypted fields.
    pub info: OutputInfo,
    /// The one-time output key `O`.
    pub output_key: [u8; 32],
    /// The output's commitment `C = z·G + amount·H`.
    pub commitment: [u8; 32],
    /// The output's view tag.
    pub view_tag: u8,
    /// The output's hybrid KEM ciphertext (`X25519 ‖ ML-KEM-768`).
    pub kem_blob: Vec<u8>,
    /// The output's `0x07` entry, `CM ‖ record`.
    pub pqc_leaf: [u8; 64],
    /// The output's `0x0D` entry, when it pays a group.
    multisig_entry: Option<MultisigEntry>,
}

impl BuiltOutput {
    /// The output's commitment mask `z`: the scalar [`OutputInfo`] carries.
    /// Its opening at the output's amount cannot fail.
    #[must_use]
    pub fn commitment_mask(&self) -> &OutputMask {
        &self.info.commitment_mask
    }
}

/// A [`BuiltOutput`] from a constructed output of either kind: the two
/// constructors' outputs share every field this reads.
macro_rules! built_output {
    ($constructed:expr, $amount:expr, $multisig_entry:expr) => {{
        let constructed = $constructed;
        BuiltOutput {
            info: OutputInfo {
                dest_key: constructed.output_key,
                amount: AtomicUnits::from_raw($amount),
                commitment_mask: constructed.commitment_mask(),
                enc_amount: constructed.enc_amount_wire(),
                enc_label: constructed.enc_label_wire(),
            },
            output_key: constructed.output_key,
            commitment: constructed.commitment,
            view_tag: constructed.view_tag_prefilter,
            kem_blob: [
                constructed.kem_ciphertext_x25519.as_slice(),
                &constructed.kem_ciphertext_ml_kem,
            ]
            .concat(),
            pqc_leaf: constructed.pqc_leaf.entry_bytes(),
            multisig_entry: $multisig_entry,
        }
    }};
}

/// The `0x0D` entry of a group output at `out_idx`.
fn multisig_entry(
    constructed: &MultisigOutputData,
    out_idx: u8,
) -> Result<MultisigEntry, CryptoError> {
    let member_cts = constructed
        .member_kem_ciphertexts
        .iter()
        .map(|ct| {
            ct.as_slice()
                .try_into()
                .map(KemCiphertext::from_bytes)
                .map_err(|_| CryptoError::InvalidKeyMaterial)
        })
        .collect::<Result<_, _>>()?;
    MultisigEntry::new(out_idx, member_cts, constructed.enc_key_hashes.clone())
        .map_err(|e| CryptoError::InvalidInput(e.to_string()))
}

/// Build the output at `position` paying `amount` to `payee`. The position
/// carries the transaction key and the index the key's order gave this
/// payee (R-34); only [`BuiltSpend::build`] places payees.
///
/// # Errors
///
/// The crypto crate's refusal: a payee key that is not a valid point, an
/// output index a group entry cannot name, or a member entry that does not
/// assemble.
fn build_output(
    position: OutputPosition<'_>,
    payee: Payee<'_>,
    amount: u64,
) -> Result<BuiltOutput, CryptoError> {
    match payee {
        Payee::Single {
            recipient,
            label_plaintext,
        } => construct_output_with_label_plaintext(position, recipient, amount, label_plaintext)
            .map(|constructed| built_output!(&constructed, amount, None)),
        Payee::Group { address, network } => {
            let constructed = construct_multisig_output(position, address, amount, network)?;
            let out_idx = u8::try_from(position.index()).map_err(|_| {
                CryptoError::InvalidInput("a group output's index is one byte".into())
            })?;
            let entry = multisig_entry(&constructed, out_idx)?;
            Ok(built_output!(&constructed, amount, Some(entry)))
        }
    }
}

/// `tx_extra` for a spend whose outputs are `outputs`, in output order,
/// built under `tx_key`: its public key `R`, one `0x06` field
/// of every output's KEM ciphertext, the `0x07` leaf entries, and the
/// `0x0D` entries of the outputs that pay a group, if any.
///
/// # Errors
///
/// [`TxBuilderError::WireError`] if the wire codec refuses the fields.
fn build_tx_extra(tx_key: &TxKey, outputs: &[BuiltOutput]) -> Result<Vec<u8>, TxBuilderError> {
    let mut fields = vec![TxExtraField::PubKey(tx_key.public_bytes())];
    if !outputs.is_empty() {
        fields.push(TxExtraField::PqcKemCiphertext(
            outputs
                .iter()
                .flat_map(|o| o.kem_blob.iter().copied())
                .collect(),
        ));
        fields.push(TxExtraField::PqcLeafEntries(
            outputs.iter().flat_map(|o| o.pqc_leaf).collect(),
        ));
    }
    let entries: Vec<MultisigEntry> = outputs
        .iter()
        .filter_map(|o| o.multisig_entry.clone())
        .collect();
    if !entries.is_empty() {
        fields.push(TxExtraField::PqcMultisig(entries));
    }
    tx_extra::serialize(&fields).map_err(|e| TxBuilderError::WireError(e.to_string()))
}

impl Payee<'_> {
    /// Who this payee is, as a spend's intent names it
    /// ([`shekyl_crypto_pq::tx_seed_hedge::SpendIntent`]): a tag, then every
    /// public value the output is built from. A single signer is `0x00 ‖`
    /// spend key `‖` X25519 view key `‖` claim anchor `‖` label plaintext
    /// `‖` ML-KEM encapsulation key; a group is `0x01 ‖` its address
    /// payload's canonical bytes. The network is the intent's binding, so a
    /// group's own network id is not repeated here. [`BuiltSpend::hedged`]
    /// refuses a group whose network is not the spend's.
    fn intent_bytes(&self) -> Vec<u8> {
        match self {
            Payee::Single {
                recipient,
                label_plaintext,
            } => {
                let ek = recipient.ml_kem_ek();
                let mut out = Vec::with_capacity(1 + 32 + 32 + 32 + 8 + ek.len());
                out.push(0x00);
                out.extend_from_slice(recipient.spend_key());
                out.extend_from_slice(&recipient.view_x25519());
                out.extend_from_slice(recipient.claim_anchor().as_bytes());
                out.extend_from_slice(*label_plaintext);
                out.extend_from_slice(ek);
                out
            }
            Payee::Group { address, .. } => {
                let mut out = vec![0x01];
                out.extend_from_slice(&address.to_canonical_bytes());
                out
            }
        }
    }
}

/// The intent of a spend on the chain `network` of `key_images` (in the
/// transaction's order), paying `recipients` in the order
/// [`BuiltSpend::build`] is handed them, at `fee`. [`BuiltSpend::hedged`]
/// is the one caller: the slice it frames is the slice it builds.
#[must_use]
fn spend_intent(
    network: &NetworkId,
    key_images: &[[u8; 32]],
    recipients: &[Recipient<'_>],
    fee: u64,
) -> SpendIntent {
    let payees: Vec<Vec<u8>> = recipients.iter().map(|r| r.payee.intent_bytes()).collect();
    let outputs: Vec<IntentOutput<'_>> = payees
        .iter()
        .zip(recipients)
        .map(|(payee, r)| IntentOutput {
            payee,
            amount: r.amount,
        })
        .collect();
    SpendIntent::new(network, key_images, &outputs, fee)
}

/// One output a spend pays: who, and how much.
#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    /// Who the output pays.
    pub payee: Payee<'a>,
    /// What it pays, in atomic units.
    pub amount: u64,
}

/// Why a spend's outputs were not built ([`BuiltSpend::build`]).
#[derive(Debug, thiserror::Error)]
pub enum BuildSpendError {
    /// A spend pays at least one output.
    #[error("a spend pays no output")]
    NoOutputs,
    /// Fewer recipients than consensus admits outputs on a non-coinbase
    /// transaction (CEN-I1), but at least one.
    #[error("{count} outputs are below the transaction's minimum {MIN_NON_COINBASE_OUTPUTS}")]
    TooFewOutputs {
        /// The recipients handed in.
        count: usize,
    },
    /// More recipients than a transaction carries outputs.
    #[error("{count} outputs exceed the transaction's {MAX_OUTPUTS}")]
    TooManyOutputs {
        /// The recipients handed in.
        count: usize,
    },
    /// The crypto crate refused recipient `recipient`'s output.
    #[error("recipient {recipient}'s output: {source}")]
    Output {
        /// The recipient's place in the list handed in.
        recipient: usize,
        /// The crypto crate's refusal.
        source: CryptoError,
    },
    /// The wire codec refused `tx_extra`.
    #[error("tx_extra: {0}")]
    Extra(TxBuilderError),
    /// A group output is built under a different network than the spend
    /// [`BuiltSpend::hedged`] frames. The intent binds the spend's network;
    /// the output binds the network on the payee. They are one network.
    #[error("a group output names a different network than the spend")]
    GroupNetwork,
}

/// Why [`BuiltSpend::hedged`] made no outputs. The draw and the build are
/// one step: a failure of either leaves no key and no outputs.
#[derive(Debug, thiserror::Error)]
pub enum HedgedSpendError {
    /// The OS draw failed. No key was made.
    #[error("the OS draw failed; no transaction key was made")]
    Randomness(#[from] RandomnessUnavailable),
    /// The recipient list was refused.
    #[error(transparent)]
    Build(#[from] BuildSpendError),
}

/// A spend's outputs, built and placed in the order its transaction key
/// derives (module docs): what the signer takes, and the transaction's
/// outputs, `tx_extra` and committed base.
#[derive(Clone)]
pub struct BuiltSpend {
    /// The outputs in position order.
    outputs: Vec<BuiltOutput>,
    /// Which recipient each position holds.
    order: OutputOrder,
    /// The outputs as the transaction carries them.
    wire: SpendOutputs,
}

impl BuiltSpend {
    /// Build an output for each of `recipients` under `tx_key`, recipient
    /// `i` at position `π(i)` ([`TxKey::output_order`]) with derivation
    /// index `π(i)`, and the `tx_extra` that carries them.
    ///
    /// # Errors
    ///
    /// [`BuildSpendError`]: no recipient, fewer than
    /// [`MIN_NON_COINBASE_OUTPUTS`] or more than [`MAX_OUTPUTS`], a
    /// recipient's output the crypto crate refuses, or `tx_extra` the wire
    /// codec refuses.
    pub fn build(tx_key: &TxKey, recipients: &[Recipient<'_>]) -> Result<Self, BuildSpendError> {
        let count = recipients.len();
        if count == 0 {
            return Err(BuildSpendError::NoOutputs);
        }
        if count < MIN_NON_COINBASE_OUTPUTS {
            return Err(BuildSpendError::TooFewOutputs { count });
        }
        if count > MAX_OUTPUTS {
            return Err(BuildSpendError::TooManyOutputs { count });
        }
        // Allocated once, at its size: each output holds its mask, and a
        // vector that grew would free its earlier buffers, masks in them,
        // without wiping them.
        let placed = tx_key.place(recipients.iter().enumerate().collect());
        let order = placed.order().clone();
        let mut outputs = Vec::with_capacity(count);
        for (position, (recipient, &Recipient { payee, amount })) in placed {
            outputs.push(
                build_output(position, payee, amount)
                    .map_err(|source| BuildSpendError::Output { recipient, source })?,
            );
        }
        let wire = SpendOutputs::of(tx_key, &outputs).map_err(BuildSpendError::Extra)?;
        Ok(Self {
            outputs,
            order,
            wire,
        })
    }

    /// Hedge a key for `recipients` and build them from it.
    ///
    /// The intent is this slice: `key_images` in the transaction's order,
    /// these payees and amounts in this order, and `fee`, framed under
    /// `network`. The outputs are the same slice ([`Self::build`]). A
    /// group payee whose network is not `network` is refused before the
    /// draw, so no key is made for outputs the intent does not name.
    ///
    /// # Errors
    ///
    /// [`HedgedSpendError::Randomness`] when the OS draw fails.
    /// [`HedgedSpendError::Build`] when a group payee names another network
    /// ([`BuildSpendError::GroupNetwork`]) or [`Self::build`] refuses the
    /// list.
    pub fn hedged(
        hedge: &TxSeedHedgeKey,
        network: &NetworkId,
        key_images: &[[u8; 32]],
        recipients: &[Recipient<'_>],
        fee: u64,
    ) -> Result<(TxKey, Self), HedgedSpendError> {
        if recipients.iter().any(|recipient| {
            matches!(
                recipient.payee,
                Payee::Group { network: payee, .. } if *payee != *network
            )
        }) {
            return Err(BuildSpendError::GroupNetwork.into());
        }
        let tx_key = TxKey::hedged(
            hedge.lend(),
            &spend_intent(network, key_images, recipients, fee),
        )?;
        let built = Self::build(&tx_key, recipients)?;
        Ok((tx_key, built))
    }

    /// The outputs in position order: the first is the transaction's
    /// output 0.
    #[must_use]
    pub fn outputs(&self) -> &[BuiltOutput] {
        &self.outputs
    }

    /// The position of `recipient`'s output, or `None` for a recipient the
    /// spend does not pay.
    #[must_use]
    pub fn position_of(&self, recipient: usize) -> Option<usize> {
        self.order.position_of(recipient)
    }

    /// `recipient`'s output, or `None` for a recipient the spend does not
    /// pay.
    #[must_use]
    pub fn output_for(&self, recipient: usize) -> Option<&BuiltOutput> {
        self.position_of(recipient).map(|p| &self.outputs[p])
    }

    /// The outputs as the transaction carries them.
    #[must_use]
    pub fn wire(&self) -> &SpendOutputs {
        &self.wire
    }

    /// `tx_extra`: the transaction public key and every output's PQC
    /// fields, in position order.
    #[must_use]
    pub fn extra(&self) -> &[u8] {
        &self.wire.extra
    }
}

/// A confidential spend's outputs as its transaction carries them: the
/// prefix's outputs, `tx_extra`, and the committed base, in position
/// order. A spend whose transaction is assembled in phases (a multisig
/// spend's) takes its outputs from here; the one-shot encoder writes the
/// same base through the same mapping. Made only by [`BuiltSpend::build`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendOutputs {
    outputs: Vec<Output>,
    extra: Vec<u8>,
    base: CtBase,
}

impl SpendOutputs {
    /// The outputs `built`, in position order, built under `tx_key`.
    fn of(tx_key: &TxKey, built: &[BuiltOutput]) -> Result<Self, TxBuilderError> {
        let enc_amounts: Vec<_> = built.iter().map(|b| b.info.enc_amount).collect();
        let enc_labels: Vec<_> = built.iter().map(|b| b.info.enc_label).collect();
        Ok(Self {
            outputs: built
                .iter()
                .map(|b| Output::confidential(b.output_key, b.view_tag))
                .collect(),
            extra: build_tx_extra(tx_key, built)?,
            base: committed_base(
                &enc_amounts,
                &enc_labels,
                built.iter().map(|b| b.commitment).collect(),
            ),
        })
    }

    /// The prefix's outputs, in position order.
    #[must_use]
    pub fn outputs(&self) -> &[Output] {
        &self.outputs
    }

    /// `tx_extra`: the transaction public key and every output's PQC
    /// fields.
    #[must_use]
    pub fn extra(&self) -> &[u8] {
        &self.extra
    }

    /// The committed base: each output's commitment and encrypted fields.
    #[must_use]
    pub fn base(&self) -> &CtBase {
        &self.base
    }
}

#[cfg(test)]
#[path = "outputs_tests.rs"]
mod tests;
