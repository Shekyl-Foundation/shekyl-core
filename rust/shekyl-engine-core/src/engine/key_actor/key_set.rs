// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Which of the wallet's key sets an operation of the key owner runs under.
//!
//! The wallet holds more than one set of payment keys: its own, and one
//! set of exit keys for each staking slot (`STAKING_SERVICE.md` §7). A
//! release pays a slot's exit keys, and only those keys recognise and
//! spend what it paid. Two operations of the key owner
//! ([`KeyActor`](super::KeyActor)) therefore take a [`KeySet`]:
//!
//! - recognising a transaction's outputs
//!   ([`RecognizeOutputs`]), and
//! - signing a spend ([`TxToSign::signer`](super::super::traits::key::TxToSign)).
//!
//! # Where the exit keys come from
//!
//! The key owner holds no seed. The exit keys are derived at open, where
//! the seed's borrow already is (`lifecycle::assemble`), for the slots the
//! bond watch covers, and moved into the key owner with the keys blob
//! ([`ExitKeySets`]). No message carries one. A slot past that window gets
//! its keys at the next open, as its probe id does.
//!
//! # What crosses the mailbox
//!
//! Public chain data in ([`OutputCandidates`]), and in reply the rows the
//! ledger keeps ([`RecognizedOutput`]): an amount, a commitment opening,
//! a key offset, a key image and a handle. These are the same classes of
//! value the ledger's own scan already stores for the wallet's own
//! outputs. No view or spend secret leaves the key owner.

use std::collections::BTreeMap;

use kameo::message::{Context, Message};

use curve25519_dalek::{edwards::CompressedEdwardsY, Scalar};
use shekyl_address::Network;
use shekyl_crypto_pq::{
    account::MASTER_SEED_BYTES,
    archival_p::{derive_exit_keys, ExitKeys},
    handle::derive_output_handle,
    CryptoError,
};
use shekyl_engine_state::{ExitTransfer, TransferDetails, UnspendableReason};
use shekyl_scanner::{scan::Scanner, TransferDetailsExt, ViewPair};
use shekyl_types::{BlockHeight, TxHash};
use shekyl_wire::transaction::Transaction;
use zeroize::Zeroizing;

use super::super::error::KeyEngineError;
use super::KeyActor;

pub(crate) use shekyl_engine_state::KeySet;

/// The exit keys the key owner holds, by slot.
///
/// Not `Clone` and no `Debug`: each [`ExitKeys`] wipes its secrets on drop
/// through its own types, and this map adds nothing that would outlive
/// them.
pub(crate) struct ExitKeySets(BTreeMap<u32, ExitKeys>);

impl ExitKeySets {
    /// No exit keys: a wallet that stakes nothing, and the tests of
    /// everything else.
    pub(crate) fn none() -> Self {
        Self(BTreeMap::new())
    }

    /// The exit keys of each of `slots`, derived from the seed.
    ///
    /// # Errors
    ///
    /// The derivation's own refusal. It is a property of the seed and the
    /// slot, never of anything a peer sent.
    pub(crate) fn derive(
        master_seed: &[u8; MASTER_SEED_BYTES],
        network: Network,
        slots: impl IntoIterator<Item = u32>,
    ) -> Result<Self, CryptoError> {
        let mut sets = BTreeMap::new();
        for slot in slots {
            sets.insert(slot, derive_exit_keys(master_seed, network, slot)?);
        }
        Ok(Self(sets))
    }

    /// The exit keys of `slot`, when the key owner holds them.
    pub(crate) fn of(&self, slot: u32) -> Result<&ExitKeys, KeyEngineError> {
        self.0
            .get(&slot)
            .ok_or(KeyEngineError::ExitKeysNotHeld { slot })
    }
}

/// The most outputs one [`OutputCandidates`] batch carries, and so the
/// most outputs the key owner reads in one recognising step: one
/// transaction's, which the wire bounds.
///
/// The cost of one full batch on the floor device is stated on
/// [`RecognizeOutputs`].
pub(crate) const MAX_OUTPUT_CANDIDATES: usize = shekyl_wire::transaction::MAX_OUTPUTS;

/// One transaction whose outputs the key owner is asked to recognise: at
/// most [`MAX_OUTPUT_CANDIDATES`] outputs, with where the transaction sits
/// on the chain. Public chain data.
///
/// Built only by [`Self::of`], so no batch over the bound exists.
#[derive(Clone, Debug)]
pub(crate) struct OutputCandidates {
    tx_hash: TxHash,
    block_height: BlockHeight,
    first_output_index: u64,
    tx: Transaction,
}

impl OutputCandidates {
    /// `tx`'s outputs as one batch, or `None` when it has more than
    /// [`MAX_OUTPUT_CANDIDATES`]. The wire refuses such a transaction at
    /// parse, so `None` is a transaction no block can hold.
    ///
    /// `first_output_index` is the chain-wide index of its first output.
    pub(crate) fn of(
        tx_hash: TxHash,
        block_height: BlockHeight,
        first_output_index: u64,
        tx: Transaction,
    ) -> Option<Self> {
        (tx.prefix.outputs.len() <= MAX_OUTPUT_CANDIDATES).then_some(Self {
            tx_hash,
            block_height,
            first_output_index,
            tx,
        })
    }

    /// Each output's chain-wide index and its key, in transaction order:
    /// what the curve tree registers an output by. Public. An index past
    /// `u64` names no output, and that output is left out.
    pub(crate) fn outputs(&self) -> impl Iterator<Item = (u64, [u8; 32])> + '_ {
        self.tx
            .prefix
            .outputs
            .iter()
            .enumerate()
            .filter_map(|(place, output)| {
                let gindex = self
                    .first_output_index
                    .checked_add(u64::try_from(place).ok()?)?;
                Some((gindex, output.key))
            })
    }
}

/// One output a key set owns, as the row the ledger keeps for it.
pub(crate) struct RecognizedOutput {
    /// The output: its place on the chain, its amount and opening, its key
    /// image, and the ciphertext and handle a later spend is built from.
    pub(crate) details: TransferDetails,
    /// The transaction published this output's leaf point with another
    /// record beside it (`REGISTERED_EXIT_OUTPUTS.md` `REO-Q3`). Reported,
    /// and the output stays spendable: `details.unspendable` is `None`.
    pub(crate) record_differs: bool,
}

impl RecognizedOutput {
    /// This output as a row of the ledger's exit list, for `slot`.
    pub(crate) fn into_exit_transfer(self, slot: u32) -> ExitTransfer {
        ExitTransfer {
            slot,
            details: self.details,
            record_differs: self.record_differs,
        }
    }
}

/// The scanner for one slot's exit keys.
///
/// Built for one recognising step and dropped after it, which wipes the
/// copies it holds.
fn exit_scanner(keys: &ExitKeys) -> Result<Scanner, KeyEngineError> {
    let spend = CompressedEdwardsY::from_slice(keys.spend_pk().as_canonical_bytes())
        .ok()
        .and_then(|point| point.decompress())
        .ok_or(KeyEngineError::Primitive {
            detail: "an exit spend key is not a curve point",
        })?;
    let view = Zeroizing::new(
        Option::<Scalar>::from(Scalar::from_canonical_bytes(
            *keys.view_sk().as_canonical_bytes(),
        ))
        .ok_or(KeyEngineError::Primitive {
            detail: "an exit view secret is not a canonical scalar",
        })?,
    );
    // The view secret is also the X25519 secret, as it is for the wallet's
    // own keys (`view_material.rs`) and for a persona's
    // (`pscan::persona_scanner`).
    let x25519_sk = Zeroizing::new(*keys.view_sk().as_canonical_bytes());
    let ml_kem_dk = Zeroizing::new(keys.ml_kem_dk().as_canonical_bytes().to_vec());
    let pair = ViewPair::new(spend, view, x25519_sk, ml_kem_dk).map_err(|_| {
        KeyEngineError::Primitive {
            detail: "the scanner refused an exit key set",
        }
    })?;
    let spend_secret = Zeroizing::new(*keys.spend_sk().as_canonical_bytes());
    Ok(Scanner::new(pair, spend_secret))
}

/// The outputs of `candidates` that `keys` own, as ledger rows.
///
/// Runs the scanner's own per-transaction step: the decapsulation, the
/// ownership compare, the leaf check and the key image a block scan runs
/// for the wallet's own keys.
///
/// # Errors
///
/// A key set the scanner refuses, or a transaction it refuses to read.
pub(crate) fn recognize_exit_outputs(
    keys: &ExitKeys,
    candidates: &OutputCandidates,
) -> Result<Vec<RecognizedOutput>, KeyEngineError> {
    let scanner = exit_scanner(keys)?;
    let recovered = scanner
        .scan_transaction(
            candidates.first_output_index,
            candidates.tx_hash,
            &candidates.tx,
        )
        .map_err(|_| KeyEngineError::Primitive {
            detail: "the scanner refused a transaction offered for recognition",
        })?;

    Ok(recovered
        .iter()
        .map(|output| {
            let mut details = TransferDetails::from_wallet_output(
                output.wallet_output(),
                candidates.block_height,
            );
            details.key_image = Some(*output.key_image());
            details.source_ciphertext = Some(output.source_ciphertext().clone());
            details.output_handle = Some(derive_output_handle(
                keys.view_sk().as_canonical_bytes(),
                &details.tx_hash,
                details.internal_output_index.to_raw(),
            ));
            // A spend signs for the leaf point. A record that differs
            // beside the derived point leaves the output spendable
            // (`REO-Q3`); any other leaf verdict stands as the scan gave
            // it.
            let record_differs = output.unspendable() == Some(UnspendableReason::PqcLeafMismatch)
                && output.leaf_record_alone_differs();
            details.unspendable = if record_differs {
                None
            } else {
                output.unspendable()
            };
            RecognizedOutput {
                details,
                record_differs,
            }
        })
        .collect())
}

/// Actor message for the outputs of one transaction that a key set owns
/// ([`KeyEngineHandle::recognize_outputs`](super::KeyEngineHandle::recognize_outputs)).
///
/// The candidates are public chain data, at most
/// [`MAX_OUTPUT_CANDIDATES`](MAX_OUTPUT_CANDIDATES) outputs
/// by their type, and the reply is the rows the ledger keeps for the
/// outputs found. No view or spend secret crosses the mailbox.
///
/// It serves [`KeySet::ExitSlot`]: the wallet's exit-key scan offers a
/// release it knows by its bond input, and nothing else
/// (`STAKING_SERVICE.md` `STS-F18`). [`KeySet::Principal`] is refused with
/// [`KeyEngineError::KeySetNotServed`]; the ledger's scan finds the
/// wallet's own outputs.
pub(crate) struct RecognizeOutputs {
    pub(crate) key_set: KeySet,
    pub(crate) candidates: OutputCandidates,
}

impl Message<RecognizeOutputs> for KeyActor {
    type Reply = Result<Vec<RecognizedOutput>, KeyEngineError>;

    async fn handle(
        &mut self,
        msg: RecognizeOutputs,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match msg.key_set {
            KeySet::Principal => Err(KeyEngineError::KeySetNotServed),
            KeySet::ExitSlot(slot) => recognize_exit_outputs(self.exit.of(slot)?, &msg.candidates),
        }
    }
}
