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
//! ([`KeyActor`]) therefore take a [`KeySet`]:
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
//! its keys at the next open, as its probe id does. Each slot's keys come
//! with the exit keys' claim anchor: the record of an output paid to them
//! binds it (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4), so recognising one needs
//! it. The open takes it from the staking block's anchor cache, or derives
//! it there from the seed.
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
    claim_key::ClaimAnchor,
    handle::derive_output_handle,
    CryptoError,
};
use shekyl_engine_state::{ExitTransfer, TransferDetails, UnspendableReason};
use shekyl_scanner::{scan::Scanner, LeafPublication, TransferDetailsExt, ViewPair};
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
pub(crate) struct ExitKeySets(BTreeMap<u32, HeldExitKeys>);

/// One slot's exit keys and the exit keys' claim anchor. The anchor is
/// public; the keys wipe their own secrets.
struct HeldExitKeys {
    keys: ExitKeys,
    anchor: ClaimAnchor,
}

impl ExitKeySets {
    /// No exit keys: the tests of everything else, and the in-thread
    /// key engine. An open wallet derives its set ([`Self::derive`]), empty
    /// when it stakes nothing.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn none() -> Self {
        Self(BTreeMap::new())
    }

    /// The exit keys of each of `slots`, derived from the seed, each with
    /// its exit anchor from `exit_anchor`.
    ///
    /// An open derives them for the probe window and the cursor, 33
    /// slots in a wallet that has bonded none. On a Pi 4 the keys are 17
    /// to 21 ms in all, well under a millisecond a slot (release build,
    /// 2026-12-25; `the_largest_recognising_step_on_this_machine`
    /// prints it). The open's `exit_anchor` reads the anchor cache, and
    /// derives a slot it lacks: two SLH-DSA-192s key generations, about
    /// 830 ms a slot on the floor device, paid once a slot
    /// (`StakingBlock::slot_claim_anchors`).
    ///
    /// # Errors
    ///
    /// The derivation's own refusal. It is a property of the seed and the
    /// slot, never of anything a peer sent.
    pub(crate) fn derive(
        master_seed: &[u8; MASTER_SEED_BYTES],
        network: Network,
        slots: impl IntoIterator<Item = u32>,
        mut exit_anchor: impl FnMut(u32) -> ClaimAnchor,
    ) -> Result<Self, CryptoError> {
        let mut sets = BTreeMap::new();
        for slot in slots {
            let keys = derive_exit_keys(master_seed, network, slot)?;
            sets.insert(
                slot,
                HeldExitKeys {
                    keys,
                    anchor: exit_anchor(slot),
                },
            );
        }
        Ok(Self(sets))
    }

    /// The exit keys of `slot`, when this set holds them.
    ///
    /// Absence is not a refusal. A persona bundle asks here, and a bonded
    /// slot outside the probe window is not held: the open derives that
    /// slot for the bundle and drops it (`STS-F18`). The key owner's
    /// operations use [`Self::of`], which refuses a slot this set does not
    /// hold.
    #[must_use]
    pub(crate) fn held(&self, slot: u32) -> Option<&ExitKeys> {
        self.0.get(&slot).map(|held| &held.keys)
    }

    /// The exit keys of `slot`, when the key owner holds them.
    pub(crate) fn of(&self, slot: u32) -> Result<&ExitKeys, KeyEngineError> {
        self.held(slot)
            .ok_or(KeyEngineError::ExitKeysNotHeld { slot })
    }

    /// The exit keys of `slot` and their claim anchor, when the key owner
    /// holds them: what recognising an output paid to them takes.
    fn with_anchor(&self, slot: u32) -> Result<(&ExitKeys, &ClaimAnchor), KeyEngineError> {
        self.0
            .get(&slot)
            .map(|held| (&held.keys, &held.anchor))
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

/// The scanner for one slot's exit keys, deriving each output's leaf
/// record over `anchor`, the exit keys' claim anchor.
///
/// Built for one recognising step and dropped after it, which wipes the
/// copies it holds.
fn exit_scanner(keys: &ExitKeys, anchor: &ClaimAnchor) -> Result<Scanner, KeyEngineError> {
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
    // own keys (`CheckedKeys::check`) and for a persona's
    // (`pscan::persona_scanner`).
    let x25519_sk = Zeroizing::new(*keys.view_sk().as_canonical_bytes());
    let ml_kem_dk = Zeroizing::new(keys.ml_kem_dk().as_canonical_bytes().to_vec());
    let pair = ViewPair::new(spend, view, x25519_sk, ml_kem_dk).map_err(|_| {
        KeyEngineError::Primitive {
            detail: "the scanner refused an exit key set",
        }
    })?;
    let spend_secret = Zeroizing::new(*keys.spend_sk().as_canonical_bytes());
    Ok(Scanner::new(pair, spend_secret, *anchor))
}

/// What an exit-key scan keeps of a [`LeafPublication`] (`REO-Q3`).
struct ExitLeaf {
    /// The release published another record beside the derived point.
    record_differs: bool,
    /// Why the output cannot be spent, when this publication is not one
    /// an exit output spends.
    unspendable: Option<UnspendableReason>,
}

/// The exit-key policy. A record that differs beside the derived point is
/// reported and stays spendable. Every other publication is the own-keys
/// refusal: the point is what a spend signs for, and a missing entry is
/// not a point.
fn exit_leaf(publication: LeafPublication) -> ExitLeaf {
    match publication {
        LeafPublication::RecordDiffers => ExitLeaf {
            record_differs: true,
            unspendable: None,
        },
        other => ExitLeaf {
            record_differs: false,
            unspendable: other.own_keys_reason(),
        },
    }
}

/// The outputs of `candidates` that `keys` own, as ledger rows. `anchor`
/// is the exit keys' claim anchor, which the records of their outputs
/// bind.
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
    anchor: &ClaimAnchor,
    candidates: &OutputCandidates,
) -> Result<Vec<RecognizedOutput>, KeyEngineError> {
    let scanner = exit_scanner(keys, anchor)?;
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
            // The exit-key policy (`REO-Q3`): a record beside the derived
            // point is reported and stays spendable. Every other
            // publication is the own-keys refusal. The scan's own-keys
            // answer is not copied and then undone.
            let standing = exit_leaf(output.leaf());
            details.unspendable = standing.unspendable;
            RecognizedOutput {
                details,
                record_differs: standing.record_differs,
            }
        })
        .collect())
}

/// Actor message for the outputs of one transaction that a key set owns
/// ([`KeyEngineHandle::recognize_outputs`](super::KeyEngineHandle::recognize_outputs)).
///
/// The candidates are public chain data, at most
/// [`MAX_OUTPUT_CANDIDATES`] outputs
/// by their type, and the reply is the rows the ledger keeps for the
/// outputs found. No view or spend secret crosses the mailbox.
///
/// The key owner's mailbox waits for the whole of one batch. A full
/// batch of 16 outputs, every one of them the slot's, takes a Pi 4 a
/// median of 73 ms and at most 78 ms (six runs of 100 rounds, release
/// build, 2026-12-25; `the_largest_recognising_step_on_this_machine`
/// reads it again). A release pays two outputs, and the scan offers one
/// batch for each release it sees.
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
            KeySet::ExitSlot(slot) => {
                let (keys, anchor) = self.exit.with_anchor(slot)?;
                recognize_exit_outputs(keys, anchor, &msg.candidates)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use shekyl_crypto_pq::archival_p::{derive_slot_claim_anchors, ExitDestination};
    use shekyl_crypto_pq::output::construct_output;
    use shekyl_curve_generators::{biased_hash_to_point, T};
    use shekyl_scanner::Extra;
    use shekyl_wire::{Ct, CtBase, Input, Output, TxPrefix};

    use crate::engine::key_actor::KeyEngineHandle;
    use crate::engine::local_keys::{CheckedKeys, SignerSecrets};

    const SEED: [u8; MASTER_SEED_BYTES] = [7u8; MASTER_SEED_BYTES];
    const NETWORK: Network = Network::Testnet;
    /// The slot the release in these tests pays.
    const SLOT: u32 = 3;
    /// Another slot the key owner holds keys for.
    const OTHER_SLOT: u32 = 4;
    /// A slot the key owner holds no keys for.
    const UNHELD_SLOT: u32 = 9;
    const FIRST_OUTPUT_INDEX: u64 = 100;
    const AMOUNTS: [u64; 2] = [6_000_000, 4_000_000];
    const HEIGHT: u64 = 50;

    /// What the transaction publishes beside each output's leaf point.
    #[derive(Clone, Copy)]
    enum Published {
        /// The entry the recipient derives.
        AsDerived,
        /// The first output's record differs; its leaf point is the
        /// derived one.
        AnotherRecord,
        /// The first output's leaf point differs.
        AnotherPoint,
    }

    fn exit_keys(slot: u32) -> ExitKeys {
        derive_exit_keys(&SEED, NETWORK, slot).expect("a seed derives a slot's exit keys")
    }

    /// A transaction with one output for each of `amounts` paying `to`, as a release carries
    /// them: the KEM ciphertexts and the leaf entries in `extra`, the
    /// encrypted amounts and labels in the base.
    fn transaction_paying(
        to: &ExitDestination,
        amounts: &[u64],
        published: Published,
    ) -> Transaction {
        let tx_key = shekyl_crypto_pq::TxKey::seeded([0x2du8; 32]);
        let positions = tx_key.output_positions(amounts.len());
        let mut outputs = Vec::new();
        let mut kems = Vec::new();
        let mut leaf_entries = Vec::new();
        let mut enc_amounts = Vec::new();
        let mut enc_labels = Vec::new();
        let mut commitments = Vec::new();
        for (place, &amount) in amounts.iter().enumerate() {
            let constructed = construct_output(
                positions
                    .at(u64::try_from(place).expect("a small index"))
                    .expect("the position exists"),
                to.x25519_pk(),
                to.ml_kem_ek(),
                to.spend_pk().as_canonical_bytes(),
                to.anchor(),
                amount,
            )
            .expect("construct an output to the exit keys");
            let mut kem = Vec::new();
            kem.extend_from_slice(&constructed.kem_ciphertext_x25519);
            kem.extend_from_slice(&constructed.kem_ciphertext_ml_kem);
            kems.push(kem);
            let mut entry = constructed.pqc_leaf.entry_bytes().to_vec();
            if place == 0 {
                match published {
                    Published::AsDerived => {}
                    Published::AnotherRecord => {
                        *entry.last_mut().expect("an entry has bytes") ^= 1;
                    }
                    Published::AnotherPoint => entry[0] ^= 1,
                }
            }
            leaf_entries.extend_from_slice(&entry);
            enc_amounts.push(constructed.enc_amount_wire().to_bytes());
            enc_labels.push(constructed.enc_label_wire().to_bytes());
            commitments.push(constructed.commitment);
            outputs.push(Output {
                amount: 0,
                key: constructed.output_key,
                view_tag: constructed.view_tag_prefilter,
            });
        }
        let mut extra = Extra::for_hybrid_transfer(tx_key.public(), kems);
        extra.push_pqc_leaf_entries(leaf_entries);
        Transaction {
            prefix: TxPrefix {
                unlock_time: TxPrefix::NO_UNLOCK_TIME,
                inputs: vec![Input::Gen(0)],
                outputs,
                extra: extra.serialize(),
            },
            ct: Ct::Null(CtBase {
                enc_amounts,
                enc_labels,
                commitments,
            }),
        }
    }

    fn candidates(published: Published) -> OutputCandidates {
        let tx = transaction_paying(
            &exit_keys(SLOT).destination(&derive_slot_claim_anchors(&SEED, NETWORK, SLOT)),
            &AMOUNTS,
            published,
        );
        OutputCandidates::of(
            tx.hash(),
            BlockHeight::from_raw(HEIGHT),
            FIRST_OUTPUT_INDEX,
            tx,
        )
        .expect("two outputs are within the bound")
    }

    /// A key owner holding the wallet's keys and the exit keys of
    /// [`SLOT`] and [`OTHER_SLOT`].
    fn key_owner() -> KeyEngineHandle {
        let (_master, blob) = shekyl_crypto_pq::account::account_from_seed(&[5u8; 32], NETWORK)
            .expect("a test seed derives an account");
        KeyEngineHandle::spawn(
            CheckedKeys::check(blob).expect("a seed derives a valid spend key"),
            ExitKeySets::derive(&SEED, NETWORK, [SLOT, OTHER_SLOT], |slot| {
                derive_slot_claim_anchors(&SEED, NETWORK, slot).exit()
            })
            .expect("a seed derives exit keys"),
            crate::engine::prover_owner::ProverHandle::spawn(),
        )
    }

    // The key owner finds both outputs of a transaction that pays a slot's
    // exit keys, at the chain-wide indexes the batch gives, and the
    // secrets a spend under that slot signs with open each output and
    // give the key image the row carries.
    #[tokio::test]
    async fn the_key_owner_finds_a_slots_outputs_and_its_signing_secrets_open_them() {
        let found = key_owner()
            .recognize_outputs(KeySet::ExitSlot(SLOT), candidates(Published::AsDerived))
            .await
            .expect("the key owner reads the transaction");
        assert_eq!(found.len(), AMOUNTS.len());

        let keys = exit_keys(SLOT);
        let signer = SignerSecrets {
            view_sk: keys.view_sk(),
            ml_kem_dk: keys.ml_kem_dk(),
            spend_sk: keys.spend_sk(),
        };
        for (place, row) in found.iter().enumerate() {
            let place_u64 = u64::try_from(place).expect("a small index");
            let details = &row.details;
            assert_eq!(details.amount().to_raw(), AMOUNTS[place]);
            assert_eq!(
                details.global_output_index.to_raw(),
                FIRST_OUTPUT_INDEX + place_u64
            );
            assert_eq!(details.internal_output_index.to_raw(), place_u64);
            assert_eq!(details.block_height, BlockHeight::from_raw(HEIGHT));
            assert_eq!(details.unspendable, None);
            assert!(!row.record_differs);
            assert_eq!(
                details.output_handle,
                Some(signer.output_handle(&details.tx_hash, place_u64))
            );

            let bundle = signer
                .source_secrets_bundle(
                    details
                        .source_ciphertext
                        .as_ref()
                        .expect("a recognised row keeps its ciphertext"),
                    place_u64,
                )
                .expect("the slot's keys recover the output's secrets");
            let x = Option::<Scalar>::from(Scalar::from_canonical_bytes(*bundle.spend_key_x))
                .expect("x is canonical");
            let y = Option::<Scalar>::from(Scalar::from_canonical_bytes(*bundle.spend_key_y))
                .expect("y is canonical");
            assert_eq!(
                curve25519_dalek::EdwardsPoint::mul_base(&x) + y * *T,
                details.key,
                "the signing secrets open the output key"
            );
            let image = x * biased_hash_to_point(details.key.compress().to_bytes());
            assert_eq!(
                Some(image.compress().to_bytes()),
                details.key_image.map(|image| *image.as_bytes()),
                "the signing secret gives the row's key image"
            );
        }
    }

    // Another slot's keys own nothing of it, the wallet's own keys are not
    // served by this operation, and a slot with no keys held is refused by
    // name.
    #[tokio::test]
    async fn only_the_paid_slots_keys_find_the_outputs() {
        let owner = key_owner();
        let other = owner
            .recognize_outputs(
                KeySet::ExitSlot(OTHER_SLOT),
                candidates(Published::AsDerived),
            )
            .await
            .expect("the key owner reads the transaction");
        assert!(other.is_empty());

        assert!(matches!(
            owner
                .recognize_outputs(KeySet::Principal, candidates(Published::AsDerived))
                .await,
            Err(KeyEngineError::KeySetNotServed)
        ));
        assert!(matches!(
            owner
                .recognize_outputs(
                    KeySet::ExitSlot(UNHELD_SLOT),
                    candidates(Published::AsDerived)
                )
                .await,
            Err(KeyEngineError::ExitKeysNotHeld { slot: UNHELD_SLOT })
        ));
    }

    // `REO-Q3`: an output published with another record beside its own
    // leaf point is reported and stays spendable.
    #[tokio::test]
    async fn an_output_with_another_record_is_reported_and_stays_spendable() {
        let found = key_owner()
            .recognize_outputs(KeySet::ExitSlot(SLOT), candidates(Published::AnotherRecord))
            .await
            .expect("the key owner reads the transaction");
        assert_eq!(found.len(), AMOUNTS.len());
        assert!(found[0].record_differs);
        assert_eq!(found[0].details.unspendable, None);
        assert!(!found[1].record_differs);
        assert_eq!(found[1].details.unspendable, None);
    }

    // An output published with another leaf point cannot be spent, since a
    // spend signs for the point: it is kept and marked, and not reported
    // as a record that differs.
    #[tokio::test]
    async fn an_output_with_another_leaf_point_is_kept_unspendable() {
        let found = key_owner()
            .recognize_outputs(KeySet::ExitSlot(SLOT), candidates(Published::AnotherPoint))
            .await
            .expect("the key owner reads the transaction");
        assert_eq!(found.len(), AMOUNTS.len());
        assert!(!found[0].record_differs);
        assert_eq!(
            found[0].details.unspendable,
            Some(UnspendableReason::PqcLeafMismatch)
        );
        assert_eq!(found[1].details.unspendable, None);
    }

    // The key owner's longest recognising step and the open's exit-key
    // derivation, for the figures the rustdoc of `RecognizeOutputs` and of
    // `ExitKeySets::derive` state. Run on the floor device:
    //
    //   cargo test --release -p shekyl-engine-core --lib \
    //       the_largest_recognising_step_on_this_machine -- --ignored --nocapture
    //
    // It asserts only that every output is found; the times are read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "a wall-clock measurement for the floor device, read by a person"]
    async fn the_largest_recognising_step_on_this_machine() {
        const ROUNDS: usize = 100;
        /// The slots an open derives exit keys for in a wallet that has
        /// bonded none: the probe window and the cursor.
        const SLOTS_AT_OPEN: u32 = crate::engine::stake_engine::ARCHIVAL_PERSONA_PROBE_WINDOW + 1;

        // The open reads each slot's anchor from the cache, and the
        // cache's cost is its own (`StakingBlock::slot_claim_anchors`), so
        // this times the keys alone: every slot is handed SLOT's anchor,
        // derived before the clock starts, and only SLOT's outputs are
        // recognised below.
        let anchors = derive_slot_claim_anchors(&SEED, NETWORK, SLOT);
        let started = std::time::Instant::now();
        let derived = ExitKeySets::derive(&SEED, NETWORK, 0..SLOTS_AT_OPEN, |_| anchors.exit())
            .expect("a seed derives exit keys");
        let derive_ms = started.elapsed().as_millis();
        assert!(derived.of(SLOTS_AT_OPEN - 1).is_ok());
        println!("exit keys of {SLOTS_AT_OPEN} slots derived in {derive_ms}ms");

        let amounts = [1_000_000u64; MAX_OUTPUT_CANDIDATES];
        let tx = transaction_paying(
            &exit_keys(SLOT).destination(&anchors),
            &amounts,
            Published::AsDerived,
        );
        let batch = OutputCandidates::of(
            tx.hash(),
            BlockHeight::from_raw(HEIGHT),
            FIRST_OUTPUT_INDEX,
            tx,
        )
        .expect("a full transaction is within the bound");
        let owner = key_owner();
        let mut micros = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            let asked = batch.clone();
            let started = std::time::Instant::now();
            let found = owner
                .recognize_outputs(KeySet::ExitSlot(SLOT), asked)
                .await
                .expect("the key owner reads the transaction");
            micros.push(started.elapsed().as_micros());
            assert_eq!(found.len(), MAX_OUTPUT_CANDIDATES);
        }
        micros.sort_unstable();
        println!(
            "recognising batch of {MAX_OUTPUT_CANDIDATES}: rounds={ROUNDS} min={}us median={}us p99={}us max={}us",
            micros[0],
            micros[ROUNDS / 2],
            micros[ROUNDS * 99 / 100],
            micros[ROUNDS - 1],
        );
    }
}
