// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet-side tree over a chain of mined blocks and the spends it
//! sources — the crate's body; the crate docs carry the argument for why
//! the tree is the wallet's and not the store's.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_chain_rules::newest_admissible_reference;
use shekyl_crypto_pq::derivation::derive_pqc_public_key;
use shekyl_crypto_pq::exit_outputs::RELEASE_OUTPUTS;
use shekyl_crypto_pq::held_key_image::{
    held_key_image, HeldKeyImage, HoldingSpendKey, KeyImageOutput,
};
use shekyl_crypto_pq::kem::SharedSecret;
use shekyl_crypto_pq::label::SENTINEL_PLAINTEXT;
use shekyl_crypto_pq::output::{
    compute_output_key_image, recover_combined_ss, scan_output, KeyImageResult, ScannedOutput,
};
#[cfg(feature = "seeded-rng")]
use shekyl_crypto_pq::tx_key::TX_KEY_LEN;
use shekyl_crypto_pq::CryptoError;
use shekyl_crypto_pq::TxKey;
use shekyl_curve_tree::{
    AssembleInput, BlockLeaves, CurveTreeClient, Gindex, RawOutput, ReferenceBlock, TargetKind,
    TxLeafInputs,
};
use shekyl_fcmp::proof::{self, ShekylFcmpProof};
use shekyl_fcmp::PqcKeyScalar;
use shekyl_tx_builder::outputs::{BuiltSpend, Payee, Recipient as Payment};
use shekyl_tx_builder::{
    open_spend, sign_pqc_auths, sign_transaction_with_terms, tx_prefix_hash_from_parts_with_extra,
    AuthSlots, InputTerm, OutputInfo, OutputTerm, SpendInput, SpendLayout, TreeContext,
};
use shekyl_types::{BlockHash, BlockHeight, CurveTreeRoot, KeyImage};
use shekyl_units::AtomicUnits;
use shekyl_wire::transaction::CT_ENC_FIELD_LEN;
use shekyl_wire::tx_extra::{
    admitted_leaf_blob, parse, pqc_kem_per_output, KemCiphertext, TxExtraField,
};
use shekyl_wire::{Ct, Input, Transaction};

use crate::bond::PostedBond;
use crate::draw::SpendSeeds;
use crate::{wallet_reference, MinedBlock, MinerWallet, Owner, Recipient};

/// An output sourced for spending: the signer's input, its key image, and
/// the tree context the path was assembled in.
pub struct Sourced {
    /// The tx-builder's view of the output, path included.
    pub input: SpendInput,
    /// `I = x·Hp(O)`.
    pub key_image: shekyl_types::KeyImage,
    /// The reference the path was assembled against.
    pub tree: TreeContext,
    /// The id of the network whose chain the path is through: what a spend
    /// of this output signs and proves under (the signing envelope §2.2).
    pub network: shekyl_network::NetworkId,
}

/// What an owner reads off one output: the combined shared secret, the
/// scanned output and the output's key image.
struct Recovered {
    combined_ss: SharedSecret,
    scanned: ScannedOutput,
    key_image: KeyImageResult,
}

/// One paying output, as the wire lays it out: the hybrid ciphertext, the
/// output key and view tag, and the encrypted amount and label.
struct PayingOutput {
    kem: KemCiphertext,
    output_key: [u8; 32],
    view_tag: u8,
    commitment: [u8; 32],
    enc_amount: [u8; CT_ENC_FIELD_LEN],
    enc_label: [u8; CT_ENC_FIELD_LEN],
}

/// Output `index_in_tx` of `tx`, or why `tx` is not a paying transaction.
fn paying_output(tx: &Transaction, index_in_tx: u64) -> Result<PayingOutput, CryptoError> {
    let at = usize::try_from(index_in_tx).expect("small");
    let not_paying =
        |what: &str| CryptoError::InvalidInput(format!("not a paying transaction: {what}"));
    let fields = parse(&tx.prefix.extra).map_err(|_| not_paying("its extra does not parse"))?;
    let kem_blob = fields
        .iter()
        .find_map(|f| match f {
            TxExtraField::PqcKemCiphertext(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .ok_or_else(|| not_paying("no KEM ciphertexts"))?;
    let kem =
        pqc_kem_per_output(&kem_blob).map_err(|_| not_paying("the ciphertexts do not split"))?;
    let kem = kem
        .get(at)
        .ok_or_else(|| not_paying("no ciphertext for the output"))?
        .clone();
    let output = &tx.prefix.outputs[at];
    let base = match &tx.ct {
        Ct::Null(base) | Ct::Fcmp { base, .. } => base,
    };
    Ok(PayingOutput {
        kem,
        output_key: output.key,
        view_tag: output.view_tag,
        commitment: base.commitments[at],
        enc_amount: base.enc_amounts[at],
        enc_label: base.enc_labels[at],
    })
}

/// The ciphertext and its tag. The scan takes the eight body bytes and the
/// tag as separate arguments; the wire field is the two concatenated.
fn ciphertext_and_tag(field: &[u8; CT_ENC_FIELD_LEN]) -> ([u8; 8], u8) {
    let (tag, body) = field
        .split_last()
        .expect("an encrypted field carries its tag");
    (body.try_into().expect("8-byte ciphertext"), *tag)
}

/// The scanner's path over output `index_in_tx` of `tx` for `owner`:
/// decapsulate, derive, verify, decrypt, then `I = x·Hp(O)`. An `Err` is an
/// output `owner` does not own, or a transaction that is not a paying one.
fn recover(
    owner: &Owner<'_>,
    tx: &Transaction,
    index_in_tx: u64,
) -> Result<Recovered, CryptoError> {
    let paying = paying_output(tx, index_in_tx)?;
    let (enc_amount, amount_tag) = ciphertext_and_tag(&paying.enc_amount);
    let (enc_label, label_tag) = ciphertext_and_tag(&paying.enc_label);
    let combined_ss = recover_combined_ss(
        owner.x25519_sk,
        owner.ml_kem_dk,
        &paying.kem.x25519,
        &paying.kem.ml_kem,
    )?;
    let scanned = scan_output(
        owner.x25519_sk,
        owner.ml_kem_dk,
        &paying.kem.x25519,
        &paying.kem.ml_kem,
        &paying.output_key,
        &paying.commitment,
        &enc_amount,
        amount_tag,
        &enc_label,
        label_tag,
        paying.view_tag,
        owner.spend_public,
        index_in_tx,
    )?;
    let hp_of_o = shekyl_curve_generators::biased_hash_to_point(paying.output_key)
        .compress()
        .to_bytes();
    let key_image =
        compute_output_key_image(&combined_ss.0, index_in_tx, owner.spend_secret, &hp_of_o)?;
    Ok(Recovered {
        combined_ss,
        scanned,
        key_image,
    })
}

/// A watched output found in a pushed block: the transaction that listed
/// it, its index in that transaction, and its global index in the tree.
struct Located {
    tx: Transaction,
    index_in_tx: u64,
    gindex: u64,
}

/// How a built spend departs from what its prover made — each departure
/// applied **before** the slots are signed, so every signature covers it
/// and only the row the departure violates can refuse the body. Since
/// 2026-10-16 the signature sequence runs ahead of every other row
/// (`CHAIN_RULES_CRATE.md` §4.6), so a body edited *after* signing is
/// CEN-I18's whatever else is wrong with it; a wallet-made negative
/// fixture is built here, signed last.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Twist {
    /// The range proof one bit off (CEN-H19's negative fixture).
    break_range_proof: bool,
    /// The membership proof one bit off (CEN-I15's / CEN-J27's negative
    /// fixture).
    break_membership_proof: bool,
    /// The body names this `reference_block` while its path and proof were
    /// built against the real reference (CEN-I10's and CEN-I11's negative
    /// fixtures: a block the chain never held, or one too young).
    reference: Option<BlockHash>,
}

/// The wallet-side tree over a chain's mined blocks, and the facts a
/// spend of one of its coinbases needs (crate docs).
pub struct Spender {
    client: CurveTreeClient,
    /// `hashes[h]` — block `h`'s identity (the reference block's).
    hashes: Vec<BlockHash>,
    /// `coinbases[h]` — block `h`'s miner transaction.
    coinbases: Vec<Transaction>,
    /// `first_gid[h]` — the global index of block `h`'s first output
    /// (its coinbase's), dense in connect order as the store keys them.
    first_gid: Vec<u64>,
    /// The next global index — the count of outputs pushed so far.
    next: u64,
    /// Output keys to register with the tree when a pushed block lists
    /// them ([`Self::own`]).
    watched: BTreeSet<[u8; 32]>,
    /// Watched outputs a pushed block has listed, by output key.
    located: BTreeMap<[u8; 32], Located>,
    /// The id of the network the chain is: every spend this spender builds
    /// signs and proves under it (`NETWORK_IDENTITY.md` NI-Q4).
    network: shekyl_network::NetworkId,
    /// Which block a spend anchors at, by the height it connects at.
    reference: fn(BlockHeight) -> Option<BlockHeight>,
}

impl Spender {
    /// The tree after every block of `mined`, in order, from genesis, for a
    /// chain that carries `network`'s identity — its block 0 that network's
    /// table genesis, `network` the id derived from it (`NI-R10`): its
    /// spends sign and prove under `network`, so a validator of any other
    /// network refuses them (`CHAIN_FORGE.md` §6, lock 3).
    #[must_use]
    pub fn on<B: MinedBlock>(network: shekyl_network::NetworkId, mined: &[B]) -> Self {
        let mut spender = Self {
            client: CurveTreeClient::new(),
            hashes: Vec::new(),
            coinbases: Vec::new(),
            first_gid: Vec::new(),
            next: 0,
            watched: BTreeSet::new(),
            located: BTreeMap::new(),
            network,
            reference: newest_admissible_reference,
        };
        for block in mined {
            spender.push(block);
        }
        spender
    }

    /// The id of the network the chain is: what a join's registered hash
    /// binds ([`crate::Persona::join`]).
    #[must_use]
    pub fn network(&self) -> &shekyl_network::NetworkId {
        &self.network
    }

    /// This spender with its spends anchored where a wallet anchors them
    /// ([`wallet_reference`]), not at the newest block the rules admit.
    #[must_use]
    pub fn anchored_as_a_wallet(mut self) -> Self {
        self.reference = wallet_reference;
        self
    }

    /// Watch for `output_key`: when a pushed block lists it, the tree
    /// registers it as owned (so its path material is captured) and
    /// [`Self::owned_input`] can source it. Call before pushing the block
    /// that carries it, as a wallet names what its scan found before the
    /// block is folded in.
    pub fn own(&mut self, output_key: [u8; 32]) {
        self.watched.insert(output_key);
    }

    /// Feed the next mined block to the wallet-side tree, exactly as the
    /// engine's ingest would: the miner transaction first, then the listed
    /// bodies, each with its `0x07` leaf field.
    pub fn push<B: MinedBlock>(&mut self, mined: &B) {
        let height = mined.height().to_raw();
        assert_eq!(
            height,
            self.hashes.len() as u64,
            "blocks are pushed consecutively from genesis"
        );
        let miner_transaction = mined.miner_transaction();
        let mut leaf_blobs: Vec<Vec<u8>> = Vec::new();
        let mut raw: Vec<Vec<RawOutput>> = Vec::new();
        let txs: Vec<&Transaction> = std::iter::once(miner_transaction)
            .chain(mined.listed().iter())
            .collect();
        for tx in &txs {
            let fields = parse(&tx.prefix.extra).expect("a mined transaction's extra parses");
            leaf_blobs.push(
                admitted_leaf_blob(&fields, tx.prefix.outputs.len()).expect("admitted leaf field"),
            );
            let commitments = match &tx.ct {
                Ct::Null(base) | Ct::Fcmp { base, .. } => &base.commitments,
            };
            raw.push(
                tx.prefix
                    .outputs
                    .iter()
                    .zip(commitments)
                    .map(|(output, commitment)| RawOutput {
                        output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(output.key),
                        commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(
                            *commitment,
                        )),
                        target: TargetKind::TaggedKey,
                    })
                    .collect(),
            );
        }
        let inputs: Vec<TxLeafInputs<'_>> = txs
            .iter()
            .enumerate()
            .map(|(i, _)| TxLeafInputs {
                is_miner: i == 0,
                tx_hash: None,
                leaf_entry_blob: Some(leaf_blobs[i].as_slice()),
                outputs: raw[i].as_slice(),
            })
            .collect();
        // The miner's wallet names its coinbase before the block is folded
        // in, as a wallet's refresh does with what its scan found: the tree
        // captures path material only for outputs it has been told about,
        // and told now, this one is captured as its chunks close. The store
        // keys outputs dense in connect order, so the coinbase's index is
        // the running count — and every watched output the block lists is
        // named alongside it, at its own dense index.
        let mut owned = vec![(
            Gindex::from_raw(self.next),
            shekyl_curve_tree::OneTimePubkey::from_bytes(miner_transaction.prefix.outputs[0].key),
        )];
        let mut gindex = self.next;
        for tx in &txs {
            for (index_in_tx, output) in tx.prefix.outputs.iter().enumerate() {
                if self.watched.remove(&output.key) {
                    owned.push((
                        Gindex::from_raw(gindex),
                        shekyl_curve_tree::OneTimePubkey::from_bytes(output.key),
                    ));
                    self.located.insert(
                        output.key,
                        Located {
                            tx: (*tx).clone(),
                            index_in_tx: index_in_tx as u64,
                            gindex,
                        },
                    );
                }
                gindex += 1;
            }
        }
        self.client
            .sync_owned(&owned)
            .expect("the wallet-side tree registers the coinbase and the watched outputs");
        self.client
            .ingest_block(BlockLeaves {
                height: shekyl_curve_tree::BlockHeight::from_raw(height),
                hash: mined.hash(),
                // Blocks arrive consecutively from genesis, so the last one
                // pushed is this block's parent.
                previous: self.hashes.last().copied(),
                txs: &inputs,
            })
            .expect("the wallet-side tree ingests a mined block");
        // The store keys outputs dense in connect order (SOK-2): this
        // block's coinbase output is the next index, and the block's outputs
        // advance the counter.
        self.first_gid.push(self.next);
        self.next += txs
            .iter()
            .map(|tx| tx.prefix.outputs.len() as u64)
            .sum::<u64>();
        self.hashes.push(mined.hash());
        self.coinbases.push(miner_transaction.clone());
    }

    /// [`Self::push`], then hold the ingested root equal to `expected`.
    ///
    /// `expected` is the root the other tree recorded going into this
    /// height: the store header's `curve_tree_root`, or the validator
    /// tree's root going into the height. A disagreement is the block
    /// that opened it.
    pub fn push_agreeing<B: MinedBlock>(&mut self, mined: &B, expected: CurveTreeRoot) {
        let height = mined.height();
        self.push(mined);
        assert_eq!(
            self.root_at(height),
            expected,
            "height {height:?}: the wallet-side tree agrees on the root going in"
        );
    }

    /// The wallet-side tree's root going into `height` — the state the
    /// header at `height` commits to, keyed as the store's `root_at` is.
    #[must_use]
    pub fn root_at(&self, height: BlockHeight) -> CurveTreeRoot {
        self.client
            .root_at(shekyl_curve_tree::BlockHeight::from_raw(height.to_raw()))
            .expect("a height at or below the ingested tip")
    }

    /// A spend of block `height`'s coinbase, listed in the block connecting
    /// at `connecting`, paying `fee` and the rest back to the miner in two
    /// outputs. Anchored at the newest admissible reference (CEN-I11),
    /// whose root is the wallet-side tree's at that height.
    #[must_use]
    pub fn spend_coinbase(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
    ) -> Transaction {
        self.spend_coinbase_to_drawn(
            None,
            wallet,
            height,
            connecting,
            fee,
            None,
            wallet.recipient(),
        )
    }

    /// [`Self::spend_coinbase`] with its range proof one bit off what the
    /// prover made, signed **after** the flip: the wallet-made body of a
    /// producer who lists a bad range proof under valid signatures. Every
    /// other row passes it — the membership proof is over the prefix, the
    /// signatures cover the flipped prunable region — so CEN-H19's
    /// verification half is the only row that can refuse it. A proof
    /// flipped after signing is CEN-I18's refusal, at the slot loop, and
    /// never reaches the batch.
    #[must_use]
    pub fn spend_coinbase_breaking_range_proof(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
    ) -> Transaction {
        self.spend_coinbase_breaking_range_proof_drawn(None, wallet, height, connecting, fee)
    }

    pub(crate) fn spend_coinbase_breaking_range_proof_drawn(
        &self,
        seeds: Option<SpendSeeds>,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
    ) -> Transaction {
        let sourced = vec![self.source_coinbase(wallet, height, connecting)];
        SpendShape {
            seeds,
            connecting,
            fee,
            bond: None,
            recipient: wallet.recipient(),
            outputs: 2,
            split: Split::Even,
            twist: Twist {
                break_range_proof: true,
                ..Twist::default()
            },
        }
        .spend(sourced)
    }

    /// [`Self::spend_coinbase`] naming `reference` as its `reference_block`
    /// — the path and the proof built against the real reference, the
    /// body signed **after** the name moved, so every signature covers it:
    /// the wallet-made body of a producer who anchors on a block the chain
    /// never held (CEN-I10) or one too young (CEN-I11). A reference moved
    /// after signing is CEN-I18's refusal, at the slot loop, since the
    /// signing preimage covers it.
    #[must_use]
    pub fn spend_coinbase_referencing(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        reference: BlockHash,
    ) -> Transaction {
        self.spend_coinbase_referencing_drawn(None, wallet, height, connecting, fee, reference)
    }

    pub(crate) fn spend_coinbase_referencing_drawn(
        &self,
        seeds: Option<SpendSeeds>,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        reference: BlockHash,
    ) -> Transaction {
        let sourced = vec![self.source_coinbase(wallet, height, connecting)];
        SpendShape {
            seeds,
            connecting,
            fee,
            bond: None,
            recipient: wallet.recipient(),
            outputs: 2,
            split: Split::Even,
            twist: Twist {
                reference: Some(reference),
                ..Twist::default()
            },
        }
        .spend(sourced)
    }

    /// [`Self::spend_coinbase_posting`] with its membership proof one bit
    /// off what the prover made, signed **after** the flip: the wallet-made
    /// body of a producer whose funding proof does not verify under valid
    /// signatures. On a spend the row is CEN-I15's; on a bond post the
    /// funding half's, CEN-J27 — the first row that reads what changed. A
    /// proof flipped after signing is CEN-I18's refusal.
    #[must_use]
    pub fn spend_coinbase_posting_breaking_membership_proof(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        bond: Option<&PostedBond<'_>>,
    ) -> Transaction {
        self.spend_coinbase_posting_breaking_membership_proof_drawn(
            None, wallet, height, connecting, fee, bond,
        )
    }

    pub(crate) fn spend_coinbase_posting_breaking_membership_proof_drawn(
        &self,
        seeds: Option<SpendSeeds>,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        bond: Option<&PostedBond<'_>>,
    ) -> Transaction {
        let sourced = vec![self.source_coinbase(wallet, height, connecting)];
        SpendShape {
            seeds,
            connecting,
            fee,
            bond,
            recipient: wallet.recipient(),
            outputs: 2,
            split: Split::Even,
            twist: Twist {
                break_membership_proof: true,
                ..Twist::default()
            },
        }
        .spend(sourced)
    }

    /// [`Self::spend_coinbase`] with an archival bond post riding it
    /// (DRS-E4 commit 4; the ingest's `scenario_archival`): the post is the prefix's one
    /// extra input, its term sits on the side its kind fixes — a credit is a
    /// sink the outputs shrink by, a debit a source they grow by — and the
    /// bond slot is the last `pqc_auths` entry, signed by the key the post
    /// names over the same phase-1 payload hash the spend's own slot signs.
    /// That is `shekyl-engine-core`'s `bond_post_assemble` shape; with no
    /// post the bytes are [`Self::spend_coinbase`]'s exactly (the `_with_*`
    /// builders are the plain ones with empty extras).
    #[must_use]
    pub fn spend_coinbase_posting(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        bond: Option<&PostedBond<'_>>,
    ) -> Transaction {
        self.spend_coinbase_to_drawn(
            None,
            wallet,
            height,
            connecting,
            fee,
            bond,
            wallet.recipient(),
        )
    }

    /// [`Self::spend_coinbase_posting`] over several blocks' coinbases, two
    /// outputs to the miner. A release spends two ([`shekyl_archival_retention::persona_shape`],
    /// CEN-H22), so a chain whose subject is the release and not where its
    /// coins came from rides it on two coinbases. The post is the vin after
    /// the spends.
    #[must_use]
    pub fn spend_coinbases_posting(
        &self,
        wallet: &MinerWallet,
        heights: &[BlockHeight],
        connecting: BlockHeight,
        fee: u64,
        bond: &PostedBond<'_>,
    ) -> Transaction {
        let sourced = heights
            .iter()
            .map(|&height| self.source_coinbase(wallet, height, connecting))
            .collect();
        Self::spend_owned_posting_drawn(None, sourced, connecting, fee, bond, wallet.recipient())
    }

    /// `spent` with its authorizations replaced by ones that verify under
    /// `network`. The proof bytes stay the ones `spent` carries, which this
    /// spender made under its own id.
    ///
    /// The production builder refuses to sign under an id other than the
    /// one the proof was made over (`open_spend` holds the two
    /// `tx_signable`s equal). This re-signs after that check: the payload
    /// hashes are the wire's own under `network`, the spend slots are the
    /// coinbase's keys, and the bond slot, when `bond` is set, is the
    /// persona's. Under `network`, [`shekyl_chain_rules::judge_lone_stateless`]
    /// verifies those signatures and names the proof row when `network` is
    /// not this chain's id.
    ///
    /// # Panics
    ///
    /// If `spent`'s auth slots are not this coinbase spend plus `bond`, or
    /// a replaced signature's public key is not the key already on the slot.
    #[must_use]
    pub fn signed_under(
        &self,
        spent: &Transaction,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        bond: Option<&PostedBond<'_>>,
        network: &shekyl_network::NetworkId,
    ) -> Transaction {
        self.signed_under_drawn(None, spent, wallet, height, connecting, bond, network)
    }

    /// [`Self::signed_under`] with the spend slots' ML-DSA randomness taken
    /// from `seeds` when present. A re-sign is a different statement from the
    /// spend that made the proof, so it takes its own seeds, drawn for this
    /// call. The bond slot, when `bond` is set, signs with the persona's own
    /// draw. `None` draws the spend slots from the OS.
    #[allow(
        clippy::too_many_arguments,
        reason = "signed_under's arguments, plus the one re-sign's seeds"
    )]
    pub(crate) fn signed_under_drawn(
        &self,
        seeds: Option<&SpendSeeds>,
        spent: &Transaction,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        bond: Option<&PostedBond<'_>>,
        network: &shekyl_network::NetworkId,
    ) -> Transaction {
        let coinbase = self.source_coinbase(wallet, height, connecting);
        Self::owned_signed_under_drawn(seeds, spent, vec![coinbase], bond, network)
    }

    /// [`Self::signed_under`] for a body that spends `sourced`, the outputs
    /// this spender sourced for it.
    ///
    /// # Panics
    ///
    /// As [`Self::signed_under`].
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "the inputs were sourced from this spender; the call stays a method"
    )]
    pub fn owned_signed_under(
        &self,
        spent: &Transaction,
        sourced: Vec<Sourced>,
        bond: Option<&PostedBond<'_>>,
        network: &shekyl_network::NetworkId,
    ) -> Transaction {
        Self::owned_signed_under_drawn(None, spent, sourced, bond, network)
    }

    fn owned_signed_under_drawn(
        seeds: Option<&SpendSeeds>,
        spent: &Transaction,
        mut sourced: Vec<Sourced>,
        bond: Option<&PostedBond<'_>>,
        network: &shekyl_network::NetworkId,
    ) -> Transaction {
        // The body's input order (CEN-I5), as the spend that made it sorted.
        sourced.sort_by(|a, b| b.key_image.as_bytes().cmp(a.key_image.as_bytes()));
        let spend_inputs: Vec<SpendInput> = sourced.into_iter().map(|s| s.input).collect();
        let hashes = spent.pqc_signing_payload_hashes(network);
        let extra = usize::from(bond.is_some());
        assert_eq!(
            hashes.len(),
            spend_inputs.len() + extra,
            "the body has one auth per spend input and one per bond slot"
        );
        let n_spend = spend_inputs.len();
        let spend_auths = match seeds {
            #[cfg(feature = "seeded-rng")]
            Some(seeds) => shekyl_tx_builder::sign_pqc_auths_seeded(
                &seeds.slots,
                &hashes[..n_spend],
                &spend_inputs,
            ),
            _ => sign_pqc_auths(&hashes[..n_spend], &spend_inputs),
        }
        .expect("the spent outputs' keys sign under the named network");
        let mut body = spent.clone();
        let Ct::Fcmp { pqc_auths, .. } = &mut body.ct else {
            panic!("a spend carries FCMP authorizations");
        };
        for (auth, slot) in spend_auths.iter().zip(pqc_auths.iter()) {
            assert_eq!(
                auth.public_key, slot.hybrid_public_key,
                "the spend slot's key is the one the body carries"
            );
        }
        for (slot, auth) in pqc_auths.iter_mut().zip(spend_auths) {
            slot.hybrid_signature = auth.signature;
        }
        if let Some(posted) = bond {
            let slot = pqc_auths.last_mut().expect("the bond slot");
            assert_eq!(
                slot.hybrid_public_key, posted.slot_pk,
                "the bond slot's key is the persona's"
            );
            slot.hybrid_signature = posted.sign_slot(&hashes[spend_inputs.len()]);
        }
        let bytes = body.serialize();
        Transaction::from_bytes(&bytes).expect("the re-signed spend parses")
    }

    /// Source an output for spending: the scanner's recovery of what `tx`'s
    /// output `index_in_tx` holds for `owner`, its key image, and its path
    /// from the wallet-side tree at this spender's reference for
    /// `connecting`: the newest CEN-I11 admits, unless it is
    /// [`Self::anchored_as_a_wallet`].
    fn source(
        &self,
        owner: &Owner<'_>,
        tx: &Transaction,
        index_in_tx: u64,
        gindex: u64,
        connecting: BlockHeight,
    ) -> Sourced {
        let at = usize::try_from(index_in_tx).expect("small");
        let output = &tx.prefix.outputs[at];
        let base = match &tx.ct {
            Ct::Null(base) | Ct::Fcmp { base, .. } => base,
        };
        let commitment = base.commitments[at];
        let Recovered {
            combined_ss,
            scanned,
            key_image: ki,
        } = recover(owner, tx, index_in_tx).expect("the owner owns the output");

        // The path, from the wallet-side tree at the reference height.
        let reference_height =
            (self.reference)(connecting).expect("connecting height admits a reference");
        let reference = ReferenceBlock {
            height: shekyl_curve_tree::BlockHeight::from_raw(reference_height.to_raw()),
            curve_tree_root: self.root_at(reference_height),
            block_hash: shekyl_curve_tree::BlockHash::from_bytes(
                self.hashes[usize::try_from(reference_height.to_raw()).expect("small")].to_bytes(),
            ),
        };
        let batch = self
            .client
            .assemble_paths(
                &[AssembleInput {
                    gindex: Gindex::from_raw(gindex),
                    output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(output.key),
                    commitment: shekyl_curve_tree::CommitmentBytes::from_bytes(commitment),
                }],
                &reference,
            )
            .expect("the output has matured into the tree at the reference height");
        let tree = batch.tree();
        let (_, path) = batch.into_paths().next().expect("one input, one path");
        let path = path.into_parts();
        Sourced {
            input: SpendInput {
                output_key: output.key,
                commitment,
                amount: AtomicUnits::from_raw(scanned.amount),
                spend_key_x: *ki.spend_secret_x,
                spend_key_y: scanned.y,
                commitment_mask: scanned.z,
                combined_ss: combined_ss.0.to_vec(),
                output_index: index_in_tx,
                path,
            },
            key_image: ki.key_image,
            tree: TreeContext {
                reference_block: tree.reference_block,
                tree_root: tree.tree_root,
                tree_depth: tree.tree_depth,
            },
            network: self.network,
        }
    }

    /// The output keys `owner` holds in `tx` above [`CHANGE_SPLIT_SHARE`].
    /// A change-split spend pays one, the change. An even split pays none
    /// when every share is the share itself, and several when the last
    /// output carries the remainder above it. A reader that walks a forged
    /// prefix asks this rather than re-deriving the share
    /// (`CHAIN_FORGE.md` `CF-7`).
    #[must_use]
    pub fn outputs_above_share(owner: &Owner<'_>, tx: &Transaction) -> Vec<[u8; 32]> {
        tx.prefix
            .outputs
            .iter()
            .enumerate()
            .filter_map(|(index, output)| {
                let index = u64::try_from(index).expect("an output index fits");
                let above = Self::scan_owned(owner, tx, index)
                    .is_some_and(|(_, amount)| amount.to_raw() > CHANGE_SPLIT_SHARE);
                above.then_some(output.key)
            })
            .collect()
    }

    /// What output `index_in_tx` of `tx` carries for `owner`, as the
    /// scanner recovers it: its key image and its amount. `None` for an
    /// output `owner` does not own. No path is assembled: a reader that
    /// walks a chain's spends to learn which outputs they took and paid
    /// (the chain forge's resume, `CHAIN_FORGE.md` `CF-7`).
    #[must_use]
    pub fn scan_owned(
        owner: &Owner<'_>,
        tx: &Transaction,
        index_in_tx: u64,
    ) -> Option<(KeyImage, AtomicUnits)> {
        recover(owner, tx, index_in_tx).ok().map(|recovered| {
            (
                recovered.key_image.key_image,
                AtomicUnits::from_raw(recovered.scanned.amount),
            )
        })
    }

    /// The key image of a watched output ([`Self::own`]) a pushed block
    /// has listed, for `owner`. Panics if no pushed block listed
    /// `output_key` or `owner` does not own it.
    #[must_use]
    pub fn owned_key_image(&self, owner: &Owner<'_>, output_key: [u8; 32]) -> KeyImage {
        let located = self
            .located
            .get(&output_key)
            .expect("a watched output some pushed block listed");
        Self::scan_owned(owner, &located.tx, located.index_in_tx)
            .expect("the owner owns the watched output")
            .0
    }

    /// Source a watched output ([`Self::own`]) that a pushed block has
    /// listed, for `owner`, anchored for a spend connecting at
    /// `connecting`. Panics if no pushed block listed `output_key`.
    #[must_use]
    pub fn owned_input(
        &self,
        owner: &Owner<'_>,
        output_key: [u8; 32],
        connecting: BlockHeight,
    ) -> Sourced {
        let located = self
            .located
            .get(&output_key)
            .expect("a watched output some pushed block listed");
        self.source(
            owner,
            &located.tx,
            located.index_in_tx,
            located.gindex,
            connecting,
        )
    }

    /// [`Self::spend_coinbase_posting`] paying `recipient` instead of the
    /// miner (E6 slice 8 row 7): the two outputs are addressed to the
    /// recipient's keys, each with its own KEM ciphertext and leaf entry,
    /// so a persona can be funded by a coinbase spend and later source
    /// them through [`Self::owned_input`].
    #[must_use]
    pub fn spend_coinbase_to(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        bond: Option<&PostedBond<'_>>,
        recipient: &Recipient,
    ) -> Transaction {
        self.spend_coinbase_to_drawn(None, wallet, height, connecting, fee, bond, recipient)
    }

    /// [`Self::spend_coinbase_to`] from `seeds` when present, else the OS.
    #[allow(
        clippy::too_many_arguments,
        reason = "spend_coinbase_to's arguments, plus the one spend's seeds"
    )]
    pub(crate) fn spend_coinbase_to_drawn(
        &self,
        seeds: Option<SpendSeeds>,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        bond: Option<&PostedBond<'_>>,
        recipient: &Recipient,
    ) -> Transaction {
        let sourced = vec![self.source_coinbase(wallet, height, connecting)];
        SpendShape {
            seeds,
            connecting,
            fee,
            bond,
            recipient,
            outputs: 2,
            split: Split::Even,
            twist: Twist::default(),
        }
        .spend(sourced)
    }

    /// A spend of watched outputs ([`Self::own`], sourced by
    /// [`Self::owned_input`]), every path assembled for the block
    /// connecting at `connecting`, paying `fee` to the chain and the rest
    /// to `recipient` in two outputs. The fan-out a fixture chain grows its
    /// spendable outputs by: each spend of one output leaves two, which the
    /// caller watches before the block that lists them is pushed.
    ///
    /// The inputs were sourced from this spender. The body does not read it
    /// again; the method stays on [`Spender`] so the call reads as the
    /// spender's.
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "the inputs were sourced from this spender; the call stays a method"
    )]
    pub fn spend_owned(
        &self,
        sourced: Vec<Sourced>,
        connecting: BlockHeight,
        fee: u64,
        recipient: &Recipient,
    ) -> Transaction {
        Self::spend_owned_drawn(None, sourced, connecting, fee, recipient)
    }

    pub(crate) fn spend_owned_drawn(
        seeds: Option<SpendSeeds>,
        sourced: Vec<Sourced>,
        connecting: BlockHeight,
        fee: u64,
        recipient: &Recipient,
    ) -> Transaction {
        Self::spend_owned_paying_drawn(seeds, sourced, connecting, fee, recipient, 2)
    }

    /// Block `height`'s coinbase paying `persona` one output of `amount` and
    /// the rest, less `fee`, back to the miner: the transfer a wallet funds
    /// a persona's plan with. Yields the body and the key of the output
    /// that pays the persona.
    #[must_use]
    pub fn spend_coinbase_funding(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        persona: &Recipient,
        amount: u64,
    ) -> (Transaction, [u8; 32]) {
        self.spend_coinbase_funding_drawn(None, wallet, height, connecting, fee, persona, amount)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "spend_coinbase_funding's arguments, plus the one spend's seeds"
    )]
    pub(crate) fn spend_coinbase_funding_drawn(
        &self,
        seeds: Option<SpendSeeds>,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        persona: &Recipient,
        amount: u64,
    ) -> (Transaction, [u8; 32]) {
        let sourced = vec![self.source_coinbase(wallet, height, connecting)];
        let (body, keys) = SpendShape {
            seeds,
            connecting,
            fee,
            bond: None,
            recipient: wallet.recipient(),
            outputs: 2,
            split: Split::Funding { persona, amount },
            twist: Twist::default(),
        }
        .spend_keyed(sourced);
        (body, keys[0])
    }

    /// [`Self::spend_owned`] with a bond post riding it: the post a
    /// wallet sends, whose spends are the persona's own coins. A join spends
    /// the one output its plan's funding paid; a release or a reinstatement
    /// spends the persona's pair. Both pay the persona two outputs.
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "the inputs were sourced from this spender; the call stays a method"
    )]
    pub fn spend_owned_posting(
        &self,
        sourced: Vec<Sourced>,
        connecting: BlockHeight,
        fee: u64,
        bond: &PostedBond<'_>,
        recipient: &Recipient,
    ) -> Transaction {
        Self::spend_owned_posting_drawn(None, sourced, connecting, fee, bond, recipient)
    }

    pub(crate) fn spend_owned_posting_drawn(
        seeds: Option<SpendSeeds>,
        sourced: Vec<Sourced>,
        connecting: BlockHeight,
        fee: u64,
        bond: &PostedBond<'_>,
        recipient: &Recipient,
    ) -> Transaction {
        assert!(!sourced.is_empty(), "a spend has an input");
        SpendShape {
            seeds,
            connecting,
            fee,
            bond: Some(bond),
            recipient,
            outputs: 2,
            split: Split::Even,
            twist: Twist::default(),
        }
        .spend(sourced)
    }

    /// [`Self::spend_owned`] paying `recipient` in `outputs` outputs, up to
    /// the output cap (`shekyl_wire`'s `MAX_OUTPUTS`): every output but the
    /// last carries an equal share of what the fee leaves, as
    /// [`Self::spend_coinbase_paying`]'s do. A chain that needs more inputs
    /// than its coinbases grows them this way: each spend of one owned
    /// output leaves `outputs` the caller can watch.
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "the inputs were sourced from this spender; the call stays a method"
    )]
    pub fn spend_owned_paying(
        &self,
        sourced: Vec<Sourced>,
        connecting: BlockHeight,
        fee: u64,
        recipient: &Recipient,
        outputs: usize,
    ) -> Transaction {
        Self::spend_owned_paying_drawn(None, sourced, connecting, fee, recipient, outputs)
    }

    /// [`Self::spend_owned`] paying `recipient` in `outputs` outputs, up to
    /// the output cap, every output but one carrying one atomic unit and
    /// that one, the change, the rest. Yields the body and the change's
    /// output key, which the body alone does not tell: outputs are placed
    /// in the order the transaction key derives.
    ///
    /// The shape a chain that grows its inputs from owned outputs spends
    /// once it has enough of them: the inputs' value stays in one output,
    /// less the fee, where an equal split would leave each output a share
    /// too small to pay the next spend's fee.
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "the inputs were sourced from this spender; the call stays a method"
    )]
    pub fn spend_owned_with_change(
        &self,
        sourced: Vec<Sourced>,
        connecting: BlockHeight,
        fee: u64,
        recipient: &Recipient,
        outputs: usize,
    ) -> (Transaction, [u8; 32]) {
        Self::spend_owned_with_change_drawn(None, sourced, connecting, fee, recipient, outputs)
    }

    pub(crate) fn spend_owned_with_change_drawn(
        seeds: Option<SpendSeeds>,
        sourced: Vec<Sourced>,
        connecting: BlockHeight,
        fee: u64,
        recipient: &Recipient,
        outputs: usize,
    ) -> (Transaction, [u8; 32]) {
        assert!(!sourced.is_empty(), "a spend has an input");
        let (body, keys) = SpendShape {
            seeds,
            connecting,
            fee,
            bond: None,
            recipient,
            outputs,
            split: Split::Change,
            twist: Twist::default(),
        }
        .spend_keyed(sourced);
        let change = *keys.last().expect("a spend pays an output");
        (body, change)
    }

    pub(crate) fn spend_owned_paying_drawn(
        seeds: Option<SpendSeeds>,
        sourced: Vec<Sourced>,
        connecting: BlockHeight,
        fee: u64,
        recipient: &Recipient,
        outputs: usize,
    ) -> Transaction {
        assert!(!sourced.is_empty(), "a spend has an input");
        SpendShape {
            seeds,
            connecting,
            fee,
            bond: None,
            recipient,
            outputs,
            split: Split::Even,
            twist: Twist::default(),
        }
        .spend(sourced)
    }

    /// A spend of several blocks' coinbases in **one** transaction, listed
    /// in the block connecting at `connecting`, paying `fee` and the rest
    /// back to the miner in two outputs — the multi-input shape, up to the
    /// prover's `shekyl_fcmp::MAX_INPUTS` (CEN-I4's cap). Each input
    /// carries its own `pqc_auths` slot, so the body's archival length
    /// grows by a hybrid key and signature per input; this is how a
    /// fixture chain reaches an archival length with bytes every landed
    /// rule verifies, rather than by padding a region none does.
    ///
    /// Yields the body and the coinbase heights **in the body's input
    /// order** — the inputs are sorted by key image (CEN-I5), not listed
    /// as asked — so a caller pairing each input's key image with the
    /// coinbase it spends reads the pairing here rather than deriving it.
    #[must_use]
    pub fn spend_coinbases(
        &self,
        wallet: &MinerWallet,
        heights: &[BlockHeight],
        connecting: BlockHeight,
        fee: u64,
    ) -> (Transaction, Vec<BlockHeight>) {
        self.spend_coinbases_drawn(None, wallet, heights, connecting, fee)
    }

    pub(crate) fn spend_coinbases_drawn(
        &self,
        seeds: Option<SpendSeeds>,
        wallet: &MinerWallet,
        heights: &[BlockHeight],
        connecting: BlockHeight,
        fee: u64,
    ) -> (Transaction, Vec<BlockHeight>) {
        assert!(!heights.is_empty(), "a spend has an input");
        let pairs: Vec<(BlockHeight, Sourced)> = heights
            .iter()
            .map(|&height| (height, self.source_coinbase(wallet, height, connecting)))
            .collect();
        // `spend_sourced` is the one CEN-I5 sort. Heights come back from the
        // encoded body's key images, so a sort here would have to stay
        // identical to that one or the pairing would describe a different order.
        let height_of: BTreeMap<KeyImage, BlockHeight> = pairs
            .iter()
            .map(|(height, source)| (source.key_image, *height))
            .collect();
        assert_eq!(
            height_of.len(),
            pairs.len(),
            "each spent coinbase has its own key image"
        );
        let inputs: Vec<Sourced> = pairs.into_iter().map(|(_, source)| source).collect();
        let tx = SpendShape {
            seeds,
            connecting,
            fee,
            bond: None,
            recipient: wallet.recipient(),
            outputs: 2,
            split: Split::Even,
            twist: Twist::default(),
        }
        .spend(inputs);
        let spent_heights: Vec<BlockHeight> = tx
            .prefix
            .inputs
            .iter()
            .filter_map(|input| match input {
                Input::ToKey { key_image, .. } => Some(
                    height_of
                        .get(&KeyImage::from_bytes(*key_image))
                        .copied()
                        .expect("the body's key image is one of the spent coinbases"),
                ),
                _ => None,
            })
            .collect();
        assert_eq!(
            spent_heights.len(),
            height_of.len(),
            "a coinbase spend lists only the spent coinbases"
        );
        (tx, spent_heights)
    }

    /// A spend of block `height`'s coinbase paying `outputs` outputs back
    /// to the miner, up to the output cap (`shekyl_wire`'s `MAX_OUTPUTS`): the
    /// shape with the most range proof, outputs and tree leaves a
    /// transaction can carry. Every output but the last carries an equal
    /// share of what the fee leaves, each with its own KEM ciphertext and
    /// leaf entry, as the two-output builders' do.
    #[must_use]
    pub fn spend_coinbase_paying(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        outputs: usize,
    ) -> Transaction {
        self.spend_coinbase_paying_drawn(None, wallet, height, connecting, fee, outputs)
    }

    pub(crate) fn spend_coinbase_paying_drawn(
        &self,
        seeds: Option<SpendSeeds>,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
        fee: u64,
        outputs: usize,
    ) -> Transaction {
        let sourced = vec![self.source_coinbase(wallet, height, connecting)];
        SpendShape {
            seeds,
            connecting,
            fee,
            bond: None,
            recipient: wallet.recipient(),
            outputs,
            split: Split::Even,
            twist: Twist::default(),
        }
        .spend(sourced)
    }

    /// The key image of block `height`'s coinbase when `wallet` holds it.
    ///
    /// One ML-KEM decapsulation, then the output-key check
    /// ([`held_key_image`]). [`HeldKeyImage::NotHeld`] is a coinbase that
    /// opened and is not this wallet's. `Err` is a coinbase that did not
    /// open — a missing ciphertext, a low-order point, a decapsulation
    /// failure — and a replay must not treat that as "not mine".
    pub fn coinbase_key_image(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
    ) -> Result<HeldKeyImage, CryptoError> {
        // A coinbase pays its one output at index 0.
        const COINBASE_OUTPUT: u64 = 0;
        let coinbase = &self.coinbases[usize::try_from(height.to_raw()).expect("small")];
        let paying = paying_output(coinbase, COINBASE_OUTPUT)?;
        let owner = Owner::miner(wallet);
        held_key_image(
            &HoldingSpendKey {
                x25519_sk: owner.x25519_sk,
                ml_kem_dk: owner.ml_kem_dk,
                spend_public: owner.spend_public,
                spend_secret: owner.spend_secret,
            },
            &KeyImageOutput {
                kem_ct_x25519: &paying.kem.x25519,
                kem_ct_ml_kem: &paying.kem.ml_kem,
                output_key: &paying.output_key,
                view_tag: paying.view_tag,
                output_index: COINBASE_OUTPUT,
            },
        )
    }

    /// Block `height`'s coinbase sourced for the miner, for a spend
    /// connecting at `connecting`.
    fn source_coinbase(
        &self,
        wallet: &MinerWallet,
        height: BlockHeight,
        connecting: BlockHeight,
    ) -> Sourced {
        let coinbase = &self.coinbases[usize::try_from(height.to_raw()).expect("small")];
        let gindex = self.first_gid[usize::try_from(height.to_raw()).expect("small")];
        self.source(&Owner::miner(wallet), coinbase, 0, gindex, connecting)
    }
}

/// One spend's shape: everything a [`Spender`] builder hands the body the
/// builders share, besides the inputs. A value, so the body takes the
/// spend's seeds by move and nothing else is threaded through by hand.
struct SpendShape<'a> {
    /// The seeds the caller drew for this one spend. `None` draws from the
    /// OS, as the production signers do.
    seeds: Option<SpendSeeds>,
    /// The height the block listing this spend connects at. The seeded
    /// transaction-key pin reads it; an unseeded build draws from the OS.
    #[cfg_attr(
        not(feature = "seeded-rng"),
        allow(
            dead_code,
            reason = "the seeded transaction-key pin is the only reader of the connecting height"
        )
    )]
    connecting: BlockHeight,
    /// The fee paid to the chain.
    fee: u64,
    /// A bond post riding the spend.
    bond: Option<&'a PostedBond<'a>>,
    /// Who the outputs pay.
    recipient: &'a Recipient,
    /// How many outputs.
    outputs: usize,
    /// How what the fee leaves is divided over them.
    split: Split<'a>,
    /// A negative fixture's departure ([`Twist`]).
    twist: Twist,
}

/// How a spend divides what its fee and bond leave over its outputs.
#[derive(Clone, Copy)]
enum Split<'a> {
    /// Every output but the last an equal share, the last the rest: at
    /// two outputs, a payment of half and the change.
    Even,
    /// Every output but the last [`CHANGE_SPLIT_SHARE`], the last the
    /// rest: the change, which keeps the inputs' value in one output.
    Change,
    /// The first output pays `persona` the amount, the second the rest to
    /// the shape's recipient: a plan's funding and its change.
    Funding {
        /// Who the first output pays.
        persona: &'a Recipient,
        /// What it carries.
        amount: u64,
    },
}

/// What [`Split::Change`] pays every output but the change: one atomic
/// unit, the least an output carries (the tx-builder refuses a zero one).
const CHANGE_SPLIT_SHARE: u64 = 1;

/// Mixed into the low eight bytes of a seeded spend's pin. A small height
/// stays non-zero, and the tag is not the coinbase harness's `0x0A` fill.
#[cfg(feature = "seeded-rng")]
const SPEND_TX_KEY_HEIGHT_TAG: u64 = 0x5e00_0000_0000_0000;

/// The group order is `2^252 + …`. Clearing the top four bits of a scalar
/// encoding keeps it below `2^252`, so the bytes are already canonical and
/// [`TxKey::seeded`] stores them unchanged.
#[cfg(feature = "seeded-rng")]
const CANONICAL_SCALAR_TOP_MASK: u8 = 0x0F;

/// The transaction key of one spend.
///
/// A seeded plan pins the key from the connecting height and the spend's
/// first key image, so a chain built twice is the same chain and two spends
/// in one block are not built from one key. The plan's own bytes stay the
/// proof nonces ([`SpendSeeds`]); they are not this key. Its presence is
/// what selects the pin. An absent plan draws from the OS, as a build
/// without `seeded-rng` does for every spend.
///
/// The first key image is the spend's identity after the CEN-I5 sort — the
/// largest, and no two spends share one. Height alone is not enough: two
/// spends in one block to one recipient would derive the same output keys.
///
/// # Panics
///
/// When the OS's random source fails on the unpinned path. A harness with
/// no randomness builds nothing.
#[cfg(feature = "seeded-rng")]
fn spend_tx_key(
    seeds: Option<&SpendSeeds>,
    connecting: BlockHeight,
    first_key_image: &KeyImage,
) -> TxKey {
    if seeds.is_some() {
        TxKey::seeded(spend_tx_key_bytes(connecting, first_key_image))
    } else {
        TxKey::random().expect("the OS draws a key")
    }
}

/// Height in the low eight bytes, the first key image in the rest, the top
/// four bits clear ([`CANONICAL_SCALAR_TOP_MASK`]).
#[cfg(feature = "seeded-rng")]
fn spend_tx_key_bytes(connecting: BlockHeight, first_key_image: &KeyImage) -> [u8; TX_KEY_LEN] {
    let mut pinned = [0u8; TX_KEY_LEN];
    pinned[..8].copy_from_slice(&(SPEND_TX_KEY_HEIGHT_TAG ^ connecting.to_raw()).to_le_bytes());
    pinned[8..].copy_from_slice(&first_key_image.as_bytes()[8..]);
    pinned[TX_KEY_LEN - 1] &= CANONICAL_SCALAR_TOP_MASK;
    pinned
}

/// Every spend draws from the OS. The seeded pin does not exist in this build.
///
/// # Panics
///
/// When the OS's random source fails. A harness with no randomness builds
/// nothing.
#[cfg(not(feature = "seeded-rng"))]
fn spend_tx_key() -> TxKey {
    TxKey::random().expect("the OS draws a key")
}

impl SpendShape<'_> {
    /// The spend of `sourced` in this shape — one or more inputs, every path assembled
    /// against the same reference — paying `fee` to the chain and the rest
    /// to `recipient` in two outputs, with `bond` riding it if given. The
    /// body every `spend_*` builder hands out.
    fn spend(self, sourced: Vec<Sourced>) -> Transaction {
        self.spend_keyed(sourced).0
    }

    /// [`Self::spend`], and each payment's output key, in payment order:
    /// the body alone does not tell which output is which.
    fn spend_keyed(self, mut sourced: Vec<Sourced>) -> (Transaction, Vec<[u8; 32]>) {
        let SpendShape {
            seeds,
            fee,
            bond,
            recipient,
            outputs,
            split,
            twist,
            #[cfg(feature = "seeded-rng")]
            connecting,
            #[cfg(not(feature = "seeded-rng"))]
                connecting: _,
        } = self;
        assert!(
            (2..=shekyl_wire::transaction::MAX_OUTPUTS).contains(&outputs),
            "a spend pays two outputs at least and the output cap at most"
        );
        // A release pays its two outputs to the slot's exit keys under the
        // slot's release key: the outputs its join registered (CEN-J38).
        let release = bond.and_then(|b| b.release_outputs.as_ref());
        if release.is_some() {
            assert!(
                outputs == RELEASE_OUTPUTS && !matches!(split, Split::Funding { .. }),
                "a release pays its two registered outputs"
            );
        }
        let recipient = release.map_or(recipient, |r| &r.exit);
        // Inputs in strict-descending key-image order (CEN-I5), as the
        // engine's `sign_bridge` orders them before signing; the prefix
        // hash, the signer's inputs and the pseudo-outs all follow it.
        sourced.sort_by(|a, b| b.key_image.as_bytes().cmp(a.key_image.as_bytes()));
        let mut tree = sourced[0].tree.clone();
        assert!(
            sourced
                .iter()
                .all(|s| s.tree.reference_block == tree.reference_block
                    && s.tree.tree_root == tree.tree_root
                    && s.tree.tree_depth == tree.tree_depth),
            "every input's path is assembled against the one reference"
        );
        // One chain, one network: the spend signs and proves under it.
        let network = sourced[0].network;
        assert!(
            sourced.iter().all(|s| s.network == network),
            "every input is sourced from the one chain"
        );
        // The name moves after the path was assembled against the real
        // reference, before signing (`Twist::reference`).
        if let Some(reference) = twist.reference {
            tree.reference_block = reference;
        }
        let spend_inputs: Vec<SpendInput> = sourced.iter().map(|s| s.input.clone()).collect();
        let key_images: Vec<shekyl_types::KeyImage> = sourced.iter().map(|s| s.key_image).collect();
        let amount: u64 = spend_inputs
            .iter()
            .map(|i| i.amount.to_raw())
            .try_fold(0u64, u64::checked_add)
            .expect("the inputs' amounts sum");

        // `outputs` outputs to the recipient, each with its own KEM and leaf.
        // The balance the signer proves: `Σ amount + debit = outputs + fee +
        // credit` (`shekyl_ct_balance::verify_ct_balance`, CEN-H21's
        // equation), so what the outputs carry is what is left after the
        // fee and the post's term.
        let credit = bond
            .and_then(|b| b.credit)
            .map_or(0, |t| t.amount().to_raw());
        let debit = bond
            .and_then(|b| b.debit)
            .map_or(0, |t| t.amount().to_raw());
        let spendable = amount
            .checked_add(debit)
            .and_then(|funds| funds.checked_sub(fee))
            .and_then(|funds| funds.checked_sub(credit))
            .expect("the coinbase funds the fee and the bond credit");
        // Every output but the last carries the split's share and the last
        // the rest.
        let count = u64::try_from(outputs).expect("under the output cap");
        let share = match split {
            Split::Even => spendable / count,
            Split::Change => CHANGE_SPLIT_SHARE,
            Split::Funding { amount, .. } => {
                assert_eq!(outputs, 2, "a funding pays the persona and its change");
                amount
            }
        };
        assert!(
            share >= 1 && share * (count - 1) < spendable,
            "the spend's outputs each carry an atomic unit at least"
        );
        let amounts: Vec<u64> = (0..count)
            .map(|index| {
                if index + 1 == count {
                    spendable - share * (count - 1)
                } else {
                    share
                }
            })
            .collect();
        let tx_key = match release {
            Some(release) => release.custody.release_tx_key(),
            #[cfg(feature = "seeded-rng")]
            None => spend_tx_key(seeds.as_ref(), connecting, &key_images[0]),
            #[cfg(not(feature = "seeded-rng"))]
            None => spend_tx_key(),
        };
        // The outputs come from the one placer every wallet-built spend
        // uses, so the forge's spends are the transactions a wallet makes:
        // recipient `i` lands at position `π(i)`, the order the transaction
        // key derives (R-24), and `tx_extra` carries `R`, the KEM
        // ciphertexts and the leaf entries in that order.
        let payments: Vec<Payment<'_>> = amounts
            .iter()
            .enumerate()
            .map(|(index, &amount)| {
                let paid = match split {
                    Split::Funding { persona, .. } if index == 0 => persona,
                    _ => recipient,
                };
                Payment {
                    payee: Payee::solo(
                        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                            &paid.spend_public,
                            &paid.x25519_pk,
                            &paid.ml_kem_ek,
                            paid.claim_anchor,
                        ),
                        &SENTINEL_PLAINTEXT,
                    ),
                    amount,
                }
            })
            .collect();
        let built = BuiltSpend::build(&tx_key, &payments).expect("the outputs build");
        let paid_keys: Vec<[u8; 32]> = (0..outputs)
            .map(|payment| {
                built
                    .output_for(payment)
                    .expect("the spend pays each payment")
                    .output_key
            })
            .collect();
        let extra = built.extra().to_vec();
        let output_infos: Vec<OutputInfo> =
            built.outputs().iter().map(|o| o.info.clone()).collect();
        let output_keys: Vec<[u8; 32]> = built.outputs().iter().map(|o| o.output_key).collect();
        let view_tags: Vec<Option<u8>> = built.outputs().iter().map(|o| Some(o.view_tag)).collect();

        // Sign, then encode through the production encoder and read back.
        let extra_inputs: Vec<shekyl_wire::Input> =
            bond.map(|b| vec![b.input.clone()]).unwrap_or_default();
        let extra_input_terms: Vec<InputTerm> = bond.and_then(|b| b.debit).into_iter().collect();
        let extra_output_terms: Vec<OutputTerm> = bond.and_then(|b| b.credit).into_iter().collect();
        let key_image_bytes: Vec<[u8; 32]> = key_images.iter().map(|k| *k.as_bytes()).collect();
        let tx_prefix_hash = tx_prefix_hash_from_parts_with_extra(
            &key_image_bytes,
            &extra_inputs,
            &output_keys,
            &vec![0; outputs],
            &view_tags,
            &extra,
        )
        .expect("the prefix hashes");
        let mut signed = match &seeds {
            #[cfg(feature = "seeded-rng")]
            Some(seeds) => shekyl_tx_builder::sign_transaction_with_terms_seeded(
                &seeds.proofs,
                &network,
                tx_prefix_hash,
                &spend_inputs,
                &output_infos,
                AtomicUnits::from_raw(fee),
                &extra_input_terms,
                &extra_output_terms,
                &tree,
            ),
            _ => sign_transaction_with_terms(
                &network,
                tx_prefix_hash,
                &spend_inputs,
                &output_infos,
                AtomicUnits::from_raw(fee),
                &extra_input_terms,
                &extra_output_terms,
                &tree,
            ),
        }
        .expect("sign the spend");
        // The message the proof was made over: the transaction's
        // network-bound tx_signable (the signing envelope §2.2).
        let tx_signable = signed.tx_signable;
        if twist.break_range_proof {
            // Bit 0 of `r1`'s low byte: after `A ‖ A1 ‖ B`, so every point
            // still decompresses and the scalar stays reduced. Before
            // `open_spend`, so every signature covers the flipped proof
            // (CEN-I17 binds the prunable region by its hash) and only the
            // range proof's own equation can refuse the body.
            signed.bulletproof_plus[96] ^= 1;
        }
        if twist.break_membership_proof {
            // The proof's first byte, before `open_spend` for the same
            // reason: the signatures cover the flipped proof, and only the
            // membership verify can refuse the body.
            signed.fcmp_proof[0] ^= 1;
        }
        // One revealed key per spend input, each derived from its own
        // output's shared secret at its own index (the signer's derivation).
        // `open_spend` hashes these keys, signs the spend slots, and refuses
        // a derived key that is not the key the payload covered (CEN-I17 / I18).
        let revealed_pks: Vec<Vec<u8>> = spend_inputs
            .iter()
            .map(|input| {
                let combined64: &[u8; 64] = input.combined_ss[..]
                    .try_into()
                    .expect("a 64-byte combined shared secret");
                derive_pqc_public_key(combined64, input.output_index).expect("hybrid pk")
            })
            .collect();
        let n_spend = spend_inputs.len();
        let layout = SpendLayout {
            key_images: key_image_bytes,
            extra_inputs,
            output_amounts: vec![0; output_keys.len()],
            output_keys,
            view_tags,
            tx_extra: extra,
            fee,
            slots: AuthSlots {
                spend: revealed_pks.clone(),
                extra: bond.map(|b| vec![b.slot_pk.clone()]).unwrap_or_default(),
            },
        };
        let open = match &seeds {
            #[cfg(feature = "seeded-rng")]
            Some(seeds) => shekyl_tx_builder::open_spend_seeded(
                &seeds.slots,
                signed,
                &spend_inputs,
                layout,
                &network,
            ),
            _ => open_spend(signed, &spend_inputs, layout, &network),
        }
        .expect("the spend opens");

        // Self-check through the consensus verifier against the wallet-side
        // root at the reference height — CEN-I15's exact operation — so the
        // object handed to the caller is known sound before any rule judges
        // it. A test then holds this root equal to the store's at the same
        // height (`Spender::root_at` vs `RootAt`), which is what makes the
        // proof valid against the header the block will carry. `layers` is
        // the prover's layer count `L`; the verifier takes that same `L`.
        let pqc_scalars: Vec<PqcKeyScalar> = revealed_pks
            .iter()
            .map(|pk| PqcKeyScalar::from_pqc_public_key(pk))
            .collect();
        // A proof flipped on purpose is the one object this check must
        // not vouch for: the caller asked for a body the verifier refuses
        // (by a failed verify or a failed decode — either is the row's).
        let verified = proof::verify(
            &ShekylFcmpProof {
                data: open.fcmp_proof().to_vec(),
                num_inputs: u32::try_from(n_spend).expect("under the prover's cap"),
                tree_depth: open.layers(),
            },
            &key_images,
            open.pseudo_outs(),
            &pqc_scalars,
            &tree.tree_root,
            open.layers(),
            tx_signable,
        );
        match verified {
            Ok(true) => assert!(
                !twist.break_membership_proof,
                "a flipped membership proof must not verify"
            ),
            Ok(false) | Err(_) => assert!(
                twist.break_membership_proof,
                "the spend verifies against the wallet-side root at the reference height: {verified:?}"
            ),
        }
        // The bond slot, when present, is signed by the persona's key over
        // its own payload. A plain spend seals with no extra signature.
        let extra_signatures = match bond {
            Some(posted) => {
                let payload = open
                    .sole_extra_payload()
                    .expect("the bond slot has a payload");
                vec![posted.sign_slot(payload)]
            }
            None => Vec::new(),
        };
        let bytes = open
            .encode(extra_signatures)
            .expect("the production encoder emits the spend");
        let tx =
            Transaction::from_bytes(&bytes).expect("the encoder's bytes parse as a transaction");
        (tx, paid_keys)
    }
}

/// The seeded pin stays the bytes it was built from, including when the key
/// image's top bits sit above the group order.
#[cfg(all(test, feature = "seeded-rng"))]
mod spend_tx_key_pin {
    use super::{spend_tx_key, spend_tx_key_bytes, CANONICAL_SCALAR_TOP_MASK, TX_KEY_LEN};
    use shekyl_crypto_pq::TxKey;
    use shekyl_types::{BlockHeight, KeyImage};

    use crate::draw::SpendSeeds;

    fn image(byte: u8) -> KeyImage {
        KeyImage::from_bytes([byte; 32])
    }

    fn plan() -> SpendSeeds {
        SpendSeeds::from_parts([1; 32], [2; 32], [3; 32], [4; 32])
    }

    #[test]
    fn a_high_key_image_stays_canonical_and_rebuilds() {
        let height = BlockHeight::from_raw(7);
        let first = image(0xFF);
        let bytes = spend_tx_key_bytes(height, &first);
        assert_eq!(bytes[TX_KEY_LEN - 1] & !CANONICAL_SCALAR_TOP_MASK, 0);
        assert_eq!(
            bytes[TX_KEY_LEN - 1],
            CANONICAL_SCALAR_TOP_MASK,
            "a 0xFF key image keeps its low nibble"
        );
        let seeds = plan();
        let key = spend_tx_key(Some(&seeds), height, &first);
        assert_eq!(key.public_bytes(), TxKey::seeded(bytes).public_bytes());
        assert_eq!(
            spend_tx_key(Some(&seeds), height, &first).public_bytes(),
            key.public_bytes()
        );
    }

    #[test]
    fn height_and_key_image_each_change_the_pin() {
        let seeds = plan();
        let first = image(0x11);
        let at_one = spend_tx_key(Some(&seeds), BlockHeight::from_raw(1), &first);
        let at_two = spend_tx_key(Some(&seeds), BlockHeight::from_raw(2), &first);
        let other_image = spend_tx_key(Some(&seeds), BlockHeight::from_raw(1), &image(0x22));
        assert_ne!(at_one.public_bytes(), at_two.public_bytes());
        assert_ne!(at_one.public_bytes(), other_image.public_bytes());
    }
}
