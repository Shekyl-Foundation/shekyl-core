// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The on-chain facts a proof is checked against — the daemon-facing half of
//! [`proofs`](super::proofs).
//!
//! Split from `proofs` by responsibility rather than by size: everything here
//! answers "what does the chain say about this transaction?", and answers it
//! across an **untrusted boundary**. A daemon may lie, omit, reorder, or return
//! a body for a hash nobody asked about, so these functions parse defensively
//! and re-associate replies to requests (reusing
//! [`block_fetch`](super::block_fetch)'s adversarial-daemon checks). The proof
//! generation and verification in `proofs` is cryptographic work over facts
//! already established — a different job, with a different failure mode.
//!
//! The seam is deliberately narrow. [`ProofChainView`] is the only door a
//! verification may use: it is minted from a synchronized daemon, and every
//! tx read and spent-set read takes one. [`fetch_proof_tx`] stays available
//! to outbound generation, which reads a body the wallet authored and does
//! not return a chain verdict. [`confirmations_of`] and
//! [`chain_tx_of`] project a reply the view has already admitted.
//! The not-found reporter stays private, because a caller that needed it
//! would be doing this module's job somewhere else.

use shekyl_crypto_pq::kem::{HYBRID_KEM_CT_LEN, X25519_KEM_CT_LEN};
use shekyl_proofs::tx_proof::OnChainOutput;
use shekyl_rpc_client::{wire, Rpc, RpcError};
use shekyl_rpc_types::hash::HashHex;
use shekyl_rpc_types::wire::chain::{Spent, SpentQuery};
use shekyl_rpc_types::wire::shared::{Slot, SlotState};
use shekyl_rpc_types::wire::tx::TxEntry;
use shekyl_wire::tx_extra::{self, TxExtraField};
use shekyl_wire::{Ct, Transaction};

use super::block_fetch::{bind_proof_tx, Served};
use super::daemon::reply_bounds::{TxListBatch, TXS_PER_REQUEST};
use super::daemon::synced_chain_facts::{fetch_synced_chain_facts, SyncedChainFacts};
use super::proofs::ProofsError;
use shekyl_types::TxHash;

/// Where the daemon found a transaction, and the depth that goes with
/// it. An arm rather than a `bool` beside an `Option`, for the reason
/// stated at the read below: a pooled entry has no depth, so a shape
/// that can express "pooled at 12 confirmations" is a shape a caller
/// has to remember not to build.
pub(crate) enum TxChainState {
    Pooled,
    /// `confirmations` as the daemon computed it, against the same
    /// locked chain snapshot as the rest of the entry -- not
    /// recomputed here from a later tip, which would pair a height
    /// from one request with a block from another.
    ///
    /// `block_height` is the 0-based index reported beside that count.
    /// Verification keeps both so it can relate the reply to the
    /// witness without recomputing the count.
    Mined {
        block_height: u64,
        confirmations: u64,
    },
}

/// A proof-relevant tx fetched from the daemon: the body of the skeleton
/// bound to the requested txid, plus where the daemon found it.
pub(crate) struct FetchedTx {
    pub(crate) tx: Transaction,
    pub(crate) state: TxChainState,
}

/// One `tx_list` under `prune` for `txids`, each slot read: the entry, or
/// the reason there is none.
///
/// `{"missing": null}` is [`ProofsError::TxNotFound`] naming the first
/// missing txid in request order; a `null` slot (the pool could not be
/// asked) is no answer, not "not found"; an `archived` slot is the whole
/// form's answer, never the skeleton's, and refuses the daemon.
async fn list_proof_txs<R: Rpc>(rpc: &R, txids: &[[u8; 32]]) -> Result<Vec<TxEntry>, ProofsError> {
    let reply = TxListBatch::of(
        txids.iter().copied().map(HashHex::from_bytes).collect(),
        true,
    )
    .map_err(ProofsError::Daemon)?
    .list(rpc)
    .await
    .map_err(ProofsError::Daemon)?;
    if reply.len() != txids.len() {
        return Err(ProofsError::Daemon(RpcError::InvalidNode(
            "daemon returned a different number of transactions than requested".to_string(),
        )));
    }
    if let Some((txid, _)) = txids
        .iter()
        .zip(&reply)
        .find(|(_, slot)| matches!(slot, Slot::State(SlotState::Missing(_))))
    {
        return Err(ProofsError::TxNotFound(hex::encode(txid)));
    }
    let unasked: Vec<[u8; 32]> = txids
        .iter()
        .zip(&reply)
        .filter(|(_, slot)| matches!(slot, Slot::Unasked))
        .map(|(txid, _)| *txid)
        .collect();
    if !unasked.is_empty() {
        return Err(ProofsError::Daemon(RpcError::TransactionsUnavailable(
            unasked,
        )));
    }
    reply
        .into_iter()
        .map(|slot| match slot {
            Slot::Item(entry) => Ok(entry),
            _ => Err(ProofsError::Daemon(RpcError::InvalidNode(
                "daemon answered a prune request with an archived slot: every transaction has \
                 a skeleton, so the archive is never the pruned form's answer"
                    .to_string(),
            ))),
        })
        .collect()
}

/// Where the daemon found an entry. A pooled entry carries no height; a
/// mined one carries both its height and its depth, or the entry does not
/// obey its own shape.
fn chain_state_of(entry: &TxEntry) -> Result<TxChainState, ProofsError> {
    if entry.pooled {
        return Ok(TxChainState::Pooled);
    }
    match (entry.mined_height.0, entry.confirmations.0) {
        (Some(height), Some(confirmations)) => Ok(TxChainState::Mined {
            block_height: height.0,
            confirmations: confirmations.0,
        }),
        _ => Err(ProofsError::Daemon(RpcError::InvalidNode(
            "a mined transaction without its height or confirmations".to_string(),
        ))),
    }
}

/// Fetch one tx by hash as the skeleton it is (`SB-Q2`): everything the
/// proof verifications need — output keys, commitments, encrypted
/// amounts, `tx_extra` KEM ciphertexts — lives in the pruned segment,
/// and the skeleton is served for every transaction, whatever its
/// shard's state. Reuses `block_fetch`'s adversarial-daemon binding.
pub(crate) async fn fetch_proof_tx<R: Rpc>(
    rpc: &R,
    txid: [u8; 32],
) -> Result<FetchedTx, ProofsError> {
    let entry = list_proof_txs(rpc, &[txid]).await?.pop().ok_or_else(|| {
        ProofsError::Daemon(RpcError::InvalidNode("an empty tx_list reply".to_string()))
    })?;
    let state = chain_state_of(&entry)?;
    let served = Served::try_from(&entry).map_err(ProofsError::Daemon)?;
    let tx = bind_proof_tx(TxHash::from_bytes(txid), &served)
        .map_err(ProofsError::Daemon)?
        .into_tx();
    Ok(FetchedTx { tx, state })
}

/// Fetch the pruned bodies of `txids` (unique, in first-seen order) in
/// batched `tx_list` calls of [`TXS_PER_REQUEST`] ids — as many of the
/// largest transactions as fit one maximum block — rather than one round trip per
/// txid (a reserve proof at the locator cap would otherwise cost thousands
/// of sequential daemon calls). Returns the bound bodies positionally
/// aligned with `txids`.
///
/// Error semantics match [`fetch_proof_tx`] with one deliberate
/// addition: a txid the daemon serves **from its pool** is
/// [`ProofsError::TxUnconfirmed`]. The single-tx fetch above accepts
/// pooled entries because its consumers (the tx-proof checks) report
/// `in_pool` / `confirmations` honestly in their result; this batch
/// fetch serves the reserve-proof check, whose result is a bare
/// `total - spent` with no pool dimension — an unconfirmed output
/// counted there presents mempool money, which a competing spend can
/// still erase, as live confirmed reserve. Reserve is a claim about
/// the chain, so a locator naming a pooled tx refuses loudly (naming
/// the txid, so an honest-but-early prover knows to wait for
/// confirmation) rather than quietly shrinking the total.
async fn fetch_proof_txs<R: Rpc>(
    witness: &SyncedChainFacts,
    rpc: &R,
    txids: &[[u8; 32]],
) -> Result<Vec<Transaction>, ProofsError> {
    let mut bodies = Vec::with_capacity(txids.len());
    for batch in txids.chunks(TXS_PER_REQUEST) {
        let entries = list_proof_txs(rpc, batch).await?;
        // Refuse pooled entries before binding. The reply is indexed by
        // request position, so `batch[i]` names the tx the verifier asked
        // about at slot `i` — the honest name for the error. A daemon lying
        // about `pooled` can only cause a spurious refusal here, never a
        // false acceptance.
        for (requested, entry) in batch.iter().zip(&entries) {
            match chain_state_of(entry)? {
                TxChainState::Pooled => {
                    return Err(ProofsError::TxUnconfirmed(hex::encode(requested)));
                }
                TxChainState::Mined {
                    block_height,
                    confirmations,
                } => admit_mined_against_witness(witness, block_height, confirmations)?,
            }
        }
        for (requested, entry) in batch.iter().zip(&entries) {
            bodies.push(
                Served::try_from(entry)
                    .and_then(|served| bind_proof_tx(TxHash::from_bytes(*requested), &served))
                    .map_err(ProofsError::Daemon)?
                    .into_tx(),
            );
        }
    }
    Ok(bodies)
}

/// The contract's confirmations pin: daemon chain height (block COUNT)
/// minus the tx's block height (0-based index) — tip block reports 1;
/// 0 only while pool-only.
///
/// **Read, not recomputed.** The daemon already answers this: the native
/// handler derives `confirmations` as `chain_height - block_height`
/// against the tip it read once for the whole gather, which is the same
/// arithmetic this function used to perform. Doing it again here meant a
/// second `get_height`, and subtracting a block height captured in the
/// *earlier* `tx_list` from a tip read *later* — two snapshots
/// for one answer, so a block arriving between them inflated the count
/// and a reorg could make it describe a chain the block is no longer on.
/// The one-lock gather exists precisely so that pairing cannot happen;
/// carrying its number forward is what makes the guarantee reach the
/// caller instead of stopping at the daemon.
///
/// Taking the daemon's value is no more trusting than the arithmetic was:
/// both operands were always its to choose. It is strictly better only in
/// being self-consistent, and one round trip cheaper.
pub(crate) fn confirmations_of(state: &TxChainState) -> (bool, u64) {
    match state {
        TxChainState::Pooled => (true, 0),
        TxChainState::Mined { confirmations, .. } => (false, *confirmations),
    }
}

/// One read of a transaction for a proof: the per-output chain data, and
/// the public key `R` an outbound proof binds.
///
/// The outputs are in vout order: output key, commitment, the 8-byte
/// encrypted-amount value (the 9th byte is the amount tag, not part of the
/// proof contract), and the per-output hybrid KEM ciphertext sliced from
/// the first `0x06` field. `R` is the bytes of the extra's `0x01` field,
/// classified by [`TxPublicKey`]. Both come from one `shekyl_wire::tx_extra`
/// parse. The field bytes are not decompressed: a `0x01` that is not an
/// Edwards point is still the field the proof is checked against.
pub(crate) struct ChainTx {
    pub(crate) outputs: Vec<OnChainOutput>,
    pub(crate) tx_public_key: TxPublicKey,
}

/// The transaction's public key `R`, as the extra carries it.
///
/// The wire field is 32 opaque bytes (`TxExtraField::PubKey`). How many
/// such fields the extra holds is the whole classification: a proof binds
/// a seed to [`Self::Sole`], and [`Self::Absent`] and [`Self::Several`] are
/// different ways there is no single `R`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxPublicKey {
    /// The extra carries one `0x01` field: these bytes.
    Sole([u8; 32]),
    /// The extra carries no `0x01` field.
    Absent,
    /// The extra carries more than one `0x01` field.
    Several,
}

impl TxPublicKey {
    /// Whether this is the single `0x01` field and its bytes are `public_key`.
    pub(crate) fn is(&self, public_key: [u8; 32]) -> bool {
        matches!(self, Self::Sole(bytes) if *bytes == public_key)
    }

    /// The bytes of the single `0x01` field.
    ///
    /// [`Self::Absent`] and [`Self::Several`] are both `None`: a caller that
    /// needs the one key to disclose gets none, and the variant still says
    /// which.
    pub(crate) fn sole(self) -> Option<[u8; 32]> {
        match self {
            Self::Sole(bytes) => Some(bytes),
            Self::Absent | Self::Several => None,
        }
    }
}

/// Project `tx` into the outputs and the public key a proof reads.
///
/// # Errors
///
/// [`ProofsError::Daemon`] when the confidential arrays disagree with the
/// output count, or the extra does not parse.
pub(crate) fn chain_tx_of(tx: &Transaction) -> Result<ChainTx, ProofsError> {
    // `Null` (coinbase) never reaches here in practice, but the base
    // section reads identically, so take it rather than panic.
    let base = match &tx.ct {
        Ct::Fcmp { base, .. } | Ct::Null(base) => base,
    };
    let n = tx.prefix.outputs.len();
    if base.enc_amounts.len() != n || base.commitments.len() != n {
        return Err(ProofsError::Daemon(RpcError::InvalidNode(
            "transaction ct arrays disagree with its output count".to_string(),
        )));
    }

    let fields = tx_extra::parse(&tx.prefix.extra)
        .map_err(|e| RpcError::InvalidNode(format!("transaction extra unparseable: {e}")))?;
    let mut tx_public_key = TxPublicKey::Absent;
    let mut kem_blob: Option<&[u8]> = None;
    for field in &fields {
        match field {
            TxExtraField::PubKey(bytes) => {
                tx_public_key = match tx_public_key {
                    TxPublicKey::Absent => TxPublicKey::Sole(*bytes),
                    TxPublicKey::Sole(_) | TxPublicKey::Several => TxPublicKey::Several,
                };
            }
            TxExtraField::PqcKemCiphertext(data) if kem_blob.is_none() => kem_blob = Some(data),
            _ => {}
        }
    }

    let mut outputs = Vec::with_capacity(n);
    for (o, output) in tx.prefix.outputs.iter().enumerate() {
        let mut enc_amount = [0u8; 8];
        enc_amount.copy_from_slice(&base.enc_amounts[o][..8]);

        // A canonical Shekyl tx carries one hybrid KEM ciphertext per
        // output; tolerate absence with zeroed fields — only OUTBOUND
        // verification consumes them, and it will (correctly) refuse.
        let (x25519_eph_pk, ml_kem_ct) = match kem_blob {
            Some(blob) if blob.len() >= (o + 1) * HYBRID_KEM_CT_LEN => {
                let ct = &blob[o * HYBRID_KEM_CT_LEN..(o + 1) * HYBRID_KEM_CT_LEN];
                let mut eph = [0u8; 32];
                eph.copy_from_slice(&ct[..X25519_KEM_CT_LEN]);
                (eph, ct[X25519_KEM_CT_LEN..].to_vec())
            }
            _ => ([0u8; 32], Vec::new()),
        };

        outputs.push(OnChainOutput {
            output_key: output.key,
            commitment: base.commitments[o],
            enc_amount,
            x25519_eph_pk,
            ml_kem_ct,
        });
    }
    Ok(ChainTx {
        outputs,
        tx_public_key,
    })
}

/// The chain count a mined reply's own arithmetic implies.
///
/// The daemon's contract is `confirmations = chain_count - block_height`
/// (the tip block reports 1), so the count is the sum. Overflow is a reply
/// that does not obey its own formula.
fn gather_chain_count(block_height: u64, confirmations: u64) -> Result<u64, ProofsError> {
    block_height.checked_add(confirmations).ok_or_else(|| {
        ProofsError::Daemon(RpcError::InvalidNode(
            "mined transaction's block height and confirmations overflow".into(),
        ))
    })
}

/// Refuse a mined reply this witness does not cover.
///
/// Two relations, both "do not turn this reply into a verdict":
///
/// - The implied gather count sits below the witness. The witness was
///   read first, so that reply was gathered on a chain that had already
///   moved down.
/// - The tx's own block is above the witness tip. Extra blocks can arrive
///   and leave again without replacing the tip, so a bracket of the tip
///   hash does not cover them. Confirmations stacked on a block that is
///   already inside the witness are kept, and the count stays the
///   daemon's number.
///
/// # Errors
///
/// [`ProofsError::Daemon`] when the arithmetic overflows, the gather sits
/// below the witness, or the tx block is above the witness tip.
fn admit_mined_against_witness(
    witness: &SyncedChainFacts,
    block_height: u64,
    confirmations: u64,
) -> Result<(), ProofsError> {
    let gather = gather_chain_count(block_height, confirmations)?;
    if gather < witness.chain_height().to_raw() {
        return Err(ProofsError::Daemon(RpcError::InvalidNode(
            "transaction was read below the synchronized chain count".into(),
        )));
    }
    if block_height > witness.tip().to_raw() {
        return Err(ProofsError::Daemon(RpcError::InvalidNode(
            "transaction block is above the synchronized chain".into(),
        )));
    }
    Ok(())
}

/// A synchronized chain a proof may be checked against.
///
/// [`Self::open`] is the only constructor. It consumes
/// [`fetch_synced_chain_facts`], so "synced" stays the witness type the
/// watchdog and the tip gate already ask for. Tx fetches and the spent-set
/// query are methods: a check cannot issue them without holding a view.
/// Outbound generation does not use this type.
///
/// The witness is not discarded. A mined reply is admitted only when its
/// block is inside that prefix and its gather is not below it, so neither
/// a rollback nor a block the witness never saw can become a verdict.
/// A daemon that lies `synchronized` is outside what the witness proves;
/// that limit is the type's own.
pub(crate) struct ProofChainView {
    witness: SyncedChainFacts,
}

impl ProofChainView {
    /// Open a view on `rpc`.
    ///
    /// A transport or contract fault stays [`ProofsError::Daemon`]. An
    /// unsynchronized daemon is [`ProofsError::DaemonSyncing`]
    /// (`-29305`). The two send a caller to different remedies.
    ///
    /// # Errors
    ///
    /// [`ProofsError::DaemonSyncing`] when the daemon is not synchronized.
    /// [`ProofsError::Daemon`] when `daemon_status` could not be read.
    pub(crate) async fn open<R: Rpc>(rpc: &R) -> Result<Self, ProofsError> {
        match fetch_synced_chain_facts(rpc).await {
            Ok(Some(witness)) => Ok(Self { witness }),
            Ok(None) => Err(ProofsError::DaemonSyncing),
            Err(error) => Err(ProofsError::Daemon(error)),
        }
    }

    /// One pruned tx, admitted against this view when it is mined.
    ///
    /// # Errors
    ///
    /// The [`fetch_proof_tx`] errors, plus [`ProofsError::Daemon`] when a
    /// mined reply sits below the witness.
    pub(crate) async fn tx<R: Rpc>(
        &self,
        rpc: &R,
        txid: [u8; 32],
    ) -> Result<FetchedTx, ProofsError> {
        let fetched = fetch_proof_tx(rpc, txid).await?;
        if let TxChainState::Mined {
            block_height,
            confirmations,
        } = fetched.state
        {
            admit_mined_against_witness(&self.witness, block_height, confirmations)?;
        }
        Ok(fetched)
    }

    /// The pruned bodies of `txids`, each mined reply admitted against
    /// this view. Pooled entries refuse as [`ProofsError::TxUnconfirmed`].
    ///
    /// # Errors
    ///
    /// The batch-fetch errors, plus [`ProofsError::Daemon`] when a mined
    /// reply sits below the witness.
    pub(crate) async fn txs<R: Rpc>(
        &self,
        rpc: &R,
        txids: &[[u8; 32]],
    ) -> Result<Vec<Transaction>, ProofsError> {
        fetch_proof_txs(&self.witness, rpc, txids).await
    }

    /// `chain_spent` for `key_images`, in request order.
    ///
    /// The receiver is the opened view, so this query cannot be issued
    /// before [`Self::open`]. The spent set carries no height, so it is
    /// not admitted here. [`Self::seal`] re-reads the witness block after
    /// this query and is what a reserve verdict must hold.
    ///
    /// A reply whose status array is a different length is refused before
    /// any amount is summed: one plausible array would change the reported
    /// reserve.
    ///
    /// # Errors
    ///
    /// [`ProofsError::Daemon`] on transport failure, a refusal, or a
    /// length mismatch.
    pub(crate) async fn key_image_status<R: Rpc>(
        &self,
        rpc: &R,
        key_images: Vec<HashHex>,
    ) -> Result<Vec<Spent>, ProofsError> {
        let mut spent = Vec::with_capacity(key_images.len());
        for page in key_images.chunks(wire::chain::MAX_SPENT_KEY_IMAGES) {
            let reply = rpc
                .call::<wire::ChainSpent>(SpentQuery {
                    key_image: page.to_vec(),
                })
                .await?;
            if reply.len() != page.len() {
                return Err(ProofsError::Daemon(RpcError::InvalidNode(
                    "chain_spent returned a different count than requested".to_string(),
                )));
            }
            spent.extend(reply);
        }
        Ok(spent)
    }

    /// Confirm the witness block still stands, now that the reads are in hand.
    ///
    /// One `get_block_hash` at the witness tip, then [`SyncedChainFacts::bracket`].
    /// A replaced block is [`ProofsError::Daemon`]: the reads may be honest
    /// and still belong to a chain the witness does not describe, so they
    /// must not become a verdict. The token is the only way
    /// [`super::proofs`] builds `Valid`.
    ///
    /// # Errors
    ///
    /// [`ProofsError::Daemon`] when the tip number does not fit, the re-read
    /// fails, or the hash no longer matches.
    pub(crate) async fn seal<R: Rpc>(self, rpc: &R) -> Result<SealedProofView, ProofsError> {
        let tip_number = usize::try_from(self.witness.tip().to_raw()).map_err(|_| {
            ProofsError::Daemon(RpcError::InvalidNode(
                "witness tip does not fit a block number".into(),
            ))
        })?;
        let at_tip_now = rpc
            .get_block_hash(tip_number)
            .await
            .map_err(ProofsError::Daemon)?;
        self.witness
            .bracket(at_tip_now)
            .map(|_bracketed| SealedProofView(()))
            .map_err(|_| {
                ProofsError::Daemon(RpcError::InvalidNode(
                    "witness block was replaced before the proof verdict".into(),
                ))
            })
    }
}

/// Proof the witness block was the same block after the chain reads.
///
/// Only [`ProofChainView::seal`] mints this. A `Valid` proof result is
/// built from it, so a check that skips the re-read does not compile.
pub(crate) struct SealedProofView(());

#[cfg(test)]
mod witness_admission {
    use super::super::daemon::synced_chain_facts::SyncedChainFacts;
    use super::admit_mined_against_witness;
    use super::ProofsError;
    use shekyl_types::{BlockHash, ChainCount};

    const BLOCK_HEIGHT: u64 = 3;
    const CONFIRMATIONS: u64 = 5;
    /// `confirmations = chain_count - block_height`, so the gather is the sum.
    const GATHER: u64 = BLOCK_HEIGHT + CONFIRMATIONS;

    fn witness_at(count: u64) -> SyncedChainFacts {
        SyncedChainFacts::new(
            ChainCount::from_raw(count),
            true,
            BlockHash::from_bytes([0x11; 32]),
        )
        .expect("the flag set is synchronized")
    }

    /// Bites against rejecting an equal gather. Does not cover the sync
    /// predicate; that lives on `SyncedChainFacts::new`.
    #[test]
    fn a_gather_at_the_witness_count_is_admitted() {
        admit_mined_against_witness(&witness_at(GATHER), BLOCK_HEIGHT, CONFIRMATIONS)
            .expect("equal counts are one snapshot");
    }

    /// Bites against rejecting ordinary advance. Does not recompute the
    /// confirmation count the caller will report.
    #[test]
    fn ordinary_advance_above_the_witness_is_admitted() {
        admit_mined_against_witness(&witness_at(GATHER), BLOCK_HEIGHT, CONFIRMATIONS + 1)
            .expect("one block of advance stays the daemon's count");
    }

    /// Bites against dropping the comparison. A gather below the witness
    /// is the rollback direction and must not become a verdict.
    #[test]
    fn a_gather_below_the_witness_is_not_a_chain_verdict() {
        let err = admit_mined_against_witness(&witness_at(GATHER + 1), BLOCK_HEIGHT, CONFIRMATIONS)
            .expect_err("rollback between the two reads");
        assert!(
            matches!(err, ProofsError::Daemon(_)),
            "expected Daemon, got {err:?}"
        );
    }

    /// Bites against admitting a tx whose block the witness never saw.
    /// One confirmation in the next block has a gather above the witness,
    /// and the tip hash is unchanged. Does not cover a confirmation
    /// stacked on a block already inside the witness.
    #[test]
    fn a_block_above_the_witness_tip_is_not_a_chain_verdict() {
        let err = admit_mined_against_witness(&witness_at(GATHER), GATHER, 1)
            .expect_err("the next block is not this witness");
        assert!(
            matches!(err, ProofsError::Daemon(_)),
            "expected Daemon, got {err:?}"
        );
    }

    /// The witness tip itself is covered. The bracket, not this check,
    /// refuses a replacement of that block.
    #[test]
    fn the_witness_tip_block_is_admitted() {
        admit_mined_against_witness(&witness_at(GATHER), GATHER - 1, 1)
            .expect("the tip block is the witness");
    }

    /// Bites against a wrapping add. Does not cover a short confirmation
    /// count, which is a successful gather below the witness.
    #[test]
    fn an_overflowing_confirmation_arithmetic_is_a_daemon_fault() {
        let err =
            admit_mined_against_witness(&witness_at(1), u64::MAX, 1).expect_err("the sum must fit");
        assert!(
            matches!(err, ProofsError::Daemon(_)),
            "expected Daemon, got {err:?}"
        );
    }
}

/// The public key a proof binds is the wire `0x01` bytes, counted.
#[cfg(test)]
mod tx_public_key {
    use super::{chain_tx_of, TxPublicKey};
    use shekyl_wire::transaction::{CtBase, Transaction, TxPrefix};
    use shekyl_wire::tx_extra::{self, TxExtraField};
    use shekyl_wire::Ct;

    fn tx(fields: &[TxExtraField]) -> Transaction {
        Transaction {
            prefix: TxPrefix {
                unlock_time: TxPrefix::NO_UNLOCK_TIME,
                inputs: Vec::new(),
                outputs: Vec::new(),
                extra: tx_extra::serialize(fields).expect("the fields serialize"),
            },
            ct: Ct::Null(CtBase {
                enc_amounts: Vec::new(),
                enc_labels: Vec::new(),
                commitments: Vec::new(),
            }),
        }
    }

    /// The field's 32 bytes, including a string that is not an Edwards point.
    #[test]
    fn one_field_is_its_bytes_even_when_they_are_not_a_point() {
        let bytes = [0xFF; 32];
        let chain = chain_tx_of(&tx(&[TxExtraField::PubKey(bytes)])).expect("the extra parses");
        assert_eq!(chain.tx_public_key, TxPublicKey::Sole(bytes));
        assert!(chain.tx_public_key.is(bytes));
        assert!(chain.outputs.is_empty());
    }

    #[test]
    fn no_field_is_absent() {
        let chain = chain_tx_of(&tx(&[])).expect("an empty extra parses");
        assert_eq!(chain.tx_public_key, TxPublicKey::Absent);
        assert_eq!(chain.tx_public_key.sole(), None);
    }

    /// More than one `0x01` field is `TxPublicKey::Several`.
    #[test]
    fn two_fields_are_not_a_single_key() {
        let chain = chain_tx_of(&tx(&[
            TxExtraField::PubKey([1; 32]),
            TxExtraField::PubKey([2; 32]),
        ]))
        .expect("the extra parses");
        assert_eq!(chain.tx_public_key, TxPublicKey::Several);
        assert!(!chain.tx_public_key.is([1; 32]));
        assert_eq!(chain.tx_public_key.sole(), None);
    }
}
