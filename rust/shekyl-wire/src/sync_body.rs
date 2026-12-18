// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A block body as chain sync carries it (CS-Q3.3, `PDM-Q-F28`).
//!
//! The commands that move this value live in `shekyl-levin`. The value
//! itself lives here so the validator can bind a body to its header
//! (`shekyl-chain-rules::bind_body`) without taking a framing dependency:
//! the consensus crate does not parse Levin, and the framing crate does
//! not judge a block.
//!
//! Each transaction is full or a skeleton, and the choice is the
//! supplier's. A boundary block is mixed. The form is not a fault; the
//! receiver binds either form to the declared txid.

use std::fmt;
use std::io;

use shekyl_crypto_hash::keccak256;
use shekyl_types::{ArchivalLength, PqcAuthHash, PrunableHash, TxHash};

use crate::transaction::{Ct, Transaction, TxidParts};

/// A transaction in a synced block body.
#[derive(Clone, PartialEq, Eq)]
pub enum TxBody {
    /// The transaction's whole encoding ([`Transaction::write`]).
    Full(Vec<u8>),
    /// Prefix and base, plus the three operands a pruned receiver cannot
    /// recompute (`PDM-Q-F28`).
    Skeleton(SkeletonTx),
}

/// The unprunable bytes of a transaction and the txid operands that were
/// discarded with the rest (`Transaction::hash_with_supplied_components`).
#[derive(Clone, PartialEq, Eq)]
pub struct SkeletonTx {
    /// [`crate::transaction::TxSegments::pruned`]: version, prefix and the
    /// committed base, exactly. [`Transaction::from_pruned_bytes`] is the
    /// parser; bytes after the base are not this segment.
    pub unprunable: Vec<u8>,
    /// The store's prunable digest, supplied rather than recomputed.
    pub prunable_hash: PrunableHash,
    /// The txid's third component when the prefix can carry one. `None`
    /// is the identity's predicate, the same `Option` [`crate::transaction::TxidParts`]
    /// carries.
    pub pqc_auth_hash: Option<PqcAuthHash>,
    /// The archival length the txid mixes. A skeleton's own measurement
    /// is zero; this is the accepted transaction's.
    pub archival_len: ArchivalLength,
}

impl SkeletonTx {
    /// The txid of the transaction these components belong to.
    ///
    /// # Errors
    ///
    /// The unprunable bytes are not exactly the pruned segment
    /// ([`Transaction::from_pruned_bytes`]). Bytes after the base are
    /// refused: [`Transaction::read`] would take them as authentications
    /// and proof data, and the txid below ignores both. A `pqc_auth_hash`
    /// the prefix cannot carry is refused too (`SB-Q2`): the mixer would
    /// drop it and hash to a real identity, and a skeleton whose operands
    /// are not all the transaction's is not that transaction's skeleton.
    pub fn txid(&self) -> io::Result<TxHash> {
        let tx = Transaction::from_pruned_bytes(&self.unprunable)?;
        spend_txid(
            &tx,
            self.prunable_hash,
            self.pqc_auth_hash,
            self.archival_len,
        )
    }

    /// Bind this skeleton to `txid`: parse the unprunable bytes once and
    /// bind that body as a [`TxBinding::Spend`].
    ///
    /// The supplier chose the bytes and the three operands alike, and gains
    /// nothing by it: to answer `txid` with another body it would have to
    /// solve `H(prefix ‖ base ‖ P ‖ X ‖ len) = txid` for `P`, `X` and `len`,
    /// a keccak preimage, not a substitution.
    ///
    /// # Errors
    ///
    /// [`Self::txid`]'s, and a mismatch between the mixed identity and
    /// `txid`.
    pub fn bind(&self, txid: TxHash) -> io::Result<BoundTx> {
        let tx = Transaction::from_pruned_bytes(&self.unprunable)?;
        BoundTx::bind(
            tx,
            txid,
            TxBinding::Spend {
                prunable_hash: self.prunable_hash,
                pqc_auth_hash: self.pqc_auth_hash,
                archival_len: self.archival_len,
            },
        )
    }
}

/// The txid a spend's parsed body and its supplied operands mix to.
///
/// A coinbase (`Null`) is not a spend: its identity is its own bytes, and
/// [`BoundTx::bind`] with [`TxBinding::Coinbase`] is how it is bound. A
/// `pqc_auth_hash` the prefix cannot carry is refused (`SB-Q2`): the mixer
/// would drop it and hash to a real identity. The other direction, a
/// carrying prefix supplied `None`, needs no check here: the mix reaches
/// another txid and the bind refuses it.
fn spend_txid(
    tx: &Transaction,
    prunable_hash: PrunableHash,
    pqc_auth_hash: Option<PqcAuthHash>,
    archival_len: ArchivalLength,
) -> io::Result<TxHash> {
    if matches!(tx.ct, Ct::Null(_)) {
        return Err(io::Error::other(
            "shekyl-wire: a null transaction is not a skeleton",
        ));
    }
    if pqc_auth_hash.is_some() && !tx.prefix_carries_pqc_component() {
        return Err(io::Error::other(
            "shekyl-wire: a pqc_auth_hash was supplied for a prefix that carries none",
        ));
    }
    Ok(tx.hash_with_supplied_components(pqc_auth_hash, prunable_hash, archival_len))
}

/// Which identity a parsed body is bound under.
///
/// A coinbase's txid is its own bytes. A spend's txid mixes the body with
/// the three operands the prune discarded. The two are different
/// questions, so a caller names which one it is holding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxBinding {
    /// The body's own hash. Operands served beside a coinbase are not
    /// part of its identity.
    Coinbase,
    /// The body mixed with these supplied operands.
    Spend {
        prunable_hash: PrunableHash,
        pqc_auth_hash: Option<PqcAuthHash>,
        archival_len: ArchivalLength,
    },
}

/// A transaction body bound to its txid.
///
/// Constructed by [`Self::bind`]: the body was parsed once, and
/// [`TxBinding`] says which identity that parse is checked against. A
/// consumer that takes this type, not a bare [`Transaction`], is therefore
/// reading a body whose identity was **recomputed**, never one whose
/// identity was a label beside it. A pruned body's own
/// [`Transaction::hash`] is an identity no spend has, which is why the
/// txid rides here instead of being asked of the body (`SB-Q2`;
/// `GENESIS_TX_WIRE_FORMAT.md` §11). A coinbase is the exception that
/// proves it: its txid is that hash, and [`TxBinding::Coinbase`] is the
/// only way to bind one.
///
/// The body is readable through [`Self::tx`] and never writable: a
/// mutation would unbind it. [`Self::into_tx`] gives the body up and the
/// binding with it. There is no [`Deref`](std::ops::Deref). A pruned
/// body's [`Transaction::hash`] is not a spend's identity, and a deref
/// would let a caller ask for it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BoundTx {
    tx: Transaction,
    /// The identity and the operands it was bound with: for a skeleton,
    /// the supplied digests and archival length the mix accepted, which are
    /// the accepted transaction's, not the pruned body's own.
    parts: TxidParts,
}

impl BoundTx {
    /// Bind a body that has already been parsed, under `how`.
    ///
    /// One parse serves every reader. [`SkeletonTx::bind`] and
    /// [`Self::coinbase`] parse their bytes and call this; a caller that
    /// already holds the [`Transaction`] calls it directly, so the body
    /// is not read twice.
    ///
    /// # Errors
    ///
    /// [`TxBinding::Coinbase`] when the body is not a coinbase, or its own
    /// hash is not `txid`. [`TxBinding::Spend`] when the body is a coinbase,
    /// a supplied `pqc_auth_hash` does not belong to its prefix, or the
    /// mixed identity is not `txid`.
    pub fn bind(tx: Transaction, txid: TxHash, how: TxBinding) -> io::Result<Self> {
        let parts = match how {
            TxBinding::Coinbase => {
                if !tx.is_coinbase() {
                    return Err(io::Error::other(
                        "shekyl-wire: not a coinbase; a spend binds as a skeleton",
                    ));
                }
                let parts = tx.txid_parts();
                if parts.hash != txid {
                    return Err(io::Error::other(format!(
                        "shekyl-wire: the coinbase's bytes hash to {}, not {txid}",
                        parts.hash
                    )));
                }
                parts
            }
            TxBinding::Spend {
                prunable_hash,
                pqc_auth_hash,
                archival_len,
            } => {
                let mixed = spend_txid(&tx, prunable_hash, pqc_auth_hash, archival_len)?;
                if mixed != txid {
                    return Err(io::Error::other(format!(
                        "shekyl-wire: the skeleton's bytes and operands hash to {mixed}, not {txid}"
                    )));
                }
                TxidParts {
                    hash: txid,
                    pqc_auth_hash,
                    prunable_hash,
                    archival_len,
                }
            }
        };
        Ok(Self { tx, parts })
    }

    /// A coinbase as a daemon serves it outside its block (a `tx_list`
    /// entry a reserve proof's locator named), bound to `txid` by its own
    /// bytes.
    ///
    /// A coinbase has no prunable region, no authentication hash and no
    /// archival length in its identity: its txid is
    /// `H(prefix) · H(base) · null_hash`, all of it in the segment served.
    /// So unlike a [`SkeletonTx`], nothing the supplier names beside the
    /// bytes enters the identity, and the binding is the body's own hash.
    /// To substitute a body the supplier would need a keccak preimage.
    ///
    /// # Errors
    ///
    /// The segment does not read as a transaction, it is not a coinbase
    /// (a spend binds as a [`SkeletonTx`]), or it hashes to another txid.
    pub fn coinbase(segment: &[u8], txid: TxHash) -> io::Result<Self> {
        let tx = Transaction::from_pruned_bytes(segment)?;
        Self::bind(tx, txid, TxBinding::Coinbase)
    }

    /// The bound body.
    #[must_use]
    pub fn tx(&self) -> &Transaction {
        &self.tx
    }

    /// The identity the body was bound to.
    #[must_use]
    pub fn txid(&self) -> TxHash {
        self.parts.hash
    }

    /// The identity and the operands it was bound with. Each operand is
    /// the accepted transaction's, bound through the txid: a supplier that
    /// changed one would have reached another identity, and the binding
    /// refused it. So [`TxidParts::archival_len`] here is a length the
    /// holder can place in the archival partition (`SHT-Q2`) without
    /// trusting the supplier.
    #[must_use]
    pub fn parts(&self) -> TxidParts {
        self.parts
    }

    /// The body, unbound.
    #[must_use]
    pub fn into_tx(self) -> Transaction {
        self.tx
    }

    /// A whole body in hand, bound to the identity it hashes to itself.
    ///
    /// For fixtures only: a test that builds a [`Transaction`] has the whole
    /// body and its [`Transaction::hash`] is its identity. Production code
    /// never holds a whole non-coinbase body it did not bind through a
    /// skeleton, and a body parsed from a pruned segment hashes to an
    /// identity no transaction has, so this constructor is gated out of
    /// every production build.
    #[cfg(feature = "test-fixtures")]
    #[must_use]
    pub fn whole(tx: Transaction) -> Self {
        let parts = tx.txid_parts();
        Self { tx, parts }
    }

    /// Edit the body and rebind it to what the edited whole body hashes
    /// to. For fixtures only, as [`Self::whole`].
    #[cfg(feature = "test-fixtures")]
    pub fn modify(&mut self, edit: impl FnOnce(&mut Transaction)) {
        edit(&mut self.tx);
        self.parts = self.tx.txid_parts();
    }
}

/// One requested block: the block blob, each transaction in either form,
/// and the bundle references the header's root commits.
#[derive(Clone, PartialEq, Eq)]
pub struct BlockBody {
    /// [`crate::Block::serialize`].
    pub block: Vec<u8>,
    /// Listed transactions, in the block's order. The coinbase rides inside
    /// `block`.
    pub txs: Vec<TxBody>,
    /// The bundle references beside the block, in the block's order,
    /// undecoded (`shekyl_types::archival::BundleReferences`). Empty when
    /// the block admits no bundle.
    pub bundle_references: Vec<Vec<u8>>,
    /// The bodies of those bundles the sender holds, in no set order: each
    /// is matched to its reference by the prunable hash it hashes to
    /// (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5). A reference whose body is
    /// not here is fetched by 2016. Never more than the references.
    pub bundle_bodies: Vec<Vec<u8>>,
}

/// A blob in `Debug` is its length and its keccak, never its bytes. A
/// response is a peer's input; printing it is the log amplifier a large
/// payload was.
fn digest(bytes: &[u8]) -> String {
    let hash = keccak256(bytes);
    format!(
        "{}B#{:02x}{:02x}{:02x}{:02x}",
        bytes.len(),
        hash[0],
        hash[1],
        hash[2],
        hash[3]
    )
}

impl fmt::Debug for TxBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(bytes) => f.debug_tuple("Full").field(&digest(bytes)).finish(),
            Self::Skeleton(tx) => f.debug_tuple("Skeleton").field(tx).finish(),
        }
    }
}

impl fmt::Debug for SkeletonTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SkeletonTx")
            .field("unprunable", &digest(&self.unprunable))
            .field("prunable_hash", &self.prunable_hash)
            .field("pqc_auth_hash", &self.pqc_auth_hash)
            .field("archival_len", &self.archival_len)
            .finish()
    }
}

impl fmt::Debug for BlockBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockBody")
            .field("block", &digest(&self.block))
            .field("txs", &self.txs)
            .field(
                "bundle_references",
                &self
                    .bundle_references
                    .iter()
                    .map(|reference| digest(reference))
                    .collect::<Vec<_>>(),
            )
            .field(
                "bundle_bodies",
                &self
                    .bundle_bodies
                    .iter()
                    .map(|body| digest(body))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}
