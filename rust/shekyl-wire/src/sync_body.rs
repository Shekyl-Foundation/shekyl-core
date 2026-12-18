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

use crate::transaction::{Ct, Transaction, TxBodyKind, TxidParts};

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

    /// Bind this skeleton to `txid` as a listed transaction: parse the
    /// unprunable bytes once, bind that body with these operands
    /// ([`BoundBody::bind`]), and refuse a coinbase
    /// ([`BoundBody::into_listed`]).
    ///
    /// The supplier chose the bytes and the three operands alike, and gains
    /// nothing by it: to answer `txid` with another body it would have to
    /// solve `H(prefix ‖ base ‖ P ‖ X ‖ len) = txid` for `P`, `X` and `len`,
    /// a keccak preimage, not a substitution.
    ///
    /// # Errors
    ///
    /// The bytes do not parse as a pruned segment, the body is a mixed
    /// shape or a coinbase, a supplied `pqc_auth_hash` does not belong to
    /// its prefix, or the mixed identity is not `txid`.
    pub fn bind(&self, txid: TxHash) -> io::Result<BoundTx> {
        let tx = Transaction::from_pruned_bytes(&self.unprunable)?;
        BoundBody::bind(tx, txid, self.operands())?.into_listed()
    }

    /// The three operands served beside the bytes.
    #[must_use]
    pub fn operands(&self) -> SpendOperands {
        SpendOperands {
            prunable_hash: self.prunable_hash,
            pqc_auth_hash: self.pqc_auth_hash,
            archival_len: self.archival_len,
        }
    }
}

/// The txid a spend's parsed body and its supplied operands mix to.
///
/// A coinbase (`Null`) is not a spend: its identity is its own bytes, and
/// [`BoundBody::bind`] binds one by them. A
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

/// The three txid operands a daemon serves beside a pruned body: what the
/// prune discarded and the identity still mixes (`SB-Q2`). A spend's
/// identity is its body mixed with these. A coinbase's is its own bytes,
/// so operands served beside one are not part of its identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendOperands {
    /// The prunable region's digest.
    pub prunable_hash: PrunableHash,
    /// The authentication hash, when the prefix carries one.
    pub pqc_auth_hash: Option<PqcAuthHash>,
    /// The archival length of the accepted transaction.
    pub archival_len: ArchivalLength,
}

/// A transaction body bound to its txid, of either kind
/// ([`TxBodyKind`]).
///
/// Constructed by [`Self::bind`]: the body was parsed once, and its kind
/// decided which identity that parse is checked against. A consumer that
/// takes this type, not a bare [`Transaction`], reads a body whose
/// identity was **recomputed**, never one whose identity was a label
/// beside it. A pruned spend's own [`Transaction::hash`] is an identity no
/// spend has, which is why the txid rides here instead of being asked of
/// the body (`SB-Q2`; `GENESIS_TX_WIRE_FORMAT.md` §11). A coinbase's txid
/// is that hash.
///
/// A reader that names a transaction by id takes this: a reserve proof's
/// locator may name a coinbase. A block's listed transactions take
/// [`BoundTx`], which no coinbase reaches.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BoundBody {
    tx: Transaction,
    kind: TxBodyKind,
    parts: TxidParts,
}

impl BoundBody {
    /// Bind a parsed body to `txid` by its own kind: a coinbase hashes
    /// its own bytes and ignores `served`; any other body mixes them.
    ///
    /// One parse serves every reader: a caller that holds the
    /// [`Transaction`] passes it here, so the body is not read twice.
    ///
    /// # Errors
    ///
    /// The body is a mixed shape ([`Transaction::body_kind`]), a supplied
    /// `pqc_auth_hash` does not belong to its prefix, or its identity is
    /// not `txid`.
    pub fn bind(tx: Transaction, txid: TxHash, served: SpendOperands) -> io::Result<Self> {
        let kind = tx.body_kind()?;
        let parts = match kind {
            TxBodyKind::Coinbase => {
                let parts = tx.txid_parts();
                if parts.hash != txid {
                    return Err(io::Error::other(format!(
                        "shekyl-wire: the coinbase's bytes hash to {}, not {txid}",
                        parts.hash
                    )));
                }
                parts
            }
            TxBodyKind::Fcmp => {
                let mixed = spend_txid(
                    &tx,
                    served.prunable_hash,
                    served.pqc_auth_hash,
                    served.archival_len,
                )?;
                if mixed != txid {
                    return Err(io::Error::other(format!(
                        "shekyl-wire: the skeleton's bytes and operands hash to {mixed}, not {txid}"
                    )));
                }
                TxidParts {
                    hash: txid,
                    pqc_auth_hash: served.pqc_auth_hash,
                    prunable_hash: served.prunable_hash,
                    archival_len: served.archival_len,
                }
            }
        };
        Ok(Self { tx, kind, parts })
    }

    /// Which kind the body is.
    #[must_use]
    pub fn kind(&self) -> TxBodyKind {
        self.kind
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

    /// The body, unbound.
    #[must_use]
    pub fn into_tx(self) -> Transaction {
        self.tx
    }

    /// The bound body as a listed transaction, for a reader where a
    /// coinbase cannot appear.
    ///
    /// # Errors
    ///
    /// The body is a coinbase: in a block it rides in the block's own
    /// bytes, never beside them.
    pub fn into_listed(self) -> io::Result<BoundTx> {
        match self.kind {
            TxBodyKind::Fcmp => Ok(BoundTx {
                tx: self.tx,
                parts: self.parts,
            }),
            TxBodyKind::Coinbase => Err(io::Error::other(
                "shekyl-wire: a coinbase is not a listed transaction",
            )),
        }
    }
}

/// A block's listed (non-miner) transaction bound to its txid: a
/// [`BoundBody`] whose kind is [`TxBodyKind::Fcmp`], so no coinbase
/// reaches a reader that takes this.
///
/// Constructed by [`BoundBody::into_listed`] (and [`SkeletonTx::bind`],
/// which goes through it). The body is readable through [`Self::tx`] and
/// never writable: a mutation would unbind it. [`Self::into_tx`] gives the
/// body up and the binding with it. There is no
/// [`Deref`](std::ops::Deref): a pruned body's [`Transaction::hash`] is not
/// a spend's identity, and a deref would let a caller ask for it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BoundTx {
    tx: Transaction,
    /// The identity and the operands it was bound with: for a skeleton,
    /// the supplied digests and archival length the mix accepted, which are
    /// the accepted transaction's, not the pruned body's own.
    parts: TxidParts,
}

impl BoundTx {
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

    /// A whole listed body in hand, bound to the identity it hashes to
    /// itself.
    ///
    /// For fixtures only: a test that builds a [`Transaction`] has the whole
    /// body and its [`Transaction::hash`] is its identity. Production code
    /// never holds a whole non-coinbase body it did not bind through a
    /// skeleton, and a body parsed from a pruned segment hashes to an
    /// identity no transaction has, so this constructor is gated out of
    /// every production build.
    ///
    /// # Panics
    ///
    /// The fixture is not a listed body ([`TxBodyKind::Fcmp`]): a
    /// coinbase or a mixed shape is a fixture bug.
    #[cfg(feature = "test-fixtures")]
    #[must_use]
    pub fn whole(tx: Transaction) -> Self {
        assert!(
            matches!(tx.body_kind(), Ok(TxBodyKind::Fcmp)),
            "a listed fixture must be a non-coinbase body"
        );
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
