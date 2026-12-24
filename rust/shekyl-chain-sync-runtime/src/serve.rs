// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The responder side of 2011–2014, from the store (CS-3 §4.5). Reads only.
//!
//! A header request is a sparse locator. The first hash the store holds on
//! its main chain is the fork point, and a hash held only as an alternative
//! block is passed over: the requester accepts a response only when its
//! first header's parent is a hash it named. The null hash, an empty
//! chain's whole locator, starts the response at genesis. From the fork
//! point's child upward the response carries
//! `pow_blob`s until [`HEADERS_RESPONSE_BYTES`] would be passed. `more` says
//! whether the main chain continues, and `tip_work` is the tip's cumulative
//! difficulty.
//!
//! A body request names hashes. Each one on the main chain is answered with
//! its block, its listed transactions and its bundle references, and
//! [`BodyPlanner`] decides what is sent, deferred and missed; a body the
//! budget defers is never read. A transaction whose archival good this
//! node holds is served [`TxBody::Full`]; one whose good the retention
//! prune has discarded is served as its skeleton
//! ([`shekyl_chain_store::store::TxRecord::skeleton_of`], the store's one
//! constructor), which the requester rebinds by `SkeletonTx::txid`.
//!
//! A request for an announced block's missing transactions (2009, CS-5 §6)
//! names the block and indices into its transaction list. It is answered
//! with one 2008 carrying the block, its references and those transactions
//! whole. The peer's own faults close its session, each with its cause
//! ([`MissingTxsRefused`]). A block this node holds only as an alternative
//! left the main chain after it was announced; that is not the peer's
//! fault, and it is answered the same way, from the alternative store,
//! which keeps the block, its references and its transactions whole.

use shekyl_chain_rules::AtHeight;
use shekyl_chain_store::store::{ArchivalGood, AtIndex, ChainStore, ReadSnapshot, StoreError};
use shekyl_levin::{
    encoded_body_len, BlockCompleteEntry, BodyPlanner, NewCompactBlock, RequestBodies,
    RequestCompactMissingTx, RequestHeaders, ResponseBodies, ResponseHeaders, TxBlobEntry,
    HASH_SIZE, HEADERS_RESPONSE_BYTES,
};
use shekyl_types::archival::BundleReferences;
use shekyl_types::{BlockCount, BlockHash, BlockHeight, TxHash};
use shekyl_wire::{Block, BlockBody, Transaction, TxBody};

/// Answer a header request from `store`.
///
/// # Errors
///
/// The store's own fault. A hash the store does not hold is not one: an
/// unknown locator is answered with no headers.
pub fn serve_headers(
    store: &ChainStore,
    request: &RequestHeaders,
) -> Result<ResponseHeaders, StoreError> {
    let snap = store.begin_read()?;
    let Some(tip) = snap.tip()?.recorded else {
        return Ok(ResponseHeaders {
            blobs: Vec::new(),
            tip_work: 0,
            more: false,
        });
    };
    let tip_work = match snap.block_info(tip.height)? {
        AtHeight::Recorded(info) => info.cumulative_difficulty.to_raw(),
        AtHeight::AboveTip => 0,
    };
    let Some(start) = first_held(&snap, &request.block_ids)? else {
        return Ok(ResponseHeaders {
            blobs: Vec::new(),
            tip_work,
            more: false,
        });
    };
    let max = usize::try_from(HEADERS_RESPONSE_BYTES).unwrap_or(usize::MAX);
    let mut blobs = Vec::new();
    let mut sent = 0usize;
    let mut height = start;
    while height <= tip.height {
        let AtHeight::Recorded(body) = snap.block(height)? else {
            break;
        };
        let pow = body.block.pow_blob();
        let Some(next) = sent.checked_add(pow.len()).filter(|next| *next <= max) else {
            break;
        };
        sent = next;
        blobs.push(pow);
        height = height + BlockCount::ONE;
    }
    Ok(ResponseHeaders {
        blobs,
        tip_work,
        more: height <= tip.height,
    })
}

/// The height the response starts at: the child of the first locator hash
/// this store holds on its main chain. A hash held only as an alternative
/// block is passed over, since the response's first parent must be a
/// locator hash and an alternative block's fork point seldom is. `None`
/// when no locator hash is on the main chain.
fn first_held(
    snap: &ReadSnapshot<'_>,
    locator: &[[u8; HASH_SIZE]],
) -> Result<Option<BlockHeight>, StoreError> {
    for hash in locator {
        let hash = BlockHash::from_bytes(*hash);
        // An empty chain's locator is the null hash alone: it holds
        // nothing, so the response starts at genesis.
        if hash == BlockHash::NULL {
            return Ok(Some(BlockHeight::ZERO));
        }
        if let Some(height) = snap.height_of(&hash)? {
            return Ok(Some(height + BlockCount::ONE));
        }
    }
    Ok(None)
}

/// Answer a body request from `store`: what is sent, deferred by the byte
/// budget, and marked unavailable is [`BodyPlanner`]'s, so a response this
/// serves passes the requester's `check_form`.
///
/// A body is read only while the budget can still send it, and kept only
/// when it is sent. Past the budget a held block is deferred whatever its
/// size, so for each later hash only whether the main chain holds it is
/// read. A main-chain block always has its transaction rows, so that read
/// classifies a hash as reading its body would.
///
/// # Errors
///
/// The store's own fault.
pub fn serve_bodies(
    store: &ChainStore,
    request: &RequestBodies,
) -> Result<ResponseBodies, StoreError> {
    let snap = store.begin_read()?;
    answer_bodies(
        &request.hashes,
        |id| body_of(&snap, id),
        |id| Ok(snap.height_of(&id)?.is_some()),
    )
}

/// The body response for `requested`, apart from the store: `body` reads
/// a block's body (`None` when it is not held), and `held` says only
/// whether it is held. `body` is called only while the budget can still
/// send the block; `held` after that.
fn answer_bodies<E>(
    requested: &[[u8; HASH_SIZE]],
    mut body: impl FnMut(BlockHash) -> Result<Option<BlockBody>, E>,
    mut held: impl FnMut(BlockHash) -> Result<bool, E>,
) -> Result<ResponseBodies, E> {
    let mut planner = BodyPlanner::new();
    let mut bodies = Vec::new();
    for hash in requested {
        let id = BlockHash::from_bytes(*hash);
        if planner.deferring() {
            if held(id)? {
                planner.defer(*hash);
            } else {
                planner.miss(*hash);
            }
            continue;
        }
        match body(id)? {
            None => planner.miss(*hash),
            Some(found) => {
                if planner.charge(*hash, encoded_body_len(&found)) {
                    bodies.push(found);
                }
            }
        }
    }
    let plan = planner.finish();
    Ok(ResponseBodies {
        bodies,
        deferred: plan.deferred,
        missed_ids: plan.missed,
    })
}

/// The body of the main-chain block `hash`, or `None` when the main chain
/// does not hold it whole.
fn body_of(snap: &ReadSnapshot<'_>, hash: BlockHash) -> Result<Option<BlockBody>, StoreError> {
    let Some(height) = snap.height_of(&hash)? else {
        return Ok(None);
    };
    let AtHeight::Recorded(body) = snap.block(height)? else {
        return Ok(None);
    };
    let mut txs = Vec::with_capacity(body.block.transaction_hashes.len());
    for txid in &body.block.transaction_hashes {
        let Some(tx) = tx_body(snap, txid)? else {
            return Ok(None);
        };
        txs.push(tx);
    }
    // The bodies of its section this store holds, passed over where it
    // holds none: a recent block's are here, an older block's may not be,
    // and the asker fetches what is missing by 2016 or does without (§8).
    let section = section_at(snap, height)?;
    let bundle_bodies = snap
        .held_section_bodies(section.as_ref())?
        .iter()
        .map(|body| body.as_bytes().to_vec())
        .collect();
    let bundle_references = section
        .map(BundleReferences::into_inner)
        .unwrap_or_default();
    Ok(Some(BlockBody {
        block: body.block.serialize(),
        txs,
        bundle_references,
        bundle_bodies,
    }))
}

/// The transaction `txid` as this store holds it: whole, or as its
/// skeleton when a region it binds is no longer held. `None` when it is
/// not recorded.
fn tx_body(snap: &ReadSnapshot<'_>, txid: &TxHash) -> Result<Option<TxBody>, StoreError> {
    let Some(record) = snap.tx_record(txid)? else {
        return Ok(None);
    };
    Ok(match snap.tx_archival_good(record.location.id)? {
        AtIndex::Recorded(ArchivalGood::Retained {
            prunable,
            pqc_auths,
        }) => Some(TxBody::Full(
            record.wire_bytes(&prunable, pqc_auths.as_ref()),
        )),
        AtIndex::Recorded(ArchivalGood::Discarded) => Some(TxBody::Skeleton(record.skeleton_of())),
        AtIndex::BeyondCount => None,
    })
}

/// The bundle section of the main-chain block at `height`, if it has one.
fn section_at(
    snap: &ReadSnapshot<'_>,
    height: BlockHeight,
) -> Result<Option<BundleReferences>, StoreError> {
    Ok(match snap.bundle_references_at(height)? {
        AtHeight::Recorded(section) => section,
        AtHeight::AboveTip => None,
    })
}

/// The bundle references of the main-chain block at `height`; empty when
/// it has none.
fn references_at(snap: &ReadSnapshot<'_>, height: BlockHeight) -> Result<Vec<Vec<u8>>, StoreError> {
    Ok(section_at(snap, height)?
        .map(BundleReferences::into_inner)
        .unwrap_or_default())
}

/// Why a request for an announced block's missing transactions closes its
/// session (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingTxsRefused {
    /// No block this store holds, on main or as an alternative, has the
    /// hash.
    UnknownBlock,
    /// An index past the block's transaction list.
    IndexOutOfRange {
        /// The index.
        index: u64,
        /// How many transactions the block lists.
        count: usize,
    },
    /// An index named twice.
    DuplicateIndex {
        /// The index.
        index: u64,
    },
    /// A listed transaction this store does not hold whole.
    TxNotHeld {
        /// Its index in the block.
        index: u64,
    },
}

/// What a request for an announced block's missing transactions gets.
#[derive(Debug, PartialEq, Eq)]
pub enum MissingTxsServed {
    /// The block, its references and the transactions asked for, in the
    /// order asked, as one 2008.
    Answer(NewCompactBlock),
    /// The session closes.
    Refused(MissingTxsRefused),
}

/// Answer a request for an announced block's missing transactions from
/// `store` (module docs). The indices are judged before any transaction
/// is read.
///
/// # Errors
///
/// The store's own fault.
pub fn serve_missing_txs(
    store: &ChainStore,
    request: &RequestCompactMissingTx,
) -> Result<MissingTxsServed, StoreError> {
    let snap = store.begin_read()?;
    let hash = BlockHash::from_bytes(request.block_hash);
    let held = match snap.height_of(&hash)? {
        Some(height) => {
            let AtHeight::Recorded(body) = snap.block(height)? else {
                return Ok(MissingTxsServed::Refused(MissingTxsRefused::UnknownBlock));
            };
            Held::Main {
                block: body.block,
                references: references_at(&snap, height)?,
            }
        }
        None => {
            // An alternative block is stored with its bodies or not at
            // all (`alt_block_bodies`); neither row is an unknown block.
            let (Some(alt), Some(bodies)) = (snap.alt_block(&hash)?, snap.alt_block_bodies(&hash)?)
            else {
                return Ok(MissingTxsServed::Refused(MissingTxsRefused::UnknownBlock));
            };
            Held::Alternative {
                references: alt
                    .bundle_references()
                    .cloned()
                    .map(BundleReferences::into_inner)
                    .unwrap_or_default(),
                block: alt.block().clone(),
                bodies: bodies.into_transactions(),
            }
        }
    };
    let listed = &held.block().transaction_hashes;
    let mut seen = vec![false; listed.len()];
    let mut wanted = Vec::with_capacity(request.missing_tx_indices.len());
    for &index in &request.missing_tx_indices {
        let at = usize::try_from(index).ok();
        let (Some(at), Some(slot), Some(txid)) = (
            at,
            at.and_then(|at| seen.get_mut(at)),
            at.and_then(|at| listed.get(at)),
        ) else {
            return Ok(MissingTxsServed::Refused(
                MissingTxsRefused::IndexOutOfRange {
                    index,
                    count: listed.len(),
                },
            ));
        };
        if *slot {
            return Ok(MissingTxsServed::Refused(
                MissingTxsRefused::DuplicateIndex { index },
            ));
        }
        *slot = true;
        wanted.push((index, at, txid));
    }
    let mut txs = Vec::with_capacity(wanted.len());
    for (index, at, txid) in wanted {
        let blob = match &held {
            Held::Main { .. } => match tx_body(&snap, txid)? {
                Some(TxBody::Full(blob)) => Some(blob),
                Some(TxBody::Skeleton(_)) | None => None,
            },
            Held::Alternative { bodies, .. } => bodies.get(at).map(Transaction::serialize),
        };
        let Some(blob) = blob else {
            return Ok(MissingTxsServed::Refused(MissingTxsRefused::TxNotHeld {
                index,
            }));
        };
        txs.push(TxBlobEntry {
            blob,
            prunable_hash: [0; HASH_SIZE],
        });
    }
    let (block, bundle_references) = match held {
        Held::Main { block, references }
        | Held::Alternative {
            block, references, ..
        } => (block, references),
    };
    Ok(MissingTxsServed::Answer(NewCompactBlock {
        b: BlockCompleteEntry {
            pruned: false,
            block: block.serialize(),
            block_weight: 0,
            txs,
            bundle_references,
        },
        current_blockchain_height: request.current_blockchain_height,
    }))
}

/// Where the store holds the block a 2009 names.
enum Held {
    /// On the main chain: its transactions are read from the store by id.
    Main {
        block: Block,
        references: Vec<Vec<u8>>,
    },
    /// As an alternative: its transactions are stored beside it, whole, in
    /// listed order.
    Alternative {
        block: Block,
        references: Vec<Vec<u8>>,
        bodies: Vec<Transaction>,
    },
}

impl Held {
    const fn block(&self) -> &Block {
        match self {
            Self::Main { block, .. } | Self::Alternative { block, .. } => block,
        }
    }
}

#[cfg(test)]
#[path = "serve_tests.rs"]
mod tests;
