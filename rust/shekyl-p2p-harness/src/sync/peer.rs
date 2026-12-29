// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The scripted sync peers of CS-Q11.
//!
//! A [`ServingPeer`] answers from a real store through the node's own
//! responder (`shekyl_chain_sync_runtime::serve`), so an honest peer is the server
//! the node itself runs, and each adversary is that server with one answer
//! changed. A [`HeaderChainPeer`] serves a header chain no store holds: a
//! fork only a header path judges.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use shekyl_chain_rules::AtHeight;
use shekyl_chain_store::store::ChainStore;
use shekyl_chain_sync_runtime::serve::{
    serve_bodies, serve_headers, serve_missing_txs, MissingTxsServed,
};
use shekyl_levin::{
    BlockCompleteEntry, Command, NewCompactBlock, PortableMap, RequestBodies,
    RequestCompactMissingTx, RequestHeaders, ResponseBodies, ResponseHeaders, TxBlobEntry,
    HASH_SIZE, HEADERS_RESPONSE_BYTES,
};
use shekyl_types::{BlockHash, BlockHeight};
use shekyl_wire::{Block, SkeletonTx, Transaction, TxBody};

use super::cells::{answer, frame, Heard};
use super::dial::SyncPeer;

/// What a peer was asked.
#[derive(Debug, Default)]
pub struct Seen {
    /// Header requests (2011).
    pub header_requests: AtomicUsize,
    /// Body requests (2013).
    pub body_requests: AtomicUsize,
    /// Announced blocks (2008) the node relayed.
    pub announcements: AtomicUsize,
    /// Anything else the node sent.
    pub other: AtomicUsize,
    /// Requests for an announced block's missing transactions (2009).
    pub missing_requests: AtomicUsize,
    /// The indices each 2009 asked for, in the order asked.
    pub missing_asked: Mutex<Vec<Vec<u64>>>,
    /// The bytes of every 2009 answer this peer sent, whole messages.
    pub missing_answered_bytes: AtomicUsize,
    /// The bytes of every 2013 answer this peer sent, whole messages.
    pub body_answered_bytes: AtomicUsize,
}

impl Seen {
    /// Header requests so far.
    #[must_use]
    pub fn headers(&self) -> usize {
        self.header_requests.load(Ordering::Acquire)
    }

    /// Body requests so far.
    #[must_use]
    pub fn bodies(&self) -> usize {
        self.body_requests.load(Ordering::Acquire)
    }

    /// Announced blocks the node relayed so far.
    #[must_use]
    pub fn announced(&self) -> usize {
        self.announcements.load(Ordering::Acquire)
    }

    /// Requests for missing transactions (2009) so far.
    #[must_use]
    pub fn missing(&self) -> usize {
        self.missing_requests.load(Ordering::Acquire)
    }

    /// The indices each 2009 so far asked for.
    #[must_use]
    pub fn missing_indices(&self) -> Vec<Vec<u64>> {
        self.missing_asked.lock().expect("asked").clone()
    }

    /// The bytes of every 2009 answer this peer sent so far.
    #[must_use]
    pub fn missing_reply_bytes(&self) -> usize {
        self.missing_answered_bytes.load(Ordering::Acquire)
    }

    /// The bytes of every 2013 answer this peer sent so far.
    #[must_use]
    pub fn body_reply_bytes(&self) -> usize {
        self.body_answered_bytes.load(Ordering::Acquire)
    }

    fn note_missing(&self, request: &RequestCompactMissingTx) {
        self.missing_asked
            .lock()
            .expect("asked")
            .push(request.missing_tx_indices.clone());
        self.missing_requests.fetch_add(1, Ordering::AcqRel);
    }

    fn note_other(&self, command: Command) {
        if command == Command::NewCompactBlock {
            self.announcements.fetch_add(1, Ordering::AcqRel);
        } else {
            self.other.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// A peer that records what the node sends it and answers nothing: a
/// liar whose claim is never backed, as the opening's bound needs.
pub struct MutePeer {
    seen: Arc<Seen>,
}

impl MutePeer {
    /// A mute peer and what it records.
    #[must_use]
    pub fn new() -> (Self, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        (
            Self {
                seen: Arc::clone(&seen),
            },
            seen,
        )
    }
}

impl SyncPeer for MutePeer {
    fn on_message(&mut self, heard: &Heard) -> Vec<Vec<u8>> {
        match heard.command {
            Command::RequestHeaders => {
                self.seen.header_requests.fetch_add(1, Ordering::AcqRel);
            }
            Command::RequestBodies => {
                self.seen.body_requests.fetch_add(1, Ordering::AcqRel);
            }
            command => self.seen.note_other(command),
        }
        Vec::new()
    }
}

/// How a [`ServingPeer`] answers a body request.
#[derive(Clone, Debug)]
pub enum Bodies {
    /// As the store holds them.
    Honest,
    /// Every requested block marked unavailable.
    Withhold,
    /// Answered, but held here until the test releases the frames: a peer
    /// slower than the deadline.
    Hold(Arc<Mutex<Vec<Vec<u8>>>>),
    /// Each block carrying a transaction it does not list: a body that is
    /// not its header's (CEN-G2), in a response whose form is sound.
    SubstituteBody,
    /// Each block's bundle references replaced by one that is not its own.
    SubstituteReferences,
    /// Every listed transaction as its skeleton.
    Skeleton,
}

/// A peer serving a real store (module docs).
pub struct ServingPeer {
    store: Arc<ChainStore>,
    bodies: Bodies,
    tip_work: Option<u128>,
    /// A 2009 is recorded and not answered: a peer gone silent on it.
    silent_on_missing: bool,
    seen: Arc<Seen>,
}

impl ServingPeer {
    /// A peer serving `store`, answering bodies as `bodies` says.
    #[must_use]
    pub fn new(store: Arc<ChainStore>, bodies: Bodies) -> (Self, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        (
            Self {
                store,
                bodies,
                tip_work: None,
                silent_on_missing: false,
                seen: Arc::clone(&seen),
            },
            seen,
        )
    }

    /// Every header response states `work` as its tip's: a liar's claim,
    /// which a response's `tip_work` replaces.
    #[must_use]
    pub fn stating(mut self, work: u128) -> Self {
        self.tip_work = Some(work);
        self
    }

    /// Every 2009 is recorded and left unanswered: a peer that goes
    /// silent on a request for an announced block's transactions.
    #[must_use]
    pub fn silent_on_missing(mut self) -> Self {
        self.silent_on_missing = true;
        self
    }

    /// A 2009 answered as the node's own server answers it: the block,
    /// its references and the transactions asked for, as one 2008.
    fn missing_txs(&self, heard: &Heard) -> Vec<Vec<u8>> {
        let request =
            RequestCompactMissingTx::load(&heard.payload).expect("the node's request decodes");
        self.seen.note_missing(&request);
        if self.silent_on_missing {
            return Vec::new();
        }
        match serve_missing_txs(&self.store, &request).expect("the store answers") {
            MissingTxsServed::Answer(block) => {
                let frame = answer(heard, Command::NewCompactBlock, &block);
                self.seen
                    .missing_answered_bytes
                    .fetch_add(frame.len(), Ordering::AcqRel);
                vec![frame]
            }
            MissingTxsServed::Refused(refused) => {
                panic!("the node asked what the store refuses: {refused:?}")
            }
        }
    }

    fn bodies(&self, request: &RequestBodies) -> ResponseBodies {
        if matches!(self.bodies, Bodies::Withhold) {
            return ResponseBodies {
                bodies: Vec::new(),
                deferred: Vec::new(),
                missed_ids: request.hashes.clone(),
            };
        }
        let mut response = serve_bodies(&self.store, request).expect("the store answers");
        match &self.bodies {
            Bodies::Honest | Bodies::Hold(_) | Bodies::Withhold => {}
            Bodies::SubstituteBody => {
                let extra = self.listed_tx();
                for body in &mut response.bodies {
                    body.txs.push(TxBody::Full(extra.clone()));
                }
            }
            Bodies::SubstituteReferences => {
                for body in &mut response.bodies {
                    body.bundle_references = vec![vec![0xAB; 80]];
                }
            }
            Bodies::Skeleton => {
                for body in &mut response.bodies {
                    let block = Block::from_bytes(&body.block).expect("a stored block");
                    body.txs = block
                        .transaction_hashes
                        .iter()
                        .map(|txid| TxBody::Skeleton(self.skeleton(txid)))
                        .collect();
                }
            }
        }
        response
    }

    /// The first listed transaction the store holds, whole.
    fn listed_tx(&self) -> Vec<u8> {
        let snap = self.store.begin_read().expect("a read");
        let mut height = 0u64;
        loop {
            let block = match snap.block(BlockHeight::from_raw(height)).expect("a read") {
                AtHeight::Recorded(body) => body.block,
                AtHeight::AboveTip => panic!("the chain lists no transaction"),
            };
            if !block.transaction_hashes.is_empty() {
                let request = RequestBodies {
                    hashes: vec![*block.hash().as_bytes()],
                };
                let response = serve_bodies(&self.store, &request).expect("the store answers");
                if let Some(TxBody::Full(bytes)) = response.bodies[0].txs.first() {
                    return bytes.clone();
                }
            }
            height += 1;
        }
    }

    fn skeleton(&self, txid: &shekyl_types::TxHash) -> SkeletonTx {
        let snap = self.store.begin_read().expect("a read");
        let record = snap
            .tx_record(txid)
            .expect("a read")
            .expect("a listed transaction is held");
        record.skeleton_of()
    }
}

impl SyncPeer for ServingPeer {
    fn on_message(&mut self, heard: &Heard) -> Vec<Vec<u8>> {
        match heard.command {
            Command::RequestHeaders => {
                self.seen.header_requests.fetch_add(1, Ordering::AcqRel);
                let request =
                    RequestHeaders::decode(&heard.payload).expect("the node's request decodes");
                let mut response = serve_headers(&self.store, &request).expect("the store answers");
                if let Some(work) = self.tip_work {
                    response.tip_work = work;
                }
                vec![answer(heard, Command::ResponseHeaders, &response)]
            }
            Command::RequestBodies => {
                self.seen.body_requests.fetch_add(1, Ordering::AcqRel);
                let request =
                    RequestBodies::decode(&heard.payload).expect("the node's request decodes");
                let response = self.bodies(&request);
                let frame = answer(heard, Command::ResponseBodies, &response);
                self.seen
                    .body_answered_bytes
                    .fetch_add(frame.len(), Ordering::AcqRel);
                if let Bodies::Hold(held) = &self.bodies {
                    held.lock().expect("held").push(frame);
                    return Vec::new();
                }
                vec![frame]
            }
            Command::RequestCompactMissingTx => self.missing_txs(heard),
            command => {
                self.seen.note_other(command);
                Vec::new()
            }
        }
    }
}

/// A peer serving a header chain from genesis that no store holds. Its
/// body answer is unavailable for every block.
pub struct HeaderChainPeer {
    chain: Vec<(BlockHash, Vec<u8>)>,
    index: HashMap<BlockHash, usize>,
    tip_work: u128,
    seen: Arc<Seen>,
}

impl HeaderChainPeer {
    /// `chain` is every header from genesis, in order; `tip_work` is the
    /// work its responses state.
    #[must_use]
    pub fn new(chain: Vec<(BlockHash, Vec<u8>)>, tip_work: u128) -> (Self, Arc<Seen>) {
        let index = chain
            .iter()
            .enumerate()
            .map(|(height, (hash, _))| (*hash, height))
            .collect();
        let seen = Arc::new(Seen::default());
        (
            Self {
                chain,
                index,
                tip_work,
                seen: Arc::clone(&seen),
            },
            seen,
        )
    }

    fn headers(&self, request: &RequestHeaders) -> ResponseHeaders {
        let start = request.block_ids.iter().find_map(|hash| {
            let hash = BlockHash::from_bytes(*hash);
            if hash == BlockHash::NULL {
                Some(0)
            } else {
                self.index.get(&hash).map(|height| height + 1)
            }
        });
        let Some(start) = start else {
            return ResponseHeaders {
                blobs: Vec::new(),
                tip_work: self.tip_work,
                more: false,
            };
        };
        let max = usize::try_from(HEADERS_RESPONSE_BYTES).unwrap_or(usize::MAX);
        let mut blobs = Vec::new();
        let mut sent = 0usize;
        let mut at = start;
        while let Some((_, blob)) = self.chain.get(at) {
            if sent + blob.len() > max {
                break;
            }
            sent += blob.len();
            blobs.push(blob.clone());
            at += 1;
        }
        ResponseHeaders {
            blobs,
            tip_work: self.tip_work,
            more: at < self.chain.len(),
        }
    }
}

impl SyncPeer for HeaderChainPeer {
    fn on_message(&mut self, heard: &Heard) -> Vec<Vec<u8>> {
        match heard.command {
            Command::RequestHeaders => {
                self.seen.header_requests.fetch_add(1, Ordering::AcqRel);
                let request =
                    RequestHeaders::decode(&heard.payload).expect("the node's request decodes");
                vec![answer(
                    heard,
                    Command::ResponseHeaders,
                    &self.headers(&request),
                )]
            }
            Command::RequestBodies => {
                self.seen.body_requests.fetch_add(1, Ordering::AcqRel);
                let request =
                    RequestBodies::decode(&heard.payload).expect("the node's request decodes");
                let response = ResponseBodies {
                    bodies: Vec::new(),
                    deferred: Vec::new(),
                    missed_ids: request.hashes,
                };
                vec![answer(heard, Command::ResponseBodies, &response)]
            }
            command => {
                self.seen.note_other(command);
                Vec::new()
            }
        }
    }
}

/// A request a peer sends the node, as a notice in cells.
#[must_use]
pub fn request_headers(locator: Vec<[u8; HASH_SIZE]>) -> Vec<u8> {
    frame(
        Command::RequestHeaders,
        &RequestHeaders { block_ids: locator },
    )
}

/// The block at `height` in `store`, announced as a peer announces it: a
/// 2008 carrying the block, every listed transaction whole, and its
/// bundle references.
///
/// # Panics
///
/// The store does not hold the block.
#[must_use]
pub fn announcement(store: &ChainStore, height: u64) -> Vec<u8> {
    let snap = store.begin_read().expect("a read");
    let block = match snap.block(BlockHeight::from_raw(height)).expect("a read") {
        AtHeight::Recorded(body) => body.block,
        AtHeight::AboveTip => panic!("no block at {height}"),
    };
    let count = height + 1;
    drop(snap);
    let request = RequestBodies {
        hashes: vec![*block.hash().as_bytes()],
    };
    let body = serve_bodies(store, &request)
        .expect("the store answers")
        .bodies
        .remove(0);
    let payload = NewCompactBlock {
        b: BlockCompleteEntry {
            pruned: false,
            block: body.block,
            block_weight: 0,
            txs: body
                .txs
                .into_iter()
                .map(|tx| match tx {
                    TxBody::Full(blob) => TxBlobEntry {
                        blob,
                        prunable_hash: [0; HASH_SIZE],
                    },
                    TxBody::Skeleton(_) => panic!("a held block serves whole"),
                })
                .collect(),
            bundle_references: body.bundle_references,
        },
        current_blockchain_height: count,
    };
    frame(Command::NewCompactBlock, &payload)
}

/// The block at `height` in `store` as this node's relay announces it: a
/// 2008 carrying the block and its bundle references, and no transaction.
///
/// # Panics
///
/// The store does not hold the block.
#[must_use]
pub fn compact_announcement(store: &ChainStore, height: u64) -> Vec<u8> {
    let body = stored_body(store, height);
    let payload = NewCompactBlock {
        b: BlockCompleteEntry {
            pruned: false,
            block: body.block,
            block_weight: 0,
            txs: Vec::new(),
            bundle_references: body.bundle_references,
        },
        current_blockchain_height: height + 1,
    };
    frame(Command::NewCompactBlock, &payload)
}

/// The transactions the block at `height` in `store` lists, whole, in
/// the block's order.
///
/// # Panics
///
/// The store does not hold the block, or a transaction is not whole.
#[must_use]
pub fn listed_txs(store: &ChainStore, height: u64) -> Vec<Transaction> {
    stored_body(store, height)
        .txs
        .into_iter()
        .map(|tx| match tx {
            TxBody::Full(blob) => Transaction::from_bytes(&blob).expect("a stored transaction"),
            TxBody::Skeleton(_) => panic!("a held block serves whole"),
        })
        .collect()
}

/// The block at `height` in `store`, as the node's body server sends it.
fn stored_body(store: &ChainStore, height: u64) -> shekyl_wire::BlockBody {
    let snap = store.begin_read().expect("a read");
    let block = match snap.block(BlockHeight::from_raw(height)).expect("a read") {
        AtHeight::Recorded(body) => body.block,
        AtHeight::AboveTip => panic!("no block at {height}"),
    };
    drop(snap);
    let request = RequestBodies {
        hashes: vec![*block.hash().as_bytes()],
    };
    serve_bodies(store, &request)
        .expect("the store answers")
        .bodies
        .remove(0)
}
