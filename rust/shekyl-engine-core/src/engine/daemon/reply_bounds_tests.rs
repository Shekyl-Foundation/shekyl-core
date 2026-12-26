// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The reply bounds against the wire's own encoding: the largest honest
//! reply fits, read through the wallet's client on the owner's leg, and a
//! longer one is refused before the rest is read.

use super::*;
use crate::engine::daemon::DaemonClient;
use serde_json::json;
use shekyl_rpc_transport::fake_owner::{self, FakeOwner};
use shekyl_rpc_types::kinds::{Asked, Bytes, Count, Height, Integer, Size, Time};
use shekyl_rpc_types::nullable::Nullable;
use shekyl_rpc_types::wire::shared::{OrArchived, Slot};
use shekyl_rpc_types::wire::tx::TxEntry;
use shekyl_wire::transaction::MAX_OUTPUTS;

/// The largest entry an honest daemon writes for one id under `prune`: a
/// body of [`MAX_TX_SIZE`], every number at its widest, and every output.
fn largest_entry() -> TxEntry {
    TxEntry {
        id: HashHex::from_bytes([0xff; 32]),
        body: Bytes(vec![0xff; MAX_TX_SIZE]),
        prunable_hash: Asked::Present(HashHex::from_bytes([0xff; 32])),
        pqc_auth_hash: Asked::Present(Nullable(Some(HashHex::from_bytes([0xff; 32])))),
        archival_size: Asked::Present(Size(u64::MAX)),
        pooled: false,
        mined_height: Nullable(Some(Height(u64::MAX))),
        confirmations: Nullable(Some(Count(u64::MAX))),
        mined_time: Nullable(Some(Time(u64::MAX))),
        output_index: vec![Integer(u64::MAX); MAX_OUTPUTS],
        public: Nullable(Some(false)),
    }
}

/// The JSON-RPC reply carrying `result`, as the daemon writes one.
fn reply_body(result: &impl serde::Serialize) -> Vec<u8> {
    serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 0, "result": result}))
        .expect("a reply serializes")
}

/// `count` ids for one request.
fn ids(count: usize) -> Vec<HashHex> {
    (0..count)
        .map(|n| HashHex::from_bytes([u8::try_from(n).expect("a few ids"); 32]))
        .collect()
}

/// One entry's fields besides its body fit their room.
#[test]
fn an_entry_s_fields_fit_their_room() {
    let entry = serde_json::to_vec(&Slot::Item(largest_entry())).expect("an entry serializes");
    let fields = entry.len() - base64_len(MAX_TX_SIZE);
    assert!(
        fields < TX_ENTRY_FIELDS,
        "an entry's fields take {fields} bytes, past their room of {TX_ENTRY_FIELDS}"
    );
}

/// A request carries no more ids than one maximum block's worth of the
/// largest transactions.
#[test]
fn a_request_carries_at_most_a_block_s_worth() {
    assert!(TxListBatch::of(ids(TXS_PER_REQUEST), true).is_ok());
    assert!(matches!(
        TxListBatch::of(ids(TXS_PER_REQUEST + 1), true),
        Err(RpcError::InternalError(_))
    ));
}

/// The longest honest reply to a full request is read whole through the
/// wallet's client: every entry at its largest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_largest_honest_reply_is_read() {
    let reply: Vec<Slot<TxEntry>> = (0..TXS_PER_REQUEST)
        .map(|_| Slot::Item(largest_entry()))
        .collect();
    let body = reply_body(&reply);
    assert!(
        body.len() <= tx_list_reply(TXS_PER_REQUEST).expect("four ids").get(),
        "the largest honest reply is {} bytes, past the bound",
        body.len()
    );
    let node = FakeOwner::serve(shekyl_network::Network::Regtest, move |_| {
        fake_owner::ok_json(&body)
    });
    let client = DaemonClient::new(node.transport());
    let listed = TxListBatch::of(ids(TXS_PER_REQUEST), true)
        .expect("a full request")
        .list(&client)
        .await
        .expect("the largest honest reply is read");
    assert_eq!(listed.len(), TXS_PER_REQUEST);
}

/// A daemon that sends more than the longest honest reply is refused as a
/// daemon breaking the protocol, before the rest is read: the reply claims
/// a gigabyte and ends early, so a client reading to its end meets a short
/// body instead. Red edit: `TxListBatch::list` asks with `call`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_past_the_bound_is_refused_before_the_rest_is_read() {
    let bound = tx_list_reply(1).expect("one id").get();
    let mut raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
        Content-Length: 1000000000\r\nConnection: close\r\n\r\n"
        .to_vec();
    raw.extend(std::iter::repeat_n(b' ', 3 * bound));
    let node = FakeOwner::serve(shekyl_network::Network::Regtest, move |_| raw.clone());
    let client = DaemonClient::new(node.transport());
    let refused = TxListBatch::of(ids(1), true)
        .expect("one id")
        .list(&client)
        .await
        .expect_err("a reply past the bound is refused");
    assert!(is_past_its_bound(&refused), "{refused:?}");
}

/// The wallet's client on a node that answers every call with `raw`.
fn node_answering(raw: Vec<u8>) -> (FakeOwner, DaemonClient) {
    let node = FakeOwner::serve(shekyl_network::Network::Regtest, move |_| raw.clone());
    let client = DaemonClient::new(node.transport());
    (node, client)
}

/// A reply that claims a gigabyte and sends `3 × bound` bytes, then ends.
fn past(bound: ReplyBound) -> Vec<u8> {
    let mut raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
        Content-Length: 1000000000\r\nConnection: close\r\n\r\n"
        .to_vec();
    raw.extend(std::iter::repeat_n(b' ', 3 * bound.get()));
    raw
}

/// Whether `refused` is a reply past its bound.
fn is_past_its_bound(refused: &RpcError) -> bool {
    matches!(refused, RpcError::ReplyPastBound(_))
}

/// A full page of key images, each answered with the longest keyword, is
/// read; a reply past the bound is refused before the rest is read. Red
/// edit: `chain_spent` asks with `call`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_spent_reply_is_read_under_its_count_s_bound() {
    use shekyl_rpc_types::wire::chain::{Spent, MAX_SPENT_KEY_IMAGES};
    let key_images = || vec![HashHex::from_bytes([1; 32]); MAX_SPENT_KEY_IMAGES];
    let body = reply_body(&vec![Spent::Unspent; MAX_SPENT_KEY_IMAGES]);
    assert!(
        body.len()
            <= chain_spent_reply(MAX_SPENT_KEY_IMAGES)
                .expect("a page")
                .get()
    );
    let (_node, client) = node_answering(fake_owner::ok_json(&body));
    let read = chain_spent(&client, key_images())
        .await
        .expect("the reply is read");
    assert_eq!(read.len(), MAX_SPENT_KEY_IMAGES);

    let (_node, client) = node_answering(past(chain_spent_reply(1).expect("one key image")));
    let refused = chain_spent(&client, ids(1))
        .await
        .expect_err("past its bound");
    assert!(is_past_its_bound(&refused), "{refused:?}");
}

/// A shard body at its frame's ceiling is read, and so is a refusal; a
/// reply past the bound is refused before the rest is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shard_show_reply_is_read_under_its_frame_s_bound() {
    use shekyl_rpc_types::wire::archival::{ShardBody, ShardId};
    const CEILING: u64 = 3_000_000;
    let bound = shard_show_reply(CEILING).expect("a ceiling this platform reads");
    let asked = || ShardId { id: Integer(7) };
    let body = reply_body(&ShardBody {
        id: Integer(u64::MAX),
        body: Bytes(vec![0xff; usize::try_from(CEILING).expect("fits")]),
    });
    assert!(
        body.len() <= bound.get(),
        "{} past {}",
        body.len(),
        bound.get()
    );
    let (_node, client) = node_answering(fake_owner::ok_json(&body));
    let shown = client
        .call_or_refusal_bounded::<wire::ShardShow>(asked(), bound)
        .await
        .expect("the reply is read")
        .expect("a body");
    assert_eq!(shown.body.0.len(), usize::try_from(CEILING).expect("fits"));

    let (_node, client) = node_answering(past(bound));
    let refused = client
        .call_or_refusal_bounded::<wire::ShardShow>(asked(), bound)
        .await
        .expect_err("past its bound");
    assert!(is_past_its_bound(&refused), "{refused:?}");
}

/// The bound Rick ruled (2026-12-26): the shards the scan's checked bytes
/// passed, the one they are in, and three for each block the ledger holds
/// past the scan, and one more. Past `u64` is `None`, never a wrap.
#[test]
fn the_shard_ceiling_counts_the_scan_and_the_blocks_past_it() {
    let at =
        |shards: u64, extra: u64| ArchivalLength::from_raw(shards * SHARD_LENGTH.to_raw() + extra);
    // Nothing scanned, nothing ingested: shard 0 and one block's closings.
    assert_eq!(coverage_shards(at(0, 0), BlockHeight::ZERO, None), Some(4));
    // Scanned through height 99, ledger at 99: shard 3, and one block.
    let scanned = BlockHeight::from_raw(100);
    assert_eq!(
        coverage_shards(at(3, 5), scanned, Some(BlockHeight::from_raw(99))),
        Some(7)
    );
    // Ledger ten blocks past the scan: eleven blocks' closings.
    assert_eq!(
        coverage_shards(at(3, 5), scanned, Some(BlockHeight::from_raw(109))),
        Some(4 + 11 * 3)
    );
    // A ledger behind the scan still allows the one block.
    assert_eq!(
        coverage_shards(at(3, 5), scanned, Some(BlockHeight::from_raw(50))),
        Some(7)
    );
    assert_eq!(
        coverage_shards(
            ArchivalLength::from_raw(u64::MAX),
            BlockHeight::ZERO,
            Some(BlockHeight::from_raw(u64::MAX))
        ),
        None
    );
}

/// The largest final shard's row an honest daemon writes.
fn largest_coverage_shard() -> shekyl_rpc_types::wire::archival::CoverageShard {
    use shekyl_rpc_types::kinds::Micro;
    shekyl_rpc_types::wire::archival::CoverageShard {
        id: Integer(u64::MAX),
        bonded_count: Count(u64::MAX),
        served_count: Nullable(Some(Count(u64::MAX))),
        freeze_height: Height(u64::MAX),
        scarcity: Micro(u64::MAX),
        profit: Nullable(Some(shekyl_units::AtomicUnits::from_raw(u64::MAX).into())),
    }
}

/// The largest closed shard not yet final an honest daemon writes.
fn largest_unfinal_shard() -> shekyl_rpc_types::wire::archival::UnfinalShard {
    shekyl_rpc_types::wire::archival::UnfinalShard {
        id: Integer(u64::MAX),
        closing_height: Height(u64::MAX),
        final_height: Height(u64::MAX),
    }
}

/// A coverage reply with `finals` and `unfinals` entries, every field at
/// its widest.
fn largest_coverage(finals: usize, unfinals: usize) -> wire::archival::Coverage {
    use shekyl_rpc_types::kinds::Milli;
    wire::archival::Coverage {
        height: Height(u64::MAX),
        leaf_count: Count(u64::MAX),
        frozen_count: Count(u64::MAX),
        settled_epoch: Integer(u64::MAX),
        budget: Nullable(Some(shekyl_units::AtomicUnits::from_raw(u64::MAX).into())),
        work: Nullable(Some(Milli(u64::MAX))),
        shard: vec![largest_coverage_shard(); finals],
        unfinal: vec![largest_unfinal_shard(); unfinals],
    }
}

/// Each entry, with its separator, fits its room, and the reply's own
/// fields fit theirs.
#[test]
fn a_coverage_entry_and_its_fields_fit_their_room() {
    let shard = serde_json::to_vec(&largest_coverage_shard()).expect("serializes");
    let unfinal = serde_json::to_vec(&largest_unfinal_shard()).expect("serializes");
    for (what, entry) in [("a final shard", shard), ("an unfinal shard", unfinal)] {
        assert!(
            entry.len() < COVERAGE_ENTRY,
            "{what} takes {} bytes, past its room of {COVERAGE_ENTRY}",
            entry.len()
        );
    }
    let fields = serde_json::to_vec(&largest_coverage(0, 0)).expect("serializes");
    assert!(
        fields.len() < COVERAGE_FIELDS,
        "the reply's fields take {} bytes, past their room of {COVERAGE_FIELDS}",
        fields.len()
    );
}

/// A reply naming as many shards as the ceiling, each at its largest, is
/// read; one naming a shard more is refused, though it fits the bytes; one
/// past the bytes is refused before the rest is read. Red edits: drop the
/// count check, and the reply naming a shard more is read; ask with
/// `call`, and the long reply is not refused at the read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shard_coverage_reply_is_read_under_its_ceiling() {
    const CEILING: u64 = 8;
    let body = reply_body(&largest_coverage(4, 4));
    let bound = shard_coverage_reply(CEILING).expect("a ceiling this platform reads");
    assert!(
        body.len() <= bound.get(),
        "{} past {}",
        body.len(),
        bound.get()
    );
    let (_node, client) = node_answering(fake_owner::ok_json(&body));
    let read = shard_coverage(&client, CEILING)
        .await
        .expect("the reply is read");
    assert_eq!(read.shard.len() + read.unfinal.len(), 8);

    let fewer = shard_coverage_reply(CEILING - 1).expect("a ceiling this platform reads");
    assert!(
        body.len() <= fewer.get(),
        "the reply fits the smaller bound's bytes"
    );
    let refused = shard_coverage(&client, CEILING - 1)
        .await
        .expect_err("a shard more than the ceiling");
    assert!(is_past_its_bound(&refused), "{refused:?}");

    let (_node, client) = node_answering(past(bound));
    let refused = shard_coverage(&client, CEILING)
        .await
        .expect_err("past its bound");
    assert!(is_past_its_bound(&refused), "{refused:?}");
}

/// The largest block header an honest daemon writes, its `pow` asked.
fn largest_block_header() -> shekyl_rpc_types::wire::block::BlockHeader {
    use shekyl_rpc_types::hex128::HexU128;
    let hash = || HashHex::from_bytes([0xff; 32]);
    shekyl_rpc_types::wire::block::BlockHeader {
        version_major: Integer(u64::MAX),
        version_minor: Integer(u64::MAX),
        time: Time(u64::MAX),
        parent: hash(),
        nonce: Integer(u64::MAX),
        orphan: false,
        height: Height(u64::MAX),
        depth: Count(u64::MAX),
        hash: hash(),
        difficulty: HexU128(u128::MAX),
        difficulty_cumulative: HexU128(u128::MAX),
        reward: shekyl_units::AtomicUnits::from_raw(u64::MAX).into(),
        weight: Size(u64::MAX),
        weight_longterm: Nullable(Some(Size(u64::MAX))),
        tx_count: Count(u64::MAX),
        pow: Asked::Present(hash()),
        coinbase: hash(),
        curve_root: hash(),
        section_root: hash(),
    }
}

/// A block transaction of `len` body bytes, every other field at its
/// widest, as `prune` writes it.
fn largest_block_tx(len: usize) -> OrArchived<shekyl_rpc_types::wire::block::BlockTx> {
    OrArchived::Item(shekyl_rpc_types::wire::block::BlockTx {
        id: HashHex::from_bytes([0xff; 32]),
        body: Bytes(vec![0xff; len]),
        prunable_hash: Asked::Present(HashHex::from_bytes([0xff; 32])),
        pqc_auth_hash: Asked::Present(Nullable(Some(HashHex::from_bytes([0xff; 32])))),
        archival_size: Asked::Present(Size(u64::MAX)),
    })
}

/// A block with `bytes` of its own and these transactions, every other
/// field at its widest, its section not asked.
fn largest_block(
    bytes: usize,
    tx: Vec<OrArchived<shekyl_rpc_types::wire::block::BlockTx>>,
) -> wire::block::Block {
    wire::block::Block {
        // A scan's read does not ask for `pow`, so its header leaves it out.
        header: shekyl_rpc_types::wire::block::BlockHeader {
            pow: Asked::Unasked,
            ..largest_block_header()
        },
        body: Bytes(vec![0xff; bytes]),
        tx,
        output_index: Integer(u64::MAX),
        section: Asked::Unasked,
        section_body: Asked::Unasked,
        draws: Nullable(Some(Count(u64::MAX))),
        archival_cumulative: Nullable(Some(Size(u64::MAX))),
    }
}

/// The header, one transaction's fields and the block's own fields each
/// fit their room.
#[test]
fn a_block_s_fields_fit_their_room() {
    let header = serde_json::to_vec(&largest_block_header()).expect("serializes");
    assert!(
        header.len() < BLOCK_HEADER_FIELDS,
        "a header takes {} bytes, past its room of {BLOCK_HEADER_FIELDS}",
        header.len()
    );
    // A one-byte body is four in base64; the rest of its room is padding.
    let tx = serde_json::to_vec(&largest_block_tx(1)).expect("serializes");
    assert!(
        tx.len() + 4 < BLOCK_TX_FIELDS,
        "a transaction's fields take {} bytes, past their room of {BLOCK_TX_FIELDS}",
        tx.len()
    );
    let block = serde_json::to_vec(&largest_block(0, Vec::new())).expect("serializes");
    let unasked = serde_json::to_vec(&largest_block(0, Vec::new()).header).expect("serializes");
    let own = block.len() - unasked.len();
    assert!(
        own < BLOCK_FIELDS,
        "a block's own fields take {own} bytes, past their room of {BLOCK_FIELDS}"
    );
}

/// The longest honest reply, a maximum block's worth of the most
/// transactions a block holds, each at its widest, with the block's own
/// bytes at their most, is read whole; a reply past the bound is refused
/// before the rest is read. Red edit: `block_show` asks with `call`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_show_reply_is_read_under_the_block_s_bound() {
    // Every body one past a multiple of three, the most base64 padding.
    let each = MAX_BLOCK_BYTES / MAX_BLOCK_TXS;
    let each = each - (each + 2) % 3;
    assert_eq!(each % 3, 1);
    let tx = (0..MAX_BLOCK_TXS).map(|_| largest_block_tx(each)).collect();
    let body = reply_body(&largest_block(MAX_BLOCK_BLOB, tx));
    assert!(
        body.len() <= BLOCK_SHOW_REPLY.get(),
        "the largest honest reply is {} bytes, past {}",
        body.len(),
        BLOCK_SHOW_REPLY.get()
    );
    let (_node, client) = node_answering(fake_owner::ok_json(&body));
    let shown = block_show(&client, 7, true)
        .await
        .expect("the reply is read");
    assert_eq!(shown.tx.len(), MAX_BLOCK_TXS);

    let (_node, client) = node_answering(past(BLOCK_SHOW_REPLY));
    let refused = block_show(&client, 7, true)
        .await
        .expect_err("past its bound");
    assert!(is_past_its_bound(&refused), "{refused:?}");
}
