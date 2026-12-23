// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! LV-2b notify maps: 2002–2004 / 2006–2010.
//!
//! Pins the fluff and stem notices, empty-container omit, CONTAINER_POD_AS_BLOB, pruned vs
//! unpruned `txs`, and the bundle-references transport cap.

use shekyl_levin::{
    hash_list_request_len, missing_tx_request_len, notify, stem_transaction_len,
    BlockCompleteEntry, BucketReader, Command, GetTxpoolComplement, NewCompactBlock,
    NewTransactions, PayloadCap, PayloadError, PortableMap, Received, RequestBodies,
    RequestBundleBodies, RequestCompactMissingTx, RequestHeaders, ResponseTxpoolComplement,
    ResponseTxpoolComplementSize, StemTransaction, TxBlobEntry, CAP_REQUEST_COMPACT_MISSING_TX,
    CAP_RESPONSE_TXPOOL_COMPLEMENT, CAP_STEM_TRANSACTION, HASH_SIZE, MAX_BLOCK_TXS,
    MAX_BODIES_REQUESTED, MAX_BUNDLE_BODY_REQUEST_COUNT, MAX_BUNDLE_REFERENCES, MAX_LOCATOR_IDS,
    MAX_POOL_TXS, NOTIFY_NEW_TRANSACTIONS, NOTIFY_REQUEST_COMPACT_MISSING_TX,
    NOTIFY_RESPONSE_TXPOOL_COMPLEMENT, NOTIFY_STEM_TRANSACTION,
};
use shekyl_portable_storage::{store_to_binary, Array, Section, Value};
use shekyl_wire::transaction::TX_WEIGHT_LIMIT;

fn round_trip<T: PortableMap + PartialEq + std::fmt::Debug>(value: &T) {
    let bytes = value.store().expect("store");
    let decoded = T::load(&bytes).expect("load");
    assert_eq!(&decoded, value);
}

fn empty_block() -> BlockCompleteEntry {
    BlockCompleteEntry {
        pruned: false,
        block: b"blk".to_vec(),
        block_weight: 0,
        txs: Vec::new(),
        bundle_references: Vec::new(),
    }
}

#[test]
fn hash_size_is_a_crypto_hash() {
    assert_eq!(HASH_SIZE, 32);
}

/// A block carries at most one section's references, and a section names
/// at most `W₂` of them: the ruled band's top. Red edit: move the section
/// bound in `shekyl-types` — this names the drift.
#[test]
fn a_blocks_references_are_at_most_one_sections() {
    assert_eq!(
        u64::try_from(MAX_BUNDLE_REFERENCES).expect("fits"),
        shekyl_archival_retention::constants::W2_MAX_DEFENSIBLE_BLOCKS
    );
}

/// A 2002 is the fluff notice and says nothing else: the inherited
/// `dandelionpp_fluff` member is gone (2026-12-22), and its two members
/// are the padding and the transactions.
///
/// Red edit: write a `dandelionpp_fluff` member in
/// `NewTransactions::to_section`.
#[test]
fn a_fluff_notice_has_no_stem_flag() {
    let msg = NewTransactions {
        txs: vec![b"tx1".to_vec()],
        padding: b"pad".to_vec(),
    };
    let section = msg.to_section().expect("section");
    assert!(section.get("dandelionpp_fluff").is_none());
    assert!(section.get("_").is_some());
    assert!(section.get("txs").is_some());
    round_trip(&msg);
}

/// The stem notice (2019) is one transaction under its key, its counter is
/// the encoder, and its cap is the notice of one transaction at the weight
/// limit, the largest a pool admits.
///
/// Red edit: drop the blob's length varint from `stem_transaction_len`, or
/// derive `CAP_STEM_TRANSACTION` from `MAX_TX_SIZE`.
#[test]
fn a_stem_notice_is_one_transaction_and_its_cap_is_the_weight_limit() {
    let msg = StemTransaction {
        tx: b"tx1".to_vec(),
    };
    let section = msg.to_section().expect("section");
    assert_eq!(section.get("tx"), Some(&Value::Bytes(b"tx1".to_vec())));
    round_trip(&msg);

    for len in [0, 1, 63, 64, 16_383, 16_384, TX_WEIGHT_LIMIT] {
        let notice = StemTransaction {
            tx: vec![0x5A; len],
        };
        assert_eq!(stored_len(&notice), stem_transaction_len(len), "{len}");
    }
    assert_eq!(CAP_STEM_TRANSACTION, stem_transaction_len(TX_WEIGHT_LIMIT));
    assert_eq!(
        Command::from_wire(NOTIFY_STEM_TRANSACTION).map(Command::payload_cap),
        Some(shekyl_levin::PayloadCap::Fixed(CAP_STEM_TRANSACTION))
    );
    assert_eq!(NOTIFY_STEM_TRANSACTION, 2019);
}

/// A stem notice without its transaction is not one.
#[test]
fn a_stem_notice_without_its_transaction_is_refused() {
    let bytes = store_to_binary(&Section::new()).expect("encode");
    assert!(StemTransaction::load(&bytes).is_err());
}

#[test]
fn new_transactions_empty_txs_omitted() {
    let msg = NewTransactions {
        txs: Vec::new(),
        padding: Vec::new(),
    };
    let section = msg.to_section().expect("section");
    assert!(section.get("txs").is_none());
    round_trip(&msg);
}

#[test]
fn new_transactions_with_only_padding_loads_empty() {
    let mut section = Section::new();
    section.insert("_", Value::Bytes(Vec::new()));
    let bytes = store_to_binary(&section).expect("encode");
    let loaded = NewTransactions::load(&bytes).expect("load");
    assert!(loaded.txs.is_empty());
}

#[test]
fn new_transactions_notify_survives_bucket_reader() {
    let msg = NewTransactions {
        txs: vec![b"tx".to_vec()],
        padding: Vec::new(),
    };
    let body = msg.store().expect("store");
    let bucket = notify(NOTIFY_NEW_TRANSACTIONS, &body);
    let mut reader = BucketReader::new();
    reader.feed(&bucket).expect("feed");
    match reader.next_message().expect("parse") {
        Some(Received::Notification { command, payload }) => {
            assert_eq!(command, NOTIFY_NEW_TRANSACTIONS);
            assert_eq!(NewTransactions::load(&payload).expect("load"), msg);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn unpruned_txs_are_blob_array_hashes_dropped() {
    let entry = BlockCompleteEntry {
        pruned: false,
        block: b"blk".to_vec(),
        block_weight: 0,
        txs: vec![TxBlobEntry {
            blob: b"tx".to_vec(),
            prunable_hash: [0x11; HASH_SIZE],
        }],
        bundle_references: Vec::new(),
    };
    let section = entry.to_section().expect("section");
    match section.get("txs") {
        Some(Value::Array(Array::Bytes(blobs))) => assert_eq!(blobs, &vec![b"tx".to_vec()]),
        other => panic!("expected blob array, got {other:?}"),
    }
    let loaded = BlockCompleteEntry::load(&entry.store().expect("store")).expect("load");
    assert_eq!(loaded.txs[0].blob, b"tx");
    assert_eq!(loaded.txs[0].prunable_hash, [0u8; HASH_SIZE]);
}

#[test]
fn pruned_txs_are_objects() {
    let entry = BlockCompleteEntry {
        pruned: true,
        block: b"blk".to_vec(),
        block_weight: 12,
        txs: vec![TxBlobEntry {
            blob: b"tx".to_vec(),
            prunable_hash: [0x22; HASH_SIZE],
        }],
        bundle_references: vec![b"ref-a".to_vec(), b"ref-b".to_vec()],
    };
    let section = entry.to_section().expect("section");
    assert!(matches!(
        section.get("txs"),
        Some(Value::Array(Array::Object(_)))
    ));
    round_trip(&entry);
}

#[test]
fn empty_unpruned_txs_omitted() {
    let entry = empty_block();
    let section = entry.to_section().expect("section");
    assert!(section.get("txs").is_none());
    assert!(section.get("pruned").is_none());
    assert!(section.get("block_weight").is_none());
    assert!(section.get("bundle_references").is_none());
    round_trip(&entry);
}

/// One section's references pass both ways; one more is refused on
/// either side of the codec. Red edit: drop either check — the side
/// without it accepts the oversized section.
#[test]
fn references_over_cap_rejected() {
    let at_cap = BlockCompleteEntry {
        bundle_references: vec![vec![0xAB]; MAX_BUNDLE_REFERENCES],
        ..empty_block()
    };
    round_trip(&at_cap);
    let over = BlockCompleteEntry {
        bundle_references: vec![vec![0xAB]; MAX_BUNDLE_REFERENCES + 1],
        ..empty_block()
    };
    let refused = PayloadError::TooManyReferences {
        got: MAX_BUNDLE_REFERENCES + 1,
        max: MAX_BUNDLE_REFERENCES,
    };
    assert_eq!(over.to_section(), Err(refused.clone()));
    let mut section = at_cap.to_section().expect("section");
    section.insert(
        "bundle_references",
        Value::Array(Array::Bytes(vec![vec![0xAB]; MAX_BUNDLE_REFERENCES + 1])),
    );
    assert_eq!(BlockCompleteEntry::from_section(&section), Err(refused));
}

#[test]
fn new_compact_block_round_trip() {
    round_trip(&NewCompactBlock {
        b: empty_block(),
        current_blockchain_height: 9,
    });
}

/// A POD-as-blob field whose length is not a whole number of elements is
/// refused, not truncated: the pool complement's hash list, which carries
/// the decoder now that the inherited block and chain requests are retired.
#[test]
fn pod_blob_rejects_non_multiple() {
    let mut section = Section::new();
    section.insert("hashes", Value::Bytes(vec![0u8; 31]));
    let bytes = store_to_binary(&section).expect("encode");
    assert_eq!(
        GetTxpoolComplement::load(&bytes),
        Err(PayloadError::PodBlobLength {
            field: "hashes",
            element: HASH_SIZE,
            got: 31,
        })
    );
}

#[test]
fn compact_missing_tx_round_trip() {
    round_trip(&RequestCompactMissingTx {
        block_hash: [0xdd; HASH_SIZE],
        current_blockchain_height: 7,
        missing_tx_indices: vec![0, 2, 5],
    });
}

#[test]
fn txpool_complement_empty_omitted() {
    let msg = GetTxpoolComplement { hashes: Vec::new() };
    let section = msg.to_section().expect("section");
    assert!(section.get("hashes").is_none());
    round_trip(&msg);
}

#[test]
fn txpool_complement_hashes_round_trip() {
    round_trip(&GetTxpoolComplement {
        hashes: vec![[0xee; HASH_SIZE]],
    });
}

fn missing_request(count: usize) -> RequestCompactMissingTx {
    RequestCompactMissingTx {
        block_hash: [0x5A; HASH_SIZE],
        current_blockchain_height: u64::MAX,
        missing_tx_indices: (0..u64::try_from(count).expect("fits")).collect(),
    }
}

fn stored_len<T: PortableMap>(value: &T) -> u64 {
    u64::try_from(value.store().expect("store").len()).expect("fits")
}

/// The 2009 cap is exactly what the encoder writes for a request naming
/// `MAX_BLOCK_TXS` indices, and the count matches the encoder at every
/// length, the empty list (whose key is omitted) included. It is one
/// cell: the request no longer counts toward K.
///
/// Red edit: set `CAP_REQUEST_COMPACT_MISSING_TX` to any other figure (the
/// inherited 1 MiB), or add a member to `to_section` without counting it.
#[test]
fn the_missing_tx_request_cap_is_a_request_for_a_full_block() {
    for count in [0, 1, 7, 8, 63, MAX_BLOCK_TXS] {
        assert_eq!(
            stored_len(&missing_request(count)),
            missing_tx_request_len(count),
            "{count} indices"
        );
    }
    assert_eq!(
        stored_len(&missing_request(MAX_BLOCK_TXS)),
        CAP_REQUEST_COMPACT_MISSING_TX
    );
    assert_eq!(
        Command::from_wire(NOTIFY_REQUEST_COMPACT_MISSING_TX).map(Command::payload_cap),
        Some(shekyl_levin::PayloadCap::Fixed(
            CAP_REQUEST_COMPACT_MISSING_TX
        ))
    );
    const { assert!(CAP_REQUEST_COMPACT_MISSING_TX <= 65_522, "one cell body") };
}

fn ids(count: u64) -> Vec<[u8; HASH_SIZE]> {
    vec![[0x7C; HASH_SIZE]; usize::try_from(count).expect("fits")]
}

/// Each request that is one list of hashes (2010, 2011, 2013, 2016) has the
/// cap the encoder writes at its largest count, and the count matches the
/// encoder at the widths where the length varint grows and at the empty
/// list, whose key is omitted. All but 2010 are one cell, so 2010 alone of
/// them counts toward K.
///
/// Red edit: drop the varint of the blob's length from
/// `hash_list_request_len`, or give any of the four another figure.
#[test]
fn a_hash_list_request_cap_is_its_largest_request() {
    for count in [0, 1, 2, 511, 512, MAX_POOL_TXS as u64] {
        let refill = GetTxpoolComplement { hashes: ids(count) };
        assert_eq!(
            stored_len(&refill),
            hash_list_request_len("hashes", count),
            "{count} hashes"
        );
    }
    let largest = [
        (
            Command::GetTxpoolComplement,
            stored_len(&GetTxpoolComplement {
                hashes: ids(MAX_POOL_TXS as u64),
            }),
        ),
        (
            Command::RequestHeaders,
            stored_len(&RequestHeaders {
                block_ids: ids(MAX_LOCATOR_IDS),
            }),
        ),
        (
            Command::RequestBodies,
            stored_len(&RequestBodies {
                hashes: ids(MAX_BODIES_REQUESTED as u64),
            }),
        ),
        (
            Command::RequestBundleBodies,
            stored_len(&RequestBundleBodies {
                hashes: ids(MAX_BUNDLE_BODY_REQUEST_COUNT),
            }),
        ),
    ];
    for (command, len) in largest {
        assert_eq!(command.payload_cap(), PayloadCap::Fixed(len), "{command:?}");
        assert_eq!(
            len > u64::try_from(shekyl_link::MAX_ONE_CELL_PAYLOAD).expect("fits"),
            command == Command::GetTxpoolComplement,
            "{command:?} against one cell body"
        );
    }
}

/// `MAX_POOL_TXS` hashes pass both ways; one more is refused on either side
/// of the codec. Red edit: drop either check; the side without it accepts
/// the oversized list.
#[test]
fn a_refill_request_past_the_pools_count_is_refused() {
    let most = MAX_POOL_TXS as u64;
    round_trip(&GetTxpoolComplement { hashes: ids(most) });
    let refused = PayloadError::OverCount {
        field: "hashes",
        got: MAX_POOL_TXS + 1,
        max: MAX_POOL_TXS,
    };
    let over = GetTxpoolComplement {
        hashes: ids(most + 1),
    };
    assert_eq!(over.to_section(), Err(refused.clone()));
    let mut section = Section::new();
    section.insert("hashes", Value::Bytes(over.hashes.concat()));
    assert_eq!(GetTxpoolComplement::from_section(&section), Err(refused));
}

/// `MAX_BLOCK_TXS` indices pass both ways; one more is refused on either
/// side of the codec. Red edit: drop either check — the side without it
/// accepts the oversized list.
#[test]
fn missing_tx_indices_over_a_block_are_refused() {
    round_trip(&missing_request(MAX_BLOCK_TXS));
    let refused = PayloadError::TooManyIndices {
        got: MAX_BLOCK_TXS + 1,
        max: MAX_BLOCK_TXS,
    };
    assert_eq!(
        missing_request(MAX_BLOCK_TXS + 1).to_section(),
        Err(refused.clone())
    );
    let mut section = missing_request(MAX_BLOCK_TXS)
        .to_section()
        .expect("section");
    let over: Vec<u8> = (0..u64::try_from(MAX_BLOCK_TXS + 1).expect("fits"))
        .flat_map(u64::to_le_bytes)
        .collect();
    section.insert("missing_tx_indices", Value::Bytes(over));
    assert_eq!(
        RequestCompactMissingTx::from_section(&section),
        Err(refused)
    );
}

/// The 2018 counter is the encoder, with and without transactions and
/// with `more` either way.
///
/// Red edit: drop the `more` member, or the `txs` member's count, from
/// `ResponseTxpoolComplementSize::encoded_len`.
#[test]
fn the_complement_answer_counter_is_the_encoder() {
    for lens in [&[][..], &[1], &[100, 200, 63, 64], &[16_384, 1]] {
        let txs: Vec<Vec<u8>> = lens.iter().map(|len| vec![0xC3; *len]).collect();
        let counted = lens
            .iter()
            .fold(ResponseTxpoolComplementSize::EMPTY, |size, len| {
                size.with(*len)
            })
            .encoded_len();
        for more in [false, true] {
            let answer = ResponseTxpoolComplement {
                txs: txs.clone(),
                more,
            };
            assert_eq!(stored_len(&answer), counted, "{lens:?} more={more}");
        }
    }
    assert_eq!(
        Command::from_wire(NOTIFY_RESPONSE_TXPOOL_COMPLEMENT).map(Command::payload_cap),
        Some(shekyl_levin::PayloadCap::Fixed(
            CAP_RESPONSE_TXPOOL_COMPLEMENT
        ))
    );
}
