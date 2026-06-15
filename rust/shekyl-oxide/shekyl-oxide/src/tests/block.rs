use crate::block::{Block, BlockHeader};
use crate::fcmp::{CoinbaseBase, EncryptedAmount, EncryptedLabel};
use crate::io::CompressedPoint;
use crate::transaction::{Input, Output, Timelock, Transaction, TransactionPrefix, TxProofs};

// CT-5 pre-0: the consensus `block_header` serializes `curve_tree_root` after
// `nonce` (C++ `src/cryptonote_basic/cryptonote_basic.h`, `FIELD(curve_tree_root)`
// inside `BEGIN_SERIALIZE`/`END_SERIALIZE`). Before pre-0 the Rust `BlockHeader`
// parsed only five fields and stopped at `nonce`, so a real six-field consensus
// header left 32 bytes (the root) unconsumed and the following miner transaction
// mis-aligned. These KATs pin the six-field layout and prove the mis-alignment is
// closed.
//
// E3 severity (verified at source, disposition (a) "not-yet-exercised"): no real
// consensus block had ever been deserialized by the Rust path — `Block::read`
// would have failed loudly on the mis-aligned miner tx — so these KATs establish
// header/block deserialization correctness for the first time rather than
// asserting inertness against a prior compensating offset.

fn sample_header() -> BlockHeader {
    BlockHeader {
        hardfork_version: 1,
        hardfork_signal: 0,
        timestamp: 1_700_000_000,
        previous: [0x11; 32],
        nonce: 0x0403_0201,
        curve_tree_root: [0x22; 32],
    }
}

#[test]
fn header_round_trip_preserves_curve_tree_root() {
    let header = sample_header();
    let serialized = header.serialize();
    let deserialized = BlockHeader::read(&mut serialized.as_slice()).unwrap();
    assert_eq!(header, deserialized);
    assert_eq!(deserialized.curve_tree_root, [0x22; 32]);
}

#[test]
fn header_matches_consensus_field_layout() {
    // Hand-built blob in the consensus field order, with single-byte varints for
    // the small leading fields:
    //   major(varint) | minor(varint) | timestamp(varint) | prev(32) | nonce(4 LE)
    //   | curve_tree_root(32)
    let mut expected = Vec::new();
    expected.push(0x01); // hardfork_version = 1
    expected.push(0x00); // hardfork_signal = 0
    expected.push(0x00); // timestamp = 0
    expected.extend_from_slice(&[0x11; 32]); // previous
    expected.extend_from_slice(&0x0403_0201u32.to_le_bytes()); // nonce (LE)
    expected.extend_from_slice(&[0x22; 32]); // curve_tree_root

    let header = BlockHeader {
        hardfork_version: 1,
        hardfork_signal: 0,
        timestamp: 0,
        previous: [0x11; 32],
        nonce: 0x0403_0201,
        curve_tree_root: [0x22; 32],
    };

    // write reproduces the consensus layout exactly...
    assert_eq!(header.serialize(), expected);
    // ...and read parses the consensus layout with the root intact.
    let parsed = BlockHeader::read(&mut expected.as_slice()).unwrap();
    assert_eq!(parsed, header);
    assert_eq!(parsed.curve_tree_root, [0x22; 32]);
}

#[test]
fn block_round_trip_does_not_misalign_miner_tx() {
    // The §3.6 #2 regression: with the six-field header the miner transaction is
    // read at the correct offset. A full-block round-trip exercises exactly the
    // `BlockHeader::read` → `Transaction::read` boundary that mis-aligned before.
    let miner_transaction = Transaction::V3 {
        prefix: TransactionPrefix {
            additional_timelock: Timelock::None,
            inputs: vec![Input::Gen(500)],
            outputs: vec![Output {
                amount: Some(1_000_000_000),
                key: CompressedPoint([1; 32]),
                view_tag: None,
                staking: None,
            }],
            extra: vec![1, 2, 3],
        },
        proofs: TxProofs::Coinbase(CoinbaseBase {
            encrypted_amounts: vec![EncryptedAmount {
                amount: [0u8; 8],
                amount_tag: 0,
            }],
            encrypted_labels: vec![EncryptedLabel {
                label: [0u8; 8],
                label_tag: 0,
            }],
            commitments: vec![CompressedPoint([0u8; 32])],
        }),
    };

    let block = Block::new(sample_header(), miner_transaction, vec![[0xCD; 32]])
        .expect("valid coinbase block");

    let serialized = block.serialize();
    let deserialized = Block::read(&mut serialized.as_slice()).unwrap();
    assert_eq!(block, deserialized);
    assert_eq!(deserialized.header.curve_tree_root, [0x22; 32]);
    assert_eq!(deserialized.number(), 500);
}
