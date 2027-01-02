// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's pending records, offered to the curve tree before the
//! block that carries them folds (`CT6_PROVING_STATE.md` §11.13).
//!
//! These passes sit beside the registration harness in [`super`] so
//! `ownership.rs` stays the production module plus that harness.

use super::expected_outputs_of;
use super::tests::{
    ingest_genesis, nothing_new, probe, scan_result_with, CHAIN, OTHER_CHAIN, PER_BLOCK, SEED_MULT,
};
use crate::engine::test_support::{
    edit_pending, edit_pending_file, non_staker_engine, reopen_after, seeded_commitment,
    seeded_output_key, seeded_tx_leaves,
};
use crate::engine::{Engine, SoloSigner};
use crate::scan::ScanResult;

/// A transaction the persona built: `n` outputs with seeded keys and a
/// conforming extra, so it parses whole, hashes, and yields leaves.
fn persona_tx(seed: u64, n: usize) -> shekyl_wire::Transaction {
    use shekyl_wire::{Ct, CtBase, Input, Output, Transaction, TxPrefix};

    let outputs = (0..n)
        .map(|i| {
            let vout = u64::try_from(i).expect("a vout fits u64");
            Output {
                amount: 0,
                key: seeded_output_key(OTHER_CHAIN, seed, vout),
                view_tag: 0,
            }
        })
        .collect();
    Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![Input::Gen(seed)],
            outputs,
            extra: crate::engine::test_support::conforming_pqc_extra(n),
        },
        ct: Ct::Null(CtBase {
            enc_amounts: vec![[0u8; 9]; n],
            enc_labels: vec![[0u8; 9]; n],
            commitments: (0..n)
                .map(|i| {
                    let vout = u64::try_from(i).expect("a vout fits u64");
                    seeded_commitment(OTHER_CHAIN, seed, vout)
                })
                .collect(),
        }),
    }
}

const PERSONA: shekyl_types::PCanonicalId = shekyl_types::PCanonicalId::from_bytes([0xaa; 32]);

/// Put `tx` on `block` as the persona's one pending drain, as the stake
/// lifecycle's owner saves it before the first send.
fn put_pending_drain(
    block: &mut shekyl_engine_state::PendingPostBlock,
    tx: &shekyl_wire::Transaction,
) {
    use crate::engine::test_support::PendingFixtureBlock as _;
    use shekyl_engine_state::pending_post_block::{PendingDrain, PendingPostState};

    block.put_drain(
        PendingDrain {
            persona: PERSONA,
            tx_bytes: crate::engine::test_support::whole_tx_wire_bytes(tx),
            funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(1)],
            state: PendingPostState::Pending,
            reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
            terminal: None,
        },
        shekyl_types::ChainCount::from_raw(1),
    );
}

/// A wallet with no stake engine, opened over a pending file that holds
/// `tx` as the persona's pending drain. A session reads the file once, at
/// its open, so the file is written by an earlier session: the wallet is
/// created, the drain is put in its file, and it is closed and opened
/// again.
async fn opened_over_a_pending_drain(
    seed: u8,
    tx: &shekyl_wire::Transaction,
) -> (tempfile::TempDir, Engine<SoloSigner>) {
    let (tmp, engine) = non_staker_engine(seed);
    edit_pending_file(&engine, |block| put_pending_drain(block, tx)).await;
    let engine = reopen_after(engine, &tmp.path().join("wallet"), |_| {}).await;
    (tmp, engine)
}

/// The block at height 1 carrying `tx`, as the scan would hand it to
/// the ingest: leaves decoded from the transaction itself, with its hash.
fn block_one_carrying(tx: &shekyl_wire::Transaction) -> Vec<crate::scan::OwnedTxLeaves> {
    let mut scannable = crate::engine::test_support::make_synthetic_block(
        1,
        shekyl_types::BlockHash::from_bytes([0x01; 32]),
    );
    scannable.block.transaction_hashes.push(tx.hash());
    scannable
        .transactions
        .push(shekyl_wire::BoundTx::whole(tx.clone()));
    crate::engine::curve_tree_decode::decode_block_leaves(&scannable).expect("the block decodes")
}

/// A scan result over `1..END` whose block 1 carries `tx` and whose other
/// blocks are empty. The shadow tree and its header roots are
/// [`super::scan_result_with`]'s: ingested through the tip, then read.
async fn result_carrying(tx: &shekyl_wire::Transaction) -> ScanResult {
    let block_one = std::sync::Arc::new(block_one_carrying(tx));
    scan_result_with(
        |height| {
            if height == 1 {
                std::sync::Arc::clone(&block_one)
            } else {
                seeded_tx_leaves(CHAIN, height, 0)
            }
        },
        Vec::new(),
    )
    .await
}

/// The outputs of a transaction the persona built are registered as
/// the block carrying it folds — named ahead by `(tx_hash, vout)` from
/// the sealed pending record, confirmed by key at ingest — so by the
/// time the leaf drains it is held and nothing is owed.
///
/// The probe right after the ingest is the discriminator: registered at
/// ingest, the pair is `AlreadyHeld`; registered by nobody, the probe
/// is its first registration and reads `after_drain == 1`.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_transactions_outputs_are_registered_as_its_block_folds() {
    let tx = persona_tx(900, 3);
    let (_tmp, engine) = opened_over_a_pending_drain(SEED_MULT.wrapping_add(7), &tx).await;
    ingest_genesis(&engine).await;

    let mut result = result_carrying(&tx).await;
    let set = engine
        .owned_outputs(&result)
        .await
        .expect("the ledger owner runs");
    assert_eq!(
        set.expected,
        expected_outputs_of(&crate::engine::test_support::whole_tx_wire_bytes(&tx)),
        "every output of the sealed transaction, by hash and position"
    );
    assert_eq!(set.expected.len(), 3);
    assert!(!set.persona_seal_unreadable);

    engine
        .ingest_scan_result_into_curve_tree(&mut result)
        .await
        .expect("the scan result ingests");

    // The miner transaction of block 1 has no outputs, so the persona's
    // transaction takes the gindexes after the genesis chunk.
    for (vout, expected) in set.expected.iter().enumerate() {
        let index = u64::try_from(vout).expect("a vout fits u64");
        let pair = (
            shekyl_curve_tree::Gindex::from_raw(PER_BLOCK + index),
            expected.output_key,
        );
        let at_spend = probe(&engine, pair).await;
        assert_eq!(
            at_spend.already_held, 1,
            "vout {vout}: held since its block folded"
        );
        assert_eq!(at_spend.reconciliation, None, "vout {vout}: nothing owed");
    }
}

/// What `engine` offers the tree with nothing new scanned.
async fn offered(engine: &Engine<SoloSigner>) -> super::OwnedSet {
    engine
        .owned_outputs(&nothing_new())
        .await
        .expect("the ledger owner runs")
}

/// The expectation lives as long as its record, as the session holds it.
/// The session read its records at the open, so a drain taken out of the
/// file under it is still expected; at the next open, which reads the file
/// without it, it is gone from the offer, and the output is the scan
/// seal's to name.
/// Red edit: read the pending file in `owned_outputs`, in place of the
/// session's records, and the drain is gone before the wallet is opened
/// again.
#[tokio::test(flavor = "multi_thread")]
async fn a_retired_pending_record_withdraws_its_expectations() {
    let tx = persona_tx(901, 2);
    let (tmp, engine) = opened_over_a_pending_drain(SEED_MULT.wrapping_add(8), &tx).await;
    assert_eq!(offered(&engine).await.expected.len(), 2);

    let removed = edit_pending_file(&engine, |block| {
        use crate::engine::test_support::PendingFixtureBlock as _;
        block.parts(|parts| {
            let held = parts.drains.len();
            parts.drains.retain(|drain| drain.persona != PERSONA);
            parts.drains.len() != held
        })
    })
    .await;
    assert!(removed, "the file held the drain");
    assert_eq!(
        offered(&engine).await.expected.len(),
        2,
        "the session expects by the records its open read"
    );

    let engine = reopen_after(engine, &tmp.path().join("wallet"), |_| {}).await;
    let set = offered(&engine).await;
    assert!(set.expected.is_empty());
    assert!(!set.persona_seal_unreadable);
}

/// With the wallet's staking started, a refresh expects by the records the
/// stake engine holds and never by the file: the open's records until the
/// stake lifecycle's owner is loaded, then the ones the owner published,
/// read through one handle ([`Engine::pending_records`]). No owner is
/// loaded here (the wallet has verified no block), so the records are the
/// open's. A drain in them when staking starts is expected. One put in the
/// file after the start, under the session, is in no record the stake
/// engine holds and expects nothing.
/// Red edit: read the pending file in `owned_outputs`, in place of the
/// session's records.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_expects_by_the_stake_engines_records_and_never_by_the_file() {
    use crate::engine::test_support::{staker_engine, start_staking};

    let (_tmp, engine) = staker_engine(3, SEED_MULT.wrapping_add(9)).await;
    let tx = persona_tx(903, 2);
    edit_pending(&engine, |block| put_pending_drain(block, &tx)).await;
    let before = std::sync::Arc::new(tokio::sync::RwLock::new(engine));
    let _scan = start_staking(&before).await;
    assert_eq!(
        before
            .read()
            .await
            .owned_outputs(&nothing_new())
            .await
            .expect("the ledger owner runs")
            .expected
            .len(),
        2,
        "the records held at the start carry the drain"
    );

    let (_tmp, engine) = staker_engine(3, SEED_MULT.wrapping_add(10)).await;
    let after = std::sync::Arc::new(tokio::sync::RwLock::new(engine));
    let _scan = start_staking(&after).await;
    let engine = after.read().await;
    let tx = persona_tx(904, 2);
    edit_pending_file(&engine, |block| put_pending_drain(block, &tx)).await;
    let set = engine
        .owned_outputs(&nothing_new())
        .await
        .expect("the ledger owner runs");
    assert!(
        set.expected.is_empty(),
        "the refresh reads the session's records, which hold no drain"
    );
    assert!(!set.persona_seal_unreadable);
}

/// A pending record whose bytes do not parse costs its expectations
/// and nothing else: the bytes were this wallet's own assembly, so that
/// is a defect to log, and the seal itself is readable.
#[test]
fn unparseable_pending_bytes_expect_nothing() {
    assert!(expected_outputs_of(&[0xff; 7]).is_empty());
    let mut trailing = crate::engine::test_support::whole_tx_wire_bytes(&persona_tx(902, 1));
    trailing.push(0);
    assert!(expected_outputs_of(&trailing).is_empty());
}
