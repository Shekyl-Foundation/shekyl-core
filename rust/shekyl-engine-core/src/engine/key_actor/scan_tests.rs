// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The key owner's scan: one transaction a step, so a signing asked
//! meanwhile waits for one transaction, and a refused or dropped step
//! leaves the owner running.

#![cfg(test)]

use super::tests::{make_blob, one_batch, positions, HoldOwner, TEST_SEED};
use super::*;
use shekyl_crypto_pq::account::AllKeysBlob;

/// A block whose one transaction pays `owner`'s primary address `n` times.
pub(super) fn block_paying(owner: &AllKeysBlob, n: usize) -> shekyl_scanner::ScannableBlock {
    let kem = shekyl_crypto_pq::kem::HybridKemPublicKey {
        x25519: owner.x25519_pk,
        ml_kem: owner.ml_kem_ek.to_vec(),
    };
    shekyl_scanner::bench_fixtures::scannable_block_for_recipient(
        n,
        &kem,
        owner.spend_pk.as_canonical_bytes(),
        &owner.claim_anchor(),
        &shekyl_scanner::bench_fixtures::fresh_tx_key(),
    )
}

/// The most outputs one block holds, as `(outputs, transactions)`: the
/// spend shape with the most outputs a maximum block fits, over every
/// output count a spend may have and every depth its proof may be at.
/// One input, the fewest a spend has: each further input only adds weight.
fn the_most_outputs_a_block_holds() -> (usize, usize) {
    use shekyl_wire::transaction::weight::{pqc_auth_weight, spend_weight, NonCoinbaseOutputs};
    let block = usize::try_from(shekyl_economics::BLOCK_WEIGHT_MAX_BYTES)
        .expect("a block weight fits usize");
    let mut most = (0, 0);
    for outputs in NonCoinbaseOutputs::each() {
        for layers in shekyl_curve_generators::SpendLayers::each() {
            let weight = spend_weight(1, outputs.get(), layers.as_proof(), 0, pqc_auth_weight(), 0);
            let txs = block / weight;
            if txs * outputs.get() > most.0 * most.1 {
                most = (outputs.get(), txs);
            }
        }
    }
    most
}

// The most outputs a maximum block holds is a spend shape the scanner
// takes whole: no more outputs than a transaction may have, and at
// least the lightest spend's two in each of `MAX_BLOCK_TXS`.
#[test]
fn the_most_outputs_a_block_holds_are_a_shape_the_scanner_takes() {
    let (outputs, txs) = the_most_outputs_a_block_holds();
    assert!(outputs <= shekyl_scanner::MAX_OUTPUTS);
    assert!(txs <= shekyl_wire::transaction::weight::MAX_BLOCK_TXS);
    assert!(outputs * txs >= 2 * shekyl_wire::transaction::weight::MAX_BLOCK_TXS);
}

/// A maximum block ([`the_most_outputs_a_block_holds`]) whose every
/// output pays the wallet whose KEM key is `kem`, spend key `spend` and
/// claim anchor `anchor`.
fn maximum_block_to(
    kem: &shekyl_crypto_pq::kem::HybridKemPublicKey,
    spend: &[u8; 32],
    anchor: &shekyl_crypto_pq::claim_key::ClaimAnchor,
) -> shekyl_scanner::ScannableBlock {
    let (outputs, txs) = the_most_outputs_a_block_holds();
    let all: Vec<_> = (0..txs)
        .map(|_| {
            shekyl_scanner::bench_fixtures::transaction_for_recipient(
                outputs,
                kem,
                spend,
                anchor,
                &shekyl_scanner::bench_fixtures::fresh_tx_key(),
            )
        })
        .collect();
    shekyl_scanner::bench_fixtures::scannable_block_carrying_all(&all)
}

/// A block whose first step the key owner refuses: its coinbase is a
/// spend paying the wallet whose outputs have no encrypted labels. The
/// block passes the checks made before any step is asked, its hashes
/// matching its transactions, so the refusal is the owner's.
fn block_refused_at_its_coinbase(owner: &AllKeysBlob) -> shekyl_scanner::ScannableBlock {
    let mut block = block_paying(owner, 1);
    let mut coinbase = block.transactions[0].tx().clone();
    match &mut coinbase.ct {
        shekyl_wire::Ct::Null(base) | shekyl_wire::Ct::Fcmp { base, .. } => base.enc_labels.clear(),
    }
    block.block.miner_transaction = coinbase;
    block
}

/// The wallet's KEM key, as a sender pays it.
fn kem_of(owner: &AllKeysBlob) -> shekyl_crypto_pq::kem::HybridKemPublicKey {
    shekyl_crypto_pq::kem::HybridKemPublicKey {
        x25519: owner.x25519_pk,
        ml_kem: owner.ml_kem_ek.to_vec(),
    }
}

// The key owner's longest step, for its rustdoc and the package's
// floor-device row (Rick, 2026-12-26): one transaction of the most outputs
// a transaction may have, every one paying the wallet, so each takes the
// whole recovery and its key image. The same transaction paying another
// wallet is the usual step, each output refused at its view tag. Run on
// the floor device:
//
//   cargo test --release -p shekyl-engine-core --lib \
//       one_transaction_s_scan_on_this_machine -- --ignored --nocapture
//
// Each round is one `ScanTransaction` asked of the running owner, its
// mailbox included. It asserts only what each step recovers; the time is
// read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a wall-clock measurement for the floor device, read by a person"]
async fn one_transaction_s_scan_on_this_machine() {
    const ROUNDS: usize = 100;
    let outputs = shekyl_scanner::MAX_OUTPUTS;
    let owner = make_blob(TEST_SEED);
    let other = shekyl_scanner::bench_fixtures::make_bench_wallet();
    let step_to = |kem: &shekyl_crypto_pq::kem::HybridKemPublicKey| {
        let tx = shekyl_scanner::bench_fixtures::transaction_for_recipient(
            outputs,
            kem,
            owner.spend_pk.as_canonical_bytes(),
            &owner.claim_anchor(),
            &shekyl_scanner::bench_fixtures::fresh_tx_key(),
        );
        let mut steps = shekyl_scanner::bench_fixtures::scannable_block_carrying_all(&[tx])
            .into_transactions()
            .expect("the block is well formed");
        // The coinbase is first; the paying transaction is the step.
        steps.pop().expect("the block carries the transaction")
    };
    let ours = step_to(&kem_of(&owner));
    let theirs = step_to(&other.wallet_kem_pk);
    let handle = KeyEngineHandle::spawn_for_test(make_blob(TEST_SEED));
    for (name, tx, found_each) in [("ours", ours, outputs), ("theirs", theirs, 0)] {
        let mut micros = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            let step = ScanTransaction {
                tx: tx.clone(),
                cancel: tokio_util::sync::CancellationToken::new(),
            };
            let started = std::time::Instant::now();
            let outcome = handle
                .actor
                .ask(step)
                .await
                .expect("the owner scans the transaction");
            micros.push(started.elapsed().as_micros());
            let shekyl_scanner::ScanOutcome::Completed(found) = outcome else {
                panic!("an uncancelled step completes");
            };
            assert_eq!(found.len(), found_each, "{name}");
        }
        micros.sort_unstable();
        println!(
            "one transaction's scan ({name}): outputs={outputs} rounds={ROUNDS} min={}us median={}us max={}us",
            micros[0],
            micros[ROUNDS / 2],
            micros[ROUNDS - 1],
        );
    }
}

/// **A signing asked while a maximum block is scanned waits for one
/// transaction, not the block** (Rick, 2026-12-26). The block holds the
/// most outputs a maximum block can, every one paying the wallet. Once its
/// scan has taken a step, a message signing is asked; when it is
/// answered, the owner has taken at most one more step, and the block is
/// not done. Red edit: in `KeyEngineHandle::scan_block`, ask every
/// transaction at once (a task per step, all spawned before the first is
/// answered) rather than one after another, and the signing waits behind
/// the block's queued steps.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signing_asked_while_a_maximum_block_is_scanned_waits_one_transaction() {
    let (_, txs) = the_most_outputs_a_block_holds();
    let owner = make_blob(TEST_SEED);
    let block = maximum_block_to(
        &kem_of(&owner),
        owner.spend_pk.as_canonical_bytes(),
        &owner.claim_anchor(),
    );
    let handle = KeyEngineHandle::spawn_for_test(make_blob(TEST_SEED));
    let cancel = tokio_util::sync::CancellationToken::new();
    let scanning = {
        let (handle, cancel) = (handle.clone(), cancel.clone());
        tokio::spawn(async move { handle.scan_block(block, cancel).await })
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while handle.scan_steps_for_test() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the scan took no step"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    let before = handle.scan_steps_for_test();
    let signed = handle
        .sign_message_outer(SignMessageOuter {
            preimage: shekyl_crypto_pq::message_signing::message_preimage(
                shekyl_crypto_pq::account::Network::Testnet,
                b"a segment",
                b"asked while a block is scanned",
            ),
            sig_pq: Box::new([0; shekyl_crypto_pq::message_signing::SLH_192S_SIG_LEN]),
        })
        .await;
    let after = handle.scan_steps_for_test();
    assert!(signed.is_ok(), "{signed:?}");
    assert!(
        after - before <= 1,
        "the signing waited for {} transactions",
        after - before
    );
    // The coinbase is one more step than the spends.
    assert!(after < txs + 1, "the block was done before the signing");
    // The rest of the block is not needed: the cancel ends it at once.
    cancel.cancel();
    let outcome = scanning
        .await
        .expect("the scan task ends")
        .expect("the owner is running")
        .expect("the block is well formed");
    assert!(matches!(outcome, shekyl_scanner::ScanOutcome::Cancelled));
}

// One maximum block's scan in the key owner, one transaction a step, for
// the total the package's floor-device row states beside the step (Rick,
// 2026-12-26). Run on the floor device:
//
//   cargo test --release -p shekyl-engine-core --lib \
//       a_maximum_block_s_scan_on_this_machine -- --ignored --nocapture
//
// The block holds the most outputs a maximum block can
// ([`the_most_outputs_a_block_holds`]). Every output pays the wallet, so
// each takes the whole recovery and its key image: the longest a block's
// scan holds the key owner. The same block paying another wallet is the
// usual cost, each output refused at its view tag. It asserts only that
// every output is recovered, and none of the other wallet's; the time is
// read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a wall-clock measurement for the floor device, read by a person"]
async fn a_maximum_block_s_scan_on_this_machine() {
    const ROUNDS: usize = 10;
    let (outputs, txs) = the_most_outputs_a_block_holds();
    let owner = make_blob(TEST_SEED);
    let other = shekyl_scanner::bench_fixtures::make_bench_wallet();
    let ours = maximum_block_to(
        &kem_of(&owner),
        owner.spend_pk.as_canonical_bytes(),
        &owner.claim_anchor(),
    );
    let theirs = maximum_block_to(
        &other.wallet_kem_pk,
        owner.spend_pk.as_canonical_bytes(),
        &owner.claim_anchor(),
    );
    let handle = KeyEngineHandle::spawn_for_test(make_blob(TEST_SEED));
    for (name, block, found_each) in [("ours", ours, outputs * txs), ("theirs", theirs, 0)] {
        let mut millis = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            let started = std::time::Instant::now();
            let outcome = handle
                .scan_block(block.clone(), tokio_util::sync::CancellationToken::new())
                .await
                .expect("the owner is running")
                .expect("the block is well formed");
            millis.push(started.elapsed().as_millis());
            let shekyl_scanner::ScanOutcome::Completed(found) = outcome else {
                panic!("an uncancelled scan completes");
            };
            assert_eq!(found.len(), found_each, "{name}");
        }
        millis.sort_unstable();
        println!(
            "maximum block scan ({name}): txs={txs} outputs={} rounds={ROUNDS} min={}ms median={}ms max={}ms",
            outputs * txs,
            millis[0],
            millis[ROUNDS / 2],
            millis[ROUNDS - 1],
        );
    }
}

// The scan of a block runs in the key owner (`OW-F7`): it recovers the
// outputs a block pays the wallet, each with its key image.
#[tokio::test]
async fn the_key_owner_scans_a_block_that_pays_the_wallet() {
    let handle = KeyEngineHandle::spawn_for_test(make_blob(TEST_SEED));
    let block = block_paying(&make_blob(TEST_SEED), 2);
    let outcome = handle
        .scan_block(block, tokio_util::sync::CancellationToken::new())
        .await
        .expect("the owner is running")
        .expect("the block is well formed");
    let shekyl_scanner::ScanOutcome::Completed(found) = outcome else {
        panic!("an uncancelled scan completes");
    };
    assert_eq!(found.len(), 2, "both outputs pay the wallet");
}

// A cancelled token stops the scan before its first output, and the owner
// keeps answering.
#[tokio::test]
async fn a_cancelled_scan_recovers_nothing() {
    let handle = KeyEngineHandle::spawn_for_test(make_blob(TEST_SEED));
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel();
    let outcome = handle
        .scan_block(block_paying(&make_blob(TEST_SEED), 1), cancel)
        .await
        .expect("the owner is running")
        .expect("the block is well formed");
    assert!(matches!(outcome, shekyl_scanner::ScanOutcome::Cancelled));
    assert!(
        handle.actor.is_alive(),
        "a cancelled scan does not stop the owner"
    );
}

// A block the scanner refuses is answered to the asker as a refusal and
// does not stop the owner: the reply is a `Result` and each step is
// asked, never told, so kameo never routes the refusal to `on_panic`. Two
// refusals: a block whose hashes do not match its transactions, refused
// before any step is asked, and one whose first step the owner refuses
// (`block_refused_at_its_coinbase`).
#[tokio::test]
async fn a_refused_block_does_not_stop_the_key_owner() {
    let handle = KeyEngineHandle::spawn_for_test(make_blob(TEST_SEED));
    let mut unmatched = block_paying(&make_blob(TEST_SEED), 1);
    unmatched
        .block
        .transaction_hashes
        .push(shekyl_types::TxHash::from_bytes([0xEE; 32]));
    let unlabelled = block_refused_at_its_coinbase(&make_blob(TEST_SEED));
    for (name, block) in [("unmatched", unmatched), ("unlabelled", unlabelled)] {
        let refused = handle
            .scan_block(block, tokio_util::sync::CancellationToken::new())
            .await
            .expect("the owner is running");
        assert!(refused.is_err(), "{name}: the scanner refuses the block");
        assert!(
            handle.actor.is_alive(),
            "{name}: a refused block does not stop the owner"
        );
        assert!(handle
            .output_handles(one_batch(&positions(1)))
            .await
            .is_ok());
    }
}

// A worker whose refresh is cancelled drops its ask while the owner
// scans: the owner's reply, here a refusal, then goes to nobody, which
// kameo discards (`ReplySender::send` ignores a closed channel), and the
// owner keeps answering. The block's first step is the refused one
// (`block_refused_at_its_coinbase`). The owner is held
// while the ask is polled once (which sends it into the owner's mailbox)
// and dropped, so the drop always comes
// before the reply: a timer could not order them, because the owner
// answers from a thread of its own.
#[tokio::test]
async fn a_dropped_scan_ask_does_not_stop_the_key_owner() {
    let handle = KeyEngineHandle::spawn_for_test(make_blob(TEST_SEED));
    let block = block_refused_at_its_coinbase(&make_blob(TEST_SEED));
    let refused = block.clone();
    let (release, held) = tokio::sync::oneshot::channel();
    handle
        .actor
        .tell(HoldOwner(held))
        .await
        .expect("the owner is running");
    let mut ask = Box::pin(handle.scan_block(block, tokio_util::sync::CancellationToken::new()));
    let first = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(ask.as_mut(), cx))
    })
    .await;
    assert!(
        first.is_pending(),
        "the held owner has not answered the ask"
    );
    drop(ask);
    release.send(()).expect("the owner waits on its hold");
    assert!(handle
        .output_handles(one_batch(&positions(1)))
        .await
        .is_ok());
    assert!(
        handle.actor.is_alive(),
        "a dropped ask does not stop the owner"
    );
    // The control: asked and awaited, the same block's first step is
    // refused.
    assert!(matches!(
        handle
            .scan_block(refused, tokio_util::sync::CancellationToken::new())
            .await,
        Ok(Err(_))
    ));
}
