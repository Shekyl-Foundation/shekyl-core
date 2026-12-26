// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Stage-2 Step-1 contract tests for [`KeyActor`] / [`KeyEngineHandle`],
//! per `STAGE_2_KEY_ENGINE_ACTOR.md` §5.2. No mocks: every test runs a real
//! [`KeyActor`] over a real [`AllKeysBlob`] (`account_from_seed`
//! against a deterministic testnet seed — the same fixture shape
//! `LocalKeys` tests use) and exercises it through real messages.
//!
//! `AllKeysBlob` is not `Clone` (V3.0 not-clone discipline), so tests that
//! need the *same* key material on both the actor side and the `LocalKeys`
//! oracle side build **two** blobs from the **same** seed; rederivation is
//! deterministic, so the two blobs are byte-identical. The detection input
//! is built from the actor-side blob's public keys and is valid for both.
//!
//! ## Zeroize observability
//!
//! The actor owns a real `AllKeysBlob` directly (not a test fixture
//! wrapper), so the byte-level wipe-on-drop is owned by `shekyl-crypto-pq`'s
//! `AllKeysBlob` tests, not re-tested here. What these tests pin is (a) the
//! *type-level* wipe contract ([`zeroize_on_drop_contract`]); (b) the
//! *lifecycle* behavior that triggers the drop — clean stop and
//! panic-fail-stop both terminate the actor task, at which point
//! `AllKeysBlob`'s `ZeroizeOnDrop` (plus the explicit `on_stop` wipe) runs;
//! and (c) the *reply-path* wipe ([`reply_path_wipes_on_drop`]), the
//! Stage-2-specific surface where a secret-bearing reply traverses kameo's
//! channel and must wipe when the channel drops it (e.g. ask-cancellation).
//! A fixture-drop-counter that observed the *blob* wipe firing at actor-stop
//! would require making `KeyActor` generic over the blob type, distorting
//! the production shape for a property the dependency already tests; that is
//! deliberately not done. The reply-path observation does *not* need that —
//! it routes a dedicated instrumented `ZeroizeOnDrop` reply through the
//! mailbox without touching `KeyActor`'s production shape.

use super::*;

use std::sync::atomic::{AtomicBool, Ordering};

use shekyl_crypto_pq::account::{account_from_seed, AllKeysBlob, Network};
use shekyl_crypto_pq::handle::derive_output_handle;
use shekyl_crypto_pq::kem::HybridCiphertext;
use shekyl_crypto_pq::key_image::KeyImage;
use shekyl_crypto_pq::output::{compute_output_key_image, construct_output, scan_output_recover};
use shekyl_curve_generators::biased_hash_to_point;
use shekyl_types::{OutputIndexInTx, TxHash};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::engine::local_keys::LocalKeys;
use crate::engine::traits::key::{OutputPosition, MAX_OUTPUT_POSITIONS};

/// Deterministic seed shared by the actor side and the `LocalKeys` oracle.
const TEST_SEED: [u8; 32] = [7u8; 32];
/// A different wallet's seed — used to build an output the test wallet does
/// not own (the `NotMine` case).
const STRANGER_SEED: [u8; 32] = [9u8; 32];
/// Sender-side tx-key secret for `construct_output`; its value does not
/// affect receiver-side recovery (the recipient only sees the ciphertext).
const TEST_TX_KEY_SECRET: [u8; 32] = [11u8; 32];

/// Rederive a fresh [`AllKeysBlob`] from `seed` (testnet).
fn make_blob(seed: [u8; 32]) -> AllKeysBlob {
    let (_master_seed, blob) = account_from_seed(&seed, Network::Testnet)
        .expect("test derivation succeeds for a testnet seed");
    blob
}

fn checked(blob: AllKeysBlob) -> crate::engine::local_keys::CheckedKeys {
    crate::engine::local_keys::CheckedKeys::check(blob).expect("a seed derives a valid spend key")
}

/// A synthetic on-chain output paid to a wallet's primary address: what
/// the proof tests read off the chain.
struct PaidOutput {
    ciphertext: HybridCiphertext,
    output_key: [u8; 32],
    commitment: [u8; 32],
    view_tag: u8,
    enc_amount: [u8; 8],
    amount_tag_on_chain: u8,
    enc_label: [u8; 8],
    label_tag_on_chain: u8,
    output_index: u64,
}

/// Build a synthetic on-chain output paid to `recipient`'s primary address.
fn build_output_paid_to(recipient: &AllKeysBlob, output_index: u64, amount: u64) -> PaidOutput {
    let constructed = construct_output(
        shekyl_crypto_pq::TxKey::seeded(TEST_TX_KEY_SECRET)
            .output_positions(usize::try_from(output_index).unwrap() + 1)
            .at(output_index)
            .unwrap(),
        &recipient.x25519_pk,
        &recipient.ml_kem_ek,
        recipient.spend_pk.as_canonical_bytes(),
        amount,
    )
    .expect("construct_output succeeds for synthetic output");

    PaidOutput {
        ciphertext: HybridCiphertext {
            x25519: constructed.kem_ciphertext_x25519,
            ml_kem: constructed.kem_ciphertext_ml_kem.clone(),
        },
        output_key: constructed.output_key,
        commitment: constructed.commitment,
        view_tag: constructed.view_tag_prefilter,
        enc_amount: constructed.enc_amount_bytes(),
        amount_tag_on_chain: constructed.amount_tag(),
        enc_label: constructed.enc_label_bytes(),
        label_tag_on_chain: constructed.label_tag(),
        output_index,
    }
}

/// The wallet's canonical key image for `paid`, `KI = (ho + b) * Hp(O)`,
/// by the receive primitives the scanner runs.
fn canonical_key_image(owner: &AllKeysBlob, paid: &PaidOutput) -> KeyImage {
    let recovered = scan_output_recover(
        owner.view_sk.as_canonical_bytes(),
        owner.ml_kem_dk.as_canonical_bytes(),
        &paid.ciphertext.x25519,
        &paid.ciphertext.ml_kem,
        &paid.output_key,
        &paid.commitment,
        &paid.enc_amount,
        paid.amount_tag_on_chain,
        &paid.enc_label,
        paid.label_tag_on_chain,
        paid.view_tag,
        paid.output_index,
    )
    .expect("the owner recovers its own output");
    let hp_bytes = biased_hash_to_point(paid.output_key).compress().to_bytes();
    compute_output_key_image(
        &recovered.combined_ss,
        paid.output_index,
        owner.spend_sk.as_canonical_bytes(),
        &hp_bytes,
    )
    .expect("the key image computes")
    .key_image
}

/// `count` distinct output positions.
fn positions(count: usize) -> Vec<OutputPosition> {
    (0..count)
        .map(|i| {
            let i = u64::try_from(i).expect("a test count fits u64");
            let mut tx_hash = [0u8; 32];
            tx_hash[..8].copy_from_slice(&i.to_le_bytes());
            (
                TxHash::from_bytes(tx_hash),
                OutputIndexInTx::from_raw(i % 16),
            )
        })
        .collect()
}

/// The one batch `positions` makes; panics when it makes another number.
fn one_batch(positions: &[OutputPosition]) -> OutputPositions {
    let mut parts = OutputPositions::parts(positions);
    let batch = parts.next().expect("positions make a batch");
    assert!(parts.next().is_none(), "positions make one batch");
    batch
}

// The key owner's handles are the derivation's, one per position in
// order, and the same as `LocalKeys` derives with no mailbox.
#[tokio::test]
async fn the_key_owners_handles_are_the_derivations_in_order() {
    let view_secret = *make_blob(TEST_SEED).view_sk.as_canonical_bytes();
    let asked = positions(40);
    let expected: Vec<OutputHandle> = asked
        .iter()
        .map(|(tx_hash, index)| derive_output_handle(&view_secret, tx_hash, index.to_raw()))
        .collect();

    let local = LocalKeys::from_keys_blob(checked(make_blob(TEST_SEED)));
    assert_eq!(local.output_handles(&one_batch(&asked)), expected);

    let handle = KeyEngineHandle::spawn(
        checked(make_blob(TEST_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
    let answered = handle
        .output_handles(one_batch(&asked))
        .await
        .expect("the key owner runs");
    assert_eq!(answered, expected);

    // Asked again, the same handles: the merge of a re-scanned block
    // names its outputs as the first merge did.
    let again = handle
        .output_handles(one_batch(&asked))
        .await
        .expect("the key owner runs");
    assert_eq!(again, expected);
}

// A handle belongs to one wallet and one position: another transaction,
// another index or another wallet's view secret gives another handle.
#[tokio::test]
async fn a_handle_is_one_wallets_for_one_position() {
    let tx = TxHash::from_bytes([3u8; 32]);
    let asked = vec![
        (tx, OutputIndexInTx::from_raw(0)),
        (tx, OutputIndexInTx::from_raw(1)),
        (TxHash::from_bytes([4u8; 32]), OutputIndexInTx::from_raw(0)),
    ];
    let mine = KeyEngineHandle::spawn(
        checked(make_blob(TEST_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    )
    .output_handles(one_batch(&asked))
    .await
    .expect("the key owner runs");
    assert_ne!(mine[0], mine[1], "another index, another handle");
    assert_ne!(mine[0], mine[2], "another transaction, another handle");

    let strangers = KeyEngineHandle::spawn(
        checked(make_blob(STRANGER_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    )
    .output_handles(one_batch(&asked))
    .await
    .expect("the key owner runs");
    for (ours, theirs) in mine.iter().zip(&strangers) {
        assert_ne!(ours, theirs, "another wallet, another handle");
    }
}

// The bound is the type's: positions are cut into parts of at most
// `MAX_OUTPUT_POSITIONS`, in order, with nothing lost or repeated.
#[test]
fn positions_are_cut_at_the_bound_in_order() {
    assert_eq!(OutputPositions::parts(&[]).count(), 0, "nothing to ask");

    let full = positions(MAX_OUTPUT_POSITIONS);
    let parts: Vec<OutputPositions> = OutputPositions::parts(&full).collect();
    assert_eq!(parts.len(), 1, "a batch at the bound is one message");
    assert_eq!(parts[0].as_slice(), full.as_slice());

    let over = positions(2 * MAX_OUTPUT_POSITIONS + 1);
    let parts: Vec<OutputPositions> = OutputPositions::parts(&over).collect();
    assert_eq!(
        parts
            .iter()
            .map(|part| part.as_slice().len())
            .collect::<Vec<_>>(),
        [MAX_OUTPUT_POSITIONS, MAX_OUTPUT_POSITIONS, 1],
        "no part is over the bound"
    );
    let rejoined: Vec<OutputPosition> = parts
        .iter()
        .flat_map(|part| part.as_slice().iter().copied())
        .collect();
    assert_eq!(rejoined, over, "every position once, in order");
}

// The key owner's longest handle step, for the figure the rustdoc of
// `MAX_OUTPUT_POSITIONS` states. Run on the floor device:
//
//   cargo test --release -p shekyl-engine-core --lib \
//       the_largest_handle_batch_on_this_machine -- --ignored --nocapture
//
// It asserts only that the batch is answered whole; the time is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a wall-clock measurement for the floor device, read by a person"]
async fn the_largest_handle_batch_on_this_machine() {
    const ROUNDS: usize = 200;
    let handle = KeyEngineHandle::spawn(
        checked(make_blob(TEST_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
    let asked = positions(MAX_OUTPUT_POSITIONS);
    let mut micros = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let batch = one_batch(&asked);
        let started = std::time::Instant::now();
        let answered = handle
            .output_handles(batch)
            .await
            .expect("the key owner runs");
        micros.push(started.elapsed().as_micros());
        assert_eq!(answered.len(), MAX_OUTPUT_POSITIONS);
    }
    micros.sort_unstable();
    println!(
        "handle batch of {MAX_OUTPUT_POSITIONS}: rounds={ROUNDS} min={}us median={}us p99={}us max={}us",
        micros[0],
        micros[ROUNDS / 2],
        micros[ROUNDS * 99 / 100],
        micros[ROUNDS - 1],
    );
}

// §5.2 test 2 — Mailbox `Send` contract (structural): message + reply types
// are `Send` as kameo requires.
#[test]
fn message_and_reply_types_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<DeriveOutputHandles>();
    assert_send::<Vec<OutputHandle>>();
    assert_send::<PrepareSend>();
    assert_send::<AuthorizeSend>();
}

// §5.2 (zeroize observability, type layer) — the actor's secret-bearing
// owned types satisfy the wipe-on-drop contract at compile time.
#[test]
fn zeroize_on_drop_contract() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<AllKeysBlob>();
}

// §5.2 test 3 — `account_public_address` resolves after the actor is stopped
// (no actor interaction; served from the public projection).
#[tokio::test]
async fn account_public_address_resolves_after_stop() {
    let handle = KeyEngineHandle::spawn(
        checked(make_blob(TEST_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
    let oracle = LocalKeys::from_test_seed(TEST_SEED);
    let oracle_addr = oracle.account_public_address().clone();

    handle
        .actor
        .stop_gracefully()
        .await
        .expect("graceful stop signalled");
    handle.actor.wait_for_shutdown().await;
    assert!(!handle.actor.is_alive(), "actor is stopped");

    let addr = handle.account_public_address();
    assert_eq!(addr.pqc_public_key, oracle_addr.pqc_public_key);
    assert_eq!(
        addr.classical_address_bytes,
        oracle_addr.classical_address_bytes
    );
}

/// Minimal [`TxToSign`] for actor dispatch tests (no inputs).
fn dummy_tx_to_sign() -> TxToSign {
    use crate::engine::traits::key::{FcmpPlusPlusContext, FeeDirective};
    use shekyl_address::Network;
    use shekyl_tx_builder::TreeContext;
    TxToSign {
        network: Network::Mainnet,
        inputs: Vec::new(),
        outputs: Vec::new(),
        fcmp_plus_plus_context: FcmpPlusPlusContext {
            tree: TreeContext {
                reference_block: shekyl_types::BlockHash::NULL,
                tree_root: shekyl_types::CurveTreeRoot::from_bytes([0; 32]),
                tree_depth: 1,
            },
        },
        fee: FeeDirective {
            fee_no_change: 0,
            fee_with_change: Some(0),
        },
        signer: crate::engine::key_actor::key_set::KeySet::Principal,
    }
}

/// Test-only message whose handler answers the name of the thread it
/// runs on.
struct WhichThread;

impl Message<WhichThread> for KeyActor {
    type Reply = Option<String>;

    async fn handle(
        &mut self,
        _msg: WhichThread,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        std::thread::current().name().map(str::to_owned)
    }
}

// `OW-R3`: the key owner runs on its own thread, and its spawn needs no
// runtime of the caller's. A plain test spawns it, and a runtime built
// afterwards only to await the answer finds the handler on `sk-keys`.
#[test]
fn the_key_owner_runs_on_its_own_thread() {
    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "no runtime here"
    );
    let handle = KeyEngineHandle::spawn(
        checked(make_blob(TEST_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
    let asker = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the asking runtime");
    let name = asker
        .block_on(async { handle.actor.ask(WhichThread).await })
        .expect("the key owner runs");
    assert_eq!(name.as_deref(), Some(KEY_THREAD_NAME));
}

// The close's stop: `shutdown` returns once the owner has stopped, and
// every later ask is refused as a stopped owner.
#[tokio::test]
async fn shutdown_stops_the_owner_and_later_asks_are_refused() {
    let handle = KeyEngineHandle::spawn(
        checked(make_blob(TEST_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
    handle.shutdown().await;
    assert!(!handle.actor.is_alive(), "the owner has stopped");
    assert!(matches!(
        handle.output_handles(one_batch(&positions(1))).await,
        Err(KeyOwnerStopped)
    ));
    // A second shutdown finds it stopped and returns.
    handle.shutdown().await;
}

/// A block whose one transaction pays `owner`'s primary address `n` times.
fn block_paying(owner: &AllKeysBlob, n: usize) -> shekyl_scanner::ScannableBlock {
    let kem = shekyl_crypto_pq::kem::HybridKemPublicKey {
        x25519: owner.x25519_pk,
        ml_kem: owner.ml_kem_ek.to_vec(),
    };
    shekyl_scanner::bench_fixtures::scannable_block_for_recipient(
        n,
        &kem,
        owner.spend_pk.as_canonical_bytes(),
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
/// output pays the wallet whose KEM key is `kem` and spend key `spend`.
fn maximum_block_to(
    kem: &shekyl_crypto_pq::kem::HybridKemPublicKey,
    spend: &[u8; 32],
) -> shekyl_scanner::ScannableBlock {
    let (outputs, txs) = the_most_outputs_a_block_holds();
    let all: Vec<_> = (0..txs)
        .map(|_| {
            shekyl_scanner::bench_fixtures::transaction_for_recipient(
                outputs,
                kem,
                spend,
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
    let block = maximum_block_to(&kem_of(&owner), owner.spend_pk.as_canonical_bytes());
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
    let ours = maximum_block_to(&kem_of(&owner), owner.spend_pk.as_canonical_bytes());
    let theirs = maximum_block_to(&other.wallet_kem_pk, owner.spend_pk.as_canonical_bytes());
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

// The owner's stop wipes the scanner's copies of the keys with the keys
// (`LocalKeys::wipe`): a wiped scanner recovers nothing from a block that
// paid the wallet, which the same scanner recovered before the wipe.
#[test]
fn the_wipe_leaves_the_scanner_unable_to_recover() {
    let mut local = LocalKeys::from_keys_blob(checked(make_blob(TEST_SEED)));
    let owner = make_blob(TEST_SEED);
    let never = tokio_util::sync::CancellationToken::new();
    // Each step of the block, as the owner takes them; `None` when the
    // scanner refuses one.
    let recovered = |local: &LocalKeys| -> Option<usize> {
        let mut found = 0;
        for tx in block_paying(&owner, 1)
            .into_transactions()
            .expect("the block is well formed")
        {
            match local.scan_transaction(&tx, &never) {
                Ok(shekyl_scanner::ScanOutcome::Completed(outputs)) => found += outputs.len(),
                Ok(shekyl_scanner::ScanOutcome::Cancelled) => panic!("nothing cancelled the scan"),
                Err(_refused) => return None,
            }
        }
        Some(found)
    };
    assert_eq!(
        recovered(&local),
        Some(1),
        "before the wipe the scanner recovers the wallet's output",
    );
    local.wipe();
    assert!(
        matches!(recovered(&local), None | Some(0)),
        "a wiped scanner recovers nothing"
    );
}

/// Test-only message whose handler panics, to exercise the §4.5 fail-stop
/// path. Not gated out of the production surface beyond `#[cfg(test)]`.
struct InjectPanic;

impl Message<InjectPanic> for KeyActor {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: InjectPanic,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        panic!("test-injected panic: exercise fail-stop");
    }
}

/// Test-only message that keeps the owner in its handler until the sender
/// side is sent or dropped: what orders a test's step before the owner's
/// next answer.
struct HoldOwner(tokio::sync::oneshot::Receiver<()>);

impl Message<HoldOwner> for KeyActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: HoldOwner,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let _released = msg.0.await;
    }
}

// --- Finding 4 reply-path wipe probe ---------------------------------
//
// The Stage-2-specific zeroization surface is the reply channel: a
// secret-bearing reply moved through kameo's bounded mailbox / oneshot can
// leave a copy in a freed channel allocation if the type does not wipe on
// drop. No reply of the key owner carries a secret today (handles,
// signatures and proofs are not secrets); the scan steps `OW-R5` package 3
// moves here will. This harness proves the *mechanism* such a reply
// relies on — that routing a `ZeroizeOnDrop` reply through the actor and
// dropping it (exactly what the channel does to an un-taken reply on
// ask-cancellation) runs the zeroizing `Drop`.
static PROBE_REPLY_WIPED: AtomicBool = AtomicBool::new(false);

/// Observable stand-in for a reply's secret fields: its `Zeroize`
/// flips the global flag, so the derived `ZeroizeOnDrop` `Drop` is visible.
struct ProbeDropFlag;
impl Zeroize for ProbeDropFlag {
    fn zeroize(&mut self) {
        PROBE_REPLY_WIPED.store(true, Ordering::SeqCst);
    }
}

#[derive(ZeroizeOnDrop)]
struct ProbeReplyVal {
    // The `ZeroizeOnDrop` derive's `Drop` calls `flag.zeroize()`.
    flag: ProbeDropFlag,
}

struct ProbeReply;
impl Message<ProbeReply> for KeyActor {
    // `Result<T, E>` is `kameo::Reply` for any `T: Send + 'static`, so the
    // probe reply need not implement `Reply` itself — the
    // `Result<_, KeyEngineError>` shape of the signing and proof replies.
    type Reply = Result<ProbeReplyVal, KeyEngineError>;

    async fn handle(
        &mut self,
        _msg: ProbeReply,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(ProbeReplyVal {
            flag: ProbeDropFlag,
        })
    }
}

// §5.2 test 4 (Finding 4) — the actor reply path wipes on drop. Routes a
// `ZeroizeOnDrop` reply through the mailbox, confirms it is intact while the
// caller holds it, then drops it (modelling the channel dropping an un-taken
// reply on `ask`-cancellation) and asserts the zeroizing `Drop` ran.
#[tokio::test]
async fn reply_path_wipes_on_drop() {
    PROBE_REPLY_WIPED.store(false, Ordering::SeqCst);
    let handle = KeyEngineHandle::spawn(
        checked(make_blob(TEST_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );

    let reply = handle
        .actor
        .ask(ProbeReply)
        .await
        .expect("probe reply resolves");
    assert!(
        !PROBE_REPLY_WIPED.load(Ordering::SeqCst),
        "reply must not be wiped while the caller still holds it"
    );

    drop(reply);
    assert!(
        PROBE_REPLY_WIPED.load(Ordering::SeqCst),
        "dropping the reply runs its zeroizing Drop — the same Drop the \
         channel runs on an un-taken reply at ask-cancellation"
    );
}

// §5.2 test 4 — Panic → fail-stop → terminal. A handle ask answers
// `KeyOwnerStopped`; a sign ask answers `KeyActorUnavailable`. Neither
// recovers on retry (§2.6).
#[tokio::test]
async fn panic_fail_stops_and_asks_are_terminally_unavailable() {
    let handle = KeyEngineHandle::spawn(
        checked(make_blob(TEST_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
    let asked = positions(3);

    // Sanity: a live ask works before the panic.
    assert!(handle.output_handles(one_batch(&asked)).await.is_ok());

    // Inject the panic. kameo catches it via on_panic → Break (fail-stop);
    // the panicking ask itself resolves to a transport error (the reply
    // channel is dropped as the actor dies). The contract under test is
    // what happens *after* death.
    let panic_ask = handle.actor.ask(InjectPanic).await;
    assert!(
        panic_ask.is_err(),
        "ask whose handler panics resolves to a transport error"
    );
    handle.actor.wait_for_shutdown().await;
    assert!(!handle.actor.is_alive(), "panic fail-stops the actor");

    // Terminal + non-retryable: every subsequent handle ask is
    // `KeyOwnerStopped`, no matter how many times we retry.
    for attempt in 0..3 {
        let err = handle
            .output_handles(one_batch(&asked))
            .await
            .expect_err("post-death ask fails");
        assert_eq!(err, KeyOwnerStopped, "attempt {attempt}");
    }

    // sign_transaction against the dead actor is likewise unavailable
    // (not the stub error — the actor never runs the handler).
    let sign_err = handle
        .sign_transaction(dummy_tx_to_sign())
        .await
        .expect_err("post-death sign fails");
    assert!(matches!(sign_err, KeyEngineError::KeyActorUnavailable));
}

// §5.2 test 3 (continued) — sign_transaction on a live actor rejects an
// empty input list before touching secrets.
#[tokio::test]
async fn sign_transaction_live_rejects_empty_inputs() {
    let handle = KeyEngineHandle::spawn(
        checked(make_blob(TEST_SEED)),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
    let err = handle
        .sign_transaction(dummy_tx_to_sign())
        .await
        .expect_err("empty inputs are rejected");
    assert!(matches!(err, KeyEngineError::Primitive { .. }));
}

// --- WI-RPC-3 proof bridge (actor-mailbox round trips) -----------------

use crate::engine::proof_bridge::{
    InboundProofOutput, InboundProofRequest, ReserveProofOutput, ReserveProofRequest,
};
use shekyl_proofs::reserve_proof::{verify_reserve_proof, ReserveOnChainOutput};
use shekyl_proofs::tx_proof::{verify_inbound_proof, OnChainOutput};

/// Synthetic canonical address bytes for proof binding — the proofs
/// crate treats the address as opaque challenge input, so any stable
/// byte string exercises the binding.
const TEST_ADDRESS_BYTES: &[u8] = b"shekyl-test-canonical-address";
const TEST_MESSAGE: &[u8] = b"WI-RPC-3 proof bridge round trip";

// Actor-generated INBOUND proof verifies wallet-lessly against the
// wallet's public keys and the on-chain output data.
#[tokio::test]
async fn inbound_proof_via_actor_round_trips() {
    let tx_hash = [21u8; 32];
    let blob = make_blob(TEST_SEED);
    let view_pk = *blob.view_pk.as_canonical_bytes();
    let spend_pk = *blob.spend_pk.as_canonical_bytes();
    let input = build_output_paid_to(&blob, 0, 5_000);

    let on_chain = OnChainOutput {
        output_key: input.output_key,
        commitment: input.commitment,
        enc_amount: input.enc_amount,
        x25519_eph_pk: input.ciphertext.x25519,
        ml_kem_ct: input.ciphertext.ml_kem.clone(),
    };

    let handle = KeyEngineHandle::spawn(
        checked(blob),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
    let proof = handle
        .generate_inbound_proof(InboundProofRequest {
            network_id: shekyl_network::HARNESS_NETWORK_ID,
            txid: tx_hash,
            address_bytes: TEST_ADDRESS_BYTES.to_vec(),
            message: TEST_MESSAGE.to_vec(),
            outputs: vec![InboundProofOutput {
                vout_index: 0,
                ciphertext: input.ciphertext.clone(),
            }],
        })
        .await
        .expect("actor generates the inbound proof");

    let verified = verify_inbound_proof(
        &shekyl_network::HARNESS_NETWORK_ID,
        &proof,
        &tx_hash,
        TEST_ADDRESS_BYTES,
        TEST_MESSAGE,
        &view_pk,
        &spend_pk,
        &[on_chain],
    )
    .expect("verifier accepts the actor-generated proof");
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].amount, 5_000, "decrypted amount round-trips");
}

// Actor-generated reserve proof verifies wallet-lessly and discloses
// the claimed key image; a tampered challenge message is rejected.
#[tokio::test]
async fn reserve_proof_via_actor_round_trips_and_binds_message() {
    let blob = make_blob(TEST_SEED);
    let spend_pk = *blob.spend_pk.as_canonical_bytes();
    let input = build_output_paid_to(&blob, 0, 9_000);
    // The wallet's canonical key image for the output.
    let key_image = canonical_key_image(&blob, &input);

    let on_chain = ReserveOnChainOutput {
        output_key: input.output_key,
        commitment: input.commitment,
        enc_amount: input.enc_amount,
    };

    let handle = KeyEngineHandle::spawn(
        checked(blob),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
    let proof = handle
        .generate_reserve_proof(ReserveProofRequest {
            network_id: shekyl_network::HARNESS_NETWORK_ID,
            address_bytes: TEST_ADDRESS_BYTES.to_vec(),
            message: TEST_MESSAGE.to_vec(),
            outputs: vec![ReserveProofOutput {
                vout_index: 0,
                ciphertext: input.ciphertext.clone(),
                key_image,
                output_key: input.output_key,
            }],
        })
        .await
        .expect("actor generates the reserve proof");

    let verified = verify_reserve_proof(
        &shekyl_network::HARNESS_NETWORK_ID,
        &proof,
        TEST_ADDRESS_BYTES,
        TEST_MESSAGE,
        &spend_pk,
        std::slice::from_ref(&on_chain),
    )
    .expect("verifier accepts the actor-generated proof");
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].amount, 9_000, "decrypted amount round-trips");
    assert_eq!(
        verified[0].key_image, key_image,
        "the disclosed key image is the wallet's canonical one"
    );

    // Message binding: a different challenge message must not verify.
    verify_reserve_proof(
        &shekyl_network::HARNESS_NETWORK_ID,
        &proof,
        TEST_ADDRESS_BYTES,
        b"a different challenge",
        &spend_pk,
        std::slice::from_ref(&on_chain),
    )
    .expect_err("tampered challenge message is rejected");
}
