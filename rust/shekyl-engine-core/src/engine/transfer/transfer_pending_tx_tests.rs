// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the transfer / pending-tx implementor.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use crate::engine::test_support::test_block_link;
use shekyl_address::ShekylAddress;
use shekyl_crypto_pq::account::account_from_seed;
use shekyl_crypto_pq::account::AllKeysBlob;
use shekyl_curve_tree::{
    select_reference_height, AssembleInput, BlockHash, BlockHeight, CurveTreeClient, CurveTreeRoot,
    Gindex, ReferenceBlock, REF_ANCHOR_AGE,
};
use shekyl_rpc_client::FeeRate;
use shekyl_scanner::RecoveredWalletOutput;
use shekyl_units::AtomicUnits;
use tempfile::TempDir;

use super::support::TreeSpendGate;
use super::types::{ContentFingerprint, SubmitLoopBreaker};
use super::LocalPendingTx;
use crate::engine::curve_tree_actor::CurveTreeHandle;
use crate::engine::diagnostics::{
    AssertionSink, DiagnosticSink, DiscardReason, PanickingSink, PanickingSinkTrigger,
    PendingTxDiagnostic, TracingDiagnosticSink,
};
use crate::engine::dispatch_durability::DurableTxBytes;
use crate::engine::error::{
    AmbiguousErrorKind, PendingTxError, RetryableRejectCause, SendError, SubmitError,
    TerminalErrorKind,
};
use crate::engine::fee_estimator::DaemonFeeEstimator;
use crate::engine::fee_snapshot::{FeeSnapshotSource, FixedFeeSnapshotSource};
use crate::engine::key_actor::KeyEngineHandle;
use crate::engine::local_keys::LocalKeys;
use crate::engine::network::Network;
use crate::engine::output_selector::WalletGreedyOutputSelector;
use crate::engine::pending::{
    FeePriority, InFlightSubmit, PendingTx, ReservationId, ReservationTTLConfig, SubmitOutcome,
    TxDestination, TxRecipient, TxRequest,
};
use crate::engine::signer::LocalSigner;
use crate::engine::spend_readiness::SpendReadiness;
use crate::engine::traits::FeeEstimates;
use crate::engine::traits::PendingTxEngine;
use crate::engine::transaction_submitter::{
    canonical_tx_id, BroadcastKind, SubmitSuccess, SubmitterError, TransactionSubmitter,
};
use crate::engine::tx_counts::{InputCount, OutputCount};
use crate::engine::LedgerHandle;

/// Deterministic 32-byte test seed. Distinct from `SIGNER_TEST_MASTER_SEED`
/// (`engine/signer.rs`) so pending-tx tests do not share derivation state
/// with the C4α `LocalSigner` fixtures.
const PENDING_TX_TEST_RAW_SEED: [u8; 32] = {
    let mut seed = [0u8; 32];
    let mut i: u8 = 0;
    while (i as usize) < 32 {
        seed[i as usize] = i.wrapping_mul(17) ^ 0x5B;
        i += 1;
    }
    seed
};

const TEST_OUTPUT_TX_KEY: [u8; 32] = [11u8; 32];

fn test_account_blob() -> AllKeysBlob {
    let (_master, blob) = account_from_seed(&PENDING_TX_TEST_RAW_SEED, Network::Testnet)
        .expect("testnet derivation succeeds");
    blob
}

/// Base spend public key `D = b·G` — the on-chain output key for an output
/// the wallet receives at its primary address. The spend witness is
/// `x = ho + b` (no claim offset; see
/// `SignerSecrets::source_secrets_bundle`), so the fixture must
/// build to the base key for the SAL open `x·G + y·T == O` to hold. The
/// pre-fix `D + m₀·G` only matched the now-removed `+ m₀` witness term and
/// was never daemon-verified (every spend was synthetic in-process).
fn test_recipient_spend_pk() -> [u8; 32] {
    *test_account_blob().spend_pk.as_canonical_bytes()
}

fn test_payment_address() -> String {
    let blob = test_account_blob();
    ShekylAddress::new(
        Network::Mainnet,
        test_recipient_spend_pk(),
        *blob.view_pk.as_canonical_bytes(),
        *blob.msg_sign_pk(),
        *blob.claim_anchor().as_bytes(),
        blob.ml_kem_ek.to_vec(),
    )
    .encode()
    .expect("encode payment address for test wallet")
}

/// Spawn a `KeyActor` over the pending-tx test blob.
fn test_signer_handle() -> KeyEngineHandle {
    KeyEngineHandle::spawn_test_store(
        crate::engine::local_keys::CheckedKeys::check(test_account_blob())
            .expect("a seed derives a valid spend key"),
        crate::engine::key_actor::key_set::ExitKeySets::none(),
        crate::engine::prover_owner::ProverHandle::spawn(),
    )
}

fn test_ledger() -> LedgerHandle {
    LedgerHandle::empty_for_test()
}

fn test_fee_estimates() -> FeeEstimates {
    let tiny = FeeRate::new(1).expect("tiny test fee rate is non-zero");
    FeeEstimates {
        economy: tiny,
        standard: tiny,
        high: tiny,
    }
}

fn test_fee_snapshot_source() -> FixedFeeSnapshotSource {
    FixedFeeSnapshotSource::new(
        crate::engine::fee_policy::ValidatedFeeEstimates::try_new(test_fee_estimates())
            .expect("test fixture is well-formed"),
    )
}

/// Stands in for the daemon submitter on the **production** dispatch
/// path — the one `submit_async` takes when no test-injected outcome is
/// queued. Default reply is a fresh accept; [`Self::script`] replaces it
/// so a test can drive that path with any verdict and assert what the
/// real dispatch site projects (the injected path certifies only itself).
#[derive(Default)]
struct TestTransactionSubmitter {
    scripted: std::sync::Mutex<Option<SubmitSuccess>>,
}

impl TestTransactionSubmitter {
    /// The next production submit answers with `success` instead of a
    /// fresh accept. One slot, consumed per submit.
    fn script(&self, success: SubmitSuccess) {
        *self
            .scripted
            .lock()
            .expect("scripted submitter lock poisoned") = Some(success);
    }
}

impl TransactionSubmitter for TestTransactionSubmitter {
    async fn submit(&self, tx: DurableTxBytes) -> Result<SubmitSuccess, SubmitterError> {
        let tx_bytes = tx.into_bytes();
        if let Some(scripted) = self
            .scripted
            .lock()
            .expect("scripted submitter lock poisoned")
            .take()
        {
            return Ok(scripted);
        }
        Ok(SubmitSuccess::Broadcast {
            hash: canonical_tx_id(&tx_bytes),
            kind: BroadcastKind::Accepted,
        })
    }
}

fn test_submitter() -> Arc<TestTransactionSubmitter> {
    Arc::new(TestTransactionSubmitter::default())
}

/// Smoke test: constructor succeeds and the engine's state
/// initializes to the (γ) empty-collections baseline.
#[tokio::test]
async fn local_pending_tx_new_constructs() {
    let key = test_signer_handle();
    let ledger = test_ledger();
    let pending = LocalPendingTx::new(
        Arc::new(LocalSigner::new(key)),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        test_submitter(),
        ledger.clone(),
        &ledger.snapshot_now(),
        None,
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        Network::Mainnet,
    );

    let state = pending.state.lock().expect("state lock not poisoned");
    assert!(state.output_locks.is_empty());
    assert!(state.consumer_held.is_empty());
    assert!(state.in_flight.is_empty());
    assert_eq!(state.next_id, 0);
}

fn make_recovered_output(seed: u8, global_index: u64, amount: u64) -> RecoveredWalletOutput {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    use curve25519_dalek::scalar::Scalar;
    use shekyl_crypto_pq::output::construct_output;
    use shekyl_curve_primitives::Commitment;
    use shekyl_scanner::{RecoveredWalletOutput, WalletOutput};

    let blob = test_account_blob();
    let mut tx_hash = [0u8; 32];
    tx_hash[..8].copy_from_slice(&global_index.to_le_bytes());
    tx_hash[8] = seed;
    let output_index = u64::from(seed);
    let constructed = construct_output(
        shekyl_crypto_pq::TxKey::seeded(TEST_OUTPUT_TX_KEY)
            .output_positions(usize::try_from(output_index).unwrap() + 1)
            .at(output_index)
            .unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &test_recipient_spend_pk(),
            &blob.x25519_pk,
            &blob.ml_kem_ek,
            test_account_blob().claim_anchor(),
        ),
        amount,
    )
    .expect("construct_output for test wallet output");
    let key = CompressedEdwardsY(constructed.output_key)
        .decompress()
        .expect("output key decompresses");
    let commitment = Commitment {
        mask: Scalar::from_canonical_bytes(constructed.z).expect("mask canonical"),
        amount,
    };
    let base = WalletOutput::new_for_test(
        shekyl_types::TxHash::from_bytes(tx_hash),
        output_index,
        global_index,
        key,
        &commitment,
    );
    RecoveredWalletOutput::new_for_test(base, amount)
}

/// Advance the ledger by empty blocks `from..=to` (no owned outputs), keeping
/// the `[h & 0xFF; 32]` block-hash scheme `populate_ledger` uses so an earlier
/// reference height stays canonical. Used by the CT-5d re-anchor KATs to age a
/// reference past the rebuild horizon without changing the funded set.
fn advance_ledger_empty_blocks(ledger: &LedgerHandle, from: u64, to: u64) {
    use shekyl_scanner::{LedgerIndexesExt, Timelocked};

    ledger.with_state(move |state| {
        let ledger_block = &mut state.ledger.ledger;
        let indexes = &mut state.indexes;
        for h in from..=to {
            let hash = [u8::try_from(h & 0xFF).unwrap(); 32];
            let _ = indexes.process_scanned_outputs(
                ledger_block,
                shekyl_types::BlockHeight::from_raw(h),
                BlockHash::from_bytes(hash),
                Timelocked::from_vec(Vec::new()),
            );
        }
    });
}

fn populate_ledger(
    ledger: &LedgerHandle,
    block_height: u64,
    outputs: Vec<RecoveredWalletOutput>,
    final_height: u64,
) {
    use shekyl_scanner::{LedgerIndexesExt, Timelocked};

    ledger.with_state(move |state| {
        let ledger_block = &mut state.ledger.ledger;
        let indexes = &mut state.indexes;
        let timelocked = Timelocked::from_vec(outputs);
        let block_hash = [u8::try_from(block_height & 0xFF).unwrap(); 32];
        let inserted_range = indexes.process_scanned_outputs(
            ledger_block,
            shekyl_types::BlockHeight::from_raw(block_height),
            BlockHash::from_bytes(block_hash),
            timelocked,
        );
        assert!(!inserted_range.is_empty() || ledger_block.transfer_count() == 0);
        for h in (block_height + 1)..=final_height {
            let hash = [u8::try_from(h & 0xFF).unwrap(); 32];
            let _ = indexes.process_scanned_outputs(
                ledger_block,
                shekyl_types::BlockHeight::from_raw(h),
                BlockHash::from_bytes(hash),
                Timelocked::from_vec(Vec::new()),
            );
        }

        // Scan-only test paths skip the merge post-pass; align on-chain fields
        // with `construct_output` so the 2a-3 sign bridge can run.
        use shekyl_crypto_pq::handle::derive_output_handle;
        use shekyl_crypto_pq::kem::HybridCiphertext;
        use shekyl_crypto_pq::output::{compute_output_key_image, construct_output};
        use shekyl_curve_generators::biased_hash_to_point;

        let blob = test_account_blob();
        let local = LocalKeys::from_test_seed(PENDING_TX_TEST_RAW_SEED);
        let transfer_count = ledger_block.transfer_count();
        for i in 0..transfer_count {
            let Some(td) = ledger_block.transfer_mut(i) else {
                continue;
            };
            let amount = td.amount().to_raw();
            let output_index = td.internal_output_index.to_raw();
            let constructed = construct_output(
                shekyl_crypto_pq::TxKey::seeded(TEST_OUTPUT_TX_KEY)
                    .output_positions(usize::try_from(output_index).unwrap() + 1)
                    .at(output_index)
                    .unwrap(),
                shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                    &test_recipient_spend_pk(),
                    &blob.x25519_pk,
                    &blob.ml_kem_ek,
                    test_account_blob().claim_anchor(),
                ),
                amount,
            )
            .expect("construct_output for test ledger output");

            let ciphertext = HybridCiphertext {
                x25519: constructed.kem_ciphertext_x25519,
                ml_kem: constructed.kem_ciphertext_ml_kem.clone(),
            };
            td.source_ciphertext = Some(ciphertext.clone());
            td.output_handle = Some(derive_output_handle(
                blob.view_sk.as_canonical_bytes(),
                &td.tx_hash,
                output_index,
            ));

            let bundle = local
                .signer_secrets()
                .source_secrets_bundle(&ciphertext, output_index)
                .expect("derive secrets for test output");
            let combined: [u8; 64] = bundle.combined_ss[..64]
                .try_into()
                .expect("combined_ss length");
            let hp = biased_hash_to_point(constructed.output_key)
                .compress()
                .to_bytes();
            let ki = compute_output_key_image(
                &combined,
                output_index,
                blob.spend_sk.as_canonical_bytes(),
                &hp,
            )
            .expect("key image for test output")
            .key_image;
            indexes.set_key_image(ledger_block, i, ki);
        }
    });
}

fn standard_request(amount: u64) -> TxRequest {
    TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::Address(test_payment_address()),
            amount_atomic_units: AtomicUnits::from_raw(amount),
            rid: None,
        }],
        priority: FeePriority::Standard,
    }
}

type TestPendingTx = LocalPendingTx<
    LocalSigner,
    WalletGreedyOutputSelector,
    DaemonFeeEstimator,
    FixedFeeSnapshotSource,
    TestTransactionSubmitter,
>;

fn test_pending_tx_on(ledger: Arc<LedgerHandle>, network: Network) -> TestPendingTx {
    let opened = ledger.snapshot_now();
    LocalPendingTx::new(
        Arc::new(LocalSigner::new(test_signer_handle())),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        test_submitter(),
        Arc::unwrap_or_clone(ledger),
        &opened,
        None,
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        network,
    )
}

fn test_pending_tx(ledger: Arc<LedgerHandle>) -> TestPendingTx {
    test_pending_tx_on(ledger, Network::Mainnet)
}

fn test_pending_tx_with_sink(
    ledger: Arc<LedgerHandle>,
    sink: Arc<dyn DiagnosticSink>,
) -> TestPendingTx {
    let opened = ledger.snapshot_now();
    LocalPendingTx::new(
        Arc::new(LocalSigner::new(test_signer_handle())),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        test_submitter(),
        Arc::unwrap_or_clone(ledger),
        &opened,
        None,
        sink,
        ReservationTTLConfig::default(),
        Network::Mainnet,
    )
}

fn funded_ledger() -> Arc<LedgerHandle> {
    let ledger = Arc::new(test_ledger());
    populate_ledger(
        ledger.as_ref(),
        1,
        vec![
            make_recovered_output(1, 100, 50_000),
            make_recovered_output(2, 101, 30_000),
        ],
        20,
    );
    ledger
}

/// What one payment asks for in the recipient-refusal cases below. The
/// ledger that answers them holds less than this, so a build that skipped
/// the address check would report insufficient funds.
const RECIPIENT_REFUSAL_ASK_ATOMIC: u64 = 1_000;

/// The same ledger's one output. Small enough that `RECIPIENT_REFUSAL_ASK_ATOMIC`
/// cannot be paid, large enough that selection has a balance to mis-report.
const RECIPIENT_REFUSAL_HELD_ATOMIC: u64 = 10;

async fn assert_recipient_refused(pending: &TestPendingTx, request: TxRequest, reason: &str) {
    let err = pending.build(request).await.unwrap_err();
    assert!(
        matches!(err, SendError::InvalidRecipient { reason: got } if got == reason),
        "expected {reason}, got {err:?}"
    );
    assert_eq!(pending.outstanding(), 0, "a refusal selects nothing");
}

async fn assert_address_refused(
    pending: &TestPendingTx,
    request: TxRequest,
    class: shekyl_address::AddressClass,
) {
    let err = pending.build(request).await.unwrap_err();
    assert!(
        matches!(&err, SendError::RecipientAddress(got) if got.class() == class),
        "expected {class:?}, got {err:?}"
    );
    assert_eq!(pending.outstanding(), 0, "a refusal selects nothing");
}

/// `LocalPendingTx::build` refuses a recipient before it looks at the
/// balance. The same small synced ledger pays a real address with
/// `InsufficientFunds`, refuses each bad address by its class, and an empty
/// list as `InvalidRecipient`.
///
/// Deleting both `check_recipients` calls (`build` and `build_select_sync`)
/// turns the bad-address cases into `InsufficientFunds` and lets the empty
/// list reach selection. Accepting the display form in
/// `PaymentAddress::decode` does the same to that case. The selection
/// helper does not call `check_recipients`; this is the production door.
#[tokio::test]
async fn build_refuses_a_bad_recipient_before_the_balance() {
    let ledger = Arc::new(test_ledger());
    populate_ledger(
        ledger.as_ref(),
        1,
        vec![make_recovered_output(1, 100, RECIPIENT_REFUSAL_HELD_ATOMIC)],
        20,
    );
    let pending = test_pending_tx(Arc::clone(&ledger));

    let mut garbage = standard_request(RECIPIENT_REFUSAL_ASK_ATOMIC);
    garbage.recipients[0].destination = TxDestination::Address("notanaddress".into());
    assert_address_refused(&pending, garbage, shekyl_address::AddressClass::Damaged).await;

    let display = ShekylAddress::decode(&test_payment_address())
        .expect("the test address decodes")
        .encode_classical_display()
        .expect("the display form encodes");
    let mut display_req = standard_request(RECIPIENT_REFUSAL_ASK_ATOMIC);
    display_req.recipients[0].destination = TxDestination::Address(display);
    assert_address_refused(
        &pending,
        display_req,
        shekyl_address::AddressClass::DisplayOnly,
    )
    .await;

    let testnet = test_pending_tx_on(Arc::clone(&ledger), Network::Testnet);
    assert_address_refused(
        &testnet,
        standard_request(RECIPIENT_REFUSAL_ASK_ATOMIC),
        shekyl_address::AddressClass::WrongNetwork,
    )
    .await;

    assert_recipient_refused(
        &pending,
        TxRequest {
            recipients: Vec::new(),
            priority: FeePriority::Standard,
        },
        "TxRequest must carry at least one recipient",
    )
    .await;

    let err = pending
        .build(standard_request(RECIPIENT_REFUSAL_ASK_ATOMIC))
        .await
        .unwrap_err();
    assert!(
        matches!(err, SendError::InsufficientFunds { .. }),
        "a real address on this ledger is short of funds, not an invalid recipient: {err:?}"
    );
    assert_eq!(pending.outstanding(), 0);
}

/// A selector that answers every target with one index no candidate
/// carries, covering the target in full.
struct OutOfSetSelector;

impl crate::engine::output_selector::OutputSelector for OutOfSetSelector {
    type Error = crate::engine::error::OutputSelectorError;

    fn select_outputs(
        &self,
        _candidates: &[crate::engine::output_selector::OutputCandidate],
        target: AtomicUnits,
        _max_inputs: usize,
    ) -> Result<crate::engine::output_selector::SelectedOutputs, Self::Error> {
        Ok(crate::engine::output_selector::SelectedOutputs {
            indices: crate::engine::output_selector::SelectedInputs::within_limit(
                vec![usize::MAX],
                1,
            )
            .expect("one index fits in a transaction"),
            total_covered: target,
        })
    }
}

/// A selector that returns an index outside its candidate set is the
/// wallet's own bug (F4): the build refuses it as a build invariant, with
/// the selector-contract diagnostic, and never tells the client to fix a
/// recipient. Bites if the violation is reported as `InvalidRecipient`, or
/// if the subset check is removed and the out-of-set index reaches assembly.
#[tokio::test]
async fn an_out_of_set_selection_is_the_wallets_fault() {
    use crate::engine::diagnostics::BuildErrorKind;

    let sink = Arc::new(AssertionSink::new());
    let ledger = funded_ledger();
    let pending = LocalPendingTx::new(
        Arc::new(LocalSigner::new(test_signer_handle())),
        OutOfSetSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        test_submitter(),
        (*ledger).clone(),
        &ledger.snapshot_now(),
        None,
        Arc::clone(&sink) as Arc<dyn DiagnosticSink>,
        ReservationTTLConfig::default(),
        Network::Mainnet,
    );

    let err = pending.build(standard_request(7_000)).await.unwrap_err();
    assert!(
        matches!(
            err,
            SendError::BuildInvariant {
                reason: "output selector returned indices outside candidate set"
            }
        ),
        "{err:?}"
    );
    assert!(
        sink.recorded_pending().iter().any(|event| matches!(
            event,
            PendingTxDiagnostic::BuildFailed {
                kind: BuildErrorKind::SelectorContractViolation
            }
        )),
        "the build reports the selector-contract violation"
    );
    assert_eq!(pending.outstanding(), 0, "nothing is reserved");
}

/// Each of the fragmented ledger's outputs: the amount a miner's wallet
/// holds as many like-sized coinbases.
const FRAGMENT_ATOMIC: u64 = 1_000_000;

/// A ledger of more like-sized outputs than one transaction spends, as a
/// miner's wallet holds its coinbases.
fn fragmented_ledger() -> Arc<LedgerHandle> {
    let count = u8::try_from(shekyl_tx_builder::MAX_INPUTS + 4)
        .expect("the FCMP generator tables bound the cap at 128, so this fits a seed");
    let ledger = Arc::new(test_ledger());
    let outputs = (1..=count)
        .map(|seed| make_recovered_output(seed, 100 + u64::from(seed), FRAGMENT_ATOMIC))
        .collect();
    populate_ledger(ledger.as_ref(), 1, outputs, 20);
    ledger
}

/// A send the wallet holds enough for, but only across more inputs than one
/// transaction spends, is refused as too many inputs with the count it needs
/// and the cap named, with the request-shape diagnostic and nothing reserved.
/// Bites if the build lets the batch through to the curve-tree actor, whose
/// own bound reports it as an outage (the forged chain's coinbase spend,
/// 2026-11-22: 240 inputs reached it).
#[tokio::test]
async fn a_send_past_the_input_cap_is_refused_with_the_cap_named() {
    use crate::engine::diagnostics::BuildErrorKind;
    use shekyl_tx_builder::{SignFault, MAX_INPUTS};

    let sink = Arc::new(AssertionSink::new());
    let pending = test_pending_tx_with_sink(
        fragmented_ledger(),
        Arc::clone(&sink) as Arc<dyn DiagnosticSink>,
    );

    // The cap's worth of outputs and half of one more: covered by the
    // balance, never by `MAX_INPUTS` of its outputs.
    let ask = FRAGMENT_ATOMIC * MAX_INPUTS as u64 + FRAGMENT_ATOMIC / 2;
    let err = pending.build(standard_request(ask)).await.unwrap_err();
    assert!(
        matches!(
            err,
            SendError::Sign(SignFault::TooManyInputs { count, limit })
                if count == MAX_INPUTS + 1 && limit == MAX_INPUTS
        ),
        "the send needs one input past the cap: {err:?}"
    );
    assert!(
        sink.recorded_pending().iter().any(|event| matches!(
            event,
            PendingTxDiagnostic::BuildFailed {
                kind: BuildErrorKind::TransactionTooLarge
            }
        )),
        "the build reports the request's shape against the cap"
    );
    assert_eq!(pending.outstanding(), 0, "no reservation is held");
    // `outstanding` does not count these: a refusal that locked its inputs
    // would block every later send while the count above still read zero.
    let state = pending.state.lock().expect("state lock not poisoned");
    assert!(state.output_locks.is_empty(), "no input is locked");
    assert_eq!(state.next_id, 0, "no reservation id was minted");
}

/// A send that takes exactly the cap's inputs clears selection: with no
/// curve tree configured it is refused for the tree, the step after
/// selection, never as too many inputs. The cover's length is pinned on
/// the selector (`wallet_greedy_accepts_a_cover_of_exactly_the_cap`); this
/// bites on a build-layer check that refuses the cap itself.
#[tokio::test]
async fn a_send_of_exactly_the_input_cap_clears_selection() {
    use shekyl_tx_builder::MAX_INPUTS;

    let pending = test_pending_tx(fragmented_ledger());
    let ask = FRAGMENT_ATOMIC * (MAX_INPUTS as u64 - 1) + FRAGMENT_ATOMIC / 2;
    let err = pending
        .build(standard_request(ask))
        .await
        .expect_err("no curve tree is configured");
    assert!(
        matches!(err, SendError::BuildInvariant { reason } if reason.contains("curve tree")),
        "the cap's own count clears selection: {err:?}"
    );
}

// --- CT-5a commit 4b-1: curve-tree spend-gate KATs (D1/D3) --------------

/// A fresh, empty curve-tree handle over a tempdir store. Its
/// `ingested_tip_height` is `None`, so the spend gate (`Enforced { None }`)
/// treats every matured output as `pending_rebuild` — the adopting /
/// first-run wallet whose tree has not begun backfilling.
fn fresh_tree_handle() -> (TempDir, CurveTreeHandle) {
    let dir = TempDir::new().expect("tempdir");
    let client = CurveTreeClient::open(dir.path().join("curve_tree.redb"))
        .expect("open fresh curve-tree client");
    let handle = CurveTreeHandle::spawn(client);
    (dir, handle)
}

/// A curve-tree handle whose resume cursor has been advanced to `cap` by
/// ingesting empty leaves for every block `0..=cap`. Empty-leaf ingest
/// advances `ingested_tip_height` without contributing leaves (the
/// merge-driven ingest KATs rely on the same property), and each block
/// writes its snapshot ring row, which is what the spend gate's coverage
/// reads.
async fn tree_handle_ingested_through(cap: u64) -> (TempDir, CurveTreeHandle) {
    let (dir, handle) = fresh_tree_handle();
    for h in 0..=cap {
        handle
            .ingest(
                test_block_link(BlockHeight::from_raw(h)),
                std::sync::Arc::new(Vec::new()),
            )
            .await
            .expect("empty-leaf ingest advances the cursor");
    }
    (dir, handle)
}

/// CT-5c consistent fixture: a `(ledger, tree)` pair whose tree leaves
/// **are** the ledger's owned outputs, so the real `assemble_paths` resolves
/// each by gindex and the signer builds a real membership proof.
///
/// Each `specs` entry is `(seed, amount)`; the output's `global_output_index`
/// is its position, so it equals the tree's drain-order gindex (the owned
/// outputs are the chain's first and only leaves). They are populated into
/// the ledger at `owned_block` (which also wires the secret-pathway fields)
/// and ingested into the tree as one non-miner transaction at the same
/// height — `TaggedKey` non-miner maturity is `+DEFAULT_LOCK_WINDOW`
/// (= `SPENDABLE_AGE`), matching the ledger's `eligible_height`. The block's
/// `0x07` blob carries each output's real leaf entry (`CM ‖ record`), so the
/// tree leaf's identity (`O`, `C`, `CM.x`) equals the ledger output's. Empty
/// blocks advance the cursor to `synced`. Pick `owned_block` so the leaves
/// are drained at the reference height: `owned_block + SPENDABLE_AGE <
/// synced - REF_ANCHOR_AGE` (`in_tree_at_reference`).
///
/// Ends as a refresh ends: the ledger's outputs registered with the tree
/// ([`funded_ledger_and_unregistered_tree`] stops short of it), since the
/// spend path neither registers nor rebuilds (`CA-7`).
async fn funded_ledger_and_tree(
    specs: &[(u8, u64)],
    owned_block: u64,
    synced: u64,
) -> (Arc<LedgerHandle>, TempDir, CurveTreeHandle) {
    funded_ledger_and_tree_on(test_ledger(), specs, owned_block, synced).await
}

/// [`funded_ledger_and_tree`] over a caller's owner, for a test that
/// spawns its owner with a store of its own.
async fn funded_ledger_and_tree_on(
    ledger: LedgerHandle,
    specs: &[(u8, u64)],
    owned_block: u64,
    synced: u64,
) -> (Arc<LedgerHandle>, TempDir, CurveTreeHandle) {
    let (ledger, dir, tree) =
        funded_ledger_and_unregistered_tree_on(ledger, specs, owned_block, synced).await;
    register_ledger_outputs(&ledger, &tree, None).await;
    (ledger, dir, tree)
}

/// The refresh's registration pass over the ledger's outputs, all of them,
/// or all but the one at `except`'s gindex.
async fn register_ledger_outputs(
    ledger: &LedgerHandle,
    tree: &CurveTreeHandle,
    except: Option<u64>,
) {
    let pairs: Vec<_> = {
        let g = ledger.state_copy();
        g.ledger
            .ledger
            .transfers()
            .iter()
            .map(crate::engine::ownership::owned_output)
            .filter(|(gindex, _)| Some(gindex.to_raw()) != except)
            .collect()
    };
    crate::engine::ownership::curve_tree_sync_owned(tree, &pairs)
        .await
        .expect("the registration pass runs");
}

/// [`funded_ledger_and_tree`] before the refresh registers anything: the
/// tree holds the outputs' leaves and serves none of them.
async fn funded_ledger_and_unregistered_tree(
    specs: &[(u8, u64)],
    owned_block: u64,
    synced: u64,
) -> (Arc<LedgerHandle>, TempDir, CurveTreeHandle) {
    funded_ledger_and_unregistered_tree_on(test_ledger(), specs, owned_block, synced).await
}

/// [`funded_ledger_and_unregistered_tree`] over a caller's owner.
async fn funded_ledger_and_unregistered_tree_on(
    ledger: LedgerHandle,
    specs: &[(u8, u64)],
    owned_block: u64,
    synced: u64,
) -> (Arc<LedgerHandle>, TempDir, CurveTreeHandle) {
    use curve25519_dalek::scalar::Scalar;
    use shekyl_crypto_pq::output::construct_output;
    use shekyl_curve_primitives::Commitment;
    use shekyl_curve_tree::{RawOutput, TargetKind};

    // Ledger side: the same `make_recovered_output` outputs `populate_ledger`
    // wires the secret-pathway fields (`source_ciphertext`, `output_handle`,
    // `key_image`) for. `global_output_index` = position = tree gindex.
    let ledger = Arc::new(ledger);
    let recovered: Vec<_> = specs
        .iter()
        .enumerate()
        .map(|(i, &(seed, amt))| make_recovered_output(seed, i as u64, amt))
        .collect();
    populate_ledger(ledger.as_ref(), owned_block, recovered, synced);

    // Tree side: reconstruct each output's on-chain identity (`O`, `C`,
    // `h_pqc`) and ingest them as the chain's first outputs so gindex ==
    // global_output_index.
    let blob = test_account_blob();
    let mut raw_outputs = Vec::with_capacity(specs.len());
    let mut leaf_blob = Vec::with_capacity(specs.len() * 32);
    for &(seed, amt) in specs {
        let output_index = u64::from(seed);
        let c = construct_output(
            shekyl_crypto_pq::TxKey::seeded(TEST_OUTPUT_TX_KEY)
                .output_positions(usize::try_from(output_index).unwrap() + 1)
                .at(output_index)
                .unwrap(),
            shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                &test_recipient_spend_pk(),
                &blob.x25519_pk,
                &blob.ml_kem_ek,
                test_account_blob().claim_anchor(),
            ),
            amt,
        )
        .expect("construct_output for consistent tree leaf");
        let commitment = Commitment {
            mask: Scalar::from_canonical_bytes(c.z).expect("mask canonical"),
            amount: amt,
        }
        .calculate()
        .compress()
        .to_bytes();
        raw_outputs.push(RawOutput {
            output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(c.output_key),
            commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(commitment)),
            target: TargetKind::TaggedKey,
        });
        leaf_blob.extend_from_slice(&c.pqc_leaf.entry_bytes());
    }

    let (dir, handle) = fresh_tree_handle();
    for h in 0..=synced {
        let txs = if h == owned_block {
            Arc::new(vec![crate::scan::OwnedTxLeaves {
                is_miner: false,
                tx_hash: shekyl_types::TxHash::from_bytes([0x5a; 32]),
                leaf_entry_blob: Some(leaf_blob.clone()),
                outputs: raw_outputs.clone(),
            }])
        } else {
            Arc::new(Vec::new())
        };
        handle
            .ingest(test_block_link(BlockHeight::from_raw(h)), txs)
            .await
            .expect("consistent-fixture ingest");
    }
    (ledger, dir, handle)
}

fn test_pending_tx_with_tree(ledger: Arc<LedgerHandle>, tree: CurveTreeHandle) -> TestPendingTx {
    test_pending_tx_with_tree_and_fee_source(ledger, tree, test_fee_snapshot_source())
}

/// [`test_pending_tx_with_tree`] with a caller-supplied fee-snapshot
/// source — the seam the build-permit serialization pin uses to park a
/// build *inside* its body at a deterministic suspension point.
fn test_pending_tx_with_tree_and_fee_source<FS: FeeSnapshotSource>(
    ledger: Arc<LedgerHandle>,
    tree: CurveTreeHandle,
    fee_snapshot_source: FS,
) -> LocalPendingTx<
    LocalSigner,
    WalletGreedyOutputSelector,
    DaemonFeeEstimator,
    FS,
    TestTransactionSubmitter,
> {
    let opened = ledger.snapshot_now();
    LocalPendingTx::new(
        Arc::new(LocalSigner::new(test_signer_handle())),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        fee_snapshot_source,
        test_submitter(),
        Arc::unwrap_or_clone(ledger),
        &opened,
        Some(tree),
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        Network::Mainnet,
    )
}

fn test_pending_tx_with_tree_and_sink(
    ledger: Arc<LedgerHandle>,
    tree: CurveTreeHandle,
    sink: Arc<dyn DiagnosticSink>,
) -> TestPendingTx {
    let opened = ledger.snapshot_now();
    LocalPendingTx::new(
        Arc::new(LocalSigner::new(test_signer_handle())),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        test_submitter(),
        Arc::unwrap_or_clone(ledger),
        &opened,
        Some(tree),
        sink,
        ReservationTTLConfig::default(),
        Network::Mainnet,
    )
}

/// CT-5c: the standard funded fixture (`funded_ledger`'s two outputs,
/// 50_000 + 30_000) backed by a **consistent** curve tree — the tree leaves
/// are those outputs, so the real `assemble_paths` resolves them and the
/// signer builds a real proof. Returns the pending engine, the ledger, and
/// the tree-store `TempDir` (which the caller must keep alive). Replaces the
/// pre-CT-5c `test_pending_tx(funded_ledger())`, which had no tree.
async fn funded_pending_tx() -> (TestPendingTx, Arc<LedgerHandle>, TempDir) {
    let (ledger, dir, tree) = funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    (pending, ledger, dir)
}

/// [`funded_pending_tx`] with a caller-supplied diagnostic sink.
async fn funded_pending_tx_with_sink(
    sink: Arc<dyn DiagnosticSink>,
) -> (TestPendingTx, Arc<LedgerHandle>, TempDir) {
    let (ledger, dir, tree) = funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree_and_sink(Arc::clone(&ledger), tree, sink);
    (pending, ledger, dir)
}

/// [`funded_pending_tx`] with a **single** 50_000 output — for reservation
/// tests that assert a second build is blocked because the one output is
/// locked (a two-output fixture would let the second build use the spare).
async fn funded_pending_tx_one() -> (TestPendingTx, Arc<LedgerHandle>, TempDir) {
    let (ledger, dir, tree) = funded_ledger_and_tree(&[(1, 50_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    (pending, ledger, dir)
}

/// The refresh's registration pass over a real ledger and a consistent tree:
/// the first offer is a mass late registration that reconciles once, the
/// second finds everything held, and a spend's assembly then takes the
/// capture path through the actor.
///
/// This is the engine side of resume. The registry does not persist, so a
/// wallet re-offers what it holds on every refresh; what that must cost is
/// one reconciliation the first time and a map lookup per output after.
#[tokio::test]
async fn refresh_registration_reconciles_once_then_is_held_and_spends_from_captures() {
    use crate::engine::ownership::{curve_tree_sync_owned, owned_output};

    let (ledger, _dir, tree) =
        funded_ledger_and_unregistered_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pairs: Vec<_> = {
        let g = ledger.state_copy();
        g.ledger
            .ledger
            .transfers()
            .iter()
            .map(owned_output)
            .collect()
    };
    assert_eq!(pairs.len(), 2, "the fixture funds two outputs");

    let first = curve_tree_sync_owned(&tree, &pairs)
        .await
        .expect("the registration pass runs");
    assert_eq!(
        first.after_drain, 2,
        "both drained before the wallet registered them"
    );
    assert!(
        first.stale.is_empty(),
        "the ledger and the tree agree on every key"
    );
    let report = first.reconciliation.expect("late registrations reconcile");
    assert_eq!(report.positions_resolved, 2);

    let second = curve_tree_sync_owned(&tree, &pairs)
        .await
        .expect("the registration pass runs");
    assert_eq!(second.already_held, 2, "a re-offer is held and served");
    assert_eq!(second.reconciliation, None, "and reconciles nothing");

    // The spend path: assembly through the actor over exactly these inputs,
    // from their captures. The handler registers nothing and has no rebuild
    // to fall back to (`CA-7`).
    let height = ledger
        .synced_height()
        .await
        .expect("the ledger owner runs")
        .expect("the wallet has scanned")
        - shekyl_curve_tree::REF_ANCHOR_AGE;
    let (root, _) = tree
        .reference_root_and_depth(height)
        .await
        .expect("the tree answers at the anchor");
    let reference = shekyl_curve_tree::ReferenceBlock {
        height,
        curve_tree_root: shekyl_types::CurveTreeRoot::from_bytes(root),
        block_hash: shekyl_types::BlockHash::NULL,
    };
    let inputs: Vec<_> = {
        let g = ledger.state_copy();
        g.ledger
            .ledger
            .transfers()
            .iter()
            .map(crate::engine::signing_assembly::assemble_input)
            .collect()
    };
    let paths = tree
        .assemble_tx(reference, inputs)
        .await
        .expect("a registered batch assembles from its captures");
    assert_eq!(paths.len(), 2, "one path per input");
}

/// `TreeSpendGate::covers` boundary: the inert (no-tree) gate covers
/// everything; a tree with an empty snapshot ring covers nothing; a ring
/// holding `[L, H]` covers exactly those heights.
#[test]
fn tree_spend_gate_covers_boundary() {
    let at = shekyl_types::BlockHeight::from_raw;
    assert!(TreeSpendGate::Unenforced.covers(at(0)));
    assert!(TreeSpendGate::Unenforced.covers(at(u64::MAX)));
    assert!(!TreeSpendGate::Enforced(Arc::default()).covers(at(0)));
    let gate = TreeSpendGate::Enforced(Arc::new(SpendReadiness {
        anchors: Some((at(3), at(11))),
        ready: Arc::default(),
    }));
    assert!(!gate.covers(at(2)), "evicted from the ring");
    assert!(gate.covers(at(3)));
    assert!(gate.covers(at(11)));
    assert!(!gate.covers(at(12)), "beyond the ingested tip");
}

/// D1/D3 core KAT — the adopting / first-run wallet. Matured balance is in
/// the ledger but the curve tree is fresh (empty), so no output can yet
/// have a membership proof. The gate must surface the self-healing
/// [`SendError::SpendUnavailableRebuilding`] (not a misleading
/// `InsufficientFunds`), reporting nothing spendable and the full matured
/// balance as `pending_rebuild`.
#[tokio::test]
async fn adopting_wallet_spend_unavailable_during_rebuild() {
    let ledger = funded_ledger(); // 50_000 + 30_000 matured at synced=20
    let (_dir, tree) = fresh_tree_handle();
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let err = pending
        .build(standard_request(7_000))
        .await
        .expect_err("a fresh tree gates every matured output");
    match err {
        SendError::SpendUnavailableRebuilding {
            needed,
            spendable_now,
            pending_rebuild,
        } => {
            assert!(needed >= 7_000, "needed covers the request plus fee");
            assert_eq!(spendable_now, 0, "no output is tree-covered yet");
            assert_eq!(
                pending_rebuild, 80_000,
                "the whole matured balance awaits the rebuild"
            );
        }
        other => panic!("expected SpendUnavailableRebuilding, got {other:?}"),
    }
}

/// The tree serves one output and not the other (`CA-7`): the refresh has
/// registered the first and not yet the second. The selection leaves the
/// second out, so a send the first covers builds, and one that needs both
/// is refused as not ready to spend yet, still syncing, with the second
/// counted as waiting, not as missing.
#[tokio::test]
async fn an_output_the_tree_does_not_serve_is_left_out_and_counted_as_syncing() {
    let (ledger, _dir, tree) =
        funded_ledger_and_unregistered_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    // gindex = position: the 30_000 output, at 1, is not registered.
    register_ledger_outputs(&ledger, &tree, Some(1)).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    match pending
        .build(standard_request(60_000))
        .await
        .expect_err("only the served 50_000 is selectable")
    {
        SendError::SpendUnavailableRebuilding {
            needed,
            spendable_now,
            pending_rebuild,
        } => {
            assert!(needed >= 60_000, "needed covers the request plus fee");
            assert_eq!(spendable_now, 50_000, "the served output");
            assert_eq!(pending_rebuild, 30_000, "the output still syncing");
        }
        other => panic!("expected SpendUnavailableRebuilding, got {other:?}"),
    }

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("the served output covers a small send");
    assert!(!built.tx_bytes.is_empty());
}

/// The backstop's refusal moves the declined input from spendable to
/// waiting and keeps every other figure the selection counted; a reference
/// the ring has dropped moves every candidate, the unselected ones too; a
/// hole in the ring and a failure that is neither are not read as either.
#[test]
fn the_backstop_counts_the_declined_input_as_syncing() {
    use shekyl_curve_tree::Gindex;
    let funds = super::candidates::SelectionFunds {
        needed: 60_000,
        spendable_now: 120_000,
        pending_rebuild: 5_000,
        selected: vec![(Gindex::from_raw(0), 50_000), (Gindex::from_raw(1), 30_000)],
    };
    match funds.not_ready(Gindex::from_raw(1)) {
        SendError::SpendUnavailableRebuilding {
            needed,
            spendable_now,
            pending_rebuild,
        } => assert_eq!(
            (needed, spendable_now, pending_rebuild),
            (60_000, 90_000, 35_000)
        ),
        other => panic!("expected SpendUnavailableRebuilding, got {other:?}"),
    }
    use crate::engine::curve_tree_actor::CurveTreeHandleError;
    use shekyl_curve_tree::ClientError;
    let declined = CurveTreeHandleError::Client(ClientError::OutputNotRegistered {
        gindex: Gindex::from_raw(1),
        output_key: shekyl_curve_tree::OneTimePubkey::from_bytes([0x22; 32]),
    });
    use crate::engine::spend_readiness::{unserved, Unserved};
    assert_eq!(
        unserved(&declined),
        Some(Unserved::Input(Gindex::from_raw(1)))
    );
    assert_eq!(unserved(&CurveTreeHandleError::Unavailable), None);

    // A reference the ring has dropped since the selection read it: no
    // candidate can be served there, selected or not, so all of them wait.
    let evicted = CurveTreeHandleError::Client(ClientError::ReferenceBelowSnapshotRing {
        height: shekyl_curve_tree::BlockHeight::from_raw(14),
        oldest: shekyl_curve_tree::BlockHeight::from_raw(15),
    });
    assert_eq!(unserved(&evicted), Some(Unserved::Reference));
    // A ring missing a row it should hold is a hole, which syncing does not
    // write: a fault, not a wait.
    let hole = CurveTreeHandleError::Client(ClientError::SnapshotRingHole {
        height: shekyl_curve_tree::BlockHeight::from_raw(14),
    });
    assert_eq!(unserved(&hole), None);
    match funds.none_ready() {
        SendError::SpendUnavailableRebuilding {
            needed,
            spendable_now,
            pending_rebuild,
        } => assert_eq!(
            (needed, spendable_now, pending_rebuild),
            (60_000, 0, 125_000)
        ),
        other => panic!("expected SpendUnavailableRebuilding, got {other:?}"),
    }
}

/// Once the tree has ingested up to the **reference** height the gate is
/// inert and the spend builds. synced 20 → reference 14; the cursor (20)
/// covers the reference, so its root is reconstructable and the eligible-11
/// outputs are present at the reference block — spendable.
#[tokio::test]
async fn rebuilt_tree_spends_normally() {
    // A consistent tree caught up past the reference height (synced 20 −
    // REF_ANCHOR_AGE 6 = 14): the outputs' leaves are present and the
    // reference root is reconstructable, so the spend gate is inert and the
    // build assembles a real proof.
    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("a caught-up tree imposes no gate");
    assert!(
        !built.tx_bytes.is_empty(),
        "the gate-inert build produces a tx"
    );
}

/// CT-5b gate KAT: per-output tree coverage is **necessary but not
/// sufficient**. An output's own leaf can be ingested (cursor ≥ eligible)
/// while the tree is still behind the *reference* height — and the FCMP
/// proof anchors to the reference block, whose root is unreconstructable
/// until the tree reaches it. So such an output is not spendable: the build
/// surfaces the self-healing `SpendUnavailableRebuilding` rather than
/// proceeding against the wrong (placeholder) reference. synced 20 →
/// reference 14; output A (eligible 11) is individually covered by cursor 11
/// but the tree has not reached reference 14.
#[tokio::test]
async fn tree_behind_reference_blocks_individually_covered_output() {
    let ledger = Arc::new(test_ledger());
    // A: block 1 → eligible 11, 50_000; synced 20 → reference 14.
    populate_ledger(
        ledger.as_ref(),
        1,
        vec![make_recovered_output(1, 100, 50_000)],
        20,
    );
    // Cursor 11 covers A's own leaf (11 ≤ 11) but is below reference 14.
    let (_dir, tree) = tree_handle_ingested_through(11).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let err = pending
        .build(standard_request(7_000))
        .await
        .expect_err("the tree has not reached the reference height");
    match err {
        SendError::SpendUnavailableRebuilding {
            spendable_now,
            pending_rebuild,
            ..
        } => {
            assert_eq!(
                spendable_now, 0,
                "no output is spendable until the tree reaches the reference"
            );
            assert_eq!(
                pending_rebuild, 50_000,
                "A awaits the tree reaching reference 14, despite its own leaf being ingested"
            );
        }
        other => panic!("expected SpendUnavailableRebuilding, got {other:?}"),
    }
}

/// C2 KAT (2A §3.7.5, CT-5b DoD). `synced = 15` ⇒ `reference_height =
/// 15 − REF_ANCHOR_AGE(6) = 9`. An output at block 1 matures at
/// `eligible = 1 + SPENDABLE_AGE(10) = 11`: matured at the tip (11 ≤ 15)
/// **and** in the tree (cursor 15 ≥ 11), but too fresh for the reference
/// block, whose tree holds leaves matured by 8. The C2 gate must surface a clean
/// [`SendError::OutputNotYetSpendable`] with a wait-N-blocks signal — not a
/// spendable candidate, a `SpendUnavailableRebuilding`, or an
/// `InsufficientFunds`.
#[tokio::test]
async fn output_not_yet_spendable_at_reference_block() {
    let ledger = Arc::new(test_ledger());
    populate_ledger(
        ledger.as_ref(),
        1,
        vec![make_recovered_output(1, 100, 50_000)],
        15,
    );
    // Cursor at 15 covers the eligible-11 output, isolating C2 (reference
    // depth) from the tree-lag `SpendUnavailableRebuilding` path.
    let (_dir, tree) = tree_handle_ingested_through(15).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let err = pending
        .build(standard_request(7_000))
        .await
        .expect_err("the only output is too fresh for the reference block");
    match err {
        SendError::OutputNotYetSpendable {
            eligible_height,
            reference_block_height,
            wait_blocks,
        } => {
            assert_eq!(
                eligible_height,
                shekyl_types::BlockHeight::from_raw(11),
                "block 1 + SPENDABLE_AGE"
            );
            assert_eq!(
                reference_block_height,
                shekyl_types::BlockHeight::from_raw(9),
                "synced 15 − REF_ANCHOR_AGE"
            );
            assert_eq!(
                wait_blocks,
                shekyl_types::BlockCount::from_raw(3),
                "in the tree committed at reference 12 (tip 18), which holds leaves matured by 11"
            );
        }
        other => panic!("expected OutputNotYetSpendable, got {other:?}"),
    }
}

/// C2 at its boundary, over a tree that holds the wallet's leaf. The tree
/// committed at the reference height `r` holds leaves matured by `r − 1`
/// (`drained_through`, pinned by the CT-2 vectors), so an output whose
/// eligible height **equals** the reference is not in it yet. The gate must
/// say so — `OutputNotYetSpendable`, one block to wait — rather than select
/// the output and leave assembly to refuse it (`CurveTreeUnavailable` with
/// `OutputNotDrained`), which is what it did when it admitted
/// `eligible_height <= reference_height`. Found by the RT-P5 dry run
/// (`docs/benchmarks/rt_p5_rpc_message_sizes_20261017.md`). One block later
/// the same spend builds.
#[tokio::test]
async fn an_output_eligible_at_the_reference_height_waits_one_block() {
    use shekyl_engine_state::transfer::SPENDABLE_AGE;

    let owned_block: u64 = 1;
    let eligible = owned_block + SPENDABLE_AGE.to_raw();
    // The tip at which the reference height is exactly the output's
    // eligible height.
    let boundary_tip = eligible + REF_ANCHOR_AGE.to_raw();

    let (ledger, _dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000)], owned_block, boundary_tip).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    let err = pending
        .build(standard_request(7_000))
        .await
        .expect_err("the only output is not in the tree at the reference block");
    match err {
        SendError::OutputNotYetSpendable {
            eligible_height,
            reference_block_height,
            wait_blocks,
        } => {
            assert_eq!(
                eligible_height,
                shekyl_types::BlockHeight::from_raw(eligible)
            );
            assert_eq!(
                reference_block_height,
                shekyl_types::BlockHeight::from_raw(eligible),
                "the reference sits exactly at the output's eligible height"
            );
            assert_eq!(
                wait_blocks,
                shekyl_types::BlockCount::ONE,
                "the tree at the next reference holds it"
            );
        }
        other => panic!("expected OutputNotYetSpendable, got {other:?}"),
    }

    let (ledger, _dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000)], owned_block, boundary_tip + 1).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    pending
        .build(standard_request(7_000))
        .await
        .expect("one block later the output is in the tree and the spend builds");
}

/// C2 wait-blocks KAT: when *multiple* too-fresh outputs are needed to cover
/// the spend, `wait_blocks` must reflect the height by which **enough** of
/// them mature — not the soonest single output (which alone is insufficient
/// and would underestimate the wait). synced 15 → reference 9; output A
/// (eligible 11, 10_000) is too small alone for the 30_000 spend (+fee), so
/// B (eligible 13, 50_000) is also required → B is in the tree committed at
/// reference 14, so the wait is 5 blocks, not A's 3.
#[tokio::test]
async fn output_not_yet_spendable_wait_covers_required_subset() {
    let ledger = Arc::new(test_ledger());
    // A: block 1 → eligible 11, 10_000. B: block 3 → eligible 13, 50_000.
    // Fill synced to 15 so both are matured but too fresh (reference 9).
    populate_ledger(
        ledger.as_ref(),
        1,
        vec![make_recovered_output(1, 100, 10_000)],
        2,
    );
    populate_ledger(
        ledger.as_ref(),
        3,
        vec![make_recovered_output(3, 101, 50_000)],
        15,
    );
    let (_dir, tree) = tree_handle_ingested_through(15).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let err = pending
        .build(standard_request(30_000))
        .await
        .expect_err("both too-fresh outputs are needed to cover 30_000 + fee");
    match err {
        SendError::OutputNotYetSpendable {
            eligible_height,
            reference_block_height,
            wait_blocks,
        } => {
            assert_eq!(
                reference_block_height,
                shekyl_types::BlockHeight::from_raw(9)
            );
            assert_eq!(
                eligible_height,
                shekyl_types::BlockHeight::from_raw(13),
                "the binding output is B (eligible 13), not the soonest A (11)"
            );
            assert_eq!(
                wait_blocks,
                shekyl_types::BlockCount::from_raw(5),
                "wait until enough is in the tree, not the soonest"
            );
        }
        other => panic!("expected OutputNotYetSpendable, got {other:?}"),
    }
}

/// C2 pre-maturity KAT: a curve tree is enforced but `synced = 5 <
/// REF_ANCHOR_AGE(6)`, so `select_reference_height` returns `None` — there is
/// no reference block to anchor a proof. The build must surface the clean
/// [`SendError::WalletTooYoungToSpend`], not a misleading insufficiency.
#[tokio::test]
async fn wallet_too_young_to_spend_before_reference_anchor() {
    let ledger = Arc::new(test_ledger());
    populate_ledger(
        ledger.as_ref(),
        1,
        vec![make_recovered_output(1, 100, 50_000)],
        5,
    );
    let (_dir, tree) = tree_handle_ingested_through(5).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let err = pending
        .build(standard_request(7_000))
        .await
        .expect_err("the chain is too short to anchor a reference block");
    match err {
        SendError::WalletTooYoungToSpend {
            synced_height,
            ref_anchor_age,
        } => {
            assert_eq!(synced_height, shekyl_types::BlockHeight::from_raw(5));
            assert_eq!(ref_anchor_age, REF_ANCHOR_AGE);
        }
        other => panic!("expected WalletTooYoungToSpend, got {other:?}"),
    }
}

/// CT-5c DoD: a real-root membership proof builds and submits end-to-end.
/// The consistent fixture's tree leaves **are** the ledger's owned outputs,
/// so the engine resolves the real `assemble_paths` at the reference height
/// (`tip − REF_ANCHOR_AGE` = 14 for synced 20; the eligible-11 output is
/// drained there), folds it into the signing context, and the signer builds
/// a real FCMP++ proof against the reconstructed root — the last synthetic
/// placeholder on the spend path is gone. (The `reference_block` *hash*
/// binding, distinct from the curve-tree root, is pinned by the curve-tree
/// `assemble_kat`; conflating them is the prover bug `shekyl-tx-builder`
/// exists to prevent.)
#[tokio::test]
async fn real_root_membership_proof_builds_and_submits() {
    let (ledger, _tree_dir, tree) = funded_ledger_and_tree(&[(1, 50_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("a real-root membership proof builds against the consistent tree");
    assert!(
        !built.tx_bytes.is_empty(),
        "the build produces a real signed tx"
    );

    let tx_hash = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("submit ok")
        .hash();
    assert_eq!(
        tx_hash,
        canonical_tx_id(&built.tx_bytes),
        "the submitted hash is the signed tx bytes' hash",
    );
}

/// CT-5d (§4 F-G/F-G′): the content fingerprint is semantic and
/// canonically-ordered — it is invariant under the privacy output shuffle
/// (which a reprove re-runs) and excludes the re-randomized change address
/// (the change *amount* is captured, the address is not even a parameter),
/// but it does move on any change to *who gets how much* or the fee.
#[test]
fn content_fingerprint_is_order_invariant_and_amount_sensitive() {
    let r = |addr: &str, amt: u64| TxRecipient {
        destination: TxDestination::Address(addr.to_string()),
        amount_atomic_units: AtomicUnits::from_raw(amt),
        rid: None,
    };
    let fee = AtomicUnits::from_raw(1_000);
    let change = AtomicUnits::from_raw(500);

    let base = ContentFingerprint::from_parts(fee, &[r("addr_a", 10), r("addr_b", 20)], change);
    // F-G′: the same recipients/amounts in a different output order compare
    // equal — a reprove's reshuffle must not bump content_gen.
    let reshuffled =
        ContentFingerprint::from_parts(fee, &[r("addr_b", 20), r("addr_a", 10)], change);
    assert_eq!(
        base, reshuffled,
        "output order must not change the fingerprint"
    );
    // Idempotent: rebuilding the identical content compares equal.
    let again = ContentFingerprint::from_parts(fee, &[r("addr_a", 10), r("addr_b", 20)], change);
    assert_eq!(base, again, "identical content is idempotent");

    // The consent axis: fee, change amount, and recipient amount each move it.
    assert_ne!(
        base,
        ContentFingerprint::from_parts(
            AtomicUnits::from_raw(2_000),
            &[r("addr_a", 10), r("addr_b", 20)],
            change
        ),
        "a different fee is a content change"
    );
    assert_ne!(
        base,
        ContentFingerprint::from_parts(
            fee,
            &[r("addr_a", 10), r("addr_b", 20)],
            AtomicUnits::from_raw(600)
        ),
        "a different change amount is a content change"
    );
    assert_ne!(
        base,
        ContentFingerprint::from_parts(fee, &[r("addr_a", 11), r("addr_b", 20)], change),
        "a different recipient amount is a content change"
    );
}

/// CT-5d (§4 F-G) for a stake's funding destination: a persona destination is
/// compared by its payment keys, so paying a different persona is a content
/// change, paying the same persona again is not, and a persona never compares
/// equal to an address.
#[test]
fn content_fingerprint_compares_persona_destinations_by_their_keys() {
    use crate::engine::stake_engine::test_fixtures::derive_bundle;
    let persona = |slot: u32| TxRecipient {
        destination: TxDestination::OwnPersona(derive_bundle(slot).payment_destination()),
        amount_atomic_units: AtomicUnits::from_raw(10),
        rid: None,
    };
    let fee = AtomicUnits::from_raw(1_000);
    let change = AtomicUnits::from_raw(500);

    let base = ContentFingerprint::from_parts(fee, &[persona(0)], change);
    assert_eq!(
        base,
        ContentFingerprint::from_parts(fee, &[persona(0)], change),
        "the same persona's keys, derived again, are the same destination"
    );
    assert_ne!(
        base,
        ContentFingerprint::from_parts(fee, &[persona(1)], change),
        "a different persona is a content change"
    );
    let address = TxRecipient {
        destination: TxDestination::Address("addr_a".to_string()),
        amount_atomic_units: AtomicUnits::from_raw(10),
        rid: None,
    };
    assert_ne!(
        base,
        ContentFingerprint::from_parts(fee, &[address], change),
        "a persona never compares equal to an address"
    );
}

/// CT-5d (§3a, headline): a proof carried past the rebuild horizon
/// re-anchors at submit (the reprove path) and broadcasts. Same inputs, same
/// tree depth → the realized content is unchanged → `content_gen` stays put
/// → transparent broadcast.
#[tokio::test]
async fn submit_reanchors_at_horizon_then_broadcasts() {
    let (ledger, _tree_dir, tree) = funded_ledger_and_tree(&[(1, 50_000)], 1, 20).await;
    // Clone the handle so the test can advance the (shared-actor) tree cursor
    // after handing one to the engine.
    let tree_for_advance = tree.clone();
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    assert_eq!(
        built.reference_height,
        shekyl_types::BlockHeight::from_raw(14)
    );
    assert_eq!(built.content_gen, 0, "fresh build is generation 0");

    // Advance BOTH the ledger and the tree well past the rebuild horizon:
    // chain tip 80, tree ingested through 80. Reference age 80 − 14 = 66 ≥
    // REBUILD_AT (50) → submit must re-anchor (reprove) at 80 − 6 = 74; the
    // owned leaf (drained at 1 + SPENDABLE_AGE = 11) is in the tree there.
    advance_ledger_empty_blocks(ledger.as_ref(), 21, 80);
    for h in 21..=80 {
        tree_for_advance
            .ingest(
                test_block_link(BlockHeight::from_raw(h)),
                std::sync::Arc::new(Vec::new()),
            )
            .await
            .expect("advance tree cursor");
    }

    pending
        .submit(built.id, built.content_gen)
        .await
        .expect("horizon re-anchor reproves and broadcasts transparently");
    assert_eq!(
        pending.outstanding(),
        0,
        "submit consumed the reservation after re-anchor"
    );
}

/// **A bound submit sends only the id it was bound to.** A stake's plan names
/// its funding by id before the send. The same horizon re-anchor as above
/// gives the bytes a new id: bound to the built id, the submit sends nothing,
/// keeps the reservation with the re-anchored bytes, and names the new id;
/// bound to that id, it sends, and the send is the one the plan names. Red
/// edit: delete the bound check in `submit_async` — the first submit
/// broadcasts under an id nothing recorded, and this fails at its first
/// assertion.
#[tokio::test]
async fn a_bound_submit_withholds_a_reanchored_id_then_sends_under_it() {
    let (ledger, _tree_dir, tree) = funded_ledger_and_tree(&[(1, 50_000)], 1, 20).await;
    let tree_for_advance = tree.clone();
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let built_id = crate::engine::transaction_submitter::canonical_tx_id(&built.tx_bytes);

    // Past the rebuild horizon, as `submit_reanchors_at_horizon_then_broadcasts`.
    advance_ledger_empty_blocks(ledger.as_ref(), 21, 80);
    for h in 21..=80 {
        tree_for_advance
            .ingest(
                test_block_link(BlockHeight::from_raw(h)),
                std::sync::Arc::new(Vec::new()),
            )
            .await
            .expect("advance tree cursor");
    }

    let refused = pending
        .submit_bound(built.id, built.content_gen, built_id)
        .await;
    let Err(SubmitError::BoundIdChanged {
        reservation_id,
        txid,
    }) = refused
    else {
        panic!(
            "a re-anchored id must be withheld from a submit bound to the built id: {refused:?}"
        );
    };
    assert_eq!(reservation_id, built.id);
    assert_ne!(
        txid, built_id,
        "the re-anchor re-proved the bytes under a new id"
    );
    assert_eq!(
        pending.outstanding(),
        1,
        "nothing was sent: the reservation is still the consumer's"
    );
    let recorded = ledger.with_wallet_ledger(move |wallet| {
        wallet.send_journal.tx_bytes(&built_id.to_bytes()).is_some()
            || wallet.send_journal.tx_bytes(&txid.to_bytes()).is_some()
    });
    assert!(!recorded, "no dispatch record was written under either id");

    let receipt = pending
        .submit_bound(built.id, built.content_gen, txid)
        .await
        .expect("bound to the re-anchored id, the submit sends");
    assert_eq!(
        receipt.hash(),
        txid,
        "the send left under the id it was bound to"
    );
    assert_eq!(pending.outstanding(), 0);
}

/// CT-5d (§3b, F-C upper arm): when the tree lags the chain tip so far that a
/// freshly-anchored reference would already be past the rebuild threshold,
/// the re-anchor refuses cleanly (`ReanchorUnavailable`) rather than anchor a
/// stale reference — and the reservation is preserved.
#[tokio::test]
async fn submit_reanchor_unavailable_when_tree_too_far_behind() {
    let (ledger, _tree_dir, tree) = funded_ledger_and_tree(&[(1, 50_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");

    // Advance the ledger far ahead (chain 80) but NOT the tree (cursor stays
    // at 20): the fresh reference would anchor at min(80, 20) − 6 = 14, age
    // 80 − 14 = 66 > REBUILD_AT (50). The upper arm fails clean.
    advance_ledger_empty_blocks(ledger.as_ref(), 21, 80);

    let err = pending
        .submit(built.id, built.content_gen)
        .await
        .unwrap_err();
    assert!(
        matches!(err, SubmitError::ReanchorUnavailable { reservation_id } if reservation_id == built.id),
        "tree-too-far-behind must fail clean as ReanchorUnavailable, got {err:?}"
    );
    assert_eq!(
        pending.outstanding(),
        1,
        "reservation preserved on clean fail"
    );
}

/// A rollback past every block the wallet kept leaves it nothing scanned,
/// and with it the chain the reservation's bytes were built on: the submit
/// sends nothing and writes no dispatch record, refuses
/// `ReanchorUnavailable`, and keeps the reservation for a retry once the
/// wallet has scanned again. Two checks hold this. The staleness decision
/// finds no fresh tip for the reference (there is no tip, and its block is
/// gone from the window), so the submit goes to the re-anchor, which
/// refuses. The dispatch save reads the tip again under the guard it
/// records under, for a rollback that lands between the two.
///
/// Red edit: let the staleness decision call every reference fresh
/// (`let stale = false;`) and the save's own check still refuses; record
/// the dispatch at genesis when there is no tip as well
/// (`unwrap_or(BlockHeight::ZERO)` for the save's `let ... else`) and the
/// bytes leave.
#[tokio::test]
async fn a_submit_with_nothing_scanned_sends_nothing_and_keeps_the_reservation() {
    let (ledger, _tree_dir, tree) = funded_ledger_and_tree(&[(1, 50_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");

    // A rollback past the kept window: no tip and no window, the outputs
    // below the fork still held.
    ledger.with_ledger_block(|block| {
        block.tip = None;
        block.reorg_blocks.blocks.clear();
    });

    let err = pending
        .submit(built.id, built.content_gen)
        .await
        .unwrap_err();
    assert!(
        matches!(err, SubmitError::ReanchorUnavailable { reservation_id } if reservation_id == built.id),
        "nothing scanned must refuse as ReanchorUnavailable, got {err:?}"
    );
    assert_eq!(pending.outstanding(), 1, "the reservation is kept");
    assert!(
        ledger.with_wallet_ledger(|wallet| wallet.send_journal.rows.is_empty()),
        "no dispatch record was written"
    );
}

/// **A reservation discarded while its submit re-anchors is never reported
/// held** (Copilot on #1448). The submit releases the state lock across the
/// re-anchor; a discard lands meanwhile, and the re-anchor then fails (here
/// the tree is too far behind, as above). The submit reads where the entry
/// stands before it reports: gone, so `ReservationNotFound`
/// (`ReservationAfterSubmit::Gone`), never `ReanchorUnavailable` (`Held`),
/// which would tell the caller to retry or discard a reservation that no
/// longer exists. Deterministic: the submit parks inside the re-anchor's
/// fee fetch until the discard has run. Red edit: in `submit_async`, return
/// the re-anchor's error without `left_consumer_held`.
#[tokio::test]
async fn a_reservation_discarded_during_its_reanchor_is_not_reported_held() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (ledger, _tree_dir, tree) = funded_ledger_and_tree(&[(1, 50_000)], 1, 20).await;
    let entered = Arc::new(AtomicUsize::new(0));
    // One permit for the build's own fee fetch; the submit's parks.
    let gate = Arc::new(tokio::sync::Semaphore::new(1));
    let pending = test_pending_tx_with_tree_and_fee_source(
        Arc::clone(&ledger),
        tree,
        GatedFeeSnapshotSource {
            entered: Arc::clone(&entered),
            gate: Arc::clone(&gate),
        },
    );
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    advance_ledger_empty_blocks(ledger.as_ref(), 21, 80);

    let submit = pending.submit(built.id, built.content_gen);
    let interleave = async {
        while entered.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
        pending
            .discard(built.id, DiscardReason::ConsumerExplicit)
            .expect("the reservation is consumer-held while its submit re-anchors");
        gate.add_permits(1);
    };
    let (submitted, ()) = tokio::join!(submit, interleave);

    let err = submitted.unwrap_err();
    assert!(
        matches!(err, SubmitError::ReservationNotFound { reservation_id } if reservation_id == built.id),
        "a discarded reservation is gone, not held: {err:?}"
    );
    assert_eq!(
        err.reservation_after(),
        crate::engine::error::ReservationAfterSubmit::Gone
    );
    assert_eq!(pending.outstanding(), 0);
}

/// CT-5c: a spend requires the curve tree to assemble a membership proof.
/// With no tree configured (a degenerate test/partial-construction state),
/// a build that clears selection is **refused** rather than producing an
/// unprovable transaction — the synthetic fallback is gone.
#[tokio::test]
async fn build_without_curve_tree_is_refused() {
    let pending = test_pending_tx(funded_ledger());
    let err = pending
        .build(standard_request(7_000))
        .await
        .expect_err("a build with no curve tree must be refused");
    assert!(
        matches!(err, SendError::BuildInvariant { reason } if reason.contains("curve tree")),
        "no-tree build must be refused with a curve-tree reason: {err:?}"
    );
}

#[tokio::test]
async fn build_then_submit_places_awaiting_confirmation_lock() {
    // CT-5c: a consistent ledger+tree so the real `assemble_paths` resolves
    // the spent output and the signer builds a real membership proof.
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    assert!(
        built.fee_atomic_units > AtomicUnits::ZERO,
        "fee estimator returns a positive fee from the test snapshot"
    );
    assert!(
        !built.tx_bytes.is_empty(),
        "2a-3 build produces non-empty signed tx bytes"
    );
    // The built tx parses as the canonical shekyl-wire format, and the a-priori
    // `predict_weight` equals its canonical `weight()` (same n_in/n_out/depth/fee) —
    // the build-path half of the fee-model ↔ wire-weight reconciliation.
    let tx = shekyl_wire::Transaction::from_bytes(&built.tx_bytes)
        .expect("built tx parses as canonical shekyl-wire");
    let (depth, fee) = match &tx.ct {
        shekyl_wire::Ct::Fcmp {
            prunable: Some(p),
            fee,
            ..
        } => (
            // Wire `curve_trees_tree_depth` is the consensus depth = proof layer
            // count − 1 (`build_wire_tx`); `predict_weight` models the FCMP++
            // proof size from the layer count, so add 1 back.
            u8::try_from(p.tree_depth + 1).expect("tree_depth + 1 fits u8"),
            *fee,
        ),
        _ => panic!("a spend is Fcmp with prunable"),
    };
    assert_eq!(
        crate::engine::tx_fee_model::predict_weight(
            InputCount::clamped(tx.prefix.inputs.len()),
            OutputCount::clamped(tx.prefix.outputs.len()),
            shekyl_tx_weight::ProofLayers::known(depth),
            fee,
        ),
        tx.weight(),
        "predict_weight must equal the built tx's canonical weight"
    );
    assert_eq!(pending.outstanding(), 1);

    let tx_hash = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("submit ok")
        .hash();
    assert_eq!(tx_hash, canonical_tx_id(&built.tx_bytes));
    assert_eq!(pending.outstanding(), 0);

    // F14 (§2.6): submit-accept places the awaiting-confirmation lock
    // (keyed by the accepted txid), not a durable `spent` write —
    // refresh is the settlement authority for `spent`.
    {
        let guard = pending.ledger.state_copy();
        let spend_locks = guard.ledger.spend_locks();
        let td = guard.ledger.ledger.transfers().first().expect("output 0");
        assert!(!td.spent, "spent stays refresh-authoritative");
        let lock = spend_locks
            .get(td.global_output_index)
            .expect("submit-accept arms the journal-derived F14 lock");
        assert_eq!(lock.tx_hash, tx_hash);
        assert!(
            !crate::engine::test_support::spendable_at_far_tip(td, &spend_locks),
            "journal-locked output must be excluded from selection"
        );
    }
}

/// WI-RPC-3 (`docs/api/wallet_rpc.yaml` OUTBOUND PREREQUISITE pin 1,
/// dispatch form): submit writes the per-tx secret to the key owner's
/// own file keyed by the canonical txid — at dispatch, before the bytes
/// can reach the daemon (Rick, 2026-12-29) — and records the txid in
/// `sync_state.pending_tx_hashes`.
#[tokio::test]
async fn submit_persists_tx_key_and_pending_hash() {
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");

    // Pin 1's "not at build": a built-but-unsubmitted tx leaves no
    // entry in the persistent store — the secret rides the runtime
    // `consumer_held` entry only.
    {
        let txid = crate::engine::transaction_submitter::canonical_tx_id(&built.tx_bytes);
        assert_eq!(
            pending.signer.key.stored_tx_public_key(txid).await,
            None,
            "no key written at build time"
        );
        let guard = pending.ledger.state_copy();
        assert!(
            guard.ledger.sync_state.pending_tx_hashes.is_empty(),
            "no pending_tx_hashes write at build time"
        );
    }

    let tx_hash = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("submit ok")
        .hash();

    let stored = pending
        .signer
        .key
        .stored_tx_public_key(tx_hash)
        .await
        .expect("dispatch writes the per-tx secret keyed by canonical txid");
    let guard = pending.ledger.state_copy();
    // The written record is this transaction's key: opened, it makes the
    // public key the transaction carries, which is what an OUTBOUND proof's
    // verifier checks the disclosed seed against.
    assert_eq!(
        tx_hash,
        crate::engine::transaction_submitter::canonical_tx_id(&built.tx_bytes),
        "the submitted transaction is the built one"
    );
    let tx = shekyl_wire::transaction::Transaction::from_bytes(&built.tx_bytes)
        .expect("the built transaction decodes");
    assert_eq!(
        crate::engine::proofs_chain_facts::chain_tx_of(&tx)
            .expect("the extra parses")
            .tx_public_key,
        crate::engine::proofs_chain_facts::TxPublicKey::Sole(stored),
        "the written secret makes the transaction's public key"
    );
    assert!(
        guard
            .ledger
            .sync_state
            .pending_tx_hashes
            .contains(&tx_hash.to_bytes()),
        "dispatch records the txid as pending"
    );
}

/// Pin 1's discard side: a discarded reservation's per-tx secret dies
/// with the runtime entry (structural zeroize on drop) and never reaches
/// the key owner's file.
#[tokio::test]
async fn discard_never_persists_tx_key() {
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending
        .discard(built.id, DiscardReason::ConsumerExplicit)
        .expect("discard ok");

    let txid = crate::engine::transaction_submitter::canonical_tx_id(&built.tx_bytes);
    assert_eq!(
        pending.signer.key.stored_tx_public_key(txid).await,
        None,
        "a discarded build writes no secret"
    );
    let guard = pending.ledger.state_copy();
    assert!(
        guard.ledger.sync_state.pending_tx_hashes.is_empty(),
        "a discarded build leaves no pending-tx record"
    );
}

/// The watchdog's confirmed-absent release clears the F14 locks but keeps
/// the send pending and its key in the key owner's file. Its
/// trigger is a terminal reject when the held bytes are re-offered to
/// the wallet's own daemon — a local relay verdict, not a proof of
/// network-wide absence — and a tx that late-settles from a remote
/// pool must still be able to serve its OUTBOUND proof. Exercises the
/// `WatchdogHost::release_awaiting_confirmation` seam the §2.6 release
/// path 2 drives.
#[tokio::test]
async fn confirmed_absent_release_keeps_the_send_and_its_key() {
    use crate::engine::submit_lifecycle::{ReleasePersistence, WatchdogHost};

    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let tx_hash = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("submit ok")
        .hash();

    let released = WatchdogHost::release_awaiting_confirmation(&pending, &HashSet::from([tx_hash]))
        .await
        .expect("the ledger owner runs");
    assert_eq!(
        released,
        ReleasePersistence::Confirmed,
        "the F14 lock is released"
    );

    assert!(
        pending
            .signer
            .key
            .stored_tx_public_key(tx_hash)
            .await
            .is_some(),
        "the secret survives a local confirmed-absent verdict"
    );
    let guard = pending.ledger.state_copy();
    assert!(
        guard
            .ledger
            .sync_state
            .pending_tx_hashes
            .contains(&tx_hash.to_bytes()),
        "the send stays pending"
    );
    assert!(
        guard.ledger.spend_locks().is_empty(),
        "all derived F14 locks for the confirmed-absent tx are cleared"
    );
    guard
        .ledger
        .check_invariants()
        .expect("invariants hold after release");
}

/// Pin 1's refusal side: a terminal submit verdict is a definite,
/// provably-unrelayed refusal — the send leaves the pending set. Its key
/// stays in the key owner's file, which never drops a record (Rick,
/// 2026-12-29).
#[tokio::test]
async fn terminal_reject_retires_dispatch_persisted_record() {
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedTerminal {
        kind: TerminalErrorKind::DoubleSpend,
    }));
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("terminal reject");

    let txid = crate::engine::transaction_submitter::canonical_tx_id(&built.tx_bytes);
    assert!(
        pending
            .signer
            .key
            .stored_tx_public_key(txid)
            .await
            .is_some(),
        "the key written before the send stays"
    );
    let guard = pending.ledger.state_copy();
    assert!(
        guard.ledger.sync_state.pending_tx_hashes.is_empty(),
        "a daemon-refused build leaves no pending record"
    );
}

/// The §2.5 retryable arm takes the send out of the pending set the same
/// way — the next submit writes again at its own dispatch (possibly under
/// a new canonical txid after a re-anchor rebuild).
#[tokio::test]
async fn retryable_reject_retires_dispatch_persisted_record() {
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedRetryable {
        cause: RetryableRejectCause::StaleRoot,
    }));
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("retryable reject");

    let guard = pending.ledger.state_copy();
    assert!(
        guard.ledger.sync_state.pending_tx_hashes.is_empty(),
        "a provably-unrelayed build leaves no pending record"
    );
}

/// The crash-window shape pin 1's dispatch form exists for: an
/// ambiguous verdict (daemon timeout — the tx may or may not be
/// relayed) keeps the send pending, exactly as a crash between dispatch
/// and verdict would, and its secret is in the key owner's file: it must
/// outlive every state where the network might still mine the tx.
#[tokio::test]
async fn ambiguous_verdict_keeps_dispatch_persisted_record() {
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::Ambiguous {
        kind: AmbiguousErrorKind::DaemonTimeout,
    }));
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("ambiguous verdict");

    let txid = crate::engine::transaction_submitter::canonical_tx_id(&built.tx_bytes);
    assert!(
        pending
            .signer
            .key
            .stored_tx_public_key(txid)
            .await
            .is_some(),
        "the maybe-exposed tx keeps its secret"
    );
    let guard = pending.ledger.state_copy();
    assert_eq!(
        guard.ledger.sync_state.pending_tx_hashes.len(),
        1,
        "the maybe-exposed tx keeps its pending record"
    );
    guard
        .ledger
        .check_invariants()
        .expect("invariants hold across the ambiguity window");
}

/// F40 §2.5 case (a) — `AlreadyInChain { height }` with the confirming
/// block **above** the wallet's synced height (fixture synced = 20,
/// claimed = 25): the F14 awaiting-confirmation lock is placed exactly
/// as on the `Broadcast` arm (fund safety first — a no-lock
/// disposition would leave a selectable-input window an adversary who
/// slows the wallet's daemon's block delivery could steer it into).
/// Release is the ordinary §2.6 path 1: refresh reaches the confirming
/// block and `mark_spent` settles. No targeted re-scan is requested —
/// refresh has not yet passed the claimed height, so path 1 is
/// reachable.
///
/// The persisted baseline is the claimed height **clamped to the
/// wallet's synced height** (§2.5(a) as amended): the claim is
/// untrusted. An unread sight does not read the baseline, so the claim
/// cannot park the status probe. The clamp still keeps a height this
/// wallet has not reached out of the journal. The verdict still carries
/// the raw claim to the consumer — this pins that the two are read from
/// different places.
#[tokio::test]
async fn submit_already_in_chain_above_synced_clamps_the_lock_baseline() {
    let sink = Arc::new(AssertionSink::new());
    let (pending, _ledger, _tree_dir) =
        funded_pending_tx_with_sink(Arc::clone(&sink) as Arc<dyn DiagnosticSink>).await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let expected_hash = canonical_tx_id(&built.tx_bytes);
    pending.queue_submit_daemon_outcome(Ok(SubmitSuccess::AlreadyInChain {
        hash: expected_hash,
        height: 25, // > fixture synced height 20
    }));

    let outcome = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("AlreadyInChain resolves the submit successfully");
    assert_eq!(
        outcome,
        SubmitOutcome::AlreadyInChain {
            hash: expected_hash,
            height: 25,
        },
        "the daemon-claimed confirming height crosses the Engine surface \
         verbatim (untrusted display metadata, §7.2 — nothing re-derives it)"
    );
    assert_eq!(pending.outstanding(), 0, "reservation released");

    // The F14 lock is a view of the journal baseline (clamped claim);
    // `spent` stays refresh-written and takes precedence over the view.
    {
        let guard = pending.ledger.state_copy();
        let row = guard
            .ledger
            .send_journal
            .rows
            .get(&expected_hash.to_bytes())
            .expect("dispatch birthed the journal row; AlreadyInChain stamps its baseline");
        assert_eq!(
            row.lock_baseline,
            Some(20),
            "AlreadyInChain mirrors the clamped baseline into the journal (F40)"
        );
        let spend_locks = guard.ledger.spend_locks();
        let locked: Vec<_> = guard
            .ledger
            .ledger
            .transfers()
            .iter()
            .filter(|td| spend_locks.contains(td.global_output_index))
            .collect();
        assert!(
            !locked.is_empty(),
            "AlreadyInChain must arm the F14 lock (F40: no selectable window)"
        );
        for td in &locked {
            assert!(!td.spent, "spent stays refresh-authoritative");
            let lock = spend_locks
                .get(td.global_output_index)
                .expect("the filtered row is locked");
            assert_eq!(lock.tx_hash, expected_hash);
            assert_eq!(
                lock.accepted_at_height,
                shekyl_types::BlockHeight::from_raw(20),
                "the lock is baselined at a height the wallet has reached — \
                 the claimed 25 clamped to the synced 20"
            );
            assert_eq!(
                row.lock_baseline,
                Some(lock.accepted_at_height.to_raw()),
                "the derived lock carries exactly the journal baseline"
            );
            assert!(
                !crate::engine::test_support::spendable_at_far_tip(td, &spend_locks),
                "journal-locked output must be excluded from selection"
            );
        }
        guard
            .ledger
            .check_invariants()
            .expect("invariants hold after AlreadyInChain");
    }

    let events = sink.recorded_pending();
    assert!(
        events.iter().any(|e| matches!(
            e,
            PendingTxDiagnostic::SubmitSucceeded { tx_hash: h, .. } if *h == expected_hash
        )),
        "AlreadyInChain resolution emits SubmitSucceeded: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, PendingTxDiagnostic::TargetedRescanRequested { .. })),
        "above-synced claim routes to path-1 refresh release, never a re-scan: {events:?}"
    );
}

/// F40 §2.5 case (b) + the R1 pin — `AlreadyInChain { height }` with
/// the confirming block **at/below** the wallet's synced height
/// (fixture synced = 20, claimed = 15): refresh already passed that
/// height without observing the spend, so the §2.6 path-1 release is
/// unreachable by construction (the FOLLOWUPS stranded-lock wedge).
/// The disposition places the F14 lock anyway and requests a
/// **targeted re-scan** ([`PendingTxDiagnostic::TargetedRescanRequested`]);
/// per F40-R1 the request **never releases** — the lock stands after
/// the resolution, and release remains refresh- or
/// watchdog-authoritative only. (The R2 fruitless-re-scan breaker
/// lives with the re-scan executor, the 2c-2b driving actor.)
#[tokio::test]
async fn submit_already_in_chain_at_or_below_synced_requests_rescan_never_releases() {
    let sink = Arc::new(AssertionSink::new());
    let (pending, _ledger, _tree_dir) =
        funded_pending_tx_with_sink(Arc::clone(&sink) as Arc<dyn DiagnosticSink>).await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let expected_hash = canonical_tx_id(&built.tx_bytes);
    pending.queue_submit_daemon_outcome(Ok(SubmitSuccess::AlreadyInChain {
        hash: expected_hash,
        height: 15, // ≤ fixture synced height 20
    }));

    let outcome = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("AlreadyInChain resolves the submit successfully");
    assert_eq!(
        outcome,
        SubmitOutcome::AlreadyInChain {
            hash: expected_hash,
            height: 15,
        },
        "the below-synced claim surfaces on the Engine result exactly as the \
         above-synced one — the outcome reports, the release path routes (§2.5(b))"
    );
    assert_eq!(pending.outstanding(), 0, "reservation released");

    // R1 pin: the re-scan *request* releases nothing — the F14 lock
    // stands, baselined at the claimed height.
    {
        let guard = pending.ledger.state_copy();
        let spend_locks = guard.ledger.spend_locks();
        let locked: Vec<_> = guard
            .ledger
            .ledger
            .transfers()
            .iter()
            .filter(|td| spend_locks.contains(td.global_output_index))
            .collect();
        assert!(
            !locked.is_empty(),
            "F40-R1: requesting a re-scan must not release the F14 lock"
        );
        for td in &locked {
            assert!(!td.spent, "spent stays refresh-authoritative");
            let lock = spend_locks
                .get(td.global_output_index)
                .expect("the filtered row is locked");
            assert_eq!(lock.tx_hash, expected_hash);
            assert_eq!(
                lock.accepted_at_height,
                shekyl_types::BlockHeight::from_raw(15)
            );
        }
    }

    let events = sink.recorded_pending();
    assert!(
        events.iter().any(|e| matches!(
            e,
            PendingTxDiagnostic::TargetedRescanRequested {
                tx_hash: h,
                claimed_height: 15,
                ..
            } if *h == expected_hash
        )),
        "at/below-synced claim requests the targeted re-scan: {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            PendingTxDiagnostic::SubmitSucceeded { tx_hash: h, .. } if *h == expected_hash
        )),
        "AlreadyInChain resolution emits SubmitSucceeded: {events:?}"
    );
}

/// A pool-resident duplicate surfaces on the Engine submit result as
/// `SubmitOutcome::AlreadyInPool` while keeping the **same** §2.5
/// disposition as a fresh accept: reservation resolved, F14
/// awaiting-confirmation lock placed, `spent` refresh-authoritative.
/// The verdict informs; it never changes what the engine does.
///
/// Coverage boundary: the daemon→`BroadcastKind` mapping is pinned by
/// the `transaction_submitter` unit tests and the dedup e2e
/// (`daemon_dedups_identical_bytes_as_already_in_pool` shape); this
/// test pins the kind→outcome projection through the full submit path
/// and the disposition staying byte-identical to the accept arm.
#[tokio::test]
async fn submit_already_in_pool_surfaces_verdict_without_changing_disposition() {
    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let expected_hash = canonical_tx_id(&built.tx_bytes);
    pending.queue_submit_daemon_outcome(Ok(SubmitSuccess::Broadcast {
        hash: expected_hash,
        kind: BroadcastKind::AlreadyInPool,
    }));

    let outcome = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("a pool-resident duplicate resolves the submit successfully");
    assert_eq!(
        outcome,
        SubmitOutcome::AlreadyInPool {
            hash: expected_hash,
        },
        "the pool-resident verdict crosses the Engine surface distinctly"
    );
    assert_eq!(pending.outstanding(), 0, "reservation released");

    // Disposition parity with the fresh-accept arm: F14 lock placed,
    // `spent` untouched — the kind rode through as data, not dispatch.
    {
        let guard = pending.ledger.state_copy();
        let spend_locks = guard.ledger.spend_locks();
        let locked: Vec<_> = guard
            .ledger
            .ledger
            .transfers()
            .iter()
            .filter(|td| spend_locks.contains(td.global_output_index))
            .collect();
        assert!(
            !locked.is_empty(),
            "AlreadyInPool must arm the F14 lock exactly as a fresh accept"
        );
        for td in &locked {
            assert!(!td.spent, "spent stays refresh-authoritative");
            let lock = spend_locks
                .get(td.global_output_index)
                .expect("the filtered row is locked");
            assert_eq!(lock.tx_hash, expected_hash);
            assert!(
                !crate::engine::test_support::spendable_at_far_tip(td, &spend_locks),
                "journal-locked output must be excluded from selection"
            );
        }
    }
}

/// The lie-high damage cap (§7.2 rider row `AlreadyInChain.height`).
/// A fresh projection is unread, and an unread sight is asked on the
/// next chain advance whatever baseline was stored. A daemon claiming
/// `u64::MAX` therefore cannot park the status probe. The stored
/// baseline is still the wallet's synced height: the journal does not
/// keep a height this wallet has not reached. An in-chain sight counts
/// the proof-life ceiling from the baseline a probe records, and a
/// baseline of `u64::MAX` on that sight would wait forever.
#[tokio::test]
async fn submit_already_in_chain_absurd_height_leaves_the_watchdog_horizon_reachable() {
    use crate::engine::submit_watchdog::{
        escape_ladder_step, held_submits, HeldSubmit, WatchdogConfig, WatchdogStep,
    };
    use crate::engine::traits::DaemonHealth;

    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let expected_hash = canonical_tx_id(&built.tx_bytes);
    pending.queue_submit_daemon_outcome(Ok(SubmitSuccess::AlreadyInChain {
        hash: expected_hash,
        height: u64::MAX,
    }));

    let outcome = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("AlreadyInChain resolves the submit successfully");
    assert_eq!(
        outcome,
        SubmitOutcome::AlreadyInChain {
            hash: expected_hash,
            height: u64::MAX,
        },
        "the raw claim still crosses the Engine surface — clamping is a \
         lock-baseline decision, not a rewrite of what the daemon said"
    );

    let held = {
        let guard = pending.ledger.state_copy();
        held_submits(&guard.ledger)
    };
    let held = held.first().expect("the F14 lock is placed (F40)");
    assert_eq!(
        *held,
        HeldSubmit {
            baseline_height: 20,
            ..*held
        }
    );

    // An unread sight is asked at the wallet's height and at the
    // unclamped claim. The height cannot park the ladder.
    let config = WatchdogConfig::production();
    let healthy = DaemonHealth {
        p2p: crate::engine::traits::daemon::DaemonP2p::Running { has_peers: true },
        count: shekyl_types::ChainCount::from_raw(20),
        synchronized: true,
        top_hash: shekyl_types::BlockHash::from_bytes([0x11; 32]),
    };
    assert_eq!(
        escape_ladder_step(held, 20, healthy, config),
        WatchdogStep::ProbeResubmitSameBytes
    );
    let unclamped = HeldSubmit {
        baseline_height: u64::MAX,
        ..*held
    };
    assert_eq!(
        escape_ladder_step(&unclamped, 20, healthy, config),
        WatchdogStep::ProbeResubmitSameBytes,
        "an unread sight is asked whatever baseline a height claim wrote"
    );
}

/// Finding-verified gap: every other outcome assertion drives the
/// **test-injected** dispatch arm, so the production arm — the one a
/// real daemon reply takes — could project a different variant and the
/// suite would stay green. Drive the production arm (nothing queued, the
/// scripted submitter answers instead) and assert the *variant*, not
/// just the hash.
#[tokio::test]
async fn production_submit_dispatch_projects_the_daemon_verdict() {
    // One wallet per verdict: a submit places the F14 lock on the funded
    // outputs, so a second build in the same fixture has nothing to spend.
    async fn submit_via_production_dispatch(
        reply: impl FnOnce(shekyl_types::TxHash) -> Option<SubmitSuccess>,
    ) -> (shekyl_types::TxHash, SubmitOutcome) {
        let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
        let built = pending
            .build(standard_request(7_000))
            .await
            .expect("build ok");
        let hash = canonical_tx_id(&built.tx_bytes);
        if let Some(success) = reply(hash) {
            pending.submitter.script(success);
        }
        // Nothing queued via `queue_submit_daemon_outcome`, so `submit_async`
        // takes the production branch and the scripted submitter answers.
        let outcome = pending
            .submit(built.id, built.content_gen)
            .await
            .expect("submit resolves successfully");
        (hash, outcome.outcome)
    }

    let (hash, outcome) = submit_via_production_dispatch(|hash| {
        Some(SubmitSuccess::Broadcast {
            hash,
            kind: BroadcastKind::AlreadyInPool,
        })
    })
    .await;
    assert_eq!(
        outcome,
        SubmitOutcome::AlreadyInPool { hash },
        "the production dispatch must project the pool-resident kind, not \
         flatten it to a fresh accept"
    );

    let (hash, outcome) = submit_via_production_dispatch(|hash| {
        Some(SubmitSuccess::AlreadyInChain { hash, height: 25 })
    })
    .await;
    assert_eq!(
        outcome,
        SubmitOutcome::AlreadyInChain { hash, height: 25 },
        "the production dispatch must carry the claimed height"
    );

    let (hash, outcome) = submit_via_production_dispatch(|_| None).await;
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted { hash },
        "and an unscripted (default) reply still projects a fresh accept"
    );
}

/// [`LocalSigner`] with a hook that fires *inside* `sign_transfer`.
///
/// That is the one suspension point between build's pre-sign fold and
/// its commit boundary, so it is where a test can reproduce a refresh
/// merge landing in the window that only the commit-boundary re-check
/// (`inputs_unspent_of`, asked by `commit_built`)
/// still covers — the fold's `gindex` guard has already run and passed.
struct HookedSigner {
    inner: LocalSigner,
    before_sign: Box<dyn Fn() + Send + Sync>,
}

impl crate::engine::signer::Signer for HookedSigner {
    type Error = <LocalSigner as crate::engine::signer::Signer>::Error;

    async fn sign_transfer(
        &self,
        context: crate::engine::signer::TransferSigningContext,
    ) -> Result<crate::engine::signer::SignedTransfer, Self::Error> {
        (self.before_sign)();
        self.inner.sign_transfer(context).await
    }

    async fn store_tx_key(
        &self,
        txid: crate::engine::pending::TxHash,
        key: shekyl_crypto_pq::tx_key::StoredTxKey,
    ) -> Result<(), crate::engine::TxKeyNotStored> {
        self.inner.store_tx_key(txid, key).await
    }
}

/// Mark every ledger transfer spent — the effect a refresh merge has
/// when it observes a co-spend of the wallet's outputs from another
/// copy of the seed.
fn mark_all_transfers_spent(ledger: &LedgerHandle) {
    ledger.with_ledger_block(|ledger_block| {
        for index in 0..ledger_block.transfer_count() {
            if let Some(td) = ledger_block.transfer_mut(index) {
                td.spent = true;
            }
        }
    });
}

/// Build's commit boundary is its lock₂: selection happened before the
/// lock-free prover window, and `refresh` merges scan results under a
/// *shared* engine borrow, so no embedder lock keeps that merge out of
/// the window. A co-spend observed while the signer runs must refuse the
/// build — the signed transaction is already dead, and handing back a
/// `PendingTx` would spend the user's confirmation on bytes the daemon
/// is certain to reject as a double spend.
///
/// The mutation is injected *after* the pre-sign fold, so the fold's
/// `gindex` guard has already passed: only the commit-boundary
/// re-validation can catch this, which is what the test is for.
#[tokio::test]
async fn build_refuses_when_a_selected_input_is_spent_during_signing() {
    let (ledger, _dir, tree) = funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let hook_ledger = Arc::clone(&ledger);
    let pending = LocalPendingTx::new(
        Arc::new(HookedSigner {
            inner: LocalSigner::new(test_signer_handle()),
            before_sign: Box::new(move || mark_all_transfers_spent(&hook_ledger)),
        }),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        test_submitter(),
        (*ledger).clone(),
        &ledger.snapshot_now(),
        Some(tree),
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        Network::Mainnet,
    );

    let err = pending
        .build(standard_request(7_000))
        .await
        .expect_err("a build whose inputs were spent under it must refuse");
    assert!(
        matches!(
            err,
            SendError::BuildInvariant {
                reason: "a selected input was spent elsewhere during assembly"
            }
        ),
        "expected the commit-boundary spent refusal, got {err:?}"
    );
    assert_eq!(
        pending.outstanding(),
        0,
        "the refused build must release its reservation, not strand the \
         output locks"
    );
}

/// Negative control for the test above: the same fixture with an inert
/// hook builds successfully. Without this, a commit-boundary re-check
/// that refused unconditionally — or a `HookedSigner` that broke signing
/// outright — would still satisfy the refusal assertion.
#[tokio::test]
async fn build_commits_when_nothing_changes_under_the_signer() {
    let (ledger, _dir, tree) = funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = LocalPendingTx::new(
        Arc::new(HookedSigner {
            inner: LocalSigner::new(test_signer_handle()),
            before_sign: Box::new(|| {}),
        }),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        test_submitter(),
        (*ledger).clone(),
        &ledger.snapshot_now(),
        Some(tree),
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        Network::Mainnet,
    );

    pending
        .build(standard_request(7_000))
        .await
        .expect("an undisturbed build commits");
    assert_eq!(pending.outstanding(), 1, "the reservation is consumer-held");
}

/// Fee-snapshot source that parks inside `fetch` until gate permits
/// arrive — a controllable, deterministic suspension point *inside* the
/// build body for the build-permit serialization pin. `entered` counts
/// how many builds reached the body.
#[derive(Clone)]
struct GatedFeeSnapshotSource {
    entered: Arc<std::sync::atomic::AtomicUsize>,
    gate: Arc<tokio::sync::Semaphore>,
}

impl FeeSnapshotSource for GatedFeeSnapshotSource {
    async fn fetch(
        &self,
    ) -> Result<
        crate::engine::fee_policy::ValidatedFeeEstimates,
        crate::engine::error::FeeEstimatorError,
    > {
        self.entered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.gate
            .acquire()
            .await
            .expect("test gate semaphore is never closed")
            .forget();
        crate::engine::fee_policy::ValidatedFeeEstimates::try_new(test_fee_estimates())
    }
}

/// W-B step 1: concurrent `build` calls serialize on the engine-owned
/// build permit. The second build must not enter the build body (its
/// fee-snapshot fetch) while the first is parked inside the body —
/// without the permit, `build` takes `&self` and two callers interleave
/// freely the moment the embedder stops holding an exclusive Engine
/// borrow, emitting the correlated `AssembleTx` burst the permit
/// exists to forbid (the observable wallet-rpc's read-lock relaxation
/// must not create).
///
/// Deterministic by construction: build B is driven with a noop-waker
/// poll loop, never a sleep — with the permit it parks at the acquire
/// before the body; without it the entered-counter reaches 2 on B's
/// first poll.
#[tokio::test]
async fn concurrent_builds_serialize_on_the_build_permit() {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Two inputs, each funding one build's amount and its fee on the fee
    // lattice with room to spare: the second input is the smaller one and
    // its build pays 7 000 plus a fee rounded up to the next 1 000.
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 40_000)], 1, 20).await;
    let entered = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let pending = Arc::new(test_pending_tx_with_tree_and_fee_source(
        Arc::clone(&ledger),
        tree,
        GatedFeeSnapshotSource {
            entered: Arc::clone(&entered),
            gate: Arc::clone(&gate),
        },
    ));

    // Build A: spawned, holds the build permit, parks inside `fetch`.
    let a = tokio::spawn({
        let pending = Arc::clone(&pending);
        async move { pending.build(standard_request(7_000)).await }
    });
    while entered.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    // Build B: driven manually with a noop waker. It must stay pending
    // at the permit acquire and never reach the build body.
    let mut b = std::pin::pin!(pending.build(standard_request(7_000)));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for _ in 0..16 {
        assert!(
            b.as_mut().poll(&mut cx).is_pending(),
            "build B must not complete while A holds the build permit"
        );
    }
    assert_eq!(
        entered.load(Ordering::SeqCst),
        1,
        "build B entered the build body while build A held the permit"
    );

    // Release the gate for both fetches: A completes and drops the
    // permit, then B acquires it, runs, and completes. Both reserve
    // disjoint inputs (P6 output locks, untouched by the permit).
    gate.add_permits(2);
    let built_a = a
        .await
        .expect("build A task joins")
        .expect("build A succeeds");
    let built_b = b.await.expect("build B succeeds after the permit frees");
    assert_ne!(built_a.id, built_b.id, "two distinct reservations");
    assert_eq!(pending.outstanding(), 2);
}

/// PR-SJ-1: dispatch writes the send-journal row in the same guard as
/// the retention record — realized fee from the wire bytes (R-4),
/// recipients as requested, the carried input set with wipe-stable
/// gindexes, change as the exact remainder, and (after the accept
/// verdict) the `lock_baseline` the derived F14 lock reads its baseline
/// from (spot-checked here end to end).
#[tokio::test]
async fn dispatch_writes_the_send_journal_row() {
    use crate::engine::transaction_submitter::wire_fee;

    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let expected_fee = wire_fee(&built.tx_bytes);
    let outcome = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("submit ok");
    let txid = outcome.hash();

    let guard = pending.ledger.state_copy();
    let row = guard
        .ledger
        .send_journal
        .rows
        .get(&txid.to_bytes())
        .expect("dispatch writes the journal row keyed by canonical txid");
    assert_eq!(
        row.fee, expected_fee,
        "realized wire fee, never an estimate"
    );
    assert_eq!(row.recipients.len(), 1);
    assert_eq!(row.recipients[0].amount, 7_000);
    assert!(!row.inputs.is_empty(), "the carried input set is recorded");
    let input_total: u64 = row.inputs.iter().map(|i| i.amount).sum();
    assert_eq!(
        row.change_amount,
        input_total - 7_000 - expected_fee,
        "change is the exact remainder"
    );
    assert_eq!(row.state, shekyl_engine_state::SendState::Dispatched);

    // Derived-view spot check: the accept armed the journal baseline
    // and the derived lock map carries the row's inputs under it.
    let spend_locks = guard.ledger.spend_locks();
    let lock = spend_locks
        .get(shekyl_types::GlobalOutputIndex::from_raw(
            row.inputs[0].gindex,
        ))
        .expect("accept armed the journal-derived F14 lock over the carried input");
    assert_eq!(row.lock_baseline, Some(lock.accepted_at_height.to_raw()));
    assert_eq!(lock.tx_hash, txid);
    guard
        .ledger
        .check_invariants()
        .expect("invariants hold after dispatch+accept");
}

/// PR-SJ-1: a terminal refusal keeps the row as failed-send history
/// (SJ-DQ-3, rule 82) while the send leaves the pending set; a retryable
/// refusal removes the row entirely — the dispatch is undone and the
/// row is re-born at the next dispatch.
#[tokio::test]
async fn terminal_keeps_the_journal_row_retryable_removes_it() {
    // Terminal: row survives in TerminalRejected.
    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let txid = canonical_tx_id(&built.tx_bytes);
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedTerminal {
        kind: TerminalErrorKind::FeeTooLow,
    }));
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("terminal refusal");
    {
        let guard = pending.ledger.state_copy();
        let row = &guard.ledger.send_journal.rows[&txid.to_bytes()];
        assert_eq!(
            row.state,
            shekyl_engine_state::SendState::TerminalRejected,
            "failed-send history survives the refusal"
        );
        assert!(
            !guard
                .ledger
                .sync_state
                .pending_tx_hashes
                .contains(&txid.to_bytes()),
            "the send left the pending set"
        );
    }

    // Retryable: row removed with the pending mark.
    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let txid = canonical_tx_id(&built.tx_bytes);
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedRetryable {
        cause: RetryableRejectCause::StaleRoot,
    }));
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("retryable refusal");
    let guard = pending.ledger.state_copy();
    assert!(
        !guard
            .ledger
            .send_journal
            .rows
            .contains_key(&txid.to_bytes()),
        "a retryable refusal undoes the dispatch: the row is removed"
    );
}

/// PR 2c-1 — the real-tree closing milestone for archival bond-post
/// construction (`ARCHIVAL_BOND_CONSTRUCTION.md` §3; `FOLLOWUPS.md`).
///
/// PR 2a (`local_keys::join_market_bond_post_signs_and_verifies_through_prover`)
/// proved the construct → prove → verify composition over a **synthetic**
/// single-leaf-chunk tree. This test re-runs the same composition over a
/// **real** curve tree: the funding output is a drained leaf of the
/// consistent `funded_ledger_and_tree` fixture, and its membership path is
/// assembled by the production `CurveTreeClient::assemble_paths` (CT-5c) — the
/// same path the real-tree transfer KAT
/// (`build_then_submit_places_awaiting_confirmation_lock`) drives. The bond's `bond_credit`
/// rides as the single-sourced output-side cleartext term through
/// `tx_builder::sign_transaction_with_terms`, the credit-term threading the
/// 2a docstring deferred to this milestone.
///
/// # Why drive the prover directly, not the engine `build`
///
/// Per `ARCHIVAL_BOND_CONSTRUCTION.md` Q3, a bond post does **not** go
/// through the transfer signer (`TxRequest` / `sign_tx`); the StakeEngine
/// constructs it on a parallel path. That production sign path lands with its
/// StakeEngine caller in PR 2c-2 — adding an inert credit-term entry point to
/// the transfer bridge here would be dead code on a path bonds never take
/// (rules 15/21). This KAT assembles the real path from the fixture's tree
/// and calls `sign_transaction_with_terms` directly, exactly as 2c-2's
/// StakeEngine path will, proving the cryptographic composition over a real
/// root independent of the orchestration wiring.
///
/// # What is real here that was synthetic in 2a
///
/// The tree root, the depth, and the `c1`/`c2` branch layers come from the
/// real `assemble_paths` over a depth-2 fixture (two drained leaves), so the
/// FCMP++ membership proof traverses genuine branch chunks rather than a
/// single synthetic leaf chunk. Everything else (the prover, BP+, FCMP++
/// verify, the two retention verify entrypoints, the cofactor recovery for
/// the CT balance) is identical to 2a.
///
/// # Commitment encoding
///
/// `SignedProofs.pseudo_outs` are the prime-order FCMP++ `C_tilde` points;
/// `SignedProofs.commitments` are the real prime-order `C = mask*G +
/// amount*H` (the form `sign.rs` emits and consensus stores in
/// `outPk[i].mask`). The CT balance equation is defined over prime-order
/// `C`, so the prover-emitted commitments feed the balance check directly
/// (see 2a's docstring for the full rationale).
///
/// # Accept *and* reject
///
/// Mirrors 2a: the verify side must reject a wrong `bond_credit`, a tampered
/// commitment, and a replayed post. A round-trip that only asserts "valid
/// accepts" can pass against a verify that accepts everything. (The bond vin
/// carries no on-chain signature of its own — P's authorization rides the
/// surface-A `pqc_auths` slot, tested there; SA-2b, SIGNATURE_ALIGNMENT.md §2.2.)
#[tokio::test]
async fn join_market_bond_post_verifies_over_real_tree() {
    use shekyl_archival_retention::{
        verify_bond_post_ct_balance, verify_join_market_bond_post, BondCtBalanceError,
        BondPostError, BondTerm,
    };
    use shekyl_bulletproofs::{verify_batch, BatchEntry, Bulletproof};
    use shekyl_curve_io::CompressedPoint;
    use shekyl_units::{AtomicUnits, NonZeroAtomicUnits};

    // Shared real-tree setup: assemble the real depth-2 membership path and
    // sign the bond post (`bond_credit` as the sole cleartext term). The
    // construct→prove half over genuine branch layers happens here.
    let RealTreeBondProofs {
        signed,
        outputs,
        built,
        fee,
        floor,
        ..
    } = real_tree_bond_post_proofs().await;

    // ── Verify 1/3: vin semantics, record does not yet exist ─────────
    //
    // The vin carries no on-chain signature of its own: P's authorization
    // rides the transaction-level `pqc_auths` slot (surface A) over the
    // whole-tx payload hash — exercised in the daemon submit battery
    // (`shekyl-daemon-rpc/tests/submit_verifier.rs`:
    // `bond_slot_tampered_signature_is_rejected`,
    // `bond_spend_pk_swap_after_signing_is_rejected`), not here
    // (SA-2b; SIGNATURE_ALIGNMENT.md §2.2).
    verify_join_market_bond_post(built.vin(), false)
        .expect("verify accepts a fresh JoinMarket post");

    // ── Verify 2/3: BP+ over the un-cofactored change commitment ─────
    let bp_commitments: Vec<CompressedPoint> = outputs
        .iter()
        .map(|out| {
            let c = out.commitment_mask.opening(out.amount.to_raw());
            CompressedPoint::from(c.calculate().compress().to_bytes())
        })
        .collect();
    let bp = Bulletproof::read_plus(&mut signed.bulletproof_plus.as_slice())
        .expect("bulletproof_plus deserializes");
    assert!(
        verify_batch(&[BatchEntry {
            proof: &bp,
            commitments: &bp_commitments,
        }]),
        "BP+ verifier must accept the bond-post range proof"
    );

    // ── Verify 3/3 (FCMP++ membership over the REAL root) is deferred ─
    // The construct→prove half already ran in the shared setup:
    // `sign_transaction_with_terms` assembled and proved over genuine
    // depth-2 branch layers from the production `CurveTreeClient`. The
    // verify half — `shekyl_fcmp::proof::verify` *accepting* a proof over a
    // real multi-layer assembled path — is the live sibling
    // `join_market_bond_post_fcmp_verify_over_real_tree` (CT-5 closed in #162:
    // the partial-branch-chunk bug was fixed by zero-padding branch chunks to
    // circuit width, so that test now runs as a normal `#[tokio::test]`).

    // ── CT balance over PROVER-emitted commitments (real prime-order C) ─
    let pseudo_outs_flat: Vec<u8> = signed.pseudo_outs.iter().flatten().copied().collect();
    let out_masks_flat: Vec<u8> = signed.commitments.iter().flatten().copied().collect();
    verify_bond_post_ct_balance(
        &pseudo_outs_flat,
        &out_masks_flat,
        fee,
        BondTerm::Credit(
            NonZeroAtomicUnits::new(AtomicUnits::from_raw(floor)).expect("bond floor is non-zero"),
        ),
    )
    .expect("bond-post CT balance closes over the real-tree prover output");

    // ── Reject 1: a wrong bond_credit must not balance ───────────────
    assert_eq!(
        verify_bond_post_ct_balance(
            &pseudo_outs_flat,
            &out_masks_flat,
            fee,
            BondTerm::Credit(
                NonZeroAtomicUnits::new(AtomicUnits::from_raw(floor - 1))
                    .expect("bond floor is non-zero")
            ),
        ),
        Err(BondCtBalanceError::SumMismatch),
        "a bond_credit other than the funded floor must break the balance"
    );

    // ── Reject 2: a tampered output commitment is rejected ───────────
    let mut tampered = out_masks_flat.clone();
    tampered[0] ^= 0x01;
    assert!(
        verify_bond_post_ct_balance(
            &pseudo_outs_flat,
            &tampered,
            fee,
            BondTerm::Credit(
                NonZeroAtomicUnits::new(AtomicUnits::from_raw(floor))
                    .expect("bond floor is non-zero")
            ),
        )
        .is_err(),
        "a tampered commitment must not satisfy the balance"
    );

    // ── Reject 3: a replayed post (record already exists) is rejected ─
    assert_eq!(
        verify_join_market_bond_post(built.vin(), true),
        Err(BondPostError::RecordExists),
        "verify must reject a post whose P_canonical_id already has a record"
    );
}

/// Single-sourced setup for the PR 2c-1 real-tree bond-post KATs: build a
/// consistent ledger+tree (depth 2: two drained leaves), assemble the real
/// membership path for the funding leaf via the production
/// `CurveTreeClient`, and sign the bond post with `bond_credit` as the sole
/// output-side cleartext term. The construct→prove half over genuine branch
/// layers happens here; both the active composition KAT and the `#[ignore]`d
/// FCMP++-verify KAT consume the result so the intricate setup is not
/// duplicated.
struct RealTreeBondProofs {
    signed: shekyl_tx_builder::types::SignedProofs,
    tree_ctx: shekyl_tx_builder::TreeContext,
    outputs: Vec<shekyl_tx_builder::types::OutputInfo>,
    built: shekyl_archival_bond_builder::JoinMarketVin,
    output_key: [u8; 32],
    /// The backing output's canonical hybrid PQC public key (the verifier's
    /// input under `PL-D3`).
    pqc_public_key: Vec<u8>,
    spend_key_x: [u8; 32],
    fee: u64,
    floor: u64,
}

async fn real_tree_bond_post_proofs() -> RealTreeBondProofs {
    use shekyl_archival_bond_builder::{build_join_market_vin, verify_credit_funding};
    use shekyl_archival_retention::{bond_floor, HoldingsDescriptor, HoldingsKind, ShardSet};
    use shekyl_crypto_pq::account::MASTER_SEED_BYTES;
    use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_exit_keys};
    use shekyl_crypto_pq::kem::HybridCiphertext;
    use shekyl_crypto_pq::output::construct_output;
    use shekyl_tx_builder::types::OutputInfo;
    use shekyl_tx_builder::{sign_transaction_with_terms, SpendInput, TreeContext};

    // ── Bond persona `P` + holdings → bond floor ─────────────────────
    let p_keys = derive_archival_p_keys(
        &[0x33u8; MASTER_SEED_BYTES],
        &derive_exit_keys(&[0x33u8; MASTER_SEED_BYTES], Network::Mainnet, 0)
            .expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(
            &[0x33u8; MASTER_SEED_BYTES],
            Network::Mainnet,
            0,
        ),
    )
    .expect("derive archival P keys");
    let holdings = HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(vec![7, 42]).unwrap(),
    };
    let floor = bond_floor(&holdings, shekyl_archival_retention::archival_params());
    assert!(
        floor > 0,
        "bond floor must be positive for fixture holdings"
    );

    let fee: u64 = 1_000;
    // Funding covers the change output, the fee, and the bond credit.
    let input_amount: u64 = floor + fee + 1_000_000;
    let prefix_hash = shekyl_types::PrefixHash::from_bytes([0xC3u8; 32]);

    // ── A real, consistent ledger+tree (depth 2: two drained leaves) ─
    // The bond spends gindex 0 (the first leaf); the second leaf makes the
    // tree depth 2 so the assembled path carries genuine branch layers,
    // matching the real-tree transfer KAT's fixture shape.
    let spend_seed = 1u8;
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(spend_seed, input_amount), (2, 25_000)], 1, 20).await;

    // ── Reconstruct funding output identity + derive spend bundle ────
    // Mirrors `funded_ledger_and_tree`'s leaf construction so (`O`, `C`,
    // `h_pqc`) equal the ingested leaf, and `populate_ledger`'s bundle
    // derivation so the spend secrets match the on-chain output.
    let blob = test_account_blob();
    let output_index = u64::from(spend_seed);
    let constructed = construct_output(
        shekyl_crypto_pq::TxKey::seeded(TEST_OUTPUT_TX_KEY)
            .output_positions(usize::try_from(output_index).unwrap() + 1)
            .at(output_index)
            .unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &test_recipient_spend_pk(),
            &blob.x25519_pk,
            &blob.ml_kem_ek,
            test_account_blob().claim_anchor(),
        ),
        input_amount,
    )
    .expect("construct funding output");
    let ciphertext = HybridCiphertext {
        x25519: constructed.kem_ciphertext_x25519,
        ml_kem: constructed.kem_ciphertext_ml_kem.clone(),
    };
    let local = LocalKeys::from_test_seed(PENDING_TX_TEST_RAW_SEED);
    let bundle = local
        .signer_secrets()
        .source_secrets_bundle(&ciphertext, output_index)
        .expect("derive spend secrets for funding output");

    // ── Reference selection — mirror the engine `build` path ─────────
    let synced = ledger
        .with_ledger_block(|block| block.height())
        .expect("the wallet has scanned");
    let rh = select_reference_height(synced).expect("reference height resolves");
    let (curve_tree_root, ref_depth) = tree
        .reference_root_and_depth(rh)
        .await
        .expect("reference root+depth");
    let block_hash = ledger
        .with_ledger_block(move |ledger| ledger.block_hash_at(rh).copied())
        .expect("reference block hash present");
    let reference = ReferenceBlock {
        height: rh,
        curve_tree_root: CurveTreeRoot::from_bytes(curve_tree_root),
        block_hash,
    };

    // ── Assemble the REAL membership path for the funding output ─────
    let paths = tree
        .assemble_tx(
            reference,
            vec![AssembleInput {
                gindex: Gindex::from_raw(0),
                output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(constructed.output_key),
                commitment: shekyl_curve_tree::CommitmentBytes::from_bytes(constructed.commitment),
            }],
        )
        .await
        .expect("real assemble_paths resolves the funding leaf");
    let tree = paths.tree();
    let (_, path) = paths
        .paths()
        .next()
        .expect("assemble_tx returns one path per AssembleInput");
    assert_eq!(
        tree.tree_depth, ref_depth,
        "assembled path depth agrees with the depth resolved from the same reference block"
    );
    assert_eq!(
        tree.tree_depth, 2,
        "the two-leaf consistent fixture yields a real depth-2 tree"
    );
    assert!(
        !path.wide().c1.is_empty() || !path.wide().c2.is_empty(),
        "a real depth-2 path carries genuine branch layers, not a synthetic leaf chunk"
    );

    let tree_ctx = TreeContext {
        reference_block: tree.reference_block,
        tree_root: tree.tree_root,
        tree_depth: tree.tree_depth,
    };

    let inputs = vec![SpendInput {
        output_key: constructed.output_key,
        commitment: constructed.commitment,
        amount: AtomicUnits::from_raw(input_amount),
        spend_key_x: *bundle.spend_key_x,
        spend_key_y: *bundle.spend_key_y,
        commitment_mask: *bundle.commitment_mask,
        combined_ss: bundle.combined_ss.to_vec(),
        output_index,
        path: path.wide().clone(),
    }];

    // ── Build the bond vin + the two change outputs ──────────────────
    let built = build_join_market_vin(
        p_keys.bond_post_keys(),
        holdings.clone(),
        [0xEE; 32],
        p_keys
            .custody
            .exit_outputs_hash()
            .expect("the custody keys hash their release"),
    )
    .expect("build JoinMarket vin");
    assert_eq!(built.vin().bond_credit, floor);
    assert_eq!(built.vin().bond_debit, 0);

    let change: u64 = input_amount - fee - floor;
    assert!(
        change >= 2,
        "fixture invariant violated: change ({change}) must pay two nonzero outputs"
    );
    // Split as production's bond post splits it (`[change_lo, change_hi]`;
    // CEN-I1 admits no fewer than two outputs). Offset the change indices so
    // (combined_ss, output_index) never collides with the input (a collision
    // zeroes the FCMP++ rerandomization scalar).
    let change_lo = change / 2;
    let change_output_index: u64 = output_index + 100;
    let outputs: Vec<OutputInfo> = [change_lo, change - change_lo]
        .into_iter()
        .zip(change_output_index..)
        .map(|(amount, index)| {
            let change_out = construct_output(
                shekyl_crypto_pq::TxKey::seeded(TEST_OUTPUT_TX_KEY)
                    .output_positions(usize::try_from(index).unwrap() + 1)
                    .at(index)
                    .unwrap(),
                shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                    &test_recipient_spend_pk(),
                    &blob.x25519_pk,
                    &blob.ml_kem_ek,
                    test_account_blob().claim_anchor(),
                ),
                amount,
            )
            .expect("construct change output");
            OutputInfo {
                dest_key: change_out.output_key,
                amount: AtomicUnits::from_raw(amount),
                commitment_mask: change_out.commitment_mask(),
                enc_amount: change_out.enc_amount_wire(),
                enc_label: change_out.enc_label_wire(),
            }
        })
        .collect();

    // Amount-level credit-funding rule (§7.3): funding == change + fee + credit.
    verify_credit_funding(
        AtomicUnits::from_raw(input_amount),
        AtomicUnits::from_raw(change),
        AtomicUnits::from_raw(fee),
        &built,
    )
    .expect("credit funding rule holds before proving");

    // ── Prove over the REAL tree: bond_credit is the sole cleartext term ─
    let credit_term = built.credit_term();
    let signed = sign_transaction_with_terms(
        &shekyl_network::HARNESS_NETWORK_ID,
        prefix_hash,
        &inputs,
        &outputs,
        AtomicUnits::from_raw(fee),
        &[],
        &[credit_term],
        &tree_ctx,
    )
    .expect("sign_transaction_with_terms succeeds over the real tree");

    RealTreeBondProofs {
        signed,
        tree_ctx,
        outputs,
        built,
        output_key: constructed.output_key,
        // The canonical hybrid key the spend reveals (not the ML-DSA-only
        // `OutputData::pqc_public_key`).
        pqc_public_key: shekyl_crypto_pq::derivation::derive_pqc_public_key(
            &bundle.combined_ss[..64].try_into().expect("64 bytes"),
            output_index,
        )
        .expect("derive hybrid pk"),
        spend_key_x: *bundle.spend_key_x,
        fee,
        floor,
    }
}

/// `shekyl_fcmp::proof::verify` *accepts* a membership proof built over a
/// **real multi-layer** assembled path — the CT-5 real-tree prove↔verify
/// roundtrip, closing PR 2c-1's deferred half and 2a's milestone.
///
/// This was the first test to verify a real multi-layer path (2a and the FFI
/// round-trip only verify a depth-1 synthetic single-leaf root). It surfaced
/// the partial-branch-chunk bug: `shekyl-curve-tree::assemble` emits narrow
/// chunks for incomplete tree nodes, but the FCMP membership circuit needs the
/// full chunk width, so verify returned `Err(BatchVerificationFailed)`. Fixed
/// by zero-padding branch chunks to width in `shekyl_fcmp::proof::prove` (zero
/// scalars vanish in the layer hash, so the consensus root is unchanged).
#[tokio::test]
async fn join_market_bond_post_fcmp_verify_over_real_tree() {
    use shekyl_fcmp::proof::{verify, KeyImage, ShekylFcmpProof};
    use shekyl_fcmp::PqcKeyScalar;

    use curve25519_dalek::scalar::Scalar;

    let RealTreeBondProofs {
        signed,
        tree_ctx,
        output_key,
        pqc_public_key,
        spend_key_x,
        ..
    } = real_tree_bond_post_proofs().await;

    // Key image L = x · Hp(O); the FCMP++ verifier checks the SAL proof
    // binds this exact image (depth-independent — identical to the 2a path).
    let i_point = shekyl_curve_generators::biased_hash_to_point(output_key);
    let x_scalar = Scalar::from_canonical_bytes(spend_key_x).expect("spend_key_x canonical");
    let key_images = vec![KeyImage::from_canonical_bytes(
        (i_point * x_scalar).compress().to_bytes(),
    )];
    let pqc_pk_hashes = vec![PqcKeyScalar::from_pqc_public_key(&pqc_public_key)];
    let proof = ShekylFcmpProof {
        data: signed.fcmp_proof.clone(),
        num_inputs: 1,
        tree_depth: tree_ctx.tree_depth,
    };
    let fcmp_result = verify(
        &proof,
        &key_images,
        &signed.pseudo_outs,
        &pqc_pk_hashes,
        &tree_ctx.tree_root,
        tree_ctx.tree_depth,
        // The message the proof was made over (the signing envelope §2.2).
        signed.tx_signable,
    );
    assert!(
        matches!(fcmp_result, Ok(true)),
        "FCMP++ verifier must accept the bond-post proof over the real root: {fcmp_result:?}"
    );
}

#[tokio::test]
async fn discard_releases_output_locks() {
    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;

    let first = pending
        .build(standard_request(7_000))
        .await
        .expect("first build");
    pending
        .discard(first.id, DiscardReason::ConsumerExplicit)
        .expect("discard ok");
    assert_eq!(pending.outstanding(), 0);

    let second = pending
        .build(standard_request(7_000))
        .await
        .expect("second build reuses released output");
    assert_eq!(second.id.raw(), 1);
}

#[tokio::test]
async fn discard_blocked_while_in_flight() {
    let (pending, _ledger, _tree_dir) = funded_pending_tx_one().await;

    let built = pending
        .build(standard_request(1_000))
        .await
        .expect("build ok");

    // Force in_flight without completing submit by manipulating state.
    {
        let mut state = pending.state.lock().expect("state lock");
        let held = state
            .consumer_held
            .remove(&built.id)
            .expect("consumer_held entry");
        state.in_flight.insert(
            built.id,
            InFlightSubmit {
                entry: held,
                submitted_at: Instant::now(),
            },
        );
    }

    let err = pending
        .discard(built.id, DiscardReason::ConsumerExplicit)
        .unwrap_err();
    assert!(matches!(
        err,
        PendingTxError::DiscardBlockedPendingDaemonAck { .. }
    ));
}

// ── C7 R9 per-error-class (segment-2h emission shape) ─────────

#[tokio::test]
async fn submit_double_spend_emits_terminal_discarded() {
    let sink = Arc::new(AssertionSink::new());
    let (pending, _ledger, _tree_dir) =
        funded_pending_tx_with_sink(Arc::clone(&sink) as Arc<dyn DiagnosticSink>).await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedTerminal {
        kind: TerminalErrorKind::DoubleSpend,
    }));

    let err = pending
        .submit(built.id, built.content_gen)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SubmitError::DaemonRejectedTerminal {
            kind: TerminalErrorKind::DoubleSpend
        }
    ));
    assert_eq!(pending.outstanding(), 0);

    let events = sink.recorded_pending();
    assert!(
        matches!(
            events.as_slice(),
            [
                PendingTxDiagnostic::BuildAttempted { .. },
                PendingTxDiagnostic::BuildSucceeded { .. },
                PendingTxDiagnostic::SubmitAttempted { .. },
                PendingTxDiagnostic::Discarded {
                    reason: DiscardReason::DaemonRejectedTerminal {
                        kind: TerminalErrorKind::DoubleSpend
                    },
                    ..
                },
            ]
        ),
        "unexpected pending diagnostic stream: {events:?}"
    );
}

#[tokio::test]
async fn submit_fee_too_low_releases_outputs() {
    let sink = Arc::new(AssertionSink::new());
    let (pending, _ledger, _tree_dir) =
        funded_pending_tx_with_sink(Arc::clone(&sink) as Arc<dyn DiagnosticSink>).await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedTerminal {
        kind: TerminalErrorKind::FeeTooLow,
    }));
    let err = pending
        .submit(built.id, built.content_gen)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SubmitError::DaemonRejectedTerminal {
            kind: TerminalErrorKind::FeeTooLow
        }
    ));
    assert_eq!(pending.outstanding(), 0);

    let second = pending
        .build(standard_request(7_000))
        .await
        .expect("outputs released after terminal reject");
    assert_eq!(second.id.raw(), 1);
    let events = sink.recorded_pending();
    assert!(
        events.iter().any(|e| matches!(
            e,
            PendingTxDiagnostic::Discarded {
                reason: DiscardReason::DaemonRejectedTerminal {
                    kind: TerminalErrorKind::FeeTooLow
                },
                ..
            }
        )),
        "expected terminal Discarded emission: {events:?}"
    );
}

#[tokio::test]
async fn submit_malformed_releases_outputs() {
    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedTerminal {
        kind: TerminalErrorKind::Malformed,
    }));
    assert!(matches!(
        pending.submit(built.id, built.content_gen).await,
        Err(SubmitError::DaemonRejectedTerminal {
            kind: TerminalErrorKind::Malformed
        })
    ));
    assert_eq!(pending.outstanding(), 0);
    pending
        .build(standard_request(7_000))
        .await
        .expect("outputs released");
}

// -- F28/F37 loop-breaker (`DAEMON_SUBMIT_VERDICT.md` §2.5) --------------

/// Streak semantics, unit-level over [`SubmitLoopBreaker`] directly.
#[test]
fn loop_breaker_streak_semantics() {
    // Second consecutive same-kind rejection trips, exactly once.
    let mut b = SubmitLoopBreaker::default();
    assert!(!b.record_terminal(TerminalErrorKind::Malformed));
    assert!(b.record_terminal(TerminalErrorKind::Malformed));
    assert_eq!(b.tripped(), Some(TerminalErrorKind::Malformed));
    // Already tripped: no re-alarm on further rejections.
    assert!(!b.record_terminal(TerminalErrorKind::Malformed));

    // A different in-scope kind resets the streak.
    let mut b = SubmitLoopBreaker::default();
    assert!(!b.record_terminal(TerminalErrorKind::FeeTooLow));
    assert!(!b.record_terminal(TerminalErrorKind::Malformed));
    assert!(!b.record_terminal(TerminalErrorKind::FeeTooLow));
    assert_eq!(b.tripped(), None);

    // An accept resets the streak.
    let mut b = SubmitLoopBreaker::default();
    assert!(!b.record_terminal(TerminalErrorKind::FeeTooLow));
    b.record_accept();
    assert!(!b.record_terminal(TerminalErrorKind::FeeTooLow));
    assert_eq!(b.tripped(), None);

    // An out-of-scope kind (`DoubleSpend` — no rebuild prescription,
    // so no loop to break) resets the streak: two in-scope
    // `Unrecognized` rejections with an out-of-scope one between
    // them are not consecutive and must not trip.
    let mut b = SubmitLoopBreaker::default();
    assert!(!b.record_terminal(TerminalErrorKind::Unrecognized));
    assert!(!b.record_terminal(TerminalErrorKind::DoubleSpend));
    assert!(!b.record_terminal(TerminalErrorKind::Unrecognized));
    assert_eq!(b.tripped(), None);

    // `Unrecognized` is in scope (§2.5: the F28 loop-breaker applies).
    let mut b = SubmitLoopBreaker::default();
    assert!(!b.record_terminal(TerminalErrorKind::Unrecognized));
    assert!(b.record_terminal(TerminalErrorKind::Unrecognized));
    assert_eq!(b.tripped(), Some(TerminalErrorKind::Unrecognized));

    // Acknowledgment clears tripped state and streak.
    let mut b = SubmitLoopBreaker::default();
    b.record_terminal(TerminalErrorKind::Malformed);
    b.record_terminal(TerminalErrorKind::Malformed);
    b.acknowledge();
    assert_eq!(b.tripped(), None);
    assert!(!b.record_terminal(TerminalErrorKind::Malformed));
}

/// Drive the breaker through the engine: two consecutive same-kind
/// rejections alarm once and gate `build`; acknowledgment re-enables.
async fn assert_loop_breaker_trips_on(kind: TerminalErrorKind) {
    let sink = Arc::new(AssertionSink::new());
    let (pending, _ledger, _tree_dir) =
        funded_pending_tx_with_sink(Arc::clone(&sink) as Arc<dyn DiagnosticSink>).await;

    // First rejection: outputs released, no alarm, rebuild allowed.
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedTerminal { kind }));
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("first rejection");

    // One-shot rebuild (the §2.5 disposition) — rejected again.
    let rebuilt = pending
        .build(standard_request(7_000))
        .await
        .expect("one-shot rebuild allowed after first rejection");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedTerminal { kind }));
    pending
        .submit(rebuilt.id, rebuilt.content_gen)
        .await
        .expect_err("second rejection");

    // The second consecutive rejection alarmed exactly once.
    let events = sink.recorded_pending();
    let alarms = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                PendingTxDiagnostic::SubmitLoopBreakerTripped { kind: k, .. } if *k == kind
            )
        })
        .count();
    assert_eq!(alarms, 1, "exactly one alarm per trip: {events:?}");

    // Third build is refused: never loop.
    let err = pending
        .build(standard_request(7_000))
        .await
        .expect_err("third build must be refused while tripped");
    assert!(
        matches!(err, SendError::SubmitLoopBreakerTripped { kind: k } if k == kind),
        "expected SubmitLoopBreakerTripped, got {err:?}"
    );

    // Operator acknowledgment re-enables building.
    pending.acknowledge_submit_loop_breaker();
    pending
        .build(standard_request(7_000))
        .await
        .expect("build allowed after acknowledgment");
}

/// F28: `Malformed` one-shot loop-breaker.
#[tokio::test]
async fn loop_breaker_trips_on_second_consecutive_malformed() {
    assert_loop_breaker_trips_on(TerminalErrorKind::Malformed).await;
}

/// F37: `FeeTooLow` bounded retry — second consecutive `FeeTooLow`
/// on the rebuilt tx → alarm, no third build.
#[tokio::test]
async fn loop_breaker_trips_on_second_consecutive_fee_too_low() {
    assert_loop_breaker_trips_on(TerminalErrorKind::FeeTooLow).await;
}

/// §2.5 retryable rejection (`StaleRoot` / `ReferenceTooRecent` /
/// `ReferenceNotFound`): the reservation is restored to
/// `consumer_held` with its `output_locks` retained — a definite
/// verdict whose remedy preserves the input selection — and the
/// same reservation is resubmittable afterwards.
#[tokio::test]
async fn submit_retryable_rejection_restores_reservation() {
    let sink = Arc::new(AssertionSink::new());
    let (pending, _ledger, _tree_dir) =
        funded_pending_tx_with_sink(Arc::clone(&sink) as Arc<dyn DiagnosticSink>).await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedRetryable {
        cause: RetryableRejectCause::StaleRoot,
    }));

    let err = pending
        .submit(built.id, built.content_gen)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SubmitError::DaemonRejectedRetryable {
            cause: RetryableRejectCause::StaleRoot,
            ..
        }
    ));

    // Restored to consumer_held with output locks retained: the
    // reservation is still outstanding, back under consumer
    // ownership, and its inputs stay locked against competing
    // selection.
    assert_eq!(pending.outstanding(), 1);
    {
        let state = pending.state.lock().expect("state lock");
        assert!(
            state.consumer_held.contains_key(&built.id),
            "reservation restored to consumer_held"
        );
        assert!(
            !state.in_flight.contains_key(&built.id),
            "reservation no longer in flight"
        );
        assert!(
            state.output_locks.values().any(|owner| *owner == built.id),
            "output locks retained for the restored reservation"
        );
    }

    let events = sink.recorded_pending();
    assert!(
        events.iter().any(|e| matches!(
            e,
            PendingTxDiagnostic::SubmitRetryablyRejected {
                cause: RetryableRejectCause::StaleRoot,
                ..
            }
        )),
        "expected SubmitRetryablyRejected emission: {events:?}"
    );

    // The restored reservation resubmits — this time accepted.
    let tx_hash = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("restored reservation resubmits")
        .hash();
    assert_eq!(tx_hash, canonical_tx_id(&built.tx_bytes));
    assert_eq!(pending.outstanding(), 0);
}

/// A lost answer hands the send to the journal at once (§2.5
/// `Err(RpcError)`: hold the locks, resubmit the same bytes). The row is
/// locked at its own dispatch height, its inputs are F14-locked, the
/// reservation is gone, and the watchdog's projection holds it as this
/// session's, so rung 1 re-offers the bytes on the next chain advance.
/// The stressnet run left 31 such sends in flight for up to eight hours:
/// no baseline, so the watchdog never saw them, while a resubmit of the
/// reservation was refused as already pending and its discard as blocked.
/// Red edit: leave the ambiguous reservation in flight (no edit).
#[tokio::test]
async fn an_ambiguous_submit_hands_the_send_to_the_watchdog() {
    use crate::engine::submit_lifecycle::WatchdogHost;

    let sink = Arc::new(AssertionSink::new());
    let (pending, _ledger, _tree_dir) =
        funded_pending_tx_with_sink(Arc::clone(&sink) as Arc<dyn DiagnosticSink>).await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let txid = canonical_tx_id(&built.tx_bytes);
    pending.queue_submit_daemon_outcome(Err(SubmitterError::Ambiguous {
        kind: AmbiguousErrorKind::DaemonTimeout,
    }));

    let err = pending
        .submit(built.id, built.content_gen)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SubmitError::DaemonAmbiguous {
            kind: AmbiguousErrorKind::DaemonTimeout,
            ..
        }
    ));
    assert_eq!(pending.outstanding(), 0, "the reservation is handed over");
    {
        let state = pending.state.lock().expect("state");
        assert!(
            !state.output_locks.values().any(|owner| *owner == built.id),
            "the journal holds the inputs now, not the reservation"
        );
    }
    {
        let guard = pending.ledger.state_copy();
        let row = guard
            .ledger
            .send_journal
            .rows
            .get(&txid.to_bytes())
            .expect("the dispatch row");
        assert_eq!(
            row.lock_baseline,
            Some(row.dispatched_at_height.to_raw()),
            "locked at its own dispatch height"
        );
        assert!(row.is_in_flight());
        let locks = guard.ledger.send_journal.spend_locks();
        for input in &row.inputs {
            assert!(
                locks.contains(shekyl_types::GlobalOutputIndex::from_raw(input.gindex)),
                "every input of the maybe-out send is F14-locked"
            );
        }
        guard
            .ledger
            .check_invariants()
            .expect("invariants hold across the handover");
    }
    let held = WatchdogHost::held_submits(&pending)
        .await
        .expect("the ledger owner runs");
    assert!(
        held.iter().any(|h| h.tx_hash == txid),
        "the watchdog sees the send: {held:?}"
    );
    assert!(
        WatchdogHost::dispatched_this_session(&pending, &txid),
        "this session's send, so rung 1 re-offers it without asking"
    );

    let events = sink.recorded_pending();
    let Some(PendingTxDiagnostic::SubmitPendingResolution {
        kind: AmbiguousErrorKind::DaemonTimeout,
        tx_hash,
        reservation_id,
    }) = events.last()
    else {
        panic!("expected SubmitPendingResolution, got {events:?}");
    };
    assert_eq!(*reservation_id, built.id, "the event correlates by id");
    // The bytes were in flight when the answer was lost, so a real hash
    // exists and must be reported. The negative control is the shape of
    // the retired `phase1_tx_hash`: the ReservationId little-endian in
    // the low 8 bytes, zeroes after. A value of that shape is a
    // plausible, NONEXISTENT txid — a reader looking it up would find
    // nothing and believe it.
    let hash = tx_hash.expect("bytes were in flight, so the hash is real");
    assert_eq!(hash, txid);
    let manufactured = {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&built.id.raw().to_le_bytes());
        bytes
    };
    assert_ne!(
        *hash.as_bytes(),
        manufactured,
        "the diagnostic must carry a real tx hash, never one synthesized from the reservation id"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, PendingTxDiagnostic::Discarded { .. })),
        "a lost answer is not a discard: {events:?}"
    );

    // The reservation is gone: neither a resubmit nor a discard can act
    // on it. The send is the watchdog's.
    assert!(matches!(
        pending.discard(built.id, DiscardReason::ConsumerExplicit),
        Err(PendingTxError::ReservationNotFound { .. })
    ));
    assert!(matches!(
        pending.submit(built.id, built.content_gen).await,
        Err(SubmitError::ReservationNotFound { .. })
    ));
}

/// The whole path a lost answer takes, on the production host: the
/// ambiguous submit hands the send over, and the watchdog's next tick
/// re-offers the same bytes (rung 1) without asking anyone, because this
/// session dispatched them. The daemon takes them, and the send stays held,
/// locked, until refresh sees it confirm. Red edit: leave the ambiguous
/// reservation in flight (the tick then has nothing to probe).
#[tokio::test]
async fn the_watchdog_re_offers_an_ambiguous_send_on_its_next_tick() {
    use crate::engine::submit_lifecycle::SubmitLifecycleDriver;
    use crate::engine::test_support::{TestDaemon, DEFAULT_TEST_SEED};

    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let txid = canonical_tx_id(&built.tx_bytes);
    pending.queue_submit_daemon_outcome(Err(SubmitterError::Ambiguous {
        kind: AmbiguousErrorKind::DaemonUnavailable,
    }));
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("the answer was lost");

    let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
    let mut driver = SubmitLifecycleDriver::new();
    driver.tick(&pending, &daemon).await;

    assert_eq!(
        daemon.submitted_count(),
        1,
        "rung 1 re-offered the same bytes on the first tick"
    );
    let guard = pending.ledger.state_copy();
    let row = guard
        .ledger
        .send_journal
        .rows
        .get(&txid.to_bytes())
        .expect("the dispatch row");
    assert!(
        row.is_in_flight(),
        "re-offered and taken: still held until refresh sees it confirm"
    );
}

#[path = "unanswered_send_tests.rs"]
mod unanswered_send;

#[path = "ledger_order_tests.rs"]
mod ledger_order;

/// Poll `probe` until it holds, or fail naming `what`. For an effect a
/// detached task makes (a dropped submit's guard), which nothing else
/// signals.
async fn eventually(mut probe: impl FnMut() -> bool, what: &str) {
    for _ in 0..500 {
        if probe() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// The ledger owner's store for the test below: records, at each save the
/// owner makes, whether the watched reservation still held its inputs. It
/// watches nothing until the test names the reservation.
/// The reservation [`ReservationAtSave`] watches: the pending engine's
/// state and the reservation's id in it.
type WatchedReservation = (
    Arc<std::sync::Mutex<super::types::PendingTxState>>,
    ReservationId,
);

#[derive(Clone, Default)]
struct ReservationAtSave {
    watched: Arc<std::sync::Mutex<Option<WatchedReservation>>>,
    held: Arc<std::sync::Mutex<Vec<bool>>>,
}

impl crate::engine::dispatch_durability::LedgerCommit for ReservationAtSave {
    fn commit(
        &self,
        _ledger: &shekyl_engine_state::WalletLedger,
    ) -> Result<shekyl_engine_file::Durability, crate::engine::error::PersistenceError> {
        if let Some((state, id)) = &*self.watched.lock().expect("watched") {
            let holds = state
                .lock()
                .expect("state lock")
                .output_locks
                .values()
                .any(|owner| owner == id);
            self.held.lock().expect("held").push(holds);
        }
        Ok(shekyl_engine_file::Durability::Confirmed)
    }
}

impl crate::engine::ledger_owner::LedgerStore for ReservationAtSave {
    fn seal(
        &self,
        ledger: &shekyl_engine_state::WalletLedger,
    ) -> Result<crate::engine::ledger_owner::SealedLedger, crate::engine::error::PersistenceError>
    {
        crate::engine::ledger_owner::LedgerStore::seal(
            &crate::engine::ledger_owner::NoSaveStore,
            ledger,
        )
    }
}

/// A verdict that places the F14 lock is applied, and saved, while the
/// reservation still holds the inputs; only then does the reservation let
/// them go. Before, the reservation released them under the state lock and
/// the journal edit landed after it dropped, so a build in between found
/// the inputs free and could select them again: a second spend of the same
/// key images. Checked at the verdict's save for an accept, an
/// already-in-chain answer and a lost answer. Red edit: release the
/// reservation in the finalizer, before the commit.
#[tokio::test]
async fn a_lock_placing_verdict_is_saved_before_the_reservation_lets_go() {
    let outcomes = |hash| {
        [
            Ok(SubmitSuccess::Broadcast {
                hash,
                kind: BroadcastKind::Accepted,
            }),
            Ok(SubmitSuccess::AlreadyInChain { hash, height: 25 }),
            Err(SubmitterError::Ambiguous {
                kind: AmbiguousErrorKind::DaemonUnavailable,
            }),
        ]
    };
    for case in 0..3 {
        let store = ReservationAtSave::default();
        let owner = LedgerHandle::spawn(
            crate::engine::local_ledger::LedgerState::empty_for_test(),
            Box::new(store.clone()),
        );
        let (ledger, _tree_dir, tree) =
            funded_ledger_and_tree_on(owner, &[(1, 50_000), (2, 30_000)], 1, 20).await;
        let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
        let built = pending
            .build(standard_request(7_000))
            .await
            .expect("build ok");
        let outcome = outcomes(canonical_tx_id(&built.tx_bytes))
            .into_iter()
            .nth(case)
            .expect("three cases");
        pending.queue_submit_daemon_outcome(outcome);
        *store.watched.lock().expect("watched") = Some((Arc::clone(&pending.state), built.id));
        let submitted = pending.submit(built.id, built.content_gen).await;
        assert_eq!(
            submitted.is_ok(),
            case < 2,
            "case {case}: an answer is a receipt, a lost one an error: {submitted:?}"
        );
        let held = store.held.lock().expect("held").clone();
        assert_eq!(
            held,
            vec![true, true],
            "case {case}: the dispatch save and the verdict save both run while the \
             reservation holds the inputs"
        );
        assert_eq!(pending.outstanding(), 0, "case {case}: then it lets go");
    }
}

#[tokio::test]
async fn submit_daemon_unavailable_same_as_timeout() {
    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::Ambiguous {
        kind: AmbiguousErrorKind::DaemonUnavailable,
    }));
    assert!(matches!(
        pending.submit(built.id, built.content_gen).await,
        Err(SubmitError::DaemonAmbiguous {
            kind: AmbiguousErrorKind::DaemonUnavailable,
            ..
        })
    ));
    assert_eq!(
        pending.outstanding(),
        0,
        "an unavailable daemon is a lost answer too: handed to the watchdog"
    );
}

// ── A submit still running ──────────────────────────────────

/// A reservation whose submit is still running: moved from
/// `consumer_held` to `in_flight` as the broadcast gate moves it, with no
/// verdict yet. A finished submit never leaves one there (a verdict or a
/// lost answer ends the stay).
async fn build_in_flight_mid_submit(pending: &TestPendingTx) -> PendingTx {
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    {
        let mut state = pending.state.lock().expect("state lock");
        let entry = state
            .consumer_held
            .remove(&built.id)
            .expect("a fresh build is consumer-held");
        state.in_flight.insert(
            built.id,
            InFlightSubmit {
                entry,
                submitted_at: Instant::now(),
            },
        );
    }
    assert_eq!(pending.outstanding(), 1);
    built
}

/// A close waits on two kinds of reservation, and the caller acts on each
/// differently: a built one is named, to submit or discard; a running
/// submit is counted, to wait for. Before the split, the refusal gave one
/// count and told the caller to submit or discard every one of them.
#[tokio::test]
async fn outstanding_names_the_built_handles_and_counts_running_submits() {
    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let submitting = build_in_flight_mid_submit(&pending).await;
    pending.test_hold_reservation();

    let outstanding = pending.outstanding_reservations();
    assert_eq!(outstanding.submitting, 1);
    assert_eq!(outstanding.unsubmitted.len(), 1);
    assert!(
        !outstanding.unsubmitted.contains(&submitting.id),
        "a running submit is not the caller's to submit or discard"
    );
    assert_eq!(pending.outstanding(), 2);
}

/// A build that has chosen its inputs and not yet made its proof blocks the
/// rescan's wipe: its locks index the rows the wipe destroys. Nothing but the
/// locks shows it, so the count a close reads does not see it, and neither
/// did the rescan while the engine's lock kept the two apart.
#[tokio::test]
async fn a_build_still_proving_blocks_a_wipe() {
    use std::future::Future as _;
    use std::num::NonZeroUsize;

    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let mut build = Box::pin(pending.build(standard_request(7_000)));
    let locked = || !pending.state.lock().expect("state").output_locks.is_empty();
    while !locked() {
        let waiting =
            std::future::poll_fn(|cx| std::task::Poll::Ready(build.as_mut().poll(cx).is_pending()))
                .await;
        assert!(
            waiting,
            "the build waits for its membership paths after it locks its inputs"
        );
        tokio::task::yield_now().await;
    }

    let mut wiped = false;
    assert_eq!(
        pending.wipe_mark().map(|_mark| wiped = true),
        Err(NonZeroUsize::MIN),
        "the build under way is one reservation"
    );
    assert!(!wiped, "a refused wipe does not run");
    assert_eq!(pending.outstanding(), 0, "a close's count does not see it");

    drop(build);
    assert_eq!(pending.wipe_mark().map(|_mark| wiped = true), Ok(()));
    assert!(wiped, "an abandoned build lets its inputs go");
}

/// Each later stage of a reservation blocks the wipe too, once.
#[tokio::test]
async fn a_built_and_a_submitting_reservation_each_block_a_wipe() {
    let (pending, _ledger, _tree_dir) = funded_pending_tx().await;
    let submitting = build_in_flight_mid_submit(&pending).await;
    let refused = |pending: &TestPendingTx| {
        pending
            .wipe_mark()
            .map(|_mark| ())
            .expect_err("blocked")
            .get()
    };
    assert_eq!(refused(&pending), 1);
    pending.test_hold_reservation();
    assert_eq!(refused(&pending), 2);
    pending.hand_over_to_journal(submitting.id);
    assert_eq!(refused(&pending), 1, "the built one still blocks");
}

// ── C7 emission/return coherence ──────────────────────────────

#[tokio::test]
async fn pending_tx_build_emission_return_coherence() {
    let sink = Arc::new(AssertionSink::new());
    let (pending, _ledger, _tree_dir) =
        funded_pending_tx_with_sink(Arc::clone(&sink) as Arc<dyn DiagnosticSink>).await;
    let err = pending
        .build(standard_request(999_999_999))
        .await
        .unwrap_err();
    assert!(matches!(err, SendError::InsufficientFunds { .. }));
    let events = sink.recorded_pending();
    assert!(
        matches!(
            events.as_slice(),
            [
                PendingTxDiagnostic::BuildAttempted { .. },
                PendingTxDiagnostic::BuildFailed { .. },
            ]
        ),
        "build error must emit BuildFailed before return: {events:?}"
    );
}

/// CT-5d (§5): a benign tip advance no longer invalidates a still-canonical,
/// in-window proof — it broadcasts as-is, with no re-anchor. This replaces the
/// pre-CT-5d `SnapshotInvalidated`-on-every-block behavior: the reference, not
/// the `SnapshotId`, is now the staleness authority.
#[tokio::test]
async fn submit_carries_proof_across_benign_tip_advance() {
    let sink = Arc::new(AssertionSink::new());
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree_and_sink(
        Arc::clone(&ledger),
        tree,
        Arc::clone(&sink) as Arc<dyn DiagnosticSink>,
    );
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    // Reference anchored at tip(20) − REF_ANCHOR_AGE(6) = 14.
    assert_eq!(
        built.reference_height,
        shekyl_types::BlockHeight::from_raw(14)
    );

    // Advance the tip a few blocks with no reorg: reference age 25 − 14 = 11,
    // well within the daemon window and still canonical → not stale.
    populate_ledger(
        ledger.as_ref(),
        21,
        vec![make_recovered_output(3, 200, 1_000)],
        25,
    );

    pending
        .submit(built.id, built.content_gen)
        .await
        .expect("benign tip advance broadcasts the existing proof as-is");
    assert_eq!(pending.outstanding(), 0, "submit consumed the reservation");

    let events = sink.recorded_pending();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, PendingTxDiagnostic::SubmitSucceeded { .. })),
        "benign advance must submit successfully: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, PendingTxDiagnostic::SubmitSnapshotInvalidated { .. })),
        "CT-5d retires SnapshotInvalidated on a benign tip advance: {events:?}"
    );
}

#[tokio::test]
async fn pending_tx_panicking_sink_unwind_safe_on_build() {
    let sink = Arc::new(PanickingSink::new(PanickingSinkTrigger::Any));
    let pending = test_pending_tx_with_sink(funded_ledger(), sink);
    let join = tokio::spawn(async move { pending.build(standard_request(7_000)).await }).await;
    assert!(
        join.is_err(),
        "PanickingSink::Any must panic the spawned build task"
    );

    let (recovery, _r_ledger, _r_tree_dir) = funded_pending_tx().await;
    assert_eq!(recovery.outstanding(), 0);
    recovery
        .build(standard_request(7_000))
        .await
        .expect("engine usable after sink panic");
    assert_eq!(recovery.outstanding(), 1);
}

/// CT-5d (§4): the `content_gen` consent gate. Submitting with a `seen_gen`
/// that does not match the reservation's materialized `content_gen` is
/// withheld as [`SubmitError::ContentChanged`] — never broadcast — and the
/// reservation stays `consumer_held`. Re-confirming with the correct
/// generation broadcasts. (Here the mismatch is synthetic: a fresh build is
/// generation 0, so a consumer passing a stale generation 1 is refused.)
#[tokio::test]
async fn submit_with_mismatched_seen_gen_is_withheld_as_content_changed() {
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    assert_eq!(built.content_gen, 0, "a fresh build is generation 0");

    // Submit immediately (no tip advance → not stale, no re-anchor) with a
    // generation the consumer never saw: withhold, do not broadcast.
    let err = pending
        .submit(built.id, built.content_gen + 1)
        .await
        .unwrap_err();
    let SubmitError::ContentChanged {
        reservation_id,
        content_gen,
    } = err
    else {
        panic!("expected ContentChanged, got {err:?}");
    };
    assert_eq!(reservation_id, built.id);
    assert_eq!(
        content_gen, 0,
        "the materialized generation to re-confirm with"
    );
    assert_eq!(
        pending.outstanding(),
        1,
        "withheld: the reservation stays consumer_held"
    );

    // Re-confirming with the correct generation broadcasts.
    pending
        .submit(built.id, 0)
        .await
        .expect("correct seen_gen broadcasts");
    assert_eq!(pending.outstanding(), 0);
}

/// Scan ingest only — leaves `key_image == None` (production scan sentinel path).
fn populate_ledger_scan_only(
    ledger: &LedgerHandle,
    block_height: u64,
    outputs: Vec<RecoveredWalletOutput>,
    final_height: u64,
) {
    use shekyl_scanner::{LedgerIndexesExt, Timelocked};

    ledger.with_state(move |state| {
        let ledger_block = &mut state.ledger.ledger;
        let indexes = &mut state.indexes;
        let timelocked = Timelocked::from_vec(outputs);
        let block_hash = [u8::try_from(block_height & 0xFF).unwrap(); 32];
        let inserted_range = indexes.process_scanned_outputs(
            ledger_block,
            shekyl_types::BlockHeight::from_raw(block_height),
            BlockHash::from_bytes(block_hash),
            timelocked,
        );
        assert!(!inserted_range.is_empty() || ledger_block.transfer_count() == 0);
        for h in (block_height + 1)..=final_height {
            let hash = [u8::try_from(h & 0xFF).unwrap(); 32];
            let _ = indexes.process_scanned_outputs(
                ledger_block,
                shekyl_types::BlockHeight::from_raw(h),
                BlockHash::from_bytes(hash),
                Timelocked::from_vec(Vec::new()),
            );
        }
    });
}

fn daemon_fee_estimates_distinct() -> FeeEstimates {
    // Distinct, monotonic, under the absolute cap.
    FeeEstimates {
        economy: FeeRate::new(5).expect("economy rate"),
        standard: FeeRate::new(10).expect("standard rate"),
        high: FeeRate::new(40).expect("high rate"),
    }
}

type DaemonBackedPendingTx = LocalPendingTx<
    LocalSigner,
    WalletGreedyOutputSelector,
    DaemonFeeEstimator,
    crate::engine::fee_snapshot::DaemonFeeSnapshotSource<crate::engine::test_support::TestDaemon>,
    crate::engine::transaction_submitter::DaemonTransactionSubmitter<
        crate::engine::test_support::TestDaemon,
    >,
>;

fn daemon_backed_pending_tx(
    daemon: Arc<crate::engine::test_support::TestDaemon>,
    ledger: Arc<LedgerHandle>,
    tree: CurveTreeHandle,
) -> DaemonBackedPendingTx {
    daemon.set_fee_estimates(daemon_fee_estimates_distinct());
    let opened = ledger.snapshot_now();
    LocalPendingTx::new(
        Arc::new(LocalSigner::new(test_signer_handle())),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        crate::engine::fee_snapshot::DaemonFeeSnapshotSource::from_arc(Arc::clone(&daemon)),
        Arc::new(crate::engine::transaction_submitter::DaemonTransactionSubmitter::new(daemon)),
        Arc::unwrap_or_clone(ledger),
        &opened,
        Some(tree),
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        Network::Mainnet,
    )
}

/// PHASE_2A_SEND_PATH.md §8.3 — outputs stay locked after build until submit/discard.
#[tokio::test]
async fn reserved_outputs_blocked_from_second_build() {
    let (pending, _ledger, _tree_dir) = funded_pending_tx_one().await;
    let _first = pending
        .build(standard_request(7_000))
        .await
        .expect("first build");
    let err = pending.build(standard_request(1_000)).await.unwrap_err();
    assert!(
        matches!(err, SendError::InsufficientFunds { .. }),
        "second build must not double-select reserved output: {err:?}"
    );
}

/// A selected input whose key image the scan never set is refused before
/// signing, as a build invariant naming the key image. The read of a
/// selected input's spend facts (`spend_input_of`, which every
/// `assemble_tx_to_sign` input passes through) is where the refusal lives.
#[test]
fn spend_input_rejects_missing_key_image() {
    use crate::engine::signing_assembly::{assemble_input, spend_input_of};

    let ledger = Arc::new(test_ledger());
    populate_ledger_scan_only(
        ledger.as_ref(),
        1,
        vec![make_recovered_output(1, 100, 50_000)],
        20,
    );
    // The identity the selection asked for is the output's own, so the
    // identity check passes and the missing-`key_image` check is reached.
    let (had_key_image, err) = ledger.with_ledger_block(|block| {
        let td = block.transfers().first().expect("the scanned output");
        let asked = assemble_input(td);
        (
            td.key_image.is_some(),
            spend_input_of(block, shekyl_engine_state::KeySet::Principal, &asked).map(|_| ()),
        )
    });
    assert!(!had_key_image, "a scan-only row has no key image");
    let Err(SendError::BuildInvariant { reason }) = err else {
        panic!("expected BuildInvariant for missing key_image, got {err:?}");
    };
    assert!(
        reason.contains("key_image"),
        "reason should name key_image: {reason}"
    );
}

/// PHASE_2A_SEND_PATH.md §8.3 — daemon fee flows through to built tx.
#[tokio::test]
async fn build_then_submit_via_test_daemon_uses_daemon_fee() {
    use crate::engine::test_support::{TestDaemon, DEFAULT_TEST_SEED};
    use crate::engine::tx_fee_model::{converge_fee, fee_from_weight, predict_weight};

    let daemon = Arc::new(TestDaemon::with_seed(DEFAULT_TEST_SEED));
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 500_000), (2, 300_000)], 1, 20).await;
    let pending = daemon_backed_pending_tx(Arc::clone(&daemon), Arc::clone(&ledger), tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    assert!(!built.tx_bytes.is_empty());

    let tx = shekyl_wire::Transaction::from_bytes(&built.tx_bytes).expect("built tx parses");
    let n_in = tx.prefix.inputs.len();
    let n_out = tx.prefix.outputs.len();

    let snapshot =
        crate::engine::fee_policy::ValidatedFeeEstimates::try_new(daemon_fee_estimates_distinct())
            .expect("test daemon tiers are well-formed");
    let rate = snapshot.rate(FeePriority::Standard);
    // Real tree depth for the 2-leaf consistent fixture is 2.
    let seed = fee_from_weight(
        &rate,
        predict_weight(
            InputCount::clamped(n_in),
            OutputCount::clamped(n_out),
            shekyl_tx_weight::ProofLayers::known(2),
            0,
        ),
    );
    let expected_fee = converge_fee(
        &rate,
        InputCount::clamped(n_in),
        OutputCount::clamped(n_out),
        shekyl_tx_weight::ProofLayers::known(2),
        &[],
        seed,
    )
    .expect("the built shape's fee fits");
    assert_eq!(
        built.fee_atomic_units.to_raw(),
        expected_fee,
        "built fee must match daemon Standard tier through production path"
    );
    // Build-path weight cross-check: the a-priori `predict_weight` equals the
    // canonical weight of the bytes actually built (same n_in/n_out/depth/fee).
    let (depth, fee) = match &tx.ct {
        shekyl_wire::Ct::Fcmp {
            prunable: Some(p),
            fee,
            ..
        } => (
            // Wire `curve_trees_tree_depth` is the consensus depth = proof layer
            // count − 1 (`build_wire_tx`); `predict_weight` models the FCMP++
            // proof size from the layer count, so add 1 back.
            u8::try_from(p.tree_depth + 1).expect("tree_depth + 1 fits u8"),
            *fee,
        ),
        _ => panic!("a spend is Fcmp with prunable"),
    };
    assert_eq!(
        predict_weight(
            InputCount::clamped(n_in),
            OutputCount::clamped(n_out),
            shekyl_tx_weight::ProofLayers::known(depth),
            fee,
        ),
        tx.weight(),
        "predict_weight must equal the built tx's canonical weight"
    );

    let tx_hash = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("submit ok")
        .hash();
    assert_eq!(tx_hash, canonical_tx_id(&built.tx_bytes));
    assert_eq!(daemon.submitted_count(), 1);

    // F14 (§2.6): accept arms the journal-derived lock, not a durable
    // `spent` write.
    {
        let guard = pending.ledger.state_copy();
        let spend_locks = guard.ledger.spend_locks();
        let td = guard.ledger.ledger.transfers().first().expect("output 0");
        assert!(!td.spent, "spent stays refresh-authoritative");
        assert_eq!(
            spend_locks
                .get(td.global_output_index)
                .expect("submit-accept arms the journal-derived F14 lock")
                .tx_hash,
            tx_hash
        );
    }
}

#[tokio::test]
async fn daemon_dedupes_identical_tx_bytes() {
    use crate::engine::test_support::{TestDaemon, DEFAULT_TEST_SEED};
    use crate::engine::transaction_submitter::DaemonTransactionSubmitter;

    let daemon = Arc::new(TestDaemon::with_seed(DEFAULT_TEST_SEED));
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 500_000), (2, 300_000)], 1, 20).await;
    let pending = daemon_backed_pending_tx(Arc::clone(&daemon), ledger, tree);

    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect("first submit");
    assert_eq!(daemon.submitted_count(), 1);

    let submitter = DaemonTransactionSubmitter::new(Arc::clone(&daemon));
    let success = submitter
        .submit(DurableTxBytes::for_test(built.tx_bytes.clone()))
        .await
        .expect("daemon dedup accepts identical bytes");
    // A pool-resident duplicate is `AlreadyInPool` → the `Broadcast`
    // disposition (§2.5: same as a fresh accept), carrying the local hash
    // and the inform-only `AlreadyInPool` kind the Engine surface projects.
    assert_eq!(
        success,
        SubmitSuccess::Broadcast {
            hash: canonical_tx_id(&built.tx_bytes),
            kind: BroadcastKind::AlreadyInPool,
        }
    );
    assert_eq!(daemon.submitted_count(), 1);

    let err = pending
        .submit(built.id, built.content_gen)
        .await
        .unwrap_err();
    assert!(
        matches!(err, SubmitError::ReservationNotFound { .. }),
        "reservation consumed after first submit: {err:?}"
    );
}

/// A submitter that never answers: the bytes are in hand and the process
/// dies before any verdict. The test seam for A19's crash window between
/// the dispatch save and the send — the one window a real process cannot
/// be stopped in reliably, since the daemon round-trip it would have to
/// interrupt takes microseconds on loopback.
struct NeverAnswers;

impl TransactionSubmitter for NeverAnswers {
    async fn submit(&self, _tx: DurableTxBytes) -> Result<SubmitSuccess, SubmitterError> {
        std::future::pending().await
    }
}

/// A commit seam that keeps what the save would write — the ledger's
/// postcard bytes, which `save_state` seals into the wallet file — so a
/// test can reopen from exactly that state.
#[derive(Default)]
struct CapturingCommit {
    saved: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl crate::engine::dispatch_durability::LedgerCommit for CapturingCommit {
    fn commit(
        &self,
        ledger: &shekyl_engine_state::WalletLedger,
    ) -> Result<shekyl_engine_file::Durability, crate::engine::error::PersistenceError> {
        // The first save is the dispatch save; the process dies after it,
        // so no later save reaches the disk.
        let mut saved = self.saved.lock().expect("capture lock");
        if saved.is_none() {
            *saved = Some(ledger.to_postcard_bytes().expect("the ledger serializes"));
        }
        Ok(shekyl_engine_file::Durability::Confirmed)
    }
}

impl crate::engine::ledger_owner::LedgerStore for CapturingCommit {
    fn seal(
        &self,
        ledger: &shekyl_engine_state::WalletLedger,
    ) -> Result<crate::engine::ledger_owner::SealedLedger, crate::engine::error::PersistenceError>
    {
        crate::engine::ledger_owner::LedgerStore::seal(
            &crate::engine::ledger_owner::NoSaveStore,
            ledger,
        )
    }
}

/// A submit dropped at the daemon round trip, in a session that goes on
/// (the caller timed out, or its task was cancelled): the bytes may be out
/// and no verdict was named. The send is handed to the watchdog exactly as
/// a lost answer is: locked at its dispatch height, the reservation gone,
/// held as this session's. Before, the reservation stayed in flight for
/// the rest of the session with no baseline, so nothing could settle it
/// and the wallet could not close. Red edit: drop the guard's handover.
#[tokio::test]
async fn a_submit_dropped_mid_round_trip_hands_the_send_to_the_watchdog() {
    use crate::engine::submit_lifecycle::WatchdogHost;

    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = LocalPendingTx::new(
        Arc::new(LocalSigner::new(test_signer_handle())),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        Arc::new(NeverAnswers),
        (*ledger).clone(),
        &ledger.snapshot_now(),
        Some(tree),
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        Network::Mainnet,
    );
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let txid = canonical_tx_id(&built.tx_bytes);

    let submit = pending.submit(built.id, built.content_gen);
    let outcome = tokio::time::timeout(std::time::Duration::from_millis(500), submit).await;
    assert!(outcome.is_err(), "the submitter never answers");

    // The guard's drop hands the send over from a detached task.
    eventually(
        || pending.outstanding() == 0,
        "the reservation is handed over",
    )
    .await;
    {
        let guard = pending.ledger.state_copy();
        let row = guard
            .ledger
            .send_journal
            .rows
            .get(&txid.to_bytes())
            .expect("the dispatch row");
        assert_eq!(
            row.lock_baseline,
            Some(row.dispatched_at_height.to_raw()),
            "locked at its own dispatch height"
        );
        let locks = guard.ledger.send_journal.spend_locks();
        for input in &row.inputs {
            assert!(locks.contains(shekyl_types::GlobalOutputIndex::from_raw(input.gindex)));
        }
    }
    assert!(WatchdogHost::held_submits(&pending)
        .await
        .expect("the ledger owner runs")
        .iter()
        .any(|held| held.tx_hash == txid));
    assert!(WatchdogHost::dispatched_this_session(&pending, &txid));
}

/// A submitter that waits in the round trip until told, then answers: an
/// accept, or a lost answer (the daemon was unreachable once the bytes were
/// offered).
struct AnswersWhenTold {
    gate: Arc<tokio::sync::Notify>,
    accept: bool,
}

impl TransactionSubmitter for AnswersWhenTold {
    async fn submit(&self, tx: DurableTxBytes) -> Result<SubmitSuccess, SubmitterError> {
        let hash = canonical_tx_id(&tx.into_bytes());
        self.gate.notified().await;
        if self.accept {
            Ok(SubmitSuccess::Broadcast {
                hash,
                kind: BroadcastKind::Accepted,
            })
        } else {
            Err(SubmitterError::Ambiguous {
                kind: AmbiguousErrorKind::DaemonUnavailable,
            })
        }
    }
}

/// A send the user abandons while its submit is in the round trip keeps its
/// inputs locked whatever the round trip ends in, a lost answer or a dropped
/// submit: the bytes may be out (abandon's C3: locks are released on
/// evidence, never on intent). The abandon locks it at its dispatch height;
/// both endings let the reservation go and stamp only a `Dispatched` row.
/// Red edit: drop the stamp from the abandon edge, and the inputs are free
/// with the bytes possibly on the network.
#[tokio::test]
async fn a_send_abandoned_in_its_round_trip_keeps_its_inputs_locked() {
    for lost_answer in [false, true] {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (ledger, _tree_dir, tree) =
            funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
        let pending = LocalPendingTx::new(
            Arc::new(LocalSigner::new(test_signer_handle())),
            WalletGreedyOutputSelector,
            DaemonFeeEstimator,
            test_fee_snapshot_source(),
            Arc::new(AnswersWhenTold {
                gate: Arc::clone(&gate),
                accept: false,
            }),
            (*ledger).clone(),
            &ledger.snapshot_now(),
            Some(tree),
            Arc::new(TracingDiagnosticSink),
            ReservationTTLConfig::default(),
            Network::Mainnet,
        );
        let built = pending
            .build(standard_request(7_000))
            .await
            .expect("build ok");
        let txid = canonical_tx_id(&built.tx_bytes);

        let mut submit = Box::pin(pending.submit(built.id, built.content_gen));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut submit)
                .await
                .is_err(),
            "the submit waits in the round trip"
        );
        let abandon = ledger.with_state(move |state| {
            let send_end = state.send_end;
            state.ledger.abandon_send(&txid.to_bytes(), send_end)
        });
        assert!(
            matches!(
                abandon.edge,
                shekyl_engine_state::AbandonEdge::Applied { .. }
            ),
            "the user abandons the send mid round trip: {:?}",
            abandon.edge
        );

        if lost_answer {
            gate.notify_one();
            assert!(
                matches!(submit.await, Err(SubmitError::DaemonAmbiguous { .. })),
                "the answer was lost"
            );
        } else {
            drop(submit);
        }

        // A dropped submit's guard lets the reservation go from a detached
        // task.
        eventually(|| pending.outstanding() == 0, "the reservation let go").await;
        let guard = ledger.state_copy();
        let row = guard
            .ledger
            .send_journal
            .rows
            .get(&txid.to_bytes())
            .expect("the dispatch row");
        assert_eq!(row.state, shekyl_engine_state::SendState::Abandoned);
        let locks = guard.ledger.send_journal.spend_locks();
        for input in &row.inputs {
            assert!(
                locks.contains(shekyl_types::GlobalOutputIndex::from_raw(input.gindex)),
                "lost answer {lost_answer}: input {} is locked",
                input.gindex
            );
        }
        assert_eq!(
            row.lock_baseline,
            Some(row.dispatched_at_height.to_raw()),
            "lost answer {lost_answer}: locked at its own dispatch height"
        );
    }
}

/// How a submit's round trip ends.
#[derive(Clone, Copy, Debug)]
enum RoundTripEnd {
    Accepted,
    LostAnswer,
    Dropped,
}

/// A submit whose round trip outlasts its send's end date: the merges in it
/// pass over the row, which has no lock yet, and whatever ends the round
/// trip (an accept, a lost answer, a dropped submit) places a lock that the
/// end step reads in the same write, as at every merge. The send ends there,
/// its inputs free. Red edits: drop the end step from the lost-answer stamp
/// (the lost answer and the drop stay held), or from the accept's stamp (the
/// accept stays held), and the send is held past its end until a later
/// merge or the next open.
#[tokio::test]
async fn a_round_trip_that_outlasts_the_end_date_ends_the_send_when_it_ends() {
    for ending in [
        RoundTripEnd::Accepted,
        RoundTripEnd::LostAnswer,
        RoundTripEnd::Dropped,
    ] {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (ledger, _tree_dir, tree) =
            funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
        let pending = LocalPendingTx::new(
            Arc::new(LocalSigner::new(test_signer_handle())),
            WalletGreedyOutputSelector,
            DaemonFeeEstimator,
            test_fee_snapshot_source(),
            Arc::new(AnswersWhenTold {
                gate: Arc::clone(&gate),
                accept: matches!(ending, RoundTripEnd::Accepted),
            }),
            (*ledger).clone(),
            &ledger.snapshot_now(),
            Some(tree),
            Arc::new(TracingDiagnosticSink),
            ReservationTTLConfig::default(),
            Network::Mainnet,
        );
        let built = pending
            .build(standard_request(7_000))
            .await
            .expect("build ok");
        let txid = canonical_tx_id(&built.tx_bytes);

        let mut submit = Box::pin(pending.submit(built.id, built.content_gen));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut submit)
                .await
                .is_err(),
            "the submit waits in the round trip"
        );
        let row = ledger.state_copy().ledger.send_journal.rows[&txid.to_bytes()].clone();
        unanswered_send::merge_blocks_to(&ledger, unanswered_send::the_ruled_end(&row), Vec::new());
        assert_eq!(
            ledger.state_copy().ledger.send_journal.rows[&txid.to_bytes()].lock_baseline,
            None,
            "the merges passed over a row with no lock"
        );

        match ending {
            RoundTripEnd::Accepted => {
                gate.notify_one();
                assert!(submit.await.is_ok(), "the daemon accepted");
            }
            RoundTripEnd::LostAnswer => {
                gate.notify_one();
                assert!(
                    matches!(submit.await, Err(SubmitError::DaemonAmbiguous { .. })),
                    "the answer was lost"
                );
            }
            RoundTripEnd::Dropped => drop(submit),
        }

        // A dropped submit's guard lets the reservation go from a detached
        // task.
        eventually(
            || pending.outstanding() == 0,
            &format!("{ending:?}: the reservation let go"),
        )
        .await;
        assert_eq!(
            unanswered_send::held_and_locked(&ledger, &txid),
            (false, false),
            "{ending:?}: the send ended and its inputs are free"
        );
        assert_eq!(
            ledger.state_copy().ledger.send_journal.rows[&txid.to_bytes()].state,
            shekyl_engine_state::SendState::PresumedDead,
            "{ending:?}"
        );
    }
}

/// A19, the crash between the dispatch save and the send. The submitter
/// never answers and the submit is dropped (the process died with the
/// bytes in hand); the wallet reopens from what the dispatch save wrote.
/// The record is there with its signed bytes, its secret is in the key
/// owner's file, open locks its
/// inputs, and on the production host the send is held, has bytes to
/// resend, and is not this session's — the three facts that make the
/// watchdog alarm `DispatchedBeforeThisSession` instead of resending
/// (`submit_lifecycle_tests` pins that reaction).
#[tokio::test]
async fn a_crash_between_the_dispatch_save_and_the_send_reopens_held() {
    use crate::engine::submit_lifecycle::WatchdogHost;

    // The owner saves through a store that keeps what the first save wrote.
    let commit = CapturingCommit::default();
    let owner = LedgerHandle::spawn(
        crate::engine::local_ledger::LedgerState::empty_for_test(),
        Box::new(CapturingCommit {
            saved: Arc::clone(&commit.saved),
        }),
    );
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree_on(owner, &[(1, 50_000), (2, 30_000)], 1, 20).await;
    let key = test_signer_handle();
    let pending = LocalPendingTx::new(
        Arc::new(LocalSigner::new(key.clone())),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        Arc::new(NeverAnswers),
        (*ledger).clone(),
        &ledger.snapshot_now(),
        Some(tree),
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        Network::Mainnet,
    );
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");

    let submit = pending.submit(built.id, built.content_gen);
    let outcome = tokio::time::timeout(std::time::Duration::from_millis(500), submit).await;
    assert!(outcome.is_err(), "the submitter never answers");
    drop(pending);

    let saved = commit
        .saved
        .lock()
        .expect("capture lock")
        .take()
        .expect("the dispatch was saved before the bytes were handed over");
    let mut reopened =
        shekyl_engine_state::WalletLedger::from_postcard_bytes(&saved).expect("the save decodes");

    let (txid, row) = reopened
        .send_journal
        .rows
        .iter()
        .next()
        .map(|(k, v)| (*k, v.clone()))
        .expect("the send's record was saved");
    assert_eq!(
        canonical_tx_id(row.tx_bytes.as_deref().expect("with its bytes")).to_bytes(),
        txid,
        "the saved bytes are the send's own"
    );
    assert_eq!(row.lock_baseline, None, "no verdict was recorded");
    assert!(
        key.stored_tx_public_key(shekyl_types::TxHash::from_bytes(txid))
            .await
            .is_some(),
        "the tx secret was written before the record"
    );

    // Open: the send whose verdict never arrived is locked and held.
    assert_eq!(reopened.send_journal.lock_unverdicted_dispatches(), 1);
    let locks = reopened.send_journal.spend_locks();
    for input in &row.inputs {
        assert!(
            locks.contains(shekyl_types::GlobalOutputIndex::from_raw(input.gindex)),
            "input {} is locked after the reopen",
            input.gindex
        );
    }

    let host = test_pending_tx(Arc::new(LedgerHandle::of_wallet_for_test(reopened)));
    let tx_hash = shekyl_types::TxHash::from_bytes(txid);
    assert!(
        WatchdogHost::held_submits(&host)
            .await
            .expect("the ledger owner runs")
            .iter()
            .any(|held| held.tx_hash == tx_hash),
        "the send is held"
    );
    assert_eq!(
        WatchdogHost::held_bytes_for(&host, &tx_hash)
            .await
            .expect("the ledger owner runs")
            .as_deref(),
        row.tx_bytes.as_deref(),
        "its bytes are there to resend"
    );
    assert!(
        !WatchdogHost::dispatched_this_session(&host, &tx_hash),
        "and it is not this session's, so resending is the user's decision"
    );
}

/// R-37's gate (4a-2a brief §2.5): a solo wallet pays a 3-of-5 group.
///
/// The send is priced at the group-aware weight (the group payee's `0x0D`
/// entry included), and that weight equals the built transaction's; the
/// journal records the group by fingerprint and stores its address once;
/// and all five members' scanners find the same coin. Without the group
/// payee in the fee, the build would price a solo shape and underpay.
#[tokio::test]
async fn a_solo_wallet_pays_a_three_of_five_group() {
    use crate::engine::pending::GroupDestination;
    use crate::engine::test_support::{TestDaemon, DEFAULT_TEST_SEED};
    use crate::engine::tx_fee_model::{
        converge_fee, predict_weight, GroupSize, Signer, SpendShape,
    };
    use shekyl_crypto_pq::multisig_receive::GroupReceived;
    use shekyl_scanner::bench_fixtures::scannable_block_carrying;
    use shekyl_scanner::group_fixtures::test_group;

    const PAID: u64 = 7_000;
    let group = test_group(Network::Mainnet, 5, 3);
    let size = GroupSize::new(5, 3).expect("a 3-of-5 group");

    let daemon = Arc::new(TestDaemon::with_seed(DEFAULT_TEST_SEED));
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 500_000), (2, 300_000)], 1, 20).await;
    let pending = daemon_backed_pending_tx(Arc::clone(&daemon), Arc::clone(&ledger), tree);
    let destination = GroupDestination::new(group.address.clone());
    let fingerprint = destination.fingerprint();
    let built = pending
        .build(TxRequest {
            recipients: vec![TxRecipient {
                destination: TxDestination::Group(destination),
                amount_atomic_units: AtomicUnits::from_raw(PAID),
                rid: None,
            }],
            priority: FeePriority::Standard,
        })
        .await
        .expect("build ok");

    let tx = shekyl_wire::Transaction::from_bytes(&built.tx_bytes).expect("built tx parses");
    let n_in = InputCount::clamped(tx.prefix.inputs.len());
    let n_out = OutputCount::clamped(tx.prefix.outputs.len());
    let (depth, fee) = match &tx.ct {
        shekyl_wire::Ct::Fcmp {
            prunable: Some(p),
            fee,
            ..
        } => (
            u8::try_from(p.tree_depth + 1).expect("tree_depth + 1 fits u8"),
            *fee,
        ),
        _ => panic!("a spend is Fcmp with prunable"),
    };
    let shape = SpendShape {
        n_in,
        n_out,
        layers: shekyl_tx_weight::ProofLayers::known(depth),
        signer: Signer::Solo,
        group_payees: &[size],
    };
    assert_eq!(
        shekyl_tx_weight::predict_spend_weight(&shape, fee),
        Some(tx.weight()),
        "the group-aware weight is the built transaction's"
    );
    assert!(
        predict_weight(
            n_in,
            n_out,
            shekyl_tx_weight::ProofLayers::known(depth),
            fee
        ) < tx.weight(),
        "a solo shape underweighs a payment to a group"
    );
    let snapshot =
        crate::engine::fee_policy::ValidatedFeeEstimates::try_new(daemon_fee_estimates_distinct())
            .expect("test daemon tiers are well-formed");
    let rate = snapshot.rate(FeePriority::Standard);
    assert_eq!(
        Some(built.fee_atomic_units.to_raw()),
        converge_fee(
            &rate,
            n_in,
            n_out,
            shekyl_tx_weight::ProofLayers::known(depth),
            &[size],
            0,
        ),
        "the fee is the group-aware shape's"
    );

    // Every member finds the one output paid to the group, as a coin, and
    // all five find the same one.
    let block = scannable_block_carrying(&tx);
    let mut found = Vec::new();
    for i in 0..5u8 {
        let outputs = group
            .member_scanner(i)
            .scan(block.clone())
            .expect("scan")
            .into_inner();
        assert_eq!(outputs.len(), 1, "member {i} finds the group's output");
        let output = &outputs[0];
        let GroupReceived::Coin(receipt) = output.received() else {
            panic!("member {i} refused the group's output");
        };
        assert_eq!(receipt.amount(), PAID, "member {i}");
        found.push((
            output.tx_hash(),
            output.global_index(),
            *receipt.output_key(),
            *receipt.key_image(),
        ));
    }
    assert!(
        found.windows(2).all(|pair| pair[0] == pair[1]),
        "all five members find one coin: its place, its key and its key image"
    );

    // The journal names the group and stores its address once.
    let txid = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("submit ok")
        .hash();
    let guard = pending.ledger.state_copy();
    let journal = &guard.ledger.send_journal;
    let row = journal.rows.get(&txid.to_bytes()).expect("the row");
    assert_eq!(
        row.recipients[0].destination,
        shekyl_engine_state::SendDestination::Group(fingerprint)
    );
    assert_eq!(
        journal
            .group_address(&fingerprint)
            .expect("the group's address is stored")
            .address()
            .expect("parses"),
        group.address
    );
    assert_eq!(journal.group_payees().count(), 1);
}

/// A group on another network is refused before any selection, and so is
/// a payment request answered to a group, whose output's label is always
/// the sentinel.
#[test]
fn a_group_payment_the_wallet_cannot_make_is_refused_at_the_request() {
    use crate::engine::pending::GroupDestination;
    use shekyl_scanner::group_fixtures::test_group;

    let pay = |group: &shekyl_scanner::group_fixtures::TestGroup, rid| TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::Group(GroupDestination::new(group.address.clone())),
            amount_atomic_units: AtomicUnits::from_raw(1_000),
            rid,
        }],
        priority: FeePriority::Standard,
    };
    let here = test_group(Network::Mainnet, 3, 2);
    pay(&here, None)
        .check_recipients(Network::Mainnet)
        .expect("a group on the wallet's network is paid");
    let elsewhere = test_group(Network::Testnet, 3, 2);
    assert!(matches!(
        pay(&elsewhere, None).check_recipients(Network::Mainnet),
        Err(SendError::InvalidRecipient {
            reason: "recipient group address is for another network"
        })
    ));
    assert!(matches!(
        pay(&here, Some(shekyl_engine_state::PaymentRequestId(5)))
            .check_recipients(Network::Mainnet),
        Err(SendError::InvalidRecipient {
            reason: "a payment to a group cannot answer a payment request"
        })
    ));
}

/// What the balance shows and what a send would select, read off one
/// ledger: the balance from the readiness `tree` last published, the
/// selection from a fresh read, as a build reads it. The balance is read
/// first, since the fresh read publishes too.
async fn balance_and_selection(
    ledger: &LedgerHandle,
    tree: &CurveTreeHandle,
) -> (
    shekyl_scanner::BalanceSummary,
    super::candidates::CandidatePartition,
    Arc<SpendReadiness>,
) {
    use shekyl_scanner::WalletLedgerExt;

    let published = tree.published_readiness();
    let balance = ledger.with_wallet_ledger(move |wallet| {
        wallet.balance_served(shekyl_engine_state::MIN_REORG_DEPTH, |horizon, td| {
            published
                .as_deref()
                .is_some_and(|readiness| readiness.serves(horizon, td))
        })
    });
    let fresh = tree.spend_readiness().await.expect("a live tree answers");
    let gate = TreeSpendGate::Enforced(Arc::clone(&fresh));
    // The facts a build's spend view reads, partitioned as the build does.
    let facts = ledger.with_wallet_ledger(move |wallet| {
        let horizon = shekyl_engine_state::SpendHorizon::at_tip(
            wallet.ledger.height().expect("the wallet has scanned"),
            shekyl_engine_state::MIN_REORG_DEPTH,
        );
        crate::engine::ledger_spend::spend_facts_of(
            wallet,
            shekyl_engine_state::KeySet::Principal,
            horizon,
            &gate,
        )
    });
    let partition = super::candidates::CandidatePartition::of(&facts, &HashSet::new());
    (balance, partition, fresh)
}

/// A rollback publishes the readiness it leaves (`CA-7`), so a refresh that
/// rolls the tree back below the spend's reference block and then fails
/// leaves no balance a send would refuse: the balance shows as still
/// syncing exactly the money selection holds back as the rebuild's.
///
/// The outputs stay registered and resolved below the fork, so it is the
/// tree's coverage, not its registry, that refuses them: a balance reading
/// only the registry would still call them spendable.
#[tokio::test]
async fn a_rollback_the_refresh_does_not_finish_leaves_the_balance_agreeing_with_selection() {
    let (ledger, _dir, tree) = funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    tree.spend_readiness()
        .await
        .expect("the refresh publishes as it ends");
    let (balance, partition, _) = balance_and_selection(&ledger, &tree).await;
    assert_eq!(
        (partition.spendable_now, partition.pending_rebuild),
        (80_000, 0),
        "the fixture's outputs are spendable before the rollback"
    );
    assert_eq!(balance.spendable.to_raw(), partition.spendable_now);

    // Kept: the outputs' block has drained, and the reference block
    // (20 - REF_ANCHOR_AGE) is above what survives.
    let keep = BlockHeight::from_raw(12);
    let reference = select_reference_height(BlockHeight::from_raw(20)).expect("old enough");
    assert!(
        keep < reference,
        "the rollback takes the tree below the reference"
    );
    tree.rollback_to_fork(keep)
        .await
        .expect("the rollback lands; the refresh fails after it, publishing nothing");

    let (balance, partition, fresh) = balance_and_selection(&ledger, &tree).await;
    assert_eq!(
        fresh.ready.len(),
        2,
        "both outputs are still registered and resolved below the fork"
    );
    assert_eq!(
        fresh.anchors.map(|(_, tip)| tip),
        Some(keep),
        "the ring ends at the fork"
    );
    assert_eq!(
        (partition.spendable_now, partition.pending_rebuild),
        (0, 80_000),
        "selection holds both back until the tree reaches the reference again"
    );
    assert_eq!(
        (balance.spendable.to_raw(), balance.syncing.to_raw()),
        (partition.spendable_now, partition.pending_rebuild),
        "and the balance says so"
    );
}

/// An ingest publishes the readiness it leaves, including the ring's span
/// (`CA-7`): during a long refresh the tree ingests far past the ledger
/// before the merge, and its snapshot ring drops the ledger's reference
/// block, which assembly then refuses (`ReferenceBelowSnapshotRing`). The
/// balance must say so with selection, though nothing but ingests ran since
/// the last publication.
#[tokio::test]
async fn a_reference_the_ring_has_evicted_leaves_the_balance_agreeing_with_selection() {
    let (ledger, _dir, tree) = funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    tree.spend_readiness()
        .await
        .expect("the refresh publishes as it ends");

    // The ledger stays at 20 while the tree runs on until its ring no longer
    // holds the ledger's reference block.
    let reference = select_reference_height(BlockHeight::from_raw(20)).expect("old enough");
    let past = reference.to_raw() + shekyl_curve_tree::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS + 1;
    for height in 21..=past {
        tree.ingest(
            test_block_link(BlockHeight::from_raw(height)),
            Arc::new(Vec::new()),
        )
        .await
        .expect("an empty block ingests");
    }

    let (balance, partition, fresh) = balance_and_selection(&ledger, &tree).await;
    assert!(
        fresh.anchors.is_some_and(|(oldest, _)| reference < oldest),
        "the ring has evicted the reference: {:?}",
        fresh.anchors
    );
    assert_eq!(fresh.ready.len(), 2, "both outputs are still resolved");
    assert_eq!(
        (partition.spendable_now, partition.pending_rebuild),
        (0, 80_000),
        "selection holds both back until the ledger catches up"
    );
    assert_eq!(
        (balance.spendable.to_raw(), balance.syncing.to_raw()),
        (partition.spendable_now, partition.pending_rebuild),
        "and the balance says so"
    );
}

/// A submitter that counts what reaches it: a test that the bytes never
/// left reads zero.
#[derive(Default)]
struct CountsSends {
    sent: std::sync::atomic::AtomicUsize,
}

impl TransactionSubmitter for CountsSends {
    async fn submit(&self, _tx: DurableTxBytes) -> Result<SubmitSuccess, SubmitterError> {
        self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::future::pending().await
    }
}

/// The order a send keeps (Rick, 2026-12-29): the key record is durable,
/// then the journal row, then the broadcast. A key the key owner cannot
/// write ends the submit before the row and before any byte leaves: the
/// journal holds no row, nothing is pending, the submitter is never
/// asked, and the reservation is the consumer's again. Red edit: write
/// the key after `record_dispatch` in `save_dispatch`.
#[tokio::test]
async fn a_key_the_key_owner_cannot_write_ends_the_send_before_the_row_and_the_bytes() {
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let submitter = Arc::new(CountsSends::default());
    let pending = LocalPendingTx::new(
        Arc::new(LocalSigner::new(
            KeyEngineHandle::spawn_damaged_store_for_test(test_account_blob()),
        )),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        Arc::clone(&submitter),
        (*ledger).clone(),
        &ledger.snapshot_now(),
        Some(tree),
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        Network::Mainnet,
    );
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let refused = pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("a key that is not stored ends the send");
    assert!(
        matches!(
            refused,
            SubmitError::TxKeyNotStored {
                source: crate::engine::TxKeyNotStored::Damaged,
                ..
            }
        ),
        "expected TxKeyNotStored(Damaged), got {refused:?}"
    );
    assert_eq!(
        submitter.sent.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no byte left"
    );
    let guard = pending.ledger.state_copy();
    assert!(guard.ledger.send_journal.rows.is_empty(), "no journal row");
    assert!(
        guard.ledger.sync_state.pending_tx_hashes.is_empty(),
        "nothing pending"
    );
    assert_eq!(pending.outstanding(), 1, "the reservation is held again");
}

/// A send the daemon refused as retryable is submitted again, and its key
/// is written a second time: the file never drops a record, and the proof
/// opens the first record that opens, so the second write is the same key
/// and the send still proves.
#[tokio::test]
async fn a_retried_send_writes_its_key_again_and_still_proves() {
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    pending.queue_submit_daemon_outcome(Err(SubmitterError::RejectedRetryable {
        cause: RetryableRejectCause::StaleRoot,
    }));
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("retryable reject");
    let tx_hash = pending
        .submit(built.id, built.content_gen)
        .await
        .expect("the retry is accepted")
        .hash();
    let tx = shekyl_wire::transaction::Transaction::from_bytes(&built.tx_bytes)
        .expect("the built transaction decodes");
    assert_eq!(
        tx_hash,
        crate::engine::transaction_submitter::canonical_tx_id(&built.tx_bytes)
    );
    assert_eq!(
        crate::engine::proofs_chain_facts::chain_tx_of(&tx)
            .expect("the extra parses")
            .tx_public_key,
        crate::engine::proofs_chain_facts::TxPublicKey::Sole(
            pending
                .signer
                .key
                .stored_tx_public_key(tx_hash)
                .await
                .expect("the key is stored"),
        ),
        "the stored key makes the transaction's public key"
    );
}
