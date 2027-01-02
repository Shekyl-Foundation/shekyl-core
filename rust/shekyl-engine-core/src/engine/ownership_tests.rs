// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The registration harness for [`super`]: what a refresh offers the curve
//! tree, and what the tree reports back. Kept beside [`super`] so that file
//! stays the production module.

use shekyl_curve_tree::BlockHeight;
use shekyl_engine_state::pscan_cursor::PScanCursor;
use shekyl_engine_state::pscan_state::{MintLineageOutput, PFundingOutputRecord, PScanState};
use shekyl_fcmp::tree::SELENE_CHUNK_WIDTH;
use shekyl_types::BlockCount;

use super::*;
use crate::engine::test_support::{
    funding_record, non_staker_engine, seeded_commitment, seeded_output_key, seeded_tx_leaves,
    test_block_hash_at, test_block_link,
};
use crate::engine::{CurveTreeIngestFault, SoloSigner};

/// Distinct from every other suite's wallet.
pub(super) const SEED_MULT: u8 = 0x5d;
/// The fixture's only chain.
pub(super) const CHAIN: u8 = 1;
/// Outputs per carrying block: one full leaf chunk.
pub(super) const PER_BLOCK: u64 = SELENE_CHUNK_WIDTH as u64;
/// The persona's output: block 0, so its gindex is its index.
const P_GINDEX: u64 = 10;

/// A refresh that scanned nothing: the set is then what is already held.
pub(super) fn nothing_new() -> ScanResult {
    ScanResult::empty_at(BlockHeight::from_raw(1), None)
}

/// Seal a persona scan state holding `records` through the engine's own
/// persistence, as the persona scan does after a sweep.
fn seal_funding(engine: &Engine<SoloSigner>, records: Vec<PFundingOutputRecord>) {
    let state = PScanState::new(
        PScanCursor::genesis(),
        Default::default(),
        Default::default(),
        Vec::new(),
        records,
        Vec::new(),
        Default::default(),
    );
    let bytes = state.to_postcard_bytes().expect("encode pscan state");
    engine
        .persistence()
        .save_pscan_state(engine.state_wrap_key().as_bytes(), &bytes)
        .expect("seal the funding set");
}

/// Ingest heights `from..=to`, the first `carrying` of them full of
/// seeded outputs and the rest empty.
async fn ingest(tree: &CurveTreeHandle, from: u64, to: u64, carrying: u64) {
    for height in from..=to {
        let n = if height < from + carrying {
            PER_BLOCK
        } else {
            0
        };
        tree.ingest(
            test_block_link(BlockHeight::from_raw(height)),
            seeded_tx_leaves(CHAIN, height, n),
        )
        .await
        .expect("a seeded block ingests");
    }
}

/// The persona's funding output is registered by the refresh's pass, so
/// the late registration is paid there, once, and its spend pays nothing.
///
/// The persona's scan trails the tip by the archival reorg depth, so its
/// output has always drained by the time anything in the wallet knows of
/// it: the first registration is late wherever it is made. What this
/// pins is *where* — the refresh after the scan sealed it, rebuilding
/// exactly the one leaf chunk that had closed — and that every chunk
/// closing afterwards is captured by the fold, so the drain that spends
/// the output months later finds it held and rebuilds no leaf.
///
/// Without the persona's set in [`Engine::owned_outputs`] the pass
/// offers nothing and the first assertion reads `after_drain == 0`.
#[tokio::test(flavor = "multi_thread")]
async fn a_persona_funding_output_is_registered_by_the_refresh_not_by_its_spend() {
    let (_tmp, engine) = non_staker_engine(SEED_MULT);
    let tree = engine.curve_tree.clone();

    // 17 full leaf chunks, all drained: the output's leaf chunk has
    // closed, its layer-1 chunk (which ends at leaf 683) has not.
    ingest(&tree, 0, 27, 17).await;

    let mut record = funding_record(3, P_GINDEX, 0, 40_000, MintLineageOutput::EmissionReward);
    record.output_key = seeded_output_key(CHAIN, 0, P_GINDEX);
    record.commitment = seeded_commitment(CHAIN, 0, P_GINDEX);
    seal_funding(&engine, vec![record.clone()]);

    let pair = owned_p_output(&record);
    let offered = engine
        .owned_outputs(&nothing_new())
        .await
        .expect("the ledger owner runs")
        .outputs;
    assert_eq!(
        offered,
        vec![pair],
        "the pass offers the sealed funding output and, the ledger being empty, nothing else"
    );
    // The next refresh finds no new block: its ingest folds nothing and
    // still makes the offer.
    let first = engine
        .ingest_scan_result_into_curve_tree(&mut ScanResult::empty_at(
            BlockHeight::from_raw(28),
            Some(test_block_hash_at(27)),
        ))
        .await
        .expect("a refresh with nothing new ingests");
    assert_eq!(
        first.after_drain, 1,
        "the output drained before it was known"
    );
    assert!(
        first.stale.is_empty(),
        "the seal and the tree agree on the key"
    );
    let report = first
        .reconciliation
        .expect("a late registration reconciles");
    assert_eq!(report.positions_resolved, 1);
    assert_eq!(report.chunks_written, 1, "the one chunk that had closed");
    assert_eq!(
        report.leaves_rebuilt, PER_BLOCK,
        "that chunk's own span and nothing wider"
    );

    // Two more chunks drain: the output's layer-1 chunk closes, and is
    // not the root. The fold captures it; nobody is asked to.
    ingest(&tree, 28, 40, 2).await;

    // The spend. This is the call the `AssembleTx` handler makes with
    // the drain's inputs before it assembles them, made first so its
    // verdict can be read.
    let at_spend = tree
        .sync_owned(vec![pair])
        .await
        .expect("sync on a live actor");
    assert_eq!(
        at_spend.already_held, 1,
        "held and served since the refresh"
    );
    assert_eq!(
        at_spend.reconciliation, None,
        "so the spend reconciles nothing and rebuilds no leaf"
    );

    let height = BlockHeight::from_raw(40);
    let (root, _) = tree
        .reference_root_and_depth(height)
        .await
        .expect("the tree answers at its tip");
    let reference = shekyl_curve_tree::ReferenceBlock {
        height,
        curve_tree_root: shekyl_types::CurveTreeRoot::from_bytes(root),
        block_hash: shekyl_types::BlockHash::NULL,
    };
    let paths = tree
        .assemble_tx(reference, vec![p_assemble_input(&record)])
        .await
        .expect("the layer-1 chunk the fold captured is there to read");
    assert_eq!(paths.len(), 1);
}

/// A persona seal that cannot be decoded costs the persona its early
/// registration and costs the principal nothing: the set is offered
/// without it rather than failing the refresh on the state of another
/// identity's file — and it says so. The refresh raises a diagnostic for
/// exactly that state and no other, and the staking read, which is what
/// the user sees, fails closed on the same file.
#[tokio::test(flavor = "multi_thread")]
async fn an_undecodable_persona_seal_is_offered_without_and_reported() {
    use crate::engine::diagnostics::AssertionSink;

    let (_tmp, engine) = non_staker_engine(SEED_MULT.wrapping_add(1));
    let reported = |set: &OwnedSet| {
        let sink = AssertionSink::new();
        set.report(&sink);
        sink.recorded()
    };

    // The control: an absent seal is a wallet that never scanned as the
    // persona. Nothing is missing, and nothing is reported.
    let absent = engine
        .owned_outputs(&nothing_new())
        .await
        .expect("the ledger owner runs");
    assert!(absent.outputs.is_empty());
    assert!(!absent.persona_seal_unreadable);
    assert!(reported(&absent).is_empty());

    let garbage = [0xffu8; 16];
    assert!(
        PScanState::from_postcard_bytes(&garbage).is_err(),
        "the fixture must be undecodable for the test to mean anything"
    );
    engine
        .persistence()
        .save_pscan_state(engine.state_wrap_key().as_bytes(), &garbage)
        .expect("the seal itself is well-formed; its body is not");

    let unreadable = engine
        .owned_outputs(&nothing_new())
        .await
        .expect("the ledger owner runs");
    assert!(unreadable.outputs.is_empty());
    assert!(unreadable.persona_seal_unreadable);
    assert!(
        matches!(
            reported(&unreadable).as_slice(),
            [RefreshDiagnostic::PersonaSealUnreadable]
        ),
        "one event, naming the consequence"
    );
    assert!(
        engine.staking_read_view().await.is_err(),
        "and the user's staking view fails closed on the same seal"
    );
}

// ---- Registration inside the ingest ------------------------------------

/// The fork the reorg fixture replaces [`CHAIN`] with.
pub(super) const OTHER_CHAIN: u8 = 2;
/// One past the last height the scan-result fixtures cover. Blocks 1 and
/// 2 carry outputs, and both have drained by the tip.
const END: u64 = 16;

/// The scan's detection of output `index` of block 1 as `fork` mined it.
/// Genesis carries one full chunk, so the output's gindex follows it.
fn detection(fork: u8, index: u64) -> DetectedTransfer {
    use curve25519_dalek::{edwards::CompressedEdwardsY, Scalar};
    use shekyl_scanner::{RecoveredWalletOutput, WalletOutput};

    let key = CompressedEdwardsY(seeded_output_key(fork, 1, index))
        .decompress()
        .expect("a seeded key is a point");
    let base = WalletOutput::new_for_test(
        shekyl_types::TxHash::from_bytes([fork; 32]),
        index,
        PER_BLOCK + index,
        key,
        &shekyl_curve_primitives::Commitment {
            mask: Scalar::ONE,
            amount: 1_000,
        },
    );
    DetectedTransfer {
        block_height: BlockHeight::from_raw(1),
        output: RecoveredWalletOutput::new_for_test(base, 1_000),
    }
}

/// The hash of `fork`'s block at `height`. Genesis is every fork's, and
/// [`CHAIN`]'s blocks are the test daemon's chain ([`test_block_hash_at`]),
/// the one the tree is ingested on outside these results. Above genesis, a
/// fork's blocks are its own.
pub(super) fn fork_hash(fork: u8, height: u64) -> shekyl_types::BlockHash {
    let base = test_block_hash_at(height);
    if fork == CHAIN || height == 0 {
        return base;
    }
    let mut bytes = *base.as_bytes();
    let last = bytes.last_mut().expect("a hash has bytes");
    *last ^= fork;
    shekyl_types::BlockHash::from_bytes(bytes)
}

/// A scan result over `1..end`, the block at each height being
/// `block_at(height)`: the fork that mined it and its leaves. Ingested
/// through the tip on a shadow tree, then each header root read below the
/// tip, so the header and the body agree. A root read during the ingest
/// would ask the tree about its own tip.
pub(super) async fn scan_result_over<F>(
    end: u64,
    block_at: F,
    detected: Vec<DetectedTransfer>,
) -> ScanResult
where
    F: Fn(u64) -> (u8, std::sync::Arc<Vec<crate::scan::OwnedTxLeaves>>),
{
    let dir = tempfile::tempdir().expect("tempdir");
    let shadow = CurveTreeHandle::spawn(
        shekyl_curve_tree::CurveTreeClient::open(dir.path().join("shadow.redb"))
            .expect("open the shadow tree"),
    );
    shadow
        .ingest(test_block_link(BlockHeight::ZERO), genesis_leaves())
        .await
        .expect("the genesis ingests");

    let mut carried = Vec::new();
    let mut previous = fork_hash(CHAIN, 0);
    for height in 1..end {
        let at = BlockHeight::from_raw(height);
        let (fork, leaves) = block_at(height);
        let hash = fork_hash(fork, height);
        let link = crate::engine::curve_tree_actor::BlockLink {
            height: at,
            hash,
            previous: Some(previous),
        };
        shadow
            .ingest(link, std::sync::Arc::clone(&leaves))
            .await
            .expect("a seeded block ingests");
        carried.push((at, hash, leaves));
        previous = hash;
    }

    let mut result = ScanResult::empty_at(BlockHeight::from_raw(1), Some(fork_hash(CHAIN, 0)));
    result.processed_height_range = BlockHeight::from_raw(1)..BlockHeight::from_raw(end);
    for (at, hash, leaves) in carried {
        let (root, _) = shadow
            .reference_root_and_depth(at)
            .await
            .expect("the shadow tree answers below its tip");
        result
            .block_curve_tree_roots
            .push((at, shekyl_types::CurveTreeRoot::from_bytes(root)));
        result.block_hashes.push((at, hash));
        result.block_leaves.push((at, (*leaves).clone()));
    }
    result.new_transfers = detected;
    result
}

/// A scan result over `1..END` on [`CHAIN`], the block at each height
/// carrying `leaves_at(height)`.
pub(super) async fn scan_result_with<F>(leaves_at: F, detected: Vec<DetectedTransfer>) -> ScanResult
where
    F: Fn(u64) -> std::sync::Arc<Vec<crate::scan::OwnedTxLeaves>>,
{
    scan_result_over(END, |height| (CHAIN, leaves_at(height)), detected).await
}

/// Blocks 1 and 2 each carry one full leaf chunk; the rest are empty.
async fn scan_result(fork: u8, detected: &[u64]) -> ScanResult {
    scan_result_over(
        END,
        |height| {
            let n = if height <= 2 { PER_BLOCK } else { 0 };
            (fork, seeded_tx_leaves(fork, height, n))
        },
        detected
            .iter()
            .copied()
            .map(|index| detection(fork, index))
            .collect(),
    )
    .await
}

/// The genesis both forks share. Not empty: a store whose only block is
/// an empty genesis resumes as a fresh one, and the ingest would then
/// ask the fixture's unreachable daemon for it after a rollback or a
/// rebuild.
fn genesis_leaves() -> std::sync::Arc<Vec<crate::scan::OwnedTxLeaves>> {
    seeded_tx_leaves(CHAIN, 0, PER_BLOCK)
}

/// An engine whose tree holds the genesis, so the ingest under test
/// starts at the scan's own range and asks the daemon for nothing.
pub(super) async fn engine_at_genesis(seed: u8) -> (tempfile::TempDir, Engine<SoloSigner>) {
    let (tmp, engine) = non_staker_engine(seed);
    ingest_genesis(&engine).await;
    (tmp, engine)
}

/// Ingest the genesis into `engine`'s tree ([`engine_at_genesis`]), for a
/// test that opened its wallet itself.
pub(super) async fn ingest_genesis(engine: &Engine<SoloSigner>) {
    engine
        .curve_tree
        .ingest(test_block_link(BlockHeight::ZERO), genesis_leaves())
        .await
        .expect("the genesis ingests");
}

/// What the tree says of `pair` now — the sync a spend would make.
pub(super) async fn probe(
    engine: &Engine<SoloSigner>,
    pair: OwnedOutput,
) -> shekyl_curve_tree::OwnershipSync {
    engine
        .curve_tree
        .sync_owned(vec![pair])
        .await
        .expect("sync on a live actor")
}

/// One scan result spans everything from the ledger's height to the tip,
/// so an output can be found and drained inside it. The ingest registers
/// what the result detected before it folds, and the fold captures the
/// output's chunk as it closes: afterwards the pair is held and served,
/// and nothing is owed.
///
/// Registered after the ingest instead, the same output is a late
/// registration — `after_drain == 1` here, and a rebuild of its chunk.
#[tokio::test(flavor = "multi_thread")]
async fn an_output_found_and_drained_within_one_scan_result_is_captured_as_it_folds() {
    let (_tmp, engine) = engine_at_genesis(SEED_MULT.wrapping_add(2)).await;
    let mut result = scan_result(CHAIN, &[5]).await;
    let pair = detected_output(&result.new_transfers[0]);

    let ingest = engine
        .ingest_scan_result_into_curve_tree(&mut result)
        .await
        .expect("the scan result ingests");
    assert_eq!(
        (ingest.before_drain, ingest.after_drain),
        (1, 0),
        "offered before its leaf was in the tree"
    );
    assert_eq!(ingest.reconciliation, None, "so nothing was owed");

    // And the fold did capture it: held, drained and served, with
    // nothing left for a reconciliation to write.
    let after = probe(&engine, pair).await;
    assert_eq!(after.already_held, 1);
    assert_eq!(after.reconciliation, None);
}

/// A detection the same result saw spent is held while the spend is
/// inside the tree's rollback margin, because a reorg there makes it
/// spendable again; once the spend is that deep it is offered no more,
/// and the tree's sweep deletes its captures.
///
/// The shallow half is ingested: the ingest registers the pair, so the
/// probe finds it held. The control is the test above, without the spend.
#[tokio::test(flavor = "multi_thread")]
async fn a_detection_spent_within_the_same_result_is_held_until_the_spend_is_final() {
    let (_tmp, engine) = engine_at_genesis(SEED_MULT.wrapping_add(3)).await;
    let mut result = scan_result(CHAIN, &[5]).await;
    let pair = detected_output(&result.new_transfers[0]);
    let spent_at = BlockHeight::from_raw(3);
    result.spent_key_images.push(crate::scan::KeyImageObserved {
        block_height: spent_at,
        key_image: *result.new_transfers[0].output.key_image(),
        containing_tx_hash: shekyl_types::TxHash::from_bytes([0x33; 32]),
    });
    let set = engine
        .owned_outputs(&result)
        .await
        .expect("the ledger owner runs");
    assert_eq!(set.outputs, vec![pair], "a shallow spend is held");

    // The edge: with the result's last block `margin` above the spend, the
    // spend's block is the deepest a reorg still replaces; one block later
    // it is past every reorg.
    let mut deep = scan_result(CHAIN, &[5]).await;
    deep.spent_key_images = result.spent_key_images.clone();
    let last_reachable = BlockHeight::from_raw(
        spent_at.to_raw() + shekyl_curve_tree::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS,
    );
    deep.processed_height_range.end = last_reachable;
    let set = engine
        .owned_outputs(&deep)
        .await
        .expect("the ledger owner runs");
    assert_eq!(
        set.outputs,
        vec![pair],
        "a spend a full-depth reorg still replaces is held"
    );
    deep.processed_height_range.end = last_reachable.saturating_add(BlockCount::ONE);
    let set = engine
        .owned_outputs(&deep)
        .await
        .expect("the ledger owner runs");
    assert!(set.outputs.is_empty(), "a final spend is not offered");

    engine
        .ingest_scan_result_into_curve_tree(&mut result)
        .await
        .expect("the scan result ingests");
    let after = probe(&engine, pair).await;
    assert_eq!(after.already_held, 1, "the ingest registered it");
}

/// One detection of block 1, as a scan result that merges onto a fresh
/// wallet.
fn one_detection_result(detected: DetectedTransfer) -> ScanResult {
    let mut merged = ScanResult::empty_at(BlockHeight::ZERO, None);
    merged.processed_height_range = BlockHeight::ZERO..BlockHeight::from_raw(2);
    merged.block_hashes = vec![
        (BlockHeight::ZERO, fork_hash(CHAIN, 0)),
        (
            BlockHeight::from_raw(1),
            shekyl_types::BlockHash::from_bytes([0x11; 32]),
        ),
    ];
    merged.new_transfers = vec![detected];
    merged
}

/// A merged row carries its handle, and the handle is the key owner's:
/// the derivation under this wallet's view secret for the row's
/// transaction and index. The engine holds no view secret to derive it
/// from; the expected value here comes from the seed.
#[tokio::test(flavor = "multi_thread")]
async fn a_merged_row_carries_the_key_owners_handle() {
    let multiplier = SEED_MULT.wrapping_add(11);
    let (_tmp, engine) = non_staker_engine(multiplier);
    let detected = detection(CHAIN, 5);
    let (tx_hash, index) = {
        let output = detected.output.wallet_output();
        (output.transaction(), output.index_in_transaction())
    };
    engine
        .apply_scan_result(one_detection_result(detected))
        .await
        .expect("the row merges")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    let (_master, keys) = shekyl_crypto_pq::account::account_from_seed(
        &crate::engine::test_support::fixed_seed(multiplier),
        shekyl_crypto_pq::account::Network::Stagenet,
    )
    .expect("the test seed derives an account");
    let expected = shekyl_crypto_pq::handle::derive_output_handle(
        keys.view_sk.as_canonical_bytes(),
        &tx_hash,
        index,
    );
    let state = engine.ledger.state_copy();
    let row = state
        .ledger
        .ledger
        .transfers
        .first()
        .expect("the merged row");
    assert_eq!(row.output_handle, Some(expected));
    assert!(row.source_ciphertext.is_some(), "and its ciphertext");
}

/// A merge that finds the key owner stopped says so and merges nothing:
/// no row without its handle, and the wallet's position where it was.
/// A merge that detected nothing asks the key owner nothing, so it still
/// merges: the control.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_with_the_key_owner_stopped_merges_nothing() {
    let (_tmp, engine) = non_staker_engine(SEED_MULT.wrapping_add(12));
    engine.key.stop_for_test().await;

    let refused = engine
        .apply_scan_result(one_detection_result(detection(CHAIN, 5)))
        .await;
    assert!(
        matches!(refused, Err(RefreshError::KeyOwnerStopped(_))),
        "{:?}",
        refused.map(|_seal| ())
    );
    let state = engine.ledger.state_copy();
    assert!(state.ledger.ledger.transfers.is_empty(), "no row merged");
    assert_eq!(state.ledger.ledger.tip, None, "the position did not move");

    let mut empty = ScanResult::empty_at(BlockHeight::ZERO, None);
    empty.processed_height_range = BlockHeight::ZERO..BlockHeight::from_raw(1);
    empty.block_hashes = vec![(BlockHeight::ZERO, fork_hash(CHAIN, 0))];
    engine
        .apply_scan_result(empty)
        .await
        .expect("a batch with no detection asks the key owner nothing")
        .expect("the merge seals");
}

/// A batch that detected one more output than the key owner takes in a
/// message is asked in two parts, and every output still gets its own
/// handle: one residue entry per position, each the derivation for that
/// position, the one past the bound included.
#[tokio::test(flavor = "multi_thread")]
async fn a_batch_over_the_bound_gets_every_outputs_own_handle() {
    use crate::engine::merge::detected_positions;
    use crate::engine::traits::key::MAX_OUTPUT_POSITIONS;

    let multiplier = SEED_MULT.wrapping_add(13);
    let (_tmp, engine) = non_staker_engine(multiplier);
    let last = u64::try_from(MAX_OUTPUT_POSITIONS).expect("the bound fits");
    let mut result = one_detection_result(detection(CHAIN, 0));
    result.new_transfers = (0..=last).map(|index| detection(CHAIN, index)).collect();

    let residue = engine
        .detection_residue(&result)
        .await
        .expect("the key owner runs");
    assert_eq!(residue.len(), MAX_OUTPUT_POSITIONS + 1);

    let (_master, keys) = shekyl_crypto_pq::account::account_from_seed(
        &crate::engine::test_support::fixed_seed(multiplier),
        shekyl_crypto_pq::account::Network::Stagenet,
    )
    .expect("the test seed derives an account");
    for position in detected_positions(&result) {
        let expected = shekyl_crypto_pq::handle::derive_output_handle(
            keys.view_sk.as_canonical_bytes(),
            &position.0,
            position.1.to_raw(),
        );
        assert_eq!(residue[&position].handle, expected, "{position:?}");
    }
}

/// The residue takes one handle per detected output. Another number is
/// refused, so no row merges without its handle or with another row's.
#[test]
fn a_residue_with_another_number_of_handles_is_refused() {
    use crate::engine::merge::{collect_detection_residue, detected_positions};

    let result = one_detection_result(detection(CHAIN, 5));
    let positions = detected_positions(&result);
    assert_eq!(positions.len(), 1);
    let handle = shekyl_crypto_pq::handle::derive_output_handle(
        &[7u8; 32],
        &positions[0].0,
        positions[0].1.to_raw(),
    );
    let residue = collect_detection_residue(&result, &[handle]).expect("one each");
    assert_eq!(residue[&positions[0]].handle, handle);

    let refused = |handles: &[_]| {
        matches!(
            collect_detection_residue(&result, handles),
            Err(RefreshError::InternalInvariantViolation { .. })
        )
    };
    assert!(refused(&[]), "a handle short");
    assert!(refused(&[handle, handle]), "a handle over");
}

/// A ledger row at or above the result's range is one the result
/// re-derives, so it is left to the result's own detections: offered
/// from the ledger it would be a pair the merge is about to rewind.
/// Below the range it is offered, which is the control.
#[tokio::test(flavor = "multi_thread")]
async fn a_ledger_row_the_result_supersedes_is_not_offered_from_the_ledger() {
    let (_tmp, engine) = non_staker_engine(SEED_MULT.wrapping_add(6));
    let detected = detection(CHAIN, 5);
    let pair = detected_output(&detected);
    let mut merged = ScanResult::empty_at(BlockHeight::ZERO, None);
    merged.processed_height_range = BlockHeight::ZERO..BlockHeight::from_raw(2);
    merged.block_hashes = vec![
        (BlockHeight::ZERO, fork_hash(CHAIN, 0)),
        (
            BlockHeight::from_raw(1),
            shekyl_types::BlockHash::from_bytes([0x11; 32]),
        ),
    ];
    merged.new_transfers = vec![detected];
    engine
        .apply_scan_result(merged)
        .await
        .expect("the row merges")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    let from = async |start: u64| {
        engine
            .owned_outputs(&ScanResult::empty_at(BlockHeight::from_raw(start), None))
            .await
            .expect("the ledger owner runs")
            .outputs
    };
    assert_eq!(from(2).await, vec![pair], "a row below the range is held");
    assert!(
        from(1).await.is_empty(),
        "a row at the range start is the result's to re-derive"
    );

    // A row the result saw spent is not offered either, though the
    // merge has not flagged it yet: the ingest runs first. The runtime
    // scanner computes every row's key image; the test detection carries
    // the fixture sentinel, so the row is given one the way a view-only
    // wallet's rederivation does.
    let key_image = KeyImage::from_bytes([0x5e; 32]);
    engine.ledger.with_state(move |state| {
        let crate::engine::local_ledger::LedgerState {
            ledger, indexes, ..
        } = state;
        indexes.set_key_image(&mut ledger.ledger, 0, key_image);
    });
    let mut spending = ScanResult::empty_at(BlockHeight::from_raw(2), None);
    spending
        .spent_key_images
        .push(crate::scan::KeyImageObserved {
            block_height: BlockHeight::from_raw(2),
            key_image,
            containing_tx_hash: shekyl_types::TxHash::from_bytes([0x44; 32]),
        });
    let set = engine
        .owned_outputs(&spending)
        .await
        .expect("the ledger owner runs");
    assert_eq!(
        set.outputs,
        vec![pair],
        "a row whose spend this result observed is held while the spend is shallow"
    );
    let reachable_at =
        BlockHeight::from_raw(2 + shekyl_curve_tree::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS);
    let final_at = reachable_at.saturating_add(BlockCount::ONE);
    spending.processed_height_range.end = reachable_at;
    let set = engine
        .owned_outputs(&spending)
        .await
        .expect("the ledger owner runs");
    assert_eq!(
        set.outputs,
        vec![pair],
        "held while a full-depth reorg still replaces the spend"
    );
    spending.processed_height_range.end = final_at;
    let set = engine
        .owned_outputs(&spending)
        .await
        .expect("the ledger owner runs");
    assert!(set.outputs.is_empty(), "and not once it is final");

    // The same, from the merge's own flag, on a result that starts past
    // the spend: held while the spend is in flight (no height) or a reorg
    // still replaces it, offered no more once it is final.
    let flag = |height: Option<u64>| {
        engine.ledger.with_state(move |state| {
            let td = state.ledger.ledger.transfer_mut(0).expect("the merged row");
            td.spent = true;
            td.spent_height = height.map(BlockHeight::from_raw);
        });
    };
    let from_to = async |start: u64, end: BlockHeight| {
        let mut result = ScanResult::empty_at(BlockHeight::from_raw(start), None);
        result.processed_height_range.end = end;
        engine
            .owned_outputs(&result)
            .await
            .expect("the ledger owner runs")
    };
    flag(None);
    assert_eq!(
        from_to(3, final_at).await.outputs,
        vec![pair],
        "a spend in flight is held"
    );
    flag(Some(2));
    assert_eq!(
        from_to(3, BlockHeight::from_raw(3)).await.outputs,
        vec![pair]
    );
    assert_eq!(from_to(3, reachable_at).await.outputs, vec![pair]);
    assert!(from_to(3, final_at).await.outputs.is_empty());

    // A reorg's result starts at the fork and runs to the tip. The flagged
    // spend at the fork is one the merge is about to rewind, so however far
    // past it the result runs, the flag does not make it final: this
    // result did not see the spend, and the row is held.
    let far = final_at.saturating_add(BlockCount::from_raw(1_000));
    assert_eq!(
        from_to(2, far).await.outputs,
        vec![pair],
        "a spend the result re-derives is not judged by the ledger's flag"
    );
}

/// The load reads the same edge from the saved tip, the last block it has
/// seen: a spend `depth − 1` below the tip is one a full-depth reorg
/// replaces (the chain keeps the fork block and replaces at most `depth`
/// above it), so the block `depth` below the tip is the first final one.
#[tokio::test(flavor = "multi_thread")]
async fn the_load_holds_a_spend_until_it_is_below_every_reorg() {
    let (_tmp, engine) = non_staker_engine(SEED_MULT.wrapping_add(7));
    let detected = detection(CHAIN, 5);
    let pair = detected_output(&detected);
    let mut merged = ScanResult::empty_at(BlockHeight::ZERO, None);
    merged.processed_height_range = BlockHeight::ZERO..BlockHeight::from_raw(2);
    merged.block_hashes = vec![
        (BlockHeight::ZERO, fork_hash(CHAIN, 0)),
        (
            BlockHeight::from_raw(1),
            shekyl_types::BlockHash::from_bytes([0x11; 32]),
        ),
    ];
    merged.new_transfers = vec![detected];
    engine
        .apply_scan_result(merged)
        .await
        .expect("the row merges")
        .expect("the merge seals")
        .write()
        .expect("the seal writes");

    let depth = shekyl_curve_tree::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS;
    let spent_at = BlockHeight::from_raw(2);
    let loaded_at = |synced: u64| {
        engine.ledger.with_state(move |state| {
            state.ledger.ledger.tip = Some(shekyl_engine_state::BlockchainTip::new(
                BlockHeight::from_raw(synced),
                shekyl_types::BlockHash::from_bytes([0x7E; 32]),
            ));
            let td = state.ledger.ledger.transfer_mut(0).expect("the merged row");
            td.spent = true;
            td.spent_height = Some(spent_at);
            // A spent row names the key image that spent it; the copy
            // below goes through the ledger's codec, which refuses one
            // without.
            td.key_image = Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
                [0x33; 32],
            ));
        });
        let state = engine.ledger.state_copy();
        let seals = super::PersonaSeals::at_load(
            &engine.persistence,
            engine.state_wrap_key(),
            &engine.pending_at_open,
        );
        super::held_at_load(&state.ledger, &seals).outputs
    };
    assert_eq!(
        loaded_at(spent_at.to_raw() + depth - 1),
        vec![pair],
        "a spend a full-depth reorg still replaces is held"
    );
    assert!(
        loaded_at(spent_at.to_raw() + depth).is_empty(),
        "a spend `depth` below the saved tip is final"
    );
}

/// A reorg rebinds gindexes, so the registration is made after the
/// ingest's rollback: the new chain's pair is judged against the chain
/// being kept, registers, and is captured as it folds.
///
/// Offered before the rollback it would be compared with the old
/// chain's leaf at that gindex, reported stale and dropped, and the
/// probe would read `after_drain == 1`.
#[tokio::test(flavor = "multi_thread")]
async fn a_reorged_result_registers_against_the_chain_it_keeps() {
    let (_tmp, engine) = engine_at_genesis(SEED_MULT.wrapping_add(4)).await;
    let mut before = scan_result(CHAIN, &[5]).await;
    let old = detected_output(&before.new_transfers[0]);
    engine
        .ingest_scan_result_into_curve_tree(&mut before)
        .await
        .expect("the first chain ingests");

    let mut reorg = scan_result(OTHER_CHAIN, &[5]).await;
    reorg.reorg_rewind = Some(crate::scan::ReorgRewind {
        fork_height: BlockHeight::from_raw(1),
    });
    let new = detected_output(&reorg.new_transfers[0]);
    assert_eq!(old.0, new.0, "one gindex");
    assert_ne!(old.1, new.1, "two outputs");
    let ingest = engine
        .ingest_scan_result_into_curve_tree(&mut reorg)
        .await
        .expect("the reorg rolls back and ingests the new chain");
    assert!(
        ingest.stale.is_empty(),
        "judged once the old chain's leaf was gone"
    );
    assert_eq!((ingest.before_drain, ingest.after_drain), (1, 0));
    assert_eq!(ingest.reconciliation, None);

    let after = probe(&engine, new).await;
    assert_eq!(
        after.already_held, 1,
        "and captured as the new chain folded"
    );
    assert_eq!(after.reconciliation, None);
    assert_eq!(
        probe(&engine, old).await.stale,
        vec![old.0],
        "the old chain's pair is what is stale now"
    );
}

#[path = "ownership_reconcile_tests.rs"]
mod reconcile;

/// A client rebuilt in place starts with an empty registry. The
/// registration is inside the recovering ingest, so the retry re-offers
/// the set to the rebuilt client before it folds anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuilt_client_is_re_offered_the_set_before_it_folds() {
    let (_tmp, engine) = engine_at_genesis(SEED_MULT.wrapping_add(5)).await;
    let mut result = scan_result(CHAIN, &[5]).await;
    let pair = detected_output(&result.new_transfers[0]);

    engine.curve_tree.poison_for_test().await;
    let ingest = engine
        .ingest_scan_result_with_recovery(&mut result)
        .await
        .expect("the poisoned client is rebuilt and the retry ingests");
    assert_eq!(
        (ingest.before_drain, ingest.after_drain),
        (1, 0),
        "the retry offered the set to the rebuilt client before folding"
    );
    assert_eq!(ingest.reconciliation, None);

    let after = probe(&engine, pair).await;
    assert_eq!(after.already_held, 1);
    assert_eq!(after.reconciliation, None);
}

// ---------------------------------------------------------------------------
// The load step (Rick, 2026-12-06): what a send can spend is derived from the
// wallet's persisted state when it loads, and its offer is the sweep's first
// complete one.
// ---------------------------------------------------------------------------

/// A block-2 output of the fixture chain: its own leaf chunk, shared with no
/// block-1 output, so a sweep of its captures shows.
fn block_two_output(index: u64) -> OwnedOutput {
    (
        shekyl_curve_tree::Gindex::from_raw(2 * PER_BLOCK + index),
        shekyl_curve_tree::OneTimePubkey::from_bytes(seeded_output_key(CHAIN, 2, index)),
    )
}

/// A wallet as a refresh leaves it: the fixture chain ingested, its one
/// detection captured as it folded and, when `saved` is true, merged into the
/// ledger. Then `stray`, an output only this session registered, so its
/// captures are ones the persisted state does not name — what an open's
/// sweep takes, when it sweeps.
///
/// With `saved` false the ledger stays at the genesis while the tree holds
/// the whole range: a process that ended between the tree's commits and the
/// ledger's save.
async fn refreshed_wallet(
    seed: u8,
    saved: bool,
) -> (
    tempfile::TempDir,
    Engine<SoloSigner>,
    OwnedOutput,
    OwnedOutput,
) {
    let (tmp, engine) = engine_at_genesis(seed).await;
    let mut result = scan_result(CHAIN, &[5]).await;
    let held = detected_output(&result.new_transfers[0]);
    engine
        .ingest_scan_result_into_curve_tree(&mut result)
        .await
        .expect("the scan result ingests");
    if saved {
        // The tree holds genesis, and so has the ledger scanned it: the
        // result continues from block 1 with genesis as its parent.
        engine.ledger.with_state(|state| {
            crate::engine::scan_floor::anchor_ledger_block(
                &mut state.ledger.ledger,
                crate::engine::scan_floor::AnchorBlock::new(
                    BlockHeight::ZERO,
                    fork_hash(CHAIN, 0),
                    shekyl_types::BlockHash::NULL,
                ),
            )
            .expect("an empty ledger anchors at genesis");
        });
        engine
            .apply_scan_result(result)
            .await
            .expect("the result merges")
            .expect("the merge seals")
            .write()
            .expect("the seal writes");
    }
    let stray = block_two_output(7);
    let late = probe(&engine, stray).await;
    assert_eq!(
        late.reconciliation.map(|r| r.chunks_written),
        Some(1),
        "the stray output's leaf chunk is captured this session"
    );
    (tmp, engine, held, stray)
}

/// End the process the way a kill after a save does: the state saved, the
/// actors stopped, no close. Then open the wallet again, as a new process.
async fn kill_and_reopen(
    tmp: &tempfile::TempDir,
    engine: Engine<SoloSigner>,
) -> Engine<SoloSigner> {
    use crate::engine::OpenedEngine;
    let network = engine.network();
    engine.persist_for_close().await.expect("the state saves");
    engine.release().await;
    let opened = Engine::<SoloSigner>::open_full(
        &tmp.path().join("wallet"),
        &crate::engine::test_support::test_creds(),
        network,
        crate::engine::test_support::dummy_daemon(),
        shekyl_engine_file::SafetyOverrides::none(),
    )
    .expect("the wallet reopens");
    match opened {
        OpenedEngine::Loaded(engine) => engine,
        OpenedEngine::Restored { wallet, .. } => wallet,
    }
}

/// Whether `pair`'s captures survived the open: re-offered now, it is a
/// late registration either way (the open did not name it), and the
/// reconciliation writes a chunk only if the open's sweep took it.
async fn rebuilt_on_reoffer(engine: &Engine<SoloSigner>, pair: OwnedOutput) -> usize {
    let sync = probe(engine, pair).await;
    assert_eq!(sync.after_drain, 1, "the open did not register {pair:?}");
    sync.reconciliation
        .expect("a late registration reconciles")
        .chunks_written
}

/// A reopened wallet serves what it holds before any refresh: the send's
/// selection and the balance's published copy both read the output as
/// ready the moment the open returns.
///
/// Red edits: delete `load_ownership`'s call in `Engine::assemble`, and
/// both reads are empty; delete the publication in `CurveTreeHandle::spawn`,
/// and the balance's copy is `None` while the actor's own read is right.
#[tokio::test(flavor = "multi_thread")]
async fn a_reopened_wallet_serves_what_it_holds_before_any_refresh() {
    let (tmp, engine, held, _) = refreshed_wallet(SEED_MULT.wrapping_add(7), true).await;
    let engine = kill_and_reopen(&tmp, engine).await;

    // The published copy first: a read through the actor publishes too.
    let published = engine
        .curve_tree
        .published_readiness()
        .expect("the load's readiness is published at spawn");
    assert!(
        published.ready.contains(&held),
        "the balance's copy serves it"
    );
    let read = engine
        .curve_tree
        .spend_readiness()
        .await
        .expect("a live actor answers");
    assert!(read.ready.contains(&held), "the send's read serves it");
}

/// Kill between a send's accept and the next refresh, reopen: nothing the
/// held send needs is swept, and the open's sweep did run — the stray
/// output's captures are gone.
///
/// The accept's own state is what persists: the journal row carrying the
/// input, its ledger row unspent. The open's offer names that row, so the
/// input stays registered and resolved over the captures the store kept.
///
/// Red edit: drop rows a lock-bearing journal row carries from
/// `held_at_load`, and the input is neither ready nor kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_kill_between_accept_and_refresh_sweeps_nothing_the_held_send_needs() {
    let (tmp, engine, held, stray) = refreshed_wallet(SEED_MULT.wrapping_add(8), true).await;
    engine.ledger.with_state(move |state| {
        state.ledger.send_journal.rows.insert(
            [0x8a; 32],
            shekyl_engine_state::SendRecord {
                signer: shekyl_engine_state::KeySet::Principal,
                dispatched_at_height: BlockHeight::from_raw(END - 1),
                reference_height: BlockHeight::from_raw(END - 1),
                fee: 1,
                recipients: Vec::new(),
                change_amount: 0,
                inputs: vec![shekyl_engine_state::SendInputRef {
                    gindex: held.0.to_raw(),
                    amount: 1_000,
                }],
                lock_baseline: Some(END - 1),
                state: shekyl_engine_state::SendState::Dispatched,
                tx_bytes: None,
            },
        );
    });
    let engine = kill_and_reopen(&tmp, engine).await;

    let read = engine
        .curve_tree
        .spend_readiness()
        .await
        .expect("a live actor answers");
    assert!(
        read.ready.contains(&held),
        "the held send's input is registered and resolved over its kept captures"
    );
    let after = probe(&engine, held).await;
    assert_eq!(after.already_held, 1);
    assert_eq!(
        after.reconciliation, None,
        "nothing of it was swept to rebuild"
    );
    assert_eq!(
        rebuilt_on_reoffer(&engine, stray).await,
        1,
        "the open's offer was whole and swept what nothing held needs"
    );
}

/// An open with a persona seal it cannot read sweeps nothing: the stray
/// output's captures survive it, where the whole open above takes them.
///
/// Red edit: make `load_ownership`'s offer whole regardless of the seals,
/// and the stray output's chunk is rebuilt.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_with_an_unreadable_persona_seal_sweeps_nothing() {
    let (tmp, engine, held, stray) = refreshed_wallet(SEED_MULT.wrapping_add(9), true).await;
    engine
        .persistence()
        .save_pscan_state(engine.state_wrap_key().as_bytes(), b"not a scan state")
        .expect("seal bytes the decoder refuses");
    let engine = kill_and_reopen(&tmp, engine).await;

    let read = engine
        .curve_tree
        .spend_readiness()
        .await
        .expect("a live actor answers");
    assert!(
        read.ready.contains(&held),
        "the ledger's outputs still load"
    );
    assert_eq!(
        rebuilt_on_reoffer(&engine, stray).await,
        0,
        "nothing was swept"
    );
}

/// A tree ahead of the saved ledger holds captures only the rescan of the
/// unsaved blocks will name, so the open sweeps nothing until a refresh.
///
/// Red edit: drop the tree-tip condition from `load_ownership`'s `whole`,
/// and the stray output's chunk is rebuilt.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_with_the_tree_ahead_of_the_saved_ledger_sweeps_nothing() {
    let (tmp, engine, held, stray) = refreshed_wallet(SEED_MULT.wrapping_add(10), false).await;
    let engine = kill_and_reopen(&tmp, engine).await;

    assert_eq!(
        rebuilt_on_reoffer(&engine, held).await,
        0,
        "the detection's captures survived the open"
    );
    assert_eq!(
        rebuilt_on_reoffer(&engine, stray).await,
        0,
        "nothing was swept"
    );
}
