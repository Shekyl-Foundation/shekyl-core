// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The connector and the driver (§7 commit 5). The **first** test is the
//! no-restart test, written while the actor was small, as ruled.

use std::num::NonZeroUsize;
use std::sync::Arc;

use kameo::error::SendError;
use redb::ReadableTable;
use shekyl_chain_rules::harness::MockSubstrate;
use shekyl_chain_rules::{
    form, Candidate, CenRow, FormAttempt, FormClaims, InvalidBlock, Locus, ReferenceClaims, Retry,
    RuleSet, StructurallyValid, Verdict,
};
use shekyl_chain_store::codec::{BlockInfo, Canonical, Present};
use shekyl_chain_store::lmdb_order::LmdbHashKey;
use shekyl_chain_store::schema::{BLOCK_INFO, CURVE_TREE_ROOTS, SPENT_KEYS};
use shekyl_chain_store::store::{ConnectState, StoreError, StoreInvariant};
use shekyl_difficulty::{CumulativeDifficulty, SEEDHASH_EPOCH_BLOCKS, SEEDHASH_EPOCH_LAG};
use shekyl_types::{BlockHash, BlockHeight, CurveTreeRoot};
use shekyl_units::AtomicUnits;

use crate::connector::{Apply, Connector, ConnectorArgs, Digest, HashAt, RunEnd, RunFault};
use crate::corpus::CorpusSource;
use crate::metrics::Metrics;
use crate::pipeline::{run, Checkpoint, OfferStop, PipelineConfig, PipelineFault, RunReport};
use crate::schedule::ChainRules;
use crate::sequencer::SequenceError;
use crate::source::{IngestEvent, SequenceNo, Sequenced};
use crate::test_support::{
    at, bare_chain, block_with_nonce, chain, corpus_from, corpus_of, corpus_of_offers,
    corpus_of_reorg, corpus_offering, corpus_offering_then, expected_state, h, key_image,
    open_store, reorg, reorg_of, spent_keys_of, tmp, trace_of, Family, GrownTree, JoinedConnector,
    Scripted, FIRST_SPEND_HEIGHT,
};
use crate::trace::Trace;

/// Regtest without a fixed target: the genesis rules at every height.
const GENESIS_RULES: ChainRules =
    ChainRules::harness_regtest(None, shekyl_chain_rules::CappedEpoch::PRODUCTION);

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).expect("non-zero")
}

/// A config small enough that a few blocks exercise the window and the
/// hasher bound both.
fn cfg(window: usize) -> PipelineConfig {
    PipelineConfig {
        window: nz(window),
        hashers: nz(2),
        digest_each_commit: false,
    }
}

fn substrate() -> Arc<MockSubstrate> {
    Arc::new(MockSubstrate::default())
}

/// Form one candidate at `height` under GENESIS with the mock substrate,
/// claiming `seed` and the target the production ledger derives over the
/// candidate's parents (`parents`, oldest first, from height 0).
fn formed(
    height: u64,
    candidate: Candidate,
    seed: BlockHash,
    parents: &[&shekyl_wire::Block],
) -> (shekyl_types::BlockHeight, Verdict<StructurallyValid>) {
    let mut ledger = crate::target::TargetLedger::new();
    for (at, parent) in parents.iter().enumerate() {
        let at = h(u64::try_from(at).expect("small"));
        let target = ledger.claim(at, &RuleSet::GENESIS).expect("consistent");
        ledger.extend(at, parent, target).expect("consistent");
    }
    let target = ledger
        .claim(h(height), &RuleSet::GENESIS)
        .expect("consistent");
    let references = match ReferenceClaims::from_headers(&ledger, h(height), &candidate) {
        Ok(references) => references,
        Err(never) => match never {},
    };
    let verdict = form(
        candidate,
        &FormClaims {
            rule_set: &RuleSet::GENESIS,
            seed,
            target,
            references: &references,
            network: shekyl_network::ChainNetwork::HARNESS,
        },
        &MockSubstrate::default(),
        FormAttempt::FIRST,
    )
    .expect("mock substrate forms");
    (h(height), verdict)
}

fn candidate(b: &shekyl_wire::Block, txs: &[shekyl_wire::Transaction]) -> Candidate {
    Candidate::new(b.clone(), txs.to_vec())
}

fn tip_of(path: impl AsRef<std::path::Path>) -> Option<(shekyl_types::BlockHeight, BlockHash)> {
    let path: &std::path::Path = path.as_ref();
    let reopened = open_store(path);
    let tip = reopened
        .begin_read()
        .expect("read")
        .tip()
        .expect("tip")
        .recorded
        .map(|t| (t.height, t.hash));
    drop(reopened);
    tip
}

// ------------------------------------------------------- the first test

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_connector_stays_stopped_after_a_halt_and_does_not_come_back() {
    // RD-Q11: a halt is terminal. Connect genesis, then break the file
    // under the actor (the root row block 1's validation reads), so the
    // validator's view read comes back SI-7 through Fault::View — the
    // supervision table's "halt" row. Every later message is refused as
    // Over; once stopped the actor is not alive and nothing revives it.
    let path = tmp("connector-halt");
    let chain = chain(2);

    // Genesis lands through a first connector, which is then stopped and
    // joined so the store is released; the record is broken; a second
    // connector is spawned on the reopened store and meets the hole.
    {
        let first = JoinedConnector::spawn(ConnectorArgs {
            store: open_store(&path).into(),
            rules: GENESIS_RULES,
            bundle_queued: None,
            ranked: None,
            pool: None,
        });
        let (h0, f0) = formed(0, candidate(&chain[0].0, &chain[0].1), BlockHash::NULL, &[]);
        let applied = first
            .actor
            .ask(Apply(vec![(h0, f0)]))
            .await
            .expect("genesis connects");
        assert_eq!(applied.connected.len(), 1);
        assert!(applied.refused.is_none());
        first.stop_and_join().await;
    }
    // Break the record: curve_tree_roots[1] is what block 1's B5 reads.
    {
        let db = redb::Database::open(&path).expect("open raw");
        let txn = db.begin_write().expect("write");
        {
            let mut roots = txn.open_table(CURVE_TREE_ROOTS).expect("t");
            roots.remove(1u64).expect("remove");
        }
        txn.commit().expect("commit");
    }
    let joined = JoinedConnector::spawn(ConnectorArgs {
        store: open_store(&path).into(),
        rules: GENESIS_RULES,
        bundle_queued: None,
        ranked: None,
        pool: None,
    });
    let connector = joined.actor.clone();

    let (h1, f1) = formed(
        1,
        candidate(&chain[1].0, &chain[1].1),
        chain[0].0.hash(),
        &[&chain[0].0],
    );
    let err = connector
        .ask(Apply(vec![(h1, f1)]))
        .await
        .expect_err("the view read is SI-7 → halt");
    let SendError::HandlerError(RunFault::Store(StoreError::InvariantViolated(row))) = err else {
        panic!("expected the store's violation, got {err:?}");
    };
    assert_eq!(row.row(), 7, "SI-7: the root row is absent below the tip");

    // Over: the same message again is refused with the recorded end, and
    // so is a rewind — the latch is the writer's, not each handler's.
    let (h1b, f1b) = formed(
        1,
        candidate(&chain[1].0, &chain[1].1),
        chain[0].0.hash(),
        &[&chain[0].0],
    );
    let again = connector
        .ask(Apply(vec![(h1b, f1b)]))
        .await
        .expect_err("over");
    assert!(
        matches!(
            again,
            SendError::HandlerError(RunFault::Over(RunEnd::Halted(
                StoreInvariant::CellCorrupt { .. }
            )))
        ),
        "{again:?}"
    );
    let rewind = connector
        .ask(crate::connector::Rewind { to: h(0) })
        .await
        .expect_err("over");
    assert!(
        matches!(rewind, SendError::HandlerError(RunFault::Over(_))),
        "{rewind:?}"
    );
    // Reads stay open on a halted store — and this one meets the same hole
    // the validator did, as SI-7, never as a verdict.
    let digest = connector.ask(Digest).await;
    assert!(
        matches!(
            digest,
            Err(SendError::HandlerError(RunFault::Store(
                StoreError::InvariantViolated(StoreInvariant::CellCorrupt {
                    key: "curve_tree_roots",
                    ..
                })
            )))
        ),
        "{digest:?}"
    );
    assert_eq!(
        connector
            .ask(HashAt { height: h(0) })
            .await
            .expect("a read"),
        Some(chain[0].0.hash()),
        "the hash read stays open too"
    );

    // Stopped stays stopped: no supervisor, no restart.
    connector.stop_gracefully().await.expect("stop");
    connector.wait_for_shutdown().await;
    assert!(!connector.is_alive());
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!connector.is_alive(), "nothing revived the actor");
    let (h1c, f1c) = formed(
        1,
        candidate(&chain[1].0, &chain[1].1),
        chain[0].0.hash(),
        &[&chain[0].0],
    );
    assert!(matches!(
        connector
            .ask(Apply(vec![(h1c, f1c)]))
            .await
            .expect_err("dead"),
        SendError::ActorNotRunning(_)
    ));

    // The halt is not persisted (a restart re-derives it), but block 1
    // never landed. Joined first: shutdown alone does not release the store.
    joined.join().await;
    let reopened = open_store(&path);
    assert_eq!(reopened.connect_state(), ConnectState::Live);
    drop(reopened);
    assert_eq!(tip_of(&path).map(|t| t.0), Some(h(0)));
}

// ------------------------------------------------------------ the run

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corpus_replays_end_to_end_and_the_redb_digest_matches_the_trace_checkpoint() {
    let path = tmp("pipeline-replay");
    let chain = chain(5);
    let trace = Arc::new(trace_of(&chain, true));
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let metrics = Arc::new(Metrics::new());
    let report = run(
        &mut source,
        substrate(),
        Arc::clone(&metrics),
        GENESIS_RULES,
        open_store(&path),
        Arc::clone(&trace),
        cfg(2),
    )
    .await
    .expect("the corpus replays");
    assert_eq!(report.connected.len(), 5);
    assert_eq!(
        report
            .connected
            .iter()
            .map(|(hh, _)| hh.to_raw())
            .collect::<Vec<_>>(),
        vec![0, 1, 2, 3, 4]
    );
    assert!(report.refused.is_none());
    assert_eq!(report.popped(), 0);
    assert_eq!(report.disagreements().count(), 0);
    // The checkpoint after block 4: the redb digest equals the trace's
    // expectation, and both equal the state computed from the chain.
    let Checkpoint { at, ours, theirs } = report.checkpoint.expect("covered-tip checkpoint");
    assert_eq!(at, h(4));
    assert_eq!(ours, theirs, "redb and the baseline checkpoint agree");
    assert_eq!(ours, expected_state(&chain));
    // The measurement carries the concurrency it was taken under.
    assert_eq!(
        report.metrics.concurrency.map(|c| (c.hashers, c.window)),
        Some((2, 2))
    );
    assert_eq!(report.metrics.blocks_formed, 5);
    assert_eq!(tip_of(&path).map(|t| t.0), Some(h(4)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_block_window_records_the_store_digest_at_every_height() {
    let path = tmp("pipeline-height-digests");
    let chain = chain(5);
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let mut config = cfg(1);
    config.digest_each_commit = true;
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        Arc::new(crate::trace::Trace::empty()),
        config,
    )
    .await
    .expect("the corpus replays one block per commit");
    let block_heights: Vec<BlockHeight> = report.digests.keys().copied().collect();
    assert_eq!(block_heights, vec![h(0), h(1), h(2), h(3), h(4)]);
    assert_eq!(
        report.digests[&h(4)],
        expected_state(&chain),
        "the last row is the store's digest of the whole chain"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wider_commit_refuses_to_invent_a_digest_per_height() {
    let path = tmp("pipeline-digest-window");
    let chain = chain(5);
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let mut config = cfg(2);
    config.digest_each_commit = true;
    let fault = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        Arc::new(crate::trace::Trace::empty()),
        config,
    )
    .await
    .expect_err("two blocks in one commit have one digest");
    assert!(
        matches!(fault, PipelineFault::DigestWindow { connected: 2 }),
        "{fault:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_seed_is_a_driver_defect_surfaced_on_first_occurrence() {
    // RD-Q5: the retry path exists (the fault carries Retry::Again(2)) and
    // is exercised here by injection, never by waiting for a bug; the
    // connector surfaces it and stays up.
    let path = tmp("connector-stale-seed");
    let chain = chain(2);
    let connector = Connector::launch(ConnectorArgs {
        store: open_store(&path).into(),
        rules: GENESIS_RULES,
        bundle_queued: None,
        ranked: None,
        pool: None,
    })
    .expect("a test store starts a connector")
    .actor;
    let (h0, f0) = formed(0, candidate(&chain[0].0, &chain[0].1), BlockHash::NULL, &[]);
    connector.ask(Apply(vec![(h0, f0)])).await.expect("genesis");
    let wrong = BlockHash::from_bytes([0xee; 32]);
    let (h1, f1) = formed(
        1,
        candidate(&chain[1].0, &chain[1].1),
        wrong,
        &[&chain[0].0],
    );
    let err = connector
        .ask(Apply(vec![(h1, f1)]))
        .await
        .expect_err("stale seed");
    match err {
        SendError::HandlerError(RunFault::StaleSeed {
            height,
            claimed,
            expected,
            retry,
        }) => {
            assert_eq!(height, h(1));
            assert_eq!(claimed, wrong);
            assert_eq!(expected, chain[0].0.hash());
            assert!(matches!(retry, Retry::Again(a) if a.number() == 2));
        }
        other => panic!("{other:?}"),
    }
    let again = connector.ask(Digest).await;
    assert!(again.is_ok(), "reads are unaffected");
    // The writer stays up: a later Apply with the store's seed connects.
    // Replay treats StaleSeed as run-ending; DRS-X re-forms on this actor.
    let (h1b, f1b) = formed(
        1,
        candidate(&chain[1].0, &chain[1].1),
        chain[0].0.hash(),
        &[&chain[0].0],
    );
    let applied = connector
        .ask(Apply(vec![(h1b, f1b)]))
        .await
        .expect("writer stayed up");
    assert_eq!(applied.connected.len(), 1);
    assert!(applied.refused.is_none());
    connector.stop_gracefully().await.expect("stop");
    connector.wait_for_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_claiming_the_wrong_height_is_a_driver_defect_before_anything_is_judged() {
    // The tuple's height is the source's claim; the chain connects at
    // `tip + 1`. Block 1 is formed correctly and would connect at 1 — the
    // claim says 5. Nothing is judged under height 5's schedule, no facts
    // are composed for it, and the store records nothing: the reply names
    // both heights and the writer stays up (#852 review).
    let path = tmp("connector-height-claim");
    let chain = chain(2);
    let connector = Connector::launch(ConnectorArgs {
        store: open_store(&path).into(),
        rules: GENESIS_RULES,
        bundle_queued: None,
        ranked: None,
        pool: None,
    })
    .expect("a test store starts a connector")
    .actor;
    let (h0, f0) = formed(0, candidate(&chain[0].0, &chain[0].1), BlockHash::NULL, &[]);
    connector.ask(Apply(vec![(h0, f0)])).await.expect("genesis");
    let (_, f1) = formed(
        1,
        candidate(&chain[1].0, &chain[1].1),
        chain[0].0.hash(),
        &[&chain[0].0],
    );
    let err = connector
        .ask(Apply(vec![(h(5), f1)]))
        .await
        .expect_err("a wrong height claim");
    match err {
        SendError::HandlerError(RunFault::HeightClaim {
            claimed,
            connecting,
        }) => {
            assert_eq!(claimed, h(5));
            assert_eq!(connecting, h(1));
        }
        other => panic!("{other:?}"),
    }
    // Nothing connected under the claim, and the writer stays up: the same
    // block under its real height connects.
    let (h1, f1) = formed(
        1,
        candidate(&chain[1].0, &chain[1].1),
        chain[0].0.hash(),
        &[&chain[0].0],
    );
    let applied = connector
        .ask(Apply(vec![(h1, f1)]))
        .await
        .expect("writer stayed up");
    assert_eq!(applied.connected, vec![(h(1), chain[1].0.hash())]);
    assert!(applied.refused.is_none());
    connector.stop_gracefully().await.expect("stop");
    connector.wait_for_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_is_a_verdict_and_the_writer_stays_up() {
    // A verdict is data on Applied. The writer does not go Over, so a
    // later Apply at the same height can still run (DRS-X / mutation family).
    let path = tmp("connector-refusal");
    let chain = chain(2);
    let connector = Connector::launch(ConnectorArgs {
        store: open_store(&path).into(),
        rules: GENESIS_RULES,
        bundle_queued: None,
        ranked: None,
        pool: None,
    })
    .expect("a test store starts a connector")
    .actor;
    let (h0, f0) = formed(0, candidate(&chain[0].0, &chain[0].1), BlockHash::NULL, &[]);
    connector.ask(Apply(vec![(h0, f0)])).await.expect("genesis");
    let refused = InvalidBlock::new(CenRow::A1, Locus::Block);
    let applied = connector
        .ask(Apply(vec![(h(1), Err(refused))]))
        .await
        .expect("a verdict is data");
    assert_eq!(applied.refused, Some((h(1), refused)));
    assert!(applied.connected.is_empty());
    connector.ask(Digest).await.expect("writer is up");
    let (h1, f1) = formed(
        1,
        candidate(&chain[1].0, &chain[1].1),
        chain[0].0.hash(),
        &[&chain[0].0],
    );
    let applied = connector
        .ask(Apply(vec![(h1, f1)]))
        .await
        .expect("writer stayed up");
    assert_eq!(applied.connected.len(), 1);
    connector.stop_gracefully().await.expect("stop");
    connector.wait_for_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_ends_the_run_and_is_a_disagreement_the_report_names() {
    // The refusal reaches the report as a verdict and as a disagreement,
    // so a caller with no register cannot read the run as a pass.
    let path = tmp("pipeline-refusal");
    let main = chain(3);
    // Block 2 chained on a wrong parent: A2 refuses it — before the reward
    // chain, so its coinbase is not priced (`0`).
    let orphan = block_with_nonce(
        CurveTreeRoot::EMPTY,
        2,
        BlockHash::from_bytes([0x77; 32]),
        &[],
        0,
        5,
    );
    let trace = Arc::new(trace_of(&main, false));
    let events = vec![
        IngestEvent::Extend(Box::new(candidate(&main[0].0, &main[0].1))),
        IngestEvent::Extend(Box::new(candidate(&main[1].0, &main[1].1))),
        IngestEvent::Extend(Box::new(candidate(&orphan, &[]))),
    ];
    let mut source = Scripted::new(events);
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        cfg(4),
    )
    .await
    .expect("a refusal is a verdict, not a fault");
    assert_eq!(report.connected.len(), 2);
    let (height, verdict) = report.refused.expect("refused");
    assert_eq!((height, verdict.rule), (h(2), CenRow::A2));
    assert_eq!(
        report.disagreements().collect::<Vec<_>>(),
        vec![crate::pipeline::Disagreement::Refused { height, verdict }]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_records_digest_is_reported_unreached_with_every_record_after_it() {
    // The digest at a record is a barrier: the record is read, its block
    // commits, then the digest is taken. When the record's own block is
    // refused there is no state after it to digest, so it is reported
    // unreached, in order before every later record the run never got to;
    // a record before the refusal keeps its digest.
    let path = tmp("pipeline-refusal-events");
    let main = chain(3);
    let orphan = block_with_nonce(
        CurveTreeRoot::EMPTY,
        2,
        BlockHash::from_bytes([0x77; 32]),
        &[],
        0,
        5,
    );
    let events = vec![
        IngestEvent::Extend(Box::new(candidate(&main[0].0, &main[0].1))),
        IngestEvent::Extend(Box::new(candidate(&main[1].0, &main[1].1))),
        IngestEvent::Extend(Box::new(candidate(&orphan, &[]))),
    ];
    let before = SequenceNo::from_raw(1);
    let at_refusal = SequenceNo::from_raw(2);
    let past = SequenceNo::from_raw(5);
    let mut source = Scripted::new(events);
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        Arc::new(Trace::capturing([before, at_refusal, past])),
        cfg(4),
    )
    .await
    .expect("a refusal is a verdict, not a fault");
    let (height, verdict) = report.refused.expect("refused");
    assert_eq!((height, verdict.rule), (h(2), CenRow::A2));
    assert_eq!(
        report
            .events
            .iter()
            .map(|event| event.record)
            .collect::<Vec<_>>(),
        vec![before],
        "the record before the refusal is digested"
    );
    assert_eq!(report.events_unreached, vec![at_refusal, past]);
    assert_eq!(
        report.disagreements().collect::<Vec<_>>(),
        vec![
            crate::pipeline::Disagreement::Refused { height, verdict },
            crate::pipeline::Disagreement::EventUnreached { record: at_refusal },
            crate::pipeline::Disagreement::EventUnreached { record: past },
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corrupt_record_observed_by_the_validator_halts_through_refuse_corrupt() {
    // SI-10 end to end: replay N + 1 blocks, then lower one recorded
    // cumulative difficulty inside D4's window; the next block's
    // validation observes it, the connector hands it to refuse_corrupt,
    // and the run ends with the halt — never a verdict.
    let path = tmp("pipeline-corrupt");
    let n = shekyl_difficulty::N;
    let n_us = usize::try_from(n).expect("N is small");
    // The subject is the planted work decrease, not the bodies: a chain
    // listing nothing, long enough that block 50 is inside D4's window of
    // `N` at block `N + 1`.
    let chain = bare_chain(n + 2);
    let trace = Arc::new(trace_of(&chain, false));
    let first = corpus_of(&chain[..=n_us]);
    let mut source = CorpusSource::open(std::io::Cursor::new(&first)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        Arc::clone(&trace),
        PipelineConfig::default(),
    )
    .await
    .expect("the first N + 1 blocks replay");
    assert_eq!(report.connected.len(), n_us + 1);

    // Plant: block_info[50].cumulative_difficulty below block 49's.
    plant_work(&path, h(50), 1);

    // The next block, through the pipeline, from a store that already holds
    // the chain (the seed claim asks the store for block 0).
    let rest = corpus_from(h(n + 1), &chain[n_us + 1..=n_us + 1]);
    let mut source = CorpusSource::open(std::io::Cursor::new(&rest)).expect("open");
    let err = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect_err("the validator observes the planted decrease");
    // The store's `write` makes the violation win over anything else the
    // closure returned, so the fault is the SI-10 row itself, at the height
    // the validator's `Corrupt` named.
    match err {
        PipelineFault::Connector(RunFault::Store(StoreError::InvariantViolated(
            StoreInvariant::WorkNotIncreasing { height },
        ))) => {
            assert_eq!(height, 50);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        tip_of(&path).map(|t| t.0),
        Some(h(n)),
        "block N + 1 did not land"
    );
}

/// Rewrite `block_info[height].cumulative_difficulty` in the store at
/// `path`, the way the SI-10 test plants its decrease.
fn plant_work(path: impl AsRef<std::path::Path>, height: shekyl_types::BlockHeight, work: u128) {
    let path: &std::path::Path = path.as_ref();
    let db = redb::Database::open(path).expect("open raw");
    let txn = db.begin_write().expect("write");
    {
        let mut infos = txn.open_table(BLOCK_INFO).expect("t");
        let mut row: BlockInfo = infos
            .get(height.to_raw())
            .expect("g")
            .expect("row")
            .value()
            .decode()
            .expect("decodes");
        row.cumulative_difficulty = CumulativeDifficulty::from_raw(work);
        infos
            .insert(height.to_raw(), row.encoded().as_encoded())
            .expect("plant");
    }
    txn.commit().expect("commit");
}

/// A store whose tip records work that the next target cannot be added to
/// (`u128::MAX`): the sequencer's ledger observes the overflow while
/// recording the next block's claim. It does not panic and does not form
/// the block. With nothing in flight, the writer re-derives at its own next
/// height, observes the same overflow and halts through `refuse_corrupt`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_overflowing_parent_halts_the_writer_on_its_own_observation() {
    let path = tmp("pipeline-overflow");
    let chain = bare_chain(4);
    let trace = Arc::new(trace_of(&chain, false));
    let first = corpus_of(&chain[..3]);
    let mut source = CorpusSource::open(std::io::Cursor::new(&first)).expect("open");
    run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        Arc::clone(&trace),
        PipelineConfig::default(),
    )
    .await
    .expect("the first three blocks replay");
    plant_work(&path, h(2), u128::MAX);

    let rest = corpus_from(h(3), &chain[3..]);
    let mut source = CorpusSource::open(std::io::Cursor::new(&rest)).expect("open");
    let err = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect_err("the writer observes the overflow");
    match err {
        PipelineFault::Connector(RunFault::Store(StoreError::InvariantViolated(
            StoreInvariant::FoldOverflow { cell },
        ))) => assert_eq!(cell, "block_info.cumulative_difficulty"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        tip_of(&path).map(|t| t.0),
        Some(h(2)),
        "block 3 did not land"
    );
}

/// The floor on the claim itself, with another block behind it. `N + 1`
/// blocks six target solvetimes apart, each recording one unit of work,
/// are the window where LWMA-1 used to derive zero and CEN-D6 refused the
/// block and every successor (the rules crate's
/// `cen_d6_a_slow_window_of_minimal_work_floors_at_one` window). LWMA-1
/// now floors at one (`DAA_LWMA1.md` §5.3 step 10): block `N + 1` is
/// claimed at one, formed and connected, and block `N + 2` claims against
/// its header. Red edit: drop step 10, and nothing past `N` lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_window_claims_one_and_the_chain_goes_on() {
    let path = tmp("pipeline-d6-claim");
    let n = shekyl_difficulty::N;
    let n_us = usize::try_from(n).expect("N is small");
    let spacing = 6 * shekyl_difficulty::T_SECONDS;
    // Ends before the mock clock, so CEN-C1 admits every block.
    let start = MockSubstrate::CLOCK.to_raw() - (n + 4) * spacing;
    let mut growing = crate::test_support::Growing::new();
    for _ in 0..n + 3 {
        growing.extend_with(Vec::new(), |root, height, previous, txs, reward| {
            let mut block = block_with_nonce(root, height, previous, txs, reward, 7);
            block.header.timestamp = start + height * spacing;
            block
        });
    }
    let chain = growing.finish();
    let trace = Arc::new(trace_of(&chain, false));
    let first = corpus_of(&chain[..=n_us]);
    let mut source = CorpusSource::open(std::io::Cursor::new(&first)).expect("open");
    run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        Arc::clone(&trace),
        PipelineConfig::default(),
    )
    .await
    .expect("the first N + 1 blocks replay");
    // One unit of work per block: a conforming window (SI-10 holds), slow.
    for height in 0..=n {
        plant_work(&path, h(height), u128::from(height) + 1);
    }

    let rest = corpus_from(h(n + 1), &chain[n_us + 1..]);
    let mut source = CorpusSource::open(std::io::Cursor::new(&rest)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect("the floor's block replays");
    assert_eq!(report.refused, None, "nothing is refused at the floor");
    assert_eq!(
        tip_of(&path).map(|t| t.0),
        Some(h(n + 2)),
        "blocks N + 1 and N + 2 landed past the slow window"
    );
}

/// `ObserveTarget` judges only the height the store connects at next. A
/// height above it is a driver defect (`HeightClaim`) and halts nothing:
/// the writer cannot see that window, and an unseen height is not a hole.
/// At its own next height over a consistent store it replies `Ok`, and the
/// writer stays up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_writer_observes_a_target_only_at_its_own_next_height() {
    let path = tmp("connector-observe-target");
    let chain = bare_chain(3);
    let trace = Arc::new(trace_of(&chain, false));
    let corpus = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&corpus)).expect("open");
    run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect("three blocks replay");
    let joined = JoinedConnector::spawn(ConnectorArgs {
        store: open_store(&path).into(),
        rules: GENESIS_RULES,
        bundle_queued: None,
        ranked: None,
        pool: None,
    });
    let ahead = joined
        .actor
        .ask(crate::connector::ObserveTarget { height: h(5) })
        .await
        .expect_err("a height past the store's next is refused");
    assert!(
        matches!(
            ahead,
            SendError::HandlerError(RunFault::HeightClaim { claimed, connecting })
                if claimed == h(5) && connecting == h(3)
        ),
        "{ahead:?}"
    );
    joined
        .actor
        .ask(crate::connector::ObserveTarget { height: h(3) })
        .await
        .expect("a consistent window at the store's next height");
    joined.actor.ask(Digest).await.expect("the writer is up");
    joined.stop_and_join().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_misaligned_source_is_refused_before_anything_is_formed() {
    // A corpus starting at 5 against an empty store: formed as is, block 5
    // would be judged at height 0 and its refusal read as a verdict.
    let path = tmp("pipeline-misaligned");
    let chain = chain(7);
    let trace = Arc::new(trace_of(&chain, false));
    let bytes = corpus_from(h(5), &chain[5..]);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let err = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        cfg(2),
    )
    .await
    .expect_err("misaligned");
    assert!(
        matches!(
            err,
            PipelineFault::Misaligned {
                source_first,
                store_next
            } if source_first == h(5) && store_next == h(0)
        ),
        "{err:?}"
    );
    assert_eq!(tip_of(&path), None, "nothing was formed or connected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hole_in_the_sources_numbering_is_a_loud_fault_not_a_hang() {
    // A source that skips a number breaks the consecutive contract; the
    // driver says so at the event instead of parking the later item in the
    // sequencer behind a position nothing will fill.
    let path = tmp("pipeline-sequence-hole");
    let chain = chain(3);
    let trace = Arc::new(trace_of(&chain, false));
    let two = SequenceNo::FIRST.next().next();
    let events = vec![
        Sequenced {
            seq: SequenceNo::FIRST,
            event: IngestEvent::Extend(Box::new(candidate(&chain[0].0, &chain[0].1))),
        },
        Sequenced {
            seq: two,
            event: IngestEvent::Extend(Box::new(candidate(&chain[1].0, &chain[1].1))),
        },
    ];
    let mut source = Scripted::numbered(h(0), events);
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        run(
            &mut source,
            substrate(),
            Arc::new(Metrics::new()),
            GENESIS_RULES,
            open_store(&path),
            trace,
            cfg(4),
        ),
    )
    .await
    .expect("the run ends; it does not spin")
    .expect_err("a hole is a fault");
    assert!(
        matches!(
            err,
            PipelineFault::Sequence(SequenceError::NotNext { expected, found })
                if expected == SequenceNo::FIRST.next() && found == two
        ),
        "{err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rewind_pops_behind_the_barrier_and_the_fork_connects() {
    // RD-Q13: Extend 0, 1, 2; Rewind { to: 1 }; Extend 2' (another nonce);
    // Extend 3 on 2'. The rewind is a barrier — 2' is formed only after the
    // pop committed — and the fork's blocks chain onto the rewound tip.
    // Heights are relative to the first spend height `f`: main runs
    // through `f + 1`, the rewind is to `f`, and the fork is `(f + 1)'` and
    // `f + 2` — every block that lists a spend sits where a coinbase has
    // matured for it. The popped block `f + 1` spent block 1's coinbase;
    // the fork's `(f + 1)'` spends it again at the fork's fee (the pop
    // un-spent it — `reorg_of` docs), and `f + 2` spends block 2's.
    let path = tmp("pipeline-rewind");
    let f = FIRST_SPEND_HEIGHT;
    let r = reorg(f + 2, f, 2);
    let main_hashes: Vec<BlockHash> = r.main.iter().map(|(b, _)| b.hash()).collect();
    let (fork_a, fork_b) = (&r.after[at(f + 1)].0, &r.after[at(f + 2)].0);
    assert_ne!(fork_a.hash(), main_hashes[at(f + 1)]);
    // Facts for every height (the fork reuses height `f + 1`'s facts: same
    // root_after by construction).
    let trace = Arc::new(trace_of(&r.after, true));
    let mut events: Vec<IngestEvent> = r
        .main
        .iter()
        .map(|(b, txs)| IngestEvent::Extend(Box::new(candidate(b, txs))))
        .collect();
    events.push(IngestEvent::Rewind { to: h(f) });
    events.extend(
        r.after[at(f + 1)..]
            .iter()
            .map(|(b, txs)| IngestEvent::Extend(Box::new(candidate(b, txs)))),
    );
    let mut source = Scripted::new(events);
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        Arc::clone(&trace),
        cfg(4),
    )
    .await
    .expect("the scripted reorg replays");
    // Main's tip was `f + 1`; the rewind is to `f`: one block popped.
    assert_eq!(report.popped(), 1);
    let connected: Vec<(u64, BlockHash)> = report
        .connected
        .iter()
        .map(|(hh, x)| (hh.to_raw(), *x))
        .collect();
    let mut expected: Vec<(u64, BlockHash)> = main_hashes
        .iter()
        .enumerate()
        .map(|(hh, x)| (hh as u64, *x))
        .collect();
    expected.push((f + 1, fork_a.hash()));
    expected.push((f + 2, fork_b.hash()));
    assert_eq!(connected, expected);
    // The digest after the switch is the fork's, at the checkpoint (the
    // fork's tip).
    let Checkpoint { ours, theirs, .. } = report.checkpoint.expect("covered-tip checkpoint");
    assert_eq!(ours, theirs);
    assert_eq!(ours, expected_state(&r.after));
    assert_eq!(tip_of(&path), Some((h(f + 2), fork_b.hash())));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rewind_across_a_seed_epoch_step_claims_the_seed_from_the_store() {
    // The seed ledger is a window: once block 2113 is formed under seed
    // height 2048, everything below 2048 is forgotten. A rewind to 2111
    // then forms 2112' whose seed height is 0 — a height the ledger no
    // longer holds and the store does. A depth-two reorg at every epoch
    // rollover is routine on a live chain; this run must not end with
    // SeedUnknown. Main 0..=2113, rewind to 2111, fork 2112'..=2114'. The
    // subject is the seed claim, not the bodies: the main chain lists
    // nothing (two thousand real spends would prove nothing more about the
    // ledger); the fork's three blocks spend the coinbases matured for
    // them, as any fork's do.
    let path = tmp("pipeline-rewind-epoch");
    let boundary = SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG + 1; // 2113
    let r = reorg_of(bare_chain(boundary + 1), boundary - 2, 3);
    let trace = Arc::new(trace_of(&r.after, true));
    let bytes = corpus_of_reorg(&r);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig {
            window: PipelineConfig::DEFAULT_WINDOW,
            hashers: nz(4),
            digest_each_commit: false,
        },
    )
    .await
    .expect("the rewind across the epoch step replays");
    assert_eq!(report.rewinds.len(), 1);
    // Main's tip was `boundary`; the rewind is to `boundary − 2`: two popped.
    assert_eq!(
        (report.rewinds[0].to, report.rewinds[0].popped),
        (h(boundary - 2), 2)
    );
    // Every main block connected once, then the fork's three.
    assert_eq!(
        report.connected.len(),
        usize::try_from(boundary + 1 + 3).expect("small")
    );
    // The fork's tip: `boundary − 2 + 3`.
    let Checkpoint { at, ours, theirs } = report.checkpoint.expect("covered-tip checkpoint");
    assert_eq!(at, h(boundary + 1));
    assert_eq!(ours, theirs, "the fork's tip matches its own trace");
    assert_eq!(ours, expected_state(&r.after));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rewind_retracts_the_abandoned_branchs_root_comparisons() {
    // The trace is indexed by height and describes the chain the daemon
    // ended on. Heights the main chain connected past the fork point were
    // compared against the fork's rows; once the rewind pops them, those
    // results are not comparisons against anything and are retracted, and
    // the re-extension compares the canonical blocks afresh (DRS-E3 CTW-5,
    // #878 review).
    //
    // The shape, from the chain's own law. The first block that lists a
    // spend is `f`; the rewind is to `f − 1`, so the first fork block
    // `f'` spends the coinbase main's `f` spent, at the fork's fee: a
    // different body, different outputs. Those outputs enter the tree
    // when they mature — `tx_spendable_age` blocks on, at `f + age` — so
    // the two trees agree through `f + age − 1` and differ from `f + age`.
    // Main runs one block past that divergence (`main_len = f + age + 1`)
    // so a retained comparison at a popped height would have been one the
    // trees disagree on; the fork reaches one block past main's tip.
    let path = tmp("pipeline-rewind-roots");
    let f = FIRST_SPEND_HEIGHT;
    let to = f - 1;
    let age = RuleSet::GENESIS.tx_spendable_age().to_raw();
    let diverges_at = f + age;
    let main_len = diverges_at + 1;
    let fork_len = age + 2;
    let r = reorg(main_len, to, fork_len);
    let main_tree = GrownTree::over(&r.main);
    let fork_tree = GrownTree::over(&r.after);
    assert_eq!(
        main_tree.root_after(h(diverges_at - 1)),
        fork_tree.root_after(h(diverges_at - 1)),
        "below the fork's first matured outputs the two trees are one"
    );
    assert_ne!(
        main_tree.root_after(h(diverges_at)),
        fork_tree.root_after(h(diverges_at)),
        "the fixture's fork grows a different tree once its outputs mature"
    );
    let trace = Arc::new(trace_of(&r.after, true));
    let bytes = corpus_of_reorg(&r);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        cfg(4),
    )
    .await
    .expect("the reorg replays");
    // Main's tip was `f + age`; the rewind is to `f − 1`: `f..=f + age`
    // popped, `age + 1` blocks.
    assert_eq!(report.popped(), age + 1, "{f}..={diverges_at} popped");
    // Every canonical height compared once — not that plus the popped:
    // the popped heights' results are gone, the re-extended ones
    // replaced them.
    assert_eq!(report.roots.compared(), r.after.len() as u64);
    assert_eq!(report.roots.diverged().count(), 0, "{:?}", report.roots);
    // The weights oracle (CEN-G6/G6b) keeps the same discipline: the
    // popped heights' comparisons are retracted with the roots', and the
    // canonical heights compare clean.
    assert_eq!(report.weights.compared(), r.after.len() as u64);
    assert_eq!(report.weights.diverged().count(), 0, "{:?}", report.weights);
    // And the emission oracle (CEN-F14b / G12), the same way.
    assert_eq!(report.emission.compared(), r.after.len() as u64);
    assert_eq!(
        report.emission.diverged().count(),
        0,
        "{:?}",
        report.emission
    );
    assert_eq!(report.disagreements().count(), 0);
    assert_eq!(report.roots.diverged().count(), 0);
    let Checkpoint { ours, theirs, .. } = report.checkpoint.expect("covered-tip checkpoint");
    assert_eq!(ours, theirs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_regtest_corpus_replays_under_a_fixed_difficulty_and_connects() {
    // RD-Q7 through the pipeline: `--fixed-difficulty 7` →
    // `RuleSet::GENESIS.with_levers(Some(7), CappedEpoch::PRODUCTION)`
    // in force at every height, formed and validated under the same set,
    // and connect accepts it (RD-F13's repair) while the CEN-B3 belt lands
    // GENESIS's id. Cumulative work climbs by the fixed target per block.
    let path = tmp("pipeline-fakechain");
    let chain = chain(4);
    let trace = Arc::new(trace_of(&chain, false));
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let rules = ChainRules::harness_regtest(
        std::num::NonZeroU128::new(7),
        shekyl_chain_rules::CappedEpoch::PRODUCTION,
    );
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        rules,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect("a fakechain corpus replays under its own set");
    assert_eq!(report.connected.len(), 4);
    let reopened = open_store(&path);
    let snap = reopened.begin_read().expect("read");
    let shekyl_chain_rules::AtHeight::Recorded(info) = snap.block_info(h(3)).expect("read") else {
        panic!("block 3 recorded");
    };
    // Genesis carries 1 (blockchain.cpp:975), then +7 per block.
    assert_eq!(
        info.cumulative_difficulty,
        CumulativeDifficulty::from_raw(1 + 3 * 7)
    );
    drop(snap);
    drop(reopened);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offers_of_a_heavier_fork_switch_through_the_fork_choice_and_land_where_a_rewind_does() {
    // CF-3 through the real Source: the reorg family's chain again, with
    // the fork written as offers after main's blocks, as a network meets
    // it. No record says switch. The fork choice holds the fork while it
    // is no heavier (`f + 1'..=f + 3'` against main's three), switches at
    // the fourth offer, and the run ends where the rewind's replay ends:
    // the fork's tip, its state and its archival rows, each promoted
    // height's facts compared with the trace's.
    let path = tmp("pipeline-offers");
    let f = FIRST_SPEND_HEIGHT;
    let r = reorg(f + 4, f, 4);
    let trace = Arc::new(trace_of(&r.after, true));
    let bytes = corpus_of_offers(&r);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        cfg(2),
    )
    .await
    .expect("the offers replay");
    assert!(report.rewinds.is_empty(), "no rewind was read");
    // One switch, at the fourth offer: records `0..=f + 3` are main's
    // extends, `f + 4..=f + 7` the four offers.
    assert_eq!(report.switches.len(), 1, "{:?}", report.switches);
    let switch = &report.switches[0];
    assert_eq!(
        switch.record.to_raw(),
        f + 7,
        "the offer that made the fork heavier"
    );
    assert_eq!((switch.fork, switch.depth, switch.tip), (h(f), 3, h(f + 4)));
    assert_eq!(switch.digest, expected_state(&r.after));
    assert_eq!(report.popped(), 3);
    // Every main block, then the fork's four, promoted together.
    let connected: Vec<u64> = report.connected.iter().map(|(hh, _)| hh.to_raw()).collect();
    let expected: Vec<u64> = (0..=f + 3).chain(f + 1..=f + 4).collect();
    assert_eq!(connected, expected);
    // The promoted heights are compared, not skipped: every height of the
    // fork's chain is, once.
    assert_eq!(report.disagreements().count(), 0);
    assert_eq!(report.roots.compared(), f + 5, "every height 0..={}", f + 4);
    let Checkpoint { at, ours, theirs } = report.checkpoint.expect("covered-tip checkpoint");
    assert_eq!(at, h(f + 4));
    assert_eq!(ours, theirs, "the fork's tip matches its own trace");
    let archival = report
        .archival
        .as_ref()
        .expect("archival rows at the checkpoint");
    assert!(
        archival.identical(),
        "{:?}",
        archival.diff.diverged().collect::<Vec<_>>()
    );
}

/// The offers test's chain replayed with the fork offered in `order`.
async fn replay_offering(
    name: &str,
    order: &[usize],
) -> Result<
    RunReport,
    PipelineFault<shekyl_corpus::CorpusFault, <MockSubstrate as crate::pow::Pow>::Fault>,
> {
    let f = FIRST_SPEND_HEIGHT;
    let r = reorg(f + 4, f, 4);
    let trace = Arc::new(trace_of(&r.after, true));
    let bytes = corpus_offering(&r, order);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(tmp(name)),
        trace,
        cfg(2),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_dropped_from_the_tip_of_the_fork_leaves_no_switch() {
    // Negative control: without the fork's last block the fork is three
    // against main's three, never heavier, so the fork choice holds it and
    // nothing switches. Against the switch the full corpus derives (at the
    // fourth offer) the outcome changed: a replay test holding the switch
    // to a manifest goes red.
    let report = replay_offering("pipeline-offers-drop-last", &[0, 1, 2])
        .await
        .expect("the held offers replay");
    assert!(report.switches.is_empty(), "{:?}", report.switches);
    let f = FIRST_SPEND_HEIGHT;
    let connected: Vec<u64> = report.connected.iter().map(|(hh, _)| hh.to_raw()).collect();
    assert_eq!(connected, (0..=f + 3).collect::<Vec<_>>(), "main alone");
    assert!(
        report.checkpoint.is_none(),
        "the fork's tip, which the trace covers, is never reached"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_dropped_from_inside_the_fork_is_refused_as_unlinked() {
    // Negative control: without the fork's first block, its child is
    // offered with a parent the store holds nowhere. The node refuses it
    // (CEN-K2's orphan); the replay stops there, naming the offer.
    let f = FIRST_SPEND_HEIGHT;
    let refused = replay_offering("pipeline-offers-drop-first", &[1, 2, 3])
        .await
        .expect_err("an orphan offer");
    match refused {
        PipelineFault::Offer {
            record,
            stop: OfferStop::Unlinked { .. },
        } => assert_eq!(record.to_raw(), f + 4, "the first offer"),
        other => panic!("not refused as unlinked: {other}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_offers_out_of_order_are_refused_as_unlinked() {
    // Negative control: the fork's first two blocks swapped, so the child
    // arrives before its parent and is refused as an orphan, as it would be
    // live; the corpus carries no order of its own to repair it.
    let f = FIRST_SPEND_HEIGHT;
    let refused = replay_offering("pipeline-offers-swapped", &[1, 0, 2, 3])
        .await
        .expect_err("a child before its parent");
    match refused {
        PipelineFault::Offer {
            record,
            stop: OfferStop::Unlinked { .. },
        } => assert_eq!(record.to_raw(), f + 4, "the child, offered first"),
        other => panic!("not refused as unlinked: {other}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_after_a_switch_is_claimed_from_the_store_and_connects() {
    // Four offers switch the chain (at the fourth), then the fork's fifth
    // block is an `extend` on the new tip. The ledgers dropped the branch
    // the chain left; the claims for the block after the switch read the
    // promoted headers from the store, as a claim past a rewind does, and
    // the run ends at the trace's covered tip with every height compared.
    let f = FIRST_SPEND_HEIGHT;
    let r = reorg(f + 4, f, 5);
    let trace = Arc::new(trace_of(&r.after, true));
    let bytes = corpus_offering_then(&r, &[0, 1, 2, 3], Some(4));
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(tmp("pipeline-offers-then-extend")),
        trace,
        cfg(2),
    )
    .await
    .expect("the switch and the block after it replay");
    assert_eq!(report.switches.len(), 1, "{:?}", report.switches);
    assert_eq!(report.switches[0].tip, h(f + 4));
    assert_eq!(report.connected.last().map(|(hh, _)| *hh), Some(h(f + 5)));
    assert_eq!(report.disagreements().count(), 0);
    assert_eq!(report.roots.compared(), f + 6, "every height 0..={}", f + 5);
    let Checkpoint { at, ours, theirs } = report.checkpoint.expect("covered-tip checkpoint");
    assert_eq!(at, h(f + 5));
    assert_eq!(ours, theirs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extend_on_an_offered_block_that_did_not_become_the_tip_is_refused() {
    // The fork's first three blocks offered: three against main's three,
    // held, no switch. Then the fork's fourth written as an `extend` on the
    // third, which the format takes (its parent is an offered block). The
    // tip is still main's, so the replay judges a block whose parent is not
    // its tip and refuses it (CEN-A2): nothing in the corpus says the chain
    // switched, and nothing is trusted because the corpus wrote it.
    let f = FIRST_SPEND_HEIGHT;
    let r = reorg(f + 4, f, 4);
    let trace = Arc::new(trace_of(&r.after, true));
    let bytes = corpus_offering_then(&r, &[0, 1, 2], Some(3));
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(tmp("pipeline-offers-extend-unswitched")),
        trace,
        cfg(2),
    )
    .await
    .expect("a refusal is a verdict, not a fault");
    assert!(report.switches.is_empty(), "{:?}", report.switches);
    let (at, refused) = report.refused.as_ref().expect("the extend is refused");
    assert_eq!(*at, h(f + 4));
    assert_eq!(
        refused.rule,
        CenRow::A2,
        "its parent is not the tip: {refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_tables_digest_is_taken_at_each_indexed_record_and_held_to_the_trace() {
    // CHAIN_FORGE.md §8: a baseline asked for the digest at an extend's
    // record and at the offer that switches writes it into the trace; a
    // replay against that trace takes the same digests and agrees; one
    // edited digest is a disagreement naming its record; a record the
    // corpus never reaches is one too.
    let f = FIRST_SPEND_HEIGHT;
    let r = reorg(f + 4, f, 4);
    let bytes = corpus_of_offers(&r);
    let at_extend = SequenceNo::from_raw(2);
    let at_switch = SequenceNo::from_raw(f + 7);
    let replay = |name: &'static str, trace: Trace| {
        let bytes = bytes.clone();
        async move {
            let path = tmp(name);
            let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
            let report = run(
                &mut source,
                substrate(),
                Arc::new(Metrics::new()),
                GENESIS_RULES,
                open_store(&path),
                Arc::new(trace),
                cfg(2),
            )
            .await
            .expect("the chain replays");
            (report, path)
        }
    };

    let (captured, path) = replay(
        "pipeline-events-capture",
        Trace::capturing([at_extend, at_switch]),
    )
    .await;
    assert_eq!(
        captured
            .events
            .iter()
            .map(|event| (event.record, event.theirs))
            .collect::<Vec<_>>(),
        vec![(at_extend, None), (at_switch, None)],
        "a capturing trace expects nothing"
    );
    assert_ne!(captured.events[0].ours, captured.events[1].ours);
    assert_eq!(captured.disagreements().count(), 0);
    let store = open_store(&path);
    let written = crate::rebaseline::trace_of(
        &store.begin_read().expect("read"),
        &captured.events,
        Vec::new(),
    )
    .expect("the trace");
    drop(store);
    let trace = Trace::read(std::io::Cursor::new(&written)).expect("reads back");

    let (held, _) = replay("pipeline-events-held", trace.clone()).await;
    assert_eq!(held.events.len(), 2);
    assert!(held
        .events
        .iter()
        .all(|event| event.theirs == Some(event.ours)));
    assert_eq!(held.disagreements().count(), 0, "every digest agrees");

    // One digest edited: the replay names its record.
    let mut edited = written.clone();
    let switch_digest = edited.len() - (1 + 8 + 8 + 8) - 32;
    edited[switch_digest] ^= 0x01;
    let (diverged, _) = replay(
        "pipeline-events-edited",
        Trace::read(std::io::Cursor::new(&edited)).expect("reads"),
    )
    .await;
    assert_eq!(
        diverged.disagreements().collect::<Vec<_>>(),
        vec![crate::pipeline::Disagreement::EventDiverged { record: at_switch }]
    );

    // A record past the corpus: never reached.
    let (short, _) = replay(
        "pipeline-events-unreached",
        Trace::capturing([at_extend, SequenceNo::from_raw(f + 99)]),
    )
    .await;
    assert_eq!(short.events_unreached, vec![SequenceNo::from_raw(f + 99)]);
    assert!(short.disagreements().any(|d| d
        == crate::pipeline::Disagreement::EventUnreached {
            record: SequenceNo::from_raw(f + 99)
        }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reorg_family_replays_through_the_corpus_reader_with_a_digest_after_the_switch() {
    // §3.8 / RD-Q13 through the real Source, over blocks that spend. With
    // `f` the first spend height: main `0..=f + 3`, rewind to `f`, fork
    // `(f + 1)'..=(f + 4)'` — the popped blocks each spent a coinbase, and
    // the fork's re-spend them at its fee. The digest after the switch is
    // the state at `f` exactly as it was when `f` was first the tip (pop
    // symmetry through the actor, spent keys included); the trace
    // checkpoint at the fork's tip (`f + 4`, beyond every pre-switch tip)
    // MATCHes the fork's state.
    let path = tmp("pipeline-reorg-family");
    let f = FIRST_SPEND_HEIGHT;
    let r = reorg(f + 4, f, 4);
    let trace = Arc::new(trace_of(&r.after, true));
    let bytes = corpus_of_reorg(&r);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        cfg(2),
    )
    .await
    .expect("the reorg replays");
    // Main's tip was `f + 3`; the rewind is to `f`: `f + 1..=f + 3` popped.
    assert_eq!(report.popped(), 3, "blocks {}..={} popped", f + 1, f + 3);
    assert_eq!(report.rewinds.len(), 1);
    let sw = &report.rewinds[0];
    assert_eq!((sw.to, sw.popped), (h(f), 3));
    assert_eq!(
        sw.digest,
        expected_state(&r.main[..=at(f)]),
        "pop restored the state at {f}"
    );
    // Every main block once, then the fork's four from `f + 1`.
    let connected: Vec<u64> = report.connected.iter().map(|(hh, _)| hh.to_raw()).collect();
    let expected: Vec<u64> = (0..=f + 3).chain(f + 1..=f + 4).collect();
    assert_eq!(connected, expected);
    let Checkpoint { at, ours, theirs } = report.checkpoint.expect("covered-tip checkpoint");
    assert_eq!(at, h(f + 4));
    assert_eq!(ours, theirs, "the fork's tip matches its own trace");
    assert_eq!(ours, expected_state(&r.after));
    // The checkpoint's other encoding (ARW-25): the redb archival rows
    // against the trace's `0x04` record, at the same height, row for row.
    let archival = report
        .archival
        .as_ref()
        .expect("archival rows at the checkpoint");
    assert_eq!(archival.at, h(f + 4));
    assert!(
        archival.identical(),
        "{:?}",
        archival.diff.diverged().collect::<Vec<_>>()
    );
    assert_eq!(
        archival.diff.rows_equal(),
        u64::try_from(
            GrownTree::over(&r.after)
                .archival_snapshot_after(h(f + 4))
                .row_count()
        )
        .expect("fits"),
        "every row the fixture accrued was compared"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_checkpoint_goes_red_and_the_run_names_it() {
    // The comparator's negative control on the expectation side (rule 47):
    // a trace whose checkpoint is anything but the chain's state DIVERGEs
    // and the report names the disagreement. The store side's controls —
    // one mutation per digested family — follow.
    use crate::trace::{Trace, TraceWriter};
    let path = tmp("pipeline-negative-control");
    let chain = chain(3);
    let trace = {
        let mut w = TraceWriter::new(Vec::new()).expect("header");
        let tree = GrownTree::over(&chain);
        for hh in 0..3u64 {
            w.push_facts(
                h(hh),
                &crate::test_support::facts_at(
                    hh,
                    tree.root_after(h(hh)),
                    tree.weights_of(h(hh)),
                    tree.median_for(h(hh)),
                    tree.coins_generated_at(h(hh)),
                ),
            )
            .expect("facts");
        }
        w.push_checkpoint(&[0xEE; 32]).expect("a wrong checkpoint");
        w.push_archival_snapshot(&tree.archival_snapshot_after(h(2)))
            .expect("the true archival rows: this control is the digest's alone");
        Arc::new(Trace::read(std::io::Cursor::new(w.finish().expect("trailer"))).expect("read"))
    };
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect("the run itself completes; the disagreement is in the report");
    let checkpoint = report.checkpoint.expect("covered-tip checkpoint");
    assert!(!checkpoint.identical(), "DIVERGE");
    assert_eq!(
        report.disagreements().collect::<Vec<_>>(),
        vec![crate::pipeline::Disagreement::Diverged { at: h(2) }]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_recorded_root_at_one_height_goes_red_and_names_the_height() {
    // The root oracle's negative control (rule 47; DRS-E3 CTW-5): a trace
    // whose recorded `root_after` at one interior height is not what the
    // validator derives DIVERGEs at that height — with the checkpoint
    // still matching, because the digest carries only the *live* root —
    // and the report names it. This is exactly the disagreement the
    // covered-tip checkpoint cannot see.
    use crate::pipeline::Disagreement;
    use crate::trace::{Trace, TraceWriter};
    use shekyl_types::CurveTreeRoot;
    let path = tmp("pipeline-root-oracle-control");
    let chain = chain(3);
    let tree = GrownTree::over(&chain);
    let wrong = CurveTreeRoot::from_bytes([0xEE; 32]);
    let trace = {
        let mut w = TraceWriter::new(Vec::new()).expect("header");
        for hh in 0..3u64 {
            let root = if hh == 1 {
                wrong
            } else {
                tree.root_after(h(hh))
            };
            w.push_facts(
                h(hh),
                &crate::test_support::facts_at(
                    hh,
                    root,
                    tree.weights_of(h(hh)),
                    tree.median_for(h(hh)),
                    tree.coins_generated_at(h(hh)),
                ),
            )
            .expect("facts");
        }
        w.push_checkpoint(&expected_state(&chain))
            .expect("the true checkpoint");
        w.push_archival_snapshot(&tree.archival_snapshot_after(h(2)))
            .expect("the true archival rows");
        Arc::new(Trace::read(std::io::Cursor::new(w.finish().expect("trailer"))).expect("read"))
    };
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect("the run itself completes; the disagreement is in the report");
    assert!(
        report.checkpoint.expect("covered tip").identical(),
        "the tip digest agrees: the interior root is invisible to it"
    );
    assert_eq!(
        report.roots.compared(),
        3,
        "every connected height compared"
    );
    assert_eq!(
        report.roots.diverged().copied().collect::<Vec<_>>(),
        vec![crate::pipeline::RootDivergence {
            at: h(1),
            ours: tree.root_after(h(1)),
            theirs: wrong,
        }]
    );
    assert_eq!(
        report.disagreements().collect::<Vec<_>>(),
        vec![Disagreement::RootDiverged { at: h(1) }]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_recorded_median_at_one_height_goes_red_and_names_the_height() {
    // The weights oracle's negative control (rule 47; CEN-G6, slice 7
    // commit 4): a trace whose long-term effective median at one height is
    // not what the chain yields is a disagreement at that height and no
    // other — the checkpoint cannot see it (no median is digested), and
    // the root oracle compares clean. The other two columns are the
    // chain's, so the divergence names the median as the value that moved.
    use crate::pipeline::{Disagreement, RecordedWeightFacts, WeightDivergence};
    use crate::trace::{Trace, TraceWriter};
    use shekyl_types::LongTermWeight;
    let path = tmp("pipeline-weights-oracle-control");
    let chain = chain(3);
    let tree = GrownTree::over(&chain);
    let wrong = LongTermWeight::from_raw(tree.median_for(h(1)).to_raw() + 1);
    let trace = {
        let mut w = TraceWriter::new(Vec::new()).expect("header");
        for hh in 0..3u64 {
            let median = if hh == 1 {
                wrong
            } else {
                tree.median_for(h(hh))
            };
            w.push_facts(
                h(hh),
                &crate::test_support::facts_at(
                    hh,
                    tree.root_after(h(hh)),
                    tree.weights_of(h(hh)),
                    median,
                    tree.coins_generated_at(h(hh)),
                ),
            )
            .expect("facts");
        }
        w.push_checkpoint(&expected_state(&chain))
            .expect("the true checkpoint");
        w.push_archival_snapshot(&tree.archival_snapshot_after(h(2)))
            .expect("the true archival rows");
        Arc::new(Trace::read(std::io::Cursor::new(w.finish().expect("trailer"))).expect("read"))
    };
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect("the run itself completes");
    assert!(
        report.checkpoint.expect("covered tip").identical(),
        "the tip digest agrees: no median is digested"
    );
    assert_eq!(report.roots.diverged().count(), 0);
    assert_eq!(
        report.weights.compared(),
        3,
        "every connected height compared"
    );
    let ours = tree.weights_of(h(1));
    assert_eq!(
        report.weights.diverged().copied().collect::<Vec<_>>(),
        vec![WeightDivergence {
            at: h(1),
            ours: shekyl_chain_rules::Weights {
                medians: shekyl_chain_rules::EffectiveMedian {
                    long_term_effective_median: tree.median_for(h(1)),
                    // A young, light chain: the effective median is the
                    // zone, as the long-term one is.
                    effective_median: shekyl_types::BlockWeight::from_raw(
                        tree.median_for(h(1)).to_raw()
                    ),
                },
                weight: ours.weight,
                long_term_weight: ours.long_term_weight,
            },
            theirs: RecordedWeightFacts {
                weight: ours.weight,
                long_term_weight: ours.long_term_weight,
                long_term_effective_median: wrong,
            },
        }]
    );
    assert_eq!(
        report.disagreements().collect::<Vec<_>>(),
        vec![Disagreement::WeightsDiverged { at: h(1) }]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_recorded_accumulator_at_one_height_goes_red_and_names_the_height() {
    // The emission oracle's negative control (rule 47; CEN-F14b / G12,
    // slice 7 commit 5): a trace whose `coins_generated` at one height is
    // one atomic unit off what the chain's paid rewards sum to is a
    // disagreement at that height and no other — the checkpoint cannot see
    // it (no accumulator is digested), and the root and weights oracles
    // compare clean, so the report names the reward chain and nothing else.
    use crate::pipeline::{Disagreement, EmissionDivergence};
    use crate::trace::{Trace, TraceWriter};
    let path = tmp("pipeline-emission-oracle-control");
    let chain = chain(3);
    let tree = GrownTree::over(&chain);
    let wrong = AtomicUnits::from_raw(tree.coins_generated_at(h(2)).to_raw() + 1);
    let trace = {
        let mut w = TraceWriter::new(Vec::new()).expect("header");
        for hh in 0..3u64 {
            let coins = if hh == 2 {
                wrong
            } else {
                tree.coins_generated_at(h(hh))
            };
            w.push_facts(
                h(hh),
                &crate::test_support::facts_at(
                    hh,
                    tree.root_after(h(hh)),
                    tree.weights_of(h(hh)),
                    tree.median_for(h(hh)),
                    coins,
                ),
            )
            .expect("facts");
        }
        w.push_checkpoint(&expected_state(&chain))
            .expect("the true checkpoint");
        w.push_archival_snapshot(&tree.archival_snapshot_after(h(2)))
            .expect("the true archival rows");
        Arc::new(Trace::read(std::io::Cursor::new(w.finish().expect("trailer"))).expect("read"))
    };
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect("the run itself completes");
    assert!(report.checkpoint.expect("covered tip").identical());
    assert_eq!(report.roots.diverged().count(), 0);
    assert_eq!(report.weights.diverged().count(), 0);
    assert_eq!(
        report.emission.compared(),
        3,
        "every connected height compared"
    );
    let diverged: Vec<EmissionDivergence> = report.emission.diverged().copied().collect();
    assert_eq!(diverged.len(), 1);
    assert_eq!(diverged[0].at, h(2));
    assert_eq!(diverged[0].theirs.coins_generated, wrong);
    assert_eq!(
        diverged[0].ours.coins_generated,
        tree.coins_generated_at(h(2))
    );
    // The verdict's chain: the paid reward is what advanced the parent.
    assert_eq!(
        diverged[0].ours.coins_generated.to_raw(),
        tree.coins_generated_at(h(1)).to_raw() + diverged[0].ours.paid.to_raw()
    );
    assert_eq!(
        report.disagreements().collect::<Vec<_>>(),
        vec![Disagreement::EmissionDiverged { at: h(2) }]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_recorded_burn_at_one_height_goes_red_and_names_the_height() {
    // The burn half of the emission oracle's negative control (rule 47;
    // CEN-F17 / G11, slice 7 wave B): a trace whose `burned` at one height
    // is one atomic unit above what the chain destroys (nothing — no
    // driver-built body carries a fee) is a disagreement at that height
    // and no other, with the accumulator agreeing — so a burn the C++
    // recorded and the Rust did not derive cannot hide behind a matching
    // `coins_generated`.
    use crate::pipeline::{Disagreement, EmissionDivergence};
    use crate::trace::{Facts, Trace, TraceWriter};
    let path = tmp("pipeline-burn-oracle-control");
    let chain = chain(3);
    let tree = GrownTree::over(&chain);
    let trace = {
        let mut w = TraceWriter::new(Vec::new()).expect("header");
        for hh in 0..3u64 {
            let mut facts: Facts = crate::test_support::facts_at(
                hh,
                tree.root_after(h(hh)),
                tree.weights_of(h(hh)),
                tree.median_for(h(hh)),
                tree.coins_generated_at(h(hh)),
            );
            if hh == 2 {
                facts.burned = AtomicUnits::from_raw(1);
            }
            w.push_facts(h(hh), &facts).expect("facts");
        }
        w.push_checkpoint(&expected_state(&chain))
            .expect("the true checkpoint");
        w.push_archival_snapshot(&tree.archival_snapshot_after(h(2)))
            .expect("the true archival rows");
        Arc::new(Trace::read(std::io::Cursor::new(w.finish().expect("trailer"))).expect("read"))
    };
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect("the run itself completes");
    assert!(report.checkpoint.expect("covered tip").identical());
    assert_eq!(report.roots.diverged().count(), 0);
    assert_eq!(report.weights.diverged().count(), 0);
    assert_eq!(report.emission.compared(), 3);
    let diverged: Vec<EmissionDivergence> = report.emission.diverged().copied().collect();
    assert_eq!(diverged.len(), 1);
    assert_eq!(diverged[0].at, h(2));
    assert_eq!(diverged[0].theirs.burned, AtomicUnits::from_raw(1));
    assert_eq!(diverged[0].ours.burned(), AtomicUnits::ZERO);
    assert_eq!(
        diverged[0].theirs.coins_generated, diverged[0].ours.coins_generated,
        "the accumulator agrees; the burn alone moved it"
    );
    assert_eq!(
        report.disagreements().collect::<Vec<_>>(),
        vec![Disagreement::EmissionDiverged { at: h(2) }]
    );
}

/// The store side of the negative control: replay a chain whose trace
/// checkpoint matches, then mutate **one row of one digested family** in
/// raw redb and read the digest again. Each family must move the digest on
/// its own — the checkpoint's families are `block_info.hash`,
/// `spent_keys` and `curve_tree_roots[tip + 1]` — or a corruption in that
/// family would be invisible to the comparator.
/// The control chain's length: through the first spend block, so the
/// spent-key family has a member to drop.
const CONTROL_LEN: u64 = FIRST_SPEND_HEIGHT + 1;
/// The control chain's spend height — its tip.
const CONTROL_SPEND: u64 = FIRST_SPEND_HEIGHT;

/// `mutate` receives the chain beside the transaction: the spent-key
/// control reads the key image the chain's one spend carries off the chain
/// itself, not from a fixture table.
async fn digest_after_replay_and_mutation(
    name: &str,
    mutate: impl FnOnce(&redb::WriteTransaction, &[(shekyl_wire::Block, Vec<shekyl_wire::Transaction>)]),
) -> (crate::trace::Digest, crate::trace::Digest) {
    let path = tmp(name);
    let chain = chain(CONTROL_LEN);
    let trace = Arc::new(trace_of(&chain, true));
    let bytes = corpus_of(&chain);
    let mut source = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
    let report = run(
        &mut source,
        substrate(),
        Arc::new(Metrics::new()),
        GENESIS_RULES,
        open_store(&path),
        trace,
        PipelineConfig::default(),
    )
    .await
    .expect("replays");
    let checkpoint = report.checkpoint.expect("covered-tip checkpoint");
    assert!(checkpoint.identical(), "the control's baseline is a MATCH");
    {
        let db = redb::Database::open(&path).expect("open raw");
        let txn = db.begin_write().expect("write");
        mutate(&txn, &chain);
        txn.commit().expect("commit");
    }
    let reopened = open_store(&path);
    let after = reopened
        .begin_read()
        .expect("read")
        .logical_state_digest_v0()
        .expect("digest");
    drop(reopened);
    (checkpoint.theirs, after)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flipped_block_hash_row_moves_the_digest_off_the_checkpoint() {
    let (expected, after) = digest_after_replay_and_mutation("control-block-info", |txn, _| {
        let mut infos = txn.open_table(BLOCK_INFO).expect("t");
        let mut row: BlockInfo = infos
            .get(2u64)
            .expect("g")
            .expect("row")
            .value()
            .decode()
            .expect("decodes");
        let mut bytes = row.hash.to_bytes();
        bytes[0] ^= 0x01;
        row.hash = BlockHash::from_bytes(bytes);
        infos
            .insert(2u64, row.encoded().as_encoded())
            .expect("flip");
    })
    .await;
    assert_ne!(after, expected, "block_info.hash is in the digest");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_spent_key_row_moves_the_digest_off_the_checkpoint() {
    let (expected, after) = digest_after_replay_and_mutation("control-spent-keys", |txn, chain| {
        let mut spent = txn.open_table(SPENT_KEYS).expect("t");
        // The chain's one spend is at its tip, `CONTROL_SPEND`: the key
        // image its body carries is the row to drop.
        let spent_keys = spent_keys_of(chain);
        let [spent_at_tip] = spent_keys.as_slice() else {
            panic!(
                "the control chain spends once, at {CONTROL_SPEND}; found {}",
                spent_keys.len()
            );
        };
        let removed = spent
            .remove(LmdbHashKey::from_bytes(spent_at_tip.to_bytes()))
            .expect("remove")
            .is_some();
        assert!(removed, "the row was there to drop");
        // And a foreign member the chain never spent (a fixture point, no
        // output's image), so the set differs even for a comparator that
        // counted rows.
        spent
            .insert(
                LmdbHashKey::from_bytes(key_image(Family::Fork, CONTROL_SPEND)),
                Present,
            )
            .expect("plant");
    })
    .await;
    assert_ne!(after, expected, "spent_keys is in the digest");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rewritten_live_root_row_moves_the_digest_off_the_checkpoint() {
    let (expected, after) = digest_after_replay_and_mutation("control-live-root", |txn, _| {
        let mut roots = txn.open_table(CURVE_TREE_ROOTS).expect("t");
        // The live root is the row at tip + 1.
        roots
            .insert(
                CONTROL_LEN,
                CurveTreeRoot::from_bytes([0xd1; 32]).encoded().as_encoded(),
            )
            .expect("rewrite");
    })
    .await;
    assert_ne!(
        after, expected,
        "curve_tree_roots[tip + 1] is in the digest"
    );
}
