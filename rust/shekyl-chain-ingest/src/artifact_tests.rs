// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The trace artifact (§3.9): round trips, pinned layout facts, every
//! refusal observed; and `fetch_corpus` against a scripted transport — in
//! particular RD-F15's pruned answer. The codec's laws live in
//! `shekyl-corpus`. `corpus_tests.rs` is the replay adapter: sequenced
//! events, the rewind, and the bundle section on the candidate.

use std::io::Cursor;

use shekyl_chain_store::archival_snapshot::{ArchivalSnapshot, SnapshotFault, EMPTY_BODY_LEN};
use shekyl_chain_store::digest_v0::digest_v0;
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_types::{BlockWeight, CurveTreeRoot, LongTermWeight, SettlementEpoch};
use shekyl_units::AtomicUnits;

use crate::source::SequenceNo;
use crate::test_support::h;
#[cfg(feature = "fetch")]
use crate::test_support::{block, filler_spend, key_image, wire, Family};
use crate::trace::{
    Facts, Trace, TraceFault, TraceWriter, CHECKPOINT_LEN, FACTS_LEN, TRACE_MAGIC, TRACE_VERSION,
};
#[cfg(feature = "fetch")]
use shekyl_types::BlockHash;

// ---------------------------------------------------------------- fixtures

/// Three blocks — genesis, one body, two bodies — as the network carries
/// them: (block bytes, body bytes). Built block by block rather than through
/// `Growing`: nothing here is judged, the subject is the fetch and the
/// corpus's body count, so the bodies are fixture filler (`filler_spend`)
/// sitting where the byte shapes want them, below any height a real spend
/// could be proven for.
#[cfg(feature = "fetch")]
fn three_blocks() -> Vec<(Vec<u8>, Vec<Vec<u8>>)> {
    let ki = |n| filler_spend(key_image(Family::Main, n));
    let listed = [Vec::new(), vec![ki(1)], vec![ki(2), ki(3)]];
    let mut previous = BlockHash::NULL;
    listed
        .iter()
        .enumerate()
        .map(|(hh, txs)| {
            // Bytes for the artifact round-trip, never judged: unpriced.
            let b = block(CurveTreeRoot::EMPTY, hh as u64, previous, txs, 0);
            previous = b.hash();
            wire(&b, txs)
        })
        .collect()
}

fn facts_at(hh: u64) -> Facts {
    Facts {
        weight: BlockWeight::from_raw(1_000 + hh),
        long_term_weight: LongTermWeight::from_raw(900 + hh),
        coins_generated: AtomicUnits::from_raw(50 * (hh + 1)),
        burned: AtomicUnits::from_raw(hh),
        root_after: CurveTreeRoot::from_bytes([0xc0 + u8::try_from(hh).expect("small"); 32]),
        long_term_effective_median: LongTermWeight::from_raw(800 + hh),
        cumulative_difficulty: CumulativeDifficulty::from_raw(u128::from(hh) * 1_000_003 + 1),
    }
}

#[test]
fn the_trace_round_trips_through_both_doors() {
    let mut w = TraceWriter::new(Vec::new()).expect("header");
    for hh in 0..3 {
        w.push_facts(h(hh), &facts_at(hh)).expect("facts");
    }
    let hashes = [0x11, 0x12, 0x13].map(|b| BlockHash::from_bytes([b; 32]));
    let spent = [0x21, 0x22].map(|b| shekyl_types::KeyImage::from_bytes([b; 32]));
    let root = CurveTreeRoot::from_bytes([0xc2; 32]);
    let state = digest_v0(&hashes, &spent, &root);
    w.push_checkpoint(&state).expect("checkpoint");
    // The checkpoint's other encoding (§3.8.1): one accrual row, one
    // budget row — 8 + 8 bytes each behind a `u32` length.
    let mut snapshot = ArchivalSnapshot::empty();
    snapshot
        .set_budget_accruing(SettlementEpoch::from_raw(0), AtomicUnits::from_raw(150))
        .expect("accruing");
    snapshot
        .push_budget(SettlementEpoch::from_raw(3), AtomicUnits::from_raw(9))
        .expect("budget");
    w.push_archival_snapshot(&snapshot)
        .expect("archival snapshot");
    let bytes = w.finish().expect("trailer");
    assert_eq!(&bytes[..8], &TRACE_MAGIC);
    assert_eq!(bytes[8], TRACE_VERSION);
    assert_eq!(
        bytes.len(),
        16 + 3 * (1 + 8 + FACTS_LEN)
            + (1 + 8 + CHECKPOINT_LEN)
            + (1 + 8 + EMPTY_BODY_LEN + 2 * (4 + 16))
            + TRAILER_LEN
    );

    let trace = Trace::read(Cursor::new(&bytes)).expect("read");
    assert_eq!(trace.covered(), Some((h(0), h(2))));
    assert_eq!(
        trace.checkpoint().map(|(hh, _)| hh),
        Some(h(2)),
        "one checkpoint, at the covered tip"
    );
    let (at, rows) = trace.archival_snapshot().expect("the snapshot");
    assert_eq!(at, h(2), "at the checkpoint's height");
    assert!(rows.value().diff(&snapshot).is_identical());
    assert_eq!(rows.value().row_count(), 2);
    assert_eq!(trace.borrow(h(1)).expect("covered").value(), &facts_at(1));
    assert!(
        trace.borrow(h(3)).is_none(),
        "past the trace is absence, not a fault"
    );
    assert_eq!(trace.expect(h(2)).expect("checkpointed").value(), &state);
    assert!(trace.expect(h(1)).is_none());

    // The borrow door yields the recorded values as the oracles' comparison
    // inputs and nothing `connect` is handed (the passed-through conversion
    // left with E6 slice 7 wave B; the burn was its last field).
    let recorded = *trace.borrow(h(2)).expect("covered").value();
    assert_eq!(recorded.weight, BlockWeight::from_raw(1_002));
    assert_eq!(recorded.root_after, CurveTreeRoot::from_bytes([0xc2; 32]));
    assert_eq!(recorded.coins_generated, facts_at(2).coins_generated);
    assert_eq!(recorded.burned, facts_at(2).burned);
    assert_eq!(
        recorded.long_term_effective_median,
        facts_at(2).long_term_effective_median
    );
}

/// The trailer: tag, then the facts, checkpoint and event counts.
const TRAILER_LEN: usize = 1 + 8 + 8 + 8;

#[test]
fn event_digests_round_trip_by_record_and_their_order_is_held_on_both_sides() {
    let digest = |b: u8| [b; 32];
    let record = SequenceNo::from_raw;
    let mut w = TraceWriter::new(Vec::new()).expect("header");
    w.push_facts(h(0), &facts_at(0)).expect("facts");
    w.push_checkpoint(&digest_v0(&[], &[], &CurveTreeRoot::EMPTY))
        .expect("checkpoint");
    w.push_archival_snapshot(&ArchivalSnapshot::empty())
        .expect("snapshot");
    w.push_event_digest(record(3), &digest(0xa3))
        .expect("record 3");
    w.push_event_digest(record(9), &digest(0xa9))
        .expect("record 9");
    // Records strictly ascend: the same record again, or an earlier one, is
    // refused before a byte is written.
    for again in [9, 4] {
        assert!(
            matches!(
                w.push_event_digest(record(again), &digest(0)),
                Err(TraceFault::EventOutOfOrder { record: r, after: 9 }) if r == again
            ),
            "record {again}"
        );
    }
    let bytes = w.finish().expect("trailer");
    let trace = Trace::read(Cursor::new(&bytes)).expect("read");
    let read: Vec<(u64, [u8; 32])> = trace
        .event_digests()
        .map(|(r, d)| (r.to_raw(), *d.value()))
        .collect();
    assert_eq!(read, vec![(3, digest(0xa3)), (9, digest(0xa9))]);
    assert_eq!(
        trace
            .event_records()
            .map(SequenceNo::to_raw)
            .collect::<Vec<_>>(),
        vec![3, 9],
        "a read trace asks for the digests it carries"
    );
    assert!(trace.event_digest(record(4)).is_none());

    // The reader holds the order too: the two event records swapped.
    let event = 1 + 8 + 32;
    let first = bytes.len() - TRAILER_LEN - 2 * event;
    let mut swapped = bytes.clone();
    swapped[first..first + event].copy_from_slice(&bytes[first + event..first + 2 * event]);
    swapped[first + event..first + 2 * event].copy_from_slice(&bytes[first..first + event]);
    assert!(matches!(
        Trace::read(Cursor::new(&swapped)).expect_err("out of order"),
        TraceFault::EventOutOfOrder {
            record: 3,
            after: 9
        }
    ));
    // And the trailer's event count.
    let mut miscounted = bytes;
    let n = miscounted.len();
    miscounted[n - 8] ^= 0x01;
    assert!(matches!(
        Trace::read(Cursor::new(&miscounted)).expect_err("count"),
        TraceFault::TrailerMismatch { what: "events" }
    ));

    // A capturing trace names records and expects nothing at them.
    let capturing = Trace::capturing([record(2), record(5)]);
    assert_eq!(
        capturing
            .event_records()
            .map(SequenceNo::to_raw)
            .collect::<Vec<_>>(),
        vec![2, 5]
    );
    assert!(capturing.event_digest(record(2)).is_none());
}

#[test]
fn trace_refusals_gap_unanchored_duplicate_reserved_and_trailer() {
    let mut w = TraceWriter::new(Vec::new()).expect("header");
    w.push_facts(h(0), &facts_at(0)).expect("0");
    assert!(matches!(
        w.push_facts(h(2), &facts_at(2)).expect_err("gap"),
        TraceFault::HeightGap {
            expected: 1,
            found: 2
        }
    ));
    let state = digest_v0(&[], &[], &CurveTreeRoot::EMPTY);
    let mut empty = TraceWriter::new(Vec::new()).expect("header");
    assert!(matches!(
        empty.push_checkpoint(&state).expect_err("no facts"),
        TraceFault::UnanchoredCheckpoint
    ));
    // The checkpoint is the covered tip: a trace starting at 3 checkpoints
    // at 3, and a second call is a duplicate. Height is not a parameter, so
    // a writer cannot name a height the reader would refuse.
    let mut from_three = TraceWriter::new(Vec::new()).expect("header");
    from_three.push_facts(h(3), &facts_at(3)).expect("facts");
    from_three
        .push_checkpoint(&state)
        .expect("anchored at its only row");
    assert!(matches!(
        from_three.push_checkpoint(&state).expect_err("second"),
        TraceFault::DuplicateCheckpoint { height: 3 }
    ));
    w.push_checkpoint(&state).expect("anchored at 0");
    assert!(matches!(
        w.push_checkpoint(&state).expect_err("twice"),
        TraceFault::DuplicateCheckpoint { height: 0 }
    ));
    assert!(matches!(
        w.push_facts(h(1), &facts_at(1))
            .expect_err("facts after checkpoint"),
        TraceFault::FactsAfterCheckpoint { height: 1 }
    ));
    w.push_archival_snapshot(&ArchivalSnapshot::empty())
        .expect("the checkpoint's other encoding");
    let good = w.finish().expect("trailer");
    assert!(Trace::read(Cursor::new(&good)).is_ok());

    let mut reserved = good.clone();
    reserved[16] = 0x03;
    assert!(matches!(
        Trace::read(Cursor::new(&reserved)).expect_err("reserved"),
        TraceFault::ReservedTag(0x03)
    ));

    let mut bad_count = good.clone();
    let n = bad_count.len();
    // The trailer's facts count: tag, then facts u64, checkpoints u64,
    // events u64.
    bad_count[n - 24] ^= 0x01;
    assert!(matches!(
        Trace::read(Cursor::new(&bad_count)).expect_err("count"),
        TraceFault::TrailerMismatch { what: "facts" }
    ));

    let truncated = &good[..good.len() - TRAILER_LEN];
    assert!(matches!(
        Trace::read(Cursor::new(truncated)).expect_err("truncated"),
        TraceFault::Truncated
    ));

    // Versions 0x01, the layout without event digests, and 0x02, whose
    // event digests commit to the store's layout, are not read: every
    // committed trace was re-baselined (`TRACE_VERSION`'s docs).
    for version in [0x01, 0x02, 0x04] {
        let mut bad_version = good.clone();
        bad_version[8] = version;
        assert!(
            matches!(
                Trace::read(Cursor::new(&bad_version)).expect_err("version"),
                TraceFault::UnsupportedVersion { found } if found == version
            ),
            "{version:#04x}"
        );
    }

    // The trailer ends a trace: two concatenated, or one byte past it, is
    // refused rather than read as the first.
    let mut doubled = good.clone();
    doubled.extend_from_slice(&good);
    assert!(matches!(
        Trace::read(Cursor::new(&doubled)).expect_err("two traces"),
        TraceFault::TrailingBytes
    ));
    let mut padded = good;
    padded.push(0);
    assert!(matches!(
        Trace::read(Cursor::new(&padded)).expect_err("a byte past the trailer"),
        TraceFault::TrailingBytes
    ));
}

#[test]
fn the_archival_snapshot_is_the_checkpoints_other_encoding_on_both_sides() {
    // DRS-E4 §3.8.1 (pairing, 2026-10-01): under `TRACE_VERSION` the `0x02`
    // and `0x04` records are one checkpoint's two encodings. The writer
    // refuses a snapshot with nothing to pair with, a second one, and a
    // `finish` with the checkpoint and not its snapshot; the reader refuses
    // the same shapes in the bytes, plus a snapshot whose height is not the
    // checkpoint's. A trace with no checkpoint carries neither and reads;
    // the `0x00` layout, which carried neither record, is not read at all.
    let empty = ArchivalSnapshot::empty();
    let state = digest_v0(&[], &[], &CurveTreeRoot::EMPTY);

    // Writer: unanchored, duplicate, missing.
    let mut w = TraceWriter::new(Vec::new()).expect("header");
    w.push_facts(h(0), &facts_at(0)).expect("facts");
    assert!(matches!(
        w.push_archival_snapshot(&empty).expect_err("no checkpoint"),
        TraceFault::UnanchoredSnapshot
    ));
    w.push_checkpoint(&state).expect("checkpoint");
    w.push_archival_snapshot(&empty).expect("paired");
    assert!(matches!(
        w.push_archival_snapshot(&empty).expect_err("second"),
        TraceFault::DuplicateSnapshot { height: 0 }
    ));
    let good = w.finish().expect("trailer");
    let trace = Trace::read(Cursor::new(&good)).expect("read");
    let (at, rows) = trace.archival_snapshot().expect("snapshot");
    assert_eq!(at, h(0));
    assert_eq!(rows.value().row_count(), 0);

    let mut unpaired = TraceWriter::new(Vec::new()).expect("header");
    unpaired.push_facts(h(0), &facts_at(0)).expect("facts");
    unpaired.push_checkpoint(&state).expect("checkpoint");
    assert!(matches!(
        unpaired.finish().expect_err("checkpoint without snapshot"),
        TraceFault::MissingSnapshot { height: 0 }
    ));

    // No checkpoint: neither record, and the trace reads.
    let mut none = TraceWriter::new(Vec::new()).expect("header");
    none.push_facts(h(0), &facts_at(0)).expect("facts");
    let bytes = none.finish().expect("trailer");
    let trace = Trace::read(Cursor::new(&bytes)).expect("read");
    assert!(trace.checkpoint().is_none());
    assert!(trace.archival_snapshot().is_none());

    // The empty record's layout: tag, height, ten zero counts.
    let snapshot_at = 16 + (1 + 8 + FACTS_LEN) + (1 + 8 + CHECKPOINT_LEN);
    let record = &good[snapshot_at..snapshot_at + 1 + 8 + EMPTY_BODY_LEN];
    assert_eq!(record[0], 0x04);
    assert_eq!(&record[1..9], &0u64.to_le_bytes());
    assert!(record[9..].iter().all(|&b| b == 0));
    assert_eq!(
        good.len(),
        snapshot_at + 1 + 8 + EMPTY_BODY_LEN + TRAILER_LEN
    );

    // Reader: the snapshot stripped out of a trace is a missing one.
    let mut stripped = good[..snapshot_at].to_vec();
    stripped.extend_from_slice(&good[snapshot_at + 1 + 8 + EMPTY_BODY_LEN..]);
    assert!(matches!(
        Trace::read(Cursor::new(&stripped)).expect_err("missing"),
        TraceFault::MissingSnapshot { height: 0 }
    ));
    // Reader: the `0x00` layout is no longer read (DRS-E4 commit 7), with
    // or without the record — the version byte alone refuses the file.
    for mut old in [good.clone(), stripped.clone()] {
        old[8] = 0x00;
        assert!(matches!(
            Trace::read(Cursor::new(&old)).expect_err("a v0 trace"),
            TraceFault::UnsupportedVersion { found: 0x00 }
        ));
    }
    // Reader: the snapshot's height is not the checkpoint's.
    let mut not_tip = good.clone();
    not_tip[snapshot_at + 1..snapshot_at + 9].copy_from_slice(&7u64.to_le_bytes());
    assert!(matches!(
        Trace::read(Cursor::new(&not_tip)).expect_err("not the tip"),
        TraceFault::SnapshotNotTip { height: 7, tip: 0 }
    ));
    // Reader: the snapshot before its checkpoint.
    let checkpoint_at = 16 + (1 + 8 + FACTS_LEN);
    let mut swapped = good[..checkpoint_at].to_vec();
    swapped.extend_from_slice(&good[snapshot_at..snapshot_at + 1 + 8 + EMPTY_BODY_LEN]);
    swapped.extend_from_slice(&good[checkpoint_at..snapshot_at]);
    swapped.extend_from_slice(&good[snapshot_at + 1 + 8 + EMPTY_BODY_LEN..]);
    assert!(matches!(
        Trace::read(Cursor::new(&swapped)).expect_err("before the checkpoint"),
        TraceFault::UnanchoredSnapshot
    ));
    // Reader: two snapshots.
    let mut doubled = good[..snapshot_at + 1 + 8 + EMPTY_BODY_LEN].to_vec();
    doubled.extend_from_slice(&good[snapshot_at..]);
    assert!(matches!(
        Trace::read(Cursor::new(&doubled)).expect_err("two snapshots"),
        TraceFault::DuplicateSnapshot { height: 0 }
    ));
    // Reader: a row the snapshot refuses — a second row of a singleton
    // family — is the snapshot's fault, carried.
    // Every family's empty count but the last, the watermark's.
    let mut two_watermarks = good[..snapshot_at + 1 + 8 + EMPTY_BODY_LEN - 8].to_vec();
    two_watermarks.extend_from_slice(&2u64.to_le_bytes());
    for epoch in [1u64, 2] {
        two_watermarks.extend_from_slice(&8u32.to_le_bytes());
        two_watermarks.extend_from_slice(&epoch.to_le_bytes());
    }
    two_watermarks.extend_from_slice(&good[snapshot_at + 1 + 8 + EMPTY_BODY_LEN..]);
    assert!(matches!(
        Trace::read(Cursor::new(&two_watermarks)).expect_err("two watermarks"),
        TraceFault::Snapshot(SnapshotFault::SecondSingletonRow { .. })
    ));
}

#[test]
fn a_facts_record_after_the_last_height_is_a_fault_on_both_sides() {
    // The writer may record u64::MAX; nothing follows it. The reader meets
    // the same edge as a fault — a crafted file does not take the replay
    // binary down through an `expect`.
    let mut w = TraceWriter::new(Vec::new()).expect("header");
    w.push_facts(h(u64::MAX), &facts_at(0))
        .expect("the last height");
    assert!(matches!(
        w.push_facts(h(0), &facts_at(0)).expect_err("no successor"),
        TraceFault::HeightExhausted { after: u64::MAX }
    ));
    let mut two = w.finish().expect("trailer");
    let record = 1 + 8 + FACTS_LEN;
    // Duplicate the one facts record and fix the trailer's count: the
    // second record now follows u64::MAX.
    let first = two[16..16 + record].to_vec();
    two.splice(16 + record..16 + record, first);
    let n = two.len();
    two[n - 16..n - 8].copy_from_slice(&2u64.to_le_bytes());
    assert!(matches!(
        Trace::read(Cursor::new(&two)).expect_err("no successor"),
        TraceFault::HeightExhausted { after: u64::MAX }
    ));
}

#[test]
fn the_facts_layout_is_pinned() {
    // §3.9's table as bytes: change the layout, change the version, change
    // this.
    let mut w = TraceWriter::new(Vec::new()).expect("header");
    w.push_facts(h(7), &facts_at(7)).expect("facts");
    let bytes = w.finish().expect("trailer");
    let rec = &bytes[16..16 + 1 + 8 + FACTS_LEN];
    assert_eq!(rec[0], 0x01);
    assert_eq!(&rec[1..9], &7u64.to_le_bytes());
    assert_eq!(&rec[9..17], &1_007u64.to_le_bytes(), "weight");
    assert_eq!(&rec[17..25], &907u64.to_le_bytes(), "long_term_weight");
    assert_eq!(&rec[25..33], &400u64.to_le_bytes(), "coins_generated");
    assert_eq!(&rec[33..41], &7u64.to_le_bytes(), "burned");
    assert_eq!(&rec[41..73], &[0xc7; 32], "root_after");
    assert_eq!(
        &rec[73..81],
        &807u64.to_le_bytes(),
        "long_term_effective_median"
    );
    assert_eq!(
        &rec[81..97],
        &(7u128 * 1_000_003 + 1).to_le_bytes(),
        "cumulative_difficulty"
    );
    assert_eq!(FACTS_LEN, 88);
    assert_eq!(CHECKPOINT_LEN, 32, "one outer digest per checkpoint");
}

// ------------------------------------------------------------------- fetch

#[cfg(feature = "fetch")]
mod fetch {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::sync::{Arc, Mutex};

    use shekyl_rpc_client::{wire, Rpc, RpcError, RpcMethod};
    use shekyl_rpc_types::hash::HashHex;
    use shekyl_rpc_types::kinds::{Asked as Selected, Bytes, Integer};
    use shekyl_rpc_types::wire::block::BlockTx;
    use shekyl_rpc_types::wire::shared::{Archived, ArchivedState, OrArchived};
    use shekyl_types::{BlockHeight, TxHash};

    use super::three_blocks;
    use shekyl_corpus::{CorpusFault, CorpusWriter, RecordAt};

    use crate::corpus::CorpusSource;
    use crate::fetch::{fetch_corpus, FetchFault};
    use crate::source::Source;
    use shekyl_network::Network;

    /// One recorded request: the method and the heights asked.
    type Asked = (String, Vec<u64>);

    /// A transport that answers from a script of JSON-RPC replies and
    /// records what it was asked.
    #[derive(Clone)]
    struct Scripted {
        replies: Arc<Mutex<VecDeque<Vec<u8>>>>,
        asked: Arc<Mutex<Vec<Asked>>>,
    }

    impl Scripted {
        /// Each reply a `block_list` result.
        fn new(results: &[serde_json::Value]) -> Self {
            Self::envelopes(
                &results
                    .iter()
                    .map(|result| serde_json::json!({"jsonrpc": "2.0", "id": 0, "result": result}))
                    .collect::<Vec<_>>(),
            )
        }

        /// Each reply a whole JSON-RPC envelope.
        fn envelopes(envelopes: &[serde_json::Value]) -> Self {
            Self {
                replies: Arc::new(Mutex::new(
                    envelopes
                        .iter()
                        .map(|envelope| serde_json::to_vec(envelope).expect("encode"))
                        .collect(),
                )),
                asked: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl Rpc for Scripted {
        fn post(&self, body: Vec<u8>) -> impl Send + Future<Output = Result<Vec<u8>, RpcError>> {
            let request: serde_json::Value = serde_json::from_slice(&body).expect("a request");
            let heights = request["params"]["height"]
                .as_array()
                .expect("a by-height request")
                .iter()
                .map(|h| h.as_u64().expect("a height"))
                .collect();
            self.asked.lock().expect("lock").push((
                request["method"].as_str().expect("a method").to_owned(),
                heights,
            ));
            let next = self.replies.lock().expect("lock").pop_front();
            async move { next.ok_or_else(|| RpcError::ConnectionError("script exhausted".into())) }
        }
    }

    /// A served block's header. Nothing here is read by the fetch.
    fn header(height: BlockHeight) -> serde_json::Value {
        let zero = "00".repeat(32);
        serde_json::json!({
            "height": height.to_raw(), "hash": zero, "parent": zero, "version_major": 1,
            "version_minor": 0, "time": 0, "nonce": 0, "orphan": false, "depth": 0,
            "difficulty": "0x1", "difficulty_cumulative": "0x1", "reward": "0",
            "weight": 0, "weight_longterm": 0, "tx_count": 0,
            "coinbase": zero, "curve_root": zero, "section_root": zero,
        })
    }

    /// A full-form reply: every listed body whole.
    fn reply(entries: &[(Vec<u8>, Vec<Vec<u8>>)]) -> serde_json::Value {
        reply_with(entries, |body| {
            OrArchived::Item(BlockTx {
                id: HashHex::ZERO,
                body: Bytes(body.clone()),
                // The full form, asked without `prune`: `{id, body}`.
                prunable_hash: Selected::Unasked,
                pqc_auth_hash: Selected::Unasked,
                archival_size: Selected::Unasked,
            })
        })
    }

    /// A full-form reply with each body shaped by `slot`.
    fn reply_with(
        entries: &[(Vec<u8>, Vec<Vec<u8>>)],
        mut slot: impl FnMut(&Vec<u8>) -> OrArchived<BlockTx>,
    ) -> serde_json::Value {
        serde_json::Value::Array(
            entries
                .iter()
                .enumerate()
                .map(|(index, (block, txs))| {
                    let height =
                        BlockHeight::from_raw(u64::try_from(index).expect("a block height"));
                    serde_json::json!({
                        "header": header(height),
                        "body": Bytes(block.clone()),
                        "tx": txs.iter().map(&mut slot).collect::<Vec<_>>(),
                        "output_index": 0,
                        "section": [],
                        "section_body": [],
                        "draws": 1,
                        "archival_cumulative": 0,
                    })
                })
                .collect(),
        )
    }

    fn batch(n: usize) -> std::num::NonZeroUsize {
        std::num::NonZeroUsize::new(n).expect("non-zero")
    }

    #[tokio::test]
    async fn fetches_in_batches_through_block_list_and_the_corpus_reads_back() {
        let blocks = three_blocks();
        let rpc = Scripted::new(&[reply(&blocks[..2]), reply(&blocks[2..])]);
        let mut w = CorpusWriter::create(
            std::io::Cursor::new(Vec::new()),
            Network::Regtest,
            BlockHeight::from_raw(0),
        )
        .expect("header");
        let written = fetch_corpus(&rpc, 0..3, batch(2), &mut w)
            .await
            .expect("fetched");
        assert_eq!(written, 3);
        assert_eq!(
            *rpc.asked.lock().expect("lock"),
            vec![
                (<wire::BlockList as RpcMethod>::NAME.to_owned(), vec![0, 1]),
                (<wire::BlockList as RpcMethod>::NAME.to_owned(), vec![2])
            ]
        );
        let bytes = w.finish().expect("count").into_inner();
        let mut r = CorpusSource::open(std::io::Cursor::new(&bytes)).expect("open");
        let mut n = 0;
        while r.next().expect("record").is_some() {
            n += 1;
        }
        assert_eq!(n, 3);
    }

    #[tokio::test]
    async fn an_archived_slot_is_refused_at_its_height() {
        // PDM-Q10 / SB-Q2: the daemon names a body it discarded as that
        // slot's `archived` state. A corpus needs the body whole, so the
        // fetch refuses before the writer sees the block, naming the height,
        // the transaction and the shard the archive serves it from.
        let blocks = three_blocks();
        let archived_hash = [0xa7; 32];
        let mut slots = 0;
        let rpc = Scripted::new(&[reply_with(&blocks, |body| {
            slots += 1;
            if slots == 2 {
                OrArchived::Archived(ArchivedState::Archived(Archived {
                    id: HashHex::from_bytes(archived_hash),
                    shard: Integer(7),
                }))
            } else {
                OrArchived::Item(BlockTx {
                    id: HashHex::ZERO,
                    body: Bytes(body.clone()),
                    prunable_hash: Selected::Unasked,
                    pqc_auth_hash: Selected::Unasked,
                    archival_size: Selected::Unasked,
                })
            }
        })]);
        let mut w = CorpusWriter::create(
            std::io::Cursor::new(Vec::new()),
            Network::Regtest,
            BlockHeight::from_raw(0),
        )
        .expect("header");
        let err = fetch_corpus(&rpc, 0..3, batch(10), &mut w)
            .await
            .expect_err("archived");
        match err {
            FetchFault::Archived {
                height,
                tx_hash,
                shard: 7,
            } => {
                assert_eq!(tx_hash, TxHash::from_bytes(archived_hash));
                // Block 0 lists no body and block 1 one, so the second slot
                // is block 2's first.
                assert_eq!(height, BlockHeight::from_raw(2));
            }
            other => panic!("{other}"),
        }
    }

    #[tokio::test]
    async fn a_short_body_list_is_caught_by_the_writer_at_its_height() {
        // RD-F15 end to end: a reply lists fewer bodies than block 2's header
        // does, with every slot it does carry whole; the fetcher hands it to
        // the writer and the writer names height 2.
        let blocks = three_blocks();
        let mut pruned = blocks.clone();
        pruned[2].1.truncate(1);
        let rpc = Scripted::new(&[reply(&pruned)]);
        let mut w = CorpusWriter::create(
            std::io::Cursor::new(Vec::new()),
            Network::Regtest,
            BlockHeight::from_raw(0),
        )
        .expect("header");
        let err = fetch_corpus(&rpc, 0..3, batch(10), &mut w)
            .await
            .expect_err("pruned");
        match err {
            FetchFault::Corpus(CorpusFault::IncompleteBodies {
                at,
                listed: 2,
                present: 1,
            }) => assert_eq!(at, RecordAt::Height(BlockHeight::from_raw(2))),
            other => panic!("{other}"),
        }
    }

    #[tokio::test]
    async fn a_refusal_a_missing_block_and_a_short_reply_are_the_conversations_faults() {
        let blocks = three_blocks();
        let refused = serde_json::json!({"jsonrpc": "2.0", "id": 0, "error": {
            "code": -32004, "message": "not ready",
            "data": {"code": "daemon.unready", "parameter": {}, "message": "not ready"},
        }});
        let rpc = Scripted::envelopes(&[refused]);
        let mut w = CorpusWriter::create(
            std::io::Cursor::new(Vec::new()),
            Network::Regtest,
            BlockHeight::from_raw(0),
        )
        .expect("header");
        let err = fetch_corpus(&rpc, 0..3, batch(10), &mut w)
            .await
            .expect_err("refused");
        assert!(
            matches!(&err, FetchFault::Rpc(RpcError::Refused(refusal))
                if refusal.diagnostic.code == "daemon.unready"),
            "{err}"
        );

        // A height above the tip is `{"missing": null}`: the daemon holds
        // no block there, and the fetch names the height.
        let mut slots = reply(&blocks[..2]);
        slots
            .as_array_mut()
            .expect("slots")
            .push(serde_json::json!({ "missing": null }));
        let rpc = Scripted::new(&[slots]);
        let mut w = CorpusWriter::create(
            std::io::Cursor::new(Vec::new()),
            Network::Regtest,
            BlockHeight::from_raw(0),
        )
        .expect("header");
        let err = fetch_corpus(&rpc, 0..3, batch(10), &mut w)
            .await
            .expect_err("missing");
        assert!(
            matches!(err, FetchFault::Missing { height } if height == BlockHeight::from_raw(2)),
            "{err}"
        );

        let rpc = Scripted::new(&[reply(&blocks[..1])]);
        let mut w = CorpusWriter::create(
            std::io::Cursor::new(Vec::new()),
            Network::Regtest,
            BlockHeight::from_raw(0),
        )
        .expect("header");
        let err = fetch_corpus(&rpc, 0..3, batch(10), &mut w)
            .await
            .expect_err("short");
        assert!(
            matches!(
                err,
                FetchFault::CountMismatch {
                    first: 0,
                    asked: 3,
                    got: 1
                }
            ),
            "{err}"
        );

        let rpc = Scripted::new(&[]);
        let mut w = CorpusWriter::create(
            std::io::Cursor::new(Vec::new()),
            Network::Regtest,
            BlockHeight::from_raw(0),
        )
        .expect("header");
        assert!(matches!(
            fetch_corpus(&rpc, 0..1, batch(1), &mut w)
                .await
                .expect_err("transport"),
            FetchFault::Rpc(RpcError::ConnectionError(_))
        ));
    }
}
