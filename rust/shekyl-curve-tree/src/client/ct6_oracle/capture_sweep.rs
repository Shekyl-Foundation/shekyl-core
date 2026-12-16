// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The capture table's held mirror and the sweep that keeps exactly the
//! chunks a whole offer still needs (`CA-7`). These passes sit beside
//! [`super`] so that file stays the fold's grading.

use super::super::super::test_fixtures::chain_block;
use super::super::super::{OwnedRegistration, TxLeafInputs};
use super::{
    counts_totalling, drained_chunks, fork_between, ingest_fixture, input_at, keep_only, owned_key,
    rebuilt_batch, reference_at, tip_for, CHUNKS, FOREIGN_CHUNK_END, OWNED_POSITION, REMOVED,
    SURVIVES,
};
use crate::types::{AssembleInput, Gindex, ReferenceBlock};
use crate::{AssembledPaths, BlockHeight, CurveTreeClient, OneTimePubkey};
use shekyl_fcmp::tree::SELENE_CHUNK_WIDTH;
use shekyl_types::BlockCount;

/// The held captures equal the capture table after every kind of write the
/// client makes (`CA-7`): the fold's ingest, the late registration's
/// backfill, a rollback, and the clear a replay starts with. The spend reads
/// only the held set, so a write that reached the table and not the held
/// set would serve a path the table no longer agrees with.
#[test]
fn the_held_captures_equal_the_table_after_every_write() {
    let agree = |client: &CurveTreeClient, after: &str| {
        assert_eq!(
            client.store.held_rows_for_test(),
            client.store.capture_rows_for_test(),
            "the held captures differ from the table after {after}"
        );
    };

    // The fold's ingest writes rows for the outputs registered before it.
    let (mut client, _) = drained_chunks(&[SURVIVES, REMOVED]);
    assert!(
        !client.store.capture_rows_for_test().is_empty(),
        "the ingest must have captured something, or the comparison is empty"
    );
    agree(&client, "the ingest");

    // The backfill writes rows for a registration after the drain.
    assert_eq!(
        client
            .register_owned(Gindex::from_raw(OWNED_POSITION), owned_key(OWNED_POSITION))
            .expect("a live client registers"),
        OwnedRegistration::AfterDrain,
    );
    // A row holds every layer captured at its key, so count chunks: the
    // backfill's layer-0 chunk lands in a row the fold already wrote at its
    // layer-1 key (`OWNED_POSITION` closes both).
    let chunks = |client: &CurveTreeClient| -> usize {
        client
            .store
            .capture_rows_for_test()
            .iter()
            .map(|(_, layers)| layers.len())
            .sum()
    };
    let before = chunks(&client);
    client.reconcile_captures().expect("reconciliation runs");
    assert!(
        chunks(&client) > before,
        "the backfill must have written a chunk"
    );
    agree(&client, "the backfill");

    // A rollback deletes every row at or above the cut.
    let before = client.store.capture_rows_for_test().len();
    client
        .rollback_to_fork(fork_between())
        .expect("the fork rolls back");
    assert!(
        client.store.capture_rows_for_test().len() < before,
        "the rollback must have dropped a row"
    );
    agree(&client, "the rollback");

    // A replay clears the store first.
    client.store.clear().expect("the store clears");
    assert!(client.store.held_rows_for_test().is_empty());
    agree(&client, "the clear");
}

// ---------------------------------------------------------------------------
// The sweep: a whole offer keeps exactly what its outputs need (CA-7)
// ---------------------------------------------------------------------------

/// The owned output in leaf chunk 0, which shares layer-1 node 0 with
/// [`OWNED_POSITION`] (that node covers leaves `0..=683`).
const SHARES_NODE: u64 = 0;

/// The `(end_leaf, layer)` keys the table holds, in key order.
fn held_keys(client: &CurveTreeClient) -> Vec<(u64, u8)> {
    client
        .store
        .capture_rows_for_test()
        .into_iter()
        .flat_map(|(end_leaf, chunks)| chunks.into_iter().map(move |c| (end_leaf, c.layer)))
        .collect()
}

fn pair(gindex: u64) -> (Gindex, OneTimePubkey) {
    (Gindex::from_raw(gindex), owned_key(gindex))
}

/// A whole offer, as the refresh makes it: register, then sweep.
fn offer(
    client: &mut CurveTreeClient,
    offered: &[(Gindex, OneTimePubkey)],
    expected: &[crate::ExpectedOutput],
) -> crate::CaptureSweep {
    client.sync_owned(offered).expect("a live client syncs");
    client
        .sweep_captures(offered, expected)
        .expect("a live client sweeps")
}

/// The path the whole tree gives the output at `position`, from a twin
/// client that captured nothing.
fn whole_tree_path(
    tip: BlockHeight,
    position: u64,
) -> (AssembleInput, ReferenceBlock, AssembledPaths) {
    let (twin, _) = drained_chunks(&[]);
    let reference = reference_at(&twin, tip);
    let input = input_at(&twin, tip, position);
    let full = rebuilt_batch(&twin, position, &input, &reference);
    (input, reference, full)
}

/// An offer that stops naming an output sweeps the chunks only it was due
/// and keeps the one a remaining output's path reads; the remaining output
/// still assembles the path the whole tree gives; the held set follows the
/// table; and the same offer again sweeps nothing.
#[test]
fn a_sweep_keeps_the_chunk_a_remaining_output_shares() {
    let (mut client, tip) = drained_chunks(&[OWNED_POSITION, SHARES_NODE, FOREIGN_CHUNK_END]);
    let end_of_chunk_0 = SELENE_CHUNK_WIDTH as u64 - 1;
    assert_eq!(
        held_keys(&client),
        vec![
            (end_of_chunk_0, 0),
            (OWNED_POSITION, 0),
            (OWNED_POSITION, 1),
            (FOREIGN_CHUNK_END, 0),
        ],
        "the fold captured each owned output's closed chunks"
    );

    let offered = [pair(SHARES_NODE), pair(FOREIGN_CHUNK_END)];
    assert_eq!(
        offer(&mut client, &offered, &[]),
        crate::CaptureSweep {
            registrations_dropped: 1,
            bodies_deleted: 1,
        }
    );
    assert_eq!(
        held_keys(&client),
        vec![
            (end_of_chunk_0, 0),
            (OWNED_POSITION, 1),
            (FOREIGN_CHUNK_END, 0),
        ],
        "the departed output's leaf chunk goes; layer-1 node 0 stays for {SHARES_NODE}"
    );
    assert_eq!(
        client.store.held_rows_for_test(),
        client.store.capture_rows_for_test(),
        "the held set follows the sweep"
    );
    assert!(!client
        .owned_outputs
        .contains_key(&Gindex::from_raw(OWNED_POSITION)));
    assert!(!client.owned_positions.contains_key(&OWNED_POSITION));

    let swept = client.store.capture_rows_for_test();
    assert_eq!(
        offer(&mut client, &offered, &[]),
        crate::CaptureSweep::default(),
        "the same offer again sweeps nothing"
    );
    assert_eq!(client.store.capture_rows_for_test(), swept);

    let (input, reference, full) = whole_tree_path(tip, SHARES_NODE);
    keep_only(&mut client, input.gindex);
    let path = client
        .assemble_paths(std::slice::from_ref(&input), &reference)
        .expect("the remaining output assembles after the sweep");
    assert_eq!(path, full, "the sweep kept every chunk its path reads");
}

/// The first whole offer after a restart sweeps what an earlier session
/// left: the registry does not persist, so a spent output's captures, or a
/// persona output's whose record was pruned before the wallet closed, are
/// named by nothing and go, every layer, since nothing remains to share
/// them.
#[test]
fn the_first_sweep_after_open_takes_what_an_earlier_session_left() {
    let (mut client, _) = drained_chunks(&[OWNED_POSITION, FOREIGN_CHUNK_END]);
    // A restart loses the registry.
    client.owned_outputs.clear();
    client.owned_positions.clear();
    let report = offer(&mut client, &[pair(FOREIGN_CHUNK_END)], &[]);
    assert_eq!(report.registrations_dropped, 0, "nothing was registered");
    assert_eq!(
        report.bodies_deleted, 2,
        "the unnamed output's leaf chunk and layer-1 node 0"
    );
    assert_eq!(held_keys(&client), vec![(FOREIGN_CHUNK_END, 0)]);
    assert_eq!(
        client.store.held_rows_for_test(),
        client.store.capture_rows_for_test()
    );
}

/// An output registered from an expectation stays while the offer still
/// expects it, though the wallet's records do not name it yet: its chunks
/// close before the persona's scan reaches it. Once the offer neither
/// names nor expects it, it goes.
#[test]
fn a_sweep_keeps_an_expected_outputs_registration_and_captures() {
    let (mut client, _) = drained_chunks(&[OWNED_POSITION, FOREIGN_CHUNK_END]);
    let expected = [crate::ExpectedOutput {
        tx_hash: shekyl_types::TxHash::from_bytes([0x5a; 32]),
        vout: 0,
        output_key: owned_key(FOREIGN_CHUNK_END),
    }];
    let report = offer(&mut client, &[pair(OWNED_POSITION)], &expected);
    assert_eq!(report, crate::CaptureSweep::default());
    assert!(client
        .owned_outputs
        .contains_key(&Gindex::from_raw(FOREIGN_CHUNK_END)));
    assert!(held_keys(&client).contains(&(FOREIGN_CHUNK_END, 0)));

    let report = offer(&mut client, &[pair(OWNED_POSITION)], &[]);
    assert_eq!(
        report,
        crate::CaptureSweep {
            registrations_dropped: 1,
            bodies_deleted: 1,
        }
    );
    assert!(!held_keys(&client).contains(&(FOREIGN_CHUNK_END, 0)));
}

/// A chunk swept wrongly is recoverable: an offer that leaves out an output
/// the wallet still holds costs it its captures, and the next offer that
/// names it registers it after the drain, so the backfill rebuilds every
/// chunk it is due, the same bytes the fold first wrote, and its path
/// assembles as the whole tree gives it.
#[test]
fn a_wrongly_swept_output_is_rebuilt_when_offered_again() {
    let (mut client, tip) = drained_chunks(&[OWNED_POSITION, SHARES_NODE]);
    let folded = client.store.capture_rows_for_test();

    // `OWNED_POSITION` left out by mistake: its leaf chunk goes, and layer-1
    // node 0 stays only because `SHARES_NODE` is due it.
    offer(&mut client, &[pair(SHARES_NODE)], &[]);
    assert!(!held_keys(&client).contains(&(OWNED_POSITION, 0)));

    client
        .sync_owned(&[pair(OWNED_POSITION), pair(SHARES_NODE)])
        .map(|sync| {
            assert_eq!(sync.after_drain, 1, "it registers after the drain");
            let report = sync.reconciliation.expect("owed, so reconciled");
            assert_eq!(report.chunks_written, 1, "its leaf chunk, rebuilt");
            assert!(report.leaves_rebuilt > 0);
        })
        .expect("a live client syncs");
    assert_eq!(client.store.capture_rows_for_test(), folded);
    assert_eq!(client.store.held_rows_for_test(), folded);

    let (input, reference, full) = whole_tree_path(tip, OWNED_POSITION);
    keep_only(&mut client, input.gindex);
    let path = client
        .assemble_paths(std::slice::from_ref(&input), &reference)
        .expect("the rebuilt output assembles");
    assert_eq!(path, full);
}

/// A rollback inside the margin after a sweep leaves every remaining
/// output's path intact: the re-drain captures again what the rollback
/// un-finalized for a registered output, the departed output's chunk does
/// not come back, and the output the sweep kept a chunk for assembles the
/// whole tree's path.
#[test]
fn a_rollback_after_a_sweep_keeps_every_remaining_path() {
    let (mut client, tip) = drained_chunks(&[OWNED_POSITION, SHARES_NODE, FOREIGN_CHUNK_END]);
    let end_of_chunk_0 = SELENE_CHUNK_WIDTH as u64 - 1;
    offer(
        &mut client,
        &[pair(OWNED_POSITION), pair(FOREIGN_CHUNK_END)],
        &[],
    );
    assert!(!held_keys(&client).contains(&(end_of_chunk_0, 0)));

    // Un-finalize the last leaf chunk, which only `FOREIGN_CHUNK_END` owns,
    // then drain forward again.
    let cutoff = tip - BlockCount::ONE;
    let drained = crate::recon::drained_sorted(&client.entries, cutoff);
    let maturity =
        drained[usize::try_from(FOREIGN_CHUNK_END).expect("position fits usize")].maturity;
    client
        .rollback_to_fork(maturity)
        .expect("the fork rolls back");
    assert!(!held_keys(&client).contains(&(FOREIGN_CHUNK_END, 0)));
    let end = tip
        .checked_add(BlockCount::ONE)
        .expect("tip has a successor");
    for height in (maturity + BlockCount::ONE).ordinals_until(end) {
        let txs: Vec<TxLeafInputs<'_>> = Vec::new();
        client
            .ingest_block(chain_block(height, &txs))
            .expect("a re-drain ingests");
    }
    assert_eq!(
        held_keys(&client),
        vec![
            (OWNED_POSITION, 0),
            (OWNED_POSITION, 1),
            (FOREIGN_CHUNK_END, 0),
        ],
        "the registered output's chunk is captured again; the departed one's is not"
    );
    assert_eq!(
        client.store.held_rows_for_test(),
        client.store.capture_rows_for_test()
    );

    let (input, reference, full) = whole_tree_path(tip, OWNED_POSITION);
    keep_only(&mut client, input.gindex);
    let path = client
        .assemble_paths(std::slice::from_ref(&input), &reference)
        .expect("a remaining output assembles after the sweep and the rollback");
    assert_eq!(path, full);
}

/// A spend's assembly reads storage once, for the reference's ring row, and
/// nothing else (`CA-7`): every capture comes from the held set and the open
/// leaf chunk from the held tail. Graded on a closed path, on a path in the
/// open leaf chunk, and on one batch holding both, which still reads once.
#[test]
fn assembly_reads_only_the_ring_row() {
    let into_tail = 5usize;
    let counts = counts_totalling(CHUNKS * SELENE_CHUNK_WIDTH + into_tail);
    let tip = tip_for(&counts);
    let open = (CHUNKS * SELENE_CHUNK_WIDTH) as u64 + 2;

    let mut client = CurveTreeClient::new();
    for gindex in [OWNED_POSITION, open] {
        client
            .register_owned(Gindex::from_raw(gindex), owned_key(gindex))
            .expect("a live client registers");
    }
    ingest_fixture(&mut client, tip, &counts);
    let reference = reference_at(&client, tip);
    let closed_input = input_at(&client, tip, OWNED_POSITION);
    let open_input = input_at(&client, tip, open);

    for (what, inputs) in [
        ("a closed path", vec![closed_input]),
        ("a path in the open leaf chunk", vec![open_input]),
        ("a batch of both", vec![closed_input, open_input]),
    ] {
        client.store.take_reads_for_test();
        client
            .assemble_paths(&inputs, &reference)
            .unwrap_or_else(|e| panic!("{what} assembles: {e:?}"));
        assert_eq!(
            client.store.take_reads_for_test(),
            vec!["frontier_snapshot_at"],
            "{what}: the ring row is the only storage read"
        );
    }
}

/// The spend-ready set is exactly the registered outputs whose position is
/// resolved: an output registered before its leaf drains is not in it, nor
/// one never registered, nor one a sweep dropped until a refresh offers it
/// again. A poisoned client refuses to answer.
#[test]
fn the_spend_ready_set_holds_only_registered_and_resolved_outputs() {
    let (mut client, _) = drained_chunks(&[OWNED_POSITION, SHARES_NODE]);
    let undrained = u64::try_from(CHUNKS * SELENE_CHUNK_WIDTH).expect("fits u64") + 5;
    assert_eq!(
        client
            .register_owned(Gindex::from_raw(undrained), owned_key(undrained))
            .expect("a live client registers"),
        OwnedRegistration::BeforeDrain,
    );
    let ready = client.spend_ready().expect("a live client answers");
    assert_eq!(
        ready,
        [pair(SHARES_NODE), pair(OWNED_POSITION)]
            .into_iter()
            .collect(),
        "registered and drained; the undrained and the unregistered are left out"
    );
    assert!(!ready.contains(&pair(FOREIGN_CHUNK_END)));

    offer(&mut client, &[pair(SHARES_NODE)], &[]);
    let swept = client.spend_ready().expect("a live client answers");
    assert_eq!(swept, [pair(SHARES_NODE)].into_iter().collect());

    client
        .sync_owned(&[pair(OWNED_POSITION), pair(SHARES_NODE)])
        .expect("a live client syncs");
    assert!(client
        .spend_ready()
        .expect("a live client answers")
        .contains(&pair(OWNED_POSITION)));

    client.poisoned = true;
    assert!(matches!(
        client.spend_ready(),
        Err(crate::ClientError::Poisoned)
    ));
}

/// A resolved position whose output is no longer registered is the client's
/// two views disagreeing, and the spend-ready set refuses to answer rather
/// than leave the output out: a silent omission would show money as still
/// syncing for a reason no refresh clears.
#[test]
fn a_resolved_position_without_its_registration_is_reported_not_dropped() {
    let (mut client, _) = drained_chunks(&[OWNED_POSITION, SHARES_NODE]);
    let (gindex, _) = pair(OWNED_POSITION);
    let position = client
        .owned_positions
        .iter()
        .find_map(|(position, held)| (*held == gindex).then_some(*position))
        .expect("the drained output's position is resolved");
    client.owned_outputs.remove(&gindex);
    assert!(matches!(
        client.spend_ready(),
        Err(crate::ClientError::OwnedPositionDrift { position: reported }) if reported == position
    ));
}
