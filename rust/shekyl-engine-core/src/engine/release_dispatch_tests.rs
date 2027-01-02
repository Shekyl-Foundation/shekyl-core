// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the release dispatch seam (`engine/release_dispatch.rs`).
//!
//! Wired as a `#[path]` child of `release_dispatch::tests`, so `super::*`
//! names the seam's private items; the sibling file keeps the seam under
//! the decomposition ratchet's new-file cap.

use super::{admit_exit_record, record_refusal, ReleaseRequestError};

/// The release build's structural pins, `wire.rs`-tripwire style (drop the
/// trailing test module so these needles cannot self-match; drop
/// comment-only lines so doc mentions of forbidden tokens cannot trip
/// the negative guards):
///
/// 1. the record facts enter ONLY through the binding fetch
///    (`fetch_claim_source_for`), never the bare
///    `fetch_emission_claim_source`, which returns facts with no record
///    of whose they are;
/// 2. the fee is ONLY the exit's own shape priced at the shared P-lane
///    fee (`PLaneShape`), the fee-uniformity contract pin;
/// 3. the coins spent come ONLY from the pair designation
///    (`BackingSet::designate_pair`), the one the claim uses, with no
///    local re-derivation.
///
/// The send is the stake lifecycle owner's: its choke point is pinned by
/// `tests/broadcast_own_remote_production_census.rs`.
#[test]
fn the_release_build_reads_prices_and_designates_through_the_shared_paths() {
    // `split_once`, not `split().next()`: the latter always yields a
    // first piece, so a drifted marker would silently make the
    // "production half" the whole file and let this test module's own
    // text satisfy the positive needles below. Marker drift must be red.
    let (production, _) = include_str!("release_dispatch.rs")
        .split_once("\n#[cfg(test)]\n#[path = \"release_dispatch_tests.rs\"]\nmod tests;")
        .expect("release_dispatch.rs carries the tests-module marker this split relies on");
    // Code-only view: drop comment-only lines (`//`, `///`, `//!`).
    let code: String = production
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");

    let binding_fetch = "fetch_claim_source_for(";
    assert!(
        code.contains(binding_fetch),
        "the record facts must enter through the binding fetch"
    );
    let bare_fetch = "fetch_emission_claim_source(";
    assert!(
        !code.contains(bare_fetch),
        "the bare fetch loses the persona binding the exit path requires"
    );

    let fee_quote = "PLaneShape::new(";
    assert!(
        code.contains(fee_quote) && !code.contains("p_lane_fee("),
        "the fee must be the exit's own shape, priced at the shared P-lane fee"
    );

    let designation = ".designate_pair(";
    assert!(
        code.contains("BackingSet::of_persona(") && code.contains(designation),
        "the exit spends the persona's designated pair"
    );
}

// ── WSS-Q14 class-C bite, non-vacuous ───────────────────────────────
//
// The first attempt constructed `ReleaseRequestError::DaemonSyncing`
// and checked how it flattened, which cannot fail on the gate itself.
// This drives the gate with the states it exists to refuse.

/// A record with no bond, as a resyncing daemon would answer for a
/// persona that has one.
fn bondless_source() -> crate::engine::emission_source::EmissionClaimSource {
    crate::engine::emission_source::EmissionClaimSource {
        chain_height: shekyl_types::ChainCount::from_raw(10_001),
        tip_hash: crate::engine::test_support::test_block_hash_at(10_000),
        current_settled_epoch: shekyl_archival_retention::settlement_epoch_at_height(10_001),
        bond: None,
        epochs: Vec::new(),
    }
}

/// A record whose whole bond was slashed refuses its exit as
/// [`ReleaseRequestError::FullySlashed`], naming the block it was read
/// at, and never as a fault: a complete tree demoted to zero (ABS-D1)
/// and a market bond slashed of every shard end as the same empty
/// compact record. A record with a bond left is not slashed. Red edit:
/// pass `NothingToRelease` through as a stake refusal, and the exit leg
/// faults on every advance with no depth to wait for.
#[test]
fn a_record_slashed_to_zero_is_the_personas_exit() {
    use crate::engine::emission_source::{BondContext, ClaimSourceFor, ServeAnchor};
    use crate::engine::stake_engine::ReleaseRecordState;
    use shekyl_types::archival::{HoldingsDescriptor, HoldingsKind, ShardSet};

    let p_id = shekyl_types::PCanonicalId::from_bytes([1; 32]);
    // The hash the record registered and the release pays: one value.
    const PAYS: shekyl_types::ExitOutputsHash =
        shekyl_types::ExitOutputsHash::from_bytes([0x3c; 32]);
    let record = |kind, bonded, served_until| {
        let mut source = bondless_source();
        source.bond = Some(BondContext {
            join_settlement_epoch: 0,
            holdings: HoldingsDescriptor {
                kind,
                shard_ids: ShardSet::empty(),
            },
            claimed_settlement_epochs: Vec::new(),
            bonded_total_atomic: bonded,
            bad_interval_count: 1,
            last_served: ServeAnchor::OutsideWindow,
            exit_outputs: PAYS,
        });
        let fetched = ClaimSourceFor::for_test(p_id, source);
        ReleaseRecordState::from_claim_source(
            &fetched,
            served_until,
            fetched.source().current_settled_epoch,
        )
        .expect("a bond record")
    };
    let at = bondless_source().anchor();

    // The demoted tree and the fully slashed market bond: one record.
    // It is the slashed exit whatever is known of when its serving
    // ended: nothing is released, so no pass is outrun.
    let slashed = record(HoldingsKind::ShardSetCompact, 0, None);
    assert!(matches!(
        record_refusal(slashed.ensure_exit_ready(PAYS), at),
        Err(ReleaseRequestError::FullySlashed { at: named }) if named == at
    ));

    // A bond left is never the slashed exit: with no pass in the
    // cooldown's window, and its last passes all recorded, it is ready
    // to release.
    let long_stopped = shekyl_archival_retention::last_passes_recorded_from(
        shekyl_types::BlockHeight::from_raw(0),
        shekyl_archival_retention::SettlementSchedule::effective(),
    )
    .expect("the shipped reach fits");
    assert!(
        long_stopped <= at.height,
        "the fixture reads past the reach"
    );
    let bonded = record(
        HoldingsKind::CompleteTree,
        1,
        Some(shekyl_types::BlockHeight::from_raw(0)),
    );
    assert!(matches!(
        record_refusal(bonded.ensure_exit_ready(PAYS), at),
        Ok(())
    ));
}

/// Every unvouchable state is refused **before** the record is read —
/// and refused as the state it is, never as `NoBondRecord`.
///
/// The edit that turns this red is `admit_exit_record` returning `Ok`
/// unconditionally. It bites against
/// a rolled-back or unvouched bondless record reaching
/// `from_claim_source`; it does **not** cover a daemon that lies about
/// being synchronized.
#[test]
fn an_unvouchable_record_is_refused_before_it_can_read_as_no_bond() {
    use crate::engine::daemon::synced_chain_facts::{
        ChainAnchor, CoherentChainView, SyncedChainFacts, TimelineBreak,
    };
    use crate::engine::emission_source::{ClaimSourceFor, Vouching};
    use shekyl_types::{BlockHash, ChainCount};

    let p_id = shekyl_types::PCanonicalId::from_bytes([1; 32]);

    // Each broken state, and the public class it must keep.
    for (why, expect_syncing) in [
        (TimelineBreak::DaemonSyncing, true),
        (TimelineBreak::FactsUnreadable, false),
        (TimelineBreak::DaemonUnreachable, false),
        (
            TimelineBreak::IdentityRefused(shekyl_rpc_types::IdentityMismatch::unreadable()),
            false,
        ),
        (TimelineBreak::WitnessBlockReplaced, false),
    ] {
        let fetched =
            ClaimSourceFor::for_test_with_vouching(p_id, bondless_source(), Vouching::Broken(why));
        let err = admit_exit_record(&fetched).expect_err("an unvouched record is refused");
        assert!(
            !matches!(err, ReleaseRequestError::NoBondRecord),
            "{why:?} must never surface as 'you have nothing staked': {err:?}"
        );
        assert_eq!(
            matches!(err, ReleaseRequestError::DaemonSyncing),
            expect_syncing,
            "{why:?} keeps its own public class: {err:?}"
        );
    }

    // The rollback: the witness read at 20 000, the record answered at
    // 10 000 with no bond, `synchronized` still true. Admitting it would
    // read straight through to `NoBondRecord`.
    let stale_high = SyncedChainFacts::new(
        ChainCount::from_raw(20_001),
        true,
        BlockHash::from_bytes([0xAB; 32]),
    )
    .expect("synced");
    let view = CoherentChainView::reconcile(
        &stale_high,
        ChainAnchor {
            height: shekyl_types::BlockHeight::from_raw(10_000),
            hash: BlockHash::from_bytes([0xCD; 32]),
        },
    );
    assert!(view.rolled_back(), "the fixture must actually roll back");
    let fetched =
        ClaimSourceFor::for_test_with_vouching(p_id, bondless_source(), Vouching::Vouched(view));
    let err = admit_exit_record(&fetched).expect_err("a rolled-back record is refused");
    assert!(
        matches!(err, ReleaseRequestError::DaemonUnreachable { .. }),
        "a rollback is refused as unreachable-class, never as NoBondRecord: {err:?}"
    );

    // And the control: an agreeing, vouched record is admitted, so the
    // refusals above are the gate and not a helper that refuses all.
    let agreeing = CoherentChainView::reconcile(
        &stale_high,
        ChainAnchor {
            height: shekyl_types::BlockHeight::from_raw(20_000),
            hash: BlockHash::from_bytes([0xAB; 32]),
        },
    );
    let fetched = ClaimSourceFor::for_test_with_vouching(
        p_id,
        bondless_source(),
        Vouching::Vouched(agreeing),
    );
    admit_exit_record(&fetched).expect("a vouched record is admitted");
}
