// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for what the stake engine reaches to fund a stake
//! (`engine/stake_services.rs`).

use shekyl_types::PSlot;
use shekyl_units::AtomicUnits;

use crate::engine::pending::TxDestination;

/// The funding carries `amount + cover` with the cover strictly inside one
/// rung (`ARCHIVAL_COVER_DRAW.md` §8): never the amount verbatim, never a
/// full rung on top. The invariant, not a value: the draw is random. Red
/// edit: return `Ok(amount)` from `funded_with_cover` and the first
/// assertion fails.
#[test]
fn the_funding_carries_a_sub_rung_cover_on_top_of_the_amount() {
    let rung = shekyl_archival_retention::archival_params().bond_floor_atomic;
    let amount = AtomicUnits::from_raw(50_000);
    for _ in 0..64 {
        let funded = super::funded_with_cover(amount).expect("a live entropy source");
        assert!(funded > amount, "{funded:?}: the cover must be positive");
        assert!(
            funded < AtomicUnits::from_raw(50_000 + rung),
            "{funded:?}: the cover must stay under one rung"
        );
    }
}

/// The funding is one output to the persona being staked, carrying the
/// funded amount, so its bond post spends one input from it (GF4b-2,
/// `SINGLE_STAKE_ENTRY.md` SV-Q1). Red edit: push a second recipient in
/// `stake_funding_request` and the count assertion fails.
#[tokio::test(flavor = "multi_thread")]
async fn the_funding_is_one_output_to_the_persona_being_staked() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 7).await;
    let stake = engine.stake_handle().expect("a staker");
    let handle = stake.mint_handle(PSlot::from_raw(3)).await.expect("mint");
    let destination = stake
        .persona_payment_destination(handle)
        .await
        .expect("the persona's payment keys");
    let funded = AtomicUnits::from_raw(50_123);

    let request = super::stake_funding_request(destination.clone(), funded);

    assert_eq!(request.recipients.len(), 1, "one funding output");
    assert_eq!(
        request.recipients[0].destination,
        TxDestination::OwnPersona(destination),
        "the output pays the persona's keys, not an address"
    );
    assert_eq!(request.recipients[0].amount_atomic_units, funded);
    assert_eq!(request.recipients[0].rid, None);
}

/// F-2 (i): a funded stake stamps `planned_at` via [`daemon_claimed_tip`]; the
/// pscan `BlockSource::tip_height` path also routes through that same
/// named function (see `block_source.rs`). This KAT pins that both
/// modules name the same item.
#[test]
fn the_funding_reads_the_named_daemon_claimed_tip() {
    // `daemon_claimed_tip` is in scope in this module and
    // is the body of `DaemonBlockSource::tip_height`.
    // A rename that forked the two clocks would break this shared import.
    let funding_name = std::any::type_name_of_val(
        &super::daemon_claimed_tip::<crate::engine::test_support::TestDaemon>,
    );
    let source_name = std::any::type_name_of_val(
        &crate::engine::pscan::block_source::daemon_claimed_tip::<
            crate::engine::test_support::TestDaemon,
        >,
    );
    assert_eq!(
        funding_name, source_name,
        "the funding and BlockSource must share one daemon_claimed_tip symbol"
    );
    assert!(
        funding_name.contains("daemon_claimed_tip"),
        "unexpected tip-clock symbol name: {funding_name}"
    );
}
